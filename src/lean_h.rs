//! Memos and transaction history in the lean store.
//!
//! Compact blocks carry no memos, recipients or fees, so after each scan the
//! store fetches each of our transactions in full from the node, once:
//! - the transactions that created or spent our notes;
//! - every transaction touching one of our transparent addresses, from the
//!   node's `getaddresstxids` over the newly scanned heights (this also finds
//!   deposits that were spent before the next scan, which the UTXO set alone
//!   would miss).
//!
//! The SDK's `decrypt_transaction` decrypts it with our viewing keys and says
//! for each shielded output whether it was received (external key), change
//! (internal key) or sent (recovered with our outgoing key). Transparent
//! outputs are matched against our scripts. The same rules as the SDK store
//! decide what the history RPCs list:
//! - in a transaction one of our accounts funded, shielded outputs back to that
//!   account are change (not listed), the others are sends, with the fee; a
//!   transparent output to one of our own addresses is listed as a send and a
//!   receive, as the SDK store does;
//! - otherwise outputs to us are receives, with the address they were paid to
//!   (the Unified Address we handed out at that diversifier index when known).
//!
//! Our own sends are recorded when broadcast, with the exact addresses that
//! were requested; the mined copy adds the height, block and change rows.
//! A rewind drops what was mined above the fork (our own sends stay, unmined).

use std::collections::{HashMap, HashSet};

use crate::net::Network;
use anyhow::{Result, anyhow};
use futures_util::StreamExt;
use serde_json::json;
use zcash_client_backend::TransferType;
use zcash_keys::address::{Address, UnifiedAddress};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_protocol::value::Zatoshis;

use crate::history::{Entry, Filter};
use crate::lean::{Bytes32, Pool, Store, arr};
use crate::node_rpc::NodeClient;

pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS txs(
      txid BLOB PRIMARY KEY, height INTEGER, block_hash BLOB, block_time INTEGER,
      coinbase INTEGER NOT NULL, fee_zat INTEGER, expiry INTEGER NOT NULL, raw BLOB NOT NULL) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS txs_height ON txs(height);
    CREATE TABLE IF NOT EXISTS tx_outputs(
      txid BLOB NOT NULL, pool INTEGER NOT NULL, idx INTEGER NOT NULL, account INTEGER NOT NULL,
      kind INTEGER NOT NULL, address TEXT, value_zat INTEGER NOT NULL, memo BLOB,
      PRIMARY KEY(txid, pool, idx, account, kind)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ua_addrs(
      account INTEGER NOT NULL, div_index BLOB NOT NULL, address TEXT NOT NULL,
      PRIMARY KEY(account, div_index)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ua_paid(
      account INTEGER NOT NULL, div_index BLOB NOT NULL,
      PRIMARY KEY(account, div_index)) WITHOUT ROWID;";

/// How a decrypted shielded output of `account` is recorded, given the
/// account that funded its transaction: its kind, and whether a send row
/// (netting to zero) goes with it. Change is an output to our internal key
/// in a transaction we funded; a payment to one of our own external
/// addresses is a send and a receive, like a transparent one.
pub(crate) fn classify(tt: TransferType, funder: Option<u32>, account: u32) -> (u8, bool) {
    let internal = matches!(tt, TransferType::AccountInternal | TransferType::WalletInternal);
    match tt {
        TransferType::Outgoing => (SEND, false),
        _ if internal && funder == Some(account) => (CHANGE, false),
        TransferType::Incoming if funder == Some(account) => (RECEIVE, true),
        _ => (RECEIVE, false),
    }
}

/// A transaction we funded whose outputs are all ours and change (shielding,
/// consolidating into change) pays a fee too: list it as a send of 0, as
/// Bitcoin Core does, so history keeps summing to the balance.
pub(crate) fn fee_only_send(rows: &[OutRow], funder: Option<u32>) -> Option<OutRow> {
    let acct = funder?;
    if rows.iter().any(|r| r.account == acct && r.kind == SEND) {
        return None;
    }
    let pool = rows.iter().find(|r| r.account == acct).map_or(P_TRANSPARENT, |r| r.pool);
    Some(OutRow { pool, index: u32::MAX, account: acct, kind: SEND, address: None, value_zat: 0, memo: None })
}

/// Output kinds.
pub const RECEIVE: u8 = 0;
pub const SEND: u8 = 1;
pub const CHANGE: u8 = 2;

/// Pool codes, as the SDK's views number them.
pub const P_TRANSPARENT: u8 = 0;
/// Post-quantum (Bonsai) transparent outputs of v7 transactions.
pub const P_PQ: u8 = 5;

pub(crate) fn pool_code(p: Pool) -> u8 {
    match p {
        Pool::Sapling => 2,
        Pool::Orchard => 3,
        Pool::Ironwood => 4,
    }
}

fn pool_name(code: u8) -> &'static str {
    match code {
        0 => "transparent",
        2 => "sapling",
        3 => "orchard",
        4 => "ironwood",
        5 => "post_quantum",
        _ => "unknown",
    }
}

/// A memo worth keeping: not empty (`0xF6` then zeros) and not all zeros;
/// trailing zeros trimmed.
pub fn meaningful_memo(m: &[u8]) -> Option<Vec<u8>> {
    let len = m.iter().rposition(|b| *b != 0).map(|i| i + 1)?;
    if m[0] == 0xF6 && len == 1 {
        return None;
    }
    Some(m[..len].to_vec())
}

/// One row of `tx_outputs`.
#[derive(Debug, Clone, PartialEq)]
pub struct OutRow {
    pub pool: u8,
    pub index: u32,
    pub account: u32,
    pub kind: u8,
    pub address: Option<String>,
    pub value_zat: u64,
    pub memo: Option<Vec<u8>>,
}

/// Where a transaction was mined.
#[derive(Debug, Clone, Default)]
pub struct Mined {
    pub height: Option<u32>,
    pub block_hash: Option<Bytes32>,
    pub block_time: Option<i64>,
}

/// The rows [`Store::rewind_history`] changes, written on `c` (inside the
/// caller's transaction: `Store::rewind` saves them with the rest of the
/// rewind).
pub(crate) fn rewind_history_rows(c: &rusqlite::Connection, height: u32) -> Result<()> {
    c.execute(
        "DELETE FROM tx_outputs WHERE txid IN (SELECT txid FROM txs WHERE height > ?1
           AND txid NOT IN (SELECT txid FROM sent_txs))",
        [height],
    )?;
    c.execute("DELETE FROM txs WHERE height > ?1 AND txid NOT IN (SELECT txid FROM sent_txs)", [height])?;
    c.execute("UPDATE txs SET height = NULL, block_hash = NULL, block_time = NULL WHERE height > ?1", [height])?;
    c.execute("UPDATE meta SET value = ?1 WHERE key = 'hist_height' AND value > ?1", [height])?;
    Ok(())
}

impl Store {
    /// Run `f` in one SQLite transaction. If it fails or panics, the
    /// transaction is rolled back and the store read back from disk (memory
    /// may have changed with the rolled-back rows, e.g. addresses marked used).
    pub(crate) fn in_transaction<R>(&mut self, f: impl FnOnce(&mut Store) -> Result<R>) -> Result<R> {
        self.conn.execute_batch("BEGIN")?;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let r = f(self)?;
            self.conn.execute_batch("COMMIT")?;
            Ok(r)
        }));
        let failed = !matches!(r, Ok(Ok(_)));
        if failed {
            if !self.conn.is_autocommit() {
                let _ = self.conn.execute_batch("ROLLBACK");
            }
            if let Err(re) = self.reload() {
                tracing::error!("reloading the store after a failed write failed: {re:#}");
            }
        }
        match r {
            Ok(r) => r,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    /// Transactions recorded for `account` (`getwalletinfo.txcount`). A store
    /// with one account (`only`) counts its transactions table through the
    /// height index; a shared store counts the account's distinct
    /// transactions in its outputs. Grows as history is fetched.
    pub fn tx_count(&self, account: u32, only: bool) -> Result<u64> {
        let n: i64 = if only {
            self.conn.query_row("SELECT COUNT(*) FROM txs", [], |r| r.get(0))?
        } else {
            self.conn
                .query_row("SELECT COUNT(DISTINCT txid) FROM tx_outputs WHERE account = ?1", [account], |r| r.get(0))?
        };
        Ok(n.max(0) as u64)
    }

    /// Remember a Unified Address handed out at a diversifier index, so
    /// receives to it are attributed to that exact string.
    pub fn remember_ua(&self, account: u32, j: &zip32::DiversifierIndex, address: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO ua_addrs(account, div_index, address) VALUES (?1, ?2, ?3)",
            rusqlite::params![account, &j.as_bytes()[..], address],
        )?;
        Ok(())
    }

    /// A diversifier index at which `account` was paid though this store did
    /// not hand it out: new addresses continue after it.
    pub fn reserve_paid_index(&self, account: u32, j: &zip32::DiversifierIndex) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO ua_paid(account, div_index) VALUES (?1, ?2)",
            rusqlite::params![account, &j.as_bytes()[..]],
        )?;
        Ok(())
    }

    /// Shielded addresses at which `account` received funds (as attributed in
    /// its history).
    pub fn received_shielded_addresses(&self, account: u32) -> Result<Vec<String>> {
        Ok(self
            .conn
            .prepare(
                "SELECT DISTINCT address FROM tx_outputs WHERE account = ?1 AND kind = ?2 AND pool != 0 AND address IS NOT NULL",
            )?
            .query_map(rusqlite::params![account, RECEIVE], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Unified Addresses handed out by `account`, in index order.
    pub fn handed_out_uas(&self, account: u32) -> Result<Vec<String>> {
        Ok(self
            .conn
            .prepare("SELECT address FROM ua_addrs WHERE account = ?1 ORDER BY div_index")?
            .query_map([account], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// The highest diversifier index of a Unified Address `account` handed out.
    #[cfg(test)]
    pub fn max_ua_index(&self, account: u32) -> Result<Option<u128>> {
        Ok(self.ua_indices(account)?.into_iter().max())
    }

    /// The highest diversifier index in `range` of a Unified Address `account`
    /// handed out, or at which it was paid (see [`Self::reserve_paid_index`]).
    pub fn max_ua_index_in(&self, account: u32, range: std::ops::Range<u128>) -> Result<Option<u128>> {
        let paid: Vec<Vec<u8>> = self
            .conn
            .prepare("SELECT div_index FROM ua_paid WHERE account = ?1")?
            .query_map([account], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let paid = paid.iter().filter_map(|b| <[u8; 11]>::try_from(&b[..]).ok()).map(|b| {
            let mut v = [0u8; 16];
            v[..11].copy_from_slice(&b);
            u128::from_le_bytes(v)
        });
        Ok(self.ua_indices(account)?.into_iter().chain(paid).filter(|j| range.contains(j)).max())
    }

    pub(crate) fn ua_indices(&self, account: u32) -> Result<Vec<u128>> {
        let rows: Vec<Vec<u8>> = self
            .conn
            .prepare("SELECT div_index FROM ua_addrs WHERE account = ?1")?
            .query_map([account], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows
            .iter()
            .filter_map(|b| <[u8; 11]>::try_from(&b[..]).ok())
            .map(|b| {
                let mut v = [0u8; 16];
                v[..11].copy_from_slice(&b);
                u128::from_le_bytes(v)
            })
            .collect())
    }

    /// The height of the next block, for ZIP 219's decision on Sapling
    /// receivers: from the store's tip, or the node's before the first sync.
    pub(crate) fn address_height(&self) -> u32 {
        self.chain_tip.or(self.scanned_height()).max(self.node_tip).unwrap_or(0) + 1
    }

    /// A fresh shielded Unified Address. Like the SDK store, shielded-only
    /// addresses take diversifier indices from 2^32 up, apart from the
    /// transparent-bearing ones (whose index is the BIP-44 child index, below
    /// 2^31), so the two kinds never share a receiver. An address does not
    /// reveal its index without the viewing key.
    pub fn new_shielded_ua(&mut self, network: &Network, account: u32) -> Result<String> {
        Ok(self.shielded_ua_at(network, account, zcash_keys::keys::UnifiedAddressRequest::SHIELDED, None)?.0)
    }

    /// A shielded-only Unified Address at diversifier index `start` (or the
    /// next valid one), or after the last one handed out; with its index.
    pub fn shielded_ua_at(
        &mut self,
        network: &Network,
        account: u32,
        request: zcash_keys::keys::UnifiedAddressRequest,
        start: Option<u128>,
    ) -> Result<(String, u128)> {
        let request = crate::parity_rpc::zip219(network, self.address_height(), request)?;
        let row = self.accounts.iter().find(|a| a.id == account).ok_or_else(|| anyhow!("no account {account}"))?;
        let ufvk = UnifiedFullViewingKey::decode(network, &row.ufvk).map_err(|e| anyhow!("{e}"))?;
        let floor = crate::parity_rpc::SHIELDED_FLOOR;
        let next = match start {
            Some(j) if j < floor => anyhow::bail!("shielded-only addresses use diversifier indices from 2^32 up"),
            Some(j) => j,
            // The miner address's reserved range never moves the sequence.
            None => {
                let next =
                    self.max_ua_index_in(account, floor..crate::parity_rpc::MINER_INDEX)?.map_or(floor, |i| i + 1);
                // Never below what this wallet issued before (a rebuilt store).
                let issued = self.address_floor.get(&account).map_or(0, |f| f.0);
                next.max(issued.min(crate::parity_rpc::MINER_INDEX - 1))
            }
        };
        let start = zip32::DiversifierIndex::try_from(next).map_err(|_| anyhow!("diversifier space exhausted"))?;
        let (ua, j) = ufvk.find_address(start, request).map_err(|e| anyhow!("generating address: {e}"))?;
        let encoded = ua.encode(network);
        self.remember_ua(account, &j, &encoded)?;
        Ok((encoded, crate::parity_rpc::div_u128(&j)))
    }

    pub(crate) fn handed_out_ua(&self, account: u32, j: &zip32::DiversifierIndex) -> Result<Option<String>> {
        let mut q = self.conn.prepare_cached("SELECT address FROM ua_addrs WHERE account = ?1 AND div_index = ?2")?;
        let mut rows = q.query(rusqlite::params![account, &j.as_bytes()[..]])?;
        Ok(match rows.next()? {
            Some(r) => Some(r.get(0)?),
            None => None,
        })
    }

    /// Our account and the value of the coin `(txid, index)` spent from
    /// `pool` (transparent or Bonsai), if it is ours: listed, or in the history.
    fn coin_owner(
        &self,
        pool: u8,
        coin: &crate::lean_m::Outpoint,
        listed: &HashMap<crate::lean_m::Outpoint, crate::lean_m::Coin>,
    ) -> Result<Option<(u32, u64)>> {
        use crate::lean_m::Coin;
        match listed.get(coin) {
            Some(&Coin::Transparent(i)) => {
                let u = &self.utxos[i];
                return Ok(Some((self.taddrs[u.addr].account, u.value_zat)));
            }
            Some(&Coin::Bonsai(i)) => return Ok(Some((self.pq_utxos[i].account, self.pq_utxos[i].value_zat))),
            None => {}
        }
        let mut q = self.conn.prepare_cached(
            "SELECT account, value_zat FROM tx_outputs WHERE txid = ?1 AND pool = ?3 AND idx = ?2 AND kind != 1",
        )?;
        let mut rows = q.query(rusqlite::params![&coin.0[..], coin.1, pool])?;
        Ok(match rows.next()? {
            Some(r) => Some((r.get(0)?, u64::try_from(r.get::<_, i64>(1)?)?)),
            None => None,
        })
    }

    /// [`Self::apply_decrypted`] for a mempool transaction; `listed`: the listed
    /// coins of ours among its inputs (`Store::listed_coins`).
    pub(crate) fn apply_mempool_tx(
        &mut self,
        network: &Network,
        tx: &Transaction,
        raw: &[u8],
        outs: Vec<Decrypted>,
        listed: &HashMap<crate::lean_m::Outpoint, crate::lean_m::Coin>,
    ) -> Result<Vec<OutRow>> {
        self.apply_spending(network, tx, raw, &Mined::default(), &[], outs, listed)
    }

    /// Decrypt and classify `tx` and store its rows. `sent` are send rows
    /// recorded at broadcast time (exact requested addresses); they win over
    /// the decrypted ones.
    pub fn apply_tx(
        &mut self,
        network: &Network,
        tx: &Transaction,
        raw: &[u8],
        mined: &Mined,
        sent: &[OutRow],
    ) -> Result<Vec<OutRow>> {
        let keys = self.tx_keys(network)?;
        let outs = keys.decrypt(network, mined.height, self.chain_tip, tx);
        self.apply_decrypted(network, tx, raw, mined, sent, outs)
    }

    /// The prepared viewing keys of the current accounts (built once, and
    /// again only after the accounts change).
    pub(crate) fn tx_keys(&self, network: &Network) -> Result<std::sync::Arc<TxKeys>> {
        let mut cache = self.tx_keys.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(k) = cache.as_ref().filter(|k| k.matches(&self.accounts)) {
            return Ok(k.clone());
        }
        let k = std::sync::Arc::new(TxKeys::new(network, &self.accounts)?);
        *cache = Some(k.clone());
        Ok(k)
    }

    /// Classify `tx`, whose outputs `keys.decrypt` found, and store its rows
    /// (in the caller's SQLite transaction if one is open).
    pub(crate) fn apply_decrypted(
        &mut self,
        network: &Network,
        tx: &Transaction,
        raw: &[u8],
        mined: &Mined,
        sent: &[OutRow],
        outs: Vec<Decrypted>,
    ) -> Result<Vec<OutRow>> {
        let listed = self.listed_coins(&crate::lean_m::coin_inputs(tx).collect());
        self.apply_spending(network, tx, raw, mined, sent, outs, &listed)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_spending(
        &mut self,
        network: &Network,
        tx: &Transaction,
        raw: &[u8],
        mined: &Mined,
        sent: &[OutRow],
        outs: Vec<Decrypted>,
        listed: &HashMap<crate::lean_m::Outpoint, crate::lean_m::Coin>,
    ) -> Result<Vec<OutRow>> {
        // Which of our accounts funded it (spent our notes or our UTXOs).
        let mut funder: Option<u32> = None;
        let mut spends: Vec<(Pool, Bytes32)> = vec![];
        if let Some(b) = tx.sapling_bundle() {
            spends.extend(b.shielded_spends().iter().map(|s| (Pool::Sapling, s.nullifier().0)));
        }
        if let Some(b) = tx.orchard_bundle() {
            spends.extend(b.actions().iter().map(|a| (Pool::Orchard, a.nullifier().to_bytes())));
        }
        if let Some(b) = tx.ironwood_bundle() {
            spends.extend(b.actions().iter().map(|a| (Pool::Ironwood, a.nullifier().to_bytes())));
        }
        for key in &spends {
            if let Some(&i) = self.by_nf.get(key) {
                funder.get_or_insert(self.notes[i].account);
            }
        }
        let mut prevout_values: HashMap<(Bytes32, u32), u64> = HashMap::new();
        // Common's test: a coinbase input before v7, the coinbase bundle in v7.
        let coinbase = tx.is_coinbase();
        if let Some(b) = tx.transparent_bundle().filter(|_| !coinbase) {
            for i in &b.vin {
                let (h, n) = (*i.prevout().hash(), i.prevout().n());
                if let Some((acct, v)) = self.coin_owner(P_TRANSPARENT, &(h, n), listed)? {
                    funder.get_or_insert(acct);
                    prevout_values.insert((h, n), v);
                }
            }
        }
        // Post-quantum coins this transaction spends (v7).
        if let Some(pq) = tx.pq_parts() {
            for i in pq.inputs() {
                let (h, n) = (*i.prevout().hash(), i.prevout().n());
                if let Some((acct, v)) = self.coin_owner(P_PQ, &(h, n), listed)? {
                    funder.get_or_insert(acct);
                    prevout_values.insert((h, n), v);
                }
            }
        }

        let mut rows: Vec<OutRow> = vec![];
        for Decrypted { pool, index, account, tt, value_zat, memo, address } in outs {
            let address = match address {
                OutAddress::Sapling(s) => Some(s),
                // A receive to one of our addresses: the UA we handed out at
                // that diversifier index, else a UA with just this receiver.
                OutAddress::Orchard { index: j, alone } => match j {
                    Some(j) => match self.handed_out_ua(account, &j)? {
                        Some(ua) => Some(ua),
                        None => {
                            // Paid at an address this store did not hand out
                            // (a restore, or a store rebuilt from the
                            // birthday): reserve its index, so the address
                            // sequence continues after it instead of handing
                            // it out again to someone else. Only the index:
                            // the string handed out there (which may have
                            // had a Sapling receiver too) is not known, and
                            // a later request for that index records it.
                            if tt == TransferType::Incoming
                                && (crate::parity_rpc::SHIELDED_FLOOR..crate::parity_rpc::MINER_INDEX)
                                    .contains(&crate::parity_rpc::div_u128(&j))
                            {
                                self.reserve_paid_index(account, &j)?;
                            }
                            alone
                        }
                    },
                    None => alone,
                },
            };
            // Back to the account that funded it: change. To our internal key
            // in a transaction we did not fund (someone else spending with the
            // same keys, e.g. a restored copy): money arriving, so a receive,
            // without an address since internal addresses are never handed out.
            // A payment to one of our own external addresses in a transaction
            // we funded is not change: like a transparent one, it is listed as
            // a send and a receive (they net to zero), and its memo is shown.
            let internal = matches!(tt, TransferType::AccountInternal | TransferType::WalletInternal);
            let (kind, also_send) = classify(tt, funder, account);
            let address = if internal && kind == RECEIVE { None } else { address };
            let row = OutRow { pool: pool_code(pool), index, account, kind, address, value_zat, memo };
            if also_send {
                rows.push(OutRow { kind: SEND, memo: None, ..row.clone() });
            }
            rows.push(row);
        }
        let mut funded_scripts: Vec<Vec<u8>> = vec![];
        if let Some(b) = tx.transparent_bundle() {
            for (i, out) in b.vout.iter().enumerate() {
                let script = out.script_pubkey().0.0.clone();
                let value = u64::from(out.value());
                if let Some(a) = self.taddr_by_script(&script) {
                    funded_scripts.push(script.clone());
                    let row = OutRow {
                        pool: P_TRANSPARENT,
                        index: i as u32,
                        account: a.account,
                        kind: RECEIVE,
                        address: Some(a.encoded.clone()),
                        value_zat: value,
                        memo: None,
                    };
                    if (a.scope == crate::lean_t::EPHEMERAL || a.scope == crate::lean_t::INTERNAL)
                        && funder == Some(a.account)
                    {
                        // The one-time hop of our own TEX payment (an internal
                        // step: the payment is the next transaction), or the
                        // transparent change of a payment we funded: change,
                        // never a receive (which would raise a deposit event).
                        rows.push(OutRow { kind: CHANGE, address: None, ..row });
                        continue;
                    }
                    // A transparent output we paid to one of our own addresses
                    // is on chain for anyone to see: like the SDK store, list
                    // it as a send and a receive (they net to zero).
                    if let Some(acct) = funder {
                        rows.push(OutRow { account: acct, kind: SEND, ..row.clone() });
                    }
                    rows.push(row);
                } else if let Some(acct) = funder {
                    rows.push(OutRow {
                        pool: P_TRANSPARENT,
                        index: i as u32,
                        account: acct,
                        kind: SEND,
                        address: crate::lean_t::from_script(&script).map(|t| crate::wallet::encode_taddr(&t, *network)),
                        value_zat: value,
                        memo: None,
                    });
                }
            }
        }
        // Post-quantum outputs (v7): indexed after the legacy outputs. Like a
        // transparent output, a payment of ours to our own Bonsai address is a
        // send and a receive; only change of a Bonsai spend is change.
        let spends_our_pq = tx.pq_parts().is_some_and(|pq| {
            pq.inputs().iter().any(|i| prevout_values.contains_key(&(*i.prevout().hash(), i.prevout().n())))
        });
        if let Some(pq) = tx.pq_parts() {
            let legacy = tx.transparent_bundle().map_or(0, |b| b.vout.len());
            let ours: Vec<Bytes32> = pq
                .outputs()
                .iter()
                .map(|o| *o.commitment())
                .filter(|c| self.pq_key_by_commitment(c).is_some())
                .collect();
            for c in &ours {
                self.mark_pq_used(c)?;
            }
            for (j, out) in pq.outputs().iter().enumerate() {
                let index = u32::try_from(legacy + j)?;
                let value = u64::from(out.value());
                if let Some(k) = self.pq_key_by_commitment(out.commitment()) {
                    let row = OutRow {
                        pool: P_PQ,
                        index,
                        account: k.account,
                        kind: RECEIVE,
                        address: Some(k.address.clone()),
                        value_zat: value,
                        memo: None,
                    };
                    if funder == Some(k.account) && spends_our_pq {
                        // Change back to a key the payment spends from.
                        rows.push(OutRow { kind: CHANGE, ..row });
                    } else {
                        if let Some(acct) = funder {
                            rows.push(OutRow { account: acct, kind: SEND, ..row.clone() });
                        }
                        rows.push(row);
                    }
                } else if let Some(acct) = funder {
                    let address = (out.scheme() == 1).then(|| {
                        UnifiedAddress::from_pq_transparent_receiver(
                            zcash_address::unified::PqScheme::Bonsai,
                            *out.commitment(),
                            None,
                            None,
                        )
                        .encode(network)
                    });
                    rows.push(OutRow {
                        pool: P_PQ,
                        index,
                        account: acct,
                        kind: SEND,
                        address,
                        value_zat: value,
                        memo: None,
                    });
                }
            }
        }
        // An address that ever received funds is used, even if they were spent
        // since (the UTXO set alone would not show it).
        for s in &funded_scripts {
            self.mark_taddr_used(s)?;
        }
        // Rows recorded at broadcast win for the same output.
        for s in sent {
            rows.retain(|r| !(r.pool == s.pool && r.index == s.index && r.kind == SEND));
            rows.push(s.clone());
        }

        if let Some(row) = fee_only_send(&rows, funder) {
            rows.push(row);
        }

        // Nothing of ours in it: nothing to store.
        if rows.is_empty() && funder.is_none() {
            return Ok(rows);
        }

        // The fee, when every input's value is known (we funded all of it).
        let fee = if funder.is_some() {
            tx.fee_paid(|op| -> Result<Option<Zatoshis>, zcash_protocol::value::BalanceError> {
                Ok(prevout_values.get(&(*op.hash(), op.n())).and_then(|v| Zatoshis::from_u64(*v).ok()))
            })
            .ok()
            .flatten()
            .map(u64::from)
        } else {
            None
        };

        let txid = *tx.txid().as_ref();
        // Its own SQLite transaction, unless the caller (a chunk of a history
        // pass) has one open.
        let own = if self.conn.is_autocommit() { Some(self.conn.unchecked_transaction()?) } else { None };
        let t: &rusqlite::Connection = &self.conn;
        // An unmined copy never replaces a mined row: since v5 the txid does
        // not commit to signatures (ZIP 244), so a copy seen in the mempool
        // (or built here) can differ from the one mined, and the mined one
        // wins. A reorg clears the height first (`rewind_history_rows`), so
        // a transaction that really became unmined is updated as before.
        t.prepare_cached(
            "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(txid) DO UPDATE SET
               height = CASE WHEN excluded.height IS NULL AND txs.height IS NOT NULL THEN txs.height
                 ELSE excluded.height END,
               block_hash = CASE WHEN excluded.height IS NULL AND txs.height IS NOT NULL THEN txs.block_hash
                 ELSE excluded.block_hash END,
               block_time = CASE WHEN excluded.height IS NULL AND txs.height IS NOT NULL THEN txs.block_time
                 ELSE excluded.block_time END,
               coinbase = excluded.coinbase,
               fee_zat = COALESCE(excluded.fee_zat, txs.fee_zat),
               raw = CASE WHEN excluded.height IS NULL AND txs.height IS NOT NULL THEN txs.raw
                 ELSE excluded.raw END",
        )?
        .execute(rusqlite::params![
            &txid[..],
            mined.height,
            mined.block_hash.map(|h| h.to_vec()),
            mined.block_time,
            coinbase,
            fee.map(i64::try_from).transpose()?,
            u32::from(tx.expiry_height()),
            if self.raw_all || mined.height.is_none() { raw } else { &[][..] }
        ])?;
        // One of our sends seen mined. The scan marks sends that spent notes;
        // this also covers sends funded only by transparent UTXOs.
        // Its send-log copy becomes the mined bytes: another holder of the
        // seed may have signed the same transaction (same txid) differently,
        // and `raw_tx` answers from this copy once mined.
        if let Some(h) = mined.height {
            t.prepare_cached("UPDATE sent_txs SET mined_height = ?1, dropped = 0 WHERE txid = ?2")?
                .execute(rusqlite::params![h, &txid[..]])?;
            t.prepare_cached("UPDATE sent_txs SET raw = ?1 WHERE txid = ?2 AND raw != ?1")?
                .execute(rusqlite::params![raw, &txid[..]])?;
        }
        // Rows recorded at broadcast are kept; decrypted rows replace older
        // decrypted rows of the same output.
        t.prepare_cached("DELETE FROM tx_outputs WHERE txid = ?1 AND kind != 1")?.execute([&txid[..]])?;
        {
            let mut q = t.prepare_cached(
                "INSERT OR IGNORE INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for r in &rows {
                q.execute(rusqlite::params![
                    &txid[..],
                    r.pool,
                    r.index,
                    r.account,
                    r.kind,
                    r.address,
                    i64::try_from(r.value_zat)?,
                    r.memo
                ])?;
            }
        }
        if let Some(own) = own {
            own.commit()?;
        }
        Ok(rows)
    }

    /// Forget what was mined above `height`: our own sends become unmined
    /// again, everything else is fetched again after the rescan. (`rewind`
    /// writes the same rows in its own save.)
    #[cfg(test)]
    pub(crate) fn rewind_history(&mut self, height: u32) -> Result<()> {
        // Heights learned from the node may belong to the abandoned chain.
        self.hist_cache = None;
        let t = self.conn.unchecked_transaction()?;
        rewind_history_rows(&t, height)?;
        t.commit()?;
        Ok(())
    }

    fn hist_height(&self) -> Option<u32> {
        self.conn.query_row("SELECT value FROM meta WHERE key = 'hist_height'", [], |r| r.get(0)).ok()
    }

    /// History entries of `account` in Bitcoin Core's categories (change is
    /// not listed), oldest first.
    pub fn history(&self, account: u32, filter: Filter<'_>) -> Result<Vec<Entry>> {
        self.history_rows(account, filter, None)
    }

    /// `listtransactions`' page: the `count` entries before the newest
    /// `skip`, oldest first, as `history(All)[len-skip-count..len-skip]`,
    /// read with a `LIMIT` instead of the whole history.
    pub fn history_page(&self, account: u32, skip: usize, count: usize) -> Result<Vec<Entry>> {
        self.history_rows(account, Filter::All, Some((skip, count)))
    }

    fn history_rows(&self, account: u32, filter: Filter<'_>, page: Option<(usize, usize)>) -> Result<Vec<Entry>> {
        self.history_rows_by(account, filter, page, self.accounts.len() <= 1)
    }

    /// `only`: the store holds one account, whose pages are read by height. In
    /// a shared store that walk could pass every other account's transactions
    /// to find a small account's few, holding the store's lock: there a page
    /// is picked from the account's own rows.
    fn history_rows_by(
        &self,
        account: u32,
        filter: Filter<'_>,
        page: Option<(usize, usize)>,
        only: bool,
    ) -> Result<Vec<Entry>> {
        // Recent history and pages are read from the transactions by height
        // (CROSS JOIN keeps `txs` the outer loop, on its height index):
        // otherwise every output of the wallet is visited, which on a large
        // wallet holds the store's lock for seconds after each block, and a
        // page far back sorts all that come before it.
        let (cond, extra, join): (&str, Option<rusqlite::types::Value>, &str) = match filter {
            Filter::All if page.is_some() && only => ("1", None, "txs t CROSS JOIN tx_outputs o"),
            Filter::All => ("1", None, "tx_outputs o JOIN txs t"),
            Filter::Since(h) => (
                "(t.height IS NULL OR t.height > ?2)",
                Some(rusqlite::types::Value::Integer(i64::from(h))),
                "txs t CROSS JOIN tx_outputs o",
            ),
            Filter::Txid(id) => {
                ("o.txid = ?2", Some(rusqlite::types::Value::Blob(id.to_vec())), "tx_outputs o JOIN txs t")
            }
        };
        // An unmined transaction is from us (`trusted`) when it is this
        // account's send or spends this account's funds (its send or change
        // rows). Not when its fee is merely known: the fee is the
        // transaction's, known whichever account sharing the store funded it,
        // so another wallet's payment to this one is not ours.
        // Newest first for a page (then reversed), so the database stops
        // after `skip + count` rows. `o.kind` last makes the order total.
        // Without a page every row is read anyway, and sorted below.
        let order = match page {
            None => String::new(),
            Some((skip, count)) => format!(
                "ORDER BY {} DESC, o.pool DESC, o.idx DESC, o.kind = 0 DESC, \
                 o.kind DESC LIMIT {} OFFSET {}",
                // The same order; only the first form is the index's.
                if only { "t.height DESC NULLS FIRST, t.txid" } else { "COALESCE(t.height, 4294967295) DESC, o.txid" },
                i64::try_from(count).unwrap_or(i64::MAX),
                i64::try_from(skip).unwrap_or(i64::MAX)
            ),
        };
        let sql = format!(
            "SELECT o.txid, t.height, t.block_time, t.coinbase, t.expiry, t.fee_zat, o.pool, o.idx, o.kind,
                    o.address, o.value_zat, o.memo, t.block_hash, s.created_unix,
                    CASE WHEN t.height IS NULL THEN s.txid IS NOT NULL OR EXISTS (
                      SELECT 1 FROM tx_outputs x WHERE x.txid = o.txid AND x.account = o.account AND x.kind != {RECEIVE})
                    ELSE 0 END
             FROM {join} ON t.txid = o.txid
             LEFT JOIN sent_txs s ON s.txid = o.txid AND s.account = o.account
             WHERE o.account = ?1 AND o.kind != 2 AND {cond}
             {order}"
        );
        let mut bound = vec![rusqlite::types::Value::Integer(i64::from(account))];
        bound.extend(extra);
        let mut q = self.conn.prepare(&sql)?;
        #[cfg(test)]
        if page.is_some() {
            tests::check_page_plan(&self.conn, &sql, only);
        }
        let rows = q
            .query_map(rusqlite::params_from_iter(bound), |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Option<u32>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, bool>(3)?,
                    r.get::<_, u32>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    (r.get::<_, u8>(6)?, r.get::<_, u32>(7)?, r.get::<_, u8>(8)?),
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, Option<Vec<u8>>>(11)?,
                    (r.get::<_, Option<Vec<u8>>>(12)?, r.get::<_, Option<i64>>(13)?, r.get::<_, bool>(14)?),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // An unmined transaction is expired once its expiry height is behind
        // what is known not to hold it: the height history is complete to
        // (not the node's tip, while a backlog of full transactions is still
        // being fetched it may have been mined above that height).
        let tip = self.hist_height().map_or(0, |h| h.min(self.chain_tip.unwrap_or(h)));
        let mut rows = rows;
        if page.is_some() {
            rows.reverse();
        } else {
            // Unmined last; of one output, its receive after our send.
            rows.sort_unstable_by(|a, b| {
                let key = |h: Option<u32>, (pool, idx, kind): (u8, u32, u8)| {
                    (h.unwrap_or(u32::MAX), pool, idx, kind == 0, kind)
                };
                let (a_key, b_key) = (key(a.1, a.6), key(b.1, b.6));
                a_key.0.cmp(&b_key.0).then_with(|| a.0.cmp(&b.0)).then_with(|| a_key.cmp(&b_key))
            });
        }
        Ok(rows
            .into_iter()
            .map(|(txid, height, time, coinbase, expiry, fee, (pool, vout, kind), address, value, memo, more)| {
                let send = kind == SEND;
                let (block_hash, created, from_me) = more;
                Entry {
                    txid: crate::history::display_hex(&txid),
                    mined_height: height,
                    block_time: time,
                    expired: height.is_none() && expiry != 0 && expiry <= tip,
                    coinbase,
                    category: if send {
                        "send"
                    } else if coinbase {
                        "generate"
                    } else {
                        "receive"
                    },
                    address,
                    amount_zat: if send { -value } else { value },
                    fee_zat: if send { fee.map(|f| -f) } else { None },
                    vout,
                    pool: pool_name(pool),
                    // Like the SDK history, memos are reported on receives
                    // (the send's memo stays in the table).
                    memo: if send { None } else { memo },
                    meta: crate::history::TxMeta {
                        // Only a coinbase's place in its block is known (first).
                        tx_index: (coinbase && height.is_some()).then_some(0),
                        block_hash: height.and(block_hash).map(|h| crate::history::display_hex(&h)),
                        expiry_height: (expiry != 0).then_some(expiry),
                        created,
                        from_me,
                    },
                }
            })
            .collect())
    }

    /// The block hash (display hex) at `height`, if the store knows it.
    #[allow(dead_code)] // for the RPC switch (gettransaction, listsinceblock)
    pub fn block_hash_at(&self, height: u32) -> Result<Option<String>> {
        if let Some((_, h, _)) = self.blocks.iter().find(|b| b.0 == height) {
            return Ok(Some(crate::history::display_hex(h)));
        }
        let h: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT block_hash FROM txs WHERE height = ?1 AND block_hash IS NOT NULL LIMIT 1",
                [height],
                |r| r.get(0),
            )
            .ok();
        Ok(h.map(|h| crate::history::display_hex(&h)))
    }

    /// Drop the raw bytes of mined transactions (`store_raw_txs = "own"`):
    /// our sends keep theirs in `sent_txs` and unmined ones keep theirs; the
    /// rest the node gives back when needed (`gettransaction`'s hex, adding
    /// an account). In batches, each its own SQLite transaction, the WAL
    /// truncated after each, so a large store is freed without a WAL as large.
    /// The file keeps its size (SQLite reuses the freed pages) until it is
    /// vacuumed. The number of transactions freed.
    pub fn free_raw(&mut self) -> Result<usize> {
        if self.raw_all {
            return Ok(0);
        }
        let mut freed = 0;
        // Batches walk the primary key (txid), so each starts where the last
        // ended instead of scanning the table from its start again.
        let mut after: Vec<u8> = vec![];
        loop {
            let batch: Vec<Vec<u8>> = self
                .conn
                .prepare_cached("SELECT txid FROM txs WHERE txid > ?1 ORDER BY txid LIMIT 2000")?
                .query_map([&after], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let Some(last) = batch.last().cloned() else { break };
            let t = self.conn.unchecked_transaction()?;
            {
                let mut q = t.prepare_cached(
                    "UPDATE txs SET raw = x'' WHERE txid = ?1 AND height IS NOT NULL AND length(raw) > 0",
                )?;
                for id in &batch {
                    freed += q.execute([id])?;
                }
            }
            t.commit()?;
            self.checkpoint_if_large(0)?;
            after = last;
        }
        Ok(freed)
    }

    /// Copy the WAL into the database and truncate it when it is larger than
    /// `limit` bytes (with a file). Waits for readers; called under the lock.
    pub(crate) fn checkpoint_if_large(&self, limit: u64) -> Result<()> {
        let Some(path) = self.conn.path().filter(|p| !p.is_empty()) else { return Ok(()) };
        let size = std::fs::metadata(format!("{path}-wal")).map(|m| m.len()).unwrap_or(0);
        if size > limit {
            self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        }
        Ok(())
    }

    /// The raw bytes of a transaction of ours.
    #[allow(dead_code)] // for the RPC switch (gettransaction hex)
    pub fn raw_tx(&self, txid: &[u8]) -> Result<Option<Vec<u8>>> {
        // Kept in `txs` (unmined, or `store_raw_txs = "all"`), else our send's
        // copy; otherwise not kept (the node has it).
        let raw: Option<Option<Vec<u8>>> = self
            .conn
            .query_row(
                "SELECT CASE WHEN length(raw) > 0 THEN raw
                   ELSE (SELECT s.raw FROM sent_txs s WHERE s.txid = txs.txid) END FROM txs WHERE txid = ?1",
                [txid],
                |r| r.get(0),
            )
            .map(Some)
            .or_else(|e| if e == rusqlite::Error::QueryReturnedNoRows { Ok(None) } else { Err(e) })?;
        Ok(raw.flatten().filter(|r| !r.is_empty()))
    }
}

// ---------------------------------------------------------------------------
// Decryption with prepared keys

/// Every account's viewing keys, prepared once for decrypting full
/// transactions. Deriving them (decoding the viewing key, the Orchard
/// incoming viewing key's commitment, the prepared scalars) costs more than
/// decrypting a typical transaction, so the store keeps them until its
/// accounts change.
pub struct TxKeys {
    /// The accounts (id, encoded viewing key) they were derived from.
    of: Vec<(u32, String)>,
    sapling: Vec<SaplingKeys>,
    orchard: Vec<OrchardKeys>,
    /// Each account's viewing key, to derive and recognise its addresses.
    addr: Vec<crate::lean_addr::AddrKeys>,
}

struct SaplingKeys {
    account: u32,
    external: sapling::note_encryption::PreparedIncomingViewingKey,
    internal: sapling::note_encryption::PreparedIncomingViewingKey,
    ovk: sapling::keys::OutgoingViewingKey,
}

/// Orchard keys, also used for Ironwood (same key structure).
struct OrchardKeys {
    account: u32,
    external: orchard::keys::PreparedIncomingViewingKey,
    internal: orchard::keys::PreparedIncomingViewingKey,
    ovk: orchard::keys::OutgoingViewingKey,
    /// The external incoming viewing key, to find an address's diversifier index.
    ivk: orchard::keys::IncomingViewingKey,
}

/// The recipient of a decrypted output, as far as it can be worked out without the store.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum OutAddress {
    Sapling(String),
    /// Its diversifier index under the account's external key (if it is one
    /// of ours), and a Unified Address with just this receiver.
    Orchard {
        index: Option<zip32::DiversifierIndex>,
        alone: Option<String>,
    },
}

/// A shielded output one of our keys decrypted.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Decrypted {
    pub pool: Pool,
    pub index: u32,
    pub account: u32,
    pub tt: TransferType,
    pub value_zat: u64,
    /// The memo, if meaningful.
    pub memo: Option<Vec<u8>>,
    pub address: OutAddress,
}

impl TxKeys {
    pub fn new(network: &Network, accounts: &[crate::lean::AccountRow]) -> Result<Self> {
        use zip32::Scope;
        let mut keys = TxKeys {
            of: accounts.iter().map(|a| (a.id, a.ufvk.clone())).collect(),
            sapling: vec![],
            orchard: vec![],
            addr: vec![],
        };
        for a in accounts {
            let ufvk = UnifiedFullViewingKey::decode(network, &a.ufvk).map_err(|e| anyhow!("account {}: {e}", a.id))?;
            if let Some(d) = ufvk.sapling() {
                keys.sapling.push(SaplingKeys {
                    account: a.id,
                    external: sapling::note_encryption::PreparedIncomingViewingKey::new(&d.to_ivk(Scope::External)),
                    internal: sapling::note_encryption::PreparedIncomingViewingKey::new(&d.to_ivk(Scope::Internal)),
                    ovk: d.fvk().ovk,
                });
            }
            if let Some(f) = ufvk.orchard() {
                let ivk = f.to_ivk(Scope::External);
                keys.orchard.push(OrchardKeys {
                    account: a.id,
                    external: orchard::keys::PreparedIncomingViewingKey::new(&ivk),
                    internal: orchard::keys::PreparedIncomingViewingKey::new(&f.to_ivk(Scope::Internal)),
                    ovk: f.to_ovk(Scope::External),
                    ivk,
                });
            }
            keys.addr.push(crate::lean_addr::AddrKeys::new(a.id, ufvk));
        }
        Ok(keys)
    }

    /// The viewing key of `account`, for its addresses.
    pub(crate) fn addr(&self, account: u32) -> Option<&crate::lean_addr::AddrKeys> {
        self.addr.iter().find(|k| k.account == account)
    }

    /// Whether these keys are still those of `accounts`.
    pub fn matches(&self, accounts: &[crate::lean::AccountRow]) -> bool {
        self.of.len() == accounts.len() && self.of.iter().zip(accounts).all(|((id, k), a)| *id == a.id && *k == a.ufvk)
    }

    /// Every output of `tx` that one of our keys decrypts: with the external
    /// key (received), the internal key (change), else recovered with the
    /// outgoing key (sent). The same rules and order of attempts as the SDK's
    /// `decrypt_transaction`, which derives its keys anew on every call.
    pub(crate) fn decrypt(
        &self,
        network: &Network,
        mined_height: Option<u32>,
        chain_tip: Option<u32>,
        tx: &Transaction,
    ) -> Vec<Decrypted> {
        use zcash_note_encryption::{try_note_decryption, try_output_recovery_with_ovk};
        use zcash_protocol::consensus::{NetworkUpgrade, Parameters};
        // As the SDK: the mined height, else the "mempool height" (tip + 1),
        // else Sapling activation.
        let height = mined_height
            .map(BlockHeight::from_u32)
            .or_else(|| chain_tip.map(|t| BlockHeight::from_u32(t) + 1))
            .or_else(|| network.activation_height(NetworkUpgrade::Sapling))
            .unwrap_or_else(|| BlockHeight::from(0));
        let zip212 = zcash_primitives::transaction::components::sapling::zip212_enforcement(network, height);
        let mut out = vec![];
        if let Some(b) = tx.sapling_bundle() {
            let domain = sapling::note_encryption::SaplingDomain::new(zip212);
            for k in &self.sapling {
                for (index, o) in b.shielded_outputs().iter().enumerate() {
                    let found = try_note_decryption(&domain, &k.external, o)
                        .map(|r| (r, TransferType::Incoming))
                        .or_else(|| {
                            try_note_decryption(&domain, &k.internal, o).map(|r| (r, TransferType::AccountInternal))
                        })
                        .or_else(|| {
                            try_output_recovery_with_ovk(&domain, &k.ovk, o, o.cv(), o.out_ciphertext())
                                .map(|r| (r, TransferType::Outgoing))
                        });
                    if let Some(((note, _, memo), tt)) = found {
                        out.push(Decrypted {
                            pool: Pool::Sapling,
                            index: index as u32,
                            account: k.account,
                            tt,
                            value_zat: note.value().inner(),
                            memo: meaningful_memo(&memo),
                            address: OutAddress::Sapling(Address::Sapling(Box::new(note.recipient())).encode(network)),
                        });
                    }
                }
            }
        }
        if let Some(b) = tx.orchard_bundle() {
            self.decrypt_orchard::<orchard::note_encryption::OrchardVersion>(network, b, Pool::Orchard, &mut out);
        }
        if let Some(b) = tx.ironwood_bundle() {
            self.decrypt_orchard::<orchard::note_encryption::IronwoodVersion>(network, b, Pool::Ironwood, &mut out);
        }
        out
    }

    fn decrypt_orchard<V: orchard::note_encryption::DomainVersion>(
        &self,
        network: &Network,
        bundle: &orchard::bundle::Bundle<orchard::bundle::Authorized, zcash_protocol::value::ZatBalance>,
        pool: Pool,
        out: &mut Vec<Decrypted>,
    ) {
        use orchard::note_encryption::NoteEncryptionDomain;
        use zcash_note_encryption::{try_note_decryption, try_output_recovery_with_ovk};
        for k in &self.orchard {
            for (index, action) in bundle.actions().iter().enumerate() {
                let domain = NoteEncryptionDomain::<V>::for_action(action);
                let found = try_note_decryption(&domain, &k.external, action)
                    .map(|r| (r, TransferType::Incoming))
                    .or_else(|| {
                        try_note_decryption(&domain, &k.internal, action).map(|r| (r, TransferType::AccountInternal))
                    })
                    .or_else(|| {
                        try_output_recovery_with_ovk(
                            &domain,
                            &k.ovk,
                            action,
                            action.cv_net(),
                            &action.encrypted_note().out_ciphertext,
                        )
                        .map(|r| (r, TransferType::Outgoing))
                    });
                if let Some(((note, _, memo), tt)) = found {
                    let a = note.recipient();
                    out.push(Decrypted {
                        pool,
                        index: index as u32,
                        account: k.account,
                        tt,
                        value_zat: note.value().inner(),
                        memo: meaningful_memo(&memo),
                        address: OutAddress::Orchard {
                            index: k.ivk.diversifier_index(&a),
                            alone: UnifiedAddress::from_receivers(Some(a), None, None, None, None)
                                .map(|ua| ua.encode(network)),
                        },
                    });
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The history pass

/// A fetched transaction: raw bytes and where it was mined.
pub(crate) type Fetched = (Vec<u8>, Mined);

/// Where a history pass gets transactions from (the node; a fake in tests).
pub(crate) trait TxSource: Sync {
    /// Transactions touching `addrs` mined in `start..=end`.
    fn address_txids<'a>(
        &'a self,
        addrs: &'a [String],
        start: u32,
        end: u32,
    ) -> futures_util::future::BoxFuture<'a, Result<Vec<Bytes32>>>;
    /// A transaction and where it was mined, if the node has it.
    fn transaction(&self, txid: Bytes32) -> futures_util::future::BoxFuture<'_, Result<Option<Fetched>>>;
    /// Several transactions in one round trip where the source can (one
    /// result per id, in order). The default asks one at a time.
    fn transactions<'a>(
        &'a self,
        txids: &'a [Bytes32],
    ) -> futures_util::future::BoxFuture<'a, Result<Vec<Result<Option<Fetched>>>>> {
        Box::pin(async move {
            let mut out = Vec::with_capacity(txids.len());
            for t in txids {
                out.push(self.transaction(*t).await);
            }
            Ok(out)
        })
    }
    /// The node's tip, to tell whether a long history pass should give way
    /// to a scan of new blocks. `None`: unknown (the pass then gives way at
    /// its time budget).
    fn node_tip(&self) -> futures_util::future::BoxFuture<'_, Result<Option<u32>>> {
        Box::pin(async { Ok(None) })
    }
}

impl TxSource for NodeClient {
    fn address_txids<'a>(
        &'a self,
        addrs: &'a [String],
        start: u32,
        end: u32,
    ) -> futures_util::future::BoxFuture<'a, Result<Vec<Bytes32>>> {
        Box::pin(async move {
            let v = self.call("getaddresstxids", json!([{"addresses": addrs, "start": start, "end": end}])).await?;
            v.as_array()
                .map(|a| a.as_slice())
                .unwrap_or_default()
                .iter()
                .map(|t| {
                    let b = crate::history::internal_bytes(t.as_str().unwrap_or_default())
                        .ok_or_else(|| anyhow!("getaddresstxids returned a bad txid"))?;
                    arr(&b)
                })
                .collect()
        })
    }

    fn node_tip(&self) -> futures_util::future::BoxFuture<'_, Result<Option<u32>>> {
        Box::pin(async move { Ok(Some(self.tip().await?)) })
    }

    fn transaction(&self, txid: Bytes32) -> futures_util::future::BoxFuture<'_, Result<Option<Fetched>>> {
        Box::pin(async move {
            let r = self.call("getrawtransaction", json!([crate::history::display_hex(&txid), 1])).await;
            fetched_from(r)
        })
    }

    fn transactions<'a>(
        &'a self,
        txids: &'a [Bytes32],
    ) -> futures_util::future::BoxFuture<'a, Result<Vec<Result<Option<Fetched>>>>> {
        Box::pin(async move {
            let calls: Vec<(&str, serde_json::Value)> =
                txids.iter().map(|t| ("getrawtransaction", json!([crate::history::display_hex(t), 1]))).collect();
            Ok(self.call_many(&calls).await?.into_iter().map(fetched_from).collect())
        })
    }
}

/// A verbose `getrawtransaction` reply as raw bytes and where it was mined.
/// A transaction the node no longer has (dropped from the mempool, or on a
/// replaced chain) is missing (`None`), not an error: an error fails the
/// whole sync pass and backs the scanner off, while a missing transaction is
/// left for a later pass.
fn fetched_from(r: Result<serde_json::Value>) -> Result<Option<Fetched>> {
    let v = match r {
        Err(e) if crate::node_rpc::is_tx_not_found(&e) => return Ok(None),
        r => r?,
    };
    let Some(hex) = v["hex"].as_str() else { return Ok(None) };
    let mined = Mined {
        height: v["height"].as_u64().filter(|h| *h > 0).map(|h| h as u32),
        block_hash: v["blockhash"].as_str().and_then(crate::history::internal_bytes).map(|b| arr(&b)).transpose()?,
        block_time: v["blocktime"].as_i64(),
    };
    Ok(Some((crate::node_rpc::decode_hex(hex.as_bytes())?, mined)))
}

/// Fetch `ids` from `source` in order: [`crate::tune::hist_fetch_batch`] per
/// request, [`crate::tune::hist_fetch_inflight`] requests at once. A
/// transaction whose batched fetch failed (or a whole batch that failed) is
/// fetched again on its own with [`fetch_one`]'s retries, so a batch fails no
/// more often than single calls did. `None` ids are skipped in the request and
/// stand for an already known result, passed through as `Some(known)`.
fn fetch_stream<'a>(
    source: &'a dyn TxSource,
    ids: Vec<(Bytes32, Option<Fetched>)>,
) -> impl futures_util::Stream<Item = Result<(Bytes32, Option<Fetched>)>> + 'a {
    let batch = crate::tune::hist_fetch_batch();
    let mut groups: Vec<Vec<(Bytes32, Option<Fetched>)>> = Vec::new();
    let mut iter = ids.into_iter().peekable();
    while iter.peek().is_some() {
        groups.push(iter.by_ref().take(batch).collect());
    }
    futures_util::stream::iter(groups)
        .map(move |group| async move {
            let want: Vec<Bytes32> = group.iter().filter(|(_, k)| k.is_none()).map(|(t, _)| *t).collect();
            let mut got = if want.len() > 1 {
                match source.transactions(&want).await {
                    Ok(v) if v.len() == want.len() => v.into_iter().map(Some).collect(),
                    Ok(_) | Err(_) => (0..want.len()).map(|_| None).collect::<Vec<_>>(),
                }
            } else {
                (0..want.len()).map(|_| None).collect()
            }
            .into_iter();
            let mut out = Vec::with_capacity(group.len());
            for (t, known) in group {
                if known.is_some() {
                    out.push(Ok((t, known)));
                    continue;
                }
                let r = match got.next().flatten() {
                    Some(Ok(f)) => Ok(f),
                    Some(Err(_)) | None => fetch_one(source, t).await,
                };
                out.push(r.map(|f| (t, f)));
            }
            futures_util::stream::iter(out)
        })
        .buffered(crate::tune::hist_fetch_inflight())
        .flatten()
}

/// Transactions of unknown height looked at per batch (between checks of
/// the pass's time).
const LOOK_BATCH: usize = 2_000;

/// Raw bytes of transactions of unknown height kept from the first look at
/// them (beyond this they are fetched again in order).
const KEEP_UNKNOWN_BYTES: usize = 64 << 20;

/// Attempts per transaction before a node error fails the pass.
const FETCH_ATTEMPTS: usize = 3;

/// Sizes of a history pass (smaller in tests, to cross chunk boundaries).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Transactions per chunk (a chunk is extended to the end of its last
    /// block, so a block is never split).
    pub chunk: usize,
    /// Raw bytes of transactions of unknown height kept from the first look.
    pub keep_unknown: usize,
    /// Transactions one pass fetches at most (whole blocks: a pass ends at
    /// the end of a block); the rest is left to the next pass.
    pub pass_txs: usize,
    /// Time after which a pass gives way to a scan of new blocks, at the end
    /// of a chunk, if the node has one (checked then, every few seconds).
    pub pass_time: std::time::Duration,
    /// Time after which a pass gives way however it is (the sync's other work:
    /// mempool, sends, events).
    pub pass_max: std::time::Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            chunk: crate::tune::enhance_chunk(),
            keep_unknown: if crate::tune::low_memory() { KEEP_UNKNOWN_BYTES / 4 } else { KEEP_UNKNOWN_BYTES },
            pass_txs: crate::tune::hist_pass_txs(),
            // Tests that want a time limit set one: on a slow, busy test machine
            // the default would cut passes the tests expect whole.
            pass_time: if cfg!(test) {
                std::time::Duration::from_secs(3600)
            } else {
                std::time::Duration::from_secs(crate::tune::hist_pass_secs() as u64)
            },
            pass_max: if cfg!(test) {
                std::time::Duration::from_secs(3600)
            } else {
                std::time::Duration::from_secs(crate::tune::hist_pass_max_secs() as u64)
            },
        }
    }
}

/// A transaction from `source`, asking again after a failure.
async fn fetch_one(source: &dyn TxSource, txid: Bytes32) -> Result<Option<Fetched>> {
    let mut attempt = 1;
    loop {
        match source.transaction(txid).await {
            Err(e) if attempt < FETCH_ATTEMPTS => {
                tracing::debug!("fetching {}: {e:#}; retrying", crate::history::display_hex(&txid));
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100 * attempt as u64)).await;
            }
            r => return r,
        }
    }
}

#[derive(Debug, Default)]
pub struct EnhanceStats {
    pub fetched: usize,
    pub stored: usize,
    /// Chunks applied, and the longest time one held the store.
    pub chunks: usize,
    pub max_hold_ms: u128,
    /// Stopped early because the scanned chain changed under it (a reorg
    /// rewound the store); the next pass finishes.
    pub stopped: bool,
    /// Transactions left for later passes: the pass reached its budget
    /// ([`Limits::pass_txs`], [`Limits::pass_time`]) and history is complete
    /// only up to [`Self::complete_to`]. Zero once a pass reaches the scanned
    /// height.
    pub remaining: usize,
    /// The height history is complete to after this pass (`hist_height`), if
    /// the pass marked it.
    pub complete_to: Option<u32>,
    /// The pass moved `hist_height` up: the progress a backlog is judged by.
    pub advanced: bool,
    /// Transactions of ours the node did not return (asked for again on
    /// later passes).
    pub unfetchable: usize,
    /// The lowest of them, (height, txid), when it holds history back:
    /// history is complete only below it until the node returns it.
    pub stuck_at: Option<(u32, Bytes32)>,
    /// Where the pass's time went.
    pub steps: Steps,
}

/// Time spent by a history pass, per step, in milliseconds.
#[derive(Debug, Default, Clone, Copy)]
pub struct Steps {
    /// Rounds of planning in the pass (one, unless the address index was
    /// read in parts).
    pub rounds: usize,
    /// Planning: the plan under the lock and the stored txids.
    pub plan_ms: u128,
    /// `getaddresstxids` (the node's address index).
    pub index_ms: u128,
    /// Fetching transactions of unknown height to learn it.
    pub lookup_ms: u128,
    /// Waiting for fetched transactions (the node), beyond what overlapped
    /// with decrypting and applying.
    pub fetch_wait_ms: u128,
    /// Parsing and decrypting.
    pub decrypt_ms: u128,
    /// Applying under the store's lock (and waiting for it).
    pub apply_ms: u128,
    pub total_ms: u128,
}

impl Steps {
    fn add(&mut self, o: &Steps) {
        self.rounds += o.rounds;
        self.plan_ms += o.plan_ms;
        self.index_ms += o.index_ms;
        self.lookup_ms += o.lookup_ms;
        self.fetch_wait_ms += o.fetch_wait_ms;
        self.decrypt_ms += o.decrypt_ms;
        self.apply_ms += o.apply_ms;
    }
}

impl std::fmt::Display for Steps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ms in {} round(s): planning {} ms, address index {} ms, height lookups {} ms, waiting for the node \
             {} ms, decrypting {} ms, applying {} ms",
            self.total_ms,
            self.rounds,
            self.plan_ms,
            self.index_ms,
            self.lookup_ms,
            self.fetch_wait_ms,
            self.decrypt_ms,
            self.apply_ms
        )
    }
}

/// What history passes learned from the node's address index, kept in the
/// store's memory between passes (and rounds of one pass): the address
/// index is asked only about blocks scanned since, and the heights of
/// transactions looked up once are not looked up again. Dropped on a rewind
/// (heights may be the abandoned chain's) or reload, and unused when the
/// addresses asked about change or history was lowered below it.
#[derive(Clone, Debug, Default)]
pub struct HistCache {
    /// A digest of the addresses asked about.
    addrs: u64,
    /// The heights asked about, `start..=to`.
    start: u32,
    to: u32,
    /// What the node listed, in its order (not yet stored).
    listed: Vec<Bytes32>,
    /// Heights learned by fetching (not yet stored).
    heights: HashMap<Bytes32, u32>,
}

fn digest(addrs: &[String]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    addrs.hash(&mut h);
    h.finish()
}

/// What a history pass fetches, decided under the store's lock (cheap: the
/// expensive lookups run on a separate read connection without the lock).
pub struct EnhancePlan {
    scanned: u32,
    /// The block the pass is for: chunks are applied only while it is still
    /// in the store.
    tip_hash: Vec<u8>,
    chain_tip: Option<u32>,
    /// Transparent addresses and the first height to ask the node about.
    query: Option<(Vec<String>, u32)>,
    /// Transparent addresses derived after earlier passes (`hist_pending`):
    /// their history below `query`'s start is asked for too, from the
    /// birthday, so a deposit to one of them that was spent before this
    /// store saw it (a restore whose gap is bridged only by spent deposits)
    /// is found and the gap extends past it. Cleared when a pass completes.
    backfill: Vec<String>,
    /// The earliest account birthday (where a backfill starts).
    birthday: u32,
    /// The transactions behind our notes, spends and UTXOs, with their
    /// heights (those already stored are dropped without the lock).
    candidates: Vec<(Bytes32, u32)>,
    /// The store's file, read again without the lock.
    path: Option<String>,
    keys: std::sync::Arc<TxKeys>,
    /// `hist_height` when planned: the pass marks itself done only if it is
    /// unchanged (adding an account lowers it to have its history fetched).
    hist_before: Option<u32>,
    /// The store's [`HistCache`] when planned.
    cache: Option<HistCache>,
}

pub fn enhance_plan(store: &Store, network: &Network) -> Result<Option<EnhancePlan>> {
    let Some((scanned, tip_hash)) = store.tip_block() else { return Ok(None) };
    // Transparent activity since the last pass, including spent deposits.
    let start =
        store.hist_height().map_or_else(|| store.accounts.iter().map(|a| a.birthday).min().unwrap_or(1), |h| h + 1);
    let backfill: Vec<String> = store
        .conn
        .prepare("SELECT address FROM taddrs WHERE hist_pending = 1")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let backfill_due = store.hist_height().is_some() && !backfill.is_empty();
    // Our Bonsai addresses are asked about like transparent ones.
    let query =
        ((start <= scanned || backfill_due) && !(store.taddrs.is_empty() && store.pq_keys.is_empty())).then(|| {
            let addrs =
                store.taddrs.iter().map(|a| a.encoded.clone()).chain(store.pq_keys.iter().map(|k| k.address.clone()));
            (addrs.collect(), start)
        });
    Ok(Some(EnhancePlan {
        scanned,
        tip_hash,
        chain_tip: store.chain_tip,
        query,
        backfill,
        birthday: store.accounts.iter().map(|a| a.birthday).min().unwrap_or(1).max(1),
        candidates: candidates(store),
        path: store.conn.path().filter(|p| !p.is_empty()).map(str::to_string),
        keys: store.tx_keys(network)?,
        hist_before: store.hist_height(),
        cache: store.hist_cache.clone(),
    }))
}

/// The transactions behind our notes and spends (and UTXOs), with the
/// heights they were mined at. A plain copy: cheap under the lock.
fn candidates(store: &Store) -> Vec<(Bytes32, u32)> {
    let mut out = Vec::with_capacity(store.notes.len() * 2 + store.utxos.len());
    for n in &store.notes {
        out.push((n.txid, n.height));
        if let Some((h, t)) = n.spent {
            out.push((t, h));
        }
    }
    out.extend(store.utxos.iter().map(|u| (u.txid, u.height)));
    out
}

/// Transactions stored as mined (read from the height index alone, which
/// holds every txid: the table rows, raw bytes included, are not touched).
pub(crate) fn mined_txids(conn: &rusqlite::Connection) -> Result<HashSet<Bytes32>> {
    conn.prepare("SELECT txid FROM txs WHERE height IS NOT NULL")?
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|r| arr(&r?))
        .collect()
}

/// The store a history pass writes to: held by the caller, or shared and
/// locked only to apply each chunk.
pub(crate) enum Target<'a> {
    #[cfg(test)]
    Held(&'a mut Store),
    Shared(&'a crate::lean::SharedStore),
}

impl Target<'_> {
    /// Run `f` on the store, off the async runtime when the store is shared.
    async fn with<R: Send + 'static>(&mut self, f: impl FnOnce(&mut Store) -> R + Send + 'static) -> Result<R> {
        match self {
            #[cfg(test)]
            Target::Held(s) => Ok(f(s)),
            Target::Shared(shared) => {
                let mut guard = (*shared).clone().lock_owned().await;
                Ok(tokio::task::spawn_blocking(move || f(&mut guard)).await?)
            }
        }
    }
}

/// Run `f` on the saved store: on a read connection of its own when it has
/// a file (no lock needed), else under the lock.
async fn read_saved<R: Send + 'static>(
    target: &mut Target<'_>,
    path: Option<String>,
    f: impl FnOnce(&rusqlite::Connection) -> Result<R> + Send + 'static,
) -> Result<R> {
    match path {
        Some(p) => {
            tokio::task::spawn_blocking(move || {
                let c = rusqlite::Connection::open_with_flags(
                    p,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                c.pragma_update(None, "temp_store", "MEMORY")?;
                f(&c)
            })
            .await?
        }
        None => target.with(move |s| f(&s.conn)).await?,
    }
}

/// What a pass fetches: its transactions in the order they are applied
/// (oldest first, so a spend finds the output it spends), the ones already
/// fetched, the height they complete history to, and the backlog.
struct Ordered {
    txs: Vec<(u32, Bytes32)>,
    kept: HashMap<Bytes32, Fetched>,
    /// Every transaction of ours at or below this height is in `txs` (or
    /// stored already): the pass completes history to it.
    end: u32,
    /// Transactions not stored yet when the pass was planned, this pass's
    /// and later ones'.
    backlog: usize,
    /// A transaction of our addresses the node lists but gave no mined copy
    /// of, so its height is unknown: history cannot be complete above the
    /// first height asked about.
    unplaced: Option<(u32, Bytes32)>,
    /// The address index's answers and learned heights, for the store.
    cache: Option<HistCache>,
    /// Transactions placed by a height learned from a fetched copy (now or
    /// on an earlier pass), not by the scan.
    looked_up: HashSet<Bytes32>,
}

/// The transactions of the pass, at most about [`Limits::pass_txs`] of them
/// (whole blocks).
///
/// Those behind our notes, spends and UTXOs have known heights. Those of our
/// transparent addresses have their heights learned by fetching them: past
/// the budget, only the first ones the node lists are looked at (nodes list
/// them in chain order), the pass ends at the highest height seen, and the
/// node is asked again for exactly that range, so whatever it holds there is
/// in this pass whatever order it answered in. The rest waits for the next
/// pass, which asks from where this one ended.
async fn order(
    source: &dyn TxSource,
    target: &mut Target<'_>,
    plan: &EnhancePlan,
    cached: Option<HistCache>,
    limits: Limits,
    started: std::time::Instant,
    steps: &mut Steps,
) -> Result<Ordered> {
    let t = std::time::Instant::now();
    let mined = read_saved(target, plan.path.clone(), mined_txids).await?;
    let mut known: HashMap<Bytes32, u32> = HashMap::new();
    for &(t, h) in &plan.candidates {
        if !mined.contains(&t) {
            let e = known.entry(t).or_insert(h);
            *e = (*e).min(h);
        }
    }
    steps.plan_ms += t.elapsed().as_millis();
    let budget = limits.pass_txs.max(1);
    let mut end = plan.scanned;
    let mut learned: HashMap<Bytes32, u32> = HashMap::new();
    let mut kept: HashMap<Bytes32, Fetched> = HashMap::new();
    let mut kept_bytes = 0;
    let mut unplaced: Option<Bytes32> = None;
    let mut lookup_ms = 0;
    // Fetch `ids` to learn their heights, keeping the bytes while they fit.
    let mut look = async |ids: Vec<Bytes32>, learned: &mut HashMap<Bytes32, u32>| -> Result<()> {
        let t = std::time::Instant::now();
        let mut looked = std::pin::pin!(fetch_stream(source, ids.into_iter().map(|t| (t, None)).collect()));
        while let Some(r) = looked.next().await {
            let (t, f) = r?;
            let Some((raw, mined)) = f.filter(|(_, m)| m.height.is_some()) else {
                unplaced.get_or_insert(t);
                continue;
            };
            let Some(h) = mined.height else { continue };
            learned.insert(t, h);
            if kept_bytes + raw.len() <= limits.keep_unknown {
                kept_bytes += raw.len();
                kept.insert(t, (raw, mined));
            }
        }
        lookup_ms += t.elapsed().as_millis();
        Ok(())
    };
    let mut unknown_count = 0;
    let mut cache = None;
    if let Some((addrs, start)) = &plan.query {
        // What the address index said before (this pass's earlier rounds, or
        // earlier passes), if it was asked about the same addresses from at
        // or below `start`: then it is asked only about blocks since.
        let d = digest(addrs);
        let (mut listed, mut heights, from, since) = match cached {
            Some(c) if c.addrs == d && c.start <= *start && c.to <= plan.scanned => {
                (c.listed, c.heights, c.to + 1, c.start)
            }
            _ => (vec![], HashMap::new(), *start, *start),
        };
        if from <= plan.scanned {
            let t = std::time::Instant::now();
            listed.extend(source.address_txids(addrs, from, plan.scanned).await?);
            steps.index_ms += t.elapsed().as_millis();
        }
        // Addresses new since the last pass: their history below `start` too.
        if plan.hist_before.is_some() && !plan.backfill.is_empty() {
            let birthday = plan.birthday;
            let end = (*start).min(plan.scanned + 1).saturating_sub(1);
            if birthday <= end {
                let t = std::time::Instant::now();
                listed.extend(source.address_txids(&plan.backfill, birthday, end).await?);
                steps.index_ms += t.elapsed().as_millis();
            }
        }
        let mut seen = HashSet::new();
        listed.retain(|t| !mined.contains(t) && seen.insert(*t));
        heights.retain(|t, _| seen.contains(t));
        listed.shrink_to_fit();
        heights.shrink_to_fit();
        let unknown: Vec<Bytes32> = listed.iter().filter(|t| !known.contains_key(*t)).copied().collect();
        unknown_count = unknown.len();
        // Heights already learned are not looked up again.
        learned.extend(unknown.iter().filter_map(|t| heights.get(t).map(|h| (*t, *h))));
        let to_look: Vec<Bytes32> = unknown.iter().filter(|t| !learned.contains_key(*t)).copied().collect();
        // Looked at in batches, in the node's order, up to the budget or half
        // the pass's time (the rest is for fetching and applying).
        let mut looked = 0;
        while looked < to_look.len() {
            let to = (looked + LOOK_BATCH).min(to_look.len()).min(budget.max(looked + 1));
            look(to_look[looked..to].to_vec(), &mut learned).await?;
            looked = to;
            if looked >= budget || started.elapsed() >= limits.pass_time / 2 {
                break;
            }
        }
        if looked < to_look.len() {
            let rest = to_look[looked..].to_vec();
            match learned.values().max().copied() {
                Some(top) => {
                    end = top.min(plan.scanned);
                    let t = std::time::Instant::now();
                    let window: Vec<Bytes32> = source
                        .address_txids(addrs, *start, top)
                        .await?
                        .into_iter()
                        .filter(|t| !learned.contains_key(t) && !known.contains_key(t) && !mined.contains(t))
                        .collect::<HashSet<_>>()
                        .into_iter()
                        .collect();
                    steps.index_ms += t.elapsed().as_millis();
                    look(window, &mut learned).await?;
                }
                // None of them is mined: look at all, as a pass without a budget.
                None => look(rest, &mut learned).await?,
            }
        }
        heights.extend(learned.iter().map(|(t, h)| (*t, *h)));
        cache = Some(HistCache { addrs: d, start: since, to: plan.scanned, listed, heights });
    }
    steps.lookup_ms += lookup_ms;
    drop(mined);
    let backlog = known.len() + unknown_count;
    let mut ordered: Vec<(u32, Bytes32)> =
        known.into_iter().chain(learned).filter(|&(_, h)| h <= end).map(|(t, h)| (h, t)).collect();
    ordered.sort_unstable();
    // Transactions at or below the height history is already complete to
    // are ones an earlier pass could not get from the node: asked again
    // every pass (as before passes had a budget), but outside the budget, so
    // that however many there are, the pass still moves on above them.
    let done = plan.hist_before.unwrap_or(0);
    let retried = ordered.partition_point(|&(h, _)| h <= done);
    if ordered.len() - retried > budget {
        // Whole blocks: up to the end of the block of the last one in budget.
        end = ordered[retried + budget - 1].0;
        ordered.retain(|&(h, _)| h <= end);
    }
    let end = end.min(plan.scanned);
    kept.retain(|_, (_, m)| m.height.is_some_and(|h| h <= end));
    let unplaced = unplaced.zip(plan.query.as_ref()).map(|(t, (_, start))| (*start, t));
    let looked_up = cache.as_ref().map(|c| c.heights.keys().copied().collect()).unwrap_or_default();
    Ok(Ordered { txs: ordered, kept, end, backlog, unplaced, cache, looked_up })
}

/// Fetch, decrypt and store the full transactions behind our notes, spends
/// and transparent addresses up to the scanned height.
///
/// In chunks of [`crate::tune::enhance_chunk`] transactions, oldest first:
/// the next chunk is fetched while one is decrypted (in parallel, without the
/// store) and then applied in one SQLite transaction under the store's lock,
/// so readers wait at most one chunk. A chunk applied is final: after a crash
/// the next pass fetches only what is not stored yet; the pass is marked done
/// (`hist_height`) only after its last chunk.
pub(crate) async fn enhance_with(source: &dyn TxSource, network: Network, target: Target<'_>) -> Result<EnhanceStats> {
    enhance_limited(source, network, target, Limits::default()).await
}

pub(crate) async fn enhance_limited(
    source: &dyn TxSource,
    network: Network,
    mut target: Target<'_>,
    limits: Limits,
) -> Result<EnhanceStats> {
    let started = std::time::Instant::now();
    let mut gate = Gate::default();
    let mut total = EnhanceStats::default();
    // Rounds of planning, while a round ends short of the scanned height
    // (the address index read in parts) and the pass need not give way.
    loop {
        let r = round(source, network, &mut target, limits, started, &mut gate).await?;
        total.fetched += r.fetched;
        total.stored += r.stored;
        total.chunks += r.chunks;
        total.max_hold_ms = total.max_hold_ms.max(r.max_hold_ms);
        total.unfetchable += r.unfetchable;
        total.advanced |= r.advanced;
        total.steps.add(&r.steps);
        (total.stopped, total.remaining, total.complete_to, total.stuck_at) =
            (r.stopped, r.remaining, r.complete_to, r.stuck_at);
        let more = r.remaining > 0 && r.advanced && !r.stopped && r.stuck_at.is_none() && !r.gave_way;
        if !more || !gate.quiet(source, limits, started, r.scanned).await {
            break;
        }
    }
    total.steps.total_ms = started.elapsed().as_millis();
    Ok(total)
}

/// Whether a long history pass should give way to the sync's scan: after
/// [`Limits::pass_time`] if the node has a block past what was scanned (or
/// cannot tell), and after [`Limits::pass_max`] in any case. The node is
/// asked at most every [`Gate::EVERY`].
#[derive(Default)]
struct Gate {
    asked: Option<(std::time::Instant, bool)>,
}

impl Gate {
    const EVERY: std::time::Duration = std::time::Duration::from_secs(1);

    async fn give_way(
        &mut self,
        source: &dyn TxSource,
        limits: Limits,
        started: std::time::Instant,
        scanned: u32,
    ) -> bool {
        let spent = started.elapsed();
        if spent < limits.pass_time {
            return false;
        }
        if spent >= limits.pass_max {
            return true;
        }
        !self.no_new_block(source, scanned).await
    }

    /// Whether another round may follow in the same pass: within
    /// [`Limits::pass_max`] and the node says it has no block past
    /// `scanned` (unknown: no).
    async fn quiet(
        &mut self,
        source: &dyn TxSource,
        limits: Limits,
        started: std::time::Instant,
        scanned: u32,
    ) -> bool {
        started.elapsed() < limits.pass_max && self.no_new_block(source, scanned).await
    }

    async fn no_new_block(&mut self, source: &dyn TxSource, scanned: u32) -> bool {
        if let Some((at, answer)) = self.asked
            && at.elapsed() < Self::EVERY
        {
            return answer;
        }
        let answer = matches!(source.node_tip().await, Ok(Some(tip)) if tip <= scanned);
        self.asked = Some((std::time::Instant::now(), answer));
        answer
    }
}

/// The WAL size above which a history chunk checkpoints and truncates it.
const WAL_LIMIT: u64 = 64 << 20;

/// Checkpoints a store's WAL every [`Checkpointer::EVERY`] from a connection
/// and thread of its own (passive: it never waits for the writer), until
/// dropped.
struct Checkpointer {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Checkpointer {
    const EVERY: std::time::Duration = std::time::Duration::from_millis(500);

    fn start(path: String) -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        std::thread::spawn(move || {
            let Ok(conn) = rusqlite::Connection::open(&path) else { return };
            while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(Self::EVERY);
                if let Err(e) = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE)") {
                    tracing::debug!("history checkpoint: {e}");
                }
            }
        });
        Checkpointer { stop }
    }
}

impl Drop for Checkpointer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// One round's stats, and whether it stopped early to give way.
struct Round {
    fetched: usize,
    stored: usize,
    chunks: usize,
    max_hold_ms: u128,
    stopped: bool,
    remaining: usize,
    complete_to: Option<u32>,
    advanced: bool,
    unfetchable: usize,
    stuck_at: Option<(u32, Bytes32)>,
    steps: Steps,
    gave_way: bool,
    scanned: u32,
}

/// A round of a history pass: plan, order, then fetch (continuously, up to
/// [`fetch_stream`], in order), decrypt and apply chunk by chunk,
/// and mark history complete as far as it got.
async fn round(
    source: &dyn TxSource,
    network: Network,
    target: &mut Target<'_>,
    limits: Limits,
    started: std::time::Instant,
    gate: &mut Gate,
) -> Result<Round> {
    let mut steps = Steps { rounds: 1, ..Default::default() };
    let t = std::time::Instant::now();
    let Some(plan) = target.with(move |s| enhance_plan(s, &network)).await?? else {
        return Ok(Round {
            fetched: 0,
            stored: 0,
            chunks: 0,
            max_hold_ms: 0,
            stopped: false,
            remaining: 0,
            complete_to: None,
            advanced: false,
            unfetchable: 0,
            stuck_at: None,
            steps,
            gave_way: false,
            scanned: 0,
        });
    };
    steps.plan_ms += t.elapsed().as_millis();
    let mut plan = plan;
    let cached = plan.cache.take();
    let plan = std::sync::Arc::new(plan);
    let Ordered { txs: ordered, mut kept, end, backlog, unplaced, cache, looked_up } =
        order(source, target, &plan, cached, limits, started, &mut steps).await?;
    if let Some(cache) = cache {
        let p = plan.clone();
        target
            .with(move |s| {
                if still_on(s, &p) {
                    s.hist_cache = Some(cache);
                }
            })
            .await?;
    }
    let height_of: HashMap<Bytes32, u32> = ordered.iter().map(|&(h, t)| (t, h)).collect();
    // The lowest transaction of ours the node gave no (mined) copy of:
    // history is never marked complete at or above it, so when it comes it is
    // stored above the checkpoints (`listsinceblock`, the event cursor).
    // Already below `hist_height` (an older build passed it): it cannot hold
    // a checkpoint back any more, and is only reported.
    let mut lowest_missing: Option<(u32, Bytes32)> = unplaced;
    // A transaction whose fetched copy is mined at another height than the
    // one it was placed by (learned earlier; the node's chain moved above
    // what was scanned): history is not marked complete at or past the
    // lower of the two this round, and the cache takes the new height.
    let mut moved: Vec<(Bytes32, u32)> = vec![];
    let mut lowest_moved: Option<u32> = None;
    let mut r = Round {
        fetched: ordered.len(),
        stored: 0,
        chunks: 0,
        max_hold_ms: 0,
        stopped: false,
        remaining: 0,
        complete_to: None,
        advanced: false,
        unfetchable: 0,
        stuck_at: None,
        steps: Steps::default(),
        gave_way: false,
        scanned: plan.scanned,
    };
    let mut keys = plan.keys.clone();
    // Every transaction of the round is fetched by one stream, in order,
    // [`fetch_stream`], a few chunks ahead of the one being
    // decrypted and applied: the node is kept busy across chunk edges.
    // The store's WAL is copied into the database by a checkpointer of its
    // own while the round writes, not by the chunk commits under the lock
    // (whose cost would grow with the database); see `apply_chunk`. It
    // stops when the round ends, however it ends.
    let _checkpointer = plan.path.clone().map(Checkpointer::start);
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<(Bytes32, Option<Fetched>)>>(limits.chunk.max(1) * 2);
    let ids: Vec<(Bytes32, Option<Fetched>)> = ordered.iter().map(|(_, t)| (*t, kept.remove(t))).collect();
    drop(kept);
    // Each stage owns its ends of the channels as locals, so they close as
    // soon as it returns (whatever the reason), and the others stop.
    let producer = async move {
        let tx = tx;
        let mut fetched = std::pin::pin!(fetch_stream(source, ids));
        while let Some(item) = fetched.next().await {
            if tx.send(item).await.is_err() {
                break;
            }
        }
    };
    // Chunks are decrypted (off the runtime, without the store) while the
    // one before is applied under the store's lock: fetching, decrypting and
    // applying overlap.
    struct Decrypted {
        to: u32,
        upto: usize,
        ids: Vec<Bytes32>,
        prepared: Vec<Prepared>,
        missing: usize,
    }
    let (dtx, drx) = tokio::sync::mpsc::channel::<Result<Decrypted>>(1);
    let ranges = chunk_ranges(&ordered, limits.chunk);
    let last = ranges.len();
    let mut wait_ms = 0;
    let mut decrypt_ms = 0;
    let decrypter = async {
        let (mut rx, dtx) = (rx, dtx);
        let (keys, plan) = (plan.keys.clone(), plan.clone());
        for range in ranges {
            let (to, upto) = (ordered[range.end - 1].0, range.end);
            let wait = std::time::Instant::now();
            let mut got: Vec<(Bytes32, Fetched)> = Vec::with_capacity(range.len());
            let mut ids = Vec::with_capacity(range.len());
            let mut missing = 0;
            for _ in range {
                let e = match rx.recv().await {
                    Some(Ok((t, f))) => {
                        ids.push(t);
                        match f {
                            Some(f) => got.push((t, f)),
                            None => missing += 1,
                        }
                        continue;
                    }
                    Some(Err(e)) => e,
                    None => anyhow!("history fetch ended early"),
                };
                let _ = dtx.send(Err(e)).await;
                return;
            }
            wait_ms += wait.elapsed().as_millis();
            let (scanned, k, p) = (plan.scanned, keys.clone(), plan.clone());
            let t = std::time::Instant::now();
            let (prepared, wrong) =
                match tokio::task::spawn_blocking(move || prepare(&network, &k, p.chain_tip, scanned, got))
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|r| r)
                {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = dtx.send(Err(e)).await;
                        return;
                    }
                };
            decrypt_ms += t.elapsed().as_millis();
            if wrong > 0 {
                tracing::warn!(
                    "the node answered {wrong} request(s) for a transaction with another one; treated as not returned"
                );
            }
            if dtx.send(Ok(Decrypted { to, upto, ids, prepared, missing })).await.is_err() {
                return;
            }
        }
        // The producer stops at its next send.
        drop(rx);
    };
    let applier = async {
        let mut drx = drx;
        // Where history is complete to, and how many of the round's are applied.
        let mut done = (end, ordered.len());
        let mut n = 0;
        while let Some(chunk) = drx.recv().await {
            let Decrypted { to, upto, ids, prepared, missing } = chunk?;
            n += 1;
            r.unfetchable += missing;
            let have: HashSet<Bytes32> = prepared.iter().map(|p| *p.tx.txid().as_ref()).collect();
            for p in &prepared {
                let t = *p.tx.txid().as_ref();
                let Some(&placed) = height_of.get(&t) else { continue };
                let now = p.mined.height.unwrap_or(0);
                if now != placed && looked_up.contains(&t) {
                    moved.push((t, now));
                    let low = placed.min(now);
                    lowest_moved = Some(lowest_moved.map_or(low, |l| l.min(low)));
                }
            }
            let (k, p) = (keys.clone(), plan.clone());
            let t = std::time::Instant::now();
            let outcome = target.with(move |s| apply_chunk(s, &network, &p, &k, prepared)).await??;
            steps.apply_ms += t.elapsed().as_millis();
            // Not returned, or not as mined at or below the scanned height.
            for t in ids.iter().filter(|t| !have.contains(*t)) {
                let Some(&h) = height_of.get(t) else { continue };
                if lowest_missing.is_none_or(|(l, _)| h < l) {
                    lowest_missing = Some((h, *t));
                }
            }
            let Some(outcome) = outcome else {
                r.stopped = true;
                return Ok::<_, anyhow::Error>(None);
            };
            r.stored += outcome.stored;
            r.chunks += 1;
            r.max_hold_ms = r.max_hold_ms.max(outcome.hold_ms);
            keys = outcome.keys;
            if n < last && gate.give_way(source, limits, started, plan.scanned).await {
                // History is complete to the end of this chunk; the sync scans.
                done = (to, upto);
                r.gave_way = true;
                break;
            }
        }
        // The decrypter (and through it the producer) stops at its next send.
        drop(drx);
        Ok(Some(done))
    };
    let ((), (), done) = futures_util::future::join3(producer, decrypter, applier).await;
    steps.fetch_wait_ms += wait_ms;
    steps.decrypt_ms += decrypt_ms;
    r.steps = steps;
    if !moved.is_empty() {
        tracing::debug!(
            "{} transaction(s) mined at another height than looked up before; looked at again",
            moved.len()
        );
        target
            .with(move |s| {
                if let Some(c) = s.hist_cache.as_mut() {
                    c.heights.extend(moved);
                }
            })
            .await?;
    }
    let Some((mut to, applied)) = done? else {
        r.remaining = backlog;
        return Ok(r);
    };
    if let Some(h) = lowest_moved {
        to = to.min(h.saturating_sub(1));
    }
    if let Some((h, t)) = lowest_missing {
        let txid = crate::history::display_hex(&t);
        if plan.hist_before.is_some_and(|done| h <= done) {
            tracing::warn!(
                "the node gave no mined copy of the wallet's transaction {txid} at height {h}, below the height \
                 history was already complete to; asked for again on later passes"
            );
        } else {
            to = to.min(h.saturating_sub(1));
            r.stuck_at = Some((h, t));
            tracing::warn!(
                "the node gave no mined copy of the wallet's transaction {txid} at height {h}: history stays \
                 complete only below it (listsinceblock and events wait) until the node returns it; asked for \
                 again every pass"
            );
        }
    }
    let p = plan.clone();
    // Backfilled addresses are done once the whole pass is, with nothing the
    // node failed to return (a missing transaction below the height history
    // was complete to is otherwise not asked for again).
    let all = to >= plan.scanned && lowest_missing.is_none();
    let marked = target
        .with(move |s| {
            let m = finish_pass(s, &p, to)?;
            if all && m.is_some() {
                s.clear_hist_pending(&p.backfill)?;
            }
            Ok::<_, anyhow::Error>(m)
        })
        .await??;
    r.stopped = marked.is_none();
    r.complete_to = marked;
    r.advanced = marked.is_some_and(|m| plan.hist_before.is_none_or(|h| m > h));
    // Short of the scanned height there is always something left (a
    // transaction the node has not returned counts, applied or not).
    r.remaining = if marked.is_some_and(|m| m >= plan.scanned) { 0 } else { backlog.saturating_sub(applied).max(1) };
    if r.remaining == 0 {
        // The backlog is done: what the address index said is not needed
        // (the next pass asks it about new blocks), so it is not kept and
        // copied under the lock every pass.
        target.with(|s| s.hist_cache = None).await?;
    }
    Ok(r)
}

impl Store {
    /// History of `addrs` is asked for from the birthday by now.
    fn clear_hist_pending(&self, addrs: &[String]) -> Result<()> {
        let mut q = self.conn.prepare_cached("UPDATE taddrs SET hist_pending = 0 WHERE address = ?1")?;
        for a in addrs {
            q.execute([a])?;
        }
        Ok(())
    }
}

/// Mark the pass done up to `to` (`hist_height`, never lowered), unless the
/// store left the planned chain, something moved `hist_height` meanwhile, or
/// the accounts changed (an account added between chunks wants its
/// transparent history fetched from its birthday, and this pass did not ask
/// about its addresses): then the next pass does it. The height marked.
fn finish_pass(s: &Store, plan: &EnhancePlan, to: u32) -> Result<Option<u32>> {
    if !still_on(s, plan) || s.hist_height() != plan.hist_before || !plan.keys.matches(&s.accounts) {
        return Ok(None);
    }
    let to = plan.hist_before.map_or(to, |h| h.max(to));
    if plan.hist_before == Some(to) {
        return Ok(Some(to));
    }
    s.conn.execute(
        "INSERT INTO meta(key, value) VALUES ('hist_height', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [to],
    )?;
    Ok(Some(to))
}

/// Split `ordered` (by height) into ranges of about `chunk` transactions,
/// never splitting a block: transactions of one block are ordered together
/// (a spender after its parent, which is only known once both are fetched).
/// A block with thousands of our transactions is therefore one large chunk;
/// that is rare, and bounded by the block size.
fn chunk_ranges(ordered: &[(u32, Bytes32)], chunk: usize) -> Vec<std::ops::Range<usize>> {
    let mut out = vec![];
    let mut start = 0;
    while start < ordered.len() {
        let mut end = (start + chunk.max(1)).min(ordered.len());
        while end < ordered.len() && ordered[end].0 == ordered[end - 1].0 {
            end += 1;
        }
        out.push(start..end);
        start = end;
    }
    out
}

/// Order transactions so that within a block a transaction comes after the
/// ones whose transparent outputs it spends (a TEX hop and its payment can
/// share a block), else as given. Heights must already be sorted.
fn parents_first(txs: Vec<Prepared>) -> Vec<Prepared> {
    let mut out = Vec::with_capacity(txs.len());
    let mut rest = txs.into_iter().peekable();
    while let Some(first) = rest.next() {
        let mut block = vec![first];
        while rest.peek().is_some_and(|p| p.mined.height == block[0].mined.height) {
            block.extend(rest.next());
        }
        if block.len() == 1 {
            out.extend(block);
            continue;
        }
        let ids: HashMap<Bytes32, usize> = block.iter().enumerate().map(|(i, p)| (*p.tx.txid().as_ref(), i)).collect();
        // Parents within the block of each transaction.
        let parents: Vec<Vec<usize>> = block
            .iter()
            .map(|p| {
                let mut v: Vec<usize> =
                    p.tx.transparent_bundle()
                        .map(|b| b.vin.iter().filter_map(|i| ids.get(i.prevout().hash()).copied()).collect())
                        .unwrap_or_default();
                v.sort_unstable();
                v.dedup();
                v
            })
            .collect();
        let mut placed = vec![false; block.len()];
        let mut order = Vec::with_capacity(block.len());
        while order.len() < block.len() {
            // The first transaction (in the given order) whose parents are
            // placed; a cycle (impossible on chain) falls back to the given order.
            let next = (0..block.len())
                .find(|&i| !placed[i] && parents[i].iter().all(|&j| placed[j] || j == i))
                .or_else(|| (0..block.len()).find(|&i| !placed[i]))
                .expect("an unplaced transaction");
            placed[next] = true;
            order.push(next);
        }
        let mut slots: Vec<Option<Prepared>> = block.into_iter().map(Some).collect();
        out.extend(order.into_iter().filter_map(|i| slots[i].take()));
    }
    out
}

/// A transaction parsed and decrypted, ready to apply.
pub(crate) struct Prepared {
    tx: Transaction,
    raw: Vec<u8>,
    mined: Mined,
    outs: Vec<Decrypted>,
}

/// Parse and decrypt a chunk in parallel. Only transactions mined up to what
/// was scanned are kept (a later one is handled after the scan that reaches
/// it), oldest first.
fn prepare(
    network: &Network,
    keys: &TxKeys,
    chain_tip: Option<u32>,
    scanned: u32,
    fetched: Vec<(Bytes32, Fetched)>,
) -> Result<(Vec<Prepared>, usize)> {
    use rayon::prelude::*;
    let parsed: Vec<Option<Prepared>> = fetched
        .into_par_iter()
        .filter(|(_, (_, m))| m.height.is_some_and(|h| h <= scanned))
        .map(|(asked, (raw, mined))| {
            let branch = BranchId::for_height(network, BlockHeight::from_u32(mined.height.unwrap_or(scanned)));
            let tx = Transaction::read(&raw[..], branch)?;
            // A copy of another transaction than the one asked for (a node
            // answering wrong) is not used: the one asked for counts as not
            // returned, and history holds below it.
            if *tx.txid().as_ref() != asked {
                return Ok(None);
            }
            let outs = keys.decrypt(network, mined.height, chain_tip, &tx);
            Ok(Some(Prepared { tx, raw, mined, outs }))
        })
        .collect::<Result<_>>()?;
    let wrong = parsed.iter().filter(|p| p.is_none()).count();
    let mut out: Vec<Prepared> = parsed.into_iter().flatten().collect();
    out.sort_by_key(|p| (p.mined.height, *p.tx.txid().as_ref()));
    Ok((parents_first(out), wrong))
}

/// Whether the store is still on the chain the pass was planned for.
fn still_on(s: &Store, plan: &EnhancePlan) -> bool {
    s.blocks.iter().any(|b| b.0 == plan.scanned && b.1 == plan.tip_hash)
}

struct ChunkOutcome {
    stored: usize,
    hold_ms: u128,
    /// The keys later chunks use (new ones if the accounts changed).
    keys: std::sync::Arc<TxKeys>,
}

/// Apply a decrypted chunk under the store's lock, in one SQLite
/// transaction. `None` if the store left the planned chain (a reorg rewound
/// it): nothing is applied and the pass stops.
fn apply_chunk(
    s: &mut Store,
    network: &Network,
    plan: &EnhancePlan,
    used: &std::sync::Arc<TxKeys>,
    mut chunk: Vec<Prepared>,
) -> Result<Option<ChunkOutcome>> {
    let t = std::time::Instant::now();
    if !still_on(s, plan) {
        return Ok(None);
    }
    let keys = s.tx_keys(network)?;
    if !std::sync::Arc::ptr_eq(&keys, used) {
        // Accounts were added or removed since the chunk was decrypted: do it
        // again with the current keys (rare; under the lock).
        for p in &mut chunk {
            p.outs = keys.decrypt(network, p.mined.height, plan.chain_tip, &p.tx);
        }
    }
    let stored = chunk.len();
    // The round's checkpointer copies the WAL meanwhile (with a file);
    // automatic checkpoints are off only for this commit, and back on
    // whatever happens in it, a panic included.
    let file = s.conn.path().is_some_and(|p| !p.is_empty());
    if file {
        s.conn.execute_batch("PRAGMA wal_autocheckpoint = 0")?;
    }
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        s.in_transaction(|s| {
            chunk
                .into_iter()
                .try_for_each(|p| s.apply_decrypted(network, &p.tx, &p.raw, &p.mined, &[], p.outs).map(drop))
        })
    }));
    if file && let Err(e) = s.conn.execute_batch("PRAGMA wal_autocheckpoint = 1000") {
        tracing::error!("restoring the store's automatic checkpoints failed: {e}");
    }
    match r {
        Ok(r) => r?,
        Err(panic) => std::panic::resume_unwind(panic),
    }
    // Should the checkpointer fall behind (readers in the way), the WAL is
    // copied and truncated here once it passes `WAL_LIMIT`: it stays small,
    // and so does the checkpoint the next scan's commit runs.
    if file {
        s.checkpoint_if_large(WAL_LIMIT)?;
    }
    Ok(Some(ChunkOutcome { stored, hold_ms: t.elapsed().as_millis(), keys }))
}

/// A history pass on a shared store: the lock is taken to plan and to apply
/// each chunk, never while the node is asked or transactions are decrypted.
pub async fn enhance_shared(
    client: &NodeClient,
    network: Network,
    shared: &crate::lean::SharedStore,
) -> Result<EnhanceStats> {
    enhance_with(client, network, Target::Shared(shared)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (pool, index, kind, address, value, memo)
    type Out<'a> = (u8, u32, u8, &'a str, i64, Option<&'a [u8]>);

    fn put(s: &Store, txid: u8, height: Option<u32>, coinbase: bool, fee: Option<i64>, outs: &[Out<'_>]) {
        s.conn
            .execute(
                "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![vec![txid; 32], height, height.map(|_| vec![txid; 32]), height.map(|h| 1_700_000_000 + h as i64), coinbase, fee, 1_040, vec![txid]],
            )
            .unwrap();
        for (pool, idx, kind, addr, value, memo) in outs {
            s.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7)",
                    rusqlite::params![vec![txid; 32], pool, idx, kind, addr, value, memo.map(|m| m.to_vec())],
                )
                .unwrap();
        }
    }

    /// Received amounts while the wallet catches up: confirmations from the
    /// scanned height, and an unmined payment drops out once the scan passed
    /// its expiry (0.6.2 review).
    #[test]
    fn received_counts_from_the_scanned_height_and_expires_by_the_node() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        put(&s, 1, Some(900), false, None, &[(4, 0, RECEIVE, "utest1deposit", 300_000, None)]);
        put(&s, 2, None, false, None, &[(4, 0, RECEIVE, "utest1deposit", 5_000, None)]); // expiry 1,040
        s.blocks.push_back((1_000, vec![0; 32], [0; 3]));
        let forms = vec!["utest1deposit".to_string()];
        s.chain_tip = Some(1_030);
        let r = s.received_at(0, &forms, 0).unwrap();
        assert_eq!(r.iter().map(|x| x.confirmations).collect::<Vec<_>>(), vec![101, 0], "101 scanned, not 131");
        s.chain_tip = Some(1_050);
        let r = s.received_at(0, &forms, 0).unwrap();
        assert_eq!(r.len(), 2, "the node passed 1,040, but it may be mined in a block not scanned yet");
        s.blocks.push_back((1_040, vec![0; 32], [0; 3]));
        assert_eq!(s.received_at(0, &forms, 0).unwrap().len(), 1, "scanned past 1,040 without it: expired");
    }

    /// Regression (mainnet run 2026-12-07): a payment to one of our own
    /// shielded addresses was recorded as change, so history showed only the
    /// send (history no longer summed to the balance) and hid its memo.
    #[test]
    fn outputs_are_classified_by_key_and_funder() {
        use TransferType::*;
        assert_eq!(classify(AccountInternal, Some(0), 0), (CHANGE, false), "change");
        assert_eq!(classify(Incoming, Some(0), 0), (RECEIVE, true), "to our own external address");
        assert_eq!(classify(Incoming, None, 0), (RECEIVE, false), "a deposit");
        assert_eq!(classify(Incoming, Some(1), 0), (RECEIVE, false), "from another account in the store");
        assert_eq!(classify(Outgoing, Some(0), 0), (SEND, false), "to someone else");
        assert_eq!(classify(AccountInternal, None, 0), (RECEIVE, false), "our internal key, funded elsewhere");
    }

    /// Regression (testnet, 2026-12-07): five shielding transactions
    /// showed no history row, so their 105,000 zat of fees were missing and
    /// history summed to more than the balance.
    #[test]
    fn a_transaction_of_only_change_still_shows_its_fee() {
        let change =
            OutRow { pool: 4, index: 0, account: 0, kind: CHANGE, address: None, value_zat: 180_000, memo: None };
        let row = fee_only_send(std::slice::from_ref(&change), Some(0)).expect("a fee row");
        assert_eq!((row.kind, row.value_zat, row.account, row.pool), (SEND, 0, 0, 4));
        let send = OutRow { kind: SEND, index: 1, value_zat: 5_000, ..change.clone() };
        assert!(fee_only_send(&[change.clone(), send], Some(0)).is_none(), "a send already carries the fee");
        assert!(fee_only_send(std::slice::from_ref(&change), None).is_none(), "not funded by us");
    }

    /// `history_page` is exactly the slice `listtransactions` took of the
    /// whole history (0.6.1), for every skip and count.
    fn pages_match_the_full_history(s: &Store, account: u32) {
        let all = s.history(account, Filter::All).unwrap();
        for skip in 0..=all.len() + 1 {
            for count in 0..=all.len() + 1 {
                let end = all.len().saturating_sub(skip);
                let want = &all[end.saturating_sub(count)..end];
                assert_eq!(s.history_page(account, skip, count).unwrap(), want, "skip {skip} count {count}");
                for only in [true, false] {
                    let page = s.history_rows_by(account, Filter::All, Some((skip, count)), only).unwrap();
                    assert_eq!(page, want, "skip {skip} count {count} only {only}");
                }
            }
        }
    }

    /// A page far back must not sort the history before it (0.6.5 wrote 327 MB
    /// to a temporary file for ten entries): the height index gives the
    /// order, and only the outputs of one transaction are sorted.
    /// In a shared store the page comes from the account's own rows.
    pub(super) fn check_page_plan(c: &rusqlite::Connection, sql: &str, only: bool) {
        let mut q = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let n = q.parameter_count();
        let plan: Vec<String> = q
            .query_map(rusqlite::params_from_iter(vec![0; n]), |r| r.get(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(plan.iter().any(|p| p.contains("txs_height")), only, "{plan:?}");
        assert!(!only || !plan.iter().any(|p| p == "USE TEMP B-TREE FOR ORDER BY"), "{plan:?}");
    }

    /// The history's order is the one 0.6.5 had SQLite make, with several
    /// transactions in a block, unmined ones, and outputs both sent and
    /// received.
    #[test]
    fn history_keeps_its_order_and_pages_follow_it() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        for (i, height) in
            [Some(950), Some(900), None, Some(950), Some(900), None, Some(1), Some(950)].iter().enumerate()
        {
            let i = i as u8;
            let outs = [
                (4, 1, SEND, "utest1a", 10 + i64::from(i), None),
                (4, 1, RECEIVE, "utest1a", 10 + i64::from(i), None),
                (0, 7, RECEIVE, "tmB", 100, None),
                (4, 0, CHANGE, "utest1c", 5, None),
                (3, 2, SEND, "utest1d", 6, None),
            ];
            put(&s, 200 - i * 3, *height, false, None, &outs[..5 - usize::from(i % 3)]);
        }
        let old: Vec<(String, u32, i64)> = s
            .conn
            .prepare(
                "SELECT o.txid, o.idx, CASE o.kind WHEN 1 THEN -o.value_zat ELSE o.value_zat END
                 FROM tx_outputs o JOIN txs t ON t.txid = o.txid WHERE o.kind != 2
                 ORDER BY COALESCE(t.height, 4294967295), o.txid, o.pool, o.idx, o.kind = 0, o.kind",
            )
            .unwrap()
            .query_map([], |r| Ok((crate::history::display_hex(&r.get::<_, Vec<u8>>(0)?), r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let all = s.history(0, Filter::All).unwrap();
        assert!(all.len() > 20);
        assert_eq!(all.into_iter().map(|e| (e.txid, e.vout, e.amount_zat)).collect::<Vec<_>>(), old);
        pages_match_the_full_history(&s, 0);
        // A small account sharing the store gets its own rows, both ways.
        s.conn
            .execute("UPDATE tx_outputs SET account = 1 WHERE txid IN (?1, ?2)", [vec![200u8; 32], vec![194; 32]])
            .unwrap();
        assert_eq!(s.history(1, Filter::All).unwrap().len(), 7); // 4 and 3, change left out
        pages_match_the_full_history(&s, 0);
        pages_match_the_full_history(&s, 1);
    }

    #[test]
    fn memos_are_trimmed_and_empty_ones_dropped() {
        let mut empty = vec![0xF6];
        empty.extend([0u8; 511]);
        assert_eq!(meaningful_memo(&empty), None);
        assert_eq!(meaningful_memo(&[0u8; 512]), None);
        let mut text = b"invoice 42".to_vec();
        text.extend([0u8; 502]);
        assert_eq!(meaningful_memo(&text), Some(b"invoice 42".to_vec()));
    }

    #[test]
    fn history_lists_receives_and_sends_but_not_change_and_rewinds() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.chain_tip = Some(1_050);
        // History complete to the tip: an unmined transaction past its expiry is expired.
        s.conn.execute("INSERT INTO meta(key, value) VALUES ('hist_height', 1050)", []).unwrap();
        put(&s, 1, Some(900), false, None, &[(4, 0, RECEIVE, "utest1deposit", 300_000, Some(b"hello"))]);
        put(&s, 2, Some(990), true, None, &[(0, 0, RECEIVE, "tmMiner", 625_000, None)]);
        // Our send: one payment, one change output.
        put(
            &s,
            3,
            Some(1_000),
            false,
            Some(10_000),
            &[(0, 0, SEND, "tmPayee", 50_000, None), (0, 1, CHANGE, "tmChange", 140_000, None)],
        );
        // Our unmined send, past its expiry.
        put(&s, 4, None, false, Some(10_000), &[(4, 1, SEND, "utest1payee", 7_000, Some(b"thanks"))]);
        assert_eq!(s.raw_tx(&[4; 32]).unwrap(), Some(vec![4]));
        s.conn.execute("INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1040, 10000, 0, 0)", [vec![3u8; 32]]).unwrap();

        let h = s.history(0, Filter::All).unwrap();
        let cats: Vec<(&str, i64, Option<i64>)> = h.iter().map(|e| (e.category, e.amount_zat, e.fee_zat)).collect();
        assert_eq!(
            cats,
            vec![
                ("receive", 300_000, None),
                ("generate", 625_000, None),
                ("send", -50_000, Some(-10_000)),
                ("send", -7_000, Some(-10_000))
            ]
        );
        assert_eq!(h[0].memo.as_deref(), Some(&b"hello"[..]));
        assert_eq!((h[0].pool, h[1].pool), ("ironwood", "transparent"));
        assert!(h[3].expired && !h[2].expired);
        assert_eq!(h[3].memo, None, "send memos are not reported");
        assert_eq!(s.history(0, Filter::Since(995)).unwrap().len(), 2);
        assert_eq!(s.history(0, Filter::Txid(&[1; 32])).unwrap().len(), 1);
        assert_eq!(s.history(1, Filter::All).unwrap().len(), 0, "other accounts see nothing");
        pages_match_the_full_history(&s, 0);
        assert!(s.history_page(1, 0, 10).unwrap().is_empty());
        assert_eq!(s.block_hash_at(990).unwrap(), Some(crate::history::display_hex(&[2; 32])));
        assert_eq!(s.raw_tx(&[3; 32]).unwrap(), Some(vec![3]));

        // A reorg at 995: our send mined above it becomes unmined; the two
        // receives below it stay.
        s.rewind_history(995).unwrap();
        let h = s.history(0, Filter::All).unwrap();
        let ids: Vec<(String, Option<u32>)> = h.iter().map(|e| (e.txid[..2].to_string(), e.mined_height)).collect();
        assert_eq!(
            ids,
            vec![("01".into(), Some(900)), ("02".into(), Some(990)), ("03".into(), None), ("04".into(), None)]
        );
        // Two unmined transactions tie on height: the txid orders them.
        pages_match_the_full_history(&s, 0);
        assert_eq!(s.hist_height(), Some(995));
        // A received transaction mined above the fork is forgotten until refetched.
        put(&s, 5, Some(1_001), false, None, &[(3, 0, RECEIVE, "utest1x", 1, None)]);
        s.rewind_history(995).unwrap();
        assert!(s.history(0, Filter::Txid(&[5; 32])).unwrap().is_empty());
    }

    /// Transactions with several listed rows (a batch, a payment to
    /// ourselves listed as both send and receive, the same index in two
    /// pools), mined in one block or not at all: every page boundary may
    /// fall inside one, so the page's tie-breakers must be the listing's.
    #[test]
    fn pages_split_transactions_with_many_rows_like_the_full_history() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.chain_tip = Some(1_050);
        for (txid, height) in [(1, Some(900)), (2, Some(900)), (3, None), (4, None)] {
            put(
                &s,
                txid,
                height,
                false,
                Some(10_000),
                &[
                    (4, 0, SEND, "utest1self", 5_000, None),
                    (4, 0, RECEIVE, "utest1self", 5_000, None),
                    (4, 1, SEND, "utest1payee", 6_000, None),
                    (4, 2, CHANGE, "utest1change", 9_000, None),
                    (0, 0, SEND, "tmPayee", 7_000, None),
                    (0, 1, RECEIVE, "tmSelf", 8_000, None),
                    (0, 1, SEND, "tmSelf", 8_000, None),
                ],
            );
        }
        let all = s.history(0, Filter::All).unwrap();
        assert_eq!(all.len(), 24, "six listed rows each");
        assert_eq!(all[0].txid, all[5].txid);
        pages_match_the_full_history(&s, 0);
    }

    /// History entries carry what the store knows of their transaction:
    /// block hash, expiry, creation time of our sends, whether we funded an
    /// unmined one, and a coinbase's place in its block.
    #[test]
    fn history_carries_transaction_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        put(&s, 1, Some(900), false, None, &[(4, 0, RECEIVE, "utest1deposit", 300_000, None)]);
        put(&s, 2, Some(990), true, None, &[(0, 0, RECEIVE, "tmMiner", 625_000, None)]);
        // Our unmined sends: one recorded at broadcast, one known by its change.
        put(&s, 3, None, false, None, &[(0, 0, SEND, "tmPayee", 50_000, None)]);
        s.conn.execute("INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1040, 10000, 0, 1700000500)", [vec![3u8; 32]]).unwrap();
        put(&s, 4, None, false, None, &[(4, 0, RECEIVE, "utest1self", 1, None), (4, 1, CHANGE, "", 2, None)]);
        // Someone else's unmined payment to us.
        put(&s, 5, None, false, None, &[(4, 0, RECEIVE, "utest1deposit", 9, None)]);
        let h = s.history(0, Filter::All).unwrap();
        let meta = |id: u8| h.iter().find(|e| e.txid == format!("{id:02x}").repeat(32)).unwrap().meta.clone();
        assert_eq!(
            meta(1),
            crate::history::TxMeta {
                tx_index: None,
                block_hash: Some(crate::history::display_hex(&[1; 32])),
                expiry_height: Some(1_040),
                created: None,
                from_me: false,
            }
        );
        assert_eq!(meta(2).tx_index, Some(0), "a coinbase is first in its block");
        assert_eq!((meta(3).created, meta(3).from_me, meta(3).block_hash), (Some(1_700_000_500), true, None));
        assert!(meta(4).from_me, "funded by us: it has change");
        assert!(!meta(5).from_me);
    }

    /// Regression (0.6.1 review): two wallets share one node store. Wallet
    /// B's (account 1) unmined payment to wallet A (account 0) has a known
    /// fee, since B's funds are in the store; it is still not from A, so A's
    /// `listtransactions` does not mark it trusted.
    #[test]
    fn another_accounts_unmined_payment_is_not_from_us() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        put(&s, 6, None, false, Some(10_000), &[(4, 0, RECEIVE, "utest1a", 30_000, None)]);
        s.conn
            .execute(
                "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat) VALUES (?1, 4, 0, 1, ?2, 'utest1a', 30000)",
                rusqlite::params![vec![6u8; 32], SEND],
            )
            .unwrap();
        s.conn.execute("INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1040, 10000, 1, 0)", [vec![6u8; 32]]).unwrap();
        let a = s.history(0, Filter::All).unwrap();
        assert_eq!(a.len(), 1);
        assert!(!a[0].meta.from_me, "B's payment is not A's");
        let b = s.history(1, Filter::All).unwrap();
        assert!(b[0].meta.from_me, "B's own send");
    }

    // -----------------------------------------------------------------------
    // Prepared keys and the chunked history pass

    use crate::lean::big::{self, FIRST, FakeNode, NET};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// `n` payout transactions of the synthetic account at heights FIRST..,
    /// and a store whose notes point at them (so a history pass fetches them).
    fn history_setup(dir: &tempfile::TempDir, n: usize) -> (Store, FakeNode) {
        let mut served = HashMap::new();
        for (i, (tx, raw)) in big::payouts(n).into_iter().enumerate() {
            let mined =
                Mined { height: Some(FIRST + i as u32), block_hash: Some([1; 32]), block_time: Some(1_700_000_000) };
            served.insert(*tx.txid().as_ref(), (raw, mined));
        }
        let node = FakeNode { txs: served, addr: vec![], served: AtomicUsize::new(0), fail_after: None };
        (history_store(dir, &node), node)
    }

    /// A store whose notes point at `node`'s transactions.
    fn history_store(dir: &tempfile::TempDir, node: &FakeNode) -> Store {
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.add_account(big::account_row()).unwrap();
        let n = node.txs.len();
        let shape = big::Shape { notes: n as u64, unspent_every: 1, txs: n as u64 + 1, raw_len: 0 };
        let mut txs: Vec<(Bytes32, u32)> = node.txs.iter().map(|(t, (_, m))| (*t, m.height.unwrap())).collect();
        txs.sort_by_key(|t| t.1);
        for (i, (txid, height)) in txs.into_iter().enumerate() {
            let mut note = big::note(i as u64, &shape);
            (note.txid, note.height, note.spent, note.path) = (txid, height, None, None);
            s.notes.push(note);
        }
        s.by_nf = s.notes.iter().enumerate().map(|(i, n)| ((n.pool, n.nf), i)).collect();
        let tip = FIRST + n as u32 + 10;
        s.blocks.push_back((tip, vec![9; 32], [0; 3]));
        s.chain_tip = Some(tip);
        s.persist().unwrap();
        s
    }

    /// The history rows (and the pass marker) a store holds.
    fn history_rows(s: &Store) -> (Vec<String>, Option<u32>) {
        let rows = s
            .conn
            .prepare(
                "SELECT hex(o.txid) || ':' || t.height || ':' || o.pool || ':' || o.idx || ':' || o.account || ':' || o.kind
                   || ':' || IFNULL(o.address, '') || ':' || o.value_zat || ':' || IFNULL(hex(o.memo), '')
                 FROM tx_outputs o JOIN txs t ON t.txid = o.txid ORDER BY 1",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        (rows, s.hist_height())
    }

    /// (index, account, transfer type, value, memo, recipient)
    type Seen = (u32, u32, String, u64, Option<Vec<u8>>, orchard::Address);

    #[test]
    fn prepared_keys_decrypt_like_the_sdk() {
        use orchard::keys::{FullViewingKey, Scope};
        use zcash_keys::keys::UnifiedSpendingKey;
        let accounts: Vec<(u32, UnifiedSpendingKey)> = (0..2u32)
            .map(|i| {
                (i, UnifiedSpendingKey::from_seed(&NET, &[7u8; 32], zip32::AccountId::try_from(i).unwrap()).unwrap())
            })
            .collect();
        let rows: Vec<crate::lean::AccountRow> = accounts
            .iter()
            .map(|(id, usk)| crate::lean::AccountRow {
                id: *id,
                ufvk: usk.to_unified_full_viewing_key().encode(&NET).unwrap(),
                ..big::account_row()
            })
            .collect();
        let keys = TxKeys::new(&NET, &rows).unwrap();
        let ufvks: HashMap<u32, UnifiedFullViewingKey> =
            accounts.iter().map(|(id, usk)| (*id, usk.to_unified_full_viewing_key())).collect();
        let fvk = |i: usize| FullViewingKey::from(accounts[i].1.orchard());
        let stranger = FullViewingKey::from(
            UnifiedSpendingKey::from_seed(&NET, &[3u8; 32], zip32::AccountId::ZERO).unwrap().orchard(),
        );
        let txs = [
            // Account 0 pays a stranger and itself (change), account 1 receives.
            big::ironwood_tx(&[
                (Some(fvk(0).to_ovk(Scope::External)), stranger.address_at(5u32, Scope::External), 1_000),
                (Some(fvk(0).to_ovk(Scope::External)), fvk(0).address_at(0u32, Scope::Internal), 2_000),
                (None, fvk(1).address_at(7u32, Scope::External), 3_000),
            ]),
            // Nothing of ours.
            big::ironwood_tx(&[(None, stranger.address_at(1u32, Scope::External), 4_000)]),
        ];
        for (tx, _) in &txs {
            for (height, tip) in [(Some(FIRST), None), (None, Some(FIRST)), (None, None)] {
                let sdk = zcash_client_backend::decrypt_transaction(
                    &NET,
                    height.map(BlockHeight::from_u32),
                    tip.map(BlockHeight::from_u32),
                    tx,
                    &ufvks,
                );
                let mut want: Vec<Seen> = sdk
                    .ironwood_outputs()
                    .iter()
                    .map(|o| {
                        let memo = meaningful_memo(o.memo().as_array());
                        (
                            o.index() as u32,
                            *o.account(),
                            format!("{:?}", o.transfer_type()),
                            o.note().0.value().inner(),
                            memo,
                            o.note().0.recipient(),
                        )
                    })
                    .collect();
                assert!(sdk.sapling_outputs().is_empty() && sdk.orchard_outputs().is_empty());
                let mut got: Vec<_> = keys
                    .decrypt(&NET, height, tip, tx)
                    .into_iter()
                    .map(|d| {
                        assert_eq!(d.pool, Pool::Ironwood);
                        let OutAddress::Orchard { index, alone } = d.address else {
                            panic!("an orchard-family address")
                        };
                        let ua = alone.unwrap();
                        let recipient = match zcash_keys::address::Address::decode(&NET, &ua) {
                            Some(zcash_keys::address::Address::Unified(u)) => *u.orchard().unwrap(),
                            other => panic!("{other:?}"),
                        };
                        // Our own receivers carry their diversifier index.
                        let ours = keys.orchard.iter().find(|k| k.account == d.account).unwrap();
                        assert_eq!(index, ours.ivk.diversifier_index(&recipient));
                        (d.index, d.account, format!("{:?}", d.tt), d.value_zat, d.memo, recipient)
                    })
                    .collect();
                want.sort_by_key(|w| (w.0, w.1));
                got.sort_by_key(|w| (w.0, w.1));
                assert_eq!(got, want);
            }
        }
        assert_eq!(keys.decrypt(&NET, Some(FIRST), None, &txs[0].0).len(), 3);
    }

    /// A store rebuilt from the birthday (restore, or a store that had to be
    /// rescanned) does not know which addresses were handed out. One that was
    /// paid is found by the scan and never handed out again; the sequence
    /// continues after it.
    #[test]
    fn a_paid_address_the_store_did_not_hand_out_is_not_handed_out_again() {
        use crate::parity_rpc::{MINER_INDEX, SHIELDED_FLOOR};
        use orchard::keys::{FullViewingKey, Scope};
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.add_account(big::account_row()).unwrap();
        s.chain_tip = Some(FIRST + 10);
        let fvk = FullViewingKey::from(big::usk().orchard());
        let first = s.new_shielded_ua(&NET, 0).unwrap();
        assert_eq!(s.max_ua_index(0).unwrap(), Some(SHIELDED_FLOOR));
        // Paid at index 2^32 + 3 (handed out before the rebuild), and change
        // and a miner-range receive, which must not move the sequence.
        let paid = SHIELDED_FLOOR + 3;
        let at = |j: u128| zip32::DiversifierIndex::try_from(j).unwrap();
        let (tx, raw) = big::ironwood_tx(&[
            (None, fvk.address_at(at(paid), Scope::External), 5_000),
            (None, fvk.address_at(0u32, Scope::Internal), 1_000),
            (None, fvk.address_at(at(MINER_INDEX + 1), Scope::External), 2_000),
        ]);
        s.apply_tx(&NET, &tx, &raw, &Mined { height: Some(FIRST + 1), ..Default::default() }, &[]).unwrap();
        let next: Vec<String> = (0..3).map(|_| s.new_shielded_ua(&NET, 0).unwrap()).collect();
        // Only the index is reserved; the string handed out there is unknown.
        assert_eq!(s.handed_out_ua(0, &at(paid)).unwrap(), None);
        let paid_ua =
            UnifiedAddress::from_receivers(Some(fvk.address_at(at(paid), Scope::External)), None, None, None, None)
                .unwrap()
                .encode(&NET);
        assert!(!next.contains(&paid_ua) && !next.contains(&first), "{next:?}");
        assert!(s.max_ua_index_in(0, SHIELDED_FLOOR..MINER_INDEX).unwrap().unwrap() > paid);
        assert!(s.max_ua_index_in(0, SHIELDED_FLOOR..MINER_INDEX).unwrap().unwrap() < paid + 50);
        // The receive is listed at that address.
        let rows: Vec<Option<String>> = s
            .conn
            .prepare("SELECT address FROM tx_outputs WHERE kind = 0 AND value_zat = 5000")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(rows, vec![Some(paid_ua)]);
    }

    /// The paid index is reserved, not attributed: a later request for that
    /// exact index (`z_getaddressforaccount` with it) records the address
    /// really handed out there, which for an older address can carry a
    /// Sapling receiver too, and receives at it are listed under that one.
    #[test]
    fn a_paid_index_keeps_the_address_handed_out_there() {
        use crate::parity_rpc::SHIELDED_FLOOR;
        use orchard::keys::{FullViewingKey, Scope};
        let at = |j: u128| zip32::DiversifierIndex::try_from(j).unwrap();
        let req = zcash_keys::keys::UnifiedAddressRequest::SHIELDED;
        // An index where the pre-NU8 shielded UA carries a Sapling receiver too.
        let ufvk = UnifiedFullViewingKey::decode(&NET, &big::account_row().ufvk).unwrap();
        let paid = (SHIELDED_FLOOR..SHIELDED_FLOOR + 64)
            .find(|&j| ufvk.address(at(j), req).ok().is_some_and(|ua| ua.sapling().is_some()))
            .expect("a Sapling-valid index");
        // The original store handed it out before NU8.
        let d0 = tempfile::tempdir().unwrap();
        let mut orig = Store::open(&d0.path().join("lean.sqlite")).unwrap();
        orig.add_account(big::account_row()).unwrap();
        orig.chain_tip = Some(1_000_000);
        let (given, j) = orig.shielded_ua_at(&NET, 0, req, Some(paid)).unwrap();
        assert_eq!(j, paid);
        // Rebuilt store: sees the payment, reserves the index only.
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.add_account(big::account_row()).unwrap();
        s.chain_tip = Some(1_000_000);
        let fvk = FullViewingKey::from(big::usk().orchard());
        let (tx, raw) = big::ironwood_tx(&[(None, fvk.address_at(at(paid), Scope::External), 5_000)]);
        s.apply_tx(&NET, &tx, &raw, &Mined { height: Some(FIRST + 1), ..Default::default() }, &[]).unwrap();
        assert_eq!(s.handed_out_ua(0, &at(paid)).unwrap(), None);
        assert!(s.max_ua_index_in(0, SHIELDED_FLOOR..crate::parity_rpc::MINER_INDEX).unwrap() >= Some(paid));
        // Asking for that index gives, and records, the original string.
        let (again, _) = s.shielded_ua_at(&NET, 0, req, Some(paid)).unwrap();
        assert_eq!(again, given);
        assert_eq!(s.handed_out_ua(0, &at(paid)).unwrap(), Some(given.clone()));
        // A later receive there is listed under it.
        let (tx, raw) = big::ironwood_tx(&[(None, fvk.address_at(at(paid), Scope::External), 6_000)]);
        s.apply_tx(&NET, &tx, &raw, &Mined { height: Some(FIRST + 2), ..Default::default() }, &[]).unwrap();
        let listed: Option<String> = s
            .conn
            .query_row("SELECT address FROM tx_outputs WHERE kind = 0 AND value_zat = 6000", [], |r| r.get(0))
            .unwrap();
        assert_eq!(listed, Some(given));
    }

    /// Addresses handed out but never paid: a store rebuilt from the
    /// birthday cannot know them, so the marks kept in zipherd's service
    /// database (outside the node store) set where new addresses start, for
    /// shielded and transparent addresses alike.
    #[test]
    fn a_rebuilt_store_does_not_issue_unpaid_addresses_again() {
        use crate::wstore::WalletOps;
        let sdir = tempfile::tempdir().unwrap();
        let service = crate::store::Store::open(&sdir.path().join("zipherd.sqlite")).unwrap();
        let issue = |s: &mut Store, n: usize| -> (Vec<String>, Vec<String>) {
            let mut ops = crate::wstore::LeanOps { store: s, network: NET, account: Some(0) };
            ops.set_address_floor(
                service.address_mark("shielded").unwrap(),
                u32::try_from(service.address_mark("transparent").unwrap()).unwrap(),
            );
            let shielded = (0..n).map(|_| ops.new_address().unwrap()).collect();
            let transparent = (0..n).map(|_| ops.new_transparent_address().unwrap()).collect();
            let (sm, tm) = ops.address_marks().unwrap();
            service.raise_address_mark("shielded", sm).unwrap();
            service.raise_address_mark("transparent", u128::from(tm)).unwrap();
            (shielded, transparent)
        };
        let d0 = tempfile::tempdir().unwrap();
        let mut orig = Store::open(&d0.path().join("lean.sqlite")).unwrap();
        orig.add_account(big::account_row()).unwrap();
        orig.chain_tip = Some(FIRST + 10);
        let (s1, t1) = issue(&mut orig, 4);
        assert_eq!(service.address_mark("shielded").unwrap(), crate::parity_rpc::SHIELDED_FLOOR + 4);
        assert_eq!(service.address_mark("transparent").unwrap(), 4);
        // Rebuilt: a new node store, nothing paid, same service database.
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.add_account(big::account_row()).unwrap();
        s.chain_tip = Some(FIRST + 10);
        let (s2, t2) = issue(&mut s, 4);
        assert!(s2.iter().all(|a| !s1.contains(a)), "a shielded address issued twice");
        assert!(t2.iter().all(|a| !t1.contains(a)), "a transparent address issued twice");
        // Without the marks the rebuilt store would start over.
        let d3 = tempfile::tempdir().unwrap();
        let mut bare = Store::open(&d3.path().join("lean.sqlite")).unwrap();
        bare.add_account(big::account_row()).unwrap();
        bare.chain_tip = Some(FIRST + 10);
        assert_eq!(bare.new_shielded_ua(&NET, 0).unwrap(), s1[0]);
    }

    #[test]
    fn prepared_keys_are_kept_until_the_accounts_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.add_account(big::account_row()).unwrap();
        let a = s.tx_keys(&NET).unwrap();
        assert!(Arc::ptr_eq(&a, &s.tx_keys(&NET).unwrap()), "cached");
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&NET, &[8u8; 32], zip32::AccountId::ZERO).unwrap();
        s.add_account(crate::lean::AccountRow {
            id: 1,
            ufvk: usk.to_unified_full_viewing_key().encode(&NET).unwrap(),
            ..big::account_row()
        })
        .unwrap();
        let b = s.tx_keys(&NET).unwrap();
        assert!(!Arc::ptr_eq(&a, &b) && b.matches(&s.accounts) && !a.matches(&s.accounts));
        assert_eq!(b.orchard.len(), 2);
    }

    /// The chunked pass stores exactly what applying every transaction one by
    /// one (the pass before chunking) stores.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_chunked_history_pass_matches_applying_one_by_one() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, node) = history_setup(&dir, 400);
        let stats = enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        assert_eq!((stats.fetched, stats.stored, stats.stopped), (400, 400, false));
        assert!(stats.chunks >= 2, "{stats:?}");

        let dir2 = tempfile::tempdir().unwrap();
        let mut one = history_store(&dir2, &node);
        let mut all: Vec<&Fetched> = node.txs.values().collect();
        all.sort_by_key(|(_, m)| m.height);
        for (raw, mined) in all {
            let tx = Transaction::read(&raw[..], BranchId::Nu6_3).unwrap();
            one.apply_tx(&NET, &tx, raw, mined, &[]).unwrap();
        }
        let (rows, marker) = history_rows(&s);
        assert_eq!(rows, history_rows(&one).0);
        assert_eq!(marker, Some(FIRST + 410));
        assert!(rows.len() > 400);
        // A second pass finds nothing left to fetch.
        let again = enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        assert_eq!((again.fetched, again.stored), (0, 0));
    }

    /// A pass that dies halfway (the node goes away, or zipherd stops) keeps
    /// the chunks it applied; the next pass, on the store read back from
    /// disk, fetches only the rest and ends with the same store.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_interrupted_history_pass_resumes_where_it_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let (mut whole, node) = history_setup(&dir, 600);
        enhance_with(&node, NET, Target::Held(&mut whole)).await.unwrap();

        let dir2 = tempfile::tempdir().unwrap();
        let mut s = history_store(&dir2, &node);
        let mut node = node;
        node.served.store(0, Ordering::SeqCst);
        node.fail_after = Some(300);
        assert!(enhance_with(&node, NET, Target::Held(&mut s)).await.is_err());
        let path = dir2.path().join("lean.sqlite");
        drop(s);
        let mut s = Store::open(&path).unwrap();
        let (partial, marker) = history_rows(&s);
        assert!(!partial.is_empty() && marker.is_none(), "chunks before the failure are kept, the pass is not done");
        node.fail_after = None;
        node.served.store(0, Ordering::SeqCst);
        let stats = enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        assert!(stats.fetched < 600 && stats.fetched >= 300 - crate::tune::enhance_chunk(), "{stats:?}");
        assert_eq!(history_rows(&s), history_rows(&whole));
    }

    /// RPCs (and `/status`) wait at most one chunk, not the whole pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_store_answers_while_a_large_history_pass_runs() {
        let dir = tempfile::tempdir().unwrap();
        let (s, node) = history_setup(&dir, 1_500);
        let shared: crate::lean::SharedStore = Arc::new(tokio::sync::Mutex::new(s));
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe = {
            let (shared, done) = (shared.clone(), done.clone());
            tokio::spawn(async move {
                let mut waits = vec![];
                while !done.load(Ordering::SeqCst) {
                    let t = std::time::Instant::now();
                    let s = shared.lock().await;
                    waits.push(t.elapsed());
                    let _ = s.scanned_height();
                    drop(s);
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
                waits
            })
        };
        let t = std::time::Instant::now();
        let stats = enhance_with(&node, NET, Target::Shared(&shared)).await.unwrap();
        let total = t.elapsed();
        done.store(true, Ordering::SeqCst);
        let waits = probe.await.unwrap();
        let worst = waits.iter().max().copied().unwrap_or_default();
        eprintln!(
            "history pass of {} txs: {:?} in {} chunks, longest chunk hold {} ms; {} lock probes, longest wait {:?}",
            stats.stored,
            total,
            stats.chunks,
            stats.max_hold_ms,
            waits.len(),
            worst
        );
        assert_eq!(stats.stored, 1_500);
        assert!(waits.len() >= stats.chunks, "the lock was free between chunks");
        assert!(worst < total / 3, "longest wait {worst:?} of a {total:?} pass");
        assert!(u128::from(u32::try_from(worst.as_millis()).unwrap()) <= stats.max_hold_ms * 2 + 200);
    }

    /// A reorg that rewinds the store during a pass stops it: nothing more is
    /// applied for the abandoned chain and the pass is not marked done.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rewind_during_a_history_pass_stops_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, node) = history_setup(&dir, 10);
        let plan = enhance_plan(&s, &NET).unwrap().unwrap();
        assert!(still_on(&s, &plan));
        s.blocks.back_mut().unwrap().1 = vec![8; 32];
        assert!(!still_on(&s, &plan));
        assert!(apply_chunk(&mut s, &NET, &plan, &plan.keys.clone(), vec![]).unwrap().is_none());
        // A whole pass on the rewound store runs against its new tip.
        let stats = enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        assert_eq!((stats.stored, stats.stopped), (10, false));
    }

    /// An account added between chunks is decrypted for in the chunks after it.
    #[test]
    fn a_chunk_decrypted_before_an_account_was_added_is_decrypted_again() {
        use orchard::keys::{FullViewingKey, Scope};
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = history_setup(&dir, 1);
        let plan = enhance_plan(&s, &NET).unwrap().unwrap();
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&NET, &[8u8; 32], zip32::AccountId::ZERO).unwrap();
        let (tx, raw) =
            big::ironwood_tx(&[(None, FullViewingKey::from(usk.orchard()).address_at(0u32, Scope::External), 5_000)]);
        let mined = Mined { height: Some(FIRST), ..Default::default() };
        let txid = *tx.txid().as_ref();
        let (chunk, wrong) =
            prepare(&NET, &plan.keys, plan.chain_tip, plan.scanned, vec![(txid, (raw, mined))]).unwrap();
        assert_eq!(wrong, 0);
        assert!(chunk[0].outs.is_empty(), "not ours yet");
        s.add_account(crate::lean::AccountRow {
            id: 1,
            ufvk: usk.to_unified_full_viewing_key().encode(&NET).unwrap(),
            ..big::account_row()
        })
        .unwrap();
        let out = apply_chunk(&mut s, &NET, &plan, &plan.keys.clone(), chunk).unwrap().unwrap();
        assert_eq!(out.stored, 1);
        assert_eq!(s.history(1, Filter::Txid(tx.txid().as_ref())).unwrap().len(), 1, "the new account's receive");
    }

    /// A pass does not mark itself done over a `hist_height` lowered while it
    /// ran (an account added between chunks wants its transparent history
    /// fetched from its birthday by the next pass).
    #[test]
    fn a_pass_does_not_undo_a_lowered_history_height() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _) = history_setup(&dir, 1);
        s.conn.execute("INSERT INTO meta(key, value) VALUES ('hist_height', ?1)", [FIRST + 5]).unwrap();
        let plan = enhance_plan(&s, &NET).unwrap().unwrap();
        // As `reapply_history` does for an account born at FIRST.
        s.conn.execute("UPDATE meta SET value = ?1 WHERE key = 'hist_height'", [FIRST - 1]).unwrap();
        assert!(finish_pass(&s, &plan, plan.scanned).unwrap().is_none());
        assert_eq!(s.hist_height(), Some(FIRST - 1));
        // Unchanged, it advances.
        let plan = enhance_plan(&s, &NET).unwrap().unwrap();
        assert!(finish_pass(&s, &plan, plan.scanned).unwrap().is_some());
        assert_eq!(s.hist_height(), Some(plan.scanned));
    }

    /// An account added while a pass ran (with no marker to lower, or a
    /// birthday above it) keeps the pass from marking itself done: the pass
    /// never asked about the new account's addresses.
    #[test]
    fn a_pass_planned_before_an_account_was_added_does_not_mark_done() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = history_setup(&dir, 1);
        let plan = enhance_plan(&s, &NET).unwrap().unwrap();
        assert_eq!(s.hist_height(), None);
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&NET, &[8u8; 32], zip32::AccountId::ZERO).unwrap();
        s.add_account(crate::lean::AccountRow {
            id: 1,
            ufvk: usk.to_unified_full_viewing_key().encode(&NET).unwrap(),
            birthday: FIRST + 100,
            ..big::account_row()
        })
        .unwrap();
        assert!(finish_pass(&s, &plan, plan.scanned).unwrap().is_none());
        assert_eq!(s.hist_height(), None);
    }

    /// A transparent payment and the transaction spending its output in the
    /// same block (our TEX hop, then the payment), known only from
    /// `getaddresstxids`: the spender is applied after its parent whatever
    /// their txids, in one chunk, even with the smallest chunks and no
    /// transaction kept from the height lookup; so the spend is ours.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_parent_and_its_spender_in_one_block_are_applied_in_order() {
        for (chunk, keep_unknown) in [(1, 0), (256, KEEP_UNKNOWN_BYTES)] {
            let dir = tempfile::tempdir().unwrap();
            let (mut s, mut node) = history_setup(&dir, 3);
            s.ensure_gap(&NET).unwrap();
            let ours = s.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().script.clone();
            let h = FIRST + 1;
            // The parent pays our address; the spender pays someone else. Pick
            // a pair whose spender sorts first by txid.
            let (parent, child) = (0..)
                .find_map(|lock| {
                    let parent = big::transparent_tx(lock, &[([0xEE; 32], 0)], &[(ours.clone(), 60_000)]);
                    let pid = *parent.0.txid().as_ref();
                    let child = big::transparent_tx(lock, &[(pid, 0)], &[(vec![0x6a], 50_000)]);
                    (*child.0.txid().as_ref() < pid).then_some((parent, child))
                })
                .unwrap();
            let mined = Mined { height: Some(h), block_hash: Some([1; 32]), block_time: Some(0) };
            for (tx, raw) in [&parent, &child] {
                node.txs.insert(*tx.txid().as_ref(), (raw.clone(), mined.clone()));
                node.addr.push(*tx.txid().as_ref());
            }
            let stats =
                enhance_limited(&node, NET, Target::Held(&mut s), Limits { chunk, keep_unknown, ..Limits::default() })
                    .await
                    .unwrap();
            assert_eq!(stats.stored, 5, "{stats:?}");
            let sends = s.history(0, Filter::Txid(child.0.txid().as_ref())).unwrap();
            assert_eq!(
                sends.iter().map(|e| (e.category, e.amount_zat, e.fee_zat)).collect::<Vec<_>>(),
                vec![("send", -50_000, Some(-10_000))],
                "chunk {chunk}"
            );
        }
    }

    /// A transparent payment we fund with transparent change to our internal
    /// address: the change is change, not a receive (so no deposit event),
    /// and the payment is one send of the amount paid.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transparent_change_of_our_payment_is_not_a_receive() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, mut node) = history_setup(&dir, 3);
        s.ensure_gap(&NET).unwrap();
        let script =
            |scope, index| s.taddrs.iter().find(|a| a.scope == scope && a.index == index).unwrap().script.clone();
        let (deposit, change) = (script(crate::lean_t::EXTERNAL, 0), script(crate::lean_t::INTERNAL, 0));
        let h = FIRST + 1;
        let parent = big::transparent_tx(1, &[([0xEE; 32], 0)], &[(deposit, 100_000)]);
        let pid = *parent.0.txid().as_ref();
        let child = big::transparent_tx(1, &[(pid, 0)], &[(vec![0x6a], 50_000), (change, 40_000)]);
        let mined = Mined { height: Some(h), block_hash: Some([1; 32]), block_time: Some(0) };
        for (tx, raw) in [&parent, &child] {
            node.txs.insert(*tx.txid().as_ref(), (raw.clone(), mined.clone()));
            node.addr.push(*tx.txid().as_ref());
        }
        enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        let entries = s.history(0, Filter::Txid(child.0.txid().as_ref())).unwrap();
        let got: Vec<_> = entries.iter().map(|e| (e.category, e.amount_zat)).collect();
        assert!(!got.iter().any(|(c, _)| *c == "receive"), "change listed as a receive: {got:?}");
        assert!(got.contains(&("send", -50_000)), "{got:?}");
    }

    /// A restore whose deposit-address gap is bridged only by deposits that
    /// were spent since (so the UTXO set does not show them): each pass
    /// finds the next one from the history of the addresses the last one
    /// made the wallet derive, asked about from the birthday, until a whole
    /// gap past the last deposit is empty.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spent_deposits_bridging_the_gap_are_found_on_restore() {
        struct Indexed {
            base: FakeNode,
            by_addr: HashMap<String, Vec<Bytes32>>,
        }
        impl TxSource for Indexed {
            fn address_txids<'a>(
                &'a self,
                addrs: &'a [String],
                start: u32,
                end: u32,
            ) -> futures_util::future::BoxFuture<'a, Result<Vec<Bytes32>>> {
                let height = |t: &Bytes32| self.base.txs.get(t).and_then(|(_, m)| m.height);
                Box::pin(async move {
                    Ok(addrs
                        .iter()
                        .flat_map(|a| self.by_addr.get(a).into_iter().flatten())
                        .filter(|t| height(t).is_some_and(|h| (start..=end).contains(&h)))
                        .copied()
                        .collect())
                })
            }
            fn transaction(&self, txid: Bytes32) -> futures_util::future::BoxFuture<'_, Result<Option<Fetched>>> {
                self.base.transaction(txid)
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let (mut s, base) = history_setup(&dir, 1);
        s.ensure_gap(&NET).unwrap();
        let mut node = Indexed { base, by_addr: HashMap::new() };
        let ufvk = UnifiedFullViewingKey::decode(&NET, &big::account_row().ufvk).unwrap();
        let gap = crate::wallet::gap_limits().external();
        let deposits = [gap - 1, 2 * gap - 1, 3 * gap - 1];
        for (k, i) in deposits.into_iter().enumerate() {
            let a = crate::lean_t::derive(&ufvk, crate::lean_t::EXTERNAL, i, i + 1).unwrap()[0];
            let (tx, raw) =
                big::transparent_tx(k as u32, &[([0xEE; 32], k as u32)], &[(crate::wallet::script_bytes(&a), 70_000)]);
            let t = *tx.txid().as_ref();
            let mined = Mined { height: Some(FIRST + 2 + k as u32), block_hash: Some([1; 32]), block_time: Some(0) };
            node.base.txs.insert(t, (raw, mined));
            node.by_addr.entry(crate::wallet::encode_taddr(&a, NET)).or_default().push(t);
        }
        for _ in 0..5 {
            let st = enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
            assert!(!st.stopped, "{st:?}");
            s.ensure_gap(&NET).unwrap();
        }
        for i in deposits {
            let a = s.taddrs.iter().find(|a| a.scope == crate::lean_t::EXTERNAL && a.index == i);
            assert!(a.is_some_and(|a| a.used), "deposit at index {i} found");
        }
        assert_eq!(s.restore_horizon(0), 4 * gap - 1);
    }

    /// A chunk whose SQLite transaction fails halfway leaves nothing of it:
    /// rolled back, the store read back from disk; the pass then succeeds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_chunk_that_fails_halfway_is_rolled_back() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, node) = history_setup(&dir, 6);
        let mut ids: Vec<(u32, Bytes32)> = node.txs.iter().map(|(t, (_, m))| (m.height.unwrap(), *t)).collect();
        ids.sort();
        let last = ids.last().unwrap().1;
        s.conn
            .execute_batch(&format!(
                "CREATE TRIGGER fail BEFORE INSERT ON txs WHEN NEW.txid = x'{}' BEGIN SELECT RAISE(ABORT, 'injected'); END;",
                hex::encode(last)
            ))
            .unwrap();
        let err = enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap_err();
        assert!(format!("{err:#}").contains("injected"), "{err:#}");
        assert!(s.conn.is_autocommit(), "no transaction left open");
        assert_eq!(history_rows(&s), (vec![], None), "the whole chunk rolled back");
        s.conn.execute_batch("DROP TRIGGER fail").unwrap();
        let stats = enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        assert_eq!(stats.stored, 6);
    }

    /// Budgeted passes until none is left: each pass's stats.
    async fn passes(node: &FakeNode, s: &mut Store, limits: Limits) -> Vec<EnhanceStats> {
        let mut out = vec![];
        loop {
            let st = enhance_limited(node, NET, Target::Held(s), limits).await.unwrap();
            assert!(!st.stopped, "{st:?}");
            let left = st.remaining;
            out.push(st);
            assert!(out.len() < 1_000, "no end");
            if left == 0 {
                return out;
            }
        }
    }

    fn budget(pass_txs: usize) -> Limits {
        Limits { chunk: 64, pass_txs, ..Limits::default() }
    }

    /// A backlog larger than a pass's budget (a first sync of a busy wallet)
    /// is fetched over several passes: each ends at a block boundary with
    /// history complete to there, the backlog shrinks every pass, every
    /// transaction is fetched once, and the end result is exactly that of
    /// one unbounded pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_large_history_backlog_completes_over_several_passes() {
        let dir = tempfile::tempdir().unwrap();
        let (mut whole, node) = history_setup(&dir, 600);
        let one = enhance_limited(&node, NET, Target::Held(&mut whole), budget(100_000)).await.unwrap();
        assert_eq!((one.stored, one.remaining, one.complete_to), (600, 0, Some(FIRST + 610)));

        let dir2 = tempfile::tempdir().unwrap();
        let mut s = history_store(&dir2, &node);
        node.served.store(0, Ordering::SeqCst);
        let runs = passes(&node, &mut s, budget(150)).await;
        assert_eq!(runs.len(), 4, "{runs:?}");
        let mut last = (None, 600);
        for r in &runs {
            assert!(r.stored > 0 && r.stored <= 150, "{r:?}");
            assert!(r.complete_to > last.0 && r.remaining < last.1, "progress every pass: {r:?}");
            // Complete to the pass's end: every transaction at or below it is stored.
            let to = r.complete_to.unwrap();
            let stored = mined_txids(&s.conn).unwrap();
            let below = node.txs.iter().filter(|(_, (_, m))| m.height.unwrap() <= to);
            assert!(below.clone().all(|(t, _)| stored.contains(t)), "complete to {to}");
            last = (r.complete_to, r.remaining);
        }
        assert_eq!(runs.iter().map(|r| r.stored).sum::<usize>(), 600, "none twice, none missed");
        assert_eq!(node.served.load(Ordering::SeqCst), 600, "each fetched once");
        assert_eq!(history_rows(&s), history_rows(&whole));
    }

    /// A pass that runs out of time stops at the end of a chunk, with history
    /// complete to there, so the sync gets back to new blocks; meanwhile
    /// blocks are scanned and the backlog's later passes pick up what they
    /// brought too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pass_out_of_time_returns_and_later_passes_take_new_blocks_too() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, mut node) = history_setup(&dir, 1_000);
        let quick = Limits { chunk: 100, pass_time: std::time::Duration::ZERO, ..Limits::default() };
        let first = enhance_limited(&node, NET, Target::Held(&mut s), quick).await.unwrap();
        assert_eq!((first.chunks, first.stored), (1, 100), "{first:?}");
        assert_eq!(first.remaining, 900);
        assert_eq!(first.complete_to, Some(FIRST + 99));
        assert_eq!(s.hist_height(), Some(FIRST + 99));

        // The next sync pass scans a new block paying us.
        let (tx, raw) = big::payouts(5).pop().unwrap();
        let txid = *tx.txid().as_ref();
        let tip = s.scanned_height().unwrap() + 1;
        node.txs.insert(txid, (raw, Mined { height: Some(tip), block_hash: Some([2; 32]), block_time: Some(0) }));
        let mut note = s.notes[0].clone();
        (note.txid, note.height, note.nf, note.position) = (txid, tip, [0xA5; 32], 1 << 40);
        s.notes.push(note);
        s.by_nf.insert((s.notes[0].pool, [0xA5; 32]), s.notes.len() - 1);
        s.blocks.push_back((tip, vec![10; 32], [0; 3]));
        s.chain_tip = Some(tip);
        s.persist().unwrap();

        let runs = passes(&node, &mut s, quick).await;
        assert_eq!(runs.iter().map(|r| r.stored).sum::<usize>(), 901);
        assert_eq!(runs.last().unwrap().complete_to, Some(tip));
        assert!(runs.iter().all(|r| r.chunks == 1));
        assert!(mined_txids(&s.conn).unwrap().contains(&txid));
    }

    /// a node that answers getrawtransaction for one txid with
    /// another transaction's bytes (a buggy or hostile node) makes the pass
    /// fail with an error, not panic (which would kill the sync task and
    /// leave wal_autocheckpoint at 0).
    /// the node answers txid X with the bytes of Y, another
    /// transaction of the same chunk. Y's real copy and the wrong one (with
    /// X's mined height) are both kept; Y must keep its own height.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wrong_copy_of_another_asked_tx_does_not_move_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, mut node) = history_setup(&dir, 100);
        let mut by_height: Vec<(u32, Bytes32)> = node.txs.iter().map(|(t, (_, m))| (m.height.unwrap(), *t)).collect();
        by_height.sort();
        let (hy, y) = by_height[0];
        let (hx, x) = by_height[5];
        assert_ne!(hx, hy);
        let raw_y = node.txs[&y].0.clone();
        node.txs.get_mut(&x).unwrap().0 = raw_y;
        enhance_limited(&node, NET, Target::Held(&mut s), Limits { chunk: 64, ..Limits::default() }).await.unwrap();
        let h: Option<u32> =
            s.conn.query_row("SELECT height FROM txs WHERE txid = ?1", [&y[..]], |r| r.get(0)).unwrap();
        assert_eq!(h, Some(hy), "y stored at x's height {hx}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wrong_transaction_from_the_node_is_an_error_not_a_panic() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, mut node) = history_setup(&dir, 600);
        let mut by_height: Vec<(u32, Bytes32)> = node.txs.iter().map(|(t, (_, m))| (m.height.unwrap(), *t)).collect();
        by_height.sort();
        let (_, first) = by_height[0];
        let (_, far) = by_height[500];
        let other = node.txs[&far].clone();
        node.txs.insert(first, other);
        let pass = tokio::spawn(async move {
            enhance_limited(&node, NET, Target::Held(&mut s), Limits { chunk: 64, pass_txs: 150, ..Limits::default() })
                .await
                .map(|_| ())
        });
        let r = pass.await;
        assert!(r.is_ok(), "the pass panicked: {r:?}");
    }

    /// `store_raw_txs = "own"` (the default): a mined transaction's raw
    /// bytes are not kept unless it is one of our sends (whose copy is in the
    /// send log) or unmined; `raw_tx` answers from what is kept, and `None`
    /// for the rest (the node has them). "all" keeps every one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_our_sends_and_unmined_transactions_keep_raw_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, node) = history_setup(&dir, 6);
        let mut ids: Vec<(u32, Bytes32)> = node.txs.iter().map(|(t, (_, m))| (m.height.unwrap(), *t)).collect();
        ids.sort();
        let (ours, other) = (ids[0].1, ids[1].1);
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix)
                 VALUES (?1, ?2, 1, 1040, 10000, 0, 0)",
                rusqlite::params![&ours[..], &node.txs[&ours].0],
            )
            .unwrap();
        enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        let kept: i64 = s.conn.query_row("SELECT count(*) FROM txs WHERE length(raw) > 0", [], |r| r.get(0)).unwrap();
        assert_eq!(kept, 0, "mined: not kept in txs");
        assert_eq!(s.raw_tx(&ours).unwrap().as_ref(), Some(&node.txs[&ours].0), "our send: from the send log");
        assert_eq!(s.raw_tx(&other).unwrap(), None, "the node has it");
        // Unmined: kept.
        let (tx, raw) = big::payouts(1).pop().unwrap();
        s.apply_tx(&NET, &tx, &raw, &Mined::default(), &[]).unwrap();
        assert_eq!(s.raw_tx(tx.txid().as_ref()).unwrap(), Some(raw));
        // "all": kept.
        let dir2 = tempfile::tempdir().unwrap();
        let (mut all, node2) = history_setup(&dir2, 3);
        all.raw_all = true;
        enhance_with(&node2, NET, Target::Held(&mut all)).await.unwrap();
        for (t, (raw, _)) in &node2.txs {
            assert_eq!(all.raw_tx(t).unwrap().as_ref(), Some(raw));
        }
    }

    /// The same transaction signed differently: the txid does not commit to
    /// signatures (ZIP 244), so changing the last 64 bytes (the final
    /// binding signature) keeps it.
    fn resigned(raw: &[u8], k: u8) -> Vec<u8> {
        let mut other = raw.to_vec();
        let n = other.len();
        for b in &mut other[n - 64..] {
            *b ^= k;
        }
        other
    }

    /// Regression (pool report): a copy seen in the mempool, or our own
    /// send, signed differently from the copy that was mined (another holder
    /// of the seed re-signed it on a rebroadcast). Once mined, the stored and
    /// returned bytes are the mined ones, in both `store_raw_txs` modes, and a
    /// late unmined copy does not replace them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_mined_copy_replaces_a_differently_signed_one() {
        for raw_all in [false, true] {
            for own_send in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let (mut s, node) = history_setup(&dir, 1);
                s.raw_all = raw_all;
                let (&txid, (mined_raw, mined)) = node.txs.iter().next().unwrap();
                let (mined_raw, mined) = (mined_raw.clone(), mined.clone());
                let pool_raw = resigned(&mined_raw, 0x5A);
                assert_ne!(pool_raw, mined_raw);
                let branch = BranchId::for_height(&NET, BlockHeight::from_u32(mined.height.unwrap()));
                let pool_tx = Transaction::read(&pool_raw[..], branch).unwrap();
                assert_eq!(*pool_tx.txid().as_ref(), txid, "same txid, other signature");
                // The mempool copy (or our broadcast copy) first.
                if own_send {
                    s.conn
                        .execute(
                            "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix)
                             VALUES (?1, ?2, 1, 1040, 10000, 0, 0)",
                            rusqlite::params![&txid[..], &pool_raw],
                        )
                        .unwrap();
                }
                s.apply_tx(&NET, &pool_tx, &pool_raw, &Mined::default(), &[]).unwrap();
                assert_eq!(s.raw_tx(&txid).unwrap(), Some(pool_raw.clone()), "unmined: the copy seen");
                // The block's copy, from the history pass.
                enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
                let case = format!("raw_all={raw_all} own_send={own_send}");
                let expect = (raw_all || own_send).then(|| mined_raw.clone());
                assert_eq!(s.raw_tx(&txid).unwrap(), expect, "{case}: mined bytes, or the node's");
                assert_eq!(s.raw_tx_of(0, &txid).unwrap(), expect, "{case}");
                // A late unmined copy (the mempool scan racing the pass)
                // leaves the mined row as it is.
                s.apply_tx(&NET, &pool_tx, &pool_raw, &Mined::default(), &[]).unwrap();
                assert_eq!(s.raw_tx(&txid).unwrap(), expect, "{case}: still the mined bytes");
                let h: Option<u32> =
                    s.conn.query_row("SELECT height FROM txs WHERE txid = ?1", [&txid[..]], |r| r.get(0)).unwrap();
                assert_eq!(h, mined.height, "{case}: still mined");
                // Reorged into another block: rewound, then the new block's copy.
                s.rewind_history(mined.height.unwrap() - 1).unwrap();
                let third = resigned(&mined_raw, 0xA5);
                let third_tx = Transaction::read(&third[..], branch).unwrap();
                assert_eq!(*third_tx.txid().as_ref(), txid);
                let moved = Mined { height: mined.height.map(|h| h + 1), ..mined.clone() };
                s.apply_tx(&NET, &third_tx, &third, &moved, &[]).unwrap();
                let expect = (raw_all || own_send).then(|| third.clone());
                assert_eq!(s.raw_tx(&txid).unwrap(), expect, "{case}: the new block's bytes");
            }
        }
    }

    /// A store that kept every raw transaction moves to "own": the raw bytes
    /// of mined transactions are dropped in batches; our sends' copies (in
    /// the send log) and unmined ones stay; nothing classified changes; a
    /// second run finds nothing; with "all" nothing is dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn moving_to_own_raw_bytes_frees_mined_ones_only() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, node) = history_setup(&dir, 2_100);
        s.raw_all = true;
        enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        let rows = history_rows(&s);
        assert_eq!(s.free_raw().unwrap(), 0, "\"all\" keeps them");
        s.raw_all = false;
        assert_eq!(s.free_raw().unwrap(), 2_100, "in two batches and a bit");
        assert_eq!(history_rows(&s), rows, "history unchanged");
        // Unmined: kept (also by a store that drops mined ones).
        let (tx, raw) = big::payouts(1).pop().unwrap();
        s.apply_tx(&NET, &tx, &raw, &Mined::default(), &[]).unwrap();
        assert_eq!(s.free_raw().unwrap(), 0);
        assert_eq!(s.raw_tx(tx.txid().as_ref()).unwrap(), Some(raw), "unmined: kept");
        let left: i64 = s
            .conn
            .query_row("SELECT count(*) FROM txs WHERE height IS NOT NULL AND length(raw) > 0", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
        let wal = std::fs::metadata(dir.path().join("lean.sqlite-wal")).map(|m| m.len()).unwrap_or(0);
        assert!(wal < 1 << 20, "the WAL is truncated as it goes: {wal}");
    }

    /// An account added to a store whose mined transactions keep no raw
    /// bytes: those at or above its birthday are forgotten and fetched again
    /// by the next history pass, which decrypts them for the new account too;
    /// the existing account's history ends the same.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_account_added_without_raw_bytes_gets_its_history_fetched_again() {
        use orchard::keys::{FullViewingKey, Scope};
        let dir = tempfile::tempdir().unwrap();
        let (mut s, mut node) = history_setup(&dir, 20);
        // One more transaction paying a second seed, at the last height.
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&NET, &[8u8; 32], zip32::AccountId::ZERO).unwrap();
        let (tx, raw) =
            big::ironwood_tx(&[(None, FullViewingKey::from(usk.orchard()).address_at(0u32, Scope::External), 5_000)]);
        let h = FIRST + 19;
        node.txs.insert(
            *tx.txid().as_ref(),
            (raw, Mined { height: Some(h), block_hash: Some([1; 32]), block_time: Some(0) }),
        );
        // Our note is in it too (as if it paid both).
        let mut note = s.notes[0].clone();
        (note.txid, note.height, note.nf, note.position) = (*tx.txid().as_ref(), h, [0xB7; 32], 1 << 40);
        s.notes.push(note);
        s.by_nf.insert((s.notes[0].pool, [0xB7; 32]), s.notes.len() - 1);
        s.persist().unwrap();
        enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        let account0 = |s: &Store| -> Vec<String> {
            history_rows(s).0.into_iter().filter(|r| r.split(':').nth(4) == Some("0")).collect()
        };
        let before = account0(&s);
        s.add_account(crate::lean::AccountRow {
            id: 1,
            ufvk: usk.to_unified_full_viewing_key().encode(&NET).unwrap(),
            birthday: FIRST + 10,
            ..big::account_row()
        })
        .unwrap();
        s.reapply_history(&NET, FIRST + 10).unwrap();
        let forgotten: i64 =
            s.conn.query_row("SELECT count(*) FROM txs WHERE height >= ?1", [FIRST + 10], |r| r.get(0)).unwrap();
        assert_eq!(forgotten, 0, "forgotten from the new account's birthday");
        enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        let paid: i64 = s
            .conn
            .query_row("SELECT count(*) FROM tx_outputs WHERE account = 1 AND value_zat = 5000", [], |r| r.get(0))
            .unwrap();
        assert_eq!(paid, 1, "the new account's payment is found");
        assert_eq!(account0(&s), before, "the existing account's history is the same");
    }

    /// A store from an older build (history rules behind) is classified
    /// again before its raw bytes are dropped, so every row is redone; and a
    /// store already without raw bytes whose rules change has those rows
    /// forgotten and history lowered below them, so the next history pass
    /// fetches and classifies them again. The rules are marked applied only
    /// then.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reclassification_runs_before_raw_bytes_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, node) = history_setup(&dir, 10);
        s.raw_all = true;
        enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        let rows = history_rows(&s);
        let rules = |s: &Store| {
            s.conn.query_row("SELECT value FROM meta WHERE key = 'history_rules'", [], |r| r.get::<_, u32>(0)).ok()
        };
        // Rows an older build classified differently (here: not at all).
        s.conn.execute("DELETE FROM tx_outputs", []).unwrap();
        // What `open_lean` does.
        s.raw_all = false;
        crate::wstore::prepare_store(&mut s, &NET).unwrap();
        assert_eq!(history_rows(&s), rows, "classified again, then the raw bytes dropped");
        let bare: i64 = s.conn.query_row("SELECT count(*) FROM txs WHERE length(raw) = 0", [], |r| r.get(0)).unwrap();
        assert_eq!(bare, 10);
        assert!(rules(&s).is_some());

        // Already without raw bytes, and the rules change again.
        s.conn.execute("UPDATE meta SET value = 1 WHERE key = 'history_rules'", []).unwrap();
        s.conn.execute("DELETE FROM tx_outputs", []).unwrap();
        crate::wstore::prepare_store(&mut s, &NET).unwrap();
        let left: i64 = s.conn.query_row("SELECT count(*) FROM txs", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0, "forgotten, to be fetched again");
        assert_eq!(s.hist_height(), Some(FIRST - 1), "history lowered below them");
        enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        assert_eq!(history_rows(&s), rows, "fetched and classified again");
    }

    /// Forgetting transactions and lowering history happen in one SQLite
    /// transaction: a failure between them changes nothing, so nothing is
    /// left forgotten with history still marked complete above it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forgetting_and_lowering_history_happen_together() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, node) = history_setup(&dir, 10);
        enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        let rows = history_rows(&s);
        let hist = s.hist_height();
        // The update of the history height fails.
        s.conn
            .execute_batch(
                "CREATE TRIGGER fail BEFORE UPDATE ON meta WHEN NEW.key = 'hist_height'
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .unwrap();
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&NET, &[8u8; 32], zip32::AccountId::ZERO).unwrap();
        s.add_account(crate::lean::AccountRow {
            id: 1,
            ufvk: usk.to_unified_full_viewing_key().encode(&NET).unwrap(),
            birthday: FIRST,
            ..big::account_row()
        })
        .unwrap();
        let e = s.reapply_history(&NET, FIRST).unwrap_err();
        assert!(format!("{e:#}").contains("injected"), "{e:#}");
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert_eq!((history_rows(&s), s.hist_height()), (rows, hist), "neither happened");
    }

    /// A WAL past the limit is copied and truncated; a small one is left.
    #[test]
    fn a_large_wal_is_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.conn.execute_batch("PRAGMA wal_autocheckpoint = 0; CREATE TABLE junk(b BLOB)").unwrap();
        for _ in 0..50 {
            s.conn.execute("INSERT INTO junk VALUES (?1)", [vec![7u8; 100_000]]).unwrap();
        }
        let wal = || std::fs::metadata(dir.path().join("lean.sqlite-wal")).unwrap().len();
        let big = wal();
        assert!(big > 4 << 20, "{big}");
        s.checkpoint_if_large(big + 1).unwrap();
        assert_eq!(wal(), big, "under the limit: left");
        s.checkpoint_if_large(1 << 20).unwrap();
        assert_eq!(wal(), 0, "over: truncated");
    }

    /// A round leaves the WAL to a checkpointer of its own while it writes
    /// and gives the store its automatic checkpoints back afterwards, also
    /// when the round fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_round_gives_the_store_its_checkpoints_back() {
        let auto = |s: &Store| s.conn.query_row("PRAGMA wal_autocheckpoint", [], |r| r.get::<_, i64>(0)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (mut s, mut node) = history_setup(&dir, 300);
        assert_eq!(auto(&s), 1000);
        node.fail_after = Some(150);
        assert!(enhance_with(&node, NET, Target::Held(&mut s)).await.is_err());
        assert_eq!(auto(&s), 1000, "after a failed round");
        node.fail_after = None;
        let st = enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        assert_eq!(st.remaining, 0);
        assert_eq!(auto(&s), 1000);
        assert_eq!(mined_txids(&s.conn).unwrap().len(), 300);
    }

    /// `node` as seen through a node whose tip is `tip`, recording what the
    /// address index is asked (start, end).
    struct Watched<'a> {
        node: &'a FakeNode,
        tip: Option<u32>,
        asked: std::sync::Mutex<Vec<(u32, u32)>>,
    }

    impl<'a> Watched<'a> {
        fn new(node: &'a FakeNode, tip: Option<u32>) -> Self {
            Watched { node, tip, asked: Default::default() }
        }
    }

    impl TxSource for Watched<'_> {
        fn address_txids<'a>(
            &'a self,
            addrs: &'a [String],
            start: u32,
            end: u32,
        ) -> futures_util::future::BoxFuture<'a, Result<Vec<Bytes32>>> {
            self.asked.lock().unwrap().push((start, end));
            self.node.address_txids(addrs, start, end)
        }
        fn transaction(&self, txid: Bytes32) -> futures_util::future::BoxFuture<'_, Result<Option<Fetched>>> {
            self.node.transaction(txid)
        }
        fn node_tip(&self) -> futures_util::future::BoxFuture<'_, Result<Option<u32>>> {
            let tip = self.tip;
            Box::pin(async move { Ok(tip) })
        }
    }

    /// A transaction whose height was learned on an earlier pass, then
    /// mined at another height by the time it is fetched to be applied (the
    /// node's chain moved above what was scanned): that pass does not mark
    /// history complete at or past the lower of the two heights, the cache
    /// takes the new height, and later passes finish with every transaction.
    /// Once the backlog is done, the cache is dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cached_height_the_node_moved_does_not_mark_history_past_it() {
        let all = history_setup(&tempfile::tempdir().unwrap(), 300).1;
        let mut by_height: Vec<(u32, Bytes32)> = all.txs.iter().map(|(t, (_, m))| (m.height.unwrap(), *t)).collect();
        by_height.sort();
        let noted = FakeNode {
            txs: by_height.iter().step_by(3).map(|(_, t)| (*t, all.txs[t].clone())).collect(),
            addr: vec![],
            served: AtomicUsize::new(0),
            fail_after: None,
        };
        let listed: Vec<Bytes32> =
            by_height.iter().enumerate().filter(|(i, _)| i % 3 != 0).map(|(_, (_, t))| *t).collect();
        let dir = tempfile::tempdir().unwrap();
        let mut s = history_store(&dir, &noted);
        let scanned = FIRST + 310;
        s.blocks.back_mut().unwrap().0 = scanned;
        s.ensure_gap(&NET).unwrap();
        s.persist().unwrap();
        let mut node = FakeNode { txs: all.txs.clone(), addr: listed, served: AtomicUsize::new(0), fail_after: None };
        let first = enhance_limited(&node, NET, Target::Held(&mut s), budget(50)).await.unwrap();
        let complete = first.complete_to.unwrap();
        // A transaction looked up, not applied yet: the node now has it lower,
        // just above what is complete.
        let cache = s.hist_cache.clone().unwrap();
        let (&t, &cached) = cache.heights.iter().filter(|(_, h)| **h > complete + 5).min_by_key(|(_, h)| **h).unwrap();
        let now = complete + 2;
        node.txs.get_mut(&t).unwrap().1.height = Some(now);
        let mut passes = 0;
        loop {
            passes += 1;
            let st = enhance_limited(&node, NET, Target::Held(&mut s), budget(50)).await.unwrap();
            if passes == 1 {
                assert!(st.complete_to.is_some_and(|c| c < now.min(cached)), "{st:?} (moved {cached} -> {now})");
                assert_eq!(s.hist_cache.as_ref().unwrap().heights.get(&t), Some(&now), "the cache took the new height");
            }
            if st.remaining == 0 {
                break;
            }
            assert!(passes < 50);
        }
        assert_eq!(mined_txids(&s.conn).unwrap().len(), 300);
        assert_eq!(s.hist_height(), Some(scanned));
        assert!(s.hist_cache.is_none(), "dropped once the backlog is done");
    }

    /// a pass ends (with an error) when the node fails mid-pass or
    /// the store fails to apply, on a held and on a shared store: no stage
    /// waits forever.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failing_stage_never_hangs_the_pass() {
        // Generous: a loaded CI runner in a debug build takes tens of seconds
        // for what takes two here; a hang never ends.
        let secs = std::time::Duration::from_secs(300);
        // The node fails after 300 fetches, several chunks in.
        for shared in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (mut s, mut node) = history_setup(&dir, 600);
            node.fail_after = Some(300);
            let lim = Limits { chunk: 64, ..Limits::default() };
            let r = if shared {
                let sh: crate::lean::SharedStore = std::sync::Arc::new(tokio::sync::Mutex::new(s));
                tokio::time::timeout(secs, enhance_limited(&node, NET, Target::Shared(&sh), lim)).await
            } else {
                tokio::time::timeout(secs, enhance_limited(&node, NET, Target::Held(&mut s), lim)).await
            };
            let r = r.expect("hung");
            assert!(r.is_err(), "shared {shared}: {r:?}");
        }
        // The store fails while applying (its tables gone mid-pass).
        struct Breaker<'a> {
            node: &'a FakeNode,
            store: crate::lean::SharedStore,
            n: AtomicUsize,
        }
        impl TxSource for Breaker<'_> {
            fn address_txids<'a>(
                &'a self,
                a: &'a [String],
                s: u32,
                e: u32,
            ) -> futures_util::future::BoxFuture<'a, Result<Vec<Bytes32>>> {
                self.node.address_txids(a, s, e)
            }
            fn transaction(&self, txid: Bytes32) -> futures_util::future::BoxFuture<'_, Result<Option<Fetched>>> {
                Box::pin(async move {
                    if self.n.fetch_add(1, Ordering::SeqCst) == 200 {
                        self.store.lock().await.conn.execute_batch("DROP TABLE tx_outputs").unwrap();
                    }
                    self.node.transaction(txid).await
                })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let (s, node) = history_setup(&dir, 600);
        let sh: crate::lean::SharedStore = std::sync::Arc::new(tokio::sync::Mutex::new(s));
        let b = Breaker { node: &node, store: sh.clone(), n: AtomicUsize::new(0) };
        let lim = Limits { chunk: 64, ..Limits::default() };
        let r = tokio::time::timeout(secs, enhance_limited(&b, NET, Target::Shared(&sh), lim)).await.expect("hung");
        assert!(r.is_err(), "{r:?}");
    }

    /// While the node has no block past what was scanned, a pass does not
    /// give way: a backlog larger than a round's budget is fetched in rounds
    /// of one pass, chunk after chunk past the pass's time, with the node
    /// kept busy throughout. With a new block waiting, the pass gives way at
    /// its time (to the scan) or after one round.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pass_keeps_going_until_the_node_has_a_new_block() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, node) = history_setup(&dir, 600);
        let scanned = s.scanned_height().unwrap();
        let quiet = Watched::new(&node, Some(scanned));
        let st = enhance_limited(&quiet, NET, Target::Held(&mut s), budget(150)).await.unwrap();
        assert_eq!((st.stored, st.remaining, st.steps.rounds), (600, 0, 4), "{st:?}");
        assert_eq!(st.complete_to, Some(FIRST + 610));

        // Out of time from the start: chunk after chunk, as long as nothing is new.
        let dir = tempfile::tempdir().unwrap();
        let mut s = history_store(&dir, &node);
        let late = Limits { chunk: 100, pass_time: std::time::Duration::ZERO, ..Limits::default() };
        let st = enhance_limited(&quiet, NET, Target::Held(&mut s), late).await.unwrap();
        assert_eq!((st.stored, st.chunks, st.remaining), (600, 6, 0), "{st:?}");

        // A new block: one chunk past the time, one round past the budget.
        let dir = tempfile::tempdir().unwrap();
        let mut s = history_store(&dir, &node);
        let busy = Watched::new(&node, Some(scanned + 1));
        let st = enhance_limited(&busy, NET, Target::Held(&mut s), late).await.unwrap();
        assert_eq!((st.stored, st.chunks), (100, 1), "{st:?}");
        let st = enhance_limited(&busy, NET, Target::Held(&mut s), budget(150)).await.unwrap();
        assert_eq!((st.steps.rounds, st.stored), (1, 150), "{st:?}");
        // And past the longest a pass may run, whatever the node says.
        let capped = Limits { pass_max: std::time::Duration::ZERO, ..late };
        let st = enhance_limited(&quiet, NET, Target::Held(&mut s), capped).await.unwrap();
        assert_eq!(st.chunks, 1, "{st:?}");
    }

    /// The address index is read once for a backlog: later rounds and passes
    /// ask it only about the range a round ends at (the check that nothing
    /// below its end is missed) and about blocks scanned since, and heights
    /// looked up once are not looked up again. The end result is that of one
    /// unbounded pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_address_index_is_read_once_for_a_backlog() {
        let all = history_setup(&tempfile::tempdir().unwrap(), 300).1;
        let mut by_height: Vec<(u32, Bytes32)> = all.txs.iter().map(|(t, (_, m))| (m.height.unwrap(), *t)).collect();
        by_height.sort();
        let noted = FakeNode {
            txs: by_height.iter().step_by(3).map(|(_, t)| (*t, all.txs[t].clone())).collect(),
            addr: vec![],
            served: AtomicUsize::new(0),
            fail_after: None,
        };
        let listed: Vec<Bytes32> =
            by_height.iter().enumerate().filter(|(i, _)| i % 3 != 0).map(|(_, (_, t))| *t).collect();
        let scanned = FIRST + 310;
        let store = |dir: &tempfile::TempDir| {
            let mut s = history_store(dir, &noted);
            s.blocks.back_mut().unwrap().0 = scanned;
            s.ensure_gap(&NET).unwrap();
            s.persist().unwrap();
            s
        };
        let node = FakeNode { txs: all.txs.clone(), addr: listed, served: AtomicUsize::new(0), fail_after: None };
        let dir = tempfile::tempdir().unwrap();
        let mut whole = store(&dir);
        enhance_limited(&node, NET, Target::Held(&mut whole), budget(100_000)).await.unwrap();

        let dir = tempfile::tempdir().unwrap();
        let mut s = store(&dir);
        let watched = Watched::new(&node, None);
        node.served.store(0, Ordering::SeqCst);
        let mut passes = 0;
        loop {
            passes += 1;
            let st = enhance_limited(&watched, NET, Target::Held(&mut s), budget(50)).await.unwrap();
            if st.remaining == 0 {
                break;
            }
            assert!(passes < 50);
        }
        assert!(passes >= 4, "{passes}");
        let asked = watched.asked.lock().unwrap().clone();
        let to_tip = asked.iter().filter(|(_, end)| *end == scanned).count();
        assert_eq!(to_tip, 1, "the whole range once, then only the ends of rounds: {asked:?}");
        // Each transaction is fetched at most twice (its height, then to apply).
        assert!(node.served.load(Ordering::SeqCst) <= 2 * 300, "{}", node.served.load(Ordering::SeqCst));
        assert_eq!(history_rows(&s), history_rows(&whole));
        // A rewind drops what was learned (heights may be the abandoned chain's).
        s.rewind_history(FIRST).unwrap();
        assert!(s.hist_cache.is_none());
    }

    /// Transactions of our transparent addresses, of unknown height until
    /// fetched, past the budget: the pass looks at the first ones the node
    /// lists, ends at the highest height seen and asks the node again for that
    /// range, so nothing below its end is missed, in whatever order the node
    /// answers. The result is that of one unbounded pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transparent_history_past_the_budget_is_fetched_in_height_ranges() {
        let all = history_setup(&tempfile::tempdir().unwrap(), 400).1;
        let mut by_height: Vec<(u32, Bytes32)> = all.txs.iter().map(|(t, (_, m))| (m.height.unwrap(), *t)).collect();
        by_height.sort();
        // Notes behind every third; the others are known only from the address index.
        let ids: Vec<Bytes32> = by_height.iter().map(|(_, t)| *t).collect();
        type Part = Vec<(usize, Bytes32)>;
        let (noted, listed): (Part, Part) = ids.iter().copied().enumerate().partition(|(i, _)| i % 3 == 0);
        let sub = |keep: &[(usize, Bytes32)]| FakeNode {
            txs: keep.iter().map(|(_, t)| (*t, all.txs[t].clone())).collect(),
            addr: vec![],
            served: AtomicUsize::new(0),
            fail_after: None,
        };
        let store = |dir: &tempfile::TempDir| {
            let mut s = history_store(dir, &sub(&noted));
            // The store's tip covers every transaction.
            s.blocks.back_mut().unwrap().0 = FIRST + 410;
            s.ensure_gap(&NET).unwrap();
            s.persist().unwrap();
            s
        };
        let mut listed: Vec<Bytes32> = listed.into_iter().map(|(_, t)| t).collect();
        let node =
            |addr: Vec<Bytes32>| FakeNode { txs: all.txs.clone(), addr, served: AtomicUsize::new(0), fail_after: None };

        let dir = tempfile::tempdir().unwrap();
        let mut whole = store(&dir);
        let full = node(listed.clone());
        let one = enhance_limited(&full, NET, Target::Held(&mut whole), budget(100_000)).await.unwrap();
        assert_eq!((one.stored, one.remaining), (400, 0));

        for shuffled in [false, true] {
            if shuffled {
                // Not in chain order: still correct (more is fetched again).
                listed.reverse();
                listed.rotate_left(17);
            }
            let dir = tempfile::tempdir().unwrap();
            let mut s = store(&dir);
            let n = node(listed.clone());
            let runs = passes(&n, &mut s, budget(60)).await;
            assert!(runs.len() >= 5, "{runs:?}");
            for r in &runs {
                let to = r.complete_to.unwrap();
                let stored = mined_txids(&s.conn).unwrap();
                assert!(
                    by_height.iter().filter(|(h, _)| *h <= to).all(|(_, t)| stored.contains(t)),
                    "complete to {to}"
                );
            }
            assert_eq!(runs.iter().map(|r| r.stored).sum::<usize>(), 400, "shuffled {shuffled}");
            if !shuffled {
                assert!(n.served.load(Ordering::SeqCst) < 2 * 400, "{}", n.served.load(Ordering::SeqCst));
            }
            assert_eq!(history_rows(&s), history_rows(&whole), "shuffled {shuffled}");
        }
    }

    /// A transaction of ours the node gave no data for: history is marked
    /// complete only below it, so when the node returns it later it is
    /// stored above the complete height (above the `listsinceblock`
    /// checkpoint and the event cursor), never under them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_is_stored_below_the_complete_height_later() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, mut node) = history_setup(&dir, 50);
        let mut by_height: Vec<(u32, Bytes32)> = node.txs.iter().map(|(t, (_, m))| (m.height.unwrap(), *t)).collect();
        by_height.sort();
        let (h, t) = by_height[0];
        let saved = node.txs.remove(&t).unwrap();
        let first = enhance_limited(&node, NET, Target::Held(&mut s), budget(1_000)).await.unwrap();
        let complete = first.complete_to.unwrap();
        assert_eq!(complete, h - 1, "{first:?}");
        assert_eq!((first.stored, first.stuck_at, first.unfetchable), (49, Some((h, t)), 1));
        assert!(first.remaining > 0);
        node.txs.insert(t, saved);
        let later = enhance_limited(&node, NET, Target::Held(&mut s), budget(1_000)).await.unwrap();
        assert_eq!(later.stored, 1);
        assert!(h > complete, "stored at {h}, above the earlier complete height {complete}");
        assert_eq!((later.complete_to, later.remaining, later.stuck_at), (Some(FIRST + 60), 0, None));
    }

    /// History stops just below a transaction the node does not return:
    /// passes after it make no progress (what the sync counts as stalled and
    /// warns about, naming the transaction), keep asking for it, and resume
    /// once the node returns it; nothing is missed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn history_stops_below_a_transaction_the_node_does_not_return_until_it_does() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, mut node) = history_setup(&dir, 600);
        let mut by_height: Vec<(u32, Bytes32)> = node.txs.iter().map(|(t, (_, m))| (m.height.unwrap(), *t)).collect();
        by_height.sort();
        let (h, t) = by_height[300];
        let saved = node.txs.remove(&t).unwrap();
        let mut stalled = 0;
        for _ in 0..10 {
            let r = enhance_limited(&node, NET, Target::Held(&mut s), budget(150)).await.unwrap();
            assert!(r.complete_to.is_some_and(|c| c < h), "never at or past {h}: {r:?}");
            assert!(r.remaining > 0);
            if !r.advanced {
                assert_eq!(r.stuck_at, Some((h, t)), "named: {r:?}");
                stalled += 1;
            }
        }
        assert_eq!(s.hist_height(), Some(h - 1));
        assert!(stalled >= 5, "{stalled}");
        node.txs.insert(t, saved);
        let runs = passes(&node, &mut s, budget(150)).await;
        assert!(runs.iter().all(|r| r.advanced && r.stuck_at.is_none()), "{runs:?}");
        assert_eq!(runs.last().unwrap().complete_to, Some(FIRST + 610));
        assert_eq!(mined_txids(&s.conn).unwrap().len(), 600, "every transaction stored");
    }

    /// A node that lists transactions of our addresses above the store's
    /// scanned height (its index moved on, or a reorg): the pass ends at the
    /// scanned height at most, never marking history complete above it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pass_never_marks_history_above_the_scanned_height() {
        struct Unfiltered<'a>(&'a FakeNode);
        impl TxSource for Unfiltered<'_> {
            fn address_txids<'a>(
                &'a self,
                _: &'a [String],
                _: u32,
                _: u32,
            ) -> futures_util::future::BoxFuture<'a, Result<Vec<Bytes32>>> {
                Box::pin(async { Ok(self.0.addr.clone()) })
            }
            fn transaction(&self, txid: Bytes32) -> futures_util::future::BoxFuture<'_, Result<Option<Fetched>>> {
                self.0.transaction(txid)
            }
        }
        let all = history_setup(&tempfile::tempdir().unwrap(), 300).1;
        let mut by_height: Vec<(u32, Bytes32)> = all.txs.iter().map(|(t, (_, m))| (m.height.unwrap(), *t)).collect();
        by_height.sort();
        let noted = FakeNode {
            txs: by_height[..100].iter().map(|(_, t)| (*t, all.txs[t].clone())).collect(),
            addr: vec![],
            served: AtomicUsize::new(0),
            fail_after: None,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut s = history_store(&dir, &noted);
        let scanned = FIRST + 99;
        s.blocks.back_mut().unwrap().0 = scanned;
        s.ensure_gap(&NET).unwrap();
        s.persist().unwrap();
        let node = FakeNode {
            txs: all.txs.clone(),
            addr: by_height[100..].iter().map(|(_, t)| *t).collect(),
            served: AtomicUsize::new(0),
            fail_after: None,
        };
        let mut stored = 0;
        for _ in 0..10 {
            let st = enhance_limited(&Unfiltered(&node), NET, Target::Held(&mut s), budget(50)).await.unwrap();
            assert!(st.complete_to.is_some_and(|c| c <= scanned), "{st:?}");
            stored += st.stored;
            if st.remaining == 0 {
                break;
            }
        }
        assert_eq!(s.hist_height(), Some(scanned));
        assert_eq!(stored, 100, "only what is at or below the scanned height");
    }

    /// Our own sends' change (and their other outputs to us) is decrypted
    /// again after `zipherd rescan`: the reset keeps the sends' exact rows
    /// and drops the rest of their history; the rescan's history pass fetches
    /// them again and ends with the rows the store had before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn our_sends_change_is_decrypted_again_after_a_rescan() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, node) = history_setup(&dir, 8);
        // Recorded as our sends, as a send does at broadcast.
        for (t, (raw, m)) in &node.txs {
            s.conn
                .execute(
                    "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix, mined_height)
                     VALUES (?1, ?2, ?3, ?4, 10000, 0, 0, ?3)",
                    rusqlite::params![&t[..], raw, m.height.unwrap(), m.height.unwrap() + 40],
                )
                .unwrap();
        }
        enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        let before = history_rows(&s).0;
        // Outputs to our change key carry no address.
        let change = |rows: &[String]| rows.iter().filter(|r| r.ends_with("::30000:")).count();
        assert_eq!(change(&before), 6, "6 of the 8 have change: {before:?}");
        let tip = s.scanned_height().unwrap();
        let r = s.reset_chain(&NET, FIRST, tip).unwrap();
        assert_eq!(r.sends, 8);
        let left: i64 = s
            .conn
            .query_row("SELECT count(*) FROM tx_outputs WHERE address IS NULL AND value_zat = 30000", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0, "change is chain state, gone until rescanned");
        // The rescan finds the notes again (as `history_store` set them up).
        drop(s);
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert!(s.notes.is_empty(), "the reset was saved");
        let mut rescanned = history_store(&tempfile::tempdir().unwrap(), &node);
        std::mem::swap(&mut s.notes, &mut rescanned.notes);
        s.by_nf = s.notes.iter().enumerate().map(|(i, n)| ((n.pool, n.nf), i)).collect();
        s.blocks.push_back((tip, vec![9; 32], [0; 3]));
        s.persist().unwrap();
        enhance_with(&node, NET, Target::Held(&mut s)).await.unwrap();
        assert_eq!(history_rows(&s).0, before, "the same rows, change included");
    }

    #[test]
    fn chunks_never_split_a_block() {
        let o: Vec<(u32, Bytes32)> = [1, 1, 1, 2, 3, 3, 4].iter().map(|&h| (h, [0; 32])).collect();
        assert_eq!(chunk_ranges(&o, 2), vec![0..3, 3..6, 6..7]);
        assert_eq!(chunk_ranges(&o, 100), vec![0..7]);
        assert!(chunk_ranges(&[], 2).is_empty());
    }
}

#[cfg(test)]
mod fetch_stream_tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Transaction `[i; 32]` is `[i]` mined at `100 + i`. Batches that hold
    /// `[7; 32]` fail as a whole, `[9; 32]` fails inside a batch (and once
    /// more on its own), `[5; 32]` is unknown to the node.
    struct Fake {
        batches: Mutex<Vec<usize>>,
        singles: AtomicUsize,
        nine_failures: AtomicUsize,
    }

    fn mined(i: u8) -> Fetched {
        (vec![i], Mined { height: Some(100 + i as u32), block_hash: None, block_time: None })
    }

    impl TxSource for Fake {
        fn address_txids<'a>(
            &'a self,
            _: &'a [String],
            _: u32,
            _: u32,
        ) -> futures_util::future::BoxFuture<'a, Result<Vec<Bytes32>>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn transaction(&self, txid: Bytes32) -> futures_util::future::BoxFuture<'_, Result<Option<Fetched>>> {
            Box::pin(async move {
                self.singles.fetch_add(1, Ordering::Relaxed);
                match txid[0] {
                    5 => Ok(None),
                    9 if self.nine_failures.fetch_add(1, Ordering::Relaxed) < 2 => Err(anyhow!("flaky")),
                    i => Ok(Some(mined(i))),
                }
            })
        }
        fn transactions<'a>(
            &'a self,
            txids: &'a [Bytes32],
        ) -> futures_util::future::BoxFuture<'a, Result<Vec<Result<Option<Fetched>>>>> {
            Box::pin(async move {
                self.batches.lock().unwrap().push(txids.len());
                if txids.iter().any(|t| t[0] == 7) {
                    anyhow::bail!("batch refused");
                }
                Ok(txids
                    .iter()
                    .map(|t| match t[0] {
                        5 => Ok(None),
                        9 => {
                            self.nine_failures.fetch_add(1, Ordering::Relaxed);
                            Err(anyhow!("flaky"))
                        }
                        i => Ok(Some(mined(i))),
                    })
                    .collect())
            })
        }
    }

    /// Batched fetching gives exactly what single fetches give, in order:
    /// known results pass through, failed batches and failed items are
    /// fetched again one by one, unknown transactions are `None`.
    #[tokio::test]
    async fn batched_fetch_equals_single_fetches() {
        let fake =
            Fake { batches: Mutex::new(vec![]), singles: AtomicUsize::new(0), nine_failures: AtomicUsize::new(0) };
        let ids: Vec<(Bytes32, Option<Fetched>)> =
            (1..=70u8).map(|i| ([i; 32], if i == 3 { Some((vec![33], Mined::default())) } else { None })).collect();
        let got: Vec<(Bytes32, Option<Fetched>)> =
            fetch_stream(&fake, ids.clone()).collect::<Vec<_>>().await.into_iter().collect::<Result<_>>().unwrap();
        assert_eq!(got.len(), 70);
        for (i, (t, f)) in got.iter().enumerate() {
            let n = i as u8 + 1;
            assert_eq!(*t, [n; 32], "in order");
            match n {
                3 => assert_eq!(f.as_ref().unwrap().0, vec![33], "known result passed through"),
                5 => assert!(f.is_none()),
                _ => {
                    let (raw, m) = f.as_ref().unwrap();
                    assert_eq!((raw.clone(), m.height), (vec![n], Some(100 + n as u32)));
                }
            }
        }
        let batch = crate::tune::hist_fetch_batch();
        assert!(fake.batches.lock().unwrap().iter().all(|&n| n <= batch));
        // The refused batch's members and the flaky one, again on their own.
        let refused = (1..=70u8).filter(|i| (i - 1) as usize / batch == 6 / batch && *i != 3).count();
        assert_eq!(fake.singles.load(Ordering::Relaxed), refused + 2, "refused batch + two tries of 9");
    }
}
