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
use zcash_client_backend::{TransferType, decrypt_transaction};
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

fn pool_code(p: Pool) -> u8 {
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

impl Store {
    /// Remember a Unified Address handed out at a diversifier index, so
    /// receives to it are attributed to that exact string.
    pub fn remember_ua(&self, account: u32, j: &zip32::DiversifierIndex, address: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO ua_addrs(account, div_index, address) VALUES (?1, ?2, ?3)",
            rusqlite::params![account, &j.as_bytes()[..], address],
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
    /// handed out.
    pub fn max_ua_index_in(&self, account: u32, range: std::ops::Range<u128>) -> Result<Option<u128>> {
        Ok(self.ua_indices(account)?.into_iter().filter(|j| range.contains(j)).max())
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
        let row = self.accounts.iter().find(|a| a.id == account).ok_or_else(|| anyhow!("no account {account}"))?;
        let ufvk = UnifiedFullViewingKey::decode(network, &row.ufvk).map_err(|e| anyhow!("{e}"))?;
        let floor = crate::parity_rpc::SHIELDED_FLOOR;
        let next = match start {
            Some(j) if j < floor => anyhow::bail!("shielded-only addresses use diversifier indices from 2^32 up"),
            Some(j) => j,
            None => self.max_ua_index_in(account, floor..u128::MAX)?.map_or(floor, |i| i + 1),
        };
        let start = zip32::DiversifierIndex::try_from(next).map_err(|_| anyhow!("diversifier space exhausted"))?;
        let (ua, j) = ufvk.find_address(start, request).map_err(|e| anyhow!("generating address: {e}"))?;
        let encoded = ua.encode(network);
        self.remember_ua(account, &j, &encoded)?;
        Ok((encoded, crate::parity_rpc::div_u128(&j)))
    }

    fn handed_out_ua(&self, account: u32, j: &zip32::DiversifierIndex) -> Result<Option<String>> {
        let mut q = self.conn.prepare_cached("SELECT address FROM ua_addrs WHERE account = ?1 AND div_index = ?2")?;
        let mut rows = q.query(rusqlite::params![account, &j.as_bytes()[..]])?;
        Ok(match rows.next()? {
            Some(r) => Some(r.get(0)?),
            None => None,
        })
    }

    /// The account that owns transparent output `(txid, index)`, if it is ours.
    /// Our account and the value of a PQ coin, if it is ours.
    fn pq_owner(&self, txid: &Bytes32, index: u32) -> Result<Option<(u32, u64)>> {
        if let Some(u) = self.pq_utxos.iter().find(|u| u.txid == *txid && u.index == index) {
            return Ok(Some((u.account, u.value_zat)));
        }
        let mut q = self.conn.prepare_cached(
            "SELECT account, value_zat FROM tx_outputs WHERE txid = ?1 AND pool = ?3 AND idx = ?2 AND kind != 1",
        )?;
        let mut rows = q.query(rusqlite::params![&txid[..], index, P_PQ])?;
        Ok(match rows.next()? {
            Some(r) => Some((r.get(0)?, u64::try_from(r.get::<_, i64>(1)?)?)),
            None => None,
        })
    }

    fn transparent_owner(&self, txid: &Bytes32, index: u32) -> Result<Option<(u32, u64)>> {
        if let Some(u) = self.utxos.iter().find(|u| u.txid == *txid && u.index == index) {
            return Ok(Some((self.taddrs[u.addr].account, u.value_zat)));
        }
        let mut q = self.conn.prepare_cached(
            "SELECT account, value_zat FROM tx_outputs WHERE txid = ?1 AND pool = 0 AND idx = ?2 AND kind != 1",
        )?;
        let mut rows = q.query(rusqlite::params![&txid[..], index])?;
        Ok(match rows.next()? {
            Some(r) => Some((r.get(0)?, u64::try_from(r.get::<_, i64>(1)?)?)),
            None => None,
        })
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
        let ufvks: HashMap<u32, UnifiedFullViewingKey> = self
            .accounts
            .iter()
            .map(|a| UnifiedFullViewingKey::decode(network, &a.ufvk).map(|k| (a.id, k)).map_err(|e| anyhow!("{e}")))
            .collect::<Result<_>>()?;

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
        let coinbase = tx.transparent_bundle().is_some_and(|b| b.is_coinbase());
        if let Some(b) = tx.transparent_bundle().filter(|_| !coinbase) {
            for i in &b.vin {
                let (h, n) = (*i.prevout().hash(), i.prevout().n());
                if let Some((acct, v)) = self.transparent_owner(&h, n)? {
                    funder.get_or_insert(acct);
                    prevout_values.insert((h, n), v);
                }
            }
        }
        // Post-quantum coins this transaction spends (v7).
        if let Some(pq) = tx.pq_parts() {
            for i in pq.inputs() {
                let (h, n) = (*i.prevout().hash(), i.prevout().n());
                if let Some((acct, v)) = self.pq_owner(&h, n)? {
                    funder.get_or_insert(acct);
                    prevout_values.insert((h, n), v);
                }
            }
        }

        let tip = self.chain_tip.map(BlockHeight::from_u32);
        let d = decrypt_transaction(network, mined.height.map(BlockHeight::from_u32), tip, tx, &ufvks);
        let mut rows: Vec<OutRow> = vec![];
        type Out = (Pool, usize, u32, TransferType, u64, Vec<u8>, Option<String>, Option<orchard::Address>);
        let shielded: Vec<Out> = d
            .sapling_outputs()
            .iter()
            .map(|o| {
                let addr = Address::Sapling(Box::new(o.note().recipient())).encode(network);
                (
                    Pool::Sapling,
                    o.index(),
                    *o.account(),
                    o.transfer_type(),
                    o.note().value().inner(),
                    o.memo().as_array().to_vec(),
                    Some(addr),
                    None,
                )
            })
            .chain(d.orchard_outputs().iter().map(|o| {
                (
                    Pool::Orchard,
                    o.index(),
                    *o.account(),
                    o.transfer_type(),
                    o.note().0.value().inner(),
                    o.memo().as_array().to_vec(),
                    None,
                    Some(o.note().0.recipient()),
                )
            }))
            .chain(d.ironwood_outputs().iter().map(|o| {
                (
                    Pool::Ironwood,
                    o.index(),
                    *o.account(),
                    o.transfer_type(),
                    o.note().0.value().inner(),
                    o.memo().as_array().to_vec(),
                    None,
                    Some(o.note().0.recipient()),
                )
            }))
            .collect();
        for (pool, index, account, tt, value, memo, sapling_addr, orchard_addr) in shielded {
            let encode_orchard = |a: orchard::Address| -> Result<Option<String>> {
                // A receive to one of our addresses: the UA we handed out at
                // that diversifier index, else a UA with just this receiver.
                if let Some(j) = ufvks
                    .get(&account)
                    .and_then(|k| k.orchard())
                    .and_then(|fvk| fvk.to_ivk(orchard::keys::Scope::External).diversifier_index(&a))
                    && let Some(s) = self.handed_out_ua(account, &j)?
                {
                    return Ok(Some(s));
                }
                Ok(UnifiedAddress::from_receivers(Some(a), None, None, None, None).map(|ua| ua.encode(network)))
            };
            let address = match (sapling_addr, orchard_addr) {
                (Some(s), _) => Some(s),
                (None, Some(a)) => encode_orchard(a)?,
                _ => None,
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
            let row = OutRow {
                pool: pool_code(pool),
                index: index as u32,
                account,
                kind,
                address,
                value_zat: value,
                memo: meaningful_memo(&memo),
            };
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
                    if a.scope == crate::lean_t::EPHEMERAL && funder == Some(a.account) {
                        // The one-time hop of our own TEX payment: an internal
                        // step, like change (the payment is the next transaction).
                        rows.push(OutRow { kind: CHANGE, ..row });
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
        let t = self.conn.unchecked_transaction()?;
        t.execute(
            "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(txid) DO UPDATE SET height = excluded.height, block_hash = excluded.block_hash,
               block_time = excluded.block_time, coinbase = excluded.coinbase,
               fee_zat = COALESCE(excluded.fee_zat, txs.fee_zat), raw = excluded.raw",
            rusqlite::params![
                &txid[..],
                mined.height,
                mined.block_hash.map(|h| h.to_vec()),
                mined.block_time,
                coinbase,
                fee.map(i64::try_from).transpose()?,
                u32::from(tx.expiry_height()),
                raw
            ],
        )?;
        // One of our sends seen mined. The scan marks sends that spent notes;
        // this also covers sends funded only by transparent UTXOs.
        if let Some(h) = mined.height {
            t.execute("UPDATE sent_txs SET mined_height = ?1 WHERE txid = ?2", rusqlite::params![h, &txid[..]])?;
        }
        // Rows recorded at broadcast are kept; decrypted rows replace older
        // decrypted rows of the same output.
        t.execute("DELETE FROM tx_outputs WHERE txid = ?1 AND kind != 1", [&txid[..]])?;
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
        t.commit()?;
        Ok(rows)
    }

    /// Forget what was mined above `height`: our own sends become unmined
    /// again, everything else is fetched again after the rescan.
    pub(crate) fn rewind_history(&mut self, height: u32) -> Result<()> {
        let t = self.conn.unchecked_transaction()?;
        t.execute(
            "DELETE FROM tx_outputs WHERE txid IN (SELECT txid FROM txs WHERE height > ?1
               AND txid NOT IN (SELECT txid FROM sent_txs))",
            [height],
        )?;
        t.execute("DELETE FROM txs WHERE height > ?1 AND txid NOT IN (SELECT txid FROM sent_txs)", [height])?;
        t.execute("UPDATE txs SET height = NULL, block_hash = NULL, block_time = NULL WHERE height > ?1", [height])?;
        t.execute("UPDATE meta SET value = ?1 WHERE key = 'hist_height' AND value > ?1", [height])?;
        t.commit()?;
        Ok(())
    }

    fn hist_height(&self) -> Option<u32> {
        self.conn.query_row("SELECT value FROM meta WHERE key = 'hist_height'", [], |r| r.get(0)).ok()
    }

    /// History entries of `account` in Bitcoin Core's categories (change is
    /// not listed), oldest first.
    pub fn history(&self, account: u32, filter: Filter<'_>) -> Result<Vec<Entry>> {
        let (cond, extra): (&str, Option<rusqlite::types::Value>) = match filter {
            Filter::All => ("1", None),
            Filter::Since(h) => {
                ("(t.height IS NULL OR t.height > ?2)", Some(rusqlite::types::Value::Integer(i64::from(h))))
            }
            Filter::Txid(id) => ("o.txid = ?2", Some(rusqlite::types::Value::Blob(id.to_vec()))),
        };
        let sql = format!(
            "SELECT o.txid, t.height, t.block_time, t.coinbase, t.expiry, t.fee_zat, o.pool, o.idx, o.kind,
                    o.address, o.value_zat, o.memo
             FROM tx_outputs o JOIN txs t ON t.txid = o.txid
             WHERE o.account = ?1 AND o.kind != 2 AND {cond}
             ORDER BY COALESCE(t.height, 4294967295), o.txid, o.pool, o.idx, o.kind = 0"
        );
        let mut bound = vec![rusqlite::types::Value::Integer(i64::from(account))];
        bound.extend(extra);
        let mut q = self.conn.prepare(&sql)?;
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
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let tip = self.chain_tip.unwrap_or(0);
        Ok(rows
            .into_iter()
            .map(|(txid, height, time, coinbase, expiry, fee, (pool, vout, kind), address, value, memo)| {
                let send = kind == SEND;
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

    /// The raw bytes of a transaction of ours.
    #[allow(dead_code)] // for the RPC switch (gettransaction hex)
    pub fn raw_tx(&self, txid: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.conn.query_row("SELECT raw FROM txs WHERE txid = ?1", [txid], |r| r.get(0)).ok())
    }

    /// Transactions this store should fetch in full: those behind our notes
    /// and spends that are not stored as mined yet.
    fn txids_to_fetch(&self) -> Result<HashSet<Bytes32>> {
        let mut want: HashSet<Bytes32> = HashSet::new();
        for n in &self.notes {
            want.insert(n.txid);
            if let Some((_, t)) = n.spent {
                want.insert(t);
            }
        }
        for u in &self.utxos {
            want.insert(u.txid);
        }
        let mined: HashSet<Bytes32> = self
            .conn
            .prepare("SELECT txid FROM txs WHERE height IS NOT NULL")?
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .map(|r| arr(&r?))
            .collect::<Result<_>>()?;
        want.retain(|t| !mined.contains(t));
        Ok(want)
    }
}

/// A fetched transaction: raw bytes and where it was mined.
type Fetched = (Vec<u8>, Mined);

#[derive(Debug, Default)]
pub struct EnhanceStats {
    pub fetched: usize,
    pub stored: usize,
}

/// Fetch and store the full transactions behind our notes, spends and
/// transparent addresses up to the scanned height.
/// What a history pass fetches, decided under the store's lock.
pub struct EnhancePlan {
    scanned: u32,
    want: HashSet<Bytes32>,
    /// Transparent addresses and the first height to ask the node about.
    query: Option<(Vec<String>, u32)>,
    /// Transactions already stored as mined (not fetched again).
    mined: HashSet<Vec<u8>>,
}

pub fn enhance_plan(store: &Store) -> Result<Option<EnhancePlan>> {
    let Some(scanned) = store.scanned_height() else { return Ok(None) };
    let want = store.txids_to_fetch()?;
    // Transparent activity since the last pass, including spent deposits.
    let start =
        store.hist_height().map_or_else(|| store.accounts.iter().map(|a| a.birthday).min().unwrap_or(1), |h| h + 1);
    let (query, mined) = if start <= scanned && !(store.taddrs.is_empty() && store.pq_keys.is_empty()) {
        let addrs: Vec<String> = store
            .taddrs
            .iter()
            .map(|a| a.encoded.clone())
            .chain(store.pq_keys.iter().map(|k| k.address.clone()))
            .collect();
        let mined: HashSet<Vec<u8>> = store
            .conn
            .prepare("SELECT txid FROM txs WHERE height IS NOT NULL")?
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<_>>()?;
        (Some((addrs, start)), mined)
    } else {
        (None, HashSet::new())
    };
    Ok(Some(EnhancePlan { scanned, want, query, mined }))
}

/// The node calls of a history pass; needs no lock.
pub async fn enhance_fetch(client: &NodeClient, plan: &mut EnhancePlan) -> Result<Vec<Result<Option<Fetched>>>> {
    if let Some((addrs, start)) = &plan.query {
        let v =
            client.call("getaddresstxids", json!([{"addresses": addrs, "start": start, "end": plan.scanned}])).await?;
        for t in v.as_array().map(|a| a.as_slice()).unwrap_or_default() {
            let b = crate::history::internal_bytes(t.as_str().unwrap_or_default())
                .ok_or_else(|| anyhow!("getaddresstxids returned a bad txid"))?;
            plan.want.insert(arr(&b)?);
        }
        let mined = &plan.mined;
        plan.want.retain(|t| !mined.contains(&t[..]));
    }
    Ok(futures_util::stream::iter(plan.want.clone())
        .map(|txid| async move {
            let v = client.call("getrawtransaction", json!([crate::history::display_hex(&txid), 1])).await?;
            let Some(hex) = v["hex"].as_str() else { return Ok(None) };
            let mined = Mined {
                height: v["height"].as_u64().filter(|h| *h > 0).map(|h| h as u32),
                block_hash: v["blockhash"]
                    .as_str()
                    .and_then(crate::history::internal_bytes)
                    .map(|b| arr(&b))
                    .transpose()?,
                block_time: v["blocktime"].as_i64(),
            };
            Ok(Some((hex::decode(hex)?, mined)))
        })
        .buffer_unordered(16)
        .collect()
        .await)
}

pub fn enhance_apply(
    store: &mut Store,
    network: Network,
    plan: &EnhancePlan,
    fetched: Vec<Result<Option<Fetched>>>,
) -> Result<EnhanceStats> {
    let scanned = plan.scanned;
    let mut stats = EnhanceStats { fetched: plan.want.len(), ..Default::default() };
    let mut txs = vec![];
    for f in fetched {
        if let Some((raw, mined)) = f? {
            // Only mined transactions up to what we scanned: a later one is
            // handled after the scan that reaches it.
            if mined.height.is_some_and(|h| h <= scanned) {
                txs.push((raw, mined));
            }
        }
    }
    // Oldest first, so a spend finds the output it spends.
    txs.sort_by_key(|(_, m)| m.height);
    for (raw, mined) in txs {
        let branch = BranchId::for_height(&network, BlockHeight::from_u32(mined.height.unwrap_or(scanned)));
        let tx = Transaction::read(&raw[..], branch)?;
        store.apply_tx(&network, &tx, &raw, &mined, &[])?;
        stats.stored += 1;
    }
    store.conn.execute(
        "INSERT INTO meta(key, value) VALUES ('hist_height', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [scanned],
    )?;
    Ok(stats)
}

/// A history pass on a store the caller holds.
pub async fn enhance(client: &NodeClient, network: Network, store: &mut Store) -> Result<EnhanceStats> {
    let Some(mut plan) = enhance_plan(store)? else { return Ok(EnhanceStats::default()) };
    let fetched = enhance_fetch(client, &mut plan).await?;
    enhance_apply(store, network, &plan, fetched)
}

/// A history pass on a shared store: the lock is not held while the node is asked.
pub async fn enhance_shared(
    client: &NodeClient,
    network: Network,
    shared: &crate::lean::SharedStore,
) -> Result<EnhanceStats> {
    let Some(mut plan) = enhance_plan(&*shared.lock().await)? else { return Ok(EnhanceStats::default()) };
    let fetched = enhance_fetch(client, &mut plan).await?;
    enhance_apply(&mut *shared.lock().await, network, &plan, fetched)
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
        assert_eq!(s.block_hash_at(990).unwrap(), Some(crate::history::display_hex(&[2; 32])));
        assert_eq!(s.raw_tx(&[3; 32]).unwrap(), Some(vec![3]));

        // A reorg at 995: our send mined above it becomes unmined; the two
        // receives below it stay.
        s.conn.execute("INSERT INTO meta(key, value) VALUES ('hist_height', 1050)", []).unwrap();
        s.rewind_history(995).unwrap();
        let h = s.history(0, Filter::All).unwrap();
        let ids: Vec<(String, Option<u32>)> = h.iter().map(|e| (e.txid[..2].to_string(), e.mined_height)).collect();
        assert_eq!(
            ids,
            vec![("01".into(), Some(900)), ("02".into(), Some(990)), ("03".into(), None), ("04".into(), None)]
        );
        assert_eq!(s.hist_height(), Some(995));
        // A received transaction mined above the fork is forgotten until refetched.
        put(&s, 5, Some(1_001), false, None, &[(3, 0, RECEIVE, "utest1x", 1, None)]);
        s.rewind_history(995).unwrap();
        assert!(s.history(0, Filter::Txid(&[5; 32])).unwrap().is_empty());
    }
}
