//! Read-only wallet views in the node store for zcashd's
//! `z_listreceivedbyaddress`, `z_viewtransaction`, `z_getbalanceforaccount`,
//! `z_getnotescount` and `listaddresses`, and the in-memory transparent
//! outpoint locks of `lockunspent` (see `compat_rpc` for the RPC shapes).
//!
//! Nothing here asks the node or decrypts a note: receipts, outputs, their
//! addresses and memos come from the history rows (`tx_outputs`) written when
//! a transaction was fetched after the scan, spends and note counts from the
//! notes themselves.

use std::collections::BTreeMap;

use anyhow::Result;
use zcash_keys::address::Address;
use zcash_protocol::consensus::{BlockHeight, BranchId};

use crate::lean::{Bytes32, Pool, Store, arr};
use crate::lean_h::{CHANGE, RECEIVE, SEND};
use crate::net::Network;

/// A payment received at one address (`z_listreceivedbyaddress`).
#[derive(Debug, Clone, PartialEq)]
pub struct Received {
    /// History pool code: 0 transparent, 2 Sapling, 3 Orchard, 4 Ironwood,
    /// 5 post-quantum (Bonsai).
    pub pool: u8,
    pub txid: Bytes32,
    pub index: u32,
    pub value_zat: u64,
    /// Trailing zeros trimmed; `None` for an empty memo.
    pub memo: Option<Vec<u8>>,
    pub change: bool,
    /// Confirmations (0: not mined).
    pub confirmations: u32,
    pub height: Option<u32>,
    pub block_time: Option<i64>,
}

/// A note of ours a transaction spends (`z_viewtransaction`).
#[derive(Debug, Clone, PartialEq)]
pub struct Spend {
    pub pool: Pool,
    /// Its position among the transaction's spends (Sapling) or actions
    /// (Orchard, Ironwood) of that pool; `None` when the store no longer
    /// keeps the raw transaction.
    pub index: Option<u32>,
    pub prev_txid: Bytes32,
    pub prev_index: u32,
    /// Where it was received; `None` for change.
    pub address: Option<String>,
    pub value_zat: u64,
}

/// A shielded output of a transaction that the wallet can read.
#[derive(Debug, Clone, PartialEq)]
pub struct Output {
    pub pool: Pool,
    pub index: u32,
    /// Paid to someone else (recovered with our outgoing key).
    pub outgoing: bool,
    /// Change, to our internal key.
    pub internal: bool,
    /// Omitted for change.
    pub address: Option<String>,
    pub value_zat: u64,
    pub memo: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TxView {
    pub spends: Vec<Spend>,
    pub outputs: Vec<Output>,
}

/// Spendable value per pool, in zatoshis.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolTotals {
    pub transparent: u64,
    pub sapling: u64,
    pub orchard: u64,
    pub ironwood: u64,
}

/// The addresses of an account (`listaddresses`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Inventory {
    /// External transparent addresses handed out or paid.
    pub transparent: Vec<String>,
    /// Internal (change) transparent addresses used or reserved.
    pub change: Vec<String>,
    /// Unified Addresses by diversifier index.
    pub unified: Vec<(u128, String)>,
    /// Bare Sapling addresses this account was paid at.
    pub sapling: Vec<String>,
    /// Bonsai (post-quantum) addresses.
    pub post_quantum: Vec<String>,
    pub seed_fingerprint: Option<Bytes32>,
}

fn pool_of_code(code: u8) -> Option<Pool> {
    match code {
        2 => Some(Pool::Sapling),
        3 => Some(Pool::Orchard),
        4 => Some(Pool::Ironwood),
        _ => None,
    }
}

impl Store {
    /// The strings history may hold for payments at `address` when it is one
    /// of `account`'s addresses (see `stored_forms`; a Unified Address also
    /// covers its transparent receiver when that is ours; a Bonsai address is
    /// ours when it is one of the account's post-quantum keys); `None` when
    /// it is not this account's.
    pub fn receipt_forms(&self, network: &Network, account: u32, address: &str) -> Result<Option<Vec<String>>> {
        let own_taddr = |t: &zcash_transparent::address::TransparentAddress| {
            self.taddrs.iter().any(|a| a.account == account && a.address == *t)
        };
        // History records a Bonsai receipt at the key's address string.
        if let Some(k) = self.pq_key_by_address(address) {
            return Ok((k.account == account).then(|| vec![k.address.clone()]));
        }
        match Address::decode(network, address) {
            Some(Address::Transparent(t)) => Ok(own_taddr(&t).then(|| vec![address.to_string()])),
            Some(a @ (Address::Sapling(_) | Address::Unified(_))) => {
                let keys = self.tx_keys(network)?;
                let ours = keys.addr(account).and_then(|k| k.index_of(network, address)).is_some()
                    || self.handed_out_uas(account)?.iter().any(|u| u == address);
                if !ours {
                    return Ok(None);
                }
                let mut forms = self.stored_forms(network, account, address)?;
                if let Address::Unified(ua) = a
                    && let Some(t) = ua.transparent().filter(|t| own_taddr(t))
                {
                    forms.push(Address::Transparent(*t).encode(network));
                }
                Ok(Some(forms))
            }
            _ => Ok(None),
        }
    }

    /// What `account` received at any of `forms` with at least `minconf`
    /// confirmations, spent or not, oldest first. With `minconf` 0, unmined
    /// payments that have not expired (nor been dropped as invalid sends of
    /// ours) are included.
    pub fn received_at(&self, account: u32, forms: &[String], minconf: u32) -> Result<Vec<Received>> {
        let tip = self.census_tip();
        let target = tip + 1;
        let mut q = self.conn.prepare_cached(
            "SELECT o.txid, o.pool, o.idx, o.kind, o.value_zat, o.memo, t.height, t.block_time, t.expiry
             FROM tx_outputs o JOIN txs t ON t.txid = o.txid
             WHERE o.account = ?1 AND o.kind IN (?2, ?3) AND o.idx != 4294967295
               AND o.address IN (SELECT value FROM json_each(?4))
               AND (t.height IS NOT NULL OR t.txid NOT IN (SELECT txid FROM sent_txs WHERE dropped = 1))",
        )?;
        let mut rows = q
            .query_map(rusqlite::params![account, RECEIVE, CHANGE, serde_json::to_string(forms)?], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, u8>(1)?,
                    r.get::<_, u32>(2)?,
                    r.get::<_, u8>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                    r.get::<_, Option<u32>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, u32>(8)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.sort_by(|a, b| (a.6.unwrap_or(u32::MAX), &a.0, a.1, a.2).cmp(&(b.6.unwrap_or(u32::MAX), &b.0, b.1, b.2)));
        let mut out = vec![];
        for (txid, pool, index, kind, value, memo, height, block_time, expiry) in rows {
            let confirmations = match height {
                Some(h) if h <= tip => target - h,
                // Above the scanned tip (a reorg not followed yet): not counted.
                Some(_) => continue,
                // Expired only once the scan passed its expiry without finding it
                // mined (it may be in a block not scanned yet), as history counts it.
                None if expiry != 0 && expiry <= tip => continue,
                None => 0,
            };
            if confirmations < minconf {
                continue;
            }
            out.push(Received {
                pool,
                txid: arr(&txid)?,
                index,
                value_zat: u64::try_from(value)?,
                memo,
                change: kind == CHANGE,
                confirmations,
                height,
                block_time,
            });
        }
        Ok(out)
    }

    /// `account`'s view of transaction `txid`: the notes of ours it spends and
    /// the shielded outputs we can read. `None` when it is not a transaction
    /// of this account.
    pub fn view_transaction(&self, network: &Network, account: u32, txid: &Bytes32) -> Result<Option<TxView>> {
        let mined: Option<Option<u32>> = self
            .conn
            .query_row("SELECT height FROM txs WHERE txid = ?1", [&txid[..]], |r| r.get(0))
            .map(Some)
            .or_else(|e| if e == rusqlite::Error::QueryReturnedNoRows { Ok(None) } else { Err(e) })?;
        let has_rows: bool = self
            .conn
            .prepare_cached("SELECT 1 FROM tx_outputs WHERE txid = ?1 AND account = ?2")?
            .exists(rusqlite::params![&txid[..], account])?;
        let spent: Vec<&crate::lean::Note> = self
            .notes
            .iter()
            .filter(|n| {
                n.account == account
                    && (n.spent.is_some_and(|(_, t)| t == *txid) || n.pending.is_some_and(|(t, _)| t == *txid))
            })
            .collect();
        if !has_rows && spent.is_empty() {
            return Ok(None);
        }

        // Outputs: one per (pool, index); a payment to one of our own
        // external addresses has a send row and a receive row, and is ours.
        let mut q = self.conn.prepare_cached(
            "SELECT pool, idx, kind, address, value_zat, memo FROM tx_outputs
             WHERE txid = ?1 AND account = ?2 AND pool IN (2, 3, 4) AND idx != 4294967295
             ORDER BY pool, idx, kind",
        )?;
        let rows = q
            .query_map(rusqlite::params![&txid[..], account], |r| {
                Ok((
                    r.get::<_, u8>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, u8>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut outputs: BTreeMap<(Pool, u32), Output> = BTreeMap::new();
        for (code, index, kind, address, value, memo) in rows {
            let Some(pool) = pool_of_code(code) else { continue };
            if kind == SEND && outputs.contains_key(&(pool, index)) {
                continue;
            }
            let address = match kind {
                CHANGE => None,
                RECEIVE => address.map(|a| self.listed_form(network, account, &a)).transpose()?,
                _ => address,
            };
            outputs.insert(
                (pool, index),
                Output {
                    pool,
                    index,
                    outgoing: kind == SEND,
                    internal: kind == CHANGE,
                    address,
                    value_zat: u64::try_from(value)?,
                    memo,
                },
            );
        }

        // Spends: each note's position in the transaction, from its raw bytes
        // when the store still has them.
        let positions = if spent.is_empty() { None } else { self.spend_positions(network, txid, mined.flatten())? };
        let mut spends = Vec::with_capacity(spent.len());
        for n in spent {
            let address = if n.scope == 1 {
                None
            } else {
                let a: Option<String> = self
                    .conn
                    .query_row(
                        "SELECT address FROM tx_outputs
                         WHERE txid = ?1 AND pool = ?2 AND idx = ?3 AND account = ?4 AND kind = ?5",
                        rusqlite::params![&n.txid[..], crate::lean_h::pool_code(n.pool), n.index, account, RECEIVE],
                        |r| r.get(0),
                    )
                    .or_else(|e| if e == rusqlite::Error::QueryReturnedNoRows { Ok(None) } else { Err(e) })?;
                a.map(|a| self.listed_form(network, account, &a)).transpose()?
            };
            spends.push(Spend {
                pool: n.pool,
                index: positions.as_ref().and_then(|p| p.get(&(n.pool, n.nf)).copied()),
                prev_txid: n.txid,
                prev_index: n.index,
                address,
                value_zat: n.value_zat,
            });
        }
        spends.sort_by_key(|s| (s.pool, s.index.unwrap_or(u32::MAX), s.prev_txid, s.prev_index));
        Ok(Some(TxView { spends, outputs: outputs.into_values().collect() }))
    }

    /// Each shielded nullifier of `txid`, by pool, with its position among
    /// that pool's spends (Sapling) or actions (Orchard, Ironwood); `None`
    /// without the raw transaction.
    fn spend_positions(
        &self,
        network: &Network,
        txid: &Bytes32,
        height: Option<u32>,
    ) -> Result<Option<std::collections::HashMap<(Pool, Bytes32), u32>>> {
        let (raw, at) = match (self.raw_tx(txid)?, self.sent_raw(txid)?) {
            (Some(raw), sent) => (raw, height.or(sent.map(|s| s.1))),
            (None, Some((raw, target))) => (raw, height.or(Some(target))),
            (None, None) => return Ok(None),
        };
        // The consensus branch of an unmined transaction: the next block's.
        let at = at.unwrap_or(self.chain_tip.or(self.scanned_height()).unwrap_or(0) + 1);
        let branch = BranchId::for_height(network, BlockHeight::from_u32(at));
        let Ok(inputs) = crate::send::spent_inputs(&raw, branch) else { return Ok(None) };
        let mut counts = [0u32; 3];
        let mut out = std::collections::HashMap::new();
        for i in inputs {
            let pool = match i.first() {
                Some(0) => Pool::Sapling,
                Some(1) => Pool::Orchard,
                Some(2) => Pool::Ironwood,
                _ => continue,
            };
            let Ok(nf) = arr(&i[1..]) else { continue };
            out.insert((pool, nf), counts[pool as usize]);
            counts[pool as usize] += 1;
        }
        Ok(Some(out))
    }

    /// `account`'s shielded notes, spent or not, in transactions with at
    /// least `minconf` confirmations, per pool (Sapling, Orchard, Ironwood).
    pub fn notes_count(&self, account: u32, minconf: u32) -> [u64; 3] {
        let target = self.census_tip() + 1;
        let mut out = [0u64; 3];
        for n in self.notes.iter().filter(|n| n.account == account) {
            if minconf == 0 || (n.height > 0 && target.saturating_sub(n.height) >= minconf) {
                out[n.pool as usize] += 1;
            }
        }
        out
    }

    /// What `account` can spend now with at least `minconf` confirmations,
    /// per pool, by the rules input selection applies: unspent, not held by
    /// an unmined spend, mature, non-zero; a shielded note also in the tree
    /// of the anchor a send at that depth uses (`lean_db::anchor_height`,
    /// at least one block deep: no send spends a note mined in the tip
    /// block); a transparent output worth more than its spend's marginal
    /// fee (`lean_t::MIN_VALUE_ZAT`) and not locked with `lockunspent`; a
    /// Bonsai coin (counted as transparent, as in `z_gettotalbalance`) at
    /// least one block deep and not locked. Sapling notes count (as in
    /// zcashd and `z_gettotalbalance`): `zipherd_sweepsapling` spends them,
    /// though zipherd's payments do not.
    pub fn spendable_totals(&self, account: u32, minconf: u32) -> PoolTotals {
        // Judged where `z_gettotalbalance` judges holds (never above the
        // scanned height), so a send of ours mined in a block not scanned
        // yet keeps its inputs out.
        let target = self.verified_tip() + 1;
        let anchor = crate::lean_db::anchor_height(target, minconf.max(1));
        let mut t = PoolTotals::default();
        for n in self.spendable(target).filter(|n| n.account == account && n.height <= anchor) {
            match n.pool {
                Pool::Sapling => t.sapling += n.value_zat,
                Pool::Orchard => t.orchard += n.value_zat,
                Pool::Ironwood => t.ironwood += n.value_zat,
            }
        }
        for u in &self.utxos {
            if self.taddrs[u.addr].account == account
                && u.spendable(target, minconf, zcash_client_backend::data_api::CoinbaseFilter::AllTransparentOutputs)
                && !self.utxo_held(u.pending, target)
                && !self.is_locked(account, &u.txid, u.index)
            {
                t.transparent += u.value_zat;
            }
        }
        for u in self.pq_utxos.iter().filter(|u| u.account == account) {
            if u.spendable(target, minconf.max(1))
                && !self.pq_held(u.pending, target)
                && !self.is_locked(account, &u.txid, u.index)
            {
                t.transparent += u.value_zat;
            }
        }
        t
    }

    /// `account`'s addresses: transparent ones handed out or used, Unified
    /// Addresses handed out (or paid at, for a restored wallet), bare Sapling
    /// addresses paid at, and Bonsai addresses.
    pub fn address_inventory(&self, network: &Network, account: u32) -> Result<Inventory> {
        let mut taddrs: Vec<&crate::lean_t::TAddr> =
            self.taddrs.iter().filter(|a| a.account == account && (a.used || a.exposed_at.is_some())).collect();
        taddrs.sort_by_key(|a| (a.scope, a.index));
        let pick = |scope: u8| taddrs.iter().filter(|a| a.scope == scope).map(|a| a.encoded.clone()).collect();
        let rows: Vec<(Vec<u8>, String)> = self
            .conn
            .prepare("SELECT div_index, address FROM ua_addrs WHERE account = ?1 ORDER BY div_index")?
            .query_map([account], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut unified: BTreeMap<u128, String> = rows
            .into_iter()
            .filter_map(|(b, a)| {
                let b = <[u8; 11]>::try_from(&b[..]).ok()?;
                let mut v = [0u8; 16];
                v[..11].copy_from_slice(&b);
                Some((u128::from_le_bytes(v), a))
            })
            .collect();
        // Paid at an address this store did not hand out (a restored wallet).
        let keys = self.tx_keys(network)?;
        let mut sapling = vec![];
        for a in self.received_shielded_addresses(account)? {
            let Some(j) = keys.addr(account).and_then(|k| k.index_of(network, &a)) else { continue };
            let j = {
                let mut v = [0u8; 16];
                v[..11].copy_from_slice(j.as_bytes());
                u128::from_le_bytes(v)
            };
            match Address::decode(network, &a) {
                Some(Address::Sapling(_)) => sapling.push(a),
                Some(Address::Unified(_)) => {
                    if let std::collections::btree_map::Entry::Vacant(e) = unified.entry(j) {
                        e.insert(self.listed_form(network, account, &a)?);
                    }
                }
                _ => {}
            }
        }
        sapling.sort();
        sapling.dedup();
        Ok(Inventory {
            transparent: pick(crate::lean_t::EXTERNAL),
            change: pick(crate::lean_t::INTERNAL),
            unified: unified.into_iter().collect(),
            sapling,
            post_quantum: self.pq_keys.iter().filter(|k| k.account == account).map(|k| k.address.clone()).collect(),
            seed_fingerprint: self.accounts.iter().find(|a| a.id == account).and_then(|a| a.seed_fingerprint),
        })
    }

    /// Whether `account` locked this transparent output with `lockunspent`.
    pub fn is_locked(&self, account: u32, txid: &Bytes32, index: u32) -> bool {
        !self.locked_utxos.is_empty() && self.locked_utxos.contains(&(account, *txid, index))
    }

    /// Lock (or unlock) transparent outputs of `account` for automatic input
    /// selection, in memory only (as zcashd).
    pub fn lock_utxos(&mut self, account: u32, outpoints: &[(Bytes32, u32)], unlock: bool) {
        for (txid, index) in outpoints {
            if unlock {
                self.locked_utxos.remove(&(account, *txid, *index));
            } else {
                self.locked_utxos.insert((account, *txid, *index));
            }
        }
    }

    pub fn unlock_all_utxos(&mut self, account: u32) {
        self.locked_utxos.retain(|(a, _, _)| *a != account);
    }

    /// `account`'s locked outpoints, in txid order.
    pub fn locked_utxos_of(&self, account: u32) -> Vec<(Bytes32, u32)> {
        self.locked_utxos.iter().filter(|(a, _, _)| *a == account).map(|(_, t, i)| (*t, *i)).collect()
    }
}
