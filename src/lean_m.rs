//! Mempool and pending balances in the lean store.
//!
//! **Mempool.** `refresh_mempool` asks the node for `getrawmempool`, fetches each
//! transaction it has not seen yet once, and runs it through the same
//! decryption and classification as mined history (`Store::apply_tx`):
//! - a payment to us shows in history with 0 confirmations (as in Bitcoin
//!   Core) and in the mempool-incoming balance, never as spendable;
//! - a transaction we did not send that spends one of our notes or UTXOs (a
//!   second copy of the wallet, a restored seed) marks it pending, so we never
//!   build a double spend;
//! - a transaction that leaves the mempool without being mined is forgotten
//!   (unless we sent it), and what it held pending is released.
//!
//! Unrelated transactions are only remembered as seen, with the coins they
//! spend (in memory, for as long as they stay in the mempool), so each is
//! fetched once and none costs a disk write.
//!
//! **Balances** follow the SDK wallet summary (ZIP 315: 3 confirmations for our
//! own change, 10 for received funds; transparent outputs always 10, coinbase
//! 100): a note spent by our unmined transaction no longer counts, and that
//! transaction's change counts as pending until mined.

use std::collections::{HashMap, HashSet};

use crate::net::Network;
use anyhow::{Result, anyhow};
use futures_util::StreamExt;
use serde_json::json;
use zcash_client_backend::data_api::CoinbaseFilter;
use zcash_client_backend::data_api::wallet::{ConfirmationsPolicy, TargetHeight};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::PoolType;
use zcash_protocol::consensus::{BlockHeight, BranchId};

use crate::lean::{Bytes32, Pool, Store, arr};
use crate::lean_h::{CHANGE, P_PQ, P_TRANSPARENT, RECEIVE, SEND};
use crate::node_rpc::{NodeClient, TxPresence};

/// An account's balances in zatoshis.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LeanBalances {
    /// Shielded notes deep enough to spend.
    pub spendable: u64,
    /// Mined shielded notes not deep enough yet, plus the change of our own
    /// unmined transactions.
    pub pending: u64,
    /// Shielded coinbase outputs not yet 100 blocks deep.
    pub immature: u64,
    /// Mature Sapling notes: the wallet's, but zipherd only spends Orchard
    /// and Ironwood notes, so they are in neither `spendable` nor `pending`.
    pub unspendable_sapling: u64,
    /// Shielded payments to us still in the mempool.
    pub incoming: u64,
    pub transparent_spendable: u64,
    /// Mined UTXOs not deep enough yet, plus transparent outputs to us from
    /// our own unmined transactions.
    pub transparent_pending: u64,
    /// Transparent coinbase outputs not yet 100 blocks deep.
    pub transparent_immature: u64,
    /// Transparent payments to us still in the mempool.
    pub transparent_incoming: u64,
    /// Post-quantum (Bonsai) outputs to us of our own unmined transactions
    /// (mined Bonsai coins are `Store::pq_balance`'s).
    pub pq_pending: u64,
    /// Post-quantum (Bonsai) payments to us still in the mempool.
    pub pq_incoming: u64,
    /// Notes and coins spent by a transaction that is not mined yet and can
    /// still be: in none of the buckets above (an unmined send's change is
    /// in `pending`).
    pub held: HeldBy,
}

/// An output to the wallet in a transaction not mined yet
/// ([`Store::unmined_outputs`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnminedOutput {
    /// Pool code, as `tx_outputs` numbers it (0 transparent, 2 Sapling,
    /// 3 Orchard, 4 Ironwood; never 5, Bonsai).
    pub pool: u8,
    pub txid: Bytes32,
    /// The output or action index.
    pub index: u32,
    pub value_zat: u64,
    pub is_change: bool,
    /// The address history recorded it at.
    pub address: Option<String>,
    /// The transaction is ours (Bitcoin Core's `safe`).
    pub trusted: bool,
}

/// Why an unspent note or coin may not be spent now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldReason {
    /// Our send, not mined yet.
    UnminedSend,
    /// An unsigned PCZT of ours (`walletcreatefundedpczt`), until it is
    /// sent, abandoned or expires.
    Pczt,
    /// A transaction seen in the mempool that we did not send (another copy
    /// of the wallet).
    Mempool,
}

impl HeldReason {
    pub fn name(self) -> &'static str {
        match self {
            HeldReason::UnminedSend => "unmined_send",
            HeldReason::Pczt => "pczt",
            HeldReason::Mempool => "mempool",
        }
    }

    /// SQL for the reason of a note held by `txid_col`: 0 our unmined send,
    /// 1 an open PCZT, 2 a mempool transaction.
    pub(crate) fn sql(txid_col: &str) -> String {
        format!(
            "CASE WHEN {txid_col} IN (SELECT txid FROM sent_txs WHERE dropped = 0) THEN 0
                  WHEN {txid_col} IN (SELECT txid FROM pczt_holds) THEN 1 ELSE 2 END"
        )
    }

    pub(crate) fn from_sql(v: u8) -> Self {
        match v {
            0 => HeldReason::UnminedSend,
            1 => HeldReason::Pczt,
            _ => HeldReason::Mempool,
        }
    }
}

/// Held value in zatoshis, by reason (shielded, transparent and Bonsai together).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HeldBy {
    pub unmined_sends: u64,
    pub pczt: u64,
    pub mempool: u64,
}

impl HeldBy {
    pub fn total(&self) -> u64 {
        self.unmined_sends + self.pczt + self.mempool
    }

    fn add(&mut self, reason: HeldReason, v: u64) {
        match reason {
            HeldReason::UnminedSend => self.unmined_sends += v,
            HeldReason::Pczt => self.pczt += v,
            HeldReason::Mempool => self.mempool += v,
        }
    }
}

impl LeanBalances {
    /// Everything that is ours or about to be, shielded and transparent
    /// (not `held`: what an unmined transaction spends).
    pub fn total(&self) -> u64 {
        self.spendable
            + self.pending
            + self.immature
            + self.unspendable_sapling
            + self.incoming
            + self.transparent_spendable
            + self.transparent_pending
            + self.transparent_immature
            + self.transparent_incoming
            + self.pq_pending
            + self.pq_incoming
    }
}

/// SQL for the live transaction of ours that spends the unmined transparent
/// or Bonsai output `o` (of transaction `t`) before it is mined, if any: a TEX
/// payment spends its hop's output while the hop is still unmined
/// (`held_outpoints`). `?1` is the target height; a spender that expired or
/// was dropped as invalid no longer holds it.
const HOP_SPENDER: &str = "(SELECT h.spender FROM held_outpoints h
        WHERE o.pool IN (0, 5) AND h.txid = o.txid AND h.idx = o.idx AND (h.expiry = 0 OR h.expiry >= ?1)
          AND h.spender NOT IN (SELECT txid FROM sent_txs WHERE dropped = 1))";

/// A transaction output, by transaction id (internal byte order) and index.
pub(crate) type Outpoint = (Bytes32, u32);
/// What holds a note or coin: the transaction spending it and its expiry height.
pub(crate) type Hold = (Bytes32, u32);

/// A listed coin, by its place in `Store::utxos` or `Store::pq_utxos`.
#[derive(Clone, Copy)]
pub(crate) enum Coin {
    Transparent(usize),
    Bonsai(usize),
}

impl Coin {
    /// SQL setting its hold (`?1`, `?2`; NULL for none) by outpoint (`?3`, `?4`).
    pub(crate) fn hold_sql(self) -> &'static str {
        match self {
            Coin::Transparent(_) => {
                "UPDATE utxos SET pending_txid = ?1, pending_expiry = ?2 WHERE txid = ?3 AND idx = ?4"
            }
            Coin::Bonsai(_) => {
                "UPDATE pq_utxos SET pending_txid = ?1, pending_expiry = ?2 WHERE txid = ?3 AND idx = ?4"
            }
        }
    }
}

/// Record the hold of a coin no listing has.
pub(crate) fn put_waiting_hold(
    c: &rusqlite::Connection,
    (txid, idx): &Outpoint,
    (spender, expiry): &Hold,
) -> Result<()> {
    c.prepare_cached("INSERT OR REPLACE INTO held_outpoints(txid, idx, spender, expiry) VALUES (?1, ?2, ?3, ?4)")?
        .execute(rusqlite::params![&txid[..], idx, &spender[..], expiry])?;
    Ok(())
}

/// The nullifiers `tx` reveals.
fn nullifiers(tx: &Transaction) -> Vec<(Pool, Bytes32)> {
    let mut keys = vec![];
    if let Some(b) = tx.sapling_bundle() {
        keys.extend(b.shielded_spends().iter().map(|s| (Pool::Sapling, s.nullifier().0)));
    }
    if let Some(b) = tx.orchard_bundle() {
        keys.extend(b.actions().iter().map(|a| (Pool::Orchard, a.nullifier().to_bytes())));
    }
    if let Some(b) = tx.ironwood_bundle() {
        keys.extend(b.actions().iter().map(|a| (Pool::Ironwood, a.nullifier().to_bytes())));
    }
    keys
}

/// What `txs` spend: nullifiers, and transparent and Bonsai (v7
/// post-quantum) outpoints, each with the hold its transaction puts on it.
type Spends = (HashMap<(Pool, Bytes32), Hold>, HashMap<Outpoint, Hold>);

/// What our transactions that may be mined spend ([`Store::claims`]).
#[derive(Default)]
pub(crate) struct Claims {
    nfs: HashMap<(Pool, Bytes32), Hold>,
    coins: HashMap<Outpoint, Hold>,
    holders: HashSet<Bytes32>,
}

fn spends_of(txs: &[&Transaction]) -> Spends {
    let (mut nfs, mut coins) = (HashMap::new(), HashMap::new());
    for tx in txs {
        let hold = (*tx.txid().as_ref(), u32::from(tx.expiry_height()));
        nfs.extend(nullifiers(tx).into_iter().map(|k| (k, hold)));
        coins.extend(coin_inputs(tx).map(|k| (k, hold)));
    }
    (nfs, coins)
}

/// The transparent and Bonsai outpoints `tx` spends.
pub(crate) fn coin_inputs(tx: &Transaction) -> impl Iterator<Item = Outpoint> + '_ {
    let t = tx.transparent_bundle().filter(|_| !tx.is_coinbase()).into_iter().flat_map(|b| b.vin.iter());
    let pq = tx.pq_parts().into_iter().flat_map(|p| p.inputs().iter());
    t.map(|i| (*i.prevout().hash(), i.prevout().n())).chain(pq.map(|i| (*i.prevout().hash(), i.prevout().n())))
}

/// Create `tx_inputs`: what each send and unsigned PCZT of ours spends, notes
/// by pool and nullifier, coins by outpoint (pool [`COIN`]), until a reorg can
/// no longer matter. A note or coin has one hold, which a reorg, a competing
/// transaction or a later send can take from a transaction of ours that is
/// still, or again, mineable: this record is what gives it back
/// ([`Store::rehold_inputs`]). A PCZT from before 0.6.5 gets it here from its
/// holds, a send from its raw bytes ([`Store::record_inputs`]).
pub(crate) fn migrate_tx_inputs(conn: &rusqlite::Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS tx_inputs(
           txid BLOB NOT NULL, pool INTEGER NOT NULL, id BLOB NOT NULL, idx INTEGER NOT NULL, expiry INTEGER NOT NULL,
           PRIMARY KEY(txid, pool, id, idx)) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS tx_inputs_expiry ON tx_inputs(expiry);
         -- The sends not mined yet, without reading the others or raw bytes.
         CREATE INDEX IF NOT EXISTS sent_txs_unmined ON sent_txs(mined_height, dropped, expiry_height, txid);",
    )?;
    const NEW: &str = "(SELECT txid FROM pczt_holds WHERE txid NOT IN (SELECT txid FROM tx_inputs)
                          AND txid NOT IN (SELECT txid FROM sent_txs))";
    if !conn.prepare(&format!("SELECT 1 FROM {NEW}"))?.exists([])? {
        return Ok(());
    }
    // One statement: a PCZT gets all of its inputs or, stopped here, none.
    conn.execute(
        &format!(
            "INSERT OR IGNORE INTO tx_inputs(txid, pool, id, idx, expiry)
             SELECT pending_txid, pool, nf, 0, pending_expiry FROM notes WHERE pending_txid IN {NEW}
             UNION SELECT spender, pool, nf, 0, expiry FROM held_nullifiers WHERE spender IN {NEW}
             UNION SELECT pending_txid, {COIN}, txid, idx, pending_expiry FROM utxos WHERE pending_txid IN {NEW}
             UNION SELECT pending_txid, {COIN}, txid, idx, pending_expiry FROM pq_utxos WHERE pending_txid IN {NEW}
             UNION SELECT spender, {COIN}, txid, idx, expiry FROM held_outpoints WHERE spender IN {NEW}"
        ),
        [],
    )?;
    Ok(())
}

/// `tx_inputs.pool` of a transparent or Bonsai coin.
pub(crate) const COIN: u8 = 255;

/// How many older sends [`Store::record_inputs`] holds in memory at once.
pub(crate) const RECORD_PAGE: usize = 500;

/// Record what the transaction `txid` of ours spends.
pub(crate) fn put_inputs(
    c: &rusqlite::Connection,
    txid: &Bytes32,
    expiry: u32,
    nfs: &[(Pool, Bytes32)],
    coins: &[Outpoint],
) -> Result<()> {
    let mut q =
        c.prepare_cached("INSERT OR IGNORE INTO tx_inputs(txid, pool, id, idx, expiry) VALUES (?1, ?2, ?3, ?4, ?5)")?;
    for (pool, nf) in nfs {
        q.execute(rusqlite::params![&txid[..], *pool as u8, &nf[..], 0, expiry])?;
    }
    for (id, idx) in coins {
        q.execute(rusqlite::params![&txid[..], COIN, &id[..], idx, expiry])?;
    }
    Ok(())
}

/// Record the unsigned PCZT `txid` and what it spends.
pub(crate) fn put_pczt(
    c: &rusqlite::Connection,
    txid: &Bytes32,
    expiry: u32,
    nfs: &[(Pool, Bytes32)],
    coins: &[Outpoint],
) -> Result<()> {
    c.execute(
        "INSERT INTO pczt_holds(txid, expiry_height) VALUES (?1, ?2)
         ON CONFLICT(txid) DO UPDATE SET expiry_height = excluded.expiry_height WHERE expiry_height != excluded.expiry_height",
        rusqlite::params![&txid[..], expiry],
    )?;
    put_inputs(c, txid, expiry, nfs, coins)
}

/// Whether the transaction of this hold can still be mined at `target`.
pub(crate) fn live(pending: Option<Hold>, target: u32) -> bool {
    pending.is_some_and(|(_, exp)| exp == 0 || exp >= target)
}

fn coin_held(pending: Option<Hold>, target: u32, listed: Option<u32>) -> bool {
    live(pending, target) || pending.is_some_and(|(_, exp)| listed.is_none_or(|h| h < exp))
}

impl Store {
    /// Whether a transparent coin with this `pending` spend is held at
    /// `target` (a next block's height). The scan passing the spend's expiry
    /// is not enough to release it: the spend may be mined in a block the
    /// node's coin listing has not covered yet, so a listing good to the
    /// expiry must still report the coin. No listing recorded (a store from
    /// before 0.6.2, until its first refresh): held.
    pub(crate) fn utxo_held(&self, pending: Option<(Bytes32, u32)>, target: u32) -> bool {
        coin_held(pending, target, self.utxos_checked_at)
    }

    /// As [`Store::utxo_held`], for post-quantum (Bonsai) coins.
    pub(crate) fn pq_held(&self, pending: Option<(Bytes32, u32)>, target: u32) -> bool {
        coin_held(pending, target, self.pq_checked_at)
    }

    /// The height balances and holds are judged at (the next block is one
    /// above): the node's tip, but never above what the wallet has scanned.
    /// While the scanner catches up (a restart behind the node, a failed
    /// pass) a send of ours may already be mined in a block not scanned yet:
    /// judged at the node's tip its hold would look expired and the note it
    /// spent spendable again. Sends select at the scanned height too
    /// (`Store::select_tip`).
    pub(crate) fn verified_tip(&self) -> u32 {
        match (self.chain_tip, self.scanned_height()) {
            (Some(t), Some(s)) => t.min(s),
            (t, s) => s.or(t).unwrap_or(0),
        }
    }

    /// The height a transaction's inputs and anchor are chosen at: that
    /// balances and holds are judged at, once something is scanned.
    pub(crate) fn select_tip(&self) -> Option<u32> {
        self.scanned_height().map(|_| self.verified_tip())
    }

    /// Our sends, without those dropped as invalid (`Store::drop_dead_send`)
    /// unless `with_dropped`.
    pub(crate) fn sent_txids_with(&self, with_dropped: bool) -> Result<HashSet<Bytes32>> {
        self.conn
            .prepare("SELECT txid FROM sent_txs WHERE dropped = 0 OR ?1")?
            .query_map([with_dropped], |r| r.get::<_, Vec<u8>>(0))?
            .map(|r| arr(&r?))
            .collect()
    }

    pub(crate) fn sent_txids(&self) -> Result<HashSet<Bytes32>> {
        self.conn
            .prepare("SELECT txid FROM sent_txs WHERE dropped = 0")?
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .map(|r| arr(&r?))
            .collect()
    }

    /// Unsigned PCZTs of ours (their inputs stay held although the
    /// transaction is in no mempool yet): those still open, and those that
    /// ended with their expiry height. One ends once the wallet has scanned
    /// its expiry by the reorg window (it holds nothing past its expiry, but a
    /// shorter chain makes it mineable again) and, if it spends coins, a
    /// listing has covered it (`waiting`: the holds of coins not listed).
    fn pczts(&self, waiting: &[(Outpoint, Hold)]) -> Result<(HashSet<Bytes32>, Vec<Hold>)> {
        let tip = self.verified_tip();
        let target = tip + 1;
        let rows: Vec<(Vec<u8>, u32)> = self
            .conn
            .prepare_cached("SELECT txid, expiry_height FROM pczt_holds")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let (mut open, mut ended) = (HashSet::new(), vec![]);
        for (txid, expiry) in rows {
            let txid = arr(&txid)?;
            let its = |p: Option<Hold>| p.is_some_and(|(t, _)| t == txid);
            let holds_coins = || {
                self.utxos.iter().any(|u| its(u.pending) && self.utxo_held(u.pending, target))
                    || self.pq_utxos.iter().any(|u| its(u.pending) && self.pq_held(u.pending, target))
                    || waiting.iter().any(|(_, h)| h.0 == txid && self.unlisted_held(Some(*h), target))
            };
            if expiry.saturating_add(crate::lean::REORG_DEPTH) > tip || holds_coins() {
                open.insert(txid);
            } else {
                ended.push((txid, expiry));
            }
        }
        Ok((open, ended))
    }

    /// As [`Store::utxo_held`], for a coin no listing has: its kind is
    /// unknown, so the listings of both kinds this wallet has keys for count.
    fn unlisted_held(&self, pending: Option<Hold>, target: u32) -> bool {
        live(pending, target)
            || !self.taddrs.is_empty() && self.utxo_held(pending, target)
            || !self.pq_keys.is_empty() && self.pq_held(pending, target)
    }

    /// The holds waiting for their coin to be listed (`held_outpoints`).
    fn waiting_holds(&self) -> Result<Vec<(Outpoint, Hold)>> {
        self.conn
            .prepare_cached("SELECT txid, idx, spender, expiry FROM held_outpoints")?
            .query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u32>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, u32>(3)?))
            })?
            .map(|r| {
                let (t, i, spender, expiry) = r?;
                Ok(((arr(&t)?, i), (arr(&spender)?, expiry)))
            })
            .collect()
    }

    /// Whether the scanned chain has `txid` in a block.
    fn scanned_mined(&self, txid: &Bytes32) -> Result<bool> {
        Ok(self
            .conn
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM txs WHERE txid = ?1 AND height IS NOT NULL)")?
            .query_row([&txid[..]], |r| r.get(0))?)
    }

    /// Transactions already seen mined (their notes, UTXOs or Bonsai coins
    /// are in the store) while an unmined copy may still be around: the node
    /// reports the block's UTXOs before it evicts the transaction from its
    /// mempool, so its outputs must not be counted twice.
    fn mined_txids(&self) -> HashSet<&[u8]> {
        self.notes
            .iter()
            .map(|n| &n.txid[..])
            .chain(self.utxos.iter().map(|u| &u.txid[..]))
            .chain(self.pq_utxos.iter().map(|u| &u.txid[..]))
            .collect()
    }

    /// Unmined transactions spending `account`'s notes, UTXOs or Bonsai
    /// coins: ours even when another program built them (a restored copy, a
    /// signer elsewhere), so their outputs back to us replace what they
    /// spend.
    fn funded_by(&self, account: u32) -> HashSet<&[u8]> {
        self.notes
            .iter()
            .filter(|n| n.account == account && n.spent.is_none())
            .filter_map(|n| n.pending.as_ref().map(|p| &p.0[..]))
            .chain(
                self.utxos
                    .iter()
                    .filter(|u| self.taddrs[u.addr].account == account)
                    .filter_map(|u| u.pending.as_ref().map(|p| &p.0[..])),
            )
            .chain(
                self.pq_utxos
                    .iter()
                    .filter(|u| u.account == account)
                    .filter_map(|u| u.pending.as_ref().map(|p| &p.0[..])),
            )
            .collect()
    }

    /// Why the note or coin held by the transaction `holder` is held.
    pub(crate) fn held_reason(&self, holder: &Bytes32) -> Result<HeldReason> {
        let v = self
            .conn
            .prepare_cached(&format!("SELECT {}", HeldReason::sql("?1")))?
            .query_row([&holder[..]], |r| r.get(0))?;
        Ok(HeldReason::from_sql(v))
    }

    /// Balances of `account` for a transaction landing at the next block.
    pub fn balances(&self, account: u32, policy: ConfirmationsPolicy) -> Result<LeanBalances> {
        let tip = self.verified_tip();
        let target_h = tip + 1;
        let target = TargetHeight::from(BlockHeight::from_u32(target_h));
        let mut b = LeanBalances::default();
        let sent = self.sent_txids()?;
        let pczts: HashSet<Bytes32> = self
            .conn
            .prepare_cached("SELECT txid FROM pczt_holds")?
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .map(|r| arr(&r?))
            .collect::<Result<_>>()?;
        let reason = |t: &Bytes32| {
            if sent.contains(t) {
                HeldReason::UnminedSend
            } else if pczts.contains(t) {
                HeldReason::Pczt
            } else {
                HeldReason::Mempool
            }
        };
        // A note above the anchor cannot be spent yet (as in the SDK summary).
        let anchor = crate::lean_db::anchor_height(target_h, policy.trusted().get());
        for n in self.notes.iter().filter(|n| n.account == account && n.spent.is_none()) {
            // Spent by our (or a mempool) transaction that can still be mined.
            if let Some((t, exp)) = n.pending
                && (exp == 0 || exp >= target_h)
            {
                b.held.add(reason(&t), n.value_zat);
                continue;
            }
            let wait = policy.confirmations_until_spendable(
                target,
                PoolType::Shielded(n.pool.protocol()),
                Some(if n.scope == 1 { zip32::Scope::Internal } else { zip32::Scope::External }),
                Some(BlockHeight::from_u32(n.height)),
                false,
                None,
                false,
            );
            if !n.mature_at(target_h) {
                b.immature += n.value_zat;
            } else if n.pool == Pool::Sapling {
                b.unspendable_sapling += n.value_zat;
            } else if wait == 0 && n.height <= anchor {
                b.spendable += n.value_zat;
            } else {
                b.pending += n.value_zat;
            }
        }
        let min_conf = if policy.allow_zero_conf_shielding() { 0 } else { u32::from(policy.untrusted()) };
        for u in self.utxos.iter().filter(|u| self.taddrs[u.addr].account == account) {
            if let Some((t, _)) = u.pending
                && self.utxo_held(u.pending, target_h)
            {
                b.held.add(reason(&t), u.value_zat);
                continue;
            }
            if u.coinbase && target_h.saturating_sub(u.height) < crate::lean_t::COINBASE_MATURITY {
                b.transparent_immature += u.value_zat;
            } else if u.spendable(target_h, min_conf, CoinbaseFilter::AllTransparentOutputs) {
                b.transparent_spendable += u.value_zat;
            } else {
                b.transparent_pending += u.value_zat;
            }
        }
        // Bonsai coins not held are `pq_balance`'s.
        for u in self.pq_utxos.iter().filter(|u| u.account == account && self.pq_held(u.pending, target_h)) {
            if let Some((t, _)) = u.pending {
                b.held.add(reason(&t), u.value_zat);
            }
        }
        // Unmined transactions that have not expired: our own sends' outputs
        // back to us are pending; others' payments to us are incoming. An
        // output a live transaction of ours already spends (the one-time hop
        // of a TEX payment, spent by the payment) is held by that spender,
        // as it is once mined: it is not ours to spend again.
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT o.pool, o.kind, o.value_zat, t.txid IN (SELECT txid FROM sent_txs WHERE account = ?2), t.txid,
                    {HOP_SPENDER}
             FROM tx_outputs o JOIN txs t ON t.txid = o.txid
             WHERE t.height IS NULL AND (t.expiry = 0 OR t.expiry >= ?1) AND o.account = ?2 AND o.kind IN (?3, ?4)
               AND t.txid NOT IN (SELECT txid FROM sent_txs WHERE dropped = 1)"
        ))?;
        let rows = q
            .query_map(rusqlite::params![target_h, account, RECEIVE, CHANGE], |r| {
                Ok((
                    r.get::<_, u8>(0)?,
                    r.get::<_, u8>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, bool>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // A transaction already seen mined (its notes or UTXOs are in the
        // store) while its unmined copy is still around: the node reports the
        // block's UTXOs before it evicts the transaction from its mempool.
        // Counting both would show the payment twice.
        let mined = self.mined_txids();
        // A transaction spending this account's notes or UTXOs is ours even
        // when another program built it (a restored copy, a signer elsewhere):
        // its outputs back to us replace what it spends, so they are pending
        // like our own sends' change, not someone else's unconfirmed payment.
        let funded = self.funded_by(account);
        for (pool, _kind, value, ours, txid, spender) in rows {
            if mined.contains(&txid[..]) {
                continue;
            }
            let v = u64::try_from(value)?;
            if let Some(spender) = spender {
                b.held.add(reason(&arr(&spender)?), v);
                continue;
            }
            let ours = ours || funded.contains(&txid[..]);
            match (pool, ours) {
                (P_TRANSPARENT, true) => b.transparent_pending += v,
                (P_TRANSPARENT, false) => b.transparent_incoming += v,
                // A Bonsai output is a transparent-like coin, reported with
                // the mined Bonsai coins once mined: not shielded funds.
                (P_PQ, true) => b.pq_pending += v,
                (P_PQ, false) => b.pq_incoming += v,
                (_, true) => b.pending += v,
                (_, false) => b.incoming += v,
            }
        }
        Ok(b)
    }

    /// `z_gettotalbalance`'s sums for `account`, (transparent, private), in
    /// zatoshis, as zcashd counts them: every unspent output of the wallet
    /// with at least `minconf` confirmations, whatever its size or whether it
    /// is change; immature coinbase and outputs our unmined transactions
    /// spend are left out. With `minconf` 0 the outputs of unmined
    /// transactions to us count too (our sends' change and payments seen in
    /// the mempool).
    pub fn total_balance(&self, account: u32, minconf: u32) -> Result<(u64, u64)> {
        let tip = self.verified_tip();
        let target = tip + 1;
        // Nothing mined above the node's tip counts, whatever `minconf`.
        let deep =
            |height: u32| height < target && (minconf == 0 || (height > 0 && target.saturating_sub(height) >= minconf));
        let held = |p: Option<(Bytes32, u32)>| p.is_some_and(|(_, exp)| exp == 0 || exp >= target);
        let private: u64 = self
            .notes
            .iter()
            .filter(|n| n.account == account && n.spent.is_none() && !held(n.pending))
            // Sapling notes count, as in zcashd (scripts reconcile against
            // this total), though zipherd does not spend them.
            .filter(|n| n.mature_at(target) && deep(n.height))
            .map(|n| n.value_zat)
            .sum();
        let mut transparent: u64 = self
            .utxos
            .iter()
            .filter(|u| self.taddrs[u.addr].account == account && !self.utxo_held(u.pending, target))
            .filter(|u| !u.coinbase || target.saturating_sub(u.height) >= crate::lean_t::COINBASE_MATURITY)
            .filter(|u| deep(u.height))
            .map(|u| u.value_zat)
            .sum();
        let mut private = private;
        if minconf == 0 {
            let mined = self.mined_txids();
            // As in `balances`: an output a live send of ours spends (a TEX
            // hop) is not the wallet's any more.
            let rows: Vec<(u8, i64, Vec<u8>)> = self
                .conn
                .prepare_cached(&format!(
                    "SELECT o.pool, o.value_zat, t.txid FROM tx_outputs o JOIN txs t ON t.txid = o.txid
                     WHERE t.height IS NULL AND (t.expiry = 0 OR t.expiry >= ?1) AND o.account = ?2
                       AND o.kind IN (?3, ?4) AND t.txid NOT IN (SELECT txid FROM sent_txs WHERE dropped = 1)
                       AND {HOP_SPENDER} IS NULL"
                ))?
                .query_map(rusqlite::params![target, account, RECEIVE, CHANGE], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (pool, value, txid) in rows {
                if mined.contains(&txid[..]) {
                    continue;
                }
                let v = u64::try_from(value)?;
                // Bonsai coins count as transparent, as once mined.
                if pool == P_TRANSPARENT || pool == P_PQ { transparent += v } else { private += v }
            }
        }
        Ok((transparent, private))
    }

    /// `account`'s outputs in transactions not mined yet that can still be
    /// (`listunspent` with `minconf` 0), as `balances` counts them in
    /// `pending` and `incoming`: transparent and shielded outputs to us (not
    /// Bonsai), leaving out those of a transaction already seen mined, of a
    /// dropped send of ours, and those a live transaction of ours already
    /// spends, and zero-value outputs (as mined notes are not listed).
    /// `trusted` when the transaction is this account's (its send, or one
    /// spending its notes or coins; another account sharing the store does
    /// not count): Bitcoin Core's `safe`. Nothing here is
    /// spendable: sends only spend mined notes and coins.
    pub fn unmined_outputs(&self, account: u32) -> Result<Vec<UnminedOutput>> {
        let target = self.verified_tip() + 1;
        // (pool, idx, kind, address, value, sent by us, txid)
        type Row = (u8, u32, u8, Option<String>, i64, bool, Vec<u8>);
        let rows: Vec<Row> = self
            .conn
            .prepare_cached(&format!(
                "SELECT o.pool, o.idx, o.kind, o.address, o.value_zat,
                        t.txid IN (SELECT txid FROM sent_txs WHERE account = ?2), t.txid
                 FROM tx_outputs o JOIN txs t ON t.txid = o.txid
                 WHERE t.height IS NULL AND (t.expiry = 0 OR t.expiry >= ?1) AND o.account = ?2
                   AND o.kind IN (?3, ?4) AND o.pool IN (0, 2, 3, 4) AND o.value_zat > 0
                   AND t.txid NOT IN (SELECT txid FROM sent_txs WHERE dropped = 1)
                   AND {HOP_SPENDER} IS NULL
                 ORDER BY t.txid, o.pool, o.idx"
            ))?
            .query_map(rusqlite::params![target, account, RECEIVE, CHANGE], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mined = self.mined_txids();
        // As in `balances`: a transaction spending this account's notes or
        // coins is ours even when another program built it.
        let funded = self.funded_by(account);
        let mut out = Vec::new();
        for (pool, index, kind, address, value, ours, txid) in rows {
            if mined.contains(&txid[..]) {
                continue;
            }
            let trusted = ours || funded.contains(&txid[..]);
            out.push(UnminedOutput {
                pool,
                txid: arr(&txid)?,
                index,
                value_zat: u64::try_from(value)?,
                is_change: kind == CHANGE,
                address,
                trusted,
            });
        }
        Ok(out)
    }

    /// Hold back our notes and coins that `tx`, a send of ours, spends.
    /// Returns how many notes and listed coins it did not hold before.
    pub(crate) fn hold_spent_by(&mut self, tx: &Transaction) -> Result<usize> {
        self.hold_own(tx, false)
    }

    /// [`Self::hold_spent_by`]; `revive`: a send dropped as invalid, ours
    /// again in the same SQLite transaction (never one without the other).
    pub(crate) fn hold_own(&mut self, tx: &Transaction, revive: bool) -> Result<usize> {
        self.put_inputs_of(std::slice::from_ref(tx))?;
        let (nfs, coins) = spends_of(&[tx]);
        self.hold_spends(&nfs, &coins, Some((*tx.txid().as_ref(), revive)))
    }

    fn put_inputs_of(&self, txs: &[Transaction]) -> Result<()> {
        let t = self.conn.unchecked_transaction()?;
        for tx in txs {
            let coins: Vec<Outpoint> = coin_inputs(tx).collect();
            put_inputs(&t, tx.txid().as_ref(), u32::from(tx.expiry_height()), &nullifiers(tx), &coins)?;
        }
        t.commit()?;
        Ok(())
    }

    /// Record what the sends without such a record spend that a reorg can
    /// still make mineable: those of a build before 0.6.5, also one used in
    /// between. Dropped and mined ones too: they can be revived or undone.
    pub(crate) fn record_inputs(&self, network: &Network) -> Result<()> {
        let missing: Vec<Vec<u8>> = self
            .conn
            .prepare_cached(
                "SELECT txid FROM (
                   SELECT txid, expiry_height FROM sent_txs INDEXED BY sent_txs_unmined WHERE mined_height IS NULL
                   UNION ALL
                   SELECT txid, expiry_height FROM sent_txs INDEXED BY sent_txs_unmined WHERE mined_height >= ?1) s
                 WHERE (expiry_height = 0 OR expiry_height >= ?1)
                   AND NOT EXISTS (SELECT 1 FROM tx_inputs i WHERE i.txid = s.txid)",
            )?
            .query_map([self.final_height()], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        // A page at a time: before the first coin listing of an old store
        // this is every send it ever made. What is saved is not asked again.
        for page in missing.chunks(RECORD_PAGE) {
            let mut txs = Vec::with_capacity(page.len());
            for txid in page {
                let (raw, target): (Vec<u8>, u32) = self
                    .conn
                    .prepare_cached("SELECT raw, target_height FROM sent_txs WHERE txid = ?1")?
                    .query_row([txid], |r| Ok((r.get(0)?, r.get(1)?)))?;
                match Transaction::read(&raw[..], BranchId::for_height(network, BlockHeight::from_u32(target))) {
                    Ok(tx) => txs.push(tx),
                    Err(e) => tracing::warn!("a recorded send does not parse ({e}); its inputs are not held again"),
                }
            }
            if !txs.is_empty() {
                self.put_inputs_of(&txs)?;
            }
        }
        Ok(())
    }

    /// Remember what `txs` (mempool transactions of others) spend, and hold
    /// back what of it is ours.
    pub(crate) fn see_mempool(&mut self, txs: &[&Transaction]) -> Result<usize> {
        let (nfs, coins) = spends_of(txs);
        self.mempool_nfs.extend(nfs);
        self.mempool_spends.extend(coins);
        self.hold_mempool_spends()
    }

    /// Hold back our notes and coins that the mempool transactions of others
    /// spend, judged again from all of them: one may spend an output only now
    /// known to be ours, or what a send or PCZT of ours held until it expired
    /// or was released. Writes only what changed.
    pub(crate) fn hold_mempool_spends(&mut self) -> Result<usize> {
        let nfs = std::mem::take(&mut self.mempool_nfs);
        let coins = std::mem::take(&mut self.mempool_spends);
        let held = self.hold_spends(&nfs, &coins, None);
        self.mempool_nfs = nfs;
        self.mempool_spends = coins;
        held
    }

    /// The height both the scan and the coin listings reach. Coins that no
    /// listing with a height reported yet (a store from before 0.6.2) are held
    /// whatever the scan passed: 0. With none of them (after a rescan), none
    /// can be taken for free.
    fn listed_tip(&self) -> u32 {
        let of = |at: Option<u32>, keys: bool, coins: bool| at.or(coins.then_some(0)).filter(|_| keys);
        let listed = of(self.utxos_checked_at, !self.taddrs.is_empty(), !self.utxos.is_empty());
        let pq = of(self.pq_checked_at, !self.pq_keys.is_empty(), !self.pq_utxos.is_empty());
        listed.into_iter().chain(pq).fold(self.verified_tip(), u32::min)
    }

    /// What expired or was mined below this is so for good: no reorg goes
    /// deeper.
    fn final_height(&self) -> u32 {
        self.listed_tip().saturating_sub(crate::lean::REORG_DEPTH)
    }

    /// What our sends and unsigned PCZTs that may be mined (again) spend, but
    /// for `except`, each with the hold of the one that expires last. Costs by
    /// how many are not mined, not by how many there ever were.
    pub(crate) fn claims(&self, except: Option<&Bytes32>) -> Result<Claims> {
        let mut c = Claims::default();
        // A PCZT we sent is judged as that send: one dropped as invalid holds
        // nothing. History has a PCZT signed and sent elsewhere.
        let holders: Vec<(Vec<u8>, u32)> = self
            .conn
            .prepare_cached(
                // Each arm seeks in the index: expired ones stay in it for good.
                // One mined in a block no coin listing has covered still holds
                // its coins: they are listed until then.
                "SELECT txid, expiry_height FROM (
                   SELECT txid, expiry_height FROM sent_txs INDEXED BY sent_txs_unmined
                     WHERE mined_height IS NULL AND dropped = 0 AND expiry_height = 0
                   UNION ALL SELECT txid, expiry_height FROM sent_txs INDEXED BY sent_txs_unmined
                     WHERE mined_height IS NULL AND dropped = 0 AND expiry_height >= MAX(?1, 1)
                   UNION ALL SELECT txid, expiry_height FROM pczt_holds p
                     WHERE (expiry_height = 0 OR expiry_height >= ?1)
                       AND NOT EXISTS (SELECT 1 FROM sent_txs s WHERE s.txid = p.txid)) h
                 WHERE NOT EXISTS (SELECT 1 FROM txs t WHERE t.txid = h.txid AND t.height <= ?2)
                 UNION ALL SELECT txid, expiry_height FROM sent_txs INDEXED BY sent_txs_unmined
                   WHERE mined_height > ?2",
            )?
            .query_map([self.final_height(), self.listed_tip()], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        // One an expired PCZT and a later send both spend: the one that can be
        // mined longest holds it (0: for good).
        fn claim<K: std::hash::Hash + Eq>(m: &mut HashMap<K, Hold>, k: K, hold: Hold) {
            let last = |h: &Hold| h.1.wrapping_sub(1);
            let h = m.entry(k).or_insert(hold);
            if last(&hold) > last(h) {
                *h = hold;
            }
        }
        let mut q = self.conn.prepare_cached("SELECT pool, id, idx FROM tx_inputs WHERE txid = ?1")?;
        for (txid, expiry) in holders {
            let hold = (arr(&txid)?, expiry);
            if except == Some(&hold.0) {
                continue;
            }
            c.holders.insert(hold.0);
            let mut rows = q.query([&txid])?;
            while let Some(r) = rows.next()? {
                let (pool, id): (u8, Vec<u8>) = (r.get(0)?, r.get(1)?);
                // A damaged row must not keep the store from opening.
                let Ok(id) = arr(&id) else {
                    tracing::error!("what our transaction {} spends is damaged", crate::history::display_hex(&hold.0));
                    continue;
                };
                match (pool, Pool::from_u8(pool)) {
                    (COIN, _) => claim(&mut c.coins, (id, r.get(2)?), hold),
                    (_, Ok(p)) => claim(&mut c.nfs, (p, id), hold),
                    _ => tracing::error!(
                        "our transaction {} spends in pool {pool}?",
                        crate::history::display_hex(&hold.0)
                    ),
                }
            }
        }
        Ok(c)
    }

    /// Forget what transactions spend that no reorg can make mineable again.
    /// Only for what is saved: a height scanned but lost in a stop would have
    /// taken records along that the height on disk still needs.
    pub(crate) fn prune_inputs(&self) -> Result<()> {
        self.conn
            .prepare_cached(
                "DELETE FROM tx_inputs WHERE (expiry > 0 AND expiry < ?1) OR (expiry = 0 AND EXISTS (
                   SELECT 1 FROM sent_txs s WHERE s.txid = tx_inputs.txid AND s.mined_height < ?1))",
            )?
            .execute([self.final_height()])?;
        Ok(())
    }

    /// Hold what our sends and unsigned PCZTs that can still be mined spend,
    /// wherever nothing of ours holds it: after a reorg brought a note or coin
    /// back, or made an expired one mineable again. Returns how many notes and
    /// listed coins it did not hold.
    pub(crate) fn rehold_inputs(&mut self) -> Result<usize> {
        // A new or emptied store has no note or coin to hold yet, and no
        // height to judge by.
        if self.chain_tip.or(self.scanned_height()).is_none() {
            return Ok(0);
        }
        let Claims { mut nfs, mut coins, holders } = self.claims(None)?;
        let target = self.verified_tip() + 1;
        let ours = |p: Option<Hold>| p.is_some_and(|(t, _)| holders.contains(&t));
        // Nearly always all of them are held already, or not here (yet).
        nfs.retain(|k, h| {
            let note = self.by_nf.get(k).map(|&i| &self.notes[i]);
            live(Some(*h), target)
                && note.is_some_and(|n| n.spent.is_none() && !(ours(n.pending) && live(n.pending, target)))
        });
        if !coins.is_empty() {
            let listed = self.listed_coins(&coins.keys().copied().collect());
            let waiting: HashMap<Outpoint, Hold> = self.waiting_holds()?.into_iter().collect();
            coins.retain(|k, h| {
                let (now, at) = match listed.get(k) {
                    Some(&Coin::Transparent(i)) => (self.utxos[i].pending, Some(self.utxos_checked_at)),
                    Some(&Coin::Bonsai(i)) => (self.pq_utxos[i].pending, Some(self.pq_checked_at)),
                    None => (waiting.get(k).copied(), None),
                };
                let counts = |p| at.map_or_else(|| self.unlisted_held(p, target), |at| coin_held(p, target, at));
                // One that expired, unless a block not listed yet has it, does
                // not take the coin from a transaction that can be mined.
                counts(Some(*h)) && !(counts(now) && (ours(now) || !live(Some(*h), target)))
            });
        }
        self.hold_spends(&nfs, &coins, None)
    }

    /// The hold of a coin in a listing good to `at`: the one known; once that
    /// no longer counts, that of another transaction of ours spending it, else
    /// of one in the mempool.
    pub(crate) fn next_hold(
        &self,
        coin: &Outpoint,
        known: Option<Hold>,
        at: Option<u32>,
        claims: &Claims,
    ) -> Option<Hold> {
        let target = self.verified_tip() + 1;
        let claimed = claims.coins.get(coin).copied().filter(|h| coin_held(Some(*h), target, at));
        let known = if coin_held(known, target, at) { known } else { claimed.or(known) };
        self.listed_hold(coin, known, at)
    }

    /// The hold of a coin the node lists: the one known, or, once that no
    /// longer counts (`at`: the listing's height), the mempool transaction
    /// spending the coin.
    pub(crate) fn listed_hold(&self, coin: &Outpoint, known: Option<Hold>, at: Option<u32>) -> Option<Hold> {
        let target = self.verified_tip() + 1;
        match self.mempool_spends.get(coin) {
            Some(&m) if coin_held(Some(m), target, at) && !coin_held(known, target, at) => Some(m),
            _ => known,
        }
    }

    /// Which of `wanted` are listed coins of ours, in one pass over the coins.
    pub(crate) fn listed_coins(&self, wanted: &HashSet<Outpoint>) -> HashMap<Outpoint, Coin> {
        if wanted.is_empty() {
            return HashMap::new();
        }
        // Most coins are ruled out by two bytes of their txid, without hashing.
        let mut maybe = vec![0u64; 1024];
        let bit = |t: &Bytes32| (usize::from(t[0]) << 2 | usize::from(t[1] >> 6), t[1] & 63);
        for (t, _) in wanted {
            let (w, b) = bit(t);
            maybe[w] |= 1 << b;
        }
        let hit = |k: &Outpoint| {
            let (w, b) = bit(&k.0);
            maybe[w] >> b & 1 == 1 && wanted.contains(k)
        };
        let t = self.utxos.iter().enumerate().map(|(i, u)| ((u.txid, u.index), Coin::Transparent(i)));
        let pq = self.pq_utxos.iter().enumerate().map(|(i, u)| ((u.txid, u.index), Coin::Bonsai(i)));
        t.chain(pq).filter(|(k, _)| hit(k)).collect()
    }

    /// Our unmined transparent and Bonsai outputs.
    fn own_unmined_coins(&self) -> Result<HashSet<Outpoint>> {
        self.conn
            .prepare_cached(
                "SELECT o.txid, o.idx FROM txs t JOIN tx_outputs o ON o.txid = t.txid
                 WHERE t.height IS NULL AND o.pool IN (?1, ?2) AND o.kind != ?3",
            )?
            .query_map([P_TRANSPARENT, P_PQ, SEND], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u32>(1)?)))?
            .map(|r| {
                let (t, i) = r?;
                Ok((arr(&t)?, i))
            })
            .collect()
    }

    /// Hold back our notes and coins among these spends, all saved together.
    /// `own`: they are those of this send of ours (`true`: revived with them).
    /// Nothing is written for what does not involve the wallet: most of the
    /// mempool, and each write waits for the disk with the store locked.
    fn hold_spends(
        &mut self,
        nfs: &HashMap<(Pool, Bytes32), Hold>,
        spent: &HashMap<Outpoint, Hold>,
        own: Option<(Bytes32, bool)>,
    ) -> Result<usize> {
        if own.is_none() && nfs.is_empty() && spent.is_empty() {
            return Ok(0);
        }
        // A hold never moves from a live send of ours to another transaction
        // (a dropped send seen again, a copy elsewhere): the live one keeps it,
        // so releasing the other never frees what the live send spends. An
        // unexpired PCZT waiting for its signature is one too: were its hold
        // moved, the other transaction leaving the mempool would free inputs
        // the PCZT still spends.
        let mut ours = self.sent_txids()?;
        let pczts = self
            .conn
            .prepare_cached("SELECT txid FROM pczt_holds")?
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .map(|r| arr(&r?))
            .collect::<Result<Vec<_>>>()?;
        ours.extend(pczts);
        // An expired send keeps nothing: its record may outlive its hold (for
        // a reorg), and this transaction is the live spender now.
        let target = self.verified_tip() + 1;
        let other_send = |p: Option<Hold>, by: &Hold| p.is_some_and(|(t, _)| t != by.0 && ours.contains(&t));

        let mut notes: Vec<(usize, Hold)> = vec![];
        for (k, hold) in nfs {
            if let Some(&i) = self.by_nf.get(k)
                && self.notes[i].spent.is_none()
                && self.notes[i].pending != Some(*hold)
                && (own.is_some() || live(Some(*hold), target))
                && !(other_send(self.notes[i].pending, hold) && live(self.notes[i].pending, target))
            {
                notes.push((i, *hold));
            }
        }
        let listed = self.listed_coins(&spent.keys().copied().collect());
        let (mut rows, mut unmined) = (HashMap::new(), HashSet::new());
        if listed.len() < spent.len() {
            rows.extend(self.waiting_holds()?);
            unmined = self.own_unmined_coins()?;
        }
        let mut coins: Vec<(Outpoint, Coin, Hold)> = vec![];
        let mut waiting: Vec<(Outpoint, Hold)> = vec![];
        for (p, hold) in spent {
            match listed.get(p) {
                Some(&c) => {
                    let (pending, at) = match c {
                        Coin::Transparent(i) => (self.utxos[i].pending, self.utxos_checked_at),
                        Coin::Bonsai(i) => (self.pq_utxos[i].pending, self.pq_checked_at),
                    };
                    if pending != Some(*hold)
                        && (own.is_some() || coin_held(Some(*hold), target, at))
                        && !(other_send(pending, hold) && coin_held(pending, target, at))
                    {
                        coins.push((*p, c, *hold));
                    }
                }
                // Not listed yet, or any more: held once it is. On disk if it
                // is known to be ours; else from memory, if it is listed while
                // the spender is in the mempool (`listed_hold`).
                None => {
                    let row = rows.get(p).copied();
                    if row == Some(*hold)
                        || own.is_none() && !self.unlisted_held(Some(*hold), target)
                        || other_send(row, hold) && self.unlisted_held(row, target)
                    {
                        continue;
                    }
                    if row.is_some() || own.is_some() || ours.contains(&hold.0) || unmined.contains(p) {
                        waiting.push((*p, *hold));
                    }
                }
            }
        }
        let held = notes.len() + coins.len();
        let revive = own.filter(|o| o.1).map(|o| o.0);
        if held + waiting.len() == 0 && revive.is_none() {
            return Ok(0);
        }
        let before: Vec<(usize, Option<Hold>)> = notes.iter().map(|&(i, _)| (i, self.notes[i].pending)).collect();
        for &(i, hold) in &notes {
            self.set_note_pending(i, Some(hold));
        }
        let saved = self.save_holds(!notes.is_empty(), |t| {
            if let Some(txid) = revive {
                t.execute("UPDATE sent_txs SET dropped = 0 WHERE txid = ?1", [&txid[..]])?;
            }
            for ((txid, idx), c, (spender, expiry)) in &coins {
                t.prepare_cached(c.hold_sql())?.execute(rusqlite::params![&spender[..], expiry, &txid[..], idx])?;
            }
            for (coin, hold) in &waiting {
                put_waiting_hold(t, coin, hold)?;
            }
            Ok(())
        });
        if let Err(e) = saved {
            for (i, hold) in before.into_iter().rev() {
                self.set_note_pending(i, hold);
            }
            return Err(e);
        }
        for (_, c, hold) in coins {
            self.set_coin_pending(c, Some(hold));
        }
        Ok(held)
    }

    /// Release what the transaction `txid` of ours (a PCZT, or a send dropped
    /// as invalid: `dropped`) holds, in one SQLite transaction. What a mempool
    /// transaction spends stays held for it, also if that is `txid` itself
    /// (signed and sent elsewhere). Returns how many notes and coins `txid`
    /// no longer holds.
    pub(crate) fn release_holds(&mut self, txid: Bytes32, dropped: bool) -> Result<usize> {
        // One in the mempool whose spends were not read (ours until now) is
        // read on the next pass.
        self.mempool_seen.remove(&txid);
        let its = |p: Option<Hold>| p.is_some_and(|(t, _)| t == txid);
        let target = self.verified_tip() + 1;
        // Each with what holds it next: another transaction of ours that
        // spends it, else one in the mempool.
        let claims = self.claims(Some(&txid))?;
        let notes: Vec<(usize, Option<Hold>, Option<Hold>)> = self
            .notes
            .iter()
            .enumerate()
            .filter(|(_, n)| its(n.pending))
            .map(|(i, n)| {
                let k = (n.pool, n.nf);
                let next = |m: &HashMap<_, Hold>| m.get(&k).copied().filter(|h| live(Some(*h), target));
                (i, n.pending, next(&claims.nfs).or_else(|| next(&self.mempool_nfs)))
            })
            .collect();
        let mut coins: Vec<(Outpoint, Coin, Option<Hold>)> = vec![];
        for (i, u) in self.utxos.iter().enumerate().filter(|(_, u)| its(u.pending)) {
            let k = (u.txid, u.index);
            coins.push((k, Coin::Transparent(i), self.next_hold(&k, None, self.utxos_checked_at, &claims)));
        }
        for (i, u) in self.pq_utxos.iter().enumerate().filter(|(_, u)| its(u.pending)) {
            let k = (u.txid, u.index);
            coins.push((k, Coin::Bonsai(i), self.next_hold(&k, None, self.pq_checked_at, &claims)));
        }
        let rows: Vec<(Outpoint, Option<Hold>)> = self
            .waiting_holds()?
            .into_iter()
            .filter(|(_, h)| h.0 == txid)
            .map(|(k, _)| {
                let counts = |h: &Hold| self.unlisted_held(Some(*h), target);
                let of = |m: &HashMap<Outpoint, Hold>| m.get(&k).copied().filter(counts);
                (k, of(&claims.coins).or_else(|| of(&self.mempool_spends)))
            })
            .collect();
        for &(i, _, next) in &notes {
            self.set_note_pending(i, next);
        }
        let saved = self.save_holds(!notes.is_empty(), |t| {
            for ((id, idx), c, next) in &coins {
                t.prepare_cached(c.hold_sql())?.execute(rusqlite::params![
                    next.map(|h| h.0.to_vec()),
                    next.map(|h| h.1),
                    &id[..],
                    idx
                ])?;
            }
            t.execute("DELETE FROM held_outpoints WHERE spender = ?1", [&txid[..]])?;
            for (k, next) in &rows {
                if let Some(h) = next {
                    put_waiting_hold(t, k, h)?;
                }
            }
            t.execute("DELETE FROM pczt_holds WHERE txid = ?1", [&txid[..]])?;
            if dropped {
                t.execute("UPDATE sent_txs SET dropped = 1 WHERE txid = ?1", [&txid[..]])?;
            } else {
                t.execute(
                    "DELETE FROM tx_inputs WHERE txid = ?1 AND txid NOT IN (SELECT txid FROM sent_txs)",
                    [&txid[..]],
                )?;
            }
            Ok(())
        });
        if let Err(e) = saved {
            // Nothing was released: everything stays held.
            for (i, hold, _) in notes {
                self.set_note_pending(i, hold);
            }
            return Err(e);
        }
        let next = notes.iter().map(|n| n.2).chain(coins.iter().map(|c| c.2)).chain(rows.iter().map(|r| r.1));
        let n = next.filter(|h| !its(*h)).count();
        for (_, c, next) in coins {
            self.set_coin_pending(c, next);
        }
        Ok(n)
    }

    /// Hold again what our sends that can still be mined spend. After a rewind
    /// one that had expired can be mined again, while a mempool transaction
    /// may have taken over what it held.
    pub(crate) fn rehold_sends(&mut self, network: &Network) -> Result<()> {
        self.record_inputs(network)?;
        self.rehold_inputs()?;
        Ok(())
    }

    /// Save changed holds in one SQLite transaction. Notes are saved with the
    /// whole store ([`Store::persist_with`]); coins alone need only `write`.
    pub(crate) fn save_holds(
        &mut self,
        notes: bool,
        write: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<()>,
    ) -> Result<()> {
        if notes {
            return self.persist_with(write);
        }
        let tx = self.conn.transaction()?;
        write(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Whether the mempool listing `ids` has nothing this store has not
    /// looked at. Transactions the node did not give are asked for again on
    /// the next pass, which they do not bring forward.
    pub(crate) fn mempool_current(&self, ids: &HashSet<Bytes32>) -> bool {
        let known = |t: &Bytes32| self.mempool_seen.contains(t) || self.mempool_retry.contains(t);
        ids.iter().all(known) && self.mempool_seen.iter().chain(&self.mempool_retry).all(|t| ids.contains(t))
    }

    /// The transactions holding notes or listed coins.
    fn holders(&self) -> impl Iterator<Item = Bytes32> + '_ {
        let notes = self.notes.iter().filter_map(|n| n.pending);
        let coins = self.utxos.iter().filter_map(|u| u.pending);
        notes.chain(coins).chain(self.pq_utxos.iter().filter_map(|u| u.pending)).map(|(t, _)| t)
    }

    pub(crate) fn set_coin_pending(&mut self, coin: Coin, hold: Option<Hold>) {
        match coin {
            Coin::Transparent(i) => self.utxos[i].pending = hold,
            Coin::Bonsai(i) => self.pq_utxos[i].pending = hold,
        }
    }

    /// Release what transactions no longer in `mempool` (and not ours) held,
    /// and forget their history rows, in one SQLite transaction. Returns the
    /// txids forgotten.
    pub(crate) fn drop_gone(&mut self, mempool: &HashSet<Bytes32>, mined: &HashSet<Bytes32>) -> Result<Vec<Bytes32>> {
        // Taken over first by a transaction of ours that spends it too, so
        // nothing released here is free for a moment.
        self.rehold_inputs()?;
        self.prune_inputs()?;
        let sent = self.sent_txids()?;
        let waiting = self.waiting_holds()?;
        let (pczts, mut ended) = self.pczts(&waiting)?;
        // Spenders in a scanned block keep their holds until the coin listing
        // drops the coin: the node asked may be behind that block.
        let mut scanned = HashSet::new();
        for t in self.holders().chain(waiting.iter().map(|(_, h)| h.0)).collect::<HashSet<_>>() {
            if self.scanned_mined(&t)? {
                scanned.insert(t);
            }
        }
        let keep = |t: &Bytes32| {
            mempool.contains(t) || sent.contains(t) || mined.contains(t) || pczts.contains(t) || scanned.contains(t)
        };
        let gone_hold = |p: Option<Hold>| p.is_some_and(|(t, _)| !keep(&t));
        let notes: Vec<(usize, Option<Hold>)> =
            self.notes.iter().enumerate().filter(|(_, n)| gone_hold(n.pending)).map(|(i, n)| (i, n.pending)).collect();
        let coins: Vec<(Outpoint, Coin)> = self
            .utxos
            .iter()
            .enumerate()
            .filter(|(_, u)| gone_hold(u.pending))
            .map(|(i, u)| ((u.txid, u.index), Coin::Transparent(i)))
            .chain(
                self.pq_utxos
                    .iter()
                    .enumerate()
                    .filter(|(_, u)| gone_hold(u.pending))
                    .map(|(i, u)| ((u.txid, u.index), Coin::Bonsai(i))),
            )
            .collect();
        let unmined: Vec<Bytes32> = self
            .conn
            .prepare("SELECT txid FROM txs WHERE height IS NULL")?
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .map(|r| arr(&r?))
            .collect::<Result<_>>()?;
        // A send of ours dropped as invalid stays in history (unmined) while
        // zipherd's send log still watches it; only its holds were released.
        let all_sent = self.sent_txids_with(true)?;
        let gone: Vec<Bytes32> = unmined.into_iter().filter(|t| !keep(t) && !all_sent.contains(t)).collect();
        // A coin's hold is in one place; a row left with it goes too.
        let rows: Vec<Outpoint> =
            waiting.iter().filter(|(_, h)| !keep(&h.0)).map(|(k, _)| *k).chain(coins.iter().map(|(k, _)| *k)).collect();
        // One the node still has although its list does not, or would not
        // say, still spends what it spends.
        let there = |t: &Bytes32| mempool.contains(t) || mined.contains(t);
        self.mempool_spends.retain(|_, (t, _)| there(t));
        self.mempool_nfs.retain(|_, (t, _)| there(t));
        if notes.is_empty() && ended.is_empty() && rows.is_empty() && gone.is_empty() {
            return Ok(gone);
        }
        // What another transaction spends too goes over to it, also to one of
        // ours past its expiry whose coins no listing has covered yet.
        let target = self.verified_tip() + 1;
        let claims = if notes.is_empty() && rows.is_empty() { Claims::default() } else { self.claims(None)? };
        let next_note = |i: usize| {
            let k = (self.notes[i].pool, self.notes[i].nf);
            let of = |m: &HashMap<_, Hold>| m.get(&k).copied().filter(|h| live(Some(*h), target));
            of(&claims.nfs).or_else(|| of(&self.mempool_nfs))
        };
        let notes: Vec<(usize, Option<Hold>, Option<Hold>)> =
            notes.into_iter().map(|(i, was)| (i, was, next_note(i))).collect();
        let coins: Vec<(Outpoint, Coin, Option<Hold>)> = coins
            .into_iter()
            .map(|(k, c)| {
                let at = match c {
                    Coin::Transparent(_) => self.utxos_checked_at,
                    Coin::Bonsai(_) => self.pq_checked_at,
                };
                (k, c, self.next_hold(&k, None, at, &claims))
            })
            .collect();
        let listed: HashSet<Outpoint> = coins.iter().map(|c| c.0).collect();
        let rows: Vec<(Outpoint, Option<Hold>)> = rows
            .into_iter()
            .map(|k| {
                let counts = |h: &Hold| self.unlisted_held(Some(*h), target);
                let of = |m: &HashMap<Outpoint, Hold>| m.get(&k).copied().filter(counts);
                (k, if listed.contains(&k) { None } else { of(&claims.coins).or_else(|| of(&self.mempool_spends)) })
            })
            .collect();
        let next = notes.iter().map(|n| n.2).chain(coins.iter().map(|c| c.2)).chain(rows.iter().map(|r| r.1));
        let taking: HashSet<Bytes32> = next.flatten().map(|h| h.0).collect();
        ended.retain(|(t, _)| !taking.contains(t));
        for &(i, _, next) in &notes {
            self.set_note_pending(i, next);
        }
        let saved = self.save_holds(!notes.is_empty(), |t| {
            for (txid, _) in &ended {
                t.execute("DELETE FROM pczt_holds WHERE txid = ?1", [&txid[..]])?;
            }
            for ((txid, idx), c, next) in &coins {
                t.prepare_cached(c.hold_sql())?.execute(rusqlite::params![
                    next.map(|h| h.0.to_vec()),
                    next.map(|h| h.1),
                    &txid[..],
                    idx
                ])?;
            }
            for (k, next) in &rows {
                t.prepare_cached("DELETE FROM held_outpoints WHERE txid = ?1 AND idx = ?2")?
                    .execute(rusqlite::params![&k.0[..], k.1])?;
                if let Some(h) = next {
                    put_waiting_hold(t, k, h)?;
                }
            }
            for id in &gone {
                t.execute("DELETE FROM tx_outputs WHERE txid = ?1", [&id[..]])?;
                t.execute("DELETE FROM txs WHERE txid = ?1", [&id[..]])?;
            }
            Ok(())
        });
        if let Err(e) = saved {
            for (i, hold, _) in notes {
                self.set_note_pending(i, hold);
            }
            return Err(e);
        }
        for (_, c, next) in coins {
            self.set_coin_pending(c, next);
        }
        for (txid, expiry) in ended.into_iter().filter(|(t, _)| !sent.contains(t)) {
            tracing::info!(
                "unsigned PCZT {} expired at height {expiry} without being sent; its inputs are free",
                crate::history::display_hex(&txid)
            );
        }
        Ok(gone)
    }
}

/// Send again our recorded transactions that are neither mined, expired nor in
/// the node's mempool: a crash between recording a send and broadcasting it,
/// or a node restart that dropped its mempool, must not lose a withdrawal.
/// Sends are recorded before they are broadcast, so nothing is ever sent that
/// the store does not know about.
pub async fn rebroadcast(client: &NodeClient, store: &mut Store) -> Result<usize> {
    let tip = store.chain_tip.or(store.scanned_height()).unwrap_or(0);
    let rows: Vec<(Vec<u8>, Vec<u8>)> = store
        .conn
        .prepare(
            "SELECT txid, raw FROM sent_txs
             WHERE mined_height IS NULL AND dropped = 0 AND (expiry_height = 0 OR expiry_height > ?1)",
        )?
        .query_map([tip], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut sent = 0;
    for (txid, raw) in rows {
        let id = arr(&txid)?;
        if store.mempool_seen.contains(&id) {
            continue;
        }
        match client.send_raw(&raw).await? {
            None => {
                tracing::info!("rebroadcast {}", crate::history::display_hex(&id));
                sent += 1;
            }
            // Already mined or conflicting: the scan settles it.
            Some(reason) => tracing::debug!("rebroadcast of {} refused: {reason}", crate::history::display_hex(&id)),
        }
    }
    Ok(sent)
}

#[derive(Debug, Default)]
pub struct MempoolStats {
    pub in_mempool: usize,
    pub fetched: usize,
    pub ours: usize,
    pub held: usize,
    pub dropped: usize,
    /// Transactions skipped because this build could not read them.
    pub unreadable: usize,
}

/// A mempool transaction from the node's hex, or None when it does not
/// decode or parse.
fn read_mempool_tx(network: &Network, target: BlockHeight, hex: &str) -> Option<(Vec<u8>, Transaction)> {
    let raw = hex::decode(hex).ok()?;
    let tx = Transaction::read(&raw[..], BranchId::for_height(network, target)).ok()?;
    Some((raw, tx))
}

/// Bring the store's view of the mempool up to date.
/// The node's mempool txids.
pub(crate) async fn mempool_ids(client: &NodeClient) -> Result<HashSet<Bytes32>> {
    let v = client.call("getrawmempool", json!([])).await?;
    v.as_array()
        .map(|a| a.as_slice())
        .unwrap_or_default()
        .iter()
        .map(|t| {
            crate::history::internal_bytes(t.as_str().unwrap_or_default())
                .ok_or_else(|| anyhow!("getrawmempool returned a bad txid"))
                .and_then(|b| arr(&b))
        })
        .collect()
}

/// The raw hex of the mempool transactions `txids`, `None` where the node did
/// not give one (mined or evicted since it was listed, or an error).
async fn fetch_mempool(client: &NodeClient, txids: Vec<Bytes32>) -> Vec<(Bytes32, Option<String>)> {
    futures_util::stream::iter(txids)
        .map(|txid| async move {
            let r = client.call("getrawtransaction", json!([crate::history::display_hex(&txid), 0])).await;
            (txid, r.ok().and_then(|v| v.as_str().map(str::to_string)))
        })
        .buffer_unordered(16)
        .collect()
        .await
}

/// What a mempool transaction turned out to be, read without the store's lock.
enum Fetched {
    Read(Box<Transaction>, Vec<u8>, Vec<crate::lean_h::Decrypted>),
    /// Not given, or not the transaction asked for: asked for again.
    Missing,
    /// This build cannot read it.
    Unreadable,
}

/// Bring the store's view of the mempool up to date. The store's lock is
/// taken only to read and to apply, never while the node is asked or
/// transactions are decrypted.
pub async fn refresh_mempool(
    client: &NodeClient,
    network: Network,
    shared: &crate::lean::SharedStore,
) -> Result<MempoolStats> {
    use rayon::prelude::*;
    let ids = mempool_ids(client).await?;
    let (new, keys, tip) = {
        let mut store = shared.lock().await;
        store.mempool_reading = true;
        let sent = store.sent_txids()?;
        let new: Vec<Bytes32> =
            ids.iter().filter(|t| !store.mempool_seen.contains(*t) && !sent.contains(*t)).copied().collect();
        (new, store.tx_keys(&network)?, store.chain_tip.or(store.scanned_height()))
    };
    let mut stats = MempoolStats { in_mempool: ids.len(), fetched: new.len(), ..Default::default() };
    let fetched = fetch_mempool(client, new).await;
    let target = BlockHeight::from_u32(tip.unwrap_or(0) + 1);
    let with = keys.clone();
    let read: Vec<(Bytes32, Fetched)> = tokio::task::spawn_blocking(move || {
        let read = |(txid, hex): (Bytes32, Option<String>)| {
            let Some(hex) = hex else { return (txid, Fetched::Missing) };
            let f = match read_mempool_tx(&network, target, &hex) {
                None => Fetched::Unreadable,
                Some((_, tx)) if *tx.txid().as_ref() != txid => Fetched::Missing,
                Some((raw, tx)) => {
                    let outs = with.decrypt(&network, None, tip, &tx);
                    Fetched::Read(Box::new(tx), raw, outs)
                }
            };
            (txid, f)
        };
        fetched.into_par_iter().map(read).collect()
    })
    .await?;
    let (candidates, mut mined): (Vec<Bytes32>, HashSet<Bytes32>) = {
        let mut store = shared.lock().await;
        // An account added or removed meanwhile: decrypted with the new keys.
        let current = store.tx_keys(&network)?;
        let same_keys = std::sync::Arc::ptr_eq(&current, &keys);
        // Looked at from here on, whatever the rest of the pass does (a reload
        // of the store meanwhile clears this with what was learned).
        // Our sends as of now: one dropped meanwhile is read on the next pass.
        let sent = store.sent_txids()?;
        store.mempool_seen.extend(ids.intersection(&sent));
        store.mempool_retry.clear();
        let mut txs = vec![];
        for (txid, f) in read {
            match f {
                Fetched::Read(tx, raw, outs) => txs.push((*tx, raw, outs)),
                Fetched::Missing => {
                    store.mempool_retry.insert(txid);
                }
                // One transaction this build cannot read (a format newer than
                // its libraries, or a bad reply) must not fail the pass: it is
                // logged, counted as seen and skipped. If it is mined, the
                // block scan decides what it means.
                Fetched::Unreadable => {
                    stats.unreadable += 1;
                    store.mempool_seen.insert(txid);
                    tracing::warn!(
                        txid = %crate::history::display_hex(&txid),
                        "skipping a mempool transaction this build cannot read"
                    );
                }
            }
        }
        // The listed coins they spend, found once for all of them.
        let listed = store.listed_coins(&txs.iter().flat_map(|(tx, ..)| coin_inputs(tx)).collect());
        let mut seen = vec![];
        for (tx, raw, outs) in txs {
            let outs = if same_keys { outs } else { current.decrypt(&network, None, tip, &tx) };
            if !store.apply_mempool_tx(&network, &tx, &raw, outs, &listed)?.is_empty() {
                stats.ours += 1;
            }
            seen.push(tx);
        }
        // After all are applied: one may spend an output of another to us.
        stats.held += store.see_mempool(&seen.iter().collect::<Vec<_>>())?;
        store.mempool_seen.extend(seen.iter().map(|tx| *tx.txid().as_ref()));
        // Gone from the mempool: forget unless mined (the next scan stores those).
        let mut left: HashSet<Bytes32> = store
            .conn
            .prepare("SELECT txid FROM txs WHERE height IS NULL")?
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .map(|r| arr(&r?))
            .collect::<Result<_>>()?;
        left.extend(store.holders());
        // Those holding only coins no listing has, once the node had them in a
        // block, are asked about again only some blocks later.
        let waiting = store.waiting_holds()?;
        let rows_only: HashSet<Bytes32> = waiting.iter().map(|(_, h)| h.0).filter(|t| !left.contains(t)).collect();
        left.extend(&rows_only);
        // An open PCZT keeps its holds whatever the node says.
        let (open, _) = store.pczts(&waiting)?;
        let tip = store.verified_tip();
        store.known_mined.retain(|t, at| rows_only.contains(t) && tip < *at + ASK_AGAIN);
        let mut ask = vec![];
        for t in left {
            let known =
                ids.contains(&t) || sent.contains(&t) || open.contains(&t) || store.known_mined.contains_key(&t);
            if !known && !store.scanned_mined(&t)? {
                ask.push(t);
            }
        }
        (ask, store.known_mined.keys().copied().collect())
    };
    let answers: Vec<(Bytes32, Result<TxPresence>)> = futures_util::stream::iter(candidates)
        .map(|t| async move { (t, client.tx_presence(&crate::history::display_hex(&t)).await) })
        .buffer_unordered(16)
        .collect()
        .await;
    let mut store = shared.lock().await;
    let tip = store.verified_tip();
    for (t, answer) in answers {
        // Only a definite "not there" is gone: on any error (a timeout, say)
        // what it holds stays held until a pass that knows. In the mempool
        // after all (it came back, or another node answers): still held.
        match answer {
            Ok(TxPresence::Absent | TxPresence::SideChain) => continue,
            Ok(TxPresence::Mempool) => {}
            Ok(TxPresence::BestChain) => {
                store.known_mined.insert(t, tip);
            }
            Err(e) => {
                tracing::debug!("a transaction that left the mempool is kept for now, the node did not say: {e:#}");
            }
        }
        mined.insert(t);
    }
    stats.dropped = store.drop_gone(&ids, &mined)?.len();
    store.mempool_seen.retain(|t| ids.contains(t));
    // Unless the store was reloaded or rewound meanwhile.
    store.mempool_read = std::mem::take(&mut store.mempool_reading);
    Ok(stats)
}

/// After a start, a reload or a rewind nothing is known of the mempool: learn
/// what it spends before the coins are listed, so none it spends is listed as
/// free meanwhile. Only that: what its transactions pay us is read once the
/// coins, addresses and history of the pass are known ([`refresh_mempool`]).
/// Sends of ours mineable again after a rewind hold their inputs again. A node
/// that does not answer does not keep the coins from being listed.
pub(crate) async fn read_mempool_first(client: &NodeClient, network: Network, shared: &crate::lean::SharedStore) {
    let read = async {
        let (sent, target) = {
            let mut store = shared.lock().await;
            if store.mempool_read {
                return Ok(());
            }
            store.rehold_sends(&network)?;
            (store.sent_txids()?, store.chain_tip.or(store.scanned_height()).unwrap_or(0) + 1)
        };
        let new = mempool_ids(client).await?.into_iter().filter(|t| !sent.contains(t)).collect();
        let txs: Vec<Transaction> = fetch_mempool(client, new)
            .await
            .into_iter()
            .filter_map(|(txid, hex)| {
                let (_, tx) = read_mempool_tx(&network, BlockHeight::from_u32(target), &hex?)?;
                (*tx.txid().as_ref() == txid).then_some(tx)
            })
            .collect();
        shared.lock().await.see_mempool(&txs.iter().collect::<Vec<_>>())?;
        anyhow::Ok(())
    };
    if let Err(e) = read.await {
        tracing::warn!("reading the mempool before the coins failed, the pass goes on: {e:#}");
    }
}

/// Blocks after which the node is asked again about a transaction it had in a
/// block and that still holds something (a coin no listing has).
const ASK_AGAIN: u32 = 10;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lean::AccountRow;

    /// `cargo test --release sent_txids_cost -- --ignored --nocapture`:
    /// what every `getbalances` pays for a wallet that has made many sends.
    #[test]
    #[ignore = "measurement"]
    fn sent_txids_cost() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        let raw = vec![7u8; 9_000];
        for n in [10_000u32, 50_000] {
            let t = s.conn.unchecked_transaction().unwrap();
            let have: u32 = t.query_row("SELECT COUNT(*) FROM sent_txs", [], |r| r.get(0)).unwrap();
            for i in have..n {
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                id[4..8].copy_from_slice(&i.wrapping_mul(2654435761).to_le_bytes());
                t.execute(
                    "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix, mined_height)
                     VALUES (?1, ?2, 1, 1040, 10000, 0, 0, 5)",
                    rusqlite::params![&id[..], &raw],
                )
                .unwrap();
            }
            t.commit().unwrap();
            let t0 = std::time::Instant::now();
            for _ in 0..5 {
                assert_eq!(s.sent_txids().unwrap().len(), n as usize);
            }
            eprintln!("{n} sends: sent_txids {:?} per call", t0.elapsed() / 5);
        }
    }

    /// `cargo test --release claims_cost -- --ignored --nocapture`: what each
    /// scanned batch, coin listing and mempool pass pays for the sends of a
    /// busy wallet, nearly all of them mined.
    #[test]
    #[ignore = "measurement"]
    fn claims_cost() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.set_chain_tip(5_000).unwrap();
        let raw = vec![7u8; 9_000];
        let t = s.conn.unchecked_transaction().unwrap();
        for i in 0..50_000u32 {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.wrapping_mul(2654435761).to_le_bytes());
            id[4..8].copy_from_slice(&i.to_be_bytes());
            // The last 30,000 in the reorg window, 100 of them not mined.
            let (expiry, mined) = match i {
                0..20_000 => (1_040, Some(1_005)),
                20_000..49_900 => (5_020, Some(4_990)),
                _ => (5_040, None),
            };
            t.execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix, mined_height)
                 VALUES (?1, ?2, 1, ?3, 10000, 0, 0, ?4)",
                rusqlite::params![&id[..], &raw, expiry, mined],
            )
            .unwrap();
            if i >= 20_000 {
                put_inputs(&t, &id, expiry, &[(Pool::Ironwood, id), (Pool::Orchard, id)], &[(id, 0)]).unwrap();
            }
        }
        t.commit().unwrap();
        let time = |what: &str, f: &mut dyn FnMut()| {
            let t0 = std::time::Instant::now();
            (0..10).for_each(|_| f());
            eprintln!("{what}: {:?} per call", t0.elapsed() / 10);
        };
        time("claims", &mut || assert_eq!(s.claims(None).unwrap().holders.len(), 100));
        time("prune_inputs", &mut || s.prune_inputs().unwrap());
        time("record_inputs", &mut || s.record_inputs(&Network::TestNetwork).unwrap());
        time("rehold_inputs", &mut || assert!(s.rehold_inputs().unwrap() < 1));
    }

    #[test]
    fn an_unreadable_mempool_transaction_is_skipped_not_fatal() {
        let target = BlockHeight::from_u32(4_700_000);
        for bad in ["", "zz", "00", "0500008085202f89", &"ff".repeat(4096)] {
            assert!(read_mempool_tx(&Network::TestNetwork, target, bad).is_none(), "{bad:.16}");
        }
    }

    #[test]
    fn balances_split_by_depth_pending_and_mempool() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        let usk =
            zcash_keys::keys::UnifiedSpendingKey::from_seed(&Network::TestNetwork, &[7u8; 32], zip32::AccountId::ZERO)
                .unwrap();
        s.add_account(AccountRow {
            id: 0,
            name: None,
            ufvk: usk.to_unified_full_viewing_key().encode(&Network::TestNetwork).unwrap(),
            birthday: 1,
            seed_fingerprint: None,
            zip32_index: Some(0),
        })
        .unwrap();
        s.chain_tip = Some(1_000);
        let note = |height: u32, value: u64, scope: u8, pending: Option<(Bytes32, u32)>| crate::lean::Note {
            pool: Pool::Ironwood,
            txid: [height as u8; 32],
            index: 0,
            height,
            position: height as u64,
            value_zat: value,
            nf: [value as u8; 32],
            cm: [0; 32],
            is_change: scope == 1,
            coinbase: false,
            spent: None,
            path: None,
            account: 0,
            scope,
            recipient: vec![],
            rseed: [0; 32],
            rho: [0; 32],
            version: 3,
            pending,
        };
        s.notes = vec![
            note(980, 100_000, 0, None),                  // 21 confirmations at 1,001: spendable
            note(995, 20_000, 0, None),                   // 6: pending (received needs 10)
            note(997, 3_000, 1, None),                    // 4: our change needs 3: spendable
            note(999, 7_000, 1, None),                    // 2: pending
            note(900, 50_000, 0, Some(([9; 32], 1_040))), // spent by our unmined send
            note(901, 60_000, 0, Some(([8; 32], 990))),   // that send expired: spendable again
        ];
        // Our unmined send's change, and someone's mempool payment to us.
        for (txid, kind, pool, value) in
            [(9u8, CHANGE, 4u8, 44_000i64), (5, RECEIVE, 4, 11_000), (6, RECEIVE, 0, 2_500)]
        {
            s.conn
                .execute(
                    "INSERT INTO txs(txid, height, coinbase, expiry, raw) VALUES (?1, NULL, 0, 1040, x'00')",
                    [vec![txid; 32]],
                )
                .unwrap();
            s.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, value_zat) VALUES (?1, ?2, 0, 0, ?3, ?4)",
                    rusqlite::params![vec![txid; 32], pool, kind, value],
                )
                .unwrap();
        }
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1040, 10000, 0, 0)",
                [vec![9u8; 32]],
            )
            .unwrap();
        // A note of the mempool payment already seen mined: not counted twice.
        let mut mined_copy = note(999, 11_000, 0, None);
        mined_copy.txid = [5; 32];
        mined_copy.nf = [77; 32];
        s.notes.push(mined_copy);
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!((b.incoming, b.pending), (0, 20_000 + 7_000 + 44_000 + 11_000));
        s.notes.pop();
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!(
            b,
            LeanBalances {
                spendable: 100_000 + 3_000 + 60_000,
                pending: 20_000 + 7_000 + 44_000,
                immature: 0,
                unspendable_sapling: 0,
                incoming: 11_000,
                transparent_spendable: 0,
                transparent_pending: 0,
                transparent_immature: 0,
                transparent_incoming: 2_500,
                pq_pending: 0,
                pq_incoming: 0,
                held: HeldBy { unmined_sends: s.notes[4].value_zat, ..Default::default() },
            }
        );

        // Shielded coinbase: immature until 100 blocks deep, then spendable.
        for (height, value) in [(950u32, 625_000u64), (901 - 1, 312_500)] {
            let mut cb = note(height, value, 0, None);
            cb.coinbase = true;
            cb.nf = [height as u8 ^ 0x55; 32];
            s.notes.push(cb);
        }
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!((b.immature, b.spendable), (625_000, 100_000 + 3_000 + 60_000 + 312_500));
        assert_eq!(b.total(), 100_000 + 3_000 + 60_000 + 312_500 + 625_000 + 20_000 + 7_000 + 44_000 + 11_000 + 2_500);
        s.notes.truncate(6);
        // The mempool payment and an unrelated spend hold vanish when the
        // transactions leave the mempool unmined; our own send stays.
        s.notes[1].pending = Some(([5; 32], 1_040));
        let gone = s.drop_gone(&HashSet::new(), &HashSet::new()).unwrap();
        assert_eq!(gone.len(), 2);
        assert_eq!(s.notes[1].pending, None);
        assert_eq!(s.notes[4].pending, Some(([9; 32], 1_040)));
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!((b.incoming, b.transparent_incoming, b.pending), (0, 0, 20_000 + 7_000 + 44_000));

        // Regression (the same seed in another wallet, testnet 2026-12-07): a
        // mempool transaction another program built from our seed spends our
        // 100,000 note; its change and its payment to our own address come
        // back to us. They are pending like our own send's change, not
        // unconfirmed incoming payments left out of the balance.
        let before = s.balances(0, crate::wallet::default_policy()).unwrap();
        s.notes[0].pending = Some(([8; 32], 1_040));
        s.conn
            .execute(
                "INSERT INTO txs(txid, height, coinbase, expiry, raw) VALUES (?1, NULL, 0, 1040, x'00')",
                [vec![8u8; 32]],
            )
            .unwrap();
        for (idx, kind, value) in [(0, CHANGE, 80_000i64), (1, RECEIVE, 5_000)] {
            s.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, value_zat) VALUES (?1, 4, ?2, 0, ?3, ?4)",
                    rusqlite::params![vec![8u8; 32], idx, kind, value],
                )
                .unwrap();
        }
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!(b.spendable, before.spendable - 100_000);
        assert_eq!(b.pending, before.pending + 85_000);
        assert_eq!(b.incoming, before.incoming);
        assert_eq!(b.total(), before.total() - 15_000, "only the fee leaves the wallet");
    }

    /// Regression (0.6.1 review): wallets sharing one node store each have
    /// their own account. Wallet A's unmined payment to wallet B is A's
    /// send, not B's: for B it is someone else's unconfirmed payment
    /// (`incoming`, `safe: false`), never trusted pending change that
    /// `getbalance "*" 0` would count. A zero-value output (a memo-only
    /// note) is not listed before it is mined, as it is not after.
    #[test]
    fn another_accounts_unmined_send_is_not_trusted() {
        let (_d, mut s) = store_with_account();
        let usk =
            zcash_keys::keys::UnifiedSpendingKey::from_seed(&Network::TestNetwork, &[8u8; 32], zip32::AccountId::ZERO)
                .unwrap();
        s.add_account(AccountRow {
            id: 1,
            name: None,
            ufvk: usk.to_unified_full_viewing_key().encode(&Network::TestNetwork).unwrap(),
            birthday: 1,
            seed_fingerprint: None,
            zip32_index: Some(0),
        })
        .unwrap();
        s.chain_tip = Some(1_000);
        let send = [0xc1u8; 32];
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1040, 10000, 0, 0)",
                [&send[..]],
            )
            .unwrap();
        s.conn
            .execute(
                "INSERT INTO txs(txid, height, coinbase, expiry, raw) VALUES (?1, NULL, 0, 1040, x'00')",
                [&send[..]],
            )
            .unwrap();
        // (pool, idx, account, kind, value): A's change, and to B Ironwood,
        // transparent and a memo-only Orchard note.
        for (pool, idx, account, kind, value) in [
            (4u8, 0u32, 0u32, CHANGE, 50_000i64),
            (4, 1, 1, RECEIVE, 30_000),
            (0, 2, 1, RECEIVE, 20_000),
            (3, 3, 1, RECEIVE, 0),
        ] {
            s.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, value_zat) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![&send[..], pool, idx, account, kind, value],
                )
                .unwrap();
        }
        let policy = crate::wallet::default_policy();
        let a = s.balances(0, policy).unwrap();
        assert_eq!((a.pending, a.incoming), (50_000, 0), "A's own change");
        let b = s.balances(1, policy).unwrap();
        assert_eq!((b.pending, b.incoming), (0, 30_000), "A's payment is incoming for B");
        assert_eq!((b.transparent_pending, b.transparent_incoming), (0, 20_000));
        let listed = s.unmined_outputs(1).unwrap();
        assert_eq!(
            listed.iter().map(|o| (o.pool, o.value_zat, o.trusted)).collect::<Vec<_>>(),
            vec![(0, 20_000, false), (4, 30_000, false)],
            "not safe for B, and no zero-value output"
        );
        assert!(s.unmined_outputs(0).unwrap().iter().all(|o| o.trusted), "A's change is safe for A");
    }

    /// Regression (0.6.1 review): an unmined payment of ours to our own
    /// Bonsai address is a Bonsai coin to come, not shielded pending funds
    /// (which `getbalance "*" 0` counts); `z_gettotalbalance 0` counts it as
    /// transparent, as it counts mined Bonsai coins. Once the node reports
    /// the coin mined, the unmined copy is not counted twice.
    #[test]
    fn an_unmined_bonsai_output_is_not_shielded_pending() {
        let (_d, mut s) = store_with_account();
        s.chain_tip = Some(1_000);
        let send = [0xd1u8; 32];
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1040, 10000, 0, 0)",
                [&send[..]],
            )
            .unwrap();
        s.conn
            .execute(
                "INSERT INTO txs(txid, height, coinbase, expiry, raw) VALUES (?1, NULL, 0, 1040, x'00')",
                [&send[..]],
            )
            .unwrap();
        s.conn
            .execute(
                "INSERT INTO tx_outputs(txid, pool, idx, account, kind, value_zat) VALUES (?1, 5, 0, 0, ?2, 40000)",
                rusqlite::params![&send[..], RECEIVE],
            )
            .unwrap();
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!((b.pending, b.incoming, b.transparent_pending), (0, 0, 0));
        assert_eq!(b.pq_pending, 40_000);
        assert_eq!(s.total_balance(0, 0).unwrap(), (40_000, 0));
        s.pq_utxos.push(crate::lean_pq::PqUtxo {
            txid: send,
            index: 0,
            value_zat: 40_000,
            height: 1_000,
            account: 0,
            key: 0,
            pending: None,
            coinbase: false,
        });
        assert_eq!(s.balances(0, crate::wallet::default_policy()).unwrap().pq_pending, 0, "mined: pq_balance's");
        assert_eq!(s.total_balance(0, 0).unwrap(), (0, 0), "counted by the caller from pq_balance");
    }

    /// A real Sapling note of the test account (so it rebuilds and checks
    /// against its commitment), received before ZIP 212 when `pre_zip212`.
    fn sapling_note(i: u8, height: u32, value: u64, pre_zip212: bool) -> crate::lean::Note {
        let usk =
            zcash_keys::keys::UnifiedSpendingKey::from_seed(&Network::TestNetwork, &[7u8; 32], zip32::AccountId::ZERO)
                .unwrap();
        let (_, addr) = usk.sapling().to_diversifiable_full_viewing_key().default_address();
        let rseed = if pre_zip212 {
            sapling::Rseed::BeforeZip212(jubjub::Fr::from(u64::from(i) + 1_000))
        } else {
            sapling::Rseed::AfterZip212([i; 32])
        };
        let note = sapling::Note::from_parts(addr, sapling::value::NoteValue::from_raw(value), rseed);
        crate::lean::Note {
            recipient: addr.to_bytes().to_vec(),
            rseed: match rseed {
                sapling::Rseed::AfterZip212(b) => b,
                sapling::Rseed::BeforeZip212(fr) => fr.to_bytes(),
            },
            cm: note.cmu().to_bytes(),
            version: if pre_zip212 { 1 } else { 0 },
            ..plain_note(i, Pool::Sapling, height, value, None)
        }
    }

    /// Sapling notes received before ZIP 212 (an old restored wallet's) are
    /// rebuilt from their stored rcm, and a wrong one is refused by the
    /// commitment check.
    #[test]
    fn pre_zip212_sapling_notes_are_rebuilt() {
        for pre in [false, true] {
            let n = sapling_note(1, 900, 70_000, pre);
            let note = crate::lean_db::LeanDb::sapling_note(&n).unwrap();
            assert_eq!(note.cmu().to_bytes(), n.cm);
            assert_eq!(matches!(note.rseed(), sapling::Rseed::BeforeZip212(_)), pre);
            let wrong = crate::lean::Note { rseed: [9; 32], ..n };
            assert!(crate::lean_db::LeanDb::sapling_note(&wrong).is_err());
        }
    }

    /// A Sapling sweep spends the largest spendable Sapling notes first, up
    /// to its cap; it counts what is left (over the cap or not deep enough)
    /// and never sweeps dust, held or spent notes, or other pools' notes.
    #[test]
    fn a_sapling_sweep_picks_the_largest_spendable_notes() {
        let (_d, mut s) = store_with_account();
        s.blocks.push_back((1_000, vec![0; 32], [0; 3]));
        s.chain_tip = Some(1_000);
        let held = crate::lean::Note { pending: Some(([0xa1; 32], 1_040)), ..sapling_note(6, 900, 900_000, false) };
        let spent = crate::lean::Note { spent: Some((950, [0xa2; 32])), ..sapling_note(7, 900, 800_000, false) };
        s.notes = vec![
            sapling_note(1, 900, 70_000, false),
            sapling_note(2, 900, 300_000, true),
            sapling_note(3, 900, 5_000, false),   // dust: no more than its spend's fee
            sapling_note(4, 999, 500_000, false), // not deep enough yet
            sapling_note(5, 900, 120_000, false),
            held,
            spent,
            plain_note(8, Pool::Ironwood, 900, 1_000_000, None),
        ];
        let mut db = crate::lean_db::LeanDb::new(&mut s, Network::TestNetwork);
        let w = crate::lean_db::sapling_sweep_notes(&db, 0, 2).unwrap();
        let positions: Vec<u64> = w.picked.iter().map(|r| r.position).collect();
        assert_eq!(positions, vec![2, 5], "largest first, up to the cap");
        assert!(w.picked.iter().all(|r| r.pool == Pool::Sapling as u8));
        assert_eq!((w.picked_zat, w.remaining, w.remaining_zat), (420_000, 2, 570_000));
        assert_eq!((w.dust, w.dust_zat), (1, 5_000));
        let all = crate::lean_db::sapling_sweep_notes(&db, 0, 50).unwrap();
        assert_eq!((all.picked.len(), all.remaining), (3, 1), "only the unconfirmed note waits");

        // From NU8 Sapling notes are spent on their own.
        let ua =
            zcash_keys::keys::UnifiedSpendingKey::from_seed(&Network::TestNetwork, &[7u8; 32], zip32::AccountId::ZERO)
                .unwrap()
                .to_unified_full_viewing_key()
                .default_address(zcash_keys::keys::UnifiedAddressRequest::ORCHARD)
                .unwrap()
                .0;
        let mixed = [
            crate::lean_db::LeanNoteRef { pool: Pool::Sapling as u8, position: 1 },
            crate::lean_db::LeanNoteRef { pool: Pool::Ironwood as u8, position: 8 },
        ];
        let to = zcash_keys::address::Address::Unified(Box::new(ua));
        let e = crate::lean_db::propose_notes(&mut db, 0, &mixed, &to).unwrap_err();
        assert!(e.message.contains("Sapling notes are spent on their own"), "{}", e.message);
    }

    /// A merge picks the smallest spendable notes of the named pools first,
    /// up to its cap, counts the rest, and never picks or counts dust, held,
    /// spent or Sapling notes.
    #[test]
    fn a_merge_picks_the_smallest_spendable_notes() {
        use zcash_protocol::ShieldedPool;
        let (_d, mut s) = store_with_account();
        s.blocks.push_back((1_000, vec![0; 32], [0; 3]));
        s.chain_tip = Some(1_000);
        s.notes = vec![
            plain_note(1, Pool::Orchard, 900, 70_000, None),
            plain_note(2, Pool::Ironwood, 900, 30_000, None),
            plain_note(3, Pool::Ironwood, 900, 5_000, None), // dust
            plain_note(4, Pool::Ironwood, 999, 6_000, None), // not deep enough yet
            plain_note(5, Pool::Ironwood, 900, 50_000, None),
            plain_note(6, Pool::Orchard, 900, 10_000, Some(([0xa1; 32], 1_040))), // held
            crate::lean::Note { spent: Some((950, [0xa2; 32])), ..plain_note(7, Pool::Orchard, 900, 8_000, None) },
            sapling_note(8, 900, 9_000, false),
        ];
        let db = crate::lean_db::LeanDb::new(&mut s, Network::TestNetwork);
        let both = [ShieldedPool::Orchard, ShieldedPool::Ironwood];
        let (picked, c) = crate::lean_db::merge_notes(&db, 0, &both, 2).unwrap();
        assert_eq!(picked.iter().map(|r| r.position).collect::<Vec<_>>(), vec![2, 5], "smallest first");
        assert_eq!((c.merging, c.merging_zat, c.remaining, c.remaining_zat), (2, 80_000, 1, 70_000));
        let (picked, c) = crate::lean_db::merge_notes(&db, 0, &[ShieldedPool::Ironwood], usize::MAX).unwrap();
        assert_eq!(picked.iter().map(|r| r.position).collect::<Vec<_>>(), vec![2, 5]);
        assert_eq!((c.merging, c.remaining), (2, 0));
        let (picked, _) = crate::lean_db::merge_notes(&db, 0, &[ShieldedPool::Orchard], usize::MAX).unwrap();
        assert_eq!(picked.iter().map(|r| r.position).collect::<Vec<_>>(), vec![1]);
    }

    /// A merge's limits are part of the request's identity.
    #[test]
    fn a_merge_request_hashes_by_its_limit() {
        use crate::send_rpc::Work;
        let merge = |max_notes| {
            Work::Merge { to: "u1".into(), pools: vec![], memo: None, minconf: None, max_notes }
                .canonical_hash("z_mergetoaddress")
        };
        assert_ne!(merge(Some(10)), merge(Some(20)));
        assert_ne!(merge(Some(10)), merge(None));
        let shield = |max_utxos| {
            Work::Shield {
                from: None,
                filter: zcash_client_backend::data_api::CoinbaseFilter::NonCoinbaseOnly,
                max_utxos,
                to: None,
            }
            .canonical_hash("z_mergetoaddress")
        };
        assert_ne!(shield(Some(1)), shield(Some(2)));
        assert_ne!(shield(Some(1)), shield(None));
    }

    /// A retried sweep under the same Idempotency-Key is the same request,
    /// although its notes are picked when it is built.
    #[test]
    fn a_sapling_sweep_request_hashes_by_cap_and_destination() {
        use crate::send_rpc::Work;
        let w = |max_notes, to: &str| {
            Work::SweepSapling { max_notes, to: to.into() }.canonical_hash("zipherd_sweepsapling")
        };
        assert_eq!(w(50, "u1a"), w(50, "u1a"));
        assert_ne!(w(50, "u1a"), w(10, "u1a"));
        assert_ne!(w(50, "u1a"), w(50, "u1b"));
    }

    fn store_with_account() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        let usk =
            zcash_keys::keys::UnifiedSpendingKey::from_seed(&Network::TestNetwork, &[7u8; 32], zip32::AccountId::ZERO)
                .unwrap();
        s.add_account(AccountRow {
            id: 0,
            name: None,
            ufvk: usk.to_unified_full_viewing_key().encode(&Network::TestNetwork).unwrap(),
            birthday: 1,
            seed_fingerprint: None,
            zip32_index: Some(0),
        })
        .unwrap();
        (dir, s)
    }

    fn plain_note(i: u8, pool: Pool, height: u32, value: u64, pending: Option<(Bytes32, u32)>) -> crate::lean::Note {
        crate::lean::Note {
            pool,
            txid: [i; 32],
            index: 0,
            height,
            position: u64::from(i),
            value_zat: value,
            nf: [i; 32],
            cm: [0; 32],
            is_change: false,
            coinbase: false,
            spent: None,
            path: None,
            account: 0,
            scope: 0,
            recipient: vec![],
            rseed: [0; 32],
            rho: [0; 32],
            version: 3,
            pending,
        }
    }

    /// Regression (review M4): after a restart the node's tip is known
    /// before the scanner has caught up to it. A send of ours expiring at
    /// 1,005 may already be mined in a block the wallet has not scanned:
    /// its input stays held until the scan passes its expiry, not until the
    /// node's tip does, and is not selectable meanwhile.
    #[test]
    fn holds_and_depth_follow_the_scanned_height_while_catching_up() {
        let (_d, mut s) = store_with_account();
        let send = [0xa1; 32];
        s.notes = vec![
            plain_note(1, Pool::Ironwood, 900, 100_000, None),
            plain_note(2, Pool::Ironwood, 900, 40_000, Some((send, 1_005))),
        ];
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1005, 10000, 0, 0)",
                [&send[..]],
            )
            .unwrap();
        s.blocks.push_back((1_000, vec![0; 32], [0; 3]));
        s.set_chain_tip(1_020).unwrap();
        assert_eq!(s.verified_tip(), 1_000);
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!((b.spendable, b.held.unmined_sends), (100_000, 40_000), "still held while catching up");
        assert_eq!(s.total_balance(0, 1).unwrap().1, 100_000);
        let target = s.verified_tip() + 1;
        assert!(!s.spendable(target).any(|n| n.position == 2), "a send does not select it");
        // Listings agree (0.6.1 counted them from the node's tip): the held
        // note is not listed, and depth is 101 at the scanned height, not 121.
        let f =
            |minconf| crate::lean_n::NoteFilter { minconf, maxconf: 9_999_999, addresses: None, include_held: false };
        let listed: Vec<u64> = s.unspent_notes(0, &f(1)).unwrap().iter().map(|n| n.value_zat).collect();
        assert_eq!(listed, vec![100_000], "the held note is not listed");
        assert_eq!(s.unspent_notes(0, &f(101)).unwrap().len(), 1);
        assert_eq!(s.unspent_notes(0, &f(102)).unwrap().len(), 0, "not 121 confirmations");
        assert_eq!(s.census_tip(), 1_000);
        assert_eq!(s.pq_spend_height(), 1_001, "post-quantum selection judges holds at the scanned height");
        // The scan passes the send's expiry without finding it mined: released,
        // also while the node's coin listings are behind (they say nothing
        // about shielded notes).
        s.utxos_checked_at = Some(1_000);
        s.pq_checked_at = Some(1_000);
        s.blocks.push_back((1_010, vec![0; 32], [0; 3]));
        assert_eq!(s.pq_spend_height(), 1_011, "confirmations do not wait for a listing");
        assert!(s.utxo_held(Some((send, 1_005)), 1_011) && s.pq_held(Some((send, 1_005)), 1_011));
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!((b.spendable, b.held.unmined_sends, b.pending), (140_000, 0, 0));
        assert_eq!(s.total_balance(0, 1).unwrap().1, 140_000);
    }

    /// One mined Bonsai coin of account 0, held by `pending`, on disk and in memory.
    fn with_bonsai_coin(s: &mut Store, value: i64, pending: (Bytes32, u32)) {
        s.conn
            .execute(
                "INSERT INTO pq_utxos(txid, idx, value_zat, height, account, key_idx, pending_txid, pending_expiry, coinbase)
                 VALUES (?1, 0, ?2, 900, 0, 0, ?3, ?4, 0)",
                rusqlite::params![&[0xb0u8; 32][..], value, &pending.0[..], pending.1],
            )
            .unwrap();
        s.load_pq().unwrap();
        assert_eq!(s.pq_utxos[0].pending, Some(pending));
    }

    /// An unmined Bonsai output of ours that another unmined transaction
    /// spends is held by it, not counted besides what that one pays back.
    #[test]
    fn an_unmined_bonsai_output_already_spent_is_held() {
        let (_d, mut s) = store_with_account();
        s.chain_tip = Some(1_000);
        s.conn
            .execute_batch(
                "INSERT INTO txs(txid, height, coinbase, expiry, raw) VALUES (zeroblob(32), NULL, 0, 1040, x'00');
                 INSERT INTO tx_outputs(txid, pool, idx, account, kind, value_zat) VALUES (zeroblob(32), 5, 0, 0, 0, 50000);",
            )
            .unwrap();
        let policy = crate::wallet::default_policy();
        assert_eq!(s.balances(0, policy).unwrap().held.total(), 0);
        let total = s.total_balance(0, 0).unwrap();
        put_waiting_hold(&s.conn, &([0; 32], 0), &([7; 32], 1_040)).unwrap();
        assert_eq!(s.balances(0, policy).unwrap().held.total(), 50_000);
        let sum = |t: (u64, u64)| t.0 + t.1;
        assert_eq!(sum(total) - sum(s.total_balance(0, 0).unwrap()), 50_000);
    }

    /// Regression (0.6.2 review): a Bonsai coin an unmined send of ours
    /// spends was `post_quantum.untrusted_pending`, not `held`: a payment to
    /// ourselves showed the money twice until it was mined.
    #[test]
    fn a_held_bonsai_coin_is_held_not_pending() {
        let (_d, mut s) = store_with_account();
        s.chain_tip = Some(1_000);
        s.pq_checked_at = Some(1_000);
        let send = [0xd2u8; 32];
        with_bonsai_coin(&mut s, 1_000_000_000, (send, 1_040));
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1040, 50000, 0, 0)",
                [&send[..]],
            )
            .unwrap();
        s.conn
            .execute(
                "INSERT INTO txs(txid, height, coinbase, expiry, raw) VALUES (?1, NULL, 0, 1040, x'00')",
                [&send[..]],
            )
            .unwrap();
        s.conn
            .execute(
                "INSERT INTO tx_outputs(txid, pool, idx, account, kind, value_zat) VALUES (?1, 4, 0, 0, ?2, 999950000)",
                rusqlite::params![&send[..], RECEIVE],
            )
            .unwrap();
        let policy = crate::wallet::default_policy();
        let b = s.balances(0, policy).unwrap();
        assert_eq!(s.pq_balance(0, 1_001), (0, 0), "neither spendable nor pending");
        assert_eq!(b.held, HeldBy { unmined_sends: 1_000_000_000, pczt: 0, mempool: 0 });
        assert_eq!(s.held_reason(&send).unwrap(), HeldReason::UnminedSend);
        assert_eq!(s.held_reason(&[0xd4; 32]).unwrap(), HeldReason::Mempool, "not ours");
        assert_eq!(b.pending, 999_950_000, "what the send pays back");
        // Past the expiry, held until the node lists the coins again.
        s.chain_tip = Some(1_041);
        assert_eq!(s.pq_balance(0, 1_042), (0, 0));
        assert_eq!(s.balances(0, policy).unwrap().held.total(), 1_000_000_000);
        s.pq_checked_at = Some(1_041);
        assert_eq!(s.pq_balance(0, 1_042), (1_000_000_000, 0), "listed since: free again");
        assert_eq!(s.balances(0, policy).unwrap().held.total(), 0);
        assert_eq!(s.balances(1, policy).unwrap().held.total(), 0);
    }

    /// Regression (0.6.2 review): a Bonsai coin spent by a mempool
    /// transaction of another copy of the wallet stayed held after that
    /// transaction left the mempool: until its expiry, or for good when it
    /// has none. Mined, it keeps the hold until the coin listing drops it.
    #[tokio::test]
    async fn a_bonsai_hold_ends_when_its_transaction_leaves_the_mempool() {
        use axum::{Json, Router, routing::post};
        use serde_json::Value;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        for expiry in [0, 1_040] {
            let (dir, mut s) = store_with_account();
            s.chain_tip = Some(1_000);
            s.pq_checked_at = Some(1_000);
            let other = [0xd3u8; 32];
            with_bonsai_coin(&mut s, 70_000, (other, expiry));
            let shared: crate::lean::SharedStore = Arc::new(tokio::sync::Mutex::new(s));
            let mined = Arc::new(AtomicBool::new(true));
            let silent = Arc::new(AtomicBool::new(false));
            let app = {
                let (mined, silent) = (mined.clone(), silent.clone());
                Router::new().route(
                    "/",
                    post(move |Json(v): Json<Value>| {
                        let (result, error) = match v["method"].as_str() {
                            Some("getrawmempool") => (json!([]), Value::Null),
                            _ if mined.load(Ordering::SeqCst) => {
                                (json!({"height": 1_000, "confirmations": 1}), Value::Null)
                            }
                            _ if silent.load(Ordering::SeqCst) => {
                                (Value::Null, json!({"code": -32603, "message": "busy"}))
                            }
                            _ => (
                                Value::Null,
                                json!({"code": -5, "message": "Transaction not found in mempool or best chain"}),
                            ),
                        };
                        async move { Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": result, "error": error})) }
                    }),
                )
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = NodeClient::new(&format!("http://{addr}/"), None, Network::TestNetwork).unwrap();
            refresh_mempool(&client, Network::TestNetwork, &shared).await.unwrap();
            assert_eq!(shared.lock().await.pq_utxos[0].pending, Some((other, expiry)), "mined: not free");
            mined.store(false, Ordering::SeqCst);
            silent.store(true, Ordering::SeqCst);
            refresh_mempool(&client, Network::TestNetwork, &shared).await.unwrap();
            assert_eq!(shared.lock().await.pq_utxos[0].pending, Some((other, expiry)), "no answer: not free");
            silent.store(false, Ordering::SeqCst);
            refresh_mempool(&client, Network::TestNetwork, &shared).await.unwrap();
            assert_eq!(shared.lock().await.pq_utxos[0].pending, None, "gone (expiry {expiry}): released");
            let on_disk = Store::open(&dir.path().join("lean.sqlite")).unwrap();
            assert_eq!(on_disk.pq_utxos[0].pending, None, "on disk too");
        }
    }

    /// Regression (review M5): zipherd spends only Orchard and Ironwood
    /// notes, so a mature Sapling note is reported apart, never as
    /// spendable or pending; `z_gettotalbalance` still counts it, as zcashd.
    #[test]
    fn sapling_notes_are_not_spendable_balance() {
        let (_d, mut s) = store_with_account();
        s.chain_tip = Some(1_000);
        s.notes = vec![
            plain_note(1, Pool::Orchard, 900, 100_000, None),
            plain_note(2, Pool::Sapling, 900, 70_000, None),
            plain_note(3, Pool::Sapling, 998, 5_000, None),
        ];
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!((b.spendable, b.pending, b.unspendable_sapling), (100_000, 0, 75_000));
        assert_eq!(b.total(), 175_000, "still the wallet's");
        assert_eq!(s.total_balance(0, 1).unwrap().1, 175_000);
        assert_eq!(s.total_balance(0, 0).unwrap().1, 175_000);
    }

    /// Regression (review M6): a TEX payment's hop pays the wallet's
    /// one-time transparent address, and the payment spends that output
    /// while the hop is still unmined. The output is held by the payment,
    /// not pending funds of the wallet's.
    #[test]
    fn an_unmined_tex_hop_output_is_held_by_its_payment() {
        let (_d, mut s) = store_with_account();
        s.chain_tip = Some(1_000);
        let (hop, pay) = ([0xb1u8; 32], [0xb2u8; 32]);
        s.notes = vec![plain_note(1, Pool::Ironwood, 900, 200_000, None)];
        for t in [hop, pay] {
            s.conn
                .execute(
                    "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1040, 10000, 0, 0)",
                    [&t[..]],
                )
                .unwrap();
            s.conn
                .execute(
                    "INSERT INTO txs(txid, height, coinbase, expiry, raw) VALUES (?1, NULL, 0, 1040, x'00')",
                    [&t[..]],
                )
                .unwrap();
        }
        s.conn
            .execute(
                "INSERT INTO tx_outputs(txid, pool, idx, account, kind, value_zat) VALUES (?1, 0, 0, 0, ?2, 50000)",
                rusqlite::params![&hop[..], CHANGE],
            )
            .unwrap();
        s.conn
            .execute(
                "INSERT INTO held_outpoints(txid, idx, spender, expiry) VALUES (?1, 0, ?2, 1040)",
                rusqlite::params![&hop[..], &pay[..]],
            )
            .unwrap();
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!((b.transparent_pending, b.held.unmined_sends), (0, 50_000));
        assert_eq!(s.total_balance(0, 0).unwrap().0, 0);
        // The payment expired: the hop's output is the wallet's again.
        s.conn.execute("UPDATE held_outpoints SET expiry = 990", []).unwrap();
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!((b.transparent_pending, b.held.unmined_sends), (50_000, 0));
        assert_eq!(s.total_balance(0, 0).unwrap().0, 50_000);
    }

    /// What unmined transactions hold is reported by reason, outside every
    /// other bucket; a PCZT's hold ends at its expiry height (the next block
    /// could no longer include it), and the mempool pass then drops its
    /// record, logs it and releases its notes.
    #[test]
    fn held_value_by_reason_and_pczt_holds_expire() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        let usk =
            zcash_keys::keys::UnifiedSpendingKey::from_seed(&Network::TestNetwork, &[7u8; 32], zip32::AccountId::ZERO)
                .unwrap();
        s.add_account(AccountRow {
            id: 0,
            name: None,
            ufvk: usk.to_unified_full_viewing_key().encode(&Network::TestNetwork).unwrap(),
            birthday: 1,
            seed_fingerprint: None,
            zip32_index: Some(0),
        })
        .unwrap();
        s.chain_tip = Some(1_000);
        let note = |i: u8, value: u64, pending: Option<(Bytes32, u32)>| crate::lean::Note {
            pool: Pool::Ironwood,
            txid: [i; 32],
            index: 0,
            height: 900,
            position: u64::from(i),
            value_zat: value,
            nf: [i; 32],
            cm: [0; 32],
            is_change: false,
            coinbase: false,
            spent: None,
            path: None,
            account: 0,
            scope: 0,
            recipient: vec![],
            rseed: [0; 32],
            rho: [0; 32],
            version: 3,
            pending,
        };
        let (send, pczt, other) = ([0xa1; 32], [0xa2; 32], [0xa3; 32]);
        s.notes = vec![
            note(1, 100_000, None),
            note(2, 3_597 * 100_000_000, Some((pczt, 1_010))),
            note(3, 20_000, Some((send, 1_040))),
            note(4, 30_000, Some((other, 1_040))),
        ];
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1040, 10000, 0, 0)",
                [&send[..]],
            )
            .unwrap();
        s.conn.execute("INSERT INTO pczt_holds(txid, expiry_height) VALUES (?1, 1010)", [&pczt[..]]).unwrap();
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!(b.held, HeldBy { unmined_sends: 20_000, pczt: 3_597 * 100_000_000, mempool: 30_000 });
        assert_eq!(b.spendable, 100_000, "held value is in no other bucket");
        assert_eq!(b.total(), 100_000);

        // The other transaction left the mempool: released. The PCZT and
        // our send keep their holds.
        let empty = HashSet::new();
        s.drop_gone(&empty, &empty).unwrap();
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!(b.held, HeldBy { unmined_sends: 20_000, pczt: 3_597 * 100_000_000, mempool: 0 });

        // At its expiry height the PCZT can no longer be mined at the next
        // block: its note counts as spendable again at once. The PCZT is
        // remembered for the reorg window: a shorter chain revives it.
        s.chain_tip = Some(1_010);
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!(b.held.pczt, 0);
        assert_eq!(b.spendable, 100_000 + 30_000 + 3_597 * 100_000_000);
        assert!(s.spendable(1_011).any(|n| n.position == 2), "selectable again");
        let rows =
            |s: &Store| -> i64 { s.conn.query_row("SELECT count(*) FROM pczt_holds", [], |r| r.get(0)).unwrap() };
        s.chain_tip = Some(1_010 + crate::lean::REORG_DEPTH - 1);
        s.drop_gone(&empty, &empty).unwrap();
        assert_eq!(rows(&s), 1, "kept for the reorg window");
        assert!(s.spendable(1_011).any(|n| n.position == 2), "still selectable");
        s.chain_tip = Some(1_010 + crate::lean::REORG_DEPTH);
        s.drop_gone(&empty, &empty).unwrap();
        assert_eq!(rows(&s), 0, "the expired PCZT's record is dropped");
        assert_eq!(s.notes[1].pending, None, "and its note released");
        assert_eq!(s.notes[2].pending, Some((send, 1_040)), "our send keeps its hold");
    }

    /// One Bonsai coin and the key it is paid to, held by `pending`.
    fn with_bonsai_key_and_coin(s: &mut Store, pending: (Bytes32, u32)) -> Outpoint {
        s.conn
            .execute(
                "INSERT INTO pq_keys(account, idx, public_key, commitment, address, exposed_at, used)
                 VALUES (0, 0, zeroblob(32), zeroblob(32), 'a', 1, 1)",
                [],
            )
            .unwrap();
        with_bonsai_coin(s, 1_000_000, pending);
        assert_eq!(s.pq_keys.len(), 1);
        ([0xb0; 32], 0)
    }

    fn a_send(s: &Store, txid: &Bytes32, expiry: u32, mined: Option<u32>, coin: Outpoint) {
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix, mined_height)
                 VALUES (?1, x'00', 1, ?2, 10000, 0, 0, ?3)",
                rusqlite::params![&txid[..], expiry, mined],
            )
            .unwrap();
        put_inputs(&s.conn, txid, expiry, &[], &[coin]).unwrap();
    }

    /// Our send was mined in a block the coin listing has not covered: the
    /// coin, still listed, goes to it when what held it lets go.
    #[test]
    fn a_coin_spent_in_a_block_not_listed_yet_is_not_freed() {
        let (_d, mut s) = store_with_account();
        let (send, pczt) = ([0xd1; 32], [0xd2; 32]);
        s.chain_tip = Some(1_048);
        let coin = with_bonsai_key_and_coin(&mut s, (pczt, 1_150));
        s.pq_checked_at = Some(1_047);
        a_send(&s, &send, 1_100, Some(1_048), coin);
        put_pczt(&s.conn, &pczt, 1_150, &[], &[coin]).unwrap();
        s.release_holds(pczt, false).unwrap();
        assert_eq!(s.pq_utxos[0].pending, Some((send, 1_100)));
        s.pq_checked_at = Some(1_048);
        assert!(s.claims(None).unwrap().coins.is_empty(), "the listing has covered its block");
    }

    /// Without any listing yet, a coin of a long expired send is still held.
    #[test]
    fn a_coin_no_listing_covered_is_not_freed() {
        let (_d, mut s) = store_with_account();
        let (send, pczt) = ([0xd1; 32], [0xd2; 32]);
        s.chain_tip = Some(1_200);
        let coin = with_bonsai_key_and_coin(&mut s, (pczt, 1_250));
        s.pq_checked_at = None;
        a_send(&s, &send, 1_050, None, coin);
        put_pczt(&s.conn, &pczt, 1_250, &[], &[coin]).unwrap();
        s.prune_inputs().unwrap();
        s.release_holds(pczt, false).unwrap();
        assert_eq!(s.pq_utxos[0].pending, Some((send, 1_050)));
    }

    /// A transaction that left the mempool leaves its coin to our expired
    /// send, which a block not listed yet may have.
    #[test]
    fn a_coin_a_gone_transaction_held_goes_to_our_send() {
        let (_d, mut s) = store_with_account();
        let (send, other) = ([0xd1; 32], [0xd3; 32]);
        s.chain_tip = Some(1_055);
        let coin = with_bonsai_key_and_coin(&mut s, (other, 1_100));
        s.pq_checked_at = Some(1_045);
        a_send(&s, &send, 1_050, None, coin);
        let none = HashSet::new();
        s.drop_gone(&none, &none).unwrap();
        assert_eq!(s.pq_utxos[0].pending, Some((send, 1_050)));
        s.load_pq().unwrap();
        assert_eq!(s.pq_utxos[0].pending, Some((send, 1_050)), "on disk too");
        s.pq_checked_at = Some(1_055);
        assert!(!s.pq_held(s.pq_utxos[0].pending, 1_056), "free once listed");
    }

    /// A PCZT that spends two accounts' notes outlives the removal of one; one
    /// known only by what it spends goes with its account.
    #[test]
    fn removing_an_account_keeps_the_pczts_of_the_others() {
        let (_d, mut s) = store_with_account();
        let (both, own) = ([0xd1; 32], [0xd2; 32]);
        for (i, account) in [(1u8, 0u32), (2, 1), (3, 0)] {
            s.conn
                .execute(
                    "INSERT INTO notes(pool, txid, idx, height, position, value_zat, nf, cm, is_change, account, scope, recipient, rseed, rho, version)
                     VALUES (2, ?1, 0, 900, ?2, 1000, ?1, zeroblob(32), 0, ?3, 0, zeroblob(43), zeroblob(32), zeroblob(32), 3)",
                    rusqlite::params![&[i; 32][..], i, account],
                )
                .unwrap();
        }
        let nf = |i: u8| (Pool::Ironwood, [i; 32]);
        put_pczt(&s.conn, &both, 150, &[nf(1), nf(2)], &[]).unwrap();
        put_pczt(&s.conn, &own, 150, &[nf(3)], &[]).unwrap();
        s.remove_account(0).unwrap();
        let left: Vec<Vec<u8>> = s
            .conn
            .prepare("SELECT txid FROM pczt_holds")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(left, vec![both.to_vec()]);
    }
}
