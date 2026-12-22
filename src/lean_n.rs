//! Shielded note census in the lean store: `z_listunspent` and
//! `zipherd_notesummary`.
//!
//! Both read the `notes` table with one SQL statement each, through the
//! partial index `notes_unspent` (unspent notes only), so a wallet with
//! hundreds of thousands of spent notes pays only for its unspent ones. No
//! note is decrypted and the node is not asked anything: addresses and memos
//! come from the history rows (`tx_outputs`) recorded when the transaction
//! was fetched after the scan.
//!
//! A note's state follows `Store::balances` exactly:
//! - **held**: spent by an unmined transaction that can still be mined (our
//!   send, an open PCZT of ours, or one seen in the mempool); listed by
//!   `z_listunspent` only with its `includeHeld` extension;
//! - **immature**: shielded coinbase less than 100 blocks deep;
//! - **spendable**: deep enough under the confirmation policy (ZIP 315: 3
//!   confirmations for the wallet's own change, 10 for received funds);
//! - **pending**: mined but not deep enough yet.
//!
//! Zero-value notes (a transaction may pad its outputs with them, some paid
//! to us) are neither listed nor counted, as in zcashd: they hold nothing and
//! spending one only adds to the fee.

use anyhow::Result;
use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;

use crate::lean::{Bytes32, COINBASE_MATURITY, Pool, Store, arr};
use crate::lean_h::{CHANGE, RECEIVE};

/// The partial index both queries read (created by `Store::open`).
pub(crate) const INDEX: &str = "CREATE INDEX IF NOT EXISTS notes_unspent
    ON notes(account, height, pool, value_zat, scope, coinbase, pending_expiry) WHERE spent_height IS NULL;";

/// Notes below this value (0.01 ZEC) count as dust.
pub const DUST_ZAT: u64 = 1_000_000;

/// Upper bounds (exclusive) of the size buckets, in zatoshis; the last
/// bucket is open-ended.
pub const BUCKETS: [u64; 5] = [DUST_ZAT, 10_000_000, 100_000_000, 1_000_000_000, 10_000_000_000];

/// An unspent shielded note, as `z_listunspent` lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct NoteRow {
    pub pool: Pool,
    pub txid: Bytes32,
    pub index: u32,
    pub height: u32,
    pub value_zat: u64,
    pub is_change: bool,
    pub coinbase: bool,
    /// The address it was paid to, when the history row names one.
    pub address: Option<String>,
    /// `None` until the transaction's history row is recorded; then the
    /// memo (trailing zeros trimmed), `Some(None)` for an empty memo.
    pub memo: Option<Option<Vec<u8>>>,
    /// Spent by a transaction that is not mined yet and can still be: why,
    /// its txid and its expiry height (listed only with `include_held`).
    pub held: Option<(crate::lean_m::HeldReason, Bytes32, u32)>,
}

/// Which notes `z_listunspent` returns.
#[derive(Debug, Clone, Default)]
pub struct NoteFilter {
    pub minconf: u32,
    pub maxconf: u32,
    /// Only notes paid to one of these (encoded) addresses.
    pub addresses: Option<Vec<String>>,
    /// Also list notes held by an unmined spend (with `held` set).
    pub include_held: bool,
}

/// Count and value.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    pub count: u64,
    pub value_zat: u64,
}

/// `zipherd_notesummary`: the account's unspent notes in aggregate.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NoteSummary {
    /// The height confirmations are counted from.
    pub tip: u32,
    pub total: Tally,
    /// Per pool, in `POOLS` order (Sapling, Orchard, Ironwood).
    pub pools: [Tally; 3],
    /// Per size bucket (see [`BUCKETS`]); the first is dust.
    pub sizes: [Tally; 6],
    pub largest_zat: u64,
    pub smallest_zat: u64,
    pub spendable: Tally,
    pub pending: Tally,
    pub immature: Tally,
    pub held: Tally,
    /// `held` by reason: our unmined sends, open PCZTs, others' mempool
    /// transactions.
    pub held_by: HeldTallies,
    /// Unspent transparent outputs of the account.
    pub transparent: Tally,
}

/// Held notes by reason.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HeldTallies {
    pub unmined_sends: Tally,
    pub pczt: Tally,
    pub mempool: Tally,
}

/// The state of a note as SQL, given `?2` = target height (tip + 1), `?3` /
/// `?4` = confirmations needed for change / received notes, `?5` = coinbase
/// maturity and `?6` = the anchor height a send would use: 0 spendable,
/// 1 pending, 2 immature, 3 held. As in `Store::balances`, a note mined above
/// the anchor is not in the anchor's tree, so it is pending until it is.
const STATE: &str = "CASE
      WHEN pending_expiry IS NOT NULL AND (pending_expiry = 0 OR pending_expiry >= ?2) THEN 3
      WHEN coinbase != 0 AND ?2 < height + ?5 THEN 2
      WHEN ?2 - height >= CASE WHEN scope = 1 THEN ?3 ELSE ?4 END AND height <= ?6 THEN 0
      ELSE 1 END";

fn tally(count: i64, value: i64) -> Result<Tally> {
    Ok(Tally { count: u64::try_from(count)?, value_zat: u64::try_from(value)? })
}

impl Store {
    /// The height listings count confirmations and holds from: the node's
    /// tip, but never above what the wallet has scanned (`verified_tip`).
    /// While the scanner catches up, or before a pass has checked the node's
    /// chain for a reorg, the node's tip would report deposits deeper than
    /// the wallet has seen them and holds of sends mined in unscanned blocks
    /// as expired.
    pub fn census_tip(&self) -> u32 {
        self.verified_tip()
    }

    /// Whether every note change in memory is on disk (the census reads disk).
    pub(crate) fn notes_saved(&self) -> bool {
        !self.rewrite_notes && self.new_from == self.notes.len() && self.spent_dirty.is_empty()
    }

    fn save_notes(&mut self) -> Result<()> {
        if !self.notes_saved() { self.persist() } else { Ok(()) }
    }

    /// `account`'s unspent shielded notes with between `minconf` and
    /// `maxconf` confirmations, oldest first, leaving out notes held by an
    /// unmined spend. One query.
    pub fn unspent_notes(&mut self, account: u32, filter: &NoteFilter) -> Result<Vec<NoteRow>> {
        self.save_notes()?;
        let tip = self.census_tip();
        let target = i64::from(tip) + 1;
        // confirmations = target - height; every note listed is mined at or
        // below the tip (`minconf` 0 included), also when the node is behind
        // what the wallet scanned.
        let max_height = target - i64::from(filter.minconf.max(1));
        let min_height = target - i64::from(filter.maxconf);
        let addresses = filter.addresses.as_ref().map(serde_json::to_string).transpose()?;
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT n.pool, n.txid, n.idx, n.height, n.value_zat, n.scope = 1, n.coinbase, o.kind, o.address, o.memo,
               n.pending_txid, n.pending_expiry, {}
             FROM notes n
             LEFT JOIN tx_outputs o
               ON o.txid = n.txid AND o.pool = n.pool + 2 AND o.idx = n.idx AND o.account = n.account
              AND o.kind IN (?6, ?7)
             WHERE n.account = ?1 AND n.spent_height IS NULL AND n.value_zat > 0
               AND (?8 OR NOT (n.pending_expiry IS NOT NULL AND (n.pending_expiry = 0 OR n.pending_expiry >= ?2)))
               AND n.height BETWEEN ?3 AND ?4
               AND (?5 IS NULL OR o.address IN (SELECT value FROM json_each(?5)))
             ORDER BY n.height, n.pool, n.position",
            crate::lean_m::HeldReason::sql("n.pending_txid")
        ))?;
        let rows = q
            .query_map(
                rusqlite::params![
                    account,
                    target,
                    min_height,
                    max_height,
                    addresses,
                    RECEIVE,
                    CHANGE,
                    filter.include_held
                ],
                |r| {
                    Ok((
                        r.get::<_, u8>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, u32>(2)?,
                        r.get::<_, u32>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, bool>(5)?,
                        r.get::<_, bool>(6)?,
                        r.get::<_, Option<u8>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<Vec<u8>>>(9)?,
                        (r.get::<_, Option<Vec<u8>>>(10)?, r.get::<_, Option<u32>>(11)?, r.get::<_, u8>(12)?),
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(|(pool, txid, index, height, value, is_change, coinbase, kind, address, memo, pending)| {
                let held = match pending {
                    (Some(t), Some(exp), reason) if exp == 0 || i64::from(exp) >= target => {
                        Some((crate::lean_m::HeldReason::from_sql(reason), arr(&t)?, exp))
                    }
                    _ => None,
                };
                Ok(NoteRow {
                    pool: crate::lean::POOLS
                        .get(pool as usize)
                        .copied()
                        .ok_or_else(|| anyhow::anyhow!("bad pool {pool}"))?,
                    txid: arr(&txid)?,
                    index,
                    height,
                    value_zat: u64::try_from(value)?,
                    is_change,
                    coinbase,
                    address,
                    memo: kind.map(|_| memo),
                    held,
                })
            })
            .collect()
    }

    /// Aggregates over `account`'s unspent notes (and the count of its
    /// unspent transparent outputs), in one query.
    pub fn note_summary(&mut self, account: u32, policy: ConfirmationsPolicy) -> Result<NoteSummary> {
        self.save_notes()?;
        let tip = self.census_tip();
        let target = i64::from(tip) + 1;
        let [b0, b1, b2, b3, b4] = BUCKETS.map(|b| b as i64);
        let sql = format!(
            "WITH s AS (
               SELECT pool, value_zat AS v, {STATE} AS state
               FROM notes WHERE account = ?1 AND spent_height IS NULL AND value_zat > 0)
             SELECT COUNT(*), TOTAL(v),
               SUM(pool = 0), TOTAL(CASE WHEN pool = 0 THEN v END),
               SUM(pool = 1), TOTAL(CASE WHEN pool = 1 THEN v END),
               SUM(pool = 2), TOTAL(CASE WHEN pool = 2 THEN v END),
               SUM(v < {b0}), TOTAL(CASE WHEN v < {b0} THEN v END),
               SUM(v >= {b0} AND v < {b1}), TOTAL(CASE WHEN v >= {b0} AND v < {b1} THEN v END),
               SUM(v >= {b1} AND v < {b2}), TOTAL(CASE WHEN v >= {b1} AND v < {b2} THEN v END),
               SUM(v >= {b2} AND v < {b3}), TOTAL(CASE WHEN v >= {b2} AND v < {b3} THEN v END),
               SUM(v >= {b3} AND v < {b4}), TOTAL(CASE WHEN v >= {b3} AND v < {b4} THEN v END),
               SUM(v >= {b4}), TOTAL(CASE WHEN v >= {b4} THEN v END),
               MAX(v), MIN(v),
               SUM(state = 0), TOTAL(CASE WHEN state = 0 THEN v END),
               SUM(state = 1), TOTAL(CASE WHEN state = 1 THEN v END),
               SUM(state = 2), TOTAL(CASE WHEN state = 2 THEN v END),
               SUM(state = 3), TOTAL(CASE WHEN state = 3 THEN v END),
               (SELECT COUNT(*) FROM utxos WHERE account = ?1),
               (SELECT TOTAL(value_zat) FROM utxos WHERE account = ?1)
             FROM s"
        );
        let mut q = self.conn.prepare_cached(&sql)?;
        let trusted = u32::from(policy.trusted());
        let untrusted = u32::from(policy.untrusted());
        // TOTAL() is a float; exact for any sum below 2^53 zatoshis (90
        // million ZEC), which the supply cap keeps every sum under.
        let anchor = crate::lean_db::anchor_height(u32::try_from(target)?, trusted);
        let cols: Vec<(i64, i64)> =
            q.query_row(rusqlite::params![account, target, trusted, untrusted, COINBASE_MATURITY, anchor], |r| {
                let int = |i: usize| -> rusqlite::Result<i64> { Ok(r.get::<_, Option<i64>>(i)?.unwrap_or(0)) };
                let zat = |i: usize| -> rusqlite::Result<i64> { Ok(r.get::<_, f64>(i)? as i64) };
                let mut out = vec![(int(0)?, zat(1)?)];
                for i in 0..9 {
                    out.push((int(2 + 2 * i)?, zat(3 + 2 * i)?));
                }
                out.push((int(20)?, int(21)?));
                for i in 0..4 {
                    out.push((int(22 + 2 * i)?, zat(23 + 2 * i)?));
                }
                out.push((int(30)?, zat(31)?));
                Ok(out)
            })?;
        let t = |i: usize| tally(cols[i].0, cols[i].1);
        let mut held_by = HeldTallies::default();
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT {} AS reason, COUNT(*), TOTAL(value_zat) FROM notes
             WHERE account = ?1 AND spent_height IS NULL AND value_zat > 0
               AND pending_expiry IS NOT NULL AND (pending_expiry = 0 OR pending_expiry >= ?2)
             GROUP BY reason",
            crate::lean_m::HeldReason::sql("pending_txid")
        ))?;
        let rows = q
            .query_map(rusqlite::params![account, target], |r| {
                Ok((r.get::<_, u8>(0)?, r.get::<_, i64>(1)?, r.get::<_, f64>(2)? as i64))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (reason, count, value) in rows {
            let slot = match crate::lean_m::HeldReason::from_sql(reason) {
                crate::lean_m::HeldReason::UnminedSend => &mut held_by.unmined_sends,
                crate::lean_m::HeldReason::Pczt => &mut held_by.pczt,
                crate::lean_m::HeldReason::Mempool => &mut held_by.mempool,
            };
            *slot = tally(count, value)?;
        }
        Ok(NoteSummary {
            tip,
            total: t(0)?,
            pools: [t(1)?, t(2)?, t(3)?],
            sizes: [t(4)?, t(5)?, t(6)?, t(7)?, t(8)?, t(9)?],
            largest_zat: u64::try_from(cols[10].0)?,
            smallest_zat: u64::try_from(cols[10].1)?,
            spendable: t(11)?,
            pending: t(12)?,
            immature: t(13)?,
            held: t(14)?,
            held_by,
            transparent: t(15)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lean::{AccountRow, Note};
    use crate::net::Network;

    fn store(dir: &std::path::Path) -> Store {
        let mut s = Store::open(&dir.join("lean.sqlite")).unwrap();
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
        s
    }

    fn note(i: u32, pool: Pool, height: u32, value: u64, scope: u8) -> Note {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&i.to_le_bytes());
        Note {
            pool,
            txid: id,
            index: 0,
            height,
            position: u64::from(i),
            value_zat: value,
            nf: id,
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
            pending: None,
        }
    }

    /// Notes in every state, at depths around each threshold.
    fn mixed() -> Vec<Note> {
        let mut notes = vec![
            note(1, Pool::Orchard, 980, 100_000, 0),       // 21 confirmations: spendable
            note(2, Pool::Orchard, 995, 20_000, 0),        // 6, received: pending
            note(3, Pool::Ironwood, 998, 3_000, 1),        // 3, change: above the anchor (tip - 3), pending
            note(4, Pool::Ironwood, 999, 7_000, 1),        // 2, change: pending
            note(5, Pool::Sapling, 991, 500_000_000, 0),   // 10, received: spendable
            note(6, Pool::Orchard, 992, 1_200_000_000, 0), // 9: pending
        ];
        let mut cb = note(7, Pool::Orchard, 950, 26_000_000, 0); // coinbase, 51 deep: immature
        cb.coinbase = true;
        notes.push(cb);
        let mut cb = note(8, Pool::Orchard, 901, 26_000_000, 0); // coinbase, 100 deep: spendable
        cb.coinbase = true;
        notes.push(cb);
        let mut held = note(9, Pool::Orchard, 900, 50_000, 0); // spent by our unmined send
        held.pending = Some(([9; 32], 1_040));
        notes.push(held);
        let mut freed = note(10, Pool::Orchard, 901, 60_000, 0); // that send expired: spendable
        freed.pending = Some(([8; 32], 990));
        notes.push(freed);
        let mut spent = note(11, Pool::Orchard, 800, 9_999_999, 0); // spent: never counted
        spent.spent = Some((850, [1; 32]));
        notes.push(spent);
        let mut other = note(12, Pool::Orchard, 800, 4_444, 0); // another account's
        other.account = 1;
        notes.push(other);
        notes
    }

    #[test]
    fn summary_matches_balances() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(dir.path());
        s.notes = mixed();
        let policy = crate::wallet::default_policy();
        let sum = s.note_summary(0, policy).unwrap();
        assert!(s.notes_saved(), "the census saved the notes first");
        let b = s.balances(0, policy).unwrap();
        // The census goes by depth; balances keep Sapling notes (here only
        // note 5, deep enough) out of `spendable`, as zipherd cannot spend them.
        assert_eq!(sum.spendable.value_zat, b.spendable + b.unspendable_sapling);
        assert_eq!(b.unspendable_sapling, 500_000_000);
        assert_eq!(sum.immature.value_zat, b.immature);
        assert_eq!(sum.pending.value_zat, b.pending, "no unmined change here, so pending is notes only");
        assert_eq!(sum.spendable.count, 4);
        assert_eq!(sum.pending.count, 4);
        assert_eq!(sum.immature.count, 1);
        assert_eq!(sum.held, Tally { count: 1, value_zat: 50_000 });
        assert_eq!(sum.total.count, 10);
        assert_eq!(sum.total.value_zat, b.spendable + b.pending + b.immature + b.unspendable_sapling + 50_000);
        assert_eq!(sum.pools[0], Tally { count: 1, value_zat: 500_000_000 });
        assert_eq!(sum.pools[2], Tally { count: 2, value_zat: 10_000 });
        assert_eq!(sum.pools.iter().map(|p| p.count).sum::<u64>(), 10);
        assert_eq!(sum.sizes[0].count, 6, "dust: below 0.01");
        assert_eq!(sum.sizes[2], Tally { count: 2, value_zat: 52_000_000 });
        assert_eq!(sum.sizes[3], Tally { count: 1, value_zat: 500_000_000 });
        assert_eq!(sum.sizes[4], Tally { count: 1, value_zat: 1_200_000_000 });
        assert_eq!(sum.sizes.iter().map(|p| p.count).sum::<u64>(), 10);
        assert_eq!((sum.largest_zat, sum.smallest_zat), (1_200_000_000, 3_000));
        assert_eq!(sum.tip, 1_000);
    }

    /// Zero-value notes (dummy-padded outputs paid to us) are not unspent
    /// funds: not listed, not counted, never selected (zcashd lists none).
    #[test]
    fn zero_value_notes_are_not_listed_counted_or_selected() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(dir.path());
        s.notes = mixed();
        let policy = crate::wallet::default_policy();
        let all = NoteFilter { minconf: 1, maxconf: 9_999_999, addresses: None, include_held: true };
        let before = (s.unspent_notes(0, &all).unwrap(), s.note_summary(0, policy).unwrap());
        let zero = [
            note(20, Pool::Orchard, 900, 0, 0),  // deep, received: would be spendable
            note(21, Pool::Orchard, 950, 0, 1),  // deep change
            note(22, Pool::Ironwood, 900, 0, 0), // deep, received
            note(23, Pool::Ironwood, 999, 0, 1), // pending change
        ];
        s.notes.extend(zero.iter().cloned());
        s.rewrite_notes = true;
        let after = (s.unspent_notes(0, &all).unwrap(), s.note_summary(0, policy).unwrap());
        assert!(after.0.iter().all(|n| n.value_zat > 0), "{:?}", after.0);
        assert_eq!(after, before);
        assert_ne!(after.1.smallest_zat, 0);
        let zero_pos: Vec<u64> = zero.iter().map(|n| n.position).collect();
        assert!(!s.spendable(1_001).any(|n| zero_pos.contains(&n.position)), "selection never takes them");
        assert!(s.spendable(1_001).any(|n| n.position == 1), "notes with value still are");
    }

    #[test]
    fn empty_wallet_summary() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(dir.path());
        let sum = s.note_summary(0, crate::wallet::default_policy()).unwrap();
        assert_eq!(sum, NoteSummary { tip: 1_000, ..Default::default() });
    }

    #[test]
    fn voting_notes_are_ironwood_held_at_the_snapshot() {
        let snapshot = 900;
        let mut notes = vec![
            note(1, Pool::Ironwood, 850, 10_000_000, 0), // held at the snapshot
            note(2, Pool::Ironwood, 900, 3_000_000, 1),  // mined at the snapshot: counts
            note(3, Pool::Ironwood, 901, 50_000_000, 0), // mined after: does not
            note(4, Pool::Orchard, 800, 70_000_000, 0),  // Orchard: not a voting pool
            note(5, Pool::Sapling, 800, 80_000_000, 0),  // Sapling: not a voting pool
        ];
        let mut later = note(6, Pool::Ironwood, 800, 2_000_000, 0); // spent after: counts
        later.spent = Some((950, [6; 32]));
        notes.push(later);
        let mut at = note(7, Pool::Ironwood, 800, 40_000_000, 0); // spent at the snapshot: does not
        at.spent = Some((900, [7; 32]));
        notes.push(at);
        let mut other = note(8, Pool::Ironwood, 800, 90_000_000, 0); // another account's
        other.account = 1;
        notes.push(other);
        let weight = |account: u32, at: u32| {
            let held: Vec<&Note> = notes.iter().filter(|n| n.held_at(account, at)).collect();
            (held.len(), held.iter().map(|n| n.value_zat).sum::<u64>())
        };
        assert_eq!(weight(0, snapshot), (3, 15_000_000));
        assert_eq!(weight(0, 849), (2, 42_000_000), "before note 1, with note 7 unspent");
        assert_eq!(weight(1, snapshot), (1, 90_000_000));
    }

    #[test]
    fn list_filters_depth_spent_held_and_address() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(dir.path());
        s.notes = mixed();
        // Stores written before the scanner set `is_change` from the key
        // scope hold false for every note: the listing goes by the scope.
        for n in &mut s.notes {
            n.is_change = false;
        }
        s.persist().unwrap();
        // History rows: note 1 received at an address with a text memo,
        // note 3 is change (no address), note 5 has no row yet.
        let id = |i: u32| {
            let mut b = vec![0u8; 32];
            b[..4].copy_from_slice(&i.to_le_bytes());
            b
        };
        for (i, pool, kind, address, memo) in [
            (1u32, 3u8, RECEIVE, Some("utest1a"), Some(b"hi".to_vec())),
            (3, 4, CHANGE, None, None),
            (2, 3, RECEIVE, Some("utest1b"), None),
            // A send row of the same output never shadows the receive.
            (2, 3, crate::lean_h::SEND, Some("utest1b"), None),
        ] {
            s.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo) VALUES (?1, ?2, 0, 0, ?3, ?4, 1, ?5)",
                    rusqlite::params![id(i), pool, kind, address, memo],
                )
                .unwrap();
        }
        let all = s
            .unspent_notes(0, &NoteFilter { minconf: 0, maxconf: 9_999_999, addresses: None, include_held: false })
            .unwrap();
        let ids: Vec<u8> = all.iter().map(|n| n.txid[0]).collect();
        assert_eq!(ids, vec![8, 10, 7, 1, 5, 6, 2, 3, 4], "unspent, not held, oldest first");
        let n1 = all.iter().find(|n| n.txid[0] == 1).unwrap();
        assert_eq!(n1.address.as_deref(), Some("utest1a"));
        assert_eq!(n1.memo, Some(Some(b"hi".to_vec())));
        let n3 = all.iter().find(|n| n.txid[0] == 3).unwrap();
        assert_eq!((n3.address.as_deref(), &n3.memo, n3.is_change), (None, &Some(None), true));
        let n5 = all.iter().find(|n| n.txid[0] == 5).unwrap();
        assert_eq!(n5.memo, None, "no history row yet: memo unknown");
        assert!(all.iter().find(|n| n.txid[0] == 7).unwrap().coinbase);
        // minconf 10: heights up to 991.
        let deep = s
            .unspent_notes(0, &NoteFilter { minconf: 10, maxconf: 9_999_999, addresses: None, include_held: false })
            .unwrap();
        assert_eq!(deep.iter().map(|n| n.txid[0]).collect::<Vec<_>>(), vec![8, 10, 7, 1, 5]);
        // maxconf 2: heights 999 and up.
        let shallow =
            s.unspent_notes(0, &NoteFilter { minconf: 1, maxconf: 2, addresses: None, include_held: false }).unwrap();
        assert_eq!(shallow.iter().map(|n| n.txid[0]).collect::<Vec<_>>(), vec![4]);
        let at = s
            .unspent_notes(
                0,
                &NoteFilter {
                    minconf: 1,
                    maxconf: 9_999_999,
                    addresses: Some(vec!["utest1b".into(), "x".into()]),
                    include_held: false,
                },
            )
            .unwrap();
        assert_eq!(at.len(), 1);
        assert_eq!(at[0].txid[0], 2);
        assert!(
            s.unspent_notes(1, &NoteFilter { minconf: 1, maxconf: 9_999_999, addresses: None, include_held: false })
                .unwrap()
                .len()
                == 1
        );
    }

    /// Held notes by reason: in the summary, and listed only on request,
    /// each with why, by which transaction and until when.
    /// Regression (0.6.2 review): with the node behind the wallet (a shorter
    /// chain, another node), `z_listunspent 0` listed a note mined one block
    /// above the node's tip as confirmed once.
    #[test]
    fn a_note_above_the_nodes_tip_is_not_listed() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(dir.path());
        s.notes = vec![
            note(1, Pool::Ironwood, 1_004, 10_000, 0),
            note(2, Pool::Ironwood, 1_005, 20_000, 0),
            note(3, Pool::Ironwood, 1_006, 30_000, 0),
        ];
        s.blocks.push_back((1_010, vec![0; 32], [0; 3]));
        s.chain_tip = Some(1_004);
        for minconf in [0, 1] {
            let f = NoteFilter { minconf, maxconf: 9_999_999, addresses: None, include_held: false };
            let listed: Vec<u32> = s.unspent_notes(0, &f).unwrap().iter().map(|n| n.height).collect();
            assert_eq!(listed, vec![1_004], "minconf {minconf}");
        }
    }

    #[test]
    fn held_notes_by_reason() {
        use crate::lean_m::HeldReason;
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(dir.path());
        s.notes = mixed();
        // Note 9 is held by [9; 32], our send; note 2 by an open PCZT; note
        // 4 by a transaction seen in the mempool.
        s.notes[1].pending = Some(([0xb2; 32], 1_010));
        s.notes[3].pending = Some(([0xb4; 32], 1_040));
        s.persist().unwrap();
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1040, 10000, 0, 0)",
                [vec![9u8; 32]],
            )
            .unwrap();
        s.conn.execute("INSERT INTO pczt_holds(txid, expiry_height) VALUES (?1, 1010)", [vec![0xb2u8; 32]]).unwrap();
        let sum = s.note_summary(0, crate::wallet::default_policy()).unwrap();
        assert_eq!(sum.held, Tally { count: 3, value_zat: 50_000 + 20_000 + 7_000 });
        assert_eq!(
            sum.held_by,
            HeldTallies {
                unmined_sends: Tally { count: 1, value_zat: 50_000 },
                pczt: Tally { count: 1, value_zat: 20_000 },
                mempool: Tally { count: 1, value_zat: 7_000 },
            }
        );
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!(b.held.unmined_sends + b.held.pczt + b.held.mempool, sum.held.value_zat);

        let all = NoteFilter { minconf: 0, maxconf: 9_999_999, addresses: None, include_held: false };
        let listed = s.unspent_notes(0, &all).unwrap();
        assert!(listed.iter().all(|n| n.held.is_none()));
        assert!(!listed.iter().any(|n| [2, 4, 9].contains(&n.txid[0])), "held notes are left out by default");
        let with = s.unspent_notes(0, &NoteFilter { include_held: true, ..all }).unwrap();
        assert_eq!(with.len(), listed.len() + 3);
        let held: Vec<(u8, HeldReason, u8, u32)> =
            with.iter().filter_map(|n| n.held.map(|(r, t, e)| (n.txid[0], r, t[0], e))).collect();
        assert_eq!(
            held,
            vec![
                (9, HeldReason::UnminedSend, 9, 1_040),
                (2, HeldReason::Pczt, 0xb2, 1_010),
                (4, HeldReason::Mempool, 0xb4, 1_040),
            ]
        );
        // An expired hold is no hold: note 10 is listed as free.
        assert!(with.iter().find(|n| n.txid[0] == 10).unwrap().held.is_none());
    }

    /// A pool-sized wallet: many spent notes, thousands unspent. Each call is
    /// one statement over the partial index, and stays fast.
    #[test]
    fn large_wallet_census_uses_the_unspent_index() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(dir.path());
        s.chain_tip = Some(200_000);
        let unspent = 8_000u32;
        let spent = 40_000u32;
        let mut notes = Vec::with_capacity((unspent + spent) as usize);
        for i in 0..unspent + spent {
            let mut n = note(i, Pool::Orchard, 1 + i * 4, 26_000_000 + u64::from(i % 7), 0);
            n.coinbase = i % 3 == 0;
            if i < spent {
                n.spent = Some((n.height + 150, [2; 32]));
            }
            notes.push(n);
        }
        s.notes = notes;
        s.persist().unwrap();
        for sql in [
            "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM notes WHERE account = 0 AND spent_height IS NULL",
            "EXPLAIN QUERY PLAN SELECT txid FROM notes n WHERE n.account = 0 AND n.spent_height IS NULL AND n.height BETWEEN 1 AND 9",
        ] {
            let plan: Vec<String> =
                s.conn.prepare(sql).unwrap().query_map([], |r| r.get(3)).unwrap().map(|r| r.unwrap()).collect();
            assert!(plan.iter().any(|p| p.contains("notes_unspent")), "{plan:?}");
        }
        let t = std::time::Instant::now();
        let sum = s.note_summary(0, crate::wallet::default_policy()).unwrap();
        let list = s
            .unspent_notes(0, &NoteFilter { minconf: 1, maxconf: 9_999_999, addresses: None, include_held: false })
            .unwrap();
        let elapsed = t.elapsed();
        assert_eq!(sum.total.count, u64::from(unspent));
        assert_eq!(list.len(), unspent as usize);
        let b = s.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!((sum.spendable.value_zat, sum.immature.value_zat), (b.spendable, b.immature));
        // Generous for debug builds on slow CI machines; a release build
        // takes a few milliseconds.
        assert!(elapsed < std::time::Duration::from_secs(5), "census took {elapsed:?}");
    }
}
