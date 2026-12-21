//! Property tests: invariants checked over many generated inputs.
//!
//! - Balances: every unspent, unheld coin is in exactly one bucket; deeper
//!   tips and looser policies never shrink what is spendable.
//! - Deposit events: over random chains (mining, mempool, reorgs, expiry) the
//!   event stream per deposit follows its state machine, a repeated pass adds
//!   nothing, and the tracker ends up matching the chain.
//! - Coinbase events: over random mining and reorgs, each reward is found,
//!   matured and orphaned in order, never early, and the tracker (orphans
//!   included) matches the chain.
//! - Address allocation: deposit addresses are handed out in order, never
//!   twice, never past what a restore finds; shielded-only addresses never
//!   carry a transparent receiver; everything survives a reload.
//! - Reorgs: rewinding up to 99 blocks and rescanning reproduces the store
//!   byte for byte (by digest), on the recorded testnet fixture.
//! - Parsers: amounts round-trip exactly and junk never panics; the RPC
//!   password check accepts exactly the configured credential; the fixture
//!   reader rejects corrupt input without panicking or allocating huge buffers.

use std::collections::{HashMap, HashSet};

use crate::net::Network;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;

use crate::events::{DepositChange, DepositKey, EventDb, diff_deposits_with};
use crate::history::Entry;
use crate::lean::{AccountRow, Note, POOLS, Store};
use crate::lean_t::{EXTERNAL, INTERNAL, TUtxo};

const NET: Network = Network::TestNetwork;

fn account_row(id: u32, seed: u8) -> AccountRow {
    let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&NET, &[seed; 32], zip32::AccountId::ZERO).unwrap();
    AccountRow {
        id,
        name: None,
        ufvk: usk.to_unified_full_viewing_key().encode(&NET).unwrap(),
        birthday: 1,
        seed_fingerprint: None,
        zip32_index: Some(0),
    }
}

// ---------------------------------------------------------------- balances

#[derive(Debug, Clone)]
struct GenNote {
    pool: usize,
    account: u32,
    scope: u8,
    height: u32,
    value: u64,
    spent: bool,
    pending: Option<u32>,
}

fn gen_note() -> impl Strategy<Value = GenNote> {
    (
        0..3usize,
        0..2u32,
        0..2u8,
        1..=1_000u32,
        0..1u64 << 40,
        prop::bool::weighted(0.2),
        prop::option::weighted(0.2, 0..1_100u32),
    )
        .prop_map(|(pool, account, scope, height, value, spent, pending)| GenNote {
            pool,
            account,
            scope,
            height,
            value,
            spent,
            pending,
        })
}

#[derive(Debug, Clone)]
struct GenUtxo {
    addr: usize,
    height: u32,
    value: u64,
    coinbase: bool,
    pending: Option<u32>,
}

fn gen_utxo() -> impl Strategy<Value = GenUtxo> {
    (0..64usize, 1..=1_000u32, 0..1u64 << 40, prop::bool::weighted(0.2), prop::option::weighted(0.2, 0..1_100u32))
        .prop_map(|(addr, height, value, coinbase, pending)| GenUtxo { addr, height, value, coinbase, pending })
}

fn install(s: &mut Store, notes: &[GenNote], utxos: &[GenUtxo]) {
    s.notes = notes
        .iter()
        .enumerate()
        .map(|(i, n)| Note {
            pool: POOLS[n.pool],
            txid: [i as u8; 32],
            index: i as u32,
            height: n.height,
            position: i as u64,
            value_zat: n.value,
            nf: [i as u8; 32],
            cm: [0; 32],
            is_change: n.scope == 1,
            coinbase: false,
            spent: n.spent.then_some((n.height, [0xee; 32])),
            path: None,
            account: n.account,
            scope: n.scope,
            recipient: vec![],
            rseed: [0; 32],
            rho: [0; 32],
            version: 2,
            pending: n.pending.map(|exp| ([0xdd; 32], exp)),
        })
        .collect();
    let n = s.taddrs.len();
    s.utxos = utxos
        .iter()
        .enumerate()
        .map(|(i, u)| TUtxo {
            txid: [0x80 | i as u8; 32],
            index: i as u32,
            value_zat: u.value,
            height: u.height,
            coinbase: u.coinbase,
            addr: u.addr % n,
            pending: u.pending.map(|exp| ([0xdd; 32], exp)),
        })
        .collect();
}

fn live_hold(pending: Option<(crate::lean::Bytes32, u32)>, target: u32) -> bool {
    pending.is_some_and(|(_, exp)| exp == 0 || exp >= target)
}

#[test]
fn balance_buckets_partition_the_wallet() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    s.add_account(account_row(0, 7)).unwrap();
    s.add_account(account_row(1, 8)).unwrap();
    s.ensure_gap(&NET).unwrap();
    let default = crate::wallet::default_policy();
    let strict = ConfirmationsPolicy::new_symmetrical(std::num::NonZeroU32::new(20).unwrap(), false);
    let cell = std::cell::RefCell::new(s);
    let mut runner = TestRunner::new(Config { cases: 256, ..Config::default() });
    runner
        .run(
            &(
                prop::collection::vec(gen_note(), 0..30),
                prop::collection::vec(gen_utxo(), 0..20),
                1_000..1_200u32,
                0..50u32,
            ),
            |(notes, utxos, tip, raise)| {
                let mut s = cell.borrow_mut();
                let s = &mut *s;
                install(s, &notes, &utxos);
                s.chain_tip = Some(tip);
                // The node listed coins at the tip: expiry alone releases holds.
                s.utxos_checked_at = Some(tip + raise);
                let target = tip + 1;
                for account in 0..2 {
                    let b = s.balances(account, default).unwrap();
                    let shielded: u64 = s
                        .notes
                        .iter()
                        .filter(|n| n.account == account && n.spent.is_none() && !live_hold(n.pending, target))
                        .map(|n| n.value_zat)
                        .sum();
                    let transparent: u64 = s
                        .utxos
                        .iter()
                        .filter(|u| s.taddrs[u.addr].account == account && !live_hold(u.pending, target))
                        .map(|u| u.value_zat)
                        .sum();
                    prop_assert_eq!(
                        b.spendable + b.pending + b.immature + b.unspendable_sapling,
                        shielded,
                        "shielded buckets"
                    );
                    prop_assert_eq!(
                        b.transparent_spendable + b.transparent_pending + b.transparent_immature,
                        transparent,
                        "transparent buckets"
                    );
                    prop_assert_eq!(b.incoming + b.transparent_incoming, 0, "nothing in the mempool");
                    // Coinbase younger than 100 blocks is immature, in neither other bucket.
                    let young_coinbase: u64 = s
                        .utxos
                        .iter()
                        .filter(|u| s.taddrs[u.addr].account == account && !live_hold(u.pending, target))
                        .filter(|u| u.coinbase && target - u.height < 100)
                        .map(|u| u.value_zat)
                        .sum();
                    prop_assert_eq!(b.transparent_immature, young_coinbase, "transparent immature");

                    // A stricter policy moves value from spendable to pending only.
                    let st = s.balances(account, strict).unwrap();
                    prop_assert!(st.spendable <= b.spendable);
                    prop_assert!(st.transparent_spendable <= b.transparent_spendable);
                    prop_assert_eq!(st.total(), b.total());

                    // A deeper tip never makes anything less spendable.
                    s.chain_tip = Some(tip + raise);
                    let later = s.balances(account, default).unwrap();
                    s.chain_tip = Some(tip);
                    prop_assert!(later.spendable >= b.spendable);
                    prop_assert!(later.transparent_spendable >= b.transparent_spendable);
                    prop_assert!(later.total() >= b.total(), "expired holds release funds, nothing else changes");
                }
                Ok(())
            },
        )
        .unwrap();
}

// ---------------------------------------------------------------- events

#[derive(Debug, Clone)]
enum ChainOp {
    Advance(u32),
    /// New deposit: mined now, or in the mempool; coinbase.
    Deposit {
        mined: bool,
        coinbase: bool,
    },
    /// Mine the nth mempool deposit.
    Mine(usize),
    /// Reorg: everything mined above tip - depth leaves the chain; back to the
    /// mempool or gone.
    Reorg {
        depth: u32,
        to_mempool: bool,
    },
    /// The nth mempool deposit expires.
    Expire(usize),
    /// The nth mempool deposit disappears (evicted).
    Evict(usize),
}

fn chain_op() -> impl Strategy<Value = ChainOp> {
    prop_oneof![
        3 => (0..6u32).prop_map(ChainOp::Advance),
        3 => (any::<bool>(), prop::bool::weighted(0.15)).prop_map(|(mined, coinbase)| ChainOp::Deposit { mined, coinbase }),
        2 => any::<usize>().prop_map(ChainOp::Mine),
        1 => (1..8u32, any::<bool>()).prop_map(|(depth, to_mempool)| ChainOp::Reorg { depth, to_mempool }),
        1 => any::<usize>().prop_map(ChainOp::Expire),
        1 => any::<usize>().prop_map(ChainOp::Evict),
    ]
}

#[derive(Debug, Clone)]
struct Dep {
    id: usize,
    mined: Option<u32>,
    coinbase: bool,
    expired: bool,
}

fn entries(deps: &[Dep]) -> Vec<Entry> {
    deps.iter()
        .map(|d| Entry {
            txid: format!("{:064x}", d.id),
            mined_height: d.mined,
            block_time: None,
            expired: d.expired,
            coinbase: d.coinbase,
            category: if d.coinbase { "generate" } else { "receive" },
            address: None,
            amount_zat: 100_000,
            fee_zat: None,
            vout: 0,
            pool: "orchard",
            memo: None,
            meta: Default::default(),
        })
        .collect()
}

fn key_of(c: &DepositChange) -> DepositKey {
    match c {
        DepositChange::Detected(e) | DepositChange::Confirmed(e) | DepositChange::Pending(e) => {
            DepositKey { txid: e.txid.clone(), pool: e.pool.to_string(), vout: e.vout }
        }
        DepositChange::Reversed(k) | DepositChange::Dropped(k) => k.clone(),
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct KeyState {
    detected: bool,
    confirmed: bool,
    pending: bool,
}

#[test]
fn deposit_events_follow_the_chain() {
    const DEPTH: u32 = 3;
    let mut runner = TestRunner::new(Config { cases: 256, ..Config::default() });
    runner
        .run(&(prop::collection::vec(chain_op(), 1..60), any::<bool>()), |(ops, mempool)| {
            let dir = tempfile::tempdir().unwrap();
            let mut db = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
            let mut deps: Vec<Dep> = vec![];
            let mut tip = 1_000u32;
            let mut next_id = 0usize;
            let mut model: HashMap<DepositKey, KeyState> = HashMap::new();
            for op in ops {
                match op {
                    ChainOp::Advance(n) => tip += n,
                    ChainOp::Deposit { mined, coinbase } => {
                        let id = next_id;
                        next_id += 1;
                        // Coinbase is always mined.
                        deps.push(Dep { id, mined: (mined || coinbase).then_some(tip), coinbase, expired: false });
                    }
                    ChainOp::Mine(i) => {
                        let pool: Vec<usize> =
                            (0..deps.len()).filter(|&j| deps[j].mined.is_none() && !deps[j].expired).collect();
                        if !pool.is_empty() {
                            deps[pool[i % pool.len()]].mined = Some(tip);
                        }
                    }
                    ChainOp::Reorg { depth, to_mempool } => {
                        let fork = tip.saturating_sub(depth);
                        deps.retain_mut(|d| match d.mined {
                            Some(h) if h > fork => {
                                d.mined = None;
                                to_mempool && !d.coinbase
                            }
                            _ => true,
                        });
                    }
                    ChainOp::Expire(i) | ChainOp::Evict(i) => {
                        let pool: Vec<usize> =
                            (0..deps.len()).filter(|&j| deps[j].mined.is_none() && !deps[j].expired).collect();
                        if !pool.is_empty() {
                            let j = pool[i % pool.len()];
                            if matches!(op, ChainOp::Expire(_)) {
                                deps[j].expired = true;
                            } else {
                                deps.remove(j);
                            }
                        }
                    }
                }
                let current = entries(&deps);
                let tracked = db.tracked_deposits().unwrap();
                let pending = db.pending_deposits().unwrap();
                let changes = diff_deposits_with(&tracked, &pending, &current, tip, DEPTH, mempool);
                for c in &changes {
                    let k = key_of(c);
                    let s = model.entry(k.clone()).or_default();
                    match c {
                        DepositChange::Pending(_) => {
                            prop_assert!(mempool, "pending events only when enabled");
                            prop_assert!(!s.pending && !s.detected, "pending twice or while detected: {k:?}");
                            s.pending = true;
                        }
                        DepositChange::Dropped(_) => {
                            prop_assert!(s.pending, "dropped without pending: {k:?}");
                            s.pending = false;
                        }
                        DepositChange::Detected(_) => {
                            prop_assert!(!s.detected, "detected twice: {k:?}");
                            *s = KeyState { detected: true, confirmed: false, pending: false };
                        }
                        DepositChange::Confirmed(e) => {
                            prop_assert!(s.detected && !s.confirmed, "confirmed out of order: {k:?}");
                            let needed = if e.coinbase { DEPTH.max(crate::lean_t::COINBASE_MATURITY) } else { DEPTH };
                            prop_assert!(tip + 1 - e.mined_height.unwrap() >= needed, "confirmed too early");
                            s.confirmed = true;
                        }
                        DepositChange::Reversed(_) => {
                            prop_assert!(s.detected, "reversed without detection: {k:?}");
                            s.detected = false;
                            s.confirmed = false;
                        }
                    }
                }
                let payloads: Vec<_> = changes.into_iter().map(|c| (c, serde_json::json!({}))).collect();
                db.apply_deposits(&payloads).unwrap();

                // A second pass over the same chain reports nothing.
                let again = diff_deposits_with(
                    &db.tracked_deposits().unwrap(),
                    &db.pending_deposits().unwrap(),
                    &current,
                    tip,
                    DEPTH,
                    mempool,
                );
                prop_assert!(again.is_empty(), "repeat pass reported {again:?}");

                // The tracker matches the chain.
                let tracked = db.tracked_deposits().unwrap();
                for (e, d) in current.iter().zip(&deps) {
                    let k = DepositKey { txid: e.txid.clone(), pool: e.pool.to_string(), vout: 0 };
                    match d.mined {
                        Some(h) => {
                            let needed = if d.coinbase { DEPTH.max(crate::lean_t::COINBASE_MATURITY) } else { DEPTH };
                            let st = tracked.get(&k);
                            prop_assert!(st.is_some(), "mined deposit not tracked");
                            prop_assert_eq!(st.unwrap().confirmed, tip + 1 - h >= needed || model[&k].confirmed);
                        }
                        None => prop_assert!(!tracked.contains_key(&k), "unmined deposit still tracked"),
                    }
                }
            }
            Ok(())
        })
        .unwrap();
}

// ---------------------------------------------------------------- coinbase

#[derive(Debug, Clone)]
enum MineOp {
    Advance(u32),
    /// The wallet mines the block at the tip (one coinbase output).
    Mine,
    /// Blocks above tip - depth leave the chain with their rewards.
    Reorg(u32),
    /// The nth orphaned reward is mined again, at the tip.
    Remine(usize),
}

fn mine_op() -> impl Strategy<Value = MineOp> {
    prop_oneof![
        4 => (0..40u32).prop_map(MineOp::Advance),
        3 => Just(MineOp::Mine),
        1 => (1..100u32).prop_map(MineOp::Reorg),
        1 => any::<usize>().prop_map(MineOp::Remine),
    ]
}

#[test]
fn coinbase_events_follow_the_chain_under_reorgs() {
    use crate::events::CoinbaseChange;
    const MATURITY: u32 = crate::lean_t::COINBASE_MATURITY;
    let mut runner = TestRunner::new(Config { cases: 256, ..Config::default() });
    runner
        .run(&prop::collection::vec(mine_op(), 1..80), |ops| {
            let dir = tempfile::tempdir().unwrap();
            let mut db = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
            // Every reward ever mined: (id, mined height or None when orphaned).
            let mut rewards: Vec<(usize, Option<u32>)> = vec![];
            let mut tip = 5_000u32;
            // Model: per reward, (found, matured).
            let mut model: HashMap<String, (bool, bool)> = HashMap::new();
            for op in ops {
                match op {
                    MineOp::Advance(n) => tip += n,
                    MineOp::Mine => {
                        tip += 1;
                        rewards.push((rewards.len(), Some(tip)));
                    }
                    MineOp::Reorg(depth) => {
                        let fork = tip.saturating_sub(depth);
                        for r in rewards.iter_mut() {
                            if r.1.is_some_and(|h| h > fork) {
                                r.1 = None;
                            }
                        }
                        // The new chain is at least as long.
                    }
                    MineOp::Remine(i) => {
                        let gone: Vec<usize> = (0..rewards.len()).filter(|&j| rewards[j].1.is_none()).collect();
                        if !gone.is_empty() {
                            tip += 1;
                            rewards[gone[i % gone.len()]].1 = Some(tip);
                        }
                    }
                }
                let deps: Vec<Dep> = rewards
                    .iter()
                    .filter(|r| r.1.is_some())
                    .map(|&(id, mined)| Dep { id, mined, coinbase: true, expired: false })
                    .collect();
                let current = entries(&deps);
                let changes = crate::events::diff_coinbase(&db.tracked_coinbase().unwrap(), &current, tip);
                for c in &changes {
                    match c {
                        CoinbaseChange::Found(e) => {
                            let s = model.entry(e.txid.clone()).or_default();
                            prop_assert!(!s.0, "found twice: {}", e.txid);
                            *s = (true, false);
                        }
                        CoinbaseChange::Matured(e) => {
                            let s = model.entry(e.txid.clone()).or_default();
                            prop_assert!(s.0 && !s.1, "matured out of order: {}", e.txid);
                            prop_assert!(tip + 1 - e.mined_height.unwrap() >= MATURITY, "matured too early");
                            s.1 = true;
                        }
                        CoinbaseChange::Orphaned(k) => {
                            let s = model.entry(k.txid.clone()).or_default();
                            prop_assert!(s.0, "orphaned without being found: {}", k.txid);
                            *s = (false, false);
                        }
                    }
                }
                let payloads: Vec<_> = changes.into_iter().map(|c| (c, serde_json::json!({}))).collect();
                db.apply_coinbase(&payloads).unwrap();

                // A second pass over the same chain reports nothing.
                let again = crate::events::diff_coinbase(&db.tracked_coinbase().unwrap(), &current, tip);
                prop_assert!(again.is_empty(), "repeat pass reported {again:?}");

                // The tracker matches the chain: every mined reward is tracked
                // with the right maturity, every orphaned one as orphaned.
                let tracked = db.tracked_coinbase().unwrap();
                for &(id, mined) in &rewards {
                    let txid = format!("{id:064x}");
                    let k = DepositKey { txid: txid.clone(), pool: "orchard".into(), vout: 0 };
                    match (mined, tracked.get(&k)) {
                        (Some(h), Some(row)) => {
                            let want = if tip + 1 - h >= MATURITY { "matured" } else { "immature" };
                            prop_assert_eq!(&row.state, want);
                            prop_assert_eq!(row.height, h);
                        }
                        (Some(_), None) => prop_assert!(false, "mined reward not tracked"),
                        (None, Some(row)) => prop_assert_eq!(&row.state, "orphaned"),
                        (None, None) => prop_assert!(false, "an orphaned reward was forgotten"),
                    }
                }
            }
            Ok(())
        })
        .unwrap();
}

// ---------------------------------------------------------------- addresses

#[derive(Debug, Clone)]
enum AddrOp {
    Deposit,
    Change,
    Shielded,
    /// Funds arrive at the nth deposit address handed out.
    Fund(usize),
    Reload,
}

fn addr_op() -> impl Strategy<Value = AddrOp> {
    prop_oneof![
        4 => Just(AddrOp::Deposit),
        2 => Just(AddrOp::Change),
        2 => Just(AddrOp::Shielded),
        2 => any::<usize>().prop_map(AddrOp::Fund),
        1 => Just(AddrOp::Reload),
    ]
}

type AddrSnapshot = Vec<((u32, u8, u32), String, Option<u32>, bool)>;

fn snapshot(s: &Store) -> AddrSnapshot {
    s.taddrs.iter().map(|a| (a.key(), a.encoded.clone(), a.exposed_at, a.used)).collect()
}

#[test]
fn address_allocation_is_ordered_unique_and_restorable() {
    let gap = crate::wallet::gap_limits();
    let mut runner = TestRunner::new(Config { cases: 24, ..Config::default() });
    runner
        .run(&prop::collection::vec(addr_op(), 1..40), |ops| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("lean.sqlite");
            let mut s = Store::open(&path).unwrap();
            s.add_account(account_row(0, 9)).unwrap();
            // The first scan derives the gap (`ensure_gap`).
            s.ensure_gap(&NET).unwrap();
            s.chain_tip = Some(500);
            let mut handed: HashMap<u8, Vec<u32>> = HashMap::new();
            let mut funded: HashSet<u32> = HashSet::new();
            let mut uas: HashSet<String> = HashSet::new();
            for op in ops {
                match op {
                    AddrOp::Deposit | AddrOp::Change => {
                        let scope = if matches!(op, AddrOp::Deposit) { EXTERNAL } else { INTERNAL };
                        let prev = handed.get(&scope).and_then(|v| v.iter().max().copied());
                        let used = if scope == EXTERNAL { funded.iter().max().copied() } else { None };
                        let mut expect = prev.max(used).map_or(0, |i| i + 1);
                        // Change never goes past what a restore scans (no
                        // change is funded here: the internal gap from 0); the
                        // last restorable change address is used again.
                        if scope == INTERNAL {
                            expect = expect.min(gap.internal() - 1);
                        }
                        let a = s.next_taddr(&NET, 0, scope).unwrap();
                        prop_assert_eq!(a.index, expect, "next index");
                        prop_assert!(a.index < 1 << 31);
                        handed.entry(scope).or_default().push(a.index);
                    }
                    AddrOp::Shielded => {
                        let ua = s.new_shielded_ua(&NET, 0).unwrap();
                        let decoded = zcash_keys::address::Address::decode(&NET, &ua).unwrap();
                        let zcash_keys::address::Address::Unified(u) = decoded else { panic!("not a UA") };
                        prop_assert!(u.transparent().is_none(), "shielded-only address has a transparent receiver");
                        prop_assert!(uas.insert(ua), "the same UA twice");
                    }
                    AddrOp::Fund(i) => {
                        if let Some(v) = handed.get(&EXTERNAL) {
                            let idx = v[i % v.len()];
                            let script =
                                s.taddrs.iter().find(|a| a.scope == EXTERNAL && a.index == idx).unwrap().script.clone();
                            s.mark_taddr_used(&script).unwrap();
                            funded.insert(idx);
                        }
                    }
                    AddrOp::Reload => {
                        let before = snapshot(&s);
                        s = Store::open(&path).unwrap();
                        s.chain_tip = Some(500);
                        prop_assert_eq!(snapshot(&s), before, "addresses survive a reload");
                    }
                }
                // Invariants after every step.
                for (scope, v) in &handed {
                    let set: HashSet<_> = v.iter().collect();
                    if *scope == EXTERNAL {
                        prop_assert_eq!(set.len(), v.len(), "a deposit address handed out twice");
                    } else {
                        let horizon = gap.internal() - 1;
                        let repeats = v.len() - set.len();
                        let at_horizon = v.iter().filter(|&&i| i == horizon).count();
                        prop_assert!(repeats == at_horizon.saturating_sub(1), "change reused below the horizon");
                    }
                }
                prop_assert!(s.restorable(0), "a deposit address past the restore horizon");
                prop_assert!(s.taddrs.windows(2).all(|w| w[0].key() < w[1].key()), "addresses sorted and unique");
                for (i, a) in s.taddrs.iter().enumerate() {
                    prop_assert_eq!(s.taddr_by_script(&a.script).map(|b| b.key()), Some(s.taddrs[i].key()));
                }
                for (scope, g) in [(EXTERNAL, gap.external()), (INTERNAL, gap.internal())] {
                    let last = s
                        .taddrs
                        .iter()
                        .filter(|a| a.scope == scope && (a.used || a.exposed_at.is_some()))
                        .map(|a| a.index + 1)
                        .max()
                        .unwrap_or(0);
                    let have = s.taddrs.iter().filter(|a| a.scope == scope).count() as u32;
                    prop_assert!(have >= last + g, "scope {} watches only {} of {}", scope, have, last + g);
                }
                let ua_idx = s.ua_indices(0).unwrap();
                prop_assert!(ua_idx.iter().all(|&j| !(1 << 31..1 << 32).contains(&j)), "UA index in the gap");
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn deposit_addresses_stop_at_the_restore_horizon() {
    let gap = crate::wallet::gap_limits().external();
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    s.add_account(account_row(0, 10)).unwrap();
    s.chain_tip = Some(500);
    // With nothing funded a restore finds indices 0..gap.
    for i in 0..gap {
        assert_eq!(s.next_taddr(&NET, 0, EXTERNAL).unwrap().index, i);
    }
    assert!(s.next_taddr(&NET, 0, EXTERNAL).is_err(), "index {gap} is past the horizon");
    // A deposit to index 5 moves the horizon to 5 + gap.
    let script = s.taddrs.iter().find(|a| a.scope == EXTERNAL && a.index == 5).unwrap().script.clone();
    s.mark_taddr_used(&script).unwrap();
    for i in gap..=5 + gap {
        assert_eq!(s.next_taddr(&NET, 0, EXTERNAL).unwrap().index, i);
    }
    assert!(s.next_taddr(&NET, 0, EXTERNAL).is_err());
    assert!(s.restorable(0));
    s.allow_beyond_restore = true;
    assert_eq!(s.next_taddr(&NET, 0, EXTERNAL).unwrap().index, 6 + gap);
    assert!(!s.restorable(0));
}

// ---------------------------------------------------------------- reorgs

#[test]
fn rewinding_and_rescanning_the_fixture_is_identical() {
    let f = crate::difftest::fixture();
    let keys = crate::difftest::ufvks();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lean.sqlite");
    let store = crate::difftest::lean_store(&f, &keys, &path);
    let to = f.blocks.last().unwrap().height as u32;
    let digest = store.digest().unwrap();
    let notes: Vec<_> = store.notes.iter().map(|n| (n.pool, n.txid, n.index, n.height, n.spent.map(|s| s.0))).collect();
    let cell = std::cell::RefCell::new(store);
    let mut runner = TestRunner::new(Config { cases: 24, ..Config::default() });
    runner
        .run(&(1..100u32), |k| {
            let mut store = cell.borrow_mut();
            let h = to - k;
            store.rewind(h).unwrap();
            let mut expect: Vec<_> = notes
                .iter()
                .filter(|n| n.3 <= h)
                .map(|&(p, t, i, nh, sp)| (p, t, i, nh, sp.filter(|&s| s <= h)))
                .collect();
            let mut got: Vec<_> =
                store.notes.iter().map(|n| (n.pool, n.txid, n.index, n.height, n.spent.map(|s| s.0))).collect();
            expect.sort();
            got.sort();
            prop_assert_eq!(got, expect, "notes after rewinding to {}", h);
            let again: Vec<_> = f.blocks.iter().filter(|b| b.height as u32 > h).cloned().collect();
            prop_assert_eq!(store.apply_compact(&NET, again).unwrap(), None);
            prop_assert_eq!(store.digest().unwrap(), digest.clone(), "rescan after rewinding to {}", h);
            Ok(())
        })
        .unwrap();
    drop(cell);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.digest().unwrap(), digest, "the store on disk matches");
}

// ---------------------------------------------------------------- parsers

// ---------------------------------------------------------------- anchors

proptest! {
    #![proptest_config(proptest::test_runner::Config { cases: 512, ..Default::default() })]

    /// The node store picks the anchor the SDK store picks: the tip less the
    /// trusted confirmations, never above the tip, deeper for a stricter policy.
    #[test]
    fn the_anchor_is_the_sdks(tip in 0..5_000_000u32, trusted in 1..200u32, more in 0..50u32) {
        use zcash_client_backend::data_api::wallet::TargetHeight;
        use zcash_protocol::consensus::BlockHeight;
        let target = tip + 1;
        let ours = crate::lean_db::anchor_height(target, trusted);
        let policy = ConfirmationsPolicy::new_symmetrical(std::num::NonZeroU32::new(trusted).unwrap(), false);
        prop_assert_eq!(BlockHeight::from_u32(ours), policy.anchor_height(TargetHeight::from(BlockHeight::from_u32(target))));
        prop_assert_eq!(ours, tip.saturating_sub(trusted));
        prop_assert!(ours < target);
        prop_assert!(crate::lean_db::anchor_height(target, trusted + more) <= ours);
        // A reorg of fewer than `trusted + 1` blocks replaces only blocks above it.
        if tip >= trusted {
            prop_assert!(tip - ours >= trusted);
        }
    }
}

proptest! {
    #![proptest_config(Config { cases: 2_000, ..Config::default() })]

    #[test]
    fn amounts_round_trip_exactly(z in 1..=crate::amount::MAX_MONEY, trim in any::<bool>(), as_string in any::<bool>()) {
        let mut text = format!("{}.{:08}", z / 100_000_000, z % 100_000_000);
        if trim {
            text = text.trim_end_matches('0').trim_end_matches('.').to_string();
        }
        let v = if as_string { serde_json::Value::String(text.clone()) } else { serde_json::from_str(&text).unwrap() };
        prop_assert_eq!(crate::amount::parse_zec(&v).map(u64::from), Ok(z), "{}", text);
        let exp = serde_json::Value::String(format!("{z}e-8"));
        prop_assert_eq!(crate::amount::parse_zec(&exp).map(u64::from), Ok(z));
    }

    #[test]
    fn sub_zatoshi_amounts_are_rejected(z in 0..=crate::amount::MAX_MONEY, extra in 1..10u8) {
        let text = format!("{}.{:08}{}", z / 100_000_000, z % 100_000_000, extra);
        prop_assert!(crate::amount::parse_zec(&serde_json::Value::String(text)).is_err());
    }

    #[test]
    fn junk_amounts_never_panic(s in "\\PC{0,40}", n in "[-+0-9.eE]{0,30}") {
        for t in [s, n] {
            if let Ok(z) = crate::amount::parse_zec(&serde_json::Value::String(t.clone())) {
                let z = u64::from(z);
                prop_assert!(z > 0 && z <= crate::amount::MAX_MONEY, "{} -> {}", t, z);
            }
        }
    }

    #[test]
    fn rpc_auth_accepts_exactly_the_credential(expected in "[ -~]{1,40}", other in "[ -~]{0,40}") {
        use base64::Engine;
        let header = |cred: &str| {
            let mut h = axum::http::HeaderMap::new();
            let v = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(cred));
            h.insert(axum::http::header::AUTHORIZATION, v.parse().unwrap());
            h
        };
        let auth = crate::auth::Auth::single(&format!("user:{expected}"));
        let check = |p: &str| auth.check(header(p).get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok())).is_some();
        let (good, wrong, swapped) = (format!("user:{expected}"), format!("user:{other}"), format!("resu:{expected}"));
        prop_assert!(check(&good));
        prop_assert_eq!(check(&wrong), other == expected);
        prop_assert!(!check(&swapped));
    }

    #[test]
    fn corrupt_fixtures_are_rejected_without_panicking(bytes in prop::collection::vec(any::<u8>(), 0..256), magic in any::<bool>()) {
        let mut input = if magic { b"ZFX1".to_vec() } else { vec![] };
        input.extend(bytes);
        let _ = crate::fixture::Fixture::read(&mut &input[..]);
    }
}
