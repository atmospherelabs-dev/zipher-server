//! Property tests for post-quantum (Bonsai) key discovery and hand-out, over
//! random scenarios: which keys of each profile the chain funded (some past
//! the gap, both profiles, none), the configured profile, the gap, keys the
//! store already holds, discovery stopped after some node batches and run
//! again, and an address handed out while discovery runs.
//!
//! Key derivation and the node are stand-ins: a key is a hash of (profile,
//! index) and "the chain" is the set of funded addresses.
//!
//! When both profiles' first keys are funded, a restore adopts the configured
//! profile and records that the other one holds funds too.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashSet};

use anyhow::{Result, bail};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use zakura_pq_keys::PqProfile;

use crate::lean::{AccountRow, SharedStore, Store};
use crate::lean_pq::{self, Discovery, PqKey, discover_with, frontier, new_address_with, other_profile};
use crate::net::Network;

const ACCOUNT: u32 = 0;
const PROFILES: [PqProfile; 2] = [PqProfile::HighVolume, PqProfile::Regular];

/// Cases per property: `PROPTEST_CASES` when set, else `n`.
fn cases(n: u32) -> u32 {
    std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(n)
}

/// The stand-in for deriving key `index` of `profile` from the seed.
fn fake_key(profile: PqProfile, index: u32) -> PqKey {
    let h = blake2b_simd::Params::new()
        .hash_length(32)
        .to_state()
        .update(&[profile.code()])
        .update(&index.to_le_bytes())
        .finalize();
    let commitment: [u8; 32] = h.as_bytes().try_into().unwrap();
    PqKey {
        account: ACCOUNT,
        index,
        public_key: commitment.to_vec(),
        commitment,
        address: format!("tutest{}", hex::encode(commitment)),
        exposed_at: None,
        used: false,
    }
}

/// The horizon a restore reaches over `funded` with `gap`: the first index it
/// does not look at. Funded keys below it are the reachable ones.
fn reach(funded: &BTreeSet<u32>, gap: u32) -> u32 {
    funded.iter().fold(gap, |h, &f| if f < h { h.max(f + 1 + gap) } else { h })
}

fn new_store() -> (tempfile::TempDir, SharedStore) {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    let net = Network::TestNetwork;
    let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&net, &[7; 32], zip32::AccountId::ZERO).unwrap();
    s.add_account(AccountRow {
        id: ACCOUNT,
        name: None,
        ufvk: usk.to_unified_full_viewing_key().encode(&net).unwrap(),
        birthday: 1,
        seed_fingerprint: None,
        zip32_index: Some(0),
    })
    .unwrap();
    s.chain_tip = Some(500);
    (dir, std::sync::Arc::new(tokio::sync::Mutex::new(s)))
}

/// Forget every post-quantum key and record (the account itself stays).
fn reset(s: &mut Store) {
    s.conn.execute_batch("DELETE FROM pq_keys; DELETE FROM meta WHERE key LIKE 'pq_%';").unwrap();
    s.pq_keys.clear();
    s.pq_discovery.clear();
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

#[derive(Clone, Debug)]
struct Scenario {
    gap: u32,
    /// The configured (default) profile.
    configured: PqProfile,
    /// Funded key indices, per profile (`PROFILES` order).
    funded: [BTreeSet<u32>; 2],
    /// Keys already in the store: their profile (recorded) and how many.
    pre: Option<(PqProfile, u32)>,
    /// The node fails on this batch of the first run (discovery stops; it is run again).
    fail_at: Option<u32>,
    /// An address is handed out while the node answers this batch.
    hand_out_at: Option<u32>,
}

impl Scenario {
    fn funded(&self, p: PqProfile) -> &BTreeSet<u32> {
        &self.funded[PROFILES.iter().position(|&q| q == p).unwrap()]
    }

    /// The funded addresses.
    fn chain(&self) -> HashSet<String> {
        PROFILES.iter().flat_map(|&p| self.funded(p).iter().map(move |&i| fake_key(p, i).address)).collect()
    }
}

fn profile() -> impl Strategy<Value = PqProfile> {
    prop::sample::select(PROFILES.to_vec())
}

fn scenario() -> impl Strategy<Value = Scenario> {
    // Mostly low indices (where restores and hand-outs meet), some far out.
    let funded = || {
        (prop::collection::btree_set(0..8u32, 0..3), prop::collection::btree_set(0..80u32, 0..3))
            .prop_map(|(low, any)| low.union(&any).copied().collect::<BTreeSet<u32>>())
    };
    (
        1..=30u32,
        profile(),
        funded(),
        funded(),
        prop::option::weighted(0.4, (profile(), 0..=5u32)),
        prop::option::weighted(0.5, 0..6u32),
        prop::option::weighted(0.5, 0..6u32),
    )
        .prop_map(|(gap, configured, a, b, pre, fail_at, hand_out_at)| Scenario {
            gap,
            configured,
            funded: [a, b],
            pre: pre.map(|(p, n)| (p, n.min(gap))),
            fail_at,
            hand_out_at,
        })
}

/// Put the scenario's pre-existing keys (handed out, funded as the chain says) in the store.
fn install(s: &mut Store, sc: &Scenario, chain: &HashSet<String>) {
    if let Some((p, n)) = sc.pre {
        s.fix_pq_profile(ACCOUNT, p).unwrap();
        for i in 0..n {
            let k = fake_key(p, i);
            let used = chain.contains(&k.address);
            s.insert_pq_key(PqKey { exposed_at: Some(400), used, ..k }).unwrap();
        }
    }
}

/// What an address hand-out tried during discovery gave.
type HandOutResult = Option<Result<String>>;

/// One discovery run as `spawn_discovery` does it, against the chain
/// `chain`, the node failing on batch `fail_at` and an address handed out
/// during batch `hand_out_at`.
async fn run(
    shared: &SharedStore,
    sc: &Scenario,
    chain: &HashSet<String>,
    fail_at: Option<u32>,
    hand_out_at: Option<u32>,
) -> (Result<(usize, Option<PqProfile>)>, HandOutResult) {
    shared.lock().await.pq_discovery.insert(ACCOUNT, Discovery::Running);
    let batch = Cell::new(0u32);
    let handed = RefCell::new(None);
    let derive = |_: &lean_pq::KeyCtx, p: PqProfile, r: std::ops::Range<u32>| Ok(r.map(|i| fake_key(p, i)).collect());
    let funded = |keys: Vec<PqKey>| {
        let n = batch.replace(batch.get() + 1);
        let handed = &handed;
        async move {
            if Some(n) == hand_out_at {
                let mut s = shared.lock().await;
                let r = new_address_with(&mut s, ACCOUNT, sc.configured, sc.gap, |_, p, i| Ok(fake_key(p, i)));
                *handed.borrow_mut() = Some(r);
            }
            if Some(n) == fail_at {
                bail!("the node went away");
            }
            Ok(keys.into_iter().map(|k| PqKey { used: chain.contains(&k.address), ..k }).collect())
        }
    };
    let r = discover_with(shared, ACCOUNT, sc.configured, sc.gap, derive, funded).await;
    let state = match &r {
        Ok(_) => Discovery::Done,
        Err(e) => Discovery::Failed(e.to_string()),
    };
    shared.lock().await.pq_discovery.insert(ACCOUNT, state);
    (r, handed.into_inner())
}

/// The account's keys as (index, address, used), sorted.
fn key_set(s: &Store) -> Vec<(u32, String, bool)> {
    let mut v: Vec<_> =
        s.pq_keys.iter().filter(|k| k.account == ACCOUNT).map(|k| (k.index, k.address.clone(), k.used)).collect();
    v.sort();
    v
}

/// The keys an account holds after discovery, by the rules: the adopted
/// profile (none when a restore found nothing) and every index below the
/// horizon its funded keys reach.
fn expected(sc: &Scenario) -> Option<(PqProfile, u32)> {
    let p = match sc.pre {
        Some((p, _)) => p,
        None => {
            let early = |p| sc.funded(p).iter().any(|&f| f < sc.gap);
            lean_pq::adopt(sc.configured, early(sc.configured), early(other_profile(sc.configured)))?
        }
    };
    Some((p, reach(sc.funded(p), sc.gap)))
}

#[test]
fn discovery_finds_every_reachable_key_under_one_profile() {
    let (_dir, shared) = new_store();
    let rt = rt();
    let mut runner = TestRunner::new(Config { cases: cases(512), ..Config::default() });
    runner
        .run(&scenario(), |sc| {
            let chain = sc.chain();
            rt.block_on(async {
                // Uninterrupted, nothing handed out: the reference.
                reset(&mut *shared.lock().await);
                install(&mut *shared.lock().await, &sc, &chain);
                let (r, _) = run(&shared, &sc, &chain, None, None).await;
                prop_assert!(r.is_ok(), "{:?}", r);
                let reference = key_set(&*shared.lock().await);

                // Run first before any funds arrive (a restore then records
                // nothing), then interrupted and run again, an address handed
                // out meanwhile.
                reset(&mut *shared.lock().await);
                install(&mut *shared.lock().await, &sc, &chain);
                if sc.pre.is_none() {
                    let (r, _) = run(&shared, &sc, &HashSet::new(), None, None).await;
                    prop_assert_eq!(r.ok(), Some((0, None)), "a restore with no funds");
                    let s = shared.lock().await;
                    prop_assert!(s.pq_keys.is_empty() && s.pq_profile_recorded(ACCOUNT).unwrap().is_none());
                }
                let (first, handed) = run(&shared, &sc, &chain, sc.fail_at, sc.hand_out_at).await;
                if first.is_err() {
                    let (again, _) = run(&shared, &sc, &chain, None, None).await;
                    prop_assert!(again.is_ok(), "the re-run failed: {:?}", again);
                }
                let s = shared.lock().await;
                let keys = key_set(&s);
                let recorded = s.pq_profile_recorded(ACCOUNT).unwrap();

                // The adopted profile and the keys below its horizon, exactly.
                // That is every reachable funded key, and no index twice.
                let indices: Vec<u32> = keys.iter().map(|k| k.0).collect();
                match expected(&sc) {
                    Some((p, h)) => {
                        prop_assert_eq!(recorded, Some(p), "adopted profile");
                        prop_assert_eq!(&indices, &(0..h).collect::<Vec<u32>>(), "keys of {:?}", p);
                    }
                    None => prop_assert!(recorded.is_none() && keys.is_empty(), "found nothing: records nothing"),
                }
                // Every key is what the seed gives under the recorded profile,
                // funded exactly as the chain says.
                for (i, address, used) in &keys {
                    prop_assert_eq!(address, &fake_key(recorded.unwrap(), *i).address, "key {} profile", i);
                    prop_assert_eq!(*used, chain.contains(address), "key {} funded flag", i);
                }
                // Both profiles funded: the configured one is used, the other flagged.
                let early = |p| sc.funded(p).iter().any(|&f| f < sc.gap);
                let both = sc.pre.is_none() && early(sc.configured) && early(other_profile(sc.configured));
                prop_assert_eq!(s.pq_other_profile_funded(ACCOUNT).unwrap(), both);
                // Interrupted and run again = run once.
                prop_assert_eq!(&keys, &reference, "a re-run after an interruption differs");
                // An address handed out meanwhile is kept (and handed out), or
                // refused while a restore has not chosen the profile yet.
                match &handed {
                    Some(Ok(address)) => {
                        let k = s.pq_key_by_address(address);
                        prop_assert!(k.is_some_and(|k| k.exposed_at.is_some()), "handed-out {} lost", address);
                    }
                    Some(Err(e)) => {
                        let e = e.to_string();
                        prop_assert!(e.contains("still running") || e.contains("beyond what a restore"), "{}", e);
                    }
                    None => {}
                }
                Ok(())
            })
        })
        .unwrap();
}

#[derive(Clone, Debug)]
enum Op {
    HandOut,
    /// Fund the n-th address handed out (modulo how many there are).
    Fund(usize),
    /// Change `pq_gap_limit`.
    SetGap(u32),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => Just(Op::HandOut),
        2 => any::<usize>().prop_map(Op::Fund),
        1 => (1..=30u32).prop_map(Op::SetGap),
    ]
}

#[test]
fn hand_outs_stay_where_a_restore_finds_them() {
    let (_dir, shared) = new_store();
    let (_dir2, restored) = new_store();
    let rt = rt();
    let mut runner = TestRunner::new(Config { cases: cases(256), ..Config::default() });
    runner
        .run(&(1..=30u32, profile(), profile(), prop::collection::vec(op(), 0..60)), |(gap, mine, restore_as, ops)| {
            rt.block_on(async {
                reset(&mut *shared.lock().await);
                let mut s = shared.lock().await;
                let mut gap = gap;
                let mut handed: Vec<PqKey> = vec![];
                let mut chain = HashSet::new();
                for op in ops {
                    match op {
                        Op::HandOut => match new_address_with(&mut s, ACCOUNT, mine, gap, |_, p, i| Ok(fake_key(p, i)))
                        {
                            Ok(a) => {
                                prop_assert!(!handed.iter().any(|k| k.address == a), "{} handed out twice", a);
                                handed.push(s.pq_key_by_address(&a).unwrap().clone());
                            }
                            Err(e) => prop_assert!(e.to_string().contains("beyond what a restore"), "{}", e),
                        },
                        Op::Fund(n) if !handed.is_empty() => {
                            let k = &handed[n % handed.len()];
                            s.mark_pq_used(&k.commitment).unwrap();
                            chain.insert(k.address.clone());
                        }
                        Op::Fund(_) => {}
                        Op::SetGap(g) => gap = g,
                    }
                    // Within this store, lowering the gap never puts a
                    // handed-out key past the horizon.
                    let (_, horizon) = frontier(&s.pq_keys, ACCOUNT, s.pq_gap(ACCOUNT, gap).unwrap());
                    prop_assert!(handed.iter().all(|k| k.index < horizon), "horizon {} after {:?}", horizon, op);
                }
                // Every key is of the account's one profile.
                prop_assert!(handed.iter().all(|k| k.address == fake_key(mine, k.index).address));
                // A restore from the seed (with the gap this store used, under
                // either configured profile) finds every address handed out.
                let restore_gap = s.pq_gap(ACCOUNT, gap).unwrap();
                drop(s);
                reset(&mut *restored.lock().await);
                let sc = Scenario {
                    gap: restore_gap,
                    configured: restore_as,
                    funded: [BTreeSet::new(), BTreeSet::new()],
                    pre: None,
                    fail_at: None,
                    hand_out_at: None,
                };
                let (r, _) = run(&restored, &sc, &chain, None, None).await;
                let r = r.unwrap();
                if chain.is_empty() {
                    prop_assert_eq!(r, (0, None), "nothing funded: nothing to find");
                } else {
                    prop_assert_eq!(r.1, Some(mine), "the restore adopts the account's profile");
                    let found = restored.lock().await;
                    for k in &handed {
                        prop_assert!(found.pq_key_by_address(&k.address).is_some(), "key {} not found", k.index);
                    }
                }
                Ok(())
            })
        })
        .unwrap();
}

// ------------------------------------------- counterexamples, minimized

/// A scenario with just these fields set.
fn case(gap: u32, configured: PqProfile, custody: &[u32], regular: &[u32]) -> Scenario {
    Scenario {
        gap,
        configured,
        funded: [custody.iter().copied().collect(), regular.iter().copied().collect()],
        pre: None,
        fail_at: None,
        hand_out_at: None,
    }
}

/// Found by the property: an address handed out while a restore probed the
/// configured (regular) profile recorded it and stored regular key 0; the
/// probe then found custody funds and stored custody keys 1.. under the
/// regular record. Now the hand-out is refused until the profile is known.
#[test]
fn a_hand_out_during_a_restore_probe_never_mixes_profiles() {
    let (_dir, shared) = new_store();
    let sc = Scenario { hand_out_at: Some(0), ..case(2, PqProfile::Regular, &[0], &[]) };
    let chain = sc.chain();
    let (r, handed) = rt().block_on(run(&shared, &sc, &chain, None, sc.hand_out_at));
    assert_eq!(r.unwrap(), (3, Some(PqProfile::HighVolume)));
    let e = handed.unwrap().unwrap_err().to_string();
    assert!(e.contains("post-quantum discovery is still running; retry shortly"), "{e}");
    let s = rt().block_on(shared.lock());
    assert_eq!(s.pq_profile_recorded(ACCOUNT).unwrap(), Some(PqProfile::HighVolume));
    let custody: Vec<_> = (0..3).map(|i| fake_key(PqProfile::HighVolume, i).address).collect();
    assert_eq!(s.pq_keys.iter().map(|k| k.address.clone()).collect::<Vec<_>>(), custody);
    // A different profile is never recorded over the first.
    let e = s.fix_pq_profile(ACCOUNT, PqProfile::Regular).unwrap_err().to_string();
    assert!(e.contains("has custody post-quantum keys, not regular"), "{e}");
}

/// Found by the property: an address handed out while discovery asked the
/// node about the same index kept its key unfunded (discovery skipped the
/// index), so the horizon stayed short and funded key 1 was never found.
#[test]
fn a_key_handed_out_during_a_batch_is_marked_funded() {
    let (_dir, shared) = new_store();
    let sc = Scenario {
        pre: Some((PqProfile::HighVolume, 0)),
        hand_out_at: Some(0),
        ..case(1, PqProfile::HighVolume, &[0, 1], &[])
    };
    let chain = sc.chain();
    rt().block_on(async {
        install(&mut *shared.lock().await, &sc, &chain);
        let (r, handed) = run(&shared, &sc, &chain, None, sc.hand_out_at).await;
        assert_eq!(handed.unwrap().unwrap(), fake_key(PqProfile::HighVolume, 0).address);
        r.unwrap();
        let s = shared.lock().await;
        assert_eq!(key_set(&s).iter().map(|k| (k.0, k.2)).collect::<Vec<_>>(), [(0, true), (1, true), (2, false)]);
    });
}

/// Found by the property (5000 cases): an address handed out during a node
/// batch that then failed was never asked about again, so the re-run stopped
/// at a horizon that ignored its funds. (A one-off re-check at the start was
/// not enough: at 5000 cases the property then found a hand-out during that
/// re-check.) Discovery now asks about every stored key past the last funded
/// one once per run, until none is left unasked.
#[test]
fn a_key_handed_out_during_a_failed_batch_is_checked_again() {
    let (_dir, shared) = new_store();
    let sc = Scenario {
        pre: Some((PqProfile::HighVolume, 0)),
        fail_at: Some(0),
        hand_out_at: Some(0),
        ..case(1, PqProfile::HighVolume, &[0], &[])
    };
    let chain = sc.chain();
    rt().block_on(async {
        install(&mut *shared.lock().await, &sc, &chain);
        let (r, handed) = run(&shared, &sc, &chain, sc.fail_at, sc.hand_out_at).await;
        assert!(r.is_err() && handed.unwrap().is_ok());
        run(&shared, &sc, &chain, None, None).await.0.unwrap();
        let s = shared.lock().await;
        assert_eq!(key_set(&s).iter().map(|k| (k.0, k.2)).collect::<Vec<_>>(), [(0, true), (1, false)]);
    });
}

#[test]
fn a_restore_that_finds_nothing_records_nothing_and_probes_again() {
    let (_dir, shared) = new_store();
    let sc = case(3, PqProfile::HighVolume, &[], &[2]);
    rt().block_on(async {
        assert_eq!(run(&shared, &sc, &HashSet::new(), None, None).await.0.unwrap(), (0, None));
        assert!(shared.lock().await.pq_profile_recorded(ACCOUNT).unwrap().is_none());
        // The funds show up (the node's index caught up): the next unlock finds them.
        let (r, _) = run(&shared, &sc, &sc.chain(), None, None).await;
        assert_eq!(r.unwrap(), (6, Some(PqProfile::Regular)));
        assert!(!shared.lock().await.pq_other_profile_funded(ACCOUNT).unwrap());
    });
}

#[test]
fn both_profiles_funded_uses_the_configured_one_and_says_so() {
    let (_dir, shared) = new_store();
    let sc = case(2, PqProfile::Regular, &[0], &[1]);
    rt().block_on(async {
        let (r, _) = run(&shared, &sc, &sc.chain(), None, None).await;
        assert_eq!(r.unwrap(), (4, Some(PqProfile::Regular)));
        assert!(shared.lock().await.pq_other_profile_funded(ACCOUNT).unwrap());
    });
}

#[test]
fn lowering_the_gap_keeps_handed_out_keys_within_the_horizon() {
    let (_dir, shared) = new_store();
    let mut s = rt().block_on(shared.lock());
    let fake = |_: &lean_pq::KeyCtx, p, i| Ok(fake_key(p, i));
    for _ in 0..10 {
        new_address_with(&mut s, ACCOUNT, PqProfile::HighVolume, 10, fake).unwrap();
    }
    // pq_gap_limit lowered to 3: key 9 stays below the horizon, and no new key is issued.
    assert_eq!(s.pq_gap(ACCOUNT, 3).unwrap(), 10);
    assert_eq!(frontier(&s.pq_keys, ACCOUNT, s.pq_gap(ACCOUNT, 3).unwrap()), (10, 10));
    let e = new_address_with(&mut s, ACCOUNT, PqProfile::HighVolume, 3, fake).unwrap_err().to_string();
    assert!(e.contains("beyond what a restore"), "{e}");
}

#[test]
fn profile_reads_propagate_database_errors() {
    let (_dir, shared) = new_store();
    let s = rt().block_on(shared.lock());
    assert!(s.pq_profile_recorded(ACCOUNT).unwrap().is_none(), "no row: no record");
    s.conn.execute_batch("ALTER TABLE meta RENAME TO meta_gone;").unwrap();
    assert!(s.pq_profile(ACCOUNT).is_err(), "a database error is not 'no record'");
}

#[tokio::test]
async fn discovery_that_panics_or_is_cancelled_does_not_stay_running() {
    let (_dir, shared) = new_store();
    let settled = |shared: SharedStore| async move {
        for _ in 0..200 {
            if let Some(d) = shared.lock().await.pq_discovery.get(&ACCOUNT).filter(|d| **d != Discovery::Running) {
                return d.clone();
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("discovery still running");
    };
    lean_pq::supervise_discovery(shared.clone(), ACCOUNT, async { panic!("boom") }).await;
    let d = settled(shared.clone()).await;
    assert!(matches!(&d, Discovery::Failed(e) if e.contains("panicked")), "{d:?}");

    lean_pq::supervise_discovery(shared.clone(), ACCOUNT, std::future::pending()).await;
    assert_eq!(shared.lock().await.pq_discovery.get(&ACCOUNT), Some(&Discovery::Running));
    assert!(shared.lock().await.abort_pq_discovery(ACCOUNT), "walletlock cancels it");
    assert_eq!(settled(shared.clone()).await, Discovery::Failed(lean_pq::CANCELLED.into()));
    // A run started after the cancel keeps its own state.
    lean_pq::supervise_discovery(shared.clone(), ACCOUNT, async { Ok(0) }).await;
    assert_eq!(settled(shared.clone()).await, Discovery::Done);
    assert!(!shared.lock().await.abort_pq_discovery(ACCOUNT), "nothing left to cancel");
}

/// `getnewaddress "bonsai"` waits for the discovery an unlock starts (until a
/// wallet has a Bonsai key it decides the key profile) instead of failing
/// with "retry shortly", and stops waiting once the profile is known.
#[tokio::test]
async fn a_bonsai_address_waits_for_a_running_discovery() {
    let (_dir, shared) = new_store();
    let short = std::time::Duration::from_millis(300);
    let fake = |_: &lean_pq::KeyCtx, p, i| Ok(fake_key(p, i));
    assert!(lean_pq::wait_for_hand_out(&shared, ACCOUNT, short).await.unwrap(), "nothing running");

    // A run that never ends: the wait gives up and says so.
    lean_pq::supervise_discovery(shared.clone(), ACCOUNT, std::future::pending()).await;
    assert!(!lean_pq::wait_for_hand_out(&shared, ACCOUNT, short).await.unwrap());
    let e =
        new_address_with(&mut *shared.lock().await, ACCOUNT, PqProfile::HighVolume, 3, fake).unwrap_err().to_string();
    assert!(e.contains("still running"), "{e}");
    assert!(shared.lock().await.abort_pq_discovery(ACCOUNT));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // A run that ends while the address waits: the address follows.
    lean_pq::supervise_discovery(shared.clone(), ACCOUNT, async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        Ok(0)
    })
    .await;
    assert!(lean_pq::wait_for_hand_out(&shared, ACCOUNT, std::time::Duration::from_secs(5)).await.unwrap());
    assert_eq!(shared.lock().await.pq_discovery.get(&ACCOUNT), Some(&Discovery::Done));
    new_address_with(&mut *shared.lock().await, ACCOUNT, PqProfile::HighVolume, 3, fake).unwrap();

    // Once the wallet has a key its profile is fixed: a later run (every
    // unlock starts one) no longer holds addresses back.
    lean_pq::supervise_discovery(shared.clone(), ACCOUNT, std::future::pending()).await;
    assert!(lean_pq::wait_for_hand_out(&shared, ACCOUNT, short).await.unwrap());
    new_address_with(&mut *shared.lock().await, ACCOUNT, PqProfile::HighVolume, 3, fake).unwrap();
    shared.lock().await.abort_pq_discovery(ACCOUNT);
}

/// The mining address (zecd's `z_getaddressforaccount 0 ["pq"] 0 mode true`):
/// key 0, the same on every call, consent needed once, the profile fixed by
/// the first call or the account's keys, and never handed out as a deposit
/// address afterwards.
#[test]
fn the_mining_address_is_key_zero_reused_by_consent() {
    use crate::lean_pq::{MINING_REUSE, mining_address_with};
    let (_dir, shared) = new_store();
    let mut s = rt().block_on(shared.lock());
    let fake = |_: &lean_pq::KeyCtx, p| Ok(fake_key(p, 0));
    let e = mining_address_with(&mut s, ACCOUNT, Some(PqProfile::HighVolume), false, PqProfile::Regular, fake)
        .unwrap_err()
        .to_string();
    assert_eq!(e, MINING_REUSE);
    assert!(s.pq_keys.is_empty(), "nothing derived without consent");
    let a = mining_address_with(&mut s, ACCOUNT, Some(PqProfile::HighVolume), true, PqProfile::Regular, fake).unwrap();
    assert_eq!(a, fake_key(PqProfile::HighVolume, 0).address);
    assert_eq!(s.pq_profile(ACCOUNT).unwrap(), PqProfile::HighVolume, "the asked profile is recorded");
    // Again, without consent or profile: the same address, nothing derived.
    let again =
        mining_address_with(&mut s, ACCOUNT, None, false, PqProfile::Regular, |_, _| bail!("derived again")).unwrap();
    assert_eq!(again, a);
    // The other profile is refused: it would be another address.
    let e = mining_address_with(&mut s, ACCOUNT, Some(PqProfile::Regular), true, PqProfile::Regular, fake)
        .unwrap_err()
        .to_string();
    assert!(e.contains("custody") && e.contains("regular"), "{e}");
    // Deposit addresses continue after it.
    let fake_n = |_: &lean_pq::KeyCtx, p, i| Ok(fake_key(p, i));
    let next = new_address_with(&mut s, ACCOUNT, PqProfile::HighVolume, 10, fake_n).unwrap();
    assert_eq!(next, fake_key(PqProfile::HighVolume, 1).address);
}

/// A wallet that already handed out Bonsai deposit addresses: key 0 becomes
/// the mining address under the account's own profile (no new derivation).
#[test]
fn the_mining_address_of_a_wallet_with_keys_is_its_key_zero() {
    use crate::lean_pq::mining_address_with;
    let (_dir, shared) = new_store();
    let mut s = rt().block_on(shared.lock());
    let fake_n = |_: &lean_pq::KeyCtx, p, i| Ok(fake_key(p, i));
    new_address_with(&mut s, ACCOUNT, PqProfile::Regular, 10, fake_n).unwrap();
    new_address_with(&mut s, ACCOUNT, PqProfile::Regular, 10, fake_n).unwrap();
    let a = mining_address_with(&mut s, ACCOUNT, None, true, PqProfile::HighVolume, |_, _| bail!("derived")).unwrap();
    assert_eq!(a, fake_key(PqProfile::Regular, 0).address);
    assert!(
        mining_address_with(&mut s, ACCOUNT, Some(PqProfile::HighVolume), true, PqProfile::HighVolume, |_, _| bail!(
            "derived"
        ))
        .is_err()
    );
}
