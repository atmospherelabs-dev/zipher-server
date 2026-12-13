//! A synthetic node store the size of a large payout wallet (~165,000 notes,
//! ~31,500 unspent, ~281,000 transactions), for measuring memory, how long
//! each step of a sync holds the store's lock, and how fast full
//! transactions are applied. The measurements are ignored tests; run them in
//! release mode, one at a time:
//!
//! ```text
//! cargo test --release big_ -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Live heap bytes come from a counting allocator installed in test builds.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use super::*;
use crate::lean_h::Mined;
use orchard::keys::{FullViewingKey, Scope};
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_primitives::transaction::{Transaction, TransactionData};
use zcash_protocol::consensus::BranchId;
use zcash_protocol::value::ZatBalance;

pub(crate) const NET: Network = Network::TestNetwork;

// ---------------------------------------------------------------------------
// Heap accounting

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grew(n: usize) {
    let now = LIVE.fetch_add(n, Ordering::Relaxed) + n;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every call is forwarded to the system allocator unchanged; the
// counters are only bookkeeping.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            grew(l.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(l) };
        if !p.is_null() {
            grew(l.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, new) };
        if !q.is_null() {
            LIVE.fetch_sub(l.size(), Ordering::Relaxed);
            grew(new);
        }
        q
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Bytes currently allocated by the whole test process.
pub(crate) fn live() -> usize {
    LIVE.load(Ordering::Relaxed)
}

/// Start a new peak measurement from the current live bytes.
pub(crate) fn reset_peak() {
    PEAK.store(live(), Ordering::Relaxed);
}

pub(crate) fn peak() -> usize {
    PEAK.load(Ordering::Relaxed)
}

pub(crate) fn mib(b: usize) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

// ---------------------------------------------------------------------------
// Synthetic data

/// A deterministic 32-byte value for (`tag`, `i`).
pub(crate) fn h(tag: u8, i: u64) -> Bytes32 {
    let mut b = [0u8; 32];
    b.copy_from_slice(
        &blake2b_simd::Params::new()
            .hash_length(32)
            .to_state()
            .update(&[tag])
            .update(&i.to_le_bytes())
            .finalize()
            .as_bytes()[..32],
    );
    b
}

/// The account all synthetic data belongs to.
pub(crate) fn usk() -> UnifiedSpendingKey {
    UnifiedSpendingKey::from_seed(&NET, &[7u8; 32], zip32::AccountId::ZERO).unwrap()
}

pub(crate) fn account_row() -> AccountRow {
    AccountRow {
        id: 0,
        name: None,
        ufvk: usk().to_unified_full_viewing_key().encode(&NET).unwrap(),
        birthday: FIRST,
        seed_fingerprint: None,
        zip32_index: Some(0),
    }
}

/// First height of the synthetic history (Ironwood is active on testnet).
pub(crate) const FIRST: u32 = 4_200_000;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Shape {
    pub notes: u64,
    /// One in `unspent_every` notes is unspent.
    pub unspent_every: u64,
    /// Transactions recorded in history (the notes' own, then spends).
    pub txs: u64,
    /// Raw bytes stored per transaction.
    pub raw_len: usize,
}

/// The measured wallet: ~165,000 notes ever, ~31,500 unspent, ~281,000 transactions.
pub(crate) const WALLET: Shape = Shape { notes: 165_000, unspent_every: 5, txs: 281_000, raw_len: 1_000 };

pub(crate) fn note(i: u64, shape: &Shape) -> Note {
    let height = FIRST + (i * 2) as u32;
    let spent = (!i.is_multiple_of(shape.unspent_every))
        .then(|| (height + 7, h(b's', i * (shape.txs - shape.notes) / shape.notes)));
    Note {
        pool: Pool::Ironwood,
        txid: h(b't', i),
        index: 0,
        height,
        // Spread over ~95 completed shards.
        position: i * 37,
        value_zat: 100_000 + i,
        nf: h(b'n', i),
        cm: h(b'c', i),
        is_change: false,
        coinbase: false,
        spent,
        path: Some((0..SHARD_HEIGHT as u64).map(|l| h(b'p', i * 16 + l)).collect()),
        account: 0,
        scope: 0,
        recipient: vec![1; 43],
        rseed: h(b'r', i),
        rho: h(b'o', i),
        version: 3,
        pending: None,
    }
}

/// The tip of the synthetic history.
pub(crate) fn tip(shape: &Shape) -> u32 {
    FIRST + (shape.notes * 2) as u32 + 20
}

/// Build the synthetic store at `path` and return it (as loaded from disk).
pub(crate) fn build(path: &std::path::Path, shape: Shape) -> Store {
    let mut s = Store::open(path).unwrap();
    s.add_account(account_row()).unwrap();
    s.notes = (0..shape.notes).map(|i| note(i, &shape)).collect();
    let last_shard = s.notes.last().unwrap().position >> SHARD_HEIGHT;
    let start = (last_shard + 1) << SHARD_HEIGHT;
    for p in 0..3 {
        s.shards[p] = ShardState::fresh(if p == Pool::Ironwood as usize { start } else { 0 });
    }
    // A current shard a third full.
    s.shards[Pool::Ironwood as usize].leaves = (0..20_000).map(|i| h(b'l', i)).collect();
    s.node_roots[Pool::Ironwood as usize] = (0..=last_shard).map(|i| h(b'R', i)).collect();
    let top = tip(&shape);
    let size = |b: u32| -> [u64; 3] { [0, 0, start + 20_000 - u64::from(top - b)] };
    for b in top - REORG_DEPTH..=top {
        s.blocks.push_back((b, h(b'b', u64::from(b)).to_vec(), size(b)));
    }
    s.chain_tip = Some(top);
    s.persist().unwrap();
    // History: every transaction mined, one output row each.
    {
        let t = s.conn.unchecked_transaction().unwrap();
        let mut tx = t
            .prepare("INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw) VALUES (?1, ?2, ?3, 0, 0, NULL, 0, ?4)")
            .unwrap();
        let mut out = t
            .prepare("INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo) VALUES (?1, 4, 0, 0, ?2, 'utest1synthetic', ?3, NULL)")
            .unwrap();
        let raw = vec![0xA5u8; shape.raw_len];
        for i in 0..shape.txs {
            let (txid, height, kind) = if i < shape.notes {
                (h(b't', i), FIRST + (i * 2) as u32, crate::lean_h::RECEIVE)
            } else {
                let j = i - shape.notes;
                // The spending transactions, as `note` names them.
                (h(b's', j), FIRST + (j * shape.notes / (shape.txs - shape.notes) * 2) as u32 + 7, crate::lean_h::SEND)
            };
            tx.execute(rusqlite::params![&txid[..], height, &h(b'b', u64::from(height))[..], &raw]).unwrap();
            out.execute(rusqlite::params![&txid[..], kind, 100_000]).unwrap();
        }
        drop((tx, out));
        t.execute("INSERT INTO meta(key, value) VALUES ('hist_height', ?1)", [top]).unwrap();
        t.commit().unwrap();
    }
    s.ensure_gap(&NET).unwrap();
    s.persist().unwrap();
    drop(s);
    Store::open(path).unwrap()
}

fn empty_memo() -> [u8; 512] {
    let mut m = [0; 512];
    m[0] = 0xF6;
    m
}

/// A V6 transaction with an Ironwood bundle paying `outputs` (placeholder
/// proof and signatures: parsing and decryption do not check them).
pub(crate) fn ironwood_tx(
    outputs: &[(Option<orchard::keys::OutgoingViewingKey>, orchard::Address, u64)],
) -> (Transaction, Vec<u8>) {
    use orchard::builder::{Builder, BundleType};
    use orchard::bundle::{Authorized, BundleVersion};
    use orchard::primitives::redpallas::Signature;
    use orchard::{Anchor, Proof};
    let version = BundleVersion::ironwood_v3();
    let mut builder =
        Builder::new(BundleType::DEFAULT, version, version.default_flags(), Anchor::empty_tree()).unwrap();
    for (ovk, recipient, value) in outputs {
        builder.add_output(ovk.clone(), *recipient, orchard::value::NoteValue::from_raw(*value), empty_memo()).unwrap();
    }
    let (bundle, _) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    // A zero proof of the right length (the parser checks only the length).
    let proof_len = 2_720 + 2_272 * bundle.actions().len();
    let bundle = bundle.map_authorization(
        &mut (),
        |_, _, _| Signature::from([0; 64]),
        |_, _| Authorized::from_parts(Proof::new(vec![0; proof_len]), Signature::from([0; 64])),
    );
    let tx = TransactionData::from_parts_v6(BranchId::Nu6_3, 0, 0u32.into(), None, None, None, Some(bundle))
        .freeze()
        .unwrap();
    let mut raw = vec![];
    tx.write(&mut raw).unwrap();
    (tx, raw)
}

/// A V6 transaction with only a transparent bundle: `inputs` (outpoints,
/// empty signatures) paying `outputs` (script, value). `lock` varies the txid.
pub(crate) fn transparent_tx(
    lock: u32,
    inputs: &[(Bytes32, u32)],
    outputs: &[(Vec<u8>, u64)],
) -> (Transaction, Vec<u8>) {
    use zcash_script::script::Code;
    use zcash_transparent::address::Script;
    use zcash_transparent::bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut};
    let bundle = Bundle {
        vin: inputs
            .iter()
            .map(|(h, n)| TxIn::from_parts(OutPoint::new(*h, *n), Script(Code(vec![])), u32::MAX))
            .collect(),
        vout: outputs
            .iter()
            .map(|(script, v)| {
                TxOut::new(zcash_protocol::value::Zatoshis::from_u64(*v).unwrap(), Script(Code(script.clone())))
            })
            .collect(),
        authorization: Authorized,
    };
    let tx = TransactionData::from_parts_v6(BranchId::Nu6_3, lock, 0u32.into(), Some(bundle), None, None, None)
        .freeze()
        .unwrap();
    let mut raw = vec![];
    tx.write(&mut raw).unwrap();
    (tx, raw)
}

/// `n` payout-like transactions of the synthetic account: each pays two
/// outside addresses (recovered with our outgoing key) and returns change to
/// our internal address, or, every fourth one, pays us.
pub(crate) fn payouts(n: usize) -> Vec<(Transaction, Vec<u8>)> {
    let fvk = FullViewingKey::from(usk().orchard());
    let other = FullViewingKey::from(
        UnifiedSpendingKey::from_seed(&NET, &[9u8; 32], zip32::AccountId::ZERO).unwrap().orchard(),
    );
    let ovk = Some(fvk.to_ovk(Scope::External));
    (0..n)
        .into_par_iter()
        .map(|i| {
            let i = i as u32;
            if i % 4 == 3 {
                ironwood_tx(&[(None, fvk.address_at(i, Scope::External), 50_000 + u64::from(i))])
            } else {
                ironwood_tx(&[
                    (ovk.clone(), other.address_at(i, Scope::External), 10_000 + u64::from(i)),
                    (ovk.clone(), other.address_at(i + 1, Scope::External), 20_000),
                    (ovk.clone(), fvk.address_at(0u32, Scope::Internal), 30_000),
                ])
            }
        })
        .collect()
}

/// A node that serves `txs`, optionally failing after `fail_after` fetches.
pub(crate) struct FakeNode {
    pub txs: HashMap<Bytes32, crate::lean_h::Fetched>,
    /// What `getaddresstxids` answers.
    pub addr: Vec<Bytes32>,
    pub served: AtomicUsize,
    pub fail_after: Option<usize>,
}

impl crate::lean_h::TxSource for FakeNode {
    fn address_txids<'a>(
        &'a self,
        _: &'a [String],
        start: u32,
        end: u32,
    ) -> futures_util::future::BoxFuture<'a, Result<Vec<Bytes32>>> {
        // In the given order, those mined in `start..=end` (or of unknown height).
        let height = |t: &Bytes32| self.txs.get(t).and_then(|(_, m)| m.height);
        Box::pin(async move {
            Ok(self.addr.iter().filter(|t| height(t).is_none_or(|h| (start..=end).contains(&h))).copied().collect())
        })
    }
    fn transaction(
        &self,
        txid: Bytes32,
    ) -> futures_util::future::BoxFuture<'_, Result<Option<crate::lean_h::Fetched>>> {
        Box::pin(async move {
            let n = self.served.fetch_add(1, Ordering::SeqCst);
            if self.fail_after.is_some_and(|f| n >= f) {
                anyhow::bail!("node went away");
            }
            Ok(self.txs.get(&txid).cloned())
        })
    }
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

/// Run `f` `n` times and return the longest run in ms.
fn worst(n: usize, mut f: impl FnMut()) -> f64 {
    (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            ms(t)
        })
        .fold(0.0, f64::max)
}

/// Memory of the synthetic wallet, and how long each per-block step of a sync
/// holds the store's lock on it.
#[test]
#[ignore = "measurement; run in release with --ignored --nocapture"]
fn big_wallet_memory_and_lock_holds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lean.sqlite");
    let t = Instant::now();
    drop(build(&path, WALLET));
    eprintln!("built {WALLET:?} in {:.1} s", ms(t) / 1e3);

    let before = live();
    reset_peak();
    let t = Instant::now();
    let mut s = Store::open(&path).unwrap();
    eprintln!(
        "open: {:.0} ms, live heap {:.1} MiB (peak while loading {:.1} MiB); {} notes in memory, size_of::<Note>() = {} B",
        ms(t),
        mib(live() - before),
        mib(peak() - before),
        s.notes.len(),
        std::mem::size_of::<Note>()
    );

    // Per-block steps of `scan_shared`, each under the lock.
    let top = s.scanned_height().unwrap();
    let mut next = top + 1;
    let block = |s: &Store, height: u32| -> BlockOut {
        let (_, prev, sizes) = s.blocks.back().unwrap().clone();
        let mut sizes = sizes;
        sizes[Pool::Ironwood as usize] += 2;
        BlockOut {
            height,
            hash: h(b'b', u64::from(height)).to_vec(),
            prev_hash: prev,
            notes: vec![],
            spends: vec![],
            leaves: [vec![], vec![], vec![h(b'L', u64::from(height)), h(b'M', u64::from(height))]],
            sizes,
        }
    };
    let nfs = worst(5, || {
        let ours: std::collections::HashSet<Bytes32> =
            s.notes.iter().filter(|n| n.spent.is_none()).map(|n| n.nf).collect();
        assert!(!ours.is_empty());
    });
    eprintln!("lock: unspent nullifiers for the scan: {nfs:.1} ms");
    let apply = worst(5, || {
        let b = block(&s, next);
        next += 1;
        assert_eq!(s.apply(vec![b]).unwrap(), None);
        s.persist().unwrap();
    });
    eprintln!("lock: apply + persist one block: {apply:.1} ms");
    let persist = worst(5, || s.persist().unwrap());
    eprintln!("lock: persist with nothing new: {persist:.1} ms");
    let t = Instant::now();
    crate::lean_db::LeanDb::new(&mut s, NET).warm_trees();
    eprintln!("lock: witness trees built from scratch: {:.0} ms", ms(t));
    let warm = worst(5, || {
        let b = block(&s, next);
        next += 1;
        assert_eq!(s.apply(vec![b]).unwrap(), None);
        crate::lean_db::LeanDb::new(&mut s, NET).warm_trees();
    });
    eprintln!("lock: witness trees extended by one block: {warm:.1} ms");
    let gap = worst(5, || {
        s.ensure_gap(&NET).unwrap();
        s.replace_utxos(&[], &Default::default()).unwrap();
    });
    eprintln!("lock: transparent gap + UTXO replace: {gap:.1} ms");
    let plan = worst(5, || {
        crate::lean_h::enhance_plan(&s, &NET).unwrap();
    });
    eprintln!("lock: history plan: {plan:.1} ms");
    let read = rusqlite::Connection::open(&path).unwrap();
    let unfetched = worst(3, || {
        assert_eq!(crate::lean_h::mined_txids(&read).unwrap().len(), WALLET.txs as usize);
    });
    eprintln!("no lock: history lookup of stored transactions: {unfetched:.1} ms");
    let txs = payouts(4);
    let hist = worst(5, || {
        for (tx, raw) in &txs {
            s.apply_tx(&NET, tx, raw, &Mined { height: Some(next), ..Default::default() }, &[]).unwrap();
        }
    });
    eprintln!("lock: history apply of a block's 4 transactions: {hist:.1} ms");
    let mempool = worst(5, || {
        let sent = s.sent_txids().unwrap();
        let unmined: Vec<Vec<u8>> = s
            .conn
            .prepare("SELECT txid FROM txs WHERE height IS NULL")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let pending = s.notes.iter().filter(|n| n.pending.is_some()).count();
        assert!(sent.is_empty() && unmined.len() < 10 && pending == 0);
    });
    eprintln!("lock: mempool bookkeeping: {mempool:.1} ms");
    eprintln!("live heap at rest: {:.1} MiB", mib(live() - before));
}

/// Full transactions applied per second, as the history pass applies them.
#[test]
#[ignore = "measurement; run in release with --ignored --nocapture"]
fn big_apply_rate() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    s.add_account(account_row()).unwrap();
    s.ensure_gap(&NET).unwrap();
    let txs = payouts(2_000);
    let t = Instant::now();
    for (i, (tx, raw)) in txs.iter().enumerate() {
        let mined = Mined { height: Some(FIRST + i as u32), ..Default::default() };
        assert!(!s.apply_tx(&NET, tx, raw, &mined, &[]).unwrap().is_empty());
    }
    let secs = t.elapsed().as_secs_f64();
    eprintln!("apply_tx: {} transactions in {:.2} s = {:.0} tx/s", txs.len(), secs, txs.len() as f64 / secs);
    // Decryption alone: keys derived for every transaction (as the SDK's
    // `decrypt_transaction` does), against keys prepared once.
    let ufvks: HashMap<u32, UnifiedFullViewingKey> = [(0, usk().to_unified_full_viewing_key())].into_iter().collect();
    let t = Instant::now();
    for (tx, _) in &txs {
        let ufvks: HashMap<u32, UnifiedFullViewingKey> = ufvks
            .iter()
            .map(|(id, k)| (*id, UnifiedFullViewingKey::decode(&NET, &k.encode(&NET).unwrap()).unwrap()))
            .collect();
        let d = zcash_client_backend::decrypt_transaction(&NET, Some(FIRST.into()), None, tx, &ufvks);
        assert!(!d.ironwood_outputs().is_empty());
    }
    let per_tx = t.elapsed().as_secs_f64();
    let keys = s.tx_keys(&NET).unwrap();
    let t = Instant::now();
    for (tx, _) in &txs {
        assert!(!keys.decrypt(&NET, Some(FIRST), None, tx).is_empty());
    }
    let once = t.elapsed().as_secs_f64();
    eprintln!(
        "decrypt only: keys per transaction {:.0} tx/s, prepared keys {:.0} tx/s (one thread)",
        txs.len() as f64 / per_tx,
        txs.len() as f64 / once
    );
}

/// Heap used by a history pass over many transactions: the pass holds one or
/// two chunks of them, not all.
#[test]
#[ignore = "measurement; run in release with --ignored --nocapture"]
fn big_history_pass_memory() {
    let n = 20_000;
    let mut txs = HashMap::new();
    let mut raw_bytes = 0;
    for (i, (tx, raw)) in payouts(n).into_iter().enumerate() {
        raw_bytes += raw.len();
        let mined = Mined { height: Some(FIRST + i as u32), block_hash: Some([1; 32]), block_time: Some(0) };
        txs.insert(*tx.txid().as_ref(), (raw, mined));
    }
    let node = FakeNode { txs, addr: vec![], served: AtomicUsize::new(0), fail_after: None };
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    s.add_account(account_row()).unwrap();
    let shape = Shape { notes: n as u64, unspent_every: 1, txs: n as u64 + 1, raw_len: 0 };
    let mut ids: Vec<(Bytes32, u32)> = node.txs.iter().map(|(t, (_, m))| (*t, m.height.unwrap())).collect();
    ids.sort_by_key(|t| t.1);
    for (i, (txid, height)) in ids.into_iter().enumerate() {
        let mut nt = note(i as u64, &shape);
        (nt.txid, nt.height, nt.spent, nt.path) = (txid, height, None, None);
        s.notes.push(nt);
    }
    s.blocks.push_back((FIRST + n as u32 + 10, vec![9; 32], [0; 3]));
    s.persist().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let before = live();
    reset_peak();
    let t = Instant::now();
    let stats = rt.block_on(crate::lean_h::enhance_with(&node, NET, crate::lean_h::Target::Held(&mut s))).unwrap();
    let secs = t.elapsed().as_secs_f64();
    eprintln!(
        "history pass: {} txs ({:.1} MiB raw) in {:.2} s = {:.0} tx/s, {} chunks, longest hold {} ms; heap peak +{:.1} MiB",
        stats.stored,
        mib(raw_bytes),
        secs,
        stats.stored as f64 / secs,
        stats.chunks,
        stats.max_hold_ms,
        mib(peak() - before)
    );
}

/// A node with latency: `getrawtransaction` takes `tx_ms`, the address index
/// `index_ms`; its tip is `tip`.
struct SlowNode<'a> {
    node: &'a FakeNode,
    tx_ms: u64,
    index_ms: u64,
    tip: Option<u32>,
}

impl crate::lean_h::TxSource for SlowNode<'_> {
    fn address_txids<'a>(
        &'a self,
        addrs: &'a [String],
        start: u32,
        end: u32,
    ) -> futures_util::future::BoxFuture<'a, Result<Vec<Bytes32>>> {
        Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_millis(self.index_ms)).await;
            self.node.address_txids(addrs, start, end).await
        })
    }
    fn transaction(
        &self,
        txid: Bytes32,
    ) -> futures_util::future::BoxFuture<'_, Result<Option<crate::lean_h::Fetched>>> {
        Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_millis(self.tx_ms)).await;
            self.node.transaction(txid).await
        })
    }
    fn node_tip(&self) -> futures_util::future::BoxFuture<'_, Result<Option<u32>>> {
        let tip = self.tip;
        Box::pin(async move { Ok(tip) })
    }
}

/// A history backfill over a large backlog, as passes with a time budget run
/// it, against one unbounded pass: total time and where it goes. Half the
/// transactions are behind notes, half known only from the address index.
/// `ZIPHERD_BENCH_N` transactions (default 20,000); the node answers a
/// transaction in 2 ms and the address index in 200 ms.
#[test]
#[ignore = "measurement; run in release with --ignored --nocapture"]
fn big_history_backfill_in_passes() {
    let n: usize = std::env::var("ZIPHERD_BENCH_N").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let t = Instant::now();
    let mut txs = HashMap::new();
    let mut order = vec![];
    for (i, (tx, raw)) in payouts(n).into_iter().enumerate() {
        let mined = Mined { height: Some(FIRST + i as u32), block_hash: Some([1; 32]), block_time: Some(0) };
        order.push(*tx.txid().as_ref());
        txs.insert(*tx.txid().as_ref(), (raw, mined));
    }
    eprintln!("built {n} transactions in {:.1} s", t.elapsed().as_secs_f64());
    let listed: Vec<Bytes32> = order.iter().enumerate().filter(|(i, _)| i % 2 == 1).map(|(_, t)| *t).collect();
    let node = FakeNode { txs, addr: listed, served: AtomicUsize::new(0), fail_after: None };
    let tip = FIRST + n as u32 + 10;
    let store = |dir: &tempfile::TempDir| {
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.add_account(account_row()).unwrap();
        let shape = Shape { notes: n as u64, unspent_every: 1, txs: n as u64 + 1, raw_len: 0 };
        for (i, txid) in order.iter().enumerate().filter(|(i, _)| i % 2 == 0) {
            let mut nt = note(i as u64, &shape);
            (nt.txid, nt.height, nt.spent, nt.path) = (*txid, FIRST + i as u32, None, None);
            s.notes.push(nt);
        }
        s.by_nf = s.notes.iter().enumerate().map(|(i, n)| ((n.pool, n.nf), i)).collect();
        s.blocks.push_back((tip, vec![9; 32], [0; 3]));
        s.ensure_gap(&NET).unwrap();
        s.persist().unwrap();
        if let Ok(kb) = std::env::var("ZIPHERD_BENCH_CACHE_KB") {
            s.conn.execute_batch(&format!("PRAGMA cache_size = -{kb}")).unwrap();
        }
        if let Ok(p) = std::env::var("ZIPHERD_BENCH_WAL_PAGES") {
            s.conn.execute_batch(&format!("PRAGMA wal_autocheckpoint = {p}")).unwrap();
        }
        s
    };
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let sec = std::time::Duration::from_secs;
    let run = |label: &str, tip: Option<u32>, limits: crate::lean_h::Limits| {
        let dir = tempfile::tempdir().unwrap();
        // Shared, as the sync runs it (applying off the runtime).
        let shared: crate::lean::SharedStore = std::sync::Arc::new(tokio::sync::Mutex::new(store(&dir)));
        let slow = SlowNode { node: &node, tx_ms: 2, index_ms: 200, tip };
        node.served.store(0, Ordering::SeqCst);
        let t = Instant::now();
        let mut passes = 0;
        let mut steps = crate::lean_h::Steps::default();
        let mut stored = 0;
        loop {
            passes += 1;
            let st = rt
                .block_on(crate::lean_h::enhance_limited(&slow, NET, crate::lean_h::Target::Shared(&shared), limits))
                .unwrap();
            stored += st.stored;
            if std::env::var_os("ZIPHERD_BENCH_PER_PASS").is_some() {
                eprintln!("  pass {passes}: {} stored, {}", st.stored, st.steps);
            }
            steps.rounds += st.steps.rounds;
            for (a, b) in [
                (&mut steps.plan_ms, st.steps.plan_ms),
                (&mut steps.index_ms, st.steps.index_ms),
                (&mut steps.lookup_ms, st.steps.lookup_ms),
                (&mut steps.fetch_wait_ms, st.steps.fetch_wait_ms),
                (&mut steps.decrypt_ms, st.steps.decrypt_ms),
                (&mut steps.apply_ms, st.steps.apply_ms),
            ] {
                *a += b;
            }
            if st.remaining == 0 || passes > 10_000 {
                break;
            }
        }
        steps.total_ms = t.elapsed().as_millis();
        eprintln!(
            "{label}: {stored} txs, {passes} passes, {:.0} tx/s, {} fetches; {steps}",
            stored as f64 / t.elapsed().as_secs_f64(),
            node.served.load(Ordering::SeqCst)
        );
    };
    let base = crate::lean_h::Limits { pass_time: sec(3600), pass_max: sec(3600), ..Default::default() };
    if std::env::var_os("ZIPHERD_BENCH_ONLY_PASSES").is_some() {
        run("passes of n/8 txs", None, crate::lean_h::Limits { pass_txs: n / 8, ..base });
        return;
    }
    run("one unbounded pass", None, crate::lean_h::Limits { pass_txs: usize::MAX, ..base });
    run("passes of n/8 txs", None, crate::lean_h::Limits { pass_txs: n / 8, ..base });
    let timed = crate::lean_h::Limits { pass_txs: 1_000_000, pass_time: sec(1), pass_max: sec(4), ..base };
    run("1 s passes, a new block always", Some(tip + 1), timed);
    run("1 s passes, no new block", Some(tip), timed);
}

/// Store size, WAL peak and heap peak of a history backfill, by raw-byte
/// policy and memory setting. `ZIPHERD_BENCH_N` transactions (default
/// 20,000), all behind notes, from a node without latency.
#[test]
#[ignore = "measurement; run in release with --ignored --nocapture"]
fn big_store_size_and_memory() {
    let n: usize = std::env::var("ZIPHERD_BENCH_N").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let mut txs = HashMap::new();
    let mut raw_bytes = 0;
    for (i, (tx, raw)) in payouts(n).into_iter().enumerate() {
        raw_bytes += raw.len();
        let mined = Mined { height: Some(FIRST + i as u32), block_hash: Some([1; 32]), block_time: Some(0) };
        txs.insert(*tx.txid().as_ref(), (raw, mined));
    }
    let node = FakeNode { txs, addr: vec![], served: AtomicUsize::new(0), fail_after: None };
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    for (label, raw_all, low) in
        [("all raw, default", true, false), ("own raw, default", false, false), ("own raw, low", false, true)]
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lean.sqlite");
        let mut s = Store::open(&path).unwrap();
        s.raw_all = raw_all;
        s.add_account(account_row()).unwrap();
        let shape = Shape { notes: n as u64, unspent_every: 1, txs: n as u64 + 1, raw_len: 0 };
        let mut ids: Vec<(Bytes32, u32)> = node.txs.iter().map(|(t, (_, m))| (*t, m.height.unwrap())).collect();
        ids.sort_by_key(|t| t.1);
        for (i, (txid, height)) in ids.into_iter().enumerate() {
            let mut nt = note(i as u64, &shape);
            (nt.txid, nt.height, nt.spent, nt.path) = (txid, height, None, None);
            s.notes.push(nt);
        }
        s.by_nf = s.notes.iter().enumerate().map(|(i, n)| ((n.pool, n.nf), i)).collect();
        s.blocks.push_back((FIRST + n as u32 + 10, vec![9; 32], [0; 3]));
        s.persist().unwrap();
        s.checkpoint_if_large(0).unwrap();
        let file = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0) as usize;
        let before = file(&path);
        let wal = path.with_file_name("lean.sqlite-wal");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watcher = {
            let (stop, wal) = (stop.clone(), wal.clone());
            std::thread::spawn(move || {
                let mut top = 0;
                while !stop.load(Ordering::Relaxed) {
                    top = top.max(std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0));
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                top
            })
        };
        let limits = if low {
            crate::lean_h::Limits { chunk: 128, keep_unknown: 16 << 20, ..Default::default() }
        } else {
            crate::lean_h::Limits::default()
        };
        let base = live();
        reset_peak();
        let t = Instant::now();
        let st = rt
            .block_on(crate::lean_h::enhance_limited(&node, NET, crate::lean_h::Target::Held(&mut s), limits))
            .unwrap();
        let secs = t.elapsed().as_secs_f64();
        let heap = peak() - base;
        stop.store(true, Ordering::Relaxed);
        let wal_peak = watcher.join().unwrap() as usize;
        s.checkpoint_if_large(0).unwrap();
        eprintln!(
            "{label}: {} txs ({:.1} MiB raw) in {secs:.1} s; store grew {:.1} MiB, WAL peak {:.1} MiB, heap peak +{:.1} MiB",
            st.stored,
            mib(raw_bytes),
            mib(file(&path) - before),
            mib(wal_peak),
            mib(heap)
        );
    }
}
