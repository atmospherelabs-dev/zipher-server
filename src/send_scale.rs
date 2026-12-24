//! Sends on wallets with tens of thousands of small notes (a mining pool's
//! payout wallet), and sends that leave the node store unlocked while they
//! prove. Offline: the recorded testnet blocks (`tests/fixtures`) give real,
//! witnessed notes; the small notes added to them have no witnesses, so they
//! are only proposed and size-checked, never proved.

use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bip0039::{English, Mnemonic};
use secrecy::SecretVec;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedFullViewingKey};
use zcash_protocol::value::Zatoshis;

use crate::difftest::{NET, fixture, lean_store, ufvks};
use crate::lean::{Note, Pool, Store};
use crate::lean_db::{LeanDb, LeanNoteRef};
use crate::mining::NoteView;
use crate::mining_rpc::{parse_payees, plan_split};
use crate::rpc::{AppState, code};
use crate::send::{Job, Recipient, Source};
use crate::send_rpc::{Ctx, Work, hooks};

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const ZEC: u64 = 100_000_000;
/// The fixture's largest note of account 0 (0.9308 ZEC).
const BIG: u64 = 93_080_000;

/// Position of the note a shielded payment of `zat` to `to` spends first,
/// as selection picks it now (`note_selection`).
fn first_pick(store: &mut Store, to: &str, zat: u64) -> u64 {
    let request = crate::send::build_request(NET, &recipients(&[to.to_string()], zat)).unwrap();
    let job = Job::Pay { request, policy: crate::wallet::default_policy(), source: Source::Shielded };
    let signed = unproved(&mut LeanDb::new(store, NET), job);
    let (nfs, _) = crate::pczt_wallet::spends(signed.pczt.as_ref().unwrap()).unwrap();
    let picked: Vec<u64> = nfs.iter().filter_map(|k| store.by_nf.get(k)).map(|&i| store.notes[i].position).collect();
    assert_eq!(picked.len(), 1, "one note pays {zat}");
    picked[0]
}

fn seed() -> SecretVec<u8> {
    SecretVec::new(Mnemonic::<English>::from_phrase(PHRASE).unwrap().to_seed("").to_vec())
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The fixture's account 0 and 1, scanned, with the chain tip at the last block.
fn store(dir: &Path) -> (Store, Vec<UnifiedFullViewingKey>, u32) {
    let f = fixture();
    let keys = ufvks();
    let mut store = lean_store(&f, &keys, &dir.join("lean.sqlite"));
    let tip = f.blocks.last().unwrap().height as u32;
    store.chain_tip = Some(tip);
    (store, keys, tip)
}

/// Add mature coinbase notes of account 0 in the Ironwood pool, one per value
/// (positions far past the real ones). Their commitments are real, so the
/// SDK accepts them in proposals, but they have no witnesses.
fn add_notes(store: &mut Store, values: &[u64], tip: u32) {
    let template = store.notes.iter().find(|n| n.account == 0 && n.pool == Pool::Ironwood).unwrap().clone();
    let rho = orchard::note::Rho::from_bytes(&template.rho).unwrap();
    let recipient =
        orchard::Address::from_raw_address_bytes(&template.recipient.as_slice().try_into().unwrap()).unwrap();
    let mut cms = std::collections::HashMap::new();
    let first = 10_000_000 + store.notes.len() as u64;
    for (i, &value) in values.iter().enumerate() {
        let (rseed, cm) = *cms.entry(value).or_insert_with(|| {
            (0u32..)
                .find_map(|k| {
                    let rseed = sha(&[b"rseed", &value.to_le_bytes(), &k.to_le_bytes()]);
                    let r = Option::from(orchard::note::RandomSeed::from_bytes(rseed, &rho))?;
                    let note: orchard::Note = Option::from(orchard::Note::from_parts(
                        recipient,
                        orchard::value::NoteValue::from_raw(value),
                        rho,
                        r,
                        orchard::note::NoteVersion::V3,
                    ))?;
                    Some((rseed, orchard::note::ExtractedNoteCommitment::from(note.commitment()).to_bytes()))
                })
                .unwrap()
        });
        let position = first + i as u64;
        let nf = sha(&[b"nf", &position.to_le_bytes()]);
        store.by_nf.insert((Pool::Ironwood, nf), store.notes.len());
        store.notes.push(Note {
            txid: sha(&[b"txid", &position.to_le_bytes()]),
            index: 0,
            height: tip - 200,
            position,
            value_zat: value,
            nf,
            cm,
            is_change: false,
            coinbase: true,
            spent: None,
            path: None,
            scope: 0,
            rseed,
            version: 3,
            pending: None,
            ..template.clone()
        });
    }
}

/// The payout wallet as measured: 31,488 notes of 0.1 to 1 ZEC, most of them
/// small (about 8,800 ZEC in all), in 48 values.
fn small_notes() -> Vec<u64> {
    const N: usize = 31_488;
    const TIERS: usize = 48;
    (0..N)
        .map(|i| {
            let t = (i * TIERS / N + 1) as f64 / TIERS as f64;
            ZEC / 10 + (0.9 * ZEC as f64 * t.powi(4)) as u64
        })
        .collect()
}

/// Hold the fixture's big note (as an unsent PCZT would), so only small notes are left.
fn hold_big(store: &mut Store, tip: u32) {
    let i = store.notes.iter().position(|n| n.account == 0 && n.value_zat == BIG).unwrap();
    store.set_note_pending(i, Some(([7; 32], tip + 1_000)));
}

fn ua(keys: &[UnifiedFullViewingKey], j: u32) -> String {
    keys[1].find_address(zip32::DiversifierIndex::from(j), UnifiedAddressRequest::SHIELDED).unwrap().0.encode(&NET)
}

/// `n` distinct addresses of account 1.
fn addresses(keys: &[UnifiedFullViewingKey], n: usize) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut j = 0u32;
    while out.len() < n {
        let (a, found) =
            keys[1].find_address(zip32::DiversifierIndex::from(j), UnifiedAddressRequest::SHIELDED).unwrap();
        out.push(a.encode(&NET));
        j = u32::try_from(u128::from(found)).unwrap() + 1;
    }
    out
}

fn recipients(to: &[String], zat: u64) -> Vec<Recipient> {
    to.iter().map(|a| Recipient { address: a.clone(), amount: Zatoshis::from_u64(zat).unwrap(), memo: None }).collect()
}

/// A wallet on the fixture's node store, unlocked with the fixture seed. Its
/// backend is "lightwalletd" at a closed port: the node's tree state is not
/// fetched (there is no node) and broadcasts fail at once (the send is kept
/// and rebroadcast, as when a node is down).
async fn wallet(dir: &Path, store: Store) -> Arc<AppState> {
    use crate::config::{Chain, Config, FileConfig};
    let config =
        Config::load_from(dir, FileConfig::default(), Some(Chain::Test), Some("http://127.0.0.1:1".into())).unwrap();
    app_state(config, store, seed()).await
}

/// A Testnet wallet on `store` whose node backend is `node`, unlocked with `seed`.
pub(crate) async fn test_wallet(dir: &Path, store: Store, node: &str, seed: SecretVec<u8>) -> Arc<AppState> {
    use crate::config::{Chain, Config, FileConfig};
    let file = FileConfig { node_rpc: Some(node.into()), ..FileConfig::default() };
    let config = Config::load_from(dir, file, Some(Chain::Test), None).unwrap();
    app_state(config, store, seed).await
}

async fn app_state(config: crate::config::Config, store: Store, seed: SecretVec<u8>) -> Arc<AppState> {
    std::fs::create_dir_all(&config.datadir).unwrap();
    let (tx, _rx) = tokio::sync::watch::channel(false);
    let sends = crate::store::Store::open(&config.store_path()).unwrap();
    let events = crate::events::EventDb::open(&config.store_path()).unwrap();
    let state = Arc::new(AppState {
        config,
        wallet_name: crate::wallet::DEFAULT_ACCOUNT.into(),
        wallets: std::sync::Weak::new(),
        status: Default::default(),
        started: Instant::now(),
        auth: crate::auth::Auth::single("__cookie__:secret"),
        shutdown: tx,
        keystore: Default::default(),
        store: Arc::new(std::sync::Mutex::new(sends)),
        send_lock: Default::default(),
        operations: Default::default(),
        unlock_lock: Default::default(),
        events: Arc::new(std::sync::Mutex::new(events)),
        backend: crate::wstore::Backend::Lean(crate::wstore::LeanHandle::own(store)),
        mining: Default::default(),
        in_use: Default::default(),
    });
    state.keystore.unlock_with_seed(seed).await;
    state
}

fn lean(state: &AppState) -> &crate::lean::SharedStore {
    state.backend.lean().unwrap()
}

/// Call `method` over HTTP, as a client would; the answer and how long it took.
async fn call(state: &Arc<AppState>, method: &str, params: Value) -> (Value, Duration) {
    use axum::body::Body;
    use axum::http::Request;
    use base64::Engine as _;
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let body = json!({"method": method, "params": params, "id": 1}).to_string();
    let auth = base64::engine::general_purpose::STANDARD.encode("__cookie__:secret");
    let req = Request::post("/")
        .header("content-type", "application/json")
        .header("authorization", format!("Basic {auth}"))
        .body(Body::from(body))
        .unwrap();
    let t = Instant::now();
    let resp = crate::rpc::router(Arc::clone(state)).oneshot(req).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (serde_json::from_slice(&bytes).unwrap(), t.elapsed())
}

/// Send `zat` to `to` from shielded notes, as `z_sendmany` and the others do.
async fn send(state: &Arc<AppState>, to: &str, zat: u64) -> Result<String, crate::rpc::RpcError> {
    let work = Work::Pay { recipients: recipients(&[to.to_string()], zat), minconf: None, source: Source::Shielded };
    crate::send_rpc::execute(state, &Ctx::default(), "z_sendmany", &[], work).await
}

/// The notes of ours a recorded send spends (by position).
async fn spent_by(state: &AppState, txid: &str) -> Vec<u64> {
    use zcash_primitives::transaction::Transaction;
    let store = lean(state).lock().await;
    let id = zcash_protocol::TxId::from_hex(txid).unwrap();
    let (raw, target) = store.sent_raw(id.as_ref()).unwrap().expect("recorded");
    let branch =
        zcash_protocol::consensus::BranchId::for_height(&NET, zcash_protocol::consensus::BlockHeight::from_u32(target));
    let tx = Transaction::read(&raw[..], branch).unwrap();
    let mut nfs = vec![];
    if let Some(b) = tx.orchard_bundle() {
        nfs.extend(b.actions().iter().map(|a| (Pool::Orchard, a.nullifier().to_bytes())));
    }
    if let Some(b) = tx.ironwood_bundle() {
        nfs.extend(b.actions().iter().map(|a| (Pool::Ironwood, a.nullifier().to_bytes())));
    }
    nfs.iter().filter_map(|k| store.by_nf.get(k)).map(|&i| store.notes[i].position).collect()
}

/// While sends prove, the store is free: `getbalances` answers in well under
/// 100 ms. Two sends started together are serialized by the wallet's send
/// lock and never spend the same note.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_store_answers_while_sends_prove_and_concurrent_sends_share_no_note() {
    let dir = tempfile::tempdir().unwrap();
    let (store, keys, _) = store(dir.path());
    let s = wallet(dir.path(), store).await;
    let (to1, to2) = (ua(&keys, 0), ua(&keys, 10));
    let a = tokio::spawn({
        let s = Arc::clone(&s);
        async move { send(&s, &to1, 50_000).await }
    });
    let b = tokio::spawn({
        let s = Arc::clone(&s);
        async move { send(&s, &to2, 60_000).await }
    });
    let t = Instant::now();
    let (mut during, mut all) = (vec![], vec![]);
    while !(a.is_finished() && b.is_finished()) {
        let proving = hooks::proving(&s) > 0;
        let (v, took) = call(&s, "getbalances", json!([])).await;
        assert!(v["result"]["mine"]["trusted"].is_number(), "{v}");
        all.push(took);
        if proving && hooks::proving(&s) > 0 {
            during.push(took);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!(
        "two sends took {:?}; getbalances slowest over the whole time {:?} (the store's lock-held windows)",
        t.elapsed(),
        all.iter().max().unwrap()
    );
    let (ta, tb) = (a.await.unwrap().unwrap(), b.await.unwrap().unwrap());
    assert_eq!(hooks::started(&s), 2);
    assert!(during.len() >= 5, "sampled {} calls while proving", during.len());
    let slowest = during.iter().max().unwrap();
    assert!(*slowest < Duration::from_millis(100), "getbalances took {slowest:?} while a send was proving");
    println!("getbalances while proving: {} calls, slowest {slowest:?}", during.len());

    let (na, nb) = (spent_by(&s, &ta).await, spent_by(&s, &tb).await);
    assert!(!na.is_empty() && !nb.is_empty());
    assert!(na.iter().all(|n| !nb.contains(n)), "{ta} spends {na:?}, {tb} spends {nb:?}");
}

/// A request that needs hundreds of small notes is refused at once, before
/// any witness is computed or anything proved, with the size error: for a
/// local send and for an unsigned PCZT.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_request_is_refused_before_building() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    add_notes(&mut store, &small_notes(), tip);
    hold_big(&mut store, tip);
    // A watch-only wallet's offline signer needs the seed fingerprint.
    let fp =
        zip32::fingerprint::SeedFingerprint::from_seed(&Mnemonic::<English>::from_phrase(PHRASE).unwrap().to_seed(""))
            .unwrap();
    store.accounts[0].seed_fingerprint = Some(fp.to_bytes());
    let s = wallet(dir.path(), store).await;
    let to = addresses(&keys, 20);

    let t = Instant::now();
    let work = Work::Pay { recipients: recipients(&to, 5 * ZEC), minconf: None, source: Source::Shielded };
    let e = crate::send_rpc::execute(&s, &Ctx::default(), "z_sendmany", &[], work).await.err().unwrap();
    let took = t.elapsed();
    assert_eq!(e.code, code::INVALID_PARAMETER, "{}", e.message);
    assert!(e.message.contains("over the 250000-byte limit"), "{}", e.message);
    assert!(e.message.contains("largest notes one transaction can spend"), "{}", e.message);
    println!("send refused in {took:?}: {}", e.message);
    assert!(took < Duration::from_secs(1), "refused after {took:?}");

    let amounts: Vec<Value> = to.iter().map(|a| json!({"address": a, "amount": 5})).collect();
    let (v, took) = call(&s, "walletcreatefundedpczt", json!(["ANY_ORCHARD", amounts])).await;
    assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("byte limit"), "{v}");
    println!("walletcreatefundedpczt refused in {took:?}");
    assert!(took < Duration::from_secs(1), "refused after {took:?}");

    assert_eq!(hooks::started(&s), 0, "nothing was proved");
    let lean = lean(&s).lock().await;
    assert!(lean.notes.iter().all(|n| n.pending.is_none_or(|(t, _)| t == [7; 32])), "nothing is held");
}

/// A send whose note is held by another transaction while it proves (another
/// copy of the wallet spent it, seen in the mempool) is not recorded: it is
/// built again from the notes still free, and only that one is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_whose_note_is_taken_while_proving_is_built_again() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, _) = store(dir.path());
    let to = ua(&keys, 0);
    let big = first_pick(&mut store, &to, 50_000);
    let s = wallet(dir.path(), store).await;
    let task = tokio::spawn({
        let s = Arc::clone(&s);
        async move { send(&s, &to, 50_000).await }
    });
    while hooks::proving(&s) == 0 {
        assert!(!task.is_finished(), "{:?}", task.await);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    {
        let mut lean = lean(&s).lock().await;
        let i = lean.notes.iter().position(|n| n.position == big).unwrap();
        lean.set_note_pending(i, Some(([9; 32], 0)));
    }
    let txid = task.await.unwrap().unwrap();
    assert_eq!(hooks::started(&s), 2, "proved again after the change");
    let spent = spent_by(&s, &txid).await;
    assert!(!spent.contains(&big), "{spent:?}");
    assert_eq!(spent.len(), 1, "one smaller note pays it: {spent:?}");
    let sends = s.store.lock().unwrap().unsettled(0).unwrap();
    assert_eq!(sends.len(), 1, "only the second build was recorded");
    assert_eq!(sends[0].txid, txid);
    let lean = lean(&s).lock().await;
    let n = lean.notes.iter().find(|n| n.position == big).unwrap();
    assert_eq!(n.pending, Some(([9; 32], 0)), "the other transaction's hold stays");
}

/// A store written by an older build, interrupted between recording a send
/// and holding its inputs: after the restart the send is committed (the
/// store has it) but its note is free, and its send-log entry is still
/// `prepared`. Reconciling it holds the note again before it is queued for
/// broadcast, so a send built next cannot pick that note.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committed_send_whose_holds_were_lost_holds_its_inputs_again_at_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (store, keys, _) = store(dir.path());
    let s = wallet(dir.path(), store).await;
    let to = ua(&keys, 0);
    let txid = send(&s, &to, 50_000).await.unwrap();
    let spent = spent_by(&s, &txid).await;
    assert!(!spent.is_empty());
    let id = zcash_protocol::TxId::from_hex(&txid).unwrap();
    let (raw, expiry) = {
        let st = s.store.lock().unwrap();
        let raw = st.send_raw(&txid).unwrap().unwrap().0;
        (raw, st.status(&txid).unwrap().unwrap().expiry_height)
    };
    // The crash an older build allowed: the send recorded, its holds not.
    {
        let mut lean = lean(&s).lock().await;
        for i in 0..lean.notes.len() {
            if lean.notes[i].pending.is_some_and(|(t, _)| t == *id.as_ref()) {
                lean.set_note_pending(i, None);
            }
        }
        lean.persist().unwrap();
        // Which had no record of what it spends either.
        lean.conn.execute("DELETE FROM tx_inputs", []).unwrap();
    }
    // Restart: the send log's entry was left `prepared` by the interruption,
    // and the note is free on disk.
    let held = |lean: &Store| {
        spent.iter().map(|p| lean.notes.iter().find(|n| n.position == *p).unwrap().pending).collect::<Vec<_>>()
    };
    let on_disk = || Store::open(&dir.path().join("lean.sqlite")).unwrap();
    assert!(held(&on_disk()).iter().all(Option::is_none), "the note is free on disk");
    let log = dir.path().join("restart.sqlite");
    {
        let mut st = crate::store::Store::open(&log).unwrap();
        st.claim("k", "z_sendmany", "h").unwrap();
        st.record_prepared(Some("k"), &txid, &raw, expiry).unwrap();
    }
    let st = std::sync::Mutex::new(crate::store::Store::open(&log).unwrap());
    let ids = st.lock().unwrap().prepared().unwrap();
    assert_eq!(ids, vec![txid.clone()]);
    let ours = |h: &Option<([u8; 32], u32)>| h.is_some_and(|(t, _)| t == *id.as_ref());
    let mut lean = lean(&s).lock().await;
    {
        let mut ops = crate::wstore::LeanOps { store: &mut lean, network: NET, account: Some(0) };
        crate::sync::settle_interrupted(&mut ops, &st, &ids).unwrap();
    }
    assert_eq!(st.lock().unwrap().status(&txid).unwrap().unwrap().state, "pending", "queued for broadcast");
    assert!(held(&lean).iter().all(ours), "{:?}", held(&lean));
    // A new send picks another note; the hold is on disk too.
    let next = first_pick(&mut lean, &to, 50_000);
    assert!(!spent.contains(&next), "picked {next}, the committed send spends {spent:?}");
    let disk = on_disk();
    assert!(held(&disk).iter().all(ours), "{:?}", held(&disk));
    let tip = disk.census_tip();
    assert!(disk.spendable(tip + 1).all(|n| !spent.contains(&n.position)));
}

/// The size refusal of the live finding (a 760,296-byte transaction, with
/// `max_tx_bytes = 0`).
const SIZE: &str = "sendrawtransaction: node error -25: failed to validate tx: transaction did not pass mempool \
                    policy: transaction is 760296 bytes, exceeding the configured mempool maximum";

/// A refused or kept send, as the tests below look at it.
struct AfterRefusal {
    _dir: tempfile::TempDir,
    s: Arc<AppState>,
    result: Result<String, crate::rpc::RpcError>,
    txid: String,
    expiry: u32,
    key: &'static str,
}

impl AfterRefusal {
    /// Notes the send holds.
    async fn held(&self) -> usize {
        let id = zcash_protocol::TxId::from_hex(&self.txid).unwrap();
        lean(&self.s).lock().await.notes.iter().filter(|n| n.pending.is_some_and(|(t, _)| t == *id.as_ref())).count()
    }
    /// The send's state in the log after a settle pass, and whether it would
    /// be rebroadcast once its backoff has passed.
    async fn state(&self) -> (String, bool) {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let lock = tokio::sync::Mutex::new(());
        let _ = crate::sync::settle_sends(&self.s.config, &self.s.backend, &self.s.store, &lock, &rx).await;
        let st = self.s.store.lock().unwrap();
        let state = st.status(&self.txid).unwrap().unwrap().state;
        let queued = st
            .unsettled(0)
            .unwrap()
            .into_iter()
            .find(|u| u.txid == self.txid)
            .is_some_and(|u| crate::store::due_for_broadcast(&crate::store::Unsettled { idle_secs: 1 << 20, ..u }));
        (state, queued)
    }
    fn claim(&self) -> crate::store::KeyState {
        self.s.store.lock().unwrap().claim(self.key, "sendtoaddress", "h").unwrap()
    }
    /// The withdrawal events recorded so far, after a pass at `tip`.
    fn finals(&self, tip: u32) -> Vec<(String, String)> {
        crate::notify::record_withdrawals(&self.s.store, &self.s.events, tip).unwrap();
        self.s
            .events
            .lock()
            .unwrap()
            .list(0, 100)
            .unwrap()
            .into_iter()
            .map(|(_, p)| (p["type"].as_str().unwrap().to_string(), p["txid"].as_str().unwrap_or("").to_string()))
            .filter(|(t, _)| t.starts_with("withdrawal."))
            .collect()
    }
}

/// `job` built, recorded and committed under key `key`, then answered
/// `reason` by our node on its first broadcast (a node backend, so whether
/// the refusal can be final depends on the job alone).
async fn first_broadcast_refused(
    dir: tempfile::TempDir,
    s: Arc<AppState>,
    key: &'static str,
    job: Job,
    reason: &str,
) -> AfterRefusal {
    s.store.lock().unwrap().claim(key, "sendtoaddress", "h").unwrap();
    let refusable = crate::send_rpc::refusable(&job, true, false);
    let built = crate::send_rpc::build_and_record(
        &s,
        Some(key.into()),
        job,
        seed(),
        Path::new("/nonexistent").into(),
        Some(crate::wallet::default_policy().trusted().get()),
        None,
    )
    .await
    .unwrap();
    let outcome = crate::send::BroadcastOutcome::Rejected(reason.to_string());
    let result = crate::send_rpc::first_broadcast_done(&s, built.txid.clone(), outcome, refusable).await;
    AfterRefusal { _dir: dir, s, result, txid: built.txid, expiry: built.expiry, key }
}

/// A wallet-built payment of 50,000 zatoshis answered `reason`.
async fn payment_refused(reason: &str) -> AfterRefusal {
    let dir = tempfile::tempdir().unwrap();
    let (store, keys, _) = store(dir.path());
    let s = wallet(dir.path(), store).await;
    let request = crate::send::build_request(NET, &recipients(&[ua(&keys, 0)], 50_000)).unwrap();
    let job = Job::Pay { request, policy: crate::wallet::default_policy(), source: Source::Shielded };
    first_broadcast_refused(dir, s, "w-1", job, reason).await
}

/// Live finding: a 760,296-byte transaction (max_tx_bytes = 0) refused by the
/// node's mempool size policy was reported sent, rebroadcast until expiry
/// and kept its 240 notes held. A wallet-built send refused so on its first
/// broadcast now fails the call with the node's reason and frees its notes;
/// it is not rebroadcast, but it is watched until it expires and its key
/// stays in flight: a retry with the key must spend one of its inputs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_the_node_refuses_for_good_fails_and_releases_its_notes() {
    let r = payment_refused(SIZE).await;
    let e = r.result.as_ref().unwrap_err();
    assert_eq!(e.code, code::VERIFY_REJECTED, "{}", e.message);
    assert!(e.message.contains("exceeding the configured mempool maximum") && e.message.contains(&r.txid));
    assert_eq!(r.held().await, 0, "its notes are free");
    assert_eq!(r.state().await, ("invalid".to_string(), false), "watched, never rebroadcast");
    assert_eq!(r.claim(), crate::store::KeyState::Replace { txid: r.txid.clone() }, "a retry must conflict with it");
    assert_eq!(r.finals(r.expiry), vec![], "nothing final while it could be mined");
}

/// The refused send is mined anyway (it should not be): the key follows it
/// and reports paid exactly once, and a retry returns it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_send_mined_anyway_is_reported_paid_once() {
    let r = payment_refused(SIZE).await;
    assert!(r.result.is_err());
    let mined = r.expiry - 10;
    let fin = mined + crate::store::FINALITY_MARGIN - 1;
    r.s.store.lock().unwrap().observe(&r.txid, Some(mined), fin).unwrap();
    let paid = vec![("withdrawal.final_paid".to_string(), r.txid.clone())];
    assert_eq!(r.finals(fin), paid);
    assert_eq!(r.finals(r.expiry + 100), paid, "once");
    assert_eq!(r.claim(), crate::store::KeyState::Done { txid: r.txid.clone() });
}

/// A refusal that can pass later (or means the node may hold it) is handled
/// as before: the caller gets the txid, the notes stay held, and the send is
/// rebroadcast.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_the_node_refuses_for_now_is_kept_and_rebroadcast() {
    let r = payment_refused(
        "sendrawtransaction: node error -25: transaction will be rejected from the mempool until the next chain tip",
    )
    .await;
    assert_eq!(r.result.as_ref().unwrap(), &r.txid);
    assert!(r.held().await > 0, "its notes stay held");
    assert_eq!(r.state().await, ("pending".to_string(), true), "rebroadcast until mined or expired");
    assert!(matches!(r.claim(), crate::store::KeyState::InFlight { .. }));
    assert_eq!(r.finals(r.expiry), vec![]);
}

/// A PCZT signed elsewhere and refused by our node's size policy is not
/// final: the signer holds its bytes and may push them through another node.
/// It is kept like any rejected send: the call returns its txid, its inputs
/// stay held, its key stays with it, and it is rebroadcast.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pczt_the_node_refuses_for_size_keeps_its_inputs_and_key() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, _) = store(dir.path());
    let fp =
        zip32::fingerprint::SeedFingerprint::from_seed(&Mnemonic::<English>::from_phrase(PHRASE).unwrap().to_seed(""))
            .unwrap();
    store.accounts[0].seed_fingerprint = Some(fp.to_bytes());
    let s = wallet(dir.path(), store).await;
    let amounts = json!([{"address": ua(&keys, 0), "amount": 0.0005}]);
    let (v, _) = call(&s, "walletcreatefundedpczt", json!(["ANY_ORCHARD", amounts])).await;
    let text = v["result"]["pczt"].as_str().unwrap_or_else(|| panic!("{v}"));
    let (signed, _) =
        crate::offline::sign(crate::pczt_wallet::decode(text).unwrap(), &NET, &seed(), zip32::AccountId::ZERO).unwrap();
    // As sendpczt does: the wallet's own copy, with the signer's signatures.
    let txid = crate::offline::txid(&signed).unwrap().to_string();
    let (ours, ..) = s.store.lock().unwrap().pczt(&txid).unwrap().unwrap();
    let combined = crate::pczt_wallet::combine(pczt::Pczt::parse(&ours).unwrap(), signed).unwrap();
    let job = Job::Presigned(Box::new(combined));
    assert_eq!(
        crate::send_rpc::refusable(&job, true, false),
        crate::send_rpc::Refusable::No,
        "signed elsewhere: never final"
    );
    let r = first_broadcast_refused(dir, s, "p-1", job, SIZE).await;
    assert_eq!(r.result.as_ref().unwrap(), &r.txid);
    assert!(r.held().await > 0, "its inputs stay held");
    assert_eq!(r.state().await, ("pending".to_string(), true), "rebroadcast until mined or expired");
    assert!(matches!(r.claim(), crate::store::KeyState::InFlight { .. }), "its key stays with it");
}

/// What a prepared (unproved) build of `job` would record, without proving it.
fn unproved(db: &mut LeanDb<'_>, job: Job) -> crate::send::Signed {
    let crate::send::Prepared::Unproved(u) = crate::lean_db::prepare(db, 0, &seed(), job).unwrap() else {
        panic!("a local send is prepared unproved")
    };
    let txid = crate::offline::txid(&u.pczt).unwrap();
    let expiry_height = *u.pczt.global().expiry_height();
    crate::send::Signed { pczt: Some(u.pczt), pq: None, txid, raw: vec![], expiry_height, sapling: None, parent: None }
}

/// The checks before recording: a note spent or held by another transaction
/// meanwhile, a reorganization or expiry each stop the record; the change
/// is reported as such (the caller builds again), and nothing is stored.
#[test]
fn a_build_is_recorded_only_if_nothing_it_spends_changed() {
    use crate::spend_guard::{generation, is_changed, still_valid};
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    let request = crate::send::build_request(NET, &recipients(&[ua(&keys, 0)], 50_000)).unwrap();
    let job = Job::Pay { request, policy: crate::wallet::default_policy(), source: Source::Shielded };
    let g = generation(&store);
    let signed = unproved(&mut LeanDb::new(&mut store, NET), job);
    still_valid(&store, g, &signed).unwrap();
    // The note the build spends.
    let big = {
        let (nfs, _) = crate::pczt_wallet::spends(signed.pczt.as_ref().unwrap()).unwrap();
        nfs.iter().find_map(|k| store.by_nf.get(k).copied()).unwrap()
    };

    store.notes[big].spent = Some((tip, [3; 32]));
    let e = still_valid(&store, g, &signed).err().unwrap();
    assert!(is_changed(&e) && e.message.contains("was spent"), "{}", e.message);
    store.notes[big].spent = None;

    store.notes[big].pending = Some(([4; 32], tip + 40));
    let e = still_valid(&store, g, &signed).err().unwrap();
    assert!(is_changed(&e) && e.message.contains("held by another transaction"), "{}", e.message);
    // Held by itself (a PCZT of ours being sent) or by an expired one: fine.
    store.notes[big].pending = Some((*signed.txid.as_ref(), tip + 40));
    still_valid(&store, g, &signed).unwrap();
    store.notes[big].pending = Some(([4; 32], tip - 1));
    still_valid(&store, g, &signed).unwrap();
    store.notes[big].pending = None;

    let e = still_valid(&store, g + 1, &signed).err().unwrap();
    assert!(is_changed(&e) && e.message.contains("reorganized"), "{}", e.message);

    store.chain_tip = Some(signed.expiry_height + 1);
    let e = still_valid(&store, g, &signed).err().unwrap();
    assert!(is_changed(&e) && e.message.contains("expired"), "{}", e.message);
    store.chain_tip = Some(tip);

    // Through the recording step: refused before the send log or the wallet stores anything.
    store.notes[big].pending = Some(([4; 32], tip + 40));
    let sends = crate::store::Store::open(&dir.path().join("sends.sqlite")).unwrap();
    let sends = std::sync::Mutex::new(sends);
    let mut ops = crate::wstore::LeanOps { store: &mut store, network: NET, account: Some(0) };
    let e = crate::send_rpc::record_and_commit(
        &mut ops,
        &sends,
        crate::send_rpc::Record { key: Some("k1"), generation: g, replacing: None, anchor: None, network: NET },
        signed.clone(),
    )
    .err()
    .unwrap();
    assert!(is_changed(&e), "{}", e.message);
    assert!(sends.lock().unwrap().status(&signed.txid.to_string()).unwrap().is_none());
    assert!(store.sent_raw(signed.txid.as_ref()).unwrap().is_none());
    assert_eq!(store.notes[big].pending, Some(([4; 32], tip + 40)));
}

/// zcashd's memo-only payment: a zero-value output with a memo to a shielded
/// address (accepted by `z_sendmany`) builds; the wallet spends a note for
/// the fee alone.
#[test]
fn a_memo_only_zero_value_payment_builds() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, _) = store(dir.path());
    let r = vec![Recipient { address: ua(&keys, 0), amount: Zatoshis::ZERO, memo: Some(b"deposit 42".to_vec()) }];
    let request = crate::send::build_request(NET, &r).unwrap();
    let job = Job::Pay { request, policy: crate::wallet::default_policy(), source: Source::Shielded };
    let signed = unproved(&mut LeanDb::new(&mut store, NET), job);
    let (nfs, _) = crate::pczt_wallet::spends(signed.pczt.as_ref().unwrap()).unwrap();
    assert!(!nfs.is_empty(), "a note pays the fee");
}

/// `sendtoaddress` with zecd's `verbose` (argument 10) and hex memo
/// (argument 11) sends and answers `{"txid", "fee_reason"}`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sendtoaddress_takes_a_memo_and_answers_verbose() {
    let dir = tempfile::tempdir().unwrap();
    let (store, keys, _) = store(dir.path());
    let s = wallet(dir.path(), store).await;
    // A sealed seed on disk: without one the wallet is watch-only and the RPC refuses to send.
    crate::secrets::write_sealed(&s.config.seed_path(), PHRASE, "correct horse battery", "test").unwrap();
    let to = ua(&keys, 0);
    let (v, _) = call(
        &s,
        "sendtoaddress",
        json!([to, 0.0005, "", "", false, null, null, null, null, null, true, "6465706f736974203432"]),
    )
    .await;
    let txid = v["result"]["txid"].as_str().unwrap_or_else(|| panic!("{v}"));
    assert_eq!(txid.len(), 64, "{v}");
    assert_eq!(v["result"]["fee_reason"], json!("ZIP 317"));
    assert_eq!(hooks::started(&s), 1);
}

/// The size estimated from a proposal (before any witness) is exactly the
/// shape of the PCZT built from it.
#[test]
fn the_proposal_shape_is_the_built_shape() {
    use crate::tx_size::Shape;
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, _) = store(dir.path());
    let mut db = LeanDb::new(&mut store, NET);
    let t = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";
    let to = addresses(&keys, 3);
    let requests = [
        recipients(&to[..1], 50_000),
        recipients(&to, 20_000),
        [recipients(&to[..2], 30_000), recipients(&[t.to_string()], 40_000)].concat(),
        recipients(&[t.to_string()], 40_000),
    ];
    for rs in requests {
        let req = crate::send::build_request(NET, &rs).unwrap();
        let p = crate::lean_db::propose_payout(&mut db, 0, req, crate::wallet::default_policy()).unwrap();
        let est = Shape::of_proposal(&p, &NET).unwrap();
        let pczt = crate::lean_db::lean_pczt(&mut db, crate::lean_db::LeanAccountId(0), &p, None).unwrap();
        assert_eq!(est, Shape::of(&pczt), "{} recipients", rs.len());
    }
    // Every note of the account to one address (consolidation, sweeps).
    let notes: Vec<LeanNoteRef> = db
        .store
        .notes
        .iter()
        .filter(|n| n.account == 0 && n.spent.is_none())
        .map(|n| LeanNoteRef { pool: n.pool as u8, position: n.position })
        .collect();
    let to = zcash_keys::address::Address::decode(&NET, &ua(&keys, 0)).unwrap();
    let p = crate::lean_db::propose_notes(&mut db, 0, &notes, &to).unwrap();
    let est = Shape::of_proposal(&p, &NET).unwrap();
    let pczt = crate::lean_db::lean_pczt(&mut db, crate::lean_db::LeanAccountId(0), &p, None).unwrap();
    assert_eq!(est, Shape::of(&pczt), "spending {} notes", notes.len());
}

/// No single note covers the request: selection takes the largest notes
/// first (the fewest), so a request the small notes cannot pay in one
/// transaction is paid from a few larger ones when there are any; the last
/// one is the smallest note that completes the sum.
#[test]
fn selection_prefers_the_fewest_largest_notes() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    add_notes(&mut store, &small_notes(), tip);
    hold_big(&mut store, tip);
    add_notes(&mut store, &[10 * ZEC; 30], tip);
    let req = crate::send::build_request(NET, &recipients(&addresses(&keys, 20), 5 * ZEC)).unwrap();
    let t = Instant::now();
    let p = crate::lean_db::propose_payout(&mut LeanDb::new(&mut store, NET), 0, req, crate::wallet::default_policy())
        .unwrap();
    println!("proposed over {} notes in {:?}", store.notes.len(), t.elapsed());
    let spent = p.steps().first().shielded_inputs().unwrap().notes();
    assert_eq!(spent.len(), 11, "100 ZEC and the fee from 11 notes");
    let values: Vec<u64> = spent.iter().map(|n| u64::from(n.note().value())).collect();
    assert_eq!(values.iter().filter(|v| **v == 10 * ZEC).count(), 10, "{values:?}");
    assert!(values[10] < ZEC / 10, "the fee from a small note, not an 11th large one: {values:?}");
    assert!(crate::tx_size::fits(&crate::tx_size::Shape::of_proposal(&p, &NET).unwrap()));
}

/// A payout of 20 recipients from small notes only: the planned transaction
/// would be too large, so the plan splits it until every transaction fits
/// (recipients in order, each in exactly one). A payment no transaction can
/// make from these notes is flagged, and the batch is refused before it is
/// stored.
#[test]
fn a_payout_from_small_notes_is_split_until_each_transaction_fits() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    add_notes(&mut store, &small_notes(), tip);
    hold_big(&mut store, tip);
    let entries: Vec<Value> =
        addresses(&keys, 20).iter().map(|a| json!({"address": a, "amount_zat": 5 * ZEC})).collect();
    let payees = parse_payees(NET, &entries).unwrap();
    let kinds: Vec<_> = payees.iter().map(|p| p.kind).collect();
    let first = crate::payout::split(&kinds, 250_000, 10_000).unwrap();
    assert_eq!(first, vec![0..20], "by recipients alone, one transaction");
    let t = Instant::now();
    let (txs, plans) = plan_split(&mut LeanDb::new(&mut store, NET), 0, &payees, &first, None);
    println!(
        "planned {} transactions in {:?}: {txs:?}, fees {:?}",
        txs.len(),
        t.elapsed(),
        plans.iter().map(|p| p.fee_zat).collect::<Vec<_>>()
    );
    assert!(txs.len() > 1);
    let covered: Vec<usize> = txs.iter().flat_map(Range::clone).collect();
    assert_eq!(covered, (0..20).collect::<Vec<_>>());
    assert!(plans.iter().all(|p| p.fundable && !p.too_large && p.error.is_none()), "{plans:?}");

    // 80 ZEC to one recipient needs more 1 ZEC notes than one transaction holds.
    let one = parse_payees(NET, &[json!({"address": ua(&keys, 0), "amount_zat": 80 * ZEC})]).unwrap();
    let (txs, plans) =
        plan_split(&mut LeanDb::new(&mut store, NET), 0, &one, &std::iter::once(0..1).collect::<Vec<_>>(), None);
    assert_eq!(txs, vec![0..1]);
    assert!(plans[0].too_large && !plans[0].fundable, "{plans:?}");
    assert!(plans[0].error.as_deref().unwrap().contains("byte limit"));
}

/// A payout transaction our node refused as larger than its mempool maximum
/// is planned again under a smaller limit: what fits in one transaction under
/// the configured limit is split when planned under the node's.
#[test]
fn a_payout_refused_for_size_by_the_node_is_split_under_a_smaller_limit() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    add_notes(&mut store, &small_notes(), tip);
    hold_big(&mut store, tip);
    let entries: Vec<Value> =
        addresses(&keys, 4).iter().map(|a| json!({"address": a, "amount_zat": ZEC / 2})).collect();
    let payees = parse_payees(NET, &entries).unwrap();
    let all: Vec<Range<usize>> = std::iter::once(0..4).collect();
    let (txs, _) = plan_split(&mut LeanDb::new(&mut store, NET), 0, &payees, &all, None);
    assert_eq!(txs, all, "one transaction under the configured limit");
    let (txs, plans) = plan_split(&mut LeanDb::new(&mut store, NET), 0, &payees, &all, Some(15_000));
    assert!(txs.len() > 1, "{txs:?}");
    assert_eq!(txs.iter().flat_map(Range::clone).collect::<Vec<_>>(), (0..4).collect::<Vec<_>>());
    assert!(plans.iter().all(|p| p.fundable && !p.too_large), "{plans:?}");
}

/// Consolidation on the payout wallet: each transaction merges the smallest
/// notes into one, within the fee cap and the size limit. Prints how long merging 31,488 notes
/// down to 300 would take.
#[test]
fn consolidation_at_scale() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    let values = small_notes();
    add_notes(&mut store, &values, tip);
    hold_big(&mut store, tip);
    let to =
        zcash_keys::address::Address::decode(&NET, &crate::mining::consolidation_ua(&keys[0], NET).unwrap()).unwrap();
    let views = |store: &Store| -> Vec<NoteView> {
        store
            .notes
            .iter()
            .filter(|n| n.account == 0 && n.spent.is_none())
            .map(|n| NoteView {
                id: LeanNoteRef { pool: n.pool as u8, position: n.position },
                value_zat: n.value_zat,
                coinbase: n.coinbase,
                spendable: true,
                held: n.pending.is_some(),
            })
            .collect()
    };
    let size_cap = crate::mining::max_note_inputs(250_000);
    for max_fee in [crate::mining::DEFAULT_CONSOLIDATE_MAX_FEE_ZAT, 1_000_000] {
        let by_fee = (max_fee / crate::payout::MARGINAL_FEE).saturating_sub(1) as usize;
        let max_inputs = by_fee.min(size_cap);
        let t = Instant::now();
        let picked = crate::mining::pick_consolidation(&views(&store), 300, (1, 0), max_inputs);
        let p = crate::lean_db::propose_notes(&mut LeanDb::new(&mut store, NET), 0, &picked, &to).unwrap();
        let took = t.elapsed();
        let shape = crate::tx_size::Shape::of_proposal(&p, &NET).unwrap();
        let fee = crate::lean_db::proposal_fee(&p);
        assert_eq!(picked.len(), max_inputs);
        assert!(crate::tx_size::fits(&shape), "{shape:?}");
        assert!(fee <= max_fee, "fee {fee} over {max_fee}");
        // The smallest notes worth more than their marginal fee.
        let mut free: Vec<u64> =
            views(&store).iter().filter(|v| !v.held && v.value_zat > 5_000).map(|v| v.value_zat).collect();
        free.sort_unstable();
        let mut spent: Vec<u64> =
            p.steps().first().shielded_inputs().unwrap().notes().iter().map(|n| u64::from(n.note().value())).collect();
        spent.sort_unstable();
        assert_eq!(spent, free[..max_inputs]);
        let per_tx = picked.len() - 1;
        let txs = (values.len() - 300).div_ceil(per_tx);
        println!(
            "consolidate_max_fee_zat {max_fee}: {} inputs per transaction ({} bytes, fee {fee} zat), picked and \
             proposed in {took:?}; 31,488 -> 300 notes takes {txs} transactions, {:.1} days at one per 10 min idle \
             interval, {:.1} ZEC in fees",
            picked.len(),
            shape.bytes(),
            txs as f64 * 600.0 / 86_400.0,
            (txs as u64 * fee) as f64 / ZEC as f64,
        );
    }
}
/// the send fails cleanly: nothing recorded, nothing held, the key retryable,
/// and a retry with the same key pays once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r17_three_changed_builds_fail_cleanly_and_the_key_is_retryable() {
    let dir = tempfile::tempdir().unwrap();
    let (store, keys, _) = store(dir.path());
    let s = wallet(dir.path(), store).await;
    let to = ua(&keys, 0);
    let ctx = Ctx { idempotency_key: Some("k-r17".into()), principal: None };
    let work = || Work::Pay {
        recipients: recipients(std::slice::from_ref(&to), 50_000),
        minconf: None,
        source: Source::Shielded,
    };
    let task = tokio::spawn({
        let (s, ctx, w) = (Arc::clone(&s), ctx.clone(), work());
        async move { crate::send_rpc::execute(&s, &ctx, "z_sendmany", &[], w).await }
    });
    let mut bumped = 0;
    while !task.is_finished() {
        if hooks::started(&s) > bumped && hooks::proving(&s) > 0 {
            lean(&s).lock().await.invalidate_trees();
            bumped += 1;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let e = task.await.unwrap().expect_err("fails after 3 changed builds");
    println!("bumped {bumped}, started {}: {}", hooks::started(&s), e.message);
    assert_eq!(hooks::started(&s), 3);
    assert!(e.message.contains("changed while"), "{}", e.message);
    assert!(s.store.lock().unwrap().unsettled(0).unwrap().is_empty(), "nothing recorded");
    {
        let l = lean(&s).lock().await;
        assert!(l.notes.iter().all(|n| n.pending.is_none()), "nothing held");
        assert!(l.utxos.iter().all(|u| u.pending.is_none()), "nothing held");
    }
    assert!(s.store.lock().unwrap().key_state("k-r17").unwrap().is_none(), "key released");
    let t1 = crate::send_rpc::execute(&s, &ctx, "z_sendmany", &[], work()).await.unwrap();
    let t2 = crate::send_rpc::execute(&s, &ctx, "z_sendmany", &[], work()).await.unwrap();
    assert_eq!(t1, t2, "same key, one payment");
    assert_eq!(s.store.lock().unwrap().unsettled(0).unwrap().len(), 1);
}

/// Review #17: walletcreatefundedpczt whose notes change under both proofs
/// fails with nothing held and nothing kept; one change then succeeds with
/// exactly its inputs held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r17_pczt_rebuild_holds_nothing_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, _) = store(dir.path());
    let fp =
        zip32::fingerprint::SeedFingerprint::from_seed(&Mnemonic::<English>::from_phrase(PHRASE).unwrap().to_seed(""))
            .unwrap();
    store.accounts[0].seed_fingerprint = Some(fp.to_bytes());
    let s = wallet(dir.path(), store).await;
    for (limit, expect_ok) in [(2usize, false), (1, true)] {
        let base = hooks::started(&s);
        let task = tokio::spawn({
            let s = Arc::clone(&s);
            let amounts = json!([{"address": ua(&keys, 0), "amount": 0.0005}]);
            async move { call(&s, "walletcreatefundedpczt", json!(["ANY_ORCHARD", amounts])).await.0 }
        });
        let mut bumped = 0;
        while !task.is_finished() {
            if bumped < limit && hooks::started(&s) > base + bumped && hooks::proving(&s) > 0 {
                lean(&s).lock().await.invalidate_trees();
                bumped += 1;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let v = task.await.unwrap();
        println!(
            "limit {limit}: started {} -> {}",
            hooks::started(&s) - base,
            v.to_string().chars().take(200).collect::<String>()
        );
        let l = lean(&s).lock().await;
        let held = l.notes.iter().filter(|n| n.pending.is_some()).count();
        if expect_ok {
            assert!(v["error"].is_null(), "{v}");
            assert!(held >= 1);
        } else {
            assert!(!v["error"].is_null(), "{v}");
            assert_eq!(held, 0, "nothing held after a failed PCZT build");
        }
    }
}

/// Send O under key `k`, then make it invalid as `invalidate_if_dead` does
/// (marked in the send log, its inputs released in the store). Returns its
/// txid and raw bytes.
async fn invalid_send(s: &Arc<AppState>, to: &str) -> (zcash_protocol::TxId, Vec<u8>) {
    let ctx = Ctx { idempotency_key: Some("k".into()), principal: None };
    let work = Work::Pay { recipients: recipients(&[to.to_string()], 50_000), minconf: None, source: Source::Shielded };
    let o = crate::send_rpc::execute(s, &ctx, "z_sendmany", &[], work).await.unwrap();
    assert!(s.store.lock().unwrap().mark_invalid(&o, "unknown Ironwood anchor").unwrap());
    let id = zcash_protocol::TxId::from_hex(&o).unwrap();
    lean(s).lock().await.drop_dead_send(*id.as_ref()).unwrap();
    let raw = s.store.lock().unwrap().send_raw(&o).unwrap().unwrap().0;
    (id, raw)
}

/// Replace O through the split build, running `during` once while the
/// replacement is being proved.
async fn replace_with<F, Fut>(
    s: &Arc<AppState>,
    to: &str,
    family: Vec<(zcash_protocol::TxId, Vec<u8>)>,
    during: F,
) -> Result<crate::send_rpc::Built, crate::rpc::RpcError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let request = crate::send::build_request(NET, &recipients(&[to.to_string()], 50_000)).unwrap();
    let job = Job::Pay { request, policy: crate::wallet::default_policy(), source: Source::Shielded };
    let old = family[0].0.to_string();
    let base = hooks::started(s);
    let task = tokio::spawn({
        let s = Arc::clone(s);
        async move {
            crate::send_rpc::build_and_record(
                &s,
                Some("k".into()),
                job,
                seed(),
                Path::new("/nonexistent").into(),
                Some(crate::wallet::default_policy().trusted().get()),
                Some((old, family)),
            )
            .await
        }
    });
    while hooks::started(s) == base || hooks::proving(s) == 0 {
        if task.is_finished() {
            return task.await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    during().await;
    task.await.unwrap()
}

/// The payment's transactions in the send log.
fn family_of(s: &AppState, txid: &str) -> Vec<(String, String)> {
    s.store.lock().unwrap().family(txid).unwrap().into_iter().map(|(t, st, _)| (t, st)).collect()
}

/// A replacement whose input is held again by the transaction it replaces
/// while it proves (O came back in the mempool) is not recorded: the rebuild
/// cannot spend O's inputs, so it conflicts with nothing and is refused
/// before proving again. Only O stays in the payment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_whose_inputs_come_back_is_never_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    let to = ua(&keys, 0);
    let picked = first_pick(&mut store, &to, 50_000);
    let s = wallet(dir.path(), store).await;
    let (o, raw) = invalid_send(&s, &to).await;
    let started = hooks::started(&s);
    let Err(e) = replace_with(&s, &to, vec![(o, raw)], || async {
        // O seen again: its inputs are held by it (expiry ahead).
        let mut l = lean(&s).lock().await;
        let i = l.notes.iter().position(|n| n.position == picked).unwrap();
        l.set_note_pending(i, Some((*o.as_ref(), tip + 40)));
    })
    .await
    else {
        panic!("refused")
    };
    assert!(e.message.contains("does not spend an input of every transaction"), "{}", e.message);
    assert_eq!(hooks::started(&s) - started, 1, "the rebuild was refused before proving");
    assert_eq!(family_of(&s, &o.to_string()), vec![(o.to_string(), "invalid".to_string())]);
}

/// A replacement whose payment is revived while it proves (O can be mined
/// again) is refused at record time; nothing is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_whose_original_is_revived_while_proving_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (store, keys, _) = store(dir.path());
    let s = wallet(dir.path(), store).await;
    let to = ua(&keys, 0);
    let (o, raw) = invalid_send(&s, &to).await;
    let Err(e) = replace_with(&s, &to, vec![(o, raw.clone())], || async {
        assert!(s.store.lock().unwrap().revive(&o.to_string()).unwrap());
    })
    .await
    else {
        panic!("refused")
    };
    assert!(e.message.contains("not invalid"), "{}", e.message);
    assert_eq!(family_of(&s, &o.to_string()), vec![(o.to_string(), "pending".to_string())]);
}

/// A replacement whose wallet changed while it proved (a reorganization) is
/// built again from the new state and recorded once, as O's replacement,
/// spending O's input.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_rebuilt_after_a_change_is_recorded_once() {
    let dir = tempfile::tempdir().unwrap();
    let (store, keys, _) = store(dir.path());
    let s = wallet(dir.path(), store).await;
    let to = ua(&keys, 0);
    let (o, raw) = invalid_send(&s, &to).await;
    let started = hooks::started(&s);
    let built = replace_with(&s, &to, vec![(o, raw.clone())], || async {
        lean(&s).lock().await.invalidate_trees();
    })
    .await
    .unwrap();
    assert_eq!(hooks::started(&s) - started, 2, "proved again after the change");
    let fam = family_of(&s, &o.to_string());
    assert_eq!(fam.len(), 2, "{fam:?}");
    assert_eq!(fam[1].0, built.txid);
    let branch = zcash_protocol::consensus::BranchId::for_height(
        &NET,
        zcash_protocol::consensus::BlockHeight::from_u32(4_707_201),
    );
    let a = crate::send::spent_inputs(&raw, branch).unwrap();
    let b = crate::send::spent_inputs(&built.raw, branch).unwrap();
    assert!(crate::send::shares_an_input_with_each(&[a], &b), "the replacement conflicts with O");
    assert_eq!(s.store.lock().unwrap().status(&built.txid).unwrap().unwrap().replaced_by, None);
    assert_eq!(
        s.store.lock().unwrap().status(&o.to_string()).unwrap().unwrap().replaced_by.as_deref(),
        Some(built.txid.as_str())
    );
}

/// A TEX payment through the RPC path: both transactions prepared under the
/// lock, proved without it, then recorded and committed in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tex_payment_goes_through_the_unlocked_build() {
    use zcash_transparent::address::TransparentAddress;
    use zcash_transparent::keys::{IncomingViewingKey as _, NonHardenedChildIndex};
    let dir = tempfile::tempdir().unwrap();
    let (store, keys, _) = store(dir.path());
    let s = wallet(dir.path(), store).await;
    let TransparentAddress::PublicKeyHash(hash) =
        keys[1].p2pkh().unwrap().derive_external_ivk().unwrap().derive_address(NonHardenedChildIndex::ZERO).unwrap()
    else {
        panic!("P2PKH expected")
    };
    let tex = zcash_keys::address::Address::Tex(hash).encode(&NET);
    let txid = send(&s, &tex, 50_000).await.unwrap();
    assert_eq!(hooks::started(&s), 1, "one build proves both transactions");
    let sends = s.store.lock().unwrap().unsettled(0).unwrap();
    assert_eq!(sends.len(), 2, "the hop and the payment are recorded");
    assert!(sends.iter().any(|u| u.txid == txid));
}

/// `sendpczt` for a PCZT whose note was spent elsewhere since it was created:
/// refused, nothing recorded or committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sendpczt_whose_note_was_taken_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    let fp =
        zip32::fingerprint::SeedFingerprint::from_seed(&Mnemonic::<English>::from_phrase(PHRASE).unwrap().to_seed(""))
            .unwrap();
    store.accounts[0].seed_fingerprint = Some(fp.to_bytes());
    let picked = first_pick(&mut store, &ua(&keys, 0), 50_000);
    let s = wallet(dir.path(), store).await;
    let amounts = json!([{"address": ua(&keys, 0), "amount": 0.0005}]);
    let (v, _) = call(&s, "walletcreatefundedpczt", json!(["ANY_ORCHARD", amounts])).await;
    let text = v["result"]["pczt"].as_str().unwrap_or_else(|| panic!("{v}"));
    let (signed, _) =
        crate::offline::sign(crate::pczt_wallet::decode(text).unwrap(), &NET, &seed(), zip32::AccountId::ZERO).unwrap();
    let signed = crate::pczt_wallet::encode(signed).unwrap();
    {
        // Spent by another copy of the wallet, mined.
        let mut l = lean(&s).lock().await;
        let i = l.notes.iter().position(|n| n.position == picked).unwrap();
        l.notes[i].spent = Some((tip, [5; 32]));
    }
    let (v, _) = call(&s, "sendpczt", json!([signed])).await;
    assert!(v["error"]["message"].as_str().unwrap_or_default().contains("changed while"), "{v}");
    assert!(s.store.lock().unwrap().unsettled(0).unwrap().is_empty(), "nothing recorded");
    // The PCZT's proof, then three attempts to finalize and record the signed one.
    assert_eq!(hooks::started(&s), 1 + 3);
}

/// `sendpczt` while a rescan is catching up (`warmup_until` above the
/// scanned height): refused with -28 "Loading wallet" like every other send,
/// nothing recorded, and the PCZT stays open to send once caught up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sendpczt_during_a_rescan_catch_up_is_refused_with_loading_wallet() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    let fp =
        zip32::fingerprint::SeedFingerprint::from_seed(&Mnemonic::<English>::from_phrase(PHRASE).unwrap().to_seed(""))
            .unwrap();
    store.accounts[0].seed_fingerprint = Some(fp.to_bytes());
    let s = wallet(dir.path(), store).await;
    let amounts = json!([{"address": ua(&keys, 0), "amount": 0.0005}]);
    let (v, _) = call(&s, "walletcreatefundedpczt", json!(["ANY_ORCHARD", amounts])).await;
    let text = v["result"]["pczt"].as_str().unwrap_or_else(|| panic!("{v}"));
    let txid = v["result"]["txid"].as_str().unwrap().to_string();
    let (signed, _) =
        crate::offline::sign(crate::pczt_wallet::decode(text).unwrap(), &NET, &seed(), zip32::AccountId::ZERO).unwrap();
    let signed = crate::pczt_wallet::encode(signed).unwrap();
    lean(&s)
        .lock()
        .await
        .conn
        .execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('warmup_until', ?1)", [tip + 50])
        .unwrap();
    let (v, _) = call(&s, "sendpczt", json!([signed.clone()])).await;
    assert_eq!(v["error"]["code"], json!(crate::rpc::code::IN_WARMUP), "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("Loading wallet"), "{v}");
    assert!(s.store.lock().unwrap().unsettled(0).unwrap().is_empty(), "nothing recorded");
    let (l, _) = call(&s, "listpczts", json!([])).await;
    assert_eq!(l["result"][0]["txid"], json!(txid));
    assert_eq!(l["result"][0]["state"], json!("open"), "{l}");
    // Caught up: the same PCZT goes out.
    lean(&s).lock().await.conn.execute("DELETE FROM meta WHERE key = 'warmup_until'", []).unwrap();
    let (v, _) = call(&s, "sendpczt", json!([signed])).await;
    assert_eq!(v["result"], json!(txid), "{v}");
}

/// A payout transaction planned when the wallet had larger notes, built after
/// it fragmented: too large now, it is split again durably (parts under
/// derived keys `<key>/0`, `<key>/1`…, every recipient in exactly one), and a
/// second run keeps that split: the keys are stable across retries and
/// restarts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_payout_transaction_too_large_now_is_split_again_once() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    add_notes(&mut store, &small_notes(), tip);
    hold_big(&mut store, tip);
    let s = wallet(dir.path(), store).await;
    let entries: Vec<Value> =
        addresses(&keys, 20).iter().map(|a| json!({"address": a, "amount_zat": 5 * ZEC})).collect();
    let payees = parse_payees(NET, &entries).unwrap();
    // Planned as one transaction (as if from a 100 ZEC note).
    let id = match crate::mining::db(&s, |d| d.create("pk", "h", None, &payees, &[(0..20, 30_000)])).unwrap() {
        crate::payout::Created::New(id) => id,
        _ => panic!("new batch"),
    };
    let snapshot = |s: &AppState| {
        let txs = crate::mining::db(s, |d| d.txs(&id)).unwrap();
        let rec = crate::mining::db(s, |d| d.recipients(&id)).unwrap();
        (txs, rec)
    };
    let _ = crate::mining_rpc::run_batch(&s, &id).await;
    let (txs, rec) = snapshot(&s);
    assert_eq!(txs[0].state, "split", "{txs:?}");
    let parts: Vec<_> = txs.iter().filter(|t| t.state == "pending").collect();
    assert!(parts.len() >= 2, "{txs:?}");
    let parent = crate::payout::send_key(&id, 0);
    for (m, t) in parts.iter().enumerate() {
        assert_eq!(t.send_key, format!("{parent}/{m}"));
    }
    // Every recipient exactly once, in one of the parts, none left on the split one.
    assert_eq!(rec.iter().map(|r| r.index).collect::<Vec<_>>(), (0..20).collect::<Vec<_>>());
    assert!(rec.iter().all(|r| parts.iter().any(|t| t.seq == r.seq)));
    // Nothing was ever recorded under the split transaction's key.
    assert!(s.store.lock().unwrap().key_state(&parent).unwrap().is_none());
    // The parts cannot be built here (these notes have no witnesses); a second
    // run keeps the split as stored.
    let _ = crate::mining_rpc::run_batch(&s, &id).await;
    let (again, rec2) = snapshot(&s);
    assert_eq!(
        again.iter().map(|t| (&t.seq, &t.send_key, &t.state)).collect::<Vec<_>>(),
        txs.iter().map(|t| (&t.seq, &t.send_key, &t.state)).collect::<Vec<_>>()
    );
    assert_eq!(rec2.iter().map(|r| r.seq).collect::<Vec<_>>(), rec.iter().map(|r| r.seq).collect::<Vec<_>>());
    // Counted as its parts: "transaction 1 of N" with N the parts.
    let next = {
        let store = s.store.lock().unwrap();
        crate::mining::db(&s, |d| crate::payout::next_to_build(d, &store, &id)).unwrap().unwrap()
    };
    assert_eq!((next.number, next.total), (1, parts.len()));
    let status = crate::mining_rpc::batch_status(&s, &id).await.unwrap();
    assert_eq!(status["transactions"], json!(parts.len()), "{status}");
    assert_eq!(status["state"], "pending");
}

/// A stored payout transaction too large now, whose split would bring the
/// batch's planned fees over its max_fee_zat, is not split: the batch is
/// blocked with the reason (no longer retried), not left failing a fee check
/// on every attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resplit_over_the_fee_budget_blocks_the_batch() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    add_notes(&mut store, &small_notes(), tip);
    hold_big(&mut store, tip);
    let s = wallet(dir.path(), store).await;
    let entries: Vec<Value> =
        addresses(&keys, 20).iter().map(|a| json!({"address": a, "amount_zat": 5 * ZEC})).collect();
    let payees = parse_payees(NET, &entries).unwrap();
    let id = match crate::mining::db(&s, |d| d.create("pk", "h", Some(150_000), &payees, &[(0..20, 110_000)])).unwrap()
    {
        crate::payout::Created::New(id) => id,
        _ => panic!("new batch"),
    };
    let _ = crate::mining_rpc::run_batch(&s, &id).await;
    let b = crate::mining::db(&s, |d| d.batch(&id)).unwrap().unwrap();
    let why = b.blocked.expect("blocked");
    assert!(why.contains("over max_fee_zat 150000"), "{why}");
    let txs = crate::mining::db(&s, |d| d.txs(&id)).unwrap();
    assert_eq!(txs.iter().map(|t| t.state.as_str()).collect::<Vec<_>>(), ["pending"], "not split");
    assert!(crate::mining::db(&s, |d| d.unfinished()).unwrap().is_empty(), "no longer retried");
    let status = crate::mining_rpc::batch_status(&s, &id).await.unwrap();
    assert_eq!(status["state"], "blocked", "{status}");
    let e = crate::mining_rpc::run_batch(&s, &id).await.err().unwrap();
    assert!(e.message.contains("blocked"), "{}", e.message);
    // Cancelling what was not sent ends it.
    let (v, _) = call(&s, "zipherd_cancelpayout", json!([id])).await;
    assert_eq!(v["result"]["state"], "complete", "{v}");
}

/// A replacement takes one input of each transaction it replaces, then the
/// largest notes: replacing a send of many small notes stays buildable.
#[test]
fn a_replacement_takes_one_input_of_each_replaced_send_then_the_largest_notes() {
    use crate::lean_db::cover_first;
    assert!(cover_first(&[0, 0]).is_empty());
    // A spends notes 0 and 1, B spends 1 and 2: note 1 covers both.
    assert_eq!(cover_first(&[0b01, 0b11, 0b10]), vec![1]);
    // No shared note: one of each, the earlier (larger) on a tie.
    assert_eq!(cover_first(&[0b01, 0b01, 0b10]), vec![0, 2]);

    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    let first = store.notes.len();
    add_notes(&mut store, &[ZEC / 10; 200], tip);
    hold_big(&mut store, tip);
    add_notes(&mut store, &[10 * ZEC; 30], tip);
    // The replaced send spent the 200 small notes.
    let small: Vec<Vec<u8>> =
        store.notes[first..first + 200].iter().map(|n| [&[n.pool as u8][..], &n.nf[..]].concat()).collect();
    store.prefer_spends = small.iter().map(|k| (k.clone(), 1usize)).collect();
    let req = crate::send::build_request(NET, &recipients(&addresses(&keys, 20), 5 * ZEC)).unwrap();
    let p = crate::lean_db::propose_payout(&mut LeanDb::new(&mut store, NET), 0, req, crate::wallet::default_policy())
        .unwrap();
    assert!(crate::tx_size::fits(&crate::tx_size::Shape::of_proposal(&p, &NET).unwrap()));
    let spent: Vec<u64> =
        p.steps().first().shielded_inputs().unwrap().notes().iter().map(|n| u64::from(n.note().value())).collect();
    assert_eq!(spent.iter().filter(|v| **v == ZEC / 10).count(), 1, "one input of the replaced send: {spent:?}");
    assert!(spent.len() <= 12, "{spent:?}");
}

/// The notes and fee of a payout proposal for `to`, each paid `zat`.
fn propose_to(db: &mut LeanDb<'_>, to: &[String], zat: u64) -> (Vec<(LeanNoteRef, u64)>, u64) {
    let req = crate::send::build_request(NET, &recipients(to, zat)).unwrap();
    let p = crate::lean_db::propose_payout(db, 0, req, crate::wallet::default_policy()).unwrap();
    assert!(crate::tx_size::fits(&crate::tx_size::Shape::of_proposal(&p, &NET).unwrap()));
    let notes = p
        .steps()
        .first()
        .shielded_inputs()
        .unwrap()
        .notes()
        .iter()
        .map(|n| (*n.internal_note_id(), u64::from(n.note().value())))
        .collect();
    (notes, crate::lean_db::proposal_fee(&p))
}

/// The reported case: ten 0.01 payments from a wallet of ~31,000 small notes
/// and two very large ones spend one small note (the smallest that covers
/// the payments and the fee), not a large one, so the large notes stay
/// spendable. A held note is never chosen; once its hold expires it is
/// chosen again.
#[test]
fn a_tiny_payment_spends_a_small_note_and_never_a_held_one() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    add_notes(&mut store, &small_notes(), tip);
    add_notes(&mut store, &[3_600 * ZEC, 3_597 * ZEC], tip);
    let to = addresses(&keys, 10);
    let mut db = LeanDb::new(&mut store, NET);
    let (notes, fee) = propose_to(&mut db, &to, ZEC / 100);
    assert_eq!(notes.len(), 1, "{notes:?}");
    let (picked, value) = notes[0];
    // ZIP 317: 11 Orchard-family actions (10 payments and the change).
    assert_eq!(fee, 11 * 5_000);
    let need = ZEC / 10 + fee;
    assert!(value >= need && value < ZEC, "{value}");
    let free = |db: &LeanDb<'_>, v: u64| {
        db.store.spendable(tip + 1).any(|n| n.account == 0 && n.value_zat >= need && n.value_zat < v)
    };
    assert!(!free(&db, value), "no smaller note covers it");

    // Held by an unmined send (or a PCZT): never chosen, and no other held
    // note either; the next smallest is.
    let at = |db: &LeanDb<'_>, r: LeanNoteRef| {
        db.store.notes.iter().position(|n| n.pool as u8 == r.pool && n.position == r.position).unwrap()
    };
    let i = at(&db, picked);
    db.store.set_note_pending(i, Some(([7; 32], tip + 1_000)));
    let (again, _) = propose_to(&mut db, &to, ZEC / 100);
    assert_eq!(again.len(), 1);
    assert_ne!(again[0].0, picked, "a held note is not selected");
    assert!(again[0].1 >= value && again[0].1 < ZEC, "{again:?}");
    let j = at(&db, again[0].0);
    assert!(db.store.notes[j].pending.is_none());
    // Its hold expired (the transaction can no longer be mined): free again.
    db.store.set_note_pending(i, Some(([7; 32], tip)));
    let (freed, _) = propose_to(&mut db, &to, ZEC / 100);
    assert_eq!(freed[0].0, picked, "an expired hold releases the note");
}

/// A payout batch planned as several transactions (as `zipherd_payout` and
/// its dry run plan it): each transaction takes one small note of its own,
/// none takes a large note, and every plan is fundable and fits.
#[test]
fn payout_batches_spend_small_notes_of_their_own() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, tip) = store(dir.path());
    add_notes(&mut store, &small_notes()[..8_000], tip);
    add_notes(&mut store, &[3_600 * ZEC], tip);
    let entries: Vec<Value> =
        addresses(&keys, 30).iter().map(|a| json!({"address": a, "amount_zat": ZEC / 100})).collect();
    let payees = parse_payees(NET, &entries).unwrap();
    let ranges = vec![0..10, 10..20, 20..30];
    let mut db = LeanDb::new(&mut store, NET);
    let (txs, plans) = plan_split(&mut db, 0, &payees, &ranges, None);
    assert_eq!(txs, ranges);
    assert!(plans.iter().all(|p| p.fundable && !p.too_large && p.error.is_none()), "{plans:?}");
    let mut seen = std::collections::HashSet::new();
    for r in &ranges {
        let to: Vec<String> = payees[r.clone()].iter().map(|p| p.address.clone()).collect();
        let (notes, _) = propose_to(&mut db, &to, ZEC / 100);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].1 < ZEC, "a small note: {notes:?}");
        assert!(seen.insert(notes[0].0), "each transaction its own note");
        db.exclude.insert(notes[0].0);
    }
}

/// `walletcreatefundedpczt` with `{"dryrun": true}` reports the inputs, fee
/// and size without proving, holding or keeping anything. A real call holds
/// its inputs, and the wallet says so: `getbalances` `held.pczt`,
/// `zipherd_notesummary` `held_by.pczt`, and `z_listunspent` with
/// `includeHeld`. Abandoning it releases them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pczt_dry_run_holds_nothing_and_a_real_one_shows_as_held() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys, _) = store(dir.path());
    let fp =
        zip32::fingerprint::SeedFingerprint::from_seed(&Mnemonic::<English>::from_phrase(PHRASE).unwrap().to_seed(""))
            .unwrap();
    store.accounts[0].seed_fingerprint = Some(fp.to_bytes());
    let s = wallet(dir.path(), store).await;
    let amounts = json!([{"address": ua(&keys, 0), "amount": 0.0005}]);
    let (before, _) = call(&s, "getbalances", json!([])).await;
    assert_eq!(before["result"]["held"]["total"], json!(0.0), "{before}");

    let (v, _) =
        call(&s, "walletcreatefundedpczt", json!(["ANY_ORCHARD", amounts, null, null, null, {"dryrun": true}])).await;
    let r = &v["result"];
    assert_eq!(r["dryrun"], json!(true), "{v}");
    assert!(r.get("pczt").is_none() && r.get("txid").is_none(), "{v}");
    assert!(r["fee"].as_f64().unwrap() > 0.0 && r["size_estimate"].as_u64().unwrap() > 0, "{v}");
    let inputs = r["inputs"].as_array().unwrap();
    assert!(!inputs.is_empty(), "{v}");
    assert_eq!(hooks::started(&s), 0, "nothing proved");
    assert!(lean(&s).lock().await.notes.iter().all(|n| n.pending.is_none()), "nothing held");
    let (l, _) = call(&s, "listpczts", json!([])).await;
    assert_eq!(l["result"], json!([]), "nothing kept");
    let (after, _) = call(&s, "getbalances", json!([])).await;
    assert_eq!(after["result"], before["result"]);
    let (e, _) =
        call(&s, "walletcreatefundedpczt", json!(["ANY_ORCHARD", amounts, null, null, null, {"dry": true}])).await;
    assert!(e["error"]["message"].as_str().unwrap().contains("unknown option"), "{e}");

    // The real call: what the dry run reported is now held.
    let (v, _) = call(&s, "walletcreatefundedpczt", json!(["ANY_ORCHARD", amounts])).await;
    let txid = v["result"]["txid"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    assert_eq!(v["result"]["inputs"], r["inputs"], "the same selection");
    let input: f64 = inputs.iter().map(|i| i["amount"].as_f64().unwrap()).sum();
    let (b, _) = call(&s, "getbalances", json!([])).await;
    let held = &b["result"]["held"];
    assert_eq!(held["pczt"].as_f64().unwrap(), input, "{b}");
    assert_eq!(held["total"], held["pczt"]);
    assert_eq!((held["unmined_sends"].as_f64(), held["mempool"].as_f64()), (Some(0.0), Some(0.0)));
    let trusted = |v: &Value| v["result"]["mine"]["trusted"].as_f64().unwrap();
    assert!((trusted(&before) - trusted(&b) - input).abs() < 1e-9, "{before} {b}");
    let (sum, _) = call(&s, "zipherd_notesummary", json!([])).await;
    assert_eq!(sum["result"]["held_by"]["pczt"]["amount"].as_f64().unwrap(), input, "{sum}");
    let (u, _) = call(&s, "z_listunspent", json!([0, 9_999_999, true, null, null, true])).await;
    let rows: Vec<&Value> = u["result"].as_array().unwrap().iter().filter(|n| n["held"] == json!(true)).collect();
    assert_eq!(rows.len(), inputs.len(), "{u}");
    assert!(rows.iter().all(|n| n["heldBy"] == "pczt" && n["heldTxid"] == json!(txid) && n["spendable"] == false));
    // An empty address list means every address, as in zcashd.
    let (e, _) = call(&s, "z_listunspent", json!([0, 9_999_999, true, [], null, true])).await;
    assert_eq!(e["result"], u["result"], "{e}");
    let (u, _) = call(&s, "z_listunspent", json!([0, 9_999_999, true])).await;
    let listed = u["result"].as_array().unwrap();
    assert!(!listed.is_empty() && listed.iter().all(|n| n.get("held").is_none()), "left out by default: {u}");

    // `getpczt` hands the signer's copy out again (a watch-only sweep's
    // PCZT is created without a reply to carry it), as created.
    let (g, _) = call(&s, "getpczt", json!([txid])).await;
    assert_eq!(g["result"]["pczt"], v["result"]["pczt"], "{g}");
    for k in ["txid", "fee", "expiry_height", "inputs", "outputs"] {
        assert_eq!(g["result"][k], v["result"][k], "{k}: {g}");
    }
    let (e, _) = call(&s, "getpczt", json!(["00".repeat(32)])).await;
    assert!(e["error"]["message"].as_str().unwrap().contains("no PCZT"), "{e}");

    let (a, _) = call(&s, "abandonpczt", json!([txid])).await;
    assert!(a["result"]["released"].as_u64().unwrap() >= 1, "{a}");
    let (b, _) = call(&s, "getbalances", json!([])).await;
    assert_eq!(b["result"], before["result"], "released");
    // Nothing left to sign.
    let (e, _) = call(&s, "getpczt", json!([txid])).await;
    assert!(e["error"]["message"].as_str().unwrap().contains("abandoned"), "{e}");
}
