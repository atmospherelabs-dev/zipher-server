//! External post-quantum signer, end to end on loopback: a payment from a
//! watch-only external key, signed by the reference signer over HTTP, against
//! the same payment from the same key derived from the seed. Test networks
//! only, nothing leaves the machine.

use std::sync::Arc;

use secrecy::SecretVec;
use zakura_pq_keys::PqProfile;
use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkType};
use zcash_protocol::value::Zatoshis;

use crate::lean::{AccountRow, Store};
use crate::lean_pq::{self, PqSource};
use crate::net::Network;
use crate::node_rpc::Utxo;
use crate::pq_signer::{self, ExternalSigner, ExternalSignerConfig, PqSigner, SeedSigner, SignJob};
use crate::pq_signer_ref::{Quorum, RefSigner};

/// A Testnet NU8 height these tests pin (as a node would report it after a
/// test network reset; past the fixture blocks other tests read); every test
/// here builds above it.
const NU8: u32 = 4_714_777;
const TIP: u32 = NU8 + 1_000;
const NET: Network = Network::TestNetwork;

fn nu8() {
    crate::net::set_nu8_height(NU8);
}

/// A throwaway test seed (never a real wallet's).
fn seed() -> SecretVec<u8> {
    SecretVec::new(vec![0x5a; 32])
}

fn ufvk_text(seed: &SecretVec<u8>) -> String {
    use crate::wallet::UfvkText;
    use secrecy::ExposeSecret;
    let usk =
        zcash_keys::keys::UnifiedSpendingKey::from_seed(&NET, seed.expose_secret(), zip32::AccountId::ZERO).unwrap();
    usk.to_unified_full_viewing_key().text(&NET).unwrap()
}

/// A store at `TIP` with account 0: from the seed, or watch-only.
fn store(dir: &tempfile::TempDir, name: &str, seeded: bool) -> Store {
    let mut s = Store::open(&dir.path().join(name)).unwrap();
    s.chain_tip = Some(TIP);
    s.add_account(AccountRow {
        id: 0,
        name: None,
        ufvk: ufvk_text(&seed()),
        birthday: TIP - 100,
        seed_fingerprint: None,
        zip32_index: seeded.then_some(0),
    })
    .unwrap();
    s
}

fn taddr(sk: &secp256k1::SecretKey) -> (zcash_transparent::address::TransparentAddress, String) {
    use zcash_address::{ToAddress, ZcashAddress};
    let t = zcash_transparent::address::TransparentAddress::from_pubkey(&secp256k1::PublicKey::from_secret_key(sk));
    let zcash_transparent::address::TransparentAddress::PublicKeyHash(h) = t else { unreachable!() };
    (t, ZcashAddress::from_transparent_p2pkh(NetworkType::Test, h).encode())
}

/// A mined transaction paying `value` to the Bonsai address `to` from a
/// legacy coin, as the libraries build it: (raw, txid, consensus index of the
/// Bonsai output).
fn funding(to: &str, commitment: &[u8; 32], value: u64) -> (Vec<u8>, [u8; 32], u32) {
    use zcash_client_backend::pq_transparent::payment::{Change, Destination, PaymentAmount, SelectedCoin, propose};
    use zcash_primitives::transaction::{Authorized, TransactionData, TxVersion, fees::zip317::FeeRule};
    use zcash_transparent::bundle::{Bundle, OutPoint, TxOut};
    let sk = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let (legacy, _) = taddr(&sk);
    let coin = TxOut::new(Zatoshis::from_u64(1_000_000_000).unwrap(), legacy.script().into());
    let seed_tx = TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        0.into(),
        Some(Bundle { vin: vec![], vout: vec![coin.clone()], authorization: zcash_transparent::bundle::Authorized }),
        None,
        None,
        None,
    )
    .freeze()
    .unwrap();
    let target = BlockHeight::from_u32(TIP - 40);
    let quoted = propose(
        &NET,
        target,
        &[SelectedCoin::Legacy {
            outpoint: OutPoint::new(*seed_tx.txid().as_ref(), 0),
            coin,
            public_key: secp256k1::PublicKey::from_secret_key(&sk),
        }],
        &Destination::from_payment_address(&NET, target, to).unwrap().unwrap(),
        PaymentAmount::Exact(Zatoshis::from_u64(value).unwrap()),
        Some(&Change::Legacy { network: NetworkType::Test, address: legacy }),
        &FeeRule::standard(),
    )
    .unwrap();
    let mut pczt = quoted.pczt;
    pczt.finalize_io().unwrap();
    let funding = [seed_tx];
    pczt.sign_legacy_batch([(0, &sk)], &funding).unwrap();
    let tx = pczt.finalize().unwrap().extract(&funding).unwrap();
    let legacy_outputs = tx.transparent_bundle().map_or(0, |b| b.vout.len());
    let pq_index = tx.pq_parts().unwrap().outputs().iter().position(|o| o.commitment() == commitment).unwrap();
    let mut raw = vec![];
    tx.write(&mut raw).unwrap();
    (raw, *tx.txid().as_ref(), (legacy_outputs + pq_index) as u32)
}

fn fund(s: &mut Store, address: &str, txid: [u8; 32], index: u32, value: u64) {
    let coin = Utxo { address: address.into(), txid, index, script: vec![], value_zat: value, height: TIP - 30 };
    s.replace_pq_utxos(&[coin]).unwrap();
}

/// The reference signer (account 0, key 0, regular profile) on a loopback port.
async fn reference(quorum: Option<Quorum>) -> (Arc<RefSigner>, String) {
    let signer =
        Arc::new(RefSigner::new(NetworkType::Test, seed(), "vault-1", 0, PqProfile::Regular, 0, quorum, None).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(crate::pq_signer_ref::serve(Arc::clone(&signer), listener));
    (signer, url)
}

fn external(url: &str, timeout: Option<u64>) -> ExternalSigner {
    let cfg = ExternalSignerConfig::from_file(Some(url), None, None, timeout).unwrap().unwrap();
    ExternalSigner::new(cfg, None).unwrap()
}

const PAY: u64 = 30_000_000;
const FUNDS: u64 = 200_000_000;

fn recipient() -> String {
    taddr(&secp256k1::SecretKey::from_secret_bytes([9; 32]).unwrap()).1
}

/// The external-key side: a watch-only store with the signer's key imported
/// and funded. Returns the store, the key's index and the funding.
fn external_wallet(dir: &tempfile::TempDir, signer: &RefSigner) -> (Store, u32, Vec<u8>) {
    let mut s = store(dir, "external.sqlite", false);
    let key = lean_pq::import_external_key(&mut s, NET, 0, signer.public_key(), "vault-1", Some(TIP - 50)).unwrap();
    assert_eq!(key.address, signer.address(), "the wallet and the signer agree on the address");
    assert_eq!(&key.commitment, signer.commitment());
    let (raw, txid, index) = funding(&key.address, &key.commitment, FUNDS);
    fund(&mut s, &key.address, txid, index, FUNDS);
    (s, key.index, raw)
}

fn prepare_external(s: &mut Store, key: u32, raw: &[u8]) -> lean_pq::Prepared {
    let source = PqSource::External { key };
    let coins = lean_pq::select(s, &NET, 0, source, 1, Some(PAY)).unwrap();
    lean_pq::prepare(s, NET, None, 0, source, &coins, &[raw.to_vec()], &recipient(), Zatoshis::from_u64(PAY).ok())
        .unwrap()
}

/// zipherd's send lifecycle store (what `zipherd_sendstatus` reads).
fn sends(dir: &tempfile::TempDir, name: &str) -> std::sync::Mutex<crate::store::Store> {
    std::sync::Mutex::new(crate::store::Store::open(&dir.path().join(name)).unwrap())
}

fn nothing_recorded(s: &Store) {
    let sent: u32 = s.conn.query_row("SELECT COUNT(*) FROM sent_txs", [], |r| r.get(0)).unwrap();
    assert_eq!(sent, 0, "nothing recorded, so nothing is broadcast");
    assert!(s.pq_utxos.iter().all(|u| u.pending.is_none()), "no coin held");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_externally_signed_spend_is_the_seed_signed_spend() {
    nu8();
    let dir = tempfile::tempdir().unwrap();
    let (signer, url) = reference(None).await;

    // Seed side: the wallet's own key 0 (regular profile), from the seed.
    let mut a = store(&dir, "seed.sqlite", true);
    a.fix_pq_profile(0, PqProfile::Regular).unwrap();
    let addr = lean_pq::new_address(&mut a, NET, &seed(), 0).unwrap();
    assert_eq!(addr, signer.address(), "the reference signer holds the wallet's seed key 0");
    let seed_key = a.pq_key_by_address(&addr).unwrap().clone();
    assert_eq!(seed_key.signer(), "seed");

    // External side: the same public key, watch-only, no seed.
    let (mut b, key, raw) = external_wallet(&dir, &signer);
    let ext_key = b.pq_keys.iter().find(|k| k.index == key).unwrap().clone();
    assert_eq!(ext_key.signer(), "external");
    assert_eq!(ext_key.external.as_deref(), Some("vault-1"));
    assert!(ext_key.index >= lean_pq::EXTERNAL_BASE);
    // Tracked like a seed key: the coin counts in the balance once deep enough.
    assert_eq!(b.pq_balance(0, TIP + 1), (FUNDS, 0));
    assert_eq!(b.pq_key_balance(0, Some(key), TIP + 1), (FUNDS, 0));
    assert!(b.pq_keys.iter().find(|k| k.index == key).unwrap().used, "a coin marks it used");
    // An external key takes no part in seed hand-out or the profile.
    assert_eq!(b.pq_profile(0).unwrap(), lean_pq::default_profile());
    // Seed coins and external coins are never mixed.
    assert!(lean_pq::select(&b, &NET, 0, PqSource::Bonsai, 1, Some(PAY)).is_err());

    let (seed_raw, seed_txid, seed_index) = funding(&addr, &seed_key.commitment, FUNDS);
    assert_eq!(seed_raw, raw, "the same payment funds the same receiver");
    fund(&mut a, &addr, seed_txid, seed_index, FUNDS);

    // Seed-signed payment.
    let coins = lean_pq::select(&a, &NET, 0, PqSource::Bonsai, 1, Some(PAY)).unwrap();
    let to = recipient();
    let pa = lean_pq::prepare(
        &mut a,
        NET,
        Some(&seed()),
        0,
        PqSource::Bonsai,
        &coins,
        &[seed_raw],
        &to,
        Zatoshis::from_u64(PAY).ok(),
    )
    .unwrap();
    let job_a: SignJob = pa.job.clone();
    let seed_value = seed();
    let seed_signer = SeedSigner {
        seed: &seed_value,
        network: NET,
        target: BlockHeight::from_u32(pa.target),
        origins: &pa.seed_origins,
    };
    let sigs_a = pq_signer::sign_verified(&seed_signer as &dyn PqSigner, &job_a).await.unwrap();
    let sends_a = sends(&dir, "sends-a.sqlite");
    let paid_a = crate::pq_rpc::finish_recorded(&sends_a, &mut a, NET, pa, &sigs_a, None).unwrap();

    // Externally signed payment, over HTTP on loopback.
    let pb = prepare_external(&mut b, key, &raw);
    let job_b = pb.job.clone();
    assert_eq!(job_b.inputs.len(), 1);
    assert_eq!(job_b.inputs[0].amount_zat, FUNDS);
    let req = job_b.to_request().unwrap();
    assert_eq!(req.key_id, "vault-1");
    assert_eq!(req.public_key, hex::encode(signer.public_key()));
    let pays: Vec<_> = req.outputs.iter().map(|o| (o.pool.as_str(), o.recipient.as_str(), o.change)).collect();
    assert!(pays.contains(&("transparent", to.as_str(), false)), "{pays:?}");
    assert!(pays.contains(&("post_quantum", signer.address().as_str(), true)), "change returns to the key: {pays:?}");
    assert_eq!(req.outputs.iter().map(|o| o.amount_zat).sum::<u64>() + req.fee_zat, FUNDS);
    // Both sides sign the same digests: they commit to the transaction only.
    assert_eq!(job_a.inputs[0].digest, job_b.inputs[0].digest);
    let ext = external(&url, None);
    let sigs_b = pq_signer::sign_verified(&ext, &job_b).await.unwrap();
    let sends_b = sends(&dir, "sends-b.sqlite");
    use crate::store::KeyState;
    let claim = |hash: &str| sends_b.lock().unwrap().claim("retry-key", "zipherd_pqsend", hash).unwrap();
    assert_eq!(claim("request-hash"), KeyState::New);
    let paid_b = crate::pq_rpc::finish_recorded(&sends_b, &mut b, NET, pb, &sigs_b, Some("retry-key")).unwrap();

    // Deterministic signatures by the same key: the very same transaction.
    assert_eq!(sigs_a, sigs_b);
    assert_eq!(paid_a.txid, paid_b.txid);
    assert_eq!(paid_a.raw, paid_b.raw);
    assert_eq!(paid_a.fee_zat, paid_b.fee_zat);
    let tx = zcash_primitives::transaction::Transaction::read(
        &paid_b.raw[..],
        BranchId::for_height(&NET, BlockHeight::from_u32(TIP + 1)),
    )
    .unwrap();
    assert_eq!(tx.pq_parts().unwrap().inputs().len(), 1);
    // The signature in the transaction verifies under the registered key.
    let sig = &sigs_b[&0];
    zcash_transparent::pq::verify(
        zcash_transparent::pq::ParameterSet::Bonsai,
        signer.public_key(),
        &job_b.inputs[0].digest,
        crate::pq_signer::SIGNING_CONTEXT,
        sig,
    )
    .unwrap();
    // Recorded as ours: the coin is held, and the send is in the send log.
    assert!(b.pq_utxos.iter().all(|u| u.pending.is_some()));
    assert!(b.sent_raw(tx.txid().as_ref()).unwrap().is_some());

    // In the send lifecycle, with its key, like every other send.
    let status = sends_b.lock().unwrap().status("retry-key").unwrap().unwrap();
    assert_eq!((status.txid.as_str(), status.state.as_str()), (paid_b.txid.as_str(), "pending"));
    assert_eq!(sends_a.lock().unwrap().status(&paid_a.txid).unwrap().unwrap().state, "pending");
    assert_eq!(b.sent_fee(tx.txid().as_ref()).unwrap(), Some(paid_b.fee_zat));
    // Idempotency: the same key and request return the same transaction; the
    // key with another request is refused.
    assert!(matches!(claim("request-hash"), KeyState::InFlight { txid, .. } if txid == paid_b.txid));
    assert_eq!(claim("another-request"), KeyState::Conflict);
    // The signer answers a retry of the same request with the same signatures.
    assert_eq!(pq_signer::sign_verified(&ext, &job_b).await.unwrap(), sigs_b);
}

type Tamper = dyn Fn(Vec<(usize, Vec<u8>)>) -> Vec<(usize, Vec<u8>)> + Send + Sync;

/// A signer that returns what `tamper` makes of good signatures.
struct Tampering<F> {
    inner: ExternalSigner,
    tamper: F,
}

#[async_trait::async_trait]
impl<F: Fn(Vec<(usize, Vec<u8>)>) -> Vec<(usize, Vec<u8>)> + Send + Sync> PqSigner for Tampering<F> {
    fn name(&self) -> &'static str {
        "external"
    }
    async fn sign(&self, job: &SignJob) -> anyhow::Result<Vec<(usize, Vec<u8>)>> {
        Ok((self.tamper)(self.inner.sign(job).await?))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_or_missing_external_signature_aborts_the_send() {
    nu8();
    let dir = tempfile::tempdir().unwrap();
    let (signer, url) = reference(None).await;
    let (mut b, key, raw) = external_wallet(&dir, &signer);
    let prepared = prepare_external(&mut b, key, &raw);
    let job = prepared.job.clone();
    let cases: Vec<(&str, Box<Tamper>)> = vec![
        (
            "does not verify",
            Box::new(|mut s| {
                s[0].1[7] ^= 0x80;
                s
            }),
        ),
        ("no signature for input 0", Box::new(|_| vec![])),
        (
            "bytes, not 7812",
            Box::new(|mut s| {
                s[0].1.truncate(100);
                s
            }),
        ),
        (
            "unknown input",
            Box::new(|mut s| {
                s[0].0 = 3;
                s
            }),
        ),
    ];
    for (expect, tamper) in cases {
        let bad = Tampering { inner: external(&url, None), tamper };
        let e = format!("{:#}", pq_signer::sign_verified(&bad, &job).await.unwrap_err());
        assert!(e.contains(expect), "{expect}: {e}");
    }
    // A signature by another key, over the right digest.
    let other = zcash_transparent::pq::bonsai::SigningKey::from_seed(
        zcash_transparent::pq::bonsai::KeyMode::Regular,
        &[3; zcash_transparent::pq::bonsai::SEED_BYTES],
    );
    let forged = vec![(0, other.sign(&job.inputs[0].digest, crate::pq_signer::SIGNING_CONTEXT).unwrap())];
    assert!(pq_signer::verify(&job, forged).unwrap_err().to_string().contains("does not verify"));
    // The signing step failed: finish is never reached, nothing was recorded.
    nothing_recorded(&b);
    // And signatures that skip verification are refused by the libraries too.
    let mut wrong = std::collections::BTreeMap::new();
    wrong.insert(0usize, vec![0u8; 7812]);
    let sends_b = sends(&dir, "sends.sqlite");
    assert!(crate::pq_rpc::finish_recorded(&sends_b, &mut b, NET, prepared, &wrong, None).is_err());
    nothing_recorded(&b);
    assert!(sends_b.lock().unwrap().unsettled(TIP).unwrap().is_empty(), "nothing in the send lifecycle");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusing_or_silent_signer_aborts_the_send() {
    nu8();
    let dir = tempfile::tempdir().unwrap();
    // 2-of-3 with one approval: the simulated quorum refuses.
    let (signer, url) = reference(Some(Quorum::new(3, 2, [2].into()).unwrap())).await;
    let (mut b, key, raw) = external_wallet(&dir, &signer);
    let job = prepare_external(&mut b, key, &raw).job;
    let e = format!("{:#}", pq_signer::sign_verified(&external(&url, None), &job).await.unwrap_err());
    assert!(e.contains("403") && e.contains("quorum not reached"), "{e}");
    // A signer that accepts the connection and never answers: the timeout.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_url = format!("http://{}", silent.local_addr().unwrap());
    tokio::spawn(async move {
        let mut held = vec![];
        while let Ok((sock, _)) = silent.accept().await {
            held.push(sock);
        }
    });
    let t = std::time::Instant::now();
    let e = format!("{:#}", pq_signer::sign_verified(&external(&silent_url, Some(1)), &job).await.unwrap_err());
    assert!(e.contains("did not answer"), "{e}");
    assert!(t.elapsed() < std::time::Duration::from_secs(10));
    // Nobody listening.
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_url = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    assert!(pq_signer::sign_verified(&external(&closed_url, Some(2)), &job).await.is_err());
    nothing_recorded(&b);
    // With 2 of 3 approving, the same request is signed.
    let (_, url2) = reference(Some(Quorum::new(3, 2, [1, 3].into()).unwrap())).await;
    pq_signer::sign_verified(&external(&url2, None), &job).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reference_signer_checks_the_request_against_the_payment() {
    nu8();
    let dir = tempfile::tempdir().unwrap();
    let (signer, _) = reference(None).await;
    let (mut b, key, raw) = external_wallet(&dir, &signer);
    let job = prepare_external(&mut b, key, &raw).job;
    let good = job.to_request().unwrap();
    let refused =
        |req: &crate::pq_signer::SignRequest| tokio::task::block_in_place(|| signer.handle(req)).unwrap_err().1;
    // A digest that is not the payment's.
    let with_requests = |requests: Vec<crate::pq_wire::Request>| {
        let mut r = good.clone();
        r.requests = hex::encode(crate::pq_wire::encode_requests(&requests).unwrap());
        r
    };
    let asked = crate::pq_wire::decode_requests(&hex::decode(&good.requests).unwrap()).unwrap();
    let mut other = asked.clone();
    other[0].digest = [0; 32];
    assert!(refused(&with_requests(other)).contains("digest"));
    // An output summary that hides where the money goes.
    let mut r = good.clone();
    r.outputs[0].recipient = recipient().replace('t', "u");
    assert!(refused(&r).contains("output summary"));
    // A misstated amount, fee or prevout.
    let mut r = good.clone();
    r.inputs[0].amount_zat += 1;
    assert!(refused(&r).contains("amount or prevout"));
    let mut r = good.clone();
    r.fee_zat += 1;
    assert!(refused(&r).contains("fee"));
    // Another key, another network, a request id that is not the PCZT's.
    let mut r = good.clone();
    r.key_id = "vault-2".into();
    assert!(refused(&r).contains("no key"));
    let mut r = good.clone();
    r.network = "regtest".into();
    assert!(refused(&r).contains("regtest"));
    let mut r = good.clone();
    r.request_id = "00".repeat(32);
    assert!(refused(&r).contains("request_id"));
    // A version 1 request, and any context but the fixed one (the version 1
    // per-network context included).
    let mut r = good.clone();
    r.version = 1;
    assert!(refused(&r).contains("unsupported protocol version 1"));
    let mut batch = hex::decode(&good.requests).unwrap();
    assert!(batch.ends_with(b"\x06ZcashT"));
    let n = batch.len();
    batch[n - 1] = b'X';
    let mut r = good.clone();
    r.requests = hex::encode(batch);
    assert!(refused(&r).contains("signing context"));
    // Asking for no signature, or for two under one input.
    assert!(refused(&with_requests(vec![])).contains("asks for 0 signatures"));
    // The genuine request is signed; reusing its id for another request is refused.
    let answer = tokio::task::block_in_place(|| signer.handle(&good)).unwrap();
    assert_eq!(crate::pq_wire::decode_signatures(&hex::decode(&answer.signatures).unwrap()).unwrap().len(), 1);
    let mut r = good.clone();
    r.fee_zat += 1;
    assert_eq!(tokio::task::block_in_place(|| signer.handle(&r)).unwrap_err().0, axum::http::StatusCode::CONFLICT);
}

#[test]
fn external_keys_are_registered_from_their_public_key_only() {
    nu8();
    let dir = tempfile::tempdir().unwrap();
    let mut s = store(&dir, "import.sqlite", false);
    let k = |seed: u8| {
        zcash_transparent::pq::bonsai::SigningKey::from_seed(
            zcash_transparent::pq::bonsai::KeyMode::Regular,
            &[seed; zcash_transparent::pq::bonsai::SEED_BYTES],
        )
        .public_key()
    };
    let one = lean_pq::import_external_key(&mut s, NET, 0, &k(1), "vault-1", None).unwrap();
    assert!(one.address.starts_with("tutest"), "{}", one.address);
    assert_eq!(one.index, lean_pq::EXTERNAL_BASE);
    let (c, a) = lean_pq::external_receiver(&NET, BlockHeight::from_u32(TIP + 1), &k(1)).unwrap();
    assert_eq!((c, a), (one.commitment, one.address.clone()));
    // Again, the same: unchanged. Another id for it, or another key under its id: refused.
    assert_eq!(lean_pq::import_external_key(&mut s, NET, 0, &k(1), "vault-1", None).unwrap(), one);
    assert!(lean_pq::import_external_key(&mut s, NET, 0, &k(1), "vault-9", None).is_err());
    assert!(lean_pq::import_external_key(&mut s, NET, 0, &k(2), "vault-1", None).is_err());
    let two = lean_pq::import_external_key(&mut s, NET, 0, &k(2), "vault-2", Some(TIP - 5)).unwrap();
    assert_eq!(two.index, lean_pq::EXTERNAL_BASE + 1);
    // Bad keys and ids; mainnet; a missing account.
    assert!(lean_pq::import_external_key(&mut s, NET, 0, &[0; 39], "short", None).is_err());
    assert!(lean_pq::import_external_key(&mut s, NET, 0, &k(3), "", None).is_err());
    assert!(lean_pq::import_external_key(&mut s, NET, 0, &k(3), "has space", None).is_err());
    assert!(lean_pq::import_external_key(&mut s, NET, 0, &k(3), &"x".repeat(65), None).is_err());
    assert!(lean_pq::import_external_key(&mut s, Network::MainNetwork, 0, &k(3), "main", None).is_err());
    assert!(lean_pq::import_external_key(&mut s, NET, 7, &k(3), "nobody", None).is_err());
    // External keys survive a reload and stay out of seed hand-out.
    drop(s);
    let mut s = Store::open(&dir.path().join("import.sqlite")).unwrap();
    s.chain_tip = Some(TIP);
    assert_eq!(s.pq_external_key(0, "vault-2").unwrap().index, lean_pq::EXTERNAL_BASE + 1);
    assert_eq!(s.pq_key_by_address(&one.address).unwrap().signer(), "external");
    assert_eq!(lean_pq::hand_out(&s.pq_keys, 0, 20), lean_pq::HandOut::New(0));
    assert_eq!(lean_pq::frontier(&s.pq_keys, 0, 20), (0, 20));
    // Removing the account forgets them.
    s.remove_account(0).unwrap();
    let left: u32 = s.conn.query_row("SELECT COUNT(*) FROM pq_external_keys", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 0);
}

/// A post-quantum send's status follows the chain like any other send's: the
/// node store learns its mined height when the history pass fetches its block
/// (the path a send without shielded notes takes), and `zipherd_sendstatus`
/// reports it mined at that height, never rebroadcast or expired. One that
/// passes its expiry unmined is reported expired, and its key fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_pqsend_is_reported_mined_at_its_height_or_expired() {
    use crate::store::KeyState;
    use crate::wstore::WalletOps;
    nu8();
    let dir = tempfile::tempdir().unwrap();
    let (signer, url) = reference(None).await;

    // A seed-signed send, recorded in the send lifecycle.
    let mut a = store(&dir, "seed.sqlite", true);
    a.fix_pq_profile(0, PqProfile::Regular).unwrap();
    let addr = lean_pq::new_address(&mut a, NET, &seed(), 0).unwrap();
    let commitment = a.pq_key_by_address(&addr).unwrap().commitment;
    let (raw, txid, index) = funding(&addr, &commitment, FUNDS);
    fund(&mut a, &addr, txid, index, FUNDS);
    let coins = lean_pq::select(&a, &NET, 0, PqSource::Bonsai, 1, Some(PAY)).unwrap();
    let pa = lean_pq::prepare(
        &mut a,
        NET,
        Some(&seed()),
        0,
        PqSource::Bonsai,
        &coins,
        &[raw],
        &recipient(),
        Zatoshis::from_u64(PAY).ok(),
    )
    .unwrap();
    let seed_value = seed();
    let signer_a = SeedSigner {
        seed: &seed_value,
        network: NET,
        target: BlockHeight::from_u32(pa.target),
        origins: &pa.seed_origins,
    };
    let sigs = pq_signer::sign_verified(&signer_a as &dyn PqSigner, &pa.job).await.unwrap();
    let sends_a = sends(&dir, "sends-a.sqlite");
    let paid = crate::pq_rpc::finish_recorded(&sends_a, &mut a, NET, pa, &sigs, None).unwrap();
    let id = zcash_protocol::TxId::from_bytes(
        crate::history::internal_bytes(&paid.txid).unwrap().as_slice().try_into().unwrap(),
    );
    let ops = |s: &mut Store| -> Option<u32> {
        crate::wstore::LeanOps { store: s, network: NET, account: Some(0) }.tx_height(&id).unwrap()
    };
    assert_eq!(ops(&mut a), None, "not mined yet");

    // Its block is scanned and the history pass fetches it (as from
    // getaddresstxids + getrawtransaction for the wallet's addresses).
    let mined_at = TIP + 3;
    let scanned = TIP + 5;
    for h in TIP + 1..=scanned {
        a.blocks.push_back((h, vec![h as u8; 32], [0, 0, 0]));
    }
    struct Node {
        txid: [u8; 32],
        fetched: crate::lean_h::Fetched,
    }
    impl crate::lean_h::TxSource for Node {
        fn address_txids<'a>(
            &'a self,
            _: &'a [String],
            _: u32,
            _: u32,
        ) -> futures_util::future::BoxFuture<'a, anyhow::Result<Vec<[u8; 32]>>> {
            Box::pin(async move { Ok(vec![self.txid]) })
        }
        fn transaction(
            &self,
            txid: [u8; 32],
        ) -> futures_util::future::BoxFuture<'_, anyhow::Result<Option<crate::lean_h::Fetched>>> {
            Box::pin(async move { Ok((txid == self.txid).then(|| self.fetched.clone())) })
        }
    }
    let node = Node {
        txid: crate::history::internal_bytes(&paid.txid).unwrap().try_into().unwrap(),
        fetched: (
            paid.raw.clone(),
            crate::lean_h::Mined { height: Some(mined_at), block_hash: Some([7; 32]), block_time: Some(1_800_000_000) },
        ),
    };
    crate::lean_h::enhance_with(&node, NET, crate::lean_h::Target::Held(&mut a)).await.unwrap();
    assert_eq!(ops(&mut a), Some(mined_at), "the node store records the mined height");
    // The sync loop's observation (settle_sends): mined at that height, not
    // due for a rebroadcast, and never expired however far the chain goes.
    {
        let mut s = sends_a.lock().unwrap();
        s.observe(&paid.txid, ops(&mut a), scanned).unwrap();
        let st = s.status(&paid.txid).unwrap().unwrap();
        assert_eq!((st.state.as_str(), st.mined_height), ("mined", Some(mined_at)));
        assert!(s.unsettled(scanned).unwrap().iter().all(|u| !crate::store::due_for_broadcast(u)));
        s.observe(&paid.txid, ops(&mut a), paid.expiry + 100).unwrap();
        assert_eq!(s.status(&paid.txid).unwrap().unwrap().state, "mined");
    }

    // An externally signed send with an Idempotency-Key that never gets mined.
    let (mut b, key, raw_b) = external_wallet(&dir, &signer);
    let pb = prepare_external(&mut b, key, &raw_b);
    let sigs_b = pq_signer::sign_verified(&external(&url, None), &pb.job).await.unwrap();
    let sends_b = sends(&dir, "sends-b.sqlite");
    let claim = || sends_b.lock().unwrap().claim("withdrawal-7", "zipherd_pqsend", "hash").unwrap();
    assert_eq!(claim(), KeyState::New);
    let paid_b = crate::pq_rpc::finish_recorded(&sends_b, &mut b, NET, pb, &sigs_b, Some("withdrawal-7")).unwrap();
    let id_b = zcash_protocol::TxId::from_bytes(
        crate::history::internal_bytes(&paid_b.txid).unwrap().as_slice().try_into().unwrap(),
    );
    let height_b = crate::wstore::LeanOps { store: &mut b, network: NET, account: Some(0) }.tx_height(&id_b).unwrap();
    assert_eq!(height_b, None);
    let mut s = sends_b.lock().unwrap();
    // At its expiry it is still pending (and rebroadcast)...
    s.observe(&paid_b.txid, height_b, paid_b.expiry).unwrap();
    assert_eq!(s.status("withdrawal-7").unwrap().unwrap().state, "pending");
    assert_eq!(s.unsettled(paid_b.expiry).unwrap().len(), 1);
    // ...and past it, by the finality margin, expired: nothing was paid.
    s.observe(&paid_b.txid, height_b, paid_b.expiry + crate::store::FINALITY_MARGIN + 1).unwrap();
    let st = s.status("withdrawal-7").unwrap().unwrap();
    assert_eq!((st.txid.as_str(), st.state.as_str(), st.mined_height), (paid_b.txid.as_str(), "expired", None));
    assert!(s.unsettled(paid_b.expiry + 20).unwrap().is_empty(), "no longer rebroadcast");
    drop(s);
    assert!(matches!(claim(), KeyState::Failed { .. }), "the key reports the failure");
}
