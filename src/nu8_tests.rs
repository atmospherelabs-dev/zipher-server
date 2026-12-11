//! NU8 checks: v7 coinbases (no coinbase input: Zakura's verbose reply has an
//! empty `vin` and a `coinbase` object), Bonsai coins a coinbase paid, and
//! wallet viewing keys that read the same as main's.

use std::collections::HashMap;

use serde_json::json;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters};
use zcash_protocol::value::{ZatBalance, Zatoshis};

use crate::lean::{AccountRow, Store};
use crate::net::Network;

const NET: Network = Network::TestNetwork;

fn store(dir: &tempfile::TempDir, tip: u32) -> (Store, UnifiedSpendingKey) {
    let usk = UnifiedSpendingKey::from_seed(&NET, &[7u8; 32], zip32::AccountId::ZERO).unwrap();
    let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    s.add_account(AccountRow {
        id: 0,
        name: None,
        ufvk: usk.to_unified_full_viewing_key().encode(&NET).unwrap(),
        birthday: 1,
        seed_fingerprint: None,
        zip32_index: Some(0),
    })
    .unwrap();
    s.chain_tip = Some(tip);
    s.ensure_gap(&NET).unwrap();
    (s, usk)
}

/// The UFVK text an existing wallet stored (main, Common 5.4.0) equals what
/// these libraries encode, or every seed check and account lookup by UFVK
/// would break on upgrade. The strings were printed by main at 4744b18.
#[test]
fn ufvk_text_is_unchanged_from_main() {
    let main_out =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/ufvk_from_main.txt")).unwrap();
    let mut checked = 0;
    for line in main_out.lines().filter(|l| l.starts_with("UFVKCOMPAT ")) {
        let parts: Vec<&str> = line.split(' ').collect();
        let net = match parts[1] {
            "TestNetwork" => Network::TestNetwork,
            "MainNetwork" => Network::MainNetwork,
            other => panic!("{other}"),
        };
        let b: u8 = parts[2].parse().unwrap();
        let usk = UnifiedSpendingKey::from_seed(&net, &[b; 32], zip32::AccountId::ZERO).unwrap();
        assert_eq!(usk.to_unified_full_viewing_key().encode(&net).unwrap(), parts[3], "{net:?} seed {b}");
        checked += 1;
    }
    assert_eq!(checked, 4);
}

/// A v7 coinbase is identified by its coinbase bundle, not by a null-prevout
/// input: history records it as a coinbase.
#[test]
fn v7_coinbase_paying_our_taddr_is_recorded_as_coinbase() {
    use zcash_primitives::transaction::TransactionData;
    use zcash_primitives::transaction::v7::{CoinbaseBundle, LockboxDeposit, LockboxId, V7Fields};
    use zcash_transparent::bundle::{Authorized, Bundle, TxOut};
    let dir = tempfile::tempdir().unwrap();
    let nu8 = u32::from(NET.activation_height(NetworkUpgrade::Nu8).unwrap());
    let (mut s, _) = store(&dir, nu8 + 1_000);
    let ours = s.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().clone();
    let height = BlockHeight::from_u32(nu8 + 500);
    const SUBSIDY: u64 = 156_250_000;
    const LOCKBOX: u64 = 18_750_000;
    let paid = SUBSIDY - LOCKBOX;
    let mut fields = V7Fields::default();
    fields.coinbase_bundle = Some(
        CoinbaseBundle::new(
            height,
            Zatoshis::const_from_u64(SUBSIDY),
            vec![LockboxDeposit { lockbox_id: LockboxId::DEFERRED_POOL, value: Zatoshis::const_from_u64(LOCKBOX) }],
            vec![],
            None,
        )
        .unwrap(),
    );
    fields.value_deltas.coinbase = ZatBalance::const_from_i64(paid as i64);
    fields.value_deltas.transparent = ZatBalance::const_from_i64(-(paid as i64));
    let script = zcash_transparent::address::Script(zcash_script::script::Code(ours.script.clone()));
    let bundle = Bundle {
        vin: vec![],
        vout: vec![TxOut::new(Zatoshis::const_from_u64(paid), script)],
        authorization: Authorized,
    };
    let tx =
        TransactionData::from_parts_v7_with_pq(BranchId::Nu8, 0, height, Some(bundle), None, None, None, fields, None)
            .unwrap()
            .freeze()
            .unwrap();
    assert!(tx.is_coinbase(), "Common identifies it as coinbase");
    assert!(!tx.transparent_bundle().is_some_and(|b| b.is_coinbase()), "the pre-v7 test (a coinbase input) does not");
    let mut raw = vec![];
    tx.write(&mut raw).unwrap();
    let mined =
        crate::lean_h::Mined { height: Some(u32::from(height)), block_hash: Some([1; 32]), block_time: Some(1) };
    s.apply_tx(&NET, &tx, &raw, &mined, &[]).unwrap();
    let cb: Option<bool> =
        s.conn.query_row("SELECT coinbase FROM txs WHERE txid = ?1", [&tx.txid().as_ref()[..]], |r| r.get(0)).ok();
    assert_eq!(cb, Some(true), "history records the v7 coinbase as a coinbase");
}

/// Zakura 1.9.2: a v7 coinbase's verbose `vin` is empty, with a `coinbase`
/// object; the UTXO refresh marks its outputs coinbase, so they wait for
/// maturity and are never taken by a non-coinbase spend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v7_coinbase_utxo_from_the_node_is_marked_coinbase() {
    use axum::{Json, Router, routing::post};
    use serde_json::Value;
    let dir = tempfile::tempdir().unwrap();
    let (mut s, _) = store(&dir, 1_000);
    let a0 = s.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().encoded.clone();
    let app = Router::new().route(
        "/",
        post(move |Json(v): Json<Value>| {
            let a0 = a0.clone();
            async move {
                let result = match v["method"].as_str() {
                    Some("getaddressutxos") => json!([{
                        "address": a0, "txid": hex::encode([3u8; 32]), "outputIndex": 0,
                        "script": "", "satoshis": 137_500_000u64, "height": 900
                    }]),
                    // What Zakura returns for a v7 coinbase.
                    _ => json!({"version": 7, "vin": [], "coinbase": {"height": 900}, "vout": []}),
                };
                Json(json!({"jsonrpc":"2.0","id":v["id"],"result":result}))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = crate::node_rpc::NodeClient::new(&format!("http://{addr}/"), None, NET).unwrap();
    crate::lean_t::refresh(&client, NET, &mut s).await.unwrap();
    let u = s.utxos.iter().find(|u| u.txid == [3; 32]).expect("utxo");
    // 10 blocks later an immature coinbase would be offered to a transparent spend.
    let offered = u.spendable(910, 10, zcash_client_backend::data_api::CoinbaseFilter::NonCoinbaseOnly);
    assert!(
        u.coinbase && !offered,
        "v7 coinbase taken as an ordinary UTXO (coinbase={}, offered={offered})",
        u.coinbase
    );
    // The pre-v7 shape is still recognized, and an ordinary transaction is not a coinbase.
    assert!(crate::lean_t::verbose_is_coinbase(&json!({"vin": [{"coinbase": "03"}]})).unwrap());
    assert!(!crate::lean_t::verbose_is_coinbase(&json!({"vin": [{"txid": "00"}], "coinbase": null})).unwrap());
    assert!(!crate::lean_t::verbose_is_coinbase(&json!({"version": 7, "vin": []})).unwrap());
}

/// A v7 coinbase can pay a Bonsai output: the coin waits for coinbase
/// maturity (100 blocks), and the flag survives a refresh and a reload.
#[test]
fn a_bonsai_coin_paid_by_a_coinbase_waits_for_maturity() {
    let dir = tempfile::tempdir().unwrap();
    let (mut s, _) = store(&dir, 1_000);
    s.insert_pq_key(crate::lean_pq::PqKey {
        account: 0,
        index: 0,
        public_key: vec![1; 40],
        commitment: [9; 32],
        address: "tutest-pq-0".into(),
        exposed_at: Some(1),
        used: false,
    })
    .unwrap();
    let r = vec![crate::node_rpc::Utxo {
        address: "tutest-pq-0".into(),
        txid: [4; 32],
        index: 0,
        script: vec![],
        value_zat: 137_500_000,
        height: 900,
    }];
    s.replace_pq_utxos_with(&r, &HashMap::from([(([4; 32], 0), true)])).unwrap();
    let u = &s.pq_utxos[0];
    assert!(u.coinbase);
    assert!(!u.spendable(910, crate::lean_pq::MIN_CONF), "10 blocks deep: immature");
    assert!(!u.spendable(999, crate::lean_pq::MIN_CONF), "99 blocks deep: immature");
    assert!(u.spendable(1_000, crate::lean_pq::MIN_CONF), "100 blocks deep: mature");
    // A later refresh that does not ask again keeps the flag; so does a reload.
    s.replace_pq_utxos(&r).unwrap();
    assert!(s.pq_utxos[0].coinbase);
    drop(s);
    let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    assert!(s.pq_utxos[0].coinbase);
    // An ordinary payment to a Bonsai address is spendable at 10 confirmations.
    let mut plain = s.pq_utxos[0].clone();
    plain.coinbase = false;
    assert!(plain.spendable(910, crate::lean_pq::MIN_CONF));
}

/// A real v7 coinbase, as a Zakura node returns it (raw and verbose): Common
/// and the verbose reply both say coinbase, the pre-v7 input test does not.
#[test]
fn a_real_v7_coinbase_is_recognized() {
    use zcash_primitives::transaction::Transaction;
    let v: serde_json::Value = serde_json::from_str(include_str!("../testdata/v7_coinbase_bonsai.json")).unwrap();
    let raw = hex::decode(v["raw"].as_str().unwrap()).unwrap();
    let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
    assert_eq!(tx.txid().to_string(), v["txid"].as_str().unwrap());
    assert!(tx.is_coinbase());
    assert!(!tx.transparent_bundle().is_some_and(|b| b.is_coinbase()));
    let verbose = &v["verbose"];
    assert_eq!(verbose["vin"], json!([]));
    assert!(crate::lean_t::verbose_is_coinbase(verbose).unwrap());
}

/// Regtest with every upgrade from height 1 and NU8 at 1,000: its own
/// heights, untouched by tests that move Testnet's NU8.
fn reg() -> Network {
    let mut l = crate::net::all_at_1();
    l.nu8 = Some(BlockHeight::from_u32(1_000));
    Network::Regtest(l)
}

fn reg_store(dir: &tempfile::TempDir, tip: u32) -> Store {
    let net = reg();
    let usk = UnifiedSpendingKey::from_seed(&net, &[7u8; 32], zip32::AccountId::ZERO).unwrap();
    let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    s.add_account(AccountRow {
        id: 0,
        name: None,
        ufvk: usk.to_unified_full_viewing_key().encode(&net).unwrap(),
        birthday: 1,
        seed_fingerprint: None,
        zip32_index: Some(0),
    })
    .unwrap();
    s.chain_tip = Some(tip);
    s
}

fn has_sapling(address: &str) -> bool {
    let Some(zcash_keys::address::Address::Unified(ua)) = zcash_keys::address::Address::decode(&reg(), address) else {
        panic!("not a UA: {address}")
    };
    ua.sapling().is_some()
}

/// ZIP 219: from NU8 a wallet SHOULD NOT create new addresses with a Sapling
/// receiver. Before NU8 the default address carries one, as it always has.
#[test]
fn new_addresses_carry_no_sapling_receiver_from_nu8() {
    use crate::parity_rpc::{AddressKind, parse_receiver_types};
    let net = reg();
    let dir = tempfile::tempdir().unwrap();
    let mut before = reg_store(&dir, 990);
    // Sapling is allowed, so an index whose diversifier is valid for Sapling carries one.
    let with_sapling = (0..8).filter(|_| has_sapling(&before.new_shielded_ua(&net, 0).unwrap())).count();
    assert!(with_sapling > 0, "before NU8: unchanged");
    let dir = tempfile::tempdir().unwrap();
    let mut s = reg_store(&dir, 2_000);
    for _ in 0..8 {
        assert!(!has_sapling(&s.new_shielded_ua(&net, 0).unwrap()));
    }
    // The tip right below NU8: the next block is the activation block.
    let dir = tempfile::tempdir().unwrap();
    let mut edge = reg_store(&dir, 999);
    assert!((0..8).all(|_| !has_sapling(&edge.new_shielded_ua(&net, 0).unwrap())));
    // Asked for explicitly: refused with a clear error; Orchard alone is fine.
    let kind = |types: serde_json::Value| match parse_receiver_types(Some(&types)).unwrap() {
        AddressKind::Unified { request, .. } => request,
        AddressKind::Transparent => panic!("transparent"),
    };
    for types in [json!(["sapling"]), json!(["orchard", "sapling"])] {
        let e = s.shielded_ua_at(&net, 0, kind(types.clone()), None).unwrap_err().to_string();
        assert!(e.contains("ZIP 219") && e.contains("orchard"), "{types}: {e}");
        before.shielded_ua_at(&net, 0, kind(types), None).unwrap();
    }
    let (orchard, _) = s.shielded_ua_at(&net, 0, kind(json!(["orchard"])), None).unwrap();
    assert!(!has_sapling(&orchard));
}

/// ZIP 219 before the first sync: a new store has no tip, so the next block
/// looked like height 1 (before NU8) and a new address could carry a Sapling
/// receiver on a network where NU8 is active. The node's tip decides then.
#[test]
fn before_the_first_sync_the_nodes_tip_decides_on_sapling_receivers() {
    use crate::parity_rpc::{AddressKind, parse_receiver_types};
    use crate::wstore::WalletOps;
    let net = reg();
    let dir = tempfile::tempdir().unwrap();
    let mut s = reg_store(&dir, 0);
    s.chain_tip = None;
    assert_eq!(s.scanned_height(), None, "never synced");
    let mut ops = crate::wstore::LeanOps { store: &mut s, network: net, account: Some(0) };
    // Without the node's tip: the old behaviour, a Sapling receiver.
    assert!((0..8).any(|_| has_sapling(&ops.new_address().unwrap())), "no tip: before NU8");
    ops.set_node_tip(2_000);
    for _ in 0..8 {
        assert!(!has_sapling(&ops.new_address().unwrap()), "getnewaddress");
    }
    let kind = |types: serde_json::Value| parse_receiver_types(Some(&types)).unwrap();
    for types in [json!(null), json!(["orchard"]), json!(["orchard", "p2pkh"])] {
        let (address, _, receivers) = ops.address_for_account(kind(types.clone()), None).unwrap();
        assert!(!has_sapling(&address) && !receivers.contains(&"sapling"), "{types}: {receivers:?}");
    }
    let e = ops.address_for_account(kind(json!(["sapling"])), None).unwrap_err().to_string();
    assert!(e.contains("ZIP 219"), "{e}");
    assert!(matches!(kind(json!(["p2pkh"])), AddressKind::Transparent));
    // An older tip seen later never moves the decision back before NU8.
    ops.set_node_tip(500);
    assert!(!has_sapling(&ops.new_address().unwrap()));
    // Once synced, the store's own tip decides as before.
    let dir = tempfile::tempdir().unwrap();
    let mut synced = reg_store(&dir, 2_000);
    assert!(!has_sapling(&synced.new_shielded_ua(&net, 0).unwrap()));
}

/// The SDK store the same way: no chain tip before its first sync.
#[test]
fn before_the_first_sync_the_sdk_store_takes_the_nodes_tip() {
    use crate::wstore::WalletOps;
    use zcash_client_backend::data_api::AccountBirthday;
    use zcash_client_backend::data_api::chain::ChainState;
    use zcash_primitives::block::BlockHash;
    let net = reg();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wallet.sqlite");
    {
        let mut db = crate::wallet::open(&path, net).unwrap();
        crate::wallet::init_or_migrate(&mut db, None).unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(BlockHeight::from_u32(1), BlockHash([0; 32])), None);
        crate::wallet::create_account(&mut db, &secrecy::SecretVec::new(vec![7u8; 32]), &birthday).unwrap();
        assert!(crate::wallet::address_height(&db, None).unwrap() < 1_000, "not synced: before NU8");
    }
    let mut ops = crate::wstore::SdkOps::open(path.clone(), net).unwrap();
    assert!((0..8).any(|_| has_sapling(&ops.new_address().unwrap())), "no tip: before NU8");
    let mut ops = crate::wstore::SdkOps::open(path, net).unwrap();
    ops.set_node_tip(2_000);
    for _ in 0..8 {
        assert!(!has_sapling(&ops.new_address().unwrap()));
    }
    let (address, _, receivers) =
        ops.address_for_account(crate::parity_rpc::parse_receiver_types(None).unwrap(), None).unwrap();
    assert!(!has_sapling(&address) && !receivers.contains(&"sapling"), "{receivers:?}");
}
