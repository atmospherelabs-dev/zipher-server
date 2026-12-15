//! Mainnet NU8 (Common 7.0, Zakura v1.10.0): activation at 3,685,000 with
//! branch ID NU8; v7 transactions and v7 coinbases from others parse, scan
//! and are accounted for at Mainnet heights after it; a shielded send at such
//! a height is built for NU8; and post-quantum (Bonsai) keys and payments start
//! with the activation block. Fixtures recorded on test networks are read at Mainnet
//! heights: a transaction's bytes and its branch ID do not name a network.

use bip0039::{English, Mnemonic};
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey};
use zcash_primitives::transaction::{Transaction, TransactionData, TxVersion};
use zcash_protocol::consensus::{self, BlockHeight, BranchId, NetworkUpgrade, Parameters};
use zcash_protocol::value::{ZatBalance, Zatoshis};

use crate::lean::{AccountRow, Store};
use crate::net::{MAIN_NU8_HEIGHT, Network};

const MAIN: Network = Network::MainNetwork;
const NU8: u32 = 3_685_000;

fn main_store(dir: &tempfile::TempDir, tip: u32) -> Store {
    let usk = UnifiedSpendingKey::from_seed(&MAIN, &[7u8; 32], zip32::AccountId::ZERO).unwrap();
    let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    s.add_account(AccountRow {
        id: 0,
        name: None,
        ufvk: usk.to_unified_full_viewing_key().encode(&MAIN).unwrap(),
        birthday: 1,
        seed_fingerprint: None,
        zip32_index: Some(0),
    })
    .unwrap();
    s.chain_tip = Some(tip);
    s.ensure_gap(&MAIN).unwrap();
    s
}

fn mined(height: u32) -> crate::lean_h::Mined {
    crate::lean_h::Mined { height: Some(height), block_hash: Some([1; 32]), block_time: Some(1) }
}

#[test]
fn mainnet_activates_nu8_at_3_685_000_with_its_branch_id() {
    assert_eq!(MAIN_NU8_HEIGHT, NU8);
    let at = BlockHeight::from_u32(NU8);
    assert_eq!(MAIN.activation_height(NetworkUpgrade::Nu8), Some(at));
    assert_eq!(consensus::Network::MainNetwork.activation_height(NetworkUpgrade::Nu8), Some(at));
    assert!(!MAIN.is_nu_active(NetworkUpgrade::Nu8, at - 1));
    assert!(MAIN.is_nu_active(NetworkUpgrade::Nu8, at));
    assert_ne!(BranchId::for_height(&MAIN, at - 1), BranchId::Nu8);
    for h in [NU8, NU8 + 1, NU8 + 100_000] {
        assert_eq!(BranchId::for_height(&MAIN, BlockHeight::from_u32(h)), BranchId::Nu8, "{h}");
    }
    assert_eq!(u32::from(BranchId::Nu8), u32::from(BranchId::for_height(&MAIN, at)));
}

/// The node's NU8 height is checked, never adopted, on Mainnet.
#[test]
fn a_mainnet_node_must_activate_nu8_at_the_same_height() {
    use crate::net::check_mainnet_node;
    assert_eq!(check_mainnet_node(Some(NU8)).unwrap(), None);
    let e = check_mainnet_node(Some(NU8 + 1)).unwrap_err().to_string();
    assert!(e.contains("3685001") && e.contains("3685000"), "{e}");
    // A node without NU8 (Zakura 1.9.x) is a warning naming the version to run.
    let w = check_mainnet_node(None).unwrap().unwrap();
    assert!(w.contains("v1.10.0") && w.contains("3,678,627"), "{w}");
    // Mainnet's height stays Common's whatever the node says.
    assert_eq!(MAIN.activation_height(NetworkUpgrade::Nu8), Some(BlockHeight::from_u32(NU8)));
}

/// The v7 coinbase recorded on a test network fork (testdata), read at a
/// Mainnet height after activation: same branch, same parse, a coinbase.
#[test]
fn a_v7_coinbase_parses_at_a_mainnet_height_after_activation() {
    let v: serde_json::Value = serde_json::from_str(include_str!("../testdata/v7_coinbase_bonsai.json")).unwrap();
    let raw = hex::decode(v["raw"].as_str().unwrap()).unwrap();
    let height = BlockHeight::from_u32(NU8 + 3_758);
    let tx = Transaction::read(&raw[..], BranchId::for_height(&MAIN, height)).unwrap();
    assert_eq!(tx.version(), TxVersion::V7);
    assert_eq!(tx.consensus_branch_id(), BranchId::Nu8);
    assert_eq!(tx.txid().to_string(), v["txid"].as_str().unwrap());
    assert!(tx.is_coinbase());
}

/// A v7 coinbase paying our Mainnet t-address at a height after activation
/// is recorded as a coinbase with its value.
#[test]
fn a_v7_coinbase_paying_us_on_mainnet_is_a_coinbase() {
    use zcash_primitives::transaction::v7::{CoinbaseBundle, LockboxDeposit, LockboxId, V7Fields};
    use zcash_transparent::bundle::{Authorized, Bundle, TxOut};
    let dir = tempfile::tempdir().unwrap();
    let mut s = main_store(&dir, NU8 + 1_000);
    let ours = s.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().clone();
    assert!(ours.encoded.starts_with("t1"), "a Mainnet address: {}", ours.encoded);
    let height = BlockHeight::from_u32(NU8 + 500);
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
    let built = TransactionData::from_parts_v7_with_pq(
        BranchId::for_height(&MAIN, height),
        0,
        height,
        Some(bundle),
        None,
        None,
        None,
        fields,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut raw = vec![];
    built.write(&mut raw).unwrap();
    // As the scanner reads it from a Mainnet block.
    let tx = Transaction::read(&raw[..], BranchId::for_height(&MAIN, height)).unwrap();
    assert!(tx.is_coinbase());
    s.apply_tx(&MAIN, &tx, &raw, &mined(u32::from(height)), &[]).unwrap();
    let cb: Option<bool> =
        s.conn.query_row("SELECT coinbase FROM txs WHERE txid = ?1", [&tx.txid().as_ref()[..]], |r| r.get(0)).ok();
    assert_eq!(cb, Some(true), "history records the v7 coinbase as a coinbase");
    let h = s.history(0, crate::history::Filter::All).unwrap();
    let e = h.iter().find(|e| e.txid == tx.txid().to_string()).expect("in history");
    assert_eq!(e.amount_zat, paid as i64, "{e:?}");
}

/// A v7 transaction from others, with post-quantum inputs and outputs,
/// paying our Mainnet t-address after activation: parsed, and the payment to
/// us is recorded with its value (the Bonsai parts are not ours and are
/// ignored).
#[test]
fn a_v7_payment_with_bonsai_parts_from_others_is_received_on_mainnet() {
    use zcash_primitives::transaction::v7::{PqParts, PqTxIn, PqTxOut, V7Fields};
    use zcash_transparent::bundle::{Authorized, Bundle, OutPoint, TxOut};
    use zcash_transparent::pq::ParameterSet;
    let dir = tempfile::tempdir().unwrap();
    let mut s = main_store(&dir, NU8 + 1_000);
    let ours = s.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().clone();
    let height = BlockHeight::from_u32(NU8 + 600);
    const IN: u64 = 300_000_000;
    const TO_US: u64 = 120_000_000;
    const PQ_CHANGE: u64 = 179_950_000;
    let mut fields = V7Fields::default();
    // Transparent value in (the Bonsai coin) less value out is the fee.
    fields.value_deltas.transparent = ZatBalance::const_from_i64((IN - TO_US - PQ_CHANGE) as i64);
    let script = zcash_transparent::address::Script(zcash_script::script::Code(ours.script.clone()));
    let bundle = Bundle {
        vin: vec![],
        vout: vec![TxOut::new(Zatoshis::const_from_u64(TO_US), script)],
        authorization: Authorized,
    };
    // A Bonsai input's script, as others' signers write it (its contents are
    // not checked here: the node validated the block).
    let script_sig = zcash_transparent::address::Script(zcash_script::script::Code(vec![0x51; 7_858]));
    let pq = PqParts::from_parts(
        vec![PqTxIn::from_parts(OutPoint::new([8; 32], 0), script_sig, u32::MAX)],
        vec![PqTxOut::new(Zatoshis::const_from_u64(PQ_CHANGE), ParameterSet::Bonsai, [5; 32])],
    );
    let built = TransactionData::from_parts_v7_with_pq(
        BranchId::for_height(&MAIN, height),
        0,
        height + 40,
        Some(bundle),
        None,
        None,
        None,
        fields,
        Some(pq),
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut raw = vec![];
    built.write(&mut raw).unwrap();
    let tx = Transaction::read(&raw[..], BranchId::for_height(&MAIN, height)).unwrap();
    assert_eq!(tx.version(), TxVersion::V7);
    assert!(!tx.is_coinbase());
    assert_eq!(tx.pq_parts().unwrap().inputs().len(), 1);
    s.apply_tx(&MAIN, &tx, &raw, &mined(u32::from(height)), &[]).unwrap();
    let h = s.history(0, crate::history::Filter::All).unwrap();
    let e = h.iter().find(|e| e.txid == tx.txid().to_string()).expect("in history");
    assert_eq!(e.amount_zat, TO_US as i64, "{e:?}");
    assert_eq!(e.category, "receive", "{e:?}");
}

/// A normal shielded send built at a Mainnet height after activation (the
/// recorded testnet blocks, scanned by a Mainnet wallet: compact blocks name
/// no network, and the test seed's keys are re-encoded for Mainnet) is a
/// transaction for NU8 with the requested expiry and the ZIP 317 fee.
#[test]
fn a_shielded_send_after_mainnet_activation_is_built_for_nu8() {
    use crate::lean_db::LeanDb;
    use crate::send::{Job, Recipient, Source};
    let f = crate::difftest::fixture();
    let keys = crate::difftest::ufvks();
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    let from = f.blocks[0].height as u32;
    let tip = f.blocks.last().unwrap().height as u32;
    assert!(from > NU8, "the recorded heights are past Mainnet's activation");
    for (i, k) in keys.iter().enumerate() {
        store
            .add_account(AccountRow {
                id: i as u32,
                name: None,
                ufvk: k.encode(&MAIN).unwrap(),
                birthday: from,
                seed_fingerprint: None,
                zip32_index: Some(i as u32),
            })
            .unwrap();
    }
    store.start_from(from, &f.tree_state).unwrap();
    store.node_roots = f.roots.clone();
    assert_eq!(store.apply_compact(&MAIN, f.blocks.clone()).unwrap(), None, "the blocks connect");
    assert!(!store.notes.is_empty(), "the wallet found its notes");
    store.chain_tip = Some(tip);
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    let seed = Mnemonic::<English>::from_phrase(phrase).unwrap().to_seed("");
    store.accounts[0].seed_fingerprint =
        Some(zip32::fingerprint::SeedFingerprint::from_seed(&seed).unwrap().to_bytes());
    let to = keys[1].default_address(UnifiedAddressRequest::SHIELDED).unwrap().0.encode(&MAIN);
    let request = crate::send::build_request(
        MAIN,
        &[Recipient { address: to, amount: Zatoshis::const_from_u64(50_000), memo: None }],
    )
    .unwrap();
    let job = Job::Pay { request, policy: crate::wallet::default_policy(), source: Source::Shielded };
    let mut db = LeanDb::new(&mut store, MAIN);
    let u = crate::pczt_wallet::build_unsigned(&mut db, 0, std::path::Path::new("/nonexistent"), job, 100).unwrap();
    assert_eq!(u.expiry, tip + 1 + 100);
    assert_eq!(u.summary.expiry_height, tip + 1 + 100);
    assert_eq!(u.summary.branch, format!("{:?}", BranchId::Nu8));
    assert_eq!(u.summary.branch, format!("{:?}", BranchId::for_height(&MAIN, BlockHeight::from_u32(tip + 1))));
    // ZIP 317: 5,000 zatoshis per logical action (here shielded actions
    // only, padding included), at least two.
    let shape = crate::tx_size::Shape::of(&u.pczt);
    assert_eq!(shape.transparent_inputs + shape.transparent_outputs, 0);
    let actions = (shape.sapling_spends.max(shape.sapling_outputs) + shape.orchard_actions + shape.ironwood_actions)
        .max(2) as u64;
    assert_eq!(u.summary.fee_zat, actions * 5_000, "{shape:?}");
    assert_eq!(
        u.summary.outputs.iter().filter(|o| o.role == "external").map(|o| o.value_zat).collect::<Vec<_>>(),
        vec![50_000]
    );
}

/// Bonsai receiving and sending start on Mainnet with the block that
/// activates NU8, and not one block before.
#[test]
fn bonsai_starts_on_mainnet_at_activation() {
    assert!(MAIN.is_nu_active(NetworkUpgrade::Nu8, BlockHeight::from_u32(NU8)));
    let e = crate::lean_pq::active(&MAIN, NU8 - 1).unwrap_err().to_string();
    assert!(e.contains("start at NU8 (block 3685000)"), "{e}");
    crate::lean_pq::active(&MAIN, NU8).unwrap();
}

/// zcashd's rule at an upgrade boundary, on Mainnet's NU8: an expiry that
/// would cross activation is lowered to the block before it; within the last
/// blocks before it a send is refused (nodes would call it expiring soon);
/// after activation nothing changes.
#[test]
fn expiry_is_clamped_below_mainnet_nu8() {
    use crate::net::{EXPIRING_SOON_BLOCKS, clamp_expiry, next_upgrade};
    let h = BlockHeight::from_u32;
    assert_eq!(next_upgrade(&MAIN, h(NU8 - 10)), Some(("nu8", h(NU8))));
    assert_eq!(next_upgrade(&MAIN, h(NU8)), None);
    // Built 10 blocks before: the default expiry (40 blocks scaled by the spacing ratio) becomes 3,684,999.
    let target = h(NU8 - 10);
    let delta = zcash_primitives::transaction::builder::default_tx_expiry_delta(&MAIN, target);
    assert_eq!(clamp_expiry(&MAIN, target, target + delta).unwrap(), h(3_684_999));
    // An expiry that already ends before activation is kept.
    assert_eq!(clamp_expiry(&MAIN, h(NU8 - 100), h(NU8 - 60)).unwrap(), h(NU8 - 60));
    // No expiry (0) is never clamped.
    assert_eq!(clamp_expiry(&MAIN, target, h(0)).unwrap(), h(0));
    // The last blocks: refused with the height to retry at.
    for before in 1..=EXPIRING_SOON_BLOCKS {
        let e = clamp_expiry(&MAIN, h(NU8 - before), h(NU8 + 40)).unwrap_err();
        assert!(e.contains("NU8") && e.contains("3685000") && e.contains("retry"), "{e}");
    }
    assert_eq!(clamp_expiry(&MAIN, h(NU8 - 4), h(NU8 + 40)).unwrap(), h(NU8 - 1));
    // From activation, unaffected.
    for t in [NU8, NU8 + 1, NU8 + 10_000] {
        let e = h(t) + zcash_primitives::transaction::builder::default_tx_expiry_delta(&MAIN, h(t));
        assert_eq!(clamp_expiry(&MAIN, h(t), e).unwrap(), e);
    }
    // Post-quantum payments, whose expiry cannot be lowered, are refused across it.
    assert!(crate::net::check_default_expiry(&MAIN, h(NU8 - 10)).is_err());
    assert!(crate::net::check_default_expiry(&MAIN, h(NU8 - delta - 1)).is_ok());
    assert!(crate::net::check_default_expiry(&MAIN, h(NU8 - delta)).is_err());
    assert!(crate::net::check_default_expiry(&MAIN, h(NU8)).is_ok());
}

/// The recorded blocks scanned under a local network whose NU8 activates 11
/// blocks after the tip: a wallet send and an offline-signing PCZT built now
/// expire at the block before activation, under the current branch, and
/// hold their notes only until then. Built 2 blocks before, a send is refused.
#[test]
fn sends_built_just_before_an_upgrade_expire_before_it() {
    use crate::lean_db::LeanDb;
    use crate::send::{Job, Recipient, Source};
    let f = crate::difftest::fixture();
    let keys = crate::difftest::ufvks();
    let from = f.blocks[0].height as u32;
    let tip = f.blocks.last().unwrap().height as u32;
    let net = |nu8: u32| {
        let mut l = crate::net::all_at_1();
        l.nu8 = Some(BlockHeight::from_u32(nu8));
        Network::Regtest(l)
    };
    let build = |nu8: u32, expiry_blocks: Option<u32>| {
        let n = net(nu8);
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        for (i, k) in keys.iter().enumerate() {
            store
                .add_account(AccountRow {
                    id: i as u32,
                    name: None,
                    ufvk: k.encode(&n).unwrap(),
                    birthday: from,
                    seed_fingerprint: Some([1; 32]),
                    zip32_index: Some(i as u32),
                })
                .unwrap();
        }
        store.start_from(from, &f.tree_state).unwrap();
        store.node_roots = f.roots.clone();
        assert_eq!(store.apply_compact(&n, f.blocks.clone()).unwrap(), None);
        store.chain_tip = Some(tip);
        let to = keys[1].default_address(UnifiedAddressRequest::SHIELDED).unwrap().0.encode(&n);
        let request = crate::send::build_request(
            n,
            &[Recipient { address: to, amount: Zatoshis::const_from_u64(50_000), memo: None }],
        )
        .unwrap();
        let job = Job::Pay { request, policy: crate::wallet::default_policy(), source: Source::Shielded };
        let mut db = LeanDb::new(&mut store, n);
        let r = match expiry_blocks {
            Some(b) => crate::pczt_wallet::build_unsigned(&mut db, 0, std::path::Path::new("/nonexistent"), job, b)
                .map(|u| (*u.pczt.global().expiry_height(), u.summary.branch, Some(u.txid), u.expiry)),
            None => crate::lean_db::propose_pczt(&mut db, 0, job, None).map(|p| {
                (
                    *p.global().expiry_height(),
                    format!("{:?}", BranchId::try_from(*p.global().consensus_branch_id()).unwrap()),
                    None,
                    0,
                )
            }),
        };
        let held: Vec<_> = store.notes.iter().filter_map(|n| n.pending).collect();
        (r, held)
    };
    let nu8 = tip + 11;
    // A wallet send (the libraries' default expiry) and an offline-signing PCZT (100 blocks).
    let (r, _) = build(nu8, None);
    let (expiry, branch, _, _) = r.unwrap();
    assert_eq!(expiry, nu8 - 1);
    assert_ne!(branch, format!("{:?}", BranchId::Nu8), "built for the current branch");
    let (r, held) = build(nu8, Some(100));
    let (expiry, _, txid, recorded) = r.unwrap();
    assert_eq!((expiry, recorded), (nu8 - 1, nu8 - 1));
    assert!(!held.is_empty() && held.iter().all(|&(t, e)| t == *txid.unwrap().as_ref() && e == nu8 - 1), "{held:?}");
    // Two blocks before activation: refused, nothing held.
    let (r, held) = build(tip + 2, None);
    let e = r.expect_err("refused");
    assert!(e.message.contains("retry once height"), "{}", e.message);
    assert!(held.is_empty());
    // Long after activation: the libraries' expiry, unchanged.
    let (r, _) = build(from - 1_000, None);
    let (expiry, _, _, _) = r.unwrap();
    let target = BlockHeight::from_u32(tip + 1);
    let delta = zcash_primitives::transaction::builder::default_tx_expiry_delta(&net(from - 1_000), target);
    assert_eq!(expiry, tip + 1 + delta);
}
