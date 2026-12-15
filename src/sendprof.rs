//! Where a send's time goes, offline: the fixture's public test seed pays
//! from account 0 to account 1. Run with
//! `cargo test --release sendprof -- --ignored --nocapture`.

use std::time::Instant;

use bip0039::{English, Mnemonic};
use secrecy::SecretVec;
use zcash_client_backend::data_api::wallet::input_selection::{GreedyInputSelector, SpendPolicy};
use zcash_client_backend::data_api::wallet::propose_transfer;
use zcash_client_backend::fees::zip317::SingleOutputChangeStrategy;
use zcash_client_backend::fees::{DustOutputPolicy, StandardFeeRule};
use zcash_client_backend::zip321::{Payment, TransactionRequest};
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey};
use zcash_protocol::ShieldedPool;
use zcash_protocol::value::Zatoshis;

use crate::difftest::{NET, fixture, lean_store, ufvks};
use crate::lean_db::{LeanAccountId, LeanDb};

#[test]
#[ignore]
fn send_profile() {
    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let mut store = lean_store(&f, &keys, &dir.path().join("lean.sqlite"));
    store.chain_tip = Some(f.blocks.last().unwrap().height as u32);
    let seed = Mnemonic::<English>::from_phrase(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    )
    .unwrap()
    .to_seed("");
    let usk = UnifiedSpendingKey::from_seed(&NET, &seed, zip32::AccountId::ZERO).unwrap();
    let _ = SecretVec::new(seed.to_vec());
    let to = keys[1].default_address(UnifiedAddressRequest::SHIELDED).unwrap().0;
    let t = Instant::now();
    crate::send::warm_proving_key().unwrap();
    println!("proving key (once per process): {} ms", t.elapsed().as_millis());

    let mut db = LeanDb::new(&mut store, NET);
    for round in 0..4 {
        let mut ms = vec![];
        let mut lap = Instant::now();
        let mut mark = |name: &'static str, lap: &mut Instant| {
            ms.push((name, lap.elapsed().as_secs_f64() * 1e3));
            *lap = Instant::now();
        };
        {
            use orchard::tree::MerkleHashOrchard;
            let h = zcash_protocol::consensus::BlockHeight::from_u32(f.blocks.last().unwrap().height as u32);
            db.with_tree::<sapling::Node, _>(crate::lean::Pool::Sapling, |t| t.root_at_checkpoint_id(&h).unwrap())
                .unwrap();
            db.with_tree::<MerkleHashOrchard, _>(crate::lean::Pool::Orchard, |t| t.root_at_checkpoint_id(&h).unwrap())
                .unwrap();
            db.with_tree::<MerkleHashOrchard, _>(crate::lean::Pool::Ironwood, |t| t.root_at_checkpoint_id(&h).unwrap())
                .unwrap();
        }
        mark("anchor roots (3 pools)", &mut lap);
        let request = TransactionRequest::new(vec![Payment::without_memo(
            to.to_zcash_address(zcash_protocol::consensus::NetworkType::Test),
            Zatoshis::const_from_u64(10_000 + round),
        )])
        .unwrap();
        let change = SingleOutputChangeStrategy::new(
            StandardFeeRule::Zip317,
            None,
            ShieldedPool::Ironwood,
            DustOutputPolicy::default(),
        );
        let proposal = propose_transfer::<_, _, _, _, std::convert::Infallible>(
            &mut db,
            &NET,
            LeanAccountId(0),
            &GreedyInputSelector::new(),
            &change,
            request,
            crate::wallet::default_policy(),
            &SpendPolicy::shielded_pools([ShieldedPool::Orchard, ShieldedPool::Ironwood]),
            None,
            None,
        )
        .map_err(|e| e.to_string())
        .unwrap();
        mark("propose (note selection, fee)", &mut lap);
        let pczt =
            crate::lean_db::lean_pczt(&mut db, LeanAccountId(0), &proposal, None).map_err(|e| e.message).unwrap();
        mark("pczt (witnesses, build)", &mut lap);
        let (pczt, _) =
            crate::send::prove_pczt(pczt, std::path::Path::new("/nonexistent")).map_err(|e| e.message).unwrap();
        mark("prove", &mut lap);
        let pczt = crate::send::sign_pczt(pczt, &usk, &[]).map_err(|e| e.message).unwrap();
        mark("sign", &mut lap);
        let vk = crate::send::orchard_vk().map_err(|e| e.message).unwrap();
        let finalized = pczt::roles::spend_finalizer::SpendFinalizer::new(pczt.clone()).finalize_spends().unwrap();
        let tx = pczt::roles::tx_extractor::TransactionExtractor::new(finalized).with_orchard(&vk).extract().unwrap();
        mark("extract (verifies the proof)", &mut lap);
        let mut raw = vec![];
        tx.write(&mut raw).unwrap();
        mark("serialize", &mut lap);
        let bound = crate::tx_size::Shape::of(&pczt).bytes();
        assert!(bound >= raw.len() && bound < raw.len() + raw.len() / 10, "bound {bound} vs real {}", raw.len());
        if round == 3 {
            let signed = crate::send::Signed {
                pczt: Some(pczt),
                pq: None,
                txid: tx.txid(),
                raw: raw.clone(),
                expiry_height: u32::from(tx.expiry_height()),
                sapling: None,
                parent: None,
            };
            crate::send::commit_to::<_, crate::lean_db::LeanNoteRef>(&mut db, NET, signed)
                .map_err(|e| e.message)
                .unwrap();
            mark("commit (verifies again, stores)", &mut lap);
        }
        let total: f64 = ms.iter().map(|m| m.1).sum();
        println!(
            "round {round}: {} actions, {} bytes, total {total:.0} ms",
            proposal.steps().first().shielded_inputs().map_or(0, |i| i.notes().len()),
            raw.len()
        );
        for (name, v) in ms {
            println!("  {name:32} {v:7.1} ms");
        }
    }
}

/// A payment to a TEX address (ZIP 320) is a shielded payment to a one-time
/// address of ours, then exactly that output, alone, to the TEX address. Built
/// offline from the fixture: account 0 pays account 1's first transparent key.
#[test]
fn a_tex_payment_is_a_hop_then_a_transparent_only_payment() {
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::{BlockHeight, BranchId};
    use zcash_transparent::address::TransparentAddress;
    use zcash_transparent::keys::{IncomingViewingKey as _, NonHardenedChildIndex};

    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let mut store = lean_store(&f, &keys, &dir.path().join("lean.sqlite"));
    let tip = f.blocks.last().unwrap().height as u32;
    store.chain_tip = Some(tip);
    let seed = Mnemonic::<English>::from_phrase(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    )
    .unwrap()
    .to_seed("");
    let seed = SecretVec::new(seed.to_vec());
    let TransparentAddress::PublicKeyHash(hash) =
        keys[1].p2pkh().unwrap().derive_external_ivk().unwrap().derive_address(NonHardenedChildIndex::ZERO).unwrap()
    else {
        panic!("P2PKH expected")
    };
    let tex = zcash_keys::address::Address::Tex(hash).encode(&NET);
    let before = store.balances(0, crate::wallet::default_policy()).unwrap();

    let mut db = LeanDb::new(&mut store, NET);
    let job = crate::send::Job::PayTex {
        tex: hash,
        amount: Zatoshis::const_from_u64(50_000),
        policy: crate::wallet::default_policy(),
    };
    let mut pay = crate::lean_db::build_signed(&mut db, 0, &seed, std::path::Path::new("/nonexistent"), job).unwrap();
    let hop = *pay.parent.take().expect("the hop transaction");
    let branch = BranchId::for_height(&NET, BlockHeight::from_u32(tip + 1));
    let tx1 = Transaction::read(&hop.raw[..], branch).unwrap();
    let tx2 = Transaction::read(&pay.raw[..], branch).unwrap();

    // The hop pays amount + the hop's fee to one of our one-time addresses.
    let hop_out = tx1.transparent_bundle().unwrap().vout.iter().position(|o| u64::from(o.value()) == 60_000).unwrap();
    let hop_script = tx1.transparent_bundle().unwrap().vout[hop_out].script_pubkey().0.0.clone();
    let a = db.store.taddr_by_script(&hop_script).expect("the hop address is ours");
    assert_eq!(a.scope, crate::lean_t::EPHEMERAL);
    // The payment spends exactly that output, has no shielded part, no change.
    let b = tx2.transparent_bundle().unwrap();
    assert_eq!(b.vin.len(), 1);
    assert_eq!(*b.vin[0].prevout().hash(), *hop.txid.as_ref());
    assert_eq!(b.vin[0].prevout().n(), hop_out as u32);
    assert_eq!(b.vout.len(), 1);
    assert_eq!(u64::from(b.vout[0].value()), 50_000);
    assert_eq!(b.vout[0].script_pubkey().0.0, crate::wallet::script_bytes(&TransparentAddress::PublicKeyHash(hash)));
    assert!(tx2.sapling_bundle().is_none() && tx2.orchard_bundle().is_none() && tx2.ironwood_bundle().is_none());

    // Committed in order: history shows the payment to the TEX address with the
    // hop's fee, and the hop as a fee-only step; the hop output is held.
    let (hop_txid, pay_txid) = (hop.txid, pay.txid);
    crate::send::commit_to::<_, crate::lean_db::LeanNoteRef>(&mut db, NET, hop).unwrap();
    crate::send::commit_to::<_, crate::lean_db::LeanNoteRef>(&mut db, NET, pay).unwrap();
    let h = store.history(0, crate::history::Filter::All).unwrap();
    let payment: Vec<_> = h.iter().filter(|e| e.txid == pay_txid.to_string()).collect();
    assert_eq!(payment.len(), 1, "{payment:?}");
    assert_eq!(
        (payment[0].category, payment[0].address.as_deref(), payment[0].amount_zat, payment[0].fee_zat),
        ("send", Some(tex.as_str()), -50_000, Some(-10_000))
    );
    let step: Vec<_> = h.iter().filter(|e| e.txid == hop_txid.to_string()).collect();
    assert!(step.iter().all(|e| e.amount_zat == 0 && e.category == "send"), "{step:?}");
    let held: u32 = store
        .conn
        .query_row("SELECT COUNT(*) FROM held_outpoints WHERE txid = ?1", [&hop_txid.as_ref()[..]], |r| r.get(0))
        .unwrap();
    assert_eq!(held, 1);
    let after = store.balances(0, crate::wallet::default_policy()).unwrap();
    let total = |b: &crate::lean_m::LeanBalances| b.spendable + b.pending + b.transparent_spendable;
    let fee1 = -step[0].fee_zat.unwrap() as u64;
    assert_eq!(total(&before) - total(&after), 50_000 + 10_000 + fee1, "{before:?} -> {after:?}");
}

fn fixture_seed() -> SecretVec<u8> {
    let seed = Mnemonic::<English>::from_phrase(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    )
    .unwrap()
    .to_seed("");
    SecretVec::new(seed.to_vec())
}

/// A shielded payment of `zats` from account 0 to account 1.
fn pay_job(keys: &[zcash_keys::keys::UnifiedFullViewingKey], zats: u64) -> crate::send::Job {
    let to = keys[1].default_address(UnifiedAddressRequest::SHIELDED).unwrap().0.encode(&NET);
    let request = crate::send::build_request(
        NET,
        &[crate::send::Recipient { address: to, amount: Zatoshis::from_u64(zats).unwrap(), memo: None }],
    )
    .unwrap();
    crate::send::Job::Pay { request, policy: crate::wallet::default_policy(), source: crate::send::Source::Shielded }
}

/// The node store anchors a send where the SDK store does: the tip less the
/// trusted confirmations (three by default), so a reorg of up to three blocks
/// cannot invalidate it. Built offline from the fixture.
#[test]
fn a_send_is_anchored_three_blocks_below_the_tip() {
    use orchard::tree::MerkleHashOrchard;
    use zcash_client_backend::data_api::WalletRead;
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::{BlockHeight, BranchId};

    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let mut store = lean_store(&f, &keys, &dir.path().join("lean.sqlite"));
    let tip = store.scanned_height().unwrap();
    store.chain_tip = Some(tip);
    let mut db = LeanDb::new(&mut store, NET);
    for (trusted, depth) in [(1, 1), (3, 3), (10, 10)] {
        let (target, anchor) =
            db.get_target_and_anchor_heights(std::num::NonZeroU32::new(trusted).unwrap()).unwrap().unwrap();
        assert_eq!(u32::from(target), tip + 1);
        assert_eq!(u32::from(anchor), tip - depth, "trusted {trusted}");
    }

    let signed = crate::lean_db::build_signed(
        &mut db,
        0,
        &fixture_seed(),
        std::path::Path::new("/nonexistent"),
        pay_job(&keys, 10_000),
    )
    .unwrap();
    let tx = Transaction::read(&signed.raw[..], BranchId::for_height(&NET, BlockHeight::from_u32(tip + 1))).unwrap();
    let at = BlockHeight::from_u32(tip - 3);
    let mut anchors = 0;
    if let Some(b) = tx.orchard_bundle() {
        let root = db.with_tree::<MerkleHashOrchard, _>(crate::lean::Pool::Orchard, |t| t.root_at_checkpoint_id(&at));
        assert_eq!(Some(*b.anchor()), root.unwrap().unwrap().map(orchard::Anchor::from), "orchard anchor");
        anchors += 1;
    }
    if let Some(b) = tx.ironwood_bundle() {
        let root = db.with_tree::<MerkleHashOrchard, _>(crate::lean::Pool::Ironwood, |t| t.root_at_checkpoint_id(&at));
        assert_eq!(Some(*b.anchor()), root.unwrap().unwrap().map(orchard::Anchor::from), "ironwood anchor");
        anchors += 1;
    }
    assert!(anchors > 0, "the payment has a shielded bundle");
}

/// A send the node refused for an unknown anchor (its block was reorged away)
/// is dropped: its inputs are released and it is no longer rebroadcast. The
/// replacement built under the same key spends the same inputs, so the two can
/// never both be mined.
#[test]
fn an_invalid_send_is_replaced_from_its_own_inputs() {
    use crate::wstore::WalletOps;

    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let mut store = lean_store(&f, &keys, &dir.path().join("lean.sqlite"));
    let tip = store.scanned_height().unwrap();
    store.chain_tip = Some(tip);
    let seed = fixture_seed();
    let params = std::path::Path::new("/nonexistent");
    let mut ops = crate::wstore::LeanOps { store: &mut store, network: NET, account: Some(0) };

    let first = ops.build_signed(&seed, params, pay_job(&keys, 20_000)).unwrap();
    let (txid1, raw1) = (first.txid, first.raw.clone());
    ops.commit(first).unwrap();
    let held = |s: &crate::lean::Store, t: &zcash_primitives::transaction::TxId| {
        s.notes.iter().filter(|n| n.pending.is_some_and(|(p, _)| p == *t.as_ref())).count()
    };
    assert!(held(ops.store, &txid1) > 0, "the send holds its inputs");

    let second = ops.build_replacement(&seed, params, pay_job(&keys, 20_000), &[(txid1, raw1.clone())]).unwrap();
    assert_ne!(second.txid, txid1);
    let branch = zcash_protocol::consensus::BranchId::for_height(
        &NET,
        zcash_protocol::consensus::BlockHeight::from_u32(tip + 1),
    );
    let spent = |raw: &[u8]| crate::send::spent_inputs(raw, branch).unwrap();
    assert!(crate::send::shares_an_input_with_each(&[spent(&raw1)], &spent(&second.raw)), "shares an input");
    assert!(ops.store.prefer_spends.is_empty(), "the preference lasts one build");
    assert_eq!(held(ops.store, &txid1), 0, "the invalid send's inputs are released");
    let (txid2, raw2) = (second.txid, second.raw.clone());
    ops.commit(second).unwrap();
    assert!(held(ops.store, &txid2) > 0, "the replacement holds them");

    // The replacement became invalid too: the next one must conflict with both.
    let family = [(txid1, raw1.clone()), (txid2, raw2.clone())];
    let third = ops.build_replacement(&seed, params, pay_job(&keys, 20_000), &family).unwrap();
    assert!(crate::send::shares_an_input_with_each(&[spent(&raw1), spent(&raw2)], &spent(&third.raw)));
    assert_eq!(held(ops.store, &txid2), 0, "the second one's inputs are released too");

    // The invalid send is neither rebroadcast nor kept as ours.
    let dropped: u32 = ops
        .store
        .conn
        .query_row("SELECT dropped FROM sent_txs WHERE txid = ?1", [&txid1.as_ref()[..]], |r| r.get(0))
        .unwrap();
    assert_eq!(dropped, 1);
}

/// The shielded anchors of `raw` are the store's tree roots `depth` blocks
/// below `tip`.
fn assert_anchored(db: &LeanDb<'_>, raw: &[u8], tip: u32, depth: u32, what: &str) {
    use orchard::tree::MerkleHashOrchard;
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::{BlockHeight, BranchId};
    let tx = Transaction::read(raw, BranchId::for_height(&NET, BlockHeight::from_u32(tip + 1))).unwrap();
    let at = BlockHeight::from_u32(tip - depth);
    let mut anchors = 0;
    if let Some(b) = tx.orchard_bundle() {
        let root = db.with_tree::<MerkleHashOrchard, _>(crate::lean::Pool::Orchard, |t| t.root_at_checkpoint_id(&at));
        assert_eq!(Some(*b.anchor()), root.unwrap().unwrap().map(orchard::Anchor::from), "{what}: orchard anchor");
        anchors += 1;
    }
    if let Some(b) = tx.ironwood_bundle() {
        let root = db.with_tree::<MerkleHashOrchard, _>(crate::lean::Pool::Ironwood, |t| t.root_at_checkpoint_id(&at));
        assert_eq!(Some(*b.anchor()), root.unwrap().unwrap().map(orchard::Anchor::from), "{what}: ironwood anchor");
        anchors += 1;
    }
    assert!(anchors > 0, "{what}: has a shielded bundle");
}

/// Payout batch transactions, consolidation and sweeps are anchored like any
/// send: three blocks below the tip. A payout transaction found invalid is
/// rebuilt under its key from its own inputs, so the original and its
/// replacement can never both be mined.
#[test]
fn payouts_and_note_spends_are_reorg_safe() {
    use crate::wstore::WalletOps;

    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let mut store = lean_store(&f, &keys, &dir.path().join("lean.sqlite"));
    let tip = store.scanned_height().unwrap();
    store.chain_tip = Some(tip);
    let seed = fixture_seed();
    let params = std::path::Path::new("/nonexistent");
    let to = keys[1].default_address(UnifiedAddressRequest::SHIELDED).unwrap().0.encode(&NET);
    let payout = || crate::send::Job::Payout {
        request: crate::send::build_request(
            NET,
            &[crate::send::Recipient { address: to.clone(), amount: Zatoshis::from_u64(15_000).unwrap(), memo: None }],
        )
        .unwrap(),
        policy: crate::wallet::default_policy(),
        max_fee_zat: None,
    };
    let own = keys[0].default_address(UnifiedAddressRequest::SHIELDED).unwrap().0;
    let notes: Vec<crate::lean_db::LeanNoteRef> = store
        .notes
        .iter()
        .filter(|n| n.account == 0 && n.spent.is_none() && n.height + 3 <= tip)
        .map(|n| crate::lean_db::LeanNoteRef { pool: n.pool as u8, position: n.position })
        .take(2)
        .collect();
    assert!(!notes.is_empty(), "the fixture has notes below the anchor");
    {
        let mut db = LeanDb::new(&mut store, NET);
        let paid = crate::lean_db::build_signed(&mut db, 0, &seed, params, payout()).unwrap();
        assert_anchored(&db, &paid.raw, tip, 3, "payout");
        let spend = crate::send::Job::SpendNotes {
            notes,
            to: zcash_keys::address::Address::Unified(Box::new(own)),
            max_fee_zat: None,
        };
        let moved = crate::lean_db::build_signed(&mut db, 0, &seed, params, spend).unwrap();
        assert_anchored(&db, &moved.raw, tip, 3, "consolidation/sweep");
    }

    let mut ops = crate::wstore::LeanOps { store: &mut store, network: NET, account: Some(0) };
    let first = ops.build_signed(&seed, params, payout()).unwrap();
    let (txid1, raw1) = (first.txid, first.raw.clone());
    ops.commit(first).unwrap();
    let again = ops.build_replacement(&seed, params, payout(), &[(txid1, raw1.clone())]).unwrap();
    assert_ne!(again.txid, txid1);
    let branch = zcash_protocol::consensus::BranchId::for_height(
        &NET,
        zcash_protocol::consensus::BlockHeight::from_u32(tip + 1),
    );
    let spent = |raw: &[u8]| crate::send::spent_inputs(raw, branch).unwrap();
    assert!(
        crate::send::shares_an_input_with_each(&[spent(&raw1)], &spent(&again.raw)),
        "the payout replacement spends an input of the invalid one"
    );
}

/// A send dropped as invalid frees its inputs (the balance is what it was
/// before the send), stays in history while zipherd watches it, and a second
/// drop never releases inputs the mempool scan held again.
#[test]
fn a_dropped_send_frees_its_inputs_once_and_stays_in_history() {
    use crate::wstore::WalletOps;
    use zcash_primitives::transaction::Transaction;

    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let mut store = lean_store(&f, &keys, &dir.path().join("lean.sqlite"));
    let tip = store.scanned_height().unwrap();
    store.chain_tip = Some(tip);
    let total = |s: &crate::lean::Store| s.balances(0, crate::wallet::default_policy()).unwrap().total();
    let before = total(&store);
    let seed = fixture_seed();
    let mut ops = crate::wstore::LeanOps { store: &mut store, network: NET, account: Some(0) };
    let sent = ops.build_signed(&seed, std::path::Path::new("/nonexistent"), pay_job(&keys, 20_000)).unwrap();
    let (txid, raw) = (sent.txid, sent.raw.clone());
    ops.commit(sent).unwrap();
    assert!(total(&store) < before, "the payment and fee are gone");

    assert!(store.drop_dead_send(*txid.as_ref()).unwrap() > 0);
    assert_eq!(total(&store), before, "inputs spendable again; its change is not counted too");
    let empty = std::collections::HashSet::new();
    store.drop_gone(&empty, &empty).unwrap();
    let h = store.history(0, crate::history::Filter::All).unwrap();
    assert!(h.iter().any(|e| e.txid == txid.to_string()), "still in history");

    // It came back to the mempool: the scan holds its inputs again; a second
    // drop leaves them held.
    let branch = zcash_protocol::consensus::BranchId::for_height(
        &NET,
        zcash_protocol::consensus::BlockHeight::from_u32(tip + 1),
    );
    let tx = Transaction::read(&raw[..], branch).unwrap();
    let held = store.hold_spent_by(&tx).unwrap();
    assert!(held > 0);
    assert_eq!(store.drop_dead_send(*txid.as_ref()).unwrap(), 0, "already dropped");
    assert!(store.notes.iter().any(|n| n.pending.is_some_and(|(p, _)| p == *txid.as_ref())), "still held");
}

/// O was dropped as invalid and R replaced it, holding a shared input. When O
/// shows up again (mempool scan or revival), R keeps its holds: releasing O
/// never frees what R spends. A drop is refused unless the send log says the
/// send is invalid.
#[test]
fn a_live_replacement_keeps_its_holds_when_the_original_comes_back() {
    use crate::wstore::WalletOps;
    use zcash_primitives::transaction::Transaction;

    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let mut store = lean_store(&f, &keys, &dir.path().join("lean.sqlite"));
    let tip = store.scanned_height().unwrap();
    store.chain_tip = Some(tip);
    let seed = fixture_seed();
    let params = std::path::Path::new("/nonexistent");
    let branch = zcash_protocol::consensus::BranchId::for_height(
        &NET,
        zcash_protocol::consensus::BlockHeight::from_u32(tip + 1),
    );
    let mut ops = crate::wstore::LeanOps { store: &mut store, network: NET, account: Some(0) };
    let o = ops.build_signed(&seed, params, pay_job(&keys, 20_000)).unwrap();
    let (o_id, o_raw) = (o.txid, o.raw.clone());
    ops.commit(o).unwrap();
    // Not invalid in the send log: nothing is released.
    assert!(!ops.drop_dead_send(&o_id, "pending").unwrap());
    assert!(!ops.drop_dead_send(&o_id, "accepted").unwrap());
    let holder = |s: &crate::lean::Store, t: &zcash_primitives::transaction::TxId| {
        s.notes.iter().filter(|n| n.pending.is_some_and(|(p, _)| p == *t.as_ref())).count()
    };
    assert!(holder(ops.store, &o_id) > 0, "still held by O");

    let r = ops.build_replacement(&seed, params, pay_job(&keys, 20_000), &[(o_id, o_raw.clone())]).unwrap();
    let r_id = r.txid;
    ops.commit(r).unwrap();
    let r_holds = holder(ops.store, &r_id);
    assert!(r_holds > 0);

    // O seen again: its shared inputs stay R's.
    let tx = Transaction::read(&o_raw[..], branch).unwrap();
    store.hold_spent_by(&tx).unwrap();
    assert_eq!(holder(&store, &r_id), r_holds, "no hold moved from R to O");
    store.revive_sent(&o_raw, branch).unwrap();
    assert_eq!(holder(&store, &r_id), r_holds, "nor on revival");
    // Releasing O frees nothing R holds.
    crate::pczt_wallet::release(&mut store, *o_id.as_ref()).unwrap();
    assert_eq!(holder(&store, &r_id), r_holds);
}

/// The history write after a send is recorded fails (a full disk, say): the
/// send and the holds on its inputs are already on disk, so the commit
/// succeeds and the send is broadcast, never abandoned with its inputs held.
#[test]
fn a_send_whose_history_write_fails_stays_committed() {
    use crate::wstore::WalletOps;

    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let mut store = lean_store(&f, &keys, &dir.path().join("lean.sqlite"));
    store.chain_tip = Some(store.scanned_height().unwrap());
    let mut ops = crate::wstore::LeanOps { store: &mut store, network: NET, account: Some(0) };
    let generation = ops.generation();
    let signed =
        ops.build_signed(&fixture_seed(), std::path::Path::new("/nonexistent"), pay_job(&keys, 20_000)).unwrap();
    let txid = signed.txid;
    ops.store
        .conn
        .execute_batch(
            "CREATE TEMP TRIGGER no_history BEFORE INSERT ON txs BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
        )
        .unwrap();
    let sends = std::sync::Mutex::new(crate::store::Store::open(&dir.path().join("sends.sqlite")).unwrap());
    let built = crate::send_rpc::record_and_commit(
        &mut ops,
        &sends,
        crate::send_rpc::Record { key: None, generation, replacing: None, anchor: None, network: NET },
        signed,
    )
    .unwrap();
    assert_eq!(built.txid, txid.to_string());
    assert_eq!(sends.lock().unwrap().status(&built.txid).unwrap().unwrap().state, "pending");
    assert!(ops.has_tx(&txid).unwrap());
    assert!(ops.store.notes.iter().any(|n| n.pending.is_some_and(|(p, _)| p == *txid.as_ref())), "inputs held");
}

/// Wallet operations whose commit stores the transaction and then reports an
/// error, as a write after the transaction's own could.
struct FailsAfterStoring<'a>(crate::wstore::LeanOps<'a>);

impl crate::wstore::WalletOps for FailsAfterStoring<'_> {
    fn has_account(&self) -> anyhow::Result<bool> {
        self.0.has_account()
    }
    fn ufvk(&self) -> anyhow::Result<Option<zcash_keys::keys::UnifiedFullViewingKey>> {
        self.0.ufvk()
    }
    fn scanned_height(&self) -> anyhow::Result<Option<u32>> {
        self.0.scanned_height()
    }
    fn node_tip(&self) -> anyhow::Result<Option<u32>> {
        self.0.node_tip()
    }
    fn scan_token(&self) -> anyhow::Result<i64> {
        self.0.scan_token()
    }
    fn block_hash_hex(&self, height: u32) -> anyhow::Result<Option<String>> {
        self.0.block_hash_hex(height)
    }
    fn height_of_block(&self, display_hash: &str) -> anyhow::Result<Option<u32>> {
        self.0.height_of_block(display_hash)
    }
    fn balances(
        &self,
        policy: zcash_client_backend::data_api::wallet::ConfirmationsPolicy,
    ) -> anyhow::Result<crate::wallet::Balances> {
        self.0.balances(policy)
    }
    fn set_node_tip(&mut self, tip: u32) {
        self.0.set_node_tip(tip)
    }
    fn new_address(&mut self) -> anyhow::Result<String> {
        self.0.new_address()
    }
    fn new_transparent_address(&mut self) -> anyhow::Result<String> {
        self.0.new_transparent_address()
    }
    fn new_pq_address(&mut self, seed: &SecretVec<u8>) -> anyhow::Result<String> {
        self.0.new_pq_address(seed)
    }
    fn address_for_account(
        &mut self,
        kind: crate::parity_rpc::AddressKind,
        index: Option<u128>,
    ) -> anyhow::Result<(String, u128, Vec<&'static str>)> {
        self.0.address_for_account(kind, index)
    }
    fn handed_out_addresses(&self) -> anyhow::Result<Vec<String>> {
        self.0.handed_out_addresses()
    }
    fn transparent_receivers(&self) -> anyhow::Result<crate::wstore::Receivers> {
        self.0.transparent_receivers()
    }
    fn history(&self, filter: crate::history::Filter<'_>) -> anyhow::Result<Vec<crate::history::Entry>> {
        self.0.history(filter)
    }
    fn raw_tx(&self, txid: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
        self.0.raw_tx(txid)
    }
    fn tx_height(&self, txid: &zcash_protocol::TxId) -> anyhow::Result<Option<u32>> {
        self.0.tx_height(txid)
    }
    fn has_tx(&self, txid: &zcash_protocol::TxId) -> anyhow::Result<bool> {
        self.0.has_tx(txid)
    }
    fn spendable_utxos(
        &mut self,
        addrs: &[zcash_transparent::address::TransparentAddress],
        minconf: u32,
    ) -> anyhow::Result<Vec<crate::wstore::UtxoRow>> {
        self.0.spendable_utxos(addrs, minconf)
    }
    fn prepare(
        &mut self,
        seed: &SecretVec<u8>,
        sapling_params: &std::path::Path,
        job: crate::send::Job,
    ) -> Result<crate::send::Prepared, crate::send::SendError> {
        self.0.prepare(seed, sapling_params, job)
    }
    fn check_anchor(
        &mut self,
        height: u32,
        node: &zcash_client_backend::data_api::chain::ChainState,
    ) -> anyhow::Result<()> {
        self.0.check_anchor(height, node)
    }
    fn generation(&self) -> u64 {
        self.0.generation()
    }
    fn still_valid(&self, generation: u64, signed: &crate::send::Signed) -> Result<(), crate::send::SendError> {
        self.0.still_valid(generation, signed)
    }
    fn commit(&mut self, signed: crate::send::Signed) -> Result<(), crate::send::SendError> {
        self.0.commit(signed)?;
        Err(crate::send::wallet_err("simulated error after storing"))
    }
}

/// A commit that reports an error after the wallet stored the transaction
/// (with the holds on its inputs) is a committed send: it is kept for
/// broadcast, not abandoned while the wallet keeps its inputs held.
#[test]
fn a_send_the_wallet_kept_after_a_commit_error_is_not_abandoned() {
    use crate::wstore::WalletOps;

    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let mut store = lean_store(&f, &keys, &dir.path().join("lean.sqlite"));
    store.chain_tip = Some(store.scanned_height().unwrap());
    let mut ops = FailsAfterStoring(crate::wstore::LeanOps { store: &mut store, network: NET, account: Some(0) });
    let generation = ops.0.generation();
    let signed =
        ops.0.build_signed(&fixture_seed(), std::path::Path::new("/nonexistent"), pay_job(&keys, 20_000)).unwrap();
    let txid = signed.txid;
    let sends = std::sync::Mutex::new(crate::store::Store::open(&dir.path().join("sends.sqlite")).unwrap());
    let built = crate::send_rpc::record_and_commit(
        &mut ops,
        &sends,
        crate::send_rpc::Record { key: None, generation, replacing: None, anchor: None, network: NET },
        signed,
    )
    .unwrap();
    assert_eq!(built.txid, txid.to_string());
    assert_eq!(sends.lock().unwrap().status(&built.txid).unwrap().unwrap().state, "pending");
    assert!(ops.has_tx(&txid).unwrap());
}
