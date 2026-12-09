//! Ledger tests. The device tests run against Speculos (Ledger's emulator)
//! running the official Zcash app, and are skipped unless it is named:
//!
//! - `ZIPHERD_SPECULOS_APDU` / `ZIPHERD_SPECULOS_API` (`host:port`): an
//!   emulator with Speculos' default seed. Keys and viewing keys from the
//!   device must equal zipherd's own derivation from that seed.
//! - `ZIPHERD_SPECULOS_FIXTURE_APDU` / `ZIPHERD_SPECULOS_FIXTURE_API`: an
//!   emulator running the testnet build of the app with the public test seed of
//!   zipherd's testnet fixture ("abandon … art"). zipherd's watch-only wallet
//!   builds a real PCZT from the fixture's notes, the device signs it, and the
//!   signed PCZT is combined and finalized into a transaction.
//!
//! The rest (packet framing of a fixture PCZT) runs everywhere.

use bip0039::{English, Mnemonic};
use secrecy::{ExposeSecret, SecretVec};
use zcash_keys::encoding::AddressCodec;
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_protocol::consensus::{Network, NetworkConstants};
use zcash_protocol::value::Zatoshis;
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::keys::{NonHardenedChildIndex, TransparentKeyScope};

use super::app::{HARDENED, LedgerZcash, ins};
use super::pczt::{P2_FINISHED, SignerAccount, packets};
use super::speculos::{SPECULOS_DEFAULT_MNEMONIC, Speculos};
use crate::difftest::{NET, fixture, lean_store, ufvks};
use crate::lean::Store;
use crate::pczt_wallet;
use crate::send::{Job, Recipient, Source};

const FIXTURE_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

fn seed(phrase: &str) -> SecretVec<u8> {
    SecretVec::new(Mnemonic::<English>::from_phrase(phrase).unwrap().to_seed("").to_vec())
}

fn fingerprint(phrase: &str) -> [u8; 32] {
    zip32::fingerprint::SeedFingerprint::from_seed(seed(phrase).expose_secret()).unwrap().to_bytes()
}

/// The fixture's store with account 0 watch-only, knowing its seed
/// fingerprint (as `init --viewing-key --seed-fingerprint` makes it).
fn watch_only_store(dir: &std::path::Path) -> (Store, Vec<UnifiedFullViewingKey>) {
    let f = fixture();
    let keys = ufvks();
    let mut store = lean_store(&f, &keys, &dir.join("lean.sqlite"));
    store.chain_tip = Some(f.blocks.last().unwrap().height as u32);
    store.accounts[0].seed_fingerprint = Some(fingerprint(FIXTURE_PHRASE));
    (store, keys)
}

/// An unsigned PCZT of account 0 paying `zat` to account 1, as
/// `walletcreatefundedpczt` builds it, and the copy a signer gets.
fn unsigned_pczt(store: &mut Store, keys: &[UnifiedFullViewingKey], zat: u64) -> (pczt_wallet::Unsigned, pczt::Pczt) {
    let to = keys[1].default_address(UnifiedAddressRequest::SHIELDED).unwrap().0.encode(&NET);
    let request = crate::send::build_request(
        NET,
        &[Recipient { address: to, amount: Zatoshis::const_from_u64(zat), memo: None }],
    )
    .unwrap();
    let job = Job::Pay { request, policy: crate::wallet::default_policy(), source: Source::Shielded };
    let mut db = crate::lean_db::LeanDb::new(store, NET);
    let u = pczt_wallet::build_unsigned(&mut db, 0, std::path::Path::new("/nonexistent"), job, 100).unwrap();
    let view = pczt_wallet::signer_view(&u.pczt);
    (u, view)
}

fn fixture_account() -> SignerAccount {
    SignerAccount { seed_fingerprint: fingerprint(FIXTURE_PHRASE), account: 0, coin_type: NET.coin_type() }
}

#[test]
fn a_fixture_pczt_streams_in_the_apps_framing() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys) = watch_only_store(dir.path());
    let (_, view) = unsigned_pczt(&mut store, &keys, 50_000);
    let (stream, which) = packets(&view, &fixture_account()).unwrap();

    assert!(stream.iter().all(|p| p.data.len() <= 255));
    // Header first and once; the bundle commands in their fixed order.
    assert_eq!(stream[0].ins, ins::PCZT_HEADER);
    assert_eq!(&stream[0].data[..4], b"PCZT");
    let order: Vec<u8> = stream.iter().map(|p| p.ins).fold(vec![], |mut v, i| {
        if v.last() != Some(&i) {
            v.push(i);
        }
        v
    });
    let tx_version = u32::from_le_bytes(stream[0].data[8..12].try_into().unwrap());
    let mut expected =
        vec![ins::PCZT_HEADER, ins::PCZT_TRANSPARENT_INPUT, ins::PCZT_TRANSPARENT_OUTPUT, ins::PCZT_ORCHARD_ACTION];
    if tx_version == 6 {
        expected.push(ins::PCZT_IRONWOOD_ACTION);
    }
    assert_eq!(order, expected);
    eprintln!("V{tx_version}, {} packets, signs {which:?}", stream.len());
    // Exactly the last packet finishes the PCZT.
    let finished: Vec<usize> = stream.iter().enumerate().filter(|(_, p)| p.p2 == P2_FINISHED).map(|(i, _)| i).collect();
    assert_eq!(finished, vec![stream.len() - 1]);
    // It spends shielded notes of account 0: the device will sign them.
    assert!(which.transparent.is_empty());
    assert!(!(which.orchard.is_empty() && which.ironwood.is_empty()), "{which:?}");

    // Another seed's account cannot be named for its spends.
    let other = SignerAccount { seed_fingerprint: [9; 32], ..fixture_account() };
    let e = packets(&view, &other).map(|_| ()).unwrap_err();
    assert!(e.to_string().contains("another seed or account"), "{e}");
}

fn device_network(app_name: &str) -> Network {
    if app_name.contains("Test") { Network::TestNetwork } else { Network::MainNetwork }
}

#[test]
fn speculos_app_config_keys_and_viewing_keys_match_zipherds_derivation() {
    let Some(sp) = Speculos::from_env("ZIPHERD_SPECULOS") else {
        eprintln!("ZIPHERD_SPECULOS_APDU/_API not set: Ledger emulator test skipped");
        return;
    };
    let mut probe = LedgerZcash::new(sp.transport(), 133);
    let info = probe.app_info().unwrap();
    eprintln!("app: {info:?}");
    assert!(info.name.starts_with("Zcash"), "{info:?}");
    let config = probe.app_config().unwrap();
    eprintln!("config: {config:?}");
    let (a, b, c) = config.version;
    assert_eq!(format!("{a}.{b}.{c}"), info.version);
    assert!((a, b) >= (3, 11), "PCZT signing with user-address extensions needs app 3.11+");
    drop(probe);

    let net = device_network(&info.name);
    let mut dev = LedgerZcash::new(sp.transport(), net.coin_type());
    let usk =
        UnifiedSpendingKey::from_seed(&net, seed(SPECULOS_DEFAULT_MNEMONIC).expose_secret(), zip32::AccountId::ZERO)
            .unwrap();
    let ufvk = usk.to_unified_full_viewing_key();

    // (b) Transparent key of m/44'/coin'/0'/0/0, without display.
    let path = [44 | HARDENED, net.coin_type() | HARDENED, HARDENED, 0, 0];
    let key = dev.transparent_key(&path, false).unwrap();
    let want = ufvk
        .transparent()
        .unwrap()
        .derive_address_pubkey(TransparentKeyScope::EXTERNAL, NonHardenedChildIndex::ZERO)
        .unwrap();
    assert_eq!(key.compressed().unwrap(), want.serialize());
    let taddr = TransparentAddress::from_pubkey(&want);
    assert_eq!(key.address, taddr.encode(&net));

    // The Orchard receiver of the default address.
    let fvk = ufvk.orchard().unwrap();
    let want = fvk.address_at(0u32, orchard::keys::Scope::External).to_raw_address_bytes();
    assert_eq!(dev.orchard_address(0).unwrap(), want);
    // The same receiver as an Orchard-only unified address.
    let ua = zcash_keys::address::UnifiedAddress::from_receivers(
        Some(fvk.address_at(0u32, orchard::keys::Scope::External)),
        None,
        None,
    )
    .unwrap();
    assert_eq!(dev.unified_address(0, false).unwrap(), ua.encode(&net));

    // The UFVK, approved on the device: its Orchard and transparent keys are
    // the account's (it carries no Sapling key).
    let s = sp.approving(|| dev.ufvk(0)).unwrap();
    eprintln!("device UFVK: {s}");
    let got = UnifiedFullViewingKey::decode(&net, &s).unwrap();
    assert_eq!(got.orchard().unwrap().to_bytes(), fvk.to_bytes());
    assert_eq!(got.transparent().unwrap().serialize(), ufvk.transparent().unwrap().serialize());
    assert!(got.sapling().is_none());

    // The raw Orchard FVK, approved on the device.
    let raw = sp.approving(|| dev.orchard_fvk(0)).unwrap();
    assert_eq!(raw, fvk.to_bytes());
}

#[test]
fn speculos_signs_a_zipherd_pczt_that_then_finalizes() {
    let Some(sp) = Speculos::from_env("ZIPHERD_SPECULOS_FIXTURE") else {
        eprintln!("ZIPHERD_SPECULOS_FIXTURE_APDU/_API not set: Ledger emulator signing test skipped");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (mut store, keys) = watch_only_store(dir.path());
    let (u, view) = unsigned_pczt(&mut store, &keys, 50_000);
    eprintln!("{}", u.summary.render());

    let mut dev = LedgerZcash::new(sp.transport(), NET.coin_type());
    assert_eq!(dev.app_info().unwrap().name, "Zcash Test", "the fixture is testnet: run the app's testnet build");
    // The device's account is the fixture wallet's.
    assert_eq!(
        dev.orchard_address(0).unwrap(),
        keys[0].orchard().unwrap().address_at(0u32, orchard::keys::Scope::External).to_raw_address_bytes()
    );

    let signed = sp.approving(|| dev.sign_pczt(view, &fixture_account())).unwrap();

    // Back online: combined into the wallet's copy, finalized (every
    // signature checked again by the extractor), same txid.
    let combined = pczt_wallet::combine(u.pczt.clone(), signed).unwrap();
    let tx = crate::send::finish_presigned(combined, std::path::Path::new("/nonexistent")).unwrap();
    assert_eq!(tx.txid, u.txid, "signatures do not change the txid");
    eprintln!("signed by the Ledger app: {}", tx.txid);
}
