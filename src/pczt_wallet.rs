//! The online half of offline signing (node store): build a proved, unsigned
//! PCZT from the wallet's viewing key, hold the coins it spends until it is
//! sent or expires, and take the signed PCZT back.
//!
//! The wallet keeps its own copy of every PCZT it hands out. What comes back
//! from the signer only contributes signatures: it is combined into that copy,
//! and its txid (which signatures do not change) must be the copy's.

use pczt::roles::verifier::Verifier;
use zcash_protocol::consensus::BlockHeight;
use zcash_transparent::pczt::Bip32Derivation;

use crate::lean::{Bytes32, Pool, Store};
use crate::lean_db::LeanDb;
use crate::offline::{self, Owner, Summary};
use crate::rpc::code;
use crate::send::{Job, SendError, wallet_err};

/// Default lifetime of an unsigned PCZT: about a day of 75-second blocks,
/// time to carry it to an offline signer and back. Its coins are held as long.
pub const DEFAULT_EXPIRY_BLOCKS: u32 = 1152;
/// Longest accepted lifetime (about a week).
pub const MAX_EXPIRY_BLOCKS: u32 = 8064;

/// An unsigned transaction for an external signer.
pub struct Unsigned {
    /// The wallet's own copy (proved, with the metadata storing it needs).
    pub pczt: pczt::Pczt,
    pub txid: zcash_primitives::transaction::TxId,
    pub expiry: u32,
    pub summary: Summary,
}

/// The account's keys as the offline module reads them.
pub fn owner(db: &LeanDb<'_>, account: u32) -> Result<Owner, SendError> {
    let row = db.store.accounts.iter().find(|a| a.id == account).ok_or_else(|| wallet_err("no such account"))?;
    let ufvk = zcash_keys::keys::UnifiedFullViewingKey::decode(&db.network, &row.ufvk).map_err(wallet_err)?;
    let derivation = match (row.seed_fingerprint, row.zip32_index) {
        (Some(fp), Some(i)) => Some((
            zip32::fingerprint::SeedFingerprint::from_bytes(fp),
            zip32::AccountId::try_from(i).map_err(|_| wallet_err("bad account index"))?,
        )),
        _ => None,
    };
    Ok(Owner { ufvk, derivation })
}

/// Build, prove and hold an unsigned PCZT for `job`, expiring `expiry_blocks`
/// after the next block. [`prepare_unsigned`], [`prove_unsigned`] and
/// [`hold`]: callers that share the store release it while proving.
#[cfg(test)]
pub fn build_unsigned(
    db: &mut LeanDb<'_>,
    account: u32,
    sapling_params: &std::path::Path,
    job: Job,
    expiry_blocks: u32,
) -> Result<Unsigned, SendError> {
    let network = db.network;
    let p = prepare_unsigned(db, account, job, expiry_blocks)?;
    let u = prove_unsigned(p, sapling_params, &network)?;
    hold(db.store, &u.pczt, *u.txid.as_ref(), u.expiry)
        .map_err(|e| wallet_err(format!("holding the inputs: {e:#}")))?;
    Ok(u)
}

/// An unsigned transaction before proving.
pub struct Unproved {
    pub pczt: pczt::Pczt,
    pub expiry: u32,
    pub owner: Owner,
    /// Upper bound of the transaction's size in bytes (`tx_size`).
    pub est_bytes: usize,
}

/// The half of [`build_unsigned`] that needs the store: proposal, size
/// check, witnesses, the unproved PCZT with its change paths named.
pub fn prepare_unsigned(
    db: &mut LeanDb<'_>,
    account: u32,
    job: Job,
    expiry_blocks: u32,
) -> Result<Unproved, SendError> {
    if matches!(job, Job::PayTex { .. } | Job::Presigned(_)) {
        return Err(SendError::new(code::INVALID_PARAMETER, "This payment cannot be created for offline signing"));
    }
    let owner = owner(db, account)?;
    if owner.derivation.is_none() {
        return Err(SendError::new(
            code::WALLET_ERROR,
            "This wallet's viewing key has no seed fingerprint, so a signer could not find its transparent keys; \
             create the watch-only wallet with `zipherd init --viewing-key --seed-fingerprint …`",
        ));
    }
    let tip = db
        .store
        .chain_tip
        .or(db.store.scanned_height())
        .ok_or_else(|| SendError::new(code::IN_WARMUP, "The wallet has not synced yet"))?;
    let expiry = tip + 1 + expiry_blocks;
    let pczt = crate::lean_db::propose_pczt(db, account, job, Some(BlockHeight::from_u32(expiry)))?;
    // Lowered below a network upgrade's activation when it would cross it.
    let expiry = *pczt.global().expiry_height();
    let pczt = add_change_paths(db, account, &owner, pczt)?;
    let est_bytes = crate::tx_size::check(&pczt)?;
    Ok(Unproved { pczt, expiry, owner, est_bytes })
}

/// What an unproved PCZT would spend and pay, for a dry run: nothing is
/// proved, held or kept.
pub fn summarize_unproved(p: &Unproved, network: &crate::net::Network) -> Result<Summary, SendError> {
    offline::summarize(&p.pczt, network, Some(&p.owner), false).map_err(wallet_err)
}

/// Prove an unsigned PCZT and summarize it (needs no store).
pub fn prove_unsigned(
    p: Unproved,
    sapling_params: &std::path::Path,
    network: &crate::net::Network,
) -> Result<Unsigned, SendError> {
    let (pczt, _) = crate::send::prove_pczt(p.pczt, sapling_params)?;
    let summary = offline::summarize(&pczt, network, Some(&p.owner), false).map_err(wallet_err)?;
    let txid = offline::txid(&pczt).map_err(wallet_err)?;
    Ok(Unsigned { pczt, txid, expiry: p.expiry, summary })
}

/// Name the key path of every transparent output that pays one of our
/// addresses (change), so a signer can show it as ours and check it.
fn add_change_paths(db: &LeanDb<'_>, account: u32, owner: &Owner, pczt: pczt::Pczt) -> Result<pczt::Pczt, SendError> {
    let Some((fp, index)) = owner.derivation else { return Ok(pczt) };
    let Some(tkey) = owner.ufvk.p2pkh() else { return Ok(pczt) };
    let mut paths = vec![];
    Verifier::new(pczt.clone())
        .with_transparent::<(), _>(|b| {
            for (i, o) in b.outputs().iter().enumerate() {
                let Some(addr) = zcash_transparent::address::TransparentAddress::from_script_pubkey(o.script_pubkey())
                else {
                    continue;
                };
                let script = crate::wallet::script_bytes(&addr);
                if let Some(a) = db.store.taddr_by_script(&script).filter(|a| a.account == account) {
                    paths.push((i, a.scope, a.index));
                }
            }
            Ok(())
        })
        .map_err(|e| wallet_err(format!("reading the transparent outputs: {e:?}")))?;
    if paths.is_empty() {
        return Ok(pczt);
    }
    let coin = zcash_protocol::consensus::NetworkConstants::coin_type(&db.network);
    pczt::roles::updater::Updater::new(pczt)
        .update_transparent_with(|mut u| {
            for (i, scope, child) in paths {
                let Some(nh) = zcash_transparent::keys::NonHardenedChildIndex::from_index(child) else { continue };
                let Ok(pubkey) = tkey.derive_address_pubkey(crate::lean_t::key_scope(scope), nh) else { continue };
                let path = vec![44 | 1 << 31, coin | 1 << 31, u32::from(index) | 1 << 31, u32::from(scope), child];
                let Ok(d) = Bip32Derivation::parse(fp.to_bytes(), path) else { continue };
                u.update_output_with(i, |mut o| {
                    o.set_bip32_derivation(pubkey.serialize(), d);
                    Ok(())
                })?;
            }
            Ok(())
        })
        .map(|u| u.finish())
        .map_err(|e| wallet_err(format!("naming the change outputs: {e:?}")))
}

/// Shielded nullifiers by pool, and transparent outpoints.
type Spends = (Vec<(Pool, Bytes32)>, Vec<(Bytes32, u32)>);

/// What `pczt` spends.
pub(crate) fn spends(pczt: &pczt::Pczt) -> anyhow::Result<Spends> {
    let mut nfs = vec![];
    let mut prevouts = vec![];
    Verifier::new(pczt.clone())
        .with_transparent::<(), _>(|b| {
            prevouts = b.inputs().iter().map(|i| (*i.prevout_txid().as_ref(), *i.prevout_index())).collect();
            Ok(())
        })
        .map_err(|e| anyhow::anyhow!("{e:?}"))?
        .with_sapling::<(), _>(|b| {
            nfs.extend(b.spends().iter().map(|s| (Pool::Sapling, s.nullifier().0)));
            Ok(())
        })
        .map_err(|e| anyhow::anyhow!("{e:?}"))?
        .with_orchard::<(), _>(|b| {
            nfs.extend(b.actions().iter().map(|a| (Pool::Orchard, a.spend().nullifier().to_bytes())));
            Ok(())
        })
        .map_err(|e| anyhow::anyhow!("{e:?}"))?
        .with_ironwood::<(), _>(|b| {
            nfs.extend(b.actions().iter().map(|a| (Pool::Ironwood, a.spend().nullifier().to_bytes())));
            Ok(())
        })
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    Ok((nfs, prevouts))
}

/// Hold the notes and coins `pczt` spends under `txid` until `expiry`, as a
/// send of ours would.
pub(crate) fn hold(store: &mut Store, pczt: &pczt::Pczt, txid: Bytes32, expiry: u32) -> anyhow::Result<()> {
    let (nfs, prevouts) = spends(pczt)?;
    let notes: Vec<(usize, Option<(Bytes32, u32)>)> =
        nfs.iter().filter_map(|k| store.by_nf.get(k)).map(|&i| (i, store.notes[i].pending)).collect();
    for &(i, _) in &notes {
        store.set_note_pending(i, Some((txid, expiry)));
    }
    let saved = store.mark_coins_pending(txid, expiry, &prevouts, !notes.is_empty(), |t| {
        // Not in any mempool until it is sent: kept held by this record.
        crate::lean_m::put_pczt(t, &txid, expiry, &nfs, &prevouts)
    });
    if saved.is_err() {
        for (i, hold) in notes {
            store.set_note_pending(i, hold);
        }
    }
    saved
}

/// Release what an unsent PCZT held. Returns how many notes and coins.
pub fn release(store: &mut Store, txid: Bytes32) -> anyhow::Result<usize> {
    store.release_holds(txid, false)
}

/// Settle, at start, the PCZT holds of `account` against the PCZTs its wallet
/// still keeps open (`open`: txid, the wallet's copy, expiry height). An
/// interruption between holding a new PCZT's inputs and saving the PCZT
/// leaves holds no PCZT claims, which nothing could ever abandon: they are
/// released. Inputs of an open PCZT that nothing of ours holds (a hold lost
/// to an older build) are held for it again. Committed sends keep theirs. A
/// PCZT whose copy cannot be read (`None`) keeps what it holds. Returns
/// (released, held again).
pub(crate) fn reconcile_holds(
    store: &mut Store,
    account: u32,
    open: &[(Bytes32, Option<pczt::Pczt>, u32)],
) -> anyhow::Result<(usize, usize)> {
    // As holds are judged everywhere: a PCZT (or a coin's expired send) the
    // node's tip has passed may be mined in a block not scanned yet.
    let target = store.verified_tip() + 1;
    let sent = store.sent_txids()?;
    let holds: Vec<Bytes32> = store
        .conn
        .prepare("SELECT txid FROM pczt_holds")?
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|r| crate::lean::arr(&r?))
        .collect::<anyhow::Result<_>>()?;
    let ours: std::collections::HashSet<Bytes32> = store
        .notes
        .iter()
        .filter(|n| n.account == account)
        .filter_map(|n| n.pending)
        .chain(store.utxos.iter().filter(|u| store.taddrs[u.addr].account == account).filter_map(|u| u.pending))
        .map(|(t, _)| t)
        .collect();
    let mut released = 0;
    for txid in holds {
        if sent.contains(&txid) || open.iter().any(|(t, _, _)| *t == txid) {
            continue;
        }
        // The node store may be shared: another wallet's PCZTs are not ours to settle.
        if ours.contains(&txid) {
            let n = release(store, txid)?;
            tracing::warn!(
                "unsigned PCZT {}: its {n} input(s) were held but the PCZT was never kept (interrupted); released",
                crate::history::display_hex(&txid)
            );
            released += n;
        }
    }
    // Not for one that was sent and refused for good: that released them.
    let sent = store.sent_txids_with(true)?;
    let t = store.conn.unchecked_transaction()?;
    for (txid, pczt, expiry) in open {
        // One past its expiry is kept by the reorg window, as `Store::pczts`.
        let over = expiry.saturating_add(crate::lean::REORG_DEPTH) < target;
        let Some(pczt) = pczt.as_ref().filter(|_| !over && !sent.contains(txid)) else { continue };
        match spends(pczt) {
            Ok((nfs, prevouts)) => crate::lean_m::put_pczt(&t, txid, *expiry, &nfs, &prevouts)?,
            Err(e) => {
                tracing::error!("what unsigned PCZT {} spends cannot be read: {e:#}", crate::history::display_hex(txid))
            }
        }
    }
    t.commit()?;
    let reheld = store.rehold_inputs()?;
    if reheld > 0 {
        tracing::warn!("{reheld} input(s) of open PCZTs were not held; held again");
    }
    store.persist()?;
    Ok((released, reheld))
}

/// Combine a signer's PCZT into the wallet's copy `ours`. The signed one must
/// be the same transaction (same txid).
pub fn combine(ours: pczt::Pczt, signed: pczt::Pczt) -> Result<pczt::Pczt, SendError> {
    let (a, b) = (offline::txid(&ours).map_err(wallet_err)?, offline::txid(&signed).map_err(wallet_err)?);
    if a != b {
        return Err(SendError::new(code::INVALID_PARAMETER, format!("the signed PCZT is transaction {b}, not {a}")));
    }
    pczt::roles::combiner::Combiner::new(vec![ours, signed]).combine().map_err(|e| {
        SendError::new(code::INVALID_PARAMETER, format!("the signed PCZT does not combine with ours: {e:?}"))
    })
}

/// Parse a PCZT given as base64 (or hex).
pub fn decode(text: &str) -> Result<pczt::Pczt, String> {
    use base64::Engine;
    let t = text.trim();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(t)
        .or_else(|_| hex::decode(t))
        .map_err(|_| "a PCZT is base64 (or hex)".to_string())?;
    pczt::Pczt::parse(&bytes).map_err(|e| format!("not a valid PCZT: {e:?}"))
}

/// Encode a PCZT as base64.
pub fn encode(p: pczt::Pczt) -> Result<String, String> {
    use base64::Engine;
    let bytes = p.serialize().map_err(|e| format!("encoding the PCZT: {e:?}"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// The copy to hand a signer: the wallet's metadata removed (it stays here).
pub fn signer_view(p: &pczt::Pczt) -> pczt::Pczt {
    zcash_client_backend::data_api::wallet::redact_pczt_for_signer(
        p,
        zcash_client_backend::data_api::wallet::SignerView::Full,
    )
}

#[cfg(test)]
mod tests {
    use bip0039::{English, Mnemonic};
    use secrecy::SecretVec;
    use zcash_keys::keys::UnifiedAddressRequest;
    use zcash_protocol::value::Zatoshis;

    use super::*;
    use crate::difftest::{NET, fixture, lean_store, ufvks};
    use crate::send::{Recipient, Source};
    use pczt::roles::verifier::Verifier;

    /// Sapling notes are among what a transaction spends, so a sweep of them is
    /// held and checked like any other send.
    #[test]
    fn a_sapling_spend_is_among_the_spends() {
        use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
        use zcash_primitives::transaction::fees::zip317::FeeRule;
        let dfvk = sapling::zip32::ExtendedSpendingKey::master(&[1; 32]).to_diversifiable_full_viewing_key();
        let note = sapling::Note::from_parts(
            dfvk.default_address().1,
            sapling::value::NoteValue::from_raw(1_000_000),
            sapling::Rseed::AfterZip212([7; 32]),
        );
        // The only note of its tree.
        let path = (0..32).map(|l| <sapling::Node as incrementalmerkletree::Hashable>::empty_root(l.into())).collect();
        let path = sapling::MerklePath::from_parts(path, 0.into()).unwrap();
        let anchor = path.root(sapling::Node::from_cmu(&note.cmu()));
        let config = BuildConfig::Standard {
            sapling_anchor: Some(anchor.into()),
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        };
        let to = zcash_transparent::address::TransparentAddress::PublicKeyHash([9; 20]);
        let fee = 15_000;
        let mut b = Builder::new(NET, 4_730_000.into(), config);
        b.add_sapling_spend::<FeeRule>(dfvk.fvk().clone(), note.clone(), path).unwrap();
        b.add_transparent_output(&to, Zatoshis::const_from_u64(1_000_000 - fee)).unwrap();
        let parts = b.build_for_pczt(rand::rng(), &FeeRule::standard()).unwrap().pczt_parts;
        let pczt = pczt::roles::creator::Creator::build_from_parts(parts).unwrap();
        let nf = note.nf(&dfvk.fvk().vk.nk, 0).0;
        assert!(spends(&pczt).unwrap().0.contains(&(Pool::Sapling, nf)));
    }

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    fn seed(phrase: &str) -> SecretVec<u8> {
        SecretVec::new(Mnemonic::<English>::from_phrase(phrase).unwrap().to_seed("").to_vec())
    }

    /// The fixture's store with account 0 as a watch-only account that knows
    /// its seed fingerprint (as `init --viewing-key --seed-fingerprint` makes it).
    fn watch_only_store(dir: &std::path::Path) -> (Store, Vec<zcash_keys::keys::UnifiedFullViewingKey>, u32) {
        let f = fixture();
        let keys = ufvks();
        let mut store = lean_store(&f, &keys, &dir.join("lean.sqlite"));
        let tip = f.blocks.last().unwrap().height as u32;
        store.chain_tip = Some(tip);
        let fp = zip32::fingerprint::SeedFingerprint::from_seed(secrecy::ExposeSecret::expose_secret(&seed(PHRASE)))
            .unwrap();
        store.accounts[0].seed_fingerprint = Some(fp.to_bytes());
        (store, keys, tip)
    }

    fn pay(keys: &[zcash_keys::keys::UnifiedFullViewingKey], zat: u64) -> Job {
        let to = keys[1].default_address(UnifiedAddressRequest::SHIELDED).unwrap().0.encode(&NET);
        let request = crate::send::build_request(
            NET,
            &[Recipient { address: to, amount: Zatoshis::const_from_u64(zat), memo: None }],
        )
        .unwrap();
        Job::Pay { request, policy: crate::wallet::default_policy(), source: Source::Shielded }
    }

    #[test]
    fn unsigned_pczt_is_signed_offline_then_finalized_and_stored() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, tip) = watch_only_store(dir.path());
        let params = std::path::Path::new("/nonexistent");
        let mut db = LeanDb::new(&mut store, NET);
        let u = build_unsigned(&mut db, 0, params, pay(&keys, 50_000), 100).unwrap();
        assert_eq!(u.expiry, tip + 1 + 100);
        // Its coins are held until it expires.
        let held = db
            .store
            .notes
            .iter()
            .filter(|n| n.pending.is_some_and(|(t, e)| t == *u.txid.as_ref() && e == u.expiry))
            .count();
        assert!(held >= 1, "the notes it spends are held");
        // Not in any mempool yet, but ours: the mempool pass keeps the hold.
        let empty = std::collections::HashSet::new();
        db.store.drop_gone(&empty, &empty).unwrap();
        let still = db.store.notes.iter().filter(|n| n.pending.is_some_and(|(t, _)| t == *u.txid.as_ref())).count();
        assert_eq!(still, held, "a PCZT's holds survive the mempool pass");
        // The online summary: our notes in, 50,000 to account 1, change back to us.
        assert!(u.summary.inputs.iter().all(|i| i.ours));
        assert_eq!(
            u.summary.outputs.iter().filter(|o| o.role == "external").map(|o| o.value_zat).collect::<Vec<_>>(),
            vec![50_000]
        );

        // The signer gets a redacted copy, as text, and signs it with the seed.
        let text = encode(signer_view(&u.pczt)).unwrap();
        let (signed, summary) =
            offline::sign(decode(&text).unwrap(), &NET, &seed(PHRASE), zip32::AccountId::ZERO).unwrap();
        assert_eq!(summary.txid, u.txid.to_string());
        assert_eq!(summary.fee_zat, u.summary.fee_zat);
        assert_eq!(summary.external_zat(), 50_000);
        assert!(summary.render().contains("0.00050000 ZEC"));
        // The allowlist: only listed recipients may be paid.
        let to = summary.outputs.iter().find(|o| o.role == "external").unwrap().address.clone();
        assert!(
            offline::check_allowlist(&summary, &offline::parse_allowlist(&format!("# ops\n{to}  # cold-to-hot\n")))
                .is_ok()
        );
        assert!(offline::check_allowlist(&summary, &offline::parse_allowlist("utest1someoneelse\n")).is_err());

        // Back online: combined into the wallet's copy, finalized, stored.
        let signed = decode(&encode(signed).unwrap()).unwrap();
        let combined = combine(u.pczt.clone(), signed).unwrap();
        let tx = crate::send::finish_presigned(combined, params).unwrap();
        assert_eq!(tx.txid, u.txid, "signatures do not change the txid");
        crate::send::commit_to::<_, crate::lean_db::LeanNoteRef>(&mut db, NET, tx).unwrap();
        let h = store.history(0, crate::history::Filter::All).unwrap();
        assert!(
            h.iter().any(|e| e.txid == u.txid.to_string() && e.category == "send" && e.amount_zat == -50_000),
            "{h:?}"
        );
    }

    /// A PCZT that main (47f7487: wallet-libraries 4991bd1, Common 6fb8499)
    /// created from this fixture, before the move to Common 7.0: an operator
    /// may hold one for the offline signer across the upgrade. This build
    /// reads it, the offline signer signs it, and it combines with the
    /// online copy and finalizes to the same transaction.
    #[test]
    fn a_pczt_from_the_previous_libraries_is_signed_and_finalized() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/pczt_main_47f7487");
        let read = |f: &str| std::fs::read_to_string(format!("{dir}/{f}")).unwrap();
        let txid = read("txid.txt");
        let unsigned = decode(read("unsigned.txt").trim()).unwrap();
        let view = decode(read("signer_view.txt").trim()).unwrap();
        let (signed, summary) = offline::sign(view, &NET, &seed(PHRASE), zip32::AccountId::ZERO).unwrap();
        assert_eq!(summary.txid, txid.trim());
        assert_eq!(summary.external_zat(), 50_000);
        let combined = combine(unsigned, decode(&encode(signed).unwrap()).unwrap()).unwrap();
        let tx = crate::send::finish_presigned(combined, std::path::Path::new("/nonexistent")).unwrap();
        assert_eq!(tx.txid.to_string(), txid.trim(), "signatures do not change the txid");
    }

    #[test]
    fn a_signer_refuses_another_seed_and_mismatched_pczts_do_not_combine() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let params = std::path::Path::new("/nonexistent");
        let mut db = LeanDb::new(&mut store, NET);
        let a = build_unsigned(&mut db, 0, params, pay(&keys, 40_000), 100).unwrap();

        // A different seed does not own these notes: nothing is signed.
        let other = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote";
        let e = offline::sign(signer_view(&a.pczt), &NET, &seed(other), zip32::AccountId::ZERO).unwrap_err();
        assert!(e.contains("not a note of this wallet"), "{e}");
        // Nor does another account of the same seed.
        let e = offline::sign(signer_view(&a.pczt), &NET, &seed(PHRASE), zip32::AccountId::try_from(1).unwrap())
            .unwrap_err();
        assert!(e.contains("not a note of this wallet"), "{e}");

        // A second PCZT cannot use the held notes twice; abandoning the first frees them.
        let b = build_unsigned(&mut db, 0, params, pay(&keys, 30_000), 100);
        if let Ok(b) = &b {
            let (spent_a, _) = spends(&a.pczt).unwrap();
            let (spent_b, _) = spends(&b.pczt).unwrap();
            let real = |v: &[(Pool, Bytes32)]| {
                v.iter().filter(|k| db.store.by_nf.contains_key(k)).cloned().collect::<Vec<_>>()
            };
            assert!(real(&spent_a).iter().all(|k| !real(&spent_b).contains(k)), "held notes are not spent twice");
            // A signature for one transaction does not combine with another.
            let (signed_b, _) =
                offline::sign(signer_view(&b.pczt), &NET, &seed(PHRASE), zip32::AccountId::ZERO).unwrap();
            let e = combine(a.pczt.clone(), signed_b).unwrap_err();
            assert!(e.message.contains("not"), "{}", e.message);
        }
        let freed = release(db.store, *a.txid.as_ref()).unwrap();
        assert!(freed >= 1);
        assert!(db.store.notes.iter().all(|n| n.pending.is_none_or(|(t, _)| t != *a.txid.as_ref())));
        // Released: the mempool pass no longer treats it as ours.
        let n: i64 = db
            .store
            .conn
            .query_row("SELECT count(*) FROM pczt_holds WHERE txid = ?1", [&a.txid.as_ref()[..]], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn a_wallet_without_a_seed_fingerprint_cannot_create_one() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        store.accounts[0].seed_fingerprint = None;
        let mut db = LeanDb::new(&mut store, NET);
        let e =
            build_unsigned(&mut db, 0, std::path::Path::new("/nonexistent"), pay(&keys, 10_000), 100).err().unwrap();
        assert!(e.message.contains("seed fingerprint"), "{}", e.message);
    }

    /// LEB128, as postcard writes integers.
    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = vec![];
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }

    /// Every way of replacing one occurrence of `find` in `bytes` by `with`
    /// that still parses as a PCZT.
    fn variants(bytes: &[u8], find: &[u8], with: &[u8]) -> Vec<pczt::Pczt> {
        (0..bytes.len().saturating_sub(find.len()))
            .filter(|&i| &bytes[i..i + find.len()] == find)
            .filter_map(|i| {
                let mut b = bytes[..i].to_vec();
                b.extend_from_slice(with);
                b.extend_from_slice(&bytes[i + find.len()..]);
                pczt::Pczt::parse(&b).ok()
            })
            .collect()
    }

    fn view_bytes(u: &Unsigned) -> Vec<u8> {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.decode(encode(signer_view(&u.pczt)).unwrap()).unwrap()
    }

    /// C1: a hostile online machine hides a spend of our note (claiming no
    /// value). The signer signs only the spends its summary lists; if our key
    /// would authorize any other action, nothing is signed.
    #[test]
    fn attack_an_unlisted_spend_of_our_note_is_never_signed() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let mut db = LeanDb::new(&mut store, NET);
        let u = build_unsigned(&mut db, 0, std::path::Path::new("/nonexistent"), pay(&keys, 50_000), 100).unwrap();
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
            &NET,
            secrecy::ExposeSecret::expose_secret(&seed(PHRASE)),
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let ask = orchard::keys::SpendAuthorizingKey::from(usk.orchard());
        let e = offline::testing::sign_shielded_listing(signer_view(&u.pczt), &ask, [vec![], vec![]]).unwrap_err();
        assert!(e.contains("does not show"), "{e}");
    }

    /// H1: an output whose encrypted note was tampered with could never be
    /// found by its recipient (or by us, for change): refused.
    #[test]
    fn attack_an_undecryptable_output_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let mut db = LeanDb::new(&mut store, NET);
        let u = build_unsigned(&mut db, 0, std::path::Path::new("/nonexistent"), pay(&keys, 50_000), 100).unwrap();
        let mut cts = vec![];
        for pool in [0, 1] {
            let v = Verifier::new(signer_view(&u.pczt));
            let grab = |b: &orchard::pczt::Bundle, cts: &mut Vec<Vec<u8>>| {
                for a in b.actions() {
                    if a.output().value().is_some_and(|v| v.inner() > 0) {
                        cts.push(a.output().encrypted_note().enc_ciphertext.to_vec());
                    }
                }
            };
            if pool == 0 {
                let _ = v.with_orchard::<(), _>(|b| {
                    grab(b, &mut cts);
                    Ok(())
                });
            } else {
                let _ = v.with_ironwood::<(), _>(|b| {
                    grab(b, &mut cts);
                    Ok(())
                });
            }
        }
        assert!(!cts.is_empty(), "the payment has shielded outputs");
        let bytes = view_bytes(&u);
        let mut tried = 0;
        for ct in &cts {
            let needle = &ct[100..132];
            let mut flipped = needle.to_vec();
            flipped[5] ^= 0x01;
            for tampered in variants(&bytes, needle, &flipped) {
                tried += 1;
                let e = offline::sign(tampered, &NET, &seed(PHRASE), zip32::AccountId::ZERO).unwrap_err();
                assert!(e.contains("does not decrypt"), "{e}");
            }
        }
        assert!(tried >= 1, "found the ciphertext to tamper with");
    }

    /// M1: a transaction that never expires (a signature usable forever) is refused.
    #[test]
    fn attack_a_never_expiring_transaction_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let mut db = LeanDb::new(&mut store, NET);
        let u = build_unsigned(&mut db, 0, std::path::Path::new("/nonexistent"), pay(&keys, 50_000), 100).unwrap();
        let bytes = view_bytes(&u);
        let forged: Vec<_> = variants(&bytes, &varint(u64::from(u.expiry)), &[0])
            .into_iter()
            .filter(|p| *p.global().expiry_height() == 0)
            .collect();
        assert!(!forged.is_empty(), "built a never-expiring variant");
        for p in forged {
            let e = offline::sign(p, &NET, &seed(PHRASE), zip32::AccountId::ZERO).unwrap_err();
            assert!(e.contains("never expires"), "{e}");
        }
    }

    /// A signer backend that wraps the seed signer, records every request and
    /// can return wrong signatures.
    struct Recording {
        inner: offline::SeedSigner,
        transparent: Vec<usize>,
        shielded: Vec<(zcash_protocol::ShieldedPool, usize)>,
        wrong: bool,
    }

    impl Recording {
        fn new(phrase: &str) -> Self {
            Recording {
                inner: offline::SeedSigner::new(&NET, &seed(phrase), zip32::AccountId::ZERO).unwrap(),
                transparent: vec![],
                shielded: vec![],
                wrong: false,
            }
        }
        fn calls(&self) -> usize {
            self.transparent.len() + self.shielded.len()
        }
    }

    impl offline::PcztSigner for Recording {
        fn owner(&self) -> &Owner {
            self.inner.owner()
        }
        fn sign_transparent(&mut self, req: &offline::TransparentSignRequest) -> Result<Vec<u8>, String> {
            self.transparent.push(req.input_index);
            let mut req = req.clone();
            if self.wrong {
                req.sighash[0] ^= 1;
            }
            self.inner.sign_transparent(&req)
        }
        fn sign_shielded(&mut self, req: &offline::ShieldedSignRequest) -> Result<[u8; 64], String> {
            self.shielded.push((req.pool, req.action_index));
            let mut req = req.clone();
            if self.wrong {
                req.sighash[0] ^= 1;
            }
            self.inner.sign_shielded(&req)
        }
    }

    /// The (pool, action) of every shielded spend with a value: the ones the
    /// summary lists.
    fn valued_spends(p: &pczt::Pczt) -> Vec<(zcash_protocol::ShieldedPool, usize)> {
        let mut out = vec![];
        let grab = |b: &orchard::pczt::Bundle, pool, out: &mut Vec<_>| {
            for (i, a) in b.actions().iter().enumerate() {
                if a.spend().value().is_some_and(|v| v.inner() > 0) {
                    out.push((pool, i));
                }
            }
        };
        let v = Verifier::new(p.clone())
            .with_orchard::<(), _>(|b| {
                grab(b, zcash_protocol::ShieldedPool::Orchard, &mut out);
                Ok(())
            })
            .unwrap();
        let _ = v.with_ironwood::<(), _>(|b| {
            grab(b, zcash_protocol::ShieldedPool::Ironwood, &mut out);
            Ok(())
        });
        out
    }

    #[test]
    fn a_signer_backend_is_asked_for_exactly_the_listed_spends() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let params = std::path::Path::new("/nonexistent");
        let mut db = LeanDb::new(&mut store, NET);
        let u = build_unsigned(&mut db, 0, params, pay(&keys, 50_000), 100).unwrap();
        let mut backend = Recording::new(PHRASE);
        let (signed, summary) = offline::sign_with(signer_view(&u.pczt), &NET, &mut backend).unwrap();
        let expected = valued_spends(&u.pczt);
        assert!(!expected.is_empty());
        assert_eq!(backend.shielded, expected, "only (and all) the summary's spends are signed");
        assert!(backend.transparent.is_empty());
        let (_, seed_summary) =
            offline::sign(signer_view(&u.pczt), &NET, &seed(PHRASE), zip32::AccountId::ZERO).unwrap();
        assert_eq!(summary, seed_summary);
        let combined = combine(u.pczt.clone(), signed).unwrap();
        let tx = crate::send::finish_presigned(combined, params).unwrap();
        assert_eq!(tx.txid, u.txid);
    }

    /// The notes `txid` holds (positions).
    fn held_by(store: &Store, txid: &zcash_protocol::TxId) -> Vec<u64> {
        store.notes.iter().filter(|n| n.pending.is_some_and(|(t, _)| t == *txid.as_ref())).map(|n| n.position).collect()
    }

    /// Another transaction spending an input of an open PCZT (a copy of the
    /// wallet elsewhere) shows up in the mempool, then leaves it: the PCZT
    /// keeps its hold throughout, so the input is never free while the PCZT
    /// can still be signed and sent.
    #[test]
    fn a_conflicting_mempool_transaction_never_takes_an_open_pczts_hold() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let params = std::path::Path::new("/nonexistent");
        let mut db = LeanDb::new(&mut store, NET);
        // The conflicting transaction: built, signed and finalized while
        // nothing is held, then its inputs released again.
        let other = build_unsigned(&mut db, 0, params, pay(&keys, 50_000), 100).unwrap();
        release(db.store, *other.txid.as_ref()).unwrap();
        let (signed, _) = offline::sign(signer_view(&other.pczt), &NET, &seed(PHRASE), zip32::AccountId::ZERO).unwrap();
        let raw = crate::send::finish_presigned(combine(other.pczt.clone(), signed).unwrap(), params).unwrap().raw;
        // The open PCZT spends the same note.
        let u = build_unsigned(&mut db, 0, params, pay(&keys, 50_000), 100).unwrap();
        let held = held_by(&store, &u.txid);
        assert!(!held.is_empty());
        let branch =
            zcash_protocol::consensus::BranchId::for_height(&NET, BlockHeight::from_u32(store.chain_tip.unwrap() + 1));
        let tx = zcash_primitives::transaction::Transaction::read(&raw[..], branch).unwrap();
        let mut conflicting = held_by(&store, &u.txid);
        conflicting.retain(|p| {
            let n = store.notes.iter().find(|n| n.position == *p).unwrap();
            tx.ironwood_bundle().is_some_and(|b| b.actions().iter().any(|a| a.nullifier().to_bytes() == n.nf))
                || tx.orchard_bundle().is_some_and(|b| b.actions().iter().any(|a| a.nullifier().to_bytes() == n.nf))
        });
        assert!(!conflicting.is_empty(), "the two spend a note in common");

        store.hold_spent_by(&tx).unwrap();
        assert_eq!(held_by(&store, &u.txid), held, "the PCZT keeps its hold");
        let empty = std::collections::HashSet::new();
        store.drop_gone(&empty, &empty).unwrap();
        assert_eq!(held_by(&store, &u.txid), held, "still held once the other transaction is gone");

        // An expired send of ours keeps nothing from a live spender.
        let expired = [0xa7; 32];
        store
            .conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1, 10000, 0, 0)",
                [&expired[..]],
            )
            .unwrap();
        let tip = store.verified_tip();
        for n in store.notes.iter_mut().filter(|n| conflicting.contains(&n.position)) {
            n.pending = Some((expired, tip));
        }
        store.hold_spent_by(&tx).unwrap();
        assert_eq!(held_by(&store, &other.txid), conflicting, "the mempool spender holds the notes now");
    }

    /// At start, holds no kept PCZT claims (the process stopped between
    /// holding a new PCZT's inputs and saving it) are released, and an open
    /// PCZT whose inputs hold nothing has them held again.
    #[test]
    fn pczt_holds_are_reconciled_with_the_open_pczts_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let params = std::path::Path::new("/nonexistent");
        let mut db = LeanDb::new(&mut store, NET);
        let orphan = build_unsigned(&mut db, 0, params, pay(&keys, 50_000), 100).unwrap();
        let kept = build_unsigned(&mut db, 0, params, pay(&keys, 60_000), 100).unwrap();
        let kept_held = held_by(&store, &kept.txid);
        assert!(!held_by(&store, &orphan.txid).is_empty() && !kept_held.is_empty());
        let open = vec![(*kept.txid.as_ref(), Some(kept.pczt.clone()), kept.expiry)];

        let (released, reheld) = reconcile_holds(&mut store, 0, &open).unwrap();
        assert!(released > 0 && reheld == 0, "{released} {reheld}");
        assert!(held_by(&store, &orphan.txid).is_empty(), "the orphan's inputs are free");
        assert_eq!(held_by(&store, &kept.txid), kept_held, "the open PCZT keeps its own");
        let rows = |s: &Store, t: &zcash_protocol::TxId| -> i64 {
            s.conn
                .query_row("SELECT count(*) FROM pczt_holds WHERE txid = ?1", [&t.as_ref()[..]], |r| r.get(0))
                .unwrap()
        };
        assert_eq!((rows(&store, &orphan.txid), rows(&store, &kept.txid)), (0, 1));

        // The open PCZT lost its holds (an older build let them go).
        release(&mut store, *kept.txid.as_ref()).unwrap();
        assert!(held_by(&store, &kept.txid).is_empty());
        let (released, reheld) = reconcile_holds(&mut store, 0, &open).unwrap();
        assert_eq!((released, reheld), (0, kept_held.len()));
        assert_eq!(held_by(&store, &kept.txid), kept_held);
        assert_eq!(rows(&store, &kept.txid), 1);
        // Another account's holds are not this wallet's to settle.
        let (released, _) = reconcile_holds(&mut store, 1, &[]).unwrap();
        assert_eq!(released, 0);
        assert_eq!(held_by(&store, &kept.txid), kept_held);
    }

    /// Regression (0.6.2 review): while the wallet catches up, an open PCZT
    /// the node's tip has passed may be mined in a block not scanned yet. A
    /// conflicting transaction took over its hold (and freed the notes on
    /// leaving the mempool), and a restart did not hold its inputs again.
    #[test]
    fn an_open_pczt_keeps_its_hold_while_the_wallet_catches_up() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let params = std::path::Path::new("/nonexistent");
        let mut db = LeanDb::new(&mut store, NET);
        let other = build_unsigned(&mut db, 0, params, pay(&keys, 50_000), 100).unwrap();
        release(db.store, *other.txid.as_ref()).unwrap();
        let (signed, _) = offline::sign(signer_view(&other.pczt), &NET, &seed(PHRASE), zip32::AccountId::ZERO).unwrap();
        let raw = crate::send::finish_presigned(combine(other.pczt.clone(), signed).unwrap(), params).unwrap().raw;
        let u = build_unsigned(&mut db, 0, params, pay(&keys, 50_000), 100).unwrap();
        let held = held_by(&store, &u.txid);
        assert!(!held.is_empty());
        let branch =
            zcash_protocol::consensus::BranchId::for_height(&NET, BlockHeight::from_u32(store.chain_tip.unwrap() + 1));
        let tx = zcash_primitives::transaction::Transaction::read(&raw[..], branch).unwrap();
        // The node is past the PCZT's expiry; the wallet has not scanned that far.
        store.set_chain_tip(u.expiry + 5).unwrap();
        assert!(store.verified_tip() < u.expiry);
        store.hold_spent_by(&tx).unwrap();
        assert_eq!(held_by(&store, &u.txid), held, "the PCZT keeps its hold");
        let empty = std::collections::HashSet::new();
        store.drop_gone(&empty, &empty).unwrap();
        assert_eq!(held_by(&store, &u.txid), held, "also once the other transaction is gone");
        // A restart there, with the holds lost: held again.
        release(&mut store, *u.txid.as_ref()).unwrap();
        let open = vec![(*u.txid.as_ref(), Some(u.pczt.clone()), u.expiry)];
        assert_eq!(reconcile_holds(&mut store, 0, &open).unwrap(), (0, held.len()));
        assert_eq!(held_by(&store, &u.txid), held);
    }

    /// Regression (0.6.2 review): at a restart, a coin whose send expired but
    /// that the node has not listed since is still that send's: an open
    /// PCZT does not take it over.
    #[test]
    fn a_restart_does_not_move_a_coin_hold_before_the_node_lists_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys) = store_with_utxo(dir.path());
        let mut db = LeanDb::new(&mut store, NET);
        let params = std::path::Path::new("/nonexistent");
        let u = build_unsigned(&mut db, 0, params, pay_from_transparent(&keys, 50_000), 100).unwrap();
        release(&mut store, *u.txid.as_ref()).unwrap();
        let open = vec![(*u.txid.as_ref(), Some(u.pczt.clone()), u.expiry)];
        let tip = store.verified_tip();
        let send = Some(([0xa7; 32], tip));
        store.utxos[0].pending = send;
        store
            .conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix)
                 VALUES (?1, x'00', 1, ?2, 0, 0, 0)",
                rusqlite::params![&[0xa7u8; 32][..], tip],
            )
            .unwrap();
        store.utxos_checked_at = Some(tip - 1);
        assert_eq!(reconcile_holds(&mut store, 0, &open).unwrap(), (0, 0));
        assert_eq!(store.utxos[0].pending, send, "the send may be mined at its expiry");
        store.utxos_checked_at = Some(tip);
        assert_eq!(reconcile_holds(&mut store, 0, &open).unwrap(), (0, 1), "listed since: free");
        assert_eq!(store.utxos[0].pending, Some((*u.txid.as_ref(), u.expiry)));
    }

    /// A PCZT sent and refused by the node for good released its inputs; it is
    /// open again, but a restart does not take them back from other sends.
    #[test]
    fn a_refused_pczt_holds_nothing_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let params = std::path::Path::new("/nonexistent");
        let u = build_unsigned(&mut LeanDb::new(&mut store, NET), 0, params, pay(&keys, 50_000), 100).unwrap();
        let (nfs, coins) = spends(&u.pczt).unwrap();
        store.record_sent(*u.txid.as_ref(), &[0], 1, u.expiry, 0, 0, &nfs, &coins).unwrap();
        assert!(!held_by(&store, &u.txid).is_empty());
        store.drop_dead_send(*u.txid.as_ref()).unwrap();
        let open = vec![(*u.txid.as_ref(), Some(u.pczt.clone()), u.expiry)];
        assert_eq!(reconcile_holds(&mut store, 0, &open).unwrap(), (0, 0));
        assert!(held_by(&store, &u.txid).is_empty());
    }

    /// A PCZT whose kept copy cannot be read is still open: a restart does
    /// not release what it holds, and settles the others.
    #[test]
    fn a_damaged_pczt_keeps_its_holds_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let params = std::path::Path::new("/nonexistent");
        let u = build_unsigned(&mut LeanDb::new(&mut store, NET), 0, params, pay(&keys, 50_000), 100).unwrap();
        let held = held_by(&store, &u.txid);
        assert_eq!(reconcile_holds(&mut store, 0, &[(*u.txid.as_ref(), None, u.expiry)]).unwrap(), (0, 0));
        assert!(!held.is_empty() && held_by(&store, &u.txid) == held);
    }

    /// A PCZT's transparent coin: spent by a transaction a reorg undoes, or
    /// taken by another once the PCZT expired and the chain then got shorter,
    /// it is the PCZT's again when the node lists it.
    #[test]
    fn a_reorg_gives_a_pczt_its_coin_back() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys) = store_with_utxo(dir.path());
        let params = std::path::Path::new("/nonexistent");
        let pay = pay_from_transparent(&keys, 50_000);
        let u = build_unsigned(&mut LeanDb::new(&mut store, NET), 0, params, pay, 100).unwrap();
        let hold = Some((*u.txid.as_ref(), u.expiry));
        assert_eq!(store.utxos[0].pending, hold);
        let coin = (store.utxos[0].txid, store.utxos[0].index);
        // The fixture's coin is in memory only.
        store
            .conn
            .execute(
                "INSERT INTO utxos(txid, idx, value_zat, height, coinbase, account, scope, addr_idx, pending_txid, pending_expiry)
                 VALUES (?1, 0, 1000000, ?2, 0, 0, 0, 0, ?3, ?4)",
                rusqlite::params![&coin.0[..], store.utxos[0].height, &u.txid.as_ref()[..], u.expiry],
            )
            .unwrap();
        // Another transaction has it once the PCZT expired.
        let tip = store.verified_tip();
        let other = ([0xa7; 32], u.expiry + 60);
        let last = store.blocks.back().unwrap().clone();
        store.blocks.push_back((u.expiry + 5, vec![5; 32], last.2));
        store.set_chain_tip(u.expiry + 5).unwrap();
        store.utxos_checked_at = Some(u.expiry + 5);
        store.mempool_spends.insert(coin, other);
        store.hold_mempool_spends().unwrap();
        assert_eq!(store.utxos[0].pending, Some(other), "expired: not held");
        store.persist().unwrap();
        // A shorter chain, where the PCZT is valid again.
        store.set_chain_tip(tip).unwrap();
        store.rewind(last.0).unwrap();
        assert_eq!(store.utxos[0].pending, hold);
        store.reload().unwrap();
        assert_eq!(store.utxos[0].pending, hold, "on disk");
        let none = std::collections::HashSet::new();
        store.drop_gone(&none, &none).unwrap();
        assert_eq!(store.utxos[0].pending, hold, "the other one is gone");
    }

    /// Holding a PCZT's inputs is all or nothing, notes and coins alike.
    #[test]
    fn a_failed_pczt_hold_holds_nothing() {
        let params = std::path::Path::new("/nonexistent");
        for coins in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (mut store, u) = if coins {
                let (mut store, keys) = store_with_utxo(dir.path());
                let pay = pay_from_transparent(&keys, 50_000);
                let u = build_unsigned(&mut LeanDb::new(&mut store, NET), 0, params, pay, 100).unwrap();
                (store, u)
            } else {
                let (mut store, keys, _) = watch_only_store(dir.path());
                let u = build_unsigned(&mut LeanDb::new(&mut store, NET), 0, params, pay(&keys, 50_000), 100).unwrap();
                (store, u)
            };
            let txid = *u.txid.as_ref();
            let held = |s: &Store| {
                s.notes.iter().filter(|n| n.pending.is_some()).count()
                    + s.utxos.iter().filter(|u| u.pending.is_some()).count()
            };
            assert!(held(&store) > 0);
            release(&mut store, txid).unwrap();
            assert_eq!(held(&store), 0);
            store
                .conn
                .execute_batch(
                    "CREATE TRIGGER full BEFORE INSERT ON pczt_holds BEGIN SELECT RAISE(ABORT, 'disk full'); END",
                )
                .unwrap();
            hold(&mut store, &u.pczt, txid, u.expiry).unwrap_err();
            assert_eq!(held(&store), 0, "in memory");
            store.persist().unwrap();
            let rows = "SELECT (SELECT count(*) FROM notes WHERE pending_txid IS NOT NULL)
                             + (SELECT count(*) FROM utxos WHERE pending_txid IS NOT NULL)";
            let on_disk: i64 = store.conn.query_row(rows, [], |r| r.get(0)).unwrap();
            assert_eq!(on_disk, 0, "on disk");
        }
    }

    /// Regression (0.6.2 review): with the node behind the scan, a PCZT was
    /// built and proved from a note a send can still spend there, only to be
    /// refused when its inputs were to be held.
    #[test]
    fn a_pczt_picks_notes_at_the_height_its_holds_are_judged() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, tip) = watch_only_store(dir.path());
        let build = |store: &mut Store| {
            prepare_unsigned(&mut LeanDb::new(store, NET), 0, pay(&keys, 50_000), 100)
                .map(|p| spends(&p.pczt).unwrap().0)
        };
        let first = build(&mut store).unwrap();
        let picked: Vec<usize> = first.iter().filter_map(|k| store.by_nf.get(k).copied()).collect();
        assert!(!picked.is_empty());
        // A send holding them until tip - 2; the node is back at tip - 5.
        for &i in &picked {
            store.set_note_pending(i, Some(([0xa7; 32], tip - 2)));
        }
        store.set_chain_tip(tip - 5).unwrap();
        let again = build(&mut store).unwrap();
        let target = store.verified_tip() + 1;
        for i in again.iter().filter_map(|k| store.by_nf.get(k).copied()) {
            let n = &store.notes[i];
            assert!(n.pending.is_none_or(|(_, e)| e < target), "picked a note held at {target}: {:?}", n.pending);
        }
    }

    /// The offline signer signs only after the review (summary, allowlist,
    /// the operator's answer) accepts: a refused review leaves the backend
    /// untouched, so no signature ever exists for it.
    #[test]
    fn nothing_is_signed_before_the_review_accepts() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let mut db = LeanDb::new(&mut store, NET);
        let u = build_unsigned(&mut db, 0, std::path::Path::new("/nonexistent"), pay(&keys, 50_000), 100).unwrap();
        let mut backend = Recording::new(PHRASE);
        let mut seen = None;
        let e = offline::sign_after_review(signer_view(&u.pczt), &NET, &mut backend, |s| {
            seen = Some(s.clone());
            offline::check_allowlist(s, &offline::parse_allowlist("# nobody\n"))
        })
        .unwrap_err();
        assert!(e.contains("not on the allowlist"), "{e}");
        assert_eq!(seen.unwrap().txid, u.txid.to_string(), "the review saw the summary");
        assert_eq!(backend.calls(), 0, "nothing signed before the review accepted");
        let (_, summary) = offline::sign_after_review(signer_view(&u.pczt), &NET, &mut backend, |_| Ok(())).unwrap();
        assert_eq!(summary.txid, u.txid.to_string());
        assert!(backend.calls() > 0);
    }

    /// A memo is the PCZT creator's text: shown on one line with its control
    /// characters escaped, it cannot rewrite or add lines to the summary.
    #[test]
    fn a_memo_cannot_forge_lines_of_the_summary() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let mut db = LeanDb::new(&mut store, NET);
        let to = keys[1].default_address(UnifiedAddressRequest::SHIELDED).unwrap().0.encode(&NET);
        let memo = "thanks\n\nFee: 0.00000000 ZEC\u{1b}[2K\r\u{202e}evil\\n";
        let request = crate::send::build_request(
            NET,
            &[Recipient {
                address: to,
                amount: Zatoshis::const_from_u64(50_000),
                memo: Some(memo.as_bytes().to_vec()),
            }],
        )
        .unwrap();
        let job = Job::Pay { request, policy: crate::wallet::default_policy(), source: Source::Shielded };
        let u = build_unsigned(&mut db, 0, std::path::Path::new("/nonexistent"), job, 100).unwrap();
        let mut backend = Recording::new(PHRASE);
        let (_, summary) = offline::sign_after_review(signer_view(&u.pczt), &NET, &mut backend, |_| Ok(())).unwrap();
        let text = summary.render();
        let line = text.lines().find(|l| l.contains("memo:")).unwrap();
        assert!(line.ends_with(r"memo: thanks\n\nFee: 0.00000000 ZEC\u{1b}[2K\r\u{202e}evil\\n"), "{line}");
        assert_eq!(text.lines().filter(|l| l.starts_with("Fee:")).count(), 1, "{text}");
        assert!(!text.contains('\u{1b}') && !text.contains('\r') && !text.contains('\u{202e}'), "{text}");
    }

    #[test]
    fn the_shared_checks_run_before_any_backend_call() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let mut db = LeanDb::new(&mut store, NET);
        let u = build_unsigned(&mut db, 0, std::path::Path::new("/nonexistent"), pay(&keys, 50_000), 100).unwrap();
        // Another seed: its account owns none of these notes.
        let other = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote";
        let mut backend = Recording::new(other);
        let e = offline::sign_with(signer_view(&u.pczt), &NET, &mut backend).unwrap_err();
        assert!(e.contains("not a note of this wallet"), "{e}");
        assert_eq!(backend.calls(), 0);
        // A never-expiring variant.
        let bytes = view_bytes(&u);
        let forged: Vec<_> = variants(&bytes, &varint(u64::from(u.expiry)), &[0])
            .into_iter()
            .filter(|p| *p.global().expiry_height() == 0)
            .collect();
        assert!(!forged.is_empty());
        let mut backend = Recording::new(PHRASE);
        for p in forged {
            let e = offline::sign_with(p, &NET, &mut backend).unwrap_err();
            assert!(e.contains("never expires"), "{e}");
        }
        assert_eq!(backend.calls(), 0);
        // An unlisted spend of our note: the guard refuses before signing anything.
        let listed = valued_spends(&u.pczt);
        let mut backend = Recording::new(PHRASE);
        let e = offline::testing::sign_with_listing(signer_view(&u.pczt), &NET, &mut backend, [vec![], vec![]])
            .unwrap_err();
        assert!(e.contains("does not show"), "{e}");
        assert_eq!(backend.calls(), 0);
        // Listing all but the last spend: still nothing is signed.
        let mut partial = [vec![], vec![]];
        for (pool, i) in &listed[..listed.len() - 1] {
            partial[usize::from(*pool == zcash_protocol::ShieldedPool::Ironwood)].push(*i);
        }
        let e = offline::testing::sign_with_listing(signer_view(&u.pczt), &NET, &mut backend, partial).unwrap_err();
        assert!(e.contains("does not show"), "{e}");
        assert_eq!(backend.calls(), 0);
    }

    #[test]
    fn a_wrong_shielded_signature_from_the_backend_fails_signing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = watch_only_store(dir.path());
        let mut db = LeanDb::new(&mut store, NET);
        let u = build_unsigned(&mut db, 0, std::path::Path::new("/nonexistent"), pay(&keys, 50_000), 100).unwrap();
        let mut backend = Recording::new(PHRASE);
        backend.wrong = true;
        let e = offline::sign_with(signer_view(&u.pczt), &NET, &mut backend).unwrap_err();
        assert!(e.contains("InvalidExternalSignature"), "{e}");
        assert_eq!(backend.shielded.len(), 1, "stops at the first bad signature");
    }

    /// A watch-only store whose account 0 holds one transparent coin.
    fn store_with_utxo(dir: &std::path::Path) -> (Store, Vec<zcash_keys::keys::UnifiedFullViewingKey>) {
        let (mut store, keys, tip) = watch_only_store(dir);
        store.ensure_gap(&NET).unwrap();
        let addr = store.taddrs.iter().position(|a| a.account == 0 && a.scope == 0 && a.index == 0).unwrap();
        store.utxos.push(crate::lean_t::TUtxo {
            txid: [0x42; 32],
            index: 0,
            value_zat: 1_000_000,
            height: tip - 100,
            coinbase: false,
            addr,
            pending: None,
        });
        (store, keys)
    }

    fn pay_from_transparent(keys: &[zcash_keys::keys::UnifiedFullViewingKey], zat: u64) -> Job {
        match pay(keys, zat) {
            Job::Pay { request, policy, .. } => {
                Job::Pay { request, policy, source: crate::send::Source::Transparent(None) }
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn transparent_inputs_are_signed_through_the_backend_and_checked() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys) = store_with_utxo(dir.path());
        let params = std::path::Path::new("/nonexistent");
        let mut db = LeanDb::new(&mut store, NET);
        let u = build_unsigned(&mut db, 0, params, pay_from_transparent(&keys, 50_000), 100).unwrap();
        assert!(u.summary.inputs.iter().any(|i| i.pool == "transparent" && i.ours));

        // A wrong signature is refused, not stored.
        let mut backend = Recording::new(PHRASE);
        backend.wrong = true;
        let e = offline::sign_with(signer_view(&u.pczt), &NET, &mut backend).unwrap_err();
        assert!(e.contains("does not verify"), "{e}");
        assert_eq!(backend.transparent, vec![0]);

        // The seed signer (through the same path) produces a transaction.
        let (signed, summary) =
            offline::sign(signer_view(&u.pczt), &NET, &seed(PHRASE), zip32::AccountId::ZERO).unwrap();
        assert_eq!(summary.external_zat(), 50_000);
        let combined = combine(u.pczt.clone(), signed).unwrap();
        let tx = crate::send::finish_presigned(combined, params).unwrap();
        assert_eq!(tx.txid, u.txid);
    }
}
