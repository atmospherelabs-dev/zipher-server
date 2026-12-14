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
    for key in nfs {
        if let Some(&i) = store.by_nf.get(&key) {
            store.set_note_pending(i, Some((txid, expiry)));
        }
    }
    store.mark_utxos_pending(txid, expiry, &prevouts)?;
    // Not in any mempool until it is sent: kept held by this record.
    store.conn.execute(
        "INSERT OR REPLACE INTO pczt_holds(txid, expiry_height) VALUES (?1, ?2)",
        rusqlite::params![&txid[..], expiry],
    )?;
    store.persist()
}

/// Release what an unsent PCZT held. Returns how many notes and coins.
pub fn release(store: &mut Store, txid: Bytes32) -> anyhow::Result<usize> {
    let mut n = 0;
    for i in 0..store.notes.len() {
        if store.notes[i].pending.is_some_and(|(t, _)| t == txid) {
            store.set_note_pending(i, None);
            n += 1;
        }
    }
    for u in store.utxos.iter_mut().filter(|u| u.pending.is_some_and(|(t, _)| t == txid)) {
        u.pending = None;
        n += 1;
    }
    for u in store.pq_utxos.iter_mut().filter(|u| u.pending.is_some_and(|(t, _)| t == txid)) {
        u.pending = None;
        n += 1;
    }
    store
        .conn
        .execute("UPDATE utxos SET pending_txid = NULL, pending_expiry = NULL WHERE pending_txid = ?1", [&txid[..]])?;
    store.conn.execute(
        "UPDATE pq_utxos SET pending_txid = NULL, pending_expiry = NULL WHERE pending_txid = ?1",
        [&txid[..]],
    )?;
    n += store.conn.execute("DELETE FROM held_outpoints WHERE spender = ?1", [&txid[..]])?;
    store.conn.execute("DELETE FROM pczt_holds WHERE txid = ?1", [&txid[..]])?;
    store.persist()?;
    Ok(n)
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
