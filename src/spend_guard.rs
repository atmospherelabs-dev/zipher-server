//! Recording a transaction built while the node store was unlocked.
//!
//! A send takes the store's lock to prepare (propose, size check, witnesses,
//! the unproved PCZT), releases it while proving and signing, and takes it
//! again to record the transaction. Sends of one wallet are serialized by its
//! send lock, so no other send selects the same notes meanwhile; but the sync
//! task keeps running, and in between it can see a note spent (mined), held
//! (by another copy of the wallet, in the mempool) or rewrite history (a
//! reorganization, which can orphan the anchor). Before anything is recorded
//! [`still_valid`] checks, under the lock again, that none of that happened.
//! When it did, nothing is recorded, signed bytes are dropped and the caller
//! builds again from the new state or fails cleanly.

use zcash_primitives::transaction::TxId;

use crate::lean::{Bytes32, Store};
use crate::rpc::code;
use crate::send::{SendError, Signed};

/// What [`still_valid`] compares against: the store's history generation
/// when the build was prepared.
pub fn generation(store: &Store) -> u64 {
    store.tree_gen
}

/// The start of every "changed while building" error (see [`is_changed`]).
const CHANGED: &str = "The wallet changed while this transaction was being built";

pub fn changed(why: impl std::fmt::Display) -> SendError {
    SendError::new(code::WALLET_ERROR, format!("{CHANGED} ({why}); nothing was sent, try again"))
}

/// Whether `e` says the wallet changed under a build (worth building again).
pub fn is_changed(e: &SendError) -> bool {
    e.message.starts_with(CHANGED)
}

/// Whether `signed` (and the transaction it spends from, if any) can still be
/// recorded: the history it was built on was not rewritten, it has not
/// expired, and every note and coin it spends is unspent and held by nothing
/// but itself.
pub fn still_valid(store: &Store, generation: u64, signed: &Signed) -> Result<(), SendError> {
    if store.tree_gen != generation {
        return Err(changed("the chain was reorganized, so its anchor may be gone"));
    }
    // Expiry against the node's next block (what the network accepts);
    // holds against the scanned one, so a send of ours mined in a block not
    // scanned yet still holds its inputs.
    let target = store.chain_tip.or(store.scanned_height()).unwrap_or(0) + 1;
    let held_at = store.verified_tip() + 1;
    let parent = signed.parent.as_deref();
    let ours: Vec<Bytes32> = std::iter::once(signed).chain(parent).map(|s| *s.txid.as_ref()).collect();
    for s in std::iter::once(signed).chain(parent) {
        if s.expiry_height != 0 && target > s.expiry_height {
            return Err(changed(format!("it expired at height {}", s.expiry_height)));
        }
        match (&s.pczt, &s.pq) {
            (Some(p), _) => unspent(store, p, &ours, held_at)?,
            // A post-quantum payment: what it records as spent.
            (None, Some(r)) => unspent_in(store, r.nullifiers.clone(), r.prevouts.clone(), &ours, held_at)?,
            (None, None) => {}
        }
    }
    Ok(())
}

/// Whether every note and coin `pczt` spends is unspent and not held by a
/// transaction other than `ours` at `target`.
pub fn unspent(store: &Store, pczt: &pczt::Pczt, ours: &[Bytes32], target: u32) -> Result<(), SendError> {
    let (nfs, prevouts) =
        crate::pczt_wallet::spends(pczt).map_err(|e| crate::send::wallet_err(format!("reading the spends: {e:#}")))?;
    unspent_in(store, nfs, prevouts, ours, target)
}

/// As [`unspent`], for the notes (by nullifier) and coins (legacy or
/// post-quantum) a transaction spends.
fn unspent_in(
    store: &Store,
    nfs: Vec<(crate::lean::Pool, Bytes32)>,
    prevouts: Vec<(Bytes32, u32)>,
    ours: &[Bytes32],
    target: u32,
) -> Result<(), SendError> {
    let elsewhere = |p: Option<(Bytes32, u32)>| p.is_some_and(|(t, _)| !ours.contains(&t));
    // Dummy spends (padding) have nullifiers of no note of ours: skipped.
    for key in nfs {
        let Some(&i) = store.by_nf.get(&key) else { continue };
        let n = &store.notes[i];
        if n.spent.is_some() {
            return Err(changed(format!("{} note {} was spent", key.0.name(), n.position)));
        }
        if elsewhere(n.pending) && n.pending.is_some_and(|(_, exp)| exp == 0 || exp >= target) {
            return Err(changed(format!("{} note {} is held by another transaction", key.0.name(), n.position)));
        }
    }
    for (txid, index) in prevouts {
        // An output of the transaction it spends from (a TEX hop) is not a UTXO yet.
        if ours.contains(&txid) {
            continue;
        }
        let coin = store
            .utxos
            .iter()
            .find(|u| u.txid == txid && u.index == index)
            .map(|u| (u.pending, store.utxo_held(u.pending, target)))
            .or_else(|| {
                let u = store.pq_utxos.iter().find(|u| u.txid == txid && u.index == index)?;
                Some((u.pending, store.pq_held(u.pending, target)))
            });
        match coin {
            None => return Err(changed(format!("transparent coin {}:{index} was spent", TxId::from_bytes(txid)))),
            Some((pending, true)) if elsewhere(pending) => {
                return Err(changed(format!(
                    "transparent coin {}:{index} is held by another transaction",
                    TxId::from_bytes(txid)
                )));
            }
            Some(_) => {}
        }
    }
    Ok(())
}
