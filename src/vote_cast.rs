//! Casting coinholder votes from the node store.
//!
//! The voting library (`zcash_voting`) drives a round end to end: delegation
//! of the wallet's snapshot notes to a per-round voting hotkey, the vote
//! proofs, chain submission and the helper shares that keep each choice
//! private until the tally. Its own delegation pipeline reads notes and
//! witnesses from an SDK wallet database; zipherd's node store keeps them
//! itself, so this module supplies them:
//!
//! - the Ironwood notes held at the round's snapshot and their witnesses in the
//!   snapshot tree ([`crate::lean_db::LeanDb::snapshot_witnesses`]), stored in
//!   the voting database before proving (the library checks them against the
//!   round's commitment root);
//! - a [`DelegationDriver`] over those notes, the same stages as the library's
//!   pipeline (setup, proof, signature) through its public calls;
//! - a software SpendAuth signer from the unlocked seed;
//! - the voting hotkey, derived from the seed and the round id, so no new
//!   secret is stored.
//!
//! The voting database is a sidecar file in the datadir (`voting.sqlite`).

use std::sync::Arc;

use secrecy::{ExposeSecret, SecretVec};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_voting::prelude::{
    BundlePolicy, DelegationDriver, DelegationKeys, DelegationProgress, DelegationProofStatus, DelegationSetupField,
    DelegationSigner, DelegationSigningRequest, LightwalletdBranchIdProvider, PirFleet, PreparedDelegationBundle,
    PreparedSigner, SignedDelegationBundle, SpendAuthSigner, VotingDb, VotingError, bundle_notes_for_index_for_round,
};
use zcash_voting::types::DelegationProgressReporter;
use zcash_voting::types::{Network as VNetwork, NoteInfo, VotingHotkey, VotingHotkeyTarget, WitnessData};
use zeroize::Zeroizing;

use crate::net::Network;

/// An Ironwood note the account held at a round's snapshot, with its witness
/// in the snapshot tree.
pub struct SnapshotNote {
    pub note: orchard::Note,
    pub position: u64,
    pub internal: bool,
    pub cm: [u8; 32],
    pub auth_path: Vec<[u8; 32]>,
}

/// What delegation needs from the wallet store for one round.
pub struct SnapshotNotes {
    pub ufvk: String,
    /// The account's seed fingerprint and ZIP 32 index (none for an account
    /// imported from a viewing key, which cannot vote).
    pub seed_key: Option<([u8; 32], u32)>,
    pub notes: Vec<SnapshotNote>,
    /// Root of the Ironwood tree at the end of the snapshot block (zero when
    /// listed without witnesses).
    pub root: [u8; 32],
}

/// Voting power under the library's bundle planning: (eligible zatoshis,
/// whether that reaches the minimum). A ballot bundle holds at most five
/// notes, so many small notes can weigh less than their sum.
pub fn voting_power(held: &SnapshotNotes, network: &Network) -> anyhow::Result<(u64, bool)> {
    let (infos, _) = note_infos(held, network)?;
    let e = zcash_voting::prelude::minimum_voting_eligibility_for_notes(&infos, BundlePolicy::default())?;
    Ok((e.eligible_weight, e.is_eligible()))
}

/// The marker the vote chain records when a ballot of this account is cast in
/// `round_id`, one per ballot bundle (the governance nullifier
/// of its largest note, which every way of bundling keeps).
/// Every wallet with these keys derives the same ones, so they tell whether
/// the coins voted from another app. Without the viewing key nobody can link
/// one to a note.
pub fn ballot_markers(held: &SnapshotNotes, network: &Network, round_id: &str) -> anyhow::Result<Vec<Vec<u8>>> {
    let ufvk = UnifiedFullViewingKey::decode(network, &held.ufvk).map_err(|e| anyhow::anyhow!("{e}"))?;
    let fvk = ufvk.orchard().ok_or_else(|| anyhow::anyhow!("the account has no Orchard key"))?.to_bytes();
    let round: [u8; 32] =
        hex::decode(round_id)?.try_into().map_err(|_| anyhow::anyhow!("the round id is not 32 bytes"))?;
    let dom = zcash_voting::governance::compute_nullifier_domain(&round)?;
    let (infos, _) = note_infos(held, network)?;
    let mut markers = Vec::new();
    for bundle in zcash_voting::round::note_bundles(&infos)? {
        if let Some(note) = bundle.iter().max_by_key(|n| (n.value, std::cmp::Reverse(n.position))) {
            // An Orchard viewing key is ak, nk, rivk.
            markers.push(zcash_voting::governance::derive_gov_nullifier(&fvk[32..64], &dom, &note.nullifier)?);
        }
    }
    Ok(markers)
}

pub fn voting_network(network: &Network) -> Option<VNetwork> {
    match network {
        Network::MainNetwork => Some(VNetwork::Mainnet),
        Network::TestNetwork => Some(VNetwork::Testnet),
        Network::Regtest(_) => None,
    }
}

/// The stored-secret bytes of this wallet's voting hotkey for `round_id`: a
/// keyed hash of the seed, the network and the round. One hotkey per round,
/// unlinkable across rounds, and the same after a restore from the seed.
pub fn hotkey_secret(seed: &SecretVec<u8>, network: VNetwork, round_id: &str) -> Zeroizing<Vec<u8>> {
    let net: u8 = match network {
        VNetwork::Mainnet => 0,
        VNetwork::Testnet => 1,
        VNetwork::Regtest => 2,
    };
    let seed = seed.expose_secret();
    let h = blake2b_simd::Params::new()
        .hash_length(zcash_voting::prelude::VOTING_HOTKEY_STORED_SECRET_LEN)
        .personal(b"zipherdVoteHotky")
        .to_state()
        .update(&(seed.len() as u32).to_le_bytes())
        .update(seed)
        .update(&[net])
        .update(round_id.as_bytes())
        .finalize();
    Zeroizing::new(h.as_bytes().to_vec())
}

/// The wallet's identity in the voting database: its account's seed
/// fingerprint and ZIP 32 index.
pub fn wallet_id(seed_fingerprint: &[u8; 32], account_index: u32) -> String {
    format!("zipherd:{}:{account_index}", hex::encode(seed_fingerprint))
}

/// Signs delegation requests with the account's Orchard SpendAuth key.
pub struct SeedSigner {
    pub seed: SecretVec<u8>,
    pub network: Network,
}

impl SpendAuthSigner for SeedSigner {
    fn sign(&self, request: DelegationSigningRequest) -> Result<[u8; 64], VotingError> {
        let bad = |message: String| VotingError::InvalidInput { message };
        let seed = self.seed.expose_secret();
        let fingerprint = zip32::fingerprint::SeedFingerprint::from_seed(seed)
            .ok_or_else(|| bad("the wallet seed is not a valid ZIP 32 seed".into()))?;
        if fingerprint.to_bytes() != request.seed_fingerprint {
            return Err(bad("the delegation is for another seed than this wallet's".into()));
        }
        let account = zip32::AccountId::try_from(request.account_index)
            .map_err(|_| bad(format!("invalid account index {}", request.account_index)))?;
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&self.network, seed, account)
            .map_err(|e| bad(format!("deriving the account key: {e:?}")))?;
        let ask = orchard::keys::SpendAuthorizingKey::from(usk.orchard());
        let alpha = Option::from(orchard::primitives::redpallas::SpendAuthRandomizer::from_bytes(request.alpha))
            .ok_or_else(|| bad("the delegation randomizer is not a valid scalar".into()))?;
        let rsk = ask.randomize(&alpha);
        let sig = rsk.sign(rand::rand_core::UnwrapErr(rand::rngs::SysRng), &request.sighash);
        Ok((&sig).into())
    }
}

/// Everything about a round's delegation that does not change between
/// bundles.
pub struct RoundInputs {
    pub round_id: String,
    pub network: VNetwork,
    pub round_params: zcash_voting::VotingRoundParams,
    pub round_name: String,
    pub notes: Vec<NoteInfo>,
    pub keys: DelegationKeys,
    pub branch: LightwalletdBranchIdProvider,
    pub anchor_tree_state: Vec<u8>,
    pub policy: BundlePolicy,
}

/// The library's delegation stages over notes this store supplied.
pub struct LeanDelegation {
    pub db: Arc<VotingDb>,
    pub wallet_id: String,
    pub target: VotingHotkeyTarget,
    pub round: Arc<RoundInputs>,
}

impl LeanDelegation {
    fn prepared(&self, bundle_index: u32) -> Result<PreparedDelegationBundle, VotingError> {
        let r = &self.round;
        let layout = self.db.ensure_bundles_with_skipped_suffix_with_policy(&r.round_id, &r.notes, r.policy)?;
        let bundle_note_infos =
            bundle_notes_for_index_for_round(&r.notes, &layout, bundle_index, &self.db, &r.round_id)?;
        Ok(PreparedDelegationBundle {
            round_id: r.round_id.clone(),
            round_params: r.round_params.clone(),
            bundle_index,
            layout,
            bundle_note_infos,
            delegation_keys: r.keys.clone(),
            branch_id_provider: r.branch.clone(),
            anchor_tree_state_bytes: r.anchor_tree_state.clone(),
            network: r.network,
            round_name: r.round_name.clone(),
        })
    }

    fn has_proof(&self, bundle_index: u32) -> Result<bool, VotingError> {
        Ok(self.db.delegation_phase(&self.round.round_id, bundle_index)?.has_persisted_proof())
    }

    /// A stored proof made for another hotkey target is rebuilt, not reused.
    fn reusable(&self, prepared: &PreparedDelegationBundle) -> Result<bool, VotingError> {
        match prepared.validate_persisted_proof(&self.db) {
            Ok(()) => Ok(true),
            Err(VotingError::DelegationTargetMismatch { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The delegation PCZT (empty when an earlier pass already set it up).
    fn setup(
        &self,
        prepared: &PreparedDelegationBundle,
        progress: &dyn DelegationProgressReporter,
    ) -> Result<Vec<u8>, VotingError> {
        match prepared.setup(&self.db, progress) {
            Ok(setup) => Ok(setup.pczt_bytes),
            Err(VotingError::SetupAlreadyPersisted {
                field:
                    DelegationSetupField::PcztSighash
                    | DelegationSetupField::Tx1Effects
                    | DelegationSetupField::DelegationPczt,
                ..
            }) => {
                prepared.validate_persisted_proof(&self.db)?;
                Ok(Vec::new())
            }
            Err(e) => Err(e),
        }
    }

    /// Padded-note secrets, the nullifier non-membership proofs (PIR) and the
    /// delegation proof. Witnesses were stored before the round was driven.
    fn prove(
        &self,
        prepared: &PreparedDelegationBundle,
        pir: &PirFleet,
        progress: &dyn DelegationProgressReporter,
    ) -> Result<DelegationProofStatus, VotingError> {
        let r = &self.round;
        pir.with_failover(|session| {
            self.db.ensure_padded_secrets(&r.round_id, prepared.bundle_index, &prepared.bundle_note_infos)?;
            zcash_voting::precompute::delegation_pir(
                &self.db,
                &r.round_id,
                prepared.bundle_index,
                &prepared.bundle_note_infos,
                session,
                r.network,
            )?;
            prepared.ensure_proof(&self.db, session, progress).map(|c| c.status)
        })
    }

    fn signature(
        &self,
        prepared: &PreparedDelegationBundle,
        signer: &DelegationSigner,
    ) -> Result<PreparedSigner, VotingError> {
        match signer {
            DelegationSigner::Software(s) => {
                let request = prepared.signing_request(&self.db)?;
                let sig = s.sign(request)?;
                Ok(PreparedSigner::signature(sig, request.sighash))
            }
            _ => Err(VotingError::InvalidInput { message: "zipherd signs delegations with the wallet seed".into() }),
        }
    }
}

impl DelegationDriver for LeanDelegation {
    fn round_id(&self) -> &str {
        &self.round.round_id
    }

    fn network(&self) -> VNetwork {
        self.round.network
    }

    fn delegation_target(&self) -> Option<VotingHotkeyTarget> {
        Some(self.target)
    }

    fn wallet_id(&self) -> &str {
        &self.wallet_id
    }

    fn shares_database_with(&self, database: &VotingDb) -> bool {
        self.db.shares_connection_with(database)
    }

    fn prepare_blocking(
        &self,
        bundle_index: u32,
        pir: &PirFleet,
        progress: &dyn DelegationProgressReporter,
    ) -> Result<DelegationProofStatus, VotingError> {
        progress.on_progress(DelegationProgress::SelectingNotes);
        let prepared = self.prepared(bundle_index)?;
        if self.has_proof(bundle_index)? && self.reusable(&prepared)? {
            return Ok(DelegationProofStatus::Reused);
        }
        self.setup(&prepared, progress)?;
        self.prove(&prepared, pir, progress)
    }

    fn prove_and_sign_blocking(
        &self,
        bundle_index: u32,
        signer: &DelegationSigner,
        pir: &PirFleet,
        progress: &dyn DelegationProgressReporter,
    ) -> Result<SignedDelegationBundle, VotingError> {
        progress.on_progress(DelegationProgress::SelectingNotes);
        let prepared = self.prepared(bundle_index)?;
        let reusable = self.has_proof(bundle_index)? && self.reusable(&prepared)?;
        let pczt = if reusable { Vec::new() } else { self.setup(&prepared, progress)? };
        if reusable {
            progress.on_progress(DelegationProgress::ProofComplete);
        } else {
            self.prove(&prepared, pir, progress)?;
        }
        progress.on_progress(DelegationProgress::SigningPayload);
        let signature = self.signature(&prepared, signer)?;
        let signed = prepared.signed_bundle(&self.db, pczt, signature)?;
        progress.on_progress(DelegationProgress::PayloadReady);
        Ok(signed)
    }

    fn resign_blocking(&self, bundle_index: u32, signer: &DelegationSigner) -> Result<[u8; 64], VotingError> {
        let prepared = self.prepared(bundle_index)?;
        let PreparedSigner::Signature { sig, .. } = self.signature(&prepared, signer)?;
        Ok(sig)
    }
}

/// Note infos for the library, in its order (position, then output index),
/// and the witness of each by position.
pub fn note_infos(
    held: &SnapshotNotes,
    network: &Network,
) -> anyhow::Result<(Vec<NoteInfo>, std::collections::HashMap<u64, WitnessData>)> {
    let ufvk = UnifiedFullViewingKey::decode(network, &held.ufvk).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut infos = Vec::with_capacity(held.notes.len());
    let mut witnesses = std::collections::HashMap::new();
    for n in &held.notes {
        let scope = if n.internal { zip32::Scope::Internal } else { zip32::Scope::External };
        let info = NoteInfo::from_orchard_note(&n.note, n.position, scope, &ufvk, network)
            .map_err(|e| anyhow::anyhow!("note at {}: {e}", n.position))?;
        witnesses.insert(
            n.position,
            WitnessData {
                note_commitment: n.cm.to_vec(),
                position: n.position,
                root: held.root.to_vec(),
                auth_path: n.auth_path.iter().map(|h| h.to_vec()).collect(),
            },
        );
        infos.push(info);
    }
    infos.sort_by_key(|i| i.position);
    Ok((infos, witnesses))
}

/// Store the witnesses of every bundle's notes (each checked by the library
/// against the round's commitment root).
pub fn store_witnesses(
    db: &VotingDb,
    round: &RoundInputs,
    witnesses: &std::collections::HashMap<u64, WitnessData>,
) -> Result<u32, VotingError> {
    let layout = db.ensure_bundles_with_skipped_suffix_with_policy(&round.round_id, &round.notes, round.policy)?;
    for index in 0..layout.bundle_count {
        let notes = bundle_notes_for_index_for_round(&round.notes, &layout, index, db, &round.round_id)?;
        if db.has_complete_witnesses(&round.round_id, index, &notes)? {
            continue;
        }
        let w: Vec<WitnessData> = notes
            .iter()
            .map(|n| {
                witnesses.get(&n.position).cloned().ok_or_else(|| VotingError::InvalidInput {
                    message: format!("no witness for the note at {}", n.position),
                })
            })
            .collect::<Result<_, _>>()?;
        db.store_witnesses(&round.round_id, index, &w)?;
    }
    Ok(layout.bundle_count)
}

/// The voting hotkey for `round_id` (see [`hotkey_secret`]).
pub fn hotkey(
    seed: &SecretVec<u8>,
    network: VNetwork,
    round_id: &str,
) -> Result<(VotingHotkey, Zeroizing<Vec<u8>>), VotingError> {
    let secret = hotkey_secret(seed, network, round_id);
    Ok((VotingHotkey::from_stored_secret(&secret, network)?, secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotkeys_differ_by_round_and_network_and_repeat() {
        let seed = SecretVec::new(vec![7u8; 64]);
        let a = hotkey_secret(&seed, VNetwork::Testnet, "aa");
        assert_eq!(a.len(), 64);
        assert_eq!(*a, *hotkey_secret(&seed, VNetwork::Testnet, "aa"));
        assert_ne!(*a, *hotkey_secret(&seed, VNetwork::Testnet, "ab"));
        assert_ne!(*a, *hotkey_secret(&seed, VNetwork::Mainnet, "aa"));
        assert_ne!(*a, *hotkey_secret(&SecretVec::new(vec![8u8; 64]), VNetwork::Testnet, "aa"));
        assert!(VotingHotkey::from_stored_secret(&a, VNetwork::Testnet).is_ok());
    }
}
