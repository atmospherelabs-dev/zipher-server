//! Sends: propose → PCZT → prove → sign → store → broadcast.
//!
//! Every send goes through a PCZT, even with a local seed, so an offline,
//! HSM or FROST signer can later replace [`sign_pczt`] without touching
//! proposal, storage or broadcast. Sends of one wallet are serialized by the
//! caller (its send lock), so two of them never select the same notes.
//!
//! A build is two halves: [`Prepared`] (proposal, size check, witnesses and
//! the unproved PCZT) needs the wallet store; [`Prepared::finish`] (proving,
//! signing, extraction: seconds to minutes) needs nothing from it, so the
//! node store's lock is not held while it runs.
//!
//! Inputs come from Orchard and Ironwood notes, or (when the caller opts in
//! with a revealing privacy policy) from the wallet's transparent UTXOs.
//! A fully transparent send returns its change to a transparent change
//! address, as zcashd does. Before NU8, Sapling recipients get Sapling outputs,
//! proved with the Sapling parameters (`zipherd fetch-params`); from NU8 the
//! Sapling pool takes no new funds (ZIP 219) and the send RPCs refuse them.
//! Sapling notes are not spent.

use std::convert::Infallible;

use crate::net::Network;
use secrecy::{ExposeSecret, SecretVec};
use zcash_client_backend::data_api::CoinbaseFilter;
use zcash_client_backend::data_api::wallet::input_selection::{
    GreedyInputSelector, LockedInputPolicy, SpendPolicy, TransparentSpendPolicy,
};
use zcash_client_backend::data_api::wallet::{
    ConfirmationsPolicy, create_pczt_from_proposal, extract_and_store_transaction_from_pczt, propose_send_max_transfer,
    propose_shielding, propose_shielding_coinbase, propose_transfer,
};
use zcash_client_backend::data_api::{Account, MaxSpendMode, WalletRead};
use zcash_client_backend::fees::zip317::MultiOutputChangeStrategy;
use zcash_client_backend::fees::{DustOutputPolicy, SplitPolicy, StandardFeeRule, TransparentChangePolicy};
use zcash_client_backend::proto::service::RawTransaction;
use zcash_client_backend::wallet::OvkPolicy;
use zcash_keys::address::Address;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_primitives::transaction::TxId;
use zcash_primitives::transaction::builder::{BundlePadding, cached_orchard_proving_key};
use zcash_protocol::ShieldedPool;
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zcash_transparent::address::TransparentAddress;
use zip321::{Payment, TransactionRequest};

use crate::rpc::code;
use crate::{node, wallet};

/// An error with the Bitcoin Core code it maps to. `stored` tells callers
/// whether a transaction already exists in the wallet (never retry blindly then).
#[derive(Debug, Clone)]
pub struct SendError {
    pub code: i64,
    pub message: String,
}

impl SendError {
    pub(crate) fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

#[derive(Debug, Clone)]
pub struct Recipient {
    pub address: String,
    pub amount: Zatoshis,
    pub memo: Option<Vec<u8>>,
}

/// Validate recipients against `network` and turn them into a ZIP-321 request.
pub fn build_request(network: Network, recipients: &[Recipient]) -> Result<TransactionRequest, SendError> {
    if recipients.is_empty() {
        return Err(SendError::new(code::INVALID_PARAMETER, "No recipients"));
    }
    let mut payments = Vec::with_capacity(recipients.len());
    for r in recipients {
        let addr = crate::wallet::decode_address(&network, &r.address)
            .ok_or_else(|| SendError::new(code::INVALID_ADDRESS, format!("Invalid Zcash address: {}", r.address)))?;
        if matches!(addr, Address::Tex(_)) {
            return Err(SendError::new(code::INVALID_ADDRESS, "TEX addresses are not supported yet"));
        }
        let memo = r
            .memo
            .as_deref()
            .map(MemoBytes::from_bytes)
            .transpose()
            .map_err(|_| SendError::new(code::INVALID_PARAMETER, "Memo is longer than 512 bytes"))?;
        let payment = Payment::new(addr.to_zcash_address(&network), Some(r.amount), memo, None, None, vec![])
            .map_err(|e| SendError::new(code::INVALID_PARAMETER, format!("Invalid payment to {}: {e:?}", r.address)))?;
        payments.push(payment);
    }
    TransactionRequest::new(payments)
        .map_err(|e| SendError::new(code::INVALID_PARAMETER, format!("Invalid request: {e}")))
}

/// Warm the Orchard proving key (built once per process; seconds of work).
pub fn warm_proving_key() -> Result<(), String> {
    let pk = cached_orchard_proving_key(orchard::circuit::OrchardCircuitVersion::PostNu6_3)
        .map_err(|e| format!("Orchard circuit unavailable: {e:?}"))?;
    pk.prepare_proving();
    Ok(())
}

/// Where a payment is funded from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Orchard and Ironwood notes (the default).
    Shielded,
    /// Non-coinbase transparent UTXOs: of any wallet address (`None`, zcashd's
    /// `ANY_TADDR`) or only of the given addresses.
    Transparent(Option<Vec<TransparentAddress>>),
}

/// What to build. One is built per send, so variant size does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum Job {
    /// Pay a ZIP-321 request from `source`.
    Pay { request: TransactionRequest, policy: ConfirmationsPolicy, source: Source },
    /// Send every spendable note of `pools` to one address, less the fee.
    /// `max_notes` (node store, `z_mergetoaddress`): only that many notes,
    /// smallest first (`lean_db::merge_notes`), picked when it is built.
    SendMax {
        to: Address,
        pools: Vec<ShieldedPool>,
        memo: Option<MemoBytes>,
        policy: ConfirmationsPolicy,
        max_notes: Option<usize>,
    },
    /// Pay `amount` to a TEX address (ZIP 320, its P2PKH hash) through a
    /// one-time transparent hop: two transactions (node store only).
    PayTex { tex: [u8; 20], amount: Zatoshis, policy: ConfirmationsPolicy },
    /// Pay `amount` to a post-quantum (Bonsai) address from Ironwood notes
    /// (node store, from NU8).
    PayPq { to: String, amount: Zatoshis, policy: ConfirmationsPolicy },
    /// Pay `to` (or "shield") `amount` (everything when `None`) from the
    /// account's legacy transparent or Bonsai coins (`zipherd_pqsend`, node
    /// store, from NU8). `coins` and their raw funding transactions are
    /// chosen and fetched from the node before the build.
    PqSend {
        source: crate::lean_pq::PqSource,
        to: String,
        amount: Option<Zatoshis>,
        min_conf: u32,
        /// Which Bonsai coins it may take (all by default).
        pick: crate::lean_pq::PqPick,
        pq_shield_fee_rule: zcash_primitives::transaction::fees::zip317::FeeRule,
        coins: Vec<crate::lean_pq::CoinRef>,
        funding: Vec<Vec<u8>>,
    },
    /// Move transparent funds into the wallet's own shielded pool.
    /// `from = None` means every transparent address of the account.
    /// `max_utxos` (node store, `z_mergetoaddress`): only that many outputs,
    /// smallest first (`lean_db::merge_utxos`), picked when it is built.
    /// `to` (node store, `z_mergetoaddress`): the wallet's own shielded
    /// address the merged funds are paid to; `None` shields to the wallet's
    /// internal address.
    Shield {
        from: Option<Vec<TransparentAddress>>,
        filter: CoinbaseFilter,
        threshold: Zatoshis,
        max_utxos: Option<usize>,
        to: Option<Address>,
    },
    /// `z_shieldcoinbase`: up to `limit` mature coinbase outputs of `from`
    /// (`None`: every transparent address of the account), largest first,
    /// into one shielded payment to `to` (this wallet's or another's) of
    /// their total less the ZIP 317 fee, with `memo`; no change in any pool.
    ShieldCoinbase { from: Option<Vec<TransparentAddress>>, to: Address, memo: Option<MemoBytes>, limit: usize },
    /// A transaction this wallet created unsigned (`walletcreatefundedpczt`)
    /// and an external signer signed: finalize, store and broadcast it. The
    /// PCZT is the wallet's own copy with the signatures combined in.
    Presigned(Box<pczt::Pczt>),
    /// One transaction of a payout batch (`zipherd_payout`, node store): pay
    /// `request` from shielded notes with a single change output (no
    /// ready-note split), so its size follows from its recipients. Refused
    /// before signing when its ZIP 317 fee is over `max_fee_zat`.
    Payout { request: TransactionRequest, policy: ConfirmationsPolicy, max_fee_zat: Option<u64> },
    /// Spend exactly `notes` (or those of them still spendable) to `to`, less
    /// the fee (node store): consolidation into the wallet's own address and
    /// coinbase sweeps. Refused before signing when the fee is over `max_fee_zat`.
    SpendNotes { notes: Vec<crate::lean_db::LeanNoteRef>, to: Address, max_fee_zat: Option<u64> },
    /// Move up to `max_notes` of the wallet's Sapling notes, largest first,
    /// into `to` (its own Orchard-only address, paid in Ironwood), less the
    /// fee (node store, `zipherd_sweepsapling`). The notes are picked when the
    /// transaction is built: from NU8 the Sapling pool takes no new funds, so
    /// a transaction spending Sapling notes spends nothing else.
    SweepSapling { max_notes: usize, to: Address },
}

pub(crate) fn classify(text: String) -> SendError {
    let lower = text.to_lowercase();
    if lower.contains("insufficient") {
        SendError::new(code::INSUFFICIENT_FUNDS, format!("Insufficient funds: {text}"))
    } else if lower.contains("sync") || lower.contains("scan") {
        SendError::new(code::IN_WARMUP, format!("Wallet is not synced enough to send: {text}"))
    } else {
        SendError::new(code::WALLET_ERROR, format!("Could not build the transaction: {text}"))
    }
}

pub(crate) fn wallet_err(e: impl std::fmt::Display) -> SendError {
    SendError::new(code::WALLET_ERROR, e.to_string())
}

/// Build, prove and sign a transaction for `job`, without storing it. Blocking.
pub fn build_signed(
    db: &mut wallet::Db,
    network: Network,
    seed: &SecretVec<u8>,
    sapling_params: &std::path::Path,
    job: Job,
) -> Result<Signed, SendError> {
    let account_id = wallet::default_account(db).map_err(wallet_err)?;
    let usk = UnifiedSpendingKey::from_seed(&network, seed.expose_secret(), zip32::AccountId::ZERO)
        .map_err(|e| SendError::new(code::WALLET_ERROR, format!("key derivation failed: {e:?}")))?;
    // The unlocked seed must be the one this wallet was created from.
    let account = db.get_account(account_id).map_err(wallet_err)?.ok_or_else(|| wallet_err("account missing"))?;
    let ufvk = account.ufvk().ok_or_else(|| wallet_err("account has no spending authority"))?;
    if ufvk.encode(&network) != usk.to_unified_full_viewing_key().encode(&network) {
        return Err(wallet_err("the unlocked seed does not match this wallet"));
    }

    let change = change_strategy();
    let pczt = match job {
        Job::Pay { request, policy, source } => {
            let (spend_policy, change) = match source {
                Source::Shielded => {
                    (SpendPolicy::shielded_pools([ShieldedPool::Orchard, ShieldedPool::Ironwood]), change)
                }
                // Only the named transparent UTXOs fund the payment. The change
                // policy only applies when every flow is transparent; otherwise
                // change is still shielded.
                Source::Transparent(from) => {
                    let t = match from.map(nonempty::NonEmpty::from_vec) {
                        None => TransparentSpendPolicy::any_account_addr(),
                        Some(Some(addrs)) => TransparentSpendPolicy::from_addresses(addrs),
                        Some(None) => return Err(SendError::new(code::INVALID_PARAMETER, "No source addresses")),
                    };
                    (
                        SpendPolicy::shielded_pools([]).with_transparent(t),
                        change.with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed),
                    )
                }
            };
            let proposal = propose_transfer::<_, _, _, _, Infallible>(
                db,
                &network,
                account_id,
                &GreedyInputSelector::new(),
                &change,
                request,
                policy,
                &spend_policy,
                None,
                None,
            )
            .map_err(|e| classify(e.to_string()))?;
            to_pczt(db, network, account_id, &proposal)?
        }
        // The SDK store merges everything: the limits apply on the node store.
        Job::SendMax { to, pools, memo, policy, .. } => {
            let proposal = propose_send_max_transfer::<_, _, _, Infallible>(
                db,
                &network,
                account_id,
                &pools,
                &StandardFeeRule::Zip317,
                to.to_zcash_address(&network),
                memo,
                MaxSpendMode::MaxSpendable,
                policy,
                &LockedInputPolicy::Exclude,
                None,
            )
            .map_err(|e| classify(e.to_string()))?;
            to_pczt(db, network, account_id, &proposal)?
        }
        Job::PayPq { .. } | Job::PqSend { .. } => {
            return Err(SendError::new(code::INVALID_ADDRESS, "Post-quantum payments need the node store"));
        }
        Job::PayTex { .. } => {
            return Err(SendError::new(
                code::INVALID_ADDRESS,
                "TEX addresses need the node store (wallet_store = \"node\")",
            ));
        }
        Job::Presigned(_) => {
            return Err(SendError::new(code::WALLET_ERROR, "Offline signing needs the node store"));
        }
        Job::Payout { .. } | Job::SpendNotes { .. } | Job::SweepSapling { .. } => {
            return Err(SendError::new(
                code::WALLET_ERROR,
                "Payout batches, consolidation and sweeps need the node store (wallet_store = \"node\")",
            ));
        }
        Job::Shield { from, filter, threshold, .. } => {
            let from = match from {
                Some(addrs) => addrs,
                None => wallet::transparent_receivers(db, account_id).map_err(wallet_err)?.into_keys().collect(),
            };
            if from.is_empty() {
                return Err(SendError::new(
                    code::WALLET_ERROR,
                    "The wallet has no transparent addresses to shield from",
                ));
            }
            let proposal = propose_shielding::<_, _, _, _, Infallible>(
                db,
                &network,
                &GreedyInputSelector::new(),
                &change,
                threshold,
                &from,
                account_id,
                wallet::default_policy(),
                filter,
                None,
            )
            .map_err(|e| {
                let text = e.to_string();
                if text.contains("but only 0 zatoshis were available") {
                    SendError::new(
                        code::INSUFFICIENT_FUNDS,
                        "No transparent funds are deep enough to shield yet (ZIP 315: 3 confirmations for the \
                         wallet's own change, 10 for received funds)",
                    )
                } else {
                    classify(text)
                }
            })?;
            to_pczt(db, network, account_id, &proposal)?
        }
        Job::ShieldCoinbase { from, to, memo, limit } => {
            let from = match from {
                Some(addrs) => addrs,
                None => wallet::transparent_receivers(db, account_id).map_err(wallet_err)?.into_keys().collect(),
            };
            let proposal = propose_shielding_coinbase::<_, _, _, _, Infallible>(
                db,
                &network,
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &from,
                to.to_zcash_address(&network),
                memo,
                Some(limit),
                None,
            )
            .map_err(|e| classify(e.to_string()))?;
            to_pczt(db, network, account_id, &proposal)?
        }
    };

    let keys = transparent_signing_keys(db, account_id, &usk, &pczt)?;
    finish(pczt, &usk, &keys, sapling_params)
}

/// A transaction built as far as the wallet store is needed.
pub enum Prepared {
    /// Built completely (the SDK store).
    Signed(Box<Signed>),
    /// Still to be proved and signed; the store is not needed for that.
    Unproved(Box<Unproved>),
    /// Signed elsewhere: only finalized and checked (its proofs verified).
    Presigned(Box<pczt::Pczt>),
}

/// An unproved PCZT (anchors and witnesses included) and what signs it.
pub struct Unproved {
    pub pczt: pczt::Pczt,
    pub usk: UnifiedSpendingKey,
    /// Secret keys of its transparent inputs, by input index.
    pub keys: Vec<(usize, secp256k1::SecretKey)>,
    /// A transaction this one spends from, sent first (the hop of a TEX payment).
    pub parent: Option<Box<Unproved>>,
}

impl Prepared {
    /// Prove, sign and extract (the slow half). Blocking; needs no store.
    pub fn finish(self, sapling_params: &std::path::Path) -> Result<Signed, SendError> {
        match self {
            Prepared::Signed(s) => Ok(*s),
            Prepared::Unproved(u) => u.finish(sapling_params),
            Prepared::Presigned(p) => finish_presigned(*p, sapling_params),
        }
    }
}

impl Unproved {
    pub fn finish(self, sapling_params: &std::path::Path) -> Result<Signed, SendError> {
        let parent = self.parent.map(|p| p.finish(sapling_params)).transpose()?;
        let mut signed = finish(self.pczt, &self.usk, &self.keys, sapling_params)?;
        signed.parent = parent.map(Box::new);
        Ok(signed)
    }
}

/// Prove, sign and extract a PCZT into a [`Signed`] transaction.
pub(crate) fn finish(
    pczt: pczt::Pczt,
    usk: &UnifiedSpendingKey,
    keys: &[(usize, secp256k1::SecretKey)],
    sapling_params: &std::path::Path,
) -> Result<Signed, SendError> {
    // Before the prover runs: a transaction nodes would not relay is refused here.
    let est = crate::tx_size::check(&pczt)?;
    let pczt = set_sapling_proof_keys(pczt, usk)?;
    let (pczt, sapling) = prove_pczt(pczt, sapling_params)?;
    let pczt = sign_pczt(pczt, usk, keys)?;
    extract_signed(pczt, sapling, Some(est))
}

/// A proved and signed PCZT (signed here or by an external signer) as a
/// [`Signed`] transaction.
pub(crate) fn finish_presigned(pczt: pczt::Pczt, sapling_params: &std::path::Path) -> Result<Signed, SendError> {
    let sapling = if pczt.has_data_in_pool(zcash_protocol::PoolType::SAPLING) {
        Some(crate::sapling_params::prover(sapling_params).map_err(|e| {
            SendError::new(
                code::WALLET_ERROR,
                format!("This transaction has Sapling parts: {e:#}; run `zipherd fetch-params`"),
            )
        })?)
    } else {
        None
    };
    extract_signed(pczt, sapling, None)
}

/// Extract the final transaction from a finalized copy of `pczt`, so its txid
/// and bytes can be recorded before the wallet commits it.
fn extract_signed(pczt: pczt::Pczt, sapling: SaplingProver, est: Option<usize>) -> Result<Signed, SendError> {
    let vk = orchard_vk()?;
    let finalized = pczt::roles::spend_finalizer::SpendFinalizer::new(pczt.clone())
        .finalize_spends()
        .map_err(|e| wallet_err(format!("finalizing spends failed: {e:?}")))?;
    let sapling_vk = sapling.as_ref().map(|p| p.verifying_keys());
    let mut extractor = pczt::roles::tx_extractor::TransactionExtractor::new(finalized).with_orchard(&vk);
    if let Some((spend, output)) = &sapling_vk {
        extractor = extractor.with_sapling(spend, output);
    }
    let tx = extractor.extract().map_err(|e| wallet_err(format!("extracting the transaction failed: {e:?}")))?;
    let mut raw = Vec::new();
    tx.write(&mut raw).map_err(|e| wallet_err(format!("serializing the transaction: {e}")))?;
    if let Some(est) = est {
        crate::tx_size::audit(est, raw.len());
    }
    Ok(Signed {
        pczt: Some(pczt),
        pq: None,
        txid: tx.txid(),
        raw,
        expiry_height: u32::from(tx.expiry_height()),
        sapling,
        parent: None,
    })
}

/// A fully signed transaction, not yet in the wallet.
#[derive(Clone)]
pub struct Signed {
    /// The signed request of a regular transaction.
    pub pczt: Option<pczt::Pczt>,
    /// What to record for a post-quantum payment (built outside the regular PCZT).
    pub pq: Option<crate::lean_pq::PqRecord>,
    pub txid: TxId,
    pub raw: Vec<u8>,
    pub expiry_height: u32,
    /// Present when the transaction has Sapling parts (their proofs are
    /// verified again when the wallet stores it).
    pub sapling: SaplingProver,
    /// A transaction this one spends from, built with it and sent first (the
    /// hop of a TEX payment).
    pub parent: Option<Box<Signed>>,
}

pub(crate) fn orchard_vk() -> Result<orchard::circuit::VerifyingKey, SendError> {
    Ok(cached_orchard_proving_key(orchard::circuit::OrchardCircuitVersion::PostNu6_3)
        .map_err(|e| SendError::new(code::WALLET_ERROR, format!("Orchard circuit unavailable: {e:?}")))?
        .verifying_key())
}

/// Commit a signed transaction to the wallet (marks its inputs spent). The
/// caller must have recorded `signed.txid`/`raw` first.
pub fn commit(db: &mut wallet::Db, network: Network, signed: Signed) -> Result<(), SendError> {
    commit_to::<_, zcash_client_sqlite::ReceivedNoteId>(db, network, signed)
}

/// [`commit`] for any wallet store.
pub(crate) fn commit_to<DbT, N>(db: &mut DbT, network: Network, signed: Signed) -> Result<(), SendError>
where
    DbT: zcash_client_backend::data_api::WalletWrite + zcash_client_backend::data_api::WalletCommitmentTrees,
    <DbT as WalletRead>::AccountId: serde::de::DeserializeOwned,
    <DbT as WalletRead>::Error: std::fmt::Display,
    <DbT as zcash_client_backend::data_api::WalletCommitmentTrees>::Error: std::fmt::Display,
    N: std::fmt::Display,
{
    let vk = orchard_vk()?;
    let sapling_vk = signed.sapling.as_ref().map(|p| p.verifying_keys());
    let txid = extract_and_store_transaction_from_pczt::<_, N>(
        db,
        &network,
        signed.pczt.ok_or_else(|| wallet_err("this transaction has no regular signing request"))?,
        sapling_vk.as_ref().map(|(s, o)| (s, o)),
        Some(&vk),
    )
    .map_err(|e| SendError::new(code::WALLET_ERROR, format!("Storing the transaction failed: {e}")))?;
    if txid != signed.txid {
        // Cannot happen for a deterministic extraction; refuse to continue if it does.
        return Err(wallet_err(format!("wallet stored {txid} but {} was recorded", signed.txid)));
    }
    Ok(())
}

fn to_pczt<FeeRuleT, N>(
    db: &mut wallet::Db,
    network: Network,
    account_id: zcash_client_sqlite::AccountUuid,
    proposal: &zcash_client_backend::proposal::Proposal<FeeRuleT, N>,
) -> Result<pczt::Pczt, SendError>
where
    FeeRuleT: zcash_primitives::transaction::fees::FeeRule,
    FeeRuleT::Error: std::fmt::Display,
    N: std::fmt::Display,
{
    if proposal.steps().len() != 1 {
        return Err(SendError::new(
            code::WALLET_ERROR,
            "This payment needs a multi-step transaction, which is not supported yet",
        ));
    }
    // Before any witness is computed: refuse what nodes would not relay.
    if let Ok(shape) = crate::tx_size::Shape::of_proposal(proposal, &network) {
        crate::tx_size::check_shape(&shape, None)?;
    }
    let expiry = crate::lean_db::upgrade_safe_expiry(&network, proposal, None)?;
    create_pczt_from_proposal::<_, _, Infallible, _, Infallible, _>(
        db,
        &network,
        account_id,
        OvkPolicy::Sender,
        proposal,
        expiry,
        BundlePadding::DEFAULT,
    )
    .map_err(|e| SendError::new(code::WALLET_ERROR, format!("Could not create the transaction: {e}")))
}

/// For each transparent input of `pczt` (by index), the secret key that spends
/// it. Inputs are matched by script against the wallet's own receivers, so a
/// PCZT can never trick the signer into using an unrelated key.
fn transparent_signing_keys(
    db: &wallet::Db,
    account_id: zcash_client_sqlite::AccountUuid,
    usk: &UnifiedSpendingKey,
    pczt: &pczt::Pczt,
) -> Result<Vec<(usize, secp256k1::SecretKey)>, SendError> {
    let inputs = pczt.transparent().inputs();
    if inputs.is_empty() {
        return Ok(vec![]);
    }
    let receivers = wallet::transparent_receivers(db, account_id).map_err(wallet_err)?;
    let by_script: std::collections::HashMap<Vec<u8>, _> =
        receivers.into_iter().map(|(addr, path)| (wallet::script_bytes(&addr), path)).collect();
    inputs
        .iter()
        .enumerate()
        .map(|(i, input)| {
            let (scope, index) = by_script
                .get(input.script_pubkey())
                .ok_or_else(|| wallet_err(format!("transparent input {i} does not belong to this wallet")))?;
            let sk = usk
                .transparent()
                .derive_secret_key(*scope, *index)
                .map_err(|e| wallet_err(format!("transparent key derivation failed: {e:?}")))?;
            Ok((i, sk))
        })
        .collect()
}

/// Give each of the wallet's Sapling spends its proof generation key, which
/// the prover needs and the proposal leaves out. A spend is the external or
/// the internal (change) key's: the one whose nullifier for the spent note is
/// the spend's. Dummy spends already carry their own key.
pub(crate) fn set_sapling_proof_keys(pczt: pczt::Pczt, usk: &UnifiedSpendingKey) -> Result<pczt::Pczt, SendError> {
    if pczt.sapling().spends().is_empty() {
        return Ok(pczt);
    }
    let external = usk.sapling().expsk.proof_generation_key();
    let internal = usk.sapling().derive_internal().expsk.proof_generation_key();
    let updater = pczt::roles::updater::Updater::new(pczt)
        .update_sapling_with(|mut u| {
            let todo: Vec<(usize, sapling::ProofGenerationKey)> = u
                .bundle()
                .spends()
                .iter()
                .enumerate()
                .filter(|(_, s)| s.proof_generation_key().is_none())
                .map(|(i, s)| {
                    let (Some(recipient), Some(value), Some(rseed), Some(witness)) =
                        (s.recipient(), s.value(), s.rseed(), s.witness())
                    else {
                        return Err(sapling::pczt::UpdaterError::InvalidIndex);
                    };
                    let note = sapling::Note::from_parts(*recipient, *value, *rseed);
                    let position = u64::from(witness.position());
                    [&external, &internal]
                        .into_iter()
                        .find(|k| note.nf(&k.to_viewing_key().nk, position) == *s.nullifier())
                        .map(|k| (i, k.clone()))
                        .ok_or(sapling::pczt::UpdaterError::InvalidIndex)
                })
                .collect::<Result<_, _>>()?;
            for (i, key) in todo {
                u.update_spend_with(i, |mut s| s.set_proof_generation_key(key))?;
            }
            Ok(())
        })
        .map_err(|e| wallet_err(format!("a Sapling spend is not this wallet's: {e:?}")))?;
    Ok(updater.finish())
}

/// Prove every bundle that needs it. Returns the Sapling prover when the
/// transaction has Sapling parts, since extraction verifies those proofs.
type SaplingProver = Option<std::sync::Arc<zcash_proofs::prover::LocalTxProver>>;

pub(crate) fn prove_pczt(
    pczt: pczt::Pczt,
    sapling_params: &std::path::Path,
) -> Result<(pczt::Pczt, SaplingProver), SendError> {
    use pczt::roles::prover::Prover;
    let pk = || {
        cached_orchard_proving_key(orchard::circuit::OrchardCircuitVersion::PostNu6_3)
            .map_err(|e| SendError::new(code::WALLET_ERROR, format!("Orchard circuit unavailable: {e:?}")))
    };
    let mut prover = Prover::new(pczt);
    let mut sapling = None;
    if prover.requires_sapling_proofs() {
        let params = crate::sapling_params::prover(sapling_params).map_err(|e| {
            SendError::new(
                code::WALLET_ERROR,
                format!("Sapling spends and outputs need the Sapling parameters ({e:#}); run `zipherd fetch-params`"),
            )
        })?;
        prover = prover
            .create_sapling_proofs(&*params, &*params)
            .map_err(|e| SendError::new(code::WALLET_ERROR, format!("Sapling proof failed: {e:?}")))?;
        sapling = Some(params);
    }
    if prover.requires_orchard_proof() {
        prover = prover
            .create_orchard_proof(pk()?)
            .map_err(|e| SendError::new(code::WALLET_ERROR, format!("Orchard proof failed: {e:?}")))?;
    }
    if prover.requires_ironwood_proof() {
        prover = prover
            .create_ironwood_proof(pk()?)
            .map_err(|e| SendError::new(code::WALLET_ERROR, format!("Ironwood proof failed: {e:?}")))?;
    }
    Ok((prover.finish(), sapling))
}

/// The local signer. A future external signer (offline machine, HSM, FROST
/// quorum) replaces this function and nothing else.
pub(crate) fn sign_pczt(
    pczt: pczt::Pczt,
    usk: &UnifiedSpendingKey,
    transparent_keys: &[(usize, secp256k1::SecretKey)],
) -> Result<pczt::Pczt, SendError> {
    use pczt::roles::signer::{Error as SignerError, Signer};
    let ask = orchard::keys::SpendAuthorizingKey::from(usk.orchard());
    let mut signer =
        Signer::new(pczt).map_err(|e| SendError::new(code::WALLET_ERROR, format!("PCZT signer init failed: {e:?}")))?;
    for (i, sk) in transparent_keys {
        signer.sign_transparent(*i, sk).map_err(|e| {
            SendError::new(code::WALLET_ERROR, format!("transparent signing of input {i} failed: {e:?}"))
        })?;
    }
    // Bundles are padded with dummy spends under random keys: skip those.
    let mut i = 0;
    loop {
        match signer.sign_orchard(i, &ask) {
            Ok(()) | Err(SignerError::OrchardSign(orchard::pczt::SignerError::WrongSpendAuthorizingKey)) => i += 1,
            Err(SignerError::InvalidIndex) => break,
            Err(e) => return Err(SendError::new(code::WALLET_ERROR, format!("Orchard signing failed: {e:?}"))),
        }
    }
    // One spend authorizing key signs both scopes (ZIP 32 internal keys
    // differ in nsk only); dummy spends are under random keys.
    let sapling_ask = &usk.sapling().expsk.ask;
    let mut i = 0;
    loop {
        match signer.sign_sapling(i, sapling_ask) {
            Ok(()) | Err(SignerError::SaplingSign(sapling::pczt::SignerError::WrongSpendAuthorizingKey)) => i += 1,
            Err(SignerError::InvalidIndex) => break,
            Err(e) => return Err(SendError::new(code::WALLET_ERROR, format!("Sapling signing failed: {e:?}"))),
        }
    }
    let mut i = 0;
    loop {
        match signer.sign_ironwood(i, &ask) {
            Ok(()) | Err(SignerError::IronwoodSign(orchard::pczt::SignerError::WrongSpendAuthorizingKey)) => i += 1,
            Err(SignerError::InvalidIndex) => break,
            Err(e) => return Err(SendError::new(code::WALLET_ERROR, format!("Ironwood signing failed: {e:?}"))),
        }
    }
    Ok(signer.finish())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BroadcastOutcome {
    Accepted,
    /// The backend refused the transaction; it will never confirm as is.
    Rejected(String),
    /// Could not reach the backend; retry later.
    Unreachable(String),
}

pub async fn broadcast(lightwalletd: &str, proxy: Option<&str>, raw: &[u8]) -> BroadcastOutcome {
    let mut client = match node::connect(lightwalletd, proxy).await {
        Ok(c) => c,
        Err(e) => return BroadcastOutcome::Unreachable(format!("{e:#}")),
    };
    match client.send_transaction(RawTransaction { data: raw.to_vec(), height: 0 }).await {
        Err(status) => BroadcastOutcome::Unreachable(status.to_string()),
        Ok(resp) => {
            let resp = resp.into_inner();
            // Only an explicit success counts. Any error text (including
            // "already known" variants) leaves the send unresolved: it is
            // rebroadcast and settled by what the chain shows.
            if resp.error_code == 0 {
                BroadcastOutcome::Accepted
            } else {
                BroadcastOutcome::Rejected(format!("{} ({})", resp.error_message, resp.error_code))
            }
        }
    }
}

/// Whether a node rejection says the transaction's anchor is not a tree root
/// of the node's best chain, as Zakura and Zebra word it ("unknown
/// Sapling/Orchard/Ironwood anchor"): the block it was built against was
/// reorged away (or the node is behind). zcashd reports a missing anchor only
/// as `bad-txns-shielded-requirements-not-met`, which says nothing about the
/// anchor, so it is not matched. Such a transaction becomes valid again if a
/// reorg brings that block back.
/// Whether a node's refusal of a transaction it was just handed is final for
/// that transaction: a policy or consensus check that fails the same way on
/// every node (too large for the mempool, non-standard, invalid), so the node
/// did not accept or relay it. Anything that can pass later or means the node
/// may hold it (already known, a conflict, missing inputs or an anchor during a
/// reorg, a full mempool, fees, expiry near the tip, "rejected until the next
/// chain tip", transport errors) is not: when unsure, it is not.
pub fn is_final_refusal(reason: &str) -> bool {
    let r = reason.to_lowercase();
    const MAYBE_LATER: &[&str] = &[
        "already",
        "known",
        "duplicate",
        "conflict",
        "missing",
        "orphan",
        "anchor",
        "until the next",
        "chain tip",
        "full",
        "fee",
        "expir",
        "timeout",
        "timed out",
        "connect",
        "unavailable",
        "busy",
        "try again",
    ];
    const FINAL: &[&str] = &[
        "exceeding the configured mempool maximum",
        "did not pass standard validation",
        "mempool policy",
        "bad-txns",
        "invalid",
    ];
    !MAYBE_LATER.iter().any(|m| r.contains(m)) && FINAL.iter().any(|m| r.contains(m))
}

/// Whether a node refused a transaction only because its fee is under the
/// node's minimum, as Zakura and Zebra ("failed to verify ZIP-317 transaction
/// rules") and zcashd ("tx unpaid action limit exceeded") word it.
pub fn is_fee_refusal(reason: &str) -> bool {
    let r = reason.to_lowercase();
    ["zip-317 transaction rules", "unpaid action limit exceeded"].iter().any(|m| r.contains(m))
}

pub fn is_anchor_rejection(reason: &str) -> bool {
    let r = reason.to_lowercase();
    ["unknown sapling anchor", "unknown orchard anchor", "unknown ironwood anchor", "unknown sprout anchor"]
        .iter()
        .any(|m| r.contains(m))
}

/// What a transaction spends: its shielded nullifiers (tagged by pool) and
/// transparent prevouts. Two transactions with a common entry can never both
/// be mined. Orchard-protocol bundles carry dummy spends with random
/// nullifiers; those never match by chance, so a match is real.
pub fn spent_inputs(raw: &[u8], branch: zcash_protocol::consensus::BranchId) -> Result<Vec<Vec<u8>>, SendError> {
    let tx = zcash_primitives::transaction::Transaction::read(raw, branch)
        .map_err(|e| wallet_err(format!("reading the transaction: {e}")))?;
    let mut out: Vec<Vec<u8>> = vec![];
    if let Some(b) = tx.sapling_bundle() {
        out.extend(b.shielded_spends().iter().map(|s| [&[0u8][..], &s.nullifier().0[..]].concat()));
    }
    if let Some(b) = tx.orchard_bundle() {
        out.extend(b.actions().iter().map(|a| [&[1u8][..], &a.nullifier().to_bytes()[..]].concat()));
    }
    if let Some(b) = tx.ironwood_bundle() {
        out.extend(b.actions().iter().map(|a| [&[2u8][..], &a.nullifier().to_bytes()[..]].concat()));
    }
    if let Some(b) = tx.transparent_bundle() {
        out.extend(
            b.vin.iter().map(|i| [&[3u8][..], &i.prevout().hash()[..], &i.prevout().n().to_le_bytes()[..]].concat()),
        );
    }
    Ok(out)
}

/// Whether `candidate` (its spent inputs) shares an input with each of the
/// transactions in `family`, so that once any one of them is mined none of the
/// others can be: a replacement must conflict with every live transaction of
/// its payment, not only the one it directly replaces.
pub fn shares_an_input_with_each(family: &[Vec<Vec<u8>>], candidate: &[Vec<u8>]) -> bool {
    let c: std::collections::HashSet<&Vec<u8>> = candidate.iter().collect();
    family.iter().all(|member| member.iter().any(|i| c.contains(i)))
}

/// The change strategy for every proposal: ZIP 317 fees, change to Ironwood,
/// split per the ready-note pool setting ([`crate::tune::note_pool`]). With
/// the default target of one note this is a single change output, exactly as
/// the single-output strategy makes it (both run the same balance code with a
/// single-output split policy).
pub fn change_strategy<I>() -> MultiOutputChangeStrategy<StandardFeeRule, I> {
    change_strategy_with(true)
}

/// [`change_strategy`], or with `pool = false` always a single change output
/// (payout batches, whose transaction sizes must follow from their recipients).
pub fn change_strategy_with<I>(pool: bool) -> MultiOutputChangeStrategy<StandardFeeRule, I> {
    let (target, min_zat) = if pool { crate::tune::note_pool() } else { (1, 0) };
    let split = match (std::num::NonZeroUsize::new(target), Zatoshis::from_u64(min_zat)) {
        (Some(t), Ok(min)) if target > 1 => SplitPolicy::with_min_output_value(t, min),
        _ => SplitPolicy::single_output(),
    };
    MultiOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        ShieldedPool::Ironwood,
        DustOutputPolicy::default(),
        split,
    )
}

#[cfg(test)]
mod tests {
    use super::is_final_refusal;

    #[test]
    fn only_refusals_that_fail_the_same_way_everywhere_are_final() {
        for r in [
            "sendrawtransaction: node error -25: failed to validate tx: transaction did not pass mempool policy: \
             transaction is 760296 bytes, exceeding the configured mempool maximum",
            "sendrawtransaction: node error -26: transaction did not pass standard validation",
            "sendrawtransaction: node error -26: bad-txns-vout-negative",
            "sendrawtransaction: node error -25: transaction is invalid: bad signature",
        ] {
            assert!(is_final_refusal(r), "{r}");
        }
        for r in [
            "sendrawtransaction: node error -25: transaction will be rejected from the mempool until the next chain tip",
            "sendrawtransaction: node error -27: transaction already in mempool",
            "sendrawtransaction: node error -26: txn-mempool-conflict",
            "sendrawtransaction: node error -25: missing inputs",
            "sendrawtransaction: node error -25: invalid: unknown Ironwood anchor",
            "sendrawtransaction: node error -26: mempool full",
            "sendrawtransaction: node error -26: transaction did not pass mempool policy: fee too low",
            "sendrawtransaction: node error -25: tx-expiring-soon",
            "connection refused",
            "",
        ] {
            assert!(!is_final_refusal(r), "{r}");
        }
    }

    #[test]
    fn fee_refusals_are_recognised() {
        for r in [
            "sendrawtransaction: node error -25: failed to validate tx: transaction did not pass consensus validation: \
             failed to verify ZIP-317 transaction rules, transaction was not inserted to mempool: Unpaid actions is \
             higher than the limit",
            "sendrawtransaction: node error -26: 66: tx unpaid action limit exceeded",
        ] {
            assert!(super::is_fee_refusal(r), "{r}");
            assert!(!is_final_refusal(r), "other sends keep retrying: {r}");
        }
        assert!(!super::is_fee_refusal("sendrawtransaction: node error -26: mempool full"));
    }

    use super::*;

    const UA_TEST: &str = "utest1ql5ajapd9hj4y3hp3tp2m4r353a7d2nz76ju5rrk879f7ryxekqjlu7x8r3k368ls3jq5wvwmd4xnyh8h5jaekhv447uf92h6ur2r0m5";

    fn r(address: &str, zats: u64, memo: Option<Vec<u8>>) -> Recipient {
        Recipient { address: address.into(), amount: Zatoshis::from_u64(zats).unwrap(), memo }
    }

    #[test]
    fn builds_requests_and_checks_network() {
        assert!(build_request(Network::TestNetwork, &[r(UA_TEST, 1000, Some(b"hi".to_vec()))]).is_ok());
        let e = build_request(Network::MainNetwork, &[r(UA_TEST, 1000, None)]).err().unwrap();
        assert_eq!(e.code, code::INVALID_ADDRESS);
        let e = build_request(Network::TestNetwork, &[r("nonsense", 1000, None)]).err().unwrap();
        assert_eq!(e.code, code::INVALID_ADDRESS);
        assert!(build_request(Network::TestNetwork, &[]).is_err());
    }

    #[test]
    fn anchor_rejections_are_recognised() {
        for r in [
            "node error: -26: failed to validate transaction: unknown Ironwood anchor: Anchor(..)",
            "unknown Sapling anchor: 0x00",
            "Unknown Orchard anchor",
        ] {
            assert!(is_anchor_rejection(r), "{r}");
        }
        for r in [
            "insufficient fee",
            "transaction already in mempool",
            "bad-txns-inputs-spent",
            "anchor",
            "bad-txns-shielded-requirements-not-met",
            "anchor not found",
        ] {
            assert!(!is_anchor_rejection(r), "{r}");
        }
    }

    /// O spends {Z, X}; R replaced it spending {X, Y}; R became invalid too. A
    /// second replacement spending only {Y} conflicts with R but not with O, so
    /// O and it could both be mined: it must be refused. {X} conflicts with both.
    #[test]
    fn a_replacement_must_conflict_with_the_whole_chain() {
        let (z, x, y) = (vec![1u8], vec![2u8], vec![3u8]);
        let family = vec![vec![z.clone(), x.clone()], vec![x.clone(), y.clone()]];
        assert!(!shares_an_input_with_each(&family, std::slice::from_ref(&y)));
        assert!(shares_an_input_with_each(&family[1..], std::slice::from_ref(&y)), "the predecessor alone");
        assert!(shares_an_input_with_each(&family, std::slice::from_ref(&x)));
        assert!(shares_an_input_with_each(&family, &[z, y]));
    }

    #[test]
    fn rejects_oversized_memo_and_transparent_memo() {
        let e = build_request(Network::TestNetwork, &[r(UA_TEST, 1, Some(vec![0; 513]))]).err().unwrap();
        assert_eq!(e.code, code::INVALID_PARAMETER);
        let taddr = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";
        assert!(build_request(Network::TestNetwork, &[r(taddr, 1000, None)]).is_ok());
        assert!(build_request(Network::TestNetwork, &[r(taddr, 1000, Some(b"x".to_vec()))]).is_err());
    }
}
