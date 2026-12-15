//! Offline signing: read a PCZT, say exactly what it pays, and sign it with a
//! seed that never touches a networked machine.
//!
//! The online (watch-only) wallet creates the PCZT with
//! `walletcreatefundedpczt`; `zipherd signpczt` signs it on the offline
//! machine; `sendpczt` broadcasts it. The signer trusts nothing the online
//! machine claims: every figure it shows is checked against the transaction
//! itself.
//!
//! - Transparent inputs must carry a BIP 44 path under this seed's
//!   fingerprint, and the key at that path must be the one the input's script
//!   pays. The signature (ZIP 244) commits to every input's value and script.
//! - Each shielded spend must be a note of this seed's account (its nullifier
//!   and randomized key are recomputed from our viewing key).
//! - Each shielded output's recipient and value must open its note
//!   commitment, so the address and amount shown are the ones paid.
//! - Per pool, spends minus outputs must equal the transaction's value
//!   balance, so no value hides in parts the summary does not show. The fee
//!   is then what the transaction itself implies.

use crate::net::Network;
use secrecy::{ExposeSecret, SecretVec};
use serde::Serialize;
use zcash_keys::address::UnifiedAddress;
use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_primitives::transaction::txid::{TxIdDigester, to_txid};
use zcash_protocol::consensus::{NetworkConstants, Parameters};
use zcash_protocol::{PoolType, ShieldedPool};
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::keys::{NonHardenedChildIndex, TransparentKeyScope};
use zip32::fingerprint::SeedFingerprint;

const HARDENED: u32 = 0x8000_0000;

/// The keys a summary is read against: an account's viewing key and, when
/// known, the seed fingerprint and account index it derives from.
pub struct Owner {
    pub ufvk: UnifiedFullViewingKey,
    pub derivation: Option<(SeedFingerprint, zip32::AccountId)>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Input {
    /// `transparent`, `orchard` or `ironwood`.
    pub pool: &'static str,
    /// `txid:vout` (transparent inputs).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    pub value_zat: u64,
    /// Checked to belong to the owner's keys.
    pub ours: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Output {
    pub pool: &'static str,
    pub address: String,
    pub value_zat: u64,
    /// `external` (someone else), `change` (our internal address) or `own`
    /// (one of our receiving addresses).
    pub role: &'static str,
    /// A shielded output's text memo, as its recipient will read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Summary {
    pub txid: String,
    pub expiry_height: u32,
    /// The network upgrade whose rules it is built for.
    pub branch: String,
    pub fee_zat: u64,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    /// Padding actions of the shielded bundles (no value).
    pub padding: usize,
    /// Whether ownership was checked against keys (`ours`, `role`).
    pub checked: bool,
}

impl Summary {
    /// What leaves the owner's wallet: outputs to others.
    pub fn external_zat(&self) -> u64 {
        self.outputs.iter().filter(|o| o.role == "external").map(|o| o.value_zat).sum()
    }

    /// A text summary for the operator of the offline machine.
    pub fn render(&self) -> String {
        let zec = |z: u64| format!("{}.{:08}", z / 100_000_000, z % 100_000_000);
        let mut s = format!(
            "Transaction {}\nNetwork upgrade {}, expires at height {}\n",
            self.txid, self.branch, self.expiry_height
        );
        if !self.checked {
            s += "(No keys given: which inputs and outputs are a wallet's own is not checked.)\n";
        }
        s += "\nSpends:\n";
        for i in &self.inputs {
            let from = i.address.clone().unwrap_or_else(|| format!("{} note", i.pool));
            let mark = if i.ours || !self.checked { "" } else { "  (NOT THIS WALLET'S)" };
            s += &format!("  {:>20} ZEC  {from}{mark}\n", zec(i.value_zat));
        }
        s += "\nPays:\n";
        for o in &self.outputs {
            let role = match o.role {
                "change" => "  (change, back to this wallet)",
                "own" => "  (an address of this wallet)",
                _ => "",
            };
            s += &format!("  {:>20} ZEC  {}{role}\n", zec(o.value_zat), o.address);
            if let Some(m) = &o.memo {
                s += &format!("  {:>20}      memo: {}\n", "", display_text(m));
            }
        }
        s += &format!("\nFee: {} ZEC\n", zec(self.fee_zat));
        if self.checked {
            s += &format!("Leaves this wallet: {} ZEC (plus the fee)\n", zec(self.external_zat()));
        }
        s
    }
}

/// Untrusted text (a memo the PCZT's creator wrote) made safe to print on one
/// line of the operator's terminal: control characters (line breaks, escape
/// sequences that move the cursor or rewrite earlier lines) and the invisible
/// characters that reorder or hide text are shown escaped, as is the
/// backslash, so the escaped form cannot be mistaken for the real text.
pub fn display_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden =
            matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}');
        if c == '\\' || c.is_control() || hidden {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

fn err(m: impl Into<String>) -> String {
    m.into()
}

/// The txid of `pczt` (ZIP 244: signatures are not part of it, so it is the
/// same before and after signing).
pub fn txid(pczt: &pczt::Pczt) -> Result<zcash_primitives::transaction::TxId, String> {
    let effects = pczt.clone().into_effects().map_err(|e| err(format!("not a complete transaction: {e:?}")))?;
    Ok(to_txid(effects.version(), effects.consensus_branch_id(), &effects.digest(TxIdDigester)))
}

/// Highest address index a change or own transparent output may use: beyond
/// it a wallet scanning with a gap limit would never find the funds.
const MAX_OWN_INDEX: u32 = 1_000_000;

/// The transparent key a BIP 44 path of this owner names, if the path is one.
/// For an output (`for_output`), only the external and internal chains below
/// [`MAX_OWN_INDEX`] count as ours: anything else is shown as a foreign
/// address, so the operator (and an allowlist) sees it.
fn bip44_path(
    owner: &Owner,
    network: &Network,
    fp: &[u8; 32],
    path: &[u32],
    for_output: bool,
) -> Option<(TransparentKeyScope, NonHardenedChildIndex)> {
    let (seed_fp, account) = owner.derivation.as_ref()?;
    if &seed_fp.to_bytes() != fp {
        return None;
    }
    match path {
        [purpose, coin, acct, scope, index]
            if *purpose == 44 | HARDENED
                && *coin == network.network_type().coin_type() | HARDENED
                && *acct == u32::from(*account) | HARDENED
                && *scope < HARDENED
                && (!for_output || (*scope <= 1 && *index < MAX_OWN_INDEX)) =>
        {
            Some((TransparentKeyScope::custom(*scope)?, NonHardenedChildIndex::from_index(*index)?))
        }
        _ => None,
    }
}

/// For a transparent input or output: the (scope, index) of ours it pays, if
/// one of its BIP 44 paths derives exactly the key its script pays.
fn transparent_owner(
    owner: Option<&Owner>,
    network: &Network,
    script_addr: Option<TransparentAddress>,
    derivations: &[([u8; 33], [u8; 32], Vec<u32>)],
    for_output: bool,
) -> Option<(TransparentKeyScope, NonHardenedChildIndex)> {
    let owner = owner?;
    let account_key = owner.ufvk.p2pkh()?;
    let script_addr = script_addr?;
    for (pubkey, fp, path) in derivations {
        let Some((scope, index)) = bip44_path(owner, network, fp, path, for_output) else { continue };
        let Ok(derived) = account_key.derive_address_pubkey(scope, index) else { continue };
        if &derived.serialize() == pubkey && TransparentAddress::from_pubkey(&derived) == script_addr {
            return Some((scope, index));
        }
    }
    None
}

fn encode_t(network: &Network, a: &TransparentAddress) -> String {
    zcash_keys::address::Address::Transparent(*a).encode(network)
}

/// A transparent key path of ours: (scope, index).
type TPath = (TransparentKeyScope, NonHardenedChildIndex);

/// ZIP 317 conventional fee for this many logical actions.
fn zip317_fee(logical_actions: usize) -> u64 {
    5_000 * logical_actions.max(2) as u64
}

/// The memo of a note, decrypted the way its recipient will decrypt it: from
/// the note itself (ZIP 212 derives the ephemeral secret from its seed). `None`
/// if the transmitted ciphertext does not open to exactly this note, i.e. the
/// recipient could never find or spend it.
fn recoverable_memo<D>(domain: &D, note: &D::Note, action: &orchard::pczt::Action) -> Option<D::Memo>
where
    D: zcash_note_encryption::Domain<Note = orchard::Note>,
    orchard::pczt::Action: zcash_note_encryption::ShieldedOutput<D, { zcash_note_encryption::ENC_CIPHERTEXT_SIZE }>,
{
    let esk = D::derive_esk(note)?;
    let pk_d = D::get_pk_d(note);
    let (n, _, memo) = zcash_note_encryption::try_output_recovery_with_pkd_esk(domain, pk_d, esk, action)?;
    (orchard::note::ExtractedNoteCommitment::from(n.commitment())
        == orchard::note::ExtractedNoteCommitment::from(note.commitment()))
    .then_some(memo)
}

fn memo_text(memo: &[u8; 512]) -> Option<String> {
    match zcash_protocol::memo::Memo::from_bytes(memo).ok()? {
        zcash_protocol::memo::Memo::Text(t) => Some(t.to_string()),
        zcash_protocol::memo::Memo::Empty => None,
        _ => Some(format!("(binary memo {})", hex::encode(&memo[..16]))),
    }
}

/// Read `pczt` against `owner`'s keys. With `strict`, anything the summary
/// could not vouch for is an error: an input not provably ours, a hidden
/// value, an output whose address or amount does not open its commitment.
pub fn summarize(pczt: &pczt::Pczt, network: &Network, owner: Option<&Owner>, strict: bool) -> Result<Summary, String> {
    analyze(pczt, network, owner, strict).map(|a| a.summary)
}

/// What [`analyze`] found, for signing.
struct Analysis {
    summary: Summary,
    /// Each transparent input's key path when it is ours.
    paths: Vec<Option<TPath>>,
    /// Orchard and Ironwood action indices whose spend is a note of ours (with
    /// a value shown in the summary). Only these may be signed.
    ours: [Vec<usize>; 2],
}

fn analyze(pczt: &pczt::Pczt, network: &Network, owner: Option<&Owner>, strict: bool) -> Result<Analysis, String> {
    use pczt::roles::verifier::{OrchardError, TransparentError, Verifier};
    if pczt.has_data_in_pool(PoolType::SAPLING) {
        return Err(err("Sapling spends and outputs are not supported for offline signing"));
    }
    let effects = pczt.clone().into_effects().map_err(|e| err(format!("not a complete transaction: {e:?}")))?;
    let txid = to_txid(effects.version(), effects.consensus_branch_id(), &effects.digest(TxIdDigester));
    let expiry_height = u32::from(effects.expiry_height());
    if strict {
        // A transaction that never expires stays valid forever: a signature
        // for it could be held back and broadcast long after it was given up.
        if expiry_height == 0 {
            return Err(err("the transaction never expires (expiry height 0)"));
        }
        if effects.lock_time() != 0 {
            return Err(err(format!("the transaction is time-locked (lock time {})", effects.lock_time())));
        }
    }
    let mut inputs = vec![];
    let mut outputs = vec![];
    let mut paths = vec![];
    let (mut t_in, mut t_out) = (0u64, 0u64);
    let (mut n_tin, mut n_tout) = (0usize, 0usize);

    let derivs = |m: &std::collections::BTreeMap<[u8; 33], zcash_transparent::pczt::Bip32Derivation>| -> Vec<([u8; 33], [u8; 32], Vec<u32>)> {
        m.iter().map(|(pk, d)| (*pk, *d.seed_fingerprint(), d.derivation_path().iter().map(|c| c.0).collect())).collect()
    };
    let verifier = Verifier::new(pczt.clone())
        .with_transparent(|bundle| {
            let fail = |m: String| TransparentError::Custom(m);
            n_tin = bundle.inputs().len();
            n_tout = bundle.outputs().len();
            for (i, input) in bundle.inputs().iter().enumerate() {
                // Anything but SIGHASH_ALL leaves outputs (or other inputs)
                // free to change after signing.
                if strict && *input.sighash_type() != zcash_transparent::sighash::SighashType::ALL {
                    return Err(fail(format!("transparent input {i} asks for a partial signature (not SIGHASH_ALL)")));
                }
                let addr = TransparentAddress::from_script_from_chain(input.script_pubkey());
                let path = transparent_owner(owner, network, addr, &derivs(input.bip32_derivation()), false);
                if strict && path.is_none() {
                    return Err(fail(format!(
                        "transparent input {i} is not provably this wallet's (no matching BIP 44 path)"
                    )));
                }
                let value = input.value().into_u64();
                t_in += value;
                inputs.push(Input {
                    pool: "transparent",
                    outpoint: Some(format!("{}:{}", input.prevout_txid(), input.prevout_index())),
                    address: addr.map(|a| encode_t(network, &a)),
                    value_zat: value,
                    ours: path.is_some(),
                });
                paths.push(path);
            }
            for (i, output) in bundle.outputs().iter().enumerate() {
                let addr = TransparentAddress::from_script_pubkey(output.script_pubkey());
                let Some(a) = addr else {
                    return Err(fail(format!("transparent output {i} pays a script that is not an address")));
                };
                let role = match transparent_owner(owner, network, addr, &derivs(output.bip32_derivation()), true) {
                    Some((scope, _)) if scope == TransparentKeyScope::EXTERNAL => "own",
                    Some(_) => "change",
                    None => "external",
                };
                let value = output.value().into_u64();
                t_out += value;
                outputs.push(Output {
                    pool: "transparent",
                    address: encode_t(network, &a),
                    value_zat: value,
                    role,
                    memo: None,
                });
            }
            Ok(())
        })
        .map_err(|e| match e {
            TransparentError::Custom(m) => m,
            e => format!("transparent part: {e:?}"),
        })?;

    let fvk = owner.and_then(|o| o.ufvk.orchard());
    let mut padding = 0;
    let mut nets = [0i128; 2];
    let mut ours: [Vec<usize>; 2] = [vec![], vec![]];
    let mut n_actions = 0usize;
    let mut shielded = |bundle: &orchard::pczt::Bundle,
                        pool: ShieldedPool,
                        net: &mut i128,
                        ours: &mut Vec<usize>|
     -> Result<(), String> {
        let name = if pool == ShieldedPool::Orchard { "orchard" } else { "ironwood" };
        if strict {
            bundle.verify_cross_address_restriction().map_err(|e| format!("{name}: {e:?}"))?;
        }
        n_actions += bundle.actions().len();
        let (mut spent, mut paid) = (0u64, 0u64);
        for (i, action) in bundle.actions().iter().enumerate() {
            let spend = action.spend();
            match spend.value().map(|v| v.inner()) {
                // A zero-value spend is padding. It is never signed: signing
                // refuses any action other than the ones listed in `ours`.
                Some(0) => {}
                Some(v) => {
                    let mine = fvk
                        .is_some_and(|f| spend.verify_nullifier(Some(f)).is_ok() && spend.verify_rk(Some(f)).is_ok());
                    if strict && !mine {
                        return Err(format!("{name} spend {i} is not a note of this wallet"));
                    }
                    if mine {
                        ours.push(i);
                    }
                    spent += v;
                    inputs.push(Input { pool: name, outpoint: None, address: None, value_zat: v, ours: mine });
                }
                None if strict => return Err(format!("{name} spend {i} hides its value")),
                None => {}
            }
            let output = action.output();
            match (output.value().map(|v| v.inner()), output.recipient()) {
                (Some(v), Some(recipient)) => {
                    // Every output, padding included, must open its commitment:
                    // a "zero" output cannot carry hidden value.
                    if output.verify_note_commitment(spend).is_err() {
                        return Err(format!(
                            "{name} output {i}: the address and amount shown do not match what it pays"
                        ));
                    }
                    if v == 0 {
                        padding += 1;
                        continue;
                    }
                    // The recipient (or our wallet, for change) must be able to
                    // decrypt it, or the funds could never be found again.
                    let memo = match recipient_note(output, spend) {
                        Some(note) if pool == ShieldedPool::Orchard => recoverable_memo(
                            &orchard::note_encryption::OrchardDomain::for_pczt_action(action),
                            &note,
                            action,
                        ),
                        Some(note) => recoverable_memo(
                            &orchard::note_encryption::IronwoodDomain::for_pczt_action(action),
                            &note,
                            action,
                        ),
                        None => None,
                    };
                    if strict && memo.is_none() {
                        return Err(format!(
                            "{name} output {i}: its encrypted note does not decrypt to what it pays, so it could \
                             never be found or spent"
                        ));
                    }
                    let role = match fvk.and_then(|f| f.scope_for_address(recipient)) {
                        Some(zip32::Scope::Internal) => "change",
                        Some(zip32::Scope::External) => "own",
                        None => "external",
                    };
                    // The address the creator named, if it really contains this
                    // receiver; otherwise the bare receiver as a Unified Address.
                    let named = output.user_address().as_ref().filter(|a| {
                        matches!(zcash_keys::address::Address::decode(network, a),
                            Some(zcash_keys::address::Address::Unified(ua)) if ua.orchard() == Some(recipient))
                    });
                    let address = match named {
                        Some(a) => a.clone(),
                        None => UnifiedAddress::from_receivers(Some(*recipient), None, None, None, None)
                            .map(|ua| ua.encode(network))
                            .ok_or_else(|| err("cannot encode a shielded receiver"))?,
                    };
                    paid += v;
                    outputs.push(Output {
                        pool: name,
                        address,
                        value_zat: v,
                        role,
                        memo: memo.as_ref().and_then(memo_text),
                    });
                }
                _ if strict => return Err(format!("{name} output {i} hides its address or amount")),
                _ => {}
            }
        }
        *net = i128::from(spent) - i128::from(paid);
        Ok(())
    };
    let [n_orchard, n_ironwood] = &mut nets;
    let [o_orchard, o_ironwood] = &mut ours;
    let verifier = verifier
        .with_orchard(|b| shielded(b, ShieldedPool::Orchard, n_orchard, o_orchard).map_err(OrchardError::Custom))
        .map_err(|e| match e {
            OrchardError::Custom(m) => m,
            e => format!("orchard part: {e:?}"),
        })?;
    verifier
        .with_ironwood(|b| shielded(b, ShieldedPool::Ironwood, n_ironwood, o_ironwood).map_err(OrchardError::Custom))
        .map_err(|e| match e {
            OrchardError::Custom(m) => m,
            e => format!("ironwood part: {e:?}"),
        })?;
    for (name, net, balance) in [
        ("orchard", nets[0], effects.orchard_bundle().map(|b| i64::from(*b.value_balance()))),
        ("ironwood", nets[1], effects.ironwood_bundle().map(|b| i64::from(*b.value_balance()))),
    ] {
        if net != i128::from(balance.unwrap_or(0)) {
            return Err(format!("{name}: spends minus outputs ({net}) differ from the transaction's value balance"));
        }
    }
    let fee = i128::from(t_in) - i128::from(t_out) + nets[0] + nets[1];
    let fee_zat = u64::try_from(fee).map_err(|_| err("the transaction pays out more than it spends"))?;
    // ZIP 317: P2PKH inputs and outputs count one logical action each.
    let max_fee = zip317_fee(n_tin.max(n_tout) + n_actions);
    if strict && fee_zat > max_fee {
        return Err(format!(
            "the fee ({fee_zat} zatoshis) is above the ZIP 317 fee for this transaction ({max_fee} zatoshis)"
        ));
    }
    let summary = Summary {
        txid: txid.to_string(),
        expiry_height,
        branch: format!("{:?}", effects.consensus_branch_id()),
        fee_zat,
        inputs,
        outputs,
        padding,
        checked: owner.is_some(),
    };
    Ok(Analysis { summary, paths, ours })
}

/// The note an output pays, from its (commitment-checked) fields.
fn recipient_note(output: &orchard::pczt::Output, spend: &orchard::pczt::Spend) -> Option<orchard::Note> {
    let rho = orchard::note::Rho::from_bytes(&spend.nullifier().to_bytes()).into_option()?;
    orchard::Note::from_parts(
        (*output.recipient())?,
        (*output.value())?,
        rho,
        (*output.rseed())?,
        *output.note_version(),
    )
    .into_option()
}

/// A transparent input for a [`PcztSigner`] to sign. Shared code has already
/// checked that `pubkey` is the key at `path` under the owner's account and
/// the key the input's script pays, and that it asks for SIGHASH_ALL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransparentSignRequest {
    /// Index of the input in the transparent bundle.
    pub input_index: usize,
    /// BIP 44 (scope, child index) of the key under the owner's account.
    pub path: TPath,
    /// The compressed public key the signature must verify against.
    pub pubkey: [u8; 33],
    /// ZIP 244 signature digest of this input.
    pub sighash: [u8; 32],
}

/// An Orchard or Ironwood spend for a [`PcztSigner`] to authorize. Shared code
/// has already checked that it spends a note of the owner's account shown in
/// the summary, and that the owner's key randomized by `alpha` is `rk`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldedSignRequest {
    pub pool: ShieldedPool,
    /// Index of the action in its pool's bundle.
    pub action_index: usize,
    /// The transaction's shielded signature digest (ZIP 244).
    pub sighash: [u8; 32],
    /// The spend authorization randomizer: sign with `ask + alpha`.
    pub alpha: orchard::primitives::redpallas::SpendAuthRandomizer,
    /// The randomized verification key the signature must verify against.
    pub rk: [u8; 32],
}

/// Who holds the keys. Everything that decides *whether* to sign (the strict
/// [`analyze`], the "only listed shielded actions" guard, checking every
/// returned signature) is shared code in [`sign_after_review`]; a backend only turns
/// digests into signatures. A backend is never asked to sign anything the
/// checks did not accept, and a wrong signature is rejected, never stored.
pub trait PcztSigner {
    /// The account the PCZT is read against: its viewing key, seed
    /// fingerprint and account index (needed to recognise transparent paths).
    fn owner(&self) -> &Owner;

    /// A DER-encoded secp256k1 ECDSA signature of `req.sighash` by the key at
    /// `req.path` (without the sighash-type byte).
    fn sign_transparent(&mut self, req: &TransparentSignRequest) -> Result<Vec<u8>, String>;

    /// A 64-byte RedPallas spend authorization signature of `req.sighash` by
    /// the account's spend authorizing key randomized by `req.alpha`.
    fn sign_shielded(&mut self, req: &ShieldedSignRequest) -> Result<[u8; 64], String>;
}

/// The signer backed by a seed held in memory (the offline machine's).
pub struct SeedSigner {
    usk: UnifiedSpendingKey,
    owner: Owner,
}

impl SeedSigner {
    pub fn new(network: &Network, seed: &SecretVec<u8>, account: zip32::AccountId) -> Result<Self, String> {
        let usk = UnifiedSpendingKey::from_seed(network, seed.expose_secret(), account)
            .map_err(|e| err(format!("key derivation failed: {e:?}")))?;
        let fp =
            SeedFingerprint::from_seed(seed.expose_secret()).ok_or_else(|| err("seed too short for a fingerprint"))?;
        let owner = Owner { ufvk: usk.to_unified_full_viewing_key(), derivation: Some((fp, account)) };
        Ok(Self { usk, owner })
    }
}

impl PcztSigner for SeedSigner {
    fn owner(&self) -> &Owner {
        &self.owner
    }

    fn sign_transparent(&mut self, req: &TransparentSignRequest) -> Result<Vec<u8>, String> {
        let (scope, index) = req.path;
        let sk = self
            .usk
            .transparent()
            .derive_secret_key(scope, index)
            .map_err(|e| err(format!("transparent key derivation failed: {e:?}")))?;
        let sig = secp256k1::ecdsa::sign(secp256k1::Message::from_digest(req.sighash), &sk);
        Ok(sig.serialize_der().to_vec())
    }

    fn sign_shielded(&mut self, req: &ShieldedSignRequest) -> Result<[u8; 64], String> {
        use rand::rand_core::UnwrapErr;
        use rand::rngs::SysRng;
        let ask = orchard::keys::SpendAuthorizingKey::from(self.usk.orchard());
        let sig = ask.randomize(&req.alpha).sign(UnwrapErr(SysRng), &req.sighash);
        Ok(<[u8; 64]>::from(&sig))
    }
}

/// Check `pczt` strictly against the seed's `account`, then sign every input
/// that is ours. Returns the signed PCZT and what it pays. (Tests: the CLI
/// signs with [`sign_after_review`].)
#[cfg(test)]
pub fn sign(
    pczt: pczt::Pczt,
    network: &Network,
    seed: &SecretVec<u8>,
    account: zip32::AccountId,
) -> Result<(pczt::Pczt, Summary), String> {
    sign_with(pczt, network, &mut SeedSigner::new(network, seed, account)?)
}

/// Check `pczt` strictly against `signer`'s account, then have `signer` sign
/// every input that is ours. Returns the signed PCZT and what it pays.
#[cfg(test)]
pub fn sign_with(
    pczt: pczt::Pczt,
    network: &Network,
    signer: &mut dyn PcztSigner,
) -> Result<(pczt::Pczt, Summary), String> {
    let checked = Checked::new(pczt, network, signer.owner())?;
    checked.sign(signer)
}

/// Check `pczt` strictly against `signer`'s account, let `review` see what
/// it pays (show it, check an allowlist, ask the operator; its error is
/// returned as is), and only then have `signer` sign it. Nothing is signed for
/// a transaction the review refused.
pub fn sign_after_review(
    pczt: pczt::Pczt,
    network: &Network,
    signer: &mut dyn PcztSigner,
    review: impl FnOnce(&Summary) -> Result<(), String>,
) -> Result<(pczt::Pczt, Summary), String> {
    let refuse = |e: String| format!("refusing to sign: {e}");
    let checked = Checked::new(pczt, network, signer.owner()).map_err(refuse)?;
    review(checked.summary())?;
    checked.sign(signer).map_err(refuse)
}

/// A PCZT strictly checked against an owner, not signed yet: the operator
/// (and an allowlist) reviews [`Checked::summary`] before anything is signed.
pub struct Checked {
    pczt: pczt::Pczt,
    analysis: Analysis,
}

impl Checked {
    /// Check `pczt` strictly against `owner` (see [`summarize`]).
    pub fn new(pczt: pczt::Pczt, network: &Network, owner: &Owner) -> Result<Self, String> {
        let analysis = analyze(&pczt, network, Some(owner), true)?;
        Ok(Self { pczt, analysis })
    }

    /// What it pays.
    pub fn summary(&self) -> &Summary {
        &self.analysis.summary
    }

    /// Have `signer` sign every input that is ours. `signer` must hold the
    /// keys of the owner it was checked against: its keys are checked again
    /// against every input before it is asked to sign.
    pub fn sign(self, signer: &mut dyn PcztSigner) -> Result<(pczt::Pczt, Summary), String> {
        let Analysis { summary, paths, ours } = self.analysis;
        let pczt = sign_listed(self.pczt, signer, paths, &ours)?;
        Ok((pczt, summary))
    }
}

/// Sign the transparent inputs at `paths` and exactly the shielded spends in
/// `ours`. Every check runs before the backend is asked for anything.
fn sign_listed(
    pczt: pczt::Pczt,
    backend: &mut dyn PcztSigner,
    paths: Vec<Option<TPath>>,
    ours: &[Vec<usize>; 2],
) -> Result<pczt::Pczt, String> {
    use pczt::roles::signer::Signer;
    // Checks: the key of every transparent input, and the shielded plan.
    let tkeys = transparent_keys(backend.owner(), paths)?;
    let ak = backend.owner().ufvk.orchard().map(|f| orchard::keys::SpendValidatingKey::from(f.clone()));
    let plan = shielded_plan(&pczt, ak.as_ref(), ours)?;
    let pczt = with_pubkey_preimages(pczt, &tkeys)?;

    let mut signer = Signer::new(pczt).map_err(|e| err(format!("cannot sign this PCZT: {e:?}")))?;
    for (i, (path, pubkey)) in tkeys.into_iter().enumerate() {
        let sighash = signer.transparent_sighash(i).map_err(|e| err(format!("transparent input {i}: {e:?}")))?;
        let req = TransparentSignRequest { input_index: i, path, pubkey: pubkey.serialize(), sighash };
        let der = backend.sign_transparent(&req)?;
        let mut sig = secp256k1::ecdsa::Signature::from_der(&der)
            .map_err(|e| err(format!("signing transparent input {i} failed: not a DER signature ({e})")))?;
        sig.normalize_s();
        // `append_transparent_signature` checks it too; checking against the
        // expected key first gives a clear error.
        secp256k1::ecdsa::verify(&sig, secp256k1::Message::from_digest(sighash), &pubkey)
            .map_err(|_| err(format!("signing transparent input {i} failed: the signature does not verify")))?;
        signer
            .append_transparent_signature(i, sig)
            .map_err(|e| err(format!("signing transparent input {i} failed: {e:?}")))?;
    }
    let sighash = signer.shielded_sighash();
    for (pool, actions) in [ShieldedPool::Orchard, ShieldedPool::Ironwood].into_iter().zip(plan) {
        let name = pool_name(pool);
        for (i, alpha, rk) in actions {
            let req = ShieldedSignRequest { pool, action_index: i, sighash, alpha, rk };
            let sig = orchard::primitives::redpallas::Signature::from(backend.sign_shielded(&req)?);
            // Stored only if it verifies against the action's `rk`.
            let r = if pool == ShieldedPool::Orchard {
                signer.apply_orchard_signature(i, sig)
            } else {
                signer.apply_ironwood_signature(i, sig)
            };
            r.map_err(|e| err(format!("signing {name} spend {i} failed: {e:?}")))?;
        }
    }
    Ok(signer.finish())
}

fn pool_name(pool: ShieldedPool) -> &'static str {
    if pool == ShieldedPool::Orchard { "orchard" } else { "ironwood" }
}

/// The path and public key of every transparent input; all must be ours.
fn transparent_keys(owner: &Owner, paths: Vec<Option<TPath>>) -> Result<Vec<(TPath, secp256k1::PublicKey)>, String> {
    paths
        .into_iter()
        .enumerate()
        .map(|(i, path)| {
            let (scope, index) = path.ok_or_else(|| err(format!("transparent input {i} is not this wallet's")))?;
            let pubkey = owner
                .ufvk
                .p2pkh()
                .ok_or_else(|| err("this account has no transparent key"))?
                .derive_address_pubkey(scope, index)
                .map_err(|e| err(format!("transparent key derivation failed: {e:?}")))?;
            Ok(((scope, index), pubkey))
        })
        .collect()
}

/// Record each input's public key as the preimage of its P2PKH hash, which
/// the PCZT signer needs to check an external signature. `analyze` already
/// checked that each key is the one its input's script pays. (The spend
/// finalizer drops these preimages; they never reach the transaction.)
fn with_pubkey_preimages(pczt: pczt::Pczt, keys: &[(TPath, secp256k1::PublicKey)]) -> Result<pczt::Pczt, String> {
    if keys.is_empty() {
        return Ok(pczt);
    }
    pczt::roles::updater::Updater::new(pczt)
        .update_transparent_with(|mut u| {
            for (i, (_, pubkey)) in keys.iter().enumerate() {
                u.update_input_with(i, |mut input| {
                    input.set_hash160_preimage(pubkey.serialize().to_vec());
                    Ok(())
                })?;
            }
            Ok(())
        })
        .map(|u| u.finish())
        .map_err(|e| err(format!("cannot prepare the transparent inputs for signing: {e:?}")))
}

/// Per pool, the (action index, randomizer, rk) of each spend to sign:
/// exactly the ones listed in `ours`. Our key (`ak`) must not authorize any
/// other action: one claiming no value could still spend a real note of
/// ours, so nothing is signed if it would. (`ak` randomized by the action's
/// `alpha` equal to its `rk` is precisely when `ask` could sign it.)
type ShieldedPlan = [Vec<(usize, orchard::primitives::redpallas::SpendAuthRandomizer, [u8; 32])>; 2];

fn shielded_plan(
    pczt: &pczt::Pczt,
    ak: Option<&orchard::keys::SpendValidatingKey>,
    ours: &[Vec<usize>; 2],
) -> Result<ShieldedPlan, String> {
    use pczt::roles::verifier::{OrchardError, Verifier};
    let mut plan: ShieldedPlan = [vec![], vec![]];
    let check = |bundle: &orchard::pczt::Bundle,
                 pool: ShieldedPool,
                 listed: &[usize],
                 out: &mut Vec<(usize, orchard::primitives::redpallas::SpendAuthRandomizer, [u8; 32])>|
     -> Result<(), String> {
        let name = pool_name(pool);
        for (i, action) in bundle.actions().iter().enumerate() {
            let spend = action.spend();
            let rk = spend.rk();
            let authorizes = |alpha| ak.is_some_and(|ak| ak.randomize(alpha) == *rk);
            match (*spend.alpha(), listed.contains(&i)) {
                (Some(alpha), true) if authorizes(&alpha) => out.push((i, alpha, <[u8; 32]>::from(rk))),
                (_, true) => {
                    return Err(err(format!(
                        "signing {name} spend {i} failed: this wallet's key does not authorize it"
                    )));
                }
                (Some(alpha), false) if authorizes(&alpha) => {
                    return Err(err(format!(
                        "{name} action {i} spends a note of this wallet that the summary does not show; refusing to sign"
                    )));
                }
                (_, false) => {}
            }
        }
        if let Some(i) = listed.iter().find(|&&i| i >= bundle.actions().len()) {
            return Err(err(format!("{name} spend {i} does not exist")));
        }
        Ok(())
    };
    let [p_orchard, p_ironwood] = &mut plan;
    let v = Verifier::new(pczt.clone())
        .with_orchard(|b| check(b, ShieldedPool::Orchard, &ours[0], p_orchard).map_err(OrchardError::Custom))
        .map_err(|e| match e {
            OrchardError::Custom(m) => m,
            e => format!("orchard part: {e:?}"),
        })?;
    v.with_ironwood(|b| check(b, ShieldedPool::Ironwood, &ours[1], p_ironwood).map_err(OrchardError::Custom)).map_err(
        |e| match e {
            OrchardError::Custom(m) => m,
            e => format!("ironwood part: {e:?}"),
        },
    )?;
    Ok(plan)
}

/// Addresses a signer may pay (a withdrawal allowlist): one per line, `#`
/// starts a comment.
pub fn parse_allowlist(text: &str) -> std::collections::HashSet<String> {
    text.lines().map(|l| l.split('#').next().unwrap_or("").trim()).filter(|l| !l.is_empty()).map(String::from).collect()
}

/// Refuse a payment to anyone not on `allowed` (change and our own addresses
/// are always allowed).
pub fn check_allowlist(summary: &Summary, allowed: &std::collections::HashSet<String>) -> Result<(), String> {
    for o in summary.outputs.iter().filter(|o| o.role == "external") {
        if !allowed.contains(&o.address) {
            return Err(format!("it pays {}, which is not on the allowlist", o.address));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// The shielded guard and signing with a chosen list of "ours" (for attack
    /// tests), signing with `ask` directly.
    pub fn sign_shielded_listing(
        pczt: pczt::Pczt,
        ask: &orchard::keys::SpendAuthorizingKey,
        ours: [Vec<usize>; 2],
    ) -> Result<(), String> {
        let plan = shielded_plan(&pczt, Some(&orchard::keys::SpendValidatingKey::from(ask)), &ours)?;
        let mut signer = pczt::roles::signer::Signer::new(pczt).map_err(|e| format!("{e:?}"))?;
        for (i, _, _) in &plan[0] {
            signer.sign_orchard(*i, ask).map_err(|e| format!("{e:?}"))?;
        }
        for (i, _, _) in &plan[1] {
            signer.sign_ironwood(*i, ask).map_err(|e| format!("{e:?}"))?;
        }
        Ok(())
    }

    /// [`sign_with`] with a chosen list of shielded "ours" (for attack tests):
    /// the transparent part is analyzed as usual.
    pub fn sign_with_listing(
        pczt: pczt::Pczt,
        network: &Network,
        backend: &mut dyn PcztSigner,
        ours: [Vec<usize>; 2],
    ) -> Result<pczt::Pczt, String> {
        let a = analyze(&pczt, network, Some(backend.owner()), true)?;
        sign_listed(pczt, backend, a.paths, &ours)
    }
}
