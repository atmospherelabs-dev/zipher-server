//! Spending RPCs: `walletpassphrase`, `walletlock`, `sendtoaddress`,
//! `sendmany`, `z_sendmany` and the `z_*operation*` family.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::amount::{parse_zec, parse_zec_or_zero};
use crate::rpc::{AppState, RpcError, code};
use crate::send::{self, BroadcastOutcome, Recipient, SendError};
use crate::store::KeyState;
use crate::unlock::{MAX_TIMEOUT_SECS, UnlockError};
use crate::wallet;
use zcash_client_backend::data_api::CoinbaseFilter;
use zcash_transparent::address::TransparentAddress;

/// Per-HTTP-request context.
#[derive(Debug, Clone, Default)]
pub struct Ctx {
    /// `Idempotency-Key` header: retries with the same key and request never
    /// create a second transaction.
    pub idempotency_key: Option<String>,
    /// Who the request authenticated as (None in direct calls).
    pub principal: Option<crate::auth::Principal>,
}

impl From<SendError> for RpcError {
    fn from(e: SendError) -> Self {
        RpcError::new(e.code, e.message)
    }
}

pub(crate) fn param_err(msg: impl Into<String>) -> RpcError {
    RpcError::new(code::INVALID_PARAMETER, msg)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub async fn walletpassphrase(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let pass = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "passphrase must be a string"))?;
    if pass.is_empty() {
        return Err(param_err("passphrase cannot be empty"));
    }
    let timeout = params
        .get(1)
        .and_then(Value::as_u64)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "timeout must be a non-negative integer (seconds)"))?
        .min(MAX_TIMEOUT_SECS);
    let Ok(_one_at_a_time) = state.unlock_lock.try_lock() else {
        return Err(RpcError::new(code::WALLET_ERROR, "Another walletpassphrase call is in progress"));
    };
    let t_unlock = std::time::Instant::now();
    state.keystore.unlock(&state.config, pass.to_string(), Duration::from_secs(timeout)).await.map_err(
        |e| match e {
            UnlockError::WrongPassphrase => RpcError::new(code::PASSPHRASE_INCORRECT, e.to_string()),
            UnlockError::Other(m) => RpcError::new(code::WALLET_ERROR, m),
        },
    )?;
    tracing::info!(target: "zipherd::timing", "walletpassphrase: seed decrypted in {:.0} ms", t_unlock.elapsed().as_secs_f64() * 1e3);
    // With the seed at hand, find post-quantum keys a restore does not know
    // yet, in the background: custody keys take seconds to derive.
    start_pq_discovery(state).await;
    Ok(Value::Null)
}

/// Start the unlocked wallet's post-quantum key discovery (unless one is
/// running). Before NU8 there is nothing to find: it is logged and left to
/// the next unlock, or to the first Bonsai address asked for after
/// activation (`getnewaddress`, which starts it for a restore that never ran
/// one). Returns whether a discovery is now running.
pub(crate) async fn start_pq_discovery(state: &Arc<AppState>) -> bool {
    let (Some(h), Some(seed)) = (state.backend.handle(), state.keystore.seed().await) else {
        return false;
    };
    let Ok(crate::chain::Backend::Node(client)) = crate::chain::Backend::from_config(&state.config) else {
        return false;
    };
    let network = state.config.chain.network();
    let (account, next) = {
        let s = h.store.lock().await;
        (s.account_of(&h.owner), s.pq_next_height())
    };
    let Some(account) = account else { return false };
    if let Err(e) = crate::lean_pq::active(&network, next) {
        tracing::info!("post-quantum discovery not started: {e:#}");
        return false;
    }
    crate::lean_pq::spawn_discovery(client, network, h.store.clone(), seed, account).await;
    true
}

/// `walletpassphrasechange "oldpassphrase" "newpassphrase"`.
pub async fn walletpassphrasechange(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let text = |i: usize, name: &str| -> Result<String, RpcError> {
        let s = params
            .get(i)
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::new(code::TYPE_ERROR, format!("{name} must be a string")))?;
        if s.is_empty() {
            return Err(param_err(format!("{name} cannot be empty")));
        }
        Ok(s.to_string())
    };
    let old = zeroize::Zeroizing::new(text(0, "oldpassphrase")?);
    let new = zeroize::Zeroizing::new(text(1, "newpassphrase")?);
    // The same minimum as `zipherd init` and `createwallet`.
    crate::secrets::check_new_passphrase(&new).map_err(|e| param_err(format!("newpassphrase: {e}")))?;
    let Ok(_one_at_a_time) = state.unlock_lock.try_lock() else {
        return Err(RpcError::new(code::WALLET_ERROR, "Another passphrase call is in progress"));
    };
    let path = state.config.seed_path();
    let network = state.config.chain.bitcoind_name().to_string();
    tokio::task::spawn_blocking(move || crate::secrets::reseal(&path, &old, &new, &network))
        .await
        .map_err(|e| RpcError::new(code::MISC_ERROR, format!("passphrase task failed: {e}")))?
        .map_err(|e| {
            if e.to_string().contains("wrong passphrase") {
                RpcError::new(code::PASSPHRASE_INCORRECT, "Error: The wallet passphrase entered was incorrect.")
            } else {
                RpcError::new(code::WALLET_ERROR, format!("{e:#}"))
            }
        })?;
    tracing::info!("wallet passphrase changed");
    Ok(Value::Null)
}

pub async fn walletlock(state: &Arc<AppState>) -> Result<Value, RpcError> {
    state.keystore.lock().await;
    // A background post-quantum discovery holds its own copy of the seed.
    if let Some(h) = state.backend.handle() {
        let mut store = h.store.lock().await;
        if let Some(account) = store.account_of(&h.owner) {
            store.abort_pq_discovery(account);
        }
    }
    Ok(Value::Null)
}

/// Whether an optional argument asks for something (zecd's rule): `null`,
/// `false` and `[]` are placeholders, anything else is a request.
fn engaged(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(_) => true,
    }
}

/// Bitcoin Core's `fee_rate` (`sendtoaddress` argument 9, `sendmany` 8): a
/// fee rate the wallet would not apply, so it is refused rather than ignored
/// (as zecd does). Placeholders (`null`, `false`) are accepted.
fn no_fee_rate(v: Option<&Value>) -> Result<(), RpcError> {
    if engaged(v) {
        return Err(param_err("fee_rate is not supported (fees follow ZIP 317, computed by the wallet)"));
    }
    Ok(())
}

/// zcashd's explicit `fee` argument (`z_sendmany` 3, `z_mergetoaddress` 2,
/// `z_shieldcoinbase` 2). As in zecd, a non-negative amount (0 included) is
/// accepted and logged, and the ZIP 317 fee is paid instead: refusing it would
/// break pool software that passes a fixed fee on every payout, and paying it
/// would leave a large transaction underpaid. It is not part of the request's
/// identity (`Work::canonical_hash`). A negative, over-precise or
/// non-numeric fee is refused (`-3`), as zcashd refuses it.
pub(crate) fn requested_fee(method: &str, v: Option<&Value>) -> Result<(), RpcError> {
    match v {
        None | Some(Value::Null) => Ok(()),
        Some(n @ Value::Number(_)) => {
            let zats = parse_zec_or_zero(n).map_err(|m| RpcError::new(code::TYPE_ERROR, format!("fee: {m}")))?;
            tracing::info!(
                method,
                requested_fee_zats = zats.into_u64(),
                "ignoring the requested fee; the ZIP 317 fee is paid instead"
            );
            Ok(())
        }
        Some(_) => Err(RpcError::new(code::TYPE_ERROR, "fee must be a number")),
    }
}

/// A hex memo argument (zcashd's `z_sendmany` convention, also zecd's
/// `sendtoaddress` argument 11): `null` or `""` is no memo.
pub(crate) fn parse_memo(v: Option<&Value>) -> Result<Option<Vec<u8>>, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(h)) if h.is_empty() => Ok(None),
        Some(Value::String(h)) => {
            let bytes = hex::decode(h)
                .map_err(|_| param_err("Invalid parameter, expected memo data in hexadecimal format."))?;
            if bytes.len() > 512 {
                return Err(param_err("Invalid parameter, memo is longer than the maximum allowed 512 bytes."));
            }
            Ok(Some(bytes))
        }
        Some(_) => Err(RpcError::new(code::TYPE_ERROR, "memo must be a hex string")),
    }
}

/// Bitcoin Core's `verbose` flag: a boolean or omitted, else `-3`.
fn parse_verbose(v: Option<&Value>) -> Result<bool, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(RpcError::new(code::TYPE_ERROR, "verbose must be a boolean")),
    }
}

/// A `sendtoaddress`/`sendmany` result: the txid, or with `verbose`
/// Bitcoin Core's `{"txid", "fee_reason"}` (always ZIP 317, as zecd says).
fn send_result(txid: String, verbose: bool) -> Value {
    if verbose { json!({ "txid": txid, "fee_reason": "ZIP 317" }) } else { json!(txid) }
}

/// Checks on a send's recipients before anything is queued (zcashd's and
/// zecd's): no address twice (compared decoded), a memo only for a shielded
/// recipient, and a zero amount (`allow_zero`: `z_sendmany`'s memo-only
/// output) only to a shielded recipient, since a zero-value transparent
/// output is dust no node relays.
/// Undecodable addresses are left to [`send::build_request`] (`-5`).
pub(crate) fn check_recipients(
    network: crate::net::Network,
    recipients: &[Recipient],
    allow_zero: bool,
) -> Result<(), RpcError> {
    let mut seen = std::collections::HashSet::new();
    for r in recipients {
        let decoded = crate::wallet::decode_address(&network, &r.address);
        let key = decoded.as_ref().map_or_else(|| r.address.clone(), |a| a.encode(&network));
        if !seen.insert(key) {
            return Err(param_err(format!("Invalid parameter, duplicated recipient address: {}", r.address)));
        }
        let Some(_) = decoded else { continue };
        let shielded = !is_transparent(network, &r.address);
        if r.memo.is_some() && !shielded {
            return Err(param_err(format!(
                "A memo cannot be sent to a transparent or post-quantum recipient: {}",
                r.address
            )));
        }
        if r.amount == zcash_protocol::value::Zatoshis::ZERO {
            if !allow_zero {
                return Err(RpcError::new(code::TYPE_ERROR, "Amount must be greater than 0"));
            }
            if !shielded {
                return Err(param_err(format!(
                    "A zero-value output needs a shielded recipient (a memo-only payment): {}",
                    r.address
                )));
            }
        }
    }
    Ok(())
}

/// Parse `sendtoaddress`'s arguments: the recipient (with zecd's hex memo
/// at argument 11) and the `verbose` flag (argument 10).
fn sendtoaddress_args(network: crate::net::Network, params: &[Value]) -> Result<(Recipient, bool), RpcError> {
    let address = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "address must be a string"))?;
    let amount = parse_zec(params.get(1).unwrap_or(&Value::Null)).map_err(|m| RpcError::new(code::TYPE_ERROR, m))?;
    match params.get(4) {
        None | Some(Value::Null) | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => return Err(param_err("subtractfeefromamount is not supported yet")),
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "subtractfeefromamount must be a boolean")),
    }
    no_fee_rate(params.get(9))?;
    let verbose = parse_verbose(params.get(10))?;
    let memo = parse_memo(params.get(11))?;
    let recipient = Recipient { address: address.to_string(), amount, memo };
    check_recipients(network, std::slice::from_ref(&recipient), false)?;
    Ok((recipient, verbose))
}

/// `sendtoaddress "address" amount ( "comment" "comment_to" subtractfeefromamount replaceable conf_target "estimate_mode" avoid_reuse fee_rate verbose "memo" )`
pub async fn sendtoaddress(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    let (recipient, verbose) = sendtoaddress_args(state.config.chain.network(), params)?;
    refuse_sapling_now(state, [recipient.address.as_str()]).await?;
    let txid = execute(
        state,
        ctx,
        "sendtoaddress",
        params,
        Work::Pay { recipients: vec![recipient], minconf: None, source: send::Source::Shielded },
    )
    .await?;
    Ok(send_result(txid, verbose))
}

/// Parse `sendmany`'s arguments: recipients, `minconf` and `verbose`.
fn sendmany_args(
    network: crate::net::Network,
    params: &[Value],
) -> Result<(Vec<Recipient>, Option<u32>, bool), RpcError> {
    match params.first() {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) if s.is_empty() || s == "*" => {}
        _ => return Err(param_err("Dummy value must be set to \"\"")),
    }
    let Some(Value::Object(amounts)) = params.get(1) else {
        return Err(RpcError::new(code::TYPE_ERROR, "amounts must be an object of address: amount"));
    };
    let minconf = spend_minconf(params.get(2))?;
    match params.get(4) {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) if a.is_empty() => {}
        Some(Value::Array(_)) => return Err(param_err("subtractfeefrom is not supported yet")),
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "subtractfeefrom must be an array of addresses")),
    }
    no_fee_rate(params.get(8))?;
    let verbose = parse_verbose(params.get(9))?;
    let recipients = amounts
        .iter()
        .map(|(addr, v)| {
            Ok(Recipient {
                address: addr.clone(),
                amount: parse_zec(v).map_err(|m| RpcError::new(code::TYPE_ERROR, format!("{addr}: {m}")))?,
                memo: None,
            })
        })
        .collect::<Result<Vec<_>, RpcError>>()?;
    check_recipients(network, &recipients, false)?;
    Ok((recipients, minconf, verbose))
}

/// `sendmany "" {"address":amount,...} ( minconf "comment" ["address",...] replaceable conf_target "estimate_mode" fee_rate verbose )`
pub async fn sendmany(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    let (recipients, minconf, verbose) = sendmany_args(state.config.chain.network(), params)?;
    refuse_sapling_now(state, recipients.iter().map(|r| r.address.as_str())).await?;
    fits_one_transaction(state, &recipients)?;
    let txid =
        execute(state, ctx, "sendmany", params, Work::Pay { recipients, minconf, source: send::Source::Shielded })
            .await?;
    Ok(send_result(txid, verbose))
}

/// Refuse recipients that no single transaction can pay under `max_tx_bytes`
/// (even with no spare actions), pointing at `zipherd_payout`, which splits
/// them across transactions. Such a send would fail anyway, later.
pub(crate) fn fits_one_transaction(state: &Arc<AppState>, recipients: &[Recipient]) -> Result<(), RpcError> {
    let max = state.config.max_tx_bytes;
    if max == 0 {
        return Ok(());
    }
    let network = state.config.chain.network();
    let transparent = recipients.iter().filter(|r| is_transparent(network, &r.address)).count();
    // Sapling outputs are smaller than actions: not counted, so this stays a lower bound.
    let sapling = recipients.iter().filter(|r| needs_sapling(network, &r.address)).count();
    let shielded = recipients.len() - transparent - sapling;
    let est = crate::payout::min_shape(shielded, transparent).bytes();
    if est > max {
        return Err(param_err(format!(
            "{} recipients do not fit in one transaction (at least {est} bytes, over the {max}-byte limit nodes \
             relay); pay them with zipherd_payout, which splits a batch across transactions",
            recipients.len()
        )));
    }
    Ok(())
}

/// `minconf` of `z_sendmany` and `sendmany`. Shielded notes cannot be spent
/// unconfirmed, and zcashd clients often pass 0 as a placeholder: 0 means the
/// wallet's default depths (ZIP 315: 3 confirmations for its own change, 10
/// for received funds), never unconfirmed funds. (zecd serves 0 as 1; the
/// default is the safer reading.) Any other value is used as given.
pub(crate) fn spend_minconf(v: Option<&Value>) -> Result<Option<u32>, RpcError> {
    Ok(opt_minconf(v)?.filter(|&n| n > 0))
}

pub(crate) fn opt_minconf(v: Option<&Value>) -> Result<Option<u32>, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "minconf must be a non-negative integer")),
    }
}

/// A zcashd privacy policy. They form a lattice, not a ladder: revealing
/// senders does not allow revealing recipients.
// The variant names are zcashd's policy names, used verbatim on the wire.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privacy {
    FullPrivacy,
    AllowRevealedAmounts,
    AllowRevealedRecipients,
    AllowRevealedSenders,
    AllowFullyTransparent,
    AllowLinkingAccountAddresses,
    NoPrivacy,
}

impl Privacy {
    pub fn parse(v: Option<&Value>) -> Result<Self, RpcError> {
        Ok(match v {
            None | Some(Value::Null) => Self::FullPrivacy,
            Some(Value::String(s)) => match s.as_str() {
                // zcashd's default name. It means FullPrivacy unless zcashd
                // runs with the deprecated `-allowdeprecated=legacy_privacy`
                // (then AllowFullyTransparent for calls without a unified
                // address), so it is the omitted policy here, as in zecd: a
                // call that needs more must say so.
                "LegacyCompat" | "FullPrivacy" => Self::FullPrivacy,
                "AllowRevealedAmounts" => Self::AllowRevealedAmounts,
                "AllowRevealedRecipients" => Self::AllowRevealedRecipients,
                "AllowRevealedSenders" => Self::AllowRevealedSenders,
                "AllowFullyTransparent" => Self::AllowFullyTransparent,
                "AllowLinkingAccountAddresses" => Self::AllowLinkingAccountAddresses,
                "NoPrivacy" => Self::NoPrivacy,
                other => return Err(param_err(format!("Unknown privacy policy {other:?}"))),
            },
            Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "privacyPolicy must be a string")),
        })
    }

    /// A Sapling recipient paid from Orchard/Ironwood notes crosses pools,
    /// which reveals the amount (zcashd: everything above `FullPrivacy`).
    pub fn check_sapling(self, sapling_recipients: usize) -> Result<(), RpcError> {
        if sapling_recipients > 0 && self == Self::FullPrivacy {
            return Err(param_err(
                "Paying a Sapling address moves funds out of the Orchard/Ironwood pools and reveals the amount; pass \
                 privacyPolicy \"AllowRevealedAmounts\"",
            ));
        }
        Ok(())
    }

    fn allows_revealed_recipients(self) -> bool {
        matches!(
            self,
            Self::AllowRevealedRecipients
                | Self::AllowFullyTransparent
                | Self::AllowLinkingAccountAddresses
                | Self::NoPrivacy
        )
    }

    pub(crate) fn allows_revealed_senders(self) -> bool {
        matches!(
            self,
            Self::AllowRevealedSenders
                | Self::AllowFullyTransparent
                | Self::AllowLinkingAccountAddresses
                | Self::NoPrivacy
        )
    }

    fn allows_fully_transparent(self) -> bool {
        matches!(self, Self::AllowFullyTransparent | Self::AllowLinkingAccountAddresses | Self::NoPrivacy)
    }

    /// Check a payment from `source` to recipients, `transparent_recipients`
    /// of which are transparent, against this policy (zcashd's rules).
    pub fn check(self, transparent_source: bool, transparent_recipients: usize, total: usize) -> Result<(), RpcError> {
        let all_transparent = total > 0 && transparent_recipients == total;
        if transparent_source && all_transparent {
            if !self.allows_fully_transparent() {
                return Err(param_err(
                    "A transparent-to-transparent payment reveals everything; pass privacyPolicy \"AllowFullyTransparent\"",
                ));
            }
            return Ok(());
        }
        if transparent_source && !self.allows_revealed_senders() {
            return Err(param_err(
                "Spending transparent funds reveals the sender; pass privacyPolicy \"AllowRevealedSenders\"",
            ));
        }
        if transparent_recipients > 0 && !self.allows_revealed_recipients() {
            return Err(param_err(if transparent_source {
                "Paying transparent and shielded recipients from transparent funds needs privacyPolicy \"AllowFullyTransparent\""
            } else {
                "Paying a transparent address reveals the amount; pass privacyPolicy \"AllowRevealedRecipients\""
            }));
        }
        Ok(())
    }
}

/// Parse a `fromaddress`: `ANY_SHIELDED`, `ANY_ORCHARD`, `ANY_IRONWOOD`,
/// `ANY_ZADDR` or a wallet shielded/unified address spends shielded notes
/// (Orchard and Ironwood: from NU8 the Orchard protocol's notes are
/// Ironwood); `ANY_TADDR` or a wallet t-address spends transparent UTXOs.
pub(crate) async fn parse_source(state: &Arc<AppState>, from: &str) -> Result<send::Source, RpcError> {
    match from {
        "ANY_SHIELDED" | "ANY_ORCHARD" | "ANY_IRONWOOD" | "ANY_ZADDR" => return Ok(send::Source::Shielded),
        "ANY_TADDR" => return Ok(send::Source::Transparent(None)),
        _ => {}
    }
    let network = state.config.chain.network();
    refuse_pq_source(network, from)?;
    if let Some(zcash_keys::address::Address::Transparent(t)) = crate::wallet::decode_address(&network, from) {
        let mine = crate::rpc::with_w(state, move |w| Ok(w.transparent_receivers()?.contains_key(&t))).await?;
        return if mine {
            Ok(send::Source::Transparent(Some(vec![t])))
        } else {
            Err(RpcError::new(code::INVALID_ADDRESS, "fromaddress is not a transparent address of this wallet"))
        };
    }
    if owns_address(state, from).await? {
        Ok(send::Source::Shielded)
    } else {
        Err(RpcError::new(
            code::INVALID_ADDRESS,
            "fromaddress must be ANY_SHIELDED, ANY_ORCHARD, ANY_IRONWOOD, ANY_TADDR or an address of this wallet",
        ))
    }
}

/// A post-quantum (Bonsai) address names coins these sends cannot spend:
/// refuse it rather than spend the wallet's shielded notes in its name.
pub(crate) fn refuse_pq_source(network: crate::net::Network, from: &str) -> Result<(), RpcError> {
    if is_pq_only(network, from) {
        return Err(RpcError::new(
            code::INVALID_ADDRESS,
            "fromaddress is a post-quantum (Bonsai) address: spend its coins with zipherd_pqsend \"bonsai\"",
        ));
    }
    Ok(())
}

/// A post-quantum (Bonsai) address as the target of shielding (coinbase or
/// transparent funds into this wallet's shielded pool): it counts as one of
/// the wallet's addresses, but the coins would go to the shielded pool, not
/// to it. Refused rather than shielded somewhere the caller did not name.
pub(crate) fn refuse_pq_target(network: crate::net::Network, to: &str) -> Result<(), RpcError> {
    if is_pq_only(network, to) {
        return Err(RpcError::new(
            code::INVALID_ADDRESS,
            "toaddress is a post-quantum (Bonsai) address: shielding goes into this wallet's shielded pool; pass \
             ANY_ORCHARD or a shielded address of this wallet",
        ));
    }
    Ok(())
}

/// Whether paying `address` creates a Sapling output: a Sapling address, or a
/// Unified Address whose only shielded receiver is Sapling.
pub(crate) fn needs_sapling(network: crate::net::Network, address: &str) -> bool {
    use zcash_keys::address::Address;
    match crate::wallet::decode_address(&network, address) {
        Some(Address::Sapling(_)) => true,
        Some(Address::Unified(ua)) => ua.orchard().is_none() && ua.sapling().is_some(),
        _ => false,
    }
}

/// ZIP 219: from NU8 the Sapling pool takes no new funds, and zipherd does
/// not spend Sapling notes, so a payment to a Sapling-only address is
/// refused with one clear error before any note is selected or proved. The
/// transaction builder and every NU8 node would reject it too. `next_height`
/// is the block the transaction would go into; `None` (the node cannot say)
/// leaves the decision to the builder.
pub(crate) fn refuse_sapling_after_nu8<'a>(
    network: crate::net::Network,
    next_height: Option<u32>,
    addresses: impl IntoIterator<Item = &'a str>,
) -> Result<(), RpcError> {
    use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters};
    let Some(h) = next_height else { return Ok(()) };
    if !network.is_nu_active(NetworkUpgrade::Nu8, BlockHeight::from_u32(h)) {
        return Ok(());
    }
    if let Some(a) = addresses.into_iter().find(|a| needs_sapling(network, a)) {
        return Err(param_err(format!(
            "NU8 is active: the Sapling pool takes no new funds (ZIP 219), so the Sapling address {a} cannot be paid; \
             ask the recipient for a unified address with an Orchard receiver"
        )));
    }
    Ok(())
}

/// [`refuse_sapling_after_nu8`] at the node's current tip.
pub(crate) async fn refuse_sapling_now<'a>(
    state: &Arc<AppState>,
    addresses: impl IntoIterator<Item = &'a str>,
) -> Result<(), RpcError> {
    let addresses: Vec<&str> = addresses.into_iter().collect();
    let network = state.config.chain.network();
    if !addresses.iter().any(|a| needs_sapling(network, a)) {
        return Ok(());
    }
    let next = crate::rpc::node_tip(state).await.map(|t| t + 1);
    refuse_sapling_after_nu8(network, next, addresses)
}

/// A unified address whose only payable receiver is post-quantum transparent.
pub(crate) fn is_pq_only(network: crate::net::Network, address: &str) -> bool {
    matches!(
        crate::wallet::decode_address(&network, address),
        Some(zcash_keys::address::Address::Unified(ua))
            if ua.pq_transparent().is_some() && !ua.has_orchard() && !ua.has_sapling()
    )
}

pub(crate) fn is_transparent(network: crate::net::Network, address: &str) -> bool {
    if is_pq_only(network, address) {
        return true;
    }
    crate::wallet::decode_address(&network, address).is_some_and(|a| {
        matches!(a, zcash_keys::address::Address::Transparent(_) | zcash_keys::address::Address::Tex(_))
    })
}

/// `z_sendmany`'s amounts array, checked as zcashd checks it: objects with
/// only `address`, `amount` and `memo`, no address twice, amounts of at most
/// 8 decimals, zero allowed for a shielded recipient (a memo-only payment).
fn z_sendmany_recipients(network: crate::net::Network, entries: &[Value]) -> Result<Vec<Recipient>, RpcError> {
    if entries.is_empty() {
        return Err(param_err("Invalid parameter, amounts array is empty."));
    }
    let mut recipients = Vec::with_capacity(entries.len());
    for e in entries {
        let obj = e.as_object().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "each amount must be an object"))?;
        if let Some(key) = obj.keys().find(|k| !matches!(k.as_str(), "address" | "amount" | "memo")) {
            return Err(param_err(format!("Invalid parameter, unknown key: {key}")));
        }
        let address = obj.get("address").and_then(Value::as_str).ok_or_else(|| param_err("missing address"))?;
        let amount = parse_zec_or_zero(obj.get("amount").unwrap_or(&Value::Null))
            .map_err(|m| RpcError::new(code::TYPE_ERROR, m))?;
        let memo = parse_memo(obj.get("memo"))?;
        recipients.push(Recipient { address: address.to_string(), amount, memo });
    }
    check_recipients(network, &recipients, true)?;
    Ok(recipients)
}

/// `z_sendmany "fromaddress" [{"address":..,"amount":..,"memo":"hex"},..] ( minconf fee "privacyPolicy" )` → operation id.
pub async fn z_sendmany(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    let from = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "fromaddress must be a string"))?;
    let source = parse_source(state, from).await?;
    let Some(Value::Array(entries)) = params.get(1) else {
        return Err(RpcError::new(code::TYPE_ERROR, "amounts must be an array"));
    };
    let minconf = spend_minconf(params.get(2))?;
    requested_fee("z_sendmany", params.get(3))?;
    let policy = Privacy::parse(params.get(4))?;
    let network = state.config.chain.network();
    let recipients = z_sendmany_recipients(network, entries)?;
    refuse_sapling_now(state, recipients.iter().map(|r| r.address.as_str())).await?;
    let transparent = recipients.iter().filter(|r| is_transparent(network, &r.address)).count();
    policy.check(source != send::Source::Shielded, transparent, recipients.len())?;
    if source == send::Source::Shielded {
        policy.check_sapling(recipients.iter().filter(|r| needs_sapling(network, &r.address)).count())?;
    }
    fits_one_transaction(state, &recipients)?;
    // Validate fully before queueing, as zcashd does.
    Work::Pay { recipients: recipients.clone(), minconf, source: source.clone() }.into_job(network)?;

    // The call's context, named as zcashd and zecd echo it on the status object.
    let context = json!({
        "fromaddress": from,
        "amounts": Value::Array(entries.clone()),
        "minconf": params.get(2).filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(1)),
    });
    let opid =
        spawn_operation(state, ctx, "z_sendmany", params, context, Work::Pay { recipients, minconf, source }).await;
    Ok(json!(opid))
}

/// `z_mergetoaddress ["fromaddress",..] "toaddress" ( fee transparent_limit shielded_limit "memo" "privacyPolicy" )`
/// → `{"opid": ..}` plus zcashd's merge counters where they are known.
///
/// Shielded sources (`ANY_SHIELDED`, `ANY_ORCHARD`, `ANY_ZADDR` or this
/// wallet's addresses: Orchard and Ironwood notes; `ANY_IRONWOOD`: Ironwood
/// notes only) merge notes, less the fee, to any address. Transparent sources
/// (`ANY_TADDR` or this wallet's t-addresses) merge non-coinbase UTXOs into
/// this wallet's shielded pool. Mixing both kinds in one call is refused.
///
/// On the node store a call merges at most `shielded_limit` notes (default
/// 200) or `transparent_limit` UTXOs (default 50), smallest first, and never
/// more than one transaction under `max_tx_bytes` holds (`0`: as many as
/// fit); the answer counts what it merges and what is left for the next call.
/// Notes worth no more than the fee their spend adds are neither merged nor
/// counted. The SDK store merges everything spendable and answers the opid.
pub async fn z_mergetoaddress(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    use zcash_protocol::ShieldedPool;
    let Some(Value::Array(froms)) = params.first() else {
        return Err(RpcError::new(code::TYPE_ERROR, "fromaddresses must be an array"));
    };
    if froms.is_empty() {
        return Err(param_err("fromaddresses is empty"));
    }
    let to = params
        .get(1)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "toaddress must be a string"))?
        .to_string();
    requested_fee("z_mergetoaddress", params.get(2))?;
    let memo = match params.get(5) {
        None | Some(Value::Null) => None,
        Some(Value::String(h)) if h.is_empty() => None,
        Some(Value::String(h)) => Some(hex::decode(h).map_err(|_| param_err("memo must be hexadecimal"))?),
        Some(_) => return Err(param_err("memo must be a hex string")),
    };
    let transparent_limit = merge_limit(params.get(3), MERGE_DEFAULT_TRANSPARENT_LIMIT, "transparent")?;
    let shielded_limit = merge_limit(params.get(4), MERGE_DEFAULT_SHIELDED_LIMIT, "shielded")?;
    let policy = Privacy::parse(params.get(6))?;
    let network = state.config.chain.network();
    let context = json!({ "fromaddresses": Value::Array(froms.clone()), "toaddress": to });
    if crate::wallet::decode_address(&network, &to).is_none() {
        return Err(RpcError::new(code::INVALID_ADDRESS, "Invalid toaddress"));
    }

    let mut pools: Vec<ShieldedPool> = Vec::new();
    let mut taddrs: Option<Vec<TransparentAddress>> = Some(Vec::new());
    let mut any_transparent = false;
    for f in froms {
        let f = f.as_str().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "fromaddresses must be strings"))?;
        let add = |pools: &mut Vec<ShieldedPool>, p: ShieldedPool| {
            if !pools.contains(&p) {
                pools.push(p)
            }
        };
        match f {
            // From NU8 the Orchard protocol's notes are Ironwood notes: ANY_ORCHARD
            // names both, so it keeps finding the wallet's funds after the upgrade.
            "ANY_SHIELDED" | "ANY_ORCHARD" => {
                add(&mut pools, ShieldedPool::Orchard);
                add(&mut pools, ShieldedPool::Ironwood);
            }
            "ANY_IRONWOOD" => add(&mut pools, ShieldedPool::Ironwood),
            "ANY_SPROUT" | "ANY_SAPLING" => {
                return Err(param_err(format!("{f} is not supported; this wallet holds Orchard and Ironwood notes")));
            }
            _ => match parse_source(state, f).await? {
                send::Source::Shielded => {
                    add(&mut pools, ShieldedPool::Orchard);
                    add(&mut pools, ShieldedPool::Ironwood);
                }
                send::Source::Transparent(None) => {
                    any_transparent = true;
                    taddrs = None;
                }
                send::Source::Transparent(Some(a)) => {
                    any_transparent = true;
                    if let Some(t) = taddrs.as_mut() {
                        t.extend(a);
                    }
                }
            },
        }
    }
    let to_transparent = is_transparent(network, &to);
    if matches!(crate::wallet::decode_address(&network, &to), Some(zcash_keys::address::Address::Tex(_))) {
        return Err(param_err("z_mergetoaddress cannot pay a TEX address; use z_sendmany with an amount"));
    }

    if any_transparent {
        if !pools.is_empty() {
            return Err(param_err("Merge transparent and shielded sources in separate calls"));
        }
        // Transparent UTXOs can only be merged into this wallet's shielded pool.
        if to_transparent || !owns_address(state, &to).await? {
            return Err(param_err(
                "Transparent funds can be merged only into a shielded address of this wallet; to pay a transparent \
                 address from transparent funds use z_sendmany with privacyPolicy \"AllowFullyTransparent\"",
            ));
        }
        if memo.is_some() {
            return Err(param_err("A memo cannot be attached when merging transparent funds"));
        }
        policy.check(true, 0, 1)?;
        let filter = CoinbaseFilter::NonCoinbaseOnly;
        let fit = transparent_merge_fit(crate::tx_size::max_tx_bytes());
        let cap = if transparent_limit == 0 { fit } else { transparent_limit.min(fit) };
        let counts = match state.backend.handle() {
            None => None,
            Some(h) => {
                let mut store = h.store.lock().await;
                let account = store
                    .account_of(&h.owner)
                    .ok_or_else(|| RpcError::new(code::WALLET_ERROR, "This wallet has no account yet"))?;
                let db = crate::lean_db::LeanDb::new(&mut store, network);
                let (_, c) = crate::lean_db::merge_utxos(&db, account, taddrs.as_deref(), filter, cap)
                    .map_err(|e| RpcError::new(e.code, e.message))?;
                Some(c)
            }
        };
        if let Some(c) = counts.as_ref().filter(|c| c.merging == 0) {
            return Err(RpcError::new(
                code::INSUFFICIENT_FUNDS,
                if c.shallow > 0 {
                    "Could not find any funds to merge: the transparent funds are not deep enough to shield yet \
                     (ZIP 315: 10 confirmations)."
                } else {
                    "Could not find any funds to merge."
                },
            ));
        }
        let max_utxos = counts.as_ref().map(|_| cap);
        let opid = spawn_operation(
            state,
            ctx,
            "z_mergetoaddress",
            params,
            context,
            Work::Shield { from: taddrs, filter, max_utxos, to: Some(to.clone()) },
        )
        .await;
        return Ok(merge_result(opid, counts.as_ref(), None));
    }

    policy.check(false, usize::from(to_transparent), 1)?;
    refuse_sapling_now(state, [to.as_str()]).await?;
    policy.check_sapling(usize::from(needs_sapling(network, &to)))?;
    if to_transparent && memo.is_some() {
        return Err(param_err("A memo cannot be sent to a transparent address"));
    }
    let fit = crate::mining::max_note_inputs(crate::tx_size::max_tx_bytes());
    let cap = if shielded_limit == 0 { fit } else { shielded_limit.min(fit) };
    let counts = match state.backend.handle() {
        None => None,
        Some(h) => {
            let mut store = h.store.lock().await;
            let account = store
                .account_of(&h.owner)
                .ok_or_else(|| RpcError::new(code::WALLET_ERROR, "This wallet has no account yet"))?;
            let db = crate::lean_db::LeanDb::new(&mut store, network);
            let (_, c) =
                crate::lean_db::merge_notes(&db, account, &pools, cap).map_err(|e| RpcError::new(e.code, e.message))?;
            Some(c)
        }
    };
    if counts.as_ref().is_some_and(|c| c.merging == 0) {
        return Err(RpcError::new(code::INSUFFICIENT_FUNDS, "Could not find any funds to merge."));
    }
    let max_notes = counts.as_ref().map(|_| cap);
    let opid = spawn_operation(
        state,
        ctx,
        "z_mergetoaddress",
        params,
        context,
        Work::Merge { to, pools, memo, minconf: None, max_notes },
    )
    .await;
    Ok(merge_result(opid, None, counts.as_ref()))
}

/// zcashd's default `transparent_limit`: UTXOs one `z_mergetoaddress` merges.
const MERGE_DEFAULT_TRANSPARENT_LIMIT: usize = 50;
/// zcashd's default `shielded_limit` (its Sapling default): notes one
/// `z_mergetoaddress` merges.
const MERGE_DEFAULT_SHIELDED_LIMIT: usize = 200;

/// The most UTXOs one transparent `z_mergetoaddress` takes under `max_tx_bytes`:
/// what fits the transaction, and never more than the shielding selection
/// of the wallet libraries takes ([`crate::tx_size::shield_inputs_under`],
/// the cap `z_shieldcoinbase` applies too), so the counts it reports are
/// the UTXOs the build spends.
fn transparent_merge_fit(max_tx_bytes: usize) -> usize {
    crate::mining::max_utxo_inputs(max_tx_bytes).min(crate::tx_size::shield_inputs_under(max_tx_bytes))
}

/// A `z_mergetoaddress` limit: `null` is `default`, `0` as many as fit.
fn merge_limit(v: Option<&Value>, default: usize, what: &str) -> Result<usize, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let n = v.as_i64().ok_or_else(|| param_err(format!("{what}_limit must be an integer")))?;
            if n < 0 {
                return Err(param_err(format!("Limit on maximum number of {what} inputs cannot be negative")));
            }
            Ok(usize::try_from(n).unwrap_or(usize::MAX))
        }
    }
}

/// zcashd's `z_mergetoaddress` answer. Without counts (the SDK store) only the opid.
fn merge_result(
    opid: String,
    transparent: Option<&crate::lean_db::MergeCounts>,
    shielded: Option<&crate::lean_db::MergeCounts>,
) -> Value {
    if transparent.is_none() && shielded.is_none() {
        return json!({ "opid": opid });
    }
    let zero = crate::lean_db::MergeCounts::default();
    let (t, z) = (transparent.unwrap_or(&zero), shielded.unwrap_or(&zero));
    let zec = |zat: u64| wallet::zec_amount(zcash_protocol::value::Zatoshis::const_from_u64(zat));
    json!({
        "remainingUTXOs": t.remaining,
        "remainingTransparentValue": zec(t.remaining_zat),
        "remainingNotes": z.remaining,
        "remainingShieldedValue": zec(z.remaining_zat),
        "mergingUTXOs": t.merging,
        "mergingTransparentValue": zec(t.merging_zat),
        "mergingNotes": z.merging,
        "mergingShieldedValue": zec(z.merging_zat),
        "opid": opid,
    })
}

pub async fn owns_address(state: &Arc<AppState>, address: &str) -> Result<bool, RpcError> {
    let network = state.config.chain.network();
    if crate::wallet::decode_address(&network, address).is_none() {
        return Ok(false);
    }
    let address = address.to_string();
    crate::rpc::with_w(state, move |w| Ok(w.owns_shielded(&network, &address)?.is_some())).await
}

/// What a spending RPC asks for, validated into a [`send::Job`] before anything is claimed.
pub enum Work {
    Pay {
        recipients: Vec<Recipient>,
        minconf: Option<u32>,
        source: send::Source,
    },
    /// Everything spendable in `pools`, to one address (`z_mergetoaddress`);
    /// on the node store at most `max_notes` notes, picked when it is built.
    Merge {
        to: String,
        pools: Vec<zcash_protocol::ShieldedPool>,
        memo: Option<Vec<u8>>,
        minconf: Option<u32>,
        max_notes: Option<usize>,
    },
    /// Transparent funds into the wallet's shielded pool; on the node store
    /// at most `max_utxos` outputs (`z_mergetoaddress`), picked when it is built.
    Shield {
        from: Option<Vec<TransparentAddress>>,
        filter: CoinbaseFilter,
        max_utxos: Option<usize>,
        /// `z_mergetoaddress`'s `toaddress` (encoded), paid the merged funds.
        to: Option<String>,
    },
    /// `z_shieldcoinbase` from transparent addresses: up to `limit` mature
    /// coinbase outputs into one shielded payment to `to` (an encoded
    /// address: `ANY_ORCHARD` already resolved to this wallet's own).
    ShieldCoinbase {
        from: Option<Vec<TransparentAddress>>,
        to: String,
        memo: Option<Vec<u8>>,
        limit: usize,
    },
    /// A PCZT this wallet created, signed elsewhere (`sendpczt`): the wallet's
    /// copy with the signatures combined in.
    Presigned {
        txid: String,
        pczt: Box<pczt::Pczt>,
    },
    /// One transaction of a payout batch (`zipherd_payout`).
    Payout {
        recipients: Vec<Recipient>,
        /// Not part of the request's identity: the batch recomputes it from
        /// what is left of its fee budget on every attempt.
        max_fee_zat: Option<u64>,
    },
    /// Spend exactly these notes to `to` (consolidation, sweeps).
    SpendNotes {
        notes: Vec<crate::lean_db::LeanNoteRef>,
        to: String,
        max_fee_zat: Option<u64>,
    },
    /// A post-quantum payment from legacy transparent or Bonsai coins
    /// (`zipherd_pqsend`, from NU8): `amount` `None` sends everything.
    PqSend {
        source: crate::lean_pq::PqSource,
        to: String,
        amount: Option<zcash_protocol::value::Zatoshis>,
        min_conf: u32,
        /// Which Bonsai coins it may take (`z_shieldcoinbase` from a Bonsai
        /// address: that key's mature coinbase outputs).
        pick: crate::lean_pq::PqPick,
    },
    /// Up to `max_notes` Sapling notes into the wallet's own address `to`
    /// (`zipherd_sweepsapling`). The notes are picked when it is built, so a
    /// retry under the same key is the same request.
    SweepSapling {
        max_notes: usize,
        to: String,
    },
    /// `work`, retried under an idempotency key that an earlier release
    /// claimed with `hash` (see [`Work::keyed_as_060`]).
    Retry {
        hash: String,
        work: Box<Work>,
    },
}

impl Work {
    /// Identity of the request for idempotency: what it pays, not how the JSON
    /// was written (`1`, `1.0` and `"1"` are the same amount).
    pub fn canonical_hash(&self, method: &str) -> String {
        self.hash_with(method, false)
    }

    /// `self` as 0.6.0 identified it: `z_shieldcoinbase` hashed the number of
    /// outputs it found to shield, not the `limit` asked for, so a retry of
    /// such a request matches the hash of the count the first call took.
    pub(crate) fn keyed_as_060(self, method: &str) -> Work {
        Work::Retry { hash: self.hash_with(method, true), work: Box::new(self) }
    }

    fn hash_with(&self, method: &str, v060: bool) -> String {
        if let Work::Retry { hash, .. } = self {
            return hash.clone();
        }
        let mut h = Sha256::new();
        h.update(method.as_bytes());
        h.update([0]);
        match self {
            Work::Pay { recipients, minconf, source } => {
                let mut lines: Vec<String> = recipients
                    .iter()
                    .map(|r| {
                        format!(
                            "{}|{}|{}",
                            r.address,
                            r.amount.into_u64(),
                            r.memo.as_deref().map(hex::encode).unwrap_or_default()
                        )
                    })
                    .collect();
                lines.sort();
                h.update(format!("pay|{minconf:?}|{}", lines.join(";")).as_bytes());
                // Shielded sends keep the hash they had before sources existed.
                if let send::Source::Transparent(from) = source {
                    let mut addrs: Vec<String> =
                        from.iter().flatten().map(|a| hex::encode(crate::wallet::script_bytes(a))).collect();
                    addrs.sort();
                    h.update(format!("|from-t|{}", addrs.join(";")).as_bytes());
                }
            }
            Work::Merge { to, pools, memo, minconf, max_notes } => {
                h.update(
                    format!(
                        "merge|{minconf:?}|{to}|{pools:?}|{}",
                        memo.as_deref().map(hex::encode).unwrap_or_default()
                    )
                    .as_bytes(),
                );
                if let Some(n) = max_notes {
                    h.update(format!("|max-notes|{n}").as_bytes());
                }
            }
            Work::Shield { from, filter, max_utxos, to } => {
                let mut addrs: Vec<String> =
                    from.iter().flatten().map(|a| hex::encode(crate::wallet::script_bytes(a))).collect();
                addrs.sort();
                h.update(format!("shield|{filter:?}|{}", addrs.join(";")).as_bytes());
                if let Some(n) = max_utxos {
                    h.update(format!("|max-utxos|{n}").as_bytes());
                }
                if let Some(to) = to {
                    h.update(format!("|to|{to}").as_bytes());
                }
            }
            Work::ShieldCoinbase { from, to, memo, limit } => {
                let mut addrs: Vec<String> =
                    from.iter().flatten().map(|a| hex::encode(crate::wallet::script_bytes(a))).collect();
                addrs.sort();
                h.update(
                    format!(
                        "shieldcoinbase|{to}|{limit}|{}|{}",
                        memo.as_deref().map(hex::encode).unwrap_or_default(),
                        addrs.join(";")
                    )
                    .as_bytes(),
                );
                // From 0.6.1 `limit` is the caller's (a 0.6.0 key hashed the
                // count found): marked, so neither is mistaken for the other.
                if !v060 {
                    h.update(b"|limit-asked");
                }
            }
            // The transaction itself identifies the request.
            Work::Presigned { txid, .. } => h.update(format!("pczt|{txid}").as_bytes()),
            // In order: a batch's transactions are fixed when it is created.
            Work::Payout { recipients, .. } => {
                let lines: Vec<String> = recipients
                    .iter()
                    .map(|r| {
                        format!(
                            "{}|{}|{}",
                            r.address,
                            r.amount.into_u64(),
                            r.memo.as_deref().map(hex::encode).unwrap_or_default()
                        )
                    })
                    .collect();
                h.update(format!("payout|{}", lines.join(";")).as_bytes());
            }
            Work::SpendNotes { notes, to, .. } => {
                let mut ids: Vec<String> = notes.iter().map(|n| n.to_string()).collect();
                ids.sort();
                h.update(format!("notes|{to}|{}", ids.join(";")).as_bytes());
            }
            Work::PqSend { source, to, amount, min_conf, pick } => {
                let amount = amount.map_or_else(|| "max".to_string(), |a| a.into_u64().to_string());
                h.update(format!("pqsend|{source:?}|{to}|{amount}|{min_conf}").as_bytes());
                if *pick != crate::lean_pq::PqPick::default() {
                    h.update(format!("|{pick:?}").as_bytes());
                    // `z_shieldcoinbase` from a Bonsai address: as for the
                    // transparent one, the limit asked for from 0.6.1.
                    if !v060 {
                        h.update(b"|limit-asked");
                    }
                }
            }
            Work::SweepSapling { max_notes, to } => h.update(format!("sweepsapling|{to}|{max_notes}").as_bytes()),
            Work::Retry { .. } => unreachable!("answered above"),
        }
        hex::encode(h.finalize())
    }

    pub(crate) fn into_job(self, network: crate::net::Network) -> Result<send::Job, RpcError> {
        Ok(match self {
            Work::Retry { work, .. } => return work.into_job(network),
            Work::Pay { recipients, minconf, source } => {
                let policy = wallet::confirmations_policy(minconf).map_err(|e| param_err(e.to_string()))?;
                let tex = recipients.iter().find_map(|r| match crate::wallet::decode_address(&network, &r.address) {
                    Some(zcash_keys::address::Address::Tex(h)) => Some(h),
                    _ => None,
                });
                if let Some(r) = recipients.iter().find(|r| is_pq_only(network, &r.address)) {
                    if recipients.len() > 1 {
                        return Err(param_err("A post-quantum address must be the only recipient of a send"));
                    }
                    if source != send::Source::Shielded {
                        return Err(param_err(
                            "Payments to a post-quantum address from transparent funds use zipherd_pqsend",
                        ));
                    }
                    if r.memo.is_some() {
                        return Err(param_err("A memo cannot be sent to a post-quantum address"));
                    }
                    return Ok(send::Job::PayPq { to: r.address.clone(), amount: r.amount, policy });
                }
                match tex {
                    None => send::Job::Pay { request: send::build_request(network, &recipients)?, policy, source },
                    Some(_) if recipients.len() > 1 => {
                        return Err(param_err("A TEX address must be the only recipient of a send"));
                    }
                    Some(_) if source != send::Source::Shielded => {
                        return Err(param_err("Payments to a TEX address are funded from shielded notes"));
                    }
                    Some(_) if recipients[0].memo.is_some() => {
                        return Err(param_err("A memo cannot be sent to a TEX address"));
                    }
                    Some(tex) => send::Job::PayTex { tex, amount: recipients[0].amount, policy },
                }
            }
            Work::Merge { to, pools, memo, minconf, max_notes } => send::Job::SendMax {
                to: crate::wallet::decode_address(&network, &to)
                    .ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "Invalid toaddress"))?,
                pools,
                memo: memo
                    .map(|m| zcash_protocol::memo::MemoBytes::from_bytes(&m))
                    .transpose()
                    .map_err(|_| param_err("memo is longer than 512 bytes"))?,
                policy: wallet::confirmations_policy(minconf).map_err(|e| param_err(e.to_string()))?,
                max_notes,
            },
            // Shield anything above dust; the fee is paid from the shielded value.
            Work::Shield { from, filter, max_utxos, to } => send::Job::Shield {
                from,
                filter,
                threshold: zcash_protocol::value::Zatoshis::const_from_u64(10_000),
                max_utxos,
                to: match to {
                    None => None,
                    Some(to) => Some(
                        crate::wallet::decode_address(&network, &to)
                            .ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "Invalid toaddress"))?,
                    ),
                },
            },
            Work::ShieldCoinbase { from, to, memo, limit } => send::Job::ShieldCoinbase {
                from,
                to: crate::wallet::decode_address(&network, &to)
                    .ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "Invalid toaddress"))?,
                memo: memo
                    .map(|m| zcash_protocol::memo::MemoBytes::from_bytes(&m))
                    .transpose()
                    .map_err(|_| param_err("memo is longer than 512 bytes"))?,
                limit,
            },
            Work::Presigned { pczt, .. } => send::Job::Presigned(pczt),
            Work::Payout { recipients, max_fee_zat } => send::Job::Payout {
                request: send::build_request(network, &recipients)?,
                policy: wallet::default_policy(),
                max_fee_zat,
            },
            Work::PqSend { source, to, amount, min_conf, pick } => send::Job::PqSend {
                source,
                to,
                amount,
                min_conf,
                pick,
                pq_shield_fee_rule: zcash_primitives::transaction::fees::zip317::FeeRule::standard(),
                coins: vec![],
                funding: vec![],
            },
            Work::SweepSapling { max_notes, to } => send::Job::SweepSapling {
                max_notes,
                to: crate::wallet::decode_address(&network, &to)
                    .ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "Invalid address"))?,
            },
            Work::SpendNotes { notes, to, max_fee_zat } => send::Job::SpendNotes {
                notes,
                to: crate::wallet::decode_address(&network, &to)
                    .ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "Invalid address"))?,
                max_fee_zat,
            },
        })
    }
}

/// The anchor depth (trusted confirmations) `job` is built with, so the send
/// records the block it is anchored on (`lean_db::anchor_height`). Payout,
/// consolidation and sweep proposals use the default policy. `None`: a
/// transaction signed elsewhere, whose anchor this wallet did not choose.
fn anchor_depth(job: &send::Job) -> Option<u32> {
    match job {
        send::Job::Pay { policy, .. }
        | send::Job::SendMax { policy, .. }
        | send::Job::PayTex { policy, .. }
        | send::Job::PayPq { policy, .. }
        | send::Job::Payout { policy, .. } => Some(policy.trusted().get()),
        send::Job::Shield { .. }
        | send::Job::ShieldCoinbase { .. }
        | send::Job::SpendNotes { .. }
        | send::Job::SweepSapling { .. } => Some(wallet::default_policy().trusted().get()),
        // No shielded spend, so no anchor.
        send::Job::Presigned(_) | send::Job::PqSend { .. } => None,
    }
}

/// Whether an invalid send of this job may be rebuilt under its key. A payout
/// batch transaction is: the batch retries its key with the same recipients.
/// Consolidation and sweeps have no key (their inputs are released and the
/// next pass picks again); a TEX payment and a PCZT signed elsewhere are not.
fn rebuildable(job: &send::Job) -> bool {
    matches!(
        job,
        send::Job::Pay { .. }
            | send::Job::SendMax { .. }
            | send::Job::Shield { .. }
            | send::Job::ShieldCoinbase { .. }
            | send::Job::Payout { .. }
    )
}

/// A built, recorded and committed send.
pub(crate) struct Built {
    pub txid: String,
    pub raw: Vec<u8>,
    pub expiry: u32,
    /// The TEX hop sent before it (txid, raw bytes).
    pub parent: Option<(String, Vec<u8>)>,
    /// Where the time went, for the timing log.
    pub timing: String,
}

/// Times a build prepares again after the wallet changed under it.
const BUILD_ATTEMPTS: u32 = 3;

/// Build `job`, then record it under `key` and commit it to the wallet. The
/// node store's lock is held to prepare the transaction (proposal, size
/// check, witnesses) and to record and commit it, not while it is proved and
/// signed. When the wallet changed in between (a note spent or held, a
/// reorganization), nothing is recorded and the build starts again from the
/// new state, up to [`BUILD_ATTEMPTS`] times. The caller holds the send lock
/// and has claimed `key`; on error nothing was recorded or committed.
///
/// `trusted`: the anchor depth the proposal uses, so the send records the
/// block it is anchored on. `replacing`: an invalid send and every unexpired
/// transaction of its payment (see `replacement_family`). A replacement is
/// prepared from their inputs first and is refused unless it spends an input
/// of each (checked on the unproved PCZT, then on the signed bytes), and
/// unless every one of them is still invalid in the send log when it is
/// prepared and again when it is recorded.
pub(crate) async fn build_and_record(
    state: &Arc<AppState>,
    key: Option<String>,
    job: send::Job,
    seed: secrecy::SecretVec<u8>,
    sapling_params: std::path::PathBuf,
    trusted: Option<u32>,
    replacing: Option<(String, Family)>,
) -> Result<Built, RpcError> {
    // Background key discovery waits while this send is built.
    let _building = crate::lean_pq::SendBuilding::enter();
    let ms = |t: std::time::Instant| t.elapsed().as_secs_f64() * 1e3;
    let network = state.config.chain.network();
    let seed = Arc::new(seed);
    let replacing = replacing.map(Arc::new);
    let mut attempt = 0;
    loop {
        attempt += 1;
        // Lean store: the node's tree state at our scanned height, to check our
        // commitment-tree roots against before signing.
        let t_anchor = std::time::Instant::now();
        let anchor = match &state.backend {
            // Transparent and Bonsai coins only: no commitment tree to check.
            crate::wstore::Backend::Lean(_) if matches!(job, send::Job::PqSend { .. }) => None,
            crate::wstore::Backend::Lean(handle) => {
                let h = handle.store.lock().await.scanned_height();
                let node = crate::chain::Backend::from_config(&state.config);
                match (h, node) {
                    (Some(h), Ok(crate::chain::Backend::Node(client))) => {
                        match client.tree_state(h).await.and_then(|t| Ok(t.to_chain_state()?)) {
                            Ok(cs) => Some((h, cs)),
                            Err(e) => {
                                return Err(RpcError::new(
                                    code::WALLET_ERROR,
                                    format!("Could not read the node's tree state to check the wallet: {e:#}"),
                                ));
                            }
                        }
                    }
                    _ => None,
                }
            }
            crate::wstore::Backend::Sdk => None,
        };
        let anchor_ms = ms(t_anchor);

        // 1. Under the store's lock: everything that reads the wallet.
        let t_wait = std::time::Instant::now();
        let (job, seed2, params) = (job.clone(), Arc::clone(&seed), sapling_params.clone());
        let (store, rep) = (Arc::clone(&state.store), replacing.clone());
        let prepared = crate::wstore::with_once(&state.config, &state.backend, move |w| {
            let entered = std::time::Instant::now();
            let run = || -> Result<PreparedAt, SendError> {
                let werr = |e: String| SendError::new(code::WALLET_ERROR, e);
                if let Some((h, cs)) = &anchor {
                    w.check_anchor(*h, cs).map_err(|e| {
                        werr(format!("The wallet's view of the chain differs from the node's; refusing to sign: {e:#}"))
                    })?;
                }
                let generation = w.generation();
                // The block the proposal anchors on (`lean_db::anchor_height`), recorded with the send.
                let tip = w.select_tip().map_err(|e| werr(format!("{e:#}")))?;
                let anchored = match (trusted, tip) {
                    (Some(t), Some(tip)) => {
                        let h = crate::lean_db::anchor_height(tip + 1, t);
                        w.block_hash_hex(h).ok().flatten().map(|hash| (h, hash))
                    }
                    _ => None,
                };
                let prepared = match rep.as_deref() {
                    None => w.prepare(&seed2, &params, job)?,
                    Some((old, family)) => {
                        // Every transaction of the payment must still be invalid
                        // (none was revived since it was checked), or its inputs
                        // stay its own.
                        family_still_invalid(&store, old, family)?;
                        let prepared = w.prepare_replacement(&seed2, &params, job, family)?;
                        // Before proving: of the payment's transactions, at most one may ever be mined.
                        let send::Prepared::Unproved(u) = &prepared else {
                            return Err(werr(format!("{old}: a replacement must be built here")));
                        };
                        let branch = branch_after(network, tip);
                        let spends = pczt_inputs(&u.pczt)?;
                        if u.parent.is_some()
                            || !send::shares_an_input_with_each(&family_inputs(family, branch)?, &spends)
                        {
                            return Err(not_conflicting(old));
                        }
                        prepared
                    }
                };
                Ok((prepared, generation, anchored))
            };
            Ok((run(), ms(entered)))
        })
        .await
        .map_err(|e| RpcError::new(code::MISC_ERROR, format!("send task failed: {e:#}")))?;
        let (prepared, prepare_ms) = prepared;
        let wait_ms = ms(t_wait) - prepare_ms;
        let (prepared, generation, anchored) = prepared?;

        // 2. Without it: proving and signing.
        let t_prove = std::time::Instant::now();
        let params = sapling_params.clone();
        #[cfg(test)]
        let proving = hooks::Proving::start(state);
        let signed = tokio::task::spawn_blocking(move || prepared.finish(&params))
            .await
            .map_err(|e| RpcError::new(code::MISC_ERROR, format!("proving task failed: {e}")))??;
        #[cfg(test)]
        drop(proving);
        let prove_ms = ms(t_prove);

        // 3. Under the lock again: check nothing changed, record, commit.
        let t_wait2 = std::time::Instant::now();
        let (store, key, rep) = (Arc::clone(&state.store), key.clone(), replacing.clone());
        let recorded = crate::wstore::with_once(&state.config, &state.backend, move |w| {
            let entered = std::time::Instant::now();
            let r = Record { key: key.as_deref(), generation, replacing: rep.as_deref(), anchor: anchored, network };
            Ok(record_and_commit(w, &store, r, signed).map(|b| (b, ms(entered))))
        })
        .await
        .map_err(|e| RpcError::new(code::MISC_ERROR, format!("send task failed: {e:#}")))?;
        match recorded {
            Ok((mut built, commit_ms)) => {
                let wait2_ms = ms(t_wait2) - commit_ms;
                built.timing = format!(
                    "node tree state {anchor_ms:.0} ms + wait for store {:.0} + store locked to prepare \
                     {prepare_ms:.0} + prove/sign (store free) {prove_ms:.0} + store locked to record and commit \
                     {commit_ms:.0}{}",
                    wait_ms + wait2_ms,
                    if attempt > 1 { format!(" (attempt {attempt})") } else { String::new() }
                );
                return Ok(built);
            }
            Err(e) if crate::spend_guard::is_changed(&e) && attempt < BUILD_ATTEMPTS => {
                tracing::info!("{}; building it again", e.message);
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// The branch of a transaction for the block after `tip`.
fn branch_after(network: crate::net::Network, tip: Option<u32>) -> zcash_protocol::consensus::BranchId {
    zcash_protocol::consensus::BranchId::for_height(
        &network,
        zcash_protocol::consensus::BlockHeight::from_u32(tip.unwrap_or(0) + 1),
    )
}

/// Every transaction of the payment `old` belongs to must still be invalid in
/// the send log (checked under the wallet store's lock).
fn family_still_invalid(
    store: &std::sync::Mutex<crate::store::Store>,
    old: &str,
    family: &Family,
) -> Result<(), SendError> {
    let werr = |e: String| SendError::new(code::WALLET_ERROR, e);
    let s = store.lock().map_err(|_| werr("internal state lock poisoned".into()))?;
    for (id, _) in family {
        let st = s.send_raw(&id.to_string()).map_err(|e| werr(format!("{e:#}")))?.map(|(_, st)| st).unwrap_or_default();
        if st != "invalid" {
            return Err(werr(format!("{id} is {st} now, not invalid; {old} is not replaced")));
        }
    }
    Ok(())
}

/// What the transactions of `family` spend (`send::spent_inputs` encoding).
fn family_inputs(family: &Family, branch: zcash_protocol::consensus::BranchId) -> Result<Vec<Vec<Vec<u8>>>, SendError> {
    family.iter().map(|(_, raw)| send::spent_inputs(raw, branch)).collect()
}

/// What an unproved PCZT spends, in the `send::spent_inputs` encoding
/// (padding spends included: their nullifiers match nothing).
fn pczt_inputs(pczt: &pczt::Pczt) -> Result<Vec<Vec<u8>>, SendError> {
    let (nfs, prevouts) =
        crate::pczt_wallet::spends(pczt).map_err(|e| send::wallet_err(format!("reading the spends: {e:#}")))?;
    let mut out: Vec<Vec<u8>> = nfs.iter().map(|(pool, nf)| [&[*pool as u8][..], &nf[..]].concat()).collect();
    out.extend(prevouts.iter().map(|(txid, n)| [&[3u8][..], &txid[..], &n.to_le_bytes()[..]].concat()));
    Ok(out)
}

fn not_conflicting(old: &str) -> SendError {
    SendError::new(
        code::WALLET_ERROR,
        format!(
            "the rebuilt transaction does not spend an input of every transaction of this payment, so two of them \
             could be mined; {old} stays unresolved until it expires"
        ),
    )
}

/// A prepared build, the store generation it was prepared at, and the block
/// it is anchored on.
type PreparedAt = (send::Prepared, u64, Option<(u32, String)>);

/// What a prepared send is recorded with.
pub(crate) struct Record<'a> {
    pub key: Option<&'a str>,
    /// The store's history generation when it was prepared (`spend_guard`).
    pub generation: u64,
    /// The invalid send it replaces and every transaction of that payment.
    pub replacing: Option<&'a (String, Family)>,
    /// The block it is anchored on (height, display hash).
    pub anchor: Option<(u32, String)>,
    pub network: crate::net::Network,
}

/// Tests watch a wallet's builds: how many are proving now, how many started.
#[cfg(test)]
pub(crate) mod hooks {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use crate::rpc::AppState;

    static BUILDS: Mutex<Option<HashMap<std::path::PathBuf, (usize, usize)>>> = Mutex::new(None);

    /// The wallet's data directory: unique per test wallet (a temporary
    /// directory), where a pointer could be reused by a wallet of a later
    /// test and inherit its counts.
    fn key(state: &AppState) -> std::path::PathBuf {
        state.config.datadir.clone()
    }

    fn update<T>(state: &AppState, f: impl FnOnce(&mut (usize, usize)) -> T) -> T {
        let mut g = BUILDS.lock().unwrap_or_else(|e| e.into_inner());
        f(g.get_or_insert_with(HashMap::new).entry(key(state)).or_default())
    }

    /// Proofs of `state`'s builds running now, and started so far.
    pub fn proving(state: &AppState) -> usize {
        update(state, |c| c.0)
    }
    pub fn started(state: &AppState) -> usize {
        update(state, |c| c.1)
    }

    pub struct Proving(std::path::PathBuf);
    impl Proving {
        pub fn start(state: &AppState) -> Self {
            update(state, |c| {
                c.0 += 1;
                c.1 += 1;
            });
            Proving(key(state))
        }
    }
    impl Drop for Proving {
        fn drop(&mut self) {
            let mut g = BUILDS.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = g.get_or_insert_with(HashMap::new).get_mut(&self.0) {
                c.0 -= 1;
            }
        }
    }
}

/// Record a signed transaction in the send log, then commit it to the
/// wallet, after checking that it can still be (see
/// [`crate::wstore::WalletOps::still_valid`]); a replacement also only while
/// its payment's transactions are all still invalid and it conflicts with each.
pub(crate) fn record_and_commit(
    w: &mut dyn crate::wstore::WalletOps,
    store: &std::sync::Mutex<crate::store::Store>,
    r: Record<'_>,
    mut signed: send::Signed,
) -> Result<Built, SendError> {
    let werr = |e: String| SendError { code: code::WALLET_ERROR, message: e };
    if let Some((old, family)) = r.replacing {
        family_still_invalid(store, old, family)?;
        let tip = w.scanned_height().map_err(|e| werr(format!("{e:#}")))?;
        let branch = branch_after(r.network, tip);
        if signed.parent.is_some()
            || !send::shares_an_input_with_each(
                &family_inputs(family, branch)?,
                &send::spent_inputs(&signed.raw, branch)?,
            )
        {
            return Err(not_conflicting(old));
        }
    }
    // Nothing is stored unless what it spends is still ours to spend.
    w.still_valid(r.generation, &signed)?;
    let key = r.key;
    let (txid, raw, expiry) = (signed.txid.to_string(), signed.raw.clone(), signed.expiry_height);
    // A TEX payment's hop: recorded, committed and broadcast first. The
    // key and the reported txid are the payment's.
    let parent = signed.parent.take().map(|p| *p);
    let parent_ids = parent.as_ref().map(|p| (p.txid.to_string(), p.raw.clone(), p.expiry_height));
    // Record before the wallet commits: if this fails, nothing is committed or sent.
    {
        let mut s = store.lock().map_err(|_| werr("internal state lock poisoned".into()))?;
        if let Some((ptxid, praw, pexp)) = &parent_ids {
            s.record_hop(ptxid, praw, *pexp, &txid)
                .map_err(|e| werr(format!("recording transaction {ptxid} failed, nothing was sent: {e}")))?;
        }
        let replaces = r.replacing.map(|(old, _)| old.as_str());
        let anchor = r.anchor.as_ref().map(|(h, hash)| (*h, hash.as_str()));
        if let Err(e) = s.record_send(key, &txid, &raw, expiry, replaces, anchor) {
            if let Some((ptxid, ..)) = &parent_ids {
                let _ = s.abandon(ptxid);
            }
            return Err(werr(format!("recording transaction {txid} failed, nothing was sent: {e}")));
        }
    }
    if let (Some(p), Some((ptxid, _, _))) = (parent, &parent_ids) {
        let ptxid_id = p.txid;
        if let Err(e) = w.commit(p) {
            match after_failed_commit(w, &ptxid_id, &e) {
                // The wallet kept it: committed after all, so it is broadcast.
                Some(true) => {}
                // Neither is in the wallet or sent: nothing was paid.
                Some(false) => {
                    if let Ok(mut s) = store.lock() {
                        let _ = s.abandon(ptxid);
                        let _ = s.abandon(&txid);
                    }
                    return Err(e);
                }
                // Unknown: both stay prepared, settled at the next start.
                None => return Err(e),
            }
        }
        if let Ok(s) = store.lock()
            && let Err(e) = s.mark_committed(ptxid)
        {
            tracing::error!("send {ptxid} is committed but marking it failed ({e:#}); broadcasting anyway");
        }
    }
    let txid_id = signed.txid;
    let committed = match w.commit(signed) {
        Ok(()) => Ok(()),
        Err(e) => match after_failed_commit(w, &txid_id, &e) {
            Some(true) => Ok(()),
            Some(false) => Err((e, true)),
            None => Err((e, false)),
        },
    };
    match committed {
        Ok(()) => {
            // Committed: from here the send is real and must be broadcast and
            // reported by txid. A failed bookkeeping write is reconciled at the
            // next start (the wallet has the transaction).
            match store.lock() {
                Ok(s) => {
                    if let Err(e) = s.mark_committed(&txid) {
                        tracing::error!("send {txid} is committed but marking it failed ({e:#}); broadcasting anyway");
                    }
                }
                Err(_) => {
                    tracing::error!("send {txid} is committed but the send store is poisoned; broadcasting anyway")
                }
            }
            Ok(Built { txid, raw, expiry, parent: parent_ids.map(|(t, r, _)| (t, r)), timing: String::new() })
        }
        Err((e, abandon)) => {
            // Not in the wallet and never broadcast: nothing was paid. A
            // committed hop stays ours: it is broadcast and its output is
            // the wallet's transparent funds. When the wallet could not say
            // whether it kept the transaction, the send stays prepared and
            // the next start settles it against the wallet.
            if abandon && let Ok(mut s) = store.lock() {
                let _ = s.abandon(&txid);
            }
            Err(e)
        }
    }
}

/// After `commit` returned `e`: whether the wallet holds `txid` anyway (the
/// error came after the transaction and the holds on its inputs were
/// written). A send the wallet holds is committed: abandoning it would leave
/// its inputs held by a transaction nothing broadcasts. `None` when the
/// wallet cannot tell.
fn after_failed_commit(w: &dyn crate::wstore::WalletOps, txid: &zcash_protocol::TxId, e: &SendError) -> Option<bool> {
    match w.has_tx(txid) {
        Ok(true) => {
            tracing::error!(
                "send {txid}: the wallet reported an error ({}) but holds the transaction; treating it as committed",
                e.message
            );
            Some(true)
        }
        Ok(false) => Some(false),
        Err(err) => {
            tracing::error!(
                "send {txid}: committing failed ({}) and the wallet cannot say whether it holds the transaction \
                 ({err:#}); it is settled at the next start",
                e.message
            );
            None
        }
    }
}

/// A retry of a request whose `Idempotency-Key` the wallet already holds:
/// the first of `candidates` (ways of writing this request, see
/// [`Work::keyed_as_060`]) whose [`Work::canonical_hash`] for `method` the key was
/// claimed with. `None` without a key, for a key never used (or released:
/// nothing was signed), and for a key of another request (the send then
/// reports the conflict). A call that checks the funds before it queues the
/// send answers a retry from the key first, since the first call may have
/// spent them. The candidates are hashed only when the key is `method`'s.
pub(crate) fn key_replays(
    state: &Arc<AppState>,
    ctx: &Ctx,
    method: &str,
    candidates: impl IntoIterator<Item = Work>,
) -> Result<Option<Work>, RpcError> {
    let Some(key) = &ctx.idempotency_key else { return Ok(None) };
    let identity = state.store.lock().map_err(poisoned)?.key_identity(key).map_err(RpcError::from)?;
    Ok(replay_of(identity, method, candidates))
}

/// [`key_replays`] given the key's (method, request hash).
fn replay_of(
    identity: Option<(String, String)>,
    method: &str,
    candidates: impl IntoIterator<Item = Work>,
) -> Option<Work> {
    let (_, hash) = identity.filter(|(m, _)| m == method)?;
    candidates.into_iter().find(|w| w.canonical_hash(method) == hash)
}

/// Build, sign, record, commit and broadcast one transaction, honouring the
/// idempotency key.
///
/// The work runs in its own task holding the send lock, so a client that
/// disconnects or times out cannot release the lock while a build is still
/// running (which would let a second send pick the same notes).
pub async fn execute(
    state: &Arc<AppState>,
    ctx: &Ctx,
    method: &str,
    params: &[Value],
    work: Work,
) -> Result<String, RpcError> {
    let _ = params; // the parsed `work`, not the raw JSON, identifies the request
    let (state, key, method) = (Arc::clone(state), ctx.idempotency_key.clone(), method.to_string());
    tokio::spawn(async move { execute_inner(&state, key, &method, work).await })
        .await
        .map_err(|e| RpcError::new(code::MISC_ERROR, format!("send task failed: {e}")))?
}

async fn execute_inner(
    state: &Arc<AppState>,
    key: Option<String>,
    method: &str,
    work: Work,
) -> Result<String, RpcError> {
    let network = state.config.chain.network();
    let hash = work.canonical_hash(method);
    let job = work.into_job(network)?;

    // One send at a time: inputs are never double-selected and key claims are ordered.
    let _send_guard = Arc::clone(&state.send_lock).lock_owned().await;
    // Queued behind another send when the wallet was unloaded: nothing is
    // claimed or built yet, and a payout batch goes on once it is loaded.
    if state.in_use.is_closed() {
        return Err(state.unloaded());
    }

    // An invalid send of this key to replace (see `Store::mark_invalid`).
    let mut replacing: Option<String> = None;
    if let Some(k) = &key {
        let claimed = state.store.lock().map_err(poisoned)?.claim(k, method, &hash).map_err(RpcError::from)?;
        match claimed {
            KeyState::New => {}
            KeyState::Done { txid } => return Ok(txid),
            // Committed sends report their txid, as in Bitcoin Core; the outcome
            // (including a backend rejection) is in zipherd_sendstatus.
            KeyState::InFlight { txid, .. } => return Ok(txid),
            // Rebuilt below; whatever happens, the caller gets a txid of this key.
            KeyState::Replace { txid } => replacing = Some(txid),
            KeyState::Failed { message, code } => return Err(RpcError::new(code, message)),
            KeyState::Building => {
                return Err(RpcError::new(
                    code::WALLET_ERROR,
                    "A request with this Idempotency-Key is still being built",
                ));
            }
            KeyState::Conflict => return Err(param_err("Idempotency-Key was already used for a different request")),
        }
    }
    // The invalid transactions of this payment, checked again now; the
    // replacement must spend an input of every one of them. Any answer below
    // is a txid of the key, never an error that could invite a new key.
    let family = match &replacing {
        None => None,
        Some(old) => {
            // A transaction signed elsewhere or paying through a TEX hop is not rebuilt.
            if !rebuildable(&job) {
                tracing::warn!("{method}: invalid send {old} cannot be rebuilt; it stays unresolved until it expires");
                return Ok(old.clone());
            }
            match replacement_family(&state.config, &state.backend, &state.store, old).await {
                Ok(Ok(family)) => Some((old.clone(), family)),
                Ok(Err(keep)) => return Ok(keep),
                Err(e) => {
                    tracing::warn!("{method}: could not check invalid send {old} again: {e:#}");
                    return Ok(old.clone());
                }
            }
        }
    };
    let job = match job {
        send::Job::PqSend { .. } => match pq_coins(state, job).await {
            Ok(job) => job,
            Err(e) => {
                if let Some(k) = &key
                    && let Ok(s) = state.store.lock()
                {
                    let _ = s.release_key(k);
                }
                return Err(e);
            }
        },
        job => job,
    };
    let (txid, outcome, refusable) =
        match (build_and_broadcast(state, key.clone(), method, job, family).await, &replacing) {
            (Ok(sent), _) => sent,
            (Err(e), None) => {
                if let Some(k) = &key
                    && let Ok(s) = state.store.lock()
                {
                    let _ = s.release_key(k);
                }
                return Err(e);
            }
            (Err(e), Some(old)) => {
                tracing::warn!("{method}: could not replace invalid send {old}: {}", e.message);
                return Ok(old.clone());
            }
        };
    first_broadcast_done(state, txid, outcome, refusable).await
}

/// After the first broadcast of `txid`, just committed (under the send lock):
/// record the outcome and answer the caller. `refusable` (see [`refusable`]):
/// built here and sent only to our node, so a final refusal
/// (`send::is_final_refusal`) means its bytes never left the node.
pub(crate) async fn first_broadcast_done(
    state: &Arc<AppState>,
    txid: String,
    outcome: BroadcastOutcome,
    refusable: Refusable,
) -> Result<String, RpcError> {
    // Otherwise the transaction is committed and will be rebroadcast until
    // mined or expired, so the caller always gets its txid (Bitcoin Core does
    // the same). Returning an error then would invite a retry that pays twice.
    match outcome {
        BroadcastOutcome::Accepted => {
            let _ = state.store.lock().map_err(poisoned)?.record_broadcast(&txid, true, None, None);
        }
        BroadcastOutcome::Unreachable(e) => {
            tracing::warn!("broadcast of {txid} failed ({e}); it will be retried");
            let _ = state.store.lock().map_err(poisoned)?.record_broadcast(&txid, false, None, Some(&e));
        }
        // Refused for good by our node on this first broadcast: its bytes
        // never left the node. It is marked invalid (refused) and its inputs
        // released, and the caller gets the node's reason. It is still
        // watched until it expires and its key stays in flight: a retry with
        // the key builds a replacement that spends one of its inputs, so at
        // most one of them can be mined, and the key reports whichever is.
        BroadcastOutcome::Rejected(reason) if refusable.is_final(&reason) => {
            match discard_refused(state, &txid, &reason).await {
                Ok(true) if send::is_fee_refusal(&reason) => {
                    return Err(RpcError::new(
                        code::VERIFY_REJECTED,
                        format!(
                            "Transaction {txid} was refused by the node for its fee: {reason}. It was not relayed \
                             and its coins are free again. The fee follows zakura_pq_shield_fees and \
                             pq_shield_fee_per_action_zat: update the node or remove these settings, restart \
                             zipherd, and send again with a new Idempotency-Key."
                        ),
                    ));
                }
                Ok(true) => {
                    return Err(RpcError::new(
                        code::VERIFY_REJECTED,
                        format!(
                            "Transaction {txid} was refused by the node: {reason}. It was not relayed and its \
                             inputs are released. Retry with the same Idempotency-Key: the retry spends one of \
                             its inputs, so at most one of them can ever be mined."
                        ),
                    ));
                }
                Ok(false) => {}
                Err(e) => tracing::warn!("could not mark {txid} refused after the node refused it: {e:#}"),
            }
            tracing::warn!("broadcast of {txid} rejected ({reason}); rebroadcasting until mined or expired");
            let _ = state.store.lock().map_err(poisoned)?.record_broadcast(&txid, false, Some(&reason), None);
        }
        BroadcastOutcome::Rejected(reason) => {
            tracing::warn!("broadcast of {txid} rejected ({reason}); rebroadcasting until mined or expired");
            let _ = state.store.lock().map_err(poisoned)?.record_broadcast(&txid, false, Some(&reason), None);
            // Counts as the first of the rejections an invalid verdict needs.
            if let Err(e) = invalidate_if_dead(&state.config, &state.backend, &state.store, &txid, &reason).await {
                tracing::warn!("could not check whether {txid} is invalid: {e:#}");
            }
        }
    }
    Ok(txid)
}

/// Whether a final refusal of a payment's first broadcast means its bytes
/// never left our node: it went to our node (not a lightwalletd, whose error
/// may come from a server that relayed it anyway), it is not a TEX payment
/// (whose hop was sent before it), and it was built here. A PCZT or other
/// transaction signed elsewhere is not: the signer holds its bytes and may
/// push them through another node whose limits differ, so it is kept and
/// rebroadcast like any rejected send.
///
/// A sweep of post-quantum coins into this wallet's own pool pays the rate the
/// operator set, so a refusal for its fee is final too: retrying the same bytes
/// at the same node cannot help, and the operator must hear of it.
pub(crate) fn refusable(job: &send::Job, to_node: bool, hop: bool) -> Refusable {
    match job {
        _ if !to_node || hop => Refusable::No,
        send::Job::Presigned(_) => Refusable::No,
        send::Job::PqSend { to, amount: None, .. } if to == "shield" => Refusable::OrForFee,
        _ => Refusable::Yes,
    }
}

/// Which refusals of a first broadcast are final (see [`refusable`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusable {
    /// None: the bytes may be elsewhere.
    No,
    /// Those that fail the same way everywhere (`send::is_final_refusal`).
    Yes,
    /// Those, and a fee under the node's minimum (`send::is_fee_refusal`).
    OrForFee,
}

impl Refusable {
    fn is_final(self, reason: &str) -> bool {
        match self {
            Refusable::No => false,
            Refusable::Yes => send::is_final_refusal(reason),
            Refusable::OrForFee => send::is_final_refusal(reason) || send::is_fee_refusal(reason),
        }
    }
}

/// Mark `txid`, just committed and refused for good by our node on its first
/// broadcast, refused (`Store::refuse`), then release its inputs. Only with
/// the node store (the SDK store cannot release inputs before expiry);
/// otherwise `false` and the send is handled as any rejection: kept and
/// rebroadcast. The send log changes first, so an interruption before the
/// release leaves inputs held (until expiry), never a send that is
/// rebroadcast with its inputs free.
async fn discard_refused(state: &Arc<AppState>, txid: &str, reason: &str) -> anyhow::Result<bool> {
    if state.backend.lean().is_none() {
        return Ok(false);
    }
    if !state.store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?.refuse(txid, reason)? {
        return Ok(false);
    }
    let id = zcash_protocol::TxId::from_hex(txid).ok_or_else(|| anyhow::anyhow!("bad txid {txid}"))?;
    let released = crate::wstore::with_once(&state.config, &state.backend, move |w| w.discard_refused(&id)).await;
    match released {
        Ok(n) => tracing::warn!("node refused {txid} ({reason}); not relayed, {n} input(s) released"),
        Err(e) => tracing::error!(
            "node refused {txid} ({reason}); releasing its inputs failed ({e:#}): they stay held until it \
             expires"
        ),
    }
    Ok(true)
}

/// A post-quantum payment's coins and their raw funding transactions, chosen
/// under the store's lock and fetched from the node without it (the build
/// checks again, under the lock, that every coin is still unspent and free).
async fn pq_coins(state: &Arc<AppState>, job: send::Job) -> Result<send::Job, RpcError> {
    let send::Job::PqSend { source, to, amount, min_conf, pick, .. } = job else { return Ok(job) };
    let err = |e: String| RpcError::new(code::WALLET_ERROR, e);
    let network = state.config.chain.network();
    let h = state.backend.handle().ok_or_else(|| err("post-quantum payments need the node store".into()))?;
    let Ok(crate::chain::Backend::Node(client)) = crate::chain::Backend::from_config(&state.config) else {
        return Err(err("post-quantum payments need a node backend".into()));
    };
    let coins = {
        let s = h.store.lock().await;
        let account = s.account_of(&h.owner).ok_or_else(|| err("this wallet has no account in the store".into()))?;
        crate::lean_pq::select(&s, &network, account, source, min_conf, amount.map(|a| a.into_u64()), pick)
            .map_err(|e| err(format!("{e:#}")))?
    };
    let funding = futures_util::future::try_join_all(crate::lean_pq::funding_txids(&coins).into_iter().map(|id| {
        let client = &client;
        async move {
            client
                .fetch_tx(&id)
                .await
                .map_err(|e| err(format!("{e:#}")))?
                .map(|(raw, _)| raw)
                .ok_or_else(|| err(format!("funding transaction {id} not found")))
        }
    }))
    .await?;
    Ok(send::Job::PqSend {
        source,
        to,
        amount,
        min_conf,
        pick,
        coins,
        funding,
        pq_shield_fee_rule: state.config.pq_shield_fee_rule.clone(),
    })
}

/// Broadcasts in a row the node must refuse for an unknown anchor, on separate
/// passes, before a send is found invalid.
pub const ANCHOR_REJECTIONS: u32 = 2;

/// What the node says about a send of ours that it refused for an unknown anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    /// It can still be mined: the node holds it (mempool or chain), or the
    /// block it is anchored on is on the node's best chain.
    Alive,
    /// The node is at or past our tip, does not hold it, and the block it is
    /// anchored on is gone from its best chain.
    Dead,
    /// Cannot tell (no node, a node behind us, an anchor we did not record).
    Unknown,
}

/// Ask the node whether `txid` can still be mined (see [`Liveness`]).
pub(crate) async fn liveness(
    config: &crate::config::Config,
    backend: &crate::wstore::Backend,
    store: &std::sync::Mutex<crate::store::Store>,
    txid: &str,
    mempool: Option<&std::collections::HashSet<crate::lean::Bytes32>>,
) -> anyhow::Result<Liveness> {
    if backend.lean().is_none() {
        return Ok(Liveness::Unknown);
    }
    let crate::chain::Backend::Node(client) = crate::chain::Backend::from_config(config)? else {
        return Ok(Liveness::Unknown);
    };
    let scanned = crate::wstore::with(config, backend, |w| w.scanned_height()).await?.unwrap_or(0);
    let (anchor, refused) = {
        let s = store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?;
        (s.send_anchor(txid)?, s.is_refused(txid)?)
    };
    if refused {
        // Refused by our node for good: its anchor block being there says
        // nothing; only the node holding it (mempool or best chain) does.
        if client.tip().await? < scanned {
            return Ok(Liveness::Unknown);
        }
        return Ok(if holds(&client, txid, mempool).await? { Liveness::Alive } else { Liveness::Dead });
    }
    node_liveness(&client, scanned, anchor, txid, mempool).await
}

/// Whether the node holds `txid` in its mempool or best chain.
async fn holds(
    client: &crate::node_rpc::NodeClient,
    txid: &str,
    mempool: Option<&std::collections::HashSet<crate::lean::Bytes32>>,
) -> anyhow::Result<bool> {
    use crate::node_rpc::TxPresence;
    let id = zcash_protocol::TxId::from_hex(txid).ok_or_else(|| anyhow::anyhow!("bad txid {txid}"))?;
    let in_mempool = match mempool {
        Some(m) => m.contains(id.as_ref()),
        None => crate::lean_m::mempool_ids(client).await?.contains(id.as_ref()),
    };
    // Mined on a side chain only: not on the best chain, so no reason to keep it.
    Ok(in_mempool || matches!(client.tx_presence(txid).await?, TxPresence::Mempool | TxPresence::BestChain))
}

/// [`liveness`] against `client`, for a wallet scanned to `scanned` and a send
/// anchored on `anchor` (height, display hash).
pub(crate) async fn node_liveness(
    client: &crate::node_rpc::NodeClient,
    scanned: u32,
    anchor: Option<(u32, String)>,
    txid: &str,
    mempool: Option<&std::collections::HashSet<crate::lean::Bytes32>>,
) -> anyhow::Result<Liveness> {
    // A node behind us (restarted, or another one behind a load balancer) does
    // not know recent blocks: its "unknown anchor" means nothing.
    if client.tip().await? < scanned {
        return Ok(Liveness::Unknown);
    }
    if holds(client, txid, mempool).await? {
        return Ok(Liveness::Alive);
    }
    let Some((height, ours)) = anchor else { return Ok(Liveness::Unknown) };
    let node = crate::history::display_hex(&client.block_hash(height).await?);
    Ok(if node.eq_ignore_ascii_case(&ours) { Liveness::Alive } else { Liveness::Dead })
}

/// The verdict of [`invalidate_if_dead`] once the node was asked: after
/// `seen` rejections in a row for an unknown anchor and the node's `live`
/// answer, mark the send `invalid`. Returns whether it did; only then may its
/// inputs be released (after the mark, so a failed mark never frees the
/// inputs of a send that stays live).
pub(crate) fn invalidate_step(
    store: &crate::store::Store,
    txid: &str,
    reason: &str,
    seen: u32,
    live: Liveness,
) -> anyhow::Result<bool> {
    if seen < ANCHOR_REJECTIONS || live != Liveness::Dead {
        return Ok(false);
    }
    store.mark_invalid(txid, reason)
}

/// Act on a rejection that says the transaction's anchor is unknown to the
/// node. After [`ANCHOR_REJECTIONS`] such rejections in a row, if the node is
/// not behind us, holds the transaction neither in its mempool nor its chain,
/// and the block it is anchored on is gone from its best chain, the send is
/// marked `invalid` first and its inputs are released after (the settle loop
/// redoes an interrupted release). Only the node store can release them; with
/// the SDK store or behind lightwalletd the send is left as it was. Returns
/// whether the send is now invalid.
pub(crate) async fn invalidate_if_dead(
    config: &crate::config::Config,
    backend: &crate::wstore::Backend,
    store: &std::sync::Mutex<crate::store::Store>,
    txid: &str,
    reason: &str,
) -> anyhow::Result<bool> {
    if !send::is_anchor_rejection(reason) || backend.lean().is_none() {
        return Ok(false);
    }
    let seen = store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?.note_anchor_rejection(txid)?;
    let live =
        if seen < ANCHOR_REJECTIONS { Liveness::Unknown } else { liveness(config, backend, store, txid, None).await? };
    if !invalidate_step(&*store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?, txid, reason, seen, live)? {
        return Ok(false);
    }
    let id = zcash_protocol::TxId::from_hex(txid).ok_or_else(|| anyhow::anyhow!("bad txid {txid}"))?;
    crate::wstore::with_once(config, backend, move |w| w.drop_dead_send(&id, "invalid")).await?;
    tracing::warn!(
        "send {txid} is invalid on the node's chain ({reason}) and in no mempool: inputs released; a retry \
         with its Idempotency-Key builds a replacement spending the same inputs"
    );
    Ok(true)
}

/// An invalid send seen again by the settle loop (which holds the send lock,
/// so no replacement is being built meanwhile): revived if it can be mined
/// again, its inputs released if that was interrupted. `mempool`: the node's,
/// fetched once per pass.
pub(crate) async fn recheck_invalid(
    config: &crate::config::Config,
    backend: &crate::wstore::Backend,
    store: &std::sync::Mutex<crate::store::Store>,
    txid: &str,
    mempool: Option<&std::collections::HashSet<crate::lean::Bytes32>>,
) -> anyhow::Result<()> {
    match liveness(config, backend, store, txid, mempool).await? {
        Liveness::Alive => revive(config, backend, store, txid).await,
        Liveness::Dead => {
            let id = zcash_protocol::TxId::from_hex(txid).ok_or_else(|| anyhow::anyhow!("bad txid {txid}"))?;
            let state = store
                .lock()
                .map_err(|_| anyhow::anyhow!("store poisoned"))?
                .send_raw(txid)?
                .map(|(_, st)| st)
                .unwrap_or_default();
            // A no-op unless still invalid, and once dropped: inputs held again since are kept.
            crate::wstore::with_once(config, backend, move |w| w.drop_dead_send(&id, &state)).await?;
            Ok(())
        }
        Liveness::Unknown => Ok(()),
    }
}

/// An invalid send can be mined after all: rebroadcast it and hold its inputs again.
async fn revive(
    config: &crate::config::Config,
    backend: &crate::wstore::Backend,
    store: &std::sync::Mutex<crate::store::Store>,
    txid: &str,
) -> anyhow::Result<()> {
    // Its inputs first: interrupted in between, the send is still invalid here
    // and the next pass does both again. (The caller has the send lock.)
    let raw = {
        let s = store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?;
        if !s.may_revive(txid)? {
            return Ok(());
        }
        s.send_raw(txid)?.map(|(raw, _)| raw)
    };
    if let Some(raw) = raw {
        crate::wstore::with_once(config, backend, move |w| w.revive_send(&raw)).await?;
    }
    if !store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?.revive(txid)? {
        return Ok(());
    }
    tracing::warn!("invalid send {txid} can be mined again; rebroadcasting it");
    Ok(())
}

/// The transactions a replacement for the invalid send `old` must conflict
/// with: every unexpired transaction of its payment, each checked with the
/// node again now. `Err(txid)` when no replacement may be built: one of them
/// is not invalid or can be mined again (revived, and its txid is the answer),
/// or the node cannot tell.
type Family = Vec<(zcash_protocol::TxId, Vec<u8>)>;
async fn replacement_family(
    config: &crate::config::Config,
    backend: &crate::wstore::Backend,
    store: &std::sync::Mutex<crate::store::Store>,
    old: &str,
) -> anyhow::Result<Result<Family, String>> {
    let members = store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?.family(old)?;
    if let Some((t, ..)) = members.iter().find(|(_, st, _)| st != "invalid") {
        return Ok(Err(t.clone()));
    }
    let mut family = Vec::with_capacity(members.len());
    for (txid, _, raw) in members {
        match liveness(config, backend, store, &txid, None).await? {
            Liveness::Dead => {}
            Liveness::Alive => {
                revive(config, backend, store, &txid).await?;
                return Ok(Err(txid));
            }
            Liveness::Unknown => return Ok(Err(old.to_string())),
        }
        let id = zcash_protocol::TxId::from_hex(&txid).ok_or_else(|| anyhow::anyhow!("bad txid {txid}"))?;
        family.push((id, raw));
    }
    Ok(Ok(family))
}

/// Build, sign, record and commit one transaction for `job`, then broadcast it
/// (after its TEX hop, if any). With `replacing` (an invalid send and every
/// unexpired transaction of its payment), it replaces them: it is built from
/// their inputs first and refused unless it spends an input of each.
async fn build_and_broadcast(
    state: &Arc<AppState>,
    key: Option<String>,
    method: &str,
    job: send::Job,
    replacing: Option<(String, Family)>,
) -> Result<(String, BroadcastOutcome, Refusable), RpcError> {
    // The third value: whether a final refusal of the payment means it never
    // left our node (see `first_broadcast_done`).
    let t0 = std::time::Instant::now();
    let ms = |t: std::time::Instant| t.elapsed().as_secs_f64() * 1e3;
    // A transaction signed elsewhere needs no seed here (a watch-only wallet has none).
    let seed = if matches!(job, send::Job::Presigned(_)) {
        secrecy::SecretVec::new(vec![])
    } else {
        let Some(seed) = state.keystore.seed().await else {
            return Err(RpcError::new(
                code::UNLOCK_NEEDED,
                "Error: Please enter the wallet passphrase with walletpassphrase first.",
            ));
        };
        seed
    };
    // The anchor depth of the proposal (`lean_db::anchor_height`), to record
    // the block the transaction is anchored on.
    let trusted = anchor_depth(&job);

    // Unresolvable (no home directory): the prover reports the files missing.
    let sapling_params = crate::sapling_params::dir(state.config.sapling_params_dir.as_deref()).unwrap_or_default();
    let replaced = replacing.as_ref().map(|(old, _)| old.clone());
    let built_here = refusable(&job, true, false);
    let built = build_and_record(state, key.clone(), job, seed, sapling_params, trusted, replacing).await?;
    let Built { txid, raw, expiry, parent, timing } = built;
    match &replaced {
        None => tracing::info!("{method}: created {txid} (expires at height {expiry})"),
        Some(old) => tracing::info!("{method}: created {txid} (expires at height {expiry}), replacing invalid {old}"),
    }

    let t_bc = std::time::Instant::now();
    if let Some((ptxid, praw)) = &parent {
        // The hop first: the payment spends its output.
        let outcome = match crate::chain::Backend::from_config(&state.config) {
            Ok(b) => b.broadcast(praw).await,
            Err(e) => BroadcastOutcome::Unreachable(format!("{e:#}")),
        };
        let store = state.store.lock().map_err(poisoned)?;
        let _ = match &outcome {
            BroadcastOutcome::Accepted => store.record_broadcast(ptxid, true, None, None),
            BroadcastOutcome::Unreachable(e) => store.record_broadcast(ptxid, false, None, Some(e)),
            BroadcastOutcome::Rejected(r) => store.record_broadcast(ptxid, false, Some(r), None),
        };
        tracing::info!("{method}: TEX hop {ptxid} broadcast ({outcome:?}); payment {txid} follows");
    }
    // Only our node's own refusal counts as final: a lightwalletd's error may
    // come from a server that relayed the transaction anyway.
    let mut to_node = false;
    let outcome = match crate::chain::Backend::from_config(&state.config) {
        Ok(b) => {
            to_node = matches!(b, crate::chain::Backend::Node(_));
            b.broadcast(&raw).await
        }
        Err(e) => BroadcastOutcome::Unreachable(format!("{e:#}")),
    };
    tracing::info!(target: "zipherd::timing", "{method} {txid}: total {:.0} ms = {timing} + broadcast {:.0} ms", ms(t0), ms(t_bc));
    Ok((txid, outcome, if to_node && parent.is_none() { built_here } else { Refusable::No }))
}

pub(crate) fn poisoned<T>(_: T) -> RpcError {
    RpcError::new(code::MISC_ERROR, "internal state lock poisoned")
}

/// `zipherd_sendstatus "txid"|"idempotency-key"` → lifecycle of one send.
pub async fn zipherd_sendstatus(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let id = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "txid or key required"))?;
    let tip = crate::rpc::confirmation_tip(state).await?;
    let report = send_report(&*state.store.lock().map_err(poisoned)?, id, tip).map_err(RpcError::from)?;
    // A key with nothing recorded (never used, or released because its only
    // transaction was signed but never committed or broadcast) is free: a
    // request with it builds the payment.
    report.ok_or_else(|| {
        RpcError::new(
            code::INVALID_ADDRESS,
            "No send with that txid or idempotency key (a key with no send has paid nothing and may be used)",
        )
    })
}

/// `zipherd_sendstatus` from the send log at the wallet's scanned height
/// `tip` ([`crate::rpc::confirmation_tip`]). A payment is one
/// idempotency key, which may have several transactions (an invalid send and
/// its replacements): by key, `outcome` is the payment's (paid if any of them
/// is mined 10 deep, not paid only once all expired) and the transaction shown
/// is the one that paid, else the newest. By txid, `outcome` is that
/// transaction's own (`replaced` for an expired one that was replaced), and
/// `key_outcome` the payment's.
pub(crate) fn send_report(store: &crate::store::Store, id: &str, tip: Option<u32>) -> anyhow::Result<Option<Value>> {
    let fin = crate::store::FINALITY_MARGIN;
    let Some(mut status) = store.status(id)? else { return Ok(None) };
    let by_key = status.txid != id && status.idempotency_key.as_deref() == Some(id);
    let key_outcome = match (&status.idempotency_key, tip) {
        (Some(k), Some(t)) => Some(store.key_outcome(k, t, fin)?),
        (Some(_), None) => Some(crate::store::KeyOutcome::Unresolved),
        (None, _) => None,
    };
    if by_key
        && let Some(crate::store::KeyOutcome::Paid(t)) = &key_outcome
        && let Some(paid) = store.status(t)?
    {
        status = paid;
    }
    let confirmations = match (status.mined_height, tip) {
        (Some(h), Some(t)) => t.saturating_sub(h) + 1,
        _ => 0,
    };
    let own = match status.state.as_str() {
        "mined" if confirmations >= fin => "final_paid",
        // Its replacement (zipherd_sendstatus of `replaced_by`) may have paid.
        "expired" if status.replaced_by.is_some() => "replaced",
        "expired" | "abandoned" => "final_not_paid",
        _ => "unresolved",
    };
    let key_word = key_outcome.as_ref().map(|o| match o {
        crate::store::KeyOutcome::Paid(_) => "final_paid",
        crate::store::KeyOutcome::NotPaid(_) => "final_not_paid",
        crate::store::KeyOutcome::Unresolved => "unresolved",
    });
    // A transaction of a payment that is not final yet never reads as safe to
    // retry. Once another transaction paid it, this one's own outcome (not
    // paid) stands next to `key_outcome: final_paid`.
    let own = match key_word {
        Some("unresolved") if own == "final_not_paid" => {
            if status.replaced_by.is_some() {
                "replaced"
            } else {
                "unresolved"
            }
        }
        _ => own,
    };
    let outcome = if by_key { key_word.unwrap_or(own) } else { own };
    Ok(Some(json!({
        "txid": status.txid,
        "state": status.state,
        "outcome": outcome,
        "key_outcome": key_word,
        "paid_txid": match &key_outcome {
            Some(crate::store::KeyOutcome::Paid(t)) => Some(t.clone()),
            _ => None,
        },
        "confirmations": confirmations,
        "expiry_height": status.expiry_height,
        "broadcast_attempts": status.attempts,
        "rejected_reason": status.rejected_reason,
        "last_error": status.last_error,
        "idempotency_key": status.idempotency_key,
        "replaced_by": status.replaced_by,
    })))
}

fn new_opid() -> String {
    let mut b = [0u8; 16];
    let _ = getrandom::fill(&mut b);
    let h = hex::encode(b);
    format!("opid-{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Queue `work` as a zcashd-style async operation and return its id.
/// `context` is the named `params` object the status reports (zcashd and
/// zecd build one per method, e.g. `{"fromaddress", "amounts", "minconf"}`).
pub async fn spawn_operation(
    state: &Arc<AppState>,
    ctx: &Ctx,
    method: &'static str,
    params: &[Value],
    context: Value,
    work: Work,
) -> String {
    let opid = new_opid();
    {
        let mut ops = state.operations.lock().await;
        // Bound memory: forget the oldest finished operations past the cap.
        if ops.len() >= MAX_OPERATIONS {
            let mut finished: Vec<(u64, String)> =
                ops.values().filter(|o| o.finished()).map(|o| (o.seq, o.id.clone())).collect();
            finished.sort();
            for (_, id) in finished.into_iter().take(ops.len() + 1 - MAX_OPERATIONS) {
                ops.remove(&id);
            }
        }
        ops.insert(opid.clone(), Operation::new(&opid, method, context));
    }
    let (st, ctx, params_owned, id) = (Arc::clone(state), ctx.clone(), params.to_vec(), opid.clone());
    // Taken now: the call that queues it may be over before it starts.
    let guard = state.enter();
    tokio::spawn(async move {
        let _guard = guard;
        set_status(&st, &id, |o| o.status = "executing").await;
        let started = std::time::Instant::now();
        let result = execute(&st, &ctx, method, &params_owned, work).await;
        set_status(&st, &id, |o| {
            o.secs = started.elapsed().as_secs();
            match result {
                Ok(txid) => {
                    o.status = "success";
                    o.result = Some(json!({"txid": txid}));
                }
                Err(e) => {
                    o.status = "failed";
                    o.error = Some(json!({"code": e.code, "message": e.message}));
                }
            }
        })
        .await;
    });
    opid
}

/// Operations kept in memory before the oldest finished ones are dropped.
const MAX_OPERATIONS: usize = 10_000;

// --- async operations (zcashd semantics) ---

pub struct Operation {
    id: String,
    status: &'static str,
    creation_time: u64,
    /// Creation order: `creation_time` has one-second resolution, so ties
    /// are broken by this to list operations oldest first.
    seq: u64,
    method: &'static str,
    params: Value,
    result: Option<Value>,
    error: Option<Value>,
    /// Whole seconds, as zecd reports `execution_secs`.
    secs: u64,
}

static NEXT_OPERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl Operation {
    fn new(id: &str, method: &'static str, params: Value) -> Self {
        Self {
            id: id.to_string(),
            status: "queued",
            creation_time: unix_now(),
            seq: NEXT_OPERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            method,
            params,
            result: None,
            error: None,
            secs: 0,
        }
    }

    fn finished(&self) -> bool {
        matches!(self.status, "success" | "failed")
    }

    pub(crate) fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), json!(self.id));
        m.insert("status".into(), json!(self.status));
        m.insert("creation_time".into(), json!(self.creation_time));
        m.insert("method".into(), json!(self.method));
        m.insert("params".into(), self.params.clone());
        if let Some(r) = &self.result {
            m.insert("result".into(), r.clone());
        }
        if let Some(e) = &self.error {
            m.insert("error".into(), e.clone());
        }
        // Every finished operation reports how long it ran, failed ones too.
        if self.finished() {
            m.insert("execution_secs".into(), json!(self.secs));
        }
        Value::Object(m)
    }
}

pub type Operations = tokio::sync::Mutex<BTreeMap<String, Operation>>;

async fn set_status(state: &Arc<AppState>, id: &str, f: impl FnOnce(&mut Operation)) {
    if let Some(op) = state.operations.lock().await.get_mut(id) {
        f(op);
    }
}

/// Whether `id` is an operation id as zcashd and zecd issue them:
/// `opid-` and a UUID (hyphenated, or 32 bare hex digits).
pub(crate) fn is_opid(id: &str) -> bool {
    let Some(u) = id.strip_prefix("opid-") else { return false };
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    match u.len() {
        32 => hex(u),
        36 => {
            u.char_indices().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { c == '-' } else { c.is_ascii_hexdigit() })
        }
        _ => false,
    }
}

/// The operation ids a tracking call names: `None` for all of them. Absent,
/// `null` and `[]` all mean every operation (zcashd: an empty list is no
/// filter). A malformed id or a non-string element is `-8`, as in zecd; a
/// well-formed id that is not known is skipped.
fn opid_filter(params: &[Value]) -> Result<Option<Vec<String>>, RpcError> {
    match params.first() {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) if a.is_empty() => Ok(None),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| match v.as_str() {
                Some(s) if is_opid(s) => Ok(s.to_string()),
                Some(_) => Err(param_err("Invalid operation ID")),
                None => Err(param_err("Invalid operation ID, expected a string")),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        _ => Err(param_err("Invalid parameter, expected an array of operation ids")),
    }
}

/// The operations `keep` selects, oldest first (zcashd and zecd order).
fn oldest_first(ops: &BTreeMap<String, Operation>, keep: impl Fn(&Operation) -> bool) -> Vec<&Operation> {
    let mut v: Vec<&Operation> = ops.values().filter(|o| keep(o)).collect();
    v.sort_by_key(|o| o.seq);
    v
}

pub async fn z_getoperationstatus(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let filter = opid_filter(params)?;
    let ops = state.operations.lock().await;
    let selected = oldest_first(&ops, |o| filter.as_ref().is_none_or(|f| f.contains(&o.id)));
    Ok(Value::Array(selected.into_iter().map(Operation::to_json).collect()))
}

/// Returns finished operations, oldest first, and forgets them.
pub async fn z_getoperationresult(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let filter = opid_filter(params)?;
    let mut ops = state.operations.lock().await;
    let ids: Vec<String> = oldest_first(&ops, |o| o.finished() && filter.as_ref().is_none_or(|f| f.contains(&o.id)))
        .into_iter()
        .map(|o| o.id.clone())
        .collect();
    Ok(Value::Array(ids.iter().filter_map(|id| ops.remove(id)).map(|o| o.to_json()).collect()))
}

/// Operation ids, oldest first, optionally those in one state.
pub async fn z_listoperationids(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let status = params.first().and_then(Value::as_str);
    let ops = state.operations.lock().await;
    let selected = oldest_first(&ops, |o| status.is_none_or(|s| o.status == s));
    Ok(Value::Array(selected.into_iter().map(|o| json!(o.id)).collect()))
}

/// Record an operation in `status` (tests): `secs` is its run time once it finished.
#[cfg(test)]
pub(crate) async fn insert_test_operation(state: &Arc<AppState>, id: &str, status: &'static str, secs: u64) {
    let mut op = Operation::new(id, "z_sendmany", json!({}));
    op.status = status;
    op.secs = secs;
    match status {
        "success" => op.result = Some(json!({ "txid": "00" })),
        "failed" => op.error = Some(json!({ "code": code::WALLET_ERROR, "message": "test failure" })),
        _ => {}
    }
    state.operations.lock().await.insert(id.to_string(), op);
}

/// One operation's status (non-destructive), if it is known.
pub(crate) async fn operation_status(state: &Arc<AppState>, id: &str) -> Option<Value> {
    state.operations.lock().await.get(id).map(Operation::to_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A transparent merge never counts more UTXOs than the shielding
    /// selection of the wallet libraries spends (1,333), whatever fits.
    /// Only a sweep of post-quantum coins into this wallet's own pool, at our
    /// own node, treats a fee refusal as final; every send does a size refusal.
    #[test]
    fn only_an_internal_pq_sweep_fails_on_a_refused_fee() {
        let job = |to: &str, amount: Option<u64>| send::Job::PqSend {
            source: crate::lean_pq::PqSource::Bonsai,
            to: to.into(),
            amount: amount.map(zcash_protocol::value::Zatoshis::const_from_u64),
            min_conf: 1,
            pick: Default::default(),
            pq_shield_fee_rule: zcash_primitives::transaction::fees::zip317::FeeRule::standard(),
            coins: vec![],
            funding: vec![],
        };
        let fee = "node error -25: failed to verify ZIP-317 transaction rules, transaction was not inserted to \
                   mempool: Unpaid actions is higher than the limit";
        let size = "transaction did not pass mempool policy: transaction is 760296 bytes, exceeding the configured \
                    mempool maximum";
        let sweep = job("shield", None);
        assert!(refusable(&sweep, true, false).is_final(fee) && refusable(&sweep, true, false).is_final(size));
        assert!(!refusable(&sweep, false, false).is_final(fee), "a lightwalletd may have relayed it");
        for other in [job("shield", Some(1)), job("utest1other", None)] {
            assert!(!refusable(&other, true, false).is_final(fee));
            assert!(refusable(&other, true, false).is_final(size));
        }
    }

    #[test]
    fn a_transparent_merge_takes_what_the_shielding_selection_spends() {
        use crate::tx_size::{DEFAULT_MAX_TX_BYTES, LIBRARY_SHIELD_INPUTS, shield_inputs_under};
        assert!(crate::mining::max_utxo_inputs(DEFAULT_MAX_TX_BYTES) > LIBRARY_SHIELD_INPUTS);
        assert_eq!(transparent_merge_fit(DEFAULT_MAX_TX_BYTES), LIBRARY_SHIELD_INPUTS);
        assert_eq!(transparent_merge_fit(0), LIBRARY_SHIELD_INPUTS);
        // Under a lower size limit the transaction's size binds first.
        let n = transparent_merge_fit(100_000);
        assert_eq!(n, crate::mining::max_utxo_inputs(100_000));
        assert!(n <= shield_inputs_under(100_000));
    }

    /// ZIP 219 on Mainnet: a Sapling-only recipient can be paid into the last
    /// block before NU8, not into NU8's first; an unknown height leaves the
    /// decision to the builder, and other recipients are never affected.
    #[test]
    fn sapling_recipients_are_refused_from_the_first_nu8_block() {
        let network = crate::net::Network::MainNetwork;
        let mnemonic = bip0039::Mnemonic::<bip0039::English>::from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let usk =
            zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, &mnemonic.to_seed(""), zip32::AccountId::ZERO)
                .unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let (_, pa) = ufvk.sapling().unwrap().default_address();
        let zs = zcash_keys::address::Address::Sapling(Box::new(pa)).encode(&network);
        let (ua, _) = ufvk.default_address(zcash_keys::keys::UnifiedAddressRequest::SHIELDED).unwrap();
        let ua = ua.encode(&network);
        let nu8 = crate::net::MAIN_NU8_HEIGHT;

        assert!(refuse_sapling_after_nu8(network, Some(nu8 - 1), [zs.as_str()]).is_ok());
        let e = refuse_sapling_after_nu8(network, Some(nu8), [ua.as_str(), zs.as_str()]).unwrap_err();
        assert_eq!(e.code, code::INVALID_PARAMETER);
        assert!(e.message.contains("ZIP 219") && e.message.contains(&zs), "{}", e.message);
        assert!(refuse_sapling_after_nu8(network, Some(nu8 + 1_000), [ua.as_str()]).is_ok());
        assert!(refuse_sapling_after_nu8(network, None, [zs.as_str()]).is_ok());
    }

    use crate::store::{FINALITY_MARGIN, Store};

    /// A Bonsai address as z_sendmany's source is refused (it used to count
    /// as "an address of this wallet" and spend shielded notes instead).
    #[test]
    fn a_bonsai_source_address_is_refused() {
        use crate::difftest::NET;
        let v: serde_json::Value = serde_json::from_str(include_str!("../testdata/pq_receiver_vectors.json")).unwrap();
        let pq = v["probe"]["test"].as_str().unwrap();
        assert!(is_pq_only(NET, pq));
        let e = refuse_pq_source(NET, pq).unwrap_err();
        assert!(e.message.contains("zipherd_pqsend"), "{}", e.message);
        for ok in ["ANY_ORCHARD", "ANY_TADDR", "tmNAYYsWFyzHMBTbWzhyd6PBzK93ERWDzk4"] {
            assert!(refuse_pq_source(NET, ok).is_ok(), "{ok}");
        }
        // Nor as the target of z_shieldcoinbase (the coins would go to the
        // shielded pool, not to it).
        let e = refuse_pq_target(NET, pq).unwrap_err();
        assert!(e.message.contains("ANY_ORCHARD"), "{}", e.message);
        assert!(refuse_pq_target(NET, "ANY_ORCHARD").is_ok());
    }

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("z.sqlite")).unwrap();
        (dir, s)
    }

    /// O (key k) found invalid, R built to replace it.
    fn replaced(s: &mut Store) {
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "O", b"r1", 100).unwrap();
        s.mark_committed("O").unwrap();
        s.mark_invalid("O", "unknown Ironwood anchor").unwrap();
        s.record_send(Some("k"), "R", b"r2", 120, Some("O"), None).unwrap();
        s.mark_committed("R").unwrap();
    }

    fn report(s: &Store, id: &str, tip: u32) -> Value {
        send_report(s, id, Some(tip)).unwrap().unwrap()
    }

    /// (a) The original was mined after all; its replacement expired. By key
    /// the payment is paid (with the original), never "not paid".
    #[test]
    fn sendstatus_by_key_is_the_payments_outcome() {
        let (_d, mut s) = store();
        replaced(&mut s);
        s.observe("O", Some(95), 96).unwrap();
        let late = 120 + FINALITY_MARGIN + 1;
        s.observe("R", None, late).unwrap();
        let r = report(&s, "k", late);
        assert_eq!((r["outcome"].as_str(), r["txid"].as_str()), (Some("final_paid"), Some("O")));
        // R's own outcome is final (not paid) because the payment is final
        // (paid by O): never "unresolved" forever.
        let r = report(&s, "R", late);
        assert_eq!((r["state"].as_str(), r["outcome"].as_str()), (Some("expired"), Some("final_not_paid")), "{r}");
        assert_eq!((r["key_outcome"].as_str(), r["paid_txid"].as_str()), (Some("final_paid"), Some("O")));
    }

    /// (b) The replacement paid; the original expired. By txid the original
    /// is "replaced" and the key's outcome is shown; by key, paid.
    #[test]
    fn an_expired_original_reads_replaced_not_unpaid() {
        let (_d, mut s) = store();
        replaced(&mut s);
        s.observe("R", Some(105), 106).unwrap();
        let t = 105 + FINALITY_MARGIN + 1;
        s.observe("O", None, t).unwrap();
        let r = report(&s, "O", t);
        assert_eq!(
            (r["outcome"].as_str(), r["replaced_by"].as_str(), r["key_outcome"].as_str()),
            (Some("replaced"), Some("R"), Some("final_paid"))
        );
        assert_eq!(report(&s, "k", t)["outcome"], "final_paid");
    }

    /// (c) An abandoned replacement while the original is live: unresolved.
    #[test]
    fn an_abandoned_replacement_leaves_the_payment_unresolved() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "O", b"r1", 100).unwrap();
        s.mark_committed("O").unwrap();
        s.mark_invalid("O", "unknown Ironwood anchor").unwrap();
        s.record_send(Some("k"), "R", b"r2", 120, Some("O"), None).unwrap();
        s.abandon("R").unwrap();
        assert_eq!(report(&s, "R", 50)["outcome"], "unresolved", "never safe to retry while O is live");
        assert_eq!(report(&s, "k", 50)["outcome"], "unresolved");
        let late = 100 + FINALITY_MARGIN + 1;
        s.observe("O", None, late).unwrap();
        assert_eq!(report(&s, "k", late)["outcome"], "final_not_paid");
    }

    /// One rejection, a node that cannot tell, or a send not committed yet:
    /// never invalid, so its inputs are never released.
    #[test]
    fn a_send_is_invalid_only_after_repeated_rejections_from_a_node_that_knows() {
        let (_d, mut s) = store();
        s.record_prepared(None, "tx", b"r", 100).unwrap();
        let reason = "unknown Ironwood anchor";
        assert!(!invalidate_step(&s, "tx", reason, 2, Liveness::Dead).unwrap(), "prepared: the mark fails");
        s.mark_committed("tx").unwrap();
        assert!(!invalidate_step(&s, "tx", reason, 1, Liveness::Dead).unwrap(), "one pass");
        assert!(!invalidate_step(&s, "tx", reason, 2, Liveness::Unknown).unwrap(), "lagging node");
        assert!(!invalidate_step(&s, "tx", reason, 2, Liveness::Alive).unwrap(), "anchor block still there");
        assert_eq!(s.status("tx").unwrap().unwrap().state, "pending");
        assert!(invalidate_step(&s, "tx", reason, 2, Liveness::Dead).unwrap());
        assert_eq!(s.status("tx").unwrap().unwrap().state, "invalid");
    }

    /// A fake node: tip, mempool, getrawtransaction's answer and the hash of
    /// every block of its best chain.
    async fn node(tip: u32, mempool: Vec<String>, rawtx: Value, hash: String) -> String {
        use axum::{Json, Router, routing::post};
        let app = Router::new().route(
            "/",
            post(move |Json(v): Json<Value>| {
                let (mempool, rawtx, hash) = (mempool.clone(), rawtx.clone(), hash.clone());
                async move {
                    let id = v["id"].clone();
                    let mut reply = match v["method"].as_str().unwrap_or_default() {
                        "getblockchaininfo" => json!({"result":{"blocks":tip}}),
                        "getrawmempool" => json!({"result":mempool}),
                        "getrawtransaction" => rawtx,
                        "getblockhash" => json!({"result":hash}),
                        _ => json!({"error":{"code":-32601,"message":"no"}}),
                    };
                    reply["jsonrpc"] = json!("2.0");
                    reply["id"] = id;
                    Json(reply)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/")
    }

    #[tokio::test]
    async fn a_lagging_or_unsure_node_never_declares_a_send_dead() {
        let txid = "11".repeat(32);
        let (ours, gone) = ("aa".repeat(32), "bb".repeat(32));
        let not_found = json!({"error":{"code":-5,"message":"Transaction not found in mempool or best chain"}});
        let zebra = json!({"error":{"code":-5,"message":"No such mempool or main chain transaction"}});
        let ask = |url: String, anchor: Option<(u32, String)>, mempool: Option<HashSet<[u8; 32]>>| {
            let txid = txid.clone();
            async move {
                let c = crate::node_rpc::NodeClient::new(&url, None, crate::net::Network::TestNetwork).unwrap();
                node_liveness(&c, 100, anchor, &txid, mempool.as_ref()).await
            }
        };
        let anchored = Some((90, ours.clone()));
        use std::collections::HashSet;

        // Behind our tip: its "unknown anchor" means nothing.
        let u = node(99, vec![], not_found.clone(), gone.clone()).await;
        assert_eq!(ask(u, anchored.clone(), None).await.unwrap(), Liveness::Unknown);
        // Holds it, or our anchor block is still on its chain.
        let u = node(100, vec![txid.clone()], not_found.clone(), gone.clone()).await;
        assert_eq!(ask(u, anchored.clone(), None).await.unwrap(), Liveness::Alive);
        let u = node(100, vec![], not_found.clone(), ours.clone()).await;
        assert_eq!(ask(u, anchored.clone(), None).await.unwrap(), Liveness::Alive);
        // The mempool fetched once per pass is used as given.
        let u = node(100, vec![], not_found.clone(), gone.clone()).await;
        let id = zcash_protocol::TxId::from_hex(&txid).unwrap();
        let pass: HashSet<[u8; 32]> = [*id.as_ref()].into();
        assert_eq!(ask(u, anchored.clone(), Some(pass)).await.unwrap(), Liveness::Alive);
        // Any other getrawtransaction error is not "absent".
        let u = node(100, vec![], json!({"error":{"code":-5,"message":"Invalid parameter"}}), gone.clone()).await;
        assert!(ask(u, anchored.clone(), None).await.is_err());
        // No recorded anchor: cannot tell.
        let u = node(100, vec![], not_found.clone(), gone.clone()).await;
        assert_eq!(ask(u, None, None).await.unwrap(), Liveness::Unknown);
        // Caught up, does not hold it (Zakura or Zebra wording), anchor block gone.
        for nf in [not_found.clone(), zebra] {
            let u = node(100, vec![], nf, gone.clone()).await;
            assert_eq!(ask(u, anchored.clone(), None).await.unwrap(), Liveness::Dead);
        }
        // Found only in a side-chain block: not on the best chain.
        let side = json!({"result":{"hex":"00","blockhash":"cc".repeat(32),"height":95,"confirmations":0}});
        let u = node(100, vec![], side, gone.clone()).await;
        assert_eq!(ask(u, anchored.clone(), None).await.unwrap(), Liveness::Dead);
        // Mined in a best-chain block: alive.
        let best = json!({"result":{"hex":"00","blockhash":gone.clone(),"height":95,"confirmations":6}});
        let u = node(100, vec![], best, gone.clone()).await;
        assert_eq!(ask(u, anchored.clone(), None).await.unwrap(), Liveness::Alive);
        // A block reference that does not say where: an error, never dead.
        let unclear = json!({"result":{"hex":"00","blockhash":"cc".repeat(32),"confirmations":0}});
        let u = node(100, vec![], unclear, gone.clone()).await;
        assert!(ask(u, anchored, None).await.is_err());
    }

    fn pay(zats: u64) -> Work {
        Work::Pay {
            recipients: vec![Recipient {
                address: "x".into(),
                amount: zcash_protocol::value::Zatoshis::from_u64(zats).unwrap(),
                memo: None,
            }],
            minconf: None,
            source: send::Source::Shielded,
        }
    }

    /// Payout, consolidation and sweep sends record their anchor like any
    /// send; an invalid payout transaction is rebuilt under its key, and its
    /// retry is the same request whatever fee cap the batch computes then.
    #[test]
    fn payout_sends_are_anchored_and_rebuildable() {
        let to = "utest1ql5ajapd9hj4y3hp3tp2m4r353a7d2nz76ju5rrk879f7ryxekqjlu7x8r3k368ls3jq5wvwmd4xnyh8h5jaekhv447uf92h6ur2r0m5";
        let net = crate::net::Network::TestNetwork;
        let recipients = vec![Recipient {
            address: to.into(),
            amount: zcash_protocol::value::Zatoshis::from_u64(5_000).unwrap(),
            memo: None,
        }];
        let payout = |cap| Work::Payout { recipients: recipients.clone(), max_fee_zat: cap };
        assert_eq!(
            payout(Some(20_000)).canonical_hash("zipherd_payout"),
            payout(Some(9_000)).canonical_hash("zipherd_payout")
        );
        let job = payout(None).into_job(net).unwrap();
        assert_eq!(anchor_depth(&job), Some(3));
        assert!(rebuildable(&job));
        let notes = Work::SpendNotes {
            notes: vec![crate::lean_db::LeanNoteRef { pool: 2, position: 7 }],
            to: to.into(),
            max_fee_zat: Some(10_000),
        }
        .into_job(net)
        .unwrap();
        assert_eq!(anchor_depth(&notes), Some(3));
        assert!(!rebuildable(&notes), "consolidation and sweeps have no key; their inputs are released");
    }

    #[test]
    fn request_hash_is_semantic() {
        let a = pay(100_000_000).canonical_hash("sendtoaddress");
        assert_eq!(a, pay(100_000_000).canonical_hash("sendtoaddress"));
        assert_ne!(a, pay(200_000_000).canonical_hash("sendtoaddress"));
        assert_ne!(a, pay(100_000_000).canonical_hash("sendmany"));
        // Same payment, amount written differently, is the same request.
        let one = crate::amount::parse_zec(&serde_json::from_str("1").unwrap()).unwrap();
        let one_dot = crate::amount::parse_zec(&serde_json::from_str("1.00").unwrap()).unwrap();
        let one_str = crate::amount::parse_zec(&json!("1")).unwrap();
        assert_eq!(one, one_dot);
        assert_eq!(one, one_str);
    }

    const UA: &str = "utest1ql5ajapd9hj4y3hp3tp2m4r353a7d2nz76ju5rrk879f7ryxekqjlu7x8r3k368ls3jq5wvwmd4xnyh8h5jaekhv447uf92h6ur2r0m5";
    const TADDR: &str = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";
    const T: crate::net::Network = crate::net::Network::TestNetwork;

    fn num(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn code_of<T: std::fmt::Debug>(r: Result<T, RpcError>) -> i64 {
        r.unwrap_err().code
    }

    /// zecd's `sendtoaddress` memo (argument 11) reaches the recipient; it
    /// used to be dropped, so an exchange deposit went out without its memo.
    #[test]
    fn sendtoaddress_memo_reaches_the_recipient() {
        let args = |memo: Value| {
            let mut p = vec![json!(UA), json!(1), json!(""), json!(""), json!(false)];
            p.extend(std::iter::repeat_n(Value::Null, 6));
            p.push(memo);
            p
        };
        let (r, verbose) = sendtoaddress_args(T, &args(json!("68656c6c6f"))).unwrap();
        assert_eq!(r.memo.as_deref(), Some(&b"hello"[..]));
        assert_eq!(r.amount.into_u64(), 100_000_000);
        assert!(!verbose);
        // It is part of the request's identity: a retry with another memo is another payment.
        let work = |r: Recipient| Work::Pay { recipients: vec![r], minconf: None, source: send::Source::Shielded };
        let (plain, _) = sendtoaddress_args(T, &[json!(UA), json!(1)]).unwrap();
        assert!(plain.memo.is_none());
        assert_ne!(work(r).canonical_hash("sendtoaddress"), work(plain).canonical_hash("sendtoaddress"));
        // Empty and null are no memo; 512 bytes is the most.
        assert!(sendtoaddress_args(T, &args(json!(""))).unwrap().0.memo.is_none());
        assert!(sendtoaddress_args(T, &args(Value::Null)).unwrap().0.memo.is_none());
        assert_eq!(sendtoaddress_args(T, &args(json!("ab".repeat(512)))).unwrap().0.memo.unwrap().len(), 512);
        assert_eq!(code_of(sendtoaddress_args(T, &args(json!("ab".repeat(513))))), code::INVALID_PARAMETER);
        assert_eq!(code_of(sendtoaddress_args(T, &args(json!("zz")))), code::INVALID_PARAMETER);
        assert_eq!(code_of(sendtoaddress_args(T, &args(json!(42)))), code::TYPE_ERROR);
        // Only a shielded recipient can read a memo.
        let mut to_t = args(json!("00"));
        to_t[0] = json!(TADDR);
        let e = sendtoaddress_args(T, &to_t).unwrap_err();
        assert_eq!(e.code, code::INVALID_PARAMETER);
        assert!(e.message.contains("memo"), "{}", e.message);
    }

    /// `verbose` (sendtoaddress 10, sendmany 9) returns `{"txid","fee_reason"}`.
    #[test]
    fn verbose_sends_answer_like_zecd() {
        let mut p = vec![json!(UA), json!(1)];
        p.extend(std::iter::repeat_n(Value::Null, 8));
        p.push(json!(true));
        assert!(sendtoaddress_args(T, &p).unwrap().1);
        p[10] = json!("yes");
        assert_eq!(code_of(sendtoaddress_args(T, &p)), code::TYPE_ERROR);
        let mut m = vec![json!(""), json!({ UA: 1 })];
        m.extend(std::iter::repeat_n(Value::Null, 7));
        m.push(json!(true));
        assert!(sendmany_args(T, &m).unwrap().2);
        m[9] = json!(1);
        assert_eq!(code_of(sendmany_args(T, &m)), code::TYPE_ERROR);
        assert!(!sendmany_args(T, &[json!(""), json!({ UA: 1 })]).unwrap().2);

        assert_eq!(send_result("ab".into(), false), json!("ab"));
        assert_eq!(send_result("ab".into(), true), json!({"txid": "ab", "fee_reason": "ZIP 317"}));
    }

    /// zcashd's `fee` argument: a non-negative number is accepted and the
    /// ZIP 317 fee paid; Bitcoin Core's `fee_rate` stays refused.
    #[test]
    fn explicit_fees_are_accepted_and_ignored() {
        for ok in [None, Some(Value::Null), Some(num("0")), Some(num("0.0001")), Some(num("1e-4")), Some(num("10"))] {
            assert!(requested_fee("z_sendmany", ok.as_ref()).is_ok(), "{ok:?}");
        }
        for bad in [json!("0.0001"), num("-0.0001"), num("0.000000001"), json!(true), num("21000001")] {
            assert_eq!(code_of(requested_fee("z_sendmany", Some(&bad))), code::TYPE_ERROR, "{bad}");
        }

        for ok in [None, Some(Value::Null), Some(json!(false))] {
            assert!(no_fee_rate(ok.as_ref()).is_ok(), "{ok:?}");
        }
        assert_eq!(code_of(no_fee_rate(Some(&num("0.0001")))), code::INVALID_PARAMETER);
        let mut st = vec![json!(UA), json!(1)];
        st.extend(std::iter::repeat_n(Value::Null, 7));
        st.push(num("0.0001"));
        assert_eq!(code_of(sendtoaddress_args(T, &st)), code::INVALID_PARAMETER);
    }

    /// zcashd's default policy name is accepted, with its default meaning.
    #[test]
    fn legacy_compat_is_full_privacy() {
        assert_eq!(Privacy::parse(Some(&json!("LegacyCompat"))).unwrap(), Privacy::FullPrivacy);
        assert_eq!(Privacy::parse(None).unwrap(), Privacy::FullPrivacy);
        // As FullPrivacy: a transparent recipient still needs a revealing policy.
        let legacy = Privacy::parse(Some(&json!("LegacyCompat"))).unwrap();
        assert!(legacy.check(false, 0, 1).is_ok());
        assert_eq!(legacy.check(false, 1, 1).unwrap_err().code, code::INVALID_PARAMETER);
        assert_eq!(code_of(Privacy::parse(Some(&json!("Legacy")))), code::INVALID_PARAMETER);
    }

    /// `z_sendmany`'s amounts, checked as zcashd checks them.
    #[test]
    fn z_sendmany_recipients_follow_zcashd() {
        let r = |v: Value| z_sendmany_recipients(T, v.as_array().unwrap());
        // A zero-value output to a shielded address, with or without a memo.
        let ok = r(json!([{"address": UA, "amount": 0, "memo": "00"}])).unwrap();
        assert_eq!(ok[0].amount, zcash_protocol::value::Zatoshis::ZERO);
        assert!(r(json!([{"address": UA, "amount": 0.0}])).is_ok());
        let e = r(json!([{"address": TADDR, "amount": 0}])).unwrap_err();
        assert_eq!(e.code, code::INVALID_PARAMETER);
        assert!(e.message.contains("zero-value"), "{}", e.message);
        // Unknown keys and duplicates are refused.
        let e = r(json!([{"address": UA, "amount": 1, "amout": 2}])).unwrap_err();
        assert_eq!((e.code, e.message.as_str()), (code::INVALID_PARAMETER, "Invalid parameter, unknown key: amout"));
        let e = r(json!([{"address": UA, "amount": 1}, {"address": UA, "amount": 2}])).unwrap_err();
        assert_eq!(e.code, code::INVALID_PARAMETER);
        assert!(e.message.contains("duplicated recipient address"), "{}", e.message);
        assert_eq!(
            code_of(r(json!([{"address": TADDR, "amount": 1}, {"address": TADDR, "amount": 1}]))),
            code::INVALID_PARAMETER
        );
        // Amounts: at most 8 decimals, never negative; an empty array is refused.
        assert_eq!(code_of(r(json!([{"address": UA, "amount": num("0.123456789")}]))), code::TYPE_ERROR);
        assert_eq!(code_of(r(json!([{"address": UA, "amount": -1}]))), code::TYPE_ERROR);
        assert_eq!(code_of(r(json!([]))), code::INVALID_PARAMETER);
        // Memo: hex, at most 512 bytes, only to a shielded recipient.
        assert_eq!(code_of(r(json!([{"address": UA, "amount": 1, "memo": "xyz"}]))), code::INVALID_PARAMETER);
        assert_eq!(
            code_of(r(json!([{"address": UA, "amount": 1, "memo": "00".repeat(513)}]))),
            code::INVALID_PARAMETER
        );
        assert_eq!(code_of(r(json!([{"address": TADDR, "amount": 1, "memo": "00"}]))), code::INVALID_PARAMETER);
        assert!(r(json!([{"address": TADDR, "amount": 1, "memo": ""}])).unwrap()[0].memo.is_none());
        assert!(r(json!([{"address": UA, "amount": 1}, {"address": TADDR, "amount": 1}])).is_ok());
    }

    /// `sendmany` keeps refusing a zero amount, as Bitcoin Core does.
    #[test]
    fn sendmany_refuses_zero() {
        assert_eq!(code_of(sendmany_args(T, &[json!(""), json!({ UA: 0 })])), code::TYPE_ERROR);
        assert!(sendmany_args(T, &[json!(""), json!({ UA: 1, TADDR: 1 })]).is_ok());
    }

    /// `minconf` 0 is a placeholder for the default depths, never unconfirmed funds.
    #[test]
    fn minconf_zero_means_the_default_depths() {
        assert_eq!(spend_minconf(Some(&json!(0))).unwrap(), None);
        assert_eq!(spend_minconf(None).unwrap(), None);
        assert_eq!(spend_minconf(Some(&Value::Null)).unwrap(), None);
        assert_eq!(spend_minconf(Some(&json!(1))).unwrap(), Some(1));
        assert_eq!(spend_minconf(Some(&json!(12))).unwrap(), Some(12));
        assert_eq!(code_of(spend_minconf(Some(&json!(-1)))), code::TYPE_ERROR);
        // It builds a job with the default policy, where 0 used to be refused.
        let pay = |minconf| Work::Pay {
            recipients: vec![Recipient {
                address: UA.into(),
                amount: zcash_protocol::value::Zatoshis::const_from_u64(1),
                memo: None,
            }],
            minconf,
            source: send::Source::Shielded,
        };
        assert!(pay(Some(0)).into_job(T).is_err(), "the job itself still refuses 0");
        assert!(pay(spend_minconf(Some(&json!(0))).unwrap()).into_job(T).is_ok());
        let (_, minconf, _) = sendmany_args(T, &[json!(""), json!({ UA: 1 }), json!(0)]).unwrap();
        assert_eq!(minconf, None);
    }

    #[test]
    fn opids_look_like_zcashd() {
        let id = new_opid();
        assert!(id.starts_with("opid-"));
        assert_eq!(id.len(), 5 + 36);
        assert_ne!(id, new_opid());
    }
}
