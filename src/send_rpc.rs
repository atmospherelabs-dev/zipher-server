//! Spending RPCs: `walletpassphrase`, `walletlock`, `sendtoaddress`,
//! `sendmany`, `z_sendmany` and the `z_*operation*` family.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::amount::parse_zec;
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
    state.keystore.unlock(&state.config, pass.to_string(), Duration::from_secs(timeout)).await.map_err(
        |e| match e {
            UnlockError::WrongPassphrase => RpcError::new(code::PASSPHRASE_INCORRECT, e.to_string()),
            UnlockError::Other(m) => RpcError::new(code::WALLET_ERROR, m),
        },
    )?;
    Ok(Value::Null)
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
    Ok(Value::Null)
}

fn no_fee_override(v: Option<&Value>) -> Result<(), RpcError> {
    match v {
        None | Some(Value::Null) => Ok(()),
        _ => Err(param_err("Fees follow ZIP 317 and cannot be set")),
    }
}

/// `sendtoaddress "address" amount ( "comment" "comment_to" subtractfeefromamount replaceable conf_target "estimate_mode" avoid_reuse fee_rate verbose )`
pub async fn sendtoaddress(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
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
    no_fee_override(params.get(9))?;
    let recipients = vec![Recipient { address: address.to_string(), amount, memo: None }];
    let txid = execute(
        state,
        ctx,
        "sendtoaddress",
        params,
        Work::Pay { recipients, minconf: None, source: send::Source::Shielded },
    )
    .await?;
    Ok(json!(txid))
}

/// `sendmany "" {"address":amount,...} ( minconf "comment" ["address",...] replaceable conf_target "estimate_mode" fee_rate verbose )`
pub async fn sendmany(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    match params.first() {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) if s.is_empty() || s == "*" => {}
        _ => return Err(param_err("Dummy value must be set to \"\"")),
    }
    let Some(Value::Object(amounts)) = params.get(1) else {
        return Err(RpcError::new(code::TYPE_ERROR, "amounts must be an object of address: amount"));
    };
    let minconf = opt_minconf(params.get(2))?;
    match params.get(4) {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) if a.is_empty() => {}
        Some(Value::Array(_)) => return Err(param_err("subtractfeefrom is not supported yet")),
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "subtractfeefrom must be an array of addresses")),
    }
    no_fee_override(params.get(8))?;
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
    let txid =
        execute(state, ctx, "sendmany", params, Work::Pay { recipients, minconf, source: send::Source::Shielded })
            .await?;
    Ok(json!(txid))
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
                "FullPrivacy" => Self::FullPrivacy,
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

    fn allows_revealed_senders(self) -> bool {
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

/// Parse a `fromaddress`: `ANY_ORCHARD` or a wallet shielded/unified address
/// spends shielded notes; `ANY_TADDR` or a wallet t-address spends
/// transparent UTXOs.
pub(crate) async fn parse_source(state: &Arc<AppState>, from: &str) -> Result<send::Source, RpcError> {
    match from {
        "ANY_ORCHARD" | "ANY_IRONWOOD" | "ANY_ZADDR" => return Ok(send::Source::Shielded),
        "ANY_TADDR" => return Ok(send::Source::Transparent(None)),
        _ => {}
    }
    let network = state.config.chain.network();
    if let Some(zcash_keys::address::Address::Transparent(t)) = zcash_keys::address::Address::decode(&network, from) {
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
            "fromaddress must be ANY_ORCHARD, ANY_TADDR or an address of this wallet",
        ))
    }
}

/// Whether paying `address` creates a Sapling output: a Sapling address, or a
/// Unified Address whose only shielded receiver is Sapling.
pub(crate) fn needs_sapling(network: zcash_protocol::consensus::Network, address: &str) -> bool {
    use zcash_keys::address::Address;
    match Address::decode(&network, address) {
        Some(Address::Sapling(_)) => true,
        Some(Address::Unified(ua)) => ua.orchard().is_none() && ua.sapling().is_some(),
        _ => false,
    }
}

pub(crate) fn is_transparent(network: zcash_protocol::consensus::Network, address: &str) -> bool {
    zcash_keys::address::Address::decode(&network, address).is_some_and(|a| {
        matches!(a, zcash_keys::address::Address::Transparent(_) | zcash_keys::address::Address::Tex(_))
    })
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
    let minconf = opt_minconf(params.get(2))?;
    no_fee_override(params.get(3))?;
    let policy = Privacy::parse(params.get(4))?;
    let network = state.config.chain.network();
    let mut recipients = Vec::with_capacity(entries.len());
    for e in entries {
        let obj = e.as_object().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "each amount must be an object"))?;
        let address = obj.get("address").and_then(Value::as_str).ok_or_else(|| param_err("missing address"))?;
        let amount =
            parse_zec(obj.get("amount").unwrap_or(&Value::Null)).map_err(|m| RpcError::new(code::TYPE_ERROR, m))?;
        let memo = match obj.get("memo") {
            None | Some(Value::Null) => None,
            Some(Value::String(h)) => Some(hex::decode(h).map_err(|_| param_err("memo must be hexadecimal"))?),
            Some(_) => return Err(param_err("memo must be a hex string")),
        };
        recipients.push(Recipient { address: address.to_string(), amount, memo });
    }
    let transparent = recipients.iter().filter(|r| is_transparent(network, &r.address)).count();
    policy.check(source != send::Source::Shielded, transparent, recipients.len())?;
    if source == send::Source::Shielded {
        policy.check_sapling(recipients.iter().filter(|r| needs_sapling(network, &r.address)).count())?;
    }
    // Validate fully before queueing, as zcashd does.
    Work::Pay { recipients: recipients.clone(), minconf, source: source.clone() }.into_job(network)?;

    let opid = spawn_operation(state, ctx, "z_sendmany", params, Work::Pay { recipients, minconf, source }).await;
    Ok(json!(opid))
}

/// `z_mergetoaddress ["fromaddress",..] "toaddress" ( fee transparent_limit shielded_limit "memo" "privacyPolicy" )`
/// → `{"opid": ..}` plus zcashd's merge counters where they are known.
///
/// Shielded sources (`ANY_ORCHARD`, `ANY_IRONWOOD`, `ANY_ZADDR` or this
/// wallet's addresses) send everything spendable, less the fee, to any
/// address. Transparent sources (`ANY_TADDR` or this wallet's t-addresses)
/// merge non-coinbase UTXOs into this wallet's shielded pool. Mixing both kinds
/// in one call is refused; the limits are not applied (everything spendable is
/// merged).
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
    no_fee_override(params.get(2))?;
    let memo = match params.get(5) {
        None | Some(Value::Null) => None,
        Some(Value::String(h)) if h.is_empty() => None,
        Some(Value::String(h)) => Some(hex::decode(h).map_err(|_| param_err("memo must be hexadecimal"))?),
        Some(_) => return Err(param_err("memo must be a hex string")),
    };
    let policy = Privacy::parse(params.get(6))?;
    let network = state.config.chain.network();
    if zcash_keys::address::Address::decode(&network, &to).is_none() {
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
            "ANY_ORCHARD" => add(&mut pools, ShieldedPool::Orchard),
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
    if matches!(zcash_keys::address::Address::decode(&network, &to), Some(zcash_keys::address::Address::Tex(_))) {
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
        let opid = spawn_operation(
            state,
            ctx,
            "z_mergetoaddress",
            params,
            Work::Shield { from: taddrs, filter: CoinbaseFilter::NonCoinbaseOnly },
        )
        .await;
        return Ok(json!({ "opid": opid }));
    }

    policy.check(false, usize::from(to_transparent), 1)?;
    policy.check_sapling(usize::from(needs_sapling(network, &to)))?;
    if to_transparent && memo.is_some() {
        return Err(param_err("A memo cannot be sent to a transparent address"));
    }
    let opid =
        spawn_operation(state, ctx, "z_mergetoaddress", params, Work::Merge { to, pools, memo, minconf: None }).await;
    Ok(json!({ "opid": opid }))
}

pub async fn owns_address(state: &Arc<AppState>, address: &str) -> Result<bool, RpcError> {
    let network = state.config.chain.network();
    if zcash_keys::address::Address::decode(&network, address).is_none() {
        return Ok(false);
    }
    let address = address.to_string();
    crate::rpc::with_w(state, move |w| Ok(w.handed_out_addresses()?.contains(&address))).await
}

/// What a spending RPC asks for, validated into a [`send::Job`] before anything is claimed.
pub enum Work {
    Pay {
        recipients: Vec<Recipient>,
        minconf: Option<u32>,
        source: send::Source,
    },
    /// Everything spendable in `pools`, to one address (`z_mergetoaddress`).
    Merge {
        to: String,
        pools: Vec<zcash_protocol::ShieldedPool>,
        memo: Option<Vec<u8>>,
        minconf: Option<u32>,
    },
    Shield {
        from: Option<Vec<TransparentAddress>>,
        filter: CoinbaseFilter,
    },
    /// A PCZT this wallet created, signed elsewhere (`sendpczt`): the wallet's
    /// copy with the signatures combined in.
    Presigned {
        txid: String,
        pczt: Box<pczt::Pczt>,
    },
}

impl Work {
    /// Identity of the request for idempotency: what it pays, not how the JSON
    /// was written (`1`, `1.0` and `"1"` are the same amount).
    pub fn canonical_hash(&self, method: &str) -> String {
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
            Work::Merge { to, pools, memo, minconf } => {
                h.update(
                    format!(
                        "merge|{minconf:?}|{to}|{pools:?}|{}",
                        memo.as_deref().map(hex::encode).unwrap_or_default()
                    )
                    .as_bytes(),
                );
            }
            Work::Shield { from, filter } => {
                let mut addrs: Vec<String> =
                    from.iter().flatten().map(|a| hex::encode(crate::wallet::script_bytes(a))).collect();
                addrs.sort();
                h.update(format!("shield|{filter:?}|{}", addrs.join(";")).as_bytes());
            }
            // The transaction itself identifies the request.
            Work::Presigned { txid, .. } => h.update(format!("pczt|{txid}").as_bytes()),
        }
        hex::encode(h.finalize())
    }

    pub(crate) fn into_job(self, network: zcash_protocol::consensus::Network) -> Result<send::Job, RpcError> {
        Ok(match self {
            Work::Pay { recipients, minconf, source } => {
                let policy = wallet::confirmations_policy(minconf).map_err(|e| param_err(e.to_string()))?;
                let tex =
                    recipients.iter().find_map(|r| match zcash_keys::address::Address::decode(&network, &r.address) {
                        Some(zcash_keys::address::Address::Tex(h)) => Some(h),
                        _ => None,
                    });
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
            Work::Merge { to, pools, memo, minconf } => send::Job::SendMax {
                to: zcash_keys::address::Address::decode(&network, &to)
                    .ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "Invalid toaddress"))?,
                pools,
                memo: memo
                    .map(|m| zcash_protocol::memo::MemoBytes::from_bytes(&m))
                    .transpose()
                    .map_err(|_| param_err("memo is longer than 512 bytes"))?,
                policy: wallet::confirmations_policy(minconf).map_err(|e| param_err(e.to_string()))?,
            },
            // Shield anything above dust; the fee is paid from the shielded value.
            Work::Shield { from, filter } => {
                send::Job::Shield { from, filter, threshold: zcash_protocol::value::Zatoshis::const_from_u64(10_000) }
            }
            Work::Presigned { pczt, .. } => send::Job::Presigned(pczt),
        })
    }
}

/// A built and committed send: txid, raw bytes, expiry height, stage timings
/// (ms) and the TEX hop sent before it (txid, raw bytes).
type Built = (String, Vec<u8>, u32, [f64; 4], Option<(String, Vec<u8>)>);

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
    // A transaction signed elsewhere or paying through a TEX hop is not rebuilt.
    let replaceable = matches!(job, send::Job::Pay { .. } | send::Job::SendMax { .. } | send::Job::Shield { .. });
    if let Some(old) = &replacing
        && !replaceable
    {
        tracing::warn!("{method}: invalid send {old} cannot be rebuilt here; it stays unresolved until it expires");
        return Ok(old.clone());
    }
    // The first broadcast found the transaction invalid (its anchor was reorged
    // away): build one replacement and send that instead.
    let mut auto_replaced = false;
    loop {
        let attempt = build_and_broadcast(state, key.clone(), method, job.clone(), replacing.clone()).await;
        let (txid, outcome) = match (attempt, &replacing) {
            (Ok(sent), _) => sent,
            (Err(e), None) => {
                if let Some(k) = &key
                    && let Ok(s) = state.store.lock()
                {
                    let _ = s.release_key(k);
                }
                return Err(e);
            }
            // The invalid send stays this key's transaction (and the caller's
            // answer): never an error that could invite a retry with a new key.
            (Err(e), Some(old)) => {
                tracing::warn!("{method}: could not replace invalid send {old}: {}", e.message);
                return Ok(old.clone());
            }
        };
        // The transaction is committed and will be rebroadcast until mined or expired,
        // so the caller always gets its txid (Bitcoin Core does the same). Returning an
        // error here would invite a retry that pays twice.
        match outcome {
            BroadcastOutcome::Accepted => {
                let _ = state.store.lock().map_err(poisoned)?.record_broadcast(&txid, true, None, None);
            }
            BroadcastOutcome::Unreachable(e) => {
                tracing::warn!("broadcast of {txid} failed ({e}); it will be retried");
                let _ = state.store.lock().map_err(poisoned)?.record_broadcast(&txid, false, None, Some(&e));
            }
            BroadcastOutcome::Rejected(reason) => {
                tracing::warn!("broadcast of {txid} rejected ({reason}); rebroadcasting until mined or expired");
                let _ = state.store.lock().map_err(poisoned)?.record_broadcast(&txid, false, Some(&reason), None);
                if replaceable
                    && !auto_replaced
                    && invalidate_if_dead(&state.config, &state.backend, &state.store, &txid, &reason)
                        .await
                        .unwrap_or_else(|e| {
                            tracing::warn!("could not check whether {txid} is invalid: {e:#}");
                            false
                        })
                {
                    auto_replaced = true;
                    replacing = Some(txid);
                    continue;
                }
            }
        }
        return Ok(txid);
    }
}

/// Act on a rejection that says the transaction's anchor is unknown to the
/// node (its block was reorged away): if the node holds it neither in its
/// mempool nor in its chain, mark the send `invalid` and release its inputs.
/// Only the node store can release them; with the SDK store, or behind
/// lightwalletd (whose mempool cannot be checked), the send is left as it was.
/// Returns whether the send is now invalid.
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
    let crate::chain::Backend::Node(client) = crate::chain::Backend::from_config(config)? else { return Ok(false) };
    let id = zcash_protocol::TxId::from_hex(txid).ok_or_else(|| anyhow::anyhow!("bad txid {txid}"))?;
    if crate::lean_m::mempool_ids(&client).await?.contains(id.as_ref()) || client.fetch_tx(txid).await?.is_some() {
        return Ok(false);
    }
    if !crate::wstore::with_once(config, backend, move |w| w.drop_dead_send(&id)).await? {
        return Ok(false);
    }
    let marked = store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?.mark_invalid(txid, reason)?;
    if marked {
        tracing::warn!(
            "send {txid} is invalid on the node's chain ({reason}) and in no mempool: inputs released; a retry \
             with its Idempotency-Key builds a replacement spending the same inputs"
        );
    }
    Ok(marked)
}

/// Build, sign, record and commit one transaction for `job`, then broadcast it
/// (after its TEX hop, if any). With `replacing`, the transaction replaces that
/// invalid send: it is built from the same inputs first and refused unless it
/// spends at least one of them.
async fn build_and_broadcast(
    state: &Arc<AppState>,
    key: Option<String>,
    method: &str,
    job: send::Job,
    replacing: Option<String>,
) -> Result<(String, BroadcastOutcome), RpcError> {
    let network = state.config.chain.network();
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
    let original = match &replacing {
        None => None,
        Some(old) => {
            let (raw, st) = state
                .store
                .lock()
                .map_err(poisoned)?
                .send_raw(old)
                .map_err(RpcError::from)?
                .ok_or_else(|| RpcError::new(code::WALLET_ERROR, format!("send {old} is not recorded")))?;
            if st != "invalid" {
                return Err(RpcError::new(code::WALLET_ERROR, format!("send {old} is {st}, not invalid")));
            }
            let id = zcash_protocol::TxId::from_hex(old)
                .ok_or_else(|| RpcError::new(code::WALLET_ERROR, format!("bad txid {old}")))?;
            Some((id, raw))
        }
    };

    // Unresolvable (no home directory): the prover reports the files missing.
    let sapling_params = crate::sapling_params::dir(state.config.sapling_params_dir.as_deref()).unwrap_or_default();
    // Lean store: the node's tree state at our scanned height, to check our
    // commitment-tree roots against before signing.
    let t_prep = std::time::Instant::now();
    let mut lock_ms = 0.0;
    let anchor = match &state.backend {
        crate::wstore::Backend::Lean(handle) => {
            let h = handle.store.lock().await.scanned_height();
            lock_ms = ms(t_prep);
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
    let tree_ms = ms(t_prep) - lock_ms;
    let store = Arc::clone(&state.store);
    let key_for_store = key.clone();
    let t_build = std::time::Instant::now();
    let built = crate::wstore::with_once(&state.config, &state.backend, move |w| {
        let werr = |e: String| SendError { code: code::WALLET_ERROR, message: e };
        let entered = std::time::Instant::now();
        let run = || -> Result<Built, SendError> {
            let lap = std::time::Instant::now();
            if let Some((h, cs)) = &anchor {
                w.check_anchor(*h, cs).map_err(|e| {
                    werr(format!("The wallet's view of the chain differs from the node's; refusing to sign: {e:#}"))
                })?;
            }
            // Nothing is stored until the build succeeds.
            let anchor_ms = ms(lap);
            let lap = std::time::Instant::now();
            let mut signed = match &original {
                None => w.build_signed(&seed, &sapling_params, job)?,
                Some((id, raw)) => {
                    let signed = w.build_replacement(&seed, &sapling_params, job, (id, raw))?;
                    // At most one of the two may ever be mined.
                    let tip = w.scanned_height().map_err(|e| werr(format!("{e:#}")))?.unwrap_or(0);
                    let branch = zcash_protocol::consensus::BranchId::for_height(
                        &network,
                        zcash_protocol::consensus::BlockHeight::from_u32(tip + 1),
                    );
                    if signed.parent.is_some() || !send::conflicts(raw, &signed.raw, branch)? {
                        return Err(werr(format!(
                            "the rebuilt transaction does not spend any input of {id}, so both could be mined; \
                             {id} stays unresolved until it expires"
                        )));
                    }
                    signed
                }
            };
            let sign_ms = ms(lap);
            let lap = std::time::Instant::now();
            let (txid, raw, expiry) = (signed.txid.to_string(), signed.raw.clone(), signed.expiry_height);
            // A TEX payment's hop: recorded, committed and broadcast first. The
            // key and the reported txid are the payment's.
            let parent = signed.parent.take().map(|p| *p);
            let parent_ids = parent.as_ref().map(|p| (p.txid.to_string(), p.raw.clone(), p.expiry_height));
            // Record before the wallet commits: if this fails, nothing is committed or sent.
            {
                let mut s = store.lock().map_err(|_| werr("internal state lock poisoned".into()))?;
                if let Some((ptxid, praw, pexp)) = &parent_ids {
                    s.record_prepared(None, ptxid, praw, *pexp)
                        .map_err(|e| werr(format!("recording transaction {ptxid} failed, nothing was sent: {e}")))?;
                }
                let replaces = original.as_ref().map(|(id, _)| id.to_string());
                if let Err(e) = s.record_replacement(key_for_store.as_deref(), &txid, &raw, expiry, replaces.as_deref())
                {
                    if let Some((ptxid, ..)) = &parent_ids {
                        let _ = s.abandon(ptxid);
                    }
                    return Err(werr(format!("recording transaction {txid} failed, nothing was sent: {e}")));
                }
            }
            let record_ms = ms(lap);
            let lap = std::time::Instant::now();
            if let (Some(p), Some((ptxid, praw, _))) = (parent, &parent_ids) {
                if let Err(e) = w.commit(p) {
                    // Neither is in the wallet or sent: nothing was paid.
                    if let Ok(mut s) = store.lock() {
                        let _ = s.abandon(ptxid);
                        let _ = s.abandon(&txid);
                    }
                    return Err(e);
                }
                if let Ok(s) = store.lock()
                    && let Err(e) = s.mark_committed(ptxid)
                {
                    tracing::error!("send {ptxid} is committed but marking it failed ({e:#}); broadcasting anyway");
                }
                let _ = praw;
            }
            match w.commit(signed) {
                Ok(()) => {
                    // Committed: from here the send is real and must be broadcast and
                    // reported by txid. A failed bookkeeping write is reconciled at the
                    // next start (the wallet has the transaction).
                    match store.lock() {
                        Ok(s) => {
                            if let Err(e) = s.mark_committed(&txid) {
                                tracing::error!(
                                    "send {txid} is committed but marking it failed ({e:#}); broadcasting anyway"
                                );
                            }
                        }
                        Err(_) => tracing::error!(
                            "send {txid} is committed but the send store is poisoned; broadcasting anyway"
                        ),
                    }
                    Ok((
                        txid,
                        raw,
                        expiry,
                        [anchor_ms, sign_ms, record_ms, ms(lap)],
                        parent_ids.map(|(t, r, _)| (t, r)),
                    ))
                }
                Err(e) => {
                    // Not in the wallet and never broadcast: nothing was paid. A
                    // committed hop stays ours: it is broadcast and its output is
                    // the wallet's transparent funds.
                    if let Ok(mut s) = store.lock() {
                        let _ = s.abandon(&txid);
                    }
                    Err(e)
                }
            }
        };
        Ok(run().map(|(t, r, e, stages, parent)| (t, r, e, stages, parent, ms(entered))))
    })
    .await
    .map_err(|e| RpcError::new(code::MISC_ERROR, format!("send task failed: {e}")))?;

    let (txid, raw, expiry, stages, parent, inside_ms) = built?;
    let build_wait_ms = ms(t_build) - inside_ms;
    match &replacing {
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
    let outcome = match crate::chain::Backend::from_config(&state.config) {
        Ok(b) => b.broadcast(&raw).await,
        Err(e) => BroadcastOutcome::Unreachable(format!("{e:#}")),
    };
    let [anchor_ms, sign_ms, record_ms, commit_ms] = stages;
    tracing::info!(
        target: "zipherd::timing",
        "{method} {txid}: total {:.0} ms = store lock {lock_ms:.0} + node tree state {tree_ms:.0} + wait for store {build_wait_ms:.0} \
         + anchor check {anchor_ms:.0} + build/prove/sign {sign_ms:.0} + record {record_ms:.0} + commit {commit_ms:.0} \
         + broadcast {:.0}",
        ms(t0),
        ms(t_bc)
    );
    Ok((txid, outcome))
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
    let status = state
        .store
        .lock()
        .map_err(poisoned)?
        .status(id)
        .map_err(RpcError::from)?
        .ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "No send with that txid or idempotency key"))?;
    let tip = state.status.read().await.node_tip.map(u32::from);
    let confirmations = match (status.mined_height, tip) {
        (Some(h), Some(t)) => t.saturating_sub(h) + 1,
        _ => 0,
    };
    let fin = crate::store::FINALITY_MARGIN;
    let final_state = match status.state.as_str() {
        "mined" if confirmations >= fin => "final_paid",
        // Its replacement (zipherd_sendstatus of `replaced_by`) may have paid.
        "expired" if status.replaced_by.is_some() => "replaced",
        "expired" | "abandoned" => "final_not_paid",
        _ => "unresolved",
    };
    Ok(json!({
        "txid": status.txid,
        "state": status.state,
        "outcome": final_state,
        "confirmations": confirmations,
        "expiry_height": status.expiry_height,
        "broadcast_attempts": status.attempts,
        "rejected_reason": status.rejected_reason,
        "last_error": status.last_error,
        "idempotency_key": status.idempotency_key,
        "replaced_by": status.replaced_by,
    }))
}

fn new_opid() -> String {
    let mut b = [0u8; 16];
    let _ = getrandom::fill(&mut b);
    let h = hex::encode(b);
    format!("opid-{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Queue `work` as a zcashd-style async operation and return its id.
pub async fn spawn_operation(
    state: &Arc<AppState>,
    ctx: &Ctx,
    method: &'static str,
    params: &[Value],
    work: Work,
) -> String {
    let opid = new_opid();
    {
        let mut ops = state.operations.lock().await;
        // Bound memory: forget the oldest finished operations past the cap.
        if ops.len() >= MAX_OPERATIONS {
            let mut finished: Vec<(u64, String)> =
                ops.values().filter(|o| o.finished()).map(|o| (o.creation_time, o.id.clone())).collect();
            finished.sort();
            for (_, id) in finished.into_iter().take(ops.len() + 1 - MAX_OPERATIONS) {
                ops.remove(&id);
            }
        }
        ops.insert(opid.clone(), Operation::new(&opid, method, params));
    }
    let (st, ctx, params_owned, id) = (Arc::clone(state), ctx.clone(), params.to_vec(), opid.clone());
    tokio::spawn(async move {
        set_status(&st, &id, |o| o.status = "executing").await;
        let started = std::time::Instant::now();
        let result = execute(&st, &ctx, method, &params_owned, work).await;
        set_status(&st, &id, |o| {
            o.secs = started.elapsed().as_secs_f64();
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
    method: &'static str,
    params: Vec<Value>,
    result: Option<Value>,
    error: Option<Value>,
    secs: f64,
}

impl Operation {
    fn new(id: &str, method: &'static str, params: &[Value]) -> Self {
        Self {
            id: id.to_string(),
            status: "queued",
            creation_time: unix_now(),
            method,
            params: params.to_vec(),
            result: None,
            error: None,
            secs: 0.0,
        }
    }

    fn finished(&self) -> bool {
        matches!(self.status, "success" | "failed")
    }

    fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), json!(self.id));
        m.insert("status".into(), json!(self.status));
        m.insert("creation_time".into(), json!(self.creation_time));
        m.insert("method".into(), json!(self.method));
        m.insert("params".into(), Value::Array(self.params.clone()));
        if let Some(r) = &self.result {
            m.insert("result".into(), r.clone());
            m.insert("execution_secs".into(), json!(self.secs));
        }
        if let Some(e) = &self.error {
            m.insert("error".into(), e.clone());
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

fn opid_filter(params: &[Value]) -> Result<Option<Vec<String>>, RpcError> {
    match params.first() {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "operation ids must be strings"))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        _ => Err(RpcError::new(code::TYPE_ERROR, "operationid must be an array")),
    }
}

pub async fn z_getoperationstatus(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let filter = opid_filter(params)?;
    let ops = state.operations.lock().await;
    Ok(Value::Array(
        ops.values().filter(|o| filter.as_ref().is_none_or(|f| f.contains(&o.id))).map(Operation::to_json).collect(),
    ))
}

/// Returns finished operations and forgets them.
pub async fn z_getoperationresult(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let filter = opid_filter(params)?;
    let mut ops = state.operations.lock().await;
    let ids: Vec<String> = ops
        .values()
        .filter(|o| o.finished() && filter.as_ref().is_none_or(|f| f.contains(&o.id)))
        .map(|o| o.id.clone())
        .collect();
    Ok(Value::Array(ids.iter().filter_map(|id| ops.remove(id)).map(|o| o.to_json()).collect()))
}

pub async fn z_listoperationids(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let status = params.first().and_then(Value::as_str);
    let ops = state.operations.lock().await;
    Ok(Value::Array(ops.values().filter(|o| status.is_none_or(|s| o.status == s)).map(|o| json!(o.id)).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn opids_look_like_zcashd() {
        let id = new_opid();
        assert!(id.starts_with("opid-"));
        assert_eq!(id.len(), 5 + 36);
        assert_ne!(id, new_opid());
    }
}
