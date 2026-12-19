//! Post-quantum (Bonsai) mining rewards, in the calls zecd and the Bonsai
//! mining guide use (node store, from NU8):
//!
//! - `z_getaddressforaccount 0 ["pq"] ( 0 "regular"|"high-volume" allow_reuse )`:
//!   the wallet's mining address, its Bonsai key 0, reused for every block.
//! - `z_listunspent minconf maxconf false ["<bonsai address>"]`: that
//!   address's coins, coinbase rewards with `generated` and `category`.
//! - `z_shieldcoinbase "<bonsai address>" "<Ironwood address>"|"ANY_ORCHARD"
//!   ( fee limit )`: its mature coinbase rewards into Ironwood, this wallet's
//!   or another's (a pool's payout wallet), as an async operation.
//! - `z_getbalance "address" ( minconf )`: a Bonsai, transparent or shielded
//!   address of this wallet.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::lean_pq::{PqPick, PqSource, PqUtxo};
use crate::rpc::{AppState, RpcError, RpcResult, code};
use crate::send_rpc::Ctx;

/// Coins one `z_shieldcoinbase` from a Bonsai address takes when no limit
/// is given (the wallet libraries' and zecd's default).
pub const SHIELD_DEFAULT_LIMIT: usize = 20;

fn wallet_err(e: impl std::fmt::Display) -> RpcError {
    RpcError::new(code::WALLET_ERROR, e.to_string())
}

fn param_err(m: impl Into<String>) -> RpcError {
    RpcError::new(code::INVALID_PARAMETER, m.into())
}

/// Whether `address` is a Bonsai (post-quantum only) address of the network.
pub fn is_bonsai(network: &crate::net::Network, address: &str) -> bool {
    matches!(
        crate::wallet::decode_address(network, address),
        Some(zcash_keys::address::Address::Unified(ua))
            if ua.pq_transparent().is_some() && !ua.has_orchard() && !ua.has_sapling() && ua.transparent().is_none()
    )
}

/// Whether `receiver_types` asks for the post-quantum receiver.
pub fn asks_pq(v: Option<&Value>) -> Result<bool, RpcError> {
    let Some(Value::Array(items)) = v else { return Ok(false) };
    let pq = items.iter().any(|i| matches!(i.as_str(), Some("pq" | "bonsai" | "post_quantum")));
    if pq && items.len() > 1 {
        return Err(param_err("a post-quantum receiver cannot be combined with other receivers; ask for [\"pq\"]"));
    }
    Ok(pq)
}

/// `z_getaddressforaccount 0 ["pq"] ( 0 mode allow_reuse )`.
pub async fn mining_address(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    match params.get(2) {
        None | Some(Value::Null) => {}
        Some(v) if v.as_u64() == Some(0) || v.as_str() == Some("0") => {}
        Some(_) => return Err(param_err("the PQ mining receiver uses index 0")),
    }
    let profile = match params.get(3) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(
            crate::lean_pq::parse_profile(s).ok_or_else(|| param_err("expected regular or high-volume (custody)"))?,
        ),
        Some(_) => return Err(param_err("expected regular or high-volume (custody)")),
    };
    let allow_reuse = match params.get(4) {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(param_err("allow_reuse must be a boolean")),
    };
    let Some(h) = state.backend.handle() else {
        return Err(wallet_err("post-quantum addresses need the node store"));
    };
    let seed = state.keystore.seed().await;
    // A restore finds which key profile its funds are under first (as for
    // `getnewaddress "" "bonsai"`): key 0 of the wrong one is another address.
    if seed.is_some() {
        let account = h.store.lock().await.account_of(&h.owner);
        if let Some(a) = account {
            let due = crate::lean_pq::discovery_due(&*h.store.lock().await, a).map_err(wallet_err)?;
            if due {
                crate::send_rpc::start_pq_discovery(state).await;
            }
            crate::lean_pq::wait_for_hand_out(&h.store, a, crate::lean_pq::HAND_OUT_WAIT).await.map_err(wallet_err)?;
        }
    }
    let address = crate::rpc::with_w(state, move |w| w.pq_mining_address(seed.as_ref(), profile, allow_reuse))
        .await
        .map_err(|e| {
            if e.message.contains("allow_reuse") {
                RpcError::new(code::INVALID_PARAMETER, e.message)
            } else if e.message.contains("walletpassphrase") {
                RpcError::new(code::UNLOCK_NEEDED, e.message)
            } else {
                e
            }
        })?;
    Ok(json!({ "account": 0, "diversifier_index": 0, "receiver_types": ["pq"], "address": address }))
}

/// A coin's confirmations at `target` (the next block's height).
fn confirmations(u: &PqUtxo, target: u32) -> u32 {
    target.saturating_sub(u.height)
}

/// A coin's entry, in zecd's shape.
fn entry(address: &str, u: &PqUtxo, target: u32, include_held: bool) -> Value {
    let confs = confirmations(u, target);
    let mature = !u.coinbase || confs >= crate::lean_t::COINBASE_MATURITY;
    let category = match (u.coinbase, mature) {
        (false, _) => "receive",
        (true, true) => "generate",
        (true, false) => "immature",
    };
    let min_conf = if u.coinbase { 1 } else { crate::lean_pq::MIN_CONF };
    let mut v = json!({
        "pool": "pq",
        "address": address,
        "txid": crate::history::display_hex(&u.txid),
        "outindex": u.index,
        "vout": u.index,
        "amount": crate::wallet::zec_amount(zcash_protocol::value::Zatoshis::const_from_u64(u.value_zat)),
        "amountZat": u.value_zat,
        "generated": u.coinbase,
        "category": category,
        "confirmations": confs,
        "spendable": u.spendable(target, min_conf),
    });
    if include_held && let Some((txid, _)) = u.pending {
        v["heldBy"] = json!({ "reason": "unmined_send", "txid": crate::history::display_hex(&txid) });
    }
    v
}

/// The account and key of one of the wallet's Bonsai addresses.
async fn own_key(h: &crate::wstore::LeanHandle, address: &str) -> Result<(u32, u32), RpcError> {
    let s = h.store.lock().await;
    let account = s.account_of(&h.owner).ok_or_else(|| wallet_err("this wallet has no account in the store"))?;
    match s.pq_key_by_address(address) {
        Some(k) if k.account == account => Ok((account, k.index)),
        _ => {
            Err(RpcError::new(code::INVALID_ADDRESS, format!("{address} is not a post-quantum address of this wallet")))
        }
    }
}

/// `z_listunspent minconf maxconf includeWatchonly ["<bonsai address>"] null includeHeld`:
/// the coins at one of the wallet's Bonsai addresses (one address, as zecd).
pub async fn listunspent(
    state: &Arc<AppState>,
    address: &str,
    minconf: u32,
    maxconf: u32,
    include_held: bool,
) -> RpcResult {
    let Some(h) = state.backend.handle() else {
        return Err(wallet_err("post-quantum coins need the node store"));
    };
    let (account, key) = own_key(h, address).await?;
    let s = h.store.lock().await;
    let target = s.pq_next_height();
    let rows: Vec<Value> = s
        .pq_utxos
        .iter()
        .filter(|u| u.account == account && u.key == key && u.height > 0)
        // An output locked with `lockunspent` is not listed (Bitcoin Core).
        .filter(|u| !s.is_locked(account, &u.txid, u.index))
        .filter(|u| include_held || u.pending.is_none_or(|(_, exp)| exp != 0 && exp < target))
        .filter(|u| (minconf..=maxconf).contains(&confirmations(u, target)))
        .map(|u| entry(address, u, target, include_held))
        .collect();
    Ok(Value::Array(rows))
}

/// `z_shieldcoinbase "<bonsai address>" "toaddress"|"ANY_ORCHARD" ( fee limit )`.
pub async fn shieldcoinbase(state: &Arc<AppState>, ctx: &Ctx, params: &[Value], from: &str) -> RpcResult {
    let network = state.config.chain.network();
    let to = params
        .get(1)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "toaddress must be a string"))?;
    let destination = if to == "ANY_ORCHARD" {
        "shield".to_string()
    } else {
        match crate::lean_pq::ironwood_receiver(&network, to) {
            Ok(Some(_)) => to.to_string(),
            Ok(None) => {
                return Err(RpcError::new(
                    code::INVALID_PARAMETER,
                    format!(
                        "Invalid parameter, toaddress must be ANY_ORCHARD or a Unified Address with an Orchard \
                         receiver (rewards are shielded into Ironwood): {to}"
                    ),
                ));
            }
            Err(e) => return Err(param_err(format!("{e:#}"))),
        }
    };
    // As zecd: a fee is accepted for compatibility, and the ZIP 317 fee is paid.
    match params.get(2) {
        None | Some(Value::Null) => {}
        Some(v) if crate::amount::parse_zec(v).is_ok() => {
            tracing::debug!("z_shieldcoinbase: ignoring the requested fee {v}; the ZIP 317 fee is paid");
        }
        Some(_) => return Err(param_err("Invalid fee amount")),
    }
    let max = crate::lean_pq::max_inputs(PqSource::Bonsai);
    let limit = match params.get(3) {
        None | Some(Value::Null) => SHIELD_DEFAULT_LIMIT.min(max),
        Some(v) => match v.as_i64() {
            Some(0) => max,
            Some(n) if n > 0 => usize::try_from(n).unwrap_or(max).min(max),
            Some(_) => return Err(param_err("Limit on maximum number of utxos cannot be negative")),
            None => return Err(param_err("Invalid parameter, limit must be an integer")),
        },
    };
    let Some(h) = state.backend.handle() else {
        return Err(wallet_err("post-quantum coins need the node store"));
    };
    crate::lean_pq::active(&network, h.store.lock().await.pq_next_height()).map_err(wallet_err)?;
    if state.keystore.seed().await.is_none() {
        return Err(RpcError::new(
            code::UNLOCK_NEEDED,
            "Error: Please enter the wallet passphrase with walletpassphrase first.",
        ));
    }
    let (account, key) = own_key(h, from).await?;
    let mut mature: Vec<u64> = {
        let s = h.store.lock().await;
        let target = s.pq_next_height();
        s.pq_utxos
            .iter()
            .filter(|u| {
                u.account == account
                    && u.key == key
                    && u.coinbase
                    && u.spendable(target, 1)
                    && !s.is_locked(account, &u.txid, u.index)
            })
            .map(|u| u.value_zat)
            .collect()
    };
    if mature.is_empty() {
        return Err(wallet_err("Could not find any mature post-quantum coinbase funds to shield."));
    }
    mature.sort_unstable_by(|a, b| b.cmp(a));
    let n = limit.min(mature.len());
    let (taken, rest) = mature.split_at(n);
    let zec = |v: u64| crate::wallet::zec_amount(zcash_protocol::value::Zatoshis::const_from_u64(v));
    let work = crate::send_rpc::Work::PqSend {
        source: PqSource::Bonsai,
        to: destination,
        amount: None,
        min_conf: 1,
        pick: PqPick { key: Some(key), coinbase_only: true, limit: Some(n) },
    };
    let context = json!({ "fromaddress": from, "toaddress": params.get(1).cloned().unwrap_or(Value::Null) });
    let opid = crate::send_rpc::spawn_operation(state, ctx, "z_shieldcoinbase", params, context, work).await;
    Ok(json!({
        "remainingUTXOs": rest.len(),
        "remainingValue": zec(rest.iter().sum()),
        "shieldingUTXOs": n,
        "shieldingValue": zec(taken.iter().sum()),
        "opid": opid,
    }))
}

/// `z_getbalance "address" ( minconf )`: what one of the wallet's addresses
/// holds at `minconf` confirmations: a Bonsai or transparent address its
/// spendable coins (immature coinbase never counted), a Unified Address with
/// an Orchard receiver the wallet's spendable Orchard and Ironwood funds, a
/// Sapling address its Sapling funds (as zecd).
pub async fn z_getbalance(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    use zcash_keys::address::Address;
    let network = state.config.chain.network();
    let address = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, "z_getbalance requires an address"))?
        .to_string();
    let minconf = match params.get(1) {
        None | Some(Value::Null) => 1,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| param_err("Minimum number of confirmations cannot be less than 0"))?,
    };
    let zec = |v: u64| crate::wallet::zec_amount(zcash_protocol::value::Zatoshis::const_from_u64(v));
    let decoded = crate::wallet::decode_address(&network, &address)
        .ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "Invalid from address, should be a taddr or zaddr."))?;
    if is_bonsai(&network, &address) || matches!(decoded, Address::Transparent(_)) {
        let Some(h) = state.backend.handle() else {
            return Err(wallet_err("z_getbalance of a transparent address needs the node store"));
        };
        let s = h.store.lock().await;
        let account = s.account_of(&h.owner).ok_or_else(|| wallet_err("this wallet has no account in the store"))?;
        let target = s.pq_next_height();
        let not_ours = || RpcError::new(code::INVALID_ADDRESS, "From address does not belong to this wallet");
        let total: u64 = if matches!(decoded, Address::Transparent(_)) {
            let idx =
                s.taddrs.iter().position(|a| a.encoded == address && a.account == account).ok_or_else(not_ours)?;
            s.utxos
                .iter()
                .filter(|u| {
                    u.addr == idx
                        && u.spendable(
                            target,
                            minconf,
                            zcash_client_backend::data_api::CoinbaseFilter::AllTransparentOutputs,
                        )
                })
                .map(|u| u.value_zat)
                .sum()
        } else {
            let key = s.pq_key_by_address(&address).filter(|k| k.account == account).ok_or_else(not_ours)?.index;
            s.pq_utxos
                .iter()
                .filter(|u| u.account == account && u.key == key && u.spendable(target, minconf.max(1)))
                .map(|u| u.value_zat)
                .sum()
        };
        return Ok(json!(zec(total)));
    }
    if !crate::send_rpc::owns_address(state, &address).await? {
        return Err(RpcError::new(code::INVALID_ADDRESS, "From address does not belong to this wallet"));
    }
    let policy = crate::wallet::confirmations_policy(Some(minconf.max(1)))
        .map_err(|e| RpcError::new(code::INVALID_PARAMETER, e.to_string()))?;
    let b = crate::rpc::with_w(state, move |w| w.balances(policy)).await?;
    let value = match decoded {
        Address::Sapling(_) => b.unspendable_sapling,
        Address::Unified(ua) if !ua.has_orchard() && ua.has_sapling() => b.unspendable_sapling,
        _ => b.spendable,
    };
    Ok(json!(crate::wallet::zec_amount(value)))
}
