//! Post-quantum (Bonsai) mining rewards, in the calls zecd and the Bonsai
//! mining guide use (node store, from NU8):
//!
//! - `z_getaddressforaccount 0 ["pq"] ( 0 "regular"|"high-volume" allow_reuse )`:
//!   the wallet's mining address, its Bonsai key 0, reused for every block.
//! - `z_listunspent minconf maxconf false ["<bonsai address>"]`: that
//!   address's coins, coinbase rewards with `generated` and `category`.
//! - `z_shieldcoinbase "<bonsai address>" "<Ironwood address>"|"ANY_ORCHARD"
//!   ( fee limit "memo" "privacyPolicy" )`: its mature coinbase rewards into
//!   Ironwood, this wallet's or another's (a pool's payout wallet), as an
//!   async operation (no memo: one is refused).
//! - `z_getbalance "address" ( minconf )`: a Bonsai, transparent or shielded
//!   address of this wallet.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::lean_pq::{PqPick, PqSource, PqUtxo};
use crate::rpc::{AppState, RpcError, RpcResult, code};
use crate::send_rpc::Ctx;

/// Coins one `z_shieldcoinbase` from a Bonsai address takes when no limit
/// is given: the wallet libraries' cap on one post-quantum shielding
/// (`MAX_SHIELDED_COINS`), as zecd. Each input carries a 7,812-byte
/// signature, so 20 inputs are about 158 KB; up to what fits under
/// `max_tx_bytes` (30 at the default 250,000) can be asked for.
pub const SHIELD_DEFAULT_LIMIT: usize = zcash_client_sqlite::wallet::pq_transparent::MAX_SHIELDED_COINS;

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
/// `held`: why an unmined transaction holds it, if one does.
fn entry(address: &str, u: &PqUtxo, target: u32, held: Option<crate::lean_m::HeldReason>, include_held: bool) -> Value {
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
        "spendable": u.spendable(target, min_conf) && held.is_none(),
    });
    if include_held
        && let Some(reason) = held
        && let Some((txid, _)) = u.pending
    {
        v["heldBy"] = json!({ "reason": reason.name(), "txid": crate::history::display_hex(&txid) });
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
    let target = s.pq_spend_height();
    let rows: Vec<Value> = s
        .pq_utxos
        .iter()
        .filter(|u| u.account == account && u.key == key && u.height > 0)
        // Not one mined above the node's tip (the node is behind the wallet).
        .filter(|u| u.height < target)
        // An output locked with `lockunspent` is not listed (Bitcoin Core).
        .filter(|u| !s.is_locked(account, &u.txid, u.index))
        .filter(|u| include_held || !s.pq_held(u.pending, target))
        .filter(|u| (minconf..=maxconf).contains(&confirmations(u, target)))
        .map(|u| {
            let holder = u.pending.filter(|_| s.pq_held(u.pending, target));
            let held = holder.map(|(t, _)| s.held_reason(&t)).transpose()?;
            Ok(entry(address, u, target, held, include_held))
        })
        .collect::<anyhow::Result<_>>()
        .map_err(|e| wallet_err(format!("{e:#}")))?;
    Ok(Value::Array(rows))
}

/// The checked arguments of `z_shieldcoinbase` from a Bonsai address.
#[derive(Debug, PartialEq, Eq)]
struct ShieldArgs {
    /// `"shield"` (this wallet's own Ironwood pool) or a Unified Address
    /// with an Orchard receiver, paid in Ironwood.
    destination: String,
    /// At most this many coins (the caller's `limit`, within what fits).
    limit: usize,
}

/// `z_shieldcoinbase "<bonsai address>" "toaddress"|"ANY_ORCHARD" ( fee limit "memo" "privacyPolicy" )`'s
/// arguments, checked in order as the transparent call checks them: `fee`
/// accepted and ignored, `limit` (default 20, 0 as many as fit), `memo`
/// (hex; refused when given: the shielded output cannot carry one) and
/// `privacyPolicy` (must allow revealed senders).
fn shield_args(network: &crate::net::Network, params: &[Value]) -> Result<ShieldArgs, RpcError> {
    let to = params
        .get(1)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "toaddress must be a string"))?;
    let destination = if to == "ANY_ORCHARD" {
        "shield".to_string()
    } else {
        match crate::lean_pq::ironwood_receiver(network, to) {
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
    // As zecd: a fee is accepted for compatibility, and the ZIP 317 fee is
    // paid; the same rule as every other send (0 allowed, a string is -3).
    crate::send_rpc::requested_fee("z_shieldcoinbase", params.get(2))?;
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
    // The post-quantum payment builder pays the Ironwood output with an
    // empty memo: a memo is refused rather than dropped.
    if crate::send_rpc::parse_memo(params.get(4))?.is_some() {
        return Err(param_err("A memo cannot be attached when shielding post-quantum coins"));
    }
    crate::transparent_rpc::shield_privacy(params.get(5))?;
    Ok(ShieldArgs { destination, limit })
}

/// The send of a shielding from Bonsai key `key`: the request is identified
/// by its arguments, not by the coins found to shield.
fn shield_work(key: u32, args: &ShieldArgs) -> crate::send_rpc::Work {
    shield_work_of(key, &args.destination, args.limit)
}

fn shield_work_of(key: u32, destination: &str, limit: usize) -> crate::send_rpc::Work {
    crate::send_rpc::Work::PqSend {
        source: PqSource::Bonsai,
        to: destination.to_string(),
        amount: None,
        min_conf: 1,
        pick: PqPick { key: Some(key), coinbase_only: true, limit: Some(limit) },
    }
}

/// The ways a retry of this shielding was claimed: as 0.6.1 hashes it, then
/// as 0.6.0 did (the count it found, at most `limit`).
fn shield_candidates(key: u32, args: &ShieldArgs) -> impl Iterator<Item = crate::send_rpc::Work> + '_ {
    std::iter::once(shield_work(key, args)).chain(
        (1..=args.limit).rev().map(move |n| shield_work_of(key, &args.destination, n).keyed_as_060("z_shieldcoinbase")),
    )
}

/// Coins counted and their total in zatoshis.
type Coins = (usize, u64);

/// What one shielding takes and leaves of the mature coins `mature`
/// (shielding, remaining), the `limit` largest first. None is -6, as for
/// transparent coinbase.
fn shield_plan(mut mature: Vec<u64>, limit: usize) -> Result<(Coins, Coins), RpcError> {
    if mature.is_empty() {
        return Err(RpcError::new(
            code::INSUFFICIENT_FUNDS,
            "Could not find any mature post-quantum coinbase funds to shield.",
        ));
    }
    mature.sort_unstable_by(|a, b| b.cmp(a));
    let (taken, rest) = mature.split_at(limit.min(mature.len()));
    Ok(((taken.len(), taken.iter().sum()), (rest.len(), rest.iter().sum())))
}

/// `z_shieldcoinbase "<bonsai address>" "toaddress"|"ANY_ORCHARD" ( fee limit "memo" "privacyPolicy" )`.
/// Arguments first, then the unlock (-13), then the funds (-6); a retry
/// under an `Idempotency-Key` the first call used is answered from the key
/// before the funds (`{"opid"}` alone, its operation the first call's txid).
pub async fn shieldcoinbase(state: &Arc<AppState>, ctx: &Ctx, params: &[Value], from: &str) -> RpcResult {
    let network = state.config.chain.network();
    let args = shield_args(&network, params)?;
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
    let context = json!({ "fromaddress": from, "toaddress": params.get(1).cloned().unwrap_or(Value::Null) });
    if let Some(retry) = crate::send_rpc::key_replays(state, ctx, "z_shieldcoinbase", shield_candidates(key, &args))? {
        let opid = crate::send_rpc::spawn_operation(state, ctx, "z_shieldcoinbase", params, context, retry).await;
        return Ok(json!({ "opid": opid }));
    }
    let mature: Vec<u64> = {
        let s = h.store.lock().await;
        let target = s.pq_spend_height();
        s.pq_utxos
            .iter()
            .filter(|u| {
                u.account == account
                    && u.key == key
                    && u.coinbase
                    && u.spendable(target, 1)
                    && !s.pq_held(u.pending, target)
                    && !s.is_locked(account, &u.txid, u.index)
            })
            .map(|u| u.value_zat)
            .collect()
    };
    let (shielding, remaining) = shield_plan(mature, args.limit)?;
    let zec = |v: u64| crate::wallet::zec_amount(zcash_protocol::value::Zatoshis::const_from_u64(v));
    let work = shield_work(key, &args);
    let opid = crate::send_rpc::spawn_operation(state, ctx, "z_shieldcoinbase", params, context, work).await;
    Ok(json!({
        "remainingUTXOs": remaining.0,
        "remainingValue": zec(remaining.1),
        "shieldingUTXOs": shielding.0,
        "shieldingValue": zec(shielding.1),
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
        let target = s.pq_spend_height();
        let not_ours = || RpcError::new(code::INVALID_ADDRESS, "From address does not belong to this wallet");
        let total: u64 = if matches!(decoded, Address::Transparent(_)) {
            let idx =
                s.taddrs.iter().position(|a| a.encoded == address && a.account == account).ok_or_else(not_ours)?;
            s.utxos
                .iter()
                .filter(|u| {
                    u.addr == idx
                        && !s.utxo_held(u.pending, target)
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
                .filter(|u| {
                    u.account == account
                        && u.key == key
                        && u.spendable(target, minconf.max(1))
                        && !s.pq_held(u.pending, target)
                })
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

#[cfg(test)]
mod tests {
    use super::*;

    const NET: crate::net::Network = crate::net::Network::TestNetwork;

    fn args(params: Value) -> Result<ShieldArgs, RpcError> {
        shield_args(&NET, params.as_array().unwrap())
    }

    /// From a Bonsai address the call takes the transparent call's
    /// arguments, checked the same way: `memo` and `privacyPolicy` are not
    /// ignored. A memo is refused (the Ironwood output is paid without one)
    /// rather than dropped; a policy that hides senders is refused.
    #[test]
    fn memo_and_privacy_policy_are_checked_as_for_transparent_coinbase() {
        let ok = |p: Value| args(p.clone()).unwrap_or_else(|e| panic!("{p}: {}", e.message));
        let max = crate::lean_pq::max_inputs(PqSource::Bonsai);
        assert_eq!(ok(json!(["b", "ANY_ORCHARD"])), ShieldArgs { destination: "shield".into(), limit: 20.min(max) });
        assert_eq!(ok(json!(["b", "ANY_ORCHARD", null, 0])).limit, max);
        assert_eq!(ok(json!(["b", "ANY_ORCHARD", null, 3])).limit, 3);
        for p in [
            json!(["b", "ANY_ORCHARD", null, null, null]),
            json!(["b", "ANY_ORCHARD", null, null, ""]),
            json!(["b", "ANY_ORCHARD", 0.0001, 5, null, "AllowRevealedSenders"]),
            json!(["b", "ANY_ORCHARD", null, null, "", "NoPrivacy"]),
            json!(["b", "ANY_ORCHARD", null, null, null, "AllowFullyTransparent"]),
        ] {
            ok(p);
        }
        let refused = |p: Value| args(p).unwrap_err();
        let e = refused(json!(["b", "ANY_ORCHARD", null, null, "cafe"]));
        assert_eq!(e.code, code::INVALID_PARAMETER);
        assert_eq!(e.message, "A memo cannot be attached when shielding post-quantum coins");
        // A malformed memo is the shared memo error, as for transparent coinbase.
        assert_eq!(refused(json!(["b", "ANY_ORCHARD", null, null, "zz"])).code, code::INVALID_PARAMETER);
        assert_eq!(refused(json!(["b", "ANY_ORCHARD", null, null, 5])).code, code::TYPE_ERROR);
        for policy in ["FullPrivacy", "AllowRevealedAmounts", "AllowRevealedRecipients", "LegacyCompat", "Bogus"] {
            let e = refused(json!(["b", "ANY_ORCHARD", null, null, null, policy]));
            assert_eq!(e.code, code::INVALID_PARAMETER, "{policy}");
        }
        // In order: fee, then limit, then memo, then the policy.
        assert_eq!(refused(json!(["b", "ANY_ORCHARD", "1", -1, "cafe", "FullPrivacy"])).code, code::TYPE_ERROR);
        let e = refused(json!(["b", "ANY_ORCHARD", null, -1, "cafe", "FullPrivacy"]));
        assert!(e.message.contains("negative"), "{}", e.message);
        let e = refused(json!(["b", "ANY_ORCHARD", null, null, "cafe", "FullPrivacy"]));
        assert!(e.message.contains("memo"), "{}", e.message);
    }

    /// No mature coinbase is -6 (as for transparent coinbase), not -4.
    #[test]
    fn no_mature_coinbase_is_insufficient_funds() {
        let e = shield_plan(vec![], 20).unwrap_err();
        assert_eq!(e.code, code::INSUFFICIENT_FUNDS);
        assert_eq!(shield_plan(vec![3, 9, 5, 1], 2).unwrap(), ((2, 14), (2, 4)));
        assert_eq!(shield_plan(vec![3, 9], 20).unwrap(), ((2, 12), (0, 0)));
    }

    /// The request's identity is its arguments: a retry hashes the same
    /// whatever coins are there, and a key claimed by 0.6.0 (which hashed
    /// the count it found) is still recognised, never a different request.
    #[test]
    fn a_retry_is_recognised_by_its_arguments() {
        let a = ShieldArgs { destination: "shield".into(), limit: 20 };
        let first = shield_work(7, &a).canonical_hash("z_shieldcoinbase");
        assert_eq!(shield_candidates(7, &a).next().unwrap().canonical_hash("z_shieldcoinbase"), first);
        // As 0.6.0 hashed a shielding of 3 coins found.
        let v060 = {
            use sha2::{Digest, Sha256};
            let pick = PqPick { key: Some(7), coinbase_only: true, limit: Some(3) };
            let mut h = Sha256::new();
            h.update(b"z_shieldcoinbase\0");
            h.update(format!("pqsend|Bonsai|shield|max|1|{pick:?}").as_bytes());
            hex::encode(h.finalize())
        };
        let hashes: Vec<String> = shield_candidates(7, &a).map(|w| w.canonical_hash("z_shieldcoinbase")).collect();
        assert_eq!(hashes.len(), 21);
        assert_eq!(hashes.iter().filter(|h| **h == v060).count(), 1, "the 0.6.0 key is found");
        assert!(!hashes[1..].contains(&first), "a 0.6.1 key is never taken for a 0.6.0 one");
        // Another key, destination or a smaller limit is another request.
        let other = ShieldArgs { destination: "shield".into(), limit: 2 };
        let theirs: Vec<String> = shield_candidates(7, &other).map(|w| w.canonical_hash("z_shieldcoinbase")).collect();
        assert!(!theirs.contains(&first) && !theirs.contains(&v060));
        assert_ne!(shield_work(8, &a).canonical_hash("z_shieldcoinbase"), first);
    }
}
