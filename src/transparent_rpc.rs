//! Transparent deposits: `validateaddress`, `listunspent` (which also lists
//! the unspent shielded notes, as zecd does), `z_shieldcoinbase` and
//! `zipherd_shield` (zipherd extension that shields every transparent deposit
//! into the wallet's shielded pool).

use std::sync::Arc;

use crate::net::Network;
use serde_json::{Value, json};
use zcash_client_backend::data_api::CoinbaseFilter;
use zcash_keys::address::Address;
use zcash_primitives::transaction::TxId;
use zcash_protocol::value::Zatoshis;
use zcash_transparent::address::TransparentAddress;

use crate::lean::{COINBASE_MATURITY, Pool};
use crate::lean_n::{NoteFilter, NoteRow};
use crate::rpc::{AppState, RpcError, code};
use crate::send_rpc::{self, Ctx, Work};
use crate::wallet;

fn param_err(msg: impl Into<String>) -> RpcError {
    RpcError::new(code::INVALID_PARAMETER, msg)
}

pub fn address_type(a: &Address) -> &'static str {
    match a {
        Address::Transparent(TransparentAddress::PublicKeyHash(_)) => "p2pkh",
        Address::Transparent(TransparentAddress::ScriptHash(_)) => "p2sh",
        Address::Sapling(_) => "sapling",
        // A unified address whose only receiver is post-quantum transparent.
        Address::Unified(ua)
            if ua.pq_transparent().is_some() && !ua.has_orchard() && !ua.has_sapling() && !ua.has_transparent() =>
        {
            "post_quantum"
        }
        Address::Unified(_) => "unified",
        Address::Tex(_) => "tex",
    }
}

/// `validateaddress "address"` with Bitcoin Core fields plus `address_type` and `ismine`.
pub async fn validateaddress(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let addr = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "address must be a string"))?;
    let network = state.config.chain.network();
    let Some(parsed) = crate::wallet::decode_address(&network, addr) else {
        return Ok(json!({"isvalid": false}));
    };
    let kind = address_type(&parsed);
    let receivers = crate::parity_rpc::receiver_types_of(&parsed);
    let owned = addr.to_string();
    let ismine = crate::rpc::with_w(state, move |w| {
        Ok(match &parsed {
            Address::Transparent(t) => w.transparent_receivers()?.contains_key(t),
            _ => w.owns_shielded(&network, &owned)?.is_some(),
        })
    })
    .await?;
    Ok(json!({
        "isvalid": true,
        "address": addr,
        "address_type": kind,
        "receiver_types": receivers,
        "isscript": kind == "p2sh",
        "ismine": ismine,
    }))
}

/// `None` for every address: omitted, null, `"*"` or an empty array (as in
/// Bitcoin Core and zcashd, an empty list filters nothing).
fn parse_taddrs(network: Network, v: Option<&Value>) -> Result<Option<Vec<TransparentAddress>>, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s == "*" => Ok(None),
        Some(Value::Array(a)) if a.is_empty() => Ok(None),
        Some(Value::String(s)) => match crate::wallet::decode_address(&network, s) {
            Some(Address::Transparent(t)) => Ok(Some(vec![t])),
            _ => Err(RpcError::new(code::INVALID_ADDRESS, format!("Not a transparent address of this network: {s}"))),
        },
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for v in a {
                let s = v.as_str().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "addresses must be strings"))?;
                match crate::wallet::decode_address(&network, s) {
                    Some(Address::Transparent(t)) => out.push(t),
                    _ => return Err(RpcError::new(code::INVALID_ADDRESS, format!("Not a transparent address: {s}"))),
                }
            }
            Ok(Some(out))
        }
        _ => Err(RpcError::new(code::TYPE_ERROR, "addresses must be \"*\", an address or an array")),
    }
}

fn opt_u32(v: Option<&Value>, default: u32, name: &str) -> Result<u32, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| RpcError::new(code::TYPE_ERROR, format!("{name} must be a non-negative integer"))),
    }
}

/// The transparent addresses and the (encoded) shielded addresses of a
/// `listunspent` address filter.
type AddrFilter = (Vec<TransparentAddress>, Vec<String>);

/// `listunspent`'s address filter when shielded notes are listed too: any
/// address of this network, split into transparent ones and (encoded)
/// shielded ones. `None` for every address, as [`parse_taddrs`]. A duplicate
/// is refused, as in Bitcoin Core and zecd.
fn parse_any_addrs(network: Network, v: Option<&Value>) -> Result<Option<AddrFilter>, RpcError> {
    let one;
    let list: &[Value] = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if s == "*" => return Ok(None),
        Some(Value::Array(a)) if a.is_empty() => return Ok(None),
        Some(s @ Value::String(_)) => {
            one = [s.clone()];
            &one
        }
        Some(Value::Array(a)) => a,
        _ => return Err(RpcError::new(code::TYPE_ERROR, "addresses must be \"*\", an address or an array")),
    };
    let (mut taddrs, mut shielded) = (Vec::new(), Vec::<String>::new());
    let mut seen = std::collections::HashSet::new();
    for v in list {
        let s = v.as_str().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "addresses must be strings"))?;
        let Some(parsed) = crate::wallet::decode_address(&network, s) else {
            return Err(RpcError::new(code::INVALID_ADDRESS, format!("Not an address of this network: {s}")));
        };
        if !seen.insert(s) {
            return Err(param_err(format!("Invalid parameter, duplicated address: {s}")));
        }
        match parsed {
            Address::Transparent(t) => taddrs.push(t),
            Address::Sapling(_) | Address::Unified(_) => shielded.push(s.to_string()),
            // A TEX address never receives into this wallet: it matches nothing.
            Address::Tex(_) => {}
        }
    }
    Ok(Some((taddrs, shielded)))
}

/// A shielded note as a `listunspent` entry, in Bitcoin Core's UTXO shape as
/// zecd lists it: `txid` and `vout` name the output (Sapling) or action
/// (Orchard, Ironwood) that created the note, `address` is the address it was
/// paid to (empty for change, and until history names one) and `pool` says
/// which pool. There is no `scriptPubKey` and no `generated`.
fn note_entry(n: &NoteRow, tip: u32, can_spend: bool) -> Value {
    let confirmations = tip.saturating_sub(n.height) + 1;
    // Sapling funds cannot be spent by this wallet, and shielded coinbase
    // only once it is mature.
    let spendable = can_spend && n.pool != Pool::Sapling && !(n.coinbase && confirmations < COINBASE_MATURITY);
    let address = if n.is_change { "" } else { n.address.as_deref().unwrap_or("") };
    json!({
        "txid": TxId::from_bytes(n.txid).to_string(),
        "vout": n.index,
        "address": address,
        "amount": wallet::zec_amount(Zatoshis::const_from_u64(n.value_zat)),
        "confirmations": confirmations,
        "spendable": spendable,
        "solvable": true,
        "safe": true,
        "pool": n.pool.name(),
    })
}

fn utxo_entry(o: &crate::wstore::UtxoRow, network: Network, spendable: bool, pool: bool) -> Value {
    let mut entry = json!({
        "txid": o.txid,
        "vout": o.vout,
        "address": Address::Transparent(o.address).encode(&network),
        "scriptPubKey": hex::encode(wallet::script_bytes(&o.address)),
        "amount": wallet::zec_amount(o.value),
        "confirmations": o.confirmations,
        "generated": o.coinbase,
        "spendable": spendable,
        "solvable": true,
        "safe": true,
    });
    if pool {
        entry["pool"] = json!("transparent");
    }
    entry
}

/// An output of a transaction not mined yet as a `listunspent` entry: 0
/// confirmations, never spendable (sends spend only mined funds), `safe`
/// only when the transaction is ours (Bitcoin Core: our own unconfirmed
/// change is safe, someone else's unconfirmed payment is not).
fn unmined_entry(o: &crate::lean_m::UnminedOutput, network: Network, pool: bool) -> Option<Value> {
    let txid = TxId::from_bytes(o.txid).to_string();
    let amount = wallet::zec_amount(Zatoshis::const_from_u64(o.value_zat));
    if o.pool == crate::lean_h::P_TRANSPARENT {
        let Some(Address::Transparent(t)) = crate::wallet::decode_address(&network, o.address.as_deref()?) else {
            return None;
        };
        let mut entry = json!({
            "txid": txid,
            "vout": o.index,
            "address": Address::Transparent(t).encode(&network),
            "scriptPubKey": hex::encode(wallet::script_bytes(&t)),
            "amount": amount,
            "confirmations": 0,
            "generated": false,
            "spendable": false,
            "solvable": true,
            "safe": o.trusted,
        });
        if pool {
            entry["pool"] = json!("transparent");
        }
        return Some(entry);
    }
    let pool = match o.pool {
        2 => Pool::Sapling,
        3 => Pool::Orchard,
        4 => Pool::Ironwood,
        _ => return None,
    };
    let address = if o.is_change { "" } else { o.address.as_deref().unwrap_or("") };
    Some(json!({
        "txid": txid,
        "vout": o.index,
        "address": address,
        "amount": amount,
        "confirmations": 0,
        "spendable": false,
        "solvable": true,
        "safe": o.trusted,
        "pool": pool.name(),
    }))
}

/// `listunspent ( minconf maxconf ["address",...] include_unsafe )`: the
/// wallet's unspent funds in Bitcoin Core's UTXO shape, as zecd answers it.
/// Transparent outputs come first, then one entry per unspent shielded note
/// (oldest first; see [`note_entry`]); every entry names its `pool`
/// (`"transparent"`, `"sapling"`, `"orchard"` or `"ironwood"`).
///
/// With `minconf` 0 the outputs to the wallet of transactions not mined yet
/// are listed too (node store), after the mined ones of their kind, with 0
/// confirmations and never `spendable`: sends spend only mined funds. Those
/// of our own transactions (change) are `safe`, a payment from someone else
/// is not; `include_unsafe` false (default true, as in Bitcoin Core and
/// zecd) leaves the unsafe ones out. Mined entries are always safe. Notes
/// held by an unmined send, an open PCZT or a mempool spend are left out, as
/// in `z_listunspent`. An address filter matches a note by the address it
/// was paid to, in any form; change matches no address.
///
/// With `listunspent_shielded = false` (and on the SDK store, which does not
/// list notes) only transparent outputs are listed, without `pool`: the
/// answer before shielded notes were added, as zcashd gives it.
pub async fn listunspent(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let minconf = opt_u32(params.first(), 1, "minconf")?;
    let maxconf = opt_u32(params.get(1), 9_999_999, "maxconf")?;
    let network = state.config.chain.network();
    let shielded = state.config.listunspent_shielded;
    let include_unsafe;
    // `None`: every address. Otherwise the transparent addresses asked for
    // and, when notes are listed, the shielded ones.
    let filter: Option<AddrFilter> = if shielded {
        include_unsafe = match params.get(3) {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "include_unsafe must be a boolean")),
        };
        parse_any_addrs(network, params.get(2))?
    } else {
        include_unsafe = params.get(3).and_then(Value::as_bool).unwrap_or(true);
        parse_taddrs(network, params.get(2))?.map(|t| (t, Vec::new()))
    };
    // A wallet without spending keys cannot spend them (zcashd and Bitcoin
    // Core report watch-only outputs so); they stay solvable.
    let spendable = !state.config.is_watch_only();
    crate::rpc::with_w(state, move |w| {
        let ours: Vec<TransparentAddress> = w.transparent_receivers()?.into_keys().collect();
        let addrs: Vec<TransparentAddress> = match &filter {
            Some((f, _)) => f.iter().filter(|a| ours.contains(a)).copied().collect(),
            None => ours,
        };
        let shielded = shielded && w.lists_notes();
        // Unmined outputs to us: only asked for with minconf 0.
        let unmined = if minconf == 0 { w.unmined_outputs()? } else { vec![] };
        let (unmined_t, unmined_z): (Vec<_>, Vec<_>) =
            unmined.iter().partition(|o| o.pool == crate::lean_h::P_TRANSPARENT);
        // Mined funds come from the stores as before, at 1 confirmation or more.
        let mined_minconf = minconf.max(1);
        let mut rows = Vec::new();
        for o in w.spendable_utxos(&addrs, mined_minconf)? {
            // Belt and braces: never report an output below the requested depth.
            if o.confirmations < mined_minconf || o.confirmations > maxconf {
                continue;
            }
            rows.push(utxo_entry(&o, network, spendable, shielded));
        }
        let encoded: Vec<String> = addrs.iter().map(|a| Address::Transparent(*a).encode(&network)).collect();
        rows.extend(
            unmined_t
                .iter()
                .filter(|o| o.address.as_ref().is_some_and(|a| encoded.contains(a)))
                .filter_map(|o| unmined_entry(o, network, shielded)),
        );
        let addresses = filter.as_ref().map(|(_, s)| s.clone());
        // An address filter naming no shielded address matches no note.
        if shielded && addresses.as_ref().is_none_or(|a| !a.is_empty()) {
            let by_address = addresses.is_some();
            if maxconf >= mined_minconf {
                let (tip, notes) = w.unspent_notes(&NoteFilter {
                    minconf: mined_minconf,
                    maxconf,
                    addresses: addresses.clone(),
                    include_held: false,
                })?;
                rows.reserve(notes.len());
                // Change is listed without an address, so no address matches it.
                rows.extend(
                    notes.iter().filter(|n| !(by_address && n.is_change)).map(|n| note_entry(n, tip, spendable)),
                );
            }
            // Unmined notes are listed at the form the note listings give, so
            // the filter is compared in that form too.
            let keys = match &addresses {
                Some(a) => Some(
                    a.iter()
                        .map(|s| Ok(w.receipt_key(s)?.unwrap_or_else(|| s.clone())))
                        .collect::<anyhow::Result<Vec<_>>>()?,
                ),
                None => None,
            };
            rows.extend(
                unmined_z
                    .iter()
                    .filter(|o| match &keys {
                        None => true,
                        Some(k) => !o.is_change && o.address.as_ref().is_some_and(|a| k.contains(a)),
                    })
                    .filter_map(|o| unmined_entry(o, network, true)),
            );
        }
        if !include_unsafe {
            rows.retain(|r| r["safe"] != json!(false));
        }
        Ok(Value::Array(rows))
    })
    .await
}

/// zcashd's and zecd's default `limit` for `z_shieldcoinbase`: at most this
/// many coinbase outputs are shielded by one call when none is given.
pub const SHIELD_COINBASE_DEFAULT_LIMIT: usize = 50;

/// `z_shieldcoinbase "fromaddress"|"*" "toaddress" ( fee limit "memo" "privacyPolicy" )`
/// → zcashd's object with an operation id. Shields up to `limit` mature
/// coinbase outputs of the source addresses, largest first, into one shielded
/// payment to `toaddress` of their total less the ZIP 317 fee, with no change.
///
/// - `toaddress`: `ANY_ORCHARD` (this wallet's own internal Orchard address,
///   so the coins arrive as change), a shielded or Unified Address of this
///   wallet, or another wallet's Unified Address with an Orchard receiver.
/// - `fee`: a number is accepted for compatibility and ignored; the ZIP 317
///   fee is paid, as zecd does.
/// - `limit`: default 50; 0 takes as many as fit one transaction. Never more
///   than fit under `max_tx_bytes` (and the wallet libraries' cap of 1,333).
/// - `memo`: hex, for the shielded output.
/// - `privacyPolicy`: default `AllowRevealedSenders`; a policy that does not
///   allow revealed senders is refused (shielding reveals the inputs).
///
/// The four summary values come from the selection made here, before the
/// operation starts; the build takes the same `limit` largest outputs.
/// Arguments are checked first, then the unlock (-13), then the funds (-6,
/// "Could not find any coinbase funds to shield."), as zecd orders them.
///
/// With an `Idempotency-Key` the request is identified by its arguments
/// (source, destination, memo and `limit`), not by what it found to shield:
/// a retry of a request the key already holds skips the funds check and
/// answers `{"opid"}` alone, whose operation reports the first call's txid.
pub async fn z_shieldcoinbase(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    let network = state.config.chain.network();
    if let Some(from) = params.first().and_then(Value::as_str).filter(|s| crate::pq_mining_rpc::is_bonsai(&network, s))
    {
        return crate::pq_mining_rpc::shieldcoinbase(state, ctx, params, from).await;
    }
    let from = parse_taddrs(network, params.first())?;
    let to = params
        .get(1)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "toaddress must be a string"))?;
    send_rpc::refuse_pq_target(network, to)?;
    send_rpc::requested_fee("z_shieldcoinbase", params.get(2))?;
    let limit = shield_limit(params.get(3))?.unwrap_or(usize::MAX).min(crate::tx_size::max_shield_inputs());
    let memo = send_rpc::parse_memo(params.get(4))?;
    shield_privacy(params.get(5))?;
    let to = shield_destination(state, to).await?;
    send_rpc::refuse_sapling_now(state, [to.as_str()]).await?;
    if state.keystore.seed().await.is_none() {
        return Err(RpcError::new(
            code::UNLOCK_NEEDED,
            "Error: Please enter the wallet passphrase with walletpassphrase first.",
        ));
    }
    let context = json!({ "fromaddress": params.first().cloned().unwrap_or(Value::Null), "toaddress": params.get(1).cloned().unwrap_or(Value::Null) });
    let work = |limit| Work::ShieldCoinbase { from: from.clone(), to: to.clone(), memo: memo.clone(), limit };
    // A retry under the same Idempotency-Key is answered from the key before
    // the funds are checked (the first call may have spent them): its
    // operation reports the first call's transaction. A 0.6.0 key hashed the
    // count it shielded (at most `limit`).
    let candidates =
        std::iter::once(work(limit)).chain((1..=limit).rev().map(|n| work(n).keyed_as_060("z_shieldcoinbase")));
    if let Some(retry) = send_rpc::key_replays(state, ctx, "z_shieldcoinbase", candidates)? {
        let opid = send_rpc::spawn_operation(state, ctx, "z_shieldcoinbase", params, context, retry).await;
        return Ok(json!({ "opid": opid }));
    }
    let plan = coinbase_plan(state, from.clone(), limit).await?;
    if plan.shielding.0 == 0 {
        return Err(RpcError::new(code::INSUFFICIENT_FUNDS, "Could not find any coinbase funds to shield."));
    }
    let opid = send_rpc::spawn_operation(state, ctx, "z_shieldcoinbase", params, context, work(limit)).await;
    Ok(json!({
        "remainingUTXOs": plan.remaining.0,
        "remainingValue": wallet::zec_amount(plan.remaining.1),
        "shieldingUTXOs": plan.shielding.0,
        "shieldingValue": wallet::zec_amount(plan.shielding.1),
        "opid": opid,
    }))
}

/// `limit`: `None` for 0 (as many as fit), else the count (default 50).
fn shield_limit(v: Option<&Value>) -> Result<Option<usize>, RpcError> {
    let n = match v {
        None | Some(Value::Null) => return Ok(Some(SHIELD_COINBASE_DEFAULT_LIMIT)),
        Some(v) => v.as_i64().ok_or_else(|| param_err("Invalid parameter, limit must be an integer"))?,
    };
    match n {
        0 => Ok(None),
        n if n < 0 => Err(param_err("Limit on maximum number of utxos cannot be negative")),
        n => Ok(Some(usize::try_from(n).unwrap_or(usize::MAX))),
    }
}

/// `privacyPolicy`: shielding coinbase reveals the source addresses and
/// amounts, so the policy must allow revealed senders; omitted, it does
/// (zcashd's default for this call).
pub(crate) fn shield_privacy(v: Option<&Value>) -> Result<(), RpcError> {
    if matches!(v, None | Some(Value::Null)) {
        return Ok(());
    }
    let policy = send_rpc::Privacy::parse(v)?;
    if !policy.allows_revealed_senders() {
        return Err(param_err(format!(
            "The specified privacy policy, {policy:?}, does not permit shielding coinbase funds (which reveals the \
             source addresses). Use \"AllowRevealedSenders\" or a weaker policy."
        )));
    }
    Ok(())
}

/// The encoded address the coins go to: `ANY_ORCHARD` is this wallet's own
/// internal Orchard address; otherwise a shielded address of this wallet, or
/// another wallet's Unified Address with an Orchard receiver (and no expiry).
async fn shield_destination(state: &Arc<AppState>, to: &str) -> Result<String, RpcError> {
    let network = state.config.chain.network();
    if to == "ANY_ORCHARD" {
        let ufvk = crate::rpc::with_w(state, |w| w.ufvk())
            .await?
            .ok_or_else(|| RpcError::new(code::WALLET_ERROR, "This wallet has no viewing key"))?;
        return crate::mining::consolidation_ua(&ufvk, network)
            .ok_or_else(|| RpcError::new(code::WALLET_ERROR, "This wallet has no Orchard viewing key"));
    }
    let shielded = match wallet::decode_address(&network, to) {
        None => return Err(param_err(format!("Invalid parameter, unknown address format: {to}"))),
        Some(Address::Sapling(_)) => true,
        Some(Address::Unified(ua)) => ua.has_orchard() || ua.has_sapling(),
        Some(Address::Transparent(_) | Address::Tex(_)) => false,
    };
    if !shielded {
        return Err(param_err(format!(
            "Invalid parameter, toaddress must have a shielded receiver (coinbase funds must be shielded when \
             spent): {to}"
        )));
    }
    if send_rpc::owns_address(state, to).await? {
        return Ok(to.to_string());
    }
    match crate::lean_pq::ironwood_receiver(&network, to) {
        Ok(Some(_)) => Ok(to.to_string()),
        Ok(None) => Err(param_err(format!(
            "Invalid parameter, toaddress must be ANY_ORCHARD, a shielded address of this wallet or a Unified \
             Address with an Orchard receiver: {to}"
        ))),
        Err(e) => Err(param_err(format!("{e:#}"))),
    }
}

/// What one `z_shieldcoinbase` takes and leaves: (count, value) of the
/// outputs it shields and of the eligible ones it leaves for the next call.
#[derive(Debug, PartialEq, Eq)]
struct CoinbasePlan {
    shielding: (usize, Zatoshis),
    remaining: (usize, Zatoshis),
}

/// Split the mature coinbase outputs `values` as the wallet libraries'
/// selection does: the `limit` largest are shielded.
fn split_coinbase(mut values: Vec<Zatoshis>, limit: usize) -> Result<CoinbasePlan, RpcError> {
    values.sort_unstable_by(|a, b| b.cmp(a));
    let n = limit.min(values.len());
    let sum = |v: &[Zatoshis]| {
        v.iter()
            .try_fold(Zatoshis::ZERO, |acc, z| acc + *z)
            .ok_or_else(|| RpcError::new(code::WALLET_ERROR, "value overflow"))
    };
    Ok(CoinbasePlan { shielding: (n, sum(&values[..n])?), remaining: (values.len() - n, sum(&values[n..])?) })
}

async fn coinbase_plan(
    state: &Arc<AppState>,
    from: Option<Vec<TransparentAddress>>,
    limit: usize,
) -> Result<CoinbasePlan, RpcError> {
    let network = state.config.chain.network();
    let values = crate::rpc::with_w(state, move |w| {
        let ours: Vec<TransparentAddress> = w.transparent_receivers()?.into_keys().collect();
        let addrs = match from.clone() {
            Some(a) => {
                if let Some(other) = a.iter().find(|t| !ours.contains(t)) {
                    return Ok(Err(Address::Transparent(*other).encode(&network)));
                }
                a
            }
            None => ours,
        };
        // Mature coinbase (the store applies the 100-block maturity), as the
        // build selects it.
        Ok(Ok(w.spendable_utxos(&addrs, 1)?.into_iter().filter(|o| o.coinbase).map(|o| o.value).collect::<Vec<_>>()))
    })
    .await?
    .map_err(|a| {
        RpcError::new(code::INVALID_ADDRESS, format!("Invalid from address, no payment source found for address {a}."))
    })?;
    split_coinbase(values, limit)
}

/// `zipherd_shield ( "fromaddress"|"*" )` → txid. Shields every spendable
/// transparent output (deposits and mature coinbase) into the wallet's shielded
/// pool, so it can be spent by sends. Honours `Idempotency-Key`.
pub async fn zipherd_shield(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    let from = parse_taddrs(state.config.chain.network(), params.first())?;
    let txid = send_rpc::execute(
        state,
        ctx,
        "zipherd_shield",
        params,
        Work::Shield { from, filter: CoinbaseFilter::AllTransparentOutputs, max_utxos: None, to: None },
    )
    .await?;
    Ok(json!(txid))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TADDR: &str = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";

    #[test]
    fn parses_transparent_address_lists() {
        let n = Network::TestNetwork;
        assert!(parse_taddrs(n, None).unwrap().is_none());
        assert!(parse_taddrs(n, Some(&json!("*"))).unwrap().is_none());
        assert_eq!(parse_taddrs(n, Some(&json!(TADDR))).unwrap().unwrap().len(), 1);
        assert_eq!(parse_taddrs(n, Some(&json!([TADDR, TADDR]))).unwrap().unwrap().len(), 2);
        // An empty array is every address, as in Bitcoin Core and zcashd.
        assert!(parse_taddrs(n, Some(&json!([]))).unwrap().is_none());
        assert_eq!(parse_taddrs(n, Some(&json!("nonsense"))).unwrap_err().code, code::INVALID_ADDRESS);
        assert_eq!(parse_taddrs(Network::MainNetwork, Some(&json!(TADDR))).unwrap_err().code, code::INVALID_ADDRESS);
    }

    #[test]
    fn the_largest_coinbase_outputs_are_shielded_and_the_rest_reported() {
        let z = |v: &[u64]| v.iter().map(|&n| Zatoshis::const_from_u64(n)).collect::<Vec<_>>();
        let zat = Zatoshis::const_from_u64;
        let p = split_coinbase(z(&[300, 100, 500, 200, 400]), 2).unwrap();
        assert_eq!(p, CoinbasePlan { shielding: (2, zat(900)), remaining: (3, zat(600)) });
        let p = split_coinbase(z(&[300, 100]), 50).unwrap();
        assert_eq!(p, CoinbasePlan { shielding: (2, zat(400)), remaining: (0, Zatoshis::ZERO) });
        let p = split_coinbase(vec![], 50).unwrap();
        assert_eq!(p.shielding.0, 0);
    }

    #[test]
    fn arguments_are_checked_as_zecd_checks_them() {
        // fee: null or a non-negative number, ignored (the shared send helper).
        let shield_fee = |v: Option<&Value>| send_rpc::requested_fee("z_shieldcoinbase", v);
        for ok in [None, Some(json!(null)), Some(json!(0)), Some(json!(0.0001)), Some(json!(1))] {
            assert!(shield_fee(ok.as_ref()).is_ok(), "{ok:?}");
        }
        for bad in [json!(-0.0001), json!("0.0001"), json!(true), json!(0.123456789)] {
            assert_eq!(shield_fee(Some(&bad)).unwrap_err().code, code::TYPE_ERROR, "{bad}");
        }
        // limit: 50 by default, 0 for as many as fit.
        assert_eq!(shield_limit(None).unwrap(), Some(SHIELD_COINBASE_DEFAULT_LIMIT));
        assert_eq!(shield_limit(Some(&json!(null))).unwrap(), Some(50));
        assert_eq!(shield_limit(Some(&json!(0))).unwrap(), None);
        assert_eq!(shield_limit(Some(&json!(7))).unwrap(), Some(7));
        for bad in [json!(-1), json!("5"), json!(1.5)] {
            assert_eq!(shield_limit(Some(&bad)).unwrap_err().code, code::INVALID_PARAMETER, "{bad}");
        }
        // memo: hex, at most 512 bytes (the shared send helper).
        let shield_memo = send_rpc::parse_memo;
        assert_eq!(shield_memo(None).unwrap(), None);
        assert_eq!(shield_memo(Some(&json!(""))).unwrap(), None);
        assert_eq!(shield_memo(Some(&json!("cafe"))).unwrap(), Some(vec![0xca, 0xfe]));
        assert!(shield_memo(Some(&json!("ab".repeat(512)))).is_ok());
        for bad in [json!("zz"), json!("abc"), json!("ab".repeat(513))] {
            assert_eq!(shield_memo(Some(&bad)).unwrap_err().code, code::INVALID_PARAMETER);
        }
        assert_eq!(shield_memo(Some(&json!(5))).unwrap_err().code, code::TYPE_ERROR);
        // privacyPolicy: must allow revealed senders; omitted it does.
        for ok in [
            None,
            Some(json!(null)),
            Some(json!("AllowRevealedSenders")),
            Some(json!("AllowLinkingAccountAddresses")),
            Some(json!("AllowFullyTransparent")),
            Some(json!("NoPrivacy")),
        ] {
            assert!(shield_privacy(ok.as_ref()).is_ok(), "{ok:?}");
        }
        for bad in ["FullPrivacy", "AllowRevealedAmounts", "AllowRevealedRecipients", "Bogus"] {
            assert_eq!(shield_privacy(Some(&json!(bad))).unwrap_err().code, code::INVALID_PARAMETER, "{bad}");
        }
    }

    /// The recorded testnet chain with mature coinbase outputs of 1 to 5 ZEC
    /// (and an immature one) at the account's first transparent address.
    fn coinbase_store(
        dir: &std::path::Path,
    ) -> (crate::lean::Store, Vec<zcash_keys::keys::UnifiedFullViewingKey>, u32) {
        use crate::difftest::{NET, fixture, lean_store, ufvks};
        let f = fixture();
        let keys = ufvks();
        let mut store = lean_store(&f, &keys, &dir.join("lean.sqlite"));
        let tip = f.blocks.last().unwrap().height as u32;
        store.chain_tip = Some(tip);
        store.ensure_gap(&NET).unwrap();
        let a = store.taddrs.iter().find(|a| a.account == 0 && a.scope == 0 && a.index == 0).unwrap().clone();
        let utxo = |n: u8, zec: u64, height: u32| crate::node_rpc::Utxo {
            address: a.encoded.clone(),
            txid: [n; 32],
            index: 0,
            script: a.script.clone(),
            value_zat: zec * 100_000_000,
            height,
        };
        let mut reported: Vec<_> = (1..=5).map(|n| utxo(n, u64::from(n), tip - 200)).collect();
        reported.push(utxo(9, 9, tip - 10)); // immature
        let coinbase = reported.iter().map(|u| ((u.txid, u.index), true)).collect();
        store.replace_utxos(&reported, &coinbase).unwrap();
        (store, keys, tip)
    }

    /// Regression (0.6.2 review): after a block, before the node's coin
    /// listing is read again, a coin our send spent in that block looked
    /// unspent once the send's hold expired. Its hold now lasts until a
    /// listing at or above the expiry still reports the coin.
    #[test]
    fn a_coin_hold_lasts_until_the_node_lists_coins_again() {
        use crate::difftest::NET;
        use crate::lean_db::LeanDb;
        use zcash_client_backend::data_api::InputSource;
        use zcash_client_backend::data_api::wallet::{ConfirmationsPolicy, TargetHeight, input_selection::LockFilter};
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _keys, tip) = coinbase_store(dir.path());
        let a = store.taddrs.iter().find(|a| a.account == 0 && a.scope == 0 && a.index == 0).unwrap().clone();
        let coin = crate::node_rpc::Utxo {
            address: a.encoded.clone(),
            txid: [0x70; 32],
            index: 0,
            script: a.script.clone(),
            value_zat: 2_000_000,
            height: tip - 50,
        };
        store.replace_utxos(std::slice::from_ref(&coin), &[(([0x70; 32], 0), false)].into()).unwrap();
        assert_eq!(store.utxos_checked_at, Some(tip));
        store.mark_utxos_pending([0x71; 32], tip + 5, &[([0x70; 32], 0)]).unwrap();
        // The scan moves 20 blocks on; the node has not been asked for coins yet.
        store.blocks.push_back((tip + 20, vec![0; 32], [0; 3]));
        store.chain_tip = Some(tip + 20);
        assert_eq!(store.verified_tip(), tip + 20);
        let listed = |store: &mut crate::lean::Store| {
            let db = LeanDb::new(store, NET);
            db.get_spendable_transparent_outputs_for_addresses(
                &[a.address],
                TargetHeight::from(zcash_protocol::consensus::BlockHeight::from_u32(tip + 21)),
                ConfirmationsPolicy::new_symmetrical(std::num::NonZeroU32::new(1).unwrap(), false),
                zcash_client_backend::data_api::CoinbaseFilter::AllTransparentOutputs,
                LockFilter::Unfiltered,
            )
            .unwrap()
            .len()
        };
        assert_eq!(listed(&mut store), 0, "still held: the send may be mined in the 20 blocks");
        let b = store.balances(0, crate::wallet::default_policy()).unwrap();
        assert_eq!(b.transparent_spendable, 0);
        assert_eq!(store.total_balance(0, 1).unwrap().0, 0);
        assert_eq!(store.spendable_totals(0, 1).transparent, 0);
        // Confirmations do not wait for the listing, only the hold does.
        assert!(store.utxo_held(store.utxos[0].pending, tip + 21));
        // A store from 0.6.1 has no listing height: held until the first one.
        store.utxos_checked_at = None;
        assert_eq!(listed(&mut store), 0, "no listing recorded yet");
        // One below the expiry is not enough either.
        store.utxos_checked_at = Some(tip + 4);
        assert_eq!(listed(&mut store), 0);
        // The node lists the coin again at the new tip: the send was not
        // mined by its expiry, so the hold is released.
        store.replace_utxos(std::slice::from_ref(&coin), &[(([0x70; 32], 0), false)].into()).unwrap();
        assert_eq!(listed(&mut store), 1);
        assert_eq!(store.balances(0, crate::wallet::default_policy()).unwrap().transparent_spendable, 2_000_000);
        // A node far behind the scan: depth counts from its chain (the coin
        // is 50 blocks below `tip`, so 6 confirmations at tip - 45).
        store.chain_tip = Some(tip - 45);
        store.utxos[0].pending = None;
        let depth = |store: &mut crate::lean::Store, minconf| {
            let db = LeanDb::new(store, NET);
            let all = zcash_client_backend::data_api::CoinbaseFilter::AllTransparentOutputs;
            let policy = ConfirmationsPolicy::new_symmetrical(std::num::NonZeroU32::new(minconf).unwrap(), false);
            let target = TargetHeight::from(zcash_protocol::consensus::BlockHeight::from_u32(tip + 21));
            db.get_spendable_transparent_outputs(&a.address, target, policy, all, LockFilter::Unfiltered).unwrap().len()
        };
        assert_eq!((depth(&mut store, 6), depth(&mut store, 7)), (1, 0));
        store.chain_tip = Some(tip + 20);
        store.mark_utxos_pending([0x71; 32], tip + 5, &[([0x70; 32], 0)]).unwrap();
        // Had it been mined, the listing drops the coin instead.
        store.replace_utxos(&[], &Default::default()).unwrap();
        assert_eq!(listed(&mut store), 0);
        // Listings past the expiry keep the hold for the reorg window: on a
        // shorter chain that has the coin back, the send may be mined again.
        store.replace_utxos(&[], &Default::default()).unwrap();
        store.chain_tip = Some(tip + 2);
        store.replace_utxos(std::slice::from_ref(&coin), &[(([0x70; 32], 0), false)].into()).unwrap();
        assert_eq!(listed(&mut store), 0, "held again on the shorter chain");
    }

    /// Regression (0.6.2 review): with the node behind the scan, transparent
    /// balances and the single-output lookup still judged depth, maturity
    /// and holds at the scanned height.
    #[test]
    fn coin_lookups_count_from_a_node_behind_the_scan() {
        use crate::difftest::NET;
        use crate::lean_db::{LeanAccountId, LeanDb};
        use zcash_client_backend::data_api::wallet::TargetHeight;
        use zcash_client_backend::data_api::{InputSource, WalletRead};
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _keys, tip) = coinbase_store(dir.path());
        let target = TargetHeight::from(zcash_protocol::consensus::BlockHeight::from_u32(tip + 1));
        let op = zcash_transparent::bundle::OutPoint::new([1; 32], 0);
        let look = |store: &mut crate::lean::Store| {
            let db = LeanDb::new(store, NET);
            let bal = db.get_transparent_balances(LeanAccountId(0), target, crate::wallet::default_policy()).unwrap();
            (
                bal.values().map(|(_, b)| u64::from(b.spendable_value())).sum::<u64>(),
                db.get_unspent_transparent_output(&op, target).unwrap().is_some(),
            )
        };
        assert!(look(&mut store).1 && look(&mut store).0 > 0, "mature at the scanned height");
        // The coinbase outputs at tip - 200 have 51 confirmations there.
        store.chain_tip = Some(tip - 150);
        assert_eq!(look(&mut store), (0, false), "immature on the node's chain");
        // A hold live on the node's chain, though expired at the scanned height.
        store.chain_tip = Some(tip - 5);
        store.utxos_checked_at = Some(tip);
        store.mark_utxos_pending([0x71; 32], tip - 2, &[([1; 32], 0)]).unwrap();
        assert!(!look(&mut store).1, "the send can still be mined");
    }

    /// The one-pass listing (`listunspent`) returns exactly what asking per
    /// address did: same outputs, same order, coinbase and not, an address
    /// with nothing, and one given twice.
    #[test]
    fn listing_all_addresses_in_one_pass_matches_per_address() {
        use crate::difftest::NET;
        use crate::lean_db::LeanDb;
        use zcash_client_backend::data_api::InputSource;
        use zcash_client_backend::data_api::wallet::{ConfirmationsPolicy, TargetHeight, input_selection::LockFilter};
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _keys, tip) = coinbase_store(dir.path());
        let addrs: Vec<_> = store.taddrs.iter().filter(|a| a.account == 0).take(4).cloned().collect();
        let mut reported = Vec::new();
        let mut coinbase = std::collections::HashMap::new();
        for (i, a) in addrs.iter().take(3).enumerate() {
            for n in 0..5u8 {
                let txid = [0x60 + i as u8 * 8 + n; 32];
                reported.push(crate::node_rpc::Utxo {
                    address: a.encoded.clone(),
                    txid,
                    index: u32::from(n % 2),
                    script: a.script.clone(),
                    value_zat: 100_000 * u64::from(n % 3 + 1),
                    height: tip - 150 + u32::from(n) * 30,
                });
                coinbase.insert((txid, u32::from(n % 2)), n == 1);
            }
        }
        store.replace_utxos(&reported, &coinbase).unwrap();
        let db = LeanDb::new(&mut store, NET);
        let target = TargetHeight::from(zcash_protocol::consensus::BlockHeight::from_u32(tip + 1));
        let list = |a: &[zcash_transparent::address::TransparentAddress], f| {
            db.get_spendable_transparent_outputs_for_addresses(
                a,
                target,
                ConfirmationsPolicy::new_symmetrical(std::num::NonZeroU32::new(1).unwrap(), false),
                f,
                LockFilter::Unfiltered,
            )
            .unwrap()
        };
        let per_address = |a: &[zcash_transparent::address::TransparentAddress], f| {
            a.iter()
                .flat_map(|x| {
                    db.get_spendable_transparent_outputs(
                        x,
                        target,
                        ConfirmationsPolicy::new_symmetrical(std::num::NonZeroU32::new(1).unwrap(), false),
                        f,
                        LockFilter::Unfiltered,
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>()
        };
        let mut asked: Vec<_> = addrs.iter().rev().map(|a| a.address).collect();
        asked.push(addrs[1].address);
        for f in [
            zcash_client_backend::data_api::CoinbaseFilter::AllTransparentOutputs,
            zcash_client_backend::data_api::CoinbaseFilter::CoinbaseOnly,
            zcash_client_backend::data_api::CoinbaseFilter::NonCoinbaseOnly,
        ] {
            let key = |v: Vec<zcash_client_backend::wallet::WalletTransparentOutput<_>>| {
                v.iter()
                    .map(|o| {
                        (o.outpoint().clone(), *o.recipient_address(), u64::from(o.txout().value()), o.mined_height())
                    })
                    .collect::<Vec<_>>()
            };
            let one = key(list(&asked, f));
            assert_eq!(one, key(per_address(&asked, f)));
            assert!(!one.is_empty(), "{f:?} {} utxos {:?}", one.len(), db.store.utxos.len());
        }
    }

    /// A transparent `z_mergetoaddress` pays the address it names (one of
    /// this wallet's): exactly the picked outputs, less the fee, to that
    /// receiver, with no change (it went to the internal address in 0.6.0).
    #[test]
    fn a_transparent_merge_pays_the_named_address() {
        use crate::difftest::NET;
        use crate::lean_db::{LeanAccountId, LeanDb, merge_to, propose_shield};
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, tip) = coinbase_store(dir.path());
        // The same outputs, as ordinary (non-coinbase) deposits, 200 deep.
        let a = store.taddrs.iter().find(|a| a.account == 0 && a.scope == 0 && a.index == 0).unwrap().clone();
        let reported: Vec<_> = (1..=3u8)
            .map(|n| crate::node_rpc::Utxo {
                address: a.encoded.clone(),
                txid: [0x40 + n; 32],
                index: 0,
                script: a.script.clone(),
                value_zat: u64::from(n) * 1_000_000,
                height: tip - 200,
            })
            .collect();
        let coinbase = reported.iter().map(|u| ((u.txid, u.index), false)).collect();
        store.replace_utxos(&reported, &coinbase).unwrap();
        let own = crate::mining::consolidation_ua(&keys[0], NET).unwrap();
        let to = wallet::decode_address(&NET, &own).unwrap();
        let mut db = LeanDb::new(&mut store, NET);
        let (shield, from) = propose_shield(
            &mut db,
            0,
            None,
            zcash_client_backend::data_api::CoinbaseFilter::NonCoinbaseOnly,
            zcash_protocol::value::Zatoshis::const_from_u64(10_000),
            Some(2),
        )
        .unwrap();
        let picked: Vec<u64> =
            shield.steps().first().transparent_inputs().iter().map(|i| u64::from(i.txout().value())).collect();
        let mut sorted = picked.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, vec![1_000_000, 2_000_000], "the two smallest (transparent_limit 2)");
        let p = merge_to(&mut db, LeanAccountId(0), &from, &shield, &to).unwrap();
        let step = p.steps().first();
        let mut spent: Vec<u64> = step.transparent_inputs().iter().map(|i| u64::from(i.txout().value())).collect();
        spent.sort_unstable();
        assert_eq!(spent, sorted, "exactly the picked outputs");
        assert!(step.shielded_inputs().is_none(), "no notes");
        let payments = step.transaction_request().payments();
        assert_eq!(payments.len(), 1);
        let pay = &payments[&0];
        assert_eq!(pay.recipient_address().encode(), own, "paid to the named address");
        let fee = u64::from(step.balance().fee_required());
        assert_eq!(u64::from(pay.amount().unwrap()), 3_000_000 - fee, "the inputs less the fee");
        let change: u64 = step.balance().proposed_change().iter().map(|c| u64::from(c.value())).sum();
        assert_eq!(change, 0, "no change value");
    }

    /// The destination, limit and memo reach the transaction: the largest
    /// coinbase outputs, one payment to the requested address (another
    /// wallet's Unified Address, or this wallet's own for ANY_ORCHARD) of
    /// their total less the fee, no change and no transparent output.
    #[test]
    fn coinbase_is_shielded_to_the_requested_address() {
        use crate::difftest::NET;
        use crate::lean_db::{LeanDb, propose_coinbase_shield};
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, tip) = coinbase_store(dir.path());
        let external = zcash_keys::keys::UnifiedSpendingKey::from_seed(&NET, &[9u8; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key()
            .default_address(zcash_keys::keys::UnifiedAddressRequest::SHIELDED)
            .unwrap()
            .0
            .encode(&NET);
        let own = crate::mining::consolidation_ua(&keys[0], NET).unwrap();
        let mut db = LeanDb::new(&mut store, NET);
        for (to, limit, memo) in [(&external, 2usize, Some(vec![0xab; 4])), (&own, 50, None)] {
            let addr = wallet::decode_address(&NET, to).unwrap();
            let memo = memo.map(|m| zcash_protocol::memo::MemoBytes::from_bytes(&m).unwrap());
            let p = propose_coinbase_shield(&mut db, 0, None, &addr, memo.clone(), limit).unwrap();
            let step = p.steps().first();
            let mut inputs: Vec<u64> = step.transparent_inputs().iter().map(|i| u64::from(i.txout().value())).collect();
            inputs.sort_unstable();
            let want: Vec<u64> = (1..=5u64).skip(5usize.saturating_sub(limit)).map(|n| n * 100_000_000).collect();
            assert_eq!(inputs, want, "the {limit} largest mature outputs");
            let payments = step.transaction_request().payments();
            assert_eq!(payments.len(), 1);
            let pay = &payments[&0];
            assert_eq!(pay.recipient_address().encode(), *to, "paid to the requested address");
            assert_eq!(pay.memo(), memo.as_ref());
            let fee = u64::from(step.balance().fee_required());
            assert_eq!(u64::from(pay.amount().unwrap()), inputs.iter().sum::<u64>() - fee);
            assert!(step.balance().proposed_change().is_empty(), "no change");
        }

        // Built and signed through the send path: the two inputs, no
        // transparent output.
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let seed = secrecy::SecretVec::new(
            bip0039::Mnemonic::<bip0039::English>::from_phrase(phrase).unwrap().to_seed("").to_vec(),
        );
        let work = Work::ShieldCoinbase { from: None, to: external.clone(), memo: Some(vec![1, 2]), limit: 2 };
        let job = work.into_job(NET).unwrap();
        let signed =
            crate::lean_db::build_signed(&mut db, 0, &seed, std::path::Path::new("/nonexistent"), job).unwrap();
        let tx = zcash_primitives::transaction::Transaction::read(
            &signed.raw[..],
            zcash_protocol::consensus::BranchId::for_height(
                &NET,
                zcash_protocol::consensus::BlockHeight::from_u32(tip + 1),
            ),
        )
        .unwrap();
        let t = tx.transparent_bundle().unwrap();
        assert_eq!((t.vin.len(), t.vout.len()), (2, 0));
    }

    #[test]
    fn the_idempotency_hash_covers_destination_limit_and_memo() {
        let w = |to: &str, memo: Option<Vec<u8>>, limit| {
            Work::ShieldCoinbase { from: None, to: to.into(), memo, limit }.canonical_hash("z_shieldcoinbase")
        };
        let base = w("a", None, 50);
        assert_eq!(base, w("a", None, 50));
        assert_ne!(base, w("b", None, 50));
        assert_ne!(base, w("a", Some(vec![1]), 50));
        assert_ne!(base, w("a", None, 49));
    }

    #[test]
    fn script_bytes_are_standard_p2pkh() {
        let Some(Address::Transparent(t)) = Address::decode(&Network::TestNetwork, TADDR) else { panic!() };
        let s = wallet::script_bytes(&t);
        assert_eq!(s.len(), 25);
        assert_eq!(&s[..3], &[0x76, 0xa9, 0x14]);
        assert_eq!(&s[23..], &[0x88, 0xac]);
    }
}
