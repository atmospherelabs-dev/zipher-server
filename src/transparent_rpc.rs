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

/// `z_shieldcoinbase "fromaddress" "toaddress" ( fee limit )` → zcashd-shaped
/// object with an operation id. Shields mature coinbase into this wallet.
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
    if to != "ANY_ORCHARD" && !send_rpc::owns_address(state, to).await? {
        return Err(RpcError::new(
            code::INVALID_ADDRESS,
            "toaddress must be ANY_ORCHARD or a shielded address of this wallet",
        ));
    }
    match params.get(2) {
        None | Some(Value::Null) => {}
        _ => return Err(param_err("Fees follow ZIP 317 and cannot be set")),
    }
    let (count, value) = coinbase_summary(state, from.clone()).await?;
    if count == 0 {
        return Err(RpcError::new(code::WALLET_ERROR, "Could not find any coinbase funds to shield."));
    }
    let opid = send_rpc::spawn_operation(
        state,
        ctx,
        "z_shieldcoinbase",
        params,
        json!({ "fromaddress": params.first().cloned().unwrap_or(Value::Null), "toaddress": to }),
        Work::Shield { from, filter: CoinbaseFilter::CoinbaseOnly, max_utxos: None },
    )
    .await;
    Ok(json!({
        "remainingUTXOs": 0,
        "remainingValue": 0.0,
        "shieldingUTXOs": count,
        "shieldingValue": wallet::zec_amount(value),
        "opid": opid,
    }))
}

async fn coinbase_summary(
    state: &Arc<AppState>,
    from: Option<Vec<TransparentAddress>>,
) -> Result<(usize, zcash_protocol::value::Zatoshis), RpcError> {
    crate::rpc::with_w(state, move |w| {
        let addrs = match from.clone() {
            Some(a) => a,
            None => w.transparent_receivers()?.into_keys().collect(),
        };
        // Mature coinbase at the default depth (the store applies maturity).
        let outs: Vec<_> = w.spendable_utxos(&addrs, 10)?.into_iter().filter(|o| o.coinbase).collect();
        let total = outs
            .iter()
            .try_fold(zcash_protocol::value::Zatoshis::ZERO, |acc, o| acc + o.value)
            .ok_or_else(|| anyhow::anyhow!("value overflow"))?;
        Ok((outs.len(), total))
    })
    .await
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
        Work::Shield { from, filter: CoinbaseFilter::AllTransparentOutputs, max_utxos: None },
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
    fn script_bytes_are_standard_p2pkh() {
        let Some(Address::Transparent(t)) = Address::decode(&Network::TestNetwork, TADDR) else { panic!() };
        let s = wallet::script_bytes(&t);
        assert_eq!(s.len(), 25);
        assert_eq!(&s[..3], &[0x76, 0xa9, 0x14]);
        assert_eq!(&s[23..], &[0x88, 0xac]);
    }
}
