//! Transparent deposits: `validateaddress`, `listunspent`, `z_shieldcoinbase`
//! and `zipherd_shield` (zipherd extension that shields every transparent
//! deposit into the wallet's shielded pool).

use std::sync::Arc;

use crate::net::Network;
use serde_json::{Value, json};
use zcash_client_backend::data_api::CoinbaseFilter;
use zcash_keys::address::Address;
use zcash_transparent::address::TransparentAddress;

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
    let owned = addr.to_string();
    let ismine = crate::rpc::with_w(state, move |w| {
        Ok(match &parsed {
            Address::Transparent(t) => w.transparent_receivers()?.contains_key(t),
            _ => w.handed_out_addresses()?.contains(&owned),
        })
    })
    .await?;
    Ok(json!({
        "isvalid": true,
        "address": addr,
        "address_type": kind,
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

/// `listunspent ( minconf maxconf ["address",...] )` over the wallet's
/// transparent outputs: the deposit view exchanges poll. Shielded notes are
/// not listed (they have no address-level outpoints).
pub async fn listunspent(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    // Bitcoin Core and zcashd callers pass 0. Unmined outputs are never
    // listed (a deposit view must not show what may not confirm), so 0 answers
    // as 1, like `getreceivedbyaddress`.
    let minconf = opt_u32(params.first(), 1, "minconf")?.max(1);
    let maxconf = opt_u32(params.get(1), 9_999_999, "maxconf")?;
    let network = state.config.chain.network();
    let filter = parse_taddrs(network, params.get(2))?;
    // A wallet without spending keys cannot spend them (zcashd and Bitcoin
    // Core report watch-only outputs so); they stay solvable.
    let spendable = !state.config.is_watch_only();
    crate::rpc::with_w(state, move |w| {
        let ours: Vec<TransparentAddress> = w.transparent_receivers()?.into_keys().collect();
        let addrs: Vec<TransparentAddress> = match filter.clone() {
            Some(f) => f.into_iter().filter(|a| ours.contains(a)).collect(),
            None => ours,
        };
        let mut rows = Vec::new();
        for o in w.spendable_utxos(&addrs, minconf)? {
            // Belt and braces: never report an output below the requested depth.
            if o.confirmations < minconf || o.confirmations > maxconf {
                continue;
            }
            rows.push(json!({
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
            }));
        }
        Ok(Value::Array(rows))
    })
    .await
}

/// `z_shieldcoinbase "fromaddress" "toaddress" ( fee limit )` → zcashd-shaped
/// object with an operation id. Shields mature coinbase into this wallet.
pub async fn z_shieldcoinbase(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    let network = state.config.chain.network();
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
        Work::Shield { from, filter: CoinbaseFilter::CoinbaseOnly },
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
        Work::Shield { from, filter: CoinbaseFilter::AllTransparentOutputs },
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
