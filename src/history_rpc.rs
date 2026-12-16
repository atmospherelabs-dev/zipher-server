//! `listtransactions`, `gettransaction`, `listsinceblock`,
//! `getreceivedbyaddress`, `listreceivedbyaddress`.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::history::{self, Filter};
use crate::rpc::{AppState, RpcError, code};
use crate::wallet;

/// Run `f` with a read-only history connection, the account id bytes and the
/// scanned tip.
pub(crate) async fn with_history<T: Send + 'static>(
    state: &Arc<AppState>,
    f: impl FnOnce(&dyn crate::wstore::WalletOps, u32) -> Result<T, RpcError> + Send + 'static,
) -> Result<T, RpcError> {
    crate::wstore::with_once(&state.config, &state.backend, move |w| {
        let tip = w.scanned_height()?.unwrap_or(0);
        Ok(f(w, tip))
    })
    .await
    .map_err(RpcError::from)?
}

impl From<rusqlite::Error> for RpcError {
    fn from(e: rusqlite::Error) -> Self {
        RpcError::new(code::WALLET_ERROR, format!("history query failed: {e}"))
    }
}

pub(crate) fn opt_usize(v: Option<&Value>, default: usize, name: &str) -> Result<usize, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .map(|n| n as usize)
            .ok_or_else(|| RpcError::new(code::TYPE_ERROR, format!("{name} must be a non-negative integer"))),
    }
}

/// `listtransactions ( "*" count skip include_watchonly )` → the most recent
/// `count` entries after skipping `skip`, oldest first (Bitcoin Core order).
pub async fn listtransactions(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    match params.first() {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) if s == "*" => {}
        _ => return Err(RpcError::new(code::INVALID_PARAMETER, "Labels are not supported; use \"*\"")),
    }
    let count = opt_usize(params.get(1), 10, "count")?;
    let skip = opt_usize(params.get(2), 0, "skip")?;
    with_history(state, move |w, tip| {
        let all = w.history(Filter::All)?;
        let end = all.len().saturating_sub(skip);
        let start = end.saturating_sub(count);
        let out =
            all[start..end].iter().map(|e| history::entry_json(w, e, tip, true)).collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Value::Array(out))
    })
    .await
}

/// `gettransaction "txid" ( include_watchonly verbose )`.
pub async fn gettransaction(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let txid = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "txid must be a string"))?;
    let internal = history::internal_bytes(txid)
        .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, "txid must be 64 hex characters"))?;
    let txid = txid.to_string();
    let (id, bytes) = (txid.clone(), internal.clone());
    let mut out = with_history(state, move |w, tip| {
        let entries = w.history(Filter::Txid(&internal))?;
        let raw = w.raw_tx(&internal)?;
        if entries.is_empty() && raw.is_none() {
            return Err(RpcError::new(code::INVALID_ADDRESS, "Invalid or non-wallet transaction id"));
        }
        let amount: i64 = entries.iter().map(|e| e.amount_zat).sum();
        let fee = entries.iter().find_map(|e| e.fee_zat);
        let details =
            entries.iter().map(|e| history::entry_json(w, e, tip, true)).collect::<anyhow::Result<Vec<_>>>()?;
        let mut out = json!({
            "txid": txid,
            "amount": zec_signed(amount),
            "details": details,
            "hex": raw.map(hex::encode),
        });
        let first = entries.first();
        if let (Some(e), Some(obj)) = (first, out.as_object_mut()) {
            obj.insert("confirmations".into(), json!(history::confirmations(e, tip)));
            if let Some(h) = e.mined_height {
                obj.insert("blockheight".into(), json!(h));
                obj.insert("blockhash".into(), json!(w.block_hash_hex(h)?));
            }
            if let Some(t) = e.block_time {
                obj.insert("blocktime".into(), json!(t));
                obj.insert("time".into(), json!(t));
            }
            if let Some(f) = fee {
                obj.insert("fee".into(), json!(zec_signed(f)));
            }
        }
        Ok(out)
    })
    .await?;
    // The node store keeps raw bytes only for our sends and unmined
    // transactions (`store_raw_txs = "own"`): the node gives the others.
    if out["hex"].is_null()
        && let Ok(b) = <[u8; 32]>::try_from(&bytes[..])
    {
        let parsed = zcash_protocol::TxId::from_bytes(b);
        match crate::chain::Backend::from_config(&state.config)?.fetch_tx(parsed).await {
            Ok(Some((raw, _))) => out["hex"] = json!(hex::encode(raw)),
            Ok(None) => {}
            Err(e) => tracing::debug!("gettransaction {id}: the node did not give its raw bytes: {e:#}"),
        }
    }
    Ok(out)
}

pub(crate) fn zec_signed(z: i64) -> f64 {
    let abs = wallet::zec_amount(
        zcash_protocol::value::Zatoshis::from_u64(z.unsigned_abs()).unwrap_or(zcash_protocol::value::Zatoshis::ZERO),
    );
    if z < 0 { -abs } else { abs }
}

/// `listsinceblock ( "blockhash" target_confirmations include_watchonly include_removed )`.
///
/// Returns entries mined after `blockhash` (or unmined) and `lastblock`, the
/// hash to pass next time so entries with fewer than `target_confirmations`
/// are returned again. A hash the wallet no longer has (reorged away, or
/// unknown) is refused, as in Bitcoin Core; the caller then re-reads from an
/// older checkpoint. Reversed deposits are reported by notifications.
pub async fn listsinceblock(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let since = match params.first() {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => Some(s.clone()),
        _ => return Err(RpcError::new(code::TYPE_ERROR, "blockhash must be a string")),
    };
    let target = opt_usize(params.get(1), 1, "target_confirmations")?;
    if target < 1 {
        return Err(RpcError::new(code::INVALID_PARAMETER, "Invalid parameter"));
    }
    with_history(state, move |w, tip| {
        let filter = match &since {
            None => Filter::All,
            Some(hash) => match w.height_of_block(hash)? {
                Some(h) => Filter::Since(h),
                None => return Err(RpcError::new(code::INVALID_ADDRESS, "Block not found")),
            },
        };
        let entries = w.history(filter)?;
        let txs = entries.iter().map(|e| history::entry_json(w, e, tip, true)).collect::<anyhow::Result<Vec<_>>>()?;
        // The checkpoint is where history is complete, not the scanned tip:
        // while full transactions are still being fetched (a backlog over
        // several passes), what a later pass adds below the tip would
        // otherwise be skipped by the next call. Confirmations still count
        // from the tip. No complete height yet: no checkpoint (null), so the
        // next call reads everything.
        let complete = match w.history_height()? {
            Some(h) => h.min(tip),
            None => return Ok(json!({"transactions": txs, "removed": [], "lastblock": null})),
        };
        let last_height = (complete + 1).saturating_sub(u32::try_from(target).unwrap_or(u32::MAX));
        Ok(json!({
            "transactions": txs,
            "removed": [],
            "lastblock": w.known_block_at_or_below(last_height)?.map(|(_, hash)| hash),
        }))
    })
    .await
}

/// What one address has received.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Received {
    pub amount_zat: i64,
    /// Confirmations of the most recent counted receive (Bitcoin Core).
    pub confirmations: i64,
    pub txids: Vec<String>,
}

/// The wallet's history without what arrived at its miner address (coinbase
/// and anything else paid there): that is the wallet's own, never a
/// customer's deposit.
pub fn customer_receives(
    w: &dyn crate::wstore::WalletOps,
    network: crate::net::Network,
) -> anyhow::Result<Vec<history::Entry>> {
    let mut all = w.history(Filter::All)?;
    if let Some(miner) = w.miner_address(network)? {
        all.retain(|e| crate::mining::not_at_miner(e, Some(miner.as_str())));
    }
    Ok(all)
}

/// Sum mined, non-change receives (including coinbase) per address, counting
/// only those with at least `minconf` confirmations.
pub fn received_by_address(entries: &[history::Entry], tip: u32, minconf: u32) -> BTreeMap<String, Received> {
    let mut out: BTreeMap<String, Received> = BTreeMap::new();
    for e in entries.iter().filter(|e| matches!(e.category, "receive" | "generate")) {
        let Some(addr) = &e.address else { continue };
        let conf = history::confirmations(e, tip);
        if conf < i64::from(minconf.max(1)) {
            continue;
        }
        let r = out.entry(addr.clone()).or_default();
        r.amount_zat += e.amount_zat;
        r.confirmations = if r.txids.is_empty() { conf } else { r.confirmations.min(conf) };
        if !r.txids.contains(&e.txid) {
            r.txids.push(e.txid.clone());
        }
    }
    out
}

fn minconf_arg(v: Option<&Value>) -> Result<u32, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(1),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "minconf must be a non-negative integer")),
    }
}

fn zec_value(zat: i64) -> Value {
    json!(wallet::zec_amount(
        zcash_protocol::value::Zatoshis::from_u64(zat.max(0) as u64).unwrap_or(zcash_protocol::value::Zatoshis::ZERO)
    ))
}

/// Every receiving address of the wallet: unified addresses handed out and
/// external transparent addresses (change addresses are not receiving
/// addresses).
async fn wallet_addresses(state: &Arc<AppState>) -> Result<Vec<String>, RpcError> {
    let network = state.config.chain.network();
    crate::rpc::with_w(state, move |w| {
        let mut out = w.handed_out_addresses()?;
        for (t, (scope, _)) in w.transparent_receivers()? {
            if scope == zcash_transparent::keys::TransparentKeyScope::EXTERNAL {
                out.push(zcash_keys::address::Address::Transparent(t).encode(&network));
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    })
    .await
}

/// `getreceivedbyaddress "address" ( minconf )` → total received, in ZEC.
pub async fn getreceivedbyaddress(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let address = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "address must be a string"))?
        .to_string();
    let minconf = minconf_arg(params.get(1))?;
    let network = state.config.chain.network();
    if zcash_keys::address::Address::decode(&network, &address).is_none() {
        return Err(RpcError::new(code::INVALID_ADDRESS, "Invalid Zcash address"));
    }
    let addrs = wallet_addresses(state).await?;
    // One of our shielded addresses may be named with any set of receivers.
    let address = {
        let given = address;
        crate::rpc::with_w(state, move |w| w.reported_address(&given)).await?
    };
    if !addrs.contains(&address) {
        return Err(RpcError::new(code::WALLET_ERROR, "Address not found in wallet"));
    }
    with_history(state, move |w, tip| {
        let all = customer_receives(w, network)?;
        let total = received_by_address(&all, tip, minconf).get(&address).map(|r| r.amount_zat).unwrap_or(0);
        Ok(zec_value(total))
    })
    .await
}

/// `listreceivedbyaddress ( minconf include_empty include_watchonly "address_filter" )`.
pub async fn listreceivedbyaddress(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let minconf = minconf_arg(params.first())?;
    let include_empty = params.get(1).and_then(Value::as_bool).unwrap_or(false);
    let filter = match params.get(3) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "address_filter must be a string")),
    };
    let network = state.config.chain.network();
    let addrs = wallet_addresses(state).await?;
    with_history(state, move |w, tip| {
        let all = customer_receives(w, network)?;
        let received = received_by_address(&all, tip, minconf);
        let filter = filter.map(|f| w.reported_address(&f)).transpose()?;
        // The miner address is the wallet's own, not a customer's.
        let miner = w.miner_address(network)?;
        let addrs: Vec<String> = addrs.iter().filter(|a| Some(*a) != miner.as_ref()).cloned().collect();
        let mut rows = Vec::new();
        for addr in &addrs {
            if filter.as_ref().is_some_and(|f| f != addr) {
                continue;
            }
            let r = received.get(addr);
            if r.is_none() && !include_empty {
                continue;
            }
            let r = r.cloned().unwrap_or_default();
            rows.push(json!({
                "address": addr,
                "amount": zec_value(r.amount_zat),
                "confirmations": r.confirmations,
                "label": "",
                "txids": r.txids,
            }));
        }
        Ok(Value::Array(rows))
    })
    .await
}

#[cfg(test)]
mod received_tests {
    use super::*;
    use crate::history::Entry;

    fn e(txid: &str, addr: &str, cat: &'static str, mined: Option<u32>, zat: i64) -> Entry {
        Entry {
            txid: txid.into(),
            mined_height: mined,
            block_time: None,
            expired: false,
            coinbase: cat == "generate",
            category: cat,
            address: Some(addr.into()),
            amount_zat: zat,
            fee_zat: None,
            vout: 0,
            pool: "orchard",
            memo: None,
        }
    }

    #[test]
    fn sums_confirmed_receives_per_address() {
        let entries = [
            e("a", "A", "receive", Some(100), 5),
            e("b", "A", "receive", Some(109), 7),
            e("c", "A", "receive", None, 100),     // unmined: never counted
            e("d", "A", "send", Some(100), -3),    // sends are not receives
            e("f", "B", "generate", Some(50), 11), // coinbase counts
            e("g", "B", "receive", Some(110), 13), // 1 confirmation
        ];
        let r = received_by_address(&entries, 110, 1);
        assert_eq!(r["A"], Received { amount_zat: 12, confirmations: 2, txids: vec!["a".into(), "b".into()] });
        assert_eq!(r["B"].amount_zat, 24);
        assert_eq!(r["B"].confirmations, 1);
        let deep = received_by_address(&entries, 110, 10);
        assert_eq!(deep["A"].amount_zat, 5);
        assert_eq!(deep["B"].amount_zat, 11);
        // minconf 0 is treated as 1: unmined receives are never credited.
        assert_eq!(received_by_address(&entries, 110, 0)["A"].amount_zat, 12);
    }
}
