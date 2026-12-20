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

/// zcashd's `includeWatchonly`: a boolean, or omitted/null. Accepted and
/// not a filter (as zecd): a watch-only wallet's entries all involve its
/// viewing key, so they are listed either way and marked
/// `involvesWatchonly` (see [`mark_watch_only`]).
pub(crate) fn watch_only_arg(v: Option<&Value>, name: &str) -> Result<(), RpcError> {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(_)) => Ok(()),
        Some(_) => Err(RpcError::new(code::TYPE_ERROR, format!("{name} must be a boolean"))),
    }
}

/// zcashd's `asOfHeight`: omitted, null or -1 mean the current chain. A past
/// height is refused (-8): zipherd keeps no history as of an earlier height,
/// and answering with today's data would be silently wrong.
pub(crate) fn as_of_height_arg(v: Option<&Value>) -> Result<(), RpcError> {
    match v {
        None | Some(Value::Null) => Ok(()),
        Some(v) if v.as_i64() == Some(-1) => Ok(()),
        Some(v) if v.is_i64() || v.is_u64() => Err(RpcError::new(
            code::INVALID_PARAMETER,
            "asOfHeight is not supported: omit it or pass -1 for the current chain",
        )),
        Some(_) => Err(RpcError::new(code::TYPE_ERROR, "asOfHeight must be an integer")),
    }
}

/// zcashd's `involvesWatchonly` on each entry of a watch-only wallet (one
/// that tracks a viewing key and holds no spending key).
fn mark_watch_only(entries: &mut [Value], watch_only: bool) {
    if watch_only {
        for e in entries.iter_mut().filter_map(Value::as_object_mut) {
            e.insert("involvesWatchonly".into(), json!(true));
        }
    }
}

/// `listtransactions ( "*" count skip include_watchonly asOfHeight )` → the
/// most recent `count` entries after skipping `skip`, oldest first (Bitcoin
/// Core order).
pub async fn listtransactions(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    match params.first() {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) if s == "*" => {}
        _ => return Err(RpcError::new(code::INVALID_PARAMETER, "Labels are not supported; use \"*\"")),
    }
    let count = opt_usize(params.get(1), 10, "count")?;
    let skip = opt_usize(params.get(2), 0, "skip")?;
    watch_only_arg(params.get(3), "include_watchonly")?;
    as_of_height_arg(params.get(4))?;
    let watch_only = state.config.is_watch_only();
    with_history(state, move |w, tip| {
        let all = w.history(Filter::All)?;
        let end = all.len().saturating_sub(skip);
        let start = end.saturating_sub(count);
        let mut out =
            all[start..end].iter().map(|e| history::entry_json(w, e, tip, true)).collect::<anyhow::Result<Vec<_>>>()?;
        mark_watch_only(&mut out, watch_only);
        Ok(Value::Array(out))
    })
    .await
}

/// The version of a serialized transaction (zcashd's `version`: the header
/// without the overwintered flag).
fn tx_version(raw: &[u8]) -> Option<u32> {
    let header = u32::from_le_bytes(raw.get(..4)?.try_into().ok()?);
    Some(header & 0x7FFF_FFFF)
}

/// `gettransaction "txid" ( include_watchonly verbose asOfHeight )`.
pub async fn gettransaction(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let txid = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "txid must be a string"))?;
    let internal = history::internal_bytes(txid)
        .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, "txid must be 64 hex characters"))?;
    watch_only_arg(params.get(1), "include_watchonly")?;
    match params.get(2) {
        None | Some(Value::Null) | Some(Value::Bool(_)) => {}
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "verbose must be a boolean")),
    }
    as_of_height_arg(params.get(3))?;
    let watch_only = state.config.is_watch_only();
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
        let mut details =
            entries.iter().map(|e| history::entry_json(w, e, tip, true)).collect::<anyhow::Result<Vec<_>>>()?;
        mark_watch_only(&mut details, watch_only);
        let mut out = serde_json::Map::new();
        out.insert("txid".into(), json!(txid));
        out.insert("amount".into(), json!(zec_signed(amount)));
        out.insert("amountZat".into(), json!(amount));
        if let Some(f) = fee {
            out.insert("fee".into(), json!(zec_signed(f)));
        }
        // The transaction's own fields come from any of its entries; one
        // with none listed (all change, e.g. a shielding) from its height.
        let tx = match entries.first() {
            Some(e) => e.clone(),
            None => {
                let parsed = <[u8; 32]>::try_from(&internal[..]).map(zcash_protocol::TxId::from_bytes).ok();
                let mined_height = parsed.map(|t| w.tx_height(&t)).transpose()?.flatten();
                history::Entry {
                    txid: txid.clone(),
                    mined_height,
                    block_time: None,
                    expired: false,
                    coinbase: false,
                    category: "",
                    address: None,
                    amount_zat: 0,
                    fee_zat: None,
                    vout: 0,
                    pool: "",
                    memo: None,
                    meta: history::TxMeta::default(),
                }
            }
        };
        out.insert("confirmations".into(), json!(history::confirmations(&tx, tip)));
        out.insert("status".into(), json!(history::status(&tx)));
        if let Some(e) = tx.meta.expiry_height {
            out.insert("expiryheight".into(), json!(e));
        }
        history::push_tx_fields(&mut out, &tx, history::entry_block_hash(&tx, |h| w.block_hash_hex(h))?);
        if watch_only {
            out.insert("involvesWatchonly".into(), json!(true));
        }
        out.insert("details".into(), Value::Array(details));
        out.insert("hex".into(), json!(raw.map(hex::encode)));
        Ok(Value::Object(out))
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
    if let Some(v) = out["hex"].as_str().and_then(|h| hex::decode(h).ok()).and_then(|raw| tx_version(&raw)) {
        out["version"] = json!(v);
    }
    Ok(out)
}

pub(crate) fn zec_signed(z: i64) -> f64 {
    let abs = wallet::zec_amount(
        zcash_protocol::value::Zatoshis::from_u64(z.unsigned_abs()).unwrap_or(zcash_protocol::value::Zatoshis::ZERO),
    );
    if z < 0 { -abs } else { abs }
}

/// A well-formed block hash: 64 hex characters.
fn well_formed_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The checkpoint `listsinceblock` returns when it has no block to name:
/// zecd's (and Bitcoin Core's) null hash. Passed back, it is a well-formed
/// hash the wallet does not know, so the next call replays all history.
const NO_CHECKPOINT: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// `listsinceblock ( "blockhash" target_confirmations include_watchonly include_removed include_change asOfHeight )`.
///
/// Returns entries mined after `blockhash` (or unmined) and `lastblock`, the
/// hash to pass next time so entries with fewer than `target_confirmations`
/// are returned again. A well-formed hash the wallet does not know (reorged
/// away, older than the blocks it keeps, or never seen) replays all the
/// history the wallet keeps, as zecd and zcashd do: a lower checkpoint only
/// reports entries again, so a poller restarting from an old cursor never
/// wedges (crediting must be idempotent by txid, pool and vout). A malformed
/// hash is still -5. Reversed deposits are reported by notifications.
pub async fn listsinceblock(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let since = match params.first() {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) if well_formed_hash(s) => Some(s.clone()),
        Some(Value::String(_)) => return Err(RpcError::new(code::INVALID_ADDRESS, "Block not found")),
        _ => return Err(RpcError::new(code::TYPE_ERROR, "blockhash must be a string")),
    };
    let target = opt_usize(params.get(1), 1, "target_confirmations")?;
    if target < 1 {
        return Err(RpcError::new(code::INVALID_PARAMETER, "Invalid parameter"));
    }
    watch_only_arg(params.get(2), "include_watchonly")?;
    let include_removed = match params.get(3) {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "include_removed must be a boolean")),
    };
    match params.get(4) {
        None | Some(Value::Null) | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => {
            return Err(RpcError::new(code::INVALID_PARAMETER, "includeChange must be set to false"));
        }
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "includeChange must be a boolean")),
    }
    as_of_height_arg(params.get(5))?;
    let watch_only = state.config.is_watch_only();
    with_history(state, move |w, tip| {
        let filter = match &since {
            None => Filter::All,
            Some(hash) => match w.height_of_block(hash)? {
                Some(h) => Filter::Since(h),
                None => Filter::All,
            },
        };
        let entries = w.history(filter)?;
        let mut txs =
            entries.iter().map(|e| history::entry_json(w, e, tip, true)).collect::<anyhow::Result<Vec<_>>>()?;
        mark_watch_only(&mut txs, watch_only);
        // The checkpoint is where history is complete, not the scanned tip:
        // while full transactions are still being fetched (a backlog over
        // several passes), what a later pass adds below the tip would
        // otherwise be skipped by the next call. Confirmations still count
        // from the tip. No complete height yet, or no block known at or
        // below it: the null hash, so the next call reads everything.
        let lastblock = match w.history_height()? {
            Some(h) => {
                let complete = h.min(tip);
                let last_height = (complete + 1).saturating_sub(u32::try_from(target).unwrap_or(u32::MAX));
                w.known_block_at_or_below(last_height)?.map(|(_, hash)| hash)
            }
            None => None,
        };
        let mut out = serde_json::Map::new();
        out.insert("transactions".into(), Value::Array(txs));
        if include_removed {
            out.insert("removed".into(), json!([]));
        }
        out.insert("lastblock".into(), json!(lastblock.unwrap_or_else(|| NO_CHECKPOINT.to_string())));
        Ok(Value::Object(out))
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

/// Transparent coinbase needs this many confirmations to be spent.
const COINBASE_MATURITY: i64 = 100;

/// Sum non-change receives (including coinbase) per address, counting only
/// those with at least `minconf` confirmations: with 0, receives still in the
/// mempool count too (as in zcashd and zecd; seeing a deposit is not
/// crediting it). Expired transactions never count. Immature transparent
/// and Bonsai coinbase is left out unless `include_immature_coinbase`
/// (zecd's rule); shielded coinbase has no maturity rule and always counts.
pub fn received_by_address(
    entries: &[history::Entry],
    tip: u32,
    minconf: u32,
    include_immature_coinbase: bool,
) -> BTreeMap<String, Received> {
    let mut out: BTreeMap<String, Received> = BTreeMap::new();
    for e in entries.iter().filter(|e| matches!(e.category, "receive" | "generate")) {
        let Some(addr) = &e.address else { continue };
        let conf = history::confirmations(e, tip);
        if conf < i64::from(minconf) || conf < 0 {
            continue;
        }
        // A Bonsai (post-quantum) coinbase output matures as a transparent one.
        let matures = matches!(e.pool, "transparent" | "post_quantum");
        if e.coinbase && matures && conf < COINBASE_MATURITY && !include_immature_coinbase {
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

/// Rewrite each receive's address to its receipt key
/// ([`crate::wstore::WalletOps::receipt_key`]), so the forms of one address
/// (the one handed out, the receiver paid on its own) are summed as one.
fn key_receives(w: &dyn crate::wstore::WalletOps, entries: &mut [history::Entry]) -> anyhow::Result<()> {
    let mut keys: std::collections::HashMap<String, String> = Default::default();
    for e in entries.iter_mut().filter(|e| matches!(e.category, "receive" | "generate")) {
        let Some(a) = &mut e.address else { continue };
        if !keys.contains_key(a.as_str()) {
            let k = w.receipt_key(a)?.unwrap_or_else(|| a.clone());
            keys.insert(a.clone(), k);
        }
        a.clone_from(&keys[a.as_str()]);
    }
    Ok(())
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

fn bool_arg(v: Option<&Value>, name: &str) -> Result<bool, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(RpcError::new(code::TYPE_ERROR, format!("{name} must be a boolean"))),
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

/// `getreceivedbyaddress "address" ( minconf include_immature_coinbase )` →
/// total received, in ZEC.
///
/// The third argument is zecd's `include_immature_coinbase`; zcashd's
/// `inZat` at the same position is not supported (`listreceivedbyaddress`
/// gives `amountZat`). An address made of this wallet's receivers at one
/// diversifier index matches in any form (the address handed out, the
/// receivers on their own, every receiver the key has there), as in zecd; a
/// bare transparent address is its own. Any other address is refused with
/// -4, as zecd does (zcashd answers 0 for someone else's address).
pub async fn getreceivedbyaddress(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let address = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "address must be a string"))?
        .to_string();
    let minconf = minconf_arg(params.get(1))?;
    let include_immature_coinbase = bool_arg(params.get(2), "include_immature_coinbase")?;
    let network = state.config.chain.network();
    if crate::wallet::decode_address(&network, &address).is_none() {
        return Err(RpcError::new(code::INVALID_ADDRESS, "Invalid Zcash address"));
    }
    let addrs = wallet_addresses(state).await?;
    with_history(state, move |w, tip| {
        let key = w.receipt_key(&address)?;
        if key.is_none() && !addrs.contains(&address) {
            return Err(RpcError::new(code::WALLET_ERROR, "Address not found in wallet"));
        }
        let key = key.unwrap_or(address);
        let mut all = customer_receives(w, network)?;
        key_receives(w, &mut all)?;
        let total = received_by_address(&all, tip, minconf, include_immature_coinbase)
            .get(&key)
            .map(|r| r.amount_zat)
            .unwrap_or(0);
        Ok(zec_value(total))
    })
    .await
}

/// `listreceivedbyaddress ( minconf include_empty include_watchonly "address_filter" include_immature_coinbase asOfHeight )`.
///
/// An empty `address_filter` is no filter (zcashd requires `""` there); any
/// form of one of our addresses selects it, as in `getreceivedbyaddress`.
/// Each address is listed once, in the form the note listings give it, with
/// what it received (`amount`, and `amountZat` in zatoshis as zcashd adds).
/// The miner address is left out: what arrives there is the wallet's own.
pub async fn listreceivedbyaddress(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let minconf = minconf_arg(params.first())?;
    let include_empty = params.get(1).and_then(Value::as_bool).unwrap_or(false);
    watch_only_arg(params.get(2), "include_watchonly")?;
    as_of_height_arg(params.get(5))?;
    let filter = match params.get(3) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "address_filter must be a string")),
    };
    let include_immature_coinbase = bool_arg(params.get(4), "include_immature_coinbase")?;
    let network = state.config.chain.network();
    let addrs = wallet_addresses(state).await?;
    with_history(state, move |w, tip| {
        let mut all = customer_receives(w, network)?;
        key_receives(w, &mut all)?;
        let received = received_by_address(&all, tip, minconf, include_immature_coinbase);
        let key = |a: &str| -> Result<String, RpcError> { Ok(w.receipt_key(a)?.unwrap_or_else(|| a.to_string())) };
        // The miner address is the wallet's own, not a customer's.
        let miner = match w.miner_address(network)? {
            Some(m) => vec![key(&m)?, m],
            None => vec![],
        };
        let filter = filter.as_deref().map(key).transpose()?;
        // What received, and with `include_empty` every receiving address.
        let mut universe: std::collections::BTreeSet<String> = received.keys().cloned().collect();
        if include_empty {
            for a in &addrs {
                universe.insert(key(a)?);
            }
        }
        let mut rows = Vec::new();
        for addr in universe {
            if miner.contains(&addr) || filter.as_ref().is_some_and(|f| *f != addr) {
                continue;
            }
            let r = received.get(&addr).cloned().unwrap_or_default();
            rows.push(json!({
                "address": addr,
                "amount": zec_value(r.amount_zat),
                "amountZat": r.amount_zat.max(0),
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
            meta: Default::default(),
        }
    }

    #[test]
    fn sums_confirmed_receives_per_address() {
        let entries = [
            e("a", "A", "receive", Some(100), 5),
            e("b", "A", "receive", Some(109), 7),
            e("c", "A", "receive", None, 100),     // unmined: only at minconf 0
            e("d", "A", "send", Some(100), -3),    // sends are not receives
            e("f", "B", "generate", Some(50), 11), // shielded coinbase counts
            e("g", "B", "receive", Some(110), 13), // 1 confirmation
        ];
        let r = received_by_address(&entries, 110, 1, false);
        assert_eq!(r["A"], Received { amount_zat: 12, confirmations: 2, txids: vec!["a".into(), "b".into()] });
        assert_eq!(r["B"].amount_zat, 24);
        assert_eq!(r["B"].confirmations, 1);
        let deep = received_by_address(&entries, 110, 10, false);
        assert_eq!(deep["A"].amount_zat, 5);
        assert_eq!(deep["B"].amount_zat, 11);
    }

    /// minconf 0 shows receives still in the mempool (zcashd, zecd); an
    /// expired one never counts.
    #[test]
    fn minconf_zero_shows_unconfirmed_receives() {
        let mut expired = e("x", "A", "receive", None, 1_000);
        expired.expired = true;
        let entries = [e("a", "A", "receive", Some(100), 5), e("c", "A", "receive", None, 100), expired];
        let r = received_by_address(&entries, 110, 0, false);
        assert_eq!(r["A"], Received { amount_zat: 105, confirmations: 0, txids: vec!["a".into(), "c".into()] });
        assert_eq!(received_by_address(&entries, 110, 1, false)["A"].amount_zat, 5);
    }

    /// Immature transparent coinbase only with `include_immature_coinbase`;
    /// mature transparent and shielded coinbase always (zecd).
    #[test]
    fn immature_transparent_coinbase_on_request() {
        let t = |txid: &str, mined: u32| Entry { pool: "transparent", ..e(txid, "T", "generate", Some(mined), 3) };
        let entries = [t("young", 150), t("old", 11), e("z", "Z", "generate", Some(150), 7)];
        let r = received_by_address(&entries, 200, 1, false);
        assert_eq!(r["T"].txids, ["old"]);
        assert_eq!(r["Z"].amount_zat, 7);
        let r = received_by_address(&entries, 200, 1, true);
        assert_eq!((r["T"].amount_zat, r["T"].confirmations), (6, 51));
        // Regression (0.6.1 review): a Bonsai coinbase reward matures as a
        // transparent one; it was counted at once.
        let pq = |txid: &str, mined: u32| Entry { pool: "post_quantum", ..e(txid, "P", "generate", Some(mined), 4) };
        let entries = [pq("young", 150), pq("old", 11)];
        assert_eq!(received_by_address(&entries, 200, 1, false)["P"].txids, ["old"]);
        assert_eq!(received_by_address(&entries, 200, 1, true)["P"].amount_zat, 8);
    }
}
