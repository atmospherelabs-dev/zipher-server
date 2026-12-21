//! Shielded note listing: `z_listunspent` (zcashd's shape) and
//! `zipherd_notesummary` (extension). Both need the node store; see
//! `lean_n` for the queries and the note states.
//!
//! Differences from zcashd's `z_listunspent`:
//! - only mined notes are listed: with `minconf` 0 a note still in the
//!   mempool is not returned (`getbalances`/`listtransactions` show it);
//! - notes held by an unmined spend (our send, an open PCZT of ours, or one
//!   seen in the mempool) are left out, as zcashd leaves out notes its own
//!   unmined transactions spend; a sixth argument `includeHeld` (extension)
//!   lists them too, with `spendable` false, `held` true, `heldBy`
//!   (`"unmined_send"`, `"pczt"` or `"mempool"`), `heldTxid` and
//!   `heldUntil` (the holding transaction's expiry height);
//! - `change` is true for a note to the wallet's internal (change) key;
//! - `address` is the address the note was paid to as recorded in history
//!   (omitted for change, and until the transaction's history row exists),
//!   and so is `memo`; an address in the filter that is not the wallet's
//!   matches nothing instead of failing;
//! - `pool` is also `"ironwood"`, with `actionindex`;
//! - `asOfHeight` (zcashd's fifth argument) is accepted only as omitted,
//!   `null` or -1 (the current chain); a past height is refused.

use std::sync::Arc;

use serde_json::{Value, json};
use zcash_keys::address::Address;
use zcash_primitives::transaction::TxId;

use crate::lean::Pool;
use crate::lean_n::{BUCKETS, NoteFilter, NoteRow, NoteSummary, Tally};
use crate::rpc::{AppState, RpcError, code, with_w};

type RpcResult = Result<Value, RpcError>;

fn zec(zat: u64) -> f64 {
    format!("{}.{:08}", zat / 100_000_000, zat % 100_000_000).parse().expect("decimal")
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

/// zcashd's `memo`: the 512-byte memo field in hex. History keeps memos with
/// trailing zeros trimmed and no row for an empty memo, so pad them back.
pub(crate) fn memo_fields(obj: &mut serde_json::Map<String, Value>, memo: &Option<Vec<u8>>) {
    let mut full = memo.clone().unwrap_or_else(|| vec![0xF6]);
    full.resize(512, 0);
    obj.insert("memo".into(), json!(hex::encode(&full)));
    if let Some(m) = memo
        && m[0] <= 0xF4
        && let Ok(text) = std::str::from_utf8(m)
    {
        obj.insert("memoStr".into(), json!(text));
    }
}

fn note_json(n: &NoteRow, tip: u32, spendable: bool) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("txid".into(), json!(TxId::from_bytes(n.txid).to_string()));
    obj.insert("pool".into(), json!(n.pool.name()));
    let index_name = if n.pool == Pool::Sapling { "outindex" } else { "actionindex" };
    obj.insert(index_name.into(), json!(n.index));
    obj.insert("confirmations".into(), json!(tip.saturating_sub(n.height) + 1));
    // Shielded coinbase spends only after 100 confirmations (ZIP 213), as
    // `listunspent` and note selection already require.
    let mature = !n.coinbase || tip.saturating_add(1) >= n.height.saturating_add(crate::lean::COINBASE_MATURITY);
    obj.insert("spendable".into(), json!(spendable && n.held.is_none() && mature));
    if let Some((reason, txid, expiry)) = n.held {
        obj.insert("held".into(), json!(true));
        obj.insert("heldBy".into(), json!(reason.name()));
        obj.insert("heldTxid".into(), json!(TxId::from_bytes(txid).to_string()));
        obj.insert("heldUntil".into(), json!(expiry));
    }
    if !n.is_change
        && let Some(a) = &n.address
    {
        obj.insert("address".into(), json!(a));
    }
    obj.insert("amount".into(), json!(zec(n.value_zat)));
    obj.insert("amountZat".into(), json!(n.value_zat));
    if let Some(memo) = &n.memo {
        memo_fields(&mut obj, memo);
    }
    obj.insert("change".into(), json!(n.is_change));
    obj.insert("generated".into(), json!(n.coinbase));
    obj.insert("blockheight".into(), json!(n.height));
    Value::Object(obj)
}

fn parse_addresses(state: &AppState, v: Option<&Value>) -> Result<Option<Vec<String>>, RpcError> {
    let list = match v {
        // As in zcashd (and `listunspent`), an empty list means every address.
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Array(a)) if a.is_empty() => return Ok(None),
        Some(Value::Array(a)) => a,
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "addresses must be an array of shielded addresses")),
    };
    let network = state.config.chain.network();
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for v in list {
        let s = v.as_str().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "addresses must be strings"))?;
        match crate::wallet::decode_address(&network, s) {
            Some(Address::Sapling(_) | Address::Unified(_)) => {}
            _ => {
                return Err(RpcError::new(
                    code::INVALID_ADDRESS,
                    format!("Invalid parameter, address is not a valid shielded address of this network: {s}"),
                ));
            }
        }
        if out.iter().any(|a| a == s) {
            return Err(RpcError::new(code::INVALID_PARAMETER, format!("Invalid parameter, duplicated address: {s}")));
        }
        out.push(s.to_string());
    }
    Ok(Some(out))
}

/// `z_listunspent ( minconf maxconf includeWatchonly ["address",...] asOfHeight includeHeld )`.
pub async fn z_listunspent(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let minconf = opt_u32(params.first(), 1, "minconf")?;
    let maxconf = opt_u32(params.get(1), 9_999_999, "maxconf")?;
    if maxconf < minconf {
        return Err(RpcError::new(code::INVALID_PARAMETER, "Maximum number of confirmations must be >= minconf"));
    }
    let include_watchonly = match params.get(2) {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "includeWatchonly must be a boolean")),
    };
    // zcashd clients pass -1 for the current chain.
    crate::history_rpc::as_of_height_arg(params.get(4))?;
    let network = state.config.chain.network();
    if let Some(Value::Array(list)) = params.get(3)
        && list.iter().any(|v| v.as_str().is_some_and(|s| crate::pq_mining_rpc::is_bonsai(&network, s)))
    {
        let [Value::String(address)] = list.as_slice() else {
            return Err(RpcError::new(
                code::INVALID_PARAMETER,
                "a post-quantum address must be the only address of z_listunspent",
            ));
        };
        let include_held = matches!(params.get(5), Some(Value::Bool(true)));
        return crate::pq_mining_rpc::listunspent(state, address, minconf, maxconf, include_held).await;
    }
    let addresses = parse_addresses(state, params.get(3))?;
    let include_held = match params.get(5) {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "includeHeld must be a boolean")),
    };
    // As in zcashd, a wallet without spending keys lists its notes only
    // with includeWatchonly, and marks them not spendable.
    let watch_only = state.config.is_watch_only();
    if watch_only && !include_watchonly {
        return Ok(json!([]));
    }
    let filter = NoteFilter { minconf, maxconf, addresses, include_held };
    let (tip, rows) = with_w(state, move |w| w.unspent_notes(&filter)).await?;
    Ok(Value::Array(rows.iter().map(|n| note_json(n, tip, !watch_only)).collect()))
}

fn tally_json(t: Tally) -> Value {
    json!({"count": t.count, "amount": zec(t.value_zat), "amountZat": t.value_zat})
}

fn summary_json(s: &NoteSummary) -> Value {
    let mut lower = 0u64;
    let sizes: Vec<Value> = s
        .sizes
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let upper = BUCKETS.get(i).copied();
            let mut v = tally_json(*t);
            let o = v.as_object_mut().expect("object");
            o.insert("min".into(), json!(zec(lower)));
            o.insert("max".into(), upper.map_or(Value::Null, |u| json!(zec(u))));
            lower = upper.unwrap_or(lower);
            v
        })
        .collect();
    json!({
        "height": s.tip,
        "notes": tally_json(s.total),
        "pools": {
            "sapling": tally_json(s.pools[0]),
            "orchard": tally_json(s.pools[1]),
            "ironwood": tally_json(s.pools[2]),
        },
        "transparent": tally_json(s.transparent),
        "sizes": sizes,
        "dust": tally_json(s.sizes[0]),
        "dust_threshold": zec(BUCKETS[0]),
        "largest": zec(s.largest_zat),
        "smallest": zec(s.smallest_zat),
        "spendable": tally_json(s.spendable),
        "pending": tally_json(s.pending),
        "immature": tally_json(s.immature),
        "held": tally_json(s.held),
        "held_by": {
            "unmined_sends": tally_json(s.held_by.unmined_sends),
            "pczt": tally_json(s.held_by.pczt),
            "mempool": tally_json(s.held_by.mempool),
        },
    })
}

/// `zipherd_notesummary`: counts and totals of the unspent shielded notes by
/// pool, size and state (and of the transparent outputs), as SQL aggregates.
pub async fn zipherd_notesummary(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    if !params.is_empty() {
        return Err(RpcError::new(code::INVALID_PARAMETER, "zipherd_notesummary takes no arguments"));
    }
    let summary = with_w(state, |w| w.note_summary(crate::wallet::default_policy())).await?;
    Ok(summary_json(&summary))
}

/// `zipherd_importaddresses ["address",...]`: record Unified Addresses
/// another wallet (zecd) handed out for this wallet's key as handed out by
/// this one, so `listunspent` lists notes there under those exact strings.
/// Anything that is not a Unified Address is skipped.
pub async fn zipherd_importaddresses(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let list = match params {
        [Value::Array(list)] => list,
        _ => {
            return Err(RpcError::new(code::INVALID_PARAMETER, "zipherd_importaddresses takes one array of addresses"));
        }
    };
    let addresses: Vec<String> = list
        .iter()
        .map(|v| v.as_str().map(str::to_string))
        .collect::<Option<_>>()
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "addresses must be strings"))?;
    // As when issuing: the indices are remembered in the service database,
    // so a rebuilt store does not hand them out again.
    let done = crate::rpc::issue_address(state, move |w| w.import_addresses(&addresses)).await?;
    serde_json::to_value(done).map_err(|e| RpcError::from(anyhow::Error::from(e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_note_says_why_and_is_not_spendable() {
        let mut n = NoteRow {
            pool: Pool::Ironwood,
            txid: [1; 32],
            index: 0,
            height: 990,
            value_zat: 359_700_000_000,
            is_change: false,
            coinbase: false,
            address: None,
            memo: None,
            held: None,
        };
        let free = note_json(&n, 1_000, true);
        assert_eq!(free["spendable"], json!(true));
        assert!(free.get("held").is_none() && free.get("heldBy").is_none(), "zcashd's shape when not held");
        let mut txid = [0u8; 32];
        txid[31] = 0xab;
        n.held = Some((crate::lean_m::HeldReason::Pczt, txid, 2_152));
        let held = note_json(&n, 1_000, true);
        assert_eq!(held["spendable"], json!(false));
        assert_eq!(held["held"], json!(true));
        assert_eq!(held["heldBy"], json!("pczt"));
        assert!(held["heldTxid"].as_str().unwrap().starts_with("ab00"), "displayed byte order: {held}");
        assert_eq!(held["heldUntil"], json!(2_152));
    }

    /// Regression: 0.6.1 marked shielded coinbase spendable at any depth.
    #[test]
    fn shielded_coinbase_is_spendable_after_100_confirmations() {
        let n = |height| NoteRow {
            pool: Pool::Orchard,
            txid: [2; 32],
            index: 0,
            height,
            value_zat: 312_500_000,
            is_change: false,
            coinbase: true,
            address: None,
            memo: None,
            held: None,
        };
        let at_99 = note_json(&n(902), 1_000, true);
        assert_eq!((at_99["confirmations"].clone(), at_99["spendable"].clone()), (json!(99), json!(false)));
        let at_100 = note_json(&n(901), 1_000, true);
        assert_eq!((at_100["confirmations"].clone(), at_100["spendable"].clone()), (json!(100), json!(true)));
        assert_eq!(note_json(&n(901), 1_000, false)["spendable"], json!(false), "watch-only");
    }

    #[test]
    fn memo_is_padded_to_the_field() {
        let mut o = serde_json::Map::new();
        memo_fields(&mut o, &None);
        let m = o["memo"].as_str().unwrap();
        assert_eq!(m.len(), 1024);
        assert!(m.starts_with("f600"));
        assert!(!o.contains_key("memoStr"));
        let mut o = serde_json::Map::new();
        memo_fields(&mut o, &Some(b"payout".to_vec()));
        assert_eq!(o["memoStr"], json!("payout"));
        assert!(o["memo"].as_str().unwrap().starts_with(&hex::encode(b"payout")));
        let mut o = serde_json::Map::new();
        memo_fields(&mut o, &Some(vec![0xFF, 1, 2]));
        assert!(!o.contains_key("memoStr"));
    }
}
