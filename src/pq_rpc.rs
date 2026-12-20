//! `zipherd_pqsend "transparent"|"bonsai" "toaddress" amount|"max" ( minconf )`:
//! a post-quantum transparent (Bonsai) payment, from NU8 (alpha):
//! from legacy transparent coins into a Bonsai address, or from Bonsai coins
//! to any transparent or Bonsai address, or into the wallet's own Ironwood
//! pool with "shield" as the destination.
//!
//! It goes through the same send path as every other send: an
//! `Idempotency-Key` is claimed (a retry returns the same transaction and
//! pays once), the transaction is recorded in the send log before the wallet
//! commits it, `zipherd_sendstatus` reports it, and the sync loop rebroadcasts
//! it until it is mined or expires.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::lean_pq::PqSource;
use crate::rpc::{AppState, RpcError, code};
use crate::send_rpc::Ctx;

fn err(e: impl std::fmt::Display) -> RpcError {
    RpcError::new(code::WALLET_ERROR, e.to_string())
}

pub async fn zipherd_pqsend(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    let source = match params.first().and_then(Value::as_str) {
        Some("transparent") => PqSource::Transparent,
        Some("bonsai" | "pq" | "post_quantum") => PqSource::Bonsai,
        _ => return Err(RpcError::new(code::INVALID_PARAMETER, "from must be \"transparent\" or \"bonsai\"")),
    };
    let to = params
        .get(1)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, "toaddress must be a string"))?
        .to_string();
    let amount = match params.get(2) {
        Some(Value::String(s)) if s == "max" => None,
        Some(v) => Some(crate::amount::parse_zec(v).map_err(|m| RpcError::new(code::TYPE_ERROR, m))?),
        None => return Err(RpcError::new(code::INVALID_PARAMETER, "amount (or \"max\") is required")),
    };
    let min_conf = match params.get(3) {
        None | Some(Value::Null) => 1,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n >= 1)
            .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, "minconf must be at least 1"))?,
    };
    let Some(h) = state.backend.handle() else {
        return Err(err("post-quantum payments need the node store"));
    };
    let next = h.store.lock().await.pq_next_height();
    crate::lean_pq::active(&state.config.chain.network(), next).map_err(err)?;
    let work = crate::send_rpc::Work::PqSend { source, to, amount, min_conf, pick: Default::default() };
    let txid = crate::send_rpc::execute(state, ctx, "zipherd_pqsend", params, work).await?;
    let fee = sent_fee(h, &txid).await.unwrap_or(0);
    Ok(json!({ "txid": txid, "fee": crate::wallet::zec_amount(zcash_protocol::value::Zatoshis::const_from_u64(fee)) }))
}

/// A sent transaction's fee, from the wallet's record of it.
async fn sent_fee(h: &crate::wstore::LeanHandle, txid: &str) -> Option<u64> {
    let id = zcash_protocol::TxId::from_hex(txid)?;
    let store = h.store.lock().await;
    store
        .conn
        .query_row("SELECT fee_zat FROM sent_txs WHERE txid = ?1", [&id.as_ref()[..]], |r| r.get::<_, i64>(0))
        .ok()
        .and_then(|f| u64::try_from(f).ok())
}
