//! `zipherd_sweepsapling ( maxnotes )`: move the wallet's Sapling notes into
//! its own Ironwood pool (node store).
//!
//! From NU8 the Sapling pool takes no new funds; notes already in it can only
//! be spent out. One call spends up to `maxnotes` of them (default 50),
//! largest first, into the wallet's internal Orchard-only address, which is
//! paid in Ironwood, less the ZIP 317 fee. A transaction that spends Sapling
//! notes spends nothing else. Call again until `remaining_notes` is 0.
//!
//! It is a send like any other: an `Idempotency-Key` is claimed (a retry
//! returns the same transaction), the send is recorded before the wallet
//! commits it, `zipherd_sendstatus` reports it and the sync loop rebroadcasts
//! it until it is mined or expires. Spending Sapling notes needs the Sapling
//! parameters (`zipherd fetch-params`).

use std::sync::Arc;

use serde_json::{Value, json};
use zcash_protocol::value::Zatoshis;

use crate::lean_db::{LeanDb, SAPLING_SWEEP_DEFAULT, sapling_sweep_notes};
use crate::rpc::{AppState, RpcError, code};
use crate::send_rpc::Ctx;

fn err(e: impl std::fmt::Display) -> RpcError {
    RpcError::new(code::WALLET_ERROR, e.to_string())
}

fn zec(zat: u64) -> Value {
    json!(crate::wallet::zec_amount(Zatoshis::const_from_u64(zat)))
}

/// The most notes one call may ask for: under the NU7/NU8 per-transaction
/// budget of 330 spends, outputs and actions, with room for the two padded
/// Sapling outputs and the Ironwood actions.
pub const MAX_NOTES: usize = 300;

pub async fn zipherd_sweepsapling(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    let max_notes = match params.first() {
        None | Some(Value::Null) => SAPLING_SWEEP_DEFAULT,
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (1..=MAX_NOTES).contains(n))
            .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, format!("maxnotes must be 1 to {MAX_NOTES}")))?,
    };
    let Some(h) = state.backend.handle() else {
        return Err(err("Sweeping Sapling notes needs the node store (wallet_store = \"node\")"));
    };
    let network = state.config.chain.network();
    let to = {
        let store = h.store.lock().await;
        let account = store.account_of(&h.owner).ok_or_else(|| err("This wallet has no account yet"))?;
        let row = store.accounts.iter().find(|a| a.id == account).ok_or_else(|| err("no such account"))?;
        let ufvk = zcash_keys::keys::UnifiedFullViewingKey::decode(&network, &row.ufvk).map_err(err)?;
        crate::mining::consolidation_ua(&ufvk, network).ok_or_else(|| err("This wallet has no Orchard viewing key"))?
    };
    // Refused before an Idempotency-Key is claimed: nothing to sweep, or
    // nothing to prove it with.
    let before = sweep_state(h, &network, max_notes).await?;
    if before.picked.is_empty() {
        let why = if before.remaining > 0 {
            format!("No Sapling notes are spendable yet ({} waiting for confirmations)", before.remaining)
        } else {
            "No Sapling notes to sweep".to_string()
        };
        return Err(RpcError::new(code::INSUFFICIENT_FUNDS, why));
    }
    crate::sapling_params::dir(state.config.sapling_params_dir.as_deref())
        .and_then(|d| crate::sapling_params::prover(&d))
        .map_err(|e| {
            err(format!("Spending Sapling notes needs the Sapling parameters ({e:#}); run `zipherd fetch-params`"))
        })?;
    let work = crate::send_rpc::Work::SweepSapling { max_notes, to };
    let txid = crate::send_rpc::execute(state, ctx, "zipherd_sweepsapling", params, work).await?;
    let (fee, notes, amount) = sent_summary(h, &txid).await.unwrap_or_default();
    let after = sweep_state(h, &network, MAX_NOTES).await?;
    Ok(json!({
        "txid": txid,
        "fee": zec(fee),
        "notes": notes,
        "amount": zec(amount),
        "remaining_notes": after.picked.len() + after.remaining,
        "remaining": zec(after.picked_zat + after.remaining_zat),
        "dust_notes": after.dust,
        "dust": zec(after.dust_zat),
    }))
}

async fn sweep_state(
    h: &crate::wstore::LeanHandle,
    network: &crate::net::Network,
    max_notes: usize,
) -> Result<crate::lean_db::SaplingSweep, RpcError> {
    let mut store = h.store.lock().await;
    let account = store.account_of(&h.owner).ok_or_else(|| err("This wallet has no account yet"))?;
    let db = LeanDb::new(&mut store, *network);
    sapling_sweep_notes(&db, account, max_notes).map_err(|e| RpcError::new(e.code, e.message))
}

/// A sent sweep's fee, how many Sapling notes it spent and their value.
async fn sent_summary(h: &crate::wstore::LeanHandle, txid: &str) -> Option<(u64, usize, u64)> {
    let id = zcash_protocol::TxId::from_hex(txid)?;
    let store = h.store.lock().await;
    let fee = store
        .conn
        .query_row("SELECT fee_zat FROM sent_txs WHERE txid = ?1", [&id.as_ref()[..]], |r| r.get::<_, i64>(0))
        .ok()
        .and_then(|f| u64::try_from(f).ok())?;
    let spent: Vec<u64> = store
        .notes
        .iter()
        .filter(|n| n.pool == crate::lean::Pool::Sapling)
        .filter(|n| n.spent.map(|s| s.1) == Some(*id.as_ref()) || n.pending.is_some_and(|p| p.0 == *id.as_ref()))
        .map(|n| n.value_zat)
        .collect();
    Some((fee, spent.len(), spent.iter().sum()))
}
