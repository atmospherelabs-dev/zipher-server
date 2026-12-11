//! `zipherd_pqsend "transparent"|"bonsai" "toaddress" amount|"max"`: a
//! post-quantum transparent (Bonsai) payment. Test networks only (alpha):
//! from legacy transparent coins into a Bonsai address, or from Bonsai coins
//! to any transparent or Bonsai address, or into the wallet's own Ironwood
//! pool with "shield" as the destination.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::lean_pq::PqSource;
use crate::rpc::{AppState, RpcError, code};
use crate::send::BroadcastOutcome;

fn err(e: impl std::fmt::Display) -> RpcError {
    RpcError::new(code::WALLET_ERROR, e.to_string())
}

pub async fn zipherd_pqsend(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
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
    let network = state.config.chain.network();
    crate::lean_pq::allowed(&network).map_err(err)?;
    let Some(seed) = state.keystore.seed().await else {
        return Err(RpcError::new(
            code::UNLOCK_NEEDED,
            "Error: Please enter the wallet passphrase with walletpassphrase first.",
        ));
    };
    let Some(h) = state.backend.handle() else {
        return Err(err("post-quantum payments need the node store"));
    };
    let Ok(crate::chain::Backend::Node(client)) = crate::chain::Backend::from_config(&state.config) else {
        return Err(err("post-quantum payments need a node backend"));
    };
    // One send at a time, as for every other send.
    let _send = Arc::clone(&state.send_lock).lock_owned().await;
    let (account, coins) = {
        let s = h.store.lock().await;
        let account = s.account_of(&h.owner).ok_or_else(|| err("this wallet has no account in the store"))?;
        (
            account,
            crate::lean_pq::select(&s, &network, account, source, min_conf, amount.map(|a| a.into_u64()))
                .map_err(err)?,
        )
    };
    let t0 = std::time::Instant::now();
    let ms = |t: std::time::Instant| t.elapsed().as_secs_f64() * 1e3;
    // The funding transactions, fetched concurrently.
    let funding = futures_util::future::try_join_all(crate::lean_pq::funding_txids(&coins).into_iter().map(|id| {
        let client = &client;
        async move {
            client
                .fetch_tx(&id)
                .await
                .map_err(err)?
                .map(|(raw, _)| raw)
                .ok_or_else(|| err(format!("funding transaction {id} not found")))
        }
    }))
    .await?;
    let fetch_ms = ms(t0);
    let t1 = std::time::Instant::now();
    let payment = {
        let mut s = h.store.lock().await;
        crate::lean_pq::pay(&mut s, network, &seed, account, source, &coins, &funding, &to, amount).map_err(err)?
    };
    let build_ms = ms(t1);
    let t2 = std::time::Instant::now();
    let outcome = crate::chain::Backend::Node(client).broadcast(&payment.raw).await;
    tracing::info!(
        "zipherd_pqsend {}: fee {} zat, expires at {} ({outcome:?})",
        payment.txid,
        payment.fee_zat,
        payment.expiry
    );
    tracing::info!(
        target: "zipherd::timing",
        "zipherd_pqsend {}: {} inputs, fetch funding {fetch_ms:.0} ms, build + prove + sign + store {build_ms:.0} ms, broadcast {:.0} ms",
        payment.txid,
        coins.len(),
        ms(t2)
    );
    match outcome {
        BroadcastOutcome::Rejected(r) => {
            Err(RpcError::new(code::VERIFY_REJECTED, format!("{}: rejected: {r}", payment.txid)))
        }
        _ => Ok(
            json!({ "txid": payment.txid, "fee": crate::wallet::zec_amount(zcash_protocol::value::Zatoshis::const_from_u64(payment.fee_zat)) }),
        ),
    }
}
