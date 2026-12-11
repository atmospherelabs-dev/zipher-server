//! `zipherd_pqsend "transparent"|"bonsai"|"external:<key_id>" "toaddress"
//! amount|"max"`: a post-quantum transparent (Bonsai) payment. Test networks
//! only (alpha): from legacy transparent coins into a Bonsai address, or from
//! Bonsai coins to any transparent or Bonsai address, or into the wallet's own
//! Ironwood pool with "shield" as the destination. "bonsai" spends the seed
//! keys' coins; "external:<key_id>" spends one external key's coins, signed
//! by `pq_external_signer`.
//!
//! `zipherd_pqimportkey "public_key_hex" "key_id" ( birthday )` registers an
//! external key (see [`crate::pq_signer`]).

use std::sync::Arc;

use serde_json::{Value, json};

use crate::lean_pq::PqSource;
use crate::pq_signer::PqSigner;
use crate::rpc::{AppState, RpcError, code};
use crate::send::BroadcastOutcome;
use crate::send_rpc::{Ctx, poisoned};
use crate::store::KeyState;

fn err(e: impl std::fmt::Display) -> RpcError {
    RpcError::new(code::WALLET_ERROR, e.to_string())
}

fn err_chain(e: anyhow::Error) -> RpcError {
    RpcError::new(code::WALLET_ERROR, format!("{e:#}"))
}

/// Where a payment comes from, as the request names it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    Transparent,
    Bonsai,
    External(String),
}

fn parse_from(v: Option<&Value>) -> Result<Source, RpcError> {
    match v.and_then(Value::as_str) {
        Some("transparent") => Ok(Source::Transparent),
        Some("bonsai" | "pq" | "post_quantum") => Ok(Source::Bonsai),
        Some(s) if s.starts_with("external:") => {
            let id = &s["external:".len()..];
            crate::lean_pq::check_key_id(id).map_err(|e| RpcError::new(code::INVALID_PARAMETER, e.to_string()))?;
            Ok(Source::External(id.to_string()))
        }
        _ => Err(RpcError::new(
            code::INVALID_PARAMETER,
            "from must be \"transparent\", \"bonsai\" or \"external:<key_id>\"",
        )),
    }
}

pub async fn zipherd_pqsend(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    let from = parse_from(params.first())?;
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
    // What the request pays, not how its JSON is written: a retry with the
    // same Idempotency-Key and the same payment returns the same transaction.
    let request_hash =
        format!("{from:?}|{to}|{}|{min_conf}", amount.map_or_else(|| "max".to_string(), |a| a.into_u64().to_string()));
    let external_signer = match (&from, &state.config.pq_external_signer) {
        (Source::External(_), None) => {
            return Err(err("external keys are signed by pq_external_signer, which is not set in zipherd.toml"));
        }
        (Source::External(_), Some(c)) => {
            Some(crate::pq_signer::ExternalSigner::new(c.clone(), state.config.proxy.as_deref()).map_err(err_chain)?)
        }
        _ => None,
    };
    let Some(h) = state.backend.handle() else {
        return Err(err("post-quantum payments need the node store"));
    };
    let Ok(crate::chain::Backend::Node(client)) = crate::chain::Backend::from_config(&state.config) else {
        return Err(err("post-quantum payments need a node backend"));
    };
    // One send at a time, as for every other send.
    let _send = Arc::clone(&state.send_lock).lock_owned().await;
    // The Idempotency-Key, claimed in the send lifecycle like every other send.
    let key = ctx.idempotency_key.clone();
    if let Some(k) = &key {
        let claimed = state.store.lock().map_err(poisoned)?.claim(k, METHOD, &request_hash).map_err(RpcError::from)?;
        match claimed {
            KeyState::New => {}
            // Committed sends report their transaction; its outcome is in zipherd_sendstatus.
            // A post-quantum send spends no shielded anchor, so it is not rebuilt: report it.
            KeyState::Done { txid } | KeyState::InFlight { txid, .. } | KeyState::Replace { txid } => {
                return previous(h, &txid).await;
            }
            KeyState::Failed { message, code } => return Err(RpcError::new(code, message)),
            KeyState::Building => {
                return Err(err("A request with this Idempotency-Key is still being built"));
            }
            KeyState::Conflict => {
                return Err(RpcError::new(
                    code::INVALID_PARAMETER,
                    "Idempotency-Key was already used for a different request",
                ));
            }
        }
    }
    let result: Result<Value, RpcError> = async {
    let (account, source, coins) = {
        let s = h.store.lock().await;
        let account = s.account_of(&h.owner).ok_or_else(|| err("this wallet has no account in the store"))?;
        let source = match &from {
            Source::Transparent => PqSource::Transparent,
            Source::Bonsai => PqSource::Bonsai,
            Source::External(id) => PqSource::External {
                key: s
                    .pq_external_key(account, id)
                    .ok_or_else(|| err(format!("no external post-quantum key {id:?} in this wallet")))?
                    .index,
            },
        };
        (
            account,
            source,
            crate::lean_pq::select(&s, &network, account, source, min_conf, amount.map(|a| a.into_u64())).map_err(err)?,
        )
    };
    // Seed keys and legacy coins need the unlocked seed (checked after the
    // idempotency lookup: returning a finished send needs none); an
    // external key never does.
    let seed = match from {
        Source::External(_) => None,
        _ => match state.keystore.seed().await {
            Some(seed) => Some(seed),
            None => {
                return Err(RpcError::new(
                    code::UNLOCK_NEEDED,
                    "Error: Please enter the wallet passphrase with walletpassphrase first.",
                ));
            }
        },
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
    let prepared = {
        let mut s = h.store.lock().await;
        crate::lean_pq::prepare(&mut s, network, seed.as_ref(), account, source, &coins, &funding, &to, amount)
            .map_err(err)?
    };
    let build_ms = ms(t1);
    // Signed without holding the store: an external signer may take a while.
    let t_sign = std::time::Instant::now();
    let signatures = match (&external_signer, &seed) {
        (Some(signer), _) => crate::pq_signer::sign_verified(signer, &prepared.job).await,
        (None, Some(seed)) => {
            let signer = crate::pq_signer::SeedSigner {
                seed,
                network,
                target: zcash_protocol::consensus::BlockHeight::from_u32(prepared.target),
                origins: &prepared.seed_origins,
            };
            crate::pq_signer::sign_verified(&signer as &dyn PqSigner, &prepared.job).await
        }
        (None, None) => Err(anyhow::anyhow!("no signer for this payment")),
    }
    .map_err(|e| err(format!("post-quantum payment not sent: {e:#}")))?;
    let sign_ms = ms(t_sign);
    let t_store = std::time::Instant::now();
    let payment = {
        let mut s = h.store.lock().await;
        finish_recorded(&state.store, &mut s, network, prepared, &signatures, key.as_deref()).map_err(err)?
    };
    let store_ms = ms(t_store);
    let t2 = std::time::Instant::now();
    let outcome = crate::chain::Backend::Node(client).broadcast(&payment.raw).await;
    if let Ok(s) = state.store.lock() {
        let _ = match &outcome {
            BroadcastOutcome::Accepted => s.record_broadcast(&payment.txid, true, None, None),
            BroadcastOutcome::Unreachable(e) => s.record_broadcast(&payment.txid, false, None, Some(e)),
            BroadcastOutcome::Rejected(r) => s.record_broadcast(&payment.txid, false, Some(r), None),
        };
    }
    tracing::info!(
        "zipherd_pqsend {}: fee {} zat, expires at {} ({outcome:?})",
        payment.txid,
        payment.fee_zat,
        payment.expiry
    );
    tracing::info!(
        target: "zipherd::timing",
        "zipherd_pqsend {}: {} inputs, fetch funding {fetch_ms:.0} ms, build + prove {build_ms:.0} ms, sign \
         ({}) {sign_ms:.0} ms, finish + store {store_ms:.0} ms, broadcast {:.0} ms",
        payment.txid,
        coins.len(),
        if external_signer.is_some() { "external" } else { "seed" },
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
    .await;
    // Failed before the send was recorded: the key is free for a retry (a
    // recorded send keeps it; release only frees a key still being built).
    if result.is_err()
        && let Some(k) = &key
        && let Ok(s) = state.store.lock()
    {
        let _ = s.release_key(k);
    }
    result
}

const METHOD: &str = "zipherd_pqsend";

/// The reply for a send this Idempotency-Key already made.
async fn previous(h: &crate::wstore::LeanHandle, txid: &str) -> Result<Value, RpcError> {
    let id = crate::history::internal_bytes(txid).ok_or_else(|| err(format!("bad txid {txid}")))?;
    let id: crate::lean::Bytes32 = id.as_slice().try_into().map_err(|_| err(format!("bad txid {txid}")))?;
    let fee = h.store.lock().await.sent_fee(&id).map_err(err)?.unwrap_or(0);
    Ok(json!({ "txid": txid, "fee": crate::wallet::zec_amount(zcash_protocol::value::Zatoshis::const_from_u64(fee)) }))
}

/// [`crate::lean_pq::finish`] inside zipherd's send lifecycle, as every other
/// send: the transaction is recorded as prepared (with its Idempotency-Key)
/// before the node store commits it, marked committed after, and abandoned if
/// the commit fails. From then on `zipherd_sendstatus` reports it, the sync
/// loop rebroadcasts it until mined, and its mined height comes from the
/// node store (history fetch of our addresses' transactions), so a mined
/// send is never reported expired or rebroadcast.
pub(crate) fn finish_recorded(
    sends: &std::sync::Mutex<crate::store::Store>,
    lean: &mut crate::lean::Store,
    network: crate::net::Network,
    prepared: crate::lean_pq::Prepared,
    signatures: &std::collections::BTreeMap<usize, Vec<u8>>,
    key: Option<&str>,
) -> anyhow::Result<crate::lean_pq::PqPayment> {
    let mut recorded = None;
    let result = crate::lean_pq::finish(lean, network, prepared, signatures, |p| {
        let mut s = sends.lock().map_err(|_| anyhow::anyhow!("the send store is poisoned"))?;
        s.record_prepared(key, &p.txid, &p.raw, p.expiry)
            .map_err(|e| anyhow::anyhow!("recording transaction {} failed, nothing was sent: {e:#}", p.txid))?;
        recorded = Some(p.txid.clone());
        Ok(())
    });
    match result {
        Ok(p) => {
            match sends.lock() {
                Ok(s) => {
                    if let Err(e) = s.mark_committed(&p.txid) {
                        tracing::error!(
                            "send {} is committed but marking it failed ({e:#}); broadcasting anyway",
                            p.txid
                        );
                    }
                }
                Err(_) => tracing::error!("send {} is committed but the send store is poisoned", p.txid),
            }
            Ok(p)
        }
        Err(e) => {
            // Not in the node store and never broadcast: nothing was paid.
            if let Some(txid) = recorded
                && let Ok(mut s) = sends.lock()
            {
                let _ = s.abandon(&txid);
            }
            Err(e)
        }
    }
}

/// `zipherd_pqimportkey "public_key_hex" "key_id" ( birthday )`: register an
/// external Bonsai key (no secret material) to this wallet's account. Returns
/// its address, to compare with the signer's.
pub async fn zipherd_pqimportkey(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let public_key = params
        .first()
        .and_then(Value::as_str)
        .and_then(|s| hex::decode(s).ok())
        .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, "public_key must be hex"))?;
    let key_id = params
        .get(1)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, "key_id must be a string"))?
        .to_string();
    let birthday = match params.get(2) {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, "birthday must be a block height"))?,
        ),
    };
    let network = state.config.chain.network();
    crate::lean_pq::allowed(&network).map_err(err)?;
    let Some(h) = state.backend.handle() else {
        return Err(err("post-quantum keys need the node store"));
    };
    let key = {
        let mut s = h.store.lock().await;
        let account = s.account_of(&h.owner).ok_or_else(|| err("this wallet has no account in the store"))?;
        crate::lean_pq::import_external_key(&mut s, network, account, &public_key, &key_id, birthday).map_err(err)?
    };
    if state.config.pq_external_signer.is_none() {
        tracing::warn!(
            "external post-quantum key {key_id} registered, but pq_external_signer is not set: its coins are \
             watched, and cannot be spent until it is"
        );
    }
    Ok(json!({
        "key_id": key_id,
        "address": key.address,
        "commitment": hex::encode(key.commitment),
        "signer": key.signer(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources_parse() {
        assert_eq!(parse_from(Some(&json!("transparent"))).unwrap(), Source::Transparent);
        assert_eq!(parse_from(Some(&json!("bonsai"))).unwrap(), Source::Bonsai);
        assert_eq!(parse_from(Some(&json!("external:vault-1"))).unwrap(), Source::External("vault-1".into()));
        assert!(parse_from(Some(&json!("external:"))).is_err());
        assert!(parse_from(Some(&json!("external:bad id"))).is_err());
        assert!(parse_from(Some(&json!("sapling"))).is_err());
        assert!(parse_from(None).is_err());
    }
}
