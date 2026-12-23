//! Offline-signing RPCs (PCZT, the Zcash counterpart of Bitcoin's PSBT):
//!
//! - `walletcreatefundedpczt` builds and proves an unsigned transaction from
//!   the wallet's viewing key (a watch-only wallet is enough), holds its
//!   inputs, keeps the wallet's copy and returns the copy for the signer.
//!   The inputs stay held (out of the spendable balance, under
//!   `getbalances` `held.pczt`) until `sendpczt`, `abandonpczt` or the
//!   expiry height. With `{"dryrun": true}` it only reports what it would
//!   spend (inputs, fee, size) and holds and keeps nothing.
//! - `decodepczt` says what a PCZT pays.
//! - `sendpczt` takes the signed PCZT back, combines it into the wallet's copy,
//!   then stores and broadcasts it like any send (idempotent, rebroadcast,
//!   `zipherd_sendstatus`).
//! - `getpczt` returns an open PCZT's signer copy again (one the wallet
//!   created on its own, such as a watch-only coinbase sweep).
//! - `listpczts`, `abandonpczt`.
//!
//! The PCZT is signed with `zipherd signpczt` on an offline machine (or any
//! PCZT signer).

use std::sync::Arc;

use serde_json::{Value, json};

use crate::amount::parse_zec;
use crate::pczt_wallet::{self, DEFAULT_EXPIRY_BLOCKS, MAX_EXPIRY_BLOCKS};
use crate::rpc::{AppState, RpcError, code};
use crate::send::{self, Recipient};
use crate::send_rpc::{
    Ctx, Privacy, Work, is_transparent, needs_sapling, opt_minconf, param_err, parse_source, poisoned,
};

/// Most unsigned PCZTs (each holding coins) open at once.
const MAX_OPEN: u32 = 100;

fn zec(z: u64) -> Value {
    // Exact: zatoshis to an 8-decimal JSON number, as the other RPCs report amounts.
    serde_json::from_str(&format!("{}.{:08}", z / 100_000_000, z % 100_000_000)).unwrap_or(Value::Null)
}

fn summary_json(s: &crate::offline::Summary) -> Value {
    json!({
        "txid": s.txid,
        "expiry_height": s.expiry_height,
        "fee": zec(s.fee_zat),
        "inputs": s.inputs.iter().map(|i| json!({
            "pool": i.pool,
            "outpoint": i.outpoint,
            "address": i.address,
            "amount": zec(i.value_zat),
            "ours": i.ours,
        })).collect::<Vec<_>>(),
        "outputs": s.outputs.iter().map(|o| json!({
            "pool": o.pool,
            "address": o.address,
            "amount": zec(o.value_zat),
            "role": o.role,
        })).collect::<Vec<_>>(),
    })
}

/// `walletcreatefundedpczt "fromaddress" [{"address":..,"amount":..,"memo":"hex"},..] ( minconf "privacyPolicy" expiryblocks {"dryrun":bool} )`
/// → `{"pczt": base64, "txid", "fee", "expiry_height", "inputs", "outputs"}`.
///
/// `fromaddress` and the policy work as in `z_sendmany` (`ANY_TADDR` spends
/// transparent coins). The inputs stay held until the PCZT is sent, abandoned
/// or expires (`expiryblocks`, default 1152, about a day): no other send can
/// spend them meanwhile. A dry run (`{"dryrun": true}`) returns
/// `{"dryrun": true, "fee", "expiry_height", "size_estimate", "inputs",
/// "outputs"}` without proving, holding or keeping anything; a later real
/// call selects again from the wallet as it is then.
pub async fn walletcreatefundedpczt(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let from = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "fromaddress must be a string"))?;
    let source = parse_source(state, from).await?;
    let Some(Value::Array(entries)) = params.get(1) else {
        return Err(RpcError::new(code::TYPE_ERROR, "amounts must be an array"));
    };
    let minconf = opt_minconf(params.get(2))?;
    let policy = Privacy::parse(params.get(3))?;
    let expiry_blocks = match params.get(4) {
        None | Some(Value::Null) => DEFAULT_EXPIRY_BLOCKS,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| (20..=MAX_EXPIRY_BLOCKS).contains(n))
            .ok_or_else(|| param_err(format!("expiryblocks must be from 20 to {MAX_EXPIRY_BLOCKS}")))?,
    };
    let dryrun = match params.get(5) {
        None | Some(Value::Null) => false,
        Some(Value::Object(o)) => {
            if let Some(k) = o.keys().find(|k| k.as_str() != "dryrun") {
                return Err(param_err(format!("unknown option {k:?} (supported: dryrun)")));
            }
            match o.get("dryrun") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "dryrun must be a boolean")),
            }
        }
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "options must be an object")),
    };
    let network = state.config.chain.network();
    let mut recipients = Vec::with_capacity(entries.len());
    for e in entries {
        let obj = e.as_object().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "each amount must be an object"))?;
        let address = obj.get("address").and_then(Value::as_str).ok_or_else(|| param_err("missing address"))?;
        let amount =
            parse_zec(obj.get("amount").unwrap_or(&Value::Null)).map_err(|m| RpcError::new(code::TYPE_ERROR, m))?;
        let memo = match obj.get("memo") {
            None | Some(Value::Null) => None,
            Some(Value::String(h)) => Some(hex::decode(h).map_err(|_| param_err("memo must be hexadecimal"))?),
            Some(_) => return Err(param_err("memo must be a hex string")),
        };
        if needs_sapling(network, address) {
            return Err(param_err("Sapling recipients are not supported for offline signing yet"));
        }
        recipients.push(Recipient { address: address.to_string(), amount, memo });
    }
    let transparent = recipients.iter().filter(|r| is_transparent(network, &r.address)).count();
    policy.check(source != send::Source::Shielded, transparent, recipients.len())?;
    let job = Work::Pay { recipients, minconf, source }.into_job(network)?;
    if matches!(job, send::Job::PayTex { .. }) {
        return Err(param_err("TEX recipients are not supported for offline signing yet"));
    }

    if dryrun {
        return dry_run(state, job, expiry_blocks).await;
    }
    // Serialized with sends, so two transactions never pick the same coins.
    let _guard = Arc::clone(&state.send_lock).lock_owned().await;
    let tip = state.status.read().await.node_tip.map(u32::from).unwrap_or(0);
    if state.store.lock().map_err(poisoned)?.open_pczts(tip).map_err(RpcError::from)? >= MAX_OPEN {
        return Err(RpcError::new(
            code::WALLET_ERROR,
            format!("{MAX_OPEN} PCZTs are waiting for a signature; send or abandon some first (listpczts)"),
        ));
    }
    let created = build_and_keep(state, job, expiry_blocks).await?;

    let view = pczt_wallet::encode(pczt_wallet::signer_view(&created.pczt))
        .map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
    let mut out = summary_json(&created.summary);
    out["pczt"] = json!(view);
    tracing::info!(
        "walletcreatefundedpczt: created {} (expires at height {}), waiting for its signature",
        created.txid,
        created.expiry
    );
    Ok(out)
}

/// What `walletcreatefundedpczt` would build for `job`: the same selection,
/// fee and size checks, without proving, holding or keeping anything.
async fn dry_run(state: &Arc<AppState>, job: send::Job, expiry_blocks: u32) -> Result<Value, RpcError> {
    let network = state.config.chain.network();
    let (summary, est) = crate::wstore::with_once(&state.config, &state.backend, move |w| {
        Ok(w.dry_run_unsigned(job, expiry_blocks)
            .and_then(|p| pczt_wallet::summarize_unproved(&p, &network).map(|s| (s, p.est_bytes))))
    })
    .await
    .map_err(|e| RpcError::new(code::WALLET_ERROR, format!("{e:#}")))??;
    let mut out = summary_json(&summary);
    let o = out.as_object_mut().expect("object");
    // A real call builds a different transaction (fresh randomness).
    o.remove("txid");
    o.insert("dryrun".into(), json!(true));
    o.insert("size_estimate".into(), json!(est));
    Ok(out)
}

/// `decodepczt "pczt"` → what it pays, read against this wallet's keys.
pub async fn decodepczt(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let text = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "pczt must be a string"))?;
    let p = pczt_wallet::decode(text).map_err(|e| RpcError::new(code::DESERIALIZATION_ERROR, e))?;
    let network = state.config.chain.network();
    let owner = crate::rpc::with_w(state, |w| w.pczt_owner()).await.ok();
    let s = crate::offline::summarize(&p, &network, owner.as_ref(), false)
        .map_err(|e| RpcError::new(code::DESERIALIZATION_ERROR, e))?;
    let mut out = summary_json(&s);
    let stored = state.store.lock().map_err(poisoned)?.pczt(&s.txid).map_err(RpcError::from)?;
    out["created_here"] = json!(stored.is_some());
    out["state"] = json!(stored.map(|(_, _, st)| st));
    Ok(out)
}

/// `sendpczt "signed-pczt"` → txid. The PCZT must be one this wallet created;
/// the signer's copy only contributes signatures.
pub async fn sendpczt(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> Result<Value, RpcError> {
    let text = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "pczt must be a string"))?;
    let signed = pczt_wallet::decode(text).map_err(|e| RpcError::new(code::DESERIALIZATION_ERROR, e))?;
    let txid = crate::offline::txid(&signed).map_err(|e| RpcError::new(code::DESERIALIZATION_ERROR, e))?.to_string();
    let stored = state.store.lock().map_err(poisoned)?.pczt(&txid).map_err(RpcError::from)?;
    let Some((bytes, expiry, _)) = stored else {
        return Err(param_err(format!("PCZT {txid} was not created by this wallet (walletcreatefundedpczt)")));
    };
    // Sent already (a retry whose first reply was lost): report it, whatever
    // the height. Only an unsent PCZT can have expired, and only then may
    // the operator be told to build a new one.
    let sent = state.store.lock().map_err(poisoned)?.pczt(&txid).map_err(RpcError::from)?.map(|p| p.2);
    if sent.as_deref() == Some("sent") {
        return Ok(json!(txid));
    }
    let tip = state.status.read().await.node_tip.map(u32::from);
    // The wallet sends a transaction while the next block's height is at
    // most its expiry height (`spend_guard::still_valid`).
    if tip.is_some_and(|t| t + 1 > expiry) {
        return Err(RpcError::new(
            code::WALLET_ERROR,
            format!("PCZT {txid} expired at height {expiry}; create a new one"),
        ));
    }
    let ours = pczt::Pczt::parse(&bytes)
        .map_err(|e| RpcError::new(code::WALLET_ERROR, format!("the wallet's copy: {e:?}")))?;
    let combined = pczt_wallet::combine(ours, signed)?;
    // Claim it: an abandon racing with this send then finds it taken.
    let claimed = state.store.lock().map_err(poisoned)?.claim_pczt(&txid).map_err(RpcError::from)?;
    if !claimed {
        let st = state.store.lock().map_err(poisoned)?.pczt(&txid).map_err(RpcError::from)?.map(|p| p.2);
        return match st.as_deref() {
            // Already sent: report it, as a retried send with the same key would.
            Some("sent") => Ok(json!(txid)),
            Some("sending") => Err(RpcError::new(code::WALLET_ERROR, format!("PCZT {txid} is being sent"))),
            _ => Err(RpcError::new(code::WALLET_ERROR, format!("PCZT {txid} was abandoned"))),
        };
    }
    let work = Work::Presigned { txid: txid.clone(), pczt: Box::new(combined) };
    let result = crate::send_rpc::execute(state, ctx, "sendpczt", params, work).await;
    let store = state.store.lock().map_err(poisoned)?;
    match result {
        Ok(sent) => {
            store.set_pczt_state(&txid, "sent").map_err(RpcError::from)?;
            Ok(json!(sent))
        }
        Err(e) => {
            // Not committed (execute fails only before the wallet stores it).
            let st = if store.is_send(&txid).unwrap_or(true) { "sent" } else { "open" };
            let _ = store.set_pczt_state(&txid, st);
            Err(e)
        }
    }
}

/// `listpczts` → the PCZTs this wallet created, newest first.
pub async fn listpczts(state: &Arc<AppState>) -> Result<Value, RpcError> {
    let rows = state.store.lock().map_err(poisoned)?.list_pczts().map_err(RpcError::from)?;
    Ok(Value::Array(
        rows.into_iter()
            .map(|(txid, expiry, fee, st, created)| {
                json!({"txid": txid, "expiry_height": expiry, "fee": zec(fee), "state": st, "created": created})
            })
            .collect(),
    ))
}

/// `getpczt "txid"` → an open PCZT this wallet created, as
/// `walletcreatefundedpczt` returned it: `{"pczt": base64, "txid", "fee",
/// "expiry_height", "inputs", "outputs"}` (the signer's copy). The way to
/// fetch one the wallet created on its own (a watch-only coinbase sweep), or
/// whose first reply was lost. Only open, unexpired PCZTs: a sent, abandoned
/// or expired one has nothing left to sign.
pub async fn getpczt(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let txid = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "txid must be a string"))?
        .to_string();
    let stored = state.store.lock().map_err(poisoned)?.pczt(&txid).map_err(RpcError::from)?;
    let Some((bytes, expiry, st)) = stored else {
        return Err(param_err(format!("no PCZT {txid} in this wallet")));
    };
    if st != "open" {
        return Err(RpcError::new(code::WALLET_ERROR, format!("PCZT {txid} is {st}, not waiting for a signature")));
    }
    let tip = state.status.read().await.node_tip.map(u32::from);
    if tip.is_some_and(|t| t + 1 > expiry) {
        return Err(RpcError::new(
            code::WALLET_ERROR,
            format!("PCZT {txid} expired at height {expiry}; create a new one"),
        ));
    }
    let p = pczt::Pczt::parse(&bytes)
        .map_err(|e| RpcError::new(code::WALLET_ERROR, format!("the wallet's copy: {e:?}")))?;
    let network = state.config.chain.network();
    let owner = crate::rpc::with_w(state, |w| w.pczt_owner()).await?;
    let summary = crate::offline::summarize(&p, &network, Some(&owner), false)
        .map_err(|e| RpcError::new(code::WALLET_ERROR, format!("the wallet's copy: {e}")))?;
    let view = pczt_wallet::encode(pczt_wallet::signer_view(&p)).map_err(|e| RpcError::new(code::WALLET_ERROR, e))?;
    let mut out = summary_json(&summary);
    out["pczt"] = json!(view);
    Ok(out)
}

/// `abandonpczt "txid"` → release the inputs of a PCZT that will not be sent.
/// A signature made for it stays valid until it expires: destroy that signed
/// copy, or the transaction could still be broadcast by whoever holds it.
pub async fn abandonpczt(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let txid = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "txid must be a string"))?
        .to_string();
    let stored = state.store.lock().map_err(poisoned)?.pczt(&txid).map_err(RpcError::from)?;
    match stored.map(|(_, _, st)| st).as_deref() {
        None => return Err(param_err(format!("no PCZT {txid} in this wallet"))),
        Some("sent") | Some("sending") => {
            return Err(RpcError::new(code::WALLET_ERROR, format!("PCZT {txid} was already sent")));
        }
        Some("abandoned") => return Ok(json!({"txid": txid, "released": 0})),
        _ => {}
    }
    let mut bytes: [u8; 32] = hex::decode(&txid)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| param_err("txid is not a transaction id"))?;
    bytes.reverse();
    let id = zcash_primitives::transaction::TxId::from_bytes(bytes);
    let _guard = Arc::clone(&state.send_lock).lock_owned().await;
    {
        // Under the send lock, and atomically against a send's claim.
        let s = state.store.lock().map_err(poisoned)?;
        if s.is_send(&txid).map_err(RpcError::from)? {
            return Err(RpcError::new(code::WALLET_ERROR, format!("PCZT {txid} was already sent")));
        }
        if !s.claim_pczt(&txid).map_err(RpcError::from)? {
            return Err(RpcError::new(code::WALLET_ERROR, format!("PCZT {txid} is being sent or was sent")));
        }
    }
    let released = match crate::wstore::with_once(&state.config, &state.backend, move |w| w.release_unsigned(&id)).await
    {
        Ok(n) => n,
        Err(e) => {
            // Nothing was released: leave the PCZT open, not claimed until restart.
            let _ = state.store.lock().map_err(poisoned)?.set_pczt_state(&txid, "open");
            return Err(RpcError::from(e));
        }
    };
    state.store.lock().map_err(poisoned)?.set_pczt_state(&txid, "abandoned").map_err(RpcError::from)?;
    Ok(json!({"txid": txid, "released": released}))
}

/// At start: settle the node store's PCZT holds of this wallet against the
/// PCZTs it keeps open or is sending (see [`pczt_wallet::reconcile_holds`]).
/// Run after the interrupted sends are settled, so a committed one holds its
/// inputs as a send.
pub(crate) async fn reconcile_holds(
    backend: &crate::wstore::Backend,
    store: &Arc<std::sync::Mutex<crate::store::Store>>,
) -> anyhow::Result<()> {
    let crate::wstore::Backend::Lean(h) = backend else { return Ok(()) };
    let mut guard = h.store.clone().lock_owned().await;
    let (owner, store) = (h.owner.clone(), Arc::clone(store));
    tokio::task::spawn_blocking(move || {
        let Some(account) = guard.account_of(&owner) else { return Ok(()) };
        // Read under the node store's lock: a PCZT being created holds its
        // inputs and is saved under that lock too, so none is seen half made.
        let s = store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?;
        let mut open = vec![];
        for (txid, ..) in s.list_pczts()?.into_iter().filter(|r| matches!(r.3.as_str(), "open" | "sending")) {
            let Some((bytes, expiry, _)) = s.pczt(&txid)? else { continue };
            // Without its txid, its holds would look like nobody's.
            let mut id: [u8; 32] = hex::decode(&txid)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| anyhow::anyhow!("bad PCZT txid {txid}"))?;
            id.reverse();
            // One that cannot be read must not keep the others from being held.
            let p = pczt::Pczt::parse(&bytes)
                .inspect_err(|e| tracing::error!("the kept copy of unsigned PCZT {txid} cannot be read: {e:?}"))
                .ok();
            open.push((id, p, expiry));
        }
        drop(s);
        pczt_wallet::reconcile_holds(&mut guard, account, &open).map(drop)
    })
    .await?
}

/// Build a proved, unsigned PCZT for `job`, hold its inputs and keep the
/// wallet's copy (the caller holds the send lock). The node store's lock is
/// held to prepare it and to hold its inputs, not while it is proved; it is
/// prepared again (once) when the wallet changed under the proof.
pub(crate) async fn build_and_keep(
    state: &Arc<AppState>,
    job: send::Job,
    expiry_blocks: u32,
) -> Result<pczt_wallet::Unsigned, RpcError> {
    let sapling_params = crate::sapling_params::dir(state.config.sapling_params_dir.as_deref()).unwrap_or_default();
    let network = state.config.chain.network();
    let err = |e: anyhow::Error| RpcError::new(code::WALLET_ERROR, format!("{e:#}"));
    let mut attempt = 0;
    loop {
        attempt += 1;
        let job = job.clone();
        let (p, generation) = crate::wstore::with_once(&state.config, &state.backend, move |w| {
            let generation = w.generation();
            Ok(w.prepare_unsigned(job, expiry_blocks).map(|p| (p, generation)))
        })
        .await
        .map_err(err)??;
        let params = sapling_params.clone();
        #[cfg(test)]
        let proving = crate::send_rpc::hooks::Proving::start(state);
        let u = tokio::task::spawn_blocking(move || pczt_wallet::prove_unsigned(p, &params, &network))
            .await
            .map_err(|e| RpcError::new(code::MISC_ERROR, format!("proving task failed: {e}")))??;
        #[cfg(test)]
        drop(proving);
        let store = Arc::clone(&state.store);
        let kept = crate::wstore::with_once(&state.config, &state.backend, move |w| {
            if let Err(e) = w.hold_unsigned(generation, &u) {
                return Ok(Err(e));
            }
            let txid = u.txid.to_string();
            let saved = pczt_wallet::encode(u.pczt.clone()).map_err(|e| anyhow::anyhow!(e)).and_then(|b64| {
                use base64::Engine;
                let bytes = base64::engine::general_purpose::STANDARD.decode(b64)?;
                let s = store.lock().map_err(|_| anyhow::anyhow!("internal state lock poisoned"))?;
                s.save_pczt(&txid, &bytes, u.expiry, u.summary.fee_zat)
            });
            if let Err(e) = saved {
                // Nothing handed out: free the coins again.
                let _ = w.release_unsigned(&u.txid);
                return Err(e.context("keeping the wallet's copy of the PCZT"));
            }
            Ok(Ok(u))
        })
        .await
        .map_err(err)?;
        match kept {
            Err(e) if crate::spend_guard::is_changed(&e) && attempt < 2 => {
                tracing::info!("walletcreatefundedpczt: {}; preparing it again", e.message);
            }
            r => return r.map_err(RpcError::from),
        }
    }
}
