//! Mining RPCs: `zipherd_payout`, `zipherd_getpayout`, `zipherd_cancelpayout`,
//! `zipherd_mineraddress` and `zipherd_miningreport`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use serde_json::{Value, json};
use zcash_protocol::value::Zatoshis;

use crate::history::Filter;
use crate::mining::db;
use crate::payout::{self, Created, Kind, Payee};
use crate::rpc::{AppState, RpcError, code};
use crate::send::Recipient;
use crate::send_rpc::{Ctx, Work, param_err, poisoned};
use crate::store::{KeyState, PAYOUT_METHOD};

type RpcResult = Result<Value, RpcError>;

/// Options of a payout request (the second parameter).
#[derive(Debug, Default, Clone)]
pub struct PayoutOptions {
    pub idempotency_key: Option<String>,
    pub dry_run: bool,
    pub max_fee_zat: Option<u64>,
    pub max_recipients_per_tx: Option<usize>,
}

fn parse_options(v: Option<&Value>) -> Result<PayoutOptions, RpcError> {
    let mut o = PayoutOptions::default();
    let obj = match v {
        None | Some(Value::Null) => return Ok(o),
        Some(Value::Object(m)) => m,
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "options must be an object")),
    };
    for (k, v) in obj {
        match k.as_str() {
            "idempotency_key" => {
                let s =
                    v.as_str().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "idempotency_key must be a string"))?;
                if s.is_empty() || s.len() > 128 || !s.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(param_err("idempotency_key must be 1-128 visible ASCII characters"));
                }
                o.idempotency_key = Some(s.to_string());
            }
            "dry_run" => {
                o.dry_run = v.as_bool().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "dry_run must be a boolean"))?
            }
            "max_fee_zat" => {
                o.max_fee_zat = Some(
                    v.as_u64()
                        .filter(|n| *n <= crate::amount::MAX_MONEY)
                        .ok_or_else(|| param_err("max_fee_zat must be a non-negative integer (zatoshis)"))?,
                )
            }
            "max_recipients_per_tx" => {
                o.max_recipients_per_tx = Some(
                    v.as_u64()
                        .filter(|n| (1..=1_000).contains(n))
                        .ok_or_else(|| param_err("max_recipients_per_tx must be from 1 to 1000"))?
                        as usize,
                )
            }
            other => return Err(param_err(format!("Unknown payout option {other:?}"))),
        }
    }
    Ok(o)
}

/// Validate a payout's recipients: each an address of this network a
/// shielded send can pay (Unified with an Orchard receiver, or transparent),
/// a positive amount in `amount_zat` (integer) or `amount` (ZEC), an optional
/// hex memo for shielded recipients. Each address at most once.
pub fn parse_payees(network: crate::net::Network, entries: &[Value]) -> Result<Vec<Payee>, RpcError> {
    use zcash_keys::address::Address;
    if entries.is_empty() {
        return Err(param_err("No recipients"));
    }
    if entries.len() > payout::MAX_RECIPIENTS {
        return Err(param_err(format!("At most {} recipients per batch", payout::MAX_RECIPIENTS)));
    }
    let mut seen = HashSet::new();
    let mut total = 0u64;
    let mut out = Vec::with_capacity(entries.len());
    for (i, e) in entries.iter().enumerate() {
        let obj =
            e.as_object().ok_or_else(|| RpcError::new(code::TYPE_ERROR, format!("recipient {i} must be an object")))?;
        if let Some(k) = obj.keys().find(|k| !matches!(k.as_str(), "address" | "amount" | "amount_zat" | "memo")) {
            return Err(param_err(format!("recipient {i}: unknown field {k:?}")));
        }
        let address = obj
            .get("address")
            .and_then(Value::as_str)
            .ok_or_else(|| param_err(format!("recipient {i}: missing address")))?
            .to_string();
        let kind = match crate::wallet::decode_address(&network, &address) {
            Some(Address::Unified(ua)) if ua.orchard().is_some() => Kind::Shielded,
            Some(Address::Unified(_)) => {
                return Err(param_err(format!("recipient {i}: a Unified Address without an Orchard receiver")));
            }
            Some(Address::Transparent(_)) => Kind::Transparent,
            Some(Address::Tex(_)) => {
                return Err(param_err(format!("recipient {i}: TEX addresses cannot be paid in a batch")));
            }
            Some(Address::Sapling(_)) => {
                return Err(param_err(format!("recipient {i}: Sapling addresses cannot be paid in a batch")));
            }
            None => {
                return Err(RpcError::new(code::INVALID_ADDRESS, format!("recipient {i}: invalid address {address}")));
            }
        };
        if !seen.insert(address.clone()) {
            return Err(param_err(format!("recipient {i}: {address} is listed twice")));
        }
        let amount_zat = match (obj.get("amount_zat"), obj.get("amount")) {
            (Some(z), None) => z
                .as_u64()
                .filter(|n| (1..=crate::amount::MAX_MONEY).contains(n))
                .ok_or_else(|| param_err(format!("recipient {i}: amount_zat must be a positive integer")))?,
            (None, Some(a)) => crate::amount::parse_zec(a)
                .map_err(|m| RpcError::new(code::TYPE_ERROR, format!("recipient {i}: {m}")))?
                .into_u64(),
            (Some(_), Some(_)) => return Err(param_err(format!("recipient {i}: give amount or amount_zat, not both"))),
            (None, None) => return Err(param_err(format!("recipient {i}: missing amount_zat"))),
        };
        total = total
            .checked_add(amount_zat)
            .filter(|t| *t <= crate::amount::MAX_MONEY)
            .ok_or_else(|| param_err("The batch total is out of range"))?;
        let memo = match obj.get("memo") {
            None | Some(Value::Null) => None,
            Some(Value::String(h)) => {
                let m = hex::decode(h).map_err(|_| param_err(format!("recipient {i}: memo must be hexadecimal")))?;
                if m.len() > 512 {
                    return Err(param_err(format!("recipient {i}: memo is longer than 512 bytes")));
                }
                if kind == Kind::Transparent {
                    return Err(param_err(format!("recipient {i}: a memo cannot be sent to a transparent address")));
                }
                Some(m)
            }
            Some(_) => return Err(param_err(format!("recipient {i}: memo must be a hex string"))),
        };
        out.push(Payee { address, amount_zat, memo, kind });
    }
    Ok(out)
}

fn recipients_of(payees: &[Payee]) -> Result<Vec<Recipient>, RpcError> {
    payees
        .iter()
        .map(|p| {
            Ok(Recipient {
                address: p.address.clone(),
                amount: Zatoshis::from_u64(p.amount_zat).map_err(|_| param_err("amount out of range"))?,
                memo: p.memo.clone(),
            })
        })
        .collect()
}

/// One planned transaction of a dry run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxPlan {
    pub fee_zat: u64,
    /// Proposed from notes spendable now (the fee is the one it would pay);
    /// otherwise the fee is a ZIP 317 estimate.
    pub fundable: bool,
    pub error: Option<String>,
    /// Over the size limit even alone: no transaction can pay it.
    pub too_large: bool,
}

/// Propose every transaction of a batch in order against `db`, as the real
/// batch would build them, without storing, holding or signing anything:
/// each proposal's notes are excluded from the next ones, as a sent
/// transaction's notes are.
///
/// Any transaction whose proposal would be over the size limit is split
/// further: the recipient split assumes a few spends per
/// transaction, and a wallet of many small notes needs more. A transaction
/// is halved until its proposal fits (in request order); one recipient whose
/// payment alone needs too many notes is planned as it is, with the size
/// error. Proposals that cannot be made now (funds not spendable yet) keep
/// the recipient split. Returns the transactions and their plans.
///
/// `limit`: the size to plan under, in bytes, instead of `max_tx_bytes` (a
/// node that refused a transaction as larger than its mempool maximum).
pub fn plan_split(
    db: &mut crate::lean_db::LeanDb<'_>,
    account: u32,
    payees: &[Payee],
    txs: &[Range<usize>],
    limit: Option<usize>,
) -> (Vec<Range<usize>>, Vec<TxPlan>) {
    let limit = limit.unwrap_or_else(crate::tx_size::max_tx_bytes);
    let network = db.network;
    let saved = std::mem::take(&mut db.exclude);
    let mut todo: std::collections::VecDeque<Range<usize>> = txs.iter().cloned().collect();
    let (mut out, mut plans) = (vec![], vec![]);
    while let Some(r) = todo.pop_front() {
        let chunk = &payees[r.clone()];
        let t = chunk.iter().filter(|p| p.kind == Kind::Transparent).count();
        let estimate = payout::estimate_fee(chunk.len() - t, t);
        let proposal = recipients_of(chunk)
            .map_err(|e| crate::send::SendError::new(e.code, e.message))
            .and_then(|rs| crate::send::build_request(network, &rs))
            .and_then(|req| crate::lean_db::propose_payout(db, account, req, crate::wallet::default_policy()))
            .and_then(|p| {
                let shape = crate::tx_size::Shape::of_proposal(&p, &network).map_err(crate::send::wallet_err)?;
                crate::tx_size::check_shape_under(&shape, None, limit)?;
                Ok(p)
            });
        let plan = match proposal {
            Ok(p) => {
                db.exclude.extend(crate::lean_db::proposal_notes(&p));
                TxPlan { fee_zat: crate::lean_db::proposal_fee(&p), fundable: true, error: None, too_large: false }
            }
            Err(e) if crate::tx_size::is_too_large(&e) && r.len() > 1 => {
                let mid = r.start + r.len() / 2;
                todo.push_front(mid..r.end);
                todo.push_front(r.start..mid);
                continue;
            }
            Err(e) => TxPlan {
                fee_zat: estimate,
                fundable: false,
                too_large: crate::tx_size::is_too_large(&e),
                error: Some(e.message),
            },
        };
        out.push(r);
        plans.push(plan);
    }
    db.exclude = saved;
    (out, plans)
}

async fn plan(
    state: &Arc<AppState>,
    payees: Vec<Payee>,
    txs: Vec<Range<usize>>,
    limit: Option<usize>,
) -> Result<(Vec<Range<usize>>, Vec<TxPlan>), RpcError> {
    let h = state.backend.handle().ok_or_else(needs_node_store)?;
    let mut guard = h.store.clone().lock_owned().await;
    let owner = h.owner.clone();
    let network = state.config.chain.network();
    tokio::task::spawn_blocking(move || {
        let account = guard
            .account_of(&owner)
            .ok_or_else(|| RpcError::new(code::WALLET_ERROR, "this wallet has no account yet"))?;
        let mut db = crate::lean_db::LeanDb::new(&mut guard, network);
        Ok(plan_split(&mut db, account, &payees, &txs, limit))
    })
    .await
    .map_err(|e| RpcError::new(code::MISC_ERROR, format!("payout planning failed: {e}")))?
}

/// Whether a payout transaction that failed with `e` (its key now `after`)
/// is to be split again, and the size in bytes to plan its parts under:
/// - refused before signing as over `max_tx_bytes` (nothing recorded under
///   its key): the configured limit;
/// - refused by our node on its first broadcast as larger than its mempool
///   maximum (`send_rpc::first_broadcast_done`: the send is invalid, its
///   inputs released, its bytes never left the node): under the size the
///   node refused, and under the relay limit payouts plan against.
fn resplit_limit(e: &RpcError, after: Option<&crate::store::KeyState>, max_tx_bytes: usize) -> Option<usize> {
    if e.message.contains("-byte limit nodes relay") && after.is_none() {
        return Some(crate::tx_size::max_tx_bytes());
    }
    if e.code != code::VERIFY_REJECTED || !e.message.contains("exceeding the configured mempool maximum") {
        return None;
    }
    let refused = e
        .message
        .split("transaction is ")
        .nth(1)
        .and_then(|r| r.split(' ').next())
        .and_then(|n| n.parse::<usize>().ok());
    let plan = payout::plan_limit(max_tx_bytes);
    Some(refused.map_or(plan, |n| plan.min(n.saturating_sub(1))))
}

fn needs_node_store() -> RpcError {
    RpcError::new(code::WALLET_ERROR, "Payout batches need the node store (node_rpc, wallet_store = \"node\")")
}

/// `zipherd_payout [{"address":..,"amount_zat":n|"amount":zec,"memo":"hex"},..] ( {"idempotency_key":..,"dry_run":bool,"max_fee_zat":n,"max_recipients_per_tx":n} )`
///
/// Splits the recipients across as many transactions as the size limit
/// needs, stores the batch, then builds and broadcasts its transactions in
/// the background; returns the batch's status (see `zipherd_getpayout`).
/// The idempotency key (the option or the `Idempotency-Key` header) is
/// required: a retry with it returns the same batch and never pays anyone
/// twice. With `dry_run` it returns the transactions and fees it would use,
/// spending and holding nothing.
pub async fn zipherd_payout(state: &Arc<AppState>, ctx: &Ctx, params: &[Value]) -> RpcResult {
    let Some(Value::Array(entries)) = params.first() else {
        return Err(RpcError::new(code::TYPE_ERROR, "recipients must be an array"));
    };
    let opts = parse_options(params.get(1))?;
    if state.backend.handle().is_none() {
        return Err(needs_node_store());
    }
    let network = state.config.chain.network();
    let payees = parse_payees(network, entries)?;
    let kinds: Vec<Kind> = payees.iter().map(|p| p.kind).collect();
    let max_per_tx = opts.max_recipients_per_tx.unwrap_or(payout::MAX_RECIPIENTS);
    let txs = payout::split(&kinds, payout::plan_limit(state.config.max_tx_bytes), max_per_tx).map_err(param_err)?;

    if opts.dry_run {
        let (txs, plans) = plan(state, payees.clone(), txs, None).await?;
        return Ok(dry_run_json(&payees, &txs, &plans, opts.max_fee_zat));
    }

    if state.config.is_watch_only() {
        return Err(RpcError::new(
            code::WALLET_ERROR,
            "Error: Private keys are disabled for this wallet (a dry run works; pay from the signing wallet)",
        ));
    }
    let key = match (&ctx.idempotency_key, &opts.idempotency_key) {
        (Some(a), Some(b)) if a != b => return Err(param_err("The Idempotency-Key header and idempotency_key differ")),
        (Some(k), _) | (None, Some(k)) => k.clone(),
        (None, None) => {
            return Err(param_err(
                "A payout needs an idempotency key (the idempotency_key option or the Idempotency-Key header)",
            ));
        }
    };
    if payout::is_reserved_key(&key) {
        return Err(param_err(format!("Idempotency keys starting with {} are reserved", payout::KEY_PREFIX)));
    }
    let hash = payout::request_hash(&payees, opts.max_fee_zat, max_per_tx);
    if let Some(b) = db(state, |d| d.batch(&key))? {
        if b.idempotency_key != key || b.request_hash != hash {
            return Err(param_err("This idempotency key was already used for a different payout"));
        }
        kick(state, &b.id);
        return batch_status(state, &b.id).await;
    }
    // One key names one payment wallet-wide: a key an ordinary send (or
    // another payout) used is refused here, before anything else.
    if let Some((method, h)) = state.store.lock().map_err(poisoned)?.key_identity(&key).map_err(RpcError::from)?
        && (method != PAYOUT_METHOD || h != hash)
    {
        return Err(param_err("Idempotency-Key was already used for a different request"));
    }
    if !state.keystore.is_unlocked().await {
        return Err(RpcError::new(
            code::UNLOCK_NEEDED,
            "Error: Please enter the wallet passphrase with walletpassphrase first.",
        ));
    }
    let (txs, plans) = plan(state, payees.clone(), txs, None).await?;
    // Nothing is stored for a payment no transaction can make from these notes.
    if let Some((r, p)) = txs.iter().zip(&plans).find(|(_, p)| p.too_large) {
        return Err(param_err(format!(
            "Recipient {} cannot be paid in one transaction from the notes spendable now: {}",
            r.start,
            p.error.as_deref().unwrap_or_default()
        )));
    }
    let planned: u64 = plans.iter().map(|p| p.fee_zat).sum();
    if let Some(cap) = opts.max_fee_zat
        && planned > cap
    {
        return Err(param_err(format!(
            "This payout would pay about {planned} zatoshis in fees over {} transactions, over max_fee_zat {cap}",
            txs.len()
        )));
    }
    let with_fees: Vec<(Range<usize>, u64)> = txs.iter().cloned().zip(plans.iter().map(|p| p.fee_zat)).collect();
    // Reserve the key in the send log first (a crash before the batch is
    // stored leaves it reserved for this same request only), so no ordinary
    // send can take it once the batch exists.
    if !state.store.lock().map_err(poisoned)?.reserve_key(&key, PAYOUT_METHOD, &hash).map_err(RpcError::from)? {
        return Err(param_err("Idempotency-Key was already used for a different request"));
    }
    let created = db(state, |d| d.create(&key, &hash, opts.max_fee_zat, &payees, &with_fees))?;
    let id = match created {
        Created::New(id) => {
            tracing::info!(
                "payout {id}: {} recipients in {} transactions, stored before building",
                payees.len(),
                txs.len()
            );
            id
        }
        Created::Existing(id) => id,
        Created::Conflict => return Err(param_err("This idempotency key was already used for a different payout")),
    };
    kick(state, &id);
    batch_status(state, &id).await
}

/// Build the batch's remaining transactions in the background.
fn kick(state: &Arc<AppState>, id: &str) {
    let (st, id) = (Arc::clone(state), id.to_string());
    // Unloaded meanwhile: the stored batch goes on once it is loaded again.
    let Ok(guard) = state.enter() else { return };
    tokio::spawn(async move {
        let _guard = guard;
        if let Err(e) = run_batch(&st, &id).await {
            tracing::warn!("payout {id}: {}", e.message);
        }
    });
}

fn dry_run_json(payees: &[Payee], txs: &[Range<usize>], plans: &[TxPlan], max_fee: Option<u64>) -> Value {
    let total_fee: u64 = plans.iter().map(|p| p.fee_zat).sum();
    let total_amount: u64 = payees.iter().map(|p| p.amount_zat).sum();
    let mut recipients = Vec::with_capacity(payees.len());
    let transactions: Vec<Value> = txs
        .iter()
        .zip(plans)
        .enumerate()
        .map(|(seq, (r, p))| {
            let shares = payout::fee_shares(p.fee_zat, r.len());
            for (i, share) in r.clone().zip(shares) {
                recipients.push(json!({
                    "index": i,
                    "address": payees[i].address,
                    "amount_zat": payees[i].amount_zat,
                    "tx": seq,
                    "fee_share_zat": share,
                }));
            }
            json!({
                "seq": seq,
                "recipients": r.len(),
                "amount_zat": payees[r.clone()].iter().map(|p| p.amount_zat).sum::<u64>(),
                "fee_zat": p.fee_zat,
                "fundable_now": p.fundable,
                "too_large": p.too_large,
                "error": p.error,
            })
        })
        .collect();
    json!({
        "dry_run": true,
        "transactions": txs.len(),
        "recipients_total": payees.len(),
        "amount_zat": total_amount,
        "total_fee_zat": total_fee,
        "fee_per_transaction": plans.iter().map(|p| p.fee_zat).collect::<Vec<_>>(),
        "fundable_now": plans.iter().all(|p| p.fundable),
        "within_max_fee": max_fee.map(|m| total_fee <= m),
        "plan": transactions,
        "recipients": recipients,
    })
}

/// A sent transaction's fee, from the wallet's record of it.
async fn sent_fee(state: &Arc<AppState>, txid: &str) -> Option<u64> {
    let id = zcash_protocol::TxId::from_hex(txid)?;
    let h = state.backend.handle()?;
    let store = h.store.lock().await;
    store
        .conn
        .query_row("SELECT fee_zat FROM sent_txs WHERE txid = ?1", [&id.as_ref()[..]], |r| r.get::<_, i64>(0))
        .ok()
        .and_then(|f| u64::try_from(f).ok())
}

/// The recipients of one batch transaction, as the request pays them.
fn payees_of(next: &payout::NextTx) -> Vec<Payee> {
    next.recipients
        .iter()
        .map(|r| Payee {
            address: r.address.clone(),
            amount_zat: r.amount_zat,
            memo: r.memo.clone(),
            kind: Kind::Shielded,
        })
        .collect()
}

/// Build and send a batch's remaining transactions, in order. Stops at the
/// first one that cannot be built now (nothing signed); the batch resumes on
/// the next attempt.
pub async fn run_batch(state: &Arc<AppState>, id: &str) -> Result<(), RpcError> {
    let _one = state.mining.payout_lock.lock().await;
    // Locked: nothing to try (and no failed attempt to back off from).
    if !state.keystore.is_unlocked().await {
        return Err(RpcError::new(
            code::UNLOCK_NEEDED,
            "the wallet is locked; the batch resumes once it is unlocked (walletpassphrase)",
        ));
    }
    if let Some(why) = db(state, |d| d.batch(id))?.and_then(|b| b.blocked) {
        return Err(RpcError::new(code::WALLET_ERROR, format!("payout {id} is blocked: {why}")));
    }
    // Sent transactions a reorg made invalid: rebuilt under their own key,
    // with the same recipients (send_rpc::execute builds the replacement and
    // refuses one that could be mined next to any transaction of the key).
    // One at a time, each capped by the batch as it is after the last one
    // (with its actual fee), never by one snapshot taken before them all.
    let mut tried = HashSet::new();
    loop {
        reconcile(state, id).await?;
        let next = {
            let store = state.store.lock().map_err(poisoned)?;
            db(state, |d| payout::next_to_replace(d, &store, id, &tried))
        };
        let next = match next {
            Ok(Some(n)) => n,
            Ok(None) => break,
            Err(e) => {
                tracing::warn!("payout {id}: not replacing an invalid transaction yet: {}", e.message);
                break;
            }
        };
        tried.insert(next.seq);
        let work = Work::Payout { recipients: recipients_of(&payees_of(&next))?, max_fee_zat: next.max_fee_zat };
        let ctx = Ctx { idempotency_key: Some(next.send_key.clone()), principal: None };
        match crate::send_rpc::execute(state, &ctx, PAYOUT_METHOD, &[], work).await {
            Ok(txid) => {
                let fee = sent_fee(state, &txid).await;
                db(state, |d| d.set_txid(id, next.seq, &txid, fee))?;
                tracing::info!("payout {id}: transaction {} of {} is {txid} now", next.number, next.total);
            }
            Err(e) => tracing::warn!("payout {id}: transaction {} not replaced yet: {}", next.number, e.message),
        }
    }
    loop {
        // Take up what the send log already decided, then learn the actual
        // fees of what was sent from the wallet (a crash may have come before
        // the batch recorded them), before the budget is computed.
        let settled = {
            let store = state.store.lock().map_err(poisoned)?;
            db(state, |d| payout::settle_pending(d, &store, id))
        };
        if let Err(e) = settled {
            db(state, |d| d.attempt_failed(id, &e.message))?;
            return Err(e);
        }
        reconcile(state, id).await?;
        let next = {
            let store = state.store.lock().map_err(poisoned)?;
            db(state, |d| payout::next_to_build(d, &store, id))
        };
        let next = match next {
            Ok(Some(n)) => n,
            Ok(None) => break,
            Err(e) => {
                db(state, |d| d.attempt_failed(id, &e.message))?;
                return Err(e);
            }
        };
        let work = Work::Payout { recipients: recipients_of(&payees_of(&next))?, max_fee_zat: next.max_fee_zat };
        let ctx = Ctx { idempotency_key: Some(next.send_key.clone()), principal: None };
        match crate::send_rpc::execute(state, &ctx, PAYOUT_METHOD, &[], work).await {
            Ok(txid) => {
                let fee = sent_fee(state, &txid).await;
                db(state, |d| d.set_sent(id, next.seq, &txid, fee))?;
                tracing::info!("payout {id}: transaction {} of {} is {txid}", next.number, next.total);
            }
            Err(e) => {
                // Committed despite the error, its key holds the txid: the
                // next turn of the loop records it. Otherwise nothing was signed.
                let after = state.store.lock().map_err(poisoned)?.key_state(&next.send_key).map_err(RpcError::from)?;
                let limit = resplit_limit(&e, after.as_ref(), state.config.max_tx_bytes);
                if limit.is_none() && matches!(after, Some(KeyState::Done { .. } | KeyState::InFlight { .. })) {
                    continue;
                }
                // Too large now (the notes fragmented since it was planned, or
                // our node refused it as larger than its mempool maximum):
                // split it again, once, durably, then build the parts.
                if let Some(limit) = limit.filter(|_| next.recipients.len() > 1) {
                    let payees = payees_of(&next);
                    let n = payees.len();
                    let (parts, plans) = plan(state, payees, std::iter::once(0..n).collect(), Some(limit)).await?;
                    if parts.len() > 1 {
                        let with_fees: Vec<(Range<usize>, u64)> =
                            parts.into_iter().zip(plans.iter().map(|p| p.fee_zat)).collect();
                        match db(state, |d| d.resplit(id, next.seq, &with_fees))? {
                            payout::Resplit::Split(new) => {
                                tracing::info!(
                                    "payout {id}: transaction {} is too large for the notes spendable now; split into {}",
                                    next.number,
                                    new.len()
                                );
                                continue;
                            }
                            payout::Resplit::OverBudget { planned, cap } => {
                                tracing::warn!(
                                    "payout {id}: blocked: splitting transaction {} would plan {planned} zatoshis in \
                                     fees, over max_fee_zat {cap}",
                                    next.number
                                );
                                break;
                            }
                        }
                    }
                }
                tracing::warn!("payout {id}: transaction {} not built yet: {}", next.number, e.message);
                db(state, |d| d.attempt_failed(id, &e.message))?;
                break;
            }
        }
    }
    Ok(())
}

/// `zipherd_getpayout "batch_id"|"idempotency_key"` → the batch, its
/// transactions and every recipient's status.
pub async fn zipherd_getpayout(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let id =
        params.first().and_then(Value::as_str).ok_or_else(|| RpcError::new(code::TYPE_ERROR, "batch id required"))?;
    let b = db(state, |d| d.batch(id))?
        .ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "No payout with that id or key"))?;
    batch_status(state, &b.id).await
}

/// `zipherd_cancelpayout "batch_id"|"idempotency_key"`: stop building a
/// batch. Transactions already sent stay sent; the ones not built yet are
/// cancelled and their recipients are not paid.
pub async fn zipherd_cancelpayout(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let id =
        params.first().and_then(Value::as_str).ok_or_else(|| RpcError::new(code::TYPE_ERROR, "batch id required"))?;
    let b = db(state, |d| d.batch(id))?
        .ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "No payout with that id or key"))?;
    {
        // No build of this batch runs meanwhile.
        let _one = state.mining.payout_lock.lock().await;
        let store = state.store.lock().map_err(poisoned)?;
        db(state, |d| payout::cancel_pending(d, &store, &b.id))?;
    }
    tracing::info!("payout {}: cancelled what was not built", b.id);
    batch_status(state, &b.id).await
}

/// Make batch `id` follow its keys (see `payout::follow_keys`), and fill in
/// the fees of its transactions from the wallet's records of them. Returns
/// its transactions as they are then. Payout status, building and the mining
/// report all read a batch through this.
async fn reconcile(state: &Arc<AppState>, id: &str) -> Result<Vec<payout::TxRow>, RpcError> {
    {
        let store = state.store.lock().map_err(poisoned)?;
        db(state, |d| payout::follow_keys(d, &store, id))?;
    }
    let txs = db(state, |d| d.txs(id))?;
    let mut learned = false;
    for t in txs.iter().filter(|t| t.fee_zat.is_none()) {
        if let Some(txid) = &t.txid
            && let Some(f) = sent_fee(state, txid).await
        {
            db(state, |d| d.set_fee(id, t.seq, txid, f))?;
            learned = true;
        }
    }
    if learned { db(state, |d| d.txs(id)) } else { Ok(txs) }
}

/// The status of batch `id`, read from its tables and the send log.
pub async fn batch_status(state: &Arc<AppState>, id: &str) -> RpcResult {
    let b =
        db(state, |d| d.batch(id))?.ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "No payout with that id"))?;
    // The transactions their keys resolve to now, with their fees.
    let txs = reconcile(state, id).await?;
    let rows = db(state, |d| d.recipients(id))?;
    // Confirmations as `zipherd_sendstatus` counts them: from the wallet's
    // scanned height, not the node's tip.
    let tip = crate::rpc::confirmation_tip(state).await?;
    let fees: HashMap<usize, u64> = txs.iter().filter_map(|t| Some((t.seq, t.fee_zat?))).collect();
    let mut send_states: HashMap<usize, (String, Option<u32>)> = HashMap::new();
    {
        let store = state.store.lock().map_err(poisoned)?;
        for t in &txs {
            if let Some(txid) = &t.txid
                && let Some(s) = store.status(txid).map_err(RpcError::from)?
            {
                send_states.insert(t.seq, (s.state, s.mined_height));
            }
        }
    }
    let mut by_seq: BTreeMap<usize, Vec<&payout::RecipientRow>> = BTreeMap::new();
    for r in &rows {
        by_seq.entry(r.seq).or_default().push(r);
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut recipients = Vec::with_capacity(rows.len());
    let mut tx_json = Vec::with_capacity(txs.len());
    let mut fee_paid = 0u64;
    let mut final_txs = 0usize;
    for t in &txs {
        let send = send_states.get(&t.seq);
        let status =
            if t.state == "split" { "split" } else { payout::recipient_status(&t.state, send.map(|s| s.0.as_str())) };
        let confirmations = match (send.and_then(|s| s.1), tip) {
            (Some(h), Some(tip)) => tip.saturating_sub(h) + 1,
            _ => 0,
        };
        let fee = fees.get(&t.seq).copied();
        if matches!(status, "mined" | "broadcast") {
            fee_paid += fee.unwrap_or(0);
        }
        if (status == "mined" && confirmations >= crate::store::FINALITY_MARGIN)
            || matches!(status, "failed" | "cancelled")
        {
            final_txs += 1;
        }
        let members = by_seq.get(&t.seq).cloned().unwrap_or_default();
        let shares = payout::fee_shares(fee.unwrap_or(t.planned_fee_zat), members.len());
        for (r, share) in members.iter().zip(shares) {
            *counts.entry(status).or_default() += 1;
            recipients.push(json!({
                "index": r.index,
                "address": r.address,
                "amount_zat": r.amount_zat,
                "tx": t.seq,
                "txid": t.txid,
                "status": status,
                "fee_share_zat": share,
            }));
        }
        tx_json.push(json!({
            "seq": t.seq,
            "txid": t.txid,
            "status": status,
            "recipients": members.len(),
            "amount_zat": members.iter().map(|r| r.amount_zat).sum::<u64>(),
            "fee_zat": fee,
            "planned_fee_zat": t.planned_fee_zat,
            "confirmations": confirmations,
            "send_state": send.map(|s| s.0.clone()),
            "error": t.error,
        }));
    }
    recipients.sort_by_key(|r| r["index"].as_u64());
    // A transaction split into others is replaced by them.
    let live = txs.iter().filter(|t| t.state != "split").count();
    let state_name = if txs.iter().any(|t| t.state == "pending") {
        if b.blocked.is_some() { "blocked" } else { "pending" }
    } else if final_txs == live {
        "complete"
    } else {
        "sent"
    };
    Ok(json!({
        "batch_id": b.id,
        "idempotency_key": b.idempotency_key,
        "created_at": b.created_at,
        "state": state_name,
        "transactions": live,
        "recipients_total": rows.len(),
        "amount_zat": rows.iter().map(|r| r.amount_zat).sum::<u64>(),
        "planned_fee_zat": txs.iter().filter(|t| t.state != "split").map(|t| t.planned_fee_zat).sum::<u64>(),
        "fee_zat": fee_paid,
        "max_fee_zat": b.max_fee_zat,
        "counts": counts,
        "last_error": b.last_error,
        "blocked": b.blocked,
        "next_attempt_in_secs": (state_name == "pending" && b.attempts > 0).then(|| {
            (b.last_attempt_at + payout::retry_after(b.attempts) - unix_now()).max(0)
        }),
        "txs": tx_json,
        "recipients": recipients,
    }))
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

/// `zipherd_mineraddress` → the shielded Unified Address to set as the
/// node's miner address. The same address every call.
pub async fn zipherd_mineraddress(state: &Arc<AppState>) -> RpcResult {
    let address = crate::mining::miner_address(state).await?;
    let network = state.config.chain.network();
    Ok(json!({
        "address": address,
        "receiver_types": crate::parity_rpc::receiver_types(&network, &address),
        "how": "Set this as the node's miner address (its `miner_address` setting, in the `[mining]` section of the node's config) and restart the node. Block rewards then arrive as shielded coinbase, spendable after 100 confirmations.",
    }))
}

// --------------------------------------------------------------- report

/// A report range: block heights, or UTC dates (whole days), inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    Height(u32),
    /// Unix seconds.
    Time(i64),
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD` → unix seconds at its start (UTC).
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let (y, m, d) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || y.len() != 4 || m.len() != 2 || d.len() != 2 {
        return None;
    }
    let (y, m, d): (i64, u32, u32) = (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&m) || d == 0 || d > days[m as usize - 1] {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400)
}

fn parse_bound(v: Option<&Value>, end: bool) -> Result<Option<Bound>, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) if v.is_u64() => Ok(Some(Bound::Height(
            v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| param_err("height out of range"))?,
        ))),
        Some(Value::String(s)) => {
            if let Ok(h) = s.parse::<u32>() {
                return Ok(Some(Bound::Height(h)));
            }
            let t =
                parse_date(s).ok_or_else(|| param_err(format!("{s:?} is neither a height nor a YYYY-MM-DD date")))?;
            // A date range covers whole days: the end date up to its last second.
            Ok(Some(Bound::Time(if end { t + 86_399 } else { t })))
        }
        Some(_) => Err(RpcError::new(code::TYPE_ERROR, "from and to must be heights or YYYY-MM-DD dates")),
    }
}

/// Whether a block (height, time) is in `[from, to]`.
fn in_range(from: Option<Bound>, to: Option<Bound>, height: u32, time: Option<i64>) -> bool {
    let ok = |b: Option<Bound>, lower: bool| match b {
        None => true,
        Some(Bound::Height(h)) => {
            if lower {
                height >= h
            } else {
                height <= h
            }
        }
        Some(Bound::Time(t)) => time.is_some_and(|x| if lower { x >= t } else { x <= t }),
    };
    ok(from, true) && ok(to, false)
}

/// A block reward in a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reward {
    pub height: u32,
    pub txid: String,
    pub vout: u32,
    pub pool: String,
    pub amount_zat: u64,
    pub block_time: Option<i64>,
    /// `matured`, `immature` or `orphaned`.
    pub status: &'static str,
}

/// One recipient paid by a payout transaction, in a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayoutLine {
    pub batch: String,
    pub seq: usize,
    pub txid: String,
    pub height: u32,
    pub block_time: Option<i64>,
    pub address: String,
    pub amount_zat: u64,
    pub fee_share_zat: u64,
}

/// Report totals, all in zatoshis.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Totals {
    pub rewards: usize,
    pub matured_zat: u64,
    pub immature_zat: u64,
    pub orphaned_zat: u64,
    pub payouts: usize,
    pub payout_transactions: usize,
    pub paid_zat: u64,
    pub fees_zat: u64,
}

pub fn totals(rewards: &[Reward], payouts: &[PayoutLine]) -> Totals {
    let mut t = Totals { rewards: rewards.len(), payouts: payouts.len(), ..Default::default() };
    for r in rewards {
        match r.status {
            "matured" => t.matured_zat += r.amount_zat,
            "immature" => t.immature_zat += r.amount_zat,
            _ => t.orphaned_zat += r.amount_zat,
        }
    }
    let mut txs = HashSet::new();
    for p in payouts {
        t.paid_zat += p.amount_zat;
        t.fees_zat += p.fee_share_zat;
        txs.insert(p.txid.as_str());
    }
    t.payout_transactions = txs.len();
    t
}

/// `zipherd_miningreport ( from to )` → block rewards, payouts and totals in
/// `[from, to]`: heights, or `YYYY-MM-DD` dates (UTC, whole days). A reward
/// counts at its block; a payout at the block its transaction was mined in.
pub async fn zipherd_miningreport(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let from = parse_bound(params.first(), false)?;
    let to = parse_bound(params.get(1), true)?;
    if matches!(
        (from, to),
        (Some(Bound::Height(_)), Some(Bound::Time(_))) | (Some(Bound::Time(_)), Some(Bound::Height(_)))
    ) {
        return Err(param_err("from and to must both be heights or both be dates"));
    }
    let (entries, tip) =
        crate::rpc::with_w(state, |w| Ok((w.history(Filter::All)?, w.scanned_height()?.unwrap_or(0)))).await?;

    let mut rewards = vec![];
    let mut live = HashSet::new();
    let mut times: HashMap<String, (u32, Option<i64>)> = HashMap::new();
    for e in &entries {
        if let Some(h) = e.mined_height {
            times.entry(e.txid.clone()).or_insert((h, e.block_time));
        }
        if !(e.category == "generate" && e.coinbase) {
            continue;
        }
        let Some(h) = e.mined_height else { continue };
        live.insert((e.txid.clone(), e.pool.to_string(), e.vout));
        if !in_range(from, to, h, e.block_time) {
            continue;
        }
        let mature = tip.saturating_sub(h) + 1 >= crate::lean::COINBASE_MATURITY;
        rewards.push(Reward {
            height: h,
            txid: e.txid.clone(),
            vout: e.vout,
            pool: e.pool.to_string(),
            amount_zat: e.amount_zat.unsigned_abs(),
            block_time: e.block_time,
            status: if mature { "matured" } else { "immature" },
        });
    }
    // Orphaned rewards are only in the coinbase tracker.
    let tracked =
        state.events.lock().map_err(|_| RpcError::new(code::MISC_ERROR, "event log poisoned"))?.tracked_coinbase()?;
    for row in tracked.values().filter(|r| r.state == "orphaned") {
        if live.contains(&(row.key.txid.clone(), row.key.pool.clone(), row.key.vout))
            || !in_range(from, to, row.height, row.block_time)
        {
            continue;
        }
        rewards.push(Reward {
            height: row.height,
            txid: row.key.txid.clone(),
            vout: row.key.vout,
            pool: row.key.pool.clone(),
            amount_zat: row.amount_zat.unsigned_abs(),
            block_time: row.block_time,
            status: "orphaned",
        });
    }
    rewards.sort_by(|a, b| (a.height, &a.txid, a.vout).cmp(&(b.height, &b.txid, b.vout)));

    // Payouts: every recipient of every payout transaction mined in range.
    let mut payouts = vec![];
    for id in db(state, |d| d.batch_ids())? {
        // Each transaction as its key resolves now (a replaced one may have
        // been mined after all), with its fee.
        reconcile(state, &id).await?;
        let mined = {
            let store = state.store.lock().map_err(poisoned)?;
            db(state, |d| payout::mined_txs(d, &store, &id))?
        };
        let rows = db(state, |d| d.recipients(&id))?;
        for (t, h) in &mined {
            let (t, h) = (t, *h);
            let Some(txid) = &t.txid else { continue };
            let time = times.get(txid).and_then(|(_, t)| *t);
            if !in_range(from, to, h, time) {
                continue;
            }
            let fee = match t.fee_zat {
                Some(f) => f,
                None => sent_fee(state, txid).await.unwrap_or(t.planned_fee_zat),
            };
            let members: Vec<_> = rows.iter().filter(|r| r.seq == t.seq).collect();
            for (r, share) in members.iter().zip(payout::fee_shares(fee, members.len())) {
                payouts.push(PayoutLine {
                    batch: id.clone(),
                    seq: t.seq,
                    txid: txid.clone(),
                    height: h,
                    block_time: time,
                    address: r.address.clone(),
                    amount_zat: r.amount_zat,
                    fee_share_zat: share,
                });
            }
        }
    }
    payouts.sort_by(|a, b| (a.height, &a.batch, a.seq).cmp(&(b.height, &b.batch, b.seq)));
    let t = totals(&rewards, &payouts);
    let bound_json = |b: Option<Bound>| match b {
        None => Value::Null,
        Some(Bound::Height(h)) => json!(h),
        Some(Bound::Time(t)) => json!(t),
    };
    Ok(json!({
        "from": bound_json(from),
        "to": bound_json(to),
        "tip": tip,
        "rewards": rewards.iter().map(|r| json!({
            "height": r.height,
            "txid": r.txid,
            "vout": r.vout,
            "pool": r.pool,
            "amount_zat": r.amount_zat,
            "block_time": r.block_time,
            "status": r.status,
        })).collect::<Vec<_>>(),
        "payouts": payouts.iter().map(|p| json!({
            "batch": p.batch,
            "seq": p.seq,
            "txid": p.txid,
            "height": p.height,
            "block_time": p.block_time,
            "address": p.address,
            "amount_zat": p.amount_zat,
            "fee_share_zat": p.fee_share_zat,
        })).collect::<Vec<_>>(),
        "totals": {
            "rewards": t.rewards,
            "matured_zat": t.matured_zat,
            "immature_zat": t.immature_zat,
            "orphaned_zat": t.orphaned_zat,
            "payouts": t.payouts,
            "payout_transactions": t.payout_transactions,
            "paid_zat": t.paid_zat,
            "fees_zat": t.fees_zat,
        },
    }))
}

/// A report (as `zipherd_miningreport` returns it) as CSV: one row per
/// reward and per payout recipient, then one `total` row per total.
pub fn report_csv(report: &Value) -> String {
    let cell = |v: &Value| match v {
        Value::Null => String::new(),
        Value::String(s) => {
            if s.contains([',', '"', '\n']) {
                format!("\"{}\"", s.replace('"', "\"\""))
            } else {
                s.clone()
            }
        }
        other => other.to_string(),
    };
    let mut out = String::from("type,height,block_time,txid,vout,batch,address,amount_zat,fee_zat,status\n");
    for r in report["rewards"].as_array().into_iter().flatten() {
        out += &format!(
            "reward,{},{},{},{},,,{},,{}\n",
            cell(&r["height"]),
            cell(&r["block_time"]),
            cell(&r["txid"]),
            cell(&r["vout"]),
            cell(&r["amount_zat"]),
            cell(&r["status"])
        );
    }
    for p in report["payouts"].as_array().into_iter().flatten() {
        out += &format!(
            "payout,{},{},{},,{},{},{},{},mined\n",
            cell(&p["height"]),
            cell(&p["block_time"]),
            cell(&p["txid"]),
            cell(&p["batch"]),
            cell(&p["address"]),
            cell(&p["amount_zat"]),
            cell(&p["fee_share_zat"])
        );
    }
    if let Some(t) = report["totals"].as_object() {
        for (k, v) in t {
            out += &format!("total,,,,,,{k},{},,\n", cell(v));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A payout transaction is split again when it was refused as too large
    /// before signing (nothing recorded under its key) or by our node's
    /// mempool size limit, under the smaller of the size refused and the
    /// relay limit payouts plan against; never for anything else.
    #[test]
    fn a_payout_transaction_is_split_again_only_when_too_large() {
        use crate::store::KeyState;
        let err = |code, m: &str| RpcError::new(code, m);
        let node = err(
            code::VERIFY_REJECTED,
            "Transaction ab was refused by the node: sendrawtransaction: node error -25: failed to validate tx: \
             transaction did not pass mempool policy: transaction is 760296 bytes, exceeding the configured mempool \
             maximum. It was not relayed",
        );
        let inflight = KeyState::InFlight { txid: "ab".into(), rejected: None, expiry_height: 0 };
        assert_eq!(resplit_limit(&node, Some(&inflight), 0), Some(crate::tx_size::DEFAULT_MAX_TX_BYTES));
        assert_eq!(resplit_limit(&node, Some(&inflight), 1_000_000), Some(760_295));
        let pre = err(code::INVALID_PARAMETER, "about 300000 bytes, over the 250000-byte limit nodes relay");
        assert_eq!(resplit_limit(&pre, None, 0), Some(crate::tx_size::max_tx_bytes()));
        assert_eq!(resplit_limit(&pre, Some(&inflight), 0), None, "something was recorded under the key");
        let other = err(code::VERIFY_REJECTED, "Transaction ab was refused by the node: bad-txns-in-belowout");
        assert_eq!(resplit_limit(&other, Some(&inflight), 0), None);
        assert_eq!(resplit_limit(&err(code::WALLET_ERROR, "Insufficient funds"), None, 0), None);
    }

    const UA_TEST: &str = "utest1ql5ajapd9hj4y3hp3tp2m4r353a7d2nz76ju5rrk879f7ryxekqjlu7x8r3k368ls3jq5wvwmd4xnyh8h5jaekhv447uf92h6ur2r0m5";
    const T_TEST: &str = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";
    const NET: crate::net::Network = crate::net::Network::TestNetwork;

    #[test]
    fn payees_are_validated() {
        let p = parse_payees(
            NET,
            &[
                json!({"address": UA_TEST, "amount_zat": 150_000, "memo": "6869"}),
                json!({"address": T_TEST, "amount": "0.001"}),
            ],
        )
        .unwrap();
        assert_eq!(p[0].kind, Kind::Shielded);
        assert_eq!(p[1], Payee { address: T_TEST.into(), amount_zat: 100_000, memo: None, kind: Kind::Transparent });
        let bad = |v: Value| parse_payees(NET, &[v]).is_err();
        assert!(bad(json!({"address": UA_TEST, "amount_zat": 0})));
        assert!(bad(json!({"address": UA_TEST, "amount_zat": -5})));
        assert!(bad(json!({"address": UA_TEST, "amount_zat": 1.5})));
        assert!(bad(json!({"address": UA_TEST})));
        assert!(bad(json!({"address": UA_TEST, "amount_zat": 1, "amount": 1})));
        assert!(bad(json!({"address": T_TEST, "amount_zat": 1, "memo": "00"})), "memo to transparent");
        assert!(bad(json!({"address": "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs", "amount_zat": 1})), "mainnet address");
        assert!(bad(json!({"address": UA_TEST, "amount_zat": 1, "extra": 1})));
        assert!(bad(json!({"address": UA_TEST, "amount_zat": crate::amount::MAX_MONEY + 1})));
        assert!(parse_payees(NET, &[]).is_err());
        // The same address twice is refused (it would be paid twice).
        let dup = [json!({"address": T_TEST, "amount_zat": 1}), json!({"address": T_TEST, "amount_zat": 2})];
        assert!(parse_payees(NET, &dup).is_err());
        // The total stays in range.
        let big = [
            json!({"address": UA_TEST, "amount_zat": crate::amount::MAX_MONEY}),
            json!({"address": T_TEST, "amount_zat": 1}),
        ];
        assert!(parse_payees(NET, &big).is_err());
    }

    /// A dry run proposes exactly what the batch builds: its fees equal the
    /// fees of the transactions the real job path creates one after another
    /// (each holding its notes, as a sent transaction does), and it holds and
    /// signs nothing itself.
    #[test]
    fn dry_run_fees_are_the_fees_the_batch_pays() {
        use crate::difftest::{fixture, lean_store, ufvks};
        use crate::lean_db::LeanDb;
        let f = fixture();
        let keys = ufvks();
        let dir = tempfile::tempdir().unwrap();
        let mut store = lean_store(&f, &keys, &dir.path().join("lean.sqlite"));
        let tip = f.blocks.last().unwrap().height as u32;
        store.chain_tip = Some(tip);
        let ua = |j: u32| {
            keys[1]
                .find_address(zip32::DiversifierIndex::from(j), zcash_keys::keys::UnifiedAddressRequest::SHIELDED)
                .unwrap()
                .0
                .encode(&NET)
        };
        let payees = parse_payees(
            NET,
            &[
                json!({"address": ua(10), "amount_zat": 50_000_000}),
                json!({"address": ua(20), "amount_zat": 100_000}),
                json!({"address": ua(30), "amount_zat": 25_000, "memo": "6d696e6572"}),
                json!({"address": T_TEST, "amount_zat": 10_000}),
            ],
        )
        .unwrap();
        let txs = vec![0..1, 1..2, 2..4];
        let (split, dry) = plan_split(&mut LeanDb::new(&mut store, NET), 0, &payees, &txs, None);
        assert_eq!(split, txs, "every transaction fits as split");
        assert!(dry.iter().all(|p| p.fundable), "{dry:?}");
        assert!(store.notes.iter().all(|n| n.pending.is_none()), "a dry run holds nothing");
        assert!(dry[2].fee_zat > dry[1].fee_zat, "more outputs, more fee: {dry:?}");

        let mut db = LeanDb::new(&mut store, NET);
        for (r, plan) in txs.iter().zip(&dry) {
            let work = Work::Payout { recipients: recipients_of(&payees[r.clone()]).unwrap(), max_fee_zat: None };
            // Over a cap one zatoshi below its fee, it is refused before anything is built.
            let capped = Work::Payout {
                recipients: recipients_of(&payees[r.clone()]).unwrap(),
                max_fee_zat: Some(plan.fee_zat - 1),
            };
            let e = crate::lean_db::propose_pczt(&mut db, 0, capped.into_job(NET).unwrap(), None).err().unwrap();
            assert!(e.message.contains("over the cap"), "{}", e.message);
            let pczt = crate::lean_db::propose_pczt(&mut db, 0, work.into_job(NET).unwrap(), None).unwrap();
            let summary = crate::offline::summarize(&pczt, &NET, None, false).unwrap();
            assert_eq!(summary.fee_zat, plan.fee_zat, "transaction {r:?}");
            let txid = crate::offline::txid(&pczt).unwrap();
            crate::pczt_wallet::hold(db.store, &pczt, *txid.as_ref(), tip + 50).unwrap();
        }
        // The shares of each transaction's fee sum to it.
        let j = dry_run_json(&payees, &txs, &dry, Some(1));
        let shares: u64 =
            j["recipients"].as_array().unwrap().iter().map(|r| r["fee_share_zat"].as_u64().unwrap()).sum();
        assert_eq!(shares, j["total_fee_zat"].as_u64().unwrap());
        assert_eq!(j["transactions"], json!(3));
        assert_eq!(j["within_max_fee"], json!(false));
    }

    #[test]
    fn options_are_strict() {
        assert!(parse_options(Some(&json!({"dry_run": true, "max_fee_zat": 100000}))).unwrap().dry_run);
        assert!(parse_options(Some(&json!({"dryrun": true}))).is_err());
        assert!(parse_options(Some(&json!({"max_recipients_per_tx": 0}))).is_err());
        assert!(parse_options(Some(&json!({"idempotency_key": ""}))).is_err());
        assert!(parse_options(Some(&json!([]))).is_err());
    }

    #[test]
    fn dates_and_heights() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2024-02-29"), Some(1_709_164_800));
        assert_eq!(parse_date("2023-02-29"), None);
        assert_eq!(parse_date("2024-13-01"), None);
        assert_eq!(parse_date("24-01-01"), None);
        assert_eq!(parse_bound(Some(&json!(100)), false).unwrap(), Some(Bound::Height(100)));
        assert_eq!(parse_bound(Some(&json!("100")), true).unwrap(), Some(Bound::Height(100)));
        assert_eq!(parse_bound(Some(&json!("1970-01-02")), true).unwrap(), Some(Bound::Time(86_400 + 86_399)));
        assert!(parse_bound(Some(&json!("yesterday")), false).is_err());
        assert!(in_range(Some(Bound::Height(10)), Some(Bound::Height(20)), 20, None));
        assert!(!in_range(Some(Bound::Height(10)), Some(Bound::Height(20)), 21, None));
        assert!(!in_range(Some(Bound::Time(0)), None, 5, None), "a block without a time is outside a date range");
        assert!(in_range(None, None, 5, None));
    }

    #[test]
    fn report_totals_add_up() {
        let r = |status, amount_zat| Reward {
            height: 1,
            txid: "a".into(),
            vout: 0,
            pool: "orchard".into(),
            amount_zat,
            block_time: None,
            status,
        };
        let p = |txid: &str, amount_zat, fee_share_zat| PayoutLine {
            batch: "b".into(),
            seq: 0,
            txid: txid.into(),
            height: 5,
            block_time: None,
            address: "x".into(),
            amount_zat,
            fee_share_zat,
        };
        let rewards =
            [r("matured", 156_250_000), r("immature", 156_250_000), r("orphaned", 156_250_000), r("matured", 1)];
        let payouts = [p("t1", 100, 3_334), p("t1", 200, 3_333), p("t1", 300, 3_333), p("t2", 50, 10_000)];
        let t = totals(&rewards, &payouts);
        assert_eq!(
            t,
            Totals {
                rewards: 4,
                matured_zat: 156_250_001,
                immature_zat: 156_250_000,
                orphaned_zat: 156_250_000,
                payouts: 4,
                payout_transactions: 2,
                paid_zat: 650,
                fees_zat: 20_000,
            }
        );
    }

    #[test]
    fn csv_has_a_row_per_reward_payout_and_total() {
        let report = json!({
            "rewards": [{"height": 10, "block_time": 1, "txid": "aa", "vout": 0, "amount_zat": 5, "status": "matured"}],
            "payouts": [{"height": 12, "block_time": null, "txid": "bb", "batch": "b1", "address": "t,x", "amount_zat": 3, "fee_share_zat": 1}],
            "totals": {"paid_zat": 3, "fees_zat": 1},
        });
        let csv = report_csv(&report);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "type,height,block_time,txid,vout,batch,address,amount_zat,fee_zat,status");
        assert_eq!(lines[1], "reward,10,1,aa,0,,,5,,matured");
        assert_eq!(lines[2], "payout,12,,bb,,b1,\"t,x\",3,1,mined");
        assert_eq!(lines.len(), 5);
        assert!(lines.iter().all(|l| l.split(',').count() >= 10));
    }
}
