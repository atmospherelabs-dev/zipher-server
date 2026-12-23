//! Turning wallet state into events, and delivering them.
//!
//! - Scanning runs after every sync pass: deposits from the wallet history are
//!   diffed against what was already reported, and settled withdrawals are
//!   recorded once. Confirmation depth comes from the chain the wallet scanned.
//! - Webhooks: one signed HTTPS POST per event, strictly in order. The receiver
//!   verifies `X-Zipherd-Signature: v1=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>`
//!   and should reject timestamps older than a few minutes and ids it already
//!   processed. Failures back off (5 s doubling to 1 h) and retry the same
//!   event, so nothing is skipped.
//! - `walletnotify`: Bitcoin Core-style command run per event with `%s`
//!   replaced by the txid. Run directly (no shell), with a timeout.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::config::Config;
use crate::events::{CoinbaseChange, DepositChange, DepositKey, EventDb, ScanStart};
use crate::history::{Entry, Filter};
use crate::store::{FINALITY_MARGIN, Store};

pub const DEFAULT_DEPOSIT_CONFIRMATIONS: u32 = 10;

/// Notification settings from `zipherd.toml`.
#[derive(Debug, Clone, Default)]
pub struct NotifyConfig {
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
    /// Shielded memos can carry customer data: off unless asked for.
    pub include_memos: bool,
    pub deposit_confirmations: u32,
    pub walletnotify: Option<String>,
    /// Named wallets tag their webhooks (`"wallet"` field and
    /// `x-zipherd-wallet` header); the default wallet's payloads are unchanged.
    pub wallet: Option<String>,
    /// Also report deposits seen in the mempool (`deposit.pending`) and those
    /// that left it unmined (`deposit.dropped`). Off by default.
    pub mempool_events: bool,
    /// The wallet's network ("main", "test" or "regtest"), in every payload.
    pub network: &'static str,
    /// Set when webhook_url or walletnotify were configured but are off on
    /// this network (testnet and regtest need `notify_networks`): the
    /// network's name, for the startup warning. Events are still recorded.
    pub suppressed_on: Option<&'static str>,
}

impl NotifyConfig {
    /// Refuse unsafe settings at startup.
    pub fn validate(&self) -> Result<()> {
        if let Some(url) = &self.webhook_url {
            let secret = self.webhook_secret.as_deref().unwrap_or_default();
            if secret.len() < 32 {
                bail!("webhook_secret must be set and at least 32 characters when webhook_url is set");
            }
            let parsed = reqwest::Url::parse(url).map_err(|e| anyhow!("invalid webhook_url: {e}"))?;
            match parsed.scheme() {
                "https" => {}
                "http" if host_is_local(parsed.host_str().unwrap_or_default()) => {}
                _ => bail!("webhook_url must use https (plain http is allowed only for loopback or private hosts)"),
            }
        }
        if let Some(cmd) = &self.walletnotify
            && !cmd.contains("%s")
        {
            bail!("walletnotify must contain %s (replaced by the txid)");
        }
        if self.deposit_confirmations == 0 {
            bail!("deposit_confirmations must be at least 1");
        }
        Ok(())
    }
}

/// Whether webhooks and `walletnotify` may fire on `network`: always on
/// Mainnet; on Testnet and regtest only when `notify_networks` lists it, so a
/// test wallet sharing a production `zipherd.toml` never notifies the
/// production endpoint of coins that cost nothing.
pub fn delivers_on(network: &str, notify_networks: &[String]) -> bool {
    network == "main" || notify_networks.iter().any(|n| n == network)
}

/// Check `notify_networks` values.
pub fn check_notify_networks(list: &[String]) -> Result<()> {
    for n in list {
        if !matches!(n.as_str(), "main" | "test" | "regtest") {
            bail!("notify_networks: {n:?} is not a network; use \"main\", \"test\" or \"regtest\"");
        }
    }
    Ok(())
}

/// `payload` with the wallet's network, as webhooks and `zipherd_listevents`
/// return it.
pub fn with_network(mut payload: Value, network: &str) -> Value {
    if let Some(o) = payload.as_object_mut() {
        o.insert("network".into(), json!(network));
    }
    payload
}

fn host_is_local(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host == "localhost" {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

/// `v1=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>`
pub fn signature(secret: &str, timestamp: i64, body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body.as_bytes());
    format!("v1={}", hex::encode(mac.finalize().into_bytes()))
}

/// The `walletnotify` argument vector for `txid`, or `None` if the txid is not
/// plain hex (it always is; this keeps anything else out of a command line).
pub fn walletnotify_argv(template: &str, txid: &str) -> Option<Vec<String>> {
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let argv: Vec<String> = template.split_whitespace().map(|part| part.replace("%s", txid)).collect();
    if argv.is_empty() { None } else { Some(argv) }
}

fn deposit_payload(e: &Entry, tip: u32, include_memos: bool) -> Value {
    let confirmations = e.mined_height.map(|h| tip.saturating_sub(h) + 1).unwrap_or(0);
    let mut p = json!({
        "txid": e.txid,
        "vout": e.vout,
        "pool": e.pool,
        "address": e.address,
        "amount_zat": e.amount_zat,
        "amount": format!("{}.{:08}", e.amount_zat / 100_000_000, e.amount_zat % 100_000_000),
        "coinbase": e.coinbase,
        "blockheight": e.mined_height,
        "confirmations": confirmations,
    });
    if include_memos && let (Some(memo), Some(o)) = (&e.memo, p.as_object_mut()) {
        o.insert("memo".into(), json!(hex::encode(memo)));
    }
    p
}

/// Record deposit events for `entries` at `tip`. The deposit tracker is
/// shared, so `entries` must hold every account's history at once (a deposit
/// missing from them is reported as reversed). `account_of` tags payloads with
/// the receiving account when a store holds several.
pub fn record_deposits(
    ev: &mut EventDb,
    entries: &[Entry],
    tip: u32,
    notify: &NotifyConfig,
    account_of: &dyn Fn(&Entry) -> Option<u32>,
) -> Result<usize> {
    record_deposits_above(ev, entries, None, tip, u32::MAX, notify, account_of)
}

/// The key a deposit or coinbase output is tracked by.
fn key_of(e: &Entry) -> DepositKey {
    DepositKey { txid: e.txid.clone(), pool: e.pool.to_string(), vout: e.vout }
}

/// As [`record_deposits`], over the history above `floor` only when it is
/// set (see [`scan_floor`]): `entries` then hold what is mined above `floor`
/// or not mined, and only tracked deposits mined above `floor`, or among
/// `entries`, can be reported reversed. `None` is a full scan.
///
/// `known_to` is the height the wallet's history is complete to: a tracked
/// deposit last seen mined above it, and missing from `entries`, is not
/// reported reversed, since a wallet still catching up (a rescan from its
/// birthday, a store rebuilt or moved, a named wallet joining a store) has
/// not seen it yet.
pub fn record_deposits_above(
    ev: &mut EventDb,
    entries: &[Entry],
    floor: Option<u32>,
    tip: u32,
    known_to: u32,
    notify: &NotifyConfig,
    account_of: &dyn Fn(&Entry) -> Option<u32>,
) -> Result<usize> {
    let deposits = || entries.iter().filter(|e| matches!(e.category, "receive" | "generate"));
    let (mut tracked, heights) = match floor {
        Some(f) => {
            let keys: Vec<DepositKey> = deposits().map(key_of).collect();
            ev.tracked_deposits_above(f, &keys)?
        }
        None => (ev.tracked_deposits()?, ev.tracked_deposit_heights()?),
    };
    let seen: std::collections::HashSet<DepositKey> = deposits().map(key_of).collect();
    tracked.retain(|k, _| seen.contains(k) || heights.get(k).copied().flatten().is_none_or(|h| h <= known_to));
    // Tracked deposits now mined at another height than recorded (or
    // tracked before heights were): keep the tracker's height current.
    let mut moved: Vec<(DepositKey, u32)> = deposits()
        .filter_map(|e| {
            let h = e.mined_height?;
            let k = key_of(e);
            (tracked.contains_key(&k) && heights.get(&k).copied().flatten() != Some(h)).then_some((k, h))
        })
        .collect();
    moved.sort();
    moved.dedup();
    let pending = ev.pending_deposits()?;
    let changes = crate::events::diff_deposits_with(
        &tracked,
        &pending,
        entries,
        tip,
        notify.deposit_confirmations,
        notify.mempool_events,
    );
    if changes.is_empty() && moved.is_empty() {
        return Ok(0);
    }
    let with_payloads: Vec<(DepositChange, Value)> = changes
        .into_iter()
        .map(|c| {
            let p = match &c {
                DepositChange::Detected(e) | DepositChange::Confirmed(e) | DepositChange::Pending(e) => {
                    let mut p = deposit_payload(e, tip, notify.include_memos);
                    if let (Some(a), Some(o)) = (account_of(e), p.as_object_mut()) {
                        o.insert("account".into(), json!(a));
                    }
                    p
                }
                DepositChange::Reversed(k) | DepositChange::Dropped(k) => {
                    json!({"txid": k.txid, "vout": k.vout, "pool": k.pool})
                }
            };
            (c, p)
        })
        .collect();
    Ok(ev.apply_deposits_moved(&with_payloads, &moved)?.len())
}

/// A coinbase event's payload: the reward, where it was mined, and from
/// which height it is spendable.
fn coinbase_payload(e: &Entry, tip: u32) -> Value {
    let mut p = deposit_payload(e, tip, false);
    if let (Some(h), Some(o)) = (e.mined_height, p.as_object_mut()) {
        o.insert("maturity_height".into(), json!(h + crate::lean::COINBASE_MATURITY));
    }
    p
}

/// Record coinbase lifecycle events (`coinbase.found`, `.matured`,
/// `.orphaned`) for `entries` at `tip`. As with deposits, `entries` must be
/// the whole history the tracker covers.
#[cfg(test)]
pub fn record_coinbase(ev: &mut EventDb, entries: &[Entry], tip: u32) -> Result<usize> {
    record_coinbase_above(ev, entries, None, tip, u32::MAX)
}

/// As [`record_coinbase`], over the history above `floor` when it is set
/// (as [`record_deposits_above`]).
pub fn record_coinbase_above(
    ev: &mut EventDb,
    entries: &[Entry],
    floor: Option<u32>,
    tip: u32,
    known_to: u32,
) -> Result<usize> {
    let mut tracked = match floor {
        Some(f) => {
            let keys: Vec<DepositKey> =
                entries.iter().filter(|e| e.category == "generate" && e.coinbase).map(key_of).collect();
            ev.tracked_coinbase_above(f, &keys)?
        }
        None => ev.tracked_coinbase()?,
    };
    // As for deposits: not orphaned while the wallet has not reached it.
    let seen: std::collections::HashSet<DepositKey> = entries.iter().map(key_of).collect();
    tracked.retain(|k, r| seen.contains(k) || r.height <= known_to);
    let changes = crate::events::diff_coinbase(&tracked, entries, tip);
    if changes.is_empty() {
        return Ok(0);
    }
    let with_payloads: Vec<(CoinbaseChange, Value)> = changes
        .into_iter()
        .map(|c| {
            let p = match &c {
                CoinbaseChange::Found(e) | CoinbaseChange::Matured(e) => coinbase_payload(e, tip),
                CoinbaseChange::Orphaned(k) => {
                    let row = tracked.get(k);
                    json!({
                        "txid": k.txid,
                        "vout": k.vout,
                        "pool": k.pool,
                        "coinbase": true,
                        "amount_zat": row.map(|r| r.amount_zat),
                        "blockheight": row.map(|r| r.height),
                    })
                }
            };
            (c, p)
        })
        .collect();
    Ok(ev.apply_coinbase(&with_payloads)?.len())
}

/// How far below the last scanned height an event scan reads history again:
/// far enough for every entry whose events can still change. A deposit
/// confirms (a coinbase matures) within `max(deposit_confirmations, 100)`
/// blocks of being mined, and the wallet store rewinds at most
/// [`crate::lean::REORG_DEPTH`] blocks below a height it has scanned (the
/// SDK store's pruning depth is the same 100).
pub fn scan_margin(deposit_confirmations: u32) -> u32 {
    deposit_confirmations.max(crate::lean::COINBASE_MATURITY) + crate::lean::REORG_DEPTH
}

/// The height an event scan reads history above (`Filter::Since`), or
/// `None` for a full scan. `start` is where the last scan left off
/// ([`EventDb::scan_start`]), so a scan after zipherd or the node was down
/// for a while reads everything since; `token` identifies the wallet store
/// read now ([`crate::wstore::WalletOps::scan_token`]).
///
/// A full scan, as before incremental scans, when there is no cursor (the
/// first scan, or the first after an upgrade), when the store is not the one
/// the cursor was recorded against (rebuilt, synced again, moved to the node
/// store, another account), or when the store is more than a reorg's depth
/// below the cursor (rescanning from further back than a reorg can reach).
///
/// Otherwise the floor sees every change: when the scan at `cursor` ran,
/// every deposit mined at or below `cursor - needed + 1` was confirmed and
/// every coinbase that deep matured, so with the same settings what can
/// still confirm or mature is above `cursor - max(depth, 100)`; a deposit
/// still open from deeper (`deposit_confirmations` was lowered since) keeps
/// the floor below it (`open_from`); anything a reorg removes or re-mines is
/// above `cursor - REORG_DEPTH`; new history is above `cursor` (the cursor
/// never passes the height history is complete to). Mempool entries are
/// always read.
pub fn scan_floor(start: Option<ScanStart>, token: i64, tip: u32, deposit_confirmations: u32) -> Option<u32> {
    let s = start.filter(|s| s.token == token)?;
    if tip.saturating_add(crate::lean::REORG_DEPTH) < s.cursor {
        return None;
    }
    let floor = s.cursor.min(tip).saturating_sub(scan_margin(deposit_confirmations));
    Some(s.open_from.map_or(floor, |o| floor.min(o.saturating_sub(1))))
}

/// What an event scan reads from the wallet, under the wallet's lock.
pub struct HistoryRead {
    /// The history above `floor`, or all of it when `floor` is `None`.
    pub entries: Vec<Entry>,
    pub floor: Option<u32>,
    /// The wallet's scanned height: confirmations are counted from here.
    pub tip: u32,
    /// The height the wallet's history is complete to.
    pub complete: Option<u32>,
    /// The node's tip as of the wallet's last sync pass, if known.
    pub node_tip: Option<u32>,
    pub miner: Option<String>,
    /// The wallet store read ([`crate::wstore::WalletOps::scan_token`]).
    pub token: i64,
}

/// Up to where a missing deposit or coinbase output is really gone. A wallet
/// below the node's tip, or that does not know the tip yet, is still catching
/// up (a store rebuilt or moved, a named wallet joining, a rescan, a first
/// pass that failed midway): what it has not reached is not gone, so only up
/// to the height its history is complete to. A wallet at the node's tip that
/// misses an output above its history was reorged onto a shorter chain: all.
fn known_to(read: &HistoryRead) -> u32 {
    let complete = read.complete.map_or(0, |c| c.min(read.tip));
    match read.node_tip {
        Some(n) if complete >= n => u32::MAX,
        _ => complete,
    }
}

/// Record deposit and coinbase events from what `read` holds, and move the
/// scan cursor to the height the wallet's history is complete to (not past
/// the tip).
///
/// The miner address is derived from the wallet's viewing key, so it does
/// not change for a wallet; if it did (another key, which also changes the
/// scan token and so forces a full scan), entries below the window would
/// keep the classification they were reported with.
pub fn record_history(ev: &mut EventDb, read: &HistoryRead, notify: &NotifyConfig) -> Result<usize> {
    let (entries, floor, tip) = (&read.entries, read.floor, read.tip);
    // What arrives at the miner address (coinbase, or anything else paid
    // there) is the wallet's own: coinbase events, never deposit events.
    let miner = read.miner.as_deref();
    let deposits: Vec<Entry> = entries.iter().filter(|e| crate::mining::not_at_miner(e, miner)).cloned().collect();
    let known_to = known_to(read);
    let created = record_deposits_above(ev, &deposits, floor, tip, known_to, notify, &|_| None)?
        + record_coinbase_above(ev, entries, floor, tip, known_to)?;
    if let Some(c) = read.complete {
        ev.set_scan_cursor(c.min(tip), read.token)?;
    }
    Ok(created)
}

/// Read the history an event scan needs: above [`scan_floor`], or all of
/// it. `None` before the wallet has scanned anything.
pub fn read_history(
    w: &dyn crate::wstore::WalletOps,
    start: Option<ScanStart>,
    deposit_confirmations: u32,
    network: crate::net::Network,
) -> Result<Option<HistoryRead>> {
    let Some(tip) = w.scanned_height()? else { return Ok(None) };
    let token = w.scan_token()?;
    let floor = scan_floor(start, token, tip, deposit_confirmations);
    let entries = w.history(floor.map_or(Filter::All, Filter::Since))?;
    Ok(Some(HistoryRead {
        entries,
        floor,
        tip,
        complete: w.history_height()?,
        node_tip: w.node_tip()?,
        miner: w.miner_address(network)?,
        token,
    }))
}

/// Record new events from the wallet and zipherd's send log.
pub async fn scan(
    config: &Config,
    notify: &NotifyConfig,
    backend: &crate::wstore::Backend,
    store: &Arc<Mutex<Store>>,
    events: &Arc<Mutex<EventDb>>,
) -> Result<usize> {
    let network = config.chain.network();
    let start = events.lock().map_err(|_| anyhow!("event log poisoned"))?.scan_start()?;
    let depth = notify.deposit_confirmations;
    // Only the recent window is read under the wallet's lock (a full read
    // happens once, on the first scan), so RPCs do not queue behind it.
    let read = crate::wstore::with(config, backend, move |w| read_history(w, start, depth, network)).await?;
    let Some(read) = read.filter(|r| r.tip > 0) else { return Ok(0) };

    let mut created = {
        let mut ev = events.lock().map_err(|_| anyhow!("event log poisoned"))?;
        record_history(&mut ev, &read, notify)?
    };
    created += record_withdrawals(store, events, read.tip)?;
    Ok(created)
}

/// Record the withdrawals that reached a final outcome at `tip` (one
/// `withdrawal.final_*` per payment), and any reported paid that a reorg
/// deeper than the finality margin undid. Returns events recorded.
pub(crate) fn record_withdrawals(store: &Arc<Mutex<Store>>, events: &Arc<Mutex<EventDb>>, tip: u32) -> Result<usize> {
    let mut created = 0;
    let (settled, reorged) = {
        let st = store.lock().map_err(|_| anyhow!("store poisoned"))?;
        (st.settled(tip, FINALITY_MARGIN)?, st.reorged()?)
    };
    let mut ev = events.lock().map_err(|_| anyhow!("event log poisoned"))?;
    for (txid, key) in &reorged {
        let payload = json!({"txid": txid, "idempotency_key": key, "state": "reorged"});
        if ev.withdrawal_outcome(txid, "withdrawal.reorged", &payload)?.is_some() {
            created += 1;
        }
    }
    for s in &settled {
        let kind = if s.paid { "withdrawal.final_paid" } else { "withdrawal.final_not_paid" };
        let payload = json!({
            "txid": s.txid,
            "idempotency_key": s.idempotency_key,
            "state": s.state,
            "blockheight": s.mined_height,
            "expiry_height": s.expiry_height,
        });
        if ev.withdrawal_outcome(&s.txid, kind, &payload)?.is_some() {
            created += 1;
        }
    }
    drop(ev);
    // Recorded (or already were): later passes skip these payments; one
    // transaction for the pass.
    let reorged: Vec<String> = reorged.into_iter().map(|(t, _)| t).collect();
    store.lock().map_err(|_| anyhow!("store poisoned"))?.mark_reported_all(&settled, &reorged)?;
    Ok(created)
}

/// Deliver pending events to every configured target. Returns events delivered.
pub async fn deliver(notify: &NotifyConfig, events: &Arc<Mutex<EventDb>>, http: &reqwest::Client) -> Result<usize> {
    // Batches of `DELIVERY_BATCH` until caught up (a batch comes back short,
    // or delivery failed and waits for its retry) or `DELIVERY_TIME` is
    // spent: a large catch-up (a history backlog recording thousands of
    // events) is delivered as fast as the receiver takes it, not one batch
    // per sync loop.
    let started = std::time::Instant::now();
    let mut delivered = 0;
    if let (Some(url), Some(secret)) = (&notify.webhook_url, &notify.webhook_secret) {
        loop {
            let n = deliver_webhooks(url, secret, notify.wallet.as_deref(), notify.network, events, http).await?;
            delivered += n;
            if n < DELIVERY_BATCH || started.elapsed() >= DELIVERY_TIME {
                break;
            }
        }
    }
    if let Some(template) = &notify.walletnotify {
        let wallet = notify.wallet.as_deref().unwrap_or(crate::wallet::DEFAULT_ACCOUNT);
        loop {
            let n = deliver_walletnotify(template, wallet, events).await?;
            delivered += n;
            if n < DELIVERY_BATCH || started.elapsed() >= DELIVERY_TIME {
                break;
            }
        }
    }
    Ok(delivered)
}

/// Events read from the log per delivery batch.
const DELIVERY_BATCH: usize = 50;

/// Longest one delivery round keeps going while events are waiting.
const DELIVERY_TIME: Duration = Duration::from_secs(10);

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

async fn deliver_webhooks(
    url: &str,
    secret: &str,
    wallet: Option<&str>,
    network: &str,
    events: &Arc<Mutex<EventDb>>,
    http: &reqwest::Client,
) -> Result<usize> {
    let pending = {
        let ev = events.lock().map_err(|_| anyhow!("event log poisoned"))?;
        let (cursor, _attempts, next_at) = ev.cursor("webhook")?;
        if next_at > now() {
            return Ok(0);
        }
        ev.list(cursor, DELIVERY_BATCH)?
    };
    let mut sent = 0;
    let started = std::time::Instant::now();
    for (id, payload) in pending {
        // A receiver that answers slowly must not hold up the sync task (this
        // runs inside its pass): the rest of the batch waits for the next round.
        if started.elapsed() >= DELIVERY_TIME {
            break;
        }
        let mut payload = with_network(payload, network);
        if let (Some(w), Some(o)) = (wallet, payload.as_object_mut()) {
            o.insert("wallet".into(), json!(w));
        }
        let body = payload.to_string();
        let ts = now();
        let mut req = http.post(url);
        if let Some(w) = wallet {
            req = req.header("x-zipherd-wallet", w);
        }
        let result = req
            .header("content-type", "application/json")
            .header("x-zipherd-event-id", id.to_string())
            .header("x-zipherd-timestamp", ts.to_string())
            .header("x-zipherd-signature", signature(secret, ts, &body))
            .body(body)
            .send()
            .await;
        let ev = events.lock().map_err(|_| anyhow!("event log poisoned"))?;
        match result {
            Ok(r) if r.status().is_success() => {
                ev.delivered("webhook", id)?;
                sent += 1;
            }
            Ok(r) => {
                ev.delivery_failed("webhook", &format!("HTTP {}", r.status()))?;
                tracing::warn!("webhook delivery of event {id} failed: HTTP {}", r.status());
                break;
            }
            Err(e) => {
                // reqwest names the URL in its errors, and a webhook URL can
                // carry a token (query or credentials): never store or log it.
                let e = e.without_url();
                ev.delivery_failed("webhook", &e.to_string())?;
                tracing::warn!("webhook delivery of event {id} failed: {e}");
                break;
            }
        }
    }
    Ok(sent)
}

/// `%s` is the txid and `%w` the wallet name (Bitcoin Core's placeholders).
async fn deliver_walletnotify(template: &str, wallet: &str, events: &Arc<Mutex<EventDb>>) -> Result<usize> {
    let pending = {
        let ev = events.lock().map_err(|_| anyhow!("event log poisoned"))?;
        let (cursor, ..) = ev.cursor("walletnotify")?;
        ev.list(cursor, DELIVERY_BATCH)?
    };
    let mut ran = 0;
    let started = std::time::Instant::now();
    for (id, payload) in pending {
        // As for webhooks: slow commands leave the rest for the next round.
        if started.elapsed() >= DELIVERY_TIME {
            break;
        }
        if let Some(mut argv) = payload["txid"].as_str().and_then(|t| walletnotify_argv(template, t)) {
            // Wallet names are letters, digits, '-' and '_' only (see `wallets::check_name`).
            for a in &mut argv {
                *a = a.replace("%w", wallet);
            }
            let mut cmd = tokio::process::Command::new(&argv[0]);
            cmd.args(&argv[1..]).kill_on_drop(true);
            match tokio::time::timeout(Duration::from_secs(30), cmd.status()).await {
                Ok(Ok(status)) if !status.success() => {
                    tracing::warn!("walletnotify exited with {status} for event {id}")
                }
                Ok(Err(e)) => tracing::warn!("walletnotify failed to start for event {id}: {e}"),
                Err(_) => tracing::warn!("walletnotify timed out for event {id}"),
                Ok(Ok(_)) => {}
            }
        }
        // Like Bitcoin Core, the command is fired once per event, not retried.
        events.lock().map_err(|_| anyhow!("event log poisoned"))?.delivered("walletnotify", id)?;
        ran += 1;
    }
    Ok(ran)
}

/// HTTP client for webhooks: no redirects, short timeouts.
pub fn http_client(proxy: Option<&str>) -> Result<reqwest::Client> {
    Ok(crate::proxy::http_builder(proxy)?
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Testnet run: a send signed under an idempotency key, the process killed
    /// before the wallet committed it. At restart the send is abandoned (never
    /// committed or broadcast) and the client retries with the same key; the
    /// retry is mined. The key reports exactly one final outcome, the retry's
    /// `final_paid`: the abandoned attempt never reads `final_not_paid`, even
    /// once the chain is past its expiry.
    #[test]
    fn a_send_abandoned_at_restart_and_retried_under_its_key_reports_paid_once() {
        use crate::store::KeyState;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        let (lost, paid) = ("aa".repeat(32), "bb".repeat(32));
        let lost_expiry = 1_040;
        {
            let mut s = Store::open(&path).unwrap();
            assert_eq!(s.claim("w-1", "sendtoaddress", "h").unwrap(), KeyState::New);
            s.record_prepared(Some("w-1"), &lost, b"raw1", lost_expiry).unwrap();
            // Killed here: signed and recorded, not committed, not broadcast.
        }
        let store = Arc::new(Mutex::new(Store::open(&path).unwrap()));
        let events = Arc::new(Mutex::new(EventDb::open(&path).unwrap()));
        {
            let ids = store.lock().unwrap().prepared().unwrap();
            assert_eq!(ids, vec![lost.clone()]);
            // The wallet does not have it, as `sync::reconcile_prepared` finds.
            let mut lean = crate::lean::Store::open(&dir.path().join("lean.sqlite")).unwrap();
            let mut w =
                crate::wstore::LeanOps { store: &mut lean, network: crate::net::Network::TestNetwork, account: None };
            crate::sync::settle_interrupted(&mut w, &store, &ids).unwrap();
        }
        let pass = |tip: u32| record_withdrawals(&store, &events, tip).unwrap();
        let report = |tip: u32| crate::send_rpc::send_report(&store.lock().unwrap(), "w-1", Some(tip)).unwrap();
        // Right after the restart, and with the chain past the lost
        // transaction's expiry: nothing final, and the key holds no send.
        for tip in [1_000, lost_expiry + FINALITY_MARGIN + 5] {
            assert_eq!(pass(tip), 0, "at {tip}");
            assert_eq!(report(tip), None, "at {tip}: the key is free");
        }
        let r = crate::send_rpc::send_report(&store.lock().unwrap(), &lost, Some(1_060)).unwrap().unwrap();
        assert_eq!((r["state"].as_str(), r["outcome"].as_str()), (Some("abandoned"), Some("unresolved")), "{r}");

        // The retry with the same key builds, commits and is mined.
        let mined = 1_070;
        {
            let mut s = store.lock().unwrap();
            assert_eq!(s.claim("w-1", "sendtoaddress", "h").unwrap(), KeyState::New);
            s.record_prepared(Some("w-1"), &paid, b"raw2", 1_140).unwrap();
            s.mark_committed(&paid).unwrap();
            s.observe(&paid, Some(mined), mined).unwrap();
        }
        assert_eq!(pass(mined), 0, "mined, not final yet");
        assert_eq!(report(mined).unwrap()["outcome"], "unresolved");
        let fin = mined + FINALITY_MARGIN - 1;
        store.lock().unwrap().observe(&paid, Some(mined), fin).unwrap();
        assert_eq!(pass(fin), 1);
        for tip in [fin + 1, 1_140 + FINALITY_MARGIN + 1, 1_500] {
            assert_eq!(pass(tip), 0, "at {tip}");
        }
        assert_eq!(report(1_500).unwrap()["outcome"], "final_paid");
        let withdrawals: Vec<(String, String)> = events
            .lock()
            .unwrap()
            .list(0, 100)
            .unwrap()
            .into_iter()
            .map(|(_, p)| {
                (p["type"].as_str().unwrap_or("?").to_string(), p["txid"].as_str().unwrap_or("?").to_string())
            })
            .filter(|(t, _)| t.starts_with("withdrawal."))
            .collect();
        assert_eq!(withdrawals, vec![("withdrawal.final_paid".to_string(), paid)]);
    }

    #[test]
    fn signature_is_hmac_of_timestamp_and_body() {
        let s = signature("k", 1700000000, "{}");
        assert!(s.starts_with("v1="));
        assert_eq!(s, signature("k", 1700000000, "{}"));
        assert_ne!(s, signature("k", 1700000001, "{}"));
        assert_ne!(s, signature("other", 1700000000, "{}"));
        // RFC 4231-style check of the construction against a known value.
        let mut mac = Hmac::<Sha256>::new_from_slice(b"k").unwrap();
        mac.update(b"1700000000.{}");
        assert_eq!(s, format!("v1={}", hex::encode(mac.finalize().into_bytes())));
    }

    #[test]
    fn walletnotify_substitutes_only_hex_txids() {
        let txid = "ab".repeat(32);
        assert_eq!(
            walletnotify_argv("/usr/bin/notify --tx %s", &txid).unwrap(),
            vec!["/usr/bin/notify".to_string(), "--tx".into(), txid.clone()]
        );
        assert!(walletnotify_argv("/x %s", "ab; rm -rf /").is_none());
        assert!(walletnotify_argv("/x %s", &"zz".repeat(32)).is_none());
        assert!(walletnotify_argv("   ", &txid).is_none());
    }

    #[test]
    fn config_validation() {
        let ok = NotifyConfig {
            webhook_url: Some("https://exchange.example/zipherd".into()),
            webhook_secret: Some("x".repeat(32)),
            deposit_confirmations: 10,
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
        let mut c = ok.clone();
        c.webhook_secret = Some("short".into());
        assert!(c.validate().is_err());
        let mut c = ok.clone();
        c.webhook_url = Some("http://exchange.example/hook".into());
        assert!(c.validate().is_err(), "plain http to a public host");
        let mut c = ok.clone();
        c.webhook_url = Some("http://127.0.0.1:9000/hook".into());
        assert!(c.validate().is_ok());
        let mut c = ok.clone();
        c.walletnotify = Some("/bin/notify".into());
        assert!(c.validate().is_err(), "walletnotify without %s");
        let mut c = ok;
        c.deposit_confirmations = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn repeated_passes_over_the_same_deposits_create_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut ev = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
        let e = |txid: &str, h: Option<u32>| Entry {
            txid: txid.into(),
            mined_height: h,
            block_time: None,
            expired: false,
            coinbase: false,
            category: "receive",
            address: Some("addr".into()),
            amount_zat: 1000,
            fee_zat: None,
            vout: 0,
            pool: "orchard",
            memo: None,
            meta: Default::default(),
        };
        // Two accounts' deposits in one pass, tagged by owner.
        let entries = vec![e("a", Some(90)), e("b", Some(95)), e("c", None)];
        let n = NotifyConfig { deposit_confirmations: 10, mempool_events: true, ..Default::default() };
        let owner = |x: &Entry| Some(if x.txid == "a" { 0 } else { 1 });
        assert_eq!(
            record_deposits(&mut ev, &entries, 100, &n, &owner).unwrap(),
            4,
            "a detected+confirmed, b detected, c pending"
        );
        assert_eq!(record_deposits(&mut ev, &entries, 100, &n, &owner).unwrap(), 0);
        assert_eq!(record_deposits(&mut ev, &entries, 104, &n, &owner).unwrap(), 1, "b confirmed");
        let accounts: Vec<i64> = ev.list(0, 10).unwrap().iter().map(|(_, p)| p["account"].as_i64().unwrap()).collect();
        assert_eq!(accounts, vec![0, 0, 1, 1, 1]);
    }

    /// A wallet still catching up (below the node's tip: rebuilt, moved, a
    /// named wallet joining) does not report deposits it has not reached as
    /// reversed; once caught up, a deposit still missing is reversed, once.
    /// A wallet at the node's tip after a reorg onto a shorter chain reverses
    /// a deposit above it at once, as before.
    #[test]
    fn a_wallet_catching_up_does_not_reverse_deposits_it_has_not_reached() {
        let e = |txid: &str, h: u32| Entry {
            txid: txid.into(),
            mined_height: Some(h),
            block_time: None,
            expired: false,
            coinbase: false,
            category: "receive",
            address: Some("addr".into()),
            amount_zat: 1000,
            fee_zat: None,
            vout: 0,
            pool: "orchard",
            memo: None,
            meta: Default::default(),
        };
        let read = |entries: Vec<Entry>, tip: u32, node_tip: Option<u32>| HistoryRead {
            entries,
            floor: None,
            tip,
            complete: Some(tip),
            node_tip,
            miner: None,
            token: 1,
        };
        let n = NotifyConfig { deposit_confirmations: 10, ..Default::default() };
        let reversed =
            |ev: &EventDb| ev.list(0, 100).unwrap().iter().filter(|(_, p)| p["type"] == "deposit.reversed").count();
        for (catching_up, node_tip) in [(true, Some(400)), (true, None), (false, Some(155))] {
            // (Catching up: below the node's tip, or the tip not known yet.)
            let dir = tempfile::tempdir().unwrap();
            let mut ev = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
            let all = vec![e("a", 150), e("b", 160)];
            assert_eq!(record_history(&mut ev, &read(all, 200, Some(200)), &n).unwrap(), 4);
            // The store now has "a" only, at 155.
            record_history(&mut ev, &read(vec![e("a", 150)], 155, node_tip), &n).unwrap();
            assert_eq!(reversed(&ev), usize::from(!catching_up), "node tip {node_tip:?}");
            // Caught up at 400 and "b" is gone: reversed, once in all.
            record_history(&mut ev, &read(vec![e("a", 150)], 400, Some(400)), &n).unwrap();
            record_history(&mut ev, &read(vec![e("a", 150)], 401, Some(401)), &n).unwrap();
            assert_eq!(reversed(&ev), 1, "node tip {node_tip:?}");
        }
    }

    /// A history backlog fetched over several sync passes: the history height
    /// (`complete`) rises a step per pass while the store is at the node's
    /// tip. Each deposit is reported as the pass that fetched it is read,
    /// once, none reversed, and the events are those of one pass fetching it
    /// all.
    #[test]
    fn a_history_backlog_fetched_over_several_passes_reports_each_deposit_once() {
        let e = |i: u32| Entry {
            txid: format!("{i:064x}"),
            mined_height: Some(100 + i * 10),
            block_time: None,
            expired: false,
            coinbase: false,
            category: "receive",
            address: Some("addr".into()),
            amount_zat: 1000 + i64::from(i),
            fee_zat: None,
            vout: 0,
            pool: "orchard",
            memo: None,
            meta: Default::default(),
        };
        let all: Vec<Entry> = (0..50).map(e).collect();
        let (tip, n) = (700, NotifyConfig { deposit_confirmations: 10, ..Default::default() });
        // What an event scan reads when history is complete to `complete`.
        let scan = |ev: &mut EventDb, complete: u32| {
            let floor = scan_floor(ev.scan_start().unwrap(), 1, tip, n.deposit_confirmations);
            let entries = all
                .iter()
                .filter(|x| x.mined_height.unwrap() <= complete && floor.is_none_or(|f| x.mined_height.unwrap() > f))
                .cloned()
                .collect();
            let read = HistoryRead {
                entries,
                floor,
                tip,
                complete: Some(complete),
                node_tip: Some(tip),
                miner: None,
                token: 1,
            };
            record_history(ev, &read, &n).unwrap()
        };
        let events = |ev: &EventDb| {
            let mut v: Vec<(String, String)> = ev
                .list(0, 1000)
                .unwrap()
                .iter()
                .map(|(_, p)| (p["type"].as_str().unwrap().to_string(), p["txid"].as_str().unwrap_or("").to_string()))
                .collect();
            v.sort();
            v
        };
        let dir = tempfile::tempdir().unwrap();
        let mut once = EventDb::open(&dir.path().join("once.sqlite")).unwrap();
        scan(&mut once, tip);
        scan(&mut once, tip);
        let mut steps = EventDb::open(&dir.path().join("steps.sqlite")).unwrap();
        for complete in [180, 180, 330, 470, 471, 599, tip, tip] {
            scan(&mut steps, complete);
        }
        assert_eq!(events(&steps), events(&once));
        assert!(events(&once).iter().all(|(t, _)| t != "deposit.reversed"));
        for kind in ["deposit.detected", "deposit.confirmed"] {
            assert_eq!(events(&once).iter().filter(|(t, _)| t == kind).count(), 50, "{kind}");
        }
    }

    #[test]
    fn memos_are_excluded_unless_enabled() {
        let e = Entry {
            txid: "ab".repeat(32),
            mined_height: Some(10),
            block_time: None,
            expired: false,
            coinbase: false,
            category: "receive",
            address: Some("utest1x".into()),
            amount_zat: 150_000_000,
            fee_zat: None,
            vout: 1,
            pool: "orchard",
            memo: Some(b"customer 42".to_vec()),
            meta: Default::default(),
        };
        let p = deposit_payload(&e, 19, false);
        assert!(p.get("memo").is_none());
        assert_eq!(p["amount"], json!("1.50000000"));
        assert_eq!(p["confirmations"], json!(10));
        assert_eq!(deposit_payload(&e, 19, true)["memo"], json!(hex::encode(b"customer 42")));
    }

    #[test]
    fn only_mainnet_delivers_without_opting_in() {
        assert!(delivers_on("main", &[]));
        assert!(!delivers_on("test", &[]) && !delivers_on("regtest", &[]));
        assert!(delivers_on("test", &["test".into()]) && !delivers_on("regtest", &["test".into()]));
        assert!(delivers_on("regtest", &["regtest".into()]));
        assert!(check_notify_networks(&["main".into(), "test".into(), "regtest".into()]).is_ok());
        assert!(check_notify_networks(&["testnet".into()]).is_err());
        assert_eq!(with_network(json!({"txid": "a"}), "regtest"), json!({"txid": "a", "network": "regtest"}));
    }

    /// Every webhook body names the wallet's network.
    #[tokio::test]
    async fn webhooks_carry_the_network() {
        use axum::{Router, routing::post};
        let bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
        let seen = bodies.clone();
        let app = Router::new().route(
            "/",
            post(move |body: String| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(serde_json::from_str(&body).unwrap());
                    "ok"
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let mut ev = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
        ev.cursor("webhook").unwrap();
        ev.withdrawal_outcome(&"ab".repeat(32), "withdrawal.final_paid", &json!({"txid": "ab".repeat(32)})).unwrap();
        let reorged = json!({"txid": "cd".repeat(32), "idempotency_key": "k", "state": "reorged"});
        ev.withdrawal_outcome(&"cd".repeat(32), "withdrawal.reorged", &reorged).unwrap();
        let events = Arc::new(Mutex::new(ev));
        let notify = NotifyConfig {
            webhook_url: Some(format!("http://{addr}/")),
            webhook_secret: Some("s".repeat(32)),
            deposit_confirmations: 10,
            network: "test",
            ..Default::default()
        };
        assert_eq!(deliver(&notify, &events, &reqwest::Client::new()).await.unwrap(), 2);
        let got = bodies.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["network"], json!("test"));
        assert_eq!(got[0]["txid"], json!("ab".repeat(32)));
        assert_eq!(got[1]["type"], json!("withdrawal.reorged"));
        assert_eq!(got[1]["network"], json!("test"));
        assert_eq!(got[1]["idempotency_key"], json!("k"));
    }

    /// A catch-up's worth of events (a history backlog records thousands) is
    /// delivered in one round, batch after batch, in order, not one batch per
    /// sync loop.
    #[tokio::test]
    async fn a_large_event_backlog_is_delivered_in_one_round() {
        use axum::{Router, routing::post};
        let ids = Arc::new(Mutex::new(Vec::<i64>::new()));
        let seen = ids.clone();
        let app = Router::new().route(
            "/",
            post(move |headers: axum::http::HeaderMap| {
                let seen = seen.clone();
                async move {
                    let id = headers["x-zipherd-event-id"].to_str().unwrap().parse().unwrap();
                    seen.lock().unwrap().push(id);
                    "ok"
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let mut ev = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
        ev.cursor("webhook").unwrap();
        for i in 0..(DELIVERY_BATCH * 4 + 7) {
            let txid = format!("{i:064x}");
            ev.withdrawal_outcome(&txid, "withdrawal.final_paid", &json!({"txid": txid})).unwrap();
        }
        let events = Arc::new(Mutex::new(ev));
        let notify = NotifyConfig {
            webhook_url: Some(format!("http://{addr}/")),
            webhook_secret: Some("s".repeat(32)),
            network: "test",
            ..Default::default()
        };
        let n = DELIVERY_BATCH * 4 + 7;
        assert_eq!(deliver(&notify, &events, &reqwest::Client::new()).await.unwrap(), n);
        let got = ids.lock().unwrap().clone();
        assert_eq!(got, (1..=n as i64).collect::<Vec<_>>(), "all of them, in order");
        assert_eq!(deliver(&notify, &events, &reqwest::Client::new()).await.unwrap(), 0);
    }

    // --- Incremental event scans -------------------------------------------

    /// A wallet's history over a chain that grows, reorgs and has a mempool.
    struct Sim {
        blocks: std::collections::BTreeMap<u32, Vec<Entry>>,
        mempool: Vec<Entry>,
        tip: u32,
        /// History is complete to this height (full transactions are
        /// fetched after the scan); above it, mined entries are not listed.
        complete: u32,
        /// The lowest height the store can rewind to.
        oldest: u32,
        next: u32,
        /// The wallet store's scan token.
        token: i64,
    }

    const MINER: &str = "MINER";

    fn entry(txid: String, h: Option<u32>, coinbase: bool, address: &str, vout: u32) -> Entry {
        Entry {
            txid,
            mined_height: h,
            block_time: h.map(|h| 1_700_000_000 + i64::from(h)),
            expired: false,
            coinbase,
            category: if coinbase { "generate" } else { "receive" },
            address: Some(address.into()),
            amount_zat: 1_000 + i64::from(vout),
            fee_zat: None,
            vout,
            pool: if vout.is_multiple_of(2) { "orchard" } else { "transparent" },
            memo: None,
            meta: Default::default(),
        }
    }

    impl Sim {
        fn new(tip: u32) -> Self {
            Sim {
                blocks: Default::default(),
                mempool: vec![],
                tip,
                complete: tip,
                oldest: tip.saturating_sub(crate::lean::REORG_DEPTH),
                next: 0,
                token: 7,
            }
        }
        fn txid(&mut self) -> String {
            self.next += 1;
            format!("{:064x}", self.next)
        }
        /// Mine the next block: what is in the mempool, plus `deposits`
        /// new deposits and optionally a coinbase output (at `to`).
        fn mine(&mut self, deposits: usize, coinbase: Option<&str>) {
            self.tip += 1;
            let h = self.tip;
            let mut b: Vec<Entry> = std::mem::take(&mut self.mempool)
                .into_iter()
                .map(|e| Entry { mined_height: Some(h), block_time: Some(1_700_000_000 + i64::from(h)), ..e })
                .collect();
            for i in 0..deposits {
                let t = self.txid();
                b.push(entry(t, Some(h), false, "customer", i as u32));
            }
            if let Some(to) = coinbase {
                let t = self.txid();
                b.push(entry(t, Some(h), true, to, 0));
            }
            self.blocks.insert(h, b);
            self.complete = h;
            self.oldest = self.oldest.max(h.saturating_sub(crate::lean::REORG_DEPTH));
        }
        fn mine_n(&mut self, n: u32) {
            for _ in 0..n {
                self.mine(0, None);
            }
        }
        fn send_to_mempool(&mut self, n: usize) {
            for i in 0..n {
                let t = self.txid();
                self.mempool.push(entry(t, None, false, "customer", i as u32));
            }
        }
        /// A reorg back to `to`: blocks above it leave the chain; their
        /// deposits go back to the mempool when `back` is set, coinbase
        /// never does.
        fn rewind(&mut self, to: u32, back: bool) {
            assert!(to >= self.oldest, "the store cannot rewind below {}", self.oldest);
            let gone: Vec<u32> = self.blocks.range(to + 1..).map(|(h, _)| *h).collect();
            for h in gone {
                for e in self.blocks.remove(&h).unwrap() {
                    if back && !e.coinbase {
                        self.mempool.push(Entry { mined_height: None, block_time: None, ..e });
                    }
                }
            }
            self.tip = to;
            self.complete = self.complete.min(to);
        }
        /// The wallet store is rebuilt (`new_store`: a new token) or rescanned
        /// in place, from a fork at `to` deeper than a reorg can reach: what
        /// was mined above `to` is gone from the new chain.
        fn deep_rescan(&mut self, to: u32, new_store: bool) {
            self.oldest = to;
            self.rewind(to, false);
            if new_store {
                self.token += 1;
            }
        }
        /// What an event scan reads at `floor`.
        fn read(&self, floor: Option<u32>) -> HistoryRead {
            HistoryRead {
                entries: self.history(floor),
                floor,
                tip: self.tip,
                complete: Some(self.complete),
                // The simulated node is at the store's tip (a rewind is a
                // reorg onto the shorter chain the node now has).
                node_tip: Some(self.tip),
                miner: Some(MINER.into()),
                token: self.token,
            }
        }
        /// The wallet's history above `floor` (all of it for `None`), in
        /// the store's order.
        fn history(&self, floor: Option<u32>) -> Vec<Entry> {
            let from = floor.map_or(0, |f| f + 1);
            let mut out: Vec<Entry> =
                self.blocks.range(from..=self.complete).flat_map(|(_, b)| b.iter().cloned()).collect();
            out.extend(self.mempool.iter().cloned());
            out.sort_by(|a, b| {
                (a.mined_height.unwrap_or(u32::MAX), &a.txid, a.pool, a.vout).cmp(&(
                    b.mined_height.unwrap_or(u32::MAX),
                    &b.txid,
                    b.pool,
                    b.vout,
                ))
            });
            out
        }
    }

    /// The same passes recorded twice: by full scans of the whole history
    /// (as before) and incrementally (as now).
    struct Pair {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        full: EventDb,
        incr: EventDb,
        notify: NotifyConfig,
        /// Entries the last incremental pass read.
        read: usize,
        last_floor: Option<u32>,
        /// Events compared so far.
        checked: i64,
    }

    impl Pair {
        fn new(depth: u32, mempool_events: bool) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("incr.sqlite");
            Pair {
                full: EventDb::open(&dir.path().join("full.sqlite")).unwrap(),
                incr: EventDb::open(&path).unwrap(),
                path,
                _dir: dir,
                notify: NotifyConfig { deposit_confirmations: depth, mempool_events, ..Default::default() },
                read: 0,
                last_floor: None,
                checked: 0,
            }
        }
        fn pass(&mut self, sim: &Sim) -> usize {
            let n = record_history(&mut self.full, &sim.read(None), &self.notify).unwrap();
            let start = self.incr.scan_start().unwrap();
            let floor = scan_floor(start, sim.token, sim.tip, self.notify.deposit_confirmations);
            let window = sim.read(floor);
            self.read = window.entries.len();
            self.last_floor = floor;
            let m = record_history(&mut self.incr, &window, &self.notify).unwrap();
            assert_eq!(n, m, "events created at tip {}", sim.tip);
            self.assert_same();
            n
        }
        /// The events since the last check are the same (ids, types and
        /// payloads), and so are the logs' ends.
        fn assert_same(&mut self) {
            let a = self.full.list(self.checked, 1_000_000).unwrap();
            let b = self.incr.list(self.checked, 1_000_000).unwrap();
            assert_eq!(a, b, "full and incremental event logs differ");
            assert_eq!(self.full.last_id().unwrap(), self.incr.last_id().unwrap());
            self.checked = self.incr.last_id().unwrap();
        }
        fn kinds(&self) -> Vec<String> {
            self.incr.list(0, 1_000_000).unwrap().into_iter().map(|(_, p)| p["type"].as_str().unwrap().into()).collect()
        }
        fn reopen(&mut self) {
            self.incr = EventDb::open(&self.path).unwrap();
        }
        /// Restart with another `deposit_confirmations` (both logs).
        fn restart_with_depth(&mut self, depth: u32) {
            self.reopen();
            self.notify.deposit_confirmations = depth;
        }
        fn cursor(&self) -> Option<u32> {
            self.incr.scan_start().unwrap().map(|s| s.cursor)
        }
    }

    #[test]
    fn deposits_reaching_confirmations_are_the_same_incrementally() {
        let mut sim = Sim::new(1_000);
        let mut p = Pair::new(10, false);
        for i in 0..40u32 {
            sim.mine(if i.is_multiple_of(3) { 2 } else { 0 }, None);
            p.pass(&sim);
        }
        let k = p.kinds();
        assert_eq!(k.iter().filter(|k| *k == "deposit.detected").count(), 28);
        // Mined at 1001..=1031 and 10 deep by 1040: all but the last block's.
        assert_eq!(k.iter().filter(|k| *k == "deposit.confirmed").count(), 22);
        assert!(p.last_floor.is_some(), "later passes read only a window");
    }

    #[test]
    fn a_reorg_in_the_window_reverses_and_orphans_the_same_way() {
        let mut sim = Sim::new(1_000);
        let mut p = Pair::new(10, true);
        sim.mine_n(4);
        p.pass(&sim);
        sim.mine(1, None); // a deposit at 1005
        sim.mine(0, Some(MINER)); // our coinbase at 1006
        sim.mine(1, Some("customer")); // a deposit and a coinbase to a customer address at 1007
        p.pass(&sim);
        sim.mine_n(13);
        p.pass(&sim);
        // Reorg to 1004: the deposits go back to the mempool, the coinbase
        // outputs are gone (the customer's was also a deposit).
        sim.rewind(1_004, true);
        assert_eq!(p.pass(&sim), 3 + 2 + 2, "three reversed, two pending again, two orphaned");
        let k = p.kinds();
        for kind in ["deposit.reversed", "coinbase.orphaned", "deposit.pending"] {
            assert!(k.iter().any(|x| x == kind), "{kind} in {k:?}");
        }
        // Mined again: detected again.
        sim.mine(0, None);
        p.pass(&sim);
        sim.mine_n(20);
        p.pass(&sim);
        assert_eq!(p.kinds().iter().filter(|k| *k == "deposit.detected").count(), 5);
    }

    #[test]
    fn coinbase_matures_at_exactly_100_confirmations_incrementally() {
        let mut sim = Sim::new(999);
        let mut p = Pair::new(10, false);
        sim.mine(0, Some(MINER)); // mined at 1000
        p.pass(&sim);
        sim.mine_n(97); // 1097
        p.pass(&sim);
        sim.mine(0, None); // 1098: 99 confirmations
        assert_eq!(p.pass(&sim), 0);
        sim.mine(0, None); // 1099: 100 confirmations
        assert_eq!(p.pass(&sim), 1);
        assert_eq!(p.kinds(), ["coinbase.found", "coinbase.matured"]);
        assert!(p.last_floor.is_some_and(|f| f < 1_000), "the window still holds the coinbase");
    }

    #[test]
    fn a_restart_continues_from_the_stored_cursor() {
        let mut sim = Sim::new(1_000);
        let mut p = Pair::new(10, true);
        for i in 0..30u32 {
            sim.mine(usize::from(i.is_multiple_of(4)), if i.is_multiple_of(7) { Some(MINER) } else { None });
            if i.is_multiple_of(5) {
                sim.send_to_mempool(1);
            }
            p.pass(&sim);
        }
        p.reopen();
        assert_eq!(p.cursor(), Some(sim.tip), "the cursor survives a restart");
        for _ in 0..30 {
            sim.mine(1, None);
            p.pass(&sim);
            assert!(p.last_floor.is_some(), "no full scan after a restart");
        }
    }

    #[test]
    fn a_long_gap_is_caught_up_from_the_cursor() {
        let mut sim = Sim::new(1_000);
        let mut p = Pair::new(10, true);
        for i in 0..100u32 {
            sim.mine(usize::from(i.is_multiple_of(9)), if i.is_multiple_of(11) { Some(MINER) } else { None });
            p.pass(&sim);
        }
        sim.send_to_mempool(2);
        sim.mine_n(1);
        p.pass(&sim);
        let cursor = sim.tip;
        // zipherd is down for 500 blocks: deposits and rewards arrive, a
        // reorg happens, the mempool changes.
        for i in 0..500u32 {
            sim.mine(usize::from(i.is_multiple_of(13)), if i.is_multiple_of(17) { Some(MINER) } else { None });
            if i == 250 {
                sim.rewind(sim.tip - 30, true);
            }
            if i == 400 {
                sim.send_to_mempool(3);
            }
        }
        assert!(p.pass(&sim) > 50, "the gap's deposits and rewards are reported");
        assert_eq!(p.last_floor, Some(cursor - scan_margin(10)), "read from the old cursor, not the tip");
        for _ in 0..120 {
            sim.mine_n(1);
            p.pass(&sim);
        }
        let k = p.kinds();
        assert!(k.iter().filter(|k| *k == "coinbase.matured").count() > 30);
    }

    /// Random chains (growth, reorgs, mempool, lagging history, gaps):
    /// every pass records exactly what a full scan records.
    #[test]
    fn incremental_scans_match_full_scans_on_random_chains() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = move |n: u32| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % u64::from(n)) as u32
        };
        for (depth, mempool) in [(10, true), (3, false), (150, true)] {
            let mut sim = Sim::new(5_000);
            let mut p = Pair::new(depth, mempool);
            let mut total = 0;
            for _ in 0..700 {
                let deposits = if rnd(4) == 0 { rnd(3) as usize } else { 0 };
                let cb = match rnd(6) {
                    0 => Some(MINER),
                    1 => Some("customer"),
                    _ => None,
                };
                sim.mine(deposits, cb);
                if rnd(5) == 0 {
                    sim.send_to_mempool(1 + rnd(2) as usize);
                }
                if rnd(40) == 0 {
                    // Any reorg the store can follow.
                    let deepest = sim.tip - sim.oldest;
                    let to = sim.tip - rnd(deepest.min(100) + 1);
                    sim.rewind(to.max(sim.oldest), rnd(2) == 0);
                    sim.mine(0, None);
                }
                if rnd(25) == 0 {
                    // History lags the scan by a few blocks.
                    sim.complete = sim.tip.saturating_sub(1 + rnd(4)).max(sim.oldest);
                }
                if rnd(30) == 0 {
                    // zipherd down for a while.
                    for _ in 0..rnd(300) {
                        sim.mine(usize::from(rnd(10) == 0), None);
                    }
                }
                if rnd(60) == 0 {
                    // A restart, sometimes with another confirmation depth.
                    match rnd(3) {
                        0 => p.restart_with_depth(depth),
                        1 => p.restart_with_depth(1 + rnd(400)),
                        _ => p.reopen(),
                    }
                }
                total += p.pass(&sim);
            }
            assert!(total > 200, "the scenario exercised events ({total})");
            assert!(p.read < sim.history(None).len() / 4, "passes read a window ({})", p.read);
        }
    }

    /// Lowering `deposit_confirmations` across a restart: a deposit still
    /// unconfirmed from before, now deeper than the new window, confirms in
    /// the next scan as a full scan would confirm it.
    #[test]
    fn a_lower_confirmation_depth_after_a_restart_still_confirms_open_deposits() {
        let mut sim = Sim::new(1_000);
        let mut p = Pair::new(300, false);
        sim.mine(1, None); // a deposit at 1001
        p.pass(&sim);
        for _ in 0..250 {
            sim.mine(0, None);
            p.pass(&sim);
        }
        assert_eq!(p.kinds(), ["deposit.detected"], "251 of 300 confirmations");
        p.restart_with_depth(10);
        sim.mine(0, None); // 1252: the window alone would start at 1052
        assert_eq!(p.pass(&sim), 1);
        assert_eq!(p.kinds(), ["deposit.detected", "deposit.confirmed"]);
        assert_eq!(p.last_floor, Some(1_000), "read down to the open deposit");
        // Nothing open any more: back to the plain window.
        sim.mine(0, None);
        p.pass(&sim);
        assert_eq!(p.last_floor, Some(1_252 - scan_margin(10)));
    }

    /// The wallet store is rebuilt (deleted and synced again, or moved to the
    /// node store) after a fork deeper than any window: deposits the new
    /// chain no longer has are reversed, as a full scan reports them.
    #[test]
    fn a_rebuilt_store_gets_a_full_scan() {
        let mut sim = Sim::new(1_000);
        let mut p = Pair::new(10, false);
        for i in 0..600u32 {
            sim.mine(usize::from(i.is_multiple_of(50)), None);
            p.pass(&sim);
        }
        sim.deep_rescan(1_000, true);
        sim.mine_n(700);
        p.pass(&sim);
        assert_eq!(p.last_floor, None, "a new store token: full scan");
        let k = p.kinds();
        // All twelve, eight of them below where the old cursor's window starts.
        assert_eq!(k.iter().filter(|k| *k == "deposit.reversed").count(), 12);
        sim.mine_n(1);
        p.pass(&sim);
        assert!(p.last_floor.is_some(), "incremental again");
    }

    /// The same store rescanned from further back than a reorg reaches
    /// (same token): the store is far below the cursor, so a full scan.
    #[test]
    fn a_store_far_below_the_cursor_gets_a_full_scan() {
        let mut sim = Sim::new(1_000);
        let mut p = Pair::new(10, false);
        for i in 0..600u32 {
            sim.mine(usize::from(i.is_multiple_of(50)), None);
            p.pass(&sim);
        }
        sim.deep_rescan(1_000, false);
        sim.mine_n(300); // catching up, 1,300 < 1,600 - 100
        p.pass(&sim);
        assert_eq!(p.last_floor, None);
        assert_eq!(p.kinds().iter().filter(|k| *k == "deposit.reversed").count(), 12);
        for _ in 0..400 {
            sim.mine_n(1);
            p.pass(&sim);
        }
        assert!(p.last_floor.is_some());
    }

    /// Two processes opening an event log from before the height column.
    #[test]
    fn the_height_migration_tolerates_a_concurrent_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.sqlite");
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE deposit_tracker (txid TEXT NOT NULL, pool TEXT NOT NULL, vout INTEGER NOT NULL,
                    confirmed INTEGER NOT NULL, PRIMARY KEY (txid, pool, vout));",
            )
            .unwrap();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || EventDb::open(&path).map(|_| ()))
            })
            .collect();
        for h in handles {
            h.join().unwrap().unwrap();
        }
    }

    /// An event log from before incremental scans (no heights, no cursor):
    /// one full scan fills the heights in, then scans are incremental.
    #[test]
    fn an_upgraded_event_log_scans_fully_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.sqlite");
        {
            let c = rusqlite::Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE deposit_tracker (txid TEXT NOT NULL, pool TEXT NOT NULL, vout INTEGER NOT NULL,
                    confirmed INTEGER NOT NULL, PRIMARY KEY (txid, pool, vout));",
            )
            .unwrap();
        }
        let mut sim = Sim::new(1_000);
        for _ in 0..30 {
            sim.mine(1, None);
        }
        let n = NotifyConfig { deposit_confirmations: 10, ..Default::default() };
        let mut ev = EventDb::open(&path).unwrap();
        // The old tracker already reported these (no heights).
        for e in sim.history(None) {
            ev.conn()
                .execute(
                    "INSERT INTO deposit_tracker (txid, pool, vout, confirmed) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![e.txid, e.pool, e.vout, e.mined_height.unwrap() + 10 <= 1_031],
                )
                .unwrap();
        }
        assert_eq!(ev.scan_start().unwrap(), None);
        let created = record_history(&mut ev, &sim.read(None), &n).unwrap();
        assert_eq!(created, 0, "nothing new to report");
        assert_eq!(ev.scan_start().unwrap().map(|s| (s.cursor, s.token)), Some((1_030, sim.token)));
        let missing: i64 =
            ev.conn().query_row("SELECT COUNT(*) FROM deposit_tracker WHERE height IS NULL", [], |r| r.get(0)).unwrap();
        assert_eq!(missing, 0);
        // Incremental from here: one block confirms one more deposit.
        sim.mine(0, None);
        let floor = scan_floor(ev.scan_start().unwrap(), sim.token, sim.tip, 10);
        assert!(floor.is_some());
        assert_eq!(record_history(&mut ev, &sim.read(floor), &n).unwrap(), 1);
    }

    /// A lean store of 200,000 history entries and an event log tracking
    /// all of them: one block's event scan reads only the recent window,
    /// and holds the wallet's lock (the history read) for a few ms. Times
    /// are printed (`--nocapture`) next to a full read's.
    #[test]
    fn one_block_scan_of_a_large_wallet_reads_only_the_window() {
        const N: u32 = 200_000;
        const TIP: u32 = 1_000_000;
        let dir = tempfile::tempdir().unwrap();
        let mut store = crate::lean::Store::open(&dir.path().join("lean.sqlite")).unwrap();
        let mut ev = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
        let height = |i: u32| TIP - N + 1 + i;
        {
            let t = store.conn.transaction().unwrap();
            let mut tx = t
                .prepare(
                    "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
                     VALUES (?1, ?2, ?3, ?4, 0, NULL, 0, x'00')",
                )
                .unwrap();
            let mut out = t
                .prepare(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                     VALUES (?1, 3, 0, 0, 0, 'utest1customer', 1000, NULL)",
                )
                .unwrap();
            for i in 0..N {
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                tx.execute(rusqlite::params![&id[..], height(i), &id[..], 1_700_000_000 + i64::from(i)]).unwrap();
                out.execute([&id[..]]).unwrap();
            }
            drop((tx, out));
            t.execute("INSERT INTO meta(key, value) VALUES ('hist_height', ?1)", [TIP]).unwrap();
            t.commit().unwrap();
        }
        // The event log already tracks all of them, as after earlier scans.
        {
            let c = ev.conn();
            c.execute_batch("BEGIN").unwrap();
            let mut ins = c
                .prepare(
                    "INSERT INTO deposit_tracker (txid, pool, vout, confirmed, height) VALUES (?1, 'orchard', 0, ?2, ?3)",
                )
                .unwrap();
            for i in 0..N {
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                ins.execute(rusqlite::params![crate::history::display_hex(&id), height(i) + 9 <= TIP, height(i)])
                    .unwrap();
            }
            drop(ins);
            c.execute_batch("COMMIT").unwrap();
        }
        let token = crate::wstore::WalletOps::scan_token(&crate::wstore::LeanOps {
            store: &mut store,
            network: crate::net::Network::TestNetwork,
            account: Some(0),
        })
        .unwrap();
        ev.set_scan_cursor(TIP, token).unwrap();
        // The next block arrives.
        store.blocks.push_back((TIP + 1, vec![1; 32], [0; 3]));
        store.conn.execute("UPDATE meta SET value = ?1 WHERE key = 'hist_height'", [TIP + 1]).unwrap();
        let net = crate::net::Network::TestNetwork;
        let ops = crate::wstore::LeanOps { store: &mut store, network: net, account: Some(0) };
        let notify = NotifyConfig { deposit_confirmations: 10, ..Default::default() };

        let t = std::time::Instant::now();
        let read = read_history(&ops, ev.scan_start().unwrap(), 10, net).unwrap().unwrap();
        let lock_held = t.elapsed();
        let margin = scan_margin(10);
        assert_eq!(read.floor, Some(TIP - margin));
        assert_eq!(read.entries.len(), margin as usize, "only the window's rows");
        let t = std::time::Instant::now();
        let created = record_history(&mut ev, &read, &notify).unwrap();
        let record = t.elapsed();
        assert_eq!(created, 1, "the deposit 10 deep confirms");
        assert_eq!(ev.scan_start().unwrap().map(|s| s.cursor), Some(TIP + 1));

        // The same block scanned in full, as before: all 200,000 entries.
        let t = std::time::Instant::now();
        let full = read_history(&ops, None, 10, net).unwrap().unwrap();
        let full_lock_held = t.elapsed();
        assert_eq!(full.entries.len(), N as usize);
        let t = std::time::Instant::now();
        assert_eq!(record_history(&mut ev, &full, &notify).unwrap(), 0);
        let full_record = t.elapsed();
        // Not this scan's: the history pass after each block plans under the
        // same lock and still reads every stored transaction (reported, not
        // asserted).
        let t = std::time::Instant::now();
        crate::lean_h::enhance_plan(ops.store, &net).unwrap();
        println!("200k-entry wallet, one block: history-pass planning holds the wallet lock {:?}", t.elapsed());
        println!(
            "200k-entry wallet, one block: incremental holds the wallet lock {lock_held:?} and records in {record:?}; \
             a full scan held it {full_lock_held:?} and recorded in {full_record:?}"
        );
        assert!(lock_held < std::time::Duration::from_millis(50), "history read held the lock {lock_held:?}");
        assert!(record < std::time::Duration::from_millis(50), "recording took {record:?}");
    }

    /// A node store with blocks `blocks`, node tip `chain_tip`, and a received
    /// output per `(id, height)` in its history.
    fn catch_up_store(
        blocks: std::ops::RangeInclusive<u32>,
        chain_tip: Option<u32>,
        txs: &[(u8, u32)],
    ) -> (tempfile::TempDir, crate::lean::Store) {
        let dir = tempfile::tempdir().unwrap();
        let mut store = crate::lean::Store::open(&dir.path().join("lean.sqlite")).unwrap();
        for h in blocks.clone() {
            store.blocks.push_back((h, vec![h as u8; 32], [0; 3]));
        }
        store.chain_tip = chain_tip;
        for (id, h) in txs {
            let txid = vec![*id; 32];
            store
                .conn
                .execute(
                    "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
                     VALUES (?1, ?2, ?1, 1700000000, 0, NULL, 0, x'00')",
                    rusqlite::params![txid, h],
                )
                .unwrap();
            store
                .conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                     VALUES (?1, 3, 0, 0, 0, 'utest1customer', 1000, NULL)",
                    [&txid],
                )
                .unwrap();
        }
        store.conn.execute("INSERT INTO meta(key, value) VALUES ('hist_height', ?1)", [*blocks.end()]).unwrap();
        (dir, store)
    }

    fn track_deposits(ev: &EventDb, ids: &[(u8, u32)]) {
        for (id, h) in ids {
            ev.conn()
                .execute(
                    "INSERT INTO deposit_tracker (txid, pool, vout, confirmed, height) VALUES (?1, 'orchard', 0, 1, ?2)",
                    rusqlite::params![crate::history::display_hex(&[*id; 32]), h],
                )
                .unwrap();
        }
    }

    fn reversed_count(ev: &EventDb) -> usize {
        ev.list(0, 100).unwrap().iter().filter(|(_, p)| p["type"] == "deposit.reversed").count()
    }

    /// A rebuilt node store has no node tip until its first pass records one;
    /// an event scan before that (a pass that failed midway, a follower
    /// between batches) counts as catching up: no deposit it has not reached
    /// is reported reversed.
    #[test]
    fn a_store_without_a_node_tip_does_not_reverse_unreached_deposits() {
        let (_d, mut store) = catch_up_store(150..=155, None, &[(1, 150)]);
        let dir = tempfile::tempdir().unwrap();
        let mut ev = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
        track_deposits(&ev, &[(1, 150), (2, 160)]);
        let net = crate::net::Network::TestNetwork;
        let n = NotifyConfig { deposit_confirmations: 10, ..Default::default() };
        let ops = crate::wstore::LeanOps { store: &mut store, network: net, account: Some(0) };
        let read = read_history(&ops, ev.scan_start().unwrap(), 10, net).unwrap().unwrap();
        assert_eq!(read.node_tip, None);
        record_history(&mut ev, &read, &n).unwrap();
        assert_eq!(reversed_count(&ev), 0, "the deposit at 160 is not reached yet");
        // The pass records the node's tip, 155: caught up, and 160 is gone.
        store.set_chain_tip(155).unwrap();
        let ops = crate::wstore::LeanOps { store: &mut store, network: net, account: Some(0) };
        let read = read_history(&ops, None, 10, net).unwrap().unwrap();
        record_history(&mut ev, &read, &n).unwrap();
        assert_eq!(reversed_count(&ev), 1);
    }

    /// After a reorg onto a shorter chain, the next pass records the node's
    /// lower tip, so the wallet is caught up and a deposit above it is
    /// reversed at once. A rewind alone keeps the tip (a wallet rescanning
    /// reorged blocks is still catching up).
    #[test]
    fn a_shorter_chain_reorg_reverses_at_once() {
        let (_d, mut store) = catch_up_store(150..=200, Some(200), &[(1, 150)]);
        store.rewind(155).unwrap();
        assert_eq!((store.scanned_height(), store.chain_tip), (Some(155), Some(200)), "a rewind keeps the tip");
        store.conn.execute("UPDATE meta SET value = 155 WHERE key = 'hist_height'", []).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut ev = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
        track_deposits(&ev, &[(1, 150), (2, 160)]);
        let net = crate::net::Network::TestNetwork;
        let n = NotifyConfig { deposit_confirmations: 10, ..Default::default() };
        let ops = crate::wstore::LeanOps { store: &mut store, network: net, account: Some(0) };
        let read = read_history(&ops, None, 10, net).unwrap().unwrap();
        record_history(&mut ev, &read, &n).unwrap();
        assert_eq!(reversed_count(&ev), 0, "rescanning: not yet");
        store.set_chain_tip(155).unwrap();
        assert_eq!(store.chain_tip, Some(155), "the node's tip, lower than before");
        let ops = crate::wstore::LeanOps { store: &mut store, network: net, account: Some(0) };
        let read = read_history(&ops, None, 10, net).unwrap().unwrap();
        record_history(&mut ev, &read, &n).unwrap();
        assert_eq!(reversed_count(&ev), 1, "the node's chain ends at 155: reversed");
    }

    /// Coinbase outputs are tracked like deposits: a wallet catching up does
    /// not report one it has not reached as orphaned.
    #[test]
    fn a_wallet_catching_up_does_not_orphan_coinbase_it_has_not_reached() {
        let e = |txid: &str, h: u32| Entry {
            txid: txid.into(),
            mined_height: Some(h),
            block_time: None,
            expired: false,
            coinbase: true,
            category: "generate",
            address: Some("miner".into()),
            amount_zat: 1000,
            fee_zat: None,
            vout: 0,
            pool: "orchard",
            memo: None,
            meta: Default::default(),
        };
        let read = |entries: Vec<Entry>, tip: u32, node_tip: Option<u32>| HistoryRead {
            entries,
            floor: None,
            tip,
            complete: Some(tip),
            node_tip,
            miner: Some("miner".into()),
            token: 1,
        };
        let n = NotifyConfig { deposit_confirmations: 10, ..Default::default() };
        let orphaned =
            |ev: &EventDb| ev.list(0, 100).unwrap().iter().filter(|(_, p)| p["type"] == "coinbase.orphaned").count();
        let dir = tempfile::tempdir().unwrap();
        let mut ev = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
        record_history(&mut ev, &read(vec![e("a", 150), e("b", 160)], 400, Some(400)), &n).unwrap();
        // Rebuilt, catching up: at 155 of the node's 400, or tip unknown.
        record_history(&mut ev, &read(vec![e("a", 150)], 155, Some(400)), &n).unwrap();
        record_history(&mut ev, &read(vec![e("a", 150)], 155, None), &n).unwrap();
        assert_eq!(orphaned(&ev), 0, "the coinbase at 160 is not reached yet");
        // Caught up and it is gone: orphaned, once.
        record_history(&mut ev, &read(vec![e("a", 150)], 400, Some(400)), &n).unwrap();
        record_history(&mut ev, &read(vec![e("a", 150)], 401, Some(401)), &n).unwrap();
        assert_eq!(orphaned(&ev), 1);
    }

    /// a deposit seen in the mempool, then mined at 170 and
    /// scanned, while history (a backlog over several passes) is complete only
    /// to 160. Its row stays unmined; once the node's tip passes its expiry
    /// height it reads `expired`, and the pending deposit is reported dropped.
    #[test]
    fn a_mined_deposit_above_the_history_backlog_is_not_dropped() {
        let (_d, mut store) = catch_up_store(150..=200, Some(185), &[]);
        store.conn.execute("UPDATE meta SET value = 160 WHERE key = 'hist_height'", []).unwrap();
        let txid = vec![7u8; 32];
        store
            .conn
            .execute(
                "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
                 VALUES (?1, NULL, NULL, NULL, 0, NULL, 190, x'00')",
                [&txid],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                 VALUES (?1, 3, 0, 0, 0, 'utest1customer', 1000, NULL)",
                [&txid],
            )
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut ev = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
        let net = crate::net::Network::TestNetwork;
        let n = NotifyConfig { deposit_confirmations: 10, mempool_events: true, ..Default::default() };
        let kinds = |ev: &EventDb| -> Vec<String> {
            ev.list(0, 100).unwrap().iter().map(|(_, p)| p["type"].as_str().unwrap().to_string()).collect()
        };
        let ops = crate::wstore::LeanOps { store: &mut store, network: net, account: Some(0) };
        let read = read_history(&ops, ev.scan_start().unwrap(), 10, net).unwrap().unwrap();
        record_history(&mut ev, &read, &n).unwrap();
        assert_eq!(kinds(&ev), vec!["deposit.pending".to_string()]);
        // Blocks keep coming while the backlog is fetched; the node's tip passes 190.
        store.set_chain_tip(200).unwrap();
        let ops = crate::wstore::LeanOps { store: &mut store, network: net, account: Some(0) };
        let read = read_history(&ops, ev.scan_start().unwrap(), 10, net).unwrap().unwrap();
        record_history(&mut ev, &read, &n).unwrap();
        assert!(!kinds(&ev).contains(&"deposit.dropped".to_string()), "{:?}", kinds(&ev));
    }
}
