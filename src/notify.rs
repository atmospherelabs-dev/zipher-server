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
use crate::events::{CoinbaseChange, DepositChange, EventDb};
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
    let tracked = ev.tracked_deposits()?;
    let pending = ev.pending_deposits()?;
    let changes = crate::events::diff_deposits_with(
        &tracked,
        &pending,
        entries,
        tip,
        notify.deposit_confirmations,
        notify.mempool_events,
    );
    if changes.is_empty() {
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
    Ok(ev.apply_deposits(&with_payloads)?.len())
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
pub fn record_coinbase(ev: &mut EventDb, entries: &[Entry], tip: u32) -> Result<usize> {
    let tracked = ev.tracked_coinbase()?;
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

/// Record new events from the wallet and zipherd's send log.
pub async fn scan(
    config: &Config,
    notify: &NotifyConfig,
    backend: &crate::wstore::Backend,
    store: &Arc<Mutex<Store>>,
    events: &Arc<Mutex<EventDb>>,
) -> Result<usize> {
    let network = config.chain.network();
    let (entries, miner, tip) = crate::wstore::with(config, backend, move |w| {
        let Some(tip) = w.scanned_height()? else { return Ok((vec![], None, 0)) };
        Ok((w.history(Filter::All)?, w.miner_address(network)?, tip))
    })
    .await?;
    if tip == 0 {
        return Ok(0);
    }

    let mut created = {
        let mut ev = events.lock().map_err(|_| anyhow!("event log poisoned"))?;
        // What arrives at the miner address (coinbase, or anything else paid
        // there) is the wallet's own: coinbase events, never deposit events.
        let deposits: Vec<Entry> =
            entries.iter().filter(|e| crate::mining::not_at_miner(e, miner.as_deref())).cloned().collect();
        record_deposits(&mut ev, &deposits, tip, notify, &|_| None)? + record_coinbase(&mut ev, &entries, tip)?
    };

    // Withdrawals that reached a final outcome, and any reported paid that a
    // reorg deeper than the finality margin undid.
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
    let mut delivered = 0;
    if let (Some(url), Some(secret)) = (&notify.webhook_url, &notify.webhook_secret) {
        delivered += deliver_webhooks(url, secret, notify.wallet.as_deref(), notify.network, events, http).await?;
    }
    if let Some(template) = &notify.walletnotify {
        let wallet = notify.wallet.as_deref().unwrap_or(crate::wallet::DEFAULT_ACCOUNT);
        delivered += deliver_walletnotify(template, wallet, events).await?;
    }
    Ok(delivered)
}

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
        ev.list(cursor, 50)?
    };
    let mut sent = 0;
    for (id, payload) in pending {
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
        ev.list(cursor, 50)?
    };
    let mut ran = 0;
    for (id, payload) in pending {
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
}
