//! Unauthenticated liveness and readiness endpoints on their own port, for
//! Kubernetes probes and load balancers (`/healthz`, `/readyz`, `/status`).
//! Enabled by `health_port`.
//!
//! - `GET /healthz`: 200 while the process runs.
//! - `GET /readyz`: 200 when every loaded wallet is ready under `readiness`,
//!   else 503 with a `reason` (`sync_stopped`, `upstream_down`,
//!   `fetching_transactions`, `syncing`). `locked` is reported either way: a
//!   locked wallet serves reads but needs `walletpassphrase` to send.
//! - `GET /status`: the same per-wallet snapshot, always 200.
//!
//! Nothing here reveals balances, addresses or keys; it reports heights and
//! sync state only. Probes never wait on a wallet's store: heights come from
//! the sync loop's status.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Map, Value, json};

use crate::wallets::Registry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    /// Scanned to within `max_scan_lag` of the tip and every full transaction
    /// the scan found has been fetched (history complete). The default.
    Synced,
    /// Scanned to within `max_scan_lag`; balances are current, history may
    /// still be filling in.
    Scanned,
    /// The node answers; reads may be stale while the wallet catches up.
    Connected,
}

impl Readiness {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        Ok(match s {
            "synced" => Self::Synced,
            "scanned" => Self::Scanned,
            "connected" => Self::Connected,
            other => anyhow::bail!("readiness must be \"synced\", \"scanned\" or \"connected\", not {other:?}"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct HealthConfig {
    pub addr: SocketAddr,
    pub readiness: Readiness,
    pub max_scan_lag: u32,
}

/// One wallet's state as the probes see it.
#[derive(Debug, Clone, Default)]
pub struct WalletHealth {
    pub sync_alive: bool,
    pub connected: bool,
    pub tip: Option<u32>,
    pub scanned: Option<u32>,
    pub fetching: bool,
    /// History backlog (full transactions) and passes it has not shrunk.
    pub hist_remaining: usize,
    pub hist_stalled_passes: u32,
    pub locked: bool,
    pub last_error: Option<String>,
}

pub fn ready(w: &WalletHealth, cfg: &HealthConfig) -> bool {
    if !w.sync_alive || !w.connected {
        return false;
    }
    let caught_up = matches!((w.tip, w.scanned), (Some(t), Some(s)) if t.saturating_sub(s) <= cfg.max_scan_lag);
    match cfg.readiness {
        Readiness::Synced => caught_up && !w.fetching,
        Readiness::Scanned => caught_up,
        Readiness::Connected => w.tip.is_some(),
    }
}

struct Snapshot {
    ready: bool,
    locked: bool,
    reason: Option<&'static str>,
    wallets: Value,
}

async fn snapshot(registry: &Registry, cfg: &HealthConfig) -> Snapshot {
    let loaded = registry.health().await;
    let mut all_ready = !loaded.is_empty();
    let (mut stopped, mut down, mut fetching, mut locked) = (false, false, false, false);
    let mut wallets = Map::new();
    for (name, w) in loaded {
        let r = ready(&w, cfg);
        all_ready &= r;
        stopped |= !w.sync_alive;
        down |= !w.connected;
        fetching |=
            w.fetching && matches!((w.tip, w.scanned), (Some(t), Some(s)) if t.saturating_sub(s) <= cfg.max_scan_lag);
        locked |= w.locked;
        wallets.insert(
            name,
            json!({
                "ready": r,
                "sync_alive": w.sync_alive,
                "connected": w.connected,
                "chain_tip": w.tip,
                "scanned": w.scanned,
                "scan_lag": w.tip.zip(w.scanned).map(|(t, s)| t.saturating_sub(s)),
                "fetching_transactions": w.fetching,
                "history_remaining": w.hist_remaining,
                "history_stalled_passes": w.hist_stalled_passes,
                "locked": w.locked,
                "last_error": w.last_error,
            }),
        );
    }
    let reason = (!all_ready).then_some(if stopped {
        "sync_stopped"
    } else if down {
        "upstream_down"
    } else if fetching {
        "fetching_transactions"
    } else {
        "syncing"
    });
    Snapshot { ready: all_ready, locked, reason, wallets: Value::Object(wallets) }
}

type Shared = (Arc<Registry>, HealthConfig, &'static str);

pub fn router(registry: Arc<Registry>, cfg: HealthConfig, network: &'static str) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .route("/status", get(status))
        .with_state(Arc::new((registry, cfg, network)))
}

async fn readyz(State(s): State<Arc<Shared>>) -> Response {
    let snap = snapshot(&s.0, &s.1).await;
    let mut body = json!({ "ready": snap.ready, "locked": snap.locked, "wallets": snap.wallets });
    if let Some(r) = snap.reason {
        body["reason"] = json!(r);
    }
    let code = if snap.ready { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    (code, Json(body)).into_response()
}

async fn status(State(s): State<Arc<Shared>>) -> Response {
    let snap = snapshot(&s.0, &s.1).await;
    Json(json!({ "ready": snap.ready, "locked": snap.locked, "network": s.2, "wallets": snap.wallets })).into_response()
}

/// Serve until `shutdown`. A bind failure is logged, not fatal.
pub async fn run(router: Router, addr: SocketAddr, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => {
            tracing::info!("health endpoints on http://{addr} (/healthz /readyz /status)");
            let stop = async move {
                let _ = shutdown.wait_for(|s| *s).await;
            };
            if let Err(e) = axum::serve(listener, router).with_graceful_shutdown(stop).await {
                tracing::warn!("health server error: {e}");
            }
        }
        Err(e) => tracing::warn!("health server: cannot bind {addr}: {e} (continuing without it)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(readiness: Readiness) -> HealthConfig {
        HealthConfig { addr: "127.0.0.1:0".parse().unwrap(), readiness, max_scan_lag: 2 }
    }

    fn w(tip: Option<u32>, scanned: Option<u32>, fetching: bool) -> WalletHealth {
        WalletHealth { sync_alive: true, connected: true, tip, scanned, fetching, ..Default::default() }
    }

    #[test]
    fn readiness_modes() {
        let synced = cfg(Readiness::Synced);
        assert!(ready(&w(Some(100), Some(98), false), &synced));
        assert!(!ready(&w(Some(100), Some(97), false), &synced), "lag 3 > 2");
        assert!(!ready(&w(Some(100), Some(100), true), &synced), "history still filling in");
        assert!(!ready(&w(None, Some(100), false), &synced));
        assert!(ready(&w(Some(100), Some(100), true), &cfg(Readiness::Scanned)));
        assert!(!ready(&w(Some(100), Some(50), false), &cfg(Readiness::Scanned)));
        assert!(ready(&w(Some(100), None, false), &cfg(Readiness::Connected)));
        assert!(!ready(&w(None, None, false), &cfg(Readiness::Connected)));
        let mut dead = w(Some(100), Some(100), false);
        dead.sync_alive = false;
        assert!(!ready(&dead, &cfg(Readiness::Connected)), "a stopped sync task is never ready");
        let mut down = w(Some(100), Some(100), false);
        down.connected = false;
        assert!(!ready(&down, &synced));
    }
}
