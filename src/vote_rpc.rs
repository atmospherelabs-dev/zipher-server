//! Coinholder voting (ZIP 1244 shielded voting, the protocol Zodl and other
//! wallets use): `zipherd_listpolls` lists the open polls and this wallet's
//! voting weight at each poll's snapshot.
//!
//! The poll list comes from the voting service's published config. Its static
//! part is pinned by SHA-256 (the same document Zodl pins), and each round in
//! the dynamic part must be signed by a key the static part trusts, so a
//! mirror or vote server can serve stale rounds but cannot invent one. Round
//! details (title, proposals, snapshot, deadline) come from the vote chain's
//! REST API and are only shown for authenticated rounds.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use zcash_voting::config::{
    DYNAMIC_MIRROR_FETCH_TIMEOUT, PinnedConfigSource, ResolveVotingConfigOptions, ResolvedVotingConfig,
    resolve_dynamic_voting_config_over_mirrors, resolve_static_voting_config,
};
use zcash_voting::governance::BALLOT_DIVISOR;

use crate::rpc::{AppState, RpcError, code, with_w};

type RpcResult = Result<Value, RpcError>;

/// The static voting config, pinned by content hash: the voting service's
/// gateway first, then its byte-identical GitHub copy.
const STATIC_SOURCES: [&str; 2] = [
    "https://voting.valargroup.dev/pins/prod/28fc9b631091ae8bc2f8635d8930489238ce144174cbd15a03efb0530b301ebe/v2-static-voting-config.json?checksum=sha256:28fc9b631091ae8bc2f8635d8930489238ce144174cbd15a03efb0530b301ebe",
    "https://raw.githubusercontent.com/valargroup/token-holder-voting-config/main/pins/prod/28fc9b631091ae8bc2f8635d8930489238ce144174cbd15a03efb0530b301ebe/v2-static-voting-config.json?checksum=sha256:28fc9b631091ae8bc2f8635d8930489238ce144174cbd15a03efb0530b301ebe",
];

const FETCH_TIMEOUT: Duration = Duration::from_secs(20);

/// A vote chain round is open for voting in this status.
const ROUND_ACTIVE: u64 = 1;

async fn fetch(http: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let resp = http.get(url).send().await.map_err(|e| e.to_string())?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }
    resp.bytes().await.map(|b| b.to_vec()).map_err(|e| e.to_string())
}

/// The authenticated voting config: the pinned static config from the first
/// mirror that serves the right bytes, then the dynamic config.
async fn resolve_config(http: &reqwest::Client) -> anyhow::Result<ResolvedVotingConfig> {
    let mut failures = Vec::new();
    let mut resolved_static = None;
    for source in STATIC_SOURCES {
        let url = PinnedConfigSource::parse(source)?.url;
        match fetch(http, &url).await {
            Ok(bytes) => {
                // A hash or decode failure is authoritative: every mirror
                // must serve the same bytes.
                resolved_static = Some(resolve_static_voting_config(source, &bytes)?);
                break;
            }
            Err(e) => failures.push(format!("{url}: {e}")),
        }
    }
    let resolved_static = resolved_static
        .ok_or_else(|| anyhow::anyhow!("the voting config could not be fetched: {}", failures.join("; ")))?;
    let (config, _skipped) = resolve_dynamic_voting_config_over_mirrors(
        resolved_static,
        DYNAMIC_MIRROR_FETCH_TIMEOUT,
        ResolveVotingConfigOptions::default(),
        |url| {
            let http = http.clone();
            async move { fetch(&http, &url).await }
        },
    )
    .await?;
    Ok(config)
}

/// The vote chain's rounds, from the first vote server that answers.
async fn fetch_rounds(http: &reqwest::Client, config: &ResolvedVotingConfig) -> anyhow::Result<Vec<Value>> {
    let mut failures = Vec::new();
    for server in &config.vote_servers {
        let url = format!("{}/shielded-vote/v1/rounds", server.url.trim_end_matches('/'));
        match fetch(http, &url).await.and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string())) {
            Ok(v) => {
                let rounds = v.get("rounds").and_then(Value::as_array).cloned().unwrap_or_default();
                return Ok(rounds);
            }
            Err(e) => failures.push(format!("{}: {e}", server.label)),
        }
    }
    anyhow::bail!("no vote server answered: {}", failures.join("; "))
}

/// Exact decimal ZEC for a zatoshi amount.
fn zec(zat: u64) -> Value {
    json!(format!("{}.{:08}", zat / 100_000_000, zat % 100_000_000))
}

/// `zipherd_listpolls`: the coinholder polls open now, each with its
/// proposals and this wallet's voting weight at the poll's snapshot.
pub async fn zipherd_listpolls(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    if !params.is_empty() {
        return Err(RpcError::new(code::INVALID_PARAMETER, "zipherd_listpolls takes no arguments"));
    }
    let http = crate::proxy::http_builder(state.config.proxy.as_deref())
        .and_then(|b| {
            Ok(b.timeout(FETCH_TIMEOUT).user_agent(concat!("zipherd/", env!("CARGO_PKG_VERSION"))).build()?)
        })
        .map_err(RpcError::from)?;
    let config = resolve_config(&http).await.map_err(|e| RpcError::new(code::MISC_ERROR, format!("{e:#}")))?;
    let rounds = fetch_rounds(&http, &config).await.map_err(|e| RpcError::new(code::MISC_ERROR, format!("{e:#}")))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);

    let mut polls = Vec::new();
    for r in rounds {
        let ends = r.get("vote_end_time").and_then(Value::as_u64).unwrap_or(0);
        let open = r.get("status").and_then(Value::as_u64) == Some(ROUND_ACTIVE) && ends > now;
        // The chain gives the round id and key in base64; the signed config
        // names the round in hex. Only a round the trusted keys signed, with
        // the election key they signed, is shown.
        let b64 = |k: &str| r.get(k).and_then(Value::as_str).and_then(|v| B64.decode(v).ok());
        let (Some(id), Some(ea_pk)) = (b64("vote_round_id"), b64("ea_pk")) else {
            continue;
        };
        let id = hex::encode(id);
        if !open || !config.authenticated_rounds.iter().any(|a| a.round_id == id && a.ea_pk == ea_pk) {
            continue;
        }
        let Some(snapshot) = r.get("snapshot_height").and_then(Value::as_u64).and_then(|h| u32::try_from(h).ok())
        else {
            continue;
        };
        let weight = with_w(state, move |w| w.voting_weight(snapshot)).await;
        let weight = match weight {
            Ok((notes, zat)) => json!({
                "notes": notes,
                "amount": zec(zat),
                "amount_zat": zat,
                "ballots": zat / BALLOT_DIVISOR,
                "eligible": zat >= BALLOT_DIVISOR,
            }),
            Err(e) => json!({ "error": e.message }),
        };
        let proposals: Vec<Value> = r
            .get("proposals")
            .and_then(Value::as_array)
            .map(|ps| {
                ps.iter()
                    .map(|p| {
                        let options: Vec<Value> = p
                            .get("options")
                            .and_then(Value::as_array)
                            .map(|os| {
                                os.iter()
                                    .enumerate()
                                    .map(|(i, o)| {
                                        json!({
                                            "index": o.get("index").and_then(Value::as_u64).unwrap_or(i as u64),
                                            "label": o.get("label").cloned().unwrap_or(Value::Null),
                                        })
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        json!({ "id": p.get("id"), "title": p.get("title"), "options": options })
                    })
                    .collect()
            })
            .unwrap_or_default();
        polls.push(json!({
            "round_id": id,
            "title": r.get("title"),
            "discussion_url": r.get("discussion_url"),
            "snapshot_height": snapshot,
            "ends": ends,
            "proposals": proposals,
            "weight": weight,
        }));
    }
    Ok(json!({ "polls": polls, "ballot_zat": BALLOT_DIVISOR }))
}
