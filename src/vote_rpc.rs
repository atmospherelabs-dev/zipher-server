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
/// gateway first, then its byte-identical GitHub copy. Mainnet uses the
/// production service.
const MAINNET_SOURCES: [&str; 2] = [
    "https://voting.valargroup.dev/pins/prod/28fc9b631091ae8bc2f8635d8930489238ce144174cbd15a03efb0530b301ebe/v2-static-voting-config.json?checksum=sha256:28fc9b631091ae8bc2f8635d8930489238ce144174cbd15a03efb0530b301ebe",
    "https://raw.githubusercontent.com/valargroup/token-holder-voting-config/main/pins/prod/28fc9b631091ae8bc2f8635d8930489238ce144174cbd15a03efb0530b301ebe/v2-static-voting-config.json?checksum=sha256:28fc9b631091ae8bc2f8635d8930489238ce144174cbd15a03efb0530b301ebe",
];

/// Testnet uses the voting service's staging deployment (its test rounds
/// snapshot testnet).
const TESTNET_SOURCES: [&str; 2] = [
    "https://voting.valargroup.dev/pins/stage/17484ebabab92225205a02a962add09f1659c9798c2e2e325bd8eac56ab3bf8f/v2-static-voting-config.json?checksum=sha256:17484ebabab92225205a02a962add09f1659c9798c2e2e325bd8eac56ab3bf8f",
    "https://raw.githubusercontent.com/valargroup/token-holder-voting-config/main/pins/stage/17484ebabab92225205a02a962add09f1659c9798c2e2e325bd8eac56ab3bf8f/v2-static-voting-config.json?checksum=sha256:17484ebabab92225205a02a962add09f1659c9798c2e2e325bd8eac56ab3bf8f",
];

fn static_sources(network: &crate::net::Network) -> anyhow::Result<&'static [&'static str; 2]> {
    match network {
        crate::net::Network::MainNetwork => Ok(&MAINNET_SOURCES),
        crate::net::Network::TestNetwork => Ok(&TESTNET_SOURCES),
        crate::net::Network::Regtest(_) => anyhow::bail!("coinholder voting has no regtest service"),
    }
}

const FETCH_TIMEOUT: Duration = Duration::from_secs(20);
/// The most a voting service's answer may weigh: the round list has every
/// round there ever was (8 MB on the test service in 2026), a marker is tiny.
const FETCH_MAX: usize = 64 << 20;
const MARKER_MAX: usize = 64 << 10;
/// Per server, and for all of a poll's markers: whether the coins voted is
/// good to know, not worth a call that never ends.
const MARKER_TIMEOUT: Duration = Duration::from_secs(6);
const MARKERS_TIMEOUT: Duration = Duration::from_secs(20);

/// A vote chain round is open for voting in this status.
const ROUND_ACTIVE: u64 = 1;

async fn fetch(http: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    fetch_up_to(http, url, FETCH_MAX).await
}

async fn fetch_up_to(http: &reqwest::Client, url: &str, max: usize) -> Result<Vec<u8>, String> {
    let mut resp = http.get(url).send().await.map_err(|e| e.to_string())?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > max {
            return Err(format!("the answer is larger than {max} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The authenticated voting config: the pinned static config from the first
/// mirror that serves the right bytes, then the dynamic config.
async fn resolve_config(
    http: &reqwest::Client,
    network: &crate::net::Network,
    override_source: Option<&str>,
) -> anyhow::Result<ResolvedVotingConfig> {
    let mut failures = Vec::new();
    let mut resolved_static = None;
    let sources: Vec<&str> = match override_source {
        Some(s) => vec![s],
        None => static_sources(network)?.to_vec(),
    };
    for source in sources {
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

/// The part of a round a ballot depends on. The signed config covers only the
/// round's id and key, not its proposals or options.
fn round_terms(r: &Value) -> Vec<&Value> {
    const TERMS: [&str; 9] = [
        "vote_round_id",
        "ea_pk",
        "status",
        "title",
        "proposals",
        "snapshot_height",
        "vote_end_time",
        "nc_root",
        "nullifier_imt_root",
    ];
    TERMS.iter().map(|k| &r[*k]).collect()
}

/// The rounds of `answers` (one list per server) that `need` servers describe
/// alike, and whether some round is still short of that.
fn agreed_rounds(answers: &[Vec<Value>], need: usize) -> (Vec<Value>, bool) {
    let (mut agreed, mut open): (Vec<Value>, bool) = (vec![], false);
    for r in answers.iter().flatten() {
        let terms = round_terms(r);
        if agreed.iter().any(|a| round_terms(a) == terms) {
            continue;
        }
        if answers.iter().filter(|a| a.iter().any(|o| round_terms(o) == terms)).count() >= need {
            agreed.push(r.clone());
        } else {
            open = true;
        }
    }
    (agreed, open)
}

/// The signed rounds of the vote chain as two vote servers describe them (when
/// there are two), so that one wrong server cannot swap what an option means.
async fn fetch_rounds(http: &reqwest::Client, config: &ResolvedVotingConfig) -> anyhow::Result<Vec<Value>> {
    let signed = config
        .authenticated_rounds
        .iter()
        .map(|a| (B64.encode(hex::decode(&a.round_id).unwrap_or_default()), B64.encode(&a.ea_pk)))
        .collect();
    let servers: Vec<_> = config.vote_servers.iter().map(|s| (s.label.clone(), s.url.clone())).collect();
    signed_rounds(http, &servers, signed).await
}

/// `servers` as (label, URL), `signed` as (round id, key) in base64.
async fn signed_rounds(
    http: &reqwest::Client,
    servers: &[(String, String)],
    signed: Arc<[(String, String)]>,
) -> anyhow::Result<Vec<Value>> {
    let need = 2.min(servers.len());
    let mut servers = servers.iter();
    let mut asked = tokio::task::JoinSet::new();
    let (mut answers, mut failures) = (vec![], vec![]);
    let mut want = need.max(1);
    loop {
        // Two at first; another for each that fails, or that disagrees.
        while answers.len() + asked.len() < want {
            let Some((label, url)) = servers.next() else { break };
            let url = format!("{}/shielded-vote/v1/rounds", url.trim_end_matches('/'));
            let (http, label, signed) = (http.clone(), label.clone(), Arc::clone(&signed));
            asked.spawn(async move {
                let body = fetch(&http, &url).await.map_err(|e| format!("{label}: {e}"))?;
                let mut v: Value = serde_json::from_slice(&body).map_err(|e| format!("{label}: {e}"))?;
                let Value::Array(mut rounds) = v["rounds"].take() else {
                    return Err(format!("{label}: the answer lists no rounds"));
                };
                rounds.retain(|r| signed.iter().any(|(id, key)| r["vote_round_id"] == **id && r["ea_pk"] == **key));
                Ok(rounds)
            });
        }
        match asked.join_next().await {
            Some(answer) => match answer.map_err(|e| e.to_string()).and_then(|a| a) {
                Ok(rounds) => answers.push(rounds),
                Err(e) => failures.push(e),
            },
            None if answers.len() < need.max(1) => anyhow::bail!(
                "{} of the {} vote servers needed to confirm a poll answered: {}",
                answers.len(),
                need.max(1),
                failures.join("; ")
            ),
            None => {
                let (agreed, open) = agreed_rounds(&answers, need);
                if !open || servers.len() == 0 {
                    return Ok(agreed);
                }
                want = answers.len() + 1;
            }
        }
    }
}

/// Where the vote chain keeps `marker` once it is used in `round_id`:
/// 0x01, the marker's type (0, governance), the round, the marker.
fn marker_key(round_id: &str, marker: &[u8]) -> Option<Vec<u8>> {
    let round = hex::decode(round_id).ok().filter(|r| r.len() == 32)?;
    Some([&[1u8, 0], round.as_slice(), marker].concat())
}

/// Whether one vote server says the chain holds `key` (none: no usable answer).
async fn server_holds(http: &reqwest::Client, server: &str, key: &[u8]) -> Option<bool> {
    let key = B64.encode(key);
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("path", "/store/vote/key")
        .append_pair("data", &key)
        .finish();
    let url = format!("{}/cosmos/base/tendermint/v1beta1/abci_query?{query}", server.trim_end_matches('/'));
    let body = tokio::time::timeout(MARKER_TIMEOUT, fetch_up_to(http, &url, MARKER_MAX)).await.ok()?.ok()?;
    let v: Value = serde_json::from_slice(&body).ok()?;
    let height = v["height"].as_str().and_then(|h| h.parse::<u64>().ok()).unwrap_or(0);
    if v["code"] != json!(0) || height == 0 || v["key"] != json!(key) {
        return None;
    }
    match v.get("value")? {
        Value::Null => Some(false),
        Value::String(s) => Some(!s.is_empty()),
        _ => None,
    }
}

/// Whether the chain holds `key`, as two servers say (when there are two): one
/// that is wrong or behind neither keeps a wallet from voting nor hides a vote.
async fn chain_holds(http: &reqwest::Client, servers: &[String], key: &[u8]) -> Option<bool> {
    let need = 2.min(servers.len());
    let mut said = [0, 0];
    let mut count = |held: Option<bool>| {
        let held = held?;
        said[usize::from(held)] += 1;
        (said[usize::from(held)] == need).then_some(held)
    };
    let (first, rest) = servers.split_at(need);
    if let [a, b] = first {
        let (a, b) = tokio::join!(server_holds(http, a, key), server_holds(http, b, key));
        if let Some(held) = count(a).or_else(|| count(b)) {
            return Some(held);
        }
    } else if let [only] = first {
        return server_holds(http, only, key).await;
    }
    for server in rest {
        if let Some(held) = count(server_holds(http, server, key).await) {
            return Some(held);
        }
    }
    None
}

/// Whether the wallet's coins have voted in a poll, from any app: "yes",
/// "no", "partly" (some of its ballots) or "unknown" (no usable answer).
async fn voted_status(http: &reqwest::Client, servers: &[String], round_id: &str, markers: &[Vec<u8>]) -> &'static str {
    tokio::time::timeout(MARKERS_TIMEOUT, check_markers(http, servers, round_id, markers)).await.unwrap_or("unknown")
}

async fn check_markers(
    http: &reqwest::Client,
    servers: &[String],
    round_id: &str,
    markers: &[Vec<u8>],
) -> &'static str {
    let mut found = Vec::new();
    let mut checks = tokio::task::JoinSet::new();
    let servers: Arc<[String]> = servers.into();
    for m in markers {
        // A few at a time: a wallet of many small notes has many ballots.
        if checks.len() == 8 {
            found.push(checks.join_next().await.and_then(Result::ok).flatten());
        }
        let (http, servers, key) = (http.clone(), Arc::clone(&servers), marker_key(round_id, m));
        checks.spawn(async move { chain_holds(&http, &servers, &key?).await });
    }
    while let Some(held) = checks.join_next().await {
        found.push(held.ok().flatten());
    }
    if found.iter().any(Option::is_none) {
        "unknown"
    } else if !found.contains(&Some(true)) {
        "no"
    } else if found.contains(&Some(false)) {
        "partly"
    } else {
        "yes"
    }
}

/// This wallet's own record of a poll in its voting database: whether it
/// ever started a ballot there, and whether one was confirmed on chain.
fn own_ballot(datadir: &std::path::Path, held: &crate::vote_cast::SnapshotNotes, round_id: &str) -> (bool, bool) {
    let path = datadir.join("voting.sqlite");
    let (true, Some((fingerprint, index)), Some(path)) = (path.exists(), held.seed_key, path.to_str()) else {
        return (false, false);
    };
    let wallet = crate::vote_cast::wallet_id(&fingerprint, index);
    let Ok(db) = zcash_voting::prelude::VotingDb::open(path).and_then(|db| db.scoped(&wallet)) else {
        // Unreadable: leave the decision to the voting library.
        return (true, false);
    };
    let Ok(bundles) = db.get_bundle_count(round_id) else {
        return (true, false);
    };
    (bundles > 0, (0..bundles).any(|b| db.load_van_position(round_id, b).is_ok()))
}

const ALREADY_VOTED: &str = "these coins have already voted in this poll, from this or another wallet app: that vote \
                             stands, and no other is counted";

fn http_client(state: &Arc<AppState>) -> Result<reqwest::Client, RpcError> {
    client(state.config.voting_ca.as_ref(), state.config.proxy.as_deref()).map_err(RpcError::from)
}

fn client(ca: Option<&crate::config::NodeCa>, proxy: Option<&str>) -> anyhow::Result<reqwest::Client> {
    // No redirects: one to this machine would not go through the proxy.
    let mut b = crate::proxy::http_builder(proxy)?.redirect(reqwest::redirect::Policy::none());
    if let Some(ca) = ca {
        for cert in crate::config::NodeCa::certificates(&ca.pem)? {
            b = b.add_root_certificate(cert);
        }
    }
    Ok(b.timeout(FETCH_TIMEOUT).user_agent(concat!("zipherd/", env!("CARGO_PKG_VERSION"))).build()?)
}

/// The voting library's HTTP transport: the public roots, plus
/// `voting_ca_file` on a test network; through `proxy` when one is set, so
/// every voting connection (vote chain, tree sync, helpers, PIR) goes
/// through it, like the config fetch in `http_client`.
fn voting_transport(state: &Arc<AppState>) -> anyhow::Result<zcash_voting::HyperTransport> {
    build_voting_transport(state.config.voting_ca.as_ref(), state.config.proxy.as_deref())
}

fn build_voting_transport(
    ca: Option<&crate::config::NodeCa>,
    proxy: Option<&str>,
) -> anyhow::Result<zcash_voting::HyperTransport> {
    if ca.is_none() && proxy.is_none() {
        return Ok(zcash_voting::HyperTransport::new());
    }
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    if let Some(ca) = ca {
        for der in crate::config::NodeCa::der_certificates(&ca.pem)? {
            roots.add(rustls::pki_types::CertificateDer::from(der))?;
        }
    }
    #[allow(deprecated)] // ring, as the voting library's own transport uses
    let provider = rustls::crypto::ring::default_provider();
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let https =
        hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(tls).https_or_http().enable_http1().enable_http2();
    Ok(match proxy {
        Some(p) => zcash_voting::HyperTransport::with_connector(
            https.wrap_connector(crate::proxy::http_connector(p.to_string(), FETCH_TIMEOUT)),
        ),
        None => {
            let mut http = hyper_util::client::legacy::connect::HttpConnector::new();
            http.enforce_http(false);
            http.set_connect_timeout(Some(FETCH_TIMEOUT));
            zcash_voting::HyperTransport::with_connector(https.wrap_connector(http))
        }
    })
}

/// A wallet's weight in a poll: what it held at the snapshot, and the
/// voting power the library's bundle planning gives it.
fn weight_json(held: &crate::vote_cast::SnapshotNotes, network: &crate::net::Network) -> Value {
    let total: u64 = held.notes.iter().map(|n| n.note.value().inner()).sum();
    let (power, eligible) = match crate::vote_cast::voting_power(held, network) {
        Ok(p) => p,
        Err(e) => return json!({ "error": format!("{e:#}") }),
    };
    let mut v = json!({
        "notes": held.notes.len(),
        "amount": zec(total),
        "amount_zat": total,
        "voting_power": zec(power),
        "voting_power_zat": power,
        "ballots": power / BALLOT_DIVISOR,
        "eligible": eligible && held.seed_key.is_some(),
    });
    if held.seed_key.is_none() {
        v["reason"] = json!("this account was imported from a viewing key: voting needs its seed");
    } else if !eligible && total >= BALLOT_DIVISOR {
        v["reason"] = json!(
            "the notes held at the snapshot are too small: a ballot bundle holds at most 5 notes and needs 0.125 ZEC"
        );
    }
    v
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
    let http = http_client(state)?;
    let network = state.config.chain.network();
    let config = resolve_config(&http, &network, state.config.voting_config.as_deref())
        .await
        .map_err(|e| RpcError::new(code::MISC_ERROR, format!("{e:#}")))?;
    let rounds = fetch_rounds(&http, &config).await.map_err(|e| RpcError::new(code::MISC_ERROR, format!("{e:#}")))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);

    let servers: Vec<String> = config.vote_servers.iter().map(|s| s.url.clone()).collect();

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
        let mut voted = "unknown";
        let mut voted_here = false;
        let weight = match with_w(state, move |w| w.voting_notes(snapshot, None)).await {
            Ok(held) => {
                match crate::vote_cast::ballot_markers(&held, &network, &id) {
                    Ok(markers) => voted = voted_status(&http, &servers, &id, &markers).await,
                    Err(e) => tracing::warn!("poll {id}: whether this wallet voted is unknown: {e:#}"),
                }
                let weight = weight_json(&held, &network);
                if matches!(voted, "yes" | "partly") {
                    let (datadir, round) = (state.config.datadir.clone(), id.clone());
                    voted_here = tokio::task::spawn_blocking(move || own_ballot(&datadir, &held, &round).1)
                        .await
                        .unwrap_or(false);
                }
                weight
            }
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
            "voted": voted,
            "voted_here": voted_here,
        }));
    }
    Ok(json!({ "polls": polls, "ballot_zat": BALLOT_DIVISOR }))
}

// ---------------------------------------------------------------------------
// Casting votes.

/// What the jobs of the wallet in `datadir` start with.
fn job_prefix(datadir: &std::path::Path) -> String {
    format!("{}\n", datadir.display())
}

/// A vote run in progress or finished, by data directory, wallet and round.
#[derive(Clone)]
struct VoteJob {
    running: bool,
    started: u64,
    finished: Option<u64>,
    /// The last run report (or the failure).
    report: Value,
}

/// Edit a running vote job's report in place (progress from the drivers).
fn update_job(key: &str, edit: impl FnOnce(&mut Value)) {
    if let Ok(mut j) = jobs().lock()
        && let Some(job) = j.get_mut(key)
    {
        edit(&mut job.report);
    }
}

fn jobs() -> &'static std::sync::Mutex<std::collections::HashMap<String, VoteJob>> {
    static JOBS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, VoteJob>>> =
        std::sync::OnceLock::new();
    JOBS.get_or_init(Default::default)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn misc(e: impl std::fmt::Display) -> RpcError {
    RpcError::new(code::MISC_ERROR, e.to_string())
}

/// One open, authenticated round from the vote chain, by hex id.
struct OpenRound {
    id: String,
    title: String,
    snapshot: u32,
    ends: u64,
    ceremony_start: Option<u64>,
    nc_root: Vec<u8>,
    nullifier_imt_root: Vec<u8>,
    proposals: Vec<Proposal>,
}

/// A poll's proposal with its options' labels, in index order.
struct Proposal {
    id: u32,
    title: String,
    options: Vec<String>,
}

/// The choice for every proposal not named in a ballot.
const OTHERS: &str = "others";

fn open_round(config: &ResolvedVotingConfig, rounds: &[Value], round_id: &str) -> Result<OpenRound, RpcError> {
    let b64 = |r: &Value, k: &str| r.get(k).and_then(Value::as_str).and_then(|v| B64.decode(v).ok());
    let r = rounds.iter().find(|r| b64(r, "vote_round_id").map(hex::encode).as_deref() == Some(round_id)).ok_or_else(
        || {
            let m = "no such signed poll on the vote chain, or its vote servers do not describe it alike";
            RpcError::new(code::INVALID_PARAMETER, m)
        },
    )?;
    let ea_pk = b64(r, "ea_pk").unwrap_or_default();
    if !config.authenticated_rounds.iter().any(|a| a.round_id == round_id && a.ea_pk == ea_pk) {
        return Err(RpcError::new(code::INVALID_PARAMETER, "this poll is not signed by the voting config's keys"));
    }
    let ends = r.get("vote_end_time").and_then(Value::as_u64).unwrap_or(0);
    if r.get("status").and_then(Value::as_u64) != Some(ROUND_ACTIVE) || ends <= now_secs() {
        return Err(RpcError::new(code::INVALID_PARAMETER, "this poll is closed"));
    }
    let snapshot = r
        .get("snapshot_height")
        .and_then(Value::as_u64)
        .and_then(|h| u32::try_from(h).ok())
        .ok_or_else(|| misc("the poll has no snapshot height"))?;
    let proposals = r
        .get("proposals")
        .and_then(Value::as_array)
        .map(|ps| {
            ps.iter()
                .filter_map(|p| {
                    let id = u32::try_from(p.get("id")?.as_u64()?).ok()?;
                    let text = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or_default().to_string();
                    let mut options: Vec<(u64, String)> = p
                        .get("options")
                        .and_then(Value::as_array)
                        .map(|os| {
                            let index =
                                |i: usize, o: &Value| o.get("index").and_then(Value::as_u64).unwrap_or(i as u64);
                            os.iter().enumerate().map(|(i, o)| (index(i, o), text(o.get("label")))).collect()
                        })
                        .unwrap_or_default();
                    options.sort_by_key(|o| o.0);
                    // A label is only shown for the index it is cast as.
                    if options.iter().enumerate().any(|(i, o)| o.0 != i as u64) {
                        return None;
                    }
                    let options = options.into_iter().map(|o| o.1).collect();
                    Some(Proposal { id, title: text(p.get("title")), options })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if proposals.is_empty() {
        return Err(misc("the poll lists no proposals"));
    }
    if r.get("proposals").and_then(Value::as_array).map(Vec::len) != Some(proposals.len()) {
        return Err(misc("the poll has a proposal this version cannot read"));
    }
    Ok(OpenRound {
        id: round_id.to_string(),
        title: r.get("title").and_then(Value::as_str).unwrap_or_default().to_string(),
        snapshot,
        ends,
        ceremony_start: r.get("ceremony_phase_start").and_then(Value::as_u64),
        nc_root: b64(r, "nc_root").ok_or_else(|| misc("the poll has no commitment root"))?,
        nullifier_imt_root: b64(r, "nullifier_imt_root").ok_or_else(|| misc("the poll has no nullifier root"))?,
        proposals,
    })
}

/// The option of `p` that `text` names: its label, the start of it, or a
/// longer form of it, in any case ("reject - do not" also fits a plain
/// "Reject"). A text that fits several is refused: a vote is final.
fn option_named(p: &Proposal, text: &str) -> Result<u32, String> {
    let t = text.trim().to_lowercase();
    let labels: Vec<String> = p.options.iter().map(|o| o.trim().to_lowercase()).collect();
    let fit = |f: &dyn Fn(&str) -> bool| -> Vec<usize> {
        labels.iter().enumerate().filter(|(_, l)| !l.is_empty() && f(l)).map(|(i, _)| i).collect()
    };
    let mut found = fit(&|l| l == t);
    if found.is_empty() && !t.is_empty() {
        found = fit(&|l| l.starts_with(&t));
    }
    if found.is_empty() {
        // Whole words: "note" is not a longer "no".
        found = fit(&|l| t.strip_prefix(l).is_some_and(|rest| !rest.starts_with(char::is_alphanumeric)));
    }
    let all = || p.options.iter().enumerate().map(|(i, o)| format!("{i} = {o}")).collect::<Vec<_>>().join("; ");
    match found[..] {
        [i] => Ok(i as u32),
        [] => Err(format!("proposal {} has no option {text:?} ({})", p.id, all())),
        _ => Err(format!("{text:?} fits several options of proposal {} ({}): use the number", p.id, all())),
    }
}

/// `{"<proposal id>" | "others": <option index> | "<option>" | "skip", ...}`
/// as ballot intents, one for every proposal: the voting protocol casts
/// nothing before each has an answer.
fn parse_choices(v: &Value, proposals: &[Proposal]) -> Result<Vec<zcash_voting::prelude::BallotIntent>, RpcError> {
    use zcash_voting::prelude::{BallotIntent, Decision};
    let bad = |m: String| RpcError::new(code::INVALID_PARAMETER, m);
    let obj = v.as_object().ok_or_else(|| bad("choices must be an object of proposal id to option".into()))?;
    for k in obj.keys().filter(|k| *k != OTHERS) {
        let id: u32 = k.parse().map_err(|_| bad(format!("proposal id {k:?} is not a number")))?;
        if id.to_string() != *k || !proposals.iter().any(|p| p.id == id) {
            return Err(bad(format!("no proposal {k}")));
        }
    }
    let (mut out, mut missing) = (Vec::with_capacity(proposals.len()), vec![]);
    for p in proposals {
        let (id, options) = (p.id, p.options.len());
        let Some(c) = obj.get(&id.to_string()).or_else(|| obj.get(OTHERS)) else {
            missing.push(id.to_string());
            continue;
        };
        let decision = match c {
            Value::String(s) if s.trim().eq_ignore_ascii_case("skip") => Decision::Skipped,
            Value::String(s) => Decision::Choice(option_named(p, s).map_err(bad)?),
            c => {
                let i = c.as_u64().and_then(|i| u32::try_from(i).ok()).ok_or_else(|| {
                    bad(format!("proposal {id}: the choice must be an option index, an option's text or \"skip\""))
                })?;
                if i as usize >= options {
                    return Err(bad(format!(
                        "proposal {id} has {options} options (0 to {})",
                        options.saturating_sub(1)
                    )));
                }
                Decision::Choice(i)
            }
        };
        out.push(BallotIntent { proposal_id: id, decision });
    }
    if !missing.is_empty() {
        return Err(bad(format!(
            "nothing is cast until every proposal has an answer; missing: {}. Give each an option or \"skip\", or add \
             \"{OTHERS}\" for all of them",
            missing.join(", ")
        )));
    }
    Ok(out)
}

/// The ballot as it will be cast, in words.
fn ballot_json(intents: &[zcash_voting::prelude::BallotIntent], proposals: &[Proposal]) -> Value {
    use zcash_voting::prelude::Decision;
    let vote = |id: u32, d: &Decision| {
        let p = proposals.iter().find(|p| p.id == id);
        match d {
            Decision::Choice(i) => p.and_then(|p| p.options.get(*i as usize)).cloned().unwrap_or_else(|| i.to_string()),
            _ => "(skipped)".to_string(),
        }
    };
    let title = |id: u32| proposals.iter().find(|p| p.id == id).map(|p| p.title.clone());
    let row = |i: &zcash_voting::prelude::BallotIntent| {
        // As `zipherd_vote` takes it: what was shown is what can be cast.
        let choice = match i.decision {
            Decision::Choice(n) => json!(n),
            _ => json!("skip"),
        };
        json!({
            "id": i.proposal_id,
            "title": title(i.proposal_id),
            "vote": vote(i.proposal_id, &i.decision),
            "choice": choice,
            "skipped": !matches!(i.decision, Decision::Choice(_)),
        })
    };
    json!(intents.iter().map(row).collect::<Vec<_>>())
}

/// What to tell the voter when the vote chain refuses the wallet's notes as
/// used: they voted in this poll before, and a vote is final.
fn already_voted(report: &Value) -> bool {
    let text = format!("{} {}", report["chain_outcomes"], report["failures"]).to_lowercase();
    text.contains("nullifier already spent") || text.contains("nullifieralreadyspent")
}

/// Why a ballot did not make it, in words; the details stay in the report.
fn why_stopped(report: &Value, closed: bool) -> String {
    let failure = report["failures"].as_array().into_iter().flatten().find_map(|f| f["message"].as_str());
    let refused = report["chain_outcomes"].to_string().contains("Rejected");
    match (closed, refused, failure) {
        (true, ..) => "the poll closed before the whole ballot was on the vote chain".into(),
        (_, _, Some(m)) => format!("{m}; the same ballot again resumes it"),
        (_, true, _) => "the vote chain refused it (chain_outcomes in zipherd_votestatus says which vote)".into(),
        _ => "it stopped before every vote was on the vote chain; the same ballot again resumes it".into(),
    }
}

/// The round's resting state, by name, with the shares still owed instead
/// of every share key (64 per bundle for a four-proposal poll).
fn quiescence_json(q: &impl std::fmt::Debug) -> Value {
    let text = format!("{q:?}");
    let name: String = text.chars().take_while(|c| c.is_alphanumeric()).collect();
    let shares = text.matches("ShareKey {").count();
    if shares == 0 { json!(name) } else { json!({ "state": name, "shares": shares }) }
}

fn report_json(report: &zcash_voting::prelude::RoundRunReport) -> Value {
    json!({
        "quiescence": quiescence_json(&report.quiescence),
        "tally": format!("{:?}", report.tally),
        "failures": report
            .failures
            .iter()
            .map(|f| {
                // The failure's plan and signed delegation are internal state
                // (the delegation alone is ~50 KB of proof): report what failed.
                json!({
                    "step": format!("{:?}", f.step),
                    "bundle": f.bundle_index,
                    "kind": format!("{:?}", f.failure.kind),
                    "message": f.failure.message,
                    "chain_state": f.failure.strongest_chain_state.as_ref().map(|c| format!("{c:?}")),
                })
            })
            .collect::<Vec<_>>(),
        "skipped_bundles": report.skipped_bundles,
        "chain_outcomes": report.chain_outcomes.iter().map(|(s, o)| format!("{s:?}: {o:?}")).collect::<Vec<_>>(),
        "delegations_signed": report.delegations.len(),
    })
}

/// `zipherd_vote "round_id" {"<proposal id>" | "others": <option> | "skip", ...} ( dry_run )`:
/// cast this wallet's votes in an open coinholder poll, or (`dry_run`) only
/// check the ballot and show it in words.
///
/// Checks the poll and the choices, gathers the wallet's Ironwood notes held
/// at the snapshot with their witnesses, then delegates them to a voting
/// hotkey for the poll and casts the votes in the background (proofs take
/// minutes). `zipherd_votestatus` follows it. Calling again with the same
/// ballot resumes: a proposal already voted keeps its vote. Needs the unlocked
/// wallet (the delegation is signed with the seed).
pub async fn zipherd_vote(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    use zcash_voting::prelude::*;
    let usage = || {
        RpcError::new(
            code::INVALID_PARAMETER,
            "usage: zipherd_vote \"round_id\" {\"proposal\": option, ...} ( dry_run )",
        )
    };
    let (Some(round_id), Some(choices), None) = (params.first().and_then(Value::as_str), params.get(1), params.get(3))
    else {
        return Err(usage());
    };
    let dry_run = match params.get(2) {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or_else(usage)?,
    };
    let round_id = round_id.to_ascii_lowercase();
    let network = state.config.chain.network();
    let vnet =
        crate::vote_cast::voting_network(&network).ok_or_else(|| misc("coinholder voting has no regtest service"))?;
    let locked =
        || RpcError::new(code::UNLOCK_NEEDED, "Error: Please enter the wallet passphrase with walletpassphrase first.");
    if !dry_run && state.keystore.seed().await.is_none() {
        return Err(locked());
    }

    let http = http_client(state)?;
    let config = resolve_config(&http, &network, state.config.voting_config.as_deref())
        .await
        .map_err(|e| misc(format!("{e:#}")))?;
    let rounds = fetch_rounds(&http, &config).await.map_err(|e| misc(format!("{e:#}")))?;
    let round = open_round(&config, &rounds, &round_id)?;
    let intents = parse_choices(choices, &round.proposals)?;

    // The snapshot tree: its size and the node's tree state (the delegation's anchor).
    let node = match crate::chain::Backend::from_config(&state.config).map_err(RpcError::from)? {
        crate::chain::Backend::Node(c) => c,
        _ => return Err(misc("coinholder voting needs a node backend")),
    };
    let (_, _, ironwood_size) = node.tree_sizes(round.snapshot).await.map_err(RpcError::from)?;
    let tree_state = node.tree_state(round.snapshot).await.map_err(RpcError::from)?;
    let snapshot = round.snapshot;
    let held = with_w(state, move |w| w.voting_notes(snapshot, Some(u64::from(ironwood_size)))).await?;
    let Some((seed_fingerprint, account_index)) = held.seed_key else {
        return Err(misc("this account was imported from a viewing key: voting needs its seed"));
    };
    if held.root.as_slice() != round.nc_root.as_slice() {
        return Err(misc("this wallet's Ironwood tree at the snapshot does not match the poll's commitment root"));
    }
    let summary = weight_json(&held, &network);
    if summary["eligible"] != json!(true) {
        let why = summary.get("reason").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| {
            format!(
                "this wallet's voting power at the snapshot is {}, below the {} minimum",
                summary["voting_power"].as_str().unwrap_or("0"),
                zec(BALLOT_DIVISOR).as_str().unwrap_or_default()
            )
        });
        return Err(misc(why));
    }

    // Voted from another app: say so before any proof. A ballot this wallet
    // started is left to the voting library, which resumes it.
    let vote_servers: Vec<String> = config.vote_servers.iter().map(|s| s.url.clone()).collect();
    let markers = crate::vote_cast::ballot_markers(&held, &network, &round_id).map_err(|e| misc(format!("{e:#}")))?;
    let voted = voted_status(&http, &vote_servers, &round_id, &markers).await;
    let (datadir, id) = (state.config.datadir.clone(), round_id.clone());
    let (held, started_here) = tokio::task::spawn_blocking(move || {
        let started = own_ballot(&datadir, &held, &id).0;
        (held, started)
    })
    .await
    .map_err(|e| misc(format!("vote setup panicked: {e}")))?;
    if voted == "yes" && !started_here {
        return Err(misc(ALREADY_VOTED));
    }

    let ballot = ballot_json(&intents, &round.proposals);
    if dry_run {
        return Ok(json!({
            "round_id": round_id, "title": round.title, "ends": round.ends, "status": "dry_run",
            "ballot": ballot, "weight": summary, "voted": voted,
        }));
    }
    // Only now: a wallet locked while the servers were asked (a caller that
    // gave up locks it again) casts nothing.
    let seed = state.keystore.seed().await.ok_or_else(locked)?;

    let voter = format!("{}:{round_id}", crate::vote_cast::wallet_id(&seed_fingerprint, account_index));
    let key = format!("{}{voter}", job_prefix(&state.config.datadir));
    let running = |(k, j): (&String, &VoteJob)| j.running && k.ends_with(&voter);
    if jobs().lock().map_err(|_| misc("vote jobs poisoned"))?.iter().any(running) {
        return Err(misc("a vote for this poll is already running (see zipherd_votestatus)"));
    }

    // Everything up to the round binding is synchronous SQLite and hashing.
    let datadir = state.config.datadir.clone();
    let round_params = config
        .trusted_voting_round_params(
            round.id.clone(),
            u64::from(round.snapshot),
            round.nc_root.clone(),
            round.nullifier_imt_root.clone(),
        )
        .map_err(misc)?;
    let prepared = {
        let round_id = round_id.clone();
        let title = round.title.clone();
        let seed = secrecy::SecretVec::new(secrecy::ExposeSecret::expose_secret(&seed).clone());
        tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let path = datadir.join("voting.sqlite");
            let wallet_id = crate::vote_cast::wallet_id(&seed_fingerprint, account_index);
            let db = Arc::new(
                VotingDb::open(path.to_str().ok_or_else(|| anyhow::anyhow!("datadir is not UTF-8"))?)?
                    .scoped(&wallet_id)?,
            );
            let (hotkey, secret) = crate::vote_cast::hotkey(&seed, vnet, &round_id)?;
            let lwd = zcash_voting::delegate::DelegationLwdInputs::from_anchor_tree_state(
                vnet,
                round_params,
                &title,
                &tree_state,
            )?;
            zcash_voting::delegate::ensure_round_context(&db, vnet, &lwd.round_params, &lwd.resolved_round_name, None)?;
            let (notes, witnesses) = crate::vote_cast::note_infos(&held, &network)?;
            let ufvk = zcash_keys::keys::UnifiedFullViewingKey::decode(&network, &held.ufvk)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let orchard_fvk = ufvk.orchard().ok_or_else(|| anyhow::anyhow!("the account has no Orchard key"))?;
            let keys = DelegationKeys::with_voting_hotkey(
                orchard_fvk.to_bytes().to_vec(),
                &hotkey,
                seed_fingerprint,
                account_index,
                lwd.resolved_round_name.clone(),
            )?;
            let inputs = Arc::new(crate::vote_cast::RoundInputs {
                round_id: round_id.clone(),
                network: vnet,
                round_params: lwd.round_params,
                round_name: lwd.resolved_round_name,
                notes,
                keys,
                branch: lwd.branch_id_provider,
                anchor_tree_state: lwd.anchor_tree_state_bytes,
                policy: BundlePolicy::default(),
            });
            let bundles = crate::vote_cast::store_witnesses(&db, &inputs, &witnesses)?;
            let driver = crate::vote_cast::LeanDelegation {
                db: Arc::clone(&db),
                wallet_id,
                target: hotkey.delegation_target(),
                round: inputs,
            };
            Ok((db, driver, secret, bundles))
        })
        .await
        .map_err(|e| misc(format!("vote setup panicked: {e}")))?
        .map_err(|e| misc(format!("{e:#}")))?
    };
    let (db, driver, secret, bundles) = prepared;

    let servers: Vec<String> = config.vote_servers.iter().map(|s| s.url.clone()).collect();
    let pir_urls: Vec<String> = config.pir_endpoints.iter().map(|s| s.url.clone()).collect();
    let transport = Arc::new(voting_transport(state).map_err(|e| misc(format!("{e:#}")))?);
    let helper_transport = Arc::clone(&transport);
    let helper = move || {
        HelperClient::new(
            Arc::clone(&helper_transport) as Arc<dyn HelperTransport>,
            HelperHealth::new(HELPER_FAILURE_THRESHOLD, HELPER_COOLDOWN_SECONDS),
        )
    };
    // Chain submission and vote-tree sync go over the same transport as
    // the helper and PIR, so a `voting_ca_file` covers every request.
    let executor = RoundExecutor::with_transport(
        Arc::clone(&db),
        Arc::clone(&transport),
        ChainSubmissionClientConfig::for_network(vnet, servers.clone()),
        helper(),
    )
    .map_err(|e| misc(format!("{e:?}")))?
    .with_tree_transport(transport.clone())
    .with_binding(RoundBinding {
        round_id: round_id.clone(),
        network: vnet,
        proposals: round
            .proposals
            .iter()
            .map(|p| ProposalRosterEntry { proposal_id: p.id, num_options: p.options.len() as u32 })
            .collect(),
        hotkey_secret: Some(secret),
    })
    .map_err(misc)?;
    executor.set_ballot_intents(&intents).map_err(misc)?;
    let pir = Arc::new(PirFleet::new(&pir_urls, config.pir_layout, transport.clone()).map_err(misc)?);
    let signer: Arc<dyn SpendAuthSigner> = Arc::new(crate::vote_cast::SeedSigner { seed, network });
    let seed_held = Arc::downgrade(&signer);
    let driver: Arc<dyn DelegationDriver> = Arc::new(driver);

    jobs().lock().map_err(|_| misc("vote jobs poisoned"))?.insert(
        key.clone(),
        VoteJob { running: true, started: now_secs(), finished: None, report: json!({ "stage": "delegating" }) },
    );
    let (ends, ceremony_start) = (round.ends, round.ceremony_start);
    let helper_urls = servers.clone();
    let reply =
        json!({ "round_id": round_id, "status": "started", "bundles": bundles, "ballot": ballot, "weight": summary });
    tokio::spawn(async move {
        let host = RoundHostSourceBridge::new(move || RoundHostContext {
            configured_helper_urls: servers.clone(),
            now_seconds: now_secs(),
            ceremony_start_seconds: ceremony_start,
            vote_end_time_seconds: Some(ends),
            vote_tree_node_urls: servers.clone(),
            delegation: Some(DelegationStepInputs {
                driver: Arc::clone(&driver),
                signer: DelegationSigner::Software(Arc::clone(&signer)),
                pir: Arc::clone(&pir),
            }),
            chain_policy: ChainAdvancePolicy::default(),
            max_proof_concurrency: 1,
        });
        let control = ChainSubmissionControl::new(now_secs());
        // Live progress: the step being worked on, so a caller polling
        // zipherd_votestatus sees delegation, each vote, and shares move.
        let step_key = key.clone();
        let steps = RoundDriveReporterBridge::new(move |event| {
            if let RoundDriveEvent::StepSelected { step } = event {
                update_job(&step_key, |r| r["stage"] = json!(format!("{step:?}")));
            }
        });
        let report = RoundDriver::new(&executor).run(&host, &control, &steps).await;
        // Nothing is signed from here on, for days: let go of the seed.
        drop(host);
        drop(executor);
        if seed_held.strong_count() > 0 {
            tracing::warn!("the vote run still holds the seed after casting");
        }
        let mut summary = report_json(&report);
        // Once the delegation and every vote are on chain the ballot is cast:
        // what remains is the helpers revealing shares at staggered times (for
        // privacy), which the caller does not need to wait for.
        let shares = match &report.quiescence {
            RoundQuiescence::BackgroundShareWorkOnly { shares } => Some(shares.len()),
            RoundQuiescence::NoWorkLeft => Some(0),
            _ => None,
        };
        let voted = shares.is_some() && report.failures.is_empty();
        let started = jobs().lock().ok().and_then(|j| j.get(&key).map(|v| v.started)).unwrap_or_else(now_secs);
        summary["voted"] = json!(voted);
        if voted {
            summary["stage"] = json!(if shares == Some(0) { "done" } else { "tracking_shares" });
            summary["cast_secs"] = json!(now_secs().saturating_sub(started));
            summary["shares_total"] = json!(shares);
            summary["shares_confirmed"] = json!(0);
        } else {
            summary["stage"] = json!("stopped");
            if already_voted(&summary) {
                summary["already_voted"] = json!(true);
                summary["message"] = json!(ALREADY_VOTED);
            } else {
                summary["message"] = json!(why_stopped(&summary, ends <= now_secs()));
            }
        }
        tracing::info!(
            "zipherd_vote {}: voted {voted} in {}s, {}",
            key.rsplit(':').next().unwrap_or_default(),
            now_secs().saturating_sub(started),
            summary["quiescence"]
        );
        if let Ok(mut j) = jobs().lock() {
            j.insert(key.clone(), VoteJob { running: true, started, finished: None, report: summary.clone() });
        }
        // Helper shares are confirmed (and resent if lost) until the poll ends.
        if matches!(report.quiescence, RoundQuiescence::BackgroundShareWorkOnly { .. }) {
            let client = helper();
            let shares_host = ShareTrackingHostSourceBridge::new(move || ShareTrackingHostContext {
                configured_helper_urls: helper_urls.clone(),
                now_seconds: now_secs(),
                vote_end_time_seconds: Some(ends),
            });
            let share_key = key.clone();
            let progress = ShareTrackingReporterBridge::new(move |event| {
                if let ShareTrackingEvent::PassFinished { report, .. } = event {
                    let (confirmed, resent) = (report.confirmed.len(), report.resubmitted.len());
                    update_job(&share_key, |r| {
                        r["shares_confirmed"] = json!(r["shares_confirmed"].as_u64().unwrap_or(0) + confirmed as u64);
                        if resent > 0 {
                            r["shares_resent"] = json!(r["shares_resent"].as_u64().unwrap_or(0) + resent as u64);
                        }
                    });
                }
            });
            let tracked =
                ShareTrackingDriver::new(&db, &client, &round_id).run(&shares_host, &control, &progress).await;
            summary = jobs().lock().ok().and_then(|j| j.get(&key).map(|v| v.report.clone())).unwrap_or(summary);
            summary["shares"] = json!(format!("{:?}", tracked.quiescence));
            if voted {
                summary["stage"] = json!("done");
            }
        }
        if let Ok(mut j) = jobs().lock() {
            j.insert(key, VoteJob { running: false, started, finished: Some(now_secs()), report: summary });
        }
    });
    Ok(reply)
}

/// `zipherd_votestatus ( "round_id" )`: the vote runs this process started,
/// for one poll or all.
pub async fn zipherd_votestatus(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let round = match params {
        [] => None,
        [Value::String(r)] => Some(r.to_ascii_lowercase()),
        _ => return Err(RpcError::new(code::INVALID_PARAMETER, "usage: zipherd_votestatus ( \"round_id\" )")),
    };
    let jobs = jobs().lock().map_err(|_| misc("vote jobs poisoned"))?;
    let own = job_prefix(&state.config.datadir);
    let out: Vec<Value> = jobs
        .iter()
        .filter(|(k, _)| k.starts_with(&own))
        .filter(|(k, _)| round.as_deref().is_none_or(|r| k.ends_with(&format!(":{r}"))))
        .map(|(k, j)| {
            json!({
                "round_id": k.rsplit(':').next(),
                "running": j.running,
                "started": j.started,
                "finished": j.finished,
                "report": j.report,
            })
        })
        .collect();
    Ok(json!(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poll() -> Vec<Proposal> {
        let p = |id, options: &[&str]| Proposal {
            id,
            title: format!("Proposal {id}"),
            options: options.iter().map(|o| o.to_string()).collect(),
        };
        let four = ["Accept", "Reject - Do Not Support", "Reject - Would Reconsider", "Abstain"];
        vec![p(1, &four), p(2, &four), p(3, &["Accept", "Reject"])]
    }

    fn votes(v: Value) -> Result<Vec<String>, String> {
        let polls = poll();
        let intents = parse_choices(&v, &polls).map_err(|e| e.message)?;
        let b = ballot_json(&intents, &polls);
        Ok(b.as_array().unwrap().iter().map(|r| r["vote"].as_str().unwrap().to_string()).collect())
    }

    #[test]
    fn a_ballot_takes_numbers_words_and_others() {
        let no = "Reject - Do Not Support";
        assert_eq!(votes(json!({"1": 0, "others": 1})).unwrap(), ["Accept", no, "Reject"]);
        assert_eq!(votes(json!({"1": "accept", "others": "reject - do not"})).unwrap(), ["Accept", no, "Reject"]);
        assert_eq!(
            votes(json!({"1": "ABSTAIN", "2": "skip", "3": "reject"})).unwrap(),
            ["Abstain", "(skipped)", "Reject"]
        );
    }

    #[test]
    fn an_unclear_or_incomplete_ballot_is_refused() {
        assert!(votes(json!({"1": 0})).unwrap_err().contains("missing: 2, 3"));
        assert!(votes(json!({})).unwrap_err().contains("missing: 1, 2, 3"));
        assert!(votes(json!({"others": "reject"})).unwrap_err().contains("fits several"));
        assert!(votes(json!({"others": "maybe"})).unwrap_err().contains("no option"));
        assert!(votes(json!({"others": 3})).unwrap_err().contains("proposal 3 has 2 options"));
        assert!(votes(json!({"9": 0, "others": 0})).unwrap_err().contains("no proposal 9"));
        assert!(votes(json!({"01": 0, "others": 1})).unwrap_err().contains("no proposal 01"));
        assert!(votes(json!({"others": ""})).is_err());
    }

    #[test]
    fn coins_that_voted_before_are_said_to_have() {
        let r = |m: &str| json!({ "chain_outcomes": [m], "failures": [] });
        assert!(already_voted(&r(
            "Rejected(.. \"vote chain rejected transaction with code 1: nullifier already spent: 71\")"
        )));
        assert!(!already_voted(&r("Rejected(.. \"round is closed\")")));
        assert!(why_stopped(&r("Rejected(..)"), true).starts_with("the poll closed"));
        assert!(why_stopped(&r("Rejected(..)"), false).contains("refused"));
        let failed = json!({ "chain_outcomes": [], "failures": [{ "message": "no PIR server answered" }] });
        assert!(why_stopped(&failed, false).starts_with("no PIR server answered;"));
        assert!(why_stopped(&json!({ "chain_outcomes": [], "failures": [] }), false).contains("stopped before"));
    }

    /// A vote server whose chain holds `used`; a `broken` one answers for
    /// another key.
    async fn vote_server(used: Vec<Vec<u8>>, broken: bool) -> String {
        use axum::extract::Query;
        let answer = move |Query(q): Query<std::collections::HashMap<String, String>>| {
            let held = used.iter().any(|k| B64.encode(k) == q["data"]);
            let key = if broken { "AQA=".to_string() } else { q["data"].clone() };
            let value = if held { json!("AQ==") } else { Value::Null };
            async move { axum::Json(json!({ "code": 0, "key": key, "value": value, "height": "9" })) }
        };
        let app = axum::Router::new().route("/cosmos/base/tendermint/v1beta1/abci_query", axum::routing::get(answer));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        url
    }

    #[tokio::test]
    async fn a_vote_from_another_app_is_seen_on_the_chain() {
        let round = "ab".repeat(32);
        // 0xfb.. encodes to '+' and '/', which must survive the query string.
        let (a, b) = (vec![0xfbu8; 32], vec![2u8; 32]);
        let used = vec![marker_key(&round, &a).unwrap()];
        assert_eq!(used[0].len(), 66);
        assert!(marker_key("abcd", &a).is_none());
        let good = [vote_server(used.clone(), false).await, vote_server(used.clone(), false).await];
        let empty = vote_server(vec![], false).await;
        let broken = vote_server(used, true).await;
        let dead = "http://127.0.0.1:1".to_string();
        let http = &reqwest::Client::new();
        let (a, b) = (&[a.clone()][..], &[a, b][..]);
        assert_eq!(voted_status(http, &good, &round, a).await, "yes");
        assert_eq!(voted_status(http, &good, &round, &b[1..]).await, "no");
        assert_eq!(voted_status(http, &good, &round, b).await, "partly");
        assert_eq!(voted_status(http, &good, &"cd".repeat(32), a).await, "no", "another poll");
        assert_eq!(voted_status(http, &good, &round, &[]).await, "no", "nothing to vote with");
        // "Used" needs a second server when there is one.
        assert_eq!(voted_status(http, &good[..1], &round, a).await, "yes");
        assert_eq!(voted_status(http, &[good[0].clone(), empty], &round, a).await, "unknown");
        // A server without a usable answer is passed over.
        let mixed = [dead.clone(), broken.clone(), good[0].clone(), good[1].clone()];
        assert_eq!(voted_status(http, &mixed, &round, a).await, "yes");
        assert_eq!(voted_status(http, &[dead, broken], &round, a).await, "unknown");
    }

    #[test]
    fn a_word_that_only_starts_like_an_option_is_not_it() {
        let p = Proposal { id: 1, title: "P".into(), options: vec!["Yes".into(), "No".into()] };
        assert_eq!(option_named(&p, "no - too early"), Ok(1));
        for bad in ["not yes", "nope", "yesterday"] {
            assert!(option_named(&p, bad).is_err(), "{bad}");
        }
        assert_eq!(votes(json!({ "others": " Skip " })).unwrap(), votes(json!({ "others": "skip" })).unwrap());
    }

    #[test]
    fn a_poll_counts_as_two_servers_describe_it() {
        let round = |options: [&str; 2], status: u64| json!({ "vote_round_id": "cg==", "status": status, "proposals": [{ "id": 1, "options": options }] });
        let (real, swapped) = (round(["Accept", "Reject"], 1), round(["Reject", "Accept"], 1));
        let answers = [vec![swapped.clone()], vec![real.clone()], vec![real.clone()]];
        assert_eq!(agreed_rounds(&answers[..2], 2), (vec![], true), "one against one: ask on");
        assert_eq!(agreed_rounds(&answers, 2).0, std::slice::from_ref(&real));
        assert_eq!(agreed_rounds(&answers[1..], 2), (vec![real.clone()], false));
        assert_eq!(agreed_rounds(&answers[1..2], 1), (vec![real.clone()], false), "a single server set up");
        assert_eq!(agreed_rounds(&[vec![real.clone()], vec![round(["Accept", "Reject"], 2)]], 2).0, [] as [Value; 0]);
        let twice = [vec![swapped.clone(), swapped], vec![real]];
        assert_eq!(agreed_rounds(&twice, 2).0, [] as [Value; 0], "one server saying it twice");
    }

    #[tokio::test]
    async fn a_failing_or_wrong_server_is_outvoted_by_the_next() {
        let server = async |answer: Value| {
            let app = axum::Router::new()
                .route("/shielded-vote/v1/rounds", axum::routing::get(move || async move { axum::Json(answer) }));
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", l.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
            ("server".to_string(), url)
        };
        let round = |id: &str, a: &str| json!({ "vote_round_id": id, "ea_pk": "a2V5", "proposals": [a] });
        let real = round("cg==", "Accept");
        let good = server(json!({ "rounds": [real, round("dW5zaWduZWQ=", "x")] })).await;
        let wrong = server(json!({ "rounds": [round("cg==", "Reject")] })).await;
        let empty = server(json!({})).await;
        let dead = ("dead".to_string(), "http://127.0.0.1:1".to_string());
        let http = client(None, None).unwrap();
        let signed: Arc<[_]> = vec![("cg==".to_string(), "a2V5".to_string())].into();
        let ask = async |servers: &[&(String, String)]| {
            let servers: Vec<_> = servers.iter().map(|s| (*s).clone()).collect();
            signed_rounds(&http, &servers, Arc::clone(&signed)).await.map_err(|e| e.to_string())
        };
        let real = vec![real];
        assert_eq!(ask(&[&good, &good]).await, Ok(real.clone()), "without the round nobody signed");
        assert_eq!(ask(&[&good]).await, Ok(real.clone()));
        assert_eq!(ask(&[&wrong, &good, &dead, &empty, &good]).await, Ok(real));
        assert_eq!(ask(&[&wrong, &good]).await, Ok(vec![]));
        assert!(ask(&[&good, &dead, &empty]).await.unwrap_err().starts_with("1 of the 2 vote servers"));
        assert!(ask(&[]).await.is_err());
    }

    #[tokio::test]
    async fn an_endless_or_redirecting_answer_is_refused() {
        use axum::{Router, body::Body, response::Redirect, routing::get};
        let chunk = || Ok::<_, std::io::Error>(vec![b' '; 1 << 20]);
        let app = Router::new()
            .route("/endless", get(move || async move { Body::from_stream(futures_util::stream::repeat_with(chunk)) }))
            .route("/away", get(|| async { Redirect::temporary("/small") }))
            .route("/small", get(|| async { "ok" }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let http = client(None, None).unwrap();
        assert_eq!(fetch(&http, &format!("{at}/small")).await.unwrap(), b"ok");
        assert!(fetch_up_to(&http, &format!("{at}/endless"), 3 << 20).await.unwrap_err().contains("larger than"));
        assert!(fetch(&http, &format!("{at}/away")).await.is_err());
    }

    /// A server that takes the connection and never answers delays the check,
    /// it does not decide it.
    #[tokio::test]
    async fn a_silent_or_lagging_server_does_not_hide_a_vote() {
        let (marker, round) = (vec![1u8; 32], "ab".repeat(32));
        let used = vec![marker_key(&round, &marker).unwrap()];
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mute = format!("http://{}", silent.local_addr().unwrap());
        let (a, b, behind) =
            (vote_server(used.clone(), false).await, vote_server(used, false).await, vote_server(vec![], false).await);
        let http = reqwest::Client::new();
        let status = async |servers: &[&String]| {
            let servers: Vec<String> = servers.iter().map(|s| s.to_string()).collect();
            voted_status(&http, &servers, &round, std::slice::from_ref(&marker)).await
        };
        assert_eq!(status(&[&behind, &a, &b]).await, "yes");
        assert_eq!(status(&[&behind, &a]).await, "unknown");
        assert_eq!(status(&[&mute, &a, &b]).await, "yes");
    }

    #[test]
    fn a_wallet_sees_its_own_votes_only() {
        let (a, b) = (job_prefix(std::path::Path::new("/d")), job_prefix(std::path::Path::new("/d/wallets/hot")));
        assert!(!format!("{b}zipherd:x:0:r").starts_with(&a) && !format!("{a}zipherd:x:0:r").starts_with(&b));
    }

    /// Against the live voting services (run with `--ignored`): the pinned
    /// static config resolves, every open round is signed by its trusted
    /// keys, and each one parses into what `zipherd_vote` needs.
    #[tokio::test]
    #[ignore = "needs network access to the live voting services"]
    async fn live_voting_services_resolve_and_open_rounds_parse() {
        let http = client(None, None).unwrap();
        for network in [crate::net::Network::MainNetwork, crate::net::Network::TestNetwork] {
            let config = resolve_config(&http, &network, None).await.unwrap();
            assert!(!config.vote_servers.is_empty() && !config.pir_endpoints.is_empty());
            let rounds = fetch_rounds(&http, &config).await.unwrap();
            let open: Vec<String> = rounds
                .iter()
                .filter(|r| {
                    r.get("status").and_then(Value::as_u64) == Some(ROUND_ACTIVE)
                        && r.get("vote_end_time").and_then(Value::as_u64).unwrap_or(0) > now_secs()
                })
                .filter_map(|r| r.get("vote_round_id")?.as_str().and_then(|v| B64.decode(v).ok()).map(hex::encode))
                .collect();
            for id in &open {
                let round =
                    open_round(&config, &rounds, id).unwrap_or_else(|e| panic!("{network:?} {id}: {}", e.message));
                assert!(round.snapshot > 0 && !round.proposals.is_empty(), "{id}");
                assert_eq!((round.nc_root.len(), round.nullifier_imt_root.len()), (32, 32), "{id}");
                assert!(round.proposals.iter().all(|p| (2..=16).contains(&p.options.len())), "{id}");
            }
            eprintln!(
                "{network:?}: {} authenticated rounds, {} open and parsed, {} vote servers, {} PIR endpoints",
                config.authenticated_rounds.len(),
                open.len(),
                config.vote_servers.len(),
                config.pir_endpoints.len()
            );
        }
    }

    /// Through a real SOCKS5 proxy (`ZIPHERD_TEST_PROXY=127.0.0.1:9050`, run
    /// with `--ignored`): the config fetch and the voting library's own
    /// transport (helpers, vote chain, PIR) reach the Mainnet services.
    #[tokio::test]
    #[ignore = "needs a SOCKS5 proxy in ZIPHERD_TEST_PROXY and network access"]
    async fn live_voting_through_a_proxy() {
        use zcash_voting::HelperTransport as _;
        let proxy = crate::proxy::parse(&std::env::var("ZIPHERD_TEST_PROXY").expect("ZIPHERD_TEST_PROXY")).unwrap();
        let http = client(None, Some(&proxy)).unwrap();
        let network = crate::net::Network::MainNetwork;
        let config = resolve_config(&http, &network, None).await.unwrap();
        assert!(!fetch_rounds(&http, &config).await.unwrap().is_empty());
        let transport = build_voting_transport(None, Some(&proxy)).unwrap();
        let mut reached = 0;
        for server in config.vote_servers.iter().take(3) {
            let server = &server.url;
            match transport.get(server, Duration::from_secs(60)).await {
                Ok(r) => {
                    eprintln!("vote server {server}: HTTP {}", r.status());
                    reached += 1;
                }
                Err(e) => eprintln!("vote server {server}: {e:?}"),
            }
        }
        let transport = Arc::new(transport);
        let mut handshakes = 0;
        for pir in &config.pir_endpoints {
            // The PIR handshake: the server's parameters, checked against the
            // config's layout.
            match zcash_voting::pir::connect_pir(config.pir_layout, &pir.url, transport.clone()).await {
                Ok(_) => {
                    eprintln!("PIR {}: handshake ok", pir.url);
                    handshakes += 1;
                }
                Err(e) => eprintln!("PIR {}: {e:?}", pir.url),
            }
        }
        assert!(reached > 0 && handshakes > 0, "voting services not reached through the proxy");
    }
}
