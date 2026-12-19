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

fn http_client(state: &Arc<AppState>) -> Result<reqwest::Client, RpcError> {
    let build = || -> anyhow::Result<reqwest::Client> {
        let mut b = crate::proxy::http_builder(state.config.proxy.as_deref())?;
        if let Some(ca) = &state.config.voting_ca {
            for cert in crate::config::NodeCa::certificates(&ca.pem)? {
                b = b.add_root_certificate(cert);
            }
        }
        Ok(b.timeout(FETCH_TIMEOUT).user_agent(concat!("zipherd/", env!("CARGO_PKG_VERSION"))).build()?)
    };
    build().map_err(RpcError::from)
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
        let weight = match with_w(state, move |w| w.voting_notes(snapshot, None)).await {
            Ok(held) => weight_json(&held, &network),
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

// ---------------------------------------------------------------------------
// Casting votes.

/// A vote run in progress or finished, by wallet and round.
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
    /// (proposal id, option count)
    proposals: Vec<(u32, u32)>,
}

fn open_round(config: &ResolvedVotingConfig, rounds: &[Value], round_id: &str) -> Result<OpenRound, RpcError> {
    let b64 = |r: &Value, k: &str| r.get(k).and_then(Value::as_str).and_then(|v| B64.decode(v).ok());
    let r = rounds
        .iter()
        .find(|r| b64(r, "vote_round_id").map(hex::encode).as_deref() == Some(round_id))
        .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, "no such poll on the vote chain"))?;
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
                    let n = p.get("options").and_then(Value::as_array).map_or(0, Vec::len);
                    Some((id, u32::try_from(n).ok()?))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if proposals.is_empty() {
        return Err(misc("the poll lists no proposals"));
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

/// `{"<proposal id>": <option index> | "skip", ...}` as ballot intents.
fn parse_choices(v: &Value, proposals: &[(u32, u32)]) -> Result<Vec<zcash_voting::prelude::BallotIntent>, RpcError> {
    use zcash_voting::prelude::{BallotIntent, Decision};
    let bad = |m: String| RpcError::new(code::INVALID_PARAMETER, m);
    let obj = v.as_object().ok_or_else(|| bad("choices must be an object of proposal id to option index".into()))?;
    if obj.is_empty() {
        return Err(bad("choose at least one proposal".into()));
    }
    let mut out = Vec::with_capacity(obj.len());
    for (k, c) in obj {
        let id: u32 = k.parse().map_err(|_| bad(format!("proposal id {k:?} is not a number")))?;
        let options =
            proposals.iter().find(|p| p.0 == id).map(|p| p.1).ok_or_else(|| bad(format!("no proposal {id}")))?;
        let decision = match c {
            Value::String(s) if s == "skip" => Decision::Skipped,
            c => {
                let i = c
                    .as_u64()
                    .and_then(|i| u32::try_from(i).ok())
                    .ok_or_else(|| bad(format!("proposal {id}: the choice must be an option index or \"skip\"")))?;
                if i >= options {
                    return Err(bad(format!("proposal {id} has {options} options (0 to {})", options - 1)));
                }
                Decision::Choice(i)
            }
        };
        out.push(BallotIntent { proposal_id: id, decision });
    }
    Ok(out)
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

/// `zipherd_vote "round_id" {"<proposal id>": <option index> | "skip", ...}`:
/// cast this wallet's votes in an open coinholder poll.
///
/// Checks the poll and the choices, gathers the wallet's Ironwood notes held
/// at the snapshot with their witnesses, then delegates them to a voting
/// hotkey for the poll and casts the votes in the background (proofs take
/// minutes). `zipherd_votestatus` follows it. Calling again resumes or adds
/// choices: a proposal already voted keeps its vote. Needs the unlocked
/// wallet (the delegation is signed with the seed).
pub async fn zipherd_vote(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    use zcash_voting::prelude::*;
    let usage =
        || RpcError::new(code::INVALID_PARAMETER, "usage: zipherd_vote \"round_id\" {\"proposal\": option, ...}");
    let (Some(round_id), Some(choices), None) = (params.first().and_then(Value::as_str), params.get(1), params.get(2))
    else {
        return Err(usage());
    };
    let round_id = round_id.to_ascii_lowercase();
    let network = state.config.chain.network();
    let vnet =
        crate::vote_cast::voting_network(&network).ok_or_else(|| misc("coinholder voting has no regtest service"))?;
    let Some(seed) = state.keystore.seed().await else {
        return Err(RpcError::new(
            code::UNLOCK_NEEDED,
            "Error: Please enter the wallet passphrase with walletpassphrase first.",
        ));
    };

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

    let key = format!("{}:{round_id}", crate::vote_cast::wallet_id(&seed_fingerprint, account_index));
    if jobs().lock().map_err(|_| misc("vote jobs poisoned"))?.get(&key).is_some_and(|j| j.running) {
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
            .map(|&(proposal_id, num_options)| ProposalRosterEntry { proposal_id, num_options })
            .collect(),
        hotkey_secret: Some(secret),
    })
    .map_err(misc)?;
    executor.set_ballot_intents(&intents).map_err(misc)?;
    let pir = Arc::new(PirFleet::new(&pir_urls, config.pir_layout, transport.clone()).map_err(misc)?);
    let signer: Arc<dyn SpendAuthSigner> = Arc::new(crate::vote_cast::SeedSigner { seed, network });
    let driver: Arc<dyn DelegationDriver> = Arc::new(driver);

    jobs().lock().map_err(|_| misc("vote jobs poisoned"))?.insert(
        key.clone(),
        VoteJob { running: true, started: now_secs(), finished: None, report: json!({ "stage": "delegating" }) },
    );
    let (ends, ceremony_start) = (round.ends, round.ceremony_start);
    let helper_urls = servers.clone();
    let reply = json!({ "round_id": round_id, "status": "started", "bundles": bundles, "weight": summary });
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
        }
        tracing::info!(
            "zipherd_vote {}: voted {voted} in {}s, {}",
            &key,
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
pub async fn zipherd_votestatus(_state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let round = match params {
        [] => None,
        [Value::String(r)] => Some(r.to_ascii_lowercase()),
        _ => return Err(RpcError::new(code::INVALID_PARAMETER, "usage: zipherd_votestatus ( \"round_id\" )")),
    };
    let jobs = jobs().lock().map_err(|_| misc("vote jobs poisoned"))?;
    let out: Vec<Value> = jobs
        .iter()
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

    /// Against the live voting services (run with `--ignored`): the pinned
    /// static config resolves, every open round is signed by its trusted
    /// keys, and each one parses into what `zipherd_vote` needs.
    #[tokio::test]
    #[ignore = "needs network access to the live voting services"]
    async fn live_voting_services_resolve_and_open_rounds_parse() {
        let http = reqwest::Client::builder().timeout(FETCH_TIMEOUT).build().unwrap();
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
                assert!(round.proposals.iter().all(|&(_, n)| (2..=16).contains(&n)), "{id}");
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
        let http = crate::proxy::http_builder(Some(&proxy)).unwrap().timeout(FETCH_TIMEOUT).build().unwrap();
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
