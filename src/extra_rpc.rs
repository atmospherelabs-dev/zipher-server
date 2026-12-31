//! Compatibility RPCs that exchange and pool software probes for: address
//! introspection, fee probes, block waits and read-only node information.
//!
//! Node information (`getblockhash`, `getpeerinfo`, `getrawmempool`, ...) and
//! the mining calls (`getblocktemplate`, `submitblock`, ...) are forwarded to
//! the Zakura/Zebra node when zipherd syncs from one, so the answers are the
//! node's real view rather than placeholders, and pool software that knows one
//! daemon only can use zipherd for both mining and payouts.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zcash_keys::address::{Address, UnifiedAddress};
use zcash_transparent::address::TransparentAddress;

use crate::chain::Backend;
use crate::rpc::{AppState, RpcError, code};
use crate::{transparent_rpc, wallet};

type RpcResult = Result<Value, RpcError>;

fn param_err(msg: impl Into<String>) -> RpcError {
    RpcError::new(code::INVALID_PARAMETER, msg)
}

/// Node methods forwarded unchanged. All only read, except `submitblock`,
/// which hands the node a block; none touches the wallet.
pub const NODE_METHODS: &[&str] = &[
    "getblockhash",
    "getblockheader",
    "getconnectioncount",
    "getpeerinfo",
    "getmempoolinfo",
    "getrawmempool",
    "getrawtransaction",
    "getdifficulty",
    "getmininginfo",
    "getblock",
    "getblocksubsidy",
    "getblocktemplate",
    "getnetworkhashps",
    "getnetworksolps",
    "submitblock",
];

/// How long a `getblocktemplate` long poll may wait: the node answers when
/// the work changes, at the latest with the next block, and blocks can be many
/// minutes apart.
const LONG_POLL: Duration = Duration::from_secs(3600);

/// The wait a forwarded call is allowed when it is longer than usual: a
/// `getblocktemplate` that names the template it already has.
fn long_poll(method: &str, params: &[Value]) -> Option<Duration> {
    (method == "getblocktemplate" && params.first().and_then(|p| p.get("longpollid")).is_some_and(|id| !id.is_null()))
        .then_some(LONG_POLL)
}

pub async fn forward_to_node(state: &Arc<AppState>, method: &str, params: &[Value]) -> RpcResult {
    let backend = Backend::from_config(&state.config).map_err(|e| RpcError::new(code::MISC_ERROR, e.to_string()))?;
    let Backend::Node(node) = backend else {
        return Err(RpcError::new(code::METHOD_NOT_FOUND, format!("{method} needs the node backend")));
    };
    let limit = long_poll(method, params);
    let mut shutdown = state.shutdown.subscribe();
    let result = tokio::select! {
        r = node.forward(method, Value::Array(params.to_vec()), limit) => r,
        // A long poll must not hold up a stop.
        _ = shutdown.wait_for(|stop| *stop), if limit.is_some() => {
            return Err(RpcError::new(code::MISC_ERROR, "zipherd is shutting down"));
        }
    };
    // Zakura does not implement `getconnectioncount`: count `getpeerinfo`.
    if method == "getconnectioncount"
        && let Err(e) = &result
        && format!("{e:#}").contains("-32601")
    {
        return node
            .call("getpeerinfo", json!([]))
            .await
            .map(|peers| connection_count(&peers))
            .map_err(|e| RpcError::new(code::MISC_ERROR, format!("node: {e:#}")));
    }
    let mut value = result.map_err(node_error)?;
    // zcashd reports the difficulty here and pool software reads it; Zakura
    // and Zebra leave it out. Without an answer the node's reply stands as is.
    if method == "getmininginfo"
        && let Some(info) = value.as_object_mut()
        && !info.contains_key("difficulty")
        && let Ok(difficulty) = node.call("getdifficulty", json!([])).await
    {
        info.insert("difficulty".into(), difficulty);
    }
    Ok(value)
}

/// zipherd's version as a number, in zcashd's `CLIENT_VERSION` encoding:
/// `major * 1_000_000 + minor * 10_000 + patch * 100 + build`, where build is
/// 50 for a release and 25 for a pre-release (zcashd: 0-24 beta, 25-49
/// release candidate, 50 release). 0.5.0 is 50050; zcashd 5.4.2 is 5040250.
pub fn version_number() -> u64 {
    let n = |s: &str| s.parse::<u64>().unwrap_or(0);
    encode_version(
        n(env!("CARGO_PKG_VERSION_MAJOR")),
        n(env!("CARGO_PKG_VERSION_MINOR")),
        n(env!("CARGO_PKG_VERSION_PATCH")),
        !env!("CARGO_PKG_VERSION_PRE").is_empty(),
    )
}

fn encode_version(major: u64, minor: u64, patch: u64, pre_release: bool) -> u64 {
    major * 1_000_000 + minor * 10_000 + patch * 100 + if pre_release { 25 } else { 50 }
}

/// zipherd's user agent, as `getnetworkinfo.subversion`: `/zipherd:0.5.0/`.
pub fn subversion() -> String {
    format!("/zipherd:{}/", env!("CARGO_PKG_VERSION"))
}

/// The source commit of this build: `ZIPHERD_REV` at compile time, else the
/// `zipherd.rev` file release archives place next to the binary.
fn build_rev() -> Option<String> {
    static REV: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    REV.get_or_init(|| {
        let valid = |s: &str| {
            let s = s.trim();
            ((7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
        };
        option_env!("ZIPHERD_REV").and_then(valid).or_else(|| {
            let exe = std::env::current_exe().ok()?;
            let text = std::fs::read_to_string(exe.parent()?.join("zipherd.rev")).ok()?;
            valid(&text)
        })
    })
    .clone()
}

/// `zipherd_version` → `{version, rev, network}`: this zipherd's version, the
/// source commit when the build records one (else null), and its network.
pub fn zipherd_version(state: &Arc<AppState>) -> RpcResult {
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "rev": build_rev(),
        "network": state.config.chain.bitcoind_name(),
    }))
}

/// `getnetworkinfo`: zipherd itself in `version` and `subversion`; the node's
/// answer otherwise (connections, relay fee, ...), with its own version and
/// user agent kept as `node_version` and `node_subversion`. Without a node
/// backend only zipherd's fields are known.
pub async fn getnetworkinfo(state: &Arc<AppState>) -> RpcResult {
    let backend = Backend::from_config(&state.config).map_err(|e| RpcError::new(code::MISC_ERROR, e.to_string()))?;
    let node = match backend {
        Backend::Node(node) => Some(node.call("getnetworkinfo", json!([])).await.map_err(node_error)?),
        _ => None,
    };
    Ok(network_info(node))
}

fn network_info(node: Option<Value>) -> Value {
    let mut out = match node {
        Some(Value::Object(mut m)) => {
            let version = m.remove("version").unwrap_or(Value::Null);
            let sub = m.remove("subversion").unwrap_or(Value::Null);
            m.insert("node_version".into(), version);
            m.insert("node_subversion".into(), sub);
            m
        }
        _ => serde_json::Map::new(),
    };
    out.insert("version".into(), json!(version_number()));
    out.insert("subversion".into(), json!(subversion()));
    Value::Object(out)
}

/// The node's own error code and message when it answered with one (for
/// example -5 for an unknown transaction); -1 when it could not be reached.
fn node_error(e: anyhow::Error) -> RpcError {
    match e.downcast_ref::<crate::node_rpc::NodeError>() {
        Some(n) => RpcError::new(n.code, n.message.clone()),
        None => RpcError::new(code::MISC_ERROR, format!("node: {e:#}")),
    }
}

fn connection_count(peers: &Value) -> Value {
    Value::from(peers.as_array().map_or(0, Vec::len))
}

/// `estimatesmartfee ( conf_target )`: Zcash fees are ZIP 317 and computed at
/// build time; return the conventional rate so fee probes succeed.
pub fn estimatesmartfee(params: &[Value]) -> RpcResult {
    let blocks = params.first().and_then(Value::as_i64).unwrap_or(6);
    Ok(json!({ "feerate": 0.00001, "blocks": blocks }))
}

pub fn settxfee() -> RpcResult {
    Err(param_err("Fees follow ZIP 317 (5000 zatoshis per logical action) and cannot be set"))
}

/// Whether the address is this wallet's and, when it is, whether it is a
/// change (internal) address.
async fn ownership(state: &Arc<AppState>, parsed: Address, encoded: String) -> Result<(bool, Option<bool>), RpcError> {
    let network = state.config.chain.network();
    crate::rpc::with_w(state, move |w| {
        Ok(match &parsed {
            Address::Transparent(t) => match w.transparent_receivers()?.get(t) {
                Some((scope, _)) => (true, Some(*scope == zcash_transparent::keys::TransparentKeyScope::INTERNAL)),
                None => (false, None),
            },
            _ => match w.owns_shielded(&network, &encoded)? {
                Some(scope) => (true, Some(scope == zip32::Scope::Internal)),
                None => (false, Some(false)),
            },
        })
    })
    .await
}

/// Whether `address` is one of this wallet's transparent addresses.
pub async fn owns_transparent(state: &Arc<AppState>, address: &str) -> Result<bool, RpcError> {
    let network = state.config.chain.network();
    match crate::wallet::decode_address(&network, address) {
        Some(a @ Address::Transparent(_)) => Ok(ownership(state, a, address.to_string()).await?.0),
        _ => Ok(false),
    }
}

/// `getaddressinfo "address"`: Bitcoin Core's shape for the fields that apply.
pub async fn getaddressinfo(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let addr = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "address must be a string"))?;
    let network = state.config.chain.network();
    let parsed = crate::wallet::decode_address(&network, addr)
        .ok_or_else(|| RpcError::new(code::INVALID_ADDRESS, "Invalid address"))?;
    let script = match &parsed {
        Address::Transparent(t) => hex::encode(wallet::script_bytes(t)),
        _ => String::new(),
    };
    let isscript = matches!(parsed, Address::Transparent(TransparentAddress::ScriptHash(_)));
    let kind = transparent_rpc::address_type(&parsed);
    let receivers = crate::parity_rpc::receiver_types_of(&parsed);
    let (ismine, ischange) = ownership(state, parsed, addr.to_string()).await?;
    let mut out = json!({
        "address": addr,
        "address_type": kind,
        "receiver_types": receivers,
        "scriptPubKey": script,
        "ismine": ismine,
        "iswatchonly": ismine && state.config.is_watch_only(),
        "solvable": ismine,
        "isscript": isscript,
        "iswitness": false,
        "labels": [],
    });
    if let Some(c) = ischange {
        out["ischange"] = json!(c);
    }
    Ok(out)
}

/// `z_validateaddress "address"` (zcashd shape: `isvalid`, `address`, `address_type`, `ismine`).
pub async fn z_validateaddress(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let addr = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "address must be a string"))?;
    let network = state.config.chain.network();
    let Some(parsed) = crate::wallet::decode_address(&network, addr) else {
        return Ok(json!({ "isvalid": false }));
    };
    let kind = transparent_rpc::address_type(&parsed);
    // zcashd says nothing more; list the receivers as getaddressinfo does
    // (`receiver_types`: a bare address is its one receiver) and, for a
    // unified address, in zcashd's `z_getaddressforaccount` names, where
    // transparent is `p2pkh` (`receivers`).
    let ours = crate::parity_rpc::receiver_types_of(&parsed);
    let zcashd = matches!(parsed, Address::Unified(_))
        .then(|| ours.iter().map(|t| if *t == "transparent" { "p2pkh" } else { t }).collect::<Vec<&str>>());
    let (ismine, _) = ownership(state, parsed, addr.to_string()).await?;
    let mut out = json!({ "isvalid": true, "address": addr, "address_type": kind, "ismine": ismine });
    out["receiver_types"] = json!(ours);
    if let Some(zcashd) = zcashd {
        out["receivers"] = json!(zcashd);
    }
    Ok(out)
}

/// `z_listunifiedreceivers "unified_address"` → each receiver as a
/// standalone address (an Orchard receiver as a single-receiver UA).
pub fn z_listunifiedreceivers(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let addr = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "address must be a string"))?;
    let network = state.config.chain.network();
    let Some(Address::Unified(ua)) = crate::wallet::decode_address(&network, addr) else {
        return Err(RpcError::new(code::INVALID_ADDRESS, "Not a unified address of this network"));
    };
    let mut out = serde_json::Map::new();
    if let Some(o) = ua.orchard() {
        let single = UnifiedAddress::from_receivers(Some(*o), None, None, None, None)
            .expect("an Orchard receiver is a valid UA");
        out.insert("orchard".into(), json!(single.encode(&network)));
    }
    if let Some(s) = ua.sapling() {
        out.insert("sapling".into(), json!(Address::Sapling(Box::new(*s)).encode(&network)));
    }
    match ua.transparent() {
        Some(t @ TransparentAddress::PublicKeyHash(_)) => {
            out.insert("p2pkh".into(), json!(Address::Transparent(*t).encode(&network)));
        }
        Some(t @ TransparentAddress::ScriptHash(_)) => {
            out.insert("p2sh".into(), json!(Address::Transparent(*t).encode(&network)));
        }
        None => {}
    }
    Ok(Value::Object(out))
}

/// Unconfirmed (mined but below the default depth) shielded balance.
pub async fn getunconfirmedbalance(state: &Arc<AppState>) -> RpcResult {
    let b = crate::rpc::with_w(state, |w| w.balances(wallet::confirmations_policy(None)?)).await?;
    Ok(json!(wallet::zec_amount(b.pending)))
}

/// The longest a wait call holds its connection, whatever the caller asks:
/// an omitted or zero timeout (Bitcoin Core: wait indefinitely) also ends
/// here, so a forgotten waiter cannot hold one of the server's connection
/// slots forever. Like any timeout it answers with the current tip.
pub(crate) const MAX_WAIT_MS: u64 = 3_600_000;

/// A `waitfor*` timeout in milliseconds (Bitcoin Core): omitted, `null` or
/// `0` is `None` (no timeout of the caller's own); a non-integer is `-3` and
/// a negative one `-1` ("Negative timeout"), refused before waiting.
pub(crate) fn timeout(v: Option<&Value>) -> Result<Option<Duration>, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_i64() {
            Some(ms) if ms < 0 => Err(RpcError::new(code::MISC_ERROR, "Negative timeout")),
            Some(0) => Ok(None),
            Some(ms) => Ok(Some(Duration::from_millis((ms as u64).min(MAX_WAIT_MS)))),
            None => Err(RpcError::new(code::TYPE_ERROR, "Timeout must be an integer number of milliseconds")),
        },
    }
}

pub(crate) async fn scanned(state: &Arc<AppState>) -> Result<Option<(u32, Option<String>)>, RpcError> {
    crate::rpc::with_w(state, |w| {
        let Some(h) = w.scanned_height()? else { return Ok(None) };
        Ok(Some((h, w.block_hash_hex(h)?)))
    })
    .await
}

/// Wait until `done` holds for the wallet's scanned tip, or the timeout
/// passes; then return the tip as `{"hash", "height"}` (Bitcoin Core).
async fn wait_until(
    state: &Arc<AppState>,
    limit: Option<Duration>,
    done: impl Fn(u32, Option<&str>) -> bool,
) -> RpcResult {
    let deadline = Instant::now() + limit.unwrap_or(Duration::from_millis(MAX_WAIT_MS));
    let mut shutdown = state.shutdown.subscribe();
    loop {
        let tip = scanned(state).await?;
        let reached = tip.as_ref().is_some_and(|(h, hash)| done(*h, hash.as_deref()));
        if reached || Instant::now() >= deadline || *shutdown.borrow() {
            let (height, hash) = tip.map(|(h, hash)| (h, hash.unwrap_or_default())).unwrap_or_default();
            return Ok(json!({ "hash": hash, "height": height }));
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            _ = shutdown.changed() => {}
        }
    }
}

/// `waitfornewblock ( timeout )`: until the scanned tip is another block,
/// by height or, after a reorg to the same height, by hash.
pub async fn waitfornewblock(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let limit = timeout(params.first())?;
    let start = scanned(state).await?;
    wait_until(state, limit, move |h, hash| match &start {
        Some((sh, shash)) => h != *sh || hash != shash.as_deref(),
        None => true,
    })
    .await
}

/// `waitforblockheight height ( timeout )`: until the wallet has scanned to
/// at least `height`. Omitted is `-1`, a non-integer `-3`, out of range `-8`.
pub async fn waitforblockheight(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let target = match params.first() {
        None | Some(Value::Null) => {
            return Err(RpcError::new(code::MISC_ERROR, "waitforblockheight requires a height"));
        }
        Some(v) => {
            let n = v.as_i64().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "Block height must be an integer"))?;
            u32::try_from(n).map_err(|_| param_err("Block height out of range"))?
        }
    };
    let limit = timeout(params.get(1))?;
    wait_until(state, limit, move |h, _| h >= target).await
}

/// `waitforblock "blockhash" ( timeout )`: until the scanned tip is that
/// block. A hash that is not 64 hex digits is `-8` before any wait.
pub async fn waitforblock(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let want = match params.first() {
        None | Some(Value::Null) => return Err(RpcError::new(code::MISC_ERROR, "waitforblock requires a block hash")),
        Some(v) => v.as_str().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "blockhash must be a string"))?,
    };
    if want.len() != 64 {
        return Err(param_err(format!("blockhash must be of length 64 (not {}, for '{want}')", want.len())));
    }
    if !want.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(param_err(format!("blockhash must be hexadecimal string (not '{want}')")));
    }
    let want = want.to_ascii_lowercase();
    let limit = timeout(params.get(1))?;
    wait_until(state, limit, move |_, hash| hash == Some(want.as_str())).await
}

/// How long `z_waitforoperation` waits when the caller does not say (zecd).
const DEFAULT_OPERATION_WAIT_SECS: u64 = 120;
/// The longest `z_waitforoperation` waits; longer timeouts are clamped.
const MAX_OPERATION_WAIT_SECS: u64 = 3600;

/// `z_waitforoperation "opid" ( timeout )` → the operation's status object
/// plus `finished`: `true` once it succeeded or failed, `false` when the
/// timeout passed (or the server began stopping) first. `timeout` is in
/// seconds (zecd): omitted is 120, `0` returns the current status at once,
/// longer than an hour is clamped. Timing out is not an error. A missing
/// opid is `-1`, a non-string `-3`; a malformed or unknown opid, or a
/// negative or non-integer timeout, is `-8`. The operation is not consumed.
pub async fn z_waitforoperation(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let id = match params.first() {
        None | Some(Value::Null) => {
            return Err(RpcError::new(code::MISC_ERROR, "z_waitforoperation requires an operation id"));
        }
        Some(v) => v.as_str().ok_or_else(|| RpcError::new(code::TYPE_ERROR, "operationid must be a string"))?,
    };
    if !crate::send_rpc::is_opid(id) {
        return Err(param_err("Invalid operation ID"));
    }
    let secs = match params.get(1) {
        None | Some(Value::Null) => DEFAULT_OPERATION_WAIT_SECS,
        Some(v) => match v.as_i64() {
            Some(n) if n < 0 => return Err(param_err("Timeout cannot be negative.")),
            Some(n) => (n as u64).min(MAX_OPERATION_WAIT_SECS),
            None => return Err(param_err("Invalid parameter, timeout must be an integer number of seconds")),
        },
    };
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut shutdown = state.shutdown.subscribe();
    loop {
        let Some(mut op) = crate::send_rpc::operation_status(state, id).await else {
            return Err(param_err(format!("No operation {id} in this wallet")));
        };
        let finished = matches!(op["status"].as_str(), Some("success" | "failed" | "cancelled"));
        if finished || Instant::now() >= deadline || *shutdown.borrow() {
            op["finished"] = json!(finished);
            return Ok(op);
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now()))) => {}
            _ = shutdown.changed() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_count_is_the_number_of_peers() {
        assert_eq!(connection_count(&json!([{"addr": "a"}, {"addr": "b"}])), json!(2));
        assert_eq!(connection_count(&json!(null)), json!(0));
    }

    #[test]
    fn only_a_template_the_caller_already_has_is_long_polled() {
        let has = [json!({"capabilities": ["longpoll"], "longpollid": "0001"})];
        assert_eq!(long_poll("getblocktemplate", &has), Some(LONG_POLL));
        assert_eq!(long_poll("getblocktemplate", &[json!({"capabilities": ["longpoll"]})]), None);
        assert_eq!(long_poll("getblocktemplate", &[json!({"longpollid": null})]), None);
        assert_eq!(long_poll("getblocktemplate", &[]), None);
        assert_eq!(long_poll("submitblock", &has), None);
    }

    #[test]
    fn forwarded_node_errors_keep_their_code() {
        let e: anyhow::Error = crate::node_rpc::NodeError {
            method: "getrawtransaction".into(),
            code: -5,
            message: "No such mempool or main chain transaction".into(),
        }
        .into();
        let r = node_error(e.context("asking the node"));
        assert_eq!((r.code, r.message.as_str()), (-5, "No such mempool or main chain transaction"));
        let r = node_error(anyhow::anyhow!("connection refused"));
        assert_eq!(r.code, code::MISC_ERROR);
    }

    /// getnetworkinfo described the node (`/Zakura:1.10.0/`, 1100000): it
    /// now names zipherd and keeps the node's under `node_*`.
    #[test]
    fn network_info_reports_zipherd_and_keeps_the_node_apart() {
        assert_eq!(encode_version(5, 4, 2, false), 5_040_250, "zcashd's encoding");
        assert_eq!(encode_version(0, 5, 0, false), 50_050);
        assert_eq!(encode_version(0, 6, 0, true), 60_025);
        let node =
            json!({"version": 1_100_000, "subversion": "/Zakura:1.10.0/", "connections": 8, "relayfee": 0.000001});
        let v = network_info(Some(node));
        assert_eq!(v["version"], json!(version_number()));
        assert_eq!(v["subversion"], json!(format!("/zipherd:{}/", env!("CARGO_PKG_VERSION"))));
        assert_eq!(v["node_version"], json!(1_100_000));
        assert_eq!(v["node_subversion"], json!("/Zakura:1.10.0/"));
        assert_eq!((v["connections"].clone(), v["relayfee"].clone()), (json!(8), json!(0.000001)));
        let alone = network_info(None);
        assert_eq!(alone["subversion"], v["subversion"]);
        assert!(alone.get("node_version").is_none());
        assert!(!NODE_METHODS.contains(&"getnetworkinfo"), "no longer forwarded unchanged");
    }

    #[test]
    fn fee_probes_get_the_conventional_rate() {
        assert_eq!(estimatesmartfee(&[json!(2)]).unwrap(), json!({"feerate": 0.00001, "blocks": 2}));
        assert_eq!(settxfee().unwrap_err().code, code::INVALID_PARAMETER);
    }

    #[test]
    fn timeouts_parse() {
        assert_eq!(timeout(None).unwrap(), None);
        assert_eq!(timeout(Some(&json!(0))).unwrap(), None);
        assert_eq!(timeout(Some(&json!(1500))).unwrap(), Some(Duration::from_millis(1500)));
        assert!(timeout(Some(&json!("x"))).is_err());
    }
}
