//! Bitcoin Core-compatible JSON-RPC server.
//!
//! Request/response envelopes, HTTP status codes, Basic authentication and
//! error codes follow Bitcoin Core so existing exchange and pool tooling can
//! talk to zipherd unchanged.

use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Value, json};
use tokio::sync::watch;
use zcash_protocol::consensus::BlockHeight;

use crate::config::Config;
use crate::extra_rpc;
use crate::history_rpc;
use crate::send_rpc::{self, Ctx};
use crate::store::Store;
use crate::sync::SharedStatus;
use crate::transparent_rpc;
use crate::unlock::Keystore;
use crate::wallet;
use crate::wallet_rpc;

/// Bitcoin Core error codes (src/rpc/protocol.h).
pub mod code {
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const PARSE_ERROR: i64 = -32700;
    pub const MISC_ERROR: i64 = -1;
    pub const TYPE_ERROR: i64 = -3;
    pub const WALLET_ERROR: i64 = -4;
    pub const INVALID_PARAMETER: i64 = -8;
    pub const IN_WARMUP: i64 = -28;
    pub const INVALID_ADDRESS: i64 = -5;
    pub const INSUFFICIENT_FUNDS: i64 = -6;
    pub const UNLOCK_NEEDED: i64 = -13;
    pub const PASSPHRASE_INCORRECT: i64 = -14;
    pub const VERIFY_REJECTED: i64 = -26;
    /// Bitcoin Core's RPC_DESERIALIZATION_ERROR (a PSBT/PCZT that does not parse).
    pub const DESERIALIZATION_ERROR: i64 = -22;
}

#[derive(Debug)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl From<anyhow::Error> for RpcError {
    fn from(e: anyhow::Error) -> Self {
        if e.downcast_ref::<crate::wstore::Warmup>().is_some() {
            return RpcError::new(code::IN_WARMUP, format!("{e:#}"));
        }
        RpcError::new(code::WALLET_ERROR, format!("{e:#}"))
    }
}

pub(crate) type RpcResult = Result<Value, RpcError>;

pub struct AppState {
    pub config: Config,
    /// `default`, or the name of a wallet created with `createwallet`.
    pub wallet_name: String,
    /// Every loaded wallet (for `/wallet/<name>` and the wallet RPCs).
    pub wallets: std::sync::Weak<crate::wallets::Registry>,
    pub status: SharedStatus,
    pub started: Instant,
    /// The accepted credentials and their method allowlists.
    pub auth: Arc<crate::auth::Auth>,
    pub shutdown: watch::Sender<bool>,
    pub keystore: Arc<Keystore>,
    pub store: Arc<std::sync::Mutex<Store>>,
    /// Serializes sends. Shared so the send task can own its guard.
    pub send_lock: Arc<tokio::sync::Mutex<()>>,
    pub operations: send_rpc::Operations,
    /// One `walletpassphrase` (scrypt, ~128 MiB) at a time.
    pub unlock_lock: tokio::sync::Mutex<()>,
    pub events: Arc<std::sync::Mutex<crate::events::EventDb>>,
    /// The wallet's store: the lean store next to a node, else the SDK store.
    pub backend: crate::wstore::Backend,
    /// Payout batches and the mining automation.
    pub mining: crate::mining::Runtime,
    /// What runs on this wallet: an unload waits for it.
    pub in_use: crate::in_use::InUse,
}

impl AppState {
    /// Start work on this wallet that an unload waits for.
    pub(crate) fn enter(&self) -> Result<crate::in_use::Guard, RpcError> {
        self.in_use.enter().ok_or_else(|| self.unloaded())
    }

    /// The answer to a call that comes too late for a wallet being unloaded.
    pub(crate) fn unloaded(&self) -> RpcError {
        RpcError::new(-18, format!("Requested wallet does not exist or is not loaded: {}", self.wallet_name))
    }
}

/// Largest accepted request body. Requests are tiny except `submitblock`: a
/// full block (2,000,000 bytes) is 4,000,000 hex digits.
const MAX_BODY_BYTES: usize = 4 << 20;
/// Requests in one JSON-RPC batch. They run one after another on one
/// connection, and their results are held until the last is done.
const MAX_BATCH: usize = 1000;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", post(handle))
        .route("/wallet/{name}", post(handle_wallet))
        // Credentials are checked before the body is read.
        .route_layer(axum::middleware::from_fn_with_state(Arc::clone(&state), require_auth))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

async fn require_auth(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let header = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_owned);
    match state.auth.check(header.as_deref()) {
        Some(p) => {
            let mut req = req;
            req.extensions_mut().insert(p);
            next.run(req).await
        }
        None => {
            // A wrong credential (not a missing one) is logged and slowed, as
            // Bitcoin Core does: guessing costs time and shows in the log.
            if header.is_some() {
                tracing::warn!("RPC login failed (wrong user or password)");
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            unauthorized()
        }
    }
}

async fn handle_wallet(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(name): axum::extract::Path<String>,
    principal: Option<axum::Extension<crate::auth::Principal>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    // `/wallet/<name>` reaches that wallet; `/wallet/` and `/wallet/default`
    // the default one.
    let target = match state.wallets.upgrade() {
        Some(r) => r.get(&name).await,
        None if name.is_empty() || name == wallet::DEFAULT_ACCOUNT => Some(Arc::clone(&state)),
        None => None,
    };
    let Some(state) = target else {
        return envelope_error(
            Value::Null,
            RpcError::new(-18, format!("Requested wallet does not exist or is not loaded: {name}")),
            false,
        );
    };
    match ctx_from(&headers, principal.map(|p| p.0)) {
        Ok(ctx) => dispatch_body(state, ctx, body).await,
        Err(e) => envelope_error(Value::Null, e, false),
    }
}

async fn handle(
    State(state): State<Arc<AppState>>,
    principal: Option<axum::Extension<crate::auth::Principal>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    match ctx_from(&headers, principal.map(|p| p.0)) {
        Ok(ctx) => dispatch_body(state, ctx, body).await,
        Err(e) => envelope_error(Value::Null, e, false),
    }
}

fn ctx_from(headers: &HeaderMap, principal: Option<crate::auth::Principal>) -> Result<Ctx, RpcError> {
    let key = match headers.get("idempotency-key") {
        None => None,
        Some(v) => {
            let k =
                v.to_str().map_err(|_| RpcError::new(code::INVALID_REQUEST, "Idempotency-Key must be ASCII"))?.trim();
            if k.is_empty() || k.len() > 128 || !k.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(RpcError::new(
                    code::INVALID_REQUEST,
                    "Idempotency-Key must be 1-128 visible ASCII characters",
                ));
            }
            // Payout transactions' own keys: a send under one would be taken
            // for that payout transaction.
            if crate::payout::is_reserved_key(k) {
                return Err(RpcError::new(
                    code::INVALID_REQUEST,
                    format!("Idempotency keys starting with {} are reserved", crate::payout::KEY_PREFIX),
                ));
            }
            Some(k.to_string())
        }
    };
    Ok(Ctx { idempotency_key: key, principal })
}

const SENDING_METHODS: &[&str] = &[
    "sendtoaddress",
    "sendmany",
    "z_sendmany",
    "z_shieldcoinbase",
    "z_mergetoaddress",
    "zipherd_shield",
    "zipherd_sweepsapling",
];

fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Basic realm=\"jsonrpc\"")], "").into_response()
}

/// Refuse JSON with a repeated object key. serde_json keeps only the last
/// value, so `sendmany {"t1..":1,"t1..":2}` would quietly pay once; Bitcoin
/// Core refuses it ("duplicated address").
fn duplicate_key(body: &str) -> Option<String> {
    use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
    struct Any;
    impl<'de> Deserialize<'de> for Any {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(Walk)
        }
    }
    struct Walk;
    impl<'de> Visitor<'de> for Walk {
        type Value = Any;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(self, _: bool) -> Result<Any, E> {
            Ok(Any)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Any, E> {
            Ok(Any)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Any, E> {
            Ok(Any)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Any, E> {
            Ok(Any)
        }
        fn visit_str<E>(self, _: &str) -> Result<Any, E> {
            Ok(Any)
        }
        fn visit_unit<E>(self) -> Result<Any, E> {
            Ok(Any)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Any, A::Error> {
            while seq.next_element::<Any>()?.is_some() {}
            Ok(Any)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Any, A::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some(k) = map.next_key::<String>()? {
                if !seen.insert(k.clone()) {
                    return Err(A::Error::custom(format!("duplicated key {k:?}")));
                }
                map.next_value::<Any>()?;
            }
            Ok(Any)
        }
    }
    match serde_json::from_str::<Any>(body) {
        Err(e) if e.to_string().starts_with("duplicated key") => Some(e.to_string()),
        _ => None,
    }
}

async fn dispatch_body(state: Arc<AppState>, ctx: Ctx, body: String) -> Response {
    if let Some(dup) = duplicate_key(&body) {
        return envelope_error(
            Value::Null,
            RpcError::new(code::INVALID_PARAMETER, format!("Invalid parameter, {dup}")),
            false,
        );
    }
    let parsed: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return envelope_error(Value::Null, RpcError::new(code::PARSE_ERROR, format!("Parse error: {e}")), false);
        }
    };
    match parsed {
        Value::Array(batch) => {
            if batch.len() > MAX_BATCH {
                return envelope_error(
                    Value::Null,
                    RpcError::new(
                        code::INVALID_REQUEST,
                        format!("A batch may contain at most {MAX_BATCH} requests (got {})", batch.len()),
                    ),
                    false,
                );
            }
            // One key cannot cover several withdrawals.
            if ctx.idempotency_key.is_some()
                && batch
                    .iter()
                    .filter(|r| {
                        r.get("method").and_then(Value::as_str).is_some_and(|m| {
                            SENDING_METHODS.contains(&m)
                                || matches!(m, "zipherd_payout" | "sendpczt" | "zipherd_pqsend")
                        })
                    })
                    .count()
                    > 1
            {
                return envelope_error(
                    Value::Null,
                    RpcError::new(code::INVALID_REQUEST, "An Idempotency-Key batch may contain at most one send"),
                    false,
                );
            }
            let mut out = Vec::with_capacity(batch.len());
            for req in batch {
                out.push(single(&state, &ctx, req).await.1);
            }
            (StatusCode::OK, axum::Json(Value::Array(out))).into_response()
        }
        req => {
            let (status, body) = single(&state, &ctx, req).await;
            (status, axum::Json(body)).into_response()
        }
    }
}

/// Run one call so that an unload of its wallet waits for it. It runs in its
/// own task: a client that disconnects does not stop it half way, with a
/// store write or an unload still under way.
async fn run(state: &Arc<AppState>, ctx: &Ctx, method: &str, params: Vec<Value>) -> RpcResult {
    // Calls that only wait (up to an hour) end with the wallet instead, and
    // with the client.
    if method.starts_with("waitfor") || method == "z_waitforoperation" {
        return tokio::select! {
            r = call(state, ctx, method, &params) => r,
            _ = state.in_use.closed() => Err(state.unloaded()),
        };
    }
    // These use the list of wallets, not the wallet they are sent to (which
    // may be the one to unload).
    let own =
        matches!(method, "createwallet" | "loadwallet" | "unloadwallet" | "listwallets" | "listwalletdir" | "stop");
    let guard = if own { None } else { Some(state.enter()?) };
    let (state, ctx, method) = (Arc::clone(state), ctx.clone(), method.to_string());
    tokio::spawn(async move {
        let _guard = guard;
        call(&state, &ctx, &method, &params).await
    })
    .await
    .map_err(|e| RpcError::new(code::MISC_ERROR, format!("the call failed: {e}")))?
}

/// Process one request. Returns the HTTP status Bitcoin Core would use and
/// the response object.
async fn single(state: &Arc<AppState>, ctx: &Ctx, req: Value) -> (StatusCode, Value) {
    let Value::Object(obj) = req else {
        return error_obj(Value::Null, RpcError::new(code::INVALID_REQUEST, "Invalid Request object"), false);
    };
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let v2 = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return error_obj(id, RpcError::new(code::INVALID_REQUEST, "Method must be a string"), v2);
    };
    let params = match obj.get("params") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) => a.clone(),
        Some(Value::Object(_)) => {
            return error_obj(id, RpcError::new(code::INVALID_PARAMETER, "Named parameters are not supported yet"), v2);
        }
        Some(_) => return error_obj(id, RpcError::new(code::INVALID_REQUEST, "Params must be an array"), v2),
    };
    match run(state, ctx, method, params).await {
        Ok(result) => {
            let body = if v2 {
                json!({"jsonrpc": "2.0", "result": result, "id": id})
            } else {
                json!({"result": result, "error": null, "id": id})
            };
            (StatusCode::OK, body)
        }
        Err(e) => error_obj(id, e, v2),
    }
}

fn error_obj(id: Value, e: RpcError, v2: bool) -> (StatusCode, Value) {
    let err = json!({"code": e.code, "message": e.message});
    if v2 {
        return (StatusCode::OK, json!({"jsonrpc": "2.0", "error": err, "id": id}));
    }
    // Bitcoin Core's legacy (1.0) mode signals errors in the HTTP status too.
    let status = match e.code {
        code::METHOD_NOT_FOUND => StatusCode::NOT_FOUND,
        code::INVALID_REQUEST | code::PARSE_ERROR => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, json!({"result": null, "error": err, "id": id}))
}

fn envelope_error(id: Value, e: RpcError, v2: bool) -> Response {
    let (status, body) = error_obj(id, e, v2);
    (status, axum::Json(body)).into_response()
}

/// Every method zipherd serves, with its help text. The first line is the
/// call's signature (what `help` lists); `help "method"` prints all of it:
/// arguments by position with their defaults and units, then notable errors.
/// Keep it in step with the method's argument parsing.
const METHODS: &[(&str, &str)] = &[
    (
        "sendmany",
        "sendmany \"\" {\"address\":amount,...} ( minconf \"comment\" [\"address\",...] replaceable conf_target \"estimate_mode\" fee_rate verbose )\n\
         Pays several recipients in one transaction from the wallet's shielded (Orchard/Ironwood) notes; returns the txid.\n\
         1. \"\" (string) dummy: \"\", \"*\" or null.\n\
         2. amounts (object) address: amount in ZEC (at most 8 decimals). Each address once.\n\
         3. minconf (numeric, optional) confirmations the spent notes need; omitted or 0: the defaults (3 for the wallet's own change, 10 for received funds).\n\
         4. comment: ignored. 5. subtractfeefrom: only [] or null (fee subtraction is not supported).\n\
         6.-8. replaceable, conf_target, estimate_mode: ignored.\n\
         9. fee_rate: refused unless null or false (fees follow ZIP 317).\n\
         10. verbose (boolean, default false) answer {\"txid\", \"fee_reason\": \"ZIP 317\"}.\n\
         Honours the Idempotency-Key header. Recipients that cannot fit one transaction are refused (use zipherd_payout).\n\
         Errors: -13 locked, -6 insufficient funds, -5 bad address, -8 bad argument.",
    ),
    (
        "sendtoaddress",
        "sendtoaddress \"address\" amount ( \"comment\" \"comment_to\" subtractfeefromamount replaceable conf_target \"estimate_mode\" avoid_reuse fee_rate verbose \"memo\" )\n\
         Pays one recipient from the wallet's shielded (Orchard/Ironwood) notes; returns the txid.\n\
         1. address (string) a Unified, transparent, TEX or Bonsai address. 2. amount (numeric) ZEC, at most 8 decimals, above 0.\n\
         3.-4. comment, comment_to: ignored. 5. subtractfeefromamount: only false or null.\n\
         6.-9. replaceable, conf_target, estimate_mode, avoid_reuse: ignored.\n\
         10. fee_rate: refused unless null or false (fees follow ZIP 317).\n\
         11. verbose (boolean, default false) answer {\"txid\", \"fee_reason\": \"ZIP 317\"}.\n\
         12. memo (hex string, optional) at most 512 bytes, shielded recipients only.\n\
         Honours the Idempotency-Key header.\n\
         Errors: -13 locked, -6 insufficient funds, -5 bad address, -8 memo for a transparent recipient or bad argument.",
    ),
    ("walletlock", "walletlock\nForgets the decrypted seed now; sends need walletpassphrase again."),
    (
        "walletpassphrase",
        "walletpassphrase \"passphrase\" timeout\n\
         Unlocks the wallet's seed for sends for timeout seconds (at most 100,000,000), then locks it again.\n\
         Also starts post-quantum key discovery in the background (from NU8). One call at a time.\n\
         Errors: -14 wrong passphrase, -3 missing timeout, -4 another passphrase call is running.",
    ),
    (
        "z_getoperationresult",
        "z_getoperationresult ( [\"operationid\",...] )\n\
         Finished operations (success or failed), oldest first, and forgets them. Omitted, null or [] is every operation.\n\
         A successful send's result is {\"txid\"}. Operations live in memory: a restart forgets them (zipherd_sendstatus by Idempotency-Key does not).\n\
         Errors: -8 malformed operation id.",
    ),
    (
        "z_getoperationstatus",
        "z_getoperationstatus ( [\"operationid\",...] )\n\
         Status objects of operations, oldest first, without consuming them: id, status (queued, executing, success, failed), creation_time,\n\
         method, params (the call's named context), result or error, and execution_secs once finished. Omitted, null or [] is every operation.\n\
         Errors: -8 malformed operation id.",
    ),
    (
        "z_listoperationids",
        "z_listoperationids ( \"status\" )\nOperation ids, oldest first, optionally only those in one status.",
    ),
    (
        "z_sendmany",
        "z_sendmany \"fromaddress\" [{\"address\":..,\"amount\":..,\"memo\":\"hex\"},..] ( minconf fee \"privacyPolicy\" )\n\
         Pays the recipients as an async operation; returns the operation id (poll z_waitforoperation or z_getoperationstatus).\n\
         1. fromaddress (string) ANY_SHIELDED, ANY_ORCHARD, ANY_IRONWOOD or ANY_ZADDR (Orchard and Ironwood notes), or one of this\n\
            wallet's shielded/Unified addresses; ANY_TADDR or one of its transparent addresses spends transparent outputs.\n\
         2. amounts (array) objects with only address, amount (ZEC; 0 allowed for a shielded recipient: a memo-only payment) and memo (hex, at most 512 bytes, shielded only). Each address once.\n\
         3. minconf (numeric, optional) omitted or 0: the default depths (3 for change, 10 for received funds).\n\
         4. fee (numeric, optional) accepted and ignored (logged); the ZIP 317 fee is paid. Negative or non-numeric: -3.\n\
         5. privacyPolicy (string, default FullPrivacy; LegacyCompat means FullPrivacy) AllowRevealedAmounts, AllowRevealedRecipients\n\
            (to pay transparent, TEX or Bonsai addresses), AllowRevealedSenders (to spend transparent funds), AllowFullyTransparent,\n\
            AllowLinkingAccountAddresses or NoPrivacy.\n\
         Honours the Idempotency-Key header. Errors: -8 unknown key, repeated address, policy too strict; -5 bad or foreign fromaddress.",
    ),
    (
        "gettransaction",
        "gettransaction \"txid\" ( include_watchonly verbose asOfHeight )\n\
         A wallet transaction in Bitcoin Core's shape (details, hex, status mined/waiting/expired, expiryheight, confirmations).\n\
         2. include_watchonly (boolean) accepted. 3. verbose (boolean) accepted. 4. asOfHeight: only omitted, null or -1.\n\
         Errors: -8 malformed txid or a past asOfHeight; -5 not a wallet transaction; -28 while the wallet loads.",
    ),
    (
        "listsinceblock",
        "listsinceblock ( \"blockhash\" target_confirmations include_watchonly include_removed include_change asOfHeight )\n\
         Wallet entries in blocks after blockhash (omitted or \"\": all history) and unmined ones, plus lastblock (always a hash; 64 zeros\n\
         when none can be named yet). An unknown well-formed hash replays all history: credit once per txid, pool and vout.\n\
         2. target_confirmations (numeric, default 1, at least 1). 3. include_watchonly (boolean) accepted.\n\
         4. include_removed (boolean, default true). 5. include_change: only false. 6. asOfHeight: only omitted, null or -1.\n\
         Errors: -5 malformed hash, -8 include_change true or a past asOfHeight.",
    ),
    (
        "listtransactions",
        "listtransactions ( \"*\" count skip include_watchonly asOfHeight )\n\
         The most recent count entries (default 10) after skipping skip (default 0), oldest first.\n\
         1. \"*\" or null (labels are not supported). 4. include_watchonly (boolean) accepted. 5. asOfHeight: only omitted, null or -1.",
    ),
    (
        "zipherd_listevents",
        "zipherd_listevents ( after_id limit )\n\
         The event log (deposit.*, withdrawal.*, coinbase.*), oldest first, with delivery status and last_id.\n\
         1. after_id (numeric, default 0) events after this id. 2. limit (numeric, 1 to 1000, default 100).",
    ),
    (
        "listunspent",
        "listunspent ( minconf maxconf [\"address\",...] include_unsafe )\n\
         Transparent outputs, then (node store) one entry per unspent shielded note; every entry names its pool\n\
         (transparent, sapling, orchard or ironwood). Credit transparent deposits only from pool == \"transparent\" entries.\n\
         1. minconf (numeric, default 1); 0 also lists outputs of unmined transactions (0 confirmations, never spendable).\n\
         2. maxconf (numeric, default 9999999). 3. addresses: \"*\", one address or an array; [] is every address.\n\
         4. include_unsafe (boolean, default true) false leaves out someone else's unmined payments.\n\
         Notes held by an unmined send, an open PCZT or a mempool spend are left out. listunspent_shielded = false: transparent only, no pool.",
    ),
    (
        "z_listunspent",
        "z_listunspent ( minconf maxconf includeWatchonly [\"address\",...] asOfHeight includeHeld )\n\
         Unspent shielded notes in zcashd's shape (node store); only mined notes. With one Bonsai address of this wallet: its coins.\n\
         1. minconf (default 1). 2. maxconf (default 9999999). 3. includeWatchonly (boolean, default false; needed on a watch-only wallet).\n\
         4. addresses (array) filter. 5. asOfHeight: only omitted, null or -1.\n\
         6. includeHeld (boolean, default false) also list notes held by an unmined send, an open PCZT or a mempool spend, with heldBy.\n\
         Errors: -8 a past asOfHeight; -4 on the SDK store.",
    ),
    (
        "zipherd_listpolls",
        "zipherd_listpolls\nOpen coinholder polls with their proposals, and this wallet's Ironwood voting weight at each poll's snapshot (node store).\n\
         voted: whether these coins have voted in it, from any app (yes, no, partly, unknown); voted_here: from this wallet.",
    ),
    (
        "zipherd_vote",
        "zipherd_vote \"round_id\" {\"proposal_id\"|\"others\": option|\"skip\", ...} ( dry_run )\n\
         Casts this wallet's coinholder votes in an open poll from zipherd_listpolls: delegates its Ironwood notes held at the snapshot,\n\
         then votes, in the background (follow with zipherd_votestatus). Needs the unlocked wallet; spends nothing. Node store.\n\
         An option is its index or its text. Every proposal needs an answer (\"others\" gives the rest one); a vote is final.\n\
         dry_run (boolean, default false): check the ballot and show it in words, cast nothing. Call again with the same ballot to resume.",
    ),
    (
        "zipherd_votestatus",
        "zipherd_votestatus ( \"round_id\" )\nProgress of zipherd_vote runs this process started: running, the last run's report and helper share tracking.",
    ),
    (
        "zipherd_notesummary",
        "zipherd_notesummary\nUnspent notes by pool, size bucket and state (spendable, pending, immature, held, and held_by reason), plus transparent outputs. Node store.",
    ),
    (
        "zipherd_importaddresses",
        "zipherd_importaddresses [\"address\",...]\n\
         Records Unified Addresses another wallet (such as zecd) handed out for this wallet's key as handed out by this one, so\n\
         listunspent lists notes there under those exact strings and their indices are not handed out again. Other kinds of address\n\
         are skipped. Answers imported, already_known, skipped, not_ours and kept. Node store.",
    ),
    (
        "validateaddress",
        "validateaddress \"address\"\nisvalid, address, address_type (p2pkh, p2sh, sapling, unified, tex or post_quantum), receiver_types, isscript and ismine (an address made of this wallet's receivers at one diversifier index).",
    ),
    (
        "z_mergetoaddress",
        "z_mergetoaddress [\"fromaddress\",..] \"toaddress\" ( fee transparent_limit shielded_limit \"memo\" \"privacyPolicy\" )\n\
         Merges many notes or UTXOs into one output as an async operation; answers mergingNotes, mergingShieldedValue, remainingNotes,\n\
         remainingShieldedValue, mergingUTXOs, mergingTransparentValue, remainingUTXOs, remainingTransparentValue and opid\n\
         (the SDK store answers only opid). Call again while remaining* is not 0.\n\
         1. fromaddresses (array) ANY_SHIELDED or ANY_ORCHARD (Orchard and Ironwood notes), ANY_IRONWOOD (Ironwood only), this wallet's\n\
            shielded addresses; or ANY_TADDR / this wallet's transparent addresses (non-coinbase UTXOs; coinbase: z_shieldcoinbase).\n\
            Shielded and transparent sources go in separate calls. ANY_SPROUT and ANY_SAPLING are refused.\n\
         2. toaddress (string) for transparent sources a shielded address of this wallet, paid the merged outputs less the fee\n\
            (no change); a TEX address is refused.\n\
         3. fee (numeric) accepted and ignored; the ZIP 317 fee is paid.\n\
         4. transparent_limit (numeric, default 50) 5. shielded_limit (numeric, default 200): inputs one call merges, smallest first,\n\
            never more than one transaction under max_tx_bytes holds; 0 means as many as fit. At most 1,333 UTXOs per call.\n\
         6. memo (hex, optional) not with transparent sources. 7. privacyPolicy (default FullPrivacy) transparent sources need AllowRevealedSenders.\n\
         Honours the Idempotency-Key header. Errors: -6 nothing to merge (or transparent funds not 10 confirmations deep yet), -8 bad argument.",
    ),
    (
        "z_shieldcoinbase",
        "z_shieldcoinbase \"fromaddress\"|\"*\" \"toaddress\"|\"ANY_ORCHARD\" ( fee limit \"memo\" \"privacyPolicy\" )\n\
         Shields mature coinbase, the limit largest outputs, into one shielded payment of their total less the ZIP 317 fee, as an async\n\
         operation; answers shieldingUTXOs, shieldingValue, remainingUTXOs, remainingValue and opid.\n\
         1. fromaddress \"*\" (every legacy transparent address of this wallet), one transparent address or an array of them; or one of\n\
            this wallet's post-quantum (Bonsai) mining addresses: its mature coinbase into Ironwood.\n\
         2. toaddress ANY_ORCHARD (this wallet's internal address), a shielded or Unified Address of this wallet, or another wallet's\n\
            Unified Address with an Orchard receiver.\n\
         3. fee (numeric) accepted and ignored. 4. limit (numeric, default 50; 0 = as many as fit one transaction, at most 1,333).\n\
            From a Bonsai address: default 20, at most what fits max_tx_bytes (30 at 250,000).\n\
         5. memo (hex, optional) refused from a Bonsai address. 6. privacyPolicy (default AllowRevealedSenders) must allow revealed senders.\n\
         Honours the Idempotency-Key header (a retry answers {\"opid\"} alone).\n\
         Errors in this order: arguments (-8, -5), locked (-13), no mature coinbase (-6 \"Could not find any coinbase funds to shield.\").",
    ),
    (
        "z_getbalance",
        "z_getbalance \"address\" ( minconf )\n\
         What one of this wallet's addresses holds at minconf confirmations (default 1): a transparent or Bonsai address its spendable\n\
         coins (immature coinbase excluded); a Unified Address with an Orchard receiver the wallet's spendable shielded funds.\n\
         Errors: -5 invalid or not this wallet's address.",
    ),
    (
        "zipherd_sendstatus",
        "zipherd_sendstatus \"txid\"|\"idempotency-key\"\n\
         A recorded send's state and outcome: unresolved, final_paid (10 confirmations) or final_not_paid (expired; safe to retry with a\n\
         new key), with the backend's last rejection. By txid also key_outcome, paid_txid and replaced_by.",
    ),
    (
        "zipherd_shield",
        "zipherd_shield ( \"fromaddress\"|\"*\" )\nShields every spendable transparent output (deposits and mature coinbase) into this wallet's shielded pool; returns the txid. Honours the Idempotency-Key header.",
    ),
    (
        "zipherd_pqsend",
        "zipherd_pqsend \"transparent\"|\"bonsai\" \"toaddress\"|\"shield\" amount|\"max\" ( minconf )\n\
         Pays from legacy transparent or post-quantum Bonsai coins, from NU8; returns {\"txid\", \"fee\"}.\n\
         2. toaddress, or \"shield\" to move the coins into this wallet's Ironwood pool. 3. amount in ZEC, or \"max\" (as many inputs as fit).\n\
         4. minconf (numeric, default 1, at least 1). Node store. Honours the Idempotency-Key header. Errors: -13 locked, -8 bad argument.",
    ),
    (
        "zipherd_sweepsapling",
        "zipherd_sweepsapling ( maxnotes )\n\
         Moves up to maxnotes (1 to 300, default 50) Sapling notes, largest first, into this wallet's Ironwood pool; returns txid, fee,\n\
         notes, amount, remaining_notes, remaining, dust_notes and dust. Repeat until remaining_notes is 0. Node store; needs zipherd fetch-params.",
    ),
    (
        "zipherd_payout",
        "zipherd_payout [{\"address\":..,\"amount_zat\":n},..] ( {\"idempotency_key\":..,\"dry_run\":bool,\"max_fee_zat\":n,\"max_recipients_per_tx\":n} )\n\
         Pays a batch of recipients across as many transactions as max_tx_bytes needs; returns the batch.\n\
         Recipients: a Unified Address with an Orchard receiver or a transparent address, amount_zat (integer) or amount (ZEC string),\n\
         optional hex memo (shielded only); each address once, up to 10,000. Sapling and TEX recipients are refused.\n\
         idempotency_key (or the Idempotency-Key header) is required; a retry returns the existing batch. dry_run plans without storing.\n\
         max_fee_zat caps the batch's total fees. Node store.",
    ),
    (
        "zipherd_getpayout",
        "zipherd_getpayout \"batch_id\"|\"idempotency_key\"\nA payout batch: its transactions (txid, fee, confirmations), recipients (pending, broadcast, mined, failed, cancelled) and state.",
    ),
    (
        "zipherd_cancelpayout",
        "zipherd_cancelpayout \"batch_id\"|\"idempotency_key\"\nCancels the transactions of a payout batch that were not built yet.",
    ),
    (
        "zipherd_mineraddress",
        "zipherd_mineraddress\nThe wallet's shielded miner address (Orchard-only, at a reserved diversifier index) to set as the node's miner_address. Node store.",
    ),
    (
        "zipherd_miningreport",
        "zipherd_miningreport ( from to )\nBlock rewards, payouts and totals between two heights or YYYY-MM-DD dates (UTC, whole days); omitted bounds are open.",
    ),
    (
        "walletcreatefundedpczt",
        "walletcreatefundedpczt \"fromaddress\" [{\"address\":..,\"amount\":..,\"memo\":\"hex\"},..] ( minconf \"privacyPolicy\" expiryblocks {\"dryrun\":true} )\n\
         An unsigned PCZT for an offline signer (zipherd signpczt); fromaddress and privacyPolicy work as in z_sendmany.\n\
         Its inputs stay held until sendpczt, abandonpczt or expiry. 4. expiryblocks (numeric, 20 to 8064, default 1152).\n\
         5. {\"dryrun\": true} returns inputs, fee, expiry_height and size_estimate, and holds nothing.",
    ),
    ("decodepczt", "decodepczt \"pczt\"\nWhat a PCZT pays, read against this wallet's keys."),
    (
        "sendpczt",
        "sendpczt \"signed-pczt\"\nBroadcasts a PCZT this wallet created, once signed; returns the txid. A send like any other (Idempotency-Key, rebroadcast, zipherd_sendstatus).",
    ),
    ("listpczts", "listpczts\nThe PCZTs this wallet created, newest first."),
    ("getpczt", "getpczt \"txid\"\nAn open PCZT's signer copy, as walletcreatefundedpczt returned it."),
    ("abandonpczt", "abandonpczt \"txid\"\nReleases the inputs of a PCZT that will not be sent."),
    (
        "createwallet",
        "createwallet \"wallet_name\" ( disable_private_keys blank \"passphrase\" avoid_reuse descriptors load_on_startup )\n\
         Creates a named wallet, served at /wallet/<name>. With a seed it needs a passphrase of at least 12 characters (argument 4);\n\
         the recovery phrase is not returned: back up its seed.json. disable_private_keys: watch-only, import a key with z_importviewingkey.\n\
         blank is refused.",
    ),
    ("loadwallet", "loadwallet \"filename\" ( load_on_startup )\nLoads a named wallet from the data directory."),
    (
        "unloadwallet",
        "unloadwallet ( \"wallet_name\" load_on_startup )\nUnloads the named wallet, or the one this request's /wallet/<name> path names.",
    ),
    ("listwallets", "listwallets\nNames of the loaded wallets."),
    ("listwalletdir", "listwalletdir\nEvery wallet on disk, loaded or not."),
    (
        "z_exportviewingkey",
        "z_exportviewingkey ( \"address\" )\nThe wallet's Unified Full Viewing Key; with an address, it must be this wallet's (-5 otherwise).",
    ),
    (
        "z_importviewingkey",
        "z_importviewingkey \"vkey\" ( \"whenkeyisnew\"|\"yes\"|\"no\" startHeight )\n\
         Tracks a Unified Full Viewing Key in an empty watch-only wallet (createwallet with disable_private_keys).\n\
         2. rescan: whenkeyisnew (default) or yes scans from startHeight (default 0, raised to Sapling activation); no starts at the tip.",
    ),
    (
        "getaddressinfo",
        "getaddressinfo \"address\"\nBitcoin Core's address details with receiver_types, ismine and ischange (a change address of this wallet).",
    ),
    (
        "getreceivedbyaddress",
        "getreceivedbyaddress \"address\" ( minconf include_immature_coinbase )\n\
         ZEC received at one of this wallet's addresses with at least minconf confirmations (default 1; 0 adds unmined receipts).\n\
         3. include_immature_coinbase (boolean, default false). This is zecd's third argument, not zcashd's inZat: the answer is ZEC.\n\
         What arrives at the miner address is left out. Errors: -5 invalid address, -4 not this wallet's address.",
    ),
    (
        "listreceivedbyaddress",
        "listreceivedbyaddress ( minconf include_empty include_watchonly \"address_filter\" include_immature_coinbase asOfHeight )\n\
         Per address of this wallet: amount, amountZat, confirmations and txids. 1. minconf (default 1; 0 adds unmined receipts).\n\
         2. include_empty (default false). 3. include_watchonly accepted. 4. address_filter (\"\" is no filter).\n\
         5. include_immature_coinbase (default false). 6. asOfHeight: only omitted, null or -1.",
    ),
    (
        "z_validateaddress",
        "z_validateaddress \"address\"\nzcashd's address details: type, receiver_types, and for a Unified Address its receivers (p2pkh, sapling, orchard); ismine.",
    ),
    (
        "signmessage",
        "signmessage \"t-address\" \"message\"\nSigns with a transparent key of this wallet, Bitcoin Core's message format. Needs the unlocked wallet (-13).",
    ),
    (
        "verifymessage",
        "verifymessage \"t-address\" \"signature\" \"message\"\nWhether signature is that address's signature of message.",
    ),
    (
        "z_listunifiedreceivers",
        "z_listunifiedreceivers \"unified_address\"\nThe receivers a Unified Address carries, each encoded on its own.",
    ),
    (
        "getunconfirmedbalance",
        "getunconfirmedbalance\nShielded funds mined but not yet at the default depth (getbalances' mine.untrusted_pending).",
    ),
    (
        "estimatesmartfee",
        "estimatesmartfee ( conf_target )\nAlways {\"feerate\": 0.00001, \"blocks\": conf_target (default 6)}: fees follow ZIP 317, computed when a transaction is built.",
    ),
    ("estimatefee", "estimatefee\nAlways 0.00001 (the conventional rate); fees follow ZIP 317."),
    ("settxfee", "settxfee amount\nRefused (-8): fees follow ZIP 317 and cannot be set."),
    (
        "waitfornewblock",
        "waitfornewblock ( timeout_ms )\n\
         Waits until the wallet has scanned another block (or a reorg to another block at the same height), then returns {hash, height}.\n\
         timeout in milliseconds; omitted or 0: up to an hour; on timeout the current tip. Negative: -1.",
    ),
    (
        "waitforblockheight",
        "waitforblockheight height ( timeout_ms )\nWaits until the wallet has scanned to height, then returns {hash, height}. Missing height -1, out of range -8. Timeout as waitfornewblock.",
    ),
    (
        "waitforblock",
        "waitforblock \"blockhash\" ( timeout_ms )\nWaits until the wallet's scanned tip is that block, then returns {hash, height}. A hash not 64 hex digits is -8. Timeout as waitfornewblock.",
    ),
    (
        "waitforsync",
        "waitforsync ( timeout_ms )\n\
         Waits (milliseconds; omitted or 0: up to an hour) until the wallet has scanned to the node's tip and fetched every transaction,\n\
         then reports synced, the heights, imported, pending_enhancements and enhanced_through.",
    ),
    ("ping", "ping\nReturns null."),
    (
        "walletpassphrasechange",
        "walletpassphrasechange \"oldpassphrase\" \"newpassphrase\"\nRe-seals the seed under a new passphrase (at least 12 characters), atomically. Errors: -14 wrong passphrase.",
    ),
    ("encryptwallet", "encryptwallet \"passphrase\"\nRefused (-15): zipherd wallets are encrypted when created."),
    ("getrpcinfo", "getrpcinfo\nThe RPC calls running now, with elapsed microseconds."),
    (
        "sendrawtransaction",
        "sendrawtransaction \"hexstring\" ( maxfeerate )\nRelays a transaction built elsewhere through the node; returns its txid. maxfeerate is ignored. -22 if it does not decode.",
    ),
    (
        "z_getaddressforaccount",
        "z_getaddressforaccount account ( [\"receiver_type\", ...] diversifier_index \"mode\" allow_reuse )\n\
         1. account: 0 (a zipherd wallet has one account; another number is -4).\n\
         2. receiver_types: any of \"orchard\", \"sapling\", \"p2pkh\" (default: shielded receivers; from NU8 no Sapling receiver).\n\
         3. diversifier_index (numeric, optional, below 2^88) that index or the next valid one; omitted: the next unused.\n\
         Answers {account, diversifier_index, receiver_types, address}.\n\
         [\"pq\"] alone: the wallet's post-quantum mining address, its Bonsai key 0, the same for every block (from NU8, node store):\n\
            3. diversifier_index 0 or omitted. 4. mode \"regular\" or \"high-volume\" (\"custody\"; must match the wallet's keys).\n\
            5. allow_reuse (boolean) must be true the first time (payments to it are publicly linked). Needs the unlocked wallet the first time.\n\
         mode and allow_reuse are refused without [\"pq\"].",
    ),
    (
        "z_listtransactions",
        "z_listtransactions ( count from includeWatchonly start_height end_height )\n\
         Per-output history with pool, output index and memo: the most recent count (default 10) after skipping from (default 0),\n\
         mined in [start_height, end_height) (unmined ones only without end_height). start_height must be below end_height (-8).",
    ),
    (
        "z_waitforoperation",
        "z_waitforoperation \"operationid\" ( timeout )\n\
         Waits up to timeout seconds (default 120, at most 3600; 0 answers at once) for an operation to finish; returns its status object\n\
         plus finished (false when the timeout passed first; not an error). Does not consume the result.\n\
         Errors: -1 missing id, -8 malformed or unknown id, negative or non-integer timeout.",
    ),
    ("getblockhash", "getblockhash height\nForwarded to the node."),
    ("getblockheader", "getblockheader \"hash\" ( verbose )\nForwarded to the node."),
    ("getrawtransaction", "getrawtransaction \"txid\" ( verbose )\nForwarded to the node."),
    ("getrawmempool", "getrawmempool ( verbose )\nForwarded to the node."),
    ("getmempoolinfo", "getmempoolinfo\nForwarded to the node."),
    (
        "getnetworkinfo",
        "getnetworkinfo\nzipherd's version (zcashd encoding) and subversion (/zipherd:X.Y.Z/); the node's other fields, its own as node_version and node_subversion.",
    ),
    (
        "zipherd_version",
        "zipherd_version\nReturns {version, rev, network}: rev is the source commit, null if the build has none.",
    ),
    ("getpeerinfo", "getpeerinfo\nForwarded to the node."),
    ("getconnectioncount", "getconnectioncount\nForwarded to the node."),
    ("getdifficulty", "getdifficulty\nForwarded to the node."),
    (
        "getmininginfo",
        "getmininginfo\nForwarded to the node, with its getdifficulty as difficulty when the node leaves that out.",
    ),
    ("getblock", "getblock \"hash|height\" ( verbosity )\nForwarded to the node."),
    ("getblocksubsidy", "getblocksubsidy ( height )\nForwarded to the node."),
    (
        "getblocktemplate",
        "getblocktemplate ( {\"longpollid\":\"id\",...} )\n\
         Forwarded to the node, which must be set up for mining (Zakura and Zebra: mining.miner_address). The block reward goes where\n\
         the node's settings say, not to this wallet unless they name its address. With longpollid, waits up to an hour for new work.",
    ),
    ("getnetworksolps", "getnetworksolps ( blocks height )\nForwarded to the node."),
    ("getnetworkhashps", "getnetworkhashps ( blocks height )\nForwarded to the node."),
    (
        "submitblock",
        "submitblock \"hexdata\"\nForwarded to the node. Returns null when it accepts the block, else its reason (\"rejected\", \"duplicate\", ...).",
    ),
    (
        "getbalance",
        "getbalance ( \"*\" minconf include_watchonly inZat )\n\
         What a default send can spend: shielded (Orchard/Ironwood) funds only. Transparent and Bonsai funds are in getbalances.\n\
         1. \"*\" or null. 2. minconf (numeric, default: the send depths); 0 adds the change of this wallet's unmined sends.\n\
         3. include_watchonly accepted. 4. inZat (boolean, default false) answer integer zatoshis.",
    ),
    (
        "getbalances",
        "getbalances\n\
         mine (shielded: trusted, untrusted_pending, immature, unspendable_sapling), transparent (trusted, untrusted_pending, immature),\n\
         post_quantum (trusted, untrusted_pending, key_profile, discovery) and, on the node store, held: what unmined sends,\n\
         open PCZTs and mempool spends hold, in no other bucket. Amounts in ZEC.",
    ),
    (
        "z_gettotalbalance",
        "z_gettotalbalance ( minconf includeWatchonly )\n\
         zcashd's {transparent, private, total} as decimal strings: every unspent output with at least minconf confirmations (default 1;\n\
         0 adds unmined ones), change and small outputs included; immature coinbase and Sapling notes left out. transparent includes Bonsai.\n\
         A watch-only wallet reports 0 unless includeWatchonly is true.",
    ),
    ("getbestblockhash", "getbestblockhash\nHash of the wallet's scanned tip (-28 before the first scan)."),
    (
        "getblockchaininfo",
        "getblockchaininfo\nThe wallet's view of the chain in zcashd's shape; initialblockdownload stays true until the wallet has scanned to the node's tip and fetched every transaction.",
    ),
    ("getblockcount", "getblockcount\nThe wallet's scanned height."),
    (
        "getnewaddress",
        "getnewaddress ( \"label\" \"address_type\" )\n\
         A fresh deposit address. label is ignored. address_type: \"unified\" (default),\n\
         \"transparent\" (also \"legacy\", \"p2pkh\"), or \"bonsai\" (also \"pq\"; a post-quantum address, from NU8, needs the unlocked wallet: -13).",
    ),
    (
        "getwalletinfo",
        "getwalletinfo\nzcashd's and Bitcoin Core's wallet fields: balances, txcount, unlocked_until, enhanced_through and scanning (false, or {duration, progress}).",
    ),
    (
        "getinfo",
        "getinfo\nzcashd's summary: version, build, subversion, walletversion, balance (as getbalance), blocks (scanned height), keypoolsize, unlocked_until;\nprotocolversion, connections, difficulty and relayfee from the node. Takes no arguments.",
    ),
    (
        "z_listreceivedbyaddress",
        "z_listreceivedbyaddress \"address\" ( minconf asOfHeight )\n\
         Every payment received at one of this wallet's addresses, spent or not (pool, txid, amount, amountZat, memo, outindex,\n\
         confirmations, blockheight, change). minconf default 1. asOfHeight only omitted, null or -1. Node store.\n\
         Errors: -5 not this wallet's address (or one mixing its receivers with others').",
    ),
    (
        "z_viewtransaction",
        "z_viewtransaction \"txid\"\nThe notes of ours a wallet transaction spends and the shielded outputs this wallet can read (value, valueZat, memo, outgoing). Node store.",
    ),
    (
        "z_getbalanceforaccount",
        "z_getbalanceforaccount account ( minconf asOfHeight )\n\
         Spendable zatoshis per pool ({\"pools\": {transparent, sapling, orchard: {valueZat}}, \"minimum_confirmations\"}); Ironwood counts\n\
         under orchard, Bonsai under transparent. account must be 0. minconf default 1. asOfHeight only omitted, null or -1. Node store.",
    ),
    (
        "z_getnotescount",
        "z_getnotescount ( minconf asOfHeight )\nNotes per pool, spent or not, Ironwood under orchard (sprout is 0). minconf default 1. asOfHeight only omitted, null or -1. Node store.",
    ),
    (
        "z_getnewaccount",
        "z_getnewaccount\nReturns {\"account\": 0} once: a zipherd wallet has one account; later calls are refused (-4). Use createwallet for separate funds.",
    ),
    (
        "listaddresses",
        "listaddresses\nThis wallet's addresses, grouped as zcashd groups them, Bonsai addresses under post_quantum. Node store.",
    ),
    (
        "lockunspent",
        "lockunspent unlock ( [{\"txid\":\"txid\",\"vout\":n},...] )\n\
         Locks (unlock false) or unlocks (true) transparent outputs, Bonsai coins included, so input selection, listunspent and\n\
         z_getbalanceforaccount leave them alone. In memory only: a restart clears them. lockunspent true alone unlocks every output.",
    ),
    ("listlockunspent", "listlockunspent\nThe outputs lockunspent locked, as [{txid, vout}]."),
    (
        "help",
        "help ( \"command\" )\nWithout an argument, one line per method; with one, that method's arguments, defaults and errors.",
    ),
    ("stop", "stop\nShuts zipherd down cleanly."),
    ("uptime", "uptime\nSeconds since zipherd started."),
];

async fn call(state: &Arc<AppState>, ctx: &Ctx, method: &str, params: &[Value]) -> RpcResult {
    let _active = crate::parity_rpc::Active::enter(method);
    if let Some(p) = ctx.principal.as_ref().filter(|p| !p.may_call(method)) {
        // The name is the caller's text: quoted and cut, so it cannot forge log lines.
        let shown: String = method.chars().take(64).collect();
        tracing::warn!("RPC user {} may not call {shown:?}", p.user);
        return Err(RpcError::new(
            code::METHOD_NOT_FOUND,
            format!("Method not found: {method} (not allowed for this credential)"),
        ));
    }
    if state.config.is_watch_only()
        && (SENDING_METHODS.contains(&method)
            || matches!(method, "walletpassphrase" | "walletpassphrasechange" | "encryptwallet" | "signmessage"))
    {
        return Err(RpcError::new(code::WALLET_ERROR, "Error: Private keys are disabled for this wallet"));
    }
    match method {
        "walletpassphrase" => send_rpc::walletpassphrase(state, params).await,
        "walletlock" => send_rpc::walletlock(state).await,
        "walletpassphrasechange" => send_rpc::walletpassphrasechange(state, params).await,
        // Seeds are encrypted when the wallet is created.
        "encryptwallet" => {
            Err(RpcError::new(-15, "Error: running with an encrypted wallet, but encryptwallet was called."))
        }
        "sendtoaddress" => send_rpc::sendtoaddress(state, ctx, params).await,
        "walletcreatefundedpczt" => crate::pczt_rpc::walletcreatefundedpczt(state, params).await,
        "decodepczt" => crate::pczt_rpc::decodepczt(state, params).await,
        "sendpczt" => crate::pczt_rpc::sendpczt(state, ctx, params).await,
        "listpczts" => crate::pczt_rpc::listpczts(state).await,
        "getpczt" => crate::pczt_rpc::getpczt(state, params).await,
        "abandonpczt" => crate::pczt_rpc::abandonpczt(state, params).await,
        "sendmany" => send_rpc::sendmany(state, ctx, params).await,
        "z_sendmany" => send_rpc::z_sendmany(state, ctx, params).await,
        "z_getoperationstatus" => send_rpc::z_getoperationstatus(state, params).await,
        "z_getoperationresult" => send_rpc::z_getoperationresult(state, params).await,
        "z_listoperationids" => send_rpc::z_listoperationids(state, params).await,
        "validateaddress" => transparent_rpc::validateaddress(state, params).await,
        "listunspent" => transparent_rpc::listunspent(state, params).await,
        "z_listunspent" => crate::notes_rpc::z_listunspent(state, params).await,
        "z_getbalance" => crate::pq_mining_rpc::z_getbalance(state, params).await,
        "zipherd_notesummary" => crate::notes_rpc::zipherd_notesummary(state, params).await,
        "zipherd_listpolls" => crate::vote_rpc::zipherd_listpolls(state, params).await,
        "zipherd_vote" => crate::vote_rpc::zipherd_vote(state, params).await,
        "zipherd_votestatus" => crate::vote_rpc::zipherd_votestatus(state, params).await,
        "zipherd_importaddresses" => crate::notes_rpc::zipherd_importaddresses(state, params).await,
        "z_shieldcoinbase" => transparent_rpc::z_shieldcoinbase(state, ctx, params).await,
        "z_mergetoaddress" => send_rpc::z_mergetoaddress(state, ctx, params).await,
        "createwallet" => wallet_rpc::createwallet(state, params).await,
        "loadwallet" => wallet_rpc::loadwallet(state, params).await,
        "unloadwallet" => wallet_rpc::unloadwallet(state, params).await,
        "listwallets" => wallet_rpc::listwallets(state).await,
        "listwalletdir" => wallet_rpc::listwalletdir(state),
        "z_importviewingkey" => wallet_rpc::z_importviewingkey(state, params).await,
        "z_exportviewingkey" => wallet_rpc::z_exportviewingkey(state, params).await,
        "getaddressinfo" => extra_rpc::getaddressinfo(state, params).await,
        "getreceivedbyaddress" => history_rpc::getreceivedbyaddress(state, params).await,
        "listreceivedbyaddress" => history_rpc::listreceivedbyaddress(state, params).await,
        "z_validateaddress" => extra_rpc::z_validateaddress(state, params).await,
        "signmessage" => crate::message_rpc::signmessage(state, params).await,
        "verifymessage" => crate::message_rpc::verifymessage(state, params),
        "z_listunifiedreceivers" => extra_rpc::z_listunifiedreceivers(state, params),
        "getunconfirmedbalance" => extra_rpc::getunconfirmedbalance(state).await,
        "estimatesmartfee" => extra_rpc::estimatesmartfee(params),
        "estimatefee" => Ok(json!(0.00001)),
        "settxfee" => extra_rpc::settxfee(),
        "waitfornewblock" => extra_rpc::waitfornewblock(state, params).await,
        "waitforblockheight" => extra_rpc::waitforblockheight(state, params).await,
        "waitforblock" => extra_rpc::waitforblock(state, params).await,
        "z_waitforoperation" => extra_rpc::z_waitforoperation(state, params).await,
        "getnetworkinfo" => extra_rpc::getnetworkinfo(state).await,
        "zipherd_version" => extra_rpc::zipherd_version(state),
        m if extra_rpc::NODE_METHODS.contains(&m) => extra_rpc::forward_to_node(state, m, params).await,
        "zipherd_shield" => transparent_rpc::zipherd_shield(state, ctx, params).await,
        "zipherd_pqsend" => crate::pq_rpc::zipherd_pqsend(state, ctx, params).await,
        "zipherd_sweepsapling" => crate::sapling_rpc::zipherd_sweepsapling(state, ctx, params).await,
        "zipherd_sendstatus" => send_rpc::zipherd_sendstatus(state, params).await,
        "zipherd_payout" => crate::mining_rpc::zipherd_payout(state, ctx, params).await,
        "zipherd_getpayout" => crate::mining_rpc::zipherd_getpayout(state, params).await,
        "zipherd_cancelpayout" => crate::mining_rpc::zipherd_cancelpayout(state, params).await,
        "zipherd_mineraddress" => crate::mining_rpc::zipherd_mineraddress(state).await,
        "zipherd_miningreport" => crate::mining_rpc::zipherd_miningreport(state, params).await,
        "getinfo" => crate::compat_rpc::getinfo(state, params).await,
        "z_listreceivedbyaddress" => crate::compat_rpc::z_listreceivedbyaddress(state, params).await,
        "z_viewtransaction" => crate::compat_rpc::z_viewtransaction(state, params).await,
        "z_getbalanceforaccount" => crate::compat_rpc::z_getbalanceforaccount(state, params).await,
        "z_getnotescount" => crate::compat_rpc::z_getnotescount(state, params).await,
        "z_getnewaccount" => crate::compat_rpc::z_getnewaccount(state, params).await,
        "listaddresses" => crate::compat_rpc::listaddresses(state, params).await,
        "lockunspent" => crate::compat_rpc::lockunspent(state, params).await,
        "listlockunspent" => crate::compat_rpc::listlockunspent(state, params).await,
        "listtransactions" => history_rpc::listtransactions(state, params).await,
        "gettransaction" => history_rpc::gettransaction(state, params).await,
        "listsinceblock" => history_rpc::listsinceblock(state, params).await,
        "zipherd_listevents" => zipherd_listevents(state, params),
        "help" => help(params),
        "ping" => Ok(Value::Null),
        "getrpcinfo" => crate::parity_rpc::getrpcinfo(),
        "waitforsync" => crate::parity_rpc::waitforsync(state, params).await,
        "sendrawtransaction" => crate::parity_rpc::sendrawtransaction(state, params).await,
        "z_getaddressforaccount" => crate::parity_rpc::z_getaddressforaccount(state, params).await,
        "z_listtransactions" => crate::parity_rpc::z_listtransactions(state, params).await,
        "uptime" => Ok(json!(state.started.elapsed().as_secs())),
        "stop" => {
            let _ = state.shutdown.send(true);
            Ok(json!("zipherd stopping"))
        }
        "getblockcount" => Ok(json!(u32::from(scanned_height(state).await?))),
        "getbestblockhash" => {
            let h = scanned_height(state).await?;
            let hash = with_w(state, move |w| w.block_hash_hex(u32::from(h))).await?;
            hash.map(Value::from).ok_or_else(|| RpcError::new(code::IN_WARMUP, "Best block hash not known yet"))
        }
        "getblockchaininfo" => blockchain_info(state).await,
        "getwalletinfo" => wallet_info(state).await,
        "getnewaddress" => {
            let addr = match params.get(1).and_then(Value::as_str) {
                None | Some("unified") => {
                    let tip = node_tip(state).await;
                    issue_address(state, move |w| {
                        if let Some(t) = tip {
                            w.set_node_tip(t);
                        }
                        w.new_address()
                    })
                    .await?
                }
                Some("transparent" | "legacy" | "p2pkh") => {
                    issue_transparent(state, |w| w.new_transparent_address()).await?
                }
                Some("bonsai" | "pq" | "post_quantum") => {
                    let Some(seed) = state.keystore.seed().await else {
                        return Err(RpcError::new(
                            code::UNLOCK_NEEDED,
                            "Error: Please enter the wallet passphrase with walletpassphrase first.",
                        ));
                    };
                    // A restore whose discovery never ran (the wallet was
                    // unlocked before NU8): run it first, or the seed's
                    // funded keys would be handed out again as new.
                    if let Some(h) = state.backend.handle() {
                        let due = {
                            let s = h.store.lock().await;
                            match s.account_of(&h.owner) {
                                Some(a) => crate::lean_pq::discovery_due(&s, a)
                                    .map_err(|e| RpcError::new(code::WALLET_ERROR, format!("{e:#}")))?,
                                None => false,
                            }
                        };
                        if due {
                            send_rpc::start_pq_discovery(state).await;
                        }
                        // Discovery runs after every unlock; until a wallet
                        // has a Bonsai key it decides the key profile, so the
                        // address waits for it rather than failing.
                        let account = h.store.lock().await.account_of(&h.owner);
                        if let Some(a) = account {
                            crate::lean_pq::wait_for_hand_out(&h.store, a, crate::lean_pq::HAND_OUT_WAIT)
                                .await
                                .map_err(|e| RpcError::new(code::WALLET_ERROR, format!("{e:#}")))?;
                        }
                    }
                    with_w(state, move |w| w.new_pq_address(&seed)).await?
                }
                Some(t) => {
                    return Err(RpcError::new(
                        code::INVALID_PARAMETER,
                        format!("Unknown address type '{t}'; supported: unified, transparent (legacy), bonsai"),
                    ));
                }
            };
            Ok(json!(addr))
        }
        "getbalance" => {
            if let Some(d) = params.first()
                && !(d.is_null() || d.as_str() == Some("*"))
            {
                return Err(RpcError::new(
                    code::INVALID_PARAMETER,
                    "dummy first argument must be excluded or set to \"*\"",
                ));
            }
            // minconf 0 (zcashd): also the wallet's own unconfirmed funds, i.e.
            // the change of its unmined sends (`pending` at depth 1); never
            // payments from others still in the mempool.
            let minconf = opt_u32(params, 1, "minconf")?;
            let policy = wallet::confirmations_policy(minconf.map(|m| m.max(1)))
                .map_err(|e| RpcError::new(code::INVALID_PARAMETER, e.to_string()))?;
            // zcashd's fourth argument: the amount in zatoshis, as an integer.
            let in_zat = match params.get(3) {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "inZat must be a boolean")),
            };
            let b = with_w(state, move |w| w.balances(policy)).await?;
            let zat = getbalance_zat(&b, minconf == Some(0));
            if in_zat { Ok(json!(zat.into_u64())) } else { Ok(json!(wallet::zec_amount(zat))) }
        }
        "z_gettotalbalance" => z_gettotalbalance(state, params).await,
        "getbalances" => {
            let b = with_w(state, |w| w.balances(wallet::confirmations_policy(None)?)).await?;
            let mut out = json!({"mine": {
                "trusted": wallet::zec_amount(b.spendable),
                "untrusted_pending": wallet::zec_amount(b.pending),
                "immature": wallet::zec_amount(b.immature),
                // Node store: Sapling notes zipherd does not spend, in
                // neither of the above.
                "unspendable_sapling": wallet::zec_amount(b.unspendable_sapling),
            },
            "transparent": {
                "trusted": wallet::zec_amount(b.transparent_spendable),
                "untrusted_pending": wallet::zec_amount(b.transparent_pending),
                "immature": wallet::zec_amount(b.transparent_immature),
            },
            "post_quantum": {
                "trusted": wallet::zec_amount(b.pq_spendable),
                "untrusted_pending": wallet::zec_amount(b.pq_pending),
                "key_profile": b.pq_profile,
                "discovery": b.pq_discovery,
                "other_profile_funded": b.pq_other_profile_funded,
            }});
            // Node store: inputs of transactions not mined yet, in none of
            // the buckets above (an unmined send's change is untrusted_pending).
            if let Some(h) = b.held {
                let z = |v: u64| wallet::zec_amount(zcash_protocol::value::Zatoshis::const_from_u64(v));
                out["held"] = json!({
                    "total": z(h.total()),
                    "unmined_sends": z(h.unmined_sends),
                    "pczt": z(h.pczt),
                    "mempool": z(h.mempool),
                });
            }
            Ok(out)
        }
        _ => Err(RpcError::new(code::METHOD_NOT_FOUND, "Method not found")),
    }
}

/// zcashd's `FormatMoney`: ZEC with up to 8 decimals, trailing zeros trimmed
/// to at least two ("0.00", "1.50", "0.0005").
fn format_money(zat: u64) -> String {
    let mut s = format!("{}.{:08}", zat / 100_000_000, zat % 100_000_000);
    while s.ends_with('0') && s.len() - s.find('.').expect("a point") > 3 {
        s.pop();
    }
    s
}

/// `z_gettotalbalance ( minconf includeWatchonly )`, for scripts written for
/// zcashd: `{"transparent", "private", "total"}` as decimal strings. As in
/// zcashd: every unspent output with at least `minconf` confirmations
/// (default 1), change, small outputs and Sapling notes included (zipherd
/// does not spend Sapling; `getbalances` reports it as
/// `mine.unspendable_sapling`), immature coinbase and outputs our unmined
/// transactions spend left out; `minconf` 0 adds the
/// outputs of unmined transactions to us. `transparent` includes Bonsai
/// coins (from NU8). A wallet without spending keys reports zero
/// unless `includeWatchonly` is true. On the SDK store it falls back to
/// `getbalances`' spendable funds at `minconf` (at least 1).
async fn z_gettotalbalance(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    if params.len() > 2 {
        return Err(RpcError::new(code::INVALID_PARAMETER, "z_gettotalbalance ( minconf includeWatchonly )"));
    }
    let minconf = opt_u32(params, 0, "minconf")?.unwrap_or(1);
    let include_watchonly = match params.get(1) {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "includeWatchonly must be a boolean")),
    };
    let (transparent, private) = if state.config.is_watch_only() && !include_watchonly {
        (0, 0)
    } else {
        with_w(state, move |w| match w.total_balance(minconf)? {
            Some(t) => Ok(t),
            None => {
                let b = w.balances(wallet::confirmations_policy(Some(minconf.max(1)))?)?;
                Ok((b.transparent_spendable.into_u64() + b.pq_spendable.into_u64(), b.spendable.into_u64()))
            }
        })
        .await?
    };
    Ok(json!({
        "transparent": format_money(transparent),
        "private": format_money(private),
        "total": format_money(transparent + private),
    }))
}

/// `zipherd_listevents ( after_id limit )` → events after `after_id`, oldest
/// first, plus delivery status: the pull side of webhooks, so a receiver that
/// was down catches up from its last processed id.
fn zipherd_listevents(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let after = match params.first() {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_i64()
            .filter(|n| *n >= 0)
            .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "after_id must be a non-negative integer"))?,
    };
    let limit = match params.get(1) {
        None | Some(Value::Null) => 100,
        Some(v) => v
            .as_u64()
            .filter(|n| (1..=1000).contains(n))
            .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, "limit must be 1-1000"))? as usize,
    };
    let ev = state.events.lock().map_err(|_| RpcError::new(code::MISC_ERROR, "event log poisoned"))?;
    let network = state.config.chain.bitcoind_name();
    let events: Vec<Value> =
        ev.list(after, limit)?.into_iter().map(|(_, p)| crate::notify::with_network(p, network)).collect();
    Ok(json!({
        "events": events,
        "last_id": ev.last_id()?,
        "deliveries": ev.delivery_status()?,
    }))
}

/// Whether `m` is a method zipherd serves (for allowlist validation).
pub(crate) fn is_known_method(m: &str) -> bool {
    METHODS.iter().any(|(n, _)| *n == m) || extra_rpc::NODE_METHODS.contains(&m)
}

fn help(params: &[Value]) -> RpcResult {
    match params.first().and_then(Value::as_str) {
        // One line per method: its signature; `help "method"` has the rest.
        None => Ok(json!(METHODS.iter().map(|(_, h)| h.lines().next().unwrap_or(h)).collect::<Vec<_>>().join("\n"))),
        Some(m) => METHODS
            .iter()
            .find(|(name, _)| *name == m)
            .map(|(_, h)| json!(h))
            .ok_or_else(|| RpcError::new(code::MISC_ERROR, format!("help: unknown command: {m}"))),
    }
}

fn opt_u32(params: &[Value], idx: usize, name: &str) -> Result<Option<u32>, RpcError> {
    match params.get(idx) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| RpcError::new(code::TYPE_ERROR, format!("{name} must be a non-negative integer"))),
    }
}

/// Run `f` on the wallet's store (SDK or lean, see `wstore`).
pub(crate) async fn with_w<T, F>(state: &Arc<AppState>, f: F) -> Result<T, RpcError>
where
    T: Send + 'static,
    F: Fn(&mut dyn crate::wstore::WalletOps) -> Result<T> + Send + 'static,
{
    crate::wstore::with(&state.config, &state.backend, f).await.map_err(RpcError::from)
}

/// Issue an address with `f`, never below what this wallet issued before
/// (marks in zipherd's service database, which a rebuilt node store does
/// not have), and record what it issued.
pub(crate) async fn issue_address<T, F>(state: &Arc<AppState>, f: F) -> Result<T, RpcError>
where
    T: Send + 'static,
    F: Fn(&mut dyn crate::wstore::WalletOps) -> Result<T> + Send + 'static,
{
    let poisoned = || RpcError::from(anyhow::anyhow!("store poisoned"));
    let (shielded, transparent) = {
        let st = state.store.lock().map_err(|_| poisoned())?;
        (st.address_mark("shielded")?, st.address_mark("transparent")?)
    };
    let transparent = u32::try_from(transparent).unwrap_or(u32::MAX);
    let (out, marks) = with_w(state, move |w| {
        w.set_address_floor(shielded, transparent);
        let out = f(w)?;
        Ok((out, w.address_marks()?))
    })
    .await?;
    let st = state.store.lock().map_err(|_| poisoned())?;
    st.raise_address_mark("shielded", marks.0)?;
    st.raise_address_mark("transparent", u128::from(marks.1))?;
    Ok(out)
}

/// Issue with `f` a transparent deposit address, or the next index of an
/// address kind that may carry one, as [`issue_address`] does. While the
/// wallet's history lags its scan (a backlog, or the moment between a pass's
/// scan and its history step), a deposit address paid and swept before
/// shows only in history, so the candidate is first checked with the node's
/// address index (see [`skip_paid_with`]). Check and issue run in one turn
/// of the store's transparent-issuance lock, so concurrent requests cannot
/// issue an address none of them checked. With history caught up the check
/// is one look at the store and the node is not asked.
pub(crate) async fn issue_transparent<T, F>(state: &Arc<AppState>, f: F) -> Result<T, RpcError>
where
    T: Send + 'static,
    F: Fn(&mut dyn crate::wstore::WalletOps) -> Result<T> + Send + 'static,
{
    match (state.backend.handle(), crate::chain::Backend::from_config(&state.config)?) {
        (Some(_), crate::chain::Backend::Node(client)) => issue_transparent_with(state, &client, f).await,
        _ => issue_address(state, f).await,
    }
}

/// [`issue_transparent`], asking `node`.
pub(crate) async fn issue_transparent_with<T, F>(
    state: &Arc<AppState>,
    node: &dyn crate::lean_h::TxSource,
    f: F,
) -> Result<T, RpcError>
where
    T: Send + 'static,
    F: Fn(&mut dyn crate::wstore::WalletOps) -> Result<T> + Send + 'static,
{
    let Some(handle) = state.backend.handle() else { return issue_address(state, f).await };
    let _turn = handle.taddr_issue.clone().lock_owned().await;
    skip_paid_with(state, node).await?;
    issue_address(state, f).await
}

/// While history lags the scan, check the next deposit address with the
/// node's address index; one with any history is marked used and the next
/// one checked. Called by [`issue_transparent_with`] under its lock.
pub(crate) async fn skip_paid_with(state: &Arc<AppState>, node: &dyn crate::lean_h::TxSource) -> Result<(), RpcError> {
    let floor = {
        let st = state.store.lock().map_err(|_| RpcError::from(anyhow::anyhow!("store poisoned")))?;
        (st.address_mark("shielded")?, u32::try_from(st.address_mark("transparent")?).unwrap_or(u32::MAX))
    };
    let limit = crate::wallet::gap_limits().external();
    for _ in 0..limit {
        let candidate = with_w(state, move |w| {
            w.set_address_floor(floor.0, floor.1);
            w.next_transparent_candidate()
        })
        .await?;
        let Some((address, scanned)) = candidate else { return Ok(()) };
        let seen = node
            .address_txids(std::slice::from_ref(&address), 1, scanned)
            .await
            .map_err(|e| RpcError::from(e.context("checking the next deposit address with the node")))?;
        if seen.is_empty() {
            return Ok(());
        }
        tracing::info!("deposit address {address} has history the wallet has not fetched yet: not handing it out");
        with_w(state, move |w| w.mark_transparent_used(&address)).await?;
    }
    Err(RpcError::new(
        code::WALLET_ERROR,
        format!(
            "the next {limit} deposit addresses all have history on the node that the wallet has not fetched yet; \
             retry once its history has caught up (getwalletinfo scanning.history_height)"
        ),
    ))
}

/// The node's chain tip, for ZIP 219's decision on Sapling receivers in a
/// new address: the sync's last view, or before the first pass (when the
/// store may have no tip yet) the node's answer. `None` if the node cannot
/// say; the store's own tip then decides.
pub(crate) async fn node_tip(state: &Arc<AppState>) -> Option<u32> {
    let seen = state.status.read().await.node_tip;
    node_tip_or_ask(seen, &state.config).await
}

async fn node_tip_or_ask(seen: Option<BlockHeight>, config: &crate::config::Config) -> Option<u32> {
    if let Some(t) = seen {
        return Some(u32::from(t));
    }
    let backend = crate::chain::Backend::from_config(config).ok()?;
    match tokio::time::timeout(std::time::Duration::from_secs(5), backend.tip()).await {
        Ok(Ok(t)) => Some(u32::from(t)),
        Ok(Err(e)) => {
            tracing::warn!("asking the node for its tip before the first sync failed: {e:#}");
            None
        }
        Err(_) => {
            tracing::warn!("asking the node for its tip before the first sync timed out");
            None
        }
    }
}

/// The height a send's confirmations and finality are counted from: the
/// wallet's own scanned height, as the event and webhook path counts them
/// (`notify::scan`), never the node's tip. The node can be ahead of what the
/// wallet has processed, a reorg included, so counting from its tip could
/// report a payment final early. Below the node's tip when that is lower (a
/// reorg onto a shorter chain the wallet has not followed yet). `None` before
/// the wallet has scanned anything.
pub(crate) async fn confirmation_tip(state: &Arc<AppState>) -> Result<Option<u32>, RpcError> {
    let scanned = with_w(state, |w| w.scanned_height()).await?;
    let node = state.status.read().await.node_tip.map(u32::from);
    Ok(match (scanned, node) {
        (Some(s), Some(n)) => Some(s.min(n)),
        (s, _) => s,
    })
}

async fn scanned_height(state: &Arc<AppState>) -> Result<BlockHeight, RpcError> {
    with_w(state, |w| Ok(w.scanned_height()?.map(BlockHeight::from_u32)))
        .await?
        .ok_or_else(|| RpcError::new(code::IN_WARMUP, "Wallet has not scanned any blocks yet"))
}

/// zcashd's `getblockchaininfo.upgrades` and `.consensus` for `network` at
/// `height`: upgrades keyed by branch id in lowercase hex, each
/// `{name, activationheight, status}`, and the branch ids of the tip and the
/// next block (the one new transactions are built for).
fn upgrades_json(network: &crate::net::Network, height: u32) -> (Value, Value) {
    use zcash_protocol::consensus::{BranchId, NetworkUpgrade, Parameters};
    let name = |nu: NetworkUpgrade| match nu {
        NetworkUpgrade::Overwinter => "Overwinter",
        NetworkUpgrade::Sapling => "Sapling",
        NetworkUpgrade::Blossom => "Blossom",
        NetworkUpgrade::Heartwood => "Heartwood",
        NetworkUpgrade::Canopy => "Canopy",
        NetworkUpgrade::Nu5 => "NU5",
        NetworkUpgrade::Nu6 => "NU6",
        NetworkUpgrade::Nu6_1 => "NU6.1",
        NetworkUpgrade::Nu6_2 => "NU6.2",
        NetworkUpgrade::Nu6_3 => "NU6.3",
        NetworkUpgrade::Nu7 => "NU7",
        NetworkUpgrade::Nu8 => "NU8",
        #[allow(unreachable_patterns)]
        _ => "unknown",
    };
    let mut upgrades = serde_json::Map::new();
    for (nu, _) in crate::net::UPGRADES {
        let Some(at) = network.activation_height(nu).map(u32::from) else { continue };
        upgrades.insert(
            format!("{:08x}", u32::from(nu.branch_id())),
            json!({
                "name": name(nu),
                "activationheight": at,
                "status": if height >= at { "active" } else { "pending" },
            }),
        );
    }
    let branch = |h: u32| format!("{:08x}", u32::from(BranchId::for_height(network, BlockHeight::from_u32(h))));
    (Value::Object(upgrades), json!({ "chaintip": branch(height), "nextblock": branch(height.saturating_add(1)) }))
}

/// `getblockchaininfo`: the wallet's view of the chain, in the shape zcashd
/// and zecd return. `blocks` is the scanned height, `headers` (and
/// `estimatedheight`) the node's tip. `initialblockdownload` stays true
/// (and `initial_block_download_complete` false) until the wallet has
/// scanned to the tip *and* fetched every transaction the scan found, so a
/// wallet still completing its history never looks ready. A wallet does not
/// check proof of work or keep the chain: `difficulty` is 1 and
/// `size_on_disk` 0, as in zecd.
async fn blockchain_info(state: &Arc<AppState>) -> RpcResult {
    let scanned = with_w(state, |w| Ok(w.scanned_height()?.map(BlockHeight::from_u32))).await?;
    let status = state.status.read().await.clone();
    let blocks = scanned.map(u32::from).unwrap_or(0);
    let headers = status.node_tip.map(u32::from).unwrap_or(blocks);
    let best = match scanned {
        Some(h) => with_w(state, move |w| w.block_hash_hex(u32::from(h))).await?,
        None => None,
    };
    let progress = if headers == 0 { 0.0 } else { (blocks as f64 / headers as f64).min(1.0) };
    let ibd = scanned.is_none() || headers.saturating_sub(blocks) > 1 || status.fetching_transactions;
    let (upgrades, consensus) = upgrades_json(&state.config.chain.network(), headers);
    Ok(json!({
        "chain": state.config.chain.bitcoind_name(),
        "blocks": blocks,
        "headers": headers,
        "estimatedheight": headers,
        "bestblockhash": best.unwrap_or_default(),
        "difficulty": 1.0,
        "verificationprogress": progress,
        "initialblockdownload": ibd,
        "initial_block_download_complete": !ibd,
        "size_on_disk": 0,
        "pruned": false,
        "upgrades": upgrades,
        "consensus": consensus,
        "warnings": status.warnings(&state.wallet_name, &crate::net::node_rules()),
    }))
}

/// Bitcoin Core's `walletversion` for a current wallet (FEATURE_LATEST), as
/// zcashd-compatible servers report it.
pub(crate) const WALLET_VERSION: u32 = 169_900;

/// `getwalletinfo`: Bitcoin Core's and zcashd's fields, with `scanning` as
/// `{duration, progress}` while the wallet catches up and `false` when synced.
async fn wallet_info(state: &Arc<AppState>) -> RpcResult {
    let (balances, scanned, complete, txcount) = with_w(state, |w| {
        Ok((
            w.balances(wallet::confirmations_policy(None)?)?,
            w.scanned_height()?.map(BlockHeight::from_u32),
            w.history_height()?,
            w.tx_count()?,
        ))
    })
    .await?;
    let (tip, fetching, remaining, stalled, duration) = {
        let s = state.status.read().await;
        (s.node_tip, s.fetching_transactions, s.hist_remaining, s.hist_stalled_passes, s.scan_duration())
    };
    let scanning = match (scanned, tip) {
        (Some(s), Some(t)) if s < t => {
            json!({"duration": duration, "progress": u32::from(s) as f64 / u32::from(t) as f64})
        }
        // The first scan has started (the node's tip is known, sync's clock
        // runs) but no block is scanned yet.
        (None, Some(_)) => json!({"duration": duration, "progress": 0.0}),
        // Blocks are scanned; full transactions found in them are still being
        // fetched (on the node store, a backlog fetched over several passes).
        _ if fetching => {
            let mut v = json!({"duration": duration, "progress": 1.0, "fetching_transactions": true});
            if remaining > 0 {
                v["remaining_transactions"] = json!(remaining);
                // History (listtransactions, z_listtransactions ranges) is
                // complete up to here; read above it again later.
                v["history_height"] = json!(complete);
            }
            if stalled > 0 {
                v["stalled_passes"] = json!(stalled);
            }
            v
        }
        _ => json!(false),
    };
    Ok(json!({
        "walletname": state.wallet_name,
        "walletversion": WALLET_VERSION,
        "format": "sqlite",
        "balance": wallet::zec_amount(balances.spendable),
        "unconfirmed_balance": wallet::zec_amount(balances.pending),
        "immature_balance": wallet::zec_amount(balances.immature),
        "txcount": txcount,
        // Addresses are derived on demand: there is no pool of pregenerated
        // keys to run out of (zcashd-compatible servers report 1 and 0).
        "keypoolsize": 1,
        "keypoolsize_hd_internal": 0,
        "paytxfee": 0.0,
        "private_keys_enabled": !state.config.is_watch_only(),
        "avoid_reuse": false,
        "unlocked_until": state.keystore.unlocked_until().await,
        "scanning": scanning,
        // History, memos included, is complete through this height (the
        // scanned height once every transaction is fetched); null before the
        // first scan.
        "enhanced_through": complete,
        // zipherd always fetches full transactions, memos included.
        "fetch_memos": true,
        "descriptors": false,
    }))
}

/// `getbalance`'s answer: spendable funds, plus at minconf 0 the wallet's own
/// unconfirmed change (the `pending` bucket at depth 1).
fn getbalance_zat(b: &wallet::Balances, unconfirmed: bool) -> zcash_protocol::value::Zatoshis {
    if unconfirmed { (b.spendable + b.pending).unwrap_or(b.spendable) } else { b.spendable }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Every method `dispatch` answers is in `help` and accepted by
    /// `rpcallowedmethods` (both read METHODS): `zipherd_pqsend` was missing,
    /// so an allowlist naming it was refused at startup.
    #[test]
    fn every_dispatched_method_is_listed() {
        let src = include_str!("rpc.rs");
        let body = &src[src.find("\nasync fn call(").expect("call")..];
        let body = &body[..body.find("\n}\n").expect("end of call")];
        let mut seen = 0;
        for line in body.lines().filter(|l| l.starts_with("        \"") && l.contains("=>")) {
            let pattern = line.split("=>").next().unwrap();
            for name in pattern.split('|').map(|p| p.trim().trim_matches('"')) {
                seen += 1;
                assert!(is_known_method(name), "{name} is dispatched but not in METHODS");
                assert!(help(&[json!(name)]).is_ok(), "help has no entry for {name}");
            }
        }
        assert!(seen > 50, "found only {seen} dispatched methods");
        let all = help(&[]).unwrap();
        assert!(all.as_str().unwrap().contains("zipherd_pqsend \"transparent\"|\"bonsai\""), "{all}");
    }

    /// Every method in METHODS has help of its own that starts with its
    /// signature and explains it, and `help` lists each one, once, by its
    /// signature line.
    #[test]
    fn help_covers_every_method() {
        let listing = help(&[]).unwrap();
        let lines: Vec<&str> = listing.as_str().unwrap().lines().collect();
        assert_eq!(lines.len(), METHODS.len(), "help lists one line per method");
        let mut names = std::collections::HashSet::new();
        for (name, text) in METHODS {
            assert!(names.insert(*name), "{name} is in METHODS twice");
            let own = help(&[json!(name)]).unwrap();
            let own = own.as_str().unwrap();
            assert_eq!(own, *text);
            let first = own.lines().next().unwrap_or_default();
            assert!(
                first == *name || first.starts_with(&format!("{name} ")),
                "help for {name} must start with its signature: {first:?}"
            );
            assert!(own.lines().count() >= 2, "help for {name} has no description");
            assert!(own.lines().all(|l| !l.trim().is_empty()), "help for {name} has an empty line");
            assert_eq!(lines.iter().filter(|l| **l == first).count(), 1, "help does not list {name} once");
        }
        for m in extra_rpc::NODE_METHODS {
            assert!(names.contains(m), "forwarded method {m} has no help");
        }
        assert_eq!(help(&[json!("nosuchmethod")]).unwrap_err().code, code::MISC_ERROR);
    }
    use axum::body::Body;
    use axum::http::Request;
    use base64::Engine as _;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::config::{Chain, FileConfig};

    pub(crate) fn state(dir: &std::path::Path) -> Arc<AppState> {
        let config =
            Config::load_from(dir, FileConfig::default(), Some(Chain::Test), Some("https://x:443".into())).unwrap();
        std::fs::create_dir_all(&config.datadir).unwrap();
        let mut db = wallet::open(&config.wallet_db_path(), config.chain.network()).unwrap();
        wallet::init_or_migrate(&mut db, None).unwrap();
        let (tx, _rx) = watch::channel(false);
        let store = Store::open(&config.store_path()).unwrap();
        let events = crate::events::EventDb::open(&config.store_path()).unwrap();
        Arc::new(AppState {
            config,
            wallet_name: wallet::DEFAULT_ACCOUNT.into(),
            wallets: std::sync::Weak::new(),
            status: Default::default(),
            started: Instant::now(),
            auth: crate::auth::Auth::single("__cookie__:secret"),
            shutdown: tx,
            keystore: Default::default(),
            store: Arc::new(std::sync::Mutex::new(store)),
            send_lock: Default::default(),
            operations: Default::default(),
            unlock_lock: Default::default(),
            events: Arc::new(std::sync::Mutex::new(events)),
            backend: crate::wstore::Backend::Sdk,
            mining: Default::default(),
            in_use: Default::default(),
        })
    }

    pub(crate) async fn post(state: Arc<AppState>, auth: Option<&str>, body: &str) -> (StatusCode, Value) {
        let mut req = Request::post("/").header("content-type", "application/json");
        if let Some(a) = auth {
            req = req.header("authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(a)));
        }
        let resp = router(state).oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn rejects_missing_or_wrong_auth() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        let body = r#"{"method":"uptime","id":1}"#;
        assert_eq!(post(s.clone(), None, body).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(post(s.clone(), Some("__cookie__:wrong"), body).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(post(s, Some("__cookie__:secret"), body).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn bitcoind_v1_envelope_and_status_codes() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        let (st, v) = post(s.clone(), Some("__cookie__:secret"), r#"{"method":"nope","id":"a"}"#).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(v, json!({"result": null, "error": {"code": -32601, "message": "Method not found"}, "id": "a"}));

        let (st, v) =
            post(s.clone(), Some("__cookie__:secret"), r#"{"method":"help","params":["getbalance"],"id":2}"#).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["error"], Value::Null);
        assert_eq!(v["id"], json!(2));

        let (st, v) = post(s, Some("__cookie__:secret"), "{not json").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(v["error"]["code"], json!(-32700));
    }

    #[tokio::test]
    async fn jsonrpc_v2_errors_use_http_200() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        let (st, v) = post(s, Some("__cookie__:secret"), r#"{"jsonrpc":"2.0","method":"nope","id":1}"#).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["error"]["code"], json!(-32601));
        assert!(v.get("result").is_none());
    }

    #[tokio::test]
    async fn wallet_methods_before_account_and_sync() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        let (_, v) = post(s.clone(), Some("__cookie__:secret"), r#"{"method":"getblockcount","id":1}"#).await;
        assert_eq!(v["error"]["code"], json!(code::IN_WARMUP));
        let (_, v) = post(s.clone(), Some("__cookie__:secret"), r#"{"method":"getnewaddress","id":1}"#).await;
        assert_eq!(v["error"]["code"], json!(code::WALLET_ERROR));
        let (_, v) =
            post(s.clone(), Some("__cookie__:secret"), r#"{"method":"getbalance","params":["*",0],"id":1}"#).await;
        // minconf 0 is accepted (answered as 1); the wallet has no account yet.
        assert_eq!(v["error"]["code"], json!(code::WALLET_ERROR), "{v}");
        let (_, v) = post(s, Some("__cookie__:secret"), r#"{"method":"getblockchaininfo","id":1}"#).await;
        assert_eq!(v["result"]["chain"], json!("test"));
        assert_eq!(v["result"]["blocks"], json!(0));
    }

    /// A wallet on the lean store (next to a node), with a scanned height,
    /// deposit addresses, a mined transparent deposit and its history row.
    pub(crate) fn lean_state(dir: &std::path::Path) -> Arc<AppState> {
        lean_state_with(dir, crate::auth::Auth::single("__cookie__:secret"))
    }

    fn lean_state_with(dir: &std::path::Path, auth: Arc<crate::auth::Auth>) -> Arc<AppState> {
        lean_state_at(dir, auth, "http://127.0.0.1:1")
    }

    fn lean_state_at(dir: &std::path::Path, auth: Arc<crate::auth::Auth>, node: &str) -> Arc<AppState> {
        lean_state_file(dir, auth, FileConfig { node_rpc: Some(node.into()), ..Default::default() })
    }

    fn lean_state_file(dir: &std::path::Path, auth: Arc<crate::auth::Auth>, file: FileConfig) -> Arc<AppState> {
        let config = Config::load_from(dir, file, Some(Chain::Test), None).unwrap();
        assert!(crate::wstore::uses_lean(&config));
        std::fs::create_dir_all(&config.datadir).unwrap();
        let network = config.chain.network();
        let mut lean = crate::wstore::open_lean(&config).unwrap();
        let usk =
            zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, &[7u8; 32], zip32::AccountId::ZERO).unwrap();
        lean.add_account(crate::lean::AccountRow {
            id: crate::wstore::LEAN_ACCOUNT,
            name: None,
            ufvk: usk.to_unified_full_viewing_key().encode(&network).unwrap(),
            birthday: 900,
            seed_fingerprint: None,
            zip32_index: Some(0),
        })
        .unwrap();
        lean.blocks.push_back((1_000, vec![0xab; 32], [0, 0, 0]));
        lean.chain_tip = Some(1_000);
        // History caught up with the scan (no backlog).
        lean.conn.execute("INSERT INTO meta(key, value) VALUES ('hist_height', 1000)", []).unwrap();
        lean.ensure_gap(&network).unwrap();
        // A deposit of 50,000 zat to deposit index 0, mined at 950 (51 confirmations).
        let a0 = lean.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().clone();
        let u = crate::node_rpc::Utxo {
            address: a0.encoded.clone(),
            txid: [5; 32],
            index: 0,
            script: a0.script.clone(),
            value_zat: 50_000,
            height: 950,
        };
        lean.replace_utxos(&[u], &[(([5u8; 32], 0u32), false)].into()).unwrap();
        lean.conn
            .execute(
                "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw) VALUES (?1, 950, ?2, 1700000000, 0, NULL, 0, x'00')",
                rusqlite::params![vec![5u8; 32], vec![0xcdu8; 32]],
            )
            .unwrap();
        lean.conn
            .execute(
                "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat) VALUES (?1, 0, 0, 0, 0, ?2, 50000)",
                rusqlite::params![vec![5u8; 32], a0.encoded],
            )
            .unwrap();
        let (tx, _rx) = watch::channel(false);
        let store = Store::open(&config.store_path()).unwrap();
        let events = crate::events::EventDb::open(&config.store_path()).unwrap();
        Arc::new(AppState {
            config,
            wallet_name: wallet::DEFAULT_ACCOUNT.into(),
            wallets: std::sync::Weak::new(),
            status: Default::default(),
            started: Instant::now(),
            auth,
            shutdown: tx,
            keystore: Default::default(),
            store: Arc::new(std::sync::Mutex::new(store)),
            send_lock: Default::default(),
            operations: Default::default(),
            unlock_lock: Default::default(),
            events: Arc::new(std::sync::Mutex::new(events)),
            backend: crate::wstore::Backend::Lean(crate::wstore::LeanHandle::own(lean)),
            mining: Default::default(),
            in_use: Default::default(),
        })
    }

    #[tokio::test]
    async fn mining_rpcs() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let call = |body: String| {
            let s = Arc::clone(&s);
            async move { post_with(s, None, &body).await.1 }
        };
        // Watch-only: a dry run works, a payout is refused.
        let one_ua = r#"[{"address":"tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU","amount_zat":100000}]"#;
        let r = call(format!(r#"{{"method":"zipherd_payout","params":[{one_ua},{{"idempotency_key":"w"}}],"id":1}}"#))
            .await;
        assert!(r["error"]["message"].as_str().unwrap().contains("Private keys are disabled"), "{r}");
        let r = call(format!(r#"{{"method":"zipherd_payout","params":[{one_ua},{{"dry_run":true}}],"id":1}}"#)).await;
        assert_eq!(r["result"]["transactions"], json!(1), "{r}");
        // From here on the wallet has a (sealed, locked) seed.
        std::fs::write(s.config.seed_path(), "{}").unwrap();
        let keys = crate::difftest::ufvks();
        let ua = |j: u32| {
            keys[1]
                .find_address(zip32::DiversifierIndex::from(j), zcash_keys::keys::UnifiedAddressRequest::SHIELDED)
                .unwrap()
                .0
                .encode(&zcash_protocol::consensus::Network::TestNetwork)
        };
        // The miner address: shielded, the same every call.
        let a = call(r#"{"method":"zipherd_mineraddress","id":1}"#.into()).await;
        let addr = a["result"]["address"].as_str().unwrap().to_string();
        assert!(addr.starts_with("utest1"), "{a}");
        assert!(a["result"]["receiver_types"].as_array().unwrap().contains(&json!("orchard")));
        assert!(!a["result"]["receiver_types"].as_array().unwrap().contains(&json!("p2pkh")));
        let again = call(r#"{"method":"zipherd_mineraddress","id":1}"#.into()).await;
        assert_eq!(again["result"]["address"], json!(addr));

        // A payout needs an idempotency key, and validates before anything else.
        let one = format!(r#"[{{"address":"{}","amount_zat":100000}}]"#, ua(1));
        let r = call(format!(r#"{{"method":"zipherd_payout","params":[{one}],"id":1}}"#)).await;
        assert!(r["error"]["message"].as_str().unwrap().contains("idempotency key"), "{r}");
        let r =
            call(format!(r#"{{"method":"zipherd_payout","params":[{one},{{"idempotency_key":"p1"}}],"id":1}}"#)).await;
        assert_eq!(r["error"]["code"], json!(code::UNLOCK_NEEDED), "{r}");
        let r = call(
            r#"{"method":"zipherd_payout","params":[[{"address":"nope","amount_zat":1}],{"dry_run":true}],"id":1}"#
                .into(),
        )
        .await;
        assert_eq!(r["error"]["code"], json!(code::INVALID_ADDRESS), "{r}");

        // A dry run of 200 recipients: several transactions, nothing held.
        let many: Vec<Value> = (0..200).map(|j| json!({"address": ua(j * 7 + 1), "amount_zat": 10_000 + j})).collect();
        let body = json!({"method": "zipherd_payout", "params": [many, {"dry_run": true}], "id": 1}).to_string();
        let r = call(body).await;
        let res = &r["result"];
        assert_eq!(res["dry_run"], json!(true), "{r}");
        let n = res["transactions"].as_u64().unwrap();
        assert!(n >= 3, "{res}");
        assert_eq!(res["recipients"].as_array().unwrap().len(), 200);
        assert_eq!(res["fundable_now"], json!(false), "this wallet holds no shielded notes");
        let fees: u64 = res["fee_per_transaction"].as_array().unwrap().iter().map(|f| f.as_u64().unwrap()).sum();
        assert_eq!(fees, res["total_fee_zat"].as_u64().unwrap());
        // No batch was stored.
        let r = call(r#"{"method":"zipherd_getpayout","params":["p1"],"id":1}"#.into()).await;
        assert!(r["error"].is_object(), "{r}");

        // sendmany with more recipients than one transaction can hold points at zipherd_payout.
        let mut amounts = serde_json::Map::new();
        for j in 0..100 {
            amounts.insert(ua(j * 7 + 1), json!(0.0001));
        }
        let body = json!({"method": "sendmany", "params": ["", amounts], "id": 1}).to_string();
        let r = call(body).await;
        assert!(r["error"]["message"].as_str().unwrap().contains("zipherd_payout"), "{r}");

        // An empty report.
        let r = call(r#"{"method":"zipherd_miningreport","params":[0,2000],"id":1}"#.into()).await;
        assert_eq!(r["result"]["totals"]["rewards"], json!(0), "{r}");
        let r = call(r#"{"method":"zipherd_miningreport","params":[0,"2024-01-01"],"id":1}"#.into()).await;
        assert!(r["error"]["message"].as_str().unwrap().contains("both"), "{r}");
    }

    #[test]
    fn money_is_formatted_as_zcashd_does() {
        for (zat, s) in [
            (0, "0.00"),
            (1, "0.00000001"),
            (50_000, "0.0005"),
            (150_000_000, "1.50"),
            (2_100_000_000_000_000, "21000000.00"),
        ] {
            assert_eq!(format_money(zat), s);
        }
    }

    /// Two getnewaddress calls during a backlog: were the check and the issue
    /// separate, both could check the same candidate (index 1, unpaid) and
    /// the second issue index 2, paid and swept, which nothing checked. Check
    /// and issue are one turn, so the second checks index 2 and skips it.
    /// And a run of paid candidates longer than the gap limit is refused, not
    /// issued unchecked.
    #[tokio::test]
    async fn concurrent_getnewaddress_does_not_skip_the_check() {
        struct Index(Vec<String>);
        impl crate::lean_h::TxSource for Index {
            fn address_txids<'a>(
                &'a self,
                addrs: &'a [String],
                _: u32,
                _: u32,
            ) -> futures_util::future::BoxFuture<'a, anyhow::Result<Vec<[u8; 32]>>> {
                let hit = addrs.iter().any(|a| self.0.contains(a));
                Box::pin(async move { Ok(if hit { vec![[3u8; 32]] } else { vec![] }) })
            }
            fn transaction(
                &self,
                _: [u8; 32],
            ) -> futures_util::future::BoxFuture<'_, anyhow::Result<Option<crate::lean_h::Fetched>>> {
                Box::pin(async { Ok(None) })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let a2 = {
            let lean = s.backend.lean().unwrap().lock().await;
            lean.conn.execute("UPDATE meta SET value = 900 WHERE key = 'hist_height'", []).unwrap();
            lean.taddrs.iter().find(|a| a.scope == 0 && a.index == 2).unwrap().encoded.clone()
        };
        let node = Index(vec![a2.clone()]);
        // Both requests at once.
        let (first, second) = tokio::join!(
            issue_transparent_with(&s, &node, |w| w.new_transparent_address()),
            issue_transparent_with(&s, &node, |w| w.new_transparent_address()),
        );
        let (first, second) = (first.unwrap(), second.unwrap());
        assert_ne!(first, a2);
        assert_ne!(second, a2, "handed out a paid address");
        assert_ne!(first, second);

        // Every candidate paid: refused once the gap limit is checked.
        struct Everything;
        impl crate::lean_h::TxSource for Everything {
            fn address_txids<'a>(
                &'a self,
                _: &'a [String],
                _: u32,
                _: u32,
            ) -> futures_util::future::BoxFuture<'a, anyhow::Result<Vec<[u8; 32]>>> {
                Box::pin(async { Ok(vec![[3u8; 32]]) })
            }
            fn transaction(
                &self,
                _: [u8; 32],
            ) -> futures_util::future::BoxFuture<'_, anyhow::Result<Option<crate::lean_h::Fetched>>> {
                Box::pin(async { Ok(None) })
            }
        }
        let e = issue_transparent_with(&s, &Everything, |w| w.new_transparent_address()).await.unwrap_err();
        assert_eq!(e.code, code::WALLET_ERROR);
        assert!(e.message.contains("history"), "{}", e.message);
    }

    /// A restored wallet whose history lags its scan (a backlog): a deposit
    /// address paid and swept before shows only in history, not yet fetched.
    /// Before a new transparent address is handed out, the next candidate is
    /// checked with the node's address index; paid ones are skipped (marked
    /// used). With history caught up, the node is not asked.
    #[tokio::test]
    async fn a_paid_and_swept_deposit_address_is_not_handed_out_during_a_backlog() {
        use std::sync::Mutex as StdMutex;
        /// A node whose address index has history for `paid`, recording each ask.
        struct Index {
            paid: Vec<String>,
            asked: StdMutex<Vec<String>>,
        }
        impl crate::lean_h::TxSource for Index {
            fn address_txids<'a>(
                &'a self,
                addrs: &'a [String],
                _: u32,
                _: u32,
            ) -> futures_util::future::BoxFuture<'a, anyhow::Result<Vec<[u8; 32]>>> {
                self.asked.lock().unwrap().extend(addrs.iter().cloned());
                let hit = addrs.iter().any(|a| self.paid.contains(a));
                Box::pin(async move { Ok(if hit { vec![[3u8; 32]] } else { vec![] }) })
            }
            fn transaction(
                &self,
                _: [u8; 32],
            ) -> futures_util::future::BoxFuture<'_, anyhow::Result<Option<crate::lean_h::Fetched>>> {
                Box::pin(async { Ok(None) })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let taddrs: Vec<String> = {
            let lean = s.backend.lean().unwrap().lock().await;
            (0..4).map(|i| lean.taddrs.iter().find(|a| a.scope == 0 && a.index == i).unwrap().encoded.clone()).collect()
        };
        let addr = |i: usize| taddrs[i].clone();
        // Index 0 is funded now; 1 and 2 were paid and swept, which only history shows.
        let node = Index { paid: vec![addr(1), addr(2)], asked: Default::default() };
        // Caught up: no question to the node.
        crate::rpc::skip_paid_with(&s, &node).await.unwrap();
        assert!(node.asked.lock().unwrap().is_empty());
        // A backlog: history complete to 900 only.
        s.backend
            .lean()
            .unwrap()
            .lock()
            .await
            .conn
            .execute("UPDATE meta SET value = 900 WHERE key = 'hist_height'", [])
            .unwrap();
        crate::rpc::skip_paid_with(&s, &node).await.unwrap();
        assert_eq!(*node.asked.lock().unwrap(), vec![addr(1), addr(2), addr(3)]);
        let next = with_w(&s, |w| w.new_transparent_address()).await.unwrap();
        assert_eq!(next, addr(3), "paid 1 and 2 skipped");
    }

    /// A wallet from before zipherd kept issued-address marks in its service
    /// database (addresses handed out by the store alone): loading it seeds
    /// the marks from the store, never lowering them, so a rebuilt store does
    /// not hand those addresses out again.
    #[tokio::test]
    async fn loading_a_wallet_seeds_its_address_marks() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let network = s.config.chain.network();
        {
            let mut lean = s.backend.lean().unwrap().lock().await;
            for _ in 0..3 {
                lean.new_shielded_ua(&network, 0).unwrap();
            }
            for _ in 0..2 {
                lean.next_taddr(&network, 0, crate::lean_t::EXTERNAL).unwrap();
            }
        }
        let marks = |s: &Arc<AppState>| {
            let st = s.store.lock().unwrap();
            (st.address_mark("shielded").unwrap(), st.address_mark("transparent").unwrap())
        };
        assert_eq!(marks(&s), (0, 0), "issued outside issue_address: no marks yet");
        crate::wallets::seed_address_marks(&s.config, &s.backend, &s.store).await;
        let want = with_w(&s, |w| w.address_marks()).await.unwrap();
        assert_eq!(marks(&s), (want.0, u128::from(want.1)));
        assert_eq!(want.0, crate::parity_rpc::SHIELDED_FLOOR + 3);
        assert!(want.1 >= 2, "{want:?}");
        // Never lowered.
        s.store.lock().unwrap().raise_address_mark("transparent", 500).unwrap();
        crate::wallets::seed_address_marks(&s.config, &s.backend, &s.store).await;
        assert_eq!(marks(&s).1, 500);
    }

    /// while a history backlog remains (history complete to
    /// 940, blocks scanned to 1000), `listsinceblock` hands out `lastblock` at
    /// the scanned tip. The deposit mined at 950 is fetched by a later pass,
    /// and a client polling from that `lastblock` never sees it.
    #[tokio::test]
    async fn listsinceblock_does_not_skip_history_fetched_later() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let call = |body: String| {
            let s = s.clone();
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        let (row, outs) = {
            let mut lean = s.backend.lean().unwrap().lock().await;
            // The blocks kept for reorgs (the last 100), below the tip.
            for h in (900..1_000u32).rev() {
                lean.blocks.push_front((h, vec![(h % 251) as u8; 32], [0, 0, 0]));
            }
            // Not fetched yet: history is complete to 940.
            let row: (Vec<u8>, String) = lean
                .conn
                .query_row("SELECT txid, address FROM tx_outputs", [], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap();
            lean.conn.execute("DELETE FROM tx_outputs", []).unwrap();
            lean.conn.execute("DELETE FROM txs", []).unwrap();
            lean.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('hist_height', 940)", []).unwrap();
            (row.0, row.1)
        };
        let first = call(r#"{"method":"listsinceblock","id":1}"#.into()).await;
        assert_eq!(first["result"]["transactions"], json!([]), "{first}");
        let last = first["result"]["lastblock"].as_str().unwrap().to_string();
        // A later pass fetches the deposit at 950.
        {
            let lean = s.backend.lean().unwrap().lock().await;
            lean.conn
                .execute(
                    "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw) VALUES (?1, 950, ?2, 1700000000, 0, NULL, 0, x'00')",
                    rusqlite::params![row, vec![0xcdu8; 32]],
                )
                .unwrap();
            lean.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat) VALUES (?1, 0, 0, 0, 0, ?2, 50000)",
                    rusqlite::params![row, outs],
                )
                .unwrap();
            lean.conn.execute("UPDATE meta SET value = 1000 WHERE key = 'hist_height'", []).unwrap();
        }
        let next = call(format!(r#"{{"method":"listsinceblock","params":["{last}"],"id":1}}"#)).await;
        assert_eq!(next["result"]["transactions"].as_array().map(|a| a.len()), Some(1), "deposit missed: {next}");
    }

    /// A wallet with history of every shape for the history RPC tests: the
    /// fixture's deposit (05, mined at 950), our unmined send (11, created at
    /// 1_700_000_500, expiring at 1_040), our expired send (12), a coinbase
    /// (13, mined at 960) and someone else's unmined payment to us (14).
    async fn history_shapes_state(dir: &std::path::Path) -> Arc<AppState> {
        let s = lean_state(dir);
        let lean = s.backend.lean().unwrap().lock().await;
        let tx = |id: u8, height: Option<u32>, coinbase: bool, fee: Option<i64>, expiry: u32, raw: Vec<u8>| {
            lean.conn
                .execute(
                    "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![
                        vec![id; 32],
                        height,
                        height.map(|_| vec![0xeeu8; 32]),
                        height.map(|h| 1_700_000_000 + i64::from(h)),
                        coinbase,
                        fee,
                        expiry,
                        raw
                    ],
                )
                .unwrap();
        };
        let out = |id: u8, kind: u8, address: &str, value: i64| {
            lean.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat) VALUES (?1, 0, 0, 0, ?2, ?3, ?4)",
                    rusqlite::params![vec![id; 32], kind, address, value],
                )
                .unwrap();
        };
        // A v5 transaction's header: version 5, overwintered.
        tx(0x11, None, false, Some(1_000), 1_040, vec![0x05, 0, 0, 0x80, 1, 2, 3]);
        out(0x11, crate::lean_h::SEND, "tmPayee", 7_000);
        lean.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix)
                 VALUES (?1, x'00', 1001, 1040, 1000, 0, 1700000500)",
                [vec![0x11u8; 32]],
            )
            .unwrap();
        tx(0x12, None, false, Some(1_000), 990, vec![0]);
        out(0x12, crate::lean_h::SEND, "tmPayee", 8_000);
        tx(0x13, Some(960), true, None, 0, vec![0]);
        out(0x13, crate::lean_h::RECEIVE, "tmMiner", 625_000);
        tx(0x14, None, false, None, 0, vec![0]);
        out(0x14, crate::lean_h::RECEIVE, "tmDeposit", 9_000);
        drop(lean);
        s
    }

    /// The transaction fields zcashd and zecd give on every history entry
    /// (Bitcoin Core's `WalletTxToJSON`), each present and typed.
    fn assert_wallet_tx_fields(e: &Value) {
        for k in ["address", "category", "label", "pool", "txid"] {
            assert!(e[k].is_string(), "{k}: {e}");
        }
        assert_eq!(e["label"], json!(""));
        assert!(e["amount"].is_f64(), "{e}");
        for k in ["amountZat", "vout", "confirmations", "time", "timereceived"] {
            assert!(e[k].is_i64(), "{k}: {e}");
        }
        assert_eq!(e["walletconflicts"], json!([]), "{e}");
        assert_eq!(e["bip125-replaceable"], json!("no"), "{e}");
        assert_eq!(e["involvesWatchonly"], json!(true), "the fixture holds no spending key: {e}");
        if e["confirmations"].as_i64().unwrap() > 0 {
            assert!(e["blockhash"].is_string() && e["blockheight"].is_u64() && e["blocktime"].is_i64(), "{e}");
            assert!(e.get("trusted").is_none(), "{e}");
        } else {
            assert!(e["trusted"].is_boolean(), "{e}");
            assert!(e.get("blockhash").is_none() && e.get("blockheight").is_none(), "{e}");
        }
        if e["category"] == "send" {
            assert!(e["abandoned"].is_boolean() && e["fee"].is_f64(), "{e}");
        }
    }

    /// `listtransactions`, `listsinceblock` and `gettransaction` carry the
    /// transaction fields zcashd and zecd give (`time` and `timereceived`
    /// always, `trusted` when unmined, `walletconflicts`, `blockindex`,
    /// `bip125-replaceable`, and on `gettransaction` `status`, `expiryheight`,
    /// `amountZat` and `version`), from what the store keeps.
    #[tokio::test]
    async fn history_entries_carry_the_transaction_fields() {
        let dir = tempfile::tempdir().unwrap();
        let s = history_shapes_state(dir.path()).await;
        let call = |body: String| {
            let s = s.clone();
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        let l = call(r#"{"method":"listtransactions","params":["*",100],"id":1}"#.into()).await;
        let l = l["result"].as_array().unwrap().clone();
        assert_eq!(l.len(), 5, "{l:?}");
        let by = |id: u8| l.iter().find(|e| e["txid"] == json!(format!("{id:02x}").repeat(32))).unwrap().clone();
        for e in &l {
            assert_wallet_tx_fields(e);
        }
        let deposit = by(0x05);
        assert_eq!(
            (deposit["time"].clone(), deposit["timereceived"].clone()),
            (json!(1_700_000_000), json!(1_700_000_000))
        );
        assert!(deposit.get("blockindex").is_none(), "the node store does not know its place in the block");
        let sent = by(0x11);
        assert_eq!(sent["trusted"], json!(true), "our own send, still minable");
        assert_eq!(sent["time"], json!(1_700_000_500), "unmined: when the wallet created it");
        assert_eq!(sent["amountZat"], json!(-7_000));
        let expired = by(0x12);
        assert_eq!((expired["confirmations"].clone(), expired["trusted"].clone()), (json!(-1), json!(false)));
        assert_eq!(expired["abandoned"], json!(true));
        let coinbase = by(0x13);
        assert_eq!((coinbase["blockindex"].clone(), coinbase["generated"].clone()), (json!(0), json!(true)));
        assert_eq!(coinbase["blockhash"], json!("ee".repeat(32)));
        let foreign = by(0x14);
        assert_eq!((foreign["trusted"].clone(), foreign["time"].clone()), (json!(false), json!(0)));

        // listsinceblock: the same entries.
        let since = call(r#"{"method":"listsinceblock","id":1}"#.into()).await;
        assert_eq!(since["result"]["transactions"].as_array().unwrap(), &l, "{since}");

        // gettransaction: top-level fields.
        let get = |id: u8| {
            call(format!(r#"{{"method":"gettransaction","params":["{}"],"id":1}}"#, format!("{id:02x}").repeat(32)))
        };
        let g = get(0x11).await["result"].clone();
        for k in ["amountZat", "confirmations", "time", "timereceived", "expiryheight", "version"] {
            assert!(g[k].is_i64(), "{k}: {g}");
        }
        assert_eq!(g["amountZat"], json!(-7_000));
        assert_eq!(g["version"], json!(5));
        assert_eq!(g["status"], json!("waiting"));
        assert_eq!(g["expiryheight"], json!(1_040));
        assert_eq!(g["trusted"], json!(true));
        assert_eq!(g["time"], json!(1_700_000_500));
        assert_eq!(g["timereceived"], json!(1_700_000_500));
        assert_eq!(g["walletconflicts"], json!([]));
        assert_eq!(g["bip125-replaceable"], json!("no"));
        assert!(g["fee"].is_f64() && g["details"].is_array(), "{g}");
        let g = get(0x12).await["result"].clone();
        assert_eq!((g["status"].clone(), g["confirmations"].clone()), (json!("expired"), json!(-1)));
        assert_eq!(g["trusted"], json!(false));
        let g = get(0x05).await["result"].clone();
        assert_eq!(g["status"], json!("mined"));
        assert_eq!((g["blockheight"].clone(), g["confirmations"].clone()), (json!(950), json!(51)));
        assert_eq!((g["time"].clone(), g["timereceived"].clone()), (json!(1_700_000_000), json!(1_700_000_000)));
        assert!(g.get("trusted").is_none() && g["blockhash"].is_string(), "{g}");
        assert!(g["walletconflicts"].is_array() && g["bip125-replaceable"].is_string(), "{g}");
        let g = get(0x13).await["result"].clone();
        assert_eq!(g["blockindex"], json!(0));
    }

    /// `listsinceblock` from a checkpoint the wallet no longer has (pruned,
    /// reorged away, or a cursor from a rebuilt store) replays the history it
    /// keeps instead of failing forever; a malformed hash is still -5, and
    /// `lastblock` is always a hash string.
    #[tokio::test]
    async fn listsinceblock_replays_history_from_an_unknown_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let s = history_shapes_state(dir.path()).await;
        let call = |body: String| {
            let s = s.clone();
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        let all = call(r#"{"method":"listsinceblock","id":1}"#.into()).await["result"].clone();
        assert_eq!(all["transactions"].as_array().unwrap().len(), 5);
        let unknown = "f1".repeat(32);
        let r = call(format!(r#"{{"method":"listsinceblock","params":["{unknown}"],"id":1}}"#)).await;
        assert_eq!(r["result"], all, "{r}");
        for bad in ["xyz", "abcd", &"zz".repeat(32), &"ab".repeat(33)] {
            let r = call(format!(r#"{{"method":"listsinceblock","params":["{bad}"],"id":1}}"#)).await;
            assert_eq!(r["error"]["code"], json!(code::INVALID_ADDRESS), "{bad}: {r}");
        }
        // A known checkpoint still narrows: only what was mined above the
        // coinbase's block (960), and the unmined.
        let known = "ee".repeat(32);
        let r = call(format!(r#"{{"method":"listsinceblock","params":["{known}"],"id":1}}"#)).await;
        assert_eq!(r["result"]["transactions"].as_array().unwrap().len(), 3, "{r}");
        assert!(r["result"]["lastblock"].is_string(), "{r}");

        // No complete height yet: the null hash, never null, and passing it
        // back replays everything.
        {
            let lean = s.backend.lean().unwrap().lock().await;
            lean.conn.execute("DELETE FROM meta WHERE key = 'hist_height'", []).unwrap();
        }
        let r = call(r#"{"method":"listsinceblock","id":1}"#.into()).await;
        let zeros = "00".repeat(32);
        assert_eq!(r["result"]["lastblock"], json!(zeros), "{r}");
        let again = call(format!(r#"{{"method":"listsinceblock","params":["{zeros}"],"id":1}}"#)).await;
        assert_eq!(again["result"]["transactions"], r["result"]["transactions"], "{again}");
    }

    /// The history RPCs' watch-only and historical arguments: accepted where
    /// they change nothing, refused where honouring them is not possible
    /// (zipherd keeps no history as of a past height), never ignored into
    /// silently current data.
    #[tokio::test]
    async fn history_rpcs_accept_or_refuse_watch_only_and_historical_arguments() {
        let dir = tempfile::tempdir().unwrap();
        let s = history_shapes_state(dir.path()).await;
        let call = |method: &str, params: &str| {
            let s = s.clone();
            let body = format!(r#"{{"method":"{method}","params":{params},"id":1}}"#);
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        let txid = "05".repeat(32);
        // Accepted: watch-only flags, null cursors, asOfHeight null or -1.
        for (method, params) in [
            ("listtransactions", r#"["*",10,0,true,-1]"#),
            ("listtransactions", r#"[null,null,null,null,null]"#),
            ("listsinceblock", r#"[null,1,true,true,false,-1]"#),
            ("listsinceblock", r#"[null,null,null,null,null,null]"#),
            ("listreceivedbyaddress", r#"[1,false,true,null,false,-1]"#),
        ] {
            let r = call(method, params).await;
            assert!(r["error"].is_null() && !r["result"].is_null(), "{method} {params}: {r}");
        }
        let r = call("gettransaction", &format!(r#"["{txid}",true,false,-1]"#)).await;
        assert!(r["error"].is_null(), "{r}");
        // include_removed false drops `removed`; the default keeps it.
        let r = call("listsinceblock", r#"[null,1,false,false]"#).await;
        assert!(r["result"].get("removed").is_none() && r["result"]["lastblock"].is_string(), "{r}");
        assert_eq!(call("listsinceblock", "[]").await["result"]["removed"], json!([]));
        // Refused: a past height (-8), change (-8), wrong types (-3).
        for (method, params, want) in [
            ("listtransactions", r#"["*",10,0,false,900]"#, code::INVALID_PARAMETER),
            ("listsinceblock", r#"[null,1,false,true,false,900]"#, code::INVALID_PARAMETER),
            ("listsinceblock", r#"[null,1,false,true,true]"#, code::INVALID_PARAMETER),
            ("listreceivedbyaddress", r#"[1,false,false,null,false,900]"#, code::INVALID_PARAMETER),
            ("listtransactions", r#"["*",10,0,"yes"]"#, code::TYPE_ERROR),
            ("listsinceblock", r#"[null,1,"yes"]"#, code::TYPE_ERROR),
            ("listsinceblock", r#"[null,1,false,"no"]"#, code::TYPE_ERROR),
            ("listsinceblock", r#"[null,1,false,true,false,"900"]"#, code::TYPE_ERROR),
        ] {
            let r = call(method, params).await;
            assert_eq!(r["error"]["code"], json!(want), "{method} {params}: {r}");
        }
        let r = call("gettransaction", &format!(r#"["{txid}",false,false,900]"#)).await;
        assert_eq!(r["error"]["code"], json!(code::INVALID_PARAMETER), "{r}");
        let r = call("gettransaction", &format!(r#"["{txid}","yes"]"#)).await;
        assert_eq!(r["error"]["code"], json!(code::TYPE_ERROR), "{r}");
    }

    /// `z_listtransactions` gives zecd's transaction metadata: -1
    /// confirmations once expired, a numeric `time` always, an `address`
    /// string always, and `blockhash`, `blockindex`, `expiryheight` where known.
    #[tokio::test]
    async fn z_listtransactions_carries_expiry_time_address_and_block_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let s = history_shapes_state(dir.path()).await;
        let r = post(s, Some("__cookie__:secret"), r#"{"method":"z_listtransactions","params":[100],"id":1}"#).await.1;
        let l = r["result"].as_array().unwrap().clone();
        assert_eq!(l.len(), 5, "{r}");
        let by = |id: u8| l.iter().find(|e| e["txid"] == json!(format!("{id:02x}").repeat(32))).unwrap().clone();
        for e in &l {
            assert!(e["address"].is_string() && e["status"].is_string(), "{e}");
            assert!(e["time"].is_i64() && e["confirmations"].is_i64() && e["amountZat"].is_i64(), "{e}");
            assert_eq!(e["walletconflicts"], json!([]));
        }
        let expired = by(0x12);
        assert_eq!((expired["confirmations"].clone(), expired["status"].clone()), (json!(-1), json!("expired")));
        assert_eq!(expired["expiryheight"], json!(990));
        let sent = by(0x11);
        assert_eq!((sent["status"].clone(), sent["confirmations"].clone()), (json!("waiting"), json!(0)));
        assert_eq!((sent["expiryheight"].clone(), sent["time"].clone()), (json!(1_040), json!(1_700_000_500)));
        assert_eq!(by(0x14)["time"], json!(0));
        let deposit = by(0x05);
        assert_eq!(deposit["blockhash"], json!("cd".repeat(32)));
        assert_eq!((deposit["blockheight"].clone(), deposit["time"].clone()), (json!(950), json!(1_700_000_000)));
        assert!(deposit.get("expiryheight").is_none(), "expiry 0: never expires");
        let coinbase = by(0x13);
        assert_eq!((coinbase["blockindex"].clone(), coinbase["blockhash"].clone()), (json!(0), json!("ee".repeat(32))));
    }

    /// `gettransaction`'s hex for a mined transaction whose raw bytes the
    /// store does not keep (`store_raw_txs = "own"`): asked of the node.
    #[tokio::test]
    async fn gettransaction_hex_comes_from_the_node_when_not_kept() {
        use axum::{Json, Router, routing::post as route_post};
        let app = Router::new().route(
            "/",
            route_post(|Json(body): Json<Value>| async move {
                let reply = match body["method"].as_str() {
                    Some("getrawtransaction") => json!({"hex": "c0ffee", "height": 950}),
                    _ => Value::Null,
                };
                Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": reply}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state_at(dir.path(), crate::auth::Auth::single("__cookie__:secret"), &format!("http://{addr}/"));
        let txid = "05".repeat(32);
        {
            let lean = s.backend.lean().unwrap().lock().await;
            lean.conn.execute("UPDATE txs SET raw = x''", []).unwrap();
        }
        let (_, g) = post(
            s.clone(),
            Some("__cookie__:secret"),
            &format!(r#"{{"method":"gettransaction","params":["{txid}"],"id":1}}"#),
        )
        .await;
        assert_eq!(g["result"]["hex"], json!("c0ffee"), "{g}");
        assert_eq!(g["result"]["amount"], json!(0.0005));
        // A transaction not of this wallet is still refused, without asking.
        let (_, g) = post(
            s,
            Some("__cookie__:secret"),
            &format!(r#"{{"method":"gettransaction","params":["{}"],"id":1}}"#, "07".repeat(32)),
        )
        .await;
        assert_eq!(g["error"]["code"], json!(code::INVALID_ADDRESS), "{g}");
    }

    #[tokio::test]
    async fn wallet_rpcs_on_the_lean_store() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let call = |body: String| {
            let s = s.clone();
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        assert_eq!(call(r#"{"method":"getblockcount","id":1}"#.into()).await["result"], json!(1000));
        let best = call(r#"{"method":"getbestblockhash","id":1}"#.into()).await;
        assert_eq!(best["result"], json!("ab".repeat(32)));

        // Addresses: two unified, then a transparent one; no index is shared.
        let ua1 = call(r#"{"method":"getnewaddress","id":1}"#.into()).await["result"].as_str().unwrap().to_string();
        let ua2 = call(r#"{"method":"getnewaddress","id":1}"#.into()).await["result"].as_str().unwrap().to_string();
        assert!(ua1.starts_with("utest") && ua1 != ua2);
        let shielded = s.backend.lean().unwrap().lock().await.max_ua_index(0).unwrap().unwrap();
        assert!(shielded >= 1 << 32, "shielded-only addresses use indices from 2^32");
        let t = call(r#"{"method":"getnewaddress","params":["","transparent"],"id":1}"#.into()).await;
        let t = t["result"].as_str().unwrap().to_string();
        assert!(t.starts_with("tm"));
        for a in [&ua1, &ua2, &t] {
            let v = call(format!(r#"{{"method":"validateaddress","params":["{a}"],"id":1}}"#)).await;
            assert_eq!(v["result"]["ismine"], json!(true), "{a}");
        }
        let lean = s.backend.lean().unwrap().lock().await;
        let t_index = lean.taddrs.iter().find(|x| x.encoded == t).unwrap().index;
        assert_eq!(t_index, 1, "deposit index 0 is funded, so the next one is 1");
        drop(lean);
        let t2 = call(r#"{"method":"getnewaddress","params":["","transparent"],"id":1}"#.into()).await;
        let lean = s.backend.lean().unwrap().lock().await;
        let t2_index = lean.taddrs.iter().find(|x| Some(x.encoded.as_str()) == t2["result"].as_str()).unwrap().index;
        assert_eq!(t2_index, 2);
        let deposit = lean.taddrs.iter().find(|x| x.scope == 0 && x.index == 0).unwrap().encoded.clone();
        drop(lean);

        // Funds and history.
        let u = call(r#"{"method":"listunspent","id":1}"#.into()).await;
        assert_eq!(u["result"][0]["amount"], json!(0.0005));
        assert_eq!(u["result"][0]["confirmations"], json!(51));
        assert_eq!(u["result"][0]["address"], json!(deposit));
        // No spending keys here: watch-only outputs are not spendable, still solvable.
        assert_eq!(u["result"][0]["spendable"], json!(false));
        assert_eq!(u["result"][0]["solvable"], json!(true));
        // An empty address list filters nothing (Bitcoin Core, zcashd).
        let empty = call(r#"{"method":"listunspent","params":[1,9999999,[]],"id":1}"#.into()).await;
        assert_eq!(empty["result"], u["result"]);
        let other = call(
            r#"{"method":"listunspent","params":[1,9999999,["tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"]],"id":1}"#.into(),
        )
        .await;
        assert_eq!(other["result"], json!([]));
        // zcashd's z_gettotalbalance: decimal strings; watch-only funds only when asked for.
        let t = call(r#"{"method":"z_gettotalbalance","id":1}"#.into()).await;
        assert_eq!(t["result"], json!({"transparent": "0.00", "private": "0.00", "total": "0.00"}));
        let t = call(r#"{"method":"z_gettotalbalance","params":[1,true],"id":1}"#.into()).await;
        assert_eq!(t["result"], json!({"transparent": "0.0005", "private": "0.00", "total": "0.0005"}));
        let t = call(r#"{"method":"z_gettotalbalance","params":[60,true],"id":1}"#.into()).await;
        assert_eq!(t["result"]["transparent"], json!("0.00"), "51 confirmations, 60 asked");
        let t = call(r#"{"method":"z_gettotalbalance","params":[0,true],"id":1}"#.into()).await;
        assert_eq!(t["result"]["transparent"], json!("0.0005"), "minconf 0 is accepted: {t}");
        for bad in [r#"[-1]"#, r#"[1,"yes"]"#, r#"[1,true,false]"#] {
            let t = call(format!(r#"{{"method":"z_gettotalbalance","params":{bad},"id":1}}"#)).await;
            assert!(t["error"]["code"].is_i64(), "{bad}: {t}");
        }
        assert!(call(r#"{"method":"help","params":["z_gettotalbalance"],"id":1}"#.into()).await["result"].is_string());
        let b = call(r#"{"method":"getbalances","id":1}"#.into()).await;
        assert_eq!(b["result"]["transparent"]["trusted"], json!(0.0005));
        assert_eq!(b["result"]["mine"]["trusted"], json!(0.0));
        assert_eq!(b["result"]["mine"]["immature"], json!(0.0));
        assert_eq!(b["result"]["transparent"]["immature"], json!(0.0));
        let l = call(r#"{"method":"listtransactions","id":1}"#.into()).await;
        assert_eq!(l["result"][0]["category"], json!("receive"));
        assert_eq!(l["result"][0]["confirmations"], json!(51));
        let txid = "05".repeat(32);
        let g = call(format!(r#"{{"method":"gettransaction","params":["{txid}"],"id":1}}"#)).await;
        assert_eq!(g["result"]["amount"], json!(0.0005));
        assert_eq!(g["result"]["blockhash"], json!("cd".repeat(32)));
        let r = call(format!(r#"{{"method":"getreceivedbyaddress","params":["{deposit}"],"id":1}}"#)).await;
        assert_eq!(r["result"], json!(0.0005));
        let w = call(r#"{"method":"getwalletinfo","id":1}"#.into()).await;
        assert_eq!(w["result"]["balance"], json!(0.0));
        assert_eq!(w["result"]["immature_balance"], json!(0.0));
    }

    /// minconf 0 adds the wallet's own unconfirmed change (`pending` at
    /// depth 1), as zcashd counts trusted unconfirmed outputs.
    #[test]
    fn getbalance_minconf_zero_counts_unconfirmed_change() {
        use zcash_protocol::value::Zatoshis;
        let z = |v| Zatoshis::const_from_u64(v);
        let b = wallet::Balances {
            spendable: z(5_000),
            pending: z(700),
            immature: z(0),
            unspendable_sapling: z(0),
            total: z(5_700),
            transparent_spendable: z(0),
            transparent_pending: z(0),
            pq_spendable: z(0),
            pq_pending: z(0),
            pq_profile: None,
            pq_discovery: None,
            pq_other_profile_funded: false,
            transparent_immature: z(0),
            held: None,
        };
        assert_eq!(getbalance_zat(&b, false), z(5_000));
        assert_eq!(getbalance_zat(&b, true), z(5_700));
    }

    /// Field report: getbalance "*" 0 was refused; getwalletinfo lacked
    /// zcashd's walletversion, format, txcount, keypoolsize,
    /// enhanced_through and fetch_memos, and `scanning` had no duration; no
    /// RPC named zipherd's own version.
    #[tokio::test]
    async fn wallet_info_balance_minconf_zero_and_version() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let call = |body: &str| {
            let s = s.clone();
            let body = body.to_string();
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        let zero = call(r#"{"method":"getbalance","params":["*",0],"id":1}"#).await;
        let one = call(r#"{"method":"getbalance","params":["*",1],"id":1}"#).await;
        assert!(zero["error"].is_null(), "{zero}");
        assert_eq!(zero["result"], one["result"], "no unconfirmed change: minconf 0 equals 1");

        let w = call(r#"{"method":"getwalletinfo","id":1}"#).await["result"].clone();
        assert_eq!(w["walletversion"], json!(169_900));
        assert_eq!(w["format"], json!("sqlite"));
        assert_eq!(w["txcount"], json!(1), "{w}");
        assert_eq!((w["keypoolsize"].clone(), w["keypoolsize_hd_internal"].clone()), (json!(1), json!(0)));
        assert_eq!(w["enhanced_through"], json!(1_000));
        assert_eq!(w["fetch_memos"], json!(true));
        assert_eq!(w["scanning"], json!(false), "synced");

        // Behind the node: Core's {duration, progress}.
        s.status.write().await.set_tip(BlockHeight::from_u32(2_000));
        s.status.write().await.scan_started = Some(Instant::now() - std::time::Duration::from_secs(42));
        let w = call(r#"{"method":"getwalletinfo","id":1}"#).await["result"].clone();
        assert_eq!(w["scanning"]["progress"], json!(0.5), "{w}");
        assert!((42..50).contains(&w["scanning"]["duration"].as_u64().unwrap()), "{w}");
        // Caught up again: the scan clock stops.
        let mut st = s.status.write().await;
        st.scanned = Some(2_000);
        st.track_scan();
        assert!(st.scan_started.is_none());
        drop(st);

        let v = call(r#"{"method":"zipherd_version","id":1}"#).await["result"].clone();
        assert_eq!(v["version"], json!(env!("CARGO_PKG_VERSION")));
        assert_eq!(v["network"], json!("test"));
        assert!(v["rev"].is_null() || v["rev"].is_string(), "{v}");
    }

    /// `getwalletinfo.txcount` on the SDK store reads its transactions table.
    #[tokio::test]
    async fn wallet_info_txcount_on_the_sdk_store() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let (_, v) = post_with(s, None, r#"{"method":"getwalletinfo","id":1}"#).await;
        assert_eq!(v["result"]["txcount"], json!(0), "{v}");
    }

    /// Regression (0.6.1 review): before the first block is scanned (no
    /// scanned height, the node's tip known) the wallet is scanning, and
    /// sync's clock runs; `getwalletinfo.scanning` said `false`.
    #[tokio::test]
    async fn wallet_info_is_scanning_before_the_first_block() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        assert_eq!(with_w(&s, |w| w.scanned_height()).await.unwrap(), None);
        s.status.write().await.set_tip(BlockHeight::from_u32(280_100));
        assert!(s.status.read().await.scan_started.is_some(), "sync counts it as scanning");
        let (_, v) = post_with(s, None, r#"{"method":"getwalletinfo","id":1}"#).await;
        let scanning = &v["result"]["scanning"];
        assert_eq!(scanning["progress"], json!(0.0), "{v}");
        assert!(scanning["duration"].is_u64(), "{v}");
    }

    /// `z_listunspent` and `zipherd_notesummary` on the node store.
    #[tokio::test]
    async fn shielded_note_listing_on_the_lean_store() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let call = |body: &str| {
            let s = s.clone();
            let body = body.to_string();
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        let ua = call(r#"{"method":"getnewaddress","id":1}"#).await["result"].as_str().unwrap().to_string();
        {
            let mut lean = s.backend.lean().unwrap().lock().await;
            let note = |i: u8, height: u32, value: u64, scope: u8, coinbase: bool| crate::lean::Note {
                pool: crate::lean::Pool::Orchard,
                txid: [i; 32],
                index: 1,
                height,
                position: u64::from(i),
                value_zat: value,
                nf: [i; 32],
                cm: [0; 32],
                is_change: scope == 1,
                coinbase,
                spent: None,
                path: None,
                account: 0,
                scope,
                recipient: vec![],
                rseed: [0; 32],
                rho: [0; 32],
                version: 2,
                pending: None,
            };
            let mut spent = note(4, 800, 7, 0, false);
            spent.spent = Some((900, [9; 32]));
            lean.notes = vec![
                note(1, 950, 26_000_000, 0, true), // coinbase, 51 deep: immature
                note(2, 990, 150_000_000, 0, false),
                note(3, 999, 500_000, 1, false), // change, 2 deep: pending
                spent,
            ];
            lean.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                     VALUES (?1, 3, 1, 0, 0, ?2, 150000000, ?3)",
                    rusqlite::params![vec![2u8; 32], ua, b"thanks".to_vec()],
                )
                .unwrap();
        }
        // Watch-only (no seed here): listed only with includeWatchonly, as in zcashd.
        assert_eq!(call(r#"{"method":"z_listunspent","id":1}"#).await["result"], json!([]));
        let l = call(r#"{"method":"z_listunspent","params":[1,9999999,true],"id":1}"#).await;
        let rows = l["result"].as_array().unwrap();
        assert_eq!(rows.len(), 3, "{l}");
        let r = &rows[1];
        assert_eq!(r["txid"], json!("02".repeat(32)));
        assert_eq!(r["pool"], json!("orchard"));
        assert_eq!(r["actionindex"], json!(1));
        assert_eq!(r["confirmations"], json!(11));
        assert_eq!(r["spendable"], json!(false));
        assert_eq!(r["address"], json!(ua));
        assert_eq!(r["amount"], json!(1.5));
        assert_eq!(r["amountZat"], json!(150_000_000));
        assert_eq!(r["memoStr"], json!("thanks"));
        assert_eq!(r["memo"].as_str().unwrap().len(), 1024);
        assert_eq!(r["change"], json!(false));
        assert_eq!(rows[0]["generated"], json!(true));
        assert_eq!(rows[2]["change"], json!(true));
        assert!(rows[2].get("address").is_none());
        let deep = call(r#"{"method":"z_listunspent","params":[10,9999999,true],"id":1}"#).await;
        assert_eq!(deep["result"].as_array().unwrap().len(), 2);
        let at = call(&format!(r#"{{"method":"z_listunspent","params":[1,9999999,true,["{ua}"]],"id":1}}"#)).await;
        assert_eq!(at["result"].as_array().unwrap().len(), 1);
        let dup =
            call(&format!(r#"{{"method":"z_listunspent","params":[1,9999999,true,["{ua}","{ua}"]],"id":1}}"#)).await;
        assert_eq!(dup["error"]["code"], json!(code::INVALID_PARAMETER));
        let t = call(
            r#"{"method":"z_listunspent","params":[1,9999999,true,["tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"]],"id":1}"#,
        )
        .await;
        assert_eq!(t["error"]["code"], json!(code::INVALID_ADDRESS));
        let bad = call(r#"{"method":"z_listunspent","params":[5,2],"id":1}"#).await;
        assert_eq!(bad["error"]["code"], json!(code::INVALID_PARAMETER));

        let sum = call(r#"{"method":"zipherd_notesummary","id":1}"#).await["result"].clone();
        assert_eq!(sum["notes"]["count"], json!(3));
        assert_eq!(sum["pools"]["orchard"]["count"], json!(3));
        assert_eq!(sum["spendable"]["amount"], json!(1.5));
        assert_eq!(sum["pending"]["amountZat"], json!(500_000));
        assert_eq!(sum["immature"]["count"], json!(1));
        assert_eq!(sum["dust"]["count"], json!(1));
        assert_eq!(sum["largest"], json!(1.5));
        assert_eq!(sum["transparent"]["amountZat"], json!(50_000));
        assert_eq!(sum["sizes"].as_array().unwrap().len(), 6);
        let b = call(r#"{"method":"getbalances","id":1}"#).await;
        assert_eq!(b["result"]["mine"]["trusted"], sum["spendable"]["amount"]);
        assert_eq!(b["result"]["mine"]["immature"], sum["immature"]["amount"]);
        assert!(call(r#"{"method":"help","params":["z_listunspent"],"id":1}"#).await["result"].is_string());

        // With a spending key the notes are listed by default, spendable.
        std::fs::write(s.config.seed_path(), b"{}").unwrap();
        let l = call(r#"{"method":"z_listunspent","id":1}"#).await;
        assert_eq!(l["result"][1]["spendable"], json!(true));
        // The coinbase note is immature (under 100 confirmations): not spendable.
        assert_eq!(l["result"][0]["generated"], json!(true));
        assert_eq!(l["result"][0]["spendable"], json!(false));
        let u = call(r#"{"method":"listunspent","id":1}"#).await;
        assert_eq!(u["result"][0]["spendable"], json!(true), "{u}");
        // zcashd's sums: everything at 1 confirmation (the change 2 deep
        // too), not getbalances' trusted funds; immature coinbase left out.
        let t = call(r#"{"method":"z_gettotalbalance","id":1}"#).await;
        assert_eq!(t["result"], json!({"transparent": "0.0005", "private": "1.505", "total": "1.5055"}));
        let t = call(r#"{"method":"z_gettotalbalance","params":[10],"id":1}"#).await;
        assert_eq!(t["result"], json!({"transparent": "0.0005", "private": "1.50", "total": "1.5005"}));
        // minconf 0: a payment to us still in the mempool counts too.
        {
            let lean = s.backend.lean().unwrap().lock().await;
            lean.conn
                .execute(
                    "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
                     VALUES (?1, NULL, NULL, NULL, 0, NULL, 0, x'00')",
                    [vec![0x77u8; 32]],
                )
                .unwrap();
            lean.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                     VALUES (?1, 3, 0, 0, 0, ?2, 7000, NULL)",
                    rusqlite::params![vec![0x77u8; 32], ua],
                )
                .unwrap();
        }
        let t = call(r#"{"method":"z_gettotalbalance","params":[0],"id":1}"#).await;
        assert_eq!(t["result"]["private"], json!("1.50507"), "{t}");
        let t = call(r#"{"method":"z_gettotalbalance","id":1}"#).await;
        assert_eq!(t["result"]["private"], json!("1.505"), "{t}");
    }

    /// Shielded notes for the `listunspent` tests, on top of `lean_state`'s
    /// transparent deposit (tip 1,000): immature Orchard coinbase, a held
    /// Orchard note, a Sapling and an Orchard note paid to `ua`, Ironwood
    /// change, a spent note and a payment still in the mempool.
    async fn listunspent_notes(s: &Arc<AppState>, ua: &str) {
        let mut lean = s.backend.lean().unwrap().lock().await;
        let note = |i: u8, pool: crate::lean::Pool, height: u32, value: u64, scope: u8| crate::lean::Note {
            pool,
            txid: [i; 32],
            index: u32::from(i) + 10,
            height,
            position: u64::from(i),
            value_zat: value,
            nf: [i; 32],
            cm: [0; 32],
            is_change: scope == 1,
            coinbase: false,
            spent: None,
            path: None,
            account: 0,
            scope,
            recipient: vec![],
            rseed: [0; 32],
            rho: [0; 32],
            version: 2,
            pending: None,
        };
        use crate::lean::Pool::{Ironwood, Orchard, Sapling};
        let mut coinbase = note(4, Orchard, 950, 26_000_000, 0);
        coinbase.coinbase = true;
        let mut held = note(5, Orchard, 980, 9_000_000, 0);
        held.pending = Some(([0xb5; 32], 1_010));
        let mut spent = note(6, Orchard, 800, 7, 0);
        spent.spent = Some((900, [9; 32]));
        lean.notes = vec![
            coinbase,
            held,
            note(1, Sapling, 990, 30_000_000, 0),
            note(2, Orchard, 990, 150_000_000, 0),
            note(3, Ironwood, 999, 500_000, 1),
            spent,
        ];
        // History: who each note was paid to (pool codes 2, 3, 4). The change
        // row names an address too; it must not surface or match a filter.
        for (i, pool, kind) in
            [(1u8, 2, crate::lean_h::RECEIVE), (2, 3, crate::lean_h::RECEIVE), (3, 4, crate::lean_h::CHANGE)]
        {
            lean.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                     VALUES (?1, ?2, ?3, 0, ?4, ?5, 1, NULL)",
                    rusqlite::params![vec![i; 32], pool, u32::from(i) + 10, kind, ua],
                )
                .unwrap();
        }
        // A payment to us that is not mined: history knows it, the notes do not.
        lean.conn
            .execute(
                "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
                 VALUES (?1, NULL, NULL, NULL, 0, NULL, 0, x'00')",
                [vec![0x77u8; 32]],
            )
            .unwrap();
        lean.conn
            .execute(
                "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                 VALUES (?1, 3, 0, 0, 0, ?2, 7000, NULL)",
                rusqlite::params![vec![0x77u8; 32], ua],
            )
            .unwrap();
    }

    fn keys(v: &Value) -> Vec<&str> {
        v.as_object().unwrap().keys().map(String::as_str).collect()
    }

    /// `listunspent` in zecd's shape (the default): transparent outputs, then
    /// one entry per unspent shielded note, each naming its pool.
    #[tokio::test]
    async fn listunspent_lists_shielded_notes_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        assert!(s.config.listunspent_shielded);
        let call = |body: String| {
            let s = s.clone();
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        let list = |params: String| call(format!(r#"{{"method":"listunspent","params":{params},"id":1}}"#));
        // An Orchard-only address, handed out at a diversifier index where
        // the key has a Sapling receiver too; and that index's other forms.
        let (j, full, sapling) = {
            use zcash_keys::address::Address;
            let network = s.config.chain.network();
            let lean = s.backend.lean().unwrap().lock().await;
            let keys = lean.tx_keys(&network).unwrap();
            let k = keys.addr(crate::wstore::LEAN_ACCOUNT).unwrap();
            (crate::parity_rpc::SHIELDED_FLOOR..)
                .find_map(|j| {
                    let full = k.full_address(&network, &zip32::DiversifierIndex::try_from(j).unwrap())?;
                    let Some(Address::Unified(u)) = Address::decode(&network, &full) else { return None };
                    let sapling = Address::Sapling(Box::new(*u.sapling()?)).encode(&network);
                    Some((j, full, sapling))
                })
                .unwrap()
        };
        let ua = call(format!(r#"{{"method":"z_getaddressforaccount","params":[0,["orchard"],{j}],"id":1}}"#)).await
            ["result"]["address"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(ua, full);
        let deposit = {
            let lean = s.backend.lean().unwrap().lock().await;
            lean.taddrs.iter().find(|x| x.scope == 0 && x.index == 0).unwrap().encoded.clone()
        };
        listunspent_notes(&s, &ua).await;

        // No spending key here (watch-only): everything is listed, nothing is spendable.
        let all = list("[]".into()).await["result"].clone();
        let rows = all.as_array().unwrap();
        let id = |r: &Value| (r["pool"].as_str().unwrap().to_string(), r["txid"].as_str().unwrap()[..2].to_string());
        assert_eq!(
            rows.iter().map(id).collect::<Vec<_>>(),
            [("transparent", "05"), ("orchard", "04"), ("sapling", "01"), ("orchard", "02"), ("ironwood", "03")]
                .map(|(p, t)| (p.to_string(), t.to_string())),
            "transparent first, then notes oldest first; held, spent and unmined ones left out: {all}"
        );
        assert!(rows.iter().all(|r| r["spendable"] == json!(false) && r["solvable"] == json!(true)), "{all}");
        assert!(rows.iter().all(|r| r["safe"] == json!(true)));

        // The transparent entry is what it was, plus its pool.
        let t = &rows[0];
        assert_eq!(
            keys(t),
            [
                "address",
                "amount",
                "confirmations",
                "generated",
                "pool",
                "safe",
                "scriptPubKey",
                "solvable",
                "spendable",
                "txid",
                "vout"
            ]
        );
        assert_eq!(t["address"], json!(deposit));
        assert_eq!((&t["amount"], &t["confirmations"], &t["generated"]), (&json!(0.0005), &json!(51), &json!(false)));

        // A note: the creating output or action as (txid, vout), no script, no `generated`.
        for r in &rows[1..] {
            assert_eq!(
                keys(r),
                ["address", "amount", "confirmations", "pool", "safe", "solvable", "spendable", "txid", "vout"],
                "{r}"
            );
        }
        assert_eq!(
            rows[3],
            json!({
                "txid": "02".repeat(32), "vout": 12, "address": ua, "amount": 1.5, "confirmations": 11,
                "spendable": false, "solvable": true, "safe": true, "pool": "orchard",
            })
        );
        assert_eq!((&rows[2]["vout"], &rows[2]["address"], &rows[2]["amount"]), (&json!(11), &json!(ua), &json!(0.3)));
        assert_eq!(rows[1]["address"], json!(""), "no history row yet: {all}");
        // Change has no address, whatever history recorded.
        assert_eq!((&rows[4]["address"], &rows[4]["confirmations"]), (&json!(""), &json!(2)));

        // Depth. Mined funds are always safe.
        assert_eq!(list("[1,9999999,[],true]".into()).await["result"], all);
        assert_eq!(list("[1,9999999,[],false]".into()).await["result"], all, "every mined entry is safe");
        // minconf 0 adds what is not mined yet (zecd, Bitcoin Core): with 0
        // confirmations, never spendable; someone else's payment is unsafe,
        // the outputs of our own unmined send are safe; an expired
        // transaction is gone.
        {
            let lean = s.backend.lean().unwrap().lock().await;
            for (txid, expiry) in [(0x88u8, 0u32), (0x99, 900)] {
                lean.conn
                    .execute(
                        "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
                         VALUES (?1, NULL, NULL, NULL, 0, NULL, ?2, x'00')",
                        rusqlite::params![vec![txid; 32], expiry],
                    )
                    .unwrap();
            }
            lean.conn
                .execute(
                    "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix)
                     VALUES (?1, x'00', 1001, 1040, 10000, 0, 0)",
                    [vec![0x88u8; 32]],
                )
                .unwrap();
            for (txid, pool, idx, kind, address, value) in [
                (0x88u8, 3u8, 1u32, crate::lean_h::CHANGE, Some(ua.as_str()), 40_000i64),
                (0x88, 0, 2, crate::lean_h::RECEIVE, Some(deposit.as_str()), 30_000),
                (0x99, 3, 0, crate::lean_h::RECEIVE, Some(ua.as_str()), 1_000),
            ] {
                lean.conn
                    .execute(
                        "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                         VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, NULL)",
                        rusqlite::params![vec![txid; 32], pool, idx, kind, address, value],
                    )
                    .unwrap();
            }
        }
        assert_eq!(list("[1]".into()).await["result"], all, "minconf 1 lists mined funds only");
        let zero = list("[0]".into()).await["result"].clone();
        let z = zero.as_array().unwrap();
        let id0 = |r: &Value| (r["pool"].as_str().unwrap().to_string(), r["txid"].as_str().unwrap()[..2].to_string());
        assert_eq!(
            z.iter().map(id0).collect::<Vec<_>>(),
            [
                ("transparent", "05"),
                ("transparent", "88"),
                ("orchard", "04"),
                ("sapling", "01"),
                ("orchard", "02"),
                ("ironwood", "03"),
                ("orchard", "77"),
                ("orchard", "88"),
            ]
            .map(|(p, t)| (p.to_string(), t.to_string())),
            "{zero}"
        );
        assert_eq!(
            z[1],
            json!({
                "txid": "88".repeat(32), "vout": 2, "address": deposit,
                "scriptPubKey": t["scriptPubKey"], "amount": 0.0003, "confirmations": 0, "generated": false,
                "spendable": false, "solvable": true, "safe": true, "pool": "transparent",
            })
        );
        assert_eq!(
            z[6],
            json!({
                "txid": "77".repeat(32), "vout": 0, "address": ua, "amount": 0.00007, "confirmations": 0,
                "spendable": false, "solvable": true, "safe": false, "pool": "orchard",
            })
        );
        assert_eq!((&z[7]["address"], &z[7]["safe"], &z[7]["vout"]), (&json!(""), &json!(true), &json!(1)), "change");
        // include_unsafe false leaves out someone else's unmined payment only.
        let safe = list("[0,9999999,[],false]".into()).await["result"].clone();
        assert_eq!(safe.as_array().unwrap().len(), 7);
        assert!(!safe.as_array().unwrap().contains(&z[6]));
        // maxconf 0: only what is not mined.
        assert_eq!(list("[0,0]".into()).await["result"], json!([z[1], z[6], z[7]]));
        // A transparent output locked with lockunspent is not listed, mined or not.
        s.backend.lean().unwrap().lock().await.lock_utxos(0, &[([0x88; 32], 2)], false);
        assert_eq!(list("[0,0]".into()).await["result"], json!([z[6], z[7]]), "locked unmined output");
        s.backend.lean().unwrap().lock().await.unlock_all_utxos(0);
        assert_eq!(list("[0,0]".into()).await["result"], json!([z[1], z[6], z[7]]));
        // An address filter matches an unmined payment in any form of the
        // address; change matches none.
        assert_eq!(list(format!(r#"[0,0,["{full}"]]"#)).await["result"], json!([z[6]]));
        assert_eq!(list(format!(r#"[0,0,["{deposit}"]]"#)).await["result"], json!([z[1]]));
        assert_eq!(list("[11]".into()).await["result"].as_array().unwrap().len(), 4);
        assert_eq!(list("[12]".into()).await["result"].as_array().unwrap().len(), 2);
        let shallow = list("[1,11]".into()).await["result"].clone();
        assert_eq!(
            shallow.as_array().unwrap().iter().map(id).map(|(p, _)| p).collect::<Vec<_>>(),
            ["sapling", "orchard", "ironwood"]
        );
        assert_eq!(list("[5,2]".into()).await["result"], json!([]));

        // Addresses: a note matches the address it was paid to, change matches none.
        let at = list(format!(r#"[1,9999999,["{ua}"]]"#)).await["result"].clone();
        assert_eq!(at.as_array().unwrap().iter().map(id).map(|(p, _)| p).collect::<Vec<_>>(), ["sapling", "orchard"]);
        assert_eq!(list(format!(r#"[1,9999999,"{ua}"]"#)).await["result"], at);
        // The same address written with other receivers (every receiver
        // the key has there, the bare Sapling address) is the same address.
        for form in [full, sapling] {
            assert_eq!(list(format!(r#"[1,9999999,["{form}"]]"#)).await["result"], at, "{form}");
            let z = call(format!(r#"{{"method":"z_listunspent","params":[1,9999999,true,["{form}"]],"id":1}}"#)).await;
            let same = call(format!(r#"{{"method":"z_listunspent","params":[1,9999999,true,["{ua}"]],"id":1}}"#)).await;
            assert_eq!(z["result"], same["result"], "{form}");
            assert!(z["result"].as_array().unwrap().iter().any(|n| n["address"] == json!(ua)), "{z}");
        }
        let t_only = list(format!(r#"[1,9999999,["{deposit}"]]"#)).await["result"].clone();
        assert_eq!(t_only, json!([rows[0]]));
        assert_eq!(list(format!(r#"[1,9999999,["{deposit}","{ua}"]]"#)).await["result"].as_array().unwrap().len(), 3);
        assert_eq!(list(r#"[1,9999999,"*"]"#.into()).await["result"], all);
        assert_eq!(list(r#"[1,9999999,["tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"]]"#.into()).await["result"], json!([]));
        let dup = list(format!(r#"[1,9999999,["{ua}","{ua}"]]"#)).await;
        assert_eq!(dup["error"]["code"], json!(code::INVALID_PARAMETER), "{dup}");
        assert_eq!(list(r#"[1,9999999,["nonsense"]]"#.into()).await["error"]["code"], json!(code::INVALID_ADDRESS));
        assert_eq!(list(r#"[1,9999999,[],"yes"]"#.into()).await["error"]["code"], json!(code::TYPE_ERROR));

        // `z_listunspent` is what it was (held notes still only on request).
        let z = call(r#"{"method":"z_listunspent","params":[1,9999999,true],"id":1}"#.into()).await;
        assert_eq!(z["result"].as_array().unwrap().len(), 4, "{z}");
        assert!(z["result"][1].get("vout").is_none() && z["result"][1]["outindex"] == json!(11), "{z}");

        // With a spending key: spendable, except Sapling and immature coinbase.
        std::fs::write(s.config.seed_path(), b"{}").unwrap();
        let all = list("[]".into()).await["result"].clone();
        let spendable: Vec<bool> = all.as_array().unwrap().iter().map(|r| r["spendable"].as_bool().unwrap()).collect();
        assert_eq!(spendable, [true, false, false, true, true], "{all}");

        // Importing another wallet's address list: the address we handed out
        // stays ours, a transparent one is skipped, nothing is rewritten.
        let import =
            |params: String| call(format!(r#"{{"method":"zipherd_importaddresses","params":{params},"id":1}}"#));
        let done = import(format!(r#"[["{deposit}","{ua}"]]"#)).await;
        assert_eq!(
            done["result"],
            json!({"imported": 0, "already_known": 1, "kept": [], "skipped": 1, "not_ours": [], "rows_rewritten": 0}),
            "{done}"
        );
        assert_eq!(import("[]".into()).await["error"]["code"], json!(code::INVALID_PARAMETER));
        assert_eq!(import("[[1]]".into()).await["error"]["code"], json!(code::TYPE_ERROR));
    }

    /// `getreceivedbyaddress` and `listreceivedbyaddress`: minconf 0 shows
    /// receipts not mined yet, an address matches in any form (zecd), immature
    /// transparent coinbase only on request (zecd's argument), zcashd's empty
    /// address filter and `amountZat`.
    #[tokio::test]
    async fn received_by_address_minconf_forms_and_coinbase() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let call = |body: String| {
            let s = s.clone();
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        // An Orchard-only address handed out at an index where the key has
        // a Sapling receiver too, and that index's other forms.
        let (j, full, sapling) = {
            use zcash_keys::address::Address;
            let network = s.config.chain.network();
            let lean = s.backend.lean().unwrap().lock().await;
            let keys = lean.tx_keys(&network).unwrap();
            let k = keys.addr(crate::wstore::LEAN_ACCOUNT).unwrap();
            (crate::parity_rpc::SHIELDED_FLOOR..)
                .find_map(|j| {
                    let full = k.full_address(&network, &zip32::DiversifierIndex::try_from(j).unwrap())?;
                    let Some(Address::Unified(u)) = Address::decode(&network, &full) else { return None };
                    let sapling = Address::Sapling(Box::new(*u.sapling()?)).encode(&network);
                    Some((j, full, sapling))
                })
                .unwrap()
        };
        let ua = call(format!(r#"{{"method":"z_getaddressforaccount","params":[0,["orchard"],{j}],"id":1}}"#)).await
            ["result"]["address"]
            .as_str()
            .unwrap()
            .to_string();
        let deposit = {
            let lean = s.backend.lean().unwrap().lock().await;
            lean.taddrs.iter().find(|x| x.scope == 0 && x.index == 0).unwrap().encoded.clone()
        };
        {
            // Tip 1,000. Orchard at `ua` 11 deep, Sapling at the bare Sapling
            // form 6 deep, Orchard at `ua` not mined, transparent coinbase at
            // the deposit address 41 deep (immature).
            let lean = s.backend.lean().unwrap().lock().await;
            for (txid, height, coinbase, pool, idx, address, value) in [
                (0xa1u8, Some(990u32), false, 3u8, 0u32, ua.as_str(), 100_000i64),
                (0xa2, Some(995), false, 2, 0, sapling.as_str(), 20_000),
                (0xa3, None, false, 3, 1, ua.as_str(), 3_000),
                (0xa4, Some(960), true, 0, 0, deposit.as_str(), 625_000_000),
            ] {
                lean.conn
                    .execute(
                        "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
                         VALUES (?1, ?2, NULL, NULL, ?3, NULL, 0, x'00')",
                        rusqlite::params![vec![txid; 32], height, coinbase],
                    )
                    .unwrap();
                lean.conn
                    .execute(
                        "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                         VALUES (?1, ?2, ?3, 0, 0, ?4, ?5, NULL)",
                        rusqlite::params![vec![txid; 32], pool, idx, address, value],
                    )
                    .unwrap();
            }
        }
        let get = |params: String| call(format!(r#"{{"method":"getreceivedbyaddress","params":{params},"id":1}}"#));
        let list = |params: String| call(format!(r#"{{"method":"listreceivedbyaddress","params":{params},"id":1}}"#));

        // Any form of the address answers with what the index received.
        for form in [&ua, &full, &sapling] {
            assert_eq!(get(format!(r#"["{form}"]"#)).await["result"], json!(0.0012), "{form}");
            assert_eq!(get(format!(r#"["{form}",0]"#)).await["result"], json!(0.00123), "minconf 0: {form}");
            assert_eq!(get(format!(r#"["{form}",7]"#)).await["result"], json!(0.001), "{form}");
        }
        // Immature transparent coinbase only on request (zecd's third argument).
        assert_eq!(get(format!(r#"["{deposit}"]"#)).await["result"], json!(0.0005));
        assert_eq!(get(format!(r#"["{deposit}",1,false]"#)).await["result"], json!(0.0005));
        assert_eq!(get(format!(r#"["{deposit}",1,true]"#)).await["result"], json!(6.2505));
        assert_eq!(get(format!(r#"["{deposit}",1,1]"#)).await["error"]["code"], json!(code::TYPE_ERROR));
        let foreign = get(r#"["tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"]"#.into()).await;
        assert_eq!(foreign["error"]["code"], json!(code::WALLET_ERROR), "{foreign}");

        let all = list("[]".into()).await["result"].clone();
        assert_eq!(
            all,
            json!([
                {"address": deposit, "amount": 0.0005, "amountZat": 50_000, "confirmations": 51, "label": "",
                 "txids": ["05".repeat(32)]},
                {"address": ua, "amount": 0.0012, "amountZat": 120_000, "confirmations": 6, "label": "",
                 "txids": ["a1".repeat(32), "a2".repeat(32)]},
            ]),
            "{all}"
        );
        // zcashd's placeholder: an empty filter is no filter.
        assert_eq!(list(r#"[1,false,false,""]"#.into()).await["result"], all);
        let zero = list("[0]".into()).await["result"].clone();
        assert_eq!((&zero[1]["amountZat"], &zero[1]["confirmations"]), (&json!(123_000), &json!(0)), "{zero}");
        assert_eq!(zero[1]["txids"].as_array().unwrap().len(), 3);
        // A filter in any form selects the address, listed as handed out.
        for form in [&full, &sapling, &ua] {
            assert_eq!(list(format!(r#"[1,false,false,"{form}"]"#)).await["result"], json!([all[1]]), "{form}");
        }
        let cb = list(format!(r#"[1,false,false,"{deposit}",true]"#)).await["result"].clone();
        assert_eq!((&cb[0]["amount"], &cb[0]["amountZat"]), (&json!(6.2505), &json!(625_050_000)), "{cb}");
        assert_eq!(cb[0]["confirmations"], json!(41));
        assert_eq!(list(r#"[1,false,false,"",1]"#.into()).await["error"]["code"], json!(code::TYPE_ERROR));
    }

    /// `getbalance`'s fourth argument (zcashd's inZat): integer zatoshis.
    #[tokio::test]
    async fn getbalance_in_zatoshis() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let call = |body: &'static str| {
            let s = s.clone();
            async move { post(s, Some("__cookie__:secret"), body).await.1 }
        };
        {
            let mut lean = s.backend.lean().unwrap().lock().await;
            lean.notes = vec![crate::lean::Note {
                pool: crate::lean::Pool::Orchard,
                txid: [2; 32],
                index: 1,
                height: 900,
                position: 2,
                value_zat: 150_000_123,
                nf: [2; 32],
                cm: [0; 32],
                is_change: false,
                coinbase: false,
                spent: None,
                path: None,
                account: 0,
                scope: 0,
                recipient: vec![],
                rseed: [0; 32],
                rho: [0; 32],
                version: 2,
                pending: None,
            }];
        }
        assert_eq!(call(r#"{"method":"getbalance","id":1}"#).await["result"], json!(1.50000123));
        assert_eq!(
            call(r#"{"method":"getbalance","params":["*",1,false,false],"id":1}"#).await["result"],
            json!(1.50000123)
        );
        let z = call(r#"{"method":"getbalance","params":["*",1,false,true],"id":1}"#).await;
        assert_eq!(z["result"], json!(150_000_123), "{z}");
        assert!(z["result"].is_u64());
        let z = call(r#"{"method":"getbalance","params":[null,null,null,true],"id":1}"#).await;
        assert_eq!(z["result"], json!(150_000_123), "{z}");
        let bad = call(r#"{"method":"getbalance","params":["*",1,false,"yes"],"id":1}"#).await;
        assert_eq!(bad["error"]["code"], json!(code::TYPE_ERROR), "{bad}");
    }

    /// `listunspent_shielded = false`: transparent outputs only, in the shape
    /// `listunspent` had before it listed notes.
    #[tokio::test]
    async fn listunspent_transparent_only_when_opted_out() {
        let dir = tempfile::tempdir().unwrap();
        let file = FileConfig {
            node_rpc: Some("http://127.0.0.1:1".into()),
            listunspent_shielded: Some(false),
            ..Default::default()
        };
        let s = lean_state_file(dir.path(), crate::auth::Auth::single("__cookie__:secret"), file);
        let call = |body: String| {
            let s = s.clone();
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        let ua = call(r#"{"method":"getnewaddress","id":1}"#.into()).await["result"].as_str().unwrap().to_string();
        let (deposit, script) = {
            let lean = s.backend.lean().unwrap().lock().await;
            let a = lean.taddrs.iter().find(|x| x.scope == 0 && x.index == 0).unwrap();
            (a.encoded.clone(), hex::encode(&a.script))
        };
        listunspent_notes(&s, &ua).await;
        let want = json!([{
            "txid": "05".repeat(32),
            "vout": 0,
            "address": deposit,
            "scriptPubKey": script,
            "amount": 0.0005,
            "confirmations": 51,
            "generated": false,
            "spendable": false,
            "solvable": true,
            "safe": true,
        }]);
        let u = call(r#"{"method":"listunspent","id":1}"#.into()).await;
        assert_eq!(u["result"], want, "no notes and no pool label: {u}");
        assert_eq!(call(r#"{"method":"listunspent","params":[0],"id":1}"#.into()).await["result"], want);
        // Its address filter is transparent-only, as before.
        let z = call(format!(r#"{{"method":"listunspent","params":[1,9999999,["{ua}"]],"id":1}}"#)).await;
        assert_eq!(z["error"]["code"], json!(code::INVALID_ADDRESS), "{z}");
        // The notes are still there for `z_listunspent`.
        let z = call(r#"{"method":"z_listunspent","params":[1,9999999,true],"id":1}"#.into()).await;
        assert_eq!(z["result"].as_array().unwrap().len(), 4, "{z}");
    }

    /// A named wallet in the default wallet's node store: its own account
    /// (another seed), deposit and history; neither wallet sees the other's.
    #[tokio::test]
    async fn wallets_sharing_a_node_store_see_only_their_own_account() {
        let dir = tempfile::tempdir().unwrap();
        let default = lean_state(dir.path());
        let handle = default.backend.handle().unwrap().clone();
        let network = default.config.chain.network();
        {
            let mut lean = handle.store.lock().await;
            let usk =
                zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, &[9u8; 32], zip32::AccountId::ZERO).unwrap();
            let id = lean.next_account_id();
            assert_eq!(id, 1);
            lean.add_account(crate::lean::AccountRow {
                id,
                name: Some(crate::wstore::owner_name("hot")),
                ufvk: usk.to_unified_full_viewing_key().encode(&network).unwrap(),
                birthday: 900,
                seed_fingerprint: None,
                zip32_index: Some(0),
            })
            .unwrap();
            lean.ensure_gap(&network).unwrap();
            // Both wallets' deposits: the node reports UTXOs for every account.
            let utxo = |a: &crate::lean_t::TAddr, txid: u8, value_zat: u64| crate::node_rpc::Utxo {
                address: a.encoded.clone(),
                txid: [txid; 32],
                index: 0,
                script: a.script.clone(),
                value_zat,
                height: 950,
            };
            let d0 = lean.taddrs.iter().find(|a| a.account == 0 && a.scope == 0 && a.index == 0).unwrap().clone();
            let h0 = lean.taddrs.iter().find(|a| a.account == 1 && a.scope == 0 && a.index == 0).unwrap().clone();
            assert_ne!(d0.encoded, h0.encoded);
            lean.replace_utxos(
                &[utxo(&d0, 5, 50_000), utxo(&h0, 6, 70_000)],
                &[(([5u8; 32], 0u32), false), (([6u8; 32], 0u32), false)].into(),
            )
            .unwrap();
            lean.conn
                .execute(
                    "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw) VALUES (?1, 950, ?2, 1700000000, 0, NULL, 0, x'01')",
                    rusqlite::params![vec![6u8; 32], vec![0xcdu8; 32]],
                )
                .unwrap();
            lean.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat) VALUES (?1, 0, 0, 1, 0, ?2, 70000)",
                    rusqlite::params![vec![6u8; 32], h0.encoded],
                )
                .unwrap();
        }
        let hot_dir = dir.path().join("hot");
        std::fs::create_dir_all(&hot_dir).unwrap();
        let (tx, _rx) = watch::channel(false);
        let mut config = default.config.clone();
        config.datadir = hot_dir.clone();
        let hot = Arc::new(AppState {
            config: config.clone(),
            wallet_name: "hot".into(),
            wallets: std::sync::Weak::new(),
            status: default.status.clone(),
            started: Instant::now(),
            auth: default.auth.clone(),
            shutdown: tx,
            keystore: Default::default(),
            store: Arc::new(std::sync::Mutex::new(Store::open(&config.store_path()).unwrap())),
            send_lock: Default::default(),
            operations: Default::default(),
            unlock_lock: Default::default(),
            events: Arc::new(std::sync::Mutex::new(crate::events::EventDb::open(&config.store_path()).unwrap())),
            backend: crate::wstore::Backend::Lean(handle.follower("hot")),
            mining: Default::default(),
            in_use: Default::default(),
        });
        let call = |s: &Arc<AppState>, body: String| {
            let s = s.clone();
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        // Balances, unspent outputs and history: each wallet's own.
        for (s, amount, txid) in [(&default, 0.0005, "05"), (&hot, 0.0007, "06")] {
            let b = call(s, r#"{"method":"getbalances","id":1}"#.into()).await;
            assert_eq!(b["result"]["transparent"]["trusted"], json!(amount), "{}", s.wallet_name);
            let u = call(s, r#"{"method":"listunspent","id":1}"#.into()).await;
            assert_eq!(u["result"].as_array().unwrap().len(), 1, "{}", s.wallet_name);
            assert_eq!(u["result"][0]["amount"], json!(amount));
            let l = call(s, r#"{"method":"listtransactions","id":1}"#.into()).await;
            assert_eq!(l["result"].as_array().unwrap().len(), 1, "{}", s.wallet_name);
            assert_eq!(l["result"][0]["txid"], json!(txid.repeat(32)));
        }
        // The other wallet's transaction is not found.
        let g = call(&hot, format!(r#"{{"method":"gettransaction","params":["{}"],"id":1}}"#, "05".repeat(32))).await;
        assert!(g["error"].is_object(), "{g}");
        let g =
            call(&default, format!(r#"{{"method":"gettransaction","params":["{}"],"id":1}}"#, "06".repeat(32))).await;
        assert!(g["error"].is_object(), "{g}");
        {
            let lean = handle.store.lock().await;
            assert!(lean.raw_tx_of(1, &[5u8; 32]).unwrap().is_none());
            assert_eq!(lean.raw_tx_of(1, &[6u8; 32]).unwrap(), Some(vec![1]));
        }
        // New addresses come from each wallet's own keys.
        let a = call(&hot, r#"{"method":"getnewaddress","id":1}"#.into()).await["result"].as_str().unwrap().to_string();
        for (s, mine) in [(&hot, true), (&default, false)] {
            let v = call(s, format!(r#"{{"method":"validateaddress","params":["{a}"],"id":1}}"#)).await;
            assert_eq!(v["result"]["ismine"], json!(mine), "{}", s.wallet_name);
        }
        let k0 = call(&default, r#"{"method":"z_exportviewingkey","id":1}"#.into()).await;
        let k1 = call(&hot, r#"{"method":"z_exportviewingkey","id":1}"#.into()).await;
        assert!(k0["result"].is_string() && k1["result"].is_string());
        assert_ne!(k0["result"], k1["result"]);
    }

    #[tokio::test]
    async fn credentials_only_reach_their_allowed_methods() {
        let dir = tempfile::tempdir().unwrap();
        let (watch, _) = crate::auth::generate("watch", Some("watch-password-12345")).unwrap();
        let cfg = crate::auth::AuthConfig {
            rpcauth: vec![watch],
            allowed_methods: None,
            user_methods: [("watch".to_string(), ["getblockcount", "getbalance"].map(String::from).into())].into(),
        };
        let s = lean_state_with(dir.path(), Arc::new(crate::auth::Auth::new(&cfg, "ops:ops-password-123456").unwrap()));
        let (st, r) = post(s.clone(), Some("watch:watch-password-12345"), r#"{"method":"getblockcount","id":1}"#).await;
        assert_eq!((st, &r["result"]), (StatusCode::OK, &json!(1000)));
        let (_, r) = post(s.clone(), Some("watch:watch-password-12345"), r#"{"method":"getnewaddress","id":1}"#).await;
        assert_eq!(r["error"]["code"], json!(code::METHOD_NOT_FOUND), "{r}");
        // A batch is checked call by call.
        let (_, r) = post(
            s.clone(),
            Some("watch:watch-password-12345"),
            r#"[{"method":"getblockcount","id":1},{"method":"sendtoaddress","params":["x",1],"id":2}]"#,
        )
        .await;
        assert_eq!(r[0]["result"], json!(1000));
        assert_eq!(r[1]["error"]["code"], json!(code::METHOD_NOT_FOUND));
        let (_, r) = post(s.clone(), Some("ops:ops-password-123456"), r#"{"method":"getnewaddress","id":1}"#).await;
        assert!(r["result"].as_str().unwrap().starts_with("utest"));
        let (st, _) = post(s.clone(), Some("watch:wrong"), r#"{"method":"getblockcount","id":1}"#).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn wallet_server_rpcs_on_the_lean_store() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let call = |body: String| {
            let s = s.clone();
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        let r = call(r#"{"method":"ping","id":1}"#.into()).await;
        assert_eq!(r["result"], Value::Null);
        assert!(r["error"].is_null());
        let r = call(r#"{"method":"getrpcinfo","id":1}"#.into()).await;
        // The registry is process-wide: other tests' calls may be listed too.
        let active = r["result"]["active_commands"].as_array().unwrap();
        assert!(active.iter().any(|c| c["method"] == json!("getrpcinfo") && c["duration"].is_u64()), "{r}");

        // z_getaddressforaccount: shielded-only from 2^32; bare transparent;
        // a UA with a transparent receiver at an exact index.
        let a = call(r#"{"method":"z_getaddressforaccount","params":[0],"id":1}"#.into()).await;
        assert!(a["result"]["address"].as_str().unwrap().starts_with("utest"), "{a}");
        assert!(a["result"]["diversifier_index"].as_u64().unwrap() >= 1 << 32);
        assert!(!a["result"]["receiver_types"].as_array().unwrap().contains(&json!("p2pkh")));
        let t = call(r#"{"method":"z_getaddressforaccount","params":[0,["p2pkh"]],"id":1}"#.into()).await;
        assert!(t["result"]["address"].as_str().unwrap().starts_with("tm"));
        assert_eq!(t["result"]["diversifier_index"], json!(1), "index 0 is funded");
        assert_eq!(t["result"]["receiver_types"], json!(["p2pkh"]));
        let u = call(r#"{"method":"z_getaddressforaccount","params":[0,["p2pkh","orchard"],5],"id":1}"#.into()).await;
        assert_eq!(u["result"]["diversifier_index"], json!(5), "{u}");
        assert_eq!(u["result"]["receiver_types"], json!(["p2pkh", "orchard"]));
        let ua = u["result"]["address"].as_str().unwrap().to_string();
        let v = call(format!(r#"{{"method":"validateaddress","params":["{ua}"],"id":1}}"#)).await;
        assert_eq!(v["result"]["ismine"], json!(true));
        // The same index again gives the same address; the next deposit address follows it.
        let again =
            call(r#"{"method":"z_getaddressforaccount","params":[0,["p2pkh","orchard"],5],"id":1}"#.into()).await;
        assert_eq!(again["result"]["address"], json!(ua));
        let next = call(r#"{"method":"z_getaddressforaccount","params":[0,["p2pkh"]],"id":1}"#.into()).await;
        assert_eq!(next["result"]["diversifier_index"], json!(6));
        let low = call(r#"{"method":"z_getaddressforaccount","params":[0,["orchard"],7],"id":1}"#.into()).await;
        assert!(low["error"]["message"].as_str().unwrap().contains("2^32"), "{low}");
        let far = call(r#"{"method":"z_getaddressforaccount","params":[0,["p2pkh"],5000],"id":1}"#.into()).await;
        assert!(far["error"]["message"].as_str().unwrap().contains("restore"), "{far}");
        let acct = call(r#"{"method":"z_getaddressforaccount","params":[1],"id":1}"#.into()).await;
        assert_eq!(acct["error"]["code"], json!(code::WALLET_ERROR));
        let bad = call(r#"{"method":"z_getaddressforaccount","params":[-1],"id":1}"#.into()).await;
        assert_eq!(bad["error"]["code"], json!(code::INVALID_PARAMETER));
        let p2sh = call(r#"{"method":"z_getaddressforaccount","params":[0,["p2sh"]],"id":1}"#.into()).await;
        assert_eq!(p2sh["error"]["code"], json!(code::INVALID_PARAMETER));

        // z_listtransactions: per output, with pool and index; height range.
        let l = call(r#"{"method":"z_listtransactions","id":1}"#.into()).await;
        let e = &l["result"][0];
        assert_eq!(e["category"], json!("receive"), "{l}");
        assert_eq!(e["pool"], json!("transparent"));
        assert_eq!(e["amountZat"], json!(50_000));
        assert_eq!(e["outindex"], json!(0));
        assert_eq!(e["status"], json!("mined"));
        assert_eq!(e["confirmations"], json!(51));
        assert_eq!(e["blockheight"], json!(950));
        let l = call(r#"{"method":"z_listtransactions","params":[10,0,false,951],"id":1}"#.into()).await;
        assert_eq!(l["result"], json!([]));
        let l = call(r#"{"method":"z_listtransactions","params":[10,0,false,950,951],"id":1}"#.into()).await;
        assert_eq!(l["result"].as_array().unwrap().len(), 1);
        let l = call(r#"{"method":"z_listtransactions","params":[10,0,false,951,950],"id":1}"#.into()).await;
        assert_eq!(l["error"]["code"], json!(code::INVALID_PARAMETER));

        // sendrawtransaction refuses what does not parse; waitforsync reports where it is.
        let r = call(r#"{"method":"sendrawtransaction","params":["zz"],"id":1}"#.into()).await;
        assert_eq!(r["error"]["code"], json!(-22));
        let r = call(r#"{"method":"sendrawtransaction","params":["00"],"id":1}"#.into()).await;
        assert_eq!(r["error"]["code"], json!(-22));
        let w = call(r#"{"method":"waitforsync","params":[1],"id":1}"#.into()).await;
        assert_eq!(w["result"]["height"], json!(1000), "{w}");
        assert_eq!(w["result"]["synced"], json!(false), "the node tip is unknown");
    }

    #[tokio::test]
    async fn a_migrated_wallet_refuses_balances_until_caught_up() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        s.backend
            .lean()
            .unwrap()
            .lock()
            .await
            .conn
            .execute("INSERT INTO meta(key, value) VALUES ('warmup_until', 2000)", [])
            .unwrap();
        for m in ["getbalances", "listtransactions", "listunspent", "getwalletinfo"] {
            let (_, v) = post(s.clone(), Some("__cookie__:secret"), &format!(r#"{{"method":"{m}","id":1}}"#)).await;
            assert_eq!(v["error"]["code"], json!(code::IN_WARMUP), "{m}: {v}");
        }
        // Addresses can still be handed out while it catches up.
        let (_, v) = post(s.clone(), Some("__cookie__:secret"), r#"{"method":"getnewaddress","id":1}"#).await;
        assert!(v["result"].is_string());
        s.backend.lean().unwrap().lock().await.blocks.push_back((2_000, vec![1; 32], [0, 0, 0]));
        let (_, v) = post(s, Some("__cookie__:secret"), r#"{"method":"getbalances","id":1}"#).await;
        assert!(v["error"].is_null(), "{v}");
    }

    #[tokio::test]
    async fn batch_requests() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        let (st, v) =
            post(s, Some("__cookie__:secret"), r#"[{"method":"uptime","id":1},{"method":"nope","id":2}]"#).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v[0]["id"], json!(1));
        assert_eq!(v[1]["error"]["code"], json!(-32601));
    }

    #[tokio::test]
    async fn stop_signals_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        let mut rx = s.shutdown.subscribe();
        post(s, Some("__cookie__:secret"), r#"{"method":"stop","id":1}"#).await;
        assert!(*rx.borrow_and_update());
    }

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    const UA: &str = "utest1ql5ajapd9hj4y3hp3tp2m4r353a7d2nz76ju5rrk879f7ryxekqjlu7x8r3k368ls3jq5wvwmd4xnyh8h5jaekhv447uf92h6ur2r0m5";
    const TADDR: &str = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";

    /// A wallet with an account and a sealed seed, but no funds and no sync.
    fn wallet_state(dir: &std::path::Path) -> Arc<AppState> {
        use zcash_client_backend::data_api::AccountBirthday;
        use zcash_client_backend::data_api::chain::ChainState;
        use zcash_primitives::block::BlockHash;
        let s = state(dir);
        let mnemonic = bip0039::Mnemonic::<bip0039::English>::from_phrase(PHRASE).unwrap();
        let seed = secrecy::SecretVec::new(mnemonic.to_seed("").to_vec());
        let mut db = wallet::open(&s.config.wallet_db_path(), s.config.chain.network()).unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(BlockHeight::from_u32(279_999), BlockHash([0; 32])), None);
        wallet::create_account(&mut db, &seed, &birthday).unwrap();
        {
            use zcash_client_backend::data_api::WalletWrite;
            db.update_chain_tip(BlockHeight::from_u32(280_100)).unwrap();
        }
        crate::secrets::write_sealed(&s.config.seed_path(), PHRASE, "correct horse battery", "test").unwrap();
        s
    }

    async fn post_with(state: Arc<AppState>, key: Option<&str>, body: &str) -> (StatusCode, Value) {
        let mut req = Request::post("/").header(
            "authorization",
            format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("__cookie__:secret")),
        );
        if let Some(k) = key {
            req = req.header("idempotency-key", k);
        }
        let resp = router(state).oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn send_body(addr: &str, amount: &str) -> String {
        format!(r#"{{"method":"sendtoaddress","params":["{addr}",{amount}],"id":1}}"#)
    }

    #[tokio::test]
    async fn sends_require_unlock_and_release_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let (_, v) = post_with(s.clone(), Some("w-1"), &send_body(UA, "0.001")).await;
        assert_eq!(v["error"]["code"], json!(code::UNLOCK_NEEDED));
        // Nothing was built, so the same key can be retried.
        let (_, v) = post_with(s, Some("w-1"), &send_body(UA, "0.001")).await;
        assert_eq!(v["error"]["code"], json!(code::UNLOCK_NEEDED));
    }

    #[tokio::test]
    async fn signmessage_and_verifymessage_follow_zcashd() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let rpc = |body: String| {
            let s = s.clone();
            async move { post_with(s, None, &body).await.1 }
        };
        let (_, t) =
            post_with(s.clone(), None, r#"{"method":"getnewaddress","params":["","transparent"],"id":1}"#).await;
        let t = t["result"].as_str().unwrap().to_string();
        let sign = |addr: &str, msg: &str| format!(r#"{{"method":"signmessage","params":["{addr}","{msg}"],"id":1}}"#);
        let verify = |addr: &str, sig: &str, msg: &str| {
            format!(r#"{{"method":"verifymessage","params":["{addr}","{sig}","{msg}"],"id":1}}"#)
        };

        // Locked wallet first, as zcashd checks the unlock before the address.
        assert_eq!(rpc(sign("nope", "m")).await["error"]["code"], json!(code::UNLOCK_NEEDED));
        rpc(r#"{"method":"walletpassphrase","params":["correct horse battery",60],"id":1}"#.into()).await;

        // A valid P2PKH address whose key the wallet does not have.
        let other = zcash_keys::address::Address::Transparent(
            zcash_transparent::address::TransparentAddress::PublicKeyHash([2; 20]),
        )
        .encode(&s.config.chain.network());
        let v = rpc(sign(&t, "proof of reserves 2026-12-06")).await;
        let sig = v["result"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
        assert_eq!(rpc(verify(&t, &sig, "proof of reserves 2026-12-06")).await["result"], json!(true));
        assert_eq!(rpc(verify(&t, &sig, "proof of reserves 2026-12-07")).await["result"], json!(false));
        assert_eq!(rpc(verify(&other, &sig, "proof of reserves 2026-12-06")).await["result"], json!(false));

        // zcashd's errors.
        let enc = |t| zcash_keys::address::Address::Transparent(t).encode(&s.config.chain.network());
        let p2sh = enc(zcash_transparent::address::TransparentAddress::ScriptHash([1; 20]));
        let err = |v: Value| {
            (v["error"]["code"].as_i64().unwrap_or(0), v["error"]["message"].as_str().unwrap_or("").to_string())
        };
        assert_eq!(
            err(rpc(sign("nope", "m")).await),
            (code::INVALID_ADDRESS, "Invalid Zcash transparent address: nope".into())
        );
        assert_eq!(err(rpc(sign(UA, "m")).await).0, code::INVALID_ADDRESS);
        assert_eq!(err(rpc(sign(&p2sh, "m")).await), (code::TYPE_ERROR, "Address does not refer to key".into()));
        assert_eq!(err(rpc(sign(&other, "m")).await), (code::WALLET_ERROR, "Private key not available".into()));
        assert_eq!(err(rpc(verify("nope", &sig, "m")).await), (code::TYPE_ERROR, "Invalid address".into()));
        assert_eq!(err(rpc(verify(&p2sh, &sig, "m")).await).1, "Address does not refer to key");
        assert_eq!(err(rpc(verify(&t, "@@@", "m")).await), (code::INVALID_ADDRESS, "Malformed base64 encoding".into()));
        assert_eq!(rpc(verify(&t, "AAAA", "m")).await["result"], json!(false));
    }

    #[tokio::test]
    async fn walletpassphrase_and_walletlock() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let (_, v) = post_with(s.clone(), None, r#"{"method":"walletpassphrase","params":["wrong",60],"id":1}"#).await;
        assert_eq!(v["error"]["code"], json!(code::PASSPHRASE_INCORRECT));
        let (_, v) =
            post_with(s.clone(), None, r#"{"method":"walletpassphrase","params":["correct horse battery",60],"id":1}"#)
                .await;
        assert_eq!(v["error"], Value::Null);
        let (_, v) = post_with(s.clone(), None, r#"{"method":"getwalletinfo","id":1}"#).await;
        assert!(v["result"]["unlocked_until"].as_u64().unwrap() > 0);
        post_with(s.clone(), None, r#"{"method":"walletlock","id":1}"#).await;
        let (_, v) = post_with(s, None, r#"{"method":"getwalletinfo","id":1}"#).await;
        assert_eq!(v["result"]["unlocked_until"], json!(0));
    }

    #[tokio::test]
    async fn unlocked_unsynced_wallet_refuses_without_building() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        post_with(s.clone(), None, r#"{"method":"walletpassphrase","params":["correct horse battery",60],"id":1}"#)
            .await;
        let (_, v) = post_with(s.clone(), Some("w-2"), &send_body(UA, "0.001")).await;
        let code = v["error"]["code"].as_i64().unwrap();
        assert!(code == code::IN_WARMUP || code == code::INSUFFICIENT_FUNDS, "{v}");
        // Key released: a retry is evaluated again, not replayed as pending.
        let (_, v2) = post_with(s.clone(), Some("w-2"), &send_body(UA, "0.001")).await;
        assert_eq!(v2["error"]["code"], v["error"]["code"]);
        // Same key, different request.
        s.store.lock().unwrap().claim("w-3", "sendtoaddress", "other").unwrap();
        let (_, v) = post_with(s, Some("w-3"), &send_body(UA, "0.001")).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER));
    }

    /// One idempotency key is one payment wallet-wide: a payout cannot take a
    /// key an ordinary send used, an ordinary send cannot take a payout's, and
    /// no client key may fall among the payout transactions' own keys.
    #[tokio::test]
    async fn payouts_and_sends_share_one_key_registry() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        std::fs::write(s.config.seed_path(), "{}").unwrap();
        let payout = |key: &str| {
            format!(
                r#"{{"method":"zipherd_payout","params":[[{{"address":"{TADDR}","amount_zat":100000}}],{{"idempotency_key":"{key}"}}],"id":1}}"#
            )
        };
        // A key an ordinary send holds is refused for a payout (before the unlock check).
        s.store.lock().unwrap().claim("k-send", "sendtoaddress", "h").unwrap();
        let (_, v) = post_with(s.clone(), None, &payout("k-send")).await;
        assert!(v["error"]["message"].as_str().unwrap().contains("already used"), "{v}");
        let (_, v) = post_with(s.clone(), None, &payout("k-free")).await;
        assert_eq!(v["error"]["code"], json!(code::UNLOCK_NEEDED), "{v}");
        // A payout's key is refused for an ordinary send.
        assert!(s.store.lock().unwrap().reserve_key("k-payout", crate::store::PAYOUT_METHOD, "batch").unwrap());
        let (_, v) = post_with(s.clone(), Some("k-payout"), &send_body(TADDR, "0.001")).await;
        assert!(v["error"]["message"].as_str().unwrap().contains("already used"), "{v}");
        // Payout transactions' own keys are reserved, as a header or as the option.
        let child = crate::payout::send_key("abc", 0);
        let (_, v) = post_with(s.clone(), Some(&child), &send_body(TADDR, "0.001")).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_REQUEST), "{v}");
        let (_, v) = post_with(s.clone(), None, &payout(&child)).await;
        assert!(v["error"]["message"].as_str().unwrap().contains("reserved"), "{v}");
        assert!(s.store.lock().unwrap().key_identity(&child).unwrap().is_none(), "nothing was claimed");
        // A keyed batch holds at most one payment of any kind.
        let batch = format!(
            r#"[{},{{"method":"zipherd_pqsend","params":["transparent","{TADDR}",0.001],"id":2}}]"#,
            send_body(TADDR, "0.001")
        );
        let (_, v) = post_with(s, Some("k-batch"), &batch).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_REQUEST), "{v}");
    }

    #[tokio::test]
    async fn idempotent_replay_returns_recorded_txid() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let body = send_body(UA, "0.001");
        // Same payment written with a different number format.
        let body_reformatted = send_body(UA, "0.00100");
        let work = send_rpc::Work::Pay {
            recipients: vec![crate::send::Recipient {
                address: UA.into(),
                amount: zcash_protocol::value::Zatoshis::from_u64(100_000).unwrap(),
                memo: None,
            }],
            minconf: None,
            source: crate::send::Source::Shielded,
        };
        let hash = work.canonical_hash("sendtoaddress");
        let txid = "ab".repeat(32);
        {
            let mut st = s.store.lock().unwrap();
            st.claim("w-4", "sendtoaddress", &hash).unwrap();
            st.record_prepared(Some("w-4"), &txid, b"raw", 10).unwrap();
            st.mark_committed(&txid).unwrap();
        }
        // Wallet is locked, yet the replay succeeds: no new transaction is attempted.
        let (_, v) = post_with(s.clone(), Some("w-4"), &body).await;
        assert_eq!(v["result"], json!(txid));
        let (_, v) = post_with(s.clone(), Some("w-4"), &body_reformatted).await;
        assert_eq!(v["result"], json!(txid));
        // A rejected broadcast stays unresolved: the replay still returns the txid
        // (never an error that invites paying again) and the status says why.
        s.store.lock().unwrap().record_broadcast(&txid, false, Some("bad-txns"), None).unwrap();
        let (_, v) = post_with(s.clone(), Some("w-4"), &body).await;
        assert_eq!(v["result"], json!(txid));
        let (_, v) = post_with(s, None, r#"{"method":"zipherd_sendstatus","params":["w-4"],"id":1}"#).await;
        assert_eq!(v["result"]["outcome"], json!("unresolved"));
        assert_eq!(v["result"]["rejected_reason"], json!("bad-txns"));
    }

    #[test]
    fn repeated_keys_are_refused() {
        assert!(duplicate_key(r#"{"method":"sendmany","params":["",{"t1a":1,"t1a":2}]}"#).is_some());
        assert!(duplicate_key(r#"[{"a":1},{"a":1}]"#).is_none(), "separate objects may share keys");
        assert!(duplicate_key(r#"{"a":{"b":1},"c":{"b":2.5e-3}}"#).is_none());
        assert!(duplicate_key("not json").is_none(), "parse errors are reported by the main parser");
    }

    #[tokio::test]
    async fn send_parameter_validation() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let (_, v) = post_with(s.clone(), None, &send_body("tmNotAnAddress", "1")).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_ADDRESS));
        let (_, v) = post_with(s.clone(), None, &send_body(UA, "0.123456789")).await;
        assert_eq!(v["error"]["code"], json!(code::TYPE_ERROR));
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(r#"{{"method":"sendtoaddress","params":["{UA}",1,"","",true],"id":1}}"#),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER));
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(
                r#"{{"method":"z_sendmany","params":["ANY_ORCHARD",[{{"address":"{TADDR}","amount":1}}]],"id":1}}"#
            ),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER));
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(r#"{{"method":"z_sendmany","params":["ANY_ORCHARD",[{{"address":"{UA}","amount":1}}],1,"0.0001"],"id":1}}"#),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::TYPE_ERROR), "a fee is a number: {v}");
        // Post-quantum (Bonsai) recipients: alone, without a memo, from shielded funds.
        let pq = zcash_keys::address::UnifiedAddress::from_pq_transparent_receiver(
            zcash_address::unified::PqScheme::Bonsai,
            [7; 32],
            None,
            None,
        )
        .encode(&crate::net::Network::TestNetwork);
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(r#"{{"method":"sendmany","params":["",{{"{pq}":1,"{UA}":1}}],"id":1}}"#),
        )
        .await;
        assert!(v["error"]["message"].as_str().unwrap_or_default().contains("only recipient"), "{v}");
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(
                r#"{{"method":"z_sendmany","params":["ANY_ORCHARD",[{{"address":"{pq}","amount":1,"memo":"00"}}],1,null,"AllowRevealedRecipients"],"id":1}}"#
            ),
        )
        .await;
        assert!(v["error"]["message"].as_str().unwrap_or_default().contains("memo"), "{v}");
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(r#"{{"method":"z_sendmany","params":["ANY_ORCHARD",[{{"address":"{pq}","amount":1}}]],"id":1}}"#),
        )
        .await;
        assert_eq!(
            v["error"]["code"],
            json!(code::INVALID_PARAMETER),
            "a post-quantum payment reveals its recipient: {v}"
        );
        // TEX (ZIP 320): alone, without a memo, and never as a merge destination.
        let tex = { zcash_keys::address::Address::Tex([7; 20]).encode(&crate::net::Network::TestNetwork) };
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(r#"{{"method":"sendmany","params":["",{{"{tex}":1,"{UA}":1}}],"id":1}}"#),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{v}");
        assert!(v["error"]["message"].as_str().unwrap().contains("only recipient"));
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(
                r#"{{"method":"z_sendmany","params":["ANY_ORCHARD",[{{"address":"{tex}","amount":1,"memo":"00"}}],1,null,"AllowRevealedRecipients"],"id":1}}"#
            ),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{v}");
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(r#"{{"method":"z_sendmany","params":["ANY_ORCHARD",[{{"address":"{tex}","amount":1}}]],"id":1}}"#),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "a TEX payment reveals its recipient: {v}");
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(r#"{{"method":"z_mergetoaddress","params":[["ANY_ORCHARD"],"{tex}"],"id":1}}"#),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{v}");
        let (_, v) = post_with(s, Some("k"), &format!(r#"[{},{}]"#, send_body(UA, "1"), send_body(UA, "2"))).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_REQUEST));
    }

    /// What zcashd clients pass (a fixed fee, minconf 0, "LegacyCompat", a
    /// memo-only zero-value output) is accepted: the call is queued (and then
    /// fails on the locked wallet), where it used to be refused with -8.
    #[tokio::test]
    async fn zcashd_style_send_arguments_are_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(
                r#"{{"method":"z_sendmany","params":["ANY_ORCHARD",[{{"address":"{UA}","amount":0,"memo":"00"}}],0,0.0001,"LegacyCompat"],"id":1}}"#
            ),
        )
        .await;
        assert!(v["result"].as_str().is_some_and(|o| o.starts_with("opid-")), "{v}");
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(
                r#"{{"method":"sendmany","params":["",{{"{UA}":0.001}},0,"",[],null,null,null,null,true],"id":1}}"#
            ),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::UNLOCK_NEEDED), "{v}");
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(
                r#"{{"method":"sendtoaddress","params":["{UA}",0.001,"","",false,null,null,null,null,null,true,"68656c6c6f"],"id":1}}"#
            ),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::UNLOCK_NEEDED), "{v}");
        let (_, v) = post_with(
            s,
            None,
            &format!(r#"{{"method":"z_mergetoaddress","params":[["ANY_ORCHARD"],"{UA}",0],"id":1}}"#),
        )
        .await;
        assert!(v["result"]["opid"].as_str().is_some(), "{v}");
    }

    #[tokio::test]
    async fn z_sendmany_runs_as_an_operation() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(r#"{{"method":"z_sendmany","params":["ANY_ORCHARD",[{{"address":"{UA}","amount":0.5,"memo":"68656c6c6f"}}]],"id":1}}"#),
        )
        .await;
        let opid = v["result"].as_str().unwrap().to_string();
        // The operation fails (wallet locked) and is reported zcashd-style.
        let mut result = Value::Null;
        for _ in 0..50 {
            let (_, r) = post_with(
                s.clone(),
                None,
                &format!(r#"{{"method":"z_getoperationresult","params":[["{opid}"]],"id":1}}"#),
            )
            .await;
            if !r["result"].as_array().unwrap().is_empty() {
                result = r["result"][0].clone();
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(result["status"], json!("failed"));
        assert_eq!(result["error"]["code"], json!(code::UNLOCK_NEEDED));
        // Results are consumed once.
        let (_, r) = post_with(s, None, r#"{"method":"z_listoperationids","id":1}"#).await;
        assert_eq!(r["result"], json!([]));
    }

    #[tokio::test]
    async fn transparent_deposit_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let (_, v) =
            post_with(s.clone(), None, r#"{"method":"getnewaddress","params":["","transparent"],"id":1}"#).await;
        let t1 = v["result"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
        assert!(t1.starts_with("tm"), "{v}");
        let (_, v) = post_with(s.clone(), None, r#"{"method":"getnewaddress","params":["","legacy"],"id":1}"#).await;
        let t2 = v["result"].as_str().unwrap().to_string();
        assert_ne!(t1, t2, "each call must hand out a new address");

        let (_, v) =
            post_with(s.clone(), None, &format!(r#"{{"method":"validateaddress","params":["{t1}"],"id":1}}"#)).await;
        assert_eq!(v["result"]["isvalid"], json!(true));
        assert_eq!(v["result"]["address_type"], json!("p2pkh"));
        assert_eq!(v["result"]["ismine"], json!(true));
        let (_, v) =
            post_with(s.clone(), None, &format!(r#"{{"method":"validateaddress","params":["{TADDR}"],"id":1}}"#)).await;
        assert_eq!(v["result"]["ismine"], json!(false));
        let (_, v) = post_with(s.clone(), None, r#"{"method":"validateaddress","params":["nope"],"id":1}"#).await;
        assert_eq!(v["result"], json!({"isvalid": false}));

        let (_, v) = post_with(s.clone(), None, r#"{"method":"getnewaddress","id":1}"#).await;
        let ua = v["result"].as_str().unwrap().to_string();
        let (_, v) =
            post_with(s.clone(), None, &format!(r#"{{"method":"validateaddress","params":["{ua}"],"id":1}}"#)).await;
        assert_eq!(v["result"]["address_type"], json!("unified"));
        assert_eq!(v["result"]["ismine"], json!(true));

        let (_, v) = post_with(s.clone(), None, r#"{"method":"getbalances","id":1}"#).await;
        assert_eq!(v["result"]["transparent"]["trusted"], json!(0.0));
        let (_, v) = post_with(s.clone(), None, r#"{"method":"listunspent","id":1}"#).await;
        assert_eq!(v["result"], json!([]));
        // Overlong address text is refused before the (quadratic) parser sees it.
        let long = "a".repeat(200_000);
        let started = std::time::Instant::now();
        let (_, v) =
            post_with(s.clone(), None, &format!(r#"{{"method":"validateaddress","params":["{long}"],"id":1}}"#)).await;
        assert_eq!(v["result"], json!({"isvalid": false}));
        let (_, v) =
            post_with(s.clone(), None, &format!(r#"{{"method":"listunspent","params":[1,9,["{long}"]],"id":1}}"#))
                .await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_ADDRESS));
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
        // minconf 0 is accepted and answers as 1 (unmined outputs are never listed).
        let (_, v) = post_with(s.clone(), None, r#"{"method":"listunspent","params":[0, 9999999],"id":1}"#).await;
        assert_eq!((&v["error"], &v["result"]), (&Value::Null, &json!([])));
        let (_, v) = post_with(s, None, r#"{"method":"listunspent","params":[-1],"id":1}"#).await;
        assert_eq!(v["error"]["code"], json!(code::TYPE_ERROR));
    }

    /// `validateaddress`, `getaddressinfo` and `z_validateaddress` for one address.
    async fn address_views(s: &Arc<AppState>, a: &str) -> [Value; 3] {
        let mut out = [Value::Null, Value::Null, Value::Null];
        for (i, m) in ["validateaddress", "getaddressinfo", "z_validateaddress"].iter().enumerate() {
            let (_, v) = post_with(s.clone(), None, &format!(r#"{{"method":"{m}","params":["{a}"],"id":1}}"#)).await;
            assert!(v["error"].is_null(), "{m} {a}: {v}");
            out[i] = v["result"].clone();
        }
        out
    }

    /// An address another wallet issued from the same key (any diversifier
    /// index, either scope) is this wallet's without importing it; an
    /// address that is not, or that splices ours with someone else's
    /// receivers, is not. Both stores; nothing is recorded by asking.
    #[tokio::test]
    async fn own_addresses_are_recognised_without_import() {
        use zcash_keys::address::{Address, UnifiedAddress};
        use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey};
        use zip32::{DiversifierIndex, Scope};
        let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        for s in [lean_state(d1.path()), wallet_state(d2.path())] {
            let network = s.config.chain.network();
            let ufvk = with_w(&s, |w| Ok(w.ufvk()?.unwrap())).await.unwrap();
            let foreign = UnifiedSpendingKey::from_seed(&network, &[9u8; 32], zip32::AccountId::ZERO)
                .unwrap()
                .to_unified_full_viewing_key();
            let at = |k: &zcash_keys::keys::UnifiedFullViewingKey, j: u32, req| {
                k.find_address(DiversifierIndex::from(j), req).unwrap().0
            };
            let enc = |ua: &UnifiedAddress| ua.encode(&network);
            let only_orchard = |o: orchard::Address| UnifiedAddress::from_receivers(Some(o), None, None, None, None);

            // Ours, at indices this wallet never handed out.
            use zcash_keys::keys::ReceiverRequirement::{Omit, Require};
            let all = UnifiedAddressRequest::custom(Require, Require, Require).unwrap();
            let shielded = UnifiedAddressRequest::custom(Require, Require, Omit).unwrap();
            let both = at(&ufvk, 987_654_321, shielded);
            let orchard = at(&ufvk, 1_234_567_890, UnifiedAddressRequest::ORCHARD);
            let with_t = at(&ufvk, 77_777, all);
            assert!(with_t.has_transparent() && with_t.has_sapling());
            let sapling = Address::Sapling(Box::new(*both.sapling().unwrap())).encode(&network);
            let internal = ufvk.orchard().unwrap().address_at(5u32, Scope::Internal);
            let internal = enc(&only_orchard(internal).unwrap());
            let handed = with_w(&s, |w| w.handed_out_addresses()).await.unwrap();
            for a in [enc(&both), enc(&orchard), enc(&with_t), sapling.clone(), internal.clone()] {
                assert!(!handed.contains(&a));
                let [v, info, z] = address_views(&s, &a).await;
                assert_eq!(
                    (&v["ismine"], &info["ismine"], &z["ismine"]),
                    (&json!(true), &json!(true), &json!(true)),
                    "{a}"
                );
                assert_eq!(info["solvable"], json!(true), "{a}");
                assert_eq!(info["ischange"], json!(a == internal), "{a}");
                assert_eq!(v["receiver_types"], info["receiver_types"]);
            }
            // The send paths agree (owns_address).
            let (_, v) = post_with(
                s.clone(),
                None,
                &format!(r#"{{"method":"z_exportviewingkey","params":["{}"],"id":1}}"#, enc(&both)),
            )
            .await;
            assert!(v["error"].is_null(), "{v}");
            // Asking records nothing: an import is still what changes the listed form.
            assert_eq!(with_w(&s, |w| w.handed_out_addresses()).await.unwrap(), handed);

            // receiver_types in zecd's names; z_validateaddress also in zcashd's.
            let [v, info, z] = address_views(&s, &enc(&with_t)).await;
            assert_eq!(info["receiver_types"], json!(["transparent", "sapling", "orchard"]));
            assert_eq!(v["receiver_types"], json!(["transparent", "sapling", "orchard"]));
            assert_eq!(z["address_type"], json!("unified"));
            assert_eq!(z["receiver_types"], json!(["transparent", "sapling", "orchard"]));
            assert_eq!(z["receivers"], json!(["p2pkh", "sapling", "orchard"]));
            let [_, info, z] = address_views(&s, &enc(&orchard)).await;
            assert_eq!(info["receiver_types"], json!(["orchard"]));
            assert_eq!(z["receivers"], json!(["orchard"]));
            let [_, info, z] = address_views(&s, &sapling).await;
            assert_eq!(info["receiver_types"], json!(["sapling"]));
            assert!(z.get("receivers").is_none(), "{z}");
            // Regression (0.6.1 review): z_validateaddress gave no
            // receiver_types for a bare address; it is its one receiver.
            assert_eq!(z["receiver_types"], json!(["sapling"]), "{z}");
            let taddr = Address::Transparent(*with_t.transparent().unwrap()).encode(&network);
            let [v, info, z] = address_views(&s, &taddr).await;
            for r in [&v, &info, &z] {
                assert_eq!(r["receiver_types"], json!(["transparent"]), "{r}");
            }
            assert!(z.get("receivers").is_none(), "{z}");
            // A post-quantum receiver is `pq` (and, not issued here, not ours).
            let pq = zcash_client_backend::pq_transparent::PqTransparentReceiver::from_commitment(
                zcash_protocol::consensus::Parameters::network_type(&network),
                zcash_address::unified::PqScheme::Bonsai,
                [3u8; 32],
            )
            .address();
            let [v, info, z] = address_views(&s, &pq).await;
            assert_eq!((&v["address_type"], &v["receiver_types"]), (&json!("post_quantum"), &json!(["pq"])), "{v}");
            assert_eq!((&info["receiver_types"], &info["ismine"]), (&json!(["pq"]), &json!(false)));
            assert_eq!(z["receivers"], json!(["pq"]));

            // Not ours: someone else's, and splices of ours with theirs or of two indices.
            let theirs = at(&foreign, 987_654_321, shielded);
            let theirs_t = at(&foreign, 77_777, all);
            let splices = [
                UnifiedAddress::from_receivers(both.orchard().copied(), theirs.sapling().copied(), None, None, None),
                UnifiedAddress::from_receivers(orchard.orchard().copied(), both.sapling().copied(), None, None, None),
                UnifiedAddress::from_receivers(
                    with_t.orchard().copied(),
                    with_t.sapling().copied(),
                    theirs_t.transparent().copied(),
                    None,
                    None,
                ),
            ];
            let mut others =
                vec![enc(&theirs), Address::Sapling(Box::new(*theirs.sapling().unwrap())).encode(&network)];
            others.extend(splices.iter().map(|ua| enc(ua.as_ref().unwrap())));
            for a in others {
                let [v, info, z] = address_views(&s, &a).await;
                assert_eq!(
                    (&v["ismine"], &info["ismine"], &z["ismine"]),
                    (&json!(false), &json!(false), &json!(false)),
                    "{a}"
                );
                let (_, v) = post_with(
                    s.clone(),
                    None,
                    &format!(r#"{{"method":"z_exportviewingkey","params":["{a}"],"id":1}}"#),
                )
                .await;
                assert_eq!(v["error"]["code"], json!(code::INVALID_ADDRESS), "{v}");
                // Regression (0.6.1 review): receipts are refused for an
                // address ownership refuses (one of ours with someone else's
                // transparent receiver was matched by its Orchard receiver).
                let (_, v) = post_with(
                    s.clone(),
                    None,
                    &format!(r#"{{"method":"getreceivedbyaddress","params":["{a}"],"id":1}}"#),
                )
                .await;
                assert_eq!(v["error"]["code"], json!(code::WALLET_ERROR), "{a}: {v}");
                if s.backend.lean().is_some() {
                    let (_, v) = post_with(
                        s.clone(),
                        None,
                        &format!(r#"{{"method":"z_listreceivedbyaddress","params":["{a}"],"id":1}}"#),
                    )
                    .await;
                    assert_eq!(v["error"]["code"], json!(code::INVALID_ADDRESS), "{a}: {v}");
                }
            }
        }
    }

    #[tokio::test]
    async fn shielding_requires_funds_and_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let shield = |params: String| {
            let s = s.clone();
            async move {
                post_with(s, None, &format!(r#"{{"method":"z_shieldcoinbase","params":{params},"id":1}}"#)).await.1
            }
        };
        // Locked: the unlock is checked before the funds (zecd), -13 not -6.
        let v = shield(r#"["*","ANY_ORCHARD"]"#.into()).await;
        assert_eq!(v["error"]["code"], json!(code::UNLOCK_NEEDED), "{v}");
        // A transparent destination has no shielded receiver: -8, as zecd.
        let v = shield(format!(r#"["*","{TADDR}"]"#)).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{v}");
        let v = shield(r#"["*","nonsense"]"#.into()).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{v}");
        assert!(v["error"]["message"].as_str().unwrap().contains("unknown address format"), "{v}");
        // Arguments are checked before the unlock.
        for (params, code) in [
            (r#"["*","ANY_ORCHARD","0.0001"]"#, code::TYPE_ERROR),
            (r#"["*","ANY_ORCHARD",null,-1]"#, code::INVALID_PARAMETER),
            (r#"["*","ANY_ORCHARD",null,null,"zz"]"#, code::INVALID_PARAMETER),
            (r#"["*","ANY_ORCHARD",null,null,5]"#, code::TYPE_ERROR),
            (r#"["*","ANY_ORCHARD",null,null,null,"FullPrivacy"]"#, code::INVALID_PARAMETER),
            (r#"["*","ANY_ORCHARD",null,null,null,"AllowRevealedRecipients"]"#, code::INVALID_PARAMETER),
        ] {
            assert_eq!(shield(params.into()).await["error"]["code"], json!(code), "{params}");
        }
        // Accepted arguments, and another wallet's Unified Address, get as
        // far as the unlock.
        let network = s.config.chain.network();
        let other = zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, &[9u8; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let external =
            other.default_address(zcash_keys::keys::UnifiedAddressRequest::SHIELDED).unwrap().0.encode(&network);
        let sapling_only =
            zcash_keys::address::Address::Sapling(Box::new(other.sapling().unwrap().default_address().1))
                .encode(&network);
        for params in [
            r#"["*","ANY_ORCHARD",0,0,"","AllowRevealedSenders"]"#.to_string(),
            r#"["*","ANY_ORCHARD",0.0001,10,"cafe","NoPrivacy"]"#.to_string(),
            format!(r#"["*","{external}"]"#),
        ] {
            assert_eq!(shield(params.clone()).await["error"]["code"], json!(code::UNLOCK_NEEDED), "{params}");
        }
        // Another wallet's address needs an Orchard receiver.
        let v = shield(format!(r#"["*","{sapling_only}"]"#)).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{v}");
        // Unlocked, with no coinbase: zecd's -6.
        post_with(s.clone(), None, r#"{"method":"walletpassphrase","params":["correct horse battery",60],"id":1}"#)
            .await;
        let v = shield(r#"["*","ANY_ORCHARD"]"#.into()).await;
        assert_eq!(v["error"]["code"], json!(code::INSUFFICIENT_FUNDS), "{v}");
        assert_eq!(v["error"]["message"], json!("Could not find any coinbase funds to shield."));
        // A source address that is not this wallet's.
        let v = shield(format!(r#"["{TADDR}","ANY_ORCHARD"]"#)).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_ADDRESS), "{v}");
        post_with(s.clone(), None, r#"{"method":"walletlock","id":1}"#).await;
        // A post-quantum (Bonsai) address is neither a shielding target nor a
        // z_sendmany source: refused, not served from the shielded pool.
        let vectors: Value = serde_json::from_str(include_str!("../testdata/pq_receiver_vectors.json")).unwrap();
        let pq = vectors["probe"]["test"].as_str().unwrap();
        let (_, v) =
            post_with(s.clone(), None, &format!(r#"{{"method":"z_shieldcoinbase","params":["*","{pq}"],"id":1}}"#))
                .await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_ADDRESS), "{v}");
        assert!(v["error"]["message"].as_str().unwrap().contains("post-quantum"), "{v}");
        // From a post-quantum mining address the fee follows the same rule as
        // every send: a string is -3, 0 passes (and the call fails later).
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(r#"{{"method":"z_shieldcoinbase","params":["{pq}","ANY_ORCHARD","0.0001"],"id":1}}"#),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::TYPE_ERROR), "{v}");
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(r#"{{"method":"z_shieldcoinbase","params":["{pq}","ANY_ORCHARD",0],"id":1}}"#),
        )
        .await;
        assert_ne!(v["error"]["code"], json!(code::TYPE_ERROR), "{v}");
        assert_ne!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{v}");
        // Its memo and privacyPolicy are checked as for transparent coinbase,
        // before anything else: a memo is refused, not dropped.
        for (args, want) in [
            (r#""ANY_ORCHARD",null,null,"cafe""#, "A memo cannot be attached when shielding post-quantum coins"),
            (r#""ANY_ORCHARD",null,null,null,"FullPrivacy""#, "does not permit shielding coinbase funds"),
            (r#""ANY_ORCHARD",null,null,null,"AllowRevealedRecipients""#, "does not permit shielding coinbase funds"),
        ] {
            let (_, v) = post_with(
                s.clone(),
                None,
                &format!(r#"{{"method":"z_shieldcoinbase","params":["{pq}",{args}],"id":1}}"#),
            )
            .await;
            assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{args}: {v}");
            assert!(v["error"]["message"].as_str().unwrap().contains(want), "{args}: {v}");
        }
        let body =
            format!(r#"{{"method":"z_sendmany","params":["{pq}",[{{"address":"{TADDR}","amount":0.001}}]],"id":1}}"#);
        let (_, v) = post_with(s.clone(), None, &body).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_ADDRESS), "{v}");
        assert!(v["error"]["message"].as_str().unwrap().contains("zipherd_pqsend"), "{v}");
        let (_, v) = post_with(s.clone(), None, r#"{"method":"zipherd_shield","id":1}"#).await;
        assert_eq!(v["error"]["code"], json!(code::UNLOCK_NEEDED));
        let (_, v) = post_with(s, None, r#"{"method":"zipherd_shield","params":["nonsense"],"id":1}"#).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_ADDRESS));
    }

    /// The summary comes from the selection: the `limit` largest mature
    /// coinbase outputs shield, the other mature ones remain; immature
    /// coinbase and other deposits count in neither.
    #[tokio::test]
    async fn shieldcoinbase_reports_what_it_takes_and_leaves() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        {
            let mut store = s.backend.handle().unwrap().store.lock().await;
            let a0 = store.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().clone();
            let utxo = |n: u8, zat: u64, height: u32| crate::node_rpc::Utxo {
                address: a0.encoded.clone(),
                txid: [n; 32],
                index: 0,
                script: a0.script.clone(),
                value_zat: zat,
                height,
            };
            // Five mature coinbase outputs (tip 1,000), one immature, one deposit.
            let mut reported: Vec<_> = (1..=5u8).map(|n| utxo(n + 10, u64::from(n) * 100_000, 850)).collect();
            reported.push(utxo(8, 800_000, 950));
            reported.push(utxo(9, 900_000, 850));
            let coinbase = reported.iter().map(|u| ((u.txid, u.index), u.txid[0] != 9)).collect();
            store.replace_utxos(&reported, &coinbase).unwrap();
        }
        std::fs::write(s.config.seed_path(), "{}").unwrap();
        let phrase = PHRASE;
        let seed = bip0039::Mnemonic::<bip0039::English>::from_phrase(phrase).unwrap().to_seed("").to_vec();
        s.keystore.unlock_with_seed(secrecy::SecretVec::new(seed)).await;
        let shield = |params: &str| {
            let s = s.clone();
            let body = format!(r#"{{"method":"z_shieldcoinbase","params":{params},"id":1}}"#);
            async move { post_with(s, None, &body).await.1 }
        };
        let summary = |v: &Value| {
            assert!(v["result"]["opid"].as_str().is_some_and(|o| o.starts_with("opid-")), "{v}");
            (
                v["result"]["shieldingUTXOs"].clone(),
                v["result"]["shieldingValue"].clone(),
                v["result"]["remainingUTXOs"].clone(),
                v["result"]["remainingValue"].clone(),
            )
        };
        let v = shield(r#"["*","ANY_ORCHARD",null,2]"#).await;
        assert_eq!(summary(&v), (json!(2), json!(0.009), json!(3), json!(0.006)));
        let v = shield(r#"["*","ANY_ORCHARD"]"#).await;
        assert_eq!(summary(&v), (json!(5), json!(0.015), json!(0), json!(0.0)));
        let v = shield(r#"["*","ANY_ORCHARD",0.0001,0]"#).await;
        assert_eq!(summary(&v), (json!(5), json!(0.015), json!(0), json!(0.0)));
    }

    /// A retry of `z_shieldcoinbase` under the Idempotency-Key of a send
    /// already made answers from the key before the funds are checked (the
    /// first call spent them): its operation reports the first call's txid,
    /// for keys claimed by this release (the request's `limit`) and by 0.6.0
    /// (the count it found). Another request under the key is not a retry.
    #[tokio::test]
    async fn shieldcoinbase_retries_answer_from_their_key() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        std::fs::write(s.config.seed_path(), "{}").unwrap();
        let seed = bip0039::Mnemonic::<bip0039::English>::from_phrase(PHRASE).unwrap().to_seed("").to_vec();
        s.keystore.unlock_with_seed(secrecy::SecretVec::new(seed)).await;
        let network = s.config.chain.network();
        let ufvk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, &[7u8; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let to = crate::mining::consolidation_ua(&ufvk, network).unwrap();
        // First calls already sent (the coins they spent are gone): one keyed
        // as this release keys `["*","ANY_ORCHARD"]` (limit 50), one as 0.6.0
        // keyed it after finding 5 coins.
        let v060 = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(format!("z_shieldcoinbase\0shieldcoinbase|{to}|5||").as_bytes());
            hex::encode(h.finalize())
        };
        let work = crate::send_rpc::Work::ShieldCoinbase { from: None, to: to.clone(), memo: None, limit: 50 };
        let sent = [("k-061", work.canonical_hash("z_shieldcoinbase"), "a1"), ("k-060", v060, "b2")];
        {
            let mut store = s.store.lock().unwrap();
            for (key, hash, txid) in &sent {
                assert_eq!(store.claim(key, "z_shieldcoinbase", hash).unwrap(), crate::store::KeyState::New);
                store.record_prepared(Some(key), &txid.repeat(32), b"raw", 2_000).unwrap();
            }
        }
        let shield = |key: Option<&'static str>, params: &'static str| {
            let s = s.clone();
            let body = format!(r#"{{"method":"z_shieldcoinbase","params":{params},"id":1}}"#);
            async move { post_with(s, key, &body).await.1 }
        };
        // No coinbase left: a new request is -6.
        for key in [None, Some("k-new")] {
            let v = shield(key, r#"["*","ANY_ORCHARD"]"#).await;
            assert_eq!(v["error"]["code"], json!(code::INSUFFICIENT_FUNDS), "{key:?}: {v}");
        }
        for (key, _, txid) in sent {
            let v = shield(Some(key), r#"["*","ANY_ORCHARD"]"#).await;
            let opid = v["result"]["opid"].as_str().unwrap_or_else(|| panic!("{key}: {v}")).to_string();
            let (_, r) = post_with(
                s.clone(),
                None,
                &format!(r#"{{"method":"z_waitforoperation","params":["{opid}",30],"id":1}}"#),
            )
            .await;
            assert_eq!(r["result"]["status"], json!("success"), "{key}: {r}");
            assert_eq!(r["result"]["result"]["txid"], json!(txid.repeat(32)), "{key}: {r}");
        }
        // The key with another limit or memo is another request, not a retry.
        for params in [r#"["*","ANY_ORCHARD",null,2]"#, r#"["*","ANY_ORCHARD",null,null,"cafe"]"#] {
            let v = shield(Some("k-061"), params).await;
            assert_eq!(v["error"]["code"], json!(code::INSUFFICIENT_FUNDS), "{params}: {v}");
        }
    }

    #[tokio::test]
    async fn sapling_recipients_need_revealed_amounts() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let call = |s: Arc<AppState>, method: &str, params: String| {
            let body = format!(r#"{{"method":"{method}","params":{params},"id":1}}"#);
            async move { post_with(s, None, &body).await.1 }
        };
        // A Sapling address (the wallet's own addresses are Orchard-only).
        let network = s.config.chain.network();
        let mnemonic = bip0039::Mnemonic::<bip0039::English>::from_phrase(PHRASE).unwrap();
        let usk =
            zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, &mnemonic.to_seed(""), zip32::AccountId::ZERO)
                .unwrap();
        let (_, pa) = usk.to_unified_full_viewing_key().sapling().unwrap().default_address();
        let zs = zcash_keys::address::Address::Sapling(Box::new(pa)).encode(&network);
        let ua = call(s.clone(), "getnewaddress", "[]".into()).await["result"].as_str().unwrap().to_string();
        let pay = |to: &str, policy: &str| {
            format!(r#"["ANY_ORCHARD",[{{"address":"{to}","amount":0.1}}],1,null,"{policy}"]"#)
        };
        let refused = |v: &Value| {
            v["error"]["code"] == json!(code::INVALID_PARAMETER)
                && v["error"]["message"].as_str().unwrap_or("").contains("AllowRevealedAmounts")
        };

        let v = call(s.clone(), "z_sendmany", pay(&zs, "FullPrivacy")).await;
        assert!(refused(&v), "{v}");
        // Policies at or above AllowRevealedAmounts pass the check and queue.
        for policy in ["AllowRevealedAmounts", "AllowRevealedRecipients", "NoPrivacy"] {
            let v = call(s.clone(), "z_sendmany", pay(&zs, policy)).await;
            assert!(v["result"].is_string(), "{policy}: {v}");
        }
        // A Unified Address with an Orchard receiver stays in Orchard: no check.
        let v = call(s.clone(), "z_sendmany", pay(&ua, "FullPrivacy")).await;
        assert!(v["result"].is_string(), "{v}");
        // Merging into a Sapling address follows the same rule.
        let v = call(s.clone(), "z_mergetoaddress", format!(r#"[["ANY_ORCHARD"],"{zs}"]"#)).await;
        assert!(refused(&v), "{v}");
        let v = call(
            s.clone(),
            "z_mergetoaddress",
            format!(r#"[["ANY_ORCHARD"],"{zs}",null,null,null,null,"AllowRevealedAmounts"]"#),
        )
        .await;
        assert!(v["result"]["opid"].is_string(), "{v}");
    }

    /// ZIP 219: once the node's tip puts the next block at or past NU8, every
    /// send RPC refuses a Sapling-only recipient with one clear error, whatever
    /// the privacy policy; an Orchard receiver is still paid.
    #[tokio::test]
    async fn sapling_recipients_are_refused_from_nu8() {
        use zcash_protocol::consensus::{NetworkUpgrade, Parameters};
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let call = |s: Arc<AppState>, method: &str, params: String| {
            let body = format!(r#"{{"method":"{method}","params":{params},"id":1}}"#);
            async move { post_with(s, None, &body).await.1 }
        };
        let network = s.config.chain.network();
        let nu8 = u32::from(network.activation_height(NetworkUpgrade::Nu8).unwrap());
        let mnemonic = bip0039::Mnemonic::<bip0039::English>::from_phrase(PHRASE).unwrap();
        let usk =
            zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, &mnemonic.to_seed(""), zip32::AccountId::ZERO)
                .unwrap();
        let (_, pa) = usk.to_unified_full_viewing_key().sapling().unwrap().default_address();
        let zs = zcash_keys::address::Address::Sapling(Box::new(pa)).encode(&network);
        let ua = call(s.clone(), "getnewaddress", "[]".into()).await["result"].as_str().unwrap().to_string();
        let zip219 = |v: &Value| {
            v["error"]["code"] == json!(code::INVALID_PARAMETER)
                && v["error"]["message"].as_str().unwrap_or("").contains("ZIP 219")
        };
        let pay = |to: &str| format!(r#"["ANY_ORCHARD",[{{"address":"{to}","amount":0.1}}],1,null,"NoPrivacy"]"#);

        // The block before NU8 is the last that can still take a Sapling output.
        s.status.write().await.node_tip = Some(BlockHeight::from_u32(nu8 - 2));
        let v = call(s.clone(), "z_sendmany", pay(&zs)).await;
        assert!(v["result"].is_string(), "{v}");

        s.status.write().await.node_tip = Some(BlockHeight::from_u32(nu8 - 1));
        let v = call(s.clone(), "z_sendmany", pay(&zs)).await;
        assert!(zip219(&v), "{v}");
        let v = call(
            s.clone(),
            "z_sendmany",
            format!(r#"["ANY_TADDR",[{{"address":"{zs}","amount":0.1}}],1,null,"NoPrivacy"]"#),
        )
        .await;
        assert!(zip219(&v), "transparent source: {v}");
        let v = call(s.clone(), "sendtoaddress", format!(r#"["{zs}",0.1]"#)).await;
        assert!(zip219(&v), "{v}");
        let v = call(s.clone(), "sendmany", format!(r#"["",{{"{ua}":0.1,"{zs}":0.1}}]"#)).await;
        assert!(zip219(&v), "{v}");
        let v = call(
            s.clone(),
            "z_mergetoaddress",
            format!(r#"[["ANY_ORCHARD"],"{zs}",null,null,null,null,"AllowRevealedAmounts"]"#),
        )
        .await;
        assert!(zip219(&v), "{v}");
        // A Unified Address with an Orchard receiver is paid in Orchard.
        let v = call(s.clone(), "z_sendmany", pay(&ua)).await;
        assert!(v["result"].is_string(), "{v}");
    }

    #[tokio::test]
    async fn transparent_sources_follow_privacy_policies() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let call = |s: Arc<AppState>, method: &str, params: String| {
            let body = format!(r#"{{"method":"{method}","params":{params},"id":1}}"#);
            async move { post_with(s, None, &body).await.1 }
        };
        let t2t = |policy: &str| format!(r#"["ANY_TADDR",[{{"address":"{TADDR}","amount":0.1}}],1,null,"{policy}"]"#);
        for policy in ["FullPrivacy", "AllowRevealedRecipients", "AllowRevealedSenders"] {
            let v = call(s.clone(), "z_sendmany", t2t(policy)).await;
            assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{policy}");
        }
        let v = call(s.clone(), "z_sendmany", t2t("AllowFullyTransparent")).await;
        assert!(v["result"].as_str().is_some_and(|o| o.starts_with("opid-")), "{v}");
        let v = call(s.clone(), "z_sendmany", t2t("Bogus")).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER));
        // Transparent to shielded needs revealed senders only.
        let t2z = |policy: &str| format!(r#"["ANY_TADDR",[{{"address":"{UA}","amount":0.1}}],1,null,"{policy}"]"#);
        let v = call(s.clone(), "z_sendmany", t2z("AllowRevealedRecipients")).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER));
        let v = call(s.clone(), "z_sendmany", t2z("AllowRevealedSenders")).await;
        assert!(v["result"].as_str().is_some(), "{v}");
        // A t-address that is not ours cannot be a source.
        let foreign = "tmP3uLtGx5GPddkq8a6ddmXhqJJ3vy6tpTE";
        let v = call(
            s.clone(),
            "z_sendmany",
            format!(r#"["{foreign}",[{{"address":"{UA}","amount":0.1}}],1,null,"NoPrivacy"]"#),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_ADDRESS));
    }

    #[tokio::test]
    async fn merge_validates_sources_and_destination() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let merge = |params: String| {
            let s = s.clone();
            let body = format!(r#"{{"method":"z_mergetoaddress","params":{params},"id":1}}"#);
            async move { post_with(s, None, &body).await.1 }
        };
        let bad = [
            format!(r#"[["ANY_TADDR","ANY_ORCHARD"],"{UA}",null,null,null,null,"NoPrivacy"]"#),
            format!(r#"[["ANY_TADDR"],"{TADDR}",null,null,null,null,"NoPrivacy"]"#),
            format!(r#"[["ANY_TADDR"],"{UA}"]"#),
            format!(r#"[["ANY_ORCHARD"],"{TADDR}"]"#),
            format!(r#"[["ANY_SAPLING"],"{UA}"]"#),
            format!(r#"[[],"{UA}"]"#),
        ];
        for p in bad {
            let v = merge(p.clone()).await;
            assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{p}: {v}");
        }
        let v = merge(format!(r#"[["ANY_ORCHARD","ANY_IRONWOOD"],"{UA}"]"#)).await;
        assert!(v["result"]["opid"].as_str().is_some(), "{v}");
        // ANY_SHIELDED names every note zipherd spends (Orchard and Ironwood).
        let v = merge(format!(r#"[["ANY_SHIELDED"],"{UA}",null,null,10]"#)).await;
        assert!(v["result"]["opid"].as_str().is_some(), "{v}");
        for limits in ["-1,null", "null,-1", "null,\"x\""] {
            let v = merge(format!(r#"[["ANY_SHIELDED"],"{UA}",null,{limits}]"#)).await;
            assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{limits}: {v}");
        }
        let body = format!(
            r#"{{"method":"z_sendmany","params":["ANY_SHIELDED",[{{"address":"{UA}","amount":0.1}}]],"id":1}}"#
        );
        let v = post_with(s.clone(), None, &body).await.1;
        assert!(v["result"].is_string(), "z_sendmany takes ANY_SHIELDED too: {v}");
        let v = merge(format!(r#"[["ANY_ORCHARD"],"{TADDR}",null,null,null,null,"AllowRevealedRecipients"]"#)).await;
        assert!(v["result"]["opid"].as_str().is_some(), "{v}");
    }

    /// Node store: `z_mergetoaddress` merges at most `shielded_limit` notes
    /// (`transparent_limit` UTXOs), smallest first, never more than one
    /// transaction under `max_tx_bytes` holds (`0` and the default: as many
    /// as fit), and counts what is left. ANY_SHIELDED and ANY_ORCHARD find
    /// Ironwood notes; ANY_IRONWOOD only those.
    #[tokio::test]
    async fn merge_applies_limits_and_counts_on_the_node_store() {
        use crate::lean::Pool;
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        // A signing wallet (a sealed seed on disk); it stays locked, so nothing is sent.
        crate::secrets::write_sealed(&s.config.seed_path(), PHRASE, "correct horse battery", "test").unwrap();
        let call = |params: String| {
            let s = s.clone();
            let body = format!(r#"{{"method":"z_mergetoaddress","params":{params},"id":1}}"#);
            async move { post(s, Some("__cookie__:secret"), &body).await.1 }
        };
        let ua =
            post(s.clone(), Some("__cookie__:secret"), r#"{"method":"z_getaddressforaccount","params":[0],"id":1}"#)
                .await
                .1["result"]["address"]
                .as_str()
                .unwrap()
                .to_string();

        // Nothing to merge yet: refused at once, as zcashd does.
        let v = call(format!(r#"[["ANY_SHIELDED"],"{ua}"]"#)).await;
        assert_eq!(v["error"]["code"], json!(code::INSUFFICIENT_FUNDS), "{v}");

        let note = |i: u64, pool: Pool, value_zat: u64| crate::lean::Note {
            pool,
            txid: [(i % 251) as u8; 32],
            index: 0,
            height: 900,
            position: i,
            value_zat,
            nf: [(i % 251) as u8; 32],
            cm: [0; 32],
            is_change: false,
            coinbase: false,
            spent: None,
            path: None,
            account: 0,
            scope: 0,
            recipient: vec![],
            rseed: [0; 32],
            rho: [0; 32],
            version: 3,
            pending: None,
        };
        {
            let mut lean = s.backend.handle().unwrap().store.lock().await;
            // 120 notes, half Orchard (odd) and half Ironwood (even), valued
            // 11,000 + 1,000 * i zat; plus dust, a Sapling note and a held note.
            lean.notes = (1..=120u64)
                .map(|i| note(i, if i % 2 == 0 { Pool::Ironwood } else { Pool::Orchard }, 10_000 + 1_000 * i))
                .collect();
            lean.notes.push(note(200, Pool::Ironwood, 5_000));
            lean.notes.push(note(201, Pool::Sapling, 1_000_000));
            lean.notes.push(crate::lean::Note { pending: Some(([1; 32], 0)), ..note(202, Pool::Ironwood, 1_000) });
        }
        let zec = |zat: u64| crate::wallet::zec_amount(zcash_protocol::value::Zatoshis::const_from_u64(zat));
        let fit = crate::mining::max_note_inputs(crate::tx_size::max_tx_bytes());
        assert!(fit > 10 && fit < 120, "{fit}");

        // An explicit limit: the 10 smallest notes, the other 110 counted.
        let v = call(format!(r#"[["ANY_SHIELDED"],"{ua}",null,0,10]"#)).await;
        let r = &v["result"];
        assert_eq!(r["mergingNotes"], json!(10), "{v}");
        assert_eq!(r["mergingShieldedValue"], zec((1..=10).map(|i| 10_000 + 1_000 * i).sum()), "{v}");
        assert_eq!(r["remainingNotes"], json!(110), "{v}");
        assert_eq!(r["remainingShieldedValue"], zec((11..=120).map(|i| 10_000 + 1_000 * i).sum()), "{v}");
        assert_eq!((r["mergingUTXOs"].clone(), r["remainingUTXOs"].clone()), (json!(0), json!(0)), "{v}");
        assert!(r["opid"].as_str().is_some(), "{v}");

        // 0, a limit over what fits, and the default 200: as many as fit.
        for limit in ["0", "100000", "null"] {
            let v = call(format!(r#"[["ANY_ORCHARD"],"{ua}",null,null,{limit}]"#)).await;
            assert_eq!(v["result"]["mergingNotes"], json!(fit), "{limit}: {v}");
            assert_eq!(v["result"]["remainingNotes"], json!(120 - fit), "{limit}: {v}");
        }

        // ANY_IRONWOOD: only the 60 Ironwood notes, smallest (i = 2, 4) first.
        let v = call(format!(r#"[["ANY_IRONWOOD"],"{ua}",null,null,2]"#)).await;
        assert_eq!(v["result"]["mergingNotes"], json!(2), "{v}");
        assert_eq!(v["result"]["mergingShieldedValue"], zec(12_000 + 14_000), "{v}");
        assert_eq!(v["result"]["remainingNotes"], json!(58), "{v}");

        // transparent_limit: the one 50,000-zat deposit.
        let v = call(format!(r#"[["ANY_TADDR"],"{ua}",null,1,null,null,"AllowRevealedSenders"]"#)).await;
        let r = &v["result"];
        assert_eq!((r["mergingUTXOs"].clone(), r["remainingUTXOs"].clone()), (json!(1), json!(0)), "{v}");
        assert_eq!(r["mergingTransparentValue"], zec(50_000), "{v}");
        assert_eq!(r["mergingNotes"], json!(0), "{v}");

        // More UTXOs than the wallet libraries' shielding selection takes
        // (1,333): 0 and a limit over that count only what the build spends.
        {
            let mut lean = s.backend.handle().unwrap().store.lock().await;
            let a0 = lean.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().clone();
            let reported: Vec<_> = (0..1_500u32)
                .map(|i| crate::node_rpc::Utxo {
                    address: a0.encoded.clone(),
                    txid: {
                        let mut t = [0x70u8; 32];
                        t[..4].copy_from_slice(&i.to_le_bytes());
                        t
                    },
                    index: 0,
                    script: a0.script.clone(),
                    value_zat: 100_000,
                    height: 950,
                })
                .collect();
            let coinbase = reported.iter().map(|u| ((u.txid, u.index), false)).collect();
            lean.replace_utxos(&reported, &coinbase).unwrap();
        }
        assert!(crate::mining::max_utxo_inputs(crate::tx_size::max_tx_bytes()) > crate::tx_size::LIBRARY_SHIELD_INPUTS);
        for limit in ["0", "5000"] {
            let v = call(format!(r#"[["ANY_TADDR"],"{ua}",null,{limit},null,null,"AllowRevealedSenders"]"#)).await;
            let r = &v["result"];
            assert_eq!(
                (r["mergingUTXOs"].clone(), r["remainingUTXOs"].clone()),
                (json!(crate::tx_size::LIBRARY_SHIELD_INPUTS), json!(1_500 - crate::tx_size::LIBRARY_SHIELD_INPUTS)),
                "{limit}: {v}"
            );
        }

        // Only a deposit mined in the last block: nothing to merge yet, and
        // the error says why (ZIP 315 depth) instead of "no funds".
        {
            let mut lean = s.backend.handle().unwrap().store.lock().await;
            let a0 = lean.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().clone();
            let tip = lean.scanned_height().unwrap();
            let reported = vec![crate::node_rpc::Utxo {
                address: a0.encoded.clone(),
                txid: [0x71; 32],
                index: 0,
                script: a0.script.clone(),
                value_zat: 100_000,
                height: tip,
            }];
            let coinbase = reported.iter().map(|u| ((u.txid, u.index), false)).collect();
            lean.replace_utxos(&reported, &coinbase).unwrap();
        }
        let v = call(format!(r#"[["ANY_TADDR"],"{ua}",null,0,null,null,"AllowRevealedSenders"]"#)).await;
        assert_eq!(v["error"]["code"], json!(code::INSUFFICIENT_FUNDS), "{v}");
        assert!(v["error"]["message"].as_str().unwrap().contains("not deep enough"), "{v}");
    }

    #[tokio::test]
    async fn compatibility_rpcs_answer() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let call = |body: String| {
            let s = s.clone();
            async move { post_with(s, None, &body).await.1 }
        };
        let (_, v) =
            post_with(s.clone(), None, r#"{"method":"getnewaddress","params":["","transparent"],"id":1}"#).await;
        let taddr = v["result"].as_str().unwrap().to_string();
        let v = call(format!(r#"{{"method":"getaddressinfo","params":["{taddr}"],"id":1}}"#)).await;
        assert_eq!(v["result"]["ismine"], json!(true), "{v}");
        assert_eq!(v["result"]["ischange"], json!(false));
        assert!(v["result"]["scriptPubKey"].as_str().unwrap().starts_with("76a914"));
        let v = call(r#"{"method":"getaddressinfo","params":["nope"],"id":1}"#.into()).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_ADDRESS));
        let v = call(r#"{"method":"z_validateaddress","params":["nope"],"id":1}"#.into()).await;
        assert_eq!(v["result"]["isvalid"], json!(false));
        let v = call(format!(r#"{{"method":"z_listunifiedreceivers","params":["{UA}"],"id":1}}"#)).await;
        assert!(v["result"]["orchard"].as_str().is_some_and(|a| a.starts_with("utest1")), "{v}");
        let v = call(r#"{"method":"estimatesmartfee","params":[3],"id":1}"#.into()).await;
        assert_eq!(v["result"]["blocks"], json!(3));
        let v = call(r#"{"method":"settxfee","params":[0.001],"id":1}"#.into()).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER));
        let v = call(r#"{"method":"waitforblockheight","params":[999999999,300],"id":1}"#.into()).await;
        assert!(v["result"]["height"].is_u64(), "{v}");
        let v = call(r#"{"method":"getunconfirmedbalance","id":1}"#.into()).await;
        assert_eq!(v["result"], json!(0.0));

        let v = call(format!(r#"{{"method":"getreceivedbyaddress","params":["{taddr}"],"id":1}}"#)).await;
        assert_eq!(v["result"], json!(0.0), "{v}");
        let v =
            call(r#"{"method":"getreceivedbyaddress","params":["tmP3uLtGx5GPddkq8a6ddmXhqJJ3vy6tpTE"],"id":1}"#.into())
                .await;
        assert!(
            v["error"]["code"] == json!(code::WALLET_ERROR) || v["error"]["code"] == json!(code::INVALID_ADDRESS),
            "{v}"
        );
        let v = call(r#"{"method":"listreceivedbyaddress","id":1}"#.into()).await;
        assert_eq!(v["result"], json!([]));
        let v = call(r#"{"method":"listreceivedbyaddress","params":[1,true],"id":1}"#.into()).await;
        let rows = v["result"].as_array().unwrap();
        assert!(rows.iter().any(|r| r["address"] == json!(taddr) && r["amount"] == json!(0.0)), "{v}");
        let v = call(format!(r#"{{"method":"listreceivedbyaddress","params":[1,true,false,"{taddr}"],"id":1}}"#)).await;
        assert_eq!(v["result"].as_array().unwrap().len(), 1);
    }

    /// A wallet with an account (from `phrase`) in `dir`, sealed with a test passphrase.
    fn make_wallet(config: &Config, phrase: &str) {
        use zcash_client_backend::data_api::AccountBirthday;
        use zcash_client_backend::data_api::chain::ChainState;
        use zcash_primitives::block::BlockHash;
        std::fs::create_dir_all(&config.datadir).unwrap();
        let mnemonic = bip0039::Mnemonic::<bip0039::English>::from_phrase(phrase).unwrap();
        let seed = secrecy::SecretVec::new(mnemonic.to_seed("").to_vec());
        let mut db = wallet::open(&config.wallet_db_path(), config.chain.network()).unwrap();
        wallet::init_or_migrate(&mut db, Some(&seed)).unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(BlockHeight::from_u32(279_999), BlockHash([0; 32])), None);
        wallet::create_account(&mut db, &seed, &birthday).unwrap();
        {
            use zcash_client_backend::data_api::WalletWrite;
            db.update_chain_tip(BlockHeight::from_u32(280_100)).unwrap();
        }
        crate::secrets::write_sealed(&config.seed_path(), phrase, "correct horse battery", "test").unwrap();
    }

    async fn post_to(state: Arc<AppState>, path: &str, body: &str) -> Value {
        let req = Request::post(path).header(
            "authorization",
            format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("__cookie__:secret")),
        );
        let resp = router(state).oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    /// Regression (0.6.5 review): a call that found the wallet before it was
    /// unloaded went on with the old copy of its store next to the new one.
    #[tokio::test]
    async fn nothing_uses_a_wallet_after_it_was_unloaded() {
        use crate::wallets::{DEFAULT, Registry, Shared};
        let dir = tempfile::tempdir().unwrap();
        let url = Some("https://127.0.0.1:1".into());
        let config = Config::load_from(dir.path(), FileConfig::default(), Some(Chain::Test), url).unwrap();
        make_wallet(&config, PHRASE);
        let (tx, _rx) = watch::channel(false);
        let auth = crate::auth::Auth::single("__cookie__:secret");
        let registry = Registry::new(config, Shared { auth, shutdown: tx.clone(), started: Instant::now() });
        make_wallet(
            &registry.config_for("hot"),
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
        );
        let default = registry.load(DEFAULT).await.unwrap();
        registry.load("hot").await.unwrap();
        let new_address = r#"{"method":"getnewaddress","params":["","transparent"],"id":1}"#;
        let refused = |v: &Value| assert_eq!(v["error"]["code"], json!(-18), "{v}");

        // A batch that unloads its wallet, loads it again and goes on.
        let batch = format!(
            r#"[{{"method":"unloadwallet","id":1}},{{"method":"loadwallet","params":["hot"],"id":2}},{new_address}]"#
        );
        let v = post_to(Arc::clone(&default), "/wallet/hot", &batch).await;
        assert_eq!(v[0]["error"], Value::Null, "{v}");
        assert_eq!(v[1]["error"], Value::Null, "{v}");
        refused(&v[2]);
        assert!(post_to(Arc::clone(&default), "/wallet/hot", new_address).await["result"].is_string());

        // An unload waits for what runs, refuses the rest, ends the calls that
        // only wait, and is finished even if its caller is gone.
        let hot = registry.get("hot").await.unwrap();
        let running = hot.enter().ok().unwrap();
        let waits = tokio::spawn(post_to_owned(
            Arc::clone(&default),
            "/wallet/hot",
            r#"{"method":"waitforblockheight","params":[4000000,600000],"id":1}"#,
        ));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!waits.is_finished());
        let unload = post_to(Arc::clone(&default), "/wallet/hot", r#"{"method":"unloadwallet","id":1}"#);
        assert!(tokio::time::timeout(std::time::Duration::from_millis(300), unload).await.is_err());
        refused(&waits.await.unwrap());
        assert!(hot.enter().is_err());
        assert!(registry.load("hot").await.err().unwrap().to_string().contains("still being unloaded"));
        drop(running);
        let mut loaded = registry.load("hot").await;
        for _ in 0..100 {
            if loaded.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            loaded = registry.load("hot").await;
        }
        loaded.unwrap();
        let ctx = Ctx { idempotency_key: None, principal: None };
        refused(&single(&hot, &ctx, serde_json::from_str(new_address).unwrap()).await.1);
        let _ = tx.send(true);
        registry.shutdown().await;
    }

    async fn post_to_owned(state: Arc<AppState>, path: &'static str, body: &'static str) -> Value {
        post_to(state, path, body).await
    }

    #[tokio::test]
    async fn wallets_load_route_and_unload() {
        use crate::wallets::{DEFAULT, Registry, Shared};
        let dir = tempfile::tempdir().unwrap();
        let config =
            Config::load_from(dir.path(), FileConfig::default(), Some(Chain::Test), Some("https://127.0.0.1:1".into()))
                .unwrap();
        make_wallet(&config, PHRASE);
        let (tx, _rx) = watch::channel(false);
        let registry = Registry::new(
            config.clone(),
            Shared {
                auth: crate::auth::Auth::single("__cookie__:secret"),
                shutdown: tx.clone(),
                started: Instant::now(),
            },
        );
        make_wallet(
            &registry.config_for("hot"),
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
        );
        let default = registry.load(DEFAULT).await.unwrap();
        let rpc = |path: &'static str, body: &'static str| post_to(Arc::clone(&default), path, body);

        let v = rpc("/", r#"{"method":"listwalletdir","id":1}"#).await;
        assert_eq!(v["result"]["wallets"], json!([{"name": "default"}, {"name": "hot"}]), "{v}");
        assert_eq!(rpc("/", r#"{"method":"listwallets","id":1}"#).await["result"], json!(["default"]));
        let v = rpc("/wallet/hot", r#"{"method":"getwalletinfo","id":1}"#).await;
        assert_eq!(v["error"]["code"], json!(-18));

        let v = rpc("/", r#"{"method":"loadwallet","params":["hot"],"id":1}"#).await;
        assert_eq!(v["result"]["name"], json!("hot"), "{v}");
        assert_eq!(rpc("/", r#"{"method":"loadwallet","params":["hot"],"id":1}"#).await["error"]["code"], json!(-35));
        assert_eq!(rpc("/", r#"{"method":"loadwallet","params":["nope"],"id":1}"#).await["error"]["code"], json!(-18));
        assert_eq!(registry.autoload_names().unwrap(), vec!["hot".to_string()]);
        assert_eq!(rpc("/", r#"{"method":"listwallets","id":1}"#).await["result"], json!(["default", "hot"]));

        // Each path reaches its own wallet: different seeds, different addresses.
        let v = rpc("/wallet/hot", r#"{"method":"getwalletinfo","id":1}"#).await;
        assert_eq!(v["result"]["walletname"], json!("hot"), "{v}");
        let v = rpc("/", r#"{"method":"getwalletinfo","id":1}"#).await;
        assert_eq!(v["result"]["walletname"], json!("default"));
        let a = rpc("/", r#"{"method":"getnewaddress","params":["","transparent"],"id":1}"#).await;
        let b = rpc("/wallet/hot", r#"{"method":"getnewaddress","params":["","transparent"],"id":1}"#).await;
        assert!(a["result"].is_string() && b["result"].is_string(), "{a} {b}");
        assert_ne!(a["result"], b["result"]);
        let ta = a["result"].as_str().unwrap().to_string();
        let body = format!(r#"{{"method":"getaddressinfo","params":["{ta}"],"id":1}}"#);
        assert_eq!(post_to(Arc::clone(&default), "/wallet/hot", &body).await["result"]["ismine"], json!(false));
        assert_eq!(post_to(Arc::clone(&default), "/", &body).await["result"]["ismine"], json!(true));

        assert_eq!(
            rpc("/", r#"{"method":"unloadwallet","params":["default"],"id":1}"#).await["error"]["code"],
            json!(code::WALLET_ERROR)
        );
        let v = rpc("/wallet/hot", r#"{"method":"unloadwallet","id":1}"#).await;
        assert_eq!(v["result"]["warning"], json!(""), "{v}");
        assert_eq!(rpc("/", r#"{"method":"listwallets","id":1}"#).await["result"], json!(["default"]));
        assert!(registry.autoload_names().unwrap().is_empty());
        assert_eq!(rpc("/wallet/hot", r#"{"method":"getwalletinfo","id":1}"#).await["error"]["code"], json!(-18));

        for bad in [
            r#"{"method":"createwallet","params":["cold"],"id":1}"#,
            r#"{"method":"createwallet","params":["cold",false,false,""],"id":1}"#,
            r#"{"method":"createwallet","params":["default",false,false,"long enough passphrase"],"id":1}"#,
            r#"{"method":"createwallet","params":["../x",false,false,"long enough passphrase"],"id":1}"#,
            r#"{"method":"createwallet","params":["cold",true,false,"long enough passphrase"],"id":1}"#,
        ] {
            assert_eq!(rpc("/", bad).await["error"]["code"], json!(code::INVALID_PARAMETER), "{bad}");
        }
        let v =
            rpc("/", r#"{"method":"createwallet","params":["hot",false,false,"long enough passphrase"],"id":1}"#).await;
        assert_eq!(v["error"]["code"], json!(code::WALLET_ERROR), "{v}");
        let _ = tx.send(true);
        registry.shutdown().await;
    }

    #[tokio::test]
    async fn watch_only_wallets_track_a_viewing_key_and_cannot_spend() {
        use crate::wallets::{DEFAULT, Registry, Shared};
        use zcash_client_backend::data_api::AccountBirthday;
        use zcash_client_backend::data_api::chain::ChainState;
        use zcash_primitives::block::BlockHash;
        let dir = tempfile::tempdir().unwrap();
        let config =
            Config::load_from(dir.path(), FileConfig::default(), Some(Chain::Test), Some("https://127.0.0.1:1".into()))
                .unwrap();
        make_wallet(&config, PHRASE);
        let (tx, _rx) = watch::channel(false);
        let registry = Registry::new(
            config.clone(),
            Shared {
                auth: crate::auth::Auth::single("__cookie__:secret"),
                shutdown: tx.clone(),
                started: Instant::now(),
            },
        );
        let default = registry.load(DEFAULT).await.unwrap();
        let rpc = |path: &'static str, body: String| post_to(Arc::clone(&default), path, body.leak());

        let v = rpc("/", r#"{"method":"z_exportviewingkey","id":1}"#.into()).await;
        let ufvk = v["result"].as_str().unwrap().to_string();
        assert!(ufvk.starts_with("uviewtest"), "{v}");
        let v = rpc("/", r#"{"method":"getwalletinfo","id":1}"#.into()).await;
        assert_eq!(v["result"]["private_keys_enabled"], json!(true));

        // Watch-only wallets take no passphrase.
        let v = rpc(
            "/",
            r#"{"method":"createwallet","params":["watch",true,false,"long enough passphrase"],"id":1}"#.into(),
        )
        .await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{v}");
        let v = rpc("/", r#"{"method":"createwallet","params":["watch",true],"id":1}"#.into()).await;
        assert_eq!(v["result"]["name"], json!("watch"), "{v}");
        assert!(!registry.config_for("watch").seed_path().exists());

        // Before the key is imported: no account, no keys, nothing to spend.
        let v = rpc("/wallet/watch", r#"{"method":"getwalletinfo","id":1}"#.into()).await;
        assert!(v["error"].is_object() || v["result"]["private_keys_enabled"] == json!(false), "{v}");
        let v =
            rpc("/wallet/watch", r#"{"method":"z_importviewingkey","params":["uviewtest1nonsense"],"id":1}"#.into())
                .await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_ADDRESS), "{v}");
        let body = format!(r#"{{"method":"z_importviewingkey","params":["{ufvk}"],"id":1}}"#);
        let v = rpc("/", body.clone()).await;
        assert_eq!(v["error"]["code"], json!(code::WALLET_ERROR), "seeded wallets refuse imports: {v}");

        // Import through the wallet layer (the RPC also asks the node for the birthday's tree state).
        {
            let wc = registry.config_for("watch");
            let mut db = wallet::open(&wc.wallet_db_path(), wc.chain.network()).unwrap();
            let key = zcash_keys::keys::UnifiedFullViewingKey::decode(&wc.chain.network(), &ufvk).unwrap();
            let birthday = AccountBirthday::from_parts(
                ChainState::empty(BlockHeight::from_u32(279_999), BlockHash([0; 32])),
                None,
            );
            wallet::import_viewing_key(&mut db, &key, &birthday, None).unwrap();
            use zcash_client_backend::data_api::WalletWrite;
            db.update_chain_tip(BlockHeight::from_u32(280_100)).unwrap();
            assert!(wallet::import_viewing_key(&mut db, &key, &birthday, None).is_err());
        }
        let v = rpc("/wallet/watch", body).await;
        assert_eq!(v["error"]["code"], json!(code::WALLET_ERROR), "second import refused: {v}");

        let v = rpc("/wallet/watch", r#"{"method":"getwalletinfo","id":1}"#.into()).await;
        assert_eq!(v["result"]["private_keys_enabled"], json!(false), "{v}");
        assert_eq!(v["result"]["walletname"], json!("watch"));
        let v = rpc("/wallet/watch", r#"{"method":"z_exportviewingkey","id":1}"#.into()).await;
        assert_eq!(v["result"], json!(ufvk), "same key back");

        // The watch wallet sees the seeded wallet's addresses as its own, watch-only.
        let t = rpc("/", r#"{"method":"getnewaddress","params":["","transparent"],"id":1}"#.into()).await;
        let t = t["result"].as_str().unwrap().to_string();
        let tw = rpc("/wallet/watch", r#"{"method":"getnewaddress","params":["","transparent"],"id":1}"#.into()).await;
        assert_eq!(tw["result"], json!(t), "same key, same first address");
        let info = rpc("/wallet/watch", format!(r#"{{"method":"getaddressinfo","params":["{t}"],"id":1}}"#)).await;
        assert_eq!(info["result"]["ismine"], json!(true), "{info}");
        assert_eq!(info["result"]["iswatchonly"], json!(true));
        let v = rpc("/wallet/watch", r#"{"method":"getbalances","id":1}"#.into()).await;
        assert!(v["result"]["mine"].is_object(), "{v}");

        // Every spending path is refused before anything is attempted.
        for body in [
            r#"{"method":"walletpassphrase","params":["long enough passphrase",60],"id":1}"#.to_string(),
            format!(r#"{{"method":"sendtoaddress","params":["{t}",0.001],"id":1}}"#),
            format!(
                r#"{{"method":"z_sendmany","params":["ANY_ORCHARD",[{{"address":"{t}","amount":0.001}}]],"id":1}}"#
            ),
            format!(r#"{{"method":"z_mergetoaddress","params":[["ANY_ORCHARD"],"{t}"],"id":1}}"#),
            r#"{"method":"z_shieldcoinbase","params":["*","ANY_ORCHARD"],"id":1}"#.to_string(),
            r#"{"method":"zipherd_shield","id":1}"#.to_string(),
            format!(r#"{{"method":"signmessage","params":["{t}","m"],"id":1}}"#),
        ] {
            let v = rpc("/wallet/watch", body.clone()).await;
            assert_eq!(v["error"]["code"], json!(code::WALLET_ERROR), "{body}: {v}");
            assert!(v["error"]["message"].as_str().unwrap().contains("Private keys are disabled"), "{v}");
        }
        let _ = tx.send(true);
        registry.shutdown().await;
    }

    /// Pool software's view of zipherd as its only daemon: templates and
    /// blocks pass through with the node's own answers.
    #[tokio::test]
    async fn mining_calls_are_forwarded_to_the_node() {
        use axum::{Json, Router, routing::post as route_post};
        const FULL_BLOCK: usize = 4_000_000;
        let app = Router::new()
            .route(
                "/",
                route_post(|Json(b): Json<Value>| async move {
                    let p = &b["params"];
                    let mut reply = json!({"jsonrpc": "2.0", "id": b["id"]});
                    let r = match b["method"].as_str().unwrap() {
                        "getblocktemplate" if p[0]["longpollid"] == "now" => {
                            std::future::pending::<()>().await;
                            Value::Null
                        }
                        "getblocktemplate" => json!({"height": 7, "asked": p}),
                        "submitblock" if p[0] == "beef" => Value::Null,
                        "submitblock" if p[0].as_str().is_some_and(|b| b.len() == FULL_BLOCK) => Value::Null,
                        "submitblock" if p[0] == "none" => return Json(reply),
                        "submitblock" if p[0].is_null() => {
                            reply["error"] = json!({"code": -1, "message": "Invalid params"});
                            return Json(reply);
                        }
                        "submitblock" => json!("rejected"),
                        "getmininginfo" => json!({"blocks": 6}),
                        "getdifficulty" => json!(1.5),
                        "getblock" | "getblocksubsidy" | "getnetworksolps" | "getnetworkhashps" => json!({"asked": p}),
                        other => panic!("not forwarded by this test: {other}"),
                    };
                    reply["result"] = r;
                    Json(reply)
                }),
            )
            .layer(axum::extract::DefaultBodyLimit::disable());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state_at(dir.path(), crate::auth::Auth::single("__cookie__:secret"), &format!("http://{addr}/"));
        let ask = |method: &str, params: Value| {
            let (s, body) = (s.clone(), json!({"method": method, "params": params, "id": 1}).to_string());
            async move { post(s, Some("__cookie__:secret"), &body).await }
        };

        let (_, v) = ask("getblocktemplate", json!([{"capabilities": ["coinbasetxn"]}])).await;
        assert_eq!(v["result"], json!({"height": 7, "asked": [{"capabilities": ["coinbasetxn"]}]}), "{v}");

        // Accepted: null and no error. Anything else must not look like it.
        let (status, v) = ask("submitblock", json!(["beef"])).await;
        assert_eq!((status, &v["result"], &v["error"]), (StatusCode::OK, &Value::Null, &Value::Null), "{v}");
        assert!(v.as_object().unwrap().contains_key("result"), "{v}");
        assert_eq!(ask("submitblock", json!(["00"])).await.1["result"], json!("rejected"));
        let (_, v) = ask("submitblock", json!([])).await;
        assert_eq!(v["error"], json!({"code": -1, "message": "Invalid params"}), "{v}");
        let (_, v) = ask("submitblock", json!(["none"])).await;
        assert_eq!(v["error"]["code"], json!(code::MISC_ERROR), "an empty reply is a failure: {v}");
        let (status, v) = ask("submitblock", json!(["0".repeat(FULL_BLOCK)])).await;
        assert_eq!((status, &v["error"]), (StatusCode::OK, &Value::Null), "a full block fits");

        assert_eq!(ask("getmininginfo", json!([])).await.1["result"], json!({"blocks": 6, "difficulty": 1.5}));
        for m in ["getblock", "getblocksubsidy", "getnetworksolps", "getnetworkhashps"] {
            assert_eq!(ask(m, json!(["5", 1])).await.1["result"], json!({"asked": ["5", 1]}), "{m}");
        }

        // A long poll the node still holds ends when zipherd stops.
        let poll = tokio::spawn(ask("getblocktemplate", json!([{"longpollid": "now"}])));
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!poll.is_finished(), "the poll waits for the node");
        s.shutdown.send(true).unwrap();
        let (_, v) = tokio::time::timeout(std::time::Duration::from_secs(5), poll).await.unwrap().unwrap();
        assert_eq!(v["error"]["message"], json!("zipherd is shutting down"), "{v}");
    }

    #[tokio::test]
    async fn a_monitoring_login_cannot_submit_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        let p = crate::auth::Principal {
            user: "watch".into(),
            allowed: Some(Arc::new(["getmininginfo".to_string()].into_iter().collect())),
        };
        let ctx = Ctx { idempotency_key: None, principal: Some(p) };
        assert_eq!(call(&s, &ctx, "submitblock", &[json!("00")]).await.unwrap_err().code, code::METHOD_NOT_FOUND);
    }

    #[tokio::test]
    async fn oversized_and_unauthenticated_bodies_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        let big = format!(r#"{{"method":"help","params":["{}"],"id":1}}"#, "x".repeat(MAX_BODY_BYTES + 1));
        assert_eq!(post(s.clone(), None, &big).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(post(s, Some("__cookie__:secret"), &big).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn deposit_addresses_go_past_the_sdk_default_gap_limit() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let mut seen = std::collections::HashSet::new();
        for _ in 0..25 {
            let (_, v) =
                post_with(s.clone(), None, r#"{"method":"getnewaddress","params":["","transparent"],"id":1}"#).await;
            let a = v["result"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
            assert!(seen.insert(a));
        }
    }

    /// Before the first pass the sync has not seen the node's tip: the
    /// address RPCs ask the node, so ZIP 219 knows whether NU8 is active.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_nodes_tip_is_asked_for_before_the_first_sync() {
        use axum::{Json, Router, routing::post};
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = {
            let asked = Arc::clone(&asked);
            Router::new().route(
                "/",
                post(move |Json(v): Json<Value>| {
                    asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    assert_eq!(v["method"], "getblockchaininfo");
                    async move { Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": {"blocks": 4_800_000}})) }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let file = FileConfig { node_rpc: Some(format!("http://{addr}/")), ..Default::default() };
        let config = Config::load_from(dir.path(), file, Some(Chain::Test), None).unwrap();
        assert_eq!(super::node_tip_or_ask(None, &config).await, Some(4_800_000));
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        // Once a pass saw the tip, nothing is asked.
        assert_eq!(super::node_tip_or_ask(Some(BlockHeight::from_u32(4_800_001)), &config).await, Some(4_800_001));
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        // A node that cannot answer leaves the store's tip to decide.
        let file = FileConfig { node_rpc: Some("http://127.0.0.1:9/".into()), ..Default::default() };
        let dir = tempfile::tempdir().unwrap();
        let config = Config::load_from(dir.path(), file, Some(Chain::Test), None).unwrap();
        assert_eq!(super::node_tip_or_ask(None, &config).await, None);
    }

    /// A send mined at 995 by a wallet scanned to 1,000, while the node is
    /// already at 2,000 (a reorg there the wallet has not followed would undo
    /// it): 6 confirmations, not final, in `zipherd_sendstatus` and in
    /// `zipherd_getpayout`. Counted from the node's tip it read final.
    #[tokio::test]
    async fn status_rpcs_count_confirmations_from_the_scanned_height() {
        use crate::payout::{Created, Kind, Payee};
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        s.status.write().await.node_tip = Some(BlockHeight::from_u32(2_000));
        let mined = |txid: &str, key: &str| {
            let mut st = s.store.lock().unwrap();
            st.claim(key, "m", "h").unwrap();
            st.record_prepared(Some(key), txid, b"raw", 1_100).unwrap();
            st.mark_committed(txid).unwrap();
            st.observe(txid, Some(995), 1_000).unwrap();
        };
        let (t1, t2) = (format!("{:064x}", 1), format!("{:064x}", 2));
        mined(&t1, "w-1");
        for id in [t1.as_str(), "w-1"] {
            let r =
                post_with(s.clone(), None, &format!(r#"{{"method":"zipherd_sendstatus","params":["{id}"],"id":1}}"#))
                    .await
                    .1;
            assert_eq!(r["result"]["confirmations"], json!(6), "{r}");
            assert_eq!(r["result"]["outcome"], json!("unresolved"), "{r}");
        }

        let payee = Payee { address: "addr".into(), amount_zat: 1_000, memo: None, kind: Kind::Shielded };
        let Created::New(id) =
            crate::mining::db(&s, |d| d.create("p", "h", None, &[payee], &[(0..1, 10_000)])).unwrap()
        else {
            panic!("a new batch")
        };
        mined(&t2, &crate::payout::send_key(&id, 0));
        crate::mining::db(&s, |d| d.set_sent(&id, 0, &t2, Some(10_000))).unwrap();
        let r = crate::mining_rpc::batch_status(&s, &id).await.unwrap();
        assert_eq!(r["txs"][0]["confirmations"], json!(6), "{r}");
        assert_eq!(r["state"], json!("sent"), "not complete: {r}");

        // Once the wallet has scanned past the margin, both read final.
        s.status.write().await.node_tip = Some(BlockHeight::from_u32(1_004));
        s.backend.lean().unwrap().lock().await.blocks.push_back((1_004, vec![0xac; 32], [0, 0, 0]));
        let r = post_with(s.clone(), None, r#"{"method":"zipherd_sendstatus","params":["w-1"],"id":1}"#).await.1;
        assert_eq!((&r["result"]["confirmations"], &r["result"]["outcome"]), (&json!(10), &json!("final_paid")), "{r}");
        let r = crate::mining_rpc::batch_status(&s, &id).await.unwrap();
        assert_eq!(r["state"], json!("complete"), "{r}");
    }

    /// `waitforsync` at the node's tip is not synced while the last sync pass
    /// failed, and reports the error; synced once a pass succeeds.
    #[tokio::test]
    async fn waitforsync_is_not_synced_after_a_failed_pass() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        {
            let mut st = s.status.write().await;
            st.node_tip = Some(BlockHeight::from_u32(1_000));
            st.last_error = Some("node unreachable".into());
        }
        let w = post_with(s.clone(), None, r#"{"method":"waitforsync","params":[1],"id":1}"#).await.1;
        assert_eq!(w["result"]["height"], json!(1_000), "{w}");
        assert_eq!(w["result"]["synced"], json!(false), "{w}");
        assert_eq!(w["result"]["last_error"], json!("node unreachable"));
        s.status.write().await.last_error = None;
        let w = post_with(s.clone(), None, r#"{"method":"waitforsync","params":[1],"id":1}"#).await.1;
        assert_eq!(w["result"]["synced"], json!(true), "{w}");
        // Behind the node: not synced.
        s.status.write().await.node_tip = Some(BlockHeight::from_u32(1_001));
        let w = post_with(s, None, r#"{"method":"waitforsync","params":[1],"id":1}"#).await.1;
        assert_eq!(w["result"]["synced"], json!(false), "{w}");
    }

    /// `walletpassphrasechange` refuses a new passphrase shorter than the
    /// minimum `zipherd init` and `createwallet` require, and keeps the old one.
    #[tokio::test]
    async fn walletpassphrasechange_requires_the_minimum_length() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let short = "x".repeat(crate::secrets::MIN_PASSPHRASE_CHARS - 1);
        let body =
            format!(r#"{{"method":"walletpassphrasechange","params":["correct horse battery","{short}"],"id":1}}"#);
        let (_, v) = post_with(s.clone(), None, &body).await;
        assert_eq!(v["error"]["code"], json!(code::INVALID_PARAMETER), "{v}");
        assert!(v["error"]["message"].as_str().unwrap().contains("at least 12"), "{v}");
        assert!(crate::secrets::read_sealed(&s.config.seed_path(), "correct horse battery", "test").is_ok());
        // Below the RPC too: the sealing functions refuse it.
        assert!(crate::secrets::reseal(&s.config.seed_path(), "correct horse battery", &short, "test").is_err());
        let ok = "y".repeat(crate::secrets::MIN_PASSPHRASE_CHARS);
        let body = format!(r#"{{"method":"walletpassphrasechange","params":["correct horse battery","{ok}"],"id":1}}"#);
        let (_, v) = post_with(s.clone(), None, &body).await;
        assert_eq!(v["error"], Value::Null, "{v}");
        assert!(crate::secrets::read_sealed(&s.config.seed_path(), &ok, "test").is_ok());
    }

    const OP_A: &str = "opid-ffffffff-0000-4000-8000-000000000001";
    const OP_B: &str = "opid-00000000-0000-4000-8000-000000000002";
    const OP_C: &str = "opid-88888888-0000-4000-8000-000000000003";

    /// An operation's `params` is the call's named context (zcashd and
    /// zecd), not the positional arguments; `execution_secs` is an integer.
    #[tokio::test]
    async fn operations_report_named_params_and_whole_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let s = wallet_state(dir.path());
        let (_, v) = post_with(
            s.clone(),
            None,
            &format!(
                r#"{{"method":"z_sendmany","params":["ANY_ORCHARD",[{{"address":"{UA}","amount":0.5}}]],"id":1}}"#
            ),
        )
        .await;
        let opid = v["result"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
        let (_, r) =
            post_with(s.clone(), None, &format!(r#"{{"method":"z_getoperationstatus","params":[["{opid}"]],"id":1}}"#))
                .await;
        let op = &r["result"][0];
        assert_eq!(op["method"], json!("z_sendmany"), "{r}");
        assert_eq!(
            op["params"],
            json!({"fromaddress": "ANY_ORCHARD", "amounts": [{"address": UA, "amount": 0.5}], "minconf": 1}),
            "{r}"
        );

        crate::send_rpc::insert_test_operation(&s, OP_A, "success", 2).await;
        let (_, r) =
            post_with(s, None, &format!(r#"{{"method":"z_getoperationresult","params":[["{OP_A}"]],"id":1}}"#)).await;
        assert_eq!(r["result"][0]["execution_secs"], json!(2), "{r}");
        assert!(r["result"][0]["execution_secs"].is_u64(), "{r}");
    }

    /// A failed operation reports how long it ran, as a successful one does;
    /// one still queued or executing has no `execution_secs` yet.
    #[tokio::test]
    async fn failed_operations_report_execution_secs() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        crate::send_rpc::insert_test_operation(&s, OP_A, "failed", 3).await;
        crate::send_rpc::insert_test_operation(&s, OP_B, "queued", 0).await;
        let call = |body: String| {
            let s = Arc::clone(&s);
            async move { post_with(s, None, &body).await.1 }
        };
        let r = call(format!(r#"{{"method":"z_getoperationstatus","params":[["{OP_A}","{OP_B}"]],"id":1}}"#)).await;
        let failed = &r["result"][0];
        assert_eq!(failed["status"], json!("failed"), "{r}");
        assert!(failed["error"]["message"].is_string(), "{r}");
        assert_eq!(failed["execution_secs"], json!(3), "{r}");
        assert!(r["result"][1].get("execution_secs").is_none(), "{r}");
        let r = call(format!(r#"{{"method":"z_getoperationresult","params":[["{OP_A}"]],"id":1}}"#)).await;
        assert_eq!(r["result"][0]["execution_secs"], json!(3), "{r}");
    }

    /// Operations are listed oldest first, not by id; `[]` is no filter
    /// (zcashd); a malformed id is -8 and an unknown well-formed one skipped.
    #[tokio::test]
    async fn operations_are_listed_oldest_first_and_an_empty_filter_is_all() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        for id in [OP_A, OP_B, OP_C] {
            crate::send_rpc::insert_test_operation(&s, id, "success", 0).await;
        }
        let call = |body: String| {
            let s = Arc::clone(&s);
            async move { post_with(s, None, &body).await.1 }
        };
        let order = json!([OP_A, OP_B, OP_C]);
        let r = call(r#"{"method":"z_listoperationids","id":1}"#.into()).await;
        assert_eq!(r["result"], order, "{r}");
        let r = call(r#"{"method":"z_getoperationstatus","params":[[]],"id":1}"#.into()).await;
        let ids: Vec<Value> = r["result"].as_array().unwrap().iter().map(|o| o["id"].clone()).collect();
        assert_eq!(Value::Array(ids), order, "{r}");
        let unknown = "opid-12345678-0000-4000-8000-000000000009";
        let r =
            call(format!(r#"{{"method":"z_getoperationstatus","params":[["{OP_C}","{unknown}","{OP_A}"]],"id":1}}"#))
                .await;
        let ids: Vec<Value> = r["result"].as_array().unwrap().iter().map(|o| o["id"].clone()).collect();
        assert_eq!(Value::Array(ids), json!([OP_A, OP_C]), "{r}");
        for bad in [r#"[["nope"]]"#, r#"[["opid-123"]]"#, r#"[[7]]"#, r#"["opid"]"#] {
            let r = call(format!(r#"{{"method":"z_getoperationresult","params":{bad},"id":1}}"#)).await;
            assert_eq!(r["error"]["code"], json!(code::INVALID_PARAMETER), "{bad}: {r}");
        }
        // Nothing was consumed by the refused calls; [] consumes all, oldest first.
        let r = call(r#"{"method":"z_getoperationresult","params":[[]],"id":1}"#.into()).await;
        let ids: Vec<Value> = r["result"].as_array().unwrap().iter().map(|o| o["id"].clone()).collect();
        assert_eq!(Value::Array(ids), order, "{r}");
    }

    /// `z_waitforoperation`'s timeout is in seconds (zecd), 0 answers at once,
    /// and the answer says whether the operation `finished`.
    #[tokio::test]
    async fn z_waitforoperation_waits_seconds_and_reports_finished() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        crate::send_rpc::insert_test_operation(&s, OP_A, "queued", 0).await;
        crate::send_rpc::insert_test_operation(&s, OP_B, "success", 1).await;
        let call = |body: String| {
            let s = Arc::clone(&s);
            async move { post_with(s, None, &body).await.1 }
        };
        let t = Instant::now();
        let r = call(format!(r#"{{"method":"z_waitforoperation","params":["{OP_A}",0],"id":1}}"#)).await;
        assert_eq!((&r["result"]["finished"], &r["result"]["status"]), (&json!(false), &json!("queued")), "{r}");
        assert!(t.elapsed() < std::time::Duration::from_millis(500));
        // One second, not one millisecond.
        let t = Instant::now();
        let r = call(format!(r#"{{"method":"z_waitforoperation","params":["{OP_A}",1],"id":1}}"#)).await;
        assert_eq!(r["result"]["finished"], json!(false), "{r}");
        assert!(t.elapsed() >= std::time::Duration::from_millis(900), "{:?}", t.elapsed());
        let r = call(format!(r#"{{"method":"z_waitforoperation","params":["{OP_B}"],"id":1}}"#)).await;
        assert_eq!((&r["result"]["finished"], &r["result"]["status"]), (&json!(true), &json!("success")), "{r}");
        assert_eq!(r["result"]["result"]["txid"], json!("00"));
        // Not consumed by the wait.
        let r = call(r#"{"method":"z_listoperationids","id":1}"#.into()).await;
        assert_eq!(r["result"].as_array().unwrap().len(), 2, "{r}");
        let unknown = "opid-12345678-0000-4000-8000-000000000009";
        for (params, code) in [
            (format!(r#"["{unknown}"]"#), code::INVALID_PARAMETER),
            (r#"["opid-nope"]"#.to_string(), code::INVALID_PARAMETER),
            (format!(r#"["{OP_A}",-1]"#), code::INVALID_PARAMETER),
            (format!(r#"["{OP_A}",1.5]"#), code::INVALID_PARAMETER),
            ("[]".to_string(), code::MISC_ERROR),
            ("[7]".to_string(), code::TYPE_ERROR),
        ] {
            let r = call(format!(r#"{{"method":"z_waitforoperation","params":{params},"id":1}}"#)).await;
            assert_eq!(r["error"]["code"], json!(code), "{params}: {r}");
        }
    }

    /// Malformed `waitfor*` requests are refused before any wait.
    #[tokio::test]
    async fn waitfor_calls_refuse_malformed_requests_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let t = Instant::now();
        for (body, code) in [
            (r#"{"method":"waitforblock","params":["zz"],"id":1}"#, code::INVALID_PARAMETER),
            (
                r#"{"method":"waitforblock","params":["0000000000000000000000000000000000000000000000000000000000000g"],"id":1}"#,
                code::INVALID_PARAMETER,
            ),
            (r#"{"method":"waitforblock","id":1}"#, code::MISC_ERROR),
            (r#"{"method":"waitforblock","params":[7],"id":1}"#, code::TYPE_ERROR),
            (r#"{"method":"waitforblockheight","id":1}"#, code::MISC_ERROR),
            (r#"{"method":"waitforblockheight","params":["x"],"id":1}"#, code::TYPE_ERROR),
            (r#"{"method":"waitforblockheight","params":[-1],"id":1}"#, code::INVALID_PARAMETER),
            (r#"{"method":"waitforblockheight","params":[5000,-1],"id":1}"#, code::MISC_ERROR),
            (r#"{"method":"waitfornewblock","params":[-5],"id":1}"#, code::MISC_ERROR),
            (r#"{"method":"waitfornewblock","params":["soon"],"id":1}"#, code::TYPE_ERROR),
            (r#"{"method":"waitforsync","params":[-5],"id":1}"#, code::MISC_ERROR),
        ] {
            let r = post_with(s.clone(), None, body).await.1;
            assert_eq!(r["error"]["code"], json!(code), "{body}: {r}");
        }
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "{:?}", t.elapsed());
    }

    /// `waitfornewblock` sees a reorg to a block at the same height.
    #[tokio::test]
    async fn waitfornewblock_sees_a_same_height_reorg() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let before =
            post_with(s.clone(), None, r#"{"method":"getblockchaininfo","id":1}"#).await.1["result"]["bestblockhash"]
                .clone();
        assert!(before.as_str().is_some_and(|h| h.len() == 64), "{before}");
        let waiter = {
            let s = Arc::clone(&s);
            tokio::spawn(async move {
                post_with(s, None, r#"{"method":"waitfornewblock","params":[20000],"id":1}"#).await.1
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let t = Instant::now();
        {
            let lean = s.backend.lean().unwrap();
            let mut lean = lean.lock().await;
            lean.blocks.pop_back();
            lean.blocks.push_back((1_000, vec![0xcd; 32], [0, 0, 0]));
        }
        let r = tokio::time::timeout(std::time::Duration::from_secs(5), waiter).await.expect("the wait ended").unwrap();
        assert_eq!(r["result"]["height"], json!(1_000), "{r}");
        assert_ne!(r["result"]["hash"], before, "{r}");
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
    }

    /// `getblockchaininfo` has the fields zcashd and zecd clients read, and
    /// is still in initial download while history is being fetched.
    #[tokio::test]
    async fn getblockchaininfo_reports_upgrades_and_incomplete_history() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path());
        let v = post(s, Some("__cookie__:secret"), r#"{"method":"getblockchaininfo","id":1}"#).await.1;
        assert_eq!(v["result"]["bestblockhash"], json!(""), "never null: {v}");
        assert_eq!(v["result"]["initialblockdownload"], json!(true), "nothing scanned: {v}");

        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        {
            let mut st = s.status.write().await;
            st.node_tip = Some(BlockHeight::from_u32(1_000));
            st.fetching_transactions = true;
        }
        let call = || {
            let s = Arc::clone(&s);
            async move { post_with(s, None, r#"{"method":"getblockchaininfo","id":1}"#).await.1["result"].clone() }
        };
        let r = call().await;
        for f in [
            "chain",
            "blocks",
            "headers",
            "bestblockhash",
            "difficulty",
            "verificationprogress",
            "estimatedheight",
            "size_on_disk",
            "upgrades",
            "consensus",
        ] {
            assert!(!r[f].is_null(), "{f} missing: {r}");
        }
        assert_eq!((&r["blocks"], &r["headers"], &r["estimatedheight"]), (&json!(1_000), &json!(1_000), &json!(1_000)));
        assert_eq!(r["initialblockdownload"], json!(true), "history is still being fetched: {r}");
        assert_eq!(r["initial_block_download_complete"], json!(false));
        // Testnet height 1000 is before Overwinter (Sprout).
        assert_eq!(r["upgrades"]["c2d6d0b4"]["name"], json!("NU5"), "{r}");
        assert_eq!(r["upgrades"]["5ba81b19"]["status"], json!("pending"), "{r}");
        assert_eq!(r["consensus"], json!({"chaintip": "00000000", "nextblock": "00000000"}), "{r}");
        s.status.write().await.fetching_transactions = false;
        let r = call().await;
        assert_eq!((&r["initialblockdownload"], &r["initial_block_download_complete"]), (&json!(false), &json!(true)));
    }

    /// `getblockchaininfo.warnings` and `getinfo.errors` name an upgrade only
    /// the node knows and funds left in Sapling, each for its own wallet, and
    /// clear once the node stops listing it and the funds have moved. The
    /// heights are out of every other test's reach: the node's rules are kept
    /// per process.
    #[tokio::test]
    async fn warnings_name_unknown_upgrades_and_funds_left_in_sapling() {
        use axum::{Json, Router, routing::post};
        const FAR: u32 = 4_000_000_000;
        let scheduled = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let seen = Arc::clone(&scheduled);
        let app = Router::new().route(
            "/",
            post(move |Json(v): Json<Value>| {
                let mut info = json!({"chain": "test", "blocks": 1_000, "upgrades": {}});
                if seen.load(std::sync::atomic::Ordering::SeqCst) {
                    info["upgrades"]["3d9f4c21"] = json!({"name": "NU9", "activationheight": FAR, "status": "pending"});
                    info["shieldedPoolFreezes"] = json!({"sapling": {"height": FAR - 5, "source": "configured"}});
                }
                async move { Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": info})) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let net = crate::net::Network::TestNetwork;
        let client = crate::node_rpc::NodeClient::new(&url, None, net).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let warnings = || {
            let s = Arc::clone(&s);
            async move {
                let i = post_with(s.clone(), None, r#"{"method":"getblockchaininfo","id":1}"#).await.1;
                let g = post_with(s, None, r#"{"method":"getinfo","id":1}"#).await.1;
                assert_eq!(i["result"]["warnings"], g["result"]["errors"], "{i} {g}");
                i["result"]["warnings"].as_str().unwrap().to_string()
            }
        };
        assert_eq!(warnings().await, "");
        crate::net::follow_node_client(net, &client).await.unwrap();
        let w = warnings().await;
        assert!(w.contains("NU9") && w.contains("4000000000") && w.contains("upgrade zipherd"), "{w}");
        assert!(!w.contains("Sapling"), "{w}");

        // Another wallet of the same store has Sapling funds: not this one's warning.
        s.status.write().await.sapling_zat.insert("hot".into(), 5_000_000);
        assert!(!warnings().await.contains("Sapling"));
        s.status.write().await.sapling_zat.insert(s.wallet_name.clone(), 1_000_000);
        s.status.write().await.last_error = Some("node unreachable".into());
        let w = warnings().await;
        assert!(w.starts_with("sync: node unreachable; the node activates"), "{w}");
        assert!(w.contains("; 0.01000000 ZEC is in the Sapling pool, which freezes at height 3999999995"), "{w}");

        scheduled.store(false, std::sync::atomic::Ordering::SeqCst);
        crate::net::follow_node_client(net, &client).await.unwrap();
        s.status.write().await.last_error = None;
        s.status.write().await.sapling_zat.clear();
        assert_eq!(warnings().await, "");
    }

    /// The sync task finds a wallet's Sapling funds itself, and sees them gone.
    #[tokio::test]
    async fn sync_finds_funds_left_in_sapling() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        let sapling = crate::lean::Note {
            index: 0,
            txid: [1; 32],
            pool: crate::lean::Pool::Sapling,
            height: 900,
            position: 1,
            value_zat: 1_000_000,
            nf: [1; 32],
            cm: [0; 32],
            is_change: false,
            coinbase: false,
            spent: None,
            path: None,
            account: 0,
            scope: 0,
            recipient: vec![],
            rseed: [0; 32],
            rho: [0; 32],
            version: 3,
            pending: None,
        };
        s.backend.lean().unwrap().lock().await.notes.push(sapling);
        crate::sync::SaplingWatch::default().check(&s.config, &s.backend, &s.status).await;
        let warnings = || async { s.status.read().await.warnings(&s.wallet_name, &Default::default()) };
        assert!(warnings().await.starts_with("0.01000000 ZEC is in the Sapling pool"), "{}", warnings().await);
        s.backend.lean().unwrap().lock().await.notes.clear();
        crate::sync::SaplingWatch::default().check(&s.config, &s.backend, &s.status).await;
        assert_eq!(warnings().await, "");
    }

    /// Upgrades are keyed by branch id with zcashd's names; `consensus` names
    /// the branches of the tip and of the next block.
    #[test]
    fn upgrades_follow_the_schedule() {
        use zcash_protocol::consensus::Parameters;
        let net = crate::net::Network::TestNetwork;
        let nu5 = u32::from(net.activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu5).unwrap());
        let nu6 = u32::from(net.activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu6).unwrap());
        let (u, c) = upgrades_json(&net, nu5);
        assert_eq!(u["c2d6d0b4"], json!({"name": "NU5", "activationheight": nu5, "status": "active"}));
        assert_eq!(u["5ba81b19"]["name"], json!("Overwinter"));
        assert_eq!(u["c8e71055"]["status"], json!("pending"), "NU6: {u}");
        assert_eq!(c, json!({"chaintip": "c2d6d0b4", "nextblock": "c2d6d0b4"}));
        let (_, c) = upgrades_json(&net, nu6 - 1);
        assert_eq!(c, json!({"chaintip": "c2d6d0b4", "nextblock": "c8e71055"}));
    }

    /// `waitforsync` reports zecd's import and history progress.
    #[tokio::test]
    async fn waitforsync_reports_import_and_history_progress() {
        let dir = tempfile::tempdir().unwrap();
        let s = lean_state(dir.path());
        {
            let mut st = s.status.write().await;
            st.node_tip = Some(BlockHeight::from_u32(1_000));
            st.fetching_transactions = true;
            st.hist_remaining = 7;
        }
        let w = post_with(s.clone(), None, r#"{"method":"waitforsync","params":[1],"id":1}"#).await.1;
        assert_eq!(w["result"]["imported"], json!(true), "{w}");
        assert_eq!(w["result"]["pending_enhancements"], json!(7), "{w}");
        assert_eq!(w["result"]["enhanced_through"], json!(1_000), "{w}");
        assert_eq!(w["result"]["synced"], json!(false), "{w}");
    }
}
