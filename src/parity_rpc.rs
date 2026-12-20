//! Common wallet-server RPCs: `ping`, `getrpcinfo`, `waitforsync`,
//! `sendrawtransaction`, `z_getaddressforaccount`, `z_listtransactions`.
//! Shapes and error codes follow zcashd and Bitcoin Core where they define
//! them.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zcash_keys::keys::{ReceiverRequirement, UnifiedAddressRequest};

use crate::rpc::{AppState, RpcError, code};

type RpcResult = Result<Value, RpcError>;

// ------------------------------------------------------------ getrpcinfo

static ACTIVE: LazyLock<Mutex<HashMap<u64, (String, Instant)>>> = LazyLock::new(Default::default);
static NEXT: AtomicU64 = AtomicU64::new(0);

/// Registers a running command for `getrpcinfo` until dropped.
pub struct Active(u64);

impl Active {
    pub fn enter(method: &str) -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut m) = ACTIVE.lock() {
            m.insert(id, (method.to_string(), Instant::now()));
        }
        Active(id)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        if let Ok(mut m) = ACTIVE.lock() {
            m.remove(&self.0);
        }
    }
}

/// `getrpcinfo`: the commands running now, with elapsed microseconds (Bitcoin Core).
pub fn getrpcinfo() -> RpcResult {
    let mut active: Vec<(u64, String, u128)> = ACTIVE
        .lock()
        .map(|m| m.iter().map(|(id, (name, t))| (*id, name.clone(), t.elapsed().as_micros())).collect())
        .unwrap_or_default();
    active.sort();
    let cmds: Vec<Value> = active.into_iter().map(|(_, m, us)| json!({ "method": m, "duration": us as u64 })).collect();
    Ok(json!({ "active_commands": cmds, "logpath": "" }))
}

// ------------------------------------------------------------ waitforsync

/// Whether the wallet is synced: scanned (`height`) to the node's tip `tip`,
/// every transaction the scan found fetched, and the last sync pass did not
/// fail (`error`). A failed pass leaves the wallet's view of the chain
/// unconfirmed even at the tip it saw before.
fn is_synced(tip: Option<u32>, height: Option<u32>, fetching: bool, error: Option<&str>) -> bool {
    matches!((tip, height), (Some(t), Some(h)) if h >= t) && !fetching && error.is_none()
}

/// `waitforsync ( timeout )`: wait (milliseconds; 0 or omitted is up to an
/// hour) until the wallet has an account, has scanned to the node's tip,
/// fetched every transaction the scan found and its last sync pass
/// succeeded, then report where it is (with the last pass's error, if it
/// failed). Besides `synced`, the answer carries zecd's progress fields:
/// `imported` (the wallet has an account to scan for), `pending_enhancements`
/// (full transactions still to fetch, where the store counts them) and
/// `enhanced_through` (the height history is complete to).
pub async fn waitforsync(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let limit = crate::extra_rpc::timeout(params.first())?;
    let deadline = Instant::now() + limit.unwrap_or(Duration::from_millis(crate::extra_rpc::MAX_WAIT_MS));
    let mut shutdown = state.shutdown.subscribe();
    loop {
        let (tip, fetching, remaining, error) = {
            let s = state.status.read().await;
            (s.node_tip.map(u32::from), s.fetching_transactions, s.hist_remaining, s.last_error.clone())
        };
        let scanned = crate::extra_rpc::scanned(state).await?;
        let (imported, enhanced_through) =
            crate::rpc::with_w(state, |w| Ok((w.has_account()?, w.history_height()?))).await?;
        let height = scanned.as_ref().map(|s| s.0);
        let synced = imported && is_synced(tip, height, fetching, error.as_deref());
        if synced || Instant::now() >= deadline || *shutdown.borrow() {
            let (height, hash) = scanned.map(|(h, hash)| (h, hash.unwrap_or_default())).unwrap_or_default();
            let mut out = json!({
                "hash": hash,
                "height": height,
                "chain_tip": tip,
                "synced": synced,
                "fetching_transactions": fetching,
                "imported": imported,
                "pending_enhancements": remaining,
                "enhanced_through": enhanced_through,
            });
            if let Some(e) = error {
                out["last_error"] = json!(e);
            }
            return Ok(out);
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            _ = shutdown.changed() => {}
        }
    }
}

// ------------------------------------------------------------ sendrawtransaction

/// `sendrawtransaction "hex" ( maxfeerate )`: relay a transaction built
/// elsewhere. It is parsed first (-22 if it does not decode) and is not added
/// to the wallet; the wallet sees it when it is mined like any other.
pub async fn sendrawtransaction(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    const DESERIALIZATION_ERROR: i64 = -22;
    let hex_str = params
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "sendrawtransaction requires a hex string"))?;
    let raw = hex::decode(hex_str).map_err(|_| RpcError::new(DESERIALIZATION_ERROR, "TX decode failed"))?;
    let network = state.config.chain.network();
    let next = state.status.read().await.node_tip.map_or(u32::MAX, |t| u32::from(t).saturating_add(1));
    let branch = zcash_protocol::consensus::BranchId::for_height(
        &network,
        zcash_protocol::consensus::BlockHeight::from_u32(next),
    );
    let tx = zcash_primitives::transaction::Transaction::read(&raw[..], branch)
        .map_err(|_| RpcError::new(DESERIALIZATION_ERROR, "TX decode failed"))?;
    let txid = tx.txid().to_string();
    let backend = crate::chain::Backend::from_config(&state.config)
        .map_err(|e| RpcError::new(code::MISC_ERROR, format!("{e:#}")))?;
    match backend.broadcast(&raw).await {
        crate::send::BroadcastOutcome::Accepted => Ok(json!(txid)),
        crate::send::BroadcastOutcome::Rejected(r) => Err(RpcError::new(code::VERIFY_REJECTED, r)),
        crate::send::BroadcastOutcome::Unreachable(e) => {
            Err(RpcError::new(code::MISC_ERROR, format!("could not reach the node: {e}")))
        }
    }
}

// ------------------------------------------------------------ z_getaddressforaccount

/// What `z_getaddressforaccount` was asked for.
#[derive(Debug, Clone, Copy)]
pub enum AddressKind {
    /// A Unified Address with these receivers; `transparent` when it carries
    /// a P2PKH receiver (index below 2^31, a BIP-44 child).
    Unified { request: UnifiedAddressRequest, transparent: bool },
    /// A bare transparent (P2PKH) address: `["p2pkh"]` alone.
    Transparent,
}

pub fn parse_receiver_types(v: Option<&Value>) -> Result<AddressKind, RpcError> {
    use ReceiverRequirement::{Omit, Require};
    let items = match v {
        None | Some(Value::Null) => return Ok(SHIELDED),
        Some(Value::Array(a)) if a.is_empty() => return Ok(SHIELDED),
        Some(Value::Array(a)) => a,
        Some(_) => {
            return Err(RpcError::new(
                code::INVALID_PARAMETER,
                "Invalid parameter, expected receiver_types to be an array of strings",
            ));
        }
    };
    let (mut orchard, mut sapling, mut p2pkh) = (Omit, Omit, Omit);
    for item in items {
        match item.as_str() {
            Some("orchard") => orchard = Require,
            Some("sapling") => sapling = Require,
            Some("p2pkh" | "transparent") => p2pkh = Require,
            _ => {
                return Err(RpcError::new(
                    code::INVALID_PARAMETER,
                    format!("Invalid receiver type {item}; use \"orchard\", \"sapling\" or \"p2pkh\""),
                ));
            }
        }
    }
    if orchard == Omit && sapling == Omit {
        return Ok(AddressKind::Transparent);
    }
    Ok(AddressKind::Unified {
        request: UnifiedAddressRequest::unsafe_custom(orchard, sapling, p2pkh),
        transparent: p2pkh == Require,
    })
}

/// ZIP 219: from NU8 no new value may enter the Sapling pool, and wallets
/// SHOULD NOT create new addresses with a Sapling receiver. When NU8 is
/// active at `height` (the next block) on `network`, a request that merely
/// allows Sapling (the default) gets none, and one that requires it is
/// refused; before NU8 the request is unchanged.
pub fn zip219<P: zcash_protocol::consensus::Parameters>(
    network: &P,
    height: u32,
    request: UnifiedAddressRequest,
) -> anyhow::Result<UnifiedAddressRequest> {
    use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade};
    if !network.is_nu_active(NetworkUpgrade::Nu8, BlockHeight::from_u32(height)) {
        return Ok(request);
    }
    match request {
        UnifiedAddressRequest::Custom(r) if r.sapling() == ReceiverRequirement::Require => anyhow::bail!(
            "NU8 is active: new addresses carry no Sapling receiver (ZIP 219, the Sapling pool takes no new \
             funds); ask for \"orchard\" instead"
        ),
        UnifiedAddressRequest::Custom(r) => {
            Ok(UnifiedAddressRequest::unsafe_custom(r.orchard(), ReceiverRequirement::Omit, r.p2pkh()))
        }
        UnifiedAddressRequest::AllAvailableKeys => Ok(UnifiedAddressRequest::unsafe_custom(
            ReceiverRequirement::Allow,
            ReceiverRequirement::Omit,
            ReceiverRequirement::Allow,
        )),
    }
}

/// The default: what `getnewaddress` hands out.
const SHIELDED: AddressKind = AddressKind::Unified { request: UnifiedAddressRequest::SHIELDED, transparent: false };

/// Lowest diversifier index of a shielded-only address (both stores keep the
/// indices below for addresses with a transparent receiver).
pub const SHIELDED_FLOOR: u128 = 1 << 32;

/// Diversifier indices from here up are reserved for the miner address
/// (`zipherd_mineraddress`): sequential addresses never reach them and they
/// cannot be asked for by index, so the miner address is never handed out
/// as a deposit address.
pub const MINER_INDEX: u128 = 1 << 80;

pub fn div_u128(j: &zip32::DiversifierIndex) -> u128 {
    let mut b = [0u8; 16];
    b[..11].copy_from_slice(j.as_bytes());
    u128::from_le_bytes(b)
}

pub fn check_index(kind: AddressKind, index: Option<u128>) -> anyhow::Result<()> {
    match (kind, index) {
        (_, None) => Ok(()),
        (AddressKind::Transparent | AddressKind::Unified { transparent: true, .. }, Some(j)) if j >= 1 << 31 => {
            anyhow::bail!("an address with a transparent receiver needs a diversifier index below 2^31")
        }
        (_, Some(j)) if j >= MINER_INDEX => {
            anyhow::bail!("diversifier indices from 2^80 up are reserved for the miner address (zipherd_mineraddress)")
        }
        (AddressKind::Unified { transparent: false, .. }, Some(j)) if j < SHIELDED_FLOOR => anyhow::bail!(
            "shielded-only addresses use diversifier indices from 2^32 up (below that, indices belong to addresses \
             with a transparent receiver)"
        ),
        _ => Ok(()),
    }
}

/// `z_getaddressforaccount account ( ["receiver_type", ...] diversifier_index )`.
/// zipherd wallets have one account, 0. Without an index the next unused one
/// is taken; with one, that index or the next valid one (zcashd).
pub async fn z_getaddressforaccount(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let account = params
        .first()
        .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, "z_getaddressforaccount requires an account number"))?;
    match account.as_i64() {
        Some(0) => {}
        Some(n) if (0..=(1i64 << 31) - 2).contains(&n) => {
            return Err(RpcError::new(
                code::WALLET_ERROR,
                format!(
                    "Error: account {n} has not been generated; zipherd wallets have a single account (account 0)."
                ),
            ));
        }
        _ => {
            return Err(RpcError::new(
                code::INVALID_PARAMETER,
                "Invalid account number, must be 0 <= account <= (2^31)-2.",
            ));
        }
    }
    if crate::pq_mining_rpc::asks_pq(params.get(1))? {
        return crate::pq_mining_rpc::mining_address(state, params).await;
    }
    if params.get(3).is_some_and(|v| !v.is_null()) || params.get(4).is_some_and(|v| !v.is_null()) {
        return Err(RpcError::new(
            code::INVALID_PARAMETER,
            "key mode and allow_reuse apply only to a [\"pq\"] receiver",
        ));
    }
    let kind = parse_receiver_types(params.get(1))?;
    let index = match params.get(2) {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .map(u128::from)
                .or_else(|| v.as_str().and_then(|s| s.parse::<u128>().ok()))
                .filter(|&j| j < 1u128 << 88)
                .ok_or_else(|| {
                    RpcError::new(code::INVALID_PARAMETER, "diversifier index must be an integer below 2^88")
                })?,
        ),
    };
    let tip = crate::rpc::node_tip(state).await;
    let issue = move |w: &mut dyn crate::wstore::WalletOps| {
        if let Some(t) = tip {
            w.set_node_tip(t);
        }
        w.address_for_account(kind, index)
    };
    let (address, index, receivers) = match index {
        // The next index: it may be a transparent one (receiver or not, the
        // index is shared), so it is checked as a deposit address.
        None => crate::rpc::issue_transparent(state, issue).await?,
        Some(_) => crate::rpc::issue_address(state, issue).await?,
    };
    Ok(json!({
        "account": 0,
        "diversifier_index": index,
        "receiver_types": receivers,
        "address": address,
    }))
}

/// The receivers an address carries, as `getaddressinfo` and
/// `validateaddress` report them (zecd's names): `pq` for a post-quantum
/// receiver, else `transparent` for a transparent one, then `sapling` and
/// `orchard`. A bare transparent address is `["transparent"]`, a bare
/// Sapling address `["sapling"]`.
pub fn receiver_types_of(address: &zcash_keys::address::Address) -> Vec<&'static str> {
    use zcash_keys::address::Address;
    let mut out = vec![];
    let (pq, transparent, sapling, orchard) = match address {
        Address::Unified(ua) => {
            (ua.pq_transparent().is_some(), ua.has_transparent(), ua.has_sapling(), ua.has_orchard())
        }
        Address::Transparent(_) | Address::Tex(_) => (false, true, false, false),
        Address::Sapling(_) => (false, false, true, false),
    };
    if pq {
        out.push("pq");
    } else if transparent {
        out.push("transparent");
    }
    if sapling {
        out.push("sapling");
    }
    if orchard {
        out.push("orchard");
    }
    out
}

/// The receiver types of an encoded address, in zcashd's names.
pub fn receiver_types(network: &crate::net::Network, address: &str) -> Vec<&'static str> {
    match crate::wallet::decode_address(network, address) {
        Some(zcash_keys::address::Address::Unified(ua)) => {
            let mut out = vec![];
            if ua.transparent().is_some() {
                out.push("p2pkh");
            }
            if ua.has_sapling() {
                out.push("sapling");
            }
            if ua.has_orchard() {
                out.push("orchard");
            }
            out
        }
        Some(zcash_keys::address::Address::Transparent(_)) => vec!["p2pkh"],
        Some(zcash_keys::address::Address::Sapling(_)) => vec!["sapling"],
        _ => vec![],
    }
}

// ------------------------------------------------------------ z_listtransactions

fn height_param(v: Option<&Value>, name: &str) -> Result<Option<u32>, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|h| u32::try_from(h).ok())
            .map(Some)
            .ok_or_else(|| RpcError::new(code::INVALID_PARAMETER, format!("{name} must be a block height"))),
    }
}

/// `z_listtransactions ( count from includeWatchonly start_height end_height )`
/// (a wallet-server extension): per-output history with pool, output index and memo.
/// Newest-first paging like `listtransactions`, oldest-first output; the
/// optional range is `[start_height, end_height)`, and unmined transactions
/// are only listed when `end_height` is open.
pub async fn z_listtransactions(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let count = crate::history_rpc::opt_usize(params.first(), 10, "count")?;
    let from = crate::history_rpc::opt_usize(params.get(1), 0, "from")?;
    match params.get(2) {
        None | Some(Value::Null) | Some(Value::Bool(_)) => {}
        Some(_) => return Err(RpcError::new(code::TYPE_ERROR, "includeWatchonly must be a boolean")),
    }
    let start = height_param(params.get(3), "start_height")?;
    let end = height_param(params.get(4), "end_height")?;
    if let (Some(s), Some(e)) = (start, end)
        && s >= e
    {
        return Err(RpcError::new(
            code::INVALID_PARAMETER,
            format!("start_height ({s}) must be below end_height ({e}); the range is [start_height, end_height)"),
        ));
    }
    crate::history_rpc::with_history(state, move |w, tip| {
        let all: Vec<_> = w
            .history(crate::history::Filter::All)?
            .into_iter()
            .filter(|e| match e.mined_height {
                Some(h) => start.is_none_or(|s| h >= s) && end.is_none_or(|e| h < e),
                None => end.is_none(),
            })
            .collect();
        let stop = all.len().saturating_sub(from);
        let begin = stop.saturating_sub(count);
        let out = all[begin..stop]
            .iter()
            .map(|e| z_entry(e, tip, |h| w.block_hash_hex(h)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Value::Array(out))
    })
    .await
}

/// One `z_listtransactions` entry, in zcashd's vocabulary with zecd's
/// transaction metadata: confirmations -1 once expired unmined, `time` its
/// block's time else when the wallet created it else 0, `address` "" when the
/// output has none, and `blockhash` / `blockindex` / `expiryheight` where the
/// store knows them (no node or block lookup per entry).
fn z_entry(
    e: &crate::history::Entry,
    tip: u32,
    block_hash: impl Fn(u32) -> anyhow::Result<Option<String>>,
) -> anyhow::Result<Value> {
    let send = e.category == "send";
    let mut v = json!({
        "txid": e.txid,
        "status": crate::history::status(e),
        "confirmations": crate::history::confirmations(e, tip),
        "time": crate::history::tx_time(e),
        "walletconflicts": [],
        "pool": e.pool,
        "category": e.category,
        "amount": crate::history_rpc::zec_signed(e.amount_zat),
        "amountZat": e.amount_zat,
        "address": e.address.as_deref().unwrap_or(""),
        "outindex": e.vout,
        "change": false,
        "outgoing": send,
    });
    let obj = v.as_object_mut().expect("object");
    if let Some(h) = e.mined_height {
        if let Some(hash) = crate::history::entry_block_hash(e, &block_hash)? {
            obj.insert("blockhash".into(), json!(hash));
        }
        obj.insert("blockheight".into(), json!(h));
        if let Some(i) = e.meta.tx_index {
            obj.insert("blockindex".into(), json!(i));
        }
        if let Some(t) = e.block_time {
            obj.insert("blocktime".into(), json!(t));
        }
    }
    if let Some(x) = e.meta.expiry_height {
        obj.insert("expiryheight".into(), json!(x));
    }
    if send && let Some(fee) = e.fee_zat {
        obj.insert("fee".into(), json!(crate::history_rpc::zec_signed(fee)));
        obj.insert("feeZat".into(), json!(fee));
    }
    if let Some(memo) = &e.memo
        && let Ok(mb) = zcash_protocol::memo::MemoBytes::from_bytes(memo)
    {
        match zcash_protocol::memo::Memo::try_from(&mb) {
            Ok(zcash_protocol::memo::Memo::Empty) => {}
            Ok(zcash_protocol::memo::Memo::Text(t)) => {
                obj.insert("memo".into(), json!(hex::encode(memo)));
                obj.insert("memoStr".into(), json!(&*t));
            }
            _ => {
                obj.insert("memo".into(), json!(hex::encode(memo)));
            }
        }
    }
    Ok(v)
}
