//! Sync tuning knobs, read once from the environment.
//!
//! The defaults suit a local node; operators (and benchmarks) can override
//! them without a rebuild. Values outside `1..=max` fall back to the default.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

/// `sync_memory = "low"`: smaller defaults for the knobs that hold blocks
/// and transactions in memory during a sync (set at startup, before any
/// knob is read; the environment still overrides each).
static LOW_MEMORY: AtomicBool = AtomicBool::new(false);

pub fn set_low_memory(low: bool) {
    LOW_MEMORY.store(low, Ordering::Relaxed);
}

pub fn low_memory() -> bool {
    LOW_MEMORY.load(Ordering::Relaxed)
}

/// A knob's default under `sync_memory`.
fn default_for(name: &str, default: usize) -> usize {
    if !low_memory() {
        return default;
    }
    match name {
        "ZIPHERD_SCAN_BATCH" => 1_000,
        "ZIPHERD_NODE_INFLIGHT" => 4,
        "ZIPHERD_COMPACT_INFLIGHT" => 4,
        "ZIPHERD_ENHANCE_CHUNK" => 128,
        "ZIPHERD_HIST_FETCH_INFLIGHT" => 4,
        _ => default,
    }
}

fn read(name: &str, default: usize, max: usize) -> usize {
    match std::env::var(name).ok().and_then(|v| v.trim().parse::<usize>().ok()) {
        Some(v) if (1..=max).contains(&v) => v,
        Some(_) => {
            tracing::warn!("{name} out of range 1..={max}; using {default}");
            default
        }
        None => default,
    }
}

macro_rules! knobs {
    ($($fn:ident, $env:literal, $default:expr, $max:expr, $help:literal;)*) => {
        $(
            #[doc = $help]
            #[doc = concat!("(`", $env, "`)")]
            pub fn $fn() -> usize {
                static V: OnceLock<usize> = OnceLock::new();
                *V.get_or_init(|| read($env, default_for($env, $default), $max))
            }
        )*

        /// Every numeric knob: name, default, largest accepted value, help.
        const NUMERIC: &[(&str, usize, usize, &str, fn() -> usize)] = &[$(($env, $default, $max, $help, $fn)),*];
    };
}

knobs! {
    node_batch, "ZIPHERD_NODE_BATCH", 50, 1000,
        "Blocks requested per JSON-RPC `getblock` batch.";
    node_inflight, "ZIPHERD_NODE_INFLIGHT", 8, 256,
        "JSON-RPC batch requests outstanding at once.";
    indexer_range, "ZIPHERD_INDEXER_RANGE", 1000, 100_000,
        "Blocks per `GetBlockRange` stream from the node's indexer listener.";
    scan_batch, "ZIPHERD_SCAN_BATCH", 5_000, 100_000,
        "Blocks per scan batch.";
    prefetch, "ZIPHERD_PREFETCH", 1, 16,
        "Scan batches fetched ahead of the one being scanned.";
    compact_range, "ZIPHERD_COMPACT_RANGE", 1_000, 100_000,
        "Blocks per `GetBlockRange` stream from a compact block source.";
    compact_inflight, "ZIPHERD_COMPACT_INFLIGHT", 8, 64,
        "`GetBlockRange` streams open at once to a compact block source.";
    decrypt_chunk, "ZIPHERD_DECRYPT_CHUNK", 64, 65_536,
        "Outputs per batched trial decryption call.";
    enhance_chunk, "ZIPHERD_ENHANCE_CHUNK", 256, 100_000,
        "Full transactions per history chunk (each applied under the store lock).";
    hist_fetch_batch, "ZIPHERD_HIST_FETCH_BATCH", 32, 1000,
        "Full transactions requested per JSON-RPC `getrawtransaction` batch while fetching history (1: one call each).";
    hist_fetch_inflight, "ZIPHERD_HIST_FETCH_INFLIGHT", 8, 256,
        "History fetch requests (batches) outstanding at once.";
    hist_pass_txs, "ZIPHERD_HIST_PASS_TXS", 1_000_000, 10_000_000,
        "Most full transactions one sync pass fetches for history; a larger backlog continues in the next passes, \
         which follow at once, so new blocks are scanned in between.";
    hist_pass_secs, "ZIPHERD_HIST_PASS_SECS", 8, 86_400,
        "Seconds after which a sync pass fetching history gives way to scan a new block, if the node has one \
         (checked from then on at the end of each chunk); the next pass follows at once.";
    hist_pass_max_secs, "ZIPHERD_HIST_PASS_MAX_SECS", 60, 86_400,
        "Seconds after which a sync pass fetching history gives way even without a new block (for the mempool, \
         sends and events); the next pass follows at once.";
}

/// Batched trial decryption over a whole scan batch before the per-block
/// scan; `ZIPHERD_PREFILTER=0` turns it off (for comparison).
pub fn prefilter() -> bool {
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var(PREFILTER).map_or(true, |v| v.trim() != "0"))
}

/// Opt-in (`ZIPHERD_DEFER_CHANGE=1`): try change (internal) keys only on
/// transactions that can hold change from this seed: ones that spend our
/// notes, have transparent inputs, or are coinbase. About 1.7x less trial
/// decryption on a first sync or restore. Off by default because a payment
/// someone sends straight to one of our change addresses (which wallets never
/// hand out) would then be missed until a rescan without it.
pub fn defer_change() -> bool {
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var(DEFER_CHANGE).is_ok_and(|v| v.trim() == "1"))
}

const PREFILTER: &str = "ZIPHERD_PREFILTER";
const DEFER_CHANGE: &str = "ZIPHERD_DEFER_CHANGE";

/// One environment-only tuning variable, for `zipherd config` and the docs.
pub struct EnvKnob {
    pub name: &'static str,
    pub default: String,
    /// Accepted values.
    pub range: String,
    pub help: &'static str,
    /// Whether the variable is set in this process's environment.
    pub set: bool,
    /// The value in effect (the default when unset or out of range).
    pub value: String,
}

/// Every `ZIPHERD_*` tuning variable with its default and the value in effect.
pub fn env_knobs() -> Vec<EnvKnob> {
    let set = |name: &str| std::env::var_os(name).is_some();
    let mut out: Vec<EnvKnob> = NUMERIC
        .iter()
        .map(|&(name, default, max, help, value)| EnvKnob {
            name,
            default: default.to_string(),
            range: format!("1 to {max}"),
            help,
            set: set(name),
            value: value().to_string(),
        })
        .collect();
    let flag = |b: bool| if b { "1" } else { "0" }.to_string();
    out.push(EnvKnob {
        name: PREFILTER,
        default: "1".into(),
        range: "0 or 1".into(),
        help: "Batched trial decryption over a whole scan batch before the per-block scan; 0 turns it off.",
        set: set(PREFILTER),
        value: flag(prefilter()),
    });
    out.push(EnvKnob {
        name: DEFER_CHANGE,
        default: "0".into(),
        range: "0 or 1".into(),
        help: "1 tries change keys only on transactions that can hold this seed's change: about 1.7x less \
               decryption on a restore, but a payment sent straight to a change address is missed until a rescan.",
        set: set(DEFER_CHANGE),
        value: flag(defer_change()),
    });
    out
}

/// Ready-note pool (`note_pool_target`, `note_pool_min_zat`): change is split
/// so the wallet keeps up to `target` spendable shielded notes of at least
/// `min_zat` each, letting back-to-back withdrawals each spend their own note
/// instead of waiting for the previous one's change. `target` 1 (the default)
/// keeps a single change output, as before.
static NOTE_POOL: OnceLock<(usize, u64)> = OnceLock::new();

/// Set once at startup from the config.
pub fn set_note_pool(target: usize, min_zat: u64) {
    let _ = NOTE_POOL.set((target.max(1), min_zat));
}

pub fn note_pool() -> (usize, u64) {
    *NOTE_POOL.get_or_init(|| (1, DEFAULT_NOTE_POOL_MIN_ZAT))
}

/// The library's own default minimum for a split note (0.005 ZEC).
pub const DEFAULT_NOTE_POOL_MIN_ZAT: u64 = 500_000;
