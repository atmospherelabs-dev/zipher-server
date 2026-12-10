//! Sync tuning knobs, read once from the environment.
//!
//! The defaults suit a local node; operators (and benchmarks) can override
//! them without a rebuild. Values outside `1..=max` fall back to the default.

use std::sync::OnceLock;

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

macro_rules! knob {
    ($(#[$m:meta])* $fn:ident, $env:literal, $default:expr, $max:expr) => {
        $(#[$m])*
        pub fn $fn() -> usize {
            static V: OnceLock<usize> = OnceLock::new();
            *V.get_or_init(|| read($env, $default, $max))
        }
    };
}

knob!(
    /// Blocks requested per JSON-RPC batch (`ZIPHERD_NODE_BATCH`).
    node_batch, "ZIPHERD_NODE_BATCH", 50, 1000
);
knob!(
    /// JSON-RPC batch requests outstanding at once (`ZIPHERD_NODE_INFLIGHT`).
    node_inflight, "ZIPHERD_NODE_INFLIGHT", 8, 256
);
knob!(
    /// Blocks per `GetBlockRange` stream from the node's indexer listener
    /// (`ZIPHERD_INDEXER_RANGE`).
    indexer_range, "ZIPHERD_INDEXER_RANGE", 1000, 100_000
);
knob!(
    /// Blocks per scan batch (`ZIPHERD_SCAN_BATCH`).
    scan_batch, "ZIPHERD_SCAN_BATCH", 5_000, 100_000
);
knob!(
    /// Scan batches fetched ahead of the one being scanned (`ZIPHERD_PREFETCH`).
    prefetch, "ZIPHERD_PREFETCH", 1, 16
);
knob!(
    /// Blocks per `GetBlockRange` stream from a compact block source
    /// (`ZIPHERD_COMPACT_RANGE`).
    compact_range, "ZIPHERD_COMPACT_RANGE", 1_000, 100_000
);
knob!(
    /// `GetBlockRange` streams open at once (`ZIPHERD_COMPACT_INFLIGHT`).
    compact_inflight, "ZIPHERD_COMPACT_INFLIGHT", 8, 64
);
knob!(
    /// Outputs per batched trial decryption call (`ZIPHERD_DECRYPT_CHUNK`).
    decrypt_chunk, "ZIPHERD_DECRYPT_CHUNK", 64, 65_536
);

/// Batched trial decryption over a whole scan batch before the per-block
/// scan; `ZIPHERD_PREFILTER=0` turns it off (for comparison).
pub fn prefilter() -> bool {
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var("ZIPHERD_PREFILTER").map_or(true, |v| v.trim() != "0"))
}

/// Opt-in (`ZIPHERD_DEFER_CHANGE=1`): try change (internal) keys only on
/// transactions that can hold change from this seed: ones that spend our
/// notes, have transparent inputs, or are coinbase. About 1.7x less trial
/// decryption on a first sync or restore. Off by default because a payment
/// someone sends straight to one of our change addresses (which wallets never
/// hand out) would then be missed until a rescan without it.
pub fn defer_change() -> bool {
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| std::env::var("ZIPHERD_DEFER_CHANGE").is_ok_and(|v| v.trim() == "1"))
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
