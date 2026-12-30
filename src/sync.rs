//! Background chain sync.
//!
//! Uses the Zakura SDK's reference sync driver (`zcash_client_backend::sync::run`)
//! with an in-memory compact block cache: blocks are only needed until scanned,
//! and everything the wallet keeps is in the SQLite store.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use async_trait::async_trait;
use tokio::sync::{RwLock, watch};
use zcash_client_backend::data_api::chain::{BlockCache, BlockSource, error::Error as ChainError};
use zcash_client_backend::data_api::scanning::ScanRange;
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_protocol::consensus::BlockHeight;

use crate::config::Config;
use crate::send::BroadcastOutcome;
use crate::store::{self, Store};
use crate::{node, wallet};

#[derive(Debug, thiserror::Error)]
#[error("block cache: {0}")]
pub struct CacheError(String);

#[derive(Default)]
pub struct MemoryBlockCache {
    blocks: Mutex<BTreeMap<u32, CompactBlock>>,
}

impl MemoryBlockCache {
    pub fn from_blocks(blocks: Vec<CompactBlock>) -> Self {
        Self { blocks: Mutex::new(blocks.into_iter().map(|b| (b.height as u32, b)).collect()) }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<u32, CompactBlock>>, CacheError> {
        self.blocks.lock().map_err(|_| CacheError("poisoned".into()))
    }
}

fn height_of(block: &CompactBlock) -> Result<u32, CacheError> {
    u32::try_from(block.height).map_err(|_| CacheError(format!("block height {} out of range", block.height)))
}

impl BlockSource for MemoryBlockCache {
    type Error = CacheError;

    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> Result<(), ChainError<WalletErrT, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), ChainError<WalletErrT, Self::Error>>,
    {
        let start = from_height.map(u32::from).unwrap_or(0);
        // The callback never touches this cache, so holding the lock is safe.
        let guard = self.lock().map_err(ChainError::BlockSource)?;
        for (_, block) in guard.range(start..).take(limit.unwrap_or(usize::MAX)) {
            with_block(block)?;
        }
        Ok(())
    }
}

#[async_trait]
impl BlockCache for MemoryBlockCache {
    fn get_tip_height(&self, range: Option<&ScanRange>) -> Result<Option<BlockHeight>, Self::Error> {
        let guard = self.lock()?;
        let tip = match range {
            Some(r) => {
                let (start, end) = (u32::from(r.block_range().start), u32::from(r.block_range().end));
                guard.range(start..end).next_back().map(|(h, _)| *h)
            }
            None => guard.keys().next_back().copied(),
        };
        Ok(tip.map(BlockHeight::from_u32))
    }

    async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, Self::Error> {
        let (start, end) = (u32::from(range.block_range().start), u32::from(range.block_range().end));
        let guard = self.lock()?;
        // Short reads are allowed, but the result must be contiguous from `start`.
        Ok((start..)
            .zip(guard.range(start..end))
            .take_while(|(expected, (h, _))| *expected == **h)
            .map(|(_, (_, b))| b.clone())
            .collect())
    }

    async fn insert(&self, compact_blocks: Vec<CompactBlock>) -> Result<(), Self::Error> {
        let mut guard = self.lock()?;
        for b in compact_blocks {
            guard.insert(height_of(&b)?, b);
        }
        Ok(())
    }

    async fn delete(&self, range: ScanRange) -> Result<(), Self::Error> {
        let (start, end) = (u32::from(range.block_range().start), u32::from(range.block_range().end));
        self.lock()?.retain(|h, _| !(start..end).contains(h));
        Ok(())
    }
}

/// What RPC callers can see about sync.
#[derive(Debug, Clone, Default)]
pub struct SyncStatus {
    pub node_tip: Option<BlockHeight>,
    pub last_success: Option<Instant>,
    pub last_error: Option<String>,
    /// Scanning reached the tip but full transactions found by the scan are
    /// still being fetched: balances may still change (e.g. a transparent
    /// spend not yet known).
    pub fetching_transactions: bool,
    /// The wallet's scanned height after the last successful pass (what the
    /// health endpoints read, so probes never wait on the store).
    pub scanned: Option<u32>,
    /// Full transactions the node store still has to fetch for history
    /// (a backlog larger than one pass's budget, see [`HistoryProgress`]).
    pub hist_remaining: usize,
    /// Passes in a row in which that backlog did not shrink (a failed pass
    /// counts); zero while history makes progress.
    pub hist_stalled_passes: u32,
    /// When the wallet last fell behind the node's tip or started fetching a
    /// history backlog (`getwalletinfo.scanning.duration`); `None` while it
    /// is caught up.
    pub scan_started: Option<Instant>,
    /// What each wallet still holds in Sapling, in zatoshis (checked every
    /// [`SAPLING_CHECK_EVERY`]). By wallet name: the wallets of one node
    /// store share this status.
    pub sapling_zat: std::collections::BTreeMap<String, u64>,
}

impl SyncStatus {
    fn sapling_of(&self, wallet: &str) -> u64 {
        self.sapling_zat.get(wallet).copied().unwrap_or(0)
    }

    /// `getblockchaininfo.warnings` and `getinfo.errors`: a failing sync, an
    /// upgrade zipherd does not know, funds left in Sapling. Empty when there
    /// is nothing to act on.
    pub fn warnings(&self, wallet: &str, rules: &crate::net::NodeRules) -> String {
        let sync = self.last_error.as_ref().map(|e| format!("sync: {e}"));
        let tip = self.node_tip.map(u32::from);
        let sapling = crate::net::sapling_warning(self.sapling_of(wallet), rules.sapling_freeze, tip);
        [sync, rules.warning(), sapling].into_iter().flatten().collect::<Vec<_>>().join("; ")
    }

    /// Record the node's tip and whether the wallet is now catching up.
    pub fn set_tip(&mut self, tip: BlockHeight) {
        self.node_tip = Some(tip);
        self.track_scan();
    }

    /// Start or clear [`Self::scan_started`] from the heights and history
    /// state recorded so far.
    pub fn track_scan(&mut self) {
        let behind = match (self.scanned, self.node_tip) {
            (Some(s), Some(t)) => s < u32::from(t),
            (None, Some(_)) => true,
            _ => false,
        };
        if behind || self.fetching_transactions {
            self.scan_started.get_or_insert_with(Instant::now);
        } else {
            self.scan_started = None;
        }
    }

    /// Whole seconds since the current catch-up started (0 when not known).
    pub fn scan_duration(&self) -> u64 {
        self.scan_started.map_or(0, |t| t.elapsed().as_secs())
    }
}

/// What a sync pass left to do.
#[derive(Debug, Default, Clone, Copy)]
struct PassOutcome {
    /// Full transactions left for the next passes (node store).
    hist_remaining: usize,
    /// The pass moved the height history is complete to (its progress;
    /// storing transactions alone is not, they may all be retries).
    hist_advanced: bool,
}

/// How often delivered events past `events_retention_days` are deleted.
const PRUNE_EVERY: Duration = Duration::from_secs(3600);

/// How often events are recorded and delivered while a history backlog keeps
/// the sync's passes back to back (otherwise after every pass).
const EVENTS_DURING_BACKLOG: Duration = Duration::from_secs(60);

/// Whether to record and deliver events after this pass: always, except
/// while the next pass follows at once (`hurry`) and they were handled less
/// than [`EVENTS_DURING_BACKLOG`] ago.
fn events_due(hurry: bool, last: Option<Instant>) -> bool {
    !(hurry && last.is_some_and(|t| t.elapsed() < EVENTS_DURING_BACKLOG))
}

/// Passes in a row without history progress, while a backlog remains, before
/// zipherd warns (and every this many passes after that).
const HIST_STALL_WARN: u32 = 5;

/// A node store's history backfill across passes. A large backlog (a first
/// sync of a busy wallet) is fetched a budget per pass, so every pass scans
/// new blocks first and balances stay current; the next pass follows at once
/// while the backlog shrinks. Meanwhile `fetching_transactions` is set (and
/// `getwalletinfo` reports `scanning`), and a backlog that stops shrinking is
/// reported.
#[derive(Debug, Default)]
struct HistoryProgress {
    stalled: u32,
}

impl HistoryProgress {
    /// Record a pass (`None`: it failed). Returns whether the next pass should
    /// follow at once (a backlog remains and this pass reduced it).
    fn record(&mut self, status: &mut SyncStatus, pass: Option<PassOutcome>) -> bool {
        let hurry = match pass {
            Some(p) => {
                status.hist_remaining = p.hist_remaining;
                status.fetching_transactions = p.hist_remaining > 0;
                if p.hist_remaining == 0 || p.hist_advanced {
                    self.stalled = 0;
                } else {
                    self.stalled += 1;
                }
                p.hist_remaining > 0 && p.hist_advanced
            }
            None => {
                if status.hist_remaining > 0 {
                    self.stalled += 1;
                }
                false
            }
        };
        status.hist_stalled_passes = self.stalled;
        if self.stalled > 0 && self.stalled.is_multiple_of(HIST_STALL_WARN) {
            tracing::warn!(
                "history fetching has made no progress for {} passes ({} transactions left): balances and \
                 listtransactions may be incomplete; check that the node answers getrawtransaction and \
                 getaddresstxids{}",
                self.stalled,
                status.hist_remaining,
                status.last_error.as_deref().map(|e| format!(" (last error: {e})")).unwrap_or_default()
            );
        }
        hurry
    }
}

pub type SharedStatus = Arc<RwLock<SyncStatus>>;

/// Blocks per scan batch (default 5k keeps memory modest through dense
/// stretches; see [`crate::tune::scan_batch`]).
fn batch_size() -> u32 {
    crate::tune::scan_batch() as u32
}

/// How often a synced wallet looks for funds left in Sapling. Nothing can be
/// added there (closed since NU8), so this only needs to notice them leaving.
const SAPLING_CHECK_EVERY: Duration = Duration::from_secs(600);

/// Finds funds left in Sapling and logs them, at the first synced pass, when
/// the message changes and then once a day.
#[derive(Default)]
pub(crate) struct SaplingWatch {
    checked: Option<Instant>,
    logged: Option<(String, Instant)>,
}

impl SaplingWatch {
    pub(crate) async fn check(&mut self, config: &Config, backend: &crate::wstore::Backend, status: &SharedStatus) {
        let name = config.notify.wallet.as_deref().unwrap_or(crate::wallet::DEFAULT_ACCOUNT);
        if self.checked.is_none_or(|t| t.elapsed() >= SAPLING_CHECK_EVERY) {
            let read = crate::wstore::with(config, backend, |w| w.balances(wallet::confirmations_policy(None)?)).await;
            // No balance yet (nothing scanned): look again after the next pass.
            let Ok(b) = read else { return };
            self.checked = Some(Instant::now());
            status.write().await.sapling_zat.insert(name.to_string(), b.unspendable_sapling.into_u64());
        }
        let (zat, tip) = {
            let s = status.read().await;
            (s.sapling_of(name), s.node_tip.map(u32::from))
        };
        let Some(w) = crate::net::sapling_warning(zat, crate::net::node_rules().sapling_freeze, tip) else {
            self.logged = None;
            return;
        };
        let due = self.logged.as_ref().is_none_or(|(last, at)| *last != w || at.elapsed() >= crate::net::REMIND_EVERY);
        if due {
            tracing::warn!("wallet {name}: {w}");
            self.logged = Some((w, Instant::now()));
        }
    }
}

/// Passes between two checks of the node's network while sync succeeds.
const NETWORK_RECHECK_PASSES: u32 = 30;

/// Checks that the node is on the wallet's network before the first pass,
/// again after any failed pass (a reconnect may reach another node) and every
/// [`NETWORK_RECHECK_PASSES`] passes. A node on another network stops sync for
/// good (until restart): every later pass fails with the same error. A node
/// that does not answer only fails that pass; the next one checks again.
#[derive(Debug, Default)]
pub(crate) struct NetworkGuard {
    /// Passes since the last successful check; `None` until one succeeds.
    since_check: Option<u32>,
    mismatch: Option<String>,
}

impl NetworkGuard {
    pub(crate) async fn check(&mut self, config: &Config) -> Result<()> {
        if let Some(m) = &self.mismatch {
            anyhow::bail!("sync stopped: {m}");
        }
        if let Some(n) = self.since_check.as_mut()
            && *n < NETWORK_RECHECK_PASSES
        {
            *n += 1;
            return Ok(());
        }
        let crate::chain::Backend::Node(client) = crate::chain::Backend::from_config(config)? else {
            return Ok(());
        };
        let node = client.node_chain().await?;
        self.verify(&config.chain.network(), &node)
    }

    fn verify(&mut self, network: &crate::net::Network, node: &crate::net::NodeChain) -> Result<()> {
        if let Err(e) = crate::net::check_node(network, node) {
            tracing::error!(
                "REFUSING TO SYNC: {e:#}. Sync stays stopped until zipherd is restarted against the right node."
            );
            self.mismatch = Some(format!("{e:#}"));
            return Err(e);
        }
        self.since_check = Some(0);
        Ok(())
    }

    /// A pass failed: check the node again before the next one.
    pub(crate) fn failed(&mut self) {
        self.since_check = None;
    }
}

/// Run sync passes until `shutdown` flips to true.
pub async fn run_forever(
    config: Config,
    status: SharedStatus,
    store: Arc<Mutex<Store>>,
    events: Arc<Mutex<crate::events::EventDb>>,
    backend: crate::wstore::Backend,
    send_lock: Arc<tokio::sync::Mutex<()>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let http = match crate::notify::http_client(config.proxy.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("webhook client unavailable: {e:#}");
            return;
        }
    };
    if let Some(net) = config.notify.suppressed_on {
        tracing::warn!(
            "webhook_url/walletnotify are set but off on {net}: add notify_networks = [\"{net}\"] to zipherd.toml \
             to deliver this network's events (they are still recorded; zipherd_listevents reads them)"
        );
    }
    // Create delivery cursors before the first scan, so events that scan
    // records are delivered rather than treated as pre-existing history.
    if let Ok(ev) = events.lock() {
        if config.notify.webhook_url.is_some()
            && let Err(e) = ev.cursor("webhook")
        {
            tracing::error!("webhook cursor: {e:#}");
        }
        if config.notify.walletnotify.is_some()
            && let Err(e) = ev.cursor("walletnotify")
        {
            tracing::error!("walletnotify cursor: {e:#}");
        }
    }
    let mut backoff = Duration::from_secs(config.sync_interval_secs);
    // Wallets sharing a node store follow its scanner: they wake when it
    // finishes a pass and only look for their own sends and events.
    let mut passes = backend.handle().map(|h| h.passes.subscribe());
    let follower = backend.handle().is_some_and(|h| !h.scanner);
    let mut guard = NetworkGuard::default();
    let mut history = HistoryProgress::default();
    let mut sapling = SaplingWatch::default();
    let mut events_at: Option<Instant> = None;
    let mut pruned_at: Option<Instant> = None;
    loop {
        let mut hurry = false;
        // A watch-only wallet waiting for `z_importviewingkey` has nothing to
        // scan, unless it scans a store other wallets' accounts share.
        let own = matches!(crate::wstore::with(&config, &backend, |w| w.has_account()).await, Ok(true));
        let scan = match backend.handle() {
            Some(h) if h.scanner => own || !h.store.lock().await.accounts.is_empty(),
            Some(_) => false,
            None => own,
        };
        if !own && !scan {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                _ = shutdown.changed() => {}
                _ = changed(&mut passes) => {}
            }
            if *shutdown.borrow() {
                return;
            }
            continue;
        }
        if scan {
            let result = match guard.check(&config).await {
                Ok(()) => pass(&config, &status, &backend).await,
                Err(e) => Err(e),
            };
            if result.is_err() {
                guard.failed();
            }
            match result {
                Ok(outcome) if backend.lean().is_some() => {
                    // The lean scan already fetched full transactions (up to its
                    // budget) and the mempool.
                    mark_synced(&status).await;
                    backoff = Duration::from_secs(config.sync_interval_secs);
                    hurry = history.record(&mut *status.write().await, Some(outcome));
                }
                Ok(_) => {
                    mark_synced(&status).await;
                    if let Ok(h) = crate::wstore::with(&config, &backend, |w| w.scanned_height()).await {
                        status.write().await.scanned = h;
                    }
                    backoff = Duration::from_secs(config.sync_interval_secs);
                    // Fetch full transactions (memos, raw bytes, transparent
                    // spends) for what sync found. A fetched transaction can lead
                    // to another (a transparent output it spends, then the spend
                    // of its change), so repeat until nothing new turns up; only
                    // then does the wallet's state match the scanned height.
                    status.write().await.fetching_transactions = true;
                    for round in 1..=8 {
                        match crate::enhance::pass(&config).await {
                            Ok(0) => break,
                            Ok(n) => tracing::debug!("enhanced {n} transactions (round {round})"),
                            Err(e) => {
                                tracing::warn!("transaction enhancement failed: {e:#}");
                                break;
                            }
                        }
                    }
                    status.write().await.fetching_transactions = false;
                }
                Err(e) => {
                    tracing::warn!("sync pass failed: {e:#}");
                    let mut st = status.write().await;
                    st.last_error = Some(format!("{e:#}"));
                    history.record(&mut st, None);
                    drop(st);
                    backoff = (backoff * 2).min(Duration::from_secs(300));
                }
            }
            status.write().await.track_scan();
            if let Some(h) = backend.handle() {
                h.passes.send_modify(|n| *n += 1);
            }
        }
        if !own {
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = shutdown.changed() => {}
            }
            if *shutdown.borrow() {
                return;
            }
            continue;
        }
        // Once the wallet has caught up: a shared store's followers have no
        // tip of their own, and wait for the store's first pass.
        if status.read().await.scan_started.is_none() {
            sapling.check(&config, &backend, &status).await;
        }
        // Settle and rebroadcast even when sync failed, so pending sends keep
        // being offered to the network.
        if let Err(e) = settle_sends(&config, &backend, &store, &send_lock, &shutdown).await {
            tracing::warn!("send settlement failed: {e:#}");
        }
        // While a history backlog is fetched pass after pass, events are
        // recorded and delivered at most every `EVENTS_DURING_BACKLOG`, so a
        // pass that gave way to a new block is followed by the scan at once.
        if events_due(hurry, events_at) {
            events_at = Some(Instant::now());
            let t = Instant::now();
            match crate::notify::scan(&config, &config.notify, &backend, &store, &events).await {
                Ok(0) => {}
                Ok(n) => tracing::info!("recorded {n} new events in {} ms", t.elapsed().as_millis()),
                Err(e) => tracing::warn!("event scan failed: {e:#}"),
            }
            if let Err(e) = crate::notify::deliver(&config.notify, &events, &http).await {
                tracing::warn!("event delivery failed: {e:#}");
            }
        }
        // `events_retention_days`: delivered events past it go, once an hour.
        if let Some(days) = config.events_retention_days
            && pruned_at.is_none_or(|t| t.elapsed() >= PRUNE_EVERY)
        {
            pruned_at = Some(Instant::now());
            match events.lock().map_err(|_| anyhow::anyhow!("event log poisoned")).and_then(|ev| ev.prune(days)) {
                Ok(0) => {}
                Ok(n) => tracing::info!("deleted {n} delivered events older than {days} days"),
                Err(e) => tracing::warn!("deleting old events failed: {e:#}"),
            }
        }
        let healthy = backoff == Duration::from_secs(config.sync_interval_secs);
        // A history backlog left by the pass: the next one follows at once.
        let wait = if hurry { Duration::ZERO } else { backoff };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown.changed() => {}
            _ = changed(&mut passes), if follower => {}
            _ = node_changed(&config, &backend), if healthy => {}
        }
        if *shutdown.borrow() {
            return;
        }
    }
}

/// How often the scanner looks at the node between passes.
const WATCH: Duration = Duration::from_secs(2);

/// Between passes, the scanner of a node store asks the node for its tip and
/// mempool every `WATCH` and returns as soon as either differs from what the
/// last pass saw, so a new block, a deposit or a spend of ours made elsewhere
/// is picked up in about two seconds rather than at the next interval. Two
/// cheap calls; the pass itself is unchanged. Never returns otherwise.
async fn node_changed(config: &Config, backend: &crate::wstore::Backend) {
    let (Some(h), Ok(crate::chain::Backend::Node(client))) =
        (backend.handle().filter(|h| h.scanner), crate::chain::Backend::from_config(config))
    else {
        return std::future::pending().await;
    };
    loop {
        tokio::time::sleep(WATCH).await;
        let (Ok(tip), Ok(ids)) = (client.tip().await, crate::lean_m::mempool_ids(&client).await) else { continue };
        let (scanned, ours, seen) = {
            let store = h.store.lock().await;
            let ours = store.blocks.iter().rev().find(|b| b.0 == tip).map(|b| b.1.clone());
            (store.scanned_height(), ours, store.mempool_current(&ids))
        };
        if scanned.is_some_and(|s| tip > s) {
            return;
        }
        // At or below our last block: the node may have replaced ours there.
        if let Some(hash) = ours
            && client.block_hash(tip).await.is_ok_and(|theirs| theirs != hash)
        {
            return;
        }
        if !seen {
            return;
        }
    }
}

/// If the node's block at our last scanned height is not ours (a reorg), or
/// the one at its tip when that is lower (a reorg onto a chain still shorter
/// than what we scanned; a node merely behind has our block there), find
/// where its chain and ours part among the blocks the store keeps (comparing
/// hashes, a binary search: a few `getblockhash` calls) and rewind there in
/// one step, so the next scan takes the node's blocks from the fork on. A fork
/// below the oldest block kept is an error saying so, every pass, instead of a
/// rewind: the wallet then needs a rescan from its birthday.
async fn replaced_tip(client: &crate::node_rpc::NodeClient, shared: &crate::lean::SharedStore, tip: u32) -> Result<()> {
    let mut kept: Vec<(u32, Vec<u8>)> = shared.lock().await.blocks.iter().map(|b| (b.0, b.1.clone())).collect();
    let Some((h, ours)) = kept.last().cloned() else { return Ok(()) };
    // Only blocks the node can have. None: it is below all we keep (still
    // syncing, say), and nothing can be compared yet.
    kept.retain(|b| b.0 <= tip);
    let Some((at, ours_at)) = kept.last() else { return Ok(()) };
    if *at == 0 || client.block_hash(*at).await? == *ours_at {
        return Ok(());
    }
    let fork = fork_point(client, &kept).await?;
    let mut store = shared.lock().await;
    // The store may have moved on while the node was asked.
    if store.tip_block().is_some_and(|(now, hash)| now == h && hash == ours) {
        if fork + 1 == h {
            tracing::warn!("the node replaced block {h}; rescanning from it");
        } else {
            tracing::warn!("the node replaced blocks {}..={h}; rewinding to {fork} and rescanning", fork + 1);
        }
        // Saved by the rewind itself.
        store.rewind(fork)?;
        store.rehold_sends(&client.network())?;
    }
    Ok(())
}

/// The highest of the `kept` blocks (ascending, consecutive heights) that the
/// node still has, given that the node replaced the last one. Hashes agree up
/// to the fork and differ above it, so a binary search finds it.
async fn fork_point(client: &crate::node_rpc::NodeClient, kept: &[(u32, Vec<u8>)]) -> Result<u32> {
    let oldest = &kept[0];
    if kept.len() < 2 || client.block_hash(oldest.0).await? != oldest.1 {
        bail!(
            "the node's chain does not contain block {} or any later block this wallet scanned: it forks deeper than \
             the last {} blocks kept for reorgs. Check that the node follows the right chain (an upgraded node on \
             the network's current consensus rules); if it does, stop zipherd and rebuild the wallet's store from its \
             birthday with `zipherd rescan` (it keeps keys, addresses, the send log and events)",
            oldest.0,
            kept.len()
        );
    }
    // kept[lo] is on the node's chain, kept[hi] is not.
    let (mut lo, mut hi) = (0, kept.len() - 1);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if client.block_hash(kept[mid].0).await? == kept[mid].1 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok(kept[lo].0)
}

/// The scanner of a shared store finished a pass (never, without one).
async fn changed(passes: &mut Option<watch::Receiver<u64>>) {
    if let Some(rx) = passes
        && rx.changed().await.is_ok()
    {
        return;
    }
    std::future::pending().await
}

/// Record a successful pass. The status guard is dropped on return: the sync
/// loop takes the same (non-reentrant) lock again right after, and RPCs read
/// it, so holding it across the rest of the loop would hang both.
/// The node store's scanned height, for `getwalletinfo` and the health
/// endpoints (`/readyz` compares it with the node's tip).
async fn record_scanned(status: &SharedStatus, store: &crate::lean::SharedStore) {
    let h = store.lock().await.scanned_height();
    let mut st = status.write().await;
    st.scanned = h;
    st.track_scan();
}

async fn mark_synced(status: &SharedStatus) {
    let mut s = status.write().await;
    if s.last_error.is_some() || s.last_success.is_none() {
        tracing::info!("synced to {}", s.node_tip.map(u32::from).unwrap_or(0));
    }
    s.last_success = Some(Instant::now());
    s.last_error = None;
}

async fn pass(config: &Config, status: &SharedStatus, backend: &crate::wstore::Backend) -> Result<PassOutcome> {
    match crate::chain::Backend::from_config(config)? {
        crate::chain::Backend::Node(client) if backend.lean().is_some() => {
            let shared = backend.lean().expect("checked");
            crate::net::follow_node_client(config.chain.network(), &client).await?;
            let tip = client.tip().await?;
            status.write().await.set_tip(BlockHeight::from_u32(tip));
            // Before scanning: an event scan or settlement during this pass
            // (or after it fails midway) sees the wallet as catching up.
            shared.lock().await.set_chain_tip(tip)?;
            replaced_tip(&client, shared, tip).await?;
            // Once per store: v7 coinbase flags an earlier build stored wrong.
            crate::lean_cb::recheck_logged(&client, config.chain.network(), shared).await;
            let from = {
                let s = shared.lock().await;
                match s.scanned_height() {
                    Some(h) => h + 1,
                    // A new store, or one `zipherd rescan` emptied.
                    None => s.start_height().unwrap_or(tip).max(1),
                }
            };
            let stats =
                crate::lean::scan_shared(&client, config.chain.network(), from, tip.max(from - 1), shared).await?;
            record_scanned(status, shared).await;
            if stats.blocks > 0 {
                tracing::debug!(
                    "lean: scanned {} blocks to {tip} (largest batch {} KiB; waiting for blocks {} ms, decrypting {} ms, \
                     saving {} ms, witness trees {} ms; utxos {} ms, history {} ms, mempool {} ms)",
                    stats.blocks,
                    stats.max_batch_bytes >> 10,
                    stats.fetch_wait_ms,
                    stats.scan_ms,
                    stats.store_ms,
                    stats.tree_ms,
                    stats.utxo_ms,
                    stats.hist_ms,
                    stats.mempool_ms
                );
            }
            if stats.hist_stored > 0 || stats.hist_remaining > 0 {
                tracing::info!(
                    "history: stored {} full transactions in {} ms, {} left",
                    stats.hist_stored,
                    stats.hist_steps.total_ms,
                    stats.hist_remaining
                );
                tracing::debug!("history pass: {}", stats.hist_steps);
            }
            Ok(PassOutcome { hist_remaining: stats.hist_remaining, hist_advanced: stats.hist_advanced })
        }
        crate::chain::Backend::Node(client) => {
            crate::net::follow_node_client(config.chain.network(), &client).await?;
            let stats =
                crate::node_sync::pass(&config.wallet_db_path(), config.chain.network(), &client, batch_size()).await?;
            status.write().await.set_tip(BlockHeight::from_u32(stats.tip));
            if stats.blocks_scanned > 0 {
                use std::sync::atomic::Ordering::Relaxed;
                let st = &crate::node_rpc::STAGE;
                tracing::debug!(
                    "scanned {} blocks to tip {} (waiting for blocks {} ms, scanning {} ms; task totals: download {} ms, parse {} ms)",
                    stats.blocks_scanned,
                    stats.tip,
                    stats.fetch_ms,
                    stats.scan_ms,
                    st.download_us.swap(0, Relaxed) / 1000,
                    st.parse_us.swap(0, Relaxed) / 1000,
                );
            }
            Ok(PassOutcome::default())
        }
        crate::chain::Backend::Lightwalletd(url, _) => {
            lwd_pass(config, status, &url).await.map(|()| PassOutcome::default())
        }
    }
}

async fn lwd_pass(config: &Config, status: &SharedStatus, url: &str) -> Result<()> {
    let mut client = node::connect(url, config.proxy.as_deref()).await?;
    let tip = node::tip_height(&mut client).await?;
    status.write().await.set_tip(tip);

    let network = config.chain.network();
    let mut db = wallet::open(&config.wallet_db_path(), network)?;
    let cache = MemoryBlockCache::default();
    zcash_client_backend::sync::run(&mut client, &network, &cache, &mut db, batch_size())
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

/// A send recorded as `prepared` was interrupted between signing and the
/// wallet commit. If the wallet has it, it must still be broadcast; if not,
/// nothing was committed or sent and its key is released.
async fn reconcile_prepared(
    config: &Config,
    backend: &crate::wstore::Backend,
    store: &Arc<Mutex<Store>>,
) -> Result<()> {
    let ids = store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?.prepared()?;
    if ids.is_empty() {
        return Ok(());
    }
    let store = Arc::clone(store);
    crate::wstore::with(config, backend, move |w| settle_interrupted(w, &store, &ids)).await
}

/// [`reconcile_prepared`] under the wallet's lock, for the sends `ids` an
/// earlier process left `prepared`. One the wallet committed is queued for
/// broadcast, and what it spends is held again first (a store written by an
/// older build could have recorded it without its holds, and a send picking
/// those inputs would conflict with it). One the wallet never committed was
/// never sent: it is abandoned (its key released for a retry, with no final
/// outcome reported).
pub(crate) fn settle_interrupted(
    w: &mut dyn crate::wstore::WalletOps,
    store: &Mutex<crate::store::Store>,
    ids: &[String],
) -> Result<()> {
    let poisoned = || anyhow::anyhow!("store poisoned");
    for id in ids {
        let txid = zcash_protocol::TxId::from_hex(id).ok_or_else(|| anyhow::anyhow!("bad txid {id}"))?;
        if w.has_tx(&txid)? {
            match w.hold_inputs(&txid) {
                Ok(n) => tracing::warn!(
                    "send {id} was committed before an interruption; {n} input(s) held, queueing its broadcast"
                ),
                Err(e) => tracing::error!(
                    "send {id} was committed before an interruption; holding its inputs failed ({e:#}), \
                     queueing its broadcast"
                ),
            }
            store.lock().map_err(|_| poisoned())?.mark_committed(id)?;
        } else {
            tracing::warn!("send {id} was signed but never committed or sent; abandoning it, its key may be retried");
            store.lock().map_err(|_| poisoned())?.abandon(id)?;
        }
    }
    Ok(())
}

/// Settle, before the wallet takes any call, what an earlier process left:
/// interrupted sends first, so a committed one holds its inputs as a send,
/// then what unsigned PCZTs hold.
pub(crate) async fn reconcile(config: &Config, backend: &crate::wstore::Backend, store: &Arc<Mutex<Store>>) {
    if let Err(e) = reconcile_prepared(config, backend, store).await {
        // A PCZT being sent may be one of them: what it holds is not judged.
        tracing::error!("reconciling prepared sends failed: {e:#}");
        return;
    }
    if let Err(e) = crate::pczt_rpc::reconcile_holds(backend, store).await {
        tracing::error!("reconciling PCZT holds failed: {e:#}");
    }
}

/// Take the send lock, unless the wallet is stopping first: `unloadwallet`
/// waits for this task to end, so it must never wait on the lock forever.
pub(crate) async fn lock_unless_stopping<'a>(
    lock: &'a tokio::sync::Mutex<()>,
    shutdown: &watch::Receiver<bool>,
) -> Option<tokio::sync::MutexGuard<'a, ()>> {
    let mut stop = shutdown.clone();
    if *stop.borrow() {
        return None;
    }
    tokio::select! {
        guard = lock.lock() => Some(guard),
        _ = stop.wait_for(|s| *s) => None,
    }
}

/// Observe every unsettled send against the chain the wallet has scanned and
/// fetched the history of (not the backend's claimed tip, which a hostile
/// backend could inflate to fake an expiry), then rebroadcast the ones that
/// are due.
pub(crate) async fn settle_sends(
    config: &Config,
    backend: &crate::wstore::Backend,
    store: &Arc<Mutex<Store>>,
    send_lock: &tokio::sync::Mutex<()>,
    shutdown: &watch::Receiver<bool>,
) -> Result<()> {
    let (scanned, history) =
        crate::wstore::with(config, backend, |w| Ok((w.scanned_height()?, w.history_height()?))).await?;
    let Some(tip) = scanned else { return Ok(()) };
    // Everything below is judged at the height the wallet's history is
    // complete to, not the scanned one: a send's height may come from the
    // history, which lags the scan, and a wallet catching up (rebuilt, moved,
    // rescanning) has not seen its older sends yet. Judged at the scanned
    // height, a paid send would look un-mined (its key reopened, then failed
    // "safe to retry" once past expiry): a double payment waiting to happen.
    let known = history.map_or(0, |h| h.min(tip));
    let paid = store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?.recently_paid(known)?;
    if !paid.is_empty() {
        let ids = paid.clone();
        let heights: Vec<Option<u32>> = crate::wstore::with(config, backend, move |w| {
            ids.iter()
                .map(|id| {
                    let txid = zcash_protocol::TxId::from_hex(id).ok_or_else(|| anyhow::anyhow!("bad txid {id}"))?;
                    w.tx_height(&txid)
                })
                .collect()
        })
        .await?;
        let mut s = store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?;
        for (id, h) in paid.iter().zip(heights) {
            match h {
                None => {
                    s.reorged_after_report(id)?;
                }
                // Still mined after a reorg, maybe in a block at another height.
                Some(h) => {
                    if s.paid_moved(id, h)? {
                        tracing::warn!("send {id} reported paid was reorged into block {h}; still paid");
                    }
                }
            }
        }
    }
    let pending = store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?.unsettled(known)?;
    if pending.is_empty() {
        return Ok(());
    }
    let ids: Vec<String> = pending.iter().map(|p| p.txid.clone()).collect();
    let heights: Vec<Option<u32>> = crate::wstore::with(config, backend, move |w| {
        ids.iter()
            .map(|id| {
                let txid = zcash_protocol::TxId::from_hex(id).ok_or_else(|| anyhow::anyhow!("bad txid {id}"))?;
                w.tx_height(&txid)
            })
            .collect()
    })
    .await?;

    let mut mempool: Option<std::collections::HashSet<crate::lean::Bytes32>> = None;
    for (p, mined) in pending.iter().zip(heights) {
        store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?.observe(&p.txid, mined, known)?;
        // An invalid send: revived if it can be mined again, an interrupted
        // release of its inputs redone. Under the send lock, so no replacement
        // is being built from its inputs meanwhile; the node's mempool is
        // fetched once per pass.
        if p.state == "invalid" && mined.is_none() && p.expiry_height > known {
            let Some(_guard) = lock_unless_stopping(send_lock, shutdown).await else { return Ok(()) };
            if mempool.is_none()
                && let Ok(crate::chain::Backend::Node(c)) = crate::chain::Backend::from_config(config)
            {
                mempool = crate::lean_m::mempool_ids(&c).await.ok();
            }
            if let Err(e) = crate::send_rpc::recheck_invalid(config, backend, store, &p.txid, mempool.as_ref()).await {
                tracing::warn!("could not check invalid send {} again: {e:#}", p.txid);
            }
            continue;
        }
        if mined.is_some() || !store::due_for_broadcast(p) {
            continue;
        }
        let outcome = crate::chain::Backend::from_config(config)?.broadcast(&p.raw).await;
        let rejected = {
            let s = store.lock().map_err(|_| anyhow::anyhow!("store poisoned"))?;
            match outcome {
                BroadcastOutcome::Accepted => s.record_broadcast(&p.txid, true, None, None).map(|_| None)?,
                BroadcastOutcome::Unreachable(e) => s.record_broadcast(&p.txid, false, None, Some(&e)).map(|_| None)?,
                BroadcastOutcome::Rejected(e) => {
                    tracing::warn!("rebroadcast of {} rejected: {e}", p.txid);
                    s.record_broadcast(&p.txid, false, Some(&e), None)?;
                    Some(e)
                }
            }
        };
        // Refused again for an unknown anchor: invalid once that repeats, the node
        // is not behind us and the anchor block is gone (send_rpc::invalidate_if_dead).
        if let Some(e) = rejected {
            let Some(_guard) = lock_unless_stopping(send_lock, shutdown).await else { return Ok(()) };
            if let Err(err) = crate::send_rpc::invalidate_if_dead(config, backend, store, &p.txid, &e).await {
                tracing::warn!("could not check whether {} is invalid: {err:#}", p.txid);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    // Regression (0577619 hung every wallet): after a successful pass the
    // loop takes the status lock again and RPCs read it; neither may wait.
    #[tokio::test]
    async fn status_is_free_after_a_successful_pass() {
        let status: super::SharedStatus = Default::default();
        super::mark_synced(&status).await;
        let free = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            status.write().await.fetching_transactions = true;
            status.read().await.last_success.is_some()
        })
        .await;
        assert_eq!(free.ok(), Some(true));
    }

    use super::*;
    use zcash_client_backend::data_api::scanning::ScanPriority;

    /// During a backlog, events wait for at most a minute so the next pass
    /// (and the scan of a new block) is not held up; otherwise every pass.
    #[test]
    fn events_wait_during_a_backlog_for_at_most_a_minute() {
        let now = Instant::now();
        assert!(events_due(false, Some(now)));
        assert!(events_due(true, None), "the first time");
        assert!(!events_due(true, Some(now)));
        let long_ago = now.checked_sub(EVENTS_DURING_BACKLOG + Duration::from_secs(1)).unwrap();
        assert!(events_due(true, Some(long_ago)));
    }

    /// A history backlog fetched over several passes: `fetching_transactions`
    /// (and `getwalletinfo`'s `scanning`) stays set with the count left until
    /// the backlog is empty; each pass that shrinks it has the next follow at
    /// once; passes that do not (or fail) are counted as stalled, and progress
    /// clears that.
    #[test]
    fn a_history_backlog_keeps_fetching_set_until_it_is_empty() {
        let mut st = SyncStatus::default();
        let mut h = HistoryProgress::default();
        let pass = |left, advanced| Some(PassOutcome { hist_remaining: left, hist_advanced: advanced });
        for left in [9_000, 4_000, 1] {
            assert!(h.record(&mut st, pass(left, true)), "the next pass follows at once");
            assert!(st.fetching_transactions);
            assert_eq!((st.hist_remaining, st.hist_stalled_passes), (left, 0));
        }
        assert!(!h.record(&mut st, pass(0, true)));
        assert!(!st.fetching_transactions);
        assert_eq!(st.hist_remaining, 0);
        // Nothing left: a quiet pass is not a stall.
        assert!(!h.record(&mut st, pass(0, false)));
        assert_eq!(st.hist_stalled_passes, 0);
        assert!(!h.record(&mut st, None), "a failed pass without a backlog");
        assert_eq!(st.hist_stalled_passes, 0);

        // A backlog that stops shrinking: counted, not hurried; failures count too.
        h.record(&mut st, pass(70, true));
        for n in 1..=HIST_STALL_WARN {
            let hurry = if n % 2 == 0 { h.record(&mut st, None) } else { h.record(&mut st, pass(70, false)) };
            assert!(!hurry);
            assert_eq!(st.hist_stalled_passes, n);
            assert!(st.fetching_transactions);
        }
        assert!(h.record(&mut st, pass(40, true)));
        assert_eq!(st.hist_stalled_passes, 0);
    }

    fn block(h: u64) -> CompactBlock {
        CompactBlock { height: h, ..Default::default() }
    }

    fn range(a: u32, b: u32) -> ScanRange {
        ScanRange::from_parts(BlockHeight::from_u32(a)..BlockHeight::from_u32(b), ScanPriority::Historic)
    }

    #[tokio::test]
    async fn cache_reads_contiguous_prefix_and_deletes() {
        let c = MemoryBlockCache::default();
        c.insert(vec![block(10), block(11), block(13)]).await.unwrap();
        let got: Vec<u64> = c.read(&range(10, 14)).await.unwrap().iter().map(|b| b.height).collect();
        assert_eq!(got, vec![10, 11]);
        assert_eq!(c.get_tip_height(None).unwrap(), Some(BlockHeight::from_u32(13)));
        assert_eq!(c.get_tip_height(Some(&range(10, 12))).unwrap(), Some(BlockHeight::from_u32(11)));
        c.delete(range(10, 12)).await.unwrap();
        assert_eq!(c.get_tip_height(Some(&range(0, 12))).unwrap(), None);
        c.truncate(BlockHeight::from_u32(12)).await.unwrap();
        assert_eq!(c.get_tip_height(None).unwrap(), None);
    }

    #[test]
    fn with_blocks_respects_start_and_limit() {
        let c = MemoryBlockCache::default();
        {
            let mut g = c.blocks.lock().unwrap();
            for h in 1..=5 {
                g.insert(h, block(h.into()));
            }
        }
        let mut seen = vec![];
        c.with_blocks::<_, ()>(Some(BlockHeight::from_u32(2)), Some(2), |b| {
            seen.push(b.height);
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![2, 3]);
    }
}

#[cfg(test)]
mod scanned_tests {
    use super::*;

    /// Regression (mainnet run 2026-12-07): the node store's sync never set
    /// `scanned`, so `/readyz` answered 503 "syncing" on a synced wallet.
    #[tokio::test]
    async fn the_node_store_pass_records_its_scanned_height() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = crate::lean::Store::open(&dir.path().join("lean.sqlite")).unwrap();
        store.blocks.push_back((3_652_383, vec![1; 32], [0, 0, 0]));
        let handle = crate::wstore::LeanHandle::own(store);
        let status = SharedStatus::default();
        assert_eq!(status.read().await.scanned, None);
        record_scanned(&status, &handle.store).await;
        assert_eq!(status.read().await.scanned, Some(3_652_383));
    }

    /// A fake node whose block at every height has hash `hash` (internal order).
    async fn node_with_hash(hash: [u8; 32]) -> crate::node_rpc::NodeClient {
        use axum::{Json, Router, routing::post};
        use serde_json::{Value, json};
        let mut display = hash;
        display.reverse();
        let display = hex::encode(display);
        let app = Router::new().route(
            "/",
            post(move |Json(v): Json<Value>| {
                let display = display.clone();
                async move { Json(json!({"jsonrpc":"2.0","id":v["id"],"result":display})) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        crate::node_rpc::NodeClient::new(&format!("http://{addr}/"), None, crate::net::Network::TestNetwork).unwrap()
    }

    /// A fake node whose block at height `h` has hash `chain(h)` (internal
    /// order), counting the `getblockhash` calls it answers.
    async fn node_with_chain(
        chain: fn(u32) -> [u8; 32],
    ) -> (crate::node_rpc::NodeClient, Arc<std::sync::atomic::AtomicUsize>) {
        use axum::{Json, Router, routing::post};
        use serde_json::{Value, json};
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let app = Router::new().route(
            "/",
            post(move |Json(v): Json<Value>| {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut h = chain(v["params"][0].as_u64().unwrap() as u32);
                    h.reverse();
                    Json(json!({"jsonrpc":"2.0","id":v["id"],"result":hex::encode(h)}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client =
            crate::node_rpc::NodeClient::new(&format!("http://{addr}/"), None, crate::net::Network::TestNetwork)
                .unwrap();
        (client, calls)
    }

    /// Our chain: block `h` has a hash starting with `h`; the node's other
    /// blocks are all 0xff.
    fn ours(h: u32) -> [u8; 32] {
        let mut b = [0; 32];
        b[..4].copy_from_slice(&h.to_le_bytes());
        b
    }

    /// A store holding our blocks `from..=to` (no notes, so a rewind is cheap).
    fn store_with(dir: &tempfile::TempDir, from: u32, to: u32) -> crate::wstore::LeanHandle {
        let mut store = crate::lean::Store::open(&dir.path().join("lean.sqlite")).unwrap();
        for h in from..=to {
            store.blocks.push_back((h, ours(h).to_vec(), [0, 0, 0]));
        }
        crate::wstore::LeanHandle::own(store)
    }

    /// A reorg that keeps the height: the node's block at our tip differs from
    /// ours, so the store steps back one block and the next scan takes the
    /// node's block. A matching tip is left alone.
    #[tokio::test]
    async fn a_tip_block_replaced_at_the_same_height_is_rescanned() {
        let dir = tempfile::tempdir().unwrap();
        let handle = store_with(&dir, 99, 100);

        replaced_tip(&node_with_hash(ours(100)).await, &handle.store, 100).await.unwrap();
        assert_eq!(handle.store.lock().await.tip_block(), Some((100, ours(100).to_vec())), "same block: unchanged");
        replaced_tip(&node_with_hash(ours(99)).await, &handle.store, 99).await.unwrap();
        assert_eq!(handle.store.lock().await.scanned_height(), Some(100), "node behind us: wait for it");
        let (node, _) = node_with_chain(|h| if h < 100 { ours(h) } else { [0xff; 32] }).await;
        replaced_tip(&node, &handle.store, 100).await.unwrap();
        assert_eq!(handle.store.lock().await.tip_block(), Some((99, ours(99).to_vec())), "replaced: one block back");
    }

    /// Regression (testnet NU8 split, 2026-12-11): a wallet that followed a
    /// minority fork for 745 blocks stepped back one block per pass. The fork
    /// point among the kept blocks is now found in one pass with a handful of
    /// `getblockhash` calls, whatever its depth.
    #[tokio::test]
    async fn a_deeper_reorg_rewinds_to_the_fork_point_in_one_pass() {
        for fork in [1000, 1001, 1037, 1050, 1098, 1099] {
            let dir = tempfile::tempdir().unwrap();
            let handle = store_with(&dir, 1000, 1100);
            // The node's chain: ours up to `fork`, then other blocks.
            let chain: fn(u32) -> [u8; 32] = match fork {
                1000 => |h| if h <= 1000 { ours(h) } else { [0xff; 32] },
                1001 => |h| if h <= 1001 { ours(h) } else { [0xff; 32] },
                1037 => |h| if h <= 1037 { ours(h) } else { [0xff; 32] },
                1050 => |h| if h <= 1050 { ours(h) } else { [0xff; 32] },
                1098 => |h| if h <= 1098 { ours(h) } else { [0xff; 32] },
                _ => |h| if h <= 1099 { ours(h) } else { [0xff; 32] },
            };
            let (node, calls) = node_with_chain(chain).await;
            replaced_tip(&node, &handle.store, 1200).await.unwrap();
            assert_eq!(handle.store.lock().await.scanned_height(), Some(fork), "fork at {fork}");
            let n = calls.load(std::sync::atomic::Ordering::SeqCst);
            assert!(n <= 10, "fork at {fork}: {n} getblockhash calls");
        }
    }

    /// Regression (0.6.2 review): a node that moved to a fork still shorter
    /// than what the wallet scanned was taken for one merely behind, so
    /// balances kept the abandoned fork's notes until the new chain caught
    /// up. The block at the node's tip tells the two apart.
    #[tokio::test]
    async fn a_shorter_fork_rewinds_without_waiting_for_it_to_catch_up() {
        let dir = tempfile::tempdir().unwrap();
        let handle = store_with(&dir, 1000, 1100);
        let (node, calls) = node_with_chain(|h| if h <= 1037 { ours(h) } else { [0xff; 32] }).await;
        // Behind on our own chain: wait for it, however far behind.
        for tip in [1037, 1000, 900] {
            replaced_tip(&node, &handle.store, tip).await.unwrap();
            assert_eq!(handle.store.lock().await.scanned_height(), Some(1100), "node at {tip}");
        }
        calls.store(0, std::sync::atomic::Ordering::SeqCst);
        replaced_tip(&node, &handle.store, 1090).await.unwrap();
        assert_eq!(handle.store.lock().await.scanned_height(), Some(1037), "back to the fork point");
        assert!(calls.load(std::sync::atomic::Ordering::SeqCst) <= 10);
        // A shorter fork from below the kept blocks is reported like a longer one.
        let dir = tempfile::tempdir().unwrap();
        let handle = store_with(&dir, 1000, 1100);
        let (node, _) = node_with_chain(|_| [0xff; 32]).await;
        let e = format!("{:#}", replaced_tip(&node, &handle.store, 1050).await.unwrap_err());
        assert!(e.contains("does not contain block 1000"), "{e}");
        assert_eq!(handle.store.lock().await.scanned_height(), Some(1100));
    }

    /// A fork below every block kept cannot be rewound: the pass fails with a
    /// message naming the cause and the recovery, and the store is unchanged
    /// (no crawl back one block per pass).
    #[tokio::test]
    async fn a_fork_below_the_kept_blocks_is_reported_not_crawled() {
        let dir = tempfile::tempdir().unwrap();
        let handle = store_with(&dir, 1000, 1100);
        let (node, _) = node_with_chain(|h| if h < 1000 { ours(h) } else { [0xff; 32] }).await;
        for _ in 0..3 {
            let e = format!("{:#}", replaced_tip(&node, &handle.store, 1200).await.unwrap_err());
            assert!(e.contains("does not contain block 1000") && e.contains("`zipherd rescan`"), "{e}");
            assert_eq!(handle.store.lock().await.scanned_height(), Some(1100));
        }
    }

    /// A fake node answering `getblockchaininfo` and `getblockhash` with what
    /// `state` holds (chain name, genesis hash); upgrades all at height 1.
    async fn switchable_node(state: Arc<std::sync::Mutex<(String, String)>>) -> String {
        use axum::{Json, Router, routing::post};
        use serde_json::{Value, json};
        let upgrades: serde_json::Map<String, Value> = crate::net::UPGRADES
            .iter()
            .map(|(nu, _)| (format!("{:08x}", u32::from(nu.branch_id())), json!({"activationheight": 1})))
            .collect();
        let app = Router::new().route(
            "/",
            post(move |Json(v): Json<Value>| {
                let (chain, genesis) = state.lock().unwrap().clone();
                let upgrades = upgrades.clone();
                async move {
                    let result = match v["method"].as_str() {
                        Some("getblockchaininfo") => json!({"chain": chain, "blocks": 5, "upgrades": upgrades}),
                        _ => json!(genesis),
                    };
                    Json(json!({"jsonrpc":"2.0","id":v["id"],"result":result}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/")
    }

    fn regtest_config(node: &str) -> Config {
        let file = crate::config::FileConfig { node_rpc: Some(node.into()), ..Default::default() };
        Config::load_from(std::path::Path::new("/d"), file, Some(crate::config::Chain::regtest_default()), None)
            .unwrap()
    }

    /// An unreachable node at startup is a warning for `run` (it starts and
    /// sync checks later) and an error elsewhere; a node on another network
    /// is refused either way.
    #[tokio::test]
    async fn startup_check_tolerates_an_unreachable_node_but_never_a_mismatch() {
        use crate::net::{MAIN_GENESIS, REGTEST_GENESIS};
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}/", l.local_addr().unwrap())
        };
        let down = regtest_config(&closed);
        crate::chain::Backend::check_network(&down, true).await.unwrap();
        assert!(crate::chain::Backend::check_network(&down, false).await.is_err());
        let state = Arc::new(std::sync::Mutex::new(("main".to_string(), MAIN_GENESIS.to_string())));
        let config = regtest_config(&switchable_node(state.clone()).await);
        for lenient in [true, false] {
            let e = crate::chain::Backend::check_network(&config, lenient).await.unwrap_err().to_string();
            assert!(e.contains("this wallet is for \"regtest\""), "{e}");
        }
        *state.lock().unwrap() = ("test".into(), REGTEST_GENESIS.into());
        crate::chain::Backend::check_network(&config, false).await.unwrap();
    }

    /// Sync checks the node before its first pass, after a failed pass and
    /// every `NETWORK_RECHECK_PASSES` passes; a mismatch stops it for good.
    #[tokio::test]
    async fn sync_checks_the_network_first_periodically_and_fails_closed() {
        use crate::net::{MAIN_GENESIS, REGTEST_GENESIS};
        // Unreachable: that pass fails, nothing is latched.
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}/", l.local_addr().unwrap())
        };
        let mut g = NetworkGuard::default();
        assert!(g.check(&regtest_config(&closed)).await.is_err());
        assert!(g.mismatch.is_none() && g.since_check.is_none());

        let state = Arc::new(std::sync::Mutex::new(("test".to_string(), REGTEST_GENESIS.to_string())));
        let config = regtest_config(&switchable_node(state.clone()).await);
        g.check(&config).await.unwrap();
        // The node switches networks: unnoticed until the next periodic check...
        *state.lock().unwrap() = ("main".into(), MAIN_GENESIS.into());
        for _ in 0..NETWORK_RECHECK_PASSES {
            g.check(&config).await.unwrap();
        }
        // ...which refuses, and keeps refusing even once the node is right again.
        let e = g.check(&config).await.unwrap_err().to_string();
        assert!(e.contains("this wallet is for \"regtest\""), "{e}");
        *state.lock().unwrap() = ("test".into(), REGTEST_GENESIS.into());
        assert!(g.check(&config).await.unwrap_err().to_string().starts_with("sync stopped"));

        // A failed pass makes the next pass check again.
        let mut g = NetworkGuard::default();
        g.check(&config).await.unwrap();
        *state.lock().unwrap() = ("main".into(), MAIN_GENESIS.into());
        g.failed();
        assert!(g.check(&config).await.is_err());
    }
}
