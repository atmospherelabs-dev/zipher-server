//! Mining-pool and solo-miner automation: resuming payout batches, opt-in
//! note consolidation and the opt-in coinbase sweep.
//!
//! A background task per wallet, started after the wallet's first sync pass
//! (so sends interrupted by a crash are reconciled first), wakes every sync
//! interval and, in this order:
//! 1. resumes payout batches with transactions still to build (wallet
//!    unlocked; failed attempts back off 15 s doubling to 10 min);
//! 2. with no batch unfinished, sweeps mature coinbase (`sweep_to`);
//! 3. with no batch unfinished and the wallet idle, consolidates small notes
//!    (`consolidate_min_notes`).
//!
//! Sweeps and consolidation are off unless configured, run for the default
//! wallet only, and need the node store. Consolidation merges into an
//! internal (change) address: the merged note is never a receive. They spend only notes that are
//! spendable now and held by nothing: a note spent by an unmined send of
//! ours or held by an unsent PCZT is never picked, and neither are the notes
//! the ready-note pool keeps.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use tokio::sync::watch;

use crate::lean_db::LeanNoteRef;
use crate::payout::{MARGINAL_FEE, PayoutDb};
use crate::rpc::{AppState, RpcError};
use crate::send_rpc::{Ctx, Work};

/// Opt-in automation from `zipherd.toml`. Everything is off by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MiningConfig {
    pub consolidate: Option<Consolidate>,
    pub sweep: Option<Sweep>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consolidate {
    /// Consolidate when more than this many notes are spendable.
    pub min_notes: usize,
    /// Largest fee one consolidation transaction may pay.
    pub max_fee_zat: u64,
    /// Seconds without a send before consolidating.
    pub idle_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sweep {
    /// Where mature coinbase goes (validated for this network).
    pub to: String,
    /// Sweep once mature coinbase reaches this many zatoshis.
    pub min_zat: u64,
}

pub const DEFAULT_CONSOLIDATE_MAX_FEE_ZAT: u64 = 100_000;
pub const DEFAULT_CONSOLIDATE_IDLE_SECS: u64 = 600;
pub const DEFAULT_SWEEP_MIN_ZAT: u64 = 100_000_000;

/// The raw `zipherd.toml` keys.
#[derive(Debug, Clone, Default)]
pub struct MiningKeys {
    pub consolidate_min_notes: Option<u32>,
    pub consolidate_max_fee_zat: Option<u64>,
    pub consolidate_idle_secs: Option<u64>,
    pub sweep_to: Option<String>,
    pub sweep_min_zat: Option<u64>,
}

impl MiningConfig {
    /// Validate the keys for `network`. Anything that would make an automatic
    /// spend go wrong refuses to start.
    pub fn from_keys(k: MiningKeys, network: crate::net::Network, node_store: bool) -> Result<Self> {
        // The fee and idle settings, and the sweep minimum, may be set (or
        // written out with their defaults) while their feature is off; they
        // are checked either way.
        let max_fee_zat = k.consolidate_max_fee_zat.unwrap_or(DEFAULT_CONSOLIDATE_MAX_FEE_ZAT);
        // Two inputs and one output need 15,000 zatoshis (three ZIP 317 actions).
        if !(3 * MARGINAL_FEE..=100_000_000).contains(&max_fee_zat) {
            bail!("consolidate_max_fee_zat {max_fee_zat} is out of range (15,000 to 100,000,000)");
        }
        let idle_secs = k.consolidate_idle_secs.unwrap_or(DEFAULT_CONSOLIDATE_IDLE_SECS);
        let consolidate = match k.consolidate_min_notes {
            None => None,
            Some(n) => {
                if !(2..=1_000).contains(&n) {
                    bail!("consolidate_min_notes {n} is out of range (2 to 1,000)");
                }
                Some(Consolidate { min_notes: n as usize, max_fee_zat, idle_secs })
            }
        };
        let min_zat = k.sweep_min_zat.unwrap_or(DEFAULT_SWEEP_MIN_ZAT);
        if !(100_000..=crate::amount::MAX_MONEY).contains(&min_zat) {
            bail!("sweep_min_zat {min_zat} is out of range (100,000 to 21,000,000 ZEC)");
        }
        let sweep = match k.sweep_to {
            None => None,
            Some(to) => {
                check_sweep_address(&to, network)?;
                Some(Sweep { to, min_zat })
            }
        };
        if (consolidate.is_some() || sweep.is_some()) && !node_store {
            bail!("consolidation and coinbase sweeps need the node store (node_rpc, wallet_store = \"node\")");
        }
        Ok(Self { consolidate, sweep })
    }
}

/// A sweep destination must be a valid address of this network that a
/// shielded send can pay: a Unified Address with an Orchard receiver, or a
/// transparent address.
pub fn check_sweep_address(to: &str, network: crate::net::Network) -> Result<()> {
    use zcash_keys::address::Address;
    match crate::wallet::decode_address(&network, to) {
        Some(Address::Unified(ua)) if ua.orchard().is_some() => Ok(()),
        Some(Address::Unified(_)) => bail!("sweep_to must have an Orchard receiver (or be a transparent address)"),
        Some(Address::Transparent(_)) => Ok(()),
        Some(Address::Tex(_)) => bail!("sweep_to cannot be a TEX address"),
        Some(Address::Sapling(_)) => bail!("sweep_to cannot be a Sapling address; use a Unified Address"),
        None => {
            use crate::net::Network;
            // Regtest shares testnet's transparent prefix, so a `tm` address
            // decodes on both; only Unified and Sapling encodings tell them apart.
            let others = [
                (Network::MainNetwork, "mainnet"),
                (Network::TestNetwork, "testnet"),
                (Network::Regtest(crate::net::all_at_1()), "regtest"),
            ];
            for (other, name) in others {
                if other.bitcoind_name() != network.bitcoind_name()
                    && crate::wallet::decode_address(&other, to).is_some()
                {
                    bail!("sweep_to {to} is a {name} address, but this wallet is on another network");
                }
            }
            bail!("sweep_to {to} is not a valid Zcash address")
        }
    }
}

/// Per-wallet runtime state.
#[derive(Default)]
pub struct Runtime {
    /// One payout batch runs at a time.
    pub payout_lock: tokio::sync::Mutex<()>,
    db: std::sync::Mutex<Option<PayoutDb>>,
    /// Logged once until the wallet is unlocked again.
    locked_noted: AtomicBool,
}

impl Runtime {
    /// Run `f` on the payout tables in `path` (opened on first use).
    pub fn with_db<T>(&self, path: &std::path::Path, f: impl FnOnce(&mut PayoutDb) -> Result<T>) -> Result<T> {
        let mut guard = self.db.lock().map_err(|_| anyhow!("payout state lock poisoned"))?;
        if guard.is_none() {
            *guard = Some(PayoutDb::open(path)?);
        }
        f(guard.as_mut().expect("opened above"))
    }
}

pub(crate) fn db<T>(state: &AppState, f: impl FnOnce(&mut PayoutDb) -> Result<T>) -> Result<T, RpcError> {
    state.mining.with_db(&state.config.store_path(), f).map_err(RpcError::from)
}

/// A note as the automation sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteView {
    pub id: LeanNoteRef,
    pub value_zat: u64,
    pub coinbase: bool,
    /// Unspent, mature and deep enough to spend now.
    pub spendable: bool,
    /// Spent by an unmined send of ours or held by an unsent PCZT.
    pub held: bool,
}

/// The notes a consolidation would merge: none unless more than `min_notes`
/// notes are spendable and unheld. The ready-note pool's notes (the
/// `pool_target` largest of at least `pool_min_zat`, when the pool is on)
/// are kept, and so is anything worth no more than its marginal fee. Smallest
/// first, at most `max_inputs`, and at least two.
pub fn pick_consolidation(
    notes: &[NoteView],
    min_notes: usize,
    pool: (usize, u64),
    max_inputs: usize,
) -> Vec<LeanNoteRef> {
    let mut free: Vec<&NoteView> = notes.iter().filter(|n| n.spendable && !n.held).collect();
    if free.len() <= min_notes {
        return vec![];
    }
    let (pool_target, pool_min) = pool;
    if pool_target > 1 {
        let mut big: Vec<&NoteView> = free.iter().copied().filter(|n| n.value_zat >= pool_min).collect();
        big.sort_by(|a, b| b.value_zat.cmp(&a.value_zat).then(a.id.cmp(&b.id)));
        let keep: Vec<LeanNoteRef> = big.iter().take(pool_target).map(|n| n.id).collect();
        free.retain(|n| !keep.contains(&n.id));
    }
    free.retain(|n| n.value_zat > MARGINAL_FEE);
    free.sort_by(|a, b| a.value_zat.cmp(&b.value_zat).then(a.id.cmp(&b.id)));
    free.truncate(max_inputs);
    if free.len() < 2 {
        return vec![];
    }
    free.into_iter().map(|n| n.id).collect()
}

/// The mature coinbase notes a sweep would send, largest first, at most
/// `max_inputs`: none until their total reaches `min_zat`.
pub fn pick_sweep(notes: &[NoteView], min_zat: u64, max_inputs: usize) -> Vec<LeanNoteRef> {
    let mut cb: Vec<&NoteView> = notes.iter().filter(|n| n.coinbase && n.spendable && !n.held).collect();
    let total: u64 = cb.iter().map(|n| n.value_zat).sum();
    if total < min_zat || cb.is_empty() {
        return vec![];
    }
    cb.sort_by(|a, b| b.value_zat.cmp(&a.value_zat).then(a.id.cmp(&b.id)));
    cb.truncate(max_inputs.max(1));
    cb.into_iter().map(|n| n.id).collect()
}

/// Inputs one transaction spending notes to a single output may have under
/// the size limit.
pub fn max_note_inputs(max_tx_bytes: usize) -> usize {
    let limit = crate::payout::plan_limit(max_tx_bytes);
    let fits = |n: usize| {
        let shape = crate::tx_size::Shape { orchard_actions: n + 1, ironwood_actions: 2, ..Default::default() };
        shape.bytes() <= limit
    };
    let mut n = 1;
    while fits(n + 1) {
        n += 1;
    }
    n
}

/// Transparent inputs one transaction shielding them into a single
/// shielded output may have under the size limit.
pub fn max_utxo_inputs(max_tx_bytes: usize) -> usize {
    let limit = crate::payout::plan_limit(max_tx_bytes);
    let fits = |n: usize| {
        let shape = crate::tx_size::Shape {
            transparent_inputs: n,
            orchard_actions: 2,
            ironwood_actions: 2,
            ..Default::default()
        };
        shape.bytes() <= limit
    };
    let mut n = 1;
    while fits(n + 1) {
        n += 1;
    }
    n
}

/// This wallet's notes, as the automation sees them, at the next block.
pub(crate) async fn note_views(state: &AppState) -> Result<Vec<NoteView>> {
    let h = state.backend.handle().ok_or_else(|| anyhow!("needs the node store"))?;
    let store = h.store.lock().await;
    let account = store.account_of(&h.owner).ok_or_else(|| anyhow!("this wallet has no account yet"))?;
    let tip = store.select_tip().ok_or_else(|| anyhow!("the wallet has not scanned yet"))?;
    let target = tip + 1;
    Ok(store
        .notes
        .iter()
        // Zero-value notes are never worth spending (each input adds to the fee).
        .filter(|n| {
            n.account == account && n.spent.is_none() && n.pool != crate::lean::Pool::Sapling && n.value_zat > 0
        })
        .map(|n| {
            let held = n.pending.is_some_and(|(_, exp)| exp == 0 || exp >= target);
            // ZIP 315 (the default policy): 3 confirmations for our own change, 10 otherwise.
            let needed = if n.scope == 1 { 3 } else { 10 };
            let deep = target.saturating_sub(n.height) >= needed;
            NoteView {
                id: LeanNoteRef { pool: n.pool as u8, position: n.position },
                value_zat: n.value_zat,
                coinbase: n.coinbase,
                spendable: deep && n.mature_at(target),
                held,
            }
        })
        .collect())
}

/// Start the background task for `state` (stops with `stop`).
pub fn spawn(state: Arc<AppState>, stop: watch::Receiver<bool>) {
    tokio::spawn(run(state, stop));
}

async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    // After the first sync pass: interrupted sends are reconciled before it.
    loop {
        if *stop.borrow() {
            return;
        }
        if state.status.read().await.last_success.is_some() {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            _ = stop.changed() => {}
        }
    }
    let every = Duration::from_secs(state.config.sync_interval_secs.max(2));
    loop {
        let Ok(guard) = state.enter() else { return };
        if let Err(e) = tick(&state).await {
            tracing::warn!("mining automation: {e:#}");
        }
        drop(guard);
        tokio::select! {
            _ = tokio::time::sleep(every) => {}
            _ = stop.changed() => {}
        }
        if *stop.borrow() {
            return;
        }
    }
}

async fn tick(state: &Arc<AppState>) -> Result<()> {
    let watch_only = state.config.is_watch_only();
    let unlocked = !watch_only && state.keystore.is_unlocked().await;
    let mut unfinished = db(state, |d| d.unfinished()).map_err(|e| anyhow!(e.message))?;
    // Batches with a sent transaction a reorg made invalid: rebuilt under its key.
    let to_replace =
        state.store.lock().map_err(|_| anyhow!("store poisoned"))?.keys_to_replace(crate::payout::KEY_PREFIX)?;
    for key in to_replace {
        if let Some(id) = db(state, |d| d.batch_of_key(&key)).map_err(|e| anyhow!(e.message))?
            && !unfinished.contains(&id)
        {
            unfinished.push(id);
        }
    }
    if !unfinished.is_empty() {
        if !unlocked {
            note_locked(state, "payout batches are waiting");
            return Ok(());
        }
        let now = now();
        for id in unfinished {
            let due = db(state, |d| d.batch(&id))
                .map_err(|e| anyhow!(e.message))?
                .is_some_and(|b| b.attempts == 0 || now - b.last_attempt_at >= crate::payout::retry_after(b.attempts));
            if due && let Err(e) = crate::mining_rpc::run_batch(state, &id).await {
                tracing::warn!("payout {id}: {}", e.message);
            }
        }
        // Nothing else spends while a batch is unfinished.
        return Ok(());
    }
    let Some(_) = state.backend.handle() else { return Ok(()) };
    let cfg = &state.config.mining;
    if let Some(sweep) = &cfg.sweep {
        if watch_only {
            sweep_offline(state, sweep).await?;
        } else if unlocked {
            sweep_now(state, sweep).await?;
        } else {
            note_locked(state, "the coinbase sweep is waiting");
        }
    }
    if let Some(c) = &cfg.consolidate {
        if watch_only {
            return Ok(());
        }
        if !unlocked {
            note_locked(state, "consolidation is waiting");
            return Ok(());
        }
        consolidate(state, c).await?;
    }
    if unlocked {
        state.mining.locked_noted.store(false, Ordering::Relaxed);
    }
    Ok(())
}

fn note_locked(state: &AppState, what: &str) {
    if !state.mining.locked_noted.swap(true, Ordering::Relaxed) {
        tracing::info!("{what}: unlock the wallet (walletpassphrase) to let it spend");
    }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

/// The wallet's miner address: the Orchard-only Unified Address at the
/// reserved diversifier index [`crate::parity_rpc::MINER_INDEX`]. Derived from
/// the viewing key alone, so it is the same after a restart or a restore
/// from the seed, and sequential addresses (`getnewaddress`) never reach it.
/// Orchard only, so a node can never pay its coinbase to a Sapling receiver
/// this wallet does not spend.
pub fn miner_ua(ufvk: &zcash_keys::keys::UnifiedFullViewingKey, network: crate::net::Network) -> Option<String> {
    let j = zip32::DiversifierIndex::try_from(crate::parity_rpc::MINER_INDEX).ok()?;
    let a = ufvk.orchard()?.address_at(j, orchard::keys::Scope::External);
    zcash_keys::address::UnifiedAddress::from_receivers(Some(a), None, None, None, None).map(|ua| ua.encode(&network))
}

/// Whether `e` counts as a customer receive: not something that arrived at
/// the miner address (coinbase, or anything else paid there), which is the
/// wallet's own. Sends always count.
pub fn not_at_miner(e: &crate::history::Entry, miner: Option<&str>) -> bool {
    miner.is_none() || e.category == "send" || e.address.as_deref() != miner
}

/// Where consolidation merges notes: an internal (change) address of the
/// wallet, so the merged note is change, never a receive or a deposit.
pub fn consolidation_ua(
    ufvk: &zcash_keys::keys::UnifiedFullViewingKey,
    network: crate::net::Network,
) -> Option<String> {
    let a = ufvk.orchard()?.address_at(0u32, orchard::keys::Scope::Internal);
    zcash_keys::address::UnifiedAddress::from_receivers(Some(a), None, None, None, None).map(|ua| ua.encode(&network))
}

/// The miner address of this wallet (node store), remembered as one of its
/// addresses so receives to it carry it.
pub(crate) async fn miner_address(state: &Arc<AppState>) -> Result<String, RpcError> {
    let wallet_err = |m: &str| RpcError::new(crate::rpc::code::WALLET_ERROR, m);
    let h = state.backend.handle().ok_or_else(|| wallet_err("The miner address needs the node store"))?;
    let network = state.config.chain.network();
    let store = h.store.lock().await;
    let account = store.account_of(&h.owner).ok_or_else(|| wallet_err("This wallet has no account yet"))?;
    let row = store.accounts.iter().find(|a| a.id == account).ok_or_else(|| wallet_err("no such account"))?;
    let ufvk =
        zcash_keys::keys::UnifiedFullViewingKey::decode(&network, &row.ufvk).map_err(|e| wallet_err(&e.to_string()))?;
    let ua = miner_ua(&ufvk, network).ok_or_else(|| wallet_err("This wallet has no Orchard viewing key"))?;
    let j = zip32::DiversifierIndex::try_from(crate::parity_rpc::MINER_INDEX).expect("below 2^88");
    store.remember_ua(account, &j, &ua)?;
    Ok(ua)
}

/// This wallet's consolidation address (node store).
async fn consolidation_address(state: &Arc<AppState>) -> Result<String> {
    let network = state.config.chain.network();
    let ufvk = crate::wstore::with(&state.config, &state.backend, |w| w.ufvk())
        .await?
        .ok_or_else(|| anyhow!("this wallet has no viewing key"))?;
    consolidation_ua(&ufvk, network).ok_or_else(|| anyhow!("this wallet has no Orchard viewing key"))
}

async fn consolidate(state: &Arc<AppState>, c: &Consolidate) -> Result<()> {
    // Idle: no send in progress and none for `idle_secs`.
    let Ok(guard) = state.send_lock.try_lock() else { return Ok(()) };
    drop(guard);
    let last = state.store.lock().map_err(|_| anyhow!("store poisoned"))?.last_send_at()?;
    if last.is_some_and(|t| now() - t < c.idle_secs as i64) {
        return Ok(());
    }
    let views = note_views(state).await?;
    // Inputs plus the one output, within the fee cap and the size limit.
    let by_fee = (c.max_fee_zat / MARGINAL_FEE).saturating_sub(1) as usize;
    let max_inputs = by_fee.min(max_note_inputs(state.config.max_tx_bytes));
    let notes = pick_consolidation(&views, c.min_notes, state.config.note_pool, max_inputs);
    if notes.is_empty() {
        return Ok(());
    }
    let to = consolidation_address(state).await?;
    let n = notes.len();
    let work = Work::SpendNotes { notes, to, max_fee_zat: Some(c.max_fee_zat) };
    match crate::send_rpc::execute(state, &Ctx::default(), "consolidate", &[], work).await {
        Ok(txid) => tracing::info!("consolidation: merged {n} notes in {txid}"),
        Err(e) => tracing::warn!("consolidation of {n} notes not sent: {}", e.message),
    }
    Ok(())
}

async fn sweep_now(state: &Arc<AppState>, s: &Sweep) -> Result<()> {
    let views = note_views(state).await?;
    let notes = pick_sweep(&views, s.min_zat, max_note_inputs(state.config.max_tx_bytes));
    if notes.is_empty() {
        return Ok(());
    }
    let n = notes.len();
    let work = Work::SpendNotes { notes, to: s.to.clone(), max_fee_zat: Some(sweep_fee_cap(n)) };
    match crate::send_rpc::execute(state, &Ctx::default(), "sweep", &[], work).await {
        Ok(txid) => tracing::info!("coinbase sweep: sent {n} mature coinbase notes to {} in {txid}", s.to),
        Err(e) => tracing::warn!("coinbase sweep of {n} notes not sent: {}", e.message),
    }
    Ok(())
}

/// The fee a sweep of `n` notes to one output may pay: its ZIP 317 fee with
/// every input in its own action, plus a padded second bundle.
pub fn sweep_fee_cap(n: usize) -> u64 {
    MARGINAL_FEE * (n as u64 + 3)
}

/// A watch-only wallet cannot sign: the sweep becomes a PCZT for the offline
/// signer (`getpczt`, `zipherd signpczt`, `sendpczt`). One at a time.
async fn sweep_offline(state: &Arc<AppState>, s: &Sweep) -> Result<()> {
    let tip = state.status.read().await.node_tip.map(u32::from).unwrap_or(0);
    if let Some(txid) = db(state, |d| d.meta("sweep_pczt")).map_err(|e| anyhow!(e.message))? {
        let open = state
            .store
            .lock()
            .map_err(|_| anyhow!("store poisoned"))?
            .pczt(&txid)?
            .is_some_and(|(_, expiry, st)| matches!(st.as_str(), "open" | "sending") && expiry > tip);
        if open {
            return Ok(());
        }
    }
    let views = note_views(state).await?;
    let notes = pick_sweep(&views, s.min_zat, max_note_inputs(state.config.max_tx_bytes));
    if notes.is_empty() {
        return Ok(());
    }
    let n = notes.len();
    let job = Work::SpendNotes { notes, to: s.to.clone(), max_fee_zat: Some(sweep_fee_cap(n)) }
        .into_job(state.config.chain.network())
        .map_err(|e| anyhow!(e.message))?;
    let _guard = Arc::clone(&state.send_lock).lock_owned().await;
    match crate::pczt_rpc::build_and_keep(state, job, crate::pczt_wallet::DEFAULT_EXPIRY_BLOCKS).await {
        Ok(u) => {
            let txid = u.txid.to_string();
            db(state, |d| d.set_meta("sweep_pczt", Some(&txid))).map_err(|e| anyhow!(e.message))?;
            tracing::info!(
                "coinbase sweep: PCZT {txid} spends {n} mature coinbase notes to {}; sign it offline \
                 (getpczt {txid}, zipherd signpczt) and send it with sendpczt",
                s.to
            );
        }
        Err(e) => tracing::warn!("coinbase sweep PCZT not created: {}", e.message),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::net::Network;
    use proptest::prelude::*;

    use super::*;

    const UA_TEST: &str = "utest1ql5ajapd9hj4y3hp3tp2m4r353a7d2nz76ju5rrk879f7ryxekqjlu7x8r3k368ls3jq5wvwmd4xnyh8h5jaekhv447uf92h6ur2r0m5";
    const T_TEST: &str = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";
    const T_MAIN: &str = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs";

    fn keys(to: Option<&str>, min: Option<u64>) -> MiningKeys {
        MiningKeys { sweep_to: to.map(str::to_string), sweep_min_zat: min, ..Default::default() }
    }

    #[test]
    fn everything_is_off_by_default() {
        let c = MiningConfig::from_keys(MiningKeys::default(), Network::TestNetwork, true).unwrap();
        assert_eq!(c, MiningConfig::default());
        assert!(c.sweep.is_none() && c.consolidate.is_none());
    }

    #[test]
    fn sweep_refuses_bad_or_foreign_addresses() {
        let net = Network::TestNetwork;
        let ok = MiningConfig::from_keys(keys(Some(UA_TEST), None), net, true).unwrap();
        assert_eq!(ok.sweep, Some(Sweep { to: UA_TEST.into(), min_zat: DEFAULT_SWEEP_MIN_ZAT }));
        assert!(MiningConfig::from_keys(keys(Some(T_TEST), Some(500_000)), net, true).is_ok());
        // Another network's address: refused, and the message says so.
        let e = MiningConfig::from_keys(keys(Some(T_MAIN), None), net, true).unwrap_err().to_string();
        assert!(e.contains("mainnet"), "{e}");
        let e = MiningConfig::from_keys(keys(Some(UA_TEST), None), Network::MainNetwork, true).unwrap_err().to_string();
        assert!(e.contains("testnet"), "{e}");
        // Not an address at all.
        assert!(MiningConfig::from_keys(keys(Some("nonsense"), None), net, true).is_err());
        assert!(MiningConfig::from_keys(keys(Some(""), None), net, true).is_err());
        // A minimum without a destination does nothing; out of range is refused either way.
        assert_eq!(MiningConfig::from_keys(keys(None, Some(1_000_000)), net, true).unwrap(), MiningConfig::default());
        assert!(MiningConfig::from_keys(keys(Some(UA_TEST), Some(0)), net, true).is_err());
        assert!(MiningConfig::from_keys(keys(None, Some(0)), net, true).is_err());
        // The SDK store cannot run it.
        assert!(MiningConfig::from_keys(keys(Some(UA_TEST), None), net, false).is_err());
    }

    /// On regtest the sweep destination is a regtest Unified Address or a
    /// `tm` address (regtest shares testnet's transparent prefix); a testnet
    /// or mainnet Unified Address is refused and named, and a testnet wallet
    /// refuses a regtest one. The miner address is a `uregtest` address.
    #[test]
    fn sweep_and_miner_addresses_on_regtest() {
        use zcash_keys::address::Address;
        let reg = Network::regtest_default();
        let Some(Address::Unified(ua)) = crate::wallet::decode_address(&Network::TestNetwork, UA_TEST) else {
            panic!()
        };
        let ua_reg = ua.encode(&reg);
        assert!(ua_reg.starts_with("uregtest1"), "{ua_reg}");
        assert!(MiningConfig::from_keys(keys(Some(&ua_reg), None), reg, true).is_ok());
        assert!(MiningConfig::from_keys(keys(Some(T_TEST), None), reg, true).is_ok());
        let e = MiningConfig::from_keys(keys(Some(UA_TEST), None), reg, true).unwrap_err().to_string();
        assert!(e.contains("testnet"), "{e}");
        let e = MiningConfig::from_keys(keys(Some(T_MAIN), None), reg, true).unwrap_err().to_string();
        assert!(e.contains("mainnet"), "{e}");
        let e = MiningConfig::from_keys(keys(Some(&ua_reg), None), Network::TestNetwork, true).unwrap_err().to_string();
        assert!(e.contains("regtest"), "{e}");
        let e = MiningConfig::from_keys(keys(Some(&ua_reg), None), Network::MainNetwork, true).unwrap_err().to_string();
        assert!(e.contains("regtest"), "{e}");
        // The miner and consolidation addresses encode for the wallet's network.
        let k = &crate::difftest::ufvks()[0];
        let miner = miner_ua(k, reg).unwrap();
        assert!(miner.starts_with("uregtest1"), "{miner}");
        assert_eq!(crate::parity_rpc::receiver_types(&reg, &miner), vec!["orchard"]);
        assert!(consolidation_ua(k, reg).unwrap().starts_with("uregtest1"));
    }

    #[test]
    fn consolidation_settings_are_checked() {
        let net = Network::TestNetwork;
        let k = |n, fee, idle| MiningKeys {
            consolidate_min_notes: n,
            consolidate_max_fee_zat: fee,
            consolidate_idle_secs: idle,
            ..Default::default()
        };
        let c = MiningConfig::from_keys(k(Some(20), None, None), net, true).unwrap().consolidate.unwrap();
        assert_eq!(
            c,
            Consolidate {
                min_notes: 20,
                max_fee_zat: DEFAULT_CONSOLIDATE_MAX_FEE_ZAT,
                idle_secs: DEFAULT_CONSOLIDATE_IDLE_SECS
            }
        );
        assert!(MiningConfig::from_keys(k(Some(1), None, None), net, true).is_err());
        assert!(MiningConfig::from_keys(k(Some(20), Some(5_000), None), net, true).is_err());
        // Without consolidate_min_notes the others do nothing, but are still checked.
        assert_eq!(
            MiningConfig::from_keys(k(None, Some(50_000), Some(60)), net, true).unwrap(),
            MiningConfig::default()
        );
        assert!(MiningConfig::from_keys(k(None, Some(5_000), None), net, true).is_err());
    }

    fn view(position: u64, value_zat: u64, coinbase: bool, spendable: bool, held: bool) -> NoteView {
        NoteView { id: LeanNoteRef { pool: 2, position }, value_zat, coinbase, spendable, held }
    }

    #[test]
    fn consolidation_merges_the_smallest_free_notes() {
        let notes: Vec<NoteView> = (0..10).map(|i| view(i, 10_000 * (i + 1), false, true, false)).collect();
        assert!(pick_consolidation(&notes, 10, (1, 0), 50).is_empty(), "not more than the threshold");
        let picked = pick_consolidation(&notes, 5, (1, 0), 4);
        assert_eq!(picked.iter().map(|r| r.position).collect::<Vec<_>>(), vec![0, 1, 2, 3]);
        // The pool keeps its 3 largest notes of at least 50,000.
        let picked = pick_consolidation(&notes, 5, (3, 50_000), 50);
        assert_eq!(picked.iter().map(|r| r.position).collect::<Vec<_>>(), vec![0, 1, 2, 3, 4, 5, 6]);
        // Held and immature notes are never picked, and do not count.
        let mut n2 = notes.clone();
        n2[0].held = true;
        n2[1].spendable = false;
        let picked = pick_consolidation(&n2, 5, (1, 0), 50);
        assert!(!picked.iter().any(|r| r.position < 2));
        assert!(pick_consolidation(&n2, 8, (1, 0), 50).is_empty());
    }

    #[test]
    fn sweeps_wait_for_the_minimum_of_mature_coinbase() {
        let notes = vec![
            view(0, 156_250_000, true, true, false),
            view(1, 156_250_000, true, false, false), // immature
            view(2, 500_000_000, false, true, false), // not coinbase
            view(3, 156_250_000, true, true, true),   // held
        ];
        assert!(pick_sweep(&notes, 200_000_000, 50).is_empty());
        assert_eq!(pick_sweep(&notes, 156_250_000, 50), vec![LeanNoteRef { pool: 2, position: 0 }]);
    }

    /// On the recorded testnet chain: a spend of exactly the picked notes
    /// selects those notes and nothing else, skips one that became held, and
    /// respects the fee cap.
    #[test]
    fn spending_picked_notes_touches_nothing_else() {
        use crate::difftest::{NET, fixture, lean_store, ufvks};
        use crate::lean_db::{LeanDb, proposal_fee, proposal_notes, propose_notes};
        let f = fixture();
        let keys = ufvks();
        let dir = tempfile::tempdir().unwrap();
        let mut store = lean_store(&f, &keys, &dir.path().join("lean.sqlite"));
        let tip = f.blocks.last().unwrap().height as u32;
        store.chain_tip = Some(tip);
        let small: Vec<LeanNoteRef> = store
            .notes
            .iter()
            .filter(|n| n.account == 0 && n.spent.is_none() && n.value_zat < 100_000)
            .map(|n| LeanNoteRef { pool: n.pool as u8, position: n.position })
            .collect();
        assert!(small.len() >= 3, "the fixture's account 0 holds small notes");
        let to = crate::wallet::decode_address(
            &NET,
            &keys[0].default_address(zcash_keys::keys::UnifiedAddressRequest::SHIELDED).unwrap().0.encode(&NET),
        )
        .unwrap();
        // Hold one of them, as an unsent PCZT or unmined send would.
        let held = small[0];
        let i = store.notes.iter().position(|n| n.pool as u8 == held.pool && n.position == held.position).unwrap();
        store.set_note_pending(i, Some(([7; 32], tip + 40)));
        let mut db = LeanDb::new(&mut store, NET);
        let p = propose_notes(&mut db, 0, &small, &to).unwrap();
        let mut spent = proposal_notes(&p);
        spent.sort();
        let mut want: Vec<LeanNoteRef> = small[1..].to_vec();
        want.sort();
        assert_eq!(spent, want, "exactly the picked notes that are free");
        assert!(db.only.is_none(), "the filter is cleared after the proposal");
        let fee = proposal_fee(&p);
        // The real job path refuses a fee over the cap before building.
        let job = crate::send::Job::SpendNotes { notes: small.clone(), to: to.clone(), max_fee_zat: Some(fee - 1) };
        let e = crate::lean_db::propose_pczt(&mut db, 0, job, None).err().unwrap();
        assert!(e.message.contains("over the cap"), "{}", e.message);
        let job = crate::send::Job::SpendNotes { notes: small, to, max_fee_zat: Some(fee) };
        assert!(crate::lean_db::propose_pczt(&mut db, 0, job, None).is_ok());
    }

    fn fixture_store(dir: &std::path::Path) -> (crate::lean::Store, Vec<zcash_keys::keys::UnifiedFullViewingKey>, u32) {
        let f = crate::difftest::fixture();
        let keys = crate::difftest::ufvks();
        let mut store = crate::difftest::lean_store(&f, &keys, &dir.join("lean.sqlite"));
        let tip = f.blocks.last().unwrap().height as u32;
        store.chain_tip = Some(tip);
        (store, keys, tip)
    }

    /// The miner address is outside the sequence `getnewaddress` hands out,
    /// whichever comes first, cannot be asked for by index, and is the same
    /// after a restore from the seed.
    #[test]
    fn the_miner_address_is_never_a_deposit_address() {
        use crate::difftest::NET;
        use crate::parity_rpc::{AddressKind, MINER_INDEX, SHIELDED_FLOOR, check_index};
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = fixture_store(dir.path());
        let j = zip32::DiversifierIndex::try_from(MINER_INDEX).unwrap();
        let miner = miner_ua(&keys[0], NET).unwrap();
        // getnewaddress first, then the miner address: different.
        let first = store.new_shielded_ua(&NET, 0).unwrap();
        assert_ne!(first, miner);
        // The miner address remembered (as zipherd_mineraddress does), then
        // many getnewaddress: never it, and the sequence continues from 2^32.
        store.remember_ua(0, &j, &miner).unwrap();
        let mut seen = std::collections::HashSet::from([first]);
        for _ in 0..60 {
            let a = store.new_shielded_ua(&NET, 0).unwrap();
            assert_ne!(a, miner);
            assert!(seen.insert(a), "an address handed out twice");
        }
        let top = store.max_ua_index_in(0, SHIELDED_FLOOR..MINER_INDEX).unwrap().unwrap();
        assert!(top < SHIELDED_FLOOR + 200, "the sequence did not jump to the reserved range: {top}");
        // The miner address first on a fresh wallet: getnewaddress still starts at 2^32.
        let dir2 = tempfile::tempdir().unwrap();
        let (mut fresh, _, _) = fixture_store(dir2.path());
        fresh.remember_ua(0, &j, &miner).unwrap();
        let a = fresh.new_shielded_ua(&NET, 0).unwrap();
        assert_ne!(a, miner);
        assert_eq!(fresh.max_ua_index_in(0, SHIELDED_FLOOR..MINER_INDEX).unwrap(), Some(SHIELDED_FLOOR));
        // Orchard only (a node can never pay it to a Sapling receiver).
        assert_eq!(crate::parity_rpc::receiver_types(&NET, &miner), vec!["orchard"]);
        // Nobody can ask for an address in the reserved range by index.
        let shielded =
            AddressKind::Unified { request: zcash_keys::keys::UnifiedAddressRequest::SHIELDED, transparent: false };
        assert!(check_index(shielded, Some(MINER_INDEX)).is_err());
        assert!(check_index(shielded, Some(MINER_INDEX + 5)).is_err());
        assert!(check_index(shielded, Some(MINER_INDEX - 1)).is_ok());
        // A restore from the seed derives the same keys, hence the same address.
        assert_eq!(miner_ua(&crate::difftest::ufvks()[0], NET).unwrap(), miner);
        // The consolidation address is internal: never one of the external addresses.
        let c = consolidation_ua(&keys[0], NET).unwrap();
        assert_ne!(c, miner);
        assert!(!seen.contains(&c));
    }

    /// What arrives at the miner address is the wallet's own: no deposit
    /// events, no customer receive; coinbase there still gets coinbase events.
    #[test]
    fn receives_at_the_miner_address_are_not_deposits() {
        use crate::history::Entry;
        let e = |txid: &str, category: &'static str, coinbase: bool, address: &str| Entry {
            txid: txid.into(),
            mined_height: Some(100),
            block_time: None,
            expired: false,
            coinbase,
            category,
            address: Some(address.into()),
            amount_zat: 156_250_000,
            fee_zat: None,
            vout: 0,
            pool: "orchard",
            memo: None,
            meta: Default::default(),
        };
        let entries = vec![
            e("aa", "generate", true, "MINER"),
            e("bb", "receive", false, "MINER"),
            e("cc", "receive", false, "CUSTOMER"),
            e("dd", "send", false, "MINER"),
        ];
        let kept: Vec<&str> =
            entries.iter().filter(|x| not_at_miner(x, Some("MINER"))).map(|x| x.txid.as_str()).collect();
        assert_eq!(kept, ["cc", "dd"]);
        assert_eq!(entries.iter().filter(|x| not_at_miner(x, None)).count(), 4);
        let dir = tempfile::tempdir().unwrap();
        let mut ev = crate::events::EventDb::open(&dir.path().join("e.sqlite")).unwrap();
        let deposits: Vec<Entry> = entries.iter().filter(|x| not_at_miner(x, Some("MINER"))).cloned().collect();
        let n = crate::notify::NotifyConfig { deposit_confirmations: 10, ..Default::default() };
        crate::notify::record_deposits(&mut ev, &deposits, 300, &n, &|_| None).unwrap();
        crate::notify::record_coinbase(&mut ev, &entries, 300).unwrap();
        let listed: Vec<(String, String)> = ev
            .list(0, 50)
            .unwrap()
            .into_iter()
            .map(|(_, p)| (p["type"].as_str().unwrap().to_string(), p["txid"].as_str().unwrap().to_string()))
            .collect();
        assert!(!listed.iter().any(|(t, x)| t.starts_with("deposit.") && (x == "aa" || x == "bb")), "{listed:?}");
        assert!(listed.contains(&("deposit.detected".into(), "cc".into())));
        assert!(listed.contains(&("coinbase.found".into(), "aa".into())));
        // listreceivedbyaddress sums only what is left.
        let received = crate::history_rpc::received_by_address(&deposits, 300, 1, false);
        assert!(!received.contains_key("MINER"));
    }

    /// A real consolidation on the recorded testnet chain, built and signed
    /// through the send path, merges into change: no receive in history, so
    /// no deposit and nothing for listreceivedbyaddress.
    #[test]
    fn a_consolidation_is_change_not_a_receive() {
        use crate::difftest::NET;
        use crate::lean_db::LeanDb;
        let dir = tempfile::tempdir().unwrap();
        let (mut store, keys, _) = fixture_store(dir.path());
        let small: Vec<LeanNoteRef> = store
            .notes
            .iter()
            .filter(|n| n.account == 0 && n.spent.is_none() && n.value_zat < 100_000)
            .map(|n| LeanNoteRef { pool: n.pool as u8, position: n.position })
            .collect();
        let before = store.history(0, crate::history::Filter::All).unwrap();
        let to = crate::wallet::decode_address(&NET, &consolidation_ua(&keys[0], NET).unwrap()).unwrap();
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let seed = secrecy::SecretVec::new(
            bip0039::Mnemonic::<bip0039::English>::from_phrase(phrase).unwrap().to_seed("").to_vec(),
        );
        let mut db = LeanDb::new(&mut store, NET);
        let job = crate::send::Job::SpendNotes { notes: small, to, max_fee_zat: Some(100_000) };
        let signed =
            crate::lean_db::build_signed(&mut db, 0, &seed, std::path::Path::new("/nonexistent"), job).unwrap();
        let txid = signed.txid.to_string();
        crate::send::commit_to::<_, LeanNoteRef>(&mut db, NET, signed).unwrap();
        let after = store.history(0, crate::history::Filter::All).unwrap();
        let ours: Vec<_> = after.iter().filter(|e| e.txid == txid).collect();
        assert!(!ours.is_empty(), "the consolidation is in history");
        assert!(ours.iter().all(|e| e.category == "send" && e.amount_zat == 0), "{ours:?}");
        let receives = |h: &[crate::history::Entry]| h.iter().filter(|e| e.category == "receive").count();
        assert_eq!(receives(&after), receives(&before));
    }

    #[test]
    fn note_inputs_fit_the_size_limit() {
        let n = max_note_inputs(250_000);
        assert!(n > 40 && n < 80, "{n}");
        let fits = |n: usize| {
            crate::tx_size::Shape { orchard_actions: n + 1, ironwood_actions: 2, ..Default::default() }.bytes()
                <= 250_000
        };
        assert!(fits(n) && !fits(n + 1));
    }

    fn arb_view() -> impl Strategy<Value = NoteView> {
        (0u64..64, 1u64..1_000_000_000, any::<bool>(), any::<bool>(), any::<bool>(), 0u8..3).prop_map(
            |(position, value, coinbase, spendable, held, pool)| NoteView {
                id: LeanNoteRef { pool, position },
                value_zat: value,
                coinbase,
                spendable,
                held,
            },
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(500))]

        /// Consolidation never touches a held, unspendable or pool note, and
        /// stays within its input limit.
        #[test]
        fn consolidation_never_touches_reserved_notes(
            notes in prop::collection::vec(arb_view(), 0..80),
            min_notes in 2usize..40,
            pool_target in 1usize..20,
            pool_min in prop::sample::select(vec![0u64, 10_000, 500_000, 100_000_000]),
            max_inputs in 2usize..60,
        ) {
            let mut notes = notes;
            notes.sort_by_key(|n| n.id);
            notes.dedup_by_key(|n| n.id);
            let picked = pick_consolidation(&notes, min_notes, (pool_target, pool_min), max_inputs);
            let free: Vec<&NoteView> = notes.iter().filter(|n| n.spendable && !n.held).collect();
            if picked.is_empty() { return Ok(()); }
            prop_assert!(free.len() > min_notes);
            prop_assert!(picked.len() >= 2 && picked.len() <= max_inputs);
            let mut seen = std::collections::HashSet::new();
            for id in &picked {
                prop_assert!(seen.insert(*id), "picked twice");
                let n = notes.iter().find(|n| n.id == *id).unwrap();
                prop_assert!(n.spendable && !n.held, "picked a reserved note");
                prop_assert!(n.value_zat > MARGINAL_FEE);
            }
            if pool_target > 1 {
                let mut big: Vec<&&NoteView> = free.iter().filter(|n| n.value_zat >= pool_min).collect();
                big.sort_by(|a, b| b.value_zat.cmp(&a.value_zat).then(a.id.cmp(&b.id)));
                for n in big.iter().take(pool_target) {
                    prop_assert!(!picked.contains(&n.id), "picked a ready-pool note");
                }
            }
        }

        #[test]
        fn sweeps_only_take_free_mature_coinbase(
            notes in prop::collection::vec(arb_view(), 0..80),
            min_zat in 0u64..5_000_000_000,
        ) {
            let picked = pick_sweep(&notes, min_zat, 30);
            prop_assert!(picked.len() <= 30);
            for id in &picked {
                prop_assert!(notes.iter().any(|n| n.id == *id && n.coinbase && n.spendable && !n.held));
            }
            let total: u64 = notes.iter().filter(|n| n.coinbase && n.spendable && !n.held).map(|n| n.value_zat).sum();
            prop_assert_eq!(picked.is_empty(), total < min_zat || total == 0);
        }
    }
}
