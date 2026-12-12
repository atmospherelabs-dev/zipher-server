//! Multiple wallets in one daemon, Bitcoin Core style.
//!
//! The wallet created by `zipherd init` is `default` and lives in the chain
//! data directory. Named wallets live in `<datadir>/wallets/<name>/` with the
//! same files (wallet database, sealed seed, send store and event log), so
//! each has its own seed, passphrase, balances, events and webhooks tag.
//! Requests reach a wallet through `/wallet/<name>`; `/` is always the default
//! wallet.
//!
//! Next to a node, named wallets keep their notes in the default wallet's
//! node store as accounts of their own (`shared_node_store`, on by default):
//! one scan trial-decrypts each block for every wallet, instead of one scan
//! per wallet. The default wallet's sync task scans; each named wallet's task
//! follows it, waking after every pass to settle its sends and record its
//! events. A wallet sees only its own account's notes, addresses and
//! transactions. A named wallet that already has a store of its own
//! (`wallets/<name>/lean.sqlite`) keeps it and its own scan.
//!
//! Loaded wallets are remembered in `<datadir>/wallets/autoload.json` and
//! loaded again at startup.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use bip0039::{English, Mnemonic};
use secrecy::SecretVec;
use tokio::sync::{RwLock, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::rpc::AppState;
use crate::{chain, events, secrets, store, sync, wallet};

pub const DEFAULT: &str = wallet::DEFAULT_ACCOUNT;

/// What every wallet of the daemon shares.
pub struct Shared {
    pub auth: Arc<crate::auth::Auth>,
    /// The daemon-wide stop signal (`stop`, Ctrl-C).
    pub shutdown: watch::Sender<bool>,
    pub started: Instant,
}

/// Stop a wallet: signal its sync task, wait for it to end, then for a send
/// in progress (it holds the send lock). The sync task is joined first: it can
/// itself be waiting on the send lock, and gives up when signalled
/// (`sync::lock_unless_stopping`), so taking the lock first could deadlock.
async fn stop_wallet(stop: &watch::Sender<bool>, sync: JoinHandle<()>, send_lock: &tokio::sync::Mutex<()>) {
    let _ = stop.send(true);
    let _ = sync.await;
    let _guard = send_lock.lock().await;
}

struct Loaded {
    state: Arc<AppState>,
    stop: watch::Sender<bool>,
    sync: JoinHandle<()>,
}

pub struct Registry {
    base: Config,
    shared: Shared,
    loaded: RwLock<BTreeMap<String, Loaded>>,
    /// The default wallet's node store and sync status, which named wallets share.
    node_store: std::sync::Mutex<Option<(crate::wstore::LeanHandle, sync::SharedStatus)>>,
    me: Weak<Registry>,
}

/// Wallet names: what Bitcoin Core users type, and nothing that could leave
/// the wallets directory.
pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        bail!("wallet names are 1 to 64 characters");
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        bail!("wallet names may contain only letters, digits, '-' and '_'");
    }
    if name == DEFAULT {
        bail!("\"{DEFAULT}\" is the wallet created by `zipherd init`");
    }
    Ok(())
}

impl Registry {
    pub fn new(base: Config, shared: Shared) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            base,
            shared,
            loaded: RwLock::new(BTreeMap::new()),
            node_store: Default::default(),
            me: me.clone(),
        })
    }

    fn wallets_dir(&self) -> PathBuf {
        self.base.datadir.join("wallets")
    }

    /// The configuration of wallet `name`: the daemon's, in its own directory.
    pub fn config_for(&self, name: &str) -> Config {
        let mut c = self.base.clone();
        if name != DEFAULT {
            c.datadir = self.wallets_dir().join(name);
            c.notify.wallet = Some(name.to_string());
            // Consolidation and sweeps spend automatically: the default wallet only.
            c.mining = Default::default();
        }
        c
    }

    pub async fn get(&self, name: &str) -> Option<Arc<AppState>> {
        let name = if name.is_empty() { DEFAULT } else { name };
        self.loaded.read().await.get(name).map(|l| Arc::clone(&l.state))
    }

    /// Every loaded wallet's state for the health endpoints, without touching
    /// any wallet store.
    pub async fn health(&self) -> Vec<(String, crate::health::WalletHealth)> {
        let loaded: Vec<_> = self
            .loaded
            .read()
            .await
            .iter()
            .map(|(n, l)| (n.clone(), Arc::clone(&l.state), !l.sync.is_finished()))
            .collect();
        let mut out = vec![];
        for (name, state, sync_alive) in loaded {
            let s = state.status.read().await.clone();
            let locked = !state.config.is_watch_only() && state.keystore.unlocked_until().await == 0;
            out.push((
                name,
                crate::health::WalletHealth {
                    sync_alive,
                    connected: s.node_tip.is_some() && s.last_error.is_none(),
                    tip: s.node_tip.map(u32::from),
                    scanned: s.scanned,
                    fetching: s.fetching_transactions,
                    hist_remaining: s.hist_remaining,
                    hist_stalled_passes: s.hist_stalled_passes,
                    locked,
                    last_error: s.last_error,
                },
            ));
        }
        out
    }

    pub async fn names(&self) -> Vec<String> {
        self.loaded.read().await.keys().cloned().collect()
    }

    /// Wallets on disk, loaded or not.
    pub fn on_disk(&self) -> Result<Vec<String>> {
        let mut out = vec![DEFAULT.to_string()];
        let dir = self.wallets_dir();
        if dir.exists() {
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if check_name(&name).is_ok() && entry.path().join("wallet.sqlite").exists() {
                    out.push(name);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    fn autoload_path(&self) -> PathBuf {
        self.wallets_dir().join("autoload.json")
    }

    pub fn autoload_names(&self) -> Result<Vec<String>> {
        let p = self.autoload_path();
        if !p.exists() {
            return Ok(Vec::new());
        }
        let names: Vec<String> =
            serde_json::from_str(&std::fs::read_to_string(&p)?).with_context(|| format!("reading {}", p.display()))?;
        Ok(names.into_iter().filter(|n| check_name(n).is_ok()).collect())
    }

    fn set_autoload(&self, name: &str, on: bool) -> Result<()> {
        let mut names = self.autoload_names()?;
        names.retain(|n| n != name);
        if on {
            names.push(name.to_string());
        }
        names.sort();
        std::fs::create_dir_all(self.wallets_dir())?;
        let tmp = self.autoload_path().with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(&names)?)?;
        std::fs::rename(&tmp, self.autoload_path())?;
        Ok(())
    }

    /// Open wallet `name` and start its sync task.
    pub async fn load(&self, name: &str) -> Result<Arc<AppState>> {
        if name != DEFAULT {
            check_name(name)?;
        }
        if self.loaded.read().await.contains_key(name) {
            bail!("Wallet \"{name}\" is already loaded");
        }
        let config = self.config_for(name);
        let db_path = config.wallet_db_path();
        if !db_path.exists() {
            bail!("Wallet \"{name}\" not found");
        }
        let network = config.chain.network();
        let watch_only = config.is_watch_only();
        {
            let path = db_path.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut db = wallet::open(&path, network)?;
                wallet::init_or_migrate(&mut db, None)?;
                // A watch-only wallet may still be waiting for its viewing key.
                if !watch_only {
                    wallet::default_account(&db)?;
                }
                Ok(())
            })
            .await??;
        }
        // A named wallet joins the default wallet's node store (adding its
        // account there, with a catch-up scan from its birthday, before the
        // registry is locked) unless it already has a store of its own.
        let shared = match (name == DEFAULT, crate::wstore::uses_lean(&config)) {
            (false, true) if config.shared_node_store && !crate::wstore::lean_db_path(&config).exists() => {
                let s = self.node_store.lock().map_err(|_| anyhow!("registry poisoned"))?.clone();
                let (handle, status) = s.ok_or_else(|| anyhow!("the default wallet's node store is not open"))?;
                let follower = handle.follower(name);
                join_node_store(&config, &follower).await?;
                Some((follower, status))
            }
            _ => None,
        };
        let mut loaded = self.loaded.write().await;
        if loaded.contains_key(name) {
            bail!("Wallet \"{name}\" is already loaded");
        }
        let store = Arc::new(std::sync::Mutex::new(store::Store::open(&config.store_path())?));
        let events = Arc::new(std::sync::Mutex::new(events::EventDb::open(&config.store_path())?));
        let (backend, status) = match shared {
            Some((handle, status)) => (crate::wstore::Backend::Lean(handle), status),
            None if crate::wstore::uses_lean(&config) => {
                let c = config.clone();
                let lean = tokio::task::spawn_blocking(move || crate::wstore::open_lean(&c)).await??;
                let handle = crate::wstore::LeanHandle::own(lean);
                let status = sync::SharedStatus::default();
                if name == DEFAULT {
                    *self.node_store.lock().map_err(|_| anyhow!("registry poisoned"))? =
                        Some((handle.clone(), status.clone()));
                }
                (crate::wstore::Backend::Lean(handle), status)
            }
            None => (crate::wstore::Backend::Sdk, sync::SharedStatus::default()),
        };

        seed_address_marks(&config, &backend, &store).await;

        // The wallet stops on its own signal or the daemon's.
        let (stop, stop_rx) = watch::channel(false);
        let mut global = self.shared.shutdown.subscribe();
        let forward = stop.clone();
        tokio::spawn(async move {
            let _ = global.wait_for(|s| *s).await;
            let _ = forward.send(true);
        });
        // Sends and the sync task's revival of invalid sends take turns.
        let send_lock: Arc<tokio::sync::Mutex<()>> = Default::default();
        let sync = tokio::spawn(sync::run_forever(
            config.clone(),
            status.clone(),
            Arc::clone(&store),
            Arc::clone(&events),
            backend.clone(),
            Arc::clone(&send_lock),
            stop_rx,
        ));
        let state = Arc::new(AppState {
            config,
            wallet_name: name.to_string(),
            wallets: self.me.clone(),
            status,
            started: self.shared.started,
            auth: self.shared.auth.clone(),
            shutdown: self.shared.shutdown.clone(),
            keystore: Default::default(),
            store,
            send_lock,
            operations: Default::default(),
            unlock_lock: Default::default(),
            events,
            backend,
            mining: Default::default(),
        });
        crate::mining::spawn(Arc::clone(&state), stop.subscribe());
        loaded.insert(name.to_string(), Loaded { state: Arc::clone(&state), stop, sync });
        tracing::info!("wallet \"{name}\" loaded");
        Ok(state)
    }

    /// `loadwallet`: load and remember for the next start.
    pub async fn load_and_remember(&self, name: &str) -> Result<()> {
        self.load(name).await?;
        if name != DEFAULT {
            self.set_autoload(name, true)?;
        }
        Ok(())
    }

    /// Stop wallet `name`'s sync and forget it until it is loaded again. A
    /// send already running finishes first (it holds the send lock).
    pub async fn unload(&self, name: &str) -> Result<()> {
        if name == DEFAULT {
            bail!("The default wallet cannot be unloaded");
        }
        let l = self.loaded.write().await.remove(name).ok_or_else(|| anyhow!("Wallet \"{name}\" is not loaded"))?;
        stop_wallet(&l.stop, l.sync, &l.state.send_lock).await;
        self.set_autoload(name, false)?;
        tracing::info!("wallet \"{name}\" unloaded");
        Ok(())
    }

    /// `createwallet`: a new seed, sealed with `passphrase`, with its birthday
    /// at the current chain tip; then load it. Returns the wallet directory.
    pub async fn create(&self, name: &str, passphrase: Zeroizing<String>) -> Result<PathBuf> {
        check_name(name)?;
        if passphrase.chars().count() < 12 {
            bail!("passphrase must be at least 12 characters");
        }
        let config = self.config_for(name);
        if config.datadir.exists() {
            bail!("Wallet \"{name}\" already exists");
        }
        let backend = chain::Backend::from_config(&config)?;
        let birthday = backend.birthday(backend.tip().await?).await?;

        std::fs::create_dir_all(self.wallets_dir())?;
        crate::create_private_dir(&config.datadir)?;
        let dir = config.datadir.clone();
        let made = {
            let config = config.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                let phrase =
                    Zeroizing::new(Mnemonic::<English>::generate(bip0039::Count::Words24).phrase().to_string());
                let mnemonic = Mnemonic::<English>::from_phrase(phrase.as_str())?;
                let seed = SecretVec::new(mnemonic.to_seed("").to_vec());
                let network = config.chain.network();
                let mut db = wallet::open(&config.wallet_db_path(), network)?;
                wallet::init_or_migrate(&mut db, Some(&seed))?;
                wallet::create_account(&mut db, &seed, &birthday)?;
                let chain = config.chain.bitcoind_name();
                secrets::write_sealed(&config.seed_path(), phrase.as_str(), passphrase.as_str(), chain)?;
                // Prove the sealed seed opens before reporting success.
                secrets::read_sealed(&config.seed_path(), passphrase.as_str(), chain)?;
                Ok(())
            })
            .await?
        };
        if let Err(e) = made {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        self.load_and_remember(name).await?;
        // A new seed has no post-quantum history: record its key profile so
        // the first unlock need not probe both.
        let state = self.loaded.read().await.get(name).map(|l| Arc::clone(&l.state));
        if let Some(h) = state.as_ref().and_then(|s| s.backend.handle()) {
            let store = h.store.lock().await;
            if let Some(account) = store.account_of(&h.owner) {
                store.fix_pq_profile(account, crate::lean_pq::default_profile())?;
            }
        }
        Ok(dir)
    }

    /// `createwallet` with `disable_private_keys`: an empty wallet without a
    /// seed, waiting for `z_importviewingkey`.
    pub async fn create_watch_only(&self, name: &str) -> Result<PathBuf> {
        check_name(name)?;
        let config = self.config_for(name);
        if config.datadir.exists() {
            bail!("Wallet \"{name}\" already exists");
        }
        std::fs::create_dir_all(self.wallets_dir())?;
        crate::create_private_dir(&config.datadir)?;
        let dir = config.datadir.clone();
        let made = {
            let config = config.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut db = wallet::open(&config.wallet_db_path(), config.chain.network())?;
                wallet::init_or_migrate(&mut db, None)
            })
            .await?
        };
        if let Err(e) = made {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        self.load_and_remember(name).await?;
        Ok(dir)
    }

    /// Stop every wallet's sync (daemon shutdown).
    pub async fn shutdown(&self) {
        let all: Vec<Loaded> = std::mem::take(&mut *self.loaded.write().await).into_values().collect();
        for l in all {
            let _ = l.stop.send(true);
            let _ = l.sync.await;
        }
    }
}

/// Add wallet `config`'s account to the shared node store `handle` if it is
/// not there yet: the viewing key and birthday of the account in its
/// `wallet.sqlite` (none yet for a watch-only wallet waiting for its key),
/// then the addresses it handed out and the sends it recorded.
async fn join_node_store(config: &Config, handle: &crate::wstore::LeanHandle) -> Result<()> {
    if handle.store.lock().await.account_of(&handle.owner).is_some() {
        return Ok(());
    }
    let network = config.chain.network();
    let path = config.wallet_db_path();
    let found = tokio::task::spawn_blocking(move || -> Result<_> {
        use zcash_client_backend::data_api::{Account, WalletRead};
        let db = wallet::open(&path, network)?;
        if !wallet::has_account(&db)? {
            return Ok(None);
        }
        let id = wallet::default_account(&db)?;
        let account = db.get_account(id)?.ok_or_else(|| anyhow!("account missing"))?;
        let ufvk = crate::wallet::UfvkText::text(
            account.ufvk().ok_or_else(|| anyhow!("account has no full viewing key"))?,
            &network,
        )?;
        let birthday = u32::from(db.get_account_birthday(id)?);
        let derivation =
            account.source().key_derivation().map(|d| (d.seed_fingerprint().to_bytes(), u32::from(d.account_index())));
        Ok(Some((ufvk, birthday, derivation)))
    })
    .await??;
    let Some((ufvk, birthday, derivation)) = found else { return Ok(()) };
    let crate::chain::Backend::Node(client) = crate::chain::Backend::from_config(config)? else {
        bail!("a shared node store needs a node backend");
    };
    let owner = handle.owner.clone();
    let t = Instant::now();
    let (id, stats) = crate::lean_a::add_account_shared(&client, network, &handle.store, |s| {
        Ok(crate::lean::AccountRow {
            id: s.next_account_id(),
            name: Some(owner),
            ufvk,
            birthday,
            seed_fingerprint: derivation.map(|d| d.0),
            zip32_index: derivation.map(|d| d.1),
        })
    })
    .await?;
    let mut store = handle.store.lock().await;
    match crate::wstore::import_from_sdk(&mut store, config, id) {
        Ok((uas, taddrs, sends)) => tracing::info!(
            "{} joined the shared node store as account {id} (birthday {birthday}; caught up {} blocks, {} notes, in \
             {} ms; {uas} handed-out addresses, {taddrs} transparent addresses, {sends} recorded sends)",
            handle.owner,
            stats.blocks,
            stats.notes,
            t.elapsed().as_millis()
        ),
        Err(e) => tracing::warn!(
            "{} joined the shared node store as account {id}, but its address book and send records could not be \
             copied: {e:#}",
            handle.owner
        ),
    }
    Ok(())
}

/// Raise the issued-address marks in zipherd's service database to what the
/// wallet's store has handed out. A wallet from before the marks existed has
/// none until it issues an address; without them a rebuilt store could hand
/// an address out again. Run when a wallet loads; marks are never lowered.
pub(crate) async fn seed_address_marks(
    config: &Config,
    backend: &crate::wstore::Backend,
    store: &Arc<std::sync::Mutex<store::Store>>,
) {
    let marks =
        crate::wstore::with(config, backend, |w| if w.has_account()? { w.address_marks().map(Some) } else { Ok(None) })
            .await;
    let result = match marks {
        Ok(Some((shielded, transparent))) => store.lock().map_err(|_| anyhow!("store poisoned")).and_then(|st| {
            st.raise_address_mark("shielded", shielded)?;
            st.raise_address_mark("transparent", u128::from(transparent))
        }),
        Ok(None) => Ok(()),
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        tracing::warn!("recording the addresses this wallet issued failed: {e:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unloading while a send holds the lock and the sync task's settle pass
    /// waits for it: the pass gives up on the stop signal, the task ends, then
    /// unload waits for the send. No deadlock either way round.
    #[tokio::test]
    async fn unload_while_a_settle_pass_waits_on_the_send_lock() {
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let (stop, rx) = watch::channel(false);
        let send = Arc::clone(&lock).lock_owned().await;

        // A settle pass that waits on the lock with the stop signal.
        let (l, r) = (Arc::clone(&lock), rx.clone());
        let polite = tokio::spawn(async move {
            assert!(crate::sync::lock_unless_stopping(&l, &r).await.is_none(), "gave up on stop");
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let done = tokio::time::timeout(std::time::Duration::from_secs(5), stop_wallet(&stop, polite, &lock));
        // The send finishes a little later; unload then gets the lock.
        let release = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            drop(send);
        });
        done.await.expect("unload finished");
        release.await.unwrap();

        // Even a task that waits on the lock without the signal is joined
        // before unload takes the lock (taking it first would deadlock).
        let send = Arc::clone(&lock).lock_owned().await;
        let l = Arc::clone(&lock);
        let blunt = tokio::spawn(async move {
            let _g = l.lock().await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let release = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            drop(send);
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), stop_wallet(&stop, blunt, &lock))
            .await
            .expect("unload finished");
        release.await.unwrap();
        drop(rx);
    }

    #[test]
    fn names_are_checked() {
        for ok in ["hot", "cold-2", "Pool_A", &"a".repeat(64)] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "default", "../x", "a/b", "a b", "é", &"a".repeat(65), "."] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }
}
