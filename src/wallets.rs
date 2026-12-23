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
    /// Held while a wallet is opened: one at a time, with `loaded` free for the
    /// calls of the others. Taken before `loaded`, never while holding it.
    loading: tokio::sync::Mutex<()>,
    /// The default wallet's node store and sync status, which named wallets share.
    node_store: std::sync::Mutex<Option<(crate::wstore::LeanHandle, sync::SharedStatus)>>,
    /// Held across `createwallet`: one wallet is created at a time.
    creating: tokio::sync::Mutex<()>,
    /// Wallets being unloaded: out of `loaded`, but a send of theirs may
    /// still be finishing. Loading one again then would open its store a
    /// second time, which frees the running send's idempotency key.
    closing: std::sync::Mutex<std::collections::BTreeSet<String>>,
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
            loading: Default::default(),
            node_store: Default::default(),
            creating: Default::default(),
            closing: Default::default(),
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
                    pass_age: s.last_success.map(|t| t.elapsed()),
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
        if *self.shared.shutdown.borrow() {
            bail!("zipherd is stopping");
        }
        if self.loaded.read().await.contains_key(name) {
            bail!("Wallet \"{name}\" is already loaded");
        }
        if self.closing.lock().map_err(|_| anyhow!("registry poisoned"))?.contains(name) {
            bail!("Wallet \"{name}\" is still being unloaded; try again when unloadwallet has returned");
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
        let _loading = self.loading.lock().await;
        if *self.shared.shutdown.borrow() {
            bail!("zipherd is stopping");
        }
        if self.loaded.read().await.contains_key(name) {
            bail!("Wallet \"{name}\" is already loaded");
        }
        if self.closing.lock().map_err(|_| anyhow!("registry poisoned"))?.contains(name) {
            bail!("Wallet \"{name}\" is still being unloaded; try again when unloadwallet has returned");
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
        sync::reconcile(&config, &backend, &store).await;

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
            in_use: Default::default(),
        });
        crate::mining::spawn(Arc::clone(&state), stop.subscribe());
        self.loaded.write().await.insert(name.to_string(), Loaded { state: Arc::clone(&state), stop, sync });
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

    /// Stop wallet `name`'s sync and forget it until it is loaded again.
    /// Calls and sends already running finish first; later ones that found it
    /// before are refused. The wallet is locked.
    pub async fn unload(&self, name: &str) -> Result<()> {
        if name == DEFAULT {
            bail!("The default wallet cannot be unloaded");
        }
        let l = {
            let mut loaded = self.loaded.write().await;
            let l = loaded.remove(name).ok_or_else(|| anyhow!("Wallet \"{name}\" is not loaded"))?;
            // Under the same lock as the removal: a load sees it loaded or closing.
            self.closing.lock().map_err(|_| anyhow!("registry poisoned"))?.insert(name.to_string());
            l
        };
        l.state.in_use.close();
        stop_wallet(&l.stop, l.sync, &l.state.send_lock).await;
        l.state.in_use.idle().await;
        // Its seed and the key discovery an unlock started end with it (a vote
        // under way goes on: it has its own files and job list).
        let locked = crate::send_rpc::walletlock(&l.state).await;
        self.closing.lock().map_err(|_| anyhow!("registry poisoned"))?.remove(name);
        self.set_autoload(name, false)?;
        locked.map_err(|e| anyhow!("locking wallet \"{name}\": {}", e.message))?;
        tracing::info!("wallet \"{name}\" unloaded");
        Ok(())
    }

    /// `createwallet`: a new seed, sealed with `passphrase`, with its birthday
    /// at the current chain tip; then load it. Returns the wallet directory.
    pub async fn create(&self, name: &str, passphrase: Zeroizing<String>) -> Result<PathBuf> {
        check_name(name)?;
        secrets::check_new_passphrase(&passphrase)?;
        let _one_at_a_time = self.creating.lock().await;
        let config = self.config_for(name);
        if config.datadir.exists() {
            bail!("Wallet \"{name}\" already exists");
        }
        let backend = chain::Backend::from_config(&config)?;
        let birthday = backend.birthday(backend.tip().await?).await?;

        std::fs::create_dir_all(self.wallets_dir())?;
        let dir = config.datadir.clone();
        {
            let (config, name) = (config.clone(), name.to_string());
            tokio::task::spawn_blocking(move || make_seeded(&config, &name, &birthday, &passphrase)).await??;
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
        let _one_at_a_time = self.creating.lock().await;
        let config = self.config_for(name);
        if config.datadir.exists() {
            bail!("Wallet \"{name}\" already exists");
        }
        std::fs::create_dir_all(self.wallets_dir())?;
        let dir = config.datadir.clone();
        {
            let (config, name) = (config.clone(), name.to_string());
            tokio::task::spawn_blocking(move || {
                make_in_new_dir(&config, &name, || {
                    let mut db = wallet::open(&config.wallet_db_path(), config.chain.network())?;
                    wallet::init_or_migrate(&mut db, None)
                })
            })
            .await??;
        }
        self.load_and_remember(name).await?;
        Ok(dir)
    }

    /// Stop every wallet's sync (daemon shutdown).
    pub async fn shutdown(&self) {
        // One being opened is stopped too, and none is opened after this.
        self.shared.shutdown.send_replace(true);
        let _loading = self.loading.lock().await;
        let all: Vec<Loaded> = std::mem::take(&mut *self.loaded.write().await).into_values().collect();
        for l in all {
            let _ = l.stop.send(true);
            let _ = l.sync.await;
        }
    }
}

/// Create wallet `name`'s directory, which must not exist yet, and fill it
/// with `make`. The directory is created exclusively: of two calls for the
/// same name only one gets it, so a failure here removes only what this call
/// made, never another call's wallet.
fn make_in_new_dir(config: &Config, name: &str, make: impl FnOnce() -> Result<()>) -> Result<()> {
    let dir = &config.datadir;
    match crate::create_new_private_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!("Wallet \"{name}\" already exists"),
        Err(e) => return Err(e).with_context(|| format!("creating {}", dir.display())),
    }
    let made = make();
    if made.is_err() {
        let _ = std::fs::remove_dir_all(dir);
    }
    made
}

/// A new wallet `name` in `config`'s directory: a new seed sealed with
/// `passphrase`, its account born at `birthday`.
fn make_seeded(
    config: &Config,
    name: &str,
    birthday: &zcash_client_backend::data_api::AccountBirthday,
    passphrase: &str,
) -> Result<()> {
    make_in_new_dir(config, name, || {
        let phrase = Zeroizing::new(Mnemonic::<English>::generate(bip0039::Count::Words24).phrase().to_string());
        let mnemonic = Mnemonic::<English>::from_phrase(phrase.as_str())?;
        let seed = SecretVec::new(mnemonic.to_seed("").to_vec());
        let network = config.chain.network();
        let mut db = wallet::open(&config.wallet_db_path(), network)?;
        wallet::init_or_migrate(&mut db, Some(&seed))?;
        wallet::create_account(&mut db, &seed, birthday)?;
        let chain = config.chain.bitcoind_name();
        secrets::write_sealed(&config.seed_path(), phrase.as_str(), passphrase, chain)?;
        // Prove the sealed seed opens before reporting success.
        secrets::read_sealed(&config.seed_path(), passphrase, chain)?;
        Ok(())
    })
}

/// Add wallet `config`'s account to the shared node store `handle` if it is
/// not there yet: the viewing key and birthday of the account in its
/// `wallet.sqlite` (none yet for a watch-only wallet waiting for its key),
/// then the addresses it handed out and the sends it recorded. An account
/// already there under this wallet's name must have the same viewing key: one
/// left by another wallet of that name (deleted, then created again) is
/// refused, never taken as this wallet's.
async fn join_node_store(config: &Config, handle: &crate::wstore::LeanHandle) -> Result<()> {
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
    {
        let store = handle.store.lock().await;
        if let Some(id) = store.account_of(&handle.owner) {
            let stored = store.accounts.iter().find(|a| a.id == id).map(|a| a.ufvk.as_str());
            return check_same_account_on(&handle.owner, stored, found.as_ref().map(|f| f.0.as_str()), Some(&network));
        }
    }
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

/// Whether the shared store's account `owner` (viewing key `stored`) is the
/// wallet's own (viewing key `wallet`, `None` while a watch-only wallet waits
/// for its key).
#[cfg(test)]
fn check_same_account(owner: &str, stored: Option<&str>, wallet: Option<&str>) -> Result<()> {
    check_same_account_on(owner, stored, wallet, None::<&zcash_protocol::consensus::Network>)
}

/// [`check_same_account`], comparing the two viewing keys as keys rather than
/// as text when `network` is given: a key written by an older build may be
/// encoded differently (receiver order, newer key types) and is still the
/// same account. Text that does not decode is compared as text.
fn check_same_account_on<P: zcash_protocol::consensus::Parameters>(
    owner: &str,
    stored: Option<&str>,
    wallet: Option<&str>,
    network: Option<&P>,
) -> Result<()> {
    let same = |s: &str, w: &str| {
        s == w
            || network.is_some_and(|n| {
                use zcash_keys::keys::UnifiedFullViewingKey as Ufvk;
                match (Ufvk::decode(n, s), Ufvk::decode(n, w)) {
                    (Ok(a), Ok(b)) => {
                        a.orchard() == b.orchard()
                            && a.sapling().map(|k| k.to_bytes()) == b.sapling().map(|k| k.to_bytes())
                            && a.p2pkh().map(|k| k.serialize()) == b.p2pkh().map(|k| k.serialize())
                    }
                    _ => false,
                }
            })
    };
    match (stored, wallet) {
        (Some(s), Some(w)) if same(s, w) => Ok(()),
        (_, None) => bail!(
            "refusing to load: the shared node store has an account named {owner} but this wallet has no viewing \
             key, so that account belongs to another wallet of the same name"
        ),
        _ => bail!(
            "refusing to load: the shared node store's account named {owner} has a different viewing key than this \
             wallet, so it belongs to another wallet of the same name"
        ),
    }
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

    fn registry(dir: &std::path::Path, node: Option<&str>) -> Arc<Registry> {
        use crate::config::{Chain, FileConfig};
        let file = FileConfig { node_rpc: node.map(String::from), ..Default::default() };
        let lwd = node.is_none().then(|| "https://127.0.0.1:1".to_string());
        let config = Config::load_from(dir, file, Some(Chain::Test), lwd).unwrap();
        std::fs::create_dir_all(config.datadir.join("wallets")).unwrap();
        let (shutdown, _) = watch::channel(false);
        Registry::new(
            config,
            Shared { auth: crate::auth::Auth::single("__cookie__:secret"), shutdown, started: Instant::now() },
        )
    }

    fn birthday() -> zcash_client_backend::data_api::AccountBirthday {
        use zcash_client_backend::data_api::chain::ChainState;
        use zcash_primitives::block::BlockHash;
        use zcash_protocol::consensus::BlockHeight;
        zcash_client_backend::data_api::AccountBirthday::from_parts(
            ChainState::empty(BlockHeight::from_u32(279_999), BlockHash([0; 32])),
            None,
        )
    }

    /// Concurrent `createwallet` calls for one name: exactly one creates the
    /// wallet, the others are refused, and none removes the winner's files
    /// (its sealed seed opens with its passphrase). A later failed create
    /// leaves the wallet alone too.
    #[test]
    fn concurrent_creates_of_one_name_leave_one_intact_wallet() {
        let dir = tempfile::tempdir().unwrap();
        let config = registry(dir.path(), None).config_for("hot");
        let n = 6;
        let start = Arc::new(std::sync::Barrier::new(n));
        let results: Vec<(String, Result<()>)> = (0..n)
            .map(|i| {
                let (config, start) = (config.clone(), Arc::clone(&start));
                std::thread::spawn(move || {
                    let passphrase = format!("passphrase number {i}");
                    start.wait();
                    let r = make_seeded(&config, "hot", &birthday(), &passphrase);
                    (passphrase, r)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        let won: Vec<&String> = results.iter().filter(|(_, r)| r.is_ok()).map(|(p, _)| p).collect();
        assert_eq!(won.len(), 1, "exactly one create succeeds");
        for (_, r) in results.iter().filter(|(_, r)| r.is_err()) {
            let e = format!("{:#}", r.as_ref().unwrap_err());
            assert!(e.contains("already exists"), "{e}");
        }
        let check = || {
            secrets::read_sealed(&config.seed_path(), won[0], "test").expect("the winner's seed opens");
            let db = wallet::open(&config.wallet_db_path(), config.chain.network()).unwrap();
            assert!(wallet::has_account(&db).unwrap());
        };
        check();
        // A create that fails later on (here: the directory exists) removes
        // nothing it did not make.
        assert!(make_in_new_dir(&config, "hot", || Ok(())).is_err());
        assert!(make_in_new_dir(&config, "hot", || anyhow::bail!("failed midway")).is_err());
        check();
    }

    /// A named wallet joining the shared node store: an account already there
    /// under its name with another viewing key (a deleted wallet of the same
    /// name) is refused, the wallet's own account is taken as is.
    #[tokio::test]
    async fn a_shared_store_account_with_another_viewing_key_is_refused() {
        use zcash_client_backend::data_api::{Account, WalletRead};
        let dir = tempfile::tempdir().unwrap();
        let reg = registry(dir.path(), Some("http://127.0.0.1:1"));
        let hot = reg.config_for("hot");
        assert!(crate::wstore::uses_lean(&hot));
        let network = hot.chain.network();
        std::fs::create_dir_all(&hot.datadir).unwrap();
        let seed = SecretVec::new(vec![9u8; 32]);
        let mut db = wallet::open(&hot.wallet_db_path(), network).unwrap();
        wallet::init_or_migrate(&mut db, Some(&seed)).unwrap();
        wallet::create_account(&mut db, &seed, &birthday()).unwrap();
        let id = wallet::default_account(&db).unwrap();
        let own =
            crate::wallet::UfvkText::text(db.get_account(id).unwrap().unwrap().ufvk().unwrap(), &network).unwrap();
        drop(db);

        let other =
            zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, &[7u8; 32], zip32::AccountId::ZERO).unwrap();
        let other = other.to_unified_full_viewing_key().encode(&network).unwrap();
        let store_with = |ufvk: &str| {
            let base = reg.config_for(DEFAULT);
            let path = crate::wstore::lean_db_path(&base);
            let _ = std::fs::remove_file(&path);
            let mut lean = crate::wstore::open_lean(&base).unwrap();
            lean.add_account(crate::lean::AccountRow {
                id: 1,
                name: Some(crate::wstore::owner_name("hot")),
                ufvk: ufvk.to_string(),
                birthday: 280_000,
                seed_fingerprint: None,
                zip32_index: None,
            })
            .unwrap();
            crate::wstore::LeanHandle::own(lean).follower("hot")
        };
        let e = join_node_store(&hot, &store_with(&other)).await.unwrap_err();
        assert!(format!("{e:#}").contains("different viewing key"), "{e:#}");
        join_node_store(&hot, &store_with(&own)).await.expect("its own account");
        assert!(check_same_account("wallet/hot", Some(&own), None).is_err(), "a wallet with no key yet");
    }

    /// While a wallet that shares the node store is opened and waits for that
    /// store (the scanner has it), calls to the other wallets go on.
    #[tokio::test]
    async fn opening_a_wallet_does_not_hold_up_the_others() {
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let reg = registry(dir.path(), Some("http://127.0.0.1:1"));
        let hot = reg.config_for("hot");
        make_seeded(&hot, "hot", &birthday(), "a passphrase of the test").unwrap();
        let network = hot.chain.network();
        let ufvk = {
            use zcash_client_backend::data_api::{Account, WalletRead};
            let db = wallet::open(&hot.wallet_db_path(), network).unwrap();
            let id = wallet::default_account(&db).unwrap();
            crate::wallet::UfvkText::text(db.get_account(id).unwrap().unwrap().ufvk().unwrap(), &network).unwrap()
        };
        let mut lean = crate::wstore::open_lean(&reg.config_for(DEFAULT)).unwrap();
        lean.add_account(crate::lean::AccountRow {
            id: 1,
            name: Some(crate::wstore::owner_name("hot")),
            ufvk,
            birthday: 280_000,
            seed_fingerprint: None,
            zip32_index: None,
        })
        .unwrap();
        let handle = crate::wstore::LeanHandle::own(lean);
        *reg.node_store.lock().unwrap() = Some((handle.clone(), Default::default()));
        let opening = tokio::spawn({
            let reg = Arc::clone(&reg);
            async move { reg.load("hot").await.map(|_| ()) }
        });
        let scanner = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let scanner = handle.store.lock().await;
                if reg.loading.try_lock().is_err() {
                    return scanner;
                }
                assert!(!opening.is_finished(), "opened before the store could be taken");
                drop(scanner);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the wallet is being opened");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!opening.is_finished());
        tokio::time::timeout(Duration::from_secs(2), reg.get("hot")).await.expect("another call goes on");
        drop(scanner);
        opening.await.unwrap().unwrap();
        assert!(reg.get("hot").await.is_some());
        reg.shutdown().await;
    }
}
