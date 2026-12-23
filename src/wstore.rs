//! Wallet storage behind the RPCs: the SDK store or the lean store.
//!
//! Next to its own node (`node_rpc`), a wallet keeps its notes, addresses,
//! UTXOs and history in the lean store (`lean.sqlite`, see `lean.rs`). Behind a
//! lightwalletd server it keeps the SDK store (`wallet.sqlite`): the lean
//! store's spend-time witnesses ask the backend for shard roots and tree
//! states, which a remote server should not learn about. `wallet_store =
//! "sdk"` keeps the SDK store next to a node too.
//!
//! RPC handlers call [`with`] (reads and retryable writes) or [`with_once`]
//! (sends) with a closure over [`WalletOps`]; the SDK store is opened per call
//! as before, the lean store is shared with the sync task behind a lock.

use std::collections::HashMap;
use std::path::PathBuf;

use crate::net::Network;
use anyhow::{Result, anyhow};
use rusqlite::OptionalExtension;
use secrecy::SecretVec;
use zcash_client_backend::data_api::wallet::input_selection::LockFilter;
use zcash_client_backend::data_api::wallet::{ConfirmationsPolicy, TargetHeight};
use zcash_client_backend::data_api::{CoinbaseFilter, InputSource, WalletRead};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::Zatoshis;
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::keys::{NonHardenedChildIndex, TransparentKeyScope};

use crate::config::Config;
use crate::history::{Entry, Filter};
use crate::lean::{SharedStore, Store};
use crate::lean_db::{LeanAccountId, LeanDb, LeanNoteRef};
use crate::send::{Job, Prepared, SendError, Signed};
use crate::wallet;

/// The default wallet's account in a node store it created.
pub const LEAN_ACCOUNT: u32 = 0;

/// The account name of named wallet `name` in the shared node store. Wallet
/// names cannot contain '/', so these never clash with "default".
pub fn owner_name(wallet: &str) -> String {
    if wallet == wallet::DEFAULT_ACCOUNT { wallet.to_string() } else { format!("wallet/{wallet}") }
}

pub type Receivers = HashMap<TransparentAddress, (TransparentKeyScope, NonHardenedChildIndex)>;

/// A spendable transparent output for `listunspent`.
pub struct UtxoRow {
    pub txid: String,
    pub vout: u32,
    pub address: TransparentAddress,
    pub value: Zatoshis,
    pub confirmations: u32,
    pub coinbase: bool,
}

/// What the RPCs need from a wallet store.
pub trait WalletOps {
    fn has_account(&self) -> Result<bool>;
    fn ufvk(&self) -> Result<Option<UnifiedFullViewingKey>>;
    /// Height the wallet has fully scanned to.
    fn scanned_height(&self) -> Result<Option<u32>>;
    /// Height a send's inputs and anchor are chosen at (the block after it
    /// is the proposal's target).
    fn select_tip(&self) -> Result<Option<u32>> {
        self.scanned_height()
    }
    /// Height the wallet's history is complete to: nothing will be added to
    /// it at or below this height, short of a reorg.
    fn history_height(&self) -> Result<Option<u32>> {
        self.scanned_height()
    }
    /// The node's tip as of the last sync pass. A wallet below it, or one
    /// that does not know it yet, is still catching up.
    fn node_tip(&self) -> Result<Option<u32>>;
    /// Identifies this wallet's store and account: it changes when the
    /// store is rebuilt (deleted and synced again, moved to the node store)
    /// or the account replaced, so an event scan's cursor from before is not
    /// trusted (see `notify::scan_floor`).
    fn scan_token(&self) -> Result<i64>;
    fn block_hash_hex(&self, height: u32) -> Result<Option<String>>;
    /// The highest block at or below `height` whose hash the wallet knows,
    /// for a checkpoint (`listsinceblock`'s `lastblock`).
    fn known_block_at_or_below(&self, height: u32) -> Result<Option<(u32, String)>> {
        Ok(self.block_hash_hex(height)?.map(|h| (height, h)))
    }
    fn height_of_block(&self, display_hash: &str) -> Result<Option<u32>>;
    fn balances(&self, policy: ConfirmationsPolicy) -> Result<wallet::Balances>;
    /// zcashd's `z_gettotalbalance` sums in zatoshis, (transparent, private):
    /// every unspent output with at least `minconf` confirmations (0: also
    /// unmined ones). `None` where the store cannot tell (the SDK store).
    fn total_balance(&self, _minconf: u32) -> Result<Option<(u64, u64)>> {
        Ok(None)
    }
    /// Transactions recorded for this wallet (`getwalletinfo.txcount`): one
    /// indexed count, never a walk of the history.
    fn tx_count(&self) -> Result<u64> {
        Ok(0)
    }
    /// The node's chain tip, for ZIP 219's decision on Sapling receivers in
    /// the addresses this call hands out while the store has no tip yet.
    fn set_node_tip(&mut self, tip: u32);
    /// The lowest shielded and transparent index the next new address may
    /// take (one past the highest this wallet ever issued, from zipherd's
    /// service database): a rebuilt store does not issue an address again.
    fn set_address_floor(&mut self, _shielded: u128, _transparent: u32) {}
    /// One past the highest shielded and transparent index this wallet has
    /// issued, for the service database ([`Self::set_address_floor`]).
    fn address_marks(&self) -> Result<(u128, u32)> {
        Ok((0, 0))
    }
    fn new_address(&mut self) -> Result<String>;
    fn new_transparent_address(&mut self) -> Result<String>;
    /// While history lags the scan (node store), the deposit address the next
    /// transparent address would be, and the scanned height: whether it was
    /// paid is checked with the node first (a payment already spent shows
    /// only in history, which may not have reached it). `None` otherwise.
    fn next_transparent_candidate(&mut self) -> Result<Option<(String, u32)>> {
        Ok(None)
    }
    /// The node has history for `address`: mark it used (not handed out).
    fn mark_transparent_used(&mut self, _address: &str) -> Result<()> {
        Ok(())
    }
    /// A post-quantum (Bonsai) address, issued from the unlocked seed (node store).
    fn new_pq_address(&mut self, seed: &SecretVec<u8>) -> Result<String>;
    /// The post-quantum mining address (Bonsai key 0, reused by consent;
    /// node store): `z_getaddressforaccount 0 ["pq"]`.
    fn pq_mining_address(
        &mut self,
        _seed: Option<&SecretVec<u8>>,
        _profile: Option<zakura_pq_keys::PqProfile>,
        _allow_reuse: bool,
    ) -> Result<String> {
        anyhow::bail!("post-quantum addresses need the node store")
    }
    /// `z_getaddressforaccount`: an address of `kind` at `index` (or the next
    /// valid one), or the next unused one; with its index and receiver types.
    fn address_for_account(
        &mut self,
        kind: crate::parity_rpc::AddressKind,
        index: Option<u128>,
    ) -> Result<(String, u128, Vec<&'static str>)>;
    /// Shielded/Unified Addresses handed out (encoded).
    fn handed_out_addresses(&self) -> Result<Vec<String>>;
    /// Whether the shielded or Unified Address `address` is this wallet's,
    /// and in which scope: made of the account's receivers at one
    /// diversifier index ([`crate::lean_addr::own_index`], so an address
    /// another wallet issued from the same seed counts without an import),
    /// or one of [`Self::handed_out_addresses`] (post-quantum addresses).
    /// Transparent addresses are [`Self::transparent_receivers`]'s.
    fn owns_shielded(&self, network: &Network, address: &str) -> Result<Option<zip32::Scope>> {
        if let Some(parsed) = wallet::decode_address(network, address) {
            if matches!(parsed, zcash_keys::address::Address::Transparent(_)) {
                return Ok(None);
            }
            if let Some(ufvk) = self.ufvk()?
                && let Some((_, scope)) = crate::lean_addr::own_index(&ufvk, &parsed)
            {
                return Ok(Some(scope));
            }
        }
        Ok(self.handed_out_addresses()?.iter().any(|a| a == address).then_some(zip32::Scope::External))
    }
    /// Record Unified Addresses another wallet handed out for this wallet's
    /// key (`zipherd_importaddresses`, node store).
    fn import_addresses(&mut self, _addresses: &[String]) -> Result<crate::lean_addr::ImportedAddresses> {
        Err(anyhow!("importing handed-out addresses needs the node store (wallet_store = \"sdk\" keeps its own)"))
    }
    fn transparent_receivers(&self) -> Result<Receivers>;
    fn history(&self, filter: Filter<'_>) -> Result<Vec<Entry>>;
    /// `listtransactions`' page: the `count` entries before the newest
    /// `skip`, oldest first.
    fn history_page(&self, skip: usize, count: usize) -> Result<Vec<Entry>> {
        let all = self.history(Filter::All)?;
        let end = all.len().saturating_sub(skip);
        Ok(all[end.saturating_sub(count)..end].to_vec())
    }
    fn raw_tx(&self, txid: &[u8]) -> Result<Option<Vec<u8>>>;
    fn tx_height(&self, txid: &TxId) -> Result<Option<u32>>;
    /// Whether the wallet recorded `txid` (one of its own transactions).
    fn has_tx(&self, txid: &TxId) -> Result<bool>;
    /// Mined transparent outputs at `addrs` with at least `minconf` confirmations.
    fn spendable_utxos(&mut self, addrs: &[TransparentAddress], minconf: u32) -> Result<Vec<UtxoRow>>;
    /// Build `job` as far as the store is needed ([`Prepared::finish`] proves
    /// and signs it without the store).
    fn prepare(
        &mut self,
        seed: &SecretVec<u8>,
        sapling_params: &std::path::Path,
        job: Job,
    ) -> Result<Prepared, SendError>;
    /// What [`Self::still_valid`] compares against, taken when preparing.
    fn generation(&self) -> u64 {
        0
    }
    /// Whether a transaction prepared at `generation` can still be recorded:
    /// nothing it spends was spent or held meanwhile, its anchor still stands
    /// (node store, whose lock is released while proving; see `spend_guard`).
    fn still_valid(&self, _generation: u64, _signed: &Signed) -> Result<(), SendError> {
        Ok(())
    }
    /// Check the store's tree roots at `height` against the node's (lean store;
    /// the SDK store checks its own anchors).
    fn check_anchor(&mut self, height: u32, node: &zcash_client_backend::data_api::chain::ChainState) -> Result<()>;
    /// Record a signed transaction as ours (before it is broadcast).
    fn commit(&mut self, signed: Signed) -> Result<(), SendError>;
    /// Prepare an unsigned PCZT for an external signer (node store); it is
    /// proved without the store ([`crate::pczt_wallet::prove_unsigned`]).
    fn prepare_unsigned(&mut self, _job: Job, _expiry_blocks: u32) -> Result<crate::pczt_wallet::Unproved, SendError> {
        Err(SendError::new(crate::rpc::code::WALLET_ERROR, "Offline signing needs the node store"))
    }
    /// [`Self::prepare_unsigned`] for a dry run: nothing it reserves (change
    /// addresses) is marked handed out.
    fn dry_run_unsigned(&mut self, job: Job, expiry_blocks: u32) -> Result<crate::pczt_wallet::Unproved, SendError> {
        self.prepare_unsigned(job, expiry_blocks)
    }
    /// Hold the inputs of a proved unsigned PCZT prepared at `generation`,
    /// once nothing it spends was spent or held meanwhile (node store).
    fn hold_unsigned(&mut self, _generation: u64, _u: &crate::pczt_wallet::Unsigned) -> Result<(), SendError> {
        Err(SendError::new(crate::rpc::code::WALLET_ERROR, "Offline signing needs the node store"))
    }
    /// Drop a send the node refused as invalid (unknown anchor) and does not
    /// hold, releasing its inputs (node store). `false` where the store cannot:
    /// the SDK store keeps them held until the transaction expires.
    ///
    /// `log_state` is the send's state in zipherd's send log: nothing happens
    /// unless it is `invalid`.
    fn drop_dead_send(&mut self, _txid: &TxId, _log_state: &str) -> Result<bool> {
        Ok(false)
    }
    /// Undo [`Self::drop_dead_send`] for a send that can be mined again: hold
    /// its inputs again (node store).
    fn revive_send(&mut self, _raw: &[u8]) -> Result<()> {
        Ok(())
    }
    /// Hold what a committed send of ours spends, from its recorded bytes
    /// (node store), at startup for a send an interruption left unconfirmed:
    /// a store written by an older build could have recorded the send without
    /// its holds. Returns the inputs held. The SDK store records both in one
    /// transaction.
    fn hold_inputs(&mut self, _txid: &TxId) -> Result<usize> {
        Ok(0)
    }
    /// Release what a send of ours spends that the node refused for good on
    /// its first broadcast (node store), and stop counting it as ours unmined.
    /// Returns the inputs released.
    fn discard_refused(&mut self, _txid: &TxId) -> Result<usize> {
        Ok(0)
    }
    /// Prepare a replacement for the invalid sends `family` (txid, raw bytes;
    /// every unexpired transaction of the payment, each checked `invalid` in
    /// the send log by the caller under this store's lock): their inputs are
    /// released and spent first, those most of them spend first of all (node
    /// store). As [`Self::prepare`], it is proved without the store. The
    /// caller must still check that the result spends an input of each.
    fn prepare_replacement(
        &mut self,
        _seed: &SecretVec<u8>,
        _sapling_params: &std::path::Path,
        _job: Job,
        _family: &[(TxId, Vec<u8>)],
    ) -> Result<Prepared, SendError> {
        Err(SendError::new(crate::rpc::code::WALLET_ERROR, "Replacing an invalid send needs the node store"))
    }
    /// Release the inputs an unsent PCZT held.
    fn release_unsigned(&mut self, _txid: &TxId) -> Result<usize> {
        Err(anyhow!("offline signing needs the node store"))
    }
    /// The wallet's miner address (derived from its viewing key, the same
    /// after a restore); `None` without an Orchard viewing key.
    fn miner_address(&self, network: Network) -> Result<Option<String>> {
        Ok(self.ufvk()?.and_then(|k| crate::mining::miner_ua(&k, network)))
    }
    /// This wallet's keys, as a PCZT summary reads them.
    fn pczt_owner(&self) -> Result<crate::offline::Owner> {
        Err(anyhow!("offline signing needs the node store"))
    }
    /// Whether [`WalletOps::unspent_notes`] answers (the node store).
    fn lists_notes(&self) -> bool {
        false
    }
    /// Unspent shielded notes (`z_listunspent`, `listunspent`) and the height
    /// their confirmations count from (node store).
    fn unspent_notes(&mut self, _filter: &crate::lean_n::NoteFilter) -> Result<(u32, Vec<crate::lean_n::NoteRow>)> {
        Err(anyhow!("listing shielded notes needs the node store (wallet_store = \"sdk\" does not list them)"))
    }
    /// Outputs to the wallet in transactions not mined yet that can still
    /// be (`listunspent` with `minconf` 0, node store; the SDK store lists
    /// none). Shielded ones at the address the note listings would give.
    fn unmined_outputs(&mut self) -> Result<Vec<crate::lean_m::UnminedOutput>> {
        Ok(vec![])
    }
    /// The key the received-by-address RPCs match `address` by, when it is
    /// made of this wallet's shielded receivers at one diversifier index (any
    /// form of it maps to one string, see `lean_addr`); `None` for any other
    /// address, which is its own key. The SDK store matches strings exactly.
    fn receipt_key(&self, _address: &str) -> Result<Option<String>> {
        Ok(None)
    }
    /// Aggregates over the unspent notes (`zipherd_notesummary`, node store).
    fn note_summary(&mut self, _policy: ConfirmationsPolicy) -> Result<crate::lean_n::NoteSummary> {
        Err(anyhow!("the note summary needs the node store (wallet_store = \"sdk\" does not keep it)"))
    }
    /// The account's coinholder voting notes at `snapshot` (Ironwood, held
    /// at the end of that block). With the snapshot tree's `size`, each with
    /// its witness, for casting a vote (node store).
    fn voting_notes(&mut self, _snapshot: u32, _size: Option<u64>) -> Result<crate::vote_cast::SnapshotNotes> {
        Err(anyhow!("coinholder voting needs the node store (wallet_store = \"sdk\" is not supported)"))
    }
    /// `z_listreceivedbyaddress`: what was received at `address` (any form
    /// of it), spent or not; `None` when it is not this wallet's (node store).
    fn received_at(&mut self, _address: &str, _minconf: u32) -> Result<Option<Vec<crate::lean_v::Received>>> {
        Err(anyhow!("z_listreceivedbyaddress needs the node store (wallet_store = \"sdk\" does not keep it)"))
    }
    /// `z_viewtransaction`: this wallet's spends and readable shielded
    /// outputs of `txid`; `None` when it is not this wallet's (node store).
    fn view_transaction(&mut self, _txid: &TxId) -> Result<Option<crate::lean_v::TxView>> {
        Err(anyhow!("z_viewtransaction needs the node store (wallet_store = \"sdk\" does not keep it)"))
    }
    /// `z_getnotescount`: notes per pool (Sapling, Orchard, Ironwood) in
    /// transactions with `minconf` confirmations, spent or not (node store).
    fn notes_count(&mut self, _minconf: u32) -> Result<[u64; 3]> {
        Err(anyhow!("z_getnotescount needs the node store (wallet_store = \"sdk\" does not keep it)"))
    }
    /// `z_getbalanceforaccount`: spendable value per pool (node store).
    fn spendable_totals(&mut self, _minconf: u32) -> Result<crate::lean_v::PoolTotals> {
        Err(anyhow!("z_getbalanceforaccount needs the node store (wallet_store = \"sdk\" does not keep it)"))
    }
    /// `listaddresses` (node store).
    fn address_inventory(&mut self) -> Result<crate::lean_v::Inventory> {
        Err(anyhow!("listaddresses needs the node store (wallet_store = \"sdk\" does not keep it)"))
    }
    /// `lockunspent`: lock or unlock transparent outputs for input selection
    /// (`None`: unlock every one), in memory (node store).
    fn lock_utxos(&mut self, _outpoints: Option<&[(crate::lean::Bytes32, u32)]>, _unlock: bool) -> Result<()> {
        Err(anyhow!("lockunspent needs the node store (wallet_store = \"sdk\" does not support it)"))
    }
    /// `listlockunspent` (node store).
    fn locked_utxos(&mut self) -> Result<Vec<(crate::lean::Bytes32, u32)>> {
        Err(anyhow!("listlockunspent needs the node store (wallet_store = \"sdk\" does not support it)"))
    }
}

/// The wallet is still catching up after moving to the lean store: balances
/// and history would be incomplete, so they are refused (Bitcoin Core's -28)
/// rather than reported low.
#[derive(Debug)]
pub struct Warmup(pub String);

impl std::fmt::Display for Warmup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Warmup {}

/// Which store a wallet uses.
#[derive(Clone)]
pub enum Backend {
    Sdk,
    Lean(LeanHandle),
}

/// A wallet's view of a node store: the store (possibly shared with other
/// wallets, one account each), which account is this wallet's, and whether
/// this wallet's sync task is the one that scans it.
#[derive(Clone)]
pub struct LeanHandle {
    pub store: SharedStore,
    /// The name of this wallet's account row (see [`owner_name`]).
    pub owner: String,
    /// This wallet's sync task scans the store; the others follow it.
    pub scanner: bool,
    /// Bumped by the scanner after every pass, so the wallets following it
    /// look for new events at once.
    pub passes: std::sync::Arc<tokio::sync::watch::Sender<u64>>,
    /// Taken to check the next transparent deposit address with the node and
    /// issue it in one turn (`rpc::issue_transparent`), so two requests
    /// cannot both pass the check of one address and issue the next.
    pub taddr_issue: std::sync::Arc<tokio::sync::Mutex<()>>,
}

impl LeanHandle {
    /// A store this wallet scans itself.
    pub fn own(store: Store) -> Self {
        Self {
            store: std::sync::Arc::new(tokio::sync::Mutex::new(store)),
            owner: wallet::DEFAULT_ACCOUNT.to_string(),
            scanner: true,
            passes: std::sync::Arc::new(tokio::sync::watch::channel(0).0),
            taddr_issue: Default::default(),
        }
    }

    /// Wallet `name`'s view of the store `self` scans.
    pub fn follower(&self, name: &str) -> Self {
        Self {
            store: self.store.clone(),
            owner: owner_name(name),
            scanner: false,
            passes: self.passes.clone(),
            taddr_issue: self.taddr_issue.clone(),
        }
    }
}

impl Backend {
    pub fn lean(&self) -> Option<&SharedStore> {
        self.handle().map(|h| &h.store)
    }
    pub fn handle(&self) -> Option<&LeanHandle> {
        match self {
            Backend::Lean(h) => Some(h),
            Backend::Sdk => None,
        }
    }
}

pub fn lean_db_path(config: &Config) -> PathBuf {
    config.datadir.join("lean.sqlite")
}

/// Whether `config` keeps this wallet in the lean store.
pub fn uses_lean(config: &Config) -> bool {
    matches!(config.backend, crate::config::BackendConfig::Node { .. }) && !config.wallet_store_sdk
}

/// Open the lean store for a wallet. A wallet that so far only has the SDK
/// store (`wallet.sqlite`) is migrated: its account's viewing key and birthday
/// are copied into a new lean store, which then scans from the birthday. The
/// SDK store is left untouched.
pub fn open_lean(config: &Config) -> Result<Store> {
    if let crate::config::BackendConfig::Node { url, .. } = &config.backend
        && reqwest::Url::parse(url).is_ok_and(|u| !crate::node_rpc::host_is_local(&u))
    {
        tracing::warn!(
            "the node at {url} is not on this machine or private network: it sees which transparent addresses and \
             transactions belong to this wallet (UTXO, history and transaction lookups). Run the node yourself."
        );
    }
    let path = lean_db_path(config);
    let mut store = Store::open(&path)?;
    store.rebroadcast = false; // the service's send log rebroadcasts
    store.raw_all = config.store_raw_all;
    prepare_store(&mut store, &config.chain.network())?;
    if store.accounts.is_empty() && config.wallet_db_path().exists() {
        let network = config.chain.network();
        let db = wallet::open(&config.wallet_db_path(), network)?;
        if wallet::has_account(&db)? {
            use zcash_client_backend::data_api::Account;
            let id = wallet::default_account(&db)?;
            let account = db.get_account(id)?.ok_or_else(|| anyhow!("account missing"))?;
            let ufvk = account.ufvk().ok_or_else(|| anyhow!("account has no full viewing key"))?;
            let birthday = u32::from(db.get_account_birthday(id)?);
            // Until the lean store has scanned as far as the SDK store had,
            // balances and history are refused rather than reported low.
            let reached = wallet::fully_scanned_height(&db)?.map(u32::from);
            let derivation = account.source().key_derivation();
            store.add_account(crate::lean::AccountRow {
                id: LEAN_ACCOUNT,
                name: Some(wallet::DEFAULT_ACCOUNT.into()),
                ufvk: crate::wallet::UfvkText::text(ufvk, &network)?,
                birthday,
                seed_fingerprint: derivation.map(|d| d.seed_fingerprint().to_bytes()),
                zip32_index: derivation.map(|d| u32::from(d.account_index())),
            })?;
            if let Some(h) = reached {
                store.conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('warmup_until', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    [h],
                )?;
            }
            match import_from_sdk(&mut store, config, LEAN_ACCOUNT) {
                Ok((uas, taddrs, sends)) => tracing::info!(
                    "created the node store from the SDK wallet ({uas} handed-out addresses, {taddrs} transparent \
                     addresses, {sends} recorded sends); it scans from height {birthday}"
                ),
                Err(e) => tracing::warn!(
                    "created the node store from the SDK wallet's viewing key (birthday {birthday}), but could not \
                     copy its address book and send records: {e:#}"
                ),
            }
        }
    }
    Ok(store)
}

/// Version of the rules that classify stored outputs (receive, send, change).
/// 2: a payment to one of our own shielded addresses is a send and a
/// receive, not change. 3: a transaction of only change (shielding,
/// consolidation) shows its fee as a send of 0.
const HISTORY_RULES: u32 = 3;

/// Bring a store from an earlier build up to date: classify its history again
/// under the current rules while the raw bytes are still there, then drop
/// those `store_raw_txs` does not keep.
pub(crate) fn prepare_store(store: &mut Store, network: &Network) -> Result<()> {
    reclassify_history(store, network)?;
    // Before the wallet takes any call.
    store.rehold_sends(network)?;
    let freed = store.free_raw()?;
    if freed > 0 {
        tracing::info!(
            "dropped the raw bytes of {freed} mined transactions (store_raw_txs = \"own\"; the node gives them back \
             when needed); the file keeps its size until vacuumed (see README, \"Store size\")"
        );
    }
    Ok(())
}

/// Classify stored transactions again once after the rules changed (those
/// without raw bytes are fetched again, see `Store::reapply_history`).
fn reclassify_history(store: &mut Store, network: &Network) -> Result<()> {
    let have: u32 =
        store.conn.query_row("SELECT value FROM meta WHERE key = 'history_rules'", [], |r| r.get(0)).unwrap_or(1);
    if have >= HISTORY_RULES {
        return Ok(());
    }
    if !store.accounts.is_empty() {
        let n = store.reapply_history(network, u32::MAX)?;
        tracing::info!("classified {n} stored transactions again (history rules {have} -> {HISTORY_RULES})");
    }
    store.conn.execute(
        "INSERT INTO meta(key, value) VALUES ('history_rules', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [HISTORY_RULES],
    )?;
    Ok(())
}

/// Copy from the SDK store what the chain cannot give back: the Unified
/// Addresses handed out (so receives keep their exact address), which deposit
/// addresses were handed out (the restore-horizon guard), and the recorded
/// sends with the exact requested addresses and memos (outgoing keys cannot
/// recover every output, e.g. a Sapling output of an Orchard-funded send).
/// Reads the SDK database read-only; nothing in it changes.
/// (diversifier index big-endian, address, transparent child index, exposed at)
type SdkAddress = (Vec<u8>, String, Option<u32>, Option<u32>);
/// (txid, pool, output index, address, value, memo)
type SdkSend = (Vec<u8>, u8, u32, String, i64, Option<Vec<u8>>);

pub(crate) fn import_from_sdk(store: &mut Store, config: &Config, account_id: u32) -> Result<(usize, usize, usize)> {
    let network = config.chain.network();
    let sdk = crate::history::open_read_only(&config.wallet_db_path())?;
    // Handed-out addresses (external scope). The SDK stores the diversifier
    // index big-endian; the lean store keys it little-endian.
    let rows: Vec<SdkAddress> = sdk
        .prepare(
            "SELECT diversifier_index_be, address, transparent_child_index, exposed_at_height
             FROM addresses WHERE key_scope = 0 ORDER BY transparent_child_index, diversifier_index_be",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let (mut uas, mut taddrs) = (0, 0);
    for (be, address, child, exposed) in rows {
        if let Some(at) = exposed {
            if address.starts_with('u') && be.len() == 11 {
                let mut le: [u8; 11] = be.as_slice().try_into().expect("checked");
                le.reverse();
                store.remember_ua(account_id, &zip32::DiversifierIndex::from(le), &address)?;
                uas += 1;
            }
            if let Some(i) = child
                && store.import_exposed(&network, account_id, crate::lean_t::EXTERNAL, i, at)?
            {
                taddrs += 1;
            }
        }
    }
    // Recorded sends to other wallets: exact addresses, values and memos.
    let account: Vec<u8> = sdk.query_row("SELECT uuid FROM accounts LIMIT 1", [], |r| r.get(0))?;
    let sends: Vec<SdkSend> = sdk
        .prepare(
            "SELECT txid, output_pool, output_index, to_address, value, memo FROM v_tx_outputs
             WHERE from_account_uuid = ?1 AND to_account_uuid IS NULL AND to_address IS NOT NULL AND is_change = 0",
        )?
        .query_map([&account], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let n = sends.len();
    {
        let t = store.conn.unchecked_transaction()?;
        {
            let mut q = t.prepare_cached(
                "INSERT OR IGNORE INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for (txid, pool, idx, address, value, memo) in &sends {
                let memo = memo.as_deref().and_then(crate::lean_h::meaningful_memo);
                q.execute(rusqlite::params![txid, pool, idx, account_id, crate::lean_h::SEND, address, value, memo])?;
            }
        }
        t.commit()?;
    }
    Ok((uas, taddrs, n))
}

/// A stable 64-bit digest of `parts`.
fn token_of(parts: &[&[u8]]) -> i64 {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    i64::from_le_bytes(h.finalize()[..8].try_into().expect("8 bytes"))
}

/// Run `f` on the wallet's store, retrying a busy SDK database.
pub async fn with<T, F>(config: &Config, backend: &Backend, f: F) -> Result<T>
where
    T: Send + 'static,
    F: Fn(&mut dyn WalletOps) -> Result<T> + Send + 'static,
{
    let network = config.chain.network();
    match backend {
        Backend::Lean(h) => {
            let mut guard = h.store.clone().lock_owned().await;
            let owner = h.owner.clone();
            tokio::task::spawn_blocking(move || {
                let account = guard.account_of(&owner);
                f(&mut LeanOps { store: &mut guard, network, account })
            })
            .await?
        }
        Backend::Sdk => {
            let path = config.wallet_db_path();
            tokio::task::spawn_blocking(move || {
                wallet::retry_busy(
                    |e: &anyhow::Error| format!("{e:#}"),
                    || {
                        let mut ops = SdkOps::open(path.clone(), network)?;
                        f(&mut ops)
                    },
                )
            })
            .await?
        }
    }
}

/// Run `f` once (no retry), for sends that handle their own retries.
pub async fn with_once<T, F>(config: &Config, backend: &Backend, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&mut dyn WalletOps) -> Result<T> + Send + 'static,
{
    let network = config.chain.network();
    match backend {
        Backend::Lean(h) => {
            let mut guard = h.store.clone().lock_owned().await;
            let owner = h.owner.clone();
            tokio::task::spawn_blocking(move || {
                let account = guard.account_of(&owner);
                f(&mut LeanOps { store: &mut guard, network, account })
            })
            .await?
        }
        Backend::Sdk => {
            let path = config.wallet_db_path();
            tokio::task::spawn_blocking(move || {
                let mut ops = SdkOps::open(path, network)?;
                f(&mut ops)
            })
            .await?
        }
    }
}

// ---------------------------------------------------------------------------
// SDK store

pub struct SdkOps {
    pub db: wallet::Db,
    path: PathBuf,
    network: Network,
    /// See [`WalletOps::set_node_tip`].
    node_tip: Option<u32>,
}

impl SdkOps {
    pub fn open(path: PathBuf, network: Network) -> Result<Self> {
        Ok(SdkOps { db: wallet::open(&path, network)?, path, network, node_tip: None })
    }

    fn account(&self) -> Result<zcash_client_sqlite::AccountUuid> {
        wallet::default_account(&self.db)
    }

    fn history_conn(&self) -> Result<rusqlite::Connection> {
        crate::history::open_read_only(&self.path)
    }
}

impl WalletOps for SdkOps {
    fn has_account(&self) -> Result<bool> {
        wallet::has_account(&self.db)
    }
    fn ufvk(&self) -> Result<Option<UnifiedFullViewingKey>> {
        use zcash_client_backend::data_api::Account;
        let id = self.account()?;
        Ok(self.db.get_account(id)?.and_then(|a| a.ufvk().cloned()))
    }
    fn scanned_height(&self) -> Result<Option<u32>> {
        Ok(wallet::fully_scanned_height(&self.db)?.map(u32::from))
    }
    /// The SDK store holds one wallet: every transaction it recorded.
    fn tx_count(&self) -> Result<u64> {
        Ok(self.history_conn()?.query_row("SELECT COUNT(*) FROM transactions", [], |r| r.get(0))?)
    }
    /// The chain tip the SDK store was last told about.
    fn node_tip(&self) -> Result<Option<u32>> {
        Ok(self.db.chain_height()?.map(u32::from))
    }
    /// The account's UUID: a new one whenever the wallet is created again.
    fn scan_token(&self) -> Result<i64> {
        let id = self.account()?;
        let birthday = u32::from(self.db.get_account_birthday(id)?);
        Ok(token_of(&[b"sdk", id.expose_uuid().as_bytes(), &birthday.to_le_bytes()]))
    }
    fn block_hash_hex(&self, height: u32) -> Result<Option<String>> {
        crate::history::block_hash_at(&self.history_conn()?, height)
    }
    fn height_of_block(&self, display_hash: &str) -> Result<Option<u32>> {
        crate::history::height_of_block(&self.history_conn()?, display_hash)
    }
    fn balances(&self, policy: ConfirmationsPolicy) -> Result<wallet::Balances> {
        wallet::balances(&self.db, policy)
    }
    fn set_node_tip(&mut self, tip: u32) {
        self.node_tip = Some(tip);
    }
    fn new_address(&mut self) -> Result<String> {
        wallet::new_address(&mut self.db, self.network, self.node_tip)
    }
    fn new_transparent_address(&mut self) -> Result<String> {
        wallet::new_transparent_address(&mut self.db, self.network)
    }
    fn new_pq_address(&mut self, _: &SecretVec<u8>) -> Result<String> {
        anyhow::bail!("post-quantum addresses need the node store")
    }
    fn address_for_account(
        &mut self,
        kind: crate::parity_rpc::AddressKind,
        index: Option<u128>,
    ) -> Result<(String, u128, Vec<&'static str>)> {
        use crate::parity_rpc::{AddressKind, check_index, div_u128, receiver_types};
        use zcash_client_backend::data_api::WalletWrite;
        check_index(kind, index)?;
        let account = self.account()?;
        let (request, bare_t) = match kind {
            AddressKind::Transparent => (wallet::TRANSPARENT_REQUEST, true),
            AddressKind::Unified { request, .. } => (request, false),
        };
        let request =
            crate::parity_rpc::zip219(&self.network, wallet::address_height(&self.db, self.node_tip)?, request)?;
        let (ua, j) = match index {
            None => self
                .db
                .get_next_available_address(account, request)
                .map_err(|e| anyhow!("generating address: {e}"))?
                .ok_or_else(|| anyhow!("account cannot generate this address"))?,
            Some(j) => {
                let ufvk = self.ufvk()?.ok_or_else(|| anyhow!("account has no viewing key"))?;
                let start = zip32::DiversifierIndex::try_from(j).map_err(|_| anyhow!("bad diversifier index"))?;
                let (_, found) = ufvk.find_address(start, request).map_err(|e| anyhow!("generating address: {e}"))?;
                let ua = self
                    .db
                    .get_address_for_index(account, found, request)
                    .map_err(|e| anyhow!("generating address: {e}"))?
                    .ok_or_else(|| anyhow!("no address at index {j}"))?;
                (ua, found)
            }
        };
        let encoded = if bare_t {
            let t = ua.transparent().ok_or_else(|| anyhow!("generated address has no transparent receiver"))?;
            zcash_keys::address::Address::Transparent(*t).encode(&self.network)
        } else {
            ua.encode(&self.network)
        };
        let types = receiver_types(&self.network, &encoded);
        Ok((encoded, div_u128(&j), types))
    }
    fn handed_out_addresses(&self) -> Result<Vec<String>> {
        let account = self.account()?;
        Ok(self.db.list_addresses(account)?.iter().map(|i| i.address().encode(&self.network)).collect())
    }
    fn transparent_receivers(&self) -> Result<Receivers> {
        wallet::transparent_receivers(&self.db, self.account()?)
    }
    fn history(&self, filter: Filter<'_>) -> Result<Vec<Entry>> {
        let account = self.account()?;
        crate::history::entries(&self.history_conn()?, account.expose_uuid().as_bytes(), filter)
    }
    fn raw_tx(&self, txid: &[u8]) -> Result<Option<Vec<u8>>> {
        let account = self.account()?;
        crate::history::raw_tx(&self.history_conn()?, account.expose_uuid().as_bytes(), txid)
    }
    fn tx_height(&self, txid: &TxId) -> Result<Option<u32>> {
        Ok(self.db.get_tx_height(*txid)?.map(u32::from))
    }
    fn has_tx(&self, txid: &TxId) -> Result<bool> {
        Ok(self.db.get_transaction(*txid)?.is_some())
    }
    fn spendable_utxos(&mut self, addrs: &[TransparentAddress], minconf: u32) -> Result<Vec<UtxoRow>> {
        let Some(tip) = self.db.chain_height()? else { return Ok(vec![]) };
        utxo_rows(&self.db, u32::from(tip), addrs, minconf)
    }
    /// The SDK store is opened per call and holds no lock across calls: the
    /// whole build runs here.
    fn prepare(
        &mut self,
        seed: &SecretVec<u8>,
        sapling_params: &std::path::Path,
        job: Job,
    ) -> Result<Prepared, SendError> {
        let network = self.network;
        wallet::retry_busy(
            |e: &SendError| e.message.clone(),
            || crate::send::build_signed(&mut self.db, network, seed, sapling_params, job.clone()),
        )
        .map(|s| Prepared::Signed(Box::new(s)))
    }
    fn check_anchor(&mut self, _: u32, _: &zcash_client_backend::data_api::chain::ChainState) -> Result<()> {
        Ok(())
    }
    fn commit(&mut self, signed: Signed) -> Result<(), SendError> {
        let network = self.network;
        wallet::retry_busy(
            |e: &SendError| e.message.clone(),
            || crate::send::commit(&mut self.db, network, signed.clone()),
        )
    }
}

/// Spendable transparent outputs through the SDK's `InputSource` (both stores
/// implement it).
fn utxo_rows<D>(db: &D, tip: u32, addrs: &[TransparentAddress], minconf: u32) -> Result<Vec<UtxoRow>>
where
    D: InputSource,
    D::Error: std::fmt::Display,
{
    let target = TargetHeight::from(BlockHeight::from_u32(tip + 1));
    // Zero-conf shielding must stay off: with it unmined outputs would be
    // returned, and an exchange would credit unconfirmed deposits.
    let policy =
        ConfirmationsPolicy::new_symmetrical(std::num::NonZeroU32::new(minconf.max(1)).expect("at least 1"), false);
    let fetch = |f: CoinbaseFilter| {
        db.get_spendable_transparent_outputs_for_addresses(addrs, target, policy, f, LockFilter::Unfiltered)
            .map_err(|e| anyhow!("listing transparent outputs: {e}"))
    };
    let all = fetch(CoinbaseFilter::AllTransparentOutputs)?;
    let coinbase: std::collections::HashSet<_> =
        fetch(CoinbaseFilter::CoinbaseOnly)?.iter().map(|o| o.outpoint().clone()).collect();
    Ok(all
        .into_iter()
        .map(|o| UtxoRow {
            txid: o.outpoint().txid().to_string(),
            vout: o.outpoint().n(),
            address: *o.recipient_address(),
            value: o.txout().value(),
            confirmations: o.mined_height().map(|h| tip.saturating_sub(u32::from(h)) + 1).unwrap_or(0),
            coinbase: coinbase.contains(o.outpoint()),
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Lean store

pub struct LeanOps<'a> {
    pub store: &'a mut Store,
    pub network: Network,
    /// This wallet's account; `None` for a watch-only wallet still waiting
    /// for its viewing key.
    pub account: Option<u32>,
}

/// Whole builds in one call (tests): prepare, then prove and sign.
#[cfg(test)]
impl LeanOps<'_> {
    pub fn build_signed(
        &mut self,
        seed: &SecretVec<u8>,
        sapling_params: &std::path::Path,
        job: Job,
    ) -> Result<Signed, SendError> {
        self.prepare(seed, sapling_params, job)?.finish(sapling_params)
    }
    pub fn build_replacement(
        &mut self,
        seed: &SecretVec<u8>,
        sapling_params: &std::path::Path,
        job: Job,
        family: &[(TxId, Vec<u8>)],
    ) -> Result<Signed, SendError> {
        self.prepare_replacement(seed, sapling_params, job, family)?.finish(sapling_params)
    }
}

impl LeanOps<'_> {
    /// The branch of a transaction for the next block.
    fn branch(&self) -> zcash_protocol::consensus::BranchId {
        let tip = self.store.scanned_height().unwrap_or(0);
        zcash_protocol::consensus::BranchId::for_height(&self.network, BlockHeight::from_u32(tip + 1))
    }

    fn id(&self) -> Result<u32> {
        self.account.ok_or_else(|| anyhow!("this wallet has no account yet (import a viewing key first)"))
    }

    /// Refuse while a migrated or rescanned store (`zipherd rescan`) has not
    /// scanned as far as before.
    fn ready(&self) -> Result<()> {
        match (self.store.warmup_until(), self.store.scanned_height()) {
            (Some(t), h) if h.is_none_or(|h| h < t) => Err(Warmup(format!(
                "Loading wallet: rescanning from the birthday (a store rebuilt by `zipherd rescan` or moved to the \
                 node store), at height {} of {t}",
                h.unwrap_or(0)
            ))
            .into()),
            _ => Ok(()),
        }
    }

    /// [`Self::ready`] for a send: nothing is paid from a store half rebuilt
    /// (what our unmined sends hold is applied again as the rescan finds it).
    fn ready_to_send(&self) -> Result<(), SendError> {
        self.ready().map_err(|e| SendError::new(crate::rpc::code::IN_WARMUP, format!("{e:#}")))
    }
}

impl WalletOps for LeanOps<'_> {
    fn has_account(&self) -> Result<bool> {
        Ok(self.account.is_some())
    }
    fn ufvk(&self) -> Result<Option<UnifiedFullViewingKey>> {
        let Some(id) = self.account else { return Ok(None) };
        self.store
            .accounts
            .iter()
            .find(|a| a.id == id)
            .map(|a| UnifiedFullViewingKey::decode(&self.network, &a.ufvk).map_err(|e| anyhow!("{e}")))
            .transpose()
    }
    fn scanned_height(&self) -> Result<Option<u32>> {
        Ok(self.store.scanned_height())
    }
    fn select_tip(&self) -> Result<Option<u32>> {
        Ok(self.store.select_tip())
    }
    fn tx_count(&self) -> Result<u64> {
        let Some(id) = self.account else { return Ok(0) };
        self.store.tx_count(id, self.store.accounts.len() <= 1)
    }
    /// A random id kept in the store (made on first use), with the account.
    fn scan_token(&self) -> Result<i64> {
        let conn = &self.store.conn;
        let mut id = [0u8; 8];
        getrandom::fill(&mut id).map_err(|e| anyhow!("getrandom: {e}"))?;
        conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('store_id', ?1)", [i64::from_le_bytes(id)])?;
        let store_id: i64 = conn.query_row("SELECT value FROM meta WHERE key = 'store_id'", [], |r| r.get(0))?;
        let account = self.store.accounts.iter().find(|a| Some(a.id) == self.account);
        Ok(token_of(&[
            b"lean",
            &store_id.to_le_bytes(),
            &self.account.unwrap_or(u32::MAX).to_le_bytes(),
            account.map_or(&b""[..], |a| a.ufvk.as_bytes()),
            &account.map_or(0, |a| a.birthday).to_le_bytes(),
        ]))
    }
    /// The node's tip, recorded at the start of each sync pass.
    fn node_tip(&self) -> Result<Option<u32>> {
        Ok(self.store.chain_tip)
    }
    /// Full transactions are fetched after the scan, up to the height the
    /// last history pass reached.
    fn history_height(&self) -> Result<Option<u32>> {
        let fetched: Option<u32> = self
            .store
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'hist_height'", [], |r| r.get(0))
            .optional()?;
        Ok(fetched.zip(self.store.scanned_height()).map(|(f, s)| f.min(s)))
    }
    fn block_hash_hex(&self, height: u32) -> Result<Option<String>> {
        self.store.block_hash_at(height)
    }
    fn known_block_at_or_below(&self, height: u32) -> Result<Option<(u32, String)>> {
        // The blocks kept for reorgs, else the highest block holding a
        // transaction of ours (the store keeps no other hashes).
        if let Some(b) = self.store.blocks.iter().rev().find(|b| b.0 <= height) {
            return Ok(Some((b.0, crate::history::display_hex(&b.1))));
        }
        let row: Option<(u32, Vec<u8>)> = self
            .store
            .conn
            .query_row(
                "SELECT height, block_hash FROM txs WHERE height <= ?1 AND block_hash IS NOT NULL
                 ORDER BY height DESC LIMIT 1",
                [height],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(h, hash)| (h, crate::history::display_hex(&hash))))
    }
    fn height_of_block(&self, display_hash: &str) -> Result<Option<u32>> {
        let Some(internal) = crate::history::internal_bytes(display_hash) else { return Ok(None) };
        if let Some(b) = self.store.blocks.iter().find(|b| b.1 == internal) {
            return Ok(Some(b.0));
        }
        Ok(self
            .store
            .conn
            .query_row("SELECT height FROM txs WHERE block_hash = ?1 LIMIT 1", [&internal[..]], |r| r.get(0))
            .ok())
    }
    fn total_balance(&self, minconf: u32) -> Result<Option<(u64, u64)>> {
        self.ready()?;
        let id = self.id()?;
        let (transparent, private) = self.store.total_balance(id, minconf)?;
        let target = self.store.verified_tip() + 1;
        // Bonsai coins are counted as transparent (from NU8), at the same
        // `minconf` as everything else.
        let pq = self.store.pq_total(id, target, minconf);
        Ok(Some((transparent + pq, private)))
    }
    fn balances(&self, policy: ConfirmationsPolicy) -> Result<wallet::Balances> {
        self.ready()?;
        let b = self.store.balances(self.id()?, policy)?;
        let target = self.store.verified_tip() + 1;
        let pq = self.store.pq_balance(self.id()?, target);
        let z = |v: u64| Zatoshis::from_u64(v).map_err(|_| anyhow!("balance out of range"));
        Ok(wallet::Balances {
            spendable: z(b.spendable)?,
            pending: z(b.pending)?,
            immature: z(b.immature)?,
            unspendable_sapling: z(b.unspendable_sapling)?,
            total: z(b.spendable + b.pending + b.immature + b.unspendable_sapling)?,
            transparent_spendable: z(b.transparent_spendable)?,
            transparent_pending: z(b.transparent_pending)?,
            pq_spendable: z(pq.0)?,
            // Mined Bonsai coins not deep enough yet, plus Bonsai outputs to
            // us of our own unmined transactions.
            pq_pending: z(pq.1 + b.pq_pending)?,
            pq_profile: Some(crate::lean_pq::profile_name(self.store.pq_profile(self.id()?)?)),
            pq_discovery: self.store.pq_discovery.get(&self.id()?).map(|d| d.name()),
            pq_other_profile_funded: self.store.pq_other_profile_funded(self.id()?)?,
            transparent_immature: z(b.transparent_immature)?,
            held: Some(b.held),
        })
    }
    fn set_node_tip(&mut self, tip: u32) {
        self.store.node_tip = self.store.node_tip.max(Some(tip));
    }
    fn set_address_floor(&mut self, shielded: u128, transparent: u32) {
        if let Ok(id) = self.id() {
            let f = self.store.address_floor.entry(id).or_default();
            *f = (f.0.max(shielded), f.1.max(transparent));
        }
    }
    fn address_marks(&self) -> Result<(u128, u32)> {
        use crate::parity_rpc::{MINER_INDEX, SHIELDED_FLOOR};
        let id = self.id()?;
        let shielded = self.store.max_ua_index_in(id, SHIELDED_FLOOR..MINER_INDEX)?.map_or(0, |j| j + 1);
        let unified = self.store.max_ua_index_in(id, 0..(1u128 << 31))?.map_or(0, |j| j + 1);
        let transparent = self
            .store
            .taddrs
            .iter()
            .filter(|a| a.account == id && a.scope == crate::lean_t::EXTERNAL && a.exposed_at.is_some())
            .map(|a| a.index + 1)
            .max()
            .unwrap_or(0);
        Ok((shielded, transparent.max(u32::try_from(unified)?)))
    }
    fn new_address(&mut self) -> Result<String> {
        self.store.new_shielded_ua(&self.network, self.id()?)
    }
    fn new_pq_address(&mut self, seed: &SecretVec<u8>) -> Result<String> {
        self.ready()?;
        crate::lean_pq::new_address(self.store, self.network, seed, self.id()?)
    }
    fn pq_mining_address(
        &mut self,
        seed: Option<&SecretVec<u8>>,
        profile: Option<zakura_pq_keys::PqProfile>,
        allow_reuse: bool,
    ) -> Result<String> {
        self.ready()?;
        crate::lean_pq::mining_address(self.store, self.network, seed, self.id()?, profile, allow_reuse)
    }
    fn address_for_account(
        &mut self,
        kind: crate::parity_rpc::AddressKind,
        index: Option<u128>,
    ) -> Result<(String, u128, Vec<&'static str>)> {
        use crate::parity_rpc::{AddressKind, check_index, receiver_types};
        check_index(kind, index)?;
        let network = self.network;
        let (encoded, j) = match kind {
            AddressKind::Transparent => {
                let a = self.store.transparent_at(&network, self.id()?, index)?;
                (a.encoded, u128::from(a.index))
            }
            AddressKind::Unified { request, transparent: true } => {
                let request = crate::parity_rpc::zip219(&network, self.store.address_height(), request)?;
                let ufvk = self.ufvk()?.ok_or_else(|| anyhow!("account has no viewing key"))?;
                let a = self.store.transparent_at(&network, self.id()?, index)?;
                let j = zip32::DiversifierIndex::from(a.index);
                let ua = ufvk.address(j, request).map_err(|e| {
                    anyhow!("no address with these receivers at index {} ({e}); try another index", a.index)
                })?;
                let encoded = ua.encode(&network);
                self.store.remember_ua(self.id()?, &j, &encoded)?;
                (encoded, u128::from(a.index))
            }
            AddressKind::Unified { request, transparent: false } => {
                self.store.shielded_ua_at(&network, self.id()?, request, index)?
            }
        };
        let types = receiver_types(&network, &encoded);
        Ok((encoded, j, types))
    }
    fn next_transparent_candidate(&mut self) -> Result<Option<(String, u32)>> {
        let Some(scanned) = self.store.scanned_height() else { return Ok(None) };
        if self.history_height()?.is_some_and(|h| h >= scanned) {
            return Ok(None);
        }
        let id = self.id()?;
        self.store.ensure_gap(&self.network)?;
        let i = self.store.next_taddr_index(id, crate::lean_t::EXTERNAL)?;
        Ok(self
            .store
            .taddrs
            .iter()
            .find(|a| a.account == id && a.scope == crate::lean_t::EXTERNAL && a.index == i)
            .map(|a| (a.encoded.clone(), scanned)))
    }
    fn mark_transparent_used(&mut self, address: &str) -> Result<()> {
        let id = self.id()?;
        let script =
            self.store.taddrs.iter().find(|a| a.account == id && a.encoded == address).map(|a| a.script.clone());
        if let Some(script) = script {
            self.store.mark_taddr_used(&script)?;
            self.store.ensure_gap(&self.network)?;
        }
        Ok(())
    }
    fn new_transparent_address(&mut self) -> Result<String> {
        use zcash_client_backend::data_api::WalletWrite;
        let network = self.network;
        let id = self.id()?;
        let mut db = LeanDb::new(self.store, network);
        let (ua, _) = db
            .get_next_available_address(LeanAccountId(id), wallet::TRANSPARENT_REQUEST)
            .map_err(|e| anyhow!("generating address: {e}"))?
            .ok_or_else(|| anyhow!("account cannot generate a transparent address"))?;
        let t = ua.transparent().ok_or_else(|| anyhow!("generated address has no transparent receiver"))?;
        Ok(zcash_keys::address::Address::Transparent(*t).encode(&network))
    }
    /// Addresses handed out, plus those that received funds (a watch-only or
    /// restored wallet hands none out, as the SDK store records them on receipt).
    fn handed_out_addresses(&self) -> Result<Vec<String>> {
        let mut out = self.store.handed_out_uas(self.id()?)?;
        out.extend(self.store.received_shielded_addresses(self.id()?)?);
        let id = self.id()?;
        out.extend(self.store.pq_keys.iter().filter(|k| k.account == id).map(|k| k.address.clone()));
        out.sort();
        out.dedup();
        Ok(out)
    }
    fn import_addresses(&mut self, addresses: &[String]) -> Result<crate::lean_addr::ImportedAddresses> {
        self.ready()?;
        let id = self.id()?;
        self.store.import_handed_out(&self.network, id, addresses)
    }
    fn transparent_receivers(&self) -> Result<Receivers> {
        let id = self.id()?;
        Ok(self
            .store
            .taddrs
            .iter()
            .filter(|a| a.account == id)
            .filter_map(|a| {
                NonHardenedChildIndex::from_index(a.index).map(|i| (a.address, (crate::lean_t::key_scope(a.scope), i)))
            })
            .collect())
    }
    fn history(&self, filter: Filter<'_>) -> Result<Vec<Entry>> {
        self.ready()?;
        self.store.history(self.id()?, filter)
    }
    fn history_page(&self, skip: usize, count: usize) -> Result<Vec<Entry>> {
        self.ready()?;
        self.store.history_page(self.id()?, skip, count)
    }
    fn raw_tx(&self, txid: &[u8]) -> Result<Option<Vec<u8>>> {
        self.store.raw_tx_of(self.id()?, txid)
    }
    fn tx_height(&self, txid: &TxId) -> Result<Option<u32>> {
        // The scan records our sends' mined height itself; history enhancement
        // (which can lag) is only the fallback, for sends spending no note.
        let id = &txid.as_ref()[..];
        let scanned = self
            .store
            .conn
            .query_row("SELECT mined_height FROM sent_txs WHERE txid = ?1", [id], |r| r.get::<_, Option<u32>>(0))
            .optional()?
            .flatten();
        if scanned.is_some() {
            return Ok(scanned);
        }
        Ok(self
            .store
            .conn
            .query_row("SELECT height FROM txs WHERE txid = ?1", [id], |r| r.get::<_, Option<u32>>(0))
            .optional()?
            .flatten())
    }
    fn has_tx(&self, txid: &TxId) -> Result<bool> {
        Ok(self.store.sent_raw(txid.as_ref())?.is_some())
    }
    fn spendable_utxos(&mut self, addrs: &[TransparentAddress], minconf: u32) -> Result<Vec<UtxoRow>> {
        self.ready()?;
        // The shared store holds other wallets' addresses: never report their outputs.
        let own = self.transparent_receivers()?;
        let addrs: Vec<_> = addrs.iter().filter(|a| own.contains_key(a)).cloned().collect();
        // Confirmations and holds from what the wallet has scanned.
        let Some(tip) = self.store.chain_tip.or(self.store.scanned_height()).map(|_| self.store.verified_tip()) else {
            return Ok(vec![]);
        };
        let network = self.network;
        let db = LeanDb::new(self.store, network);
        utxo_rows(&db, tip, &addrs, minconf)
    }
    fn prepare(
        &mut self,
        seed: &SecretVec<u8>,
        _sapling_params: &std::path::Path,
        job: Job,
    ) -> Result<Prepared, SendError> {
        self.ready_to_send()?;
        let network = self.network;
        let account = self.id().map_err(|e| crate::send::wallet_err(e.to_string()))?;
        crate::lean_db::prepare(&mut LeanDb::new(self.store, network), account, seed, job)
    }
    fn generation(&self) -> u64 {
        crate::spend_guard::generation(self.store)
    }
    fn still_valid(&self, generation: u64, signed: &Signed) -> Result<(), SendError> {
        crate::spend_guard::still_valid(self.store, generation, signed)
    }
    fn check_anchor(&mut self, height: u32, node: &zcash_client_backend::data_api::chain::ChainState) -> Result<()> {
        let network = self.network;
        LeanDb::new(self.store, network).check_anchor_against(height, node)
    }
    fn commit(&mut self, signed: Signed) -> Result<(), SendError> {
        let network = self.network;
        if let Some(record) = &signed.pq {
            return crate::lean_pq::commit(self.store, network, record)
                .map_err(|e| crate::send::wallet_err(format!("Storing the transaction failed: {e:#}")));
        }
        crate::send::commit_to::<_, LeanNoteRef>(&mut LeanDb::new(self.store, network), network, signed)
    }
    fn prepare_unsigned(&mut self, job: Job, expiry_blocks: u32) -> Result<crate::pczt_wallet::Unproved, SendError> {
        self.ready_to_send()?;
        let network = self.network;
        let account = self.id().map_err(|e| crate::send::wallet_err(e.to_string()))?;
        crate::pczt_wallet::prepare_unsigned(&mut LeanDb::new(self.store, network), account, job, expiry_blocks)
    }
    fn dry_run_unsigned(&mut self, job: Job, expiry_blocks: u32) -> Result<crate::pczt_wallet::Unproved, SendError> {
        self.store.dry_reservations = true;
        let r = self.prepare_unsigned(job, expiry_blocks);
        self.store.dry_reservations = false;
        r
    }
    fn hold_unsigned(&mut self, generation: u64, u: &crate::pczt_wallet::Unsigned) -> Result<(), SendError> {
        let txid = *u.txid.as_ref();
        if self.store.tree_gen != generation {
            return Err(crate::spend_guard::changed("the chain was reorganized, so its anchor may be gone"));
        }
        let target = self.store.verified_tip() + 1;
        crate::spend_guard::unspent(self.store, &u.pczt, &[txid], target)?;
        crate::pczt_wallet::hold(self.store, &u.pczt, txid, u.expiry)
            .map_err(|e| crate::send::wallet_err(format!("holding the inputs: {e:#}")))
    }
    fn release_unsigned(&mut self, txid: &TxId) -> Result<usize> {
        crate::pczt_wallet::release(self.store, *txid.as_ref())
    }
    fn drop_dead_send(&mut self, txid: &TxId, log_state: &str) -> Result<bool> {
        if log_state != "invalid" {
            return Ok(false);
        }
        let n = self.store.drop_dead_send(*txid.as_ref())?;
        tracing::info!("released {n} input(s) of invalid send {txid}");
        Ok(true)
    }
    fn revive_send(&mut self, raw: &[u8]) -> Result<()> {
        let n = self.store.revive_sent(raw, self.branch())?;
        tracing::info!("held {n} input(s) of a revived send again");
        Ok(())
    }
    fn discard_refused(&mut self, txid: &TxId) -> Result<usize> {
        self.store.drop_dead_send(*txid.as_ref())
    }
    fn hold_inputs(&mut self, txid: &TxId) -> Result<usize> {
        let Some((raw, target)) = self.store.sent_raw(txid.as_ref())? else { return Ok(0) };
        let branch = zcash_protocol::consensus::BranchId::for_height(&self.network, BlockHeight::from_u32(target));
        let tx = zcash_primitives::transaction::Transaction::read(&raw[..], branch)?;
        self.store.hold_spent_by(&tx)
    }
    fn prepare_replacement(
        &mut self,
        seed: &SecretVec<u8>,
        sapling_params: &std::path::Path,
        job: Job,
        family: &[(TxId, Vec<u8>)],
    ) -> Result<Prepared, SendError> {
        self.ready_to_send()?;
        let branch = self.branch();
        // Which of them spend each input, as bits (the 64th and later share a bit;
        // the conflict check after the build still covers every one).
        let mut rank: HashMap<Vec<u8>, usize> = HashMap::new();
        for (i, (txid, raw)) in family.iter().enumerate() {
            for input in crate::send::spent_inputs(raw, branch)? {
                *rank.entry(input).or_default() |= 1usize << i.min(usize::BITS as usize - 1);
            }
            // A no-op for a send already dropped (and for inputs held again since).
            self.store.drop_dead_send(*txid.as_ref()).map_err(|e| crate::send::wallet_err(format!("{e:#}")))?;
        }
        self.store.prefer_spends = rank;
        let prepared = self.prepare(seed, sapling_params, job);
        self.store.prefer_spends.clear();
        prepared
    }
    fn lists_notes(&self) -> bool {
        true
    }
    fn unspent_notes(&mut self, filter: &crate::lean_n::NoteFilter) -> Result<(u32, Vec<crate::lean_n::NoteRow>)> {
        self.ready()?;
        let id = self.id()?;
        // An address filter may name our addresses in any form; history
        // holds one of a few (see `lean_addr`).
        let mut filter = filter.clone();
        if let Some(addresses) = &mut filter.addresses {
            let mut stored = vec![];
            for a in addresses.iter() {
                stored.extend(self.store.stored_forms(&self.network, id, a)?);
            }
            *addresses = stored;
        }
        let mut rows = self.store.unspent_notes(id, &filter)?;
        // Listed at the address zecd's `listunspent` gives the note.
        let mut listed: std::collections::HashMap<String, String> = Default::default();
        for row in &mut rows {
            if let Some(a) = &mut row.address {
                if !listed.contains_key(a.as_str()) {
                    listed.insert(a.clone(), self.store.listed_form(&self.network, id, a)?);
                }
                a.clone_from(&listed[a.as_str()]);
            }
        }
        Ok((self.store.census_tip(), rows))
    }
    fn unmined_outputs(&mut self) -> Result<Vec<crate::lean_m::UnminedOutput>> {
        self.ready()?;
        let id = self.id()?;
        let mut rows = self.store.unmined_outputs(id)?;
        // A transparent output locked with `lockunspent` is not listed (Bitcoin Core).
        rows.retain(|r| r.pool != crate::lean_h::P_TRANSPARENT || !self.store.is_locked(id, &r.txid, r.index));
        let mut listed: std::collections::HashMap<String, String> = Default::default();
        for row in rows.iter_mut().filter(|r| r.pool != crate::lean_h::P_TRANSPARENT) {
            if let Some(a) = &mut row.address {
                if !listed.contains_key(a.as_str()) {
                    listed.insert(a.clone(), self.store.listed_form(&self.network, id, a)?);
                }
                a.clone_from(&listed[a.as_str()]);
            }
        }
        Ok(rows)
    }
    fn receipt_key(&self, address: &str) -> Result<Option<String>> {
        self.store.receipt_key(&self.network, self.id()?, address)
    }
    fn note_summary(&mut self, policy: ConfirmationsPolicy) -> Result<crate::lean_n::NoteSummary> {
        self.ready()?;
        let id = self.id()?;
        self.store.note_summary(id, policy)
    }
    fn received_at(&mut self, address: &str, minconf: u32) -> Result<Option<Vec<crate::lean_v::Received>>> {
        self.ready()?;
        let id = self.id()?;
        match self.store.receipt_forms(&self.network, id, address)? {
            Some(forms) => Ok(Some(self.store.received_at(id, &forms, minconf)?)),
            None => Ok(None),
        }
    }
    fn view_transaction(&mut self, txid: &TxId) -> Result<Option<crate::lean_v::TxView>> {
        self.ready()?;
        let id = self.id()?;
        self.store.view_transaction(&self.network, id, txid.as_ref())
    }
    fn notes_count(&mut self, minconf: u32) -> Result<[u64; 3]> {
        self.ready()?;
        let id = self.id()?;
        Ok(self.store.notes_count(id, minconf))
    }
    fn spendable_totals(&mut self, minconf: u32) -> Result<crate::lean_v::PoolTotals> {
        self.ready()?;
        let id = self.id()?;
        Ok(self.store.spendable_totals(id, minconf))
    }
    fn address_inventory(&mut self) -> Result<crate::lean_v::Inventory> {
        let id = self.id()?;
        self.store.address_inventory(&self.network, id)
    }
    fn lock_utxos(&mut self, outpoints: Option<&[(crate::lean::Bytes32, u32)]>, unlock: bool) -> Result<()> {
        let id = self.id()?;
        match outpoints {
            Some(list) => self.store.lock_utxos(id, list, unlock),
            None if unlock => self.store.unlock_all_utxos(id),
            None => {}
        }
        Ok(())
    }
    fn locked_utxos(&mut self) -> Result<Vec<(crate::lean::Bytes32, u32)>> {
        let id = self.id()?;
        Ok(self.store.locked_utxos_of(id))
    }
    fn voting_notes(&mut self, snapshot: u32, size: Option<u64>) -> Result<crate::vote_cast::SnapshotNotes> {
        self.ready()?;
        let id = self.id()?;
        let scanned = self.store.scanned_height().unwrap_or(0);
        if scanned < snapshot {
            return Err(anyhow!("the wallet has scanned to {scanned}, below the snapshot height {snapshot}"));
        }
        let row = self.store.accounts.iter().find(|a| a.id == id).ok_or_else(|| anyhow!("no such account"))?;
        let seed_key = row.seed_fingerprint.zip(row.zip32_index);
        let ufvk = row.ufvk.clone();
        let (held, root) = match size {
            Some(size) => {
                let db = LeanDb::new(self.store, self.network);
                let (held, root) = db.snapshot_witnesses(id, snapshot, size).map_err(|e| anyhow!("{e}"))?;
                (held.into_iter().map(|(n, p)| (n, Some(p))).collect::<Vec<_>>(), root.to_bytes())
            }
            None => {
                let held = self.store.notes.iter().filter(|n| n.held_at(id, snapshot)).map(|n| (n.clone(), None));
                (held.collect(), [0; 32])
            }
        };
        let mut notes = Vec::with_capacity(held.len());
        for (n, path) in held {
            // Votes are cast with version 3 notes only (the library skips the rest).
            if n.version != 3 {
                continue;
            }
            let note = LeanDb::orchard_note(&n).map_err(|e| anyhow!("{e}"))?;
            notes.push(crate::vote_cast::SnapshotNote {
                note,
                position: n.position,
                internal: n.scope == 1,
                cm: n.cm,
                auth_path: path.map(|p| p.path_elems().iter().map(|h| h.to_bytes()).collect()).unwrap_or_default(),
            });
        }
        Ok(crate::vote_cast::SnapshotNotes { ufvk, seed_key, notes, root })
    }
    fn pczt_owner(&self) -> Result<crate::offline::Owner> {
        let account = self.id()?;
        let network = self.network;
        // A read: the store is only borrowed for the lookup.
        let row = self.store.accounts.iter().find(|a| a.id == account).ok_or_else(|| anyhow!("no such account"))?;
        let ufvk = UnifiedFullViewingKey::decode(&network, &row.ufvk).map_err(|e| anyhow!("{e}"))?;
        let derivation = match (row.seed_fingerprint, row.zip32_index) {
            (Some(fp), Some(i)) => Some((
                zip32::fingerprint::SeedFingerprint::from_bytes(fp),
                zip32::AccountId::try_from(i).map_err(|_| anyhow!("bad account index"))?,
            )),
            _ => None,
        };
        Ok(crate::offline::Owner { ufvk, derivation })
    }
}
