//! Wallet database access on the Zakura SQLite store.
//!
//! Every call opens its own short-lived connection (SQLite runs in WAL mode),
//! so RPC handlers never wait behind the background scanner.

use std::num::NonZeroU32;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use secrecy::SecretVec;
use std::collections::HashMap;
use zcash_client_backend::data_api::enhance_pir::EnhancementMode;
use zcash_client_backend::data_api::status::TransactionStatusMode;
use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerMode;
use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;
use zcash_client_backend::data_api::{AccountBirthday, WalletRead, WalletSummary, WalletWrite};
use zcash_client_sqlite::util::SystemClock;
use zcash_client_sqlite::wallet::init::WalletMigrator;
use zcash_client_sqlite::{AccountUuid, WalletDb, WalletHandleModes};

use crate::net::Network;
use zcash_client_backend::wallet::TransparentAddressSource;
use zcash_keys::keys::transparent::gap_limits::GapLimits;
use zcash_keys::keys::{ReceiverRequirement, UnifiedAddressRequest};
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::Zatoshis;
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::keys::{NonHardenedChildIndex, TransparentKeyScope};

/// The OS generator; a failure to read system randomness aborts rather than
/// continuing with weaker randomness.
pub type WalletRng = UnwrapErr<SysRng>;

pub type Db = WalletDb<rusqlite::Connection, Network, SystemClock, WalletRng>;

/// Disclosure modes for every wallet handle (the SDK does not persist them and
/// fails closed when unset). zipherd talks only to the backend its operator
/// configured, normally their own node behind Zaino, so status lookups,
/// transparent discovery and transaction enhancement go to that backend.
/// Private (PIR) modes become options once a PIR service is configurable.
const HANDLE_MODES: WalletHandleModes = WalletHandleModes {
    status: TransactionStatusMode::Public,
    transparent_ledger: TransparentLedgerMode::Public,
    enhancement: EnhancementMode::Standard,
};

/// Name of the single account created by `zipherd init`.
/// A viewing key's text form (encoding can fail since Common 7, for keys with
/// receivers the encoding cannot carry).
pub trait UfvkText {
    fn text<P: zcash_protocol::consensus::Parameters>(&self, params: &P) -> Result<String>;
}

impl UfvkText for zcash_keys::keys::UnifiedFullViewingKey {
    fn text<P: zcash_protocol::consensus::Parameters>(&self, params: &P) -> Result<String> {
        self.encode(params).map_err(|e| anyhow!("encoding a viewing key: {e:?}"))
    }
}

pub const DEFAULT_ACCOUNT: &str = "default";

/// A connection for the scanner: a large page cache (256 MiB), which speeds
/// up long restores.
pub fn open_for_scan(path: &Path, network: Network) -> Result<Db> {
    open_with(path, network, Some(262_144))
}

/// Whether an error is SQLite's busy/locked condition.
pub fn is_busy(message: &str) -> bool {
    let m = message.to_lowercase();
    m.contains("database is locked") || m.contains("database is busy")
}

/// Run a wallet write, retrying while SQLite reports the database busy.
///
/// The busy timeout does not cover a read transaction that becomes a write
/// after another connection (the sync task) committed: WAL mode returns
/// `SQLITE_BUSY` at once there, so the whole operation is run again. Only use
/// it for operations that change nothing when they fail.
pub fn retry_busy<T, E>(
    error_text: impl Fn(&E) -> String,
    mut f: impl FnMut() -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    let mut attempt: u64 = 0;
    loop {
        match f() {
            Err(e) if attempt < 40 && is_busy(&error_text(&e)) => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(50 * attempt.min(10)));
            }
            r => return r,
        }
    }
}

pub fn open(path: &Path, network: Network) -> Result<Db> {
    open_with(path, network, None)
}

fn open_with(path: &Path, network: Network, cache_kib: Option<i64>) -> Result<Db> {
    let created = !path.exists();
    let conn = rusqlite::Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    if let Some(kib) = cache_kib {
        conn.pragma_update(None, "cache_size", -kib)?;
    }
    rusqlite::vtab::array::load_module(&conn)?;
    #[cfg(unix)]
    if created {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(WalletDb::from_connection(conn, network, SystemClock, UnwrapErr(SysRng))
        .with_handle_modes(HANDLE_MODES)
        .with_gap_limits(gap_limits()))
}

/// External (deposit) address gap limit. The SDK default of 10 stops handing
/// out new addresses once 10 issued addresses are unfunded, which an exchange
/// reaches immediately. Restores must use the same value or larger, or funds on
/// addresses beyond the restored gap are not found.
static DEPOSIT_GAP_LIMIT: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

pub const DEFAULT_DEPOSIT_GAP_LIMIT: u32 = 1_000;

/// Set once at startup from the config.
pub fn set_deposit_gap_limit(limit: u32) {
    let _ = DEPOSIT_GAP_LIMIT.set(limit);
}

pub(crate) fn gap_limits() -> GapLimits {
    let d = GapLimits::default();
    GapLimits::new(*DEPOSIT_GAP_LIMIT.get().unwrap_or(&DEFAULT_DEPOSIT_GAP_LIMIT), d.internal(), d.ephemeral())
}

/// Create the database schema (or migrate an existing one).
pub fn init_or_migrate(db: &mut Db, seed: Option<&SecretVec<u8>>) -> Result<()> {
    let migrator = match seed {
        Some(s) => {
            use secrecy::ExposeSecret;
            WalletMigrator::new().with_seed(SecretVec::new(s.expose_secret().clone()))
        }
        None => WalletMigrator::new(),
    };
    migrator.init_or_migrate(db).map_err(|e| anyhow!("wallet database migration failed: {e}"))?;
    Ok(())
}

pub fn create_account(db: &mut Db, seed: &SecretVec<u8>, birthday: &AccountBirthday) -> Result<AccountUuid> {
    if !db.get_account_ids()?.is_empty() {
        bail!("wallet already has an account");
    }
    let (id, _usk) =
        db.create_account(DEFAULT_ACCOUNT, seed, birthday, None).map_err(|e| anyhow!("creating account: {e}"))?;
    Ok(id)
}

/// Track an account by its Unified Full Viewing Key: a watch-only wallet. The
/// wallet must have no account yet.
pub fn import_viewing_key(
    db: &mut Db,
    ufvk: &zcash_keys::keys::UnifiedFullViewingKey,
    birthday: &AccountBirthday,
    derivation: Option<zcash_client_backend::data_api::Zip32Derivation>,
) -> Result<AccountUuid> {
    use zcash_client_backend::data_api::{Account, AccountPurpose};
    if !db.get_account_ids()?.is_empty() {
        bail!("wallet already has an account");
    }
    // With its seed fingerprint and account the key is a "spending" account
    // whose keys live elsewhere (an offline signer); PCZTs then name them.
    let purpose = match derivation {
        Some(d) => AccountPurpose::Spending { derivation: Some(d) },
        None => AccountPurpose::ViewOnly,
    };
    let account = db
        .import_account_ufvk(DEFAULT_ACCOUNT, ufvk, birthday, purpose, None)
        .map_err(|e| anyhow!("importing viewing key: {e}"))?;
    Ok(account.id())
}

pub fn has_account(db: &Db) -> Result<bool> {
    Ok(!db.get_account_ids()?.is_empty())
}

pub fn default_account(db: &Db) -> Result<AccountUuid> {
    let ids = db.get_account_ids()?;
    match ids.as_slice() {
        [id] => Ok(*id),
        [] => bail!("wallet has no account; run `zipherd init`"),
        _ => bail!("wallet has {} accounts; multi-account RPC is not implemented yet", ids.len()),
    }
}

/// The height of the next block, as the SDK store last saw the chain (0 before any sync).
pub(crate) fn next_height(db: &Db) -> Result<u32> {
    use zcash_client_backend::data_api::WalletRead;
    Ok(db.chain_height().map_err(|e| anyhow!("{e}"))?.map_or(0, |h| u32::from(h) + 1))
}

/// The height of the next block, for ZIP 219's decision on Sapling receivers:
/// from the SDK store's tip, or the node's (`node_tip`) before the first sync.
pub(crate) fn address_height(db: &Db, node_tip: Option<u32>) -> Result<u32> {
    Ok(next_height(db)?.max(node_tip.map_or(0, |t| t + 1)))
}

/// A fresh diversified shielded Unified Address (the SDK's `SHIELDED` request,
/// without Sapling from NU8, ZIP 219).
pub fn new_address(db: &mut Db, network: Network, node_tip: Option<u32>) -> Result<String> {
    let account = default_account(db)?;
    let request = crate::parity_rpc::zip219(&network, address_height(db, node_tip)?, UnifiedAddressRequest::SHIELDED)?;
    let (ua, _idx) = db
        .get_next_available_address(account, request)
        .map_err(|e| anyhow!("generating address: {e}"))?
        .ok_or_else(|| anyhow!("account cannot generate a shielded address"))?;
    Ok(ua.encode(&network))
}

/// Request for a fresh address whose transparent receiver is handed out as a
/// plain t-address (Bitcoin Core's `legacy` type). Orchard is required too,
/// because a Unified Address must carry a shielded receiver.
pub(crate) const TRANSPARENT_REQUEST: UnifiedAddressRequest = UnifiedAddressRequest::unsafe_custom(
    ReceiverRequirement::Require,
    ReceiverRequirement::Omit,
    ReceiverRequirement::Require,
);

/// A fresh transparent (P2PKH) deposit address. Each call uses a new
/// diversifier index, so it is a new BIP-44 external address; the SDK tracks
/// the gap limit for addresses that were handed out.
pub fn new_transparent_address(db: &mut Db, network: Network) -> Result<String> {
    let account = default_account(db)?;
    let (ua, _idx) = db
        .get_next_available_address(account, TRANSPARENT_REQUEST)
        .map_err(|e| anyhow!("generating address: {e}"))?
        .ok_or_else(|| anyhow!("account cannot generate a transparent address"))?;
    let t = ua.transparent().ok_or_else(|| anyhow!("generated address has no transparent receiver"))?;
    Ok(zcash_keys::address::Address::Transparent(*t).encode(&network))
}

/// The account's transparent addresses (external and change) with their BIP-44
/// scope and index.
pub fn transparent_receivers(
    db: &Db,
    account: AccountUuid,
) -> Result<HashMap<TransparentAddress, (TransparentKeyScope, NonHardenedChildIndex)>> {
    Ok(db
        .get_transparent_receivers(account, true, false)
        .map_err(|e| anyhow!("listing transparent addresses: {e}"))?
        .into_iter()
        .filter_map(|(addr, meta)| match meta.source() {
            TransparentAddressSource::Derived { scope, address_index } => Some((addr, (*scope, *address_index))),
            #[allow(unreachable_patterns)]
            _ => None,
        })
        .collect())
}

pub fn encode_taddr(addr: &TransparentAddress, network: Network) -> String {
    zcash_keys::address::Address::Transparent(*addr).encode(&network)
}

/// The standard `scriptPubKey` bytes for a transparent address.
pub fn script_bytes(addr: &TransparentAddress) -> Vec<u8> {
    match addr {
        // OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
        TransparentAddress::PublicKeyHash(h) => [&[0x76, 0xa9, 0x14][..], &h[..], &[0x88, 0xac][..]].concat(),
        // OP_HASH160 <20> OP_EQUAL
        TransparentAddress::ScriptHash(h) => [&[0xa9, 0x14][..], &h[..], &[0x87][..]].concat(),
    }
}

/// `minconf` follows Bitcoin Core's argument; `None` uses the ZIP-315 default
/// (3 confirmations for the wallet's own change, 10 for received funds).
///
/// Zero-confirmation shielding is always off: the SDK default would count
/// unmined transparent deposits as spendable and let them be shielded.
pub fn confirmations_policy(minconf: Option<u32>) -> Result<ConfirmationsPolicy> {
    match minconf {
        None => Ok(default_policy()),
        Some(0) => bail!("minconf must be at least 1 for shielded funds"),
        Some(n) => Ok(ConfirmationsPolicy::new_symmetrical(NonZeroU32::new(n).expect("nonzero"), false)),
    }
}

/// ZIP-315 depths (3 for the wallet's own change, 10 for received funds),
/// without zero-confirmation shielding.
pub fn default_policy() -> ConfirmationsPolicy {
    ConfirmationsPolicy::new(NonZeroU32::new(3).expect("nonzero"), NonZeroU32::new(10).expect("nonzero"), false)
        .expect("trusted <= untrusted")
}

pub fn summary(db: &Db, policy: ConfirmationsPolicy) -> Result<Option<WalletSummary<AccountUuid>>> {
    db.get_wallet_summary(policy).map_err(|e| anyhow!("reading wallet summary: {e}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Balances {
    pub spendable: Zatoshis,
    pub pending: Zatoshis,
    /// Shielded coinbase not yet spendable (node store only; zero otherwise).
    pub immature: Zatoshis,
    /// Mature Sapling notes, which zipherd does not spend (node store only;
    /// zero otherwise). In neither `spendable` nor `pending`; in `total`.
    pub unspendable_sapling: Zatoshis,
    pub total: Zatoshis,
    /// Transparent funds: not spendable by sends until shielded.
    pub transparent_spendable: Zatoshis,
    pub transparent_pending: Zatoshis,
    /// Post-quantum (Bonsai) transparent coins (node store, from NU8).
    pub pq_spendable: Zatoshis,
    pub pq_pending: Zatoshis,
    /// Bonsai key profile of the account ("custody" or "regular"), if known.
    pub pq_profile: Option<&'static str>,
    /// Background Bonsai key discovery: "running", "done" or "failed".
    pub pq_discovery: Option<&'static str>,
    /// A restore found funds under the other key profile too (not shown).
    pub pq_other_profile_funded: bool,
    /// Transparent coinbase not yet spendable (node store only; zero otherwise).
    pub transparent_immature: Zatoshis,
    /// What unmined sends, open PCZTs and mempool transactions hold, by
    /// reason (node store only; `None` otherwise). In no other bucket.
    pub held: Option<crate::lean_m::HeldBy>,
}

impl Default for Balances {
    fn default() -> Self {
        Self {
            spendable: Zatoshis::ZERO,
            pending: Zatoshis::ZERO,
            immature: Zatoshis::ZERO,
            unspendable_sapling: Zatoshis::ZERO,
            total: Zatoshis::ZERO,
            transparent_spendable: Zatoshis::ZERO,
            transparent_pending: Zatoshis::ZERO,
            pq_spendable: Zatoshis::ZERO,
            pq_pending: Zatoshis::ZERO,
            pq_profile: None,
            pq_discovery: None,
            pq_other_profile_funded: false,
            transparent_immature: Zatoshis::ZERO,
            held: None,
        }
    }
}

pub fn balances(db: &Db, policy: ConfirmationsPolicy) -> Result<Balances> {
    let account = default_account(db)?;
    let Some(summary) = summary(db, policy)? else {
        return Ok(Balances::default());
    };
    let Some(b) = summary.account_balances().get(&account) else {
        return Ok(Balances::default());
    };
    let pending = (b.change_pending_confirmation() + b.value_pending_spendability())
        .ok_or_else(|| anyhow!("balance overflow"))?;
    let t = b.unshielded_balance();
    let transparent_pending = (t.change_pending_confirmation() + t.value_pending_spendability())
        .ok_or_else(|| anyhow!("balance overflow"))?;
    Ok(Balances {
        spendable: b.spendable_value(),
        pending,
        immature: Zatoshis::ZERO,
        unspendable_sapling: Zatoshis::ZERO,
        total: b.total(),
        transparent_spendable: t.spendable_value(),
        transparent_pending,
        pq_spendable: Zatoshis::ZERO,
        pq_pending: Zatoshis::ZERO,
        pq_profile: None,
        pq_discovery: None,
        pq_other_profile_funded: false,
        transparent_immature: Zatoshis::ZERO,
        held: None,
    })
}

pub fn fully_scanned_height(db: &Db) -> Result<Option<BlockHeight>> {
    Ok(summary(db, default_policy())?.map(|s| s.fully_scanned_height()))
}

/// Zatoshis as a Bitcoin Core-style decimal ZEC amount.
///
/// Exact: the largest possible balance (21M ZEC = 2.1e15 zatoshis) is below
/// 2^53, so every value has an exact `f64` nearest the 8-decimal string.
pub fn zec_amount(z: Zatoshis) -> f64 {
    let z = z.into_u64();
    format!("{}.{:08}", z / 100_000_000, z % 100_000_000).parse().expect("decimal")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_render_exactly() {
        assert_eq!(zec_amount(Zatoshis::ZERO), 0.0);
        assert_eq!(zec_amount(Zatoshis::const_from_u64(1)), 0.00000001);
        assert_eq!(zec_amount(Zatoshis::const_from_u64(123_456_789)), 1.23456789);
        assert_eq!(serde_json::json!(zec_amount(Zatoshis::const_from_u64(10_000_000))).to_string(), "0.1");
        assert_eq!(zec_amount(Zatoshis::const_from_u64(2_100_000_000_000_000)), 21_000_000.0);
    }

    #[test]
    fn policies_never_allow_zero_conf_shielding() {
        for p in [default_policy(), confirmations_policy(None).unwrap(), confirmations_policy(Some(1)).unwrap()] {
            assert!(!p.allow_zero_conf_shielding());
        }
    }

    #[test]
    fn minconf_zero_is_rejected() {
        assert!(confirmations_policy(Some(0)).is_err());
        assert!(confirmations_policy(Some(1)).is_ok());
        assert!(confirmations_policy(None).is_ok());
    }

    #[test]
    fn fresh_database_migrates_and_has_no_account() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open(&dir.path().join("w.sqlite"), Network::TestNetwork).unwrap();
        init_or_migrate(&mut db, None).unwrap();
        assert!(default_account(&db).is_err());
        // Migrating twice is a no-op.
        init_or_migrate(&mut db, None).unwrap();
    }
}

#[cfg(test)]
mod busy_tests {
    use super::*;

    #[test]
    fn retries_busy_then_succeeds_and_passes_other_errors_through() {
        let mut calls = 0;
        let r: std::result::Result<u32, String> = retry_busy(Clone::clone, || {
            calls += 1;
            if calls < 3 { Err("generating address: database is locked".into()) } else { Ok(7) }
        });
        assert_eq!((r, calls), (Ok(7), 3));

        let mut calls = 0;
        let r: std::result::Result<u32, String> = retry_busy(Clone::clone, || {
            calls += 1;
            Err("insufficient funds".into())
        });
        assert_eq!((r, calls), (Err("insufficient funds".into()), 1));
        assert!(is_busy("SQLITE_BUSY: Database is busy"));
    }
}

/// Longest address text the RPC parses. A Unified Address with every receiver
/// is a few hundred characters; Base58 decoding costs time quadratic in the
/// length (200,000 characters took 8.5 s of one core), and addresses often
/// come straight from an exchange's customers.
pub const MAX_ADDRESS_CHARS: usize = 4096;

/// `Address::decode`, refusing text too long to be an address.
pub fn decode_address<P: zcash_protocol::consensus::Parameters>(
    network: &P,
    text: &str,
) -> Option<zcash_keys::address::Address> {
    if text.len() > MAX_ADDRESS_CHARS {
        return None;
    }
    zcash_keys::address::Address::decode(network, text)
}

#[cfg(test)]
mod address_len_tests {
    #[test]
    fn overlong_address_text_is_refused_quickly() {
        let net = crate::net::Network::TestNetwork;
        let t0 = std::time::Instant::now();
        for c in ["a", "t", "1", "u"] {
            assert!(super::decode_address(&net, &c.repeat(1 << 20)).is_none());
        }
        assert!(t0.elapsed() < std::time::Duration::from_secs(1));
        assert!(super::decode_address(&net, "tmBsTi2xWTjUdEXnuTceL7fecEQKeWaPDJd").is_some());
    }
}
