//! Post-quantum transparent (Bonsai) receivers in the node store.
//!
//! A Bonsai key cannot be derived from a viewing key: its public key comes
//! from the seed, so addresses are issued while the wallet is unlocked and
//! their public keys stored. Each key gives one receiver: a 32-byte
//! commitment, encoded as a `tu…` (`tutest…` on Testnet) address. The node's
//! address index answers for those strings like it does for t-addresses, so
//! coins are found the same way: one `getaddressutxos` per pass.
//!
//! Everything here starts at NU8, on every network ([`active`]): Mainnet's
//! 3,685,000. The key derivation matches the published vectors on every
//! network (see the tests). Common 7.0 still gives the post-quantum receiver a
//! provisional typecode (0x04): if the ZIP assigns another, addresses issued
//! under 0x04 must be issued again (coins received stay spendable: an output
//! holds the commitment, not the typecode).
//!
//! Key profile: Bonsai keys are "custody" (unpruned: a 2^28-signature budget,
//! ~0.4 s to derive or sign) or "regular" (pruned: 2^21 signatures, ~30-50 ms).
//! A wallet server signs a lot, so new accounts use custody keys
//! (`pq_profile`). One seed gives different keys (and addresses) under each
//! profile, and keys are numbered per profile, so an account keeps the
//! profile of its first key; a restore finds which one was used.

use std::sync::atomic::{AtomicU8, Ordering};

use anyhow::{Result, anyhow, bail};
use secrecy::{ExposeSecret, SecretVec};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqProfile, PqScheme, PqSigner, SeedPqSigner};
use zcash_client_backend::pq_transparent::PqTransparentReceiver;
use zcash_primitives::transaction::fees::zip317;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters};

use crate::lean::{Bytes32, Store, arr};
use crate::net::Network;
use crate::node_rpc::{NodeClient, Utxo};

pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS pq_keys(
      account INTEGER NOT NULL, idx INTEGER NOT NULL, public_key BLOB NOT NULL,
      commitment BLOB NOT NULL, address TEXT NOT NULL, exposed_at INTEGER, used INTEGER NOT NULL,
      PRIMARY KEY(account, idx)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS pq_utxos(
      txid BLOB NOT NULL, idx INTEGER NOT NULL, value_zat INTEGER NOT NULL, height INTEGER NOT NULL,
      account INTEGER NOT NULL, key_idx INTEGER NOT NULL, pending_txid BLOB, pending_expiry INTEGER,
      coinbase INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(txid, idx)) WITHOUT ROWID;";

/// Stores written before a Bonsai coin recorded whether a coinbase paid it.
pub(crate) fn migrate(conn: &rusqlite::Connection) -> Result<()> {
    let has: bool = conn.prepare("SELECT 1 FROM pragma_table_info('pq_utxos') WHERE name = 'coinbase'")?.exists([])?;
    if !has {
        conn.execute_batch("ALTER TABLE pq_utxos ADD COLUMN coinbase INTEGER NOT NULL DEFAULT 0")?;
    }
    Ok(())
}

/// Keys in a row without funds that a restore checks before it stops (and the
/// most unfunded addresses that may be handed out past the last funded one):
/// `pq_gap_limit`. Smaller than the transparent deposit gap because each
/// custody key costs ~3.5 CPU-seconds to derive (~0.2 s on 16 cores).
pub const DEFAULT_GAP: u32 = 20;
static GAP_LIMIT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(DEFAULT_GAP);

pub fn set_gap_limit(n: u32) {
    GAP_LIMIT.store(n.max(1), Ordering::SeqCst);
}

fn gap() -> u32 {
    GAP_LIMIT.load(Ordering::SeqCst)
}

/// Where an account's background key discovery stands (see [`spawn_discovery`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Discovery {
    Running,
    Done,
    Failed(String),
}

impl Discovery {
    pub fn name(&self) -> &'static str {
        match self {
            Discovery::Running => "running",
            Discovery::Done => "done",
            Discovery::Failed(_) => "failed",
        }
    }
}

/// Profile of new accounts' keys (`pq_profile`); custody by default.
static DEFAULT_PROFILE: AtomicU8 = AtomicU8::new(1);

pub fn set_default_profile(p: PqProfile) {
    DEFAULT_PROFILE.store(p.code(), Ordering::SeqCst);
}

pub(crate) fn default_profile() -> PqProfile {
    PqProfile::from_code(DEFAULT_PROFILE.load(Ordering::SeqCst)).unwrap_or(PqProfile::HighVolume)
}

/// Parse `pq_profile`: custody/unpruned or regular/pruned.
pub fn parse_profile(s: &str) -> Option<PqProfile> {
    match s {
        "custody" | "unpruned" | "high-volume" => Some(PqProfile::HighVolume),
        "regular" | "pruned" => Some(PqProfile::Regular),
        _ => None,
    }
}

pub fn profile_name(p: PqProfile) -> &'static str {
    match p {
        PqProfile::HighVolume => "custody",
        PqProfile::Regular => "regular",
    }
}

fn policy(profile: PqProfile) -> PqKeyPolicy {
    PqKeyPolicy { scheme: PqScheme::Bonsai, profile }
}

/// The signer origin (ZIP 333) of the account's external key at `index`.
fn key_origin(
    network: &Network,
    account: zip32::AccountId,
    index: u32,
    profile: PqProfile,
) -> Result<zakura_pq_keys::PqKeyOrigin> {
    Ok(zakura_pq_keys::PqKeyOrigin {
        network: network.network_type(),
        account,
        policy: policy(profile),
        scope: zakura_pq_keys::PqKeyScope::External,
        index: PqKeyIndex::new(index).ok_or_else(|| anyhow!("bad key index"))?,
    })
}

/// The PCZT key origin (ZIP 374) of the same key: ZIP 333 and the full path
/// after it, `[coin_type, account, scope, index]`, with the scheme and mode bytes.
fn pczt_key_origin(
    fingerprint: [u8; 32],
    network: &Network,
    account: u32,
    index: u32,
    profile: PqProfile,
) -> zcash_primitives::transaction::pq::pczt::KeyOrigin {
    use zcash_protocol::consensus::NetworkConstants;
    zcash_primitives::transaction::pq::pczt::KeyOrigin::new(
        fingerprint,
        u32::from(zakura_pq_keys::ZIP_NUMBER),
        vec![
            network.network_type().coin_type(),
            account,
            u32::from(zakura_pq_keys::PqKeyScope::External.code()),
            index,
        ],
        policy(profile).scheme.code(),
        profile.code(),
    )
}

/// Received funds are spendable at this depth (ZIP 315, as for t-addresses).
pub const MIN_CONF: u32 = 10;

#[derive(Clone, Debug, PartialEq)]
pub struct PqKey {
    pub account: u32,
    pub index: u32,
    pub public_key: Vec<u8>,
    pub commitment: Bytes32,
    pub address: String,
    /// Chain tip when the address was handed out.
    pub exposed_at: Option<u32>,
    /// It has received funds.
    pub used: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PqUtxo {
    pub txid: Bytes32,
    pub index: u32,
    pub value_zat: u64,
    pub height: u32,
    pub account: u32,
    pub key: u32,
    /// A transaction of ours spending it that is not mined yet: (txid, expiry height).
    pub pending: Option<(Bytes32, u32)>,
    /// Paid by a coinbase (a v7 coinbase can pay a Bonsai output): spendable
    /// only after [`crate::lean_t::COINBASE_MATURITY`] blocks.
    pub coinbase: bool,
}

impl PqUtxo {
    /// Spendable at `target` with `min_conf` confirmations (a coinbase coin
    /// also needs to be mature).
    pub fn spendable(&self, target: u32, min_conf: u32) -> bool {
        let confs = target.saturating_sub(self.height);
        // As for transparent coins: not one mined above the node's tip.
        let deep = self.height > 0 && self.height < target && confs >= min_conf;
        let mature = !self.coinbase || confs >= crate::lean_t::COINBASE_MATURITY;
        let free = self.pending.is_none_or(|(_, exp)| exp != 0 && exp < target);
        deep && mature && free
    }
}

/// Post-quantum (Bonsai) keys, addresses and payments start at NU8, on every
/// network: `next` is the height of the next block, the one a payment built
/// now would be mined in. Mainnet activates NU8 at 3,685,000.
pub fn active(network: &Network, next: u32) -> Result<()> {
    if network.is_nu_active(NetworkUpgrade::Nu8, BlockHeight::from_u32(next)) {
        return Ok(());
    }
    match network.activation_height(NetworkUpgrade::Nu8) {
        Some(at) => bail!(
            "post-quantum (Bonsai) addresses and payments start at NU8 (block {at}); the wallet's next block is {next}"
        ),
        None => bail!("post-quantum (Bonsai) addresses and payments need NU8, which this network does not schedule"),
    }
}

impl Store {
    /// The next block's height as post-quantum keys and payments see it: one
    /// past the node's tip, or past the last scanned block before the node
    /// has reported one.
    pub(crate) fn pq_next_height(&self) -> u32 {
        self.chain_tip.or(self.scanned_height()).unwrap_or(0) + 1
    }

    /// The next block's height as post-quantum coin listings, balances and
    /// selection judge confirmations and holds: one past `verified_tip`, so a
    /// coin a send of ours spent in a block not scanned yet stays held.
    pub(crate) fn pq_spend_height(&self) -> u32 {
        self.verified_tip() + 1
    }

    pub(crate) fn load_pq(&mut self) -> Result<()> {
        let keys = self
            .conn
            .prepare(
                "SELECT account, idx, public_key, commitment, address, exposed_at, used FROM pq_keys
                 ORDER BY account, idx",
            )?
            .query_map([], |r| {
                Ok((
                    r.get::<_, u32>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<u32>>(5)?,
                    r.get::<_, bool>(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        self.pq_keys = keys
            .into_iter()
            .map(|(account, index, public_key, c, address, exposed_at, used)| {
                Ok(PqKey { account, index, public_key, commitment: arr(&c)?, address, exposed_at, used })
            })
            .collect::<Result<_>>()?;
        let mut utxos = self
            .conn
            .prepare(
                "SELECT txid, idx, value_zat, height, account, key_idx, pending_txid, pending_expiry, coinbase FROM pq_utxos",
            )?
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, u32>(4)?,
                    r.get::<_, u32>(5)?,
                    r.get::<_, Option<Vec<u8>>>(6)?,
                    r.get::<_, Option<u32>>(7)?,
                    r.get::<_, bool>(8)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        utxos.sort_unstable_by(|a, b| (a.3, &a.0, a.1).cmp(&(b.3, &b.0, b.1)));
        self.pq_utxos = utxos
            .into_iter()
            .map(|(txid, index, v, height, account, key, pt, pe, coinbase)| {
                Ok(PqUtxo {
                    txid: arr(&txid)?,
                    index,
                    value_zat: u64::try_from(v)?,
                    height,
                    account,
                    key,
                    pending: match (pt, pe) {
                        (Some(t), Some(e)) => Some((arr(&t)?, e)),
                        _ => None,
                    },
                    coinbase,
                })
            })
            .collect::<Result<_>>()?;
        Ok(())
    }

    pub(crate) fn insert_pq_key(&mut self, k: PqKey) -> Result<()> {
        self.conn.execute(
            "INSERT INTO pq_keys(account, idx, public_key, commitment, address, exposed_at, used)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![k.account, k.index, &k.public_key, &k.commitment[..], &k.address, k.exposed_at, k.used],
        )?;
        self.pq_keys.push(k);
        Ok(())
    }

    /// Record that the key behind `commitment` received funds.
    pub(crate) fn mark_pq_used(&mut self, commitment: &Bytes32) -> Result<()> {
        if let Some(k) = self.pq_keys.iter_mut().find(|k| &k.commitment == commitment && !k.used) {
            k.used = true;
            let (account, index) = (k.account, k.index);
            self.conn.execute(
                "UPDATE pq_keys SET used = 1 WHERE account = ?1 AND idx = ?2",
                rusqlite::params![account, index],
            )?;
        }
        Ok(())
    }

    /// The key behind a `tu…` address of ours.
    pub fn pq_key_by_address(&self, address: &str) -> Option<&PqKey> {
        self.pq_keys.iter().find(|k| k.address == address)
    }

    /// The key whose receiver has `commitment`.
    pub fn pq_key_by_commitment(&self, commitment: &Bytes32) -> Option<&PqKey> {
        self.pq_keys.iter().find(|k| &k.commitment == commitment)
    }

    /// [`Store::replace_pq_utxos_with`], no coin from a coinbase.
    #[cfg(test)]
    pub(crate) fn replace_pq_utxos(&mut self, reported: &[Utxo]) -> Result<usize> {
        self.replace_pq_utxos_with(reported, &std::collections::HashMap::new())
    }

    /// [`Store::replace_pq_utxos_at`] for a listing good to the recorded tip.
    #[cfg(test)]
    pub(crate) fn replace_pq_utxos_with(
        &mut self,
        reported: &[Utxo],
        coinbase: &std::collections::HashMap<(Bytes32, u32), bool>,
    ) -> Result<usize> {
        match self.chain_tip.or(self.scanned_height()) {
            Some(at) => self.replace_pq_utxos_at(reported, coinbase, at),
            None => self.replace_pq_utxos_inner(reported, coinbase, None),
        }
    }

    /// Mirror the node's PQ coins for our addresses (`reported` from
    /// `getaddressutxos`), keeping holds by our unmined transactions.
    /// `coinbase`: whether each newly reported coin was paid by a coinbase
    /// (coins already known keep their flag). `at`: the height the listing is
    /// good to (`NodeClient::address_utxos_at`), recorded as `pq_checked_at`.
    pub(crate) fn replace_pq_utxos_at(
        &mut self,
        reported: &[Utxo],
        coinbase: &std::collections::HashMap<(Bytes32, u32), bool>,
        at: u32,
    ) -> Result<usize> {
        // An older listing is not used, as for transparent coins.
        let at = self.listing_height(at);
        if self.pq_checked_at.is_some_and(|h| at < h) {
            tracing::debug!("the node's Bonsai coin listing (height {at}) is older than ours: not used");
            return Ok(self.pq_utxos.len());
        }
        let n = self.replace_pq_utxos_inner(reported, coinbase, Some(at))?;
        self.pq_checked_at = Some(at);
        Ok(n)
    }

    fn replace_pq_utxos_inner(
        &mut self,
        reported: &[Utxo],
        coinbase: &std::collections::HashMap<(Bytes32, u32), bool>,
        at: Option<u32>,
    ) -> Result<usize> {
        // Per known coin: its hold and whether a coinbase paid it.
        type Known = (Option<(Bytes32, u32)>, bool);
        let old: std::collections::HashMap<(Bytes32, u32), Known> =
            self.pq_utxos.iter().map(|u| ((u.txid, u.index), (u.pending, u.coinbase))).collect();
        // Holds recorded before the coin was known (a send spending it, or
        // `zipherd rescan` carrying a hold over).
        let tx = self.conn.unchecked_transaction()?;
        let held = self.held_outpoints(at)?;
        let claims = self.claims(None)?;
        let keys: std::collections::HashMap<&str, &PqKey> = self.pq_keys.iter().map(|k| (&k.address[..], k)).collect();
        let mut next = vec![];
        let mut seen = std::collections::HashSet::new();
        let mut newly_used = std::collections::HashSet::new();
        for r in reported {
            let Some(k) = keys.get(&r.address[..]) else { continue };
            if !seen.insert((r.txid, r.index)) {
                continue;
            }
            if !k.used {
                newly_used.insert((k.account, k.index));
            }
            next.push(PqUtxo {
                txid: r.txid,
                index: r.index,
                value_zat: r.value_zat,
                height: r.height,
                account: k.account,
                key: k.index,
                pending: self.next_hold(
                    &(r.txid, r.index),
                    old.get(&(r.txid, r.index)).and_then(|o| o.0).or_else(|| held.get(&(r.txid, r.index)).copied()),
                    at,
                    &claims,
                ),
                coinbase: coinbase
                    .get(&(r.txid, r.index))
                    .copied()
                    .unwrap_or_else(|| old.get(&(r.txid, r.index)).is_some_and(|o| o.1)),
            });
        }
        next.sort_by_key(|u| (u.height, u.txid, u.index));
        // The same coins and holds as before: nothing to rewrite.
        if next == self.pq_utxos && newly_used.is_empty() && !seen.iter().any(|k| held.contains_key(k)) {
            if let Some(at) = at.filter(|_| at != self.pq_checked_at) {
                self.record_checked_at("pq_checked_at", at)?;
            }
            tx.commit()?;
            return Ok(self.pq_utxos.len());
        }
        // A hold lives in one place, as for transparent coins
        // (`replace_utxos_at`): on the coin while it is listed (so releasing
        // it there is final), in `held_outpoints` while it is not (so it is
        // still held if a reorg brings the coin back).
        let listed: std::collections::HashSet<(Bytes32, u32)> = next.iter().map(|u| (u.txid, u.index)).collect();
        for (t, i) in listed.iter().filter(|k| held.contains_key(*k)) {
            tx.prepare_cached("DELETE FROM held_outpoints WHERE txid = ?1 AND idx = ?2")?
                .execute(rusqlite::params![&t[..], i])?;
        }
        for ((t, i), (pending, _)) in old.iter().filter(|(k, _)| !listed.contains(*k)) {
            if let Some(hold) = pending {
                crate::lean_m::put_waiting_hold(&tx, &(*t, *i), hold)?;
            }
        }
        tx.execute("DELETE FROM pq_utxos", [])?;
        {
            let mut q = tx.prepare_cached(
                "INSERT INTO pq_utxos(txid, idx, value_zat, height, account, key_idx, pending_txid, pending_expiry,
                                      coinbase)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            for u in &next {
                q.execute(rusqlite::params![
                    &u.txid[..],
                    u.index,
                    i64::try_from(u.value_zat)?,
                    u.height,
                    u.account,
                    u.key,
                    u.pending.map(|p| p.0.to_vec()),
                    u.pending.map(|p| p.1),
                    u.coinbase,
                ])?;
            }
            for (account, index) in &newly_used {
                tx.execute(
                    "UPDATE pq_keys SET used = 1 WHERE account = ?1 AND idx = ?2",
                    rusqlite::params![account, index],
                )?;
            }
        }
        // With the coins, as for transparent ones.
        if let Some(at) = at {
            self.record_checked_at("pq_checked_at", at)?;
        }
        tx.commit()?;
        for k in self.pq_keys.iter_mut().filter(|k| newly_used.contains(&(k.account, k.index))) {
            k.used = true;
        }
        self.pq_utxos = next;
        Ok(self.pq_utxos.len())
    }

    /// The key profile of `account`: the one recorded with its first key; an
    /// account with keys and no record has regular keys (issued before
    /// profiles were recorded); otherwise the configured default.
    pub fn pq_profile(&self, account: u32) -> Result<PqProfile> {
        self.pq_profile_or(account, default_profile())
    }

    /// [`Store::pq_profile`] with the configured default given.
    pub(crate) fn pq_profile_or(&self, account: u32, default: PqProfile) -> Result<PqProfile> {
        Ok(match self.pq_profile_recorded(account)? {
            Some(p) => p,
            None if self.pq_keys.iter().any(|k| k.account == account) => PqProfile::Regular,
            None => default,
        })
    }

    /// Record `p` as `account`'s profile. The first record stands; recording
    /// another is an error (one account never holds keys of both profiles).
    pub(crate) fn fix_pq_profile(&self, account: u32, p: PqProfile) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES (?1, ?2)",
            rusqlite::params![format!("pq_profile_{account}"), p.code()],
        )?;
        match self.pq_profile_recorded(account)? {
            Some(q) if q != p => {
                bail!("account {account} has {} post-quantum keys, not {}", profile_name(q), profile_name(p))
            }
            _ => Ok(()),
        }
    }

    /// A post-quantum `meta` value; `None` when there is no row (any other
    /// database error is returned).
    fn pq_meta(&self, key: &str) -> Result<Option<u32>> {
        use rusqlite::OptionalExtension;
        Ok(self.conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    /// The profile recorded for `account`, if any.
    pub(crate) fn pq_profile_recorded(&self, account: u32) -> Result<Option<PqProfile>> {
        self.pq_meta(&format!("pq_profile_{account}"))?
            .map(|c| {
                u8::try_from(c)
                    .ok()
                    .and_then(PqProfile::from_code)
                    .ok_or_else(|| anyhow!("unknown post-quantum key profile {c}"))
            })
            .transpose()
    }

    fn pq_profile_fixed(&self, account: u32) -> Result<bool> {
        Ok(self.pq_meta(&format!("pq_profile_{account}"))?.is_some())
    }

    /// A restore found funds under both key profiles of `account` and adopted
    /// the configured one: the other profile's funds are not tracked.
    pub fn pq_other_profile_funded(&self, account: u32) -> Result<bool> {
        Ok(self.pq_meta(&format!("pq_other_profile_funded_{account}"))?.is_some_and(|v| v != 0))
    }

    fn set_pq_other_profile_funded(&self, account: u32) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?1, 1)",
            [format!("pq_other_profile_funded_{account}")],
        )?;
        Ok(())
    }

    /// The gap `account`'s horizon uses: the configured one, or the largest
    /// this store has handed out addresses with, if larger (lowering
    /// `pq_gap_limit` never puts a handed-out key past the horizon).
    pub(crate) fn pq_gap(&self, account: u32, configured: u32) -> Result<u32> {
        Ok(self.pq_meta(&format!("pq_gap_used_{account}"))?.map_or(configured, |g| g.max(configured)))
    }

    fn note_pq_gap_used(&self, account: u32, gap: u32) -> Result<()> {
        let key = format!("pq_gap_used_{account}");
        if self.pq_meta(&key)?.is_none_or(|g| g < gap) {
            self.conn
                .execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?1, ?2)", rusqlite::params![key, gap])?;
        }
        Ok(())
    }

    /// Cancel `account`'s running key discovery (`walletlock`); its state
    /// becomes failed. Returns whether one was running.
    pub fn abort_pq_discovery(&mut self, account: u32) -> bool {
        let Some(task) = self.pq_discovery_tasks.remove(&account) else { return false };
        task.abort();
        self.pq_discovery.insert(account, Discovery::Failed(CANCELLED.into()));
        true
    }

    /// Bonsai coins `z_gettotalbalance minconf` counts: mature, not held by
    /// an unmined spend, and at least `minconf` deep (mined coins have at
    /// least 1). Unmined Bonsai outputs to us are counted by the store's
    /// own `total_balance` at minconf 0.
    pub fn pq_total(&self, account: u32, target: u32, minconf: u32) -> u64 {
        self.pq_utxos
            .iter()
            .filter(|u| u.account == account && u.spendable(target, minconf.max(1)) && !self.pq_held(u.pending, target))
            .map(|u| u.value_zat)
            .sum()
    }

    /// PQ coins of `account` at `target`: (spendable, not deep enough or
    /// immature). Coins an unmined transaction spends are in neither:
    /// `Store::balances` counts them as held.
    pub fn pq_balance(&self, account: u32, target: u32) -> (u64, u64) {
        self.pq_utxos.iter().filter(|u| u.account == account && !self.pq_held(u.pending, target)).fold(
            (0, 0),
            |(s, p), u| {
                if u.spendable(target, MIN_CONF) { (s + u.value_zat, p) } else { (s, p + u.value_zat) }
            },
        )
    }
}

/// What deriving a key of `account` needs from the store (read under its
/// lock; deriving a custody key takes ~0.4 s, done without it).
#[derive(Clone)]
pub(crate) struct KeyCtx {
    row: crate::lean::AccountRow,
    tip: u32,
}

fn key_ctx(store: &Store, account: u32) -> Result<KeyCtx> {
    let row = store.accounts.iter().find(|a| a.id == account).cloned().ok_or_else(|| anyhow!("no such account"))?;
    Ok(KeyCtx { row, tip: store.chain_tip.or(store.scanned_height()).unwrap_or(0) })
}

/// The Bonsai key of `account` at `index` under `profile`, derived from
/// `seed` (which must be the account's own). Not stored.
fn derive_key(
    ctx: &KeyCtx,
    network: Network,
    seed: &SecretVec<u8>,
    account: u32,
    index: u32,
    profile: PqProfile,
) -> Result<PqKey> {
    active(&network, ctx.tip + 1)?;
    derive_key_on(ctx, network, seed, account, index, profile)
}

/// [`derive_key`] without the network guard: the derivation itself, which the
/// published vectors check on every network.
fn derive_key_on(
    ctx: &KeyCtx,
    network: Network,
    seed: &SecretVec<u8>,
    account: u32,
    index: u32,
    profile: PqProfile,
) -> Result<PqKey> {
    let row = &ctx.row;
    let zip32_raw = row.zip32_index.ok_or_else(|| anyhow!("this account has no seed (watch-only)"))?;
    let zip32_index = zip32::AccountId::try_from(zip32_raw).map_err(|_| anyhow!("bad account index"))?;
    let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, seed.expose_secret(), zip32_index)
        .map_err(|e| anyhow!("key derivation failed: {e:?}"))?;
    if crate::wallet::UfvkText::text(&usk.to_unified_full_viewing_key(), &network)? != row.ufvk {
        bail!("the unlocked seed does not match this account");
    }
    let target = BlockHeight::from_u32(ctx.tip + 1);
    let mut signer = SeedPqSigner::new(seed, &network, target)
        .map_err(|e| anyhow!("post-quantum keys are not available at height {target}: {e:?}"))?;
    let key_index = |i: u32| PqKeyIndex::new(i).ok_or_else(|| anyhow!("post-quantum key index {i} out of range"));
    let keys = signer
        .keygen_public(zip32_index, policy(profile), key_index(index)?..key_index(index + 1)?)
        .map_err(|e| anyhow!("issuing a post-quantum key: {e:?}"))?;
    let key = keys.first().ok_or_else(|| anyhow!("the signer returned no key"))?;
    let receiver = match profile {
        PqProfile::Regular => PqTransparentReceiver::from_provisioned_key(&network, key, target)
            .map_err(|e| anyhow!("post-quantum receiver: {e:?}"))?,
        // The wallet library issues receivers for its first-slice (regular)
        // policy only. A custody key's receiver is computed the same way, from
        // the same single-key commitment, and verified by the same rules.
        PqProfile::HighVolume => {
            zcash_client_backend::pq_transparent::check_activation(&network, target)
                .map_err(|e| anyhow!("post-quantum receiver: {e:?}"))?;
            let commitment = zcash_transparent::pq::single_key::commitment(
                zcash_transparent::pq::ParameterSet::Bonsai,
                &key.public_key,
            )
            .map_err(|e| anyhow!("post-quantum receiver: {e:?}"))?;
            PqTransparentReceiver::from_commitment(
                network.network_type(),
                zcash_address::unified::PqScheme::Bonsai,
                commitment,
            )
        }
    };
    Ok(PqKey {
        account,
        index,
        public_key: key.public_key.to_vec(),
        commitment: *receiver.commitment(),
        address: receiver.address(),
        exposed_at: None,
        used: false,
    })
}

// Discovery and hand-out rules, apart from key derivation and the node (both
// slow), so they can be checked over many scenarios with stand-ins.

/// The profile other than `p`.
pub(crate) fn other_profile(p: PqProfile) -> PqProfile {
    match p {
        PqProfile::HighVolume => PqProfile::Regular,
        PqProfile::Regular => PqProfile::HighVolume,
    }
}

/// Where `account`'s stored keys stand: the next index to derive, and the
/// horizon (`gap` keys past the last funded one, or `gap` when none is). A
/// restore from the seed finds every key below the horizon.
pub(crate) fn frontier(keys: &[PqKey], account: u32, gap: u32) -> (u32, u32) {
    let next = keys.iter().filter(|k| k.account == account).map(|k| k.index + 1).max().unwrap_or(0);
    (next, last_funded(keys, account).map_or(gap, |u| u + 1 + gap))
}

/// The index of `account`'s last funded key.
fn last_funded(keys: &[PqKey], account: u32) -> Option<u32> {
    keys.iter().filter(|k| k.account == account && k.used).map(|k| k.index).max()
}

/// What [`new_address`] hands out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HandOut {
    /// The lowest stored key not handed out and not funded.
    Stored(u32),
    /// A key derived at this index.
    New(u32),
    /// Nothing: the next index is past the horizon.
    Beyond(u32),
}

pub(crate) fn hand_out(keys: &[PqKey], account: u32, gap: u32) -> HandOut {
    let stored = keys.iter().filter(|k| k.account == account && k.exposed_at.is_none() && !k.used);
    if let Some(k) = stored.min_by_key(|k| k.index) {
        return HandOut::Stored(k.index);
    }
    match frontier(keys, account, gap) {
        (next, horizon) if next >= horizon => HandOut::Beyond(next),
        (next, _) => HandOut::New(next),
    }
}

/// The profile a restore adopts, given whether the seed's first keys under
/// the configured and under the other profile received funds: the configured
/// one when its keys did, else the other when its keys did, else none.
pub(crate) fn adopt(configured: PqProfile, configured_funded: bool, other_funded: bool) -> Option<PqProfile> {
    match (configured_funded, other_funded) {
        (true, _) => Some(configured),
        (false, true) => Some(other_profile(configured)),
        (false, false) => None,
    }
}

/// The gap a restore needs to find key `index` of `account`: how far it is
/// past the last funded key.
fn gap_needed(keys: &[PqKey], account: u32, index: u32) -> u32 {
    last_funded(keys, account).map_or(index + 1, |u| index.saturating_sub(u))
}

/// Whether `account` needs a discovery before a Bonsai address is handed
/// out: a restore (no keys, profile not fixed) for which none has run since
/// startup.
pub(crate) fn discovery_due(store: &Store, account: u32) -> Result<bool> {
    Ok(!store.pq_discovery.contains_key(&account)
        && !store.pq_keys.iter().any(|k| k.account == account)
        && !store.pq_profile_fixed(account)?)
}

/// Hand out the next Bonsai address of `account`: a key found by discovery and
/// not handed out yet, or a new one issued from the seed.
pub fn new_address(store: &mut Store, network: Network, seed: &SecretVec<u8>, account: u32) -> Result<String> {
    active(&network, store.pq_next_height())?;
    new_address_with(store, account, default_profile(), gap(), |ctx, profile, index| {
        derive_key(ctx, network, seed, account, index, profile)
    })
}

/// Whether a Bonsai address for `account` must wait: a restore's discovery is
/// still finding which key profile the account used.
pub(crate) fn hand_out_waits(store: &Store, account: u32) -> Result<bool> {
    Ok(store.pq_discovery.get(&account) == Some(&Discovery::Running) && !store.pq_profile_fixed(account)?)
}

/// How long `getnewaddress "bonsai"` waits for that discovery (custody keys
/// take seconds each to derive; a first run is typically under half a minute).
pub const HAND_OUT_WAIT: std::time::Duration = std::time::Duration::from_secs(90);

/// Wait up to `max` until [`hand_out_waits`] is false for `account`. Returns
/// whether it is (the store is only held to look).
pub async fn wait_for_hand_out(
    shared: &crate::lean::SharedStore,
    account: u32,
    max: std::time::Duration,
) -> Result<bool> {
    let until = tokio::time::Instant::now() + max;
    loop {
        if !hand_out_waits(&*shared.lock().await, account)? {
            return Ok(true);
        }
        if tokio::time::Instant::now() >= until {
            return Ok(false);
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// [`new_address`] with the default profile, the gap and key derivation given.
pub(crate) fn new_address_with(
    store: &mut Store,
    account: u32,
    default: PqProfile,
    gap: u32,
    derive: impl FnOnce(&KeyCtx, PqProfile, u32) -> Result<PqKey>,
) -> Result<String> {
    // A restore is still finding which profile the account used: a key
    // issued now could be of the wrong one.
    if hand_out_waits(store, account)? {
        bail!("post-quantum discovery is still running; retry shortly");
    }
    let tip = store.chain_tip.or(store.scanned_height()).unwrap_or(0);
    let gap = store.pq_gap(account, gap)?;
    let (index, address) = match hand_out(&store.pq_keys, account, gap) {
        HandOut::Stored(index) => {
            let k = store.pq_keys.iter_mut().find(|k| k.account == account && k.index == index).expect("stored key");
            k.exposed_at = Some(tip);
            let address = k.address.clone();
            store.conn.execute(
                "UPDATE pq_keys SET exposed_at = ?1 WHERE account = ?2 AND idx = ?3",
                rusqlite::params![tip, account, index],
            )?;
            (index, address)
        }
        HandOut::Beyond(next) => bail!(
            "post-quantum key {next} is beyond what a restore from the seed would find ({gap} unfunded addresses \
             past the last funded one); wait for deposits to earlier addresses"
        ),
        HandOut::New(next) => {
            let profile = store.pq_profile_or(account, default)?;
            let mut key = derive(&key_ctx(store, account)?, profile, next)?;
            store.fix_pq_profile(account, profile)?;
            key.exposed_at = Some(tip);
            let address = key.address.clone();
            store.insert_pq_key(key)?;
            (next, address)
        }
    };
    store.note_pq_gap_used(account, gap_needed(&store.pq_keys, account, index))?;
    Ok(address)
}

/// Refused until the operator agrees to reuse the mining address.
pub const MINING_REUSE: &str = "Payments to the same mining receiver are publicly linked. Set allow_reuse \
                                (argument 5) to true to agree to reuse this address.";

impl Store {
    /// Whether `account` has its mining address (key 0, reused by consent).
    pub fn pq_mining_enrolled(&self, account: u32) -> Result<bool> {
        Ok(self.pq_meta(&format!("pq_mining_{account}"))?.is_some_and(|v| v != 0))
    }

    fn enroll_pq_mining(&self, account: u32) -> Result<()> {
        if !self.pq_mining_enrolled(account)? {
            self.conn
                .execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?1, 1)", [format!("pq_mining_{account}")])?;
        }
        Ok(())
    }

    /// The profile `account`'s keys have, if it has any or one is recorded.
    fn pq_profile_known(&self, account: u32) -> Result<Option<PqProfile>> {
        Ok(match self.pq_profile_recorded(account)? {
            Some(p) => Some(p),
            None if self.pq_keys.iter().any(|k| k.account == account) => Some(PqProfile::Regular),
            None => None,
        })
    }
}

/// The mining address of `account`: its Bonsai key 0, the same for every
/// block, as zecd's `z_getaddressforaccount 0 ["pq"] 0 mode true` gives it.
/// Payments to it are publicly linked, so the first call needs
/// `allow_reuse`. `profile` must match the account's keys when it has any;
/// a new account takes it (or the configured default). The seed is needed
/// only to derive key 0 the first time.
pub fn mining_address(
    store: &mut Store,
    network: Network,
    seed: Option<&SecretVec<u8>>,
    account: u32,
    profile: Option<PqProfile>,
    allow_reuse: bool,
) -> Result<String> {
    active(&network, store.pq_next_height())?;
    mining_address_with(store, account, profile, allow_reuse, default_profile(), |ctx, p| {
        let seed =
            seed.ok_or_else(|| anyhow!("Error: Please enter the wallet passphrase with walletpassphrase first."))?;
        derive_key(ctx, network, seed, account, 0, p)
    })
}

/// [`mining_address`] with the default profile and key derivation given.
pub(crate) fn mining_address_with(
    store: &mut Store,
    account: u32,
    profile: Option<PqProfile>,
    allow_reuse: bool,
    default: PqProfile,
    derive: impl FnOnce(&KeyCtx, PqProfile) -> Result<PqKey>,
) -> Result<String> {
    if !allow_reuse && !store.pq_mining_enrolled(account)? {
        bail!(MINING_REUSE);
    }
    if hand_out_waits(store, account)? {
        bail!("post-quantum discovery is still running; retry shortly");
    }
    let chosen = match (store.pq_profile_known(account)?, profile) {
        (Some(have), Some(asked)) if have != asked => bail!(
            "this wallet has {} post-quantum keys, not {} (one seed gives a different mining address under each)",
            profile_name(have),
            profile_name(asked)
        ),
        (Some(have), _) => have,
        (None, asked) => asked.unwrap_or(default),
    };
    let tip = store.chain_tip.or(store.scanned_height()).unwrap_or(0);
    let address = match store.pq_keys.iter_mut().find(|k| k.account == account && k.index == 0) {
        Some(k) => {
            if k.exposed_at.is_none() {
                k.exposed_at = Some(tip);
                store.conn.execute(
                    "UPDATE pq_keys SET exposed_at = ?1 WHERE account = ?2 AND idx = 0",
                    rusqlite::params![tip, account],
                )?;
            }
            k.address.clone()
        }
        None => {
            let mut key = derive(&key_ctx(store, account)?, chosen)?;
            store.fix_pq_profile(account, chosen)?;
            key.exposed_at = Some(tip);
            let address = key.address.clone();
            store.insert_pq_key(key)?;
            store.note_pq_gap_used(account, gap_needed(&store.pq_keys, account, 0))?;
            address
        }
    };
    store.enroll_pq_mining(account)?;
    Ok(address)
}

impl Store {
    /// Store keys of `profile` discovery found for `account`. An index the
    /// account already holds (an address handed out meanwhile) keeps its key,
    /// marked funded if the node says so. Returns how many keys were added.
    fn store_found_keys(&mut self, account: u32, profile: PqProfile, keys: Vec<PqKey>) -> Result<usize> {
        self.fix_pq_profile(account, profile)?;
        let mut added = 0;
        for k in keys {
            match self.pq_keys.iter().find(|x| x.account == account && x.index == k.index) {
                Some(x) if x.commitment != k.commitment => {
                    bail!(
                        "post-quantum key {} of account {account} is not the seed's {} key",
                        k.index,
                        profile_name(profile)
                    )
                }
                Some(x) => {
                    if k.used && !x.used {
                        self.mark_pq_used(&k.commitment)?;
                    }
                }
                None => {
                    self.insert_pq_key(k)?;
                    added += 1;
                }
            }
        }
        Ok(added)
    }
}

/// Sends being built (selected, proved, signed) now, in this process.
static SENDS_BUILDING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Held while a send is built: background key discovery waits meanwhile, so
/// deriving custody keys (every core) does not slow a send's proofs.
pub(crate) struct SendBuilding;

impl SendBuilding {
    pub(crate) fn enter() -> Self {
        SENDS_BUILDING.fetch_add(1, Ordering::SeqCst);
        SendBuilding
    }
}

impl Drop for SendBuilding {
    fn drop(&mut self) {
        SENDS_BUILDING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Wait (a blocking thread) while a send is being built, for at most
/// `limit`; whether it ended waiting because none was.
fn wait_for_sends(limit: std::time::Duration) -> bool {
    let t = std::time::Instant::now();
    while SENDS_BUILDING.load(Ordering::SeqCst) > 0 {
        if t.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    true
}

/// Find the account's Bonsai keys after a restore from the seed: derive keys
/// in order and ask the node whether each address ever received funds, until
/// `pq_gap_limit` keys in a row have not (the window a deposit wallet needs, as for
/// t-addresses). Keys found unfunded are kept for the next addresses to hand
/// out. Returns how many keys were added.
pub async fn discover(
    client: &NodeClient,
    network: Network,
    shared: &crate::lean::SharedStore,
    seed: &SecretVec<u8>,
    account: u32,
) -> Result<usize> {
    let next = shared.lock().await.pq_next_height();
    active(&network, next)?;
    // Keys are derived without holding the store, a batch at a time, and the
    // node is asked about a batch's addresses in one request.
    let started = std::time::Instant::now();
    use std::sync::atomic::{AtomicU32, AtomicU64};
    // Microseconds deriving keys and waiting on the node, and node batches.
    let (derive_cell, node_cell, batch_cell) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU32::new(0));
    let (derive_ms, node_ms, batches) = (&derive_cell, &node_cell, &batch_cell);
    // One key after another: building a custody key already uses every core.
    let derive = |ctx: &KeyCtx, profile: PqProfile, range: std::ops::Range<u32>| -> Result<Vec<PqKey>> {
        let t = std::time::Instant::now();
        let keys = tokio::task::block_in_place(|| {
            // A key at a time, each after any send being built is done.
            range
                .map(|i| {
                    wait_for_sends(std::time::Duration::from_secs(600));
                    derive_key(ctx, network, seed, account, i, profile)
                })
                .collect()
        });
        derive_ms.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
        keys
    };
    // One JSON-RPC batch per batch of keys (a burst of separate requests is
    // refused by some public nodes), retried on transient errors.
    let funded = |keys: Vec<PqKey>| async move {
        let calls: Vec<(&str, serde_json::Value)> =
            keys.iter().map(|k| ("getaddressbalance", serde_json::json!([{ "addresses": [k.address] }]))).collect();
        let t = std::time::Instant::now();
        batches.fetch_add(1, Ordering::Relaxed);
        let _timer = scopeguard_node(node_ms, t);
        let mut last = None;
        for attempt in 0..4u32 {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(500 << attempt)).await;
            }
            match client.call_many(&calls).await {
                Ok(replies) => match replies.into_iter().collect::<Result<Vec<_>>>() {
                    Ok(values) => {
                        let used = values.iter().map(received).collect::<Result<Vec<_>>>()?;
                        return Ok(keys.into_iter().zip(used).map(|(k, used)| PqKey { used, ..k }).collect::<Vec<_>>());
                    }
                    Err(e) => last = Some(e),
                },
                Err(e) => last = Some(e),
            }
        }
        Err(last
            .unwrap_or_else(|| anyhow!("no reply"))
            .context("asking the node which post-quantum addresses were used"))
    };
    let (added, profile) = discover_with(shared, account, default_profile(), gap(), derive, funded).await?;
    tracing::info!(
        target: "zipherd::timing",
        "post-quantum discovery: {added} keys in {:.0} ms (deriving {:.0} ms, node {:.0} ms in {} batches, {})",
        started.elapsed().as_secs_f64() * 1e3,
        derive_ms.load(Ordering::Relaxed) as f64 / 1e3,
        node_ms.load(Ordering::Relaxed) as f64 / 1e3,
        batches.load(Ordering::Relaxed),
        profile.map_or("no funded keys yet", profile_name)
    );
    Ok(added)
}

/// Whether a `getaddressbalance` reply shows funds received; a reply without
/// `received` is an error (not "never funded", which would end a restore early).
fn received(reply: &serde_json::Value) -> Result<bool> {
    let n = reply["received"].as_u64().ok_or_else(|| anyhow!("getaddressbalance gave no `received`: {reply}"))?;
    Ok(n > 0)
}

/// [`discover`] with the default profile, the gap, key derivation and the
/// node's answer given. The store is never held while deriving or asking.
/// Returns how many keys were added and the account's profile (none when a
/// restore found no funded key: nothing is recorded, a later run probes again).
pub(crate) async fn discover_with<D, F, Fut>(
    shared: &crate::lean::SharedStore,
    account: u32,
    default: PqProfile,
    gap: u32,
    derive: D,
    funded: F,
) -> Result<(usize, Option<PqProfile>)>
where
    D: Fn(&KeyCtx, PqProfile, std::ops::Range<u32>) -> Result<Vec<PqKey>>,
    F: Fn(Vec<PqKey>) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<PqKey>>>,
{
    let (ctx, fresh, configured) = {
        let store = shared.lock().await;
        let fresh = !store.pq_keys.iter().any(|k| k.account == account) && !store.pq_profile_fixed(account)?;
        (key_ctx(&store, account)?, fresh, store.pq_profile_or(account, default)?)
    };
    let mut added = 0;
    let profile = if fresh {
        // A restore: the seed's first keys under each profile show which one
        // the wallet used.
        let mine = funded(derive(&ctx, configured, 0..gap)?).await?;
        let theirs = funded(derive(&ctx, other_profile(configured), 0..gap)?).await?;
        let any = |keys: &[PqKey]| keys.iter().any(|k| k.used);
        let Some(p) = adopt(configured, any(&mine), any(&theirs)) else {
            // Nothing funded yet: record nothing, so the next unlock probes
            // again (the node's index may catch up, or the gap be raised).
            return Ok((0, None));
        };
        let mut store = shared.lock().await;
        if any(&mine) && any(&theirs) {
            tracing::warn!(
                "post-quantum discovery: account {account} has funds under both key profiles; using {} keys, \
                 the {} keys' funds are not tracked",
                profile_name(p),
                profile_name(other_profile(p))
            );
            store.set_pq_other_profile_funded(account)?;
        }
        added += store.store_found_keys(account, p, if p == configured { mine } else { theirs })?;
        p
    } else {
        configured
    };
    shared.lock().await.fix_pq_profile(account, profile)?;
    // Up to `gap` keys past the last funded one; a batch that finds a funded
    // key moves that horizon and another batch follows. Stored keys past the
    // last funded one are asked about too, once per run: one handed out
    // meanwhile (or after a failed batch) may have been paid.
    let mut asked: std::collections::HashSet<u32> = if fresh { (0..gap).collect() } else { Default::default() };
    loop {
        let (unsure, range, ctx) = {
            let store = shared.lock().await;
            let (next, horizon) = frontier(&store.pq_keys, account, store.pq_gap(account, gap)?);
            let last = last_funded(&store.pq_keys, account);
            let unsure: Vec<PqKey> = (store.pq_keys.iter())
                .filter(|k| k.account == account && !k.used && last.is_none_or(|u| k.index > u))
                .filter(|k| !asked.contains(&k.index))
                .cloned()
                .collect();
            if unsure.is_empty() && next >= horizon {
                return Ok((added, Some(profile)));
            }
            (unsure, next..horizon.max(next), key_ctx(&store, account)?)
        };
        let mut batch = unsure;
        batch.extend(derive(&ctx, profile, range)?);
        asked.extend(batch.iter().map(|k| k.index));
        let batch = funded(batch).await?;
        added += shared.lock().await.store_found_keys(account, profile, batch)?;
    }
}

/// Adds the time since `t` to `acc` when dropped (whichever way the node
/// query returns).
fn scopeguard_node(acc: &std::sync::atomic::AtomicU64, t: std::time::Instant) -> impl Drop + '_ {
    struct Guard<'a>(&'a std::sync::atomic::AtomicU64, std::time::Instant);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(self.1.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
    }
    Guard(acc, t)
}

/// The discovery state after `walletlock` cancelled it.
pub const CANCELLED: &str = "cancelled by walletlock";

/// Run [`discover`] for `account` in the background (one at a time), so
/// unlocking returns as soon as the seed is decrypted. Its state is kept in the
/// store for `getbalances`.
pub async fn spawn_discovery(
    client: NodeClient,
    network: Network,
    shared: crate::lean::SharedStore,
    seed: SecretVec<u8>,
    account: u32,
) {
    let store = shared.clone();
    let task = async move {
        let result = discover(&client, network, &store, &seed, account).await;
        drop(seed);
        result
    };
    supervise_discovery(shared, account, task).await;
}

/// Run `task`, a key discovery of `account`, unless one is running. Whatever
/// ends it (done, an error, a panic, or `walletlock` through
/// [`Store::abort_pq_discovery`]) becomes the account's discovery state.
pub(crate) async fn supervise_discovery(
    shared: crate::lean::SharedStore,
    account: u32,
    task: impl std::future::Future<Output = Result<usize>> + Send + 'static,
) {
    let inner = {
        let mut store = shared.lock().await;
        if store.pq_discovery.get(&account) == Some(&Discovery::Running) {
            return;
        }
        store.pq_discovery.insert(account, Discovery::Running);
        // Spawned under the lock, so a walletlock always finds its handle.
        let inner = tokio::spawn(task);
        store.pq_discovery_tasks.insert(account, inner.abort_handle());
        inner
    };
    tokio::spawn(async move {
        let id = inner.id();
        let state = match inner.await {
            Ok(Ok(n)) => {
                if n > 0 {
                    tracing::info!("post-quantum discovery: {n} key(s) added");
                }
                Discovery::Done
            }
            // Never silent: a restored wallet would otherwise show no
            // post-quantum funds without saying why. Unlock again to retry.
            Ok(Err(e)) => {
                tracing::warn!("post-quantum discovery failed (unlock again to retry): {e:#}");
                Discovery::Failed(format!("{e:#}"))
            }
            Err(e) if e.is_cancelled() => Discovery::Failed(CANCELLED.into()),
            Err(e) => {
                tracing::warn!("post-quantum discovery panicked (unlock again to retry): {e}");
                Discovery::Failed(format!("post-quantum discovery panicked: {e}"))
            }
        };
        let mut store = shared.lock().await;
        // Unless walletlock (or a later run) has taken over the state.
        if store.pq_discovery_tasks.get(&account).map(|h| h.id()) == Some(id) {
            store.pq_discovery_tasks.remove(&account);
            store.pq_discovery.insert(account, state);
        }
    });
}

/// Refresh our Bonsai coins from the node (`getaddressutxos`). The lock is
/// held to read the addresses and to apply the node's answer, not while the
/// node is asked.
pub async fn refresh_shared(client: &NodeClient, shared: &crate::lean::SharedStore) -> Result<usize> {
    let addrs: Vec<String> = shared.lock().await.pq_keys.iter().map(|k| k.address.clone()).collect();
    if addrs.is_empty() {
        return Ok(0);
    }
    let (known, tip): (std::collections::HashSet<(Bytes32, u32)>, _) = {
        let store = shared.lock().await;
        (store.pq_utxos.iter().map(|u| (u.txid, u.index)).collect(), store.chain_tip)
    };
    let (reported, listed_at) = client.address_utxos_at(&addrs, tip).await?;
    // Whether a coinbase paid each new coin, asked once per transaction.
    let mut fresh: Vec<Bytes32> =
        reported.iter().filter(|u| !known.contains(&(u.txid, u.index))).map(|u| u.txid).collect();
    fresh.sort();
    fresh.dedup();
    let mut cb_tx = std::collections::HashMap::new();
    for txid in fresh {
        cb_tx.insert(txid, crate::lean_t::is_coinbase(client, txid).await?);
    }
    let coinbase: std::collections::HashMap<(Bytes32, u32), bool> =
        reported.iter().filter_map(|u| cb_tx.get(&u.txid).map(|&c| ((u.txid, u.index), c))).collect();
    let mut store = shared.lock().await;
    // Keys handed out meanwhile are asked about on the next pass; coins of
    // keys still known are replaced as reported.
    store.replace_pq_utxos_at(&reported, &coinbase, listed_at)
}

/// Where a post-quantum payment is funded from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqSource {
    /// The account's legacy transparent coins (pays into a Bonsai address).
    Transparent,
    /// The account's Bonsai coins.
    Bonsai,
}

/// Which of the account's Bonsai coins a payment may take: all of them by
/// default; `z_shieldcoinbase` from a Bonsai address takes that key's
/// mature coinbase outputs, at most `limit` of them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PqPick {
    /// Only coins at this key.
    pub key: Option<u32>,
    /// Only coinbase outputs (mature ones: a payment never takes an immature coin).
    pub coinbase_only: bool,
    /// At most this many coins, largest first.
    pub limit: Option<usize>,
}

impl PqPick {
    fn takes(&self, u: &PqUtxo) -> bool {
        self.key.is_none_or(|k| k == u.key) && (!self.coinbase_only || u.coinbase)
    }
}

/// A coin chosen for a payment, before its funding transaction is fetched.
#[derive(Clone, Debug)]
pub enum CoinRef {
    Legacy { txid: Bytes32, index: u32, addr: usize },
    Pq { txid: Bytes32, index: u32, key: u32 },
}

impl CoinRef {
    fn txid(&self) -> &Bytes32 {
        match self {
            CoinRef::Legacy { txid, .. } | CoinRef::Pq { txid, .. } => txid,
        }
    }
}

/// The coins a payment from `source` may spend: every mined, unheld coin of
/// the account (at least `min_conf` confirmations), largest first.
/// Largest-first coins for a payment of `amount` (`None`: everything, as
/// many as one transaction holds), enough to cover it and a fee estimate.
/// `pay` computes the exact fee; the estimate only keeps the selection small.
pub fn select(
    store: &Store,
    network: &Network,
    account: u32,
    source: PqSource,
    min_conf: u32,
    amount: Option<u64>,
    pick: PqPick,
) -> Result<Vec<CoinRef>> {
    let target = store.pq_spend_height();
    let coins: Vec<(u64, CoinRef)> = match source {
        PqSource::Transparent => store
            .utxos
            .iter()
            .filter(|u| {
                let a = &store.taddrs[u.addr];
                a.account == account
                    && a.scope != crate::lean_t::EPHEMERAL
                    && u.spendable(target, min_conf, zcash_client_backend::data_api::CoinbaseFilter::NonCoinbaseOnly)
                    && !store.utxo_held(u.pending, target)
                    && !store.is_locked(account, &u.txid, u.index)
            })
            .map(|u| (u.value_zat, CoinRef::Legacy { txid: u.txid, index: u.index, addr: u.addr }))
            .collect(),
        PqSource::Bonsai => store
            .pq_utxos
            .iter()
            .filter(|u| {
                u.account == account
                    && pick.takes(u)
                    && u.spendable(target, min_conf)
                    && !store.pq_held(u.pending, target)
                    && !store.is_locked(account, &u.txid, u.index)
            })
            .map(|u| (u.value_zat, CoinRef::Pq { txid: u.txid, index: u.index, key: u.key }))
            .collect(),
    };
    let mut coins = coins;
    coins.sort_by_key(|c| std::cmp::Reverse(c.0));
    if coins.is_empty() && pick.coinbase_only {
        bail!("no mature post-quantum coinbase outputs to shield");
    }
    if coins.is_empty() {
        bail!(
            "no spendable {} coins with {min_conf} confirmations",
            match source {
                PqSource::Transparent => "transparent",
                PqSource::Bonsai => "post-quantum",
            }
        );
    }
    // The fee follows the rules of the block the payment is built for (the
    // node's next), not the scanned height eligibility is judged at.
    let build_height = store.pq_next_height();
    let fee = |n: usize| selection_fee(network, BlockHeight::from_u32(build_height), source, n);
    let fits = pick.limit.map_or(max_inputs(source), |n| n.clamp(1, max_inputs(source)));
    let Some(amount) = amount else {
        return Ok(coins.into_iter().take(fits).map(|(_, c)| c).collect());
    };
    let mut total = 0u64;
    let mut chosen = vec![];
    for (value, coin) in coins {
        if total >= amount + fee(chosen.len())? {
            break;
        }
        total += value;
        chosen.push(coin);
    }
    if chosen.len() > fits {
        bail!(
            "this payment needs {} coins, more than one transaction holds ({fits}); send less, or consolidate \
             first with \"max\" to one of the wallet's own addresses",
            chosen.len()
        );
    }
    Ok(chosen)
}

/// The serialized size of a single-key Bonsai input as ZIP 317 counts it: the
/// previous output (36), sequence number (4), `sighashInfo` (2) and the
/// `scriptSig` (a 7,812-byte signature push and the 42-byte single-key body,
/// 7,858 bytes behind a 3-byte length). The wallet libraries' builder sizes
/// its fee with the same figure.
pub const BONSAI_INPUT_BYTES: usize = 36 + 4 + 2 + 3 + (3 + 7_812) + (1 + 42);
/// A P2PKH input as ZIP 317 counts it (in v7 with its 2-byte `sighashInfo`).
const P2PKH_INPUT_BYTES: usize = 150 + 2;
/// Room left for everything but the inputs: outputs and an Ironwood bundle
/// with its proof when the payment shields.
const NON_INPUT_ROOM: usize = 12_000;

/// The fee a payment spending `n` coins of `source` can need, by the
/// libraries' ZIP 317 rule at `target`: two transparent or Bonsai outputs, and
/// two Ironwood actions in case the payment shields. From NU8 (ZIP 317
/// revision 3) one logical action covers 160 legacy transparent input bytes
/// or 800 post-quantum input bytes, summed over all inputs before rounding,
/// as Common's `fee_required_with_pq` and Zakura's mempool (v1.10.0) count
/// them. The payment's real fee comes from the libraries' proposal; this
/// only decides how many coins to take.
pub(crate) fn selection_fee(network: &Network, target: BlockHeight, source: PqSource, n: usize) -> Result<u64> {
    use zcash_primitives::transaction::fees::{FeeRule as _, transparent::InputSize, zip317::FeeRule};
    let (legacy, pq) = match source {
        PqSource::Transparent => (n, 0),
        PqSource::Bonsai => (0, n),
    };
    let fee = FeeRule::standard()
        .fee_required_with_pq(
            network,
            target,
            std::iter::repeat_n(InputSize::Known(P2PKH_INPUT_BYTES), legacy),
            std::iter::repeat_n(BONSAI_INPUT_BYTES, pq),
            [42, 42],
            0,
            0,
            0,
            2,
        )
        .map_err(|e| anyhow!("estimating the fee: {e:?}"))?;
    Ok(fee.into_u64())
}

/// Resolve both settings at startup, before a wallet can queue a send.
pub(crate) fn shield_fee_rule(discount_inputs: bool, rate: Option<u64>) -> Result<zip317::FeeRule> {
    use zcash_protocol::value::Zatoshis;

    let marginal_fee = match rate {
        None => zip317::MARGINAL_FEE,
        // A discount only: these sweeps have no fee cap, so a mistyped rate
        // above the standard one would be paid without a word.
        Some(n) if (1..=zip317::MARGINAL_FEE.into_u64()).contains(&n) => Zatoshis::const_from_u64(n),
        Some(n) => bail!(
            "pq_shield_fee_per_action_zat {n} is out of range (1 to {}, the standard ZIP 317 rate)",
            zip317::MARGINAL_FEE.into_u64()
        ),
    };
    if !discount_inputs && marginal_fee == zip317::MARGINAL_FEE {
        return Ok(zip317::FeeRule::standard());
    }
    // Common scales the transparent input unit by five for PQ inputs at NU8.
    let input_bytes = zip317::TRANSPARENT_INPUT_BYTES_PER_ACTION * if discount_inputs { 2 } else { 1 };
    zip317::FeeRule::non_standard(marginal_fee, zip317::GRACE_ACTIONS, input_bytes, zip317::P2PKH_STANDARD_OUTPUT_SIZE)
        .ok_or_else(|| anyhow!("invalid PQ shielding fee parameters"))
}

/// Only an internal sweep guarantees that the batch leaves no transparent change.
fn payment_fee_rule(coins: &[CoinRef], to: &str, max: bool, shield_rule: zip317::FeeRule) -> zip317::FeeRule {
    if to == "shield" && max && coins.len() >= 2 && coins.iter().all(|c| matches!(c, CoinRef::Pq { .. })) {
        shield_rule
    } else {
        zip317::FeeRule::standard()
    }
}

/// The most coins of `source` one payment can spend under `max_tx_bytes`.
pub(crate) fn max_inputs(source: PqSource) -> usize {
    let size = match source {
        PqSource::Transparent => P2PKH_INPUT_BYTES,
        PqSource::Bonsai => BONSAI_INPUT_BYTES,
    };
    match crate::tx_size::max_tx_bytes() {
        0 => usize::MAX,
        max => (max.saturating_sub(NON_INPUT_ROOM) / size).max(1),
    }
}

/// The transactions (display txids) whose outputs `coins` spend.
pub fn funding_txids(coins: &[CoinRef]) -> Vec<String> {
    let mut ids: Vec<String> = coins.iter().map(|c| crate::history::display_hex(c.txid())).collect();
    ids.sort();
    ids.dedup();
    ids
}

/// A signed post-quantum payment (its fee is in the [`PqRecord`]).
pub struct PqPayment {
    pub txid: String,
    pub raw: Vec<u8>,
    pub expiry: u32,
}

/// [`pay_signed`], then recorded as ours at once (tests; zipherd_pqsend goes
/// through the send path, which records the send before committing it).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn pay(
    store: &mut Store,
    network: Network,
    seed: &SecretVec<u8>,
    account: u32,
    source: PqSource,
    coins: &[CoinRef],
    funding: &[Vec<u8>],
    to: &str,
    amount: Option<zcash_protocol::value::Zatoshis>,
) -> Result<(PqPayment, u64)> {
    let (payment, record) =
        pay_signed(store, network, seed, account, source, coins, funding, to, amount, zip317::FeeRule::standard())?;
    commit(store, network, &record)?;
    Ok((payment, record.fee_zat))
}

/// Build and sign a payment of `amount` (all coins when `None`) to `to` from
/// `coins`; `funding` are the raw transactions the coins come from. Nothing
/// is recorded: the caller records the send, then [`commit`]s the record.
#[allow(clippy::too_many_arguments)]
pub fn pay_signed(
    store: &mut Store,
    network: Network,
    seed: &SecretVec<u8>,
    account: u32,
    source: PqSource,
    coins: &[CoinRef],
    funding: &[Vec<u8>],
    to: &str,
    amount: Option<zcash_protocol::value::Zatoshis>,
    pq_shield_fee_rule: zip317::FeeRule,
) -> Result<(PqPayment, PqRecord)> {
    use zcash_client_backend::pq_transparent::payment::{Change, Destination, PaymentAmount, SelectedCoin, propose};
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::BranchId;

    active(&network, store.pq_next_height())?;
    let row = store.accounts.iter().find(|a| a.id == account).cloned().ok_or_else(|| anyhow!("no such account"))?;
    let zip32_raw = row.zip32_index.ok_or_else(|| anyhow!("this account has no seed (watch-only)"))?;
    let zip32_index = zip32::AccountId::try_from(zip32_raw).map_err(|_| anyhow!("bad account index"))?;
    let profile = store.pq_profile(account)?;
    let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, seed.expose_secret(), zip32_index)
        .map_err(|e| anyhow!("key derivation failed: {e:?}"))?;
    if crate::wallet::UfvkText::text(&usk.to_unified_full_viewing_key(), &network)? != row.ufvk {
        bail!("the unlocked seed does not match this account");
    }
    let tip = store.chain_tip.or(store.scanned_height()).unwrap_or(0);
    let target = BlockHeight::from_u32(tip + 1);
    let branch = BranchId::for_height(&network, target);
    let funding: Vec<Transaction> = funding
        .iter()
        .map(|raw| Transaction::read(&raw[..], branch).map_err(|e| anyhow!("reading a funding transaction: {e}")))
        .collect::<Result<_>>()?;
    let tx_of = |txid: &Bytes32| {
        funding.iter().find(|t| t.txid().as_ref() == txid).ok_or_else(|| anyhow!("funding transaction missing"))
    };
    let fingerprint = zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret())
        .ok_or_else(|| anyhow!("seed fingerprint"))?
        .to_bytes();
    let mut selected = vec![];
    let mut legacy_keys = vec![];
    let mut prevouts = vec![];
    for c in coins {
        let tx = tx_of(c.txid())?;
        match c {
            CoinRef::Legacy { txid, index, addr } => {
                let a = &store.taddrs[*addr];
                let coin = tx
                    .transparent_bundle()
                    .and_then(|b| b.vout.get(*index as usize))
                    .cloned()
                    .ok_or_else(|| anyhow!("funding output {index} missing"))?;
                let child = zcash_transparent::keys::NonHardenedChildIndex::from_index(a.index)
                    .ok_or_else(|| anyhow!("bad address index"))?;
                let sk = usk
                    .transparent()
                    .derive_secret_key(crate::lean_t::key_scope(a.scope), child)
                    .map_err(|e| anyhow!("transparent key derivation failed: {e:?}"))?;
                let public_key = secp256k1::PublicKey::from_secret_key(&sk);
                legacy_keys.push(sk);
                prevouts.push((*txid, *index));
                selected.push(SelectedCoin::Legacy {
                    outpoint: zcash_transparent::bundle::OutPoint::new(*txid, *index),
                    coin,
                    public_key,
                });
            }
            CoinRef::Pq { txid, index, key } => {
                let legacy = tx.transparent_bundle().map_or(0, |b| b.vout.len());
                let coin = tx
                    .pq_parts()
                    .and_then(|p| p.outputs().get((*index as usize).checked_sub(legacy)?))
                    .copied()
                    .ok_or_else(|| anyhow!("funding PQ output {index} missing"))?;
                let k = store
                    .pq_keys
                    .iter()
                    .find(|k| k.account == account && k.index == *key)
                    .ok_or_else(|| anyhow!("post-quantum key {key} missing"))?;
                let public_key: [u8; 40] = k
                    .public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("stored post-quantum key has a bad size"))?;
                prevouts.push((*txid, *index));
                selected.push(SelectedCoin::PqTransparent {
                    outpoint: zcash_transparent::bundle::OutPoint::new(*txid, *index),
                    coin,
                    public_key,
                    origin: pczt_key_origin(fingerprint, &network, zip32_raw, *key, profile),
                });
            }
        }
    }
    // "shield": into the account's own Ironwood pool (internal address). A
    // Unified Address with an Orchard receiver (this wallet's or another's,
    // such as a pool's payout wallet) is paid in Ironwood too, with the
    // account's outgoing viewing key so the wallet can read its output.
    let fvk = usk.to_unified_full_viewing_key().orchard().cloned().ok_or_else(|| anyhow!("no Orchard key"))?;
    let destination = if to == "shield" {
        Destination::Ironwood {
            network: network.network_type(),
            address: fvk.address_at(0u32, orchard::keys::Scope::Internal),
            ovk: None,
        }
    } else if let Some(address) = ironwood_receiver(&network, to)? {
        Destination::Ironwood {
            network: network.network_type(),
            address,
            ovk: Some(fvk.to_ovk(orchard::keys::Scope::External)),
        }
    } else {
        Destination::from_payment_address(&network, target, to)
            .map_err(|e| anyhow!("{to}: {e:?}"))?
            .ok_or_else(|| anyhow!("{to} has no Orchard receiver: pay it with sendtoaddress"))?
    };
    let shield = matches!(destination, Destination::Ironwood { .. });
    // Legacy coins alone take caller change: one of our internal t-addresses.
    let change = match source {
        PqSource::Transparent => {
            let a = store.next_taddr(&network, account, crate::lean_t::INTERNAL)?;
            Some(Change::Legacy { network: network.network_type(), address: a.address })
        }
        PqSource::Bonsai => None,
    };
    let rule = payment_fee_rule(coins, to, amount.is_none(), pq_shield_fee_rule);
    let amount = amount.map_or(PaymentAmount::Max, PaymentAmount::Exact);
    crate::net::check_default_expiry(&network, target).map_err(|e| anyhow!(e))?;
    let quoted = propose(&network, target, &selected, &destination, amount, change.as_ref(), &rule)
        .map_err(|e| anyhow!("post-quantum payment: {e:?}"))?;
    let fee_zat = quoted.fee.into_u64();
    let mut pczt = quoted.pczt;
    pczt.finalize_io().map_err(|e| anyhow!("finalizing the payment: {e:?}"))?;
    if shield {
        // An Ironwood output needs a proof (no shielded spend, so no spend signature).
        let pk = zcash_primitives::transaction::builder::cached_orchard_proving_key(
            orchard::circuit::OrchardCircuitVersion::PostNu6_3,
        )
        .map_err(|e| anyhow!("Orchard circuit unavailable: {e:?}"))?;
        pczt.prove(pk).map_err(|e| anyhow!("proving: {e:?}"))?;
    }
    // Every claimed coin must be the funding transaction's output, before any signature.
    pczt.verify_spent_coins(&funding).map_err(|e| anyhow!("checking the spent coins: {e:?}"))?;
    if !legacy_keys.is_empty() {
        pczt.sign_legacy_batch(legacy_keys.iter().enumerate())
            .map_err(|e| anyhow!("signing transparent inputs: {e:?}"))?;
    }
    if source == PqSource::Bonsai {
        let mut signer =
            SeedPqSigner::new(seed, &network, target).map_err(|e| anyhow!("post-quantum signer: {e:?}"))?;
        // Each input's key, by public key: its stored key and its origin (no
        // need to derive the key again just to find it).
        let mut origins = std::collections::HashMap::new();
        for c in coins {
            if let CoinRef::Pq { key, .. } = c {
                let k = store
                    .pq_keys
                    .iter()
                    .find(|k| k.account == account && k.index == *key)
                    .ok_or_else(|| anyhow!("post-quantum key {key} missing"))?;
                let origin = key_origin(&network, zip32_index, *key, profile)?;
                origins.insert(k.public_key.clone(), origin);
            }
        }
        // A signature rebuilds its key from the seed, a custody key on every core.
        pczt.sign_bonsai(|req| {
            let Some(origin) = origins.get(req.public_key()) else { return Ok(None) };
            signer
                .sign(&[zakura_pq_keys::PqSignRequest {
                    origin: *origin,
                    message: req.digest().to_vec(),
                    ctx: req.signing_context().to_vec(),
                }])
                .map(|mut s| Some(s.remove(0).0))
        })
        .map_err(|e| anyhow!("signing post-quantum inputs: {e:?}"))?;
    }
    let pczt = pczt.finalize().map_err(|e| anyhow!("finalizing signatures: {e:?}"))?;
    let tx = pczt.extract().map_err(|e| anyhow!("extracting the transaction: {e:?}"))?;
    let mut raw = vec![];
    tx.write(&mut raw)?;
    let expiry = u32::from(tx.expiry_height());
    let record = PqRecord { raw: raw.clone(), target: tip + 1, fee_zat, account, nullifiers: vec![], prevouts };
    Ok((PqPayment { txid: tx.txid().to_string(), raw, expiry }, record))
}

/// The Orchard receiver of `to`, a Unified Address with one and no expiry
/// (paid in Ironwood after NU8); `None` for other addresses.
pub(crate) fn ironwood_receiver(network: &Network, to: &str) -> Result<Option<orchard::Address>> {
    match crate::wallet::decode_address(network, to) {
        Some(zcash_keys::address::Address::Unified(ua)) if ua.pq_transparent().is_none() => match ua.orchard() {
            Some(_) if ua.expiry_height().is_some() || ua.expiry_time().is_some() => {
                bail!("{to} has an expiry; ask the recipient for an address without one")
            }
            Some(a) => Ok(Some(*a)),
            None => Ok(None),
        },
        _ => Ok(None),
    }
}

/// A signed post-quantum payment, ready to be recorded as ours.
#[derive(Clone, Debug)]
pub struct PqRecord {
    pub raw: Vec<u8>,
    pub target: u32,
    pub fee_zat: u64,
    pub account: u32,
    /// Notes it spends (held until mined or expired).
    pub nullifiers: Vec<(crate::lean::Pool, Bytes32)>,
    /// Transparent coins, legacy or PQ, it spends (held likewise).
    pub prevouts: Vec<(Bytes32, u32)>,
}

/// Record `r` as ours: the send log of the store, history, and holds on what it spends.
pub fn commit(store: &mut Store, network: Network, r: &PqRecord) -> Result<()> {
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::BranchId;
    let tx = Transaction::read(&r.raw[..], BranchId::for_height(&network, BlockHeight::from_u32(r.target)))?;
    let txid = *tx.txid().as_ref();
    let expiry = u32::from(tx.expiry_height());
    // The send and the holds on everything it spends, in one write.
    store.record_sent(txid, &r.raw, r.target, expiry, r.fee_zat, r.account, &r.nullifiers, &r.prevouts)?;
    store.apply_tx(&network, &tx, &r.raw, &crate::lean_h::Mined::default(), &[])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_protocol::consensus::NetworkType;

    /// Key discovery waits while a send is built, and goes on after.
    #[test]
    fn key_discovery_waits_for_a_send_being_built() {
        let building = SendBuilding::enter();
        let t = std::time::Instant::now();
        assert!(!wait_for_sends(std::time::Duration::from_millis(300)), "still building");
        assert!(t.elapsed() >= std::time::Duration::from_millis(300));
        let done = std::thread::spawn(|| wait_for_sends(std::time::Duration::from_secs(30)));
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(building);
        assert!(done.join().unwrap(), "went on once the send was built");
    }

    fn key(index: u32, used: bool, exposed: bool) -> PqKey {
        PqKey {
            account: 0,
            index,
            public_key: vec![index as u8; 40],
            commitment: [index as u8; 32],
            address: format!("tutest-key-{index}"),
            exposed_at: exposed.then_some(100),
            used,
        }
    }

    fn store(dir: &tempfile::TempDir) -> Store {
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.chain_tip = Some(200);
        s
    }

    #[test]
    fn found_keys_are_handed_out_first_and_the_gap_is_never_passed() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(&dir);
        s.chain_tip = Some(TIP);
        let seed = SecretVec::new(vec![0u8; 32]);
        // Discovery left keys 3 and 4 unfunded and not handed out.
        for k in
            [key(0, true, true), key(1, false, true), key(2, true, true), key(4, false, false), key(3, false, false)]
        {
            s.insert_pq_key(k).unwrap();
        }
        let net = Network::TestNetwork;
        assert_eq!(new_address(&mut s, net, &seed, 0).unwrap(), "tutest-key-3", "lowest found key first");
        assert_eq!(new_address(&mut s, net, &seed, 0).unwrap(), "tutest-key-4");
        // Every key handed out up to the gap past the last funded one (2): a
        // restore would not look further, so no new key is issued.
        for i in 5..=(2 + DEFAULT_GAP) {
            s.insert_pq_key(key(i, false, true)).unwrap();
        }
        let e = new_address(&mut s, net, &seed, 0).unwrap_err().to_string();
        assert!(e.contains("beyond what a restore"), "{e}");
        // Before NU8 nothing is handed out, found keys included.
        s.chain_tip = Some(u32::from(net.activation_height(NetworkUpgrade::Nu8).unwrap()) - 2);
        let e = new_address(&mut s, net, &seed, 0).unwrap_err().to_string();
        assert!(e.contains("start at NU8"), "{e}");
    }

    /// Every way into a post-quantum key or payment starts at NU8, on Mainnet
    /// as on test networks. With the next block one before activation each is
    /// refused before a key is derived or the node is asked; with the next
    /// block at activation (Mainnet's 3,685,000) Mainnet keys and addresses
    /// are issued, the same ones the published vectors give.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn post_quantum_starts_at_nu8_at_every_entry_point() {
        let main = Network::MainNetwork;
        let nu8 = crate::net::MAIN_NU8_HEIGHT;
        let before = |e: anyhow::Error| assert!(e.to_string().contains("start at NU8 (block 3685000)"), "{e:#}");
        before(active(&main, nu8 - 1).unwrap_err());
        active(&main, nu8).unwrap();
        for net in [NET, Network::regtest_default()] {
            let at = u32::from(net.activation_height(NetworkUpgrade::Nu8).unwrap());
            assert!(active(&net, at - 1).unwrap_err().to_string().contains("start at NU8"));
            active(&net, at).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let mut s = seeded_store_on(&dir, main);
        s.chain_tip = Some(nu8 - 2);
        let seed = fixture_seed();
        // Addresses (getnewaddress "" "bonsai") and the key derivation under them.
        before(new_address(&mut s, main, &seed, 0).unwrap_err());
        let ctx = key_ctx(&s, 0).unwrap();
        for profile in [PqProfile::Regular, PqProfile::HighVolume] {
            before(derive_key(&ctx, main, &seed, 0, 0, profile).unwrap_err());
        }
        // Payments from Bonsai or transparent coins (zipherd_pqsend).
        for source in [PqSource::Bonsai, PqSource::Transparent] {
            before(pay(&mut s, main, &seed, 0, source, &[], &[], "shield", None).err().expect("refused"));
        }
        // Discovery after walletpassphrase: refused before the node is asked.
        let client = crate::node_rpc::NodeClient::new("http://127.0.0.1:9/", None, main).unwrap();
        let mut early = Store::open(&dir.path().join("d.sqlite")).unwrap();
        early.chain_tip = Some(nu8 - 2);
        let shared = std::sync::Arc::new(tokio::sync::Mutex::new(early));
        before(discover(&client, main, &shared, &seed, 0).await.unwrap_err());
        // Shielded funds into a Bonsai address (sendtoaddress, z_sendmany).
        {
            let mut db = crate::lean_db::LeanDb::new(&mut s, main);
            let job = crate::send::Job::PayPq {
                to: "tu1any".into(),
                amount: zcash_protocol::value::Zatoshis::const_from_u64(1),
                policy: crate::wallet::default_policy(),
            };
            let e = crate::lean_db::prepare(&mut db, 0, &seed, job).err().expect("refused");
            assert!(e.message.contains("start at NU8"), "{}", e.message);
        }
        // From activation: a Mainnet key, the one the unguarded derivation
        // (checked against the published vectors) gives, and its address.
        s.chain_tip = Some(nu8 - 1);
        let ctx = key_ctx(&s, 0).unwrap();
        let k = derive_key(&ctx, main, &seed, 0, 0, PqProfile::Regular).unwrap();
        let unguarded = derive_key_on(&ctx, main, &seed, 0, 0, PqProfile::Regular).unwrap();
        assert_eq!((k.commitment, &k.address), (unguarded.commitment, &unguarded.address));
        assert!(k.address.starts_with("tu1"), "{}", k.address);
        let issued = new_address(&mut s, main, &seed, 0).unwrap();
        assert_eq!(issued, k.address, "the account's first key");
        // Custody (the default profile) on Mainnet: its first key, pinned, so
        // a change to its derivation fails here (there are no published
        // custody vectors; Testnet's custody key is pinned below).
        let custody = derive_key(&ctx, main, &seed, 0, 0, PqProfile::HighVolume).unwrap();
        assert!(custody.address.starts_with("tu1"), "{}", custody.address);
        assert_eq!(hex::encode(custody.commitment), MAIN_CUSTODY_0, "Mainnet custody key 0");
        assert_ne!(custody.commitment, k.commitment, "custody and regular keys differ");
    }

    /// Commitment of the fixture seed's Mainnet custody key 0 (account 0),
    /// recorded from Common 7.0.0 / wallet libraries 0.2.0-rc.3.
    const MAIN_CUSTODY_0: &str = "4bebd14de98601d7e86610490c426ef72790fe696a7a8e05c3d7b7958ba4b404";

    /// A restore (no keys, profile not fixed) needs a discovery before its
    /// first Bonsai address unless one ran since startup; a wallet whose
    /// profile was fixed at creation, or that has keys, does not.
    #[test]
    fn a_restore_needs_a_discovery_before_its_first_address() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = seeded_store(&dir);
        assert!(!discovery_due(&s, 0).unwrap(), "seeded_store fixes the profile");
        let dir2 = tempfile::tempdir().unwrap();
        let mut r = store(&dir2);
        assert!(discovery_due(&r, 0).unwrap(), "a restore before any discovery");
        r.pq_discovery.insert(0, Discovery::Done);
        assert!(!discovery_due(&r, 0).unwrap(), "after a discovery this run");
        r.pq_discovery.clear();
        r.insert_pq_key(key(0, false, true)).unwrap();
        assert!(!discovery_due(&r, 0).unwrap(), "an account with keys");
        s.pq_discovery.insert(0, Discovery::Failed("x".into()));
        assert!(!discovery_due(&s, 0).unwrap());
    }

    #[test]
    fn an_account_keeps_the_profile_of_its_first_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(&dir);
        // No keys and nothing recorded: new accounts get custody (unpruned) keys.
        assert_eq!(s.pq_profile(0).unwrap(), PqProfile::HighVolume);
        assert!(!s.pq_profile_fixed(0).unwrap());
        // Keys issued before profiles were recorded are regular (pruned) ones.
        s.insert_pq_key(key(0, false, true)).unwrap();
        assert_eq!(s.pq_profile(0).unwrap(), PqProfile::Regular);
        // Recorded with the first key; the first record stands (another is
        // refused) and survives a reload.
        s.fix_pq_profile(0, s.pq_profile(0).unwrap()).unwrap();
        s.fix_pq_profile(0, PqProfile::Regular).unwrap();
        assert!(s.fix_pq_profile(0, PqProfile::HighVolume).is_err());
        s.fix_pq_profile(1, PqProfile::HighVolume).unwrap();
        drop(s);
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert_eq!(s.pq_profile(0).unwrap(), PqProfile::Regular);
        assert_eq!(s.pq_profile(1).unwrap(), PqProfile::HighVolume);
        assert!(s.pq_profile_fixed(1).unwrap());
        // The configuration names.
        assert_eq!(parse_profile("custody"), Some(PqProfile::HighVolume));
        assert_eq!(parse_profile("unpruned"), Some(PqProfile::HighVolume));
        assert_eq!(parse_profile("regular"), Some(PqProfile::Regular));
        assert_eq!(parse_profile("pruned"), Some(PqProfile::Regular));
        assert_eq!(parse_profile("fast"), None);
        assert_eq!(profile_name(PqProfile::HighVolume), "custody");
    }

    #[test]
    fn a_balance_reply_without_received_is_an_error() {
        assert!(received(&serde_json::json!({ "received": 5, "balance": 0 })).unwrap());
        assert!(!received(&serde_json::json!({ "received": 0, "balance": 0 })).unwrap());
        assert!(received(&serde_json::json!({ "balance": 0 })).is_err(), "not 'never funded'");
    }

    #[test]
    fn a_payment_selects_only_the_coins_it_needs_and_what_fits() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(&dir);
        for i in 0..40u8 {
            s.insert_pq_key(key(u32::from(i), false, true)).unwrap();
        }
        // 40 coins of 0.01 .. 0.40 ZEC, all deep enough.
        let reported: Vec<Utxo> = (0..40u8)
            .map(|i| Utxo {
                address: format!("tutest-key-{i}"),
                txid: [i; 32],
                index: 0,
                script: vec![],
                value_zat: (u64::from(i) + 1) * 1_000_000,
                height: 100,
            })
            .collect();
        s.replace_pq_utxos(&reported).unwrap();
        // Largest first, and only as many as the amount plus the fee estimate needs.
        let one = select(&s, &NET, 0, PqSource::Bonsai, 1, Some(10_000_000), PqPick::default()).unwrap();
        assert_eq!(one.len(), 1, "the 0.40 coin covers 0.10 and its fee");
        let two = select(&s, &NET, 0, PqSource::Bonsai, 1, Some(40_000_000), PqPick::default()).unwrap();
        assert_eq!(two.len(), 2, "0.40 alone does not cover 0.40 plus the fee");
        // "max": never more inputs than one transaction holds (7,903 bytes each).
        let fits = max_inputs(PqSource::Bonsai);
        assert_eq!(fits, (crate::tx_size::max_tx_bytes() - 12_000) / 7_903);
        assert_eq!(select(&s, &NET, 0, PqSource::Bonsai, 1, None, PqPick::default()).unwrap().len(), fits.min(40));
        // z_shieldcoinbase from one Bonsai address: that key's coins only, coinbase only, at most `limit`.
        let pick = |key, limit| PqPick { key: Some(key), coinbase_only: false, limit };
        let k5 = select(&s, &NET, 0, PqSource::Bonsai, 1, None, pick(5, None)).unwrap();
        assert!(matches!(k5.as_slice(), [CoinRef::Pq { key: 5, .. }]), "{k5:?}");
        let cb = PqPick { key: None, coinbase_only: true, limit: None };
        let e = select(&s, &NET, 0, PqSource::Bonsai, 1, None, cb).unwrap_err().to_string();
        assert!(e.contains("coinbase"), "no coin here is a coinbase: {e}");
        let limited = PqPick { key: None, coinbase_only: false, limit: Some(3) };
        let three = select(&s, &NET, 0, PqSource::Bonsai, 1, None, limited).unwrap();
        assert_eq!(three.len(), 3);
        assert!(matches!(three[0], CoinRef::Pq { key: 39, .. }), "largest first");
        // A payment needing more than fits is refused with a way out.
        let all: u64 = (1..=40).map(|v| v * 1_000_000).sum();
        let e = select(&s, &NET, 0, PqSource::Bonsai, 1, Some(all - 1), PqPick::default()).unwrap_err().to_string();
        assert!(e.contains("more than one transaction holds"), "{e}");
    }

    #[test]
    fn removing_an_account_forgets_its_post_quantum_records() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(&dir);
        s.add_account(crate::lean::AccountRow {
            id: 0,
            name: None,
            ufvk: "uviewtest-placeholder".into(),
            birthday: 100,
            seed_fingerprint: None,
            zip32_index: Some(0),
        })
        .unwrap();
        s.insert_pq_key(key(0, false, true)).unwrap();
        s.fix_pq_profile(0, PqProfile::HighVolume).unwrap();
        s.remove_account(0).unwrap();
        assert!(s.pq_keys.is_empty());
        assert!(!s.pq_profile_fixed(0).unwrap(), "a later account reusing id 0 starts clean");
    }

    #[test]
    fn keys_and_coins_survive_a_reload_and_holds_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = store(&dir);
        s.insert_pq_key(key(0, false, true)).unwrap();
        let reported = vec![Utxo {
            address: "tutest-key-0".into(),
            txid: [9; 32],
            index: 1,
            script: vec![],
            value_zat: 1_000_000,
            height: 150,
        }];
        s.replace_pq_utxos(&reported).unwrap();
        assert!(s.pq_keys[0].used, "a coin marks its key used");
        assert_eq!(s.pq_balance(0, 160), (1_000_000, 0), "10 confirmations at 160");
        assert_eq!(s.pq_balance(0, 155), (0, 1_000_000));
        // z_gettotalbalance follows its minconf (it counted only coins 10 deep).
        assert_eq!(s.pq_total(0, 155, 1), 1_000_000, "5 confirmations, minconf 1");
        assert_eq!(s.pq_total(0, 155, 0), 1_000_000, "minconf 0 counts mined coins");
        assert_eq!(s.pq_total(0, 155, 6), 0, "not 6 deep");
        assert_eq!(s.pq_total(0, 160, 10), 1_000_000);
        s.pq_utxos[0].pending = Some(([8; 32], 300));
        s.replace_pq_utxos(&reported).unwrap();
        assert_eq!(s.pq_utxos[0].pending, Some(([8; 32], 300)), "a hold survives a refresh");
        let writes = |s: &Store| -> i64 { s.conn.query_row("SELECT total_changes()", [], |r| r.get(0)).unwrap() };
        let before = writes(&s);
        s.replace_pq_utxos(&reported).unwrap();
        assert_eq!(writes(&s), before, "the same coins are not rewritten");
        drop(s);
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert_eq!((s.pq_keys.len(), s.pq_utxos.len()), (1, 1));
        assert!(s.pq_keys[0].used);
    }

    // Bonsai as Common 6fb8499 and wallet-libraries 4991bd1 define it:
    // zpq-blake2-160 0.4.0-rc.2, signatures under the fixed `ZcashT` context.

    /// Testnet, well past its NU8 height (Common's, or one a test pins).
    const TIP: u32 = 4_730_000;
    const NET: Network = Network::TestNetwork;

    /// zipherd_pqsend goes through the send path: a call whose caller gave up
    /// waiting (a client timeout) still finishes, and the retry with the same
    /// Idempotency-Key returns the same transaction; the coin is spent once,
    /// the send is in the send log (zipherd_sendstatus, rebroadcast), and a
    /// new key finds nothing left to spend.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_pqsend_retried_after_a_timeout_pays_once() {
        use axum::{Json, Router, routing::post};
        use serde_json::{Value, json};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering as O};
        const FUNDS: u64 = 200_000_000;
        let dir = tempfile::tempdir().unwrap();
        let mut s = seeded_store(&dir);
        let addr = new_address(&mut s, NET, &fixture_seed(), 0).unwrap();
        let key = s.pq_key_by_address(&addr).unwrap().clone();
        let (raw, txid, index, _) = bonsai_funding(&addr, &key.commitment, FUNDS);
        let reported = Utxo { address: addr.clone(), txid, index, script: vec![], value_zat: FUNDS, height: TIP - 30 };
        s.replace_pq_utxos(&[reported]).unwrap();
        // The node: the funding transaction, and a slow sendrawtransaction.
        let sent = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route(
            "/",
            post({
                let (raw, sent) = (hex::encode(&raw), Arc::clone(&sent));
                move |Json(v): Json<Value>| {
                    let (raw, sent) = (raw.clone(), Arc::clone(&sent));
                    async move {
                        let result = match v["method"].as_str() {
                            Some("getrawtransaction") => json!({"hex": raw, "height": TIP - 30}),
                            Some("sendrawtransaction") => {
                                sent.fetch_add(1, O::SeqCst);
                                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                                json!(v["params"][0].as_str().map(|_| "00".repeat(32)))
                            }
                            _ => Value::Null,
                        };
                        Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": result}))
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let state = crate::send_scale::test_wallet(dir.path(), s, &node, fixture_seed()).await;
        let to = {
            use zcash_address::ToAddress;
            zcash_address::ZcashAddress::from_transparent_p2pkh(NetworkType::Test, [9; 20]).encode()
        };
        let ctx = crate::send_rpc::Ctx { idempotency_key: Some("pq-1".into()), principal: None };
        let params = [json!("bonsai"), json!(to), json!(0.3)];
        // The caller gives up before the reply; the send carries on.
        let first = tokio::time::timeout(
            std::time::Duration::from_millis(1),
            crate::pq_rpc::zipherd_pqsend(&state, &ctx, &params),
        )
        .await;
        assert!(first.is_err(), "the first call timed out on the caller side: {first:?}");
        let again = crate::pq_rpc::zipherd_pqsend(&state, &ctx, &params).await.unwrap();
        let again2 = crate::pq_rpc::zipherd_pqsend(&state, &ctx, &params).await.unwrap();
        let paid = again["txid"].as_str().unwrap().to_string();
        assert_eq!(again2["txid"], again["txid"]);
        // One Bonsai input: 10 logical actions under ZIP 317 revision 3.
        assert_eq!(again["fee"], json!(0.0005));
        // One transaction: in the send log (sendstatus) and committed once.
        assert!(state.store.lock().unwrap().send_raw(&paid).unwrap().is_some(), "in the send log");
        let lean = state.backend.lean().unwrap().lock().await;
        let sends: i64 = lean.conn.query_row("SELECT COUNT(*) FROM sent_txs", [], |r| r.get(0)).unwrap();
        assert_eq!(sends, 1, "one transaction recorded");
        assert!(lean.pq_utxos.iter().all(|u| u.pending.is_some()), "the coin is held by it");
        drop(lean);
        assert_eq!(sent.load(O::SeqCst), 1, "broadcast once by the call (retries return the recorded send)");
        // Another key finds the coin held: nothing is paid twice.
        let other = crate::send_rpc::Ctx { idempotency_key: Some("pq-2".into()), principal: None };
        let e = crate::pq_rpc::zipherd_pqsend(&state, &other, &params).await.unwrap_err();
        assert!(e.message.contains("no spendable"), "{}", e.message);
        // The same key with another payment is refused.
        let changed = [json!("bonsai"), json!(to), json!(0.31)];
        let e = crate::pq_rpc::zipherd_pqsend(&state, &ctx, &changed).await.unwrap_err();
        assert!(e.message.contains("different request"), "{}", e.message);
    }

    /// `z_shieldcoinbase` from a Bonsai address with no mature coinbase is
    /// -6; a retry under the Idempotency-Key of a shielding already sent
    /// (its coins spent) answers from the key, for a key of this release and
    /// one of 0.6.0 (which hashed the count found), and reports its txid.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_bonsai_shieldcoinbase_retry_answers_from_its_key() {
        use serde_json::{Value, json};
        let dir = tempfile::tempdir().unwrap();
        let mut s = seeded_store(&dir);
        let addr = new_address(&mut s, NET, &fixture_seed(), 0).unwrap();
        let key = s.pq_key_by_address(&addr).unwrap().index;
        let state = crate::send_scale::test_wallet(dir.path(), s, "http://127.0.0.1:1", fixture_seed()).await;
        let call = |k: Option<&str>, params: Value| {
            let state = std::sync::Arc::clone(&state);
            let ctx = crate::send_rpc::Ctx { idempotency_key: k.map(str::to_string), principal: None };
            async move { crate::transparent_rpc::z_shieldcoinbase(&state, &ctx, params.as_array().unwrap()).await }
        };
        let params = json!([addr, "ANY_ORCHARD"]);
        for k in [None, Some("k-new")] {
            let e = call(k, params.clone()).await.unwrap_err();
            assert_eq!(e.code, crate::rpc::code::INSUFFICIENT_FUNDS, "{k:?}: {}", e.message);
        }
        let hash = |pick: PqPick, marked: bool| {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(format!("z_shieldcoinbase\0pqsend|Bonsai|shield|max|1|{pick:?}").as_bytes());
            if marked {
                h.update(b"|limit-asked");
            }
            hex::encode(h.finalize())
        };
        let limit = 20.min(max_inputs(PqSource::Bonsai));
        let sent = [
            ("k-061", hash(PqPick { key: Some(key), coinbase_only: true, limit: Some(limit) }, true), "c3"),
            ("k-060", hash(PqPick { key: Some(key), coinbase_only: true, limit: Some(3) }, false), "d4"),
        ];
        {
            let mut store = state.store.lock().unwrap();
            for (k, h, txid) in &sent {
                assert_eq!(store.claim(k, "z_shieldcoinbase", h).unwrap(), crate::store::KeyState::New);
                store.record_prepared(Some(k), &txid.repeat(32), b"raw", 5_000_000).unwrap();
            }
        }
        for (k, _, txid) in sent {
            let v = call(Some(k), params.clone()).await.unwrap_or_else(|e| panic!("{k}: {}", e.message));
            let opid = v["opid"].as_str().unwrap().to_string();
            let mut status = Value::Null;
            for _ in 0..300 {
                status = crate::send_rpc::operation_status(&state, &opid).await.unwrap();
                if status["status"] == json!("success") || status["status"] == json!("failed") {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            assert_eq!(status["result"]["txid"], json!(txid.repeat(32)), "{k}: {status}");
        }
        // The key with another limit is another request: not a retry.
        let e = call(Some("k-061"), json!([addr, "ANY_ORCHARD", null, 2])).await.unwrap_err();
        assert_eq!(e.code, crate::rpc::code::INSUFFICIENT_FUNDS, "{}", e.message);
    }

    /// The libraries' public fixture seed (bytes 00..1f), not a wallet's.
    fn fixture_seed() -> SecretVec<u8> {
        SecretVec::new((0..32).collect())
    }

    /// A store at `TIP` with account 0 from the fixture seed, regular profile.
    fn seeded_store(dir: &tempfile::TempDir) -> Store {
        seeded_store_on(dir, NET)
    }

    /// [`seeded_store`] for `net`'s keys (its tip is still [`TIP`]).
    fn seeded_store_on(dir: &tempfile::TempDir, net: Network) -> Store {
        use crate::wallet::UfvkText;
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
            &net,
            fixture_seed().expose_secret(),
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let mut s = store(dir);
        s.chain_tip = Some(TIP);
        s.add_account(crate::lean::AccountRow {
            id: 0,
            name: None,
            ufvk: usk.to_unified_full_viewing_key().text(&net).unwrap(),
            birthday: TIP - 100,
            seed_fingerprint: None,
            zip32_index: Some(0),
        })
        .unwrap();
        s.fix_pq_profile(0, PqProfile::Regular).unwrap();
        s
    }

    #[test]
    fn bonsai_keys_match_the_libraries_recovery_vectors() {
        // wallet-libraries' bonsai_recovery_vectors.txt (rc.2), account 0:
        // (index, public key, commitment). Testnet derives Regtest's keys.
        const VECTORS: [(u32, &str, &str); 2] = [
            (
                0,
                "59affd5a6017040de78affbbbfbf0fa6e7e348b33d674ce52ac5d1bc5f75a3daf42b8dcaca7763e6",
                "6ae42241229eec55adbbbad833c7fbd1fb71a817f43fb4da53b4f38231eb701f",
            ),
            (
                3,
                "a3aac3f4eee00489d1969dbb654bbdfb03e302f1e626092754c83db6bbb3a411f8c7e834b864d7b2",
                "72c62c56ddb4f41fe367208521b234aca233494ad1df7888b2fc005491e68c99",
            ),
        ];
        let dir = tempfile::tempdir().unwrap();
        let s = seeded_store(&dir);
        let ctx = key_ctx(&s, 0).unwrap();
        for (index, public_key, commitment) in VECTORS {
            let k = derive_key(&ctx, NET, &fixture_seed(), 0, index, PqProfile::Regular).unwrap();
            assert_eq!(hex::encode(&k.public_key), public_key, "key {index}");
            assert_eq!(hex::encode(k.commitment), commitment, "key {index}");
            assert!(k.address.starts_with("tutest1"), "{}", k.address);
        }
        // Mainnet's keys come from Mainnet's seed derivation (tested against
        // the published vectors below), not from this Testnet account.
        assert!(derive_key(&ctx, Network::MainNetwork, &fixture_seed(), 0, 0, PqProfile::Regular).is_err());
    }

    /// A transaction paying `value` to the Bonsai receiver `to` from a legacy
    /// coin, as the libraries build it: (raw, txid, consensus index and
    /// output of the Bonsai coin).
    fn bonsai_funding(
        to: &str,
        commitment: &Bytes32,
        value: u64,
    ) -> (Vec<u8>, Bytes32, u32, zcash_primitives::transaction::v7::PqTxOut) {
        use zcash_client_backend::pq_transparent::payment::{
            Change, Destination, PaymentAmount, SelectedCoin, propose,
        };
        use zcash_primitives::transaction::{Authorized, TransactionData, TxVersion, fees::zip317::FeeRule};
        use zcash_protocol::consensus::BranchId;
        use zcash_protocol::value::Zatoshis;
        use zcash_transparent::bundle::{Bundle, OutPoint, TxOut};
        let sk = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let legacy =
            zcash_transparent::address::TransparentAddress::from_pubkey(&secp256k1::PublicKey::from_secret_key(&sk));
        let coin = TxOut::new(Zatoshis::from_u64(1_000_000_000).unwrap(), legacy.script().into());
        let seed_tx = TransactionData::<Authorized>::from_parts(
            TxVersion::V5,
            BranchId::Nu5,
            0,
            0.into(),
            Some(Bundle {
                vin: vec![],
                vout: vec![coin.clone()],
                authorization: zcash_transparent::bundle::Authorized,
            }),
            None,
            None,
            None,
        )
        .freeze()
        .unwrap();
        let target = BlockHeight::from_u32(TIP - 40);
        let quoted = propose(
            &NET,
            target,
            &[SelectedCoin::Legacy {
                outpoint: OutPoint::new(*seed_tx.txid().as_ref(), 0),
                coin,
                public_key: secp256k1::PublicKey::from_secret_key(&sk),
            }],
            &Destination::from_payment_address(&NET, target, to).unwrap().unwrap(),
            PaymentAmount::Exact(Zatoshis::from_u64(value).unwrap()),
            Some(&Change::Legacy { network: NetworkType::Test, address: legacy }),
            &FeeRule::standard(),
        )
        .unwrap();
        let mut pczt = quoted.pczt;
        pczt.finalize_io().unwrap();
        let funding = [seed_tx];
        pczt.verify_spent_coins(&funding).unwrap();
        pczt.sign_legacy_batch([(0, &sk)]).unwrap();
        let tx = pczt.finalize().unwrap().extract().unwrap();
        let legacy_outputs = tx.transparent_bundle().map_or(0, |b| b.vout.len());
        let outputs = tx.pq_parts().unwrap().outputs();
        let pq_index = outputs.iter().position(|o| o.commitment() == commitment).unwrap();
        let mut raw = vec![];
        tx.write(&mut raw).unwrap();
        (raw, *tx.txid().as_ref(), (legacy_outputs + pq_index) as u32, outputs[pq_index])
    }

    #[test]
    fn a_bonsai_payment_is_a_valid_v7_transaction_with_no_nsm_value() {
        use zcash_primitives::transaction::{Transaction, TxVersion, v7::BundleId};
        use zcash_protocol::consensus::BranchId;
        use zcash_protocol::value::{ZatBalance, Zatoshis};
        const FUNDS: u64 = 200_000_000;
        const PAY: u64 = 30_000_000;
        let dir = tempfile::tempdir().unwrap();
        let mut s = seeded_store(&dir);
        let addr = new_address(&mut s, NET, &fixture_seed(), 0).unwrap();
        let key = s.pq_key_by_address(&addr).unwrap().clone();
        let (raw, txid, index, coin) = bonsai_funding(&addr, &key.commitment, FUNDS);
        let reported = Utxo { address: addr.clone(), txid, index, script: vec![], value_zat: FUNDS, height: TIP - 30 };
        s.replace_pq_utxos(&[reported]).unwrap();
        let to = {
            use zcash_address::ToAddress;
            zcash_address::ZcashAddress::from_transparent_p2pkh(NetworkType::Test, [9; 20]).encode()
        };

        let coins = select(&s, &NET, 0, PqSource::Bonsai, 1, Some(PAY), PqPick::default()).unwrap();
        let (paid, fee_zat) =
            pay(&mut s, NET, &fixture_seed(), 0, PqSource::Bonsai, &coins, &[raw], &to, Zatoshis::from_u64(PAY).ok())
                .unwrap();
        let tx = Transaction::read(&paid.raw[..], BranchId::for_height(&NET, BlockHeight::from_u32(TIP + 1))).unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        // The ZIP 233 NSM bundle is active in v7: a payment removes nothing
        // from circulation, so its delta is zero and the map has no entry.
        assert_eq!(tx.v7_fields().unwrap().value_deltas.nsm, ZatBalance::zero());
        assert!(tx.value_pool_deltas().unwrap().iter().all(|d| d.bundle != BundleId::NSM));
        // The v7 rules hold, including the PQ input script size.
        tx.check_v7_transaction_rules().unwrap();
        // The Bonsai signature verifies as a validator checks it: under the
        // fixed context, with no network.
        let prepared = tx.prepare_pq_inputs(&[], &[coin]).unwrap();
        prepared.verify(0).unwrap();
        assert_eq!(zcash_transparent::pq::output::SIGNING_CONTEXT, b"ZcashT");
        // One Bonsai input of 7,903 bytes: from NU8 ZIP 317 revision 3 counts
        // post-quantum inputs in 800-byte units, so 10 logical actions (50
        // under the earlier 160-byte rule), as Zakura v1.10.0's mempool does.
        assert_eq!(BONSAI_INPUT_BYTES, 7_903);
        assert_eq!(fee_zat, BONSAI_INPUT_BYTES.div_ceil(800) as u64 * 5_000);
        assert_eq!(fee_zat, 50_000);
        assert_eq!(fee_zat, node_conventional_actions(&tx) * 5_000, "the node counts the same actions");
        // The selection estimate covers it.
        let target = BlockHeight::from_u32(TIP + 1);
        assert!(selection_fee(&NET, target, PqSource::Bonsai, 1).unwrap() >= fee_zat);
        assert!(s.pq_utxos.iter().all(|u| u.pending.is_some()), "the coin is held");

        // A store that recorded the payment without its hold (an older build
        // interrupted in between): the restart's re-hold holds the coin again.
        s.pq_utxos[0].pending = None;
        s.conn.execute("UPDATE pq_utxos SET pending_txid = NULL, pending_expiry = NULL", []).unwrap();
        assert_eq!(s.hold_spent_by(&tx).unwrap(), 1);
        let held = Some((*tx.txid().as_ref(), u32::from(tx.expiry_height())));
        assert_eq!(s.pq_utxos[0].pending, held);
        // Another send of ours holds the coin: a live one keeps it, an
        // expired one (its record outlives the hold, for a reorg) does not.
        let other = [0xa7; 32];
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix) VALUES (?1, x'00', 1, 1, 10000, 0, 0)",
                [&other[..]],
            )
            .unwrap();
        s.pq_utxos[0].pending = Some((other, TIP + 20));
        assert_eq!(s.hold_spent_by(&tx).unwrap(), 0);
        assert_eq!(s.pq_utxos[0].pending, Some((other, TIP + 20)));
        s.pq_utxos[0].pending = Some((other, TIP - 1));
        assert!(!s.pq_held(s.pq_utxos[0].pending, TIP + 1), "expired, and listed since");
        assert_eq!(s.hold_spent_by(&tx).unwrap(), 1);
        assert_eq!(s.pq_utxos[0].pending, held, "the live spender holds it");
        drop(s);
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert_eq!(s.pq_utxos[0].pending, held, "held on disk");
    }

    /// Rows of coins not listed do not say their kind: the transparent
    /// listing passing one's expiry does not drop the hold of a Bonsai coin
    /// whose own listing is still behind it.
    #[test]
    fn a_transparent_listing_does_not_drop_a_bonsai_hold() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = seeded_store(&dir);
        new_address(&mut s, NET, &fixture_seed(), 0).unwrap();
        let old = TIP - 150;
        s.pq_checked_at = Some(old - 2);
        s.mark_utxos_pending([9; 32], old, &[([1; 32], 0)]).unwrap();
        s.utxos_checked_at = Some(TIP);
        assert_eq!(s.held_outpoints(Some(TIP)).unwrap().len(), 1);
        s.pq_checked_at = Some(TIP);
        assert_eq!(s.held_outpoints(Some(TIP)).unwrap().len(), 0);
    }

    /// Regression (0.6.2 review): the hold of a Bonsai coin the node stops
    /// listing (its send mined) is kept for the reorg that brings the coin
    /// back, however the hold was made; a send recorded without one (an
    /// older build) holds its Bonsai inputs again after `zipherd rescan`.
    /// The hold lives in one place, so releasing it is final.
    #[test]
    fn a_bonsai_hold_outlives_the_coin_listing_and_a_rescan() {
        use zcash_primitives::transaction::Transaction;
        use zcash_protocol::consensus::BranchId;
        use zcash_protocol::value::Zatoshis;
        const FUNDS: u64 = 200_000_000;
        let dir = tempfile::tempdir().unwrap();
        let mut s = seeded_store(&dir);
        let addr = new_address(&mut s, NET, &fixture_seed(), 0).unwrap();
        let key = s.pq_key_by_address(&addr).unwrap().clone();
        let (raw, txid, index, _) = bonsai_funding(&addr, &key.commitment, FUNDS);
        let reported = [Utxo { address: addr, txid, index, script: vec![], value_zat: FUNDS, height: TIP - 30 }];
        s.replace_pq_utxos(&reported).unwrap();
        let to = {
            use zcash_address::ToAddress;
            zcash_address::ZcashAddress::from_transparent_p2pkh(NetworkType::Test, [9; 20]).encode()
        };
        let amount = Zatoshis::from_u64(30_000_000).ok();
        let coins = select(&s, &NET, 0, PqSource::Bonsai, 1, Some(30_000_000), PqPick::default()).unwrap();
        let (paid, _) = pay(&mut s, NET, &fixture_seed(), 0, PqSource::Bonsai, &coins, &[raw], &to, amount).unwrap();
        let tx = Transaction::read(&paid.raw[..], BranchId::for_height(&NET, BlockHeight::from_u32(TIP + 1))).unwrap();
        let held = Some((*tx.txid().as_ref(), u32::from(tx.expiry_height())));
        let rows =
            |s: &Store| -> i64 { s.conn.query_row("SELECT count(*) FROM held_outpoints", [], |r| r.get(0)).unwrap() };
        let forget = |s: &mut Store| {
            for u in &mut s.pq_utxos {
                u.pending = None;
            }
            s.conn
                .execute_batch(
                    "UPDATE pq_utxos SET pending_txid = NULL, pending_expiry = NULL; DELETE FROM held_outpoints;",
                )
                .unwrap();
        };
        assert_eq!((s.pq_utxos[0].pending, rows(&s)), (held, 0), "held on the coin only");

        // Held again after a revival or a restart, then mined, then reorged out.
        forget(&mut s);
        assert_eq!(s.hold_spent_by(&tx).unwrap(), 1);
        s.replace_pq_utxos(&[]).unwrap();
        assert!(s.pq_utxos.is_empty());
        s.replace_pq_utxos(&reported).unwrap();
        assert_eq!(s.pq_utxos[0].pending, held, "held when the coin is back");
        assert_eq!(rows(&s), 0);

        // Revived while the node does not list the coin.
        s.replace_pq_utxos(&[]).unwrap();
        forget(&mut s);
        s.hold_spent_by(&tx).unwrap();
        s.replace_pq_utxos(&reported).unwrap();
        assert_eq!(s.pq_utxos[0].pending, held, "held once it is listed");

        // Recorded without its hold, then rescanned.
        forget(&mut s);
        s.reset_chain(&NET, TIP - 100, TIP).unwrap();
        s.replace_pq_utxos(&reported).unwrap();
        assert_eq!(s.pq_utxos[0].pending, held, "the recorded send holds its input");

        // Expired, but within what a reorg can undo: the hold is kept, and
        // counts only while the chain is short enough for the send.
        let expiry = u32::from(tx.expiry_height());
        for (node_tip, kept) in [(expiry + 5, true), (expiry + 101, false)] {
            forget(&mut s);
            s.reset_chain(&NET, TIP - 100, node_tip).unwrap();
            s.replace_pq_utxos_at(&reported, &Default::default(), node_tip).unwrap();
            let pending = s.pq_utxos[0].pending;
            assert_eq!(pending, held.filter(|_| kept), "node at {node_tip}");
            assert!(!s.pq_held(pending, node_tip + 1), "expired");
            assert_eq!(s.pq_held(pending, expiry), kept, "back below its expiry");
        }
        // A row already past that window is not carried over either.
        forget(&mut s);
        crate::lean_m::put_waiting_hold(&s.conn, &([0x33; 32], 0), &([0x34; 32], expiry)).unwrap();
        assert_eq!(s.reset_chain(&NET, TIP - 100, expiry + 101).unwrap().held_coins, 0);
        assert_eq!(rows(&s), 0);
        // Another spender of the coin is recorded: one that can be mined
        // wins, ours over a mempool transaction, then the last to expire.
        for (sent, e, node_tip, theirs) in [
            (false, expiry + 2, expiry + 5, false),
            (false, expiry + 20, expiry - 5, false),
            (false, 0, expiry - 5, false),
            (false, 0, expiry + 5, true),
            (true, expiry - 10, expiry + 5, false),
            (true, expiry + 2, expiry + 5, true),
            (true, expiry - 10, expiry - 5, false),
            (true, expiry - 5, expiry - 5, false),
            (true, expiry + 20, expiry - 5, true),
        ] {
            forget(&mut s);
            let other = [0x22u8; 32];
            s.conn.execute("DELETE FROM sent_txs WHERE txid = ?1", [&other[..]]).unwrap();
            if sent {
                s.conn
                    .execute(
                        "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix)
                         VALUES (?1, x'00', 1, ?2, 0, 0, 0)",
                        rusqlite::params![&other[..], e],
                    )
                    .unwrap();
            }
            s.conn
                .execute(
                    "INSERT INTO held_outpoints(txid, idx, spender, expiry) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![&txid[..], index, &other[..], e],
                )
                .unwrap();
            s.reset_chain(&NET, TIP - 100, node_tip).unwrap();
            s.replace_pq_utxos_at(&reported, &Default::default(), node_tip).unwrap();
            let want = if theirs { Some((other, e)) } else { held };
            assert_eq!(s.pq_utxos[0].pending, want, "other (ours: {sent}) expires at {e}, node at {node_tip}");
        }
        forget(&mut s);
        s.hold_spent_by(&tx).unwrap();

        // Dropped as invalid: free, and free over later listings.
        s.drop_dead_send(*tx.txid().as_ref()).unwrap();
        for _ in 0..2 {
            s.replace_pq_utxos(&reported).unwrap();
            assert_eq!(s.pq_utxos[0].pending, None);
        }
    }

    /// Logical actions as Zakura v1.10.0's mempool counts them
    /// (`zakura-chain` `zip317::conventional_actions`, 5ccb8cc): legacy input
    /// bytes (with v7's 2-byte `sighashInfo`) plus the post-quantum input
    /// bytes divided by 5, in 160-byte actions, i.e. one action per 800
    /// post-quantum bytes; outputs in 34-byte actions, a Bonsai output 42
    /// bytes. For transparent-only transactions.
    fn node_conventional_actions(tx: &zcash_primitives::transaction::Transaction) -> u64 {
        let cs = |n: usize| match n {
            0..=252 => 1,
            253..=0xFFFF => 3,
            _ => 5,
        };
        assert!(tx.sapling_bundle().is_none() && tx.orchard_bundle().is_none() && tx.ironwood_bundle().is_none());
        let legacy_in: usize = tx.transparent_bundle().map_or(0, |b| {
            b.vin.iter().map(|i| 36 + 4 + 2 + cs(i.script_sig().0.0.len()) + i.script_sig().0.0.len()).sum()
        });
        let pq_in: usize = tx.pq_parts().map_or(0, |p| {
            p.inputs().iter().map(|i| 36 + 4 + 2 + cs(i.script_sig().0.0.len()) + i.script_sig().0.0.len()).sum()
        });
        let out: usize = tx.transparent_bundle().map_or(0, |b| {
            b.vout.iter().map(|o| 8 + cs(o.script_pubkey().0.0.len()) + o.script_pubkey().0.0.len()).sum()
        }) + tx.pq_parts().map_or(0, |p| p.outputs().len() * 42);
        let input_actions = (legacy_in + pq_in.div_ceil(5)).div_ceil(160);
        input_actions.max(out.div_ceil(34)).max(2) as u64
    }

    /// ZIP 317 revision 3 (Common 7.0's `fee_required_with_pq`, Zakura
    /// v1.10.0's mempool): two single-key Bonsai inputs, 15,806 bytes, are 20
    /// logical actions (99 under the earlier 160-byte rule). The fee the
    /// libraries propose, the node's count and the selection estimate agree.
    #[test]
    fn two_bonsai_inputs_pay_the_revision_3_fee() {
        use zcash_primitives::transaction::Transaction;
        use zcash_protocol::consensus::BranchId;
        use zcash_protocol::value::Zatoshis;
        let dir = tempfile::tempdir().unwrap();
        let mut s = seeded_store(&dir);
        let addr = new_address(&mut s, NET, &fixture_seed(), 0).unwrap();
        let key = s.pq_key_by_address(&addr).unwrap().clone();
        let mut raws = vec![];
        let mut reported = vec![];
        for value in [100_000_000, 100_000_001] {
            let (raw, txid, index, _) = bonsai_funding(&addr, &key.commitment, value);
            reported.push(Utxo {
                address: addr.clone(),
                txid,
                index,
                script: vec![],
                value_zat: value,
                height: TIP - 30,
            });
            raws.push(raw);
        }
        s.replace_pq_utxos(&reported).unwrap();
        let to = {
            use zcash_address::ToAddress;
            zcash_address::ZcashAddress::from_transparent_p2pkh(NetworkType::Test, [9; 20]).encode()
        };
        const PAY: u64 = 150_000_000;
        let coins = select(&s, &NET, 0, PqSource::Bonsai, 1, Some(PAY), PqPick::default()).unwrap();
        assert_eq!(coins.len(), 2);
        let (paid, fee_zat) =
            pay(&mut s, NET, &fixture_seed(), 0, PqSource::Bonsai, &coins, &raws, &to, Zatoshis::from_u64(PAY).ok())
                .unwrap();
        let tx = Transaction::read(&paid.raw[..], BranchId::for_height(&NET, BlockHeight::from_u32(TIP + 1))).unwrap();
        assert_eq!(tx.pq_parts().unwrap().inputs().len(), 2);
        assert_eq!(fee_zat, 100_000);
        assert_eq!(fee_zat, (2 * BONSAI_INPUT_BYTES).div_ceil(800) as u64 * 5_000);
        assert_eq!(fee_zat, node_conventional_actions(&tx) * 5_000);
        // Zakura's mempool asks 400 zatoshis per action; the standard 5,000 is well over it.
        assert!(fee_zat >= node_conventional_actions(&tx) * 400);
        // The earlier rule charged 99 actions.
        assert_eq!((2 * BONSAI_INPUT_BYTES).div_ceil(160), 99);
        let target = BlockHeight::from_u32(TIP + 1);
        assert!(selection_fee(&NET, target, PqSource::Bonsai, 2).unwrap() >= fee_zat);
    }

    #[test]
    fn only_internal_pq_sweeps_discount_the_combined_input_size() {
        use zcash_primitives::transaction::fees::FeeRule as _;
        let pq = CoinRef::Pq { txid: [0; 32], index: 0, key: 0 };
        let legacy = CoinRef::Legacy { txid: [1; 32], index: 0, addr: 0 };
        let batch = vec![pq.clone(); 37];
        let fee = |coins: &[CoinRef], to, max, sizes: &[usize], rule| {
            payment_fee_rule(coins, to, max, rule)
                .fee_required_with_pq(&NET, BlockHeight::from_u32(TIP + 1), [], sizes.iter().copied(), [], 0, 0, 0, 2)
                .unwrap()
                .into_u64()
        };
        for (discount_inputs, rate, expected) in [
            (false, None, 1_840_000),
            (true, None, 925_000),
            (false, Some(400), 147_200),
            (true, Some(400), 74_000),
            (true, Some(750), 138_750),
        ] {
            let rule = shield_fee_rule(discount_inputs, rate).unwrap();
            assert_eq!(fee(&batch, "shield", true, &[BONSAI_INPUT_BYTES; 37], rule), expected);
        }
        let both = shield_fee_rule(true, Some(400)).unwrap();
        let pair = &batch[..2];
        assert_eq!(fee(pair, "shield", true, &[7_999, 8_001], both.clone()), 4_800);
        assert_eq!(fee(pair, "shield", true, &[7_999, 8_002], both.clone()), 5_200);
        assert_eq!(fee(&batch[..1], "shield", true, &[BONSAI_INPUT_BYTES], both.clone()), 60_000);
        assert_eq!(fee(pair, "shield", false, &[BONSAI_INPUT_BYTES; 2], both.clone()), 110_000);
        assert_eq!(fee(pair, "external", true, &[BONSAI_INPUT_BYTES; 2], both.clone()), 110_000);
        assert_eq!(payment_fee_rule(&[pq, legacy], "shield", true, both).marginal_fee().into_u64(), 5_000);
    }

    #[test]
    #[ignore = "builds an Ironwood proof, run with an optimized build"]
    fn internal_pq_sweep_records_the_signed_fee_and_shields_the_remainder() {
        check_signed_sweep(shield_fee_rule(false, None).unwrap(), 110_000);
        check_signed_sweep(shield_fee_rule(true, None).unwrap(), 60_000);
        check_signed_sweep(shield_fee_rule(false, Some(400)).unwrap(), 8_800);
        check_signed_sweep(shield_fee_rule(true, Some(400)).unwrap(), 4_800);
    }

    fn check_signed_sweep(rule: zip317::FeeRule, expected_fee: i64) {
        use zcash_primitives::transaction::Transaction;
        use zcash_protocol::consensus::BranchId;

        let dir = tempfile::tempdir().unwrap();
        let mut s = seeded_store(&dir);
        let addr = new_address(&mut s, NET, &fixture_seed(), 0).unwrap();
        let key = s.pq_key_by_address(&addr).unwrap().clone();
        let mut raws = vec![];
        let mut reported = vec![];
        for value in [100_000_000, 100_000_001] {
            let (raw, txid, index, _) = bonsai_funding(&addr, &key.commitment, value);
            reported.push(Utxo {
                address: addr.clone(),
                txid,
                index,
                script: vec![],
                value_zat: value,
                height: TIP - 30,
            });
            raws.push(raw);
        }
        s.replace_pq_utxos(&reported).unwrap();
        let coins = select(&s, &NET, 0, PqSource::Bonsai, 1, None, PqPick::default()).unwrap();
        let (paid, record) =
            pay_signed(&mut s, NET, &fixture_seed(), 0, PqSource::Bonsai, &coins, &raws, "shield", None, rule).unwrap();
        commit(&mut s, NET, &record).unwrap();
        let tx = Transaction::read(&paid.raw[..], BranchId::for_height(&NET, BlockHeight::from_u32(TIP + 1))).unwrap();
        let pq = tx.pq_parts().unwrap();
        assert_eq!(pq.inputs().len(), 2);
        assert!(pq.outputs().is_empty() && tx.transparent_bundle().is_none());
        let ironwood = tx.ironwood_bundle().unwrap();
        assert_eq!(ironwood.actions().len(), 2);
        assert_eq!(i64::from(tx.v7_fields().unwrap().value_deltas.fee), -expected_fee);
        assert_eq!(i64::from(*ironwood.value_balance()), -(200_000_001 - expected_fee));
        let recorded: u64 = s
            .conn
            .query_row("SELECT fee_zat FROM sent_txs WHERE txid = ?1", [&tx.txid().as_ref()[..]], |r| r.get(0))
            .unwrap();
        assert_eq!(recorded, expected_fee as u64);
    }

    /// The selection estimate counts Bonsai inputs as post-quantum bytes (800
    /// per action) and legacy inputs as legacy bytes (160 per action), summed
    /// before rounding, as Common's rule does.
    #[test]
    fn the_selection_fee_follows_zip317_revision_3() {
        use zcash_primitives::transaction::pq::{pq_input_size, single_key_script_sig_len};
        let target = BlockHeight::from_u32(TIP + 1);
        assert!(NET.is_nu_active(zcash_protocol::consensus::NetworkUpgrade::Nu8, target));
        // Common's own size of a single-key Bonsai input.
        assert_eq!(
            pq_input_size(single_key_script_sig_len(zcash_transparent::pq::ParameterSet::Bonsai, 42)),
            BONSAI_INPUT_BYTES
        );
        // Bonsai: max(ceil(7,903n / 800), 3 output actions) + 2 Ironwood actions.
        for (n, actions) in [(1, 10 + 2), (2, 20 + 2), (10, 99 + 2), (30, 297 + 2)] {
            assert_eq!(selection_fee(&NET, target, PqSource::Bonsai, n).unwrap(), actions * 5_000, "{n} inputs");
        }
        // Legacy: 152-byte inputs, 160 bytes per action.
        for (n, actions) in [(1, 3 + 2), (10, 10 + 2), (30, 29 + 2)] {
            assert_eq!(selection_fee(&NET, target, PqSource::Transparent, n).unwrap(), actions * 5_000, "{n} inputs");
        }
    }

    /// A key context for `account` of the fixture seed on `net`, at `tip`.
    fn fixture_ctx(net: Network, account: u32, tip: u32) -> KeyCtx {
        use crate::wallet::UfvkText;
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
            &net,
            fixture_seed().expose_secret(),
            zip32::AccountId::try_from(account).unwrap(),
        )
        .unwrap();
        KeyCtx {
            row: crate::lean::AccountRow {
                id: account,
                name: None,
                ufvk: usk.to_unified_full_viewing_key().text(&net).unwrap(),
                birthday: 1,
                seed_fingerprint: None,
                zip32_index: Some(account),
            },
            tip,
        }
    }

    /// Every row of the wallet libraries' published Bonsai recovery vectors
    /// (`testdata/bonsai_recovery_vectors.txt`, wallet-libraries baf6b11:
    /// regular profile, seed 00..1f, ZIP 333 external keys), Mainnet's
    /// included: zipherd's derivation gives the same public key, commitment
    /// and address. The guarded path gives the same Mainnet key from NU8
    /// and refuses one block before it.
    #[test]
    fn every_published_bonsai_recovery_vector_matches() {
        let text = include_str!("../testdata/bonsai_recovery_vectors.txt");
        let mut checked = std::collections::BTreeMap::new();
        for line in text.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
            let f: Vec<&str> = line.split_whitespace().collect();
            let [network, account, index, public_key, commitment, address] = f[..] else { panic!("{line}") };
            let (net, tip) = match network {
                "main" => (Network::MainNetwork, crate::net::MAIN_NU8_HEIGHT),
                "test" => (NET, TIP),
                "regtest" => (Network::regtest_default(), 1_000),
                other => panic!("{other}"),
            };
            let (account, index) = (account.parse().unwrap(), index.parse().unwrap());
            let ctx = fixture_ctx(net, account, tip);
            let k = derive_key_on(&ctx, net, &fixture_seed(), account, index, PqProfile::Regular).unwrap();
            assert_eq!(hex::encode(&k.public_key), public_key, "{line}");
            assert_eq!(hex::encode(k.commitment), commitment, "{line}");
            assert_eq!(k.address, address, "{line}");
            *checked.entry(network).or_insert(0) += 1;
        }
        assert_eq!(checked, [("main", 1), ("regtest", 3), ("test", 1)].into_iter().collect());
        // The guarded path: refused one block before NU8, the vector's key from it.
        let nu8 = crate::net::MAIN_NU8_HEIGHT;
        let early = fixture_ctx(Network::MainNetwork, 0, nu8 - 2);
        assert!(derive_key(&early, Network::MainNetwork, &fixture_seed(), 0, 0, PqProfile::Regular).is_err());
        let ctx = fixture_ctx(Network::MainNetwork, 0, nu8 - 1);
        let k = derive_key(&ctx, Network::MainNetwork, &fixture_seed(), 0, 0, PqProfile::Regular).unwrap();
        let main_row = text.lines().find(|l| l.starts_with("main ")).unwrap();
        assert!(main_row.ends_with(&k.address), "{main_row}");
    }

    /// The origin zipherd hands the signer gives the key material of the
    /// libraries' independent ZIP 333 vectors (zakura-pq-keys
    /// `derivation_vectors`: BLAKE2b-256 of `secret || pk_seed` for seed 00..1f,
    /// account 3, index 9, regular, computed outside the libraries from ZIP 32's
    /// registered derivation). There are no published vectors for custody
    /// (high-volume) keys; theirs differs from the regular key only in the
    /// tag's mode byte, checked here against the same derivation.
    #[test]
    fn signer_origins_match_the_zip_333_derivation_vectors() {
        let fp = |net: Network, profile| {
            let origin = key_origin(&net, zip32::AccountId::try_from(3).unwrap(), 9, profile).unwrap();
            let m = zakura_pq_keys::derive_pq_key_material(&fixture_seed(), &origin).unwrap();
            blake2b_simd::Params::new().hash_length(32).hash(m.expose_secret()).to_hex().to_string()
        };
        let test = "9fdafed532c0836a9cf98429187ec4d91c56148e4e9a7fa210bc5f2f9f4739d6";
        let main = "18e82520bec669bad757ca697a3cd0dbac45263135ff5a8ebc40a23e6e29e927";
        assert_eq!(fp(NET, PqProfile::Regular), test);
        assert_eq!(fp(Network::regtest_default(), PqProfile::Regular), test);
        assert_eq!(fp(Network::MainNetwork, PqProfile::Regular), main);
        for net in [NET, Network::MainNetwork] {
            assert_ne!(fp(net, PqProfile::HighVolume), fp(net, PqProfile::Regular));
        }
        assert_eq!(policy(PqProfile::Regular), PqKeyPolicy::first_slice());
        assert_eq!((PqProfile::Regular.code(), PqProfile::HighVolume.code()), (0, 1));
    }

    /// The PCZT origin of a key (ZIP 374 v3, Common #907 and #900): ZIP 333
    /// and the full path `[coin_type, account, scope, index]`, scheme 1
    /// (Bonsai), mode 0 regular or 1 custody.
    #[test]
    fn pczt_origins_carry_the_full_zip_333_path() {
        for (net, coin) in [(NET, 1), (Network::regtest_default(), 1), (Network::MainNetwork, 133)] {
            for (profile, mode) in [(PqProfile::Regular, 0), (PqProfile::HighVolume, 1)] {
                let o = pczt_key_origin([7; 32], &net, 2, 9, profile);
                assert_eq!(o.seed_fingerprint(), &[7; 32]);
                assert_eq!(o.zip_number(), 333);
                assert_eq!(o.path(), &[coin, 2, 0, 9]);
                assert_eq!((o.scheme(), o.mode()), (1, mode));
            }
        }
    }

    /// Keys issued by earlier builds stay theirs: custody (high-volume) keys,
    /// zipherd's default profile, have no published vector, so this pins
    /// what this build derives for seed 00..1f on Testnet, which equals what
    /// main (Common 6fb8499, Bonsai 0.4.0-rc.2) derived: same ZIP 333 path and
    /// tag, and Bonsai 0.4.0 restores rc.2 keys in both modes.
    #[test]
    fn custody_keys_are_unchanged_from_the_previous_libraries() {
        // Printed by zakura-pq-keys at wallet-libraries 4991bd1 (main's pin),
        // and the same at baf6b11.
        const CUSTODY_KEY_0: &str = "5642f6af78f6099a73383e9951ebc1bf74c9ecb37456a3a501921d97cf4a4fa38754d33c6f6a55b3";
        let ctx = fixture_ctx(NET, 0, TIP);
        let k = derive_key_on(&ctx, NET, &fixture_seed(), 0, 0, PqProfile::HighVolume).unwrap();
        assert_eq!(hex::encode(&k.public_key), CUSTODY_KEY_0);
        let commitment =
            zcash_transparent::pq::single_key::commitment(zcash_transparent::pq::ParameterSet::Bonsai, &k.public_key)
                .unwrap();
        assert_eq!(k.commitment, commitment);
    }
}
