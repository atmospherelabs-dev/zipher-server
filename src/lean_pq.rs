//! Post-quantum transparent (Bonsai) receivers in the node store.
//!
//! A Bonsai key cannot be derived from a viewing key: its public key comes
//! from the seed, so addresses are issued while the wallet is unlocked and
//! their public keys stored. Each key gives one receiver: a 32-byte
//! commitment, encoded as a `tu…` (`tutest…` on Testnet) address. The node's
//! address index answers for those strings like it does for t-addresses, so
//! coins are found the same way: one `getaddressutxos` per pass.
//!
//! The key derivation is provisional in the wallet libraries (a later change
//! would make funds unrecoverable from the seed), so receivers are issued on
//! test networks only.
//!
//! Key profile: Bonsai keys are "custody" (unpruned: a 2^28-signature budget,
//! ~0.4 s to derive or sign) or "regular" (pruned: 2^21 signatures, ~30-50 ms).
//! A wallet server signs a lot, so new accounts use custody keys
//! (`pq_profile`). One seed gives different keys (and addresses) under each
//! profile, and keys are numbered per profile, so an account keeps the
//! profile of its first key; a restore finds which one was used.
//!
//! External keys: a key whose secret is held elsewhere (a remote or threshold
//! signer) is registered from its public key and an identifier
//! (`zipherd_pqimportkey`). It is watched like a seed key, and its coins are
//! signed by `pq_external_signer` (see [`crate::pq_signer`]). External keys
//! are numbered from [`EXTERNAL_BASE`], outside the seed's key indices, and
//! take no part in seed discovery, hand-out or the gap.

use std::sync::atomic::{AtomicU8, Ordering};

use anyhow::{Result, anyhow, bail};
use secrecy::{ExposeSecret, SecretVec};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqProfile, PqScheme, PqSigner as _, SeedPqSigner};
use zcash_client_backend::pq_transparent::PqTransparentReceiver;
use zcash_protocol::consensus::{BlockHeight, NetworkType, Parameters};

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
      PRIMARY KEY(txid, idx)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS pq_external_keys(
      account INTEGER NOT NULL, idx INTEGER NOT NULL, key_id TEXT NOT NULL UNIQUE, birthday INTEGER,
      PRIMARY KEY(account, idx)) WITHOUT ROWID;";

/// External keys are numbered from here: past every seed key index (seed
/// indices are below 2^31, ZIP 32 hardened children).
pub const EXTERNAL_BASE: u32 = 1 << 31;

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
        "custody" | "unpruned" => Some(PqProfile::HighVolume),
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
    /// The key's identifier at the external signer; `None` for a seed key.
    pub external: Option<String>,
}

impl PqKey {
    /// Derived from the wallet's seed (not an external key).
    pub fn is_seed(&self) -> bool {
        self.external.is_none()
    }

    /// Which signer backs this key: "seed" or "external".
    pub fn signer(&self) -> &'static str {
        if self.is_seed() { "seed" } else { "external" }
    }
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
}

impl PqUtxo {
    /// Spendable at `target` with `min_conf` confirmations.
    pub fn spendable(&self, target: u32, min_conf: u32) -> bool {
        let deep = self.height > 0 && target.saturating_sub(self.height) >= min_conf;
        let free = self.pending.is_none_or(|(_, exp)| exp != 0 && exp < target);
        deep && free
    }
}

/// Whether post-quantum receivers may be issued on `network`.
pub fn allowed(network: &Network) -> Result<()> {
    if network.network_type() == NetworkType::Main {
        bail!(
            "post-quantum (Bonsai) addresses are only issued on test networks: their key derivation is not final, \
             and funds sent to them could become unrecoverable from the seed"
        );
    }
    Ok(())
}

impl Store {
    pub(crate) fn load_pq(&mut self) -> Result<()> {
        let keys = self
            .conn
            .prepare(
                "SELECT k.account, k.idx, k.public_key, k.commitment, k.address, k.exposed_at, k.used, e.key_id
                 FROM pq_keys k LEFT JOIN pq_external_keys e ON e.account = k.account AND e.idx = k.idx
                 ORDER BY k.account, k.idx",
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
                    r.get::<_, Option<String>>(7)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        self.pq_keys = keys
            .into_iter()
            .map(|(account, index, public_key, c, address, exposed_at, used, external)| {
                Ok(PqKey { account, index, public_key, commitment: arr(&c)?, address, exposed_at, used, external })
            })
            .collect::<Result<_>>()?;
        let utxos = self
            .conn
            .prepare(
                "SELECT txid, idx, value_zat, height, account, key_idx, pending_txid, pending_expiry FROM pq_utxos
                 ORDER BY height, txid, idx",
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
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        self.pq_utxos = utxos
            .into_iter()
            .map(|(txid, index, v, height, account, key, pt, pe)| {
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
                })
            })
            .collect::<Result<_>>()?;
        Ok(())
    }

    pub(crate) fn insert_pq_key(&mut self, k: PqKey) -> Result<()> {
        self.insert_pq_key_with(k, None)
    }

    fn insert_pq_key_with(&mut self, k: PqKey, birthday: Option<u32>) -> Result<()> {
        if k.external.is_some() != (k.index >= EXTERNAL_BASE) {
            bail!("post-quantum key {} of account {} is in the wrong index range for its signer", k.index, k.account);
        }
        let t = self.conn.unchecked_transaction()?;
        t.execute(
            "INSERT INTO pq_keys(account, idx, public_key, commitment, address, exposed_at, used)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![k.account, k.index, &k.public_key, &k.commitment[..], &k.address, k.exposed_at, k.used],
        )?;
        if let Some(id) = &k.external {
            t.execute(
                "INSERT INTO pq_external_keys(account, idx, key_id, birthday) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![k.account, k.index, id, birthday],
            )?;
        }
        t.commit()?;
        self.pq_keys.push(k);
        Ok(())
    }

    /// The external key of `account` registered as `key_id`.
    pub fn pq_external_key(&self, account: u32, key_id: &str) -> Option<&PqKey> {
        self.pq_keys.iter().find(|k| k.account == account && k.external.as_deref() == Some(key_id))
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

    /// Mirror the node's PQ coins for our addresses (`reported` from
    /// `getaddressutxos`), keeping holds by our unmined transactions.
    pub(crate) fn replace_pq_utxos(&mut self, reported: &[Utxo]) -> Result<usize> {
        let old: std::collections::HashMap<(Bytes32, u32), Option<(Bytes32, u32)>> =
            self.pq_utxos.iter().map(|u| ((u.txid, u.index), u.pending)).collect();
        let mut next = vec![];
        let mut newly_used = vec![];
        for r in reported {
            let Some(k) = self.pq_key_by_address(&r.address) else { continue };
            if !k.used {
                newly_used.push((k.account, k.index));
            }
            next.push(PqUtxo {
                txid: r.txid,
                index: r.index,
                value_zat: r.value_zat,
                height: r.height,
                account: k.account,
                key: k.index,
                pending: old.get(&(r.txid, r.index)).copied().flatten(),
            });
        }
        next.sort_by_key(|u| (u.height, u.txid, u.index));
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM pq_utxos", [])?;
        {
            let mut q = tx.prepare_cached(
                "INSERT INTO pq_utxos(txid, idx, value_zat, height, account, key_idx, pending_txid, pending_expiry)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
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
                ])?;
            }
            for (account, index) in &newly_used {
                tx.execute(
                    "UPDATE pq_keys SET used = 1 WHERE account = ?1 AND idx = ?2",
                    rusqlite::params![account, index],
                )?;
            }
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
            None if self.pq_keys.iter().any(|k| k.account == account && k.is_seed()) => PqProfile::Regular,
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

    /// PQ coins of `account` at `target`: (spendable, not deep enough or held).
    pub fn pq_balance(&self, account: u32, target: u32) -> (u64, u64) {
        self.pq_key_balance(account, None, target)
    }

    /// [`Store::pq_balance`] of one key (`Some(index)`) or of every key.
    pub fn pq_key_balance(&self, account: u32, key: Option<u32>, target: u32) -> (u64, u64) {
        self.pq_utxos.iter().filter(|u| u.account == account && key.is_none_or(|k| u.key == k)).fold(
            (0, 0),
            |(s, p), u| {
                if u.spendable(target, MIN_CONF) { (s + u.value_zat, p) } else { (s, p + u.value_zat) }
            },
        )
    }

    /// The fee of a transaction of ours in the send log.
    pub fn sent_fee(&self, txid: &Bytes32) -> Result<Option<u64>> {
        use rusqlite::OptionalExtension;
        let fee: Option<i64> = self
            .conn
            .query_row("SELECT fee_zat FROM sent_txs WHERE txid = ?1", [&txid[..]], |r| r.get(0))
            .optional()?;
        fee.map(u64::try_from).transpose().map_err(Into::into)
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
    allowed(&network)?;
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
        external: None,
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
    let next = keys.iter().filter(|k| k.account == account && k.is_seed()).map(|k| k.index + 1).max().unwrap_or(0);
    (next, last_funded(keys, account).map_or(gap, |u| u + 1 + gap))
}

/// The index of `account`'s last funded key.
fn last_funded(keys: &[PqKey], account: u32) -> Option<u32> {
    keys.iter().filter(|k| k.account == account && k.is_seed() && k.used).map(|k| k.index).max()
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
    let stored = keys.iter().filter(|k| k.account == account && k.is_seed() && k.exposed_at.is_none() && !k.used);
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

/// Hand out the next Bonsai address of `account`: a key found by discovery and
/// not handed out yet, or a new one issued from the seed.
pub fn new_address(store: &mut Store, network: Network, seed: &SecretVec<u8>, account: u32) -> Result<String> {
    allowed(&network)?;
    new_address_with(store, account, default_profile(), gap(), |ctx, profile, index| {
        derive_key(ctx, network, seed, account, index, profile)
    })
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
    if store.pq_discovery.get(&account) == Some(&Discovery::Running) && !store.pq_profile_fixed(account)? {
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
    allowed(&network)?;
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
            range.map(|i| derive_key(ctx, network, seed, account, i, profile)).collect()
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
        let fresh =
            !store.pq_keys.iter().any(|k| k.account == account && k.is_seed()) && !store.pq_profile_fixed(account)?;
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
                .filter(|k| k.account == account && k.is_seed() && !k.used && last.is_none_or(|u| k.index > u))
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
    let reported = client.address_utxos(&addrs).await?;
    let mut store = shared.lock().await;
    // Keys handed out meanwhile are asked about on the next pass; coins of
    // keys still known are replaced as reported.
    store.replace_pq_utxos(&reported)
}

/// Where a post-quantum payment is funded from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqSource {
    /// The account's legacy transparent coins (pays into a Bonsai address).
    Transparent,
    /// The account's Bonsai coins at keys derived from the seed.
    Bonsai,
    /// The Bonsai coins of one external key (its index), signed by the
    /// external signer. Change goes back to that key.
    External { key: u32 },
}

impl PqSource {
    /// Whether it spends Bonsai coins (and so needs Bonsai signatures).
    pub fn spends_bonsai(&self) -> bool {
        !matches!(self, PqSource::Transparent)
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
) -> Result<Vec<CoinRef>> {
    let target = store.chain_tip.or(store.scanned_height()).unwrap_or(0) + 1;
    let coins: Vec<(u64, CoinRef)> = match source {
        PqSource::Transparent => store
            .utxos
            .iter()
            .filter(|u| {
                let a = &store.taddrs[u.addr];
                a.account == account
                    && a.scope != crate::lean_t::EPHEMERAL
                    && u.spendable(target, min_conf, zcash_client_backend::data_api::CoinbaseFilter::NonCoinbaseOnly)
            })
            .map(|u| (u.value_zat, CoinRef::Legacy { txid: u.txid, index: u.index, addr: u.addr }))
            .collect(),
        PqSource::Bonsai | PqSource::External { .. } => store
            .pq_utxos
            .iter()
            .filter(|u| u.account == account && u.spendable(target, min_conf))
            .filter(|u| match source {
                PqSource::External { key } => u.key == key,
                _ => u.key < EXTERNAL_BASE,
            })
            .map(|u| (u.value_zat, CoinRef::Pq { txid: u.txid, index: u.index, key: u.key }))
            .collect(),
    };
    let mut coins = coins;
    coins.sort_by_key(|c| std::cmp::Reverse(c.0));
    if coins.is_empty() {
        bail!(
            "no spendable {} coins with {min_conf} confirmations",
            match source {
                PqSource::Transparent => "transparent",
                PqSource::Bonsai => "post-quantum",
                PqSource::External { .. } => "post-quantum (external key)",
            }
        );
    }
    let fee = |n: usize| selection_fee(network, BlockHeight::from_u32(target), source, n);
    let fits = max_inputs(source);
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
/// libraries' ZIP 317 rule at `target` (from NU8, 160 aggregate transparent
/// input bytes per logical action): two transparent or Bonsai outputs, and
/// two Ironwood actions in case the payment shields. The payment's real fee
/// comes from the libraries' proposal; this only decides how many coins to
/// take.
pub(crate) fn selection_fee(network: &Network, target: BlockHeight, source: PqSource, n: usize) -> Result<u64> {
    use zcash_primitives::transaction::fees::{FeeRule as _, transparent::InputSize, zip317::FeeRule};
    let size = match source {
        PqSource::Transparent => P2PKH_INPUT_BYTES,
        PqSource::Bonsai | PqSource::External { .. } => BONSAI_INPUT_BYTES,
    };
    let fee = FeeRule::standard()
        .fee_required(network, target, std::iter::repeat_n(InputSize::Known(size), n), [42, 42], 0, 0, 0, 2)
        .map_err(|e| anyhow!("estimating the fee: {e:?}"))?;
    Ok(fee.into_u64())
}

/// The most coins of `source` one payment can spend under `max_tx_bytes`.
pub(crate) fn max_inputs(source: PqSource) -> usize {
    let size = match source {
        PqSource::Transparent => P2PKH_INPUT_BYTES,
        PqSource::Bonsai | PqSource::External { .. } => BONSAI_INPUT_BYTES,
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

/// A signed post-quantum payment, recorded as ours but not broadcast yet.
pub struct PqPayment {
    pub txid: String,
    pub raw: Vec<u8>,
    pub fee_zat: u64,
    pub expiry: u32,
}

/// Check an external key's identifier: 1 to 64 letters, digits, `.`, `_`, `:` or `-`.
pub fn check_key_id(id: &str) -> Result<()> {
    let ok = (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
    if !ok {
        bail!("a key id is 1 to 64 letters, digits, '.', '_', ':' or '-'");
    }
    Ok(())
}

/// The receiver of a single-key Bonsai output for `public_key` (the encoded
/// public key, 40 bytes): its commitment and its `tu…` address.
pub fn external_receiver(network: &Network, target: BlockHeight, public_key: &[u8]) -> Result<(Bytes32, String)> {
    use zcash_transparent::pq::{ParameterSet, single_key};
    let expected = ParameterSet::Bonsai.public_key_bytes();
    if public_key.len() != expected {
        bail!("a Bonsai public key is {expected} bytes, not {}", public_key.len());
    }
    zcash_client_backend::pq_transparent::check_activation(network, target)
        .map_err(|e| anyhow!("post-quantum receiver: {e:?}"))?;
    let commitment = single_key::commitment(ParameterSet::Bonsai, public_key)
        .map_err(|e| anyhow!("post-quantum receiver: {e:?}"))?;
    let receiver = PqTransparentReceiver::from_commitment(
        network.network_type(),
        ParameterSet::Bonsai.address_scheme(),
        commitment,
    );
    Ok((*receiver.commitment(), receiver.address()))
}

/// Register an external key of `account` from its public key and its
/// identifier at the external signer, with no secret material. Its address
/// is computed from the public key, as for a seed key; its coins are found
/// and counted like a seed key's. `birthday` is recorded for reference only:
/// coins come from the node's address index, so nothing is rescanned.
/// Registering the same key under the same id again returns it unchanged.
pub fn import_external_key(
    store: &mut Store,
    network: Network,
    account: u32,
    public_key: &[u8],
    key_id: &str,
    birthday: Option<u32>,
) -> Result<PqKey> {
    allowed(&network)?;
    check_key_id(key_id)?;
    if !store.accounts.iter().any(|a| a.id == account) {
        bail!("no such account");
    }
    let tip = store.chain_tip.or(store.scanned_height()).unwrap_or(0);
    let (commitment, address) = external_receiver(&network, BlockHeight::from_u32(tip + 1), public_key)?;
    if let Some(k) = store.pq_keys.iter().find(|k| k.external.as_deref() == Some(key_id)) {
        if k.account == account && k.public_key == public_key {
            return Ok(k.clone());
        }
        bail!("key id {key_id:?} is already registered for another key");
    }
    if let Some(k) = store.pq_keys.iter().find(|k| k.commitment == commitment) {
        bail!("this key is already in the wallet ({} key, address {})", k.signer(), k.address);
    }
    let index = (store.pq_keys.iter())
        .filter(|k| k.account == account && !k.is_seed())
        .map(|k| k.index + 1)
        .max()
        .unwrap_or(EXTERNAL_BASE);
    let key = PqKey {
        account,
        index,
        public_key: public_key.to_vec(),
        commitment,
        address,
        exposed_at: Some(tip),
        used: false,
        external: Some(key_id.to_string()),
    };
    store.insert_pq_key_with(key.clone(), birthday)?;
    Ok(key)
}

/// A post-quantum payment built and checked, waiting for its Bonsai
/// signatures ([`Prepared::job`]); [`finish`] attaches them and records it.
pub struct Prepared {
    pczt: pczt::v3::Pczt,
    funding: Vec<zcash_primitives::transaction::Transaction>,
    /// What must be signed, and the context a signer reviews.
    pub job: crate::pq_signer::SignJob,
    /// Seed keys: each input key's origin, by public key.
    pub seed_origins: std::collections::HashMap<Vec<u8>, zakura_pq_keys::PqKeyOrigin>,
    pub fee_zat: u64,
    /// The height the payment is built for.
    pub target: u32,
    account: u32,
    prevouts: Vec<(Bytes32, u32)>,
}

/// Build a payment of `amount` (all coins when `None`) to `to` from `coins`
/// and sign its legacy inputs, if any; the Bonsai inputs are left for a
/// [`crate::pq_signer::PqSigner`]. `funding` are the raw transactions the
/// coins come from. Coins of seed keys and legacy coins need the account's
/// unlocked `seed`; an external key's coins need none.
#[allow(clippy::too_many_arguments)]
pub fn prepare(
    store: &mut Store,
    network: Network,
    seed: Option<&SecretVec<u8>>,
    account: u32,
    source: PqSource,
    coins: &[CoinRef],
    funding_raw: &[Vec<u8>],
    to: &str,
    amount: Option<zcash_protocol::value::Zatoshis>,
) -> Result<Prepared> {
    use zcash_client_backend::pq_transparent::payment::{Change, Destination, PaymentAmount, SelectedCoin, propose};
    use zcash_primitives::transaction::Transaction;
    use zcash_primitives::transaction::fees::zip317::FeeRule;
    use zcash_primitives::transaction::pq::pczt::KeyOrigin;
    use zcash_protocol::consensus::BranchId;

    allowed(&network)?;
    let row = store.accounts.iter().find(|a| a.id == account).cloned().ok_or_else(|| anyhow!("no such account"))?;
    // The account's spending key, for legacy coins, seed keys and their origins.
    struct SeedKeys {
        usk: zcash_keys::keys::UnifiedSpendingKey,
        zip32_raw: u32,
        zip32_index: zip32::AccountId,
        fingerprint: [u8; 32],
    }
    let seed_keys = match (source, seed) {
        (PqSource::External { .. }, _) => None,
        (_, None) => bail!("this payment needs the unlocked seed"),
        (_, Some(seed)) => {
            let zip32_raw = row.zip32_index.ok_or_else(|| anyhow!("this account has no seed (watch-only)"))?;
            let zip32_index = zip32::AccountId::try_from(zip32_raw).map_err(|_| anyhow!("bad account index"))?;
            let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, seed.expose_secret(), zip32_index)
                .map_err(|e| anyhow!("key derivation failed: {e:?}"))?;
            if crate::wallet::UfvkText::text(&usk.to_unified_full_viewing_key(), &network)? != row.ufvk {
                bail!("the unlocked seed does not match this account");
            }
            let fingerprint = zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret())
                .ok_or_else(|| anyhow!("seed fingerprint"))?
                .to_bytes();
            Some(SeedKeys { usk, zip32_raw, zip32_index, fingerprint })
        }
    };
    let need_seed = || seed_keys.as_ref().ok_or_else(|| anyhow!("this payment needs the unlocked seed"));
    let profile = store.pq_profile(account)?;
    let tip = store.chain_tip.or(store.scanned_height()).unwrap_or(0);
    let target = BlockHeight::from_u32(tip + 1);
    let branch = BranchId::for_height(&network, target);
    let funding: Vec<Transaction> = funding_raw
        .iter()
        .map(|raw| Transaction::read(&raw[..], branch).map_err(|e| anyhow!("reading a funding transaction: {e}")))
        .collect::<Result<_>>()?;
    let tx_of = |txid: &Bytes32| {
        funding.iter().find(|t| t.txid().as_ref() == txid).ok_or_else(|| anyhow!("funding transaction missing"))
    };
    let mut selected = vec![];
    let mut legacy_keys = vec![];
    let mut prevouts = vec![];
    // The Bonsai keys spent from: (public key, commitment).
    let mut spent_keys: Vec<(Vec<u8>, Bytes32)> = vec![];
    for c in coins {
        let tx = tx_of(c.txid())?;
        match c {
            CoinRef::Legacy { txid, index, addr } => {
                let sk_ = need_seed()?;
                let a = &store.taddrs[*addr];
                let coin = tx
                    .transparent_bundle()
                    .and_then(|b| b.vout.get(*index as usize))
                    .cloned()
                    .ok_or_else(|| anyhow!("funding output {index} missing"))?;
                let child = zcash_transparent::keys::NonHardenedChildIndex::from_index(a.index)
                    .ok_or_else(|| anyhow!("bad address index"))?;
                let sk = sk_
                    .usk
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
                // One signer per payment: seed keys, or the one external key.
                match source {
                    PqSource::External { key: chosen } if k.index == chosen && !k.is_seed() => {}
                    PqSource::Bonsai if k.is_seed() => {}
                    _ => bail!("post-quantum key {key} is not signed by this payment's signer"),
                }
                let public_key: [u8; 40] = k
                    .public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("stored post-quantum key has a bad size"))?;
                let origin = match &k.external {
                    // Not derived from a seed: the origin only numbers the key
                    // (change returns to the lowest-numbered key spent).
                    Some(_) => KeyOrigin::new(
                        [0; 32],
                        0,
                        zakura_pq_keys::PqKeyScope::External.code(),
                        k.index - EXTERNAL_BASE,
                        0,
                        1,
                    ),
                    None => {
                        let s = need_seed()?;
                        KeyOrigin::new(
                            s.fingerprint,
                            s.zip32_raw,
                            zakura_pq_keys::PqKeyScope::External.code(),
                            *key,
                            profile.code(),
                            1,
                        )
                    }
                };
                if !spent_keys.iter().any(|(pk, _)| pk == &k.public_key) {
                    spent_keys.push((k.public_key.clone(), k.commitment));
                }
                prevouts.push((*txid, *index));
                selected.push(SelectedCoin::PqTransparent {
                    outpoint: zcash_transparent::bundle::OutPoint::new(*txid, *index),
                    coin,
                    public_key,
                    origin,
                });
            }
        }
    }
    // "shield": into the account's own Ironwood pool (internal address).
    let shield = to == "shield";
    let destination = if shield {
        let ufvk = match &seed_keys {
            Some(s) => s.usk.to_unified_full_viewing_key(),
            None => zcash_keys::keys::UnifiedFullViewingKey::decode(&network, &row.ufvk)
                .map_err(|e| anyhow!("the account's viewing key: {e}"))?,
        };
        let fvk = ufvk.orchard().cloned().ok_or_else(|| anyhow!("no Orchard key"))?;
        Destination::Ironwood {
            network: network.network_type(),
            address: fvk.address_at(0u32, orchard::keys::Scope::Internal),
            ovk: None,
        }
    } else {
        Destination::from_payment_address(&network, target, to)
            .map_err(|e| anyhow!("{to}: {e:?}"))?
            .ok_or_else(|| anyhow!("{to} has a shielded receiver: pay it with sendtoaddress"))?
    };
    // Legacy coins alone take caller change: one of our internal t-addresses.
    let change = match source {
        PqSource::Transparent => {
            let a = store.next_taddr(&network, account, crate::lean_t::INTERNAL)?;
            Some(Change::Legacy { network: network.network_type(), address: a.address })
        }
        PqSource::Bonsai | PqSource::External { .. } => None,
    };
    let amount = amount.map_or(PaymentAmount::Max, PaymentAmount::Exact);
    let quoted = propose(&network, target, &selected, &destination, amount, change.as_ref(), &FeeRule::standard())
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
    if !legacy_keys.is_empty() {
        pczt.sign_legacy_batch(legacy_keys.iter().enumerate(), &funding)
            .map_err(|e| anyhow!("signing transparent inputs: {e:?}"))?;
    }
    // The Bonsai signatures it needs: digests recomputed by the libraries from
    // the payment's effects and the coins it spends. Nothing is signed here.
    let mut requests = vec![];
    if source.spends_bonsai() {
        pczt.sign_bonsai(&funding, |r| {
            requests.push(r.clone());
            Ok::<_, std::convert::Infallible>(None)
        })
        .map_err(|e| anyhow!("preparing post-quantum signatures: {e:?}"))?;
    }
    let pq_inputs = pczt.pq_transparent().inputs();
    let mut inputs = Vec::with_capacity(requests.len());
    for r in &requests {
        // Every input must be signed by a key this payment chose.
        if !spent_keys.iter().any(|(pk, _)| pk.as_slice() == r.public_key()) {
            bail!("post-quantum input {} names a key this payment did not select", r.pq_input());
        }
        if r.parameters() != zcash_transparent::pq::ParameterSet::Bonsai {
            bail!("post-quantum input {} is not a Bonsai input", r.pq_input());
        }
        // Every signer signs under the one fixed context; fail closed if the
        // libraries ever ask for another.
        if r.signing_context() != crate::pq_signer::SIGNING_CONTEXT {
            bail!("post-quantum input {} asks for an unexpected signing context", r.pq_input());
        }
        let input =
            pq_inputs.get(r.pq_input()).ok_or_else(|| anyhow!("post-quantum input {} missing", r.pq_input()))?;
        inputs.push(crate::pq_signer::SignInput {
            index: r.pq_input(),
            public_key: r.public_key().to_vec(),
            digest: *r.digest(),
            amount_zat: input.coin().value().into_u64(),
            prevout: (*input.prevout_txid().as_ref(), input.prevout_index()),
        });
    }
    let mut seed_origins = std::collections::HashMap::new();
    let external = match source {
        PqSource::External { key } => {
            let k = store
                .pq_keys
                .iter()
                .find(|k| k.account == account && k.index == key)
                .ok_or_else(|| anyhow!("post-quantum key {key} missing"))?;
            Some(crate::pq_signer::ExternalKey {
                key_id: k.external.clone().ok_or_else(|| anyhow!("post-quantum key {key} is not external"))?,
                public_key: k.public_key.clone(),
                commitment: k.commitment,
            })
        }
        PqSource::Bonsai => {
            let s = need_seed()?;
            for c in coins {
                if let CoinRef::Pq { key, .. } = c {
                    let k = store
                        .pq_keys
                        .iter()
                        .find(|k| k.account == account && k.index == *key)
                        .ok_or_else(|| anyhow!("post-quantum key {key} missing"))?;
                    let origin = zakura_pq_keys::PqKeyOrigin {
                        network: network.network_type(),
                        account: s.zip32_index,
                        policy: policy(profile),
                        scope: zakura_pq_keys::PqKeyScope::External,
                        index: PqKeyIndex::new(*key).ok_or_else(|| anyhow!("bad key index"))?,
                    };
                    seed_origins.insert(k.public_key.clone(), origin);
                }
            }
            None
        }
        PqSource::Transparent => None,
    };
    let own: Vec<Bytes32> = spent_keys.iter().map(|(_, c)| *c).collect();
    let outputs = crate::pq_signer::outputs_summary(&pczt, network.network_type(), &own)?;
    let job = crate::pq_signer::SignJob {
        network: network.network_type(),
        target_height: tip + 1,
        external,
        inputs,
        outputs,
        fee_zat,
        unsigned_pczt: pczt.serialize(),
        funding: funding_raw.to_vec(),
    };
    Ok(Prepared { pczt, funding, job, seed_origins, fee_zat, target: tip + 1, account, prevouts })
}

/// Attach `signatures` (by post-quantum input; already checked with
/// [`crate::pq_signer::verify`]) to a prepared payment, extract it (the
/// libraries check every signature and script again) and record it as ours.
/// `before_commit` runs with the signed transaction before the store records
/// it (zipherd records the send in its send lifecycle there, as for every
/// other send); its error aborts, with nothing recorded here.
pub fn finish(
    store: &mut Store,
    network: Network,
    prepared: Prepared,
    signatures: &std::collections::BTreeMap<usize, Vec<u8>>,
    before_commit: impl FnOnce(&PqPayment) -> Result<()>,
) -> Result<PqPayment> {
    let Prepared { mut pczt, funding, job, fee_zat, target, account, prevouts, .. } = prepared;
    if let Some(missing) = job.inputs.iter().find(|i| !signatures.contains_key(&i.index)) {
        bail!("post-quantum input {} has no signature", missing.index);
    }
    if !job.inputs.is_empty() {
        pczt.sign_bonsai(&funding, |r| Ok::<_, std::convert::Infallible>(signatures.get(&r.pq_input()).cloned()))
            .map_err(|e| anyhow!("attaching post-quantum signatures: {e:?}"))?;
    }
    let pczt = pczt.finalize().map_err(|e| anyhow!("finalizing signatures: {e:?}"))?;
    let tx = pczt.extract(&funding).map_err(|e| anyhow!("extracting the transaction: {e:?}"))?;
    let mut raw = vec![];
    tx.write(&mut raw)?;
    let expiry = u32::from(tx.expiry_height());
    let txid = *tx.txid().as_ref();
    let record = PqRecord { raw: raw.clone(), target, fee_zat, account, nullifiers: vec![], prevouts };
    let payment = PqPayment { txid: tx.txid().to_string(), raw, fee_zat, expiry };
    before_commit(&payment)?;
    if let Err(e) = commit(store, network, &record) {
        // In the send log already (it is rebroadcast from there): committed.
        if store.sent_raw(&txid).ok().flatten().is_none() {
            return Err(e);
        }
        tracing::error!("post-quantum send {} is in the send log but recording it failed ({e:#})", payment.txid);
    }
    Ok(payment)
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
    store.record_sent(txid, &r.raw, r.target, expiry, r.fee_zat, r.account, &r.nullifiers)?;
    store.apply_tx(&network, &tx, &r.raw, &crate::lean_h::Mined::default(), &[])?;
    store.mark_utxos_pending(txid, expiry, &r.prevouts)?;
    for u in store.pq_utxos.iter_mut().filter(|u| r.prevouts.contains(&(u.txid, u.index))) {
        u.pending = Some((txid, expiry));
        store.conn.execute(
            "UPDATE pq_utxos SET pending_txid = ?1, pending_expiry = ?2 WHERE txid = ?3 AND idx = ?4",
            rusqlite::params![&txid[..], expiry, &u.txid[..], u.index],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(index: u32, used: bool, exposed: bool) -> PqKey {
        PqKey {
            account: 0,
            index,
            public_key: vec![index as u8; 40],
            commitment: [index as u8; 32],
            address: format!("tutest-key-{index}"),
            exposed_at: exposed.then_some(100),
            used,
            external: None,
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
        // Mainnet is refused outright while the key derivation is provisional.
        assert!(new_address(&mut s, Network::MainNetwork, &seed, 0).unwrap_err().to_string().contains("test networks"));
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
        let one = select(&s, &NET, 0, PqSource::Bonsai, 1, Some(10_000_000)).unwrap();
        assert_eq!(one.len(), 1, "the 0.40 coin covers 0.10 and its fee");
        let two = select(&s, &NET, 0, PqSource::Bonsai, 1, Some(40_000_000)).unwrap();
        assert_eq!(two.len(), 2, "0.40 alone does not cover 0.40 plus the fee");
        // "max": never more inputs than one transaction holds (7,903 bytes each).
        let fits = max_inputs(PqSource::Bonsai);
        assert_eq!(fits, (crate::tx_size::max_tx_bytes() - 12_000) / 7_903);
        assert_eq!(select(&s, &NET, 0, PqSource::Bonsai, 1, None).unwrap().len(), fits.min(40));
        // A payment needing more than fits is refused with a way out.
        let all: u64 = (1..=40).map(|v| v * 1_000_000).sum();
        let e = select(&s, &NET, 0, PqSource::Bonsai, 1, Some(all - 1)).unwrap_err().to_string();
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
        s.pq_utxos[0].pending = Some(([8; 32], 300));
        s.replace_pq_utxos(&reported).unwrap();
        assert_eq!(s.pq_utxos[0].pending, Some(([8; 32], 300)), "a hold survives a refresh");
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

    /// The libraries' public fixture seed (bytes 00..1f), not a wallet's.
    fn fixture_seed() -> SecretVec<u8> {
        SecretVec::new((0..32).collect())
    }

    /// A store at `TIP` with account 0 from the fixture seed, regular profile.
    fn seeded_store(dir: &tempfile::TempDir) -> Store {
        use crate::wallet::UfvkText;
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
            &NET,
            fixture_seed().expose_secret(),
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let mut s = store(dir);
        s.chain_tip = Some(TIP);
        s.add_account(crate::lean::AccountRow {
            id: 0,
            name: None,
            ufvk: usk.to_unified_full_viewing_key().text(&NET).unwrap(),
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
        // Mainnet stays refused.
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
        pczt.sign_legacy_batch([(0, &sk)], &funding).unwrap();
        let tx = pczt.finalize().unwrap().extract(&funding).unwrap();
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

        let coins = select(&s, &NET, 0, PqSource::Bonsai, 1, Some(PAY)).unwrap();
        let seed = fixture_seed();
        let prepared =
            prepare(&mut s, NET, Some(&seed), 0, PqSource::Bonsai, &coins, &[raw], &to, Zatoshis::from_u64(PAY).ok())
                .unwrap();
        let signer = crate::pq_signer::SeedSigner {
            seed: &seed,
            network: NET,
            target: BlockHeight::from_u32(prepared.target),
            origins: &prepared.seed_origins,
        };
        let job = prepared.job.clone();
        let sigs = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(crate::pq_signer::sign_verified(&signer, &job))
            .unwrap();
        let paid = finish(&mut s, NET, prepared, &sigs, |_| Ok(())).unwrap();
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
        // One Bonsai input of 7,903 bytes: from NU8 ZIP 317 counts transparent
        // inputs in 160-byte units, so 50 logical actions (53 at 150 bytes).
        assert_eq!(BONSAI_INPUT_BYTES, 7_903);
        assert_eq!(paid.fee_zat, BONSAI_INPUT_BYTES.div_ceil(160) as u64 * 5_000);
        assert_eq!(paid.fee_zat, 250_000);
        // The selection estimate covers it.
        let target = BlockHeight::from_u32(TIP + 1);
        assert!(selection_fee(&NET, target, PqSource::Bonsai, 1).unwrap() >= paid.fee_zat);
        assert!(s.pq_utxos.iter().all(|u| u.pending.is_some()), "the coin is held");
    }
}
