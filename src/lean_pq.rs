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

use std::sync::atomic::{AtomicU8, Ordering};

use anyhow::{Result, anyhow, bail};
use secrecy::{ExposeSecret, SecretVec};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqProfile, PqScheme, PqSigner, SeedPqSigner};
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
      PRIMARY KEY(txid, idx)) WITHOUT ROWID;";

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
            None if self.pq_keys.iter().any(|k| k.account == account) => PqProfile::Regular,
            None => default,
        })
    }

    pub(crate) fn fix_pq_profile(&self, account: u32, p: PqProfile) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES (?1, ?2)",
            rusqlite::params![format!("pq_profile_{account}"), p.code()],
        )?;
        Ok(())
    }

    /// The profile recorded for `account`, if any.
    pub(crate) fn pq_profile_recorded(&self, account: u32) -> Result<Option<PqProfile>> {
        let code: Option<u8> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [format!("pq_profile_{account}")], |r| r.get(0))
            .ok();
        code.map(|c| PqProfile::from_code(c).ok_or_else(|| anyhow!("unknown post-quantum key profile {c}"))).transpose()
    }

    fn pq_profile_fixed(&self, account: u32) -> bool {
        self.conn.query_row("SELECT 1 FROM meta WHERE key = ?1", [format!("pq_profile_{account}")], |_| Ok(())).is_ok()
    }

    /// PQ coins of `account` at `target`: (spendable, not deep enough or held).
    pub fn pq_balance(&self, account: u32, target: u32) -> (u64, u64) {
        self.pq_utxos.iter().filter(|u| u.account == account).fold((0, 0), |(s, p), u| {
            if u.spendable(target, MIN_CONF) { (s + u.value_zat, p) } else { (s, p + u.value_zat) }
        })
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
    let mine = || keys.iter().filter(|k| k.account == account);
    let next = mine().map(|k| k.index + 1).max().unwrap_or(0);
    let horizon = mine().filter(|k| k.used).map(|k| k.index).max().map_or(gap, |u| u + 1 + gap);
    (next, horizon)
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
    let tip = store.chain_tip.or(store.scanned_height()).unwrap_or(0);
    match hand_out(&store.pq_keys, account, gap) {
        HandOut::Stored(index) => {
            let k = store.pq_keys.iter_mut().find(|k| k.account == account && k.index == index).expect("stored key");
            k.exposed_at = Some(tip);
            let address = k.address.clone();
            store.conn.execute(
                "UPDATE pq_keys SET exposed_at = ?1 WHERE account = ?2 AND idx = ?3",
                rusqlite::params![tip, account, index],
            )?;
            Ok(address)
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
            Ok(address)
        }
    }
}

impl Store {
    /// Store keys discovery found for `account`, skipping indices it already
    /// holds (an address handed out meanwhile). Returns how many were added.
    fn store_found_keys(&mut self, account: u32, keys: Vec<PqKey>) -> Result<usize> {
        let mut added = 0;
        for k in keys {
            if self.pq_keys.iter().any(|x| x.account == account && x.index == k.index) {
                continue;
            }
            self.insert_pq_key(k)?;
            added += 1;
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
                        let used = values.iter().map(|v| v["received"].as_u64().unwrap_or(0) > 0);
                        return anyhow::Ok(
                            keys.into_iter().zip(used).map(|(k, used)| PqKey { used, ..k }).collect::<Vec<_>>(),
                        );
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
        profile_name(profile)
    );
    Ok(added)
}

/// [`discover`] with the default profile, the gap, key derivation and the
/// node's answer given. The store is never held while deriving or asking.
/// Returns how many keys were added and the account's profile.
pub(crate) async fn discover_with<D, F, Fut>(
    shared: &crate::lean::SharedStore,
    account: u32,
    default: PqProfile,
    gap: u32,
    derive: D,
    funded: F,
) -> Result<(usize, PqProfile)>
where
    D: Fn(&KeyCtx, PqProfile, std::ops::Range<u32>) -> Result<Vec<PqKey>>,
    F: Fn(Vec<PqKey>) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<PqKey>>>,
{
    let (ctx, fresh, configured) = {
        let store = shared.lock().await;
        let fresh = !store.pq_keys.iter().any(|k| k.account == account) && !store.pq_profile_fixed(account);
        (key_ctx(&store, account)?, fresh, store.pq_profile_or(account, default)?)
    };
    let mut added = 0;
    let profile = if fresh {
        // A restore: the seed's first keys under each profile show which one
        // the wallet used (the configured one first; it wins if neither was).
        let mut found = None;
        for p in [configured, other_profile(configured)] {
            let probe = funded(derive(&ctx, p, 0..gap)?).await?;
            if probe.iter().any(|k| k.used) {
                found = Some((p, probe));
                break;
            }
        }
        let (p, probe) = found.unwrap_or((configured, vec![]));
        let mut store = shared.lock().await;
        store.fix_pq_profile(account, p)?;
        added += store.store_found_keys(account, probe)?;
        p
    } else {
        configured
    };
    shared.lock().await.fix_pq_profile(account, profile)?;
    // Up to `gap` keys past the last funded one; a batch that finds a funded
    // key moves that horizon and another batch follows.
    loop {
        let (range, ctx) = {
            let store = shared.lock().await;
            let (next, horizon) = frontier(&store.pq_keys, account, gap);
            if next >= horizon {
                return Ok((added, profile));
            }
            (next..horizon, key_ctx(&store, account)?)
        };
        let batch = funded(derive(&ctx, profile, range)?).await?;
        added += shared.lock().await.store_found_keys(account, batch)?;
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
    {
        let mut store = shared.lock().await;
        if store.pq_discovery.get(&account) == Some(&Discovery::Running) {
            return;
        }
        store.pq_discovery.insert(account, Discovery::Running);
    }
    tokio::spawn(async move {
        let result = discover(&client, network, &shared, &seed, account).await;
        drop(seed);
        let state = match result {
            Ok(n) => {
                if n > 0 {
                    tracing::info!("post-quantum discovery: {n} key(s) added");
                }
                Discovery::Done
            }
            Err(e) => {
                // Never silent: a restored wallet would otherwise show no
                // post-quantum funds without saying why. Unlock again to retry.
                tracing::warn!("post-quantum discovery failed (unlock again to retry): {e:#}");
                Discovery::Failed(format!("{e:#}"))
            }
        };
        shared.lock().await.pq_discovery.insert(account, state);
    });
}

/// Refresh PQ coins from the node's address index.
pub async fn refresh(client: &NodeClient, store: &mut Store) -> Result<usize> {
    let addrs: Vec<String> = store.pq_keys.iter().map(|k| k.address.clone()).collect();
    if addrs.is_empty() {
        return Ok(0);
    }
    let reported = client.address_utxos(&addrs).await?;
    store.replace_pq_utxos(&reported)
}

/// Where a post-quantum payment is funded from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqSource {
    /// The account's legacy transparent coins (pays into a Bonsai address).
    Transparent,
    /// The account's Bonsai coins.
    Bonsai,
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
pub fn select(store: &Store, account: u32, source: PqSource, min_conf: u32) -> Result<Vec<CoinRef>> {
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
        PqSource::Bonsai => store
            .pq_utxos
            .iter()
            .filter(|u| u.account == account && u.spendable(target, min_conf))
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
            }
        );
    }
    Ok(coins.into_iter().map(|(_, c)| c).collect())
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

/// Build, sign and record a payment of `amount` (all coins when `None`) to
/// `to` from `coins`. `funding` are the raw transactions the coins come from.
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
) -> Result<PqPayment> {
    use zcash_client_backend::pq_transparent::payment::{Change, Destination, PaymentAmount, SelectedCoin, propose};
    use zcash_primitives::transaction::Transaction;
    use zcash_primitives::transaction::fees::zip317::FeeRule;
    use zcash_primitives::transaction::pq::pczt::KeyOrigin;
    use zcash_protocol::consensus::BranchId;

    allowed(&network)?;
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
                    origin: KeyOrigin::new(
                        fingerprint,
                        zip32_raw,
                        zakura_pq_keys::PqKeyScope::External.code(),
                        *key,
                        profile.code(),
                        1,
                    ),
                });
            }
        }
    }
    // "shield": into the account's own Ironwood pool (internal address).
    let shield = to == "shield";
    let destination = if shield {
        let fvk = usk.to_unified_full_viewing_key().orchard().cloned().ok_or_else(|| anyhow!("no Orchard key"))?;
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
        PqSource::Bonsai => None,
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
                let origin = zakura_pq_keys::PqKeyOrigin {
                    network: network.network_type(),
                    account: zip32_index,
                    policy: policy(profile),
                    scope: zakura_pq_keys::PqKeyScope::External,
                    index: PqKeyIndex::new(*key).ok_or_else(|| anyhow!("bad key index"))?,
                };
                origins.insert(k.public_key.clone(), origin);
            }
        }
        // A signature rebuilds its key from the seed, a custody key on every core.
        pczt.sign_bonsai(&funding, |req| {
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
    let tx = pczt.extract(&funding).map_err(|e| anyhow!("extracting the transaction: {e:?}"))?;
    let mut raw = vec![];
    tx.write(&mut raw)?;
    let expiry = u32::from(tx.expiry_height());
    let record = PqRecord { raw: raw.clone(), target: tip + 1, fee_zat, account, nullifiers: vec![], prevouts };
    commit(store, network, &record)?;
    Ok(PqPayment { txid: tx.txid().to_string(), raw, fee_zat, expiry })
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
        assert!(!s.pq_profile_fixed(0));
        // Keys issued before profiles were recorded are regular (pruned) ones.
        s.insert_pq_key(key(0, false, true)).unwrap();
        assert_eq!(s.pq_profile(0).unwrap(), PqProfile::Regular);
        // Recorded with the first key; the first record wins and survives a reload.
        s.fix_pq_profile(0, s.pq_profile(0).unwrap()).unwrap();
        s.fix_pq_profile(0, PqProfile::HighVolume).unwrap();
        s.fix_pq_profile(1, PqProfile::HighVolume).unwrap();
        drop(s);
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert_eq!(s.pq_profile(0).unwrap(), PqProfile::Regular);
        assert_eq!(s.pq_profile(1).unwrap(), PqProfile::HighVolume);
        assert!(s.pq_profile_fixed(1));
        // The configuration names.
        assert_eq!(parse_profile("custody"), Some(PqProfile::HighVolume));
        assert_eq!(parse_profile("unpruned"), Some(PqProfile::HighVolume));
        assert_eq!(parse_profile("regular"), Some(PqProfile::Regular));
        assert_eq!(parse_profile("pruned"), Some(PqProfile::Regular));
        assert_eq!(parse_profile("fast"), None);
        assert_eq!(profile_name(PqProfile::HighVolume), "custody");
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
}
