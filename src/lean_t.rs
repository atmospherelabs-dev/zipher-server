//! Transparent funds in the lean store.
//!
//! - **Addresses:** each account's BIP-44 external (deposit) and internal
//!   (change) addresses are derived from its viewing key and kept in `taddrs`.
//!   The store watches every address up to the highest used one (handed out or
//!   funded) plus the gap limit: the deposit gap limit (default 1,000) for
//!   external addresses, the SDK's default for change.
//! - **UTXOs:** the node is the authority. Each refresh asks `getaddressutxos`
//!   for all watched addresses and mirrors the answer into `utxos`; an output
//!   the node no longer reports was spent (or reorged away) and is dropped.
//!   A newly seen outpoint is checked once for coinbase (`getrawtransaction`),
//!   since coinbase outputs need 100 confirmations and are only shielded.
//! - **Pending spends:** an output spent by a transaction of ours that is not
//!   mined yet is held back until that transaction is mined (the node then
//!   stops reporting it) or expires.
//!
//! Spendability follows the SDK store: every transparent output counts as
//! untrusted (10 confirmations under ZIP 315 unless zero-conf shielding is
//! allowed), coinbase needs 100, and outputs worth no more than the marginal
//! fee are skipped.

use std::collections::{HashMap, HashSet};

/// The `meta` key of [`Store::used_floor`].
pub(crate) fn used_floor_key(account: u32, scope: u8) -> String {
    format!("taddr_used_floor:{account}:{scope}")
}

use crate::net::Network;
use anyhow::{Result, anyhow, bail};
use futures_util::StreamExt;
use serde_json::json;
use zcash_client_backend::data_api::CoinbaseFilter;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::keys::{IncomingViewingKey, NonHardenedChildIndex, TransparentKeyScope};

use crate::lean::{Bytes32, Store, arr};
use crate::node_rpc::NodeClient;

/// Coinbase outputs can be spent only after this many blocks.
pub const COINBASE_MATURITY: u32 = 100;
/// Outputs worth no more than this are not worth spending (ZIP 317 marginal fee).
pub const MIN_VALUE_ZAT: u64 = 5_000;

pub const EXTERNAL: u8 = 0;
pub const INTERNAL: u8 = 1;
/// ZIP 320 one-time addresses: the hop of a payment to a TEX address.
pub const EPHEMERAL: u8 = 2;

#[derive(Clone, Debug, PartialEq)]
pub struct TAddr {
    pub account: u32,
    /// 0 external, 1 internal, 2 ephemeral (ZIP 320).
    pub scope: u8,
    pub index: u32,
    pub address: TransparentAddress,
    pub encoded: String,
    pub script: Vec<u8>,
    /// Chain tip when the address was handed out (or reserved for change).
    pub exposed_at: Option<u32>,
    /// It has received funds.
    pub used: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TUtxo {
    pub txid: Bytes32,
    pub index: u32,
    pub value_zat: u64,
    pub height: u32,
    pub coinbase: bool,
    /// Position of the receiving address in `Store::taddrs`.
    pub addr: usize,
    /// A transaction of ours spending it that is not mined yet: (txid, expiry height).
    pub pending: Option<(Bytes32, u32)>,
}

pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS taddrs(
      account INTEGER NOT NULL, scope INTEGER NOT NULL, idx INTEGER NOT NULL,
      address TEXT NOT NULL, script BLOB NOT NULL, exposed_at INTEGER, used INTEGER NOT NULL,
      hist_pending INTEGER NOT NULL DEFAULT 1,
      PRIMARY KEY(account, scope, idx)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS utxos(
      txid BLOB NOT NULL, idx INTEGER NOT NULL, value_zat INTEGER NOT NULL, height INTEGER NOT NULL,
      coinbase INTEGER NOT NULL, account INTEGER NOT NULL, scope INTEGER NOT NULL, addr_idx INTEGER NOT NULL,
      pending_txid BLOB, pending_expiry INTEGER,
      PRIMARY KEY(txid, idx)) WITHOUT ROWID;
    -- Outputs our unmined transactions spend before the node reports them as
    -- ours (the hop of a TEX payment): held as soon as they appear.
    CREATE TABLE IF NOT EXISTS held_outpoints(
      txid BLOB NOT NULL, idx INTEGER NOT NULL, spender BLOB NOT NULL, expiry INTEGER NOT NULL,
      PRIMARY KEY(txid, idx)) WITHOUT ROWID;";

/// Stores written before `hist_pending` existed: every address is asked
/// about from the birthday once more (what is already stored is skipped), so
/// spent deposits a restore missed (H5) are found.
pub(crate) fn migrate(conn: &rusqlite::Connection) -> Result<()> {
    let has: bool = conn.prepare("SELECT 1 FROM pragma_table_info('taddrs') WHERE name = 'hist_pending'")?.exists([])?;
    if !has {
        conn.execute_batch("ALTER TABLE taddrs ADD COLUMN hist_pending INTEGER NOT NULL DEFAULT 1")?;
    }
    Ok(())
}

pub(crate) fn derive(ufvk: &UnifiedFullViewingKey, scope: u8, from: u32, to: u32) -> Result<Vec<TransparentAddress>> {
    let Some(apk) = ufvk.p2pkh() else { return Ok(vec![]) };
    let addr = |i: u32| -> Result<TransparentAddress> {
        let i = NonHardenedChildIndex::from_index(i).ok_or_else(|| anyhow!("address index {i} out of range"))?;
        match scope {
            EXTERNAL => apk.derive_external_ivk()?.derive_address(i),
            EPHEMERAL => apk.derive_ephemeral_ivk()?.derive_ephemeral_address(i),
            _ => apk.derive_internal_ivk()?.derive_address(i),
        }
        .map_err(|e| anyhow!("deriving a transparent address: {e:?}"))
    };
    (from..to).map(addr).collect()
}

/// The address a standard P2PKH or P2SH `scriptPubKey` pays.
pub fn from_script(s: &[u8]) -> Option<TransparentAddress> {
    match s {
        [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] if h.len() == 20 => {
            Some(TransparentAddress::PublicKeyHash(h.try_into().ok()?))
        }
        [0xa9, 0x14, h @ .., 0x87] if h.len() == 20 => Some(TransparentAddress::ScriptHash(h.try_into().ok()?)),
        _ => None,
    }
}

pub fn key_scope(scope: u8) -> TransparentKeyScope {
    match scope {
        EXTERNAL => TransparentKeyScope::EXTERNAL,
        EPHEMERAL => TransparentKeyScope::EPHEMERAL,
        _ => TransparentKeyScope::INTERNAL,
    }
}

impl TAddr {
    pub(crate) fn key(&self) -> (u32, u8, u32) {
        (self.account, self.scope, self.index)
    }
}

impl TUtxo {
    /// Spendable at `target` (the height of the block a new transaction lands in)
    /// with `min_conf` confirmations.
    pub fn spendable(&self, target: u32, min_conf: u32, filter: CoinbaseFilter) -> bool {
        let confs = target.saturating_sub(self.height);
        // Mined above the node's tip (the node is behind the wallet): not yet.
        let deep = self.height < target && (min_conf == 0 || (self.height > 0 && confs >= min_conf));
        let mature = !self.coinbase || confs >= COINBASE_MATURITY;
        let kind = match filter {
            CoinbaseFilter::AllTransparentOutputs => true,
            CoinbaseFilter::CoinbaseOnly => self.coinbase,
            CoinbaseFilter::NonCoinbaseOnly => !self.coinbase,
        };
        let free = self.pending.is_none_or(|(_, exp)| exp != 0 && exp < target);
        deep && mature && kind && free && self.value_zat > MIN_VALUE_ZAT
    }
}

impl Store {
    pub(crate) fn load_transparent(&mut self) -> Result<()> {
        let rows = self
            .conn
            .prepare("SELECT account, scope, idx, address, script, exposed_at, used FROM taddrs ORDER BY account, scope, idx")?
            .query_map([], |r| {
                Ok((
                    r.get::<_, u32>(0)?,
                    r.get::<_, u8>(1)?,
                    r.get::<_, u32>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Option<u32>>(5)?,
                    r.get::<_, bool>(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (account, scope, index, encoded, script, exposed_at, used) in rows {
            let address =
                from_script(&script).ok_or_else(|| anyhow!("stored transparent script {index} is not standard"))?;
            self.taddr_index.insert(script.clone(), self.taddrs.len());
            self.taddrs.push(TAddr { account, scope, index, address, encoded, script, exposed_at, used });
        }
        // Sorted here: SQLite would sort a large wallet's in a temporary file.
        let mut rows = self
            .conn
            .prepare(
                "SELECT txid, idx, value_zat, height, coinbase, account, scope, addr_idx, pending_txid, pending_expiry
                 FROM utxos",
            )?
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, bool>(4)?,
                    (r.get::<_, u32>(5)?, r.get::<_, u8>(6)?, r.get::<_, u32>(7)?),
                    r.get::<_, Option<Vec<u8>>>(8)?,
                    r.get::<_, Option<u32>>(9)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.sort_unstable_by(|a, b| (a.3, &a.0, a.1).cmp(&(b.3, &b.0, b.1)));
        for (txid, index, value, height, coinbase, key, pt, pe) in rows {
            let addr = self
                .taddrs
                .iter()
                .position(|a| (a.account, a.scope, a.index) == key)
                .ok_or_else(|| anyhow!("utxo of an unknown address"))?;
            self.utxos.push(TUtxo {
                txid: arr(&txid)?,
                index,
                value_zat: u64::try_from(value)?,
                height,
                coinbase,
                addr,
                pending: match (pt, pe) {
                    (Some(t), Some(e)) => Some((arr(&t)?, e)),
                    _ => None,
                },
            });
        }
        Ok(())
    }

    /// The highest index of `account`'s `scope` addresses that was handed out
    /// or received funds, including funds seen before a rescan
    /// ([`Self::used_floor`]).
    fn last_used(&self, account: u32, scope: u8) -> Option<u32> {
        let seen = self
            .taddrs
            .iter()
            .filter(|a| a.account == account && a.scope == scope && (a.used || a.exposed_at.is_some()))
            .map(|a| a.index)
            .max();
        seen.max(self.used_floor(account, scope))
    }

    /// The highest index of `account`'s `scope` addresses that had received
    /// funds when a rescan reset the `used` flags: never handed out again,
    /// even before the rescan has found those funds again (a restored wallet
    /// knows its paid addresses only from the chain).
    pub(crate) fn used_floor(&self, account: u32, scope: u8) -> Option<u32> {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [used_floor_key(account, scope)], |r| r.get(0))
            .ok()
    }

    /// The index [`Self::next_taddr`] hands out next (before its horizon check).
    pub(crate) fn next_taddr_index(&self, account: u32, scope: u8) -> Result<u32> {
        let mut next = self.last_used(account, scope).map_or(0, |i| i + 1);
        if scope == EXTERNAL {
            // Never below what this wallet issued before (a rebuilt store).
            next = next.max(self.address_floor.get(&account).map_or(0, |f| f.1));
            // Skip transparent-range indices a Unified Address already took
            // (shielded-only addresses live from 2^32 up).
            if let Some(j) = self.max_ua_index_in(account, 0..(1u128 << 31))? {
                next = next.max(u32::try_from(j + 1).map_err(|_| anyhow!("address index out of range"))?);
            }
        }
        Ok(next)
    }

    /// The highest deposit index a restore from the seed finds: it scans until
    /// `gap` addresses in a row have no funds (BIP 44), so the gap past the
    /// last funded index.
    pub fn restore_horizon(&self, account: u32) -> u32 {
        let funded =
            self.taddrs.iter().filter(|a| a.account == account && a.scope == EXTERNAL && a.used).map(|a| a.index).max();
        let gap = crate::wallet::gap_limits().external();
        funded.map_or(gap.saturating_sub(1), |f| f.saturating_add(gap))
    }

    /// The highest change (internal) index a restore from the seed finds: the
    /// internal gap past the last change address that received funds.
    pub fn internal_horizon(&self, account: u32) -> u32 {
        let funded = self
            .taddrs
            .iter()
            .filter(|a| a.account == account && a.scope == INTERNAL && a.used)
            .map(|a| a.index)
            .max()
            .max(self.used_floor(account, INTERNAL));
        let gap = crate::wallet::gap_limits().internal();
        funded.map_or(gap.saturating_sub(1), |f| f.saturating_add(gap))
    }

    /// Whether a restore from the seed finds every deposit address this wallet
    /// has handed out (false only after `allow_beyond_restore` was used).
    pub fn restorable(&self, account: u32) -> bool {
        let horizon = self.restore_horizon(account);
        self.taddrs
            .iter()
            .all(|a| a.account != account || a.scope != EXTERNAL || a.exposed_at.is_none() || a.index <= horizon)
    }

    /// Derive addresses so each account watches its gap past the last used one.
    /// Returns how many were added.
    pub fn ensure_gap(&mut self, network: &Network) -> Result<usize> {
        let limits = crate::wallet::gap_limits();
        let mut added = vec![];
        for acct in &self.accounts {
            let ufvk = UnifiedFullViewingKey::decode(network, &acct.ufvk)
                .map_err(|e| anyhow!("account {}: bad viewing key: {e}", acct.id))?;
            for (scope, gap) in
                [(EXTERNAL, limits.external()), (INTERNAL, limits.internal()), (EPHEMERAL, limits.ephemeral())]
            {
                let want = self.last_used(acct.id, scope).map_or(0, |i| i + 1) + gap;
                let have = self.taddrs.iter().filter(|a| a.account == acct.id && a.scope == scope).count() as u32;
                for (i, address) in derive(&ufvk, scope, have, want)?.into_iter().enumerate() {
                    let script = crate::wallet::script_bytes(&address);
                    added.push(TAddr {
                        account: acct.id,
                        scope,
                        index: have + i as u32,
                        encoded: crate::wallet::encode_taddr(&address, *network),
                        address,
                        script,
                        exposed_at: None,
                        used: false,
                    });
                }
            }
        }
        let n = added.len();
        if n > 0 {
            let tx = self.conn.unchecked_transaction()?;
            {
                let mut q = tx.prepare_cached(
                    "INSERT INTO taddrs(account, scope, idx, address, script, exposed_at, used) VALUES (?1, ?2, ?3, ?4, ?5, NULL, 0)",
                )?;
                for a in &added {
                    q.execute(rusqlite::params![a.account, a.scope, a.index, a.encoded, a.script])?;
                }
            }
            tx.commit()?;
            // Keep the order the table loads in, (account, scope, index), and
            // point each UTXO at its address's new position.
            let keys: Vec<(u32, u8, u32)> = self.utxos.iter().map(|u| self.taddrs[u.addr].key()).collect();
            self.taddrs.extend(added);
            self.taddrs.sort_by_key(TAddr::key);
            let pos: HashMap<(u32, u8, u32), usize> =
                self.taddrs.iter().enumerate().map(|(i, a)| (a.key(), i)).collect();
            for (u, k) in self.utxos.iter_mut().zip(keys) {
                u.addr = pos[&k];
            }
            self.taddr_index = self.taddrs.iter().enumerate().map(|(i, a)| (a.script.clone(), i)).collect();
        }
        Ok(n)
    }

    /// Mark `account`'s address `(scope, index)` as handed out at `at` (migrating
    /// from another store), deriving up to it first. Indices must come in
    /// ascending order and each within the gap of the previous one, as any
    /// wallet with the same gap limit produces.
    pub fn import_exposed(&mut self, network: &Network, account: u32, scope: u8, index: u32, at: u32) -> Result<bool> {
        self.ensure_gap(network)?;
        let Some(i) = self.taddrs.iter().position(|a| a.account == account && a.scope == scope && a.index == index)
        else {
            return Ok(false);
        };
        if self.taddrs[i].exposed_at.is_none() {
            self.taddrs[i].exposed_at = Some(at);
            self.conn.execute(
                "UPDATE taddrs SET exposed_at = ?1 WHERE account = ?2 AND scope = ?3 AND idx = ?4",
                rusqlite::params![at, account, scope, index],
            )?;
        }
        Ok(true)
    }

    /// Hand out the next unused address of `scope` and mark it exposed at the
    /// current chain tip.
    pub fn next_taddr(&mut self, network: &Network, account: u32, scope: u8) -> Result<TAddr> {
        let mut next = self.next_taddr_index(account, scope)?;
        // Change goes no further than a restore from the seed scans (the
        // internal gap past the last change address that received funds).
        // Reservations that were never paid (failed builds, PCZTs abandoned
        // or still open) would otherwise move it out of reach; past the
        // horizon the last restorable change address is used again.
        if scope == INTERNAL {
            let horizon = self.internal_horizon(account);
            if next > horizon {
                tracing::warn!(
                    "transparent change: {} unpaid change addresses in a row; reusing index {horizon} so a restore \
                     from the seed finds the change",
                    next - horizon
                );
                next = horizon;
            }
        }
        // A deposit address past the restore horizon would be credited by this
        // running wallet but not found by a restore from the seed.
        if scope == EXTERNAL && !self.allow_beyond_restore {
            let horizon = self.restore_horizon(account);
            if next > horizon {
                bail!(
                    "address index {next} is beyond what a restore from the seed would find (up to {horizon}: \
                     {} addresses past the last funded one); wait for deposits to earlier addresses, or raise \
                     deposit_gap_limit",
                    crate::wallet::gap_limits().external()
                );
            }
        }
        self.ensure_gap(network)?;
        let i = self
            .taddrs
            .iter()
            .position(|a| a.account == account && a.scope == scope && a.index == next)
            .ok_or_else(|| anyhow!("account {account} has no transparent key"))?;
        if self.dry_reservations || self.taddrs[i].exposed_at.is_some() {
            return Ok(self.taddrs[i].clone());
        }
        let at = self.chain_tip.or(self.scanned_height()).unwrap_or(0);
        self.taddrs[i].exposed_at = Some(at);
        self.conn.execute(
            "UPDATE taddrs SET exposed_at = ?1 WHERE account = ?2 AND scope = ?3 AND idx = ?4",
            rusqlite::params![at, account, scope, next],
        )?;
        let a = self.taddrs[i].clone();
        // Keep the full gap past the address just handed out.
        self.ensure_gap(network)?;
        Ok(a)
    }

    /// The deposit address at `index` (marked handed out), or the next one.
    /// Refused past the restore horizon like [`Store::next_taddr`].
    pub fn transparent_at(&mut self, network: &Network, account: u32, index: Option<u128>) -> Result<TAddr> {
        let Some(j) = index else { return self.next_taddr(network, account, EXTERNAL) };
        let j = u32::try_from(j).ok().filter(|j| *j < 1 << 31).ok_or_else(|| anyhow!("index must be below 2^31"))?;
        if !self.allow_beyond_restore && j > self.restore_horizon(account) {
            bail!(
                "address index {j} is beyond what a restore from the seed would find (up to {})",
                self.restore_horizon(account)
            );
        }
        let at = self.chain_tip.or(self.scanned_height()).unwrap_or(0);
        if !self.import_exposed(network, account, EXTERNAL, j, at)? {
            bail!("account {account} has no transparent key");
        }
        self.ensure_gap(network)?;
        self.taddrs
            .iter()
            .find(|a| a.account == account && a.scope == EXTERNAL && a.index == j)
            .cloned()
            .ok_or_else(|| anyhow!("address {j} not derived"))
    }

    /// Record that the address paying to `script` received funds.
    pub(crate) fn mark_taddr_used(&mut self, script: &[u8]) -> Result<()> {
        if let Some(&i) = self.taddr_index.get(script)
            && !self.taddrs[i].used
        {
            self.taddrs[i].used = true;
            let a = &self.taddrs[i];
            self.conn.execute(
                "UPDATE taddrs SET used = 1 WHERE account = ?1 AND scope = ?2 AND idx = ?3",
                rusqlite::params![a.account, a.scope, a.index],
            )?;
        }
        Ok(())
    }

    pub fn taddr_by_script(&self, script: &[u8]) -> Option<&TAddr> {
        self.taddr_index.get(script).map(|&i| &self.taddrs[i])
    }

    /// Mirror the node's UTXO set for our addresses. `coinbase` says, for each
    /// outpoint not yet in the store, whether it came from a coinbase.
    /// Returns whether an address received funds for the first time (the
    /// caller then extends the gap and asks again). `at` is the height the
    /// listing is good to (`NodeClient::address_utxos_at`), recorded as
    /// `utxos_checked_at`.
    pub fn replace_utxos_at(
        &mut self,
        reported: &[crate::node_rpc::Utxo],
        coinbase: &HashMap<(Bytes32, u32), bool>,
        at: u32,
    ) -> Result<bool> {
        let at = self.listing_height(at);
        // From a node behind the one that gave the listing we have (a reorg
        // lowers that height first): it may list coins spent since.
        if self.utxos_checked_at.is_some_and(|h| at < h) {
            tracing::debug!("the node's coin listing (height {at}) is older than ours: not used");
            return Ok(false);
        }
        let changed = self.replace_utxos_inner(reported, coinbase, Some(at))?;
        self.utxos_checked_at = Some(at);
        Ok(changed)
    }

    /// [`Self::replace_utxos_at`] for a listing good to the recorded tip.
    #[cfg(test)]
    pub fn replace_utxos(
        &mut self,
        reported: &[crate::node_rpc::Utxo],
        coinbase: &HashMap<(Bytes32, u32), bool>,
    ) -> Result<bool> {
        match self.chain_tip.or(self.scanned_height()) {
            Some(at) => self.replace_utxos_at(reported, coinbase, at),
            None => self.replace_utxos_inner(reported, coinbase, None),
        }
    }

    /// The height a listing made at `at` counts for: not above what is
    /// scanned, since a reorg up there is not noticed (nothing is rewound), so
    /// the height would outlive its chain.
    pub(crate) fn listing_height(&self, at: u32) -> u32 {
        self.select_tip().map_or(at, |t| at.min(t))
    }

    /// Save the height a coin listing is good to: coins spent at or below it
    /// are gone from the listing.
    pub(crate) fn record_checked_at(&self, key: &str, at: u32) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![key, at],
        )?;
        Ok(())
    }

    fn replace_utxos_inner(
        &mut self,
        reported: &[crate::node_rpc::Utxo],
        coinbase: &HashMap<(Bytes32, u32), bool>,
        at: Option<u32>,
    ) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let held = self.held_outpoints(at)?;
        let claims = self.claims(None)?;
        // Memory changes only once the coins are saved: after a failed save it
        // still has every hold that is on disk.
        let mut next: Vec<TUtxo> = vec![];
        let old: HashMap<(Bytes32, u32), &TUtxo> = self.utxos.iter().map(|u| ((u.txid, u.index), u)).collect();
        let by_addr: HashMap<String, usize> =
            self.taddrs.iter().enumerate().map(|(i, a)| (a.encoded.clone(), i)).collect();
        let mut seen = HashSet::new();
        let mut newly_used = HashSet::new();
        for r in reported {
            let Some(&addr) = by_addr.get(&r.address) else { continue };
            if !seen.insert((r.txid, r.index)) {
                continue;
            }
            let prev = old.get(&(r.txid, r.index));
            let is_cb = match prev {
                Some(p) => p.coinbase,
                None => *coinbase.get(&(r.txid, r.index)).ok_or_else(|| anyhow!("coinbase flag missing"))?,
            };
            if !self.taddrs[addr].used {
                newly_used.insert(addr);
            }
            next.push(TUtxo {
                txid: r.txid,
                index: r.index,
                value_zat: r.value_zat,
                height: r.height,
                coinbase: is_cb,
                addr,
                pending: self.next_hold(
                    &(r.txid, r.index),
                    prev.and_then(|p| p.pending).or_else(|| held.get(&(r.txid, r.index)).copied()),
                    at,
                    &claims,
                ),
            });
        }
        next.sort_by_key(|u| (u.height, u.txid, u.index));
        // The same coins and holds as before (most passes): nothing to rewrite.
        if next == self.utxos && newly_used.is_empty() && !next.iter().any(|u| held.contains_key(&(u.txid, u.index))) {
            if let Some(at) = at.filter(|_| at != self.utxos_checked_at) {
                self.record_checked_at("utxos_checked_at", at)?;
            }
            tx.commit()?;
            return Ok(false);
        }
        // A hold waiting for an output now lives on the UTXO: drop its row,
        // so releasing the UTXO later is final.
        for u in &next {
            if held.contains_key(&(u.txid, u.index)) {
                tx.prepare_cached("DELETE FROM held_outpoints WHERE txid = ?1 AND idx = ?2")?
                    .execute(rusqlite::params![&u.txid[..], u.index])?;
            }
        }
        // A held output the node no longer reports (spent, or not seen by an
        // older answer) keeps its hold, so it is still held if it comes back.
        for ((t, i), u) in &old {
            if let Some(hold) = u.pending
                && !seen.contains(&(*t, *i))
            {
                crate::lean_m::put_waiting_hold(&tx, &(*t, *i), &hold)?;
            }
        }
        tx.execute("DELETE FROM utxos", [])?;
        {
            let mut q = tx.prepare_cached(
                "INSERT INTO utxos(txid, idx, value_zat, height, coinbase, account, scope, addr_idx, pending_txid, pending_expiry)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            for u in &next {
                let a = &self.taddrs[u.addr];
                q.execute(rusqlite::params![
                    &u.txid[..],
                    u.index,
                    i64::try_from(u.value_zat)?,
                    u.height,
                    u.coinbase,
                    a.account,
                    a.scope,
                    a.index,
                    u.pending.map(|p| p.0.to_vec()),
                    u.pending.map(|p| p.1)
                ])?;
            }
            let mut q =
                tx.prepare_cached("UPDATE taddrs SET used = 1 WHERE account = ?1 AND scope = ?2 AND idx = ?3")?;
            for &i in &newly_used {
                let a = &self.taddrs[i];
                q.execute(rusqlite::params![a.account, a.scope, a.index])?;
            }
        }
        // With the coins: a crash never leaves them under another listing's height.
        if let Some(at) = at {
            self.record_checked_at("utxos_checked_at", at)?;
        }
        tx.commit()?;
        for &i in &newly_used {
            self.taddrs[i].used = true;
        }
        self.utxos = next;
        self.utxo_gen = next_utxo_gen();
        Ok(!newly_used.is_empty())
    }

    /// Clear the pending spend of the outputs `outpoints`.
    #[cfg(test)]
    pub(crate) fn release_utxos(&mut self, outpoints: &[(Bytes32, u32)]) -> Result<()> {
        for (t, i) in outpoints {
            for sql in [
                "DELETE FROM held_outpoints WHERE txid = ?1 AND idx = ?2",
                "UPDATE utxos SET pending_txid = NULL, pending_expiry = NULL WHERE txid = ?1 AND idx = ?2",
            ] {
                self.conn.execute(sql, rusqlite::params![&t[..], i])?;
            }
        }
        for u in self.utxos.iter_mut().filter(|u| outpoints.contains(&(u.txid, u.index))) {
            u.pending = None;
        }
        Ok(())
    }

    /// Mark the outputs `prevouts` as spent by our unmined transaction
    /// `txid`, in one SQLite transaction; in memory once that is saved.
    #[cfg(test)]
    pub(crate) fn mark_utxos_pending(&mut self, txid: Bytes32, expiry: u32, prevouts: &[(Bytes32, u32)]) -> Result<()> {
        if prevouts.is_empty() {
            return Ok(());
        }
        self.mark_coins_pending(txid, expiry, prevouts, false, |_| Ok(()))
    }

    /// Mark the outputs `prevouts` as spent by our unmined transaction
    /// `txid`, with `extra` and changed notes (`notes`) saved in the same
    /// transaction; in memory once that is saved.
    pub(crate) fn mark_coins_pending(
        &mut self,
        txid: Bytes32,
        expiry: u32,
        prevouts: &[(Bytes32, u32)],
        notes: bool,
        extra: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<()>,
    ) -> Result<()> {
        let wanted: HashSet<(Bytes32, u32)> = prevouts.iter().copied().collect();
        let listed: HashSet<(Bytes32, u32)> =
            self.utxos.iter().map(|u| (u.txid, u.index)).filter(|k| wanted.contains(k)).collect();
        self.save_holds(notes, |tx| {
            for (t, i) in &wanted {
                if listed.contains(&(*t, *i)) {
                    tx.prepare_cached(
                        "UPDATE utxos SET pending_txid = ?1, pending_expiry = ?2 WHERE txid = ?3 AND idx = ?4",
                    )?
                    .execute(rusqlite::params![&txid[..], expiry, &t[..], i])?;
                } else {
                    // Not reported yet (an unmined parent): held once it is.
                    crate::lean_m::put_waiting_hold(tx, &(*t, *i), &(txid, expiry))?;
                }
            }
            extra(tx)
        })?;
        for u in self.utxos.iter_mut().filter(|u| listed.contains(&(u.txid, u.index))) {
            u.pending = Some((txid, expiry));
        }
        Ok(())
    }

    /// Holds on outputs not reported (yet, or any more), by outpoint. An
    /// expired one is kept for the reorg window: on a shorter chain the coin
    /// may be back and its spender mineable again. Whether a hold still
    /// counts is judged where it is used ([`Store::utxo_held`]). `at`: the
    /// height of the listing they are read for, which may come from a node
    /// behind the one that gave the tip. Rows do not say which kind of coin
    /// they hold, so they are pruned at the older of the two kinds' listings.
    pub(crate) fn held_outpoints(&self, at: Option<u32>) -> Result<HashMap<(Bytes32, u32), (Bytes32, u32)>> {
        let mut tip = at.map_or(self.verified_tip(), |a| a.min(self.verified_tip()));
        if !self.taddrs.is_empty() {
            tip = tip.min(self.utxos_checked_at.unwrap_or(0));
        }
        if !self.pq_keys.is_empty() {
            tip = tip.min(self.pq_checked_at.unwrap_or(0));
        }
        self.conn.execute(
            "DELETE FROM held_outpoints WHERE expiry != 0 AND expiry < ?1",
            [tip.saturating_sub(crate::lean::REORG_DEPTH)],
        )?;
        // Spent by a mined transaction that is not one of our sends: the
        // output is gone for good (a reorg that brings it back finds the
        // spender in the mempool again, or not at all).
        self.conn.execute(
            "DELETE FROM held_outpoints
             WHERE EXISTS (SELECT 1 FROM txs t WHERE t.txid = held_outpoints.spender AND t.height <= ?1)
               AND NOT EXISTS (SELECT 1 FROM sent_txs s WHERE s.txid = held_outpoints.spender)",
            [tip],
        )?;
        let mut q = self.conn.prepare("SELECT txid, idx, spender, expiry FROM held_outpoints")?;
        let rows = q.query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u32>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, u32>(3)?))
        })?;
        rows.map(|r| {
            let (t, i, sp, e) = r?;
            Ok(((crate::lean::arr(&t)?, i), (crate::lean::arr(&sp)?, e)))
        })
        .collect()
    }
}

/// A fresh value for `Store::utxo_gen`, unique in this process (so a reloaded
/// store never repeats one).
pub(crate) fn next_utxo_gen() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Whether the transaction `txid` (internal byte order) is a coinbase.
pub(crate) async fn is_coinbase(client: &NodeClient, txid: Bytes32) -> Result<bool> {
    let mut display = txid;
    display.reverse();
    let v = client.call("getrawtransaction", json!([hex::encode(display), 1])).await?;
    verbose_is_coinbase(&v)
}

/// Whether a verbose `getrawtransaction` reply is a coinbase. Before v7 a
/// coinbase has one input with a `coinbase` field; a v7 coinbase (NU8) has
/// no inputs, so its verbose `vin` is empty and Zakura reports a `coinbase`
/// object on the transaction instead.
pub(crate) fn verbose_is_coinbase(v: &serde_json::Value) -> Result<bool> {
    if v.get("coinbase").is_some_and(|c| !c.is_null()) {
        return Ok(true);
    }
    let vin = v["vin"].as_array().ok_or_else(|| anyhow!("getrawtransaction: no vin"))?;
    Ok(vin.first().is_some_and(|i| i.get("coinbase").is_some()))
}

/// Refresh the store's UTXOs from the node, extending the address gap while
/// newly funded addresses turn up.
#[cfg(test)]
pub async fn refresh(client: &NodeClient, network: Network, store: &mut Store) -> Result<RefreshStats> {
    let mut stats = RefreshStats::default();
    for _ in 0..16 {
        stats.derived += store.ensure_gap(&network)?;
        let addrs: Vec<String> = store.taddrs.iter().map(|a| a.encoded.clone()).collect();
        stats.addresses = addrs.len();
        let reported = client.address_utxos(&addrs).await?;
        stats.queries += 1;
        let known: HashSet<(Bytes32, u32)> = store.utxos.iter().map(|u| (u.txid, u.index)).collect();
        let fresh: HashSet<Bytes32> =
            reported.iter().filter(|u| !known.contains(&(u.txid, u.index))).map(|u| u.txid).collect();
        stats.coinbase_checks += fresh.len();
        let checks: Vec<(Bytes32, Result<bool>)> = futures_util::stream::iter(fresh)
            .map(|txid| async move { (txid, is_coinbase(client, txid).await) })
            .buffer_unordered(16)
            .collect()
            .await;
        let mut cb_tx = HashMap::new();
        for (txid, r) in checks {
            cb_tx.insert(txid, r?);
        }
        let coinbase: HashMap<(Bytes32, u32), bool> =
            reported.iter().filter_map(|u| cb_tx.get(&u.txid).map(|&c| ((u.txid, u.index), c))).collect();
        if !store.replace_utxos(&reported, &coinbase)? {
            break;
        }
    }
    stats.utxos = store.utxos.len();
    Ok(stats)
}

/// As [`refresh`], on a store other tasks also use: the lock is held to read
/// the addresses and to apply the node's answer, not while the node is asked.
pub async fn refresh_shared(
    client: &NodeClient,
    network: Network,
    shared: &crate::lean::SharedStore,
) -> Result<RefreshStats> {
    let mut stats = RefreshStats::default();
    for _ in 0..16 {
        let (addrs, known, generation, tip) = {
            let mut store = shared.lock().await;
            stats.derived += store.ensure_gap(&network)?;
            let addrs: Vec<String> = store.taddrs.iter().map(|a| a.encoded.clone()).collect();
            let known: HashSet<(Bytes32, u32)> = store.utxos.iter().map(|u| (u.txid, u.index)).collect();
            (addrs, known, store.utxo_gen, store.chain_tip)
        };
        stats.addresses = addrs.len();
        let (reported, listed_at) = client.address_utxos_at(&addrs, tip).await?;
        stats.queries += 1;
        let fresh: HashSet<Bytes32> =
            reported.iter().filter(|u| !known.contains(&(u.txid, u.index))).map(|u| u.txid).collect();
        stats.coinbase_checks += fresh.len();
        let checks: Vec<(Bytes32, Result<bool>)> = futures_util::stream::iter(fresh)
            .map(|txid| async move { (txid, is_coinbase(client, txid).await) })
            .buffer_unordered(16)
            .collect()
            .await;
        let mut cb_tx = HashMap::new();
        for (txid, r) in checks {
            cb_tx.insert(txid, r?);
        }
        let coinbase: HashMap<(Bytes32, u32), bool> =
            reported.iter().filter_map(|u| cb_tx.get(&u.txid).map(|&c| ((u.txid, u.index), c))).collect();
        let mut store = shared.lock().await;
        // Another refresh (adding an account refreshes under the lock) or a
        // reload changed the UTXOs while the node was asked: this answer may
        // be older than what the store holds, so ask again.
        if store.utxo_gen != generation {
            continue;
        }
        if !store.replace_utxos_at(&reported, &coinbase, listed_at)? {
            stats.utxos = store.utxos.len();
            return Ok(stats);
        }
    }
    stats.utxos = shared.lock().await.utxos.len();
    Ok(stats)
}

#[derive(Debug, Default)]
pub struct RefreshStats {
    pub addresses: usize,
    pub derived: usize,
    pub queries: u32,
    pub coinbase_checks: usize,
    pub utxos: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lean::AccountRow;
    use crate::lean_db::{LeanAccountId, LeanDb};
    use crate::node_rpc::Utxo;
    use zcash_client_backend::data_api::{InputSource, TargetValue, WalletRead, WalletWrite};
    use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey};
    use zcash_protocol::consensus::BlockHeight;

    const NET: Network = Network::TestNetwork;

    fn store(dir: &tempfile::TempDir) -> (Store, UnifiedSpendingKey) {
        let usk = UnifiedSpendingKey::from_seed(&NET, &[7u8; 32], zip32::AccountId::ZERO).unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.add_account(AccountRow {
            id: 0,
            name: None,
            ufvk: usk.to_unified_full_viewing_key().encode(&NET).unwrap(),
            birthday: 1,
            seed_fingerprint: None,
            zip32_index: Some(0),
        })
        .unwrap();
        s.chain_tip = Some(1_000);
        (s, usk)
    }

    fn utxo(s: &Store, scope: u8, index: u32, n: u8, value: u64, height: u32) -> Utxo {
        let a = s.taddrs.iter().find(|a| a.scope == scope && a.index == index).unwrap();
        Utxo { address: a.encoded.clone(), txid: [n; 32], index: 0, script: a.script.clone(), value_zat: value, height }
    }

    fn no_coinbase(r: &[Utxo]) -> HashMap<(Bytes32, u32), bool> {
        r.iter().map(|u| ((u.txid, u.index), false)).collect()
    }

    #[test]
    fn spendability_follows_the_sdk_rules() {
        let u =
            TUtxo { txid: [1; 32], index: 0, value_zat: 10_000, height: 100, coinbase: false, addr: 0, pending: None };
        let all = CoinbaseFilter::AllTransparentOutputs;
        assert!(!u.spendable(109, 10, all), "9 confirmations");
        assert!(u.spendable(110, 10, all), "10 confirmations");
        assert!(u.spendable(101, 0, all), "zero-conf shielding");
        assert!(!u.spendable(100, 0, all), "mined above the tip");
        assert!(!TUtxo { value_zat: 5_000, ..u.clone() }.spendable(200, 10, all), "dust");
        let cb = TUtxo { coinbase: true, ..u.clone() };
        assert!(!cb.spendable(199, 10, all), "immature coinbase");
        assert!(cb.spendable(200, 10, all));
        assert!(!cb.spendable(200, 10, CoinbaseFilter::NonCoinbaseOnly));
        assert!(!u.spendable(200, 10, CoinbaseFilter::CoinbaseOnly));
        let p = TUtxo { pending: Some(([9; 32], 150)), ..u.clone() };
        assert!(!p.spendable(150, 10, all), "spent by our unexpired transaction");
        assert!(p.spendable(151, 10, all), "that transaction expired");
        assert!(!TUtxo { pending: Some(([9; 32], 0)), ..u }.spendable(10_000, 10, all), "no expiry");
    }

    /// Change addresses reserved but never paid (dry runs, failed builds,
    /// abandoned PCZTs) cannot move the next change past what a restore from
    /// the seed scans: a dry run reserves nothing, and past the internal gap
    /// the last restorable change address is used again.
    #[test]
    fn change_stays_within_what_a_restore_from_the_seed_finds() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        s.chain_tip = Some(1_000);
        let gap = crate::wallet::gap_limits().internal();
        s.dry_reservations = true;
        for _ in 0..3 {
            assert_eq!(s.next_taddr(&NET, 0, INTERNAL).unwrap().index, 0, "a dry run reserves nothing");
        }
        s.dry_reservations = false;
        let got: Vec<u32> = (0..gap + 3).map(|_| s.next_taddr(&NET, 0, INTERNAL).unwrap().index).collect();
        let want: Vec<u32> = (0..gap).chain(std::iter::repeat_n(gap - 1, 3)).collect();
        assert_eq!(got, want);
        assert_eq!(s.internal_horizon(0), gap - 1);
        // Change paid at the horizon: the next ones go further again.
        let i = s.taddrs.iter().position(|a| a.scope == INTERNAL && a.index == gap - 1).unwrap();
        s.taddrs[i].used = true;
        assert_eq!(s.internal_horizon(0), 2 * gap - 1);
        assert_eq!(s.next_taddr(&NET, 0, INTERNAL).unwrap().index, gap);
    }

    #[test]
    fn an_output_spent_before_it_was_reported_is_held_when_it_appears() {
        // A TEX payment spends its hop's output before the hop is mined: the
        // hold is kept until the node reports the output, then applied.
        let dir = tempfile::tempdir().unwrap();
        let (mut s, usk) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        s.chain_tip = Some(1_000);
        let hop = s.next_taddr(&NET, 0, EPHEMERAL).unwrap();
        assert_eq!(hop.index, 0);
        assert_eq!(s.next_taddr(&NET, 0, EPHEMERAL).unwrap().index, 1, "one-time addresses are not reused");
        let want = usk
            .transparent()
            .to_account_pubkey()
            .derive_ephemeral_ivk()
            .unwrap()
            .derive_ephemeral_address(NonHardenedChildIndex::ZERO)
            .unwrap();
        assert_eq!(hop.address, want, "ZIP 320 derivation");
        s.mark_utxos_pending([9; 32], 1_040, &[([7; 32], 0)]).unwrap();
        let reported = vec![utxo(&s, EPHEMERAL, 0, 7, 60_000, 1_001)];
        s.replace_utxos(&reported, &no_coinbase(&reported)).unwrap();
        assert_eq!(s.utxos[0].pending, Some(([9; 32], 1_040)));
        // An expired hold holds nothing. Its record is kept for the reorg
        // window (the spender may be mineable again on a shorter chain), then
        // dropped.
        s.mark_utxos_pending([8; 32], 900, &[([6; 32], 0)]).unwrap();
        s.mark_utxos_pending([8; 32], 899, &[([5; 32], 0)]).unwrap();
        let reported = vec![utxo(&s, EPHEMERAL, 1, 6, 60_000, 1_001), utxo(&s, EPHEMERAL, 2, 5, 60_000, 1_001)];
        s.replace_utxos(&reported, &no_coinbase(&reported)).unwrap();
        let pending = |t: u8| s.utxos.iter().find(|u| u.txid == [t; 32]).unwrap().pending;
        assert_eq!((pending(6), pending(5)), (Some(([8; 32], 900)), None));
        assert!(!s.utxo_held(pending(6), 1_001), "spendable");
    }

    #[test]
    fn scripts_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, usk) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let a = &s.taddrs[3];
        assert_eq!(from_script(&a.script), Some(a.address));
        let p2sh = TransparentAddress::ScriptHash([5; 20]);
        assert_eq!(from_script(&crate::wallet::script_bytes(&p2sh)), Some(p2sh));
        // The derivation matches the spending key's.
        let pk = usk.transparent().to_account_pubkey();
        let want =
            pk.derive_external_ivk().unwrap().derive_address(NonHardenedChildIndex::from_index(3).unwrap()).unwrap();
        assert_eq!(a.address, want);
    }

    #[test]
    fn the_gap_follows_used_addresses_and_utxos_mirror_the_node() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        let limits = crate::wallet::gap_limits();
        s.ensure_gap(&NET).unwrap();
        let ext = |s: &Store| s.taddrs.iter().filter(|a| a.scope == EXTERNAL).count() as u32;
        let int = |s: &Store| s.taddrs.iter().filter(|a| a.scope == INTERNAL).count() as u32;
        assert_eq!((ext(&s), int(&s)), (limits.external(), limits.internal()));

        // Handing out addresses keeps the full gap after the last one.
        assert_eq!(s.next_taddr(&NET, 0, EXTERNAL).unwrap().index, 0);
        assert_eq!(s.next_taddr(&NET, 0, EXTERNAL).unwrap().index, 1);
        assert_eq!(ext(&s), 2 + limits.external());

        // A deposit at the edge of the gap extends it.
        let edge = ext(&s) - 1;
        let reported = vec![utxo(&s, EXTERNAL, edge, 1, 50_000, 900), utxo(&s, INTERNAL, 0, 2, 7_000, 950)];
        assert!(s.replace_utxos(&reported, &no_coinbase(&reported)).unwrap());
        s.ensure_gap(&NET).unwrap();
        assert_eq!(ext(&s), edge + 1 + limits.external());
        assert_eq!(int(&s), 1 + limits.internal());
        // Nothing new the second time.
        assert!(!s.replace_utxos(&reported, &HashMap::new()).unwrap());

        // Our unmined spend holds the output back; it survives a refresh.
        s.mark_utxos_pending([9; 32], 1_040, &[([1; 32], 0)]).unwrap();
        assert!(!s.replace_utxos(&reported, &HashMap::new()).unwrap());
        assert_eq!(s.utxos.iter().find(|u| u.txid == [1; 32]).unwrap().pending, Some(([9; 32], 1_040)));

        // Everything survives a reload.
        let (taddrs, utxos) = (s.taddrs.clone(), s.utxos.clone());
        drop(s);
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert_eq!((s.taddrs.clone(), s.utxos.clone()), (taddrs, utxos));

        // Once mined, the node stops reporting it and it is gone.
        let left = vec![reported[1].clone()];
        assert!(!s.replace_utxos(&left, &HashMap::new()).unwrap());
        assert_eq!(s.utxos.len(), 1);
        drop(s);
        assert_eq!(Store::open(&dir.path().join("lean.sqlite")).unwrap().utxos.len(), 1);
    }

    #[test]
    fn deposit_addresses_stop_at_the_restore_horizon() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        let gap = crate::wallet::gap_limits().external();
        assert_eq!(s.restore_horizon(0), gap - 1);
        for i in 0..gap {
            assert_eq!(s.next_taddr(&NET, 0, EXTERNAL).unwrap().index, i);
        }
        let err = s.next_taddr(&NET, 0, EXTERNAL).unwrap_err().to_string();
        assert!(err.contains("beyond what a restore"), "{err}");
        assert!(s.restorable(0));
        // Change addresses are not limited: our own transactions fund them.
        assert!(s.next_taddr(&NET, 0, INTERNAL).is_ok());

        // A deposit to index 3 moves the horizon to 3 + gap.
        let r = vec![utxo(&s, EXTERNAL, 3, 1, 50_000, 900)];
        s.replace_utxos(&r, &no_coinbase(&r)).unwrap();
        assert_eq!(s.restore_horizon(0), 3 + gap);
        for _ in 0..4 {
            s.next_taddr(&NET, 0, EXTERNAL).unwrap();
        }
        assert!(s.next_taddr(&NET, 0, EXTERNAL).is_err());

        // Allowed explicitly: handed out, and reported as not restorable.
        s.allow_beyond_restore = true;
        assert_eq!(s.next_taddr(&NET, 0, EXTERNAL).unwrap().index, 4 + gap);
        assert!(!s.restorable(0));
    }

    #[test]
    fn the_sdk_sees_receivers_balances_and_selects_largest_first() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, usk) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let mut reported = vec![
            utxo(&s, EXTERNAL, 0, 1, 20_000, 900),
            utxo(&s, EXTERNAL, 1, 2, 300_000, 900),
            utxo(&s, EXTERNAL, 2, 3, 100_000, 995), // 6 confirmations at target 1,001
            utxo(&s, INTERNAL, 0, 4, 4_000, 900),   // dust
        ];
        reported.push(utxo(&s, EXTERNAL, 3, 5, 80_000, 950));
        let mut cb = no_coinbase(&reported);
        cb.insert(([5; 32], 0), true); // immature coinbase
        s.replace_utxos(&reported, &cb).unwrap();
        let mut s = s;
        let mut db = LeanDb::new(&mut s, NET);
        let id = LeanAccountId(0);
        let target = zcash_client_backend::data_api::wallet::TargetHeight::from(BlockHeight::from_u32(1_001));
        let policy = crate::wallet::default_policy();

        let limits = crate::wallet::gap_limits();
        assert_eq!(db.get_transparent_receivers(id, false, false).unwrap().len() as u32, limits.external());
        assert_eq!(
            db.get_transparent_receivers(id, true, false).unwrap().len() as u32,
            limits.external() + limits.internal()
        );

        let bal = db.get_transparent_balances(id, target, policy).unwrap();
        let spendable: u64 = bal.values().map(|(_, b)| u64::from(b.spendable_value())).sum();
        let total: u64 = bal.values().map(|(_, b)| u64::from(b.total())).sum();
        assert_eq!(spendable, 320_000);
        assert_eq!(total, 504_000);

        let pick = |db: &LeanDb, want: u64, allow: Option<&[TransparentAddress]>| -> Vec<u64> {
            db.select_spendable_transparent_outputs(
                id,
                target,
                policy,
                CoinbaseFilter::AllTransparentOutputs,
                allow,
                TargetValue::AtLeast(zcash_protocol::value::Zatoshis::from_u64(want).unwrap()),
                10,
                &zcash_client_backend::fees::StandardFeeRule::Zip317,
                zcash_client_backend::data_api::wallet::input_selection::LockFilter::Unfiltered,
            )
            .unwrap()
            .iter()
            .map(|o| u64::from(o.txout().value()))
            .collect()
        };
        assert_eq!(pick(&db, 100_000, None), vec![300_000]);
        assert_eq!(pick(&db, 296_000, None), vec![300_000, 20_000], "net of the marginal fee");
        let first = db.store.taddrs[0].address;
        assert_eq!(pick(&db, 100_000, Some(&[first])), vec![20_000]);
        let op = zcash_transparent::bundle::OutPoint::new([2; 32], 0);
        assert!(db.get_unspent_transparent_output(&op, target).unwrap().is_some());

        // Change addresses come from the internal chain and are marked exposed.
        let change = db.reserve_next_n_internal_addresses(id, 2).unwrap();
        let int1 = usk
            .transparent()
            .to_account_pubkey()
            .derive_internal_ivk()
            .unwrap()
            .derive_address(NonHardenedChildIndex::from_index(1).unwrap())
            .unwrap();
        assert_eq!(change[0].0, int1, "index 0 already received funds");
        // A new deposit address is a Unified Address whose transparent receiver is the next external one.
        let (ua, j) = db
            .get_next_available_address(
                id,
                UnifiedAddressRequest::unsafe_custom(
                    zcash_keys::keys::ReceiverRequirement::Require,
                    zcash_keys::keys::ReceiverRequirement::Omit,
                    zcash_keys::keys::ReceiverRequirement::Require,
                ),
            )
            .unwrap()
            .unwrap();
        assert_eq!(u32::try_from(j).unwrap(), 4);
        assert_eq!(
            ua.transparent(),
            Some(&db.store.taddrs.iter().find(|a| a.scope == EXTERNAL && a.index == 4).unwrap().address)
        );
    }

    /// Regression (testnet NU8, 2026-12-11): a build that could not read the
    /// node's new blocks stopped every pass at the first one, before the
    /// UTXO refresh and the history, so a restored watch-only wallet showed
    /// no transparent funds and an empty `listtransactions` while its notes
    /// up to the stall were known. The UTXO refresh and the history now run
    /// when a fetch fails, and the pass still reports the error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_scan_stalled_on_an_unreadable_block_still_refreshes_utxos_and_history() {
        use axum::{Json, Router, routing::post};
        use serde_json::Value;
        use std::sync::{Arc, Mutex as SMutex};
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        // Scanned to 1000; the node is at 1001, a block this build cannot read.
        s.blocks.push_back((1_000, vec![1; 32], [0, 0, 0]));
        let a0 = s.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().encoded.clone();
        let mut txid = [5u8; 32];
        txid.reverse();
        let utxo = json!({"address": a0, "txid": hex::encode(txid), "outputIndex": 0, "script": "",
                          "satoshis": 250_000, "height": 990});
        let methods: Arc<SMutex<Vec<String>>> = Arc::default();
        let answer = move |v: &Value| -> Value {
            let result = match (v["method"].as_str().unwrap_or(""), v["params"][1].as_u64()) {
                ("z_getsubtreesbyindex", _) => json!({"subtrees": []}),
                ("getblock", Some(0)) => json!("0400"), // not a block this build can parse
                ("getblock", _) => json!({"hash": "00", "trees": {}}),
                ("getaddressutxos", _) => json!([utxo.clone()]),
                ("getrawtransaction", _) => json!({"vin": [{"txid": "00", "vout": 0}]}),
                ("getaddresstxids", _) => json!([]),
                ("getrawmempool", _) => json!([]),
                ("getblockchaininfo", _) => json!({"blocks": 1001}),
                _ => Value::Null,
            };
            json!({"jsonrpc": "2.0", "id": v["id"], "result": result})
        };
        let app = {
            let methods = methods.clone();
            Router::new().route(
                "/",
                post(move |Json(v): Json<Value>| {
                    let reqs = match &v {
                        Value::Array(a) => a.clone(),
                        one => vec![one.clone()],
                    };
                    methods.lock().unwrap().extend(reqs.iter().map(|r| r["method"].as_str().unwrap_or("").to_string()));
                    let out: Vec<Value> = reqs.iter().map(&answer).collect();
                    async move { Json(if v.is_array() { Value::Array(out) } else { out[0].clone() }) }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = NodeClient::new(&format!("http://{addr}/"), None, NET).unwrap();
        let shared: crate::lean::SharedStore = Arc::new(tokio::sync::Mutex::new(s));

        let e = format!("{:#}", crate::lean::scan_shared(&client, NET, 1_001, 1_001, &shared).await.unwrap_err());
        assert!(e.contains("fetching 1001..1002"), "the pass reports the stall: {e}");
        let g = shared.lock().await;
        assert_eq!(g.scanned_height(), Some(1_000));
        assert_eq!(
            g.utxos.iter().map(|u| (u.txid, u.value_zat)).collect::<Vec<_>>(),
            vec![([5; 32], 250_000)],
            "transparent funds refreshed"
        );
        let called = methods.lock().unwrap().clone();
        assert!(called.iter().any(|m| m == "getaddresstxids"), "history ran: {called:?}");
        drop(g);

        // A node behind the wallet (nothing to scan): the recorded tip stays
        // the node's, and its coin listing counts as made there, not at the
        // wallet's scanned height.
        {
            let mut g = shared.lock().await;
            g.set_chain_tip(990).unwrap();
            g.utxos_checked_at = Some(980);
        }
        crate::lean::scan_shared(&client, NET, 1_001, 1_000, &shared).await.unwrap();
        let g = shared.lock().await;
        assert_eq!((g.chain_tip, g.scanned_height()), (Some(990), Some(1_000)));
        assert_eq!(g.utxos_checked_at, Some(990));
        let saved: u32 = g.conn.query_row("SELECT value FROM meta WHERE key = 'chain_tip'", [], |r| r.get(0)).unwrap();
        assert_eq!(saved, 990, "on disk too");
    }

    /// Regression (0.6.2 review): the node answering the coin listing is
    /// behind the tip the pass started with (a failover to a lagging node, a
    /// shorter chain). The listing is good to the answering node's height
    /// only, so a send expiring in between keeps its coins held.
    #[tokio::test]
    async fn a_coin_listing_is_good_to_the_answering_nodes_height() {
        use axum::{Json, Router, routing::post};
        use serde_json::Value;
        use std::sync::Arc;
        // A node answering `chainInfo` (Zakura, Zebra, zcashd), one that ignores it, one that refuses it.
        for chain_info in ["answered", "ignored", "refused"] {
            let dir = tempfile::tempdir().unwrap();
            let (mut s, _) = store(&dir);
            s.ensure_gap(&NET).unwrap();
            let r0 = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
            s.replace_utxos(&r0, &no_coinbase(&r0)).unwrap();
            s.mark_utxos_pending([9; 32], 1_015, &[([1; 32], 0)]).unwrap();
            s.insert_pq_key(crate::lean_pq::PqKey {
                account: 0,
                index: 0,
                public_key: vec![0; 40],
                commitment: [0; 32],
                address: "tutest-key-0".into(),
                exposed_at: Some(1),
                used: true,
            })
            .unwrap();
            s.blocks.push_back((1_020, vec![1; 32], [0; 3]));
            s.set_chain_tip(1_020).unwrap();
            let coin = json!({"address": r0[0].address, "txid": hex::encode([1u8; 32]), "outputIndex": 0, "script": "",
                              "satoshis": 100_000, "height": 900});
            let app = Router::new().route(
                "/",
                post(move |Json(v): Json<Value>| {
                    let pq = v["params"][0]["addresses"][0] == "tutest-key-0";
                    let coins = if pq { json!([]) } else { json!([coin]) };
                    let asked = v["params"][0]["chainInfo"] == true;
                    let mut error = Value::Null;
                    let result = match v["method"].as_str() {
                        Some("getaddressutxos") if asked && chain_info == "answered" => {
                            json!({"utxos": coins, "hash": "00", "height": 1_008})
                        }
                        Some("getaddressutxos") if asked && chain_info == "refused" => {
                            error = json!({"code": -32602, "message": "unknown field `chainInfo`"});
                            Value::Null
                        }
                        Some("getaddressutxos") => coins,
                        Some("getblockchaininfo") => json!({"blocks": 1_008}),
                        _ => json!({"vin": [{"txid": "00", "vout": 0}]}),
                    };
                    async move { Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": result, "error": error})) }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = NodeClient::new(&format!("http://{addr}/"), None, NET).unwrap();
            let shared: crate::lean::SharedStore = Arc::new(tokio::sync::Mutex::new(s));
            refresh_shared(&client, NET, &shared).await.unwrap();
            crate::lean_pq::refresh_shared(&client, &shared).await.unwrap();
            let g = shared.lock().await;
            assert_eq!(g.utxos.len(), 1);
            assert!(g.utxo_held(g.utxos[0].pending, 1_021), "the send may be mined in 1,009 to 1,015");
            assert_eq!((g.utxos_checked_at, g.pq_checked_at), (Some(1_008), Some(1_008)), "chainInfo {chain_info}");
        }
    }

    /// Regression (0.6.3 review): a coin listing that could not be saved
    /// changes nothing in memory, so the next one still finds the holds.
    #[test]
    fn a_listing_that_fails_to_save_keeps_the_holds() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u0 = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        s.replace_utxos_at(&u0, &no_coinbase(&u0), 1_000).unwrap();
        s.mark_utxos_pending([9; 32], 1_040, &[([1; 32], 0)]).unwrap();
        let generation = s.utxo_gen;
        s.conn
            .execute_batch(
                "CREATE TRIGGER full BEFORE UPDATE ON meta WHEN NEW.key = 'utxos_checked_at'
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END",
            )
            .unwrap();
        s.replace_utxos_at(&[], &HashMap::new(), 1_005).unwrap_err();
        assert_eq!((s.utxos.len(), s.utxos_checked_at, s.utxo_gen), (1, Some(1_000), generation));
        s.conn.execute_batch("DROP TRIGGER full").unwrap();
        s.replace_utxos_at(&u0, &no_coinbase(&u0), 1_006).unwrap();
        assert_eq!(s.utxos[0].pending, Some(([9; 32], 1_040)), "still held");
        let on_disk = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert_eq!(on_disk.utxos[0].pending, Some(([9; 32], 1_040)), "on disk too");
    }

    /// A `refresh_shared` answer older than a refresh that ran meanwhile
    /// (adding an account refreshes under the lock) must not drop the newer
    /// UTXOs, nor the hold a send put on one of them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stale_shared_refresh_keeps_fresher_utxos_and_holds() {
        use axum::{Json, Router, routing::post};
        use serde_json::Value;
        use std::sync::{Arc, Mutex as SMutex};
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let a0 = s.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().encoded.clone();
        let a1 = s.taddrs.iter().find(|a| a.scope == 0 && a.index == 1).unwrap().encoded.clone();
        let mk = |addr: &str, n: u8| {
            let mut d = [n; 32];
            d.reverse();
            json!({"address": addr, "txid": hex::encode(d), "outputIndex": 0, "script": "", "satoshis": 100_000, "height": 900})
        };
        // Node: U0 only at first (already known to the store, and address 1
        // already used so no gap extension loop).
        let state: Arc<SMutex<Vec<Value>>> = Arc::new(SMutex::new(vec![mk(&a0, 1)]));
        let gate = Arc::new(tokio::sync::Notify::new());
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let app = {
            let (state, gate, armed) = (state.clone(), gate.clone(), armed.clone());
            Router::new().route(
                "/",
                post(move |Json(v): Json<Value>| {
                    let (state, gate, armed) = (state.clone(), gate.clone(), armed.clone());
                    async move {
                        let result = match v["method"].as_str() {
                            Some("getaddressutxos") => {
                                let snap = state.lock().unwrap().clone();
                                if armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                                    gate.notified().await;
                                }
                                Value::Array(snap)
                            }
                            Some("getblockchaininfo") => json!({"blocks": 1_000}),
                            _ => json!({"vin": [{"txid": "00", "vout": 0}]}),
                        };
                        Json(json!({"jsonrpc":"2.0","id":v["id"],"result":result}))
                    }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = NodeClient::new(&format!("http://{addr}/"), None, NET).unwrap();
        // The store already knows U0 and that address 1 is used.
        let r0 = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        s.replace_utxos(&r0, &no_coinbase(&r0)).unwrap();
        let used = s.taddrs.iter().position(|a| a.encoded == a1).unwrap();
        s.taddrs[used].used = true;
        s.ensure_gap(&NET).unwrap();
        let shared: crate::lean::SharedStore = Arc::new(tokio::sync::Mutex::new(s));

        // The sync loop's refresh asks the node (snapshot {U0}) and waits.
        let t = {
            let (client, shared) = (client.clone(), shared.clone());
            tokio::spawn(async move { refresh_shared(&client, NET, &shared).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        // Meanwhile U1 arrives; add_account_shared refreshes under the lock,
        // and a send spends U1 (hold recorded).
        state.lock().unwrap().push(mk(&a1, 2));
        {
            let mut g = shared.lock().await;
            refresh(&client, NET, &mut g).await.unwrap();
            assert!(g.utxos.iter().any(|u| u.txid == [2; 32]), "fresher refresh sees U1");
            g.mark_utxos_pending([9; 32], 2_000, &[([2; 32], 0)]).unwrap();
        }
        gate.notify_one();
        t.await.unwrap().unwrap();
        let g = shared.lock().await;
        let u1 = g.utxos.iter().find(|u| u.txid == [2; 32]).map(|u| u.pending);
        drop(g);
        // Next pass re-adds U1: is the send's hold still there?
        refresh(&client, NET, &mut *shared.lock().await).await.unwrap();
        let g = shared.lock().await;
        let u1b = g.utxos.iter().find(|u| u.txid == [2; 32]).map(|u| u.pending);
        assert!(u1.is_some(), "U1 dropped by the stale snapshot");
        assert_eq!(u1b, Some(Some(([9; 32], 2_000))), "hold on U1 lost");
    }

    /// A hold lives in one place (on the UTXO, or waiting for the output in
    /// `held_outpoints`) and ends with its spender: a released, dropped or
    /// mined spender leaves no row behind, so an output a reorg brings back
    /// is free, and stays free over later refreshes.
    #[test]
    fn holds_end_with_their_spender() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u0 = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        let none: Vec<Utxo> = vec![];
        let rows = |s: &Store| s.held_outpoints(None).unwrap().len();
        let pending = |s: &Store| s.utxos.iter().find(|u| u.txid == [1; 32]).map(|u| u.pending);
        let foreign = [5u8; 32];

        // A foreign mempool spend (no expiry) of U0; then U0 leaves the node's set.
        s.replace_utxos(&u0, &no_coinbase(&u0)).unwrap();
        s.mark_utxos_pending(foreign, 0, &[([1; 32], 0)]).unwrap();
        s.replace_utxos(&none, &HashMap::new()).unwrap();
        assert_eq!(rows(&s), 1, "the hold waits for the output");
        // The spender leaves the mempool unmined: the hold is dropped.
        s.drop_gone(&HashSet::new(), &HashSet::new()).unwrap();
        assert_eq!(rows(&s), 0);
        s.replace_utxos(&u0, &no_coinbase(&u0)).unwrap();
        assert_eq!(pending(&s), Some(None));

        // Spent again; the spender is mined, then a reorg takes it out and
        // brings U0 back: free, and free after the next refresh too.
        s.mark_utxos_pending(foreign, 0, &[([1; 32], 0)]).unwrap();
        s.replace_utxos(&none, &HashMap::new()).unwrap();
        s.conn
            .execute(
                "INSERT INTO txs(txid, height, coinbase, expiry, raw) VALUES (?1, 950, 0, 0, x'00')",
                [&foreign[..]],
            )
            .unwrap();
        assert_eq!(rows(&s), 0, "a mined spender's hold is gone");
        s.rewind_history(940).unwrap();
        for _ in 0..2 {
            s.replace_utxos(&u0, &no_coinbase(&u0)).unwrap();
            assert_eq!(pending(&s), Some(None));
        }

        // A hold recorded before its output was reported moves onto the UTXO
        // when it shows up; releasing it then is final.
        let u1 = vec![utxo(&s, 0, 1, 2, 50_000, 960)];
        s.mark_utxos_pending([6; 32], 2_000, &[([2; 32], 0)]).unwrap();
        assert_eq!(rows(&s), 1);
        s.replace_utxos(&u1, &no_coinbase(&u1)).unwrap();
        let p1 = |s: &Store| s.utxos.iter().find(|u| u.txid == [2; 32]).map(|u| u.pending);
        assert_eq!(p1(&s), Some(Some(([6; 32], 2_000))));
        assert_eq!(rows(&s), 0);
        s.release_utxos(&[([2; 32], 0)]).unwrap();
        s.replace_utxos(&u1, &no_coinbase(&u1)).unwrap();
        assert_eq!(p1(&s), Some(None));
    }

    /// A transaction (v4, transparent only) spending `coins`.
    fn spender(coins: &[(Bytes32, u32)], expiry: u32) -> zcash_primitives::transaction::Transaction {
        let mut b = vec![];
        b.extend(0x8000_0004u32.to_le_bytes());
        b.extend(0x892f_2085u32.to_le_bytes());
        b.push(u8::try_from(coins.len()).unwrap());
        for (t, i) in coins {
            b.extend(t);
            b.extend(i.to_le_bytes());
            b.push(0);
            b.extend([0xff; 4]);
        }
        b.push(1);
        b.extend(1_000u64.to_le_bytes());
        b.push(0);
        b.extend(0u32.to_le_bytes());
        b.extend(expiry.to_le_bytes());
        b.extend([0; 8 + 3]);
        zcash_primitives::transaction::Transaction::read(&b[..], zcash_protocol::consensus::BranchId::Canopy).unwrap()
    }

    fn record_send(s: &Store, txid: Bytes32, expiry: u32) {
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix)
                 VALUES (?1, x'00', 1, ?2, 0, 0, 0)",
                rusqlite::params![&txid[..], expiry],
            )
            .unwrap();
    }

    fn row_count(s: &Store) -> i64 {
        s.conn.query_row("SELECT count(*) FROM held_outpoints", [], |r| r.get(0)).unwrap()
    }

    /// Regression (0.6.3 review): every transparent input of every mempool
    /// transaction was written to disk, each with its own sync, under the
    /// store lock. What does not involve the wallet writes nothing; a coin of
    /// ours the node lists only later is still held by the transaction seen
    /// spending it, until that leaves the mempool.
    #[test]
    fn mempool_transactions_of_others_write_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let coins: Vec<(Bytes32, u32)> = (0..100).map(|i| ([0x44; 32], i)).chain([([1; 32], 0)]).collect();
        let tx = spender(&coins, 1_040);
        let before: i64 = s.conn.query_row("SELECT total_changes()", [], |r| r.get(0)).unwrap();
        assert_eq!(s.see_mempool(&[&tx]).unwrap(), 0);
        let after: i64 = s.conn.query_row("SELECT total_changes()", [], |r| r.get(0)).unwrap();
        assert_eq!(after - before, 0, "rows written");
        // One of them turns out to be ours.
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 1_000)];
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        assert_eq!(s.utxos[0].pending, Some((*tx.txid().as_ref(), 1_040)), "held once listed");
        let empty = HashSet::new();
        s.drop_gone(&empty, &empty).unwrap();
        assert_eq!(s.utxos[0].pending, None, "gone from the mempool");
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        assert_eq!(s.utxos[0].pending, None, "and forgotten");
    }

    /// An unmined output of ours another copy of the wallet spends is held on
    /// disk (`HOP_SPENDER` reads it there), although no listing has it.
    #[test]
    fn an_unmined_output_of_ours_spent_by_another_copy_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.conn
            .execute_batch(
                "INSERT INTO txs(txid, height, coinbase, expiry, raw) VALUES (zeroblob(32), NULL, 0, 1040, x'00');
                 INSERT INTO tx_outputs(txid, pool, idx, account, kind, value_zat) VALUES (zeroblob(32), 0, 3, 0, 0, 50000);",
            )
            .unwrap();
        s.see_mempool(&[&spender(&[([0; 32], 3), ([0x44; 32], 0)], 1_040)]).unwrap();
        assert_eq!(row_count(&s), 1);
    }

    /// Regression (0.6.3 review): the hold of a live send on a coin the node
    /// does not list right now went to a conflicting transaction, and was
    /// released with it.
    #[test]
    fn a_conflicting_transaction_does_not_take_the_hold_of_an_unlisted_coin() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let send = [9u8; 32];
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        record_send(&s, send, 1_040);
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        s.mark_utxos_pending(send, 1_040, &[([1; 32], 0)]).unwrap();
        s.replace_utxos_at(&[], &HashMap::new(), 1_001).unwrap();
        s.see_mempool(&[&spender(&[([1; 32], 0)], 1_040)]).unwrap();
        let empty = HashSet::new();
        s.drop_gone(&empty, &empty).unwrap();
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_001).unwrap();
        assert_eq!(s.utxos[0].pending, Some((send, 1_040)));
    }

    /// Regression (0.6.3 review): the coin hold of a PCZT ended at the
    /// scanned height although the node's coin listing was older.
    #[test]
    fn a_pczt_keeps_its_coins_until_the_listing_covers_its_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let pczt = [9u8; 32];
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        s.set_chain_tip(1_050).unwrap();
        s.blocks.push_back((1_050, vec![1; 32], [0; 3]));
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_049).unwrap();
        s.mark_utxos_pending(pczt, 1_050, &[([1; 32], 0)]).unwrap();
        s.conn.execute("INSERT INTO pczt_holds(txid, expiry_height) VALUES (?1, 1050)", [&pczt[..]]).unwrap();
        let empty = HashSet::new();
        s.see_mempool(&[&spender(&[([1; 32], 0)], 1_060)]).unwrap();
        s.drop_gone(&empty, &empty).unwrap();
        assert_eq!(s.utxos[0].pending, Some((pczt, 1_050)), "not taken over, not released");
        // The same while the coin is not listed.
        s.replace_utxos_at(&[], &HashMap::new(), 1_049).unwrap();
        s.drop_gone(&empty, &empty).unwrap();
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_049).unwrap();
        assert_eq!(s.utxos[0].pending, Some((pczt, 1_050)));
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_050).unwrap();
        s.drop_gone(&empty, &empty).unwrap();
        assert!(!s.utxo_held(s.utxos[0].pending, s.verified_tip() + 1), "listed at its expiry: free");
        // Forgotten once no reorg can revive it.
        let end = 1_050 + crate::lean::REORG_DEPTH;
        s.set_chain_tip(end).unwrap();
        s.blocks.push_back((end, vec![2; 32], [0; 3]));
        s.drop_gone(&empty, &empty).unwrap();
        assert_eq!(s.utxos[0].pending, None);
        let rows: i64 = s.conn.query_row("SELECT count(*) FROM pczt_holds", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 0);
    }

    /// Regression (0.6.3 review): holds of coins not listed were pruned at
    /// the tip the pass started with, not at the height the listing is good
    /// to: a failover to a node far behind freed a coin of a live send.
    #[test]
    fn unlisted_holds_are_pruned_at_the_listings_height() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let send = [9u8; 32];
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        record_send(&s, send, 1_050);
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        s.mark_utxos_pending(send, 1_050, &[([1; 32], 0)]).unwrap();
        s.set_chain_tip(1_200).unwrap();
        s.blocks.push_back((1_200, vec![1; 32], [0; 3]));
        s.replace_utxos_at(&[], &HashMap::new(), 1_048).unwrap();
        s.utxos_checked_at = Some(1_030); // what a rewind leaves
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_040).unwrap();
        assert!(s.utxo_held(s.utxos[0].pending, 1_201));
        s.replace_utxos_at(&[], &HashMap::new(), 1_200).unwrap();
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_200).unwrap();
        assert_eq!(s.utxos[0].pending, None, "past the reorg window: forgotten");
    }

    /// Regression (0.6.3 review): a release or a new hold that could not be
    /// saved was in memory anyway.
    #[test]
    fn holds_change_in_memory_only_once_saved() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900), utxo(&s, 0, 1, 2, 100_000, 900)];
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        s.mark_utxos_pending([9; 32], 1_040, &[([1; 32], 0)]).unwrap();
        s.conn
            .execute_batch("CREATE TRIGGER full BEFORE UPDATE ON utxos BEGIN SELECT RAISE(ABORT, 'disk full'); END")
            .unwrap();
        let holds = |s: &Store| s.utxos.iter().map(|u| u.pending).collect::<Vec<_>>();
        let before = holds(&s);
        let empty = HashSet::new();
        s.drop_gone(&empty, &empty).unwrap_err();
        assert_eq!(holds(&s), before);
        s.see_mempool(&[&spender(&[([2; 32], 0)], 1_040)]).unwrap_err();
        assert_eq!(holds(&s), before);
        s.mark_utxos_pending([8; 32], 1_040, &[([2; 32], 0)]).unwrap_err();
        assert_eq!(holds(&s), before);
        s.conn.execute_batch("DROP TRIGGER full").unwrap();
        s.drop_gone(&empty, &empty).unwrap();
        assert_eq!(holds(&s), [None, None]);
    }

    /// Regression (0.6.3 review): what the node says about a transaction
    /// missing from its mempool list. Still in the mempool, or no answer:
    /// what it spends stays held, listed or not. Only in a block of an
    /// abandoned chain: released (it stayed held for good without an expiry).
    #[tokio::test]
    async fn a_hold_ends_only_when_the_node_no_longer_has_the_transaction() {
        use axum::{Json, Router, routing::post};
        use serde_json::Value;
        for (case, listed, kept) in [
            ("mempool", true, true),
            ("side chain", true, false),
            ("zcashd side chain", true, false),
            ("zcashd side chain", false, false),
            ("best chain", true, true),
            ("error", false, true),
            ("mempool", false, true),
            ("absent", false, false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (mut s, _) = store(&dir);
            s.ensure_gap(&NET).unwrap();
            let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
            s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
            s.mark_utxos_pending([9; 32], 0, &[([1; 32], 0)]).unwrap();
            if !listed {
                s.replace_utxos_at(&[], &HashMap::new(), 1_000).unwrap();
            }
            let app = Router::new().route(
                "/",
                post(move |Json(v): Json<Value>| {
                    let best = "11".repeat(32);
                    let (result, error) = match (v["method"].as_str(), case) {
                        (Some("getrawmempool"), _) => (json!([]), Value::Null),
                        (Some("getblockhash"), _) => (json!(best), Value::Null),
                        (_, "mempool") => (json!({"hex": "00", "confirmations": 0}), Value::Null),
                        (_, "side chain") => (json!({"height": 990, "blockhash": "22".repeat(32)}), Value::Null),
                        (Some("getblockheader"), _) => (json!({"confirmations": -1}), Value::Null),
                        (_, "zcashd side chain") => {
                            (json!({"height": -1, "blockhash": "22".repeat(32), "confirmations": 0}), Value::Null)
                        }
                        (_, "best chain") => (json!({"height": 990, "blockhash": best}), Value::Null),
                        (_, "absent") => (
                            Value::Null,
                            json!({"code": -5, "message": "Transaction not found in mempool or best chain"}),
                        ),
                        _ => (Value::Null, json!({"code": -32603, "message": "busy"})),
                    };
                    async move { Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": result, "error": error})) }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = NodeClient::new(&format!("http://{addr}/"), None, NET).unwrap();
            let shared: crate::lean::SharedStore = std::sync::Arc::new(tokio::sync::Mutex::new(s));
            crate::lean_m::refresh_mempool(&client, NET, &shared).await.unwrap();
            let mut g = shared.lock().await;
            g.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
            assert_eq!(g.utxos[0].pending.is_some(), kept, "{case}, listed {listed}");
        }
    }

    fn writes(s: &Store) -> i64 {
        s.conn.query_row("SELECT total_changes()", [], |r| r.get(0)).unwrap()
    }

    /// A transaction seen before its parent, an output of which pays us: held
    /// on disk once the parent is known, though the child is not read again.
    #[test]
    fn a_child_seen_before_its_parent_holds_the_parents_output() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.see_mempool(&[&spender(&[([0; 32], 3)], 1_040)]).unwrap();
        assert_eq!(row_count(&s), 0);
        s.conn
            .execute_batch(
                "INSERT INTO txs(txid, height, coinbase, expiry, raw) VALUES (zeroblob(32), NULL, 0, 1040, x'00');
                 INSERT INTO tx_outputs(txid, pool, idx, account, kind, value_zat) VALUES (zeroblob(32), 0, 3, 0, 0, 50000);",
            )
            .unwrap();
        s.hold_mempool_spends().unwrap();
        assert_eq!(row_count(&s), 1);
        let before = writes(&s);
        s.hold_mempool_spends().unwrap();
        assert_eq!(writes(&s), before, "nothing changed, nothing written");
    }

    /// Another copy's transaction spends a coin a live send of ours holds. The
    /// send keeps it; once the send has expired, or is released, the coin goes
    /// to the other transaction (still in the mempool), never free.
    #[test]
    fn a_competing_spend_holds_the_coin_once_ours_ends() {
        for (listed, released) in [(true, false), (false, false), (true, true)] {
            let dir = tempfile::tempdir().unwrap();
            let (mut s, _) = store(&dir);
            s.ensure_gap(&NET).unwrap();
            let send = [9u8; 32];
            let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
            record_send(&s, send, 1_050);
            s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
            s.mark_utxos_pending(send, 1_050, &[([1; 32], 0)]).unwrap();
            if !listed {
                s.replace_utxos_at(&[], &HashMap::new(), 1_001).unwrap();
            }
            let tx = spender(&[([1; 32], 0)], 1_100);
            let other = Some((*tx.txid().as_ref(), 1_100));
            s.see_mempool(&[&tx]).unwrap();
            if released {
                assert_eq!(s.utxos[0].pending, Some((send, 1_050)));
                crate::pczt_wallet::release(&mut s, send).unwrap();
                assert_eq!(s.utxos[0].pending, other);
                continue;
            }
            s.replace_utxos_at(&u, &no_coinbase(&u), 1_002).unwrap();
            assert_eq!(s.utxos[0].pending, Some((send, 1_050)));
            s.set_chain_tip(1_060).unwrap();
            s.blocks.push_back((1_060, vec![1; 32], [0; 3]));
            s.replace_utxos_at(&u, &no_coinbase(&u), 1_060).unwrap();
            assert_eq!(s.utxos[0].pending, other, "listed {listed}");
        }
    }

    /// An unsigned PCZT signed and sent elsewhere, then abandoned here: its
    /// coin stays held while that transaction is in the mempool.
    #[test]
    fn abandoning_a_pczt_in_the_mempool_frees_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        let tx = spender(&[([1; 32], 0)], 1_050);
        let id: Bytes32 = *tx.txid().as_ref();
        s.mark_utxos_pending(id, 1_050, &[([1; 32], 0)]).unwrap();
        s.conn.execute("INSERT INTO pczt_holds(txid, expiry_height) VALUES (?1, 1050)", [&id[..]]).unwrap();
        s.see_mempool(&[&tx]).unwrap();
        assert_eq!(crate::pczt_wallet::release(&mut s, id).unwrap(), 0);
        assert_eq!(s.utxos[0].pending, Some((id, 1_050)));
        let empty = HashSet::new();
        s.drop_gone(&HashSet::from([id]), &empty).unwrap();
        assert_eq!(s.utxos[0].pending, Some((id, 1_050)));
        s.drop_gone(&empty, &empty).unwrap();
        assert_eq!(s.utxos[0].pending, None, "gone from the mempool");
    }

    /// A transaction the node's mempool list leaves out but the node still has
    /// (`mined`: what must be kept) goes on spending what it spends.
    #[test]
    fn a_competing_spend_the_list_leaves_out_is_not_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let send = [9u8; 32];
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        record_send(&s, send, 1_050);
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        s.mark_utxos_pending(send, 1_050, &[([1; 32], 0)]).unwrap();
        let tx = spender(&[([1; 32], 0)], 1_100);
        let id: Bytes32 = *tx.txid().as_ref();
        s.see_mempool(&[&tx]).unwrap();
        s.drop_gone(&HashSet::new(), &HashSet::from([id])).unwrap();
        crate::pczt_wallet::release(&mut s, send).unwrap();
        assert_eq!(s.utxos[0].pending, Some((id, 1_100)));
    }

    /// A send of ours expired and its coin went to another transaction; a
    /// rewind makes the send mineable again: the coin is the send's again, and
    /// stays so when the other transaction leaves the mempool.
    #[test]
    fn a_send_mineable_again_after_a_rewind_holds_its_coins_again() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        let ours = spender(&[([1; 32], 0)], 1_050);
        let id: Bytes32 = *ours.txid().as_ref();
        let mut raw = vec![];
        ours.write(&mut raw).unwrap();
        record_send(&s, id, 1_050);
        s.conn.execute("UPDATE sent_txs SET raw = ?1", [&raw]).unwrap();
        s.hold_spent_by(&ours).unwrap();
        let other = spender(&[([1; 32], 0)], 1_100);
        s.see_mempool(&[&other]).unwrap();
        for h in [1_049, 1_050] {
            s.blocks.push_back((h, vec![1; 32], [0; 3]));
        }
        s.set_chain_tip(1_050).unwrap();
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_050).unwrap();
        s.rehold_sends(&NET).unwrap();
        assert_eq!(s.utxos[0].pending, Some((*other.txid().as_ref(), 1_100)), "expired: not ours again");
        s.rewind(1_049).unwrap();
        s.rehold_sends(&NET).unwrap();
        assert_eq!(s.utxos[0].pending, Some((id, 1_050)));
        let empty = HashSet::new();
        s.drop_gone(&empty, &empty).unwrap();
        assert_eq!(s.utxos[0].pending, Some((id, 1_050)));
    }

    /// A send made before 0.6.5, already expired when it was installed, or
    /// dropped as invalid: what it spends is recorded at the start, and on a
    /// lower tip, or revived, it takes over from an unsigned PCZT released.
    #[test]
    fn sends_of_an_older_build_get_their_coins_back_too() {
        for dropped in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (mut s, _) = store(&dir);
            s.ensure_gap(&NET).unwrap();
            let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
            s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
            let ours = spender(&[([1; 32], 0)], 1_050);
            let id: Bytes32 = *ours.txid().as_ref();
            let mut raw = vec![];
            ours.write(&mut raw).unwrap();
            record_send(&s, id, 1_050);
            s.conn.execute("UPDATE sent_txs SET raw = ?1, dropped = ?2", rusqlite::params![&raw, dropped]).unwrap();
            s.conn.execute("DELETE FROM tx_inputs", []).unwrap();
            let pczt = [9; 32];
            crate::lean_m::put_pczt(&s.conn, &pczt, 1_100, &[], &[([1; 32], 0)]).unwrap();
            for h in [1_051, 1_052] {
                s.blocks.push_back((h, vec![1; 32], [0; 3]));
            }
            s.set_chain_tip(1_052).unwrap();
            s.replace_utxos_at(&u, &no_coinbase(&u), 1_052).unwrap();
            assert_eq!(s.utxos[0].pending, Some((pczt, 1_100)));
            crate::wstore::prepare_store(&mut s, &NET).unwrap();
            s.set_chain_tip(1_045).unwrap();
            if dropped {
                s.hold_own(&ours, true).unwrap();
            }
            assert_eq!(s.utxos[0].pending, Some((pczt, 1_100)), "not moved between two of ours");
            s.release_holds(pczt, false).unwrap();
            assert_eq!(s.utxos[0].pending, Some((id, 1_050)), "dropped: {dropped}");
        }
    }

    /// The sends of an older build are recorded a page at a time: every one of
    /// them, past one that does not parse, and only once.
    #[test]
    fn many_sends_of_an_older_build_are_all_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _) = store(&dir);
        let n = 2 * crate::lean_m::RECORD_PAGE as u32 + 1;
        let t = s.conn.unchecked_transaction().unwrap();
        for i in 0..n {
            let ours = spender(&[([1; 32], i)], 1_050);
            let id: Bytes32 = *ours.txid().as_ref();
            let mut raw = vec![];
            ours.write(&mut raw).unwrap();
            record_send(&s, id, 1_050);
            s.conn.execute("UPDATE sent_txs SET raw = ?1 WHERE txid = ?2", rusqlite::params![&raw, &id[..]]).unwrap();
        }
        record_send(&s, [0; 32], 1_050);
        s.conn.execute("UPDATE sent_txs SET raw = x'00' WHERE txid = zeroblob(32)", []).unwrap();
        s.conn.execute("DELETE FROM tx_inputs", []).unwrap();
        t.commit().unwrap();
        let recorded = || {
            s.conn.query_row("SELECT count(*), count(DISTINCT idx) FROM tx_inputs", [], |r| Ok((r.get(0)?, r.get(1)?)))
        };
        for _ in 0..2 {
            s.record_inputs(&NET).unwrap();
            assert_eq!(recorded().unwrap(), (n, n));
        }
    }

    /// A mempool transaction itself expired takes over nothing: an expired
    /// send of ours keeps its record on the coin, for a reorg.
    #[test]
    fn an_expired_mempool_transaction_takes_no_hold() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let send = [9u8; 32];
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        record_send(&s, send, 1_050);
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        s.mark_utxos_pending(send, 1_050, &[([1; 32], 0)]).unwrap();
        s.see_mempool(&[&spender(&[([1; 32], 0)], 1_045)]).unwrap();
        s.blocks.push_back((1_050, vec![1; 32], [0; 3]));
        s.set_chain_tip(1_050).unwrap();
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_050).unwrap();
        s.hold_mempool_spends().unwrap();
        assert_eq!(s.utxos[0].pending, Some((send, 1_050)));
    }

    /// Before the coins are listed only what the mempool spends is learned:
    /// its transactions are classified by the full pass, once the coins and
    /// addresses are known. A node that does not answer fails nothing.
    #[tokio::test]
    async fn the_first_mempool_read_only_holds() {
        use axum::{Json, Router, routing::post};
        use serde_json::Value;
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        let tx = spender(&[([1; 32], 0)], 1_040);
        let mut raw = vec![];
        tx.write(&mut raw).unwrap();
        let (txid, raw) = (tx.txid().to_string(), hex::encode(raw));
        let up = std::sync::Arc::new(AtomicBool::new(false));
        let node = up.clone();
        let app = Router::new().route(
            "/",
            post(move |Json(v): Json<Value>| {
                let (result, error) = match v["method"].as_str() {
                    _ if !node.load(SeqCst) => (Value::Null, json!({"code": -32603, "message": "busy"})),
                    Some("getrawmempool") => (json!([txid]), Value::Null),
                    _ => (json!(raw), Value::Null),
                };
                async move { Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": result, "error": error})) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = NodeClient::new(&format!("http://{addr}/"), None, NET).unwrap();
        let shared: crate::lean::SharedStore = std::sync::Arc::new(tokio::sync::Mutex::new(s));
        let hold = Some((*tx.txid().as_ref(), 1_040));
        crate::lean_m::read_mempool_first(&client, NET, &shared).await;
        up.store(true, SeqCst);
        crate::lean_m::read_mempool_first(&client, NET, &shared).await;
        {
            let mut g = shared.lock().await;
            assert!(g.mempool_seen.is_empty() && !g.mempool_read, "the full pass still reads it");
            g.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
            assert_eq!(g.utxos[0].pending, hold, "held as soon as it is listed");
        }
        crate::lean_m::refresh_mempool(&client, NET, &shared).await.unwrap();
        let mut g = shared.lock().await;
        assert!(g.mempool_read && g.mempool_seen.contains(tx.txid().as_ref()));
        assert_eq!(g.utxos[0].pending, hold);
        g.blocks.push_back((1_000, vec![1; 32], [0; 3]));
        g.rewind(1_000).unwrap();
        assert!(!g.mempool_read && g.mempool_spends.is_empty() && g.mempool_retry.is_empty());
    }

    /// The hold of an expired send on a coin not listed gives way to a live
    /// spender, in a wallet without post-quantum keys too.
    #[test]
    fn an_expired_hold_of_an_unlisted_coin_gives_way() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        record_send(&s, [9; 32], 1_050);
        s.mark_utxos_pending([9; 32], 1_050, &[([1; 32], 0)]).unwrap();
        s.set_chain_tip(1_060).unwrap();
        s.blocks.push_back((1_060, vec![1; 32], [0; 3]));
        s.replace_utxos_at(&[], &HashMap::new(), 1_060).unwrap();
        let tx = spender(&[([1; 32], 0)], 1_100);
        s.see_mempool(&[&tx]).unwrap();
        assert_eq!(s.held_outpoints(None).unwrap()[&([1; 32], 0)], (*tx.txid().as_ref(), 1_100));
    }

    /// A node behind the one that listed the coins before may list one spent
    /// since: its listing is not used, until a reorg takes the wallet back.
    #[test]
    fn an_older_listing_brings_no_spent_coin_back() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        s.replace_utxos_at(&u, &no_coinbase(&u), 999).unwrap();
        s.replace_utxos_at(&[], &HashMap::new(), 1_000).unwrap();
        s.replace_utxos_at(&u, &no_coinbase(&u), 999).unwrap();
        assert!(s.utxos.is_empty());
        assert_eq!(s.utxos_checked_at, Some(1_000));
        s.utxos_checked_at = Some(995); // what a rewind to 995 leaves
        s.replace_utxos_at(&u, &no_coinbase(&u), 999).unwrap();
        assert_eq!(s.utxos.len(), 1);
    }

    /// A listing made above the scanned height counts for that height only: a
    /// reorg up there rewinds nothing, and the new chain's listing is used.
    #[test]
    fn a_listing_above_the_scanned_height_does_not_block_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        s.blocks.push_back((1_000, vec![1; 32], [0; 3]));
        s.set_chain_tip(1_002).unwrap();
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        s.replace_utxos_at(&[], &HashMap::new(), 1_002).unwrap();
        assert_eq!(s.utxos_checked_at, Some(1_000));
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_001).unwrap();
        assert_eq!(s.utxos.len(), 1);
    }

    /// So does the height of one that 0.6.3 saved above the scanned height.
    #[test]
    fn a_saved_listing_height_above_the_scanned_one_does_not_block_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        s.blocks.push_back((1_000, vec![1; 32], [0; 3]));
        s.set_chain_tip(1_002).unwrap();
        s.persist().unwrap();
        for key in ["utxos_checked_at", "pq_checked_at"] {
            s.record_checked_at(key, 1_002).unwrap();
        }
        drop(s);
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert_eq!((s.utxos_checked_at, s.pq_checked_at), (Some(1_000), Some(1_000)));
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_001).unwrap();
        assert_eq!(s.utxos.len(), 1);
    }

    /// A send of ours dropped while the mempool is being read is not marked
    /// as looked at: the next pass reads it and holds what it spends.
    #[tokio::test]
    async fn a_send_dropped_during_a_mempool_pass_is_read_on_the_next() {
        use axum::{Json, Router, routing::post};
        use serde_json::Value;
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        let ours = spender(&[([1; 32], 0)], 1_040);
        let id: Bytes32 = *ours.txid().as_ref();
        record_send(&s, id, 1_040);
        s.hold_spent_by(&ours).unwrap();
        let other = spender(&[([0x44; 32], 0)], 1_040);
        let raw = |tx: &zcash_primitives::transaction::Transaction| {
            let mut raw = vec![];
            tx.write(&mut raw).unwrap();
            (tx.txid().to_string(), hex::encode(raw))
        };
        let (ours, other) = (raw(&ours), raw(&other));
        let shared: crate::lean::SharedStore = std::sync::Arc::new(tokio::sync::Mutex::new(s));
        let node = shared.clone();
        let app = Router::new().route(
            "/",
            post(move |Json(v): Json<Value>| {
                let (node, ours, other) = (node.clone(), ours.clone(), other.clone());
                async move {
                    let result = if v["method"] == "getrawmempool" {
                        json!([ours.0, other.0])
                    } else if v["params"][0] == json!(ours.0) {
                        json!(ours.1)
                    } else {
                        // Found dead while the other is fetched.
                        node.lock().await.release_holds(id, true).unwrap();
                        json!(other.1)
                    };
                    Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": result, "error": null}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = NodeClient::new(&format!("http://{addr}/"), None, NET).unwrap();
        crate::lean_m::refresh_mempool(&client, NET, &shared).await.unwrap();
        assert_eq!(shared.lock().await.utxos[0].pending, None);
        crate::lean_m::refresh_mempool(&client, NET, &shared).await.unwrap();
        assert_eq!(shared.lock().await.utxos[0].pending, Some((id, 1_040)));
    }

    /// A pass that changes nothing writes nothing: neither the coins nor what
    /// left the mempool.
    #[test]
    fn a_pass_without_changes_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900), utxo(&s, 0, 1, 2, 100_000, 900)];
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        s.see_mempool(&[&spender(&[([0x44; 32], 0)], 1_040)]).unwrap();
        let before = writes(&s);
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        s.drop_gone(&HashSet::new(), &HashSet::new()).unwrap();
        assert_eq!(writes(&s), before);
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_001).unwrap();
        assert_eq!(writes(&s), before + 1, "the listing's height only");
        let at: u32 =
            s.conn.query_row("SELECT value FROM meta WHERE key = 'utxos_checked_at'", [], |r| r.get(0)).unwrap();
        assert_eq!(at, 1_001);
    }

    /// Releasing, or reviving, is all or nothing.
    #[test]
    fn a_failed_release_or_revival_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        let tx = spender(&[([1; 32], 0)], 1_040);
        let id: Bytes32 = *tx.txid().as_ref();
        let dropped =
            |s: &Store| -> bool { s.conn.query_row("SELECT dropped FROM sent_txs", [], |r| r.get(0)).unwrap() };
        record_send(&s, id, 1_040);
        s.hold_spent_by(&tx).unwrap();
        let full = "CREATE TRIGGER full BEFORE UPDATE ON utxos BEGIN SELECT RAISE(ABORT, 'disk full'); END";
        s.conn.execute_batch(full).unwrap();
        s.drop_dead_send(id).unwrap_err();
        assert_eq!((s.utxos[0].pending, dropped(&s)), (Some((id, 1_040)), false));
        s.conn.execute_batch("DROP TRIGGER full").unwrap();
        let late = "CREATE TRIGGER late BEFORE UPDATE ON sent_txs BEGIN SELECT RAISE(ABORT, 'disk full'); END";
        s.conn.execute_batch(late).unwrap();
        s.drop_dead_send(id).unwrap_err();
        let on_disk: i64 =
            s.conn.query_row("SELECT count(*) FROM utxos WHERE pending_txid IS NOT NULL", [], |r| r.get(0)).unwrap();
        assert_eq!((s.utxos[0].pending, on_disk), (Some((id, 1_040)), 1), "the flag and the release together");
        s.conn.execute_batch("DROP TRIGGER late").unwrap();
        s.drop_dead_send(id).unwrap();
        assert_eq!((s.utxos[0].pending, dropped(&s)), (None, true));
        s.conn.execute_batch(full).unwrap();
        s.hold_own(&tx, true).unwrap_err();
        assert_eq!((s.utxos[0].pending, dropped(&s)), (None, true));
        s.conn.execute_batch("DROP TRIGGER full").unwrap();
        assert_eq!(s.hold_own(&tx, true).unwrap(), 1);
        assert_eq!((s.utxos[0].pending, dropped(&s)), (Some((id, 1_040)), false));
    }

    /// A mempool transaction the node failed to give is asked for again on the
    /// next pass (it was counted as seen, and what it spends stayed free),
    /// without bringing that pass forward. A coin row of a transaction the
    /// node has in a block (0.6.3 left many) is not asked about every pass.
    #[tokio::test]
    async fn a_failed_fetch_is_retried_and_a_mined_spender_is_asked_once() {
        use axum::{Json, Router, routing::post};
        use serde_json::Value;
        use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 900)];
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_000).unwrap();
        s.mark_utxos_pending([7; 32], 0, &[([0x55; 32], 0)]).unwrap();
        let tx = spender(&[([1; 32], 0)], 1_040);
        let mut raw = vec![];
        tx.write(&mut raw).unwrap();
        let (id, raw) = (tx.txid().to_string(), hex::encode(raw));
        let counts: std::sync::Arc<[AtomicU32; 2]> = Default::default();
        let (seen, listed) = (counts.clone(), id.clone());
        let app = Router::new().route(
            "/",
            post(move |Json(v): Json<Value>| {
                let best = "11".repeat(32);
                let (result, error) = match v["method"].as_str() {
                    Some("getrawmempool") => (json!([listed]), Value::Null),
                    Some("getblockhash") => (json!(best), Value::Null),
                    _ if v["params"][0] == json!(listed) => match seen[0].fetch_add(1, SeqCst) {
                        0 => (Value::Null, json!({"code": -32603, "message": "busy"})),
                        _ => (json!(raw), Value::Null),
                    },
                    _ => {
                        seen[1].fetch_add(1, SeqCst);
                        (json!({"height": 990, "blockhash": best}), Value::Null)
                    }
                };
                async move { Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": result, "error": error})) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = NodeClient::new(&format!("http://{addr}/"), None, NET).unwrap();
        let shared: crate::lean::SharedStore = std::sync::Arc::new(tokio::sync::Mutex::new(s));
        let ids = HashSet::from([*tx.txid().as_ref()]);
        for pass in 0..3 {
            crate::lean_m::refresh_mempool(&client, NET, &shared).await.unwrap();
            let g = shared.lock().await;
            assert_eq!(g.utxos[0].pending.is_some(), pass > 0, "pass {pass}");
            assert!(g.mempool_current(&ids) && !g.mempool_current(&HashSet::new()));
            assert_eq!(row_count(&g), 1, "the mined spender keeps its hold");
        }
        assert_eq!((counts[0].load(SeqCst), counts[1].load(SeqCst)), (2, 1));
    }

    /// Regression (0.6.3 review): with the node behind the wallet, a coin
    /// mined above the node's tip counted at zero confirmations.
    #[test]
    fn a_coin_above_the_nodes_tip_does_not_count_at_zero_confirmations() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = store(&dir);
        s.ensure_gap(&NET).unwrap();
        let u = vec![utxo(&s, 0, 0, 1, 100_000, 1_006), utxo(&s, 0, 0, 2, 70_000, 1_004)];
        s.blocks.push_back((1_010, vec![1; 32], [0; 3]));
        s.set_chain_tip(1_004).unwrap();
        s.replace_utxos_at(&u, &no_coinbase(&u), 1_004).unwrap();
        assert_eq!(s.total_balance(0, 0).unwrap().0, 70_000);
        let all = CoinbaseFilter::AllTransparentOutputs;
        assert_eq!(s.utxos.iter().map(|u| u.spendable(1_005, 0, all)).collect::<Vec<_>>(), [true, false]);
    }

    /// `cargo test --release mempool_pass_cost -- --ignored --nocapture`:
    /// what a full mempool of others (8,000 transparent inputs) costs a wallet
    /// with many coins: whole passes, and the longest another call waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn mempool_pass_cost() {
        use axum::{Json, Router, routing::post};
        use serde_json::Value;
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let id = |k: u32, tag: u8| {
            let mut t = [tag; 32];
            t[..4].copy_from_slice(&k.wrapping_mul(0x9e37_79b1).to_le_bytes());
            t
        };
        let txs: HashMap<String, String> = (0..32)
            .map(|k| spender(&(0..250).map(|i| (id(k * 1_000 + i, 2), 0)).collect::<Vec<_>>(), 1_040))
            .map(|t| {
                let mut raw = vec![];
                t.write(&mut raw).unwrap();
                (t.txid().to_string(), hex::encode(raw))
            })
            .collect();
        let full = std::sync::Arc::new(AtomicBool::new(true));
        let on = full.clone();
        let app = Router::new().route(
            "/",
            post(move |Json(v): Json<Value>| {
                let r = match v["method"].as_str() {
                    Some("getrawmempool") if on.load(SeqCst) => json!(txs.keys().collect::<Vec<_>>()),
                    Some("getrawmempool") => json!([]),
                    _ => json!(txs[v["params"][0].as_str().unwrap()]),
                };
                async move { Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": r, "error": null})) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = NodeClient::new(&format!("http://{addr}/"), None, NET).unwrap();
        for n in [0u32, 200_000] {
            let dir = tempfile::tempdir().unwrap();
            let (mut s, _) = store(&dir);
            s.ensure_gap(&NET).unwrap();
            s.utxos = (0..n)
                .map(|k| TUtxo {
                    txid: id(k, 1),
                    index: 0,
                    value_zat: 10_000,
                    height: 900,
                    coinbase: false,
                    addr: 0,
                    pending: None,
                })
                .collect();
            let shared: crate::lean::SharedStore = std::sync::Arc::new(tokio::sync::Mutex::new(s));
            for (pass, on) in [("arriving", true), ("same", true), ("leaving", false)] {
                full.store(on, SeqCst);
                let done = std::sync::Arc::new(AtomicBool::new(false));
                let (other, stop) = (shared.clone(), done.clone());
                let waits = tokio::spawn(async move {
                    let mut max = std::time::Duration::ZERO;
                    while !stop.load(SeqCst) {
                        let at = std::time::Instant::now();
                        drop(other.lock().await);
                        max = max.max(at.elapsed());
                        tokio::time::sleep(std::time::Duration::from_micros(200)).await;
                    }
                    max
                });
                let at = std::time::Instant::now();
                crate::lean_m::refresh_mempool(&client, NET, &shared).await.unwrap();
                let took = at.elapsed();
                done.store(true, SeqCst);
                eprintln!("{n} coins, {pass}: pass {took:.1?}, longest wait {:.1?}", waits.await.unwrap());
            }
        }
    }
}
