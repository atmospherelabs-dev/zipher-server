//! Multiple accounts in the lean store.
//!
//! Every account (seed-derived or watch-only) shares one scan: each block is
//! fetched once and trial-decrypted against all accounts' keys.
//!
//! Adding an account whose birthday is below the store's height does not
//! rewind the other accounts. A catch-up scan runs into a temporary store with
//! only the new account's keys, from its birthday to the store's height (so its
//! notes in completed shards get their stored paths, checked against the
//! node's shard roots, exactly as in a normal scan); its notes are then merged
//! into the store. The history already stored is classified again so transfers
//! between the new account and existing ones come out right, and the
//! transparent history of the new addresses is fetched from the new birthday.

use std::path::Path;

use crate::net::Network;
use anyhow::{Context, Result, anyhow, bail};
use secrecy::{ExposeSecret, SecretVec};
use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BlockHeight, BranchId};

use crate::lean::{AccountRow, ShardState, Store};
use crate::lean_h::Mined;
use crate::node_rpc::NodeClient;
use crate::wallet::UfvkText as _;

/// A stored transaction: raw bytes, height, block hash, block time.
type StoredTx = (Vec<u8>, Option<u32>, Option<Vec<u8>>, Option<i64>);

impl Store {
    /// The id of the account named `owner` (a wallet's account; see
    /// `wstore::owner_name`). Stores made before names were used hold the
    /// default wallet's account as id 0 without a name.
    pub fn account_of(&self, owner: &str) -> Option<u32> {
        self.accounts.iter().find(|a| a.name.as_deref() == Some(owner)).map(|a| a.id).or_else(|| {
            (owner == crate::wallet::DEFAULT_ACCOUNT)
                .then(|| self.accounts.iter().find(|a| a.id == crate::wstore::LEAN_ACCOUNT && a.name.is_none()))
                .flatten()
                .map(|a| a.id)
        })
    }

    /// A stored transaction, only if it concerns `account` (wallets sharing a
    /// store do not see each other's transactions).
    pub fn raw_tx_of(&self, account: u32, txid: &[u8]) -> Result<Option<Vec<u8>>> {
        let in_memory = self
            .notes
            .iter()
            .any(|n| n.account == account && (n.txid[..] == *txid || n.spent.is_some_and(|(_, t)| t[..] == *txid)))
            || self
                .utxos
                .iter()
                .any(|u| u.txid[..] == *txid && self.taddrs.get(u.addr).is_some_and(|a| a.account == account));
        let recorded: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM tx_outputs WHERE txid = ?1 AND account = ?2)
                 OR EXISTS(SELECT 1 FROM sent_txs WHERE txid = ?1 AND account = ?2)",
            rusqlite::params![txid, account],
            |r| r.get(0),
        )?;
        if in_memory || recorded { self.raw_tx(txid) } else { Ok(None) }
    }

    pub fn next_account_id(&self) -> u32 {
        self.accounts.iter().map(|a| a.id + 1).max().unwrap_or(0)
    }

    /// The row for the account at ZIP 32 index `index` of `seed` (not added).
    pub fn seed_account_row(
        &self,
        network: &Network,
        seed: &SecretVec<u8>,
        index: u32,
        name: Option<String>,
        birthday: u32,
    ) -> Result<AccountRow> {
        let fp = zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret())
            .ok_or_else(|| anyhow!("seed is too short"))?;
        let account = zip32::AccountId::try_from(index).map_err(|_| anyhow!("bad account index {index}"))?;
        let usk = UnifiedSpendingKey::from_seed(network, seed.expose_secret(), account)
            .map_err(|e| anyhow!("deriving account {index}: {e:?}"))?;
        Ok(AccountRow {
            id: self.next_account_id(),
            name,
            ufvk: usk.to_unified_full_viewing_key().text(network)?,
            birthday,
            seed_fingerprint: Some(fp.to_bytes()),
            zip32_index: Some(index),
        })
    }

    /// The row for a watch-only account from a Unified Full Viewing Key.
    pub fn ufvk_account_row(
        &self,
        network: &Network,
        ufvk: &str,
        name: Option<String>,
        birthday: u32,
    ) -> Result<AccountRow> {
        let k = UnifiedFullViewingKey::decode(network, ufvk).map_err(|e| anyhow!("bad viewing key: {e}"))?;
        Ok(AccountRow {
            id: self.next_account_id(),
            name,
            ufvk: k.text(network)?,
            birthday,
            seed_fingerprint: None,
            zip32_index: None,
        })
    }

    /// Take `other`'s notes (scanned for account `account` only, to the same
    /// height and chain) into this store.
    #[cfg(test)]
    pub(crate) fn merge_account(&mut self, other: &Store, account: u32) -> Result<usize> {
        let added = self.merge_notes(other, account)?;
        self.persist()?;
        Ok(added)
    }

    /// Add account `row` with its notes from `other` (scanned for it alone, as
    /// [`Self::merge_account`]) in one SQLite transaction. Added on its own
    /// first, a crash before the notes were saved would leave the account
    /// without the notes of its past, and the scanner only goes forward:
    /// they would never be found. On failure nothing is added, on disk or in
    /// memory.
    pub(crate) fn add_merged_account(&mut self, row: AccountRow, other: &Store) -> Result<usize> {
        self.check_new_account(&row)?;
        let r = self.merge_notes(other, row.id).and_then(|added| {
            self.persist_with(|tx| crate::lean::insert_account(tx, &row))?;
            Ok(added)
        });
        match r {
            Ok(added) => {
                self.accounts.push(row);
                Ok(added)
            }
            Err(e) => {
                // The merge may have changed memory halfway.
                if let Err(re) = self.reload() {
                    tracing::error!("reloading the store after a failed merge failed: {re:#}");
                }
                Err(e)
            }
        }
    }

    /// The in-memory part of [`Self::merge_account`] (not saved).
    fn merge_notes(&mut self, other: &Store, account: u32) -> Result<usize> {
        // Its notes sit at old positions the cached trees did not mark.
        self.invalidate_trees();
        let (mine, theirs) = (self.blocks.back(), other.blocks.back());
        if mine.map(|b| (b.0, &b.1)) != theirs.map(|b| (b.0, &b.1)) {
            bail!("the catch-up scan ended on a different block; retry");
        }
        // A store that started mid-shard has no leaves before its start. If the
        // joining account's scan started earlier in the same shard, take its
        // fuller copy, or notes there could never be witnessed and completing
        // the shard would fail.
        self.saved_shards = Default::default();
        for pool in crate::lean::POOLS {
            let p = pool as usize;
            let theirs: Vec<&ShardState> = std::iter::once(&other.shards[p]).chain(other.retired[p].iter()).collect();
            adopt_earlier(&mut self.shards[p], &theirs)?;
            for mine in &mut self.retired[p] {
                adopt_earlier(mine, &theirs)?;
            }
        }
        let mut added = 0;
        for n in other.notes.iter().filter(|n| n.account == account) {
            if self.by_nf.contains_key(&(n.pool, n.nf)) {
                continue;
            }
            self.by_nf.insert((n.pool, n.nf), self.notes.len());
            self.notes.push(n.clone());
            added += 1;
        }
        Ok(added)
    }

    /// Classify every stored transaction again (after adding an account, or
    /// after the classification rules changed: `from` = `u32::MAX`), oldest
    /// first, and fetch transparent history again from `from`.
    ///
    /// Stored transactions without their raw bytes (`store_raw_txs = "own"`)
    /// cannot be decrypted again here: those that need it (all, after a
    /// rules change; at or above `from`, after adding an account born there)
    /// are forgotten, and history is lowered below the first of them, in one
    /// SQLite transaction (a crash leaves either both or neither), so the
    /// history pass fetches them again. Every transaction is then either
    /// classified again or fetched again.
    pub(crate) fn reapply_history(&mut self, network: &Network, from: u32) -> Result<usize> {
        use rayon::prelude::*;
        let tip = self.chain_tip.or(self.scanned_height()).unwrap_or(0);
        let keys = self.tx_keys(network)?;
        let mut n = 0;
        let cutoff = if from == u32::MAX { 0 } else { from };
        let bare: Vec<(Vec<u8>, Option<u32>)> = self
            .conn
            .prepare(
                "SELECT txid, height FROM txs WHERE length(raw) = 0
                   AND txid NOT IN (SELECT txid FROM sent_txs) AND COALESCE(height, 4294967295) >= ?1",
            )?
            .query_map([cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        // History is complete below the lowest of them (and below `from`).
        let lower = bare.iter().filter_map(|(_, h)| *h).min().map_or(from, |h| h.min(from)).saturating_sub(1);
        if !bare.is_empty() {
            tracing::info!("{} stored transactions without raw bytes are fetched again to be classified", bare.len());
        }
        self.in_transaction(|s| {
            for (t, _) in &bare {
                s.conn.execute(
                    "DELETE FROM tx_outputs WHERE txid = ?1 AND kind != ?2",
                    rusqlite::params![t, crate::lean_h::SEND],
                )?;
                s.conn.execute("DELETE FROM txs WHERE txid = ?1", [t])?;
            }
            if !bare.is_empty() || from != u32::MAX {
                s.conn.execute("UPDATE meta SET value = ?1 WHERE key = 'hist_height' AND value > ?1", [lower])?;
            }
            Ok(())
        })?;
        // A page at a time, oldest first, so the raw transactions are never
        // all in memory; each page is decrypted in parallel and applied in
        // one SQLite transaction.
        let mut after: (i64, Vec<u8>) = (-1, vec![]);
        loop {
            let rows: Vec<(Vec<u8>, StoredTx)> = self
                .conn
                .prepare_cached(
                    "SELECT txid, CASE WHEN length(raw) > 0 THEN raw
                       ELSE COALESCE((SELECT s.raw FROM sent_txs s WHERE s.txid = txs.txid), x'') END,
                       height, block_hash, block_time FROM txs
                     WHERE (COALESCE(height, 4294967295), txid) > (?1, ?2)
                     ORDER BY COALESCE(height, 4294967295), txid LIMIT 512",
                )?
                .query_map(rusqlite::params![after.0, after.1], |r| {
                    Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let Some((last, (_, height, _, _))) = rows.last() else { break };
            after = (i64::from(height.unwrap_or(u32::MAX)), last.clone());
            // Left without raw bytes: below an added account's birthday,
            // stays as classified.
            let rows: Vec<_> = rows.into_iter().filter(|(_, (raw, ..))| !raw.is_empty()).collect();
            let prepared: Vec<(Transaction, Vec<u8>, Mined, Vec<crate::lean_h::Decrypted>)> = rows
                .into_par_iter()
                .map(|(_, (raw, height, hash, time))| {
                    let branch = BranchId::for_height(network, BlockHeight::from_u32(height.unwrap_or(tip + 1)));
                    let tx = Transaction::read(&raw[..], branch)?;
                    let mined =
                        Mined { height, block_hash: hash.map(|h| crate::lean::arr(&h)).transpose()?, block_time: time };
                    let outs = keys.decrypt(network, mined.height, self.chain_tip, &tx);
                    Ok((tx, raw, mined, outs))
                })
                .collect::<Result<_>>()?;
            n += prepared.len();
            self.in_transaction(|s| {
                prepared.into_iter().try_for_each(|(tx, raw, mined, outs)| {
                    s.apply_decrypted(network, &tx, &raw, &mined, &[], outs).map(drop)
                })
            })?;
        }
        Ok(n)
    }

    /// Remove an account and everything recorded for it. Shared transactions
    /// stay for the other accounts.
    pub fn remove_account(&mut self, id: u32) -> Result<()> {
        self.invalidate_trees();
        if !self.accounts.iter().any(|a| a.id == id) {
            bail!("no account {id}");
        }
        // A background post-quantum discovery for it stops first.
        self.abort_pq_discovery(id);
        self.pq_discovery.remove(&id);
        let t = self.conn.unchecked_transaction()?;
        // Its sends and unsigned PCZTs, with what they hold: nothing of them
        // may be held for, or shown to, a later account with this id. A PCZT
        // that spends another account's too stays, as that one's.
        t.execute_batch(
            "CREATE TEMP TABLE gone_txs(txid BLOB PRIMARY KEY); CREATE TEMP TABLE kept_txs(txid BLOB PRIMARY KEY)",
        )?;
        t.execute("INSERT OR IGNORE INTO gone_txs SELECT txid FROM sent_txs WHERE account = ?1", [id])?;
        for (table, op) in [("gone_txs", "="), ("kept_txs", "!=")] {
            t.execute(
                &format!(
                    "INSERT OR IGNORE INTO {table} SELECT txid FROM pczt_holds WHERE txid IN (
                       SELECT pending_txid FROM notes WHERE account {op} ?1
                       UNION SELECT spent_txid FROM notes WHERE account {op} ?1
                       UNION SELECT pending_txid FROM utxos WHERE account {op} ?1
                       UNION SELECT pending_txid FROM pq_utxos WHERE account {op} ?1
                       UNION SELECT i.txid FROM tx_inputs i JOIN notes n ON n.pool = i.pool AND n.nf = i.id
                         WHERE i.pool != {coin} AND n.account {op} ?1
                       UNION SELECT i.txid FROM tx_inputs i JOIN utxos u ON u.txid = i.id AND u.idx = i.idx
                         WHERE i.pool = {coin} AND u.account {op} ?1
                       UNION SELECT i.txid FROM tx_inputs i JOIN pq_utxos u ON u.txid = i.id AND u.idx = i.idx
                         WHERE i.pool = {coin} AND u.account {op} ?1)",
                    coin = crate::lean_m::COIN
                ),
                [id],
            )?;
        }
        t.execute("DELETE FROM gone_txs WHERE txid IN (SELECT txid FROM kept_txs)", [])?;
        for (table, col) in [
            ("tx_inputs", "txid"),
            ("pczt_holds", "txid"),
            ("held_outpoints", "spender"),
            ("held_nullifiers", "spender"),
            ("sent_txs", "txid"),
        ] {
            t.execute(&format!("DELETE FROM {table} WHERE {col} IN (SELECT txid FROM gone_txs)"), [])?;
        }
        t.execute_batch("DROP TABLE gone_txs; DROP TABLE kept_txs")?;
        for sql in [
            "DELETE FROM notes WHERE account = ?1",
            "DELETE FROM utxos WHERE account = ?1",
            "DELETE FROM taddrs WHERE account = ?1",
            "DELETE FROM tx_outputs WHERE account = ?1",
            "DELETE FROM ua_addrs WHERE account = ?1",
            "DELETE FROM ua_paid WHERE account = ?1",
            "DELETE FROM pq_keys WHERE account = ?1",
            "DELETE FROM pq_utxos WHERE account = ?1",
            "DELETE FROM accounts WHERE id = ?1",
        ] {
            t.execute(sql, [id])?;
        }
        // Its post-quantum records (profile, gap used, other-profile funds):
        // a later account reusing the id must start clean.
        for key in ["pq_profile", "pq_gap_used", "pq_other_profile_funded"] {
            t.execute("DELETE FROM meta WHERE key = ?1", [format!("{key}_{id}")])?;
        }
        for scope in [0, 1] {
            t.execute("DELETE FROM meta WHERE key = ?1", [crate::lean_t::used_floor_key(id, scope)])?;
        }
        t.execute("DELETE FROM txs WHERE txid NOT IN (SELECT txid FROM tx_outputs) AND txid NOT IN (SELECT txid FROM sent_txs)", [])?;
        t.commit()?;
        self.reload()
    }
}

/// Replace `mine` with the same shard from `theirs` when theirs starts earlier
/// and agrees on every leaf both have.
fn adopt_earlier(mine: &mut ShardState, theirs: &[&ShardState]) -> Result<()> {
    let Some(t) = theirs.iter().find(|t| t.shard() == mine.shard() && t.start < mine.start) else { return Ok(()) };
    let off = usize::try_from(mine.start - t.start)?;
    if t.leaves.get(off..) != Some(&mine.leaves[..]) {
        bail!("the catch-up scan disagrees with the store on shard {}; retry", mine.shard());
    }
    mine.start = t.start;
    mine.ommers = t.ommers.clone();
    mine.leaves = t.leaves.clone();
    Ok(())
}

#[derive(Debug, Default)]
pub struct AddStats {
    pub blocks: u64,
    pub notes: usize,
    pub catchup_ms: u128,
    pub reapplied: usize,
}

/// Add `row` to `store`: a catch-up scan for that account alone from its
/// birthday to the store's height, then merge. Other accounts are not
/// rescanned.
pub async fn add_account(
    client: &NodeClient,
    network: Network,
    mut store: Store,
    row: AccountRow,
) -> Result<(Store, AddStats)> {
    if store.accounts.iter().any(|a| a.ufvk == row.ufvk) {
        bail!("this account is already in the store");
    }
    let mut stats = AddStats::default();
    let Some(to) = store.scanned_height() else {
        // An empty store: nothing to catch up, the next scan covers it.
        store.add_account(row)?;
        return Ok((store, stats));
    };
    if row.birthday <= to {
        let path = store.conn.path().map(str::to_string).context("store has no file")?;
        let tmp = format!("{path}.add-{}", row.id);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{tmp}{suffix}"));
        }
        let mut temp = Store::open(Path::new(&tmp))?;
        temp.post_scan = false;
        temp.add_account(row.clone())?;
        let t = std::time::Instant::now();
        let (temp, s) = crate::lean::scan(client, network, row.birthday.max(1), to, temp).await?;
        stats.catchup_ms = t.elapsed().as_millis();
        stats.blocks = s.blocks;
        let merged = store.add_merged_account(row.clone(), &temp);
        drop(temp);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{tmp}{suffix}"));
        }
        stats.notes = merged?;
    } else {
        store.add_account(row.clone())?;
    }
    // The new account's transparent addresses must exist before its
    // transparent history can be recognized.
    store.ensure_gap(&network)?;
    stats.reapplied = store.reapply_history(&network, row.birthday)?;
    // UTXOs, transparent history and the mempool for the new keys.
    let (store, _) = crate::lean::scan(client, network, to + 1, to, store).await?;
    Ok((store, stats))
}

/// Accounts are added one at a time (each reserves the next id).
static ADDING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Add an account to a store another task keeps scanning (the shared node
/// store of several wallets). The catch-up scan from the account's birthday
/// runs without the store's lock; the lock is taken only to scan the few
/// blocks the store gained meanwhile and to merge. The scanner then picks up
/// the new key on its next pass (`scan_shared` stops a pass whose keys
/// changed), and with it the new account's transparent coins and history.
/// Returns the new account's id.
pub async fn add_account_shared(
    client: &NodeClient,
    network: Network,
    shared: &crate::lean::SharedStore,
    make_row: impl FnOnce(&Store) -> Result<AccountRow>,
) -> Result<(u32, AddStats)> {
    let _one = ADDING.lock().await;
    let (row, to, path, store) = {
        let store = shared.lock().await;
        let row = make_row(&store)?;
        if store.accounts.iter().any(|a| a.ufvk == row.ufvk) {
            bail!("this account is already in the store");
        }
        if row.name.is_some() && store.accounts.iter().any(|a| a.name == row.name) {
            bail!("an account named {:?} is already in the store", row.name);
        }
        let path = store.conn.path().map(str::to_string).context("store has no file")?;
        (row, store.scanned_height(), path, store)
    };
    let (row, to, path, mut store) = (row, to, path, store);
    let mut stats = AddStats::default();
    let id = row.id;
    let Some(to) = to.filter(|&to| row.birthday <= to) else {
        // Nothing scanned at or above its birthday yet: the scan covers it.
        // Added under the same lock as the check, so no block slips between.
        store.add_account(row)?;
        store.ensure_gap(&network)?;
        return Ok((id, stats));
    };
    drop(store);
    let tmp = format!("{path}.add-{id}");
    let clean = || {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{tmp}{suffix}"));
        }
    };
    clean();
    let result = async {
        let mut temp = Store::open(Path::new(&tmp))?;
        temp.post_scan = false;
        temp.add_account(row.clone())?;
        let t = std::time::Instant::now();
        let (temp, s) = crate::lean::scan(client, network, row.birthday.max(1), to, temp).await?;
        stats.blocks = s.blocks;
        // The blocks the store scanned meanwhile, under the lock.
        let store = shared.clone().lock_owned().await;
        let now = store.scanned_height().unwrap_or(to);
        let temp = if now > to {
            let (temp, s) = crate::lean::scan(client, network, to + 1, now, temp).await?;
            stats.blocks += s.blocks;
            temp
        } else {
            temp
        };
        stats.catchup_ms = t.elapsed().as_millis();
        // Under the lock only local work, off the async workers: the merge,
        // the new transparent addresses, and the stored history classified
        // again (which lowers the history height to the birthday). The node
        // is asked for the new addresses' coins and history by the scanner's
        // next pass, which does not hold the lock while it waits for it.
        let birthday = row.birthday;
        let (notes, reapplied) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut store = store;
            let notes = store.add_merged_account(row, &temp)?;
            drop(temp);
            store.ensure_gap(&network)?;
            let reapplied = store.reapply_history(&network, birthday)?;
            Ok((notes, reapplied))
        })
        .await??;
        stats.notes = notes;
        stats.reapplied = reapplied;
        Ok(())
    }
    .await;
    clean();
    result.map(|()| (id, stats))
}
