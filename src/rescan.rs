//! `zipherd rescan`: rebuild a node store's chain state from the birthday.
//!
//! A node store (`lean.sqlite`) holds two kinds of state. What the chain gives
//! back on a rescan: notes and their spends, commitment tree shards, the
//! blocks kept for reorgs, decrypted history, the node's UTXOs and Bonsai
//! coins for our addresses. And what it cannot: the accounts (viewing keys,
//! birthdays, ZIP 32 derivation, including watch-only accounts), the
//! addresses handed out (Unified Address indices, transparent and Bonsai
//! address indices), our recorded sends (raw transactions, the exact
//! addresses and memos they paid), unsigned PCZTs and what they hold, and
//! post-quantum key settings.
//!
//! A rescan discards the first kind in one SQLite transaction, keeps the
//! second, and scans again from the accounts' earliest birthday (or a lower
//! height). zipherd's service database (send log, Idempotency-Keys, payouts,
//! events and their delivery cursors) is a separate file and is not touched.
//! A copy of the store is written next to it first, so the rescan can be
//! undone by putting the copy back.
//!
//! What our unmined sends and unsigned PCZTs hold (notes, transparent and
//! Bonsai coins) is carried over: notes by nullifier (`held_nullifiers`,
//! applied as the scan finds them), coins as outpoints (`held_outpoints`,
//! applied when the node reports them). Until the rescan has reached the
//! node's tip at the time it started, balances, history and sends are refused
//! ("Loading wallet", -28), so nothing is paid from a store half rebuilt.
//!
//! The store gets a new id, so the next event scan reads the whole history
//! rather than trusting a cursor from the old store, and reports only what
//! changed: deposits and coinbase outputs a wallet still catching up has not
//! reached are not reported reversed or orphaned, and sends it has not
//! reached are not reopened (see `notify::record_history` and
//! `sync::settle_sends`).
//!
//! It runs from the command line with the service stopped. Under a running
//! daemon every wallet sharing the store (sync tasks, sends, payouts, held
//! PCZTs) would have to be stopped and restarted around it; the command line
//! makes the operator stop it once, and refuses while it runs.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::OptionalExtension;
use zcash_protocol::consensus::{BlockHeight, BranchId};

use crate::config::Config;
use crate::lean::{Bytes32, Pool, SharedStore, Store, arr};
use crate::net::Network;

/// Holds of our unmined transactions on notes the rescan has not found yet,
/// by nullifier (see [`Store::rehold_notes`]).
pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS held_nullifiers(
      pool INTEGER NOT NULL, nf BLOB NOT NULL, spender BLOB NOT NULL, expiry INTEGER NOT NULL,
      PRIMARY KEY(pool, nf)) WITHOUT ROWID;";

/// What [`Store::reset_chain`] discarded and kept.
#[derive(Debug, Default, PartialEq)]
pub struct Reset {
    /// The height the store had scanned to.
    pub previous_height: Option<u32>,
    pub notes: usize,
    pub utxos: usize,
    pub pq_coins: usize,
    pub history: usize,
    /// Our recorded sends kept (now unmined until the scan finds them).
    pub sends: usize,
    /// Note and coin holds carried over.
    pub held_notes: usize,
    pub held_coins: usize,
}

impl Store {
    /// Where a scan of this store starts when it has no blocks: a height
    /// [`Self::reset_chain`] was given below every birthday, else the
    /// earliest birthday.
    pub fn start_height(&self) -> Option<u32> {
        let from: Option<u32> =
            self.conn.query_row("SELECT value FROM meta WHERE key = 'scan_from'", [], |r| r.get(0)).ok();
        let birthday = self.accounts.iter().map(|a| a.birthday).min();
        match (from, birthday) {
            (Some(f), Some(b)) => Some(f.min(b)),
            (f, b) => b.or(f),
        }
    }

    /// Discard the chain-derived state and prepare a scan from `from` (at or
    /// below every account's birthday); `node_tip` is the node's tip now,
    /// which the wallet must reach again before it reports balances or sends.
    /// One SQLite transaction: on error nothing changed.
    pub fn reset_chain(&mut self, network: &Network, from: u32, node_tip: u32) -> Result<Reset> {
        if from == 0 {
            bail!("the rescan height must be at least 1");
        }
        if let Some(b) = self.accounts.iter().map(|a| a.birthday).min()
            && from > b
        {
            bail!("cannot rescan from {from}: above the earliest account birthday {b}, whose blocks would be skipped");
        }
        let mut r = Reset {
            previous_height: self.scanned_height(),
            notes: self.notes.len(),
            utxos: self.utxos.len(),
            pq_coins: self.pq_utxos.len(),
            ..Default::default()
        };
        let t = self.conn.unchecked_transaction()?;
        // Who may still hold inputs: our sends not dropped as invalid (mined
        // or not: a send mined only on a chain the node left is unmined
        // again) and unsent PCZTs.
        let live: HashSet<Bytes32> = t
            .prepare("SELECT txid FROM sent_txs WHERE dropped = 0 UNION SELECT txid FROM pczt_holds")?
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .map(|r| arr(&r?))
            .collect::<Result<_>>()?;
        let expired = |e: u32| e != 0 && e < node_tip;
        // A coin's hold is kept for the reorg window past its expiry, as in
        // `Store::held_outpoints`; `Store::utxo_held` judges whether it counts.
        let lapsed = |e: u32| e != 0 && e < node_tip.saturating_sub(crate::lean::REORG_DEPTH);
        let mut note_holds: Vec<(Pool, Bytes32, Bytes32, u32)> = self
            .notes
            .iter()
            .filter_map(|n| {
                n.pending.filter(|(s, e)| live.contains(s) && !expired(*e)).map(|(s, e)| (n.pool, n.nf, s, e))
            })
            .collect();
        // Rows of coins not listed first, then the coins' own.
        let mut coin_holds: Vec<(Bytes32, u32, Bytes32, u32)> = t
            .prepare("SELECT txid, idx, spender, expiry FROM held_outpoints")?
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?, r.get::<_, Vec<u8>>(2)?, r.get(3)?)))?
            .map(|r| {
                let (t, i, s, e) = r?;
                Ok((arr(&t)?, i, arr(&s)?, e))
            })
            .collect::<Result<_>>()?;
        let listed: Vec<(Bytes32, u32, Bytes32, u32)> = self
            .utxos
            .iter()
            .map(|u| (u.txid, u.index, u.pending))
            .chain(self.pq_utxos.iter().map(|u| (u.txid, u.index, u.pending)))
            .filter_map(|(t, i, p)| p.filter(|(s, e)| live.contains(s) && !lapsed(*e)).map(|(s, e)| (t, i, s, e)))
            .collect();
        coin_holds.extend(listed);
        // Everything our live sends spend, whether or not it was held (a send
        // mined before is unmined now and holds its inputs again, as after a
        // reorg).
        let sends: Vec<(Vec<u8>, u32)> = t
            .prepare("SELECT raw, target_height FROM sent_txs WHERE dropped = 0")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        r.sends = sends.len();
        for (raw, target) in &sends {
            let tx = match zcash_primitives::transaction::Transaction::read(
                &raw[..],
                BranchId::for_height(network, BlockHeight::from_u32(*target)),
            ) {
                Ok(tx) => tx,
                Err(e) => {
                    tracing::warn!("a recorded send does not parse ({e}); its inputs are not held again");
                    continue;
                }
            };
            let txid = *tx.txid().as_ref();
            let expiry = u32::from(tx.expiry_height());
            if lapsed(expiry) {
                continue;
            }
            if let Some(b) = tx.transparent_bundle() {
                coin_holds.extend(b.vin.iter().map(|i| (*i.prevout().hash(), i.prevout().n(), txid, expiry)));
            }
            if let Some(p) = tx.pq_parts() {
                coin_holds.extend(p.inputs().iter().map(|i| (*i.prevout().hash(), i.prevout().n(), txid, expiry)));
            }
            if expired(expiry) {
                continue;
            }
            if let Some(b) = tx.sapling_bundle() {
                note_holds.extend(b.shielded_spends().iter().map(|s| (Pool::Sapling, s.nullifier().0, txid, expiry)));
            }
            if let Some(b) = tx.orchard_bundle() {
                note_holds.extend(b.actions().iter().map(|a| (Pool::Orchard, a.nullifier().to_bytes(), txid, expiry)));
            }
            if let Some(b) = tx.ironwood_bundle() {
                note_holds.extend(b.actions().iter().map(|a| (Pool::Ironwood, a.nullifier().to_bytes(), txid, expiry)));
            }
        }
        // One hold per coin: one that can still be mined before an expired
        // one, ours (a send or an open PCZT) before a mempool transaction's
        // (which ends when it leaves the mempool), then the recorded one if
        // it can be mined, else the one that expired last (the first a reorg
        // makes mineable).
        coin_holds.retain(|h| !lapsed(h.3));
        coin_holds.sort_by_key(|(_, _, spender, e)| {
            let over = *e != 0 && *e <= node_tip;
            (over, !live.contains(spender), if over { u32::MAX - e } else { 0 })
        });
        let mut kept = HashSet::new();
        coin_holds.retain(|h| kept.insert((h.0, h.1)));
        {
            // Expired ones of an interrupted rescan are not carried over; a
            // hold already recorded (the note held by this send) is kept as is.
            t.execute("DELETE FROM held_nullifiers WHERE expiry != 0 AND expiry < ?1", [node_tip])?;
            let mut q =
                t.prepare("INSERT OR IGNORE INTO held_nullifiers(pool, nf, spender, expiry) VALUES (?1, ?2, ?3, ?4)")?;
            for (pool, nf, s, e) in &note_holds {
                q.execute(rusqlite::params![*pool as u8, &nf[..], &s[..], e])?;
            }
            // The lapsed ones are not carried over.
            t.execute("DELETE FROM held_outpoints", [])?;
            let mut q =
                t.prepare("INSERT OR REPLACE INTO held_outpoints(txid, idx, spender, expiry) VALUES (?1, ?2, ?3, ?4)")?;
            for (txid, idx, s, e) in &coin_holds {
                q.execute(rusqlite::params![&txid[..], idx, &s[..], e])?;
            }
        }
        r.held_notes = t.query_row("SELECT count(*) FROM held_nullifiers", [], |r| r.get::<_, i64>(0))? as usize;
        r.held_coins = t.query_row("SELECT count(*) FROM held_outpoints", [], |r| r.get::<_, i64>(0))? as usize;
        for sql in [
            "DELETE FROM notes",
            "DELETE FROM blocks",
            "DELETE FROM shard_base",
            "DELETE FROM shard_tail",
            "DELETE FROM utxos",
            "DELETE FROM pq_utxos",
        ] {
            t.execute(sql, [])?;
        }
        // History: what was mined is read again from the chain. Our own sends
        // stay (unmined until the scan finds them), with the exact addresses
        // and memos recorded when they were sent (rows of kind SEND, which the
        // chain cannot always give back); their other outputs (change, a
        // payment to another of our accounts) are decrypted again with them,
        // so they do not show as deposits gone unmined meanwhile. Transactions
        // in the mempool stay until the mempool pass looks again.
        r.history = t.execute(
            "DELETE FROM tx_outputs WHERE kind != ?1 AND txid IN (SELECT txid FROM txs WHERE height IS NOT NULL)",
            [crate::lean_h::SEND],
        )?;
        t.execute("DELETE FROM txs WHERE height IS NOT NULL AND txid NOT IN (SELECT txid FROM sent_txs)", [])?;
        t.execute("UPDATE txs SET height = NULL, block_hash = NULL, block_time = NULL", [])?;
        t.execute("UPDATE sent_txs SET mined_height = NULL", [])?;
        // Which transparent addresses received funds is chain state too (a
        // payment on the abandoned chain must not widen the restore horizon):
        // the rescan's UTXO and history passes mark them again. Handed-out
        // addresses stay so (`exposed_at`), and the highest paid index of
        // each account and scope is kept as a floor below which no address
        // is handed out again, also before the rescan finds those funds.
        let used: Vec<(u32, u8, u32)> = t
            .prepare("SELECT account, scope, MAX(idx) FROM taddrs WHERE used = 1 GROUP BY account, scope")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (account, scope, idx) in used {
            t.execute(
                "INSERT INTO meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = MAX(value, excluded.value)",
                rusqlite::params![crate::lean_t::used_floor_key(account, scope), idx],
            )?;
        }
        t.execute("UPDATE taddrs SET used = 0", [])?;
        // A new store id: event scans do not trust a cursor of the old store.
        for key in
            ["store_id", "chain_tip", "hist_height", "warmup_until", "scan_from", "utxos_checked_at", "pq_checked_at"]
        {
            t.execute("DELETE FROM meta WHERE key = ?1", [key])?;
        }
        let set = |key: &str, value: u32| {
            t.execute("INSERT INTO meta(key, value) VALUES (?1, ?2)", rusqlite::params![key, value])
        };
        set("hist_height", from - 1)?;
        set("chain_tip", node_tip)?;
        set("warmup_until", node_tip)?;
        if self.accounts.iter().all(|a| a.birthday > from) {
            set("scan_from", from)?;
        }
        t.commit()?;
        self.reload()?;
        self.chain_tip = Some(node_tip);
        Ok(r)
    }

    /// Hold again the notes our unmined transactions spend, as a rescan or the
    /// scan after a reorg finds them (rows of [`Store::reset_chain`] and
    /// `Store::rewind_to`). A row goes once its note holds it or is spent, or
    /// its holder expired (by the reorg window, as a shorter chain can make it
    /// mineable again) or is no longer ours to hold (dropped as invalid,
    /// released). Called after each scanned batch,
    /// before it is saved.
    pub(crate) fn rehold_notes(&mut self) -> Result<usize> {
        let rows: Vec<(u8, Vec<u8>, Vec<u8>, u32)> = self
            .conn
            .prepare_cached("SELECT pool, nf, spender, expiry FROM held_nullifiers")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        if rows.is_empty() {
            return Ok(0);
        }
        let live: HashSet<Bytes32> = self
            .conn
            .prepare("SELECT txid FROM sent_txs WHERE dropped = 0 AND mined_height IS NULL UNION SELECT txid FROM pczt_holds")?
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .map(|r| arr(&r?))
            .collect::<Result<_>>()?;
        let scanned = self.scanned_height().unwrap_or(0);
        let target = self.verified_tip() + 1;
        let mut held = 0;
        let mut gone = vec![];
        for (pool, nf, spender, expiry) in rows {
            let key = (Pool::from_u8(pool)?, arr(&nf)?);
            let spender = arr(&spender)?;
            let note = self.by_nf.get(&key).copied();
            let finished = (expiry != 0 && expiry < scanned.saturating_sub(crate::lean::REORG_DEPTH))
                || !live.contains(&spender)
                || note.is_some_and(|i| self.notes[i].spent.is_some());
            if finished {
                gone.push((pool, nf, spender));
                continue;
            }
            let Some(i) = note else { continue };
            if !crate::lean_m::live(self.notes[i].pending, target) {
                self.set_note_pending(i, Some((spender, expiry)));
                held += 1;
            }
            if self.notes[i].pending == Some((spender, expiry)) {
                gone.push((pool, nf, spender));
            }
        }
        // Deleted by the next persist, which also writes the holds just set:
        // deleted now, a crash before it would lose them.
        self.held_drop.extend(gone);
        Ok(held)
    }

    /// The height a rebuilt or migrated store must reach before it reports
    /// balances and sends again.
    pub(crate) fn warmup_until(&self) -> Option<u32> {
        self.conn.query_row("SELECT value FROM meta WHERE key = 'warmup_until'", [], |r| r.get(0)).optional().ok()?
    }

    /// The rescan reached the height it had to: drop its bookkeeping.
    pub(crate) fn finish_rescan(&mut self) -> Result<()> {
        if self.warmup_until().is_some_and(|w| self.scanned_height().is_some_and(|h| h >= w)) {
            self.rehold_notes()?;
            // The holds and the end of the rescan are saved together.
            self.persist_with(|tx| {
                tx.execute("DELETE FROM meta WHERE key IN ('warmup_until', 'scan_from', 'rescan_backup')", [])?;
                // The chain is scanned again: which addresses are paid is read
                // from it (`used`, by the UTXO and history passes) and from what
                // this store handed out (`exposed_at`), so a payment seen only on
                // the abandoned chain no longer pushes new addresses out. Until
                // history has caught up, a new transparent address is first
                // checked with the node (`lean_t::skip_paid`).
                tx.execute("DELETE FROM meta WHERE key LIKE 'taddr_used_floor:%'", [])?;
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Record the stamp of the copy made before this rescan (until it
    /// finishes), so a rescan run again points at it.
    pub(crate) fn set_rescan_backup(&self, stamp: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES ('rescan_backup', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [stamp as i64],
        )?;
        Ok(())
    }

    /// The stamp of the copy made before a rescan that has not finished.
    pub(crate) fn unfinished_rescan_backup(&self) -> Option<u64> {
        self.warmup_until()?;
        let v: i64 =
            self.conn.query_row("SELECT value FROM meta WHERE key = 'rescan_backup'", [], |r| r.get(0)).ok()?;
        u64::try_from(v).ok()
    }
}

// ---------------------------------------------------------------------------
// The command

/// Which node stores `zipherd rescan` rebuilds.
pub enum Target {
    /// The default wallet's store (and the named wallets that share it).
    Default,
    /// The store wallet `name`'s account is in.
    Wallet(String),
    /// Every node store in the data directory.
    All,
}

/// Where to start.
#[derive(Clone, Copy)]
pub enum Start {
    Birthday,
    Height(u32),
}

/// One node store to rebuild, and who it scans for.
struct Job {
    path: PathBuf,
    label: String,
}

/// An exclusive lock on the data directory, held by a running daemon (and by
/// `zipherd rescan` while it works), released when the process ends.
pub fn lock_datadir(datadir: &Path) -> Result<Option<std::fs::File>> {
    let path = datadir.join(".lock");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e).with_context(|| format!("locking {}", path.display())),
    }
}

/// Refuse while zipherd runs against `config`'s data directory: its lock is
/// held, or something answers on its RPC port (a daemon from before the lock).
fn refuse_if_running(config: &Config) -> Result<std::fs::File> {
    let running = || {
        format!(
            "zipherd is running with the data directory {}: stop it first (the rescan rebuilds the store it has \
             open), then run the rescan again",
            config.datadir.display()
        )
    };
    let lock = lock_datadir(&config.datadir)?.ok_or_else(|| anyhow!(running()))?;
    let mut addr = config.rpc_addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    }
    if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(500)).is_ok() {
        bail!("{} (something answers on its RPC address {addr})", running());
    }
    Ok(lock)
}

/// The stores `target` names.
fn jobs(config: &Config, target: &Target) -> Result<Vec<Job>> {
    let default = crate::wstore::lean_db_path(config);
    let own = |name: &str| config.datadir.join("wallets").join(name).join("lean.sqlite");
    let default_job = || -> Result<Job> {
        if !default.exists() {
            bail!("the default wallet has no node store ({}) to rescan", default.display());
        }
        Ok(Job { path: default.clone(), label: "the default wallet's node store".into() })
    };
    Ok(match target {
        Target::Default => vec![default_job()?],
        Target::Wallet(name) if name == crate::wallets::DEFAULT => vec![default_job()?],
        Target::Wallet(name) => {
            crate::wallets::check_name(name)?;
            if own(name).exists() {
                vec![Job { path: own(name), label: format!("wallet \"{name}\"'s node store") }]
            } else if default.exists() && Store::open(&default)?.account_of(&crate::wstore::owner_name(name)).is_some()
            {
                eprintln!(
                    "Wallet \"{name}\" shares the default wallet's node store: rescanning that store, for every \
                     wallet in it."
                );
                vec![default_job()?]
            } else {
                bail!("wallet \"{name}\" has no node store to rescan (has it been loaded since it was created?)");
            }
        }
        Target::All => {
            let mut v = vec![];
            if default.exists() {
                v.push(default_job()?);
            }
            let dir = config.datadir.join("wallets");
            if dir.exists() {
                let mut names: Vec<String> = std::fs::read_dir(&dir)?
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| crate::wallets::check_name(n).is_ok() && own(n).exists())
                    .collect();
                names.sort();
                v.extend(
                    names.into_iter().map(|n| Job { path: own(&n), label: format!("wallet \"{n}\"'s node store") }),
                );
            }
            if v.is_empty() {
                bail!("no node store in {}", config.datadir.display());
            }
            v
        }
    })
}

/// The copy of the store at `path` a rescan stamped `stamp` made.
fn backup_path(path: &Path, stamp: u64) -> PathBuf {
    path.with_file_name(format!(
        "{}.pre-rescan-{stamp}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("lean.sqlite")
    ))
}

/// A consistent copy of the store at `path`, next to it, and its stamp.
fn backup(path: &Path) -> Result<(PathBuf, u64)> {
    let mut stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    while backup_path(path, stamp).exists() {
        stamp += 1;
    }
    let to = backup_path(path, stamp);
    let conn = rusqlite::Connection::open(path)?;
    conn.execute("VACUUM INTO ?1", [to.to_str().context("backup path is not UTF-8")?])
        .with_context(|| format!("copying {} to {}", path.display(), to.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok((to, stamp))
}

/// The copy that undoes the rescan about to start on the store at `path`,
/// and its stamp, and whether it was made now. A rescan that did not finish
/// (stopped, crashed) left the store half rebuilt: running it again keeps
/// pointing at the copy made before the first attempt, not a copy of that
/// half-rebuilt store.
fn undo_copy(path: &Path) -> Result<(PathBuf, u64, bool)> {
    let earlier = Store::open(path)?.unfinished_rescan_backup().map(|s| (backup_path(path, s), s));
    match earlier {
        Some((p, stamp)) if p.exists() => Ok((p, stamp, false)),
        _ => backup(path).map(|(p, s)| (p, s, true)),
    }
}

/// Blocks per progress line.
const CHUNK: u32 = 10_000;

/// `zipherd rescan`.
pub async fn run(config: &Config, target: Target, from: Start) -> Result<()> {
    if !crate::wstore::uses_lean(config) {
        bail!(
            "zipherd rescan rebuilds the node store; this configuration keeps the SDK store (wallet_store = \"sdk\" \
             or a lightwalletd backend)"
        );
    }
    let _lock = refuse_if_running(config)?;
    let jobs = jobs(config, &target)?;
    let crate::chain::Backend::Node(client) = crate::chain::Backend::from_config(config)? else {
        bail!("a rescan needs a node backend");
    };
    let network = config.chain.network();
    for job in jobs {
        rescan_one(&client, network, &job, from).await?;
    }
    eprintln!(
        "Start zipherd as usual. Its first event scan reads the rebuilt history in full and reports only what \
         changed on the chain."
    );
    Ok(())
}

async fn rescan_one(client: &crate::node_rpc::NodeClient, network: Network, job: &Job, from: Start) -> Result<()> {
    let store = Store::open(&job.path)?;
    if store.accounts.is_empty() {
        bail!("{} ({}) has no account to scan for", job.label, job.path.display());
    }
    let birthday = store.accounts.iter().map(|a| a.birthday).min().expect("checked");
    let start = match from {
        Start::Birthday => birthday,
        Start::Height(h) if h > birthday => {
            let a = store.accounts.iter().find(|a| a.birthday == birthday).expect("checked");
            bail!(
                "--from-height {h} is above the birthday {birthday} of account {} ({}): the blocks in between \
                 would not be scanned. Use a height at or below it, or --from-birthday",
                a.id,
                a.name.as_deref().unwrap_or("unnamed")
            );
        }
        Start::Height(h) => h.max(1),
    };
    let tip = client.tip().await?;
    if start > tip {
        bail!("the node is at height {tip}, below the rescan's start {start}");
    }
    let names: Vec<String> =
        store.accounts.iter().map(|a| a.name.clone().unwrap_or_else(|| format!("account {}", a.id))).collect();
    eprintln!("Rescanning {} ({}) for {}", job.label, job.path.display(), names.join(", "));
    drop(store);
    let (saved, stamp, new) = undo_copy(&job.path)?;
    eprintln!(
        "{} {} (to undo: stop zipherd, move it back to {}, and delete {}-wal and {}-shm)",
        if new {
            "Saved a copy of the store as"
        } else {
            "The last rescan of this store did not finish; the copy from before it is"
        },
        saved.display(),
        job.path.display(),
        job.path.display(),
        job.path.display()
    );
    let mut store = Store::open(&job.path)?;
    let r = store.reset_chain(&network, start, tip)?;
    store.set_rescan_backup(stamp)?;
    eprintln!(
        "Discarded the chain state (scanned to {}; {} notes, {} transparent and {} Bonsai coins, {} history rows); \
         kept {} accounts, their addresses, {} recorded sends and {} note and {} coin holds",
        r.previous_height.map_or_else(|| "nothing".into(), |h| h.to_string()),
        r.notes,
        r.utxos,
        r.pq_coins,
        r.history,
        store.accounts.len(),
        r.sends,
        r.held_notes,
        r.held_coins
    );
    eprintln!(
        "Scanning {start}..={tip}. If this stops, run it again, or start zipherd: it continues the rescan and \
         answers \"Loading wallet\" until it reaches {tip}."
    );
    store.rebroadcast = false; // zipherd's send log rebroadcasts
    store.post_scan = false;
    let shared: SharedStore = std::sync::Arc::new(tokio::sync::Mutex::new(store));
    let t = Instant::now();
    let total = u64::from(tip - start + 1);
    let mut tip = tip;
    loop {
        let next = shared.lock().await.scanned_height().map_or(start, |h| h + 1);
        if next > tip {
            let now = client.tip().await?;
            if now <= tip {
                break;
            }
            tip = now;
            continue;
        }
        let to = (next + CHUNK - 1).min(tip);
        crate::lean::scan_shared(client, network, next, to, &shared).await?;
        let s = shared.lock().await;
        let h = s.scanned_height().unwrap_or(start);
        let done = u64::from(h + 1 - start);
        let secs = t.elapsed().as_secs_f64();
        eprintln!(
            "  height {h} of {tip} ({:.1}%), {} notes, {:.0} s{}",
            100.0 * done as f64 / total.max(done) as f64,
            s.notes.len(),
            secs,
            if done < total && done > 0 {
                format!(", about {:.0} s left", secs * (total - done) as f64 / done as f64)
            } else {
                String::new()
            }
        );
    }
    eprintln!("  fetching transparent coins, full transactions (history) and the mempool");
    shared.lock().await.post_scan = true;
    loop {
        // A large history is fetched over several passes.
        let h = shared.lock().await.scanned_height().unwrap_or(tip);
        let st = crate::lean::scan_shared(client, network, h + 1, h, &shared).await?;
        if st.hist_remaining == 0 || !st.hist_advanced {
            break;
        }
        eprintln!("  history: {} full transactions left", st.hist_remaining);
    }
    let mut store = std::sync::Arc::try_unwrap(shared).map_err(|_| anyhow!("store still shared"))?.into_inner();
    store.finish_rescan()?;
    store.checkpoint()?;
    let h = store.scanned_height().unwrap_or(0);
    eprintln!("Rescanned to {h} in {:.0} s.", t.elapsed().as_secs_f64());
    for a in &store.accounts {
        let b = store.balances(a.id, crate::wallet::default_policy())?;
        let notes = store.notes.iter().filter(|n| n.account == a.id && n.spent.is_none()).count();
        println!(
            "{}: {} zat in {notes} unspent notes and {} transparent coins (spendable {} zat)",
            a.name.clone().unwrap_or_else(|| format!("account {}", a.id)),
            b.total(),
            store.utxos.iter().filter(|u| store.taddrs[u.addr].account == a.id).count(),
            b.spendable + b.transparent_spendable
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
