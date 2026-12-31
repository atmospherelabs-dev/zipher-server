//! The event log: a durable, ordered record of what an exchange or pool needs
//! to act on, delivered by webhooks and `walletnotify` and readable with
//! `zipherd_listevents`.
//!
//! Event types:
//! - `deposit.detected`: a deposit was mined (not yet safe to credit);
//! - `deposit.confirmed`: it reached the configured depth (default 10, and at
//!   least 100 for coinbase) — the signal to credit the customer. For mined
//!   outputs (`"generated": true`) this is also the maturity signal: the
//!   coinbase can be shielded from then on;
//! - `deposit.reversed`: a previously reported deposit is no longer in the
//!   chain (reorg); undo anything done on `detected`/`confirmed`;
//! - `deposit.pending` / `deposit.dropped` (only with `notify_mempool`): a
//!   deposit seen in the mempool, never safe to credit, and one that left the
//!   mempool without being mined. A pending deposit that is mined continues as
//!   `deposit.detected`;
//! - `withdrawal.final_paid` / `withdrawal.final_not_paid`: a send settled
//!   (see `zipherd_sendstatus`);
//! - `coinbase.found` / `coinbase.matured` / `coinbase.orphaned`: a block
//!   reward of this wallet was mined (immature), reached 100 confirmations
//!   (spendable), or left the chain with its block. A reward mined again in
//!   another block is found again. Coinbase at the miner address gets only
//!   these; coinbase at any other wallet address also gets `deposit.*` events.
//!
//! Events are written before delivery, numbered in order, and never deleted,
//! so a receiver that was down catches up from its last id.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::history::Entry;

/// Coinbase outputs cannot be spent for 100 blocks.
const COINBASE_MATURITY: u32 = 100;

pub struct EventDb {
    conn: Connection,
}

/// Where the last event scan left off (see `EventDb::scan_start`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanStart {
    /// The last height the scan covered.
    pub cursor: u32,
    /// Which wallet store it read (`WalletOps::scan_token`).
    pub token: i64,
    /// The lowest height of a deposit not confirmed yet or a coinbase not
    /// matured yet, which the next scan must read however deep it is.
    pub open_from: Option<u32>,
}

/// Tracked deposits by key.
pub type TrackedDeposits = HashMap<DepositKey, DepositState>;

/// What the tracker remembers about one deposit output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositState {
    pub key: DepositKey,
    pub confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DepositKey {
    pub txid: String,
    pub pool: String,
    pub vout: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DepositChange {
    Detected(Entry),
    Confirmed(Entry),
    Reversed(DepositKey),
    /// Seen in the mempool (only reported when mempool events are on).
    Pending(Entry),
    /// Left the mempool without being mined.
    Dropped(DepositKey),
}

/// Compare the deposits the wallet shows now with what was reported before.
///
/// Only mined receives are tracked. A tracked deposit that is no longer mined
/// (or gone) was reorged out and is reported as reversed; its state is then
/// dropped, so if it is mined again it is detected again.
#[cfg(test)]
pub fn diff_deposits(
    tracked: &HashMap<DepositKey, DepositState>,
    current: &[Entry],
    tip: u32,
    depth: u32,
) -> Vec<DepositChange> {
    diff_deposits_with(tracked, &std::collections::HashSet::new(), current, tip, depth, false)
}

/// As [`diff_deposits`], also reporting mempool deposits when `mempool` is
/// set: `pending` holds those already reported as pending.
pub fn diff_deposits_with(
    tracked: &HashMap<DepositKey, DepositState>,
    pending: &std::collections::HashSet<DepositKey>,
    current: &[Entry],
    tip: u32,
    depth: u32,
    mempool: bool,
) -> Vec<DepositChange> {
    let mut changes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut still_pending = std::collections::HashSet::new();
    let mut new_pending = Vec::new();
    for e in current.iter().filter(|e| matches!(e.category, "receive" | "generate")) {
        let Some(h) = e.mined_height else {
            if mempool && !e.expired {
                let key = DepositKey { txid: e.txid.clone(), pool: e.pool.to_string(), vout: e.vout };
                // A tracked deposit back in the mempool (a reorg) is reported
                // reversed below and pending again in the same pass.
                if !pending.contains(&key) {
                    new_pending.push(e);
                }
                still_pending.insert(key);
            }
            continue;
        };
        let key = DepositKey { txid: e.txid.clone(), pool: e.pool.to_string(), vout: e.vout };
        seen.insert(key.clone());
        let confirmations = tip.saturating_sub(h) + 1;
        let needed = if e.coinbase { depth.max(COINBASE_MATURITY) } else { depth };
        match tracked.get(&key) {
            None => {
                changes.push(DepositChange::Detected(e.clone()));
                if confirmations >= needed {
                    changes.push(DepositChange::Confirmed(e.clone()));
                }
            }
            Some(s) if !s.confirmed && confirmations >= needed => changes.push(DepositChange::Confirmed(e.clone())),
            Some(_) => {}
        }
    }
    let mut gone: Vec<&DepositKey> = tracked.keys().filter(|k| !seen.contains(*k)).collect();
    gone.sort();
    changes.extend(gone.into_iter().map(|k| DepositChange::Reversed(k.clone())));
    // After the reversals, so a reorged deposit reads reversed, then pending.
    // (A mined copy of the same output wins: it is tracked, not pending.)
    changes.extend(
        new_pending
            .into_iter()
            .filter(|e| !seen.contains(&DepositKey { txid: e.txid.clone(), pool: e.pool.to_string(), vout: e.vout }))
            .map(|e| DepositChange::Pending(e.clone())),
    );
    // Pending deposits that are neither still in the mempool nor mined.
    let mut dropped: Vec<&DepositKey> =
        pending.iter().filter(|k| !still_pending.contains(*k) && !seen.contains(*k)).collect();
    dropped.sort();
    changes.extend(dropped.into_iter().map(|k| DepositChange::Dropped(k.clone())));
    changes
}

/// What the tracker remembers about one coinbase output of the wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinbaseRow {
    pub key: DepositKey,
    pub height: u32,
    pub amount_zat: i64,
    pub address: Option<String>,
    pub block_time: Option<i64>,
    /// `immature`, `matured` or `orphaned`.
    pub state: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CoinbaseChange {
    /// Mined, not spendable yet.
    Found(Entry),
    /// 100 confirmations: spendable.
    Matured(Entry),
    /// Its block left the chain.
    Orphaned(DepositKey),
}

/// Compare the coinbase outputs the wallet shows now with what was reported.
///
/// A tracked reward that is no longer mined was orphaned with its block; it
/// stays in the tracker (for reports) as orphaned, and is found again if it is
/// mined again. A reward first seen already 100 deep is found and matured in
/// the same pass.
pub fn diff_coinbase(tracked: &HashMap<DepositKey, CoinbaseRow>, current: &[Entry], tip: u32) -> Vec<CoinbaseChange> {
    let mut changes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for e in current.iter().filter(|e| e.category == "generate" && e.coinbase) {
        let Some(h) = e.mined_height else { continue };
        let key = DepositKey { txid: e.txid.clone(), pool: e.pool.to_string(), vout: e.vout };
        seen.insert(key.clone());
        let mature = tip.saturating_sub(h) + 1 >= COINBASE_MATURITY;
        match tracked.get(&key).map(|r| r.state.as_str()) {
            None | Some("orphaned") => {
                changes.push(CoinbaseChange::Found(e.clone()));
                if mature {
                    changes.push(CoinbaseChange::Matured(e.clone()));
                }
            }
            Some("immature") if mature => changes.push(CoinbaseChange::Matured(e.clone())),
            Some(_) => {}
        }
    }
    let mut gone: Vec<&DepositKey> =
        tracked.values().filter(|r| r.state != "orphaned" && !seen.contains(&r.key)).map(|r| &r.key).collect();
    gone.sort();
    changes.extend(gone.into_iter().map(|k| CoinbaseChange::Orphaned(k.clone())));
    changes
}

impl EventDb {
    /// Open (and create or upgrade) the event log. Several processes or
    /// wallets may open one log at once: switching it to WAL and upgrading
    /// its tables can then meet `SQLITE_BUSY` that the busy timeout does not
    /// cover (a lock upgrade), so the whole opening, which only creates what
    /// is missing, is tried again.
    pub fn open(path: &Path) -> Result<Self> {
        crate::wallet::retry_busy(|e: &anyhow::Error| format!("{e:#}"), || Self::open_once(path))
    }

    fn open_once(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        // No wallet data in temporary files outside the data directory.
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                txid TEXT NOT NULL,
                payload TEXT NOT NULL,
                created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS deposit_tracker (
                txid TEXT NOT NULL,
                pool TEXT NOT NULL,
                vout INTEGER NOT NULL,
                confirmed INTEGER NOT NULL,
                PRIMARY KEY (txid, pool, vout)
             );
             CREATE TABLE IF NOT EXISTS pending_deposits (
                txid TEXT NOT NULL,
                pool TEXT NOT NULL,
                vout INTEGER NOT NULL,
                PRIMARY KEY (txid, pool, vout)
             );
             CREATE TABLE IF NOT EXISTS coinbase_tracker (
                txid TEXT NOT NULL,
                pool TEXT NOT NULL,
                vout INTEGER NOT NULL,
                height INTEGER NOT NULL,
                amount_zat INTEGER NOT NULL,
                address TEXT,
                block_time INTEGER,
                state TEXT NOT NULL CHECK (state IN ('immature','matured','orphaned')),
                PRIMARY KEY (txid, pool, vout)
             );
             CREATE TABLE IF NOT EXISTS withdrawal_tracker (
                txid TEXT PRIMARY KEY,
                outcome TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS deliveries (
                target TEXT PRIMARY KEY,
                last_event_id INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
             );
             CREATE TABLE IF NOT EXISTS scan_state (
                key TEXT PRIMARY KEY,
                value INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS coinbase_tracker_height ON coinbase_tracker(height);",
        )?;
        // Trackers made before incremental scans: deposits get the height
        // they were mined at (filled in by the next full scan, which runs
        // because such a database has no scan cursor yet).
        let has_height: bool =
            conn.prepare("SELECT 1 FROM pragma_table_info('deposit_tracker') WHERE name = 'height'")?.exists([])?;
        if !has_height
            && let Err(e) = conn.execute_batch("ALTER TABLE deposit_tracker ADD COLUMN height INTEGER")
            // Another process opening the same log added it first.
            && !e.to_string().contains("duplicate column")
        {
            return Err(e.into());
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS deposit_tracker_height ON deposit_tracker(height);
             CREATE INDEX IF NOT EXISTS deposit_tracker_open ON deposit_tracker(height) WHERE confirmed = 0;
             CREATE INDEX IF NOT EXISTS coinbase_tracker_open ON coinbase_tracker(height) WHERE state = 'immature';",
        )?;
        Ok(Self { conn })
    }

    #[cfg(test)]
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Where the last event scan left off, or `None` when the next scan must
    /// read the whole history: no scan recorded yet, or deposits tracked
    /// before heights were recorded (an event log from an older zipherd).
    pub fn scan_start(&self) -> Result<Option<ScanStart>> {
        let unknown: bool =
            self.conn.prepare("SELECT 1 FROM deposit_tracker WHERE height IS NULL LIMIT 1")?.exists([])?;
        if unknown {
            return Ok(None);
        }
        let get = |key: &str| -> Result<Option<i64>> {
            Ok(self.conn.query_row("SELECT value FROM scan_state WHERE key = ?1", [key], |r| r.get(0)).optional()?)
        };
        let (Some(cursor), Some(token)) = (get("cursor")?, get("token")?) else { return Ok(None) };
        // Both use the partial indexes on open rows.
        let deposit: Option<u32> =
            self.conn.query_row("SELECT MIN(height) FROM deposit_tracker WHERE confirmed = 0", [], |r| r.get(0))?;
        let coinbase: Option<u32> =
            self.conn
                .query_row("SELECT MIN(height) FROM coinbase_tracker WHERE state = 'immature'", [], |r| r.get(0))?;
        let open_from = match (deposit, coinbase) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Ok(Some(ScanStart { cursor: u32::try_from(cursor)?, token, open_from }))
    }

    /// Record where an event scan left off, and the wallet store it read.
    pub fn set_scan_cursor(&self, height: u32, token: i64) -> Result<()> {
        let mut set = self.conn.prepare_cached(
            "INSERT INTO scan_state (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )?;
        set.execute(params!["cursor", height])?;
        set.execute(params!["token", token])?;
        Ok(())
    }

    /// Tracked deposits that a scan of the history above `floor` must see:
    /// those mined above `floor`, and those with a key in `keys` (outputs
    /// the scan sees, wherever the tracker last saw them mined). With the
    /// height each was last seen mined at.
    pub fn tracked_deposits_above(
        &self,
        floor: u32,
        keys: &[DepositKey],
    ) -> Result<(TrackedDeposits, HashMap<DepositKey, Option<u32>>)> {
        let mut tracked = HashMap::new();
        let mut heights = HashMap::new();
        let row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<(DepositKey, bool, Option<u32>)> {
            Ok((DepositKey { txid: r.get(0)?, pool: r.get(1)?, vout: r.get(2)? }, r.get(3)?, r.get(4)?))
        };
        let mut add = |(key, confirmed, height): (DepositKey, bool, Option<u32>)| {
            heights.insert(key.clone(), height);
            tracked.insert(key.clone(), DepositState { key, confirmed });
        };
        let mut above =
            self.conn.prepare("SELECT txid, pool, vout, confirmed, height FROM deposit_tracker WHERE height > ?1")?;
        for r in above.query_map(params![floor], row)? {
            add(r?);
        }
        let mut one = self.conn.prepare_cached(
            "SELECT txid, pool, vout, confirmed, height FROM deposit_tracker WHERE txid = ?1 AND pool = ?2 AND vout = ?3",
        )?;
        for k in keys {
            if let Some(r) = one.query_row(params![k.txid, k.pool, k.vout], row).optional()? {
                add(r);
            }
        }
        Ok((tracked, heights))
    }

    /// Every tracked deposit with the height it was last seen mined at.
    pub fn tracked_deposit_heights(&self) -> Result<HashMap<DepositKey, Option<u32>>> {
        let mut stmt = self.conn.prepare("SELECT txid, pool, vout, height FROM deposit_tracker")?;
        let rows =
            stmt.query_map([], |r| Ok((DepositKey { txid: r.get(0)?, pool: r.get(1)?, vout: r.get(2)? }, r.get(3)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn tracked_deposits(&self) -> Result<HashMap<DepositKey, DepositState>> {
        let mut stmt = self.conn.prepare("SELECT txid, pool, vout, confirmed FROM deposit_tracker")?;
        let rows = stmt.query_map([], |r| {
            let key = DepositKey { txid: r.get(0)?, pool: r.get(1)?, vout: r.get(2)? };
            Ok((key.clone(), DepositState { key, confirmed: r.get(3)? }))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Deposits reported as pending (in the mempool) and not mined yet.
    pub fn pending_deposits(&self) -> Result<std::collections::HashSet<DepositKey>> {
        let mut stmt = self.conn.prepare("SELECT txid, pool, vout FROM pending_deposits")?;
        let rows = stmt.query_map([], |r| Ok(DepositKey { txid: r.get(0)?, pool: r.get(1)?, vout: r.get(2)? }))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Apply deposit changes and append their events atomically.
    #[cfg(test)]
    pub fn apply_deposits(&mut self, changes: &[(DepositChange, Value)]) -> Result<Vec<i64>> {
        self.apply_deposits_moved(changes, &[])
    }

    /// As [`Self::apply_deposits`], also recording, in the same transaction,
    /// the height tracked deposits are now mined at (`moved`), so scans of
    /// recent history find them.
    pub fn apply_deposits_moved(
        &mut self,
        changes: &[(DepositChange, Value)],
        moved: &[(DepositKey, u32)],
    ) -> Result<Vec<i64>> {
        let tx = self.conn.transaction()?;
        {
            let mut upd = tx
                .prepare_cached("UPDATE deposit_tracker SET height = ?4 WHERE txid = ?1 AND pool = ?2 AND vout = ?3")?;
            for (k, h) in moved {
                upd.execute(params![k.txid, k.pool, k.vout, h])?;
            }
        }
        let mut ids = Vec::new();
        for (change, payload) in changes {
            let (kind, txid) = match change {
                DepositChange::Detected(e) => {
                    tx.execute(
                        "DELETE FROM pending_deposits WHERE txid = ?1 AND pool = ?2 AND vout = ?3",
                        params![e.txid, e.pool, e.vout],
                    )?;
                    tx.execute(
                        "INSERT INTO deposit_tracker (txid, pool, vout, confirmed, height) VALUES (?1, ?2, ?3, 0, ?4)
                         ON CONFLICT(txid, pool, vout) DO UPDATE SET height = excluded.height",
                        params![e.txid, e.pool, e.vout, e.mined_height],
                    )?;
                    ("deposit.detected", e.txid.clone())
                }
                DepositChange::Confirmed(e) => {
                    tx.execute(
                        "UPDATE deposit_tracker SET confirmed = 1 WHERE txid = ?1 AND pool = ?2 AND vout = ?3",
                        params![e.txid, e.pool, e.vout],
                    )?;
                    ("deposit.confirmed", e.txid.clone())
                }
                DepositChange::Pending(e) => {
                    tx.execute(
                        "INSERT OR IGNORE INTO pending_deposits (txid, pool, vout) VALUES (?1, ?2, ?3)",
                        params![e.txid, e.pool, e.vout],
                    )?;
                    ("deposit.pending", e.txid.clone())
                }
                DepositChange::Dropped(k) => {
                    tx.execute(
                        "DELETE FROM pending_deposits WHERE txid = ?1 AND pool = ?2 AND vout = ?3",
                        params![k.txid, k.pool, k.vout],
                    )?;
                    ("deposit.dropped", k.txid.clone())
                }
                DepositChange::Reversed(k) => {
                    tx.execute(
                        "DELETE FROM deposit_tracker WHERE txid = ?1 AND pool = ?2 AND vout = ?3",
                        params![k.txid, k.pool, k.vout],
                    )?;
                    ("deposit.reversed", k.txid.clone())
                }
            };
            ids.push(insert_event(&tx, kind, &txid, payload)?);
        }
        tx.commit()?;
        Ok(ids)
    }

    /// Every coinbase output reported so far, orphaned ones included.
    pub fn tracked_coinbase(&self) -> Result<HashMap<DepositKey, CoinbaseRow>> {
        let mut stmt = self
            .conn
            .prepare("SELECT txid, pool, vout, height, amount_zat, address, block_time, state FROM coinbase_tracker")?;
        let rows = stmt.query_map([], |r| {
            let key = DepositKey { txid: r.get(0)?, pool: r.get(1)?, vout: r.get(2)? };
            Ok((
                key.clone(),
                CoinbaseRow {
                    key,
                    height: r.get(3)?,
                    amount_zat: r.get(4)?,
                    address: r.get(5)?,
                    block_time: r.get(6)?,
                    state: r.get(7)?,
                },
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Tracked coinbase outputs a scan of the history above `floor` must
    /// see: those mined above `floor`, and those with a key in `keys`.
    pub fn tracked_coinbase_above(&self, floor: u32, keys: &[DepositKey]) -> Result<HashMap<DepositKey, CoinbaseRow>> {
        let row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<CoinbaseRow> {
            Ok(CoinbaseRow {
                key: DepositKey { txid: r.get(0)?, pool: r.get(1)?, vout: r.get(2)? },
                height: r.get(3)?,
                amount_zat: r.get(4)?,
                address: r.get(5)?,
                block_time: r.get(6)?,
                state: r.get(7)?,
            })
        };
        const COLS: &str =
            "SELECT txid, pool, vout, height, amount_zat, address, block_time, state FROM coinbase_tracker";
        let mut out = HashMap::new();
        let mut above = self.conn.prepare(&format!("{COLS} WHERE height > ?1"))?;
        for r in above.query_map(params![floor], row)? {
            let r = r?;
            out.insert(r.key.clone(), r);
        }
        let mut one = self.conn.prepare_cached(&format!("{COLS} WHERE txid = ?1 AND pool = ?2 AND vout = ?3"))?;
        for k in keys {
            if let Some(r) = one.query_row(params![k.txid, k.pool, k.vout], row).optional()? {
                out.insert(r.key.clone(), r);
            }
        }
        Ok(out)
    }

    /// Apply coinbase changes and append their events atomically.
    pub fn apply_coinbase(&mut self, changes: &[(CoinbaseChange, Value)]) -> Result<Vec<i64>> {
        let tx = self.conn.transaction()?;
        let mut ids = Vec::new();
        for (change, payload) in changes {
            let (kind, txid) = match change {
                CoinbaseChange::Found(e) => {
                    tx.execute(
                        "INSERT INTO coinbase_tracker (txid, pool, vout, height, amount_zat, address, block_time, state)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'immature')
                         ON CONFLICT(txid, pool, vout) DO UPDATE SET height = excluded.height,
                            amount_zat = excluded.amount_zat, address = excluded.address,
                            block_time = excluded.block_time, state = 'immature'",
                        params![e.txid, e.pool, e.vout, e.mined_height, e.amount_zat, e.address, e.block_time],
                    )?;
                    ("coinbase.found", e.txid.clone())
                }
                CoinbaseChange::Matured(e) => {
                    tx.execute(
                        "UPDATE coinbase_tracker SET state = 'matured' WHERE txid = ?1 AND pool = ?2 AND vout = ?3",
                        params![e.txid, e.pool, e.vout],
                    )?;
                    ("coinbase.matured", e.txid.clone())
                }
                CoinbaseChange::Orphaned(k) => {
                    tx.execute(
                        "UPDATE coinbase_tracker SET state = 'orphaned' WHERE txid = ?1 AND pool = ?2 AND vout = ?3",
                        params![k.txid, k.pool, k.vout],
                    )?;
                    ("coinbase.orphaned", k.txid.clone())
                }
            };
            ids.push(insert_event(&tx, kind, &txid, payload)?);
        }
        tx.commit()?;
        Ok(ids)
    }

    /// Record a withdrawal outcome once; returns the new event id if it is new.
    pub fn withdrawal_outcome(&mut self, txid: &str, outcome: &'static str, payload: &Value) -> Result<Option<i64>> {
        let tx = self.conn.transaction()?;
        let existing: Option<String> = tx
            .query_row("SELECT outcome FROM withdrawal_tracker WHERE txid = ?1", params![txid], |r| r.get(0))
            .optional()?;
        if existing.as_deref() == Some(outcome) {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO withdrawal_tracker (txid, outcome) VALUES (?1, ?2)
             ON CONFLICT(txid) DO UPDATE SET outcome = excluded.outcome",
            params![txid, outcome],
        )?;
        let id = insert_event(&tx, outcome, txid, payload)?;
        tx.commit()?;
        Ok(Some(id))
    }

    /// Events after `after_id`, oldest first.
    pub fn list(&self, after_id: i64, limit: usize) -> Result<Vec<(i64, Value)>> {
        let mut stmt = self.conn.prepare("SELECT id, payload FROM events WHERE id > ?1 ORDER BY id LIMIT ?2")?;
        let rows =
            stmt.query_map(params![after_id, limit as i64], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        rows.map(|r| {
            let (id, p) = r?;
            Ok((id, serde_json::from_str(&p)?))
        })
        .collect()
    }

    pub fn last_id(&self) -> Result<i64> {
        // The highest id ever given (ids are never reused), also once old
        // events were deleted (`prune`).
        Ok(self.conn.query_row(
            "SELECT MAX(COALESCE((SELECT MAX(id) FROM events), 0),
                        COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'events'), 0))",
            [],
            |r| r.get(0),
        )?)
    }

    /// Delete events older than `days` days that every delivery target
    /// (webhook, walletnotify) has delivered; with no target, by age alone.
    /// Ids are never reused, so delivery cursors and `zipherd_listevents`
    /// paging (`after_id`) go on as before; deleted events are just no longer
    /// listed. In batches. The number deleted.
    pub fn prune(&self, days: u32) -> Result<usize> {
        let cutoff =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
                - i64::from(days) * 86_400;
        let delivered: i64 = self.conn.query_row(
            "SELECT COALESCE((SELECT MIN(last_event_id) FROM deliveries), (SELECT COALESCE(MAX(id), 0) FROM events))",
            [],
            |r| r.get(0),
        )?;
        let mut deleted = 0;
        loop {
            let n = self.conn.execute(
                "DELETE FROM events WHERE id IN
                   (SELECT id FROM events WHERE id <= ?1 AND created_at < ?2 ORDER BY id LIMIT 10000)",
                params![delivered, cutoff],
            )?;
            deleted += n;
            if n == 0 {
                return Ok(deleted);
            }
        }
    }

    /// Delivery cursor for a target (`webhook`, `walletnotify`). New targets
    /// start at the current end, so enabling one does not replay history.
    pub fn cursor(&self, target: &str) -> Result<(i64, u32, i64)> {
        let row: Option<(i64, u32, i64)> = self
            .conn
            .query_row(
                "SELECT last_event_id, attempts, next_attempt_at FROM deliveries WHERE target = ?1",
                params![target],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match row {
            Some(r) => Ok(r),
            None => {
                let last = self.last_id()?;
                self.conn
                    .execute("INSERT INTO deliveries (target, last_event_id) VALUES (?1, ?2)", params![target, last])?;
                Ok((last, 0, 0))
            }
        }
    }

    pub fn delivered(&self, target: &str, event_id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE deliveries SET last_event_id = ?2, attempts = 0, next_attempt_at = 0, last_error = NULL
             WHERE target = ?1",
            params![target, event_id],
        )?;
        Ok(())
    }

    pub fn delivery_failed(&self, target: &str, error: &str) -> Result<()> {
        // Exponential backoff: 5 s doubling to 1 h.
        self.conn.execute(
            "UPDATE deliveries SET attempts = attempts + 1, last_error = ?2,
                next_attempt_at = unixepoch() + MIN(3600, 5 * (1 << MIN(attempts, 10)))
             WHERE target = ?1",
            params![target, error],
        )?;
        Ok(())
    }

    pub fn delivery_status(&self) -> Result<Vec<Value>> {
        let mut stmt =
            self.conn.prepare("SELECT target, last_event_id, attempts, next_attempt_at, last_error FROM deliveries")?;
        let rows = stmt.query_map([], |r| {
            Ok(json!({
                "target": r.get::<_, String>(0)?,
                "last_delivered_id": r.get::<_, i64>(1)?,
                "failed_attempts": r.get::<_, u32>(2)?,
                "next_attempt_at": r.get::<_, i64>(3)?,
                "last_error": r.get::<_, Option<String>>(4)?,
            }))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

fn insert_event(tx: &rusqlite::Transaction<'_>, kind: &str, txid: &str, payload: &Value) -> Result<i64> {
    tx.execute(
        "INSERT INTO events (kind, txid, payload, created_at) VALUES (?1, ?2, '{}', unixepoch())",
        params![kind, txid],
    )?;
    let id = tx.last_insert_rowid();
    // The stored payload carries its own id and type, so it is self-describing.
    let mut p = payload.clone();
    if let Some(o) = p.as_object_mut() {
        o.insert("id".into(), json!(id));
        o.insert("type".into(), json!(kind));
    }
    tx.execute("UPDATE events SET payload = ?2 WHERE id = ?1", params![id, p.to_string()])?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `events_retention_days`: only events older than it and delivered to
    /// every target go; ids are never given again, so cursors, a new
    /// target's start and `after_id` paging carry on.
    #[test]
    fn old_delivered_events_are_deleted_and_ids_carry_on() {
        let dir = tempfile::tempdir().unwrap();
        let mut ev = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
        ev.cursor("webhook").unwrap();
        for i in 0..10 {
            let txid = format!("{i:064x}");
            ev.withdrawal_outcome(&txid, "withdrawal.final_paid", &json!({"txid": txid})).unwrap();
        }
        // Six are 100 days old, four recent; the webhook delivered the first eight.
        ev.conn.execute("UPDATE events SET created_at = created_at - 100 * 86400 WHERE id <= 6", []).unwrap();
        ev.delivered("webhook", 8).unwrap();
        assert_eq!(ev.prune(200).unwrap(), 0, "none that old");
        assert_eq!(ev.prune(30).unwrap(), 6);
        assert_eq!(ev.list(0, 100).unwrap().iter().map(|e| e.0).collect::<Vec<_>>(), (7..=10).collect::<Vec<_>>());
        assert_eq!(ev.list(5, 2).unwrap().iter().map(|e| e.0).collect::<Vec<_>>(), vec![7, 8], "paging");
        // Undelivered events stay however old.
        ev.conn.execute("UPDATE events SET created_at = created_at - 100 * 86400", []).unwrap();
        assert_eq!(ev.prune(30).unwrap(), 2, "7 and 8, delivered; 9 and 10 wait for the webhook");
        // Ids go on after the highest ever given, also once deleted.
        ev.delivered("webhook", 10).unwrap();
        assert_eq!(ev.prune(30).unwrap(), 2);
        assert_eq!(ev.last_id().unwrap(), 10);
        let id = ev.withdrawal_outcome(&"ab".repeat(32), "withdrawal.final_paid", &json!({})).unwrap();
        assert_eq!(id, Some(11));
        assert_eq!(ev.cursor("walletnotify").unwrap().0, 11, "a new target starts at the end");
    }

    fn entry(txid: &str, mined: Option<u32>, coinbase: bool) -> Entry {
        Entry {
            txid: txid.into(),
            mined_height: mined,
            block_time: None,
            expired: false,
            coinbase,
            category: if coinbase { "generate" } else { "receive" },
            address: Some("utest1x".into()),
            amount_zat: 5,
            fee_zat: None,
            vout: 0,
            pool: "orchard",
            memo: None,
            meta: Default::default(),
        }
    }

    fn key(txid: &str) -> DepositKey {
        DepositKey { txid: txid.into(), pool: "orchard".into(), vout: 0 }
    }

    fn tracked(items: &[(&str, bool)]) -> HashMap<DepositKey, DepositState> {
        items.iter().map(|(t, c)| (key(t), DepositState { key: key(t), confirmed: *c })).collect()
    }

    #[test]
    fn detect_then_confirm_at_depth() {
        let cur = [entry("a", Some(100), false)];
        assert_eq!(diff_deposits(&tracked(&[]), &cur, 100, 10), vec![DepositChange::Detected(cur[0].clone())]);
        assert!(diff_deposits(&tracked(&[("a", false)]), &cur, 108, 10).is_empty());
        assert_eq!(
            diff_deposits(&tracked(&[("a", false)]), &cur, 109, 10),
            vec![DepositChange::Confirmed(cur[0].clone())]
        );
        assert!(diff_deposits(&tracked(&[("a", true)]), &cur, 500, 10).is_empty());
    }

    #[test]
    fn deep_first_sighting_emits_both() {
        let cur = [entry("a", Some(100), false)];
        let c = diff_deposits(&tracked(&[]), &cur, 200, 10);
        assert_eq!(c, vec![DepositChange::Detected(cur[0].clone()), DepositChange::Confirmed(cur[0].clone())]);
    }

    #[test]
    fn unmined_and_sends_are_ignored() {
        let mut send = entry("s", Some(100), false);
        send.category = "send";
        let cur = [entry("m", None, false), send];
        assert!(diff_deposits(&tracked(&[]), &cur, 200, 10).is_empty());
    }

    #[test]
    fn reorged_deposit_is_reversed_whether_unmined_or_gone() {
        let cur = [entry("a", None, false)];
        assert_eq!(diff_deposits(&tracked(&[("a", true)]), &cur, 200, 10), vec![DepositChange::Reversed(key("a"))]);
        assert_eq!(diff_deposits(&tracked(&[("b", false)]), &[], 200, 10), vec![DepositChange::Reversed(key("b"))]);
    }

    #[test]
    fn a_deposit_reorged_back_to_the_mempool_is_reversed_then_pending_in_one_pass() {
        // Found by the property test: the pending event used to wait a pass.
        let unmined = entry("a", None, false);
        let none = std::collections::HashSet::new();
        assert_eq!(
            diff_deposits_with(&tracked(&[("a", true)]), &none, std::slice::from_ref(&unmined), 200, 10, true),
            vec![DepositChange::Reversed(key("a")), DepositChange::Pending(unmined)]
        );
    }

    #[test]
    fn mempool_deposits_are_pending_then_detected_or_dropped() {
        let unmined = entry("p", None, false);
        let none = std::collections::HashSet::new();
        // Off: mempool deposits are ignored, as before.
        assert!(diff_deposits_with(&tracked(&[]), &none, std::slice::from_ref(&unmined), 100, 10, false).is_empty());
        // On: reported once as pending.
        assert_eq!(
            diff_deposits_with(&tracked(&[]), &none, std::slice::from_ref(&unmined), 100, 10, true),
            vec![DepositChange::Pending(unmined.clone())]
        );
        let pending: std::collections::HashSet<_> = [key("p")].into();
        assert!(diff_deposits_with(&tracked(&[]), &pending, std::slice::from_ref(&unmined), 101, 10, true).is_empty());
        // Mined: continues as detected, not dropped.
        let mined = entry("p", Some(102), false);
        assert_eq!(
            diff_deposits_with(&tracked(&[]), &pending, std::slice::from_ref(&mined), 102, 10, true),
            vec![DepositChange::Detected(mined)]
        );
        // Gone without being mined: dropped.
        assert_eq!(
            diff_deposits_with(&tracked(&[]), &pending, &[], 103, 10, true),
            vec![DepositChange::Dropped(key("p"))]
        );
        // Expired unmined entries are not pending.
        let expired = Entry { expired: true, ..entry("q", None, false) };
        assert!(diff_deposits_with(&tracked(&[]), &none, &[expired], 104, 10, true).is_empty());
    }

    #[test]
    fn pending_events_are_stored_and_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = EventDb::open(&dir.path().join("events.sqlite")).unwrap();
        let e = entry("p", None, false);
        db.apply_deposits(&[(DepositChange::Pending(e.clone()), json!({"n": 1}))]).unwrap();
        assert_eq!(db.pending_deposits().unwrap().len(), 1);
        let m = entry("p", Some(5), false);
        db.apply_deposits(&[(DepositChange::Detected(m), json!({"n": 2}))]).unwrap();
        assert!(db.pending_deposits().unwrap().is_empty());
        assert_eq!(db.tracked_deposits().unwrap().len(), 1);
        let kinds: Vec<String> = db.list(0, 10).unwrap().into_iter().map(|(_, p)| p["n"].to_string()).collect();
        assert_eq!(kinds, vec!["1", "2"]);
    }

    #[test]
    fn coinbase_needs_maturity() {
        let cur = [entry("c", Some(100), true)];
        assert_eq!(diff_deposits(&tracked(&[("c", false)]), &cur, 150, 10), vec![]);
        assert_eq!(
            diff_deposits(&tracked(&[("c", false)]), &cur, 199, 10),
            vec![DepositChange::Confirmed(cur[0].clone())]
        );
    }

    #[test]
    fn coinbase_is_found_matures_and_can_be_orphaned_and_found_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = EventDb::open(&dir.path().join("e.sqlite")).unwrap();
        let cb = entry("c", Some(100), true);
        let pass = |db: &mut EventDb, cur: &[Entry], tip: u32| {
            let changes = diff_coinbase(&db.tracked_coinbase().unwrap(), cur, tip);
            let p: Vec<_> = changes.iter().cloned().map(|c| (c, json!({}))).collect();
            db.apply_coinbase(&p).unwrap();
            changes
        };
        assert_eq!(pass(&mut db, std::slice::from_ref(&cb), 100), vec![CoinbaseChange::Found(cb.clone())]);
        assert!(pass(&mut db, std::slice::from_ref(&cb), 198).is_empty());
        assert_eq!(pass(&mut db, std::slice::from_ref(&cb), 199), vec![CoinbaseChange::Matured(cb.clone())]);
        assert!(pass(&mut db, std::slice::from_ref(&cb), 300).is_empty());
        // Deposits and sends are not coinbase.
        assert!(pass(&mut db, &[cb.clone(), entry("d", Some(150), false)], 300).is_empty());
        // Its block leaves the chain: orphaned once, kept for reports.
        assert_eq!(pass(&mut db, &[], 300), vec![CoinbaseChange::Orphaned(key("c"))]);
        assert!(pass(&mut db, &[], 301).is_empty());
        assert_eq!(db.tracked_coinbase().unwrap()[&key("c")].state, "orphaned");
        // Mined again (deep at once): found and matured in one pass.
        let again = entry("c", Some(150), true);
        assert_eq!(
            pass(&mut db, std::slice::from_ref(&again), 400),
            vec![CoinbaseChange::Found(again.clone()), CoinbaseChange::Matured(again)]
        );
        let kinds: Vec<String> =
            db.list(0, 10).unwrap().into_iter().map(|(_, p)| p["type"].as_str().unwrap().to_string()).collect();
        assert_eq!(
            kinds,
            ["coinbase.found", "coinbase.matured", "coinbase.orphaned", "coinbase.found", "coinbase.matured"]
        );
    }

    #[test]
    fn event_log_is_ordered_durable_and_cursored() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = EventDb::open(&dir.path().join("e.sqlite")).unwrap();
        let e = entry("a", Some(1), false);
        let ids = db
            .apply_deposits(&[
                (DepositChange::Detected(e.clone()), json!({"txid": "a"})),
                (DepositChange::Confirmed(e), json!({"txid": "a"})),
            ])
            .unwrap();
        assert_eq!(ids, vec![1, 2]);
        assert!(db.tracked_deposits().unwrap()[&key("a")].confirmed);
        let listed = db.list(0, 10).unwrap();
        assert_eq!(listed[1].1["type"], json!("deposit.confirmed"));
        assert_eq!(listed[1].1["id"], json!(2));
        assert_eq!(db.list(1, 10).unwrap().len(), 1);

        // A new target starts at the end (no replay of history).
        assert_eq!(db.cursor("webhook").unwrap().0, 2);
        db.apply_deposits(&[(DepositChange::Reversed(key("a")), json!({"txid": "a"}))]).unwrap();
        assert!(db.tracked_deposits().unwrap().is_empty());
        db.delivery_failed("webhook", "down").unwrap();
        assert_eq!(db.cursor("webhook").unwrap().1, 1);
        db.delivered("webhook", 3).unwrap();
        assert_eq!(db.cursor("webhook").unwrap(), (3, 0, 0));

        assert!(db.withdrawal_outcome("w", "withdrawal.final_paid", &json!({})).unwrap().is_some());
        assert!(db.withdrawal_outcome("w", "withdrawal.final_paid", &json!({})).unwrap().is_none());
    }
}
