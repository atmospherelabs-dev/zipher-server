//! zipherd's own state, kept apart from the SDK's wallet database:
//! idempotency keys for withdrawals and the lifecycle of every transaction
//! zipherd signs.
//!
//! A send is recorded as `prepared` (signed, raw bytes saved) *before* the
//! wallet commits it, so no crash can lose a transaction the wallet knows
//! about. Its state then moves:
//!
//! ```text
//! prepared ──wallet commit──▶ pending ──node accepts──▶ accepted ──mined──▶ mined
//!     │                         ▲  │                       │                 │
//!     └─crash/failure──▶ abandoned  └──────── reorg ◀───────┴─────────────────┘
//! pending/accepted ──tip > expiry + margin, never mined──▶ expired
//! pending/accepted ──node: unknown anchor, not in its mempool──▶ invalid
//! ```
//!
//! A node rejection is never final: lightwalletd can report an error for a
//! transaction that did reach a mempool, so the send stays unresolved and is
//! rebroadcast until it is mined or provably expired. Only then does its
//! idempotency key resolve (`done` or `failed`), which is what tells a client
//! it is safe to retry with a new key.
//!
//! One rejection is acted on: a node that does not know the transaction's
//! anchor (its block was reorged away) and does not hold the transaction in
//! its mempool. The send becomes `invalid`: it is no longer rebroadcast and its
//! inputs are released, but it is still watched until it expires, because a
//! reorg back could make it valid again. Its idempotency key stays in flight; a
//! retry with the same key builds a replacement that must spend at least one of
//! the same inputs, so at most one of the two can ever be mined. The key
//! resolves with whichever is mined, or fails once every transaction of the key
//! has expired.

use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

/// A PCZT this wallet created: (txid, expiry height, fee, state, created at).
pub type PcztRow = (String, u32, u64, String, i64);

/// Blocks past expiry (or below the tip, for mined) before an outcome is final.
pub const FINALITY_MARGIN: u32 = 10;

pub struct Store {
    conn: Connection,
    /// Sends left `prepared` by an earlier process. Only these are reconciled:
    /// a send of this process sits in `prepared` while its commit runs.
    interrupted: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyState {
    /// First use of this key: the caller must build the transaction.
    New,
    /// Mined at least [`FINALITY_MARGIN`] deep.
    Done { txid: String },
    /// Resolved as failed: nothing was or ever will be paid by this key.
    Failed { message: String, code: i64 },
    /// A transaction exists and is not settled yet.
    InFlight { txid: String, rejected: Option<String>, expiry_height: u32 },
    /// The key's transaction `txid` is `invalid` (rejected for an unknown
    /// anchor, in no mempool): the caller may build a replacement, which must
    /// spend at least one of its inputs. The key stays in flight meanwhile.
    Replace { txid: String },
    /// Another request with this key is building right now.
    Building,
    /// The key was used for a different request.
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsettled {
    pub txid: String,
    pub raw: Vec<u8>,
    pub expiry_height: u32,
    pub state: String,
    pub mined_height: Option<u32>,
    /// Seconds since the last broadcast attempt or state change.
    pub idle_secs: i64,
    pub attempts: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    pub txid: String,
    pub paid: bool,
    pub state: String,
    pub mined_height: Option<u32>,
    pub expiry_height: u32,
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendStatus {
    pub txid: String,
    pub state: String,
    pub expiry_height: u32,
    pub mined_height: Option<u32>,
    pub attempts: u32,
    pub rejected_reason: Option<String>,
    pub last_error: Option<String>,
    pub idempotency_key: Option<String>,
    /// The transaction that replaces this one (an `invalid` send's replacement).
    pub replaced_by: Option<String>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let created = !path.exists();
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        #[cfg(unix)]
        if created {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS idempotency_keys (
                key TEXT PRIMARY KEY,
                method TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('building','inflight','done','failed')),
                txid TEXT,
                error_code INTEGER,
                error_message TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sends (
                txid TEXT PRIMARY KEY,
                raw BLOB NOT NULL,
                expiry_height INTEGER NOT NULL,
                state TEXT NOT NULL
                    CHECK (state IN ('prepared','pending','accepted','mined','expired','abandoned','invalid')),
                mined_height INTEGER,
                attempts INTEGER NOT NULL DEFAULT 0,
                rejected_reason TEXT,
                last_error TEXT,
                idempotency_key TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS pczts (
                txid TEXT PRIMARY KEY,
                pczt BLOB NOT NULL,
                expiry_height INTEGER NOT NULL,
                fee_zat INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('open','sending','sent','abandoned')),
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
             );",
        )?;
        // A key still `building` was claimed by a process that stopped before
        // signing anything: nothing was sent, so it is free again.
        let freed = conn.execute("DELETE FROM idempotency_keys WHERE state = 'building'", [])?;
        if freed > 0 {
            tracing::warn!("released {freed} idempotency key(s) whose send was interrupted before signing");
        }
        // Tables made before the 'sending' state existed: rebuild with the
        // current states (same rows).
        let pczt_sql: String = conn
            .query_row("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'pczts'", [], |r| r.get(0))
            .unwrap_or_default();
        if !pczt_sql.contains("'sending'") {
            conn.execute_batch(
                "BEGIN;
                 ALTER TABLE pczts RENAME TO pczts_old;
                 CREATE TABLE pczts (
                    txid TEXT PRIMARY KEY,
                    pczt BLOB NOT NULL,
                    expiry_height INTEGER NOT NULL,
                    fee_zat INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK (state IN ('open','sending','sent','abandoned')),
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                 );
                 INSERT INTO pczts SELECT txid, pczt, expiry_height, fee_zat, state, created_at, updated_at FROM pczts_old;
                 DROP TABLE pczts_old;
                 COMMIT;",
            )?;
        }
        // Send tables made before the 'invalid' state existed: rebuild with the
        // current states (same rows).
        let sends_sql: String = conn
            .query_row("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'sends'", [], |r| r.get(0))
            .unwrap_or_default();
        if !sends_sql.contains("'invalid'") {
            conn.execute_batch(
                "BEGIN;
                 ALTER TABLE sends RENAME TO sends_old;
                 CREATE TABLE sends (
                    txid TEXT PRIMARY KEY,
                    raw BLOB NOT NULL,
                    expiry_height INTEGER NOT NULL,
                    state TEXT NOT NULL
                        CHECK (state IN ('prepared','pending','accepted','mined','expired','abandoned','invalid')),
                    mined_height INTEGER,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    rejected_reason TEXT,
                    last_error TEXT,
                    idempotency_key TEXT,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                 );
                 INSERT INTO sends SELECT txid, raw, expiry_height, state, mined_height, attempts, rejected_reason,
                    last_error, idempotency_key, created_at, updated_at FROM sends_old;
                 DROP TABLE sends_old;
                 COMMIT;",
            )?;
        }
        // The send an invalid one's replacement replaces.
        let has_replaces: bool =
            conn.prepare("SELECT 1 FROM pragma_table_info('sends') WHERE name = 'replaces'")?.exists([])?;
        if !has_replaces {
            conn.execute_batch("ALTER TABLE sends ADD COLUMN replaces TEXT")?;
        }
        // A PCZT whose send was interrupted: sent if the wallet recorded it,
        // otherwise still open.
        conn.execute(
            "UPDATE pczts SET state = CASE WHEN txid IN (SELECT txid FROM sends) THEN 'sent' ELSE 'open' END
             WHERE state = 'sending'",
            [],
        )?;
        let interrupted = {
            let mut stmt = conn.prepare("SELECT txid FROM sends WHERE state = 'prepared'")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        Ok(Self { conn, interrupted })
    }

    /// Keep the wallet's copy of an unsigned PCZT handed to a signer.
    pub fn save_pczt(&self, txid: &str, pczt: &[u8], expiry_height: u32, fee_zat: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO pczts(txid, pczt, expiry_height, fee_zat, state, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'open', unixepoch(), unixepoch())",
            params![txid, pczt, expiry_height, i64::try_from(fee_zat)?],
        )?;
        Ok(())
    }

    /// A PCZT this wallet created: its bytes, expiry height and state.
    pub fn pczt(&self, txid: &str) -> Result<Option<(Vec<u8>, u32, String)>> {
        Ok(self
            .conn
            .query_row("SELECT pczt, expiry_height, state FROM pczts WHERE txid = ?1", [txid], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?)
    }

    /// Claim an open PCZT for sending. `None` if it is not open (the caller
    /// reads its state); so a send and an abandon never both proceed.
    pub fn claim_pczt(&self, txid: &str) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE pczts SET state = 'sending', updated_at = unixepoch() WHERE txid = ?1 AND state = 'open'",
            [txid],
        )? == 1)
    }

    /// Open PCZTs that have not expired at `tip`.
    pub fn open_pczts(&self, tip: u32) -> Result<u32> {
        Ok(self.conn.query_row(
            "SELECT count(*) FROM pczts WHERE state IN ('open','sending') AND expiry_height > ?1",
            [tip],
            |r| r.get(0),
        )?)
    }

    /// Whether the wallet recorded `txid` as one of its sends.
    pub fn is_send(&self, txid: &str) -> Result<bool> {
        Ok(self.conn.query_row("SELECT count(*) FROM sends WHERE txid = ?1", [txid], |r| r.get::<_, i64>(0))? > 0)
    }

    pub fn set_pczt_state(&self, txid: &str, state: &str) -> Result<()> {
        self.conn
            .execute("UPDATE pczts SET state = ?2, updated_at = unixepoch() WHERE txid = ?1", params![txid, state])?;
        Ok(())
    }

    /// Every PCZT created, newest first.
    pub fn list_pczts(&self) -> Result<Vec<PcztRow>> {
        let mut q = self.conn.prepare(
            "SELECT txid, expiry_height, fee_zat, state, created_at FROM pczts ORDER BY created_at DESC, txid",
        )?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64, r.get(3)?, r.get(4)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Claim `key` for a request. Atomic: two claims cannot both see `New`.
    pub fn claim(&mut self, key: &str, method: &str, request_hash: &str) -> Result<KeyState> {
        let tx = self.conn.transaction()?;
        type Row = (String, String, String, Option<String>, Option<i64>, Option<String>);
        let existing: Option<Row> = tx
            .query_row(
                "SELECT method, request_hash, state, txid, error_code, error_message
                 FROM idempotency_keys WHERE key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        let state = match existing {
            None => {
                tx.execute(
                    "INSERT INTO idempotency_keys (key, method, request_hash, state, created_at, updated_at)
                     VALUES (?1, ?2, ?3, 'building', unixepoch(), unixepoch())",
                    params![key, method, request_hash],
                )?;
                KeyState::New
            }
            Some((m, h, ..)) if m != method || h != request_hash => KeyState::Conflict,
            Some((_, _, state, txid, code, message)) => match state.as_str() {
                "done" => KeyState::Done { txid: txid.unwrap_or_default() },
                "failed" => KeyState::Failed { message: message.unwrap_or_default(), code: code.unwrap_or(-4) },
                "inflight" => {
                    let txid = txid.unwrap_or_default();
                    let (rejected, expiry, send_state): (Option<String>, u32, String) = tx
                        .query_row(
                            "SELECT rejected_reason, expiry_height, state FROM sends WHERE txid = ?1",
                            params![txid],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?
                        .unwrap_or((None, 0, String::new()));
                    if send_state == "invalid" {
                        KeyState::Replace { txid }
                    } else {
                        KeyState::InFlight { txid, rejected, expiry_height: expiry }
                    }
                }
                _ => KeyState::Building,
            },
        };
        tx.commit()?;
        Ok(state)
    }

    /// Forget a key whose request failed before anything was signed, so the
    /// caller may retry it.
    pub fn release_key(&self, key: &str) -> Result<()> {
        self.conn.execute("DELETE FROM idempotency_keys WHERE key = ?1 AND state = 'building'", params![key])?;
        Ok(())
    }

    /// A signed transaction about to be committed to the wallet.
    pub fn record_prepared(&mut self, key: Option<&str>, txid: &str, raw: &[u8], expiry_height: u32) -> Result<()> {
        self.record_replacement(key, txid, raw, expiry_height, None)
    }

    /// [`Self::record_prepared`] for a transaction that replaces the invalid
    /// send `replaces` (and spends one of its inputs).
    pub fn record_replacement(
        &mut self,
        key: Option<&str>,
        txid: &str,
        raw: &[u8],
        expiry_height: u32,
        replaces: Option<&str>,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO sends (txid, raw, expiry_height, state, idempotency_key, replaces, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'prepared', ?4, ?5, unixepoch(), unixepoch())",
            params![txid, raw, expiry_height, key, replaces],
        )?;
        if let Some(k) = key {
            tx.execute(
                "UPDATE idempotency_keys SET state = 'inflight', txid = ?2, updated_at = unixepoch() WHERE key = ?1",
                params![k, txid],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The wallet committed the transaction: it must now reach the network.
    pub fn mark_committed(&self, txid: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE sends SET state = 'pending', updated_at = unixepoch() WHERE txid = ?1 AND state = 'prepared'",
            params![txid],
        )?;
        Ok(())
    }

    /// The wallet never committed the transaction and it was never broadcast:
    /// nothing was paid. The key is released so the same request can be retried,
    /// unless an earlier transaction of the key (one this one was to replace)
    /// is still unresolved: the key then follows that one again.
    pub fn abandon(&mut self, txid: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        let key: Option<Option<String>> = tx
            .query_row("SELECT idempotency_key FROM sends WHERE txid = ?1 AND state = 'prepared'", params![txid], |r| {
                r.get(0)
            })
            .optional()?;
        tx.execute(
            "UPDATE sends SET state = 'abandoned', updated_at = unixepoch() WHERE txid = ?1 AND state = 'prepared'",
            params![txid],
        )?;
        if let Some(Some(k)) = key {
            let earlier: Option<String> = tx
                .query_row(
                    "SELECT txid FROM sends WHERE idempotency_key = ?1 AND state NOT IN ('abandoned','expired')
                     ORDER BY created_at DESC, rowid DESC LIMIT 1",
                    params![k],
                    |r| r.get(0),
                )
                .optional()?;
            match earlier {
                Some(t) => {
                    tx.execute(
                        "UPDATE idempotency_keys SET state = 'inflight', txid = ?2, updated_at = unixepoch()
                         WHERE key = ?1",
                        params![k, t],
                    )?;
                }
                None => {
                    tx.execute("DELETE FROM idempotency_keys WHERE key = ?1", params![k])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The node rejected `txid` for an anchor it does not know and does not
    /// hold it: mark it `invalid` (no longer rebroadcast; still watched until
    /// it expires). Only a pending or accepted send changes; returns whether it did.
    pub fn mark_invalid(&self, txid: &str, reason: &str) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE sends SET state = 'invalid', rejected_reason = ?2, last_error = ?2, updated_at = unixepoch()
             WHERE txid = ?1 AND state IN ('pending','accepted')",
            params![txid, reason],
        )? == 1)
    }

    /// The raw bytes and state of a recorded send.
    pub fn send_raw(&self, txid: &str) -> Result<Option<(Vec<u8>, String)>> {
        Ok(self
            .conn
            .query_row("SELECT raw, state FROM sends WHERE txid = ?1", params![txid], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?)
    }

    /// Sends an earlier process left between signing and commit.
    pub fn prepared(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("SELECT txid FROM sends WHERE state = 'prepared'")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let now: Vec<String> = rows.collect::<rusqlite::Result<_>>()?;
        Ok(now.into_iter().filter(|t| self.interrupted.contains(t)).collect())
    }

    /// Record a broadcast attempt. Acceptance clears an earlier rejection;
    /// a rejection or transport error leaves the send unresolved.
    pub fn record_broadcast(
        &self,
        txid: &str,
        accepted: bool,
        rejected: Option<&str>,
        error: Option<&str>,
    ) -> Result<()> {
        if accepted {
            self.conn.execute(
                "UPDATE sends SET state = CASE WHEN state = 'pending' THEN 'accepted' ELSE state END,
                    rejected_reason = NULL, last_error = NULL, attempts = attempts + 1, updated_at = unixepoch()
                 WHERE txid = ?1",
                params![txid],
            )?;
        } else {
            self.conn.execute(
                "UPDATE sends SET rejected_reason = COALESCE(?2, rejected_reason), last_error = ?3,
                    attempts = attempts + 1, updated_at = unixepoch()
                 WHERE txid = ?1",
                params![txid, rejected, error.or(rejected)],
            )?;
        }
        Ok(())
    }

    /// Chain observation for one send.
    pub fn observe(&mut self, txid: &str, mined_height: Option<u32>, tip: u32) -> Result<()> {
        let tx = self.conn.transaction()?;
        let row: Option<(String, u32, Option<String>)> = tx
            .query_row("SELECT state, expiry_height, idempotency_key FROM sends WHERE txid = ?1", params![txid], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let Some((state, expiry, key)) = row else { return Ok(()) };
        match mined_height {
            Some(h) => {
                tx.execute(
                    "UPDATE sends SET state = 'mined', mined_height = ?2, rejected_reason = NULL, updated_at = unixepoch()
                     WHERE txid = ?1",
                    params![txid, h],
                )?;
                // The key follows the transaction that was mined (an invalid
                // send can be mined after all if a reorg brings its anchor back;
                // its replacement then never can be).
                if let Some(k) = &key {
                    let done = tip.saturating_sub(h) + 1 >= FINALITY_MARGIN;
                    tx.execute(
                        "UPDATE idempotency_keys SET txid = ?2,
                            state = CASE WHEN ?3 THEN 'done' ELSE state END, updated_at = unixepoch()
                         WHERE key = ?1 AND state != 'failed'",
                        params![k, txid, done],
                    )?;
                }
            }
            None if state == "mined" => {
                // Reorged out: back to the broadcast queue (the node dropped
                // it with the block; a rebroadcast puts it back in its mempool).
                tx.execute(
                    "UPDATE sends SET state = 'pending', mined_height = NULL, updated_at = unixepoch() WHERE txid = ?1",
                    params![txid],
                )?;
                if let Some(k) = &key {
                    tx.execute(
                        "UPDATE idempotency_keys SET state = 'inflight', updated_at = unixepoch() WHERE key = ?1",
                        params![k],
                    )?;
                }
            }
            None if expiry != 0 && tip > expiry + FINALITY_MARGIN => {
                tx.execute(
                    "UPDATE sends SET state = 'expired', updated_at = unixepoch() WHERE txid = ?1",
                    params![txid],
                )?;
                // The key fails only once none of its transactions (an invalid
                // send and its replacement) can be mined any more.
                let live: i64 = match &key {
                    Some(k) => tx.query_row(
                        "SELECT count(*) FROM sends WHERE idempotency_key = ?1
                            AND state NOT IN ('expired','abandoned')",
                        params![k],
                        |r| r.get(0),
                    )?,
                    None => 0,
                };
                if let Some(k) = key.as_ref().filter(|_| live == 0) {
                    tx.execute(
                        "UPDATE idempotency_keys SET state = 'failed', error_code = -26,
                            error_message = ?2, updated_at = unixepoch() WHERE key = ?1",
                        params![
                            k,
                            format!(
                                "Transaction {txid} expired unmined at height {expiry}; nothing was paid. Safe to retry with a new key."
                            )
                        ],
                    )?;
                }
            }
            None => {}
        }
        tx.commit()?;
        Ok(())
    }

    /// Sends to watch: not yet broadcast-accepted, not yet mined, or mined
    /// recently enough that a reorg could undo it.
    pub fn unsettled(&self, tip: u32) -> Result<Vec<Unsettled>> {
        let mut stmt = self.conn.prepare(
            "SELECT txid, raw, expiry_height, state, mined_height, unixepoch() - updated_at, attempts FROM sends
             WHERE state IN ('pending','accepted','invalid')
                OR (state = 'mined' AND (mined_height + ?1 > ?2
                    -- keep watching until its key is resolved, even if the
                    -- scanner jumped past the finality depth between checks
                    OR EXISTS (SELECT 1 FROM idempotency_keys k
                               WHERE k.key = sends.idempotency_key AND k.state = 'inflight')))
             ORDER BY created_at",
        )?;
        let rows = stmt.query_map(params![FINALITY_MARGIN, tip], |r| {
            Ok(Unsettled {
                txid: r.get(0)?,
                raw: r.get(1)?,
                expiry_height: r.get(2)?,
                state: r.get(3)?,
                mined_height: r.get(4)?,
                idle_secs: r.get(5)?,
                attempts: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Sends whose outcome is final: mined at least `margin` deep (paid), or
    /// expired/abandoned (not paid).
    pub fn settled(&self, tip: u32, margin: u32) -> Result<Vec<Settled>> {
        let mut stmt = self.conn.prepare(
            "SELECT txid, state, mined_height, expiry_height, idempotency_key FROM sends
             WHERE (state = 'mined' AND mined_height + ?1 <= ?2 + 1) OR state IN ('expired','abandoned')",
        )?;
        let rows = stmt.query_map(params![margin, tip], |r| {
            let state: String = r.get(1)?;
            Ok(Settled {
                txid: r.get(0)?,
                paid: state == "mined",
                state,
                mined_height: r.get(2)?,
                expiry_height: r.get(3)?,
                idempotency_key: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Status by txid or by idempotency key.
    pub fn status(&self, txid_or_key: &str) -> Result<Option<SendStatus>> {
        Ok(self
            .conn
            .query_row(
                "SELECT txid, state, expiry_height, mined_height, attempts, rejected_reason, last_error, idempotency_key,
                    (SELECT n.txid FROM sends n WHERE n.replaces = s.txid AND n.state != 'abandoned'
                        ORDER BY n.rowid DESC LIMIT 1)
                 FROM sends s WHERE txid = ?1 OR (idempotency_key = ?1 AND state != 'abandoned')
                 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![txid_or_key],
                |r| {
                    Ok(SendStatus {
                        txid: r.get(0)?,
                        state: r.get(1)?,
                        expiry_height: r.get(2)?,
                        mined_height: r.get(3)?,
                        attempts: r.get(4)?,
                        rejected_reason: r.get(5)?,
                        last_error: r.get(6)?,
                        idempotency_key: r.get(7)?,
                        replaced_by: r.get(8)?,
                    })
                },
            )
            .optional()?)
    }
}

/// Whether an unsettled send is due for another broadcast: pending sends back
/// off exponentially (10 s → 10 min); accepted ones are re-sent every 10 min in
/// case a mempool dropped them.
pub fn due_for_broadcast(u: &Unsettled) -> bool {
    match u.state.as_str() {
        "pending" => u.idle_secs >= (10i64 << u.attempts.min(6)).min(600),
        "accepted" => u.idle_secs >= 600,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("z.sqlite")).unwrap();
        (dir, s)
    }

    fn inflight(txid: &str) -> KeyState {
        KeyState::InFlight { txid: txid.into(), rejected: None, expiry_height: 100 }
    }

    #[test]
    fn key_resolves_only_when_mined_deep_enough() {
        let (_d, mut s) = store();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::New);
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Building);
        s.record_prepared(Some("k"), "tx1", b"raw", 100).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), inflight("tx1"));
        s.mark_committed("tx1").unwrap();
        s.record_broadcast("tx1", true, None, None).unwrap();
        s.observe("tx1", Some(90), 95).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), inflight("tx1"));
        s.observe("tx1", Some(90), 99).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Done { txid: "tx1".into() });
        assert!(s.unsettled(99).unwrap().is_empty() || s.unsettled(99).unwrap()[0].state == "mined");
        assert!(s.unsettled(200).unwrap().is_empty());
    }

    #[test]
    fn key_resolves_even_if_scanner_jumps_past_finality_depth() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "tx", b"r", 1000).unwrap();
        s.mark_committed("tx").unwrap();
        s.observe("tx", Some(100), 101).unwrap();
        // Next observation happens 30 blocks later.
        let due = s.unsettled(130).unwrap();
        assert_eq!(due.len(), 1, "still watched while its key is in flight");
        s.observe("tx", Some(100), 130).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Done { txid: "tx".into() });
        assert!(s.unsettled(130).unwrap().is_empty());
    }

    #[test]
    fn rejection_is_not_final_and_expiry_resolves_as_failed() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "tx", b"r", 100).unwrap();
        s.mark_committed("tx").unwrap();
        s.record_broadcast("tx", false, Some("bad-txns"), None).unwrap();
        assert_eq!(
            s.claim("k", "m", "h").unwrap(),
            KeyState::InFlight { txid: "tx".into(), rejected: Some("bad-txns".into()), expiry_height: 100 }
        );
        assert_eq!(s.unsettled(105).unwrap().len(), 1, "still rebroadcast");
        s.observe("tx", None, 105).unwrap();
        assert!(matches!(s.claim("k", "m", "h").unwrap(), KeyState::InFlight { .. }), "within margin");
        s.observe("tx", None, 100 + FINALITY_MARGIN + 1).unwrap();
        assert!(matches!(s.claim("k", "m", "h").unwrap(), KeyState::Failed { code: -26, .. }));
        assert!(s.unsettled(200).unwrap().is_empty());
    }

    #[test]
    fn reorg_returns_mined_send_to_the_queue() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "tx", b"r", 100).unwrap();
        s.mark_committed("tx").unwrap();
        s.observe("tx", Some(50), 52).unwrap();
        s.observe("tx", None, 52).unwrap();
        let u = s.unsettled(52).unwrap();
        assert_eq!(u[0].state, "pending");
        assert_eq!(s.claim("k", "m", "h").unwrap(), inflight("tx"));
    }

    #[test]
    fn settled_reports_final_outcomes_only() {
        let (_d, mut s) = store();
        for t in ["paid", "shallow", "gone"] {
            s.record_prepared(None, t, b"r", 100).unwrap();
            s.mark_committed(t).unwrap();
        }
        s.observe("paid", Some(50), 59).unwrap();
        s.observe("shallow", Some(55), 59).unwrap();
        s.observe("gone", None, 100 + FINALITY_MARGIN + 1).unwrap();
        let mut got: Vec<(String, bool)> =
            s.settled(59, FINALITY_MARGIN).unwrap().into_iter().map(|x| (x.txid, x.paid)).collect();
        got.sort();
        assert_eq!(got, vec![("gone".to_string(), false), ("paid".to_string(), true)]);
    }

    #[test]
    fn abandoned_prepare_releases_key() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "tx", b"r", 100).unwrap();
        // This process's own send is mid-commit, not interrupted.
        assert!(s.prepared().unwrap().is_empty());
        // After a restart it is reconciled.
        let mut s = Store::open(&_d.path().join("z.sqlite")).unwrap();
        assert_eq!(s.prepared().unwrap(), vec!["tx".to_string()]);
        s.abandon("tx").unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::New);
        assert!(s.unsettled(0).unwrap().is_empty());
    }

    #[test]
    fn a_key_left_building_by_a_crash_is_freed_on_restart() {
        let (d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Building);
        drop(s);
        let mut s = Store::open(&d.path().join("z.sqlite")).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::New);
    }

    #[test]
    fn conflicts_and_release() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h1").unwrap();
        assert_eq!(s.claim("k", "m", "h2").unwrap(), KeyState::Conflict);
        assert_eq!(s.claim("k", "other", "h1").unwrap(), KeyState::Conflict);
        s.release_key("k").unwrap();
        assert_eq!(s.claim("k", "m", "h2").unwrap(), KeyState::New);
    }

    #[test]
    fn status_by_txid_or_key() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "tx", b"r", 100).unwrap();
        assert_eq!(s.status("tx").unwrap().unwrap().state, "prepared");
        assert_eq!(s.status("k").unwrap().unwrap().txid, "tx");
        assert!(s.status("nope").unwrap().is_none());
    }

    /// A send the node found invalid (unknown anchor, in no mempool): the key
    /// asks for a replacement, the replacement takes the key over, and the key
    /// resolves with whichever of the two is mined.
    #[test]
    fn an_invalid_send_is_replaced_under_its_key() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "old", b"r1", 100).unwrap();
        assert!(!s.mark_invalid("old", "unknown Ironwood anchor").unwrap(), "only a committed send");
        s.mark_committed("old").unwrap();
        s.record_broadcast("old", true, None, None).unwrap();
        s.record_broadcast("old", false, Some("unknown Ironwood anchor"), None).unwrap();
        assert!(s.mark_invalid("old", "unknown Ironwood anchor").unwrap());
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Replace { txid: "old".into() });
        // Watched (a reorg back could still mine it) but not rebroadcast.
        let u = s.unsettled(50).unwrap();
        assert_eq!((u.len(), u[0].state.as_str()), (1, "invalid"));
        assert!(!due_for_broadcast(&Unsettled { idle_secs: 99_999, ..u[0].clone() }));
        let st = s.status("k").unwrap().unwrap();
        assert_eq!((st.txid.as_str(), st.state.as_str()), ("old", "invalid"));

        // The replacement takes the key over.
        s.record_replacement(Some("k"), "new", b"r2", 120, Some("old")).unwrap();
        s.mark_committed("new").unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), inflight_until("new", 120));
        assert_eq!(s.status("old").unwrap().unwrap().replaced_by.as_deref(), Some("new"));
        assert_eq!(s.status("k").unwrap().unwrap().txid, "new");

        // The invalid one expires; the replacement is still live, so the key is too.
        s.observe("old", None, 100 + FINALITY_MARGIN + 1).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), inflight_until("new", 120));
        s.observe("new", Some(112), 112 + FINALITY_MARGIN).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Done { txid: "new".into() });
    }

    #[test]
    fn an_invalid_send_mined_after_all_resolves_its_key() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "old", b"r1", 100).unwrap();
        s.mark_committed("old").unwrap();
        assert!(s.mark_invalid("old", "unknown Orchard anchor").unwrap());
        s.record_replacement(Some("k"), "new", b"r2", 120, Some("old")).unwrap();
        s.mark_committed("new").unwrap();
        // A reorg back made the original valid and it was mined: it is the
        // payment; the replacement (spending one of its inputs) never can be.
        s.observe("old", Some(95), 95 + FINALITY_MARGIN).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Done { txid: "old".into() });
        s.observe("new", None, 120 + FINALITY_MARGIN + 1).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Done { txid: "old".into() }, "stays paid");
    }

    #[test]
    fn a_failed_replacement_hands_the_key_back_and_both_expired_fail_it() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "old", b"r1", 100).unwrap();
        s.mark_committed("old").unwrap();
        s.mark_invalid("old", "unknown Ironwood anchor").unwrap();
        // A replacement recorded but never committed is abandoned: the key
        // follows the invalid send again instead of being released.
        s.record_replacement(Some("k"), "new", b"r2", 120, Some("old")).unwrap();
        s.abandon("new").unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Replace { txid: "old".into() });
        s.record_replacement(Some("k"), "new2", b"r3", 130, Some("old")).unwrap();
        s.mark_committed("new2").unwrap();
        s.observe("old", None, 100 + FINALITY_MARGIN + 1).unwrap();
        assert!(matches!(s.claim("k", "m", "h").unwrap(), KeyState::InFlight { .. }));
        s.observe("new2", None, 130 + FINALITY_MARGIN + 1).unwrap();
        assert!(matches!(s.claim("k", "m", "h").unwrap(), KeyState::Failed { code: -26, .. }));
    }

    #[test]
    fn a_sends_table_from_before_the_invalid_state_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("z.sqlite");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE sends (txid TEXT PRIMARY KEY, raw BLOB NOT NULL, expiry_height INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK (state IN ('prepared','pending','accepted','mined','expired','abandoned')),
                    mined_height INTEGER, attempts INTEGER NOT NULL DEFAULT 0, rejected_reason TEXT, last_error TEXT,
                    idempotency_key TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
                 INSERT INTO sends VALUES ('tx', x'00', 100, 'accepted', NULL, 1, NULL, NULL, NULL, 1, 1);",
            )
            .unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert!(s.mark_invalid("tx", "unknown Sapling anchor").unwrap(), "the old row is kept");
        assert_eq!(s.status("tx").unwrap().unwrap().state, "invalid");
    }

    fn inflight_until(txid: &str, expiry_height: u32) -> KeyState {
        KeyState::InFlight { txid: txid.into(), rejected: None, expiry_height }
    }

    #[test]
    fn broadcast_backoff() {
        let u = |state: &str, idle, attempts| Unsettled {
            txid: String::new(),
            raw: vec![],
            expiry_height: 0,
            state: state.into(),
            mined_height: None,
            idle_secs: idle,
            attempts,
        };
        assert!(due_for_broadcast(&u("pending", 10, 0)));
        assert!(!due_for_broadcast(&u("pending", 30, 3)));
        assert!(due_for_broadcast(&u("pending", 600, 20)));
        assert!(!due_for_broadcast(&u("accepted", 300, 1)));
        assert!(due_for_broadcast(&u("accepted", 601, 1)));
        assert!(!due_for_broadcast(&u("mined", 9999, 1)));
    }
}

#[cfg(test)]
mod pczt_table_tests {
    use super::*;

    #[test]
    fn a_pczt_table_from_before_the_sending_state_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE pczts (txid TEXT PRIMARY KEY, pczt BLOB NOT NULL, expiry_height INTEGER NOT NULL,
                   fee_zat INTEGER NOT NULL, state TEXT NOT NULL CHECK (state IN ('open','sent','abandoned')),
                   created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
                 INSERT INTO pczts VALUES ('aa', x'00', 100, 10000, 'open', 1, 1);",
            )
            .unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert!(s.claim_pczt("aa").unwrap(), "the old row is kept and can be claimed");
        assert_eq!(s.pczt("aa").unwrap().unwrap().2, "sending");
        drop(s);
        // Reopening resets an interrupted send that was never recorded.
        let s = Store::open(&path).unwrap();
        assert_eq!(s.pczt("aa").unwrap().unwrap().2, "open");
    }
}
