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
//! One rejection is acted on: a node, not behind us, that refused the
//! transaction twice for an unknown anchor, does not hold it, and no longer has
//! the block it was anchored on (`send_rpc::invalidate_if_dead`). The send
//! becomes `invalid`: it is no longer rebroadcast and its inputs are released,
//! but it is still watched until it expires, because a reorg back could make it
//! valid again (it is then revived). Its idempotency key stays in flight; a
//! retry with the same key builds a replacement that must spend an input of
//! every unexpired transaction of the key, so at most one of them can ever be
//! mined. Outcomes are per key ([`Store::key_outcome`]): paid by whichever is
//! mined, not paid once every transaction of the key has expired.

use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

/// A PCZT this wallet created: (txid, expiry height, fee, state, created at).
pub type PcztRow = (String, u32, u64, String, i64);

/// The method a payout batch's key, and each of its transactions' keys, is
/// claimed under.
pub const PAYOUT_METHOD: &str = "zipherd_payout";

/// Blocks past expiry (or below the tip, for mined) before an outcome is final.
pub const FINALITY_MARGIN: u32 = 10;

/// Blocks after it was mined that a send reported paid is still checked
/// against the chain (the node store's own rewind limit).
pub const REORG_WATCH: u32 = 100;

pub struct Store {
    conn: Connection,
    /// Sends left `prepared` by an earlier process. Only these are reconciled:
    /// a send of this process sits in `prepared` while its commit runs.
    interrupted: Vec<String>,
    /// Payment outcomes computed by [`Store::settled`] (to show that a pass
    /// does not look at payments already reported).
    pub(crate) outcome_queries: std::sync::atomic::AtomicU64,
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

/// The outcome of a payment by idempotency key (see [`Store::key_outcome`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyOutcome {
    /// This transaction of the key is mined deep enough.
    Paid(String),
    /// Every transaction of the key expired or was abandoned, at least one
    /// expired (names the last that expired).
    NotPaid(String),
    Unresolved,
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
        // No wallet data in temporary files outside the data directory.
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        #[cfg(unix)]
        if created {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS address_marks (
                kind TEXT PRIMARY KEY,
                next TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS idempotency_keys (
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
        // The anchor a send was built on (height, display hash of that block)
        // and how many broadcasts in a row the node refused it for an unknown
        // anchor: what deciding it is invalid rests on.
        let has_anchor: bool =
            conn.prepare("SELECT 1 FROM pragma_table_info('sends') WHERE name = 'anchor_height'")?.exists([])?;
        if !has_anchor {
            conn.execute_batch(
                "ALTER TABLE sends ADD COLUMN anchor_height INTEGER;
                 ALTER TABLE sends ADD COLUMN anchor_hash TEXT;
                 ALTER TABLE sends ADD COLUMN anchor_rejections INTEGER NOT NULL DEFAULT 0;",
            )?;
        }
        // When the payment a send belongs to had its final outcome reported
        // (`Store::mark_reported_all`): later passes skip it.
        let has_reported: bool =
            conn.prepare("SELECT 1 FROM pragma_table_info('sends') WHERE name = 'reported_at'")?.exists([])?;
        if !has_reported {
            // Sends already final before the upgrade were reported per send by
            // the older version (each was its own payment then): mark them, so
            // the first pass re-evaluates none of them. A mined send counts as
            // final only if it is deep below the highest mined send, a lower
            // bound of the tip; a shallower one is evaluated as usual.
            conn.execute_batch(&format!(
                "BEGIN;
                 ALTER TABLE sends ADD COLUMN reported_at INTEGER;
                 UPDATE sends SET reported_at = unixepoch()
                    WHERE state IN ('expired','abandoned')
                       OR (state = 'mined' AND mined_height + {FINALITY_MARGIN} <=
                           (SELECT MAX(mined_height) FROM sends) + 1);
                 COMMIT;"
            ))?;
        }
        // A send reported paid that a reorg deeper than the finality margin
        // un-mined, not yet announced (`withdrawal.reorged`).
        let has_reorged: bool =
            conn.prepare("SELECT 1 FROM pragma_table_info('sends') WHERE name = 'reorged'")?.exists([])?;
        if !has_reorged {
            conn.execute_batch("ALTER TABLE sends ADD COLUMN reorged INTEGER NOT NULL DEFAULT 0")?;
        }
        // An invalid send that our node refused for good on its first
        // broadcast (`Store::refuse`), not one whose anchor was reorged away.
        let has_refused: bool =
            conn.prepare("SELECT 1 FROM pragma_table_info('sends') WHERE name = 'refused'")?.exists([])?;
        if !has_refused {
            conn.execute_batch("ALTER TABLE sends ADD COLUMN refused INTEGER NOT NULL DEFAULT 0")?;
        }
        // The one-time hop of a TEX payment: the payment's txid. The hop is an
        // internal step, not a payment: its outcome is the payment's.
        let has_hop_for: bool =
            conn.prepare("SELECT 1 FROM pragma_table_info('sends') WHERE name = 'hop_for'")?.exists([])?;
        if !has_hop_for {
            conn.execute_batch("ALTER TABLE sends ADD COLUMN hop_for TEXT")?;
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS sends_by_key ON sends(idempotency_key);
             CREATE INDEX IF NOT EXISTS sends_by_replaces ON sends(replaces);
             CREATE INDEX IF NOT EXISTS sends_to_report ON sends(state) WHERE reported_at IS NULL;",
        )?;
        // Payout batches made before their idempotency key was reserved here
        // too (`reserve_key`): reserve it now, so an ordinary send cannot reuse
        // a payout's key. A key an ordinary send already holds stays with it.
        let has_payouts: bool =
            conn.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'payout_batches'")?.exists([])?;
        if has_payouts {
            conn.execute(
                "INSERT OR IGNORE INTO idempotency_keys (key, method, request_hash, state, created_at, updated_at)
                 SELECT idempotency_key, ?1, request_hash, 'done', created_at, unixepoch() FROM payout_batches",
                params![PAYOUT_METHOD],
            )?;
        }
        // A PCZT whose send was interrupted: sent if the wallet recorded it,
        // otherwise still open. A recorded send that is later found never
        // committed is abandoned, which opens its PCZT again (`abandon`).
        conn.execute(
            "UPDATE pczts SET state = CASE WHEN txid IN (SELECT txid FROM sends WHERE state != 'abandoned')
                THEN 'sent' ELSE 'open' END
             WHERE state = 'sending'",
            [],
        )?;
        let interrupted = {
            let mut stmt = conn.prepare("SELECT txid FROM sends WHERE state = 'prepared'")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        Ok(Self { conn, interrupted, outcome_queries: Default::default() })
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
    /// One past the highest address index of `kind` ("shielded" or
    /// "transparent") the wallet has issued. Kept here, outside the node
    /// store, so a rebuilt node store does not issue an address again.
    pub fn address_mark(&self, kind: &str) -> Result<u128> {
        let v: Option<String> =
            self.conn.query_row("SELECT next FROM address_marks WHERE kind = ?1", [kind], |r| r.get(0)).optional()?;
        Ok(v.map(|s| s.parse()).transpose()?.unwrap_or(0))
    }

    /// Raise the mark of `kind` to `next` (never lowers it).
    pub fn raise_address_mark(&self, kind: &str, next: u128) -> Result<()> {
        if next > self.address_mark(kind)? {
            self.conn.execute(
                "INSERT INTO address_marks(kind, next) VALUES (?1, ?2)
                 ON CONFLICT(kind) DO UPDATE SET next = excluded.next",
                rusqlite::params![kind, next.to_string()],
            )?;
        }
        Ok(())
    }

    pub fn open_pczts(&self, tip: u32) -> Result<u32> {
        Ok(self.conn.query_row(
            "SELECT count(*) FROM pczts WHERE state IN ('open','sending') AND expiry_height > ?1",
            [tip],
            |r| r.get(0),
        )?)
    }

    /// Whether the wallet recorded `txid` as one of its sends.
    /// The wallet recorded `txid` as a send it may have committed or sent.
    /// An abandoned one (signed, never committed) does not count: nothing of
    /// it reached the wallet or the network.
    pub fn is_send(&self, txid: &str) -> Result<bool> {
        Ok(self.conn.query_row("SELECT count(*) FROM sends WHERE txid = ?1 AND state != 'abandoned'", [txid], |r| {
            r.get::<_, i64>(0)
        })? > 0)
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

    /// What `key` holds now, without claiming it: `None` when it was never
    /// used (or was released because nothing was signed).
    pub fn key_state(&self, key: &str) -> Result<Option<KeyState>> {
        type Row = (String, Option<String>, Option<i64>, Option<String>);
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT state, txid, error_code, error_message FROM idempotency_keys WHERE key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        Ok(row.map(|(state, txid, code, message)| match state.as_str() {
            "done" => KeyState::Done { txid: txid.unwrap_or_default() },
            "failed" => KeyState::Failed { message: message.unwrap_or_default(), code: code.unwrap_or(-4) },
            "inflight" => KeyState::InFlight { txid: txid.unwrap_or_default(), rejected: None, expiry_height: 0 },
            _ => KeyState::Building,
        }))
    }

    /// The method and request hash `key` was claimed or reserved for, if it was.
    pub fn key_identity(&self, key: &str) -> Result<Option<(String, String)>> {
        Ok(self
            .conn
            .query_row("SELECT method, request_hash FROM idempotency_keys WHERE key = ?1", params![key], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?)
    }

    /// Reserve `key` for good for a request that is not one transaction (a
    /// payout batch, whose transactions have keys of their own), so no other
    /// request can use it. Atomic. Returns whether the key is this request's:
    /// newly reserved, or reserved before for the same method and request.
    ///
    /// The reservation is `done` with no transaction, so it outlives restarts
    /// and any other request with the key gets a conflict from [`Self::claim`].
    pub fn reserve_key(&mut self, key: &str, method: &str, request_hash: &str) -> Result<bool> {
        let tx = self.conn.transaction()?;
        let existing: Option<(String, String)> = tx
            .query_row("SELECT method, request_hash FROM idempotency_keys WHERE key = ?1", params![key], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        let ours = match existing {
            Some((m, h)) => m == method && h == request_hash,
            None => {
                tx.execute(
                    "INSERT INTO idempotency_keys (key, method, request_hash, state, created_at, updated_at)
                     VALUES (?1, ?2, ?3, 'done', unixepoch(), unixepoch())",
                    params![key, method, request_hash],
                )?;
                true
            }
        };
        tx.commit()?;
        Ok(ours)
    }

    /// Keys starting with `prefix` whose current transaction is `invalid`: a
    /// retry with the key builds a replacement (`KeyState::Replace`).
    pub fn keys_to_replace(&self, prefix: &str) -> Result<Vec<String>> {
        let mut q = self.conn.prepare(
            "SELECT k.key FROM idempotency_keys k JOIN sends s ON s.txid = k.txid
             WHERE k.state = 'inflight' AND s.state = 'invalid' AND substr(k.key, 1, length(?1)) = ?1
             ORDER BY k.key",
        )?;
        let rows = q.query_map(params![prefix], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// When the last transaction was signed (unix seconds), if any.
    pub fn last_send_at(&self) -> Result<Option<i64>> {
        Ok(self.conn.query_row("SELECT MAX(created_at) FROM sends", [], |r| r.get(0))?)
    }

    /// Forget a key whose request failed before anything was signed, so the
    /// caller may retry it.
    pub fn release_key(&self, key: &str) -> Result<()> {
        self.conn.execute("DELETE FROM idempotency_keys WHERE key = ?1 AND state = 'building'", params![key])?;
        Ok(())
    }

    /// A signed transaction about to be committed to the wallet (tests; sends
    /// record with [`Self::record_send`] and [`Self::record_hop`]).
    #[cfg(test)]
    pub fn record_prepared(&mut self, key: Option<&str>, txid: &str, raw: &[u8], expiry_height: u32) -> Result<()> {
        self.record_send(key, txid, raw, expiry_height, None, None)
    }

    /// [`Self::record_prepared`] for the hop of a TEX payment (`payment`, the
    /// payment's txid, recorded next). The hop is reported by its payment
    /// alone: if the hop is mined and the payment expires, nothing was paid
    /// (the hop's output stays in the wallet), so the hop never produces a
    /// `withdrawal.final_*` of its own (see [`Self::settled`]).
    pub fn record_hop(&mut self, txid: &str, raw: &[u8], expiry_height: u32, payment: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sends (txid, raw, expiry_height, state, hop_for, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'prepared', ?4, unixepoch(), unixepoch())",
            params![txid, raw, expiry_height, payment],
        )?;
        Ok(())
    }

    /// [`Self::record_prepared`] with the block the transaction is anchored on
    /// (height, display hash), and the invalid send it replaces (it spends an
    /// input of every live transaction of its key).
    pub fn record_send(
        &mut self,
        key: Option<&str>,
        txid: &str,
        raw: &[u8],
        expiry_height: u32,
        replaces: Option<&str>,
        anchor: Option<(u32, &str)>,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO sends (txid, raw, expiry_height, state, idempotency_key, replaces, anchor_height,
                anchor_hash, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'prepared', ?4, ?5, ?6, ?7, unixepoch(), unixepoch())",
            params![txid, raw, expiry_height, key, replaces, anchor.map(|a| a.0), anchor.map(|a| a.1)],
        )?;
        if let Some(k) = key {
            // The key must still be this request's claim. If it is gone (a
            // second open of this wallet's store freed it as left over from a
            // crash) another request may hold it now: refuse, before anything
            // is committed or broadcast, rather than send twice for one key.
            // (A replacement continues a key already inflight.)
            let n = tx.execute(
                "UPDATE idempotency_keys SET state = 'inflight', txid = ?2, updated_at = unixepoch()
                 WHERE key = ?1 AND (state = 'building' OR ?3)",
                params![k, txid, replaces.is_some()],
            )?;
            if n != 1 {
                anyhow::bail!("idempotency key {k} is no longer claimed by this send; nothing was sent");
            }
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
    /// is still unresolved: the key then follows that one again. If every
    /// earlier one has expired, the key fails, as it would have when the last
    /// of them expired had this one not been in the way.
    ///
    /// An abandoned transaction is no outcome of its payment: it produces no
    /// `withdrawal.final_*` event (see [`Self::settled`]), so a released key
    /// retried later reports only what its retry does.
    pub fn abandon(&mut self, txid: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        let key: Option<Option<String>> = tx
            .query_row("SELECT idempotency_key FROM sends WHERE txid = ?1 AND state = 'prepared'", params![txid], |r| {
                r.get(0)
            })
            .optional()?;
        let abandoned = tx.execute(
            "UPDATE sends SET state = 'abandoned', updated_at = unixepoch() WHERE txid = ?1 AND state = 'prepared'",
            params![txid],
        )?;
        // A PCZT sent as this transaction was not sent after all: open again,
        // so a retried `sendpczt` sends it instead of reporting it sent.
        if abandoned > 0 {
            tx.execute(
                "UPDATE pczts SET state = 'open', updated_at = unixepoch() WHERE txid = ?1 AND state IN ('sent','sending')",
                params![txid],
            )?;
        }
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
                    let expired: Option<(String, u32)> = tx
                        .query_row(
                            "SELECT txid, expiry_height FROM sends WHERE idempotency_key = ?1 AND state = 'expired'
                             ORDER BY created_at DESC, rowid DESC LIMIT 1",
                            params![k],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                    match expired {
                        Some((t, expiry)) => {
                            tx.execute(
                                "UPDATE idempotency_keys SET state = 'failed', txid = ?2, error_code = -26,
                                    error_message = ?3, updated_at = unixepoch() WHERE key = ?1",
                                params![k, t, expired_message(&t, expiry)],
                            )?;
                        }
                        None => {
                            tx.execute("DELETE FROM idempotency_keys WHERE key = ?1", params![k])?;
                        }
                    }
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Our node refused `txid`, just committed, on its first broadcast for a
    /// reason that fails the same way everywhere (`send::is_final_refusal`):
    /// it never left the node. It becomes `invalid` (refused): its inputs may
    /// be released and it is not rebroadcast, but it is still watched until it
    /// expires, and its key stays in flight. A retry with the key builds a
    /// replacement that must spend one of its inputs, so at most one of them
    /// can ever be mined and the key's outcome follows the one that is (paid,
    /// once); not paid only once all of them expired. Only a `pending` send
    /// never broadcast before changes; returns whether it did.
    pub fn refuse(&self, txid: &str, reason: &str) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE sends SET state = 'invalid', refused = 1, rejected_reason = ?2, last_error = ?2,
                updated_at = unixepoch()
             WHERE txid = ?1 AND state = 'pending' AND attempts = 0",
            params![txid, reason],
        )? == 1)
    }

    /// Whether `txid` was refused for good by our node (see [`Self::refuse`]).
    pub fn is_refused(&self, txid: &str) -> Result<bool> {
        Ok(self
            .conn
            .query_row("SELECT refused FROM sends WHERE txid = ?1", params![txid], |r| r.get::<_, bool>(0))
            .optional()?
            .unwrap_or(false))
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

    /// Count one more broadcast refused for an unknown anchor; returns how many
    /// in a row (an accepted broadcast resets it).
    pub fn note_anchor_rejection(&self, txid: &str) -> Result<u32> {
        self.conn
            .execute("UPDATE sends SET anchor_rejections = anchor_rejections + 1 WHERE txid = ?1", params![txid])?;
        Ok(self
            .conn
            .query_row("SELECT anchor_rejections FROM sends WHERE txid = ?1", params![txid], |r| r.get(0))
            .optional()?
            .unwrap_or(0))
    }

    /// The block a send was anchored on: (height, display hash).
    pub fn send_anchor(&self, txid: &str) -> Result<Option<(u32, String)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT anchor_height, anchor_hash FROM sends WHERE txid = ?1 AND anchor_height IS NOT NULL
                    AND anchor_hash IS NOT NULL",
                params![txid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// The transactions of `txid`'s payment that could still be mined, oldest
    /// first: every send of its idempotency key (or `txid` alone) that is not
    /// expired or abandoned, with state and raw bytes. A replacement must spend
    /// an input of each.
    pub fn family(&self, txid: &str) -> Result<Vec<(String, String, Vec<u8>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT n.txid, n.state, n.raw FROM sends s JOIN sends n
                ON n.txid = s.txid OR (s.idempotency_key IS NOT NULL AND n.idempotency_key = s.idempotency_key)
             WHERE s.txid = ?1 AND n.state NOT IN ('expired','abandoned')
             ORDER BY n.created_at, n.rowid",
        )?;
        let rows = stmt.query_map(params![txid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// An invalid send that can be mined again (back in the node's mempool, or
    /// its anchor block is back): rebroadcast it again, and let its key follow
    /// it. Returns whether it was invalid.
    ///
    /// Not while another transaction of its payment is prepared, pending,
    /// accepted or mined: that one spends (or holds) a shared input, and the
    /// key stays with it.
    pub fn revive(&mut self, txid: &str) -> Result<bool> {
        let tx = self.conn.transaction()?;
        let live_sibling: i64 = tx.query_row(
            "SELECT count(*) FROM sends s JOIN sends n ON n.idempotency_key = s.idempotency_key AND n.txid != s.txid
             WHERE s.txid = ?1 AND n.state IN ('prepared','pending','accepted','mined')",
            params![txid],
            |r| r.get(0),
        )?;
        if live_sibling > 0 {
            return Ok(false);
        }
        let changed = tx.execute(
            "UPDATE sends SET state = 'pending', anchor_rejections = 0, rejected_reason = NULL, last_error = NULL,
                refused = 0, updated_at = unixepoch()
             WHERE txid = ?1 AND state = 'invalid'",
            params![txid],
        )? == 1;
        if changed {
            tx.execute(
                "UPDATE idempotency_keys SET txid = ?1, updated_at = unixepoch()
                 WHERE state = 'inflight' AND key = (SELECT idempotency_key FROM sends WHERE txid = ?1)",
                params![txid],
            )?;
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Whether [`Self::revive`] would revive this send now.
    pub fn may_revive(&self, txid: &str) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sends WHERE txid = ?1 AND state = 'invalid') AND NOT EXISTS(
                SELECT 1 FROM sends s JOIN sends n ON n.idempotency_key = s.idempotency_key AND n.txid != s.txid
                WHERE s.txid = ?1 AND n.state IN ('prepared','pending','accepted','mined'))",
            params![txid],
            |r| r.get(0),
        )?)
    }

    /// The final outcome of a payment by idempotency key: paid once any of its
    /// transactions is mined `margin` deep, not paid only once every one of them
    /// has expired or was abandoned and at least one expired. A key whose
    /// transactions were all abandoned (signed, never committed or broadcast)
    /// was released for a retry: nothing is final, whatever a retry does next.
    pub fn key_outcome(&self, key: &str, tip: u32, margin: u32) -> Result<KeyOutcome> {
        self.outcome_queries.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut stmt = self.conn.prepare(
            "SELECT txid, state, mined_height FROM sends WHERE idempotency_key = ?1 ORDER BY created_at, rowid",
        )?;
        let rows: Vec<(String, String, Option<u32>)> = stmt
            .query_map(params![key], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        if let Some((t, ..)) = rows.iter().find(|(_, st, h)| st == "mined" && h.is_some_and(|h| h + margin <= tip + 1))
        {
            return Ok(KeyOutcome::Paid(t.clone()));
        }
        // Not paid: name the last transaction that expired (one abandoned
        // before commit never reached the network, so it alone settles nothing).
        let last = rows.iter().rev().find(|(_, st, _)| st == "expired");
        match last {
            Some((t, ..)) if rows.iter().all(|(_, st, _)| st == "expired" || st == "abandoned") => {
                Ok(KeyOutcome::NotPaid(t.clone()))
            }
            _ => Ok(KeyOutcome::Unresolved),
        }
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
                    rejected_reason = NULL, last_error = NULL, anchor_rejections = 0, attempts = attempts + 1,
                    updated_at = unixepoch()
                 WHERE txid = ?1",
                params![txid],
            )?;
        } else {
            self.conn.execute(
                "UPDATE sends SET
                    anchor_rejections = CASE WHEN ?2 IS NOT NULL AND rejected_reason IS NOT ?2 THEN 0
                        ELSE anchor_rejections END,
                    rejected_reason = COALESCE(?2, rejected_reason), last_error = ?3,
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
        let row: Option<(String, u32, Option<String>, Option<u32>)> = tx
            .query_row(
                "SELECT state, expiry_height, idempotency_key, mined_height FROM sends WHERE txid = ?1",
                params![txid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((state, expiry, key, recorded)) = row else { return Ok(()) };
        match mined_height {
            Some(h) => {
                // Seen again on every pass until it is final: written only
                // when something changes.
                tx.execute(
                    "UPDATE sends SET state = 'mined', mined_height = ?2, rejected_reason = NULL, updated_at = unixepoch()
                     WHERE txid = ?1
                       AND (state != 'mined' OR mined_height IS NOT ?2 OR rejected_reason IS NOT NULL)",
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
                         WHERE key = ?1 AND state != 'failed' AND (txid IS NOT ?2 OR (?3 AND state != 'done'))",
                        params![k, txid, done],
                    )?;
                }
            }
            // Mined above what the wallet knows (`tip`: a wallet still
            // catching up, its history lagging): it cannot tell yet.
            None if state == "mined" && recorded.is_some_and(|h| h > tip) => {}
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
                        params![k, expired_message(txid, expiry)],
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

    /// Payments whose outcome is final and not reported yet: mined at least
    /// `margin` deep (paid), or expired (not paid). An abandoned send (never
    /// committed or broadcast) is no outcome: alone it reports nothing, and a
    /// key it released is reported by what its retry does. A send without a
    /// key is its own payment; the sends of one idempotency key (an invalid
    /// send and its replacements) are one payment, reported once by
    /// [`Self::key_outcome`], with the transaction that paid or the last one
    /// that did not. Once the caller has recorded it, [`Self::mark_reported`]
    /// [`Self::mark_reported_all`] takes the payment out of later passes, so a pass only looks at
    /// payments still open (indexed: `sends_to_report`, `sends_by_key`).
    /// The hop of a TEX payment ([`Self::record_hop`]) is no payment: only
    /// its payment is reported, and reporting it marks the hop too.
    pub fn settled(&self, tip: u32, margin: u32) -> Result<Vec<Settled>> {
        let row = |r: &rusqlite::Row<'_>| {
            let state: String = r.get(1)?;
            Ok(Settled {
                txid: r.get(0)?,
                paid: state == "mined",
                state,
                mined_height: r.get(2)?,
                expiry_height: r.get(3)?,
                idempotency_key: r.get(4)?,
            })
        };
        let finished = "reported_at IS NULL
            AND ((state = 'mined' AND mined_height + ?1 <= ?2 + 1) OR state = 'expired')";
        let mut out: Vec<Settled> = self
            .conn
            .prepare(&format!(
                "SELECT txid, state, mined_height, expiry_height, idempotency_key FROM sends
                 WHERE idempotency_key IS NULL AND hop_for IS NULL AND {finished}"
            ))?
            .query_map(params![margin, tip], row)?
            .collect::<rusqlite::Result<_>>()?;
        let keys: Vec<String> = self
            .conn
            .prepare(&format!(
                "SELECT DISTINCT idempotency_key FROM sends WHERE idempotency_key IS NOT NULL AND {finished}"
            ))?
            .query_map(params![margin, tip], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for k in keys {
            let txid = match self.key_outcome(&k, tip, margin)? {
                KeyOutcome::Paid(t) | KeyOutcome::NotPaid(t) => t,
                KeyOutcome::Unresolved => continue,
            };
            out.push(self.conn.query_row(
                "SELECT txid, state, mined_height, expiry_height, idempotency_key FROM sends WHERE txid = ?1",
                params![txid],
                row,
            )?);
        }
        Ok(out)
    }

    /// The outcomes `settled` (from [`Self::settled`]) are recorded: leave
    /// their payments (every send of a key, or a send alone) out of later
    /// passes; and the reorg notices of `reorged` (txids) are delivered. One
    /// transaction per pass.
    pub fn mark_reported_all(&mut self, settled: &[Settled], reorged: &[String]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for s in settled {
            match &s.idempotency_key {
                Some(k) => tx.execute(
                    "UPDATE sends SET reported_at = unixepoch()
                     WHERE (idempotency_key = ?1
                            OR hop_for IN (SELECT txid FROM sends WHERE idempotency_key = ?1))
                       AND reported_at IS NULL",
                    params![k],
                )?,
                None => tx.execute(
                    "UPDATE sends SET reported_at = unixepoch()
                     WHERE (txid = ?1 OR hop_for = ?1) AND reported_at IS NULL",
                    params![s.txid],
                )?,
            };
        }
        for t in reorged {
            tx.execute("UPDATE sends SET reorged = 0 WHERE txid = ?1", params![t])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Sends reported paid within the last [`REORG_WATCH`] blocks: still
    /// checked against the chain, since a reorg deeper than the finality margin
    /// would un-mine them. Only sends at or below `tip`, the height the wallet
    /// has scanned: a wallet still catching up (a rescan from its birthday, or
    /// the move to the node store) has not seen the blocks above it, so a send
    /// missing from it there is not a reorg. A TEX hop is left out: its
    /// payment is watched, and a reorg undoing the hop undoes the payment.
    pub fn recently_paid(&self, tip: u32) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT txid FROM sends WHERE state = 'mined' AND reported_at IS NOT NULL AND mined_height + ?1 > ?2
               AND mined_height <= ?2 AND hop_for IS NULL",
        )?;
        let rows = stmt.query_map(params![REORG_WATCH, tip], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// A send reported paid is still mined, but a reorg moved it to another
    /// block at height `height`: record that height, so confirmations and the
    /// reorg watch count from the block it is in now. Returns whether it moved.
    pub fn paid_moved(&self, txid: &str, height: u32) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE sends SET mined_height = ?2, updated_at = unixepoch()
             WHERE txid = ?1 AND state = 'mined' AND mined_height IS NOT ?2",
            params![txid, height],
        )? > 0)
    }

    /// A send reported paid is no longer on the chain: the finality margin
    /// was not enough. It goes back to the broadcast queue, its payment is open
    /// again (reported again once final) and a `withdrawal.reorged` notice is
    /// due. Returns whether it was such a send.
    pub fn reorged_after_report(&mut self, txid: &str) -> Result<bool> {
        let tx = self.conn.transaction()?;
        let key: Option<Option<String>> = tx
            .query_row(
                "SELECT idempotency_key FROM sends WHERE txid = ?1 AND state = 'mined' AND reported_at IS NOT NULL",
                params![txid],
                |r| r.get(0),
            )
            .optional()?;
        let Some(key) = key else { return Ok(false) };
        tx.execute(
            "UPDATE sends SET state = 'pending', mined_height = NULL, reorged = 1, reported_at = NULL,
                updated_at = unixepoch()
             WHERE txid = ?1",
            params![txid],
        )?;
        if let Some(k) = &key {
            tx.execute("UPDATE sends SET reported_at = NULL WHERE idempotency_key = ?1", params![k])?;
            tx.execute(
                "UPDATE idempotency_keys SET state = 'inflight', txid = ?2, updated_at = unixepoch() WHERE key = ?1",
                params![k, txid],
            )?;
        }
        tx.commit()?;
        tracing::error!(
            "send {txid} was reported paid ({FINALITY_MARGIN} confirmations) but a deeper reorg removed it from \
             the chain; rebroadcasting it and announcing withdrawal.reorged"
        );
        Ok(true)
    }

    /// Reorg notices due: (txid, idempotency key).
    pub fn reorged(&self) -> Result<Vec<(String, Option<String>)>> {
        let mut stmt = self.conn.prepare("SELECT txid, idempotency_key FROM sends WHERE reorged = 1")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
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

/// Why a key failed: its last transaction expired unmined.
fn expired_message(txid: &str, expiry: u32) -> String {
    format!("Transaction {txid} expired unmined at height {expiry}; nothing was paid. Safe to retry with a new key.")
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

    /// A mined send is observed on every pass until it is final: only what
    /// changes is written (each write rewrites pages, raw bytes included).
    #[test]
    fn a_mined_send_seen_again_writes_nothing() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "tx", b"r", 1000).unwrap();
        s.mark_committed("tx").unwrap();
        s.observe("tx", Some(100), 101).unwrap();
        let writes = |s: &Store| s.conn.total_changes();
        let n = writes(&s);
        s.observe("tx", Some(100), 101).unwrap();
        s.observe("tx", Some(100), 104).unwrap();
        assert_eq!(writes(&s), n);
        s.observe("tx", Some(100), 100 + FINALITY_MARGIN).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Done { txid: "tx".into() });
        let n = writes(&s);
        s.observe("tx", Some(100), 101 + FINALITY_MARGIN).unwrap();
        assert_eq!(writes(&s), n);
        // Mined elsewhere after a reorg: the height follows.
        s.observe("tx", Some(103), 105).unwrap();
        assert_eq!(s.unsettled(105).unwrap()[0].mined_height, Some(103));
        let temp_store: u32 = s.conn.query_row("PRAGMA temp_store", [], |r| r.get(0)).unwrap();
        assert_eq!(temp_store, 2);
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

    /// A key whose only transaction was abandoned (signed, never committed or
    /// broadcast) was released for a retry: no final outcome, at any height.
    #[test]
    fn an_abandoned_send_alone_is_no_outcome() {
        let (d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "tx", b"r", 100).unwrap();
        s.record_prepared(None, "bare", b"r", 100).unwrap();
        let mut s = Store::open(&d.path().join("z.sqlite")).unwrap();
        s.abandon("tx").unwrap();
        s.abandon("bare").unwrap();
        for tip in [50, 100 + FINALITY_MARGIN + 1, 1_000] {
            assert_eq!(s.key_outcome("k", tip, FINALITY_MARGIN).unwrap(), KeyOutcome::Unresolved);
            assert_eq!(s.settled(tip, FINALITY_MARGIN).unwrap(), vec![], "at {tip}");
        }
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::New);
    }

    /// A replacement abandoned after the send it replaced expired: no
    /// transaction of the key can be mined any more, so the key fails (not
    /// released for a second payment) and reports not paid once.
    #[test]
    fn an_abandoned_replacement_of_an_expired_send_fails_the_key() {
        let (d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "O", b"r1", 100).unwrap();
        s.mark_committed("O").unwrap();
        s.mark_invalid("O", "unknown Ironwood anchor").unwrap();
        s.record_send(Some("k"), "R", b"r2", 120, Some("O"), None).unwrap();
        // O expires while R is still prepared (it was interrupted).
        let late = 100 + FINALITY_MARGIN + 1;
        s.observe("O", None, late).unwrap();
        assert_eq!(settled_keys(&s, late), vec![], "R may still be committed");
        let mut s = Store::open(&d.path().join("z.sqlite")).unwrap();
        s.abandon("R").unwrap();
        assert!(matches!(s.claim("k", "m", "h").unwrap(), KeyState::Failed { code: -26, .. }));
        assert_eq!(settled_keys(&s, late), vec![("O".to_string(), false)]);
    }

    /// A send our node refused for good, then its retry under the key (which
    /// spends one of its inputs): whichever is mined pays the key, once; the
    /// other's expiry says nothing. Only a pending send never broadcast can
    /// be refused, and a refused one is no longer rebroadcast.
    #[test]
    fn a_refused_send_and_its_retry_pay_the_key_once_whichever_is_mined() {
        for mined in ["O", "R"] {
            let (_d, mut s) = store();
            s.claim("k", "m", "h").unwrap();
            s.record_prepared(Some("k"), "O", b"r1", 100).unwrap();
            s.mark_committed("O").unwrap();
            assert!(s.refuse("O", "transaction did not pass standard validation").unwrap());
            assert!(!s.refuse("O", "again").unwrap(), "already refused");
            assert!(s.is_refused("O").unwrap());
            assert!(
                !s.unsettled(0)
                    .unwrap()
                    .iter()
                    .any(|u| due_for_broadcast(&Unsettled { idle_secs: 1 << 20, ..u.clone() }))
            );
            assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Replace { txid: "O".into() });
            s.record_send(Some("k"), "R", b"r2", 120, Some("O"), None).unwrap();
            s.mark_committed("R").unwrap();
            let (paid, other, other_expiry) = if mined == "O" { ("O", "R", 120) } else { ("R", "O", 100) };
            s.observe(paid, Some(95), 95 + FINALITY_MARGIN).unwrap();
            let late = other_expiry + FINALITY_MARGIN + 1;
            s.observe(other, None, late).unwrap();
            assert_eq!(settled_keys(&s, late), vec![(paid.to_string(), true)], "{mined}");
            assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Done { txid: paid.into() });
        }
        let (_d, mut s) = store();
        s.record_prepared(None, "B", b"r", 100).unwrap();
        s.mark_committed("B").unwrap();
        s.record_broadcast("B", false, Some("x"), None).unwrap();
        assert!(!s.refuse("B", "bad-txns").unwrap(), "broadcast before: never refused");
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

    /// Only keys whose current transaction is invalid, and only under the prefix.
    #[test]
    fn keys_to_replace_lists_invalid_keys_under_a_prefix() {
        let (_d, mut s) = store();
        for (k, t) in [("p/a/0", "a0"), ("p/a/1", "a1"), ("other", "o")] {
            s.claim(k, "m", "h").unwrap();
            s.record_prepared(Some(k), t, b"r", 100).unwrap();
            s.mark_committed(t).unwrap();
        }
        assert!(s.keys_to_replace("p/").unwrap().is_empty());
        assert!(s.mark_invalid("a1", "unknown Ironwood anchor").unwrap());
        assert!(s.mark_invalid("o", "unknown Ironwood anchor").unwrap());
        assert_eq!(s.keys_to_replace("p/").unwrap(), vec!["p/a/1".to_string()]);
        // Its replacement takes the key over: nothing left to replace.
        s.record_send(Some("p/a/1"), "a1r", b"r2", 120, Some("a1"), None).unwrap();
        s.mark_committed("a1r").unwrap();
        assert!(s.keys_to_replace("p/").unwrap().is_empty());
        assert_eq!(s.keys_to_replace("").unwrap(), vec!["other".to_string()]);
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
        s.record_send(Some("k"), "new", b"r2", 120, Some("old"), None).unwrap();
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
        s.record_send(Some("k"), "new", b"r2", 120, Some("old"), None).unwrap();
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
        s.record_send(Some("k"), "new", b"r2", 120, Some("old"), None).unwrap();
        s.abandon("new").unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Replace { txid: "old".into() });
        s.record_send(Some("k"), "new2", b"r3", 130, Some("old"), None).unwrap();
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

    /// O invalid, R its replacement (key k).
    fn invalid_and_replaced(s: &mut Store) {
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "O", b"r1", 100).unwrap();
        s.mark_committed("O").unwrap();
        assert!(s.mark_invalid("O", "unknown Ironwood anchor").unwrap());
        s.record_send(Some("k"), "R", b"r2", 120, Some("O"), None).unwrap();
        s.mark_committed("R").unwrap();
    }

    fn settled_keys(s: &Store, tip: u32) -> Vec<(String, bool)> {
        s.settled(tip, FINALITY_MARGIN)
            .unwrap()
            .into_iter()
            .filter(|x| x.idempotency_key.is_some())
            .map(|x| (x.txid, x.paid))
            .collect()
    }

    /// (a) The original is mined after all (a reorg back): the payment is paid
    /// by it, even once its replacement expires.
    #[test]
    fn a_payment_paid_by_its_original_stays_paid_when_the_replacement_expires() {
        let (_d, mut s) = store();
        invalid_and_replaced(&mut s);
        s.observe("O", Some(95), 96).unwrap();
        assert_eq!(s.key_outcome("k", 96, FINALITY_MARGIN).unwrap(), KeyOutcome::Unresolved);
        let late = 120 + FINALITY_MARGIN + 1;
        s.observe("R", None, late).unwrap();
        assert_eq!(s.key_outcome("k", late, FINALITY_MARGIN).unwrap(), KeyOutcome::Paid("O".into()));
        assert_eq!(settled_keys(&s, late), vec![("O".to_string(), true)], "one outcome for the key: paid");
    }

    /// (b) The replacement is mined: the original's expiry reports nothing for
    /// the key; the key reports paid once, with the replacement.
    #[test]
    fn an_expired_original_is_not_reported_unpaid_when_its_replacement_paid() {
        let (_d, mut s) = store();
        invalid_and_replaced(&mut s);
        s.observe("R", Some(105), 106).unwrap();
        let t = 100 + FINALITY_MARGIN + 1;
        s.observe("O", None, t).unwrap();
        assert_eq!(s.status("O").unwrap().unwrap().state, "expired");
        assert_eq!(settled_keys(&s, 106), vec![], "R not final yet, O's expiry says nothing");
        assert_eq!(settled_keys(&s, t), vec![], "R mined, not final yet");
        assert_eq!(settled_keys(&s, 105 + FINALITY_MARGIN - 1), vec![("R".to_string(), true)]);
    }

    /// (c) A replacement abandoned before commit, while the original is live
    /// (invalid, not expired): nothing final for the key.
    #[test]
    fn an_abandoned_replacement_reports_nothing_while_the_original_is_live() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "O", b"r1", 100).unwrap();
        s.mark_committed("O").unwrap();
        s.mark_invalid("O", "unknown Ironwood anchor").unwrap();
        s.record_send(Some("k"), "R", b"r2", 120, Some("O"), None).unwrap();
        s.abandon("R").unwrap();
        assert_eq!(settled_keys(&s, 50), vec![]);
        assert_eq!(s.key_outcome("k", 50, FINALITY_MARGIN).unwrap(), KeyOutcome::Unresolved);
        let late = 100 + FINALITY_MARGIN + 1;
        s.observe("O", None, late).unwrap();
        assert_eq!(settled_keys(&s, late), vec![("O".to_string(), false)], "all gone: not paid, once");
    }

    #[test]
    fn the_family_is_every_live_send_of_the_key() {
        let (_d, mut s) = store();
        invalid_and_replaced(&mut s);
        let txids = |s: &Store| s.family("R").unwrap().into_iter().map(|f| f.0).collect::<Vec<_>>();
        assert_eq!(txids(&s), vec!["O", "R"]);
        s.observe("O", None, 100 + FINALITY_MARGIN + 1).unwrap();
        assert_eq!(txids(&s), vec!["R"], "an expired one can no longer be mined");
        s.record_prepared(None, "alone", b"r", 100).unwrap();
        assert_eq!(s.family("alone").unwrap().len(), 1);
    }

    #[test]
    fn anchor_rejections_count_in_a_row_and_an_acceptance_resets_them() {
        let (_d, mut s) = store();
        s.record_send(None, "tx", b"r", 100, None, Some((90, "ab"))).unwrap();
        s.mark_committed("tx").unwrap();
        assert_eq!(s.send_anchor("tx").unwrap(), Some((90, "ab".to_string())));
        assert_eq!(s.note_anchor_rejection("tx").unwrap(), 1);
        s.record_broadcast("tx", true, None, None).unwrap();
        assert_eq!(s.note_anchor_rejection("tx").unwrap(), 1, "reset by the acceptance");
        assert_eq!(s.note_anchor_rejection("tx").unwrap(), 2);
    }

    #[test]
    fn a_revived_send_is_rebroadcast_and_followed_by_its_key() {
        let (_d, mut s) = store();
        invalid_and_replaced(&mut s);
        s.mark_invalid("R", "unknown Ironwood anchor").unwrap();
        assert!(s.may_revive("O").unwrap() && !s.may_revive("none").unwrap());
        assert!(s.revive("O").unwrap());
        assert!(!s.may_revive("O").unwrap());
        assert!(!s.revive("O").unwrap(), "only an invalid send");
        assert_eq!(s.status("O").unwrap().unwrap().state, "pending");
        assert!(matches!(s.claim("k", "m", "h").unwrap(), KeyState::InFlight { txid, .. } if txid == "O"));
    }

    /// Each pass looks only at payments not reported yet: with many finished
    /// payments, a later pass computes no outcome again.
    #[test]
    fn settled_payments_are_not_rescanned() {
        use std::sync::atomic::Ordering::Relaxed;
        let (_d, mut s) = store();
        for i in 0..300 {
            let (k, t) = (format!("k{i}"), format!("t{i}"));
            s.claim(&k, "m", "h").unwrap();
            s.record_prepared(Some(&k), &t, b"r", 100).unwrap();
            s.mark_committed(&t).unwrap();
            if i % 2 == 0 {
                s.observe(&t, Some(90), 200).unwrap();
            } else {
                s.observe(&t, None, 200).unwrap();
            }
        }
        let first = s.settled(200, FINALITY_MARGIN).unwrap();
        assert_eq!(first.len(), 300);
        assert_eq!(s.outcome_queries.swap(0, Relaxed), 300);
        s.mark_reported_all(&first, &[]).unwrap();
        assert!(s.settled(201, FINALITY_MARGIN).unwrap().is_empty());
        assert_eq!(s.outcome_queries.load(Relaxed), 0, "no payment computed again");
        // The queries use the indexes.
        let plan: Vec<String> = s
            .conn
            .prepare(
                "EXPLAIN QUERY PLAN SELECT DISTINCT idempotency_key FROM sends WHERE idempotency_key IS NOT NULL
                   AND reported_at IS NULL AND state = 'expired'",
            )
            .unwrap()
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(plan.iter().any(|p| p.contains("sends_to_report") || p.contains("sends_by_key")), "{plan:?}");
        let by_key: Vec<String> = s
            .conn
            .prepare("EXPLAIN QUERY PLAN SELECT txid FROM sends WHERE idempotency_key = 'k1'")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(by_key.iter().any(|p| p.contains("sends_by_key")), "{by_key:?}");
    }

    /// An original is not revived while its replacement is live (pending or
    /// mined): the key stays with the replacement.
    #[test]
    fn an_original_is_not_revived_over_a_live_replacement() {
        let (_d, mut s) = store();
        invalid_and_replaced(&mut s);
        assert!(!s.may_revive("O").unwrap() && !s.revive("O").unwrap(), "R pending");
        s.observe("R", Some(105), 106).unwrap();
        assert!(!s.revive("O").unwrap(), "R mined");
        assert_eq!(s.status("O").unwrap().unwrap().state, "invalid");
        assert!(matches!(s.claim("k", "m", "h").unwrap(), KeyState::InFlight { txid, .. } if txid == "R"));
    }

    #[test]
    fn a_different_rejection_resets_the_anchor_count_and_revival_clears_it() {
        let (_d, mut s) = store();
        s.record_prepared(None, "tx", b"r", 100).unwrap();
        s.mark_committed("tx").unwrap();
        s.record_broadcast("tx", false, Some("unknown Ironwood anchor"), None).unwrap();
        assert_eq!(s.note_anchor_rejection("tx").unwrap(), 1);
        s.record_broadcast("tx", false, Some("insufficient fee"), None).unwrap();
        s.record_broadcast("tx", false, Some("unknown Ironwood anchor"), None).unwrap();
        assert_eq!(s.note_anchor_rejection("tx").unwrap(), 1, "the run restarted");
        s.record_broadcast("tx", false, None, Some("connection refused")).unwrap();
        assert_eq!(s.note_anchor_rejection("tx").unwrap(), 2, "a transport error is not a rejection");
        s.mark_invalid("tx", "unknown Ironwood anchor").unwrap();
        assert!(s.revive("tx").unwrap());
        let st = s.status("tx").unwrap().unwrap();
        assert_eq!((st.rejected_reason, st.last_error), (None, None));
    }

    /// A send log from before this version, with many sends already final:
    /// the upgrade marks them reported, so the first pass evaluates only the
    /// one still shallow.
    #[test]
    fn an_upgrade_marks_sends_already_final_as_reported() {
        use std::sync::atomic::Ordering::Relaxed;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("z.sqlite");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE sends (txid TEXT PRIMARY KEY, raw BLOB NOT NULL, expiry_height INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK (state IN ('prepared','pending','accepted','mined','expired','abandoned')),
                    mined_height INTEGER, attempts INTEGER NOT NULL DEFAULT 0, rejected_reason TEXT, last_error TEXT,
                    idempotency_key TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);",
            )
            .unwrap();
            let mut ins =
                c.prepare("INSERT INTO sends VALUES (?1, x'00', 2000, ?2, ?3, 1, NULL, NULL, ?4, 1, 1)").unwrap();
            for i in 0..1000u32 {
                let (state, mined) = if i % 2 == 0 { ("mined", Some(500 + i)) } else { ("expired", None) };
                ins.execute(params![format!("t{i}"), state, mined, format!("k{i}")]).unwrap();
            }
            // The highest mined send, and one 5 blocks below it: neither is
            // provably final at upgrade time (the tip is not known there).
            ins.execute(params!["top", "mined", 2000u32, "kt"]).unwrap();
            ins.execute(params!["shallow", "mined", 1995u32, "ks"]).unwrap();
        }
        let s = Store::open(&path).unwrap();
        let mut first: Vec<String> = s.settled(2100, FINALITY_MARGIN).unwrap().into_iter().map(|x| x.txid).collect();
        first.sort();
        assert_eq!(first, vec!["shallow", "top"]);
        assert_eq!(s.outcome_queries.load(Relaxed), 2, "only the two not yet provably final are evaluated");
    }

    /// A wallet catching up (rebuilt store, history below a reported send's
    /// block) is asked about its sends at the height its history is complete
    /// to: a paid send above it is neither reopened nor failed "safe to
    /// retry". Once the history covers it, a real reorg still reopens it.
    #[test]
    fn a_wallet_catching_up_neither_reopens_nor_fails_a_paid_send() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "tx", b"r", 105).unwrap();
        s.mark_committed("tx").unwrap();
        s.observe("tx", Some(100), 120).unwrap();
        let paid = s.settled(120, FINALITY_MARGIN).unwrap();
        s.mark_reported_all(&paid, &[]).unwrap();
        let done = KeyState::Done { txid: "tx".into() };
        assert_eq!(s.claim("k", "m", "h").unwrap(), done);
        // Rebuilt store, history at 50, then 99 (scanned past expiry + margin).
        assert!(s.recently_paid(50).unwrap().is_empty());
        for known in [50, 99] {
            assert!(s.unsettled(known).unwrap().iter().any(|p| p.txid == "tx"));
            s.observe("tx", None, known).unwrap();
            assert_eq!(s.claim("k", "m", "h").unwrap(), done, "at {known}");
        }
        // The history reaches it: mined, still paid.
        s.observe("tx", Some(100), 140).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), done);
        // A reorg the history does cover (at 110) un-mines it: reopened.
        s.observe("tx", None, 110).unwrap();
        assert!(matches!(s.claim("k", "m", "h").unwrap(), KeyState::InFlight { .. }));
    }

    /// Regression (review M6): a TEX payment's hop is mined and the payment
    /// itself expires. Nothing reached the recipient: the payment reports
    /// `final_not_paid` and the hop (an internal transfer) reports nothing,
    /// not a `final_paid` of its own; reporting the payment closes the hop,
    /// and the hop is not watched for reorgs on its own.
    #[test]
    fn a_tex_hop_is_reported_only_through_its_payment() {
        for key in [Some("k"), None] {
            let (_d, mut s) = store();
            if let Some(k) = key {
                s.claim(k, "m", "h").unwrap();
            }
            s.record_hop("hop", b"h", 110, "pay").unwrap();
            s.record_prepared(key, "pay", b"p", 110).unwrap();
            s.mark_committed("hop").unwrap();
            s.mark_committed("pay").unwrap();
            s.observe("hop", Some(100), 130).unwrap();
            s.observe("pay", None, 130).unwrap();
            let settled = s.settled(130, FINALITY_MARGIN).unwrap();
            let outcomes: Vec<(&str, bool)> = settled.iter().map(|x| (x.txid.as_str(), x.paid)).collect();
            assert_eq!(outcomes, vec![("pay", false)], "key {key:?}");
            s.mark_reported_all(&settled, &[]).unwrap();
            let open: i64 =
                s.conn.query_row("SELECT count(*) FROM sends WHERE reported_at IS NULL", [], |r| r.get(0)).unwrap();
            assert_eq!(open, 0, "the hop is closed with its payment");
            assert!(s.settled(140, FINALITY_MARGIN).unwrap().is_empty());
            assert!(s.recently_paid(130).unwrap().is_empty(), "the hop is no paid withdrawal");
        }
    }

    /// A send reported paid and then un-mined by a reorg deeper than the
    /// finality margin: its payment is open again and a notice is due once.
    #[test]
    fn a_reorg_deeper_than_finality_reopens_a_reported_payment() {
        let (_d, mut s) = store();
        s.claim("k", "m", "h").unwrap();
        s.record_prepared(Some("k"), "tx", b"r", 1000).unwrap();
        s.mark_committed("tx").unwrap();
        s.observe("tx", Some(100), 120).unwrap();
        let paid = s.settled(120, FINALITY_MARGIN).unwrap();
        assert_eq!(paid.len(), 1);
        s.mark_reported_all(&paid, &[]).unwrap();
        assert_eq!(s.claim("k", "m", "h").unwrap(), KeyState::Done { txid: "tx".into() });
        assert_eq!(s.recently_paid(150).unwrap(), vec!["tx".to_string()]);
        assert!(s.recently_paid(100 + REORG_WATCH).unwrap().is_empty(), "watched for a while only");
        // A wallet scanned only up to below the send (rescanning from its
        // birthday) cannot tell whether it is still mined: not checked yet.
        assert_eq!(s.recently_paid(100).unwrap(), vec!["tx".to_string()]);
        assert!(s.recently_paid(99).unwrap().is_empty(), "above the scanned height");
        assert!(s.recently_paid(1).unwrap().is_empty(), "far above the scanned height");
        // A reorg that left it mined, in a block at another height.
        assert!(s.paid_moved("tx", 94).unwrap());
        assert!(!s.paid_moved("tx", 94).unwrap(), "already there");
        assert_eq!(s.status("tx").unwrap().unwrap().mined_height, Some(94));
        assert_eq!(s.recently_paid(94 + REORG_WATCH - 1).unwrap(), vec!["tx".to_string()]);
        assert!(s.recently_paid(94 + REORG_WATCH).unwrap().is_empty(), "watched from the block it is in now");
        assert!(s.paid_moved("tx", 100).unwrap());

        assert!(s.reorged_after_report("tx").unwrap());
        assert!(!s.reorged_after_report("tx").unwrap(), "once");
        assert_eq!(s.reorged().unwrap(), vec![("tx".to_string(), Some("k".to_string()))]);
        assert!(matches!(s.claim("k", "m", "h").unwrap(), KeyState::InFlight { .. }));
        assert_eq!(s.status("tx").unwrap().unwrap().state, "pending");
        s.mark_reported_all(&[], &["tx".to_string()]).unwrap();
        assert!(s.reorged().unwrap().is_empty(), "the notice went out");
        // Mined again and final again: reported again.
        s.observe("tx", Some(130), 140).unwrap();
        assert_eq!(s.settled(140, FINALITY_MARGIN).unwrap().len(), 1);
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

    /// A send interrupted after it was recorded and before the wallet
    /// committed it is abandoned at the next start; its PCZT is open again,
    /// so a retried `sendpczt` sends it instead of reporting a txid that was
    /// never broadcast.
    #[test]
    fn an_abandoned_send_opens_its_pczt_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        let mut s = Store::open(&path).unwrap();
        s.save_pczt("aa", b"p", 100, 10_000).unwrap();
        assert!(s.claim_pczt("aa").unwrap());
        s.record_prepared(None, "aa", b"raw", 100).unwrap();
        drop(s);
        let mut s = Store::open(&path).unwrap();
        assert_eq!(s.pczt("aa").unwrap().unwrap().2, "sent", "recorded: may have been committed");
        assert!(s.is_send("aa").unwrap());
        // Reconciliation finds the wallet never committed it.
        s.abandon("aa").unwrap();
        assert_eq!(s.pczt("aa").unwrap().unwrap().2, "open");
        assert!(!s.is_send("aa").unwrap(), "an abandoned send was not sent");
        assert!(s.claim_pczt("aa").unwrap(), "it can be sent again");
        drop(s);
        let s = Store::open(&path).unwrap();
        assert_eq!(s.pczt("aa").unwrap().unwrap().2, "open", "an interrupted send of it again: still open");
    }

    /// A second open of the same store (a wallet loaded again while its
    /// first instance was still finishing a send) frees keys still
    /// `building`; the first instance's send must then not record under the
    /// key another request may have claimed since.
    #[test]
    fn a_send_whose_key_claim_was_freed_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        let mut first = Store::open(&path).unwrap();
        assert!(matches!(first.claim("k", "sendtoaddress", "h").unwrap(), KeyState::New));
        let mut second = Store::open(&path).unwrap();
        assert!(matches!(second.claim("k", "sendtoaddress", "h").unwrap(), KeyState::New), "freed, claimed again");
        second.record_prepared(Some("k"), "B", b"b", 100).unwrap();
        assert!(first.record_prepared(Some("k"), "A", b"a", 100).is_err(), "the stale send must not record");
        assert!(!first.is_send("A").unwrap());
    }
}
