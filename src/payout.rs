//! Payout batches (`zipherd_payout`): one request paying many recipients,
//! split across as many transactions as the size limit needs, recorded
//! durably before anything is signed, and resumable after a crash without
//! paying anyone twice.
//!
//! How a batch stays safe:
//! - The request is validated in full, split into transactions (the split
//!   never changes afterwards), and the batch, its transactions and its
//!   recipients are stored in one SQLite transaction before any transaction
//!   is built. Amounts are integer zatoshis throughout.
//! - Transaction `seq` of batch `id` is sent like any other send, under the
//!   idempotency key `zipherd-payout/<id>/<seq>`. That key is what says
//!   whether it was paid: a retried request, a restart or the background
//!   resumer that reaches the same transaction gets its txid back instead of
//!   building a second one. The batch tables only cache the txid. Clients
//!   cannot use keys with that prefix, and the batch's own key is reserved
//!   in the same key registry as ordinary sends, so a key is one payment.
//! - Transactions are built one at a time, in order. A build that fails
//!   before signing (funds not spendable yet, wallet locked, fee over the
//!   cap) leaves the transaction pending, and the batch resumes later.
//! - A transaction that expires unmined fails its recipients. They are never
//!   paid again automatically: pay them in a new batch.
//! - A transaction a reorg made invalid (its anchor block is gone and the
//!   node refuses it; see `send_rpc::invalidate_if_dead`) is rebuilt under
//!   its own key with the same recipients. The replacement must spend an input
//!   of every transaction of that key, so at most one of them is ever mined,
//!   and the batch follows whichever one the key resolves to.

use std::ops::Range;
use std::path::Path;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::tx_size::Shape;

/// Shielded actions kept free in every payout transaction for spends beyond
/// its outputs (a transaction with more inputs than outputs has more actions).
pub const SPEND_HEADROOM: usize = 10;

/// Most recipients one batch may hold.
pub const MAX_RECIPIENTS: usize = 10_000;

/// ZIP 317 marginal fee per logical action, and the grace actions.
pub const MARGINAL_FEE: u64 = 5_000;
pub const GRACE_ACTIONS: u64 = 2;

/// How a recipient is paid, for sizing its transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An Orchard/Ironwood output.
    Shielded,
    /// A P2PKH/P2SH output.
    Transparent,
}

/// The upper bound on the size of a payout transaction paying `shielded`
/// shielded and `transparent` transparent recipients, from notes only: every
/// shielded output, one change output and [`SPEND_HEADROOM`] spare actions
/// in one bundle, a padded second shielded bundle, the transparent outputs.
pub fn payout_shape(shielded: usize, transparent: usize) -> Shape {
    Shape {
        transparent_outputs: transparent,
        orchard_actions: 2,
        ironwood_actions: (shielded + 1).max(2) + SPEND_HEADROOM,
        ..Default::default()
    }
}

/// A lower bound on any transaction paying these recipients (one bundle, no
/// change, no spare actions): when even this is over the limit, no single
/// transaction can pay them.
pub fn min_shape(shielded: usize, transparent: usize) -> Shape {
    let actions = if shielded == 0 { 0 } else { shielded.max(2) };
    Shape { transparent_outputs: transparent, ironwood_actions: actions, ..Default::default() }
}

/// The size limit payouts plan against (`max_tx_bytes`; 0, no check, still
/// plans against the relay default).
pub fn plan_limit(max_tx_bytes: usize) -> usize {
    if max_tx_bytes == 0 { crate::tx_size::DEFAULT_MAX_TX_BYTES } else { max_tx_bytes }
}

/// Split recipients (in request order) into consecutive transactions: each
/// as large as fits under `max_bytes` (by [`payout_shape`]) and holds at most
/// `max_per_tx` recipients. Every recipient lands in exactly one transaction,
/// in order.
pub fn split(kinds: &[Kind], max_bytes: usize, max_per_tx: usize) -> Result<Vec<Range<usize>>, String> {
    let max_per_tx = max_per_tx.max(1);
    let mut out = Vec::new();
    let mut start = 0;
    let (mut s, mut t) = (0usize, 0usize);
    for (i, k) in kinds.iter().enumerate() {
        let (s2, t2) = match k {
            Kind::Shielded => (s + 1, t),
            Kind::Transparent => (s, t + 1),
        };
        let fits = payout_shape(s2, t2).bytes() <= max_bytes && i - start < max_per_tx;
        if fits {
            (s, t) = (s2, t2);
            continue;
        }
        if i == start {
            return Err(format!("recipient {i} alone does not fit in a transaction under {max_bytes} bytes"));
        }
        out.push(start..i);
        start = i;
        (s, t) = match k {
            Kind::Shielded => (1, 0),
            Kind::Transparent => (0, 1),
        };
        if payout_shape(s, t).bytes() > max_bytes {
            return Err(format!("recipient {i} alone does not fit in a transaction under {max_bytes} bytes"));
        }
    }
    if start < kinds.len() {
        out.push(start..kinds.len());
    }
    Ok(out)
}

/// A ZIP 317 estimate for a payout transaction that cannot be proposed now
/// (its funds are not spendable yet): outputs plus one change output, as if
/// the inputs fit in the same actions.
pub fn estimate_fee(shielded: usize, transparent: usize) -> u64 {
    MARGINAL_FEE * (shielded as u64 + 1 + transparent as u64).max(GRACE_ACTIONS)
}

/// Share `fee` among `n` recipients in zatoshis: equal parts, the remainder
/// one zatoshi each to the first recipients. The shares sum to `fee` exactly.
pub fn fee_shares(fee: u64, n: usize) -> Vec<u64> {
    if n == 0 {
        return vec![];
    }
    let base = fee / n as u64;
    let rem = (fee % n as u64) as usize;
    (0..n).map(|i| base + u64::from(i < rem)).collect()
}

/// One recipient of a batch, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payee {
    pub address: String,
    pub amount_zat: u64,
    pub memo: Option<Vec<u8>>,
    pub kind: Kind,
}

/// The identity of a payout request: what it pays, in order, and its limits.
pub fn request_hash(payees: &[Payee], max_fee_zat: Option<u64>, max_per_tx: usize) -> String {
    let mut h = Sha256::new();
    h.update(format!("payout-batch|{max_fee_zat:?}|{max_per_tx}|").as_bytes());
    for p in payees {
        h.update(
            format!("{}|{}|{};", p.address, p.amount_zat, p.memo.as_deref().map(hex::encode).unwrap_or_default())
                .as_bytes(),
        );
    }
    hex::encode(h.finalize())
}

/// Every payout transaction's idempotency key starts with this.
pub const KEY_PREFIX: &str = "zipherd-payout/";

/// The idempotency key transaction `seq` of batch `id` is sent under.
pub fn send_key(id: &str, seq: usize) -> String {
    format!("{KEY_PREFIX}{id}/{seq}")
}

pub fn new_batch_id() -> String {
    let mut b = [0u8; 16];
    let _ = getrandom::fill(&mut b);
    hex::encode(b)
}

/// A transaction of a batch as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxRow {
    pub seq: usize,
    pub send_key: String,
    pub planned_fee_zat: u64,
    pub txid: Option<String>,
    pub fee_zat: Option<u64>,
    /// `pending` (not built yet), `sent`, `failed` (its send expired unmined:
    /// nothing paid) or `cancelled` (never built).
    pub state: String,
    pub error: Option<String>,
}

/// A recipient as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientRow {
    pub index: usize,
    pub seq: usize,
    pub address: String,
    pub amount_zat: u64,
    pub memo: Option<Vec<u8>>,
}

/// A batch as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRow {
    pub id: String,
    pub idempotency_key: String,
    pub request_hash: String,
    pub max_fee_zat: Option<u64>,
    pub created_at: i64,
    pub last_error: Option<String>,
    pub attempts: u32,
    pub last_attempt_at: i64,
    /// Why the batch stopped building until an operator acts (it is not
    /// retried; `zipherd_cancelpayout` cancels what is left).
    pub blocked: Option<String>,
}

/// What [`PayoutDb::resplit`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Resplit {
    /// Split into transactions with these sequence numbers.
    Split(Vec<usize>),
    /// Not split: the batch would go over its fee budget, so it is blocked.
    OverBudget { planned: u64, cap: u64 },
}

/// What a create call found.
#[derive(Debug, PartialEq, Eq)]
pub enum Created {
    New(String),
    /// The key was used before for the same request: that batch.
    Existing(String),
    /// The key was used for a different request.
    Conflict,
}

/// Payout batches, in zipherd's own database (`zipherd.sqlite`).
pub struct PayoutDb {
    conn: Connection,
}

impl PayoutDb {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        // No wallet data in temporary files outside the data directory.
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS payout_batches (
                id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                request_hash TEXT NOT NULL,
                max_fee_zat INTEGER,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                last_error TEXT,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_attempt_at INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS payout_txs (
                batch_id TEXT NOT NULL REFERENCES payout_batches(id),
                seq INTEGER NOT NULL,
                send_key TEXT NOT NULL UNIQUE,
                planned_fee_zat INTEGER NOT NULL,
                txid TEXT,
                fee_zat INTEGER,
                state TEXT NOT NULL CHECK (state IN ('pending','sent','failed','cancelled','split')),
                error TEXT,
                PRIMARY KEY (batch_id, seq)
             );
             CREATE TABLE IF NOT EXISTS payout_recipients (
                batch_id TEXT NOT NULL REFERENCES payout_batches(id),
                idx INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                address TEXT NOT NULL,
                amount_zat INTEGER NOT NULL CHECK (amount_zat > 0),
                memo BLOB,
                PRIMARY KEY (batch_id, idx)
             );
             CREATE TABLE IF NOT EXISTS mining_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
             );",
        )?;
        // Databases from before a batch could be blocked.
        let has_blocked: bool =
            conn.prepare("SELECT 1 FROM pragma_table_info('payout_batches') WHERE name = 'blocked'")?.exists([])?;
        if !has_blocked {
            conn.execute_batch("ALTER TABLE payout_batches ADD COLUMN blocked TEXT")?;
        }
        // Databases from before transactions could be split again at build time.
        let sql: String =
            conn.query_row("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'payout_txs'", [], |r| {
                r.get(0)
            })?;
        if !sql.contains("'split'") {
            // A table rebuild: foreign keys are checked again afterwards.
            let fk: bool = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
            conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
            conn.execute_batch(
                "BEGIN;
                 CREATE TABLE payout_txs_new (
                    batch_id TEXT NOT NULL REFERENCES payout_batches(id),
                    seq INTEGER NOT NULL,
                    send_key TEXT NOT NULL UNIQUE,
                    planned_fee_zat INTEGER NOT NULL,
                    txid TEXT,
                    fee_zat INTEGER,
                    state TEXT NOT NULL CHECK (state IN ('pending','sent','failed','cancelled','split')),
                    error TEXT,
                    PRIMARY KEY (batch_id, seq)
                 );
                 INSERT INTO payout_txs_new SELECT batch_id, seq, send_key, planned_fee_zat, txid, fee_zat, state, error
                    FROM payout_txs;
                 DROP TABLE payout_txs;
                 ALTER TABLE payout_txs_new RENAME TO payout_txs;
                 COMMIT;",
            )?;
            if fk {
                conn.execute_batch("PRAGMA foreign_keys = ON;")?;
            }
        }
        Ok(Self { conn })
    }

    /// Split pending transaction `seq` of batch `id` into `parts` (ranges of
    /// its recipients in index order, with planned fees), because it no longer
    /// fits in one transaction from the notes spendable now. Atomic: the new
    /// transactions (sequence numbers after the batch's last, send keys
    /// `<its key>/<m>`) and the recipients' move are stored together, and `seq`
    /// becomes `split`, never built. The caller checked that nothing was ever
    /// recorded under its send key, or that our node refused what was as
    /// larger than its mempool maximum on its first broadcast (wallet-built,
    /// so its bytes never left the node; still watched until it expires).
    /// Returns the new sequence numbers.
    ///
    /// When the parts' planned fees, with the fees of the batch's other
    /// transactions (sent, or planned), would pass its `max_fee_zat`, nothing
    /// is split: the batch is blocked with the reason instead (a later part
    /// would fail its fee check on every attempt), and `Resplit::OverBudget`
    /// is returned.
    pub fn resplit(&mut self, id: &str, seq: usize, parts: &[(Range<usize>, u64)]) -> Result<Resplit> {
        let tx = self.conn.transaction()?;
        let cap: Option<i64> =
            tx.query_row("SELECT max_fee_zat FROM payout_batches WHERE id = ?1", [id], |r| r.get(0))?;
        if let Some(cap) = cap {
            let others: i64 = tx.query_row(
                "SELECT COALESCE(SUM(CASE WHEN state = 'sent' THEN COALESCE(fee_zat, planned_fee_zat)
                                          ELSE planned_fee_zat END), 0)
                 FROM payout_txs WHERE batch_id = ?1 AND seq != ?2 AND state IN ('sent','pending')",
                params![id, seq as i64],
                |r| r.get(0),
            )?;
            let new: u64 = parts.iter().map(|(_, f)| *f).sum();
            let planned = u64::try_from(others)?.saturating_add(new);
            let cap = u64::try_from(cap)?;
            if planned > cap {
                let why = format!(
                    "transaction {} no longer fits in one transaction, and splitting it would bring the batch's \
                     fees to about {planned} zatoshis, over max_fee_zat {cap}; merge notes and pay the rest in a new \
                     batch (zipherd_cancelpayout cancels what was not sent)",
                    seq + 1
                );
                tx.execute(
                    "UPDATE payout_batches SET blocked = ?2, last_error = ?2, updated_at = unixepoch() WHERE id = ?1",
                    params![id, why],
                )?;
                tx.commit()?;
                return Ok(Resplit::OverBudget { planned, cap });
            }
        }
        let (state, key): (String, String) = tx.query_row(
            "SELECT state, send_key FROM payout_txs WHERE batch_id = ?1 AND seq = ?2",
            params![id, seq as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if state != "pending" {
            bail!("transaction {seq} of {id} is {state}, not pending");
        }
        let idx: Vec<i64> = tx
            .prepare("SELECT idx FROM payout_recipients WHERE batch_id = ?1 AND seq = ?2 ORDER BY idx")?
            .query_map(params![id, seq as i64], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let covered: Vec<usize> = parts.iter().flat_map(|(r, _)| r.clone()).collect();
        if parts.len() < 2 || covered != (0..idx.len()).collect::<Vec<_>>() {
            bail!("internal error: the new split does not cover every recipient of the transaction exactly once");
        }
        let last: i64 = tx.query_row("SELECT MAX(seq) FROM payout_txs WHERE batch_id = ?1", [id], |r| r.get(0))?;
        let mut out = vec![];
        for (m, (range, fee)) in parts.iter().enumerate() {
            let new = last + 1 + m as i64;
            tx.execute(
                "INSERT INTO payout_txs (batch_id, seq, send_key, planned_fee_zat, state)
                 VALUES (?1, ?2, ?3, ?4, 'pending')",
                params![id, new, format!("{key}/{m}"), i64::try_from(*fee)?],
            )?;
            for i in range.clone() {
                tx.execute(
                    "UPDATE payout_recipients SET seq = ?3 WHERE batch_id = ?1 AND idx = ?2",
                    params![id, idx[i], new],
                )?;
            }
            out.push(new as usize);
        }
        let list: Vec<String> = out.iter().map(|n| (n + 1).to_string()).collect();
        tx.execute(
            "UPDATE payout_txs SET state = 'split', error = ?3 WHERE batch_id = ?1 AND seq = ?2",
            params![
                id,
                seq as i64,
                format!("split into transactions {} to fit the notes spendable now", list.join(", "))
            ],
        )?;
        tx.commit()?;
        Ok(Resplit::Split(out))
    }

    /// Store a new batch (all of it, atomically), or find the one `key`
    /// already names. `txs` are the recipient ranges with their planned fees.
    pub fn create(
        &mut self,
        key: &str,
        hash: &str,
        max_fee_zat: Option<u64>,
        payees: &[Payee],
        txs: &[(Range<usize>, u64)],
    ) -> Result<Created> {
        let tx = self.conn.transaction()?;
        let existing: Option<(String, String)> = tx
            .query_row("SELECT id, request_hash FROM payout_batches WHERE idempotency_key = ?1", [key], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if let Some((id, h)) = existing {
            return Ok(if h == hash { Created::Existing(id) } else { Created::Conflict });
        }
        // Every recipient exactly once, in order.
        let covered: Vec<usize> = txs.iter().flat_map(|(r, _)| r.clone()).collect();
        if covered != (0..payees.len()).collect::<Vec<_>>() {
            bail!("internal error: the split does not cover every recipient exactly once");
        }
        let id = new_batch_id();
        tx.execute(
            "INSERT INTO payout_batches (id, idempotency_key, request_hash, max_fee_zat, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, unixepoch(), unixepoch())",
            params![id, key, hash, max_fee_zat.map(i64::try_from).transpose()?],
        )?;
        for (seq, (range, fee)) in txs.iter().enumerate() {
            tx.execute(
                "INSERT INTO payout_txs (batch_id, seq, send_key, planned_fee_zat, state)
                 VALUES (?1, ?2, ?3, ?4, 'pending')",
                params![id, seq as i64, send_key(&id, seq), i64::try_from(*fee)?],
            )?;
            for i in range.clone() {
                let p = &payees[i];
                tx.execute(
                    "INSERT INTO payout_recipients (batch_id, idx, seq, address, amount_zat, memo)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![id, i as i64, seq as i64, p.address, i64::try_from(p.amount_zat)?, p.memo],
                )?;
            }
        }
        tx.commit()?;
        Ok(Created::New(id))
    }

    pub fn batch(&self, id_or_key: &str) -> Result<Option<BatchRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, idempotency_key, request_hash, max_fee_zat, created_at, last_error, attempts, last_attempt_at,
                    blocked
                 FROM payout_batches WHERE id = ?1 OR idempotency_key = ?1",
                [id_or_key],
                |r| {
                    Ok(BatchRow {
                        id: r.get(0)?,
                        idempotency_key: r.get(1)?,
                        request_hash: r.get(2)?,
                        max_fee_zat: r.get::<_, Option<i64>>(3)?.map(|v| v as u64),
                        created_at: r.get(4)?,
                        last_error: r.get(5)?,
                        attempts: r.get(6)?,
                        last_attempt_at: r.get(7)?,
                        blocked: r.get(8)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn txs(&self, id: &str) -> Result<Vec<TxRow>> {
        let mut q = self.conn.prepare(
            "SELECT seq, send_key, planned_fee_zat, txid, fee_zat, state, error FROM payout_txs
             WHERE batch_id = ?1 ORDER BY seq",
        )?;
        let rows = q.query_map([id], |r| {
            Ok(TxRow {
                seq: r.get::<_, i64>(0)? as usize,
                send_key: r.get(1)?,
                planned_fee_zat: r.get::<_, i64>(2)? as u64,
                txid: r.get(3)?,
                fee_zat: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
                state: r.get(5)?,
                error: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn recipients(&self, id: &str) -> Result<Vec<RecipientRow>> {
        let mut q = self.conn.prepare(
            "SELECT idx, seq, address, amount_zat, memo FROM payout_recipients WHERE batch_id = ?1 ORDER BY idx",
        )?;
        let rows = q.query_map([id], |r| {
            Ok(RecipientRow {
                index: r.get::<_, i64>(0)? as usize,
                seq: r.get::<_, i64>(1)? as usize,
                address: r.get(2)?,
                amount_zat: r.get::<_, i64>(3)? as u64,
                memo: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Batches with a transaction still to build, oldest first.
    pub fn unfinished(&self) -> Result<Vec<String>> {
        let mut q = self.conn.prepare(
            "SELECT b.id FROM payout_batches b WHERE b.blocked IS NULL AND EXISTS
               (SELECT 1 FROM payout_txs t WHERE t.batch_id = b.id AND t.state = 'pending')
             ORDER BY b.created_at, b.id",
        )?;
        let rows = q.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Every batch id, oldest first.
    pub fn batch_ids(&self) -> Result<Vec<String>> {
        let mut q = self.conn.prepare("SELECT id FROM payout_batches ORDER BY created_at, id")?;
        let rows = q.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The batch whose transaction is sent under `send_key`.
    pub fn batch_of_key(&self, send_key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT batch_id FROM payout_txs WHERE send_key = ?1", [send_key], |r| r.get(0))
            .optional()?)
    }

    /// The transaction a sent one's key resolves to now (a replacement, or
    /// the original mined after all): cache it, and learn its fee again.
    pub fn set_txid(&self, id: &str, seq: usize, txid: &str, fee_zat: Option<u64>) -> Result<()> {
        self.conn.execute(
            "UPDATE payout_txs SET txid = ?3, fee_zat = ?4
             WHERE batch_id = ?1 AND seq = ?2 AND state = 'sent' AND txid IS NOT ?3",
            params![id, seq as i64, txid, fee_zat.map(i64::try_from).transpose()?],
        )?;
        Ok(())
    }

    /// Transaction `seq` was sent as `txid` (only a pending one moves).
    pub fn set_sent(&self, id: &str, seq: usize, txid: &str, fee_zat: Option<u64>) -> Result<()> {
        self.conn.execute(
            "UPDATE payout_txs SET state = 'sent', txid = ?3, fee_zat = ?4, error = NULL
             WHERE batch_id = ?1 AND seq = ?2 AND state = 'pending'",
            params![id, seq as i64, txid, fee_zat.map(i64::try_from).transpose()?],
        )?;
        self.conn.execute(
            "UPDATE payout_batches SET attempts = 0, last_error = NULL, updated_at = unixepoch() WHERE id = ?1",
            [id],
        )?;
        Ok(())
    }

    /// Fill in the fee of transaction `seq`, sent as `txid`, once it is known
    /// (not if the transaction followed its key to another txid meanwhile).
    pub fn set_fee(&self, id: &str, seq: usize, txid: &str, fee_zat: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE payout_txs SET fee_zat = ?4 WHERE batch_id = ?1 AND seq = ?2 AND txid = ?3 AND fee_zat IS NULL",
            params![id, seq as i64, txid, i64::try_from(fee_zat)?],
        )?;
        Ok(())
    }

    /// Transaction `seq` will never pay (its send resolved as not paid).
    pub fn set_failed(&self, id: &str, seq: usize, why: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE payout_txs SET state = 'failed', error = ?3 WHERE batch_id = ?1 AND seq = ?2 AND state IN ('pending','sent')",
            params![id, seq as i64, why],
        )?;
        Ok(())
    }

    pub fn set_cancelled(&self, id: &str, seq: usize) -> Result<()> {
        self.conn.execute(
            "UPDATE payout_txs SET state = 'cancelled' WHERE batch_id = ?1 AND seq = ?2 AND state = 'pending'",
            params![id, seq as i64],
        )?;
        Ok(())
    }

    /// Stop building the batch until an operator acts (see [`BatchRow::blocked`]).
    pub fn set_blocked(&self, id: &str, why: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE payout_batches SET blocked = ?2, last_error = ?2, updated_at = unixepoch() WHERE id = ?1",
            params![id, why],
        )?;
        Ok(())
    }

    /// A build attempt stopped (nothing signed): note why, for status and backoff.
    pub fn attempt_failed(&self, id: &str, why: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE payout_batches SET last_error = ?2, attempts = attempts + 1, last_attempt_at = unixepoch(),
                updated_at = unixepoch() WHERE id = ?1",
            params![id, why],
        )?;
        Ok(())
    }

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self.conn.query_row("SELECT value FROM mining_meta WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn set_meta(&self, key: &str, value: Option<&str>) -> Result<()> {
        match value {
            Some(v) => self.conn.execute(
                "INSERT INTO mining_meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, v],
            )?,
            None => self.conn.execute("DELETE FROM mining_meta WHERE key = ?1", [key])?,
        };
        Ok(())
    }
}

/// The next transaction of a batch to build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextTx {
    pub seq: usize,
    pub send_key: String,
    pub recipients: Vec<RecipientRow>,
    /// What is left of the batch's fee budget for this transaction: the
    /// budget less the fees of the transactions sent and the planned fees of
    /// the ones after it.
    pub max_fee_zat: Option<u64>,
    /// Its position among the batch's transactions (from 1), and how many
    /// there are; a transaction split into others counts as those.
    pub number: usize,
    pub total: usize,
}

/// Position (from 1) of transaction `seq` among `txs` that were not split, and their count.
fn position(txs: &[TxRow], seq: usize) -> (usize, usize) {
    let live: Vec<usize> = txs.iter().filter(|t| t.state != "split").map(|t| t.seq).collect();
    (live.iter().position(|&s| s == seq).map_or(0, |i| i + 1), live.len())
}

/// Whether a client's idempotency key is in the namespace of the payout
/// transactions' own keys. Such keys are refused: a send under one would
/// otherwise be taken for a payout transaction and its recipients counted paid.
pub fn is_reserved_key(key: &str) -> bool {
    key.starts_with(KEY_PREFIX)
}

/// The request identity a payout transaction paying `recipients` is sent
/// under (`send_rpc::Work::canonical_hash`; the fee cap is not part of it).
pub fn child_hash(recipients: &[RecipientRow]) -> Result<String> {
    let recipients = recipients
        .iter()
        .map(|r| {
            Ok(crate::send::Recipient {
                address: r.address.clone(),
                amount: zcash_protocol::value::Zatoshis::from_u64(r.amount_zat)
                    .map_err(|_| anyhow::anyhow!("amount {} out of range", r.amount_zat))?,
                memo: r.memo.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(crate::send_rpc::Work::Payout { recipients, max_fee_zat: None }.canonical_hash(crate::store::PAYOUT_METHOD))
}

/// Why transaction `t`'s send key does not belong to it, if it does not: the
/// key was claimed by another method or for other recipients. Its txid then
/// pays someone else and must never be taken as this transaction's.
fn foreign_claim(store: &crate::store::Store, t: &TxRow, recipients: &[RecipientRow]) -> Result<Option<String>> {
    let Some((method, hash)) = store.key_identity(&t.send_key)? else { return Ok(None) };
    let mine: Vec<RecipientRow> = recipients.iter().filter(|r| r.seq == t.seq).cloned().collect();
    if method == crate::store::PAYOUT_METHOD && hash == child_hash(&mine)? {
        return Ok(None);
    }
    Ok(Some(format!(
        "the send key {} of transaction {} was used by another request ({method}), not this payout; its \
         transaction is not this batch's (zipherd_cancelpayout cancels what was not sent)",
        t.send_key,
        t.seq + 1
    )))
}

/// Settle what the send log already decided for the batch's pending
/// transactions, in order, up to the first whose send key is unused: a send
/// key holding a txid is sent, one resolved as failed paid nothing. A key
/// claimed by anything but this transaction's own send blocks the batch.
///
/// This is what makes a batch safe to resume after a crash at any point: a
/// transaction is built only when its send key is unused, and a send key is
/// claimed before anything is signed and holds the txid before the wallet
/// commits the transaction.
pub fn settle_pending(db: &PayoutDb, store: &crate::store::Store, id: &str) -> Result<()> {
    use crate::store::KeyState;
    loop {
        let txs = db.txs(id)?;
        let Some(t) = txs.iter().find(|t| t.state == "pending").cloned() else { return Ok(()) };
        let state = store.key_state(&t.send_key)?;
        if state.is_some()
            && let Some(why) = foreign_claim(store, &t, &db.recipients(id)?)?
        {
            db.set_blocked(id, &why)?;
            bail!(why);
        }
        match state {
            Some(KeyState::Failed { message, .. }) => db.set_failed(id, t.seq, &message)?,
            Some(KeyState::Done { txid } | KeyState::InFlight { txid, .. }) => db.set_sent(id, t.seq, &txid, None)?,
            Some(_) => bail!("a transaction of this batch is still being built"),
            None => return Ok(()),
        }
    }
}

/// What is left of the batch's fee budget for transaction `seq`: the budget
/// less the fees of the batch's other transactions, sent (their actual fee)
/// or still to build (their planned fee). Only one transaction of a key is
/// ever mined, so `seq`'s own earlier transactions do not count. A sent
/// transaction whose fee is not known yet stops it: an estimate could be
/// short of what it really paid, and the batch would pass its cap.
fn budget_left(batch: &BatchRow, txs: &[TxRow], seq: usize) -> Result<Option<u64>> {
    let Some(cap) = batch.max_fee_zat else { return Ok(None) };
    let mut others = 0u64;
    for x in txs.iter().filter(|x| x.seq != seq) {
        let fee = match x.state.as_str() {
            "pending" => x.planned_fee_zat,
            "sent" => x.fee_zat.with_context(|| {
                format!(
                    "the fee of transaction {} ({}) is not known yet, so neither is what is left of max_fee_zat; \
                     nothing more is built until it is",
                    position(txs, x.seq).0,
                    x.txid.as_deref().unwrap_or("?")
                )
            })?,
            _ => 0,
        };
        others = others.saturating_add(fee);
    }
    Ok(Some(cap.saturating_sub(others)))
}

/// Settle the batch's pending transactions (see [`settle_pending`]), then
/// return the first one still to build.
pub fn next_to_build(db: &PayoutDb, store: &crate::store::Store, id: &str) -> Result<Option<NextTx>> {
    let batch = db.batch(id)?.with_context(|| format!("no payout {id}"))?;
    settle_pending(db, store, id)?;
    let txs = db.txs(id)?;
    let Some(t) = txs.iter().find(|t| t.state == "pending").cloned() else { return Ok(None) };
    let max_fee_zat = budget_left(&batch, &txs, t.seq)?;
    let recipients = db.recipients(id)?.into_iter().filter(|r| r.seq == t.seq).collect();
    let (number, total) = position(&txs, t.seq);
    Ok(Some(NextTx { seq: t.seq, send_key: t.send_key, recipients, max_fee_zat, number, total }))
}

/// The first sent transaction of batch `id` (other than those in `skip`)
/// whose key's current transaction is invalid (see `Store::keys_to_replace`):
/// it is rebuilt under its key with the same recipients. Its fee cap is from
/// the batch as it is now (see [`budget_left`]), so ask again after each
/// replacement: an earlier one may have paid more than the transaction it
/// replaced. The cap is not part of the key's request, so the retry is the
/// same request.
pub fn next_to_replace(
    db: &PayoutDb,
    store: &crate::store::Store,
    id: &str,
    skip: &std::collections::HashSet<usize>,
) -> Result<Option<NextTx>> {
    let batch = db.batch(id)?.with_context(|| format!("no payout {id}"))?;
    let invalid: std::collections::HashSet<String> =
        store.keys_to_replace(&format!("{KEY_PREFIX}{id}/"))?.into_iter().collect();
    if invalid.is_empty() {
        return Ok(None);
    }
    let txs = db.txs(id)?;
    let Some(t) = txs.iter().find(|t| t.state == "sent" && invalid.contains(&t.send_key) && !skip.contains(&t.seq))
    else {
        return Ok(None);
    };
    let (number, total) = position(&txs, t.seq);
    Ok(Some(NextTx {
        seq: t.seq,
        send_key: t.send_key.clone(),
        recipients: db.recipients(id)?.into_iter().filter(|r| r.seq == t.seq).collect(),
        max_fee_zat: budget_left(&batch, &txs, t.seq)?,
        number,
        total,
    }))
}

/// Make the batch's sent transactions follow their keys: a key may resolve to
/// another transaction than the one cached (its replacement after a reorg, or
/// the original mined after all). The new one's fee is not known here; it is
/// cleared, to be learned again from the wallet. Returns the sequence numbers
/// that moved.
///
/// Payout status, the fee budget and mining reports all read the batch
/// through this, so they agree on which transaction paid.
pub fn follow_keys(db: &PayoutDb, store: &crate::store::Store, id: &str) -> Result<Vec<usize>> {
    use crate::store::KeyState;
    let mut moved = vec![];
    for t in db.txs(id)?.into_iter().filter(|t| t.state == "sent") {
        if let Some(KeyState::Done { txid } | KeyState::InFlight { txid, .. }) = store.key_state(&t.send_key)?
            && !txid.is_empty()
            && t.txid.as_deref() != Some(txid.as_str())
        {
            db.set_txid(id, t.seq, &txid, None)?;
            moved.push(t.seq);
        }
    }
    Ok(moved)
}

/// The batch's sent transactions mined now, with their height, after
/// following their keys (see [`follow_keys`]).
pub fn mined_txs(db: &PayoutDb, store: &crate::store::Store, id: &str) -> Result<Vec<(TxRow, u32)>> {
    follow_keys(db, store, id)?;
    let mut out = vec![];
    for t in db.txs(id)?.into_iter().filter(|t| t.state == "sent") {
        let Some(txid) = &t.txid else { continue };
        if let Some(h) = store.status(txid)?.and_then(|s| s.mined_height) {
            out.push((t, h));
        }
    }
    Ok(out)
}

/// Cancel what of a batch was not built: a pending transaction whose send key
/// already holds a txid is recorded as sent (it exists), one whose key
/// resolved as failed as failed, and the rest are cancelled and never built
/// (as is one whose key another request used: nothing of this batch was sent).
/// The caller holds the batch lock, so no build of it runs meanwhile.
pub fn cancel_pending(db: &PayoutDb, store: &crate::store::Store, id: &str) -> Result<()> {
    use crate::store::KeyState;
    let recipients = db.recipients(id)?;
    for t in db.txs(id)?.into_iter().filter(|t| t.state == "pending") {
        if foreign_claim(store, &t, &recipients)?.is_some() {
            db.set_cancelled(id, t.seq)?;
            continue;
        }
        match store.key_state(&t.send_key)? {
            Some(KeyState::Done { txid } | KeyState::InFlight { txid, .. }) => db.set_sent(id, t.seq, &txid, None)?,
            Some(KeyState::Failed { message, .. }) => db.set_failed(id, t.seq, &message)?,
            _ => db.set_cancelled(id, t.seq)?,
        }
    }
    Ok(())
}

/// Seconds to wait before retrying a batch after `attempts` failed builds:
/// 15 s doubling to 10 min.
pub fn retry_after(attempts: u32) -> i64 {
    (15i64 << attempts.min(6)).min(600)
}

/// What one recipient's payment looks like now.
pub fn recipient_status(tx_state: &str, send_state: Option<&str>) -> &'static str {
    match (tx_state, send_state) {
        ("pending", _) => "pending",
        ("cancelled", _) => "cancelled",
        ("failed", _) => "failed",
        (_, Some("mined")) => "mined",
        (_, Some("expired" | "abandoned")) => "failed",
        _ => "broadcast",
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The payout estimate is Common's ZIP 317 fee for the same shape
    /// (shielded outputs plus change in Ironwood actions, P2PKH outputs), on
    /// Mainnet before and after NU8: payouts spend shielded notes only, so
    /// revision 3's transparent input weights leave them unchanged.
    #[test]
    fn the_fee_estimate_is_commons_zip317_fee_before_and_after_nu8() {
        use zcash_primitives::transaction::fees::{FeeRule as _, zip317::FeeRule};
        use zcash_protocol::consensus::BlockHeight;
        let main = crate::net::Network::MainNetwork;
        for height in [crate::net::MAIN_NU8_HEIGHT - 1, crate::net::MAIN_NU8_HEIGHT] {
            for shielded in 1..40 {
                for transparent in 0..15 {
                    let common = FeeRule::standard()
                        .fee_required(
                            &main,
                            BlockHeight::from_u32(height),
                            [],
                            std::iter::repeat_n(34, transparent),
                            0,
                            0,
                            0,
                            shielded + 1,
                        )
                        .unwrap()
                        .into_u64();
                    assert_eq!(estimate_fee(shielded, transparent), common, "{height} {shielded} {transparent}");
                }
            }
        }
    }

    fn kinds(s: usize, t: usize) -> Vec<Kind> {
        let mut v = vec![Kind::Shielded; s];
        v.extend(vec![Kind::Transparent; t]);
        v
    }

    #[test]
    fn small_batches_are_one_transaction() {
        assert_eq!(split(&kinds(3, 2), 250_000, 1000).unwrap(), vec![0..5]);
        assert_eq!(split(&[], 250_000, 1000).unwrap(), Vec::<Range<usize>>::new());
    }

    #[test]
    fn a_thousand_recipients_split_under_the_relay_limit() {
        let k = kinds(1000, 0);
        let txs = split(&k, 250_000, 1000).unwrap();
        assert!(txs.len() > 1 && txs.len() < 25, "{}", txs.len());
        for r in &txs {
            assert!(payout_shape(r.len(), 0).bytes() <= 250_000);
        }
        // The cap on recipients per transaction also applies.
        assert_eq!(split(&k, 250_000, 10).unwrap().len(), 100);
    }

    #[test]
    fn a_limit_too_small_for_one_recipient_is_an_error() {
        assert!(split(&kinds(1, 0), 1_000, 1000).is_err());
    }

    #[test]
    fn shares_sum_exactly() {
        assert_eq!(fee_shares(10_000, 3), vec![3_334, 3_333, 3_333]);
        assert_eq!(fee_shares(15_000, 3), vec![5_000; 3]);
        assert_eq!(fee_shares(7, 10).iter().sum::<u64>(), 7);
        assert!(fee_shares(5, 0).is_empty());
    }

    #[test]
    fn statuses_follow_the_send() {
        assert_eq!(recipient_status("pending", None), "pending");
        assert_eq!(recipient_status("sent", Some("accepted")), "broadcast");
        assert_eq!(recipient_status("sent", Some("pending")), "broadcast");
        assert_eq!(recipient_status("sent", Some("mined")), "mined");
        assert_eq!(recipient_status("sent", Some("expired")), "failed");
        assert_eq!(recipient_status("failed", None), "failed");
        assert_eq!(recipient_status("cancelled", None), "cancelled");
    }

    fn payee(i: usize, zat: u64) -> Payee {
        Payee { address: format!("addr{i}"), amount_zat: zat, memo: None, kind: Kind::Shielded }
    }

    #[test]
    fn a_batch_is_stored_whole_and_its_key_finds_it_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = PayoutDb::open(&dir.path().join("z.sqlite")).unwrap();
        let payees: Vec<_> = (0..5).map(|i| payee(i, 1000 + i as u64)).collect();
        let hash = request_hash(&payees, None, 2);
        let txs = vec![(0..2, 10_000), (2..4, 10_000), (4..5, 10_000)];
        let Created::New(id) = db.create("k1", &hash, None, &payees, &txs).unwrap() else { panic!() };
        assert_eq!(db.create("k1", &hash, None, &payees, &txs).unwrap(), Created::Existing(id.clone()));
        let other = request_hash(&payees[..4], None, 2);
        assert_eq!(db.create("k1", &other, None, &payees[..4], &txs[..2]).unwrap(), Created::Conflict);
        let rows = db.recipients(&id).unwrap();
        assert_eq!(rows.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![0, 0, 1, 1, 2]);
        assert_eq!(rows.iter().map(|r| r.amount_zat).sum::<u64>(), 5_010);
        assert_eq!(db.txs(&id).unwrap()[1].send_key, send_key(&id, 1));
        assert_eq!(db.unfinished().unwrap(), vec![id.clone()]);
        // Found by key or id.
        assert_eq!(db.batch("k1").unwrap().unwrap().id, id);
        assert_eq!(db.batch(&id).unwrap().unwrap().idempotency_key, "k1");
        // A split that skips or repeats a recipient is refused before anything is stored.
        assert!(db.create("k2", "h", None, &payees, &[(0..2, 1), (3..5, 1)]).is_err());
        assert!(db.create("k3", "h", None, &payees, &[(0..3, 1), (2..5, 1)]).is_err());
        assert!(db.batch("k2").unwrap().is_none());
    }

    /// Where a simulated process dies while sending one transaction.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Crash {
        None,
        /// Key claimed, nothing signed.
        BeforeSign,
        /// Signed and recorded as prepared, not committed to the wallet.
        AfterRecord,
        /// Committed to the wallet, not yet marked committed.
        AfterCommit,
        /// Sent; the batch table not updated yet.
        BeforeBatchUpdate,
    }

    fn crash() -> impl Strategy<Value = Crash> {
        prop_oneof![
            4 => Just(Crash::None),
            1 => Just(Crash::BeforeSign),
            1 => Just(Crash::AfterRecord),
            1 => Just(Crash::AfterCommit),
            1 => Just(Crash::BeforeBatchUpdate),
        ]
    }

    /// A send as `send_rpc::execute` makes it, with the same store calls in
    /// the same order. Returns the txid, or `None` when the process "dies".
    fn send(
        store: &mut crate::store::Store,
        wallet: &mut Vec<(String, String)>,
        next: &NextTx,
        crash: Crash,
        built: &mut usize,
    ) -> Option<String> {
        use crate::store::KeyState;
        let key = next.send_key.as_str();
        match store.claim(key, crate::store::PAYOUT_METHOD, &child_hash(&next.recipients).unwrap()).unwrap() {
            KeyState::New => {}
            KeyState::InFlight { txid, .. } | KeyState::Done { txid } => return Some(txid),
            other => panic!("unexpected key state {other:?}"),
        }
        if crash == Crash::BeforeSign {
            return None;
        }
        *built += 1;
        let txid = format!("{:064x}", *built);
        store.record_prepared(Some(key), &txid, b"raw", 1_000).unwrap();
        if crash == Crash::AfterRecord {
            return None;
        }
        wallet.push((key.to_string(), txid.clone()));
        if crash == Crash::AfterCommit {
            return None;
        }
        store.mark_committed(&txid).unwrap();
        Some(txid)
    }

    /// A restart: the store is reopened (a key claimed before signing is
    /// freed) and prepared sends are reconciled against the wallet, as
    /// `sync::reconcile_prepared` does.
    fn restart(path: &Path, wallet: &[(String, String)]) -> crate::store::Store {
        let mut store = crate::store::Store::open(path).unwrap();
        for txid in store.prepared().unwrap() {
            if wallet.iter().any(|(_, t)| *t == txid) {
                store.mark_committed(&txid).unwrap();
            } else {
                store.abandon(&txid).unwrap();
            }
        }
        store
    }

    #[test]
    fn an_expired_transaction_fails_its_recipients_and_is_never_rebuilt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        let mut store = crate::store::Store::open(&path).unwrap();
        let mut db = PayoutDb::open(&path).unwrap();
        let payees: Vec<_> = (0..2).map(|i| payee(i, 1_000)).collect();
        let Created::New(id) = db.create("k", "h", None, &payees, &[(0..1, 10_000), (1..2, 10_000)]).unwrap() else {
            panic!()
        };
        let (mut wallet, mut built) = (vec![], 0);
        let first = next_to_build(&db, &store, &id).unwrap().unwrap();
        let txid = send(&mut store, &mut wallet, &first, Crash::None, &mut built).unwrap();
        db.set_sent(&id, first.seq, &txid, Some(10_000)).unwrap();
        // It never confirms: past expiry plus the margin, the key resolves as not paid.
        store.observe(&txid, None, 1_000 + crate::store::FINALITY_MARGIN + 1).unwrap();
        db.set_failed(&id, first.seq, "expired").unwrap();
        let next = next_to_build(&db, &store, &id).unwrap().unwrap();
        assert_eq!(next.seq, 1, "the expired transaction is not built again");
        assert_eq!(db.txs(&id).unwrap()[0].state, "failed");
        // A crash right after a send whose key then resolved as failed: the
        // batch learns it from the key, and still never rebuilds it.
        let txid2 = send(&mut store, &mut wallet, &next, Crash::None, &mut built).unwrap();
        store.observe(&txid2, None, 5_000).unwrap();
        assert!(next_to_build(&db, &store, &id).unwrap().is_none());
        assert_eq!(db.txs(&id).unwrap()[1].state, "failed");
        assert_eq!(built, 2);
    }

    /// Cancelling records what exists, fails what resolved as failed, and
    /// cancels only what was never built; nothing is built afterwards.
    #[test]
    fn cancel_keeps_what_was_sent_and_stops_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        let mut store = crate::store::Store::open(&path).unwrap();
        let mut db = PayoutDb::open(&path).unwrap();
        let payees: Vec<_> = (0..4).map(|i| payee(i, 1_000)).collect();
        let txs: Vec<_> = (0..4).map(|i| (i..i + 1, 10_000)).collect();
        let Created::New(id) = db.create("k", "h", None, &payees, &txs).unwrap() else { panic!() };
        let (mut wallet, mut built) = (vec![], 0);
        // 0: sent and recorded.
        let n0 = next_to_build(&db, &store, &id).unwrap().unwrap();
        let t0 = send(&mut store, &mut wallet, &n0, Crash::None, &mut built).unwrap();
        db.set_sent(&id, 0, &t0, Some(10_000)).unwrap();
        // 1: committed, then the process stopped before the batch noted it.
        let n1 = next_to_build(&db, &store, &id).unwrap().unwrap();
        assert!(send(&mut store, &mut wallet, &n1, Crash::BeforeBatchUpdate, &mut built).is_some());
        cancel_pending(&db, &store, &id).unwrap();
        let states: Vec<String> = db.txs(&id).unwrap().into_iter().map(|t| t.state).collect();
        assert_eq!(states, ["sent", "sent", "cancelled", "cancelled"]);
        assert_eq!(db.txs(&id).unwrap()[1].txid.as_deref(), Some(wallet[1].1.as_str()));
        assert!(next_to_build(&db, &store, &id).unwrap().is_none(), "nothing is built after a cancel");
        assert!(db.unfinished().unwrap().is_empty());
        assert_eq!(built, 2);
        assert_eq!(recipient_status("cancelled", None), "cancelled");
    }

    /// A sent transaction a reorg made invalid is offered for a rebuild under
    /// its own key, with its recipients and the budget less the others' fees;
    /// once the key moves to the replacement (or back to the original, mined
    /// after all), nothing is left to replace and nothing else is built.
    #[test]
    fn an_invalid_payout_transaction_is_rebuilt_under_its_key() {
        use crate::store::KeyState;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        let mut store = crate::store::Store::open(&path).unwrap();
        let mut db = PayoutDb::open(&path).unwrap();
        let payees: Vec<_> = (0..3).map(|i| payee(i, 1_000 + i as u64)).collect();
        let txs = [(0..2, 10_000), (2..3, 15_000)];
        let Created::New(id) = db.create("k", "h", Some(40_000), &payees, &txs).unwrap() else { panic!() };
        let (mut wallet, mut built) = (vec![], 0);
        let mut sent = vec![];
        while let Some(n) = next_to_build(&db, &store, &id).unwrap() {
            let txid = send(&mut store, &mut wallet, &n, Crash::None, &mut built).unwrap();
            db.set_sent(&id, n.seq, &txid, Some(11_000 + n.seq as u64)).unwrap();
            sent.push(txid);
        }
        assert_eq!(built, 2);
        assert!(to_replace(&db, &store, &id).unwrap().is_empty(), "nothing invalid");

        // Transaction 0's anchor block was reorged away; the node refuses it.
        assert!(store.mark_invalid(&sent[0], "unknown Ironwood anchor").unwrap());
        let r = to_replace(&db, &store, &id).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].seq, r[0].send_key.as_str()), (0, send_key(&id, 0).as_str()));
        assert_eq!(r[0].recipients.iter().map(|x| x.amount_zat).collect::<Vec<_>>(), vec![1_000, 1_001]);
        assert_eq!(r[0].max_fee_zat, Some(40_000 - 11_001), "the budget less the other transaction's fee");
        assert_eq!(db.batch_of_key(&r[0].send_key).unwrap(), Some(id.clone()));
        assert!(db.unfinished().unwrap().is_empty(), "the resumer finds it through the send log");
        assert_eq!(store.keys_to_replace(KEY_PREFIX).unwrap(), vec![send_key(&id, 0)]);
        // The retry is the same request: the key asks for a replacement.
        assert_eq!(
            store.claim(&r[0].send_key, crate::store::PAYOUT_METHOD, &child_hash(&r[0].recipients).unwrap()).unwrap(),
            KeyState::Replace { txid: sent[0].clone() }
        );
        store.record_send(Some(&r[0].send_key), "repl", b"raw2", 1_100, Some(&sent[0]), None).unwrap();
        store.mark_committed("repl").unwrap();
        db.set_txid(&id, 0, "repl", None).unwrap();
        assert_eq!(db.txs(&id).unwrap()[0].txid.as_deref(), Some("repl"));
        assert!(to_replace(&db, &store, &id).unwrap().is_empty(), "replaced once");
        assert!(next_to_build(&db, &store, &id).unwrap().is_none(), "no other transaction is built");

        // A reorg back mines the original after all: the key, and so the batch, follow it.
        store.observe(&sent[0], Some(500), 505).unwrap();
        assert!(matches!(
            store.key_state(&send_key(&id, 0)).unwrap(),
            Some(KeyState::InFlight { txid, .. }) if txid == sent[0]
        ));
        assert!(to_replace(&db, &store, &id).unwrap().is_empty());

        // The batch still caches the replacement, which can never be mined
        // now. Reports read the batch as its key resolves: transaction 0 was
        // paid by the original, at height 500, its fee learned again.
        assert_eq!(db.txs(&id).unwrap()[0].txid.as_deref(), Some("repl"));
        let mined = mined_txs(&db, &store, &id).unwrap();
        assert_eq!(
            mined.iter().map(|(t, h)| (t.seq, t.txid.clone().unwrap(), *h)).collect::<Vec<_>>(),
            vec![(0, sent[0].clone(), 500)]
        );
        assert_eq!(db.txs(&id).unwrap()[0].fee_zat, None, "the fee is the original's, learned from the wallet");
    }

    /// Every transaction to replace, one at a time as `run_batch` does.
    fn to_replace(db: &PayoutDb, store: &crate::store::Store, id: &str) -> Result<Vec<NextTx>> {
        let mut skip = std::collections::HashSet::new();
        let mut out = vec![];
        while let Some(n) = next_to_replace(db, store, id, &skip)? {
            skip.insert(n.seq);
            out.push(n);
        }
        Ok(out)
    }

    /// A crash after a transaction was committed and before the batch noted
    /// its fee: under a fee cap, nothing more is built until the actual fee is
    /// known (its planned fee could be short of it).
    #[test]
    fn an_unknown_fee_stops_building_under_a_fee_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        let mut store = crate::store::Store::open(&path).unwrap();
        let mut db = PayoutDb::open(&path).unwrap();
        let payees: Vec<_> = (0..2).map(|i| payee(i, 1_000)).collect();
        let Created::New(id) = db.create("k", "h", Some(25_000), &payees, &[(0..1, 10_000), (1..2, 10_000)]).unwrap()
        else {
            panic!()
        };
        let (mut wallet, mut built) = (vec![], 0);
        let n0 = next_to_build(&db, &store, &id).unwrap().unwrap();
        assert_eq!(n0.max_fee_zat, Some(15_000));
        // It pays 15,000, and the process stops before the batch records that.
        let t0 = send(&mut store, &mut wallet, &n0, Crash::BeforeBatchUpdate, &mut built).unwrap();
        let err = next_to_build(&db, &store, &id).unwrap_err().to_string();
        assert!(err.contains("not known yet"), "{err}");
        let row = &db.txs(&id).unwrap()[0];
        assert_eq!((row.state.as_str(), row.txid.as_deref(), row.fee_zat), ("sent", Some(t0.as_str()), None));
        // A fee learned for another txid than the cached one is not taken.
        db.set_fee(&id, 0, "other", 1).unwrap();
        assert!(next_to_build(&db, &store, &id).is_err());
        // Learned from the wallet: what is left is 25,000 - 15,000.
        db.set_fee(&id, 0, &t0, 15_000).unwrap();
        assert_eq!(next_to_build(&db, &store, &id).unwrap().unwrap().max_fee_zat, Some(10_000));
    }

    /// Several transactions replaced in one pass: each is capped by the batch
    /// as the replacements before it left it, not by one snapshot.
    #[test]
    fn each_replacement_is_capped_by_the_ones_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        let mut store = crate::store::Store::open(&path).unwrap();
        let mut db = PayoutDb::open(&path).unwrap();
        let payees: Vec<_> = (0..2).map(|i| payee(i, 1_000)).collect();
        let Created::New(id) = db.create("k", "h", Some(40_000), &payees, &[(0..1, 10_000), (1..2, 10_000)]).unwrap()
        else {
            panic!()
        };
        let (mut wallet, mut built) = (vec![], 0);
        let mut sent = vec![];
        while let Some(n) = next_to_build(&db, &store, &id).unwrap() {
            let txid = send(&mut store, &mut wallet, &n, Crash::None, &mut built).unwrap();
            db.set_sent(&id, n.seq, &txid, Some(10_000)).unwrap();
            sent.push(txid);
        }
        for t in &sent {
            assert!(store.mark_invalid(t, "unknown Ironwood anchor").unwrap());
        }
        let mut skip = std::collections::HashSet::new();
        let r0 = next_to_replace(&db, &store, &id, &skip).unwrap().unwrap();
        assert_eq!((r0.seq, r0.max_fee_zat), (0, Some(30_000)));
        // Its replacement pays 25,000.
        store.claim(&r0.send_key, crate::store::PAYOUT_METHOD, &child_hash(&r0.recipients).unwrap()).unwrap();
        store.record_send(Some(&r0.send_key), "repl0", b"raw", 1_100, Some(&sent[0]), None).unwrap();
        store.mark_committed("repl0").unwrap();
        db.set_txid(&id, 0, "repl0", Some(25_000)).unwrap();
        skip.insert(r0.seq);
        let r1 = next_to_replace(&db, &store, &id, &skip).unwrap().unwrap();
        assert_eq!((r1.seq, r1.max_fee_zat), (1, Some(15_000)), "40,000 less the 25,000 the first one paid");
        // A replacement whose fee is not known yet stops the next one.
        db.set_txid(&id, 0, "repl0b", None).unwrap();
        assert!(next_to_replace(&db, &store, &id, &skip).is_err());
    }

    /// A pending transaction's send key claimed by another request (another
    /// method, or other recipients) is never taken as paid: the batch is
    /// blocked, and a cancel cancels it.
    #[test]
    fn a_send_key_another_request_used_is_never_adopted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        let mut store = crate::store::Store::open(&path).unwrap();
        let mut db = PayoutDb::open(&path).unwrap();
        let payees: Vec<_> = (0..2).map(|i| payee(i, 1_000)).collect();
        let Created::New(id) = db.create("k", "h", None, &payees, &[(0..1, 10_000), (1..2, 10_000)]).unwrap() else {
            panic!()
        };
        let (k0, k1) = (send_key(&id, 0), send_key(&id, 1));
        store.claim(&k0, "sendtoaddress", "someone-else").unwrap();
        store.record_prepared(Some(&k0), "foreign0", b"raw", 1_000).unwrap();
        store.mark_committed("foreign0").unwrap();
        let err = next_to_build(&db, &store, &id).unwrap_err().to_string();
        assert!(err.contains("another request"), "{err}");
        let row = &db.txs(&id).unwrap()[0];
        assert_eq!((row.state.as_str(), row.txid.as_deref()), ("pending", None));
        assert!(db.batch(&id).unwrap().unwrap().blocked.is_some());
        assert!(db.unfinished().unwrap().is_empty(), "blocked: not retried");
        // The payout method, but other recipients.
        store.claim(&k1, crate::store::PAYOUT_METHOD, "other-recipients").unwrap();
        store.record_prepared(Some(&k1), "foreign1", b"raw", 1_000).unwrap();
        store.mark_committed("foreign1").unwrap();
        cancel_pending(&db, &store, &id).unwrap();
        let states: Vec<String> = db.txs(&id).unwrap().into_iter().map(|t| t.state).collect();
        assert_eq!(states, ["cancelled", "cancelled"]);
    }

    /// A payout's key is held in the send log too, so an ordinary send cannot
    /// reuse it; batches stored before that are reserved when the store opens.
    #[test]
    fn a_payout_key_is_reserved_wallet_wide() {
        use crate::store::{KeyState, PAYOUT_METHOD};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        let mut store = crate::store::Store::open(&path).unwrap();
        assert!(store.reserve_key("p", PAYOUT_METHOD, "batch-hash").unwrap());
        assert!(store.reserve_key("p", PAYOUT_METHOD, "batch-hash").unwrap(), "the same request again");
        assert!(!store.reserve_key("p", PAYOUT_METHOD, "other").unwrap());
        assert_eq!(store.claim("p", "sendtoaddress", "x").unwrap(), KeyState::Conflict);
        store.claim("s", "sendtoaddress", "x").unwrap();
        assert!(!store.reserve_key("s", PAYOUT_METHOD, "batch-hash").unwrap(), "a send's key");
        drop(store);
        // A batch from before reservations: reserved on the next open; the
        // reservation itself survives it (it is not a claim left building).
        let mut db = PayoutDb::open(&path).unwrap();
        let Created::New(_) = db.create("legacy", "legacy-hash", None, &[payee(0, 1_000)], &[(0..1, 10_000)]).unwrap()
        else {
            panic!()
        };
        let mut store = crate::store::Store::open(&path).unwrap();
        assert_eq!(store.key_identity("p").unwrap(), Some((PAYOUT_METHOD.into(), "batch-hash".into())));
        assert_eq!(store.key_identity("legacy").unwrap(), Some((PAYOUT_METHOD.into(), "legacy-hash".into())));
        assert_eq!(store.claim("legacy", "sendtoaddress", "x").unwrap(), KeyState::Conflict);
        assert!(is_reserved_key(&send_key("abc", 0)) && !is_reserved_key("zipherd-payouts"));
    }

    #[test]
    fn the_fee_budget_shrinks_with_what_was_sent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.sqlite");
        let store = crate::store::Store::open(&path).unwrap();
        let mut db = PayoutDb::open(&path).unwrap();
        let payees: Vec<_> = (0..3).map(|i| payee(i, 1_000)).collect();
        let txs = [(0..1, 10_000), (1..2, 15_000), (2..3, 20_000)];
        let Created::New(id) = db.create("k", "h", Some(50_000), &payees, &txs).unwrap() else { panic!() };
        // First: 50,000 less the 35,000 planned for the other two.
        assert_eq!(next_to_build(&db, &store, &id).unwrap().unwrap().max_fee_zat, Some(15_000));
        db.set_sent(&id, 0, &"aa".repeat(32), Some(12_000)).unwrap();
        // Second: 50,000 - 12,000 paid - 20,000 planned after it.
        assert_eq!(next_to_build(&db, &store, &id).unwrap().unwrap().max_fee_zat, Some(18_000));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(200))]

        /// Crashes at any point of any transaction, then restarts: every
        /// transaction of the batch ends up sent exactly once, and the batch
        /// records the transaction the wallet committed.
        #[test]
        fn crash_and_resume_never_pays_twice(
            n_txs in 1usize..8,
            crashes in prop::collection::vec(crash(), 0..40),
        ) {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("zipherd.sqlite");
            let mut db = PayoutDb::open(&path).unwrap();
            let payees: Vec<_> = (0..n_txs * 2).map(|i| payee(i, 1_000 + i as u64)).collect();
            let txs: Vec<_> = (0..n_txs).map(|i| (i * 2..i * 2 + 2, 10_000)).collect();
            let Created::New(id) = db.create("key", "hash", None, &payees, &txs).unwrap() else { panic!() };
            let mut wallet: Vec<(String, String)> = vec![];
            let mut built = 0usize;
            let mut crashes = crashes.into_iter();
            let mut store = restart(&path, &wallet);
            let mut lifetimes = 0;
            'process: loop {
                lifetimes += 1;
                prop_assert!(lifetimes < 200, "the batch never finished");
                while let Some(next) = next_to_build(&db, &store, &id).unwrap() {
                    let c = crashes.next().unwrap_or(Crash::None);
                    let Some(txid) = send(&mut store, &mut wallet, &next, c, &mut built) else {
                        store = restart(&path, &wallet);
                        continue 'process;
                    };
                    if c == Crash::BeforeBatchUpdate {
                        store = restart(&path, &wallet);
                        continue 'process;
                    }
                    db.set_sent(&id, next.seq, &txid, Some(10_000)).unwrap();
                }
                break;
            }
            // One committed transaction per batch transaction, and it is the one recorded.
            let rows = db.txs(&id).unwrap();
            prop_assert_eq!(rows.len(), n_txs);
            for t in &rows {
                prop_assert_eq!(&t.state, "sent");
                let committed: Vec<&String> = wallet.iter().filter(|(k, _)| *k == t.send_key).map(|(_, t)| t).collect();
                prop_assert_eq!(committed.len(), 1, "transaction {} committed {} times", t.seq, committed.len());
                prop_assert_eq!(t.txid.as_ref(), Some(committed[0]));
            }
            // Every recipient is in exactly one sent transaction.
            let recipients = db.recipients(&id).unwrap();
            prop_assert_eq!(recipients.len(), payees.len());
            prop_assert_eq!(
                recipients.iter().map(|r| r.amount_zat).sum::<u64>(),
                payees.iter().map(|p| p.amount_zat).sum::<u64>()
            );
        }

        /// The split never exceeds the limits, keeps order, and pays every
        /// recipient exactly once; the amounts each transaction carries sum to
        /// the batch total.
        #[test]
        fn split_is_exact_and_within_limits(
            spec in prop::collection::vec((any::<bool>(), 1u64..=2_100_000_000_000_000u64 / 10_000), 0..600),
            max_bytes in prop::sample::select(vec![60_000usize, 100_000, 250_000, 2_000_000]),
            max_per_tx in 1usize..400,
        ) {
            let kinds: Vec<Kind> = spec.iter().map(|(t, _)| if *t { Kind::Transparent } else { Kind::Shielded }).collect();
            let txs = split(&kinds, max_bytes, max_per_tx).unwrap();
            let mut next = 0;
            let mut total = 0u64;
            for r in &txs {
                prop_assert_eq!(r.start, next);
                prop_assert!(!r.is_empty());
                prop_assert!(r.len() <= max_per_tx);
                let t = kinds[r.clone()].iter().filter(|k| **k == Kind::Transparent).count();
                prop_assert!(payout_shape(r.len() - t, t).bytes() <= max_bytes);
                total += spec[r.clone()].iter().map(|(_, z)| *z).sum::<u64>();
                next = r.end;
            }
            prop_assert_eq!(next, kinds.len());
            prop_assert_eq!(total, spec.iter().map(|(_, z)| *z).sum::<u64>());
            // Greedy: a transaction could not have taken the next recipient.
            for w in txs.windows(2) {
                let r = w[0].start..w[1].start + 1;
                let t = kinds[r.clone()].iter().filter(|k| **k == Kind::Transparent).count();
                prop_assert!(r.len() > max_per_tx || payout_shape(r.len() - t, t).bytes() > max_bytes);
            }
        }

        #[test]
        fn fee_shares_always_sum(fee in 0u64..10_000_000, n in 1usize..500) {
            let s = fee_shares(fee, n);
            prop_assert_eq!(s.len(), n);
            prop_assert_eq!(s.iter().sum::<u64>(), fee);
            prop_assert!(s.iter().max().unwrap() - s.iter().min().unwrap() <= 1);
        }
    }

    /// Splitting a stored transaction again is atomic and checked: only a
    /// pending one, into parts covering each of its recipients exactly once.
    #[test]
    fn a_pending_transaction_is_split_again_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = PayoutDb::open(&dir.path().join("z.sqlite")).unwrap();
        let payees: Vec<Payee> = (0..5)
            .map(|i| Payee { address: format!("a{i}"), amount_zat: 1_000 + i, memo: None, kind: Kind::Shielded })
            .collect();
        let Created::New(id) = db.create("k", "h", None, &payees, &[(0..2, 10_000), (2..5, 15_000)]).unwrap() else {
            panic!()
        };
        assert!(db.resplit(&id, 1, &[(0..3, 1)]).is_err(), "one part is no split");
        assert!(db.resplit(&id, 1, &[(0..1, 1), (2..3, 1)]).is_err(), "every recipient once");
        assert_eq!(db.txs(&id).unwrap()[1].state, "pending", "untouched after a refused split");
        let new = db.resplit(&id, 1, &[(0..2, 10_000), (2..3, 10_000)]).unwrap();
        assert_eq!(new, Resplit::Split(vec![2, 3]));
        let txs = db.txs(&id).unwrap();
        assert_eq!(
            txs.iter().map(|t| t.state.as_str()).collect::<Vec<_>>(),
            ["pending", "split", "pending", "pending"]
        );
        assert_eq!(txs[2].send_key, format!("{}/0", send_key(&id, 1)));
        let seqs: Vec<usize> = db.recipients(&id).unwrap().iter().map(|r| r.seq).collect();
        assert_eq!(seqs, [0, 0, 2, 2, 3]);
        assert!(db.resplit(&id, 1, &[(0..1, 1), (1..3, 1)]).is_err(), "a split transaction is not split again");
        // Reopening keeps it (and the schema migration is a no-op).
        drop(db);
        let db = PayoutDb::open(&dir.path().join("z.sqlite")).unwrap();
        assert_eq!(db.txs(&id).unwrap().len(), 4);
    }

    /// A database from before re-splitting gets the `split` state, rows kept.
    #[test]
    fn old_payout_tables_are_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("z.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE payout_txs (
                batch_id TEXT NOT NULL, seq INTEGER NOT NULL, send_key TEXT NOT NULL UNIQUE,
                planned_fee_zat INTEGER NOT NULL, txid TEXT, fee_zat INTEGER,
                state TEXT NOT NULL CHECK (state IN ('pending','sent','failed','cancelled')), error TEXT,
                PRIMARY KEY (batch_id, seq));
             CREATE TABLE payout_batches (
                id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, request_hash TEXT NOT NULL,
                max_fee_zat INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_error TEXT,
                attempts INTEGER NOT NULL DEFAULT 0, last_attempt_at INTEGER NOT NULL DEFAULT 0);
             INSERT INTO payout_batches (id, idempotency_key, request_hash, created_at, updated_at)
                VALUES ('b', 'key', 'h', 0, 0);
             INSERT INTO payout_txs VALUES ('b', 0, 'k0', 10000, NULL, NULL, 'pending', NULL);",
        )
        .unwrap();
        drop(conn);
        let db = PayoutDb::open(&path).unwrap();
        assert_eq!(db.txs("b").unwrap()[0].send_key, "k0");
        db.conn.execute("UPDATE payout_txs SET state = 'split' WHERE seq = 0", []).unwrap();
    }
}
