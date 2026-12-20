//! Wallet history in Bitcoin Core's shapes: `listtransactions`,
//! `gettransaction`, `listsinceblock`.
//!
//! Read from the SDK's `v_transactions` / `v_tx_outputs` views over a read-only
//! connection, one entry per output that matters to an exchange:
//! - `receive`: a non-change output to this wallet (a deposit), with the exact
//!   address it was paid to, so deposits are attributed per customer address;
//! - `generate` / `immature`: coinbase received (mature after 100 blocks);
//! - `send`: a non-change output this wallet paid, amount and fee negative.
//!
//! Change and other wallet-internal outputs are not listed. Confirmations come
//! from the chain the wallet has scanned.

use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Map, Value, json};
use zcash_protocol::value::Zatoshis;

/// Coinbase outputs are spendable after this many confirmations.
const COINBASE_MATURITY: i64 = 100;

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub txid: String,
    pub mined_height: Option<u32>,
    pub block_time: Option<i64>,
    pub expired: bool,
    pub coinbase: bool,
    pub category: &'static str,
    pub address: Option<String>,
    /// Signed: negative for sends.
    pub amount_zat: i64,
    /// Negative, on send entries only.
    pub fee_zat: Option<i64>,
    pub vout: u32,
    pub pool: &'static str,
    pub memo: Option<Vec<u8>>,
    /// What the store knows of the transaction beyond the output.
    pub meta: TxMeta,
}

/// Transaction-level facts a store keeps (no node or block lookup is needed
/// to report them): what zcashd's and zecd's `WalletTxToJSON` fields read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TxMeta {
    /// Position in its block (`blockindex`), where the store knows it.
    pub tx_index: Option<u32>,
    /// Its block's hash (display hex), where the store has it at hand.
    pub block_hash: Option<String>,
    /// The expiry height; `None` for a transaction that never expires (0).
    pub expiry_height: Option<u32>,
    /// When this wallet created it (its own sends), unix seconds.
    pub created: Option<i64>,
    /// The wallet spent its own funds in it.
    pub from_me: bool,
}

pub enum Filter<'a> {
    All,
    /// Mined above this height, or not mined.
    Since(u32),
    Txid(&'a [u8]),
}

pub fn open_read_only(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .with_context(|| format!("opening {} read-only", path.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    Ok(conn)
}

fn pool_name(code: i64) -> &'static str {
    match code {
        0 => "transparent",
        2 => "sapling",
        3 => "orchard",
        4 => "ironwood",
        5 => "post_quantum",
        _ => "unknown",
    }
}

/// Display order (reversed) hex of an internal-order 32-byte hash.
pub fn display_hex(bytes: &[u8]) -> String {
    let mut b = bytes.to_vec();
    b.reverse();
    hex::encode(b)
}

/// Internal-order bytes of a display-order hex hash.
pub fn internal_bytes(display: &str) -> Option<Vec<u8>> {
    let mut b = hex::decode(display).ok()?;
    if b.len() != 32 {
        return None;
    }
    b.reverse();
    Some(b)
}

/// A memo worth reporting: not the empty memo (`0xF6`) and not all zeros.
fn meaningful_memo(memo: Option<Vec<u8>>) -> Option<Vec<u8>> {
    let m = memo?;
    let trimmed_len = m.iter().rposition(|b| *b != 0).map(|i| i + 1).unwrap_or(0);
    if trimmed_len == 0 || (m[0] == 0xF6 && m[1..].iter().all(|b| *b == 0)) {
        return None;
    }
    Some(m[..trimmed_len].to_vec())
}

pub fn entries(conn: &Connection, account: &[u8], filter: Filter<'_>) -> Result<Vec<Entry>> {
    // Each variant binds exactly the parameters its SQL uses.
    let (cond, extra): (&str, Option<rusqlite::types::Value>) = match filter {
        Filter::All => ("1", None),
        Filter::Since(h) => {
            ("(t.mined_height IS NULL OR t.mined_height > ?2)", Some(rusqlite::types::Value::Integer(i64::from(h))))
        }
        Filter::Txid(id) => ("o.txid = ?2", Some(rusqlite::types::Value::Blob(id.to_vec()))),
    };
    let sql = format!(
        "SELECT o.txid, t.mined_height, t.block_time, t.tx_index, t.expired_unmined, t.fee_paid,
                o.output_pool, o.output_index, o.from_account_uuid, o.to_account_uuid, o.to_address,
                o.value, o.is_change, o.memo, t.expiry_height, t.account_balance_delta,
                CAST(strftime('%s', x.created) AS INTEGER)
         FROM v_tx_outputs o
         JOIN v_transactions t ON t.txid = o.txid AND t.account_uuid = ?1
         LEFT JOIN transactions x ON x.txid = o.txid
         WHERE (o.to_account_uuid = ?1 OR o.from_account_uuid = ?1) AND {cond}
         ORDER BY COALESCE(t.mined_height, 4294967295), COALESCE(t.tx_index, 0), o.txid, o.output_pool, o.output_index"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut bound: Vec<rusqlite::types::Value> = vec![rusqlite::types::Value::Blob(account.to_vec())];
    bound.extend(extra);
    let rows = stmt.query_map(rusqlite::params_from_iter(bound), |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, Option<u32>>(1)?,
            r.get::<_, Option<i64>>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, Option<bool>>(4)?,
            r.get::<_, Option<i64>>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, u32>(7)?,
            r.get::<_, Option<Vec<u8>>>(8)?,
            r.get::<_, Option<Vec<u8>>>(9)?,
            r.get::<_, Option<String>>(10)?,
            r.get::<_, i64>(11)?,
            r.get::<_, bool>(12)?,
            r.get::<_, Option<Vec<u8>>>(13)?,
            (r.get::<_, Option<u32>>(14)?, r.get::<_, Option<i64>>(15)?, r.get::<_, Option<i64>>(16)?),
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (txid, mined, time, tx_index, expired, fee, pool, vout, from, to, addr, value, is_change, memo, more) =
            row?;
        let (expiry, balance_delta, created) = more;
        let ours = |a: &Option<Vec<u8>>| a.as_deref() == Some(account);
        let base = Entry {
            txid: display_hex(&txid),
            mined_height: mined,
            block_time: time,
            expired: expired.unwrap_or(false),
            coinbase: tx_index == Some(0),
            category: "",
            address: addr,
            amount_zat: value,
            fee_zat: None,
            vout,
            pool: pool_name(pool),
            memo: None,
            meta: TxMeta {
                tx_index: tx_index.and_then(|i| u32::try_from(i).ok()),
                block_hash: None,
                expiry_height: expiry.filter(|e| *e != 0),
                created,
                from_me: balance_delta.is_some_and(|d| d < 0),
            },
        };
        if is_change {
            continue;
        }
        if ours(&from) {
            out.push(Entry { category: "send", amount_zat: -value, fee_zat: fee.map(|f| -f), ..base.clone() });
        }
        if ours(&to) {
            let category = if base.coinbase { "generate" } else { "receive" };
            out.push(Entry { category, memo: meaningful_memo(memo), ..base });
        }
    }
    Ok(out)
}

pub fn block_hash_at(conn: &Connection, height: u32) -> Result<Option<String>> {
    let h: Option<Vec<u8>> = conn
        .query_row("SELECT hash FROM blocks WHERE height = ?1", params![height], |r| r.get(0))
        .map(Some)
        .or_else(|e| if matches!(e, rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e) })?;
    Ok(h.map(|b| display_hex(&b)))
}

pub fn height_of_block(conn: &Connection, display_hash: &str) -> Result<Option<u32>> {
    let Some(bytes) = internal_bytes(display_hash) else { return Ok(None) };
    Ok(conn
        .query_row("SELECT height FROM blocks WHERE hash = ?1", params![bytes], |r| r.get(0))
        .map(Some)
        .or_else(|e| if matches!(e, rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e) })?)
}

pub fn raw_tx(conn: &Connection, account: &[u8], txid: &[u8]) -> Result<Option<Vec<u8>>> {
    Ok(conn
        .query_row(
            "SELECT raw FROM v_transactions WHERE txid = ?1 AND account_uuid = ?2",
            params![txid, account],
            |r| r.get::<_, Option<Vec<u8>>>(0),
        )
        .or_else(|e| if matches!(e, rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e) })?)
}

pub fn confirmations(e: &Entry, tip: u32) -> i64 {
    match e.mined_height {
        Some(h) => i64::from(tip) - i64::from(h) + 1,
        // Expired and never mined: it can no longer confirm (Bitcoin Core
        // reports conflicted transactions with negative confirmations).
        None if e.expired => -1,
        None => 0,
    }
}

fn zec(z: i64) -> f64 {
    let abs = crate::wallet::zec_amount(Zatoshis::from_u64(z.unsigned_abs()).unwrap_or(Zatoshis::ZERO));
    if z < 0 { -abs } else { abs }
}

/// One Bitcoin Core-style transaction entry.
pub fn entry_json(w: &dyn crate::wstore::WalletOps, e: &Entry, tip: u32, with_memo: bool) -> Result<Value> {
    entry_json_with(e, tip, with_memo, |h| w.block_hash_hex(h))
}

/// A send the wallet has given up on: never mined and past its expiry
/// height, so it can no longer be mined and its inputs are spendable again.
/// This is Bitcoin Core's (and zecd's) `abandoned`; zipherd never abandons a
/// broadcast send any other way (an `invalid` send is still watched until it
/// expires, since a reorg can make it valid again).
pub fn abandoned(e: &Entry) -> bool {
    e.expired && e.mined_height.is_none()
}

/// The transaction's `time` and `timereceived`: its block's time once mined,
/// else when this wallet created it (its own sends), else 0 (zecd's rule;
/// the store keeps no first-seen time for other unmined transactions).
pub fn tx_time(e: &Entry) -> i64 {
    e.block_time.or(e.meta.created).unwrap_or(0)
}

/// zcashd's `status`: `mined`, else `expired` once it can no longer be
/// mined, else `waiting` (like zecd, no `expiringsoon`).
pub fn status(e: &Entry) -> &'static str {
    match e.mined_height {
        Some(_) => "mined",
        None if e.expired => "expired",
        None => "waiting",
    }
}

/// The block hash of a mined entry: the store's copy when it has one, else
/// `block_hash` (a store lookup, never the node).
pub fn entry_block_hash(e: &Entry, block_hash: impl Fn(u32) -> Result<Option<String>>) -> Result<Option<String>> {
    match (e.mined_height, &e.meta.block_hash) {
        (None, _) => Ok(None),
        (Some(_), Some(h)) => Ok(Some(h.clone())),
        (Some(h), None) => block_hash(h),
    }
}

/// Bitcoin Core's `WalletTxToJSON` fields, shared by `listtransactions` and
/// `listsinceblock` entries and `gettransaction` (as zcashd and zecd do):
/// mined: `blockhash` (when known), `blockheight`, `blockindex` (when the
/// store knows it), `blocktime`; unmined: `trusted` (the wallet's own send
/// that can still be mined). Always `walletconflicts` (none are tracked),
/// `time`, `timereceived` and `bip125-replaceable` (`"no"`: Zcash has no
/// replace-by-fee).
pub fn push_tx_fields(m: &mut Map<String, Value>, e: &Entry, block_hash: Option<String>) {
    match e.mined_height {
        Some(h) => {
            if let Some(hash) = block_hash {
                m.insert("blockhash".into(), json!(hash));
            }
            m.insert("blockheight".into(), json!(h));
            if let Some(i) = e.meta.tx_index {
                m.insert("blockindex".into(), json!(i));
            }
            if let Some(t) = e.block_time {
                m.insert("blocktime".into(), json!(t));
            }
        }
        None => {
            m.insert("trusted".into(), json!(!e.expired && e.meta.from_me));
        }
    }
    if e.coinbase {
        m.insert("generated".into(), json!(true));
    }
    let time = tx_time(e);
    m.insert("walletconflicts".into(), json!([]));
    m.insert("time".into(), json!(time));
    m.insert("timereceived".into(), json!(time));
    m.insert("bip125-replaceable".into(), json!("no"));
}

pub(crate) fn entry_json_with(
    e: &Entry,
    tip: u32,
    with_memo: bool,
    block_hash: impl Fn(u32) -> Result<Option<String>>,
) -> Result<Value> {
    let conf = confirmations(e, tip);
    let category = if e.category == "generate" && conf < COINBASE_MATURITY { "immature" } else { e.category };
    let mut m = Map::new();
    // Always present, empty when the output has no address (zecd).
    m.insert("address".into(), json!(e.address.as_deref().unwrap_or("")));
    m.insert("category".into(), json!(category));
    m.insert("amount".into(), json!(zec(e.amount_zat)));
    m.insert("amountZat".into(), json!(e.amount_zat));
    // No address labels are kept (zecd keeps the empty one for the shape).
    m.insert("label".into(), json!(""));
    m.insert("vout".into(), json!(e.vout));
    m.insert("pool".into(), json!(e.pool));
    if let Some(f) = e.fee_zat {
        m.insert("fee".into(), json!(zec(f)));
    }
    // On send entries only, always present (Bitcoin Core, zecd): strict
    // payout code reads a missing field as unknown.
    if e.category == "send" {
        m.insert("abandoned".into(), json!(abandoned(e)));
    }
    m.insert("confirmations".into(), json!(conf));
    push_tx_fields(&mut m, e, entry_block_hash(e, block_hash)?);
    if e.expired && e.mined_height.is_none() {
        m.insert("expired".into(), json!(true));
    }
    m.insert("txid".into(), json!(e.txid));
    if with_memo && let Some(memo) = &e.memo {
        m.insert("memo".into(), json!(hex::encode(memo)));
        if memo[0] <= 0xF4
            && let Ok(text) = std::str::from_utf8(memo)
        {
            m.insert("memoStr".into(), json!(text));
        }
    }
    Ok(Value::Object(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_run_against_the_real_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("w.sqlite");
        let mut db = crate::wallet::open(&path, crate::net::Network::TestNetwork).unwrap();
        crate::wallet::init_or_migrate(&mut db, None).unwrap();
        let conn = open_read_only(&path).unwrap();
        let account = [7u8; 16];
        for f in [Filter::All, Filter::Since(10), Filter::Txid(&[1u8; 32])] {
            assert!(entries(&conn, &account, f).unwrap().is_empty());
        }
        assert_eq!(block_hash_at(&conn, 1).unwrap(), None);
        assert_eq!(height_of_block(&conn, &"00".repeat(32)).unwrap(), None);
        assert_eq!(raw_tx(&conn, &account, &[1u8; 32]).unwrap(), None);
    }

    #[test]
    fn hash_byte_order_round_trips() {
        let display = "0002".to_string() + &"ab".repeat(30);
        let internal = internal_bytes(&display).unwrap();
        assert_eq!(internal[31], 0x00);
        assert_eq!(internal[30], 0x02);
        assert_eq!(display_hex(&internal), display);
        assert!(internal_bytes("zz").is_none());
        assert!(internal_bytes("00").is_none());
    }

    #[test]
    fn memos() {
        assert_eq!(meaningful_memo(None), None);
        assert_eq!(meaningful_memo(Some(vec![0xF6])), None);
        let mut empty = vec![0xF6];
        empty.extend([0u8; 511]);
        assert_eq!(meaningful_memo(Some(empty)), None);
        assert_eq!(meaningful_memo(Some(vec![0; 512])), None);
        let mut text = b"deposit 42".to_vec();
        text.extend([0u8; 502]);
        assert_eq!(meaningful_memo(Some(text)), Some(b"deposit 42".to_vec()));
    }

    #[test]
    fn confirmation_rules() {
        let e = |mined: Option<u32>, expired| Entry {
            txid: String::new(),
            mined_height: mined,
            block_time: None,
            expired,
            coinbase: false,
            category: "receive",
            address: None,
            amount_zat: 1,
            fee_zat: None,
            vout: 0,
            pool: "orchard",
            memo: None,
            meta: Default::default(),
        };
        assert_eq!(confirmations(&e(Some(100), false), 100), 1);
        assert_eq!(confirmations(&e(Some(91), false), 100), 10);
        assert_eq!(confirmations(&e(None, false), 100), 0);
        assert_eq!(confirmations(&e(None, true), 100), -1);
    }

    #[test]
    fn send_entries_carry_abandoned() {
        let e = |category, mined: Option<u32>, expired| Entry {
            txid: "ab".repeat(32),
            mined_height: mined,
            block_time: None,
            expired,
            coinbase: false,
            category,
            address: Some("tmAddr".into()),
            amount_zat: -5,
            fee_zat: (category == "send").then_some(-1),
            vout: 0,
            pool: "orchard",
            memo: None,
            meta: Default::default(),
        };
        let json = |e: &Entry| entry_json_with(e, 100, true, |_| Ok(Some("cd".repeat(32)))).unwrap();
        assert_eq!(json(&e("send", Some(90), false))["abandoned"], json!(false));
        assert_eq!(json(&e("send", None, false))["abandoned"], json!(false), "waiting to be mined");
        let expired = json(&e("send", None, true));
        assert_eq!(expired["abandoned"], json!(true), "{expired}");
        assert_eq!(expired["expired"], json!(true));
        // Receives do not carry it (Bitcoin Core, zecd).
        assert!(json(&e("receive", Some(90), false)).get("abandoned").is_none());
        assert!(json(&e("generate", Some(90), false)).get("abandoned").is_none());
    }

    #[test]
    fn entries_carry_wallet_tx_fields() {
        let e = |mined: Option<u32>, expired, meta: TxMeta| Entry {
            txid: "ab".repeat(32),
            mined_height: mined,
            block_time: mined.map(|h| 1_700_000_000 + i64::from(h)),
            expired,
            coinbase: false,
            category: "send",
            address: None,
            amount_zat: -5,
            fee_zat: Some(-1),
            vout: 0,
            pool: "orchard",
            memo: None,
            meta,
        };
        let lookups = std::cell::Cell::new(0);
        let json = |e: &Entry| {
            entry_json_with(e, 100, true, |_| {
                lookups.set(lookups.get() + 1);
                Ok(Some("cd".repeat(32)))
            })
            .unwrap()
        };
        let ours =
            TxMeta { created: Some(1_699_999_999), from_me: true, expiry_height: Some(140), ..Default::default() };
        let unmined = json(&e(None, false, ours.clone()));
        assert_eq!(unmined["address"], json!(""), "always present");
        assert_eq!(unmined["label"], json!(""));
        assert_eq!(unmined["amountZat"], json!(-5));
        assert_eq!(unmined["trusted"], json!(true));
        assert_eq!(unmined["time"], json!(1_699_999_999));
        assert_eq!(unmined["timereceived"], json!(1_699_999_999));
        assert_eq!(unmined["walletconflicts"], json!([]));
        assert_eq!(unmined["bip125-replaceable"], json!("no"));
        assert!(unmined.get("blockhash").is_none() && unmined.get("blockindex").is_none());
        assert_eq!(json(&e(None, true, ours.clone()))["trusted"], json!(false), "expired: can no longer be mined");
        let foreign = json(&e(None, false, TxMeta::default()));
        assert_eq!((foreign["trusted"].clone(), foreign["time"].clone()), (json!(false), json!(0)));
        // Mined: block fields, no `trusted`; the store's block hash and
        // index are used without a lookup.
        let stored = TxMeta { tx_index: Some(3), block_hash: Some("ef".repeat(32)), ..ours };
        let mined = json(&e(Some(90), false, stored));
        assert_eq!(lookups.get(), 0);
        assert_eq!(mined["blockhash"], json!("ef".repeat(32)));
        assert_eq!(mined["blockindex"], json!(3));
        assert_eq!(mined["blockheight"], json!(90));
        assert_eq!((mined["time"].clone(), mined["blocktime"].clone()), (json!(1_700_000_090), json!(1_700_000_090)));
        assert!(mined.get("trusted").is_none());
        let looked_up = json(&e(Some(90), false, TxMeta::default()));
        assert_eq!((looked_up["blockhash"].clone(), lookups.get()), (json!("cd".repeat(32)), 1));
        assert!(looked_up.get("blockindex").is_none(), "unknown: left out");
        assert_eq!(status(&e(Some(90), false, TxMeta::default())), "mined");
        assert_eq!(status(&e(None, true, TxMeta::default())), "expired");
        assert_eq!(status(&e(None, false, TxMeta::default())), "waiting");
    }

    #[test]
    fn signed_amounts() {
        assert_eq!(zec(-1_000_000), -0.01);
        assert_eq!(zec(123_456_789), 1.23456789);
    }
}
