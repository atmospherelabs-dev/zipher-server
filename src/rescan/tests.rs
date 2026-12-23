//! Rescans of node stores built from the recorded testnet blocks
//! (`tests/fixtures`, see `difftest`): a store left on a dead fork deeper than
//! the blocks kept for reorgs is rebuilt to the same notes and balance as one
//! that never left the chain, keeping what the chain cannot give back; and a
//! service watching it while the rescan catches up reports no false events.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use zcash_client_backend::proto::compact_formats::CompactBlock;

use super::*;
use crate::difftest::{NET, fixture, lean_store, note_keys, ufvks};
use crate::fixture::Fixture;
use crate::lean::AccountRow;

/// The fixture's blocks above `split` on another chain: other hashes, and
/// without the transactions that pay or spend the wallet's notes (as if they
/// had been mined on the chain the network kept instead). Tree sizes follow.
fn dead_fork(f: &Fixture, split: u32, ours: &HashSet<[u8; 32]>) -> Vec<CompactBlock> {
    let mut removed = [0u32; 3];
    let mut prev: Option<Vec<u8>> = None;
    let mut out = vec![];
    for b in f.blocks.iter().filter(|b| b.height as u32 > split) {
        let mut b = b.clone();
        b.vtx.retain(|t| {
            let mine = ours.contains(&<[u8; 32]>::try_from(&t.txid[..]).unwrap());
            if mine {
                removed[0] += t.outputs.len() as u32;
                removed[1] += t.actions.len() as u32;
                removed[2] += t.ironwood_actions.len() as u32;
            }
            !mine
        });
        let m = b.chain_metadata.as_mut().unwrap();
        m.sapling_commitment_tree_size -= removed[0];
        m.orchard_commitment_tree_size -= removed[1];
        m.ironwood_commitment_tree_size -= removed[2];
        if let Some(p) = &prev {
            b.prev_hash = p.clone();
        }
        b.hash[0] ^= 0xff;
        b.hash[31] ^= 0x5a;
        prev = Some(b.hash.clone());
        out.push(b);
    }
    out
}

/// Transactions paying or spending notes of the store.
fn our_txids(s: &Store) -> HashSet<[u8; 32]> {
    s.notes.iter().map(|n| n.txid).chain(s.notes.iter().filter_map(|n| n.spent.map(|x| x.1))).collect()
}

fn account(id: u32, name: &str, k: &zcash_keys::keys::UnifiedFullViewingKey, birthday: u32) -> AccountRow {
    AccountRow {
        id,
        name: Some(name.into()),
        ufvk: k.encode(&NET).unwrap(),
        birthday,
        seed_fingerprint: None,
        zip32_index: None,
    }
}

/// A store with `accounts` that scanned the fixture to `split` and then the
/// dead fork above it.
fn store_on_a_dead_fork(f: &Fixture, path: &Path, accounts: &[AccountRow], ours: &HashSet<[u8; 32]>) -> (Store, u32) {
    let from = f.blocks[0].height as u32;
    let split = from + 1_000;
    let mut s = Store::open(path).unwrap();
    for a in accounts {
        s.add_account(a.clone()).unwrap();
    }
    s.start_from(from, &f.tree_state).unwrap();
    s.node_roots = f.roots.clone();
    let real: Vec<_> = f.blocks.iter().filter(|b| b.height as u32 <= split).cloned().collect();
    assert_eq!(s.apply_compact(&NET, real).unwrap(), None);
    assert_eq!(s.apply_compact(&NET, dead_fork(f, split, ours)).unwrap(), None, "the fork connects to the store");
    (s, split)
}

/// The rescan of a store on a dead fork: the chain the node has, from the
/// birthday, as the scan would fetch it.
fn rescan_fixture(s: &mut Store, f: &Fixture, upto: u32) {
    if s.scanned_height().is_none() {
        s.start_from(s.start_height().unwrap(), &f.tree_state).unwrap();
        s.node_roots = f.roots.clone();
    }
    let next = s.scanned_height().unwrap() + 1;
    let blocks: Vec<_> = f.blocks.iter().filter(|b| (next..=upto).contains(&(b.height as u32))).cloned().collect();
    assert_eq!(s.apply_compact(&NET, blocks).unwrap(), None, "the node's chain connects to the rebuilt store");
}

/// A store on a fork deeper than the blocks kept for reorgs (the sync's
/// "does not contain block" case) is rebuilt by a rescan to the notes and
/// balance of a store that never left the node's chain, with none of the
/// fork's blocks; accounts, handed-out addresses, recorded sends and the
/// holds of an unsent PCZT are kept.
#[test]
fn a_store_on_a_dead_fork_rescans_to_the_right_balance_and_no_fork_blocks() {
    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let clean = lean_store(&f, &keys, &dir.path().join("clean.sqlite"));
    let ours = our_txids(&clean);
    let from = f.blocks[0].height as u32;
    let tip = f.blocks.last().unwrap().height as u32;
    // A seed account and a watch-only one (a viewing key, no derivation).
    let accounts = [account(0, "default", &keys[0], from), account(1, "wallet/watch", &keys[1], from)];
    let path = dir.path().join("lean.sqlite");
    let (mut s, split) = store_on_a_dead_fork(&f, &path, &accounts, &ours);
    let fork_hashes: HashSet<Vec<u8>> = dead_fork(&f, split, &ours).into_iter().map(|b| b.hash).collect();
    assert!(s.blocks.iter().all(|b| fork_hashes.contains(&b.1)), "every kept block is the fork's: deeper than 100");
    assert_ne!(s.unspent_by_pool(), clean.unspent_by_pool(), "the fork misses the wallet's later activity");

    // What the chain cannot give back.
    s.chain_tip = Some(tip);
    let uas: Vec<String> = (0..3).map(|_| s.new_shielded_ua(&NET, 0).unwrap()).collect();
    s.ensure_gap(&NET).unwrap();
    let taddrs: Vec<_> = s.taddrs.iter().map(|a| (a.account, a.scope, a.index, a.encoded.clone())).collect();
    // An unsent PCZT holding a note that is still unspent on the node's chain.
    let held = clean.notes.iter().find(|n| n.spent.is_none() && n.height <= split && n.account == 0).unwrap();
    let i = s.by_nf[&(held.pool, held.nf)];
    let pczt = [0x9c; 32];
    s.set_note_pending(i, Some((pczt, tip + 500)));
    s.conn
        .execute("INSERT INTO pczt_holds(txid, expiry_height) VALUES (?1, ?2)", rusqlite::params![&pczt[..], tip + 500])
        .unwrap();
    // A recorded send (not parseable: kept, nothing to hold) and its exact row.
    s.conn
        .execute(
            "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix, mined_height)
             VALUES (?1, x'00', ?2, ?3, 10000, 0, 0, ?2)",
            rusqlite::params![vec![0x5eu8; 32], split + 10, split + 50],
        )
        .unwrap();
    s.conn
        .execute(
            "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
             VALUES (?1, 2, 0, 0, 1, 'utest1exact', 70000, x'6869')",
            [vec![0x5eu8; 32]],
        )
        .unwrap();
    s.persist().unwrap();
    s.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('store_id', 42)", []).unwrap();
    drop(s);

    let mut s = Store::open(&path).unwrap();
    let r = s.reset_chain(&NET, from, tip).unwrap();
    assert_eq!(r.previous_height, Some(tip));
    assert!(r.notes > 0 && r.sends == 1 && r.held_notes == 1, "{r:?}");
    assert!(s.notes.is_empty() && s.blocks.is_empty() && s.scanned_height().is_none());
    assert_eq!(s.accounts, accounts.to_vec(), "accounts kept, watch-only included");
    assert_eq!(s.start_height(), Some(from));
    assert_eq!(s.warmup_until(), Some(tip));
    assert_eq!(s.chain_tip, Some(tip));
    let store_id: Option<i64> =
        s.conn.query_row("SELECT value FROM meta WHERE key = 'store_id'", [], |r| r.get(0)).ok();
    assert_eq!(store_id, None, "a new store id is made on the next event scan");
    // Reopening reads the same: the reset is on disk.
    drop(s);
    let mut s = Store::open(&path).unwrap();
    assert!(s.notes.is_empty() && s.blocks.is_empty());

    // Scan the node's chain halfway: the held note is held again as found.
    rescan_fixture(&mut s, &f, from + 900);
    assert_eq!(s.notes[s.by_nf[&(held.pool, held.nf)]].pending, Some((pczt, tip + 500)));
    rescan_fixture(&mut s, &f, tip);
    s.finish_rescan().unwrap();

    assert_eq!(note_keys(&s), note_keys(&clean), "the same notes as a store that never left the chain");
    assert_eq!(s.unspent_by_pool(), clean.unspent_by_pool());
    assert!(s.blocks.iter().all(|b| !fork_hashes.contains(&b.1)), "no block of the fork is kept");
    assert_eq!(s.tip_block().unwrap().1, f.blocks.last().unwrap().hash, "at the node's tip");
    assert_eq!(s.notes[s.by_nf[&(held.pool, held.nf)]].pending, Some((pczt, tip + 500)), "still held");
    assert_eq!(s.warmup_until(), None);
    let left: i64 = s.conn.query_row("SELECT count(*) FROM held_nullifiers", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 0);
    // Addresses: the same handed out, and the next one is new.
    for ua in &uas {
        let n: i64 = s
            .conn
            .query_row("SELECT count(*) FROM ua_addrs WHERE account = 0 AND address = ?1", [ua], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1, "{ua} still handed out");
    }
    let next = s.new_shielded_ua(&NET, 0).unwrap();
    assert!(!uas.contains(&next));
    let now: Vec<_> = s.taddrs.iter().map(|a| (a.account, a.scope, a.index, a.encoded.clone())).collect();
    assert_eq!(now, taddrs, "transparent addresses kept");
    // The recorded send: unmined until found, its exact row kept.
    let (mined, address): (Option<u32>, String) = s
        .conn
        .query_row(
            "SELECT s.mined_height, o.address FROM sent_txs s JOIN tx_outputs o ON o.txid = s.txid WHERE s.txid = ?1",
            [vec![0x5eu8; 32]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((mined, address.as_str()), (None, "utest1exact"));
}

#[test]
fn a_rescan_starts_at_or_below_the_birthday() {
    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let from = f.blocks[0].height as u32;
    let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    s.add_account(account(0, "default", &keys[0], from + 10)).unwrap();
    assert!(s.reset_chain(&NET, from + 11, from + 100).is_err(), "above the birthday");
    assert!(s.reset_chain(&NET, 0, from + 100).is_err());
    s.reset_chain(&NET, from, from + 100).unwrap();
    assert_eq!(s.start_height(), Some(from), "below the birthday: from the given height");
    s.reset_chain(&NET, from + 10, from + 100).unwrap();
    assert_eq!(s.start_height(), Some(from + 10));
}

/// A rescan run again after one that did not finish (stopped, crashed)
/// points its undo hint at the copy made before the first attempt, not at a
/// copy of the half-rebuilt store; once a rescan finished, the next one makes
/// a new copy.
#[test]
fn a_rescan_run_again_points_at_the_copy_from_before_the_first() {
    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let from = f.blocks[0].height as u32;
    let path = dir.path().join("lean.sqlite");
    let mut s = Store::open(&path).unwrap();
    s.add_account(account(0, "default", &keys[0], from)).unwrap();
    drop(s);
    let copies = || {
        let mut v: Vec<PathBuf> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().contains(".pre-rescan-"))
            .collect();
        v.sort();
        v
    };
    let start = |path: &Path| {
        let (copy, stamp, new) = undo_copy(path).unwrap();
        let mut s = Store::open(path).unwrap();
        s.reset_chain(&NET, from, from + 100).unwrap();
        s.set_rescan_backup(stamp).unwrap();
        (copy, new)
    };
    let (first, new) = start(&path);
    assert!(new && first.exists());
    // It stops halfway; run again (twice): the same copy, none of the half-rebuilt store.
    for _ in 0..2 {
        assert_eq!(start(&path), (first.clone(), false));
    }
    assert_eq!(copies(), vec![first.clone()]);
    // The copy is from before the rescan: the store it saved had no reset in it.
    assert_eq!(Store::open(&first).unwrap().warmup_until(), None);
    // Finished: the bookkeeping goes, and the next rescan copies again.
    let mut s = Store::open(&path).unwrap();
    rescan_fixture(&mut s, &f, from + 100);
    s.finish_rescan().unwrap();
    assert_eq!(s.unfinished_rescan_backup(), None);
    drop(s);
    let (second, new) = start(&path);
    assert!(new && second != first);
    // An earlier copy deleted by hand: a new one, rather than pointing at nothing.
    std::fs::remove_file(&second).unwrap();
    let (third, new) = start(&path);
    assert!(new && third.exists());
}

/// Which transparent addresses received funds is chain state: a rescan
/// clears it (the rescan's UTXO and history passes mark them again from the
/// node's chain), so a payment seen only on an abandoned chain does not keep
/// widening the restore horizon. Addresses handed out stay handed out, and
/// none below the highest one paid before is handed out again.
#[test]
fn transparent_used_flags_do_not_survive_a_rescan() {
    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let from = f.blocks[0].height as u32;
    let path = dir.path().join("lean.sqlite");
    let mut s = Store::open(&path).unwrap();
    s.add_account(account(0, "default", &keys[0], from)).unwrap();
    s.ensure_gap(&NET).unwrap();
    let fresh_horizon = s.restore_horizon(0);
    // Funded on a fork (index 700), and one address handed out (index 3).
    let funded = s.taddrs.iter().find(|a| a.scope == 0 && a.index == 700).unwrap().script.clone();
    s.mark_taddr_used(&funded).unwrap();
    s.import_exposed(&NET, 0, 0, 3, from).unwrap();
    assert_eq!(s.restore_horizon(0), 700 + crate::wallet::gap_limits().external());
    let derived = s.taddrs.len();
    s.reset_chain(&NET, from, from + 100).unwrap();
    assert!(s.taddrs.iter().all(|a| !a.used), "in memory");
    assert_eq!(s.restore_horizon(0), fresh_horizon);
    let mut s = Store::open(&path).unwrap();
    assert!(s.taddrs.iter().all(|a| !a.used), "on disk");
    assert_eq!(s.taddrs.len(), derived, "addresses kept, still watched");
    assert!(s.taddrs.iter().any(|a| a.scope == 0 && a.index == 3 && a.exposed_at.is_some()), "handed out stays");
    // But an address paid before the rescan is not handed out again.
    assert_eq!(s.used_floor(0, 0), Some(700));
    assert_eq!(s.next_taddr(&NET, 0, crate::lean_t::EXTERNAL).unwrap().index, 701);
}

#[test]
fn the_data_directory_lock_is_exclusive() {
    let dir = tempfile::tempdir().unwrap();
    let held = lock_datadir(dir.path()).unwrap().expect("free");
    assert!(lock_datadir(dir.path()).unwrap().is_none(), "held by the daemon");
    drop(held);
    assert!(lock_datadir(dir.path()).unwrap().is_some(), "free again");
}

// ---------------------------------------------------------------------------
// Events

/// History rows (what the history pass writes) for the notes of `s` mined at
/// or below `upto`, plus `extra` (txid, height, coinbase), and the history
/// height. The fixture has compact blocks only, so this stands in for the
/// full transactions.
fn fake_history(s: &mut Store, upto: u32, extra: &[([u8; 32], u32, bool)]) {
    let rows: Vec<([u8; 32], u32, u8, u32, u64)> = s
        .notes
        .iter()
        .filter(|n| n.height <= upto && n.scope == 0 && n.account == 0)
        .map(|n| (n.txid, n.height, n.pool as u8, n.index, n.value_zat))
        .chain(extra.iter().filter(|e| e.1 <= upto).map(|e| (e.0, e.1, 2, 0, 125_000)))
        .collect();
    for (txid, h, pool, idx, value) in rows {
        let cb = extra.iter().any(|e| e.0 == txid && e.2);
        s.conn
            .execute(
                "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
                 VALUES (?1, ?2, x'00', 1700000000, ?3, NULL, 0, x'00')
                 ON CONFLICT(txid) DO UPDATE SET height = excluded.height",
                rusqlite::params![&txid[..], h, cb],
            )
            .unwrap();
        s.conn
            .execute(
                "INSERT OR IGNORE INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat)
                 VALUES (?1, ?2, ?3, 0, 0, 'utest1deposit', ?4)",
                rusqlite::params![&txid[..], pool, idx, value as i64],
            )
            .unwrap();
        s.conn
            .execute("UPDATE sent_txs SET mined_height = ?1 WHERE txid = ?2", rusqlite::params![h, &txid[..]])
            .unwrap();
    }
    s.conn
        .execute(
            "INSERT INTO meta(key, value) VALUES ('hist_height', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [upto],
        )
        .unwrap();
}

/// One pass of the service over the wallet, as `sync::run_forever` makes
/// after each scan: settle sends, then record events. Returns the events
/// recorded.
async fn service_pass(
    config: &Config,
    backend: &crate::wstore::Backend,
    store: &Arc<Mutex<crate::store::Store>>,
    events: &Arc<Mutex<crate::events::EventDb>>,
) -> Vec<String> {
    let before = events.lock().unwrap().list(0, 10_000).unwrap().len();
    let lock = tokio::sync::Mutex::new(());
    let (_tx, rx) = tokio::sync::watch::channel(false);
    // The daemon logs a failed step and goes on; the only failure here is a
    // store still rescanning refusing to read history ("Loading wallet").
    let warmup = |r: anyhow::Result<()>| {
        if let Err(e) = r {
            assert!(e.downcast_ref::<crate::wstore::Warmup>().is_some(), "{e:#}");
        }
    };
    warmup(crate::sync::settle_sends(config, backend, store, &lock, &rx).await);
    warmup(crate::notify::scan(config, &config.notify, backend, store, events).await.map(|_| ()));
    let all = events.lock().unwrap().list(0, 10_000).unwrap();
    all[before..].iter().map(|(_, p)| format!("{} {}", p["type"].as_str().unwrap_or("?"), p["txid"])).collect()
}

/// A wallet with paid, reported sends (one funded by notes, so the scan finds
/// it; one funded only by transparent coins, so only the history does),
/// confirmed deposits and a matured coinbase output is rescanned. While the
/// rescan is below their blocks, and while the history lags the scan past a
/// send's expiry, the service reports no `withdrawal.reorged`,
/// `final_not_paid`, `deposit.reversed` or `coinbase.orphaned`, reopens no
/// send and keeps every Idempotency-Key done. Once caught up, only the
/// deposit that existed on the dead fork alone is reported reversed.
///
/// A rebuilt store refuses history until it is back at the node's tip
/// ("Loading wallet"), so the service records nothing then; after that the
/// history can still lag the scan. The same must hold without that refusal
/// (a store catching up for another reason: moved to the node store, a
/// wallet joining one), which the second test checks.
#[tokio::test]
async fn a_rescan_reports_no_false_events() {
    no_false_events(true).await;
}

#[tokio::test]
async fn a_store_catching_up_without_the_warmup_reports_no_false_events() {
    no_false_events(false).await;
}

async fn no_false_events(warmup: bool) {
    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let clean = lean_store(&f, &keys[..1], &dir.path().join("clean.sqlite"));
    let from = f.blocks[0].height as u32;
    let tip = f.blocks.last().unwrap().height as u32;

    let file = crate::config::FileConfig { node_rpc: Some("http://127.0.0.1:1".into()), ..Default::default() };
    let config = Config::load_from(&dir.path().join("data"), file, Some(crate::config::Chain::Test), None).unwrap();
    std::fs::create_dir_all(&config.datadir).unwrap();
    let path = crate::wstore::lean_db_path(&config);

    // The wallet as the service knew it before it went off on the fork: the
    // whole fixture scanned (from the clean store), history complete.
    let paid_by_notes: Vec<([u8; 32], u32)> = {
        let mut v: Vec<_> =
            clean.notes.iter().filter(|n| n.account == 0).filter_map(|n| n.spent).map(|(h, t)| (t, h)).collect();
        v.sort();
        v.dedup();
        v
    };
    assert!(!paid_by_notes.is_empty(), "the fixture's wallet spends");
    // Found by the history only (no note of ours spent), paying another of
    // our addresses: also a deposit.
    let transparent_send = ([0x7a; 32], from + 1_500);
    let coinbase = ([0xcb; 32], from + 1_400);
    let fork_deposit = ([0xdd; 32], tip - 20); // on the dead fork only
    clean.checkpoint().unwrap();
    std::fs::copy(dir.path().join("clean.sqlite"), &path).unwrap();
    let mut s = Store::open(&path).unwrap();
    s.conn.execute("UPDATE accounts SET name = 'default'", []).unwrap();
    s.accounts[0].name = Some("default".into());
    s.chain_tip = Some(tip);
    for (txid, h) in paid_by_notes.iter().chain([&transparent_send]) {
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix, mined_height)
                 VALUES (?1, x'00', ?2, ?3, 10000, 0, 0, ?2)",
                rusqlite::params![&txid[..], h, h + 20],
            )
            .unwrap();
    }
    fake_history(
        &mut s,
        tip,
        &[
            (transparent_send.0, transparent_send.1, false),
            (coinbase.0, coinbase.1, true),
            (fork_deposit.0, fork_deposit.1, false),
        ],
    );
    s.persist().unwrap();
    let backend = crate::wstore::Backend::Lean(crate::wstore::LeanHandle::own(s));
    let store = Arc::new(Mutex::new(crate::store::Store::open(&config.store_path()).unwrap()));
    let events = Arc::new(Mutex::new(crate::events::EventDb::open(&config.store_path()).unwrap()));
    let key = |t: &[u8; 32]| format!("key-{}", hex::encode(&t[..4]));
    {
        let mut st = store.lock().unwrap();
        for (txid, h) in paid_by_notes.iter().chain([&transparent_send]) {
            let id = crate::history::display_hex(txid);
            st.claim(&key(txid), "sendtoaddress", "h").unwrap();
            st.record_prepared(Some(&key(txid)), &id, &[0], h + 20).unwrap();
            st.mark_committed(&id).unwrap();
            st.observe(&id, Some(*h), tip).unwrap();
        }
    }
    let first = service_pass(&config, &backend, &store, &events).await;
    let paid = first.iter().filter(|e| e.starts_with("withdrawal.final_paid")).count();
    assert_eq!(paid, paid_by_notes.len() + 1, "{first:?}");
    assert!(first.iter().any(|e| e.starts_with("coinbase.matured")), "{first:?}");
    assert!(first.iter().any(|e| e.starts_with("deposit.confirmed")), "{first:?}");
    assert!(service_pass(&config, &backend, &store, &events).await.is_empty(), "nothing new");

    // The store went off on a dead fork; it is rebuilt with `zipherd rescan`.
    let lean = backend.lean().unwrap().clone();
    {
        let mut s = lean.lock().await;
        s.reset_chain(&NET, from, tip).unwrap();
        if !warmup {
            s.conn.execute("DELETE FROM meta WHERE key = 'warmup_until'", []).unwrap();
        }
    }
    let keys_done = |when: &str| {
        let mut st = store.lock().unwrap();
        for (txid, _) in paid_by_notes.iter().chain([&transparent_send]) {
            let id = crate::history::display_hex(txid);
            assert_eq!(
                st.claim(&key(txid), "sendtoaddress", "h").unwrap(),
                crate::store::KeyState::Done { txid: id.clone() },
                "{when}: the key of {id} is still done"
            );
            let status = st.status(&id).unwrap().unwrap();
            assert_eq!(status.state, "mined", "{when}: {id} is not reopened");
        }
    };
    // 1. Below every send, deposit and the coinbase output.
    {
        let mut s = lean.lock().await;
        rescan_fixture(&mut s, &f, from + 100);
        fake_history(&mut s, from + 100, &[]);
    }
    let e = service_pass(&config, &backend, &store, &events).await;
    assert!(e.is_empty(), "catching up below everything: {e:?}");
    keys_done("below everything");
    // 2. The scan past the history-only send's expiry (+10), the history
    // still below it and below the last note-funded send.
    {
        let mut s = lean.lock().await;
        rescan_fixture(&mut s, &f, transparent_send.1 + 40);
        fake_history(&mut s, from + 600, &[]);
    }
    let e = service_pass(&config, &backend, &store, &events).await;
    assert!(e.is_empty(), "history lagging the scan: {e:?}");
    keys_done("history lagging");
    // 3. The scan at the node's tip (the rebuilt store answers again), the
    // history still where it was.
    {
        let mut s = lean.lock().await;
        rescan_fixture(&mut s, &f, tip);
        s.finish_rescan().unwrap();
        assert_eq!(s.warmup_until(), None);
    }
    let e = service_pass(&config, &backend, &store, &events).await;
    assert!(e.is_empty(), "scan at the tip, history lagging: {e:?}");
    keys_done("scan at the tip");
    // 4. Caught up: only the deposit of the dead fork is gone, for real.
    {
        let mut s = lean.lock().await;
        fake_history(&mut s, tip, &[(transparent_send.0, transparent_send.1, false), (coinbase.0, coinbase.1, true)]);
    }
    let e = service_pass(&config, &backend, &store, &events).await;
    let reversed = format!("deposit.reversed \"{}\"", crate::history::display_hex(&fork_deposit.0));
    assert_eq!(e, vec![reversed], "caught up");
    keys_done("caught up");
    assert!(service_pass(&config, &backend, &store, &events).await.is_empty(), "nothing more");
}

/// a restored wallet knows its funded deposit addresses only
/// from the chain (`used`, no `exposed_at`). After the reset clears `used`,
/// and before the UTXO/history passes re-mark them, the next deposit address
/// is one that was already paid.
#[test]
fn a_rescan_does_not_hand_out_a_paid_address_again() {
    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let from = f.blocks[0].height as u32;
    let path = dir.path().join("lean.sqlite");
    let mut s = Store::open(&path).unwrap();
    s.add_account(account(0, "default", &keys[0], from)).unwrap();
    s.ensure_gap(&NET).unwrap();
    for i in 0..5 {
        let script = s.taddrs.iter().find(|a| a.scope == 0 && a.index == i).unwrap().script.clone();
        s.mark_taddr_used(&script).unwrap();
    }
    s.reset_chain(&NET, from, from + 100).unwrap();
    let next = s.next_taddr(&NET, 0, crate::lean_t::EXTERNAL).unwrap();
    assert!(next.index >= 5, "handed out index {}, which was already paid", next.index);
}

/// a payment seen only on an abandoned fork (the last index of the first gap, past
/// nothing on the real chain) is what a rescan is run to forget. The kept
/// floor still pushes the next deposit address past the real restore horizon,
/// so getnewaddress is refused even after the rescan and its history finish.
#[test]
fn a_fork_only_payment_does_not_block_new_addresses_after_a_rescan() {
    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let from = f.blocks[0].height as u32;
    let path = dir.path().join("lean.sqlite");
    let mut s = Store::open(&path).unwrap();
    s.add_account(account(0, "default", &keys[0], from)).unwrap();
    s.ensure_gap(&NET).unwrap();
    let gap = crate::wallet::gap_limits().external();
    let i = gap - 1;
    let script = s.taddrs.iter().find(|a| a.scope == 0 && a.index == i).unwrap().script.clone();
    s.mark_taddr_used(&script).unwrap();
    s.reset_chain(&NET, from, from + 100).unwrap();
    // The rescan finished; the real chain never paid index `i`.
    rescan_fixture(&mut s, &f, from + 100);
    s.finish_rescan().unwrap();
    let r = s.next_taddr(&NET, 0, crate::lean_t::EXTERNAL);
    assert!(r.is_ok(), "gap {gap}: {:#}", r.unwrap_err());
}

/// A carried-over hold leaves `held_nullifiers` only in the write that puts
/// it on its note: a crash after the rescan found the note but before that
/// write keeps the hold for the next try, so the note is never spendable
/// while its spender may still be mined.
#[test]
fn a_carried_over_hold_is_not_lost_to_a_crash() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lean.sqlite");
    let (nf, send) = ([3u8; 32], [0x9c; 32]);
    let mut s = Store::open(&path).unwrap();
    s.notes = vec![crate::lean::Note {
        pool: Pool::Orchard,
        txid: [1; 32],
        index: 0,
        height: 900,
        position: 1,
        value_zat: 100_000,
        nf,
        cm: [0; 32],
        is_change: false,
        coinbase: false,
        spent: None,
        path: None,
        account: 0,
        scope: 0,
        recipient: vec![],
        rseed: [0; 32],
        rho: [0; 32],
        version: 3,
        pending: None,
    }];
    s.by_nf = s.notes.iter().enumerate().map(|(i, n)| ((n.pool, n.nf), i)).collect();
    s.persist().unwrap();
    s.conn
        .execute_batch(&format!(
            "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix)
               VALUES (x'{p}', x'00', 1000, 2000, 0, 0, 0);
             INSERT INTO held_nullifiers(pool, nf, spender, expiry) VALUES ({pool}, x'{n}', x'{p}', 2000);",
            p = hex::encode(send),
            n = hex::encode(nf),
            pool = Pool::Orchard as u8,
        ))
        .unwrap();
    let rows =
        |s: &Store| s.conn.query_row("SELECT count(*) FROM held_nullifiers", [], |r| r.get::<_, i64>(0)).unwrap();

    assert_eq!(s.rehold_notes().unwrap(), 1);
    assert_eq!(s.notes[0].pending, Some((send, 2000)));
    // The process stops before the persist that writes the hold.
    drop(s);
    let mut s = Store::open(&path).unwrap();
    assert_eq!(s.notes[0].pending, None);
    assert_eq!(rows(&s), 1, "the carried-over hold is still there");

    assert_eq!(s.rehold_notes().unwrap(), 1);
    s.persist().unwrap();
    assert_eq!(rows(&s), 0);
    drop(s);
    let s = Store::open(&path).unwrap();
    assert_eq!(s.notes[0].pending, Some((send, 2000)), "held on disk instead");
}
