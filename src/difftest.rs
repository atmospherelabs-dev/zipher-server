//! Differential tests: the SDK store and the lean store scan the same recorded
//! testnet blocks (`tests/fixtures`) for the same accounts, and must agree on
//! every note (transaction, output, value, tree position, account, spent) and
//! on the commitment-tree roots of every pool at the last block. Equal roots
//! mean the lean store's witnesses are right. No network is used.
//!
//! The fixture holds blocks 4,705,400-4,707,200 of the public testnet: the
//! public test seed's accounts 0 and 1 received, spent and moved funds there
//! (Ironwood, Orchard-shaped change, a Sapling receive, cross-account
//! transfers).

use std::collections::{BTreeMap, BTreeSet};

use crate::net::Network;
use bip0039::{English, Mnemonic};
use zcash_client_backend::data_api::chain::{BlockCache, CommitmentTreeRoot, scan_cached_blocks};
use zcash_client_backend::data_api::{AccountBirthday, AccountPurpose, WalletCommitmentTrees, WalletWrite};
use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_protocol::consensus::BlockHeight;

use crate::fixture::Fixture;
use crate::lean::{AccountRow, Pool, Store};

pub(crate) const NET: Network = Network::TestNetwork;
const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

pub(crate) fn fixture() -> Fixture {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/testnet-4705400-4707200.bin");
    Fixture::read(&mut std::io::BufReader::new(std::fs::File::open(path).unwrap())).unwrap()
}

pub(crate) fn ufvks() -> Vec<UnifiedFullViewingKey> {
    let seed = Mnemonic::<English>::from_phrase(PHRASE).unwrap().to_seed("");
    (0..2u32)
        .map(|i| {
            UnifiedSpendingKey::from_seed(&NET, &seed, zip32::AccountId::try_from(i).unwrap())
                .unwrap()
                .to_unified_full_viewing_key()
        })
        .collect()
}

/// (pool, txid, output index, value, position, account, spent)
pub(crate) type NoteKey = (u8, [u8; 32], u32, u64, u64, u32, bool);

/// A lean store at `path` with `keys`' accounts, after scanning the fixture.
pub(crate) fn lean_store(f: &Fixture, keys: &[UnifiedFullViewingKey], path: &std::path::Path) -> Store {
    let mut store = Store::open(path).unwrap();
    let from = f.blocks[0].height as u32;
    for (i, k) in keys.iter().enumerate() {
        store
            .add_account(AccountRow {
                id: i as u32,
                name: None,
                ufvk: k.encode(&NET).unwrap(),
                birthday: from,
                seed_fingerprint: None,
                zip32_index: Some(i as u32),
            })
            .unwrap();
    }
    store.start_from(from, &f.tree_state).unwrap();
    store.node_roots = f.roots.clone();
    assert_eq!(store.apply_compact(&NET, f.blocks.clone()).unwrap(), None, "fixture blocks connect");
    store
}

pub(crate) fn note_keys(store: &Store) -> BTreeSet<NoteKey> {
    store
        .notes
        .iter()
        .map(|n| (n.pool as u8, n.txid, n.index, n.value_zat, n.position, n.account, n.spent.is_some()))
        .collect()
}

fn lean_notes(f: &Fixture, keys: &[UnifiedFullViewingKey]) -> (BTreeSet<NoteKey>, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = lean_store(f, keys, &dir.path().join("lean.sqlite"));
    // `z_listunspent` reports `change` from this: a note to the internal key.
    assert!(store.notes.iter().all(|n| n.is_change == (n.scope == 1)), "is_change follows the key scope");
    // Keep the directory alive with the store.
    std::mem::forget(dir);
    (note_keys(&store), store)
}

async fn sdk_notes(f: &Fixture, keys: &[UnifiedFullViewingKey]) -> (BTreeSet<NoteKey>, crate::wallet::Db) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wallet.sqlite");
    let mut db = crate::wallet::open(&path, NET).unwrap();
    crate::wallet::init_or_migrate(&mut db, None).unwrap();
    let birthday = AccountBirthday::from_treestate(f.tree_state.clone(), None).unwrap();
    let mut ids = BTreeMap::new();
    for (i, k) in keys.iter().enumerate() {
        let a = db.import_account_ufvk(&format!("a{i}"), k, &birthday, AccountPurpose::ViewOnly, None).unwrap();
        use zcash_client_backend::data_api::Account;
        ids.insert(a.id(), i as u32);
    }
    // The same completed shard roots the lean store gets from the node.
    let h = BlockHeight::from_u32(f.tree_state.height as u32);
    let sapling_roots: Vec<_> =
        f.roots[0].iter().map(|r| CommitmentTreeRoot::from_parts(h, sapling::Node::from_bytes(*r).unwrap())).collect();
    let orchard_roots: Vec<_> = f.roots[1]
        .iter()
        .map(|r| CommitmentTreeRoot::from_parts(h, orchard::tree::MerkleHashOrchard::from_bytes(r).unwrap()))
        .collect();
    let ironwood_roots: Vec<_> = f.roots[2]
        .iter()
        .map(|r| CommitmentTreeRoot::from_parts(h, orchard::tree::MerkleHashOrchard::from_bytes(r).unwrap()))
        .collect();
    db.put_sapling_subtree_roots(0, &sapling_roots).unwrap();
    db.put_orchard_subtree_roots(0, &orchard_roots).unwrap();
    db.put_ironwood_subtree_roots(0, &ironwood_roots).unwrap();
    let cache = crate::sync::MemoryBlockCache::default();
    cache.insert(f.blocks.clone()).await.unwrap();
    let from = BlockHeight::from_u32(f.blocks[0].height as u32);
    let to = BlockHeight::from_u32(f.blocks.last().unwrap().height as u32);
    db.update_chain_tip(to).unwrap();
    let chain_state = f.tree_state.to_chain_state().unwrap();
    scan_cached_blocks(&NET, &cache, &mut db, from, &chain_state, f.blocks.len()).unwrap();

    let conn = rusqlite::Connection::open(&path).unwrap();
    let mut notes = BTreeSet::new();
    for (pool, table, idx) in [
        (Pool::Sapling, "sapling", "output_index"),
        (Pool::Orchard, "orchard", "action_index"),
        (Pool::Ironwood, "ironwood", "action_index"),
    ] {
        let sql = format!(
            "SELECT t.txid, rn.{idx}, rn.value, rn.commitment_tree_position, a.uuid,
                    EXISTS(SELECT 1 FROM {table}_received_note_spends s JOIN transactions st ON st.id_tx = s.transaction_id
                           WHERE s.{table}_received_note_id = rn.id AND st.mined_height IS NOT NULL)
             FROM {table}_received_notes rn JOIN transactions t ON t.id_tx = rn.transaction_id
             JOIN accounts a ON a.id = rn.account_id"
        );
        let mut q = conn.prepare(&sql).unwrap();
        let rows = q
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, bool>(5)?,
                ))
            })
            .unwrap();
        for row in rows {
            let (txid, index, value, position, uuid, spent) = row.unwrap();
            let account = ids
                .iter()
                .find(|(id, _)| id.expose_uuid().as_bytes()[..] == uuid[..])
                .map(|(_, a)| *a)
                .expect("known account");
            notes.insert((pool as u8, txid.try_into().unwrap(), index, value as u64, position as u64, account, spent));
        }
    }
    std::mem::forget(dir);
    (notes, db)
}

#[tokio::test]
async fn the_lean_store_and_the_sdk_store_agree_on_recorded_testnet_blocks() {
    let f = fixture();
    assert_eq!(f.blocks.len(), 1801);
    let keys = ufvks();
    let (lean, mut store) = lean_notes(&f, &keys);
    let (sdk, mut db) = sdk_notes(&f, &keys).await;

    // The window holds real activity for both accounts: a mismatch-free empty
    // result must not pass.
    assert!(lean.len() >= 10, "only {} notes found", lean.len());
    assert!(lean.iter().any(|n| n.5 == 1), "account 1 received funds in this window");
    assert!(lean.iter().any(|n| n.6), "some notes were spent in this window");
    let only_lean: Vec<_> = lean.difference(&sdk).collect();
    let only_sdk: Vec<_> = sdk.difference(&lean).collect();
    assert!(only_lean.is_empty() && only_sdk.is_empty(), "lean only: {only_lean:?}\nSDK only: {only_sdk:?}");

    // Same commitment-tree roots for every pool: the latest root (the SDK
    // only checkpoints blocks that added commitments, so its latest checkpoint
    // can be below the last block) and the root at the SDK's latest checkpoint.
    use shardtree::store::ShardStore;
    let to = BlockHeight::from_u32(f.blocks.last().unwrap().height as u32);
    let lean_db = crate::lean_db::LeanDb::new(&mut store, NET);
    macro_rules! compare {
        ($pool:expr, $node:ty, $with:ident, $name:literal $(, $opt:ident)?) => {{
            let lean_tree = lean_db.tree::<$node>($pool).unwrap();
            let (sdk_latest, sdk_cp, sdk_at_cp) = db
                .$with(|t| {
                    let cp = t.store().max_checkpoint_id().unwrap().unwrap();
                    Ok::<_, shardtree::error::ShardTreeError<_>>((
                        t.root_at_checkpoint_depth(Some(0)).unwrap(),
                        cp,
                        t.root_at_checkpoint_id(&cp).unwrap(),
                    ))
                })
                .unwrap()$(.$opt())?;
            let lean_latest = lean_tree.root_at_checkpoint_id(&to).unwrap();
            assert!(lean_latest.is_some(), "{} root at the last block", $name);
            assert_eq!(lean_latest, sdk_latest, "{} latest root", $name);
            assert_eq!(lean_tree.root_at_checkpoint_id(&sdk_cp).unwrap(), sdk_at_cp, "{} root at {sdk_cp}", $name);
        }};
    }
    compare!(Pool::Sapling, sapling::Node, with_sapling_tree_mut, "sapling");
    compare!(Pool::Orchard, orchard::tree::MerkleHashOrchard, with_orchard_tree_mut, "orchard");
    compare!(Pool::Ironwood, orchard::tree::MerkleHashOrchard, with_ironwood_tree_mut, "ironwood", unwrap);
}

/// The witness trees kept between sends (built once, then extended block by
/// block) equal trees built from scratch: same roots at every checkpoint and
/// the same witnesses for every unspent note, also after a reorg rewind.
#[test]
fn cached_witness_trees_match_trees_built_from_scratch() {
    use incrementalmerkletree::Position;
    use orchard::tree::MerkleHashOrchard;
    let f = fixture();
    let keys = ufvks();
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("lean.sqlite")).unwrap();
    let from = f.blocks[0].height as u32;
    for (i, k) in keys.iter().enumerate() {
        store
            .add_account(AccountRow {
                id: i as u32,
                name: None,
                ufvk: k.encode(&NET).unwrap(),
                birthday: from,
                seed_fingerprint: None,
                zip32_index: Some(i as u32),
            })
            .unwrap();
    }
    store.start_from(from, &f.tree_state).unwrap();
    store.node_roots = f.roots.clone();

    fn check(store: &mut Store, label: &str) {
        let heights: Vec<u32> = store.blocks.iter().map(|b| b.0).collect();
        let unspent: Vec<(Pool, u64)> =
            store.notes.iter().filter(|n| n.spent.is_none()).map(|n| (n.pool, n.position)).collect();
        macro_rules! pool {
            ($pool:expr, $h:ty) => {{
                let db = crate::lean_db::LeanDb::new(store, NET);
                let cached = db
                    .with_tree::<$h, _>($pool, |t| {
                        let roots: Vec<_> = heights
                            .iter()
                            .map(|h| t.root_at_checkpoint_id(&BlockHeight::from_u32(*h)).unwrap())
                            .collect();
                        let w: Vec<_> = unspent
                            .iter()
                            .filter(|(p, _)| *p == $pool)
                            .map(|(_, pos)| {
                                t.witness_at_checkpoint_id(
                                    Position::from(*pos),
                                    &BlockHeight::from_u32(*heights.last().unwrap()),
                                )
                                .unwrap()
                            })
                            .collect();
                        (roots, w)
                    })
                    .unwrap();
                let fresh_tree = {
                    db.store.tree_cache.lock().unwrap()[$pool as usize] = None;
                    db.tree::<$h>($pool).unwrap()
                };
                let roots: Vec<_> = heights
                    .iter()
                    .map(|h| fresh_tree.root_at_checkpoint_id(&BlockHeight::from_u32(*h)).unwrap())
                    .collect();
                let w: Vec<_> = unspent
                    .iter()
                    .filter(|(p, _)| *p == $pool)
                    .map(|(_, pos)| {
                        fresh_tree
                            .witness_at_checkpoint_id(
                                Position::from(*pos),
                                &BlockHeight::from_u32(*heights.last().unwrap()),
                            )
                            .unwrap()
                    })
                    .collect();
                assert_eq!(cached.0, roots, "{label}: {:?} roots", $pool);
                assert_eq!(cached.1, w, "{label}: {:?} witnesses", $pool);
                // Put a cache back for the next round.
                db.with_tree::<$h, _>($pool, |_| ()).unwrap();
            }};
        }
        pool!(Pool::Sapling, sapling::Node);
        pool!(Pool::Orchard, MerkleHashOrchard);
        pool!(Pool::Ironwood, MerkleHashOrchard);
    }

    // Scan in uneven pieces, checking the extended cache against scratch each time.
    let mut rest = &f.blocks[..];
    let mut hits = 0;
    for (i, n) in [700usize, 1, 50, 450, 600].into_iter().enumerate() {
        let n = n.min(rest.len());
        assert_eq!(store.apply_compact(&NET, rest[..n].to_vec()).unwrap(), None);
        rest = &rest[n..];
        check(&mut store, &format!("piece {i}"));
        let now = store.stats_tree_hits.load(std::sync::atomic::Ordering::Relaxed);
        assert!(i == 0 || now >= hits + 3, "piece {i} reused the cache ({hits} -> {now})");
        hits = now;
    }
    assert!(rest.is_empty());
    // A reorg drops the cache; rescanning rebuilds and extends it again.
    let tip = f.blocks.last().unwrap().height as u32;
    store.rewind(tip - 40).unwrap();
    check(&mut store, "after rewind");
    let again: Vec<_> = f.blocks.iter().filter(|b| b.height as u32 > tip - 40).cloned().collect();
    store.apply_compact(&NET, again).unwrap();
    check(&mut store, "after rescan");
}

/// A wallet joining the shared node store the way `add_account_shared` adds
/// it: a catch-up store for its key alone scans from its birthday while the
/// shared store keeps scanning, catches up the blocks the shared store gained
/// meanwhile, and is merged; the shared store then scans on with both keys.
/// The result matches a store that scanned with both keys from the start.
#[test]
fn a_wallet_joining_a_scanned_store_matches_one_scanned_with_it_from_the_start() {
    let f = fixture();
    // The joining wallet holds the fixture's notes (the test phrase's
    // account 0); the wallet already scanning is its account 1.
    let mut keys = ufvks();
    keys.reverse();
    let dir = tempfile::tempdir().unwrap();
    let both = lean_store(&f, &keys, &dir.path().join("both.sqlite"));

    let from = f.blocks[0].height as u32;
    let row = |id: u32, k: &UnifiedFullViewingKey| AccountRow {
        id,
        name: Some(crate::wstore::owner_name(if id == 0 { "default" } else { "hot" })),
        ufvk: k.encode(&NET).unwrap(),
        birthday: from,
        seed_fingerprint: None,
        zip32_index: Some(id),
    };
    let (first, rest) = f.blocks.split_at(900);
    let (meanwhile, after) = rest.split_at(300);
    let mut shared = Store::open(&dir.path().join("shared.sqlite")).unwrap();
    shared.add_account(row(0, &keys[0])).unwrap();
    shared.start_from(from, &f.tree_state).unwrap();
    shared.node_roots = f.roots.clone();
    assert_eq!(shared.apply_compact(&NET, first.to_vec()).unwrap(), None);
    // The catch-up scan, without the shared store's lock...
    let mut temp = Store::open(&dir.path().join("temp.sqlite")).unwrap();
    temp.add_account(row(1, &keys[1])).unwrap();
    temp.start_from(from, &f.tree_state).unwrap();
    temp.node_roots = f.roots.clone();
    assert_eq!(temp.apply_compact(&NET, first.to_vec()).unwrap(), None);
    // ...while the scanner goes on with the old key.
    assert_eq!(shared.apply_compact(&NET, meanwhile.to_vec()).unwrap(), None);
    // Under the lock: the blocks it gained meanwhile, then the merge.
    assert_eq!(temp.apply_compact(&NET, meanwhile.to_vec()).unwrap(), None);
    shared.add_account(row(1, &keys[1])).unwrap();
    assert!(shared.merge_account(&temp, 1).unwrap() > 0, "the joining wallet has notes in the fixture");
    assert_eq!(shared.account_of("wallet/hot"), Some(1));
    assert_eq!(shared.account_of("default"), Some(0));
    // The scanner's next pass has both keys.
    assert_eq!(shared.apply_compact(&NET, after.to_vec()).unwrap(), None);
    shared.persist().unwrap();

    assert_eq!(note_keys(&shared), note_keys(&both));
    assert_eq!(shared.unspent_by_pool(), both.unspent_by_pool());
    let mut both = lean_store(&f, &keys, &dir.path().join("both2.sqlite"));
    macro_rules! root {
        ($store:expr, $pool:expr, $h:ty) => {{
            let db = crate::lean_db::LeanDb::new(&mut $store, NET);
            let r = db.with_tree::<$h, _>($pool, |t| t.root_at_checkpoint_depth(Some(0)).unwrap()).unwrap();
            format!("{r:?}")
        }};
    }
    assert_eq!(root!(shared, Pool::Sapling, sapling::Node), root!(both, Pool::Sapling, sapling::Node));
    assert_eq!(
        root!(shared, Pool::Orchard, orchard::tree::MerkleHashOrchard),
        root!(both, Pool::Orchard, orchard::tree::MerkleHashOrchard)
    );
}
