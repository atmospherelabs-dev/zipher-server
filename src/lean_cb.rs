//! A one-time re-check of the coinbase flags earlier builds stored.
//!
//! Before v7 a coinbase is the transaction whose one input has a null
//! prevout. A v7 (NU8) coinbase has no inputs: it carries a coinbase bundle.
//! Builds before v7 coinbases were recognized stored them as ordinary
//! transactions, so a transparent UTXO, a Bonsai coin or a history row paid
//! by one skipped coinbase maturity (and was listed as `receive`). A refresh
//! keeps the stored flag of a coin it already knows, so those flags never
//! corrected themselves.
//!
//! Once per store, recorded in `meta`, every UTXO, Bonsai coin and mined
//! history row at or above the network's NU8 activation that is flagged
//! non-coinbase is checked again: a history row from its stored raw
//! transaction (Common's `Transaction::is_coinbase`), a coin from the node
//! (`getrawtransaction`, verbose: Zakura's `coinbase` object). Networks
//! without NU8 have nothing to check.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use futures_util::StreamExt;
use rusqlite::OptionalExtension;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters};

use crate::lean::{Bytes32, SharedStore, Store, arr};
use crate::net::Network;
use crate::node_rpc::NodeClient;

/// `meta` key recording that this store's flags were checked.
const DONE: &str = "v7_coinbase_rechecked";

/// What a re-check changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Rechecked {
    /// Transactions looked at.
    pub checked: usize,
    pub utxos: usize,
    pub pq_utxos: usize,
    pub history: usize,
}

/// Re-check the store's flags unless that was done (`None`: done before, or
/// the network has no NU8). A failure leaves nothing recorded, so the next
/// call tries again.
pub async fn recheck(client: &NodeClient, network: Network, shared: &SharedStore) -> Result<Option<Rechecked>> {
    let Some(nu8) = network.activation_height(NetworkUpgrade::Nu8).map(u32::from) else { return Ok(None) };
    let (coins, history) = {
        let s = shared.lock().await;
        if s.coinbase_rechecked()? {
            return Ok(None);
        }
        s.coinbase_candidates(nu8)?
    };
    let mut verdict: HashMap<Bytes32, bool> = HashMap::new();
    let mut unread: Vec<Bytes32> = vec![];
    for (txid, height, raw) in history {
        let branch = BranchId::for_height(&network, BlockHeight::from_u32(height));
        match Transaction::read(&raw[..], branch) {
            Ok(tx) => {
                verdict.insert(txid, tx.is_coinbase());
            }
            // Not kept (`store_raw_txs = "own"`), or did not parse.
            Err(_) => unread.push(txid),
        }
    }
    // History rows whose raw transaction is not kept or did not parse are
    // asked too.
    let ask: HashSet<Bytes32> = coins.into_iter().chain(unread).filter(|t| !verdict.contains_key(t)).collect();
    let answers: Vec<(Bytes32, Result<bool>)> = futures_util::stream::iter(ask)
        .map(|txid| async move { (txid, crate::lean_t::is_coinbase(client, txid).await) })
        .buffer_unordered(16)
        .collect()
        .await;
    for (txid, r) in answers {
        verdict.insert(txid, r?);
    }
    let checked = verdict.len();
    let coinbase: HashSet<Bytes32> = verdict.into_iter().filter_map(|(t, c)| c.then_some(t)).collect();
    let mut r = shared.lock().await.mark_coinbase(&coinbase)?;
    r.checked = checked;
    Ok(Some(r))
}

/// [`recheck`] for the sync pass: logs what it fixed, or why it will try again.
pub async fn recheck_logged(client: &NodeClient, network: Network, shared: &SharedStore) {
    match recheck(client, network, shared).await {
        Ok(Some(r)) if r.utxos + r.pq_utxos + r.history > 0 => tracing::warn!(
            "marked v7 coinbase outputs an earlier build stored as ordinary: {} transparent UTXOs, {} Bonsai \
             coins, {} history rows ({} transactions checked); they now wait for coinbase maturity",
            r.utxos,
            r.pq_utxos,
            r.history,
            r.checked
        ),
        Ok(Some(r)) => tracing::debug!("v7 coinbase re-check: {} transactions checked, none misflagged", r.checked),
        Ok(None) => {}
        Err(e) => tracing::warn!("re-checking stored v7 coinbase flags failed (retried next pass): {e:#}"),
    }
}

impl Store {
    fn coinbase_rechecked(&self) -> Result<bool> {
        Ok(self.conn.query_row("SELECT value FROM meta WHERE key = ?1", [DONE], |r| r.get::<_, i64>(0)).optional()?
            == Some(1))
    }

    /// Transactions to check: those paying a coin flagged non-coinbase, and
    /// mined history rows flagged non-coinbase (txid, height, raw), all at
    /// or above `nu8`.
    #[allow(clippy::type_complexity)]
    fn coinbase_candidates(&self, nu8: u32) -> Result<(HashSet<Bytes32>, Vec<(Bytes32, u32, Vec<u8>)>)> {
        let mut coins: HashSet<Bytes32> =
            self.utxos.iter().filter(|u| !u.coinbase && u.height >= nu8).map(|u| u.txid).collect();
        coins.extend(self.pq_utxos.iter().filter(|u| !u.coinbase && u.height >= nu8).map(|u| u.txid));
        let history = self
            .conn
            .prepare("SELECT txid, height, raw FROM txs WHERE coinbase = 0 AND height >= ?1")?
            .query_map([nu8], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u32>(1)?, r.get::<_, Vec<u8>>(2)?)))?
            .map(|r| {
                let (t, h, raw) = r?;
                Ok((arr(&t)?, h, raw))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((coins, history))
    }

    /// Flag what `coinbase` paid as coinbase, and record the re-check, in one
    /// SQLite transaction.
    fn mark_coinbase(&mut self, coinbase: &HashSet<Bytes32>) -> Result<Rechecked> {
        let mut r = Rechecked::default();
        let tx = self.conn.unchecked_transaction()?;
        for t in coinbase {
            r.utxos += tx.execute("UPDATE utxos SET coinbase = 1 WHERE txid = ?1 AND coinbase = 0", [&t[..]])?;
            r.pq_utxos += tx.execute("UPDATE pq_utxos SET coinbase = 1 WHERE txid = ?1 AND coinbase = 0", [&t[..]])?;
            r.history += tx.execute("UPDATE txs SET coinbase = 1 WHERE txid = ?1 AND coinbase = 0", [&t[..]])?;
        }
        tx.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?1, 1)", [DONE])?;
        tx.commit()?;
        for u in self.utxos.iter_mut().filter(|u| coinbase.contains(&u.txid)) {
            u.coinbase = true;
        }
        for u in self.pq_utxos.iter_mut().filter(|u| coinbase.contains(&u.txid)) {
            u.coinbase = true;
        }
        if r.utxos > 0 {
            self.utxo_gen = crate::lean_t::next_utxo_gen();
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};
    use zcash_client_backend::data_api::CoinbaseFilter;
    use zcash_keys::keys::UnifiedSpendingKey;

    use super::*;
    use crate::lean::AccountRow;
    use crate::node_rpc::Utxo;

    /// The fixture's network: Testnet's upgrades with NU8 where the Bonsai
    /// test network had it (a regtest of its own, untouched by tests that
    /// move Testnet's NU8).
    const NU8: u32 = 4_720_144;
    fn net() -> Network {
        let mut l = crate::net::all_at_1();
        l.nu8 = Some(BlockHeight::from_u32(NU8));
        Network::Regtest(l)
    }

    /// A store an earlier build wrote: the real v7 coinbase of the fixture
    /// (block 4,723,902) paid a transparent UTXO and a Bonsai coin, and is in
    /// the history, all flagged non-coinbase. Also an ordinary transaction
    /// after NU8 and one before NU8, flagged correctly.
    fn old_store(dir: &tempfile::TempDir) -> (Store, Bytes32, Value) {
        let net = net();
        let v: Value = serde_json::from_str(include_str!("../testdata/v7_coinbase_bonsai.json")).unwrap();
        let raw = hex::decode(v["raw"].as_str().unwrap()).unwrap();
        let mut cb: Bytes32 = hex::decode(v["txid"].as_str().unwrap()).unwrap().try_into().unwrap();
        cb.reverse();
        let usk = UnifiedSpendingKey::from_seed(&net, &[7u8; 32], zip32::AccountId::ZERO).unwrap();
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.add_account(AccountRow {
            id: 0,
            name: None,
            ufvk: usk.to_unified_full_viewing_key().encode(&net).unwrap(),
            birthday: 1,
            seed_fingerprint: None,
            zip32_index: Some(0),
        })
        .unwrap();
        s.chain_tip = Some(4_723_950);
        s.ensure_gap(&net).unwrap();
        let a0 = s.taddrs.iter().find(|a| a.scope == 0 && a.index == 0).unwrap().encoded.clone();
        let utxo = |txid: Bytes32, height: u32| Utxo {
            address: a0.clone(),
            txid,
            index: 0,
            script: vec![],
            value_zat: 137_500_000,
            height,
        };
        let reported = [utxo(cb, 4_723_902), utxo([5; 32], 4_723_903), utxo([6; 32], NU8 - 1)];
        let flags = reported.iter().map(|u| ((u.txid, u.index), false)).collect();
        s.replace_utxos(&reported, &flags).unwrap();
        s.insert_pq_key(crate::lean_pq::PqKey {
            account: 0,
            index: 0,
            public_key: vec![1; 40],
            commitment: [9; 32],
            address: "tutest-pq-0".into(),
            exposed_at: Some(1),
            used: false,
        })
        .unwrap();
        let pq = [Utxo { address: "tutest-pq-0".into(), index: 1, ..utxo(cb, 4_723_902) }];
        s.replace_pq_utxos_with(&pq, &HashMap::from([((cb, 1), false)])).unwrap();
        s.conn
            .execute(
                "INSERT INTO txs(txid, height, block_hash, block_time, coinbase, fee_zat, expiry, raw)
                 VALUES (?1, 4723902, ?2, 1, 0, NULL, 0, ?3)",
                rusqlite::params![&cb[..], vec![1u8; 32], &raw],
            )
            .unwrap();
        (s, cb, v["verbose"].clone())
    }

    /// A node answering `getrawtransaction` from the fixture (and as an
    /// ordinary transaction otherwise), counting the txids it is asked about.
    async fn node(cb: Bytes32, verbose: Value, asked: Arc<std::sync::Mutex<Vec<String>>>) -> NodeClient {
        use axum::{Json, Router, routing::post};
        let mut display = cb;
        display.reverse();
        let cb_hex = hex::encode(display);
        let app = Router::new().route(
            "/",
            post(move |Json(v): Json<Value>| {
                let (cb_hex, verbose, asked) = (cb_hex.clone(), verbose.clone(), asked.clone());
                async move {
                    assert_eq!(v["method"], "getrawtransaction");
                    let txid = v["params"][0].as_str().unwrap().to_string();
                    asked.lock().unwrap().push(txid.clone());
                    let result = if txid == cb_hex { verbose } else { json!({"vin": [{"txid": "00", "vout": 0}]}) };
                    Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": result}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        NodeClient::new(&format!("http://{addr}/"), None, net()).unwrap()
    }

    /// A store that no longer keeps mined transactions' raw bytes
    /// (`store_raw_txs = "own"`): its history rows are asked of the node.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v7_coinbase_flags_are_fixed_without_raw_bytes_too() {
        let dir = tempfile::tempdir().unwrap();
        let (s, cb, verbose) = old_store(&dir);
        s.conn.execute("UPDATE txs SET raw = x''", []).unwrap();
        let asked = Arc::default();
        let client = node(cb, verbose, Arc::clone(&asked)).await;
        let shared: SharedStore = Arc::new(tokio::sync::Mutex::new(s));
        let r = recheck(&client, net(), &shared).await.unwrap().expect("ran");
        assert_eq!((r.utxos, r.pq_utxos, r.history), (1, 1, 1), "{r:?}");
        let mut id = cb;
        id.reverse();
        assert!(asked.lock().unwrap().contains(&hex::encode(id)), "the coinbase was asked of the node");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v7_coinbase_flags_from_an_earlier_build_are_fixed_once() {
        let dir = tempfile::tempdir().unwrap();
        let (s, cb, verbose) = old_store(&dir);
        let tip = s.chain_tip.unwrap();
        // As stored: the coinbase output is taken by an ordinary spend 49 blocks after it was mined.
        let u = s.utxos.iter().find(|u| u.txid == cb).unwrap().clone();
        assert!(u.spendable(tip + 1, 10, CoinbaseFilter::NonCoinbaseOnly), "the bug this fixes");
        assert!(s.pq_utxos[0].spendable(tip + 1, crate::lean_pq::MIN_CONF));
        let asked = Arc::default();
        let client = node(cb, verbose, Arc::clone(&asked)).await;
        let shared: SharedStore = Arc::new(tokio::sync::Mutex::new(s));

        let r = recheck(&client, net(), &shared).await.unwrap().expect("ran");
        assert_eq!(r, Rechecked { checked: 2, utxos: 1, pq_utxos: 1, history: 1 });
        // The coinbase was read from its history row's raw transaction; only
        // the other coin after NU8 was asked about, not the one below NU8.
        let mut five = [5u8; 32];
        five.reverse();
        assert_eq!(*asked.lock().unwrap(), vec![hex::encode(five)], "the coinbase's history row needs no node call");
        {
            let g = shared.lock().await;
            let flag = |t: Bytes32| g.utxos.iter().find(|u| u.txid == t).unwrap().coinbase;
            assert!(flag(cb));
            assert!(!flag([5; 32]), "an ordinary transaction after NU8 stays ordinary");
            assert!(!flag([6; 32]));
            assert!(g.pq_utxos[0].coinbase);
            // Coinbase maturity now applies: immature 49 blocks deep, mature at 100.
            let u = g.utxos.iter().find(|u| u.txid == cb).unwrap();
            assert!(!u.spendable(tip + 1, 10, CoinbaseFilter::NonCoinbaseOnly));
            assert!(!u.spendable(4_723_902 + 99, 10, CoinbaseFilter::AllTransparentOutputs));
            assert!(u.spendable(4_723_902 + 100, 10, CoinbaseFilter::CoinbaseOnly));
            assert!(!g.pq_utxos[0].spendable(tip + 1, crate::lean_pq::MIN_CONF));
            assert!(g.pq_utxos[0].spendable(4_723_902 + 100, crate::lean_pq::MIN_CONF));
            let b = g.balances(0, crate::wallet::confirmations_policy(None).unwrap()).unwrap();
            assert_eq!(b.transparent_immature, 137_500_000, "shown as immature coinbase");
        }

        // Done once: a second call asks nothing, and the record survives a reload.
        asked.lock().unwrap().clear();
        assert_eq!(recheck(&client, net(), &shared).await.unwrap(), None);
        assert!(asked.lock().unwrap().is_empty());
        drop(shared);
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert!(s.utxos.iter().find(|u| u.txid == cb).unwrap().coinbase);
        assert!(s.pq_utxos[0].coinbase);
        let h: bool = s.conn.query_row("SELECT coinbase FROM txs WHERE txid = ?1", [&cb[..]], |r| r.get(0)).unwrap();
        assert!(h, "history lists it as a coinbase");
        let shared: SharedStore = Arc::new(tokio::sync::Mutex::new(s));
        assert_eq!(recheck(&client, net(), &shared).await.unwrap(), None);
        assert!(asked.lock().unwrap().is_empty());
    }

    /// A node that cannot answer leaves nothing recorded: the next pass tries again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_recheck_is_retried() {
        let dir = tempfile::tempdir().unwrap();
        let (s, cb, verbose) = old_store(&dir);
        let shared: SharedStore = Arc::new(tokio::sync::Mutex::new(s));
        let dead = NodeClient::new("http://127.0.0.1:9/", None, net()).unwrap();
        assert!(recheck(&dead, net(), &shared).await.is_err());
        assert!(!shared.lock().await.utxos.iter().find(|u| u.txid == cb).unwrap().coinbase);
        let client = node(cb, verbose, Arc::default()).await;
        assert!(recheck(&client, net(), &shared).await.unwrap().is_some());
        assert!(shared.lock().await.utxos.iter().find(|u| u.txid == cb).unwrap().coinbase);
    }

    /// A network without NU8 has nothing to check and records nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_network_without_nu8_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let (s, cb, verbose) = old_store(&dir);
        let asked = Arc::default();
        let client = node(cb, verbose, Arc::clone(&asked)).await;
        let shared: SharedStore = Arc::new(tokio::sync::Mutex::new(s));
        let mut l = crate::net::all_at_1();
        l.nu8 = None;
        assert_eq!(recheck(&client, Network::Regtest(l), &shared).await.unwrap(), None);
        assert!(asked.lock().unwrap().is_empty());
        assert!(!shared.lock().await.coinbase_rechecked().unwrap());
    }
}
