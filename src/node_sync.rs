//! Sync straight from a Zakura/Zebra node.
//!
//! A port of the Zakura SDK's reference driver (`zcash_client_backend::sync`)
//! onto the node JSON-RPC client: update the chain tip, load subtree roots,
//! refresh transparent UTXOs, then repeatedly scan the highest-priority range
//! the wallet suggests, rewinding on a reorg. While one batch is being scanned
//! the next one is already being fetched from the node.

use crate::net::Network;
use anyhow::{Context, Result, anyhow};
use zcash_client_backend::data_api::chain::{
    BlockDecryption, ChainState, CommitmentTreeRoot, decrypt_cached_blocks, error::Error as ChainError,
    scan_decrypted_blocks,
};
use zcash_client_backend::data_api::scanning::ScanRange;
use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerRead;
use zcash_client_backend::data_api::{WalletCommitmentTrees, WalletRead, WalletWrite};
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::wallet::WalletTransparentOutput;
use zcash_primitives::merkle_tree::HashSer;
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::Zatoshis;
use zcash_transparent::address::Script;
use zcash_transparent::bundle::{OutPoint, TxOut};

use crate::node_rpc::NodeClient;
use crate::sync::MemoryBlockCache;
use crate::wallet;

/// A batch being fetched while the previous one scans.
type Prefetch = (std::ops::Range<u32>, tokio::task::JoinHandle<Result<(Vec<CompactBlock>, ChainState)>>);

/// A fetched batch whose trial decryption is already running on rayon.
struct Decrypting {
    range: std::ops::Range<u32>,
    cache: MemoryBlockCache,
    chain_state: ChainState,
    n: usize,
    decryption: BlockDecryption<zcash_client_sqlite::AccountUuid>,
}

/// Statistics from one pass, for logs and benchmarks.
#[derive(Debug, Default, Clone, Copy)]
pub struct PassStats {
    pub tip: u32,
    pub blocks_scanned: u64,
    pub fetch_ms: u128,
    pub scan_ms: u128,
}

fn roots<H: HashSer>(raw: Vec<(Vec<u8>, u32)>) -> Result<Vec<CommitmentTreeRoot<H>>> {
    raw.into_iter()
        .map(|(bytes, h)| Ok(CommitmentTreeRoot::from_parts(BlockHeight::from_u32(h), H::read(&bytes[..])?)))
        .collect()
}

/// Run one sync pass to the node's tip.
pub async fn pass(path: &std::path::Path, network: Network, client: &NodeClient, batch: u32) -> Result<PassStats> {
    // A wallet must never scan another network's chain.
    let chain = client.chain_name().await?;
    let expected = match network {
        Network::MainNetwork => "main",
        Network::TestNetwork => "test",
    };
    if chain != expected {
        return Err(anyhow!("node is on chain {chain:?} but this wallet is for {expected:?}"));
    }
    let mut stats = PassStats { tip: client.tip().await?, ..Default::default() };

    let sapling = client.subtree_roots(ShieldedPool::Sapling).await?;
    let orchard = client.subtree_roots(ShieldedPool::Orchard).await?;
    let ironwood = client.subtree_roots(ShieldedPool::Ironwood).await?;
    let tip = stats.tip;
    let p = path.to_path_buf();
    let (addresses, query_height) = tokio::task::spawn_blocking(move || -> Result<(Vec<String>, Option<u32>)> {
        let mut db = wallet::open(&p, network)?;
        db.update_chain_tip(BlockHeight::from_u32(tip)).map_err(|e| anyhow!("update_chain_tip: {e}"))?;
        db.put_sapling_subtree_roots(0, &roots::<sapling::Node>(sapling)?)
            .map_err(|e| anyhow!("sapling roots: {e}"))?;
        db.put_orchard_subtree_roots(0, &roots::<orchard::tree::MerkleHashOrchard>(orchard)?)
            .map_err(|e| anyhow!("orchard roots: {e}"))?;
        db.put_ironwood_subtree_roots(0, &roots::<orchard::tree::MerkleHashOrchard>(ironwood)?)
            .map_err(|e| anyhow!("ironwood roots: {e}"))?;
        // Transparent discovery is allowed only under public ledger authority.
        if !db.transparent_ledger_mode()?.retains_public_authority() {
            return Ok((vec![], None));
        }
        let account = wallet::default_account(&db)?;
        let addrs: Vec<String> = wallet::transparent_receivers(&db, account)?
            .into_keys()
            .map(|a| wallet::encode_taddr(&a, network))
            .collect();
        let from = db.utxo_query_height(account).map_err(|e| anyhow!("utxo_query_height: {e}"))?;
        Ok((addrs, Some(u32::from(from))))
    })
    .await??;

    if let Some(from) = query_height
        && !addresses.is_empty()
    {
        let utxos = client.address_utxos(&addresses).await?;
        let p = path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut db = wallet::open(&p, network)?;
            let account = wallet::default_account(&db)?;
            let generation = db.applied_transparent_policy()?.generation;
            db.check_transparent_policy_generation(generation)?;
            for u in utxos.into_iter().filter(|u| u.height >= from) {
                let out = WalletTransparentOutput::from_parts(
                    OutPoint::new(u.txid, u.index),
                    TxOut::new(
                        Zatoshis::from_u64(u.value_zat).map_err(|_| anyhow!("utxo value out of range"))?,
                        Script(zcash_script::script::Code(u.script)),
                    ),
                    Some(BlockHeight::from_u32(u.height)),
                    Some(account),
                    None,
                    None,
                )
                .ok_or_else(|| anyhow!("node returned a UTXO with an unrecognized script"))?;
                db.put_received_transparent_utxo(&out).map_err(|e| anyhow!("storing utxo: {e}"))?;
            }
            Ok(())
        })
        .await??;
    }

    // Scan loop with up to `tune::prefetch()` batches fetched ahead.
    let depth = crate::tune::prefetch();
    let mut ahead: std::collections::VecDeque<Prefetch> = std::collections::VecDeque::new();
    let mut ready: Option<Decrypting> = None;
    let abort_all = |q: &mut std::collections::VecDeque<Prefetch>| {
        for (_, h) in q.drain(..) {
            h.abort();
        }
    };
    loop {
        let p = path.to_path_buf();
        let next: Option<ScanRange> = tokio::task::spawn_blocking(move || -> Result<Option<ScanRange>> {
            let db = wallet::open(&p, network)?;
            Ok(db.suggest_scan_ranges().map_err(|e| anyhow!("suggest_scan_ranges: {e}"))?.into_iter().next())
        })
        .await??;
        let Some(range) = next else { break };
        let start = u32::from(range.block_range().start);
        let range_end = u32::from(range.block_range().end);
        let end = range_end.min(start + batch);

        let t_fetch = std::time::Instant::now();
        // This batch, and its decryption if it was started while the previous
        // batch was being written.
        let (cache, chain_state, n, decryption) = match ready.take() {
            Some(d) if d.range == (start..end) => (d.cache, d.chain_state, d.n, Some(d.decryption)),
            stale => {
                if stale.is_some() {
                    abort_all(&mut ahead);
                }
                let (blocks, chain_state) = match ahead.pop_front() {
                    Some((r, handle)) if r == (start..end) => handle.await??,
                    Some((_, handle)) => {
                        // The wallet picked a different range: drop the stale queue.
                        handle.abort();
                        abort_all(&mut ahead);
                        fetch(client, start, end).await?
                    }
                    None => fetch(client, start, end).await?,
                };
                let n = blocks.len();
                (MemoryBlockCache::from_blocks(blocks), chain_state, n, None)
            }
        };
        // Time spent waiting for blocks (zero when the prefetch was ready).
        stats.fetch_ms += t_fetch.elapsed().as_millis();
        // Keep the queue topped up with the batches after this one while we scan.
        let mut from = ahead.back().map_or(end, |(r, _)| r.end);
        while ahead.len() < depth && from < range_end {
            let (c, a, b) = (client.clone(), from, (from + batch).min(range_end));
            ahead.push_back((a..b, tokio::spawn(async move { fetch(&c, a, b).await })));
            from = b;
        }
        // If the next batch has already arrived, decrypt it while this one is
        // written. Never wait for it: that would delay this write.
        let next = match ahead.front() {
            Some((r, h)) if h.is_finished() && r.start == end => {
                let (r, h) = ahead.pop_front().expect("front exists");
                Some((r, h.await??))
            }
            _ => None,
        };

        let t = std::time::Instant::now();
        let p = path.to_path_buf();
        let (rewound, next) = tokio::task::spawn_blocking(move || -> Result<(bool, Option<Decrypting>)> {
            let mut db = wallet::open_for_scan(&p, network)?;
            let from_h = BlockHeight::from_u32(start);
            let decryption = match decryption {
                Some(d) => d,
                None => decrypt_cached_blocks(&network, &cache, &db, from_h, n)
                    .map_err(|e| anyhow!("decrypting {start}..{end}: {e}"))?,
            };
            // Queue the next batch's decryption behind this one's on rayon.
            let next = match next {
                Some((range, (blocks, chain_state))) => {
                    let n = blocks.len();
                    let cache = MemoryBlockCache::from_blocks(blocks);
                    let decryption =
                        decrypt_cached_blocks(&network, &cache, &db, BlockHeight::from_u32(range.start), n)
                            .map_err(|e| anyhow!("decrypting {range:?}: {e}"))?;
                    Some(Decrypting { range, cache, chain_state, n, decryption })
                }
                None => None,
            };
            match scan_decrypted_blocks(&network, &cache, &mut db, from_h, &chain_state, n, decryption) {
                Ok(_) => Ok((false, next)),
                Err(ChainError::Scan(e)) if e.is_continuity_error() => {
                    let to = e.at_height().saturating_sub(10);
                    tracing::warn!("chain reorg at {}; rewinding to {to}", e.at_height());
                    db.truncate_to_height(to).map_err(|e| anyhow!("truncate_to_height: {e}"))?;
                    Ok((true, None))
                }
                Err(e) => Err(anyhow!("scanning {start}..{end}: {e}")),
            }
        })
        .await??;
        stats.scan_ms += t.elapsed().as_millis();
        if rewound {
            abort_all(&mut ahead);
            continue;
        }
        ready = next;
        stats.blocks_scanned += n as u64;
    }
    abort_all(&mut ahead);
    Ok(stats)
}

/// Blocks `[start, end)` and the chain state just before them.
async fn fetch(client: &NodeClient, start: u32, end: u32) -> Result<(Vec<CompactBlock>, ChainState)> {
    let (blocks, state) =
        tokio::try_join!(client.compact_blocks(start, end), client.tree_state(start.saturating_sub(1)))?;
    let chain_state = state.to_chain_state().context("node returned an invalid tree state")?;
    Ok((blocks, chain_state))
}
