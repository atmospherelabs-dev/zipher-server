//! Transaction enhancement: compact blocks carry no memos and no full
//! transaction bytes, so for each wallet transaction the SDK lists, fetch the
//! full transaction from the backend and store what it decrypts (memos, raw
//! bytes, transparent details), or record its mined status.

use anyhow::Result;
use zcash_client_backend::data_api::enhance_pir::{EnhancePirRead, TransactionEnhancementWork};
use zcash_client_backend::data_api::status::{TransactionStatusRead, TransactionStatusWork};
use zcash_client_backend::data_api::{
    TransactionStatus, WalletRead, WalletWrite, wallet::decrypt_and_store_transaction,
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::TxId;
use zcash_protocol::consensus::{BlockHeight, BranchId};

use crate::config::Config;
use crate::wallet;

use futures_util::StreamExt;

/// Transactions fetched in parallel.
const FETCH_CONCURRENCY: usize = 16;

/// Transactions handled per pass, so one pass never blocks sync for long.
const PASS_LIMIT: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Status,
    Enhance,
}

/// A fetched transaction: raw bytes and the height it was mined at, if any.
type Fetched = Option<(Vec<u8>, Option<BlockHeight>)>;

/// Run one enhancement pass. Returns how many new full transactions were
/// fetched (0 means nothing further to follow up).
pub async fn pass(config: &Config) -> Result<usize> {
    let (path, network) = (config.wallet_db_path(), config.chain.network());
    let work: Vec<(TxId, Kind)> = tokio::task::spawn_blocking({
        let path = path.clone();
        move || -> Result<Vec<(TxId, Kind)>> {
            let db = wallet::open(&path, network)?;
            let mut out = Vec::new();
            for w in db.transaction_enhancement_work()? {
                if let TransactionEnhancementWork::Public(r) = w {
                    out.push((r.txid(), Kind::Enhance));
                }
            }
            for w in db.transaction_status_work()? {
                if let TransactionStatusWork::Public(r) = w {
                    out.push((r.txid(), Kind::Status));
                }
            }
            out.truncate(PASS_LIMIT);
            Ok(out)
        }
    })
    .await??;
    if work.is_empty() {
        return Ok(0);
    }

    // Fetch concurrently, applying results in the original order. A transport
    // error stops the pass; what was fetched before it is still applied.
    let backend = std::sync::Arc::new(crate::chain::Backend::from_config(config)?);
    let results: Vec<(TxId, Kind, Result<Fetched>)> = futures_util::stream::iter(work)
        .map(|(txid, kind)| {
            let b = std::sync::Arc::clone(&backend);
            async move { (txid, kind, b.fetch_tx(txid).await) }
        })
        .buffered(FETCH_CONCURRENCY)
        .collect()
        .await;
    let mut fetched: Vec<(TxId, Kind, Fetched)> = Vec::with_capacity(results.len());
    for (txid, kind, r) in results {
        match r {
            Ok(found) => fetched.push((txid, kind, found)),
            Err(e) => {
                tracing::debug!("fetching {txid} for enhancement failed: {e:#}");
                break;
            }
        }
    }

    // Only full transactions count: status checks recur for every pending
    // send, while a new transaction can lead to further work.
    let handled = fetched.iter().filter(|(_, k, f)| matches!(k, Kind::Enhance) && f.is_some()).count();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = wallet::open(&path, network)?;
        let tip = db.chain_height()?.unwrap_or(BlockHeight::from_u32(0));
        for (txid, kind, found) in fetched {
            match (kind, found) {
                (Kind::Enhance, Some((raw, mined))) => {
                    let branch = BranchId::for_height(&network, mined.unwrap_or(tip + 1));
                    match Transaction::read(&raw[..], branch) {
                        Ok(tx) if tx.txid() == txid => decrypt_and_store_transaction(&network, &mut db, &tx, mined)
                            .map_err(|e| anyhow::anyhow!("storing enhanced {txid}: {e}"))?,
                        // A backend returning a different transaction is ignored.
                        Ok(_) => tracing::warn!("backend returned a different transaction for {txid}"),
                        Err(e) => tracing::warn!("could not parse transaction {txid}: {e}"),
                    }
                }
                (Kind::Enhance, None) => db
                    .notify_transaction_enhancement_not_found(txid)
                    .map_err(|e| anyhow::anyhow!("recording {txid} not found: {e}"))?,
                (Kind::Status, found) => {
                    let status = match found {
                        None => TransactionStatus::TxidNotRecognized,
                        Some((_, Some(h))) => TransactionStatus::Mined(h),
                        Some((_, None)) => TransactionStatus::NotInMainChain,
                    };
                    db.set_transaction_status(txid, status)
                        .map_err(|e| anyhow::anyhow!("recording status of {txid}: {e}"))?;
                }
            }
        }
        Ok(())
    })
    .await??;
    Ok(handled)
}
