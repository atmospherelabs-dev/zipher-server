//! Chain backend: a lightwalletd-compatible gRPC endpoint.
//!
//! Point it at Zaino or lightwalletd in front of your own Zakura or Zebra node.
//! A direct Zakura/Zebra JSON-RPC backend is planned.

use std::time::Duration;

use anyhow::{Context, Result};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use zcash_client_backend::data_api::AccountBirthday;
use zcash_client_backend::proto::service::compact_tx_streamer_client::CompactTxStreamerClient;
use zcash_client_backend::proto::service::{BlockId, ChainSpec};
use zcash_protocol::consensus::BlockHeight;

pub type Client = CompactTxStreamerClient<Channel>;

fn endpoint(url: &str, ca: Option<&[u8]>) -> Result<(Endpoint, bool)> {
    let mut endpoint = Endpoint::from_shared(url.to_string())
        .with_context(|| format!("invalid lightwalletd URL {url}"))?
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(120))
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(20));
    if url.starts_with("https://") {
        let mut tls = ClientTlsConfig::new().with_webpki_roots();
        // Extra CAs (`node_rpc_ca_file`), trusted besides the default roots.
        if let Some(pem) = ca {
            tls = tls.ca_certificate(tonic::transport::Certificate::from_pem(pem));
        }
        endpoint = endpoint.tls_config(tls)?;
    }
    let local = endpoint.uri().host().is_some_and(crate::proxy::is_loopback);
    Ok((endpoint, local))
}

/// Connect, through the SOCKS5 `proxy` unless the server is on this machine.
pub async fn connect(url: &str, proxy: Option<&str>) -> Result<Client> {
    let (endpoint, local) = endpoint(url, None)?;
    let channel = match proxy {
        Some(p) if !local => endpoint.connect_with_connector(crate::proxy::grpc_connector(p.to_string())).await,
        _ => endpoint.connect().await,
    }
    .with_context(|| format!("connecting to {url}"))?;
    Ok(CompactTxStreamerClient::new(channel))
}

/// As [`connect`], but the connection is made on first use (and remade after
/// a failure), so a client can be built where no runtime is running yet.
/// `ca`: PEM CA certificates trusted besides the default roots.
pub fn connect_lazy(url: &str, proxy: Option<&str>, ca: Option<&[u8]>) -> Result<Client> {
    let (endpoint, local) = endpoint(url, ca)?;
    let channel = match proxy {
        Some(p) if !local => endpoint.connect_with_connector_lazy(crate::proxy::grpc_connector(p.to_string())),
        _ => endpoint.connect_lazy(),
    };
    Ok(CompactTxStreamerClient::new(channel))
}

pub async fn tip_height(client: &mut Client) -> Result<BlockHeight> {
    let block = client.get_latest_block(ChainSpec {}).await.context("GetLatestBlock")?.into_inner();
    Ok(BlockHeight::from_u32(u32::try_from(block.height).context("tip height out of range")?))
}

/// Birthday for an account whose first possible transaction is at `height`:
/// the commitment tree state at the end of the previous block.
pub async fn birthday(client: &mut Client, height: BlockHeight) -> Result<AccountBirthday> {
    let prior = u64::from(u32::from(height).saturating_sub(1));
    let tree_state = client
        .get_tree_state(BlockId { height: prior, hash: vec![] })
        .await
        .with_context(|| format!("GetTreeState({prior})"))?
        .into_inner();
    AccountBirthday::from_treestate(tree_state, None).map_err(|e| anyhow::anyhow!("invalid tree state: {e:?}"))
}

/// lightwalletd reports mempool transactions with height 0 (and some servers
/// with u64::MAX).
pub fn mined_height(raw_height: u64) -> Option<BlockHeight> {
    if raw_height == 0 || raw_height > u64::from(u32::MAX) {
        None
    } else {
        Some(BlockHeight::from_u32(raw_height as u32))
    }
}

pub fn is_not_found(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::NotFound || status.message().to_ascii_lowercase().contains("not found")
}

/// The full transaction and its mined height, from lightwalletd.
pub async fn fetch_tx(
    client: &mut Client,
    txid: zcash_protocol::TxId,
) -> Result<Option<(Vec<u8>, Option<BlockHeight>)>> {
    let filter = zcash_client_backend::proto::service::TxFilter { hash: txid.as_ref().to_vec(), ..Default::default() };
    match client.get_transaction(filter).await {
        Ok(r) => {
            let raw = r.into_inner();
            Ok(if raw.data.is_empty() { None } else { Some((raw.data, mined_height(raw.height))) })
        }
        Err(s) if is_not_found(&s) => Ok(None),
        Err(e) => Err(anyhow::anyhow!("GetTransaction({txid}): {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mempool_heights_are_unmined() {
        assert_eq!(mined_height(0), None);
        assert_eq!(mined_height(u64::MAX), None);
        assert_eq!(mined_height(42), Some(BlockHeight::from_u32(42)));
    }

    #[test]
    fn not_found_detection() {
        assert!(is_not_found(&tonic::Status::not_found("x")));
        assert!(is_not_found(&tonic::Status::unknown("Transaction not found")));
        assert!(!is_not_found(&tonic::Status::unavailable("down")));
    }
}
