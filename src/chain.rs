//! One facade over the chain backends: the node (default) or lightwalletd.

use anyhow::{Result, anyhow};
use zcash_client_backend::data_api::AccountBirthday;
use zcash_protocol::TxId;
use zcash_protocol::consensus::BlockHeight;

use crate::config::{BackendConfig, Config};
use crate::node_rpc::NodeClient;
use crate::send::BroadcastOutcome;
use crate::{node, send};

pub enum Backend {
    Node(NodeClient),
    /// lightwalletd URL and the SOCKS5 proxy to reach it through.
    Lightwalletd(String, Option<String>),
}

impl Backend {
    /// Build a client. The node cookie is read on every call so a node
    /// restart (which rotates the cookie) is picked up.
    pub fn from_config(config: &Config) -> Result<Self> {
        Ok(match &config.backend {
            BackendConfig::Node { url, cookie, user_password } => {
                let auth = match (cookie, user_password) {
                    (Some(path), _) => Some(NodeClient::read_cookie(path)?),
                    (None, up) => up.clone(),
                };
                let client = NodeClient::with_proxy(url, auth, config.chain.network(), config.proxy.as_deref())?;
                let client = match &config.node_indexer {
                    Some(i) => client.with_indexer(i)?,
                    None => client,
                };
                Backend::Node(match &config.compact_blocks {
                    Some(c) => client.with_compact_source(c, config.proxy.as_deref())?,
                    None => client,
                })
            }
            BackendConfig::Lightwalletd(url) => Backend::Lightwalletd(url.clone(), config.proxy.clone()),
        })
    }

    /// Startup check of `node_indexer`: refuse to start when the listener
    /// cannot serve `GetBlockRange` (see [`NodeClient::probe_indexer`]).
    pub async fn check_node_indexer(config: &Config) -> Result<()> {
        if let (Some(url), Backend::Node(client)) = (&config.node_indexer, Self::from_config(config)?) {
            client.probe_indexer(url).await?;
        }
        Ok(())
    }

    pub async fn tip(&self) -> Result<BlockHeight> {
        match self {
            Backend::Node(c) => Ok(BlockHeight::from_u32(c.tip().await?)),
            Backend::Lightwalletd(url, p) => node::tip_height(&mut node::connect(url, p.as_deref()).await?).await,
        }
    }

    /// Birthday for an account whose first transaction can be at `height`.
    pub async fn birthday(&self, height: BlockHeight) -> Result<AccountBirthday> {
        match self {
            Backend::Node(c) => {
                let prior = u32::from(height).saturating_sub(1);
                AccountBirthday::from_treestate(c.tree_state(prior).await?, None)
                    .map_err(|e| anyhow!("invalid tree state from node: {e:?}"))
            }
            Backend::Lightwalletd(url, p) => node::birthday(&mut node::connect(url, p.as_deref()).await?, height).await,
        }
    }

    pub async fn broadcast(&self, raw: &[u8]) -> BroadcastOutcome {
        match self {
            Backend::Node(c) => match c.send_raw(raw).await {
                Ok(None) => BroadcastOutcome::Accepted,
                Ok(Some(reason)) => BroadcastOutcome::Rejected(reason),
                Err(e) => BroadcastOutcome::Unreachable(format!("{e:#}")),
            },
            Backend::Lightwalletd(url, p) => send::broadcast(url, p.as_deref(), raw).await,
        }
    }

    /// The full transaction and its mined height, if the backend knows it.
    pub async fn fetch_tx(&self, txid: TxId) -> Result<Option<(Vec<u8>, Option<BlockHeight>)>> {
        match self {
            Backend::Node(c) => {
                Ok(c.fetch_tx(&txid.to_string()).await?.map(|(raw, h)| (raw, h.map(BlockHeight::from_u32))))
            }
            Backend::Lightwalletd(url, p) => node::fetch_tx(&mut node::connect(url, p.as_deref()).await?, txid).await,
        }
    }
}
