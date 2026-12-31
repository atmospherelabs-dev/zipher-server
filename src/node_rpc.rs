//! Direct full-node backend: Zakura or Zebra JSON-RPC.
//!
//! Everything the wallet needs comes from the node itself, with no
//! lightwalletd or Zaino in between:
//! - blocks: `getblock <height> 0` (raw), converted to compact blocks here;
//!   commitment tree sizes come from one verbose `getblock` at the start of a
//!   range and are then advanced by counting each block's note commitments,
//!   so a block costs one node call instead of two;
//! - `z_gettreestate`, `z_getsubtreesbyindex`, `getblockchaininfo`,
//!   `getrawtransaction`, `sendrawtransaction`, `getaddressutxos`.
//!
//! Requests are sent as JSON-RPC batches when the node accepts them (one HTTP
//! round trip for many blocks), with a fallback to single calls.
//!
//! Parts of the block conversion are adapted from github.com/zecrocks/zecd
//! (MIT OR Apache-2.0).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::net::Network;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Value, json};
use zcash_client_backend::proto::compact_formats as pb;
use zcash_client_backend::proto::service::TreeState;
use zcash_primitives::block::Block;
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::BlockHeight;

#[derive(Clone)]
pub struct NodeClient {
    http: reqwest::Client,
    url: String,
    auth: Option<String>,
    network: Network,
    /// Cleared the first time the node rejects a batch request.
    batching: Arc<AtomicBool>,
    /// Where compact blocks come from instead of `getblock` (`compact_blocks`).
    compact: Option<crate::node::Client>,
    /// The node's indexer gRPC listener, for raw blocks (`node_indexer`).
    indexer: Option<Box<tonic::transport::Channel>>,
}

/// Zakura indexer `GetBlockRange` request (`zebra.indexer.rpc`).
#[derive(Clone, PartialEq, prost::Message)]
struct IndexerBlockRange {
    #[prost(uint32, tag = "1")]
    start_height: u32,
    /// Inclusive.
    #[prost(uint32, tag = "2")]
    end_height: u32,
}

/// One raw block from `GetBlockRange`: its consensus encoding.
#[derive(Clone, PartialEq, prost::Message)]
struct IndexerBlock {
    #[prost(uint32, tag = "1")]
    height: u32,
    #[prost(bytes = "vec", tag = "2")]
    data: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct RpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct RpcReply {
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    error: Option<RpcError>,
    #[serde(default)]
    id: Option<Value>,
}

/// A transparent output reported by `getaddressutxos`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Utxo {
    pub address: String,
    /// Internal byte order.
    pub txid: [u8; 32],
    pub index: u32,
    pub script: Vec<u8>,
    pub value_zat: u64,
    pub height: u32,
}

type BoxedCalls<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<Result<Value>>>> + Send + 'a>>;

/// Zakura's "batch response too large" (-32011).
fn is_too_large(v: &Value) -> bool {
    v["error"]["code"] == json!(-32011) || v["error"]["message"].as_str().is_some_and(|m| m.contains("too large"))
}

pub(crate) fn host_is_local(url: &reqwest::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d == "localhost",
        Some(url::Host::Ipv4(v4)) => v4.is_loopback() || v4.is_private(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        None => false,
    }
}

/// An error the node answered with (as opposed to not answering).
#[derive(Debug)]
pub struct NodeError {
    pub method: String,
    pub code: i64,
    pub message: String,
}

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: node error {}: {}", self.method, self.code, self.message)
    }
}

impl std::error::Error for NodeError {}

/// Whether `getrawtransaction` said the transaction is unknown: code -5
/// (`RPC_INVALID_ADDRESS_OR_KEY`) with the node's not-found message (Zakura:
/// "Transaction not found in mempool or best chain"; Zebra: "No such mempool
/// or main chain transaction"; zcashd: "No such mempool or blockchain
/// transaction..."). Any other error is not an answer: it can gate releasing
/// funds, so it must never read as "absent".
pub(crate) fn is_tx_not_found(e: &anyhow::Error) -> bool {
    e.downcast_ref::<NodeError>().is_some_and(|n| {
        n.code == -5
            && (n.message == "Transaction not found in mempool or best chain"
                || n.message.starts_with("No such mempool or main chain transaction")
                || n.message.starts_with("No such mempool or blockchain transaction"))
    })
}

/// Where the node has a transaction (`NodeClient::tx_presence`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxPresence {
    Absent,
    Mempool,
    BestChain,
    /// In a block the node knows that is not on its best chain (Zakura's
    /// `getrawtransaction` also searches side chains): absent from the best chain.
    SideChain,
}

/// Longest wait for the next block of a `GetBlockRange` stream. A stream that
/// stays open but stops sending would otherwise hold the sync pass for ever
/// (the connection's keep-alive still answers).
const STREAM_IDLE: std::time::Duration = std::time::Duration::from_secs(120);

async fn stream_next<T>(next: impl std::future::Future<Output = T>, a: u32, b: u32) -> Result<T> {
    tokio::time::timeout(STREAM_IDLE, next)
        .await
        .map_err(|_| anyhow!("GetBlockRange {a}..{b}: no block for {} s", STREAM_IDLE.as_secs()))
}

impl NodeClient {
    /// `auth` is `user:password`, or `None`. Credentials are only sent over
    /// HTTPS or to a loopback/private host.
    #[cfg(test)]
    pub fn new(url: &str, auth: Option<String>, network: Network) -> Result<Self> {
        Self::with_tls(url, auth, network, None, None)
    }

    /// As [`NodeClient::new`], reaching a non-local node through a SOCKS5 proxy.
    #[cfg(test)]
    pub fn with_proxy(url: &str, auth: Option<String>, network: Network, proxy: Option<&str>) -> Result<Self> {
        Self::with_tls(url, auth, network, proxy, None)
    }

    /// As [`NodeClient::with_proxy`], also trusting the CA certificates of
    /// `ca` (`node_rpc_ca_file`) besides the default roots.
    pub fn with_tls(
        url: &str,
        auth: Option<String>,
        network: Network,
        proxy: Option<&str>,
        ca: Option<&crate::config::NodeCa>,
    ) -> Result<Self> {
        let parsed = reqwest::Url::parse(url).with_context(|| format!("invalid node RPC URL {url}"))?;
        if auth.is_some() && parsed.scheme() != "https" && !host_is_local(&parsed) {
            bail!("refusing to send node RPC credentials over plain HTTP to {url}; use https or a local address");
        }
        let mut builder = crate::proxy::http_builder(proxy)?;
        if let Some(ca) = ca {
            for cert in crate::config::NodeCa::certificates(&ca.pem)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        let http = builder
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .pool_max_idle_per_host(16)
            .build()?;
        Ok(Self {
            http,
            url: url.to_string(),
            auth: auth.map(|a| format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(a))),
            network,
            batching: Arc::new(AtomicBool::new(true)),
            compact: None,
            indexer: None,
        })
    }

    /// Read raw blocks from the node's indexer gRPC listener (`node_indexer`,
    /// loopback only) instead of hex `getblock` batches.
    pub fn with_indexer(self, url: &str) -> Result<Self> {
        self.with_indexer_ca(url, None)
    }

    /// As [`Self::with_indexer`]; over https (should the listener be served
    /// with TLS) the CA certificates of `ca` (`node_rpc_ca_file`) are trusted
    /// besides the default roots, as for the node's JSON-RPC.
    pub fn with_indexer_ca(mut self, url: &str, ca: Option<&crate::config::NodeCa>) -> Result<Self> {
        let mut endpoint = tonic::transport::Endpoint::from_shared(url.to_string())
            .with_context(|| format!("invalid node_indexer URL {url}"))?
            .connect_timeout(Duration::from_secs(10))
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(20));
        if url.starts_with("https://") {
            let mut tls = tonic::transport::ClientTlsConfig::new().with_webpki_roots();
            if let Some(ca) = ca {
                tls = tls.ca_certificate(tonic::transport::Certificate::from_pem(ca.pem.as_slice()));
            }
            endpoint = endpoint.tls_config(tls)?;
        }
        self.indexer = Some(Box::new(endpoint.connect_lazy()));
        Ok(self)
    }

    /// Raw blocks `[a, b)` from the indexer listener, in height order. Stops
    /// early, without error, where the node's finalized chain ends.
    async fn indexer_raw_blocks(channel: tonic::transport::Channel, a: u32, b: u32) -> Result<Vec<Vec<u8>>> {
        let failed = |status: tonic::Status| anyhow!("indexer GetBlockRange {a}..{b}: {}", describe_status(&status));
        let mut stream = indexer_stream(channel, a, b).await.map_err(failed)?;
        let mut raws = Vec::with_capacity((b - a) as usize);
        while let Some(block) = stream_next(stream.message(), a, b).await?.map_err(failed)? {
            let want = a + raws.len() as u32;
            if block.height != want || want >= b {
                bail!("node indexer sent block {} where {want} was due", block.height);
            }
            raws.push(block.data);
        }
        Ok(raws)
    }

    /// Check once, at startup, that the indexer listener at `url` serves
    /// `GetBlockRange`: ask for one block a little below the node's tip. Fails
    /// only when the listener is missing or lacks the method (Zebra's indexer
    /// listener has no `GetBlockRange`); anything else is logged and left to
    /// the scan, so a slow or restarting node does not block startup.
    pub async fn probe_indexer(&self, url: &str) -> Result<()> {
        let Some(outcome) = self.try_indexer(INDEXER_PROBE_TIMEOUT).await else { return Ok(()) };
        match outcome {
            Ok(()) => Ok(()),
            Err(IndexerProbeError::Status(status)) => match classify_indexer_status(&status) {
                IndexerFailure::NoMethod => bail!(
                    "node_indexer: the node at {url} does not offer the GetBlockRange stream ({}). The indexer \
                     stream is Zakura only; Zebra's indexer listener does not have this method. Remove \
                     `node_indexer` from the config to read blocks over the node's JSON-RPC.",
                    describe_status(&status)
                ),
                IndexerFailure::NotListening => bail!(
                    "node_indexer: nothing is listening at {url} ({}). Check the address and that the node's \
                     indexer listener is enabled (Zakura `indexer_listen_addr`), or remove `node_indexer` to read \
                     blocks over the node's JSON-RPC.",
                    describe_status(&status)
                ),
                IndexerFailure::Transient => {
                    tracing::warn!(
                        "node_indexer {url}: startup check failed: {}; continuing",
                        describe_status(&status)
                    );
                    Ok(())
                }
            },
            Err(IndexerProbeError::Other(e)) => {
                tracing::warn!("node_indexer {url}: startup check failed: {e:#}; continuing");
                Ok(())
            }
        }
    }

    /// Whether the indexer listener (`with_indexer`) answers a one-block
    /// `GetBlockRange` within `limit`. For the startup hint: never an error.
    pub async fn indexer_serves_block_range(&self, limit: Duration) -> bool {
        matches!(self.try_indexer(limit).await, Some(Ok(())))
    }

    /// Ask the indexer listener for the block [`INDEXER_PROBE_DEPTH`] below
    /// the node's tip, within `limit` in all; `None` without a listener.
    async fn try_indexer(&self, limit: Duration) -> Option<std::result::Result<(), IndexerProbeError>> {
        let channel = self.indexer.as_deref().cloned()?;
        let probe = async {
            let tip = self.tip().await?;
            let a = tip.saturating_sub(INDEXER_PROBE_DEPTH);
            let mut stream = indexer_stream(channel, a, a + 1).await.map_err(IndexerProbeError::Status)?;
            stream.message().await.map_err(IndexerProbeError::Status)?;
            Ok::<_, IndexerProbeError>(())
        };
        Some(match tokio::time::timeout(limit, probe).await {
            Ok(r) => r,
            Err(_) => Err(IndexerProbeError::Other(anyhow!("no answer within {limit:?}"))),
        })
    }

    /// Compact blocks `[start, end)` from the node's indexer listener: raw
    /// blocks parsed like `getblock` ones, any part past the node's finalized
    /// chain from `getblock`, and the whole range checked against the node
    /// (see [`check_range`]).
    async fn indexer_compact_blocks(
        &self,
        channel: &tonic::transport::Channel,
        start: u32,
        end: u32,
    ) -> Result<Vec<pb::CompactBlock>> {
        use futures_util::StreamExt;
        let node = self.clone();
        let anchors = tokio::spawn(async move {
            let before =
                async { if start == 0 { Ok((vec![0; 32], (0, 0, 0))) } else { node.block_anchor(start - 1).await } };
            tokio::try_join!(before, node.block_anchor(end - 1))
        });
        let span = crate::tune::indexer_range() as u32;
        let chunks: Vec<(u32, u32)> = (start..end).step_by(span as usize).map(|a| (a, (a + span).min(end))).collect();
        let network = self.network;
        let mut parts = futures_util::stream::iter(chunks)
            .map(|(a, b)| {
                let channel = channel.clone();
                let client = self.clone();
                tokio::spawn(async move {
                    let t = std::time::Instant::now();
                    let raws = Self::indexer_raw_blocks(channel, a, b).await?;
                    let got = a + raws.len() as u32;
                    // Past the node's finalized chain: the usual `getblock` path.
                    let rest = if got < b { client.raw_blocks(got, b).await? } else { vec![] };
                    STAGE.download_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
                    tokio::task::spawn_blocking(move || {
                        let t = std::time::Instant::now();
                        let mut blocks = raws
                            .iter()
                            .enumerate()
                            .map(|(i, raw)| compact_from_raw(raw, &network, a + i as u32, (0, 0, 0)).map(|(b, _)| b))
                            .collect::<Result<Vec<_>>>()?;
                        blocks.extend(parse_chunk(rest, network, got)?);
                        STAGE.parse_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
                        anyhow::Ok(blocks)
                    })
                    .await?
                })
            })
            .buffered(crate::tune::node_inflight());
        let mut blocks = Vec::with_capacity((end - start) as usize);
        while let Some(part) = parts.next().await {
            blocks.extend(part??);
        }
        let (before, last) = anchors.await??;
        thread_sizes(&mut blocks, before.1);
        check_range(&blocks, start, end, &before, &last)?;
        Ok(blocks)
    }

    /// Read compact blocks from a lightwalletd-compatible server (see
    /// `compact_blocks` in the config) and check each range against the node.
    pub fn with_compact_source(
        mut self,
        url: &str,
        proxy: Option<&str>,
        ca: Option<&crate::config::NodeCa>,
    ) -> Result<Self> {
        self.compact = Some(crate::node::connect_lazy(url, proxy, ca.map(|c| c.pem.as_slice()))?);
        Ok(self)
    }

    /// Read a Zebra/Zakura `.cookie` file (`__cookie__:<secret>`).
    pub fn read_cookie(path: &std::path::Path) -> Result<String> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading node cookie {}", path.display()))?;
        let text = text.trim();
        if !text.contains(':') {
            bail!("node cookie {} is not in user:password form", path.display());
        }
        Ok(text.to_string())
    }

    async fn post(&self, body: Value) -> Result<Value> {
        self.post_within(body, None).await
    }

    /// `post`, waiting up to `limit` for the answer instead of the client's
    /// own timeout.
    async fn post_within(&self, body: Value, limit: Option<Duration>) -> Result<Value> {
        let mut req = self.http.post(&self.url).json(&body);
        if let Some(limit) = limit {
            req = req.timeout(limit);
        }
        if let Some(a) = &self.auth {
            req = req.header("authorization", a);
        }
        let resp = req.send().await.with_context(|| format!("node RPC {}", self.url))?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED {
            bail!("node RPC rejected the credentials (HTTP 401)");
        }
        let text = resp.text().await?;
        serde_json::from_str(&text).with_context(|| format!("node RPC returned HTTP {status} with a non-JSON body"))
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let reply: RpcReply = serde_json::from_value(
            self.post(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})).await?,
        )?;
        match (reply.result, reply.error) {
            (_, Some(e)) => Err(NodeError { method: method.to_string(), code: e.code, message: e.message }.into()),
            (Some(v), None) => Ok(v),
            (None, None) => bail!("{method}: node returned neither result nor error"),
        }
    }

    /// A caller's own request, answered as the node answers it. Unlike
    /// [`Self::call`], `"result": null` is an answer: it is how a node says it
    /// accepted a `submitblock`. A reply with neither a result nor an error is
    /// still a failure, so it can never read as "accepted".
    pub(crate) async fn forward(&self, method: &str, params: Value, limit: Option<Duration>) -> Result<Value> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut reply = self.post_within(body, limit).await?;
        if let Some(e) = reply.get_mut("error").map(Value::take).filter(|e| !e.is_null()) {
            let e: RpcError = serde_json::from_value(e)?;
            return Err(NodeError { method: method.to_string(), code: e.code, message: e.message }.into());
        }
        match reply.get_mut("result") {
            Some(v) => Ok(v.take()),
            None => bail!("{method}: node returned neither result nor error"),
        }
    }

    /// Many calls in one round trip when the node supports batches. A batch
    /// whose response would exceed the node's size limit (Zakura: 50 MB, which
    /// 50 large testnet blocks reach) is split in half and retried.
    pub(crate) fn call_many<'a>(&'a self, calls: &'a [(&'a str, Value)]) -> BoxedCalls<'a> {
        Box::pin(self.call_many_inner(calls))
    }

    async fn call_many_inner(&self, calls: &[(&str, Value)]) -> Result<Vec<Result<Value>>> {
        if calls.len() > 1 && self.batching.load(Ordering::Relaxed) {
            let body: Vec<Value> = calls
                .iter()
                .enumerate()
                .map(|(i, (m, p))| json!({"jsonrpc": "2.0", "id": i, "method": m, "params": p}))
                .collect();
            match self.post(Value::Array(body)).await {
                Ok(Value::Array(items)) if items.len() == calls.len() => {
                    let mut out: Vec<Option<Result<Value>>> = (0..calls.len()).map(|_| None).collect();
                    for item in items {
                        let r: RpcReply = serde_json::from_value(item)?;
                        let i = r.id.as_ref().and_then(Value::as_u64).map(|i| i as usize);
                        let Some(i) = i.filter(|i| *i < calls.len()) else { bail!("node batch reply with a bad id") };
                        out[i] = Some(match (r.result, r.error) {
                            (_, Some(e)) => {
                                Err(NodeError { method: calls[i].0.to_string(), code: e.code, message: e.message }
                                    .into())
                            }
                            (Some(v), None) => Ok(v),
                            (None, None) => Err(anyhow!("{}: empty reply", calls[i].0)),
                        });
                    }
                    return out
                        .into_iter()
                        .map(|o| o.ok_or_else(|| anyhow!("node batch reply missing an id")))
                        .collect();
                }
                Ok(v) if is_too_large(&v) => {
                    let (a, b) = calls.split_at(calls.len() / 2);
                    let mut out = self.call_many(a).await?;
                    out.extend(self.call_many(b).await?);
                    return Ok(out);
                }
                // A transport failure (timeout, reset) says nothing about
                // batches: these calls go one by one, later ones batch again.
                Err(e) if e.chain().any(|c| c.downcast_ref::<reqwest::Error>().is_some()) => {
                    tracing::debug!("node batch request failed ({e:#}); using single calls this time");
                }
                // A reply that is not a batch reply: the node does not do batches.
                Ok(_) | Err(_) => {
                    tracing::info!("node does not accept JSON-RPC batches; using single calls");
                    self.batching.store(false, Ordering::Relaxed);
                }
            }
        }
        let mut out = Vec::with_capacity(calls.len());
        for (m, p) in calls {
            out.push(self.call(m, p.clone()).await);
        }
        Ok(out)
    }

    pub async fn tip(&self) -> Result<u32> {
        let info = self.call("getblockchaininfo", json!([])).await?;
        let blocks = info["blocks"].as_u64().ok_or_else(|| anyhow!("getblockchaininfo without blocks"))?;
        Ok(u32::try_from(blocks)?)
    }

    /// The hash of the node's block at `height`, in internal byte order (as
    /// the store keeps it).
    pub async fn block_hash(&self, height: u32) -> Result<Vec<u8>> {
        let v = self.call("getblockhash", json!([height])).await?;
        let display = v.as_str().ok_or_else(|| anyhow!("getblockhash returned no hash"))?;
        let mut h = hex::decode(display)?;
        h.reverse();
        Ok(h)
    }

    /// The node's network: `getblockchaininfo` (chain name, activation
    /// heights by branch ID) and the hash of its genesis block.
    pub async fn node_chain(&self) -> Result<crate::net::NodeChain> {
        let info = self.call("getblockchaininfo", json!([])).await?;
        let genesis = self.call("getblockhash", json!([0])).await?;
        let upgrades = parse_upgrades(&info["upgrades"], matches!(self.network, Network::Regtest(_)))?;
        // A reply without these is a broken reply, not another network: it
        // fails this pass only. Read as empty text it looked like a foreign
        // node, which stops sync until restart.
        let chain = info["chain"].as_str().filter(|c| !c.is_empty());
        let genesis = genesis.as_str().filter(|g| g.len() == 64 && g.bytes().all(|b| b.is_ascii_hexdigit()));
        let (Some(chain), Some(genesis)) = (chain, genesis) else {
            bail!("the node's getblockchaininfo/getblockhash reply names no chain or genesis block");
        };
        Ok(crate::net::NodeChain { chain: chain.to_string(), genesis: genesis.to_string(), upgrades })
    }

    pub async fn tree_state(&self, height: u32) -> Result<TreeState> {
        let v = self.call("z_gettreestate", json!([height.to_string()])).await?;
        let got = v["height"].as_u64().ok_or_else(|| anyhow!("z_gettreestate without height"))?;
        if got != u64::from(height) {
            bail!("node returned the tree state for {got}, not {height}");
        }
        let frontier = |pool: &str| v[pool]["commitments"]["finalState"].as_str().unwrap_or_default().to_string();
        Ok(TreeState {
            network: self.network.bitcoind_name().into(),
            height: got,
            hash: v["hash"].as_str().unwrap_or_default().to_string(),
            time: v["time"].as_u64().unwrap_or(0) as u32,
            sapling_tree: frontier("sapling"),
            orchard_tree: frontier("orchard"),
            ironwood_tree: frontier("ironwood"),
        })
    }

    /// Completed note commitment subtrees: (root bytes, completing height).
    pub async fn subtree_roots(&self, pool: ShieldedPool) -> Result<Vec<(Vec<u8>, u32)>> {
        let name = match pool {
            ShieldedPool::Sapling => "sapling",
            ShieldedPool::Orchard => "orchard",
            ShieldedPool::Ironwood => "ironwood",
        };
        let v = match self.call("z_getsubtreesbyindex", json!([name, 0])).await {
            Ok(v) => v,
            // A node without that pool (e.g. Ironwood before activation on Zebra).
            Err(e) if name == "ironwood" => {
                tracing::debug!("no ironwood subtrees from node: {e:#}");
                return Ok(vec![]);
            }
            Err(e) => return Err(e),
        };
        v["subtrees"]
            .as_array()
            .map(|a| a.as_slice())
            .unwrap_or_default()
            .iter()
            .map(|s| {
                let root = hex::decode(s["root"].as_str().unwrap_or_default()).context("subtree root hex")?;
                let end = s["end_height"].as_u64().ok_or_else(|| anyhow!("subtree without end_height"))?;
                Ok((root, u32::try_from(end)?))
            })
            .collect()
    }

    /// Commitment tree sizes at the end of `height`: (sapling, orchard, ironwood).
    pub async fn tree_sizes(&self, height: u32) -> Result<(u32, u32, u32)> {
        let v = self.call("getblock", json!([height.to_string(), 1])).await?;
        Ok(sizes_of(&v))
    }

    /// A block's hash (internal byte order) and the note commitment tree
    /// sizes at its end, from one verbose `getblock`.
    async fn block_anchor(&self, height: u32) -> Result<Anchor> {
        let v = self.call("getblock", json!([height.to_string(), 1])).await?;
        let mut hash = hex::decode(v["hash"].as_str().ok_or_else(|| anyhow!("getblock {height} without hash"))?)?;
        hash.reverse();
        Ok((hash, sizes_of(&v)))
    }

    /// Compact blocks `[start, end)` from the compact block source, in
    /// `GetBlockRange` streams fetched concurrently, then checked against the
    /// node: see [`check_range`].
    async fn compact_blocks_from(
        &self,
        source: &crate::node::Client,
        start: u32,
        end: u32,
    ) -> Result<Vec<pb::CompactBlock>> {
        use futures_util::StreamExt;
        use zcash_client_backend::proto::service::{BlockId, BlockRange};
        let t = std::time::Instant::now();
        let node = self.clone();
        let anchors = tokio::spawn(async move {
            let before =
                async { if start == 0 { Ok((vec![0; 32], (0, 0, 0))) } else { node.block_anchor(start - 1).await } };
            tokio::try_join!(before, node.block_anchor(end - 1))
        });
        let span = crate::tune::compact_range() as u32;
        let chunks: Vec<(u32, u32)> = (start..end).step_by(span as usize).map(|a| (a, (a + span).min(end))).collect();
        let mut parts = futures_util::stream::iter(chunks)
            .map(|(a, b)| {
                let mut source = source.clone();
                tokio::spawn(async move {
                    let id = |h: u32| Some(BlockId { height: u64::from(h), hash: vec![] });
                    // Transparent too: which transactions have transparent
                    // inputs tells the scanner where change keys are needed.
                    use zcash_client_backend::proto::service::PoolType;
                    let pool_types = [PoolType::Transparent, PoolType::Sapling, PoolType::Orchard, PoolType::Ironwood]
                        .map(|p| p as i32)
                        .to_vec();
                    let range = BlockRange { start: id(a), end: id(b - 1), pool_types };
                    let mut stream = source
                        .get_block_range(range)
                        .await
                        .with_context(|| format!("GetBlockRange {a}..{b} from the compact block source"))?
                        .into_inner();
                    let mut blocks = Vec::with_capacity((b - a) as usize);
                    while let Some(block) =
                        stream_next(stream.message(), a, b).await?.with_context(|| format!("GetBlockRange {a}..{b}"))?
                    {
                        blocks.push(block);
                    }
                    anyhow::Ok(blocks)
                })
            })
            .buffered(crate::tune::compact_inflight());
        let mut blocks = Vec::with_capacity((end - start) as usize);
        while let Some(part) = parts.next().await {
            blocks.extend(part??);
        }
        let (before, last) = anchors.await??;
        STAGE.download_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
        check_range(&blocks, start, end, &before, &last)?;
        Ok(blocks)
    }

    /// Compact blocks for `[start, end)`, in height order.
    ///
    /// Raw blocks are requested in JSON-RPC batches of [`crate::tune::node_batch`]
    /// heights with [`crate::tune::node_inflight`] batches outstanding, delivered in order; parsing runs on
    /// worker threads. Tree sizes come from one verbose `getblock` at
    /// `start - 1` and are advanced by counting each block's commitments.
    pub async fn compact_blocks(&self, start: u32, end: u32) -> Result<Vec<pb::CompactBlock>> {
        if start >= end {
            return Ok(vec![]);
        }
        if let Some(source) = &self.compact {
            return self.compact_blocks_from(source, start, end).await;
        }
        self.node_compact_blocks(start, end).await
    }

    /// Whether every compact block this client returns lists each
    /// transaction's transparent inputs. Blocks built from the node always do;
    /// for a compact block source it depends on the server, so the scanner
    /// checks the blocks themselves.
    pub fn always_lists_transparent_inputs(&self) -> bool {
        self.compact.is_none()
    }

    /// Whether compact blocks come from a compact block source.
    pub fn has_compact_source(&self) -> bool {
        self.compact.is_some()
    }

    /// Compact blocks for `[start, end)` built from the node's own raw blocks,
    /// whatever the compact block source.
    pub async fn node_compact_blocks(&self, start: u32, end: u32) -> Result<Vec<pb::CompactBlock>> {
        use futures_util::StreamExt;
        if start >= end {
            return Ok(vec![]);
        }
        if let Some(channel) = &self.indexer {
            return self.indexer_compact_blocks(channel, start, end).await;
        }
        let sizes = if start == 0 { (0, 0, 0) } else { self.tree_sizes(start - 1).await? };
        let batch = crate::tune::node_batch();
        let chunks: Vec<(u32, u32)> = (start..end).step_by(batch).map(|a| (a, (a + batch as u32).min(end))).collect();
        let network = self.network;
        // Each chunk is its own task: download, then decode and parse on a
        // blocking thread as soon as it arrives, so parsing overlaps the
        // downloads and spreads over all cores.
        let mut parts = futures_util::stream::iter(chunks)
            .map(|(a, b)| {
                let client = self.clone();
                tokio::spawn(async move {
                    let t = std::time::Instant::now();
                    let hexes = client.raw_blocks(a, b).await?;
                    STAGE.download_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
                    tokio::task::spawn_blocking(move || {
                        let t = std::time::Instant::now();
                        let r = parse_chunk(hexes, network, a);
                        STAGE.parse_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
                        r
                    })
                    .await?
                })
            })
            .buffered(crate::tune::node_inflight());
        let mut blocks = Vec::with_capacity((end - start) as usize);
        while let Some(part) = parts.next().await {
            blocks.extend(part??);
        }
        thread_sizes(&mut blocks, sizes);
        Ok(blocks)
    }

    /// Hex-encoded raw blocks for heights `[a, b)`.
    async fn raw_blocks(&self, a: u32, b: u32) -> Result<Vec<String>> {
        let calls: Vec<(&str, Value)> = (a..b).map(|x| ("getblock", json!([x.to_string(), 0]))).collect();
        self.call_many(&calls)
            .await?
            .into_iter()
            .enumerate()
            .map(|(i, r)| match r? {
                Value::String(h) => Ok(h),
                _ => bail!("getblock {}: not hex", a + i as u32),
            })
            .collect()
    }

    /// Raw transaction and its mined height (`None` if in the mempool).
    pub async fn fetch_tx(&self, txid_display: &str) -> Result<Option<(Vec<u8>, Option<u32>)>> {
        match self.call("getrawtransaction", json!([txid_display, 1])).await {
            Ok(v) => {
                let raw = hex::decode(v["hex"].as_str().unwrap_or_default())?;
                let height = v["height"].as_i64().filter(|h| *h > 0).map(|h| h as u32);
                Ok(Some((raw, height)))
            }
            Err(e) if is_tx_not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn network(&self) -> Network {
        self.network
    }

    /// Where the node has `txid`: verbose `getrawtransaction`, a block hit
    /// checked against the node's best chain (`getblockhash` at its height).
    /// An answer that does not say clearly is an error, never "absent".
    pub async fn tx_presence(&self, txid_display: &str) -> Result<TxPresence> {
        let v = match self.call("getrawtransaction", json!([txid_display, 1])).await {
            Ok(v) => v,
            Err(e) if is_tx_not_found(&e) => return Ok(TxPresence::Absent),
            Err(e) => return Err(e),
        };
        let hash = v["blockhash"].as_str().filter(|h| !h.is_empty());
        let height = v["height"].as_i64().filter(|h| *h > 0).map(u32::try_from).transpose()?;
        let confirmations = v["confirmations"].as_i64().unwrap_or(0);
        Ok(match (hash, height) {
            (Some(hash), Some(height)) => {
                let mut best = self.block_hash(height).await?;
                best.reverse();
                if hex::encode(best).eq_ignore_ascii_case(hash) { TxPresence::BestChain } else { TxPresence::SideChain }
            }
            (None, None) if confirmations >= 1 => TxPresence::BestChain,
            (None, None) => TxPresence::Mempool,
            _ if confirmations >= 1 => TxPresence::BestChain,
            // zcashd gives a transaction of an abandoned block without a
            // height (-1): that block has -1 confirmations.
            (Some(hash), None) => {
                let header = self.call("getblockheader", json!([hash, true])).await?;
                match header["confirmations"].as_i64() {
                    Some(-1) => TxPresence::SideChain,
                    Some(1..) => TxPresence::BestChain,
                    _ => bail!("getrawtransaction {txid_display}: unclear block reference"),
                }
            }
            _ => bail!("getrawtransaction {txid_display}: unclear block reference"),
        })
    }

    /// `Ok(None)` = accepted; `Ok(Some(reason))` = rejected by the node.
    pub async fn send_raw(&self, raw: &[u8]) -> Result<Option<String>> {
        match self.call("sendrawtransaction", json!([hex::encode(raw)])).await {
            Ok(_) => Ok(None),
            Err(e) if e.to_string().contains("node error") => Ok(Some(e.to_string())),
            Err(e) => Err(e),
        }
    }

    pub async fn address_utxos(&self, addresses: &[String]) -> Result<Vec<Utxo>> {
        if addresses.is_empty() {
            return Ok(vec![]);
        }
        parse_utxos(&self.call("getaddressutxos", json!([{"addresses": addresses}])).await?)
    }

    /// As [`Self::address_utxos`], with the height the listing is good to:
    /// coins spent at or below it are gone from the listing. The node says so
    /// itself (`chainInfo`: Zakura, Zebra, zcashd), so the two always come
    /// from the same node and moment. For a node that ignores or refuses `chainInfo`,
    /// the lower of `started` (its tip before the listing) and its tip after.
    pub async fn address_utxos_at(&self, addresses: &[String], started: Option<u32>) -> Result<(Vec<Utxo>, u32)> {
        if addresses.is_empty() {
            return Ok((vec![], self.tip().await?));
        }
        let v = match self.call("getaddressutxos", json!([{"addresses": addresses, "chainInfo": true}])).await {
            // The parameter refused (invalid params, -8 or -3; not any other
            // error, which says nothing about the option): ask without it.
            Err(e) if e.downcast_ref::<NodeError>().is_some_and(|n| matches!(n.code, -32602 | -8 | -3)) => {
                self.call("getaddressutxos", json!([{"addresses": addresses}])).await?
            }
            v => v?,
        };
        if v.is_object() {
            let height = v["height"].as_u64().ok_or_else(|| anyhow!("getaddressutxos: chain info without a height"))?;
            return Ok((parse_utxos(&v["utxos"])?, u32::try_from(height)?));
        }
        let utxos = parse_utxos(&v)?;
        let tip = self.tip().await?;
        Ok((utxos, started.map_or(tip, |s| s.min(tip))))
    }
}

/// The coins of a `getaddressutxos` reply.
fn parse_utxos(v: &serde_json::Value) -> Result<Vec<Utxo>> {
    v.as_array()
        .ok_or_else(|| anyhow!("getaddressutxos: no list of outputs"))?
        .iter()
        .map(|u| {
            let mut txid = hex::decode(u["txid"].as_str().unwrap_or_default())?;
            txid.reverse();
            Ok(Utxo {
                address: u["address"].as_str().unwrap_or_default().to_string(),
                txid: txid.try_into().map_err(|_| anyhow!("utxo txid is not 32 bytes"))?,
                index: u["outputIndex"].as_u64().ok_or_else(|| anyhow!("utxo without outputIndex"))? as u32,
                script: hex::decode(u["script"].as_str().unwrap_or_default())?,
                value_zat: u["satoshis"].as_u64().ok_or_else(|| anyhow!("utxo without satoshis"))?,
                height: u["height"].as_u64().unwrap_or(0) as u32,
            })
        })
        .collect()
}

/// Cumulative time per fetch stage, summed over concurrent tasks.
pub struct Stages {
    pub download_us: AtomicU64,
    pub parse_us: AtomicU64,
}
pub static STAGE: Stages = Stages { download_us: AtomicU64::new(0), parse_us: AtomicU64::new(0) };

/// Decode and parse hex blocks for consecutive heights from `start`. Tree
/// sizes are left as each block's own counts; see [`thread_sizes`].
fn parse_chunk(hexes: Vec<String>, network: Network, start: u32) -> Result<Vec<pb::CompactBlock>> {
    hexes
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let height = start + i as u32;
            let raw = decode_hex(h.trim().as_bytes()).with_context(|| format!("decoding block {height}"))?;
            compact_from_raw(&raw, &network, height, (0, 0, 0)).map(|(b, _)| b)
        })
        .collect()
}

/// Hex to bytes through a lookup table. Accepts and rejects exactly what
/// `hex::decode` does (odd lengths and non-hex characters are errors); about
/// 4x faster, which matters for blocks: the node sends every block as hex.
pub(crate) fn decode_hex(s: &[u8]) -> Result<Vec<u8>> {
    const fn table() -> [u8; 256] {
        let mut t = [0xffu8; 256];
        let mut i = 0;
        while i < 10 {
            t[b'0' as usize + i] = i as u8;
            i += 1;
        }
        let mut i = 0;
        while i < 6 {
            t[b'a' as usize + i] = 10 + i as u8;
            t[b'A' as usize + i] = 10 + i as u8;
            i += 1;
        }
        t
    }
    static T: [u8; 256] = table();
    if !s.len().is_multiple_of(2) {
        bail!("odd number of hex digits");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for p in s.chunks_exact(2) {
        let (hi, lo) = (T[p[0] as usize], T[p[1] as usize]);
        if (hi | lo) & 0xf0 != 0 {
            bail!("invalid hex character");
        }
        out.push(hi << 4 | lo);
    }
    Ok(out)
}

/// Note commitment tree sizes from a verbose `getblock` reply.
fn sizes_of(v: &Value) -> (u32, u32, u32) {
    let size = |pool: &str| v["trees"][pool]["size"].as_u64().unwrap_or(0) as u32;
    (size("sapling"), size("orchard"), size("ironwood"))
}

/// A block hash (internal byte order) and the tree sizes at its end.
type Anchor = (Vec<u8>, (u32, u32, u32));

/// Largest indexer message accepted: a block is at most 2 MB.
const MAX_INDEXER_MESSAGE: usize = 8 << 20;

/// The startup indexer check asks for the block this far below the tip.
const INDEXER_PROBE_DEPTH: u32 = 5;
/// How long the startup indexer check may take in all.
const INDEXER_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

const GET_BLOCK_RANGE: &str = "/zebra.indexer.rpc.Indexer/GetBlockRange";

/// Open a `GetBlockRange` stream for blocks `[a, b)`.
async fn indexer_stream(
    channel: tonic::transport::Channel,
    a: u32,
    b: u32,
) -> std::result::Result<tonic::Streaming<IndexerBlock>, tonic::Status> {
    let mut grpc = tonic::client::Grpc::new(channel).max_decoding_message_size(MAX_INDEXER_MESSAGE);
    grpc.ready().await.map_err(|e| tonic::Status::from_error(e.into()))?;
    let path = tonic::codegen::http::uri::PathAndQuery::from_static(GET_BLOCK_RANGE);
    let request = tonic::Request::new(IndexerBlockRange { start_height: a, end_height: b - 1 });
    let codec = tonic_prost::ProstCodec::<IndexerBlockRange, IndexerBlock>::default();
    Ok(grpc.server_streaming(request, path, codec).await?.into_inner())
}

enum IndexerProbeError {
    Status(tonic::Status),
    Other(anyhow::Error),
}

impl From<anyhow::Error> for IndexerProbeError {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e)
    }
}

/// What a failed `GetBlockRange` says about the listener.
#[derive(Debug, PartialEq, Eq)]
enum IndexerFailure {
    /// The method is unimplemented (Zebra's indexer listener).
    NoMethod,
    /// Nothing listens at the address (connection refused).
    NotListening,
    /// Anything else: timeouts, restarts, other statuses.
    Transient,
}

fn classify_indexer_status(status: &tonic::Status) -> IndexerFailure {
    if status.code() == tonic::Code::Unimplemented {
        return IndexerFailure::NoMethod;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(status);
    while let Some(e) = source {
        if let Some(io) = e.downcast_ref::<std::io::Error>()
            && io.kind() == std::io::ErrorKind::ConnectionRefused
        {
            return IndexerFailure::NotListening;
        }
        source = e.source();
    }
    IndexerFailure::Transient
}

/// A gRPC status as `gRPC <code>: <message>`, with the transport cause when
/// there is one.
fn describe_status(status: &tonic::Status) -> String {
    let mut out = format!("gRPC {:?}", status.code());
    if !status.message().is_empty() {
        out.push_str(": ");
        out.push_str(status.message());
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(status);
    while let Some(e) = source {
        let text = e.to_string();
        if !text.is_empty() && !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        source = e.source();
    }
    out
}

/// Check compact blocks `[start, end)` from a compact block source against the
/// node: one block per height in order, each linked to the one before by
/// hash, the first to the node's block `start - 1` and the last equal to the
/// node's block `end - 1`, and every block's tree sizes advanced by exactly
/// its own note commitments, ending at the node's sizes. A source that drops
/// an output, a transaction or a pool it does not know fails here.
fn check_range(blocks: &[pb::CompactBlock], start: u32, end: u32, before: &Anchor, last: &Anchor) -> Result<()> {
    if blocks.len() != (end - start) as usize {
        bail!("compact block source sent {} blocks for {start}..{end}", blocks.len());
    }
    let (mut hash, mut sizes) = (before.0.as_slice(), before.1);
    for (i, b) in blocks.iter().enumerate() {
        let height = start + i as u32;
        if b.height != u64::from(height) {
            bail!("compact block source sent block {} for height {height}", b.height);
        }
        if start + (i as u32) > 0 && b.prev_hash != hash {
            bail!("compact block {height} does not follow the node's chain");
        }
        let (mut s, mut o, mut w) = sizes;
        for tx in &b.vtx {
            s += tx.outputs.len() as u32;
            o += tx.actions.len() as u32;
            w += tx.ironwood_actions.len() as u32;
        }
        let m = b.chain_metadata.as_ref().ok_or_else(|| anyhow!("compact block {height} without tree sizes"))?;
        let got = (m.sapling_commitment_tree_size, m.orchard_commitment_tree_size, m.ironwood_commitment_tree_size);
        if got != (s, o, w) {
            bail!("compact block {height}: tree sizes {got:?} do not match its note commitments {:?}", (s, o, w));
        }
        (hash, sizes) = (b.hash.as_slice(), got);
    }
    if hash != last.0.as_slice() || sizes != last.1 {
        bail!("compact blocks {start}..{end} end at a different block or tree size than the node's");
    }
    Ok(())
}

/// Turn per-block commitment counts into running tree sizes from `sizes`.
fn thread_sizes(blocks: &mut [pb::CompactBlock], sizes: (u32, u32, u32)) {
    let (mut sapling, mut orchard, mut ironwood) = sizes;
    for b in blocks {
        let m = b.chain_metadata.as_mut().expect("set by compact_from_raw");
        sapling += m.sapling_commitment_tree_size;
        orchard += m.orchard_commitment_tree_size;
        ironwood += m.ironwood_commitment_tree_size;
        m.sapling_commitment_tree_size = sapling;
        m.orchard_commitment_tree_size = orchard;
        m.ironwood_commitment_tree_size = ironwood;
    }
}

/// Parse a raw block and build its compact form. `sizes` are the commitment
/// tree sizes at the end of the previous block; the returned sizes are at the
/// end of this one.
/// `getblockchaininfo.upgrades`: activation height by branch ID. Only a
/// regtest wallet compares them, so only there is an entry it cannot read an
/// error; elsewhere such entries are skipped.
fn parse_upgrades(v: &Value, strict: bool) -> Result<std::collections::BTreeMap<u32, u32>> {
    let mut upgrades = std::collections::BTreeMap::new();
    for (id, u) in v.as_object().into_iter().flatten() {
        let branch = u32::from_str_radix(id, 16).ok();
        let height = u["activationheight"].as_u64().and_then(|h| u32::try_from(h).ok());
        match (branch, height) {
            (Some(b), Some(h)) => {
                upgrades.insert(b, h);
            }
            _ if strict => bail!("getblockchaininfo.upgrades has an entry zipherd cannot read: {id:?}: {u}"),
            _ => {}
        }
    }
    Ok(upgrades)
}

pub fn compact_from_raw(
    raw: &[u8],
    network: &Network,
    height: u32,
    sizes: (u32, u32, u32),
) -> Result<(pb::CompactBlock, (u32, u32, u32))> {
    let block = Block::read(raw, network).with_context(|| format!("parsing block {height}"))?;
    if block.claimed_height() != BlockHeight::from_u32(height) {
        bail!("node returned block {} for height {height}", u32::from(block.claimed_height()));
    }
    let header = block.header();
    let (mut sapling, mut orchard, mut ironwood) = sizes;
    let mut vtx = Vec::with_capacity(block.vtx().len());
    for (index, tx) in block.vtx().iter().enumerate() {
        let spends: Vec<pb::CompactSaplingSpend> =
            tx.sapling_bundle().map(|b| b.shielded_spends().iter().map(Into::into).collect()).unwrap_or_default();
        let outputs: Vec<pb::CompactSaplingOutput> =
            tx.sapling_bundle().map(|b| b.shielded_outputs().iter().map(Into::into).collect()).unwrap_or_default();
        let actions: Vec<pb::CompactOrchardAction> =
            tx.orchard_bundle().map(|b| b.actions().iter().map(Into::into).collect()).unwrap_or_default();
        let ironwood_actions: Vec<pb::CompactOrchardAction> =
            tx.ironwood_bundle().map(|b| b.actions().iter().map(Into::into).collect()).unwrap_or_default();
        sapling += outputs.len() as u32;
        orchard += actions.len() as u32;
        ironwood += ironwood_actions.len() as u32;
        vtx.push(pb::CompactTx {
            index: index as u64,
            txid: tx.txid().as_ref().to_vec(),
            fee: 0,
            spends,
            outputs,
            actions,
            ironwood_actions,
            // Transparent inputs (prevouts only), so the scanner knows which
            // transactions could carry change from shielding our coins.
            vin: if index == 0 {
                vec![]
            } else {
                tx.transparent_bundle()
                    .map(|b| {
                        b.vin
                            .iter()
                            .map(|i| pb::CompactTxIn {
                                prevout_txid: i.prevout().hash().to_vec(),
                                prevout_index: i.prevout().n(),
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            },
            vout: vec![],
        });
    }
    Ok((
        pb::CompactBlock {
            height: u64::from(height),
            hash: header.hash().0.to_vec(),
            prev_hash: header.prev_block.0.to_vec(),
            time: header.time,
            header: vec![],
            vtx,
            chain_metadata: Some(pb::ChainMetadata {
                sapling_commitment_tree_size: sapling,
                orchard_commitment_tree_size: orchard,
                ironwood_commitment_tree_size: ironwood,
            }),
        },
        (sapling, orchard, ironwood),
    ))
}

#[cfg(test)]
mod tests {

    #[test]
    fn only_the_nodes_not_found_answer_means_absent() {
        let err = |code, message: &str| -> anyhow::Error {
            NodeError { method: "getrawtransaction".into(), code, message: message.into() }.into()
        };
        assert!(is_tx_not_found(&err(-5, "Transaction not found in mempool or best chain")));
        assert!(is_tx_not_found(&err(
            -5,
            "No such mempool or blockchain transaction. Use gettransaction for wallet transactions."
        )));
        assert!(is_tx_not_found(&err(-5, "No such mempool or main chain transaction")), "Zebra");
        // The same code for a bad parameter, or "not found" about something
        // else, is not an answer about the transaction.
        assert!(!is_tx_not_found(&err(-5, "Invalid parameter, expected hex txid")));
        assert!(!is_tx_not_found(&err(-8, "block not found")));
        assert!(!is_tx_not_found(&err(-1, "state service not found -5")));
        assert!(!is_tx_not_found(&anyhow::anyhow!("getrawtransaction: node error -5: transport")));
    }
    use super::*;
    use axum::{Json, Router, routing::post};

    /// A verbose `getblock` at the tip, as Zakura (v1.10.0 and earlier)
    /// returns it: no `nextblockhash`, and empty commitment trees left out.
    /// zipherd reads only `hash` and the tree sizes, absent ones as 0.
    #[test]
    fn a_tip_block_without_optional_fields_reads() {
        let tip = json!({"hash": "00ab", "height": 3_685_000, "trees": {"orchard": {"size": 5}}});
        assert_eq!(sizes_of(&tip), (0, 5, 0));
        assert_eq!(sizes_of(&json!({"hash": "00ab"})), (0, 0, 0));
    }

    const BLOCK_415000: &str = include_str!("../testdata/block_mainnet_415000.hex");

    /// Profile block conversion on real blocks: `ZB_BLOCKS=<file of "height hex" lines>
    /// cargo test --release parse_profile -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn parse_profile() {
        let text = std::fs::read_to_string(std::env::var("ZB_BLOCKS").unwrap()).unwrap();
        let lines: Vec<(u32, &str)> =
            text.lines().map(|l| l.split_once(' ').unwrap()).map(|(h, x)| (h.parse().unwrap(), x)).collect();
        let t = std::time::Instant::now();
        let raws: Vec<Vec<u8>> = lines.iter().map(|(_, x)| hex::decode(x.trim()).unwrap()).collect();
        let hex_t = t.elapsed();
        let bytes: usize = raws.iter().map(|r| r.len()).sum();
        let t = std::time::Instant::now();
        for (r, (h, _)) in raws.iter().zip(&lines) {
            Block::read(&r[..], &Network::MainNetwork).unwrap_or_else(|e| panic!("{h}: {e}"));
        }
        let read_t = t.elapsed();
        let t = std::time::Instant::now();
        for (r, (h, _)) in raws.iter().zip(&lines) {
            compact_from_raw(r, &Network::MainNetwork, *h, (0, 0, 0)).unwrap();
        }
        let compact_t = t.elapsed();
        // The JSON side, as the node sends it: batches of 50 `getblock` replies.
        let bodies: Vec<String> = lines
            .chunks(50)
            .map(|c| {
                let items: Vec<String> =
                    c.iter().map(|(h, x)| format!(r#"{{"jsonrpc":"2.0","id":{h},"result":"{}"}}"#, x.trim())).collect();
                format!("[{}]", items.join(","))
            })
            .collect();
        let t = std::time::Instant::now();
        for b in &bodies {
            let v: Value = serde_json::from_str(b).unwrap();
            let Value::Array(items) = v else { panic!() };
            for item in items {
                let r: RpcReply = serde_json::from_value(item).unwrap();
                std::hint::black_box(r);
            }
        }
        let json_t = t.elapsed();
        println!("json_to_value={json_t:?}");
        println!(
            "blocks={} raw_mb={:.1} hex_decode={:?} block_read={:?} compact_from_raw={:?}",
            raws.len(),
            bytes as f64 / 1e6,
            hex_t,
            read_t,
            compact_t
        );
    }

    fn cb(height: u32, prev: u8, hash: u8, outs: usize, sizes: (u32, u32, u32)) -> pb::CompactBlock {
        pb::CompactBlock {
            height: u64::from(height),
            hash: vec![hash; 32],
            prev_hash: vec![prev; 32],
            vtx: vec![pb::CompactTx { outputs: vec![Default::default(); outs], ..Default::default() }],
            chain_metadata: Some(pb::ChainMetadata {
                sapling_commitment_tree_size: sizes.0,
                orchard_commitment_tree_size: sizes.1,
                ironwood_commitment_tree_size: sizes.2,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn compact_source_ranges_are_checked_against_the_node() {
        let before: Anchor = (vec![1; 32], (10, 5, 0));
        let last: Anchor = (vec![3; 32], (13, 5, 0));
        let good = vec![cb(100, 1, 2, 1, (11, 5, 0)), cb(101, 2, 3, 2, (13, 5, 0))];
        check_range(&good, 100, 102, &before, &last).unwrap();

        let mut missing = good.clone();
        missing.pop();
        assert!(check_range(&missing, 100, 102, &before, &last).is_err());

        let mut forked = good.clone();
        forked[1].prev_hash = vec![9; 32];
        assert!(check_range(&forked, 100, 102, &before, &last).is_err());

        let mut other_end = good.clone();
        other_end[1].hash = vec![4; 32];
        assert!(check_range(&other_end, 100, 102, &before, &last).is_err());

        // An output left out, with the sizes the node reports kept as they are.
        let mut dropped = good.clone();
        dropped[1].vtx[0].outputs.pop();
        assert!(check_range(&dropped, 100, 102, &before, &last).is_err());

        // A pool the source does not know: sizes and actions both missing.
        let ironwood_last: Anchor = (vec![3; 32], (13, 5, 2));
        assert!(check_range(&good, 100, 102, &before, &ironwood_last).is_err());

        let mut no_sizes = good.clone();
        no_sizes[0].chain_metadata = None;
        assert!(check_range(&no_sizes, 100, 102, &before, &last).is_err());
    }

    #[test]
    fn real_block_converts_and_height_is_checked() {
        let raw = hex::decode(BLOCK_415000.trim()).unwrap();
        let (cb, sizes) = compact_from_raw(&raw, &Network::MainNetwork, 415_000, (7, 8, 9)).unwrap();
        assert_eq!(cb.height, 415_000);
        assert!(!cb.vtx.is_empty());
        assert_eq!(cb.hash.len(), 32);
        // Pre-Sapling block: no commitments, sizes unchanged.
        assert_eq!(sizes, (7, 8, 9));
        assert!(compact_from_raw(&raw, &Network::MainNetwork, 415_001, (0, 0, 0)).is_err());
        assert!(compact_from_raw(&raw[..raw.len() / 2], &Network::MainNetwork, 415_000, (0, 0, 0)).is_err());
    }

    #[test]
    fn upgrades_parse_strictly_only_for_regtest() {
        let v = json!({
            "c2d6d0b4": {"name": "NU5", "activationheight": 1, "status": "active"},
            "nothex": {"name": "?", "activationheight": 5},
            "c8e71055": {"name": "NU6", "status": "pending"},
        });
        let lenient = parse_upgrades(&v, false).unwrap();
        assert_eq!(lenient.into_iter().collect::<Vec<_>>(), vec![(0xc2d6_d0b4, 1)]);
        assert!(parse_upgrades(&v, true).is_err());
        let clean = json!({"c2d6d0b4": {"activationheight": 1}});
        assert_eq!(parse_upgrades(&clean, true).unwrap().len(), 1);
        assert!(parse_upgrades(&Value::Null, true).unwrap().is_empty());
    }

    /// A block with only a v5 coinbase transaction, committing to `branch`,
    /// at `height` (pushed as two bytes, so 256 to 32767).
    fn coinbase_block(height: u32, branch: zcash_protocol::consensus::BranchId) -> Vec<u8> {
        let mut b = vec![];
        b.extend(4i32.to_le_bytes()); // header version
        b.extend([0u8; 32 * 3]); // previous block, merkle root, block commitments
        b.extend([0u8; 8]); // time, bits
        b.extend([0u8; 32]); // nonce
        b.push(0); // empty solution
        b.push(1); // one transaction
        b.extend(0x8000_0005u32.to_le_bytes()); // v5, overwintered
        b.extend(0x26a7_270au32.to_le_bytes()); // v5 version group
        b.extend(u32::from(branch).to_le_bytes());
        b.extend([0u8; 8]); // lock time, expiry height
        b.push(1); // one input: the coinbase one
        b.extend([0u8; 32]);
        b.extend(u32::MAX.to_le_bytes());
        let h = (height as u16).to_le_bytes();
        b.extend([4, 2, h[0], h[1], 0]); // scriptSig: push the height
        b.extend(u32::MAX.to_le_bytes()); // sequence
        b.push(1); // one output
        b.extend(625_000_000i64.to_le_bytes());
        b.extend([1, 0x51]); // OP_TRUE
        b.extend([0, 0, 0]); // no Sapling spends or outputs, no Orchard actions
        b
    }

    /// The failure that kept zipherd off regtest: a block at a height where
    /// regtest has activated NU6 but Testnet has not even Overwinter parses
    /// only with the regtest activation heights.
    #[test]
    fn a_block_with_regtest_heights_parses_with_regtest_params() {
        use zcash_protocol::consensus::BranchId;
        let regtest = crate::net::RegtestHeights {
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            nu5: Some(100),
            nu6: Some(200),
            ..Default::default()
        }
        .network()
        .unwrap();
        assert_eq!(BranchId::for_height(&regtest, BlockHeight::from_u32(300)), BranchId::Nu6);
        let raw = coinbase_block(300, BranchId::Nu6);
        let (cb, _) = compact_from_raw(&raw, &regtest, 300, (0, 0, 0)).unwrap();
        assert_eq!((cb.height, cb.vtx.len()), (300, 1));
        // Testnet's heights (and Mainnet's) put block 300 before Overwinter.
        for other in [Network::TestNetwork, Network::MainNetwork] {
            let e = format!("{:#}", compact_from_raw(&raw, &other, 300, (0, 0, 0)).unwrap_err());
            assert!(e.contains("consensus branch ID"), "{e}");
        }
        // Default regtest, everything at height 1: the NU5 block is refused.
        let e = format!("{:#}", compact_from_raw(&raw, &Network::regtest_default(), 300, (0, 0, 0)).unwrap_err());
        assert!(e.contains("consensus branch ID"), "{e}");
    }

    /// The indexer messages match Zakura's `indexer.proto` field numbers and
    /// types (`BlockRangeRequest`, `BlockAndHeight`).
    #[test]
    fn indexer_messages_match_the_zakura_proto() {
        use prost::Message;
        let req = IndexerBlockRange { start_height: 3_000_000, end_height: 3_000_999 };
        // field 1 varint, field 2 varint
        assert_eq!(req.encode_to_vec(), [vec![0x08], varint(3_000_000), vec![0x10], varint(3_000_999)].concat());
        // field 1 varint height, field 2 length-delimited bytes
        let wire = [vec![0x08], varint(415_000), vec![0x12, 3], vec![1, 2, 3]].concat();
        let b = IndexerBlock::decode(wire.as_slice()).unwrap();
        assert_eq!((b.height, b.data), (415_000, vec![1, 2, 3]));
    }

    #[test]
    fn indexer_status_classification() {
        use tonic::{Code, Status};
        assert_eq!(classify_indexer_status(&Status::unimplemented("")), IndexerFailure::NoMethod);
        for code in [Code::Unavailable, Code::DeadlineExceeded, Code::Internal, Code::Unknown, Code::NotFound] {
            assert_eq!(classify_indexer_status(&Status::new(code, "x")), IndexerFailure::Transient, "{code:?}");
        }
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert_eq!(classify_indexer_status(&Status::from_error(Box::new(refused))), IndexerFailure::NotListening);
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert_eq!(classify_indexer_status(&Status::from_error(Box::new(reset))), IndexerFailure::Transient);
        assert_eq!(describe_status(&Status::unimplemented("no such method")), "gRPC Unimplemented: no such method");
        assert_eq!(describe_status(&Status::unimplemented("")), "gRPC Unimplemented");
    }

    /// A node answering `getblockchaininfo` only, for the indexer checks.
    async fn tip_only_node() -> String {
        let app = Router::new().route(
            "/",
            post(|Json(body): Json<Value>| async move {
                Json(json!({"jsonrpc":"2.0","id":body["id"],"result":{"blocks":1000}}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/")
    }

    /// An in-process gRPC server with `routes`.
    async fn grpc_server(routes: tonic::service::Routes) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_routes(routes)
                .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener))
                .await
                .unwrap()
        });
        addr
    }

    /// A Zakura-like listener: `GetBlockRange` answers with an empty, OK
    /// stream (the block is past its finalized chain).
    fn zakura_like_routes() -> tonic::service::Routes {
        let ok = || async { ([("content-type", "application/grpc"), ("grpc-status", "0")], axum::body::Body::empty()) };
        tonic::service::Routes::from(Router::new().route(GET_BLOCK_RANGE, post(ok)))
    }

    /// The startup hint suggests `node_indexer` only where `GetBlockRange`
    /// works, so it never suggests what the startup check would refuse.
    #[tokio::test]
    async fn indexer_hint_only_where_get_block_range_works() {
        let node = NodeClient::new(&tip_only_node().await, None, Network::MainNetwork).unwrap();
        let zakura = grpc_server(zakura_like_routes()).await;
        let hint = crate::config_doc::indexer_hint(&node, zakura).await;
        assert!(hint.contains(&format!("set node_indexer = \"http://{zakura}\"")), "{hint}");
        // ... and the startup check passes for that listener.
        let url = format!("http://{zakura}");
        node.clone().with_indexer(&url).unwrap().probe_indexer(&url).await.unwrap();

        let zebra = grpc_server(tonic::service::Routes::default()).await;
        assert_eq!(crate::config_doc::indexer_hint(&node, zebra).await, "");
        // Something that accepts TCP but never speaks gRPC.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t = std::time::Instant::now();
        assert_eq!(crate::config_doc::indexer_hint(&node, silent.local_addr().unwrap()).await, "");
        assert!(t.elapsed() < Duration::from_secs(3));
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        assert_eq!(crate::config_doc::indexer_hint(&node, closed).await, "");
    }

    /// A gRPC server without `GetBlockRange` (like Zebra's indexer listener)
    /// fails the startup check; so does a closed port, with its own message.
    #[tokio::test]
    async fn indexer_probe_refuses_a_listener_without_get_block_range() {
        let grpc = format!("http://{}", grpc_server(tonic::service::Routes::default()).await);
        let node = tip_only_node().await;
        let c = NodeClient::new(&node, None, Network::MainNetwork).unwrap().with_indexer(&grpc).unwrap();
        let e = format!("{:#}", c.probe_indexer(&grpc).await.unwrap_err());
        assert!(e.contains("does not offer the GetBlockRange stream") && e.contains("Unimplemented"), "{e}");
        assert!(e.contains(&grpc) && e.contains("Remove `node_indexer`"), "{e}");
        // The scan path names the status too.
        let channel = c.indexer.as_deref().cloned().unwrap();
        let e = format!("{:#}", NodeClient::indexer_raw_blocks(channel, 990, 995).await.unwrap_err());
        assert!(e.contains("GetBlockRange 990..995: gRPC Unimplemented"), "{e}");

        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        let c = NodeClient::new(&node, None, Network::MainNetwork).unwrap().with_indexer(&closed).unwrap();
        let e = format!("{:#}", c.probe_indexer(&closed).await.unwrap_err());
        assert!(e.contains(&format!("nothing is listening at {closed}")) && e.contains("indexer_listen_addr"), "{e}");
        assert!(e.contains("Remove `node_indexer`") || e.contains("remove `node_indexer`"), "{e}");
        assert!(!e.contains("GetBlockRange stream") && !e.contains("Zebra"), "{e}");
    }

    /// A node that does not answer JSON-RPC is not a reason to refuse: the
    /// check warns and startup goes on.
    #[tokio::test]
    async fn indexer_probe_lets_transient_failures_through() {
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        let c = NodeClient::new(&format!("{closed}/"), None, Network::MainNetwork)
            .unwrap()
            .with_indexer("http://127.0.0.1:1")
            .unwrap();
        c.probe_indexer("http://127.0.0.1:1").await.unwrap();
        // No indexer configured: nothing to check.
        NodeClient::new(&format!("{closed}/"), None, Network::MainNetwork).unwrap().probe_indexer("").await.unwrap();
    }

    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = vec![];
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    #[test]
    fn table_hex_accepts_and_rejects_like_the_hex_crate() {
        for case in ["", "00", "ff", "0aF9", "deadBEEF01", "0", "abc", "zz", "0g", "g0", " 0", "0 ", "+1", "\u{e9}0"] {
            assert_eq!(decode_hex(case.as_bytes()).ok(), hex::decode(case).ok(), "{case:?}");
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode_hex(hex::encode(&all).as_bytes()).unwrap(), all);
        assert_eq!(decode_hex(hex::encode_upper(&all).as_bytes()).unwrap(), all);
        // Every byte value in either position of a pair.
        for b in 0..=255u8 {
            for pair in [[b'0', b], [b, b'0']] {
                assert_eq!(decode_hex(&pair).ok(), hex::decode(pair).ok(), "{pair:?}");
            }
        }
        // A real block decodes to the same bytes.
        let block = BLOCK_415000.trim();
        assert_eq!(decode_hex(block.as_bytes()).unwrap(), hex::decode(block).unwrap());
    }

    #[test]
    fn chunks_thread_sizes_in_order() {
        let mut blocks = parse_chunk(vec![BLOCK_415000.trim().to_string()], Network::MainNetwork, 415_000).unwrap();
        thread_sizes(&mut blocks, (3, 4, 5));
        let m = blocks[0].chain_metadata.as_ref().unwrap();
        assert_eq!(
            (m.sapling_commitment_tree_size, m.orchard_commitment_tree_size, m.ironwood_commitment_tree_size),
            (3, 4, 5)
        );
    }

    /// A JSON-RPC node behind TLS whose certificate a private CA signed
    /// (`testdata/tls`): every request answers `result`. Its URL.
    async fn tls_node(result: Value) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::{self, pki_types::pem::PemObject};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/tls");
        let certs = rustls::pki_types::CertificateDer::pem_file_iter(dir.join("server.pem"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls::pki_types::PrivateKeyDer::from_pem_file(dir.join("server.key")).unwrap();
        #[allow(deprecated)] // the provider reqwest uses here
        let provider = rustls::crypto::ring::default_provider();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, result) = (acceptor.clone(), result.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                    // One request: headers, then Content-Length bytes of body.
                    let mut got = vec![];
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(n) = tls.read(&mut buf).await else { return };
                        if n == 0 {
                            return;
                        }
                        got.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&got).to_lowercase();
                        if let Some(end) = text.find("\r\n\r\n") {
                            let len = text
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            if got.len() >= end + 4 + len {
                                break;
                            }
                        }
                    }
                    let body = json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(reply.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        format!("https://127.0.0.1:{}/", addr.port())
    }

    /// `node_rpc_ca_file`: a node behind TLS with a private CA is refused
    /// with the default roots, and reached once its CA is trusted (in
    /// addition to the default roots, not instead of them).
    #[tokio::test]
    async fn a_node_behind_a_private_ca_is_reached_with_node_rpc_ca_file() {
        let url = tls_node(json!(4242)).await;
        let plain = NodeClient::new(&url, None, Network::TestNetwork).unwrap();
        let e = plain.call("getblockcount", json!([])).await.unwrap_err();
        assert!(format!("{e:#}").to_lowercase().contains("certificate"), "{e:#}");
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/tls");
        let ca = crate::config::NodeCa::load(&dir.join("ca.pem")).unwrap();
        let trusted = NodeClient::with_tls(&url, None, Network::TestNetwork, None, Some(&ca)).unwrap();
        assert_eq!(trusted.call("getblockcount", json!([])).await.unwrap(), json!(4242));
        // Credentials are sent over it (https, so not refused as plain HTTP).
        let auth = NodeClient::with_tls(&url, Some("u:p".into()), Network::TestNetwork, None, Some(&ca)).unwrap();
        assert_eq!(auth.call("getblockcount", json!([])).await.unwrap(), json!(4242));
        // The indexer gRPC client takes the same CA over https.
        assert!(trusted.with_indexer_ca("https://127.0.0.1:8230", Some(&ca)).unwrap().indexer.is_some());
    }

    #[tokio::test]
    async fn too_large_batches_are_split_not_abandoned() {
        let app = Router::new().route(
            "/",
            post(|Json(body): Json<Value>| async move {
                match body {
                    Value::Array(items) if items.len() > 2 => {
                        Json(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32011,"message":"The batch response was too large"}}))
                    }
                    Value::Array(items) => Json(Value::Array(
                        items.iter().map(|i| json!({"jsonrpc":"2.0","id":i["id"],"result":i["params"][0]})).collect(),
                    )),
                    v => Json(json!({"jsonrpc":"2.0","id":v["id"],"result":v["params"][0]})),
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let c = NodeClient::new(&format!("http://{addr}/"), None, Network::MainNetwork).unwrap();
        let calls: Vec<(&str, Value)> = (0..7).map(|i| ("echo", json!([i]))).collect();
        let got: Vec<Value> = c.call_many(&calls).await.unwrap().into_iter().map(Result::unwrap).collect();
        assert_eq!(got, (0..7).map(|i| json!(i)).collect::<Vec<_>>());
        assert!(c.batching.load(Ordering::Relaxed), "batching stays on");
    }

    /// A fake node: answers getblock with the real test block, and
    /// getblockchaininfo; optionally refuses batches.
    async fn fake_node(batches: bool) -> String {
        async fn one(v: &Value) -> Value {
            let id = v["id"].clone();
            match v["method"].as_str().unwrap_or_default() {
                "getblock" if v["params"][1] == json!(0) => {
                    json!({"jsonrpc":"2.0","id":id,"result":BLOCK_415000.trim()})
                }
                "getblock" => {
                    json!({"jsonrpc":"2.0","id":id,"result":{"trees":{"sapling":{"size":10},"orchard":{"size":20}}}})
                }
                "getblockchaininfo" => json!({"jsonrpc":"2.0","id":id,"result":{"blocks":415000,"chain":"main"}}),
                "sendrawtransaction" => json!({"jsonrpc":"2.0","id":id,"error":{"code":-26,"message":"bad-txns"}}),
                _ => json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"no"}}),
            }
        }
        let app = Router::new().route(
            "/",
            post(move |Json(body): Json<Value>| async move {
                match body {
                    Value::Array(items) if batches => {
                        let mut out = vec![];
                        for i in &items {
                            out.push(one(i).await);
                        }
                        Json(Value::Array(out))
                    }
                    Value::Array(_) => {
                        Json(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"batch"}}))
                    }
                    v => Json(one(&v).await),
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/")
    }

    #[tokio::test]
    async fn a_remote_node_is_reached_through_the_proxy() {
        let local = fake_node(true).await;
        let upstream: std::net::SocketAddr = local.trim_start_matches("http://").trim_end_matches('/').parse().unwrap();
        let (proxy, seen) = crate::proxy::tests::socks_server(upstream).await;
        let c = NodeClient::with_proxy("http://node.example.onion:8232/", None, Network::MainNetwork, Some(&proxy))
            .unwrap();
        assert_eq!(c.tip().await.unwrap(), 415_000);
        assert_eq!(seen.lock().unwrap().as_slice(), ["node.example.onion:8232"]);
        // A local node is not sent through the proxy.
        let c = NodeClient::with_proxy(&local, None, Network::MainNetwork, Some(&proxy)).unwrap();
        assert_eq!(c.tip().await.unwrap(), 415_000);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn batched_and_unbatched_nodes_give_the_same_blocks() {
        for batches in [true, false] {
            let url = fake_node(batches).await;
            let c = NodeClient::new(&url, None, Network::MainNetwork).unwrap();
            assert_eq!(c.tip().await.unwrap(), 415_000);
            // The fake serves the same block for every height, so only the
            // one real height is requested.
            let blocks = c.compact_blocks(415_000, 415_001).await.unwrap();
            assert_eq!(blocks.len(), 1);
            let m = blocks[0].chain_metadata.as_ref().unwrap();
            assert_eq!(m.sapling_commitment_tree_size, 10);
            assert_eq!(m.orchard_commitment_tree_size, 20);
            // A multi-call request finds out whether batches are supported.
            let two = [("getblockchaininfo", json!([])), ("getblockchaininfo", json!([]))];
            assert_eq!(c.call_many(&two).await.unwrap().len(), 2);
            assert_eq!(c.batching.load(Ordering::Relaxed), batches);
        }
    }

    #[tokio::test]
    async fn rejection_is_reported_not_raised() {
        let c = NodeClient::new(&fake_node(true).await, None, Network::MainNetwork).unwrap();
        assert!(c.send_raw(b"x").await.unwrap().unwrap().contains("bad-txns"));
    }

    #[test]
    fn credentials_only_over_tls_or_to_local_hosts() {
        let auth = Some("u:p".to_string());
        assert!(NodeClient::new("http://127.0.0.1:8232", auth.clone(), Network::MainNetwork).is_ok());
        assert!(NodeClient::new("http://10.0.0.2:8232", auth.clone(), Network::MainNetwork).is_ok());
        assert!(NodeClient::new("https://node.example:8232", auth.clone(), Network::MainNetwork).is_ok());
        assert!(NodeClient::new("http://node.example:8232", auth, Network::MainNetwork).is_err());
        assert!(NodeClient::new("http://node.example:8232", None, Network::MainNetwork).is_ok());
    }

    #[test]
    fn cookie_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(".cookie");
        std::fs::write(&p, "__cookie__:abc\n").unwrap();
        assert_eq!(NodeClient::read_cookie(&p).unwrap(), "__cookie__:abc");
        std::fs::write(&p, "nonsense").unwrap();
        assert!(NodeClient::read_cookie(&p).is_err());
    }
}
