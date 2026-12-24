//! Configuration: `<datadir>/zipherd.toml`, overridden by command-line flags.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use zcash_protocol::local_consensus::LocalNetwork;

use crate::net::Network;

/// The network a wallet is for. Regtest carries its activation heights (the
/// `[regtest]` table); it is used only when asked for by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Main,
    Test,
    Regtest(LocalNetwork),
}

impl<'de> Deserialize<'de> for Chain {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        match String::deserialize(d)?.as_str() {
            "main" => Ok(Chain::Main),
            "test" => Ok(Chain::Test),
            // Heights from the `[regtest]` table, applied by `Config::load_from`.
            "regtest" => Ok(Chain::regtest_default()),
            other => {
                Err(serde::de::Error::custom(format!("chain must be \"main\", \"test\" or \"regtest\", not {other:?}")))
            }
        }
    }
}

impl Chain {
    /// Regtest with every upgrade active from height 1.
    pub fn regtest_default() -> Self {
        Chain::Regtest(crate::net::all_at_1())
    }

    pub fn is_regtest(self) -> bool {
        matches!(self, Chain::Regtest(_))
    }

    pub fn network(self) -> Network {
        match self {
            Chain::Main => Network::MainNetwork,
            Chain::Test => Network::TestNetwork,
            Chain::Regtest(l) => Network::Regtest(l),
        }
    }

    /// Name used by Bitcoin Core's `getblockchaininfo.chain`, and the
    /// network's subdirectory of the data directory.
    pub fn bitcoind_name(self) -> &'static str {
        self.network().bitcoind_name()
    }

    /// The command-line flag that selects this network.
    pub fn flag(self) -> &'static str {
        match self {
            Chain::Main => "",
            Chain::Test => " --testnet",
            Chain::Regtest(_) => " --regtest",
        }
    }

    pub(crate) fn default_rpc_port(self) -> u16 {
        match self {
            Chain::Main => 8282,
            Chain::Test => 18282,
            Chain::Regtest(_) => 18382,
        }
    }
}

/// Keys accepted in `zipherd.toml`. Every key is optional.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub chain: Option<Chain>,
    /// Regtest activation heights by upgrade (used with `chain = "regtest"`
    /// or `--regtest`). Without it every upgrade is active from height 1.
    pub regtest: Option<crate::net::RegtestHeights>,
    /// Zakura or Zebra JSON-RPC endpoint (the default backend). Default
    /// `http://127.0.0.1:8232` (mainnet) or `http://127.0.0.1:18232` (testnet).
    pub node_rpc: Option<String>,
    /// Path to the node's `.cookie` file for RPC authentication.
    pub node_rpc_cookie: Option<PathBuf>,
    pub node_rpc_user: Option<String>,
    pub node_rpc_password: Option<String>,
    /// PEM file of CA certificates trusted for the node's TLS, in addition
    /// to the default roots (a node behind TLS with a private CA).
    pub node_rpc_ca_file: Option<PathBuf>,
    /// Optional fallback: a lightwalletd-compatible gRPC endpoint instead of
    /// the node. Set either this or `node_rpc`, not both.
    pub lightwalletd: Option<String>,
    /// Optional, next to `node_rpc`: read compact blocks from this
    /// lightwalletd-compatible gRPC server (lightwalletd, Zaino, ztreamer)
    /// instead of parsing full blocks from the node. Much faster first syncs.
    /// Everything else still comes from the node, and each range is checked
    /// against it (hashes at both ends, links, note commitment counts). Use a
    /// server you run in front of your own node: compact blocks carry no
    /// proofs, so a dishonest server could still hide a payment.
    pub compact_blocks: Option<String>,
    /// Optional, next to `node_rpc`: the node's own indexer gRPC listener
    /// (Zakura only: `indexer_listen_addr`, loopback only; Zebra's indexer
    /// listener lacks `GetBlockRange`, checked at startup). Raw blocks then come
    /// as binary streams instead of hex inside JSON; they are parsed and
    /// checked exactly like `getblock` blocks, plus hashes, links and tree
    /// sizes against the node at both ends of each range.
    pub node_indexer: Option<String>,
    pub rpcbind: Option<IpAddr>,
    pub rpcport: Option<u16>,
    pub rpcuser: Option<String>,
    pub rpcpassword: Option<String>,
    /// Read the RPC password from this file (e.g. a mounted secret) instead
    /// of `rpcpassword`; `ZIPHERD_RPC_PASSWORD` in the environment also works.
    pub rpcpassword_file: Option<PathBuf>,
    /// Extra salted credentials, `user:salt$hash` (Bitcoin Core's `rpcauth`;
    /// make them with `zipherd rpcauth <user>`).
    #[serde(default)]
    pub rpcauth: Vec<String>,
    /// When set, the only RPC methods anyone may call.
    pub rpcallowedmethods: Option<Vec<String>>,
    /// Narrower method lists for named users, e.g. a read-only credential:
    /// `[rpcauth_methods]` `watch = ["getbalance", "listtransactions"]`.
    pub rpcauth_methods: Option<std::collections::HashMap<String, Vec<String>>>,
    /// Allow binding the RPC server to a non-loopback address.
    #[serde(default)]
    pub rpcallowremote: bool,
    pub sync_interval_secs: Option<u64>,
    /// How many issued-but-unfunded deposit addresses may exist (default 1000).
    /// Use the same value or larger when restoring from the seed.
    pub deposit_gap_limit: Option<u32>,
    /// NU8 (post-quantum transparent) activation height, until Common has one.
    pub nu8_height: Option<u32>,
    /// Bonsai key profile of new accounts: "custody" (unpruned, default) or
    /// "regular" (pruned).
    pub pq_profile: Option<String>,
    /// Unfunded Bonsai addresses in a row a restore checks (default 20).
    pub pq_gap_limit: Option<u32>,
    /// Count twice as many PQ input bytes per action for batched internal shields.
    #[serde(default)]
    pub zakura_pq_shield_fees: bool,
    /// Independent rate for those shields (default: the ZIP 317 marginal fee).
    pub pq_shield_fee_per_action_zat: Option<u64>,
    /// Ready-note pool: keep up to this many spendable shielded notes by
    /// splitting change (1 to 100; default 1, no splitting). Back-to-back
    /// withdrawals then each spend their own note instead of waiting for the
    /// previous one's change to confirm.
    pub note_pool_target: Option<u32>,
    /// Smallest note the pool splits change into, in zatoshis (default
    /// 500,000 = 0.005 ZEC). Set it near a typical withdrawal.
    pub note_pool_min_zat: Option<u64>,
    /// HTTPS endpoint that receives signed event POSTs.
    pub webhook_url: Option<String>,
    /// HMAC-SHA256 key for webhook signatures (32+ characters).
    pub webhook_secret: Option<String>,
    /// Include shielded memos in webhook events (default false).
    #[serde(default)]
    pub webhook_include_memos: bool,
    /// Depth at which deposits are reported as confirmed (default 10).
    pub deposit_confirmations: Option<u32>,
    /// Bitcoin Core-style command run per event; `%s` is the txid.
    pub walletnotify: Option<String>,
    /// Wallet storage next to a node: "node" (default; "lean" is accepted as
    /// an alias) or "sdk".
    pub wallet_store: Option<String>,
    /// Networks besides Mainnet whose webhooks and walletnotify fire
    /// ("test", "regtest"). Mainnet always delivers.
    #[serde(default)]
    pub notify_networks: Vec<String>,
    /// Also emit `deposit.pending`/`deposit.dropped` for mempool deposits (default false).
    #[serde(default)]
    pub notify_mempool: bool,
    /// Directory of the Sapling parameters (default: zcashd's `~/.zcash-params`).
    pub sapling_params_dir: Option<PathBuf>,
    /// Largest transaction a send may build, in bytes (default 250000, what
    /// nodes relay; 0 turns the check off). Checked before proving.
    pub max_tx_bytes: Option<usize>,
    /// How a send picks its notes (node store): "best_fit" (default, the
    /// smallest note that covers the payment, else the fewest notes) or
    /// "largest_first".
    pub note_selection: Option<String>,
    /// Named wallets keep their accounts in the default wallet's node store
    /// and share its scan (default true). False gives each new named wallet a
    /// store and a scan of its own, as before.
    pub shared_node_store: Option<bool>,
    /// Raw bytes of mined transactions kept in the node store: "own" (the
    /// default: our sends and unmined transactions; the node gives the rest
    /// back when needed) or "all".
    pub store_raw_txs: Option<String>,
    /// `listunspent` also lists the unspent shielded notes, as zecd does
    /// (default true). False lists transparent outputs only, as zcashd does.
    pub listunspent_shielded: Option<bool>,
    /// Delete delivered events older than this many days (off when unset).
    pub events_retention_days: Option<u32>,
    /// "auto" (the default: "low" below 8 GiB of memory), "fast" (also
    /// "default") or "low": smaller sync batches, for less memory.
    pub sync_memory: Option<String>,
    /// Port of the unauthenticated `/healthz`, `/readyz` and `/status`
    /// endpoints (off when unset). They report sync state only.
    pub health_port: Option<u16>,
    /// Address for the health endpoints (default 127.0.0.1; a non-loopback
    /// address needs `rpcallowremote`).
    pub health_bind: Option<IpAddr>,
    /// When `/readyz` reports ready: "synced" (default: scanned to the tip and
    /// every transaction fetched), "scanned" (balances current) or "connected".
    pub readiness: Option<String>,
    /// Blocks a wallet may trail the tip and still be ready (default 2).
    pub max_scan_lag: Option<u32>,
    /// SOCKS5 proxy (Tor) for every outbound connection to another host,
    /// like zcashd's `-proxy`: `"127.0.0.1:9050"` or `"socks5h://host:port"`.
    pub proxy: Option<String>,
    /// Opt-in note consolidation: when more than this many notes are
    /// spendable and the wallet is idle, merge the smallest into one note of
    /// the wallet (2 to 1,000; off when unset). Node store, default wallet.
    pub consolidate_min_notes: Option<u32>,
    /// Largest fee one consolidation transaction may pay, in zatoshis
    /// (default 100,000; it bounds how many notes one merge takes).
    pub consolidate_max_fee_zat: Option<u64>,
    /// Seconds without a send before consolidating (default 600).
    pub consolidate_idle_secs: Option<u64>,
    /// Opt-in coinbase sweep: send mature coinbase to this address (a Unified
    /// Address with an Orchard receiver, or a transparent address, of this
    /// network). A watch-only wallet makes a PCZT for the offline signer
    /// instead. Off when unset. Node store, default wallet.
    pub sweep_to: Option<String>,
    /// Sweep once mature coinbase reaches this many zatoshis (default
    /// 100,000,000 = 1 ZEC).
    pub sweep_min_zat: Option<u64>,
    /// Coinholder voting on testnet or regtest only: the static voting config
    /// to trust instead of the built-in one, as a pinned source
    /// (`"<url>?checksum=sha256:<hex>"`), for a self-hosted voting service.
    pub voting_config: Option<String>,
    /// Test networks only: PEM CA certificates trusted, besides the public
    /// roots, for that voting service's HTTPS endpoints.
    pub voting_ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub chain: Chain,
    pub datadir: PathBuf,
    pub backend: BackendConfig,
    pub rpc_addr: SocketAddr,
    pub rpc_credentials: Option<(String, String)>,
    pub auth: crate::auth::AuthConfig,
    pub sync_interval_secs: u64,
    pub deposit_gap_limit: u32,
    pub nu8_height: Option<u32>,
    pub pq_profile: zakura_pq_keys::PqProfile,
    pub pq_gap_limit: u32,
    pub pq_shield_fee_rule: zcash_primitives::transaction::fees::zip317::FeeRule,
    /// Ready-note pool target and minimum note value (zatoshis).
    pub note_pool: (usize, u64),
    pub notify: crate::notify::NotifyConfig,
    pub sapling_params_dir: Option<PathBuf>,
    /// Normalized `host:port` of the SOCKS5 proxy, if any.
    pub proxy: Option<String>,
    /// Compact block source used next to the node (`compact_blocks`).
    pub compact_blocks: Option<String>,
    /// The node's indexer gRPC listener (`node_indexer`).
    pub node_indexer: Option<String>,
    /// Extra CA certificates for the node's TLS (`node_rpc_ca_file`).
    pub node_rpc_ca: Option<NodeCa>,
    /// Keep the SDK store next to a node (`wallet_store = "sdk"`); the default
    /// there is the lean store.
    pub wallet_store_sdk: bool,
    pub health: Option<crate::health::HealthConfig>,
    pub max_tx_bytes: usize,
    pub note_selection: crate::note_select::NoteSelection,
    pub shared_node_store: bool,
    /// Keep every mined transaction's raw bytes (`store_raw_txs = "all"`).
    pub store_raw_all: bool,
    /// `listunspent_shielded`: `listunspent` lists shielded notes too.
    pub listunspent_shielded: bool,
    /// `events_retention_days`.
    pub events_retention_days: Option<u32>,
    /// `sync_memory`: Some(true) "low", Some(false) "fast", None "auto"
    /// (decided at startup from the memory available).
    pub sync_memory_low: Option<bool>,
    /// Opt-in consolidation and coinbase sweep (default wallet only).
    pub mining: crate::mining::MiningConfig,
    /// `voting_config`: a pinned static voting config replacing the built-in
    /// one (testnet and regtest only).
    pub voting_config: Option<String>,
    /// `voting_ca_file`, loaded (test networks only).
    pub voting_ca: Option<NodeCa>,
}

/// CA certificates (PEM) trusted for the node's TLS besides the default
/// roots: for its JSON-RPC and the `compact_blocks` server next to it.
#[derive(Clone)]
pub struct NodeCa {
    pub path: PathBuf,
    pub pem: Arc<Vec<u8>>,
}

impl std::fmt::Debug for NodeCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NodeCa({})", self.path.display())
    }
}

impl NodeCa {
    /// Read and check `path`: a readable file with at least one PEM
    /// certificate, each of which parses.
    pub fn load(path: &Path) -> Result<Self> {
        let pem =
            std::fs::read(path).with_context(|| format!("node_rpc_ca_file {}: cannot read it", path.display()))?;
        let n = Self::certificates(&pem)
            .with_context(|| format!("node_rpc_ca_file {}: not valid PEM certificates", path.display()))?
            .len();
        if n == 0 {
            bail!(
                "node_rpc_ca_file {}: no certificate in it (expected PEM, \"-----BEGIN CERTIFICATE-----\")",
                path.display()
            );
        }
        Ok(NodeCa { path: path.to_path_buf(), pem: Arc::new(pem) })
    }

    /// The DER bytes of each certificate block. Each must be one whole DER
    /// SEQUENCE, so a damaged or truncated certificate is an error here
    /// rather than a TLS failure later.
    pub fn der_certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>> {
        use base64::Engine as _;
        const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
        const END: &str = "-----END CERTIFICATE-----";
        let text = std::str::from_utf8(pem).context("not text")?;
        let mut out = vec![];
        let mut rest = text;
        while let Some(i) = rest.find(BEGIN) {
            let body = &rest[i + BEGIN.len()..];
            let j = body.find(END).ok_or_else(|| anyhow::anyhow!("certificate {} has no END line", out.len() + 1))?;
            let b64: String = body[..j].split_whitespace().collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .with_context(|| format!("certificate {} is not base64", out.len() + 1))?;
            if !whole_der_sequence(&der) {
                bail!("certificate {} is damaged (not one DER structure)", out.len() + 1);
            }
            out.push(der);
            rest = &body[j + END.len()..];
        }
        Ok(out)
    }

    /// The certificates, for reqwest.
    pub fn certificates(pem: &[u8]) -> Result<Vec<reqwest::Certificate>> {
        Self::der_certificates(pem)?.iter().map(|d| Ok(reqwest::Certificate::from_der(d)?)).collect()
    }
}

/// Whether `der` is exactly one DER SEQUENCE (tag, definite length, content).
fn whole_der_sequence(der: &[u8]) -> bool {
    let (Some(&0x30), Some(&first)) = (der.first(), der.get(1)) else { return false };
    let (len, header) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || der.len() < 2 + n {
            return false;
        }
        (der[2..2 + n].iter().fold(0usize, |a, &b| (a << 8) | b as usize), 2 + n)
    };
    der.len() == header + len
}

/// Where chain data comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendConfig {
    /// A Zakura or Zebra node's JSON-RPC.
    Node { url: String, cookie: Option<PathBuf>, user_password: Option<String> },
    /// A lightwalletd-compatible gRPC server (fallback).
    Lightwalletd(String),
}

impl BackendConfig {
    pub fn url(&self) -> &str {
        match self {
            BackendConfig::Node { url, .. } | BackendConfig::Lightwalletd(url) => url,
        }
    }
}

impl Config {
    pub fn load(
        datadir: &Path,
        chain_override: Option<Chain>,
        lwd_override: Option<String>,
        node_override: Option<String>,
    ) -> Result<Self> {
        let path = datadir.join("zipherd.toml");
        let file: FileConfig = if path.exists() {
            check_not_writable_by_others(&path)?;
            let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
            let file: FileConfig = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
            check_secrets_private(&path, &file)?;
            file
        } else {
            FileConfig::default()
        };
        let mut file = file;
        if node_override.is_some() {
            file.node_rpc = node_override;
            file.lightwalletd = None;
        } else if lwd_override.is_some() {
            file.node_rpc = None;
        }
        Self::load_from(datadir, file, chain_override, lwd_override)
    }

    pub(crate) fn load_from(
        datadir: &Path,
        file: FileConfig,
        chain_override: Option<Chain>,
        lwd_override: Option<String>,
    ) -> Result<Self> {
        let chain = match chain_override.or(file.chain).unwrap_or(Chain::Main) {
            Chain::Regtest(_) => match &file.regtest {
                Some(h) => Chain::Regtest(h.local()?),
                None => Chain::regtest_default(),
            },
            c => c,
        };
        let lightwalletd = lwd_override.or(file.lightwalletd);
        if chain.is_regtest() && lightwalletd.is_some() {
            bail!(
                "regtest needs node_rpc: remove lightwalletd (zipherd checks a regtest node's genesis block and \
                 activation heights, which only the node reports)"
            );
        }
        let backend = match (file.node_rpc, lightwalletd) {
            (Some(_), Some(_)) => bail!(
                "node_rpc and lightwalletd are both set: remove one of them from zipherd.toml (node_rpc is the default)"
            ),
            (None, Some(url)) => BackendConfig::Lightwalletd(url),
            (node, None) => {
                // Credentials written into the URL move to the password
                // setting, so the URL (logged, and shown in errors and on
                // `/status`) never carries them.
                let (node, in_url) = match node {
                    Some(u) => {
                        let (u, c) = split_url_credentials(&u)?;
                        (Some(u), c)
                    }
                    None => (None, None),
                };
                let user_password = match (file.node_rpc_user, file.node_rpc_password, in_url) {
                    (None, None, c) => c,
                    (Some(u), Some(p), None) => Some(format!("{u}:{p}")),
                    (Some(_), Some(_), Some(_)) => {
                        bail!(
                            "node_rpc carries credentials and node_rpc_user/node_rpc_password are set: remove the \
                             user:password@ part from node_rpc, or remove node_rpc_user and node_rpc_password"
                        )
                    }
                    _ => bail!("set both node_rpc_user and node_rpc_password, or neither"),
                };
                if user_password.is_some() && file.node_rpc_cookie.is_some() {
                    bail!(
                        "node_rpc_cookie and a node login (node_rpc_user/node_rpc_password or user:password@ in \
                         node_rpc) are both set: remove one"
                    );
                }
                BackendConfig::Node {
                    url: node.unwrap_or_else(|| crate::config_doc::default_node_rpc(chain)),
                    cookie: file.node_rpc_cookie,
                    user_password,
                }
            }
        };
        let bind = file.rpcbind.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        if !bind.is_loopback() && !file.rpcallowremote {
            bail!("rpcbind {bind} is not a loopback address; set rpcallowremote = true to allow it");
        }
        let env_password = std::env::var("ZIPHERD_RPC_PASSWORD").ok().filter(|p| !p.is_empty());
        let password = match (file.rpcpassword, &file.rpcpassword_file, env_password) {
            (p, None, None) => p,
            (None, Some(path), None) => Some(
                check_secret_file(path)
                    .and_then(|()| Ok(std::fs::read_to_string(path)?))
                    .with_context(|| format!("reading rpcpassword_file {}", path.display()))?
                    .trim_end_matches(['\r', '\n'])
                    .to_string(),
            ),
            (None, None, Some(p)) => Some(p),
            _ => bail!(
                "the RPC password is set more than one way: keep one of rpcpassword, rpcpassword_file or \
                 ZIPHERD_RPC_PASSWORD"
            ),
        };
        let auth = crate::auth::AuthConfig {
            rpcauth: file.rpcauth,
            allowed_methods: file.rpcallowedmethods.map(|v| v.into_iter().collect()),
            user_methods: file
                .rpcauth_methods
                .unwrap_or_default()
                .into_iter()
                .map(|(u, v)| (u, v.into_iter().collect()))
                .collect(),
        };
        auth.validate(&crate::rpc::is_known_method)?;
        let rpc_credentials = match (file.rpcuser, password) {
            (None, None) => None,
            (Some(user), Some(password)) => {
                // An empty password must never be a working login.
                if user.is_empty() || password.len() < 16 {
                    bail!(
                        "rpcuser must not be empty and the RPC password (rpcpassword, rpcpassword_file or \
                         ZIPHERD_RPC_PASSWORD) must be at least 16 characters"
                    );
                }
                Some((user, password))
            }
            _ => bail!(
                "set both rpcuser and an RPC password (rpcpassword, rpcpassword_file or ZIPHERD_RPC_PASSWORD), or \
                 neither for cookie authentication"
            ),
        };
        let health = match file.health_port {
            None => None,
            Some(port) => {
                let hb = file.health_bind.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                if !hb.is_loopback() && !file.rpcallowremote {
                    bail!("health_bind {hb} is not a loopback address; set rpcallowremote = true to allow it");
                }
                Some(crate::health::HealthConfig {
                    addr: SocketAddr::new(hb, port),
                    readiness: crate::health::Readiness::parse(file.readiness.as_deref().unwrap_or("synced"))?,
                    max_scan_lag: file.max_scan_lag.unwrap_or(2),
                })
            }
        };
        let sapling_params_dir = file.sapling_params_dir.clone();
        let proxy = file.proxy.as_deref().map(crate::proxy::parse).transpose()?;
        let voting_config = match file.voting_config.clone() {
            None => None,
            Some(_) if chain == Chain::Main => {
                bail!("voting_config is for testnet and regtest only: mainnet voting uses the built-in pinned config")
            }
            Some(v) => {
                let expected = "expected \"https://...?checksum=sha256:<hex>\"";
                let source = zcash_voting::config::PinnedConfigSource::parse(&v)
                    .map_err(|e| anyhow::anyhow!("voting_config: {e} ({expected})"))?;
                if source.sha256.is_none() {
                    bail!("voting_config must pin the config's SHA-256 ({expected})");
                }
                Some(v)
            }
        };
        let voting_ca = match &file.voting_ca_file {
            None => None,
            Some(_) if chain == Chain::Main => bail!("voting_ca_file is for testnet and regtest only"),
            Some(path) => Some(NodeCa::load(path).map_err(|e| anyhow::anyhow!("voting_ca_file: {e:#}"))?),
        };
        let compact_blocks = match (&backend, file.compact_blocks) {
            (BackendConfig::Lightwalletd(_), Some(_)) => {
                bail!(
                    "compact_blocks needs node_rpc: remove compact_blocks (with lightwalletd every block already \
                     comes from it), or use node_rpc instead of lightwalletd"
                )
            }
            (_, c) => c,
        };
        let node_indexer = match (&backend, file.node_indexer) {
            (BackendConfig::Lightwalletd(_), Some(_)) => {
                bail!("node_indexer needs node_rpc: remove node_indexer, or use node_rpc instead of lightwalletd")
            }
            (_, Some(url)) => {
                let parsed = reqwest::Url::parse(&url).with_context(|| {
                    format!("node_indexer {url:?} is not a URL: use e.g. \"http://127.0.0.1:8230\"")
                })?;
                if parsed.scheme() != "http" || !parsed.host_str().is_some_and(crate::proxy::is_loopback) {
                    bail!(
                        "node_indexer {url:?} must be http:// on a loopback address, e.g. \
                         node_indexer = \"http://127.0.0.1:8230\" (the node serves it without TLS only there); \
                         remove node_indexer if the node is on another host"
                    );
                }
                Some(url)
            }
            (_, None) => None,
        };
        let node_rpc_ca = match (&backend, file.node_rpc_ca_file) {
            (BackendConfig::Lightwalletd(_), Some(_)) => {
                bail!(
                    "node_rpc_ca_file needs node_rpc: remove node_rpc_ca_file, or use node_rpc instead of lightwalletd"
                )
            }
            (_, Some(path)) => Some(NodeCa::load(&path)?),
            (_, None) => None,
        };
        let node_store = matches!(backend, BackendConfig::Node { .. }) && file.wallet_store.as_deref() != Some("sdk");
        let mining = crate::mining::MiningConfig::from_keys(
            crate::mining::MiningKeys {
                consolidate_min_notes: file.consolidate_min_notes,
                consolidate_max_fee_zat: file.consolidate_max_fee_zat,
                consolidate_idle_secs: file.consolidate_idle_secs,
                sweep_to: file.sweep_to,
                sweep_min_zat: file.sweep_min_zat,
            },
            chain.network(),
            node_store,
        )?;
        Ok(Self {
            mining,
            compact_blocks,
            node_indexer,
            node_rpc_ca,
            max_tx_bytes: file.max_tx_bytes.unwrap_or(crate::tx_size::DEFAULT_MAX_TX_BYTES),
            note_selection: match file.note_selection.as_deref() {
                None => crate::note_select::NoteSelection::default(),
                Some(s) => crate::note_select::NoteSelection::parse(s).ok_or_else(|| {
                    anyhow::anyhow!("note_selection must be \"best_fit\" or \"largest_first\", not {s:?}")
                })?,
            },
            shared_node_store: file.shared_node_store.unwrap_or(true),
            store_raw_all: match file.store_raw_txs.as_deref() {
                None | Some("own") => false,
                Some("all") => true,
                Some(other) => bail!("store_raw_txs must be \"own\" or \"all\", not {other:?}"),
            },
            listunspent_shielded: file.listunspent_shielded.unwrap_or(true),
            events_retention_days: match file.events_retention_days {
                Some(0) => bail!("events_retention_days must be at least 1 (remove it to keep every event)"),
                d => d,
            },
            sync_memory_low: match file.sync_memory.as_deref() {
                None | Some("auto") => None,
                Some("fast" | "default") => Some(false),
                Some("low") => Some(true),
                Some(other) => bail!("sync_memory must be \"auto\", \"fast\" or \"low\", not {other:?}"),
            },
            auth,
            health,
            proxy,
            voting_config,
            voting_ca,
            wallet_store_sdk: match file.wallet_store.as_deref() {
                None | Some("node" | "lean") => false,
                Some("sdk") => true,
                Some(other) => bail!("wallet_store must be \"node\" or \"sdk\", not {other:?}"),
            },
            sapling_params_dir,
            chain,
            datadir: datadir.join(chain.bitcoind_name()),
            backend,
            rpc_addr: SocketAddr::new(bind, file.rpcport.unwrap_or(chain.default_rpc_port())),
            rpc_credentials,
            sync_interval_secs: file.sync_interval_secs.unwrap_or(10).max(1),
            nu8_height: match (file.nu8_height, chain) {
                (Some(_), Chain::Main) => bail!(
                    "nu8_height is for Testnet only: Mainnet activates NU8 at the height the libraries define \
                     (3,685,000); remove it"
                ),
                (h, _) => h,
            },
            pq_shield_fee_rule: crate::lean_pq::shield_fee_rule(
                file.zakura_pq_shield_fees,
                file.pq_shield_fee_per_action_zat,
            )?,
            pq_gap_limit: match file.pq_gap_limit {
                None => crate::lean_pq::DEFAULT_GAP,
                Some(n) if (1..=1_000).contains(&n) => n,
                Some(n) => bail!("pq_gap_limit must be from 1 to 1000, not {n}"),
            },
            pq_profile: match file.pq_profile.as_deref() {
                None => zakura_pq_keys::PqProfile::HighVolume,
                Some(s) => crate::lean_pq::parse_profile(s)
                    .ok_or_else(|| anyhow::anyhow!("pq_profile must be \"custody\" or \"regular\", not {s:?}"))?,
            },
            note_pool: match (file.note_pool_target.unwrap_or(1), file.note_pool_min_zat) {
                (t @ 1..=100, m) => (
                    t as usize,
                    match m {
                        None => crate::tune::DEFAULT_NOTE_POOL_MIN_ZAT,
                        Some(m) if (10_000..=21_000_000 * 100_000_000).contains(&m) => m,
                        Some(m) => bail!(
                            "note_pool_min_zat {m} is out of range: set it between 10000 and 2100000000000000 \
                             zatoshis, or remove it for the default 500000"
                        ),
                    },
                ),
                (t, _) => bail!("note_pool_target {t} is out of range: set it between 1 and 100"),
            },
            deposit_gap_limit: file
                .deposit_gap_limit
                .unwrap_or(crate::wallet::DEFAULT_DEPOSIT_GAP_LIMIT)
                .clamp(10, 100_000),
            notify: {
                crate::notify::check_notify_networks(&file.notify_networks)?;
                let mut n = crate::notify::NotifyConfig {
                    webhook_url: file.webhook_url,
                    webhook_secret: file.webhook_secret,
                    include_memos: file.webhook_include_memos,
                    deposit_confirmations: file
                        .deposit_confirmations
                        .unwrap_or(crate::notify::DEFAULT_DEPOSIT_CONFIRMATIONS),
                    walletnotify: file.walletnotify,
                    wallet: None,
                    mempool_events: file.notify_mempool,
                    network: chain.bitcoind_name(),
                    suppressed_on: None,
                };
                n.validate()?;
                if !crate::notify::delivers_on(n.network, &file.notify_networks)
                    && (n.webhook_url.is_some() || n.walletnotify.is_some())
                {
                    n.webhook_url = None;
                    n.walletnotify = None;
                    n.suppressed_on = Some(n.network);
                }
                n
            },
        })
    }

    /// Whether the backend looks like the operator's own (loopback or private
    /// network). zipherd trusts its backend for deposits and chain state.
    pub fn backend_is_local(&self) -> bool {
        let url = self.backend.url();
        let host = url.split("://").nth(1).unwrap_or(url).split(['/', ':']).next().unwrap_or_default();
        if host == "localhost" || host.ends_with(".local") || host.ends_with(".internal") {
            return true;
        }
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private(),
            Ok(IpAddr::V6(v6)) => v6.is_loopback(),
            Err(_) => false,
        }
    }

    /// A wallet without a sealed seed tracks a viewing key only.
    pub fn is_watch_only(&self) -> bool {
        !self.seed_path().exists()
    }

    pub fn wallet_db_path(&self) -> PathBuf {
        self.datadir.join("wallet.sqlite")
    }

    pub fn seed_path(&self) -> PathBuf {
        self.datadir.join("seed.json")
    }

    /// zipherd's own state (idempotency keys, broadcast tracking).
    pub fn store_path(&self) -> PathBuf {
        self.datadir.join("zipherd.sqlite")
    }

    pub fn cookie_path(&self) -> PathBuf {
        self.datadir.join(".cookie")
    }
}

/// Split `user:password@` out of a URL: the URL without them, and
/// `user:password` (percent-decoded) if present.
pub(crate) fn split_url_credentials(url: &str) -> Result<(String, Option<String>)> {
    let mut parsed = reqwest::Url::parse(url).with_context(|| "node_rpc is not a valid URL".to_string())?;
    if parsed.username().is_empty() && parsed.password().is_none() {
        return Ok((url.to_string(), None));
    }
    let decode = |s: &str| -> Result<String> {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = h {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8(out).map_err(|_| anyhow::anyhow!("node_rpc credentials are not valid UTF-8"))
    };
    let creds = format!("{}:{}", decode(parsed.username())?, decode(parsed.password().unwrap_or_default())?);
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    Ok((parsed.to_string(), Some(creds)))
}

/// A file holding a secret must be readable by its owner only.
fn check_secret_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            bail!("{} is readable by other users (mode {:o}); run chmod 600 on it", path.display(), mode & 0o777);
        }
    }
    Ok(())
}

/// The config must not be writable by other users: anyone who can edit it
/// can set walletnotify or a webhook.
fn check_not_writable_by_others(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o022 != 0 {
            bail!("{} is writable by other users (mode {:o}); run chmod 600 on it", path.display(), mode & 0o777);
        }
    }
    Ok(())
}

impl FileConfig {
    /// Whether a secret is actually set (comments and unset keys do not count).
    fn holds_secrets(&self) -> bool {
        self.rpcpassword.is_some()
            || self.node_rpc_password.is_some()
            || self.webhook_secret.is_some()
            || !self.rpcauth.is_empty()
            || [&self.node_rpc, &self.lightwalletd, &self.compact_blocks, &self.node_indexer, &self.proxy]
                .into_iter()
                .flatten()
                .any(|u| url_has_credentials(u))
            || self.webhook_url.as_deref().is_some_and(|u| url_has_credentials(u) || url_has_query(u))
    }
}

/// `user:password@` (or just `user@`) in a URL or a `host:port` proxy value.
fn url_has_credentials(value: &str) -> bool {
    match reqwest::Url::parse(value) {
        Ok(u) if u.has_host() => !u.username().is_empty() || u.password().is_some(),
        // Not a URL with a host (e.g. `user:pass@host:9050`): any `@` may be
        // credentials.
        _ => value.contains('@'),
    }
}

/// Webhook receivers often take a token in the query string; treat any
/// query as one.
fn url_has_query(value: &str) -> bool {
    reqwest::Url::parse(value).map_or(value.contains('?'), |u| u.query().is_some_and(|q| !q.is_empty()))
}

/// A config that sets a secret must not be readable by other users.
fn check_secrets_private(path: &Path, file: &FileConfig) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 && file.holds_secrets() {
            bail!(
                "{} contains secrets but is readable by other users (mode {:o}); run chmod 600 on it",
                path.display(),
                mode & 0o777
            );
        }
    }
    #[cfg(not(unix))]
    let _ = (path, file);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(toml_text: &str) -> FileConfig {
        toml::from_str(toml_text).unwrap()
    }

    #[test]
    fn store_size_and_memory_settings() {
        let load = |extra: &str| Config::load_from(Path::new("/d"), file(extra), None, None);
        let c = load("").unwrap();
        assert!(!c.store_raw_all && c.events_retention_days.is_none() && c.sync_memory_low.is_none(), "defaults");
        assert!(c.listunspent_shielded, "listunspent lists shielded notes unless turned off");
        assert!(!load("listunspent_shielded = false").unwrap().listunspent_shielded);
        let c = load("store_raw_txs = \"all\"\nevents_retention_days = 90\nsync_memory = \"low\"").unwrap();
        assert!(c.store_raw_all && c.events_retention_days == Some(90) && c.sync_memory_low == Some(true));
        assert!(!load("store_raw_txs = \"own\"\nsync_memory = \"default\"").unwrap().store_raw_all);
        for (v, want) in [("auto", None), ("fast", Some(false)), ("default", Some(false)), ("low", Some(true))] {
            assert_eq!(load(&format!("sync_memory = \"{v}\"")).unwrap().sync_memory_low, want, "{v}");
        }
        for bad in ["store_raw_txs = \"some\"", "events_retention_days = 0", "sync_memory = \"tiny\""] {
            assert!(load(bad).is_err(), "{bad}");
        }
    }

    /// `node_rpc_ca_file`: read and checked when the config loads (so
    /// `zipherd config` and startup say what is wrong), only next to a node.
    #[test]
    fn node_rpc_ca_file_is_checked_when_loaded() {
        let load = |extra: &str| Config::load_from(Path::new("/d"), file(extra), None, None);
        assert!(load("").unwrap().node_rpc_ca.is_none());
        let ca = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/tls/ca.pem");
        let c = load(&format!("node_rpc_ca_file = {ca:?}")).unwrap();
        assert_eq!(c.node_rpc_ca.as_ref().unwrap().path, ca);
        assert_eq!(NodeCa::certificates(&c.node_rpc_ca.unwrap().pem).unwrap().len(), 1);

        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.pem");
        let e = format!("{:#}", load(&format!("node_rpc_ca_file = {missing:?}")).unwrap_err());
        assert!(e.contains("node_rpc_ca_file") && e.contains("cannot read"), "{e}");
        let junk = dir.path().join("junk.pem");
        std::fs::write(&junk, "not a certificate\n").unwrap();
        let e = format!("{:#}", load(&format!("node_rpc_ca_file = {junk:?}")).unwrap_err());
        assert!(e.contains("no certificate"), "{e}");
        let broken = dir.path().join("broken.pem");
        std::fs::write(&broken, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").unwrap();
        assert!(load(&format!("node_rpc_ca_file = {broken:?}")).is_err(), "a damaged certificate");
        let e = load(&format!("lightwalletd = \"https://x:443\"\nnode_rpc_ca_file = {ca:?}")).unwrap_err();
        assert!(format!("{e:#}").contains("needs node_rpc"), "{e:#}");
    }

    #[test]
    fn rpc_password_from_a_file_and_rpcauth_validation() {
        let dir = tempfile::tempdir().unwrap();
        let pw = dir.path().join("pw");
        std::fs::write(&pw, "a-long-enough-password\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o644)).unwrap();
            let t = format!("lightwalletd = \"https://x:443\"\nrpcuser = \"u\"\nrpcpassword_file = {:?}", pw);
            assert!(Config::load_from(Path::new("/d"), file(&t), None, None).is_err(), "readable password file");
            std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let t = format!("lightwalletd = \"https://x:443\"\nrpcuser = \"u\"\nrpcpassword_file = {:?}", pw);
        let c = Config::load_from(Path::new("/d"), file(&t), None, None).unwrap();
        assert_eq!(c.rpc_credentials, Some(("u".into(), "a-long-enough-password".into())));
        let both = format!("{t}\nrpcpassword = \"another-long-password\"");
        assert!(Config::load_from(Path::new("/d"), file(&both), None, None).is_err(), "one source only");
        let bad = "lightwalletd = \"https://x:443\"\nrpcauth = [\"nohash\"]";
        assert!(Config::load_from(Path::new("/d"), file(bad), None, None).is_err());
        let typo = "lightwalletd = \"https://x:443\"\nrpcallowedmethods = [\"getbalanse\"]";
        assert!(Config::load_from(Path::new("/d"), file(typo), None, None).is_err(), "unknown method names fail");
        let ok = "lightwalletd = \"https://x:443\"\nrpcallowedmethods = [\"getbalance\", \"getblockchaininfo\"]";
        assert_eq!(
            Config::load_from(Path::new("/d"), file(ok), None, None).unwrap().auth.allowed_methods.unwrap().len(),
            2
        );
    }

    #[test]
    fn health_endpoints_are_off_by_default_and_loopback_only() {
        let d = Path::new("/d");
        let c = Config::load_from(d, file("lightwalletd = \"https://x:443\""), None, None).unwrap();
        assert!(c.health.is_none());
        let c = Config::load_from(d, file("lightwalletd = \"https://x:443\"\nhealth_port = 9000"), None, None).unwrap();
        let h = c.health.unwrap();
        assert_eq!(h.addr, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(h.readiness, crate::health::Readiness::Synced);
        assert_eq!(h.max_scan_lag, 2);
        let t = "lightwalletd = \"https://x:443\"\nhealth_port = 9000\nhealth_bind = \"0.0.0.0\"";
        assert!(Config::load_from(d, file(t), None, None).is_err());
        let t = "lightwalletd = \"https://x:443\"\nhealth_port = 9000\nreadiness = \"soon\"";
        assert!(Config::load_from(d, file(t), None, None).is_err());
        let t = "lightwalletd = \"https://x:443\"\nhealth_port = 9000\nreadiness = \"connected\"\nmax_scan_lag = 5";
        let h = Config::load_from(d, file(t), None, None).unwrap().health.unwrap();
        assert_eq!((h.readiness, h.max_scan_lag), (crate::health::Readiness::Connected, 5));
    }

    #[test]
    fn defaults_to_mainnet_loopback_cookie_auth() {
        let c = Config::load_from(Path::new("/d"), file("lightwalletd = \"https://x:443\""), None, None).unwrap();
        assert_eq!(c.chain, Chain::Main);
        assert_eq!(c.rpc_addr, "127.0.0.1:8282".parse().unwrap());
        assert!(c.rpc_credentials.is_none());
        assert_eq!(c.datadir, Path::new("/d/main"));
    }

    /// `nu8_height` pins a test network's fork; Mainnet's height is Common's.
    #[test]
    fn nu8_height_is_refused_on_mainnet() {
        let load = |t: &str| Config::load_from(Path::new("/d"), file(t), None, None);
        let e = load("nu8_height = 3685000").unwrap_err().to_string();
        assert!(e.contains("Testnet only"), "{e}");
        let c = load("chain = \"test\"\nnu8_height = 4720144").unwrap();
        assert_eq!(c.nu8_height, Some(4_720_144));
    }

    /// A self-hosted voting config is for test networks; mainnet keeps the
    /// built-in pin.
    #[test]
    fn voting_config_is_refused_on_mainnet_and_must_be_pinned() {
        let load = |t: &str| Config::load_from(Path::new("/d"), file(t), None, None);
        let pinned = format!("https://127.0.0.1:8443/static.json?checksum=sha256:{}", "ab".repeat(32));
        let e = load(&format!("voting_config = {pinned:?}")).unwrap_err().to_string();
        assert!(e.contains("testnet and regtest only"), "{e}");
        let c = load(&format!("chain = \"test\"\nvoting_config = {pinned:?}")).unwrap();
        assert_eq!(c.voting_config.as_deref(), Some(pinned.as_str()));
        assert!(load("").unwrap().voting_config.is_none());
        assert!(load("chain = \"test\"\nvoting_config = \"https://127.0.0.1:8443/static.json\"").is_err(), "no pin");
        let ca = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/tls/ca.pem");
        assert!(
            load(&format!("voting_ca_file = {ca:?}")).unwrap_err().to_string().contains("testnet and regtest only")
        );
        assert!(load(&format!("chain = \"test\"\nvoting_ca_file = {ca:?}")).unwrap().voting_ca.is_some());
    }

    #[test]
    fn node_indexer_is_loopback_http_next_to_a_node() {
        let load = |t: &str| Config::load_from(Path::new("/d"), file(t), None, None);
        assert!(load("").unwrap().node_indexer.is_none());
        for ok in ["http://127.0.0.1:8230", "http://localhost:8230", "http://[::1]:8230"] {
            let c = load(&format!("node_indexer = \"{ok}\"")).unwrap();
            assert_eq!(c.node_indexer.as_deref(), Some(ok));
        }
        for bad in ["http://10.0.0.5:8230", "https://127.0.0.1:8230", "http://node.example:8230", "127.0.0.1:8230"] {
            assert!(load(&format!("node_indexer = \"{bad}\"")).is_err(), "{bad}");
        }
        let lwd = "lightwalletd = \"https://x:443\"\nnode_indexer = \"http://127.0.0.1:8230\"";
        assert!(load(lwd).is_err());
    }

    #[test]
    fn note_pool_and_compact_blocks_settings() {
        let load = |t: &str| Config::load_from(Path::new("/d"), file(t), None, None);
        let c = load("").unwrap();
        assert_eq!(c.note_pool, (1, crate::tune::DEFAULT_NOTE_POOL_MIN_ZAT));
        assert!(c.compact_blocks.is_none());
        let c = load("note_pool_target = 20\nnote_pool_min_zat = 1000000\ncompact_blocks = \"http://127.0.0.1:9067\"")
            .unwrap();
        assert_eq!(c.note_pool, (20, 1_000_000));
        assert_eq!(c.compact_blocks.as_deref(), Some("http://127.0.0.1:9067"));
        for bad in ["note_pool_target = 0", "note_pool_target = 101", "note_pool_min_zat = 5"] {
            assert!(load(bad).is_err(), "{bad} should be refused");
        }
        // With lightwalletd every block already comes from it.
        assert!(load("lightwalletd = \"https://x:443\"\ncompact_blocks = \"http://127.0.0.1:9067\"").is_err());
    }

    #[test]
    fn rejects_remote_bind_without_opt_in() {
        let f = file("lightwalletd = \"https://x:443\"\nrpcbind = \"0.0.0.0\"");
        assert!(Config::load_from(Path::new("/d"), f, None, None).is_err());
    }

    #[test]
    fn rejects_weak_or_partial_credentials() {
        for t in [
            "rpcuser = \"u\"\nrpcpassword = \"\"",
            "rpcuser = \"u\"\nrpcpassword = \"short\"",
            "rpcuser = \"u\"",
            "rpcpassword = \"0123456789abcdef\"",
        ] {
            let f = file(&format!("lightwalletd = \"https://x:443\"\n{t}"));
            assert!(Config::load_from(Path::new("/d"), f, None, None).is_err(), "{t}");
        }
    }

    #[test]
    fn post_quantum_defaults_and_bounds() {
        let load = |extra: &str| {
            Config::load_from(
                Path::new("/d"),
                file(&format!("node_rpc = \"http://127.0.0.1:1\"\n{extra}")),
                Some(Chain::Test),
                None,
            )
        };
        let c = load("").unwrap();
        assert_eq!(c.pq_profile, zakura_pq_keys::PqProfile::HighVolume, "custody (unpruned) by default");
        assert_eq!(c.pq_gap_limit, 20);
        assert_eq!(c.pq_shield_fee_rule.marginal_fee().into_u64(), 5_000);
        let inputs = load("zakura_pq_shield_fees = true").unwrap().pq_shield_fee_rule;
        assert_eq!(inputs.marginal_fee().into_u64(), 5_000);
        let rate = load("pq_shield_fee_per_action_zat = 400").unwrap().pq_shield_fee_rule;
        assert_eq!(rate.marginal_fee().into_u64(), 400);
        let both = load("zakura_pq_shield_fees = true\npq_shield_fee_per_action_zat = 750").unwrap().pq_shield_fee_rule;
        assert_eq!(both.marginal_fee().into_u64(), 750);
        assert!(load("pq_shield_fee_per_action_zat = 0").is_err());
        assert!(load("pq_shield_fee_per_action_zat = 5000").is_ok());
        let e = load("pq_shield_fee_per_action_zat = 5001").err().unwrap().to_string();
        assert!(e.contains("1 to 5000"), "{e}");
        assert_eq!(load("pq_profile = \"regular\"").unwrap().pq_profile, zakura_pq_keys::PqProfile::Regular);
        assert_eq!(load("pq_gap_limit = 5").unwrap().pq_gap_limit, 5);
        assert!(load("pq_gap_limit = 0").is_err());
        assert!(load("pq_gap_limit = 1001").is_err());
        assert!(load("pq_profile = \"fast\"").is_err());
    }

    #[test]
    fn backend_locality() {
        let mk = |u: &str| {
            Config::load_from(Path::new("/d"), FileConfig::default(), Some(Chain::Test), Some(u.into())).unwrap()
        };
        assert!(mk("http://127.0.0.1:9067").backend_is_local());
        assert!(mk("http://localhost:9067").backend_is_local());
        assert!(mk("http://10.0.0.5:9067").backend_is_local());
        assert!(!mk("https://testnet.zec.rocks:443").backend_is_local());
        assert_eq!(mk("http://localhost:1").deposit_gap_limit, 1_000);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_world_readable_password_config() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("zipherd.toml");
        std::fs::write(
            &p,
            "lightwalletd = \"http://localhost:1\"\nrpcuser = \"u\"\nrpcpassword = \"0123456789abcdef\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Config::load(dir.path(), None, None, None).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Config::load(dir.path(), None, None, None).is_ok());
        // Writable by others is refused even without secrets in it (walletnotify could be added).
        std::fs::write(&p, "lightwalletd = \"http://localhost:1\"\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(Config::load(dir.path(), None, None, None).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Config::load(dir.path(), None, None, None).is_ok());
    }

    /// Only secrets actually set count: the commented example (which names
    /// every secret key in comments) may be group/world-readable.
    #[cfg(unix)]
    #[test]
    fn readable_config_is_refused_only_for_secrets_actually_set() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("zipherd.toml");
        let example = crate::config_doc::example_toml(crate::config_doc::Required::Set(Chain::Main));
        let write = |text: &str| {
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        };
        write(&example);
        assert!(Config::load(dir.path(), None, None, None).is_ok(), "the example at mode 644");
        let (rpcauth, _) = crate::auth::generate("w", Some("watch-password-long-enough")).unwrap();
        for secret in [
            "rpcuser = \"u\"\nrpcpassword = \"0123456789abcdef\"".to_string(),
            "node_rpc_user = \"u\"\nnode_rpc_password = \"p\"".to_string(),
            "webhook_url = \"https://h.example/x\"\nwebhook_secret = \"0123456789abcdef0123456789abcdef\"".to_string(),
            format!("rpcauth = [\"{rpcauth}\"]"),
            // Credentials inside URLs, and a webhook token in the query string.
            "node_rpc = \"http://u:p@127.0.0.1:8232\"".to_string(),
            "lightwalletd = \"https://u:p@l.example:443\"".to_string(),
            "compact_blocks = \"http://u:p@127.0.0.1:9067\"".to_string(),
            "node_indexer = \"http://u:p@127.0.0.1:8230\"".to_string(),
            "proxy = \"socks5h://u:p@127.0.0.1:9050\"".to_string(),
            "proxy = \"u:p@127.0.0.1:9050\"".to_string(),
            "webhook_url = \"https://u:p@h.example/x\"\nwebhook_secret = \"0123456789abcdef0123456789abcdef\""
                .to_string(),
            "webhook_url = \"https://h.example/x?token=abc\"".to_string(),
        ] {
            // Set uncommented in front of the example, replacing the example's
            // own line for that key if it has one.
            let mut keys: Vec<String> =
                secret.lines().filter_map(|l| l.split_once(" = ")).map(|(k, _)| format!("{k} = ")).collect();
            if secret.starts_with("lightwalletd") {
                keys.push("node_rpc = ".into()); // one backend only
            }
            let rest: String = example
                .lines()
                .filter(|l| !keys.iter().any(|k| l.starts_with(k.as_str())))
                .map(|l| format!("{l}\n"))
                .collect();
            write(&format!("{secret}\n{rest}"));
            let e = format!("{:#}", Config::load(dir.path(), None, None, None).expect_err(&secret));
            assert!(e.contains("contains secrets") && e.contains("chmod 600"), "{e}");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            match Config::load(dir.path(), None, None, None) {
                Ok(_) => {}
                // zipherd takes no proxy credentials: past the permission
                // check, the proxy setting itself is refused.
                Err(e) if secret.starts_with("proxy") => assert!(format!("{e:#}").contains("invalid proxy"), "{e:#}"),
                // The query token alone trips the permission check; a working
                // webhook also needs webhook_secret.
                Err(e) if secret.contains("?token=") => {
                    assert!(format!("{e:#}").contains("webhook_secret must be set"), "{e:#}")
                }
                Err(e) => panic!("{secret} at mode 600: {e:#}"),
            }
        }
    }

    #[test]
    fn credentials_in_the_node_url_never_stay_in_it() {
        let t = "node_rpc = \"http://alice:p%40ss@10.0.0.5:8232/\"";
        let c = Config::load_from(Path::new("/d"), file(t), None, None).unwrap();
        assert_eq!(
            c.backend,
            BackendConfig::Node {
                url: "http://10.0.0.5:8232/".into(),
                cookie: None,
                user_password: Some("alice:p@ss".into())
            }
        );
        let both = format!("{t}\nnode_rpc_user = \"a\"\nnode_rpc_password = \"b\"");
        assert!(Config::load_from(Path::new("/d"), file(&both), None, None).is_err());
        let plain = "node_rpc = \"http://10.0.0.5:8232\"";
        let c = Config::load_from(Path::new("/d"), file(plain), None, None).unwrap();
        assert!(
            matches!(c.backend, BackendConfig::Node { ref url, user_password: None, .. } if url == "http://10.0.0.5:8232")
        );
    }

    #[test]
    fn node_is_the_default_backend() {
        let c = Config::load_from(Path::new("/d"), FileConfig::default(), Some(Chain::Test), None).unwrap();
        assert_eq!(
            c.backend,
            BackendConfig::Node { url: "http://127.0.0.1:18232".into(), cookie: None, user_password: None }
        );
        let c = Config::load_from(Path::new("/d"), FileConfig::default(), None, None).unwrap();
        assert_eq!(c.backend.url(), "http://127.0.0.1:8232");
        assert!(
            Config::load_from(
                Path::new("/d"),
                file("node_rpc = \"http://n:1\"\nlightwalletd = \"https://l:1\""),
                None,
                None
            )
            .is_err()
        );
        assert!(Config::load_from(Path::new("/d"), file("node_rpc_user = \"u\""), None, None).is_err());
        let c = Config::load_from(
            Path::new("/d"),
            file("node_rpc = \"http://10.0.0.2:8232\"\nnode_rpc_cookie = \"/var/lib/zakura/.cookie\""),
            None,
            None,
        )
        .unwrap();
        assert!(matches!(c.backend, BackendConfig::Node { cookie: Some(_), .. }));
    }

    /// Each refusal names the key to change.
    #[test]
    fn refusals_name_the_fix() {
        let err = |t: &str| format!("{:#}", Config::load_from(Path::new("/d"), file(t), None, None).expect_err(t));
        let lwd = "lightwalletd = \"https://x:443\"\n";
        for (t, wants) in [
            (
                "node_rpc = \"http://n:1\"\nlightwalletd = \"https://l:1\"",
                &["remove one", "node_rpc", "lightwalletd"][..],
            ),
            (
                "node_rpc = \"http://a:b@n:1\"\nnode_rpc_user = \"a\"\nnode_rpc_password = \"b\"",
                &["remove the user:password@ part from node_rpc", "remove node_rpc_user"],
            ),
            (
                "node_rpc_user = \"a\"\nnode_rpc_password = \"b\"\nnode_rpc_cookie = \"/c\"",
                &["node_rpc_cookie", "remove one"],
            ),
            (&format!("{lwd}rpcuser = \"u\"\nrpcpassword = \"short\""), &["at least 16 characters", "rpcpassword"]),
            (&format!("{lwd}rpcuser = \"u\""), &["set both rpcuser and an RPC password", "rpcpassword_file"]),
            (
                &format!("{lwd}compact_blocks = \"http://127.0.0.1:9067\""),
                &["remove compact_blocks", "use node_rpc instead of lightwalletd"],
            ),
            (
                &format!("{lwd}node_indexer = \"http://127.0.0.1:8230\""),
                &["remove node_indexer", "use node_rpc instead of lightwalletd"],
            ),
            (
                "node_indexer = \"https://127.0.0.1:8230\"",
                &["node_indexer = \"http://127.0.0.1:8230\"", "remove node_indexer"],
            ),
            ("node_indexer = \"not a url\"", &["node_indexer", "http://127.0.0.1:8230"]),
            ("note_pool_min_zat = 5", &["note_pool_min_zat", "between 10000 and", "zatoshis"]),
            ("note_pool_target = 0", &["note_pool_target", "between 1 and 100"]),
            (
                &format!("{lwd}rpcuser = \"u\"\nrpcpassword = \"0123456789abcdef\"\nrpcpassword_file = \"/p\""),
                &["keep one of rpcpassword, rpcpassword_file or ZIPHERD_RPC_PASSWORD"],
            ),
        ] {
            let e = err(t);
            for w in wants {
                assert!(e.contains(w), "{t:?}: {e:?} should mention {w:?}");
            }
        }
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(toml::from_str::<FileConfig>("rpcpasword = \"x\"").is_err());
    }

    #[test]
    fn testnet_override_changes_port_and_dir() {
        let c =
            Config::load_from(Path::new("/d"), FileConfig::default(), Some(Chain::Test), Some("https://t:443".into()))
                .unwrap();
        assert_eq!(c.rpc_addr.port(), 18282);
        assert_eq!(c.datadir, Path::new("/d/test"));
    }

    #[test]
    fn test_networks_notify_only_when_opted_in() {
        let hook = "webhook_url = \"https://h.example/x\"\nwebhook_secret = \"0123456789abcdef0123456789abcdef\"\n\
                    walletnotify = \"/bin/notify %s\"\n";
        let load = |extra: &str, chain: Option<Chain>| {
            Config::load_from(Path::new("/d"), file(&format!("{hook}{extra}")), chain, None).unwrap().notify
        };
        // Mainnet: unchanged, whatever notify_networks says.
        for extra in ["", "notify_networks = [\"test\"]"] {
            let n = load(extra, None);
            assert!(n.webhook_url.is_some() && n.walletnotify.is_some() && n.suppressed_on.is_none());
            assert_eq!(n.network, "main");
        }
        // Testnet and regtest: off unless listed.
        for (chain, name) in [(Chain::Test, "test"), (Chain::regtest_default(), "regtest")] {
            let n = load("", Some(chain));
            assert!(n.webhook_url.is_none() && n.walletnotify.is_none(), "{name}");
            assert_eq!((n.network, n.suppressed_on), (name, Some(name)));
            let n = load(&format!("notify_networks = [\"{name}\"]"), Some(chain));
            assert!(n.webhook_url.is_some() && n.walletnotify.is_some() && n.suppressed_on.is_none(), "{name}");
        }
        let n = load("notify_networks = [\"test\"]", Some(Chain::regtest_default()));
        assert!(n.webhook_url.is_none(), "opting in testnet does not opt in regtest");
        // Nothing configured: nothing suppressed.
        let n = Config::load_from(Path::new("/d"), file(""), Some(Chain::Test), None).unwrap().notify;
        assert!(n.suppressed_on.is_none());
        let e = Config::load_from(Path::new("/d"), file("notify_networks = [\"testnet\"]"), None, None).unwrap_err();
        assert!(e.to_string().contains("notify_networks"), "{e}");
    }

    #[test]
    fn regtest_is_chosen_only_by_name() {
        use zcash_protocol::consensus::{NetworkType, NetworkUpgrade, Parameters};
        let load = |t: &str, flag: Option<Chain>| Config::load_from(Path::new("/d"), file(t), flag, None);
        // Never implicitly: no flag and no `chain` is Mainnet, even with a `[regtest]` table.
        assert_eq!(load("", None).unwrap().chain, Chain::Main);
        assert_eq!(load("[regtest]\nnu5 = 1", None).unwrap().chain, Chain::Main);
        assert_eq!(load("chain = \"test\"\n[regtest]\nnu5 = 1", None).unwrap().chain, Chain::Test);
        // The flag or `chain = "regtest"`: its own port, data directory and default node.
        for c in [load("", Some(Chain::regtest_default())).unwrap(), load("chain = \"regtest\"", None).unwrap()] {
            assert!(c.chain.is_regtest());
            assert_eq!(c.chain.network().network_type(), NetworkType::Regtest);
            assert_eq!(c.datadir, Path::new("/d/regtest"));
            assert_eq!(c.rpc_addr.port(), 18382);
            assert_eq!(c.backend.url(), "http://127.0.0.1:18232");
            assert_eq!(c.chain.flag(), " --regtest");
            // No table: every upgrade from height 1.
            assert_eq!(c.chain.network().activation_height(NetworkUpgrade::Nu7).map(u32::from), Some(1));
        }
        // `--testnet` wins over a file's `chain = "regtest"`, as over "main".
        assert_eq!(load("chain = \"regtest\"", Some(Chain::Test)).unwrap().chain, Chain::Test);
        // The table sets the heights; only the upgrades listed are active.
        let c = load("chain = \"regtest\"\n[regtest]\noverwinter = 1\nsapling = 1\nblossom = 1\nheartwood = 1\ncanopy = 1\nnu5 = 5", None)
            .unwrap();
        let n = c.chain.network();
        assert_eq!(n.activation_height(NetworkUpgrade::Nu5).map(u32::from), Some(5));
        assert_eq!(n.activation_height(NetworkUpgrade::Nu6), None);
        // Refused: bad heights, unknown upgrades, unknown chains, lightwalletd.
        assert!(load("chain = \"regtest\"\n[regtest]\nnu5 = 0", None).is_err());
        assert!(toml::from_str::<FileConfig>("[regtest]\nnu9 = 1").is_err());
        assert!(toml::from_str::<FileConfig>("chain = \"regnet\"").is_err());
        assert!(toml::from_str::<FileConfig>("chain = \"Regtest\"").is_err());
        let e = load("chain = \"regtest\"\nlightwalletd = \"https://l:443\"", None).unwrap_err().to_string();
        assert!(e.contains("regtest needs node_rpc"), "{e}");
    }
}
