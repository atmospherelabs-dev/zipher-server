//! Configuration: `<datadir>/zipherd.toml`, overridden by command-line flags.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::net::Network;
use anyhow::{Context, Result, bail};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Chain {
    Main,
    Test,
}

impl Chain {
    pub fn network(self) -> Network {
        match self {
            Chain::Main => Network::MainNetwork,
            Chain::Test => Network::TestNetwork,
        }
    }

    /// Name used by Bitcoin Core's `getblockchaininfo.chain`.
    pub fn bitcoind_name(self) -> &'static str {
        match self {
            Chain::Main => "main",
            Chain::Test => "test",
        }
    }

    fn default_rpc_port(self) -> u16 {
        match self {
            Chain::Main => 8282,
            Chain::Test => 18282,
        }
    }
}

/// Keys accepted in `zipherd.toml`. Every key is optional.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub chain: Option<Chain>,
    /// Zakura or Zebra JSON-RPC endpoint (the default backend). Default
    /// `http://127.0.0.1:8232` (mainnet) or `http://127.0.0.1:18232` (testnet).
    pub node_rpc: Option<String>,
    /// Path to the node's `.cookie` file for RPC authentication.
    pub node_rpc_cookie: Option<PathBuf>,
    pub node_rpc_user: Option<String>,
    pub node_rpc_password: Option<String>,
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
    /// (Zakura `indexer_listen_addr`, loopback only). Raw blocks then come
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
    /// External signer for Bonsai keys registered with `zipherd_pqimportkey`:
    /// `http://127.0.0.1:PORT` (plain http on loopback only), or `https://…`
    /// with `pq_external_signer_ca`.
    pub pq_external_signer: Option<String>,
    /// PEM certificate of the CA that issued an https external signer's
    /// certificate (the system roots are not trusted for it).
    pub pq_external_signer_ca: Option<PathBuf>,
    /// File holding a bearer token for the external signer (mode 600).
    pub pq_external_signer_token_file: Option<PathBuf>,
    /// Seconds the external signer has to answer (default 120, at most 600).
    pub pq_external_signer_timeout_secs: Option<u64>,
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
    /// Also emit `deposit.pending`/`deposit.dropped` for mempool deposits (default false).
    #[serde(default)]
    pub notify_mempool: bool,
    /// Directory of the Sapling parameters (default: zcashd's `~/.zcash-params`).
    pub sapling_params_dir: Option<PathBuf>,
    /// Largest transaction a send may build, in bytes (default 250000, what
    /// nodes relay; 0 turns the check off). Checked before proving.
    pub max_tx_bytes: Option<usize>,
    /// Named wallets keep their accounts in the default wallet's node store
    /// and share its scan (default true). False gives each new named wallet a
    /// store and a scan of its own, as before.
    pub shared_node_store: Option<bool>,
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
    /// `pq_external_signer` and its options, validated.
    pub pq_external_signer: Option<crate::pq_signer::ExternalSignerConfig>,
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
    /// Keep the SDK store next to a node (`wallet_store = "sdk"`); the default
    /// there is the lean store.
    pub wallet_store_sdk: bool,
    pub health: Option<crate::health::HealthConfig>,
    pub max_tx_bytes: usize,
    pub shared_node_store: bool,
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
            check_private(&path)?;
            let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?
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
        let chain = chain_override.or(file.chain).unwrap_or(Chain::Main);
        let lightwalletd = lwd_override.or(file.lightwalletd);
        let backend = match (file.node_rpc, lightwalletd) {
            (Some(_), Some(_)) => bail!("set either node_rpc or lightwalletd, not both"),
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
                        bail!("node_rpc carries credentials and node_rpc_user/node_rpc_password are set: use one")
                    }
                    _ => bail!("set both node_rpc_user and node_rpc_password, or neither"),
                };
                if user_password.is_some() && file.node_rpc_cookie.is_some() {
                    bail!("set node_rpc_cookie or node_rpc_user/node_rpc_password, not both");
                }
                BackendConfig::Node {
                    url: node.unwrap_or_else(|| {
                        format!("http://127.0.0.1:{}", if chain == Chain::Main { 8232 } else { 18232 })
                    }),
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
            _ => bail!("set the RPC password one way: rpcpassword, rpcpassword_file or ZIPHERD_RPC_PASSWORD"),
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
                    bail!("rpcuser must be set and rpcpassword must be at least 16 characters");
                }
                Some((user, password))
            }
            _ => bail!("set both rpcuser and rpcpassword, or neither (cookie authentication)"),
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
        let compact_blocks = match (&backend, file.compact_blocks) {
            (BackendConfig::Lightwalletd(_), Some(_)) => {
                bail!("compact_blocks goes with node_rpc; with lightwalletd every block already comes from it")
            }
            (_, c) => c,
        };
        let node_indexer = match (&backend, file.node_indexer) {
            (BackendConfig::Lightwalletd(_), Some(_)) => bail!("node_indexer goes with node_rpc"),
            (_, Some(url)) => {
                let parsed = reqwest::Url::parse(&url).with_context(|| format!("invalid node_indexer URL {url}"))?;
                if parsed.scheme() != "http" || !parsed.host_str().is_some_and(crate::proxy::is_loopback) {
                    bail!(
                        "node_indexer must be http:// on a loopback address (the node serves it without TLS only there)"
                    );
                }
                Some(url)
            }
            (_, None) => None,
        };
        Ok(Self {
            compact_blocks,
            node_indexer,
            max_tx_bytes: file.max_tx_bytes.unwrap_or(crate::tx_size::DEFAULT_MAX_TX_BYTES),
            shared_node_store: file.shared_node_store.unwrap_or(true),
            auth,
            health,
            proxy,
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
            nu8_height: file.nu8_height,
            pq_gap_limit: match file.pq_gap_limit {
                None => crate::lean_pq::DEFAULT_GAP,
                Some(n) if (1..=1_000).contains(&n) => n,
                Some(n) => bail!("pq_gap_limit must be from 1 to 1000, not {n}"),
            },
            pq_external_signer: crate::pq_signer::ExternalSignerConfig::from_file(
                file.pq_external_signer.as_deref(),
                file.pq_external_signer_ca.as_deref(),
                file.pq_external_signer_token_file.as_deref(),
                file.pq_external_signer_timeout_secs,
            )?,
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
                        Some(m) => bail!("note_pool_min_zat {m} is out of range (10,000 to 21,000,000 ZEC)"),
                    },
                ),
                (t, _) => bail!("note_pool_target {t} is out of range (1 to 100)"),
            },
            deposit_gap_limit: file
                .deposit_gap_limit
                .unwrap_or(crate::wallet::DEFAULT_DEPOSIT_GAP_LIMIT)
                .clamp(10, 100_000),
            notify: {
                let n = crate::notify::NotifyConfig {
                    webhook_url: file.webhook_url,
                    webhook_secret: file.webhook_secret,
                    include_memos: file.webhook_include_memos,
                    deposit_confirmations: file
                        .deposit_confirmations
                        .unwrap_or(crate::notify::DEFAULT_DEPOSIT_CONFIRMATIONS),
                    walletnotify: file.walletnotify,
                    wallet: None,
                    mempool_events: file.notify_mempool,
                };
                n.validate()?;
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
fn split_url_credentials(url: &str) -> Result<(String, Option<String>)> {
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
pub(crate) fn check_secret_file(path: &Path) -> Result<()> {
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

/// The config must not be writable by other users, nor readable when it holds a secret.
fn check_private(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        // Anyone who can edit the config can set walletnotify or a webhook.
        if mode & 0o022 != 0 {
            bail!("{} is writable by other users (mode {:o}); run chmod 600 on it", path.display(), mode & 0o777);
        }
        if mode & 0o077 != 0 {
            let text = std::fs::read_to_string(path).unwrap_or_default();
            if text.contains("rpcpassword") || text.contains("webhook_secret") || text.contains("node_rpc_password") {
                bail!(
                    "{} contains secrets but is readable by other users (mode {:o}); run chmod 600 on it",
                    path.display(),
                    mode & 0o777
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(toml_text: &str) -> FileConfig {
        toml::from_str(toml_text).unwrap()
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
        assert_eq!(load("pq_profile = \"regular\"").unwrap().pq_profile, zakura_pq_keys::PqProfile::Regular);
        assert_eq!(load("pq_gap_limit = 5").unwrap().pq_gap_limit, 5);
        assert!(load("pq_gap_limit = 0").is_err());
        assert!(load("pq_gap_limit = 1001").is_err());
        // External signer: off by default; loopback http, or https with a CA.
        assert!(c.pq_external_signer.is_none());
        let s = load("pq_external_signer = \"http://127.0.0.1:18299\"").unwrap().pq_external_signer.unwrap();
        assert_eq!(s.sign_url(), "http://127.0.0.1:18299/v1/sign");
        let e = load("pq_external_signer = \"http://signer.example:18299\"").unwrap_err().to_string();
        assert!(e.contains("loopback"), "{e}");
        let e = load("pq_external_signer = \"https://signer.example\"").unwrap_err().to_string();
        assert!(e.contains("pq_external_signer_ca"), "{e}");
        assert!(load("pq_external_signer_timeout_secs = 30").is_err(), "an option without the signer");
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
}
