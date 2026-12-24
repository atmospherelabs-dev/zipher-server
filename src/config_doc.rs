//! The documented settings: one table that drives the commented example
//! `zipherd.toml` (`zipherd example-config`, and the file `zipherd init`
//! writes), `docs/config.md`, and `zipherd config` (the settings in effect
//! and where each comes from). Tests keep the table, `FileConfig` and the
//! docs in step.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::config::{BackendConfig, Chain, Config};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// Decide these for every install.
    Required,
    /// Often changed.
    Common,
    /// Leave alone unless you know why.
    Expert,
}

impl Tier {
    fn name(self) -> &'static str {
        match self {
            Tier::Required => "required",
            Tier::Common => "common",
            Tier::Expert => "expert",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    NetworkNode,
    BlockSource,
    Sync,
    Wallets,
    DepositAddresses,
    Sending,
    Mining,
    DepositsEvents,
    RpcAccess,
    Health,
}

impl Group {
    const ALL: [Group; 10] = [
        Group::NetworkNode,
        Group::BlockSource,
        Group::Sync,
        Group::Wallets,
        Group::DepositAddresses,
        Group::Sending,
        Group::Mining,
        Group::DepositsEvents,
        Group::RpcAccess,
        Group::Health,
    ];

    fn title(self) -> &'static str {
        match self {
            Group::NetworkNode => "Network and node",
            Group::BlockSource => "Block source",
            Group::Sync => "Sync",
            Group::Wallets => "Wallets",
            Group::DepositAddresses => "Deposit addresses",
            Group::Sending => "Sending",
            Group::Mining => "Mining (opt-in automation, default wallet, node store)",
            Group::DepositsEvents => "Deposits and events",
            Group::RpcAccess => "RPC access",
            Group::Health => "Health",
        }
    }
}

/// One `zipherd.toml` key.
pub struct Key {
    pub name: &'static str,
    pub group: Group,
    pub tier: Tier,
    /// The value (TOML) used when the key is absent, on mainnet; `None` when
    /// absent means off or unset.
    pub default: Option<&'static str>,
    /// A TOML value shown on the commented line of a key without a default.
    pub example: &'static str,
    /// Printed as `(set)` / `(not set)` by `zipherd config`, never its value.
    pub secret: bool,
    /// When to change it, in one line.
    pub help: &'static str,
}

const fn key(
    name: &'static str,
    group: Group,
    tier: Tier,
    default: Option<&'static str>,
    example: &'static str,
    help: &'static str,
) -> Key {
    Key { name, group, tier, default, example, secret: false, help }
}

const fn secret(name: &'static str, group: Group, tier: Tier, example: &'static str, help: &'static str) -> Key {
    Key { name, group, tier, default: None, example, secret: true, help }
}

use Group::*;
use Tier::*;

/// Every key `zipherd.toml` accepts, in the order the example shows them.
pub const KEYS: &[Key] = &[
    key(
        "chain",
        NetworkNode,
        Required,
        Some("\"main\""),
        "",
        "Which network: \"main\", \"test\" or \"regtest\" (a local test node). Change it for testnet (the \
         --testnet flag also does) or regtest (--regtest).",
    ),
    key(
        "regtest",
        NetworkNode,
        Expert,
        None,
        "{ overwinter = 1, sapling = 1, blossom = 1, heartwood = 1, canopy = 1, nu5 = 1, nu6 = 1, nu6_1 = 1, \
         nu6_2 = 1, nu6_3 = 1, nu7 = 1, nu8 = 1 }",
        "Regtest only: upgrade activation heights, the same as the node's (checked at startup); only the \
         upgrades listed are active. Unset: every upgrade from height 1.",
    ),
    key(
        "node_rpc",
        NetworkNode,
        Required,
        Some("\"http://127.0.0.1:8232\""),
        "",
        "Your Zakura or Zebra node's JSON-RPC. Change it when the node is on another host or port \
         (testnet default: port 18232). Mainnet from NU8 (height 3,685,000) needs Zakura v1.10.0 or later; \
         Zakura 1.9.x stops following Mainnet at 3,678,627.",
    ),
    Key {
        secret: true,
        ..key(
            "node_rpc_cookie",
            NetworkNode,
            Common,
            None,
            "\"/path/to/node/.cookie\"",
            "Set when the node uses cookie authentication: the path of its .cookie file.",
        )
    },
    key(
        "node_rpc_user",
        NetworkNode,
        Common,
        None,
        "\"zipherd\"",
        "Set, with node_rpc_password, when the node uses a fixed RPC login instead of a cookie.",
    ),
    secret("node_rpc_password", NetworkNode, Common, "\"node-rpc-password\"", "Password for node_rpc_user."),
    key(
        "node_rpc_ca_file",
        NetworkNode,
        Expert,
        None,
        "\"/etc/zipherd/node-ca.pem\"",
        "Set when the node's https endpoint uses a certificate from a private CA: a PEM file of CA certificates \
         trusted in addition to the default roots, for node_rpc, compact_blocks and node_indexer. Checked at startup and by \
         `zipherd config`.",
    ),
    key(
        "lightwalletd",
        NetworkNode,
        Expert,
        None,
        "\"https://lightwalletd.example:443\"",
        "Set only to use a lightwalletd-compatible gRPC server instead of a node (a fallback; not with node_rpc).",
    ),
    key(
        "proxy",
        NetworkNode,
        Expert,
        None,
        "\"127.0.0.1:9050\"",
        "Set to send every outbound connection to another host through a SOCKS5 proxy such as Tor.",
    ),
    key(
        "node_indexer",
        BlockSource,
        Common,
        None,
        "\"http://127.0.0.1:8230\"",
        "Zakura only: set when the Zakura node on this host serves its indexer gRPC listener, for the same \
         blocks at far less node CPU (http on loopback only). Zebra's indexer listener lacks the GetBlockRange \
         stream this uses; zipherd checks at startup and refuses to start if the stream is missing.",
    ),
    key(
        "compact_blocks",
        BlockSource,
        Expert,
        None,
        "\"http://127.0.0.1:9067\"",
        "Set to a compact block server you run next to your node for much faster first syncs; every range is \
         checked against the node.",
    ),
    key(
        "sync_interval_secs",
        Sync,
        Expert,
        Some("10"),
        "",
        "Seconds between sync passes; raise it to poll the node less often.",
    ),
    key(
        "wallet_store",
        Wallets,
        Expert,
        Some("\"node\""),
        "",
        "Wallet storage next to a node: \"node\" or \"sdk\". Change it only to keep the SDK store.",
    ),
    key(
        "store_raw_txs",
        Sync,
        Expert,
        Some("\"own\""),
        "\"all\"",
        "Raw bytes of mined transactions kept in the node store: \"own\" keeps our sends' and unmined ones (the \
         node gives the rest back, e.g. for gettransaction's hex); \"all\" keeps every one (a busy wallet's store \
         grows by gigabytes).",
    ),
    key(
        "sync_memory",
        Sync,
        Expert,
        Some("\"auto\""),
        "\"low\"",
        "\"auto\" uses \"low\" below 8 GiB of memory (the machine's, or the container's limit) and \"fast\" above. \
         \"low\" syncs in smaller batches (about 1.6 GiB peak on a first sync instead of about 2.8 GiB, ~30 % slower); \
         set \"fast\" or \"low\" to choose. ZIPHERD_* variables still override each knob.",
    ),
    key(
        "shared_node_store",
        Wallets,
        Expert,
        Some("true"),
        "",
        "Set false to give each new named wallet a store and a scan of its own.",
    ),
    key(
        "deposit_gap_limit",
        DepositAddresses,
        Common,
        Some("1000"),
        "",
        "Raise it when many issued deposit addresses stay unfunded (10 to 100000); use the same value or larger \
         when restoring.",
    ),
    key(
        "pq_profile",
        DepositAddresses,
        Expert,
        Some("\"custody\""),
        "",
        "Bonsai (post-quantum transparent) key profile of new accounts, \"custody\" \
         (unpruned) or \"regular\" (pruned); a restore adopts the profile the seed's funds are under.",
    ),
    key(
        "pq_gap_limit",
        DepositAddresses,
        Expert,
        Some("20"),
        "",
        "Unfunded Bonsai addresses in a row a restore checks and new_address may hand out \
         past the last funded one (1 to 1000).",
    ),
    key(
        "nu8_height",
        NetworkNode,
        Expert,
        None,
        "4720144",
        "Testnet only: pin the NU8 (post-quantum transparent) activation height instead of following the \
         node's, which moves when a test network forks again; a node that differs is refused. Refused on \
         Mainnet, where NU8 activates at 3,685,000.",
    ),
    key(
        "zakura_pq_shield_fees",
        Sending,
        Expert,
        Some("false"),
        "",
        "Count 1600 instead of 800 PQ input bytes per action when sweeping at least two PQ transparent coins into \
         this wallet's Ironwood pool. The per-action rate is set separately.",
    ),
    key(
        "pq_shield_fee_per_action_zat",
        Sending,
        Expert,
        Some("5000"),
        "",
        "Zatoshis per action for the same internal PQ sweeps (1 to 5000), independent of the input discount. \
         Use 400 only if your node accepts it; a sweep it refuses fails and frees its coins.",
    ),
    key(
        "note_pool_target",
        Sending,
        Common,
        Some("1"),
        "",
        "Raise it (up to 100) for bursts of withdrawals: change is split so each send can spend a note of its own.",
    ),
    key(
        "note_pool_min_zat",
        Sending,
        Expert,
        Some("500000"),
        "",
        "Smallest note the pool splits change into, in zatoshis (at least 10000); set it near a typical withdrawal.",
    ),
    key(
        "max_tx_bytes",
        Sending,
        Expert,
        Some("250000"),
        "",
        "Largest transaction a send may build, in bytes; 0 turns the check off.",
    ),
    key(
        "note_selection",
        Sending,
        Expert,
        Some("\"best_fit\""),
        "",
        "How a send picks its notes (node store): \"best_fit\" spends the smallest note that covers the payment \
         and fee (else the fewest notes, largest first), so large notes stay spendable; \"largest_first\" spends \
         the largest notes first.",
    ),
    key(
        "consolidate_min_notes",
        Mining,
        Expert,
        None,
        "50",
        "Set (2 to 1000) to merge the smallest notes into one when more than this many are spendable and the \
         wallet is idle; off when unset.",
    ),
    key(
        "consolidate_max_fee_zat",
        Mining,
        Expert,
        Some("100000"),
        "",
        "Largest fee one consolidation transaction may pay, in zatoshis (15000 to 100000000); bounds how many \
         notes one merge takes.",
    ),
    key("consolidate_idle_secs", Mining, Expert, Some("600"), "", "Seconds without a send before consolidating."),
    key(
        "sweep_to",
        Mining,
        Expert,
        None,
        "\"u1youraddress\"",
        "Set to send mature coinbase to this address (a Unified Address with an Orchard receiver, or a \
         transparent address, of this network); a watch-only wallet makes a PCZT instead. Off when unset.",
    ),
    key(
        "sweep_min_zat",
        Mining,
        Expert,
        Some("100000000"),
        "",
        "Sweep once mature coinbase reaches this many zatoshis (100000 to 2100000000000000).",
    ),
    key(
        "voting_config",
        NetworkNode,
        Expert,
        None,
        "\"https://127.0.0.1:8443/static.json?checksum=sha256:<hex>\"",
        "Testnet and regtest only: set to trust a self-hosted coinholder voting service's static config (pinned by \
         its SHA-256) instead of the built-in one. Refused on mainnet.",
    ),
    key(
        "voting_ca_file",
        NetworkNode,
        Expert,
        None,
        "\"/etc/zipherd/voting-ca.pem\"",
        "Testnet and regtest only: PEM CA certificates trusted, besides the public roots, for a self-hosted \
         voting service's HTTPS endpoints. Refused on mainnet.",
    ),
    key(
        "sapling_params_dir",
        Sending,
        Expert,
        None,
        "\"/path/to/.zcash-params\"",
        "Set when the Sapling parameters are not in ~/.zcash-params (needed only to pay Sapling addresses, before NU8).",
    ),
    key(
        "deposit_confirmations",
        DepositsEvents,
        Common,
        Some("10"),
        "",
        "Depth at which deposits are reported as confirmed; raise it for larger amounts.",
    ),
    key(
        "webhook_url",
        DepositsEvents,
        Common,
        None,
        "\"https://payments.example/zipherd\"",
        "Set to receive signed deposit events by HTTPS POST (needs webhook_secret).",
    ),
    secret(
        "webhook_secret",
        DepositsEvents,
        Common,
        "\"at-least-32-characters-of-random-text\"",
        "HMAC-SHA256 key for webhook signatures, 32 characters or more.",
    ),
    key(
        "webhook_include_memos",
        DepositsEvents,
        Expert,
        Some("false"),
        "",
        "Set true to include shielded memos in webhook events.",
    ),
    key(
        "listunspent_shielded",
        DepositsEvents,
        Common,
        Some("true"),
        "",
        "listunspent lists the wallet's unspent shielded notes after its transparent outputs, each entry naming \
         its pool, as zecd does. Set false for transparent outputs only, without pool, as zcashd answers and \
         as zipherd answered before it listed notes. A caller that credits transparent deposits from listunspent must either \
         filter on pool = \"transparent\" or set this false.",
    ),
    key(
        "events_retention_days",
        DepositsEvents,
        Expert,
        None,
        "90",
        "Set to delete events older than this many days once every configured webhook/walletnotify has delivered \
         them (a mining wallet records one per block). Event ids, delivery cursors and zipherd_listevents paging \
         are unchanged; deleted events are no longer listed. Off when unset: every event is kept.",
    ),
    key(
        "notify_mempool",
        DepositsEvents,
        Expert,
        Some("false"),
        "",
        "Set true to also get deposit.pending and deposit.dropped events for deposits in the mempool.",
    ),
    key(
        "notify_networks",
        DepositsEvents,
        Common,
        Some("[]"),
        "",
        "Testnet and regtest send no webhooks or walletnotify unless listed here, e.g. [\"test\"], so a test \
         wallet sharing this file never notifies a production endpoint; Mainnet always delivers.",
    ),
    key(
        "walletnotify",
        DepositsEvents,
        Common,
        None,
        "\"/usr/local/bin/on-deposit %s\"",
        "Set to run a command per event, as in Bitcoin Core; %s is replaced by the txid.",
    ),
    key(
        "rpcbind",
        RpcAccess,
        Common,
        Some("\"127.0.0.1\""),
        "",
        "Address the RPC listens on; a non-loopback address also needs rpcallowremote.",
    ),
    key("rpcport", RpcAccess, Common, Some("8282"), "", "RPC port (testnet default: 18282)."),
    key(
        "rpcuser",
        RpcAccess,
        Common,
        None,
        "\"exchange\"",
        "Set, with a password, for a fixed login instead of the .cookie file in the data directory.",
    ),
    secret(
        "rpcpassword",
        RpcAccess,
        Common,
        "\"a-password-of-16-characters-or-more\"",
        "Password for rpcuser, 16 characters or more; rpcpassword_file or ZIPHERD_RPC_PASSWORD keep it out of \
         this file.",
    ),
    key(
        "rpcpassword_file",
        RpcAccess,
        Common,
        None,
        "\"/run/secrets/zipherd-rpc-password\"",
        "Set to read the rpcuser password from this owner-only file instead.",
    ),
    Key {
        secret: true,
        ..key(
            "rpcauth",
            RpcAccess,
            Expert,
            Some("[]"),
            "",
            "Extra salted logins, user:salt$hash; make them with `zipherd rpcauth <user>`.",
        )
    },
    key(
        "rpcallowedmethods",
        RpcAccess,
        Expert,
        None,
        "[\"getbalance\", \"getnewaddress\"]",
        "Set to limit every login to these RPC methods.",
    ),
    key(
        "rpcauth_methods",
        RpcAccess,
        Expert,
        None,
        "{ watch = [\"getbalance\", \"listtransactions\"] }",
        "Set for narrower method lists for named rpcauth users, e.g. a read-only login.",
    ),
    key(
        "rpcallowremote",
        RpcAccess,
        Expert,
        Some("false"),
        "",
        "Set true only when RPC or health must listen on a non-loopback address; keep RPC behind TLS then.",
    ),
    key(
        "health_port",
        Health,
        Common,
        None,
        "8283",
        "Set to serve unauthenticated /healthz, /readyz and /status (sync state only).",
    ),
    key(
        "health_bind",
        Health,
        Expert,
        Some("\"127.0.0.1\""),
        "",
        "Address for the health endpoints; a non-loopback address needs rpcallowremote.",
    ),
    key(
        "readiness",
        Health,
        Expert,
        Some("\"synced\""),
        "",
        "When /readyz reports ready: \"synced\" (scanned and every transaction fetched), \"scanned\" or \
         \"connected\".",
    ),
    key("max_scan_lag", Health, Expert, Some("2"), "", "Blocks a wallet may trail the tip and still be ready."),
];

/// The default (TOML) of `key` on `chain`, if it has one.
fn default_on(key: &Key, chain: Chain) -> Option<String> {
    match (key.name, chain) {
        ("chain", Chain::Test) => Some("\"test\"".into()),
        ("chain", Chain::Regtest(_)) => Some("\"regtest\"".into()),
        ("node_rpc", c) => Some(format!("\"{}\"", default_node_rpc(c))),
        ("rpcport", c) => Some(c.default_rpc_port().to_string()),
        _ => key.default.map(String::from),
    }
}

pub fn default_node_rpc(chain: Chain) -> String {
    format!("http://127.0.0.1:{}", if chain == Chain::Main { 8232 } else { 18232 })
}

/// How `example_toml` writes the required keys.
pub enum Required<'a> {
    /// Uncommented, with the defaults of a chain (`zipherd example-config`).
    Set(Chain),
    /// Commented out, showing what `zipherd init` ran with: flags and
    /// defaults keep working exactly as without the file.
    Commented { chain: Chain, node_rpc: &'a str },
}

const HEADER: &str = "\
# zipherd.toml: configuration for zipherd.
#
# Lines starting with \"#\" are comments. Commented-out keys show their
# default (or, when unset by default, an example); uncomment a line to change
# it. Tiers: [required] decide these; [common] often changed; [expert] leave
# alone unless you know why.
#
# Command-line flags (--testnet, --regtest, --node-rpc, --lightwalletd) override this
# file. `zipherd config` prints the settings in effect and where each one
# comes from; docs/config.md describes every key.
#
# The wallet passphrase is never stored here: zipherd reads it from the
# ZIPHERD_PASSPHRASE environment variable, or asks for it.
#
# A file holding a password or secret must be readable by its owner only
# (chmod 600).
";

/// The commented example configuration.
pub fn example_toml(required: Required) -> String {
    let mut out = String::from(HEADER);
    let chain = match required {
        Required::Set(c) | Required::Commented { chain: c, .. } => c,
    };
    out.push_str("\n# ---- Required ----\n");
    if let Required::Commented { .. } = required {
        out.push_str(
            "# Written by `zipherd init` with what it ran with; commented out so the\n\
             # command-line flags and defaults keep working as before. Uncomment to pin.\n",
        );
    }
    for k in KEYS.iter().filter(|k| k.tier == Required) {
        let value = match (&required, k.name) {
            (Required::Commented { node_rpc, .. }, "node_rpc") => format!("\"{node_rpc}\""),
            _ => default_on(k, chain).unwrap_or_default(),
        };
        let hash = if matches!(required, Required::Set(_)) { "" } else { "# " };
        let _ = writeln!(out, "# [{}] {}\n{hash}{} = {value}", k.tier.name(), k.help, k.name);
    }
    for g in Group::ALL {
        let _ = writeln!(out, "\n# ---- {} ----", g.title());
        for k in KEYS.iter().filter(|k| k.group == g && k.tier != Required) {
            let (value, note) = match default_on(k, chain) {
                Some(d) => (d, ""),
                None => (k.example.to_string(), " (Unset by default.)"),
            };
            let _ = writeln!(out, "# [{}] {}{note}\n# {} = {value}", k.tier.name(), k.help, k.name);
        }
    }
    out.push_str(
        "\n# ---- Environment only (expert) ----\n\
         # Sync tuning, read from the environment and not from this file. The\n\
         # defaults suit a node on the same machine.\n",
    );
    for k in crate::tune::env_knobs() {
        let _ = writeln!(out, "# {}={}  ({}) {}", k.name, k.default, k.range, k.help);
    }
    out
}

/// `docs/config.md`.
pub fn markdown() -> String {
    let mut out = String::from(
        "# zipherd configuration reference\n\n\
         <!-- Generated from src/config_doc.rs; do not edit by hand. Regenerate with\n\
         `cargo run -- example-config --markdown > docs/config.md` (or\n\
         `UPDATE_DOCS=1 cargo test config_doc`). -->\n\n\
         zipherd reads `<datadir>/zipherd.toml` (default `~/.zipherd/zipherd.toml`).\n\
         Every key is optional; command-line flags (`--testnet`, `--regtest`,\n\
         `--node-rpc`, `--lightwalletd`, `--datadir`) override the file.\n\n\
         - `zipherd example-config` prints a commented example with every key and its\n  default. \
         `zipherd init` writes the same file into the data directory when\n  there is none \
         (it never overwrites one).\n\
         - `zipherd config` prints the settings in effect and where each comes from\n  \
         (file, environment, flag or default), with secrets shown only as `(set)`.\n\n\
         Tiers: **required**, decide these for every install; **common**, often\n\
         changed; **expert**, leave alone unless you know why.\n\n\
         The wallet passphrase is never stored in the file: zipherd reads it from\n\
         `ZIPHERD_PASSPHRASE` or asks for it. A file holding a password or secret\n\
         must be readable by its owner only (`chmod 600`).\n",
    );
    let row = |out: &mut String, k: &Key| {
        let default = match k.default {
            Some(d) => format!("`{d}`"),
            None => "unset".into(),
        };
        let _ = writeln!(out, "| `{}` | {default} | {} | {} |", k.name, k.tier.name(), k.help.replace('|', "\\|"));
    };
    let head = "| Key | Default (mainnet) | Tier | When to change it |\n|---|---|---|---|\n";
    out.push_str("\n## Required\n\n");
    out.push_str(head);
    for k in KEYS.iter().filter(|k| k.tier == Required) {
        row(&mut out, k);
    }
    for g in Group::ALL {
        let _ = write!(out, "\n## {}\n\n{head}", g.title());
        for k in KEYS.iter().filter(|k| k.group == g && k.tier != Required) {
            row(&mut out, k);
        }
    }
    out.push_str(
        "\n## Environment\n\n\
         | Variable | Purpose |\n|---|---|\n\
         | `ZIPHERD_PASSPHRASE` | The wallet passphrase (otherwise zipherd asks for it). |\n\
         | `ZIPHERD_RPC_PASSWORD` | The `rpcuser` password, instead of `rpcpassword` in the file. |\n\
         | `ZIPHERD_DATADIR` | The data directory, like `--datadir`. |\n\
         \n## Sync tuning (environment only, expert)\n\n\
         Read from the environment, not from `zipherd.toml`. The defaults suit a node\n\
         on the same machine; values outside the accepted range fall back to the default.\n\n\
         | Variable | Default | Accepted | Purpose |\n|---|---|---|---|\n",
    );
    for k in crate::tune::env_knobs() {
        let _ = writeln!(out, "| `{}` | {} | {} | {} |", k.name, k.default, k.range, k.help);
    }
    out.push_str("\n## Example\n\nThe output of `zipherd example-config`:\n\n```toml\n");
    out.push_str(&example_toml(Required::Set(Chain::Main)));
    out.push_str("```\n");
    out
}

/// Write the commented example into `datadir` unless a `zipherd.toml` is
/// already there. Returns the path written.
pub fn write_initial(datadir: &Path, config: &Config) -> Result<Option<PathBuf>> {
    let path = datadir.join("zipherd.toml");
    if path.exists() {
        return Ok(None);
    }
    let node_rpc = match &config.backend {
        BackendConfig::Node { url, .. } => url.clone(),
        BackendConfig::Lightwalletd(_) => default_node_rpc(config.chain),
    };
    let text = example_toml(Required::Commented { chain: config.chain, node_rpc: &node_rpc });
    crate::secrets::write_new_private_file(&path, text.as_bytes())?;
    Ok(Some(path))
}

/// Where the command line put things, for `zipherd config`.
pub struct Flags {
    pub datadir: PathBuf,
    /// "flag --datadir", "environment ZIPHERD_DATADIR" or "default".
    pub datadir_source: &'static str,
    pub testnet: bool,
    pub regtest: bool,
    pub node_rpc: Option<String>,
    pub lightwalletd: Option<String>,
}

/// The network the command-line flags select, if any.
pub fn flag_chain(testnet: bool, regtest: bool) -> Option<Chain> {
    match (testnet, regtest) {
        (true, _) => Some(Chain::Test),
        (_, true) => Some(Chain::regtest_default()),
        _ => None,
    }
}

/// A value fit to print: credentials in a URL are hidden.
fn shown(v: &toml::Value) -> String {
    if let toml::Value::String(s) = v
        && s.contains('@')
        && let Ok((url, Some(_))) = crate::config::split_url_credentials(s)
    {
        return format!("\"{url}\" (credentials in the URL hidden)");
    }
    v.to_string()
}

fn is_set(v: &toml::Value) -> bool {
    match v {
        toml::Value::String(s) => !s.is_empty(),
        toml::Value::Array(a) => !a.is_empty(),
        toml::Value::Table(t) => !t.is_empty(),
        _ => true,
    }
}

/// `zipherd config`: every setting in effect and its source. The second
/// value is the load error, if the configuration is refused.
pub fn describe(flags: &Flags) -> Result<(String, Option<anyhow::Error>)> {
    let path = flags.datadir.join("zipherd.toml");
    let table: toml::Table = if path.exists() {
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?
    } else {
        toml::Table::new()
    };
    let chain = flag_chain(flags.testnet, flags.regtest).unwrap_or(match table.get("chain").and_then(|v| v.as_str()) {
        Some("test") => Chain::Test,
        Some("regtest") => Chain::regtest_default(),
        _ => Chain::Main,
    });
    let env_password = std::env::var("ZIPHERD_RPC_PASSWORD").ok().filter(|p| !p.is_empty());
    let mut rows: Vec<(String, String, String)> = vec![
        ("datadir".into(), flags.datadir.display().to_string(), flags.datadir_source.into()),
        (
            "config file".into(),
            format!("{}{}", path.display(), if path.exists() { "" } else { " (none; defaults apply)" }),
            String::new(),
        ),
    ];
    for k in KEYS {
        let set_or_not = |set: bool| if set { "(set)" } else { "(not set)" }.to_string();
        let from_file = table.get(k.name);
        let (value, source): (String, String) = match k.name {
            "chain" if flags.testnet => ("\"test\"".into(), "flag --testnet".into()),
            "chain" if flags.regtest => ("\"regtest\"".into(), "flag --regtest".into()),
            "regtest" if from_file.is_none() && chain.is_regtest() => {
                ("(every upgrade from height 1)".into(), "default".into())
            }
            "node_rpc" if flags.node_rpc.is_some() => {
                (shown(&toml::Value::String(flags.node_rpc.clone().unwrap_or_default())), "flag --node-rpc".into())
            }
            "node_rpc" if flags.lightwalletd.is_some() => ("(not used)".into(), "flag --lightwalletd".into()),
            "lightwalletd" if flags.node_rpc.is_some() => ("(not used)".into(), "flag --node-rpc".into()),
            "lightwalletd" if flags.lightwalletd.is_some() => (
                shown(&toml::Value::String(flags.lightwalletd.clone().unwrap_or_default())),
                "flag --lightwalletd".into(),
            ),
            "node_rpc" if from_file.is_none() && table.contains_key("lightwalletd") => {
                ("(not used)".into(), "file sets lightwalletd".into())
            }
            "rpcpassword" if env_password.is_some() => (set_or_not(true), "environment ZIPHERD_RPC_PASSWORD".into()),
            _ => match from_file {
                Some(v) if k.secret => (set_or_not(is_set(v)), "file".into()),
                Some(v) => (shown(v), "file".into()),
                None if k.secret => (set_or_not(false), "default".into()),
                None => (default_on(k, chain).unwrap_or_else(|| "(unset)".into()), "default".into()),
            },
        };
        rows.push((k.name.into(), value, source));
    }
    rows.push((
        "ZIPHERD_PASSPHRASE".into(),
        if std::env::var_os("ZIPHERD_PASSPHRASE").is_some() { "(set)" } else { "(not set)" }.into(),
        "environment".into(),
    ));
    for k in crate::tune::env_knobs() {
        let source = if !k.set {
            "default".to_string()
        } else if k.range.starts_with("1 to ")
            && std::env::var(k.name).ok().and_then(|v| v.trim().parse::<usize>().ok()).map(|v| v.to_string())
                != Some(k.value.clone())
        {
            format!("environment, ignored: accepted {} (default {})", k.range, k.default)
        } else {
            format!("environment (default {})", k.default)
        };
        rows.push((k.name.into(), k.value, source));
    }
    let width = rows.iter().map(|r| r.0.len()).max().unwrap_or(0);
    let vwidth = rows.iter().map(|r| r.1.len()).filter(|&l| l <= 40).max().unwrap_or(0);
    let mut out = String::new();
    for (name, value, source) in rows {
        let _ = writeln!(out, "{name:width$}  {value:vwidth$}  {source}");
    }
    // Trailing spaces from empty sources.
    let mut out: String = out.lines().map(|l| format!("{}\n", l.trim_end())).collect();
    let err = match Config::load(
        &flags.datadir,
        flag_chain(flags.testnet, flags.regtest),
        flags.lightwalletd.clone(),
        flags.node_rpc.clone(),
    ) {
        Ok(c) => {
            let _ = writeln!(out, "\nstatus: valid\nblocks: {}", c.block_path());
            None
        }
        Err(e) => {
            let _ = writeln!(out, "\nstatus: refused: {e:#}");
            Some(e)
        }
    };
    Ok((out, err))
}

impl Config {
    /// How blocks reach the scanner, for the startup log.
    pub fn block_path(&self) -> String {
        match (&self.backend, &self.compact_blocks, &self.node_indexer) {
            (BackendConfig::Lightwalletd(_), _, _) => "lightwalletd".into(),
            (_, Some(_), None) => "compact block source (checked against the node)".into(),
            (_, Some(_), Some(i)) => format!("compact block source (checked against the node indexer stream {i})"),
            (_, None, Some(i)) => format!("node indexer stream {i}"),
            (_, None, None) => "node getblock".into(),
        }
    }

    /// The node's indexer listener worth probing for a startup hint: on
    /// `getblock` with a loopback mainnet node and no other block source.
    pub fn indexer_probe_addr(&self) -> Option<std::net::SocketAddr> {
        let BackendConfig::Node { url, .. } = &self.backend else { return None };
        if self.compact_blocks.is_some() || self.node_indexer.is_some() || self.chain != Chain::Main {
            return None;
        }
        let parsed = reqwest::Url::parse(url).ok()?;
        parsed.host_str().is_some_and(crate::proxy::is_loopback).then(|| ([127, 0, 0, 1], 8230).into())
    }
}

/// The startup hint when the node's indexer listener at `addr` serves the
/// `GetBlockRange` stream (the startup check of `node_indexer` would pass),
/// within about two seconds; never an error.
pub async fn indexer_hint(node: &crate::node_rpc::NodeClient, addr: std::net::SocketAddr) -> String {
    let url = format!("http://{addr}");
    let Ok(client) = node.clone().with_indexer(&url) else { return String::new() };
    if client.indexer_serves_block_range(std::time::Duration::from_secs(2)).await {
        format!(" (indexer stream available on {addr}; set node_indexer = \"{url}\" to use it)")
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FileConfig;

    /// The field names `FileConfig`'s `Deserialize` accepts.
    fn file_config_fields() -> &'static [&'static str] {
        use serde::de::{Error as _, Visitor};
        struct Grab(Option<&'static [&'static str]>);
        impl<'de> serde::Deserializer<'de> for &mut Grab {
            type Error = serde::de::value::Error;
            fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
                Err(Self::Error::custom("not a struct"))
            }
            fn deserialize_struct<V: Visitor<'de>>(
                self,
                _: &'static str,
                fields: &'static [&'static str],
                _: V,
            ) -> Result<V::Value, Self::Error> {
                self.0 = Some(fields);
                Err(Self::Error::custom("done"))
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit
                unit_struct newtype_struct seq tuple tuple_struct map enum identifier ignored_any
            }
        }
        let mut g = Grab(None);
        let _ = <FileConfig as serde::Deserialize>::deserialize(&mut g);
        g.0.expect("FileConfig is a struct")
    }

    #[test]
    fn every_file_config_key_is_documented_once() {
        let mut fields: Vec<&str> = file_config_fields().to_vec();
        let mut keys: Vec<&str> = KEYS.iter().map(|k| k.name).collect();
        fields.sort_unstable();
        keys.sort_unstable();
        let n = keys.len();
        keys.dedup();
        assert_eq!(keys.len(), n, "a key is listed twice in KEYS");
        assert_eq!(keys, fields, "KEYS (src/config_doc.rs) and FileConfig (src/config.rs) must list the same keys");
        for k in KEYS {
            assert!(!k.help.is_empty() && !k.help.contains('\n'), "{}: one line of help", k.name);
            assert!(k.default.is_some() || !k.example.is_empty(), "{}: a default or an example", k.name);
        }
    }

    /// Uncomment every key of the example: it must parse, strictly (unknown
    /// keys are refused), and hold every key exactly once.
    #[test]
    fn the_example_with_every_key_uncommented_parses() {
        let text = example_toml(Required::Set(Chain::Main));
        let mut seen = vec![];
        let uncommented: String = text
            .lines()
            .map(|l| {
                let t = l.strip_prefix("# ").unwrap_or(l);
                match t.split_once(" = ") {
                    Some((name, _)) if KEYS.iter().any(|k| k.name == name) => {
                        seen.push(name.to_string());
                        format!("{t}\n")
                    }
                    _ => format!("{l}\n"),
                }
            })
            .collect();
        seen.sort();
        let mut names: Vec<String> = KEYS.iter().map(|k| k.name.to_string()).collect();
        names.sort();
        assert_eq!(seen, names);
        let parsed: toml::Table = toml::from_str(&uncommented).unwrap();
        assert_eq!(parsed.len(), KEYS.len());
        toml::from_str::<FileConfig>(&uncommented).unwrap();
        // The example as printed (required keys set) is a working config.
        Config::load_from(Path::new("/d"), toml::from_str(&text).unwrap(), None, None).unwrap();
    }

    /// The defaults the example shows are the ones zipherd uses.
    #[test]
    fn documented_defaults_are_the_real_defaults() {
        for chain in [Chain::Main, Chain::Test, Chain::regtest_default()] {
            for extra in ["", "health_port = 8283\n"] {
                let defaults: String =
                    KEYS.iter().filter_map(|k| default_on(k, chain).map(|d| format!("{} = {d}\n", k.name))).collect();
                let load = |t: &str| {
                    let c = Config::load_from(Path::new("/d"), toml::from_str(t).unwrap(), None, None).unwrap();
                    format!("{c:?}")
                };
                let chain_only = match chain {
                    Chain::Main => "",
                    Chain::Test => "chain = \"test\"\n",
                    Chain::Regtest(_) => "chain = \"regtest\"\n",
                };
                assert_eq!(load(&format!("{defaults}{extra}")), load(&format!("{chain_only}{extra}")), "{chain:?}");
            }
        }
    }

    #[test]
    fn the_file_init_writes_changes_nothing_and_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::load(dir.path(), Some(Chain::Test), None, None).unwrap();
        let path = write_initial(dir.path(), &config).unwrap().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("# chain = \"test\"") && text.contains("# node_rpc = \"http://127.0.0.1:18232\""));
        // Every line is a comment, so flags and defaults work as without it.
        assert!(text.lines().all(|l| l.is_empty() || l.starts_with('#')));
        let again = Config::load(dir.path(), None, None, None).unwrap();
        let none = Config::load(tempfile::tempdir().unwrap().path(), None, None, None).unwrap();
        assert_eq!((again.chain, again.backend.clone()), (none.chain, none.backend));
        // Owner-only, like the rest of the data directory.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        }
        std::fs::write(&path, "rpcport = 9999\n").unwrap();
        assert!(write_initial(dir.path(), &config).unwrap().is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "rpcport = 9999\n");
    }

    #[test]
    fn config_shows_sources_and_never_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.toml");
        let (rpcauth, _) = crate::auth::generate("w", Some("watch-password-long-enough")).unwrap();
        let rpcauth_hash = rpcauth.split_once(':').unwrap().1.to_string();
        std::fs::write(
            &path,
            format!(
                "node_rpc = \"http://alice:hunter2-node@127.0.0.1:8232\"\nrpcuser = \"u\"\n\
                 rpcpassword = \"correct-horse-battery\"\nwebhook_url = \"https://h.example/x\"\n\
                 webhook_secret = \"0123456789abcdef0123456789abcdef-secret\"\nrpcauth = [\"{rpcauth}\"]\n"
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let flags = Flags {
            datadir: dir.path().into(),
            datadir_source: "flag --datadir",
            testnet: true,
            regtest: false,
            node_rpc: None,
            lightwalletd: None,
        };
        let (out, err) = describe(&flags).unwrap();
        for secret in ["hunter2", "correct-horse", "0123456789abcdef", rpcauth_hash.as_str()] {
            assert!(!out.contains(secret), "{secret} leaked:\n{out}");
        }
        let line = |name: &str| out.lines().find(|l| l.starts_with(&format!("{name} "))).unwrap().to_string();
        assert!(line("chain").ends_with("flag --testnet"));
        assert!(line("node_rpc").contains("http://127.0.0.1:8232/") && line("node_rpc").contains("hidden"));
        assert!(line("rpcpassword").contains("(set)") && line("rpcpassword").ends_with("file"));
        assert!(line("webhook_secret").contains("(set)"));
        assert!(line("rpcauth").contains("(set)"));
        assert!(line("node_rpc_password").contains("(not set)"));
        assert!(line("rpcport").contains("18282") && line("rpcport").ends_with("default"));
        assert!(line("ZIPHERD_NODE_BATCH").contains("50"));
        assert!(err.is_none(), "{out}");
        assert!(out.contains("status: valid") && out.contains("blocks: node getblock"));
        // A refused configuration still prints, with the reason.
        std::fs::write(&path, "node_indexer = \"http://node.example:8230\"\n").unwrap();
        let (out, err) = describe(&flags).unwrap();
        assert!(err.is_some() && out.contains("status: refused") && out.contains("node_indexer"), "{out}");
    }

    /// The mining keys show with their source; `sweep_to` is an address,
    /// not a secret, so a readable config holding it is accepted.
    #[test]
    fn mining_keys_show_with_their_source_in_a_readable_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zipherd.toml");
        std::fs::write(
            &path,
            "chain = \"test\"\nconsolidate_min_notes = 30\nsweep_to = \"tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let flags = Flags {
            datadir: dir.path().into(),
            datadir_source: "flag --datadir",
            testnet: false,
            regtest: false,
            node_rpc: None,
            lightwalletd: None,
        };
        let (out, err) = describe(&flags).unwrap();
        assert!(err.is_none(), "{out}");
        let line = |name: &str| out.lines().find(|l| l.starts_with(&format!("{name} "))).unwrap().to_string();
        assert!(line("consolidate_min_notes").contains("30") && line("consolidate_min_notes").ends_with("file"));
        assert!(line("sweep_to").contains("tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU") && line("sweep_to").ends_with("file"));
        assert!(line("sweep_min_zat").contains("100000000") && line("sweep_min_zat").ends_with("default"));
        assert!(line("consolidate_max_fee_zat").ends_with("default"));
        assert!(line("consolidate_idle_secs").ends_with("default"));
        let c = Config::load(dir.path(), None, None, None).unwrap();
        assert_eq!(c.mining.sweep.unwrap().to, "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU");
    }

    #[test]
    fn block_path_names_the_source() {
        let load = |t: &str| Config::load_from(Path::new("/d"), toml::from_str(t).unwrap(), None, None).unwrap();
        assert_eq!(load("").block_path(), "node getblock");
        assert_eq!(
            load("node_indexer = \"http://127.0.0.1:8230\"").block_path(),
            "node indexer stream http://127.0.0.1:8230"
        );
        assert!(load("compact_blocks = \"http://127.0.0.1:9067\"").block_path().starts_with("compact block source"));
        assert_eq!(load("lightwalletd = \"https://l.example:443\"").block_path(), "lightwalletd");
        // Probe only a loopback mainnet node on getblock.
        assert_eq!(load("").indexer_probe_addr(), Some(([127, 0, 0, 1], 8230).into()));
        assert_eq!(load("node_rpc = \"http://node.example:8232\"").indexer_probe_addr(), None);
        assert_eq!(load("node_indexer = \"http://127.0.0.1:8230\"").indexer_probe_addr(), None);
        assert_eq!(load("chain = \"test\"").indexer_probe_addr(), None);
        assert_eq!(load("lightwalletd = \"https://l.example:443\"").indexer_probe_addr(), None);
    }

    /// `docs/config.md` is generated; regenerate it with
    /// `cargo run -- example-config --markdown > docs/config.md` or
    /// `UPDATE_DOCS=1 cargo test config_doc`.
    #[test]
    fn docs_config_md_is_current() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/config.md");
        let want = markdown();
        if std::env::var_os("UPDATE_DOCS").is_some() {
            std::fs::write(&path, &want).unwrap();
            return;
        }
        let have = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            have == want,
            "docs/config.md is out of date: run `cargo run -- example-config --markdown > docs/config.md` \
             (or `UPDATE_DOCS=1 cargo test config_doc`)"
        );
    }
}
