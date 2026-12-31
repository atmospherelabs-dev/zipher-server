//! zipherd: a shielded Zcash wallet server for exchanges and mining pools.

/// jemalloc on Linux (glibc): the sync's many threads otherwise each keep a
/// glibc arena, and the process peaks well above the memory it uses. Tests
/// keep their own counting allocator.
#[cfg(all(target_os = "linux", target_env = "gnu", not(test)))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Give freed memory back to the system within about a second, from a
/// background thread. jemalloc's own default does it only when a thread that
/// used the memory allocates again, so after a first sync, whose threads then
/// sleep, hundreds of MB stayed with the process. jemalloc reads this symbol
/// at startup; `MALLOC_CONF` in the environment still overrides it.
#[cfg(all(target_os = "linux", target_env = "gnu", not(test)))]
#[unsafe(export_name = "malloc_conf")]
pub static MALLOC_CONF: &[u8; 60] = b"background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:0\0";

mod amount;
mod auth;
mod chain;
mod compat_rpc;
mod config;
mod config_doc;
#[cfg(test)]
mod difftest;
mod enhance;
mod events;
mod extra_rpc;
mod fixture;
mod health;
mod history;
mod history_rpc;
mod in_use;
mod lean;
mod lean_a;
mod lean_addr;
mod lean_cb;
mod lean_db;
mod lean_h;
mod lean_m;
mod lean_n;
mod lean_pq;
mod lean_t;
mod lean_v;
mod message_rpc;
mod mining;
mod mining_rpc;
mod net;
mod node;
mod node_rpc;
mod node_sync;
mod note_select;
mod notes_rpc;
mod notify;
#[cfg(test)]
mod nu8_main_tests;
#[cfg(test)]
mod nu8_tests;
mod offline;
mod offline_cli;
mod parity_rpc;
mod payout;
mod pczt_rpc;
mod pczt_wallet;
mod pq_mining_rpc;
mod pq_rpc;
#[cfg(test)]
mod pq_vectors;
#[cfg(test)]
mod proptests;
#[cfg(test)]
mod proptests_pq;
mod proxy;
mod rescan;
mod rpc;
mod sapling_params;
mod sapling_rpc;
mod secrets;
mod send;
mod send_rpc;
#[cfg(test)]
mod send_scale;
#[cfg(test)]
mod sendprof;
mod serve;
mod spend_guard;
mod store;
mod sync;
mod transparent_rpc;
mod tune;
mod tx_size;
mod unlock;
mod vote_cast;
mod vote_cli;
mod vote_rpc;
mod wallet;
mod wallet_rpc;
mod wallets;
mod wstore;

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use bip0039::{English, Mnemonic};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use secrecy::SecretVec;
use tokio::sync::watch;
use zcash_protocol::consensus::BlockHeight;
use zeroize::Zeroizing;

use config::{Chain, Config};

#[derive(Parser)]
#[command(name = "zipherd", version, about = "Shielded Zcash wallet server with a Bitcoin Core-compatible JSON-RPC")]
struct Cli {
    /// Data directory (default: ~/.zipherd)
    #[arg(long, global = true, env = "ZIPHERD_DATADIR")]
    datadir: Option<PathBuf>,
    /// Use Zcash testnet. Without --testnet or --regtest the chain is `chain`
    /// in zipherd.toml, else mainnet
    #[arg(long, global = true)]
    testnet: bool,
    /// Use a local regtest node (activation heights from `[regtest]`)
    #[arg(long, global = true, conflicts_with = "testnet")]
    regtest: bool,
    /// Zakura/Zebra node JSON-RPC URL (overrides zipherd.toml)
    #[arg(long, global = true)]
    node_rpc: Option<String>,
    /// Use a lightwalletd-compatible gRPC endpoint instead of the node
    #[arg(long, global = true)]
    lightwalletd: Option<String>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the daemon (default)
    Run,
    /// Create a wallet: a new seed, or restore one with --restore
    Init {
        /// Read an existing 24-word phrase from standard input
        #[arg(long)]
        restore: bool,
        /// Height to start scanning from when restoring
        #[arg(long, required_if_eq("restore", "true"), required_if_eq("viewing_key", "true"))]
        birthday: Option<u32>,
        /// Create a watch-only wallet: read a Unified Full Viewing Key from standard input
        #[arg(long, conflicts_with_all = ["restore", "offline"])]
        viewing_key: bool,
        /// With --viewing-key: the seed fingerprint (hex) and account the key
        /// derives from, as `zipherd export-watch` prints them, so an offline
        /// signer can find its keys (offline signing needs this)
        #[arg(long, requires = "viewing_key")]
        seed_fingerprint: Option<String>,
        #[arg(long, requires = "seed_fingerprint", default_value_t = 0)]
        account: u32,
        /// Offline signer: keep only the encrypted seed (no node, no wallet
        /// database). Sign with `zipherd signpczt`.
        #[arg(long)]
        offline: bool,
    },
    /// Offline signer: print the viewing key, seed fingerprint and account
    /// for the online watch-only wallet (`zipherd init --viewing-key`)
    ExportWatch {
        #[arg(long, default_value_t = 0)]
        account: u32,
    },
    /// Offline signer: check a PCZT from `walletcreatefundedpczt`, show what it
    /// pays, and sign it with this machine's seed
    Signpczt {
        /// The unsigned PCZT (base64 text, as the RPC returns it)
        #[arg(long = "in")]
        input: PathBuf,
        /// Where to write the signed PCZT (must not exist)
        #[arg(long = "out")]
        output: PathBuf,
        /// Sign without asking for confirmation
        #[arg(long)]
        yes: bool,
        #[arg(long, default_value_t = 0)]
        account: u32,
        /// Only sign payments to addresses in this file (one per line, `#`
        /// comments): a withdrawal allowlist
        #[arg(long)]
        allowlist: Option<PathBuf>,
    },
    /// Show what a PCZT pays (no keys needed)
    Decodepczt {
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// Rebuild a wallet's node store from the chain (with zipherd stopped):
    /// discard notes, trees, kept blocks, history and coins, keep the keys,
    /// accounts, handed-out addresses, recorded sends and zipherd's service
    /// database, and scan again from the birthday. A copy of the store is
    /// saved first. Use it when the node's chain no longer contains the
    /// wallet's blocks (a fork deeper than the blocks kept for reorgs).
    Rescan {
        /// The wallet whose node store to rebuild (default: the default
        /// wallet's, which named wallets share unless they have their own)
        #[arg(long, conflicts_with = "all")]
        wallet: Option<String>,
        /// Rebuild every node store in the data directory
        #[arg(long)]
        all: bool,
        /// Scan from the accounts' earliest birthday (the default)
        #[arg(long, conflicts_with = "from_height")]
        from_birthday: bool,
        /// Scan from this height instead, at or below the earliest birthday
        #[arg(long)]
        from_height: Option<u32>,
    },
    /// Download the Sapling parameters (~51 MB, hash-checked) needed to pay Sapling addresses before NU8
    FetchParams,
    /// Print the shielded address to set as the node's miner address (asks
    /// the running daemon)
    MinerAddress,
    /// Block rewards, payouts and totals between two heights or dates (asks
    /// the running daemon)
    MiningReport {
        /// First height, or YYYY-MM-DD (UTC)
        #[arg(long)]
        from: Option<String>,
        /// Last height, or YYYY-MM-DD (UTC, the whole day)
        #[arg(long)]
        to: Option<String>,
        /// Print CSV instead of JSON
        #[arg(long)]
        csv: bool,
    },
    /// Coinholder polls (asks the running daemon): list them, show one, or
    /// cast this wallet's votes, e.g. `zipherd vote 1 1,17=accept`
    Vote {
        /// The poll: its number in the list, the start of its id or a part of
        /// its title. Without it, list the open polls
        poll: Option<String>,
        /// PROPOSALS=OPTION: numbers with commas, or `others`; the option's
        /// text, its number or `skip`. A proposal not named is skipped, and the
        /// whole ballot is shown before you confirm it. Without any, show the poll
        choices: Vec<String>,
        /// Cast the ballot without asking (for scripts and agents). Every
        /// proposal then needs an answer, e.g. `others=skip`: a vote is final
        #[arg(long)]
        yes: bool,
    },
    /// Print a commented zipherd.toml with every key and its default
    ExampleConfig {
        /// Print the Markdown reference (docs/config.md) instead
        #[arg(long)]
        markdown: bool,
    },
    /// Print the settings in effect and where each comes from (file,
    /// environment, flag or default); secrets show only as (set)
    Config,
    /// Print a salted `rpcauth` credential line (and a generated password if
    /// none is given) for zipherd.toml
    Rpcauth { user: String, password: Option<String> },
    /// Record a block range (compact blocks, tree state, shard roots) from the
    /// node into a test fixture file.
    #[command(hide = true)]
    DumpFixture {
        #[arg(long)]
        from: u32,
        #[arg(long)]
        to: u32,
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Prototype benchmark: scan into a lean store (no commitment tree) and
    /// build witnesses at spend time. Reads only the wallet's viewing key.
    #[command(hide = true)]
    LeanBench {
        /// First height to scan
        #[arg(long)]
        from: u32,
        /// Last height to scan (default: the node's tip)
        #[arg(long)]
        to: Option<u32>,
        /// Also build and check witnesses for unspent notes
        #[arg(long)]
        witness: bool,
        /// Hash every completed shard as if it held one of our notes
        #[arg(long)]
        busy: bool,
        /// Afterwards rewind this many blocks, rescan them and compare
        #[arg(long, default_value_t = 0)]
        rewind: u32,
        /// Then send this many zatoshis to the wallet's own address from the
        /// lean store (needs ZIPHERD_PASSPHRASE), and follow it until mined
        #[arg(long)]
        send_self: Option<u64>,
        /// Keep an existing lean.sqlite and only catch up (skips the full scan)
        #[arg(long)]
        resume: bool,
        /// Hand out this many new transparent deposit addresses and print them
        #[arg(long)]
        new_taddr: Option<u32>,
        /// Pay `addr:zat[,addr:zat...]` from the lean store and follow it until mined
        #[arg(long)]
        pay: Option<String>,
        /// Fund `--pay` from transparent UTXOs: ANY or one wallet t-address
        #[arg(long)]
        from_transparent: Option<String>,
        /// Shield every spendable transparent UTXO into the wallet
        #[arg(long)]
        shield: bool,
        /// Text memo for every `--pay` output (shielded recipients only)
        #[arg(long)]
        memo: Option<String>,
        /// Print the lean store's transaction history afterwards
        #[arg(long)]
        history: bool,
        /// Hand out a new Unified Address (Orchard + transparent) and print it
        #[arg(long)]
        new_ua: bool,
        /// Add the account at this ZIP 32 index of the wallet's seed (needs
        /// ZIPHERD_PASSPHRASE), caught up from --account-birthday
        #[arg(long)]
        add_account: Option<u32>,
        /// Birthday height for --add-account (default: 1,000 blocks below the store's height)
        #[arg(long)]
        account_birthday: Option<u32>,
        /// Remove this lean account (and its notes, UTXOs and history)
        #[arg(long)]
        remove_account: Option<u32>,
        /// Benchmark: also scan for this many watch-only accounts (throwaway keys)
        #[arg(long, default_value_t = 0)]
        extra_accounts: u32,
        /// Record deposit events from the lean store into lean-events.sqlite and
        /// deliver them (webhook/walletnotify from zipherd.toml), each scan
        #[arg(long)]
        events: bool,
        /// Print a hash of the whole lean store (for crash-recovery checks)
        #[arg(long)]
        digest: bool,
        /// Lean account the other actions use (default: the first)
        #[arg(long)]
        account: Option<u32>,
        /// Poll the mempool every 2 s for this many seconds, printing balances
        /// and unconfirmed history entries
        #[arg(long)]
        watch_mempool: Option<u64>,
    },
}

/// Whether `command` talks to the node (and so checks it and reads its NU8
/// height); the offline commands never do.
fn uses_node(command: &Command) -> bool {
    matches!(
        command,
        Command::Run
            | Command::DumpFixture { .. }
            | Command::LeanBench { .. }
            | Command::Rescan { .. }
            | Command::Init { offline: false, .. }
    )
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,schemerz=warn,zcash_client_backend::sync=warn".into()),
        )
        .with_writer(std::io::stderr)
        // ZIPHERD_SPAN_TIMING=1 logs busy/idle time as each span closes, for profiling.
        .with_span_events(if std::env::var_os("ZIPHERD_SPAN_TIMING").is_some() {
            tracing_subscriber::fmt::format::FmtSpan::CLOSE
        } else {
            tracing_subscriber::fmt::format::FmtSpan::NONE
        })
        .init();
    let matches = Cli::command().get_matches();
    let datadir_source = match matches.value_source("datadir") {
        Some(clap::parser::ValueSource::CommandLine) => "flag --datadir",
        Some(clap::parser::ValueSource::EnvVariable) => "environment ZIPHERD_DATADIR",
        _ => "default",
    };
    let cli = Cli::from_arg_matches(&matches)?;
    let chain = config_doc::flag_chain(cli.testnet, cli.regtest);
    if let Some(Command::ExampleConfig { markdown }) = &cli.command {
        print!(
            "{}",
            if *markdown {
                config_doc::markdown()
            } else {
                config_doc::example_toml(config_doc::Required::Set(chain.unwrap_or(Chain::Main)))
            }
        );
        return Ok(());
    }
    let datadir = match cli.datadir {
        Some(d) => d,
        None => PathBuf::from(std::env::var_os("HOME").context("HOME is not set; pass --datadir")?).join(".zipherd"),
    };
    if let Some(Command::Config) = &cli.command {
        let flags = config_doc::Flags {
            datadir,
            datadir_source,
            testnet: cli.testnet,
            regtest: cli.regtest,
            node_rpc: cli.node_rpc,
            lightwalletd: cli.lightwalletd,
        };
        let (text, refused) = config_doc::describe(&flags)?;
        print!("{text}");
        return refused.map_or(Ok(()), Err);
    }
    let config = Config::load(&datadir, chain, cli.lightwalletd, cli.node_rpc)?;
    crate::tune::set_note_pool(config.note_pool.0, config.note_pool.1);
    let limit = crate::tune::memory_limit();
    let low = config.sync_memory_low.unwrap_or_else(|| crate::tune::auto_low(limit));
    crate::tune::set_low_memory(low);
    // Not above the ballot of `zipherd vote`, which syncs nothing.
    if !matches!(cli.command, Some(Command::Vote { .. })) {
        let gib = |b: u64| format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64);
        tracing::info!(
            "sync memory: {} ({}; memory available {})",
            if low { "low" } else { "fast" },
            if config.sync_memory_low.is_some() { "set in the config" } else { "auto" },
            limit.map_or("unknown".into(), gib)
        );
    }
    wallet::set_deposit_gap_limit(config.deposit_gap_limit);
    if let Some(h) = config.nu8_height {
        net::set_nu8_height(h);
    }
    lean_pq::set_default_profile(config.pq_profile);
    lean_pq::set_gap_limit(config.pq_gap_limit);
    tx_size::set_max_tx_bytes(config.max_tx_bytes);
    note_select::set_mode(config.note_selection);
    let rt = tokio::runtime::Runtime::new()?;
    // The gRPC connection to `compact_blocks` needs the runtime when it is made.
    let _in_runtime = rt.enter();
    let command = cli.command.unwrap_or(Command::Run);
    // Test networks: take NU8 from the node before anything parses blocks or
    // derives post-quantum keys. Sync passes keep following it. Mainnet: check
    // the node's NU8 height against Common's (a mismatch fails every sync pass).
    // Commands that never reach the node (the offline signer, decoding a
    // PCZT, asking the daemon) keep Common's or the configured height: a
    // PCZT names its own branch ID, which is all the signer needs.
    if uses_node(&command)
        && let Ok(chain::Backend::Node(client)) = chain::Backend::from_config(&config)
    {
        let network = config.chain.network();
        match rt.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(15), net::follow_node_client(network, &client)).await
        }) {
            Ok(Ok(())) => {}
            Ok(Err(e)) if config.nu8_height.is_some() => return Err(e),
            Ok(Err(e)) => tracing::warn!("reading NU8 from the node failed: {e:#}"),
            Err(_) => tracing::warn!("reading NU8 from the node timed out"),
        }
    }
    if !config.backend_is_local() {
        tracing::warn!(
            "backend {} is not on this host or a private network. zipherd trusts its backend for deposits and \
             chain state; for real funds run Zaino or lightwalletd in front of your own Zakura/Zebra node",
            config.backend.url()
        );
    }
    create_private_dir(&config.datadir)?;
    if uses_node(&command) {
        rt.block_on(chain::Backend::check_network(&config, matches!(command, Command::Run)))?;
        rt.block_on(chain::Backend::check_node_indexer(&config))?;
    }
    match command {
        Command::Run => rt.block_on(run(config)),
        Command::ExampleConfig { .. } | Command::Config => unreachable!("handled before the config is loaded"),
        Command::Rescan { wallet, all, from_birthday: _, from_height } => {
            let target = match (wallet, all) {
                (_, true) => rescan::Target::All,
                (Some(w), false) => rescan::Target::Wallet(w),
                (None, false) => rescan::Target::Default,
            };
            let from = from_height.map_or(rescan::Start::Birthday, rescan::Start::Height);
            rt.block_on(rescan::run(&config, target, from))
        }
        Command::FetchParams => rt.block_on(async {
            let dir = sapling_params::dir(config.sapling_params_dir.as_deref())?;
            let http = proxy::http_builder(config.proxy.as_deref())?
                .connect_timeout(std::time::Duration::from_secs(30))
                .build()?;
            sapling_params::fetch(&dir, &http).await?;
            sapling_params::load(&dir)?;
            println!("Sapling parameters installed and verified in {}", dir.display());
            Ok(())
        }),
        Command::MinerAddress => rt.block_on(async {
            let r = rpc_call(&config, "zipherd_mineraddress", serde_json::json!([])).await?;
            println!("{}", r["address"].as_str().unwrap_or_default());
            eprintln!("{}", r["how"].as_str().unwrap_or_default());
            Ok(())
        }),
        Command::Vote { poll, choices, yes } => rt.block_on(vote_cli::run(&config, poll, choices, yes)),
        Command::MiningReport { from, to, csv } => rt.block_on(async {
            let bound = |b: Option<String>| match b {
                None => serde_json::Value::Null,
                Some(s) => s.parse::<u32>().map(serde_json::Value::from).unwrap_or(serde_json::Value::String(s)),
            };
            let r = rpc_call(&config, "zipherd_miningreport", serde_json::json!([bound(from), bound(to)])).await?;
            if csv {
                print!("{}", mining_rpc::report_csv(&r));
            } else {
                println!("{}", serde_json::to_string_pretty(&r)?);
            }
            Ok(())
        }),
        Command::Rpcauth { user, password } => {
            let (line, generated) = auth::generate(&user, password.as_deref())?;
            println!("Add to zipherd.toml:\n\nrpcauth = [\"{line}\"]\n");
            if let Some(p) = generated {
                println!("Password for {user} (store it now; it cannot be recovered):\n\n{p}");
            }
            Ok(())
        }
        Command::DumpFixture { from, to, out } => rt.block_on(async {
            let chain::Backend::Node(client) = chain::Backend::from_config(&config)? else {
                bail!("dump-fixture needs a node backend");
            };
            let f = fixture::Fixture::record(&client, from, to).await?;
            let mut file = std::io::BufWriter::new(std::fs::File::create(&out)?);
            f.write(&mut file)?;
            println!("wrote {} blocks ({from}..={to}) to {}", f.blocks.len(), out.display());
            Ok(())
        }),
        Command::LeanBench {
            from,
            to,
            witness,
            busy,
            rewind,
            send_self,
            resume,
            new_taddr,
            pay,
            from_transparent,
            shield,
            memo,
            history,
            new_ua,
            watch_mempool,
            add_account,
            account_birthday,
            remove_account,
            account,
            extra_accounts,
            digest,
            events,
        } => {
            let act = LeanAct {
                send_self,
                new_taddr,
                pay,
                from_transparent,
                shield,
                memo,
                history,
                new_ua,
                watch_mempool,
                add_account,
                account_birthday,
                remove_account,
                account,
                extra_accounts,
                digest,
                events,
                to,
            };
            if resume {
                rt.block_on(async {
                    let network = config.chain.network();
                    let chain::Backend::Node(client) = chain::Backend::from_config(&config)? else {
                        bail!("lean-bench needs a node backend");
                    };
                    let path = config.datadir.join("lean.sqlite");
                    lean_act(&config, &client, network, &path, act).await
                })
            } else {
                rt.block_on(lean_bench(config, from, to, witness, busy, rewind, act))
            }
        }
        Command::Init { viewing_key: true, birthday, seed_fingerprint, account, .. } => {
            let derivation = match seed_fingerprint {
                None => None,
                Some(h) => {
                    let fp: [u8; 32] = hex::decode(h.trim())
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .context("--seed-fingerprint must be 64 hex characters")?;
                    let account = zip32::AccountId::try_from(account).map_err(|_| anyhow::anyhow!("bad --account"))?;
                    Some(zcash_client_backend::data_api::Zip32Derivation::new(
                        zip32::fingerprint::SeedFingerprint::from_bytes(fp),
                        account,
                    ))
                }
            };
            rt.block_on(init_watch_only(config.clone(), birthday.expect("required by clap"), derivation))?;
            write_initial_config(&datadir, &config);
            Ok(())
        }
        Command::Init { offline: true, restore, .. } => offline_cli::init(&config, restore),
        Command::Init { restore, birthday, .. } => {
            rt.block_on(init(config.clone(), restore, birthday))?;
            write_initial_config(&datadir, &config);
            Ok(())
        }
        Command::ExportWatch { account } => offline_cli::export_watch(&config, account),
        Command::Signpczt { input, output, yes, account, allowlist } => {
            offline_cli::sign(&config, &input, &output, yes, account, allowlist.as_deref())
        }
        Command::Decodepczt { input } => offline_cli::decode(&config, &input),
    }
}

async fn lean_bench(
    config: Config,
    from: u32,
    to: Option<u32>,
    witness: bool,
    busy: bool,
    rewind: u32,
    act: LeanAct,
) -> Result<()> {
    use zcash_client_backend::data_api::{Account, WalletRead};
    let network = config.chain.network();
    let chain::Backend::Node(client) = chain::Backend::from_config(&config)? else {
        bail!("lean-bench needs a node backend");
    };
    let ufvk = {
        let db = wallet::open(&config.wallet_db_path(), network)?;
        let id = wallet::default_account(&db)?;
        let account = db.get_account(id)?.context("no account")?;
        account.ufvk().cloned().context("account has no full viewing key")?
    };
    let to = match to {
        Some(t) => t,
        None => client.tip().await?,
    };
    if std::env::var("ZIPHERD_BENCH_FETCH_ONLY").is_ok_and(|v| v == "1") {
        // Download only, like a block server benchmark: ranges of
        // `ZIPHERD_COMPACT_RANGE` blocks, `ZIPHERD_COMPACT_INFLIGHT` at once,
        // decoded and checked against the node but not decrypted or stored.
        use futures_util::StreamExt;
        let span = crate::tune::compact_range() as u32;
        let t = std::time::Instant::now();
        let mut parts = futures_util::stream::iter((from..=to).step_by(span as usize))
            .map(|a| {
                let c = client.clone();
                async move { c.compact_blocks(a, (a + span).min(to + 1)).await }
            })
            .buffered(crate::tune::compact_inflight());
        let mut blocks = 0usize;
        // A digest of every compact block in order: equal digests mean two
        // runs (or two block sources) produced byte-identical blocks.
        let mut digest = <sha2::Sha256 as sha2::Digest>::new();
        while let Some(part) = parts.next().await {
            for b in &part? {
                blocks += 1;
                sha2::Digest::update(&mut digest, prost::Message::encode_to_vec(b));
            }
        }
        println!(
            "LEAN fetchonly from={from} to={to} blocks={blocks} secs={:.2} source={} digest={}",
            t.elapsed().as_secs_f64(),
            match (&config.compact_blocks, &config.node_indexer) {
                (Some(_), _) => "compact",
                (None, Some(_)) => "node-indexer",
                (None, None) => "node",
            },
            hex::encode(sha2::Digest::finalize(digest)),
        );
        return Ok(());
    }
    let path = config.datadir.join("lean.sqlite");
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    let mut store = lean::Store::open(&path)?;
    store.busy = busy;
    store.add_account(lean::AccountRow {
        id: 0,
        name: None,
        ufvk: wallet::UfvkText::text(&ufvk, &network)?,
        birthday: from,
        seed_fingerprint: None,
        zip32_index: None,
    })?;
    for i in 1..=act.extra_accounts {
        // Throwaway keys: trial decryption costs the same whoever owns them.
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, &[i as u8; 32], zip32::AccountId::ZERO)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let row = store.ufvk_account_row(
            &network,
            &wallet::UfvkText::text(&usk.to_unified_full_viewing_key(), &network)?,
            None,
            from,
        )?;
        store.add_account(row)?;
    }
    let t = Instant::now();
    let (store, stats) = lean::scan(&client, network, from, to, store).await?;
    let secs = t.elapsed().as_secs_f64();
    store.checkpoint()?;
    let [sapling, orchard, ironwood] = store.unspent_by_pool();
    let with_path = store.notes.iter().filter(|n| n.path.is_some()).count();
    println!(
        "LEAN scan from={from} to={to} busy={busy} blocks={} secs={secs:.1} fetch_wait_ms={} scan_ms={} store_ms={} \
         shards_completed={} shards_hashed={} hash_ms={} notes={} notes_with_stored_path={with_path} \
         unspent_zat sapling={sapling} orchard={orchard} ironwood={ironwood} transparent={} utxo_ms={} hist_ms={} hist_txs={} mempool_ms={} mempool={:?} \
         taddrs={} utxos={} restorable={} accounts={} peak_rss_kb={:?} db_bytes={} \
         download_ms_sum={} parse_ms_sum={} source={}",
        stats.blocks,
        stats.fetch_wait_ms,
        stats.scan_ms,
        stats.store_ms,
        store.stats.shards_completed,
        store.stats.shards_hashed,
        store.stats.hash_ms,
        store.notes.len(),
        store.utxos.iter().map(|u| u.value_zat).sum::<u64>(),
        stats.utxo_ms,
        stats.hist_ms,
        stats.hist_fetched,
        stats.mempool_ms,
        stats.mempool,
        store.taddrs.len(),
        store.utxos.len(),
        store.restorable(0),
        store.accounts.len(),
        lean::peak_rss_kb(),
        std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0),
        crate::node_rpc::STAGE.download_us.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::node_rpc::STAGE.parse_us.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        match (&config.compact_blocks, &config.node_indexer) {
            (Some(_), _) => "compact",
            (None, Some(_)) => "node-indexer",
            (None, None) => "node",
        },
    );
    if witness {
        for pool in lean::POOLS {
            let w = lean::witnesses(&client, pool, &store).await?;
            println!(
                "LEAN witness pool={} anchor={} notes={} verified={} from_stored_path={} ms={}",
                w.pool, w.anchor_height, w.notes, w.verified, w.from_stored_path, w.ms
            );
        }
    }
    if rewind > 0 {
        // Simulate a reorg: rewind, rescan the same blocks, and compare.
        let reference = store.snapshot();
        let mut store = store;
        store.rewind(to - rewind)?;
        let (store, _) = lean::scan(&client, network, from, to, store).await?;
        let same_after_rescan = store.snapshot() == reference;
        drop(store);
        let same_after_reload = lean::Store::open(&path)?.snapshot() == reference;
        println!(
            "LEAN rewind blocks={rewind} same_after_rescan={same_after_rescan} same_after_reload={same_after_reload}"
        );
    }
    if act.any() {
        lean_act(&config, &client, network, &path, act).await?;
    }
    Ok(())
}

/// What `lean-bench` does after scanning.
struct LeanAct {
    send_self: Option<u64>,
    new_taddr: Option<u32>,
    pay: Option<String>,
    from_transparent: Option<String>,
    shield: bool,
    memo: Option<String>,
    history: bool,
    new_ua: bool,
    watch_mempool: Option<u64>,
    add_account: Option<u32>,
    account_birthday: Option<u32>,
    remove_account: Option<u32>,
    account: Option<u32>,
    extra_accounts: u32,
    digest: bool,
    events: bool,
    /// With --resume: scan to this height instead of the node's tip.
    to: Option<u32>,
}

impl LeanAct {
    fn any(&self) -> bool {
        self.send_self.is_some()
            || self.new_taddr.is_some()
            || self.pay.is_some()
            || self.shield
            || self.history
            || self.new_ua
            || self.watch_mempool.is_some()
            || self.add_account.is_some()
            || self.remove_account.is_some()
            || self.digest
            || self.events
    }
}

/// Record deposit events for every lean account and deliver them.
async fn lean_events(
    config: &Config,
    store: &lean::Store,
    ev: &std::sync::Arc<std::sync::Mutex<events::EventDb>>,
    http: &reqwest::Client,
) -> Result<(usize, usize)> {
    let Some(tip) = store.scanned_height() else { return Ok((0, 0)) };
    // One diff over every account's history: the deposit tracker is shared.
    let mut entries = vec![];
    let mut owner = std::collections::HashMap::new();
    for a in &store.accounts {
        for e in store.history(a.id, history::Filter::All)? {
            owner.insert((e.txid.clone(), e.pool, e.vout, e.category), a.id);
            entries.push(e);
        }
    }
    let tag = store.accounts.len() > 1;
    let account_of =
        |e: &history::Entry| tag.then(|| owner.get(&(e.txid.clone(), e.pool, e.vout, e.category)).copied()).flatten();
    let created = {
        let mut db = ev.lock().map_err(|_| anyhow::anyhow!("event log poisoned"))?;
        notify::record_deposits(&mut db, &entries, tip, &config.notify, &account_of)?
    };
    let delivered = notify::deliver(&config.notify, ev, http).await?;
    Ok((created, delivered))
}

fn print_lean_history(store: &lean::Store, account: u32) -> Result<()> {
    let tip = store.chain_tip.unwrap_or(0);
    for e in store.history(account, history::Filter::All)? {
        println!(
            "LEAN hist txid={} height={:?} conf={} category={} pool={} vout={} amount_zat={} fee_zat={:?} address={} memo={:?}",
            e.txid,
            e.mined_height,
            history::confirmations(&e, tip),
            e.category,
            e.pool,
            e.vout,
            e.amount_zat,
            e.fee_zat,
            e.address.as_deref().unwrap_or("-"),
            e.memo.as_deref().map(String::from_utf8_lossy),
        );
    }
    Ok(())
}
/// Send `zat` from the lean store to the wallet's own address, broadcast it,
/// and rescan until it is mined. Prints what happened to the notes.
async fn lean_act(
    config: &Config,
    client: &node_rpc::NodeClient,
    network: crate::net::Network,
    path: &Path,
    act: LeanAct,
) -> Result<()> {
    use zcash_keys::keys::{UnifiedAddressRequest, UnifiedFullViewingKey};
    use zcash_protocol::value::Zatoshis;
    let store = lean::Store::open(path)?;
    let tip = match act.to {
        Some(t) => t,
        None => client.tip().await?,
    };
    // A store that crashed before its first batch was saved has accounts but
    // no blocks: start from the earliest birthday.
    let from = match store.scanned_height() {
        Some(h) => h + 1,
        None => store.accounts.iter().map(|a| a.birthday).min().context("no account in the store")?,
    };
    // Always scan, even with no new block: it loads the node's shard roots
    // (not persisted) and refreshes the UTXOs.
    let t = Instant::now();
    let (mut store, s) = lean::scan(client, network, from, tip.max(from - 1), store).await?;
    println!(
        "LEAN catchup blocks={} secs={:.2} utxo_ms={} hist_ms={} mempool_ms={} taddrs={}",
        s.blocks,
        t.elapsed().as_secs_f64(),
        s.utxo_ms,
        s.hist_ms,
        s.mempool_ms,
        store.taddrs.len()
    );
    if let Some(id) = act.remove_account {
        store.remove_account(id)?;
        println!("LEAN removed account={id} accounts={}", store.accounts.len());
    }
    if let Some(index) = act.add_account {
        let passphrase = std::env::var("ZIPHERD_PASSPHRASE").context("set ZIPHERD_PASSPHRASE")?;
        let phrase = secrets::read_sealed(&config.seed_path(), &passphrase, config.chain.bitcoind_name())?;
        let seed = SecretVec::new(Mnemonic::<English>::from_phrase(phrase.as_str())?.to_seed("").to_vec());
        let birthday = act.account_birthday.unwrap_or(store.scanned_height().context("scanned")?.saturating_sub(1_000));
        let row = store.seed_account_row(&network, &seed, index, Some(format!("zip32-{index}")), birthday)?;
        let id = row.id;
        let t = Instant::now();
        let (s, a) = lean_a::add_account(client, network, store, row).await?;
        store = s;
        println!(
            "LEAN add_account id={id} zip32={index} birthday={birthday} catchup_blocks={} catchup_ms={} notes={} \
             reapplied_txs={} total_ms={} other_accounts_rescanned=0",
            a.blocks,
            a.catchup_ms,
            a.notes,
            a.reapplied,
            t.elapsed().as_millis()
        );
    }
    if act.digest {
        println!(
            "LEAN digest height={:?} notes={} utxos={} digest={}",
            store.scanned_height(),
            store.notes.len(),
            store.utxos.len(),
            store.digest()?
        );
    }
    let account = match act.account {
        Some(id) => store.accounts.iter().find(|a| a.id == id).context("no such account")?.clone(),
        None => store.accounts.first().context("no account")?.clone(),
    };
    for a in &store.accounts {
        println!(
            "LEAN account id={} name={:?} zip32={:?} balances={:?}",
            a.id,
            a.name,
            a.zip32_index,
            store.balances(a.id, wallet::default_policy())?
        );
    }
    if let Some(n) = act.new_taddr {
        for _ in 0..n {
            let a = store.next_taddr(&network, account.id, lean_t::EXTERNAL)?;
            println!("LEAN taddr index={} address={}", a.index, a.encoded);
        }
    }
    if act.new_ua {
        use zcash_client_backend::data_api::WalletWrite;
        let mut db = lean_db::LeanDb::new(&mut store, network);
        let (ua, j) = db
            .get_next_available_address(lean_db::LeanAccountId(account.id), wallet::TRANSPARENT_REQUEST)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .context("no address")?;
        println!("LEAN ua index={} address={}", u32::try_from(j).unwrap_or(u32::MAX), ua.encode(&network));
    }
    let ev = if act.events {
        Some(std::sync::Arc::new(std::sync::Mutex::new(events::EventDb::open(
            &path.with_file_name("lean-events.sqlite"),
        )?)))
    } else {
        None
    };
    let http = notify::http_client(config.proxy.as_deref())?;
    let mut last_event = 0;
    let mut show_events = |ev: &std::sync::Arc<std::sync::Mutex<events::EventDb>>| -> Result<()> {
        let db = ev.lock().map_err(|_| anyhow::anyhow!("event log poisoned"))?;
        for (id, p) in db.list(last_event, 1000)? {
            println!("LEAN event id={id} {}", serde_json::to_string(&p)?);
            last_event = id;
        }
        Ok(())
    };
    if let Some(ev) = &ev {
        let (c, d) = lean_events(config, &store, ev, &http).await?;
        println!("LEAN events created={c} delivered={d}");
        show_events(ev)?;
    }
    if let Some(secs) = act.watch_mempool {
        let until = Instant::now() + std::time::Duration::from_secs(secs);
        loop {
            let tip = client.tip().await?;
            let from = store.scanned_height().context("scanned")? + 1;
            store = lean::scan(client, network, from, tip.max(from - 1), store).await?.0;
            if let Some(ev) = &ev {
                lean_events(config, &store, ev, &http).await?;
                show_events(ev)?;
            }
            let b = store.balances(account.id, wallet::default_policy())?;
            let unconfirmed: Vec<String> = store
                .history(account.id, history::Filter::Since(u32::MAX))?
                .iter()
                .map(|e| format!("{}:{}:{}:{}", &e.txid[..8], e.category, e.pool, e.amount_zat))
                .collect();
            println!(
                "LEAN watch t_ms={} tip={tip} total_zat={} balances={b:?} unconfirmed={unconfirmed:?} held_notes={} held_utxos={}",
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis(),
                b.total(),
                store.notes.iter().filter(|n| n.pending.is_some()).count(),
                store.utxos.iter().filter(|u| u.pending.is_some()).count()
            );
            if Instant::now() >= until {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    }
    if !(act.send_self.is_some() || act.pay.is_some() || act.shield) {
        if act.history {
            print_lean_history(&store, account.id)?;
        }
        return Ok(());
    }
    let job = if act.shield {
        send::Job::Shield {
            from: None,
            filter: zcash_client_backend::data_api::CoinbaseFilter::AllTransparentOutputs,
            threshold: Zatoshis::const_from_u64(10_000),
            max_utxos: None,
            to: None,
        }
    } else {
        let recipients: Vec<send::Recipient> = match (&act.pay, act.send_self) {
            (Some(spec), _) => spec
                .split(',')
                .map(|p| {
                    let (a, z) = p.split_once(':').context("--pay wants addr:zat")?;
                    Ok(send::Recipient {
                        address: a.to_string(),
                        amount: Zatoshis::from_u64(z.parse()?)?,
                        // Transparent outputs carry no memo.
                        memo: act
                            .memo
                            .as_ref()
                            .filter(|_| {
                                !matches!(
                                    crate::wallet::decode_address(&network, a),
                                    Some(zcash_keys::address::Address::Transparent(_))
                                )
                            })
                            .map(|m| m.as_bytes().to_vec()),
                    })
                })
                .collect::<Result<_>>()?,
            (None, Some(zat)) => {
                let ufvk =
                    UnifiedFullViewingKey::decode(&network, &account.ufvk).map_err(|e| anyhow::anyhow!("{e}"))?;
                let (ua, _) = ufvk.default_address(UnifiedAddressRequest::SHIELDED)?;
                vec![send::Recipient { address: ua.encode(&network), amount: Zatoshis::from_u64(zat)?, memo: None }]
            }
            (None, None) => bail!("nothing to send"),
        };
        let request = send::build_request(network, &recipients).map_err(|e| anyhow::anyhow!("{}", e.message))?;
        let source = match act.from_transparent.as_deref() {
            None => send::Source::Shielded,
            Some("ANY") => send::Source::Transparent(None),
            Some(a) => match crate::wallet::decode_address(&network, a) {
                Some(zcash_keys::address::Address::Transparent(t)) => send::Source::Transparent(Some(vec![t])),
                _ => bail!("--from-transparent wants ANY or a t-address"),
            },
        };
        send::Job::Pay { request, policy: wallet::default_policy(), source }
    };
    let passphrase = std::env::var("ZIPHERD_PASSPHRASE").context("set ZIPHERD_PASSPHRASE")?;
    let phrase = secrets::read_sealed(&config.seed_path(), &passphrase, config.chain.bitcoind_name())?;
    let seed = SecretVec::new(Mnemonic::<English>::from_phrase(phrase.as_str())?.to_seed("").to_vec());
    let before = (store.unspent_by_pool(), store.utxos.iter().map(|u| u.value_zat).sum::<u64>());
    let scanned = store.scanned_height().context("scanned")?;
    lean_db::LeanDb::new(&mut store, network).check_anchor(client, scanned).await?;
    let params = sapling_params::dir(config.sapling_params_dir.as_deref()).unwrap_or_default();
    let t = Instant::now();
    let (mut store, signed) = tokio::task::spawn_blocking(move || {
        let mut store = store;
        let r = lean_db::build_signed(&mut lean_db::LeanDb::new(&mut store, network), account.id, &seed, &params, job);
        (store, r)
    })
    .await?;
    let signed = signed.map_err(|e| anyhow::anyhow!("{}", e.message))?;
    let build_ms = t.elapsed().as_millis();
    let txid = signed.txid;
    let raw = signed.raw.clone();
    // Record first (durably), then broadcast: a crash in between leaves a
    // recorded send that the next scan rebroadcasts, never a broadcast the
    // store does not know about.
    send::commit_to::<_, lean_db::LeanNoteRef>(&mut lean_db::LeanDb::new(&mut store, network), network, signed)
        .map_err(|e| anyhow::anyhow!("{}", e.message))?;
    if std::env::var("ZIPHERD_CRASH_AT").as_deref() == Ok("after_record") {
        eprintln!("LEAN crash injected after recording {txid}, before broadcast");
        std::process::abort();
    }
    if let Some(reason) = client.send_raw(&raw).await? {
        bail!("node rejected {txid}: {reason}");
    }
    let pending = store.notes.iter().filter(|n| n.pending.is_some()).count();
    let utxos_pending = store.utxos.iter().filter(|u| u.pending.is_some()).count();
    println!(
        "LEAN send txid={txid} build_ms={build_ms} notes_pending={pending} utxos_pending={utxos_pending} \
         before(shielded,transparent)={before:?}"
    );
    println!("LEAN after_broadcast balances={:?}", store.balances(account.id, wallet::default_policy())?);
    let id = *txid.as_ref();
    for _ in 0..90 {
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        let tip = client.tip().await?;
        let from = store.scanned_height().context("scanned")? + 1;
        if tip < from {
            continue;
        }
        store = lean::scan(client, network, from, tip, store).await?.0;
        let mined = client.call("getrawtransaction", serde_json::json!([txid.to_string(), 1])).await?;
        let Some(height) = mined["height"].as_u64().filter(|h| *h > 0) else { continue };
        let new_notes: Vec<u64> = store.notes.iter().filter(|n| n.txid == id).map(|n| n.value_zat).collect();
        let new_utxos: Vec<(String, u64)> = store
            .utxos
            .iter()
            .filter(|u| u.txid == id)
            .map(|u| (store.taddrs[u.addr].encoded.clone(), u.value_zat))
            .collect();
        println!(
            "LEAN mined height={height} new_notes={new_notes:?} new_utxos={new_utxos:?} notes_pending={} \
             utxos_pending={} unspent_after={:?} transparent_after={}",
            store.notes.iter().filter(|n| n.pending.is_some()).count(),
            store.utxos.iter().filter(|u| u.pending.is_some()).count(),
            store.unspent_by_pool(),
            store.utxos.iter().map(|u| u.value_zat).sum::<u64>()
        );
        if act.history {
            print_lean_history(&store, account.id)?;
        }
        return Ok(());
    }
    bail!("{txid} not mined within 15 minutes")
}

/// After `init`: a commented zipherd.toml in the data directory, unless one
/// is there. Failing to write it does not undo the wallet.
fn write_initial_config(datadir: &Path, config: &Config) {
    match config_doc::write_initial(datadir, config) {
        Ok(Some(path)) => eprintln!(
            "Wrote a commented {} with every setting and its default; `zipherd config` shows what is in effect.",
            path.display()
        ),
        Ok(None) => {}
        Err(e) => tracing::warn!("could not write an example zipherd.toml: {e:#}"),
    }
}

/// The data directory holds wallet history and the sealed seed: owner-only.
pub(crate) fn create_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Create `dir` owner-only, failing with `AlreadyExists` if it is there:
/// unlike [`create_private_dir`], two callers can never both get it, so the
/// one that did owns everything in it.
/// Resolves on SIGINT (Ctrl-C) or SIGTERM (what systemd and `docker stop`
/// send): both take the same graceful shutdown. The handlers are installed
/// here, before the future is polled, so a signal arriving right after
/// startup is not missed.
fn stop_signal() -> Result<impl std::future::Future<Output = ()> + Send + 'static> {
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("installing the SIGTERM handler")?;
    let mut int = Box::pin(tokio::signal::ctrl_c());
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            r = &mut int => match r {
                Ok(()) => tracing::info!("SIGINT received, stopping"),
                // No SIGINT handler: SIGTERM still stops.
                Err(_) => {
                    term.recv().await;
                    tracing::info!("SIGTERM received, stopping");
                }
            },
            _ = term.recv() => tracing::info!("SIGTERM received, stopping"),
        }
        #[cfg(not(unix))]
        if int.await.is_ok() {
            tracing::info!("Ctrl-C received, stopping");
        }
    })
}

pub(crate) fn create_new_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}

/// Create the empty wallet database file at `path` (owner-only), refusing if
/// it exists, so a wallet being created there belongs to this call alone.
/// SQLite treats an empty file as a new database.
fn claim_wallet_db(path: &Path, datadir: &Path) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("a wallet already exists in {}", datadir.display())
        }
        Err(e) => Err(e).with_context(|| format!("creating {}", path.display())),
    }
}

/// Remove the wallet database this call created, with its WAL files.
fn remove_wallet_db(path: &Path) {
    let _ = std::fs::remove_file(path);
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

pub(crate) fn read_passphrase(confirm: bool) -> Result<Zeroizing<String>> {
    let p = match std::env::var("ZIPHERD_PASSPHRASE") {
        Ok(p) => Zeroizing::new(p),
        Err(_) => {
            if !std::io::stdin().is_terminal() {
                bail!("set ZIPHERD_PASSPHRASE or run interactively to enter the wallet passphrase");
            }
            let p = Zeroizing::new(rpassword::prompt_password("Wallet passphrase: ")?);
            if confirm {
                let again = Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?);
                if *again != *p {
                    bail!("passphrases do not match");
                }
            }
            p
        }
    };
    secrets::check_new_passphrase(&p)?;
    Ok(p)
}

async fn init(config: Config, restore: bool, birthday: Option<u32>) -> Result<()> {
    let db_path = config.wallet_db_path();
    let seed_path = config.seed_path();
    if db_path.exists() || seed_path.exists() || wstore::lean_db_path(&config).exists() {
        bail!("a wallet already exists in {}", config.datadir.display());
    }

    let phrase: Zeroizing<String> = if restore {
        eprintln!("Enter the 24-word recovery phrase, then press Enter:");
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().lock().read_line(&mut line)?;
        Zeroizing::new(line.split_whitespace().collect::<Vec<_>>().join(" "))
    } else {
        Zeroizing::new(Mnemonic::<English>::generate(bip0039::Count::Words24).phrase().to_string())
    };
    let mnemonic = Mnemonic::<English>::from_phrase(phrase.as_str()).context("invalid recovery phrase")?;
    let passphrase = read_passphrase(true)?;

    let backend = chain::Backend::from_config(&config)?;
    let start = match birthday {
        Some(h) => BlockHeight::from_u32(h),
        None => backend.tip().await?,
    };
    let account_birthday = backend.birthday(start).await?;

    let seed = SecretVec::new(mnemonic.to_seed("").to_vec());
    let network = config.chain.network();
    // Claimed first: a second `init` racing this one stops here, so the
    // clean-up below only ever removes files this call created.
    claim_wallet_db(&db_path, &config.datadir)?;
    let result = (|| -> Result<()> {
        let mut db = wallet::open(&db_path, network)?;
        wallet::init_or_migrate(&mut db, Some(&seed))?;
        wallet::create_account(&mut db, &seed, &account_birthday)?;
        // Writes the seed file only if there is none (and removes what it
        // wrote if it fails): a seed there already is never touched.
        secrets::write_sealed(&seed_path, phrase.as_str(), passphrase.as_str(), config.chain.bitcoind_name())
    })();
    if let Err(e) = result {
        // Leave nothing half-made behind.
        remove_wallet_db(&db_path);
        return Err(e);
    }
    // Prove the sealed file opens before telling the operator it is safe.
    secrets::read_sealed(&seed_path, passphrase.as_str(), config.chain.bitcoind_name())?;

    if !restore {
        // A new seed has no post-quantum history: its key profile is the
        // configured one, so the first unlock need not probe both.
        if wstore::uses_lean(&config) {
            lean::Store::open(&wstore::lean_db_path(&config))?
                .fix_pq_profile(wstore::LEAN_ACCOUNT, lean_pq::default_profile())?;
        }
        let mut out = std::io::stdout().lock();
        writeln!(out, "Recovery phrase (shown once; write it down and store it offline):\n\n{}\n", phrase.as_str())?;
    }
    eprintln!(
        "Wallet created in {} (birthday height {}). Start the daemon with `zipherd{}`.",
        config.datadir.display(),
        u32::from(start),
        config.chain.flag()
    );
    Ok(())
}

async fn init_watch_only(
    config: Config,
    birthday: u32,
    derivation: Option<zcash_client_backend::data_api::Zip32Derivation>,
) -> Result<()> {
    let db_path = config.wallet_db_path();
    if db_path.exists() || config.seed_path().exists() || wstore::lean_db_path(&config).exists() {
        bail!("a wallet already exists in {}", config.datadir.display());
    }
    eprintln!("Enter the Unified Full Viewing Key (uview…), then press Enter:");
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut line)?;
    let network = config.chain.network();
    let ufvk = zcash_keys::keys::UnifiedFullViewingKey::decode(&network, line.trim())
        .map_err(|_| anyhow::anyhow!("not a Unified Full Viewing Key of this network"))?;
    let backend = chain::Backend::from_config(&config)?;
    let account_birthday = backend.birthday(BlockHeight::from_u32(birthday)).await?;
    claim_wallet_db(&db_path, &config.datadir)?;
    let result = (|| -> Result<()> {
        let mut db = wallet::open(&db_path, network)?;
        wallet::init_or_migrate(&mut db, None)?;
        wallet::import_viewing_key(&mut db, &ufvk, &account_birthday, derivation.clone())?;
        Ok(())
    })();
    if let Err(e) = result {
        remove_wallet_db(&db_path);
        return Err(e);
    }
    eprintln!(
        "Watch-only wallet created in {} (birthday height {birthday}). It can watch balances and deposits but cannot send.",
        config.datadir.display()
    );
    Ok(())
}

/// Call the running daemon's JSON-RPC, as `zipherd.toml` configures it
/// (cookie or `rpcuser`/`rpcpassword`).
async fn rpc_call(config: &Config, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
    let (user, password) = match &config.rpc_credentials {
        Some((u, p)) => (u.clone(), p.clone()),
        None => {
            let cookie = std::fs::read_to_string(config.cookie_path())
                .with_context(|| format!("reading {} (is zipherd running?)", config.cookie_path().display()))?;
            let (u, p) = cookie.trim().split_once(':').context("malformed RPC cookie")?;
            (u.to_string(), p.to_string())
        }
    };
    let mut addr = config.rpc_addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    }
    let http = reqwest::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(120)).build()?;
    let resp: serde_json::Value = http
        .post(format!("http://{addr}/"))
        .basic_auth(user, Some(password))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await
        .with_context(|| format!("calling zipherd at {addr} (is it running?)"))?
        .json()
        .await?;
    if let Some(e) = resp.get("error").filter(|e| !e.is_null()) {
        bail!("{method}: {}", e["message"].as_str().unwrap_or("error"));
    }
    Ok(resp["result"].clone())
}

fn write_cookie(path: &Path) -> Result<String> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|e| anyhow::anyhow!("getrandom: {e}"))?;
    let auth = format!("__cookie__:{}", hex::encode(secret));
    let _ = std::fs::remove_file(path);
    secrets::write_new_private_file(path, auth.as_bytes())?;
    Ok(auth)
}

async fn run(config: Config) -> Result<()> {
    let db_path = config.wallet_db_path();
    if !db_path.exists() {
        bail!("no wallet in {}; run `zipherd init` first", config.datadir.display());
    }
    {
        let mut db = wallet::open(&db_path, config.chain.network())?;
        wallet::init_or_migrate(&mut db, None)?;
        wallet::default_account(&db)?;
    }

    // One daemon per data directory; `zipherd rescan` refuses while it is held.
    let _lock = rescan::lock_datadir(&config.datadir)?.with_context(|| {
        format!("another zipherd (or `zipherd rescan`) is running with the data directory {}", config.datadir.display())
    })?;
    let cookie_path = config.cookie_path();
    let pair = match &config.rpc_credentials {
        Some((user, password)) => format!("{user}:{password}"),
        None => write_cookie(&cookie_path)?,
    };
    let auth = std::sync::Arc::new(auth::Auth::new(&config.auth, &pair)?);
    drop(pair);

    // Building the Orchard proving key takes seconds; do it before the first send.
    tokio::task::spawn_blocking(|| {
        if let Err(e) = send::warm_proving_key() {
            tracing::error!("{e}");
        }
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = wallets::Registry::new(
        config.clone(),
        wallets::Shared { auth, shutdown: shutdown_tx.clone(), started: Instant::now() },
    );
    let state = registry.load(wallets::DEFAULT).await?;
    for name in registry.autoload_names()? {
        if let Err(e) = registry.load(&name).await {
            tracing::error!("wallet \"{name}\" was not loaded: {e:#}");
        }
    }
    if let Some(h) = config.health.clone() {
        let router = health::router(std::sync::Arc::clone(&registry), h.clone(), config.chain.bitcoind_name());
        tokio::spawn(health::run(router, h.addr, shutdown_rx.clone()));
    }
    let listener = tokio::net::TcpListener::bind(config.rpc_addr)
        .await
        .with_context(|| format!("binding RPC to {}", config.rpc_addr))?;
    tracing::info!(
        "zipherd {} on {}: RPC {} ({} auth), backend {}",
        env!("CARGO_PKG_VERSION"),
        config.chain.bitcoind_name(),
        config.rpc_addr,
        if config.rpc_credentials.is_some() { "rpcuser" } else { "cookie" },
        match &config.backend {
            config::BackendConfig::Node { url, .. } => format!("node {url}"),
            config::BackendConfig::Lightwalletd(url) => format!("lightwalletd {url}"),
        }
    );
    // Which block path is in use. On getblock next to a loopback node, ask
    // once (in the background, about two seconds at most) whether the node's
    // indexer listener serves GetBlockRange, the same check `node_indexer`
    // gets at startup, and suggest it only then; never switch to it.
    let blocks = config.block_path();
    match (config.indexer_probe_addr(), chain::Backend::from_config(&config)) {
        (Some(addr), Ok(chain::Backend::Node(node))) => {
            tokio::spawn(async move {
                let hint = config_doc::indexer_hint(&node, addr).await;
                tracing::info!("blocks: {blocks}{hint}");
            });
        }
        _ => tracing::info!("blocks: {blocks}"),
    }
    if let Some(p) = &config.proxy {
        tracing::info!("outbound connections to other hosts go through SOCKS5 proxy {p} (no direct fallback)");
    }

    let mut stop = shutdown_rx.clone();
    let signal_tx = shutdown_tx.clone();
    let stop_signal = stop_signal()?;
    tokio::spawn(async move {
        stop_signal.await;
        let _ = signal_tx.send(true);
    });
    serve::serve(listener, rpc::router(state), serve::Limits::RPC, async move {
        let _ = stop.wait_for(|s| *s).await;
    })
    .await?;

    let _ = shutdown_tx.send(true);
    registry.shutdown().await;
    if config.rpc_credentials.is_none() {
        let _ = std::fs::remove_file(&cookie_path);
    }
    tracing::info!("zipherd stopped");
    Ok(())
}

#[cfg(all(test, unix))]
mod signal_tests {
    /// SIGTERM (systemd's and `docker stop`'s signal) starts the same
    /// graceful shutdown as SIGINT. The handler replaces the default action,
    /// so the test process itself is not terminated.
    #[tokio::test]
    async fn sigterm_starts_the_graceful_shutdown() {
        let stop = super::stop_signal().unwrap();
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            stop.await;
            let _ = tx.send(true);
        });
        let status =
            std::process::Command::new("kill").args(["-TERM", &std::process::id().to_string()]).status().unwrap();
        assert!(status.success());
        tokio::time::timeout(std::time::Duration::from_secs(10), rx.wait_for(|s| *s))
            .await
            .expect("shutdown signalled")
            .unwrap();
    }
}

#[cfg(test)]
mod command_tests {
    use super::*;

    /// The offline signer and the other commands that never reach the node do
    /// not ask it for NU8 (or anything else); the daemon and node-backed
    /// commands do.
    #[test]
    fn only_node_backed_commands_ask_the_node() {
        let cmd = |args: &[&str]| {
            let cli = Cli::try_parse_from(std::iter::once("zipherd").chain(args.iter().copied())).unwrap();
            cli.command.unwrap_or(Command::Run)
        };
        for offline in [
            &["signpczt", "--in", "a", "--out", "b"][..],
            &["decodepczt", "--in", "a"],
            &["export-watch"],
            &["init", "--offline"],
            &["fetch-params"],
        ] {
            assert!(!uses_node(&cmd(offline)), "{offline:?}");
        }
        for online in [&[][..], &["run"], &["init"], &["rescan"]] {
            assert!(uses_node(&cmd(online)), "{online:?}");
        }
    }
}
