# zipherd configuration reference

<!-- Generated from src/config_doc.rs; do not edit by hand. Regenerate with
`cargo run -- example-config --markdown > docs/config.md` (or
`UPDATE_DOCS=1 cargo test config_doc`). -->

zipherd reads `<datadir>/zipherd.toml` (default `~/.zipherd/zipherd.toml`).
Every key is optional; command-line flags (`--testnet`, `--regtest`,
`--node-rpc`, `--lightwalletd`, `--datadir`) override the file.

- `zipherd example-config` prints a commented example with every key and its
  default. `zipherd init` writes the same file into the data directory when
  there is none (it never overwrites one).
- `zipherd config` prints the settings in effect and where each comes from
  (file, environment, flag or default), with secrets shown only as `(set)`.

Tiers: **required**, decide these for every install; **common**, often
changed; **expert**, leave alone unless you know why.

The wallet passphrase is never stored in the file: zipherd reads it from
`ZIPHERD_PASSPHRASE` or asks for it. A file holding a password or secret
must be readable by its owner only (`chmod 600`).

## Required

| Key | Default (mainnet) | Tier | When to change it |
|---|---|---|---|
| `chain` | `"main"` | required | Which network: "main", "test" or "regtest" (a local test node). Change it for testnet (the --testnet flag also does) or regtest (--regtest). |
| `node_rpc` | `"http://127.0.0.1:8232"` | required | Your Zakura or Zebra node's JSON-RPC. Change it when the node is on another host or port (testnet default: port 18232). Mainnet from NU8 (height 3,685,000) needs Zakura v1.10.0 or later; Zakura 1.9.x stops following Mainnet at 3,678,627. |

## Network and node

| Key | Default (mainnet) | Tier | When to change it |
|---|---|---|---|
| `regtest` | unset | expert | Regtest only: upgrade activation heights, the same as the node's (checked at startup); only the upgrades listed are active. Unset: every upgrade from height 1. |
| `node_rpc_cookie` | unset | common | Set when the node uses cookie authentication: the path of its .cookie file. |
| `node_rpc_user` | unset | common | Set, with node_rpc_password, when the node uses a fixed RPC login instead of a cookie. |
| `node_rpc_password` | unset | common | Password for node_rpc_user. |
| `node_rpc_ca_file` | unset | expert | Set when the node's https endpoint uses a certificate from a private CA: a PEM file of CA certificates trusted in addition to the default roots, for node_rpc, compact_blocks and node_indexer. Checked at startup and by `zipherd config`. |
| `lightwalletd` | unset | expert | Set only to use a lightwalletd-compatible gRPC server instead of a node (a fallback; not with node_rpc). |
| `proxy` | unset | expert | Set to send every outbound connection to another host through a SOCKS5 proxy such as Tor. |
| `nu8_height` | unset | expert | Testnet only: pin the NU8 (post-quantum transparent) activation height instead of following the node's, which moves when a test network forks again; a node that differs is refused. Refused on Mainnet, where NU8 activates at 3,685,000. |
| `voting_config` | unset | expert | Testnet and regtest only: set to trust a self-hosted coinholder voting service's static config (pinned by its SHA-256) instead of the built-in one. Refused on mainnet. |
| `voting_ca_file` | unset | expert | Testnet and regtest only: PEM CA certificates trusted, besides the public roots, for a self-hosted voting service's HTTPS endpoints. Refused on mainnet. |

## Block source

| Key | Default (mainnet) | Tier | When to change it |
|---|---|---|---|
| `node_indexer` | unset | common | Zakura only: set when the Zakura node on this host serves its indexer gRPC listener, for the same blocks at far less node CPU (http on loopback only). Zebra's indexer listener lacks the GetBlockRange stream this uses; zipherd checks at startup and refuses to start if the stream is missing. |
| `compact_blocks` | unset | expert | Set to a compact block server you run next to your node for much faster first syncs; every range is checked against the node. |

## Sync

| Key | Default (mainnet) | Tier | When to change it |
|---|---|---|---|
| `sync_interval_secs` | `10` | expert | Seconds between sync passes; raise it to poll the node less often. |
| `store_raw_txs` | `"own"` | expert | Raw bytes of mined transactions kept in the node store: "own" keeps our sends' and unmined ones (the node gives the rest back, e.g. for gettransaction's hex); "all" keeps every one (a busy wallet's store grows by gigabytes). |
| `sync_memory` | `"auto"` | expert | "auto" uses "low" below 8 GiB of memory (the machine's, or the container's limit) and "fast" above. "low" syncs in smaller batches (about 1.6 GiB peak on a first sync instead of about 2.8 GiB, ~30 % slower); set "fast" or "low" to choose. ZIPHERD_* variables still override each knob. |

## Wallets

| Key | Default (mainnet) | Tier | When to change it |
|---|---|---|---|
| `wallet_store` | `"node"` | expert | Wallet storage next to a node: "node" or "sdk". Change it only to keep the SDK store. |
| `shared_node_store` | `true` | expert | Set false to give each new named wallet a store and a scan of its own. |

## Deposit addresses

| Key | Default (mainnet) | Tier | When to change it |
|---|---|---|---|
| `deposit_gap_limit` | `1000` | common | Raise it when many issued deposit addresses stay unfunded (10 to 100000); use the same value or larger when restoring. |
| `pq_profile` | `"custody"` | expert | Bonsai (post-quantum transparent) key profile of new accounts, "custody" (unpruned) or "regular" (pruned); a restore adopts the profile the seed's funds are under. |
| `pq_gap_limit` | `20` | expert | Unfunded Bonsai addresses in a row a restore checks and new_address may hand out past the last funded one (1 to 1000). |

## Sending

| Key | Default (mainnet) | Tier | When to change it |
|---|---|---|---|
| `zakura_pq_shield_fees` | `false` | expert | Count 1600 instead of 800 PQ input bytes per action when sweeping at least two PQ transparent coins into this wallet's Ironwood pool. The per-action rate is set separately. |
| `pq_shield_fee_per_action_zat` | `5000` | expert | Zatoshis per action for the same internal PQ sweeps (1 to 5000), independent of the input discount. Use 400 only if your node accepts it; a sweep it refuses fails and frees its coins. |
| `note_pool_target` | `1` | common | Raise it (up to 100) for bursts of withdrawals: change is split so each send can spend a note of its own. |
| `note_pool_min_zat` | `500000` | expert | Smallest note the pool splits change into, in zatoshis (at least 10000); set it near a typical withdrawal. |
| `max_tx_bytes` | `250000` | expert | Largest transaction a send may build, in bytes; 0 turns the check off. |
| `note_selection` | `"best_fit"` | expert | How a send picks its notes (node store): "best_fit" spends the smallest note that covers the payment and fee (else the fewest notes, largest first), so large notes stay spendable; "largest_first" spends the largest notes first. |
| `sapling_params_dir` | unset | expert | Set when the Sapling parameters are not in ~/.zcash-params (needed only to pay Sapling addresses, before NU8). |

## Mining (opt-in automation, default wallet, node store)

| Key | Default (mainnet) | Tier | When to change it |
|---|---|---|---|
| `consolidate_min_notes` | unset | expert | Set (2 to 1000) to merge the smallest notes into one when more than this many are spendable and the wallet is idle; off when unset. |
| `consolidate_max_fee_zat` | `100000` | expert | Largest fee one consolidation transaction may pay, in zatoshis (15000 to 100000000); bounds how many notes one merge takes. |
| `consolidate_idle_secs` | `600` | expert | Seconds without a send before consolidating. |
| `sweep_to` | unset | expert | Set to send mature coinbase to this address (a Unified Address with an Orchard receiver, or a transparent address, of this network); a watch-only wallet makes a PCZT instead. Off when unset. |
| `sweep_min_zat` | `100000000` | expert | Sweep once mature coinbase reaches this many zatoshis (100000 to 2100000000000000). |

## Deposits and events

| Key | Default (mainnet) | Tier | When to change it |
|---|---|---|---|
| `deposit_confirmations` | `10` | common | Depth at which deposits are reported as confirmed; raise it for larger amounts. |
| `webhook_url` | unset | common | Set to receive signed deposit events by HTTPS POST (needs webhook_secret). |
| `webhook_secret` | unset | common | HMAC-SHA256 key for webhook signatures, 32 characters or more. |
| `webhook_include_memos` | `false` | expert | Set true to include shielded memos in webhook events. |
| `listunspent_shielded` | `true` | common | listunspent lists the wallet's unspent shielded notes after its transparent outputs, each entry naming its pool, as zecd does. Set false for transparent outputs only, without pool, as zcashd answers and as zipherd answered before it listed notes. A caller that credits transparent deposits from listunspent must either filter on pool = "transparent" or set this false. |
| `events_retention_days` | unset | expert | Set to delete events older than this many days once every configured webhook/walletnotify has delivered them (a mining wallet records one per block). Event ids, delivery cursors and zipherd_listevents paging are unchanged; deleted events are no longer listed. Off when unset: every event is kept. |
| `notify_mempool` | `false` | expert | Set true to also get deposit.pending and deposit.dropped events for deposits in the mempool. |
| `notify_networks` | `[]` | common | Testnet and regtest send no webhooks or walletnotify unless listed here, e.g. ["test"], so a test wallet sharing this file never notifies a production endpoint; Mainnet always delivers. |
| `walletnotify` | unset | common | Set to run a command per event, as in Bitcoin Core; %s is replaced by the txid. |

## RPC access

| Key | Default (mainnet) | Tier | When to change it |
|---|---|---|---|
| `rpcbind` | `"127.0.0.1"` | common | Address the RPC listens on; a non-loopback address also needs rpcallowremote. |
| `rpcport` | `8282` | common | RPC port (testnet default: 18282). |
| `rpcuser` | unset | common | Set, with a password, for a fixed login instead of the .cookie file in the data directory. |
| `rpcpassword` | unset | common | Password for rpcuser, 16 characters or more; rpcpassword_file or ZIPHERD_RPC_PASSWORD keep it out of this file. |
| `rpcpassword_file` | unset | common | Set to read the rpcuser password from this owner-only file instead. |
| `rpcauth` | `[]` | expert | Extra salted logins, user:salt$hash; make them with `zipherd rpcauth <user>`. |
| `rpcallowedmethods` | unset | expert | Set to limit every login to these RPC methods. |
| `rpcauth_methods` | unset | expert | Set for narrower method lists for named rpcauth users, e.g. a read-only login. |
| `rpcallowremote` | `false` | expert | Set true only when RPC or health must listen on a non-loopback address; keep RPC behind TLS then. |

## Health

| Key | Default (mainnet) | Tier | When to change it |
|---|---|---|---|
| `health_port` | unset | common | Set to serve unauthenticated /healthz, /readyz and /status (sync state only). |
| `health_bind` | `"127.0.0.1"` | expert | Address for the health endpoints; a non-loopback address needs rpcallowremote. |
| `readiness` | `"synced"` | expert | When /readyz reports ready: "synced" (scanned and every transaction fetched), "scanned" or "connected". |
| `max_scan_lag` | `2` | expert | Blocks a wallet may trail the tip and still be ready. |

## Environment

| Variable | Purpose |
|---|---|
| `ZIPHERD_PASSPHRASE` | The wallet passphrase (otherwise zipherd asks for it). |
| `ZIPHERD_RPC_PASSWORD` | The `rpcuser` password, instead of `rpcpassword` in the file. |
| `ZIPHERD_DATADIR` | The data directory, like `--datadir`. |

## Sync tuning (environment only, expert)

Read from the environment, not from `zipherd.toml`. The defaults suit a node
on the same machine; values outside the accepted range fall back to the default.

| Variable | Default | Accepted | Purpose |
|---|---|---|---|
| `ZIPHERD_NODE_BATCH` | 50 | 1 to 1000 | Blocks requested per JSON-RPC `getblock` batch. |
| `ZIPHERD_NODE_INFLIGHT` | 8 | 1 to 256 | JSON-RPC batch requests outstanding at once. |
| `ZIPHERD_INDEXER_RANGE` | 1000 | 1 to 100000 | Blocks per `GetBlockRange` stream from the node's indexer listener. |
| `ZIPHERD_SCAN_BATCH` | 5000 | 1 to 100000 | Most blocks per scan batch. |
| `ZIPHERD_SCAN_BATCH_MIB` | 256 | 1 to 65536 | Compact block data per scan batch, in MiB: batches of busy blocks shrink to it (down to 100 blocks), so a first sync's memory follows this rather than the chain's traffic. |
| `ZIPHERD_PREFETCH` | 1 | 1 to 16 | Scan batches fetched ahead of the one being scanned. |
| `ZIPHERD_COMPACT_RANGE` | 1000 | 1 to 100000 | Blocks per `GetBlockRange` stream from a compact block source. |
| `ZIPHERD_COMPACT_INFLIGHT` | 8 | 1 to 64 | `GetBlockRange` streams open at once to a compact block source. |
| `ZIPHERD_DECRYPT_CHUNK` | 64 | 1 to 65536 | Outputs per batched trial decryption call. |
| `ZIPHERD_ENHANCE_CHUNK` | 256 | 1 to 100000 | Full transactions per history chunk (each applied under the store lock). |
| `ZIPHERD_HIST_FETCH_BATCH` | 32 | 1 to 1000 | Full transactions requested per JSON-RPC `getrawtransaction` batch while fetching history (1: one call each). |
| `ZIPHERD_HIST_FETCH_INFLIGHT` | 8 | 1 to 256 | History fetch requests (batches) outstanding at once. |
| `ZIPHERD_HIST_PASS_TXS` | 1000000 | 1 to 10000000 | Most full transactions one sync pass fetches for history; a larger backlog continues in the next passes, which follow at once, so new blocks are scanned in between. |
| `ZIPHERD_HIST_PASS_SECS` | 8 | 1 to 86400 | Seconds after which a sync pass fetching history gives way to scan a new block, if the node has one (checked from then on at the end of each chunk); the next pass follows at once. |
| `ZIPHERD_HIST_PASS_MAX_SECS` | 60 | 1 to 86400 | Seconds after which a sync pass fetching history gives way even without a new block (for the mempool, sends and events); the next pass follows at once. |
| `ZIPHERD_PREFILTER` | 1 | 0 or 1 | Batched trial decryption over a whole scan batch before the per-block scan; 0 turns it off. |
| `ZIPHERD_DEFER_CHANGE` | 0 | 0 or 1 | 1 tries change keys only on transactions that can hold this seed's change: about 1.7x less decryption on a restore, but a payment sent straight to a change address is missed until a rescan. |

## Example

The output of `zipherd example-config`:

```toml
# zipherd.toml: configuration for zipherd.
#
# Lines starting with "#" are comments. Commented-out keys show their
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

# ---- Required ----
# [required] Which network: "main", "test" or "regtest" (a local test node). Change it for testnet (the --testnet flag also does) or regtest (--regtest).
chain = "main"
# [required] Your Zakura or Zebra node's JSON-RPC. Change it when the node is on another host or port (testnet default: port 18232). Mainnet from NU8 (height 3,685,000) needs Zakura v1.10.0 or later; Zakura 1.9.x stops following Mainnet at 3,678,627.
node_rpc = "http://127.0.0.1:8232"

# ---- Network and node ----
# [expert] Regtest only: upgrade activation heights, the same as the node's (checked at startup); only the upgrades listed are active. Unset: every upgrade from height 1. (Unset by default.)
# regtest = { overwinter = 1, sapling = 1, blossom = 1, heartwood = 1, canopy = 1, nu5 = 1, nu6 = 1, nu6_1 = 1, nu6_2 = 1, nu6_3 = 1, nu7 = 1, nu8 = 1 }
# [common] Set when the node uses cookie authentication: the path of its .cookie file. (Unset by default.)
# node_rpc_cookie = "/path/to/node/.cookie"
# [common] Set, with node_rpc_password, when the node uses a fixed RPC login instead of a cookie. (Unset by default.)
# node_rpc_user = "zipherd"
# [common] Password for node_rpc_user. (Unset by default.)
# node_rpc_password = "node-rpc-password"
# [expert] Set when the node's https endpoint uses a certificate from a private CA: a PEM file of CA certificates trusted in addition to the default roots, for node_rpc, compact_blocks and node_indexer. Checked at startup and by `zipherd config`. (Unset by default.)
# node_rpc_ca_file = "/etc/zipherd/node-ca.pem"
# [expert] Set only to use a lightwalletd-compatible gRPC server instead of a node (a fallback; not with node_rpc). (Unset by default.)
# lightwalletd = "https://lightwalletd.example:443"
# [expert] Set to send every outbound connection to another host through a SOCKS5 proxy such as Tor. (Unset by default.)
# proxy = "127.0.0.1:9050"
# [expert] Testnet only: pin the NU8 (post-quantum transparent) activation height instead of following the node's, which moves when a test network forks again; a node that differs is refused. Refused on Mainnet, where NU8 activates at 3,685,000. (Unset by default.)
# nu8_height = 4720144
# [expert] Testnet and regtest only: set to trust a self-hosted coinholder voting service's static config (pinned by its SHA-256) instead of the built-in one. Refused on mainnet. (Unset by default.)
# voting_config = "https://127.0.0.1:8443/static.json?checksum=sha256:<hex>"
# [expert] Testnet and regtest only: PEM CA certificates trusted, besides the public roots, for a self-hosted voting service's HTTPS endpoints. Refused on mainnet. (Unset by default.)
# voting_ca_file = "/etc/zipherd/voting-ca.pem"

# ---- Block source ----
# [common] Zakura only: set when the Zakura node on this host serves its indexer gRPC listener, for the same blocks at far less node CPU (http on loopback only). Zebra's indexer listener lacks the GetBlockRange stream this uses; zipherd checks at startup and refuses to start if the stream is missing. (Unset by default.)
# node_indexer = "http://127.0.0.1:8230"
# [expert] Set to a compact block server you run next to your node for much faster first syncs; every range is checked against the node. (Unset by default.)
# compact_blocks = "http://127.0.0.1:9067"

# ---- Sync ----
# [expert] Seconds between sync passes; raise it to poll the node less often.
# sync_interval_secs = 10
# [expert] Raw bytes of mined transactions kept in the node store: "own" keeps our sends' and unmined ones (the node gives the rest back, e.g. for gettransaction's hex); "all" keeps every one (a busy wallet's store grows by gigabytes).
# store_raw_txs = "own"
# [expert] "auto" uses "low" below 8 GiB of memory (the machine's, or the container's limit) and "fast" above. "low" syncs in smaller batches (about 1.6 GiB peak on a first sync instead of about 2.8 GiB, ~30 % slower); set "fast" or "low" to choose. ZIPHERD_* variables still override each knob.
# sync_memory = "auto"

# ---- Wallets ----
# [expert] Wallet storage next to a node: "node" or "sdk". Change it only to keep the SDK store.
# wallet_store = "node"
# [expert] Set false to give each new named wallet a store and a scan of its own.
# shared_node_store = true

# ---- Deposit addresses ----
# [common] Raise it when many issued deposit addresses stay unfunded (10 to 100000); use the same value or larger when restoring.
# deposit_gap_limit = 1000
# [expert] Bonsai (post-quantum transparent) key profile of new accounts, "custody" (unpruned) or "regular" (pruned); a restore adopts the profile the seed's funds are under.
# pq_profile = "custody"
# [expert] Unfunded Bonsai addresses in a row a restore checks and new_address may hand out past the last funded one (1 to 1000).
# pq_gap_limit = 20

# ---- Sending ----
# [expert] Count 1600 instead of 800 PQ input bytes per action when sweeping at least two PQ transparent coins into this wallet's Ironwood pool. The per-action rate is set separately.
# zakura_pq_shield_fees = false
# [expert] Zatoshis per action for the same internal PQ sweeps (1 to 5000), independent of the input discount. Use 400 only if your node accepts it; a sweep it refuses fails and frees its coins.
# pq_shield_fee_per_action_zat = 5000
# [common] Raise it (up to 100) for bursts of withdrawals: change is split so each send can spend a note of its own.
# note_pool_target = 1
# [expert] Smallest note the pool splits change into, in zatoshis (at least 10000); set it near a typical withdrawal.
# note_pool_min_zat = 500000
# [expert] Largest transaction a send may build, in bytes; 0 turns the check off.
# max_tx_bytes = 250000
# [expert] How a send picks its notes (node store): "best_fit" spends the smallest note that covers the payment and fee (else the fewest notes, largest first), so large notes stay spendable; "largest_first" spends the largest notes first.
# note_selection = "best_fit"
# [expert] Set when the Sapling parameters are not in ~/.zcash-params (needed only to pay Sapling addresses, before NU8). (Unset by default.)
# sapling_params_dir = "/path/to/.zcash-params"

# ---- Mining (opt-in automation, default wallet, node store) ----
# [expert] Set (2 to 1000) to merge the smallest notes into one when more than this many are spendable and the wallet is idle; off when unset. (Unset by default.)
# consolidate_min_notes = 50
# [expert] Largest fee one consolidation transaction may pay, in zatoshis (15000 to 100000000); bounds how many notes one merge takes.
# consolidate_max_fee_zat = 100000
# [expert] Seconds without a send before consolidating.
# consolidate_idle_secs = 600
# [expert] Set to send mature coinbase to this address (a Unified Address with an Orchard receiver, or a transparent address, of this network); a watch-only wallet makes a PCZT instead. Off when unset. (Unset by default.)
# sweep_to = "u1youraddress"
# [expert] Sweep once mature coinbase reaches this many zatoshis (100000 to 2100000000000000).
# sweep_min_zat = 100000000

# ---- Deposits and events ----
# [common] Depth at which deposits are reported as confirmed; raise it for larger amounts.
# deposit_confirmations = 10
# [common] Set to receive signed deposit events by HTTPS POST (needs webhook_secret). (Unset by default.)
# webhook_url = "https://payments.example/zipherd"
# [common] HMAC-SHA256 key for webhook signatures, 32 characters or more. (Unset by default.)
# webhook_secret = "at-least-32-characters-of-random-text"
# [expert] Set true to include shielded memos in webhook events.
# webhook_include_memos = false
# [common] listunspent lists the wallet's unspent shielded notes after its transparent outputs, each entry naming its pool, as zecd does. Set false for transparent outputs only, without pool, as zcashd answers and as zipherd answered before it listed notes. A caller that credits transparent deposits from listunspent must either filter on pool = "transparent" or set this false.
# listunspent_shielded = true
# [expert] Set to delete events older than this many days once every configured webhook/walletnotify has delivered them (a mining wallet records one per block). Event ids, delivery cursors and zipherd_listevents paging are unchanged; deleted events are no longer listed. Off when unset: every event is kept. (Unset by default.)
# events_retention_days = 90
# [expert] Set true to also get deposit.pending and deposit.dropped events for deposits in the mempool.
# notify_mempool = false
# [common] Testnet and regtest send no webhooks or walletnotify unless listed here, e.g. ["test"], so a test wallet sharing this file never notifies a production endpoint; Mainnet always delivers.
# notify_networks = []
# [common] Set to run a command per event, as in Bitcoin Core; %s is replaced by the txid. (Unset by default.)
# walletnotify = "/usr/local/bin/on-deposit %s"

# ---- RPC access ----
# [common] Address the RPC listens on; a non-loopback address also needs rpcallowremote.
# rpcbind = "127.0.0.1"
# [common] RPC port (testnet default: 18282).
# rpcport = 8282
# [common] Set, with a password, for a fixed login instead of the .cookie file in the data directory. (Unset by default.)
# rpcuser = "exchange"
# [common] Password for rpcuser, 16 characters or more; rpcpassword_file or ZIPHERD_RPC_PASSWORD keep it out of this file. (Unset by default.)
# rpcpassword = "a-password-of-16-characters-or-more"
# [common] Set to read the rpcuser password from this owner-only file instead. (Unset by default.)
# rpcpassword_file = "/run/secrets/zipherd-rpc-password"
# [expert] Extra salted logins, user:salt$hash; make them with `zipherd rpcauth <user>`.
# rpcauth = []
# [expert] Set to limit every login to these RPC methods. (Unset by default.)
# rpcallowedmethods = ["getbalance", "getnewaddress"]
# [expert] Set for narrower method lists for named rpcauth users, e.g. a read-only login. (Unset by default.)
# rpcauth_methods = { watch = ["getbalance", "listtransactions"] }
# [expert] Set true only when RPC or health must listen on a non-loopback address; keep RPC behind TLS then.
# rpcallowremote = false

# ---- Health ----
# [common] Set to serve unauthenticated /healthz, /readyz and /status (sync state only). (Unset by default.)
# health_port = 8283
# [expert] Address for the health endpoints; a non-loopback address needs rpcallowremote.
# health_bind = "127.0.0.1"
# [expert] When /readyz reports ready: "synced" (scanned and every transaction fetched), "scanned" or "connected".
# readiness = "synced"
# [expert] Blocks a wallet may trail the tip and still be ready.
# max_scan_lag = 2

# ---- Environment only (expert) ----
# Sync tuning, read from the environment and not from this file. The
# defaults suit a node on the same machine.
# ZIPHERD_NODE_BATCH=50  (1 to 1000) Blocks requested per JSON-RPC `getblock` batch.
# ZIPHERD_NODE_INFLIGHT=8  (1 to 256) JSON-RPC batch requests outstanding at once.
# ZIPHERD_INDEXER_RANGE=1000  (1 to 100000) Blocks per `GetBlockRange` stream from the node's indexer listener.
# ZIPHERD_SCAN_BATCH=5000  (1 to 100000) Most blocks per scan batch.
# ZIPHERD_SCAN_BATCH_MIB=256  (1 to 65536) Compact block data per scan batch, in MiB: batches of busy blocks shrink to it (down to 100 blocks), so a first sync's memory follows this rather than the chain's traffic.
# ZIPHERD_PREFETCH=1  (1 to 16) Scan batches fetched ahead of the one being scanned.
# ZIPHERD_COMPACT_RANGE=1000  (1 to 100000) Blocks per `GetBlockRange` stream from a compact block source.
# ZIPHERD_COMPACT_INFLIGHT=8  (1 to 64) `GetBlockRange` streams open at once to a compact block source.
# ZIPHERD_DECRYPT_CHUNK=64  (1 to 65536) Outputs per batched trial decryption call.
# ZIPHERD_ENHANCE_CHUNK=256  (1 to 100000) Full transactions per history chunk (each applied under the store lock).
# ZIPHERD_HIST_FETCH_BATCH=32  (1 to 1000) Full transactions requested per JSON-RPC `getrawtransaction` batch while fetching history (1: one call each).
# ZIPHERD_HIST_FETCH_INFLIGHT=8  (1 to 256) History fetch requests (batches) outstanding at once.
# ZIPHERD_HIST_PASS_TXS=1000000  (1 to 10000000) Most full transactions one sync pass fetches for history; a larger backlog continues in the next passes, which follow at once, so new blocks are scanned in between.
# ZIPHERD_HIST_PASS_SECS=8  (1 to 86400) Seconds after which a sync pass fetching history gives way to scan a new block, if the node has one (checked from then on at the end of each chunk); the next pass follows at once.
# ZIPHERD_HIST_PASS_MAX_SECS=60  (1 to 86400) Seconds after which a sync pass fetching history gives way even without a new block (for the mempool, sends and events); the next pass follows at once.
# ZIPHERD_PREFILTER=1  (0 or 1) Batched trial decryption over a whole scan batch before the per-block scan; 0 turns it off.
# ZIPHERD_DEFER_CHANGE=0  (0 or 1) 1 tries change keys only on transactions that can hold this seed's change: about 1.7x less decryption on a restore, but a payment sent straight to a change address is missed until a rescan.
```
