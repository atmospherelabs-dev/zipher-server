# zipherd

A shielded Zcash wallet server for exchanges, custodians and mining pools.
It speaks Bitcoin Core's JSON-RPC dialect, so existing `bitcoind` integrations
work with few changes, and it is built directly on the
[Zakura](https://github.com/zakura-core/wallet-libraries) wallet libraries
(Common 7.0), the same foundation as Zakura nodes.

**Status: early (0.6). Built and tested on testnet, not audited. Sends spend Orchard/Ironwood funds (and transparent funds when asked to).**
**The default chain is mainnet: pass `--testnet` (or set `chain = "test"` in `zipherd.toml`) to use testnet.**

## Contents

- [Install](#install): [download and verify](#download-and-verify-a-release),
  [install.sh](#or-with-installsh), [create the wallet](#create-the-wallet),
  [systemd](#run-it-with-systemd), [Docker](#run-it-with-docker),
  [build from source](#build-from-source)
- [Configure and connect](#configure-and-connect): [key settings](#key-settings),
  [connecting a node](#connecting-a-node), [RPC authentication](#rpc-authentication),
  [unlocking for sends](#unlocking-for-sends), [health and status](#health-and-status)
- [Quick start for pools and exchanges](#quick-start-for-pools-and-exchanges)
- [Post-quantum mining quick start](#post-quantum-mining-quick-start)
- [Upgrading](#upgrading) and [backups](#backups)
- [What works](#what-works) (the full RPC reference; `help "<method>"` on a
  running server gives each method's arguments, defaults and errors)
- [Cold storage: offline signing](#cold-storage-offline-signing),
  [Quick start (testnet)](#quick-start-testnet), [Regtest](#regtest-local-testing),
  [Rescanning a wallet](#rescanning-a-wallet), [Store size](#store-size),
  [Security notes](#security-notes), [Mainnet NU8](#mainnet-nu8),
  [Backend](#backend), [Withdrawal bursts](#sending-withdrawal-bursts),
  [Mining](#mining), [Sync tuning](#sync-tuning), [Roadmap](#roadmap),
  [Development](#development)
- Every configuration key: [docs/config.md](docs/config.md). Installing with
  an AI agent: [docs/install-with-an-llm.md](docs/install-with-an-llm.md) and
  [llms.txt](llms.txt).

## Install

zipherd runs on Linux next to your own node: **Zakura 1.10.0 or newer
(required for mainnet NU8), or Zebra, with the transparent address index**
(see [Backend](#backend)). Release binaries are built for x86_64 and aarch64
and need glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+). Each
[release](https://github.com/atmospherelabs-dev/zipher-server/releases) has
the tarballs, `install.sh`, a `SHA256SUMS` file and build provenance
attestations from the release workflow. The options below go from simplest
to most manual.

### Download and verify a release

```sh
VERSION=X.Y.Z    # a release from the releases page
ARCH=x86_64      # or aarch64
base=https://github.com/atmospherelabs-dev/zipher-server/releases/download/v$VERSION
curl -fsSLO "$base/zipherd-$VERSION-$ARCH-linux-gnu.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS
# Optional, with the GitHub CLI: proves the release workflow built it from this repository.
gh attestation verify "zipherd-$VERSION-$ARCH-linux-gnu.tar.gz" --repo atmospherelabs-dev/zipher-server
tar -xzf "zipherd-$VERSION-$ARCH-linux-gnu.tar.gz"
sudo install -m 0755 "zipherd-$VERSION-$ARCH-linux-gnu/zipherd" /usr/local/bin/zipherd
zipherd --version
```

The tarball also holds the systemd unit (`contrib/systemd/`), the licences,
this README and the changelog.

### Or with install.sh

`install.sh` does the steps above: it picks the release (the latest, or
`--version`) and the tarball for this machine, checks it against
`SHA256SUMS`, checks the attestation when `gh` is installed and logged in
(`--attestation require` insists), and installs `/usr/local/bin/zipherd`.
With `--systemd` it also creates a `zipherd` system user, `/var/lib/zipherd`
(mode 700), `/etc/zipherd` and the systemd unit, without starting anything.
It lists every step that needs root and asks before running it through sudo
(`--yes` skips the question, `--dry-run` only shows them). From a mirror
(`--releases-url`) it insists on the attestation check. It never asks for
or stores a seed or passphrase. Download it and read it first:

```sh
curl -fsSLO https://github.com/atmospherelabs-dev/zipher-server/releases/latest/download/install.sh
curl -fsSLO https://github.com/atmospherelabs-dev/zipher-server/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
less install.sh
sh install.sh --systemd --dry-run   # what it would do
sh install.sh --systemd             # or: --version X.Y.Z
```

To upgrade, run it again with the new `--version` and restart the service.

### Create the wallet

`zipherd init` creates a wallet (or `--restore`s one), asks for the wallet
passphrase (at least 12 characters, typed twice; or read from
`ZIPHERD_PASSPHRASE`), shows the 24-word phrase once and, when there is no
`zipherd.toml` yet, writes a commented one in the data directory. **`init`
asks the node for the birthday block's tree state (and, without
`--birthday`, for the chain tip), so the node
must be reachable with the settings in effect.** When it is not at the
default address (`http://127.0.0.1:8232`, testnet `18232`) or needs a login
or cookie, write `zipherd.toml` first. As the service user (from
`install.sh --systemd` or the manual steps in the next section):

```sh
# 1. Settings first: chain ("main" or "test"), node_rpc and the node's login.
sudo -u zipherd sh -c 'umask 077; zipherd example-config > /var/lib/zipherd/zipherd.toml'
sudoedit /var/lib/zipherd/zipherd.toml
sudo -u zipherd -H zipherd --datadir /var/lib/zipherd config   # what is in effect, and from where

# 2. The wallet. Type the passphrase yourself; write the 24 words down offline.
sudo -u zipherd -H zipherd --datadir /var/lib/zipherd init
```

`zipherd --testnet example-config` prints a testnet file. If the node uses
cookie authentication, `node_rpc_cookie` must point at a file the `zipherd`
user can read.

The ways to create a wallet:

| Command | What it does |
|---|---|
| `zipherd init` | A new 24-word seed. The birthday is the node's current tip, so nothing older is scanned. |
| `zipherd init --restore --birthday <height>` | Reads an existing 24-word phrase from standard input and scans from `<height>` (required; the first block that can hold the wallet's funds, or an earlier one). |
| `zipherd init --viewing-key --birthday <height>` | A watch-only wallet: reads a Unified Full Viewing Key (`uview…`) from standard input. It sees deposits and balances and cannot send. Add `--seed-fingerprint <hex> --account 0` (from `zipherd export-watch`) to pay through an offline signer ([cold storage](#cold-storage-offline-signing)). |
| `zipherd init --offline` | An offline signer: the sealed seed only, no node and no wallet database. |

The seed is sealed in `<datadir>/<chain>/seed.json` (scrypt and
ChaCha20-Poly1305) under the passphrase. The daemon never needs the
passphrase to sync or hand out addresses; sends need the wallet unlocked
over RPC ([unlocking for sends](#unlocking-for-sends)). A wrong passphrase
cannot be recovered: keep the 24 words, which restore everything but the
service records ([backups](#backups)).

### Run it with systemd

[`contrib/systemd/zipherd.service`](contrib/systemd/zipherd.service) runs
`zipherd --datadir /var/lib/zipherd run` as the `zipherd` user with a
hardened sandbox (no new privileges, read-only system, private /tmp and
devices, no capabilities, a system call filter), restarts it on failure and
logs to the journal. The daemon does not need the wallet passphrase: sends
are unlocked over RPC with `walletpassphrase`, so the passphrase never goes
into the unit or its files. An RPC password can go in
`/etc/zipherd/zipherd.env` (root, mode 600; see
[`zipherd.env.example`](contrib/systemd/zipherd.env.example)) or, with
`LoadCredential`, in a credential file. `install.sh --systemd` installs the
unit; by hand, from the unpacked tarball:

```sh
sudo useradd --system --user-group --home-dir /var/lib/zipherd --shell /usr/sbin/nologin zipherd
sudo install -d -m 0700 -o zipherd -g zipherd /var/lib/zipherd
sudo install -m 0644 contrib/systemd/zipherd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now zipherd
journalctl -u zipherd -f
```

Put local changes (for example `After=zakurad.service`) in a drop-in with
`sudo systemctl edit zipherd`. A `walletnotify` command runs inside the same
sandbox; the unit's `MemoryDenyWriteExecute=yes` breaks scripts on JIT
runtimes (Node.js, Java), so such a script needs
`MemoryDenyWriteExecute=no` in a drop-in.

### Run it with Docker

`ghcr.io/atmospherelabs-dev/zipherd:X.Y.Z` (also `:X.Y` and `:latest`) is a
minimal image for linux/amd64 and linux/arm64 holding the release binary
([`contrib/docker/Dockerfile`](contrib/docker/Dockerfile)). It runs as user
65532 with its data directory in `/data`. zipherd listens on loopback only,
so use the host's network: it reaches the node on `127.0.0.1` and its RPC
stays on the host's loopback.

```sh
gh attestation verify oci://ghcr.io/atmospherelabs-dev/zipherd:X.Y.Z --repo atmospherelabs-dev/zipher-server
sudo install -d -m 0700 -o 65532 -g 65532 /srv/zipherd
docker run --rm ghcr.io/atmospherelabs-dev/zipherd:X.Y.Z example-config \
  | sudo install -m 0600 -o 65532 -g 65532 /dev/stdin /srv/zipherd/zipherd.toml
sudoedit /srv/zipherd/zipherd.toml                   # chain, node_rpc, node login
docker run --rm -it --network host -v /srv/zipherd:/data \
  ghcr.io/atmospherelabs-dev/zipherd:X.Y.Z init      # asks for the passphrase
docker run -d --name zipherd --restart unless-stopped --stop-timeout 120 --network host \
  -v /srv/zipherd:/data ghcr.io/atmospherelabs-dev/zipherd:X.Y.Z
docker logs -f zipherd
```

The container stops cleanly on `docker stop` (SIGINT); `--stop-timeout 120`
gives a large store time to close, as the systemd unit does.

### Build from source

```sh
git clone https://github.com/atmospherelabs-dev/zipher-server.git
cd zipher-server
git checkout vX.Y.Z
cargo build --locked --release    # Rust 1.97 and a C compiler (build-essential)
sudo install -m 0755 target/release/zipherd /usr/local/bin/zipherd
```

Then create the service user and data directory as in
[Run it with systemd](#run-it-with-systemd), or run
`sh install.sh --systemd` once for them and replace the binary afterwards.

## Configure and connect

Settings live in `zipherd.toml` at the top of the data directory
(`/var/lib/zipherd/zipherd.toml` for the service, `~/.zipherd/zipherd.toml`
by default). Every key is optional; command-line flags (`--testnet`,
`--regtest`, `--node-rpc`, `--datadir`) override the file.
`zipherd example-config` prints a commented file with every key and its
default, `zipherd config` prints what is in effect and where each value came
from (secrets show as `(set)`), and [docs/config.md](docs/config.md)
describes every key. A file holding a password or secret must be mode 600.
Each chain keeps its wallet in its own subdirectory: `<datadir>/main/`,
`<datadir>/test/` or `<datadir>/regtest/`.

### Key settings

| Key | Default | What it is for |
|---|---|---|
| `chain` | `"main"` | `"main"`, `"test"` or `"regtest"`. |
| `node_rpc` | `http://127.0.0.1:8232` (testnet `:18232`) | The node's JSON-RPC. |
| `node_rpc_cookie`, or `node_rpc_user` and `node_rpc_password` | unset | The node's login: the path of its `.cookie` file, or a fixed user and password. |
| `rpcbind`, `rpcport` | `127.0.0.1`, `8282` (testnet `18282`, regtest `18382`) | Where zipherd's JSON-RPC listens. A non-loopback `rpcbind` also needs `rpcallowremote = true`; RPC is plain HTTP, so put TLS in front. |
| `rpcuser`, `rpcpassword` / `rpcpassword_file`, `rpcauth` | unset (cookie) | RPC logins, see [RPC authentication](#rpc-authentication). |
| `health_port` | unset (off) | Serves `/healthz`, `/readyz` and `/status`, see [health and status](#health-and-status). |
| `max_tx_bytes` | `250000` | The largest transaction a send builds. Zakura from v1.9.2 relays up to 320,000 bytes; raise it only if your node relays more. |
| `deposit_gap_limit` | `1000` | Unfunded deposit addresses handed out past the last funded one; use the same or larger when restoring. |
| `deposit_confirmations` | `10` | Depth at which `deposit.confirmed` is reported. |
| `webhook_url`, `webhook_secret`, `walletnotify` | unset | Event delivery ([notifications](#what-works)). Testnet and regtest deliver only with `notify_networks`. |
| `listunspent_shielded` | `true` | `listunspent` also lists shielded notes; `false` for transparent outputs only. |

### Connecting a node

zipherd needs your own **Zakura (v1.10.0 or newer for mainnet NU8) or Zebra
node with its transparent address index**, synced, on the same host or a
trusted network. Point `node_rpc` at its JSON-RPC and give the node's login:

```toml
chain = "main"
node_rpc = "http://127.0.0.1:8232"
node_rpc_cookie = "/var/lib/zakura/.cookie"   # or node_rpc_user / node_rpc_password
```

The `zipherd` user must be able to read the cookie file (a group the node
shares, for example), and the systemd unit's sandbox hides `/home`, so the
node's cookie must not live there. If the node runs on the same host under
systemd, order zipherd after it with a drop-in (`sudo systemctl edit zipherd`:
`[Unit]` `After=zakurad.service`). In a container the cookie must be mounted
into it too. zipherd checks the node at start; `zipherd config` shows the
backend in effect. [Backend](#backend) covers TLS with a private CA, the
optional Zakura indexer stream and compact block sources.

### RPC authentication

Every RPC request needs HTTP Basic credentials, checked before the body is
read. Three kinds, usable together:

- **Cookie** (the default, when `rpcuser` is not set): at each start zipherd
  writes a fresh random `user:password` pair to `<datadir>/<chain>/.cookie`
  (owner-only) and removes it on a clean stop. Local tools read it:
  `curl -u "$(cat ~/.zipherd/main/.cookie)" …`, or as the service user
  `sudo cat /var/lib/zipherd/main/.cookie`.
- **`rpcuser` and a password** of 16 or more characters: `rpcpassword` in
  `zipherd.toml`, or better `rpcpassword_file`, `ZIPHERD_RPC_PASSWORD` in
  `/etc/zipherd/zipherd.env`, or the unit's `LoadCredential`. No cookie is
  written then.
- **`rpcauth`**: salted logins for each client. `zipherd rpcauth payouts`
  prints a line to add to `zipherd.toml` (and generates a password unless you
  give one); only the salted hash is stored.

`rpcallowedmethods` limits every login to a list of methods, and
`[rpcauth_methods]` narrows named `rpcauth` users further, for example a
read-only monitoring login:

```toml
rpcauth = ["payouts:…", "watch:…"]
rpcauth_methods = { watch = ["getbalances", "listtransactions", "getwalletinfo"] }
```

Requests are Bitcoin Core's JSON-RPC (1.0 or 2.0 envelopes, batches, its
HTTP status and error codes) on `http://127.0.0.1:8282/`; a named wallet is
at `/wallet/<name>`. A send that carries an `Idempotency-Key` header (1 to
128 visible ASCII characters) is made at most once, however often it is
retried. The examples below use this helper, which keeps the request body
(and so a passphrase) off the command line:

```sh
COOKIE=$(sudo cat /var/lib/zipherd/main/.cookie)     # changes at each restart
rpc() {  # rpc METHOD ['JSON params'] ['Idempotency-Key']
  body=$(printf '{"jsonrpc":"1.0","id":1,"method":"%s","params":%s}' "$1" "${2:-[]}")
  if [ -n "${3-}" ]; then set -- -H "Idempotency-Key: $3"; else set --; fi
  printf '%s' "$body" | curl -s -u "$COOKIE" "$@" --data-binary @- http://127.0.0.1:8282/
}
rpc getwalletinfo
rpc help                       # one line per method
rpc help '["z_sendmany"]'      # arguments, defaults and errors of one method
```

### Unlocking for sends

The daemon starts locked: it syncs, hands out addresses and reports balances
without the passphrase, and refuses to sign (-13) until it is unlocked.
After every start, a person (or your secrets tooling) unlocks it for a time
in seconds:

```sh
read -rs PASS && rpc walletpassphrase "[\"$PASS\", 86400]"; unset PASS
```

(A passphrase containing `"` or `\` needs JSON escaping.) `walletlock` locks
it again at once. `/status` and `getwalletinfo.unlocked_until` show whether
it is unlocked. Never put the passphrase in `zipherd.toml`, the unit or its
environment file.

### Health and status

Set `health_port` (for example `health_port = 8283`) to serve these on
`127.0.0.1` without credentials; they report sync state only:

- `/healthz`: 200 `ok` while the process answers.
- `/readyz`: 200 when every wallet is ready, else 503 with a `reason`
  (`syncing`, `fetching_transactions`, `sync_stalled`, `upstream_down`,
  `sync_stopped`). `readiness` (`synced`, `scanned` or `connected`) and
  `max_scan_lag` (default 2 blocks) decide what ready means.
- `/status`: always 200, the same information as JSON.

```sh
curl -s http://127.0.0.1:8283/status
# {"ready":true,"locked":true,"network":"main","wallets":{"default":{"ready":true,
#  "connected":true,"chain_tip":…,"scanned":…,"scan_lag":0,"fetching_transactions":false,
#  "history_remaining":…,"locked":true,"last_error":null,"last_pass_age_secs":4,…}}}
```

`locked: true` means sends need `walletpassphrase`. Alert on `ready` false
for more than a few minutes, on `last_error`, and on `locked` if your
payouts should be running.

## Quick start for pools and exchanges

The calls a pool's or exchange's back end needs, with the `rpc` helper above.
Amounts are ZEC unless a field or argument says zatoshis.

1. **Deposit addresses.** `rpc getnewaddress` hands out a fresh Unified
   Address (Orchard) per call; `rpc getnewaddress '["", "transparent"]'` a
   transparent one. Record which customer got which address: zipherd keeps
   the addresses, not the customers.

2. **Receiving.** Credit a deposit once it is `deposit.confirmed` (webhook,
   `walletnotify` or `rpc zipherd_listevents '[<last id>]'`), or poll
   `rpc listsinceblock '["<lastblock>", 10]'` and credit entries with
   `category: "receive"` and enough confirmations, once per txid, pool and
   vout. Shielded deposits carry their memo (`memo`, `memoStr`).

3. **Balances.** `getbalance` is what a send can spend now: **shielded funds
   only**. Transparent funds (deposits to t-addresses, transparent coinbase)
   are in `rpc getbalances` under `transparent`, post-quantum coins under
   `post_quantum`, coinbase under 100 blocks deep under `immature`, and what
   unmined sends hold under `held`. `z_gettotalbalance` gives zcashd's
   all-pools total.

4. **Payouts.** Unlock the wallet ([above](#unlocking-for-sends)), then send
   each payout under an idempotency key your database stores with it:

   ```sh
   rpc z_sendmany '["ANY_SHIELDED", [{"address": "u1…", "amount": 1.25},
       {"address": "t1…", "amount": 0.5}], null, null, "AllowRevealedRecipients"]' payout-2026-12-20-0001
   # {"result":"opid-…","error":null,"id":1}
   rpc z_waitforoperation '["opid-…", 120]'      # timeout in seconds
   # {"result":{"id":"opid-…","status":"success","result":{"txid":"…"},…,"finished":true},…}
   ```

   `AllowRevealedRecipients` is needed when any recipient is transparent; an
   all-shielded payout needs no policy. If the call or the wait fails in a
   way you cannot read (a timeout, a restart: operations live in memory),
   **send the same request with the same key again**: it never pays twice
   and answers with the first transaction. `rpc zipherd_sendstatus
   '["payout-2026-12-20-0001"]'` reports `final_paid` at 10 confirmations, or
   `final_not_paid` once the transaction expired unmined: only then pay again,
   under a new key. `sendtoaddress` and `sendmany` pay synchronously and
   return the txid; a batch too large for one transaction is refused there:
   use `zipherd_payout`, which splits it ([Mining](#mining)).

5. **Coinbase.** Prefer shielded coinbase: set the node's `miner_address` to
   `rpc zipherd_mineraddress`, and rewards arrive as notes, spendable after
   100 blocks, with `coinbase.*` events. Transparent coinbase must be
   shielded before sends can spend it: `rpc z_shieldcoinbase '["*",
   "ANY_ORCHARD"]'` shields up to 50 mature outputs per call (answering
   `shieldingUTXOs` and `remainingUTXOs`); repeat while `remainingUTXOs` is
   not 0. `zipherd_shield` shields every spendable transparent output,
   deposits included.

6. **Many small notes.** Thousands of small notes make payouts large and
   slow. `rpc z_mergetoaddress '[["ANY_SHIELDED"], "<one of your Unified
   Addresses>"]'` merges up to 200 notes per call, smallest first (about 74
   fit one transaction at the default `max_tx_bytes`), answering
   `remainingNotes`; repeat while it is not 0. `consolidate_min_notes` does
   this automatically while the wallet is idle ([Mining](#mining)).

7. **Watch it.** `/readyz` or `rpc waitforsync` before trusting balances
   after a start; `zipherd_listevents` for the event log; `journalctl -u
   zipherd` for errors.

## Mining and payouts through one endpoint

Pool software that knows a single daemon can use zipherd for both. The mining
calls (`getblocktemplate`, `submitblock`, `getblock`, `getblocksubsidy`,
`getmininginfo`, `getnetworksolps`, `getnetworkhashps`, `getdifficulty`) go to
your node and its answers come back as they are:

```sh
rpc getblocktemplate
rpc submitblock '["<block hex>"]'     # null: accepted; otherwise the node's reason
```

Your node builds the templates and decides who is paid, so set its miner
address (Zakura and Zebra: `mining.miner_address`) to one of this wallet's;
until then `getblocktemplate` returns the node's error. A `getblocktemplate`
with a `longpollid` is held until the node has new work. Give a stratum server
its own login limited to these calls (`rpcauth_methods` in
[docs/config.md](docs/config.md)), so that it cannot send funds.

## Post-quantum mining quick start

From NU8 (Mainnet height 3,685,000) block rewards can be paid to a
post-quantum (Bonsai) transparent address. zipherd gives the wallet one
such mining address, finds the rewards paid to it and shields them into
Ironwood. It needs the node store (the default next to a node).

```sh
rpc walletpassphrase …                                    # see "Unlocking for sends"
rpc z_getaddressforaccount '[0, ["pq"], 0, null, true]'   # the mining address
# {"account":0,"diversifier_index":0,"receiver_types":["pq"],"address":"tu…"}
```

The address is the wallet's Bonsai key 0, the same on every call and after a
restore. `allow_reuse` (`true`, the last argument) must be given the first
time, since every reward to it is publicly linked to the others; the fourth
argument, the key profile (`"regular"` or `"high-volume"`), may stay `null`
and must match the wallet's keys when given. Have your node or pool software
pay block rewards to that address. Then:

```sh
rpc z_listunspent '[1, 9999999, false, ["tu…"]]'   # rewards: category immature, then generate
rpc z_getbalance '["tu…"]'                         # mature, spendable rewards only
rpc z_shieldcoinbase '["tu…", "ANY_ORCHARD"]'      # or a payout wallet's Unified Address
rpc z_waitforoperation '["opid-…", 300]'
```

Rewards mature after 100 blocks. One `z_shieldcoinbase` from a Bonsai
address shields up to 20 rewards (the wallet libraries' cap; `limit` up to
30 at the default `max_tx_bytes`, `0` for as many as fit), with no memo
(refused, -8), into this wallet's Ironwood pool (`ANY_ORCHARD`) or another
wallet's Unified Address with an Orchard receiver; repeat while
`remainingUTXOs` is not 0. Post-quantum signatures are large (a single-key
input is 7,903 bytes) and each takes a key rebuild of about 3.5 CPU-seconds
on the default `custody` profile, so a shielding of 20 rewards takes a
while; follow it with `z_waitforoperation`. Bonsai addresses for payments
from others (`getnewaddress "" "bonsai"`) and paying from Bonsai coins
(`zipherd_pqsend`) are described under [What works](#what-works).

## Upgrading

Read the release's [CHANGELOG](CHANGELOG.md) section first; **Breaking**
entries need action before the upgrade. Then, for a systemd install:

```sh
curl -fsSLO https://github.com/atmospherelabs-dev/zipher-server/releases/download/vX.Y.Z/install.sh
sh install.sh --systemd --version X.Y.Z   # verifies, then replaces the binary and unit
sudo systemctl restart zipherd
journalctl -u zipherd -f                  # it may migrate its stores on the first start
rpc zipherd_version                       # then unlock again: a restart locks the wallet
```

A running zipherd keeps its binary until restarted. With Docker, verify and
pull the new tag, then `docker stop zipherd`, `docker rm zipherd` and the
same `docker run -d …` with the new tag. From source, check out the new tag
and build as before.

Breaking changes in 0.6.0 (see the changelog for all changes):

- `z_waitforoperation`'s timeout is in **seconds** (default 120, at most
  3600, 0 answers at once); it was milliseconds. Callers that passed
  milliseconds must divide by 1,000.
- Operation status objects carry zcashd's named `params` (`fromaddress`,
  `amounts`, `minconf`, `toaddress`, ...) instead of the positional
  arguments, and an integer `execution_secs`.
- `getnetworkinfo` describes zipherd (`subversion` `/zipherd:X.Y.Z/`,
  `version` in zcashd's encoding); the node's own are `node_version` and
  `node_subversion`.
- `z_shieldcoinbase` checks arguments first (-8), then the unlock (-13),
  then the funds (-6, was -4).

Earlier: from 0.4.0 `listunspent` also lists shielded notes, each entry
with a `pool`; code that credits transparent deposits from it must keep only
`pool == "transparent"` entries (or set `listunspent_shielded = false`).

**Rolling back** is the same with the older `--version`. Keep the data
directory as it is: never put back an older copy of `zipherd.sqlite`, which
holds the send log and Idempotency-Keys, since a retried payout key it no
longer knows would be paid again. An older build does not know states a
newer one may have written (see the downgrade note under
[What works](#what-works), sends that became `invalid`), so prefer rolling
forward to a fixed release.

## Backups

- **The 24-word phrase**, written down offline when the wallet was created.
  With the passphrase it is in the sealed `seed.json`. It restores the funds
  and keys (`zipherd init --restore --birthday <height>`), not the records
  below.
- **The data directory** (`/var/lib/zipherd` or `~/.zipherd`):
  `zipherd.toml` and, per chain, `seed.json`, `zipherd.sqlite` (send log,
  Idempotency-Keys, payout batches, events and delivery cursors: these exist
  nowhere else), `lean.sqlite` (the node store: notes, history and the addresses
  handed out; all but which addresses were handed out can be read from the
  chain again), `wallet.sqlite` and `wallets/` (named wallets). Also
  `/etc/zipherd/zipherd.env` if you use it.

Copy the databases consistently: stop zipherd and archive the directory
(`sudo systemctl stop zipherd && sudo tar -C /var/lib -czf
zipherd-$(date +%F).tar.gz zipherd && sudo systemctl start zipherd`), or
copy each live database with `sqlite3 <file> ".backup '<copy>'"`. Back up
after each payout run, or continuously, rather than daily: a restore from an
old `zipherd.sqlite` has the replay risk described under rolling back. The
backups hold wallet history and addresses: encrypt them. A restore from the
phrase alone may hand out again addresses that were handed out but never
paid, so keep your own address-to-customer records.

## What works

- `zipherd init`: creates a wallet (24-word phrase, shown once) or restores one
  (`--restore --birthday <height>`). The phrase is sealed in `seed.json` with
  scrypt + ChaCha20-Poly1305 under an operator passphrase; the daemon does not
  need it to sync or hand out addresses.
- Next to your own Zakura or Zebra node (the default backend, `node_rpc`),
  zipherd keeps its wallet in the **node store** (`<datadir>/<chain>/lean.sqlite`):
  only the current 2^16-leaf shard of each commitment tree, stored note paths
  for completed shards and the node's shard roots, so a 100,000-block restore
  takes seconds and the database stays small. Witness trees are kept in memory
  between sends and extended per block; every send first checks its tree roots
  against the node's (`z_gettreestate`) and refuses to sign on a mismatch.
  `wallet_store = "sdk"` keeps the Zakura SDK store instead; a lightwalletd
  backend always uses it. An SDK wallet is migrated to the node store at start
  (balances answer `-28` until it has caught up).
- One scan serves every account; reorgs up to 100 blocks rewind in place.
  Named wallets (`createwallet`, `loadwallet`, `/wallet/<name>`) are accounts
  in the default wallet's node store, each with its own seed, passphrase,
  addresses, events and webhooks tag: every block is fetched and
  trial-decrypted once for all of them. A wallet joining an already-scanned
  store catches up from its birthday on its own, then merges. A wallet sees
  only its own account. `shared_node_store = false` gives new named wallets a
  store and a scan of their own; a named wallet that already has one keeps it.
- JSON-RPC on `127.0.0.1` with Bitcoin Core cookie authentication
  (`<datadir>/<chain>/.cookie`), `rpcuser`/`rpcpassword` (16+ characters; or
  `rpcpassword_file`, or `ZIPHERD_RPC_PASSWORD`) and salted `rpcauth`
  credentials (`zipherd rpcauth <user>` prints one). `rpcallowedmethods` limits
  every credential; `[rpcauth_methods]` narrows named users further, e.g. a
  read-only monitoring login. JSON-RPC 1.0 and 2.0 envelopes, batches, and
  Bitcoin Core's HTTP status and error codes. `getblockchaininfo`,
  `getblockcount`, `getbestblockhash`, `getwalletinfo`, `getnewaddress`,
  `z_getaddressforaccount` (receiver types, exact diversifier index),
  `getbalance`, `getbalances`, `waitforsync`, `waitfor*`, `ping`, `getrpcinfo`,
  `help`, `uptime`, `stop`. `getblockchaininfo` has zcashd's fields
  (`estimatedheight`, `difficulty`, `size_on_disk`, `upgrades` keyed by
  branch id, `consensus.chaintip`/`nextblock`, `initial_block_download_complete`);
  `initialblockdownload` stays true until the wallet has scanned to the
  node's tip and fetched every transaction the scan found, and
  `bestblockhash` is `""`, never `null`, before the first scan. A wallet
  does not check proof of work, so `difficulty` is 1 and `size_on_disk` 0.
  `waitfornewblock`, `waitforblock` and `waitforblockheight` take Bitcoin
  Core's millisecond timeout (omitted or 0: up to an hour, then the current
  tip, as on any timeout); `waitfornewblock` also returns on a reorg to
  another block at the same height, and a malformed hash, height or
  negative timeout is refused before waiting. `waitforsync` also reports
  `imported`, `pending_enhancements` and `enhanced_through`.
  - `getwalletinfo` has zcashd's and Bitcoin Core's fields: `walletversion`
    (169900), `format` (`"sqlite"`), `txcount` (transactions recorded for
    the wallet; on the node store it grows as history is fetched),
    `keypoolsize` 1 and `keypoolsize_hd_internal` 0 (addresses are derived
    on demand), `enhanced_through` (history, memos included, is complete
    through this height; the scanned height once every transaction is
    fetched), `fetch_memos` (always `true`: zipherd fetches every full
    transaction) and `scanning`: `false` when synced, else
    `{"duration": seconds since the wallet fell behind, "progress": 0..1}`.
  - `getbalance ( "*" minconf include_watchonly inZat )` returns the funds a
    default send (`z_sendmany`, `sendtoaddress`) can spend: shielded funds
    only. Transparent funds, such as coinbase not yet shielded, are not
    included (zcashd counts only transparent funds here, zecd counts both);
    read them from `getbalances`' `transparent` section or
    `z_gettotalbalance`. `minconf` 0 adds the change of the wallet's own unmined
    sends, as zcashd counts its trusted unconfirmed outputs (never payments
    from others still in the mempool). `inZat` true answers in zatoshis, as
    an integer (zcashd).
  - `getnetworkinfo` describes zipherd: `subversion` is `/zipherd:0.6.4/` and
    `version` zipherd's version in zcashd's encoding (`major*1000000 +
    minor*10000 + patch*100 + 50`, 25 instead of 50 for a pre-release: 0.6.1
    is 60250). On the node backend the node's other fields follow
    (`connections`, `relayfee`, ...), its own version and user agent as
    `node_version` and `node_subversion`.
  - `zipherd_version` returns `{"version", "rev", "network"}`: `rev` is the
    source commit (`zipherd.rev` next to a release binary, or `ZIPHERD_REV`
    at build time), `null` when the build records none.
- Health endpoints for probes and wallet pages: `/healthz`, `/readyz` and
  `/status`. **They are off by default: set `health_port` (for example
  `health_port = 8283` in `zipherd.toml`) to serve them** on `127.0.0.1`
  (`health_bind` for another address; a non-loopback one needs
  `rpcallowremote = true`). They need no credentials, report sync state
  only and never wait on the wallet. `/status` (always 200) and `/readyz`
  (200 when ready, else 503 with a `reason`) return `ready`, `locked`
  (needs `walletpassphrase` to send) and per wallet under `wallets.<name>`
  `scan_lag` (blocks behind the node's tip), `chain_tip`, `scanned` and
  history progress, in the same shape as zecd's status listener.
  `readiness` (`synced`, `scanned` or `connected`) and `max_scan_lag` decide
  when a wallet counts as ready. Example: `curl -s
  http://127.0.0.1:8283/status`.
- Sends: `walletpassphrase`/`walletlock` (timed unlock, as in Bitcoin Core),
  `sendtoaddress`, `sendmany`, and `z_sendmany` (hex memos, zcashd privacy
  policy for transparent recipients) with `z_getoperationstatus`,
  `z_getoperationresult` and `z_listoperationids`. Fees follow ZIP-317.
  Operations are listed oldest first; an operation's `params` is the call's
  named context as zcashd builds it (`z_sendmany`: `fromaddress`, `amounts`,
  `minconf`; `z_shieldcoinbase`: `fromaddress`, `toaddress`;
  `z_mergetoaddress`: `fromaddresses`, `toaddress`) and `execution_secs`,
  the whole seconds a finished (successful or failed) operation ran. An omitted, `null` or empty id list means every operation;
  a malformed id is refused (-8). `z_waitforoperation "opid" ( timeout )`
  waits up to `timeout` **seconds** (default 120, at most 3600, 0 answers at
  once) and returns the status object plus `finished` (`false` when the
  timeout passed first; not an error); it does not consume the result.
  zcashd's explicit `fee` argument (`z_sendmany`, `z_mergetoaddress`,
  `z_shieldcoinbase`) may be any non-negative number, as in zecd: it is
  logged and the wallet calculates the fee instead (a negative or non-numeric fee
  is `-3`); Bitcoin Core's `fee_rate` (`sendtoaddress`, `sendmany`) is
  refused. `sendtoaddress` takes
  a hex memo for a shielded recipient at argument 11 (zecd's position, at most
  512 bytes), and with `verbose` (`sendtoaddress` argument 10, `sendmany` 9)
  both answer `{"txid", "fee_reason": "ZIP 317"}`. `minconf` 0 (`z_sendmany`,
  `sendmany`) means the default depths (3 confirmations for the wallet's own
  change, 10 for received funds), never unconfirmed notes. `privacyPolicy`
  `"LegacyCompat"` (zcashd's default name) means `FullPrivacy`, zcashd's
  meaning without the deprecated `legacy_privacy` option. `z_sendmany`
  refuses unknown keys in an amount object and a repeated address (`-8`), and
  takes a zero amount for a shielded recipient (a memo-only payment).
  Every send is built as a PCZT, proven, signed by a replaceable local signer,
  stored, then broadcast. Unmined transactions are rebroadcast until mined or
  expired. A transaction over `max_tx_bytes` (default 250,000, what nodes relay)
  is refused as soon as its inputs are selected, before any witness or proof;
  the error says what the largest notes one transaction can spend would pay.
  Note selection (node store, `note_selection`): by default (`best_fit`) a
  payment spends the smallest single note that covers the amount and the
  ZIP-317 fee, in the first allowed pool that can pay it; when no single note
  does, that pool's largest notes first, the last one the smallest that
  completes the sum. Staying in one pool can take a few more notes (actions,
  fee) than largest-first across pools; a selection over the per-transaction
  note limit falls back to largest-first across pools, and when no single
  pool can pay, it is largest-first across pools. Small
  payments then leave large notes spendable instead of turning one into
  unconfirmed change. `largest_first` keeps the earlier behaviour. Notes held
  by unmined sends or open PCZTs, notes above the anchor or short of `minconf`,
  and dust are never selected either way. The SDK store (`wallet_store =
  "sdk"`) uses the wallet libraries' own selection. On the node store, the
  store is locked only to prepare a send (selection, witnesses) and to record
  it, not while it is proved and signed, so other RPCs answer meanwhile; a
  send whose notes were spent or held in between is built again from the new
  state. `walletpassphrasechange` re-seals the seed
  atomically; `sendrawtransaction` relays a transaction built elsewhere.
- Shielded sources: `ANY_SHIELDED`, `ANY_ORCHARD`, `ANY_ZADDR` and the
  wallet's own shielded or unified addresses spend Orchard and Ironwood notes
  (from NU8 the Orchard protocol's notes are Ironwood, so `ANY_ORCHARD` keeps
  finding them); `ANY_IRONWOOD` merges Ironwood notes only. Sapling notes are
  spent only by `zipherd_sweepsapling`. `ANY_TADDR` spends transparent UTXOs.
- `z_mergetoaddress ["fromaddress",..] "toaddress" ( fee transparent_limit
  shielded_limit "memo" "privacyPolicy" )`: on the node store one call merges
  at most `shielded_limit` notes (default 200) or `transparent_limit` UTXOs
  (default 50), smallest first, and never more than one transaction under
  `max_tx_bytes` holds; `0`, like a limit above that, means as many as fit
  (about 74 notes at 250,000 bytes). It answers zcashd's `mergingNotes`,
  `mergingShieldedValue`, `remainingNotes`, `remainingShieldedValue`,
  `mergingUTXOs`, `mergingTransparentValue`, `remainingUTXOs`,
  `remainingTransparentValue` and `opid`: call again while `remaining*` is
  not zero. The counts are those at the time of the call (notes are picked
  again when the transaction is built). Notes worth no more than the
  5,000-zatoshi fee their spend adds are neither merged nor counted. With
  nothing to merge it fails at once (-6; when the only transparent funds are
  too recent, the message says they are not deep enough to shield yet: ZIP
  315 asks for 10 confirmations). Transparent funds merge into this wallet's
  shielded pool: `toaddress` must be one of this wallet's shielded addresses,
  and it is paid exactly the merged outputs less the fee, with no change (it
  shows as received at that address). One call merges at most 1,333 UTXOs (the wallet libraries'
  shielding cap). The SDK store merges everything spendable and answers only
  the `opid`.
- TEX addresses (ZIP 320, used by exchanges that only accept funds from
  transparent inputs) can be paid with `sendtoaddress`, `sendmany` or
  `z_sendmany` (privacy policy `AllowRevealedRecipients` or weaker), as the
  only recipient and without a memo. zipherd builds two transactions: the
  amount plus a 10,000-zatoshi hop fee from shielded notes to a fresh one-time
  transparent address of the wallet, then exactly that output to the TEX
  address. The call returns the second transaction's txid (the payment); the
  Idempotency-Key and `zipherd_sendstatus` follow it. History lists the
  payment to the `tex` address with the hop's fee, and the hop as a fee-only
  send. If the payment never confirms, the hop's output stays in the wallet as
  transparent funds. Needs the node store.
- Post-quantum transparent (Bonsai, NU8; **from NU8 on Mainnet and test networks, alpha**):
  - Addresses: `getnewaddress "" "bonsai"` issues a key from the unlocked seed
    and returns its `tu…` address (`tutest…` on Testnet); `validateaddress`
    reports it as `post_quantum`, `ismine`. Coins are found through the node's
    address index, reported under `post_quantum` in `getbalances`, and listed
    in history.
  - Paying: `sendtoaddress`, `sendmany` and `z_sendmany` pay a Bonsai address
    from Ironwood notes (it must be the only recipient, with no memo).
    `zipherd_pqsend "transparent"|"bonsai" "to" amount|"max"` pays from
    transparent or Bonsai coins; `to` = `"shield"` moves Bonsai coins into the
    wallet's Ironwood pool. `zipherd_pqsend` is a send like any other: it
    takes an `Idempotency-Key` (a retry pays once), is recorded in the send
    log before the wallet commits it, shows in `zipherd_sendstatus` and is
    rebroadcast until mined or expired. It returns `{"txid", "fee"}`. A single-key Bonsai input is 7,903 bytes. From NU8,
    ZIP 317 (revision 3) counts one logical action per 800 post-quantum input
    bytes and per 160 legacy transparent input bytes, summed over the inputs
    before rounding, as Common 7.0 and Zakura v1.10.0's mempool do: one Bonsai
    input costs 10 logical actions (0.0005 ZEC at the standard rate), two cost
    20 (0.001 ZEC). Earlier builds, at 160 bytes per action for every input,
    charged 50 and 99.
  - **Batched Bonsai shielding fees.** Standard ZIP 317 fees apply by default.
    Two independent settings apply to
    `zipherd_pqsend "bonsai" "shield" "max"` and `z_shieldcoinbase` from a
    PQ transparent address to `ANY_ORCHARD` when sweeping at least two PQ
    transparent coins into the wallet's own Ironwood pool. Single inputs,
    fixed amounts and explicit recipients keep the standard fee.

    To use both [Zakura v1.10.3+ discounts](https://github.com/zakura-core/zakura/pull/3068),
    put both lines at the top level of `zipherd.toml` and restart zipherd.
    For just one discount, include only its line. The rate can only be lowered
    (1 to 5,000).

    The byte discount needs Zakura v1.10.3 or later. If your own node refuses
    the fee, the call fails with the node's reason (`z_shieldcoinbase` in its
    operation result), nothing is relayed and the coins are free again: update
    the node or remove the settings, restart zipherd, and send again with a new
    `Idempotency-Key`. If your node accepts it but others do not relay it, it
    waits for a miner that does, or expires and frees the coins.

    ```toml
    zakura_pq_shield_fees = true       # 1,600 combined PQ input bytes per action (default 800)
    pq_shield_fee_per_action_zat = 400 # zatoshis per action, including Ironwood (default 5,000)
    ```

    The wallet adds the PQ input bytes before rounding up to whole actions,
    then adds the Ironwood actions and multiplies by the rate.
  - Key profile (`pq_profile`): `"custody"` (unpruned, the default) or
    `"regular"` (pruned). Custody keys allow 2^28 signatures each instead of
    2^21, which is what a server that signs often needs. Building one takes
    about 3.5 CPU-seconds, spread over every core (~0.2 s on 16 cores), and
    every signature rebuilds it; a regular key takes ~30 ms. One seed gives
    different keys and addresses under each profile, so an account keeps the
    profile of its first key, and a restore detects which one was used.
  - Restore: after `walletpassphrase` returns, the wallet derives keys in the
    background and asks the node which received funds, until `pq_gap_limit`
    keys in a row have not (default 20); `getbalances` shows
    `post_quantum.discovery` as `running`, `done` or `failed` (a failure is
    also logged as a warning; unlock again to retry). No more than
    `pq_gap_limit` unfunded addresses are handed out past the last funded one.
    The gap is separate from `deposit_gap_limit` because each custody key is
    costly to derive: 20 keys take ~5 s on 16 cores. A restore checks both
    profiles; if both hold funds it keeps the configured one and reports
    `post_quantum.other_profile_funded`. While a restore has not yet found the
    account's profile (every unlock runs discovery again until the wallet has
    a Bonsai key), `getnewaddress "" "bonsai"` waits for it, up to 90 s, then
    asks you to retry shortly.
    A restored wallet cannot know which addresses were handed out but never
    paid, so it may hand them out again. Discovery here continues past unpaid
    addresses (up to the gap); wallets following the libraries' rule stop at
    the first unpaid one, so restore such a seed in zipherd, not elsewhere.
    `walletlock` stops a running discovery.
  - Payments spend the largest coins first, only as many as the amount and fee
    need, and at most what fits in one transaction under `max_tx_bytes`,
    keeping 12,000 bytes for outputs and a shielding bundle: 30 Bonsai inputs
    at the default 250,000, 38 at 320,000; `"max"` sends that many. Zakura
    nodes from v1.9.2 relay up to 320,000 bytes by default (ZIP 273's limit);
    v1.9.1 and earlier relay 250,000, so the default stays there and a wallet
    whose node relays more can raise `max_tx_bytes`.
  - NU8 height: on Testnet, read from the node at startup and on every sync
    pass, so the wallet follows a test network that moves its fork
    (`nu8_height` pins it; a node that disagrees is then an error).
  - Starts at NU8 on every network: addresses, key derivation, discovery
    and payments are refused until the next block is NU8's activation block
    (Mainnet 3,685,000), with an error that names it. The key derivation
    matches the wallet libraries' published recovery vectors and ZIP 333
    derivation vectors on Mainnet as on Testnet.
  - The address typecode is provisional: Common 7.0 and ZIP 273 (Draft)
    give the post-quantum receiver typecode 0x04 until the ZIP process
    assigns a permanent one. If it changes, `tu…` addresses already handed
    out stop parsing in updated wallets and must be issued again; coins
    already received stay spendable, since an output holds the key's
    commitment, not the typecode. Other wallets on the same libraries (for
    example Vizor's vault) issue the same 0x04 addresses.
  - Key profile: new accounts use "custody" keys (`pq_profile`), so one seed
    gives different Bonsai addresses in zipherd than in a wallet on the
    libraries' "regular" profile. The profile is recorded when a wallet is
    created (`init`, `createwallet`), so `pq_profile = "regular"` must be set
    before then; a restore adopts the profile its funds are under. Keys and
    addresses issued on test networks by earlier builds are unchanged.
  - A restore runs its discovery after `walletpassphrase` once NU8 is
    active. Unlocked earlier, it waits (logged): the first `getnewaddress ""
    "bonsai"` after activation starts it and asks to retry, so funded keys
    are never handed out again as new.
  - A v7 coinbase (NU8) has no coinbase input; zipherd recognizes it by its
    coinbase bundle (or Zakura's `coinbase` object), so its transparent and
    Bonsai outputs wait 100 blocks like any coinbase output.
  - From NU8, new addresses carry no Sapling receiver (ZIP 219), and asking
    for one is refused. Payments to a Sapling-only address are refused too:
    the Sapling pool takes no new funds. Sapling notes are spent only by
    `zipherd_sweepsapling`, which moves them into Ironwood. A Unified Address with an Orchard receiver is paid in Orchard.
  - Versions: wallet-libraries 0.2.0-rc.2 (the voting library, `zcash_voting`
    5.5.0, pins it; rc.3 changed only discovery code zipherd does not use) and Common 7.0.0
    (`910a126`) for every Common crate, all from crates.io, with Bonsai
    `zpq-blake2-160` 0.4.0 (the same code as the 0.4.0-rc.3 that 0.2.1 and
    earlier used). Keys and signatures from 0.4.0-rc.2
    builds remain valid. Addresses are checked against Common's published post-quantum
    receiver vectors (`testdata/pq_receiver_vectors.json`). Spends are signed under the fixed context
    `ZcashT`, the same on every network. This follows the Bonsai test network
    reset: the same seed now gives different Bonsai keys and addresses than
    builds on earlier versions, and their signatures no longer verify, so
    Bonsai coins received with an earlier build are not found or spendable by
    this one.
- Withdrawal idempotency: send an `Idempotency-Key` HTTP header. A retry with
  the same key and the same payment (however the JSON is written) returns the
  original txid or error and never builds a second transaction; reusing a key
  for a different payment is refused. A request that fails before anything is
  signed releases its key, and so does one whose transaction was signed but
  never committed or broadcast (the wallet's commit failed, or the process
  stopped in between; reconciled at startup): that transaction is
  `abandoned`, settles nothing and produces no `withdrawal.final_*` event, and
  `zipherd_sendstatus` by the key answers that no send is recorded. A retry
  with the key builds the payment, and its outcome is the key's only one.
- Send lifecycle, safe under crashes and lying backends: the signed transaction
  is recorded before the wallet commits it (interrupted sends are reconciled at
  startup: a committed one has its inputs held again and is broadcast); the
  node store writes a send and the holds on what it spends in one
  transaction, so no crash leaves a committed send whose inputs another send
  could pick; a backend rejection is never final, so the send is rebroadcast until
  it is mined or the scanned chain is 10 blocks past its expiry. Only then does
  the key resolve. As in Bitcoin Core, a send call returns the txid once the
  transaction is committed, even if the node refused or could not be reached
  on the first broadcast; never retry such a send with a new key. One
  exception, with a node backend and the node store: if the node refuses the
  first broadcast for a reason that fails the same way everywhere (larger
  than its mempool maximum, non-standard, invalid or `bad-txns`), the
  transaction never left it. The call then fails with -26 and the node's
  reason; the send becomes `invalid` (refused): its inputs are released at
  once and it is not rebroadcast, but it is watched until it expires and its
  Idempotency-Key stays in flight. A retry with the key builds a replacement
  that spends one of its inputs, so at most one of them can be mined, and the
  key reports whichever is (`final_paid` once), or `final_not_paid` once all
  of them expired. Any other refusal (already known, a conflict, missing
  inputs, an anchor, fees, a full mempool, "until the next chain tip") is
  handled as above. This applies to every send method and payout batches (a
  batch transaction refused for size is split again, once, under the smaller
  of the refused size and the relay limit). It never applies to `sendpczt` or
  other transactions signed elsewhere (the signer holds their bytes and may
  send them through another node) or to TEX payments, whose hop was sent
  first: those are kept and rebroadcast.
  `zipherd_sendstatus "txid"|"key"` reports `outcome`: `unresolved`,
  `final_paid` (10 confirmations) or `final_not_paid` (safe to retry with a
  new key), and the backend's last rejection reason, if any.
- Reorgs: shielded spends are anchored where the SDK anchors them, the tip
  less the trusted confirmations (3 by default, `minconf` when given), so a
  reorg of up to that depth leaves a send valid. A send mined and then
  reorged out goes back to pending and is rebroadcast. With the node store, a
  send becomes `invalid` only when the node refused it for an unknown anchor
  (Zakura/Zebra wording) on two separate broadcasts, the node is not behind
  the wallet, holds it neither in its mempool nor its best chain (a hit in a
  side-chain block does not count), and the block it
  was anchored on is gone from the node's best chain. It is then no longer
  rebroadcast and its inputs are spendable again; it stays in history and
  `unresolved` until it expires, since a reorg back could still mine it (then
  it is revived and its inputs held again). A retry with the same
  Idempotency-Key checks every unexpired transaction of the payment with the
  node again and builds a replacement that must spend an input of each of
  them (refused otherwise), so at most one can be mined. Payout batch
  transactions are rebuilt the same way by the batch itself (see
  [Mining](#mining)). Without a key, an invalid send is not rebuilt; for
  consolidation and sweeps its inputs are released and the next pass picks
  again. Outcomes are per payment: by key,
  `zipherd_sendstatus` and the `withdrawal.final_*` events report `final_paid`
  once any transaction of the key is 10 deep and `final_not_paid` only once all
  of them expired (one abandoned before commit does not count, and a key
  whose only transactions were abandoned is not final), each payment once; by txid it also shows `key_outcome`, `paid_txid` and
  `replaced_by`, and an expired replaced transaction reads `replaced`. TEX
  payments and PCZTs signed elsewhere are not rebuilt, and the SDK store keeps
  inputs held until expiry. Downgrading: an older zipherd ignores the
  `invalid` state and the `dropped` flag (it would treat the send as pending
  and rebroadcast it until it expires); do not downgrade while a send is
  `invalid`.
- Finality: a payment is reported `final_paid` at 10 confirmations, on the
  assumption that no reorg goes deeper. Sends reported paid are still checked
  against the chain for 100 blocks; if a deeper reorg un-mines one, zipherd
  logs an error, emits `withdrawal.reorged` (txid and key), puts the send back
  in the broadcast queue and reports the payment again once it is final.
- Deeper forks: the node store keeps the last 100 blocks for reorgs. If the
  node's chain no longer contains any of them (a node that stayed on a chain
  the network left, then upgraded), sync stops with an error naming the block
  and points to [`zipherd rescan`](#rescanning-a-wallet).
- Shielded coinbase (ZIP 213) is spendable 100 blocks after it is mined, like
  transparent coinbase; until then it counts as immature.

- Transparent deposits: `getnewaddress "" "transparent"` hands out a fresh
  BIP-44 t-address each call (the SDK tracks the gap limit); `listunspent`
  lists transparent outputs with depth and coinbase flag (with `minconf` 0
  also the outputs of transactions not mined yet, see below);
  `getbalances` reports a `transparent` section; `validateaddress` reports type
  and `ismine`. `listunspent`'s address filter takes `"*"`, one address or an
  array; an empty array means every address, as in Bitcoin Core and zcashd.
  On a wallet without spending keys (watch-only, offline signing) its outputs
  are `spendable: false` and `solvable: true`.

- Address checks: `validateaddress`, `getaddressinfo` and `z_validateaddress`
  report `receiver_types`, the receivers an address carries (`pq` or
  `transparent`, then `sapling`, `orchard`: a unified address lists each; a
  bare address is its one receiver). For a unified address
  `z_validateaddress` also lists them as `receivers` in the names
  `z_getaddressforaccount` takes (`p2pkh` for transparent). `ismine` is true
  for an address made of this wallet's receivers at one diversifier index,
  whether or not this wallet handed it out: one issued from the same seed by
  another wallet counts without `zipherd_importaddresses`, and so does a
  change (internal) address (`getaddressinfo` reports `ischange: true`). A
  transparent receiver in such an address must be the key's at that index.
  An address that mixes this wallet's receivers with someone else's, or this
  wallet's from two indices, is not the wallet's. Spending RPCs that need one
  of the wallet's own addresses (a `fromaddress`, a shielding or merge
  destination) accept these too.

- Received by address: `getreceivedbyaddress "address" ( minconf
  include_immature_coinbase )` and `listreceivedbyaddress ( minconf
  include_empty include_watchonly "address_filter" include_immature_coinbase )`
  count what the wallet received with at least `minconf` confirmations
  (default 1); `minconf` 0 adds receipts not mined yet, so a deposit is seen
  while it is in the mempool (seeing it is not crediting it). Expired
  transactions never count. Immature transparent coinbase is left out unless
  `include_immature_coinbase` is true; mature transparent coinbase and
  shielded coinbase count (zecd's rule; zcashd leaves coinbase out
  entirely). What arrives at the [miner address](#mining) is left out.
  On the node store an address of this wallet matches in any form (the
  address handed out, its receivers on their own, every receiver the key has
  at that index) and receipts at one index are summed, as in zecd;
  `listreceivedbyaddress` lists each address once, in the form `listunspent`
  gives it, and also lists addresses that received but were not handed out
  by this wallet (after a restore). A bare transparent address is its own.
  `getreceivedbyaddress` refuses an address that is not the wallet's (-4), as
  zecd does; zcashd answers 0 for someone else's transparent address.
  `listreceivedbyaddress` takes `""` as no address filter (zcashd requires
  it) and adds `amountZat`, the amount in zatoshis, as zcashd does.
  **Argument 3 of `getreceivedbyaddress` is zecd's
  `include_immature_coinbase`, not zcashd's `inZat`**: the two references
  disagree there and zipherd follows zecd, so a zcashd client passing `true`
  for `inZat` still gets ZEC; read `amountZat` from `listreceivedbyaddress`
  for zatoshis. `getbalance` honours zcashd's
  `inZat` (see above).

- **`listunspent` lists shielded notes too** (node store), in the shape zecd
  uses: `listunspent ( minconf maxconf ["address",...] include_unsafe )`
  returns the transparent outputs, then one entry per unspent shielded note,
  oldest first. Every entry has a `pool`: `"transparent"`, `"sapling"`,
  `"orchard"` or `"ironwood"`.

  | Field | Transparent output | Shielded note |
  |---|---|---|
  | `txid`, `vout` | the outpoint | the transaction and the index of the Sapling output or Orchard/Ironwood action that created the note |
  | `address` | the t-address | the address the note was paid to; `""` for change |
  | `scriptPubKey`, `generated` | present | absent |
  | `amount`, `confirmations`, `solvable`, `safe` | as in Bitcoin Core | the same |
  | `spendable` | false without spending keys | also false for Sapling notes (moved with `zipherd_sweepsapling`) and immature shielded coinbase |
  | `pool` | `"transparent"` | `"sapling"`, `"orchard"` or `"ironwood"` |

  **If you credit transparent deposits from `listunspent`, keep only entries
  with `pool == "transparent"`**: a shielded note's `(txid, vout)` is not an
  outpoint and its entry is not a deposit to a t-address. To get transparent
  outputs only, without `pool`, as zcashd answers and as zipherd answered
  before it listed notes, set `listunspent_shielded = false` in
  `zipherd.toml`. With `minconf` 0 (node store) the outputs to this wallet of
  transactions not mined yet are listed too, after the mined ones of their
  kind, with 0 confirmations and `spendable: false` (sends spend only mined
  funds): those of our own transactions (change) are `safe: true`, a payment
  from someone else is `safe: false`, and `include_unsafe` false (default
  true, as in Bitcoin Core and zecd) leaves those out. Mined entries are
  always safe; an expired transaction is never listed. The SDK store lists
  mined funds only. Notes held by an unmined send, an open
  PCZT or a mempool spend are left out, as in `z_listunspent`, which still
  has the per-note detail (memo, change flag, held state). The address filter
  takes shielded addresses as well and matches a note by the address it was
  paid to; change matches none; a duplicate address is refused.

- **The address a note is listed at** (node store). One diversifier index
  has several addresses that all pay the same wallet: a unified address per
  set of receivers, and the bare Sapling address. History and the note
  listings name them differently, as zecd does:
  - History (`listtransactions`, `listsinceblock`, `gettransaction`,
    `listreceivedbyaddress`, `deposit` events) lists a payment at the address
    this wallet handed out, or, at an address it did not hand out (a wallet
    restored from a seed or a viewing key, say), at the receiver that was
    paid: an Orchard-only unified address or a bare Sapling address. Nothing
    changed here.
  - `listunspent` and `z_listunspent` list a note at the address this wallet
    handed out, exactly as handed out, whichever of its receivers was paid;
    or, at an address it did not hand out, at the unified address with every
    receiver the key has at that index: Orchard, Sapling where the index has
    one, and P2PKH below index 2^31 when the key has a transparent part.
    zecd's `listunspent` writes that same string for an address it did not
    hand out itself, so the two agree on those.
  - zecd's `listunspent` lists an address zecd handed out as handed out
    (Orchard only, by default), and which addresses those were is in its
    database, not in the viewing key. When moving a zecd wallet here, give
    zipherd the addresses that were given to payers, once:
    `zipherd_importaddresses ["address", ...]` (extension) records each
    unified address made of this wallet's receivers as handed out by this
    wallet. Notes there are then listed under those strings and their
    indices are not handed out again (they already count as the wallet's
    own in `ismine`).
    Other kinds of address are skipped. The answer counts what was
    `imported`, `already_known` and `skipped`, and names the addresses that
    are `not_ours` or `kept` (this wallet had handed out another string at
    that index, which stays).
  - The address filter of `listunspent` and `z_listunspent` takes one of
    this wallet's addresses written with any set of its receivers.

- Shielding: `zipherd_shield` (extension) shields all transparent funds into
  the wallet. `z_shieldcoinbase "fromaddress"|"*" "toaddress" ( fee limit
  "memo" "privacyPolicy" )` shields mature coinbase as zcashd does (async
  operation): the `limit` largest outputs (default 50; 0 takes as many as fit
  one transaction under `max_tx_bytes`, at most 1,333) go into one shielded
  payment to `toaddress` of their total less the fee, with the hex
  `memo` and no change. `toaddress` is `ANY_ORCHARD` (this wallet's own
  internal Orchard address, so the coins arrive as change), a shielded or
  Unified Address of this wallet, or another wallet's Unified Address with an
  Orchard receiver. A numeric `fee` is accepted and ignored. The wallet uses
  ZIP 317 unless you configured batched Bonsai shielding fees for internal
  sweeps. `privacyPolicy` defaults to `AllowRevealedSenders`; a policy that
  does not allow revealed senders is refused. `shieldingUTXOs`/`shieldingValue`
  are the selected outputs, `remainingUTXOs`/`remainingValue` the mature
  coinbase left for the next call. Arguments are checked first, then the
  unlock (-13), then the funds (-6 "Could not find any coinbase funds to
  shield."). Shielding is a PCZT too: transparent inputs are signed with keys
  matched by script against the wallet's own addresses. Zero-confirmation
  outputs are never counted or shielded. With an `Idempotency-Key`, a retry
  of a request already sent answers `{"opid"}` alone, and that operation
  reports the first call's txid. From a post-quantum mining address the
  default `limit` is 20 (the wallet libraries' cap on one post-quantum
  shielding; up to 30 fit under the default `max_tx_bytes`, and 0 asks for as
  many as fit), a memo is refused (-8: the Ironwood output cannot carry one),
  and `privacyPolicy` must allow revealed senders.

- Sapling sweep (node store, extension): `zipherd_sweepsapling ( maxnotes )`
  moves up to `maxnotes` (default 50, at most 300) of the wallet's Sapling
  notes, largest first, into its own Ironwood pool, less the ZIP 317 fee. From
  NU8 the Sapling pool takes no new funds, so a wallet restored with Sapling
  notes moves them out this way. It returns `{"txid", "fee", "notes",
  "amount", "remaining_notes", "remaining", "dust_notes", "dust"}`; call it
  again until `remaining_notes` is 0. Notes worth no more than the 5,000
  zatoshi fee their spend adds are dust and never swept. A transaction that
  spends Sapling notes spends nothing else, needs the Sapling parameters
  (`zipherd fetch-params`) and links the notes it spends on chain: sweep in
  smaller batches at different times for more privacy. It is a send like any
  other (`Idempotency-Key`, send log, `zipherd_sendstatus`, rebroadcast).
  Notes received before ZIP 212 (Canopy) are spent too.

- Coinholder voting (node store, extension): the ZIP 1244 shielded polls
  that other Zcash wallets vote in. `zipherd_listpolls` lists the open polls
  with their proposals and options, and this wallet's weight in each: the
  Ironwood notes it held at the poll's snapshot, and the voting power the
  voting library's bundle planning gives them (a ballot bundle holds at most
  5 notes and counts in units of 0.125 ZEC, so many small notes can weigh
  less than their sum). `voted` says whether those coins have already voted,
  from any app: the vote chain is asked for the marker a ballot of theirs
  would leave, which nobody can link to a coin without the viewing key (the
  vote servers do see which markers one connection asks for). Polls and
  markers count as two vote servers describe them.
  `zipherd_vote "round_id" {"proposal_id"|"others":
  option|"skip", ...} ( dry_run )` casts the wallet's votes (an option is its
  index or its text, every proposal needs an answer, and `dry_run` only shows
  the ballot in words): it delegates the
  snapshot notes to a voting key for that poll, then proves and submits each vote and the helper
  shares that keep it private until the tally. A ballot takes under a minute
  on a recent laptop and runs in the background; `zipherd_votestatus
  ( "round_id" )` follows it, and calling `zipherd_vote` again with the same
  ballot resumes it, from the data directory it started in (`voting.sqlite`
  is needed; the seed alone cannot finish a ballot). In a terminal,
  `zipherd vote` lists the polls, `zipherd vote 1` shows the first and
  `zipherd vote 1 1,17=accept` shows that ballot, asks, casts it and follows
  it; a proposal you do not name is skipped (`others=reject` answers the
  rest). `--yes`, for scripts and agents, casts without asking and needs an
  answer for every proposal. A vote is final: coins that voted before, from
  any wallet, are refused (`already_voted`). Voting needs the
  unlocked wallet and spends nothing. Polls are authenticated: the service's
  static config is pinned by hash and every round must be signed by a key it
  trusts. Mainnet uses the production voting service and testnet its staging
  deployment; on a test network `voting_config` (a pinned static config)
  and `voting_ca_file` point it at a self-hosted voting service instead.
  With `proxy` set (Tor), every voting connection goes through it: the
  config, the vote chain, the helpers and the PIR servers, with names
  resolved by the proxy and no direct fallback, so the voting service never
  sees the server's IP address. The snapshot must be within the
  Ironwood commitments the store still holds.

- zcashd wallet views (node store; the SDK store answers that it needs it):
  `z_listreceivedbyaddress "address" ( minconf )` lists every payment received
  at one of the wallet's addresses, spent or not (`pool`, `txid`, `amount`,
  `amountZat`, `memo`/`memoStr` for shielded pools, `outindex`,
  `confirmations`, `blockheight`, `blocktime`, `change`); a Unified Address
  covers its receivers; a Bonsai address of the wallet lists its receipts
  with `pool: "post_quantum"` and no memo fields; an address that mixes the
  wallet's receivers with someone else's is refused (-5), as
  `validateaddress` refuses it. `z_viewtransaction "txid"` returns the notes of ours a
  wallet transaction spends (`txidPrev`, `outputPrev`/`actionPrev`, `address`
  unless change, `value`, `valueZat`; `spend`/`action` when the store still
  has the raw transaction) and the shielded outputs the wallet can read
  (`output`/`action`, `outgoing`, `walletInternal`, `address` unless change,
  `value`, `valueZat`, `memo`, `memoStr`). `z_getbalanceforaccount 0 ( minconf )`
  returns `{"pools": {"transparent"|"sapling"|"orchard": {"valueZat"}},
  "minimum_confirmations"}` with what a send can spend now, by input
  selection's rules (unspent, mature, not held, not locked; a note at least
  one block below the tip; a transparent output worth more than 5,000
  zatoshis; Bonsai coins under `transparent`); pools at zero are left out.
  Sapling notes count, as in zcashd. `z_gettotalbalance` counts every unspent
  output at `minconf` (small, locked and just-mined ones too), so its total
  can be higher.
  `z_getnotescount ( minconf )` counts notes, spent or not, per pool
  (`sprout` is 0). Ironwood is its own `pool` (`"ironwood"`, with Orchard's
  index fields) in the first two; the balance and note count keep zcashd's
  keys and count Ironwood under `orchard` (`zipherd_notesummary` has the
  split). Receipts and outputs are known once the transaction's history row
  is written after the scan; `blockindex` is not kept and not reported;
  `asOfHeight` is accepted only as omitted, `null` or -1 (the current
  chain); a past height is refused (-8). `listaddresses` lists the wallet's
  addresses in zcashd's groups (one source, `mnemonic_seed`, or
  `imported_watchonly` for a viewing-key wallet: transparent `addresses` and
  `changeAddresses`, `unified` with `diversifier_index` and
  `receiver_types`, bare `sapling` addresses paid at, and Bonsai addresses
  under `post_quantum`). `lockunspent unlock ( [{"txid","vout"},...] )` and
  `listlockunspent` lock transparent outputs (Bonsai coins too) out of input
  selection, `listunspent` and `z_getbalanceforaccount`; as in zcashd the
  locks live in memory only (a restart clears them) and any outpoint may be
  named. A zipherd wallet has one account: `z_getnewaccount` returns
  `{"account": 0}` the first time and refuses after that (a separate
  account is another wallet, `createwallet`). `getinfo` returns zcashd's
  summary: `version` and `subversion` (as in `getnetworkinfo`), `build`,
  `walletversion` (as in `getwalletinfo`), `balance` (as `getbalance`),
  `blocks` (the scanned height), `keypoolsize` (the deposit gap limit),
  `unlocked_until`, `paytxfee` 0, `errors`, and the node's
  `protocolversion`, `connections`, `difficulty` and `relayfee` (0, or
  zcashd's default relay fee, when the node does not answer).
- Shielded notes (node store): `z_listunspent ( minconf maxconf
  includeWatchonly ["address",...] asOfHeight includeHeld )` lists unspent notes in zcashd's shape
  (`txid`, `pool`, `outindex`/`actionindex`, `confirmations`, `spendable`,
  `address`, `amount`, `amountZat`, `memo`, `memoStr`, `change`), plus
  `generated` (coinbase) and `blockheight`. Differences from zcashd: only mined
  notes are listed (`minconf` 0 does not add mempool notes); notes held by an
  unmined spend are left out, unless `includeHeld` (extension, sixth argument;
  `asOfHeight` must be null or -1) is true: then they are listed with `spendable`
  false, `held` true, `heldBy` (`unmined_send`, `pczt` or `mempool`),
  `heldTxid` and `heldUntil` (that transaction's expiry height); `change` means paid to the wallet's change key;
  `address` and `memo` come from the transaction's history row, so they are
  missing until the full transaction has been fetched after the scan;
  `address` is omitted for change; a filter address that is not the
  wallet's matches nothing; `pool` can also be `ironwood`; `asOfHeight` is accepted
  only as omitted, `null` or -1. Zero-value notes (padding outputs that happen to be paid to the
  wallet) are not listed, as in zcashd, nor counted by `zipherd_notesummary`
  or `listunspent`, and sends never select them. A wallet without spending keys lists notes only with
  `includeWatchonly = true`, marked `spendable: false`.
  `zipherd_notesummary` (extension) gives the census without the list: counts
  and totals per pool, per size bucket (dust is below 0.01), the largest and
  smallest note, the unspent transparent outputs, and the notes by state:
  `spendable`, `pending` (mined, not yet 3 confirmations for change or 10 for
  received funds), `immature` (coinbase under 100 blocks deep) and `held`
  (spent by an unmined transaction), with `held_by` splitting `held` into
  `unmined_sends`, `pczt` (open unsigned PCZTs) and `mempool` (a transaction
  this wallet did not send). `spendable` and `immature` equal
  `getbalances`' `mine.trusted` and `mine.immature`; `getbalances`' pending also
  counts the change of unmined sends. Both are one SQL query over an index of
  unspent notes, so they cost the same however many notes were spent before.
  The SDK store (`wallet_store = "sdk"`) refuses both.

- Exchange accounting: `listtransactions`, `gettransaction` (details and raw
  `hex`) and `listsinceblock` (with `lastblock` checkpoints) in Bitcoin Core's
  shapes, and `z_listtransactions` (per output, with pool, output index and
  memo, and a `[start_height, end_height)` range for incremental reads). Each deposit is a `receive` on the exact address it was paid to, with
  `pool` and, for shielded deposits, the `memo` (hex) and `memoStr`. Full
  transactions are fetched from the backend after each sync so memos and raw
  bytes are available. Payments between the wallet's own addresses are treated
  as internal and not listed. Every `send` entry (in `listtransactions` and
  `listsinceblock`, and each `send` detail of `gettransaction`) carries
  `abandoned`, as Bitcoin Core does: `true` once the send was never mined and
  is past its expiry height (it is also `expired: true` and can no longer be
  mined; its inputs are spendable again), otherwise `false`. A send the
  wallet stopped rebroadcasting (`invalid`) stays `false` until it expires,
  since a reorg can still make it valid.
  Every entry (and `gettransaction` at its top level) also carries the
  transaction fields zcashd and Bitcoin Core clients read: `time` and
  `timereceived` (the block's time once mined, else when this wallet created
  it, else 0), `walletconflicts` (`[]`), `bip125-replaceable` (`"no"`),
  `amountZat`, `label` (`""`), an `address` string (`""` when the output has
  none), and either `blockhash`, `blockheight`, `blockindex` and `blocktime`
  (mined) or `trusted` (unmined: `true` for this wallet's own send that can
  still be mined). `blockindex` is given where the store knows it: on the
  node store only for coinbase transactions (index 0), on the SDK store
  always. `gettransaction` adds `status` (`mined`, `waiting` or `expired`),
  `expiryheight` (when the transaction expires) and `version` (when its raw
  bytes are known). `z_listtransactions` entries report -1 confirmations
  once expired, a numeric `time`, and `blockhash`, `blockindex` and
  `expiryheight` where known. All of it comes from the wallet's store, with
  no per-entry request to the node.
  `listsinceblock` from a well-formed block hash the wallet does not know
  (reorged away, older than the blocks it keeps, or from a rebuilt store)
  replays all the history it keeps, as zcashd does, so a poller
  restarting from an old cursor never fails at it (credit deposits once per
  txid, pool and vout); a malformed hash is refused (-5). `lastblock` is
  always a hash: the null hash (64 zeros) when no block can be named yet,
  which replays all history when passed back. The history calls accept
  zcashd's `include_watchonly` (a watch-only wallet's entries are marked
  `involvesWatchonly`) and `asOfHeight` only as omitted, `null` or -1: a
  past height is refused (-8) rather than answered with current data.
  `listsinceblock` honours `include_removed` (`false` leaves out `removed`)
  and refuses `include_change: true` (-8), as zcashd does.
  - Large histories (node store): after scanning new blocks, a sync pass
    fetches full transactions oldest first, in whole blocks, with fetching
    from the node, decrypting and applying overlapped. After 8 seconds
    (`ZIPHERD_HIST_PASS_SECS`) it gives way to the scan as soon as the node
    has a new block (asked every second), and after 60 seconds
    (`ZIPHERD_HIST_PASS_MAX_SECS`) in any case, for the mempool, sends and
    events; at most `ZIPHERD_HIST_PASS_TXS` (default 1,000,000) are fetched
    per round. A larger backlog, such as the first sync of a watch-only
    wallet with ~280,000 transactions, continues in the next pass at once,
    so balances keep up with new blocks while history fills in. The node's
    address index is read once for a backlog (then only for new blocks),
    and transaction heights looked up once are kept between passes. Each
    pass logs one line with what it stored and how long it took (at debug
    level, per step: planning, address index, height lookups, waiting for
    the node, decrypting, applying). While such a backlog keeps passes
    back to back, events are recorded and webhooks and `walletnotify` run
    at most once a minute (in batches), and `zipherd_listevents` shows
    them as they are recorded; `listsinceblock` and `listtransactions`
    answer as usual.
    Meanwhile `getwalletinfo` reports `scanning: {"duration": s, "progress": 1.0,
    "fetching_transactions": true, "remaining_transactions": n,
    "history_height": h}`, `/status` shows `history_remaining`, and
    `waitforsync` waits for it. History (and with it `listtransactions` and
    the deposit events) is complete up to `history_height`; events above it
    are reported as they are fetched, once each. History is never marked
    complete past a transaction of the wallet it has not fetched, so
    whatever a later pass stores lies above `history_height`. (One
    exception: a store whose history an older build already marked complete
    past such a transaction; that one is retried and logged, and stored
    below `history_height` if the node returns it.)
    `listsinceblock` returns a `lastblock` at or below that height, so
    polling from it misses nothing a later pass stores; a client paging
    `z_listtransactions` by height ranges should not move its cursor past
    `history_height` either. An unmined transaction is reported expired only
    once history is complete past its expiry height. If the node gives no
    mined copy of one of the wallet's transactions, history stops just below
    its height until it does: the transaction is asked for again every pass
    and logged with its txid and height. If the height history is complete
    to does not move for 5 passes in a row, zipherd logs a warning and
    `/status` shows `history_stalled_passes` (`getwalletinfo`:
    `scanning.stalled_passes`). While history lags the scan, a new
    transparent deposit address is first checked with the node's address
    index, and one that was ever paid (a payment swept since shows only in
    history) is skipped; check and issue happen in one step, so concurrent
    requests cannot get an unchecked address. If the node cannot be asked,
    or every address up to the gap limit was paid, the request fails rather
    than hand out an unchecked address.

- Notifications (the event log): `deposit.detected` (mined),
  `deposit.confirmed` (reached `deposit_confirmations`, default 10; coinbase at
  least 100) — credit here, `deposit.reversed` (a reported deposit was reorged
  out), `withdrawal.final_paid` / `withdrawal.final_not_paid`
  (`withdrawal.reorged` if a paid one is undone),
  `coinbase.found` / `coinbase.matured` / `coinbase.orphaned` (see
  [Mining](#mining)), and with
  `notify_mempool = true` also `deposit.pending` / `deposit.dropped` for
  deposits still in the mempool (never credit these). Events are
  written before delivery and numbered; delivery is in order (pending events
  go out batch after batch, up to 10 s per sync loop) and retried with
  backoff (5 s doubling to 1 h), so nothing is skipped while a receiver is down.
  After each block only recent history is diffed (from the last height scanned,
  less `max(deposit_confirmations, 100)` + 100 reorg blocks), so the cost does
  not grow with the wallet's history; the first scan (or the first after an
  upgrade) reads all of it once.
  - Signed webhooks: `webhook_url` + `webhook_secret` (32+ chars). Each event is
    one POST with `x-zipherd-event-id`, `x-zipherd-timestamp` and
    `x-zipherd-signature: v1=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>`.
    HTTPS required except for loopback/private hosts; redirects are not
    followed. See `examples/webhook_receiver.py`.
  - `walletnotify = "/path/to/cmd %s"`: run per event with the txid, directly
    (no shell; arguments split on spaces), 30 s timeout, fired once.
  - `zipherd_listevents ( after_id limit )`: pull the log and delivery status,
    to catch up after downtime or instead of webhooks.
  - Every webhook body and `zipherd_listevents` event carries `"network"`
    (`"main"`, `"test"` or `"regtest"`). On testnet and regtest, webhooks and
    `walletnotify` stay off unless `notify_networks` lists that network (e.g.
    `notify_networks = ["test"]`), so a test wallet sharing a production
    `zipherd.toml` never notifies the production endpoint of free coins.
    Events are still recorded there; mainnet always delivers.
  - Memos are left out of events unless `webhook_include_memos = true`. Events
    contain addresses, amounts and txids and go only to your own endpoint.
    `walletnotify` puts the txid on a command line (visible to local users in
    `ps`), as Bitcoin Core does.

- Balances: `getbalances` reports `mine` (shielded) and `transparent`, each
  with `trusted`, `untrusted_pending` and `immature` (coinbase less than 100
  blocks deep). On the node store it also reports `held`: the value of notes
  and coins (shielded, transparent and post-quantum) spent by a transaction that is not
  mined yet and can still be, as `total`, `unmined_sends`, `pczt` (open
  unsigned PCZTs from `walletcreatefundedpczt`) and `mempool` (a transaction
  this wallet did not send). Held value is in none of the other buckets; an
  unmined send's change is in `untrusted_pending`, and the one-time
  transparent output of an unmined TEX hop is held by its payment. Mature
  Sapling notes (a restored wallet's) are reported under
  `mine.unspendable_sapling`, not `trusted` or `untrusted_pending`: sends
  do not spend Sapling notes; `zipherd_sweepsapling` moves them into Ironwood. Spendability, maturity and holds are judged
  at the height the wallet has scanned, not at the node's tip: while the
  wallet catches up, a send that may already be mined keeps its inputs
  held. `getwalletinfo` has
  `balance`, `unconfirmed_balance` and `immature_balance` (shielded). For
  scripts written for zcashd,
  `z_gettotalbalance ( minconf includeWatchonly )` returns `{"transparent",
  "private", "total"}` as decimal strings ("1.50", "0.00"), counted as zcashd
  does: every unspent output with at least `minconf` confirmations (default
  1), change and small outputs included; immature coinbase, Sapling notes
  (which zipherd does not spend) and outputs an unmined transaction of ours
  spends are left out. `minconf` 0 adds the
  outputs of unmined transactions to the wallet (our sends' change, payments
  seen in the mempool). `transparent` includes Bonsai coins.
  As in zcashd, a wallet without spending keys reports zero unless
  `includeWatchonly` is true. On the SDK store (`wallet_store = "sdk"`) it
  reports `getbalances`' spendable funds at `minconf` (at least 1) instead.

  **Behaviour change for mining pools (node store):** immature coinbase used
  to be counted in `untrusted_pending` (and so in `getunconfirmedbalance` and
  `getwalletinfo.unconfirmed_balance`), with `immature` always 0. It is now
  reported only under `immature` (`mine.immature`, `transparent.immature`,
  `getwalletinfo.immature_balance`), as Bitcoin Core does; totals are
  unchanged. Read `immature` if you tracked coinbase through the pending
  fields. The SDK store (`wallet_store = "sdk"`) still reports 0 there.

Current send limits: shielded inputs are Orchard/Ironwood notes only (Sapling
notes are moved with `zipherd_sweepsapling`); from NU8, Sapling-only
recipients are refused. A fee cannot be chosen: zcashd's `fee` argument is
accepted and ignored, Bitcoin Core's `fee_rate`, `subtractfeefromamount` and
`settxfee` are refused. Default sends (`sendtoaddress`, `sendmany`,
`z_sendmany` from a shielded source) never spend transparent funds:
`z_sendmany` from `ANY_TADDR` or a t-address does (with
`AllowRevealedSenders`), or shield them first.

## Cold storage: offline signing

The spending key can live on a machine that never touches a network. The
online wallet only has the viewing key: it watches deposits and balances and
builds transactions, which the offline machine checks and signs. Transactions
travel as PCZTs (partially created Zcash transactions, the Zcash counterpart of
Bitcoin's PSBT), as base64 text on a USB stick or QR codes.

Offline machine (no network needed for any of these):

```bash
zipherd init --offline            # new seed (or --restore), encrypted with a passphrase
zipherd export-watch              # viewing key + seed fingerprint for the online wallet
```

Online machine:

```bash
zipherd init --viewing-key --birthday <height> --seed-fingerprint <hex> --account 0
zipherd run
```

Paying from cold storage:

1. Online: `walletcreatefundedpczt "ANY_TADDR" [{"address":"t1…","amount":12.5}] ( minconf "privacyPolicy" expiryblocks {"dryrun":true} )`
   (`fromaddress` and the policy work as in `z_sendmany`; `ANY_ORCHARD` spends
   shielded notes). It returns the PCZT, the txid and what it pays. **Its
   coins are held** (no other send can spend them; `getbalances` shows them
   under `held.pczt`, not `trusted`) until it is sent with `sendpczt`,
   abandoned with `abandonpczt`, or expires (default 1,152 blocks, about a
   day; at most 8,064). At its expiry height the hold ends on its own and the
   log says so. To see what it would spend without holding anything, pass
   `{"dryrun": true}`: it returns the inputs, fee, expiry height and
   `size_estimate` (bytes), with no PCZT, and proves, holds and stores
   nothing (a later real call selects again).
2. Offline: `zipherd signpczt --in unsigned.pczt --out signed.pczt` shows the
   inputs, each recipient and amount, the change and the fee, and signs after
   you type `yes`.
3. Online: `sendpczt "<signed>"` broadcasts it and returns the txid. It is a
   send like any other: idempotent, rebroadcast until mined,
   `zipherd_sendstatus`. `decodepczt`, `listpczts`, `getpczt` (an open
   PCZT's signer copy again) and `abandonpczt` complete the set.

The offline signer trusts nothing the online machine says. It signs only
inputs whose keys derive from its own seed (BIP 44 paths under its seed
fingerprint for transparent coins, its own viewing key for shielded notes),
checks that each shielded output's address and amount open the note
commitment, and computes the fee from the transaction's own value balances.
`sendpczt` takes only signatures from the returned PCZT: it is combined into
the wallet's own copy and must be the same transaction. Transparent and
Orchard/Ironwood inputs and outputs are supported; Sapling and TEX recipients
are not yet.

## Quick start (testnet)

```sh
cargo build --locked --release
export ZIPHERD_PASSPHRASE='a long operator passphrase'   # testnet only: it stays in the environment
./target/release/zipherd --testnet init            # next to a local testnet node
./target/release/zipherd --testnet
curl -s -u "$(cat ~/.zipherd/test/.cookie)" --data-binary \
  '{"jsonrpc":"1.0","id":1,"method":"getnewaddress","params":[]}' http://127.0.0.1:18282/
```

Settings live in `~/.zipherd/zipherd.toml`; every key is optional and
command-line flags override the file. `zipherd init` writes a commented one
there (when there is none) listing every key with its default, grouped by
purpose and marked required, common or expert; `zipherd example-config` prints
the same text. `zipherd config` prints the settings in effect and where each
comes from (file, environment, flag or default), with secrets shown only as
`(set)`. [docs/config.md](docs/config.md) describes every key. A config holding
a password or secret must be mode 600. To start one by hand when there is none
yet:

```sh
zipherd example-config > ~/.zipherd/zipherd.toml
zipherd config
```

At startup zipherd logs which block path it uses (`blocks: node getblock`,
`blocks: node indexer stream ...`, `blocks: compact block source ...` or
`blocks: lightwalletd`). On `getblock` next to a mainnet node on this host it
also checks once, in the background, whether the node's indexer listener on
`127.0.0.1:8230` serves the `GetBlockRange` stream (Zakura does; Zebra's
indexer listener does not), and only then suggests setting `node_indexer`; it
never switches by itself.

## Regtest (local testing)

A private chain you mine on demand: coinbase, maturity, sends and reorgs in
seconds, which testnet cannot give a wallet that does not mine. zipherd uses
regtest only when asked (`--regtest` or `chain = "regtest"`), keeps it in its
own data directory (`~/.zipherd/regtest/`) and RPC port (18382), and needs a
node (`node_rpc`, not `lightwalletd`).

Activation heights come from the `[regtest]` table in `zipherd.toml`; without
it every upgrade zipherd knows (Overwinter to NU8) is active from height 1.
At startup zipherd checks the node (`zipherd run` starts anyway when the node
does not answer, and sync checks it before scanning, again after a failed pass
and every 30 passes; a node on another network stops sync until restart):
regtest genesis block (Zebra's regtest
reports `chain = "test"`, so the genesis block is what tells it apart) and
exactly the same activation heights, from `getblockchaininfo.upgrades`. On any
difference it refuses to start and prints the node's heights as a `[regtest]`
table to paste. A mainnet or testnet wallet likewise refuses a regtest node.
Zebra's own regtest default stops at Canopy (no NU5, so no Orchard), so give
the node the heights explicitly:

1. A Zebra config, `zebrad-regtest.toml` (loopback only, no cookie):

   ```toml
   [consensus]
   checkpoint_sync = false
   [mining]
   internal_miner = false
   # miner_address = "uregtest1..."   # set in step 4
   [network]
   network = "Regtest"
   listen_addr = "127.0.0.1:18344"
   cache_dir = false
   [network.testnet_parameters.activation_heights]
   Overwinter = 1
   Sapling = 1
   Blossom = 1
   Heartwood = 1
   Canopy = 1
   NU5 = 1
   NU6 = 1
   "NU6.1" = 1
   "NU6.2" = 1
   "NU6.3" = 1
   NU7 = 1
   NU8 = 1
   [rpc]
   listen_addr = "127.0.0.1:18232"
   enable_cookie_auth = false
   [state]
   cache_dir = "/tmp/zebra-regtest"
   ```

2. Start it: `zebrad -c zebrad-regtest.toml start`.
3. Create the wallet and start zipherd (the default regtest `node_rpc` is
   `http://127.0.0.1:18232`). Webhooks and `walletnotify` stay off on regtest
   unless `notify_networks = ["regtest"]`:

   ```sh
   export ZIPHERD_PASSPHRASE='regtest only'
   zipherd --regtest init
   zipherd --regtest &
   rpc() { curl -s -u "$(cat ~/.zipherd/regtest/.cookie)" --data-binary \
     "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" http://127.0.0.1:18382/; }
   rpc zipherd_mineraddress     # "address": a uregtest1... (Orchard only)
   ```

4. Put that address in `miner_address` and restart zebrad: coinbase then pays
   the wallet's Orchard receiver, with `coinbase.*` events and no deposit
   events (see Mining below). A regtest transparent address (`tm...`, the
   same prefix as testnet) works too. Regtest and testnet share the `tm`
   transparent prefix and the coin type (1), so a `tm` address and keys
   derived from one seed look the same on both; Unified and Sapling addresses
   differ (`uregtest`, `zregtestsapling`).
5. Mine with the node's `generate`:

   ```sh
   node() { curl -s -H content-type:application/json --data-binary \
     "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" http://127.0.0.1:18232/; }
   node generate '[1]'      # getbalances: the coinbase under mine.immature
   node generate '[100]'    # 100 blocks later it is trusted (spendable)
   rpc walletpassphrase '["regtest only", 600]'
   rpc sendtoaddress '["uregtest1...", 1.5]'
   node generate '[1]'      # mines the send
   ```

   `invalidateblock` and `reconsiderblock` on the node exercise reorgs. While
   the node's chain is shorter than what zipherd scanned, zipherd waits (a
   node behind it may just be lagging); once the node has a block at that
   height again, a different block there is rewound and rescanned.

## Rescanning a wallet

`zipherd rescan` rebuilds a wallet's node store (`lean.sqlite`) from the chain,
with zipherd stopped. Use it when sync reports that the node's chain does not
contain the wallet's blocks (a fork deeper than the 100 blocks kept for
reorgs), or to read the chain again from further back.

```
systemctl stop zipherd                                # or however it runs
zipherd --testnet rescan                              # default wallet's store
zipherd --testnet rescan --wallet hot                 # the store wallet "hot" is in
zipherd --testnet rescan --all --from-height 3700000  # every store, from a height
```

- Rebuilt from the chain: notes and their spends, commitment tree shards, the
  blocks kept for reorgs, history, transparent UTXOs and Bonsai coins.
- Kept: the sealed seed and SDK wallet database, every account in the store
  (viewing keys, birthdays, watch-only accounts), the addresses handed out
  (Unified, transparent and Bonsai indices, so none is handed out again), our
  recorded sends with their exact addresses and memos, unsigned PCZTs, and
  zipherd's service database (send log, Idempotency-Keys, payouts, events and
  webhook/walletnotify cursors). What our unmined sends and PCZTs hold stays
  held as the scan finds it.
- `--from-birthday` (the default) scans from the earliest account birthday in
  the store; `--from-height H` from a height at or below it. Named wallets
  share the default wallet's store unless they have their own, so rescanning
  one rescans that store for all of them; `--all` rebuilds every store.
- Safety: it refuses while zipherd runs with the data directory (a lock the
  daemon holds, and its RPC port), and saves a copy of the store first
  (`lean.sqlite.pre-rescan-<time>`; to undo, stop zipherd and move it back,
  deleting `lean.sqlite-wal` and `-shm`). The reset itself is one SQLite
  transaction. Progress is printed as it scans; if it stops, run it again or
  start zipherd, which continues the scan. Run again before it finished, it
  points at the copy made before the first attempt, not at a copy of the
  half-rebuilt store.
- Which transparent addresses ever received funds is read from the chain
  again too, so a payment seen only on an abandoned chain no longer widens
  the restore horizon; addresses handed out stay handed out. Until the rescan
  has reached the node's tip, no deposit address at or below the highest
  one paid before it is handed out; after that, which were paid is read from
  the rebuilt store, and from the node's address index while history is
  still being fetched, so a payment seen only on the abandoned chain no
  longer holds new addresses back.
- Until the store is back at the node's tip of when the rescan started,
  balances, history and sends answer -28 "Loading wallet". The first event
  scan afterwards reads the whole history again and reports only real
  changes: deposits, coinbase outputs and paid sends the store has not
  reached yet are not reported reversed, orphaned or reorged, and those that
  only existed on the abandoned chain are.
- The SDK store (`wallet_store = "sdk"`, lightwalletd backends) is not
  rebuilt by this command.

## Store size

- Raw transactions (`store_raw_txs`, default `"own"`): the node store keeps
  the raw bytes of our own sends (in the send log, for rebroadcasts and
  replacements) and of transactions not mined yet, not of every mined
  transaction of the wallet's history; `gettransaction` asks the node for
  the hex of the others, and adding an account to the store fetches again
  the transactions it may have outputs in. A busy wallet's store is then a
  fraction of its size (a 20,000-transaction history: about 10 MiB instead
  of 250 MiB). `"all"` keeps every one, as before. Once a transaction is
  mined, the kept bytes are the mined ones: a copy seen in the mempool or
  built here, signed differently (same txid: since v5 the txid does not
  commit to signatures), is replaced by the block's copy, so
  `gettransaction`'s hex matches the node's `getrawtransaction`.
- A store written by an earlier build drops the raw bytes of its mined
  transactions when zipherd starts (in batches; it logs how many). SQLite
  reuses the freed space but does not give it back to the file system; to
  shrink the file, stop zipherd and run `sqlite3 <datadir>/<chain>/lean.sqlite
  VACUUM` (it needs free disk about the size of the store, and takes a
  minute or so per gigabyte).
- Events (`events_retention_days`, off by default): events older than that
  many days that every configured webhook and walletnotify has delivered are
  deleted, once an hour. With neither configured they are deleted by age
  alone: a `zipherd_listevents` poller that falls further behind than that
  many days loses the events in between. Event ids
  are never given again, so delivery cursors and `zipherd_listevents` paging
  (`after_id`) carry on; deleted events are simply no longer listed. Shrink
  `zipherd.sqlite` with `VACUUM` the same way.
- The write-ahead log stays under about 64 MiB during a history backfill:
  it is copied into the database by a checkpointer of its own while
  history is written, and truncated whenever it passes that size.
- Memory (`sync_memory`, default `"auto"`): `"auto"` runs `"low"` when the
  machine, or the container's memory limit, has less than 8 GiB, and
  `"fast"` otherwise; the startup log says which. `"low"` uses smaller
  batches (1,000 blocks per scan batch instead of 5,000, 64 MiB of compact
  blocks per batch instead of 256 MiB, fewer requests in flight, history
  chunks of 128 and 16 MiB of transactions kept from height lookups instead
  of 64 MiB), at some speed. Either way a batch of busy blocks shrinks to
  its byte budget (`ZIPHERD_SCAN_BATCH_MIB`), so a first sync's memory does
  not grow with the chain's traffic. The `ZIPHERD_*` variables still
  override each. On Linux the binary uses jemalloc as its allocator, which
  keeps the peak well below glibc's per-thread arenas.

## Security notes

- The backend is trusted: it decides what is mined. Run zipherd next to your
  own Zakura or Zebra node; it warns when the backend is not local. Sends check
  the wallet's tree roots against the node's before signing.
- Credentials are checked before a request body is read; bodies are capped at
  4 MiB; RPC is plain HTTP, so keep it on loopback or behind TLS.
- Deposit addresses are never handed out past what a restore from the seed
  would find (the last funded one plus `deposit_gap_limit`). Keep your own
  address-to-customer records and back up the data directory.

## Mainnet NU8

NU8 activates on Mainnet at height **3,685,000** (Common 7.0). From there
zipherd builds transactions for the NU8 branch and parses, scans and accounts
for v7 transactions and v7 coinbases, including ones from others with
post-quantum (Bonsai) inputs or outputs. Bonsai addresses and payments start
with the activation block (see above).

- **The node must be Zakura v1.10.0 or later.** Zakura 1.9.x does not know
  Mainnet's NU8 and stops following Mainnet at height 3,678,627, before
  activation. Upgrade the node before that height; zipherd needs no other
  change.
- Mainnet's NU8 height is fixed by the libraries, not read from the node.
  zipherd checks the node's `getblockchaininfo` on every sync pass: a node
  that activates NU8 at another height fails the pass, and one that reports
  no NU8 (an older Zakura) is logged as a warning naming the version to run.
  `nu8_height` is Testnet only and is refused in a Mainnet configuration.
- Sends near an upgrade (NU8 or any later one), as zcashd builds them: a
  transaction whose expiry would cross the activation height expires at the
  block before it instead, under the current branch, so a node never drops
  it at activation with its inputs and idempotency key held for the full
  expiry. In the last 3 blocks before activation (what nodes call expiring
  soon) a send is refused with the height to retry at; nothing is held and
  the key can be retried. A transaction that expires unmined settles as
  `final_not_paid` at its (shortened) expiry, as any other. Offline-signing
  PCZTs and payouts follow the same rule; post-quantum payments, whose
  expiry cannot be lowered, are refused across an upgrade.
- Zakura v1.10.0's `getblocksubsidy` and `fundingstreams` changes do not
  affect zipherd, which calls neither; it reads verbose `getblock` replies
  without `nextblockhash` or empty trees, as at the chain tip.

## Upgrades zipherd does not know, and a Sapling freeze

Each sync pass reads the node's upgrade schedule (`getblockchaininfo`). Two
things in it need an operator, so zipherd logs a warning when they appear and
then once a day, and repeats it in `getblockchaininfo.warnings` and
`getinfo.errors` (empty when there is nothing to do):

- **An upgrade this zipherd was not built for** (NU9, for example), once the
  node has a height for it. Upgrade zipherd before that height: from there it
  cannot read blocks, so it stops rather than miss deposits, and nodes refuse
  what it signs. Until then sends follow the same rule as for upgrades it
  knows: they expire before the activation height, and are refused in the last
  blocks before it. The node must be a release that lists the upgrade.
- **Funds left in the Sapling pool.** It takes no deposits since NU8, and a
  [proposal](https://github.com/zcash/zips/pull/1634) would freeze it, after
  which they could not be moved until a later upgrade. Move them with
  `zipherd_sweepsapling`; from NU8 the amount that leaves the pool is public.
  When the node reports a freeze height, the warning names it, a sweep expires
  before it, and one that could no longer be mined is refused. Amounts too
  small to pay a sweep's fee are not reported. Node store only.

These need the `node_rpc` backend: a lightwalletd endpoint does not report the
schedule.

## Backend

The default backend is a Zakura or Zebra node's JSON-RPC (`node_rpc`): compact
blocks, tree states, shard roots, UTXOs and the mempool come from it, and
transactions are broadcast through it. A lightwalletd-compatible gRPC endpoint
(`lightwalletd`) remains as a fallback with the SDK store.

**The node needs its transparent address index.** Transparent and Bonsai
funds and the history of transparent addresses come from the node's
`getaddressutxos` and `getaddresstxids`, and full transactions from
`getrawtransaction`. A node that refuses those calls, such as a pruned node or
one synced from a checkpoint without the index over the wallet's history,
does not work: sync passes fail with the node's error, and transparent
balances and history stay incomplete.

**A node behind TLS with a private CA:** point `node_rpc` at its `https://`
URL and set `node_rpc_ca_file` to a PEM file of the CA certificates that
signed it. They are trusted in addition to the default roots, for the node's
JSON-RPC, `compact_blocks` and an https `node_indexer`. The file is read and checked when the
config loads: `zipherd config` and startup refuse a missing or unreadable file,
or one without a valid PEM certificate.

**Optional node indexer stream, Zakura only** (`node_indexer =
"http://127.0.0.1:8230"`, next to `node_rpc`): read raw blocks from Zakura's
indexer gRPC listener (`indexer_listen_addr` in the node's `[rpc]` section)
instead of `getblock` hex inside JSON. Zebra also has an indexer listener, but
it does not offer the `GetBlockRange` stream this uses: with a Zebra node,
leave `node_indexer` unset. zipherd checks at startup by asking the listener
for one block near the tip, and refuses to start if the method is missing or
nothing listens there; other failures of that check only log a warning. Same node, same block bytes, same parser; the node reads them
from disk without re-encoding, so it uses far less CPU. Each range is also
checked against the node's JSON-RPC (hashes at both ends, links between
blocks, tree sizes), and blocks past the node's finalized tip still come from
`getblock`. Loopback only, since the node serves this listener without TLS
only there. 200,000 mainnet blocks, full scan: about 23 s with `getblock`,
about 16.5 s with the indexer stream (16 cores); the node itself spends about
19 CPU-seconds instead of about 130 serving them.

**Optional compact block source** (`compact_blocks = "http://127.0.0.1:9067"`,
next to `node_rpc`): read compact blocks from a lightwalletd, Zaino, ztreamer
or Zinder you run in front of your own node, instead of parsing full blocks
from the node. First syncs and restores get much faster (200,000 mainnet
blocks: about 27 s from the node alone, about 10 s with a local compact block
server, 16 cores). Everything else still comes from the node, and every range
is checked against it: the hashes at both ends, the links between blocks, and
each block's note commitment counts against the node's tree sizes. Every block
that holds one of the wallet's notes is rebuilt from the node's own copy and
must match exactly. Compact blocks carry no proofs, so a dishonest server could
still hide that a note was spent: use one you run, next to your node. Off by
default.

## Sending: withdrawal bursts

After a send, its change needs 3 confirmations before it can be spent again.
A wallet holding one large note therefore sends one withdrawal per few blocks.
Two ways around it:

- **Batch withdrawals** with `sendmany` (one transaction, many recipients):
  20 withdrawals go out in about a second.
- **Keep a ready-note pool** (`note_pool_target`, 1 to 100, default 1 = off):
  change is split so the wallet keeps up to that many spendable notes of at
  least `note_pool_min_zat` zatoshis each (default 500,000; set it near a
  typical withdrawal). Back-to-back withdrawals then each spend their own note.
  On testnet, 20 withdrawals from one funded note took about 19 minutes one by
  one, and about 2 minutes with a pool of 20 (one wait while the first change
  fills the pool, then about 0.35 s each); afterwards each withdrawal keeps the
  pool topped up. A transaction that splits change has more outputs, so a
  slightly higher fee.

## Mining

Pools and solo miners get batched payouts, block lifecycle events, an
accounting report, and two opt-in automations. Everything that spends on its
own is off unless configured. Amounts are integer zatoshis throughout.

**Solo-miner setup.** `zipherd_mineraddress` (or `zipherd miner-address`
against the running daemon) prints the wallet's miner address: an
Orchard-only Unified Address at a reserved diversifier index (2^80), derived
from the viewing key, so it is the same after a restart or a restore from the
seed. `getnewaddress` and `z_getaddressforaccount` never return it (their
sequence starts at 2^32 and never reaches the reserved range, which cannot be
asked for by index), so it is never a customer's deposit address. Set it as
the node's miner address (in Zebra and Zakura, `miner_address` in the node
config's `[mining]` section) and restart the node: block rewards then arrive
as shielded coinbase, spendable after 100 confirmations. What arrives there
is the wallet's own: it gets `coinbase.*` events, never `deposit.*` events,
and is left out of `getreceivedbyaddress` / `listreceivedbyaddress`. Needs the
node store.

*Upgrading from a build of this branch before the reserved index:* its miner
address was the first shielded `getnewaddress` address (index 2^32), which
may also have been given to a customer. Nothing moves on its own: that
address stays one of the wallet's handed-out addresses, and anything a node
mined to it is still found, counted in the balance and spendable (and shows
as `generate` in history and in the mining report). Point the node at the new
`zipherd_mineraddress` and restart it. While coinbase still lands on the old
address it is reported like any receive at that address (including
`deposit.*` events), so if that address was also a customer's, reconcile it by
hand.

**Block lifecycle events.** For each coinbase output the wallet receives:
`coinbase.found` (mined, immature, with `maturity_height`), `coinbase.matured`
(100 confirmations: spendable) and `coinbase.orphaned` (its block left the
chain; a reward mined again in another block is found again). They follow
the same durable, ordered event log as deposits (webhooks, `walletnotify`,
`zipherd_listevents`). Coinbase at the miner address gets only these;
coinbase paid to any other wallet address (an older miner address, say) also
gets the `deposit.*` events of a receive there.

**Batched payouts.** `zipherd_payout` pays a list of recipients, splitting
them across as many transactions as the size limit needs:

```sh
curl -s -u "$(cat ~/.zipherd/main/.cookie)" --data-binary '{"jsonrpc":"1.0","id":1,"method":"zipherd_payout","params":[
  [{"address":"u1…","amount_zat":125000000},{"address":"t1…","amount":"0.5"}],
  {"idempotency_key":"payout-2026-12-10"}]}' http://127.0.0.1:8282/
```

- Recipients: a Unified Address with an Orchard receiver or a transparent
  address, `amount_zat` (integer) or `amount` (ZEC, at most 8 decimals), an
  optional hex `memo` for shielded recipients. Each address at most once; up
  to 10,000 per batch. Sapling and TEX recipients are refused.
- Splitting: recipients stay in request order and fill each transaction up to
  `max_tx_bytes` (planned with one change output and room for 10 extra
  actions for inputs), or `max_recipients_per_tx` if given. Each planned
  transaction is then proposed from the notes spendable now; one that would
  need more inputs than fit (a wallet of many small notes) is split further
  until each fits. A recipient whose payment alone needs more notes than one
  transaction can spend is refused before the batch is stored; merge notes
  first (or turn on consolidation). A stored transaction that no longer fits
  when it is built (the notes fragmented since) and was never sent is split
  again once, durably, into transactions with derived keys
  (`zipherd-payout/<batch>/<n>/<m>`); its own row reads `split`. If the new
  split would take the batch's planned fees over `max_fee_zat`, nothing is
  split: the batch reads `blocked` with the reason and is not retried
  (`zipherd_cancelpayout` cancels what was not sent).
- Durability: the whole batch (transactions and recipients) is stored before
  anything is built. Each transaction is then sent like any withdrawal under
  its own idempotency key (`zipherd-payout/<batch>/<n>`), one at a time, in
  order. A retry with the same `idempotency_key` (option or HTTP header;
  required) returns the existing batch; a crash at any point resumes where it
  stopped, and a transaction whose key already holds a txid is never built
  again. The batch's key is one payment wallet-wide: a key an ordinary send
  used is refused for a payout and the other way round, and client keys
  starting with `zipherd-payout/` are refused. A transaction that cannot be built yet (funds not spendable, wallet
  locked, fee over budget) leaves the batch pending: it resumes on its own
  (15 s doubling to 10 min between attempts) while the wallet is unlocked.
- Fees follow ZIP 317 and are paid by the wallet on top of the amounts.
  `max_fee_zat` caps the batch's total: the planned fees must fit at creation,
  and each transaction is refused before signing if it would leave too little
  for the ones after it. The budget counts the actual fee of every transaction
  sent; while one is not known (a crash before it was recorded) nothing more
  is built.
- Status: `zipherd_getpayout "batch_id"|"key"` lists every transaction
  (txid, fee, confirmations) and recipient (`pending`, `broadcast`, `mined`,
  `failed`, `cancelled`) with its share of its transaction's fee; the batch is
  `pending`, `sent` or `complete` (every transaction 10 deep or failed). A
  transaction that expires unmined fails its recipients: they are never paid
  again automatically; pay them in a new batch. A transaction a reorg made
  invalid (its anchor block gone, refused by the node) is rebuilt under its
  own key with the same recipients, as a retried send is (see Reorgs above):
  the replacement must spend an input of every transaction of that key, so a
  recipient is paid at most once, and the batch reports whichever transaction
  the key resolves to. `zipherd_cancelpayout` cancels what was not built yet.
- Dry run: `{"dry_run": true}` returns the transaction count, each
  transaction's fee, the total and each recipient's fee share, from the same
  proposals the batch would build, without storing, holding or signing
  anything. Transactions that the currently spendable notes cannot fund show
  `fundable_now: false` and a ZIP 317 estimate.
- `sendmany` and `z_sendmany` are unchanged, except that recipients that
  cannot fit in one transaction are refused up front with a pointer here.
- Needs the node store. While a batch is unfinished, sweeps and consolidation
  wait.

**Coinbase sweep (opt-in).** `sweep_to` (a Unified Address with an Orchard
receiver, or a transparent address) and `sweep_min_zat` (default
100,000,000): once the wallet's mature, unheld coinbase notes reach the
minimum, they are sent to `sweep_to` (as many per transaction as fit). zipherd
refuses to start if the address is invalid or belongs to another network. A
seeded wallet sweeps while it is unlocked. A watch-only wallet (offline
signing) creates a PCZT instead, one at a time: sign it with
`zipherd signpczt` and send it with `sendpczt` (`listpczts` shows it, `getpczt
"txid"` returns it for the signer). Shielded
coinbase only; transparent coinbase is shielded with `z_shieldcoinbase`.

**Consolidation (opt-in).** `consolidate_min_notes` (2 to 1,000) turns it on:
when more notes than that are spendable, no send is running, no payout batch
is unfinished and nothing was sent for `consolidate_idle_secs` (default 600),
the smallest mature notes (coinbase included) are merged into one note at an
internal (change) address of the wallet, so the merged note is change, never a
receive or a deposit; as many as `consolidate_max_fee_zat` (default
100,000) and the size limit allow. Notes spent by an unmined send, held by an
unsent PCZT, or kept by the ready-note pool are never touched. The default
cap merges 19 notes per transaction; a wallet of tens of thousands of small
notes merges about four times faster with `consolidate_max_fee_zat = 370000`
(74 notes, the most one transaction under the default size limit holds).

Sweeps and consolidation run for the default wallet only.

**Accounting.** `zipherd_miningreport ( from to )`: heights, or `YYYY-MM-DD`
dates (UTC, whole days). It returns each block reward (height, txid, amount,
`matured`/`immature`/`orphaned`), each payout recipient paid by a transaction
mined in the range (batch, txid, amount, fee share) and totals.
`zipherd mining-report --from … --to … --csv` prints the same as CSV.

## Sync tuning

Defaults suit a node on the same machine. A few `ZIPHERD_*` environment
variables (batch sizes, requests in flight, trial decryption) override them
without a rebuild; they are listed with their defaults and accepted ranges in
[docs/config.md](docs/config.md#sync-tuning-environment-only-expert), and
`zipherd config` shows which are in effect.

## Roadmap

1. Send coverage: `subtractfeefromamount`, TEX recipients in payout batches
   and offline-signed PCZTs, optional auto-shielding of deposits.
2. Multiple accounts over RPC (the store already scans several in one pass),
   event scanning that scales to very large histories.
3. Mining pools: node passthrough (`getblocktemplate`, `submitblock`).
   Batched payouts, coinbase lifecycle events, sweeps, consolidation and the
   mining report are done (see [Mining](#mining)).
4. FROST multisig signers for PCZTs (offline signing is done).
5. Metrics, reproducible builds, audit.

Method names and response shapes follow Bitcoin Core and zcashd, plus the
common Zcash wallet-server extensions (`z_listtransactions`,
`z_getaddressforaccount`, health endpoints), so existing tooling works
unchanged.

## Development

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings   # as CI runs it
```

Besides unit and RPC tests, `cargo test` runs a differential test (the node
store and the SDK store scan 1,801 recorded testnet blocks and must agree on
every note and every tree root), property tests (balances, deposit and
coinbase events over random reorgs, payout splitting, crash-and-resume of
payout batches, consolidation never touching held notes, address allocation,
rewind-and-rescan, parsers) and a check that
cached witness trees equal trees built from scratch.
`cargo test --release sendprof -- --ignored --nocapture` profiles a send.

Requires Rust 1.97. Dual-licensed under MIT or Apache-2.0.
