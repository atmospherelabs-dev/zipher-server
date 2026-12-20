# Installing zipherd with an AI agent

This is a runbook for an AI coding agent (or any careful operator) installing
and configuring zipherd for a person on a Linux server. Each step says what
to run, what a good result looks like, and when to stop and ask. The
[README](../README.md) is the full reference; where this guide and the README
disagree, the README and `install.sh --help` win.

## Rules for the agent

1. **Never ask for, read, type, store or repeat the seed phrase or the
   wallet passphrase.** The person types them, in their own terminal, into
   `zipherd init` and `walletpassphrase`. Do not run those commands for them,
   do not capture their output, and do not put either secret in a file, an
   environment variable, a command line, a chat message or a log. If the
   person pastes one into the conversation, tell them to treat it as exposed
   (for a new wallet: create another one before funding it).
2. Do not print other credentials either: the RPC cookie, `rpcpassword`, the
   node's password. Use them inside a command (`-u "$(sudo cat …)"`) without
   echoing them.
3. Show the person every command that needs root before running it, and
   run it only once they agree. `sudo` may ask them for their own password:
   they type it, never you.
4. Never skip a verification step (`SHA256SUMS`, attestation) or work around
   a failed one. Stop and report instead.
5. Keep zipherd's RPC and health endpoints on loopback. Do not open firewall
   ports for them.
6. Do not send funds, create addresses for customers or change an existing
   wallet unless the person asks. The smoke tests below are read-only.

## 0. What you need to know first

Ask the person, or find out:

- **Network**: mainnet (default) or testnet.
- **The node**: zipherd needs their own synced Zakura (v1.10.0 or newer on
  mainnet) or Zebra node **with the transparent address index**. Where is
  its JSON-RPC (default `http://127.0.0.1:8232`, testnet `18232`), and does
  it use a cookie file (where?) or a user and password?
- **New wallet or restore**: a restore needs the birthday height (the
  first block that can hold the wallet's funds, or an earlier one).
- **Install method**: systemd service from a release (this guide), the
  container image, or a source build (README).

## 1. Check the machine

```sh
uname -s                         # must be Linux
uname -m                         # x86_64 or aarch64 (amd64 and arm64 are the same)
ldd --version | head -n 1        # glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+)
systemctl --version | head -n 1  # systemd, for the service
command -v curl tar gzip awk sha256sum
command -v gh && gh auth status  # optional: the GitHub CLI checks build provenance
```

Release binaries exist for x86_64 and aarch64 Linux only. With an older
glibc or another OS, stop: zipherd must be built from source there (README,
"Build from source").

## 2. Check the node

From the server, with the node's login (`-u user:password`, or
`-u "$(sudo cat /path/to/node/.cookie)"` for a cookie):

```sh
curl -s -H 'content-type: application/json' \
  --data-binary '{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":[]}' \
  http://127.0.0.1:8232/
```

A good answer has `"chain": "main"` (or `"test"`) and `blocks` close to
`estimatedheight`. If the node does not answer, is on the other network or
is far behind, stop and tell the person. Ask them to confirm that the node
keeps the transparent address index; without it zipherd's sync fails with
the node's error (you will see it in step 7).

## 3. Download, verify and install

Pick the release (the latest, unless the person names one):

```sh
VERSION=$(curl -fsSL -o /dev/null -w '%{url_effective}' \
  https://github.com/atmospherelabs-dev/zipher-server/releases/latest | sed 's|.*/tag/v||')
echo "$VERSION"                  # X.Y.Z
```

Download `install.sh` and the checksums into an empty directory and check
them:

```sh
mkdir -p ~/zipherd-install && cd ~/zipherd-install
base=https://github.com/atmospherelabs-dev/zipher-server/releases/download/v$VERSION
curl -fsSLO "$base/install.sh"
curl -fsSLO "$base/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS      # must print: install.sh: OK
gh attestation verify install.sh --repo atmospherelabs-dev/zipher-server   # if gh is logged in
sh install.sh --help
```

Do a dry run. It downloads and verifies the tarball (SHA-256, then the
attestation when `gh` is installed and logged in) and lists the steps that
need root without running them:

```sh
sh install.sh --systemd --version "$VERSION" --dry-run
```

Good output includes `SHA-256 ok: …`, `attestation ok: built by
atmospherelabs-dev/zipher-server's release workflow` (or `attestation: not
checked (gh not installed …)`: tell the person), `binary ok: zipherd X.Y.Z`
and the root steps:

- create the system user `zipherd` (no login shell, home `/var/lib/zipherd`);
- create `/var/lib/zipherd` (owner `zipherd`, mode 700) and `/etc/zipherd`
  (root, mode 700), and `/etc/zipherd/zipherd.env` (mode 600; comments only, for optional
  secrets such as `ZIPHERD_RPC_PASSWORD`);
- install the binary as `/usr/local/bin/zipherd`;
- install the unit as `/usr/local/lib/systemd/system/zipherd.service` and
  run `systemctl daemon-reload`.

Show these to the person. Once they agree, install. `install.sh` asks for
confirmation on the terminal; without one (an agent's shell) it needs
`--yes`. Add `--attestation require` when `gh` is logged in, so a missing
check fails instead of warning:

```sh
sh install.sh --systemd --version "$VERSION" --yes             # or, with gh:
sh install.sh --systemd --version "$VERSION" --yes --attestation require
zipherd --version                                              # zipherd X.Y.Z
```

`install.sh` never starts the service and never asks for a seed or
passphrase.

## 4. Write the configuration

Write a small `zipherd.toml` before the wallet exists: `zipherd init` talks
to the node with these settings. Every key is optional; this sets the ones
an installation needs. Adjust `chain`, `node_rpc` and the node's login from
step 0:

```sh
sudo -u zipherd sh -c 'umask 077; cat > /var/lib/zipherd/zipherd.toml' <<'EOF'
chain = "main"                                  # or "test"
node_rpc = "http://127.0.0.1:8232"              # testnet: http://127.0.0.1:18232
node_rpc_cookie = "/path/to/node/.cookie"       # or node_rpc_user + node_rpc_password; omit if none
health_port = 8283                              # /healthz, /readyz, /status on 127.0.0.1
EOF
sudo -u zipherd -H zipherd --datadir /var/lib/zipherd config
```

`zipherd config` prints each setting in effect and where it came from
(secrets as `(set)`); it refuses a broken file. A node password, if any,
makes this file secret: it must stay mode 600 (the `umask 077` above does
that). `zipherd example-config` prints every other key with its default, and
[config.md](config.md) describes them; leave them alone unless the person
asks.

If the node uses a cookie, the `zipherd` user must be able to read it, and
it must not be under `/home` or `/root` (the unit hides them):

```sh
sudo -u zipherd test -r /path/to/node/.cookie && echo readable
```

If it is not readable, ask the person how to grant it (for example adding
`zipherd` to the node's group with `sudo usermod -aG <group> zipherd` when
the cookie is group-readable). If the node runs under systemd on this host,
order zipherd after it with a drop-in, for example:

```sh
sudo mkdir -p /etc/systemd/system/zipherd.service.d
printf '[Unit]\nAfter=zakurad.service\n' | sudo tee /etc/systemd/system/zipherd.service.d/after-node.conf
sudo systemctl daemon-reload
```

(`zebrad.service` for Zebra; use the node's real unit name.)

## 5. The person creates the wallet

Hand this step over. Ask the person to open their own terminal on the server
and run one of these, then tell you when it finished. Do not run it
yourself and do not ask what it printed:

```sh
# A new wallet: asks for a passphrase (12+ characters, twice), prints the
# 24-word recovery phrase once. Write it down offline.
sudo -u zipherd -H zipherd --datadir /var/lib/zipherd init

# Or restore: reads the 24 words from standard input, then the passphrase.
sudo -u zipherd -H zipherd --datadir /var/lib/zipherd init --restore --birthday <height>
```

Then check that a wallet exists, without reading it:

```sh
sudo test -f /var/lib/zipherd/main/seed.json && echo "wallet created"   # test/seed.json on testnet
```

## 6. Start the service

```sh
sudo systemctl enable --now zipherd
sudo systemctl status zipherd --no-pager
journalctl -u zipherd -n 50 --no-pager
```

The log should show a line like `zipherd X.Y.Z on main: RPC 127.0.0.1:8282
(cookie auth), backend node http://127.0.0.1:8232`, then sync progress.
Errors about the node (refused connection, authentication, a missing
address index, another network) mean step 2 or 4 needs fixing: stop the
service, fix it, start again.

## 7. Check status

```sh
curl -s http://127.0.0.1:8283/healthz           # ok
curl -s http://127.0.0.1:8283/status
```

`/status` shows `ready`, `locked` and per wallet `chain_tip`, `scanned`,
`scan_lag` and `last_error`. A new wallet is ready within minutes; a restore
from an old birthday scans every block since, which takes longer. Wait until
`ready` is `true` (or `curl -s http://127.0.0.1:8283/readyz` answers 200).
`last_error` must be `null`.

## 8. Smoke tests (read-only)

```sh
rpc() {  # rpc METHOD ['JSON params']; reads the cookie without printing it
  printf '{"jsonrpc":"1.0","id":1,"method":"%s","params":%s}' "$1" "${2:-[]}" |
    curl -s -u "$(sudo cat /var/lib/zipherd/main/.cookie)" --data-binary @- http://127.0.0.1:8282/
}
rpc zipherd_version          # {"version":"X.Y.Z","rev":"…","network":"main"}
rpc getblockchaininfo        # blocks = the scanned height; initialblockdownload false once synced
rpc getwalletinfo            # scanning: false once synced; unlocked_until 0 (locked)
rpc waitforsync '[10000]'    # synced: true
rpc getbalances              # all zero for a new wallet
rpc help                     # one line per method
```

On testnet use `/var/lib/zipherd/test/.cookie` and port 18282. Every answer
should have `"error":null`. Handing out a first address (`rpc
getnewaddress`) is safe but permanent; do it only if the person wants one.

## 9. Unlocking for sends (the person does this)

zipherd starts locked after every start or restart: it syncs and reports
without the passphrase, and refuses to sign until unlocked. Give the person
this command to run in their terminal; it reads the passphrase without
echoing it and keeps it off the command line:

```sh
read -rs PASS && printf '{"jsonrpc":"1.0","id":1,"method":"walletpassphrase","params":["%s",86400]}' "$PASS" |
  curl -s -u "$(sudo cat /var/lib/zipherd/main/.cookie)" --data-binary @- http://127.0.0.1:8282/; unset PASS
```

`86400` is the unlock time in seconds. A passphrase containing `"` or `\`
needs JSON escaping. Afterwards `/status` shows `"locked":
false`.

## 10. Network exposure

```sh
sudo ss -ltnp | grep zipherd   # 127.0.0.1:8282 and 127.0.0.1:8283 only
```

Leave `rpcbind` and `health_bind` at `127.0.0.1`. Applications on other
hosts should reach zipherd through an SSH tunnel or a TLS reverse proxy the
person runs; listening elsewhere needs `rpcallowremote = true` and, since
RPC is plain HTTP, TLS in front. For applications, give each its own salted
login rather than the cookie (`zipherd rpcauth <user>` prints a line for
`zipherd.toml`, see README "RPC authentication"); the person stores the
generated password.

## 11. Upgrade

Read the new version's CHANGELOG section with the person; act on any
**Breaking** entry before upgrading. Then, with `NEW=X.Y.Z`:

```sh
zipherd --version                                   # note the current version for a rollback
cd ~/zipherd-install
base=https://github.com/atmospherelabs-dev/zipher-server/releases/download/v$NEW
curl -fsSLO "$base/install.sh" && curl -fsSLO "$base/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS            # install.sh: OK
sh install.sh --systemd --version "$NEW" --dry-run
sh install.sh --systemd --version "$NEW" --yes      # after the person agrees
sudo systemctl restart zipherd
journalctl -u zipherd -n 50 --no-pager
```

Then check `/status` and `rpc zipherd_version`, and ask the person to unlock
again (step 9): a restart locks the wallet. `install.sh --systemd` replaces
the unit file; local changes belong in drop-ins, which it leaves alone.

## 12. Roll back

Install the previous version the same way (`--version <previous>`) and
restart. Do not restore an older copy of the data directory to roll back:
`zipherd.sqlite` holds the send log and idempotency keys, and an older copy
could let a retried payment pay twice. If the newer release's changelog says
its store changes cannot be read by older builds, ask the person before
rolling back.

## 13. Report to the person

Tell them: the version installed and how it was verified (SHA-256, and
whether the attestation was checked), the paths (`/usr/local/bin/zipherd`,
`/var/lib/zipherd`, `/var/lib/zipherd/zipherd.toml`, the unit), the RPC and
health addresses, the sync state from `/status`, and what is left for them:
backing up the 24 words offline and the data directory (README "Backups"),
unlocking after each restart, and setting up application logins.
