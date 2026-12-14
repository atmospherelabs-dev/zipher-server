# Changelog

Notable changes to zipherd. A release's notes on GitHub are its section here
(see [RELEASING.md](RELEASING.md)); versions follow [Semantic
Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-14

First tagged release. Mainnet NU8 activates at height 3,685,000: run this
release next to Zakura 1.10.0 or newer before then (Zakura 1.9.x stops
following Mainnet at 3,678,627).

### Added

- NU8 on Mainnet at 3,685,000 (Common 7.0.0-rc.1): v7 transactions and v7
  coinbases, the node's NU8 height checked on every sync pass, and expiry
  lowered below an upcoming network upgrade as zcashd does.
- ZIP 317 revision 3 fees for post-quantum (Bonsai) inputs on test networks.
  Post-quantum addresses stay off on Mainnet while the receiver typecode is
  provisional upstream.
- `zipherd rescan`, best-fit note selection (`note_selection`), held funds in
  `getbalances` / `zipherd_notesummary` / `z_listunspent`, a
  `walletcreatefundedpczt` dry run, `z_gettotalbalance`, `node_rpc_ca_file`,
  `store_raw_txs`, `events_retention_days` and `sync_memory = "low"`.
- Versioned releases: Linux x86_64 and aarch64 tarballs with SHA256SUMS and
  build provenance attestations, published when a version bump merges to
  `main`.
- `install.sh`, a hardened systemd unit (`contrib/systemd/`) and a container
  image (`contrib/docker/`, `ghcr.io/atmospherelabs-dev/zipherd`).

### Changed

- History catch-up runs in bounded passes next to block sync, so balances
  stay current on wallets with large histories; first sync of a large wallet
  is faster and the store is much smaller (raw transactions are fetched from
  the node when needed).
- A send the node refuses outright on its first broadcast fails the call and
  frees its inputs; an abandoned send settles nothing, so its key stays
  retryable.
- Status RPCs count confirmations from the wallet's scanned height.
- zipherd stops gracefully on SIGTERM as on SIGINT.

### Fixed

- Concurrent wallet creation could remove another request's files.
- `listunspent` / `z_listunspent` with an empty address list return all
  addresses; watch-only outputs report `spendable: false`.
- `waitforsync` no longer reports synced after a failed pass; new passphrases
  need at least 12 characters everywhere.
