# Changelog

Notable changes to zipherd. A release's notes on GitHub are its section here
(see [RELEASING.md](RELEASING.md)); versions follow [Semantic
Versioning](https://semver.org/).

## [Unreleased]

## [0.2.1] - 2026-12-15

Fixes from a review of 0.2.0. Upgrading needs no action; the first sync
after the upgrade asks the node once more about the history of every
transparent address (see the H5 fix below), which on a wallet with a large
transparent history takes one extra pass.

### Fixed

- A wallet joining a shared node store is added together with the notes
  its catch-up scan found, in one write: a crash in between no longer leaves
  it joined without its past notes (which the scanner, going forward only,
  never finds).
- Joining a shared node store holds the store's lock only for local work
  (merge, new addresses, history classified again, off the async runtime);
  the new account's transparent coins and history are fetched by the
  scanner's next pass, so RPCs no longer wait on the node meanwhile.
- A chain reorg rewind is saved in one write with its history and the sends
  it un-mines: a crash midway no longer leaves history rewound and blocks
  not. A failed rewind reloads the store from disk.
- After a `zipherd rescan`, carried-over holds on notes are deleted in the
  same write that puts them on the notes, so a crash cannot free a note an
  unsent transaction still spends.
- The end of a scan pass (save, witness trees) runs off the async runtime.
- Seed restores find transparent deposits behind a gap that only spent
  deposits bridge: addresses derived after a pass have their history asked
  for from the birthday, so each spent deposit extends the gap to the next.
- Transparent change of a payment the wallet funds is recorded as change,
  not as a receive, so it raises no `deposit.*` event.
- Transparent change stays within what a restore from the seed scans: a
  `walletcreatefundedpczt` dry run reserves no change address, and past the
  internal gap the last restorable change address is used again (logged).
- `sendpczt` retried after its transaction was sent reports that txid at any
  height, instead of calling the PCZT expired and asking for a new one; a
  PCZT whose send was found never committed is open again, so a retry sends
  it instead of reporting a txid that was never broadcast. The expiry check
  matches the wallet's own (one block later than before).
- A named wallet cannot be loaded again while it is still being unloaded
  (its running send's idempotency key could be freed), and a send whose key
  claim is gone records nothing and sends nothing.
- An Idempotency-Key batch with `sendpczt` and another sending method is
  refused like other batches with several withdrawals.
- Webhook delivery errors no longer include the webhook URL (which can carry
  a token) in logs or `zipherd_listevents`.
- A transaction the node no longer has (dropped from the mempool, or on a
  replaced chain) leaves history waiting for it instead of failing the
  sync pass, which backed the scanner off for up to five minutes.
- After a crash in the middle of a reorg rewind, the inputs of our own
  unmined sends are held again.

### Changed

- History is fetched in JSON-RPC batches of `getrawtransaction`
  (`ZIPHERD_HIST_FETCH_BATCH`, default 32; `ZIPHERD_HIST_FETCH_INFLIGHT`,
  default 8, 4 with `sync_memory = "low"`); a transaction whose batch fails
  is fetched again on its own. Hex is decoded with the faster table decoder.
- The sync debug line reports the time spent bringing witness trees up to date.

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
