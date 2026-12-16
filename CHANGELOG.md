# Changelog

Notable changes to zipherd. A release's notes on GitHub are its section here
(see [RELEASING.md](RELEASING.md)); versions follow [Semantic
Versioning](https://semver.org/).

## [Unreleased]

**Breaking: `listunspent` now also lists shielded notes.** This needs a
minor version, not a patch. A caller that credits transparent deposits from
`listunspent` must filter on `pool == "transparent"` before upgrading, or set
`listunspent_shielded = false`.

### Changed

- **Breaking:** `listunspent` answers in zecd's shape. After the transparent
  outputs it lists every unspent shielded note as an entry of its own:
  `txid` and `vout` name the Sapling output or the Orchard/Ironwood action
  that created the note, `address` is the address it was paid to (an empty
  string for change), and there is no `scriptPubKey` and no `generated`.
  Every entry, transparent ones included, has a new `pool` field
  (`"transparent"`, `"sapling"`, `"orchard"` or `"ironwood"`). Until now
  `listunspent` listed transparent outputs only, so code that treats every
  entry as a transparent deposit would now count shielded funds as deposits:
  filter on `pool`. Transparent entries are otherwise unchanged.
  - Only mined notes are listed, and notes held by an unmined send, an open
    PCZT or a mempool spend are left out, as in `z_listunspent`.
  - `spendable` is false for Sapling notes (zipherd does not spend Sapling),
    for shielded coinbase that is not mature yet, and for everything on a
    wallet without spending keys.
  - A note's `address` is the unified address this wallet handed out, or,
    for an address it did not hand out itself, the one described under
    "the address of a shielded payment" below.
  - The address filter takes shielded addresses too; a duplicate address is
    refused (-8). A fourth argument `include_unsafe` is accepted; every
    listed entry is `safe`, so it changes nothing.
  - To keep the old answer (transparent outputs only, no `pool`), set
    `listunspent_shielded = false`. `z_listunspent` is unchanged.
- `listunspent` with `minconf` 0, which Bitcoin Core clients send, answers as
  `minconf` 1 instead of being refused. Unmined funds are still never listed.
- The address of a shielded payment at an address this wallet did not hand
  out (node store) is now the unified address with every receiver the key
  has at that diversifier index (Orchard, Sapling where the index has one,
  P2PKH below index 2^31), as zecd writes it for an address it did not hand
  out. Until now it was a unified address with only the Orchard receiver, or
  a bare Sapling address for a Sapling note. This changes the `address`
  string in `listunspent`, `z_listunspent`, `listtransactions`,
  `listreceivedbyaddress` and the other history methods, and in new
  `deposit` events, for wallets restored from a seed or a viewing key;
  stored history is rewritten once at the next sync. Addresses this wallet
  handed out are listed as before, exactly as handed out, now also when
  their Sapling receiver is the one paid.
- An address named in a request (the address filters of `listunspent` and
  `z_listunspent`, `getreceivedbyaddress`, the `listreceivedbyaddress`
  filter, `z_validateaddress`, `getaddressinfo`, a `fromaddress`) may be
  written with any set of this wallet's receivers at its diversifier index.

### Added

- `zipherd_importaddresses ["address", ...]` (node store): record the
  unified addresses another wallet handed out for this wallet's key, so
  payments to them are listed under those exact strings. For a wallet moved
  from zecd, which lists an address it handed out as handed out (Orchard
  only, by default): which addresses those were cannot be worked out from
  the viewing key. Pass the addresses of zecd's `listreceivedbyaddress 0
  true`; other kinds of address are skipped, addresses that are not this
  wallet's are named in the answer, and an address this wallet handed out
  itself keeps its own string. Imported indices are never handed out again.

## [0.3.0] - 2026-12-15

Post-quantum transparent (Bonsai) addresses and payments on Mainnet, from
NU8 (block 3,685,000). Upgrading needs no action; nothing changes before
activation.

### Changed

- Bonsai addresses (`getnewaddress "" "bonsai"`), key discovery after
  `walletpassphrase`, payments into Bonsai addresses and `zipherd_pqsend`
  now work on Mainnet as on test networks. On every network they start when
  the next block is NU8's activation block; before it they are refused with
  an error naming that block (until now Mainnet refused them outright).
- The post-quantum receiver typecode (0x04) is still provisional in Common
  7.0 and ZIP 273. If the ZIP assigns another, addresses already handed out
  must be issued again; coins received stay spendable.
- `pq_profile` and `pq_gap_limit` apply on Mainnet too. New accounts keep
  "custody" keys, so a seed gives different Bonsai addresses than wallets on
  the libraries' "regular" profile unless `pq_profile = "regular"` is set
  before the wallet is created (the profile is recorded then).

### Fixed

- A restored wallet unlocked before NU8 no longer skips its post-quantum
  discovery for good: the first `getnewaddress "" "bonsai"` after activation
  starts it and asks to retry, instead of handing out the seed's first key
  again as new.

## [0.2.2] - 2026-12-15

Moves to the final Common 7.0.0 libraries. Upgrading needs no action: NU8
on Mainnet (3,685,000), fees, keys, addresses and stored data are unchanged.

### Changed

- Common 7.0.0 and Bonsai `zpq-blake2-160` 0.4.0 replace 7.0.0-rc.1 and
  0.4.0-rc.3, and the wallet libraries come from their 0.2.0-rc.3 release on
  crates.io instead of a git commit. Every Zakura crate is pinned exactly.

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
- One Idempotency-Key names one payment across ordinary sends and
  `zipherd_payout`: a payout refuses a key a send used and the other way
  round (existing batches' keys are reserved at startup). Keys starting with
  `zipherd-payout/` are refused, and a payout transaction whose key another
  request used is never counted paid (the batch is blocked instead). An
  Idempotency-Key batch with `zipherd_pqsend` and another payment is refused.
- A payout's `max_fee_zat` holds across a crash and across several
  replacements: no further transaction is built until the actual fees of
  the ones sent are known, and each replacement is capped after the last.
- `zipherd_miningreport` lists a payout transaction replaced after a reorg
  and then mined after all, with its fee, as `zipherd_getpayout` does.
- While the wallet catches up to the node (after a restart or a failed
  pass), balances judge holds and confirmations at the scanned height, so
  the input of a send that may already be mined is not shown as available.
- Mature Sapling notes are no longer counted as spendable (zipherd does not
  spend them): `getbalances` reports them as `mine.unspendable_sapling`, and
  `getbalance` leaves them out (`z_gettotalbalance` still counts them, as
  zcashd does).
- A TEX payment's one-time hop no longer reports a `withdrawal.final_*` of
  its own (a mined hop with an expired payment reported `final_paid`); only
  the payment's outcome is reported. Before it is mined, the hop's output
  is shown as held by the payment, not as pending transparent funds.
- A send whose history write fails after the wallet stored it (a full
  disk) stays committed and is broadcast, instead of being abandoned with its
  inputs held; a commit error is checked against the wallet before a send is
  abandoned.
- PCZT holds are settled at start: inputs held for a PCZT that was never
  saved (an interruption while creating it) are released, and an open PCZT's
  unheld inputs are held again. A conflicting mempool transaction no longer
  takes over an open PCZT's hold (which freed the input when it left).
- A watch-only coinbase sweep's PCZT can be fetched for signing: new
  `getpczt "txid"` returns an open PCZT's signer copy, as
  `walletcreatefundedpczt` does.
- `zipherd signpczt` shows memo text on one line with control characters
  escaped, signs only after the allowlist and the operator accept, and
  writes the signed file owner-only.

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
