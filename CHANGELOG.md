# Changelog

Notable changes to zipherd. A release's notes on GitHub are its section here
(see [RELEASING.md](RELEASING.md)); versions follow [Semantic
Versioning](https://semver.org/).

## [Unreleased]

## [0.6.7] - 2026-12-31

### Added

- `getblocktemplate`, `submitblock`, `getblock`, `getblocksubsidy`,
  `getnetworksolps` and `getnetworkhashps`, forwarded to your node, so pool
  software that knows one daemon only can point at zipherd for both mining and
  payouts. Your node still builds the templates and decides who is paid: set
  its miner address. Requests up to 4 MiB are accepted, enough for a full
  block.
- `getmininginfo` includes `difficulty` when the node leaves it out.

### Changed

- Freed memory goes back to the system within about a second (Linux). After a
  first sync of a very large wallet it uses about 390 MB instead of 760 to
  900 MB, and the sync itself peaks at about 2.3 GB instead of 2.7 GB, at the
  same speed.
  `MALLOC_CONF` in the environment overrides the allocator's settings.

## [0.6.6] - 2026-12-30

### Added

- When shielding two or more Bonsai coins into this wallet's Ironwood pool,
  operators can opt in to Zakura's PQ input discount (`zakura_pq_shield_fees`)
  and set the rate independently (`pq_shield_fee_per_action_zat`, 1 to 5,000).
  The default remains the standard ZIP 317 fee. A sweep whose fee your node
  refuses fails with the node's reason and frees its coins.
- A warning when the node schedules a network upgrade this zipherd does not
  know, such as NU9: in the log when it appears and then daily, and in
  `getblockchaininfo.warnings` and `getinfo.errors`. Upgrade zipherd before
  that height; past it, it can neither read blocks nor send.
- A warning in the same places for a wallet that still holds funds in the
  Sapling pool, which a proposal would freeze. `zipherd_sweepsapling` moves
  them.

### Changed

- A send no longer outlives an upgrade only the node knows: it expires before
  the activation height, is refused in the last blocks before it, and is
  refused from there on. Upgrades zipherd knows already worked this way.
- `zipherd_sweepsapling` follows a Sapling freeze height the node reports: the
  sweep expires before it, and is refused once it could no longer be mined.
- Sends already mined and a mining address already enrolled are no longer
  written to disk again each time they are looked at.

### Fixed

- Wallet data is no longer sorted in temporary files outside the data
  directory. Starting with 168,000 notes wrote 121 MB there, and a
  `listtransactions` page far back in a long history more, to be deleted at
  once. The default store now sorts in memory, and one that holds a single
  account reads such a page by height. The SDK store (`wallet_store = "sdk"`,
  or a lightwalletd) may still use temporary files.

## [0.6.5] - 2026-12-23

### Added

- `zipherd vote`: list the coinholder polls, read one, and vote from a
  terminal, with the ballot shown in words before it is cast. A proposal you
  do not name is skipped.
- `zipherd_listpolls` and `zipherd vote` show the polls these coins have
  already voted in, also from another app or device, and `zipherd_vote`
  refuses a second vote there before it proves anything.
- `zipherd_vote` takes an option's text besides its number, `"others"` for
  every proposal not named, and `dry_run` to check a ballot first.

### Changed

- `zipherd_vote` refuses a ballot that leaves a proposal without an answer and
  names it. It used to start and stop without casting anything.
- `zipherd_votestatus` says when the coins had already voted in the poll, and
  lists the votes of its own wallet only.
- A poll's proposals and options count as two vote servers describe them, so
  one wrong server cannot swap what an option means. Answers of the voting
  service are limited in size and not followed to another address.
- `zipherd_vote` casts nothing if the wallet was locked while the servers were
  asked.
- Far less is written to disk. Every sync pass used to rewrite the current part
  of each note commitment tree (up to 2 MiB per pool) and the last 101 blocks,
  also with nothing new. A pass now writes nothing when nothing changed, and a
  new block writes its own data only. The store is converted when it is first
  opened, at once; 0.6.4 can still open it.

### Fixed

- After `zipherd_vote` the seed stayed in memory until the poll closed, also
  with the wallet locked. It is let go once the votes are cast.
- zipherd starts again with `compact_blocks` set. It stopped at once with
  "there is no reactor running".
- A coin that several transactions spend is not free for a moment when one of
  them is released or leaves the mempool, while a block that no coin listing
  has covered yet may hold another.
- After a chain reorganization, the notes and coins an unsigned PCZT spends
  stay held for it. They looked free until a restart if the reorganization
  removed the block they came in, or undid a transaction that had spent them,
  so another send could pick them; the node would have refused whichever was
  sent second.
- An unsigned PCZT that expired holds its inputs again if the chain gets
  shorter and it can be mined again, also when another transaction had taken
  them since.
- The same holds for sends: what they spend is held as soon as it is scanned
  again after a reorganization, not only at the end of the sync pass, also when
  a conflicting transaction had been mined, or when the send had expired and
  the chain gets shorter.
- An expired sweep of Sapling notes no longer keeps them out of the next one.
- A sweep of Sapling notes is checked like every other send before it is
  recorded: it is built again if one of its notes was spent or held meanwhile.
- A PCZT that was sent and refused by the node for good no longer holds its
  inputs again after a restart.
- Removing an account also removes its recorded sends and holds.
- `unloadwallet` waits for the calls and background work running on the wallet,
  and later calls that had found it before are refused (-18). They could go on
  with the old copy next to the one loaded again, and not see what it held. It
  also locks the wallet, and finishes when its caller disconnects: the wallet
  could not be loaded again until a restart.
- Opening a wallet no longer holds up calls to the others, and none is opened
  once zipherd is stopping.
- One unsigned PCZT whose saved copy cannot be read no longer keeps the holds
  of the others from being checked at start.

## [0.6.4] - 2026-12-23

### Fixed

- Inputs of mempool transactions that do not involve the wallet are no longer
  written to disk.
  Each of their transparent (and post-quantum) inputs was saved on its own,
  0.1 to 1 ms each depending on the disk, while other calls waited: anyone's
  consolidation of 1,000 inputs could stall the wallet for up to a second.
- A transaction missing from the node's mempool list that the node still has
  in its mempool keeps its hold on the notes and coins it spends. One that is
  only in a block of an abandoned chain releases them; without an expiry
  height it held them for good.
- A node error no longer releases the hold on a coin the node does not list at
  that moment (0.6.3 fixed this for notes and listed coins only).
- A conflicting transaction no longer takes over a live send's hold on a coin
  the node does not list at that moment, releasing it when it leaves the
  mempool.
- After a failover to a lagging node in the middle of a sync pass, an unsigned
  PCZT keeps its coins until a coin listing covers its expiry, and holds of
  coins not listed are not dropped early.
- When another copy of the wallet spends a coin that a send or unsigned PCZT
  of this one holds, the coin goes to that transaction once ours expires or is
  released. It looked free, and a send picking it was refused by the node.
- A mempool transaction seen before the one it spends from holds that output
  once it is known to be ours; the balance counted it until it was mined.
- A coin listing from a node behind the one that gave the previous listing is
  not used: it could bring back a coin already spent.
- A mempool transaction the node fails to give is asked for again; what it
  spends stayed free until the next restart.
- After a start or a reorg, what the mempool spends is read before the coins,
  so none of it is listed as free in between (unless the node fails to give
  it: the coins are then listed anyway, and it is asked for again).
- Abandoning an unsigned PCZT that was signed and sent elsewhere no longer
  frees its inputs while that transaction is in the mempool.
- A send that had expired and can be mined again after a reorg holds its
  inputs again if another transaction had taken them over.
- An unmined post-quantum output that another unmined transaction already
  spends is counted in `held`, like a transparent one.
- Taking, releasing and reviving holds each happen in one database
  transaction, and change in memory only once saved.
- With the node behind the wallet, transparent and post-quantum coins and
  `z_gettotalbalance` no longer include outputs mined above the node's tip at
  `minconf` 0.
- A send dropped as invalid that the node still lists in its mempool holds its
  inputs again on the next pass, also if it was dropped while the mempool was
  being read.
- `zipherd rescan` no longer counts holds long expired.

### Changed

- A sync pass that finds the same coins as before no longer rewrites them, and
  mempool transactions are matched against the wallet's coins in one pass
  instead of one per input.
- Mempool transactions are parsed and decrypted without holding up other calls.

## [0.6.3] - 2026-12-22

### Fixed

- `getbalances` counts a post-quantum coin an unmined transaction spends in
  `held`, like notes and transparent coins, not in
  `post_quantum.untrusted_pending`. A payment to the wallet itself showed the
  money twice until it was mined.
- When the node moves to a fork still shorter than what the wallet has
  scanned, the wallet rewinds to the fork point at once. It took such a node
  for one merely behind, so balances could include notes of the abandoned
  fork until the new chain caught up (sends were already refused).
- A post-quantum coin spent by a mempool transaction from another copy of the
  wallet is released when that transaction leaves the mempool. It stayed held
  until the transaction's expiry, or for good if it had none.
- A node error while asking about a transaction that left the mempool no longer
  releases what it spends (notes and coins of any kind); only the node's "not
  found" does.
- The hold on a post-quantum coin is kept when the node stops listing the
  coin, so it is still held if a reorg brings it back, and `zipherd rescan`
  restores the holds of recorded sends that spend such coins. A rescan also
  keeps the hold of a send that expired within the last 100 blocks, for the
  reorg that makes it mineable again (transparent coins too).
- `z_listunspent` on a post-quantum address names the actual reason in
  `heldBy` (`mempool` for another copy's transaction), not always
  `unmined_send`.
- A coin listing counts as made at the height of the node that answered it
  (`getaddressutxos` with `chainInfo`), not at the tip read when the sync
  pass started. After a failover to a lagging node in between, a coin could
  be released before the listing covered its send's expiry.
- While catching up with the node, an unsigned PCZT keeps its hold on its
  inputs until the wallet has scanned past its expiry, also across a restart;
  a conflicting transaction could take the hold over.
- With the node behind the wallet, `z_listunspent 0` no longer lists a note
  mined above the node's tip, and transparent balances and PCZT creation
  choose inputs at the height their holds are judged at. A PCZT could be
  proved and then refused.

## [0.6.2] - 2026-12-21

### Fixed

- Unspent listings (`z_listunspent`, `listunspent`), received amounts
  (`z_listreceivedbyaddress`, `z_getnotescount`), post-quantum coin listings,
  balances and selection, and the final check before a send is recorded now
  count confirmations and holds from the height the wallet has scanned, like
  balances already did. While catching up with the node (after a restart, or
  before a sync pass has checked for a reorg) they counted from the node's
  tip: a deposit could show more confirmations than the wallet had seen, and
  an output spent by our own send in a block not yet scanned could look
  unspent (a send picking it would be rejected by the node).
- `z_listunspent` reports shielded coinbase as spendable only after 100
  confirmations, as `listunspent` and note selection already required.
- A transparent or post-quantum coin our own send spent no longer looks
  unspent for the moment between a new block and the next read of the
  node's coin listing (once the send's hold had expired by height): a hold is
  released only after a listing at or above its expiry still reports the
  coin. The hold also survives a restart, an upgrade and a reorg that brings
  the coin back. Sending to a post-quantum address picks notes at the scanned height,
  as other sends do.
- When the node is behind the wallet's scanned height (a reorg onto a shorter
  chain, or a switch to another node), confirmations and coinbase maturity
  count from the node's height; a sync pass raised them back to the scanned
  height.
- A coin or note whose earlier send expired is held again when another
  transaction spending it (a copy of the wallet elsewhere) is in the mempool.
- `heldBy` of a post-quantum coin is shown only while the coin is held.

### Changed

- `listtransactions` reads only the requested page from the database
  instead of the whole history (same entries, same order).
- `listunspent` lists the outputs of every address in one pass instead of
  one pass per address (same result).

## [0.6.1] - 2026-12-20

### Added

- `llms.txt` and `docs/install-with-an-llm.md`: a step-by-step install and
  setup guide an AI agent can follow (the person types the seed phrase and
  passphrase; the agent never handles them).
- README: table of contents, configure-and-connect, RPC authentication,
  health endpoints, a quick start for pools and exchanges, a post-quantum
  mining quick start, upgrading (with the 0.6.0 breaking changes) and backups.

### Changed

- `help "<method>"` gives every argument by position, its default, units and
  notable errors; `help` alone lists one signature per method. A test keeps
  every method documented.
- The install guide and `install.sh` write `zipherd.toml` before `init`,
  which contacts the node.

### Fixed

- Wallets sharing one node store no longer treat another wallet's
  unconfirmed payment as their own: `getbalance "*" 0` no longer counts it,
  `listunspent 0` marks it `safe: false`, and `listtransactions` no longer
  marks it `trusted`.
- `listunspent 0` no longer lists zero-value (memo-only) outputs of unmined
  transactions.
- `z_shieldcoinbase` from a post-quantum (Bonsai) mining address checks
  `memo` and `privacyPolicy` instead of ignoring them: a policy that does not
  allow revealed senders is refused (-8), and a memo is refused (-8) because
  the Ironwood output cannot carry one; both before the unlock. With no
  mature coinbase it answers -6, as for transparent coinbase (was -4).
- `z_shieldcoinbase` retried with the same `Idempotency-Key` after the first
  call's transaction was sent answers with an operation reporting that
  transaction, instead of -6 or an idempotency conflict. The request is
  identified by its arguments (source, destination, memo, `limit`), not by
  the outputs found; keys from 0.6.0 still match. A retry answers
  `{"opid"}` without the counts.
- A transparent `z_mergetoaddress` no longer reports more UTXOs in
  `mergingUTXOs` than it spends: one call merges at most 1,333 (the wallet
  libraries' shielding cap, as `z_shieldcoinbase` applies), not the 1,554
  that fit at the default `max_tx_bytes`. With only too-recent transparent
  funds it says they are not deep enough to shield yet (ZIP 315).
- A transparent `z_mergetoaddress` pays the address it names (one of this
  wallet's shielded addresses): exactly the merged outputs, less the fee,
  with no change. It shielded to the wallet's internal address instead, so
  the funds did not show as received at the named address.
- `z_gettotalbalance` counts post-quantum (Bonsai) coins at the requested
  `minconf`, like every other output; it counted only coins 10 blocks deep.
- `z_getoperationstatus` and `z_getoperationresult` report `execution_secs`
  for failed operations too.
- An unmined payment to the wallet's own Bonsai address is reported as
  post-quantum pending (`getbalances.post_quantum`), not shielded pending,
  and `z_gettotalbalance 0` counts it as transparent.
- `getreceivedbyaddress` leaves out immature Bonsai coinbase rewards unless
  `include_immature_coinbase`, as for transparent coinbase.
- `z_listreceivedbyaddress` accepts the wallet's Bonsai addresses
  (`pool: "post_quantum"`); it returned -5.
- `getreceivedbyaddress` and `z_listreceivedbyaddress` refuse a Unified
  Address that combines this wallet's shielded receivers with someone else's
  transparent receiver, as `validateaddress` does (`ismine: false`).
- `z_getbalanceforaccount` counts only what a send can spend now:
  transparent outputs of 5,000 zatoshis or less, and notes mined in the tip
  block, are left out.
- `z_validateaddress` reports `receiver_types` for bare transparent and
  Sapling addresses.
- `getwalletinfo.scanning` reports `{duration, progress: 0}` while the first
  scan has not finished a block; it said `false`.
- `z_getbalanceforaccount`, `z_getnotescount`, `z_listreceivedbyaddress` and
  `z_listunspent` accept `asOfHeight` -1 (the current chain), as the history
  calls do.

## [0.6.0] - 2026-12-20

### Added

- zcashd wallet RPCs (node store): `z_listreceivedbyaddress` (every payment
  received at an address, spent or not), `z_viewtransaction` (our spends and
  the readable shielded outputs of a wallet transaction),
  `z_getbalanceforaccount` (spendable zatoshis per pool, Ironwood under
  `orchard`), `z_getnotescount`, `listaddresses`, and `lockunspent` /
  `listlockunspent` (transparent outputs kept out of input selection,
  `z_mergetoaddress`, `z_shieldcoinbase` and `listunspent`, in memory only,
  as in zcashd). `getinfo` (zcashd's summary: `version`, `subversion` and
  `walletversion` as `getnetworkinfo` and `getwalletinfo` give them, with the
  node's protocol version, connections, difficulty and relay fee).
  `z_getnewaccount` returns account 0 once: a zipherd wallet has a single
  account.
- `ANY_SHIELDED` as a source for `z_mergetoaddress`, `z_sendmany` and
  `walletcreatefundedpczt`: every Orchard and Ironwood note.
- `zipherd_version` returns `{version, rev, network}`: zipherd's version,
  its source commit (from `zipherd.rev` next to a release binary or
  `ZIPHERD_REV` at build time; null otherwise) and its network.
- `getwalletinfo` has zcashd's `walletversion`, `format`, `txcount`,
  `keypoolsize`, `keypoolsize_hd_internal`, `paytxfee`, `avoid_reuse`,
  `descriptors`, `enhanced_through` and `fetch_memos`.
- `getaddressinfo`, `validateaddress` and `z_validateaddress` report
  `receiver_types` (`pq`/`transparent`, `sapling`, `orchard`); for a unified
  address `z_validateaddress` also reports `receivers` in zcashd's names
  (`p2pkh` for transparent).
- `getblockchaininfo` adds `estimatedheight`, `difficulty`, `size_on_disk`,
  `upgrades`, `consensus` and `initial_block_download_complete`.
- `waitforsync` reports `imported`, `pending_enhancements` and
  `enhanced_through`.
- `z_waitforoperation`'s answer adds `finished` (`false` when the timeout
  passed first; not an error).
- `verbose` for `sendtoaddress` (argument 10) and `sendmany` (argument 9):
  the answer is `{"txid", "fee_reason": "ZIP 317"}`.
- `getbalance`'s fourth argument `inZat` (zcashd): the balance in zatoshis,
  also with `minconf` 0.
- `listreceivedbyaddress` entries carry `amountZat`; it takes zcashd's `""`
  address filter as no filter.
- `include_immature_coinbase` (zecd's argument) for `getreceivedbyaddress`
  and `listreceivedbyaddress`.
- `z_shieldcoinbase` honours `limit` (default 50, 0 for as many as fit one
  transaction, never more than fit `max_tx_bytes`), `memo` and
  `privacyPolicy`, and reports `shieldingUTXOs`, `shieldingValue`,
  `remainingUTXOs` and `remainingValue` from the actual selection
  (`remaining*` was always 0).
- `gettransaction`, `listtransactions` and `listsinceblock` carry the
  transaction fields zcashd clients read: `time` and `timereceived` always
  (also for unmined transactions), `trusted` for unmined ones,
  `walletconflicts`, `bip125-replaceable`, `blockindex` where the store
  knows it, `amountZat`, `label` and an `address` string on every entry;
  `gettransaction` adds `status`, `expiryheight` and `version`, and gives
  its transaction fields also for a transaction with no listed entry (a
  shielding).
- History calls accept zcashd's `include_watchonly` (entries of a watch-only
  wallet are marked `involvesWatchonly`), and `listsinceblock` honours
  `include_removed`.

### Changed

- Documented: `getbalance` returns what a default send can spend, shielded
  funds only (unchanged behaviour). Transparent funds are in `getbalances`'
  `transparent` section and in `z_gettotalbalance`.
- **Breaking:** `z_waitforoperation`'s timeout is in seconds, as in zecd
  (it was milliseconds, so a 30-second wait returned after 30 ms):
  default 120, clamped to 3600, `0` returns the current status at once. A
  malformed or unknown opid, or a negative or non-integer timeout, is -8.
  Callers that passed milliseconds must divide by 1,000.
- **Breaking:** operation status objects (`z_getoperationstatus`,
  `z_getoperationresult`) carry zcashd's named `params` context for
  `z_sendmany`, `z_shieldcoinbase` and `z_mergetoaddress` instead of the
  positional arguments, and an integer `execution_secs`.
- **Breaking:** `getnetworkinfo` describes zipherd, not the node:
  `subversion` is `/zipherd:<version>/` and `version` zipherd's version in
  zcashd's encoding; the node's own are kept as `node_version` and
  `node_subversion`, its other fields (connections, ...) unchanged.
- **Breaking:** `z_shieldcoinbase` errors in zcashd's order: arguments (a
  destination without a shielded receiver is -8), then a locked wallet
  (-13), then no mature coinbase (-6 "Could not find any coinbase funds to
  shield.", was -4).
- `z_getoperationstatus`, `z_getoperationresult` and `z_listoperationids`
  list operations oldest first (they were in opid order); an empty id list
  means every operation (zcashd), and a malformed id is -8.
- `getblockchaininfo.initialblockdownload` is true while transactions found
  by the scan are still being fetched (history incomplete), and
  `bestblockhash` is `""` instead of `null` before the first scan.
- `waitforblock` refuses a hash that is not 64 hex digits (-8),
  `waitforblockheight` a missing (-1) or out-of-range (-8) height, and the
  `waitfor*` calls a negative timeout (-1), instead of waiting.
  `waitforsync` is not synced before the wallet has an account.
- zcashd's explicit `fee` argument of `z_sendmany`, `z_mergetoaddress` and
  `z_shieldcoinbase` is accepted when it is a non-negative number, as zecd
  does: the ZIP 317 fee is paid and the requested one is logged. It used to
  be refused with -8; a string, negative or over-precise fee is -3.
- `privacyPolicy` `"LegacyCompat"` is accepted and means `FullPrivacy`.
- `minconf` 0 in `z_sendmany` and `sendmany` is accepted and means the
  default confirmation depths; it was refused with -8.
- `z_sendmany` refuses unknown keys in an amount object and repeated
  recipient addresses with -8 (stricter), and accepts a zero amount for a
  shielded recipient (zcashd's memo-only payment). An empty memo string is
  no memo.
- `getbalance "*" 0` was refused ("minconf must be at least 1"); minconf 0
  now answers, adding the change of the wallet's own unmined sends to the
  spendable funds, as zcashd counts its trusted unconfirmed outputs.
- `listunspent` with `minconf` 0 lists the outputs to the wallet of
  transactions not mined yet (node store), with 0 confirmations and never
  spendable; `safe` is false for someone else's unmined payment and
  `include_unsafe` false leaves those out. What sends spend is unchanged.
- `getreceivedbyaddress` and `listreceivedbyaddress` honour `minconf` 0
  (receipts not mined yet count) instead of answering as 1, match an address
  of the wallet in any form and sum receipts at one diversifier index (node
  store), as zecd does; `listreceivedbyaddress` also lists addresses that
  received but were not handed out by this wallet. Immature transparent
  coinbase is left out unless `include_immature_coinbase` is true.
- `asOfHeight` (`listtransactions`, `listsinceblock`, `gettransaction`,
  `listreceivedbyaddress`) is accepted only as omitted, `null` or -1: a past
  height is refused (-8) instead of answered with current data.
  `listsinceblock` refuses `include_change: true`.

### Fixed

- `z_shieldcoinbase` from transparent addresses pays the requested
  `toaddress`: this wallet's shielded or Unified Address, another wallet's
  Unified Address with an Orchard receiver, or `ANY_ORCHARD` (the wallet's
  own internal address). The destination was accepted but the coins always
  went into the wallet's own pool, and other wallets' addresses were refused.
- `z_mergetoaddress` applies `shielded_limit` (default 200) and
  `transparent_limit` (default 50) on the node store, smallest first, and
  never merges more than fits in one transaction under `max_tx_bytes` (`0`:
  as many as fit). Before, every call tried to merge all notes and failed on
  a large wallet. It now answers zcashd's `merging*` and `remaining*`
  counters, and fails at once when there is nothing to merge.
- `z_mergetoaddress` with `ANY_ORCHARD` merges Ironwood notes too (from NU8
  the Orchard protocol's notes are Ironwood); before it found a balance of 0.
- `sendtoaddress` sends the hex memo at argument 11 (zecd's position) to its
  shielded recipient; it was dropped, so a payment could leave without the
  memo an exchange deposit needs. A memo for a transparent recipient, over
  512 bytes or not hex is refused.
- `gettransaction` hex (node store) is the mined transaction: a copy kept
  from the mempool or from our own send, signed differently from the one
  mined (same txid, e.g. re-signed by another wallet with the same seed),
  is replaced by the block's bytes once mined (and by the new block's on a
  reorg); a later unmined copy no longer overwrites a mined row.
- `gettransaction` send details and `listtransactions` / `listsinceblock`
  send entries carry `abandoned` (Bitcoin Core's field): `true` for a send
  that expired unmined, otherwise `false`. Callers that treat a missing
  field as unknown no longer hold their payouts.
- `listsinceblock` from a well-formed block hash the wallet does not know
  (pruned, reorged away or from a rebuilt store) replays the history the
  wallet keeps, as zcashd does, instead of failing with -5 forever; a
  malformed hash is still -5. `lastblock` is never `null`: the null hash
  (64 zeros) when no block can be named yet.
- `z_listtransactions` reports -1 confirmations for an expired transaction,
  a numeric `time` (never `null`), an `address` string (never `null`), and
  `blockhash`, `blockindex` and `expiryheight` where known.
- `waitfornewblock` returns on a reorg to another block at the same height.
- `getwalletinfo.scanning` is Bitcoin Core's `{duration, progress}` while
  the wallet catches up (`duration`: seconds since it fell behind); it was
  `{progress}` only.
- Zero-value shielded notes are no longer listed by `listunspent` and
  `z_listunspent`, counted by `zipherd_notesummary`, or selected as inputs
  (sends and note automation), as in zcashd.
- An address made of this wallet's receivers at one diversifier index (one
  issued from the same seed by another wallet, or a change address) is
  `ismine` in `validateaddress`, `getaddressinfo` and `z_validateaddress`,
  and accepted where a spending RPC needs one of the wallet's addresses,
  without `zipherd_importaddresses`. Addresses that splice the wallet's
  receivers with others are not.
- README: how to turn on the health endpoints (`health_port`, off by
  default) and what `/status` reports (`ready`, `locked`, per-wallet
  `scan_lag`).

## [0.5.0] - 2026-12-19

### Added

- Coinholder voting (node store): `zipherd_listpolls` lists the open
  ZIP 1244 polls with this wallet's weight and voting power at each
  snapshot; `zipherd_vote "round_id" {"proposal_id": option_index|"skip"}`
  delegates the wallet's Ironwood notes held at the snapshot and casts its
  votes in the background; `zipherd_votestatus` follows it. Mainnet uses
  the production voting service, testnet its staging deployment. On a test
  network, `voting_config` (a pinned static config) and `voting_ca_file`
  point it at a self-hosted voting service. `zipherd_votestatus` reports
  `voted` as soon as the ballot is on chain, then the helpers' share
  progress. With `proxy` set, all voting traffic (config, vote chain,
  helpers, PIR) goes through the SOCKS5 proxy, with no direct fallback.

### Changed

- Wallet libraries 0.2.0-rc.2 instead of rc.3: `zcash_voting` 5.5.0 pins
  rc.2. rc.3 changed only the SDK store's ZIP 333 discovery window, which
  zipherd does not use (its Bonsai discovery is its own).

## [0.4.1] - 2026-12-17

### Added

- `zipherd_sweepsapling ( maxnotes )` (node store): moves the wallet's Sapling
  notes, largest first and up to 50 per transaction by default, into its own
  Ironwood pool. From NU8 the Sapling pool takes no new funds, so a wallet
  restored with Sapling notes can now move them out. Notes received before
  ZIP 212 are spent too. Needs the Sapling parameters (`zipherd fetch-params`).

### Fixed

- `zipherd_pqsend` is listed in `help` and accepted in `rpcallowedmethods` and
  `rpcauth_methods`; an allowlist naming it was refused at startup.
- `getnewaddress "" "bonsai"` waits (up to 90 s) for the post-quantum
  discovery that an unlock starts, instead of failing with "retry shortly",
  until the wallet has its first Bonsai key.

## [0.4.0] - 2026-12-16

**Breaking: `listunspent` now also lists shielded notes.** This needs a
minor version, not a patch. A caller that credits transparent deposits from
`listunspent` must filter on `pool == "transparent"` before upgrading, or set
`listunspent_shielded = false`.

Also lowers memory during a first sync or restore; that part needs no
action.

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
    for an address it did not hand out itself, the unified address with
    every receiver the key has there (see below).
  - The address filter takes shielded addresses too; a duplicate address is
    refused (-8). A fourth argument `include_unsafe` is accepted; every
    listed entry is `safe`, so it changes nothing.
  - To keep the old answer (transparent outputs only, no `pool`), set
    `listunspent_shielded = false`. `z_listunspent` keeps its fields.
- `listunspent` and `z_listunspent` (node store) list a note at an address
  this wallet did not hand out at the unified address with every receiver
  the key has at that diversifier index (Orchard, Sapling where the index
  has one, P2PKH below index 2^31), as zecd's `listunspent` writes it.
  `z_listunspent` gave an Orchard-only unified address there until now, or a
  bare Sapling address for a Sapling note. A note at an address this wallet
  handed out is listed exactly as handed out, now also when its Sapling
  receiver is the one paid. History methods and `deposit` events are
  unchanged: like zecd's, they name the receiver that was paid.
- The address filter of `listunspent` and `z_listunspent` takes one of this
  wallet's addresses written with any set of its receivers.
- `sync_memory` defaults to `"auto"`: the low-memory profile when the
  machine or its container has less than 8 GiB of memory, the fast one
  otherwise. `"fast"` (also `"default"`) and `"low"` still choose.
- Scan batches are capped by size as well as by block count
  (`ZIPHERD_SCAN_BATCH_MIB`, 256 MiB, or 64 MiB with `"low"`): a batch of
  busy blocks shrinks, down to 100 blocks.
- Linux builds use jemalloc (`tikv-jemallocator` 0.7.0, pinned) as the
  allocator, for C code too.

### Added

- `zipherd_importaddresses ["address", ...]` (node store): record the
  unified addresses another wallet handed out for this wallet's key as
  handed out by this one. For a wallet moved from zecd, whose `listunspent`
  lists an address zecd handed out as handed out (Orchard only, by default):
  which addresses those were cannot be worked out from the viewing key.
  Other kinds of address are skipped, addresses that are not this wallet's
  are named in the answer, and an address this wallet handed out itself
  keeps its own string. Imported indices are never handed out again.

## [0.3.2] - 2026-12-16

Security and reliability fixes from an audit of 0.3.0. Upgrading needs no
action.

### Fixed

- **The RPC and health listeners now bound their connections.** At most 512
  RPC and 64 health connections are open at once; a peer that sends no request
  is closed after 30 s (10 s on the health port), and shutdown no longer waits
  for idle keep-alive peers. Before, idle connections were never closed and
  could use up the daemon's file descriptors.
- **A JSON-RPC batch is capped at 1,000 requests.**
- **Address text over 4,096 characters is refused before parsing.** Parsing
  time grew with the square of the length.
- **`waitfor*` timeouts are capped at one hour.**
- **A mempool transaction the wallet cannot parse is skipped with a warning**
  instead of failing every sync pass while it stays in the mempool.
- **A node reply that names no chain or genesis block fails that pass and is
  retried.** It used to be read as another network, which stops sync until
  restart; a node that positively reports another network still does.
- **`/readyz` is not ready when sync has made no pass for 10 minutes, or when
  the node is far behind the wallet.** `/status` gains `last_pass_age_secs`
  and the reason `sync_stalled`. A block stream from the indexer that goes
  silent for 120 s is abandoned and retried.
- **One failed batch call to the node no longer turns batching off for good**;
  only a node that answers a batch with a non-batch reply does.
- **A slow webhook or `walletnotify` receiver holds a sync pass for at most
  10 s per batch.**
- `abandonpczt` puts the PCZT back to `open` if releasing its notes fails.
- A wrong RPC credential is logged and answered after a short delay; the
  denied-method log line quotes and truncates the method name.
- The directory holding a new seed file is synced to disk.

### Changed

- `listunspent` accepts `minconf` 0 and answers as 1 (unmined outputs are
  never listed). It used to be refused.

## [0.3.1] - 2026-12-16

Refuses payments to Sapling-only addresses from NU8 with a clear error.
Upgrading needs no action.

### Fixed

- From NU8 the Sapling pool takes no new funds (ZIP 219), and zipherd does
  not spend Sapling notes, so it can no longer pay a Sapling-only address.
  `sendtoaddress`, `sendmany`, `z_sendmany` and `z_mergetoaddress` now
  refuse one with a clear error (-8, naming ZIP 219) once the next block is
  NU8's or later, whatever the privacy policy. Until now they advised
  `AllowRevealedAmounts`, and the send then failed in the transaction
  builder. Unified Addresses with an Orchard receiver are paid as before.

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
