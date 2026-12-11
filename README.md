# zipherd

A shielded Zcash wallet server for exchanges, custodians and mining pools.
It speaks Bitcoin Core's JSON-RPC dialect, so existing `bitcoind` integrations
work with few changes, and it is built directly on the
[Zakura](https://github.com/zakura-core/wallet-libraries) wallet libraries
(Common 5.4), the same foundation as Zakura nodes.

**Status: early (0.1.0). Testnet only, not audited. Sends work from Orchard/Ironwood funds.**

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
  `help`, `uptime`, `stop`.
- Health endpoints for probes (`health_port`): `/healthz`, `/readyz` (`readiness`
  = `synced`, `scanned` or `connected`; `max_scan_lag`) and `/status`. They
  report sync state only and never wait on the wallet.
- Sends: `walletpassphrase`/`walletlock` (timed unlock, as in Bitcoin Core),
  `sendtoaddress`, `sendmany`, and `z_sendmany` (hex memos, zcashd privacy
  policy for transparent recipients) with `z_getoperationstatus`,
  `z_getoperationresult` and `z_listoperationids`. Fees follow ZIP-317.
  Every send is built as a PCZT, proven, signed by a replaceable local signer,
  stored, then broadcast. Unmined transactions are rebroadcast until mined or
  expired. A transaction over `max_tx_bytes` (default 250,000, what nodes relay)
  is refused as soon as its inputs are selected, before any witness or proof
  (inputs are the largest notes first, so the fewest); the error says what the
  largest notes one transaction can spend would pay. On the node store, the
  store is locked only to prepare a send (selection, witnesses) and to record
  it, not while it is proved and signed, so other RPCs answer meanwhile; a
  send whose notes were spent or held in between is built again from the new
  state. `walletpassphrasechange` re-seals the seed
  atomically; `sendrawtransaction` relays a transaction built elsewhere.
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
- Post-quantum transparent (Bonsai, NU8; **test networks only, alpha**):
  - Addresses: `getnewaddress "" "bonsai"` issues a key from the unlocked seed
    and returns its `tu…` address (`tutest…` on Testnet); `validateaddress`
    reports it as `post_quantum`, `ismine`. Coins are found through the node's
    address index, reported under `post_quantum` in `getbalances`, and listed
    in history.
  - Paying: `sendtoaddress`, `sendmany` and `z_sendmany` pay a Bonsai address
    from Ironwood notes (it must be the only recipient, with no memo).
    `zipherd_pqsend "transparent"|"bonsai" "to" amount|"max"` pays from
    transparent or Bonsai coins; `to` = `"shield"` moves Bonsai coins into the
    wallet's Ironwood pool. Keys held by an external signer are spent with
    `"external:<key_id>"` (see [External post-quantum signer](#external-post-quantum-signer)).
    A single-key Bonsai input is 7,903 bytes. From NU8,
    ZIP 317 counts transparent inputs in 160-byte units (150 before), so one
    input costs 50 logical actions (0.0025 ZEC at the standard rate; 53 under
    the old rule).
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
    account's profile, `getnewaddress "" "bonsai"` asks you to retry shortly.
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
  - NU8 height: read from the node at startup and on every sync pass, so the
    wallet follows a test network that moves its fork (`nu8_height` pins it;
    a node that disagrees is then an error).
  - Mainnet is refused: the key derivation is not final, and funds sent to
    keys derived today could become unrecoverable from the seed.
  - Versions: wallet-libraries `4991bd1` with the Common it pins, `6fb8499`
    (Common `38ce631` plus the 160-byte transparent input fee rule from NU8),
    Bonsai `zpq-blake2-160` 0.4.0-rc.2. Common's newer releases (7.0.0-alpha.6
    to alpha.8) wait for the wallet libraries to adopt them; see the pull
    request. Addresses are checked against Common's published post-quantum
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
  signed releases its key.
- Send lifecycle, safe under crashes and lying backends: the signed transaction
  is recorded before the wallet commits it (interrupted sends are reconciled at
  startup); a backend rejection is never final, so the send is rebroadcast until
  it is mined or the scanned chain is 10 blocks past its expiry. Only then does
  the key resolve. As in Bitcoin Core, a send call returns the txid once the
  transaction is committed, even if the node refused or could not be reached
  on the first broadcast; never retry such a send with a new key.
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
  of them expired, each payment once; by txid it also shows `key_outcome`, `paid_txid` and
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
- Shielded coinbase (ZIP 213) is spendable 100 blocks after it is mined, like
  transparent coinbase; until then it counts as immature.

- Transparent deposits: `getnewaddress "" "transparent"` hands out a fresh
  BIP-44 t-address each call (the SDK tracks the gap limit); `listunspent`
  lists confirmed transparent outputs with depth and coinbase flag;
  `getbalances` reports a `transparent` section; `validateaddress` reports type
  and `ismine`. `zipherd_shield` (extension) shields all transparent funds into
  the wallet; `z_shieldcoinbase` shields mature coinbase (zcashd shape, async
  operation). Shielding is a PCZT too: transparent inputs are signed with keys
  matched by script against the wallet's own addresses. Zero-confirmation
  outputs are never counted or shielded.

- Shielded notes (node store): `z_listunspent ( minconf maxconf
  includeWatchonly ["address",...] )` lists unspent notes in zcashd's shape
  (`txid`, `pool`, `outindex`/`actionindex`, `confirmations`, `spendable`,
  `address`, `amount`, `amountZat`, `memo`, `memoStr`, `change`), plus
  `generated` (coinbase) and `blockheight`. Differences from zcashd: only mined
  notes are listed (`minconf` 0 does not add mempool notes); notes held by an
  unmined spend are left out; `change` means paid to the wallet's change key;
  `address` and `memo` come from the transaction's history row, so they are
  missing until the full transaction has been fetched after the scan;
  `address` is omitted for change; a filter address that is not the
  wallet's matches nothing; `pool` can also be `ironwood`; `asOfHeight` is not
  supported. A wallet without spending keys lists notes only with
  `includeWatchonly = true`, marked `spendable: false`.
  `zipherd_notesummary` (extension) gives the census without the list: counts
  and totals per pool, per size bucket (dust is below 0.01), the largest and
  smallest note, the unspent transparent outputs, and the notes by state:
  `spendable`, `pending` (mined, not yet 3 confirmations for change or 10 for
  received funds), `immature` (coinbase under 100 blocks deep) and `held`
  (spent by an unmined transaction). `spendable` and `immature` equal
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
  as internal and not listed.

- Notifications (the event log): `deposit.detected` (mined),
  `deposit.confirmed` (reached `deposit_confirmations`, default 10; coinbase at
  least 100) — credit here, `deposit.reversed` (a reported deposit was reorged
  out), `withdrawal.final_paid` / `withdrawal.final_not_paid`
  (`withdrawal.reorged` if a paid one is undone),
  `coinbase.found` / `coinbase.matured` / `coinbase.orphaned` (see
  [Mining](#mining)), and with
  `notify_mempool = true` also `deposit.pending` / `deposit.dropped` for
  deposits still in the mempool (never credit these). Events are
  written before delivery and numbered; delivery is in order and retried with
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
  blocks deep); `getwalletinfo` has `balance`, `unconfirmed_balance` and
  `immature_balance` (shielded).

  **Behaviour change for mining pools (node store):** immature coinbase used
  to be counted in `untrusted_pending` (and so in `getunconfirmedbalance` and
  `getwalletinfo.unconfirmed_balance`), with `immature` always 0. It is now
  reported only under `immature` (`mine.immature`, `transparent.immature`,
  `getwalletinfo.immature_balance`), as Bitcoin Core does; totals are
  unchanged. Read `immature` if you tracked coinbase through the pending
  fields. The SDK store (`wallet_store = "sdk"`) still reports 0 there.

Current send limits: shielded inputs are Orchard/Ironwood notes only;
Sapling-only and TEX recipients and fee overrides are refused with clear errors.
Sends never spend transparent funds directly; shield them first.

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

1. Online: `walletcreatefundedpczt "ANY_TADDR" [{"address":"t1…","amount":12.5}] ( minconf "privacyPolicy" expiryblocks )`
   (`fromaddress` and the policy work as in `z_sendmany`; `ANY_ORCHARD` spends
   shielded notes). It returns the PCZT, the txid and what it pays. Its coins
   are held until it is sent, abandoned or expires (default 1,152 blocks,
   about a day; at most 8,064).
2. Offline: `zipherd signpczt --in unsigned.pczt --out signed.pczt` shows the
   inputs, each recipient and amount, the change and the fee, and signs after
   you type `yes`.
3. Online: `sendpczt "<signed>"` broadcasts it and returns the txid. It is a
   send like any other: idempotent, rebroadcast until mined,
   `zipherd_sendstatus`. `decodepczt`, `listpczts` and `abandonpczt` complete
   the set.

The offline signer trusts nothing the online machine says. It signs only
inputs whose keys derive from its own seed (BIP 44 paths under its seed
fingerprint for transparent coins, its own viewing key for shielded notes),
checks that each shielded output's address and amount open the note
commitment, and computes the fee from the transaction's own value balances.
`sendpczt` takes only signatures from the returned PCZT: it is combined into
the wallet's own copy and must be the same transaction. Transparent and
Orchard/Ironwood inputs and outputs are supported; Sapling and TEX recipients
are not yet.

## External post-quantum signer

**Test networks only, like the rest of Bonsai.** A Bonsai key can be held
outside zipherd: by a custody service where no single party holds the whole
key (threshold or multi-party signing), a hardware module, or any signer that
speaks the small HTTP protocol below. zipherd watches the key's address and
builds its payments; the signer only signs.

Register the key from its public key, with no secret material:

```
zipherd_pqimportkey "<public_key_hex>" "<key_id>" ( birthday )
→ {"key_id": "…", "address": "tutest1…", "commitment": "…", "signer": "external"}
```

- `public_key_hex` is the key's encoded Bonsai public key (40 bytes, 80 hex
  characters). A `tu…` receiver commits to the key's spending script (a
  BLAKE2b commitment of the public key), and a spend reveals the public key,
  so zipherd needs the key itself, not only the commitment or address: it
  computes the commitment and address from it (compare the address with the
  signer's) and checks every signature against it. For the same reason a
  PQ transparent viewing key exported from a signer (the libraries'
  `export_pq_transparent_uivk`) is not accepted: it lists receiver
  commitments only, which can watch for payments but not build or check a
  spend.
- `key_id` (1-64 letters, digits, `.`, `_`, `:`, `-`) is the key's name at the
  signer. `birthday` is recorded for reference only: coins are found through
  the node's address index, so nothing is rescanned.
- The key belongs to the wallet's account and is tracked exactly like a seed
  key: its coins count in `getbalances` under `post_quantum`, which also lists
  each external key's funds under `post_quantum.external_keys`.
  `validateaddress` shows `pq_signer` (`"seed"` or `"external"`) and
  `pq_key_id` for the wallet's Bonsai addresses. External keys take no part in
  seed discovery, the gap or `getnewaddress`, and a watch-only wallet (no seed)
  can hold them.

Spend from it with `zipherd_pqsend "external:<key_id>" "to" amount|"max"`
(`to` may be `"shield"`). A payment spends one external key's coins only and
pays change back to that key; it needs no unlocked seed.

Every `zipherd_pqsend` (seed or external) goes through the same send
lifecycle as other sends: it is recorded before the wallet commits it,
`zipherd_sendstatus` reports it by txid or `Idempotency-Key`, and it is
rebroadcast until mined. Its mined height comes from the history pass that
fetches the transactions of the wallet's addresses, as for sends funded by
transparent coins, so a mined payment is reported `mined` at its height and
never expired; one that passes its expiry unmined is reported `expired`. A
retry with the same `Idempotency-Key` and payment returns the same
transaction without signing again; the same key with another payment is
refused.

Configuration (`zipherd.toml`):

```toml
pq_external_signer = "http://127.0.0.1:18299"      # plain http: loopback only
# pq_external_signer = "https://signer.internal:8443"
# pq_external_signer_ca = "/etc/zipherd/signer-ca.pem"   # required with https; system roots are not used
# pq_external_signer_token_file = "/etc/zipherd/signer.token"  # bearer token, mode 600
# pq_external_signer_timeout_secs = 120                # 1 to 600
```

Any other combination (http to another host, https without a CA, a URL with
credentials) is refused at startup with the setting to fix.

### Protocol

One request per payment: `POST <pq_external_signer>/v1/sign`,
`Content-Type: application/json` (plus `Authorization: Bearer <token>` when a
token file is set):

```json
{
  "version": 3,
  "request_id": "<SHA-256 of the unsigned PCZT, hex>",
  "network": "test",
  "key_id": "vault-1",
  "public_key": "<40-byte Bonsai public key, hex>",
  "commitment": "<32-byte receiver commitment, hex>",
  "target_height": 4723800,
  "requests": "<Common's request batch (ZPQR), hex>",
  "inputs": [
    {"index": 0, "amount_zat": 200000000, "prevout": {"txid": "<funding txid, display hex>", "index": 1}}
  ],
  "outputs": [
    {"pool": "transparent", "recipient": "tm…", "amount_zat": 30000000, "change": false},
    {"pool": "post_quantum", "recipient": "tutest1…", "amount_zat": 169750000, "change": true}
  ],
  "fee_zat": 250000,
  "unsigned_pczt": "<the payment as a v3 PCZT without Bonsai signatures, hex>",
  "funding_txs": ["<raw funding transaction, hex>"]
}
```

- `requests` is what to sign, in Zakura Common's byte layout for
  post-quantum signing requests (`transaction::builder::pq_signing_encoding`,
  layout version 1, Common 7.0.0-alpha.7 and later), so a signer that already
  parses Common's format reads it unchanged: `ZPQR`, `0x01`, a little-endian
  u32 count, then per request a u32 identifier (the input's position among the
  transaction's post-quantum inputs), the scheme byte (Bonsai `0x01`), the
  40-byte public key, the 32-byte digest, the context length and the context.
  The context is always `ZcashT` on every network: the digest already commits
  to the transaction and the spent output's format and scheme. The signer
  passes the digest as the message and the context to Bonsai's
  `sign(message, context)` (`zpq-blake2-160` 0.4.0-rc.2) and should refuse any
  other context.
- `inputs`, `outputs` and `fee_zat` are for review. With `unsigned_pczt` and
  `funding_txs` a signer's policy engine can recompute every digest, amount
  and output itself instead of trusting the summary (Common's layout carries
  only digests, and its documentation leaves that check to the signer); the
  reference signer does.
- `request_id` is the same for a retry of the same payment, so a signer can
  answer it with the signatures it already made.
- Version 2 sent each digest and signature as its own JSON field; version 3
  carries the same values in Common's layout. The path stays `/v1/sign`.

Reply, `200 OK`:

```json
{
  "request_id": "<the request's>",
  "signatures": "<Common's signature batch (ZPQG), hex>"
}
```

The signature batch is `ZPQG`, `0x01`, a u32 count, then per signature the
request's identifier, its scheme byte and the bare signature (7,812 bytes, no
hash-type byte). A batch with a wrong magic or version, a truncated entry,
trailing bytes, an unknown scheme, another context or a repeated identifier is
refused whole. zipherd writes and reads the layout itself, checked byte for
byte against vectors from Common's own encoder and decoder
(`testdata/pq_signing_vectors.json`), because the wallet libraries it builds on
still pin a Common without it.

Any other status refuses the payment; a body `{"error": "…"}` is shown to the
caller.

What zipherd checks before anything is recorded or broadcast:

1. The reply answers this `request_id`.
2. The batch is Common's signature layout, with exactly one signature per
   input: none missing, none extra or repeated.
3. Each is 7,812 bytes and verifies, with the wallet libraries'
   `transparent::pq::verify`, against the public key registered for `key_id`,
   the exact digest zipherd computed and the fixed context `ZcashT`.
4. The libraries check each signature again as it is attached, and every
   input script against its funding transaction when the transaction is
   extracted.

Any failure, an error reply, an unreachable signer or no answer within
`pq_external_signer_timeout_secs` aborts the payment: nothing is recorded,
nothing is broadcast, and the coins stay spendable. The seed signer goes
through the same verification.

### Reference signer

`zipherd pq-signer-ref` is a reference signer for tests and demos: it holds
one seed-derived Bonsai key (as zipherd derives its own) and serves the
protocol on loopback, logging what it signs. It is not a custody product: one
process holds the whole key.

```bash
zipherd pq-signer-ref --seed-file signer.seed --key-id vault-1 \
  [--listen 127.0.0.1:18299] [--account 0 --key-index 0 --profile custody] \
  [--token-file signer.token] [--parties 3 --quorum 2 --approve 1,3]
```

The seed file (mode 600) holds a 24-word phrase or hex; the signer prints the
key's public key, address and the `zipherd_pqimportkey` line to register it.
Before signing it decodes `requests` with the layout's rules, recomputes
every digest from `unsigned_pczt` and `funding_txs`, checks the batch, the
inputs, outputs and fee against the payment, and refuses any mismatch. `--parties n --quorum k --approve …`
simulates k-of-n approval by n local "parties" to show the shape of a quorum
flow; it is clearly not multi-party computation (no key shares exist).

On-chain k-of-n is not here yet. Zakura Common 7.0.0-alpha.8 can spend
coins of a ZIP 48 threshold address (k of n Bonsai keys in the output script)
through a PCZT that each cosigner signs in its own copy, and the wallet
libraries derive ZIP 48 cosigner keys. zipherd cannot use that flow yet: the
wallet libraries' PCZT does not build against that Common, and Common's PQ
PCZT is being reworked toward ZIP 374. Until then the quorum above is
approval policy in front of one key, and the chain sees a single-key spend.

## Quick start (testnet)

```sh
cargo build --release
export ZIPHERD_PASSPHRASE='a long operator passphrase'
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
it every upgrade zipherd knows (Overwinter to NU7) is active from height 1.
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

## Security notes

- The backend is trusted: it decides what is mined. Run zipherd next to your
  own Zakura or Zebra node; it warns when the backend is not local. Sends check
  the wallet's tree roots against the node's before signing.
- Credentials are checked before a request body is read; bodies are capped at
  1 MB; RPC is plain HTTP, so keep it on loopback or behind TLS.
- Deposit addresses are never handed out past what a restore from the seed
  would find (the last funded one plus `deposit_gap_limit`). Keep your own
  address-to-customer records and back up the data directory.

## Backend

The default backend is a Zakura or Zebra node's JSON-RPC (`node_rpc`): compact
blocks, tree states, shard roots, UTXOs and the mempool come from it, and
transactions are broadcast through it. A lightwalletd-compatible gRPC endpoint
(`lightwalletd`) remains as a fallback with the SDK store.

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
  again. A transaction that cannot be built yet (funds not spendable, wallet
  locked, fee over budget) leaves the batch pending: it resumes on its own
  (15 s doubling to 10 min between attempts) while the wallet is unlocked.
- Fees follow ZIP 317 and are paid by the wallet on top of the amounts.
  `max_fee_zat` caps the batch's total: the planned fees must fit at creation,
  and each transaction is refused before signing if it would leave too little
  for the ones after it.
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
`zipherd signpczt` and send it with `sendpczt` (`listpczts` shows it). Shielded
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

1. Send coverage: Sapling outputs and inputs, TEX recipients,
   `subtractfeefromamount`, optional auto-shielding of deposits.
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
cargo test
cargo clippy --all-targets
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
