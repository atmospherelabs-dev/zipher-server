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
  is refused before proving. `walletpassphrasechange` re-seals the seed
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
    A Bonsai input is about 8 KB and costs 53 ZIP 317 actions (0.00265 ZEC at
    the standard rate).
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
    need, and at most what fits in one transaction (~29 Bonsai inputs at the
    default `max_tx_bytes`); `"max"` sends that many.
  - NU8 height: read from the node at startup and on every sync pass, so the
    wallet follows a test network that moves its fork (`nu8_height` pins it;
    a node that disagrees is then an error).
  - Mainnet is refused: the key derivation is not final, and funds sent to
    keys derived today could become unrecoverable from the seed.
  - Versions: wallet-libraries `3277adf` with Common `38ce631`, Bonsai
    `zpq-blake2-160` 0.4.0-rc.2. Spends are signed under the fixed context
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
- Shielded coinbase (ZIP 213) is spendable 100 blocks after it is mined, like
  transparent coinbase; until then it counts as pending.

- Transparent deposits: `getnewaddress "" "transparent"` hands out a fresh
  BIP-44 t-address each call (the SDK tracks the gap limit); `listunspent`
  lists confirmed transparent outputs with depth and coinbase flag;
  `getbalances` reports a `transparent` section; `validateaddress` reports type
  and `ismine`. `zipherd_shield` (extension) shields all transparent funds into
  the wallet; `z_shieldcoinbase` shields mature coinbase (zcashd shape, async
  operation). Shielding is a PCZT too: transparent inputs are signed with keys
  matched by script against the wallet's own addresses. Zero-confirmation
  outputs are never counted or shielded.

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
  out), `withdrawal.final_paid` / `withdrawal.final_not_paid`, and with
  `notify_mempool = true` also `deposit.pending` / `deposit.dropped` for
  deposits still in the mempool (never credit these). Events are
  written before delivery and numbered; delivery is in order and retried with
  backoff (5 s doubling to 1 h), so nothing is skipped while a receiver is down.
  - Signed webhooks: `webhook_url` + `webhook_secret` (32+ chars). Each event is
    one POST with `x-zipherd-event-id`, `x-zipherd-timestamp` and
    `x-zipherd-signature: v1=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>`.
    HTTPS required except for loopback/private hosts; redirects are not
    followed. See `examples/webhook_receiver.py`.
  - `walletnotify = "/path/to/cmd %s"`: run per event with the txid, directly
    (no shell; arguments split on spaces), 30 s timeout, fired once.
  - `zipherd_listevents ( after_id limit )`: pull the log and delivery status,
    to catch up after downtime or instead of webhooks.
  - Memos are left out of events unless `webhook_include_memos = true`. Events
    contain addresses, amounts and txids and go only to your own endpoint.
    `walletnotify` puts the txid on a command line (visible to local users in
    `ps`), as Bitcoin Core does.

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
  "version": 2,
  "request_id": "<SHA-256 of the unsigned PCZT, hex>",
  "network": "test",
  "key_id": "vault-1",
  "public_key": "<40-byte Bonsai public key, hex>",
  "commitment": "<32-byte receiver commitment, hex>",
  "target_height": 4715778,
  "inputs": [
    {
      "index": 0,
      "digest": "<32-byte signature digest, hex>",
      "signing_context": "5a6361736854",
      "amount_zat": 200000000,
      "prevout": {"txid": "<funding txid, display hex>", "index": 1}
    }
  ],
  "outputs": [
    {"pool": "transparent", "recipient": "tm…", "amount_zat": 30000000, "change": false},
    {"pool": "post_quantum", "recipient": "tutest1…", "amount_zat": 169735000, "change": true}
  ],
  "fee_zat": 265000,
  "unsigned_pczt": "<the payment as a v3 PCZT without Bonsai signatures, hex>",
  "funding_txs": ["<raw funding transaction, hex>"]
}
```

- `index` is the input's position among the transaction's post-quantum inputs.
- `signing_context` is always `ZcashT` (`5a6361736854`), on every network:
  the digest already commits to the transaction and the spent output's format
  and scheme. The signer passes the digest as the message and the context to
  Bonsai's `sign(message, context)` (`zpq-blake2-160` 0.4.0-rc.2, which binds
  them as FIPS 205 pure SLH-DSA does: a zero byte, the context's length, the
  context, then the digest), and should refuse any other context. Version 1
  (Bonsai rc.1 with a per-network context) is gone: its signatures no longer
  verify. The signer returns the bare signature (7,812 bytes, no hash-type
  byte). The path stays `/v1/sign`; `version` is what changed.
- `outputs` lists every output of the payment as the PCZT has it (an Ironwood
  output's recipient is its raw address, hex). With `unsigned_pczt` and
  `funding_txs` a signer's policy engine can recompute every digest, amount
  and output itself instead of trusting the summary; the reference signer
  does.
- `request_id` is the same for a retry of the same payment, so a signer can
  answer it with the signatures it already made.

Reply, `200 OK`:

```json
{
  "request_id": "<the request's>",
  "signatures": [{"index": 0, "signature": "<7,812-byte signature, hex>"}]
}
```

Any other status refuses the payment; a body `{"error": "…"}` is shown to the
caller.

What zipherd checks before anything is recorded or broadcast:

1. The reply answers this `request_id`.
2. There is exactly one signature per input: none missing, none extra or
   repeated.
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
Before signing it recomputes every digest from `unsigned_pczt` and
`funding_txs`, checks the request's inputs, outputs and fee against the
payment, and refuses any mismatch. `--parties n --quorum k --approve …`
simulates k-of-n approval by n local "parties" to show the shape of a quorum
flow; it is clearly not multi-party computation (no key shares exist).

## Quick start (testnet)

```sh
cargo build --release
export ZIPHERD_PASSPHRASE='a long operator passphrase'
./target/release/zipherd --testnet init            # next to a local testnet node
./target/release/zipherd --testnet
curl -s -u "$(cat ~/.zipherd/test/.cookie)" --data-binary \
  '{"jsonrpc":"1.0","id":1,"method":"getnewaddress","params":[]}' http://127.0.0.1:18282/
```

`~/.zipherd/zipherd.toml` accepts `chain`, `node_rpc` (default
`http://127.0.0.1:8232`, testnet 18232) with `node_rpc_cookie` or
`node_rpc_user`/`node_rpc_password`, or `lightwalletd`; `wallet_store`;
`rpcbind`, `rpcport`, `rpcuser`, `rpcpassword`, `rpcpassword_file`, `rpcauth`,
`rpcallowedmethods`, `[rpcauth_methods]`, `rpcallowremote`; `health_port`,
`health_bind`, `readiness`, `max_scan_lag`; `sync_interval_secs`,
`deposit_gap_limit` (issued-but-unfunded deposit addresses, default 1000; use
the same value or larger when restoring), `deposit_confirmations`,
`max_tx_bytes`, `shared_node_store`, `webhook_url`, `webhook_secret`, `webhook_include_memos`,
`notify_mempool`, `walletnotify`, `sapling_params_dir`, `proxy`,
`compact_blocks`, `node_indexer`, `note_pool_target` and `note_pool_min_zat` (see below). A
config holding a password or secret must be mode 600.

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

**Optional node indexer stream** (`node_indexer = "http://127.0.0.1:8230"`,
next to `node_rpc`): read raw blocks from Zakura's indexer gRPC listener
(`indexer_listen_addr` in the node's `[rpc]` section) instead of `getblock`
hex inside JSON. Same node, same block bytes, same parser; the node reads them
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

## Sync tuning

Defaults suit a node on the same machine; these environment variables override
them without a rebuild: `ZIPHERD_NODE_BATCH` (blocks per JSON-RPC batch, 50),
`ZIPHERD_NODE_INFLIGHT` (batches in flight, 8), `ZIPHERD_SCAN_BATCH` (blocks
per scan batch, 5,000), `ZIPHERD_PREFETCH` (scan batches fetched ahead, 1),
`ZIPHERD_COMPACT_RANGE` and `ZIPHERD_COMPACT_INFLIGHT` (compact block source:
blocks per stream, 1,000, and streams at once, 8), `ZIPHERD_DECRYPT_CHUNK`
(outputs per batched trial decryption, 64).

Trial decryption tries the wallet's keys on all outputs of a scan batch at
once, spread over every core; only blocks with a match get the full scan, so
the notes found are the same. `ZIPHERD_PREFILTER=0` turns that off.
`ZIPHERD_DEFER_CHANGE=1` (off by default) tries change keys only on
transactions that can hold this seed's change (ones spending the wallet's
notes, with transparent inputs, or coinbase): about 1.7 times less decryption
on a restore, but a payment sent from outside straight to one of the wallet's
change addresses (which wallets never hand out) would be missed until a rescan
without it.

## Roadmap

1. Send coverage: Sapling outputs and inputs, TEX recipients,
   `subtractfeefromamount`, optional auto-shielding of deposits.
2. Multiple accounts over RPC (the store already scans several in one pass),
   event scanning that scales to very large histories.
3. Mining pools: batched payouts across action limits,
   coinbase maturity, node passthrough (`getblocktemplate`, `submitblock`).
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
every note and every tree root), property tests (balances, deposit events over
random reorgs, address allocation, rewind-and-rescan, parsers) and a check that
cached witness trees equal trees built from scratch.
`cargo test --release sendprof -- --ignored --nocapture` profiles a send.

Requires Rust 1.97. Dual-licensed under MIT or Apache-2.0.
