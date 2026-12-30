//! Prototype: a lean wallet store for a wallet that sits next to its own node.
//!
//! The SDK's SQLite store keeps the whole note commitment tree up to date while
//! it scans; profiling a 100,000-block testnet restore put 15-17 s of a 44 s
//! sync into that tree work. This store keeps only what our own notes need,
//! as wallets traditionally do:
//!
//! - **Scan:** fetch compact blocks from the node, trial-decrypt them in
//!   parallel, record each received note with its tree position, and find
//!   spends by matching each block's nullifiers against our notes.
//! - **Current shard only:** per pool we keep the commitments of the current,
//!   incomplete 2^16-leaf shard (plus the left-side hashes from the node's
//!   frontier when the scan starts mid-shard). When a shard fills up and holds
//!   one of our notes, we hash it once, check its root against the node's
//!   subtree root, and store each of our notes' 16-hash path inside the shard.
//!   Those paths never change again. Shards without our notes are never hashed.
//! - **Witness at spend time:** our stored in-shard path (or the current shard's
//!   commitments), plus the completed shard roots from `z_getsubtreesbyindex`
//!   for the 16 levels above. No blocks are fetched, so the node learns nothing
//!   about which notes are ours. Every witness is checked against the node's
//!   anchor from `z_gettreestate` before use.
//! - **Reorgs:** the last 100 blocks' hashes and tree sizes are kept, and so is
//!   any shard completed within the last 100 blocks. A rewind drops notes and
//!   spends above the fork, truncates the current shard, and if needed restores
//!   the previous shard and clears the paths computed from it.
//!
//! It runs as `zipherd lean-bench` next to an existing wallet (read-only: it
//! only reads the account's viewing key) and writes `lean.sqlite`.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::time::Instant;

use crate::net::Network;
use anyhow::{Context, Result, anyhow, bail};
use incrementalmerkletree::frontier::NonEmptyFrontier;
use incrementalmerkletree::{Hashable, Level};
use orchard::tree::MerkleHashOrchard;
use rayon::prelude::*;
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::scanning::{Nullifiers, ScanningKeys, scan_block};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::merkle_tree::HashSer;
use zcash_protocol::ShieldedPool;

use crate::node_rpc::NodeClient;

pub const SHARD_HEIGHT: u8 = 16;
const SHARD_SIZE: u64 = 1 << SHARD_HEIGHT;
const TREE_DEPTH: u8 = 32;
/// Blocks of history kept for rewinding a reorg.
pub(crate) const REORG_DEPTH: u32 = 100;

pub const POOLS: [Pool; 3] = [Pool::Sapling, Pool::Orchard, Pool::Ironwood];

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Pool {
    Sapling = 0,
    Orchard = 1,
    Ironwood = 2,
}

impl Pool {
    pub fn protocol(self) -> ShieldedPool {
        match self {
            Pool::Sapling => ShieldedPool::Sapling,
            Pool::Orchard => ShieldedPool::Orchard,
            Pool::Ironwood => ShieldedPool::Ironwood,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Pool::Sapling => "sapling",
            Pool::Orchard => "orchard",
            Pool::Ironwood => "ironwood",
        }
    }
    pub(crate) fn from_u8(v: u8) -> Result<Self> {
        POOLS.get(v as usize).copied().ok_or_else(|| anyhow!("bad pool {v}"))
    }
}

pub type Bytes32 = [u8; 32];

#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    pub pool: Pool,
    pub txid: Bytes32,
    pub index: u32,
    pub height: u32,
    pub position: u64,
    pub value_zat: u64,
    pub nf: Bytes32,
    pub cm: Bytes32,
    pub is_change: bool,
    /// An output of a coinbase transaction: spendable only 100 blocks after
    /// it was mined (ZIP 213 applies the transparent rule to shielded coinbase).
    pub coinbase: bool,
    pub spent: Option<(u32, Bytes32)>,
    /// The 16 sibling hashes inside its shard, once that shard is complete.
    pub path: Option<Vec<Bytes32>>,
    /// Account (lean store id) and key scope (0 external, 1 internal).
    pub account: u32,
    pub scope: u8,
    /// Note plaintext needed to spend it: raw recipient address (43 bytes),
    /// rseed, rho (Orchard/Ironwood) and the note version (2 or 3; Sapling 0,
    /// or 1 for a pre-ZIP 212 Sapling rseed).
    pub recipient: Vec<u8>,
    pub rseed: Bytes32,
    pub rho: Bytes32,
    pub version: u8,
    /// A transaction of ours spending it that is not mined yet: (txid, expiry height).
    pub pending: Option<(Bytes32, u32)>,
}

/// Blocks a coinbase output waits before it can be spent.
pub const COINBASE_MATURITY: u32 = 100;

impl Note {
    /// A coinholder voting note of `account` at the end of block `snapshot`:
    /// Ironwood, mined at or below it and not spent by then (a note spent
    /// later still counts).
    pub fn held_at(&self, account: u32, snapshot: u32) -> bool {
        self.pool == Pool::Ironwood && self.owned_at(account, snapshot)
    }

    /// `account`'s at the end of block `snapshot`, in any pool.
    pub fn owned_at(&self, account: u32, snapshot: u32) -> bool {
        self.account == account && self.height <= snapshot && self.spent.is_none_or(|(h, _)| h > snapshot)
    }

    /// Whether a transaction at `height` may spend it (coinbase maturity).
    pub fn mature_at(&self, height: u32) -> bool {
        !self.coinbase || height >= self.height.saturating_add(COINBASE_MATURITY)
    }
}

/// What one block contributed.
#[derive(Debug, PartialEq)]
pub struct BlockOut {
    pub height: u32,
    pub hash: Vec<u8>,
    pub prev_hash: Vec<u8>,
    pub notes: Vec<Note>,
    /// (pool, nullifier, spending txid)
    pub spends: Vec<(Pool, Bytes32, Bytes32)>,
    /// Note commitments per pool, in tree order.
    pub leaves: [Vec<Bytes32>; 3],
    /// Tree sizes per pool at the end of the block.
    pub sizes: [u64; 3],
}

pub type Keys = ScanningKeys<u32, (u32, zip32::Scope)>;

fn scope_code(s: Option<zip32::Scope>) -> u8 {
    match s {
        Some(zip32::Scope::Internal) => 1,
        _ => 0,
    }
}

pub fn arr(b: &[u8]) -> Result<Bytes32> {
    b.try_into().map_err(|_| anyhow!("expected 32 bytes, got {}", b.len()))
}

/// Which blocks of a scan batch hold an output that one of `keys` decrypts.
///
/// One batched trial decryption per pool over every output of the batch, in
/// chunks of [`crate::tune::decrypt_chunk`] spread over all cores (64 measured
/// best on mainnet: big enough to batch, small enough to keep every core busy). Batches
/// this large let the curve arithmetic share its inversions (the per-block
/// scanner decrypts one transaction at a time, usually two outputs). Blocks
/// with no hit then skip the full scan; blocks with one, or with an output
/// that does not parse, get the full scan, which decides as before.
///
/// With `defer_change`, change (internal) keys are tried only on coinbase
/// transactions and ones with transparent inputs; [`scan_batch`] covers the
/// rest (transactions spending our notes) after the first scan.
fn blocks_with_hits(network: &Network, keys: &Keys, blocks: &[CompactBlock], defer_change: bool) -> Vec<bool> {
    use orchard::note_encryption::{CompactAction, IronwoodDomain, OrchardDomain};
    use pb::CompactTx;
    use sapling::note_encryption::{CompactOutputDescription, SaplingDomain};
    use std::sync::atomic::{AtomicBool, Ordering};
    use zcash_client_backend::proto::compact_formats as pb;
    use zcash_note_encryption::{BatchDomain, ShieldedOutput, batch};
    use zcash_primitives::transaction::components::sapling::zip212_enforcement;
    use zcash_protocol::consensus::BlockHeight;

    let hit: Vec<AtomicBool> = blocks.iter().map(|_| AtomicBool::new(false)).collect();
    let chunk = crate::tune::decrypt_chunk();
    fn run<D, O>(ivks: &[D::IncomingViewingKey], outputs: (Vec<usize>, Vec<(D, O)>), chunk: usize, hit: &[AtomicBool])
    where
        D: BatchDomain + Sync,
        D::IncomingViewingKey: Sync,
        O: ShieldedOutput<D, { zcash_note_encryption::COMPACT_NOTE_SIZE }> + Sync,
    {
        let (owners, outputs) = outputs;
        if ivks.is_empty() || outputs.is_empty() {
            return;
        }
        outputs.par_chunks(chunk).zip(owners.par_chunks(chunk)).for_each(|(part, owner)| {
            for (i, r) in batch::try_compact_note_decryption(ivks, part).into_iter().enumerate() {
                if r.is_some() {
                    hit[owner[i]].store(true, Ordering::Relaxed);
                }
            }
        });
    }
    let bad = |b: usize| hit[b].store(true, Ordering::Relaxed);
    // Transactions where change keys are tried in this pass.
    let change_here = |t: &CompactTx| !defer_change || t.index == 0 || !t.vin.is_empty();
    let all = |_: &CompactTx| true;
    let split = |scope: &zip32::Scope| -> bool { matches!(scope, zip32::Scope::Internal) };

    let sapling = |want: &dyn Fn(&CompactTx) -> bool| {
        let mut outs = (vec![], vec![]);
        for (b, block) in blocks.iter().enumerate() {
            let z = zip212_enforcement(network, BlockHeight::from_u32(block.height as u32));
            for o in block.vtx.iter().filter(|t| want(t)).flat_map(|t| &t.outputs) {
                match CompactOutputDescription::try_from(o) {
                    Ok(d) => {
                        outs.0.push(b);
                        outs.1.push((SaplingDomain::new(z), d));
                    }
                    Err(_) => bad(b),
                }
            }
        }
        outs
    };
    let (ext, int): (Vec<_>, Vec<_>) = keys.sapling().iter().partition(|(tag, _)| !split(&tag.1));
    let ext: Vec<_> = ext.into_iter().map(|(_, k)| k.prepare()).collect();
    let int: Vec<_> = int.into_iter().map(|(_, k)| k.prepare()).collect();
    if !ext.is_empty() {
        run(&ext, sapling(&all), chunk, &hit);
    }
    if !int.is_empty() {
        run(&int, sapling(&change_here), chunk, &hit);
    }

    macro_rules! actions {
        ($keys:expr, $field:ident, $domain:ident) => {{
            let collect = |want: &dyn Fn(&CompactTx) -> bool| {
                let mut outs = (vec![], vec![]);
                for (b, block) in blocks.iter().enumerate() {
                    for a in block.vtx.iter().filter(|t| want(t)).flat_map(|t| &t.$field) {
                        match CompactAction::try_from(a) {
                            Ok(a) => {
                                outs.0.push(b);
                                outs.1.push(($domain::for_compact_action(&a), a));
                            }
                            Err(_) => bad(b),
                        }
                    }
                }
                outs
            };
            let (ext, int): (Vec<_>, Vec<_>) = $keys.iter().partition(|(tag, _)| !split(&tag.1));
            let ext: Vec<_> = ext.into_iter().map(|(_, k)| k.prepare()).collect();
            let int: Vec<_> = int.into_iter().map(|(_, k)| k.prepare()).collect();
            if !ext.is_empty() {
                run(&ext, collect(&all), chunk, &hit);
            }
            if !int.is_empty() {
                run(&int, collect(&change_here), chunk, &hit);
            }
        }};
    }
    actions!(keys.orchard(), actions, OrchardDomain);
    actions!(keys.ironwood(), ironwood_actions, IronwoodDomain);
    hit.into_iter().map(AtomicBool::into_inner).collect()
}

/// Trial-decrypt one scan batch.
///
/// Every block gets its spends and note commitments; blocks that may hold one
/// of our notes also get the full scan (all keys). Those are the blocks
/// [`blocks_with_hits`] finds and, when change keys were deferred there, any
/// block with a transaction spending one of our notes: our unspent notes
/// (`ours`, their nullifiers) and the notes found in this batch, repeated
/// until no new block qualifies. Change this seed creates can only be in such
/// a transaction, a coinbase, or one with transparent inputs; a payment sent
/// from outside straight to a change address is the one thing this skips,
/// which is why deferring is opt-in ([`crate::tune::defer_change`]).
fn scan_batch(
    network: &Network,
    keys: &Keys,
    blocks: Vec<CompactBlock>,
    ours: &std::collections::HashSet<Bytes32>,
    transparent_listed: bool,
) -> Result<Vec<BlockOut>> {
    if !crate::tune::prefilter() {
        return blocks.into_par_iter().map(|b| scan_one(network, keys, b, true)).collect();
    }
    // Change keys can wait only if transparent inputs are listed; a server
    // that leaves them out lists none in a whole batch.
    let defer = crate::tune::defer_change()
        && (transparent_listed || blocks.iter().flat_map(|b| &b.vtx).any(|t| !t.vin.is_empty() || !t.vout.is_empty()));
    let hits = blocks_with_hits(network, keys, &blocks, defer);
    let n = blocks.len();
    let mut blocks: Vec<Option<CompactBlock>> = blocks.into_iter().map(Some).collect();
    let mut outs: Vec<Option<BlockOut>> = (0..n).map(|_| None).collect();
    let mut nfs = ours.clone();
    let mut todo: Vec<usize> = (0..n).filter(|&i| hits[i]).collect();
    while !todo.is_empty() {
        let jobs: Vec<(usize, CompactBlock)> =
            todo.iter().map(|&i| (i, blocks[i].take().expect("scanned once"))).collect();
        let done: Vec<(usize, BlockOut)> =
            jobs.into_par_iter().map(|(i, b)| Ok((i, scan_one(network, keys, b, true)?))).collect::<Result<_>>()?;
        for (i, o) in done {
            nfs.extend(o.notes.iter().map(|n| n.nf));
            outs[i] = Some(o);
        }
        if !defer {
            break;
        }
        todo = (0..n)
            .filter(|&i| {
                blocks[i].as_ref().is_some_and(|b| {
                    b.vtx.iter().any(|t| {
                        let nf = |x: &[u8]| <&Bytes32>::try_from(x).is_ok_and(|x| nfs.contains(x));
                        t.spends.iter().any(|s| nf(&s.nf))
                            || t.actions.iter().any(|a| nf(&a.nullifier))
                            || t.ironwood_actions.iter().any(|a| nf(&a.nullifier))
                    })
                })
            })
            .collect();
    }
    let rest: Vec<(usize, CompactBlock)> =
        blocks.iter_mut().enumerate().filter_map(|(i, b)| b.take().map(|b| (i, b))).collect();
    let rest: Vec<(usize, BlockOut)> =
        rest.into_par_iter().map(|(i, b)| Ok((i, scan_one(network, keys, b, false)?))).collect::<Result<_>>()?;
    for (i, o) in rest {
        outs[i] = Some(o);
    }
    Ok(outs.into_iter().map(|o| o.expect("every block scanned")).collect())
}

fn scan_one(network: &Network, keys: &Keys, block: CompactBlock, hit: bool) -> Result<BlockOut> {
    let height = u32::try_from(block.height)?;
    let (hash, prev_hash) = (block.hash.clone(), block.prev_hash.clone());
    let m = block.chain_metadata.as_ref().ok_or_else(|| anyhow!("block {height} without tree sizes"))?;
    let sizes = [
        u64::from(m.sapling_commitment_tree_size),
        u64::from(m.orchard_commitment_tree_size),
        u64::from(m.ironwood_commitment_tree_size),
    ];
    let mut spends = vec![];
    let mut leaves: [Vec<Bytes32>; 3] = Default::default();
    for tx in &block.vtx {
        let txid = arr(&tx.txid)?;
        for s in &tx.spends {
            spends.push((Pool::Sapling, arr(&s.nf)?, txid));
        }
        for o in &tx.outputs {
            leaves[0].push(arr(&o.cmu)?);
        }
        for a in &tx.actions {
            spends.push((Pool::Orchard, arr(&a.nullifier)?, txid));
            leaves[1].push(arr(&a.cmx)?);
        }
        for a in &tx.ironwood_actions {
            spends.push((Pool::Ironwood, arr(&a.nullifier)?, txid));
            leaves[2].push(arr(&a.cmx)?);
        }
    }
    let mut notes = vec![];
    if !hit {
        return Ok(BlockOut { height, hash, prev_hash, notes, spends, leaves, sizes });
    }
    let scanned = scan_block(network, block, keys, &Nullifiers::empty(), None).map_err(|e| anyhow!("{e}"))?;
    for wtx in scanned.transactions() {
        let txid = *wtx.txid().as_ref();
        let coinbase = u32::from(wtx.block_index()) == 0;
        for o in wtx.sapling_outputs() {
            notes.push(Note {
                pool: Pool::Sapling,
                txid,
                index: o.index() as u32,
                height,
                position: u64::from(o.note_commitment_tree_position()),
                value_zat: o.note().value().inner(),
                nf: o.nf().ok_or_else(|| anyhow!("sapling note without nullifier"))?.0,
                cm: o.note().cmu().to_bytes(),
                is_change: o.recipient_key_scope() == Some(zip32::Scope::Internal),
                coinbase,
                spent: None,
                path: None,
                account: *o.account_id(),
                scope: scope_code(o.recipient_key_scope()),
                recipient: o.note().recipient().to_bytes().to_vec(),
                rseed: match o.note().rseed() {
                    sapling::Rseed::AfterZip212(b) => *b,
                    sapling::Rseed::BeforeZip212(fr) => fr.to_bytes(),
                },
                rho: [0; 32],
                version: match o.note().rseed() {
                    sapling::Rseed::AfterZip212(_) => 0,
                    sapling::Rseed::BeforeZip212(_) => 1,
                },
                pending: None,
            });
        }
        for (pool, outs) in [(Pool::Orchard, wtx.orchard_outputs()), (Pool::Ironwood, wtx.ironwood_outputs())] {
            for o in outs {
                let (note, _) = o.note();
                notes.push(Note {
                    pool,
                    txid,
                    index: o.index() as u32,
                    height,
                    position: u64::from(o.note_commitment_tree_position()),
                    value_zat: note.value().inner(),
                    nf: o.nf().ok_or_else(|| anyhow!("{} note without nullifier", pool.name()))?.to_bytes(),
                    cm: orchard::note::ExtractedNoteCommitment::from(note.commitment()).to_bytes(),
                    is_change: o.recipient_key_scope() == Some(zip32::Scope::Internal),
                    coinbase,
                    spent: None,
                    path: None,
                    account: *o.account_id(),
                    scope: scope_code(o.recipient_key_scope()),
                    recipient: note.recipient().to_raw_address_bytes().to_vec(),
                    rseed: *note.rseed().as_bytes(),
                    rho: note.rho().to_bytes(),
                    version: match note.version() {
                        orchard::note::NoteVersion::V2 => 2,
                        orchard::note::NoteVersion::V3 => 3,
                    },
                    pending: None,
                });
            }
        }
    }
    Ok(BlockOut { height, hash, prev_hash, notes, spends, leaves, sizes })
}

// ---------------------------------------------------------------------------
// Merkle layers

/// The layers of a (sub)tree whose bottom layer starts at index `starts[0]`.
/// Nodes left of a layer's start are known only where needed: the left
/// sibling (`ommers[l]`) when the start index at level `l` is odd.
struct Layers<H> {
    base: u8,
    starts: Vec<u64>,
    nodes: Vec<Vec<H>>,
    ommers: Vec<Option<H>>,
}

impl<H: Hashable + Clone + Send + Sync> Layers<H> {
    fn build(start: u64, leaves: Vec<H>, ommers: Vec<Option<H>>, base: u8, levels: u8) -> Result<Self> {
        let mut starts = vec![start];
        let mut nodes = vec![leaves];
        for l in 0..levels as usize {
            let level = Level::from(base + l as u8);
            let (s, cur) = (starts[l], &nodes[l]);
            let aligned = s & !1;
            let next: Vec<H> = if cur.is_empty() {
                vec![]
            } else if s % 2 == 1 {
                let left = ommers
                    .get(l)
                    .cloned()
                    .flatten()
                    .ok_or_else(|| anyhow!("missing left-side hash at level {}", base as usize + l))?;
                let mut v = Vec::with_capacity(cur.len() + 1);
                v.push(left);
                v.extend_from_slice(cur);
                combine_layer(level, &v)
            } else {
                combine_layer(level, cur)
            };
            starts.push(aligned / 2);
            nodes.push(next);
        }
        Ok(Layers { base, starts, nodes, ommers })
    }

    fn levels(&self) -> usize {
        self.nodes.len() - 1
    }

    fn root(&self) -> H {
        let top = self.levels();
        self.nodes[top].first().cloned().unwrap_or_else(|| H::empty_root(Level::from(self.base + top as u8)))
    }

    /// Sibling hashes from the bottom layer up for node `index`.
    fn path(&self, index: u64) -> Result<Vec<H>> {
        let mut p = Vec::with_capacity(self.levels());
        for l in 0..self.levels() {
            let sib = (index >> l) ^ 1;
            let s = self.starts[l];
            let node = if sib < s {
                if sib + 1 != s {
                    bail!("index {index} is left of the known part of the tree");
                }
                self.ommers.get(l).cloned().flatten().ok_or_else(|| anyhow!("missing left-side hash"))?
            } else {
                match self.nodes[l].get((sib - s) as usize) {
                    Some(n) => n.clone(),
                    None => H::empty_root(Level::from(self.base + l as u8)),
                }
            };
            p.push(node);
        }
        Ok(p)
    }
}

fn combine_layer<H: Hashable + Clone + Send + Sync>(level: Level, nodes: &[H]) -> Vec<H> {
    nodes.par_chunks(2).map(|p| H::combine(level, &p[0], p.get(1).unwrap_or(&H::empty_root(level)))).collect()
}

fn root_from_path<H: Hashable + Clone>(leaf: H, position: u64, path: &[H]) -> H {
    let mut node = leaf;
    for (l, sib) in path.iter().enumerate() {
        let level = Level::from(l as u8);
        node = if (position >> l) & 1 == 0 { H::combine(level, &node, sib) } else { H::combine(level, sib, &node) };
    }
    node
}

fn to_bytes<H: HashSer>(h: &H) -> Bytes32 {
    let mut v = Vec::with_capacity(32);
    h.write(&mut v).expect("writing to a Vec");
    v.try_into().expect("32-byte node")
}

fn read<H: HashSer>(b: &Bytes32) -> Result<H> {
    Ok(H::read(&b[..])?)
}

// ---------------------------------------------------------------------------
// Per-pool shard state

/// The current shard of one pool, as far as we know it.
#[derive(Clone, Debug, PartialEq)]
pub struct ShardState {
    /// Tree position of `leaves[0]`.
    pub start: u64,
    /// Left-side hashes inside the shard for positions before `start`, by level.
    pub ommers: Vec<Option<Bytes32>>,
    pub leaves: Vec<Bytes32>,
    /// Height at which this shard was completed (retired shards only).
    pub completed_at: Option<u32>,
}

impl ShardState {
    fn fresh(start: u64) -> Self {
        ShardState { start, ommers: vec![None; SHARD_HEIGHT as usize], leaves: vec![], completed_at: None }
    }

    /// Start from the node's frontier at the block before the scan.
    pub(crate) fn from_frontier<H: HashSer>(f: Option<&NonEmptyFrontier<H>>) -> Self {
        let Some(f) = f else { return Self::fresh(0) };
        let pos = u64::from(f.position());
        if (pos + 1) % SHARD_SIZE == 0 {
            return Self::fresh(pos + 1);
        }
        let mut ommers = vec![None; SHARD_HEIGHT as usize];
        let mut it = f.ommers().iter();
        for l in 0..TREE_DEPTH {
            if (pos >> l) & 1 == 1 {
                let o = it.next();
                if l < SHARD_HEIGHT {
                    ommers[l as usize] = o.map(to_bytes);
                }
            }
        }
        ShardState { start: pos, ommers, leaves: vec![to_bytes(f.leaf())], completed_at: None }
    }

    pub(crate) fn shard(&self) -> u64 {
        self.start >> SHARD_HEIGHT
    }
    fn end(&self) -> u64 {
        self.start + self.leaves.len() as u64
    }
    fn is_full(&self) -> bool {
        self.end() == (self.shard() + 1) << SHARD_HEIGHT
    }

    fn layers<H: Hashable + HashSer + Clone + Send + Sync>(&self) -> Result<Layers<H>> {
        let leaves: Vec<H> = self.leaves.par_iter().map(read).collect::<Result<_>>()?;
        let ommers: Vec<Option<H>> =
            self.ommers.iter().map(|o| o.as_ref().map(read).transpose()).collect::<Result<_>>()?;
        Layers::build(self.start & (SHARD_SIZE - 1), leaves, ommers, 0, SHARD_HEIGHT)
    }
}

/// Shard root and the in-shard paths of `positions`, as bytes.
fn hash_shard(pool: Pool, s: &ShardState, positions: &[u64]) -> Result<(Bytes32, Vec<Vec<Bytes32>>)> {
    fn go<H: Hashable + HashSer + Clone + Send + Sync>(
        s: &ShardState,
        positions: &[u64],
    ) -> Result<(Bytes32, Vec<Vec<Bytes32>>)> {
        let layers = s.layers::<H>()?;
        let paths = positions
            .iter()
            .map(|p| Ok(layers.path(p & (SHARD_SIZE - 1))?.iter().map(to_bytes).collect()))
            .collect::<Result<_>>()?;
        Ok((to_bytes(&layers.root()), paths))
    }
    match pool {
        Pool::Sapling => go::<sapling::Node>(s, positions),
        _ => go::<MerkleHashOrchard>(s, positions),
    }
}

// ---------------------------------------------------------------------------
// The store

/// Leaves per row of `shard_tail` (4 KiB).
const TAIL_LEAVES: usize = 128;

/// The shards as stored: `shard_base` has each pool's current shard (slot 0)
/// up to its last rewrite and the retired ones (from slot 1), `shard_tail` the
/// leaves the current one received since, in rows of [`TAIL_LEAVES`]. A new
/// block then writes its own leaves, not the up to 2 MiB of the shard.
///
/// `shards` is what 0.6.4 and earlier read and write (the whole shard in one
/// row), so going back to one of them needs no conversion. Any SQLite can open
/// a store with it (`ORDER BY` inside `group_concat` needs 3.44 to parse).
const SHARD_TABLES: &str = "
    CREATE TABLE IF NOT EXISTS shard_base(
      pool INTEGER NOT NULL, slot INTEGER NOT NULL, start INTEGER NOT NULL,
      completed_at INTEGER, ommers BLOB NOT NULL, leaves BLOB NOT NULL,
      PRIMARY KEY(pool, slot));
    CREATE TABLE IF NOT EXISTS shard_tail(
      pool INTEGER NOT NULL, pos INTEGER NOT NULL, leaves BLOB NOT NULL,
      PRIMARY KEY(pool, pos)) WITHOUT ROWID;
    CREATE VIEW IF NOT EXISTS shards AS
      SELECT pool, slot, start, completed_at, ommers,
             CASE WHEN slot = 0 AND EXISTS (SELECT 1 FROM shard_tail t WHERE t.pool = b.pool)
                  THEN unhex(hex(leaves) || (SELECT group_concat(x, '') FROM (SELECT hex(t.leaves) AS x FROM shard_tail t
                                               WHERE t.pool = b.pool ORDER BY t.pos)))
                  ELSE leaves END AS leaves
      FROM shard_base b;
    CREATE TRIGGER IF NOT EXISTS shards_delete INSTEAD OF DELETE ON shards BEGIN
      DELETE FROM shard_base WHERE pool = OLD.pool AND slot = OLD.slot;
      DELETE FROM shard_tail WHERE pool = OLD.pool AND OLD.slot = 0;
    END;
    CREATE TRIGGER IF NOT EXISTS shards_insert INSTEAD OF INSERT ON shards BEGIN
      INSERT INTO shard_base(pool, slot, start, completed_at, ommers, leaves)
      VALUES (NEW.pool, NEW.slot, NEW.start, NEW.completed_at, NEW.ommers, NEW.leaves);
    END;";

/// Create [`SHARD_TABLES`]; a `shards` table from before 0.6.5 becomes
/// `shard_base` as it is.
fn migrate_shards(conn: &rusqlite::Connection) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    if tx.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'shards'")?.exists([])? {
        tx.execute_batch("ALTER TABLE shards RENAME TO shard_base")?;
    }
    tx.execute_batch(SHARD_TABLES)?;
    tx.commit()?;
    Ok(())
}

/// What is on disk of a pool's shards, to append only what is new.
#[derive(Clone, Debug)]
pub(crate) struct SavedShard {
    start: u64,
    /// Leaves in the `shard_base` row, and in all.
    base: usize,
    len: usize,
    last: Option<Bytes32>,
}

impl SavedShard {
    fn of(s: &ShardState, base: usize) -> Self {
        SavedShard { start: s.start, base, len: s.leaves.len(), last: s.leaves.last().copied() }
    }

    /// Whether `s` is what is saved, with or without more leaves after it.
    fn extended_by(&self, s: &ShardState) -> bool {
        self.start == s.start && self.len <= s.leaves.len() && self.last == self.len.checked_sub(1).map(|i| s.leaves[i])
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TreeStats {
    pub shards_completed: u64,
    pub shards_hashed: u64,
    pub hash_ms: u128,
}

/// An account the store scans for.
#[derive(Clone, Debug, PartialEq)]
pub struct AccountRow {
    pub id: u32,
    pub name: Option<String>,
    /// Encoded Unified Full Viewing Key.
    pub ufvk: String,
    pub birthday: u32,
    /// ZIP 32 derivation for seed-derived accounts.
    pub seed_fingerprint: Option<Bytes32>,
    pub zip32_index: Option<u32>,
}

/// Notes, current shards, retired shards and recent blocks.
pub type Snapshot = (Vec<Note>, [ShardState; 3], [Vec<ShardState>; 3], Vec<(u32, Vec<u8>, [u64; 3])>);

pub struct Store {
    pub(crate) conn: rusqlite::Connection,
    pub accounts: Vec<AccountRow>,
    /// Node chain tip seen by the last sync.
    pub chain_tip: Option<u32>,
    /// The chain height the node's address index had at least reached when
    /// it last listed the transparent (and, apart, the post-quantum) coins
    /// (`replace_utxos`). A hold on a coin is released by expiry only up to
    /// it: a send of ours mined above it may have spent the coin without the
    /// store knowing yet. Stored in `meta`; `None` before the first listing.
    pub(crate) utxos_checked_at: Option<u32>,
    pub(crate) pq_checked_at: Option<u32>,
    /// The node's chain tip as an address request saw it (not stored): before
    /// the first sync the store has no tip, and ZIP 219 must still know
    /// whether NU8 is active for the next block.
    pub node_tip: Option<u32>,
    /// Per account, the lowest shielded (diversifier) and transparent (child)
    /// index the next new address may take: one past the highest the wallet
    /// ever issued, kept outside this store (zipherd's service database), so
    /// a rebuilt store never issues an address again (not stored here).
    pub address_floor: HashMap<u32, (u128, u32)>,
    /// What history passes learned from the node's address index, kept
    /// between passes (memory only; dropped on a rewind or reload).
    pub(crate) hist_cache: Option<crate::lean_h::HistCache>,
    /// Keep the raw bytes of every mined transaction (`store_raw_txs =
    /// "all"`); by default only unmined ones (our sends keep theirs in
    /// `sent_txs`), the rest is asked of the node when needed.
    pub raw_all: bool,
    /// Our transactions seen mined since the last persist: (txid, height).
    mined_ours: Vec<(Bytes32, u32)>,
    pub notes: Vec<Note>,
    pub(crate) by_nf: HashMap<(Pool, Bytes32), usize>,
    /// Watched transparent addresses and the node's UTXOs for them.
    pub taddrs: Vec<crate::lean_t::TAddr>,
    pub(crate) taddr_index: HashMap<Vec<u8>, usize>,
    pub utxos: Vec<crate::lean_t::TUtxo>,
    /// Post-quantum (Bonsai) keys issued and their coins.
    pub pq_keys: Vec<crate::lean_pq::PqKey>,
    pub pq_utxos: Vec<crate::lean_pq::PqUtxo>,
    /// Background post-quantum key discovery, by account (not stored).
    pub pq_discovery: HashMap<u32, crate::lean_pq::Discovery>,
    /// Running discoveries, to cancel on `walletlock`.
    pub(crate) pq_discovery_tasks: HashMap<u32, tokio::task::AbortHandle>,
    /// Changes whenever `utxos` is replaced (see `lean_t::refresh_shared`).
    pub(crate) utxo_gen: u64,
    /// After a scan, refresh UTXOs, history and the mempool (off for the
    /// throwaway store of an account catch-up).
    pub post_scan: bool,
    /// Rebroadcast our recorded, unmined sends after each scan (off in the
    /// service, whose send log already does it).
    pub rebroadcast: bool,
    /// Hand out deposit addresses past the restore horizon (off by default).
    pub allow_beyond_restore: bool,
    /// A dry run is building: transparent addresses it reserves (change) are
    /// not marked handed out, so dry runs cannot push the next change index
    /// past what a restore from the seed scans.
    pub dry_reservations: bool,
    /// Mempool txids already looked at (in memory only).
    pub mempool_seen: std::collections::HashSet<Bytes32>,
    /// Whether the mempool was read since the start (or a reload or rewind).
    pub(crate) mempool_read: bool,
    /// A pass is reading it; cleared with the rest, so that pass does not count.
    pub(crate) mempool_reading: bool,
    /// Mempool txids the node listed but did not give (asked for again).
    pub(crate) mempool_retry: std::collections::HashSet<Bytes32>,
    /// What the mempool transactions of others spend, ours or not (in memory
    /// only, as `mempool_seen`): coins by outpoint, notes by nullifier. Looked
    /// at again on every pass (`Store::hold_mempool_spends`).
    pub(crate) mempool_spends: HashMap<crate::lean_m::Outpoint, crate::lean_m::Hold>,
    pub(crate) mempool_nfs: HashMap<(Pool, Bytes32), crate::lean_m::Hold>,
    /// Transactions of others the node had in a block, and our height then.
    pub(crate) known_mined: HashMap<Bytes32, u32>,
    /// Inputs a send being built should spend first (`send::spent_inputs`
    /// encoding), each with the invalid transactions it replaces that spend
    /// it, as bits. Set and cleared within one build, under the store lock.
    pub(crate) prefer_spends: HashMap<Vec<u8>, usize>,
    /// Transparent outputs locked with `lockunspent` (account, txid, index):
    /// left out of input selection and `listunspent`. In memory only, as in
    /// zcashd.
    pub(crate) locked_utxos: std::collections::BTreeSet<(u32, Bytes32, u32)>,
    /// Current shard per pool.
    pub shards: [ShardState; 3],
    /// Shards completed within the last `REORG_DEPTH` blocks, oldest first.
    pub retired: [Vec<ShardState>; 3],
    /// (height, hash, tree sizes) of the last `REORG_DEPTH` + 1 blocks.
    pub blocks: VecDeque<(u32, Vec<u8>, [u64; 3])>,
    /// Completed shard roots from the node, per pool (refreshed each scan).
    pub node_roots: [Vec<Bytes32>; 3],
    /// Hash every completed shard (and check it against the node) as if it
    /// held one of our notes: the worst case for a wallet that receives often.
    pub busy: bool,
    pub stats: TreeStats,
    /// The witness trees sends use, kept between sends and extended with each
    /// scanned block (see `LeanDb::tree`). `tree_gen` changes whenever history
    /// is rewritten (reorg rewind, accounts merged or removed, a new start),
    /// which drops them.
    pub(crate) tree_gen: u64,
    /// Sends that reused a cached tree (for tests and stats).
    pub(crate) stats_tree_hits: std::sync::atomic::AtomicU64,
    pub(crate) tree_cache: std::sync::Mutex<[Option<Box<dyn std::any::Any + Send>>; 3]>,
    /// Prepared viewing keys for full transactions (see `Store::tx_keys`).
    pub(crate) tx_keys: std::sync::Mutex<Option<std::sync::Arc<crate::lean_h::TxKeys>>>,
    pub(crate) new_from: usize,
    pub(crate) spent_dirty: Vec<usize>,
    path_dirty: Vec<usize>,
    pub(crate) rewrite_notes: bool,
    /// The blocks and chain tip on disk, and per pool its shards there
    /// (`None`: to be rewritten). Set only once a save is committed.
    saved_blocks: VecDeque<(u32, Vec<u8>, [u64; 3])>,
    saved_tip: Option<u32>,
    pub(crate) saved_shards: [Option<SavedShard>; 3],
    /// Nullifier holds carried over by a rescan that are done with (see
    /// `rehold_notes`): deleted by the next persist, in the same SQLite
    /// transaction that writes the holds they became, so a crash never loses
    /// a hold. `held_drop_all` deletes them all.
    pub(crate) held_drop: Vec<(u8, Vec<u8>)>,
    pub(crate) held_drop_all: bool,
}

/// Every note, in no order: [`Store::load`] sorts them. SQLite would sort a
/// large wallet's in a temporary file outside the data directory, on every
/// start: 121 MB for 168,000 notes, their secrets included.
const LOAD_NOTES: &str =
    "SELECT pool, txid, idx, height, position, value_zat, nf, cm, is_change, spent_height, spent_txid, shard_path,
            account, scope, recipient, rseed, rho, version, pending_txid, pending_expiry, coinbase
     FROM notes";

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = rusqlite::Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        // A checkpoint that truncates the WAL waits for readers (briefly).
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            // Sorts and other scratch data stay in memory: a temporary file would
            // hold wallet data outside the data directory.
            "PRAGMA temp_store=MEMORY;
             PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA cache_size=-32768;
             PRAGMA journal_size_limit=67108864;
             CREATE TABLE IF NOT EXISTS notes(
               pool INTEGER NOT NULL, txid BLOB NOT NULL, idx INTEGER NOT NULL,
               height INTEGER NOT NULL, position INTEGER NOT NULL, value_zat INTEGER NOT NULL,
               nf BLOB NOT NULL, cm BLOB NOT NULL, is_change INTEGER NOT NULL,
               spent_height INTEGER, spent_txid BLOB, shard_path BLOB,
               account INTEGER NOT NULL, scope INTEGER NOT NULL, recipient BLOB NOT NULL,
               rseed BLOB NOT NULL, rho BLOB NOT NULL, version INTEGER NOT NULL,
               pending_txid BLOB, pending_expiry INTEGER, coinbase INTEGER NOT NULL DEFAULT 0,
               PRIMARY KEY(pool, txid, idx)) WITHOUT ROWID;
             CREATE UNIQUE INDEX IF NOT EXISTS notes_nf ON notes(pool, nf);
             CREATE TABLE IF NOT EXISTS blocks(
               height INTEGER PRIMARY KEY, hash BLOB NOT NULL,
               sapling_size INTEGER NOT NULL, orchard_size INTEGER NOT NULL, ironwood_size INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS accounts(
               id INTEGER PRIMARY KEY, name TEXT, ufvk TEXT NOT NULL, birthday INTEGER NOT NULL,
               seed_fingerprint BLOB, zip32_index INTEGER);
             CREATE TABLE IF NOT EXISTS sent_txs(
               txid BLOB PRIMARY KEY, raw BLOB NOT NULL, target_height INTEGER NOT NULL,
               expiry_height INTEGER NOT NULL, fee_zat INTEGER NOT NULL, account INTEGER NOT NULL,
               created_unix INTEGER NOT NULL, mined_height INTEGER) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS pczt_holds(
               txid BLOB PRIMARY KEY, expiry_height INTEGER NOT NULL) WITHOUT ROWID;",
        )?;
        migrate_shards(&conn)?;
        // Stores written before shielded coinbase maturity was tracked.
        let has_coinbase: bool =
            conn.prepare("SELECT 1 FROM pragma_table_info('notes') WHERE name = 'coinbase'")?.exists([])?;
        if !has_coinbase {
            conn.execute_batch("ALTER TABLE notes ADD COLUMN coinbase INTEGER NOT NULL DEFAULT 0")?;
        }
        // Stores written before dead sends were dropped.
        let has_dropped: bool =
            conn.prepare("SELECT 1 FROM pragma_table_info('sent_txs') WHERE name = 'dropped'")?.exists([])?;
        if !has_dropped {
            conn.execute_batch("ALTER TABLE sent_txs ADD COLUMN dropped INTEGER NOT NULL DEFAULT 0")?;
        }
        // Balances, the mempool pass and history all ask "is this txid one of
        // our live sends": without this they read every send's row, raw
        // transaction included, on each call.
        conn.execute_batch("CREATE INDEX IF NOT EXISTS sent_txs_live ON sent_txs(dropped, txid)")?;
        conn.execute_batch(crate::lean_n::INDEX)?;
        conn.execute_batch(crate::lean_t::TABLES)?;
        crate::lean_t::migrate(&conn)?;
        conn.execute_batch(crate::lean_pq::TABLES)?;
        crate::lean_pq::migrate(&conn)?;
        conn.execute_batch(crate::lean_h::TABLES)?;
        conn.execute_batch(crate::rescan::TABLES)?;
        crate::lean_m::migrate_tx_inputs(&conn)?;
        let mut store = Store {
            conn,
            accounts: vec![],
            chain_tip: None,
            utxos_checked_at: None,
            pq_checked_at: None,
            node_tip: None,
            address_floor: HashMap::new(),
            hist_cache: None,
            raw_all: false,
            mined_ours: vec![],
            notes: vec![],
            by_nf: HashMap::new(),
            taddrs: vec![],
            taddr_index: HashMap::new(),
            utxos: vec![],
            pq_keys: vec![],
            pq_utxos: vec![],
            pq_discovery: HashMap::new(),
            pq_discovery_tasks: HashMap::new(),
            utxo_gen: crate::lean_t::next_utxo_gen(),
            mempool_seen: Default::default(),
            mempool_read: false,
            mempool_reading: false,
            mempool_retry: Default::default(),
            mempool_spends: Default::default(),
            mempool_nfs: Default::default(),
            known_mined: Default::default(),
            prefer_spends: Default::default(),
            locked_utxos: Default::default(),
            allow_beyond_restore: false,
            dry_reservations: false,
            post_scan: true,
            rebroadcast: true,
            shards: std::array::from_fn(|_| ShardState::fresh(0)),
            retired: Default::default(),
            blocks: VecDeque::new(),
            node_roots: Default::default(),
            busy: false,
            stats: TreeStats::default(),
            tree_gen: 0,
            stats_tree_hits: Default::default(),
            tree_cache: Default::default(),
            tx_keys: Default::default(),
            new_from: 0,
            spent_dirty: vec![],
            path_dirty: vec![],
            rewrite_notes: false,
            saved_blocks: VecDeque::new(),
            saved_tip: None,
            saved_shards: Default::default(),
            held_drop: vec![],
            held_drop_all: false,
        };
        store.load()?;
        // Held again before anyone can use the store, should a stop have come
        // between what freed an input and holding it again.
        store.rehold_inputs()?;
        Ok(store)
    }

    fn load(&mut self) -> Result<()> {
        let mut q = self
            .conn
            .prepare("SELECT id, name, ufvk, birthday, seed_fingerprint, zip32_index FROM accounts ORDER BY id")?;
        let rows = q
            .query_map([], |r| {
                Ok((
                    r.get::<_, u32>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                    r.get::<_, Option<u32>>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        for (id, name, ufvk, birthday, fp, zip32_index) in rows {
            let seed_fingerprint = fp.map(|f| arr(&f)).transpose()?;
            self.accounts.push(AccountRow { id, name, ufvk, birthday, seed_fingerprint, zip32_index });
        }
        self.chain_tip =
            self.conn.query_row("SELECT value FROM meta WHERE key = 'chain_tip'", [], |r| r.get::<_, u32>(0)).ok();
        let meta = |key: &str| {
            self.conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get::<_, u32>(0)).ok()
        };
        self.utxos_checked_at = meta("utxos_checked_at");
        self.pq_checked_at = meta("pq_checked_at");
        let mut q = self.conn.prepare(LOAD_NOTES)?;
        let mut notes = q
            .query_map([], |r| {
                Ok((
                    r.get::<_, u8>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, u32>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Vec<u8>>(6)?,
                    r.get::<_, Vec<u8>>(7)?,
                    r.get::<_, bool>(8)?,
                    r.get::<_, Option<u32>>(9)?,
                    r.get::<_, Option<Vec<u8>>>(10)?,
                    r.get::<_, Option<Vec<u8>>>(11)?,
                    (
                        r.get::<_, u32>(12)?,
                        r.get::<_, u8>(13)?,
                        r.get::<_, Vec<u8>>(14)?,
                        r.get::<_, Vec<u8>>(15)?,
                        r.get::<_, Vec<u8>>(16)?,
                        r.get::<_, u8>(17)?,
                        r.get::<_, Option<Vec<u8>>>(18)?,
                        r.get::<_, Option<u32>>(19)?,
                        r.get::<_, bool>(20)?,
                    ),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        // By height and position (the pool makes the order total), in place.
        notes.sort_unstable_by_key(|n| (n.3, n.4, n.0));
        for (pool, txid, index, height, position, value, nf, cm, is_change, sh, st, path, extra) in notes {
            let (account, scope, recipient, rseed, rho, version, pt, pe, coinbase) = extra;
            let spent = match (sh, st) {
                (Some(h), Some(t)) => Some((h, arr(&t)?)),
                _ => None,
            };
            let path = path.map(|p| p.chunks(32).map(arr).collect::<Result<Vec<_>>>()).transpose()?;
            let n = Note {
                pool: Pool::from_u8(pool)?,
                txid: arr(&txid)?,
                index,
                height,
                position: u64::try_from(position)?,
                value_zat: u64::try_from(value)?,
                nf: arr(&nf)?,
                cm: arr(&cm)?,
                is_change,
                coinbase,
                spent,
                path,
                account,
                scope,
                recipient,
                rseed: arr(&rseed)?,
                rho: arr(&rho)?,
                version,
                pending: match (pt, pe) {
                    (Some(t), Some(e)) => Some((arr(&t)?, e)),
                    _ => None,
                },
            };
            self.by_nf.insert((n.pool, n.nf), self.notes.len());
            self.notes.push(n);
        }
        let mut q = self
            .conn
            .prepare("SELECT height, hash, sapling_size, orchard_size, ironwood_size FROM blocks ORDER BY height")?;
        self.blocks = q
            .query_map([], |r| {
                Ok((
                    r.get::<_, u32>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    [r.get::<_, i64>(2)? as u64, r.get::<_, i64>(3)? as u64, r.get::<_, i64>(4)? as u64],
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        drop(q);
        let mut q = self
            .conn
            .prepare("SELECT pool, slot, start, completed_at, ommers, leaves FROM shard_base ORDER BY pool, slot")?;
        let rows = q
            .query_map([], |r| {
                Ok((
                    r.get::<_, u8>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<u32>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (pool, slot, start, completed_at, ommers, leaves) in rows {
            let s = ShardState {
                start: u64::try_from(start)?,
                ommers: ommers
                    .chunks(33)
                    .map(|c| if c[0] == 1 { arr(&c[1..]).map(Some) } else { Ok(None) })
                    .collect::<Result<_>>()?,
                leaves: leaves.chunks(32).map(arr).collect::<Result<_>>()?,
                completed_at,
            };
            let p = Pool::from_u8(pool)? as usize;
            if slot == 0 {
                self.saved_shards[p] = Some(SavedShard::of(&s, s.leaves.len()));
                self.shards[p] = s;
            } else {
                self.retired[p].push(s);
            }
        }
        drop(q);
        let mut q = self.conn.prepare("SELECT pool, pos, leaves FROM shard_tail ORDER BY pool, pos")?;
        let rows = q
            .query_map([], |r| Ok((r.get::<_, u8>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        let mut broken = [false; 3];
        for (pool, pos, leaves) in rows {
            let pool = Pool::from_u8(pool)?;
            if broken[pool as usize] {
                continue;
            }
            let s = &mut self.shards[pool as usize];
            if u64::try_from(pos)? != s.end() {
                // The scan and a rewind check the tree's size: they stop with
                // an error, and `zipherd rescan` can still open the store.
                tracing::error!(
                    "{} tree: stored commitments continue at {pos}, expected {}; rebuild the store with `zipherd rescan`",
                    pool.name(),
                    s.end()
                );
                broken[pool as usize] = true;
                continue;
            }
            for leaf in leaves.chunks(32) {
                s.leaves.push(arr(leaf)?);
            }
            if let Some(saved) = &mut self.saved_shards[pool as usize] {
                *saved = SavedShard::of(s, saved.base);
            }
        }
        self.saved_blocks = self.blocks.clone();
        self.saved_tip = self.chain_tip;
        self.new_from = self.notes.len();
        self.load_transparent()?;
        self.load_pq()?;
        // 0.6.3 saved the node's height, which may be above what is scanned:
        // it would refuse every listing until the scan gets there.
        self.utxos_checked_at = self.utxos_checked_at.map(|h| self.listing_height(h));
        self.pq_checked_at = self.pq_checked_at.map(|h| self.listing_height(h));
        Ok(())
    }

    /// Height and hash (internal byte order) of the last scanned block.
    pub fn tip_block(&self) -> Option<(u32, Vec<u8>)> {
        self.blocks.back().map(|b| (b.0, b.1.clone()))
    }

    pub fn scanned_height(&self) -> Option<u32> {
        self.blocks.back().map(|b| b.0)
    }

    /// Apply blocks in order. Stops at a block that does not connect and
    /// returns its height (a reorg); the caller rewinds and rescans.
    fn apply(&mut self, blocks: Vec<BlockOut>) -> Result<Option<u32>> {
        for b in blocks {
            if let Some((_, prev, _)) = self.blocks.back()
                && *prev != b.prev_hash
            {
                return Ok(Some(b.height));
            }
            // Notes first: a later transaction in the same block may spend
            // them, and the block may complete their shard.
            for n in b.notes {
                self.by_nf.insert((n.pool, n.nf), self.notes.len());
                self.notes.push(n);
            }
            for (pool, nf, txid) in b.spends {
                if let Some(&i) = self.by_nf.get(&(pool, nf)) {
                    self.notes[i].spent = Some((b.height, txid));
                    self.notes[i].pending = None;
                    self.spent_dirty.push(i);
                    self.mined_ours.push((txid, b.height));
                }
            }
            for pool in POOLS {
                let p = pool as usize;
                let first = b.sizes[p] - b.leaves[p].len() as u64;
                if first != self.shards[p].end() {
                    bail!(
                        "{} tree at {}: expected position {}, block starts at {first}",
                        pool.name(),
                        b.height,
                        self.shards[p].end()
                    );
                }
                for leaf in &b.leaves[p] {
                    self.shards[p].leaves.push(*leaf);
                    if self.shards[p].is_full() {
                        self.complete_shard(pool, b.height)?;
                    }
                }
            }
            self.blocks.push_back((b.height, b.hash, b.sizes));
            while self.blocks.len() > REORG_DEPTH as usize + 1 {
                self.blocks.pop_front();
            }
        }
        let floor = self.scanned_height().unwrap_or(0).saturating_sub(REORG_DEPTH);
        for (r, saved) in self.retired.iter_mut().zip(&mut self.saved_shards) {
            let n = r.len();
            r.retain(|s| s.completed_at.is_some_and(|h| h > floor));
            if r.len() != n {
                *saved = None;
            }
        }
        Ok(None)
    }

    fn complete_shard(&mut self, pool: Pool, height: u32) -> Result<()> {
        let p = pool as usize;
        let shard = self.shards[p].shard();
        self.stats.shards_completed += 1;
        let mine: Vec<usize> = (0..self.notes.len())
            .filter(|&i| self.notes[i].pool == pool && self.notes[i].position >> SHARD_HEIGHT == shard)
            .collect();
        if !mine.is_empty() || self.busy {
            let t = Instant::now();
            let positions: Vec<u64> = mine.iter().map(|&i| self.notes[i].position).collect();
            let (root, paths) = hash_shard(pool, &self.shards[p], &positions)?;
            if let Some(node_root) = self.node_roots[p].get(shard as usize)
                && *node_root != root
            {
                bail!("{} shard {shard}: our root differs from the node's subtree root", pool.name());
            }
            for (i, path) in mine.into_iter().zip(paths) {
                self.notes[i].path = Some(path);
                self.path_dirty.push(i);
            }
            self.stats.shards_hashed += 1;
            self.stats.hash_ms += t.elapsed().as_millis();
        }
        let next = ShardState::fresh((shard + 1) << SHARD_HEIGHT);
        let mut done = std::mem::replace(&mut self.shards[p], next);
        done.completed_at = Some(height);
        self.retired[p].push(done);
        self.saved_shards[p] = None;
        Ok(())
    }

    /// The node's tip at the start of a sync pass. It may be lower than the
    /// last one (a reorg onto a shorter chain); a rewind leaves it alone, so a
    /// wallet rescanning reorged blocks still counts as catching up.
    ///
    /// On another tip other transactions of ours can be mined: what they spend
    /// is held for them before anyone sees that tip, or the tip stays as it is.
    pub fn set_chain_tip(&mut self, tip: u32) -> Result<()> {
        let (before, was) = (self.verified_tip(), self.chain_tip.replace(tip));
        if self.verified_tip() != before
            && let Err(e) = self.rehold_inputs().and_then(|_| self.hold_mempool_spends())
        {
            self.chain_tip = was;
            return Err(e.context("holding what our transactions spend at the node's new tip"));
        }
        Ok(())
    }

    /// Undo everything above `height` (a reorg). Fails if `height` is older
    /// than the kept history; the wallet must then rescan from its birthday.
    ///
    /// The rewind is saved before this returns, history included, in one
    /// SQLite transaction: a crash leaves the store either as it was or fully
    /// rewound, never with its history rewound and its blocks not. If saving
    /// fails, memory is read back from disk (as it was before).
    pub fn rewind(&mut self, height: u32) -> Result<()> {
        let sizes = self
            .blocks
            .iter()
            .find(|b| b.0 == height)
            .map(|b| b.2)
            .ok_or_else(|| anyhow!("cannot rewind to {height}: older than the last {REORG_DEPTH} blocks"))?;
        let r = self.rewind_to(height, sizes);
        if r.is_err()
            && let Err(re) = self.reload()
        {
            tracing::error!("reloading the store after a failed rewind failed: {re:#}");
        }
        r
    }

    fn rewind_to(&mut self, height: u32, sizes: [u64; 3]) -> Result<()> {
        self.invalidate_trees();
        // Heights learned from the node may belong to the abandoned chain.
        self.hist_cache = None;
        // So do coin listings above the fork: they no longer release holds.
        self.utxos_checked_at = self.utxos_checked_at.map(|h| h.min(height));
        self.pq_checked_at = self.pq_checked_at.map(|h| h.min(height));
        // Our own sends un-mined by the reorg hold their inputs again until they
        // are mined again or expire, as when they were first sent. Sends
        // already unmined count too (one seen mined in a block, then rewound
        // before a persist recorded it, still has `mined_height` NULL).
        let ours: HashMap<Bytes32, u32> = self
            .conn
            .prepare("SELECT txid, expiry_height FROM sent_txs WHERE mined_height IS NULL OR mined_height > ?1")?
            .query_map([height], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u32>(1)?)))?
            .map(|r| {
                let (t, e) = r?;
                Ok((arr(&t)?, e))
            })
            .collect::<Result<_>>()?;
        self.blocks.retain(|b| b.0 <= height);
        self.notes.retain(|n| n.height <= height);
        for n in &mut self.notes {
            if let Some((h, txid)) = n.spent
                && h > height
            {
                n.spent = None;
                n.pending = ours.get(&txid).map(|&exp| (txid, exp));
            }
        }
        // Transactions seen in the mempool before may be back there now.
        self.mempool_seen.clear();
        self.mempool_retry.clear();
        self.mempool_spends.clear();
        self.mempool_nfs.clear();
        self.mempool_read = false;
        self.mempool_reading = false;
        self.known_mined.clear();
        for pool in POOLS {
            let p = pool as usize;
            while sizes[p] < self.shards[p].start {
                self.shards[p] =
                    self.retired[p].pop().ok_or_else(|| anyhow!("{}: shard history too short", pool.name()))?;
            }
            let s = &mut self.shards[p];
            if s.end() < sizes[p] {
                bail!("{} tree at {height}: {} commitments expected, {} stored", pool.name(), sizes[p], s.end());
            }
            s.leaves.truncate((sizes[p] - s.start) as usize);
            s.completed_at = None;
            self.saved_shards[p] = None;
            let current = s.shard();
            for n in self.notes.iter_mut().filter(|n| n.pool == pool && n.position >> SHARD_HEIGHT >= current) {
                n.path = None;
            }
        }
        self.by_nf = self.notes.iter().enumerate().map(|(i, n)| ((n.pool, n.nf), i)).collect();
        self.rewrite_notes = true;
        // Sends seen mined since the last persist stay recorded if their
        // block stays.
        self.mined_ours.retain(|&(_, h)| h <= height);
        // The blocks of a batch below the one that did not connect stay, and
        // their notes are saved here for the first time.
        self.rehold_notes()?;
        self.persist_with(|tx| {
            crate::lean_h::rewind_history_rows(tx, height)?;
            tx.execute(
                "UPDATE meta SET value = ?1 WHERE key IN ('utxos_checked_at', 'pq_checked_at') AND value > ?1",
                [height],
            )?;
            tx.execute("UPDATE sent_txs SET mined_height = NULL WHERE mined_height > ?1", [height])?;
            Ok(())
        })?;
        self.rehold_inputs()?;
        Ok(())
    }

    /// Write everything that changed since the last persist, in one
    /// transaction; nothing at all if nothing did.
    pub(crate) fn persist(&mut self) -> Result<()> {
        let clean = !self.rewrite_notes
            && self.new_from == self.notes.len()
            && self.spent_dirty.is_empty()
            && self.path_dirty.is_empty()
            && self.mined_ours.is_empty()
            && self.held_drop.is_empty()
            && !self.held_drop_all
            && (self.chain_tip.is_none() || self.chain_tip == self.saved_tip)
            && self.blocks == self.saved_blocks
            && POOLS.iter().all(|&p| {
                let (s, saved) = (&self.shards[p as usize], &self.saved_shards[p as usize]);
                saved.as_ref().is_some_and(|d| d.len == s.leaves.len() && d.extended_by(s))
            });
        if clean {
            return Ok(());
        }
        self.persist_with(|_| Ok(()))
    }

    /// [`Self::persist`], with `extra` written in the same SQLite
    /// transaction (first): all of it reaches the disk, or none of it.
    pub(crate) fn persist_with(&mut self, extra: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<()>) -> Result<()> {
        let tx = self.conn.transaction()?;
        extra(&tx)?;
        if self.held_drop_all {
            tx.execute("DELETE FROM held_nullifiers", [])?;
        }
        for (pool, nf) in &self.held_drop {
            tx.execute("DELETE FROM held_nullifiers WHERE pool = ?1 AND nf = ?2", rusqlite::params![pool, nf])?;
        }
        let mut saved_shards = self.saved_shards.clone();
        {
            let (start, rewrite) = if self.rewrite_notes {
                tx.execute("DELETE FROM notes", [])?;
                (0, true)
            } else {
                (self.new_from, false)
            };
            let mut ins = tx.prepare_cached(
                "INSERT INTO notes(pool, txid, idx, height, position, value_zat, nf, cm, is_change, spent_height, spent_txid,
                                   shard_path, account, scope, recipient, rseed, rho, version, pending_txid, pending_expiry, coinbase)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
            )?;
            for n in &self.notes[start..] {
                ins.execute(rusqlite::params![
                    n.pool as u8,
                    &n.txid[..],
                    n.index,
                    n.height,
                    i64::try_from(n.position)?,
                    i64::try_from(n.value_zat)?,
                    &n.nf[..],
                    &n.cm[..],
                    n.is_change,
                    n.spent.map(|s| s.0),
                    n.spent.map(|s| s.1.to_vec()),
                    n.path.as_ref().map(|p| p.concat()),
                    n.account,
                    n.scope,
                    &n.recipient,
                    &n.rseed[..],
                    &n.rho[..],
                    n.version,
                    n.pending.map(|p| p.0.to_vec()),
                    n.pending.map(|p| p.1),
                    n.coinbase,
                ])?;
            }
            if !rewrite {
                let mut upd = tx.prepare_cached(
                    "UPDATE notes SET spent_height = ?1, spent_txid = ?2, shard_path = ?3, pending_txid = ?6, pending_expiry = ?7
                     WHERE pool = ?4 AND nf = ?5",
                )?;
                let mut dirty: Vec<usize> =
                    self.spent_dirty.iter().chain(&self.path_dirty).copied().filter(|&i| i < start).collect();
                dirty.sort_unstable();
                dirty.dedup();
                for i in dirty {
                    let n = &self.notes[i];
                    upd.execute(rusqlite::params![
                        n.spent.map(|s| s.0),
                        n.spent.map(|s| s.1.to_vec()),
                        n.path.as_ref().map(|p| p.concat()),
                        n.pool as u8,
                        &n.nf[..],
                        n.pending.map(|p| p.0.to_vec()),
                        n.pending.map(|p| p.1),
                    ])?;
                }
            }
            // Both are in height order: what they share at the same heights
            // stays.
            let same = |a: &VecDeque<(u32, Vec<u8>, [u64; 3])>, b: &(u32, Vec<u8>, [u64; 3])| {
                a.binary_search_by_key(&b.0, |x| x.0).is_ok_and(|i| a[i] == *b)
            };
            let mut del = tx.prepare_cached("DELETE FROM blocks WHERE height = ?1")?;
            for b in self.saved_blocks.iter().filter(|b| !same(&self.blocks, b)) {
                del.execute([b.0])?;
            }
            let mut blk = tx.prepare_cached(
                "INSERT INTO blocks(height, hash, sapling_size, orchard_size, ironwood_size) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (h, hash, s) in self.blocks.iter().filter(|b| !same(&self.saved_blocks, b)) {
                blk.execute(rusqlite::params![h, hash, s[0] as i64, s[1] as i64, s[2] as i64])?;
            }
            let mut mined = tx.prepare_cached("UPDATE sent_txs SET mined_height = ?1, dropped = 0 WHERE txid = ?2")?;
            for (txid, h) in &self.mined_ours {
                mined.execute(rusqlite::params![h, &txid[..]])?;
            }
            if let Some(t) = self.chain_tip.filter(|_| self.chain_tip != self.saved_tip) {
                tx.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('chain_tip', ?1)", [t])?;
            }
            let mut sh = tx.prepare_cached(
                "INSERT INTO shard_base(pool, slot, start, completed_at, ommers, leaves) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for pool in POOLS {
                let p = pool as usize;
                let cur = &self.shards[p];
                if let Some(saved) = saved_shards[p].as_mut().filter(|d| d.extended_by(cur)) {
                    // From the last row on disk, which may have room left.
                    let from = saved.base + (saved.len - saved.base) / TAIL_LEAVES * TAIL_LEAVES;
                    if saved.len < cur.leaves.len() {
                        let mut add = tx.prepare_cached(
                            "INSERT OR REPLACE INTO shard_tail(pool, pos, leaves) VALUES (?1, ?2, ?3)",
                        )?;
                        for (i, leaves) in cur.leaves[from..].chunks(TAIL_LEAVES).enumerate() {
                            let pos = i64::try_from(cur.start + (from + i * TAIL_LEAVES) as u64)?;
                            add.execute(rusqlite::params![p as u8, pos, leaves.concat()])?;
                        }
                        *saved = SavedShard::of(cur, saved.base);
                    }
                    continue;
                }
                tx.execute("DELETE FROM shard_base WHERE pool = ?1", [p as u8])?;
                tx.execute("DELETE FROM shard_tail WHERE pool = ?1", [p as u8])?;
                saved_shards[p] = Some(SavedShard::of(cur, cur.leaves.len()));
                for (slot, s) in std::iter::once(&self.shards[p]).chain(self.retired[p].iter()).enumerate() {
                    let ommers: Vec<u8> = s
                        .ommers
                        .iter()
                        .flat_map(|o| match o {
                            Some(b) => std::iter::once(1u8).chain(b.iter().copied()).collect::<Vec<_>>(),
                            None => vec![0u8; 33],
                        })
                        .collect();
                    sh.execute(rusqlite::params![
                        p as u8,
                        slot as u32,
                        i64::try_from(s.start)?,
                        s.completed_at,
                        ommers,
                        s.leaves.concat()
                    ])?;
                }
            }
        }
        tx.commit()?;
        self.held_drop.clear();
        self.held_drop_all = false;
        self.saved_shards = saved_shards;
        self.saved_blocks.clone_from(&self.blocks);
        self.saved_tip = self.chain_tip.or(self.saved_tip);
        self.new_from = self.notes.len();
        self.mined_ours.clear();
        self.spent_dirty.clear();
        self.path_dirty.clear();
        self.rewrite_notes = false;
        Ok(())
    }

    /// Set or clear the transaction holding note `i` back (not persisted until
    /// the next `persist`).
    pub(crate) fn set_note_pending(&mut self, i: usize, pending: Option<(Bytes32, u32)>) {
        if self.notes[i].pending != pending {
            self.notes[i].pending = pending;
            self.spent_dirty.push(i);
        }
    }

    pub fn add_account(&mut self, row: AccountRow) -> Result<()> {
        self.check_new_account(&row)?;
        insert_account(&self.conn, &row)?;
        self.accounts.push(row);
        Ok(())
    }

    pub(crate) fn check_new_account(&self, row: &AccountRow) -> Result<()> {
        if self.accounts.iter().any(|a| a.id == row.id || a.ufvk == row.ufvk) {
            bail!("account {} is already in the store", row.id);
        }
        Ok(())
    }

    /// Trial-decryption keys for every account.
    pub fn scanning_keys(&self, network: &Network) -> Result<Keys> {
        let ufvks = self
            .accounts
            .iter()
            .map(|a| {
                UnifiedFullViewingKey::decode(network, &a.ufvk)
                    .map(|k| (a.id, k))
                    .map_err(|e| anyhow!("account {}: bad viewing key: {e}", a.id))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(ScanningKeys::from_account_ufvks(ufvks))
    }

    /// Record a transaction of ours about to be broadcast and hold what it
    /// spends: `nullifiers` are its spends' (pool, nullifier), `prevouts` the
    /// transparent and Bonsai outputs it spends (one not reported yet is held
    /// by outpoint until it is).
    ///
    /// One SQLite transaction: the send and the holds on its inputs reach the
    /// disk together or not at all. A crash can never leave a recorded send
    /// (which a restart treats as committed and broadcasts) whose inputs
    /// another send could pick, nor holds for a send that was never recorded.
    /// If the write fails, the holds are taken back in memory too.
    #[allow(clippy::too_many_arguments)]
    pub fn record_sent(
        &mut self,
        txid: Bytes32,
        raw: &[u8],
        target_height: u32,
        expiry_height: u32,
        fee_zat: u64,
        account: u32,
        nullifiers: &[(Pool, Bytes32)],
        prevouts: &[(Bytes32, u32)],
    ) -> Result<()> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let hold = Some((txid, expiry_height));
        let notes: Vec<(usize, Option<(Bytes32, u32)>)> =
            nullifiers.iter().filter_map(|k| self.by_nf.get(k)).map(|&i| (i, self.notes[i].pending)).collect();
        let wanted: std::collections::HashSet<(Bytes32, u32)> = prevouts.iter().copied().collect();
        let spends = |t: &Bytes32, i: u32| wanted.contains(&(*t, i));
        let utxos: Vec<(usize, Option<(Bytes32, u32)>)> = self
            .utxos
            .iter()
            .enumerate()
            .filter(|(_, u)| spends(&u.txid, u.index))
            .map(|(i, u)| (i, u.pending))
            .collect();
        let pq: Vec<(usize, Option<(Bytes32, u32)>)> = self
            .pq_utxos
            .iter()
            .enumerate()
            .filter(|(_, u)| spends(&u.txid, u.index))
            .map(|(i, u)| (i, u.pending))
            .collect();
        // Outputs not reported yet (unmined parents): held once they are.
        let listed: std::collections::HashSet<(Bytes32, u32)> = utxos
            .iter()
            .map(|&(i, _)| (self.utxos[i].txid, self.utxos[i].index))
            .chain(pq.iter().map(|&(i, _)| (self.pq_utxos[i].txid, self.pq_utxos[i].index)))
            .collect();
        let unreported: Vec<(Bytes32, u32)> = prevouts.iter().filter(|p| !listed.contains(*p)).copied().collect();
        for &(i, _) in &notes {
            self.notes[i].pending = hold;
            self.spent_dirty.push(i);
        }
        for &(i, _) in &utxos {
            self.utxos[i].pending = hold;
        }
        for &(i, _) in &pq {
            self.pq_utxos[i].pending = hold;
        }
        let written = self.persist_with(|tx| {
            tx.execute(
                // One dropped as invalid before and sent again counts again.
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(txid) DO UPDATE SET dropped = 0",
                rusqlite::params![
                    &txid[..],
                    raw,
                    target_height,
                    expiry_height,
                    i64::try_from(fee_zat)?,
                    account,
                    now as i64
                ],
            )?;
            crate::lean_m::put_inputs(tx, &txid, expiry_height, nullifiers, prevouts)?;
            #[cfg(test)]
            if tests::CRASH_AFTER_SENT_INSERT.with(|c| c.get()) {
                bail!("simulated crash after recording the send");
            }
            for (t, i) in prevouts {
                for table in ["utxos", "pq_utxos"] {
                    tx.execute(
                        &format!(
                            "UPDATE {table} SET pending_txid = ?1, pending_expiry = ?2 WHERE txid = ?3 AND idx = ?4"
                        ),
                        rusqlite::params![&txid[..], expiry_height, &t[..], i],
                    )?;
                }
            }
            for (t, i) in &unreported {
                tx.execute(
                    "INSERT OR REPLACE INTO held_outpoints(txid, idx, spender, expiry) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![&t[..], i, &txid[..], expiry_height],
                )?;
            }
            Ok(())
        });
        if written.is_err() {
            // Nothing was recorded: nothing stays held.
            for (i, before) in notes {
                self.notes[i].pending = before;
            }
            for (i, before) in utxos {
                self.utxos[i].pending = before;
            }
            for (i, before) in pq {
                self.pq_utxos[i].pending = before;
            }
        }
        written
    }

    /// Drop a send of ours the node refused as invalid (its anchor was reorged
    /// away) and does not hold: it is no longer rebroadcast or kept, and the
    /// notes and UTXOs it held are released. If it shows up again in the
    /// mempool its inputs are held again like any spend of ours seen there; if
    /// it is mined the scan records it as usual. Returns the inputs released.
    ///
    /// Idempotent: a send already dropped is left alone, so inputs the mempool
    /// scan held again (the transaction came back) are not released twice. The
    /// flag is set with the release, in one transaction.
    pub fn drop_dead_send(&mut self, txid: Bytes32) -> Result<usize> {
        use rusqlite::OptionalExtension;
        let state: Option<(bool, Option<u32>)> = self
            .conn
            .query_row("SELECT dropped, mined_height FROM sent_txs WHERE txid = ?1", [&txid[..]], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        match state {
            Some((false, None)) => {}
            _ => return Ok(0),
        }
        self.release_holds(txid, true)
    }

    /// Undo [`Self::drop_dead_send`]: the transaction can be mined again (it is
    /// back in the node's mempool, or its anchor block is back). Its inputs are
    /// held again and it is ours again.
    pub fn revive_sent(&mut self, raw: &[u8], branch: zcash_protocol::consensus::BranchId) -> Result<usize> {
        let tx = zcash_primitives::transaction::Transaction::read(raw, branch)?;
        self.hold_own(&tx, true)
    }

    /// Notes of `pool` that can be selected: unspent, not pending in an
    /// unexpired transaction of ours, and worth something (a zero-value note,
    /// such as a dummy-padded output paid to us, would only add to the fee).
    pub fn spendable(&self, at_height: u32) -> impl Iterator<Item = &Note> {
        self.notes
            .iter()
            .filter(|n| n.value_zat > 0)
            .filter(move |n| n.spent.is_none() && n.pending.is_none_or(|(_, exp)| exp != 0 && exp < at_height))
            .filter(move |n| n.mature_at(at_height))
    }

    /// A sent transaction's raw bytes and target height.
    pub fn sent_raw(&self, txid: &Bytes32) -> Result<Option<(Vec<u8>, u32)>> {
        let mut q = self.conn.prepare_cached("SELECT raw, target_height FROM sent_txs WHERE txid = ?1")?;
        let mut rows = q.query([&txid[..]])?;
        Ok(match rows.next()? {
            Some(r) => Some((r.get(0)?, r.get(1)?)),
            None => None,
        })
    }

    pub fn checkpoint(&self) -> Result<()> {
        self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    pub fn unspent_by_pool(&self) -> [u64; 3] {
        let mut t = [0u64; 3];
        for n in self.notes.iter().filter(|n| n.spent.is_none()) {
            t[n.pool as usize] += n.value_zat;
        }
        t
    }

    /// A hash of everything the store holds (notes, shards, recent blocks,
    /// addresses, UTXOs, history, sends), for checking that a store recovered
    /// from a crash equals one that never crashed.
    pub fn digest(&self) -> Result<String> {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        let mut notes: Vec<&Note> = self.notes.iter().collect();
        notes.sort_by_key(|n| (n.pool, n.position));
        h.update(format!("{notes:?}{:?}{:?}{:?}", self.shards, self.retired, self.blocks));
        let mut t: Vec<_> = self.taddrs.iter().map(|a| (a.account, a.scope, a.index, a.used, a.exposed_at)).collect();
        t.sort();
        h.update(format!("{t:?}"));
        let mut u: Vec<_> =
            self.utxos.iter().map(|u| (u.txid, u.index, u.value_zat, u.height, u.coinbase, u.pending)).collect();
        u.sort();
        h.update(format!("{u:?}"));
        for sql in [
            "SELECT hex(txid) || ':' || IFNULL(height, -1) || ':' || coinbase || ':' || IFNULL(fee_zat, -1) FROM txs ORDER BY txid",
            "SELECT hex(txid) || ':' || pool || ':' || idx || ':' || account || ':' || kind || ':' || IFNULL(address, '') || ':' || value_zat || ':' || IFNULL(hex(memo), '') FROM tx_outputs ORDER BY txid, pool, idx, account, kind",
            "SELECT hex(txid) || ':' || IFNULL(mined_height, -1) FROM sent_txs ORDER BY txid",
            "SELECT id || ':' || ufvk || ':' || birthday FROM accounts ORDER BY id",
        ] {
            let rows: Vec<String> =
                self.conn.prepare(sql)?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            h.update(rows.join("\n"));
        }
        Ok(hex::encode(h.finalize()))
    }

    /// Everything that defines the wallet's state, for equality checks.
    pub fn snapshot(&self) -> Snapshot {
        (self.notes.clone(), self.shards.clone(), self.retired.clone(), self.blocks.iter().cloned().collect())
    }
}

// ---------------------------------------------------------------------------
// Scanning

#[derive(Debug, Default)]
pub struct ScanStats {
    pub blocks: u64,
    /// Largest scan batch's compact block data, in bytes.
    pub max_batch_bytes: usize,
    pub reorgs: u32,
    pub fetch_wait_ms: u128,
    pub scan_ms: u128,
    pub store_ms: u128,
    pub utxo_ms: u128,
    pub hist_ms: u128,
    pub hist_fetched: usize,
    /// Full transactions stored by this pass's history step.
    pub hist_stored: usize,
    /// The history step moved the height history is complete to.
    pub hist_advanced: bool,
    /// Where the history step's time went.
    pub hist_steps: crate::lean_h::Steps,
    /// Full transactions left for the next passes (a backlog larger than one
    /// pass's budget): the sync runs the next pass at once.
    pub hist_remaining: usize,
    /// The longest a history chunk held the store's lock.
    pub hist_max_hold_ms: u128,
    pub mempool_ms: u128,
    /// Extending the cached witness trees to the new tip.
    pub tree_ms: u128,
    /// (transactions in the mempool, fetched this time)
    pub mempool: (usize, usize),
    /// Our recorded, unmined transactions sent to the node again.
    pub rebroadcast: usize,
    /// The pass stopped early because accounts changed under it.
    pub keys_changed: bool,
}

#[derive(Debug)]
struct ReorgAt(u32);

type Fetch = (u32, u32, tokio::task::JoinHandle<Result<Vec<CompactBlock>>>);

/// Scan from the store's height (or `from` for a new store) to `to`.
impl Store {
    /// Start an empty store just below `from`, from the node's tree state at
    /// `from - 1`.
    /// Drop the cached witness trees: history below their tip changed.
    /// Drop everything in memory and read the store back from disk, keeping
    /// the runtime settings. Used after a failed apply, which may have changed
    /// memory without saving it.
    pub(crate) fn reload(&mut self) -> Result<()> {
        let path = self.conn.path().map(str::to_string).context("store has no file")?;
        let mut fresh = Store::open(Path::new(&path))?;
        fresh.node_roots = std::mem::take(&mut self.node_roots);
        fresh.busy = self.busy;
        fresh.post_scan = self.post_scan;
        fresh.rebroadcast = self.rebroadcast;
        fresh.allow_beyond_restore = self.allow_beyond_restore;
        fresh.raw_all = self.raw_all;
        fresh.tree_gen = self.tree_gen.wrapping_add(1);
        fresh.pq_discovery = std::mem::take(&mut self.pq_discovery);
        fresh.pq_discovery_tasks = std::mem::take(&mut self.pq_discovery_tasks);
        *self = fresh;
        Ok(())
    }

    pub(crate) fn invalidate_trees(&mut self) {
        self.tree_gen += 1;
        *self.tree_cache.get_mut().unwrap_or_else(|e| e.into_inner()) = Default::default();
    }

    pub(crate) fn start_from(
        &mut self,
        from: u32,
        state: &zcash_client_backend::proto::service::TreeState,
    ) -> Result<()> {
        self.invalidate_trees();
        let hash = hex::decode(&state.hash).context("tree state hash")?.into_iter().rev().collect::<Vec<u8>>();
        let cs = state.to_chain_state().context("invalid tree state")?;
        self.shards = [
            ShardState::from_frontier(cs.final_sapling_tree().value()),
            ShardState::from_frontier(cs.final_orchard_tree().value()),
            ShardState::from_frontier(cs.final_ironwood_tree().value()),
        ];
        self.saved_shards = Default::default();
        let sizes = std::array::from_fn(|p| self.shards[p].end());
        self.blocks.push_back((from - 1, hash, sizes));
        Ok(())
    }

    /// Trial-decrypt and apply `blocks` (in order) for all accounts, then save.
    /// Returns the height of a block that does not connect, if any.
    #[cfg(test)]
    pub(crate) fn apply_compact(&mut self, network: &Network, blocks: Vec<CompactBlock>) -> Result<Option<u32>> {
        let keys = self.scanning_keys(network)?;
        let outs: Vec<BlockOut> =
            blocks.into_par_iter().map(|b| scan_one(network, &keys, b, true)).collect::<Result<_>>()?;
        let r = self.apply(outs)?;
        if r.is_none() {
            self.rehold_notes()?;
            self.rehold_inputs()?;
        }
        self.persist()?;
        Ok(r)
    }
}

/// Write `row` to the `accounts` table.
pub(crate) fn insert_account(c: &rusqlite::Connection, row: &AccountRow) -> Result<()> {
    c.execute(
        "INSERT INTO accounts(id, name, ufvk, birthday, seed_fingerprint, zip32_index) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            row.id,
            row.name,
            row.ufvk,
            row.birthday,
            row.seed_fingerprint.map(|f| f.to_vec()),
            row.zip32_index
        ],
    )?;
    Ok(())
}

/// A lean store shared between the sync task and RPC handlers.
pub type SharedStore = std::sync::Arc<tokio::sync::Mutex<Store>>;

/// Scan from the store's height (or `from` for a new store) to `to`.
pub async fn scan(
    client: &NodeClient,
    network: Network,
    from: u32,
    to: u32,
    store: Store,
) -> Result<(Store, ScanStats)> {
    let shared: SharedStore = std::sync::Arc::new(tokio::sync::Mutex::new(store));
    let stats = scan_shared(client, network, from, to, &shared).await?;
    let store = std::sync::Arc::try_unwrap(shared).map_err(|_| anyhow!("store still shared"))?.into_inner();
    Ok((store, stats))
}

/// As [`scan`], on a store other tasks also use: the lock is held while a
/// batch is applied and saved, not while blocks are fetched, so readers are
/// served between batches during a long sync.
pub async fn scan_shared(
    client: &NodeClient,
    network: Network,
    from: u32,
    to: u32,
    shared: &SharedStore,
) -> Result<ScanStats> {
    let mut roots: [Vec<Bytes32>; 3] = Default::default();
    for pool in POOLS {
        roots[pool as usize] =
            client.subtree_roots(pool.protocol()).await?.into_iter().map(|(r, _)| arr(&r)).collect::<Result<_>>()?;
    }
    let (keys, keyed, needs_start) = {
        let mut store = shared.lock().await;
        store.node_roots = roots;
        let keyed: Vec<u32> = store.accounts.iter().map(|a| a.id).collect();
        (std::sync::Arc::new(store.scanning_keys(&network)?), keyed, store.scanned_height().is_none())
    };
    if needs_start {
        // A new store starts from the node's tree state just below `from`.
        let state = client.tree_state(from - 1).await?;
        shared.lock().await.start_from(from, &state)?;
    }
    // Blocks per batch: at most `scan_batch`, fewer when the last batch's
    // compact data shows they would not fit `scan_batch_mib`.
    let max_batch = crate::tune::scan_batch() as u32;
    let budget = crate::tune::scan_batch_mib().saturating_mul(1 << 20);
    let mut batch = max_batch;
    let depth = crate::tune::prefetch().max(1);
    let mut stats = ScanStats::default();
    let mut next = shared.lock().await.scanned_height().map_or(from, |h| h + 1);
    let mut queue: VecDeque<Fetch> = VecDeque::new();
    let mut last_rewind: Option<u32> = None;
    loop {
        // One batch to scan now, and `depth` more downloading while it scans.
        let mut fill = |queue: &mut VecDeque<Fetch>, want: usize| {
            while queue.len() < want && next <= to {
                let (a, b) = (next, (next + batch).min(to + 1));
                let c = client.clone();
                queue.push_back((a, b, tokio::spawn(async move { c.compact_blocks(a, b).await })));
                next = b;
            }
        };
        fill(&mut queue, 1);
        let Some((a, b, handle)) = queue.pop_front() else { break };
        fill(&mut queue, depth);
        let t = Instant::now();
        let blocks = match handle.await?.with_context(|| format!("fetching {a}..{b}")) {
            Ok(blocks) => blocks,
            Err(e) => {
                for (_, _, handle) in queue.drain(..) {
                    handle.abort();
                }
                return Err(after_failed_fetch(client, network, shared, e).await);
            }
        };
        stats.fetch_wait_ms += t.elapsed().as_millis();
        let bytes: usize = blocks.iter().map(prost::Message::encoded_len).sum();
        // Only a full batch says how large the next should be: the last one
        // of a pass (and every pass at the tip) holds only what is left.
        let resized = if b <= to { crate::tune::next_scan_batch(max_batch, b - a, bytes, budget) } else { batch };
        if resized != batch {
            tracing::debug!(
                "scan batch {a}..{b}: {} MiB of compact blocks; next batches {resized} blocks",
                bytes >> 20
            );
            batch = resized;
        }
        stats.max_batch_bytes = stats.max_batch_bytes.max(bytes);

        let keys_for_check = keys.clone();
        let keys = keys.clone();
        // Trial-decrypt without the lock; take it only to apply and save.
        let t = Instant::now();
        let ours: std::collections::HashSet<Bytes32> =
            shared.lock().await.notes.iter().filter(|n| n.spent.is_none()).map(|n| n.nf).collect();
        let listed = client.always_lists_transparent_inputs();
        let outs = tokio::task::spawn_blocking(move || scan_batch(&network, &keys, blocks, &ours, listed)).await??;
        if client.has_compact_source() {
            // A block with one of our notes is redone from the node's own copy
            // and must give the same result, so a compact block source cannot
            // slip in a note (or alter one) that is not on the node's chain.
            for o in outs.iter().filter(|o| !o.notes.is_empty()) {
                let h = o.height;
                let block = client.node_compact_blocks(h, h + 1).await?.pop().context("node returned no block")?;
                let keys = keys_for_check.clone();
                let mine = tokio::task::spawn_blocking(move || scan_one(&network, &keys, block, true)).await??;
                if mine != *o {
                    bail!("block {h} from the compact block source differs from the node's: refusing it");
                }
            }
        }
        stats.scan_ms += t.elapsed().as_millis();
        let guard = shared.clone().lock_owned().await;
        if guard.accounts.iter().map(|a| a.id).ne(keyed.iter().copied()) {
            // An account was added or removed while this batch was decrypted
            // with the old keys: stop here; the next pass uses the new keys.
            for (_, _, handle) in queue.drain(..) {
                handle.abort();
            }
            stats.keys_changed = true;
            drop(guard);
            break;
        }
        let (mut guard, outcome, store_ms) = tokio::task::spawn_blocking(move || {
            let mut s = guard;
            let t = Instant::now();
            let n = outs.len() as u64;
            let r = match s.apply(outs) {
                Ok(Some(h)) => Err(anyhow::Error::msg(format!("reorg at {h}")).context(ReorgAt(h))),
                // Held before anyone sees the notes this batch found.
                Ok(None) => s.rehold_notes().and_then(|_| s.rehold_inputs()).and_then(|_| s.persist()).map(|_| n),
                Err(e) => Err(e),
            };
            // A failed apply or save may have changed memory halfway through a
            // block; go back to what is on disk so a retry starts clean.
            if let Err(e) = &r
                && e.downcast_ref::<ReorgAt>().is_none()
                && let Err(re) = s.reload()
            {
                tracing::error!("reloading the store after a failed scan failed: {re:#}");
            }
            (s, r, t.elapsed().as_millis())
        })
        .await?;
        stats.store_ms += store_ms;
        match outcome {
            Ok(n) => stats.blocks += n,
            Err(e) => {
                let Some(ReorgAt(h)) = e.downcast_ref::<ReorgAt>() else { return Err(e) };
                // Rewind below the fork and fetch again from there.
                let oldest = guard.blocks.front().map_or(0, |b| b.0);
                let target = h.saturating_sub(10).max(oldest);
                if target == oldest && last_rewind == Some(target) {
                    // Its first blocks are in memory only, not held for anyone.
                    guard.reload()?;
                    bail!(
                        "chain reorg deeper than the last {REORG_DEPTH} blocks kept (fork below {oldest}); \
                         stop zipherd and rebuild the wallet's store with `zipherd rescan`"
                    );
                }
                last_rewind = Some(target);
                tracing::warn!("chain reorg at {h}; rewinding to {target}");
                for (_, _, handle) in queue.drain(..) {
                    handle.abort();
                }
                // Saved by the rewind itself (blocking: off the async workers).
                tokio::task::spawn_blocking(move || {
                    let mut g = guard;
                    g.rewind(target)?;
                    g.rehold_sends(&network)
                })
                .await??;
                stats.reorgs += 1;
                next = target + 1;
            }
        }
    }
    // Saving and the witness trees are blocking work: off the async workers.
    let guard = shared.clone().lock_owned().await;
    let (post_scan, rebroadcast, tree_ms) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut store = guard;
        // Nothing to scan can mean the node is behind the wallet (`to` is then
        // the scanned height): the recorded tip stays the node's own, which
        // is also the height its coin listings below are good to.
        store.chain_tip = Some(match store.chain_tip {
            Some(t) if from > to => t,
            t => t.map_or(to, |t| t.max(to)),
        });
        store.persist()?;
        store.finish_rescan()?;
        // Sends of ours that expired with these blocks leave what they held to
        // a mempool transaction spending it.
        store.hold_mempool_spends()?;
        // Bring the witness trees up to the new tip now, so a send does not.
        let t = Instant::now();
        crate::lean_db::LeanDb::new(&mut store, network).warm_trees();
        Ok((store.post_scan, store.rebroadcast, t.elapsed().as_millis()))
    })
    .await??;
    stats.tree_ms = tree_ms;
    if !post_scan {
        return Ok(stats);
    }
    // UTXOs, history and the mempool ask the node: RPCs must not wait on
    // that, so each step takes the lock only to plan and to apply.
    let t = Instant::now();
    crate::lean_m::read_mempool_first(client, network, shared).await;
    crate::lean_t::refresh_shared(client, network, shared).await?;
    crate::lean_pq::refresh_shared(client, shared).await?;
    stats.utxo_ms = t.elapsed().as_millis();
    let t = Instant::now();
    let h = crate::lean_h::enhance_shared(client, network, shared).await?;
    stats.hist_fetched = h.fetched;
    stats.hist_stored = h.stored;
    stats.hist_advanced = h.advanced;
    stats.hist_steps = h.steps;
    stats.hist_remaining = h.remaining;
    stats.hist_max_hold_ms = h.max_hold_ms;
    stats.hist_ms = t.elapsed().as_millis();
    // The pass's buffers (compact blocks, full transactions) are free now.
    let _ = tokio::task::spawn_blocking(release_memory).await;
    let t = Instant::now();
    let m = crate::lean_m::refresh_mempool(client, network, shared).await?;
    stats.mempool = (m.in_mempool, m.fetched);
    if rebroadcast {
        stats.rebroadcast = crate::lean_m::rebroadcast(client, &mut *shared.lock().await).await?;
    }
    stats.mempool_ms = t.elapsed().as_millis();
    Ok(stats)
}

/// The scan stopped at blocks the node could not give or zipherd could not
/// read (a node on newer consensus rules than this build, a node going away).
/// The transparent UTXOs (the node's address index is the authority for them,
/// whatever the scan) and the history of the blocks already scanned are still
/// brought up to date, so a stalled scan leaves `getbalances`'s transparent
/// funds and `listtransactions` right up to where it stopped rather than empty.
/// Returns the scan's error, for the pass to report.
async fn after_failed_fetch(
    client: &NodeClient,
    network: Network,
    shared: &SharedStore,
    error: anyhow::Error,
) -> anyhow::Error {
    if !shared.lock().await.post_scan {
        return error;
    }
    crate::lean_m::read_mempool_first(client, network, shared).await;
    if let Err(e) = crate::lean_t::refresh_shared(client, network, shared).await {
        tracing::warn!("transparent refresh after a stalled scan failed: {e:#}");
    }
    if let Err(e) = crate::lean_pq::refresh_shared(client, shared).await {
        tracing::warn!("post-quantum coin refresh after a stalled scan failed: {e:#}");
    }
    if let Err(e) = crate::lean_h::enhance_shared(client, network, shared).await {
        tracing::warn!("history after a stalled scan failed: {e:#}");
    }
    error
}

impl std::fmt::Display for ReorgAt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "reorg at {}", self.0)
    }
}

// ---------------------------------------------------------------------------
// Witnesses at spend time

#[derive(Debug, Default)]
pub struct WitnessStats {
    pub pool: &'static str,
    pub notes: usize,
    pub verified: usize,
    pub from_stored_path: usize,
    pub anchor_height: u32,
    pub ms: u128,
}

/// Build and check a witness at the store's height for every unspent note of
/// `pool`. Only the node's completed shard roots and its anchor are fetched.
pub async fn witnesses(client: &NodeClient, pool: Pool, store: &Store) -> Result<WitnessStats> {
    let anchor_height = store.scanned_height().ok_or_else(|| anyhow!("nothing scanned"))?;
    let roots: Vec<Bytes32> =
        client.subtree_roots(pool.protocol()).await?.into_iter().map(|(r, _)| arr(&r)).collect::<Result<_>>()?;
    let state = client.tree_state(anchor_height).await?.to_chain_state().context("invalid tree state")?;
    let t = Instant::now();
    let mut stats = match pool {
        Pool::Sapling => {
            let f = state.final_sapling_tree();
            witnesses_with::<sapling::Node>(pool, store, &roots, f.root(), tree_size(f.value()))?
        }
        Pool::Orchard => {
            let f = state.final_orchard_tree();
            witnesses_with::<MerkleHashOrchard>(pool, store, &roots, f.root(), tree_size(f.value()))?
        }
        Pool::Ironwood => {
            let f = state.final_ironwood_tree();
            witnesses_with::<MerkleHashOrchard>(pool, store, &roots, f.root(), tree_size(f.value()))?
        }
    };
    stats.ms = t.elapsed().as_millis();
    stats.anchor_height = anchor_height;
    Ok(stats)
}

fn tree_size<H>(f: Option<&NonEmptyFrontier<H>>) -> u64 {
    f.map_or(0, |v| u64::from(v.position()) + 1)
}

fn witnesses_with<H: Hashable + HashSer + Clone + PartialEq + Send + Sync>(
    pool: Pool,
    store: &Store,
    roots: &[Bytes32],
    anchor: H,
    size: u64,
) -> Result<WitnessStats> {
    let mut stats = WitnessStats { pool: pool.name(), ..Default::default() };
    let mine: Vec<&Note> = store.notes.iter().filter(|n| n.pool == pool && n.spent.is_none()).collect();
    stats.notes = mine.len();
    if mine.is_empty() {
        return Ok(stats);
    }
    let cur = &store.shards[pool as usize];
    if cur.end() != size {
        bail!("{}: node tree size {size} at the anchor, ours {}", pool.name(), cur.end());
    }
    let shard = cur.shard() as usize;
    if roots.len() < shard {
        bail!("{}: node has {} shard roots, we need {shard}", pool.name(), roots.len());
    }
    let layers = cur.layers::<H>()?;
    let mut cap_leaves: Vec<H> = roots[..shard].iter().map(read).collect::<Result<_>>()?;
    if cur.end() > (shard as u64) << SHARD_HEIGHT {
        cap_leaves.push(layers.root());
    }
    let cap = Layers::build(0, cap_leaves, vec![], SHARD_HEIGHT, TREE_DEPTH - SHARD_HEIGHT)?;
    if cap.root() != anchor {
        bail!("{}: our tree root differs from the node's anchor", pool.name());
    }
    for n in mine {
        let s = (n.position >> SHARD_HEIGHT) as usize;
        let mut path: Vec<H> = if s == shard {
            if cur.leaves.get((n.position - cur.start) as usize) != Some(&n.cm) {
                bail!("note at {} is not our current-shard leaf", n.position);
            }
            layers.path(n.position & (SHARD_SIZE - 1))?
        } else {
            stats.from_stored_path += 1;
            n.path
                .as_ref()
                .ok_or_else(|| anyhow!("note at {} has no stored path", n.position))?
                .iter()
                .map(read)
                .collect::<Result<_>>()?
        };
        path.extend(cap.path(s as u64)?);
        if root_from_path(read::<H>(&n.cm)?, n.position, &path) == anchor {
            stats.verified += 1;
        }
    }
    Ok(stats)
}

/// Give heap memory freed by a pass back to the system. glibc keeps freed
/// memory in its per-thread arenas, so after a burst of allocations (a long
/// sync, a history pass over many transactions) the process stays at its peak
/// size although the memory is free; `malloc_trim` releases it. Elsewhere a
/// no-op.
pub fn release_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only returns free pages to the kernel; glibc makes
    // it safe to call from any thread at any time.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Peak resident memory of this process in KiB (Linux), if known.
pub fn peak_rss_kb() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines().find(|l| l.starts_with("VmHWM:"))?.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use incrementalmerkletree::frontier::Frontier;

    thread_local! {
        /// Make [`Store::record_sent`] fail right after writing the send, as a
        /// process killed there would stop (tests).
        pub(crate) static CRASH_AFTER_SENT_INSERT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The send and the holds on its inputs are one write. A crash right
    /// after the send is written leaves neither on disk (and nothing held in
    /// memory), so the restart abandons it with nothing held; a write that
    /// completes leaves both, so the restart broadcasts it with its input
    /// held and no other send can pick that input.
    #[test]
    fn a_send_and_the_holds_on_its_inputs_are_written_together() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lean.sqlite");
        let mut s = Store::open(&path).unwrap();
        let note = |i: u8| Note {
            pool: Pool::Orchard,
            txid: [i; 32],
            index: 0,
            height: 900,
            position: u64::from(i),
            value_zat: 100_000,
            nf: [i; 32],
            cm: [0; 32],
            is_change: false,
            coinbase: false,
            spent: None,
            path: None,
            account: 0,
            scope: 0,
            recipient: vec![],
            rseed: [0; 32],
            rho: [0; 32],
            version: 3,
            pending: None,
        };
        s.notes = vec![note(1), note(2)];
        s.by_nf = s.notes.iter().enumerate().map(|(i, n)| ((n.pool, n.nf), i)).collect();
        s.chain_tip = Some(1_000);
        s.persist().unwrap();
        let (txid, expiry) = ([0xaa; 32], 1_040);
        let spends = [(Pool::Orchard, [1; 32])];
        let free = |s: &Store| s.spendable(1_001).map(|n| n.position).collect::<Vec<_>>();

        CRASH_AFTER_SENT_INSERT.with(|c| c.set(true));
        let crashed = s.record_sent(txid, b"raw", 1_001, expiry, 10_000, 0, &spends, &[]);
        CRASH_AFTER_SENT_INSERT.with(|c| c.set(false));
        assert!(crashed.is_err());
        assert_eq!(s.notes[0].pending, None, "a failed write holds nothing in memory");
        let mut s = Store::open(&path).unwrap();
        assert!(s.sent_raw(&txid).unwrap().is_none(), "the send was rolled back with the holds");
        assert_eq!(s.notes[0].pending, None);
        assert_eq!(free(&s), vec![1, 2]);

        s.record_sent(txid, b"raw", 1_001, expiry, 10_000, 0, &spends, &[]).unwrap();
        drop(s);
        let s = Store::open(&path).unwrap();
        assert!(s.sent_raw(&txid).unwrap().is_some());
        assert_eq!(s.notes[0].pending, Some((txid, expiry)), "held on disk with the send");
        assert_eq!(free(&s), vec![2], "another send cannot pick the held note");
    }

    fn leaf(i: u64) -> Bytes32 {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&i.to_le_bytes());
        b
    }

    fn frontier_of(n: u64) -> Frontier<sapling::Node, 32> {
        let mut f = Frontier::<sapling::Node, 32>::empty();
        for i in 0..n {
            assert!(f.append(read(&leaf(i)).unwrap()));
        }
        f
    }

    /// A note at `position` whose commitment is that leaf.
    fn note(position: u64, height: u32) -> Note {
        Note {
            pool: Pool::Sapling,
            txid: leaf(1_000_000 + position),
            index: 0,
            height,
            position,
            value_zat: 1000 + position,
            nf: leaf(2_000_000 + position),
            cm: leaf(position),
            is_change: false,
            coinbase: false,
            spent: None,
            path: None,
            account: 0,
            scope: 0,
            recipient: vec![0; 43],
            rseed: [0; 32],
            rho: [0; 32],
            version: 2,
            pending: None,
        }
    }

    /// Blocks of `per` Sapling leaves each, from position `first` up to `end`,
    /// one height per block from `h0`, each linking to the previous hash.
    fn chain(first: u64, end: u64, per: u64, h0: u32, notes_at: &[u64]) -> Vec<BlockOut> {
        let mut out = vec![];
        let (mut p, mut h) = (first, h0);
        while p < end {
            let q = (p + per).min(end);
            out.push(BlockOut {
                height: h,
                hash: leaf(u64::from(h) + 5_000_000).to_vec(),
                prev_hash: leaf(u64::from(h) - 1 + 5_000_000).to_vec(),
                notes: notes_at.iter().filter(|&&n| (p..q).contains(&n)).map(|&n| note(n, h)).collect(),
                spends: vec![],
                leaves: [(p..q).map(leaf).collect(), vec![], vec![]],
                sizes: [q, 0, 0],
            });
            p = q;
            h += 1;
        }
        out
    }

    fn new_store(dir: &tempfile::TempDir, start: u64, h: u32) -> Store {
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        let f = frontier_of(start);
        s.shards[0] = ShardState::from_frontier(f.value());
        s.blocks.push_back((h, leaf(u64::from(h) + 5_000_000).to_vec(), [start, 0, 0]));
        s
    }

    /// Check every note's witness against a reference frontier root.
    fn check_witnesses(s: &Store, total: u64) {
        let anchor = frontier_of(total).root();
        let cur = &s.shards[0];
        let shard = cur.shard();
        let layers = cur.layers::<sapling::Node>().unwrap();
        let mut caps: Vec<sapling::Node> = (0..shard)
            .map(|k| {
                // Completed shard roots, as the node would serve them.
                let ls: Vec<sapling::Node> =
                    (k * SHARD_SIZE..(k + 1) * SHARD_SIZE).map(|i| read(&leaf(i)).unwrap()).collect();
                Layers::build(0, ls, vec![], 0, SHARD_HEIGHT).unwrap().root()
            })
            .collect();
        if cur.end() > shard << SHARD_HEIGHT {
            caps.push(layers.root());
        }
        let cap = Layers::build(0, caps, vec![], SHARD_HEIGHT, TREE_DEPTH - SHARD_HEIGHT).unwrap();
        assert_eq!(cap.root(), anchor);
        for n in &s.notes {
            let sh = n.position >> SHARD_HEIGHT;
            let mut path: Vec<sapling::Node> = if sh == shard {
                layers.path(n.position & (SHARD_SIZE - 1)).unwrap()
            } else {
                n.path.as_ref().expect("stored path").iter().map(|b| read(b).unwrap()).collect()
            };
            path.extend(cap.path(sh).unwrap());
            assert_eq!(root_from_path(read(&n.cm).unwrap(), n.position, &path), anchor, "note {}", n.position);
        }
    }

    #[test]
    fn mid_shard_start_completion_and_witnesses() {
        // Start mid-shard from a frontier (as a restore does), cross a shard
        // boundary with notes on both sides, then check every witness.
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 40_001, 99);
        let notes = [40_001, 50_000, 65_535, 65_536, 69_000];
        assert_eq!(s.apply(chain(40_001, 70_000, 997, 100, &notes)).unwrap(), None);
        assert_eq!(s.stats.shards_completed, 1);
        assert_eq!(s.stats.shards_hashed, 1);
        assert!(s.notes.iter().filter(|n| n.position < 65_536).all(|n| n.path.is_some()));
        check_witnesses(&s, 70_000);
    }

    #[test]
    fn notes_load_in_chain_order_without_a_sort_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 40_001, 99);
        assert_eq!(s.apply(chain(40_001, 70_000, 997, 100, &[40_001, 40_002, 50_000, 65_536, 69_000])).unwrap(), None);
        s.persist().unwrap();
        let order = |s: &Store| s.notes.iter().map(|n| (n.height, n.position, n.nf)).collect::<Vec<_>>();
        let saved = order(&s);
        // The rows of a store that rescanned lie in any order.
        s.conn
            .execute_batch(
                "CREATE TEMP TABLE t AS SELECT * FROM notes ORDER BY position DESC; DELETE FROM notes;
                 INSERT INTO notes SELECT * FROM t; DROP TABLE t;",
            )
            .unwrap();
        drop(s);
        let s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert_eq!(saved.len(), 5);
        assert_eq!(order(&s), saved);
        assert!(s.notes.iter().enumerate().all(|(i, n)| s.by_nf[&(n.pool, n.nf)] == i), "the index follows the order");
        let plan: Vec<String> = s
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {LOAD_NOTES}"))
            .unwrap()
            .query_map([], |r| r.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(!plan.iter().any(|p| p.contains("TEMP B-TREE")), "{plan:?}");
        let temp_store: u32 = s.conn.query_row("PRAGMA temp_store", [], |r| r.get(0)).unwrap();
        assert_eq!(temp_store, 2, "what SQLite still sorts stays in memory");
    }

    #[test]
    fn an_account_added_later_is_merged_with_valid_witnesses() {
        // The store holds account 0 from its start; account 1 arrives later
        // with a birthday mid-shard and is caught up in a separate store over
        // the same blocks, then merged.
        let dir = tempfile::tempdir().unwrap();
        let mut main = new_store(&dir, 40_001, 99);
        assert_eq!(main.apply(chain(40_001, 70_000, 997, 100, &[50_000])).unwrap(), None);

        let dir2 = tempfile::tempdir().unwrap();
        let mut blocks = chain(40_001, 70_000, 997, 100, &[60_000, 66_000]);
        let k = 15; // the catch-up starts at block 115, position 54,956
        let start = 40_001 + 997 * k as u64;
        let mut temp = new_store(&dir2, start, 99 + k as u32);
        let mut late: Vec<BlockOut> = blocks.drain(k..).collect();
        for b in &mut late {
            for n in &mut b.notes {
                n.account = 1;
            }
        }
        assert_eq!(temp.apply(late).unwrap(), None);
        assert!(temp.notes.iter().find(|n| n.position == 60_000).unwrap().path.is_some(), "shard 0 completed");

        assert_eq!(main.merge_account(&temp, 1).unwrap(), 2);
        assert_eq!(main.merge_account(&temp, 1).unwrap(), 0, "merging twice adds nothing");
        assert_eq!(main.notes.len(), 3);
        check_witnesses(&main, 70_000);
        // And after a reload from disk.
        drop(main);
        let main = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert_eq!(main.notes.iter().filter(|n| n.account == 1).count(), 2);
        check_witnesses(&main, 70_000);

        // A catch-up that ended on another block is refused.
        let dir3 = tempfile::tempdir().unwrap();
        let mut short = new_store(&dir3, start, 99 + k as u32);
        short.apply(chain(start, 60_000, 997, 100 + k as u32, &[])).unwrap();
        let mut main = main;
        assert!(main.merge_account(&short, 1).is_err());
    }

    /// An account joins with its caught-up notes in one write: a failure (or
    /// crash) while saving them leaves no account behind on disk, which a
    /// restart would take as joined and never scan the past of.
    #[test]
    fn an_account_joins_with_its_notes_or_not_at_all() {
        let row = |id: u32| AccountRow {
            id,
            name: Some(format!("wallet/{id}")),
            ufvk: format!("key {id}"),
            birthday: 100,
            seed_fingerprint: None,
            zip32_index: None,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lean.sqlite");
        let mut main = new_store(&dir, 40_001, 99);
        main.add_account(row(0)).unwrap();
        assert_eq!(main.apply(chain(40_001, 50_000, 997, 100, &[45_000])).unwrap(), None);
        main.persist().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let mut temp = new_store(&dir2, 40_001, 99);
        let mut theirs = chain(40_001, 50_000, 997, 100, &[48_000, 49_000]);
        theirs.iter_mut().flat_map(|b| &mut b.notes).for_each(|n| n.account = 1);
        assert_eq!(temp.apply(theirs).unwrap(), None);

        // Saving the merged notes fails, as a crash there would stop.
        main.conn
            .execute_batch("CREATE TRIGGER crash BEFORE INSERT ON notes BEGIN SELECT RAISE(ABORT, 'crash'); END")
            .unwrap();
        assert!(main.add_merged_account(row(1), &temp).is_err());
        assert_eq!(main.account_of("wallet/1"), None, "not added in memory");
        assert_eq!(main.notes.len(), 1);
        let reopened = Store::open(&path).unwrap();
        assert_eq!(reopened.account_of("wallet/1"), None, "no account without its notes on disk");
        drop(reopened);

        main.conn.execute_batch("DROP TRIGGER crash").unwrap();
        assert_eq!(main.add_merged_account(row(1), &temp).unwrap(), 2);
        assert!(main.add_merged_account(row(1), &temp).is_err(), "added once");
        drop(main);
        let main = Store::open(&path).unwrap();
        assert_eq!(main.account_of("wallet/1"), Some(1));
        assert_eq!(main.notes.iter().filter(|n| n.account == 1).count(), 2);
    }

    #[test]
    fn an_account_with_an_older_birthday_joins_a_store_started_mid_shard() {
        // The store started at position 54,956 of shard 0. The joining account's
        // birthday is earlier: its note at 50,000 sits before the store's first
        // leaf, in the same shard, which completes only after the merge.
        let dir = tempfile::tempdir().unwrap();
        let k = 15;
        let start = 40_001 + 997 * k as u64;
        let mut main = new_store(&dir, start, 99 + k as u32);
        let mut before = chain(40_001, 70_000, 997, 100, &[60_000, 66_000]);
        let after = before.split_off(20);
        assert_eq!(main.apply(before.split_off(k)).unwrap(), None);

        let dir2 = tempfile::tempdir().unwrap();
        let mut temp = new_store(&dir2, 40_001, 99);
        let mut theirs = chain(40_001, 70_000, 997, 100, &[50_000]);
        theirs.truncate(20);
        for b in &mut theirs {
            for n in &mut b.notes {
                n.account = 1;
            }
        }
        assert_eq!(temp.apply(theirs).unwrap(), None);
        assert_eq!(main.merge_account(&temp, 1).unwrap(), 1);
        assert_eq!(main.shards[0].start, 40_000, "the fuller copy of the shard is taken");
        // Completing the shard now hashes a path for the merged note too.
        assert_eq!(main.apply(after).unwrap(), None);
        assert!(main.notes.iter().all(|n| n.position >= 65_536 || n.path.is_some()));
        check_witnesses(&main, 70_000);
        main.persist().unwrap();
        drop(main);
        check_witnesses(&Store::open(&dir.path().join("lean.sqlite")).unwrap(), 70_000);
    }

    #[test]
    fn shielded_coinbase_waits_100_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        let mut n = note(5, 100);
        n.coinbase = true;
        s.notes.push(n);
        assert_eq!(s.spendable(150).count(), 0);
        assert_eq!(s.spendable(199).count(), 0);
        assert_eq!(s.spendable(200).count(), 1);
        s.notes[0].coinbase = false;
        assert_eq!(s.spendable(150).count(), 1);
        // The flag survives a save and reload.
        s.notes[0].coinbase = true;
        s.rewrite_notes = true;
        s.persist().unwrap();
        drop(s);
        assert!(Store::open(&dir.path().join("lean.sqlite")).unwrap().notes[0].coinbase);
    }

    #[test]
    fn shards_without_notes_are_not_hashed() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 40_001, 99);
        s.apply(chain(40_001, 70_000, 997, 100, &[69_000])).unwrap();
        assert_eq!((s.stats.shards_completed, s.stats.shards_hashed), (1, 0));
        check_witnesses(&s, 70_000);
    }

    #[test]
    fn rewind_across_a_shard_boundary_then_rescan_is_identical() {
        let dir = tempfile::tempdir().unwrap();
        let notes = [50_000, 65_000, 66_000, 69_500];
        let mut s = new_store(&dir, 40_001, 99);
        let blocks = chain(40_001, 70_000, 997, 100, &notes);
        // The block that completes shard 0, and a fork point 3 blocks before it.
        let boundary = blocks.iter().find(|b| b.sizes[0] >= 65_536).unwrap().height;
        s.apply(blocks).unwrap();
        // A spend of the first note after the fork, which the rewind must undo.
        s.notes[0].spent = Some((boundary + 1, leaf(9)));
        // It is our own send: un-mined by the reorg, it must hold the note again.
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix, mined_height)
                 VALUES (?1, x'00', ?2, ?3, 10000, 0, 0, ?2)",
                rusqlite::params![&leaf(9)[..], boundary + 1, boundary + 40],
            )
            .unwrap();
        s.persist().unwrap();
        let reference = {
            let mut r = s.snapshot();
            r.0[0].spent = None;
            r.0[0].pending = Some((leaf(9), boundary + 40));
            r
        };

        let fork = boundary - 3;
        s.rewind(fork).unwrap();
        assert!(s.notes.iter().all(|n| n.path.is_none() && n.height <= fork && n.spent.is_none()));
        assert_eq!(s.notes[0].pending, Some((leaf(9), boundary + 40)), "our un-mined send holds its input");
        assert!(s.spendable(fork + 1).all(|n| n.position != s.notes[0].position));
        assert_eq!(s.shards[0].shard(), 0, "the completed shard is restored");
        s.persist().unwrap();
        let tip = s.scanned_height().unwrap();
        assert_eq!(tip, fork);
        let first = s.shards[0].end();
        s.apply(chain(first, 70_000, 997, fork + 1, &notes)).unwrap();
        s.persist().unwrap();
        assert_eq!(s.snapshot(), reference);
        check_witnesses(&s, 70_000);

        // And what was persisted reloads to the same state.
        drop(s);
        let reloaded = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        assert_eq!(reloaded.snapshot(), reference);
    }

    /// The SDK-facing witness tree must give the same roots and witnesses as
    /// a reference tree, at the tip and at an older checkpoint.
    fn check_sdk_tree(s: Store, notes: &[u64], total: u64, older: Option<(u32, u64)>) {
        use incrementalmerkletree::Position;
        let tip = zcash_protocol::consensus::BlockHeight::from_u32(s.scanned_height().unwrap());
        let mut s = s;
        let db = crate::lean_db::LeanDb::new(&mut s, Network::TestNetwork);
        let tree = db.tree::<sapling::Node>(Pool::Sapling).unwrap();
        let anchor = frontier_of(total).root();
        assert_eq!(tree.root_at_checkpoint_id(&tip).unwrap(), Some(anchor));
        for &n in notes {
            let w = tree.witness_at_checkpoint_id(Position::from(n), &tip).unwrap().expect("witness");
            assert_eq!(w.root(read(&leaf(n)).unwrap()), anchor, "note {n}");
        }
        if let Some((h, size)) = older {
            let h = zcash_protocol::consensus::BlockHeight::from_u32(h);
            assert_eq!(tree.root_at_checkpoint_id(&h).unwrap(), Some(frontier_of(size).root()));
        }
    }

    #[test]
    fn sdk_tree_with_a_recently_completed_shard() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 40_001, 99);
        let notes = [50_000, 65_535, 65_536, 69_000];
        s.apply(chain(40_001, 70_000, 997, 100, &notes)).unwrap();
        assert_eq!(s.retired[0].len(), 1, "shard 0 is still held");
        let older = s.blocks[s.blocks.len() - 4].clone();
        check_sdk_tree(s, &notes, 70_000, Some((older.0, older.2[0])));
    }

    #[test]
    fn sdk_tree_with_stored_paths_and_node_roots() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 40_001, 99);
        let notes = [50_000, 65_535, 66_500];
        s.apply(chain(40_001, 66_000, 997, 100, &notes)).unwrap();
        let next = s.scanned_height().unwrap() + 1;
        s.apply(chain(66_000, 70_000, 10, next, &notes)).unwrap();
        assert!(s.retired[0].is_empty(), "shard 0 has aged out");
        // The node's root for shard 0.
        let shard0: Vec<sapling::Node> = (0..SHARD_SIZE).map(|i| read(&leaf(i)).unwrap()).collect();
        s.node_roots[0] = vec![to_bytes(&Layers::build(0, shard0, vec![], 0, SHARD_HEIGHT).unwrap().root())];
        check_sdk_tree(s, &notes, 70_000, None);
    }

    /// Witnesses at a past snapshot verify against a reference tree of the
    /// snapshot's size, for the notes held then (one spent later included,
    /// one spent before, one received after and another account's left out).
    fn check_snapshot(mut s: Store, snapshot: (u32, u64)) {
        let (height, size) = snapshot;
        let held: Vec<u64> = s
            .notes
            .iter()
            .filter(|n| n.account == 0 && n.height <= height && n.spent.is_none_or(|(h, _)| h > height))
            .map(|n| n.position)
            .collect();
        assert!(!held.is_empty());
        let db = crate::lean_db::LeanDb::new(&mut s, Network::TestNetwork);
        let (got, root) = db.pool_snapshot_witnesses::<sapling::Node>(Pool::Sapling, 0, height, size).unwrap();
        let anchor = frontier_of(size).root();
        assert_eq!(root, anchor);
        let mut positions: Vec<u64> = got.iter().map(|(n, _)| n.position).collect();
        positions.sort_unstable();
        assert_eq!(positions, held);
        for (n, w) in got {
            assert_eq!(w.root(read(&leaf(n.position)).unwrap()), anchor, "note {}", n.position);
        }
    }

    #[test]
    fn snapshot_witnesses_in_held_shards() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 40_001, 99);
        let notes = [50_000, 65_535, 65_536, 69_000];
        s.apply(chain(40_001, 70_000, 997, 100, &notes)).unwrap();
        // A snapshot past note 65_536 and before note 69_000.
        let snap = s.blocks.iter().find(|b| b.2[0] > 66_000).unwrap().clone();
        let (height, size) = (snap.0, snap.2[0]);
        assert!(size <= 69_000);
        // Spent after the snapshot: still held then. Spent at it: not.
        let i = s.notes.iter().position(|n| n.position == 50_000).unwrap();
        s.notes[i].spent = Some((height + 1, leaf(1)));
        let j = s.notes.iter().position(|n| n.position == 65_535).unwrap();
        s.notes[j].spent = Some((height, leaf(2)));
        assert!(s.notes.iter().any(|n| n.height > height), "a note after the snapshot is left out");
        check_snapshot(s, (height, size));
    }

    #[test]
    fn snapshot_witnesses_with_stored_paths_and_node_roots() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 40_001, 99);
        let notes = [50_000, 65_535, 66_500];
        s.apply(chain(40_001, 66_000, 997, 100, &notes)).unwrap();
        let next = s.scanned_height().unwrap() + 1;
        s.apply(chain(66_000, 70_000, 10, next, &notes)).unwrap();
        assert!(s.retired[0].is_empty(), "shard 0 has aged out");
        let shard0: Vec<sapling::Node> = (0..SHARD_SIZE).map(|i| read(&leaf(i)).unwrap()).collect();
        s.node_roots[0] = vec![to_bytes(&Layers::build(0, shard0, vec![], 0, SHARD_HEIGHT).unwrap().root())];
        let snap = s.blocks[s.blocks.len() - 50].clone();
        // A note of shard 0, spent after the snapshot, keeps its stored path.
        let i = s.notes.iter().position(|n| n.position == 50_000).unwrap();
        s.notes[i].spent = Some((snap.0 + 1, leaf(3)));
        check_snapshot(s, (snap.0, snap.2[0]));
    }

    #[test]
    fn a_snapshot_below_the_held_commitments_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 40_001, 99);
        s.apply(chain(40_001, 70_000, 997, 100, &[50_000])).unwrap();
        let db = crate::lean_db::LeanDb::new(&mut s, Network::TestNetwork);
        assert!(db.pool_snapshot_witnesses::<sapling::Node>(Pool::Sapling, 0, 99, 39_000).is_err());
    }

    #[test]
    fn a_block_that_does_not_connect_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        let mut blocks = chain(10, 100, 10, 100, &[]);
        blocks[5].prev_hash = vec![7; 32];
        assert_eq!(s.apply(blocks).unwrap(), Some(105));
        assert_eq!(s.scanned_height(), Some(104));
    }

    /// A rewind's history, its sends un-mined and its blocks are one write: a
    /// failure (or crash) while saving leaves the store as it was, on disk and
    /// in memory; once it returns, it is on disk without another persist.
    #[test]
    fn a_rewind_is_saved_with_its_history_in_one_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lean.sqlite");
        let mut s = new_store(&dir, 10, 99);
        s.apply(chain(10, 2_000, 10, 100, &[500])).unwrap();
        let (tip, fork) = (s.scanned_height().unwrap(), 250);
        // Our send mined above the fork, spending the note, and its history.
        s.notes[0].spent = Some((fork + 5, leaf(9)));
        s.conn
            .execute_batch(&format!(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix, mined_height)
                   VALUES (x'{t}', x'00', {h}, {e}, 10000, 0, 0, {h});
                 INSERT INTO txs(txid, height, coinbase, expiry, raw) VALUES (x'{o}', {h}, 0, 0, x'');
                 INSERT INTO meta(key, value) VALUES ('hist_height', {tip});",
                t = hex::encode(leaf(9)),
                o = hex::encode([7u8; 32]),
                h = fork + 5,
                e = fork + 40,
            ))
            .unwrap();
        s.persist().unwrap();
        let on_disk = |path: &Path| {
            let c = rusqlite::Connection::open(path).unwrap();
            let q = |sql: &str| c.query_row(sql, [], |r| r.get::<_, Option<u32>>(0)).unwrap();
            (
                q("SELECT max(height) FROM blocks"),
                q("SELECT mined_height FROM sent_txs"),
                q("SELECT count(*) FROM txs"),
                q("SELECT value FROM meta WHERE key = 'hist_height'"),
            )
        };
        let before = (Some(tip), Some(fork + 5), Some(1), Some(tip));
        assert_eq!(on_disk(&path), before);

        // Saving the blocks fails, as a crash there would stop.
        s.conn
            .execute_batch("CREATE TRIGGER crash BEFORE DELETE ON blocks BEGIN SELECT RAISE(ABORT, 'crash'); END")
            .unwrap();
        assert!(s.rewind(fork).is_err());
        assert_eq!(on_disk(&path), before, "nothing of the rewind was written");
        assert_eq!(s.scanned_height(), Some(tip), "memory is back to what is on disk");
        assert_eq!(s.notes[0].spent, Some((fork + 5, leaf(9))));

        s.conn.execute_batch("DROP TRIGGER crash").unwrap();
        // Coin listings made above the fork no longer count as made there.
        s.record_checked_at("utxos_checked_at", tip).unwrap();
        s.record_checked_at("pq_checked_at", fork - 3).unwrap();
        (s.utxos_checked_at, s.pq_checked_at) = (Some(tip), Some(fork - 3));
        s.rewind(fork).unwrap();
        assert_eq!((s.utxos_checked_at, s.pq_checked_at), (Some(fork), Some(fork - 3)));
        drop(s);
        assert_eq!(on_disk(&path), (Some(fork), None, Some(0), Some(fork)), "all of it on disk");
        let s = Store::open(&path).unwrap();
        assert_eq!(s.notes[0].pending, Some((leaf(9), fork + 40)), "our un-mined send holds its input");
        assert_eq!((s.utxos_checked_at, s.pq_checked_at), (Some(fork), Some(fork - 3)), "saved with the rewind");
    }

    /// Notes received above a reorg's fork, held by an unsigned PCZT and by a
    /// send of ours, are held as soon as they are scanned again, also when the
    /// block they come back in is scanned later than the first.
    #[test]
    fn notes_scanned_again_after_a_reorg_are_still_held() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        let blocks = || chain(10, 2_000, 10, 100, &[1_900, 1_950]);
        s.apply(blocks()).unwrap();
        let tip = s.scanned_height().unwrap();
        let (pczt, send, expiry) = (leaf(9), leaf(8), tip + 40);
        let nf = (Pool::Sapling, s.notes[0].nf);
        crate::lean_m::put_pczt(&s.conn, &pczt, expiry, &[nf], &[]).unwrap();
        let nf = (Pool::Sapling, s.notes[1].nf);
        record(&mut s, send, expiry, nf);
        s.set_note_pending(0, Some((pczt, expiry)));
        s.persist().unwrap();
        let fork = s.notes[0].height - 5;
        s.rewind(fork).unwrap();
        assert!(s.notes.is_empty());
        let mut again: Vec<BlockOut> = blocks().into_iter().filter(|b| b.height > fork).collect();
        let rest = again.split_off(2);
        for batch in [again, rest] {
            s.apply(batch).unwrap();
            s.rehold_notes().unwrap();
            s.rehold_inputs().unwrap();
            s.persist().unwrap();
            s.reload().unwrap();
        }
        let held: Vec<_> = s.notes.iter().map(|n| n.pending).collect();
        assert_eq!(held, [Some((pczt, expiry)), Some((send, expiry))]);
    }

    type ShardRow = (u8, u32, i64, Option<u32>, Vec<u8>, Vec<u8>);

    /// The rows of `shards`, as 0.6.4 reads them.
    fn legacy_shards(c: &rusqlite::Connection) -> Vec<ShardRow> {
        c.prepare("SELECT pool, slot, start, completed_at, ommers, leaves FROM shards ORDER BY pool, slot")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    /// What is on disk is what is in memory after every save, whatever mix of
    /// batches, shards completed and rewinds came before; read by this
    /// version and, through the `shards` view, by 0.6.4. Then 0.6.4 writes
    /// its way and this version goes on from it.
    #[test]
    fn saves_of_only_what_changed_give_the_same_store() {
        let mut seed = 7u64;
        let mut rnd = |n: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % n
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lean.sqlite");
        let mut s = new_store(&dir, 64_000, 99);
        let mut completed = 0;
        for step in 0..60 {
            if step % 7 == 6 {
                let back = 1 + rnd(8) as u32;
                let to = (s.scanned_height().unwrap() - back).max(s.blocks[0].0);
                s.rewind(to).unwrap();
            }
            let (first, h) = (s.shards[0].end(), s.scanned_height().unwrap() + 1);
            let end = first + [1, 5, 127, 128, 129, 700][rnd(6) as usize];
            s.apply(chain(first, end, 1 + rnd(90), h, &[first])).unwrap();
            completed = completed.max(s.stats.shards_completed);
            s.persist().unwrap();
            let on_disk = Store::open(&path).unwrap();
            assert!(on_disk.snapshot() == s.snapshot(), "step {step}");
            let rows = legacy_shards(&s.conn);
            assert_eq!(rows.len(), 3 + s.retired[0].len());
            assert!(rows[0].5 == s.shards[0].leaves.concat(), "step {step}: as 0.6.4 reads it");
            if step % 20 == 19 {
                let tail = |s: &Store| -> i64 {
                    s.conn.query_row("SELECT count(*) FROM shard_tail", [], |r| r.get(0)).unwrap()
                };
                assert!(tail(&s) > 0);
                let tx = s.conn.unchecked_transaction().unwrap();
                tx.execute("DELETE FROM shards", []).unwrap();
                for r in &rows {
                    tx.execute(
                        "INSERT INTO shards(pool, slot, start, completed_at, ommers, leaves) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        rusqlite::params![r.0, r.1, r.2, r.3, r.4, r.5],
                    )
                    .unwrap();
                }
                tx.commit().unwrap();
                assert_eq!(tail(&s), 0);
                assert!(legacy_shards(&s.conn) == rows);
                let before = s.snapshot();
                s.reload().unwrap();
                assert!(s.snapshot() == before, "as 0.6.4 wrote it");
            }
        }
        assert!(completed > 0, "a shard was completed");
    }

    /// A store of 0.6.4 (`shards` a table) opens as it was.
    #[test]
    fn a_store_from_before_the_tail_opens_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        s.apply(chain(10, 2_000, 10, 100, &[500])).unwrap();
        s.persist().unwrap();
        s.apply(chain(2_000, 2_300, 10, s.scanned_height().unwrap() + 1, &[])).unwrap();
        s.persist().unwrap();
        s.conn
            .execute_batch(
                "CREATE TABLE old AS SELECT * FROM shards; DROP VIEW shards; DROP TABLE shard_base; DROP TABLE shard_tail;
                 CREATE TABLE shards(
                   pool INTEGER NOT NULL, slot INTEGER NOT NULL, start INTEGER NOT NULL,
                   completed_at INTEGER, ommers BLOB NOT NULL, leaves BLOB NOT NULL, PRIMARY KEY(pool, slot));
                 INSERT INTO shards SELECT * FROM old; DROP TABLE old;",
            )
            .unwrap();
        let before = s.snapshot();
        s.reload().unwrap();
        assert!(s.snapshot() == before);
        s.rewind(s.scanned_height().unwrap() - 5).unwrap();
        s.reload().unwrap();
        assert_eq!(s.shards[0].end(), 2_250);
    }

    /// A save that fails leaves the disk as it was, and the next one writes
    /// all of it.
    #[test]
    fn a_failed_save_is_written_by_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lean.sqlite");
        let mut s = new_store(&dir, 10, 99);
        s.apply(chain(10, 500, 10, 100, &[])).unwrap();
        s.persist().unwrap();
        let before = s.snapshot();
        s.apply(chain(500, 900, 10, s.scanned_height().unwrap() + 1, &[])).unwrap();
        s.conn
            .execute_batch(
                "CREATE TRIGGER full BEFORE INSERT ON shard_tail BEGIN SELECT RAISE(ABORT, 'disk full'); END",
            )
            .unwrap();
        s.persist().unwrap_err();
        assert!(Store::open(&path).unwrap().snapshot() == before);
        s.conn.execute_batch("DROP TRIGGER full").unwrap();
        s.persist().unwrap();
        assert!(Store::open(&path).unwrap().snapshot() == s.snapshot());
    }

    /// A batch that stops at a block that does not connect was not saved: the
    /// rewind keeps its first blocks, with the notes in them held.
    #[test]
    fn the_kept_part_of_a_batch_that_does_not_connect_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        let (pczt, expiry) = (leaf(9), 200);
        crate::lean_m::put_pczt(&s.conn, &pczt, expiry, &[(Pool::Sapling, note(15, 0).nf)], &[]).unwrap();
        let mut blocks = chain(10, 300, 10, 100, &[15]);
        blocks[20].prev_hash = vec![7; 32];
        assert_eq!(s.apply(blocks).unwrap(), Some(120));
        s.rewind(110).unwrap();
        assert_eq!(s.notes[0].pending, Some((pczt, expiry)));
        s.reload().unwrap();
        assert_eq!(s.notes[0].pending, Some((pczt, expiry)), "on disk");
    }

    /// A PCZT's note that a mined transaction spent, another one or the PCZT
    /// itself sent elsewhere, is the PCZT's again once a reorg undoes that.
    #[test]
    fn a_note_a_reorg_unspends_is_held_by_its_pczt_again() {
        for own in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let mut s = new_store(&dir, 10, 99);
            s.apply(chain(10, 100, 10, 100, &[15])).unwrap();
            let (pczt, expiry) = (leaf(9), 200);
            let nf = (Pool::Sapling, s.notes[0].nf);
            crate::lean_m::put_pczt(&s.conn, &pczt, expiry, &[nf], &[]).unwrap();
            assert_eq!(s.rehold_inputs().unwrap(), 1);
            let fork = s.scanned_height().unwrap();
            let mut next = chain(100, 120, 10, fork + 1, &[]);
            next[1].spends.push((nf.0, nf.1, if own { pczt } else { leaf(8) }));
            s.apply(next).unwrap();
            s.persist().unwrap();
            assert!(s.notes[0].spent.is_some() && s.notes[0].pending.is_none());
            s.rewind(fork).unwrap();
            assert_eq!((s.notes[0].spent, s.notes[0].pending), (None, Some((pczt, expiry))));
        }
    }

    /// An unsigned PCZT expires, another transaction takes its note, then the
    /// chain gets shorter and the PCZT can be mined again: the note is not
    /// free, neither with the other one there nor once it is gone.
    #[test]
    fn an_expired_pczt_holds_its_note_again_on_a_shorter_chain() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        s.apply(chain(10, 100, 10, 100, &[15])).unwrap();
        s.persist().unwrap();
        let (pczt, expiry, other) = (leaf(9), 112, (leaf(8), 150));
        let nf = (Pool::Sapling, s.notes[0].nf);
        crate::lean_m::put_pczt(&s.conn, &pczt, expiry, &[nf], &[]).unwrap();
        s.rehold_inputs().unwrap();
        let none = std::collections::HashSet::new();
        let free = |s: &Store| s.spendable(s.verified_tip() + 1).count() == 1;
        assert!(!free(&s));
        s.apply(chain(100, 160, 10, s.scanned_height().unwrap() + 1, &[])).unwrap();
        assert!(s.scanned_height().unwrap() > expiry);
        s.persist().unwrap();
        s.drop_gone(&none, &none).unwrap();
        assert!(free(&s), "expired");
        s.mempool_nfs.insert(nf, other);
        s.hold_mempool_spends().unwrap();
        assert_eq!(s.notes[0].pending, Some(other));
        s.rewind(expiry - 1).unwrap();
        assert_eq!(s.notes[0].pending, Some((pczt, expiry)));
        s.reload().unwrap();
        assert!(!free(&s));
        // Taken by a send of ours instead: that one keeps it, and gives it
        // back when it is dropped.
        s.set_note_pending(0, Some(other));
        s.conn
            .execute(
                "INSERT INTO sent_txs(txid, raw, target_height, expiry_height, fee_zat, account, created_unix)
                 VALUES (?1, x'00', 100, 150, 0, 0, 0)",
                [&other.0[..]],
            )
            .unwrap();
        assert_eq!(s.rehold_inputs().unwrap(), 0);
        assert_eq!(s.notes[0].pending, Some(other));
        s.release_holds(other.0, true).unwrap();
        assert_eq!(s.notes[0].pending, Some((pczt, expiry)));
        // Abandoned: nothing left to hold it.
        s.release_holds(pczt, false).unwrap();
        s.reload().unwrap();
        assert!(free(&s));
        let left: i64 = s.conn.query_row("SELECT count(*) FROM tx_inputs", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0);
    }

    fn record(s: &mut Store, txid: Bytes32, expiry: u32, nf: (Pool, Bytes32)) {
        s.record_sent(txid, &[0], 100, expiry, 0, 0, &[nf], &[]).unwrap();
    }

    /// A send expires and an unsigned PCZT takes its note. On a shorter chain
    /// both can be mined: once the PCZT is abandoned the send holds the note.
    #[test]
    fn an_abandoned_pczt_leaves_its_note_to_a_send_mineable_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        s.apply(chain(10, 100, 10, 100, &[15])).unwrap();
        s.persist().unwrap();
        let nf = (Pool::Sapling, s.notes[0].nf);
        let (send, pczt) = ((leaf(8), 110), (leaf(9), 150));
        record(&mut s, send.0, send.1, nf);
        s.apply(chain(100, 160, 10, s.scanned_height().unwrap() + 1, &[])).unwrap();
        s.persist().unwrap();
        crate::lean_m::put_pczt(&s.conn, &pczt.0, pczt.1, &[nf], &[]).unwrap();
        s.rehold_inputs().unwrap();
        assert_eq!(s.notes[0].pending, Some(pczt));
        s.rewind(108).unwrap();
        assert_eq!(s.notes[0].pending, Some(pczt), "not moved between two of ours");
        s.release_holds(pczt.0, false).unwrap();
        assert_eq!(s.notes[0].pending, Some(send));
        s.reload().unwrap();
        assert_eq!(s.notes[0].pending, Some(send), "in the same write");
    }

    /// Another transaction spent the note of our send in a block; a reorg
    /// removes that block and the one the note came in. The note is the
    /// send's as soon as it is scanned again.
    #[test]
    fn a_send_holds_its_note_again_after_a_reorg_undoes_a_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        let blocks = || chain(10, 100, 10, 100, &[75]);
        s.apply(blocks()).unwrap();
        s.persist().unwrap();
        let nf = (Pool::Sapling, s.notes[0].nf);
        record(&mut s, leaf(8), 150, nf);
        let mut next = chain(100, 110, 10, s.scanned_height().unwrap() + 1, &[]);
        next[0].spends.push((nf.0, nf.1, leaf(7)));
        s.apply(next).unwrap();
        s.persist().unwrap();
        s.rewind(103).unwrap();
        assert!(s.notes.is_empty());
        s.apply(blocks().into_iter().filter(|b| b.height > 103).collect()).unwrap();
        s.rehold_inputs().unwrap();
        assert_eq!(s.notes[0].pending, Some((leaf(8), 150)));
        // Mined for good, or expired by the reorg window: forgotten.
        let rows = |s: &Store| -> i64 { s.conn.query_row("SELECT count(*) FROM tx_inputs", [], |r| r.get(0)).unwrap() };
        assert_eq!(rows(&s), 1);
        let last = s.scanned_height().unwrap();
        let mut next = chain(100, 1_600, 10, last + 1, &[]);
        next[0].spends.push((nf.0, nf.1, leaf(8)));
        let rest = next.split_off(REORG_DEPTH as usize);
        s.apply(next).unwrap();
        s.persist().unwrap();
        s.prune_inputs().unwrap();
        assert_eq!(rows(&s), 1);
        s.apply(rest).unwrap();
        s.persist().unwrap();
        s.prune_inputs().unwrap();
        assert_eq!(rows(&s), 0);
    }

    /// The node (another one, say) reports a lower tip on the same chain:
    /// nothing is rewound, but a PCZT that had expired can be mined again.
    #[test]
    fn a_lower_tip_gives_an_expired_pczt_its_note_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        s.apply(chain(10, 200, 10, 100, &[15])).unwrap();
        s.set_chain_tip(118).unwrap();
        s.persist().unwrap();
        let nf = (Pool::Sapling, s.notes[0].nf);
        crate::lean_m::put_pczt(&s.conn, &leaf(9), 110, &[nf], &[]).unwrap();
        s.set_chain_tip(112).unwrap();
        assert_eq!(s.notes[0].pending, None);
        s.set_chain_tip(108).unwrap();
        assert_eq!(s.notes[0].pending, Some((leaf(9), 110)));
    }

    /// What a transaction spends is forgotten only with a height that is
    /// saved: a stop before that leaves the height, and the record, as before.
    #[test]
    fn a_batch_that_is_not_saved_forgets_no_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        s.apply(chain(10, 100, 10, 100, &[15])).unwrap();
        s.persist().unwrap();
        let nf = (Pool::Sapling, s.notes[0].nf);
        record(&mut s, leaf(8), 110, nf);
        s.apply(chain(100, 2_600, 10, s.scanned_height().unwrap() + 1, &[])).unwrap();
        assert!(s.scanned_height().unwrap() > 110 + REORG_DEPTH);
        s.rehold_inputs().unwrap();
        s.reload().unwrap();
        assert_eq!(s.notes[0].pending, Some((leaf(8), 110)));
        let rows: i64 = s.conn.query_row("SELECT count(*) FROM tx_inputs", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 1);
    }

    /// A tip whose holds cannot be saved is not taken over: the pass fails,
    /// and the next one tries again.
    #[test]
    fn a_tip_whose_holds_cannot_be_saved_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        s.apply(chain(10, 200, 10, 100, &[15])).unwrap();
        s.set_chain_tip(118).unwrap();
        s.persist().unwrap();
        let nf = (Pool::Sapling, s.notes[0].nf);
        crate::lean_m::put_pczt(&s.conn, &leaf(9), 110, &[nf], &[]).unwrap();
        s.conn
            .execute_batch("CREATE TRIGGER full BEFORE UPDATE ON notes BEGIN SELECT RAISE(ABORT, 'full'); END")
            .unwrap();
        s.set_chain_tip(108).unwrap_err();
        assert_eq!((s.chain_tip, s.notes[0].pending), (Some(118), None));
        s.conn.execute_batch("DROP TRIGGER full").unwrap();
        s.set_chain_tip(108).unwrap();
        assert_eq!(s.notes[0].pending, Some((leaf(9), 110)));
    }

    /// Of two sends spending one note, the later one takes it over as soon as
    /// the node's tip passes the expiry of the first, also with no new block.
    #[test]
    fn a_higher_tip_moves_a_note_to_the_send_still_mineable() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        s.apply(chain(10, 200, 10, 100, &[15])).unwrap();
        s.set_chain_tip(108).unwrap();
        s.persist().unwrap();
        let nf = (Pool::Sapling, s.notes[0].nf);
        record(&mut s, leaf(9), 150, nf);
        record(&mut s, leaf(8), 110, nf);
        assert_eq!(s.notes[0].pending, Some((leaf(8), 110)));
        s.set_chain_tip(112).unwrap();
        assert_eq!(s.notes[0].pending, Some((leaf(9), 150)));
    }

    /// Nothing of a removed account is left for one that gets its id.
    #[test]
    fn a_removed_account_leaves_no_sends_or_holds() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        s.add_account(AccountRow {
            id: 0,
            name: None,
            ufvk: String::new(),
            birthday: 1,
            seed_fingerprint: None,
            zip32_index: None,
        })
        .unwrap();
        s.apply(chain(10, 100, 10, 100, &[15, 25])).unwrap();
        s.persist().unwrap();
        let nf = |s: &Store, i: usize| (Pool::Sapling, s.notes[i].nf);
        let (sent, unsigned) = (nf(&s, 0), nf(&s, 1));
        s.record_sent(leaf(8), &[0], 100, 0, 0, 0, &[sent], &[(leaf(5), 0)]).unwrap();
        crate::lean_m::put_pczt(&s.conn, &leaf(9), 150, &[unsigned], &[]).unwrap();
        s.rehold_inputs().unwrap();
        s.persist().unwrap();
        s.remove_account(0).unwrap();
        for table in ["sent_txs", "tx_inputs", "pczt_holds", "held_outpoints", "held_nullifiers"] {
            let n: i64 = s.conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap();
            assert_eq!(n, 0, "{table}");
        }
    }

    /// A gap in one pool's stored tail leaves the other pools as they are.
    #[test]
    fn a_gap_in_one_pools_tail_does_not_cut_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        s.persist().unwrap();
        for pool in [Pool::Sapling, Pool::Orchard] {
            let start = s.shards[pool as usize].end() as i64;
            for i in 0..3 {
                s.conn
                    .execute(
                        "INSERT INTO shard_tail(pool, pos, leaves) VALUES (?1, ?2, ?3)",
                        rusqlite::params![pool as u8, start + i, &leaf(1)[..]],
                    )
                    .unwrap();
            }
        }
        let n = s.shards[1].leaves.len();
        s.conn.execute("DELETE FROM shard_tail WHERE pool = 0 AND pos = 11", []).unwrap();
        s.reload().unwrap();
        assert_eq!(s.shards[1].leaves.len(), n + 3);
        s.persist().unwrap();
        assert!(s.rewind(99).is_ok(), "what is there is enough for this one");
    }

    /// A PCZT made by 0.6.4 has no record of its inputs: it gets one from
    /// what it holds.
    #[test]
    fn a_pczt_from_before_its_inputs_were_recorded_keeps_its_hold_after_a_reorg() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        let blocks = || chain(10, 200, 10, 100, &[150]);
        s.apply(blocks()).unwrap();
        let (pczt, expiry) = (leaf(9), 200);
        s.conn
            .execute(
                "INSERT INTO pczt_holds(txid, expiry_height) VALUES (?1, ?2)",
                rusqlite::params![&pczt[..], expiry],
            )
            .unwrap();
        s.set_note_pending(0, Some((pczt, expiry)));
        s.persist().unwrap();
        s.reload().unwrap();
        let fork = s.notes[0].height - 1;
        s.rewind(fork).unwrap();
        s.apply(blocks().into_iter().filter(|b| b.height > fork).collect()).unwrap();
        s.rehold_inputs().unwrap();
        assert_eq!(s.notes[0].pending, Some((pczt, expiry)));
    }

    /// Saving a store that did not change writes nothing, and a block costs
    /// what it adds, not the leaves of the whole shard.
    #[test]
    fn a_save_writes_only_what_changed() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        let mut blocks = chain(10, 40_000, 100, 100, &[500]);
        let last = blocks.pop().unwrap();
        s.apply(blocks).unwrap();
        s.persist().unwrap();
        let wal = dir.path().join("lean.sqlite-wal");
        let written = |s: &mut Store| {
            s.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())).unwrap();
            s.persist().unwrap();
            std::fs::metadata(&wal).unwrap().len()
        };
        assert_eq!(written(&mut s), 0, "nothing changed");
        s.apply(vec![last]).unwrap();
        let n = written(&mut s);
        assert!(n > 0 && n < 100_000, "one block of 100 leaves wrote {n} bytes");
    }

    #[test]
    fn a_rewind_older_than_the_history_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = new_store(&dir, 10, 99);
        s.apply(chain(10, 2_000, 10, 100, &[])).unwrap();
        assert!(s.rewind(150).is_err());
        assert!(s.rewind(s.scanned_height().unwrap() - 50).is_ok());
    }
}

#[cfg(test)]
#[path = "lean_big.rs"]
pub(crate) mod big;
