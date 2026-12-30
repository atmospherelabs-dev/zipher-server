//! The SDK's wallet interfaces over the lean store.
//!
//! Proposals (`propose_transfer`, `propose_send_max_transfer`), PCZT creation
//! and storing sent transactions stay in the SDK: they carry the consensus and
//! privacy rules for Ironwood (cross-pool change, zero-value spends, padding,
//! ZIP 318 expiry). This module answers the SDK's questions from the lean
//! store. For witnesses it builds a small in-memory commitment tree from the
//! node's shard roots, our notes' stored paths and the current shard's
//! commitments, with a checkpoint at each of the last 100 blocks.
//!
//! Parts not built yet return [`LeanError::Unsupported`]: transparent funds,
//! memos and history, address generation and account creation through the SDK.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::num::NonZeroU32;

use crate::net::Network;
use incrementalmerkletree::{Address, Level, Position, Retention};
use orchard::tree::MerkleHashOrchard;
use secrecy::{ExposeSecret, SecretVec};
use shardtree::error::ShardTreeError;
use shardtree::store::memory::MemoryShardStore;
use shardtree::{LocatedTree, PrunableTree, RetentionFlags, ShardTree};
use subtle::ConditionallySelectable;
use zcash_client_backend::data_api::chain::{ChainState, CommitmentTreeRoot};
use zcash_client_backend::data_api::scanning::{ScanPriority, ScanRange};
use zcash_client_backend::data_api::wallet::{ConfirmationsPolicy, TargetHeight};
use zcash_client_backend::data_api::{
    Account, AccountBirthday, AccountMeta, AccountPurpose, AccountSource, AddressInfo, BlockMetadata,
    DecryptedTransaction, InputSource, NoteFilter, NullifierQuery, PoolMeta, ReceivedNotes, ReceivedTransactionOutput,
    SeedRelevance, SentTransaction, TargetValue, TransactionDataRequest, TransactionStatus, WalletCommitmentTrees,
    WalletRead, WalletSummary, WalletWrite, Zip32Derivation,
};
use zcash_client_backend::wallet::{Note, NoteId, ReceivedNote, WalletTransparentOutput};
use zcash_keys::address::UnifiedAddress;
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedIncomingViewingKey, UnifiedSpendingKey};
use zcash_primitives::block::BlockHash;
use zcash_primitives::merkle_tree::HashSer;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{BlockHeight, BranchId, Parameters};
use zcash_protocol::memo::Memo;
use zcash_protocol::{PoolType, ShieldedPool};
use zip32::{DiversifierIndex, Scope};

use zcash_client_backend::data_api::CoinbaseFilter;
use zcash_client_backend::wallet::TransparentAddressMetadata;
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::keys::NonHardenedChildIndex;

use crate::lean::{self, Bytes32, Pool, SHARD_HEIGHT, Store};
use crate::lean_h;
use crate::lean_t;
use crate::wallet::UfvkText as _;

#[derive(Debug, Clone)]
pub enum LeanError {
    Unsupported(&'static str),
    Other(String),
}

impl std::fmt::Display for LeanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LeanError::Unsupported(what) => write!(f, "the node store does not support {what} yet"),
            LeanError::Other(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for LeanError {}

impl From<anyhow::Error> for LeanError {
    fn from(e: anyhow::Error) -> Self {
        LeanError::Other(format!("{e:#}"))
    }
}
impl From<rusqlite::Error> for LeanError {
    fn from(e: rusqlite::Error) -> Self {
        LeanError::Other(e.to_string())
    }
}
impl From<std::io::Error> for LeanError {
    fn from(e: std::io::Error) -> Self {
        LeanError::Other(e.to_string())
    }
}

type R<T> = Result<T, LeanError>;

/// The anchor height of a transaction targeting `target` that needs `trusted`
/// confirmations: the chain tip (`target - 1`) less `trusted` blocks, as the
/// SDK store chooses it (`ConfirmationsPolicy::anchor_height`, and
/// `get_max_checkpointed_height`: "ZIP 218 measures anchor depth behind the
/// chain tip"). With the default policy that is three blocks below the tip, so
/// a reorg of up to three blocks leaves the anchor on the chain. Notes mined
/// above it are not selected (they are not in the anchor's tree).
pub(crate) fn anchor_height(target: u32, trusted: u32) -> u32 {
    target.saturating_sub(1).saturating_sub(trusted)
}

/// One of our unspent notes in a completed shard, with its stored path.
struct PathNote<'a> {
    position: u64,
    cm: &'a Bytes32,
    path: &'a [Bytes32],
}

/// The subtree at (`level`, `index`) holding `notes` (sorted by position, all
/// inside the subtree, at least one): our notes' leaves are marked, every
/// subtree without one of our notes is a single hash taken from the path of a
/// note beside it. Linear in notes × level, and it hashes nothing.
///
/// Each parent also carries its hash where one is known without hashing:
/// `known` for this subtree (the shard root from the node, or the hash a note
/// on the other side holds in its path), and for each child that has notes on
/// both sides. A subtree left without a hash is never a sibling on any of our
/// notes' paths, so witnesses and roots read stored hashes instead of
/// re-hashing every path in the shard on each send.
fn path_subtree<H: HashSer>(level: u8, index: u64, notes: &[PathNote<'_>], known: Option<H>) -> R<PrunableTree<H>> {
    let read = |b: &Bytes32| -> R<H> { Ok(H::read(&b[..])?) };
    if level == 0 {
        let [n] = notes else {
            return Err(LeanError::Other(format!("{} notes at leaf {index}", notes.len())));
        };
        return Ok(shardtree::Tree::leaf((read(n.cm)?, RetentionFlags::MARKED)));
    }
    let child = level - 1;
    let right_start = ((index << 1) | 1) << child;
    let split = notes.partition_point(|n| n.position < right_start);
    let (left, right) = notes.split_at(split);
    // A side without notes is the hash its neighbour's path holds at `child`.
    let side = |mine: &[PathNote<'_>], other: &[PathNote<'_>], i: u64| -> R<PrunableTree<H>> {
        if mine.is_empty() {
            let n = other.first().ok_or_else(|| LeanError::Other("empty path subtree".into()))?;
            Ok(shardtree::Tree::leaf((read(&n.path[child as usize])?, RetentionFlags::EPHEMERAL)))
        } else {
            // Its hash is what a note on the other side holds at `child`.
            let known = other.first().map(|n| read(&n.path[child as usize])).transpose()?;
            path_subtree::<H>(child, i, mine, known)
        }
    };
    Ok(shardtree::Tree::parent(
        known.map(std::sync::Arc::new),
        side(left, right, index << 1)?,
        side(right, left, (index << 1) | 1)?,
    ))
}

/// A witness tree kept between sends (see `LeanDb::with_tree`).
struct CachedTree<H: Clone + incrementalmerkletree::Hashable + PartialEq> {
    generation: u64,
    /// Tree size covered.
    at: u64,
    /// Last checkpoint.
    height: Option<u32>,
    tree: WitnessTree<H>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct LeanAccountId(pub u32);

impl ConditionallySelectable for LeanAccountId {
    fn conditional_select(a: &Self, b: &Self, choice: subtle::Choice) -> Self {
        LeanAccountId(u32::conditional_select(&a.0, &b.0, choice))
    }
}

/// A note's identity in the lean store: its pool and tree position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LeanNoteRef {
    pub pool: u8,
    pub position: u64,
}

impl std::fmt::Display for LeanNoteRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.pool, self.position)
    }
}

#[derive(Clone, Debug)]
pub struct LeanAccount {
    id: LeanAccountId,
    name: Option<String>,
    birthday: BlockHeight,
    source: AccountSource,
    ufvk: UnifiedFullViewingKey,
}

impl Account for LeanAccount {
    type AccountId = LeanAccountId;
    fn id(&self) -> LeanAccountId {
        self.id
    }
    fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
    fn birthday_height(&self) -> BlockHeight {
        self.birthday
    }
    fn source(&self) -> &AccountSource {
        &self.source
    }
    fn ufvk(&self) -> Option<&UnifiedFullViewingKey> {
        Some(&self.ufvk)
    }
    fn uivk(&self) -> UnifiedIncomingViewingKey {
        self.ufvk.to_unified_incoming_viewing_key()
    }
}

type WitnessTree<H> = ShardTree<MemoryShardStore<H, BlockHeight>, 32, 16>;

/// The SDK's view of a lean store, borrowed for one operation (the store
/// itself is shared by the sync task and RPCs behind a lock).
/// Notes held at a snapshot with their witnesses, and the snapshot tree's root.
pub type SnapshotWitnesses<H> = (Vec<(lean::Note, incrementalmerkletree::MerklePath<H, 32>)>, H);

pub struct LeanDb<'a> {
    pub store: &'a mut Store,
    pub network: Network,
    /// Notes proposals may not select, on top of the SDK's own exclusions
    /// (a payout dry run excludes what its earlier transactions selected).
    pub exclude: HashSet<LeanNoteRef>,
    /// When set, the only notes proposals may select (consolidation and
    /// sweeps spend exactly the notes they picked).
    pub only: Option<HashSet<LeanNoteRef>>,
    /// When set, the only transparent outputs (txid, index) proposals may
    /// spend (`z_mergetoaddress` with a `transparent_limit`).
    pub only_utxos: Option<HashSet<(Bytes32, u32)>>,
    /// Set when a selection needed more notes than any transaction under the
    /// size limit can spend (the proposal then fails at once; see
    /// [`proposal_err`]).
    too_many: std::cell::Cell<Option<TooMany>>,
}

/// A selection over the size limit: `needed` notes, when one transaction
/// can spend at most `cap`, which hold `cap_zat` (the largest).
#[derive(Clone, Copy, Debug)]
struct TooMany {
    needed: usize,
    cap: usize,
    cap_zat: u64,
}

/// Indices of notes (`masks[i]`: which transactions being replaced spend note
/// `i`, as bits) that together include an input of each of them, picked
/// greedily (the note covering the most uncovered ones, the earliest on a
/// tie). Empty when nothing is being replaced.
pub(crate) fn cover_first(masks: &[usize]) -> Vec<usize> {
    let mut uncovered = masks.iter().fold(0usize, |a, m| a | m);
    let mut out = vec![];
    while uncovered != 0 {
        let best = masks
            .iter()
            .enumerate()
            .filter(|(i, _)| !out.contains(i))
            .map(|(i, m)| (i, (m & uncovered).count_ones()))
            .filter(|(_, n)| *n > 0)
            .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0)));
        let Some((i, _)) = best else { break };
        uncovered &= !masks[i];
        out.push(i);
    }
    out
}

/// A proposal's error, or the size error when selection stopped because
/// one transaction cannot spend that many notes.
/// Shield `account`'s transparent funds (of `from`, or every address) to its
/// internal address; with `max_utxos` only the outputs one merge picks
/// (`merge_utxos`). Returns the proposal and the source addresses.
pub(crate) fn propose_shield(
    db: &mut LeanDb<'_>,
    account: u32,
    from: Option<Vec<TransparentAddress>>,
    filter: CoinbaseFilter,
    threshold: zcash_protocol::value::Zatoshis,
    max_utxos: Option<usize>,
) -> Result<
    (
        zcash_client_backend::proposal::Proposal<zcash_client_backend::fees::StandardFeeRule, Infallible>,
        Vec<TransparentAddress>,
    ),
    crate::send::SendError,
> {
    use crate::rpc::code;
    use crate::send::{SendError, classify};
    use zcash_client_backend::data_api::wallet::input_selection::GreedyInputSelector;
    use zcash_client_backend::data_api::wallet::propose_shielding;
    let network = db.network;
    let id = LeanAccountId(account);
    let change = crate::send::change_strategy();
    let saved = match max_utxos {
        None => db.only_utxos.clone(),
        Some(max) => {
            let (picked, _) = merge_utxos(db, account, from.as_deref(), filter, max)?;
            if picked.is_empty() {
                return Err(SendError::new(code::INSUFFICIENT_FUNDS, "Could not find any funds to merge."));
            }
            db.only_utxos.replace(picked)
        }
    };
    let from = match from {
        Some(addrs) => addrs,
        None => db.store.taddrs.iter().filter(|a| a.account == account).map(|a| a.address).collect(),
    };
    let proposal = propose_shielding::<_, _, _, _, Infallible>(
        db,
        &network,
        &GreedyInputSelector::new(),
        &change,
        threshold,
        &from,
        id,
        crate::wallet::default_policy(),
        filter,
        None,
    )
    .map_err(|e| {
        let text = e.to_string();
        if text.contains("but only 0 zatoshis were available") {
            SendError::new(
                code::INSUFFICIENT_FUNDS,
                "No transparent funds are deep enough to shield yet (ZIP 315: 10 confirmations)",
            )
        } else {
            classify(text)
        }
    });
    db.only_utxos = saved;
    Ok((proposal?, from))
}

/// `z_mergetoaddress` from transparent funds: `shield` is the shielding
/// proposal for the picked UTXOs (to the wallet's internal address). Pay
/// its inputs, less its fee, to `to` instead, spending exactly those UTXOs
/// and nothing else. If paying `to` costs a different fee (another pool),
/// the amount is adjusted to that fee; there is never change.
pub(crate) fn merge_to<N>(
    db: &mut LeanDb<'_>,
    id: LeanAccountId,
    from: &[TransparentAddress],
    shield: &zcash_client_backend::proposal::Proposal<zcash_client_backend::fees::StandardFeeRule, N>,
    to: &zcash_keys::address::Address,
) -> Result<LeanProposal, crate::send::SendError> {
    use crate::send::{SendError, wallet_err};
    use zcash_client_backend::data_api::wallet::input_selection::{
        GreedyInputSelector, SpendPolicy, TransparentSpendPolicy,
    };
    use zcash_client_backend::data_api::wallet::propose_transfer;
    let network = db.network;
    let step = shield.steps().first();
    let inputs: HashSet<(Bytes32, u32)> =
        step.transparent_inputs().iter().map(|u| (*u.outpoint().hash(), u.outpoint().n())).collect();
    let total: u64 = step.transparent_inputs().iter().map(|u| u.value().into_u64()).sum();
    let mut fee = step.balance().fee_required().into_u64();
    let addrs = nonempty::NonEmpty::from_vec(from.to_vec()).ok_or_else(|| wallet_err("No source addresses"))?;
    let saved = db.only_utxos.replace(inputs.clone());
    let mut last = None;
    for _ in 0..3 {
        let amount = total
            .checked_sub(fee)
            .and_then(|v| zcash_protocol::value::Zatoshis::from_u64(v).ok())
            .filter(|v| v.into_u64() > 0)
            .ok_or_else(|| {
                SendError::new(crate::rpc::code::INSUFFICIENT_FUNDS, "The merged funds do not cover the fee.")
            });
        let amount = match amount {
            Ok(a) => a,
            Err(e) => {
                last = Some(Err(e));
                break;
            }
        };
        let request =
            zip321::TransactionRequest::new(vec![zip321::Payment::without_memo(to.to_zcash_address(&network), amount)])
                .map_err(|e| SendError::new(crate::rpc::code::INVALID_PARAMETER, format!("Invalid request: {e}")))?;
        let change = crate::send::change_strategy_with(false);
        let r = propose_transfer::<_, _, _, _, std::convert::Infallible>(
            db,
            &network,
            id,
            &GreedyInputSelector::new(),
            &change,
            request,
            crate::wallet::default_policy(),
            &SpendPolicy::shielded_pools([]).with_transparent(TransparentSpendPolicy::from_addresses(addrs.clone())),
            None,
            None,
        );
        match r {
            Ok(p) => {
                let s = p.steps().first();
                let spent: HashSet<(Bytes32, u32)> =
                    s.transparent_inputs().iter().map(|u| (*u.outpoint().hash(), u.outpoint().n())).collect();
                let paid_fee = s.balance().fee_required().into_u64();
                let change: u64 = s.balance().proposed_change().iter().map(|c| c.value().into_u64()).sum();
                if spent == inputs && change == 0 && s.shielded_inputs().is_none() {
                    last = Some(Ok(p));
                    break;
                }
                // Another fee for this shape: pay the inputs less that fee.
                if paid_fee != fee && change + paid_fee == fee {
                    fee = paid_fee;
                    continue;
                }
                last = Some(Err(wallet_err("the merge to that address did not spend exactly the picked outputs")));
                break;
            }
            Err(e) => {
                let text = e.to_string();
                // "have A, need B": B is amount + this shape's fee.
                let need = text
                    .split("need ")
                    .nth(1)
                    .and_then(|t| t.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|n| n.parse::<u64>().ok());
                match need {
                    Some(need) if need > total && need - total < 100_000 => {
                        fee += need - total;
                        continue;
                    }
                    _ => {
                        last = Some(Err(proposal_err(db, text)));
                        break;
                    }
                }
            }
        }
    }
    db.only_utxos = saved;
    last.unwrap_or_else(|| Err(wallet_err("the merge to that address could not settle its fee")))
}

fn proposal_err(db: &LeanDb<'_>, e: impl std::fmt::Display) -> crate::send::SendError {
    match db.too_many.take() {
        Some(t) => {
            let shape = crate::tx_size::Shape { ironwood_actions: t.needed, ..Default::default() };
            let hint = format!(
                "it needs at least {} notes; the {} largest notes one transaction can spend hold {}.{:08} ZEC",
                t.needed,
                t.cap,
                t.cap_zat / 100_000_000,
                t.cap_zat % 100_000_000
            );
            match crate::tx_size::check_shape(&shape, Some(&hint)) {
                Err(e) => e,
                Ok(_) => crate::send::classify(e.to_string()),
            }
        }
        None => crate::send::classify(e.to_string()),
    }
}

impl<'a> LeanDb<'a> {
    pub fn new(store: &'a mut Store, network: Network) -> Self {
        LeanDb { store, network, exclude: HashSet::new(), only: None, only_utxos: None, too_many: Default::default() }
    }

    fn account_row(&self, id: LeanAccountId) -> Option<&lean::AccountRow> {
        self.store.accounts.iter().find(|a| a.id == id.0)
    }

    fn to_account(&self, row: &lean::AccountRow) -> R<LeanAccount> {
        let ufvk = UnifiedFullViewingKey::decode(&self.network, &row.ufvk)
            .map_err(|e| LeanError::Other(format!("account {}: {e}", row.id)))?;
        let derivation = match (row.seed_fingerprint, row.zip32_index) {
            (Some(fp), Some(i)) => Some(Zip32Derivation::new(
                zip32::fingerprint::SeedFingerprint::from_bytes(fp),
                zip32::AccountId::try_from(i).map_err(|_| LeanError::Other("bad account index".into()))?,
            )),
            _ => None,
        };
        let source = match derivation {
            Some(derivation) => AccountSource::Derived { derivation, key_source: None },
            None => {
                AccountSource::Imported { purpose: AccountPurpose::Spending { derivation: None }, key_source: None }
            }
        };
        Ok(LeanAccount {
            id: LeanAccountId(row.id),
            name: row.name.clone(),
            birthday: BlockHeight::from_u32(row.birthday),
            source,
            ufvk,
        })
    }

    /// The commitment tree of `pool` as of the last 100 blocks, with a
    /// checkpoint at each of them and our unspent notes marked.
    /// Everything below our first held commitment: node shard roots, our
    /// notes' stored paths and the left-side hashes. Returns the tree and the
    /// position commitments continue from.
    fn tree_base<H>(&self, pool: Pool, keep: &dyn Fn(&lean::Note) -> bool) -> R<(WitnessTree<H>, u64)>
    where
        H: incrementalmerkletree::Hashable + HashSer + Clone + PartialEq + std::fmt::Debug,
    {
        let p = pool as usize;
        let s = &self.store;
        let read = |b: &Bytes32| -> R<H> { Ok(H::read(&b[..])?) };
        let err = |e: ShardTreeError<Infallible>| LeanError::Other(format!("{} tree: {e}", pool.name()));
        let mut tree: WitnessTree<H> = ShardTree::new(MemoryShardStore::empty(), 128);
        let segments: Vec<&lean::ShardState> = s.retired[p].iter().chain(std::iter::once(&s.shards[p])).collect();
        let first_start = segments[0].start;
        let first_shard = first_start >> SHARD_HEIGHT;

        // Completed shards before the ones we hold commitments for: the
        // node's roots, plus our stored paths for notes in them.
        if (s.node_roots[p].len() as u64) < first_shard {
            return Err(LeanError::Other(format!("{}: missing shard roots from the node", pool.name())));
        }
        // A shard holding one of our notes gets the note's path instead of its
        // root: a root inserted as a single hash would hide the path below it.
        let note_shards: HashSet<u64> =
            s.notes.iter().filter(|n| n.pool == pool && keep(n)).map(|n| n.position >> SHARD_HEIGHT).collect();
        for (i, root) in s.node_roots[p].iter().enumerate().take(first_shard as usize) {
            if !note_shards.contains(&(i as u64)) {
                tree.insert(Address::from_parts(Level::from(SHARD_HEIGHT), i as u64), read(root)?).map_err(err)?;
            }
        }
        // Each such shard is built in one pass from the paths of all our notes
        // in it, then inserted once. Inserting one path per note made every
        // insert merge into (and re-hash) the paths already there, which grew
        // with the square of the notes per shard: hours for a mining wallet.
        let mut by_shard: std::collections::BTreeMap<u64, Vec<PathNote<'_>>> = Default::default();
        for n in s.notes.iter().filter(|n| n.pool == pool && keep(n) && n.position >> SHARD_HEIGHT < first_shard) {
            let path = n.path.as_ref().ok_or_else(|| {
                LeanError::Other(format!("{} note at {} has no stored path", pool.name(), n.position))
            })?;
            if path.len() != SHARD_HEIGHT as usize {
                return Err(LeanError::Other(format!("{} note at {} has a bad path", pool.name(), n.position)));
            }
            by_shard.entry(n.position >> SHARD_HEIGHT).or_default().push(PathNote {
                position: n.position,
                cm: &n.cm,
                path,
            });
        }
        for (shard, mut notes) in by_shard {
            notes.sort_unstable_by_key(|n| n.position);
            notes.dedup_by_key(|n| n.position);
            let root = s.node_roots[p].get(shard as usize).map(read).transpose()?;
            let node = path_subtree::<H>(SHARD_HEIGHT, shard, &notes, root)?;
            let located = LocatedTree::from_parts(Address::from_parts(Level::from(SHARD_HEIGHT), shard), node)
                .map_err(|a| LeanError::Other(format!("bad path tree at {a:?}")))?;
            tree.insert_tree(located, Default::default()).map_err(err)?;
        }
        // Left-side hashes where our commitments start mid-shard.
        for (l, o) in segments[0].ommers.iter().enumerate() {
            if let Some(o) = o
                && (first_start >> l) & 1 == 1
            {
                tree.insert(Address::from_parts(Level::from(l as u8), (first_start >> l) - 1), read(o)?)
                    .map_err(err)?;
            }
        }
        Ok((tree, first_start))
    }

    /// The witness tree of `pool` at the scanned tip, built from scratch or
    /// taken from the cache and extended. Not put back: see [`Self::with_tree`].
    #[cfg(test)]
    pub fn tree<H>(&self, pool: Pool) -> R<WitnessTree<H>>
    where
        H: incrementalmerkletree::Hashable + HashSer + Clone + PartialEq + std::fmt::Debug + Send + Sync + 'static,
    {
        Ok(self.take_tree::<H>(pool)?.tree)
    }

    /// Run `f` on the witness tree of `pool` at the scanned tip, then keep the
    /// tree for the next call. It is built once (the base below plus every
    /// commitment, with a checkpoint per recent block); later calls only
    /// append the blocks scanned since. Anything that rewrites history drops
    /// it (`Store::invalidate_trees`), and every send still checks the roots
    /// against the node's.
    pub fn with_tree<H, T>(&self, pool: Pool, f: impl FnOnce(&mut WitnessTree<H>) -> T) -> R<T>
    where
        H: incrementalmerkletree::Hashable + HashSer + Clone + PartialEq + std::fmt::Debug + Send + Sync + 'static,
    {
        let mut c = self.take_tree::<H>(pool)?;
        let out = f(&mut c.tree);
        let mut guard = self.store.tree_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard[pool as usize] = Some(Box::new(c));
        Ok(out)
    }

    fn take_tree<H>(&self, pool: Pool) -> R<CachedTree<H>>
    where
        H: incrementalmerkletree::Hashable + HashSer + Clone + PartialEq + std::fmt::Debug + Send + Sync + 'static,
    {
        let p = pool as usize;
        let s = &self.store;
        let cached = {
            let mut guard = s.tree_cache.lock().unwrap_or_else(|e| e.into_inner());
            guard[p].take().and_then(|b| b.downcast::<CachedTree<H>>().ok()).filter(|c| c.generation == s.tree_gen)
        };
        let segments: Vec<&lean::ShardState> = s.retired[p].iter().chain(std::iter::once(&s.shards[p])).collect();
        let first_start = segments[0].start;
        // A cache older than the leaves still held cannot be extended.
        let mut c = match cached {
            Some(c) if c.at >= first_start => {
                s.stats_tree_hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                *c
            }
            _ => {
                let (tree, at) = self.tree_base::<H>(pool, &|n| n.spent.is_none())?;
                CachedTree { generation: s.tree_gen, at, height: None, tree }
            }
        };
        let read = |b: &Bytes32| -> R<H> { Ok(H::read(&b[..])?) };
        let err = |e: ShardTreeError<Infallible>| LeanError::Other(format!("{} tree: {e}", pool.name()));
        let mine: HashSet<u64> =
            s.notes.iter().filter(|n| n.pool == pool && n.spent.is_none()).map(|n| n.position).collect();
        let leaves: Vec<&Bytes32> = segments.iter().flat_map(|g| g.leaves.iter()).collect();
        for (height, _, sizes) in &s.blocks {
            if c.height.is_some_and(|l| *height <= l) {
                continue;
            }
            let size = sizes[p];
            if size < first_start {
                continue;
            }
            if size > c.at {
                let chunk = leaves[(c.at - first_start) as usize..(size - first_start) as usize]
                    .iter()
                    .enumerate()
                    .map(|(i, b)| {
                        let pos = c.at + i as u64;
                        let r = if mine.contains(&pos) { Retention::Marked } else { Retention::Ephemeral };
                        read(b).map(|h| (h, r))
                    })
                    .collect::<R<Vec<_>>>()?;
                c.tree.batch_insert(Position::from(c.at), chunk.into_iter()).map_err(err)?;
                c.at = size;
            }
            c.tree.checkpoint(BlockHeight::from_u32(*height)).map_err(err)?;
            c.height = Some(*height);
        }
        Ok(c)
    }

    /// `account`'s Ironwood notes held at the end of block `snapshot` (mined
    /// at or below it, not spent by then: a note spent later still counts),
    /// each with its witness in the Ironwood tree of `size` commitments, the
    /// tree at the end of `snapshot`, and that tree's root. For coinholder
    /// voting, whose proofs are anchored at a past snapshot.
    ///
    /// Built like the tip tree: completed shards before the commitments we
    /// hold from the node's roots and our notes' stored paths, then the held
    /// leaves up to `size`. A snapshot below the first held commitment cannot
    /// be served (the store no longer has those leaves).
    pub fn snapshot_witnesses(
        &self,
        account: u32,
        snapshot: u32,
        size: u64,
    ) -> R<SnapshotWitnesses<MerkleHashOrchard>> {
        self.pool_snapshot_witnesses::<MerkleHashOrchard>(Pool::Ironwood, account, snapshot, size)
    }

    /// [`Self::snapshot_witnesses`] for any pool (tests use Sapling's).
    pub fn pool_snapshot_witnesses<H>(
        &self,
        pool: Pool,
        account: u32,
        snapshot: u32,
        size: u64,
    ) -> R<SnapshotWitnesses<H>>
    where
        H: incrementalmerkletree::Hashable + HashSer + Clone + PartialEq + std::fmt::Debug,
    {
        let held = |n: &lean::Note| n.pool == pool && n.owned_at(account, snapshot);
        let err = |e: ShardTreeError<Infallible>| LeanError::Other(format!("{} snapshot tree: {e}", pool.name()));
        let (mut tree, at) = self.tree_base::<H>(pool, &held)?;
        let s = &self.store;
        let p = pool as usize;
        if size < at {
            return Err(LeanError::Other(format!(
                "the snapshot at {snapshot} is older than the {} commitments this store holds",
                pool.name()
            )));
        }
        let notes: Vec<&lean::Note> = s.notes.iter().filter(|n| held(n)).collect();
        if let Some(n) = notes.iter().find(|n| n.position >= size) {
            return Err(LeanError::Other(format!(
                "{} note at {} lies beyond the snapshot tree of {size} commitments",
                pool.name(),
                n.position
            )));
        }
        let mine: HashSet<u64> = notes.iter().map(|n| n.position).collect();
        let segments: Vec<&lean::ShardState> = s.retired[p].iter().chain(std::iter::once(&s.shards[p])).collect();
        let leaves: Vec<&Bytes32> = segments.iter().flat_map(|g| g.leaves.iter()).collect();
        let want = usize::try_from(size - at).map_err(|_| LeanError::Other("snapshot tree too large".into()))?;
        if leaves.len() < want {
            return Err(LeanError::Other(format!(
                "the store holds {} {} commitments after {at}, fewer than the snapshot's {size}",
                leaves.len(),
                pool.name()
            )));
        }
        let chunk = leaves[..want]
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let pos = at + i as u64;
                let r = if mine.contains(&pos) { Retention::Marked } else { Retention::Ephemeral };
                Ok((H::read(&b[..])?, r))
            })
            .collect::<R<Vec<_>>>()?;
        tree.batch_insert(Position::from(at), chunk.into_iter()).map_err(err)?;
        let id = BlockHeight::from_u32(snapshot);
        tree.checkpoint(id).map_err(err)?;
        let root = tree
            .root_at_checkpoint_id(&id)
            .map_err(err)?
            .ok_or_else(|| LeanError::Other("no root at the snapshot".into()))?;
        let mut out = Vec::with_capacity(notes.len());
        for n in notes {
            let path =
                tree.witness_at_checkpoint_id(Position::from(n.position), &id).map_err(err)?.ok_or_else(|| {
                    LeanError::Other(format!("no witness for the {} note at {}", pool.name(), n.position))
                })?;
            out.push((n.clone(), path));
        }
        Ok((out, root))
    }

    /// Check our tree roots at `height` against the node's anchors there.
    pub async fn check_anchor(&self, client: &crate::node_rpc::NodeClient, height: u32) -> anyhow::Result<()> {
        let state = client.tree_state(height).await?.to_chain_state()?;
        self.check_anchor_against(height, &state)
    }

    /// Our commitment-tree roots at `height` must equal the node's.
    pub fn check_anchor_against(&self, height: u32, state: &ChainState) -> anyhow::Result<()> {
        // A mismatch from cached trees is retried on trees built from scratch
        // before the send is refused, so a bad cache can never wedge sends.
        match self.check_anchor_once(height, state) {
            Ok(()) => Ok(()),
            Err(e) => {
                let had_cache = self.drop_cached_trees();
                if !had_cache {
                    return Err(e);
                }
                tracing::warn!("anchor check failed on cached trees ({e:#}); retrying on rebuilt trees");
                self.check_anchor_once(height, state)
            }
        }
    }

    /// Build or extend the cached witness trees of every pool. A failure is
    /// logged: the next send builds them itself (and checks its anchor).
    pub fn warm_trees(&self) {
        let r = self
            .with_tree::<sapling::Node, _>(Pool::Sapling, |_| ())
            .and_then(|_| self.with_tree::<MerkleHashOrchard, _>(Pool::Orchard, |_| ()))
            .and_then(|_| self.with_tree::<MerkleHashOrchard, _>(Pool::Ironwood, |_| ()));
        if let Err(e) = r {
            tracing::debug!("witness trees not warmed: {e}");
        }
    }

    /// Forget the cached witness trees; whether there were any.
    fn drop_cached_trees(&self) -> bool {
        let mut guard = self.store.tree_cache.lock().unwrap_or_else(|e| e.into_inner());
        let had = guard.iter().any(Option::is_some);
        *guard = Default::default();
        had
    }

    fn check_anchor_once(&self, height: u32, state: &ChainState) -> anyhow::Result<()> {
        let h = BlockHeight::from_u32(height);
        let ours = self.with_tree::<sapling::Node, _>(Pool::Sapling, |t| t.root_at_checkpoint_id(&h))??;
        anyhow::ensure!(
            ours == Some(state.final_sapling_tree().root()),
            "sapling anchor at {height} differs from the node"
        );
        let ours = self.with_tree::<MerkleHashOrchard, _>(Pool::Orchard, |t| t.root_at_checkpoint_id(&h))??;
        anyhow::ensure!(
            ours == Some(state.final_orchard_tree().root()),
            "orchard anchor at {height} differs from the node"
        );
        let ours = self.with_tree::<MerkleHashOrchard, _>(Pool::Ironwood, |t| t.root_at_checkpoint_id(&h))??;
        anyhow::ensure!(
            ours == Some(state.final_ironwood_tree().root()),
            "ironwood anchor at {height} differs from the node"
        );
        Ok(())
    }

    fn received_note<T>(&self, n: &lean::Note, note: T) -> ReceivedNote<LeanNoteRef, T> {
        ReceivedNote::from_parts(
            LeanNoteRef { pool: n.pool as u8, position: n.position },
            TxId::from_bytes(n.txid),
            n.index as u16,
            note,
            if n.scope == 1 { Scope::Internal } else { Scope::External },
            Position::from(n.position),
            Some(BlockHeight::from_u32(n.height)),
            None,
        )
    }

    pub fn orchard_note(n: &lean::Note) -> R<orchard::Note> {
        let bad = || LeanError::Other(format!("stored note at {} is invalid", n.position));
        let recipient: [u8; 43] = n.recipient.as_slice().try_into().map_err(|_| bad())?;
        let recipient = Option::from(orchard::Address::from_raw_address_bytes(&recipient)).ok_or_else(bad)?;
        let rho = Option::from(orchard::note::Rho::from_bytes(&n.rho)).ok_or_else(bad)?;
        let rseed = Option::from(orchard::note::RandomSeed::from_bytes(n.rseed, &rho)).ok_or_else(bad)?;
        let version = match n.version {
            3 => orchard::note::NoteVersion::V3,
            _ => orchard::note::NoteVersion::V2,
        };
        let note: orchard::Note = Option::from(orchard::Note::from_parts(
            recipient,
            orchard::value::NoteValue::from_raw(n.value_zat),
            rho,
            rseed,
            version,
        ))
        .ok_or_else(bad)?;
        // The rebuilt note must be the one the chain committed to.
        if orchard::note::ExtractedNoteCommitment::from(note.commitment()).to_bytes() != n.cm {
            return Err(bad());
        }
        Ok(note)
    }

    pub fn sapling_note(n: &lean::Note) -> R<sapling::Note> {
        let bad = || LeanError::Other(format!("stored sapling note at {} is invalid", n.position));
        let recipient: [u8; 43] = n.recipient.as_slice().try_into().map_err(|_| bad())?;
        let recipient = sapling::PaymentAddress::from_bytes(&recipient).ok_or_else(bad)?;
        // A note received before ZIP 212 (version 1) stores its rcm.
        let rseed = if n.version == 1 {
            sapling::Rseed::BeforeZip212(Option::from(jubjub::Fr::from_bytes(&n.rseed)).ok_or_else(bad)?)
        } else {
            sapling::Rseed::AfterZip212(n.rseed)
        };
        let note = sapling::Note::from_parts(recipient, sapling::value::NoteValue::from_raw(n.value_zat), rseed);
        if note.cmu().to_bytes() != n.cm {
            return Err(bad());
        }
        Ok(note)
    }

    /// Notes of `account` in `pools` that are spendable at `target`.
    fn eligible(
        &self,
        account: LeanAccountId,
        pools: &[ShieldedPool],
        target: TargetHeight,
        policy: Option<ConfirmationsPolicy>,
        exclude: &[LeanNoteRef],
    ) -> Vec<&lean::Note> {
        let target_u = u32::from(target);
        let pools: Vec<Pool> = pools
            .iter()
            .map(|p| match p {
                ShieldedPool::Sapling => Pool::Sapling,
                ShieldedPool::Orchard => Pool::Orchard,
                ShieldedPool::Ironwood => Pool::Ironwood,
            })
            .collect();
        self.store
            .spendable(target_u)
            .filter(|n| n.account == account.0 && pools.contains(&n.pool))
            .filter(|n| !exclude.contains(&LeanNoteRef { pool: n.pool as u8, position: n.position }))
            // Only notes the anchor's tree contains can be witnessed (the SDK
            // store's `mined_at_anchor`).
            .filter(|n| policy.is_none_or(|p| n.height <= anchor_height(target_u, p.trusted().get())))
            .filter(|n| {
                let r = LeanNoteRef { pool: n.pool as u8, position: n.position };
                !self.exclude.contains(&r) && self.only.as_ref().is_none_or(|o| o.contains(&r))
            })
            .filter(|n| {
                policy.is_none_or(|p| {
                    p.confirmations_until_spendable(
                        target,
                        PoolType::Shielded(n.pool.protocol()),
                        Some(if n.scope == 1 { Scope::Internal } else { Scope::External }),
                        Some(BlockHeight::from_u32(n.height)),
                        false,
                        None,
                        false,
                    ) == 0
                })
            })
            .collect()
    }

    fn to_received_notes(&self, notes: Vec<&lean::Note>) -> R<ReceivedNotes<LeanNoteRef>> {
        let (mut s, mut o, mut i) = (vec![], vec![], vec![]);
        for n in notes {
            match n.pool {
                Pool::Sapling => s.push(self.received_note(n, Self::sapling_note(n)?)),
                Pool::Orchard => o.push(self.received_note(n, Self::orchard_note(n)?)),
                Pool::Ironwood => i.push(self.received_note(n, Self::orchard_note(n)?)),
            }
        }
        Ok(ReceivedNotes::new(s, o, i))
    }
}

impl WalletRead for LeanDb<'_> {
    type Error = LeanError;
    type AccountId = LeanAccountId;
    type Account = LeanAccount;

    fn get_account_ids(&self) -> R<Vec<LeanAccountId>> {
        Ok(self.store.accounts.iter().map(|a| LeanAccountId(a.id)).collect())
    }
    fn get_account(&self, id: LeanAccountId) -> R<Option<LeanAccount>> {
        self.account_row(id).map(|r| self.to_account(r)).transpose()
    }
    fn get_derived_account(&self, d: &Zip32Derivation) -> R<Option<LeanAccount>> {
        let fp = d.seed_fingerprint().to_bytes();
        let idx = u32::from(d.account_index());
        self.store
            .accounts
            .iter()
            .find(|a| a.seed_fingerprint == Some(fp) && a.zip32_index == Some(idx))
            .map(|r| self.to_account(r))
            .transpose()
    }
    fn validate_seed(&self, id: LeanAccountId, seed: &SecretVec<u8>) -> R<bool> {
        let Some(row) = self.account_row(id) else { return Ok(false) };
        let index = zip32::AccountId::try_from(row.zip32_index.unwrap_or(0))
            .map_err(|_| LeanError::Other("bad account index".into()))?;
        let usk = UnifiedSpendingKey::from_seed(&self.network, seed.expose_secret(), index)
            .map_err(|e| LeanError::Other(format!("{e:?}")))?;
        Ok(usk.to_unified_full_viewing_key().text(&self.network)? == row.ufvk)
    }
    fn seed_relevance_to_derived_accounts(&self, seed: &SecretVec<u8>) -> R<SeedRelevance<LeanAccountId>> {
        if self.store.accounts.is_empty() {
            return Ok(SeedRelevance::NoAccounts);
        }
        let ids: Vec<LeanAccountId> = self
            .store
            .accounts
            .iter()
            .filter(|a| self.validate_seed(LeanAccountId(a.id), seed).unwrap_or(false))
            .map(|a| LeanAccountId(a.id))
            .collect();
        Ok(match nonempty::NonEmpty::from_vec(ids) {
            Some(account_ids) => SeedRelevance::Relevant { account_ids },
            None => SeedRelevance::NotRelevant,
        })
    }
    fn get_account_for_ufvk(&self, ufvk: &UnifiedFullViewingKey) -> R<Option<LeanAccount>> {
        let enc = ufvk.text(&self.network)?;
        self.store.accounts.iter().find(|a| a.ufvk == enc).map(|r| self.to_account(r)).transpose()
    }
    fn list_addresses(&self, _: LeanAccountId) -> R<Vec<AddressInfo>> {
        Ok(vec![])
    }
    fn find_account_for_address<P: zcash_protocol::consensus::Parameters>(
        &self,
        _: &P,
        address: &zcash_client_backend::address::Address,
    ) -> Result<Option<LeanAccountId>, zcash_client_backend::data_api::error::FindAccountForAddressError<LeanError>>
    {
        use zcash_client_backend::address::Address as A;
        for row in &self.store.accounts {
            let acc = self
                .to_account(row)
                .map_err(zcash_client_backend::data_api::error::FindAccountForAddressError::Backend)?;
            let orchard_mine =
                |o: &orchard::Address| acc.ufvk.orchard().is_some_and(|f| f.scope_for_address(o).is_some());
            let sapling_mine =
                |s: &sapling::PaymentAddress| acc.ufvk.sapling().is_some_and(|f| f.decrypt_diversifier(s).is_some());
            let mine = match address {
                A::Sapling(s) => sapling_mine(s),
                A::Unified(ua) => ua.orchard().is_some_and(orchard_mine) || ua.sapling().is_some_and(sapling_mine),
                _ => false,
            };
            if mine {
                return Ok(Some(acc.id));
            }
        }
        Ok(None)
    }
    fn get_last_generated_address_matching(
        &self,
        _: LeanAccountId,
        _: UnifiedAddressRequest,
    ) -> R<Option<UnifiedAddress>> {
        Ok(None)
    }
    fn get_account_birthday(&self, id: LeanAccountId) -> R<BlockHeight> {
        self.account_row(id)
            .map(|a| BlockHeight::from_u32(a.birthday))
            .ok_or_else(|| LeanError::Other(format!("no account {}", id.0)))
    }
    fn get_wallet_birthday(&self) -> R<Option<BlockHeight>> {
        Ok(self.store.accounts.iter().map(|a| a.birthday).min().map(BlockHeight::from_u32))
    }
    fn get_wallet_recover_until(&self) -> R<Option<BlockHeight>> {
        Ok(None)
    }
    fn get_wallet_summary(&self, _: ConfirmationsPolicy) -> R<Option<WalletSummary<LeanAccountId>>> {
        Err(LeanError::Unsupported("wallet summaries"))
    }
    fn chain_height(&self) -> R<Option<BlockHeight>> {
        Ok(self.store.scanned_height().map(BlockHeight::from_u32))
    }
    fn get_block_hash(&self, h: BlockHeight) -> R<Option<BlockHash>> {
        Ok(self
            .store
            .blocks
            .iter()
            .find(|b| b.0 == u32::from(h))
            .and_then(|b| <[u8; 32]>::try_from(b.1.as_slice()).ok())
            .map(BlockHash))
    }
    fn block_metadata(&self, h: BlockHeight) -> R<Option<BlockMetadata>> {
        Ok(self.store.blocks.iter().find(|b| b.0 == u32::from(h)).and_then(|b| {
            let hash = <[u8; 32]>::try_from(b.1.as_slice()).ok()?;
            Some(BlockMetadata::from_parts(
                h,
                BlockHash(hash),
                Some(b.2[0] as u32),
                Some(b.2[1] as u32),
                Some(b.2[2] as u32),
            ))
        }))
    }
    fn block_fully_scanned(&self) -> R<Option<BlockMetadata>> {
        self.block_max_scanned()
    }
    fn get_max_height_hash(&self) -> R<Option<(BlockHeight, BlockHash)>> {
        Ok(self.block_max_scanned()?.map(|m| (m.block_height(), m.block_hash())))
    }
    fn block_max_scanned(&self) -> R<Option<BlockMetadata>> {
        match self.store.scanned_height() {
            Some(h) => self.block_metadata(BlockHeight::from_u32(h)),
            None => Ok(None),
        }
    }
    fn suggest_scan_ranges(&self) -> R<Vec<ScanRange>> {
        Ok(vec![])
    }
    fn get_target_and_anchor_heights(&self, min_confirmations: NonZeroU32) -> R<Option<(TargetHeight, BlockHeight)>> {
        // The height holds are judged at (`Store::verified_tip`): below the
        // scanned one while the node is behind it.
        let Some(h) = self.store.select_tip() else { return Ok(None) };
        let target = h + 1;
        let anchor = anchor_height(target, min_confirmations.get());
        let oldest = self.store.blocks.front().map_or(h, |b| b.0);
        if anchor < oldest {
            return Err(LeanError::Other(format!("anchor {anchor} is older than the kept history")));
        }
        Ok(Some((TargetHeight::from(BlockHeight::from_u32(target)), BlockHeight::from_u32(anchor))))
    }
    fn get_tx_height(&self, txid: TxId) -> R<Option<BlockHeight>> {
        let id = *txid.as_ref();
        if let Some(n) = self.store.notes.iter().find(|n| n.txid == id) {
            return Ok(Some(BlockHeight::from_u32(n.height)));
        }
        Ok(self
            .store
            .notes
            .iter()
            .find_map(|n| n.spent.filter(|(_, t)| *t == id).map(|(h, _)| BlockHeight::from_u32(h))))
    }
    fn get_unified_full_viewing_keys(&self) -> R<HashMap<LeanAccountId, UnifiedFullViewingKey>> {
        self.store.accounts.iter().map(|r| Ok((LeanAccountId(r.id), self.to_account(r)?.ufvk))).collect()
    }
    fn get_memo(&self, _: NoteId) -> R<Option<Memo>> {
        Ok(None)
    }
    fn get_transaction(&self, txid: TxId) -> R<Option<Transaction>> {
        match self.store.sent_raw(txid.as_ref())? {
            Some((raw, target)) => {
                let branch = BranchId::for_height(&self.network, BlockHeight::from_u32(target));
                Ok(Some(Transaction::read(&raw[..], branch)?))
            }
            None => Ok(None),
        }
    }
    fn get_sapling_nullifiers(&self, q: NullifierQuery) -> R<Vec<(LeanAccountId, sapling::Nullifier)>> {
        Ok(self
            .store
            .notes
            .iter()
            .filter(|n| n.pool == Pool::Sapling && (matches!(q, NullifierQuery::All) || n.spent.is_none()))
            .map(|n| (LeanAccountId(n.account), sapling::Nullifier(n.nf)))
            .collect())
    }
    fn get_ironwood_nullifiers(&self, q: NullifierQuery) -> R<Vec<(LeanAccountId, orchard::note::Nullifier)>> {
        Ok(self.orchard_nullifiers(Pool::Ironwood, q))
    }
    fn get_orchard_nullifiers(&self, q: NullifierQuery) -> R<Vec<(LeanAccountId, orchard::note::Nullifier)>> {
        Ok(self.orchard_nullifiers(Pool::Orchard, q))
    }
    fn get_transparent_receivers(
        &self,
        account: LeanAccountId,
        include_change: bool,
        _: bool,
    ) -> R<HashMap<TransparentAddress, TransparentAddressMetadata>> {
        Ok(self
            .store
            .taddrs
            .iter()
            .filter(|a| {
                a.account == account.0
                    && (a.scope == lean_t::EXTERNAL || (include_change && a.scope == lean_t::INTERNAL))
            })
            .map(|a| (a.address, self.taddr_meta(a)))
            .collect())
    }
    fn get_ephemeral_transparent_receivers(
        &self,
        account: LeanAccountId,
        _: u32,
        _: bool,
    ) -> R<
        HashMap<
            zcash_transparent::address::TransparentAddress,
            zcash_client_backend::wallet::TransparentAddressMetadata,
        >,
    > {
        Ok(self
            .store
            .taddrs
            .iter()
            .filter(|a| a.account == account.0 && a.scope == lean_t::EPHEMERAL)
            .map(|a| (a.address, self.taddr_meta(a)))
            .collect())
    }
    fn get_transparent_balances(
        &self,
        account: LeanAccountId,
        target: TargetHeight,
        policy: ConfirmationsPolicy,
    ) -> R<zcash_client_backend::data_api::TransparentBalances> {
        let min_conf = min_conf(policy);
        let target = self.coin_target(target);
        let mut out: zcash_client_backend::data_api::TransparentBalances = HashMap::new();
        for u in &self.store.utxos {
            let a = &self.store.taddrs[u.addr];
            if a.account != account.0 || self.store.utxo_held(u.pending, target) {
                continue;
            }
            let (_, bal) = out.entry(a.address).or_insert_with(|| {
                (
                    zcash_client_backend::data_api::TransparentKeyOrigin::Derived { scope: lean_t::key_scope(a.scope) },
                    zcash_client_backend::data_api::Balance::ZERO,
                )
            });
            let v = zat(u.value_zat)?;
            if u.spendable(target, min_conf, CoinbaseFilter::AllTransparentOutputs) {
                bal.add_spendable_value(v)
            } else {
                bal.add_pending_spendable_value(v)
            }
            .map_err(|e| LeanError::Other(format!("balance: {e:?}")))?;
        }
        Ok(out)
    }
    fn get_transparent_address_metadata(
        &self,
        account: LeanAccountId,
        address: &TransparentAddress,
    ) -> R<Option<TransparentAddressMetadata>> {
        Ok(self
            .store
            .taddr_by_script(&crate::wallet::script_bytes(address))
            .filter(|a| a.account == account.0)
            .map(|a| self.taddr_meta(a)))
    }
    fn utxo_query_height(&self, account: LeanAccountId) -> R<BlockHeight> {
        self.get_account_birthday(account)
    }
    fn transaction_data_requests(&self) -> R<Vec<TransactionDataRequest>> {
        Ok(vec![])
    }
    fn get_received_outputs(
        &self,
        _: TxId,
        _: TargetHeight,
        _: ConfirmationsPolicy,
    ) -> R<Vec<ReceivedTransactionOutput>> {
        Ok(vec![])
    }
}

fn zat(v: u64) -> R<zcash_protocol::value::Zatoshis> {
    zcash_protocol::value::Zatoshis::from_u64(v).map_err(|_| LeanError::Other("value out of range".into()))
}

/// Confirmations a transparent output needs: every one is untrusted (ZIP 315),
/// as in the SDK store.
fn min_conf(p: ConfirmationsPolicy) -> u32 {
    if p.allow_zero_conf_shielding() { 0 } else { u32::from(p.untrusted()) }
}

impl LeanDb<'_> {
    fn taddr_meta(&self, a: &lean_t::TAddr) -> TransparentAddressMetadata {
        use zcash_client_backend::wallet::{Exposure, GapMetadata};
        let limits = crate::wallet::gap_limits();
        let gap_limit = match a.scope {
            lean_t::EXTERNAL => limits.external(),
            lean_t::EPHEMERAL => limits.ephemeral(),
            _ => limits.internal(),
        };
        let exposure = match a.exposed_at {
            Some(h) => Exposure::Exposed {
                at_height: BlockHeight::from_u32(h),
                gap_metadata: GapMetadata::GapRecoverable { gap_limit },
            },
            None => Exposure::Unknown,
        };
        TransparentAddressMetadata::derived(
            lean_t::key_scope(a.scope),
            NonHardenedChildIndex::from_index(a.index).expect("stored indices are non-hardened"),
            exposure,
            None,
        )
    }

    fn wallet_output(&self, u: &lean_t::TUtxo) -> R<WalletTransparentOutput<LeanAccountId>> {
        use zcash_transparent::bundle::{OutPoint, TxOut};
        let a = &self.store.taddrs[u.addr];
        WalletTransparentOutput::from_parts(
            OutPoint::new(u.txid, u.index),
            TxOut::new(
                zat(u.value_zat)?,
                zcash_transparent::address::Script(zcash_script::script::Code(a.script.clone())),
            ),
            Some(BlockHeight::from_u32(u.height)),
            Some(LeanAccountId(a.account)),
            Some(lean_t::key_scope(a.scope)),
            None,
        )
        .ok_or_else(|| LeanError::Other("a stored UTXO has a non-standard script".into()))
    }

    /// The height coins are judged at for `target`: never deeper than the
    /// node's own chain, which may be behind the scan.
    fn coin_target(&self, target: TargetHeight) -> u32 {
        u32::from(target).min(self.store.verified_tip() + 1)
    }

    /// Our UTXOs spendable at `target`, largest first.
    fn spendable_utxos(
        &self,
        target: TargetHeight,
        min_conf: u32,
        filter: CoinbaseFilter,
        keep: impl Fn(&lean_t::TAddr) -> bool,
    ) -> Vec<&lean_t::TUtxo> {
        let target = self.coin_target(target);
        let mut v: Vec<_> = self
            .store
            .utxos
            .iter()
            .filter(|u| {
                let a = &self.store.taddrs[u.addr];
                keep(a)
                    && u.spendable(target, min_conf, filter)
                    && !self.store.utxo_held(u.pending, target)
                    && !self.store.is_locked(a.account, &u.txid, u.index)
            })
            .filter(|u| self.only_utxos.as_ref().is_none_or(|o| o.contains(&(u.txid, u.index))))
            .collect();
        v.sort_by(|a, b| {
            self.preferred_utxo(b)
                .cmp(&self.preferred_utxo(a))
                .then(b.value_zat.cmp(&a.value_zat))
                .then((a.height, a.txid, a.index).cmp(&(b.height, b.txid, b.index)))
        });
        v
    }

    /// Which of the transactions a send being built replaces spend this note,
    /// as a bit set (`Store::prefer_spends`; 0: none).
    fn preferred_note(&self, n: &lean::Note) -> usize {
        if self.store.prefer_spends.is_empty() {
            return 0;
        }
        self.store.prefer_spends.get(&[&[n.pool as u8][..], &n.nf[..]].concat()).copied().unwrap_or(0)
    }

    fn preferred_utxo(&self, u: &lean_t::TUtxo) -> usize {
        if self.store.prefer_spends.is_empty() {
            return 0;
        }
        self.store
            .prefer_spends
            .get(&[&[3u8][..], &u.txid[..], &u.index.to_le_bytes()[..]].concat())
            .map_or(0, |m| m.count_ones() as usize)
    }

    fn orchard_nullifiers(&self, pool: Pool, q: NullifierQuery) -> Vec<(LeanAccountId, orchard::note::Nullifier)> {
        self.store
            .notes
            .iter()
            .filter(|n| n.pool == pool && (matches!(q, NullifierQuery::All) || n.spent.is_none()))
            .filter_map(|n| {
                Option::from(orchard::note::Nullifier::from_bytes(&n.nf)).map(|nf| (LeanAccountId(n.account), nf))
            })
            .collect()
    }
}

impl InputSource for LeanDb<'_> {
    type Error = LeanError;
    type AccountId = LeanAccountId;
    type NoteRef = LeanNoteRef;

    fn get_unspent_transparent_output(
        &self,
        outpoint: &zcash_transparent::bundle::OutPoint,
        target: TargetHeight,
    ) -> R<Option<WalletTransparentOutput<LeanAccountId>>> {
        let target = self.coin_target(target);
        self.store
            .utxos
            .iter()
            .find(|u| u.txid == *outpoint.hash() && u.index == outpoint.n())
            .filter(|u| {
                u.spendable(target, 0, CoinbaseFilter::AllTransparentOutputs)
                    && !self.store.utxo_held(u.pending, target)
            })
            .map(|u| self.wallet_output(u))
            .transpose()
    }
    fn get_spendable_transparent_outputs(
        &self,
        address: &TransparentAddress,
        target: TargetHeight,
        policy: ConfirmationsPolicy,
        filter: CoinbaseFilter,
        _: zcash_client_backend::data_api::wallet::input_selection::LockFilter<'_>,
    ) -> R<Vec<WalletTransparentOutput<LeanAccountId>>> {
        self.spendable_utxos(target, min_conf(policy), filter, |a| a.address == *address)
            .into_iter()
            .map(|u| self.wallet_output(u))
            .collect()
    }
    /// One pass over the outputs for every address (the trait's default asks
    /// per address, a full pass each: slow on wallets with many addresses).
    /// Same result and order: per address as given, each largest first.
    fn get_spendable_transparent_outputs_for_addresses(
        &self,
        addresses: &[TransparentAddress],
        target: TargetHeight,
        policy: ConfirmationsPolicy,
        filter: CoinbaseFilter,
        _: zcash_client_backend::data_api::wallet::input_selection::LockFilter<'_>,
    ) -> R<Vec<WalletTransparentOutput<LeanAccountId>>> {
        let wanted: HashSet<&TransparentAddress> = addresses.iter().collect();
        let mut by_address: HashMap<TransparentAddress, Vec<&lean_t::TUtxo>> = HashMap::new();
        for u in self.spendable_utxos(target, min_conf(policy), filter, |a| wanted.contains(&a.address)) {
            by_address.entry(self.store.taddrs[u.addr].address).or_default().push(u);
        }
        addresses.iter().flat_map(|a| by_address.get(a).into_iter().flatten()).map(|u| self.wallet_output(u)).collect()
    }
    #[allow(clippy::too_many_arguments)]
    fn select_spendable_transparent_outputs(
        &self,
        account: LeanAccountId,
        target: TargetHeight,
        policy: ConfirmationsPolicy,
        filter: CoinbaseFilter,
        allow: Option<&[TransparentAddress]>,
        target_value: TargetValue,
        max_inputs: usize,
        _: &zcash_client_backend::fees::StandardFeeRule,
        _: zcash_client_backend::data_api::wallet::input_selection::LockFilter<'_>,
    ) -> R<Vec<WalletTransparentOutput<LeanAccountId>>> {
        let utxos = self.spendable_utxos(target, min_conf(policy), filter, |a| {
            a.account == account.0 && allow.is_none_or(|l| l.contains(&a.address))
        });
        // Largest first until the value net of each input's marginal fee
        // (ZIP 317: 5,000 zatoshis per P2PKH input) covers the target.
        let mut out = vec![];
        let mut net = 0u64;
        for u in utxos.into_iter().take(max_inputs) {
            if let TargetValue::AtLeast(want) = target_value
                && net >= u64::from(want)
            {
                break;
            }
            net += u.value_zat - lean_t::MIN_VALUE_ZAT;
            out.push(self.wallet_output(u)?);
        }
        Ok(out)
    }

    fn get_spendable_note(
        &self,
        txid: &TxId,
        protocol: ShieldedPool,
        index: u32,
        target: TargetHeight,
        _: zcash_client_backend::data_api::wallet::input_selection::LockFilter<'_>,
    ) -> R<Option<ReceivedNote<LeanNoteRef, Note>>> {
        let pool = match protocol {
            ShieldedPool::Sapling => Pool::Sapling,
            ShieldedPool::Orchard => Pool::Orchard,
            ShieldedPool::Ironwood => Pool::Ironwood,
        };
        let Some(n) = self
            .store
            .spendable(u32::from(target))
            .find(|n| n.pool == pool && n.txid == *txid.as_ref() && n.index == index)
        else {
            return Ok(None);
        };
        Ok(Some(match pool {
            Pool::Sapling => self.received_note(n, Note::Sapling(Self::sapling_note(n)?)),
            Pool::Orchard => {
                self.received_note(n, Note::Orchard { note: Self::orchard_note(n)?, pool: orchard::ValuePool::Orchard })
            }
            Pool::Ironwood => self
                .received_note(n, Note::Orchard { note: Self::orchard_note(n)?, pool: orchard::ValuePool::Ironwood }),
        }))
    }

    fn select_spendable_notes(
        &self,
        account: LeanAccountId,
        target_value: TargetValue,
        sources: &[ShieldedPool],
        target: TargetHeight,
        policy: ConfirmationsPolicy,
        exclude: &[LeanNoteRef],
        _: zcash_client_backend::data_api::wallet::input_selection::LockFilter<'_>,
    ) -> R<ReceivedNotes<LeanNoteRef>> {
        let mut notes = self.eligible(account, sources, target, Some(policy), exclude);
        // More notes than any transaction under the size limit can spend:
        // stop before turning them into notes the SDK can spend (each is
        // checked against its commitment), and say so (`proposal_err`). The
        // hint names what the largest notes hold, whatever order selection used.
        let cap = crate::tx_size::max_spends();
        let too_many = |needed: usize, notes: &[&lean::Note], cap: usize| {
            let mut values: Vec<u64> = notes.iter().map(|n| n.value_zat).collect();
            values.sort_unstable_by_key(|v| std::cmp::Reverse(*v));
            let cap_zat = values.iter().take(cap).sum();
            self.too_many.set(Some(TooMany { needed, cap, cap_zat }));
            Err(LeanError::Other(format!("{needed} notes are more than one transaction can spend")))
        };
        match target_value {
            TargetValue::AtLeast(want) => {
                // Skip notes worth no more than the marginal fee.
                notes.retain(|n| n.value_zat > 5_000);
                notes.sort_by(|a, b| b.value_zat.cmp(&a.value_zat).then(a.position.cmp(&b.position)));
                let masks: Vec<usize> = notes.iter().map(|n| self.preferred_note(n)).collect();
                let first = cover_first(&masks);
                if first.is_empty() {
                    // `note_selection` (`note_select`): by default the
                    // smallest note that covers the target, else the fewest.
                    let rank = |p: Pool| sources.iter().position(|s| *s == p.protocol()).unwrap_or(sources.len());
                    let cands: Vec<crate::note_select::Cand> = notes
                        .iter()
                        .map(|n| crate::note_select::Cand {
                            pool: rank(n.pool),
                            value: n.value_zat,
                            position: n.position,
                        })
                        .collect();
                    let want = u64::from(want);
                    let picked =
                        crate::note_select::choose(&cands, want, sources.len(), cap, crate::note_select::mode());
                    let sum: u64 = picked.iter().map(|&i| cands[i].value).sum();
                    if let Some(cap) = cap
                        && picked.len() > cap
                        && sum >= want
                    {
                        return too_many(picked.len(), &notes, cap);
                    }
                    let chosen = picked.iter().map(|&i| notes[i]).collect();
                    return self.to_received_notes(chosen);
                }
                // A replacement first takes, for each transaction it replaces,
                // one note that transaction spends (as few as cover them all),
                // then the largest notes: taking all their inputs first could
                // make it too large to ever build.
                let mut ordered: Vec<&lean::Note> = first.iter().map(|&i| notes[i]).collect();
                ordered.extend(notes.iter().enumerate().filter(|(i, _)| !first.contains(i)).map(|(_, n)| *n));
                notes = ordered;
                let mut sum = 0u64;
                let mut take = 0;
                for n in &notes {
                    if sum >= u64::from(want) {
                        break;
                    }
                    sum += n.value_zat;
                    take += 1;
                }
                if let Some(cap) = cap
                    && take > cap
                    && sum >= u64::from(want)
                {
                    return too_many(take, &notes, cap);
                }
                notes.truncate(take);
            }
            TargetValue::AllFunds(_) => {
                if let Some(cap) = cap
                    && notes.len() > cap
                {
                    return too_many(notes.len(), &notes, cap);
                }
            }
        }
        self.to_received_notes(notes)
    }

    fn select_unspent_notes(
        &self,
        account: LeanAccountId,
        sources: &[ShieldedPool],
        target: TargetHeight,
        exclude: &[LeanNoteRef],
        _: zcash_client_backend::data_api::wallet::input_selection::LockFilter<'_>,
    ) -> R<ReceivedNotes<LeanNoteRef>> {
        let notes = self.eligible(account, sources, target, None, exclude);
        self.to_received_notes(notes)
    }

    fn get_account_metadata(
        &self,
        account: LeanAccountId,
        filter: &NoteFilter,
        target: TargetHeight,
        exclude: &[LeanNoteRef],
        _: zcash_client_backend::data_api::wallet::input_selection::LockFilter<'_>,
    ) -> R<AccountMeta> {
        let min = match filter {
            NoteFilter::ExceedsMinValue(v) => u64::from(*v),
            _ => 0,
        };
        let meta = |pool: ShieldedPool| -> R<Option<PoolMeta>> {
            let notes: Vec<_> = self
                .eligible(account, &[pool], target, None, exclude)
                .into_iter()
                .filter(|n| n.value_zat > min)
                .collect();
            let value: u64 = notes.iter().map(|n| n.value_zat).sum();
            let value = zcash_protocol::value::Zatoshis::from_u64(value)
                .map_err(|_| LeanError::Other("value overflow".into()))?;
            Ok(Some(PoolMeta::new(notes.len(), value)))
        };
        Ok(AccountMeta::new(meta(ShieldedPool::Sapling)?, meta(ShieldedPool::Orchard)?, meta(ShieldedPool::Ironwood)?))
    }
}

impl zcash_client_backend::data_api::OutputLockStore for LeanDb<'_> {
    type Error = LeanError;
    type AccountId = LeanAccountId;

    // Sends are serialized by zipherd, so locking is a no-op.
    fn lock_outputs(
        &mut self,
        outputs: &[zcash_client_backend::wallet::OutputRef],
        _: zcash_client_backend::data_api::locking::LockOwner,
        _: BlockHeight,
    ) -> Result<usize, zcash_client_backend::data_api::locking::LockError<LeanError>> {
        Ok(outputs.len())
    }
    fn unlock_output(
        &mut self,
        _: &zcash_client_backend::wallet::OutputRef,
        _: zcash_client_backend::data_api::locking::LockOwner,
    ) -> R<bool> {
        Ok(true)
    }
    fn clear_locked_outputs(&mut self, _: Self::AccountId) -> R<usize> {
        Ok(0)
    }
    fn get_locked_outputs(&self, _: Self::AccountId) -> R<Vec<zcash_client_backend::wallet::OutputRef>> {
        Ok(vec![])
    }
}

impl WalletWrite for LeanDb<'_> {
    type UtxoRef = u32;

    fn create_account(
        &mut self,
        _: &str,
        _: &SecretVec<u8>,
        _: &AccountBirthday,
        _: Option<&str>,
    ) -> R<(LeanAccountId, UnifiedSpendingKey)> {
        Err(LeanError::Unsupported("creating accounts through the SDK"))
    }
    fn import_account_hd(
        &mut self,
        _: &str,
        _: &SecretVec<u8>,
        _: zip32::AccountId,
        _: &AccountBirthday,
        _: Option<&str>,
    ) -> R<(LeanAccount, UnifiedSpendingKey)> {
        Err(LeanError::Unsupported("importing accounts through the SDK"))
    }
    fn import_account_ufvk(
        &mut self,
        _: &str,
        _: &UnifiedFullViewingKey,
        _: &AccountBirthday,
        _: AccountPurpose,
        _: Option<&str>,
    ) -> R<LeanAccount> {
        Err(LeanError::Unsupported("importing accounts through the SDK"))
    }
    fn delete_account(&mut self, _: LeanAccountId) -> R<()> {
        Err(LeanError::Unsupported("deleting accounts"))
    }
    /// Addresses with a transparent receiver use the next unused BIP-44
    /// deposit index as their diversifier index, as the SDK store does.
    fn get_next_available_address(
        &mut self,
        account: LeanAccountId,
        request: UnifiedAddressRequest,
    ) -> R<Option<(UnifiedAddress, DiversifierIndex)>> {
        let row = self.account_row(account).cloned().ok_or_else(|| LeanError::Other("no such account".into()))?;
        let ufvk =
            UnifiedFullViewingKey::decode(&self.network, &row.ufvk).map_err(|e| LeanError::Other(e.to_string()))?;
        let a = self.store.next_taddr(&self.network, account.0, lean_t::EXTERNAL)?;
        let j = DiversifierIndex::from(a.index);
        let ua = ufvk.address(j, request).map_err(|e| LeanError::Other(format!("address generation: {e}")))?;
        if ua.transparent() != Some(&a.address) {
            return Err(LeanError::Unsupported("address requests without a transparent receiver"));
        }
        self.store.remember_ua(account.0, &j, &ua.encode(&self.network))?;
        Ok(Some((ua, j)))
    }
    fn get_address_for_index(
        &mut self,
        _: LeanAccountId,
        _: DiversifierIndex,
        _: UnifiedAddressRequest,
    ) -> R<Option<UnifiedAddress>> {
        Err(LeanError::Unsupported("address generation"))
    }
    fn reserve_next_n_ephemeral_addresses(
        &mut self,
        account: LeanAccountId,
        n: usize,
    ) -> R<
        Vec<(zcash_transparent::address::TransparentAddress, zcash_client_backend::wallet::TransparentAddressMetadata)>,
    > {
        (0..n)
            .map(|_| {
                let a = self.store.next_taddr(&self.network, account.0, lean_t::EPHEMERAL)?;
                Ok((a.address, self.taddr_meta(&a)))
            })
            .collect()
    }
    fn reserve_next_n_internal_addresses(
        &mut self,
        account: LeanAccountId,
        n: usize,
    ) -> R<Vec<(TransparentAddress, TransparentAddressMetadata)>> {
        (0..n)
            .map(|_| {
                let a = self.store.next_taddr(&self.network, account.0, lean_t::INTERNAL)?;
                Ok((a.address, self.taddr_meta(&a)))
            })
            .collect()
    }
    fn schedule_next_check(
        &mut self,
        _: &zcash_transparent::address::TransparentAddress,
        _: u32,
    ) -> R<Option<std::time::SystemTime>> {
        Ok(None)
    }
    fn mark_transparent_addresses_exposed(
        &mut self,
        _: &[(zcash_transparent::address::TransparentAddress, BlockHeight)],
    ) -> R<()> {
        Ok(())
    }
    fn notify_address_checked(
        &mut self,
        _: zcash_client_backend::data_api::TransactionsInvolvingAddress,
        _: BlockHeight,
    ) -> R<()> {
        Ok(())
    }
    fn update_chain_tip(&mut self, tip: BlockHeight) -> R<()> {
        self.store.chain_tip = Some(u32::from(tip));
        Ok(())
    }
    fn prune_scan_queue_below(&mut self, _: BlockHeight, _: Option<ScanPriority>) -> R<u64> {
        Ok(0)
    }
    fn put_blocks(
        &mut self,
        _: &ChainState,
        _: Vec<zcash_client_backend::data_api::ScannedBlock<LeanAccountId>>,
    ) -> R<()> {
        Err(LeanError::Unsupported("the SDK scanner (zipherd scans the node store itself)"))
    }
    fn put_received_transparent_utxo(&mut self, _: &WalletTransparentOutput<LeanAccountId>) -> R<u32> {
        Err(LeanError::Unsupported("transparent funds"))
    }
    fn store_decrypted_tx(&mut self, _: DecryptedTransaction<'_, Transaction, LeanAccountId>) -> R<()> {
        Err(LeanError::Unsupported("memos and history"))
    }
    fn set_tx_trust(&mut self, _: TxId, _: bool) -> R<()> {
        Ok(())
    }
    fn store_transactions_to_be_sent(&mut self, txs: &[SentTransaction<'_, LeanAccountId>]) -> R<()> {
        for sent in txs {
            let tx = sent.tx();
            let mut raw = vec![];
            tx.write(&mut raw)?;
            let mut nfs: Vec<(Pool, Bytes32)> = vec![];
            if let Some(b) = tx.sapling_bundle() {
                nfs.extend(b.shielded_spends().iter().map(|s| (Pool::Sapling, s.nullifier().0)));
            }
            if let Some(b) = tx.orchard_bundle() {
                nfs.extend(b.actions().iter().map(|a| (Pool::Orchard, a.nullifier().to_bytes())));
            }
            if let Some(b) = tx.ironwood_bundle() {
                nfs.extend(b.actions().iter().map(|a| (Pool::Ironwood, a.nullifier().to_bytes())));
            }
            let prevouts: Vec<(Bytes32, u32)> = tx
                .transparent_bundle()
                .map(|b| b.vin.iter().map(|i| (*i.prevout().hash(), i.prevout().n())).collect())
                .unwrap_or_default();
            // Our own consolidation address (internal): a merge into change,
            // recorded like change (see `apply_tx`), not as a send.
            let consolidation = self
                .store
                .accounts
                .iter()
                .find(|a| a.id == sent.funding_account().0)
                .and_then(|a| UnifiedFullViewingKey::decode(&self.network, &a.ufvk).ok())
                .and_then(|k| crate::mining::consolidation_ua(&k, self.network));
            // Send rows with the exact addresses that were requested.
            let sent_rows: Vec<lean_h::OutRow> = sent
                .outputs()
                .iter()
                .filter_map(|o| match o.recipient() {
                    // The hop of a TEX payment is our own one-time address: an
                    // internal step, recorded like change (see `apply_tx`).
                    zcash_client_backend::wallet::Recipient::External { recipient_address, .. }
                        if recipient_address
                            .clone()
                            .convert_if_network::<zcash_keys::address::Address>(self.network.network_type())
                            .ok()
                            .and_then(|a| match a {
                                zcash_keys::address::Address::Transparent(t) => Some(t),
                                _ => None,
                            })
                            .and_then(|t| self.store.taddr_by_script(&crate::wallet::script_bytes(&t)))
                            .is_some_and(|a| a.scope == lean_t::EPHEMERAL) =>
                    {
                        None
                    }
                    zcash_client_backend::wallet::Recipient::External { recipient_address, .. }
                        if consolidation.as_deref() == Some(recipient_address.encode().as_str()) =>
                    {
                        None
                    }
                    zcash_client_backend::wallet::Recipient::External { recipient_address, output_pool } => {
                        Some(lean_h::OutRow {
                            pool: match output_pool {
                                PoolType::Transparent => lean_h::P_TRANSPARENT,
                                PoolType::Shielded(ShieldedPool::Sapling) => 2,
                                PoolType::Shielded(ShieldedPool::Orchard) => 3,
                                PoolType::Shielded(ShieldedPool::Ironwood) => 4,
                            },
                            index: o.output_index() as u32,
                            account: sent.funding_account().0,
                            kind: lean_h::SEND,
                            address: Some(recipient_address.encode()),
                            value_zat: u64::from(o.value()),
                            memo: o.memo().and_then(|m| lean_h::meaningful_memo(m.as_array())),
                        })
                    }
                    zcash_client_backend::wallet::Recipient::InternalTransparent { recipient_address, .. } => {
                        Some(lean_h::OutRow {
                            pool: lean_h::P_TRANSPARENT,
                            index: o.output_index() as u32,
                            account: sent.funding_account().0,
                            kind: lean_h::SEND,
                            address: Some(crate::wallet::encode_taddr(recipient_address, self.network)),
                            value_zat: u64::from(o.value()),
                            memo: None,
                        })
                    }
                    _ => None,
                })
                .collect();
            self.store.record_sent(
                *tx.txid().as_ref(),
                &raw,
                u32::from(sent.target_height()),
                u32::from(tx.expiry_height()),
                u64::from(sent.fee_amount()),
                sent.funding_account().0,
                &nfs,
                &prevouts,
            )?;
            // The send and the holds on its inputs are on disk: from here it is
            // committed and must be broadcast. Its history rows are a second
            // write; if that one fails, failing the commit would make the
            // caller abandon a send the wallet keeps (inputs held, never
            // broadcast). The history pass records it from the transaction
            // once it is mined (the exact requested addresses of transparent
            // recipients may then be missing from its rows).
            if let Err(e) = self.store.apply_tx(&self.network, tx, &raw, &lean_h::Mined::default(), &sent_rows) {
                tracing::error!(
                    "send {} is committed but recording its history failed ({e:#}); \
                     its history is recorded once it is mined",
                    tx.txid()
                );
            }
        }
        Ok(())
    }
    fn truncate_to_height(&mut self, h: BlockHeight) -> R<BlockHeight> {
        self.store.rewind(u32::from(h))?;
        Ok(h)
    }
    fn truncate_to_chain_state(&mut self, _: ChainState) -> R<()> {
        Err(LeanError::Unsupported("truncating to a chain state"))
    }
    fn rewind_to_chain_state(
        &mut self,
        _: ChainState,
        _: HashSet<LeanAccountId>,
    ) -> Result<(), zcash_client_backend::data_api::error::RewindError<LeanAccountId, LeanError>> {
        Err(zcash_client_backend::data_api::error::RewindError::DataSource(LeanError::Unsupported(
            "rewinding to a chain state",
        )))
    }
    fn set_transaction_status(&mut self, _: TxId, _: TransactionStatus) -> R<()> {
        Ok(())
    }
    fn notify_transaction_enhancement_not_found(&mut self, _: TxId) -> R<()> {
        Ok(())
    }
}

impl WalletCommitmentTrees for LeanDb<'_> {
    type Error = Infallible;
    type SaplingShardStore<'a> = MemoryShardStore<sapling::Node, BlockHeight>;
    type OrchardShardStore<'a> = MemoryShardStore<orchard::tree::MerkleHashOrchard, BlockHeight>;

    fn with_sapling_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F: FnMut(&'a mut ShardTree<Self::SaplingShardStore<'a>, 32, 16>) -> Result<A, E>,
        E: From<ShardTreeError<Infallible>>,
    {
        self.with_tree(Pool::Sapling, |t| callback(t)).map_err(tree_err)?
    }
    fn put_sapling_subtree_roots(
        &mut self,
        start: u64,
        roots: &[CommitmentTreeRoot<sapling::Node>],
    ) -> Result<(), ShardTreeError<Infallible>> {
        put_roots(&mut self.store.node_roots[0], start, roots);
        Ok(())
    }
    fn get_sapling_subtree_root(&mut self, i: u64) -> Result<Option<sapling::Node>, ShardTreeError<Infallible>> {
        Ok(self.store.node_roots[0].get(i as usize).and_then(|b| sapling::Node::read(&b[..]).ok()))
    }
    fn with_orchard_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F: FnMut(&'a mut ShardTree<Self::OrchardShardStore<'a>, 32, 16>) -> Result<A, E>,
        E: From<ShardTreeError<Infallible>>,
    {
        self.with_tree(Pool::Orchard, |t| callback(t)).map_err(tree_err)?
    }
    fn put_orchard_subtree_roots(
        &mut self,
        start: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Infallible>> {
        put_roots(&mut self.store.node_roots[1], start, roots);
        Ok(())
    }
    fn get_orchard_subtree_root(
        &mut self,
        i: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Infallible>> {
        Ok(self.store.node_roots[1].get(i as usize).and_then(|b| orchard::tree::MerkleHashOrchard::read(&b[..]).ok()))
    }
    fn with_ironwood_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<Option<A>, E>
    where
        for<'a> F: FnMut(&'a mut ShardTree<Self::OrchardShardStore<'a>, 32, 16>) -> Result<A, E>,
        E: From<ShardTreeError<Infallible>>,
    {
        self.with_tree(Pool::Ironwood, |t| callback(t)).map_err(tree_err)?.map(Some)
    }
    fn put_ironwood_subtree_roots(
        &mut self,
        start: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Infallible>> {
        put_roots(&mut self.store.node_roots[2], start, roots);
        Ok(())
    }
    fn get_ironwood_subtree_root(
        &mut self,
        i: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Infallible>> {
        Ok(self.store.node_roots[2].get(i as usize).and_then(|b| orchard::tree::MerkleHashOrchard::read(&b[..]).ok()))
    }
}

fn put_roots<H: HashSer>(dst: &mut Vec<Bytes32>, start: u64, roots: &[CommitmentTreeRoot<H>]) {
    for (i, r) in roots.iter().enumerate() {
        let idx = start as usize + i;
        let mut b = vec![];
        r.root_hash().write(&mut b).expect("write to vec");
        let Ok(b) = <[u8; 32]>::try_from(b) else { continue };
        if dst.len() <= idx {
            dst.resize(idx + 1, [0; 32]);
        }
        dst[idx] = b;
    }
}

/// Tree construction failures surface as an incomplete tree to the SDK; the
/// cause is logged (and [`LeanDb::check_anchor`] reports it before a send).
fn tree_err<E: From<ShardTreeError<Infallible>>>(e: LeanError) -> E {
    tracing::error!("building the witness tree failed: {e}");
    E::from(ShardTreeError::Query(shardtree::error::QueryError::TreeIncomplete(vec![Address::from_parts(
        Level::from(32),
        0,
    )])))
}

/// Build, prove and sign a transaction for `job` from `account` in the lean
/// store. Proposals, change, fees and PCZT creation are the SDK's (the same
/// rules as `send::build_signed`); this store supplies notes, UTXOs, witnesses
/// and addresses. [`prepare`] then [`crate::send::Prepared::finish`]: callers
/// that share the store call them apart and release it in between.
pub fn build_signed(
    db: &mut LeanDb<'_>,
    account: u32,
    seed: &SecretVec<u8>,
    sapling_params: &std::path::Path,
    job: crate::send::Job,
) -> Result<crate::send::Signed, crate::send::SendError> {
    prepare(db, account, seed, job)?.finish(sapling_params)
}

/// The half of a build that needs the store: the proposal, the size check,
/// witnesses and the unproved PCZT, and the keys that will sign it. Proving
/// and signing ([`crate::send::Prepared::finish`]) need nothing from the store.
pub fn prepare(
    db: &mut LeanDb<'_>,
    account: u32,
    seed: &SecretVec<u8>,
    job: crate::send::Job,
) -> Result<crate::send::Prepared, crate::send::SendError> {
    use crate::send::{Job, Prepared, Unproved};

    // Signed elsewhere: only finalized here; the seed is not used.
    let job = match job {
        Job::Presigned(p) => return Ok(Prepared::Presigned(p)),
        // Ironwood into a Bonsai address: built, proved and signed in one go
        // (from NU8).
        Job::PayPq { to, amount, policy } => {
            return Ok(Prepared::Signed(Box::new(pay_pq(db, account, seed, &to, amount, policy)?)));
        }
        // From transparent or Bonsai coins: built and signed here, recorded and
        // committed by the caller like every other send.
        Job::PqSend { source, to, amount, coins, funding, pq_shield_fee_rule, .. } => {
            let network = db.network;
            let (payment, record) = crate::lean_pq::pay_signed(
                db.store,
                network,
                seed,
                account,
                source,
                &coins,
                &funding,
                &to,
                amount,
                pq_shield_fee_rule,
            )
            .map_err(|e| crate::send::wallet_err(format!("{e:#}")))?;
            let txid = zcash_protocol::TxId::from_hex(&payment.txid)
                .ok_or_else(|| crate::send::wallet_err("the payment's txid does not parse"))?;
            return Ok(Prepared::Signed(Box::new(crate::send::Signed {
                pczt: None,
                pq: Some(record),
                txid,
                raw: payment.raw,
                expiry_height: payment.expiry,
                sapling: None,
                parent: None,
            })));
        }
        job => job,
    };
    let usk = account_usk(db, account, seed)?;
    let started = std::time::Instant::now();
    let unproved = match job {
        Job::PayTex { tex, amount, policy } => pay_tex(db, account, usk, tex, amount, policy)?,
        job => {
            let pczt = propose_pczt(db, account, job, None)?;
            let keys = signing_keys(db, account, &usk, &pczt)?;
            Unproved { pczt, usk, keys, parent: None }
        }
    };
    let leaves: usize = db.store.shards.iter().map(|sh| sh.leaves.len()).sum();
    tracing::info!(
        target: "zipherd::timing",
        "build: propose + witnesses + pczt {:.0} ms ({leaves} current-shard leaves); proving follows",
        started.elapsed().as_secs_f64() * 1e3
    );
    Ok(Prepared::Unproved(Box::new(unproved)))
}

/// The spending key of `account`, which must match its stored viewing key.
fn account_usk(
    db: &LeanDb<'_>,
    account: u32,
    seed: &SecretVec<u8>,
) -> Result<UnifiedSpendingKey, crate::send::SendError> {
    use crate::send::wallet_err;
    let row = db.store.accounts.iter().find(|a| a.id == account).ok_or_else(|| wallet_err("no such account"))?;
    let index =
        zip32::AccountId::try_from(row.zip32_index.unwrap_or(0)).map_err(|_| wallet_err("bad account index"))?;
    let usk = UnifiedSpendingKey::from_seed(&db.network, seed.expose_secret(), index)
        .map_err(|e| wallet_err(format!("key derivation failed: {e:?}")))?;
    if usk.to_unified_full_viewing_key().text(&db.network).map_err(wallet_err)? != row.ufvk {
        return Err(wallet_err("the unlocked seed does not match this account"));
    }
    Ok(usk)
}

/// Propose `job` and turn it into an unproved, unsigned PCZT (`expiry`:
/// the transaction's expiry height, default the builder's).
pub(crate) fn propose_pczt(
    db: &mut LeanDb<'_>,
    account: u32,
    job: crate::send::Job,
    expiry: Option<BlockHeight>,
) -> Result<pczt::Pczt, crate::send::SendError> {
    use crate::rpc::code;
    use crate::send::{Job, SendError, Source, wallet_err};
    use zcash_client_backend::data_api::MaxSpendMode;
    use zcash_client_backend::data_api::wallet::input_selection::{
        GreedyInputSelector, LockedInputPolicy, SpendPolicy, TransparentSpendPolicy,
    };
    use zcash_client_backend::data_api::wallet::{propose_send_max_transfer, propose_transfer};
    use zcash_client_backend::fees::{StandardFeeRule, TransparentChangePolicy};
    let network = db.network;
    let id = LeanAccountId(account);
    let change = crate::send::change_strategy();
    Ok(match job {
        Job::PayTex { .. } => {
            return Err(SendError::new(code::INVALID_ADDRESS, "A TEX payment cannot be built as one transaction"));
        }
        Job::PayPq { .. } | Job::PqSend { .. } => {
            return Err(SendError::new(code::INVALID_PARAMETER, "A post-quantum payment cannot be built as one PCZT"));
        }
        Job::Presigned(_) => return Err(wallet_err("a signed transaction is not built again")),
        Job::Payout { request, policy, max_fee_zat } => {
            let p = propose_payout(db, account, request, policy)?;
            check_fee(proposal_fee(&p), max_fee_zat)?;
            lean_pczt(db, id, &p, expiry)?
        }
        Job::SpendNotes { notes, to, max_fee_zat } => {
            let p = propose_notes(db, account, &notes, &to)?;
            check_fee(proposal_fee(&p), max_fee_zat)?;
            lean_pczt(db, id, &p, expiry)?
        }
        Job::SweepSapling { max_notes, to } => {
            let notes = sapling_sweep_notes(db, account, max_notes)?.picked;
            if notes.is_empty() {
                return Err(SendError::new(code::INSUFFICIENT_FUNDS, "No spendable Sapling notes to sweep"));
            }
            let p = propose_notes(db, account, &notes, &to)?;
            check_fee(proposal_fee(&p), Some(crate::mining::sweep_fee_cap(notes.len())))?;
            let target = BlockHeight::from(p.min_target_height());
            let expiry = crate::net::sapling_expiry(&network, target, expiry).map_err(wallet_err)?;
            lean_pczt(db, id, &p, expiry)?
        }
        Job::Pay { request, policy, source } => {
            let (spend_policy, change) = match source {
                Source::Shielded => {
                    (SpendPolicy::shielded_pools([ShieldedPool::Orchard, ShieldedPool::Ironwood]), change)
                }
                Source::Transparent(from) => {
                    let t = match from.map(nonempty::NonEmpty::from_vec) {
                        None => TransparentSpendPolicy::any_account_addr(),
                        Some(Some(addrs)) => TransparentSpendPolicy::from_addresses(addrs),
                        Some(None) => return Err(SendError::new(code::INVALID_PARAMETER, "No source addresses")),
                    };
                    (
                        SpendPolicy::shielded_pools([]).with_transparent(t),
                        change.with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed),
                    )
                }
            };
            propose_transfer::<_, _, _, _, Infallible>(
                db,
                &network,
                id,
                &GreedyInputSelector::new(),
                &change,
                request,
                policy,
                &spend_policy,
                None,
                None,
            )
            .map_err(|e| proposal_err(db, e))
            .and_then(|p| lean_pczt(db, id, &p, expiry))?
        }
        Job::SendMax { to, pools, memo, max_notes: Some(max_notes), .. } => {
            let (notes, _) = merge_notes(db, account, &pools, max_notes)?;
            if notes.is_empty() {
                return Err(SendError::new(code::INSUFFICIENT_FUNDS, "Could not find any funds to merge."));
            }
            let p = propose_notes_memo(db, account, &notes, &to, memo)?;
            lean_pczt(db, id, &p, expiry)?
        }
        Job::SendMax { to, pools, memo, policy, max_notes: None } => propose_send_max_transfer::<_, _, _, Infallible>(
            db,
            &network,
            id,
            &pools,
            &StandardFeeRule::Zip317,
            to.to_zcash_address(&network),
            memo,
            MaxSpendMode::MaxSpendable,
            policy,
            &LockedInputPolicy::Exclude,
            None,
        )
        .map_err(|e| proposal_err(db, e))
        .and_then(|p| lean_pczt(db, id, &p, expiry))?,
        Job::Shield { from, filter, threshold, max_utxos, to } => {
            let (p, from) = propose_shield(db, account, from, filter, threshold, max_utxos)?;
            // `z_mergetoaddress` names the address: pay exactly what the
            // shielding would have spent (its inputs, less its fee) to it.
            match to {
                Some(to) => {
                    let merged = merge_to(db, id, &from, &p, &to)?;
                    lean_pczt(db, id, &merged, expiry)?
                }
                None => lean_pczt(db, id, &p, expiry)?,
            }
        }
        Job::ShieldCoinbase { from, to, memo, limit } => {
            let p = propose_coinbase_shield(db, account, from, &to, memo, limit)?;
            lean_pczt(db, id, &p, expiry)?
        }
    })
}

/// A `z_shieldcoinbase` proposal: up to `limit` of the mature coinbase
/// outputs of `from` (`None`: every transparent address of `account`),
/// largest first, paid to `to` less the ZIP 317 fee, with no change.
pub(crate) fn propose_coinbase_shield(
    db: &mut LeanDb<'_>,
    account: u32,
    from: Option<Vec<TransparentAddress>>,
    to: &zcash_keys::address::Address,
    memo: Option<zcash_protocol::memo::MemoBytes>,
    limit: usize,
) -> Result<
    zcash_client_backend::proposal::Proposal<zcash_client_backend::fees::StandardFeeRule, Infallible>,
    crate::send::SendError,
> {
    use zcash_client_backend::data_api::wallet::input_selection::GreedyInputSelector;
    let network = db.network;
    let from = match from {
        Some(addrs) => addrs,
        None => db.store.taddrs.iter().filter(|a| a.account == account).map(|a| a.address).collect(),
    };
    zcash_client_backend::data_api::wallet::propose_shielding_coinbase::<_, _, _, _, Infallible>(
        db,
        &network,
        &GreedyInputSelector::new(),
        &zcash_client_backend::fees::StandardFeeRule::Zip317,
        zcash_protocol::value::Zatoshis::ZERO,
        &from,
        to.to_zcash_address(&network),
        memo,
        Some(limit),
        None,
    )
    .map_err(|e| proposal_err(db, e))
}

/// A proposal over the lean store.
pub(crate) type LeanProposal =
    zcash_client_backend::proposal::Proposal<zcash_client_backend::fees::StandardFeeRule, LeanNoteRef>;

/// The ZIP 317 fee a single-step proposal pays, in zatoshis.
pub(crate) fn proposal_fee(p: &LeanProposal) -> u64 {
    p.steps().iter().map(|s| u64::from(s.balance().fee_required())).sum()
}

/// The shielded notes a proposal spends.
pub(crate) fn proposal_notes(p: &LeanProposal) -> Vec<LeanNoteRef> {
    p.steps()
        .iter()
        .filter_map(|s| s.shielded_inputs())
        .flat_map(|i| i.notes().iter().map(|n| *n.internal_note_id()))
        .collect()
}

/// Refuse a fee over the cap, before anything is signed.
fn check_fee(fee: u64, max: Option<u64>) -> Result<(), crate::send::SendError> {
    match max {
        Some(m) if fee > m => Err(crate::send::SendError::new(
            crate::rpc::code::WALLET_ERROR,
            format!("The fee would be {fee} zatoshis, over the cap of {m}; nothing was signed"),
        )),
        _ => Ok(()),
    }
}

/// Propose one payout transaction: `request` from Orchard/Ironwood notes,
/// one change output. A payout dry run calls exactly this, so its fees are
/// the fees the real transactions pay.
pub(crate) fn propose_payout(
    db: &mut LeanDb<'_>,
    account: u32,
    request: zip321::TransactionRequest,
    policy: ConfirmationsPolicy,
) -> Result<LeanProposal, crate::send::SendError> {
    use zcash_client_backend::data_api::wallet::input_selection::{GreedyInputSelector, SpendPolicy};
    let network = db.network;
    zcash_client_backend::data_api::wallet::propose_transfer::<_, _, _, _, Infallible>(
        db,
        &network,
        LeanAccountId(account),
        &GreedyInputSelector::new(),
        &crate::send::change_strategy_with(false),
        request,
        policy,
        &SpendPolicy::shielded_pools([ShieldedPool::Orchard, ShieldedPool::Ironwood]),
        None,
        None,
    )
    .map_err(|e| proposal_err(db, e))
}

/// What a Sapling sweep would spend now, and what it leaves.
#[derive(Debug, Default)]
pub(crate) struct SaplingSweep {
    /// The notes the next transaction spends, largest first.
    pub picked: Vec<LeanNoteRef>,
    pub picked_zat: u64,
    /// Sweepable notes left for later transactions (over the per-transaction
    /// cap, or not yet deep enough under the default confirmations policy).
    pub remaining: usize,
    pub remaining_zat: u64,
    /// Notes worth no more than the fee their spend adds: never swept.
    pub dust: usize,
    pub dust_zat: u64,
}

/// The default and largest number of Sapling notes one sweep spends: a cap
/// below the size and block-budget limits that keeps proving to about a minute.
pub const SAPLING_SWEEP_DEFAULT: usize = 50;

/// Pick the Sapling notes of `account` the next sweep spends: unspent, not
/// held, mature and anchored under the default policy, worth more than the
/// marginal fee, largest first, at most `max_notes` (and at most what one
/// transaction can spend).
pub(crate) fn sapling_sweep_notes(
    db: &LeanDb<'_>,
    account: u32,
    max_notes: usize,
) -> Result<SaplingSweep, crate::send::SendError> {
    use crate::payout::MARGINAL_FEE;
    let wallet_err = |e: LeanError| crate::send::wallet_err(format!("{e}"));
    let tip = db.store.select_tip().ok_or_else(|| crate::send::wallet_err("the wallet has not scanned yet"))?;
    let target = TargetHeight::from(BlockHeight::from_u32(tip + 1));
    let eligible: HashSet<LeanNoteRef> = db
        .eligible(LeanAccountId(account), &[ShieldedPool::Sapling], target, Some(crate::wallet::default_policy()), &[])
        .into_iter()
        .map(|n| LeanNoteRef { pool: n.pool as u8, position: n.position })
        .collect();
    let mut all: Vec<&lean::Note> = db
        .store
        .notes
        .iter()
        .filter(|n| n.account == account && n.pool == Pool::Sapling && n.spent.is_none())
        // An expired send holds nothing.
        .filter(|n| !crate::lean_m::live(n.pending, tip + 1))
        .collect();
    all.sort_by_key(|n| (std::cmp::Reverse(n.value_zat), n.position));
    let cap = max_notes.min(crate::tx_size::max_spends().unwrap_or(usize::MAX)).max(1);
    let mut out = SaplingSweep::default();
    for n in all {
        let r = LeanNoteRef { pool: n.pool as u8, position: n.position };
        if n.value_zat <= MARGINAL_FEE {
            out.dust += 1;
            out.dust_zat += n.value_zat;
        } else if eligible.contains(&r) && out.picked.len() < cap {
            // Rebuilt now, so a note that cannot be spent fails here, not at proving.
            LeanDb::sapling_note(n).map_err(wallet_err)?;
            out.picked.push(r);
            out.picked_zat += n.value_zat;
        } else {
            out.remaining += 1;
            out.remaining_zat += n.value_zat;
        }
    }
    Ok(out)
}

/// What one `z_mergetoaddress` transaction merges and what it leaves for
/// later calls (zcashd's `merging*` and `remaining*` counters).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct MergeCounts {
    pub merging: usize,
    pub merging_zat: u64,
    pub remaining: usize,
    pub remaining_zat: u64,
    /// Outputs that would be merged but are not yet deep enough to shield
    /// (ZIP 315), counted only when nothing can be merged.
    pub shallow: usize,
}

/// Pick the notes of `account` in `pools` one merge spends: spendable now
/// under the default confirmations policy, unheld, worth more than the
/// marginal fee their spend adds (dust is neither merged nor counted),
/// smallest first so each merge removes as many notes as it can, at most
/// `max_notes`.
pub(crate) fn merge_notes(
    db: &LeanDb<'_>,
    account: u32,
    pools: &[ShieldedPool],
    max_notes: usize,
) -> Result<(Vec<LeanNoteRef>, MergeCounts), crate::send::SendError> {
    use crate::payout::MARGINAL_FEE;
    let tip = db.store.select_tip().ok_or_else(|| crate::send::wallet_err("the wallet has not scanned yet"))?;
    let target = TargetHeight::from(BlockHeight::from_u32(tip + 1));
    let mut notes: Vec<&lean::Note> = db
        .eligible(LeanAccountId(account), pools, target, Some(crate::wallet::default_policy()), &[])
        .into_iter()
        .filter(|n| n.pool != Pool::Sapling && n.value_zat > MARGINAL_FEE)
        .collect();
    notes.sort_by_key(|n| (n.value_zat, n.pool as u8, n.position));
    let mut counts = MergeCounts::default();
    let mut picked = Vec::new();
    for n in notes {
        if picked.len() < max_notes {
            picked.push(LeanNoteRef { pool: n.pool as u8, position: n.position });
            counts.merging += 1;
            counts.merging_zat += n.value_zat;
        } else {
            counts.remaining += 1;
            counts.remaining_zat += n.value_zat;
        }
    }
    Ok((picked, counts))
}

/// Pick the transparent outputs of `account` (of the addresses `from`, or
/// all) one merge shields: spendable now under the default confirmations
/// policy and `filter`, smallest first, at most `max_utxos`.
pub(crate) fn merge_utxos(
    db: &LeanDb<'_>,
    account: u32,
    from: Option<&[TransparentAddress]>,
    filter: CoinbaseFilter,
    max_utxos: usize,
) -> Result<(HashSet<(Bytes32, u32)>, MergeCounts), crate::send::SendError> {
    let tip = db.store.select_tip().ok_or_else(|| crate::send::wallet_err("the wallet has not scanned yet"))?;
    let target = TargetHeight::from(BlockHeight::from_u32(tip + 1));
    let mut utxos = db.spendable_utxos(target, min_conf(crate::wallet::default_policy()), filter, |a| {
        a.account == account && from.is_none_or(|l| l.contains(&a.address))
    });
    utxos.sort_by_key(|u| (u.value_zat, u.height, u.txid, u.index));
    let mut counts = MergeCounts::default();
    let mut picked = HashSet::new();
    for u in utxos {
        if picked.len() < max_utxos {
            picked.insert((u.txid, u.index));
            counts.merging += 1;
            counts.merging_zat += u.value_zat;
        } else {
            counts.remaining += 1;
            counts.remaining_zat += u.value_zat;
        }
    }
    if picked.is_empty() {
        counts.shallow = db
            .spendable_utxos(target, 1, filter, |a| a.account == account && from.is_none_or(|l| l.contains(&a.address)))
            .len();
    }
    Ok((picked, counts))
}

/// Propose spending exactly `notes` (those of them still spendable) to `to`,
/// less the fee. Nothing else can be selected.
pub(crate) fn propose_notes(
    db: &mut LeanDb<'_>,
    account: u32,
    notes: &[LeanNoteRef],
    to: &zcash_keys::address::Address,
) -> Result<LeanProposal, crate::send::SendError> {
    propose_notes_memo(db, account, notes, to, None)
}

/// [`propose_notes`] with a memo for the output.
pub(crate) fn propose_notes_memo(
    db: &mut LeanDb<'_>,
    account: u32,
    notes: &[LeanNoteRef],
    to: &zcash_keys::address::Address,
    memo: Option<zcash_protocol::memo::MemoBytes>,
) -> Result<LeanProposal, crate::send::SendError> {
    use zcash_client_backend::data_api::MaxSpendMode;
    use zcash_client_backend::data_api::wallet::input_selection::LockedInputPolicy;
    let network = db.network;
    let wanted: HashSet<LeanNoteRef> = notes.iter().copied().collect();
    // From NU8 a transaction that spends Sapling notes spends nothing else
    // (its padded Sapling outputs may not take new funds).
    let sapling = wanted.iter().filter(|n| n.pool == Pool::Sapling as u8).count();
    let pools: &[ShieldedPool] = match sapling {
        0 => &[ShieldedPool::Orchard, ShieldedPool::Ironwood],
        n if n == wanted.len() => &[ShieldedPool::Sapling],
        _ => {
            return Err(crate::send::SendError::new(
                crate::rpc::code::INVALID_PARAMETER,
                "Sapling notes are spent on their own, not with other notes",
            ));
        }
    };
    let saved = db.only.replace(wanted.clone());
    let proposal = zcash_client_backend::data_api::wallet::propose_send_max_transfer::<_, _, _, Infallible>(
        db,
        &network,
        LeanAccountId(account),
        pools,
        &zcash_client_backend::fees::StandardFeeRule::Zip317,
        to.to_zcash_address(&network),
        memo,
        MaxSpendMode::MaxSpendable,
        crate::wallet::default_policy(),
        &LockedInputPolicy::Exclude,
        None,
    );
    db.only = saved;
    let proposal = proposal.map_err(|e| proposal_err(db, e))?;
    // The filter guarantees it; checked again because these spends are automatic.
    if proposal_notes(&proposal).iter().any(|n| !wanted.contains(n)) {
        return Err(crate::send::wallet_err("the proposal selected a note that was not asked for"));
    }
    Ok(proposal)
}

/// The key of each transparent input of `pczt`: the key of the store address
/// its script pays, so a PCZT cannot make the signer use an unrelated key.
fn signing_keys(
    db: &LeanDb<'_>,
    account: u32,
    usk: &UnifiedSpendingKey,
    pczt: &pczt::Pczt,
) -> Result<Vec<(usize, secp256k1::SecretKey)>, crate::send::SendError> {
    use crate::send::{SendError, wallet_err};
    pczt.transparent()
        .inputs()
        .iter()
        .enumerate()
        .map(|(i, input)| {
            let a = db
                .store
                .taddr_by_script(input.script_pubkey())
                .filter(|a| a.account == account)
                .ok_or_else(|| wallet_err(format!("transparent input {i} does not belong to this account")))?;
            let child = NonHardenedChildIndex::from_index(a.index).ok_or_else(|| wallet_err("bad address index"))?;
            let sk = usk
                .transparent()
                .derive_secret_key(lean_t::key_scope(a.scope), child)
                .map_err(|e| wallet_err(format!("transparent key derivation failed: {e:?}")))?;
            Ok((i, sk))
        })
        .collect::<Result<Vec<_>, SendError>>()
}

/// Pay a post-quantum (Bonsai) address from Ironwood notes ("unshielding"),
/// through the post-quantum payment builder: notes with their paths to the
/// anchor `trusted` blocks below the tip ([`anchor_height`]), change to the account's internal Ironwood
/// address. The notes are added largest first until they cover the amount
/// and the fee.
fn pay_pq(
    db: &mut LeanDb<'_>,
    account: u32,
    seed: &SecretVec<u8>,
    to: &str,
    amount: zcash_protocol::value::Zatoshis,
    policy: ConfirmationsPolicy,
) -> Result<crate::send::Signed, crate::send::SendError> {
    use crate::rpc::code;
    use crate::send::{SendError, wallet_err};
    use incrementalmerkletree::Position;
    use orchard::tree::MerkleHashOrchard;
    use zcash_client_backend::pq_transparent::payment::{
        Change, Destination, PaymentAmount, PaymentError, SelectedCoin, propose,
    };
    use zcash_primitives::transaction::fees::zip317::FeeRule;

    let network = db.network;
    crate::lean_pq::active(&network, db.store.pq_next_height()).map_err(wallet_err)?;
    let row =
        db.store.accounts.iter().find(|a| a.id == account).cloned().ok_or_else(|| wallet_err("no such account"))?;
    let index =
        zip32::AccountId::try_from(row.zip32_index.unwrap_or(0)).map_err(|_| wallet_err("bad account index"))?;
    let usk = UnifiedSpendingKey::from_seed(&network, seed.expose_secret(), index)
        .map_err(|e| wallet_err(format!("key derivation failed: {e:?}")))?;
    let ufvk = usk.to_unified_full_viewing_key();
    if ufvk.text(&network).map_err(wallet_err)? != row.ufvk {
        return Err(wallet_err("the unlocked seed does not match this account"));
    }
    let fvk = ufvk.orchard().cloned().ok_or_else(|| wallet_err("this account has no Orchard key"))?;
    let scanned = db.store.scanned_height().ok_or_else(|| wallet_err("the wallet has not scanned yet"))?;
    let target_u = db.store.chain_tip.unwrap_or(scanned).max(scanned) + 1;
    let target = BlockHeight::from_u32(target_u);
    // Notes and the anchor as every other send chooses them (and as
    // `send_rpc` records the anchor): at `Store::select_tip`. The transaction
    // itself (branch, expiry) is built for the node's next block.
    let select_u = db.store.select_tip().unwrap_or(scanned) + 1;
    let anchor = anchor_height(select_u, policy.trusted().get());
    let destination = Destination::from_payment_address(&network, target, to)
        .map_err(|e| SendError::new(code::INVALID_ADDRESS, format!("{to}: {e:?}")))?
        .ok_or_else(|| SendError::new(code::INVALID_ADDRESS, format!("{to} is not a post-quantum address")))?;
    let change = Change::Ironwood {
        network: network.network_type(),
        address: fvk.address_at(0u32, orchard::keys::Scope::Internal),
        ovk: None,
    };
    let mut notes: Vec<lean::Note> = db
        .eligible(
            LeanAccountId(account),
            &[ShieldedPool::Ironwood],
            TargetHeight::from(BlockHeight::from_u32(select_u)),
            Some(policy),
            &[],
        )
        .into_iter()
        .cloned()
        .collect();
    notes.sort_by_key(|n| std::cmp::Reverse(n.value_zat));
    let mut selected = vec![];
    let mut nullifiers = vec![];
    crate::net::check_default_expiry(&network, target).map_err(wallet_err)?;
    let mut quoted = None;
    for n in &notes {
        let note = LeanDb::orchard_note(n).map_err(|e| wallet_err(format!("{e}")))?;
        let path = db
            .with_tree::<MerkleHashOrchard, _>(Pool::Ironwood, |t| {
                t.witness_at_checkpoint_id(Position::from(n.position), &BlockHeight::from_u32(anchor))
            })
            .map_err(|e| wallet_err(format!("{e}")))?
            .map_err(|e| wallet_err(format!("witness: {e:?}")))?
            .ok_or_else(|| wallet_err(format!("no witness for the note at {}", n.position)))?;
        selected.push(SelectedCoin::Ironwood { note, path: orchard::tree::MerklePath::from(path), fvk: fvk.clone() });
        nullifiers.push((Pool::Ironwood, n.nf));
        match propose(
            &network,
            target,
            &selected,
            &destination,
            PaymentAmount::Exact(amount),
            Some(&change),
            &FeeRule::standard(),
        ) {
            Ok(q) => {
                quoted = Some(q);
                break;
            }
            Err(PaymentError::InsufficientFunds) => continue,
            Err(e) => return Err(wallet_err(format!("post-quantum payment: {e:?}"))),
        }
    }
    let quoted = quoted
        .ok_or_else(|| SendError::new(code::INSUFFICIENT_FUNDS, "Insufficient funds for this post-quantum payment"))?;
    let fee_zat = quoted.fee.into_u64();
    let mut pczt = quoted.pczt;
    pczt.finalize_io().map_err(|e| wallet_err(format!("finalizing the payment: {e:?}")))?;
    let pk = zcash_primitives::transaction::builder::cached_orchard_proving_key(
        orchard::circuit::OrchardCircuitVersion::PostNu6_3,
    )
    .map_err(|e| wallet_err(format!("Orchard circuit unavailable: {e:?}")))?;
    pczt.prove(pk).map_err(|e| wallet_err(format!("proving: {e:?}")))?;
    let ask = orchard::keys::SpendAuthorizingKey::from(usk.orchard());
    pczt.sign_ironwood(&ask).map_err(|e| wallet_err(format!("signing Ironwood spends: {e:?}")))?;
    let pczt = pczt.finalize().map_err(|e| wallet_err(format!("finalizing signatures: {e:?}")))?;
    let tx = pczt.extract().map_err(|e| wallet_err(format!("extracting the transaction: {e:?}")))?;
    let mut raw = vec![];
    tx.write(&mut raw).map_err(|e| wallet_err(format!("serializing: {e}")))?;
    Ok(crate::send::Signed {
        pczt: None,
        pq: Some(crate::lean_pq::PqRecord {
            raw: raw.clone(),
            target: u32::from(target),
            fee_zat,
            account,
            nullifiers,
            prevouts: vec![],
        }),
        txid: tx.txid(),
        raw,
        expiry_height: u32::from(tx.expiry_height()),
        sapling: None,
        parent: None,
    })
}

/// ZIP 317 fee of the TEX hop: one P2PKH input, one P2PKH output.
pub const TEX_HOP_FEE: u64 = 10_000;

/// Pay a TEX address (ZIP 320). A TEX recipient may only be paid from
/// transparent inputs, so this builds two transactions: the first pays
/// `amount` plus the hop's fee from shielded funds to a fresh one-time
/// address of the account, the second spends exactly that output to the TEX
/// address. Both are prepared before either is proved; the second is returned
/// with the first as its `parent`. (A transaction's id does not cover its
/// proofs or signatures, so the second can name the first's output unproved.)
fn pay_tex(
    db: &mut LeanDb<'_>,
    account: u32,
    usk: UnifiedSpendingKey,
    tex: [u8; 20],
    amount: zcash_protocol::value::Zatoshis,
    policy: ConfirmationsPolicy,
) -> Result<crate::send::Unproved, crate::send::SendError> {
    use crate::send::{Job, Recipient, SendError, Source, Unproved, wallet_err};
    use zcash_client_backend::fees::{StandardFeeRule, TransactionBalance};
    use zcash_client_backend::proposal::Proposal;
    use zcash_protocol::value::Zatoshis;
    use zcash_transparent::bundle::{OutPoint, TxOut};
    let network = db.network;
    let hop_fee = Zatoshis::const_from_u64(TEX_HOP_FEE);
    let funded = (amount + hop_fee).ok_or_else(|| wallet_err("amount out of range"))?;
    let hop = db.store.next_taddr(&network, account, lean_t::EPHEMERAL).map_err(|e| wallet_err(format!("{e:#}")))?;
    let request =
        crate::send::build_request(network, &[Recipient { address: hop.encoded.clone(), amount: funded, memo: None }])?;
    let pczt1 = propose_pczt(db, account, Job::Pay { request, policy, source: Source::Shielded }, None)?;
    let keys1 = signing_keys(db, account, &usk, &pczt1)?;
    let txid1 = crate::offline::txid(&pczt1).map_err(wallet_err)?;

    // The hop output of the first transaction.
    let tip = db.store.chain_tip.or(db.store.scanned_height()).unwrap_or(0);
    let target = BlockHeight::from_u32(tip + 1);
    let vout = pczt1
        .transparent()
        .outputs()
        .iter()
        .position(|o| *o.script_pubkey() == hop.script && *o.value() == u64::from(funded))
        .ok_or_else(|| wallet_err("the first transaction has no output to the one-time address"))?;
    let input = WalletTransparentOutput::from_parts(
        OutPoint::new(*txid1.as_ref(), vout as u32),
        TxOut::new(funded, zcash_transparent::address::Script(zcash_script::script::Code(hop.script.clone()))),
        None,
        None,
        None,
        None,
    )
    .ok_or_else(|| wallet_err("the one-time output has no address"))?;

    // The second: exactly that output to the TEX address, no change.
    let to = zcash_keys::address::Address::Tex(tex).to_zcash_address(&network);
    let payment = zip321::Payment::without_memo(to, amount);
    let request = zip321::TransactionRequest::new(vec![payment])
        .map_err(|e| SendError::new(crate::rpc::code::INVALID_PARAMETER, format!("Invalid request: {e}")))?;
    let balance = TransactionBalance::new(vec![], hop_fee).map_err(|e| wallet_err(format!("{e:?}")))?;
    let proposal = Proposal::single_step(
        request,
        [(0usize, PoolType::Transparent)].into_iter().collect(),
        vec![input],
        None::<zcash_client_backend::proposal::ShieldedInputs<LeanNoteRef>>,
        BlockHeight::from_u32(tip),
        balance,
        StandardFeeRule::Zip317,
        TargetHeight::from(target),
        policy,
        false,
        network.is_nu_active(zcash_protocol::consensus::NetworkUpgrade::Nu6_3, target),
    )
    .map_err(|e| wallet_err(format!("the TEX hop is not a valid transaction: {e}")))?;
    let pczt2 = lean_pczt(db, LeanAccountId(account), &proposal, None)?;
    let keys2 = signing_keys(db, account, &usk, &pczt2)?;
    let first = Unproved { pczt: pczt1, usk: usk.clone(), keys: keys1, parent: None };
    Ok(Unproved { pczt: pczt2, usk, keys: keys2, parent: Some(Box::new(first)) })
}

/// For a refused oversized proposal: how much the largest notes one
/// transaction can spend beside the same outputs would pay.
fn size_hint<FeeRuleT, N>(
    db: &LeanDb<'_>,
    id: LeanAccountId,
    proposal: &zcash_client_backend::proposal::Proposal<FeeRuleT, N>,
) -> Option<String> {
    let step = proposal.steps().first();
    step.shielded_inputs()?;
    let outputs = step.payment_pools().len() + step.balance().proposed_change().len();
    let inputs = max_inputs_beside(outputs);
    if inputs == 0 {
        return None;
    }
    let mut values: Vec<u64> = db
        .eligible(
            id,
            &[ShieldedPool::Orchard, ShieldedPool::Ironwood],
            proposal.min_target_height(),
            Some(proposal.confirmations_policy()),
            &[],
        )
        .into_iter()
        .map(|n| n.value_zat)
        .collect();
    values.sort_unstable_by(|a, b| b.cmp(a));
    let n = values.len().min(inputs);
    let total: u64 = values.iter().take(n).sum();
    Some(format!(
        "it spends {} notes; the {n} largest notes one transaction can spend hold {}.{:08} ZEC",
        step.shielded_inputs().map_or(0, |i| i.notes().len()),
        total / 100_000_000,
        total % 100_000_000
    ))
}

/// How many notes one transaction can spend beside `outputs` shielded
/// outputs under the size limit (in one Ironwood bundle, beside a padded
/// second bundle).
pub(crate) fn max_inputs_beside(outputs: usize) -> usize {
    let fits = |n: usize| {
        crate::tx_size::fits(&crate::tx_size::Shape {
            orchard_actions: 2,
            ironwood_actions: n.max(outputs).max(2),
            ..Default::default()
        })
    };
    let mut n = 0;
    while n < 10_000 && fits(n + 1) {
        n += 1;
    }
    n
}

/// The expiry to build `proposal` with: `requested`, or the libraries'
/// default, clamped below the next network upgrade ([`crate::net::clamp_expiry`]).
/// `None` keeps the libraries' own choice when nothing needs clamping.
pub(crate) fn upgrade_safe_expiry<FeeRuleT, N>(
    network: &crate::net::Network,
    proposal: &zcash_client_backend::proposal::Proposal<FeeRuleT, N>,
    requested: Option<BlockHeight>,
) -> Result<Option<BlockHeight>, crate::send::SendError> {
    let target = BlockHeight::from(proposal.min_target_height());
    let expiry = requested
        .unwrap_or_else(|| target + zcash_primitives::transaction::builder::default_tx_expiry_delta(network, target));
    let clamped = crate::net::clamp_expiry(network, target, expiry)
        .map_err(|e| crate::send::SendError::new(crate::rpc::code::WALLET_ERROR, e))?;
    Ok(if clamped == expiry { requested } else { Some(clamped) })
}

pub(crate) fn lean_pczt<FeeRuleT, N>(
    db: &mut LeanDb<'_>,
    id: LeanAccountId,
    proposal: &zcash_client_backend::proposal::Proposal<FeeRuleT, N>,
    expiry: Option<BlockHeight>,
) -> Result<pczt::Pczt, crate::send::SendError>
where
    FeeRuleT: zcash_primitives::transaction::fees::FeeRule,
    FeeRuleT::Error: std::fmt::Display,
    N: std::fmt::Display,
{
    use crate::rpc::code;
    use crate::send::SendError;
    if proposal.steps().len() != 1 {
        return Err(SendError::new(code::WALLET_ERROR, "This payment needs a multi-step transaction"));
    }
    let network = db.network;
    // Before any witness is computed or anything proved: a transaction nodes
    // would not relay is refused at once, with what one could pay instead.
    let shape = crate::tx_size::Shape::of_proposal(proposal, &network).map_err(crate::send::wallet_err)?;
    if !crate::tx_size::fits(&shape) {
        let hint = size_hint(db, id, proposal);
        crate::tx_size::check_shape(&shape, hint.as_deref())?;
    }
    let expiry = upgrade_safe_expiry(&network, proposal, expiry)?;
    zcash_client_backend::data_api::wallet::create_pczt_from_proposal::<_, _, Infallible, _, Infallible, _>(
        db,
        &network,
        id,
        zcash_client_backend::wallet::OvkPolicy::Sender,
        proposal,
        expiry,
        zcash_primitives::transaction::builder::BundlePadding::DEFAULT,
    )
    .map_err(|e| SendError::new(code::WALLET_ERROR, format!("Could not create the transaction: {e}")))
    .inspect(|pczt| {
        let built = crate::tx_size::Shape::of(pczt);
        if built != shape {
            tracing::warn!("the proposal's shape {shape:?} differs from the built transaction's {built:?}");
        }
    })
}

#[cfg(test)]
mod path_subtree_tests {
    use super::{PathNote, path_subtree};
    use crate::lean::Bytes32;
    use incrementalmerkletree::{Address, Hashable, Level, Position};
    use shardtree::LocatedTree;
    use zcash_primitives::merkle_tree::HashSer;

    type H = sapling::Node;

    fn bytes(h: &H) -> Bytes32 {
        let mut v = Vec::new();
        h.write(&mut v).unwrap();
        v.try_into().unwrap()
    }

    /// Builds a full subtree of `2^level` distinct leaves, picks `ours`
    /// positions, and checks the one-pass tree built from only their paths
    /// gives the full tree's root and each note's exact path.
    fn check(level: u8, ours: &[u64]) -> usize {
        let size = 1u64 << level;
        let mut leaf = H::empty_leaf();
        let mut levels: Vec<Vec<H>> = vec![
            (0..size)
                .map(|_| {
                    leaf = H::combine(Level::from(31), &leaf, &H::empty_leaf());
                    leaf
                })
                .collect(),
        ];
        for l in 0..level {
            let below = &levels[l as usize];
            let up = below.chunks(2).map(|p| H::combine(Level::from(l), &p[0], &p[1])).collect();
            levels.push(up);
        }
        let root = levels[level as usize][0];

        let cms: Vec<Bytes32> = ours.iter().map(|&p| bytes(&levels[0][p as usize])).collect();
        let paths: Vec<Vec<Bytes32>> = ours
            .iter()
            .map(|&p| (0..level).map(|l| bytes(&levels[l as usize][((p >> l) ^ 1) as usize])).collect())
            .collect();
        let mut notes: Vec<PathNote<'_>> =
            ours.iter().enumerate().map(|(i, &p)| PathNote { position: p, cm: &cms[i], path: &paths[i] }).collect();
        notes.sort_unstable_by_key(|n| n.position);

        // Every hash attached while building equals the hash computed from
        // the full tree, and without the top hash the root is still exact.
        let bare = path_subtree::<H>(level, 0, &notes, None).unwrap();
        let checked = annotations_match(&bare, level, 0, &levels);
        let bare = LocatedTree::from_parts(Address::from_parts(Level::from(level), 0), bare).unwrap();
        assert_eq!(bare.root_hash(Position::from(1u64 << level)).unwrap(), root, "root without the top hash");

        let t = std::time::Instant::now();
        let node = path_subtree::<H>(level, 0, &notes, Some(root)).unwrap();
        let built = t.elapsed();
        let located = LocatedTree::from_parts(Address::from_parts(Level::from(level), 0), node).unwrap();
        let end = Position::from(size);
        assert_eq!(located.root_hash(end).unwrap(), root, "root");
        for &p in ours {
            let w = located.witness(Position::from(p), end).unwrap();
            let want: Vec<H> = (0..level).map(|l| levels[l as usize][((p >> l) ^ 1) as usize]).collect();
            assert_eq!(w, want, "path of {p}");
        }
        assert_eq!(
            located.marked_positions().into_iter().map(u64::from).collect::<Vec<_>>(),
            {
                let mut o = ours.to_vec();
                o.sort_unstable();
                o
            },
            "marks"
        );
        assert!(built.as_millis() < 2_000, "building took {built:?}");
        checked
    }

    /// Walks `t` (the subtree at `level`, `index`) and checks each parent's
    /// attached hash against the reference levels; returns how many it checked.
    fn annotations_match(t: &shardtree::PrunableTree<H>, level: u8, index: u64, levels: &[Vec<H>]) -> usize {
        match &**t {
            shardtree::Node::Parent { ann, left, right } => {
                let mut n = 0;
                if let Some(h) = ann {
                    assert_eq!(**h, levels[level as usize][index as usize], "hash at level {level} index {index}");
                    n += 1;
                }
                n + annotations_match(left, level - 1, index << 1, levels)
                    + annotations_match(right, level - 1, (index << 1) | 1, levels)
            }
            _ => 0,
        }
    }

    #[test]
    fn one_note_and_neighbours() {
        check(4, &[0]);
        check(4, &[15]);
        check(4, &[6, 7]);
        check(4, &(0..16).collect::<Vec<_>>());
    }

    #[test]
    fn thousands_of_notes_in_one_shard() {
        // A mining wallet: most leaves of a shard are ours, packed and spread.
        let mut ours: Vec<u64> = (0..1024).collect();
        let mut x = 7u64;
        for _ in 0..2_000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ours.push(1024 + (x >> 33) % 3072);
        }
        ours.sort_unstable();
        ours.dedup();
        let attached = check(12, &ours);
        assert!(attached > 100, "only {attached} hashes attached");
    }
}
