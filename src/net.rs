//! zipherd's consensus parameters: Mainnet and Testnet as Common defines
//! them, plus a local regtest network whose upgrade activation heights come
//! from the configuration (`[regtest]`). Regtest is never chosen implicitly:
//! it takes `--regtest` or `chain = "regtest"`, and at startup the node must
//! have the regtest genesis block and the same activation heights
//! ([`check_node`]).
//!
//! On Testnet the NU8 activation height can move: Common sets one, but the
//! post-quantum transparent upgrade is still a draft and a test network can
//! fork at another height. With a node backend zipherd reads it from the node
//! (`getblockchaininfo`) at startup and on every sync pass, so it follows a
//! test network that moves its fork; `nu8_height` in the configuration pins
//! it instead. Mainnet never takes it from the node: Common 7.0 fixes it at
//! 3,685,000 ([`MAIN_NU8_HEIGHT`]), and a node that reports another height,
//! or none (Zakura before v1.10.0, which stops at 3,678,627), is reported
//! ([`check_mainnet_node`]). Regtest takes it from `[regtest] nu8` like every
//! other upgrade.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use serde::Deserialize;
use zcash_protocol::consensus::{self, BlockHeight, BranchId, NetworkType, NetworkUpgrade, Parameters};
use zcash_protocol::local_consensus::LocalNetwork;

/// Genesis block hashes (display order), as `getblockhash 0` returns them.
pub const MAIN_GENESIS: &str = "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08";
#[cfg(test)]
pub const TEST_GENESIS: &str = "05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38";
pub const REGTEST_GENESIS: &str = "029f11d80ef9765602235e1bc9727e3eb6ba20839319f761fee920d63401e327";

/// The network upgrades a regtest configuration can activate, in order, with
/// their `[regtest]` key.
pub const UPGRADES: [(NetworkUpgrade, &str); 12] = [
    (NetworkUpgrade::Overwinter, "overwinter"),
    (NetworkUpgrade::Sapling, "sapling"),
    (NetworkUpgrade::Blossom, "blossom"),
    (NetworkUpgrade::Heartwood, "heartwood"),
    (NetworkUpgrade::Canopy, "canopy"),
    (NetworkUpgrade::Nu5, "nu5"),
    (NetworkUpgrade::Nu6, "nu6"),
    (NetworkUpgrade::Nu6_1, "nu6_1"),
    (NetworkUpgrade::Nu6_2, "nu6_2"),
    (NetworkUpgrade::Nu6_3, "nu6_3"),
    (NetworkUpgrade::Nu7, "nu7"),
    (NetworkUpgrade::Nu8, "nu8"),
];

/// NU8's Mainnet activation height (Common 7.0, Zakura v1.10.0).
pub const MAIN_NU8_HEIGHT: u32 = 3_685_000;

/// 0 = not set.
static NU8_HEIGHT: AtomicU32 = AtomicU32::new(0);
/// The Mainnet node's missing NU8 was reported (once per process).
static MAIN_NU8_WARNED: AtomicBool = AtomicBool::new(false);
/// Set from the configuration: the node's value is checked, not adopted.
static PINNED: AtomicBool = AtomicBool::new(false);

/// Pin the NU8 activation height (from `nu8_height`).
pub fn set_nu8_height(height: u32) {
    NU8_HEIGHT.store(height, Ordering::SeqCst);
    PINNED.store(true, Ordering::SeqCst);
}

fn nu8_height() -> Option<BlockHeight> {
    match NU8_HEIGHT.load(Ordering::SeqCst) {
        0 => None,
        h => Some(BlockHeight::from_u32(h)),
    }
}

/// Take the node's NU8 activation height (`None`: the node has no NU8).
/// A pinned height that differs is an error, since the wallet cannot read the
/// node's blocks past the fork with it.
pub fn follow_node(node: Option<u32>) -> Result<()> {
    let current = NU8_HEIGHT.load(Ordering::SeqCst);
    if let Some(h) = next_height(current, PINNED.load(Ordering::SeqCst), node)? {
        if current == 0 {
            tracing::info!("NU8 (post-quantum transparent) activates at {h} (from the node)");
        } else {
            tracing::warn!("the node moved NU8 from {current} to {h} (test network reset); following it");
        }
        NU8_HEIGHT.store(h, Ordering::SeqCst);
    }
    Ok(())
}

/// The height to switch to, if any, given the current one (0 = none), whether
/// the configuration pins it, and what the node reports.
fn next_height(current: u32, pinned: bool, node: Option<u32>) -> Result<Option<u32>> {
    let Some(node) = node else { return Ok(None) };
    if node == current {
        return Ok(None);
    }
    if pinned {
        bail!(
            "nu8_height = {current} in the configuration, but the node activates NU8 at {node}; \
             remove nu8_height to follow the node"
        );
    }
    Ok(Some(node))
}

/// Read NU8 from `client` when `network` is Testnet (regtest heights are
/// configured and checked against the node in [`check_node`]).
/// On Mainnet, check the node's NU8 height against the wallet's instead.
///
/// Also takes from the node what this build cannot know: an upgrade it was
/// not built for, and a Sapling freeze height ([`NodeRules`]).
pub async fn follow_node_client(network: Network, client: &crate::node_rpc::NodeClient) -> Result<()> {
    if matches!(network, Network::Regtest(_)) {
        return Ok(());
    }
    let info = client.call("getblockchaininfo", serde_json::json!([])).await?;
    follow_rules(NodeRules::from_info(&info), info["blocks"].as_u64().and_then(|h| u32::try_from(h).ok()));
    let nu8 = node_upgrades(&info).find(|u| u.name == "NU8").map(|u| u.height);
    match network {
        Network::TestNetwork => follow_node(nu8),
        Network::MainNetwork => {
            if let Some(warning) = check_mainnet_node(nu8)?
                && !MAIN_NU8_WARNED.swap(true, Ordering::SeqCst)
            {
                tracing::warn!("{warning}");
            }
            Ok(())
        }
        Network::Regtest(_) => Ok(()),
    }
}

/// zcashd's `TX_EXPIRING_SOON_THRESHOLD`: a node refuses a transaction that
/// expires within this many blocks of the next one.
pub const EXPIRING_SOON_BLOCKS: u32 = 3;

/// The first upgrade not yet active at `target` (the height a new
/// transaction is built for), with its activation height.
pub fn next_upgrade(network: &Network, target: BlockHeight) -> Option<(&'static str, BlockHeight)> {
    UPGRADES.iter().find_map(|(nu, key)| network.activation_height(*nu).filter(|h| *h > target).map(|h| (*key, h)))
}

/// An upgrade the node lists in `getblockchaininfo.upgrades`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeUpgrade {
    pub name: String,
    pub branch: u32,
    pub height: u32,
}

/// Rules only the node can tell this build about.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeRules {
    /// The first upgrade the node has a height for that zipherd was not built
    /// for: it can neither read blocks nor sign transactions from there.
    pub unknown: Option<NodeUpgrade>,
    /// From this height no transaction can spend Sapling notes
    /// (`shieldedPoolFreezes`, which nodes list once a freeze is adopted).
    pub sapling_freeze: Option<u32>,
}

/// What [`follow_rules`] last read, and when it was last logged.
static NODE_RULES: Mutex<(NodeRules, Option<Instant>)> =
    Mutex::new((NodeRules { unknown: None, sapling_freeze: None }, None));

/// How often a standing warning is logged again.
pub const REMIND_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// The upgrades with an activation height in a `getblockchaininfo` reply.
fn node_upgrades(info: &serde_json::Value) -> impl Iterator<Item = NodeUpgrade> + '_ {
    info["upgrades"].as_object().into_iter().flatten().filter_map(|(id, u)| {
        if u["status"].as_str() == Some("disabled") {
            return None;
        }
        let branch = u32::from_str_radix(id, 16).ok()?;
        let height = u32::try_from(u["activationheight"].as_u64()?).ok()?;
        // Shown in logs and RPC replies: plain and short whatever the node sends.
        let name: String = u["name"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .take(32)
            .collect();
        let name = if name.is_empty() { format!("{branch:08x}") } else { name };
        Some(NodeUpgrade { name, branch, height })
    })
}

impl NodeRules {
    pub fn from_info(info: &serde_json::Value) -> Self {
        let known = |b: u32| b == 0 || UPGRADES.iter().any(|(nu, _)| u32::from(nu.branch_id()) == b);
        NodeRules {
            unknown: node_upgrades(info).filter(|u| !known(u.branch)).min_by_key(|u| u.height),
            sapling_freeze: info["shieldedPoolFreezes"]["sapling"]["height"]
                .as_u64()
                .and_then(|h| u32::try_from(h).ok()),
        }
    }

    /// What an operator must do about [`Self::unknown`], if anything.
    pub fn warning(&self) -> Option<String> {
        let u = self.unknown.as_ref()?;
        Some(format!(
            "the node activates network upgrade {} (branch ID {:08x}) at height {}, which this zipherd does not \
             know: upgrade zipherd before that height, or it stops there (no deposits seen, no sends)",
            u.name, u.branch, u.height
        ))
    }
}

/// Adopt what the node reports now, and log a warning about an unknown
/// upgrade when it changes and then once a day. `tip` only picks the level.
fn follow_rules(rules: NodeRules, tip: Option<u32>) {
    let mut last = NODE_RULES.lock().unwrap_or_else(|e| e.into_inner());
    let changed = last.0.unknown != rules.unknown;
    if changed && rules.unknown.is_none() {
        tracing::info!("the node no longer lists an upgrade zipherd does not know");
    }
    if let Some(w) = rules.warning()
        && (changed || last.1.is_none_or(|t| t.elapsed() >= REMIND_EVERY))
    {
        last.1 = Some(Instant::now());
        match (&rules.unknown, tip) {
            (Some(u), Some(tip)) if tip >= u.height => tracing::error!("{w}"),
            _ => tracing::warn!("{w}"),
        }
    }
    last.0 = rules;
}

/// What the node last reported (nothing before the first pass).
pub fn node_rules() -> NodeRules {
    NODE_RULES.lock().unwrap_or_else(|e| e.into_inner()).0.clone()
}

/// The next height a transaction built for `target` must not outlive: the
/// next upgrade, known or not. An unknown upgrade already active is an error,
/// since nothing this build signs is valid any more.
fn next_boundary(network: &Network, rules: &NodeRules, target: BlockHeight) -> Result<Option<Boundary>, String> {
    let known = next_upgrade(network, target).map(|(name, height)| Boundary {
        name: name.to_ascii_uppercase(),
        height,
        advice: format!("retry once height {height} is reached"),
    });
    let Some(u) = &rules.unknown else { return Ok(known) };
    let height = BlockHeight::from_u32(u.height);
    if height <= target {
        return Err(format!(
            "network upgrade {} is active since height {height} and this zipherd does not know it: nodes would \
             refuse its transactions; upgrade zipherd",
            u.name
        ));
    }
    if known.as_ref().is_some_and(|k| k.height <= height) {
        return Ok(known);
    }
    let advice = "this zipherd does not know that upgrade: upgrade zipherd, then retry".to_string();
    Ok(Some(Boundary { name: u.name.clone(), height, advice }))
}

struct Boundary {
    name: String,
    height: BlockHeight,
    /// What to do when a transaction no longer fits before it.
    advice: String,
}

/// `expiry` lowered to the block before `end`, or `None` when a transaction
/// built for `target` would then expire too soon for nodes to accept it.
fn expire_before(target: BlockHeight, expiry: BlockHeight, end: BlockHeight) -> Option<BlockHeight> {
    let last = end - 1;
    if expiry < end && u32::from(expiry) != 0 {
        return Some(expiry);
    }
    (u32::from(target) + EXPIRING_SOON_BLOCKS <= u32::from(last)).then_some(last)
}

/// The expiry for a transaction that spends Sapling notes: before the
/// pool's freeze height, if the node reports one. `None` keeps the default.
pub fn sapling_expiry(
    network: &Network,
    target: BlockHeight,
    requested: Option<BlockHeight>,
) -> Result<Option<BlockHeight>, String> {
    sapling_expiry_with(network, node_rules().sapling_freeze, target, requested)
}

fn sapling_expiry_with(
    network: &Network,
    freeze: Option<u32>,
    target: BlockHeight,
    requested: Option<BlockHeight>,
) -> Result<Option<BlockHeight>, String> {
    let Some(freeze) = freeze.map(BlockHeight::from_u32) else { return Ok(requested) };
    let expiry = requested
        .unwrap_or_else(|| target + zcash_primitives::transaction::builder::default_tx_expiry_delta(network, target));
    match expire_before(target, expiry, freeze).filter(|_| target < freeze) {
        Some(e) if e == expiry => Ok(requested),
        Some(e) => Ok(Some(e)),
        None => Err(format!(
            "the Sapling pool is frozen from height {freeze}: these notes cannot be moved until a later network \
             upgrade allows it"
        )),
    }
}

/// The ZIP 317 fee of the smallest sweep out of Sapling (4 logical actions):
/// no more than this cannot be moved, so it is not worth a warning.
const SMALLEST_SWEEP_FEE: u64 = 20_000;

/// The warning for a wallet that still holds `zat` in Sapling.
pub fn sapling_warning(zat: u64, freeze: Option<u32>, tip: Option<u32>) -> Option<String> {
    if zat <= SMALLEST_SWEEP_FEE {
        return None;
    }
    let zec = format!("{}.{:08}", zat / 100_000_000, zat % 100_000_000);
    Some(match freeze {
        Some(f) if tip.is_some_and(|t| t.saturating_add(1) >= f) => format!(
            "{zec} ZEC is in the Sapling pool, frozen from height {f}: it cannot be moved until a later network \
             upgrade allows it"
        ),
        Some(f) => format!(
            "{zec} ZEC is in the Sapling pool, which freezes at height {f}: move it before then with \
             zipherd_sweepsapling"
        ),
        None => format!(
            "{zec} ZEC is in the Sapling pool, which takes no new deposits and which a proposal would freeze: move \
             it with zipherd_sweepsapling"
        ),
    })
}

/// The expiry height a transaction built for `target` may use, as zcashd
/// sets it: `expiry` lowered to the block before the next upgrade activates,
/// since nodes drop a transaction carrying the old branch ID at activation
/// (Zakura: `WrongConsensusBranchId`), and it would hold its inputs until
/// its expiry. A transaction it leaves expiring within
/// [`EXPIRING_SOON_BLOCKS`] is refused instead, as nodes would refuse it
/// ("tx-expiring-soon"); built for the next branch instead, it would be
/// invalid until activation. 0 (no expiry) is never clamped.
pub fn clamp_expiry(network: &Network, target: BlockHeight, expiry: BlockHeight) -> Result<BlockHeight, String> {
    clamp_expiry_with(network, &node_rules(), target, expiry)
}

fn clamp_expiry_with(
    network: &Network,
    rules: &NodeRules,
    target: BlockHeight,
    expiry: BlockHeight,
) -> Result<BlockHeight, String> {
    let Some(b) = next_boundary(network, rules, target)? else { return Ok(expiry) };
    if u32::from(expiry) == 0 {
        return Ok(expiry);
    }
    expire_before(target, expiry, b.height).ok_or_else(|| {
        format!(
            "network upgrade {} activates at height {}: a transaction built now would expire before nodes accept \
             it; {}",
            b.name, b.height, b.advice
        )
    })
}

/// For builders that set the default expiry themselves (post-quantum
/// payments): refuse when that expiry would cross the next upgrade, since it
/// cannot be lowered.
pub fn check_default_expiry(network: &Network, target: BlockHeight) -> Result<(), String> {
    check_default_expiry_with(network, &node_rules(), target)
}

fn check_default_expiry_with(network: &Network, rules: &NodeRules, target: BlockHeight) -> Result<(), String> {
    let expiry = target + zcash_primitives::transaction::builder::default_tx_expiry_delta(network, target);
    match next_boundary(network, rules, target)? {
        Some(b) if expiry >= b.height => Err(format!(
            "network upgrade {} activates at height {}: this payment would expire after it; {}",
            b.name, b.height, b.advice
        )),
        _ => Ok(()),
    }
}

/// A Mainnet node's NU8 height (`getblockchaininfo.upgrades`) against
/// [`MAIN_NU8_HEIGHT`]: another height is an error (the wallet would parse its
/// blocks under other rules); none is a warning, since such a node (Zakura
/// before v1.10.0) cannot follow Mainnet past NU8.
pub fn check_mainnet_node(node: Option<u32>) -> Result<Option<String>> {
    match node {
        Some(MAIN_NU8_HEIGHT) => Ok(None),
        Some(other) => bail!(
            "the node activates NU8 at {other} but Mainnet activates it at {MAIN_NU8_HEIGHT}; \
             run a node with Mainnet's NU8 height (Zakura v1.10.0 or later)"
        ),
        None => Ok(Some(format!(
            "the node does not report NU8, which activates on Mainnet at {MAIN_NU8_HEIGHT}: upgrade it to \
             Zakura v1.10.0 or later (Zakura 1.9.x stops following Mainnet at 3,678,627)"
        ))),
    }
}

/// The variant names are Common's `consensus::Network`'s, so code written
/// against it reads the same.
#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    MainNetwork,
    TestNetwork,
    /// A local regtest chain with these activation heights.
    Regtest(LocalNetwork),
}

impl Network {
    /// Regtest with every upgrade zipherd knows active from height 1.
    #[cfg(test)]
    pub fn regtest_default() -> Self {
        Network::Regtest(all_at_1())
    }

    /// The node's `getblockchaininfo.chain` (and Bitcoin Core's) name for it.
    pub fn bitcoind_name(&self) -> &'static str {
        match self {
            Network::MainNetwork => "main",
            Network::TestNetwork => "test",
            Network::Regtest(_) => "regtest",
        }
    }
}

/// Every upgrade zipherd knows, active from height 1.
pub fn all_at_1() -> LocalNetwork {
    heights(|_| Some(BlockHeight::from_u32(1)))
}

fn heights(f: impl Fn(NetworkUpgrade) -> Option<BlockHeight>) -> LocalNetwork {
    LocalNetwork {
        overwinter: f(NetworkUpgrade::Overwinter),
        sapling: f(NetworkUpgrade::Sapling),
        blossom: f(NetworkUpgrade::Blossom),
        heartwood: f(NetworkUpgrade::Heartwood),
        canopy: f(NetworkUpgrade::Canopy),
        nu5: f(NetworkUpgrade::Nu5),
        nu6: f(NetworkUpgrade::Nu6),
        nu6_1: f(NetworkUpgrade::Nu6_1),
        nu6_2: f(NetworkUpgrade::Nu6_2),
        nu6_3: f(NetworkUpgrade::Nu6_3),
        nu7: f(NetworkUpgrade::Nu7),
        nu8: f(NetworkUpgrade::Nu8),
    }
}

impl Parameters for Network {
    fn network_type(&self) -> NetworkType {
        match self {
            Network::MainNetwork => NetworkType::Main,
            Network::TestNetwork => NetworkType::Test,
            Network::Regtest(_) => NetworkType::Regtest,
        }
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match self {
            Network::MainNetwork => consensus::Network::MainNetwork.activation_height(nu),
            Network::TestNetwork if nu == NetworkUpgrade::Nu8 => {
                nu8_height().or_else(|| consensus::Network::TestNetwork.activation_height(nu))
            }
            Network::TestNetwork => consensus::Network::TestNetwork.activation_height(nu),
            Network::Regtest(l) => l.activation_height(nu),
        }
    }
}

/// The `[regtest]` table: activation heights by upgrade. Only the upgrades
/// listed are active, as in zebrad's `activation_heights`; without the table
/// every upgrade is active from height 1.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegtestHeights {
    pub overwinter: Option<u32>,
    pub sapling: Option<u32>,
    pub blossom: Option<u32>,
    pub heartwood: Option<u32>,
    pub canopy: Option<u32>,
    pub nu5: Option<u32>,
    pub nu6: Option<u32>,
    pub nu6_1: Option<u32>,
    pub nu6_2: Option<u32>,
    pub nu6_3: Option<u32>,
    pub nu7: Option<u32>,
    pub nu8: Option<u32>,
}

impl RegtestHeights {
    fn get(&self, nu: NetworkUpgrade) -> Option<u32> {
        match nu {
            NetworkUpgrade::Overwinter => self.overwinter,
            NetworkUpgrade::Sapling => self.sapling,
            NetworkUpgrade::Blossom => self.blossom,
            NetworkUpgrade::Heartwood => self.heartwood,
            NetworkUpgrade::Canopy => self.canopy,
            NetworkUpgrade::Nu5 => self.nu5,
            NetworkUpgrade::Nu6 => self.nu6,
            NetworkUpgrade::Nu6_1 => self.nu6_1,
            NetworkUpgrade::Nu6_2 => self.nu6_2,
            NetworkUpgrade::Nu6_3 => self.nu6_3,
            NetworkUpgrade::Nu7 => self.nu7,
            NetworkUpgrade::Nu8 => self.nu8,
        }
    }

    /// The regtest network these heights describe. Heights start at 1 (the
    /// genesis block has no upgrade) and never decrease from one upgrade to
    /// a later one.
    pub fn local(&self) -> Result<LocalNetwork> {
        let mut prev: Option<(&str, u32)> = None;
        for (nu, key) in UPGRADES {
            let Some(h) = self.get(nu) else { continue };
            if h == 0 {
                bail!("[regtest] {key} = 0: activation heights start at 1");
            }
            if let Some((pk, ph)) = prev
                && h < ph
            {
                bail!("[regtest] {key} = {h} is below {pk} = {ph}: upgrades activate in order");
            }
            prev = Some((key, h));
        }
        Ok(heights(|nu| self.get(nu).map(BlockHeight::from_u32)))
    }

    #[cfg(test)]
    pub fn network(&self) -> Result<Network> {
        Ok(Network::Regtest(self.local()?))
    }
}

/// The `[regtest]` table that describes `network`, for error messages.
pub fn regtest_table(network: &Network) -> String {
    let mut out = String::from("[regtest]\n");
    for (nu, key) in UPGRADES {
        if let Some(h) = network.activation_height(nu) {
            out.push_str(&format!("{key} = {}\n", u32::from(h)));
        }
    }
    out
}

/// What the node says about itself: `getblockchaininfo.chain`, the hash of
/// block 0 and (`getblockchaininfo.upgrades`) activation heights by branch ID.
#[derive(Debug, Clone)]
pub struct NodeChain {
    pub chain: String,
    pub genesis: String,
    pub upgrades: BTreeMap<u32, u32>,
}

/// Refuse a node on another network than the wallet's. Mainnet and Testnet
/// wallets need the node's `chain` to match and no other network's genesis
/// block (a Testnet reset keeps `chain = "test"`, so Testnet's genesis is not
/// pinned). A regtest wallet needs the regtest genesis block (Zebra's regtest
/// reports `chain = "test"`, zcashd's `"regtest"`) and exactly the activation
/// heights it was configured with: the same blocks parse differently under
/// other heights.
pub fn check_node(network: &Network, node: &NodeChain) -> Result<()> {
    let ours = network.bitcoind_name();
    let genesis = node.genesis.to_ascii_lowercase();
    let theirs = match genesis.as_str() {
        MAIN_GENESIS => "main",
        REGTEST_GENESIS => "regtest",
        _ => node.chain.as_str(),
    };
    match network {
        Network::MainNetwork if node.chain == "main" && genesis == MAIN_GENESIS => return Ok(()),
        Network::TestNetwork if node.chain == "test" && theirs == "test" => return Ok(()),
        Network::Regtest(_) if matches!(node.chain.as_str(), "test" | "regtest") && theirs == "regtest" => {}
        _ => bail!(
            "the node is on {theirs:?} (chain {:?}, genesis {genesis}) but this wallet is for {ours:?}; \
             point node_rpc at a {ours} node",
            node.chain
        ),
    }
    let mut node_net = BTreeMap::new();
    for (&branch, &height) in &node.upgrades {
        let Some((nu, key)) =
            BranchId::try_from(branch).ok().and_then(|b| UPGRADES.iter().find(|(nu, _)| nu.branch_id() == b)).copied()
        else {
            bail!(
                "the regtest node activates an upgrade zipherd does not know (branch ID {branch:08x}) at \
                 height {height}; remove it from the node's activation_heights"
            );
        };
        node_net.insert(key, (nu, height));
    }
    let as_node = heights(|nu| node_net.values().find(|(n, _)| *n == nu).map(|(_, h)| BlockHeight::from_u32(*h)));
    if Network::Regtest(as_node) != *network {
        bail!(
            "the regtest node's activation heights differ from this wallet's; blocks would not parse.\n\
             The node's, for zipherd.toml:\n{}\nThis wallet's:\n{}",
            regtest_table(&Network::Regtest(as_node)),
            regtest_table(network)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_address::ZcashAddress;

    fn h(n: u32) -> Option<BlockHeight> {
        Some(BlockHeight::from_u32(n))
    }

    /// Testnet's upgrades plus one zipherd was not built for, as a node lists them.
    fn info(unknown: Option<(&str, u32)>, freeze: Option<u32>) -> serde_json::Value {
        let mut upgrades: serde_json::Map<String, serde_json::Value> = UPGRADES
            .iter()
            .map(|(nu, key)| {
                let v = serde_json::json!({"name": key.to_uppercase(), "activationheight": 1, "status": "active"});
                (format!("{:08x}", u32::from(nu.branch_id())), v)
            })
            .collect();
        if let Some((name, h)) = unknown {
            let v = serde_json::json!({"name": name, "activationheight": h, "status": "pending"});
            upgrades.insert("3d9f4c21".into(), v);
        }
        let mut v = serde_json::json!({"chain": "test", "blocks": 5, "upgrades": upgrades});
        if let Some(h) = freeze {
            v["shieldedPoolFreezes"] = serde_json::json!({"sapling": {"height": h, "source": "configured"}});
        }
        v
    }

    #[test]
    fn unknown_upgrades_and_freezes_are_read_from_the_node() {
        assert_eq!(NodeRules::from_info(&info(None, None)), NodeRules::default());
        assert_eq!(NodeRules::from_info(&serde_json::json!({})), NodeRules::default());
        assert!(NodeRules::default().warning().is_none());
        let r = NodeRules::from_info(&info(Some(("NU9", 9_000)), Some(8_000)));
        assert_eq!(r.sapling_freeze, Some(8_000));
        assert_eq!(r.unknown, Some(NodeUpgrade { name: "NU9".into(), branch: 0x3d9f_4c21, height: 9_000 }));
        let w = r.warning().unwrap();
        assert!(w.contains("NU9") && w.contains("9000") && w.contains("upgrade zipherd"), "{w}");
        // The first of several counts; one without a height does not.
        let mut v = info(Some(("NU9", 9_000)), None);
        v["upgrades"]["11111111"] = serde_json::json!({"name": "NU10", "activationheight": 9_500});
        v["upgrades"]["22222222"] = serde_json::json!({"name": "NU11"});
        v["upgrades"]["33333333"] = serde_json::json!({"name": "NU12", "activationheight": 100, "status": "disabled"});
        assert_eq!(NodeRules::from_info(&v).unknown.unwrap().height, 9_000);
        // A name is cleaned before it reaches a log line.
        let odd = NodeRules::from_info(&info(Some(("a\nb \u{1b}[31m", 9_000)), None)).unknown.unwrap();
        assert_eq!(odd.name, "ab31m");
        assert_eq!(NodeRules::from_info(&info(Some(("", 9_000)), None)).unknown.unwrap().name, "3d9f4c21");
    }

    /// The guard sends already have for known upgrades, for one only the node knows.
    #[test]
    fn sends_do_not_cross_an_upgrade_only_the_node_knows() {
        const NU9: u32 = 4_000_000;
        let main = Network::MainNetwork;
        let b = BlockHeight::from_u32;
        let rules = NodeRules::from_info(&info(Some(("NU9", NU9)), None));
        let clamp = |t: u32, e: u32| clamp_expiry_with(&main, &rules, b(t), b(e));
        assert_eq!(clamp(NU9 - 100, NU9 - 60).unwrap(), b(NU9 - 60));
        assert_eq!(clamp(NU9 - 10, NU9 + 30).unwrap(), b(NU9 - 1));
        assert_eq!(clamp(NU9 - 10, 0).unwrap(), b(0));
        assert_eq!(clamp(NU9 - 4, NU9 + 36).unwrap(), b(NU9 - 1));
        for before in 1..=EXPIRING_SOON_BLOCKS {
            let e = clamp(NU9 - before, NU9 + 40).unwrap_err();
            assert!(e.contains("NU9") && e.contains("4000000") && e.contains("upgrade zipherd"), "{e}");
        }
        // Active: nothing this build signs is valid, with or without an expiry.
        for (t, e) in [(NU9, NU9 + 40), (NU9 + 5_000, NU9 + 5_040), (NU9, 0)] {
            let e = clamp(t, e).unwrap_err();
            assert!(e.contains("active since height 4000000") && e.contains("upgrade zipherd"), "{e}");
        }
        // Post-quantum payments keep the default expiry: refused across it.
        let delta = zcash_primitives::transaction::builder::default_tx_expiry_delta(&main, b(NU9 - 10));
        assert!(check_default_expiry_with(&main, &rules, b(NU9 - delta - 1)).is_ok());
        assert!(check_default_expiry_with(&main, &rules, b(NU9 - delta)).is_err());
        assert!(check_default_expiry_with(&main, &rules, b(NU9)).is_err());
        // A known upgrade that comes first still decides.
        let t = b(MAIN_NU8_HEIGHT - 10);
        assert_eq!(clamp_expiry_with(&main, &rules, t, t + 40).unwrap(), b(MAIN_NU8_HEIGHT - 1));
    }

    #[test]
    fn sapling_spends_expire_before_a_freeze() {
        const FREEZE: u32 = 3_900_000;
        let main = Network::MainNetwork;
        let b = BlockHeight::from_u32;
        let at = |t: u32, r: Option<u32>| sapling_expiry_with(&main, Some(FREEZE), b(t), r.map(b));
        assert_eq!(sapling_expiry_with(&main, None, b(FREEZE), None).unwrap(), None);
        assert_eq!(at(FREEZE - 5_000, None).unwrap(), None);
        assert_eq!(at(FREEZE - 10, None).unwrap(), h(FREEZE - 1));
        assert_eq!(at(FREEZE - 10, Some(FREEZE - 5)).unwrap(), h(FREEZE - 5));
        // No expiry would let it linger past the freeze.
        assert_eq!(at(FREEZE - 10, Some(0)).unwrap(), h(FREEZE - 1));
        for t in [FREEZE - 1, FREEZE, FREEZE + 100] {
            assert!(at(t, None).unwrap_err().contains("frozen from height 3900000"));
        }
    }

    #[test]
    fn sapling_warning_wording() {
        assert_eq!(sapling_warning(0, Some(10), Some(5)), None);
        assert_eq!(sapling_warning(SMALLEST_SWEEP_FEE, Some(10), Some(5)), None, "a sweep would cost it all");
        let w = sapling_warning(150_000_000, None, Some(5)).unwrap();
        assert!(w.starts_with("1.50000000 ZEC") && w.contains("zipherd_sweepsapling"), "{w}");
        let w = sapling_warning(20_001, Some(10), Some(5)).unwrap();
        assert!(w.starts_with("0.00020001 ZEC") && w.contains("freezes at height 10"), "{w}");
        // From the block before it, nothing more can be mined: no advice to sweep.
        for tip in [9, 10, 11] {
            let w = sapling_warning(20_001, Some(10), Some(tip)).unwrap();
            assert!(w.contains("frozen from height 10") && !w.contains("sweepsapling"), "{w}");
        }
    }

    #[test]
    fn regtest_heights_from_config() {
        // No table: everything from height 1.
        let all = Network::regtest_default();
        for (nu, _) in UPGRADES {
            assert_eq!(all.activation_height(nu), h(1), "{nu}");
        }
        assert_eq!(all.network_type(), NetworkType::Regtest);
        // An empty table activates nothing (zebrad's default regtest stops at Canopy).
        let none = RegtestHeights::default().network().unwrap();
        assert_eq!(none.activation_height(NetworkUpgrade::Overwinter), None);
        let zebra_default = RegtestHeights {
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            ..Default::default()
        };
        let n = zebra_default.network().unwrap();
        assert_eq!(n.activation_height(NetworkUpgrade::Canopy), h(1));
        assert_eq!(n.activation_height(NetworkUpgrade::Nu5), None);
        assert!(!n.is_nu_active(NetworkUpgrade::Nu5, BlockHeight::from_u32(1000)));
        // Later upgrades at later heights.
        let staged = RegtestHeights { nu5: Some(5), nu6: Some(10), ..zebra_default.clone() }.network().unwrap();
        assert_eq!(staged.activation_height(NetworkUpgrade::Nu6), h(10));
        assert_eq!(BranchId::for_height(&staged, BlockHeight::from_u32(7)), BranchId::Nu5);
        assert_eq!(BranchId::for_height(&staged, BlockHeight::from_u32(10)), BranchId::Nu6);
        // Refused: zero, out of order, a gap.
        let e = |r: RegtestHeights| r.network().unwrap_err().to_string();
        assert!(e(RegtestHeights { overwinter: Some(0), ..Default::default() }).contains("start at 1"));
        assert!(e(RegtestHeights { nu5: Some(3), nu6: Some(2), ..zebra_default.clone() }).contains("in order"));
        // A gap is allowed (later upgrades still activate in order).
        let gap = RegtestHeights { nu6: Some(3), ..zebra_default.clone() }.network().unwrap();
        assert_eq!(gap.activation_height(NetworkUpgrade::Nu5), None);
        assert_eq!(BranchId::for_height(&gap, BlockHeight::from_u32(3)), BranchId::Nu6);
        // The table round-trips.
        let table = regtest_table(&staged);
        let back: RegtestHeights =
            toml::from_str::<toml::Table>(&table).unwrap()["regtest"].clone().try_into().unwrap();
        assert_eq!(back.network().unwrap(), staged);
    }

    #[test]
    fn mainnet_and_testnet_unchanged() {
        for (ours, theirs) in [
            (Network::MainNetwork, consensus::Network::MainNetwork),
            (Network::TestNetwork, consensus::Network::TestNetwork),
        ] {
            assert_eq!(ours.network_type(), theirs.network_type());
            for (nu, _) in UPGRADES {
                // Testnet's NU8 follows the node (other tests move it).
                if nu == NetworkUpgrade::Nu8 && ours == Network::TestNetwork {
                    continue;
                }
                assert_eq!(ours.activation_height(nu), theirs.activation_height(nu));
            }
        }
        assert_eq!(Network::MainNetwork.bitcoind_name(), "main");
        assert_eq!(Network::TestNetwork.bitcoind_name(), "test");
        assert_eq!(Network::regtest_default().bitcoind_name(), "regtest");
    }

    #[test]
    fn regtest_addresses_round_trip_and_stay_on_their_network() {
        use zcash_keys::address::Address;
        use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey};
        let reg = Network::regtest_default();
        let usk = UnifiedSpendingKey::from_seed(&reg, &[7u8; 32], zip32::AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let (ua, _) = ufvk.default_address(UnifiedAddressRequest::AllAvailableKeys).unwrap();
        let encoded = ua.encode(&reg);
        assert!(encoded.starts_with("uregtest1"), "{encoded}");
        assert!(ufvk.encode(&reg).unwrap().starts_with("uviewregtest1"));
        assert_eq!(Address::decode(&reg, &encoded), Some(Address::Unified(Box::new(ua.clone()))));
        // Not a Mainnet or Testnet address, and theirs are not regtest's.
        assert_eq!(Address::decode(&Network::TestNetwork, &encoded), None);
        assert_eq!(Address::decode(&Network::MainNetwork, &encoded), None);
        let test_ua = ua.encode(&Network::TestNetwork);
        assert!(test_ua.starts_with("utest1"));
        assert_eq!(Address::decode(&reg, &test_ua), None);
        // Sapling and transparent receivers.
        let sapling = Address::Sapling(Box::new(*ua.sapling().unwrap())).encode(&reg);
        assert!(sapling.starts_with("zregtestsapling1"), "{sapling}");
        assert!(Address::decode(&reg, &sapling).is_some());
        assert_eq!(Address::decode(&Network::TestNetwork, &sapling), None);
        let t = Address::Transparent(*ua.transparent().unwrap());
        let taddr = t.encode(&reg);
        // Regtest transparent addresses share Testnet's Base58 prefix (`tm`),
        // as in zcashd: they decode on both, and never on Mainnet.
        assert!(taddr.starts_with("tm"), "{taddr}");
        assert_eq!(Address::decode(&reg, &taddr), Some(t.clone()));
        assert_eq!(Address::decode(&Network::MainNetwork, &taddr), None);
        // The generic address type agrees.
        let z: ZcashAddress = ua.to_zcash_address(reg.network_type());
        assert_eq!(z.encode(), encoded);
    }

    fn node(chain: &str, genesis: &str, upgrades: &[(BranchId, u32)]) -> NodeChain {
        NodeChain {
            chain: chain.into(),
            genesis: genesis.into(),
            upgrades: upgrades.iter().map(|(b, h)| (u32::from(*b), *h)).collect(),
        }
    }

    #[test]
    fn node_on_another_network_is_refused() {
        let reg = Network::regtest_default();
        let all: Vec<(BranchId, u32)> = UPGRADES.iter().map(|(nu, _)| (nu.branch_id(), 1)).collect();
        // Zebra's regtest says "test"; zcashd's says "regtest".
        check_node(&reg, &node("test", REGTEST_GENESIS, &all)).unwrap();
        check_node(&reg, &node("regtest", REGTEST_GENESIS, &all)).unwrap();
        // A regtest wallet against Mainnet or Testnet nodes, and the reverse.
        for (chain, genesis) in [("main", MAIN_GENESIS), ("test", TEST_GENESIS)] {
            let e = check_node(&reg, &node(chain, genesis, &[])).unwrap_err().to_string();
            assert!(e.contains("this wallet is for \"regtest\""), "{e}");
        }
        for ours in [Network::MainNetwork, Network::TestNetwork] {
            let e = check_node(&ours, &node("test", REGTEST_GENESIS, &all)).unwrap_err().to_string();
            assert!(e.contains("the node is on \"regtest\""), "{e}");
        }
        // Mainnet needs Mainnet's chain name and genesis.
        check_node(&Network::MainNetwork, &node("main", MAIN_GENESIS, &[])).unwrap();
        assert!(check_node(&Network::MainNetwork, &node("main", TEST_GENESIS, &[])).is_err());
        assert!(check_node(&Network::MainNetwork, &node("test", TEST_GENESIS, &[])).is_err());
        assert!(check_node(&Network::TestNetwork, &node("main", MAIN_GENESIS, &[])).is_err());
        assert!(check_node(&Network::TestNetwork, &node("test", MAIN_GENESIS, &[])).is_err());
        check_node(&Network::TestNetwork, &node("test", TEST_GENESIS, &[])).unwrap();
    }

    #[test]
    fn regtest_node_with_other_heights_is_refused() {
        let reg = Network::regtest_default();
        // zebrad's default regtest: Overwinter to Canopy at 1, no NU5.
        let zebra_default: Vec<(BranchId, u32)> = UPGRADES[..5].iter().map(|(nu, _)| (nu.branch_id(), 1)).collect();
        let e = check_node(&reg, &node("test", REGTEST_GENESIS, &zebra_default)).unwrap_err().to_string();
        let (node_part, ours) = e.split_once("This wallet's:").unwrap();
        assert!(node_part.contains("canopy = 1\n") && !node_part.contains("nu5"), "{e}");
        assert!(ours.contains("nu7 = 1"), "{e}");
        // The same heights configured: accepted.
        let configured = RegtestHeights {
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            ..Default::default()
        };
        check_node(&configured.network().unwrap(), &node("test", REGTEST_GENESIS, &zebra_default)).unwrap();
        // One height off.
        let mut moved: Vec<(BranchId, u32)> = UPGRADES.iter().map(|(nu, _)| (nu.branch_id(), 1)).collect();
        moved[6].1 = 2;
        assert!(check_node(&reg, &node("test", REGTEST_GENESIS, &moved)).unwrap_err().to_string().contains("nu6 = 2"));
        // An upgrade zipherd does not know.
        let mut unknown = node("test", REGTEST_GENESIS, &[]);
        unknown.upgrades.insert(0x1234_5678, 1);
        assert!(check_node(&reg, &unknown).unwrap_err().to_string().contains("12345678"));
    }

    #[test]
    fn nu8_follows_the_node_unless_pinned() {
        // Unset: take the node's height; same height: nothing to do.
        assert_eq!(next_height(0, false, Some(4_714_777)).unwrap(), Some(4_714_777));
        assert_eq!(next_height(4_714_777, false, Some(4_714_777)).unwrap(), None);
        // A test network reset moves it.
        assert_eq!(next_height(4_713_977, false, Some(4_714_777)).unwrap(), Some(4_714_777));
        // A node without NU8 changes nothing.
        assert_eq!(next_height(4_713_977, false, None).unwrap(), None);
        // Pinned by the configuration: a different node height is an error that names both.
        let e = next_height(4_713_977, true, Some(4_714_777)).unwrap_err().to_string();
        assert!(e.contains("4713977") && e.contains("4714777"), "{e}");
        assert_eq!(next_height(4_714_777, true, Some(4_714_777)).unwrap(), None);
    }
    #[test]
    #[ignore]
    fn bonsai_key_and_signature_timing() {
        use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqProfile, PqScheme, PqSignRequest, PqSigner, SeedPqSigner};
        use zcash_protocol::consensus::BlockHeight;
        set_nu8_height(100);
        let seed = secrecy::SecretVec::new(vec![7u8; 32]);
        let net = Network::TestNetwork;
        for profile in [PqProfile::Regular, PqProfile::HighVolume] {
            let policy = PqKeyPolicy { scheme: PqScheme::Bonsai, profile };
            let mut signer = SeedPqSigner::new(&seed, &net, BlockHeight::from_u32(200)).unwrap();
            let t = std::time::Instant::now();
            let keys = signer
                .keygen_public(zip32::AccountId::ZERO, policy, PqKeyIndex::new(0).unwrap()..PqKeyIndex::new(3).unwrap())
                .unwrap();
            let keygen = t.elapsed().as_secs_f64() * 1e3 / 3.0;
            let mut sign_ms = vec![];
            let mut size = 0;
            for round in 0..5 {
                // A fresh signer each time: what a send pays (no cached key state).
                let mut s = SeedPqSigner::new(&seed, &net, BlockHeight::from_u32(200)).unwrap();
                let t = std::time::Instant::now();
                let sigs = s
                    .sign(&[PqSignRequest {
                        origin: keys[round % 3].origin,
                        message: vec![round as u8; 32],
                        ctx: b"zipherd-bench".to_vec(),
                    }])
                    .unwrap();
                sign_ms.push(t.elapsed().as_secs_f64() * 1e3);
                size = sigs[0].0.len();
            }
            sign_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
            println!(
                "BONSAI {profile:?}: keygen {keygen:.1} ms/key, sign median {:.1} ms (min {:.1}, max {:.1}), signature {size} bytes, public key {} bytes",
                sign_ms[2],
                sign_ms[0],
                sign_ms[4],
                keys[0].public_key.len()
            );
        }
    }
}
