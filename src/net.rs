//! zipherd's consensus parameters: Mainnet or Testnet as Common defines them,
//! plus an NU8 activation height. Common sets NU8 only on Testnet, and a
//! test network can move it (the post-quantum transparent upgrade is still a
//! draft). On test networks with a
//! node backend zipherd reads it from the node (`getblockchaininfo`) at startup
//! and on every sync pass, so it follows a test network that moves its fork.
//! `nu8_height` in the configuration pins it instead. Mainnet never takes it
//! from the node.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use anyhow::{Result, bail};
use zcash_protocol::consensus::{self, BlockHeight, NetworkType, NetworkUpgrade, Parameters};

/// 0 = not set.
static NU8_HEIGHT: AtomicU32 = AtomicU32::new(0);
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

/// Read NU8 from `client` when `network` is a test network.
pub async fn follow_node_client(network: Network, client: &crate::node_rpc::NodeClient) -> Result<()> {
    if network.network_type() == NetworkType::Main {
        return Ok(());
    }
    follow_node(client.activation_height("NU8").await?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    base: consensus::Network,
}

#[allow(non_upper_case_globals)]
impl Network {
    pub const MainNetwork: Self = Self { base: consensus::Network::MainNetwork };
    pub const TestNetwork: Self = Self { base: consensus::Network::TestNetwork };
}

impl Parameters for Network {
    fn network_type(&self) -> NetworkType {
        self.base.network_type()
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match nu {
            NetworkUpgrade::Nu8 => nu8_height().or_else(|| self.base.activation_height(nu)),
            _ => self.base.activation_height(nu),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::next_height;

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
        super::set_nu8_height(100);
        let seed = secrecy::SecretVec::new(vec![7u8; 32]);
        let net = super::Network::TestNetwork;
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
