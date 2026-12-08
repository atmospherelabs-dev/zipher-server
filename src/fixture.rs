//! Recorded chain data for offline tests: the node's tree state just below a
//! range, the completed shard roots of each pool, and the range's compact
//! blocks. Written by the hidden `zipherd dump-fixture` command from a node,
//! read by tests that run the SDK store and the lean store over the same
//! blocks.
//!
//! Format: magic `ZFX1`, then length-prefixed (u32 LE) records: the
//! `TreeState` protobuf, three shard-root lists (u32 count, then 32-byte roots),
//! a u32 block count, and the `CompactBlock` protobufs.

#[cfg(test)]
use std::io::Read;
use std::io::Write;

use anyhow::Result;
#[cfg(test)]
use anyhow::{Context, bail};
use prost::Message;
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::TreeState;

const MAGIC: &[u8; 4] = b"ZFX1";

pub struct Fixture {
    pub tree_state: TreeState,
    /// Completed shard roots per pool (Sapling, Orchard, Ironwood).
    pub roots: [Vec<[u8; 32]>; 3],
    pub blocks: Vec<CompactBlock>,
}

fn put(w: &mut impl Write, bytes: &[u8]) -> Result<()> {
    w.write_all(&u32::try_from(bytes.len())?.to_le_bytes())?;
    w.write_all(bytes)?;
    Ok(())
}

#[cfg(test)]
fn get(r: &mut impl Read) -> Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    // Read through `take`, so a corrupt length cannot allocate gigabytes.
    let len = u64::from(u32::from_le_bytes(len));
    let mut buf = Vec::new();
    r.take(len).read_to_end(&mut buf)?;
    if buf.len() as u64 != len {
        bail!("truncated fixture");
    }
    Ok(buf)
}

impl Fixture {
    pub fn write(&self, w: &mut impl Write) -> Result<()> {
        w.write_all(MAGIC)?;
        put(w, &self.tree_state.encode_to_vec())?;
        for pool in &self.roots {
            w.write_all(&u32::try_from(pool.len())?.to_le_bytes())?;
            for r in pool {
                w.write_all(r)?;
            }
        }
        w.write_all(&u32::try_from(self.blocks.len())?.to_le_bytes())?;
        for b in &self.blocks {
            put(w, &b.encode_to_vec())?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn read(r: &mut impl Read) -> Result<Self> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)?;
        if &magic != MAGIC {
            bail!("not a zipherd fixture");
        }
        let tree_state = TreeState::decode(&get(r)?[..]).context("tree state")?;
        let mut roots: [Vec<[u8; 32]>; 3] = Default::default();
        for pool in &mut roots {
            let mut n = [0u8; 4];
            r.read_exact(&mut n)?;
            for _ in 0..u32::from_le_bytes(n) {
                let mut root = [0u8; 32];
                r.read_exact(&mut root)?;
                pool.push(root);
            }
        }
        let mut n = [0u8; 4];
        r.read_exact(&mut n)?;
        let blocks =
            (0..u32::from_le_bytes(n)).map(|_| Ok(CompactBlock::decode(&get(r)?[..])?)).collect::<Result<Vec<_>>>()?;
        Ok(Fixture { tree_state, roots, blocks })
    }

    /// Record `from..=to` from a node.
    pub async fn record(client: &crate::node_rpc::NodeClient, from: u32, to: u32) -> Result<Self> {
        let tree_state = client.tree_state(from - 1).await?;
        let mut roots: [Vec<[u8; 32]>; 3] = Default::default();
        for pool in crate::lean::POOLS {
            roots[pool as usize] = client
                .subtree_roots(pool.protocol())
                .await?
                .into_iter()
                .map(|(r, _)| crate::lean::arr(&r))
                .collect::<Result<_>>()?;
        }
        let blocks = client.compact_blocks(from, to + 1).await?;
        Ok(Fixture { tree_state, roots, blocks })
    }
}
