//! Refuse a transaction too large to relay before proving it (minutes of
//! proving for one the network drops). The bound comes from the PCZT's real
//! counts after padding, with ZIP 225 v5 field widths, rounded up where a
//! field varies (signature scripts). `max_tx_bytes` (default 250,000, what nodes
//! relay; 0 turns it off).

const HEADER: usize = 4 * 5;
const T_INPUT: usize = 32 + 4 + 1 + (1 + 73 + 1 + 33) + 4;
const T_OUTPUT: usize = 8 + 1 + 25;
const SAPLING_SPEND: usize = 96 + 192 + 64;
const SAPLING_OUTPUT: usize = 756 + 192;
const SAPLING_FIXED: usize = 8 + 32 + 64;
/// Action description plus its spend-auth signature.
const ORCHARD_ACTION: usize = 820 + 64;
const ORCHARD_PROOF_BASE: usize = 2720;
const ORCHARD_PROOF_PER_ACTION: usize = 2272;
/// Flags, value balance, anchor, binding signature.
const ORCHARD_FIXED: usize = 1 + 8 + 32 + 64;

pub const DEFAULT_MAX_TX_BYTES: usize = 250_000;
static MAX_TX_BYTES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// Set once at startup from the config.
pub fn set_max_tx_bytes(n: usize) {
    let _ = MAX_TX_BYTES.set(n);
}

/// The largest transaction nodes are asked to relay (`max_tx_bytes`).
pub fn max_tx_bytes() -> usize {
    MAX_TX_BYTES.get().copied().unwrap_or(DEFAULT_MAX_TX_BYTES)
}

fn compact(n: usize) -> usize {
    match n {
        0..=252 => 1,
        253..=0xFFFF => 3,
        _ => 5,
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Shape {
    pub transparent_inputs: usize,
    pub transparent_outputs: usize,
    pub sapling_spends: usize,
    pub sapling_outputs: usize,
    pub orchard_actions: usize,
    pub ironwood_actions: usize,
}

impl Shape {
    pub fn of(p: &pczt::Pczt) -> Self {
        Shape {
            transparent_inputs: p.transparent().inputs().len(),
            transparent_outputs: p.transparent().outputs().len(),
            sapling_spends: p.sapling().spends().len(),
            sapling_outputs: p.sapling().outputs().len(),
            orchard_actions: p.orchard().actions().len(),
            ironwood_actions: p.ironwood().actions().len(),
        }
    }

    /// An upper bound on the serialized size.
    pub fn bytes(&self) -> usize {
        let mut b = HEADER
            + compact(self.transparent_inputs)
            + self.transparent_inputs * T_INPUT
            + compact(self.transparent_outputs)
            + self.transparent_outputs * T_OUTPUT
            + compact(self.sapling_spends)
            + compact(self.sapling_outputs);
        if self.sapling_spends + self.sapling_outputs > 0 {
            b += SAPLING_FIXED + self.sapling_spends * SAPLING_SPEND + self.sapling_outputs * SAPLING_OUTPUT;
        }
        for actions in [self.orchard_actions, self.ironwood_actions] {
            b += compact(actions);
            if actions > 0 {
                let proof = ORCHARD_PROOF_BASE + actions * ORCHARD_PROOF_PER_ACTION;
                b += ORCHARD_FIXED + actions * ORCHARD_ACTION + compact(proof) + proof;
            }
        }
        b
    }
}

/// Refuse `p` when its size bound passes the configured limit.
pub fn check(p: &pczt::Pczt) -> Result<usize, crate::send::SendError> {
    let est = Shape::of(p).bytes();
    let max = *MAX_TX_BYTES.get().unwrap_or(&DEFAULT_MAX_TX_BYTES);
    if max > 0 && est > max {
        return Err(crate::send::SendError::new(
            crate::rpc::code::INVALID_PARAMETER,
            format!(
                "This transaction would be about {est} bytes, over the {max}-byte limit nodes relay; \
                 send to fewer recipients, or merge small notes first (z_mergetoaddress)"
            ),
        ));
    }
    Ok(est)
}

/// Log the bound beside the real size; an under-estimate is a bug worth seeing.
pub fn audit(est: usize, real: usize) {
    if real > est {
        tracing::warn!("transaction size bound {est} bytes was below the real {real} bytes");
    } else {
        tracing::debug!("transaction {real} bytes (bound {est})");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_grow_with_every_part() {
        let one = Shape { ironwood_actions: 2, ..Default::default() };
        assert!(one.bytes() > 9_000 && one.bytes() < 10_000, "{}", one.bytes());
        let mut s = one;
        for f in [
            |s: &mut Shape| s.transparent_inputs += 1,
            |s: &mut Shape| s.transparent_outputs += 1,
            |s: &mut Shape| s.sapling_spends += 1,
            |s: &mut Shape| s.sapling_outputs += 1,
            |s: &mut Shape| s.orchard_actions += 1,
            |s: &mut Shape| s.ironwood_actions += 1,
        ] {
            let before = s.bytes();
            f(&mut s);
            assert!(s.bytes() > before);
        }
        // About 50 Orchard-family actions fit under the default.
        assert!(Shape { ironwood_actions: 48, ..Default::default() }.bytes() < DEFAULT_MAX_TX_BYTES);
        assert!(Shape { ironwood_actions: 80, ..Default::default() }.bytes() > DEFAULT_MAX_TX_BYTES);
    }
}
