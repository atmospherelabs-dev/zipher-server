//! Refuse a transaction too large to relay before building it. The bound
//! comes from the bundle counts after padding, with ZIP 225 v5 field widths,
//! rounded up where a field varies (signature scripts). `max_tx_bytes`
//! (default 250,000, what nodes relay; 0 turns it off).
//!
//! It is checked twice: on the proposal ([`Shape::of_proposal`], the same
//! counts the builder pads to), before any witness is computed or anything is
//! proved, so an oversized request is refused at once; and on the PCZT
//! ([`Shape::of`]) before proving, as a backstop.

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

    /// The shape a single-step proposal builds into: the action counts the
    /// builder pads each bundle to (the Orchard bundle with the default
    /// padding, the Ironwood bundle with the padding the proposal's fee was
    /// computed for), Sapling's padding, the transparent inputs and outputs.
    pub fn of_proposal<FeeRuleT, N>(
        p: &zcash_client_backend::proposal::Proposal<FeeRuleT, N>,
        network: &crate::net::Network,
    ) -> Result<Self, String> {
        use zcash_primitives::transaction::builder::BundlePadding;
        use zcash_primitives::transaction::components::orchard::bundle_version_for_branch;
        use zcash_protocol::PoolType;
        use zcash_protocol::consensus::{BlockHeight, BranchId};
        if p.steps().len() != 1 {
            return Err("a multi-step proposal".into());
        }
        let step = p.steps().first();
        let branch = BranchId::for_height(network, BlockHeight::from(p.min_target_height()));
        let actions = |pool: orchard::ValuePool| -> Result<usize, String> {
            let (ty, involved) = match pool {
                orchard::ValuePool::Orchard => (PoolType::ORCHARD, step.involves(PoolType::ORCHARD)),
                orchard::ValuePool::Ironwood => (PoolType::IRONWOOD, step.involves(PoolType::IRONWOOD)),
            };
            if !involved {
                return Ok(0);
            }
            let version = bundle_version_for_branch(branch, pool)
                .ok_or_else(|| format!("no {ty:?} bundles at the target height"))?;
            match pool {
                orchard::ValuePool::Orchard => step.orchard_action_count(BundlePadding::DEFAULT, version),
                orchard::ValuePool::Ironwood => step.ironwood_action_count(step.ironwood_bundle_padding(), version),
            }
            .map_err(str::to_string)
        };
        let sapling = ::sapling::builder::BundleType::DEFAULT;
        let s_in = step.input_count_in_pool(PoolType::SAPLING);
        let s_out = step.output_count_in_pool(PoolType::SAPLING) + step.change_count_in_pool(PoolType::SAPLING);
        Ok(Shape {
            transparent_inputs: step.transparent_inputs().len() + step.prior_step_inputs().len(),
            transparent_outputs: step.output_count_in_pool(PoolType::Transparent)
                + step.change_count_in_pool(PoolType::Transparent),
            sapling_spends: sapling.num_spends(s_in).map_err(str::to_string)?,
            sapling_outputs: sapling.num_outputs(s_in, s_out).map_err(str::to_string)?,
            orchard_actions: actions(orchard::ValuePool::Orchard)?,
            ironwood_actions: actions(orchard::ValuePool::Ironwood)?,
        })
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

/// The configured limit (0: no limit).
pub fn max_tx_bytes() -> usize {
    *MAX_TX_BYTES.get().unwrap_or(&DEFAULT_MAX_TX_BYTES)
}

/// The most notes any transaction under the limit can spend: each spend
/// takes an action, and the smallest transaction spending `n` notes is one
/// bundle of `n` actions. `None` without a limit.
pub fn max_spends() -> Option<usize> {
    if max_tx_bytes() == 0 {
        return None;
    }
    let fits_n = |n: usize| fits(&Shape { ironwood_actions: n.max(2), ..Default::default() });
    let mut n = 2;
    while n < 100_000 && fits_n(n + 1) {
        n += 1;
    }
    Some(n)
}

/// The wallet libraries' own cap on the transparent inputs of one shielding
/// transaction: 10% of a 2 MB block in 150-byte P2PKH inputs.
pub const LIBRARY_SHIELD_INPUTS: usize = 1_333;

/// The most transparent inputs a coinbase shield (`z_shieldcoinbase`: P2PKH
/// inputs into one shielded payment, no change) can spend under the limit:
/// the shielded output is counted as an Orchard-family bundle of two actions,
/// the largest it can be, and the libraries' own cap applies too.
pub fn max_shield_inputs() -> usize {
    shield_inputs_under(max_tx_bytes())
}

/// [`max_shield_inputs`] under `max` bytes (0: no limit).
pub(crate) fn shield_inputs_under(max: usize) -> usize {
    let fits_n = |n: usize| {
        max == 0 || Shape { transparent_inputs: n, ironwood_actions: 2, ..Default::default() }.bytes() <= max
    };
    let mut n = 0;
    while n < LIBRARY_SHIELD_INPUTS && fits_n(n + 1) {
        n += 1;
    }
    n
}

/// Whether `e` is the size refusal (from [`check_shape`]).
pub fn is_too_large(e: &crate::send::SendError) -> bool {
    e.message.contains("-byte limit nodes relay")
}

/// Whether `shape` fits under the configured limit.
pub fn fits(shape: &Shape) -> bool {
    let max = max_tx_bytes();
    max == 0 || shape.bytes() <= max
}

/// Refuse `p` when its size bound passes the configured limit.
pub fn check(p: &pczt::Pczt) -> Result<usize, crate::send::SendError> {
    check_shape(&Shape::of(p), None)
}

/// Refuse `shape` when its size bound passes the configured limit; `hint`
/// (what the wallet could pay instead) is added to the message.
pub fn check_shape(shape: &Shape, hint: Option<&str>) -> Result<usize, crate::send::SendError> {
    check_shape_under(shape, hint, max_tx_bytes())
}

/// [`check_shape`] against `max` bytes (0: no limit) instead of the configured limit.
pub fn check_shape_under(shape: &Shape, hint: Option<&str>, max: usize) -> Result<usize, crate::send::SendError> {
    let est = shape.bytes();
    if max > 0 && est > max {
        let hint = hint.map(|h| format!(" ({h})")).unwrap_or_default();
        return Err(crate::send::SendError::new(
            crate::rpc::code::INVALID_PARAMETER,
            format!(
                "This transaction would be about {est} bytes, over the {max}-byte limit nodes relay{hint}; \
                 send to fewer recipients (zipherd_payout splits a batch across transactions), or merge \
                 small notes first (consolidate_min_notes, or z_mergetoaddress)"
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

    #[test]
    fn coinbase_shields_stop_at_the_size_limit_and_the_library_cap() {
        // The default limit holds more inputs than the libraries take.
        assert_eq!(shield_inputs_under(DEFAULT_MAX_TX_BYTES), LIBRARY_SHIELD_INPUTS);
        assert_eq!(shield_inputs_under(0), LIBRARY_SHIELD_INPUTS);
        // A lower limit binds: the largest count that fits, and not one more.
        let n = shield_inputs_under(100_000);
        assert!(n > 500 && n < 700, "{n}");
        let shape = |n| Shape { transparent_inputs: n, ironwood_actions: 2, ..Default::default() };
        assert!(shape(n).bytes() <= 100_000 && shape(n + 1).bytes() > 100_000);
        assert_eq!(shield_inputs_under(1_000), 0);
    }
}
