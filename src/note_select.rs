//! Which notes a payment spends (node store; `note_selection`).
//!
//! The SDK's input selector asks the store for notes worth at least a target
//! (the payment plus the fee estimate; more on a later round if the fee grew
//! with the inputs). The store has already left out what may not be spent:
//! notes held by an unmined send or an open PCZT, notes above the anchor or
//! short of `minconf`, other pools than the policy allows, and dust worth
//! no more than its own marginal fee. This module only orders what is left.
//!
//! - `best_fit` (default): in the first pool (in the SDK's preference order)
//!   whose notes cover the target, the smallest single note that covers it.
//!   When no single note does, that pool's largest notes first (the fewest
//!   notes of that pool), the last one being the smallest that still
//!   completes the sum. A small payment then leaves the large notes
//!   spendable instead of turning one of them into unconfirmed change.
//!   It stays within one pool when one pool can pay, which may take a few
//!   more notes (actions, fee) than largest-first across pools would; when
//!   no single pool can pay, it is largest-first across pools.
//! - `largest_first`: the largest notes first across the allowed pools, as
//!   zipherd did before.
//!
//! Within one pool, best fit never takes more notes than largest-first. A
//! best fit needing more notes than one transaction can spend falls back
//! to largest-first across pools, so the size limit (`max_tx_bytes`) and
//! the too-many-notes refusal behave as before.

use std::sync::OnceLock;

/// How a payment picks its notes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NoteSelection {
    #[default]
    BestFit,
    LargestFirst,
}

impl NoteSelection {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "best_fit" => Some(Self::BestFit),
            "largest_first" => Some(Self::LargestFirst),
            _ => None,
        }
    }
}

static MODE: OnceLock<NoteSelection> = OnceLock::new();

/// Set once at startup from the config.
pub fn set_mode(m: NoteSelection) {
    let _ = MODE.set(m);
}

/// The configured selection (default `best_fit`).
pub fn mode() -> NoteSelection {
    MODE.get().copied().unwrap_or_default()
}

/// A candidate note: `pool` is its rank in the preference order the SDK
/// passed (0 first), `position` breaks ties so the choice is deterministic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cand {
    pub pool: usize,
    pub value: u64,
    pub position: u64,
}

/// Indices into `cands` of the notes to spend for `want` zatoshis, in the
/// order taken. When they cannot cover `want`, every candidate (largest
/// first), as the SDK then reports insufficient funds. `max`: the most
/// notes one transaction may spend (`None`: no limit); a best fit needing
/// more falls back to largest-first, which needs the fewest.
pub fn choose(cands: &[Cand], want: u64, pools: usize, max: Option<usize>, mode: NoteSelection) -> Vec<usize> {
    if want == 0 {
        return vec![];
    }
    if mode == NoteSelection::BestFit {
        for rank in 0..pools {
            let idx: Vec<usize> = (0..cands.len()).filter(|&i| cands[i].pool == rank).collect();
            if idx.iter().map(|&i| cands[i].value).sum::<u64>() < want {
                continue;
            }
            let picked = best_fit(cands, idx, want);
            if max.is_none_or(|m| picked.len() <= m) {
                return picked;
            }
            break;
        }
    }
    largest_first(cands, (0..cands.len()).collect(), want)
}

/// `idx` by value, largest first (the earlier position on a tie).
fn by_value_desc(cands: &[Cand], mut idx: Vec<usize>) -> Vec<usize> {
    idx.sort_by(|&a, &b| cands[b].value.cmp(&cands[a].value).then(cands[a].position.cmp(&cands[b].position)));
    idx
}

/// Smallest covering note (the earlier position on a tie).
fn smallest_covering(cands: &[Cand], idx: &[usize], want: u64) -> Option<usize> {
    idx.iter().copied().filter(|&i| cands[i].value >= want).min_by_key(|&i| (cands[i].value, cands[i].position))
}

/// Largest first until `want` is covered (or all of `idx`).
fn largest_first(cands: &[Cand], idx: Vec<usize>, want: u64) -> Vec<usize> {
    let mut sum = 0u64;
    let mut out = vec![];
    for i in by_value_desc(cands, idx) {
        if sum >= want {
            break;
        }
        sum += cands[i].value;
        out.push(i);
    }
    out
}

/// `idx` covers `want` in total.
fn best_fit(cands: &[Cand], idx: Vec<usize>, want: u64) -> Vec<usize> {
    if let Some(i) = smallest_covering(cands, &idx, want) {
        return vec![i];
    }
    let sorted = by_value_desc(cands, idx);
    let mut out = largest_first(cands, sorted.clone(), want);
    // As many notes as largest-first; the last one swapped for the smallest
    // of the rest that still covers what remains.
    let last = out.pop().expect("want > 0 and the notes cover it");
    let have: u64 = out.iter().map(|&i| cands[i].value).sum();
    let rest: Vec<usize> = sorted.into_iter().filter(|i| !out.contains(i)).collect();
    out.push(smallest_covering(cands, &rest, want - have).unwrap_or(last));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cands(pools_values: &[(usize, u64)]) -> Vec<Cand> {
        pools_values.iter().enumerate().map(|(i, &(pool, value))| Cand { pool, value, position: i as u64 }).collect()
    }

    fn values(c: &[Cand], picked: &[usize]) -> Vec<u64> {
        picked.iter().map(|&i| c[i].value).collect()
    }

    const ZAT: u64 = 100_000_000;

    /// The reported case: ten 0.01 payments from a wallet of ~32,000 small
    /// notes and a few very large ones.
    #[test]
    fn a_tiny_payment_spends_a_small_note_not_the_largest() {
        let mut v: Vec<(usize, u64)> = (0..32_000u64).map(|i| (0, ZAT / 10 + i * 1_000)).collect();
        v.extend([(0, 3_600 * ZAT), (0, 3_597 * ZAT), (0, 900 * ZAT)]);
        let c = cands(&v);
        let want = ZAT / 10 + 25_000; // 0.1 ZEC plus a fee estimate
        let picked = choose(&c, want, 1, Some(100), NoteSelection::BestFit);
        assert_eq!(values(&c, &picked), vec![ZAT / 10 + 25_000], "the smallest note that covers it");
        let old = choose(&c, want, 1, Some(100), NoteSelection::LargestFirst);
        assert_eq!(values(&c, &old), vec![3_600 * ZAT], "largest_first: the largest note");
    }

    #[test]
    fn more_than_any_note_uses_the_fewest_notes() {
        let c = cands(&[(0, 60), (0, 50), (0, 45), (0, 10), (0, 5), (0, 40)]);
        // No single note covers 100: two notes (as largest-first), the
        // second the smallest that completes the sum (40, not 50).
        let picked = choose(&c, 100, 1, None, NoteSelection::BestFit);
        assert_eq!(values(&c, &picked), vec![60, 40]);
        assert_eq!(choose(&c, 100, 1, None, NoteSelection::LargestFirst).len(), 2);
        // Three are needed for 150 whichever way.
        let picked = choose(&c, 150, 1, None, NoteSelection::BestFit);
        assert_eq!(values(&c, &picked), vec![60, 50, 40]);
        // Not enough in all: everything, largest first.
        let picked = choose(&c, 1_000, 1, None, NoteSelection::BestFit);
        assert_eq!(values(&c, &picked), vec![60, 50, 45, 40, 10, 5]);
    }

    #[test]
    fn the_fewest_notes_for_random_wallets() {
        // Best fit never takes more notes than largest-first, and always covers.
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..500 {
            let n = 1 + (next() % 40) as usize;
            let v: Vec<(usize, u64)> = (0..n).map(|_| (0, 1 + next() % 1_000)).collect();
            let c = cands(&v);
            let total: u64 = v.iter().map(|p| p.1).sum();
            let want = 1 + next() % total;
            let best = choose(&c, want, 1, None, NoteSelection::BestFit);
            let lf = choose(&c, want, 1, None, NoteSelection::LargestFirst);
            assert!(values(&c, &best).iter().sum::<u64>() >= want);
            assert!(best.len() <= lf.len(), "{v:?} {want}");
            let mut uniq = best.clone();
            uniq.sort_unstable();
            uniq.dedup();
            assert_eq!(uniq.len(), best.len(), "a note is taken once");
            assert_eq!(best, choose(&c, want, 1, None, NoteSelection::BestFit), "deterministic");
        }
    }

    #[test]
    fn ties_go_to_the_earlier_position() {
        let c = cands(&[(0, 500), (0, 70), (0, 70), (0, 30)]);
        assert_eq!(choose(&c, 60, 1, None, NoteSelection::BestFit), vec![1]);
    }

    #[test]
    fn the_preferred_pool_pays_when_it_can() {
        // Pool 0 (preferred) covers 100 with two notes; pool 1 has a single
        // exact fit, but crossing pools is avoided.
        let c = cands(&[(1, 100), (0, 70), (0, 40), (0, 20)]);
        assert_eq!(values(&c, &choose(&c, 100, 2, None, NoteSelection::BestFit)), vec![70, 40]);
        // Pool 0 cannot cover 200: pool 1 cannot either, so largest-first
        // over both (the SDK then spends from as few pools as it can).
        assert_eq!(values(&c, &choose(&c, 200, 2, None, NoteSelection::BestFit)), vec![100, 70, 40]);
        // Pool 0 covers 50 with one note of its own.
        assert_eq!(values(&c, &choose(&c, 50, 2, None, NoteSelection::BestFit)), vec![70]);
    }

    #[test]
    fn a_best_fit_over_the_note_limit_falls_back_to_largest_first() {
        // Pool 0 needs three notes, more than the limit of two; largest-first
        // over both pools needs one.
        let c = cands(&[(0, 40), (0, 40), (0, 40), (1, 500)]);
        assert_eq!(values(&c, &choose(&c, 100, 2, Some(2), NoteSelection::BestFit)), vec![500]);
        assert_eq!(values(&c, &choose(&c, 100, 2, None, NoteSelection::BestFit)), vec![40, 40, 40]);
    }

    #[test]
    fn nothing_for_a_zero_target() {
        let c = cands(&[(0, 40)]);
        assert!(choose(&c, 0, 1, None, NoteSelection::BestFit).is_empty());
        assert!(choose(&c, 0, 1, None, NoteSelection::LargestFirst).is_empty());
        assert!(choose(&[], 10, 1, None, NoteSelection::BestFit).is_empty());
    }

    #[test]
    fn parse_names() {
        assert_eq!(NoteSelection::parse("best_fit"), Some(NoteSelection::BestFit));
        assert_eq!(NoteSelection::parse("largest_first"), Some(NoteSelection::LargestFirst));
        assert_eq!(NoteSelection::parse("smallest"), None);
        assert_eq!(mode(), NoteSelection::BestFit, "the default");
    }
}
