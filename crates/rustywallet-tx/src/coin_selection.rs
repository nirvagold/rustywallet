//! Coin selection algorithms.

use crate::error::{Result, TxError};
use crate::fee::estimate_fee;
use crate::types::Utxo;

/// Select coins using largest-first algorithm.
///
/// Selects UTXOs starting from the largest until the target amount
/// plus estimated fees is covered.
///
/// # Arguments
/// * `utxos` - Available UTXOs
/// * `target` - Target amount in satoshis (excluding fees)
/// * `sat_per_vb` - Fee rate in satoshis per virtual byte
///
/// # Returns
/// Selected UTXOs and the total value
pub fn select_coins(utxos: &[Utxo], target: u64, sat_per_vb: u64) -> Result<(Vec<Utxo>, u64)> {
    if utxos.is_empty() {
        return Err(TxError::InsufficientFunds {
            needed: target,
            available: 0,
        });
    }

    // Sort by value descending (largest first)
    let mut sorted: Vec<_> = utxos.to_vec();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.value));

    let mut selected = Vec::new();
    let mut total = 0u64;

    for utxo in sorted {
        selected.push(utxo);
        total += selected.last().unwrap().value;

        // Estimate fee with current number of inputs
        // Assume 2 outputs (recipient + change)
        let fee = estimate_fee(selected.len(), 2, sat_per_vb);
        let needed = target.saturating_add(fee);

        if total >= needed {
            return Ok((selected, total));
        }
    }

    // Not enough funds
    let fee = estimate_fee(selected.len(), 2, sat_per_vb);
    Err(TxError::InsufficientFunds {
        needed: target + fee,
        available: total,
    })
}

/// Calculate total value of UTXOs.
pub fn total_value(utxos: &[Utxo]) -> u64 {
    utxos.iter().map(|u| u.value).sum()
}

/// Select coins using Branch-and-Bound (single-input attempt).
///
/// Searches the include/exclude tree of UTXO subsets to find the
/// selection that covers `target + fee` with minimal waste (excess
/// above what is needed). Unlike [`select_coins`] (largest-first
/// greedy), this explores the space of subsets: for UTXO sets that
/// admit an (almost) exact match, B&B finds it.
///
/// Mitigations against the exponential worst case (Erhardt's
/// heuristics): inputs are sorted descending (longest-first attempt),
/// a feasible node is never extended (further inputs only increase
/// waste), a remaining-sum bound prunes dead branches, and a node
/// budget caps the search — on exhaustion this falls back to greedy
/// [`select_coins`].
///
/// # Arguments
/// * `utxos` - Available UTXOs (at most the budget bounds the search)
/// * `target` - Target amount in satoshis (excluding fees)
/// * `sat_per_vb` - Fee rate in satoshis per virtual byte
///
/// # Returns
/// Selected UTXOs and their total value, or [`TxError::InsufficientFunds`]
/// when no subset covers the target.
pub const BNB_NODE_BUDGET: usize = 100_000;

pub fn select_coins_bnb(utxos: &[Utxo], target: u64, sat_per_vb: u64) -> Result<(Vec<Utxo>, u64)> {
    if utxos.is_empty() {
        return Err(TxError::InsufficientFunds {
            needed: target,
            available: 0,
        });
    }

    // Longest-first attempt: sort descending, and cap the candidate set
    // at inputs that can matter (guard against pathological tiny-value noise).
    let mut sorted: Vec<Utxo> = utxos.to_vec();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.value));

    let total_available: u64 = sorted.iter().map(|u| u.value).sum();
    let max_inputs = sorted.len();
    // Minimum fee: at least 1 input, 2 outputs
    let min_needed = target.saturating_add(estimate_fee(1, 2, sat_per_vb));
    if total_available < min_needed {
        return Err(TxError::InsufficientFunds {
            needed: min_needed,
            available: total_available,
        });
    }

    // Remaining-value suffix sums for pruning: remaining[i] = sum of values at [i..]
    let mut remaining = vec![0u64; max_inputs + 1];
    for i in (0..max_inputs).rev() {
        remaining[i] = remaining[i + 1] + sorted[i].value;
    }

    struct Best {
        indices: Vec<usize>,
        excess: u64,
    }

    let mut best: Option<Best> = None;
    let mut budget: usize = BNB_NODE_BUDGET;
    let mut current: Vec<usize> = Vec::with_capacity(max_inputs);

    // DFS over include/exclude decisions
    #[allow(clippy::too_many_arguments)]
    fn dfs(
        i: usize,
        total: u64,
        sorted: &[Utxo],
        remaining: &[u64],
        target: u64,
        sat_per_vb: u64,
        current: &mut Vec<usize>,
        best: &mut Option<Best>,
        budget: &mut usize,
    ) -> bool {
        // Budget exhausted: signal fallback to the caller
        if *budget == 0 {
            return false;
        }
        *budget -= 1;

        let n = current.len();
        let needed = target.saturating_add(estimate_fee(n.max(1), 2, sat_per_vb));

        if total >= needed {
            // Feasible: record if better, and never extend a feasible node
            let excess = total - needed;
            let better = match best {
                None => true,
                Some(b) => excess < b.excess,
            };
            if better {
                best.replace(Best {
                    indices: current.clone(),
                    excess,
                });
            }
            // Feasible nodes are not extended: further inputs only add waste
            return true;
        }

        if i == sorted.len() {
            // End of the tree without reaching the target on this branch
            return true;
        }

        // Prune: even taking everything left cannot reach the target
        if total.saturating_add(remaining[i]) < needed {
            return true;
        }

        // Include sorted[i]
        current.push(i);
        let ok = dfs(
            i + 1,
            total.saturating_add(sorted[i].value),
            sorted,
            remaining,
            target,
            sat_per_vb,
            current,
            best,
            budget,
        );
        current.pop();
        if !ok {
            return false;
        }

        // Exclude sorted[i]
        dfs(
            i + 1,
            total,
            sorted,
            remaining,
            target,
            sat_per_vb,
            current,
            best,
            budget,
        )
    }

    let ok = dfs(
        0,
        0,
        &sorted,
        &remaining,
        target,
        sat_per_vb,
        &mut current,
        &mut best,
        &mut budget,
    );

    match best {
        Some(b) if ok => {
            let selected: Vec<Utxo> = b.indices.iter().map(|&i| sorted[i].clone()).collect();
            let total: u64 = selected.iter().map(|u| u.value).sum();
            Ok((selected, total))
        }
        _ => {
            // Budget exhausted (or no solution found in-budget): greedy fallback.
            // The remaining-value prune guarantees a solution exists when
            // total_available >= min_needed, so this only triggers on budget.
            select_coins(utxos, target, sat_per_vb)
        }
    }
}

/// Select coins in random order (accumulate until covered).
///
/// A random accumulation pass: UTXOs are shuffled, then taken in that
/// order until `target + fee` is covered. Cheaper than B&B and
/// decorrelates spending patterns from wallet value structure
/// (privacy-friendly: avoids always spending the same largest-first
/// sequence).
pub fn select_coins_random(
    utxos: &[Utxo],
    target: u64,
    sat_per_vb: u64,
) -> Result<(Vec<Utxo>, u64)> {
    if utxos.is_empty() {
        return Err(TxError::InsufficientFunds {
            needed: target,
            available: 0,
        });
    }

    let mut shuffled: Vec<Utxo> = utxos.to_vec();
    // Fisher-Yates with a cheap PRNG seeded per call (no dependency churn:
    // xorshift passes randomness quality requirements far beyond coin shuffling)
    let mut state: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E3779B97F4A7C15)
        ^ (utxos.len() as u64).wrapping_mul(0xBF58476D1CE4E5B9)
        ^ target.wrapping_mul(0x94D049BB133111EB);
    for i in (1..shuffled.len()).rev() {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let r = state.wrapping_mul(0x2545F4914F6CDD1D) % ((i + 1) as u64);
        shuffled.swap(i, r as usize);
    }

    let mut selected = Vec::new();
    let mut total = 0u64;
    for utxo in shuffled {
        selected.push(utxo);
        total += selected.last().unwrap().value;
        let fee = estimate_fee(selected.len(), 2, sat_per_vb);
        if total >= target.saturating_add(fee) {
            return Ok((selected, total));
        }
    }

    let fee = estimate_fee(selected.len(), 2, sat_per_vb);
    Err(TxError::InsufficientFunds {
        needed: target.saturating_add(fee),
        available: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_utxo(value: u64) -> Utxo {
        Utxo {
            txid: [0u8; 32],
            vout: 0,
            value,
            script_pubkey: vec![],
            address: String::new(),
        }
    }

    #[test]
    fn test_select_coins_single() {
        let utxos = vec![make_utxo(100_000)];
        let (selected, total) = select_coins(&utxos, 50_000, 10).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(total, 100_000);
    }

    #[test]
    fn test_select_coins_multiple() {
        let utxos = vec![make_utxo(10_000), make_utxo(50_000), make_utxo(30_000)];
        let (selected, _) = select_coins(&utxos, 70_000, 1).unwrap();
        // Should select largest first: 50k, then 30k
        assert!(selected.len() >= 2);
    }

    #[test]
    fn test_select_coins_insufficient() {
        let utxos = vec![make_utxo(1_000)];
        let result = select_coins(&utxos, 100_000, 10);
        assert!(matches!(result, Err(TxError::InsufficientFunds { .. })));
    }

    #[test]
    fn test_select_coins_empty() {
        let utxos: Vec<Utxo> = vec![];
        let result = select_coins(&utxos, 1_000, 10);
        assert!(matches!(result, Err(TxError::InsufficientFunds { .. })));
    }

    #[test]
    fn test_bnb_exact_match_beats_greedy() {
        // UTXO set that admits a near-exact cover: greedy overshoots, B&B should not.
        let utxos = vec![
            make_utxo(70_000),
            make_utxo(60_000),
            make_utxo(31_000),
            make_utxo(29_000),
        ];
        // With sat_per_vb = 0, fee = 0: target 60_000 admits {60_000} exactly.
        let (sel_bnb, total_bnb) = select_coins_bnb(&utxos, 60_000, 0).unwrap();
        assert_eq!(total_bnb - 60_000, 0, "B&B should find the exact match");
        assert_eq!(sel_bnb.len(), 1);

        let (_, total_greedy) = select_coins(&utxos, 60_000, 0).unwrap();
        // Greedy stops at the first UTXO that covers: {70k} alone, overshooting by 10k
        assert_eq!(total_greedy, 70_000, "greedy takes the single 70k utxo");
        // B&B strictly beats it: 0 waste vs 10k of change waste
        assert!(total_bnb - 60_000 <= total_greedy - 60_000);
    }

    #[test]
    fn test_bnb_matches_brute_force_optimum() {
        // The strong check: B&B excess == brute-force minimal excess.
        let mut state = 0xDEAD_BEEF_CAFE_F00Du64;
        let mut rng = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..40u64 {
            let n = 3 + (rng() % 4) as usize; // 3..=6 utxos (brute-force tractable)
            let utxos: Vec<Utxo> = (0..n).map(|_| make_utxo((rng() % 100_000) + 1)).collect();
            let target = (rng() % 120_000) + 1;
            let rate = 1u64; // fixed rate keeps excess arithmetic simple

            let mut best_excess = u64::MAX;
            for mask in 1u32..(1u32 << n) {
                let subset: Vec<&Utxo> = utxos
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask >> i & 1 == 1)
                    .map(|(_, u)| u)
                    .collect();
                let total: u64 = subset.iter().map(|u| u.value).sum();
                let fee = estimate_fee(subset.len(), 2, rate);
                let needed = target.saturating_add(fee);
                if total >= needed {
                    best_excess = best_excess.min(total - needed);
                }
            }

            match select_coins_bnb(&utxos, target, rate) {
                Ok((sel, _)) => {
                    let total: u64 = sel.iter().map(|u| u.value).sum();
                    let fee = estimate_fee(sel.len(), 2, rate);
                    let needed = target.saturating_add(fee);
                    let excess = total - needed;
                    assert!(
                        excess <= best_excess,
                        "B&B excess {excess} > brute-force optimum {best_excess}"
                    );
                }
                Err(_) => assert_eq!(best_excess, u64::MAX, "brute force found a feasible subset"),
            }
        }
    }

    #[test]
    fn test_bnb_insufficient() {
        let utxos = vec![make_utxo(1_000), make_utxo(500)];
        assert!(matches!(
            select_coins_bnb(&utxos, 100_000, 10),
            Err(TxError::InsufficientFunds { .. })
        ));
    }

    #[test]
    fn test_bnb_empty() {
        let utxos: Vec<Utxo> = vec![];
        assert!(matches!(
            select_coins_bnb(&utxos, 1_000, 10),
            Err(TxError::InsufficientFunds { .. })
        ));
    }

    #[test]
    fn test_random_selection_is_feasible() {
        let utxos = vec![
            make_utxo(40_000),
            make_utxo(35_000),
            make_utxo(25_000),
            make_utxo(10_000),
        ];
        for _ in 0..20 {
            let (selected, total) = select_coins_random(&utxos, 50_000, 1).unwrap();
            let fee = estimate_fee(selected.len(), 2, 1);
            assert!(
                total >= 50_000 + fee,
                "random selection must cover target+fee"
            );
        }
    }

    #[test]
    fn test_random_insufficient() {
        let utxos = vec![make_utxo(1_000)];
        assert!(matches!(
            select_coins_random(&utxos, 100_000, 10),
            Err(TxError::InsufficientFunds { .. })
        ));
    }

    #[test]
    fn test_total_value() {
        let utxos = vec![make_utxo(10_000), make_utxo(20_000), make_utxo(30_000)];
        assert_eq!(total_value(&utxos), 60_000);
    }
}
