//! Coin selection algorithms.

use crate::error::{Result, TxError};
use crate::fee::{
    calculate_fee, estimate_vsize_counts, estimate_vsize_typed, InputType, OutputType,
};
use crate::types::Utxo;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;

#[inline]
fn input_type_index(t: InputType) -> usize {
    match t {
        InputType::P2pkh => 0,
        InputType::P2shP2wpkh => 1,
        InputType::P2wpkh => 2,
        InputType::P2trKeyPath => 3,
    }
}

#[inline]
fn utxo_input_type(utxo: &Utxo) -> InputType {
    InputType::from_script_pubkey(&utxo.script_pubkey).unwrap_or(InputType::P2wpkh)
}

#[inline]
fn fee_for_input_counts(counts: [usize; 4], sat_per_vb: u64) -> u64 {
    let vsize = estimate_vsize_counts(
        &[
            (InputType::P2pkh, counts[0]),
            (InputType::P2shP2wpkh, counts[1]),
            (InputType::P2wpkh, counts[2]),
            (InputType::P2trKeyPath, counts[3]),
        ],
        &[(OutputType::P2pkh, 2)],
    );
    calculate_fee(vsize, sat_per_vb)
}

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
    let mut counts = [0usize; 4];

    for utxo in sorted {
        total = total.saturating_add(utxo.value);
        counts[input_type_index(utxo_input_type(&utxo))] += 1;
        selected.push(utxo);

        // Estimate fee with current input types and 2 outputs (recipient + change)
        let fee = fee_for_input_counts(counts, sat_per_vb);
        let needed = target.saturating_add(fee);

        if total >= needed {
            return Ok((selected, total));
        }
    }

    // Not enough funds
    let fee = fee_for_input_counts(counts, sat_per_vb);
    Err(TxError::InsufficientFunds {
        needed: target.saturating_add(fee),
        available: total,
    })
}

/// Calculate total value of UTXOs (saturating on overflow).
pub fn total_value(utxos: &[Utxo]) -> u64 {
    utxos
        .iter()
        .fold(0u64, |acc, u| acc.saturating_add(u.value))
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

    // Longest-first attempt: sort descending.
    let mut sorted: Vec<Utxo> = utxos.to_vec();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.value));

    let total_available: u64 = total_value(&sorted);
    let max_inputs = sorted.len();
    let input_types: Vec<InputType> = sorted.iter().map(utxo_input_type).collect();

    // Cheapest possible 1-input fee among the available UTXOs (lower bound).
    let cheapest_type = input_types
        .iter()
        .copied()
        .min_by_key(|t| t.weight())
        .unwrap_or(InputType::P2wpkh);
    let min_single_input_fee = calculate_fee(
        estimate_vsize_typed(&[cheapest_type], &[OutputType::P2pkh, OutputType::P2pkh]),
        sat_per_vb,
    );
    let min_needed = target.saturating_add(min_single_input_fee);
    if total_available < min_needed {
        return Err(TxError::InsufficientFunds {
            needed: min_needed,
            available: total_available,
        });
    }

    // Remaining-value suffix sums for pruning: remaining[i] = sum of values at [i..]
    let mut remaining = vec![0u64; max_inputs + 1];
    for i in (0..max_inputs).rev() {
        remaining[i] = remaining[i + 1].saturating_add(sorted[i].value);
    }

    struct Best {
        indices: Vec<usize>,
        excess: u64,
    }

    let mut best: Option<Best> = None;
    let mut budget: usize = BNB_NODE_BUDGET;
    let mut current: Vec<usize> = Vec::with_capacity(max_inputs);
    let mut counts = [0usize; 4];

    // DFS over include/exclude decisions
    #[allow(clippy::too_many_arguments)]
    fn dfs(
        i: usize,
        total: u64,
        sorted: &[Utxo],
        input_types: &[InputType],
        remaining: &[u64],
        target: u64,
        sat_per_vb: u64,
        min_single_input_fee: u64,
        counts: &mut [usize; 4],
        current: &mut Vec<usize>,
        best: &mut Option<Best>,
        budget: &mut usize,
    ) -> bool {
        // Budget exhausted: signal fallback to the caller
        if *budget == 0 {
            return false;
        }
        *budget -= 1;

        let fee = if current.is_empty() {
            min_single_input_fee
        } else {
            fee_for_input_counts(*counts, sat_per_vb)
        };
        let needed = target.saturating_add(fee);

        if !current.is_empty() && total >= needed {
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
        let t_idx = input_type_index(input_types[i]);
        current.push(i);
        counts[t_idx] += 1;
        let ok = dfs(
            i + 1,
            total.saturating_add(sorted[i].value),
            sorted,
            input_types,
            remaining,
            target,
            sat_per_vb,
            min_single_input_fee,
            counts,
            current,
            best,
            budget,
        );
        counts[t_idx] -= 1;
        current.pop();
        if !ok {
            return false;
        }

        // Exclude sorted[i]
        dfs(
            i + 1,
            total,
            sorted,
            input_types,
            remaining,
            target,
            sat_per_vb,
            min_single_input_fee,
            counts,
            current,
            best,
            budget,
        )
    }

    let ok = dfs(
        0,
        0,
        &sorted,
        &input_types,
        &remaining,
        target,
        sat_per_vb,
        min_single_input_fee,
        &mut counts,
        &mut current,
        &mut best,
        &mut budget,
    );

    match best {
        Some(b) if ok => {
            let selected: Vec<Utxo> = b.indices.iter().map(|&i| sorted[i].clone()).collect();
            let total: u64 = total_value(&selected);
            Ok((selected, total))
        }
        _ => {
            // Budget exhausted (or no solution found in-budget): greedy fallback.
            select_coins(utxos, target, sat_per_vb)
        }
    }
}

/// Select coins in random order (accumulate until covered).
///
/// A random accumulation pass: UTXOs are shuffled using `OsRng`
/// (cryptographically secure OS entropy), then taken in that order until
/// `target + fee` is covered. Cheaper than B&B and decorrelates spending
/// patterns from wallet value structure (privacy-friendly: avoids always
/// spending the same largest-first sequence).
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
    shuffled.shuffle(&mut OsRng);

    let mut selected = Vec::new();
    let mut total = 0u64;
    let mut counts = [0usize; 4];

    for utxo in shuffled {
        total = total.saturating_add(utxo.value);
        counts[input_type_index(utxo_input_type(&utxo))] += 1;
        selected.push(utxo);
        let fee = fee_for_input_counts(counts, sat_per_vb);
        if total >= target.saturating_add(fee) {
            return Ok((selected, total));
        }
    }

    let fee = fee_for_input_counts(counts, sat_per_vb);
    Err(TxError::InsufficientFunds {
        needed: target.saturating_add(fee),
        available: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fee::estimate_fee;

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
    fn test_random_selection_shuffles_with_osrng() {
        let utxos: Vec<Utxo> = (1..=12).map(|i| make_utxo(i * 10_000)).collect();
        let mut first_values = std::collections::HashSet::new();
        for _ in 0..32 {
            let (selected, _) = select_coins_random(&utxos, 100_000, 1).unwrap();
            first_values.insert(selected[0].value);
        }
        // Probability of picking the same first UTXO 32 times out of 12 is (1/12)^31 ~ 0.
        assert!(
            first_values.len() > 1,
            "OsRng shuffle should vary first selected UTXO across calls"
        );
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
    fn test_saturating_sums_no_overflow() {
        let utxos = vec![make_utxo(u64::MAX - 10), make_utxo(100)];
        assert_eq!(total_value(&utxos), u64::MAX);
        // Should not panic on overflow
        let (_, total) = select_coins(&utxos, 1_000, 1).unwrap();
        assert!(total >= 1_000);
        let (_, total_rand) = select_coins_random(&utxos, u64::MAX - 1, 100).unwrap_or_else(|_| {
            // Even InsufficientFunds must not panic on target + fee
            (vec![], u64::MAX)
        });
        assert!(total_rand > 0);
        let _ = select_coins(&utxos, u64::MAX, u64::MAX);
        let _ = select_coins_bnb(&utxos, u64::MAX, u64::MAX);
        let _ = select_coins_random(&utxos, u64::MAX, u64::MAX);
    }

    #[test]
    fn test_typed_utxo_fee_difference() {
        // A P2PKH input costs 148 vB vs P2TR 57.5 vB (~90 vB difference).
        // At 10 sat/vB, P2PKH needs ~900 sats more fee than P2TR.
        let mut p2pkh_spk = vec![0x76, 0xa9, 0x14];
        p2pkh_spk.extend_from_slice(&[0x11u8; 20]);
        p2pkh_spk.extend_from_slice(&[0x88, 0xac]);

        let mut p2tr_spk = vec![0x51, 0x20];
        p2tr_spk.extend_from_slice(&[0x22u8; 32]);

        let p2pkh_utxo = Utxo {
            txid: [0u8; 32],
            vout: 0,
            value: 11_800,
            script_pubkey: p2pkh_spk,
            address: String::new(),
        };
        let p2tr_utxo = Utxo {
            txid: [0u8; 32],
            vout: 0,
            value: 11_800,
            script_pubkey: p2tr_spk,
            address: String::new(),
        };
        // target = 10_000, rate = 10 sat/vB:
        // P2TR 1-in + 2 P2PKH outs = 136 vB -> fee 1360 -> needed 11_360 <= 11_800 (Ok)
        // P2PKH 1-in + 2 P2PKH outs = 226 vB -> fee 2260 -> needed 12_260 > 11_800 (Err)
        assert!(select_coins(&[p2tr_utxo], 10_000, 10).is_ok());
        assert!(matches!(
            select_coins(&[p2pkh_utxo], 10_000, 10),
            Err(TxError::InsufficientFunds { .. })
        ));
    }

    #[test]
    fn test_total_value() {
        let utxos = vec![make_utxo(10_000), make_utxo(20_000), make_utxo(30_000)];
        assert_eq!(total_value(&utxos), 60_000);
    }
}
