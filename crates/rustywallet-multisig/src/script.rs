//! Multisig script generation.

use crate::config::{MultisigConfig, MAX_MULTISIG_KEYS};
use crate::error::{MultisigError, Result};

/// Bitcoin script opcodes.
pub mod opcodes {
    pub const OP_0: u8 = 0x00;
    pub const OP_1: u8 = 0x51;
    pub const OP_16: u8 = 0x60;
    pub const OP_CHECKMULTISIG: u8 = 0xae;
    pub const OP_HASH160: u8 = 0xa9;
    pub const OP_EQUAL: u8 = 0x87;
}

/// Build a multisig redeem script from a validated [`MultisigConfig`].
///
/// Format: `OP_M <pubkey1> <pubkey2> ... <pubkeyN> OP_N OP_CHECKMULTISIG`
///
/// Because [`MultisigConfig`] enforces `1 <= M <= N <= 15` on construction, this
/// function is infallible and never panics. For an explicit fallible entry point,
/// see [`try_build_multisig_script`].
pub fn build_multisig_script(config: &MultisigConfig) -> Vec<u8> {
    let capacity = config
        .public_keys()
        .len()
        .saturating_mul(34)
        .saturating_add(3);
    let mut script = Vec::with_capacity(capacity);

    // OP_M (threshold)
    script.push(config.threshold_opcode());

    // Push each public key
    for pubkey in config.public_keys() {
        script.push(33); // Push 33 bytes
        script.extend_from_slice(pubkey);
    }

    // OP_N (total keys)
    script.push(config.total_opcode());

    // OP_CHECKMULTISIG
    script.push(opcodes::OP_CHECKMULTISIG);

    script
}

/// Fallibly build a multisig redeem script, validating `M`, `N`, and opcodes.
///
/// Format: `OP_M <pubkey1> <pubkey2> ... <pubkeyN> OP_N OP_CHECKMULTISIG`
pub fn try_build_multisig_script(config: &MultisigConfig) -> Result<Vec<u8>> {
    let m = config.threshold();
    let n = config.total();
    let pubkeys = config.public_keys();

    if pubkeys.is_empty() {
        return Err(MultisigError::NotEnoughKeys { need: 1, got: 0 });
    }
    if pubkeys.len() > MAX_MULTISIG_KEYS {
        return Err(MultisigError::TooManyKeys {
            count: pubkeys.len(),
        });
    }
    if m == 0 || m > n || usize::from(n) != pubkeys.len() {
        return Err(MultisigError::InvalidThreshold { m, n });
    }

    let op_m = number_to_opcode(m).ok_or_else(|| {
        MultisigError::InvalidRedeemScript(format!("Threshold {} cannot be encoded as OP_N", m))
    })?;
    let op_n = number_to_opcode(n).ok_or_else(|| {
        MultisigError::InvalidRedeemScript(format!("Key count {} cannot be encoded as OP_N", n))
    })?;

    let capacity = pubkeys
        .len()
        .checked_mul(34)
        .and_then(|v| v.checked_add(3))
        .ok_or_else(|| MultisigError::InvalidRedeemScript("Script size overflow".to_string()))?;

    let mut script = Vec::with_capacity(capacity);
    script.push(op_m);
    for pubkey in pubkeys {
        script.push(33);
        script.extend_from_slice(pubkey);
    }
    script.push(op_n);
    script.push(opcodes::OP_CHECKMULTISIG);

    Ok(script)
}

/// Build P2SH scriptPubKey from script hash.
///
/// Format: `OP_HASH160 <20-byte-hash> OP_EQUAL`
pub fn build_p2sh_script_pubkey(script_hash: &[u8; 20]) -> Vec<u8> {
    let mut script = Vec::with_capacity(23);
    script.push(opcodes::OP_HASH160);
    script.push(20); // Push 20 bytes
    script.extend_from_slice(script_hash);
    script.push(opcodes::OP_EQUAL);
    script
}

/// Build P2WSH scriptPubKey from witness script hash.
///
/// Format: `OP_0 <32-byte-hash>`
pub fn build_p2wsh_script_pubkey(script_hash: &[u8; 32]) -> Vec<u8> {
    let mut script = Vec::with_capacity(34);
    script.push(opcodes::OP_0);
    script.push(32); // Push 32 bytes
    script.extend_from_slice(script_hash);
    script
}

/// Build P2SH-P2WSH redeem script (wraps P2WSH in P2SH).
///
/// Format: `OP_0 <32-byte-witness-script-hash>`
pub fn build_p2sh_p2wsh_redeem_script(witness_script_hash: &[u8; 32]) -> Vec<u8> {
    build_p2wsh_script_pubkey(witness_script_hash)
}

/// Convert a small integer (`0..=16`) to its minimal Bitcoin Script opcode.
///
/// Returns `None` if `n > 16`, since larger numbers cannot be represented by a
/// single `OP_0`..`OP_16` opcode.
pub fn number_to_opcode(n: u8) -> Option<u8> {
    if n == 0 {
        Some(opcodes::OP_0)
    } else if n <= 16 {
        Some(opcodes::OP_1 + (n - 1))
    } else {
        None
    }
}

/// Parse M and N from a multisig redeem script.
pub fn parse_multisig_script(script: &[u8]) -> Option<(u8, u8, Vec<[u8; 33]>)> {
    if script.len() < 3 {
        return None;
    }

    // First byte should be OP_M
    let m = opcode_to_number(*script.first()?)?;
    if m == 0 || usize::from(m) > MAX_MULTISIG_KEYS {
        return None;
    }

    // Parse public keys
    let mut pos = 1usize;
    let mut pubkeys = Vec::new();

    while let Some(&byte) = script.get(pos) {
        // Check if this is OP_N (end of pubkeys)
        if (opcodes::OP_1..=opcodes::OP_16).contains(&byte) {
            break;
        }

        // Should be a push of 33 bytes
        if byte != 33 {
            return None;
        }

        let key_start = pos.checked_add(1)?;
        let key_end = pos.checked_add(34)?;
        let key_slice = script.get(key_start..key_end)?;

        let mut pubkey = [0u8; 33];
        pubkey.copy_from_slice(key_slice);
        pubkeys.push(pubkey);
        pos = key_end;
    }

    // Parse OP_N
    let n = opcode_to_number(*script.get(pos)?)?;
    if n == 0 || usize::from(n) > MAX_MULTISIG_KEYS || m > n || usize::from(n) != pubkeys.len() {
        return None;
    }

    // Check OP_CHECKMULTISIG and reject trailing bytes
    let check_pos = pos.checked_add(1)?;
    if *script.get(check_pos)? != opcodes::OP_CHECKMULTISIG {
        return None;
    }
    if check_pos.checked_add(1)? != script.len() {
        return None;
    }

    Some((m, n, pubkeys))
}

/// Convert an opcode to its number value.
fn opcode_to_number(opcode: u8) -> Option<u8> {
    if opcode == opcodes::OP_0 {
        Some(0)
    } else if (opcodes::OP_1..=opcodes::OP_16).contains(&opcode) {
        Some(opcode - opcodes::OP_1 + 1)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MultisigConfig;

    fn make_pubkey(seed: u8) -> [u8; 33] {
        let mut key = [seed; 33];
        key[0] = 0x02;
        key
    }

    #[test]
    fn test_build_2_of_3_script() {
        let keys = vec![make_pubkey(1), make_pubkey(2), make_pubkey(3)];
        let config = MultisigConfig::new(2, keys).unwrap();
        let script = build_multisig_script(&config);

        // OP_2 + 3*(1+33) + OP_3 + OP_CHECKMULTISIG = 1 + 102 + 1 + 1 = 105
        assert_eq!(script.len(), 105);
        assert_eq!(script[0], opcodes::OP_1 + 1); // OP_2
        assert_eq!(script[script.len() - 2], opcodes::OP_1 + 2); // OP_3
        assert_eq!(script[script.len() - 1], opcodes::OP_CHECKMULTISIG);
    }

    #[test]
    fn test_parse_multisig_script() {
        let keys = vec![make_pubkey(1), make_pubkey(2), make_pubkey(3)];
        let config = MultisigConfig::new(2, keys.clone()).unwrap();
        let script = build_multisig_script(&config);

        let (m, n, parsed_keys) = parse_multisig_script(&script).unwrap();
        assert_eq!(m, 2);
        assert_eq!(n, 3);
        assert_eq!(parsed_keys.len(), 3);
    }

    #[test]
    fn test_p2sh_script_pubkey() {
        let hash = [0xab; 20];
        let script = build_p2sh_script_pubkey(&hash);

        assert_eq!(script.len(), 23);
        assert_eq!(script[0], opcodes::OP_HASH160);
        assert_eq!(script[1], 20);
        assert_eq!(script[22], opcodes::OP_EQUAL);
    }

    #[test]
    fn test_p2wsh_script_pubkey() {
        let hash = [0xcd; 32];
        let script = build_p2wsh_script_pubkey(&hash);

        assert_eq!(script.len(), 34);
        assert_eq!(script[0], opcodes::OP_0);
        assert_eq!(script[1], 32);
    }

    #[test]
    fn test_number_to_opcode_bounds_no_panic() {
        assert_eq!(number_to_opcode(0), Some(opcodes::OP_0));
        for n in 1..=16 {
            assert_eq!(number_to_opcode(n), Some(opcodes::OP_1 + (n - 1)));
        }
        // Previously panicked for n > 16
        assert_eq!(number_to_opcode(17), None);
        assert_eq!(number_to_opcode(20), None);
        assert_eq!(number_to_opcode(u8::MAX), None);
    }

    #[test]
    fn test_try_build_multisig_script_matches_infallible() {
        // 1-of-1, 2-of-3, and max 15-of-15
        for (m, n) in [(1u8, 1u8), (2, 3), (15, 15)] {
            let keys: Vec<_> = (1..=n).map(make_pubkey).collect();
            let config = MultisigConfig::new(m, keys).unwrap();
            let infallible = build_multisig_script(&config);
            let fallible = try_build_multisig_script(&config).unwrap();
            assert_eq!(infallible, fallible);
            let (pm, pn, pkeys) = parse_multisig_script(&fallible).unwrap();
            assert_eq!((pm, pn, pkeys.len()), (m, n, n as usize));
        }
    }

    #[test]
    fn test_parse_multisig_script_rejects_invalid_and_adversarial() {
        // Empty and short scripts
        assert!(parse_multisig_script(&[]).is_none());
        assert!(parse_multisig_script(&[opcodes::OP_1, opcodes::OP_CHECKMULTISIG]).is_none());

        // m = 0
        let mut zero_m = vec![opcodes::OP_0, 33];
        zero_m.extend_from_slice(&make_pubkey(1));
        zero_m.push(opcodes::OP_1);
        zero_m.push(opcodes::OP_CHECKMULTISIG);
        assert!(parse_multisig_script(&zero_m).is_none());

        // m > n (3-of-1)
        let mut m_gt_n = vec![opcodes::OP_1 + 2, 33];
        m_gt_n.extend_from_slice(&make_pubkey(1));
        m_gt_n.push(opcodes::OP_1);
        m_gt_n.push(opcodes::OP_CHECKMULTISIG);
        assert!(parse_multisig_script(&m_gt_n).is_none());

        // n = 16 (exceeds standard 15-key limit)
        let mut n_16 = vec![opcodes::OP_1];
        for i in 1..=16u8 {
            n_16.push(33);
            n_16.extend_from_slice(&make_pubkey(i));
        }
        n_16.push(opcodes::OP_16);
        n_16.push(opcodes::OP_CHECKMULTISIG);
        assert!(parse_multisig_script(&n_16).is_none());

        // Trailing bytes after OP_CHECKMULTISIG
        let keys = vec![make_pubkey(1), make_pubkey(2)];
        let config = MultisigConfig::new(1, keys).unwrap();
        let mut trailing = build_multisig_script(&config);
        trailing.push(0x00);
        assert!(parse_multisig_script(&trailing).is_none());

        // Truncated pubkey push
        let truncated = vec![opcodes::OP_1, 33, 0x02, 0x01, 0x02];
        assert!(parse_multisig_script(&truncated).is_none());
    }
}
