//! High-level Taproot vault policy compiler (BIP341 / BIP342 MAST).
//!
//! Compiles audited high-level custody templates directly into real BIP341/BIP342
//! Tapscript MAST trees ([`TapTree`]), tweaked output keys ([`TaprootOutput`]),
//! per-leaf [`ControlBlock`] proofs, and P2TR Bech32m addresses:
//!
//! - [`VaultPolicy::inheritance`]: Owner immediate key-path spend + heir CSV-delayed script-path.
//! - [`VaultPolicy::social_recovery`]: Owner immediate key-path spend + M-of-N BIP342
//!   `OP_CHECKSIGADD` guardian recovery after a CSV delay.
//! - [`VaultPolicy::htlc`]: 2-leaf MAST tree with SHA-256 hashlock claim leaf and CSV refund leaf.

use std::collections::BTreeSet;

use rustywallet_address::Network as AddressNetwork;
use rustywallet_keys::public_key::PublicKey as WalletPublicKey;
use rustywallet_taproot::{
    ControlBlock, Network, Parity, TapLeaf, TapLeafHash, TapNodeHash, TapTree, TapTreeBuilder,
    TaprootOutput, XOnlyPublicKey,
};

use crate::error::{AirgapError, Result};

/// Bitcoin Script opcode `OP_0` (`0x00`).
pub const OP_0: u8 = 0x00;
/// Bitcoin Script opcode `OP_1NEGATE` (`0x4f`).
pub const OP_1NEGATE: u8 = 0x4f;
/// Bitcoin Script opcode `OP_1` (`0x51`).
pub const OP_1: u8 = 0x51;
/// Bitcoin Script opcode `OP_DROP` (`0x75`).
pub const OP_DROP: u8 = 0x75;
/// Bitcoin Script opcode `OP_EQUALVERIFY` (`0x88`).
pub const OP_EQUALVERIFY: u8 = 0x88;
/// Bitcoin Script opcode `OP_NUMEQUAL` (`0x9c`).
pub const OP_NUMEQUAL: u8 = 0x9c;
/// Bitcoin Script opcode `OP_SHA256` (`0xa8`).
pub const OP_SHA256: u8 = 0xa8;
/// Bitcoin Script opcode `OP_CHECKSIG` (`0xac`).
pub const OP_CHECKSIG: u8 = 0xac;
/// Bitcoin Script opcode `OP_CHECKSEQUENCEVERIFY` (`0xb2`).
pub const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
/// BIP342 Tapscript opcode `OP_CHECKSIGADD` (`0xba`).
pub const OP_CHECKSIGADD: u8 = 0xba;

/// BIP68 sequence disable flag (bit 31). When set, relative locktime is disabled.
pub const BIP68_DISABLE_FLAG: u32 = 1 << 31;

/// BIP68 sequence type flag (bit 22). When clear, lower 16 bits represent blocks; when set, 512s units.
pub const BIP68_TYPE_FLAG: u32 = 1 << 22;

/// BIP68 sequence value mask (lower 16 bits, `0..=65535`).
pub const BIP68_LOCKTIME_MASK: u32 = 0x0000_ffff;

/// Maximum BIP342 `OP_CHECKSIGADD` keys permitted in a single guardian recovery leaf.
pub const MAX_GUARDIANS: usize = 999;

/// BIP341 provably unspendable NUMS point `H` (`lift_x(0x50929b74...3ac0)`).
const BIP341_NUMS_BYTES: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// Return the standard BIP341 provably unspendable NUMS x-only internal key `H`.
///
/// Useful as the internal key for script-path-only HTLC vaults where key-path spending
/// must be provably disabled.
pub fn nums_internal_key() -> XOnlyPublicKey {
    XOnlyPublicKey::from_bytes(BIP341_NUMS_BYTES)
        .expect("BIP341 NUMS point H is a valid secp256k1 x-only public key")
}

/// Convert a [`rustywallet_keys::public_key::PublicKey`] into a BIP340 [`XOnlyPublicKey`].
pub fn xonly_from_public_key(pk: &WalletPublicKey) -> Result<XOnlyPublicKey> {
    let compressed = pk.to_compressed();
    let (xonly, _) = XOnlyPublicKey::from_compressed(&compressed)?;
    Ok(xonly)
}

/// Encode a signed 64-bit integer using Bitcoin's minimal `CScriptNum` byte representation.
///
/// - `0` encodes to an empty byte vector (`[]`).
/// - Non-zero integers use minimal little-endian magnitude bytes with a sign bit in the MSB
///   of the final byte (appending `0x00` for positive or `0x80` for negative if bit 7 is set).
pub fn encode_script_num(value: i64) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    let negative = value < 0;
    let mut abs = value.unsigned_abs();
    let mut bytes = Vec::with_capacity(9);
    while abs > 0 {
        bytes.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if let Some(last) = bytes.last_mut() {
        if (*last & 0x80) != 0 {
            bytes.push(if negative { 0x80 } else { 0x00 });
        } else if negative {
            *last |= 0x80;
        }
    }
    bytes
}

/// Append a `MINIMALDATA`-compliant Bitcoin Script integer push onto `script`.
///
/// Uses `OP_0` for `0`, `OP_1NEGATE` for `-1`, `OP_1..=OP_16` for `1..=16`, and a direct
/// length-prefixed minimal `CScriptNum` push for all other values.
pub fn push_script_num(script: &mut Vec<u8>, value: i64) {
    match value {
        0 => script.push(OP_0),
        -1 => script.push(OP_1NEGATE),
        1..=16 => script.push(OP_1 + (value as u8 - 1)),
        _ => {
            let encoded = encode_script_num(value);
            script.push(encoded.len() as u8);
            script.extend_from_slice(&encoded);
        }
    }
}

/// Append a 32-byte push (`0x20 <32 bytes>`) onto `script`.
fn push_bytes_32(script: &mut Vec<u8>, data: &[u8; 32]) {
    script.push(0x20);
    script.extend_from_slice(data);
}

/// Validate a block-based BIP68 relative timelock (`csv_blocks` in `1..=65535`).
pub fn validate_bip68_blocks(csv_blocks: u32) -> Result<u32> {
    if csv_blocks == 0 {
        return Err(AirgapError::InvalidCsvSequence(
            "CSV relative timelock must be at least 1 block".into(),
        ));
    }
    if csv_blocks > BIP68_LOCKTIME_MASK {
        return Err(AirgapError::InvalidCsvSequence(format!(
            "CSV block delay {csv_blocks} exceeds BIP68 16-bit maximum {BIP68_LOCKTIME_MASK}"
        )));
    }
    Ok(csv_blocks)
}

/// Validate a raw BIP68 relative locktime `nSequence` value (blocks or 512-second units).
///
/// Rejects values with bit 31 (disable flag) set, non-zero reserved bits, or a zero locktime.
pub fn validate_bip68_sequence(sequence: u32) -> Result<u32> {
    if (sequence & BIP68_DISABLE_FLAG) != 0 {
        return Err(AirgapError::InvalidCsvSequence(
            "BIP68 disable flag (bit 31) must not be set on a CSV sequence".into(),
        ));
    }
    if (sequence & !(BIP68_TYPE_FLAG | BIP68_LOCKTIME_MASK)) != 0 {
        return Err(AirgapError::InvalidCsvSequence(format!(
            "BIP68 sequence 0x{sequence:08x} sets reserved bits"
        )));
    }
    if (sequence & BIP68_LOCKTIME_MASK) == 0 {
        return Err(AirgapError::InvalidCsvSequence(
            "BIP68 relative locktime value must be non-zero".into(),
        ));
    }
    Ok(sequence)
}

/// High-level Taproot vault policy specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultPolicy {
    /// Owner immediate key-path spend; heir script-path spend after `csv_blocks`.
    Inheritance {
        /// Owner x-only public key (key-path internal key).
        owner_key: XOnlyPublicKey,
        /// Heir x-only public key (script-path after CSV delay).
        heir_key: XOnlyPublicKey,
        /// Relative block delay (`1..=65535`).
        csv_blocks: u32,
    },
    /// Owner immediate key-path spend; M-of-N BIP342 `OP_CHECKSIGADD` guardian recovery after `csv_blocks`.
    SocialRecovery {
        /// Owner x-only public key (key-path internal key).
        owner_key: XOnlyPublicKey,
        /// Distinct guardian x-only public keys (`1..=999`).
        guardians: Vec<XOnlyPublicKey>,
        /// Required guardian signature threshold (`1..=guardians.len()`).
        threshold: usize,
        /// Relative block delay (`1..=65535`).
        csv_blocks: u32,
    },
    /// Two-leaf Taproot HTLC (Claim with SHA-256 preimage + receiver sig; Refund after `csv_blocks`).
    Htlc {
        /// Key-path internal key (cooperative close key or [`nums_internal_key()`]).
        internal_key: XOnlyPublicKey,
        /// Receiver x-only public key on the claim leaf.
        receiver_key: XOnlyPublicKey,
        /// 32-byte SHA-256 payment hash (`SHA256(preimage)`).
        payment_hash: [u8; 32],
        /// Refund x-only public key on the timeout leaf.
        refund_key: XOnlyPublicKey,
        /// Relative block delay (`1..=65535`) for the refund path.
        csv_blocks: u32,
    },
}

impl VaultPolicy {
    /// Construct and validate an Inheritance Taproot vault policy.
    ///
    /// - **Key-path**: `owner_key` can spend immediately with a single Schnorr signature.
    /// - **Script-path (`"inheritance"`)**:
    ///   `<csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <heir_key> OP_CHECKSIG`.
    pub fn inheritance(
        owner_key: XOnlyPublicKey,
        heir_key: XOnlyPublicKey,
        csv_blocks: u32,
    ) -> Result<Self> {
        validate_bip68_blocks(csv_blocks)?;
        Ok(Self::Inheritance {
            owner_key,
            heir_key,
            csv_blocks,
        })
    }

    /// Construct and validate a Social Recovery Taproot vault policy.
    ///
    /// - **Key-path**: `owner_key` can spend immediately with a single Schnorr signature.
    /// - **Script-path (`"social_recovery"`)**:
    ///   `<csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <g_0> OP_CHECKSIG <g_1> OP_CHECKSIGADD ... <threshold> OP_NUMEQUAL`.
    pub fn social_recovery(
        owner_key: XOnlyPublicKey,
        guardians: Vec<XOnlyPublicKey>,
        threshold: usize,
        csv_blocks: u32,
    ) -> Result<Self> {
        let policy = Self::SocialRecovery {
            owner_key,
            guardians,
            threshold,
            csv_blocks,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Construct and validate a 2-leaf Taproot HTLC vault policy.
    ///
    /// - **Key-path**: `internal_key` (use [`nums_internal_key()`] for script-path-only HTLCs).
    /// - **Claim leaf (`"htlc_claim"`)**:
    ///   `OP_SHA256 <payment_hash> OP_EQUALVERIFY <receiver_key> OP_CHECKSIG`.
    /// - **Refund leaf (`"htlc_refund"`)**:
    ///   `<csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <refund_key> OP_CHECKSIG`.
    pub fn htlc(
        internal_key: XOnlyPublicKey,
        receiver_key: XOnlyPublicKey,
        payment_hash: [u8; 32],
        refund_key: XOnlyPublicKey,
        csv_blocks: u32,
    ) -> Result<Self> {
        validate_bip68_blocks(csv_blocks)?;
        Ok(Self::Htlc {
            internal_key,
            receiver_key,
            payment_hash,
            refund_key,
            csv_blocks,
        })
    }

    /// Validate all policy invariants.
    pub fn validate(&self) -> Result<()> {
        match self {
            VaultPolicy::Inheritance { csv_blocks, .. } => {
                validate_bip68_blocks(*csv_blocks)?;
                Ok(())
            }
            VaultPolicy::SocialRecovery {
                guardians,
                threshold,
                csv_blocks,
                ..
            } => {
                validate_bip68_blocks(*csv_blocks)?;
                if guardians.is_empty() {
                    return Err(AirgapError::Policy(
                        "social recovery policy requires at least 1 guardian".into(),
                    ));
                }
                if guardians.len() > MAX_GUARDIANS {
                    return Err(AirgapError::Policy(format!(
                        "guardian count {} exceeds BIP342 maximum {MAX_GUARDIANS}",
                        guardians.len()
                    )));
                }
                if *threshold == 0 || *threshold > guardians.len() {
                    return Err(AirgapError::Policy(format!(
                        "invalid guardian threshold {threshold}: must be in 1..={}",
                        guardians.len()
                    )));
                }
                let unique: BTreeSet<[u8; 32]> = guardians.iter().map(|g| g.serialize()).collect();
                if unique.len() != guardians.len() {
                    return Err(AirgapError::Policy(
                        "social recovery guardians must all be distinct public keys".into(),
                    ));
                }
                Ok(())
            }
            VaultPolicy::Htlc { csv_blocks, .. } => {
                validate_bip68_blocks(*csv_blocks)?;
                Ok(())
            }
        }
    }

    /// Compile this high-level policy into a full BIP341/BIP342 [`TaprootSpendInfo`].
    pub fn compile(&self) -> Result<TaprootSpendInfo> {
        self.validate()?;

        match self {
            VaultPolicy::Inheritance {
                owner_key,
                heir_key,
                csv_blocks,
            } => {
                let script = build_csv_single_sig_script(*csv_blocks, heir_key);
                let tap_tree = TapTreeBuilder::new().add_leaf(0, script.clone()).build()?;
                build_spend_info(
                    self.clone(),
                    *owner_key,
                    tap_tree,
                    vec![("inheritance".to_string(), script)],
                )
            }
            VaultPolicy::SocialRecovery {
                owner_key,
                guardians,
                threshold,
                csv_blocks,
            } => {
                let script = build_csv_checksigadd_script(*csv_blocks, guardians, *threshold);
                let tap_tree = TapTreeBuilder::new().add_leaf(0, script.clone()).build()?;
                build_spend_info(
                    self.clone(),
                    *owner_key,
                    tap_tree,
                    vec![("social_recovery".to_string(), script)],
                )
            }
            VaultPolicy::Htlc {
                internal_key,
                receiver_key,
                payment_hash,
                refund_key,
                csv_blocks,
            } => {
                let claim_script = build_htlc_claim_script(payment_hash, receiver_key);
                let refund_script = build_csv_single_sig_script(*csv_blocks, refund_key);
                let tap_tree = TapTreeBuilder::new()
                    .add_leaf(1, claim_script.clone())
                    .add_leaf(1, refund_script.clone())
                    .build()?;
                build_spend_info(
                    self.clone(),
                    *internal_key,
                    tap_tree,
                    vec![
                        ("htlc_claim".to_string(), claim_script),
                        ("htlc_refund".to_string(), refund_script),
                    ],
                )
            }
        }
    }
}

/// A compiled Tapscript leaf together with its BIP341 leaf hash and [`ControlBlock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledLeaf {
    /// Logical spending path name (`"inheritance"`, `"social_recovery"`, `"htlc_claim"`, `"htlc_refund"`).
    pub name: String,
    /// Tapscript leaf (version `0xc0` + raw script bytes).
    pub leaf: TapLeaf,
    /// BIP341 `TapLeaf` tagged hash.
    pub leaf_hash: TapLeafHash,
    /// BIP341 script-path spending control block committing this leaf to the tweaked output key.
    pub control_block: ControlBlock,
}

/// Complete compiled BIP341/BIP342 Taproot spending information for a [`VaultPolicy`].
#[derive(Debug, Clone)]
pub struct TaprootSpendInfo {
    /// Original vault policy.
    pub policy: VaultPolicy,
    /// Untweaked BIP341 internal x-only public key.
    pub internal_key: XOnlyPublicKey,
    /// Compiled MAST script tree.
    pub tap_tree: TapTree,
    /// BIP341 Taproot merkle root hash.
    pub merkle_root: TapNodeHash,
    /// Tweaked Taproot output (output key, parity, scriptPubKey, P2TR address).
    pub output: TaprootOutput,
    /// Compiled script-path leaves with their hashes and control blocks.
    pub leaves: Vec<CompiledLeaf>,
}

impl TaprootSpendInfo {
    /// Derive the BIP341 Bech32m P2TR address for `network`.
    pub fn address(&self, network: Network) -> Result<String> {
        Ok(self.output.address(network)?)
    }

    /// Derive the BIP341 Bech32m P2TR address from a [`rustywallet_address::Network`].
    pub fn p2tr_address_for_network(&self, network: AddressNetwork) -> Result<String> {
        let tap_net = match network {
            AddressNetwork::BitcoinMainnet => Network::Mainnet,
            AddressNetwork::BitcoinTestnet => Network::Testnet,
            AddressNetwork::Ethereum => {
                return Err(AirgapError::Policy(
                    "Taproot P2TR addresses are only supported on Bitcoin networks".into(),
                ));
            }
        };
        self.address(tap_net)
    }

    /// Return the 34-byte P2TR scriptPubKey (`OP_1 <32-byte tweaked output key>`).
    pub fn script_pubkey(&self) -> Vec<u8> {
        self.output.script_pubkey()
    }

    /// Tweaked Taproot x-only output key committed on-chain.
    pub fn output_key(&self) -> XOnlyPublicKey {
        self.output.output_key
    }

    /// Y-coordinate parity of the tweaked Taproot output key.
    pub fn output_key_parity(&self) -> Parity {
        self.output.parity
    }

    /// Untweaked internal key.
    pub fn internal_key(&self) -> XOnlyPublicKey {
        self.internal_key
    }

    /// BIP341 merkle root committing the MAST script tree.
    pub fn merkle_root(&self) -> TapNodeHash {
        self.merkle_root
    }

    /// Borrow the underlying [`TapTree`].
    pub fn tap_tree(&self) -> &TapTree {
        &self.tap_tree
    }

    /// Borrow all compiled script-path leaves.
    pub fn leaves(&self) -> &[CompiledLeaf] {
        &self.leaves
    }

    /// Look up a compiled script-path leaf by logical name.
    pub fn leaf(&self, name: &str) -> Option<&CompiledLeaf> {
        self.leaves.iter().find(|l| l.name == name)
    }

    /// Look up the [`ControlBlock`] for a named script-path leaf.
    pub fn control_block(&self, name: &str) -> Option<&ControlBlock> {
        self.leaf(name).map(|l| &l.control_block)
    }

    /// Independently verify every leaf's [`ControlBlock`] against the tweaked output key.
    pub fn verify_all_control_blocks(&self) -> Result<bool> {
        for compiled in &self.leaves {
            if !compiled
                .control_block
                .verify(&self.output.output_key, &compiled.leaf.script)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn build_spend_info(
    policy: VaultPolicy,
    internal_key: XOnlyPublicKey,
    tap_tree: TapTree,
    named_scripts: Vec<(String, Vec<u8>)>,
) -> Result<TaprootSpendInfo> {
    let merkle_root = tap_tree.root_hash();
    let output = TaprootOutput::with_script_tree(internal_key, &tap_tree)?;

    let mut leaves = Vec::with_capacity(named_scripts.len());
    for (name, script) in named_scripts {
        let leaf = TapLeaf::new(script);
        let leaf_hash = leaf.hash();
        let control_block = ControlBlock::for_leaf(&tap_tree, &leaf, internal_key, output.parity)?;
        leaves.push(CompiledLeaf {
            name,
            leaf,
            leaf_hash,
            control_block,
        });
    }

    Ok(TaprootSpendInfo {
        policy,
        internal_key,
        tap_tree,
        merkle_root,
        output,
        leaves,
    })
}

/// `<csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <xonly_key> OP_CHECKSIG`
fn build_csv_single_sig_script(csv_blocks: u32, key: &XOnlyPublicKey) -> Vec<u8> {
    let mut script = Vec::with_capacity(42);
    push_script_num(&mut script, i64::from(csv_blocks));
    script.push(OP_CHECKSEQUENCEVERIFY);
    script.push(OP_DROP);
    push_bytes_32(&mut script, &key.serialize());
    script.push(OP_CHECKSIG);
    script
}

/// `<csv_blocks> OP_CSV OP_DROP <g0> OP_CHECKSIG (<gi> OP_CHECKSIGADD)* <threshold> OP_NUMEQUAL`
fn build_csv_checksigadd_script(
    csv_blocks: u32,
    guardians: &[XOnlyPublicKey],
    threshold: usize,
) -> Vec<u8> {
    let mut script = Vec::with_capacity(12 + guardians.len() * 34);
    push_script_num(&mut script, i64::from(csv_blocks));
    script.push(OP_CHECKSEQUENCEVERIFY);
    script.push(OP_DROP);

    if let Some((first, rest)) = guardians.split_first() {
        push_bytes_32(&mut script, &first.serialize());
        script.push(OP_CHECKSIG);
        for guardian in rest {
            push_bytes_32(&mut script, &guardian.serialize());
            script.push(OP_CHECKSIGADD);
        }
    }

    push_script_num(&mut script, threshold as i64);
    script.push(OP_NUMEQUAL);
    script
}

/// `OP_SHA256 <32-byte payment_hash> OP_EQUALVERIFY <receiver_key> OP_CHECKSIG`
fn build_htlc_claim_script(payment_hash: &[u8; 32], receiver_key: &XOnlyPublicKey) -> Vec<u8> {
    let mut script = Vec::with_capacity(69);
    script.push(OP_SHA256);
    push_bytes_32(&mut script, payment_hash);
    script.push(OP_EQUALVERIFY);
    push_bytes_32(&mut script, &receiver_key.serialize());
    script.push(OP_CHECKSIG);
    script
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Secp256k1, SecretKey};

    fn test_key(seed: u8) -> XOnlyPublicKey {
        let secp = Secp256k1::new();
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = seed;
        let sk = SecretKey::from_slice(&sk_bytes).unwrap();
        let (xonly, _) = sk.public_key(&secp).x_only_public_key();
        XOnlyPublicKey::from_inner(xonly)
    }

    #[test]
    fn cscriptnum_minimal_encoding_edge_cases() {
        assert_eq!(encode_script_num(0), Vec::<u8>::new());
        assert_eq!(encode_script_num(1), vec![0x01]);
        assert_eq!(encode_script_num(127), vec![0x7f]);
        assert_eq!(encode_script_num(128), vec![0x80, 0x00]);
        assert_eq!(encode_script_num(144), vec![0x90, 0x00]);
        assert_eq!(encode_script_num(255), vec![0xff, 0x00]);
        assert_eq!(encode_script_num(256), vec![0x00, 0x01]);
        assert_eq!(encode_script_num(4320), vec![0xe0, 0x10]);
        assert_eq!(encode_script_num(32767), vec![0xff, 0x7f]);
        assert_eq!(encode_script_num(32768), vec![0x00, 0x80, 0x00]);
        assert_eq!(encode_script_num(52560), vec![0x50, 0xcd, 0x00]);
        assert_eq!(encode_script_num(65535), vec![0xff, 0xff, 0x00]);
        assert_eq!(encode_script_num(-1), vec![0x81]);
        assert_eq!(encode_script_num(-127), vec![0xff]);
        assert_eq!(encode_script_num(-128), vec![0x80, 0x80]);

        // Minimal push opcodes
        let mut s = Vec::new();
        push_script_num(&mut s, 0);
        push_script_num(&mut s, -1);
        push_script_num(&mut s, 1);
        push_script_num(&mut s, 16);
        push_script_num(&mut s, 17);
        assert_eq!(s, vec![0x00, 0x4f, 0x51, 0x60, 0x01, 0x11]);
    }

    #[test]
    fn bip68_validation_rules() {
        assert!(validate_bip68_blocks(0).is_err());
        assert_eq!(validate_bip68_blocks(1).unwrap(), 1);
        assert_eq!(validate_bip68_blocks(52560).unwrap(), 52560);
        assert_eq!(validate_bip68_blocks(65535).unwrap(), 65535);
        assert!(validate_bip68_blocks(65536).is_err());

        assert!(validate_bip68_sequence(0).is_err());
        assert!(validate_bip68_sequence(BIP68_DISABLE_FLAG | 10).is_err());
        assert!(validate_bip68_sequence(0x0001_0001).is_err());
        assert!(validate_bip68_sequence(BIP68_TYPE_FLAG).is_err());
        assert_eq!(
            validate_bip68_sequence(BIP68_TYPE_FLAG | 100).unwrap(),
            BIP68_TYPE_FLAG | 100
        );
    }

    #[test]
    fn policy_validation_rejects_bad_configs() {
        let k1 = test_key(1);
        let k2 = test_key(2);
        let k3 = test_key(3);

        // Zero or overflow CSV rejected
        assert!(VaultPolicy::inheritance(k1, k2, 0).is_err());
        assert!(VaultPolicy::inheritance(k1, k2, 65536).is_err());
        assert!(VaultPolicy::htlc(k1, k2, [0x42; 32], k3, 0).is_err());

        // Social recovery invalid thresholds, empty guardians, duplicate guardians
        assert!(VaultPolicy::social_recovery(k1, vec![], 1, 144).is_err());
        assert!(VaultPolicy::social_recovery(k1, vec![k2, k3], 0, 144).is_err());
        assert!(VaultPolicy::social_recovery(k1, vec![k2, k3], 3, 144).is_err());
        assert!(VaultPolicy::social_recovery(k1, vec![k2, k2], 1, 144).is_err());
    }

    #[test]
    fn compile_all_three_policies_and_verify_control_blocks() {
        let owner = test_key(1);
        let heir = test_key(2);
        let g1 = test_key(3);
        let g2 = test_key(4);
        let g3 = test_key(5);

        let inh = VaultPolicy::inheritance(owner, heir, 52_560)
            .unwrap()
            .compile()
            .unwrap();
        assert!(inh.verify_all_control_blocks().unwrap());
        assert!(inh.address(Network::Mainnet).unwrap().starts_with("bc1p"));
        assert_eq!(inh.leaves().len(), 1);
        assert_eq!(inh.control_block("inheritance").unwrap().depth(), 0);

        let sr = VaultPolicy::social_recovery(owner, vec![g1, g2, g3], 2, 4_320)
            .unwrap()
            .compile()
            .unwrap();
        assert!(sr.verify_all_control_blocks().unwrap());
        assert!(sr.address(Network::Testnet).unwrap().starts_with("tb1p"));
        assert_eq!(sr.leaves().len(), 1);
        assert!(sr
            .leaf("social_recovery")
            .unwrap()
            .leaf
            .script
            .contains(&OP_CHECKSIGADD));

        let htlc = VaultPolicy::htlc(nums_internal_key(), heir, [0x99; 32], owner, 144)
            .unwrap()
            .compile()
            .unwrap();
        assert!(htlc.verify_all_control_blocks().unwrap());
        assert!(htlc
            .address(Network::Regtest)
            .unwrap()
            .starts_with("bcrt1p"));
        assert_eq!(htlc.leaves().len(), 2);
        assert_eq!(htlc.control_block("htlc_claim").unwrap().depth(), 1);
        assert_eq!(htlc.control_block("htlc_refund").unwrap().depth(), 1);

        // Integration check with rustywallet-keys and rustywallet-address
        let pk = rustywallet_keys::private_key::PrivateKey::from_bytes([7u8; 32])
            .unwrap()
            .public_key();
        let xonly = xonly_from_public_key(&pk).unwrap();
        let policy = VaultPolicy::inheritance(xonly, heir, 144)
            .unwrap()
            .compile()
            .unwrap();
        let addr_main = policy
            .p2tr_address_for_network(AddressNetwork::BitcoinMainnet)
            .unwrap();
        assert!(addr_main.starts_with("bc1p"));
        assert!(policy
            .p2tr_address_for_network(AddressNetwork::Ethereum)
            .is_err());
    }
}
