//! Multisig transaction signing.

use crate::address::MultisigWallet;
use crate::error::{MultisigError, Result};
use rustywallet_keys::prelude::PrivateKey;
use secp256k1::{ecdsa::Signature as EcdsaSignature, Message, PublicKey, SecretKey, SECP256K1};
use sha2::{Digest, Sha256};

/// Sighash types.
pub mod sighash_type {
    pub const ALL: u32 = 0x01;
    pub const NONE: u32 = 0x02;
    pub const SINGLE: u32 = 0x03;
    pub const ANYONECANPAY: u32 = 0x80;
}

/// A partial signature for a multisig input.
#[derive(Debug, Clone)]
pub struct PartialSignature {
    /// The public key that signed
    pub pubkey: [u8; 33],
    /// The DER-encoded signature with sighash type
    pub signature: Vec<u8>,
    /// Index of this key in the multisig
    pub key_index: usize,
}

/// Sign a P2SH multisig input.
///
/// # Arguments
/// * `sighash` - The sighash to sign (computed externally)
/// * `private_key` - The private key to sign with
/// * `wallet` - The multisig wallet configuration
pub fn sign_p2sh_multisig(
    sighash: &[u8; 32],
    private_key: &PrivateKey,
    wallet: &MultisigWallet,
) -> Result<PartialSignature> {
    let pubkey = private_key.public_key().to_compressed();

    // Verify this key is part of the multisig
    let key_index = wallet
        .config
        .key_index(&pubkey)
        .ok_or_else(|| MultisigError::InvalidPublicKey("Key not in multisig".to_string()))?;

    // Sign using the global secp256k1 context and erase temporary secret key
    let mut secret_key = SecretKey::from_slice(&private_key.to_bytes())
        .map_err(|e| MultisigError::SigningFailed(e.to_string()))?;
    let message = Message::from_digest(*sighash);
    let signature = SECP256K1.sign_ecdsa(&message, &secret_key);
    secret_key.non_secure_erase();

    // Serialize signature + sighash type
    let mut sig_bytes = signature.serialize_der().to_vec();
    sig_bytes.push(sighash_type::ALL as u8);

    Ok(PartialSignature {
        pubkey,
        signature: sig_bytes,
        key_index,
    })
}

/// Verify an ECDSA partial signature against a sighash and its claimed public key.
///
/// Expects `partial.signature` to be DER-encoded with a trailing 1-byte sighash flag.
pub fn verify_partial_signature(sighash: &[u8; 32], partial: &PartialSignature) -> bool {
    let Some((_, der)) = partial.signature.split_last() else {
        return false;
    };
    if der.is_empty() {
        return false;
    }
    verify_der_ecdsa(sighash, &partial.pubkey, der)
}

/// Verify a raw DER-encoded ECDSA signature (without trailing sighash byte) against a compressed pubkey.
pub(crate) fn verify_der_ecdsa(sighash: &[u8; 32], pubkey: &[u8; 33], der_sig: &[u8]) -> bool {
    let Ok(pk) = PublicKey::from_slice(pubkey) else {
        return false;
    };
    let Ok(sig) = EcdsaSignature::from_der(der_sig) else {
        return false;
    };
    let msg = Message::from_digest(*sighash);
    SECP256K1.verify_ecdsa(&msg, &sig, &pk).is_ok()
}

/// Sign a P2WSH multisig input (BIP143 sighash).
///
/// # Arguments
/// * `sighash` - The BIP143 sighash to sign
/// * `private_key` - The private key to sign with
/// * `wallet` - The multisig wallet configuration
pub fn sign_p2wsh_multisig(
    sighash: &[u8; 32],
    private_key: &PrivateKey,
    wallet: &MultisigWallet,
) -> Result<PartialSignature> {
    // Same signing process, different sighash computation
    sign_p2sh_multisig(sighash, private_key, wallet)
}

/// Compute Bitcoin legacy sighash for a P2SH multisig input with full validation.
///
/// Parses the serialized transaction (`tx_bytes`, legacy or segwit format),
/// substitutes `redeem_script` as the `scriptCode` for `input_index`, applies
/// standard `SIGHASH_ALL`/`NONE`/`SINGLE`/`ANYONECANPAY` rules, appends the
/// 4-byte little-endian `sighash_flag`, and returns `double_sha256`.
pub fn try_compute_p2sh_sighash(
    tx_bytes: &[u8],
    input_index: usize,
    redeem_script: &[u8],
    sighash_flag: u32,
) -> Result<[u8; 32]> {
    let parsed = parse_raw_tx(tx_bytes)?;
    if input_index >= parsed.inputs.len() {
        return Err(MultisigError::SigningFailed(format!(
            "Input index {} out of bounds (tx has {} inputs)",
            input_index,
            parsed.inputs.len()
        )));
    }

    let base_type = sighash_flag & 0x1f;
    let anyone_can_pay = (sighash_flag & sighash_type::ANYONECANPAY) != 0;

    // Bitcoin consensus quirk: SIGHASH_SINGLE with input_index >= outputs.len() hashes to 0x0100..00
    if base_type == sighash_type::SINGLE && input_index >= parsed.outputs.len() {
        let mut one = [0u8; 32];
        one[0] = 1;
        return Ok(one);
    }

    let mut preimage = Vec::with_capacity(
        tx_bytes
            .len()
            .saturating_add(redeem_script.len())
            .saturating_add(16),
    );
    preimage.extend_from_slice(&parsed.version);

    // Serialize inputs
    if anyone_can_pay {
        encode_varint(&mut preimage, 1);
        let inp = parsed.inputs.get(input_index).ok_or_else(|| {
            MultisigError::SigningFailed(format!(
                "Input index {} out of bounds (tx has {} inputs)",
                input_index,
                parsed.inputs.len()
            ))
        })?;
        preimage.extend_from_slice(&inp.prev_txid);
        preimage.extend_from_slice(&inp.prev_vout);
        encode_varint(&mut preimage, redeem_script.len() as u64);
        preimage.extend_from_slice(redeem_script);
        preimage.extend_from_slice(&inp.sequence);
    } else {
        encode_varint(&mut preimage, parsed.inputs.len() as u64);
        for (i, inp) in parsed.inputs.iter().enumerate() {
            preimage.extend_from_slice(&inp.prev_txid);
            preimage.extend_from_slice(&inp.prev_vout);
            if i == input_index {
                encode_varint(&mut preimage, redeem_script.len() as u64);
                preimage.extend_from_slice(redeem_script);
                preimage.extend_from_slice(&inp.sequence);
            } else {
                encode_varint(&mut preimage, 0);
                if base_type == sighash_type::NONE || base_type == sighash_type::SINGLE {
                    preimage.extend_from_slice(&0u32.to_le_bytes());
                } else {
                    preimage.extend_from_slice(&inp.sequence);
                }
            }
        }
    }

    // Serialize outputs
    if base_type == sighash_type::NONE {
        encode_varint(&mut preimage, 0);
    } else if base_type == sighash_type::SINGLE {
        let out_count = input_index
            .checked_add(1)
            .ok_or_else(|| MultisigError::SigningFailed("Input index overflow".to_string()))?;
        encode_varint(&mut preimage, out_count as u64);
        for (i, out) in parsed.outputs.iter().enumerate().take(out_count) {
            if i < input_index {
                preimage.extend_from_slice(&u64::MAX.to_le_bytes());
                encode_varint(&mut preimage, 0);
            } else {
                preimage.extend_from_slice(&out.value.to_le_bytes());
                encode_varint(&mut preimage, out.script_pubkey.len() as u64);
                preimage.extend_from_slice(&out.script_pubkey);
            }
        }
    } else {
        encode_varint(&mut preimage, parsed.outputs.len() as u64);
        for out in &parsed.outputs {
            preimage.extend_from_slice(&out.value.to_le_bytes());
            encode_varint(&mut preimage, out.script_pubkey.len() as u64);
            preimage.extend_from_slice(&out.script_pubkey);
        }
    }

    preimage.extend_from_slice(&parsed.locktime);
    preimage.extend_from_slice(&sighash_flag.to_le_bytes());

    Ok(double_sha256(&preimage))
}

/// Compute legacy `SIGHASH_ALL` sighash for a P2SH multisig input.
///
/// Parses `tx_bytes` as a Bitcoin transaction per consensus rules. For explicit
/// error reporting on malformed transactions or custom sighash flags, prefer
/// [`try_compute_p2sh_sighash`].
pub fn compute_p2sh_sighash(tx_bytes: &[u8], input_index: usize, redeem_script: &[u8]) -> [u8; 32] {
    if let Ok(hash) =
        try_compute_p2sh_sighash(tx_bytes, input_index, redeem_script, sighash_type::ALL)
    {
        return hash;
    }

    // Fallback for non-transaction byte payloads passed to the infallible wrapper
    let mut data = Vec::with_capacity(
        tx_bytes
            .len()
            .saturating_add(redeem_script.len())
            .saturating_add(8),
    );
    data.extend_from_slice(tx_bytes);
    data.extend_from_slice(&(input_index as u32).to_le_bytes());
    data.extend_from_slice(redeem_script);
    data.extend_from_slice(&sighash_type::ALL.to_le_bytes());
    double_sha256(&data)
}

struct ParsedTxInput {
    prev_txid: [u8; 32],
    prev_vout: [u8; 4],
    sequence: [u8; 4],
}

struct ParsedTxOutput {
    value: u64,
    script_pubkey: Vec<u8>,
}

struct ParsedTx {
    version: [u8; 4],
    inputs: Vec<ParsedTxInput>,
    outputs: Vec<ParsedTxOutput>,
    locktime: [u8; 4],
}

fn read_bytes<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| MultisigError::SigningFailed("Transaction offset overflow".to_string()))?;
    let slice = data.get(*pos..end).ok_or_else(|| {
        MultisigError::SigningFailed("Unexpected end of transaction bytes".to_string())
    })?;
    *pos = end;
    Ok(slice)
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let first = *read_bytes(data, pos, 1)?
        .first()
        .ok_or_else(|| MultisigError::SigningFailed("Missing varint byte".to_string()))?;
    match first {
        0..=0xfc => Ok(first as u64),
        0xfd => {
            let b: [u8; 2] = read_bytes(data, pos, 2)?
                .try_into()
                .map_err(|_| MultisigError::SigningFailed("Invalid varint u16".to_string()))?;
            Ok(u16::from_le_bytes(b) as u64)
        }
        0xfe => {
            let b: [u8; 4] = read_bytes(data, pos, 4)?
                .try_into()
                .map_err(|_| MultisigError::SigningFailed("Invalid varint u32".to_string()))?;
            Ok(u32::from_le_bytes(b) as u64)
        }
        0xff => {
            let b: [u8; 8] = read_bytes(data, pos, 8)?
                .try_into()
                .map_err(|_| MultisigError::SigningFailed("Invalid varint u64".to_string()))?;
            Ok(u64::from_le_bytes(b))
        }
    }
}

fn parse_raw_tx(data: &[u8]) -> Result<ParsedTx> {
    let mut pos = 0usize;
    let version: [u8; 4] = read_bytes(data, &mut pos, 4)?
        .try_into()
        .map_err(|_| MultisigError::SigningFailed("Invalid tx version".to_string()))?;

    // Detect BIP144 witness marker + flag
    let has_witness = data.get(pos) == Some(&0x00)
        && pos.checked_add(1).and_then(|next| data.get(next)) == Some(&0x01);
    if has_witness {
        pos = pos.checked_add(2).ok_or_else(|| {
            MultisigError::SigningFailed("Transaction offset overflow".to_string())
        })?;
    }

    let in_count = usize::try_from(read_varint(data, &mut pos)?)
        .map_err(|_| MultisigError::SigningFailed("Input count overflow".to_string()))?;
    let mut inputs = Vec::with_capacity(in_count.min(1024));
    for _ in 0..in_count {
        let prev_txid: [u8; 32] = read_bytes(data, &mut pos, 32)?
            .try_into()
            .map_err(|_| MultisigError::SigningFailed("Invalid prev_txid".to_string()))?;
        let prev_vout: [u8; 4] = read_bytes(data, &mut pos, 4)?
            .try_into()
            .map_err(|_| MultisigError::SigningFailed("Invalid prev_vout".to_string()))?;
        let script_len = usize::try_from(read_varint(data, &mut pos)?)
            .map_err(|_| MultisigError::SigningFailed("scriptSig length overflow".to_string()))?;
        let _ = read_bytes(data, &mut pos, script_len)?;
        let sequence: [u8; 4] = read_bytes(data, &mut pos, 4)?
            .try_into()
            .map_err(|_| MultisigError::SigningFailed("Invalid sequence".to_string()))?;
        inputs.push(ParsedTxInput {
            prev_txid,
            prev_vout,
            sequence,
        });
    }

    let out_count = usize::try_from(read_varint(data, &mut pos)?)
        .map_err(|_| MultisigError::SigningFailed("Output count overflow".to_string()))?;
    let mut outputs = Vec::with_capacity(out_count.min(1024));
    for _ in 0..out_count {
        let val_bytes: [u8; 8] = read_bytes(data, &mut pos, 8)?
            .try_into()
            .map_err(|_| MultisigError::SigningFailed("Invalid output value".to_string()))?;
        let value = u64::from_le_bytes(val_bytes);
        let spk_len = usize::try_from(read_varint(data, &mut pos)?).map_err(|_| {
            MultisigError::SigningFailed("scriptPubKey length overflow".to_string())
        })?;
        let script_pubkey = read_bytes(data, &mut pos, spk_len)?.to_vec();
        outputs.push(ParsedTxOutput {
            value,
            script_pubkey,
        });
    }

    if has_witness {
        for _ in 0..in_count {
            let item_count = usize::try_from(read_varint(data, &mut pos)?)
                .map_err(|_| MultisigError::SigningFailed("Witness count overflow".to_string()))?;
            for _ in 0..item_count {
                let item_len = usize::try_from(read_varint(data, &mut pos)?).map_err(|_| {
                    MultisigError::SigningFailed("Witness item length overflow".to_string())
                })?;
                let _ = read_bytes(data, &mut pos, item_len)?;
            }
        }
    }

    let locktime: [u8; 4] = read_bytes(data, &mut pos, 4)?
        .try_into()
        .map_err(|_| MultisigError::SigningFailed("Invalid locktime".to_string()))?;

    if pos != data.len() {
        return Err(MultisigError::SigningFailed(
            "Trailing bytes after raw transaction".to_string(),
        ));
    }

    Ok(ParsedTx {
        version,
        inputs,
        outputs,
        locktime,
    })
}

/// Parameters for BIP143 sighash computation.
pub struct Bip143SighashParams<'a> {
    pub version: i32,
    pub hash_prevouts: &'a [u8; 32],
    pub hash_sequence: &'a [u8; 32],
    pub outpoint: &'a [u8],
    pub script_code: &'a [u8],
    pub value: u64,
    pub sequence: u32,
    pub hash_outputs: &'a [u8; 32],
    pub locktime: u32,
}

/// Compute BIP143 sighash for P2WSH multisig.
#[allow(clippy::too_many_arguments)]
pub fn compute_p2wsh_sighash(params: &Bip143SighashParams) -> [u8; 32] {
    let mut data = Vec::new();

    // Version
    data.extend_from_slice(&params.version.to_le_bytes());

    // hashPrevouts
    data.extend_from_slice(params.hash_prevouts);

    // hashSequence
    data.extend_from_slice(params.hash_sequence);

    // Outpoint
    data.extend_from_slice(params.outpoint);

    // scriptCode (with length prefix)
    encode_varint(&mut data, params.script_code.len() as u64);
    data.extend_from_slice(params.script_code);

    // Value
    data.extend_from_slice(&params.value.to_le_bytes());

    // Sequence
    data.extend_from_slice(&params.sequence.to_le_bytes());

    // hashOutputs
    data.extend_from_slice(params.hash_outputs);

    // Locktime
    data.extend_from_slice(&params.locktime.to_le_bytes());

    // Sighash type
    data.extend_from_slice(&sighash_type::ALL.to_le_bytes());

    double_sha256(&data)
}

/// Double SHA256.
fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut result = [0u8; 32];
    result.copy_from_slice(&second);
    result
}

/// Encode a variable-length integer.
fn encode_varint(buf: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        buf.push(n as u8);
    } else if n <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffffffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Network;

    fn make_pubkey_from_privkey(privkey: &PrivateKey) -> [u8; 33] {
        privkey.public_key().to_compressed()
    }

    #[test]
    fn test_sign_p2sh_multisig() {
        let key1 = PrivateKey::random();
        let key2 = PrivateKey::random();
        let key3 = PrivateKey::random();

        let pubkeys = vec![
            make_pubkey_from_privkey(&key1),
            make_pubkey_from_privkey(&key2),
            make_pubkey_from_privkey(&key3),
        ];

        let wallet = MultisigWallet::from_pubkeys(2, pubkeys, Network::Mainnet).unwrap();
        let sighash = [0xab; 32];

        // Sign with key1
        let sig1 = sign_p2sh_multisig(&sighash, &key1, &wallet).unwrap();
        assert!(!sig1.signature.is_empty());
        assert!(wallet.config.contains_key(&sig1.pubkey));

        // Sign with key2
        let sig2 = sign_p2sh_multisig(&sighash, &key2, &wallet).unwrap();
        assert!(!sig2.signature.is_empty());
    }

    #[test]
    fn test_sign_with_wrong_key() {
        let key1 = PrivateKey::random();
        let key2 = PrivateKey::random();
        let wrong_key = PrivateKey::random();

        let pubkeys = vec![
            make_pubkey_from_privkey(&key1),
            make_pubkey_from_privkey(&key2),
        ];

        let wallet = MultisigWallet::from_pubkeys(2, pubkeys, Network::Mainnet).unwrap();
        let sighash = [0xcd; 32];

        // Try to sign with a key not in the multisig
        let result = sign_p2sh_multisig(&sighash, &wrong_key, &wallet);
        assert!(result.is_err());
    }

    #[test]
    fn test_verify_partial_sig_and_sighash_malformed_inputs_no_panic() {
        let key1 = PrivateKey::random();
        let pk = make_pubkey_from_privkey(&key1);

        for sig in [vec![], vec![0x01], vec![0x30, 0x01]] {
            let partial = PartialSignature {
                pubkey: pk,
                signature: sig,
                key_index: 0,
            };
            assert!(!verify_partial_signature(&[0xaa; 32], &partial));
        }

        // Truncated witness header (version + 0x00 without flag)
        assert!(try_compute_p2sh_sighash(&[1, 0, 0, 0, 0], 0, &[], sighash_type::ALL).is_err());
        // Overflow-prone input_index
        assert!(try_compute_p2sh_sighash(&[], usize::MAX, &[], sighash_type::SINGLE).is_err());
    }
}
