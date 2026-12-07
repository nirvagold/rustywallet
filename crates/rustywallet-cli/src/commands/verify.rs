use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use colored::Colorize;
use rustywallet::keys::public_key::PublicKey;
use rustywallet::signer::{
    bitcoin::verify_bitcoin_message,
    ethereum::{format_address, recover_ethereum_address},
    recover_public_key,
    signature::{RecoverableSignature, Signature},
    verify as verify_ecdsa, SchnorrSignature, SchnorrVerifier, XOnlyPublicKey,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::output::{print_json, OutputMode, SilentExit};
use crate::utils::{hash160, parse_message_digest};

#[derive(Serialize)]
struct VerifyOutput {
    valid: bool,
    format: String,
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovered: Option<String>,
}

pub fn run(
    address: &str,
    message: &str,
    signature: &str,
    format: &str,
    hash_msg: bool,
    mode: OutputMode,
) -> Result<()> {
    let (is_valid, recovered) = match format {
        "bitcoin" => verify_bitcoin_any(address, message, signature)?,
        "ethereum" => verify_ethereum_sig(address, message, signature)?,
        "raw" => (
            verify_raw_ecdsa(address, message, signature, hash_msg)?,
            None,
        ),
        "schnorr" => (
            verify_schnorr_sig(address, message, signature, hash_msg)?,
            None,
        ),
        other => return Err(anyhow!("Invalid format: {}", other)),
    };

    let out = VerifyOutput {
        valid: is_valid,
        format: format.to_string(),
        target: address.to_string(),
        recovered: recovered.clone(),
    };

    if mode.is_json() {
        print_json(&out)?;
        if !is_valid {
            return Err(SilentExit { code: 1 }.into());
        }
        return Ok(());
    }

    println!("{}", "Signature Verification".bold());
    println!();
    println!("  {} \"{}\"", "Message:".bold(), message);
    println!("  {} {}", "Target:".bold(), address);
    println!("  {} {}", "Format:".bold(), format);
    println!();

    if is_valid {
        println!("{} {}", "✓".green().bold(), "Signature is valid!".green());
        if let Some(ref rec) = recovered {
            println!("  {} {}", "Recovered:".bold(), rec);
        }
        Ok(())
    } else {
        println!("{} {}", "✗".red().bold(), "Signature is invalid!".red());
        if let Some(ref rec) = recovered {
            println!("  {} {}", "Expected:".bold(), address);
            println!("  {} {}", "Recovered:".bold(), rec);
        }
        Err(SilentExit { code: 1 }.into())
    }
}

fn bitcoin_message_hash(message: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(26 + message.len());
    data.extend_from_slice(b"\x18Bitcoin Signed Message:\n");
    let len = message.len();
    if len < 0xfd {
        data.push(len as u8);
    } else if len <= 0xffff {
        data.push(0xfd);
        data.extend_from_slice(&(len as u16).to_le_bytes());
    } else if len <= 0xffff_ffff {
        data.push(0xfe);
        data.extend_from_slice(&(len as u32).to_le_bytes());
    } else {
        data.push(0xff);
        data.extend_from_slice(&(len as u64).to_le_bytes());
    }
    data.extend_from_slice(message);
    let h1 = Sha256::digest(&data);
    Sha256::digest(h1).into()
}

fn recover_bitcoin_pubkey(message: &str, signature: &str) -> Result<PublicKey> {
    let sig_bytes = STANDARD
        .decode(signature.trim())
        .map_err(|e| anyhow!("Invalid base64 signature: {}", e))?;
    if sig_bytes.len() != 65 {
        return Err(anyhow!(
            "Invalid Bitcoin signature length: expected 65 bytes, got {}",
            sig_bytes.len()
        ));
    }
    let header = sig_bytes[0];
    if !(27..=42).contains(&header) {
        return Err(anyhow!("Invalid BIP-137 header byte: {}", header));
    }
    let recovery_id = (header - 27) & 3;
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig_bytes[1..33]);
    s.copy_from_slice(&sig_bytes[33..65]);
    let recoverable = RecoverableSignature::new(Signature::new(r, s), recovery_id)
        .map_err(|e| anyhow!("Invalid recoverable signature: {}", e))?;
    let hash = bitcoin_message_hash(message.as_bytes());
    recover_public_key(&recoverable, &hash)
        .map_err(|e| anyhow!("Public key recovery failed: {}", e))
}

fn verify_bitcoin_any(
    target: &str,
    message: &str,
    signature: &str,
) -> Result<(bool, Option<String>)> {
    let trimmed = target.trim();
    let lower = trimmed.to_ascii_lowercase();

    // Support P2WPKH SegWit (bc1q / tb1q) by recovering pubkey and comparing HASH160
    if lower.starts_with("bc1q") || lower.starts_with("tb1q") {
        let (_hrp, version, program) = bech32::segwit::decode(trimmed)
            .map_err(|e| anyhow!("Invalid Bech32 address: {}", e))?;
        if version.to_u8() != 0 || program.len() != 20 {
            return Err(anyhow!(
                "Only P2WPKH (20-byte v0) Bech32 addresses support BIP-137 message verification"
            ));
        }
        let pubkey = recover_bitcoin_pubkey(message, signature)?;
        let pk_hash = hash160(&pubkey.to_compressed());
        return Ok((
            pk_hash.as_slice() == program.as_slice(),
            Some(hex::encode(pubkey.to_compressed())),
        ));
    }

    // Support raw compressed/uncompressed public key hex (66 or 130 hex chars)
    let stripped = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if (stripped.len() == 66 || stripped.len() == 130)
        && stripped.chars().all(|c| c.is_ascii_hexdigit())
    {
        let expected_pk =
            PublicKey::from_hex(stripped).map_err(|e| anyhow!("Invalid public key hex: {}", e))?;
        let recovered = recover_bitcoin_pubkey(message, signature)?;
        let matches = recovered.to_compressed() == expected_pk.to_compressed();
        return Ok((matches, Some(hex::encode(recovered.to_compressed()))));
    }

    // Standard P2PKH Base58Check verification
    let valid = verify_bitcoin_message(trimmed, message, signature)
        .map_err(|e| anyhow!("Verification failed: {}", e))?;
    Ok((valid, None))
}

fn verify_ethereum_sig(
    address: &str,
    message: &str,
    signature: &str,
) -> Result<(bool, Option<String>)> {
    let sig_hex = signature
        .trim()
        .strip_prefix("0x")
        .or_else(|| signature.trim().strip_prefix("0X"))
        .unwrap_or(signature.trim());
    let sig_bytes = hex::decode(sig_hex).map_err(|e| anyhow!("Invalid signature hex: {}", e))?;

    if sig_bytes.len() != 65 {
        return Err(anyhow!(
            "Invalid signature length: expected 65 bytes, got {}",
            sig_bytes.len()
        ));
    }

    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig_bytes[..32]);
    s.copy_from_slice(&sig_bytes[32..64]);
    let v = sig_bytes[64];
    let recovery_id = if v >= 27 { v - 27 } else { v };

    let sig = Signature::new(r, s);
    let recoverable = RecoverableSignature::new(sig, recovery_id)
        .map_err(|e| anyhow!("Invalid signature: {}", e))?;

    let recovered = recover_ethereum_address(&recoverable, message.as_bytes())
        .map_err(|e| anyhow!("Ethereum address recovery failed: {}", e))?;
    let recovered_str = format_address(&recovered);
    let matches = address.trim().eq_ignore_ascii_case(&recovered_str);
    Ok((matches, Some(recovered_str)))
}

fn verify_raw_ecdsa(
    pubkey_hex: &str,
    message: &str,
    signature_hex: &str,
    hash_msg: bool,
) -> Result<bool> {
    let digest = parse_message_digest(message, hash_msg)?;
    let pk_clean = pubkey_hex
        .trim()
        .strip_prefix("0x")
        .unwrap_or(pubkey_hex.trim());
    let pubkey = PublicKey::from_hex(pk_clean)
        .map_err(|e| anyhow!("Invalid public key hex (expected 33 or 65 bytes): {}", e))?;

    let sig_clean = signature_hex
        .trim()
        .strip_prefix("0x")
        .unwrap_or(signature_hex.trim());
    let sig_bytes = hex::decode(sig_clean).map_err(|e| anyhow!("Invalid signature hex: {}", e))?;
    if sig_bytes.len() != 64 {
        return Err(anyhow!(
            "Invalid raw ECDSA signature length: expected 64 bytes (r || s), got {}",
            sig_bytes.len()
        ));
    }
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig_bytes[..32]);
    s.copy_from_slice(&sig_bytes[32..64]);
    let sig = Signature::new(r, s);
    Ok(verify_ecdsa(&pubkey, &digest, &sig))
}

fn verify_schnorr_sig(
    pubkey_hex: &str,
    message: &str,
    signature_hex: &str,
    hash_msg: bool,
) -> Result<bool> {
    let digest = parse_message_digest(message, hash_msg)?;
    let pk_clean = pubkey_hex
        .trim()
        .strip_prefix("0x")
        .unwrap_or(pubkey_hex.trim());
    let pk_bytes = hex::decode(pk_clean).map_err(|e| anyhow!("Invalid public key hex: {}", e))?;

    let xonly_bytes: [u8; 32] = match pk_bytes.len() {
        32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&pk_bytes);
            arr
        }
        33 => {
            if pk_bytes[0] != 0x02 && pk_bytes[0] != 0x03 {
                return Err(anyhow!(
                    "Invalid compressed public key prefix: expected 0x02 or 0x03, got 0x{:02x}",
                    pk_bytes[0]
                ));
            }
            let mut pk_arr = [0u8; 33];
            pk_arr.copy_from_slice(&pk_bytes);
            let _ = PublicKey::from_compressed(&pk_arr)
                .map_err(|e| anyhow!("Invalid 33-byte compressed public key: {}", e))?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&pk_bytes[1..33]);
            arr
        }
        n => {
            return Err(anyhow!(
                "Invalid Schnorr public key length: expected 32-byte x-only or 33-byte compressed pubkey, got {} bytes",
                n
            ))
        }
    };

    let xonly = XOnlyPublicKey::from_bytes(xonly_bytes)
        .map_err(|e| anyhow!("Invalid x-only public key: {}", e))?;

    let sig_clean = signature_hex
        .trim()
        .strip_prefix("0x")
        .unwrap_or(signature_hex.trim());
    let sig_bytes =
        hex::decode(sig_clean).map_err(|e| anyhow!("Invalid Schnorr signature hex: {}", e))?;
    let sig = SchnorrSignature::from_slice(&sig_bytes)
        .map_err(|e| anyhow!("Invalid 64-byte BIP340 Schnorr signature: {}", e))?;

    Ok(xonly.verify_schnorr(&sig, &digest))
}
