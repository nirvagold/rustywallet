use anyhow::{anyhow, Result};
use colored::Colorize;
use rustywallet::signer::{
    bitcoin::sign_bitcoin_message, ethereum::sign_ethereum_message, sign_recoverable, SchnorrSigner,
};
use serde::Serialize;

use crate::output::{print_json, OutputMode};
use crate::utils::{parse_message_digest, parse_private_key, resolve_secret};

#[derive(Serialize)]
struct SignOutput {
    format: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest_hex: Option<String>,
    public_key: String,
    signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_id: Option<u8>,
    note: String,
}

pub fn run(
    key_arg: Option<&str>,
    message: &str,
    format: &str,
    hash_msg: bool,
    mode: OutputMode,
) -> Result<()> {
    let raw_key = resolve_secret(key_arg, "RUSTYWALLET_KEY", "private key (--key)")?;
    let private_key = parse_private_key(&raw_key)?;

    let out = match format {
        "bitcoin" => {
            let signature = sign_bitcoin_message(&private_key, message)
                .map_err(|e| anyhow!("Signing failed: {}", e))?;
            SignOutput {
                format: "bitcoin".to_string(),
                message: message.to_string(),
                digest_hex: None,
                public_key: hex::encode(private_key.public_key().to_compressed()),
                signature,
                recovery_id: None,
                note: "Base64 encoded (BIP-137 compatible)".to_string(),
            }
        }
        "ethereum" => {
            let signature = sign_ethereum_message(&private_key, message.as_bytes())
                .map_err(|e| anyhow!("Signing failed: {}", e))?;
            SignOutput {
                format: "ethereum".to_string(),
                message: message.to_string(),
                digest_hex: None,
                public_key: hex::encode(private_key.public_key().to_compressed()),
                signature: signature.to_ethereum_hex(),
                recovery_id: Some(signature.recovery_id()),
                note: "Hex encoded (EIP-191 personal_sign)".to_string(),
            }
        }
        "raw" => {
            let digest = parse_message_digest(message, hash_msg)?;
            let recoverable = sign_recoverable(&private_key, &digest)
                .map_err(|e| anyhow!("Raw ECDSA signing failed: {}", e))?;
            let compact = recoverable.signature().to_bytes();
            SignOutput {
                format: "raw".to_string(),
                message: message.to_string(),
                digest_hex: Some(hex::encode(digest)),
                public_key: hex::encode(private_key.public_key().to_compressed()),
                signature: hex::encode(compact),
                recovery_id: Some(recoverable.recovery_id()),
                note: "64-byte compact ECDSA secp256k1 signature (r || s)".to_string(),
            }
        }
        "schnorr" => {
            let digest = parse_message_digest(message, hash_msg)?;
            let sig = private_key
                .sign_schnorr(&digest)
                .map_err(|e| anyhow!("Schnorr signing failed: {}", e))?;
            let xonly = private_key.x_only_public_key();
            SignOutput {
                format: "schnorr".to_string(),
                message: message.to_string(),
                digest_hex: Some(hex::encode(digest)),
                public_key: hex::encode(xonly.serialize()),
                signature: hex::encode(sig.serialize()),
                recovery_id: None,
                note: "64-byte BIP340 Schnorr signature (verify with x-only public key)"
                    .to_string(),
            }
        }
        other => return Err(anyhow!("Invalid format: {}", other)),
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Message Signing".bold());
    println!();
    println!("  {} \"{}\"", "Message:".bold(), out.message);
    println!("  {} {}", "Format:".bold(), out.format);
    if let Some(ref d) = out.digest_hex {
        println!("  {} {}", "Digest:".bold(), d);
    }
    println!("  {} {}", "Public Key:".bold(), out.public_key);
    println!();
    println!("  {} {}", "Signature:".bold(), out.signature.green());
    if let Some(rec) = out.recovery_id {
        println!("  {} {}", "Recovery ID:".bold(), rec);
    }
    println!();
    println!("  {} {}", "Note:".bold(), out.note);

    Ok(())
}
