//! rustywallet end-to-end testnet4 proof.
//!
//! The full lifecycle with REAL money movement on a REAL network:
//!   run #1: generates a wallet (2 keys) with our keys+address crates,
//!           prints the funding address -> claim from a testnet4 faucet
//!   run #2: sees the funded UTXO, builds a sweep transaction to our
//!           second address, SIGNS it locally (BIP143), broadcasts via
//!           our Electrum client, and waits for a real confirmation.
//!
//! Wallet file: testnet-wallet.txt next to this crate (gitignored).
//! Keys are throwaway testnet keys - never fund anything you care about.

use rustywallet_address::network::Network;
use rustywallet_address::P2WPKHAddress;
use rustywallet_electrum::{ClientConfig, ElectrumClient};
use rustywallet_keys::private_key::PrivateKey;
use rustywallet_tx::types::{TxInput, TxOutput};
use rustywallet_tx::{sign_p2wpkh, Transaction};

const SERVER: &str = "bitcoin-testnet4.blockstream.info";
const PORT: u16 = 50002;
const EXPLORER: &str = "https://blockstream.info/testnet4";
const VSIZE_1IN_1OUT: u64 = 112; // P2WPKH 1-in-1-out, conservative
const WALLET_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testnet-wallet.txt");

fn tx_hex_len(tx: &Transaction) -> usize {
    tx.serialize().len()
}

fn addr_of(key: &PrivateKey) -> P2WPKHAddress {
    P2WPKHAddress::from_public_key(&key.public_key(), Network::BitcoinTestnet)
        .expect("derive address")
}

fn dest_script(a: &P2WPKHAddress) -> Vec<u8> {
    let mut s = vec![0x00, 0x14]; // OP_0 <20-byte hash> (BIP141 P2WPKH)
    s.extend_from_slice(a.hash());
    s
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== rustywallet TESTNET4 END-TO-END ===\n");

    let (funding_key, dest_key): (Option<PrivateKey>, Option<PrivateKey>);
    if std::path::Path::new(WALLET_FILE).exists() {
        let lines: Vec<String> = std::fs::read_to_string(WALLET_FILE)?
            .lines()
            .map(str::to_string)
            .collect();
        funding_key = Some(PrivateKey::from_hex(&lines[0])?);
        dest_key = Some(PrivateKey::from_hex(&lines[1])?);
        println!("[wallet] loaded from {WALLET_FILE}");
    } else {
        let k1 = PrivateKey::random();
        let k2 = PrivateKey::random();
        std::fs::write(
            WALLET_FILE,
            format!(
                "{}\n{}\n",
                hex::encode(k1.to_bytes()),
                hex::encode(k2.to_bytes())
            ),
        )?;
        println!("[wallet] created and saved new throwaway wallet (gitignored)");
        println!();
        println!("  Funding address (claim testnet4 faucet funds here):");
        println!("    {}", addr_of(&k1));
        println!();
        println!("  Testnet4 faucet: https://mempool.space/testnet4/faucet");
        println!("  Once funded, re-run this demo to build, sign, and broadcast the sweep.");
        return Ok(());
    }
    let funding_key = funding_key.unwrap();
    let dest_key = dest_key.unwrap();

    let funding_addr = addr_of(&funding_key);
    let dest_addr = addr_of(&dest_key);
    println!("  funding: {}", funding_addr);
    println!("  dest:    {}", dest_addr);
    println!();

    println!("[1/4] Connecting to {SERVER}:{PORT} (TLS)...");
    let config = ClientConfig {
        server: SERVER.into(),
        port: PORT,
        use_tls: true,
        timeout: std::time::Duration::from_secs(30),
        retry_count: 2,
        retry_delay: std::time::Duration::from_secs(1),
        skip_tls_verify: false,
    };
    let client = ElectrumClient::with_config(config).await?;
    println!(
        "      testnet4 block height: {}",
        client.get_block_height().await?
    );

    println!("[2/4] Fetching funding UTXOs...");
    let utxos = client.list_unspent(&funding_addr.to_string()).await?;
    if utxos.is_empty() {
        println!("      no UTXOs found yet — claim from the testnet4 faucet and re-run.");
        return Ok(());
    }
    let u = &utxos[0];
    println!(
        "      found {} UTXO(s); using #0: {} sats (height {})",
        utxos.len(),
        u.value,
        u.height
    );

    println!("[3/4] Building and signing sweep transaction...");
    let rate = {
        let raw = client.estimate_fee(6).await?;
        ((raw * 100_000.0).round() as u64).max(1)
    };
    let fee = rate * VSIZE_1IN_1OUT;
    let value_out = u.value - fee;
    println!("      live fee ~{rate} sat/vB -> {fee} sats; output {value_out} sats");
    assert!(value_out > 294, "output is below P2WPKH dust threshold");

    let mut tx = Transaction::new();
    {
        let mut b = hex::decode(&u.txid)?;
        b.reverse(); // display -> internal order
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&b);
        tx.inputs.push(TxInput::new(txid, u.vout));
    }
    tx.outputs
        .push(TxOutput::new(value_out, dest_script(&dest_addr)));

    sign_p2wpkh(&mut tx, 0, u.value, &funding_key)?;
    println!(
        "      signed locally (BIP143 sighash + secp256k1), {} bytes",
        tx_hex_len(&tx)
    );

    println!("[4/4] Broadcasting transaction...");
    let tx_hex = tx.to_hex();
    let txid = client.broadcast(&tx_hex).await?;
    println!("      txid: {txid}");
    println!("      explorer: {EXPLORER}/tx/{txid}");
    println!();
    println!("  waiting for confirmation in a real testnet4 block...");
    let mut confirmed_at = None;
    for attempt in 1..=60 {
        tokio::time::sleep(std::time::Duration::from_secs(12)).await;
        let dest_utxos = client.list_unspent(&dest_addr.to_string()).await?;
        if let Some(du) = dest_utxos.iter().find(|x| x.value == value_out) {
            if du.height > 0 {
                confirmed_at = Some(du.height);
                break;
            }
            println!("      [mempool] seen with height=0 (unconfirmed)... ({attempt})");
        } else if attempt % 5 == 0 {
            println!("      ... still waiting ({attempt}/60, polling up to ~12 min)");
        }
    }
    match confirmed_at {
        Some(h) => {
            println!();
            println!("=== CONFIRMED ON-CHAIN: testnet4 block height {h} ===");
            println!("    self-sovereign sweep: built with rustywallet-tx, signed locally,");
            println!("    broadcast via rustywallet-electrum, and confirmed in a real PoW block.");
            println!("    {EXPLORER}/tx/{txid}");
            println!("\n=== END-TO-END PROVEN: keys -> address -> tx -> sign -> broadcast -> confirmed ===");
        }
        None => {
            println!("\n  not yet confirmed within the demo window (testnet4 block times vary);")
        }
    }
    println!("    check manually: {EXPLORER}/tx/{txid}");
    Ok(())
}
