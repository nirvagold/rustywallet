# Privacy Guide

`rustywallet` ships three dedicated privacy crates plus Electrum Silent Payment scanning:
- **`rustywallet-silent`** — Spec-compliant **BIP352 Silent Payments** (address generation, sending, scanning, scan-key-bound labels, label-0 change).
- **`rustywallet-coinjoin`** — Local **CoinJoin** session/PSBT builders with independent `OsRng` input/output shuffling and **BIP78 PayJoin** PSBT logic with anti-theft conservation checks (no built-in network transport).
- **`rustywallet-bloom`** — High-throughput **Bloom**, **64B Blocked Bloom**, and **Counting Bloom** filters.

---

## 1. Silent Payments (BIP352)

Silent Payments let a receiver publish a single static `sp1qq...` address while every sender derives a unique, unlinkable on-chain Taproot output without interaction.

### Create Address & Derive Outputs (`rustywallet-silent`)

```rust
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_silent::prelude::*;

// Receiver generates scan & spend keys
let scan_key = PrivateKey::random();
let spend_key = PrivateKey::random();
let sp_addr = SilentPaymentAddress::new(
    &scan_key.public_key(),
    &spend_key.public_key(),
    Network::Mainnet,
)?;
println!("Silent Payment address: {}", sp_addr); // 116-char sp1qq...

// Sender derives a unique Taproot output pubkey for the recipient
let sender_input_key = PrivateKey::random();
let outpoints = vec![([0x11u8; 32], 0u32)]; // (txid, vout)
let outputs = create_outputs(&[sender_input_key.to_bytes()], &outpoints, &[sp_addr])?;
println!("Derived output x-only pubkey: {}", hex::encode(outputs[0].output_pubkey));

// Receiver scans transaction outputs locally
let scanner = SilentPaymentScanner::new(&scan_key.to_bytes(), &spend_key.to_bytes())?;
let _detected = scanner.scan(
    &[outputs[0].output_pubkey],
    &[sender_input_key.public_key().to_compressed()],
    &outpoints,
)?;
```

### Scan-Key-Bound Labels (BIP352)

```rust
use rustywallet_silent::{Label, LabelManager};

// BIP352 labels are bound to the receiver's scan private key
let mut labels = LabelManager::with_scan_key(scan_key.to_bytes());
let donation_label = Label::from_scan_key(&scan_key.to_bytes(), 1)?;
let _ = (labels, donation_label);
```

### Scanning Transactions & Blocks Over Electrum (`rustywallet-electrum`)

`SilentPaymentScanner` fetches prevout transactions via `blockchain.transaction.get` to enforce exact BIP352 v0 input rules (verified against all 31 official BIP352 receiving vectors). Because standard Electrum 1.4 has no RPC to enumerate all txids in a block, `scan_block`/`scan_blocks` require configuring a `BlockTxSource` (`StaticBlockTxSource` or `--features esplora` `EsploraBlockTxSource`) and return `Err(ElectrumError::Unsupported(_))` if none is configured:

```rust
use rustywallet_electrum::{
    ElectrumClient, SilentPaymentLabel, SilentPaymentScanKey, SilentPaymentScanner,
    StaticBlockTxSource,
};

let client = ElectrumClient::new("electrum.blockstream.info").await?;
let scan_key = SilentPaymentScanKey::new(scan_privkey_bytes, spend_privkey_bytes)?;
let mut scanner = SilentPaymentScanner::new(client, scan_key);
scanner.add_label(SilentPaymentLabel::new(1));

// Scan a single known txid directly via Electrum:
// let tx_payments = scanner.scan_transaction("<txid>").await?;

// Or configure a BlockTxSource (or EsploraBlockTxSource with `--features esplora`) for block scans:
let mut source = StaticBlockTxSource::new();
source.insert_block(block_hash, vec![txid]);
scanner.set_block_tx_source(std::sync::Arc::new(source));

let payments = scanner.scan_blocks(850_000, 850_010).await?;
for p in payments {
    println!("Detected {} sats at {}", p.amount, p.outpoint());
}
```

---

## 2. CoinJoin & BIP78 PayJoin (`rustywallet-coinjoin`)

> **Note:** `rustywallet-coinjoin` implements local session state (with cryptographic BIP143 P2WPKH / BIP341 P2TR witness verification and `OsRng`-salted constant-time commitments), PSBT construction, and BIP78 PayJoin anti-theft verification only. Callers supply their own network transport (e.g., HTTP/Tor/Nostr) for coordinator rounds and BIP78 PayJoin exchanges.

### PSBT-Based CoinJoin

```rust
use rustywallet_coinjoin::{
    combine_participant_psbts, finalize_coinjoin_psbt, InputRef, PsbtCoinJoinBuilder,
};

let mut builder = PsbtCoinJoinBuilder::new();
builder
    .add_participant_simple("alice", vec![InputRef::from_outpoint([1u8; 32], 0, 100_000)], vec![0x00, 0x14, 0x01])
    .add_participant_simple("bob", vec![InputRef::from_outpoint([2u8; 32], 0, 100_000)], vec![0x00, 0x14, 0x02])
    .set_output_amount(50_000);

// Uses independent OsRng seeds for input and output shuffling (no 1-to-1 correlation)
let unsigned_psbt = builder.build_psbt()?;

// After each participant signs their inputs:
// let mut combined = combine_participant_psbts(&[signed_alice, signed_bob])?;
// let raw_tx = finalize_coinjoin_psbt(&mut combined)?;
```

### BIP78 PayJoin (With Anti-Theft Verification)

```rust
use rustywallet_coinjoin::{InputRef, PsbtPayJoin};

let mut payjoin = PsbtPayJoin::from_original_psbt(original_psbt_base64)?;
payjoin.add_receiver_input(InputRef::from_outpoint([3u8; 32], 0, 50_000));
let proposal = payjoin.create_proposal()?;

// Sender verifies receiver did not steal outputs or inflate fees before signing
payjoin.verify_proposal_with_max_fee(&proposal, 5_000)?;
```

---

## 3. Bloom Filters (`rustywallet-bloom`)

```rust
use rustywallet_bloom::{BlockedBloomFilter, BloomFilter, CountingBloomFilter};

// 64-byte cache-line BlockedBloomFilter (32.36M ins/s, 26.94M hit/s)
let mut blocked = BlockedBloomFilter::new(100_000, 0.01);
blocked.insert("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
assert!(blocked.contains("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));

// Standard BloomFilter with serialization & set ops (merge / intersect)
let mut standard = BloomFilter::try_new(100_000, 0.01)?;
standard.insert("bc1q...");
let bytes = standard.to_bytes();
let restored = BloomFilter::from_bytes(&bytes)?;
assert_eq!(standard, restored);

// CountingBloomFilter supporting deletion (collision-safe 4-bit counters)
let mut counting = CountingBloomFilter::new(10_000, 0.01);
counting.insert("bc1q...");
counting.remove("bc1q...")?;
assert!(!counting.contains("bc1q..."));
```
