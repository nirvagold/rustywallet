# Vanity Address Generation

`rustywallet-vanity` finds custom Bitcoin (`P2PKH`, `P2WPKH`, `P2TR`) and `Ethereum` addresses using a multi-threaded **secp256k1 `P += G` + Montgomery batch Z-inversion** search engine with zero-allocation ASCII case-insensitive matching.

## Reproducible Release Throughput

Measured on **AMD Ryzen 7 5825U** (8C / 16T), release profile (`cargo bench -p rustywallet-vanity`):

| Address Type | Throughput (16T) | Prefix |
| --- | ---: | --- |
| `AddressType::P2WPKH` | **2.55M addr/s** | `bc1q...` / `tb1q...` |
| `AddressType::P2PKH` | **1.96M addr/s** | `1...` / `m`/`n...` |
| `AddressType::Ethereum` | **955k addr/s** | `0x...` (Keccak-256 + EIP-55) |
| `AddressType::P2TR` | **101k addr/s** | `bc1p...` / `tb1p...` (BIP341 `TapTweak`) |

## 1. Basic Prefix Search

```rust
use rustywallet_keys::prelude::Network;
use rustywallet_vanity::prelude::*;

let result = VanityGenerator::new()
    .address_type(AddressType::P2WPKH)
    .pattern("bc1qab")
    .case_insensitive()
    .threads(8)
    .search_parallel()?;

println!("Address : {}", result.address);
println!("WIF     : {}", result.private_key.to_wif(Network::Mainnet));
println!("Attempts: {} ({:.0} addr/s)", result.stats.attempts, result.stats.rate);
println!("Elapsed : {:?}", result.stats.elapsed);
```

## 2. Taproot (`P2TR`), Legacy (`P2PKH`), Ethereum & Multiple Patterns

```rust
use rustywallet_vanity::prelude::*;
use std::time::Duration;

// Taproot prefix search with timeout and max_attempts guard
let p2tr = VanityGenerator::new()
    .address_type(AddressType::P2TR)
    .pattern("bc1pa")
    .max_attempts(500_000)
    .timeout(Duration::from_secs(30))
    .search_parallel()?;
assert!(p2tr.address.starts_with("bc1pa"));

// Search any of multiple prefixes concurrently
let multi = VanityGenerator::new()
    .address_type(AddressType::P2PKH)
    .patterns(&["1A", "1B", "1C"])
    .search_parallel()?;
println!("Matched {} -> {}", multi.matched_pattern, multi.address);

// Suffix or substring matching
let _contains = VanityGenerator::new()
    .address_type(AddressType::P2WPKH)
    .contains("cafe")
    .max_attempts(1_000_000)
    .search_parallel();
```

Use `.testnet()` for `tb1q` / `tb1p` / `m`/`n` testnet vanity searches.

## 3. Difficulty Estimation & Progress Reporting

```rust
use rustywallet_vanity::prelude::*;

let gen = VanityGenerator::new()
    .address_type(AddressType::P2WPKH)
    .pattern("bc1qrust");

for est in gen.estimate_difficulty() {
    println!(
        "Level: {} | Expected attempts: {:.0} | Est. time: {:?}",
        est.difficulty_level, est.expected_attempts as f64, est.estimated_time
    );
}

let result = VanityGenerator::new()
    .address_type(AddressType::P2WPKH)
    .pattern("bc1qa")
    .search_with_progress(|progress| {
        println!("Checked {} addresses ({:.0}/s)", progress.attempts, progress.rate);
    })?;
println!("Found: {}", result.address);
```

## 4. Valid Alphabet Reference

- **Base58 (`P2PKH` after `1`):** `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz` (excludes `0`, `O`, `I`, `l`)
- **Bech32 / Bech32m (`P2WPKH` after `bc1q`, `P2TR` after `bc1p`):** `023456789acdefghjklmnpqrstuvwxyz` (excludes `1`, `b`, `i`, `o`)
- **Ethereum (`0x...`):** hexadecimal `0-9`, `a-f` (mixed-case if matching EIP-55 checksums)

## 5. CLI Usage

```bash
rustywallet vanity --pattern bc1qrust --type segwit --estimate-only
rustywallet vanity --pattern 1Love --pattern 1BTC --type legacy --case-insensitive --threads 8
```

## Security Notes

- Always generate vanity keys locally — never share private keys or rely on untrusted web services.
- Keep `max_attempts` or `timeout` configured when running automated jobs.
