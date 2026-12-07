# rustywallet-keys

[![Crates.io](https://img.shields.io/crates/v/rustywallet-keys.svg)](https://crates.io/crates/rustywallet-keys)
[![Documentation](https://docs.rs/rustywallet-keys/badge.svg)](https://docs.rs/rustywallet-keys)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Build Status](https://img.shields.io/github/actions/workflow/status/nirvagold/rustywallet/ci.yml?branch=main)](https://github.com/nirvagold/rustywallet/actions)

Secure, high-performance secp256k1 private and public key management for Bitcoin and cryptocurrency wallets.

## Security Guarantees

- **True Zeroization on Drop**: Secret key bytes are stored in `zeroize::Zeroizing<[u8; 32]>` and scrubbed via volatile writes on drop, including intermediate decode/encode buffers (`from_hex`, `from_wif`, `to_wif`, `to_decimal`).
- **Redacted `Debug`**: `format!("{:?}", private_key)` always produces `PrivateKey(****)` — never leaking secret material into logs or panic messages.
- **Constant-Time Equality**: `PrivateKey::eq` uses `subtle::ConstantTimeEq`.
- **Direct CSPRNG Rejection Sampling**: `PrivateKey::random()` / `random_with_rng()` sample directly against the secp256k1 curve order using constant-time 4-limb arithmetic, without unnecessary EC multiplications or per-call context allocation.

## Quick Start

```rust
use rustywallet_keys::prelude::*;

// Generate a random private key (OsRng CSPRNG)
let private_key = PrivateKey::random();
assert_eq!(format!("{:?}", private_key), "PrivateKey(****)");

// Export formats
let hex = private_key.to_hex();
let wif = private_key.to_wif(Network::Mainnet);
let bytes = private_key.to_bytes();

// Derive public key (uses global secp256k1 context)
let public_key = private_key.public_key();
let compressed = public_key.to_compressed();
let uncompressed = public_key.to_uncompressed();
```

## Streaming Key Generation

```rust
use rustywallet_keys::prelude::*;

let keys: Vec<PrivateKey> = PrivateKey::batch().take(1_000).collect();
assert_eq!(keys.len(), 1_000);
```

## Benchmarks

Run reproducible micro-benchmarks locally:

```bash
cargo bench -p rustywallet-keys
```

## License

MIT — see [LICENSE](../../LICENSE).
