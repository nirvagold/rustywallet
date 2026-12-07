# Key Management Guide

This guide covers private and public key management in `rustywallet-keys`.

## Private Keys

### Generation & Parsing

```rust
use rustywallet_keys::prelude::*;

// Cryptographically secure random key (OS CSPRNG, direct CT rejection sampling)
let key = PrivateKey::random();

// From 32 raw bytes (by value)
let bytes = [0x11u8; 32];
let key = PrivateKey::from_bytes(bytes)?;

// From 64-char hex string
let key = PrivateKey::from_hex("0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d")?;

// From WIF (compressed or uncompressed, mainnet or testnet)
let key = PrivateKey::from_wif("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ")?;
```

### Serialization Formats

```rust
use rustywallet_keys::prelude::*;

let key = PrivateKey::random();

let bytes: [u8; 32] = key.to_bytes();
let hex: String = key.to_hex();                    // 64 lowercase hex chars
let wif: String = key.to_wif(Network::Mainnet);    // Compressed WIF (K/L...)
let wif_test: String = key.to_wif(Network::Testnet); // Compressed testnet WIF (c...)
let decimal: String = key.to_decimal();
```

For uncompressed WIF export, use `rustywallet_export::export_wif(&key, Network::Mainnet, false)`.

### WIF Prefix Reference

| Network | Compressed | Prefix | Example |
| --- | --- | --- | --- |
| Mainnet | Yes | `K` or `L` | `KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn` |
| Mainnet | No | `5` | `5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ` |
| Testnet | Yes | `c` | `cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA` |
| Testnet | No | `9` | `91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx` |

## Public Keys

```rust
use rustywallet_keys::prelude::*;

let private_key = PrivateKey::random();
let public_key = private_key.public_key();

// Compressed (33 bytes, 02/03 prefix — standard for modern Bitcoin)
let compressed: [u8; 33] = public_key.to_compressed();
let hex_compressed = public_key.to_hex(PublicKeyFormat::Compressed);

// Uncompressed (65 bytes, 04 prefix — legacy / Ethereum)
let uncompressed: [u8; 65] = public_key.to_uncompressed();
let hex_uncompressed = public_key.to_hex(PublicKeyFormat::Uncompressed);

// Parse back from hex or bytes
let parsed = PublicKey::from_compressed(&compressed)?;
let from_hex = PublicKey::from_hex(&hex_compressed)?;
assert_eq!(parsed, from_hex);
```

## Validation & Security Guarantees

- **Zeroized on Drop:** `PrivateKey` stores secret scalar bytes inside `Zeroizing<[u8; 32]>` and wipes intermediate buffers in `from_hex`, `from_wif`, and `to_decimal`.
- **Redacted `Debug`:** `format!("{:?}", key)` prints `PrivateKey(****)` — it never exposes secret bytes.
- **Constant-Time Equality:** `key1 == key2` uses `subtle::ConstantTimeEq`.
- **Range Validation:** `PrivateKey::is_valid(&bytes)` performs a branchless 4-limb constant-time check verifying `1 <= k < n` (secp256k1 curve order).

```rust
use rustywallet_keys::prelude::PrivateKey;

assert!(!PrivateKey::is_valid(&[0x00; 32]));
assert!(!PrivateKey::is_valid(&[0xff; 32]));
assert_eq!(format!("{:?}", PrivateKey::random()), "PrivateKey(****)");
```

## High-Speed Batch Key Generation

For generating millions of CSPRNG private keys or EC keypairs, use [`rustywallet-batch`](../advanced/batch-generation.md):

```rust
use rustywallet_batch::fast_gen::{BatchKeypairGenerator, FastKeyGenerator};

// Independent CSPRNG private keys (15.39M keys/s on 16T)
let keys = FastKeyGenerator::new(100_000).parallel(true).generate();

// Real secp256k1 compressed pubkeys via EC P += G + Montgomery batch inversion
let keypairs = BatchKeypairGenerator::new(100_000).parallel(true).generate_compressed();
```

## Next Steps

- [Address Generation](./address-generation.md)
- [HD Wallets](./hd-wallets.md)
- [Security Best Practices](../advanced/security.md)
