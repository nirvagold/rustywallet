# rustywallet-batch

High-performance batch key, EC keypair, and Bitcoin address generation for `rustywallet`.

## Features

- **Per-Thread ChaCha20 CSPRNG (`FastKeyGenerator` / `BatchGenerator`)**: Generates cryptographically independent 256-bit private keys seeded from `OsRng` without wasted EC scalar multiplications.
- **Genuine EC Point Addition + Montgomery Batch Inversion (`EcBatchStepper` / `BatchKeypairGenerator`)**: Computes `P_0 = k_0 * G` once per worker partition, steps via projective mixed point addition (`P_{i+1} = P_i + step*G`), and normalizes batches of 256 points with **one** modular inversion (`k256::ProjectivePoint::batch_normalize`).
- **Batch Bitcoin Addresses (`BatchAddressGenerator`)**: Supports `P2PKH`, `P2WPKH`, and `P2TR` in both independent random mode (`generate_vec` / `generate_stream`) and Montgomery batch-inversion incremental mode (`generate_incremental_vec`).
- **Incremental Scanning (`KeyScanner`)**: Forward/backward range scanning with `scan_range`, `scan_until`, `scan_keypairs`, and `scan_compressed`.
- **Zero-Alloc Memory-Mapped Output (`MmapWriter` / `MmapBatchGenerator`)**: Direct raw/hex writes into `mmap` with safe unmap-before-truncate.
- **Resumable Checkpoints (`ResumableBatchGenerator`)**: Supports both `Random` and `Incremental` resumable jobs with redacted `Debug` output.

## Quick Start

```rust
use rustywallet_batch::prelude::*;
use rustywallet_keys::prelude::PrivateKey;

// 1. Cryptographically independent random private keys (parallel ChaCha20 CSPRNG)
let keys = FastKeyGenerator::new(100_000).parallel(true).generate();

// 2. Genuine secp256k1 EC keypairs via P += G + Montgomery batch Z-inversion
let base = PrivateKey::from_hex(
    "0000000000000000000000000000000000000000000000000000000000000001"
).unwrap();
let pairs = BatchKeypairGenerator::from_key(&base, 10_000)
    .parallel(true)
    .generate_compressed();
assert_eq!(pairs.len(), 10_000);
```

## Benchmarks

Run the reproducible release benchmark suite locally:

```bash
cargo bench -p rustywallet-batch
```

## License

MIT — see [LICENSE](../../LICENSE).
