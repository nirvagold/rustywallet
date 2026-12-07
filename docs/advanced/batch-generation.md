# High-Performance Batch Generation

`rustywallet-batch` provides high-throughput CSPRNG key generation, genuine secp256k1 EC point-addition (`P += G`) + Montgomery batch Z-inversion keypair/address generation, streaming iterators, and memory-mapped file output.

## Reproducible Release Throughput

Measured on **AMD Ryzen 7 5825U** (8C / 16T, AVX2 + SHA-NI), release profile (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`):

```bash
cargo bench -p rustywallet-batch
```

| Workload | Throughput (16T) | Method |
| --- | ---: | --- |
| `FastKeyGenerator` (CSPRNG privkeys) | **15.39M keys/s** | Per-chunk OS-seeded ChaCha20 CT rejection sampling |
| `BatchKeypairGenerator` (pubkeys only) | **2.97M pubkeys/s** | Projective `P += G` + Montgomery batch Z-inversion (256-pt batches) |
| `BatchKeypairGenerator` (keypairs) | **2.25M keypairs/s** | `(PrivateKey, [u8; 33])` via batch inversion |
| `BatchAddressGenerator` P2WPKH (incremental) | **1.78M addr/s** | EC batch inversion + HASH160 + Bech32 |
| `BatchAddressGenerator` P2PKH (incremental) | **1.42M addr/s** | EC batch inversion + HASH160 + Base58Check |
| `BatchAddressGenerator` P2WPKH (independent random) | **94.1k addr/s** | Independent full scalar mult + HASH160 + Bech32 |
| `BatchAddressGenerator` P2TR (independent random) | **41.2k addr/s** | Independent full scalar mult + BIP341 `TapTweak` + Bech32m |

## 1. Independent CSPRNG Private Keys (`FastKeyGenerator` & `BatchGenerator`)

```rust
use rustywallet_batch::fast_gen::FastKeyGenerator;
use rustywallet_batch::prelude::*;

// Fast parallel CSPRNG generation (per-chunk 256-bit OS-seeded ChaCha20)
let keys = FastKeyGenerator::new(100_000)
    .parallel(true)
    .threads(8)
    .generate();
assert_eq!(keys.len(), 100_000);

// Memory-efficient streaming with BatchGenerator
let stream = BatchGenerator::new()
    .count(1_000_000)
    .parallel()
    .generate()?;

for key in stream.take(10) {
    let k = key?;
    println!("Public key: {}", k.public_key().to_hex(PublicKeyFormat::Compressed));
}
```

## 2. EC `P += G` + Montgomery Batch-Inversion (`BatchKeypairGenerator`)

Instead of running an expensive modular inversion per public key, `BatchKeypairGenerator` steps across secp256k1 projective points (`P += step * G`) and converts 256 points to affine coordinates with **one** batch Z-inversion:

```rust
use rustywallet_batch::fast_gen::BatchKeypairGenerator;

// Compressed public keys only (2.97M pubkeys/s on 16T)
let pubkeys: Vec<[u8; 33]> = BatchKeypairGenerator::new(10_000)
    .parallel(true)
    .generate_pubkeys_only();

// Full (PrivateKey, [u8; 33]) pairs (2.25M keypairs/s on 16T)
let pairs = BatchKeypairGenerator::new(10_000)
    .parallel(true)
    .generate_compressed();
assert_eq!(pubkeys.len(), pairs.len());
```

## 3. Parallel Address Generation (`BatchAddressGenerator`)

```rust
use rustywallet_address::Network;
use rustywallet_batch::address::{BatchAddressGenerator, BatchAddressType};

let gen = BatchAddressGenerator::new(BatchAddressType::P2WPKH, Network::BitcoinMainnet)
    .parallel(true)
    .chunk_size(4_096);

// Independent random addresses (supports P2PKH, P2WPKH, P2TR)
let batch = gen.generate_vec(1_000)?;
for (_key, addr) in batch.iter().take(3) {
    println!("{}", addr); // bc1q...
}

// Or stream without holding all results in memory
for (_key, addr) in gen.generate_stream(100_000).take(5) {
    println!("{}", addr);
}
```

## 4. Sequential Range Scanning (`KeyScanner`)

```rust
use rustywallet_batch::scanner::{KeyScanner, ScanDirection};
use rustywallet_keys::prelude::PrivateKey;

let start = PrivateKey::random();
let pairs = KeyScanner::new(start)
    .direction(ScanDirection::Forward)
    .step(1)
    .scan_compressed(1_000);
assert_eq!(pairs.len(), 1_000);
```

## 5. Memory-Mapped File Output (`MmapBatchGenerator`)

```rust,no_run
use rustywallet_batch::mmap::{MmapBatchGenerator, OutputFormat};

let written = MmapBatchGenerator::new("keys.txt", 1_000_000)
    .format(OutputFormat::Hex)
    .parallel(true)
    .generate()?;
println!("Wrote {} keys", written);
```

## Next Steps

- [Vanity Addresses](./vanity-addresses.md)
- [Privacy Guide (Blocked Bloom Filters)](../guides/privacy.md)
- [Security Best Practices](./security.md)
