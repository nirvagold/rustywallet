# rustywallet-vanity

High-performance vanity address generator for Bitcoin (`P2PKH`, `P2WPKH`, `P2TR`) and Ethereum.

## Engine Architecture

- **Per-Thread EC Point Addition (`P += G`) + Montgomery Batch Z-Inversion**: Each worker thread starts from an independent 256-bit `OsRng` secret scalar and steps via `rustywallet-batch`'s `EcBatchStepper`, avoiding per-key scalar multiplications and amortizing modular inversions across batches.
- **Zero-Allocation Case-Insensitive Matching**: ASCII byte-level prefix/suffix/contains matching with no per-attempt `String` allocations.
- **Batched Atomic Counters**: Per-batch atomic updates eliminate cache-line bouncing across threads while strictly enforcing `max_attempts`, `timeout`, and `threads`.
- **Work-Unit Coordination (`distributed`)**: Transport-agnostic, `serde`-serializable `WorkUnit` / `WorkResult` types plus a local multi-threaded coordinator (`run_distributed_search`). No network transport is included (bring your own transport to dispatch work units to remote machines), and only **prefix** patterns are supported in `distributed` (use `VanityGenerator` for suffix, contains, or regex patterns). `WorkResult` redacts `private_key_wif` in `Debug` output and zeroizes it on drop.

## Quick Start

```rust
use rustywallet_vanity::prelude::*;
use rustywallet_keys::prelude::Network;

let result = VanityGenerator::new()
    .pattern("1Love")
    .address_type(AddressType::P2PKH)
    .search_parallel()
    .unwrap();

println!("Address: {}", result.address);
println!("WIF: {}", result.private_key.to_wif(Network::Mainnet));
```

## Benchmarks

Run reproducible parallel scan benchmarks locally:

```bash
cargo bench -p rustywallet-vanity
```

## License

MIT — see [LICENSE](../../LICENSE).
