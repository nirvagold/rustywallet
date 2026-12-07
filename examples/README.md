# `rustywallet` Examples & Live Proofs

This directory contains runnable workspace binaries demonstrating `rustywallet`
crates — from real Bitcoin Testnet4 transactions and mainnet reference
cross-validation to PSBT, Electrum, Mempool, batch generation, and experimental
research harnesses.

Run any demo from the repository root with:

```bash
cargo run --release -p <example-name>
```

---

## Flagship End-to-End Proofs & Wallet Demos

These demos exercise real `rustywallet` wallet, transaction, PSBT, and network
workflows.

| Demo | Crates Used | Network | Description |
| --- | --- | --- | --- |
| [`rustywallet-regtest-suite`](./rustywallet-regtest-suite) | `keys`, `hd`, `address`, `tx`, `psbt`, `taproot`, `musig`, `frost`, `multisig`, `descriptor`, `lightning`, `silent`, `import`, `coinjoin` | Regtest (`bitcoind`) & Offline | **Bitcoin Core `-regtest` consensus & parser stress suite:** 10 real on-chain consensus tests (P2PKH, P2WPKH, 2-of-3 P2SH Coordinator, P2TR key-path & 2-leaf MAST script-path, BIP327 MuSig2, FROST DKG, PSBT v0/v2, BIP125 RBF, CPFP package mining) + `bitcoin 0.32` offline verification + >15,000 adversarial parser fuzz invocations across 8 crates. |
| [`rustywallet-testnet-demo`](./rustywallet-testnet-demo) | `keys`, `address`, `tx`, `electrum` | Testnet4 | **End-to-end Bitcoin Testnet4 proof:** generates throwaway P2WPKH keys, detects faucet-funded UTXOs, builds and locally signs a BIP143 sweep transaction, broadcasts via `rustywallet-electrum` (TLS), and polls for a real block confirmation. |
| [`rustywallet-live-demo`](./rustywallet-live-demo) | `electrum`, `tx` (+ `bitcoin` cross-check) | Mainnet | **Live-data testbed:** fetches real UTXOs over Electrum TLS, compares greedy, Branch-and-Bound, and random coin selection, calculates CPFP fee bumps using live fee rates, and cross-validates transaction serialization + TXID byte-for-byte against the reference `bitcoin` crate. |
| [`rustywallet-psbt-demo`](./rustywallet-psbt-demo) | `psbt`, `keys` | Offline | Demonstrates PSBT v0 (BIP174) and PSBT v2 (BIP370) creation, inspection, UTXO updating, multi-party combining, and Base64/hex serialization. |
| [`rustywallet-electrum-demo`](./rustywallet-electrum-demo) | `electrum` | Mainnet | Showcases DNS server discovery, TLS connections, SSL certificate pinning, connection pooling, and batched balance queries. |
| [`rustywallet-mempool-demo`](./rustywallet-mempool-demo) | `mempool` | Mainnet | Queries live fee estimates, block heights, address info, and Mempool.space WebSocket subscriptions. |
| [`rustywallet-generator-demo`](./rustywallet-generator-demo) | `mnemonic`, `hd`, `keys`, `address` | Offline | Interactive CLI showcasing multi-language BIP39 mnemonics, HD derivation paths, P2PKH/P2WPKH/P2TR/Ethereum addresses, and BIP352 Silent Payment addresses. |
| [`rustywallet-batch-demo`](./rustywallet-batch-demo) | `batch`, `keys` | Offline | Demonstrates high-throughput batch private key generation and key format conversion. |
| [`rustywallet-vanity-demo`](./rustywallet-vanity-demo) | `vanity`, `keys` | Offline | Demonstrates vanity prefix difficulty estimation and multi-threaded Bitcoin address search. |

### Quick Commands

```bash
# Offline adversarial parser stress & bitcoin 0.32 cross-validation (no bitcoind needed)
cargo test -p rustywallet-regtest-suite

# Full Bitcoin Core -regtest consensus suite (requires bitcoind in PATH or BITCOIND_RPC_URL)
REQUIRE_BITCOIND=1 cargo test -p rustywallet-regtest-suite -- --nocapture --test-threads=1

# Offline demos (no network required)
cargo run --release -p rustywallet-psbt-demo
cargo run --release -p rustywallet-generator-demo
cargo run --release -p rustywallet-batch-demo
cargo run --release -p rustywallet-vanity-demo

# Live network proofs
cargo run --release -p rustywallet-live-demo
cargo run --release -p rustywallet-electrum-demo
cargo run --release -p rustywallet-mempool-demo

# Real Bitcoin Testnet4 sweep proof (run #1 generates wallet; fund via faucet; run #2 sweeps & broadcasts)
cargo run --release -p rustywallet-testnet-demo
```

---

## Experimental & Research Demos

These binaries are standalone performance stress tests and elliptic-curve
discrete-logarithm algorithm experiments kept for research and benchmarking.
They are **not** part of the core wallet SDK workflow.

| Demo | Notes | Description |
| --- | --- | --- |
| [`rustywallet-checker-demo`](./rustywallet-checker-demo) | Uses `keys`, `bloom`, `checker` | Dual Bloom-filter (Hash160 + address) throughput stress harness. |
| [`rustywallet-bech32-demo`](./rustywallet-bech32-demo) | Uses `keys`, `bloom`, `checker` | High-throughput Bech32 (`bc1q`/`bc1p`) Bloom-filter throughput harness. |
| [`rustywallet-bsgs-demo`](./rustywallet-bsgs-demo) | Standalone (`k256` only) | Educational Baby-Step Giant-Step (BSGS) discrete-log solver for public Bitcoin Puzzle ranges (`O(sqrt(n))` time/space). Does not depend on `rustywallet-*` crates. |
| [`rustywallet-kangaroo-demo`](./rustywallet-kangaroo-demo) | Standalone (`k256` only) | Multi-threaded Pollard's Kangaroo discrete-log solver (`O(sqrt(n))` time, `O(1)` space) for public Bitcoin Puzzle ranges. Does not depend on `rustywallet-*` crates. |
| [`rustywallet-puzzle-demo`](./rustywallet-puzzle-demo) | Standalone (`k256` only) | Experimental secp256k1 range scanner for public Bitcoin Puzzle challenges. Does not depend on `rustywallet-*` crates. |
