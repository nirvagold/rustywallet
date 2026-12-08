<p align="center">
  <img src="./.github/social-preview.svg" alt="rustywallet — Modular Bitcoin wallet toolkit &amp; CLI in Rust" width="100%" />
</p>

<h1 align="center">rustywallet</h1>

<p align="center">
  <strong>Modular, batteries-included Bitcoin &amp; cryptography toolkit in Rust — 29 focused crates + 22-command CLI &amp; Interactive TUI + WebAssembly Playground + AI Agent MCP Server.</strong><br />
  From BIP39, HD wallets, and Output Descriptors to Taproot Vault Policies, MuSig2, FROST, Silent Payments, PSBT v2, Coldcard BBQr QRs, BIP-329, Encrypted Vaults, BOLT12, and Electrum.<br />
  <strong>Try Live Web Playground (100% Client-Side Rust/WASM): <a href="https://nirvagold.github.io/rustywallet/">https://nirvagold.github.io/rustywallet/</a></strong>
</p>

<p align="center">
  <a href="https://crates.io/crates/rustywallet"><img src="https://img.shields.io/crates/v/rustywallet.svg" alt="Crates.io" /></a>
  <a href="https://docs.rs/rustywallet"><img src="https://docs.rs/rustywallet/badge.svg" alt="docs.rs" /></a>
  <a href="https://github.com/nirvagold/rustywallet/actions/workflows/ci.yml"><img src="https://github.com/nirvagold/rustywallet/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/nirvagold/rustywallet/actions/workflows/pages.yml"><img src="https://github.com/nirvagold/rustywallet/actions/workflows/pages.yml/badge.svg" alt="WASM Playground" /></a>
  <a href="https://github.com/nirvagold/rustywallet/actions/workflows/regtest.yml"><img src="https://github.com/nirvagold/rustywallet/actions/workflows/regtest.yml/badge.svg" alt="bitcoind -regtest Consensus CI" /></a>
  <a href="https://github.com/nirvagold/rustywallet/actions/workflows/security.yml"><img src="https://github.com/nirvagold/rustywallet/actions/workflows/security.yml/badge.svg" alt="Security Audit" /></a>
  <a href="https://crates.io/crates/rustywallet"><img src="https://img.shields.io/crates/d/rustywallet.svg" alt="Downloads" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/MSRV-1.85%2B-orange.svg" alt="MSRV 1.85+" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
</p>

---

```bash
# Install the Rust SDK (fast offline core by default; opt into any crate bundle)
cargo add rustywallet

# Or install the 22-command Bitcoin CLI + 5-tab Interactive TUI (`rustywallet tui`, `mcp`, BBQr QR, vaults & policies)
cargo install rustywallet-cli
rustywallet tui

# Or install the standalone non-custodial Bitcoin MCP server for AI agents
cargo install rustywallet-mcp
```

## Why `rustywallet`?

Building a modern Bitcoin application in Rust usually means stitching together a dozen disparate crates with incompatible `Network` enums, hand-rolling BIP327 MuSig2 / FROST / BIP352 Silent Payments / BBQr QR / Taproot policy glue, and bolting on AI agent guardrails, Electrum, Mempool, and CLI tooling yourself.

`rustywallet` ships **29 composable crates**, a **22-command zero-panic developer CLI + 5-tab Interactive TUI**, and a **100% client-side WebAssembly Bitcoin Playground** under one workspace:

- **Ergonomic, Modular DX:** Start with the unified `Wallet` facade (`rustywallet`, default `core` is 100% offline with zero `tokio`) or depend directly on any single crate (`rustywallet-taproot`, `rustywallet-musig`, `rustywallet-frost`, `rustywallet-silent`, `rustywallet-psbt`, `rustywallet-airgap`, `rustywallet-mcp`, `rustywallet-wasm`, `rustywallet-electrum`, ...).
- **Interactive TUI & Client-Side Web Playground:** Launch `rustywallet tui` for a cross-platform 5-tab terminal workbench with a live animated Coldcard BBQr QR player, or try the zero-backend **[WebAssembly Playground](https://nirvagold.github.io/rustywallet/)** powered by `rustywallet-wasm` (`v0.1.1`) directly in your browser.
- **Non-Custodial AI Agent MCP Server (`rustywallet-mcp`):** First modular, watch-only, policy-guarded Bitcoin Model Context Protocol server in Rust — 18 tools, persistent cross-process rolling 24h spending ledger (`--state-file` / `--ephemeral-ledger` / `--reset-ledger`, fail-closed on corruption), mainnet lock (`allow_mainnet = false` by default), allowlists, human-approval thresholds, and zero private-key exposure.
- **Air-Gapped Custody & Taproot Vaults (`rustywallet-airgap`):** Coldcard/Sparrow **BBQr** animated QRs + pure-Rust ISO/IEC 18004 Unicode/SVG QR renderer, official **BIP-329** wallet labels, `scrypt` + ChaCha20 + constant-time `HMAC-SHA256` encrypted local vaults, and BIP-341/342 **Taproot Vault Policy Compiler** (Inheritance, Social Recovery `OP_CHECKSIGADD`, 2-leaf HTLC).
- **Bitcoin Core `-regtest` Consensus Verified:** Official test vectors for **BIP32, BIP38, BIP39, BIP49, BIP84, BIP85, BIP86, BIP143, BIP173, BIP174, BIP327, BIP329, BIP340, BIP341, BIP350, BIP352, BIP370, BIP371, BIP380, BIP386, BIP78, SLIP-0039, BOLT11, and BOLT12** — cross-validated byte-for-byte against `bitcoin 0.32` and mined into real `bitcoind -regtest` blocks in CI (`regtest.yml`) alongside >15,000 adversarial parser fuzz invocations.
- **Proven On-Chain & Real Speed:** Real Bitcoin Testnet4 sweep demo, live mainnet UTXO testbed, genuine secp256k1 EC `P += G` + Montgomery batch-inversion engine (**2.97M compressed pubkeys/s**, **15.39M CSPRNG keys/s**), and a 64-byte cache-line `BlockedBloomFilter` (**32.36M ops/s**).
- **Security Hardened:** `Zeroizing<[u8; 32]>` secret storage verified on drop, constant-time equality (`subtle`), redacted `Debug`, `OsRng` CSPRNG across keys, nonces, Shamir/SLIP-0039, CoinJoin, and coin selection, `#![forbid(unsafe_code)]` on security-critical servers, and TLS 1.2/1.3 certificate pinning with `rustls` + `webpki-roots` (eMudhra CA excluded).

---

## Architecture

```mermaid
flowchart TB
    subgraph SDK["SDK, CLI, TUI, WASM & AI Agents"]
        RW["rustywallet (Umbrella + Wallet Facade)"]
        CLI["rustywallet-cli (22-cmd CLI + 5-tab TUI)"]
        WASM["rustywallet-wasm (Client-Side Playground)"]
        MCP["rustywallet-mcp<br/>Non-Custodial AI MCP Server"]
    end

    subgraph AIR["Air-Gapped Custody & Vaults (Sync / Offline)"]
        AG["rustywallet-airgap<br/>BBQr QR · BIP-329 · Encrypted Vault · Taproot Policies"]
    end

    subgraph ADV["Advanced Cryptography & Protocols"]
        TR["rustywallet-taproot<br/>BIP340/341/342"]
        MU["rustywallet-musig<br/>BIP327 MuSig2"]
        FR["rustywallet-frost<br/>T-of-N FROST"]
        SP["rustywallet-silent<br/>BIP352 Silent Payments"]
        LN["rustywallet-lightning<br/>BOLT11 / BOLT12"]
    end

    subgraph TXL["Transactions, PSBT & Privacy"]
        TX["rustywallet-tx<br/>Build, BnB, RBF, CPFP, Sign"]
        PSBT["rustywallet-psbt<br/>BIP174 / BIP370 / BIP371"]
        MS["rustywallet-multisig<br/>M-of-N + Coordinator + Shamir"]
        CJ["rustywallet-coinjoin<br/>CoinJoin &amp; BIP78 PayJoin"]
    end

    subgraph CORE["Core Primitives (Sync / Offline)"]
        KEYS["rustywallet-keys"]
        ADDR["rustywallet-address"]
        MN["rustywallet-mnemonic"]
        HD["rustywallet-hd<br/>BIP32/44/84/85/86 + SLIP-0039"]
        SIG["rustywallet-signer"]
        DESC["rustywallet-descriptor<br/>BIP380-386"]
    end

    subgraph NET["Network & Recovery (Async / Tokio)"]
        EL["rustywallet-electrum<br/>TLS + Pinning + Pool"]
        MP["rustywallet-mempool<br/>REST + WS + Testnet4"]
        CHK["rustywallet-checker"]
        REC["rustywallet-recovery"]
    end

    subgraph PERF["Performance & IO Utilities"]
        BAT["rustywallet-batch<br/>EC P+=G + Batch Inv"]
        VAN["rustywallet-vanity"]
        BLM["rustywallet-bloom<br/>Blocked &amp; Counting"]
        IO["rustywallet-import / export"]
    end

    SDK --> AIR & ADV & TXL & CORE & NET & PERF
    AIR --> TR & PSBT & CORE
    ADV --> CORE
    TXL --> ADV & CORE
    NET --> CORE & SP
    PERF --> CORE
```

---

## Ecosystem Comparison

Honest positioning to help you pick the right tool for your stack:

| Capability | `rustywallet` | `rust-bitcoin` | `bdk` (`bdk_wallet`) |
| --- | --- | --- | --- |
| **Primary focus** | Modular all-in-one wallet toolkit + 22-command CLI &amp; 5-tab TUI + WASM playground + air-gap &amp; AI agent MCP | Low-level Bitcoin consensus primitives &amp; script/tx types | Stateful descriptor wallet engine &amp; UTXO sync |
| **Ergonomic `Wallet` one-liner API** | Built-in (`Wallet::generate`, `address`, `descriptor`, `sign_schnorr`) | Manual assembly | Descriptor-centric stateful wallet |
| **Non-Custodial AI Agent MCP Server** | Built-in (`rustywallet-mcp` / `rustywallet mcp`, 18 tools + `SpendingPolicy`) | None | None |
| **Air-Gap BBQr QR + BIP-329 + Taproot Vaults** | Built-in (`rustywallet-airgap`: Coldcard BBQr, pure-Rust QR, encrypted vault, MAST policies) | Separate crates | External |
| **BIP327 MuSig2 + T-of-N FROST + Coordinator** | Built-in (`musig`, `frost`, `multisig::coordinator`) | Separate ecosystem crates | External signers |
| **BIP352 Silent Payments (send + scan)** | Built-in (`silent`, `electrum::SilentPaymentScanner` w/ pluggable `BlockTxSource`) | Separate crate | Experimental / external |
| **BOLT11 / BOLT12 Lightning utilities** | Built-in (`lightning`) | Separate (`ldk` / `lightning-invoice`) | Separate |
| **Built-in Electrum (TLS pinning) + Mempool** | Built-in (`electrum`, `mempool`, `recovery`) | External | Optional chain crates (`bdk_electrum`, `bdk_esplora`) |
| **High-speed EC batch, vanity &amp; Bloom filters** | Built-in (`batch`, `vanity`, `bloom`) | External | Not in scope |
| **Swiss-Army Developer CLI &amp; TUI** | Built-in (`rustywallet-cli` — 22 commands, 5-tab `tui`, `--json`, stdin, completions) | None | `bdk-cli` (wallet-focused) |
| **Consensus cross-validation &amp; Regtest CI** | Cross-validated vs `bitcoin 0.32` + 11 real `bitcoind -regtest` CI tests | Reference implementation | Built on `rust-bitcoin` |
| **Formal 3rd-party security audit** | Not yet audited (see [`SECURITY.md`](./SECURITY.md)) | Heavily battle-tested | Battle-tested |

> **Rule of thumb:** Use `rust-bitcoin` for low-level consensus nodes, `bdk` for persistent SQLite/file-backed descriptor wallet state machines, and **`rustywallet`** when you want a cohesive, zero-boilerplate Rust toolkit + CLI spanning keys, HD, descriptors, Taproot vault policies, MuSig2, FROST, Silent Payments, PSBT v2, Coldcard BBQr QRs, BIP-329 labels, non-custodial AI agent MCP tooling, BOLT12, Electrum, and high-throughput key/vanity/Bloom utilities.

---

## AI Agent MCP Server Quickstart (`rustywallet-mcp`)

Give **Claude Code, Cursor, Antigravity, or OpenAI Codex** safe, strictly watch-only Bitcoin capabilities with a persistent, cross-process rolling 24-hour `SpendingPolicy` ledger (`allow_mainnet = false` by default, private keys refused on sight, fail-closed on corrupt state, 18 tools + 2 resources + 3 prompts):

```bash
# Install via CLI (or standalone `cargo install rustywallet-mcp`)
cargo install rustywallet-cli

# Launch over stdio JSON-RPC 2.0 (testnet/signet/regtest safe by default; persists 24h budget)
rustywallet mcp --max-tx-sats 100000 --daily-limit-sats 500000
# Optional ledger flags (parity with standalone `rustywallet-mcp`): --state-file <PATH>, --ephemeral-ledger, --reset-ledger
```

Drop into **Claude Code** (`~/.claude.json` / `.mcp.json`), **Cursor** (`.cursor/mcp.json`), or **Antigravity** (`mcp_config.json`):

```json
{
  "mcpServers": {
    "rustywallet": {
      "command": "rustywallet",
      "args": ["mcp", "--max-tx-sats", "100000", "--daily-limit-sats", "500000"]
    }
  }
}
```

See the complete [MCP Server Guide](./docs/guides/mcp-server.md) for all 18 tools, policy JSON schemas, and air-gapped PSBT signing workflows.

---

## Air-Gapped Custody: Coldcard BBQr QR + Taproot Vault Policies (`rustywallet-airgap`)

100% offline, zero-`tokio` hardware-wallet workflows — from terminal animated QRs to BIP-341/342 Tapscript MAST vaults cross-validated byte-for-byte against `bitcoin 0.32`:

```bash
# Split an unsigned PSBT into Coldcard/Sparrow BBQr frames & render scannable Unicode QRs (+ SVGs)
rustywallet qr encode "cHNidP8..." --file-type psbt --encoding base32 --svg-dir ./qr-frames

# Compile an Inheritance Taproot vault (owner key-path immediate; heir CSV claim after ~1 year)
rustywallet policy inheritance \
  --owner 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 \
  --heir  c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5 \
  --csv-blocks 52560 --network mainnet --qr

# Compile a 2-of-3 Social Recovery vault (BIP-342 OP_CHECKSIGADD) or 2-leaf HTLC vault
rustywallet policy social-recovery --owner <KEY> --guardian <G1> --guardian <G2> --threshold 2 --csv-blocks 4320 --json
rustywallet policy htlc --receiver <RECV> --refund <REFUND> --payment-hash <SHA256> --csv-blocks 144 --json

# Authenticated encrypted local vault (scrypt + ChaCha20 + constant-time HMAC-SHA256) + BIP-329 labels
echo "strong-passphrase" | rustywallet vault init ./treasury.vault.json --name "Coldcard" --password -
RUSTYWALLET_PASSWORD="strong-passphrase" rustywallet vault add-label ./treasury.vault.json \
  --type output --ref "deadbeef:0" --label "Long-Term Hold" --spendable true
```

See the complete [Air-Gap & Taproot Vaults Guide](./docs/guides/airgap-vaults.md).

---

## Quick Start (Rust SDK)

### 1. Unified `Wallet` Facade (`rustywallet`)

Enable only the feature bundles you need in `Cargo.toml`:

```toml
[dependencies]
# Default `core` bundle: keys, address, mnemonic, hd, signer (fast, offline, zero tokio)
rustywallet = "0.4"

# Or compose granular bundles: tx-suite, advanced, io, perf, airgap, network, mcp, full, full-network
# rustywallet = { version = "0.4", features = ["tx-suite", "airgap"] }
```

```rust
use rustywallet::prelude::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Generate a 12-word mainnet wallet (zeroized on drop, Debug redacted)
    let wallet = Wallet::generate(WordCount::Words12, WalletNetwork::Mainnet)?;

    // Derive BIP84 Native SegWit and BIP86 Taproot (BIP341 TapTweak) receive addresses
    let segwit = wallet.address(AddressKind::SegWit, 0)?;
    let taproot = wallet.address(AddressKind::Taproot, 0)?;
    println!("BIP84 SegWit : {} ({})", segwit.address, segwit.path);
    println!("BIP86 Taproot: {} ({})", taproot.address, taproot.path);

    // Export watch-only descriptor & xpub (adds BIP380 #checksum when `descriptor` feature is on)
    let desc = wallet.descriptor(AddressKind::Taproot)?;
    let watch = Wallet::from_xpub(&wallet.account_xpub(AddressKind::Taproot)?)?;
    assert!(watch.is_watch_only());
    assert_eq!(watch.address(AddressKind::Taproot, 0)?.address, taproot.address);
    println!("Descriptor   : {}", desc);

    // BIP340 Schnorr sign & verify (watch-only wallet can verify!)
    let digest = [0x42u8; 32];
    let sig = wallet.sign_schnorr(0, &digest)?;
    assert!(watch.verify_schnorr(0, &digest, &sig)?);
    Ok(())
}
```

### 2. Multi-Party Taproot MuSig2 Coordinator (`rustywallet-multisig` + `rustywallet-musig`)

Transport-agnostic JSON wire envelopes (`CoordinatorMessage`) with immediate cryptographic partial-signature verification and malicious-signer blame attribution across **ECDSA**, **MuSig2 (BIP327)**, and **FROST (T-of-N)**:

```rust
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_multisig::coordinator::{CoordinatorSession, FinalizedResult};
use rustywallet_multisig::musig::MuSigKeyAgg;
use rustywallet_musig::signing::create_partial_signature_with_aggnonce;
use rustywallet_musig::SecretNonce;

let sk1 = PrivateKey::random();
let sk2 = PrivateKey::random();
let (pk1, pk2) = (sk1.public_key().to_compressed(), sk2.public_key().to_compressed());

// Aggregate keys & apply BIP341 Taproot key-path tweak
let mut key_agg = MuSigKeyAgg::new(vec![pk1, pk2])?.to_key_agg_context()?;
key_agg.apply_taproot_tweak(None)?;

let msg = [0x99u8; 32];
let now = 1_700_000_000u64;
let mut session = CoordinatorSession::new_musig2(key_agg.clone(), msg.to_vec(), now, Some(120))?;
let (idx1, idx2) = (key_agg.index_of(&pk1).unwrap(), key_agg.index_of(&pk2).unwrap());

// Round 1: Generate & submit single-use nonces (non-Clone, zeroized after signing)
let mut sn1 = SecretNonce::generate(&sk1.to_bytes(), &pk1, key_agg.xonly_pubkey(), Some(&msg), None)?;
let mut sn2 = SecretNonce::generate(&sk2.to_bytes(), &pk2, key_agg.xonly_pubkey(), Some(&msg), None)?;
session.submit_nonce(idx1 as u32, &sn1.public_nonce()?.to_bytes(), now + 1)?;
session.submit_nonce(idx2 as u32, &sn2.public_nonce()?.to_bytes(), now + 1)?;

// Round 2: Partial signatures (verified immediately; forged shares return MaliciousSigner)
let agg_nonce = session.musig2_aggregated_nonce().unwrap().clone();
let ps1 = create_partial_signature_with_aggnonce(&mut sn1, &sk1.to_bytes(), &key_agg, &agg_nonce, &msg, idx1)?;
let ps2 = create_partial_signature_with_aggnonce(&mut sn2, &sk2.to_bytes(), &key_agg, &agg_nonce, &msg, idx2)?;
session.submit_partial_signature(idx1 as u32, &ps1.s, now + 2)?;
session.submit_partial_signature(idx2 as u32, &ps2.s, now + 2)?;

let (FinalizedResult::Schnorr { signature }, _envelope) = session.finalize(now + 3)? else { unreachable!() };
assert_eq!(signature.len(), 64);
```

### 3. High-Throughput EC Batch Generation & Cache-Line Blocked Bloom Filter

```rust
use rustywallet_batch::fast_gen::BatchKeypairGenerator;
use rustywallet_bloom::BlockedBloomFilter;

// Generate 10,000 real secp256k1 compressed pubkeys via P += G + Montgomery batch Z-inversion
let pubkeys = BatchKeypairGenerator::new(10_000)
    .parallel(true)
    .generate_pubkeys_only();

// Single-cache-line (64B) BlockedBloomFilter: 32.36M inserts/s, 26.94M lookups/s
let mut filter = BlockedBloomFilter::new(100_000, 0.01);
for pk in &pubkeys {
    filter.insert(pk);
}
assert!(filter.contains(&pubkeys[0]));
```

### 4. Electrum TLS Client with Certificate Pinning (`rustywallet-electrum`)

```rust
use rustywallet_electrum::{ClientConfig, ElectrumClient, pinning::CertPinStore};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // TLS 1.2/1.3 via rustls + webpki-roots (or enforce strict SHA-256 certificate pinning)
    let pins = CertPinStore::new();
    let config = ClientConfig::ssl("electrum.blockstream.info");
    let client = ElectrumClient::with_pinning(config, pins, true).await?;

    let balance = client.get_balance("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").await?;
    println!("Confirmed: {} sats | Unconfirmed: {} sats", balance.confirmed, balance.unconfirmed);
    Ok(())
}
```

---

## Swiss-Army Bitcoin Developer CLI

Install with `cargo install rustywallet-cli` (or `--no-default-features` for a strictly air-gapped offline binary with zero `tokio`/network deps). Every command supports `--json`, `--no-color`, safe secret input via stdin (`-`) or `RUSTYWALLET_*` env vars, and script-friendly exit codes (`0` valid / `1` invalid).

```bash
# Keys, BIP39 mnemonics & BIP32/44/84/86/85 HD derivation (incl. watch-only xpub)
rustywallet keygen --format all --network mainnet
rustywallet hd --mnemonic - --address-type taproot --count 5 --show-xpub --json
rustywallet hd --mnemonic - --bip85 0 --bip85-words 12

# Inspect any address (P2PKH, P2SH, P2WPKH, P2WSH, P2TR, BIP352 Silent Payment, ETH)
rustywallet address inspect bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 --json

# Output Descriptors (BIP380-386), Raw TX decoding & PSBT (BIP174/370)
rustywallet descriptor derive "tr(xpub.../0/*)" --start 0 --count 5 --json
rustywallet descriptor checksum "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)"
rustywallet tx inspect <raw_tx_hex> --json
rustywallet tx fee --inputs 2 --outputs 2 --input-type p2tr --output-type p2tr --rate 15 --check-dust 330
rustywallet psbt inspect <base64_or_hex> --json
rustywallet psbt combine <psbt1> <psbt2>

# Sign & verify (BIP-137, EIP-191, raw ECDSA, BIP340 Schnorr)
rustywallet sign --key - --message "Taproot msg" --format schnorr --hash --json
rustywallet verify --address <xonly-hex> --message "Taproot msg" --signature <sig> --format schnorr --hash

# Air-gap BBQr QR, BIP-329 wallet labels, encrypted local vaults & Taproot policies
rustywallet qr encode "cHNidP8..." --file-type psbt --encoding base32
rustywallet labels validate wallet-labels.jsonl --json
rustywallet vault show ./treasury.vault.json --json
rustywallet policy inheritance --owner <XONLY> --heir <XONLY> --csv-blocks 52560 --qr

# Interactive 5-tab Terminal Workbench (HD Wallet, Inspector, Taproot Vaults, animated BBQr QR, Fees)
rustywallet tui
rustywallet tui --tab vault --network testnet

# Non-custodial AI agent MCP server over stdio JSON-RPC 2.0
rustywallet mcp --max-tx-sats 100000 --daily-limit-sats 500000

# Vanity search, Lightning (BOLT11/BOLT12), universal import/export, live Electrum & Mempool
rustywallet vanity --pattern bc1qrust --type segwit --estimate-only
rustywallet lightning offer lno1... --json
rustywallet import --file sparrow-wallet.json --json
rustywallet electrum balance bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 --json
rustywallet mempool fees --network testnet4 --json

# Shell completions (bash, zsh, fish, powershell)
rustywallet completions zsh > ~/.zfunc/_rustywallet
```

See the complete [CLI Guide](./docs/guides/cli.md) for all 22 commands, interactive TUI keybindings, and flags.

---

## Verified Cryptographic & BIP Compliance

Core protocol crates are validated against official specification vectors and cross-validated byte-for-byte against the reference `bitcoin 0.32` crate:

- **Official Spec Vectors (`tests/bip_vectors.rs` & unit suites):**
  - **BIP32** (vectors 1–4 cross-validated with `bitcoin::bip32::Xpriv`), **BIP38** (compressed & uncompressed vectors), **BIP39** (5 languages), **BIP49** (`P2SH-P2WPKH` `3...`/`2...` vectors in `address` & `recovery`), **BIP84** & **BIP86** (`bc1qcr8te...` / `bc1p5cyx...`), **BIP85** (all 5 derivation apps), **SLIP-0039** (all 45/45 official Trezor vectors: 15 valid + 30 invalid), **BIP173 / BIP350** (Bech32/Bech32m incl. uppercase HRPs).
  - **BIP143** (official sighash vector `c37af311...` + 36-case legacy & segwit sighash matrix vs `bitcoin 0.32`).
  - **BIP340 / BIP341 / BIP342** (Schnorr vectors 0–3, `TapLeafHash` CompactSize, MAST `TapTree`, `ControlBlock`, 7-flag Taproot key-path & script-path sighash vs `bitcoin 0.32`).
  - **BIP327 MuSig2** (official KeyAgg vector 0 `90539EED...`, duplicate keys, infinity nonces, chained plain/Taproot tweaks, partial-sig verification, adaptor signatures).
  - **FROST (T-of-N)** (Pedersen DKG with Round 1 Schnorr PoK, exact `Z_n` Lagrange interpolation, arbitrary subsets e.g. `{1,3}` and `3-of-5`, malicious participant blame, Taproot tweaking).
  - **BIP352 Silent Payments** (official vector 1 `sp1qq...`, `BIP0352/Inputs` LE outpoint sorting, `B_scan`-grouped multi-output derivation, scan-key-bound labels, label-0 change, plus all 31/31 official BIP352 receiving vectors in `rustywallet-electrum`).
  - **BIP174 / BIP370 / BIP371 PSBT** (v0 P2PKH/P2WPKH + v2 Taproot key-path & script-path finalization incl. `OP_CHECKSIGADD` k-of-n absent-signer witnesses and BIP174 hashlocks, verified in `bitcoin 0.32`).
  - **BIP380–386 Descriptors** (exact Bitcoin Core `INPUT_CHARSET` checksums, `tr(KEY,{TREE})`, Bech32/Bech32m derivation cross-checked against `bitcoin 0.32`).
  - **BOLT11 / BOLT12** (official BOLT11 vector #1 + signature recovery; BOLT12 checksumless bech32, TLV 12 `offer_features` & TLV 16 `offer_paths` blinded paths, and BIP340 offer signatures) and **BIP78 PayJoin** (local PSBT anti-theft input/output conservation checks).
- **Bitcoin Core `-regtest` Consensus Suite & Adversarial Fuzzing (`examples/rustywallet-regtest-suite` & [`regtest.yml`](./.github/workflows/regtest.yml)):**
  - **11 real `bitcoind -regtest` on-chain spend tests** mined into real Bitcoin Core PoW blocks in CI: P2PKH legacy, BIP84 P2WPKH SegWit, 2-of-3 P2SH multisig (`CoordinatorSession`), BIP86 P2TR key-path, 2-leaf MAST Taproot script-path (`ControlBlock`), 2-of-3 `OP_CHECKSIGADD` Social Recovery Taproot vault with absent signer finalized via `rustywallet-psbt`, 2-of-2 BIP327 MuSig2 Taproot, 2-of-3 FROST Pedersen DKG Taproot, PSBT v0 & v2 roundtrip, BIP125 RBF mempool replacement, and CPFP package mining (`ancestorcount == 2`).
  - **Adversarial Parser Stress Suite (`parser_adversarial_stress.rs`):** >15,000 randomized & curated evil inputs (oversized varints, invalid UTF-8 slicing traps, truncated buffers, duplicate keys) across 8 parser crates — zero panics, zero OOMs in <0.3s.
- **Real On-Chain & Live Mainnet Proofs:**
  - [`examples/rustywallet-testnet-demo`](./examples/rustywallet-testnet-demo): End-to-end Bitcoin Testnet4 wallet generation, faucet UTXO detection, local BIP143 P2WPKH sweep signing, Electrum TLS broadcast, and real PoW confirmation polling.
  - [`examples/rustywallet-live-demo`](./examples/rustywallet-live-demo): Live mainnet UTXOs through greedy, Branch-and-Bound, and random coin selection, live CPFP fee-bump sizing, and byte-identical TX + TXID cross-validation against `bitcoin 0.32`.

---

## Reproducible Benchmarks

Measured on **AMD Ryzen 7 5825U** (8C / 16T, AVX2 + SHA-NI), Linux x86_64, release profile (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`).

Reproduce on your own hardware:

```bash
cargo bench -p rustywallet-keys -p rustywallet-batch -p rustywallet-vanity -p rustywallet-bloom
```

| Benchmark | Measured Throughput | Notes |
| --- | ---: | --- |
| `PrivateKey::is_valid` (CT, 1T) | **88.80M ops/s** | 11.26 ns/op branchless 4-limb check |
| `BlockedBloomFilter` (1M items, 1.28 MB, 0.69% FPR) | **32.36M ins/s · 26.94M hit/s · 27.50M miss/s** | Single 64B cache-line probe |
| `BloomFilter` (1M items, 1.14 MB, 1.01% FPR) | **27.44M ins/s · 23.92M hit/s · 20.61M miss/s** | 128-bit single-pass hash + Lemire fast-range |
| `PrivateKey::random_with_rng` (1T) | **23.57M keys/s** | 42.42 ns/op direct CT rejection sampling |
| `FastKeyGenerator` (CSPRNG privkeys, 16T) | **15.39M keys/s** | 64.97 ms / 1M independent OS-seeded ChaCha20 keys |
| `CountingBloomFilter` (1M items, 4.57 MB, 1.01% FPR) | **13.53M ins/s · 14.88M hit/s · 16.69M miss/s** | 4-bit nibble counters, collision-safe |
| `FastKeyGenerator` (CSPRNG privkeys, 1T) | **9.90M keys/s** | Single-threaded OS-seeded ChaCha20 |
| `PrivateKey::to_hex` (LUT, 1T) | **6.34M ops/s** | 157.82 ns/op zero-intermediate-alloc LUT |
| `BatchKeypairGenerator` (EC `P += G` + batch inv, 16T) | **2.97M pubkeys/s** | Genuine secp256k1 compressed pubkeys |
| `VanityGenerator` P2WPKH parallel scan (16T) | **2.55M addr/s** | Per-thread `P += G` + Montgomery batch inv |
| `BatchKeypairGenerator` (EC `P += G` + batch inv, 16T) | **2.25M keypairs/s** | Genuine `(PrivateKey, [u8; 33])` pairs |
| `VanityGenerator` P2PKH parallel scan (16T) | **1.96M addr/s** | Per-thread `P += G` + Montgomery batch inv |
| `BatchAddressGenerator` P2WPKH (EC batch inv, 16T) | **1.78M addr/s** | Real `bc1q...` Native SegWit addresses |
| `BatchAddressGenerator` P2PKH (EC batch inv, 16T) | **1.42M addr/s** | Real `1...` Legacy addresses |
| `VanityGenerator` Ethereum parallel scan (16T) | **955k addr/s** | Full Keccak-256 + EIP-55 checksum |
| `VanityGenerator` P2TR parallel scan (16T) | **101k addr/s** | Full BIP341 `TapTweak` + Bech32m |
| `BatchAddressGenerator` P2WPKH (independent random, 16T) | **94.1k addr/s** | Full independent scalar mult + HASH160 + Bech32 |
| `BatchAddressGenerator` P2TR (independent random, 16T) | **41.2k addr/s** | Full scalar mult + BIP341 `TapTweak` + Bech32m |

---

## Workspace Crates (29)

### Umbrella Feature Bundles (`rustywallet`)

| Feature Bundle | Crates Included | Async / Tokio? |
| --- | --- | --- |
| `core` *(default)* | `keys`, `address`, `mnemonic`, `hd`, `signer` + `Wallet` facade | No |
| `tx-suite` | `tx`, `psbt`, `descriptor`, `taproot` | No |
| `advanced` | `musig`, `frost`, `multisig`, `silent`, `lightning`, `coinjoin` | No |
| `io` | `import`, `export` | No |
| `perf` | `batch`, `vanity`, `bloom` | No |
| `airgap` | `rustywallet-airgap` (BBQr QR, pure-Rust QR, BIP-329, encrypted vaults, Taproot policies) | No |
| `network` | `electrum`, `mempool`, `checker`, `recovery` | Yes |
| `mcp` | `rustywallet-mcp` (non-custodial AI agent MCP server + spending policy engine) | Yes |
| `full` | All 21 offline/sync library crates (`core` + `tx-suite` + `advanced` + `io` + `perf` + `airgap`) | No |
| `full-network` | All 26 library crates (`full` + `network` + `mcp`) | Yes |

### All 29 Crates

| Crate | Version | Umbrella Feature | Description |
| --- | --- | --- | --- |
| [`rustywallet`](./crates/rustywallet) | `0.4.0` | — | Umbrella SDK + unified `Wallet` facade &amp; `WalletNetwork` |
| [`rustywallet-cli`](./crates/rustywallet-cli) | `0.4.1` | *(binary)* | 22-command Bitcoin CLI + 5-tab interactive `tui` (`--json`, stdin, completions, persistent `mcp`, BBQr, vaults, policies) |
| [`rustywallet-wasm`](./crates/rustywallet-wasm) | `0.1.1` | *(wasm32)* | Zero-unsafe WebAssembly bindings powering the client-side [Bitcoin Playground](https://nirvagold.github.io/rustywallet/) |
| [`rustywallet-mcp`](./crates/rustywallet-mcp) | `0.1.2` | `mcp` | Non-custodial, policy-guarded Bitcoin MCP server (18 tools, persistent cross-process 24h budget, MCP Registry ready) |
| [`rustywallet-airgap`](./crates/rustywallet-airgap) | `0.1.0` | `airgap` | Coldcard BBQr animated QRs, pure-Rust QR encoder, BIP-329 labels, encrypted vaults, Taproot vault policies |
| [`rustywallet-keys`](./crates/rustywallet-keys) | `0.2.0` | `keys` | Zeroizing `PrivateKey`, `PublicKey`, WIF, constant-time ops |
| [`rustywallet-address`](./crates/rustywallet-address) | `0.4.2` | `address` | P2PKH, P2SH (BIP49 P2SH-P2WPKH), P2WPKH, BIP341-tweaked P2TR, BIP352 Silent Payment, Ethereum |
| [`rustywallet-mnemonic`](./crates/rustywallet-mnemonic) | `0.3.0` | `mnemonic` | BIP39 mnemonics (5 languages, auto-detect, zeroized seeds) |
| [`rustywallet-hd`](./crates/rustywallet-hd) | `0.5.0` | `hd` | BIP32/44/49/84/86 HD wallets, BIP85 deterministic entropy, spec-compliant SLIP-0039 (45/45 vectors) |
| [`rustywallet-signer`](./crates/rustywallet-signer) | `0.3.0` | `signer` | ECDSA (BIP-137, EIP-191, raw) &amp; BIP340 Schnorr signing/verification |
| [`rustywallet-descriptor`](./crates/rustywallet-descriptor) | `0.3.1` | `descriptor` | Output descriptors (BIP380–386) with Taproot trees &amp; exact checksums |
| [`rustywallet-tx`](./crates/rustywallet-tx) | `0.5.1` | `tx` | TX builder, `OsRng`/BnB coin selection, typed/checked fees, RBF, CPFP, batching, SegWit/Taproot/MuSig2/FROST |
| [`rustywallet-psbt`](./crates/rustywallet-psbt) | `0.3.1` | `psbt` | PSBT v0 (BIP174), PSBT v2 (BIP370), Taproot (BIP371) incl. `OP_CHECKSIGADD` &amp; hashlocks, MuSig2/FROST |
| [`rustywallet-multisig`](./crates/rustywallet-multisig) | `0.4.1` | `multisig` | M-of-N P2SH/P2WSH (zero-panic scripts), multi-scheme `CoordinatorSession`, CSPRNG Shamir |
| [`rustywallet-coinjoin`](./crates/rustywallet-coinjoin) | `0.4.0` | `coinjoin` | Local verified P2WPKH/P2TR CoinJoin sessions, salted CT commitments &amp; BIP78 PayJoin PSBT logic (no network transport) |
| [`rustywallet-taproot`](./crates/rustywallet-taproot) | `0.2.1` | `taproot` | BIP340 Schnorr, BIP341 key/script-path sighash, MAST `TapTree`, control blocks |
| [`rustywallet-musig`](./crates/rustywallet-musig) | `0.2.0` | `musig` | BIP327 MuSig2 key aggregation, Taproot tweaks, partial-sig verify, adaptors |
| [`rustywallet-frost`](./crates/rustywallet-frost) | `0.2.0` | `frost` | T-of-N FROST threshold Schnorr, Pedersen DKG w/ PoK, blame, Taproot tweak |
| [`rustywallet-silent`](./crates/rustywallet-silent) | `0.2.0` | `silent` | BIP352 Silent Payments address encoding, sender, scanner, scan-key labels |
| [`rustywallet-lightning`](./crates/rustywallet-lightning) | `0.3.1` | `lightning` | BOLT11 invoice decode/sign/verify, BOLT12 offers (incl. TLV 12/16 blinded paths), channel/node/preimage tools |
| [`rustywallet-electrum`](./crates/rustywallet-electrum) | `0.5.0` | `electrum` | Async Electrum client (`rustls`, cert pinning, pooling, demultiplexed push subscriptions, BIP352 scanner w/ `BlockTxSource`) |
| [`rustywallet-mempool`](./crates/rustywallet-mempool) | `0.4.0` | `mempool` | Async Mempool.space REST &amp; `rustls` WebSocket client (Mainnet, Testnet, Testnet4, Signet) |
| [`rustywallet-checker`](./crates/rustywallet-checker) | `0.3.1` | `checker` | Multi-provider Bitcoin &amp; Ethereum balance checker (API + Electrum) |
| [`rustywallet-recovery`](./crates/rustywallet-recovery) | `0.3.1` | `recovery` | Parallel HD (BIP44/49/84/86) &amp; descriptor wallet recovery scanner with gap limit |
| [`rustywallet-batch`](./crates/rustywallet-batch) | `0.4.1` | `batch` | CSPRNG batch keygen &amp; EC `P += G` + Montgomery batch-inversion keypair/address gen (`0o600`/symlink-safe files) |
| [`rustywallet-vanity`](./crates/rustywallet-vanity) | `0.4.1` | `vanity` | Multi-threaded P2PKH, P2WPKH, P2TR &amp; Ethereum vanity search + regex &amp; local work-unit helpers (`ZeroizeOnDrop`) |
| [`rustywallet-bloom`](./crates/rustywallet-bloom) | `0.3.0` | `bloom` | Fast `BloomFilter`, 64B cache-line `BlockedBloomFilter`, &amp; `CountingBloomFilter` |
| [`rustywallet-import`](./crates/rustywallet-import) | `0.3.1` | `import` | Auto-detect WIF, hex, mini-key, BIP38, mnemonic, descriptor, Sparrow/Electrum/Core |
| [`rustywallet-export`](./crates/rustywallet-export) | `0.3.0` | `export` | Export WIF, hex, JSON, CSV, BIP38, paper wallet, BIP21, descriptors &amp; PSBTs |

---

## Documentation & Resources

- **Live Web Playground:** [nirvagold.github.io/rustywallet](https://nirvagold.github.io/rustywallet/) (100% client-side Rust/WASM — zero backend)
- **Guides & Reference:** [`docs/`](./docs/README.md) — [Installation](./docs/getting-started/installation.md) · [Quick Start](./docs/getting-started/quick-start.md) · [Choosing Crates](./docs/getting-started/choosing-crates.md) · [AI Agent MCP Server](./docs/guides/mcp-server.md) · [Air-Gap & Taproot Vaults](./docs/guides/airgap-vaults.md) · [Taproot, MuSig2 & FROST](./docs/guides/taproot-musig-frost.md) · [CLI Guide](./docs/guides/cli.md) · [Security Best Practices](./docs/advanced/security.md)
- **Live Proofs & Examples:** [`examples/README.md`](./examples/README.md) — 9 runnable workspace demos &amp; Bitcoin Core `-regtest` suite
- **API Docs:** [docs.rs/rustywallet](https://docs.rs/rustywallet)
- **Roadmap & Changelog:** [`ROADMAP.md`](./ROADMAP.md) · [`CHANGELOG.md`](./CHANGELOG.md)

## Security & Contributing

- **Security:** Private keys, seeds, mnemonics, and signing nonces are zeroized on drop and redacted in `Debug`. See [`SECURITY.md`](./SECURITY.md) for responsible disclosure, threat model, and third-party audit status.
- **Contributing:** PRs, BIP test vectors, benchmarks, and docs improvements are welcome — see [`CONTRIBUTING.md`](./CONTRIBUTING.md).

## License

Licensed under the [MIT License](./LICENSE).
