# rustywallet-airgap

Hardware-wallet-grade air-gapped Bitcoin custody workflows for the [`rustywallet`](https://github.com/nirvagold/rustywallet) ecosystem.

## Features

- **Official BBQr Protocol (`bbqr`)**: Coldcard/Sparrow/SeedSigner-compatible animated QR framing (`B$<enc><type><total_base36_2><index_base36_2>`), RFC 4648 unpadded Base32 & uppercase Hex codecs, PSBT splitting, and out-of-order stateful `BbqrJoiner`.
- **Pure-Rust ISO/IEC 18004 QR Encoder (`qr`)**: Zero-external-dependency QR Code matrix generator (Versions `1..=15`, Alphanumeric & Byte modes, ECC `L`/`M`, GF(256) Reed-Solomon, all 8 masks with N1–N4 penalty scoring), crisp Unicode half-block terminal renderer (`▀`/`▄`/`█`/` `), and vector SVG export.
- **Official BIP-329 Wallet Labels (`bip329`)**: Strict JSONL parser/exporter, all 6 record types (`tx`, `addr`, `pubkey`, `input`, `output`, `xpub`), full extended fields (`heights`, `time`, `fee`, `value`, `rate`, `keypath`, `fmv`), zero-panic validation, and deduplicating `LabelStore`.
- **Authenticated Encrypted Local Vault (`vault`)**: `scrypt` KDF + HKDF-SHA256 domain-separated subkeys + IETF RFC 8439 ChaCha20 + Encrypt-then-MAC `HMAC-SHA256` verified in constant time (`subtle`), `ZeroizeOnDrop` key/plaintext hygiene, redacted `Debug`, and atomic `0600` file persistence.
- **Taproot Vault Policy Compiler (`policy`)**: Compiles high-level custody policies (`Inheritance`, `SocialRecovery` using BIP342 `OP_CHECKSIGADD`, and 2-leaf `Htlc`) into real BIP341/BIP342 MAST `TapTree`s, `ControlBlock`s, and P2TR Bech32m addresses — cross-validated byte-for-byte against `bitcoin 0.32`.

## Quick Start

### 1. BBQr Animated QR + Terminal Rendering

```rust
use rustywallet_airgap::bbqr::{split_bbqr, BbqrJoiner, Encoding, FileType, SplitOptions};
use rustywallet_airgap::qr::{EcLevel, QrCode};

let psbt_bytes = b"psbt\xff\x01\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
let frames = split_bbqr(
    psbt_bytes,
    FileType::Psbt,
    Encoding::Base32,
    SplitOptions::with_max_chunk_chars(24),
)?;

// Render each BBQr frame as a scannable Unicode QR code (or SVG)
let qr = QrCode::encode_str(&frames[0], EcLevel::Low)?;
let _terminal_qr = qr.render_unicode();
let _svg_qr = qr.render_svg();

// Reassemble frames arriving out of order
let mut joiner = BbqrJoiner::new();
for frame in frames.iter().rev() {
    joiner.add_part(frame)?;
}
let decoded = joiner.finish()?;
assert_eq!(decoded.data, psbt_bytes);
# Ok::<(), rustywallet_airgap::AirgapError>(())
```

### 2. BIP-329 Wallet Labels

```rust
use rustywallet_airgap::bip329::{LabelRecord, LabelStore, RecordType};

let mut store = LabelStore::new();
store.insert(
    LabelRecord::new(RecordType::Output, "deadbeef:0")
        .with_label("Cold Vault UTXO")
        .with_spendable(true),
)?;

let jsonl = store.to_jsonl()?;
let reloaded = LabelStore::from_jsonl(&jsonl)?;
assert_eq!(reloaded.len(), 1);
# Ok::<(), rustywallet_airgap::AirgapError>(())
```

### 3. Authenticated Encrypted Local Vault

```rust
use rustywallet_airgap::vault::{EncryptedVault, KdfParams, VaultPayload};

let mut payload = VaultPayload::new("Coldcard Treasury", "mainnet");
payload.add_descriptor("tr([d34db33f/86'/0'/0']xpub.../0/*)");
payload.insert_secret("passphrase_hint", "safe deposit box #42");

// Use KdfParams::strong() in production (or EncryptedVault::seal_default)
let vault = EncryptedVault::seal(&payload, "strong-passphrase", KdfParams::fast_for_testing())?;
let json = vault.to_json()?;

let opened = EncryptedVault::from_json(&json)?.open("strong-passphrase")?;
assert_eq!(opened.name, "Coldcard Treasury");
# Ok::<(), rustywallet_airgap::AirgapError>(())
```

### 4. Taproot Vault Policy Compiler (BIP341 / BIP342)

```rust
use rustywallet_airgap::policy::{nums_internal_key, VaultPolicy};
use rustywallet_airgap::{TaprootNetwork, XOnlyPublicKey};
use std::str::FromStr;

let owner = XOnlyPublicKey::from_str(
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
)?;
let heir = XOnlyPublicKey::from_str(
    "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
)?;

// Inheritance vault: owner key-path immediate, heir script-path after ~1 year (52,560 blocks)
let inheritance = VaultPolicy::inheritance(owner, heir, 52_560)?.compile()?;
let p2tr_addr = inheritance.address(TaprootNetwork::Mainnet)?;
assert!(p2tr_addr.starts_with("bc1p"));
assert!(inheritance.verify_all_control_blocks()?);

// 2-leaf HTLC vault with unspendable NUMS internal key
let htlc = VaultPolicy::htlc(nums_internal_key(), heir, [0x42; 32], owner, 144)?.compile()?;
assert_eq!(htlc.leaves().len(), 2);
assert!(htlc.verify_all_control_blocks()?);
# Ok::<(), rustywallet_airgap::AirgapError>(())
```

## License

MIT — see the repository root [`LICENSE`](../../LICENSE).
