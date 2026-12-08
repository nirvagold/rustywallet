# Air-Gapped Custody, BBQr QR, BIP-329 & Taproot Vaults (`rustywallet-airgap`)

`rustywallet-airgap` brings hardware-wallet-grade air-gapped workflows to the `rustywallet` ecosystem — 100% offline, synchronous, zero `tokio`, and zero external QR/crypto dependencies beyond the existing audited workspace stack.

It covers five tightly integrated building blocks (available as Rust library APIs via `rustywallet = { version = "0.4", features = ["airgap"] }` or `rustywallet-airgap = "0.1"`, and directly from the terminal via `rustywallet qr|labels|vault|policy`):

1. **Official Coinkite/Coldcard BBQr Protocol (`bbqr`)** — animated multi-frame QR splitting & out-of-order reassembly for PSBTs, raw TXs, JSON, UTF-8, Binary, and CBOR.
2. **Pure-Rust ISO/IEC 18004 QR Code Encoder (`qr`)** — Versions `1..=15`, Alphanumeric & Byte modes, ECC `L`/`M`, GF(256) Reed-Solomon, 8-mask penalty scoring, crisp Unicode half-block terminal art, and vector SVG export.
3. **Official BIP-329 Wallet Labels (`bip329`)** — strict JSONL parsing, validation, deduplicating merge (`LabelStore`), and canonical export across all 6 record types (`tx`, `addr`, `pubkey`, `input`, `output`, `xpub`).
4. **Authenticated Encrypted Local Vault (`vault`)** — `scrypt` KDF (256 MiB DoS cap) + HKDF-SHA256 domain-separated keys + RFC 8439 ChaCha20 + Encrypt-then-MAC `HMAC-SHA256` verified in constant time (`subtle`), `ZeroizeOnDrop`, redacted `Debug`, and atomic `0600` file persistence.
5. **Taproot Vault Policy Compiler (`policy`)** — compiles **Inheritance**, **Social Recovery** (BIP-342 `OP_CHECKSIGADD`), and 2-leaf **HTLC** custody templates into real BIP-341 MAST `TapTree`s, `ControlBlock`s, and P2TR Bech32m addresses — cross-validated byte-for-byte against `bitcoin 0.32`.

---

## 1. BBQr Animated QR Codes + Terminal / SVG Rendering

BBQr (`B$<enc><type><total_base36_2><index_base36_2><payload>`) is the open air-gapped QR protocol supported by Coldcard Q, Sparrow Wallet, SeedSigner, and Nunchuk.

### CLI Usage

```bash
# Split a PSBT into Coldcard BBQr Base32 frames and render Unicode QR codes in the terminal
rustywallet qr encode "cHNidP8..." --file-type psbt --encoding base32 --max-version 12

# Export vector SVGs for every BBQr frame (frame-00.svg, frame-01.svg, ...)
rustywallet qr encode --file unsigned.psbt --file-type psbt --svg-dir ./qr-frames

# Pipe raw BBQr frames (even out of order or with duplicates) back into `qr decode`
rustywallet qr encode "Hello air-gapped Bitcoin" --frames-only \
  | rustywallet qr decode - --json
```

### Rust API

```rust
use rustywallet::prelude::*;

let psbt_bytes = b"psbt\xff\x01\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
let frames = split_bbqr(
    psbt_bytes,
    BbqrFileType::Psbt,
    BbqrEncoding::Base32,
    SplitOptions::with_max_chunk_chars(24),
)?;

// Render each BBQr frame as a crisp terminal Unicode QR or vector SVG
let qr = QrCode::encode_str(&frames[0], EcLevel::Low)?;
println!("{}", qr.render_unicode());
let _svg = qr.render_svg();

// Reassemble frames arriving out of order
let mut joiner = BbqrJoiner::new();
for frame in frames.iter().rev() {
    joiner.add_part(frame)?;
}
let decoded = joiner.finish()?;
assert_eq!(decoded.data, psbt_bytes);
```

---

## 2. BIP-329 Wallet Labels (JSONL)

Standardized wallet metadata exchange across Bitcoin Core, Sparrow, Electrum, Nunchuk, and Coldcard. Enforces strict BIP-329 invariants (non-empty `ref`, `spendable` strictly restricted to `output` records, finite currency maps).

### CLI Usage

```bash
# Strictly validate a BIP-329 JSONL file (exits 0 if valid, 1 if invalid)
rustywallet labels validate wallet-labels.jsonl --json

# Merge & deduplicate multiple BIP-329 files into one canonical JSONL file
rustywallet labels import sparrow.jsonl coldcard.jsonl --output merged.jsonl

# Filter and export labels from a JSONL file or directly from an encrypted vault
rustywallet labels export merged.jsonl --type output
RUSTYWALLET_PASSWORD="my-passphrase" rustywallet labels export --vault treasury.vault.json
```

### Rust API

```rust
use rustywallet::prelude::*;

let mut store = LabelStore::new();
store.insert(
    LabelRecord::new(RecordType::Output, "deadbeef:0")
        .with_label("Cold Vault UTXO")
        .with_spendable(true),
)?;

let jsonl = store.to_jsonl()?;
let reloaded = LabelStore::from_jsonl(&jsonl)?;
assert_eq!(reloaded.len(), 1);
```

---

## 3. Authenticated Encrypted Local Vault

Stores descriptors, watch-only xpubs, BIP-329 labels, metadata, and optional encrypted secrets inside a versioned JSON envelope (`format_version: 1`):

- **KDF:** `scrypt` (`N=2^15, r=8, p=1` default, 32 MiB RAM; strict `256 MiB` DoS cap on untrusted vault files) + fresh 32-byte `OsRng` salt
- **Subkeys:** HKDF-SHA256 domain-separated 256-bit `enc_key` and `mac_key`
- **Cipher + MAC:** IETF RFC 8439 ChaCha20 + Encrypt-then-MAC `HMAC-SHA256` verified via `subtle::ConstantTimeEq` **before** decryption
- **Hygiene:** `Zeroizing` key/plaintext buffers, `ZeroizeOnDrop` on `VaultPayload`, redacted `Debug`, and atomic `0600` temp-file + `fsync` + `rename` saves

### CLI Usage

```bash
# Initialize an encrypted local vault (reads password from stdin or RUSTYWALLET_PASSWORD)
echo "strong-passphrase" | rustywallet vault init ./treasury.vault.json \
  --name "Coldcard Treasury" \
  --network mainnet \
  --descriptor "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)" \
  --password -

# Inspect encrypted envelope metadata without unlocking
rustywallet vault show ./treasury.vault.json --json

# Add a BIP-329 label (re-seals with fresh random salt & nonce)
RUSTYWALLET_PASSWORD="strong-passphrase" rustywallet vault add-label ./treasury.vault.json \
  --type output --ref "deadbeef:0" --label "Long-Term Hold" --spendable true

# Authenticate (HMAC-SHA256) and inspect decrypted vault contents
RUSTYWALLET_PASSWORD="strong-passphrase" rustywallet vault unlock ./treasury.vault.json --json
```

### Rust API

```rust
use rustywallet::prelude::*;

let mut payload = VaultPayload::new("Coldcard Treasury", "mainnet");
payload.add_descriptor("tr([d34db33f/86'/0'/0']xpub.../0/*)");
payload.insert_secret("passphrase_hint", "safe deposit box #42");

let vault = EncryptedVault::seal_default(&payload, "strong-passphrase")?;
vault.save_to_file("./treasury.vault.json")?;

let opened = EncryptedVault::load_from_file("./treasury.vault.json")?
    .open("strong-passphrase")?;
assert_eq!(opened.name, "Coldcard Treasury");
```

---

## 4. Taproot Vault Policy Compiler (BIP-341 / BIP-342 MAST)

Compile high-level Bitcoin custody policies directly into consensus-verified Taproot outputs, MAST `TapTree`s, TapLeaf hashes, and script-path `ControlBlock`s (all cross-validated byte-for-byte against `bitcoin 0.32`):

| Policy Template | Key-Path Spend | Script-Path MAST Leaves |
| --- | --- | --- |
| **Inheritance** | Owner immediate Schnorr key-path | `<csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <heir> OP_CHECKSIG` |
| **Social Recovery** | Owner immediate Schnorr key-path | `<csv_blocks> OP_CSV OP_DROP <g0> OP_CHECKSIG <g1> OP_CHECKSIGADD ... <M> OP_NUMEQUAL` |
| **HTLC** | Cooperative internal key or BIP-341 unspendable `NUMS` point `H` | Leaf 0 (`htlc_claim`): `OP_SHA256 <hash> OP_EQUALVERIFY <receiver> OP_CHECKSIG`<br/>Leaf 1 (`htlc_refund`): `<csv_blocks> OP_CSV OP_DROP <refund> OP_CHECKSIG` |

### CLI Usage

```bash
# 1. Inheritance vault: owner spends anytime; heir can claim after ~1 year (52,560 blocks)
rustywallet policy inheritance \
  --owner 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 \
  --heir  c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5 \
  --csv-blocks 52560 --network mainnet --qr

# 2. Social Recovery vault: 2-of-3 BIP-342 OP_CHECKSIGADD guardians after 30 days (4,320 blocks)
rustywallet policy social-recovery \
  --owner 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 \
  --guardian c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5 \
  --guardian f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9 \
  --threshold 2 --csv-blocks 4320 --network testnet --json

# 3. 2-Leaf Taproot HTLC (defaults to BIP-341 provably unspendable NUMS internal key)
rustywallet policy htlc \
  --receiver c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5 \
  --refund   79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 \
  --payment-hash 4242424242424242424242424242424242424242424242424242424242424242 \
  --csv-blocks 144 --network regtest --json
```

### Rust API

```rust
use rustywallet::airgap::policy::{nums_internal_key, VaultPolicy};
use rustywallet::airgap::{TaprootNetwork, XOnlyPublicKey};
use std::str::FromStr;

let owner = XOnlyPublicKey::from_str(
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
)?;
let heir = XOnlyPublicKey::from_str(
    "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
)?;

let compiled = VaultPolicy::inheritance(owner, heir, 52_560)?.compile()?;
let p2tr_addr = compiled.address(TaprootNetwork::Mainnet)?;
assert!(p2tr_addr.starts_with("bc1p"));
assert!(compiled.verify_all_control_blocks()?);

// 2-leaf HTLC with unspendable NUMS internal key
let htlc = VaultPolicy::htlc(nums_internal_key(), heir, [0x42; 32], owner, 144)?.compile()?;
assert_eq!(htlc.leaves().len(), 2);
```

See also: [Bitcoin AI Agent MCP Server](./mcp-server.md) · [Taproot, MuSig2 & FROST](./taproot-musig-frost.md) · [CLI Guide](./cli.md).
