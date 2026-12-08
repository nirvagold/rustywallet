# rustywallet-wasm

WebAssembly bindings (`wasm-bindgen`) for the [`rustywallet`](https://github.com/nirvagold/rustywallet) Bitcoin developer toolkit. Runs 100% client-side in browsers with zero network calls and zero `unsafe` code (`#![forbid(unsafe_code)]`).

## Features

- **Ephemeral HD Wallet & Watch-Only Explorer** (`generate_wallet`, `derive_xpub`): BIP39 12/24-word generation, BIP84 Native SegWit (`bc1q`), BIP86 Taproot (`bc1p`), BIP44 Legacy (`1...`), account xpubs, and BIP380 descriptors.
- **Address Inspector** (`inspect_address`): Full checksum validation, `scriptPubKey`, payload, and Electrum scripthash for P2PKH, P2SH, P2WPKH, P2WSH, P2TR, BIP352 Silent Payments, and Ethereum EIP-55.
- **Descriptor Inspector** (`inspect_descriptor`): BIP380–386 checksum verification and ranged address/scriptPubKey derivation.
- **Taproot Vault Compiler** (`compile_vault_policy`): Compiles Inheritance, M-of-N `OP_CHECKSIGADD` Social Recovery, and 2-leaf HTLC policies into BIP341 P2TR addresses, MAST merkle roots, disassembled Tapscript leaves, and verified `ControlBlock`s.
- **PSBT & Raw TX Decoders** (`inspect_psbt`, `inspect_tx`): Bounds-checked BIP174/BIP370 PSBT and legacy/SegWit transaction decoding (TXID, WTXID, vsize, weight, RBF, inputs, outputs, fee).
- **Coldcard BBQr Animated QR Studio** (`encode_bbqr_qr`): Splits PSBTs, transactions, JSON, or text into Coldcard/SeedSigner/Sparrow BBQr frames with pure-Rust ISO/IEC 18004 SVG QR codes.
- **Lightning Decoder** (`decode_lightning`): Auto-detects and decodes BOLT11 invoices and BOLT12 offers with a WASM-safe browser clock.

## Building for the Web

Requires the `wasm32-unknown-unknown` target, `wasm-pack`, and `clang` + `llvm-ar` (used by `secp256k1-sys` with its bundled `wasm-sysroot`):

```bash
rustup target add wasm32-unknown-unknown
CC_wasm32_unknown_unknown=clang AR_wasm32_unknown_unknown=llvm-ar \
  wasm-pack build crates/rustywallet-wasm --target web --release --out-dir ../../playground/pkg
```

## JavaScript Usage

```js
import init, {
  inspect_address,
  compile_vault_policy,
  encode_bbqr_qr,
} from "./pkg/rustywallet_wasm.js";

await init();

const addr = JSON.parse(
  inspect_address("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")
);
console.log(addr.address_type, addr.electrum_scripthash);

const bbqr = JSON.parse(
  encode_bbqr_qr("air-gapped bitcoin custody", "U", "2", 10)
);
console.log(bbqr.frame_count, bbqr.frames[0].svg);
```

## Running Native Tests

Every exported binding delegates to a pure-Rust inner function tested natively without a browser:

```bash
cargo test -p rustywallet-wasm
```

## License

MIT
