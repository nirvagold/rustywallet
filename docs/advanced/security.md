# Security Best Practices

This guide summarizes `rustywallet`'s built-in security hardening and the operational practices required when building Bitcoin software.

> **Audit Transparency:** `rustywallet` has **not yet undergone a formal third-party cryptographic security audit**. See [`SECURITY.md`](../../SECURITY.md) for scope, responsible disclosure, and verification details.

---

## 1. Memory Zeroization, Redaction & Constant-Time Ops

- `PrivateKey` (`rustywallet-keys`) stores its 32-byte scalar in `Zeroizing<[u8; 32]>`, redacts `Debug` as `PrivateKey(****)`, and implements constant-time `PartialEq` via `subtle::ConstantTimeEq`.
- `Mnemonic`, `Seed`, `ExtendedPrivateKey`, `SecretNonce` (`musig`), FROST shares/polynomials, `SilentPaymentScanKey`, `DetectedPayment`, `NodeIdentity`, `PaymentPreimage`, and Shamir buffers all zeroize secret material on drop.
- `SecretNonce` in `rustywallet-musig` is intentionally **not `Clone`** and is wiped on first use to prevent catastrophic MuSig2 nonce reuse.

```rust
use rustywallet_keys::prelude::PrivateKey;

let k1 = PrivateKey::random();
let k2 = PrivateKey::random();

// Safe: Debug is redacted
assert_eq!(format!("{:?}", k1), "PrivateKey(****)");

// Safe: PartialEq uses constant-time comparison
let _same = k1 == k2;

// Avoid: never log .to_hex(), .to_wif(...), or .to_bytes()
```

## 2. Entropy & Signing Hygiene

- Always use `PrivateKey::random()` / `Mnemonic::generate(WordCount::Words24)` / `Wallet::generate(...)`, which draw from the OS CSPRNG (`OsRng`).
- In multi-party signing (`rustywallet-musig`, `rustywallet-frost`, `rustywallet-multisig::coordinator`), **never serialize or replay a secret signing nonce** across two sessions or after a crash.
- Always run `CoordinatorSession` (or call `verify_partial_signature` / `verify_signature_share`) so forged partial signatures are caught and blamed before final aggregation.

## 3. Network & TLS Security (`rustywallet-electrum` & `rustywallet-mempool`)

- `rustywallet-electrum` connects over TLS (`rustls` + `webpki-roots`, excluding leaked eMudhra CA certificates) with 16 MiB bounded response readers and read/write timeouts.
- For high-value setups, pin your own Electrum server's leaf certificate SHA-256 fingerprint using `ElectrumClient::with_pinning(config, pin_store, false)` (strict mode enforces both certificate pin matching and full TLS 1.2/1.3 handshake signature verification).
- Never use `skip_tls_verify: true` in production.

```rust
use rustywallet_electrum::{
    pinning::{CertFingerprint, CertPinStore},
    ClientConfig, ElectrumClient,
};

let mut pins = CertPinStore::new();
pins.add_pin(
    "my-fulcrum.internal",
    CertFingerprint::from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")?,
);
let config = ClientConfig::ssl("my-fulcrum.internal");
let _client = ElectrumClient::with_pinning(config, pins, false).await?;
```

## 4. Input, Address & Transaction Verification

Always validate untrusted addresses, amounts, fees, and change outputs before signing:

```rust
use rustywallet_address::{Address, Network};
use rustywallet_tx::{is_dust, TxBuilder};

fn validate_recipient(addr_str: &str, expected: Network) -> Result<Address, String> {
    let addr = Address::parse(addr_str).map_err(|e| e.to_string())?;
    if addr.network() != expected {
        return Err(format!("wrong network: got {}, expected {}", addr.network(), expected));
    }
    Ok(addr)
}

fn validate_send_amount(sats: u64, is_segwit: bool) -> Result<u64, String> {
    if sats == 0 || is_dust(sats, is_segwit) {
        return Err("amount is zero or below dust threshold".into());
    }
    if sats > 21_000_000 * 100_000_000 {
        return Err("amount exceeds Bitcoin supply".into());
    }
    Ok(sats)
}
```

When using **BIP78 PayJoin** (`PsbtPayJoin`), always call `payjoin.verify_proposal_with_max_fee(&proposal, max_fee)?` before signing the receiver's proposal to prevent output substitution or fee theft.

## 5. CLI Secret Safety

When invoking `rustywallet-cli` in scripts or terminals, never pass private keys, mnemonics, or BIP38 passphrases directly as CLI arguments (they persist in shell history and process tables). Pass `-` to read from `stdin` or use environment variables (`RUSTYWALLET_KEY`, `RUSTYWALLET_MNEMONIC`, `RUSTYWALLET_PASSPHRASE`, `RUSTYWALLET_PASSWORD`):

```bash
export RUSTYWALLET_KEY="..."
rustywallet address derive --key - --type taproot <<< "$RUSTYWALLET_KEY"
```

## Pre-Production Checklist

- [ ] Secrets stored encrypted (`export_bip38` or OS keychain / HSM), never plaintext
- [ ] No private keys, mnemonics, or seeds written to logs or error strings
- [ ] All recipient addresses validated for format, checksum, and expected network
- [ ] Transaction fee rate and change output verified independently before signing
- [ ] Electrum TLS verification enabled (ideally pinned to your own full node / Electrum server)
- [ ] Tested end-to-end on Signet or Testnet4 before handling Mainnet funds
