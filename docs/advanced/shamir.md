# Shamir Secret Sharing (GF(256) & SLIP39)

`rustywallet` provides two threshold backup implementations:

1. **Raw 32-Byte Secret Splitting (`rustywallet-multisig::shamir`)** — GF(256) Lagrange interpolation using OS CSPRNG (`OsRng`) for private keys and 32-byte secrets.
2. **SLIP-0039 Mnemonic Shares (`rustywallet-hd::Slip39`)** — Spec-compliant SatoshiLabs SLIP-0039 (official 1024-word wordlist, RS1024 checksums, 4-round PBKDF2-HMAC-SHA256 Feistel passphrase encryption, verified against all 45 official Trezor test vectors) supporting single-group and multi-group policies.

Both implementations zeroize intermediate polynomial coefficients and secret buffers on drop and redact `Debug` output.

---

## 1. Splitting a 32-Byte Private Key (`rustywallet-multisig`)

```rust
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_multisig::{combine_shares, split_secret, ShamirShare};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let private_key = PrivateKey::random();
    let secret: [u8; 32] = private_key.to_bytes();

    // Split into 5 shares, requiring any 3 to reconstruct (OsRng polynomial)
    let shares: Vec<ShamirShare> = split_secret(&secret, 3, 5)?;
    assert_eq!(shares.len(), 5);

    // Serialize shares to hex for geographically separate storage
    let hex_shares: Vec<String> = shares.iter().map(ShamirShare::to_hex).collect();

    // Later: parse any 3 shares back and recover the original private key
    let subset = vec![
        ShamirShare::from_hex(&hex_shares[0])?,
        ShamirShare::from_hex(&hex_shares[2])?,
        ShamirShare::from_hex(&hex_shares[4])?,
    ];
    let recovered_bytes = combine_shares(&subset)?;
    let recovered_key = PrivateKey::from_bytes(recovered_bytes)?;
    assert_eq!(private_key, recovered_key);

    Ok(())
}
```

### Share Metadata

```rust
let share = &shares[0];
println!(
    "Share index={} threshold={} total={}",
    share.index, share.threshold, share.total
);
```

---

## 2. SLIP-0039 Single-Group & Multi-Group (`rustywallet-hd`)

Use `Slip39` when splitting even-length master secrets (`16..=1248` bytes, e.g. 128-bit or 256-bit seeds) into Trezor-compatible SLIP-0039 mnemonics, or `Slip39MultiGroup` for hierarchical policies. Note that real SLIP-0039 forbids `1-of-N` member thresholds for `N > 1` (use `1-of-1` for a single-share group) and returns `Zeroizing<Vec<u8>>` from `combine`/`combine_mnemonics`:

```rust
use rustywallet_hd::{GroupConfig, Slip39, Slip39MultiGroup};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let master_secret = [0x42u8; 16];

    // Single-group 3-of-5 SLIP-0039 mnemonics with optional printable-ASCII passphrase
    let slip39 = Slip39::new(3, 5)?;
    let mnemonics = slip39.split_to_mnemonics(&master_secret, "TREZOR")?;
    let recovered = Slip39::combine_mnemonics(&mnemonics[0..3], "TREZOR")?;
    assert_eq!(recovered.as_slice(), &master_secret);

    // Raw Slip39Share objects also round-trip directly
    let shares = slip39.split(&master_secret)?;
    let recovered_raw = Slip39::combine(&shares[0..3])?;
    assert_eq!(recovered_raw.as_slice(), &master_secret);

    // Multi-group: require 2 of 2 groups (Group A: 2-of-3, Group B: 1-of-1)
    let multi = Slip39MultiGroup::new(
        2,
        vec![GroupConfig::new(2, 3)?, GroupConfig::new(1, 1)?],
    )?;
    let grouped = multi.split_to_mnemonics(&master_secret, "")?;
    let selected = vec![
        grouped[0][0].as_str(),
        grouped[0][1].as_str(),
        grouped[1][0].as_str(),
    ];
    let recovered_multi = Slip39MultiGroup::combine_mnemonics(&selected, "")?;
    assert_eq!(recovered_multi.as_slice(), &master_secret);

    Ok(())
}
```

> **Migration note:** Pre-`0.5.0` shares used a legacy non-SLIP-0039 format and must be recovered using the deprecated `rustywallet_hd::shamir_legacy` module.

---

## Shamir vs. On-Chain Multisig vs. FROST

| Property | Shamir / SLIP39 | ECDSA Multisig (`P2WSH`) | FROST (`P2TR`) |
| --- | --- | --- | --- |
| On-chain footprint | Single-sig | Multiple pubkeys + sigs | Single 64B Schnorr sig |
| Key reconstructed during use? | **Yes** (single point of failure when recovering) | No | No |
| Offline cold-backup friendly? | Yes | Requires coordinator/PSBT | 2-round signing |
| Best use case | Offline seed backup & inheritance | Transparent corporate custody | Private, compact threshold custody |

## Security Best Practices

1. **Test recovery before funding** — Reconstruct the secret on an offline machine and verify the derived address matches.
2. **Never store threshold shares together** — Distribute geographically and across independent custodians.
3. **Prefer FROST or Multisig for active spending** so keys are never reassembled on a single online device.
