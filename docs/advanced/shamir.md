# Shamir Secret Sharing (GF(256) & SLIP39)

`rustywallet` provides two threshold backup implementations:

1. **Raw 32-Byte Secret Splitting (`rustywallet-multisig::shamir`)** — GF(256) Lagrange interpolation using OS CSPRNG (`OsRng`) for private keys and 32-byte secrets.
2. **SLIP39 Mnemonic Shares (`rustywallet-hd::Slip39`)** — Single-group and multi-group Shamir sharing for arbitrary-length master secrets/seeds.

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

## 2. SLIP39 Single-Group & Multi-Group (`rustywallet-hd`)

Use `Slip39` when splitting seeds or secrets of variable length, or `Slip39MultiGroup` for hierarchical policies (e.g., 2 of 3 groups, where each group has its own member threshold):

```rust
use rustywallet_hd::{GroupConfig, Slip39, Slip39MultiGroup};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let master_secret = [0x42u8; 16];

    // Single-group 3-of-5
    let slip39 = Slip39::new(3, 5)?;
    let shares = slip39.split(&master_secret)?;
    let recovered = Slip39::combine(&shares[0..3])?;
    assert_eq!(recovered, master_secret);

    // Multi-group: require 2 of 2 groups (Group A: 2-of-3, Group B: 1-of-2)
    let multi = Slip39MultiGroup::new(
        2,
        vec![GroupConfig::new(2, 3)?, GroupConfig::new(1, 2)?],
    )?;
    let grouped = multi.split(&master_secret)?;
    let mut selected = Vec::new();
    selected.extend_from_slice(&grouped[0][0..2]);
    selected.push(grouped[1][0].clone());
    assert_eq!(Slip39MultiGroup::combine(&selected)?, master_secret);

    Ok(())
}
```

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
