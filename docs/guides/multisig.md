# Multi-Signature Wallets Guide

`rustywallet-multisig` supports:
- Classic **M-of-N ECDSA multisig** (`P2SH`, `P2WSH`, `P2SH-P2WSH`) with BIP67 deterministic key sorting and spec-compliant Bitcoin legacy P2SH sighash
- **BIP327 MuSig2** and **T-of-N FROST** Taproot multisig (with proper BIP341 `TapTweak`)
- **Transport-agnostic `CoordinatorSession` protocol** (`ECDSA`, `MuSig2`, `FROST`) with JSON wire messages and immediate malicious-signer blame
- **CSPRNG Shamir Secret Sharing** (`split_secret` / `combine_shares` backed by `OsRng`)

## 1. Create an M-of-N Multisig Wallet

```rust
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_multisig::prelude::*;

let key1 = PrivateKey::random();
let key2 = PrivateKey::random();
let key3 = PrivateKey::random();

// Keys are automatically sorted lexicographically (BIP67)
let pubkeys = vec![
    key1.public_key().to_compressed(),
    key2.public_key().to_compressed(),
    key3.public_key().to_compressed(),
];

let wallet = MultisigWallet::from_pubkeys(2, pubkeys, Network::Mainnet)?;
println!("Config    : {}", wallet.config.description()); // "2-of-3"
println!("P2SH      : {}", wallet.address_p2sh);         // 3...
println!("P2WSH     : {}", wallet.address_p2wsh);        // bc1q... (recommended)
println!("P2SH-P2WSH: {}", wallet.address_p2sh_p2wsh);   // 3...
```

## 2. Sign & Combine ECDSA Signatures

```rust
use rustywallet_multisig::signer::{
    sighash_type, sign_p2sh_multisig, try_compute_p2sh_sighash, verify_partial_signature,
};
use rustywallet_multisig::combiner::combine_signatures;

// Compute real Bitcoin legacy sighash from serialized unsigned transaction bytes
let sighash = try_compute_p2sh_sighash(&raw_tx_bytes, 0, &wallet.redeem_script, sighash_type::ALL)?;

let sig1 = sign_p2sh_multisig(&sighash, &key1, &wallet)?;
let sig2 = sign_p2sh_multisig(&sighash, &key2, &wallet)?;
assert!(verify_partial_signature(&sighash, &sig1));
assert!(verify_partial_signature(&sighash, &sig2));

let combined = combine_signatures(&[sig1, sig2], &wallet)?;
let _script_sig = combined.build_script_sig(); // For P2SH
let _witness = combined.build_witness();       // For P2WSH
```

## 3. Multi-Party Coordinator Protocol (`CoordinatorSession`)

For networked or air-gapped signing over HTTP, WebSockets, Nostr, Tor, or QR codes, use `CoordinatorSession` with JSON-serializable `CoordinatorMessage` envelopes:

```rust
use rustywallet_multisig::coordinator::{
    CoordinatorMessage, CoordinatorSession, EcdsaScriptType, FinalizedResult,
};

let now = 1_700_000_000u64;
let mut session = CoordinatorSession::new_ecdsa(
    wallet.clone(),
    EcdsaScriptType::P2wsh,
    sighash,
    now,
    Some(300), // 5-minute TTL
);

// Send proposal envelope as JSON
let proposal_json = session.proposal_message().to_json()?;

// Receive partial signatures (corrupted sigs immediately return MultisigError::MaliciousSigner)
for sig in [&sig1, &sig2] {
    let env = CoordinatorMessage::PartialSignature {
        session_id: session.id(),
        signer_id: sig.key_index as u32,
        signature_hex: hex::encode(&sig.signature),
    };
    session.handle_message(&CoordinatorMessage::from_json(&env.to_json()?)?, now + 1)?;
}

let (result, finalized_envelope) = session.finalize(now + 2)?;
if let FinalizedResult::Ecdsa { witness: Some(w), .. } = result {
    println!("Finalized P2WSH witness with {} stack items", w.len());
}
let _ = (proposal_json, finalized_envelope);
```

See [Taproot, MuSig2 & FROST](./taproot-musig-frost.md) for MuSig2 (`CoordinatorSession::new_musig2`) and FROST (`CoordinatorSession::new_frost`) coordinator examples.

## 4. Shamir Secret Sharing (`rustywallet-multisig::shamir`)

Split any 32-byte secret (such as a private key) into `N` shares requiring any `M` shares to reconstruct, using OS CSPRNG (`OsRng`) polynomial coefficients:

```rust
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_multisig::{combine_shares, split_secret, ShamirShare};

let key = PrivateKey::random();
let secret: [u8; 32] = key.to_bytes();

// 3-of-5 split
let shares = split_secret(&secret, 3, 5)?;
let hex_share = shares[0].to_hex();
let restored_share = ShamirShare::from_hex(&hex_share)?;

// Reconstruct from any 3 shares
let recovered = combine_shares(&[
    restored_share,
    shares[2].clone(),
    shares[4].clone(),
])?;
assert_eq!(recovered, secret);
```

## Next Steps

- [Taproot, MuSig2 & FROST](./taproot-musig-frost.md)
- [Shamir Secret Sharing (GF(256) & SLIP39)](../advanced/shamir.md)
- [Security Best Practices](../advanced/security.md)
