# Taproot, MuSig2, FROST & Multisig Coordinator Guide

This guide covers `rustywallet`'s modern Bitcoin cryptography stack:

- **Taproot (`rustywallet-taproot`)** — BIP340 Schnorr, BIP341 key/script-path tweaking & sighashes, BIP342 Tapscript MAST trees and control blocks.
- **MuSig2 (`rustywallet-musig`)** — Spec-compliant BIP327 N-of-N Schnorr multisig with Taproot tweaking, partial-signature verification, and adaptor signatures.
- **FROST (`rustywallet-frost`)** — T-of-N threshold Schnorr signatures with Pedersen DKG (including Round 1 Schnorr Proof-of-Knowledge), exact `Z_n` Lagrange interpolation, malicious-participant blame, and Taproot tweaking.
- **Coordinator Protocol (`rustywallet-multisig::coordinator`)** — Transport-agnostic, JSON-serializable multi-party signing session orchestrating ECDSA, MuSig2, and FROST with immediate share verification and blame attribution.

All four crates are verified against official BIP vectors (`BIP340`, `BIP341`, `BIP327`) and cross-validated against `bitcoin 0.32`.

---

## 1. Taproot Key-Path & MAST Script-Path (`rustywallet-taproot`)

```rust
use rustywallet_taproot::{Network, TapTreeBuilder, TaprootOutput, XOnlyPublicKey};
use secp256k1::{Secp256k1, SecretKey};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[0x11; 32])?;
    let (xonly, _) = sk.public_key(&secp).x_only_public_key();
    let internal_key = XOnlyPublicKey::from_inner(xonly);

    // Key-path only output (applies BIP341 TapTweak with no merkle root)
    let key_only = TaprootOutput::key_path_only(internal_key)?;
    let addr = key_only.address(Network::Mainnet)?;
    println!("Key-path P2TR: {}", addr); // bc1p...

    // Script-path MAST tree (BIP341 CompactSize TapLeafHash, depth <= 128)
    let tree = TapTreeBuilder::new()
        .add_leaf(1, vec![0x51]) // OP_1
        .add_leaf(1, vec![0x52]) // OP_2
        .build()?;

    let script_output = TaprootOutput::with_script_tree(internal_key, &tree)?;
    println!("MAST P2TR    : {}", script_output.address(Network::Mainnet)?);
    Ok(())
}
```

For transaction spending, `rustywallet-taproot` provides `compute_taproot_key_path_sighash` and `compute_taproot_script_path_sighash` (supporting all BIP341 sighash flags, `ANYONECANPAY`, and `0x50` annex), while `rustywallet-tx` exposes `sign_p2tr_key_path` and `sign_p2tr_script_path`.

---

## 2. BIP327 MuSig2 (`rustywallet-musig`)

`rustywallet-musig` implements BIP327 with:
- Duplicate-key support and deterministic key sorting
- Chained plain & Taproot tweaks (`KeyAggContext::apply_taproot_tweak`)
- Single-use non-`Clone` `SecretNonce` zeroized on use and drop
- Partial signature verification (`verify_partial_signature`) before aggregation
- Adaptor signatures (`AdaptorSignature`) for atomic swaps and DLCs

```rust
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_musig::prelude::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sk1 = PrivateKey::random();
    let sk2 = PrivateKey::random();
    let pk1 = sk1.public_key().to_compressed();
    let pk2 = sk2.public_key().to_compressed();

    // Aggregate keys and apply BIP341 Taproot key-path tweak
    let mut key_agg = KeyAggContext::new(&[pk1, pk2])?;
    key_agg.apply_taproot_tweak(None)?;
    let msg = [0x42u8; 32];

    // High-level SigningSession
    let mut session = SigningSession::new(key_agg.clone(), msg);

    let mut nonce1 = SecretNonce::generate(&sk1.to_bytes(), &pk1, key_agg.xonly_pubkey(), Some(&msg), None)?;
    let mut nonce2 = SecretNonce::generate(&sk2.to_bytes(), &pk2, key_agg.xonly_pubkey(), Some(&msg), None)?;

    let idx1 = key_agg.index_of(&pk1).unwrap();
    let idx2 = key_agg.index_of(&pk2).unwrap();

    // Round 1: exchange public nonces
    session.add_nonce(idx1, nonce1.public_nonce()?)?;
    session.add_nonce(idx2, nonce2.public_nonce()?)?;

    // Round 2: create & submit partial signatures
    let partial1 = session.sign(&mut nonce1, &sk1.to_bytes(), idx1)?;
    let partial2 = session.sign(&mut nonce2, &sk2.to_bytes(), idx2)?;
    session.add_partial_signature(partial1)?;
    session.add_partial_signature(partial2)?;

    // Aggregate into a standard 64-byte BIP340 Schnorr signature
    let sig = session.aggregate()?;
    assert!(session.verify()?);
    println!("MuSig2 signature: {} bytes", sig.to_bytes().len());
    Ok(())
}
```

> **Critical security rule:** Never reuse a `SecretNonce` across two signing sessions. `rustywallet-musig` enforces this at compile time (`SecretNonce` is not `Clone`) and runtime (marked used and zeroized upon signing).

---

## 3. T-of-N FROST Threshold Signatures (`rustywallet-frost`)

FROST enables any `t` of `n` participants (e.g., 2-of-3 or 3-of-5) to produce a single standard 64-byte BIP340 Schnorr signature without ever reconstructing the private key.

```rust
use rustywallet_frost::prelude::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (threshold, total) = (2, 3);

    // 1. Distributed Key Generation (Pedersen DKG w/ Round 1 Schnorr PoK)
    let mut participants: Vec<DkgParticipant> = (1..=total as u32)
        .map(|i| DkgParticipant::new(Identifier::new(i).unwrap(), threshold, total).unwrap())
        .collect();

    let r1: Vec<_> = participants.iter_mut().map(|p| p.round1().unwrap()).collect();
    for p in &mut participants {
        for pkg in &r1 {
            p.receive_round1(pkg.clone())?;
        }
    }

    let r2: Vec<_> = participants.iter().flat_map(|p| p.round2().unwrap()).collect();
    for pkg in r2 {
        participants[(pkg.receiver.value() - 1) as usize].receive_round2(pkg)?;
    }

    let mut key_packages = Vec::new();
    let mut pub_pkg = None;
    for p in &participants {
        let (kp, pkp) = p.finalize()?;
        key_packages.push(kp);
        pub_pkg = Some(pkp);
    }
    let pkp = pub_pkg.unwrap();

    // 2. Threshold signing with non-contiguous subset {1, 3}
    let subset = [0usize, 2];
    let msg = [0x99u8; 32];

    let mut nonces: Vec<_> = subset
        .iter()
        .map(|&i| SigningNonces::generate(key_packages[i].signing_share()).unwrap())
        .collect();

    let commitments: Vec<_> = subset
        .iter()
        .zip(nonces.iter())
        .map(|(&i, n)| CommitmentShare::new(key_packages[i].identifier(), n.commitments().unwrap()))
        .collect();

    let shares: Vec<_> = subset
        .iter()
        .zip(nonces.iter_mut())
        .map(|(&i, n)| sign(&key_packages[i], n, &commitments, &msg).unwrap())
        .collect();

    // 3. Aggregate (verifies every share and blames malicious signers) & verify
    let sig = aggregate(&commitments, &shares, &pkp, &msg)?;
    assert!(verify(&sig, pkp.group_public_key(), &msg)?);
    Ok(())
}
```

For Taproot P2TR spending, call `tweak_taproot` on the key packages / public key package (or use `FrostMultisig` in `rustywallet-multisig`).

---

## 4. Transport-Agnostic Multisig Coordinator (`rustywallet-multisig::coordinator`)

`CoordinatorSession` manages multi-party signing across **ECDSA** (`P2sh`, `P2wsh`, `P2shP2wsh`), **MuSig2**, and **FROST** over any transport (HTTP, WebSockets, Nostr, Tor, or QR codes) using JSON-serializable `CoordinatorMessage` envelopes:

- Immediate cryptographic verification of every submitted nonce & partial signature
- Instant `MultisigError::MaliciousSigner { signer_id, .. }` blame attribution
- Duplicate submission and cross-session replay rejection
- Configurable Unix-timestamp expiration and explicit abort handling

```rust
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_multisig::coordinator::{
    CoordinatorMessage, CoordinatorSession, FinalizedResult, SessionState,
};
use rustywallet_multisig::musig::MuSigKeyAgg;
use rustywallet_musig::signing::create_partial_signature_with_aggnonce;
use rustywallet_musig::SecretNonce;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sk1 = PrivateKey::random();
    let sk2 = PrivateKey::random();
    let (pk1, pk2) = (sk1.public_key().to_compressed(), sk2.public_key().to_compressed());

    let mut key_agg = MuSigKeyAgg::new(vec![pk1, pk2])?.to_key_agg_context()?;
    key_agg.apply_taproot_tweak(None)?;

    let msg = [0x99u8; 32];
    let now = 1_700_000_000u64;
    let mut session = CoordinatorSession::new_musig2(key_agg.clone(), msg.to_vec(), now, Some(120))?;

    // Broadcast JSON proposal envelope to participants
    let _proposal_json = session.proposal_message().to_json()?;

    let idx1 = key_agg.index_of(&pk1).unwrap();
    let idx2 = key_agg.index_of(&pk2).unwrap();

    // Round 1: Nonce commitments transported as JSON
    let mut sn1 = SecretNonce::generate(&sk1.to_bytes(), &pk1, key_agg.xonly_pubkey(), Some(&msg), None)?;
    let mut sn2 = SecretNonce::generate(&sk2.to_bytes(), &pk2, key_agg.xonly_pubkey(), Some(&msg), None)?;
    for (sid, pn) in [(idx1 as u32, sn1.public_nonce()?), (idx2 as u32, sn2.public_nonce()?)] {
        let env = CoordinatorMessage::NonceCommitment {
            session_id: session.id(),
            signer_id: sid,
            commitment_hex: hex::encode(pn.to_bytes()),
        };
        let wire = env.to_json()?;
        session.handle_message(&CoordinatorMessage::from_json(&wire)?, now + 1)?;
    }
    assert_eq!(session.state(), &SessionState::CollectingSignatures);

    // Round 2: Partial signatures (forged shares immediately return MaliciousSigner)
    let agg_nonce = session.musig2_aggregated_nonce().unwrap().clone();
    let ps1 = create_partial_signature_with_aggnonce(&mut sn1, &sk1.to_bytes(), &key_agg, &agg_nonce, &msg, idx1)?;
    let ps2 = create_partial_signature_with_aggnonce(&mut sn2, &sk2.to_bytes(), &key_agg, &agg_nonce, &msg, idx2)?;
    session.submit_partial_signature(idx1 as u32, &ps1.s, now + 2)?;
    session.submit_partial_signature(idx2 as u32, &ps2.s, now + 2)?;

    // Finalize & broadcast final envelope
    let (FinalizedResult::Schnorr { signature }, _fin_msg) = session.finalize(now + 3)? else {
        unreachable!()
    };
    assert_eq!(signature.len(), 64);
    Ok(())
}
```
