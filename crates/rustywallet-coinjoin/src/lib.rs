//! # rustywallet-coinjoin
//!
//! Offline CoinJoin and PayJoin (BIP78) transaction utilities for rustywallet.
//!
//! This crate provides local tools for building and verifying privacy-enhancing Bitcoin transactions:
//!
//! - **PayJoin (BIP78)**: Local PSBT/proposal construction and anti-theft verification
//! - **CoinJoin**: Multiple users combine transactions with equal outputs and shuffled ordering
//! - **Output Mixing**: Shuffle and equalize outputs for privacy
//! - **Coordinator-less Session State Machine**: Local session coordination with BIP143 (P2WPKH)
//!   and BIP341 (P2TR key-path) signature verification, witness attachment, and salted commitments
//!
//! ## Scope & Limitations
//!
//! **No network transport is included in this crate.** Specifically:
//!
//! - No BIP78 HTTP/HTTPS endpoint client or server is provided.
//! - No Tor/onion routing, P2P peer discovery, or coordinator message-passing network layer is provided.
//! - No Chaumian blind-signature coordinator protocol (such as WabiSabi or ZeroLink) is implemented.
//!
//! Applications must provide their own transport layer (e.g. HTTP over Tor, Nostr, or a custom
//! coordinator channel) to exchange PSBTs, commitments, and verified witnesses between participants.
//!
//! ## Quick Start
//!
//! ### PayJoin (BIP78)
//!
//! ```rust
//! use rustywallet_coinjoin::prelude::*;
//!
//! // Receiver creates PayJoin request
//! let mut receiver = PayJoinReceiver::new(vec![0x00, 0x14], 100_000);
//! receiver.add_utxo(InputRef::from_outpoint([1u8; 32], 0, 50_000));
//!
//! let request = receiver.create_request("cHNidP8...").unwrap();
//! println!("Receiver inputs: {}", request.receiver_inputs.len());
//! ```
//!
//! ### CoinJoin Transaction
//!
//! ```rust
//! use rustywallet_coinjoin::prelude::*;
//!
//! let mut builder = CoinJoinBuilder::new();
//!
//! // Add participants
//! builder.add_participant_simple(
//!     "alice",
//!     vec![InputRef::from_outpoint([1u8; 32], 0, 100_000)],
//!     vec![0x00, 0x14, 0x01],
//! );
//! builder.add_participant_simple(
//!     "bob",
//!     vec![InputRef::from_outpoint([2u8; 32], 0, 100_000)],
//!     vec![0x00, 0x14, 0x02],
//! );
//!
//! builder.set_output_amount(50_000);
//! let tx = builder.build().unwrap();
//!
//! assert!(tx.verify_equal_outputs());
//! ```
//!
//! ### Coordinator-less Session
//!
//! ```rust
//! use rustywallet_coinjoin::prelude::*;
//!
//! // Create session
//! let mut session = CoinJoinSession::new(50_000);
//!
//! // Participants join
//! let alice = Participant::new(
//!     "alice",
//!     vec![InputRef::from_outpoint([1u8; 32], 0, 100_000)],
//!     vec![0x00, 0x14],
//! );
//! session.join(alice).unwrap();
//!
//! let bob = Participant::new(
//!     "bob",
//!     vec![InputRef::from_outpoint([2u8; 32], 0, 100_000)],
//!     vec![0x00, 0x14],
//! );
//! session.join(bob).unwrap();
//!
//! // Build transaction
//! let tx = session.build_transaction().unwrap();
//! ```
//!
//! ## Privacy Considerations
//!
//! - Use equal output amounts to maximize anonymity set
//! - Shuffle inputs and outputs to hide ownership
//! - Avoid unique change amounts that can be linked
//! - Use standard denominations when possible
//!
//! ## Security
//!
//! - Verify all inputs before signing
//! - Check fee calculations
//! - Validate output amounts match expectations
//! - Use commitments to prevent manipulation

pub mod builder;
pub mod coordinator;
pub mod error;
pub mod mixer;
pub mod payjoin;
pub mod prelude;
pub mod psbt_builder;
pub mod psbt_payjoin;
pub mod types;

pub use builder::{CoinJoinBuilder, CoinJoinTransaction};
pub use coordinator::{
    compute_commitment, compute_commitment_with_salt, decode_witness_stack, encode_witness_stack,
    verify_commitment, CoinJoinSession, JoinResponse, ParticipantCommitment, SessionAnnouncement,
    SessionState,
};
pub use error::{CoinJoinError, Result};
pub use mixer::{analyze_privacy, find_best_denomination, OutputMixer, PrivacyAnalysis};
pub use payjoin::{PayJoinProposal, PayJoinReceiver, PayJoinRequest, PayJoinSender};
pub use psbt_builder::{combine_participant_psbts, finalize_coinjoin_psbt, PsbtCoinJoinBuilder};
pub use psbt_payjoin::PsbtPayJoin;
pub use types::{FeeStrategy, InputRef, OutputDef, Participant};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_full_coinjoin_workflow() {
        // Create CoinJoin with 3 participants
        let mut builder = CoinJoinBuilder::new();

        builder.add_participant_simple(
            "alice",
            vec![InputRef::from_outpoint([1u8; 32], 0, 100_000)],
            vec![0x00, 0x14, 0x01],
        );
        builder.add_participant_simple(
            "bob",
            vec![InputRef::from_outpoint([2u8; 32], 0, 100_000)],
            vec![0x00, 0x14, 0x02],
        );
        builder.add_participant_simple(
            "carol",
            vec![InputRef::from_outpoint([3u8; 32], 0, 100_000)],
            vec![0x00, 0x14, 0x03],
        );

        builder.set_output_amount(50_000);
        builder.set_fee_rate(1.0);

        let tx = builder.build().unwrap();

        // Verify
        assert_eq!(tx.participant_count, 3);
        assert_eq!(tx.inputs.len(), 3);
        assert_eq!(tx.outputs.len(), 3);
        assert!(tx.verify_equal_outputs());
        assert_eq!(tx.output_amount, 50_000);

        // Analyze privacy
        let analysis = analyze_privacy(&tx.outputs);
        assert_eq!(analysis.anonymity_set, 3);
        assert!(!analysis.has_change);
    }

    #[test]
    fn test_payjoin_workflow() {
        // Receiver setup
        let mut receiver = PayJoinReceiver::new(vec![0x00, 0x14], 100_000);
        receiver.add_utxo(InputRef::from_outpoint([1u8; 32], 0, 50_000));

        // Create request
        let request = receiver.create_request("cHNidP8...").unwrap();
        assert_eq!(request.receiver_inputs.len(), 1);

        // Sender processes
        let mut sender = PayJoinSender::new();
        sender.add_utxo(InputRef::from_outpoint([2u8; 32], 0, 150_000));

        let proposal = sender.process_request(&request).unwrap();
        assert_eq!(proposal.input_count(), 2);
    }

    #[test]
    fn test_session_workflow() {
        use bitcoin::hashes::{hash160, Hash};
        use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

        let secp = Secp256k1::new();
        let mut session = CoinJoinSession::new(50_000);

        // Alice uses P2WPKH, Bob uses P2TR key-path
        let alice_sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
        let alice_pk = alice_sk.public_key(&secp).serialize();
        let alice_h160 = hash160::Hash::hash(&alice_pk);
        let mut alice_spk = vec![0x00, 0x14];
        alice_spk.extend_from_slice(alice_h160.as_byte_array());

        let bob_kp = Keypair::from_seckey_slice(&secp, &[0x22; 32]).unwrap();
        let (bob_xonly, _) = bob_kp.x_only_public_key();
        let mut bob_spk = vec![0x51, 0x20];
        bob_spk.extend_from_slice(&bob_xonly.serialize());

        // Join participants
        let alice = Participant::new(
            "alice",
            vec![InputRef::new([1u8; 32], 0, 100_000, alice_spk.clone())],
            alice_spk,
        );
        let bob = Participant::new(
            "bob",
            vec![InputRef::new([2u8; 32], 0, 100_000, bob_spk.clone())],
            bob_spk,
        );

        session.join(alice).unwrap();
        let response = session.join(bob).unwrap();
        assert!(response.ready);

        // Build
        let tx = session.build_transaction().unwrap();
        assert_eq!(tx.participant_count, 2);

        // Garbage signatures are rejected
        assert!(session.submit_signature("alice", vec![1, 2, 3]).is_err());
        assert!(!session.is_complete());

        // Alice signs her P2WPKH input (BIP143 SIGHASH_ALL)
        let alice_idx = session.participant_input_indices("alice").unwrap()[0];
        let alice_digest = session
            .transaction()
            .unwrap()
            .p2wpkh_sighash(alice_idx, 0x01)
            .unwrap();
        let mut alice_sig = secp
            .sign_ecdsa(&Message::from_digest(alice_digest), &alice_sk)
            .serialize_der()
            .to_vec();
        alice_sig.push(0x01);
        session
            .submit_p2wpkh_signature("alice", alice_idx, alice_sig, alice_pk)
            .unwrap();
        assert!(!session.is_complete());

        // Bob signs his P2TR input (BIP341 SIGHASH_DEFAULT)
        let bob_idx = session.participant_input_indices("bob").unwrap()[0];
        let bob_digest = session
            .transaction()
            .unwrap()
            .p2tr_key_path_sighash(bob_idx, 0x00)
            .unwrap();
        let bob_sig = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(bob_digest), &bob_kp)
            .as_ref()
            .to_vec();
        session.submit_signature("bob", bob_sig).unwrap();

        assert!(session.is_complete());
        let signed_tx = session.extract_signed_tx().unwrap();
        assert!(!signed_tx.is_empty());
    }

    #[test]
    fn test_denominations() {
        // Find best denomination
        let denom = find_best_denomination(150_000, 1000);
        assert_eq!(denom, Some(100_000));

        // Split into denominations
        let splits = mixer::split_into_denominations(350_000, 1000);
        let total: u64 = splits.iter().sum();
        assert!(total <= 350_000);
    }

    #[test]
    fn test_output_mixing() {
        let mut mixer = OutputMixer::new();

        for i in 0..5 {
            mixer.add_output(OutputDef::new(50_000, vec![i]));
        }

        // Verify equal
        let amount = mixer.verify_equal().unwrap();
        assert_eq!(amount, 50_000);

        // Shuffle
        mixer.set_seed([42u8; 32]);
        let shuffled = mixer.shuffle();
        assert_eq!(shuffled.len(), 5);
    }
}
