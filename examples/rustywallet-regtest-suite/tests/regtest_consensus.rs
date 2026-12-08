//! End-to-end Bitcoin Core `-regtest` consensus verification suite for `rustywallet`.
//!
//! Proves that EVERY `rustywallet` signing, transaction, PSBT, Taproot, MuSig2, FROST, RBF,
//! and CPFP scheme is accepted by real `bitcoind` mempool & consensus rules and mined into
//! real PoW blocks:
//!
//! 1. `regtest_p2pkh_legacy_spend`
//! 2. `regtest_p2wpkh_segwit_spend`
//! 3. `regtest_p2sh_multisig_coordinator_spend`
//! 4. `regtest_p2tr_taproot_key_path_spend`
//! 5. `regtest_p2tr_taproot_script_path_spend`
//! 6. `regtest_musig2_taproot_spend`
//! 7. `regtest_frost_threshold_taproot_spend`
//! 8. `regtest_psbt_v0_and_v2_roundtrip_spend`
//! 9. `regtest_rbf_fee_bump_replacement`
//! 10. `regtest_cpfp_package_mined`
//! 11. `regtest_psbt_p2tr_social_recovery_2of3_checksigadd_absent_signer`
//!
//! Each regtest test connects via `BITCOIND_RPC_URL` or spawns an isolated `bitcoind -regtest`
//! if available on `PATH`. If neither is present locally, the test prints a clear skip notice
//! and passes — unless `REQUIRE_BITCOIND=1` is set (enforced in CI), in which case missing
//! `bitcoind` fails hard.
//!
//! In addition, `offline_all_10_consensus_schemes_verified_by_bitcoin_032` ALWAYS executes the
//! exact same transaction builders and signers offline and cross-validates every scriptPubKey,
//! witness stack, scriptSig, control block, ECDSA/Schnorr signature, RBF replacement, and CPFP
//! package against `bitcoin 0.32` + `secp256k1`.

use bitcoin::consensus::{Decodable, Encodable};
use bitcoin::hashes::Hash;
use bitcoin::key::{TapTweak, UntweakedPublicKey};
use bitcoin::psbt::Psbt as BtcPsbt;
use bitcoin::secp256k1::{
    ecdsa as btc_ecdsa, schnorr as btc_schnorr, Message as BtcMessage, PublicKey as BtcPubKey,
    Secp256k1 as BtcSecp256k1,
};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{
    LeafVersion as BtcLeafVersion, TapLeafHash as BtcTapLeafHash, TaprootBuilder,
};
use bitcoin::{
    Address as BtcAddress, Amount, Network as BtcNetwork, ScriptBuf, Transaction as BtcTx,
    TxOut as BtcTxOut,
};
use rustywallet_address::{Network as AddrNetwork, P2PKHAddress, P2WPKHAddress};
use rustywallet_frost::prelude::{DkgParticipant, Identifier, KeyPackage, PublicKeyPackage};
use rustywallet_hd::{DerivationPath, ExtendedPrivateKey, Network as HdNetwork};
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_multisig::coordinator::{
    CoordinatorMessage, CoordinatorSession, EcdsaScriptType, FinalizedResult, SessionState,
};
use rustywallet_multisig::frost::FrostParticipant;
use rustywallet_multisig::signer::{
    sighash_type as multisig_sighash_type, sign_p2sh_multisig, try_compute_p2sh_sighash,
};
use rustywallet_multisig::{MultisigWallet, Network as MultisigNetwork};
use rustywallet_musig::signing::create_partial_signature_with_aggnonce;
use rustywallet_musig::{KeyAggContext, SecretNonce};
use rustywallet_psbt::{Psbt, TxOut as PsbtTxOut};
use rustywallet_regtest_suite::{BitcoinRpcClient, RegtestHarness};
use rustywallet_taproot::sighash::{OutPoint as TapOutPoint, TxOut as TapTxOut};
use rustywallet_taproot::{
    compute_taproot_key_path_sighash, ControlBlock, Network as TapNetwork, TapLeaf, TapTreeBuilder,
    TaprootOutput, TaprootSighashType, XOnlyPublicKey,
};
use rustywallet_tx::fee::{estimate_vsize_typed, InputType, OutputType};
use rustywallet_tx::rbf::sequence as rbf_sequence;
use rustywallet_tx::script::{build_p2pkh_script, build_p2wpkh_script, hash160};
use rustywallet_tx::taproot::{sign_p2tr_key_path, sign_p2tr_script_path};
use rustywallet_tx::{
    create_replacement_with_fee, effective_fee_rate, is_rbf_enabled, required_child_fee,
    sign_p2pkh, sign_p2wpkh, CpfpBuilder, Transaction, TxInput, TxOutput,
};

const FUND_AMOUNT_SATS: u64 = 100_000;
const DEFAULT_FEE_SATS: u64 = 1_000;
const P2SH_MULTISIG_FEE_SATS: u64 = 2_000;
const SCRIPT_PATH_FEE_SATS: u64 = 1_500;
const SOCIAL_RECOVERY_CSV_BLOCKS: u32 = 6;

fn regtest_address_from_script(script_pubkey: &[u8]) -> String {
    BtcAddress::from_script(
        &ScriptBuf::from_bytes(script_pubkey.to_vec()),
        BtcNetwork::Regtest,
    )
    .expect("valid standard scriptPubKey")
    .to_string()
}

fn xonly_from_privkey(privkey: &PrivateKey) -> [u8; 32] {
    let compressed = privkey.public_key().to_compressed();
    let mut xonly = [0u8; 32];
    xonly.copy_from_slice(&compressed[1..33]);
    xonly
}

fn build_p2sh_script_pubkey(redeem_script: &[u8]) -> Vec<u8> {
    let script_hash = hash160(redeem_script);
    let mut spk = Vec::with_capacity(23);
    spk.push(0xa9); // OP_HASH160
    spk.push(0x14); // PUSHBYTES_20
    spk.extend_from_slice(&script_hash);
    spk.push(0x87); // OP_EQUAL
    spk
}

fn build_single_key_tapscript(xonly: &[u8; 32]) -> Vec<u8> {
    let mut script = Vec::with_capacity(34);
    script.push(0x20); // PUSHBYTES_32
    script.extend_from_slice(xonly);
    script.push(0xac); // OP_CHECKSIG
    script
}

/// Exact `rustywallet-airgap` `VaultPolicy::SocialRecovery` 2-of-3 Tapscript shape:
/// `<csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <g0> OP_CHECKSIG <g1> OP_CHECKSIGADD <g2> OP_CHECKSIGADD OP_2 OP_NUMEQUAL`
fn build_social_recovery_2of3_checksigadd_script(
    csv_blocks: u32,
    g0: &[u8; 32],
    g1: &[u8; 32],
    g2: &[u8; 32],
) -> Vec<u8> {
    assert!((1..=16).contains(&csv_blocks));
    let mut script = Vec::with_capacity(110);
    script.push(0x50 + csv_blocks as u8); // OP_1..OP_16 minimal CScriptNum
    script.push(0xb2); // OP_CHECKSEQUENCEVERIFY
    script.push(0x75); // OP_DROP
    script.push(0x20);
    script.extend_from_slice(g0);
    script.push(0xac); // OP_CHECKSIG
    script.push(0x20);
    script.extend_from_slice(g1);
    script.push(0xba); // OP_CHECKSIGADD
    script.push(0x20);
    script.extend_from_slice(g2);
    script.push(0xba); // OP_CHECKSIGADD
    script.push(0x52); // OP_2
    script.push(0x9c); // OP_NUMEQUAL
    script
}

/// 2-of-2 `OP_CHECKSIGVERIFY` + `OP_CHECKSIG` Tapscript (unsatisfiable when `g1` is absent).
fn build_2of2_checksigverify_script(g0: &[u8; 32], g1: &[u8; 32]) -> Vec<u8> {
    let mut script = Vec::with_capacity(68);
    script.push(0x20);
    script.extend_from_slice(g0);
    script.push(0xad); // OP_CHECKSIGVERIFY
    script.push(0x20);
    script.extend_from_slice(g1);
    script.push(0xac); // OP_CHECKSIG
    script
}

fn compute_tx_taproot_key_path_sighash(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[(u64, Vec<u8>)],
) -> [u8; 32] {
    let outpoints: Vec<TapOutPoint> = tx
        .inputs
        .iter()
        .map(|i| TapOutPoint {
            txid: i.txid,
            vout: i.vout,
        })
        .collect();
    let tap_prevouts: Vec<TapTxOut> = prevouts
        .iter()
        .map(|(value, script_pubkey)| TapTxOut {
            value: *value,
            script_pubkey: script_pubkey.clone(),
        })
        .collect();
    let tap_outputs: Vec<TapTxOut> = tx
        .outputs
        .iter()
        .map(|o| TapTxOut {
            value: o.value,
            script_pubkey: o.script_pubkey.clone(),
        })
        .collect();
    let sequences: Vec<u32> = tx.inputs.iter().map(|i| i.sequence).collect();

    compute_taproot_key_path_sighash(
        tx.version,
        tx.locktime,
        &outpoints,
        &tap_prevouts,
        input_index,
        &sequences,
        &tap_outputs,
        TaprootSighashType::Default,
        None,
    )
    .expect("BIP341 key-path sighash computation")
}

fn run_frost_dkg(threshold: usize, n: usize) -> (Vec<KeyPackage>, PublicKeyPackage) {
    let mut participants: Vec<DkgParticipant> = (1..=n as u32)
        .map(|i| DkgParticipant::new(Identifier::new(i).unwrap(), threshold, n).unwrap())
        .collect();

    let r1: Vec<_> = participants
        .iter_mut()
        .map(|p| p.round1().unwrap())
        .collect();
    for p in &mut participants {
        for pkg in &r1 {
            p.receive_round1(pkg.clone()).unwrap();
        }
    }

    let r2: Vec<Vec<_>> = participants.iter().map(|p| p.round2().unwrap()).collect();
    for pkgs in &r2 {
        for pkg in pkgs {
            let idx = pkg.receiver.value() as usize - 1;
            participants[idx].receive_round2(pkg.clone()).unwrap();
        }
    }

    let results: Vec<_> = participants.iter().map(|p| p.finalize().unwrap()).collect();
    let key_packages = results.iter().map(|(kp, _)| kp.clone()).collect();
    let public_key_package = results[0].1.clone();
    (key_packages, public_key_package)
}

async fn assert_mempool_accept_broadcast_and_confirm(
    harness: &RegtestHarness,
    tx_hex: &str,
    expected_txid: &str,
    spent_fund_txid: &str,
    spent_fund_vout: u32,
) {
    let client = harness.wallet();
    assert_mempool_accepted(client, tx_hex).await;

    let broadcast_txid = client
        .sendrawtransaction(tx_hex)
        .await
        .expect("bitcoind sendrawtransaction must accept valid tx");
    assert_eq!(
        broadcast_txid, expected_txid,
        "broadcast txid must match rustywallet txid"
    );

    harness
        .mine_blocks(1)
        .await
        .expect("mine confirmation block");

    let tx_info = client
        .getrawtransaction(&broadcast_txid, true)
        .await
        .expect("getrawtransaction for confirmed tx");
    let confirmations = tx_info
        .get("confirmations")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert!(
        confirmations >= 1,
        "expected confirmations >= 1 for {broadcast_txid}, got {confirmations}"
    );

    // Funding outpoint must now be spent.
    let spent = client
        .gettxout(spent_fund_txid, spent_fund_vout, true)
        .await
        .expect("gettxout for spent funding UTXO");
    assert!(
        spent.is_none(),
        "funding UTXO {spent_fund_txid}:{spent_fund_vout} must be spent"
    );
}

async fn assert_mempool_accepted(client: &BitcoinRpcClient, tx_hex: &str) {
    let results = client
        .testmempoolaccept(&[tx_hex])
        .await
        .expect("testmempoolaccept RPC must succeed");
    assert_eq!(results.len(), 1);
    assert!(
        results[0].allowed,
        "bitcoind testmempoolaccept rejected tx: {:?}",
        results[0].reject_reason
    );
}

// ---------------------------------------------------------------------------
// Shared transaction constructors/signers (used by BOTH regtest & offline tests)
// ---------------------------------------------------------------------------

fn build_p2pkh_spend(
    privkey: &PrivateKey,
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    spk: &[u8],
    sink_spk: Vec<u8>,
) -> Transaction {
    let mut tx = Transaction::new();
    tx.inputs.push(TxInput::new(wire_txid, vout));
    tx.outputs
        .push(TxOutput::new(value - DEFAULT_FEE_SATS, sink_spk));
    sign_p2pkh(&mut tx, 0, spk, privkey).expect("sign P2PKH input");
    tx
}

fn build_p2wpkh_spend(
    privkey: &PrivateKey,
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    sink_spk: Vec<u8>,
) -> Transaction {
    let mut tx = Transaction::new();
    tx.inputs.push(TxInput::new(wire_txid, vout));
    tx.outputs
        .push(TxOutput::new(value - DEFAULT_FEE_SATS, sink_spk));
    sign_p2wpkh(&mut tx, 0, value, privkey).expect("sign P2WPKH input");
    tx
}

fn build_p2sh_multisig_coordinator_spend(
    wallet: &MultisigWallet,
    signer_a: &PrivateKey,
    signer_b: &PrivateKey,
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    sink_spk: Vec<u8>,
) -> Transaction {
    let mut tx = Transaction::new();
    tx.inputs.push(TxInput::new(wire_txid, vout));
    tx.outputs
        .push(TxOutput::new(value - P2SH_MULTISIG_FEE_SATS, sink_spk));

    let sighash = try_compute_p2sh_sighash(
        &tx.serialize_legacy(),
        0,
        &wallet.redeem_script,
        multisig_sighash_type::ALL,
    )
    .expect("P2SH legacy sighash");

    let now = 1_700_000_000u64;
    let mut session = CoordinatorSession::new_ecdsa(
        wallet.clone(),
        EcdsaScriptType::P2sh,
        sighash,
        now,
        Some(300),
    );

    let pa = sign_p2sh_multisig(&sighash, signer_a, wallet).expect("signer A partial sig");
    let pb = sign_p2sh_multisig(&sighash, signer_b, wallet).expect("signer B partial sig");

    for partial in [&pa, &pb] {
        let envelope = CoordinatorMessage::PartialSignature {
            session_id: session.id(),
            signer_id: partial.key_index as u32,
            signature_hex: hex::encode(&partial.signature),
        };
        let wire_json = envelope.to_json().expect("serialize ECDSA envelope");
        let decoded = CoordinatorMessage::from_json(&wire_json).expect("decode ECDSA envelope");
        session
            .handle_message(&decoded, now + 1)
            .expect("coordinator accepts verified ECDSA partial sig");
    }
    assert_eq!(session.state(), &SessionState::ReadyToFinalize);

    let (result, fin_msg) = session.finalize(now + 2).expect("finalize ECDSA session");
    assert_eq!(session.state(), &SessionState::Finalized);
    assert!(CoordinatorMessage::from_json(&fin_msg.to_json().unwrap()).is_ok());

    match result {
        FinalizedResult::Ecdsa {
            script_type: EcdsaScriptType::P2sh,
            script_sig: Some(ss),
            witness: None,
            ..
        } => {
            tx.inputs[0].script_sig = ss;
        }
        other => panic!("unexpected ECDSA coordinator result: {other:?}"),
    }
    tx
}

fn build_p2tr_key_path_spend(
    privkey: &PrivateKey,
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    spk: Vec<u8>,
    sink_spk: Vec<u8>,
) -> Transaction {
    let mut tx = Transaction::new();
    tx.inputs.push(TxInput::new(wire_txid, vout));
    tx.outputs
        .push(TxOutput::new(value - DEFAULT_FEE_SATS, sink_spk));
    let prevouts = vec![(value, spk)];
    sign_p2tr_key_path(&mut tx, 0, &prevouts, &privkey.to_bytes()).expect("sign P2TR key-path");
    tx
}

#[allow(clippy::too_many_arguments)]
fn build_p2tr_script_path_spend(
    leaf_privkey: &PrivateKey,
    leaf_script: &[u8],
    control_block_bytes: &[u8],
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    spk: Vec<u8>,
    sink_spk: Vec<u8>,
) -> Transaction {
    let mut tx = Transaction::new();
    tx.inputs.push(TxInput::new(wire_txid, vout));
    tx.outputs
        .push(TxOutput::new(value - SCRIPT_PATH_FEE_SATS, sink_spk));
    let prevouts = vec![(value, spk)];
    sign_p2tr_script_path(
        &mut tx,
        0,
        &prevouts,
        &leaf_privkey.to_bytes(),
        leaf_script,
        control_block_bytes,
    )
    .expect("sign P2TR script-path");
    tx
}

#[allow(clippy::too_many_arguments)]
fn build_musig2_taproot_spend(
    key_agg: &KeyAggContext,
    sk1: &PrivateKey,
    sk2: &PrivateKey,
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    spk: Vec<u8>,
    sink_spk: Vec<u8>,
) -> Transaction {
    let pk1 = sk1.public_key().to_compressed();
    let pk2 = sk2.public_key().to_compressed();
    let idx1 = key_agg.index_of(&pk1).expect("pk1 index") as u32;
    let idx2 = key_agg.index_of(&pk2).expect("pk2 index") as u32;

    let mut tx = Transaction::new();
    tx.inputs.push(TxInput::new(wire_txid, vout));
    tx.outputs
        .push(TxOutput::new(value - DEFAULT_FEE_SATS, sink_spk));

    let prevouts = vec![(value, spk)];
    let sighash = compute_tx_taproot_key_path_sighash(&tx, 0, &prevouts);

    let now = 1_700_000_000u64;
    let mut session =
        CoordinatorSession::new_musig2(key_agg.clone(), sighash.to_vec(), now, Some(120))
            .expect("create MuSig2 coordinator session");

    let mut sn1 = SecretNonce::generate(
        &sk1.to_bytes(),
        &pk1,
        key_agg.xonly_pubkey(),
        Some(&sighash),
        None,
    )
    .expect("MuSig2 nonce 1");
    let mut sn2 = SecretNonce::generate(
        &sk2.to_bytes(),
        &pk2,
        key_agg.xonly_pubkey(),
        Some(&sighash),
        None,
    )
    .expect("MuSig2 nonce 2");

    let pn1 = sn1.public_nonce().expect("pubnonce 1");
    let pn2 = sn2.public_nonce().expect("pubnonce 2");

    for (sid, pn) in [(idx1, &pn1), (idx2, &pn2)] {
        let env = CoordinatorMessage::NonceCommitment {
            session_id: session.id(),
            signer_id: sid,
            commitment_hex: hex::encode(pn.to_bytes()),
        };
        let decoded = CoordinatorMessage::from_json(&env.to_json().unwrap()).unwrap();
        session.handle_message(&decoded, now + 1).unwrap();
    }
    assert_eq!(session.state(), &SessionState::CollectingSignatures);

    let agg_nonce = session
        .musig2_aggregated_nonce()
        .expect("aggregated nonce")
        .clone();

    let ps1 = create_partial_signature_with_aggnonce(
        &mut sn1,
        &sk1.to_bytes(),
        key_agg,
        &agg_nonce,
        &sighash,
        idx1 as usize,
    )
    .expect("MuSig2 partial sig 1");
    let ps2 = create_partial_signature_with_aggnonce(
        &mut sn2,
        &sk2.to_bytes(),
        key_agg,
        &agg_nonce,
        &sighash,
        idx2 as usize,
    )
    .expect("MuSig2 partial sig 2");

    for (sid, s_bytes) in [(idx1, ps1.s), (idx2, ps2.s)] {
        let env = CoordinatorMessage::PartialSignature {
            session_id: session.id(),
            signer_id: sid,
            signature_hex: hex::encode(s_bytes),
        };
        let decoded = CoordinatorMessage::from_json(&env.to_json().unwrap()).unwrap();
        session.handle_message(&decoded, now + 2).unwrap();
    }
    assert_eq!(session.state(), &SessionState::ReadyToFinalize);

    let (result, _) = session.finalize(now + 3).expect("finalize MuSig2 session");
    let sig = match result {
        FinalizedResult::Schnorr { signature } => signature,
        other => panic!("unexpected MuSig2 result: {other:?}"),
    };
    tx.inputs[0].witness = vec![sig.to_vec()];
    tx
}

#[allow(clippy::too_many_arguments)]
fn build_frost_taproot_spend(
    tweaked_pkp: PublicKeyPackage,
    kp_a_tweaked: KeyPackage,
    kp_b_tweaked: KeyPackage,
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    spk: Vec<u8>,
    sink_spk: Vec<u8>,
) -> Transaction {
    let mut tx = Transaction::new();
    tx.inputs.push(TxInput::new(wire_txid, vout));
    tx.outputs
        .push(TxOutput::new(value - DEFAULT_FEE_SATS, sink_spk));

    let prevouts = vec![(value, spk)];
    let sighash = compute_tx_taproot_key_path_sighash(&tx, 0, &prevouts);

    let now = 1_700_000_000u64;
    let mut session = CoordinatorSession::new_frost(tweaked_pkp, sighash.to_vec(), now, Some(120));

    let id_a = kp_a_tweaked.identifier().value();
    let id_b = kp_b_tweaked.identifier().value();
    let mut pa = FrostParticipant::new(kp_a_tweaked);
    let mut pb = FrostParticipant::new(kp_b_tweaked);

    let ca = pa.generate_nonces().expect("FROST nonces A");
    let cb = pb.generate_nonces().expect("FROST nonces B");

    for (sid, comm) in [(id_a, &ca), (id_b, &cb)] {
        let env = CoordinatorMessage::NonceCommitment {
            session_id: session.id(),
            signer_id: sid,
            commitment_hex: hex::encode(comm.to_bytes()),
        };
        let decoded = CoordinatorMessage::from_json(&env.to_json().unwrap()).unwrap();
        session.handle_message(&decoded, now + 1).unwrap();
    }
    assert_eq!(session.state(), &SessionState::CollectingSignatures);

    let locked = session
        .frost_commitments()
        .expect("locked FROST commitments")
        .to_vec();
    let sa = pa.sign(&locked, &sighash).expect("FROST sign A");
    let sb = pb.sign(&locked, &sighash).expect("FROST sign B");

    for (sid, share_bytes) in [(id_a, sa.to_bytes()), (id_b, sb.to_bytes())] {
        let env = CoordinatorMessage::PartialSignature {
            session_id: session.id(),
            signer_id: sid,
            signature_hex: hex::encode(share_bytes),
        };
        let decoded = CoordinatorMessage::from_json(&env.to_json().unwrap()).unwrap();
        session.handle_message(&decoded, now + 2).unwrap();
    }
    assert_eq!(session.state(), &SessionState::ReadyToFinalize);

    let (result, _) = session.finalize(now + 3).expect("finalize FROST session");
    let sig = match result {
        FinalizedResult::Schnorr { signature } => signature,
        other => panic!("unexpected FROST result: {other:?}"),
    };
    tx.inputs[0].witness = vec![sig.to_vec()];
    tx
}

fn build_psbt_v0_p2wpkh_spend(
    privkey: &PrivateKey,
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    p2wpkh_spk: Vec<u8>,
    sink_spk: Vec<u8>,
) -> (String, Vec<u8>) {
    let mut unsigned_tx = Transaction::new();
    let mut input = TxInput::new(wire_txid, vout);
    input.sequence = rbf_sequence::RBF_ENABLED;
    unsigned_tx.inputs.push(input);
    unsigned_tx
        .outputs
        .push(TxOutput::new(value - DEFAULT_FEE_SATS, sink_spk));

    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx.serialize_legacy()).expect("PSBT v0 create");
    psbt.update_input_with_utxo(0, PsbtTxOut::new(value, p2wpkh_spk))
        .expect("attach witness_utxo");

    let unsigned_b64 = psbt.to_base64();
    let mut psbt = Psbt::from_base64(&unsigned_b64).expect("PSBT v0 base64 roundtrip");
    assert_eq!(psbt.version(), 0);
    assert_eq!(psbt.sign(privkey).expect("PSBT v0 sign"), 1);
    psbt.finalize().expect("PSBT v0 finalize");
    let raw_tx = psbt.extract_tx().expect("PSBT v0 extract_tx");
    (unsigned_b64, raw_tx)
}

fn build_psbt_v2_taproot_spend(
    privkey: &PrivateKey,
    internal_xonly: [u8; 32],
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    p2tr_spk: Vec<u8>,
    sink_spk: Vec<u8>,
) -> Vec<u8> {
    let mut psbt = Psbt::new_v2(1, 1);
    psbt.global.fallback_locktime = Some(0);
    psbt.inputs[0].previous_txid = Some(wire_txid);
    psbt.inputs[0].output_index = Some(vout);
    psbt.inputs[0].sequence = Some(rbf_sequence::RBF_ENABLED);
    psbt.inputs[0].witness_utxo = Some(PsbtTxOut::new(value, p2tr_spk));
    psbt.inputs[0].tap_internal_key = Some(internal_xonly.to_vec());
    psbt.outputs[0].amount = Some(value - DEFAULT_FEE_SATS);
    psbt.outputs[0].script = Some(sink_spk);

    // Round-trip through both binary bytes and base64.
    let bytes = psbt.to_bytes();
    let psbt_from_bytes = Psbt::from_bytes(&bytes).expect("PSBT v2 bytes roundtrip");
    let mut psbt =
        Psbt::from_base64(&psbt_from_bytes.to_base64()).expect("PSBT v2 base64 roundtrip");
    assert!(psbt.is_v2());
    assert_eq!(psbt.version(), 2);

    assert_eq!(psbt.sign(privkey).expect("PSBT v2 Taproot sign"), 1);
    psbt.finalize().expect("PSBT v2 finalize");
    psbt.extract_tx().expect("PSBT v2 extract_tx")
}

#[allow(clippy::too_many_arguments)]
fn build_psbt_social_recovery_2of3_checksigadd_spend(
    g0: &PrivateKey,
    g2: &PrivateKey,
    recovery_script: &[u8],
    cb_recovery: &[u8],
    alt_2of2_script: &[u8],
    cb_alt: &[u8],
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    p2tr_spk: Vec<u8>,
    sink_spk: Vec<u8>,
) -> Vec<u8> {
    let mut base_psbt = Psbt::new_v2(1, 1);
    base_psbt.global.fallback_locktime = Some(0);
    base_psbt.inputs[0].previous_txid = Some(wire_txid);
    base_psbt.inputs[0].output_index = Some(vout);
    base_psbt.inputs[0].sequence = Some(SOCIAL_RECOVERY_CSV_BLOCKS);
    base_psbt.inputs[0].witness_utxo = Some(PsbtTxOut::new(value, p2tr_spk));

    // Attach BOTH leaves: alt 2-of-2 (unsatisfiable without g1) and 2-of-3 SocialRecovery leaf
    let mut recovery_and_ver = recovery_script.to_vec();
    recovery_and_ver.push(0xc0);
    base_psbt.inputs[0]
        .tap_leaf_scripts
        .insert(cb_recovery.to_vec(), recovery_and_ver);

    let mut alt_and_ver = alt_2of2_script.to_vec();
    alt_and_ver.push(0xc0);
    base_psbt.inputs[0]
        .tap_leaf_scripts
        .insert(cb_alt.to_vec(), alt_and_ver);

    base_psbt.outputs[0].amount = Some(value - SCRIPT_PATH_FEE_SATS);
    base_psbt.outputs[0].script = Some(sink_spk);

    // Airgap workflow: g0 and g2 sign independent copies; g1 is ABSENT.
    // Note: g0 signs BOTH leaves (g0 appears in alt 2-of-2 too), while g2 signs only recovery.
    let mut psbt_g0 = Psbt::from_bytes(&base_psbt.to_bytes()).expect("PSBT v2 roundtrip g0");
    let mut psbt_g2 = Psbt::from_bytes(&base_psbt.to_bytes()).expect("PSBT v2 roundtrip g2");

    assert_eq!(psbt_g0.sign(g0).expect("guardian 0 sign"), 1);
    assert_eq!(psbt_g2.sign(g2).expect("guardian 2 sign"), 1);

    let mut combined = Psbt::combine(&[psbt_g0, psbt_g2]).expect("combine guardian PSBTs");
    combined
        .finalize()
        .expect("finalize 2-of-3 OP_CHECKSIGADD leaf with absent g1");
    combined
        .extract_tx()
        .expect("extract finalized SocialRecovery tx")
}

fn build_rbf_pair(
    privkey: &PrivateKey,
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    change_spk: Vec<u8>,
    sink_spk: Vec<u8>,
) -> (Transaction, Transaction) {
    let orig_fee: u64 = 300;
    let payment: u64 = 50_000;
    let change: u64 = value - payment - orig_fee;

    let mut orig = Transaction::new();
    let mut input = TxInput::new(wire_txid, vout);
    input.sequence = rbf_sequence::RBF_ENABLED;
    orig.inputs.push(input);
    orig.outputs.push(TxOutput::new(payment, sink_spk));
    orig.outputs.push(TxOutput::new(change, change_spk));
    assert!(is_rbf_enabled(&orig));
    sign_p2wpkh(&mut orig, 0, value, privkey).expect("sign original RBF tx");

    let mut replacement =
        create_replacement_with_fee(&orig, orig_fee, 20, 1).expect("build RBF replacement");
    assert!(is_rbf_enabled(&replacement));
    assert!(replacement.outputs[1].value < orig.outputs[1].value);
    sign_p2wpkh(&mut replacement, 0, value, privkey).expect("re-sign RBF replacement");
    assert_ne!(orig.txid(), replacement.txid());

    (orig, replacement)
}

fn build_cpfp_pair(
    parent_key: &PrivateKey,
    child_key: &PrivateKey,
    wire_txid: [u8; 32],
    vout: u32,
    value: u64,
    child_spk: Vec<u8>,
    sink_spk: Vec<u8>,
) -> (Transaction, Transaction, u64) {
    let parent_fee: u64 = 200;
    let payment: u64 = 50_000;
    let parent_change: u64 = value - payment - parent_fee;

    let mut parent = Transaction::new();
    // Non-RBF parent demonstrates CPFP rescuing a finalized low-fee transaction.
    let mut input = TxInput::new(wire_txid, vout);
    input.sequence = rbf_sequence::FINAL;
    parent.inputs.push(input);
    parent
        .outputs
        .push(TxOutput::new(payment, sink_spk.clone()));
    parent.outputs.push(TxOutput::new(parent_change, child_spk));
    sign_p2wpkh(&mut parent, 0, value, parent_key).expect("sign CPFP parent tx");

    let parent_vsize = parent.vsize();
    let mut parent_wire_txid = parent.txid();
    parent_wire_txid.reverse();

    let target_rate = 25u64;
    let sink_out_type = OutputType::from_script_pubkey(&sink_spk).unwrap_or(OutputType::P2pkh);
    let est_child_vsize = estimate_vsize_typed(&[InputType::P2wpkh], &[sink_out_type]);
    let expected_child_fee =
        required_child_fee(parent_vsize, parent_fee, est_child_vsize, target_rate);

    let mut child = CpfpBuilder::new()
        .parent(parent_wire_txid, 1, parent_change)
        .parent_fee(parent_fee)
        .parent_vsize(parent_vsize)
        .destination(sink_spk)
        .target_rate(target_rate)
        .build()
        .expect("build CPFP child tx");

    let child_fee = parent_change - child.outputs[0].value;
    assert_eq!(child_fee, expected_child_fee);
    sign_p2wpkh(&mut child, 0, parent_change, child_key).expect("sign CPFP child tx");

    let pkg_rate = effective_fee_rate(parent_vsize, parent_fee, child.vsize(), child_fee);
    assert!(
        pkg_rate >= target_rate,
        "CPFP package rate {pkg_rate} must meet target {target_rate} sat/vB"
    );

    (parent, child, parent_change)
}

// ===========================================================================
// 10 REAL BITCOIN CORE -REGTEST ON-CHAIN CONSENSUS INTEGRATION TESTS
// ===========================================================================

#[tokio::test]
async fn regtest_p2pkh_legacy_spend() {
    let Some(harness) = RegtestHarness::connect_or_spawn("regtest_p2pkh_legacy_spend")
        .await
        .expect("regtest harness initialization")
    else {
        return;
    };

    let privkey = PrivateKey::random();
    let pubkey = privkey.public_key();
    let p2pkh_addr = P2PKHAddress::from_public_key(&pubkey, AddrNetwork::BitcoinTestnet)
        .expect("P2PKH testnet/regtest address")
        .to_string();
    let spk = build_p2pkh_script(&hash160(&pubkey.to_compressed()));

    let funded = harness
        .fund_address(&p2pkh_addr, &spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund P2PKH address");
    let (_sink_addr, sink_spk) = harness.new_sink_address().await.expect("sink address");

    let tx = build_p2pkh_spend(
        &privkey,
        funded.wire_txid,
        funded.vout,
        funded.value,
        &spk,
        sink_spk,
    );
    let expected_txid = hex::encode(tx.txid());

    assert_mempool_accept_broadcast_and_confirm(
        &harness,
        &tx.to_hex(),
        &expected_txid,
        &funded.txid_hex,
        funded.vout,
    )
    .await;

    harness.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn regtest_p2wpkh_segwit_spend() {
    let Some(harness) = RegtestHarness::connect_or_spawn("regtest_p2wpkh_segwit_spend")
        .await
        .expect("regtest harness initialization")
    else {
        return;
    };

    // Derive BIP84 native SegWit key: m/84'/1'/0'/0/0
    let seed = [0x84u8; 64];
    let master = ExtendedPrivateKey::from_seed(&seed, HdNetwork::Testnet).expect("master xprv");
    let path = DerivationPath::parse("m/84'/1'/0'/0/0").expect("BIP84 path");
    let privkey = master
        .derive_path(&path)
        .expect("derive BIP84 key")
        .private_key()
        .expect("extract privkey");
    let pubkey = privkey.public_key();

    // Confirm rustywallet-address generates valid P2WPKH for this key and encode bcrt1q for regtest.
    let tb_addr = P2WPKHAddress::from_public_key(&pubkey, AddrNetwork::BitcoinTestnet)
        .expect("rustywallet P2WPKH address");
    assert!(tb_addr.to_string().starts_with("tb1q"));
    let spk = build_p2wpkh_script(&hash160(&pubkey.to_compressed()));
    let regtest_addr = regtest_address_from_script(&spk);
    assert!(regtest_addr.starts_with("bcrt1q"));

    let funded = harness
        .fund_address(&regtest_addr, &spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund P2WPKH address");
    let (_sink_addr, sink_spk) = harness.new_sink_address().await.expect("sink address");

    let tx = build_p2wpkh_spend(
        &privkey,
        funded.wire_txid,
        funded.vout,
        funded.value,
        sink_spk,
    );
    let expected_txid = hex::encode(tx.txid());

    assert_mempool_accept_broadcast_and_confirm(
        &harness,
        &tx.to_hex(),
        &expected_txid,
        &funded.txid_hex,
        funded.vout,
    )
    .await;

    harness.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn regtest_p2sh_multisig_coordinator_spend() {
    let Some(harness) = RegtestHarness::connect_or_spawn("regtest_p2sh_multisig_coordinator_spend")
        .await
        .expect("regtest harness initialization")
    else {
        return;
    };

    let k1 = PrivateKey::random();
    let k2 = PrivateKey::random();
    let k3 = PrivateKey::random();
    let pubkeys = vec![
        k1.public_key().to_compressed(),
        k2.public_key().to_compressed(),
        k3.public_key().to_compressed(),
    ];
    let wallet = MultisigWallet::from_pubkeys(2, pubkeys, MultisigNetwork::Testnet)
        .expect("2-of-3 P2SH multisig wallet");
    assert!(wallet.address_p2sh.starts_with('2'));

    let spk = build_p2sh_script_pubkey(&wallet.redeem_script);
    let funded = harness
        .fund_address(&wallet.address_p2sh, &spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund P2SH multisig address");
    let (_sink_addr, sink_spk) = harness.new_sink_address().await.expect("sink address");

    let tx = build_p2sh_multisig_coordinator_spend(
        &wallet,
        &k1,
        &k3,
        funded.wire_txid,
        funded.vout,
        funded.value,
        sink_spk,
    );
    let expected_txid = hex::encode(tx.txid());

    assert_mempool_accept_broadcast_and_confirm(
        &harness,
        &tx.to_hex(),
        &expected_txid,
        &funded.txid_hex,
        funded.vout,
    )
    .await;

    harness.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn regtest_p2tr_taproot_key_path_spend() {
    let Some(harness) = RegtestHarness::connect_or_spawn("regtest_p2tr_taproot_key_path_spend")
        .await
        .expect("regtest harness initialization")
    else {
        return;
    };

    // Derive BIP86 Taproot key: m/86'/1'/0'/0/0
    let seed = [0x86u8; 64];
    let master = ExtendedPrivateKey::from_seed(&seed, HdNetwork::Testnet).expect("master xprv");
    let path = DerivationPath::parse("m/86'/1'/0'/0/0").expect("BIP86 path");
    let privkey = master
        .derive_path(&path)
        .expect("derive BIP86 key")
        .private_key()
        .expect("extract privkey");

    let internal_xonly = XOnlyPublicKey::from_bytes(xonly_from_privkey(&privkey)).unwrap();
    let tap_out = TaprootOutput::key_path_only(internal_xonly).expect("BIP86 TaprootOutput");
    let regtest_addr = tap_out
        .address(TapNetwork::Regtest)
        .expect("regtest P2TR address");
    assert!(regtest_addr.starts_with("bcrt1p"));
    let spk = tap_out.script_pubkey();

    let funded = harness
        .fund_address(&regtest_addr, &spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund P2TR key-path address");
    let (_sink_addr, sink_spk) = harness.new_sink_address().await.expect("sink address");

    let tx = build_p2tr_key_path_spend(
        &privkey,
        funded.wire_txid,
        funded.vout,
        funded.value,
        spk,
        sink_spk,
    );
    let expected_txid = hex::encode(tx.txid());

    assert_mempool_accept_broadcast_and_confirm(
        &harness,
        &tx.to_hex(),
        &expected_txid,
        &funded.txid_hex,
        funded.vout,
    )
    .await;

    harness.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn regtest_p2tr_taproot_script_path_spend() {
    let Some(harness) = RegtestHarness::connect_or_spawn("regtest_p2tr_taproot_script_path_spend")
        .await
        .expect("regtest harness initialization")
    else {
        return;
    };

    let internal_priv = PrivateKey::random();
    let leaf1_priv = PrivateKey::random();
    let leaf2_priv = PrivateKey::random();

    let internal_xonly = XOnlyPublicKey::from_bytes(xonly_from_privkey(&internal_priv)).unwrap();
    let leaf1_script = build_single_key_tapscript(&xonly_from_privkey(&leaf1_priv));
    let leaf2_script = build_single_key_tapscript(&xonly_from_privkey(&leaf2_priv));

    // Real 2-leaf MAST TapTree (both leaves at depth 1)
    let tree = TapTreeBuilder::new()
        .add_leaf(1, leaf1_script)
        .add_leaf(1, leaf2_script.clone())
        .build()
        .expect("build 2-leaf MAST TapTree");
    let tap_out =
        TaprootOutput::with_script_tree(internal_xonly, &tree).expect("TaprootOutput with MAST");
    let leaf2 = TapLeaf::new(leaf2_script.clone());
    let cb = ControlBlock::for_leaf(&tree, &leaf2, internal_xonly, tap_out.parity)
        .expect("ControlBlock for leaf 2");
    assert!(cb.verify(&tap_out.output_key, &leaf2_script).unwrap());
    assert_eq!(cb.depth(), 1);

    let regtest_addr = tap_out
        .address(TapNetwork::Regtest)
        .expect("regtest P2TR MAST address");
    let spk = tap_out.script_pubkey();

    let funded = harness
        .fund_address(&regtest_addr, &spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund P2TR MAST address");
    let (_sink_addr, sink_spk) = harness.new_sink_address().await.expect("sink address");

    let tx = build_p2tr_script_path_spend(
        &leaf2_priv,
        &leaf2_script,
        &cb.serialize(),
        funded.wire_txid,
        funded.vout,
        funded.value,
        spk,
        sink_spk,
    );
    let expected_txid = hex::encode(tx.txid());

    assert_mempool_accept_broadcast_and_confirm(
        &harness,
        &tx.to_hex(),
        &expected_txid,
        &funded.txid_hex,
        funded.vout,
    )
    .await;

    harness.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn regtest_musig2_taproot_spend() {
    let Some(harness) = RegtestHarness::connect_or_spawn("regtest_musig2_taproot_spend")
        .await
        .expect("regtest harness initialization")
    else {
        return;
    };

    let sk1 = PrivateKey::random();
    let sk2 = PrivateKey::random();
    let pk1 = sk1.public_key().to_compressed();
    let pk2 = sk2.public_key().to_compressed();

    let mut key_agg = KeyAggContext::new(&[pk1, pk2]).expect("BIP327 KeyAggContext");
    key_agg
        .apply_taproot_tweak(None)
        .expect("BIP341 TapTweak on MuSig2 KeyAggContext");

    let output_xonly = XOnlyPublicKey::from_bytes(*key_agg.xonly_pubkey()).unwrap();
    let tap_out = TaprootOutput::from_output_key(output_xonly);
    let regtest_addr = tap_out
        .address(TapNetwork::Regtest)
        .expect("regtest MuSig2 P2TR address");
    let spk = tap_out.script_pubkey();

    let funded = harness
        .fund_address(&regtest_addr, &spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund MuSig2 P2TR address");
    let (_sink_addr, sink_spk) = harness.new_sink_address().await.expect("sink address");

    let tx = build_musig2_taproot_spend(
        &key_agg,
        &sk1,
        &sk2,
        funded.wire_txid,
        funded.vout,
        funded.value,
        spk,
        sink_spk,
    );
    let expected_txid = hex::encode(tx.txid());

    assert_mempool_accept_broadcast_and_confirm(
        &harness,
        &tx.to_hex(),
        &expected_txid,
        &funded.txid_hex,
        funded.vout,
    )
    .await;

    harness.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn regtest_frost_threshold_taproot_spend() {
    let Some(harness) = RegtestHarness::connect_or_spawn("regtest_frost_threshold_taproot_spend")
        .await
        .expect("regtest harness initialization")
    else {
        return;
    };

    let (kps, pkp) = run_frost_dkg(2, 3);
    let tweaked_pkp = pkp.tweak_taproot(None).expect("FROST Taproot tweak pkp");
    // Exercise non-contiguous 2-of-3 signer subset {1, 3}
    let kp1_tweaked = kps[0].tweak_taproot(None).expect("FROST Taproot tweak kp1");
    let kp3_tweaked = kps[2].tweak_taproot(None).expect("FROST Taproot tweak kp3");

    let output_xonly = XOnlyPublicKey::from_bytes(
        tweaked_pkp
            .group_public_key()
            .to_xonly()
            .expect("tweaked FROST xonly"),
    )
    .unwrap();
    let tap_out = TaprootOutput::from_output_key(output_xonly);
    let regtest_addr = tap_out
        .address(TapNetwork::Regtest)
        .expect("regtest FROST P2TR address");
    let spk = tap_out.script_pubkey();

    let funded = harness
        .fund_address(&regtest_addr, &spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund FROST P2TR address");
    let (_sink_addr, sink_spk) = harness.new_sink_address().await.expect("sink address");

    let tx = build_frost_taproot_spend(
        tweaked_pkp,
        kp1_tweaked,
        kp3_tweaked,
        funded.wire_txid,
        funded.vout,
        funded.value,
        spk,
        sink_spk,
    );
    let expected_txid = hex::encode(tx.txid());

    assert_mempool_accept_broadcast_and_confirm(
        &harness,
        &tx.to_hex(),
        &expected_txid,
        &funded.txid_hex,
        funded.vout,
    )
    .await;

    harness.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn regtest_psbt_v0_and_v2_roundtrip_spend() {
    let Some(harness) = RegtestHarness::connect_or_spawn("regtest_psbt_v0_and_v2_roundtrip_spend")
        .await
        .expect("regtest harness initialization")
    else {
        return;
    };

    // Part A: PSBT v0 (BIP174) spending a P2WPKH UTXO
    let key_v0 = PrivateKey::random();
    let p2wpkh_spk = build_p2wpkh_script(&hash160(&key_v0.public_key().to_compressed()));
    let addr_v0 = regtest_address_from_script(&p2wpkh_spk);
    let funded_v0 = harness
        .fund_address(&addr_v0, &p2wpkh_spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund PSBT v0 P2WPKH address");
    let (_sink0, sink_spk_0) = harness.new_sink_address().await.expect("sink address v0");

    let (b64_v0, raw_tx_v0) = build_psbt_v0_p2wpkh_spend(
        &key_v0,
        funded_v0.wire_txid,
        funded_v0.vout,
        funded_v0.value,
        p2wpkh_spk,
        sink_spk_0,
    );
    assert!(b64_v0.parse::<BtcPsbt>().is_ok());

    let btc_tx_v0 = BtcTx::consensus_decode(&mut raw_tx_v0.as_slice()).expect("decode PSBT v0 tx");
    assert_mempool_accept_broadcast_and_confirm(
        &harness,
        &hex::encode(&raw_tx_v0),
        &btc_tx_v0.compute_txid().to_string(),
        &funded_v0.txid_hex,
        funded_v0.vout,
    )
    .await;

    // Part B: PSBT v2 (BIP370 + BIP371) spending a Taproot P2TR UTXO
    let key_v2 = PrivateKey::random();
    let internal_xonly_bytes = xonly_from_privkey(&key_v2);
    let tap_out =
        TaprootOutput::key_path_only(XOnlyPublicKey::from_bytes(internal_xonly_bytes).unwrap())
            .expect("TaprootOutput for PSBT v2");
    let p2tr_spk = tap_out.script_pubkey();
    let addr_v2 = tap_out
        .address(TapNetwork::Regtest)
        .expect("regtest P2TR address for PSBT v2");
    let funded_v2 = harness
        .fund_address(&addr_v2, &p2tr_spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund PSBT v2 P2TR address");
    let (_sink2, sink_spk_2) = harness.new_sink_address().await.expect("sink address v2");

    let raw_tx_v2 = build_psbt_v2_taproot_spend(
        &key_v2,
        internal_xonly_bytes,
        funded_v2.wire_txid,
        funded_v2.vout,
        funded_v2.value,
        p2tr_spk,
        sink_spk_2,
    );
    let btc_tx_v2 = BtcTx::consensus_decode(&mut raw_tx_v2.as_slice()).expect("decode PSBT v2 tx");
    assert_mempool_accept_broadcast_and_confirm(
        &harness,
        &hex::encode(&raw_tx_v2),
        &btc_tx_v2.compute_txid().to_string(),
        &funded_v2.txid_hex,
        funded_v2.vout,
    )
    .await;

    harness.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn regtest_rbf_fee_bump_replacement() {
    let Some(harness) = RegtestHarness::connect_or_spawn("regtest_rbf_fee_bump_replacement")
        .await
        .expect("regtest harness initialization")
    else {
        return;
    };

    let privkey = PrivateKey::random();
    let spk = build_p2wpkh_script(&hash160(&privkey.public_key().to_compressed()));
    let addr = regtest_address_from_script(&spk);

    let funded = harness
        .fund_address(&addr, &spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund RBF address");
    let (_sink_addr, sink_spk) = harness.new_sink_address().await.expect("sink address");

    let (orig_tx, repl_tx) = build_rbf_pair(
        &privkey,
        funded.wire_txid,
        funded.vout,
        funded.value,
        spk,
        sink_spk,
    );
    let orig_txid = hex::encode(orig_tx.txid());
    let repl_txid = hex::encode(repl_tx.txid());

    let client = harness.wallet();

    // 1. Broadcast low-fee RBF-signaling original transaction into mempool (unconfirmed).
    assert_mempool_accepted(client, &orig_tx.to_hex()).await;
    let sent_orig = client
        .sendrawtransaction(&orig_tx.to_hex())
        .await
        .expect("broadcast original RBF tx");
    assert_eq!(sent_orig, orig_txid);
    assert!(
        client.getmempoolentry(&orig_txid).await.is_ok(),
        "original RBF tx must be in mempool"
    );

    // 2. Broadcast higher-fee replacement transaction — replaces original in real bitcoind mempool!
    assert_mempool_accepted(client, &repl_tx.to_hex()).await;
    let sent_repl = client
        .sendrawtransaction(&repl_tx.to_hex())
        .await
        .expect("broadcast RBF replacement tx");
    assert_eq!(sent_repl, repl_txid);

    assert!(
        client.getmempoolentry(&repl_txid).await.is_ok(),
        "replacement tx must be in mempool"
    );
    assert!(
        client.getmempoolentry(&orig_txid).await.is_err(),
        "original tx must have been evicted from mempool by BIP125 RBF"
    );

    // 3. Mine 1 block and verify replacement confirmed while original never confirmed.
    harness
        .mine_blocks(1)
        .await
        .expect("mine RBF confirmation block");
    let repl_info = client
        .getrawtransaction(&repl_txid, true)
        .await
        .expect("getrawtransaction for replacement tx");
    let confirmations = repl_info
        .get("confirmations")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert!(
        confirmations >= 1,
        "RBF replacement tx must have confirmations >= 1, got {confirmations}"
    );
    assert!(
        client.getrawtransaction(&orig_txid, true).await.is_err(),
        "replaced original tx must NOT be confirmed on chain"
    );

    harness.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn regtest_cpfp_package_mined() {
    let Some(harness) = RegtestHarness::connect_or_spawn("regtest_cpfp_package_mined")
        .await
        .expect("regtest harness initialization")
    else {
        return;
    };

    let parent_key = PrivateKey::random();
    let child_key = PrivateKey::random();
    let parent_spk = build_p2wpkh_script(&hash160(&parent_key.public_key().to_compressed()));
    let child_spk = build_p2wpkh_script(&hash160(&child_key.public_key().to_compressed()));
    let parent_addr = regtest_address_from_script(&parent_spk);

    let funded = harness
        .fund_address(&parent_addr, &parent_spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund CPFP parent address");
    let (_sink_addr, sink_spk) = harness.new_sink_address().await.expect("sink address");

    let (parent_tx, child_tx, _parent_change) = build_cpfp_pair(
        &parent_key,
        &child_key,
        funded.wire_txid,
        funded.vout,
        funded.value,
        child_spk,
        sink_spk,
    );
    let parent_txid = hex::encode(parent_tx.txid());
    let child_txid = hex::encode(child_tx.txid());

    let client = harness.wallet();

    // 1. Broadcast low-fee parent (unconfirmed in mempool).
    assert_mempool_accepted(client, &parent_tx.to_hex()).await;
    let sent_parent = client
        .sendrawtransaction(&parent_tx.to_hex())
        .await
        .expect("broadcast CPFP parent tx");
    assert_eq!(sent_parent, parent_txid);
    assert!(client.getmempoolentry(&parent_txid).await.is_ok());

    // 2. Broadcast high-fee CPFP child spending parent's unconfirmed output.
    assert_mempool_accepted(client, &child_tx.to_hex()).await;
    let sent_child = client
        .sendrawtransaction(&child_tx.to_hex())
        .await
        .expect("broadcast CPFP child tx");
    assert_eq!(sent_child, child_txid);

    let child_mempool = client
        .getmempoolentry(&child_txid)
        .await
        .expect("CPFP child mempool entry");
    let ancestor_count = child_mempool
        .get("ancestorcount")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert_eq!(
        ancestor_count, 2,
        "CPFP child must track parent as ancestor (ancestorcount == 2)"
    );

    // 3. Mine 1 block and assert BOTH parent & child confirmed in the SAME block!
    harness
        .mine_blocks(1)
        .await
        .expect("mine CPFP package block");

    let parent_info = client
        .getrawtransaction(&parent_txid, true)
        .await
        .expect("getrawtransaction for confirmed CPFP parent");
    let child_info = client
        .getrawtransaction(&child_txid, true)
        .await
        .expect("getrawtransaction for confirmed CPFP child");

    let parent_confs = parent_info
        .get("confirmations")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let child_confs = child_info
        .get("confirmations")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert!(parent_confs >= 1, "CPFP parent must be confirmed");
    assert!(child_confs >= 1, "CPFP child must be confirmed");
    assert_eq!(
        parent_info.get("blockhash"),
        child_info.get("blockhash"),
        "CPFP parent and child MUST be mined in the same block"
    );

    harness.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn regtest_psbt_p2tr_social_recovery_2of3_checksigadd_absent_signer() {
    let Some(harness) = RegtestHarness::connect_or_spawn(
        "regtest_psbt_p2tr_social_recovery_2of3_checksigadd_absent_signer",
    )
    .await
    .expect("regtest harness initialization") else {
        return;
    };

    let owner = PrivateKey::random();
    let g0 = PrivateKey::random();
    let g1 = PrivateKey::random();
    let g2 = PrivateKey::random();

    let owner_x = XOnlyPublicKey::from_bytes(xonly_from_privkey(&owner)).unwrap();
    let g0_x = xonly_from_privkey(&g0);
    let g1_x = xonly_from_privkey(&g1);
    let g2_x = xonly_from_privkey(&g2);

    let recovery_script = build_social_recovery_2of3_checksigadd_script(
        SOCIAL_RECOVERY_CSV_BLOCKS,
        &g0_x,
        &g1_x,
        &g2_x,
    );
    let alt_2of2_script = build_2of2_checksigverify_script(&g0_x, &g1_x);

    let tree = TapTreeBuilder::new()
        .add_leaf(1, recovery_script.clone())
        .add_leaf(1, alt_2of2_script.clone())
        .build()
        .expect("build SocialRecovery 2-leaf MAST");
    let tap_out = TaprootOutput::with_script_tree(owner_x, &tree).expect("TaprootOutput");
    let cb_recovery = ControlBlock::for_leaf(
        &tree,
        &TapLeaf::new(recovery_script.clone()),
        owner_x,
        tap_out.parity,
    )
    .expect("ControlBlock for recovery leaf")
    .serialize();
    let cb_alt = ControlBlock::for_leaf(
        &tree,
        &TapLeaf::new(alt_2of2_script.clone()),
        owner_x,
        tap_out.parity,
    )
    .expect("ControlBlock for alt 2-of-2 leaf")
    .serialize();

    let regtest_addr = tap_out
        .address(TapNetwork::Regtest)
        .expect("regtest SocialRecovery P2TR address");
    let spk = tap_out.script_pubkey();

    // 1. Fund the SocialRecovery vault address (1 confirmation).
    let funded = harness
        .fund_address(&regtest_addr, &spk, FUND_AMOUNT_SATS)
        .await
        .expect("fund SocialRecovery P2TR address");
    let (_sink_addr, sink_spk) = harness.new_sink_address().await.expect("sink address");

    // 2. Build, airgap-sign (g0 + g2; g1 ABSENT), combine, and finalize via rustywallet-psbt.
    let raw_tx = build_psbt_social_recovery_2of3_checksigadd_spend(
        &g0,
        &g2,
        &recovery_script,
        &cb_recovery,
        &alt_2of2_script,
        &cb_alt,
        funded.wire_txid,
        funded.vout,
        funded.value,
        spk,
        sink_spk,
    );
    let tx_hex = hex::encode(&raw_tx);
    let btc_tx = BtcTx::consensus_decode(&mut raw_tx.as_slice()).expect("decode finalized tx");
    assert_eq!(btc_tx.input[0].witness.len(), 5);
    assert!(
        btc_tx.input[0].witness[1].is_empty(),
        "absent guardian g1 slot MUST be an empty witness item"
    );

    // 3. Before CSV matures (only 1 conf < 6 blocks), bitcoind MUST reject for BIP68 relative locktime.
    let early = harness
        .wallet()
        .testmempoolaccept(&[&tx_hex])
        .await
        .expect("early testmempoolaccept");
    assert!(
        !early[0].allowed,
        "CSV-locked SocialRecovery tx must be rejected before {} blocks mature",
        SOCIAL_RECOVERY_CSV_BLOCKS
    );

    // 4. Mine SOCIAL_RECOVERY_CSV_BLOCKS blocks so BIP68/BIP112 CSV matures, then broadcast & confirm!
    harness
        .mine_blocks(u64::from(SOCIAL_RECOVERY_CSV_BLOCKS))
        .await
        .expect("mine CSV maturity blocks");

    assert_mempool_accept_broadcast_and_confirm(
        &harness,
        &tx_hex,
        &btc_tx.compute_txid().to_string(),
        &funded.txid_hex,
        funded.vout,
    )
    .await;

    harness.shutdown().await.expect("clean shutdown");
}

// ===========================================================================
// OFFLINE BITCOIN 0.32 CRYPTOGRAPHIC CROSS-VALIDATION OF ALL 10 SCHEMES
// (ALWAYS runs — proves consensus validity locally even without bitcoind!)
// ===========================================================================

#[test]
fn offline_all_10_consensus_schemes_verified_by_bitcoin_032() {
    let secp = BtcSecp256k1::new();
    let sink_key = PrivateKey::from_bytes([0x99; 32]).unwrap();
    let sink_spk = build_p2wpkh_script(&hash160(&sink_key.public_key().to_compressed()));
    let dummy_wire_txid = [0x42u8; 32];

    // 1. P2PKH legacy
    {
        let privkey = PrivateKey::from_bytes([0x11; 32]).unwrap();
        let pubkey = privkey.public_key();
        let addr = P2PKHAddress::from_public_key(&pubkey, AddrNetwork::BitcoinTestnet)
            .unwrap()
            .to_string();
        let spk = build_p2pkh_script(&hash160(&pubkey.to_compressed()));
        assert_eq!(addr, regtest_address_from_script(&spk));

        let tx = build_p2pkh_spend(
            &privkey,
            dummy_wire_txid,
            0,
            FUND_AMOUNT_SATS,
            &spk,
            sink_spk.clone(),
        );
        let raw = tx.serialize();
        let btc_tx = BtcTx::consensus_decode(&mut raw.as_slice()).unwrap();
        assert_eq!(btc_tx.compute_txid().to_string(), hex::encode(tx.txid()));

        let ss = btc_tx.input[0].script_sig.as_bytes();
        let sig_len = ss[0] as usize;
        let sig_with_flag = &ss[1..1 + sig_len];
        assert_eq!(*sig_with_flag.last().unwrap(), 0x01);
        let der = btc_ecdsa::Signature::from_der(&sig_with_flag[..sig_len - 1]).unwrap();
        let pk_len = ss[1 + sig_len] as usize;
        let pk_bytes = &ss[2 + sig_len..2 + sig_len + pk_len];
        assert_eq!(pk_bytes, &pubkey.to_compressed());

        let cache = SighashCache::new(&btc_tx);
        let sh = cache
            .legacy_signature_hash(
                0,
                &ScriptBuf::from_bytes(spk),
                EcdsaSighashType::All.to_u32(),
            )
            .unwrap();
        secp.verify_ecdsa(
            &BtcMessage::from_digest(*sh.as_byte_array()),
            &der,
            &BtcPubKey::from_slice(pk_bytes).unwrap(),
        )
        .expect("bitcoin 0.32 must verify P2PKH legacy signature");
    }

    // 2. P2WPKH SegWit (BIP84)
    {
        let master = ExtendedPrivateKey::from_seed(&[0x84u8; 64], HdNetwork::Testnet).unwrap();
        let privkey = master
            .derive_path(&DerivationPath::parse("m/84'/1'/0'/0/0").unwrap())
            .unwrap()
            .private_key()
            .unwrap();
        let pk_comp = privkey.public_key().to_compressed();
        let spk = build_p2wpkh_script(&hash160(&pk_comp));
        let tx = build_p2wpkh_spend(
            &privkey,
            dummy_wire_txid,
            1,
            FUND_AMOUNT_SATS,
            sink_spk.clone(),
        );
        let raw = tx.serialize();
        let btc_tx = BtcTx::consensus_decode(&mut raw.as_slice()).unwrap();
        assert_eq!(btc_tx.compute_txid().to_string(), hex::encode(tx.txid()));
        assert_eq!(btc_tx.input[0].witness.len(), 2);

        let sig_bytes = &btc_tx.input[0].witness[0];
        let der = btc_ecdsa::Signature::from_der(&sig_bytes[..sig_bytes.len() - 1]).unwrap();
        let mut cache = SighashCache::new(&btc_tx);
        let sh = cache
            .p2wpkh_signature_hash(
                0,
                &ScriptBuf::from_bytes(spk),
                Amount::from_sat(FUND_AMOUNT_SATS),
                EcdsaSighashType::All,
            )
            .unwrap();
        secp.verify_ecdsa(
            &BtcMessage::from_digest(*sh.as_byte_array()),
            &der,
            &BtcPubKey::from_slice(&pk_comp).unwrap(),
        )
        .expect("bitcoin 0.32 must verify P2WPKH SegWit signature");
    }

    // 3. P2SH 2-of-3 Multisig via CoordinatorSession
    {
        let k1 = PrivateKey::from_bytes([0x12; 32]).unwrap();
        let k2 = PrivateKey::from_bytes([0x23; 32]).unwrap();
        let k3 = PrivateKey::from_bytes([0x34; 32]).unwrap();
        let wallet = MultisigWallet::from_pubkeys(
            2,
            vec![
                k1.public_key().to_compressed(),
                k2.public_key().to_compressed(),
                k3.public_key().to_compressed(),
            ],
            MultisigNetwork::Testnet,
        )
        .unwrap();
        let p2sh_spk = build_p2sh_script_pubkey(&wallet.redeem_script);
        assert_eq!(wallet.address_p2sh, regtest_address_from_script(&p2sh_spk));

        let tx = build_p2sh_multisig_coordinator_spend(
            &wallet,
            &k1,
            &k3,
            dummy_wire_txid,
            0,
            FUND_AMOUNT_SATS,
            sink_spk.clone(),
        );
        let raw = tx.serialize();
        let btc_tx = BtcTx::consensus_decode(&mut raw.as_slice()).unwrap();
        let ss = btc_tx.input[0].script_sig.as_bytes();
        assert_eq!(ss[0], 0x00, "CHECKMULTISIG OP_0 dummy byte");
        let sig1_len = ss[1] as usize;
        let sig1 = &ss[2..2 + sig1_len];
        let pos2 = 2 + sig1_len;
        let sig2_len = ss[pos2] as usize;
        let sig2 = &ss[pos2 + 1..pos2 + 1 + sig2_len];
        let pos_redeem = pos2 + 1 + sig2_len;
        // 2-of-3 redeemScript is 105 bytes -> OP_PUSHDATA1 (0x4c) + 0x69
        assert_eq!(ss[pos_redeem], 0x4c);
        assert_eq!(ss[pos_redeem + 1] as usize, wallet.redeem_script.len());
        assert_eq!(&ss[pos_redeem + 2..], wallet.redeem_script.as_slice());

        let cache = SighashCache::new(&btc_tx);
        let sh = cache
            .legacy_signature_hash(
                0,
                &ScriptBuf::from_bytes(wallet.redeem_script.clone()),
                EcdsaSighashType::All.to_u32(),
            )
            .unwrap();
        let msg = BtcMessage::from_digest(*sh.as_byte_array());
        // Sorted keys: find which two pubkeys signed
        let mut verified = 0;
        for sig in [sig1, sig2] {
            let der = btc_ecdsa::Signature::from_der(&sig[..sig.len() - 1]).unwrap();
            if wallet.config.public_keys().iter().any(|pk| {
                secp.verify_ecdsa(&msg, &der, &BtcPubKey::from_slice(pk).unwrap())
                    .is_ok()
            }) {
                verified += 1;
            }
        }
        assert_eq!(
            verified, 2,
            "bitcoin 0.32 must verify both P2SH multisig ECDSA sigs"
        );
    }

    // 4. P2TR Taproot Key-Path (BIP86)
    {
        let master = ExtendedPrivateKey::from_seed(&[0x86u8; 64], HdNetwork::Testnet).unwrap();
        let privkey = master
            .derive_path(&DerivationPath::parse("m/86'/1'/0'/0/0").unwrap())
            .unwrap()
            .private_key()
            .unwrap();
        let internal_bytes = xonly_from_privkey(&privkey);
        let tap_out =
            TaprootOutput::key_path_only(XOnlyPublicKey::from_bytes(internal_bytes).unwrap())
                .unwrap();
        let spk = tap_out.script_pubkey();
        assert_eq!(
            tap_out.address(TapNetwork::Regtest).unwrap(),
            regtest_address_from_script(&spk)
        );

        let tx = build_p2tr_key_path_spend(
            &privkey,
            dummy_wire_txid,
            0,
            FUND_AMOUNT_SATS,
            spk.clone(),
            sink_spk.clone(),
        );
        verify_single_taproot_key_path_tx(
            &secp,
            &tx.serialize(),
            FUND_AMOUNT_SATS,
            &spk,
            &internal_bytes,
        );
    }

    // 5. P2TR Taproot Script-Path (2-leaf MAST + ControlBlock)
    {
        let internal_priv = PrivateKey::from_bytes([0x41; 32]).unwrap();
        let leaf1_priv = PrivateKey::from_bytes([0x42; 32]).unwrap();
        let leaf2_priv = PrivateKey::from_bytes([0x43; 32]).unwrap();

        let internal_bytes = xonly_from_privkey(&internal_priv);
        let leaf1_bytes = xonly_from_privkey(&leaf1_priv);
        let leaf2_bytes = xonly_from_privkey(&leaf2_priv);
        let internal_xonly = XOnlyPublicKey::from_bytes(internal_bytes).unwrap();

        let leaf1_script = build_single_key_tapscript(&leaf1_bytes);
        let leaf2_script = build_single_key_tapscript(&leaf2_bytes);

        let tree = TapTreeBuilder::new()
            .add_leaf(1, leaf1_script.clone())
            .add_leaf(1, leaf2_script.clone())
            .build()
            .unwrap();
        let tap_out = TaprootOutput::with_script_tree(internal_xonly, &tree).unwrap();
        let cb = ControlBlock::for_leaf(
            &tree,
            &TapLeaf::new(leaf2_script.clone()),
            internal_xonly,
            tap_out.parity,
        )
        .unwrap();
        let spk = tap_out.script_pubkey();

        // Cross-check MAST output key & control block byte-for-byte against bitcoin 0.32!
        let btc_internal = UntweakedPublicKey::from_slice(&internal_bytes).unwrap();
        let btc_spend_info = TaprootBuilder::new()
            .add_leaf(1, ScriptBuf::from_bytes(leaf1_script))
            .unwrap()
            .add_leaf(1, ScriptBuf::from_bytes(leaf2_script.clone()))
            .unwrap()
            .finalize(&secp, btc_internal)
            .unwrap();
        assert_eq!(
            btc_spend_info
                .output_key()
                .to_x_only_public_key()
                .serialize(),
            tap_out.output_key.serialize()
        );
        let btc_cb = btc_spend_info
            .control_block(&(
                ScriptBuf::from_bytes(leaf2_script.clone()),
                BtcLeafVersion::TapScript,
            ))
            .unwrap();
        assert_eq!(
            cb.serialize(),
            btc_cb.serialize(),
            "2-leaf MAST ControlBlock must match bitcoin 0.32 byte-for-byte"
        );

        let tx = build_p2tr_script_path_spend(
            &leaf2_priv,
            &leaf2_script,
            &cb.serialize(),
            dummy_wire_txid,
            0,
            FUND_AMOUNT_SATS,
            spk.clone(),
            sink_spk.clone(),
        );
        let raw = tx.serialize();
        let btc_tx = BtcTx::consensus_decode(&mut raw.as_slice()).unwrap();
        assert_eq!(btc_tx.input[0].witness.len(), 3);
        let prevouts = vec![BtcTxOut {
            value: Amount::from_sat(FUND_AMOUNT_SATS),
            script_pubkey: ScriptBuf::from_bytes(spk),
        }];
        let btc_leaf_hash = BtcTapLeafHash::from_script(
            &ScriptBuf::from_bytes(leaf2_script),
            BtcLeafVersion::TapScript,
        );
        let mut cache = SighashCache::new(&btc_tx);
        let sh = cache
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&prevouts),
                btc_leaf_hash,
                TapSighashType::Default,
            )
            .unwrap();
        let sig = btc_schnorr::Signature::from_slice(&btc_tx.input[0].witness[0]).unwrap();
        let btc_leaf_xonly = UntweakedPublicKey::from_slice(&leaf2_bytes).unwrap();
        secp.verify_schnorr(
            &sig,
            &BtcMessage::from_digest(*sh.as_byte_array()),
            &btc_leaf_xonly,
        )
        .expect("bitcoin 0.32 must verify P2TR 2-leaf MAST script-path signature");
    }

    // 6. MuSig2 2-of-2 Tweaked Taproot Spend via CoordinatorSession
    {
        let sk1 = PrivateKey::from_bytes([0x61; 32]).unwrap();
        let sk2 = PrivateKey::from_bytes([0x62; 32]).unwrap();
        let mut key_agg = KeyAggContext::new(&[
            sk1.public_key().to_compressed(),
            sk2.public_key().to_compressed(),
        ])
        .unwrap();
        let internal_bytes = *key_agg.xonly_pubkey();
        key_agg.apply_taproot_tweak(None).unwrap();

        let tap_out = TaprootOutput::from_output_key(
            XOnlyPublicKey::from_bytes(*key_agg.xonly_pubkey()).unwrap(),
        );
        let spk = tap_out.script_pubkey();
        let tx = build_musig2_taproot_spend(
            &key_agg,
            &sk1,
            &sk2,
            dummy_wire_txid,
            0,
            FUND_AMOUNT_SATS,
            spk.clone(),
            sink_spk.clone(),
        );
        verify_single_taproot_key_path_tx(
            &secp,
            &tx.serialize(),
            FUND_AMOUNT_SATS,
            &spk,
            &internal_bytes,
        );
    }

    // 7. FROST 2-of-3 Threshold Taproot Spend via CoordinatorSession
    {
        let (kps, pkp) = run_frost_dkg(2, 3);
        let internal_bytes = pkp.group_public_key().to_xonly().unwrap();
        let tweaked_pkp = pkp.tweak_taproot(None).unwrap();
        let kp1 = kps[0].tweak_taproot(None).unwrap();
        let kp3 = kps[2].tweak_taproot(None).unwrap();
        let tap_out = TaprootOutput::from_output_key(
            XOnlyPublicKey::from_bytes(tweaked_pkp.group_public_key().to_xonly().unwrap()).unwrap(),
        );
        let spk = tap_out.script_pubkey();
        let tx = build_frost_taproot_spend(
            tweaked_pkp,
            kp1,
            kp3,
            dummy_wire_txid,
            0,
            FUND_AMOUNT_SATS,
            spk.clone(),
            sink_spk.clone(),
        );
        verify_single_taproot_key_path_tx(
            &secp,
            &tx.serialize(),
            FUND_AMOUNT_SATS,
            &spk,
            &internal_bytes,
        );
    }

    // 8. PSBT v0 (P2WPKH) + PSBT v2 (Taproot)
    {
        let key_v0 = PrivateKey::from_bytes([0x80; 32]).unwrap();
        let pk0 = key_v0.public_key().to_compressed();
        let spk0 = build_p2wpkh_script(&hash160(&pk0));
        let (b64_v0, raw_v0) = build_psbt_v0_p2wpkh_spend(
            &key_v0,
            dummy_wire_txid,
            0,
            FUND_AMOUNT_SATS,
            spk0.clone(),
            sink_spk.clone(),
        );
        assert!(b64_v0.parse::<BtcPsbt>().is_ok());
        let btc_tx0 = BtcTx::consensus_decode(&mut raw_v0.as_slice()).unwrap();
        let mut reenc0 = Vec::new();
        btc_tx0.consensus_encode(&mut reenc0).unwrap();
        assert_eq!(raw_v0, reenc0);

        let key_v2 = PrivateKey::from_bytes([0x82; 32]).unwrap();
        let internal_v2 = xonly_from_privkey(&key_v2);
        let tap_v2 =
            TaprootOutput::key_path_only(XOnlyPublicKey::from_bytes(internal_v2).unwrap()).unwrap();
        let spk2 = tap_v2.script_pubkey();
        let raw_v2 = build_psbt_v2_taproot_spend(
            &key_v2,
            internal_v2,
            dummy_wire_txid,
            0,
            FUND_AMOUNT_SATS,
            spk2.clone(),
            sink_spk.clone(),
        );
        verify_single_taproot_key_path_tx(&secp, &raw_v2, FUND_AMOUNT_SATS, &spk2, &internal_v2);
    }

    // 9. RBF fee-bump replacement pair
    {
        let key = PrivateKey::from_bytes([0x90; 32]).unwrap();
        let pk = key.public_key().to_compressed();
        let spk = build_p2wpkh_script(&hash160(&pk));
        let (orig, repl) = build_rbf_pair(
            &key,
            dummy_wire_txid,
            0,
            FUND_AMOUNT_SATS,
            spk.clone(),
            sink_spk.clone(),
        );
        for tx in [&orig, &repl] {
            let raw = tx.serialize();
            let btc_tx = BtcTx::consensus_decode(&mut raw.as_slice()).unwrap();
            let sig = &btc_tx.input[0].witness[0];
            let der = btc_ecdsa::Signature::from_der(&sig[..sig.len() - 1]).unwrap();
            let mut cache = SighashCache::new(&btc_tx);
            let sh = cache
                .p2wpkh_signature_hash(
                    0,
                    &ScriptBuf::from_bytes(spk.clone()),
                    Amount::from_sat(FUND_AMOUNT_SATS),
                    EcdsaSighashType::All,
                )
                .unwrap();
            secp.verify_ecdsa(
                &BtcMessage::from_digest(*sh.as_byte_array()),
                &der,
                &BtcPubKey::from_slice(&pk).unwrap(),
            )
            .expect("bitcoin 0.32 must verify RBF tx signature");
        }
        // BIP125 rule #4: fee increase >= replacement vsize * 1 sat/vB
        let orig_fee = FUND_AMOUNT_SATS - (orig.outputs[0].value + orig.outputs[1].value);
        let repl_fee = FUND_AMOUNT_SATS - (repl.outputs[0].value + repl.outputs[1].value);
        assert!(repl_fee - orig_fee >= repl.vsize() as u64);
    }

    // 10. CPFP parent + child package
    {
        let parent_key = PrivateKey::from_bytes([0xa1; 32]).unwrap();
        let child_key = PrivateKey::from_bytes([0xa2; 32]).unwrap();
        let parent_pk = parent_key.public_key().to_compressed();
        let child_pk = child_key.public_key().to_compressed();
        let parent_spk = build_p2wpkh_script(&hash160(&parent_pk));
        let child_spk = build_p2wpkh_script(&hash160(&child_pk));

        let (parent, child, parent_change) = build_cpfp_pair(
            &parent_key,
            &child_key,
            dummy_wire_txid,
            0,
            FUND_AMOUNT_SATS,
            child_spk.clone(),
            sink_spk,
        );
        let btc_parent = BtcTx::consensus_decode(&mut parent.serialize().as_slice()).unwrap();
        let btc_child = BtcTx::consensus_decode(&mut child.serialize().as_slice()).unwrap();

        // Child input 0 must reference parent txid & vout 1!
        assert_eq!(
            btc_child.input[0].previous_output.txid,
            btc_parent.compute_txid()
        );
        assert_eq!(btc_child.input[0].previous_output.vout, 1);

        // Verify both parent and child ECDSA signatures in bitcoin 0.32
        for (btc_tx, spk, val, pk) in [
            (&btc_parent, &parent_spk, FUND_AMOUNT_SATS, &parent_pk),
            (&btc_child, &child_spk, parent_change, &child_pk),
        ] {
            let sig = &btc_tx.input[0].witness[0];
            let der = btc_ecdsa::Signature::from_der(&sig[..sig.len() - 1]).unwrap();
            let mut cache = SighashCache::new(btc_tx);
            let sh = cache
                .p2wpkh_signature_hash(
                    0,
                    &ScriptBuf::from_bytes(spk.clone()),
                    Amount::from_sat(val),
                    EcdsaSighashType::All,
                )
                .unwrap();
            secp.verify_ecdsa(
                &BtcMessage::from_digest(*sh.as_byte_array()),
                &der,
                &BtcPubKey::from_slice(pk).unwrap(),
            )
            .expect("bitcoin 0.32 must verify CPFP tx signature");
        }
    }
}

fn verify_single_taproot_key_path_tx(
    secp: &BtcSecp256k1<bitcoin::secp256k1::All>,
    raw_tx: &[u8],
    prevout_value: u64,
    prevout_spk: &[u8],
    internal_xonly_bytes: &[u8; 32],
) {
    let btc_tx = BtcTx::consensus_decode(&mut &raw_tx[..]).expect("consensus_decode Taproot tx");
    let mut reencoded = Vec::new();
    btc_tx.consensus_encode(&mut reencoded).unwrap();
    assert_eq!(raw_tx, reencoded.as_slice(), "canonical witness encoding");

    assert_eq!(btc_tx.input[0].witness.len(), 1);
    assert_eq!(btc_tx.input[0].witness[0].len(), 64);

    let prevouts = vec![BtcTxOut {
        value: Amount::from_sat(prevout_value),
        script_pubkey: ScriptBuf::from_bytes(prevout_spk.to_vec()),
    }];
    let mut cache = SighashCache::new(&btc_tx);
    let sh = cache
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&prevouts), TapSighashType::Default)
        .unwrap();
    let sig = btc_schnorr::Signature::from_slice(&btc_tx.input[0].witness[0]).unwrap();
    let btc_internal = UntweakedPublicKey::from_slice(internal_xonly_bytes).unwrap();
    let (btc_tweaked, _) = btc_internal.tap_tweak(secp, None);
    assert_eq!(
        btc_tweaked.to_x_only_public_key().serialize(),
        &prevout_spk[2..34],
        "Taproot output key in scriptPubKey must match bitcoin 0.32 TapTweak"
    );
    secp.verify_schnorr(
        &sig,
        &BtcMessage::from_digest(*sh.as_byte_array()),
        &btc_tweaked.to_x_only_public_key(),
    )
    .expect("bitcoin 0.32 must verify Taproot key-path Schnorr signature");
}

#[test]
fn offline_psbt_social_recovery_2of3_checksigadd_absent_signer_verified_by_bitcoin_032() {
    let secp = BtcSecp256k1::new();
    let owner = PrivateKey::from_bytes([0xb0; 32]).unwrap();
    let g0 = PrivateKey::from_bytes([0xb1; 32]).unwrap();
    let g1 = PrivateKey::from_bytes([0xb2; 32]).unwrap();
    let g2 = PrivateKey::from_bytes([0xb3; 32]).unwrap();
    let sink_key = PrivateKey::from_bytes([0xb9; 32]).unwrap();
    let sink_spk = build_p2wpkh_script(&hash160(&sink_key.public_key().to_compressed()));

    let owner_bytes = xonly_from_privkey(&owner);
    let owner_x = XOnlyPublicKey::from_bytes(owner_bytes).unwrap();
    let g0_x = xonly_from_privkey(&g0);
    let g1_x = xonly_from_privkey(&g1);
    let g2_x = xonly_from_privkey(&g2);

    let recovery_script = build_social_recovery_2of3_checksigadd_script(
        SOCIAL_RECOVERY_CSV_BLOCKS,
        &g0_x,
        &g1_x,
        &g2_x,
    );
    let alt_2of2_script = build_2of2_checksigverify_script(&g0_x, &g1_x);

    let tree = TapTreeBuilder::new()
        .add_leaf(1, recovery_script.clone())
        .add_leaf(1, alt_2of2_script.clone())
        .build()
        .unwrap();
    let tap_out = TaprootOutput::with_script_tree(owner_x, &tree).unwrap();
    let cb_recovery = ControlBlock::for_leaf(
        &tree,
        &TapLeaf::new(recovery_script.clone()),
        owner_x,
        tap_out.parity,
    )
    .unwrap()
    .serialize();
    let cb_alt = ControlBlock::for_leaf(
        &tree,
        &TapLeaf::new(alt_2of2_script.clone()),
        owner_x,
        tap_out.parity,
    )
    .unwrap()
    .serialize();
    let spk = tap_out.script_pubkey();

    // Cross-check MAST output key & control block byte-for-byte against bitcoin 0.32
    let btc_internal = UntweakedPublicKey::from_slice(&owner_bytes).unwrap();
    let btc_spend_info = TaprootBuilder::new()
        .add_leaf(1, ScriptBuf::from_bytes(recovery_script.clone()))
        .unwrap()
        .add_leaf(1, ScriptBuf::from_bytes(alt_2of2_script.clone()))
        .unwrap()
        .finalize(&secp, btc_internal)
        .unwrap();
    assert_eq!(
        btc_spend_info
            .output_key()
            .to_x_only_public_key()
            .serialize(),
        tap_out.output_key.serialize()
    );
    let btc_cb = btc_spend_info
        .control_block(&(
            ScriptBuf::from_bytes(recovery_script.clone()),
            BtcLeafVersion::TapScript,
        ))
        .unwrap();
    assert_eq!(cb_recovery, btc_cb.serialize());

    let raw_tx = build_psbt_social_recovery_2of3_checksigadd_spend(
        &g0,
        &g2,
        &recovery_script,
        &cb_recovery,
        &alt_2of2_script,
        &cb_alt,
        [0x55u8; 32],
        0,
        FUND_AMOUNT_SATS,
        spk.clone(),
        sink_spk,
    );

    let btc_tx = BtcTx::consensus_decode(&mut raw_tx.as_slice()).unwrap();
    let mut reencoded = Vec::new();
    btc_tx.consensus_encode(&mut reencoded).unwrap();
    assert_eq!(raw_tx, reencoded);
    assert_eq!(btc_tx.version.0, 2);
    assert_eq!(
        btc_tx.input[0].sequence.to_consensus_u32(),
        SOCIAL_RECOVERY_CSV_BLOCKS
    );

    // Witness MUST be [sig_g2, [], sig_g0, recovery_script, cb_recovery]
    assert_eq!(btc_tx.input[0].witness.len(), 5);
    assert_eq!(btc_tx.input[0].witness[0].len(), 64);
    assert!(btc_tx.input[0].witness[1].is_empty());
    assert_eq!(btc_tx.input[0].witness[2].len(), 64);
    assert_eq!(&btc_tx.input[0].witness[3], recovery_script.as_slice());
    assert_eq!(&btc_tx.input[0].witness[4], cb_recovery.as_slice());

    let prevouts = vec![BtcTxOut {
        value: Amount::from_sat(FUND_AMOUNT_SATS),
        script_pubkey: ScriptBuf::from_bytes(spk),
    }];
    let btc_leaf_hash = BtcTapLeafHash::from_script(
        &ScriptBuf::from_bytes(recovery_script),
        BtcLeafVersion::TapScript,
    );
    let mut cache = SighashCache::new(&btc_tx);
    let sh = cache
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&prevouts),
            btc_leaf_hash,
            TapSighashType::Default,
        )
        .unwrap();
    let msg = BtcMessage::from_digest(*sh.as_byte_array());

    let sig_g2 = btc_schnorr::Signature::from_slice(&btc_tx.input[0].witness[0]).unwrap();
    let sig_g0 = btc_schnorr::Signature::from_slice(&btc_tx.input[0].witness[2]).unwrap();
    secp.verify_schnorr(
        &sig_g2,
        &msg,
        &UntweakedPublicKey::from_slice(&g2_x).unwrap(),
    )
    .expect("bitcoin 0.32 must verify g2 Schnorr sig on 2-of-3 OP_CHECKSIGADD leaf");
    secp.verify_schnorr(
        &sig_g0,
        &msg,
        &UntweakedPublicKey::from_slice(&g0_x).unwrap(),
    )
    .expect("bitcoin 0.32 must verify g0 Schnorr sig on 2-of-3 OP_CHECKSIGADD leaf");
}
