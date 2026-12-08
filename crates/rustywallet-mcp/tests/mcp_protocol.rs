//! End-to-end integration tests for `rustywallet-mcp`.
//!
//! Exercises the full JSON-RPC 2.0 MCP protocol lifecycle over both newline-delimited
//! and `Content-Length` framed transports, every offline Bitcoin tool, non-custodial
//! policy enforcement (Allowed / RequiresHumanApproval / Denied + rolling 24h budget),
//! watch-only private key rejection, and adversarial/malformed/OOM/UTF-8 inputs.

use rustywallet_address::{Network as AddrNetwork, P2PKHAddress, P2WPKHAddress};
use rustywallet_hd::{ExtendedPrivateKey, Network as HdNetwork};
use rustywallet_keys::private_key::PrivateKey;
use rustywallet_lightning::{
    bolt11::{InvoiceBuilder, Network as LightningNetwork},
    bolt12::OfferBuilder,
    PaymentPreimage,
};
use rustywallet_mcp::{
    BitcoinNetworkKind, JsonRpcResponse, McpServer, PolicyDecision, PolicyEngine, ProposedOutput,
    ProposedSpend, RequestId, SpendingPolicy, INVALID_PARAMS, INVALID_REQUEST, MAX_MESSAGE_BYTES,
    METHOD_NOT_FOUND, PARSE_ERROR, ROLLING_WINDOW_SECS,
};
use rustywallet_psbt::{Psbt, TxOut};
use rustywallet_signer::{
    bitcoin::sign_bitcoin_message,
    ethereum::{
        format_address as format_eth_address, public_key_to_address, sign_ethereum_message,
    },
    schnorr::{sign_schnorr, SchnorrSigner},
};
use rustywallet_tx::{Transaction, TxInput, TxOutput};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn rpc_call(server: &mut McpServer, id: i64, method: &str, params: Value) -> JsonRpcResponse {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    server
        .handle_raw_json(&req.to_string())
        .await
        .expect("request with id must produce response")
}

async fn call_tool_json(server: &mut McpServer, id: i64, name: &str, args: Value) -> (Value, bool) {
    let resp = rpc_call(
        server,
        id,
        "tools/call",
        json!({
            "name": name,
            "arguments": args,
        }),
    )
    .await;
    assert!(
        resp.error.is_none(),
        "tool '{}' returned unexpected RPC error: {:?}",
        name,
        resp.error
    );
    let result = resp.result.expect("result present");
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = result["content"][0]["text"]
        .as_str()
        .expect("content[0].text present");
    let parsed: Value = serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("tool '{}' returned non-JSON text '{}': {}", name, text, e));
    (parsed, is_error)
}

fn bip32_vector2_keys() -> (String, String, String, String) {
    let seed = hex::decode(
        "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
    )
    .unwrap();
    let master_main = ExtendedPrivateKey::from_seed(&seed, HdNetwork::Mainnet).unwrap();
    let master_test = ExtendedPrivateKey::from_seed(&seed, HdNetwork::Testnet).unwrap();
    (
        master_main.to_xprv(),
        master_main.extended_public_key().to_xpub(),
        master_test.to_xprv(),
        master_test.extended_public_key().to_xpub(),
    )
}

// ---------------------------------------------------------------------------
// 1. Full MCP Protocol Lifecycle (Initialize, Ping, Tools, Resources, Prompts)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_mcp_lifecycle_resources_and_prompts() {
    let mut server = McpServer::default();
    assert!(!server.is_initialized());

    // initialize
    let init = rpc_call(
        &mut server,
        1,
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0.0" }
        }),
    )
    .await;
    assert!(init.error.is_none());
    let init_res = init.result.unwrap();
    assert_eq!(init_res["protocolVersion"], "2024-11-05");
    assert_eq!(init_res["serverInfo"]["name"], "rustywallet-mcp");
    assert!(init_res["capabilities"]["tools"].is_object());
    assert!(init_res["capabilities"]["resources"].is_object());
    assert!(init_res["capabilities"]["prompts"].is_object());
    assert!(server.is_initialized());

    // notifications/initialized MUST NOT return a response
    let notif = server
        .handle_raw_json(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        .await;
    assert!(notif.is_none());

    // ping
    let ping = rpc_call(&mut server, 2, "ping", json!({})).await;
    assert_eq!(ping.result, Some(json!({})));

    // tools/list
    let tools_resp = rpc_call(&mut server, 3, "tools/list", json!({})).await;
    let tools = tools_resp.result.unwrap()["tools"]
        .as_array()
        .unwrap()
        .clone();
    let expected_min = if cfg!(feature = "network") { 18 } else { 15 };
    assert_eq!(tools.len(), expected_min);
    for t in &tools {
        assert!(t["name"].as_str().unwrap().starts_with("bitcoin_"));
        assert!(!t["description"].as_str().unwrap().is_empty());
        assert_eq!(t["inputSchema"]["type"], "object");
    }

    // resources/list & resources/read
    let res_list = rpc_call(&mut server, 4, "resources/list", json!({})).await;
    let resources = res_list.result.unwrap()["resources"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(resources.len(), 2);

    let policy_res = rpc_call(
        &mut server,
        5,
        "resources/read",
        json!({ "uri": "rustywallet://policy" }),
    )
    .await;
    let policy_text = policy_res.result.unwrap()["contents"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let policy_json: Value = serde_json::from_str(&policy_text).unwrap();
    assert_eq!(policy_json["watch_only"], true);
    assert_eq!(policy_json["policy"]["allow_mainnet"], false);
    assert_eq!(policy_json["remaining_daily_budget_sats"], 500_000);

    let cap_res = rpc_call(
        &mut server,
        6,
        "resources/read",
        json!({ "uri": "rustywallet://capabilities" }),
    )
    .await;
    let cap_text = cap_res.result.unwrap()["contents"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let cap_json: Value = serde_json::from_str(&cap_text).unwrap();
    assert_eq!(cap_json["watch_only"], true);
    assert_eq!(cap_json["private_keys_handled"], false);
    assert_eq!(cap_json["tool_count"], expected_min);

    // prompts/list & prompts/get
    let prompts_resp = rpc_call(&mut server, 7, "prompts/list", json!({})).await;
    let prompts = prompts_resp.result.unwrap()["prompts"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(prompts.len(), 3);

    for (prompt_name, prompt_args) in [
        (
            "audit_psbt",
            json!({ "psbt": "cHNidP8=", "network": "testnet" }),
        ),
        (
            "plan_fee_bump",
            json!({ "raw_tx_hex": "02000000", "target_fee_rate_sat_vb": "25" }),
        ),
        (
            "verify_receive_descriptor",
            json!({ "descriptor": "wpkh(tpub...)", "network": "testnet" }),
        ),
    ] {
        let p = rpc_call(
            &mut server,
            8,
            "prompts/get",
            json!({ "name": prompt_name, "arguments": prompt_args }),
        )
        .await;
        assert!(
            p.error.is_none(),
            "prompt '{}' failed: {:?}",
            prompt_name,
            p.error
        );
        let msgs = p.result.unwrap()["messages"].as_array().unwrap().clone();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["role"], "user");
    }
}

// ---------------------------------------------------------------------------
// 2. All Offline Core Tools End-to-End Verification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_all_offline_bitcoin_tools() {
    let mut server = McpServer::default();
    let (xprv_main, xpub_main, xprv_test, tpub_test) = bip32_vector2_keys();

    // 1) bitcoin_address_inspect
    let (satoshi, err) = call_tool_json(
        &mut server,
        10,
        "bitcoin_address_inspect",
        json!({ "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" }),
    )
    .await;
    assert!(!err);
    assert_eq!(satoshi["valid"], true);
    assert_eq!(satoshi["network"], "mainnet");
    assert_eq!(satoshi["address_type"], "P2PKH");
    assert_eq!(
        satoshi["electrum_scripthash"],
        "8b01df4e368ea28f8dc0423bcf7a4923e3a12d307c875e47a0cfbf90b5c39161"
    );

    let (tb1q, _) = call_tool_json(
        &mut server,
        11,
        "bitcoin_address_inspect",
        json!({ "address": "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx" }),
    )
    .await;
    assert_eq!(tb1q["valid"], true);
    assert_eq!(tb1q["network"], "testnet");
    assert_eq!(tb1q["address_type"], "P2WPKH");

    let (bad_addr, _) = call_tool_json(
        &mut server,
        12,
        "bitcoin_address_inspect",
        json!({ "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb" }),
    )
    .await;
    assert_eq!(bad_addr["valid"], false);

    // 2) bitcoin_xpub_derive (BIP44 / BIP49 / BIP84 / BIP86 + tpub + xprv rejection)
    for (scheme, prefix) in [
        ("bip44", "1"),
        ("bip49", "3"),
        ("bip84", "bc1q"),
        ("bip86", "bc1p"),
    ] {
        let (res, is_err) = call_tool_json(
            &mut server,
            13,
            "bitcoin_xpub_derive",
            json!({ "xpub": xpub_main, "scheme": scheme, "change": 0, "start_index": 0, "count": 3 }),
        )
        .await;
        assert!(!is_err);
        assert_eq!(res["watch_only"], true);
        let addrs = res["addresses"].as_array().unwrap();
        assert_eq!(addrs.len(), 3);
        assert!(addrs[0]["address"].as_str().unwrap().starts_with(prefix));
    }

    let (tpub_res, _) = call_tool_json(
        &mut server,
        14,
        "bitcoin_xpub_derive",
        json!({ "xpub": tpub_test, "scheme": "bip84", "count": 2 }),
    )
    .await;
    assert_eq!(tpub_res["network"], "testnet");
    assert!(tpub_res["addresses"][0]["address"]
        .as_str()
        .unwrap()
        .starts_with("tb1q"));

    // Watch-only guarantee: xprv/tprv MUST be rejected and NEVER echoed
    for secret in [&xprv_main, &xprv_test] {
        let rej = rpc_call(
            &mut server,
            15,
            "tools/call",
            json!({ "name": "bitcoin_xpub_derive", "arguments": { "xpub": secret } }),
        )
        .await;
        let rpc_err = rej.error.expect("xprv must fail");
        assert_eq!(rpc_err.code, INVALID_PARAMS);
        assert!(!rpc_err.message.contains(secret.as_str()));
    }

    // 3) bitcoin_descriptor_inspect & 4) bitcoin_descriptor_derive
    let ranged_desc = format!("wpkh({}/0/*)", xpub_main);
    let (desc_info, is_err) = call_tool_json(
        &mut server,
        16,
        "bitcoin_descriptor_inspect",
        json!({ "descriptor": ranged_desc }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(desc_info["valid"], true);
    assert_eq!(desc_info["descriptor_type"], "wpkh");
    assert_eq!(desc_info["is_segwit"], true);
    assert_eq!(desc_info["has_wildcard"], true);
    let canonical = desc_info["canonical_with_checksum"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(canonical.contains('#'));

    // Reject xprv inside descriptor
    let xprv_desc = format!("wpkh({}/0/*)", xprv_main);
    let desc_rej = rpc_call(
        &mut server,
        17,
        "tools/call",
        json!({ "name": "bitcoin_descriptor_inspect", "arguments": { "descriptor": xprv_desc } }),
    )
    .await;
    assert_eq!(desc_rej.error.as_ref().unwrap().code, INVALID_PARAMS);
    assert!(!desc_rej.error.unwrap().message.contains(&xprv_main));

    let (desc_derived, is_err) = call_tool_json(
        &mut server,
        18,
        "bitcoin_descriptor_derive",
        json!({ "descriptor": canonical, "network": "testnet", "start_index": 0, "count": 3 }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(desc_derived["derived"].as_array().unwrap().len(), 3);
    assert!(desc_derived["derived"][0]["address"]
        .as_str()
        .unwrap()
        .starts_with("tb1q"));

    // 5) bitcoin_tx_estimate_fee
    let (fee_est, is_err) = call_tool_json(
        &mut server,
        19,
        "bitcoin_tx_estimate_fee",
        json!({
            "inputs": 1,
            "outputs": 2,
            "input_type": "p2wpkh",
            "output_type": "p2wpkh",
            "fee_rate_sat_vb": 10,
            "check_dust_sats": 200
        }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(fee_est["is_dust"], true);
    assert_eq!(fee_est["estimated_vsize"], 141);
    assert_eq!(fee_est["estimated_fee_sats"], 1410);

    // 6) bitcoin_taproot_tweak (official BIP86 test vector!)
    let (tr_res, is_err) = call_tool_json(
        &mut server,
        20,
        "bitcoin_taproot_tweak",
        json!({
            "internal_pubkey": "03cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115",
            "network": "mainnet"
        }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(
        tr_res["address"],
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    );
    assert_eq!(
        tr_res["output_key_xonly_hex"],
        "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c"
    );

    // 7) bitcoin_lightning_decode (BOLT11 + BOLT12)
    let preimage = PaymentPreimage::random();
    let payment_hash = preimage.payment_hash();
    let ln_sk = secp256k1::SecretKey::from_slice(&[0x11u8; 32]).unwrap();
    let bolt11 = InvoiceBuilder::new(LightningNetwork::Testnet)
        .amount_sats(21_000)
        .payment_hash(payment_hash)
        .description("MCP coffee")
        .build_signed(&ln_sk)
        .unwrap();
    let (b11_res, is_err) = call_tool_json(
        &mut server,
        21,
        "bitcoin_lightning_decode",
        json!({ "payment_request": format!("lightning:{}", bolt11.raw()) }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(b11_res["kind"], "bolt11_invoice");
    assert_eq!(b11_res["amount_msat"], 21_000_000);
    assert_eq!(b11_res["description"], "MCP coffee");

    let bolt12 = OfferBuilder::new()
        .description("Monthly sats")
        .amount_msats(50_000)
        .build()
        .unwrap();
    let (b12_res, is_err) = call_tool_json(
        &mut server,
        22,
        "bitcoin_lightning_decode",
        json!({ "payment_request": bolt12.encode() }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(b12_res["kind"], "bolt12_offer");
    assert_eq!(b12_res["description"], "Monthly sats");
    assert_eq!(b12_res["amount_msat"], 50_000);

    // 8) bitcoin_verify_signature (BIP-137, EIP-191, BIP340)
    let key = PrivateKey::random();
    let pubkey = key.public_key();
    let p2pkh_addr = P2PKHAddress::from_public_key(&pubkey, AddrNetwork::BitcoinMainnet)
        .unwrap()
        .to_string();
    let p2wpkh_addr = P2WPKHAddress::from_public_key(&pubkey, AddrNetwork::BitcoinTestnet)
        .unwrap()
        .to_string();
    let btc_sig = sign_bitcoin_message(&key, "Verify MCP").unwrap();

    let (v_p2pkh, _) = call_tool_json(
        &mut server,
        23,
        "bitcoin_verify_signature",
        json!({
            "scheme": "bip137",
            "target": p2pkh_addr,
            "message": "Verify MCP",
            "signature": btc_sig
        }),
    )
    .await;
    assert_eq!(v_p2pkh["valid"], true);

    let (v_p2wpkh, _) = call_tool_json(
        &mut server,
        24,
        "bitcoin_verify_signature",
        json!({
            "scheme": "bip137",
            "target": p2wpkh_addr,
            "message": "Verify MCP",
            "signature": btc_sig
        }),
    )
    .await;
    assert_eq!(v_p2wpkh["valid"], true);

    let eth_addr = format_eth_address(&public_key_to_address(&pubkey));
    let eth_sig = sign_ethereum_message(&key, b"Hello EIP-191").unwrap();
    let (v_eth, _) = call_tool_json(
        &mut server,
        25,
        "bitcoin_verify_signature",
        json!({
            "scheme": "eip191",
            "target": eth_addr,
            "message": "Hello EIP-191",
            "signature": eth_sig.to_ethereum_hex()
        }),
    )
    .await;
    assert_eq!(v_eth["valid"], true);

    let schnorr_digest: [u8; 32] = Sha256::digest(b"Hello BIP340").into();
    let schnorr_sig = sign_schnorr(&key, &schnorr_digest).unwrap();
    let xonly_hex = hex::encode(key.x_only_public_key().serialize());
    let (v_schnorr, _) = call_tool_json(
        &mut server,
        26,
        "bitcoin_verify_signature",
        json!({
            "scheme": "bip340",
            "target": xonly_hex,
            "message": "Hello BIP340",
            "signature": hex::encode(schnorr_sig.serialize()),
            "hash_message": true
        }),
    )
    .await;
    assert_eq!(v_schnorr["valid"], true);

    // 9) bitcoin_multisig_session_create (ECDSA, MuSig2, FROST)
    let pk1 = PrivateKey::random().public_key().to_compressed();
    let pk2 = PrivateKey::random().public_key().to_compressed();
    let pk3 = PrivateKey::random().public_key().to_compressed();
    let msg_hex = "ab".repeat(32);

    let (ecdsa_sess, is_err) = call_tool_json(
        &mut server,
        27,
        "bitcoin_multisig_session_create",
        json!({
            "scheme": "ecdsa",
            "message_hex": msg_hex,
            "network": "testnet",
            "script_type": "p2wsh",
            "threshold": 2,
            "pubkeys": [hex::encode(pk1), hex::encode(pk2), hex::encode(pk3)],
            "timeout_secs": 3600
        }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(ecdsa_sess["watch_only"], true);
    assert_eq!(ecdsa_sess["threshold"], 2);
    assert_eq!(ecdsa_sess["total_participants"], 3);
    assert_eq!(ecdsa_sess["state"], "CollectingSignatures");
    assert_eq!(ecdsa_sess["proposal_message"]["type"], "session_proposal");

    let (musig_sess, is_err) = call_tool_json(
        &mut server,
        28,
        "bitcoin_multisig_session_create",
        json!({
            "scheme": "musig2",
            "message_hex": msg_hex,
            "network": "testnet",
            "pubkeys": [hex::encode(pk1), hex::encode(pk2)],
            "taproot_tweak": true
        }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(musig_sess["state"], "CollectingNonces");
    assert!(musig_sess["taproot_address"]
        .as_str()
        .unwrap()
        .starts_with("tb1p"));

    let (frost_sess, is_err) = call_tool_json(
        &mut server,
        29,
        "bitcoin_multisig_session_create",
        json!({
            "scheme": "frost",
            "message_hex": msg_hex,
            "network": "testnet",
            "threshold": 2,
            "group_pubkey": hex::encode(pk1),
            "verification_shares": [
                { "id": 1, "pubkey": hex::encode(pk1) },
                { "id": 2, "pubkey": hex::encode(pk2) },
                { "id": 3, "pubkey": hex::encode(pk3) }
            ]
        }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(frost_sess["threshold"], 2);
    assert_eq!(frost_sess["total_participants"], 3);
    assert_eq!(frost_sess["state"], "CollectingNonces");
    assert!(frost_sess["taproot_address"]
        .as_str()
        .unwrap()
        .starts_with("tb1p"));
}

// ---------------------------------------------------------------------------
// 3. Full PSBT Pipeline: Build -> Inspect -> Sign -> Combine -> Finalize/Extract -> Tx Inspect
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_psbt_end_to_end_pipeline() {
    let mut server = McpServer::default();
    let signer_key = PrivateKey::random();
    let signer_pub = signer_key.public_key();
    let input_addr = P2WPKHAddress::from_public_key(&signer_pub, AddrNetwork::BitcoinTestnet)
        .unwrap()
        .to_string();
    let dest_addr = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let change_addr = input_addr.clone();

    // Build unsigned PSBT (20,000 sats <= 50,000 approval threshold => Allowed)
    let (built, is_err) = call_tool_json(
        &mut server,
        100,
        "bitcoin_psbt_build_unsigned",
        json!({
            "network": "testnet",
            "utxos": [{
                "txid": "11".repeat(32),
                "vout": 0,
                "value_sats": 100_000,
                "address": input_addr
            }],
            "outputs": [{
                "address": dest_addr,
                "amount_sats": 20_000
            }],
            "change_address": change_addr,
            "fee_rate_sat_vb": 5,
            "rbf": true
        }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(built["allowed"], true);
    assert_eq!(built["human_approval_required"], false);
    assert_eq!(built["policy_decision"]["status"], "allowed");
    assert_eq!(built["remaining_daily_budget_sats"], 480_000);
    let psbt_b64 = built["psbt_base64"].as_str().unwrap().to_string();

    // Inspect PSBT
    let (inspected, is_err) = call_tool_json(
        &mut server,
        101,
        "bitcoin_psbt_inspect",
        json!({ "psbt": psbt_b64, "network": "testnet" }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(inspected["version"], 0);
    assert_eq!(inspected["input_count"], 1);
    assert_eq!(inspected["output_count"], 2);
    assert_eq!(inspected["total_input_sats"], 100_000);
    assert_eq!(inspected["is_finalized"], false);

    // Dry-run policy check on the PSBT (must NOT consume more budget!)
    let (check, is_err) = call_tool_json(
        &mut server,
        102,
        "bitcoin_policy_check",
        json!({ "psbt": psbt_b64, "network": "testnet" }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(check["remaining_daily_budget_sats"], 480_000);

    // Sign externally (outside MCP!) using rustywallet-psbt, then combine + finalize/extract via MCP
    let mut signed_psbt = Psbt::from_base64(&psbt_b64).unwrap();
    let signed_count = signed_psbt.sign(&signer_key).unwrap();
    assert_eq!(signed_count, 1);
    let signed_b64 = signed_psbt.to_base64();

    // Combine unsigned + signed PSBT via MCP
    let (combined, is_err) = call_tool_json(
        &mut server,
        103,
        "bitcoin_psbt_combine",
        json!({ "psbts": [psbt_b64, signed_b64] }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(combined["partial_sig_counts"][0], 1);
    let combined_b64 = combined["psbt_base64"].as_str().unwrap().to_string();

    // Finalize & extract raw transaction via MCP
    let (extracted, is_err) = call_tool_json(
        &mut server,
        104,
        "bitcoin_psbt_finalize_extract",
        json!({ "psbt": combined_b64 }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(extracted["segwit"], true);
    let raw_tx_hex = extracted["raw_tx_hex"].as_str().unwrap().to_string();
    assert_eq!(extracted["txid"], built["unsigned_txid"]);

    // Inspect the extracted signed transaction via bitcoin_tx_inspect
    let (decoded, is_err) = call_tool_json(
        &mut server,
        105,
        "bitcoin_tx_inspect",
        json!({ "raw_tx_hex": raw_tx_hex }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(decoded["txid"], extracted["txid"]);
    assert_eq!(decoded["segwit"], true);
    assert_eq!(decoded["rbf_enabled"], true);
    assert_eq!(decoded["inputs"][0]["witness_items"], 2);
}

// ---------------------------------------------------------------------------
// 4. Policy Engine Enforcement (Allow / RequireApproval / Deny / Rolling 24h / Redacted Debug)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_policy_enforcement_allow_approve_deny_and_rolling_budget() {
    let allowlisted_dest = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let unapproved_dest = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7";

    let policy = SpendingPolicy {
        allow_mainnet: false,
        max_sats_per_tx: 80_000,
        daily_limit_sats: 100_000,
        require_allowlist: true,
        allowed_destinations: vec![allowlisted_dest.to_string()],
        require_human_approval_above_sats: Some(40_000),
        max_fee_rate_sat_vb: 50,
        max_fee_sats: 10_000,
    };

    // Debug output MUST redact allowlisted destinations
    let dbg = format!("{:?}", policy);
    assert!(!dbg.contains(allowlisted_dest));
    assert!(dbg.contains("redacted"));

    let mut server = McpServer::new(policy.clone());

    // 1) Mainnet spend DENIED by default (no PSBT returned)
    let (main_denial, is_err) = call_tool_json(
        &mut server,
        200,
        "bitcoin_psbt_build_unsigned",
        json!({
            "network": "mainnet",
            "utxos": [{
                "txid": "22".repeat(32),
                "vout": 0,
                "value_sats": 50_000,
                "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
            }],
            "outputs": [{
                "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                "amount_sats": 10_000
            }],
            "fee_rate_sat_vb": 5
        }),
    )
    .await;
    assert!(is_err);
    assert_eq!(main_denial["allowed"], false);
    assert_eq!(main_denial["policy_decision"]["status"], "denied");
    assert!(main_denial.get("psbt_base64").is_none());

    // 2) Non-allowlisted recipient DENIED
    let (non_allow, is_err) = call_tool_json(
        &mut server,
        201,
        "bitcoin_psbt_build_unsigned",
        json!({
            "network": "testnet",
            "utxos": [{
                "txid": "22".repeat(32),
                "vout": 0,
                "value_sats": 50_000,
                "address": allowlisted_dest
            }],
            "outputs": [{
                "address": unapproved_dest,
                "amount_sats": 10_000
            }],
            "change_address": allowlisted_dest,
            "fee_rate_sat_vb": 5
        }),
    )
    .await;
    assert!(is_err);
    assert_eq!(non_allow["policy_decision"]["status"], "denied");

    // 3) Non-allowlisted change address ALSO DENIED (prevents change-address exfiltration!)
    let (bad_change, is_err) = call_tool_json(
        &mut server,
        202,
        "bitcoin_psbt_build_unsigned",
        json!({
            "network": "testnet",
            "utxos": [{
                "txid": "22".repeat(32),
                "vout": 0,
                "value_sats": 50_000,
                "address": allowlisted_dest
            }],
            "outputs": [{
                "address": allowlisted_dest,
                "amount_sats": 10_000
            }],
            "change_address": unapproved_dest,
            "fee_rate_sat_vb": 5
        }),
    )
    .await;
    assert!(is_err);
    assert_eq!(bad_change["policy_decision"]["status"], "denied");

    // 4) Excessive fee rate DENIED (> 50 sat/vB)
    let (high_fee, is_err) = call_tool_json(
        &mut server,
        203,
        "bitcoin_psbt_build_unsigned",
        json!({
            "network": "testnet",
            "utxos": [{
                "txid": "22".repeat(32),
                "vout": 0,
                "value_sats": 50_000,
                "address": allowlisted_dest
            }],
            "outputs": [{
                "address": allowlisted_dest,
                "amount_sats": 10_000
            }],
            "change_address": allowlisted_dest,
            "fee_rate_sat_vb": 60
        }),
    )
    .await;
    assert!(is_err);
    assert_eq!(high_fee["policy_decision"]["status"], "denied");

    // 5) RequiresHumanApproval (55,000 > 40,000 threshold, <= 80,000 max_tx)
    let (needs_human, is_err) = call_tool_json(
        &mut server,
        204,
        "bitcoin_psbt_build_unsigned",
        json!({
            "network": "testnet",
            "utxos": [{
                "txid": "22".repeat(32),
                "vout": 0,
                "value_sats": 90_000,
                "address": allowlisted_dest
            }],
            "outputs": [{
                "address": allowlisted_dest,
                "amount_sats": 55_000
            }],
            "change_address": allowlisted_dest,
            "fee_rate_sat_vb": 5
        }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(needs_human["human_approval_required"], true);
    assert_eq!(
        needs_human["policy_decision"]["status"],
        "requires_human_approval"
    );
    assert!(needs_human["psbt_base64"].as_str().is_some());

    // 6) Per-tx limit DENIED (85,000 > 80,000)
    let (over_tx, is_err) = call_tool_json(
        &mut server,
        205,
        "bitcoin_policy_check",
        json!({
            "network": "testnet",
            "outputs": [{ "address": allowlisted_dest, "amount_sats": 85_000 }],
            "fee_sats": 500,
            "vsize": 141
        }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(over_tx["decision"]["status"], "denied");

    // 7) Rolling 24h budget enforcement & expiry unit verification
    let mut engine = PolicyEngine::new(policy);
    let t0 = 1_700_000_000u64;
    let spend_40k = ProposedSpend {
        network: BitcoinNetworkKind::Testnet,
        outputs: vec![ProposedOutput {
            address: Some(allowlisted_dest.to_string()),
            script_pubkey_hex: None,
            amount_sats: 40_000,
            is_change: false,
        }],
        fee_sats: 700,
        fee_rate_sat_vb: None,
        vsize: Some(141),
    };
    assert_eq!(
        engine.evaluate_spend_at(&spend_40k, t0),
        PolicyDecision::Allowed
    );
    engine.try_record_spend_at(40_000, t0, None).unwrap();
    engine.try_record_spend_at(40_000, t0 + 100, None).unwrap();
    assert_eq!(engine.remaining_daily_budget_at(t0 + 200), 20_000);
    // Third 40k spend within 24h exceeds 100k daily limit -> Denied
    assert!(engine.evaluate_spend_at(&spend_40k, t0 + 200).is_denied());
    // After 24h window passes, budget resets -> Allowed
    let after_24h = t0 + ROLLING_WINDOW_SECS + 101;
    assert_eq!(engine.remaining_daily_budget_at(after_24h), 100_000);
    assert_eq!(
        engine.evaluate_spend_at(&spend_40k, after_24h),
        PolicyDecision::Allowed
    );

    // 8) PSBT missing witness_utxo fails closed in evaluate_psbt
    let mut tx = Transaction::new();
    tx.inputs.push(TxInput::new([0u8; 32], 0));
    tx.outputs.push(TxOutput::new(
        10_000,
        vec![
            0x00, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    ));
    let incomplete_psbt = Psbt::from_unsigned_tx(tx.serialize_legacy()).unwrap();
    let report = engine
        .evaluate_psbt(&incomplete_psbt, Some(BitcoinNetworkKind::Testnet))
        .unwrap();
    assert!(report.decision.is_denied());
    assert!(report.fee_sats.is_none());

    // Ensure TxOut import used cleanly
    let _ = TxOut::new(1000, vec![0x51]);
}

// ---------------------------------------------------------------------------
// 5. Transport Framing (Newline & Content-Length) + Malformed/OOM/UTF-8 Fuzzing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_stdio_newline_framing_and_adversarial_inputs() {
    let (mut client_w, server_r) = tokio::io::duplex(64 * 1024);
    let (server_w, client_r) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        let mut server = McpServer::default();
        server.run_io(BufReader::new(server_r), server_w).await
    });

    let mut reader = BufReader::new(client_r);

    // 1. Invalid UTF-8 line -> -32700 Parse Error, server must NOT crash
    client_w
        .write_all(&[0xff, 0xfe, 0x80, b'\n'])
        .await
        .unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let r1: JsonRpcResponse = serde_json::from_str(&line).unwrap();
    assert_eq!(r1.error.unwrap().code, PARSE_ERROR);

    // 2. Malformed JSON -> -32700 Parse Error
    client_w.write_all(b"{not valid json\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let r2: JsonRpcResponse = serde_json::from_str(&line).unwrap();
    assert_eq!(r2.error.unwrap().code, PARSE_ERROR);

    // 3. Invalid JSON-RPC version -> -32600 Invalid Request
    client_w
        .write_all(b"{\"jsonrpc\":\"1.0\",\"id\":7,\"method\":\"ping\"}\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let r3: JsonRpcResponse = serde_json::from_str(&line).unwrap();
    assert_eq!(r3.id, RequestId::Number(7));
    assert_eq!(r3.error.unwrap().code, INVALID_REQUEST);

    // 4. Unknown method -> -32601 Method Not Found
    client_w
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"method\":\"nope/method\"}\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let r4: JsonRpcResponse = serde_json::from_str(&line).unwrap();
    assert_eq!(r4.id, RequestId::String("abc".to_string()));
    assert_eq!(r4.error.unwrap().code, METHOD_NOT_FOUND);

    // 5. Oversized > 4 MiB line -> -32600 Invalid Request without OOM, server recovers!
    let chunk = vec![b'a'; 64 * 1024];
    let chunks_needed = (MAX_MESSAGE_BYTES / chunk.len()) + 2;
    for _ in 0..chunks_needed {
        client_w.write_all(&chunk).await.unwrap();
    }
    client_w.write_all(b"\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let r5: JsonRpcResponse = serde_json::from_str(&line).unwrap();
    assert_eq!(r5.error.unwrap().code, INVALID_REQUEST);

    // 6. Server MUST STILL BE ALIVE and serve a valid ping!
    client_w
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\"}\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let r6: JsonRpcResponse = serde_json::from_str(&line).unwrap();
    assert_eq!(r6.id, RequestId::Number(99));
    assert_eq!(r6.result, Some(json!({})));

    drop(client_w);
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_content_length_framing_and_oom_rejection() {
    let (mut client_w, server_r) = tokio::io::duplex(64 * 1024);
    let (server_w, client_r) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        let mut server = McpServer::default();
        server.run_io(BufReader::new(server_r), server_w).await
    });

    let mut reader = BufReader::new(client_r);

    // Send valid Content-Length framed initialize + ping
    for payload in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
    ] {
        let frame = format!("Content-Length: {}\r\n\r\n{}", payload.len(), payload);
        client_w.write_all(frame.as_bytes()).await.unwrap();

        let mut header = String::new();
        reader.read_line(&mut header).await.unwrap();
        assert!(header.starts_with("Content-Length: "));
        let len: usize = header
            .trim_start_matches("Content-Length: ")
            .trim()
            .parse()
            .unwrap();

        let mut sep = String::new();
        reader.read_line(&mut sep).await.unwrap();
        assert_eq!(sep, "\r\n");

        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).await.unwrap();
        let resp: JsonRpcResponse = serde_json::from_slice(&body).unwrap();
        assert!(resp.error.is_none());
    }

    // Send oversized Content-Length header -> rejected cleanly without allocating 999 MiB!
    client_w
        .write_all(b"Content-Length: 999999999\r\n\r\n")
        .await
        .unwrap();
    let mut header = String::new();
    reader.read_line(&mut header).await.unwrap();
    let len: usize = header
        .trim_start_matches("Content-Length: ")
        .trim()
        .parse()
        .unwrap();
    let mut sep = String::new();
    reader.read_line(&mut sep).await.unwrap();
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await.unwrap();
    let resp: JsonRpcResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.error.unwrap().code, INVALID_REQUEST);

    drop(client_w);
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_adversarial_tool_inputs_never_panic() {
    let mut server = McpServer::default();

    // Crafted OOM varint transaction hex (claims 0xffffffff inputs)
    let oom_tx = "02000000feffffffff0000000000";
    let resp = rpc_call(
        &mut server,
        300,
        "tools/call",
        json!({ "name": "bitcoin_tx_inspect", "arguments": { "raw_tx_hex": oom_tx } }),
    )
    .await;
    assert_eq!(resp.error.unwrap().code, INVALID_PARAMS);

    // Crafted truncated PSBT
    let resp = rpc_call(
        &mut server,
        301,
        "tools/call",
        json!({ "name": "bitcoin_psbt_inspect", "arguments": { "psbt": "70736274ff" } }),
    )
    .await;
    assert_eq!(resp.error.unwrap().code, INVALID_PARAMS);

    // Malformed Lightning string
    let resp = rpc_call(
        &mut server,
        302,
        "tools/call",
        json!({ "name": "bitcoin_lightning_decode", "arguments": { "payment_request": "lno1invalid🚀" } }),
    )
    .await;
    assert_eq!(resp.error.unwrap().code, INVALID_PARAMS);

    // Multi-byte UTF-8 trap in 0x address must NEVER panic
    let (eth_trap, _) = call_tool_json(
        &mut server,
        3021,
        "bitcoin_address_inspect",
        json!({ "address": "0x1₠000000000000000000000000000000000000" }),
    )
    .await;
    assert_eq!(eth_trap["valid"], false);

    // Unknown tool
    let resp = rpc_call(
        &mut server,
        303,
        "tools/call",
        json!({ "name": "bitcoin_export_private_key", "arguments": {} }),
    )
    .await;
    assert_eq!(resp.error.unwrap().code, METHOD_NOT_FOUND);

    // WIF private key rejected in descriptor & never echoed
    let sk = PrivateKey::random();
    let wif = sk.to_wif(rustywallet_keys::network::Network::Mainnet);
    let resp = rpc_call(
        &mut server,
        304,
        "tools/call",
        json!({ "name": "bitcoin_descriptor_inspect", "arguments": { "descriptor": format!("wpkh({})", wif) } }),
    )
    .await;
    let err = resp.error.expect("WIF must be rejected");
    assert_eq!(err.code, INVALID_PARAMS);
    assert!(!err.message.contains(&wif));

    // Tampered signatures return valid: false (never crash)
    let pubkey = sk.public_key();
    let p2pkh = P2PKHAddress::from_public_key(&pubkey, AddrNetwork::BitcoinMainnet)
        .unwrap()
        .to_string();
    let sig = sign_bitcoin_message(&sk, "original").unwrap();
    let (v_bad, _) = call_tool_json(
        &mut server,
        305,
        "bitcoin_verify_signature",
        json!({
            "scheme": "bip137",
            "target": p2pkh,
            "message": "tampered",
            "signature": sig
        }),
    )
    .await;
    assert_eq!(v_bad["valid"], false);

    // Taproot tweak with explicit merkle root differs from key-path only
    let (tr_key_only, _) = call_tool_json(
        &mut server,
        306,
        "bitcoin_taproot_tweak",
        json!({
            "internal_pubkey": "03cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115",
            "network": "testnet"
        }),
    )
    .await;
    let (tr_with_root, _) = call_tool_json(
        &mut server,
        307,
        "bitcoin_taproot_tweak",
        json!({
            "internal_pubkey": "03cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115",
            "merkle_root_hex": "42".repeat(32),
            "network": "testnet"
        }),
    )
    .await;
    assert_eq!(tr_key_only["key_path_only"], true);
    assert_eq!(tr_with_root["key_path_only"], false);
    assert_ne!(
        tr_key_only["output_key_xonly_hex"],
        tr_with_root["output_key_xonly_hex"]
    );

    // Fee multiplication overflow (fee_rate_sat_vb = u64::MAX) MUST return INVALID_PARAMS without panic or wraparound
    let resp = rpc_call(
        &mut server,
        308,
        "tools/call",
        json!({
            "name": "bitcoin_tx_estimate_fee",
            "arguments": {
                "inputs": 1,
                "outputs": 2,
                "fee_rate_sat_vb": u64::MAX
            }
        }),
    )
    .await;
    assert_eq!(resp.error.unwrap().code, INVALID_PARAMS);

    let test_addr = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    for change_opt in [None, Some(test_addr)] {
        let mut build_args = json!({
            "network": "testnet",
            "utxos": [{
                "txid": "33".repeat(32),
                "vout": 0,
                "value_sats": 100_000,
                "address": test_addr
            }],
            "outputs": [{
                "address": test_addr,
                "amount_sats": 10_000
            }],
            "fee_rate_sat_vb": u64::MAX
        });
        if let Some(ch) = change_opt {
            build_args["change_address"] = json!(ch);
        }
        let resp = rpc_call(
            &mut server,
            309,
            "tools/call",
            json!({
                "name": "bitcoin_psbt_build_unsigned",
                "arguments": build_args
            }),
        )
        .await;
        assert_eq!(resp.error.unwrap().code, INVALID_PARAMS);
    }
}

#[cfg(feature = "network")]
#[tokio::test]
async fn test_network_tools_validate_inputs_offline() {
    let mut server = McpServer::default();

    // Invalid address fails locally before any network I/O
    let resp = rpc_call(
        &mut server,
        400,
        "tools/call",
        json!({ "name": "bitcoin_electrum_balance", "arguments": { "address": "not-an-address" } }),
    )
    .await;
    assert_eq!(resp.error.unwrap().code, INVALID_PARAMS);

    let resp = rpc_call(
        &mut server,
        401,
        "tools/call",
        json!({ "name": "bitcoin_electrum_utxos", "arguments": { "address": "bad-utxo-addr" } }),
    )
    .await;
    assert_eq!(resp.error.unwrap().code, INVALID_PARAMS);

    // Unsupported mempool network fails locally
    let resp = rpc_call(
        &mut server,
        402,
        "tools/call",
        json!({ "name": "bitcoin_mempool_fees", "arguments": { "network": "dogecoin" } }),
    )
    .await;
    assert_eq!(resp.error.unwrap().code, INVALID_PARAMS);
}

#[test]
fn test_cli_binary_stdio_and_policy_flags() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_rustywallet-mcp");

    // --help & --version succeed cleanly
    let help = Command::new(bin).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stderr).contains("--allow-mainnet"));

    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("rustywallet-mcp"));

    // Write temporary policy file and verify CLI overrides over live stdio pipe
    let tmp_policy = std::env::temp_dir().join(format!(
        "rustywallet_mcp_policy_test_{}.json",
        std::process::id()
    ));
    std::fs::write(
        &tmp_policy,
        r#"{"allow_mainnet":false,"max_sats_per_tx":77777,"daily_limit_sats":333333}"#,
    )
    .unwrap();

    let tmp_ledger = std::env::temp_dir().join(format!(
        "rustywallet_mcp_ledger_cli_test_{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_ledger);

    let mut child = Command::new(bin)
        .args([
            "--policy",
            tmp_policy.to_str().unwrap(),
            "--allow-mainnet",
            "--max-tx-sats",
            "88888",
            "--state-file",
            tmp_ledger.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
            .unwrap();
        stdin
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"resources/read\",\"params\":{\"uri\":\"rustywallet://policy\"}}\n",
            )
            .unwrap();
    }

    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_file(&tmp_policy);
    let _ = std::fs::remove_file(&tmp_ledger);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2);

    let r1: JsonRpcResponse = serde_json::from_str(lines[0]).unwrap();
    assert!(r1.error.is_none());

    let r2: JsonRpcResponse = serde_json::from_str(lines[1]).unwrap();
    assert!(r2.error.is_none());
    let policy_text = r2.result.unwrap()["contents"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let policy_json: Value = serde_json::from_str(&policy_text).unwrap();
    assert_eq!(policy_json["policy"]["allow_mainnet"], true);
    assert_eq!(policy_json["policy"]["max_sats_per_tx"], 88_888);
    assert_eq!(policy_json["policy"]["daily_limit_sats"], 333_333);
    assert_eq!(policy_json["ledger_mode"], "persistent");
    assert_eq!(policy_json["ledger_path"], tmp_ledger.to_str().unwrap());
}
