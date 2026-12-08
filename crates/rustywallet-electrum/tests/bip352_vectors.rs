//! Official BIP352 Silent Payment test vectors + end-to-end Electrum scanner tests.
//!
//! Runs all 31 official test vectors from
//! `bitcoin/bips/bip-0352/send_and_receive_test_vectors.json` offline through
//! `extract_bip352_input_pubkey` and `scan_transaction_with_prevouts`, and also
//! validates end-to-end `SilentPaymentScanner::scan_transaction` and
//! `scan_blocks` against a local mock Electrum TCP server (and mock Esplora
//! HTTP server when feature `esplora` is enabled).

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::deserialize;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use rustywallet_electrum::{
    block_hash_from_header_hex, extract_bip352_input_pubkey, scan_transaction_with_prevouts,
    ClientConfig, ElectrumClient, SilentPaymentLabel, SilentPaymentScanKey, SilentPaymentScanner,
    StaticBlockTxSource, BIP352_K_MAX,
};
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const VECTORS_JSON: &str = include_str!("data/bip352_send_and_receive_test_vectors.json");

#[derive(Debug, Deserialize)]
struct TestCase {
    comment: String,
    receiving: Vec<ReceivingCase>,
}

#[derive(Debug, Deserialize)]
struct ReceivingCase {
    given: ReceivingGiven,
    expected: ReceivingExpected,
}

#[derive(Debug, Deserialize)]
struct ReceivingGiven {
    vin: Vec<VectorVin>,
    outputs: Vec<String>,
    key_material: KeyMaterial,
    labels: Vec<u32>,
}

#[derive(Debug, Deserialize)]
struct VectorVin {
    txid: String,
    vout: u32,
    #[serde(rename = "scriptSig")]
    script_sig: String,
    txinwitness: String,
    prevout: VectorPrevout,
}

#[derive(Debug, Deserialize)]
struct VectorPrevout {
    #[serde(rename = "scriptPubKey")]
    script_pubkey: VectorScriptPubKey,
}

#[derive(Debug, Deserialize)]
struct VectorScriptPubKey {
    hex: String,
}

#[derive(Debug, Deserialize)]
struct KeyMaterial {
    spend_priv_key: String,
    scan_priv_key: String,
}

#[derive(Debug, Deserialize)]
struct ReceivingExpected {
    #[serde(default)]
    outputs: Option<Vec<ExpectedOutput>>,
    #[serde(default)]
    n_outputs: Option<usize>,
    #[serde(default)]
    input_pub_key_sum: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExpectedOutput {
    pub_key: String,
    priv_key_tweak: String,
}

fn decode_hex32(s: &str) -> [u8; 32] {
    let bytes = hex::decode(s).expect("valid 32-byte hex");
    bytes.try_into().expect("32 bytes")
}

fn build_tx_and_prevouts(given: &ReceivingGiven) -> (Transaction, Vec<ScriptBuf>) {
    let mut inputs = Vec::with_capacity(given.vin.len());
    let mut prevout_scripts = Vec::with_capacity(given.vin.len());

    for vin in &given.vin {
        let txid = Txid::from_str(&vin.txid).expect("valid txid");
        let script_sig =
            ScriptBuf::from_bytes(hex::decode(&vin.script_sig).expect("scriptSig hex"));
        let witness = if vin.txinwitness.is_empty() {
            Witness::new()
        } else {
            let wit_bytes = hex::decode(&vin.txinwitness).expect("witness hex");
            deserialize::<Witness>(&wit_bytes).expect("valid witness encoding")
        };

        inputs.push(TxIn {
            previous_output: OutPoint::new(txid, vin.vout),
            script_sig,
            sequence: Sequence::MAX,
            witness,
        });

        let spk_bytes = hex::decode(&vin.prevout.script_pubkey.hex).expect("spk hex");
        prevout_scripts.push(ScriptBuf::from_bytes(spk_bytes));
    }

    let mut outputs = Vec::with_capacity(given.outputs.len());
    for (i, out_xonly_hex) in given.outputs.iter().enumerate() {
        let xonly = decode_hex32(out_xonly_hex);
        let mut spk = Vec::with_capacity(34);
        spk.push(0x51);
        spk.push(0x20);
        spk.extend_from_slice(&xonly);
        outputs.push(TxOut {
            value: Amount::from_sat(10_000 + i as u64),
            script_pubkey: ScriptBuf::from_bytes(spk),
        });
    }

    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: inputs,
        output: outputs,
    };

    (tx, prevout_scripts)
}

fn sum_pubkeys(keys: &[[u8; 33]]) -> Option<[u8; 33]> {
    let mut acc: Option<PublicKey> = None;
    for k in keys {
        let pk = PublicKey::from_slice(k).expect("valid compressed pubkey");
        acc = match acc {
            None => Some(pk),
            Some(cur) => {
                if cur == pk.negate(SECP256K1) {
                    None
                } else {
                    Some(cur.combine(&pk).expect("combine"))
                }
            }
        };
    }
    acc.map(|p| p.serialize())
}

#[test]
fn test_all_31_official_bip352_receiving_vectors() {
    let cases: Vec<TestCase> = serde_json::from_str(VECTORS_JSON).expect("parse vectors JSON");
    assert_eq!(
        cases.len(),
        31,
        "expected all 31 official BIP352 test vectors"
    );

    let mut total_cases = 0usize;

    for (case_idx, case) in cases.iter().enumerate() {
        for (recv_idx, recv) in case.receiving.iter().enumerate() {
            total_cases += 1;
            let (tx, prevout_scripts) = build_tx_and_prevouts(&recv.given);

            // 1. Verify exact input_pub_key_sum matches official BIP352 vector
            let extracted_pks: Vec<[u8; 33]> = tx
                .input
                .iter()
                .zip(prevout_scripts.iter())
                .filter_map(|(inp, spk)| extract_bip352_input_pubkey(inp, spk.as_script()))
                .collect();

            match &recv.expected.input_pub_key_sum {
                Some(expected_sum_hex) => {
                    let computed_sum = sum_pubkeys(&extracted_pks).unwrap_or_else(|| {
                        panic!(
                            "vector #{case_idx}.{recv_idx} ({}): expected input_pub_key_sum {}, got infinity/empty",
                            case.comment, expected_sum_hex
                        )
                    });
                    assert_eq!(
                        hex::encode(computed_sum),
                        *expected_sum_hex,
                        "vector #{case_idx}.{recv_idx} ({}): input_pub_key_sum mismatch",
                        case.comment
                    );
                }
                None => {
                    assert!(
                        extracted_pks.is_empty() || sum_pubkeys(&extracted_pks).is_none(),
                        "vector #{case_idx}.{recv_idx} ({}): expected no valid inputs or infinity sum, got {} keys",
                        case.comment,
                        extracted_pks.len()
                    );
                }
            }

            // 2. Verify full BIP352 transaction scanning
            let scan_priv = decode_hex32(&recv.given.key_material.scan_priv_key);
            let spend_priv = decode_hex32(&recv.given.key_material.spend_priv_key);
            let scan_key = SilentPaymentScanKey::new(scan_priv, spend_priv).unwrap();
            let labels: Vec<SilentPaymentLabel> = recv
                .given
                .labels
                .iter()
                .map(|&idx| SilentPaymentLabel::new(idx))
                .collect();

            let detected =
                scan_transaction_with_prevouts(&scan_key, &labels, &tx, &prevout_scripts, 850_000)
                    .unwrap_or_else(|e| {
                        panic!(
                            "vector #{case_idx}.{recv_idx} ({}): scan failed: {e}",
                            case.comment
                        )
                    });

            if let Some(expected_n) = recv.expected.n_outputs {
                // Vector #29: K_max = 2323 limit check
                assert_eq!(expected_n, BIP352_K_MAX);
                assert_eq!(
                    detected.len(),
                    expected_n,
                    "vector #{case_idx}.{recv_idx} ({}): K_max count mismatch",
                    case.comment
                );
            } else if let Some(expected_outputs) = &recv.expected.outputs {
                assert_eq!(
                    detected.len(),
                    expected_outputs.len(),
                    "vector #{case_idx}.{recv_idx} ({}): detected output count mismatch",
                    case.comment
                );

                // Build expected map: output_xonly -> expected spending_key
                let spend_sk = SecretKey::from_slice(&spend_priv).unwrap();
                let mut expected_map: HashMap<String, [u8; 32]> = HashMap::new();
                for eo in expected_outputs {
                    let tweak = SecretKey::from_slice(&decode_hex32(&eo.priv_key_tweak)).unwrap();
                    let expected_spend = spend_sk.add_tweak(&tweak.into()).unwrap();
                    expected_map.insert(eo.pub_key.clone(), expected_spend.secret_bytes());
                }

                let mut seen_pks = HashSet::new();
                for payment in &detected {
                    let out_spk = tx.output[payment.output_index as usize]
                        .script_pubkey
                        .as_bytes();
                    let out_xonly_hex = hex::encode(&out_spk[2..34]);
                    assert!(
                        seen_pks.insert(out_xonly_hex.clone()),
                        "duplicate detected output"
                    );

                    let expected_sk = expected_map.get(&out_xonly_hex).unwrap_or_else(|| {
                        panic!(
                            "vector #{case_idx}.{recv_idx} ({}): unexpected detected pubkey {}",
                            case.comment, out_xonly_hex
                        )
                    });
                    assert_eq!(
                        &payment.spending_key, expected_sk,
                        "vector #{case_idx}.{recv_idx} ({}): spending key mismatch for {}",
                        case.comment, out_xonly_hex
                    );

                    // Verify derived spending key yields the exact P2TR x-only output key
                    let sk = SecretKey::from_slice(&payment.spending_key).unwrap();
                    let pk = PublicKey::from_secret_key(SECP256K1, &sk);
                    let (xonly, _) = pk.x_only_public_key();
                    assert_eq!(hex::encode(xonly.serialize()), out_xonly_hex);
                    assert_eq!(payment.amount, 10_000 + u64::from(payment.output_index));
                    assert_eq!(payment.block_height, 850_000);
                }
            } else {
                panic!("vector #{case_idx}.{recv_idx}: missing expected outputs / n_outputs");
            }
        }
    }

    assert!(total_cases >= 31, "expected at least 31 receiving cases");
}

#[test]
fn test_bip352_skips_tx_spending_segwit_v2_prevout() {
    let cases: Vec<TestCase> = serde_json::from_str(VECTORS_JSON).unwrap();
    let recv = &cases[0].receiving[0];
    let (mut tx, mut prevout_scripts) = build_tx_and_prevouts(&recv.given);

    // Append an extra input spending a SegWit v2 (OP_2 <32 bytes>) prevout
    tx.input.push(TxIn {
        previous_output: OutPoint::new(
            Txid::from_str("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
                .unwrap(),
            0,
        ),
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    });
    let mut segwit_v2 = vec![0x52, 0x20];
    segwit_v2.extend_from_slice(&[0x42; 32]);
    prevout_scripts.push(ScriptBuf::from_bytes(segwit_v2));

    let scan_key = SilentPaymentScanKey::new(
        decode_hex32(&recv.given.key_material.scan_priv_key),
        decode_hex32(&recv.given.key_material.spend_priv_key),
    )
    .unwrap();

    let detected =
        scan_transaction_with_prevouts(&scan_key, &[], &tx, &prevout_scripts, 850_000).unwrap();
    assert!(
        detected.is_empty(),
        "BIP352 v0 MUST skip transactions spending SegWit version > 1"
    );
}

#[test]
fn test_detected_payment_preserves_real_tx_vout_index_with_non_p2tr_outputs() {
    let cases: Vec<TestCase> = serde_json::from_str(VECTORS_JSON).unwrap();
    let recv = &cases[0].receiving[0];
    let (mut tx, prevout_scripts) = build_tx_and_prevouts(&recv.given);

    // Prepend two non-P2TR outputs (P2WPKH change + OP_RETURN) so the silent payment
    // sits at actual tx vout index 2 (not 0).
    let sp_output = TxOut {
        value: Amount::from_sat(77_777),
        script_pubkey: tx.output[0].script_pubkey.clone(),
    };
    let p2wpkh_change = TxOut {
        value: Amount::from_sat(12_345),
        script_pubkey: ScriptBuf::from_bytes({
            let mut v = vec![0x00, 0x14];
            v.extend_from_slice(&[0x33; 20]);
            v
        }),
    };
    let op_return = TxOut {
        value: Amount::from_sat(0),
        script_pubkey: ScriptBuf::from_bytes(vec![0x6a, 0x04, b't', b'e', b's', b't']),
    };
    tx.output = vec![p2wpkh_change, op_return, sp_output];

    let scan_key = SilentPaymentScanKey::new(
        decode_hex32(&recv.given.key_material.scan_priv_key),
        decode_hex32(&recv.given.key_material.spend_priv_key),
    )
    .unwrap();

    let detected =
        scan_transaction_with_prevouts(&scan_key, &[], &tx, &prevout_scripts, 900_000).unwrap();
    assert_eq!(detected.len(), 1);
    assert_eq!(detected[0].output_index, 2);
    assert_eq!(detected[0].amount, 77_777);
}

/// Build synthetic prevout transactions whose `outputs[vout].script_pubkey` match
/// each input in `given.vin`, plus the spending tx itself, for mock Electrum RPC.
fn build_mock_tx_store(given: &ReceivingGiven) -> (String, HashMap<String, String>) {
    let (tx, prevout_scripts) = build_tx_and_prevouts(given);
    let mut store: HashMap<String, String> = HashMap::new();

    // Group prevout scripts by prevout txid -> map of vout -> ScriptBuf
    let mut prev_outputs_by_txid: HashMap<String, HashMap<u32, ScriptBuf>> = HashMap::new();
    for (inp, spk) in tx.input.iter().zip(prevout_scripts.iter()) {
        prev_outputs_by_txid
            .entry(inp.previous_output.txid.to_string())
            .or_default()
            .insert(inp.previous_output.vout, spk.clone());
    }

    for (prev_txid, vouts) in prev_outputs_by_txid {
        let max_vout = vouts.keys().copied().max().unwrap_or(0) as usize;
        let mut outputs = vec![
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::new(),
            };
            max_vout + 1
        ];
        for (vout, spk) in vouts {
            outputs[vout as usize].script_pubkey = spk;
        }
        let prev_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: outputs,
        };
        store.insert(
            prev_txid,
            bitcoin::consensus::encode::serialize_hex(&prev_tx),
        );
    }

    let spending_txid = tx.compute_txid().to_string();
    store.insert(
        spending_txid.clone(),
        bitcoin::consensus::encode::serialize_hex(&tx),
    );
    (spending_txid, store)
}

async fn spawn_mock_electrum_server(
    tx_store: HashMap<String, String>,
    block_headers: HashMap<u32, String>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (r, mut w) = socket.into_split();
        let mut br = BufReader::new(r);

        loop {
            let mut line = String::new();
            let n = br.read_line(&mut line).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let handle_one = |req: &serde_json::Value| -> serde_json::Value {
                let id = req["id"].clone();
                let method = req["method"].as_str().unwrap_or("");
                match method {
                    "blockchain.transaction.get" => {
                        let txid = req["params"][0].as_str().unwrap_or("");
                        if let Some(raw) = tx_store.get(txid) {
                            json!({"jsonrpc": "2.0", "id": id, "result": raw})
                        } else {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {"code": -5, "message": format!("tx not found: {}", txid)}
                            })
                        }
                    }
                    "blockchain.block.header" => {
                        let height = req["params"][0].as_u64().unwrap_or(0) as u32;
                        if let Some(hdr) = block_headers.get(&height) {
                            json!({"jsonrpc": "2.0", "id": id, "result": hdr})
                        } else {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {"code": -1, "message": "header not found"}
                            })
                        }
                    }
                    _ => json!({"jsonrpc": "2.0", "id": id, "result": null}),
                }
            };

            let reply = if trimmed.starts_with('[') {
                let reqs: Vec<serde_json::Value> = serde_json::from_str(trimmed).unwrap();
                let resps: Vec<serde_json::Value> = reqs.iter().map(handle_one).collect();
                serde_json::to_string(&resps).unwrap()
            } else {
                let req: serde_json::Value = serde_json::from_str(trimmed).unwrap();
                serde_json::to_string(&handle_one(&req)).unwrap()
            };

            w.write_all(format!("{}\n", reply).as_bytes())
                .await
                .unwrap();
            w.flush().await.unwrap();
        }
    });

    port
}

#[tokio::test]
async fn test_electrum_scanner_end_to_end_prevout_fetch_and_static_block_source() {
    let cases: Vec<TestCase> = serde_json::from_str(VECTORS_JSON).unwrap();
    // Real Bitcoin genesis header for verifying dSHA256(header) reversed block hash lookup
    let header_hex = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
    let expected_block_hash = block_hash_from_header_hex(header_hex).unwrap();
    assert_eq!(
        expected_block_hash,
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    );

    // Test distinct official BIP352 vectors end-to-end over a mock Electrum TCP server:
    //   #0: P2PKH two inputs
    //   #19: Taproot + NUMS H script-path skip + annex
    //   #20: Malleated P2PKH scriptSig pubkey extraction
    //   #24: P2SH-P2WPKH + invalid P2SH skipped
    //   #30: Taproot key-path spend with annex containing NUMS H bytes
    for idx in [0usize, 19, 20, 24, 30] {
        let recv = &cases[idx].receiving[0];
        let (txid, tx_store) = build_mock_tx_store(&recv.given);

        let mut headers = HashMap::new();
        headers.insert(850_000u32, header_hex.to_string());

        let port = spawn_mock_electrum_server(tx_store, headers).await;
        let config = ClientConfig::tcp("127.0.0.1")
            .with_port(port)
            .with_timeout(Duration::from_secs(5));
        let client = ElectrumClient::with_config(config).await.unwrap();

        let km = &recv.given.key_material;
        let scan_key = SilentPaymentScanKey::new(
            decode_hex32(&km.scan_priv_key),
            decode_hex32(&km.spend_priv_key),
        )
        .unwrap();

        // Key block txids by the REAL reversed dSHA256 block hash (not raw header hex!)
        let source = Arc::new(
            StaticBlockTxSource::new().with_block_hash(&expected_block_hash, vec![txid.clone()]),
        );
        let scanner = SilentPaymentScanner::new(client, scan_key).with_block_tx_source(source);

        let block_hash = scanner.get_block_hash(850_000).await.unwrap();
        assert_eq!(block_hash, expected_block_hash);

        let payments = scanner.scan_blocks(850_000, 850_000).await.unwrap();
        assert_eq!(
            payments.len(),
            1,
            "vector #{idx} ({}): expected 1 detected payment",
            cases[idx].comment
        );
        assert_eq!(payments[0].txid, txid);
        assert_eq!(payments[0].block_height, 850_000);
    }
}

#[cfg(feature = "esplora")]
#[tokio::test]
async fn test_electrum_scanner_end_to_end_with_esplora_block_source() {
    use rustywallet_electrum::EsploraBlockTxSource;

    let cases: Vec<TestCase> = serde_json::from_str(VECTORS_JSON).unwrap();
    let (txid, tx_store) = build_mock_tx_store(&cases[19].receiving[0].given);

    let header_hex = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
    let expected_hash = block_hash_from_header_hex(header_hex).unwrap();
    let mut headers = HashMap::new();
    headers.insert(850_000u32, header_hex.to_string());

    let electrum_port = spawn_mock_electrum_server(tx_store, headers).await;

    // Local mock Esplora HTTP server serving /api/block/:hash/txids
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let http_txid = txid.clone();
    let http_hash = expected_hash.clone();
    tokio::spawn(async move {
        let (socket, _) = http_listener.accept().await.unwrap();
        let (r, mut w) = socket.into_split();
        let mut br = BufReader::new(r);
        let mut req_line = String::new();
        br.read_line(&mut req_line).await.unwrap();
        assert!(req_line.starts_with(&format!("GET /api/block/{}/txids ", http_hash)));
        loop {
            let mut h = String::new();
            br.read_line(&mut h).await.unwrap();
            if h == "\r\n" || h.is_empty() {
                break;
            }
        }
        let body = format!("[\"{}\"]", http_txid);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        w.write_all(resp.as_bytes()).await.unwrap();
        w.flush().await.unwrap();
    });

    let config = ClientConfig::tcp("127.0.0.1")
        .with_port(electrum_port)
        .with_timeout(Duration::from_secs(5));
    let client = ElectrumClient::with_config(config).await.unwrap();
    let km = &cases[19].receiving[0].given.key_material;
    let scan_key = SilentPaymentScanKey::new(
        decode_hex32(&km.scan_priv_key),
        decode_hex32(&km.spend_priv_key),
    )
    .unwrap();

    let esplora =
        Arc::new(EsploraBlockTxSource::new(format!("http://127.0.0.1:{}/api", http_port)).unwrap());
    let scanner = SilentPaymentScanner::new(client, scan_key).with_block_tx_source(esplora);

    let payments = scanner.scan_block(850_000).await.unwrap();
    assert_eq!(payments.len(), 1);
    assert_eq!(payments[0].txid, txid);
    assert_eq!(payments[0].block_height, 850_000);
}
