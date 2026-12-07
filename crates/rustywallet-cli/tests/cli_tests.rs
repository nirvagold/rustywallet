use serde_json::Value;
use std::io::Write;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_rustywallet");
const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("failed to execute rustywallet binary")
}

fn run_cli_stdin(args: &[&str], stdin_data: &str) -> Output {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn rustywallet binary");

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_data.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn parse_json(out: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout: {e}\nstdout={stdout}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[test]
fn test_generate_and_keygen_alias_json() {
    let out = run_cli(&["--json", "keygen", "--format", "all", "--count", "2"]);
    assert!(out.status.success());
    let json = parse_json(&out);
    let arr = json.as_array().expect("count=2 should return JSON array");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["private_key_hex"].as_str().unwrap().len(), 64);
    assert!(arr[0]["wif"].as_str().unwrap().starts_with(['K', 'L']));
    assert!(arr[0]["addresses"]["segwit"]
        .as_str()
        .unwrap()
        .starts_with("bc1q"));
    assert!(arr[0]["addresses"]["taproot"]
        .as_str()
        .unwrap()
        .starts_with("bc1p"));
    assert!(arr[0]["addresses"]["ethereum"]
        .as_str()
        .unwrap()
        .starts_with("0x"));
}

#[test]
fn test_hex_keys_starting_with_5_9_c_not_misclassified_as_wif() {
    // Regression test for the 18.75% hex key parsing bug in utils.rs
    let keys = [
        "5aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "9bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    ];
    for hex_key in keys {
        let out = run_cli(&[
            "--json", "address", "derive", "--key", hex_key, "--type", "segwit",
        ]);
        assert!(
            out.status.success(),
            "hex key {hex_key} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json = parse_json(&out);
        assert!(json["address"].as_str().unwrap().starts_with("bc1q"));
    }
}

#[test]
fn test_stdin_and_env_var_secret_input() {
    let key_1 = "0000000000000000000000000000000000000000000000000000000000000001";

    // Via stdin (`--key -`)
    let out_stdin = run_cli_stdin(
        &["--json", "address", "derive", "--key", "-", "--type", "all"],
        key_1,
    );
    assert!(out_stdin.status.success());
    let json = parse_json(&out_stdin);
    assert_eq!(
        json["addresses"]["legacy"],
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    );
    assert_eq!(
        json["addresses"]["segwit"],
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    );

    // Via env var (`RUSTYWALLET_KEY`)
    let out_env = Command::new(BIN)
        .args(["--json", "address", "derive", "--type", "legacy"])
        .env("RUSTYWALLET_KEY", key_1)
        .output()
        .unwrap();
    assert!(out_env.status.success());
    let json_env = parse_json(&out_env);
    assert_eq!(json_env["address"], "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
}

#[test]
fn test_address_inspect_valid_and_invalid() {
    // SegWit P2WPKH
    let out = run_cli(&[
        "--json",
        "address",
        "inspect",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    ]);
    assert!(out.status.success());
    let json = parse_json(&out);
    assert_eq!(json["valid"], true);
    assert_eq!(json["network"], "mainnet");
    assert_eq!(json["witness_version"], 0);
    assert_eq!(
        json["script_pubkey"],
        "0014751e76e8199196d454941c45d1b3a323f1433bd6"
    );
    assert_eq!(json["electrum_scripthash"].as_str().unwrap().len(), 64);

    // Taproot P2TR
    let out_tr = run_cli(&[
        "--json",
        "address",
        "inspect",
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
    ]);
    assert!(out_tr.status.success());
    let json_tr = parse_json(&out_tr);
    assert_eq!(json_tr["valid"], true);
    assert_eq!(json_tr["witness_version"], 1);
    assert!(json_tr["script_pubkey"]
        .as_str()
        .unwrap()
        .starts_with("5120"));

    // Invalid address MUST exit non-zero and return valid=false JSON
    let out_bad = run_cli(&[
        "--json",
        "address",
        "inspect",
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
    ]);
    assert!(!out_bad.status.success());
    let json_bad = parse_json(&out_bad);
    assert_eq!(json_bad["valid"], false);
}

#[test]
fn test_mnemonic_generate_and_validate_exit_codes() {
    let gen_out = run_cli(&["--json", "mnemonic", "--words", "12", "--show-seed"]);
    assert!(gen_out.status.success());
    let gen_json = parse_json(&gen_out);
    let phrase = gen_json["phrase"].as_str().unwrap();
    assert_eq!(phrase.split_whitespace().count(), 12);
    assert_eq!(gen_json["seed_hex"].as_str().unwrap().len(), 128);
    assert_eq!(gen_json["master_fingerprint"].as_str().unwrap().len(), 8);

    // Valid mnemonic -> exit 0
    let val_ok = run_cli(&["--json", "mnemonic", "--validate", TEST_MNEMONIC]);
    assert!(val_ok.status.success());
    assert_eq!(parse_json(&val_ok)["valid"], true);

    // Invalid mnemonic -> exit 1
    let val_bad = run_cli(&[
        "--json",
        "mnemonic",
        "--validate",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
    ]);
    assert!(!val_bad.status.success());
    assert_eq!(parse_json(&val_bad)["valid"], false);
}

#[test]
fn test_hd_bip84_bip86_watch_only_and_bip85() {
    // BIP84 native segwit auto-path + --count 2 + --show-xpub
    let out = run_cli(&[
        "--json",
        "hd",
        "--mnemonic",
        TEST_MNEMONIC,
        "--address-type",
        "segwit",
        "--count",
        "2",
        "--show-xpub",
    ]);
    assert!(out.status.success());
    let json = parse_json(&out);
    assert_eq!(json["entries"][0]["path"], "m/84'/0'/0'/0/0");
    assert_eq!(
        json["entries"][0]["address"],
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
    let xpub = json["account_xpub"].as_str().unwrap();
    assert!(xpub.starts_with("xpub"));
    assert!(json["descriptor"].as_str().unwrap().starts_with("wpkh(["));

    // Watch-only derivation from xpub MUST match address 0 and 1
    let watch = run_cli(&[
        "--json",
        "hd",
        "--xpub",
        xpub,
        "--address-type",
        "segwit",
        "--count",
        "2",
    ]);
    assert!(watch.status.success());
    let w_json = parse_json(&watch);
    assert_eq!(w_json["watch_only"], true);
    assert!(w_json["entries"][0].get("private_key_hex").is_none());
    assert_eq!(
        w_json["entries"][0]["address"],
        json["entries"][0]["address"]
    );
    assert_eq!(
        w_json["entries"][1]["address"],
        json["entries"][1]["address"]
    );

    // BIP86 taproot official vector
    let tr = run_cli(&[
        "--json",
        "hd",
        "--mnemonic",
        TEST_MNEMONIC,
        "--address-type",
        "taproot",
    ]);
    assert!(tr.status.success());
    let tr_json = parse_json(&tr);
    assert_eq!(tr_json["entries"][0]["path"], "m/86'/0'/0'/0/0");
    assert_eq!(
        tr_json["entries"][0]["address"],
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    );

    // BIP85 deterministic child mnemonic
    let b85 = run_cli(&[
        "--json",
        "hd",
        "--mnemonic",
        TEST_MNEMONIC,
        "--bip85",
        "0",
        "--bip85-words",
        "12",
    ]);
    assert!(b85.status.success());
    let b85_json = parse_json(&b85);
    assert_eq!(
        b85_json["child_mnemonic"]
            .as_str()
            .unwrap()
            .split_whitespace()
            .count(),
        12
    );
}

#[test]
fn test_sign_and_verify_all_formats_and_nonzero_on_invalid() {
    let key = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
    let addrs_out = run_cli(&["--json", "address", "derive", "--key", key, "--type", "all"]);
    let addrs = parse_json(&addrs_out);
    let legacy = addrs["addresses"]["legacy"].as_str().unwrap();
    let segwit = addrs["addresses"]["segwit"].as_str().unwrap();
    let eth = addrs["addresses"]["ethereum"].as_str().unwrap();
    let pubkey = addrs["public_key_compressed"].as_str().unwrap();

    // 1. Bitcoin BIP-137 sign & verify (P2PKH + P2WPKH + invalid message -> exit 1)
    let sig_btc = parse_json(&run_cli(&[
        "--json",
        "sign",
        "--key",
        key,
        "--message",
        "hello bitcoin",
        "--format",
        "bitcoin",
    ]));
    let sig_str = sig_btc["signature"].as_str().unwrap();

    let v_p2pkh = run_cli(&[
        "--json",
        "verify",
        "--address",
        legacy,
        "--message",
        "hello bitcoin",
        "--signature",
        sig_str,
        "--format",
        "bitcoin",
    ]);
    assert!(v_p2pkh.status.success());
    assert_eq!(parse_json(&v_p2pkh)["valid"], true);

    let v_p2wpkh = run_cli(&[
        "--json",
        "verify",
        "--address",
        segwit,
        "--message",
        "hello bitcoin",
        "--signature",
        sig_str,
        "--format",
        "bitcoin",
    ]);
    assert!(v_p2wpkh.status.success());
    assert_eq!(parse_json(&v_p2wpkh)["valid"], true);

    let v_bad = run_cli(&[
        "--json",
        "verify",
        "--address",
        legacy,
        "--message",
        "tampered message",
        "--signature",
        sig_str,
        "--format",
        "bitcoin",
    ]);
    assert!(
        !v_bad.status.success(),
        "invalid signature must exit non-zero"
    );
    assert_eq!(parse_json(&v_bad)["valid"], false);

    // 2. Ethereum EIP-191 sign & verify + invalid -> exit 1
    let sig_eth = parse_json(&run_cli(&[
        "--json",
        "sign",
        "--key",
        key,
        "--message",
        "hello eth",
        "--format",
        "ethereum",
    ]));
    let v_eth_ok = run_cli(&[
        "--json",
        "verify",
        "--address",
        eth,
        "--message",
        "hello eth",
        "--signature",
        sig_eth["signature"].as_str().unwrap(),
        "--format",
        "ethereum",
    ]);
    assert!(v_eth_ok.status.success());
    assert_eq!(parse_json(&v_eth_ok)["valid"], true);

    let v_eth_bad = run_cli(&[
        "--json",
        "verify",
        "--address",
        eth,
        "--message",
        "wrong eth",
        "--signature",
        sig_eth["signature"].as_str().unwrap(),
        "--format",
        "ethereum",
    ]);
    assert!(!v_eth_bad.status.success());
    assert_eq!(parse_json(&v_eth_bad)["valid"], false);

    // 3. True raw ECDSA sign & verify (--hash)
    let sig_raw = parse_json(&run_cli(&[
        "--json",
        "sign",
        "--key",
        key,
        "--message",
        "raw payload",
        "--format",
        "raw",
        "--hash",
    ]));
    assert_eq!(sig_raw["signature"].as_str().unwrap().len(), 128);
    let v_raw_ok = run_cli(&[
        "--json",
        "verify",
        "--address",
        pubkey,
        "--message",
        "raw payload",
        "--signature",
        sig_raw["signature"].as_str().unwrap(),
        "--format",
        "raw",
        "--hash",
    ]);
    assert!(v_raw_ok.status.success());
    assert_eq!(parse_json(&v_raw_ok)["valid"], true);

    // 4. BIP340 Schnorr sign & verify (--hash)
    let sig_sch = parse_json(&run_cli(&[
        "--json",
        "sign",
        "--key",
        key,
        "--message",
        "taproot schnorr",
        "--format",
        "schnorr",
        "--hash",
    ]));
    let xonly = sig_sch["public_key"].as_str().unwrap();
    assert_eq!(xonly.len(), 64);
    assert_eq!(sig_sch["signature"].as_str().unwrap().len(), 128);
    let v_sch_ok = run_cli(&[
        "--json",
        "verify",
        "--address",
        xonly,
        "--message",
        "taproot schnorr",
        "--signature",
        sig_sch["signature"].as_str().unwrap(),
        "--format",
        "schnorr",
        "--hash",
    ]);
    assert!(v_sch_ok.status.success());
    assert_eq!(parse_json(&v_sch_ok)["valid"], true);
}

#[test]
fn test_descriptor_inspect_derive_checksum() {
    let raw_desc = "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)";
    let cs_out = run_cli(&["--json", "descriptor", "checksum", raw_desc]);
    assert!(cs_out.status.success());
    let cs_json = parse_json(&cs_out);
    assert_eq!(cs_json["checksum"].as_str().unwrap().len(), 8);
    let with_cs = cs_json["with_checksum"].as_str().unwrap();

    let insp = run_cli(&["--json", "descriptor", "inspect", with_cs]);
    assert!(insp.status.success());
    let insp_json = parse_json(&insp);
    assert_eq!(insp_json["descriptor_type"], "wpkh");
    assert_eq!(insp_json["is_segwit"], true);
    assert_eq!(insp_json["checksum_valid"], true);

    let derived = run_cli(&["--json", "descriptor", "derive", raw_desc, "--count", "2"]);
    assert!(derived.status.success());
    let d_json = parse_json(&derived);
    assert_eq!(d_json["entries"].as_array().unwrap().len(), 2);
}

#[test]
fn test_tx_inspect_and_fee_estimator() {
    // Minimal valid SegWit transaction: version=2, 1 RBF input, 2 outputs (P2WPKH + OP_RETURN "hi"), locktime=0
    let raw_tx_hex = concat!(
        "02000000",                                                         // version 2
        "0001",                                                             // segwit marker + flag
        "01",                                                               // 1 input
        "0000000000000000000000000000000000000000000000000000000000000001", // prev txid
        "00000000",                                                         // vout 0
        "00",                                                               // empty scriptSig
        "fdffffff",                                     // sequence (RBF enabled)
        "02",                                           // 2 outputs
        "a086010000000000",                             // 100,000 sats
        "16",                                           // 22-byte scriptPubKey
        "0014751e76e8199196d454941c45d1b3a323f1433bd6", // P2WPKH
        "0000000000000000",                             // 0 sats
        "04",                                           // 4-byte scriptPubKey
        "6a026869",                                     // OP_RETURN "hi"
        "00",                                           // 0 witness items for input 0
        "00000000"                                      // locktime 0
    );

    let out = run_cli(&["--json", "tx", "inspect", raw_tx_hex]);
    assert!(out.status.success());
    let json = parse_json(&out);
    assert_eq!(json["version"], 2);
    assert_eq!(json["segwit"], true);
    assert_eq!(json["rbf_enabled"], true);
    assert_eq!(json["total_output_sats"], 100_000);
    assert_eq!(json["outputs"][0]["script_type"], "P2WPKH");
    assert_eq!(
        json["outputs"][0]["address_mainnet"],
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    );
    assert_eq!(json["outputs"][1]["script_type"], "OP_RETURN");
    assert_eq!(json["outputs"][1]["op_return_utf8"], "hi");

    // Truncated hex must fail gracefully (zero panic)
    let bad = run_cli(&["tx", "inspect", "02000000010000"]);
    assert!(!bad.status.success());

    // Fee estimator + dust check
    let fee = run_cli(&[
        "--json",
        "tx",
        "fee",
        "--inputs",
        "2",
        "--outputs",
        "2",
        "--input-type",
        "p2tr",
        "--output-type",
        "p2tr",
        "--rate",
        "15",
        "--check-dust",
        "200",
    ]);
    assert!(fee.status.success());
    let f_json = parse_json(&fee);
    assert!(f_json["estimated_vsize"].as_u64().unwrap() > 150);
    assert_eq!(f_json["is_dust"], true);
}

#[test]
fn test_psbt_inspect_and_combine_roundtrip() {
    // Build a valid minimal PSBT v0 dynamically via rustywallet::psbt
    let unsigned_tx = vec![
        0x02, 0x00, 0x00, 0x00, // version
        0x01, // 1 input
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, // txid
        0x00, 0x00, 0x00, 0x00, // vout
        0x00, // empty scriptSig
        0xff, 0xff, 0xff, 0xff, // sequence
        0x01, // 1 output
        0xa0, 0x86, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, // 100,000 sats
        0x16, 0x00, 0x14, // P2WPKH
        0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3, 0xa3,
        0x23, 0xf1, 0x43, 0x3b, 0xd6, // hash160
        0x00, 0x00, 0x00, 0x00, // locktime
    ];
    let psbt = rustywallet::psbt::Psbt::from_unsigned_tx(unsigned_tx).unwrap();
    let b64 = psbt.to_base64();

    let insp = run_cli(&["--json", "psbt", "inspect", &b64]);
    assert!(insp.status.success());
    let i_json = parse_json(&insp);
    assert_eq!(i_json["version"], 0);
    assert_eq!(i_json["input_count"], 1);
    assert_eq!(i_json["output_count"], 1);
    assert_eq!(i_json["is_finalized"], false);

    let comb = run_cli(&["--json", "psbt", "combine", &b64, &b64]);
    assert!(comb.status.success());
    let c_json = parse_json(&comb);
    assert_eq!(c_json["input_count"], 1);
    assert!(c_json["psbt_base64"]
        .as_str()
        .unwrap()
        .starts_with("cHNidP8"));
}

#[test]
fn test_vanity_estimate_and_lightning_and_io_and_completions() {
    // Vanity difficulty estimator (instant)
    let est = run_cli(&[
        "--json",
        "vanity",
        "--pattern",
        "1BTC",
        "--type",
        "legacy",
        "--estimate-only",
    ]);
    assert!(est.status.success());
    let e_json = parse_json(&est);
    assert_eq!(e_json["estimates"][0]["pattern"], "1BTC");
    assert!(
        e_json["estimates"][0]["expected_attempts"]
            .as_u64()
            .unwrap()
            > 1_000
    );

    // Lightning preimage & payment hash
    let pre = run_cli(&["--json", "lightning", "preimage"]);
    assert!(pre.status.success());
    let pre_json = parse_json(&pre);
    let preimage_hex = pre_json["preimage"].as_str().unwrap();
    let hash_hex = pre_json["payment_hash"].as_str().unwrap();
    assert_eq!(preimage_hex.len(), 64);
    assert_eq!(hash_hex.len(), 64);

    // Deterministic re-hash of preimage matches payment_hash
    let pre2 = run_cli(&[
        "--json",
        "lightning",
        "preimage",
        "--preimage",
        preimage_hex,
    ]);
    assert!(pre2.status.success());
    assert_eq!(parse_json(&pre2)["payment_hash"], hash_hex);

    // Import & Export roundtrip
    let key = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
    let exp = run_cli(&[
        "--json",
        "export",
        "--key",
        key,
        "--format",
        "bip21",
        "--address-type",
        "segwit",
        "--amount",
        "0.05",
        "--label",
        "Donation",
    ]);
    assert!(exp.status.success());
    let exp_json = parse_json(&exp);
    let uri = exp_json["output"].as_str().unwrap();
    assert!(uri.starts_with("bitcoin:bc1q"));
    assert!(uri.contains("amount=0.05"));

    let imp = run_cli(&["--json", "import", key]);
    assert!(imp.status.success());
    let imp_json = parse_json(&imp);
    assert_eq!(imp_json["private_key_hex"], key);

    // Shell completions for all 4 shells
    for (shell, expected) in [
        ("bash", "_rustywallet()"),
        ("zsh", "#compdef rustywallet"),
        ("fish", "complete -c rustywallet"),
        ("powershell", "Register-ArgumentCompleter"),
    ] {
        let comp = run_cli(&["completions", shell]);
        assert!(comp.status.success());
        let stdout = String::from_utf8_lossy(&comp.stdout);
        assert!(stdout.contains(expected), "missing {expected} for {shell}");
    }
}

#[test]
fn test_psbt_non_ascii_utf8_no_panic_and_schnorr_invalid_prefix_rejected() {
    // Regression test: multi-byte UTF-8 input must exit cleanly with code 1 (never panic with 101)
    let out = run_cli(&["psbt", "inspect", "🚀🔥💎🚀"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked at"), "CLI panicked: {stderr}");

    // Regression test: 33-byte pubkey with invalid prefix (0x04 / 0x00) must be rejected by Schnorr verify
    let key = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
    let sig_sch = parse_json(&run_cli(&[
        "--json",
        "sign",
        "--key",
        key,
        "--message",
        "prefix check",
        "--format",
        "schnorr",
        "--hash",
    ]));
    let xonly = sig_sch["public_key"].as_str().unwrap();
    let bad_33_byte_pk = format!("04{xonly}");
    let v_bad_prefix = run_cli(&[
        "verify",
        "--address",
        &bad_33_byte_pk,
        "--message",
        "prefix check",
        "--signature",
        sig_sch["signature"].as_str().unwrap(),
        "--format",
        "schnorr",
        "--hash",
    ]);
    assert_eq!(v_bad_prefix.status.code(), Some(1));
    let v_stderr = String::from_utf8_lossy(&v_bad_prefix.stderr);
    assert!(
        v_stderr.contains("Invalid compressed public key prefix"),
        "expected invalid prefix error, got: {v_stderr}"
    );
}
