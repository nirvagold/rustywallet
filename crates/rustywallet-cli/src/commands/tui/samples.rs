use rustywallet::airgap::bbqr::FileType as BbqrFileType;
use rustywallet::airgap::XOnlyPublicKey;
use rustywallet::descriptor::add_checksum;
use rustywallet::psbt::input::TxOut;
use rustywallet::psbt::Psbt;

/// Built-in cryptographic sample for Tab 2 (`Universal Inspector`).
#[derive(Debug, Clone)]
pub struct InspectorSample {
    pub label: &'static str,
    pub payload: String,
}

/// Built-in BBQr sample payload for Tab 4 (`Air-Gap BBQr QR`).
#[derive(Debug, Clone)]
pub struct QrPreset {
    pub title: &'static str,
    pub subtitle: &'static str,
    pub file_type: BbqrFileType,
    pub bytes: Vec<u8>,
    pub max_chunk_chars: usize,
}

/// Official BIP86 mainnet Taproot vector address (`m/86'/0'/0'/0/0` of "abandon ... about").
pub const SAMPLE_BIP86_P2TR_ADDR: &str =
    "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";

/// Official BIP380/BIP386 descriptor body (checksum appended dynamically).
pub const SAMPLE_DESCRIPTOR_BODY: &str =
    "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)";

/// Official BOLT11 specification test vector #1 (verifies cleanly with secp256k1).
pub const SAMPLE_BOLT11_INVOICE: &str = "lnbc1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq8rkx3yf5tcsyz3d73gafnh3cax9rn449d9p5uxz9ezhhypd0elx87sjle52x86fux2ypatgddc6k63n7erqz25le42c4u4ecky03ylcqca784w";

/// Valid 1-input, 2-output SegWit RBF transaction (P2WPKH payment + OP_RETURN "rustywallet").
pub const SAMPLE_RAW_TX_HEX: &str = concat!(
    "02000000",                                                         // version 2
    "0001",                                                             // segwit marker + flag
    "01",                                                               // 1 input
    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90", // prev txid
    "00000000",                                                         // vout 0
    "00",                                                               // empty scriptSig
    "fdffffff",                                                         // nSequence (RBF enabled)
    "02",                                                               // 2 outputs
    "a086010000000000",                                                 // 100,000 sats
    "16",                                                               // 22-byte scriptPubKey
    "0014751e76e8199196d454941c45d1b3a323f1433bd6",                     // P2WPKH
    "0000000000000000",                                                 // 0 sats
    "0d",                                                               // 13-byte scriptPubKey
    "6a0b727573747977616c6c6574",                                       // OP_RETURN "rustywallet"
    "00",                                                               // 0 witness items
    "00000000"                                                          // locktime 0
);

/// Valid deterministic secp256k1 x-only pubkeys (1*G, 2*G, 3*G, 4*G) for Taproot Vault presets.
pub const VAULT_OWNER_HEX: &str =
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
pub const VAULT_HEIR_HEX: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
pub const VAULT_GUARDIAN2_HEX: &str =
    "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
pub const VAULT_GUARDIAN3_HEX: &str =
    "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13";
pub const VAULT_PAYMENT_HASH_HEX: &str =
    "4242424242424242424242424242424242424242424242424242424242424242";

/// Parse a 64-char hex string into an [`XOnlyPublicKey`] without panicking.
pub fn parse_xonly_hex(hex_str: &str) -> Option<XOnlyPublicKey> {
    let bytes = hex::decode(hex_str).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    XOnlyPublicKey::from_bytes(arr).ok()
}

/// Build a real BIP174 PSBT v0 (1 P2WPKH input with Witness UTXO, 2 outputs: P2TR + P2WPKH change).
pub fn build_sample_psbt_bytes() -> Vec<u8> {
    // Unsigned non-witness transaction (version 2, 1 RBF input, 2 outputs: 120,000 sats P2TR + 28,500 sats P2WPKH)
    let mut unsigned_tx = Vec::with_capacity(140);
    unsigned_tx.extend_from_slice(&2i32.to_le_bytes()); // version 2
    unsigned_tx.push(1); // 1 input
    unsigned_tx.extend_from_slice(&[
        0x90, 0x8f, 0x7e, 0x6d, 0x5c, 0x4b, 0x3a, 0x29, 0x18, 0x07, 0xf6, 0xe5, 0xd4, 0xc3, 0xb2,
        0xa1, 0x90, 0x8f, 0x7e, 0x6d, 0x5c, 0x4b, 0x3a, 0x29, 0x18, 0x07, 0xf6, 0xe5, 0xd4, 0xc3,
        0xb2, 0xa1,
    ]);
    unsigned_tx.extend_from_slice(&0u32.to_le_bytes()); // vout 0
    unsigned_tx.push(0); // empty scriptSig
    unsigned_tx.extend_from_slice(&0xffff_fffdu32.to_le_bytes()); // RBF sequence
    unsigned_tx.push(2); // 2 outputs

    // Output 0: 120,000 sats -> P2TR (34-byte scriptPubKey: OP_1 PUSH32 <xonly>)
    unsigned_tx.extend_from_slice(&120_000u64.to_le_bytes());
    unsigned_tx.push(34);
    unsigned_tx.push(0x51);
    unsigned_tx.push(0x20);
    unsigned_tx.extend_from_slice(&[
        0xa6, 0x08, 0x69, 0xf0, 0xdb, 0xcf, 0x1d, 0xc6, 0xef, 0xd6, 0x19, 0xcd, 0xe9, 0x66, 0x10,
        0xb2, 0xda, 0xee, 0x4e, 0x8d, 0x06, 0x41, 0x33, 0x1d, 0x26, 0x90, 0x97, 0xc5, 0x21, 0x77,
        0x79, 0x1c,
    ]);

    // Output 1: 28,500 sats -> P2WPKH change (22-byte scriptPubKey)
    unsigned_tx.extend_from_slice(&28_500u64.to_le_bytes());
    unsigned_tx.push(22);
    unsigned_tx.extend_from_slice(&[
        0x00, 0x14, 0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1,
        0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6,
    ]);

    unsigned_tx.extend_from_slice(&0u32.to_le_bytes()); // locktime

    if let Ok(mut psbt) = Psbt::from_unsigned_tx(unsigned_tx) {
        if let Some(first_in) = psbt.inputs.first_mut() {
            // Witness UTXO = 150,000 sats (so implicit fee = 1,500 sats!)
            let spk = vec![
                0x00, 0x14, 0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45,
                0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6,
            ];
            first_in.witness_utxo = Some(TxOut::new(150_000, spk));
        }
        return psbt.to_bytes();
    }

    // Fallback: valid minimal magic header (unreachable with the static valid tx above)
    b"psbt\xff\x00".to_vec()
}

/// Build the Base64 representation of the sample PSBT.
pub fn build_sample_psbt_base64() -> String {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;
    BASE64.encode(build_sample_psbt_bytes())
}

/// Return the 5 built-in Inspector samples cycled with `s` in Tab 2.
pub fn inspector_samples() -> Vec<InspectorSample> {
    vec![
        InspectorSample {
            label: "BIP86 Taproot Address",
            payload: SAMPLE_BIP86_P2TR_ADDR.to_string(),
        },
        InspectorSample {
            label: "BIP380/386 Descriptor",
            payload: add_checksum(SAMPLE_DESCRIPTOR_BODY),
        },
        InspectorSample {
            label: "Raw SegWit TX (RBF)",
            payload: SAMPLE_RAW_TX_HEX.to_string(),
        },
        InspectorSample {
            label: "BIP174 PSBT v0 (1-in 2-out)",
            payload: build_sample_psbt_base64(),
        },
        InspectorSample {
            label: "BOLT11 Lightning Invoice",
            payload: SAMPLE_BOLT11_INVOICE.to_string(),
        },
    ]
}

/// Return built-in BBQr animated QR presets for Tab 4 (multi-frame PSBT preloaded first).
pub fn qr_presets() -> Vec<QrPreset> {
    let psbt_bytes = build_sample_psbt_bytes();
    let tx_bytes = hex::decode(SAMPLE_RAW_TX_HEX).unwrap_or_else(|_| b"tx".to_vec());
    let vault_json = format!(
        r#"{{"vault":"taproot-inheritance","network":"mainnet","csv_blocks":52560,"owner":"{}","heir":"{}"}}"#,
        VAULT_OWNER_HEX, VAULT_HEIR_HEX
    );

    vec![
        QrPreset {
            title: "Sample BIP174 PSBT (1-in 2-out, 1,500 sat fee)",
            subtitle: "Coldcard Q / SeedSigner / Sparrow compatible BBQr Base32 sequence",
            file_type: BbqrFileType::Psbt,
            bytes: psbt_bytes,
            max_chunk_chars: 56,
        },
        QrPreset {
            title: "Sample Raw SegWit Transaction (RBF + OP_RETURN)",
            subtitle: "Air-gapped signed/unsigned transaction broadcast transfer via BBQr",
            file_type: BbqrFileType::Transaction,
            bytes: tx_bytes,
            max_chunk_chars: 48,
        },
        QrPreset {
            title: "Taproot Inheritance Vault Descriptor JSON",
            subtitle: "Structured air-gapped vault policy backup payload",
            file_type: BbqrFileType::Json,
            bytes: vault_json.into_bytes(),
            max_chunk_chars: 56,
        },
    ]
}
