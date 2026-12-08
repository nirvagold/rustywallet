//! Coldcard BBQr animated QR framing and pure-Rust vector SVG QR rendering.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rustywallet_airgap::bbqr::{
    split_bbqr, Encoding as BbqrEncoding, FileType as BbqrFileType, SplitOptions,
};
use rustywallet_airgap::qr::{EcLevel, QrCode, MAX_QR_VERSION, MIN_QR_VERSION};
use rustywallet_psbt::Psbt;
use serde::{Deserialize, Serialize};

/// Maximum payload size accepted by the browser QR encoder (64 KiB).
const MAX_BBQR_INPUT_BYTES: usize = 64 * 1024;

/// Single BBQr frame with its rendered ISO/IEC 18004 vector SVG QR code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BbqrSvgFrame {
    /// Zero-based frame index (`0..total`).
    pub index: usize,
    /// Total frames in the animated sequence.
    pub total: usize,
    /// 8-character BBQr header (`B$<enc><type><total><idx>`).
    pub header: String,
    /// Complete BBQr frame string (header + encoded slice).
    pub text: String,
    /// ISO/IEC 18004 QR version (`1..=15`) selected for this frame.
    pub qr_version: u8,
    /// QR matrix side length in modules (excluding quiet zone).
    pub qr_modules: usize,
    /// Standalone vector SVG markup (`<svg ...>`) ready for browser playback.
    pub svg: String,
}

/// Complete BBQr animated QR bundle returned by [`encode_bbqr_qr_inner`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BbqrEncodedOutput {
    /// BBQr single-character file type code (`P`, `T`, `J`, `U`, `B`, or `C`).
    pub file_type: String,
    /// BBQr single-character encoding code (`2` for Base32, `H` for Hex).
    pub encoding: String,
    /// Maximum QR version requested (`1..=15`).
    pub max_version: u8,
    /// Raw decoded payload size in bytes.
    pub input_bytes: usize,
    /// Total BBQr frames produced.
    pub frame_count: usize,
    /// Rendered frames with BBQr strings and crisp SVG QR codes.
    pub frames: Vec<BbqrSvgFrame>,
}

fn decode_psbt_payload(raw: &str) -> Result<Vec<u8>, String> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(psbt) = Psbt::from_base64(&compact) {
        return Ok(psbt.to_bytes());
    }
    let stripped = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    if let Ok(bytes) = hex::decode(stripped) {
        if let Ok(psbt) = Psbt::from_bytes(&bytes) {
            return Ok(psbt.to_bytes());
        }
        if bytes.starts_with(b"psbt\xff") {
            return Ok(bytes);
        }
    }
    if let Ok(bytes) = BASE64.decode(&compact) {
        if bytes.starts_with(b"psbt\xff") {
            return Ok(bytes);
        }
    }
    Err("Invalid PSBT payload: expected valid BIP174/BIP370 PSBT in Base64 or hex".to_string())
}

fn decode_hex_payload(raw: &str) -> Result<Vec<u8>, String> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let stripped = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    hex::decode(stripped).map_err(|e| format!("Invalid hex payload: {e}"))
}

/// Split `data` into BBQr frames and render every frame into an ISO/IEC 18004 SVG QR code.
pub fn encode_bbqr_qr_inner(
    data: &str,
    file_type: &str,
    encoding: &str,
    max_version: u8,
) -> Result<BbqrEncodedOutput, String> {
    let trimmed = data.trim();
    if trimmed.is_empty() {
        return Err("BBQr input payload cannot be empty".to_string());
    }
    if !(MIN_QR_VERSION..=MAX_QR_VERSION).contains(&max_version) {
        return Err(format!(
            "max_version must be between {MIN_QR_VERSION} and {MAX_QR_VERSION}, got {max_version}"
        ));
    }

    let parsed_type: BbqrFileType = file_type
        .trim()
        .parse()
        .map_err(|e| format!("Invalid BBQr file_type: {e}"))?;
    let parsed_enc: BbqrEncoding = match encoding.trim().to_ascii_uppercase().as_str() {
        "2" | "BASE32" | "B32" => BbqrEncoding::Base32,
        "H" | "HEX" => BbqrEncoding::Hex,
        other => {
            return Err(format!(
                "Unsupported BBQr encoding '{other}' (expected '2'/'base32' or 'H'/'hex')"
            ));
        }
    };

    let raw_bytes = match parsed_type {
        BbqrFileType::Psbt => decode_psbt_payload(trimmed)?,
        BbqrFileType::Transaction | BbqrFileType::Binary | BbqrFileType::Cbor => {
            decode_hex_payload(trimmed)?
        }
        BbqrFileType::Json => {
            serde_json::from_str::<serde_json::Value>(trimmed)
                .map_err(|e| format!("Invalid JSON payload for file_type 'J': {e}"))?;
            trimmed.as_bytes().to_vec()
        }
        BbqrFileType::UnicodeText => trimmed.as_bytes().to_vec(),
    };

    if raw_bytes.len() > MAX_BBQR_INPUT_BYTES {
        return Err(format!(
            "Payload size {} bytes exceeds browser QR limit of {} bytes",
            raw_bytes.len(),
            MAX_BBQR_INPUT_BYTES
        ));
    }

    let split_opts = SplitOptions::with_max_version(max_version);
    let raw_frames = split_bbqr(&raw_bytes, parsed_type, parsed_enc, split_opts)
        .map_err(|e| format!("Failed to split BBQr frames: {e}"))?;

    let total = raw_frames.len();
    let mut frames = Vec::with_capacity(total);
    for (idx, frame_text) in raw_frames.into_iter().enumerate() {
        let qr = QrCode::encode_str(&frame_text, EcLevel::Low)
            .map_err(|e| format!("Failed to render QR for frame {}/{total}: {e}", idx + 1))?;
        let header = frame_text.get(..8).unwrap_or(&frame_text).to_string();
        frames.push(BbqrSvgFrame {
            index: idx,
            total,
            header,
            text: frame_text,
            qr_version: qr.version(),
            qr_modules: qr.size(),
            svg: qr.render_svg(),
        });
    }

    Ok(BbqrEncodedOutput {
        file_type: parsed_type.as_char().to_string(),
        encoding: parsed_enc.as_char().to_string(),
        max_version,
        input_bytes: raw_bytes.len(),
        frame_count: total,
        frames,
    })
}
