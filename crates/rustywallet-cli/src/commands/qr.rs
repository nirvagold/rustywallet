use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use colored::Colorize;
use rustywallet::airgap::bbqr::{
    split_bbqr, BbqrJoiner, Encoding as BbqrEncoding, FileType as BbqrFileType, SplitOptions,
};
use rustywallet::airgap::qr::{EcLevel, QrCode};
use rustywallet::psbt::Psbt;
use serde::Serialize;
use std::fs;
use std::path::Path;

use crate::output::{print_json, OutputMode};
use crate::utils::resolve_input;

const MAX_QR_FILE_BYTES: u64 = 16 * 1024 * 1024;

pub struct QrEncodeArgs {
    pub input: Option<String>,
    pub file: Option<String>,
    pub file_type: String,
    pub encoding: String,
    pub max_version: u8,
    pub max_chunk: Option<usize>,
    pub ec: String,
    pub invert: bool,
    pub frames_only: bool,
    pub svg_dir: Option<String>,
}

pub fn run_encode(args: QrEncodeArgs, mode: OutputMode) -> Result<()> {
    let file_type: BbqrFileType = args
        .file_type
        .parse()
        .map_err(|e| anyhow!("Invalid --file-type: {}", e))?;
    let encoding: BbqrEncoding = args
        .encoding
        .parse()
        .map_err(|e| anyhow!("Invalid --encoding: {}", e))?;
    let ec_level = match args.ec.to_ascii_lowercase().as_str() {
        "l" | "low" => EcLevel::Low,
        "m" | "medium" => EcLevel::Medium,
        other => {
            return Err(anyhow!(
                "Invalid --ec '{}' (expected 'low' or 'medium')",
                other
            ))
        }
    };

    let raw_bytes = load_encode_payload(args.input.as_deref(), args.file.as_deref(), file_type)?;

    let mut split_opts = SplitOptions::with_max_version(args.max_version);
    if let Some(chunk) = args.max_chunk {
        split_opts.max_chunk_chars = Some(chunk);
    }

    let frames = split_bbqr(&raw_bytes, file_type, encoding, split_opts)
        .map_err(|e| anyhow!("Failed to split BBQr payload: {}", e))?;

    let need_qr = !args.frames_only || args.svg_dir.is_some();
    let mut qr_versions: Vec<u8> = Vec::new();
    let mut unicode_qrs: Vec<String> = Vec::new();
    let mut svg_files: Vec<String> = Vec::new();

    if let Some(ref dir) = args.svg_dir {
        fs::create_dir_all(dir)
            .map_err(|e| anyhow!("Failed to create SVG directory '{}': {}", dir, e))?;
    }

    if need_qr {
        for (idx, frame) in frames.iter().enumerate() {
            let qr = QrCode::encode_str(frame, ec_level).map_err(|e| {
                anyhow!(
                    "Failed to render QR for frame {}/{}: {}",
                    idx + 1,
                    frames.len(),
                    e
                )
            })?;
            qr_versions.push(qr.version());

            if !args.frames_only {
                let rendered = if args.invert {
                    qr.render_unicode_inverted()
                } else {
                    qr.render_unicode()
                };
                unicode_qrs.push(rendered);
            }

            if let Some(ref dir) = args.svg_dir {
                let file_path = Path::new(dir).join(format!("frame-{:02}.svg", idx));
                fs::write(&file_path, qr.render_svg()).map_err(|e| {
                    anyhow!("Failed to write SVG file '{}': {}", file_path.display(), e)
                })?;
                svg_files.push(file_path.display().to_string());
            }
        }
    }

    #[derive(Serialize)]
    struct QrEncodeOutput {
        file_type: String,
        encoding: String,
        input_bytes: usize,
        frame_count: usize,
        frames: Vec<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        qr_versions: Vec<u8>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        unicode_qrs: Vec<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        svg_files: Vec<String>,
    }

    let out = QrEncodeOutput {
        file_type: file_type.as_char().to_string(),
        encoding: encoding.as_char().to_string(),
        input_bytes: raw_bytes.len(),
        frame_count: frames.len(),
        frames,
        qr_versions,
        unicode_qrs,
        svg_files,
    };

    if mode.is_json() {
        return print_json(&out);
    }

    if args.frames_only {
        for frame in &out.frames {
            println!("{}", frame);
        }
        return Ok(());
    }

    println!("{}", "BBQr Animated QR Code".bold());
    println!();
    println!("  {} {}", "File Type:".bold(), out.file_type);
    println!("  {} {}", "Encoding:".bold(), out.encoding);
    println!("  {} {} bytes", "Payload:".bold(), out.input_bytes);
    println!("  {} {}", "Frames:".bold(), out.frame_count);
    if !out.svg_files.is_empty() {
        println!(
            "  {} {} file(s)",
            "SVG Export:".bold(),
            out.svg_files.len().to_string().green()
        );
    }

    for (idx, frame) in out.frames.iter().enumerate() {
        println!();
        let ver_label = out
            .qr_versions
            .get(idx)
            .map(|v| format!(" (QR v{})", v))
            .unwrap_or_default();
        println!(
            "  {} {}/{}{}",
            "Frame".cyan().bold(),
            idx + 1,
            out.frame_count,
            ver_label
        );
        println!("  {}", frame.dimmed());
        if let Some(art) = out.unicode_qrs.get(idx) {
            println!("{}", art);
        }
    }

    Ok(())
}

pub fn run_decode(
    frames_arg: &[String],
    file: Option<&str>,
    output_path: Option<&str>,
    mode: OutputMode,
) -> Result<()> {
    let mut frames: Vec<String> = Vec::new();

    if let Some(path) = file {
        let meta = fs::metadata(path)
            .map_err(|e| anyhow!("Failed to stat frame file '{}': {}", path, e))?;
        if meta.len() > MAX_QR_FILE_BYTES {
            return Err(anyhow!(
                "Frame file exceeds maximum allowed size ({} bytes)",
                MAX_QR_FILE_BYTES
            ));
        }
        let content = fs::read_to_string(path)
            .map_err(|e| anyhow!("Failed to read frame file '{}': {}", path, e))?;
        for tok in content.split_whitespace() {
            if !tok.is_empty() {
                frames.push(tok.to_string());
            }
        }
    }

    for arg in frames_arg {
        if arg == "-" {
            let stdin_data = resolve_input("-", "BBQr frames")?;
            for tok in stdin_data.split_whitespace() {
                if !tok.is_empty() {
                    frames.push(tok.to_string());
                }
            }
        } else {
            let trimmed = arg.trim();
            if !trimmed.is_empty() {
                frames.push(trimmed.to_string());
            }
        }
    }

    if frames.is_empty() {
        return Err(anyhow!(
            "No BBQr frames provided. Pass frame strings, '-' for stdin, or --file <PATH>"
        ));
    }

    let mut joiner = BbqrJoiner::new();
    for frame in &frames {
        joiner
            .add_part(frame)
            .map_err(|e| anyhow!("Invalid BBQr frame: {}", e))?;
    }

    if !joiner.is_complete() {
        let missing = joiner.missing_indices();
        return Err(anyhow!(
            "Incomplete BBQr sequence: received {}/{} frames (missing indices: {:?})",
            joiner.received_count(),
            joiner.total_count().unwrap_or(0),
            missing
        ));
    }

    let total_frames = joiner.total_count().unwrap_or(frames.len() as u16);
    let decoded = joiner
        .finish()
        .map_err(|e| anyhow!("Failed to decode BBQr payload: {}", e))?;

    if let Some(out_file) = output_path {
        fs::write(out_file, &decoded.data)
            .map_err(|e| anyhow!("Failed to write decoded payload to '{}': {}", out_file, e))?;
    }

    let utf8 = std::str::from_utf8(&decoded.data)
        .ok()
        .map(ToString::to_string);
    let hex_str = hex::encode(&decoded.data);
    let b64_str = BASE64.encode(&decoded.data);

    #[derive(Serialize)]
    struct QrDecodeOutput {
        file_type: String,
        encoding: String,
        total_frames: u16,
        byte_len: usize,
        hex: String,
        base64: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        utf8: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_file: Option<String>,
    }

    let out = QrDecodeOutput {
        file_type: decoded.file_type.as_char().to_string(),
        encoding: decoded.encoding.as_char().to_string(),
        total_frames,
        byte_len: decoded.data.len(),
        hex: hex_str,
        base64: b64_str,
        utf8,
        output_file: output_path.map(ToString::to_string),
    };

    if mode.is_json() {
        return print_json(&out);
    }

    println!("{}", "Decoded BBQr Payload".bold());
    println!();
    println!("  {} {}", "File Type:".bold(), out.file_type);
    println!("  {} {}", "Encoding:".bold(), out.encoding);
    println!("  {} {}", "Frames:".bold(), out.total_frames);
    println!("  {} {} bytes", "Size:".bold(), out.byte_len);
    if let Some(ref f) = out.output_file {
        println!("  {} {}", "Saved To:".bold(), f.green());
    }
    println!();
    match decoded.file_type {
        BbqrFileType::UnicodeText | BbqrFileType::Json => {
            if let Some(ref text) = out.utf8 {
                println!("{}", text);
            } else {
                println!("{}", out.hex);
            }
        }
        BbqrFileType::Psbt => {
            println!("  {} {}", "PSBT (Base64):".bold(), out.base64.green());
        }
        BbqrFileType::Transaction | BbqrFileType::Binary | BbqrFileType::Cbor => {
            println!("  {} {}", "Payload (Hex):".bold(), out.hex.green());
        }
    }

    Ok(())
}

fn load_encode_payload(
    input: Option<&str>,
    file: Option<&str>,
    file_type: BbqrFileType,
) -> Result<Vec<u8>> {
    if input.is_some() && file.is_some() {
        return Err(anyhow!(
            "Provide either positional input or --file, not both"
        ));
    }

    if let Some(path) = file {
        let meta = fs::metadata(path)
            .map_err(|e| anyhow!("Failed to stat input file '{}': {}", path, e))?;
        if meta.len() > MAX_QR_FILE_BYTES {
            return Err(anyhow!(
                "Input file exceeds maximum allowed size ({} bytes)",
                MAX_QR_FILE_BYTES
            ));
        }
        let bytes =
            fs::read(path).map_err(|e| anyhow!("Failed to read input file '{}': {}", path, e))?;
        if file_type == BbqrFileType::Psbt && !bytes.starts_with(b"psbt\xff") {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                if let Ok(psbt_bytes) = decode_psbt_text(text.trim()) {
                    return Ok(psbt_bytes);
                }
            }
        }
        return Ok(bytes);
    }

    let raw = match input {
        Some(val) => resolve_input(val, "QR payload")?,
        None => {
            return Err(anyhow!(
                "Missing input payload. Provide a string, '-' for stdin, or --file <PATH>"
            ))
        }
    };

    match file_type {
        BbqrFileType::Psbt => decode_psbt_text(&raw),
        BbqrFileType::Transaction | BbqrFileType::Binary | BbqrFileType::Cbor => {
            decode_hex_payload(&raw)
        }
        BbqrFileType::Json => {
            serde_json::from_str::<serde_json::Value>(&raw)
                .map_err(|e| anyhow!("Invalid JSON payload for --file-type json: {}", e))?;
            Ok(raw.into_bytes())
        }
        BbqrFileType::UnicodeText => Ok(raw.into_bytes()),
    }
}

fn decode_psbt_text(text: &str) -> Result<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(psbt) = Psbt::from_base64(&compact) {
        return Ok(psbt.to_bytes());
    }
    let stripped = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    if let Ok(raw) = hex::decode(stripped) {
        if let Ok(psbt) = Psbt::from_bytes(&raw) {
            return Ok(psbt.to_bytes());
        }
        if raw.starts_with(b"psbt\xff") {
            return Ok(raw);
        }
    }
    if let Ok(raw) = BASE64.decode(&compact) {
        if raw.starts_with(b"psbt\xff") {
            return Ok(raw);
        }
    }
    Err(anyhow!(
        "Invalid PSBT input: expected valid BIP174/BIP370 PSBT in Base64 or hex"
    ))
}

fn decode_hex_payload(text: &str) -> Result<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let stripped = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    hex::decode(stripped).map_err(|e| {
        anyhow!(
            "Invalid hex payload: {} (pass raw binary via --file <PATH>)",
            e
        )
    })
}
