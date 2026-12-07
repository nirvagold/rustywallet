//! Official BBQr (Better Bitcoin QR) animated QR protocol implementation.
//!
//! Implements the Coinkite/Coldcard BBQr specification for air-gapped Bitcoin data transfer
//! (compatible with Coldcard Q, Sparrow Wallet, SeedSigner, and Nunchuk).
//!
//! ## Wire Format
//!
//! Every BBQr QR frame begins with an exact 8-character ASCII header followed by the
//! encoded payload slice:
//!
//! ```text
//! B$<encoding><file_type><total_base36_2><index_base36_2><payload_chunk>
//! ```
//!
//! - `B$` — fixed 2-byte magic prefix.
//! - `<encoding>` — `'H'` (uppercase Hex) or `'2'` (RFC 4648 Base32 without padding).
//! - `<file_type>` — `'P'` (PSBT), `'T'` (Transaction), `'J'` (JSON), `'U'` (UTF-8 text),
//!   `'B'` (Binary), or `'C'` (CBOR).
//! - `<total>` — 2-char uppercase base-36 count of parts (`01`..=`ZZ`, i.e., `1..=1295`).
//! - `<index>` — 2-char uppercase base-36 0-based part index (`00`..`<total>`).
//!
//! All header and payload characters lie inside the ISO/IEC 18004 QR Alphanumeric character
//! set, enabling high-density Alphanumeric QR encoding.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use rustywallet_psbt::Psbt;

use crate::error::{AirgapError, Result};

/// Fixed 2-byte BBQr header magic prefix.
pub const BBQR_PREFIX: &str = "B$";

/// Fixed length of a BBQr header in ASCII bytes.
pub const BBQR_HEADER_LEN: usize = 8;

/// Maximum number of BBQr frames representable in 2-character base-36 (`ZZ` = 1295).
pub const MAX_BBQR_PARTS: u16 = 1295;

/// ISO/IEC 18004 Alphanumeric capacities at ECC Level L for QR versions 1..=40.
const QR_ALPHANUMERIC_CAP_L: [usize; 40] = [
    25, 47, 77, 114, 154, 195, 224, 279, 335, 395, 468, 535, 619, 667, 758, 854, 938, 1046, 1153,
    1249, 1352, 1460, 1588, 1704, 1853, 1990, 2132, 2223, 2369, 2520, 2677, 2840, 3009, 3183, 3351,
    3537, 3729, 3927, 4087, 4296,
];

/// BBQr file type identifier (4th character of the 8-byte header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileType {
    /// Partially Signed Bitcoin Transaction (`'P'`).
    Psbt,
    /// Raw serialized Bitcoin transaction (`'T'`).
    Transaction,
    /// UTF-8 JSON document (`'J'`).
    Json,
    /// UTF-8 Unicode text (`'U'`).
    UnicodeText,
    /// Arbitrary binary data (`'B'`).
    Binary,
    /// CBOR-encoded data (`'C'`).
    Cbor,
}

impl FileType {
    /// Return the single-character BBQr file type code.
    pub const fn as_char(self) -> char {
        match self {
            FileType::Psbt => 'P',
            FileType::Transaction => 'T',
            FileType::Json => 'J',
            FileType::UnicodeText => 'U',
            FileType::Binary => 'B',
            FileType::Cbor => 'C',
        }
    }

    /// Parse a single-character BBQr file type code.
    pub fn from_char(c: char) -> Result<Self> {
        match c {
            'P' => Ok(FileType::Psbt),
            'T' => Ok(FileType::Transaction),
            'J' => Ok(FileType::Json),
            'U' => Ok(FileType::UnicodeText),
            'B' => Ok(FileType::Binary),
            'C' => Ok(FileType::Cbor),
            _ => Err(AirgapError::Bbqr(format!(
                "unsupported BBQr file type '{c}'"
            ))),
        }
    }
}

impl fmt::Display for FileType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_char())
    }
}

impl FromStr for FileType {
    type Err = AirgapError;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().as_str() {
            "P" | "PSBT" => Ok(FileType::Psbt),
            "T" | "TX" | "TRANSACTION" => Ok(FileType::Transaction),
            "J" | "JSON" => Ok(FileType::Json),
            "U" | "TEXT" | "UNICODE" => Ok(FileType::UnicodeText),
            "B" | "BIN" | "BINARY" => Ok(FileType::Binary),
            "C" | "CBOR" => Ok(FileType::Cbor),
            _ => Err(AirgapError::Bbqr(format!("unknown BBQr file type '{s}'"))),
        }
    }
}

/// BBQr payload encoding (3rd character of the 8-byte header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// Uppercase hexadecimal (`'H'`).
    Hex,
    /// RFC 4648 Base32 without `=` padding (`'2'`).
    Base32,
}

impl Encoding {
    /// Return the single-character BBQr encoding code.
    pub const fn as_char(self) -> char {
        match self {
            Encoding::Hex => 'H',
            Encoding::Base32 => '2',
        }
    }

    /// Parse a single-character BBQr encoding code.
    pub fn from_char(c: char) -> Result<Self> {
        match c {
            'H' => Ok(Encoding::Hex),
            '2' => Ok(Encoding::Base32),
            _ => Err(AirgapError::Bbqr(format!(
                "unsupported BBQr encoding '{c}'"
            ))),
        }
    }

    /// Preferred per-chunk character alignment modulus per BBQr spec.
    pub const fn split_mod(self) -> usize {
        match self {
            Encoding::Hex => 2,
            Encoding::Base32 => 8,
        }
    }

    /// Encode raw bytes into an uppercase BBQr payload string.
    pub fn encode(self, data: &[u8]) -> String {
        match self {
            Encoding::Hex => hex::encode_upper(data),
            Encoding::Base32 => encode_base32_nopad(data),
        }
    }

    /// Decode a complete BBQr payload string back into raw bytes.
    pub fn decode(self, encoded: &str) -> Result<Vec<u8>> {
        match self {
            Encoding::Hex => decode_hex_strict(encoded),
            Encoding::Base32 => decode_base32_nopad(encoded),
        }
    }

    /// Validate that every character in a chunk belongs to this encoding's alphabet.
    pub fn validate_chunk_chars(self, chunk: &str) -> Result<()> {
        match self {
            Encoding::Hex => {
                if chunk.bytes().all(|b| b.is_ascii_hexdigit()) {
                    Ok(())
                } else {
                    Err(AirgapError::Bbqr(
                        "BBQr hex payload contains non-hex character".into(),
                    ))
                }
            }
            Encoding::Base32 => {
                if chunk
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
                {
                    Ok(())
                } else {
                    Err(AirgapError::Bbqr(
                        "BBQr base32 payload contains invalid character".into(),
                    ))
                }
            }
        }
    }
}

impl fmt::Display for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_char())
    }
}

impl FromStr for Encoding {
    type Err = AirgapError;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().as_str() {
            "H" | "HEX" => Ok(Encoding::Hex),
            "2" | "BASE32" | "B32" => Ok(Encoding::Base32),
            _ => Err(AirgapError::Bbqr(format!("unknown BBQr encoding '{s}'"))),
        }
    }
}

/// Parsed 8-character BBQr frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BbqrHeader {
    /// Payload encoding (`'H'` or `'2'`).
    pub encoding: Encoding,
    /// Payload file type (`'P'`, `'T'`, `'J'`, `'U'`, `'B'`, or `'C'`).
    pub file_type: FileType,
    /// Total number of frames (`1..=1295`).
    pub total: u16,
    /// Zero-based index of this frame (`0..total`).
    pub index: u16,
}

impl BbqrHeader {
    /// Format this header as an exact 8-character BBQr header string.
    pub fn encode(&self) -> Result<String> {
        if self.total == 0 || self.total > MAX_BBQR_PARTS {
            return Err(AirgapError::Bbqr(format!(
                "invalid BBQr total parts {}: must be in 1..={MAX_BBQR_PARTS}",
                self.total
            )));
        }
        if self.index >= self.total {
            return Err(AirgapError::Bbqr(format!(
                "invalid BBQr part index {} for total {}",
                self.index, self.total
            )));
        }
        let total_b36 = encode_base36_2(self.total)?;
        let index_b36 = encode_base36_2(self.index)?;
        let mut out = String::with_capacity(BBQR_HEADER_LEN);
        out.push_str(BBQR_PREFIX);
        out.push(self.encoding.as_char());
        out.push(self.file_type.as_char());
        out.push(total_b36[0] as char);
        out.push(total_b36[1] as char);
        out.push(index_b36[0] as char);
        out.push(index_b36[1] as char);
        Ok(out)
    }
}

/// Parse the 8-byte header from a BBQr frame string.
pub fn parse_header(frame: &str) -> Result<BbqrHeader> {
    if !frame.is_ascii() {
        return Err(AirgapError::Bbqr(
            "BBQr frame must contain only ASCII characters".into(),
        ));
    }
    let bytes = frame.as_bytes();
    if bytes.len() < BBQR_HEADER_LEN {
        return Err(AirgapError::Bbqr(format!(
            "BBQr frame too short: {} bytes (minimum {BBQR_HEADER_LEN})",
            bytes.len()
        )));
    }
    if &bytes[0..2] != BBQR_PREFIX.as_bytes() {
        return Err(AirgapError::Bbqr("BBQr frame missing 'B$' prefix".into()));
    }
    let encoding = Encoding::from_char(bytes[2] as char)?;
    let file_type = FileType::from_char(bytes[3] as char)?;
    let total = decode_base36_2(&frame[4..6])?;
    let index = decode_base36_2(&frame[6..8])?;

    if total == 0 {
        return Err(AirgapError::Bbqr(
            "BBQr total part count cannot be 00".into(),
        ));
    }
    if index >= total {
        return Err(AirgapError::Bbqr(format!(
            "BBQr part index {index} out of range for total {total}"
        )));
    }

    Ok(BbqrHeader {
        encoding,
        file_type,
        total,
        index,
    })
}

/// Options controlling how a payload is split into BBQr QR frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitOptions {
    /// Minimum number of frames to generate (`1..=1295`, default `1`).
    pub min_split: u16,
    /// Maximum number of frames allowed (`min_split..=1295`, default `1295`).
    pub max_split: u16,
    /// Maximum QR version (`1..=40`, default `15`, which matches [`crate::qr::QrCode`]).
    pub max_version: u8,
    /// Optional explicit maximum payload characters per frame (excluding the 8-byte header).
    /// When `Some`, overrides the capacity derived from `max_version`.
    pub max_chunk_chars: Option<usize>,
}

impl Default for SplitOptions {
    fn default() -> Self {
        Self {
            min_split: 1,
            max_split: MAX_BBQR_PARTS,
            max_version: 15,
            max_chunk_chars: None,
        }
    }
}

impl SplitOptions {
    /// Create `SplitOptions` with an explicit maximum payload size per frame (in encoded chars).
    pub fn with_max_chunk_chars(max_chunk_chars: usize) -> Self {
        Self {
            max_chunk_chars: Some(max_chunk_chars),
            ..Self::default()
        }
    }

    /// Create `SplitOptions` targeting a maximum QR version (`1..=40`).
    pub fn with_max_version(max_version: u8) -> Self {
        Self {
            max_version,
            ..Self::default()
        }
    }

    /// Set `[min_split, max_split]` frame bounds.
    pub fn with_split_range(mut self, min_split: u16, max_split: u16) -> Self {
        self.min_split = min_split;
        self.max_split = max_split;
        self
    }

    fn validate_and_max_payload(&self) -> Result<usize> {
        if self.min_split == 0 || self.min_split > MAX_BBQR_PARTS {
            return Err(AirgapError::Bbqr(format!(
                "min_split {} must be in 1..={MAX_BBQR_PARTS}",
                self.min_split
            )));
        }
        if self.max_split < self.min_split || self.max_split > MAX_BBQR_PARTS {
            return Err(AirgapError::Bbqr(format!(
                "max_split {} must be in {}..={MAX_BBQR_PARTS}",
                self.max_split, self.min_split
            )));
        }
        if let Some(chunk) = self.max_chunk_chars {
            if chunk == 0 {
                return Err(AirgapError::Bbqr(
                    "max_chunk_chars must be at least 1".into(),
                ));
            }
            return Ok(chunk);
        }
        if self.max_version == 0 || self.max_version > 40 {
            return Err(AirgapError::Bbqr(format!(
                "max_version {} must be in 1..=40",
                self.max_version
            )));
        }
        let qr_cap = QR_ALPHANUMERIC_CAP_L[(self.max_version - 1) as usize];
        Ok(qr_cap - BBQR_HEADER_LEN)
    }
}

/// Split raw bytes into one or more spec-compliant BBQr QR frame strings.
pub fn split_bbqr(
    data: &[u8],
    file_type: FileType,
    encoding: Encoding,
    opts: SplitOptions,
) -> Result<Vec<String>> {
    let max_payload = opts.validate_and_max_payload()?;
    let encoded = encoding.encode(data);
    let total_len = encoded.len();

    if total_len == 0 {
        if opts.min_split > 1 {
            return Err(AirgapError::Bbqr(format!(
                "cannot split empty payload into {} parts",
                opts.min_split
            )));
        }
        let header = BbqrHeader {
            encoding,
            file_type,
            total: 1,
            index: 0,
        }
        .encode()?;
        return Ok(vec![header]);
    }

    let split_mod = encoding.split_mod();
    let aligned_max = if max_payload >= split_mod {
        (max_payload / split_mod) * split_mod
    } else {
        max_payload
    };

    let min_needed = total_len.div_ceil(aligned_max);
    let num_parts = min_needed.max(opts.min_split as usize);

    if num_parts > opts.max_split as usize || num_parts > MAX_BBQR_PARTS as usize {
        return Err(AirgapError::Bbqr(format!(
            "payload ({total_len} encoded chars) requires {num_parts} parts, exceeding max_split {}",
            opts.max_split
        )));
    }
    if num_parts > total_len {
        return Err(AirgapError::Bbqr(format!(
            "min_split {} exceeds encoded payload length {total_len}",
            opts.min_split
        )));
    }

    // Prefer aligned per-part sizes (8 for Base32, 2 for Hex) whenever it produces exactly `num_parts`
    // non-empty parts within `aligned_max`.
    let raw_chunk = total_len.div_ceil(num_parts);
    let aligned_chunk = raw_chunk.div_ceil(split_mod) * split_mod;
    let use_aligned = aligned_chunk <= aligned_max
        && aligned_chunk
            .checked_mul(num_parts - 1)
            .is_some_and(|prefix| prefix < total_len);

    let total_u16 = num_parts as u16;
    let mut frames = Vec::with_capacity(num_parts);
    let mut offset = 0usize;

    if use_aligned {
        for idx in 0..num_parts {
            let end = if idx + 1 == num_parts {
                total_len
            } else {
                offset + aligned_chunk
            };
            let header = BbqrHeader {
                encoding,
                file_type,
                total: total_u16,
                index: idx as u16,
            }
            .encode()?;
            let mut frame = String::with_capacity(BBQR_HEADER_LEN + (end - offset));
            frame.push_str(&header);
            frame.push_str(&encoded[offset..end]);
            frames.push(frame);
            offset = end;
        }
    } else {
        let base = total_len / num_parts;
        let rem = total_len % num_parts;
        for idx in 0..num_parts {
            let len = base + usize::from(idx < rem);
            let end = offset + len;
            let header = BbqrHeader {
                encoding,
                file_type,
                total: total_u16,
                index: idx as u16,
            }
            .encode()?;
            let mut frame = String::with_capacity(BBQR_HEADER_LEN + len);
            frame.push_str(&header);
            frame.push_str(&encoded[offset..end]);
            frames.push(frame);
            offset = end;
        }
    }

    Ok(frames)
}

/// Convenience helper to split a [`rustywallet_psbt::Psbt`] directly into BBQr frames.
pub fn split_psbt(psbt: &Psbt, encoding: Encoding, opts: SplitOptions) -> Result<Vec<String>> {
    split_bbqr(&psbt.to_bytes(), FileType::Psbt, encoding, opts)
}

/// Outcome of feeding a BBQr frame into [`BbqrJoiner::add_part`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinStatus {
    /// Frame was accepted; more frames are still required.
    InProgress {
        /// Number of unique frames received so far.
        received: u16,
        /// Total frames expected.
        total: u16,
    },
    /// Identical frame was already received previously (safely ignored).
    Duplicate {
        /// Number of unique frames received so far.
        received: u16,
        /// Total frames expected.
        total: u16,
    },
    /// All expected frames have been received and [`BbqrJoiner::finish`] can now decode the payload.
    Complete {
        /// Total frames assembled.
        total: u16,
    },
}

/// Decoded payload produced by [`BbqrJoiner::finish`] or [`try_join`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BbqrPayload {
    /// File type indicated in the BBQr header.
    pub file_type: FileType,
    /// Encoding indicated in the BBQr header.
    pub encoding: Encoding,
    /// Decoded raw payload bytes.
    pub data: Vec<u8>,
}

/// Stateful BBQr frame assembler supporting out-of-order delivery and duplicate filtering.
#[derive(Debug, Clone, Default)]
pub struct BbqrJoiner {
    encoding: Option<Encoding>,
    file_type: Option<FileType>,
    total: Option<u16>,
    parts: BTreeMap<u16, String>,
}

impl BbqrJoiner {
    /// Create a new empty BBQr joiner.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a scanned BBQr frame string into the joiner.
    ///
    /// Frames may arrive in any order. Duplicate identical frames are ignored and return
    /// [`JoinStatus::Duplicate`]; conflicting frames for the same index or mismatched
    /// headers (`encoding`, `file_type`, or `total`) return an error.
    pub fn add_part(&mut self, frame: &str) -> Result<JoinStatus> {
        let trimmed = frame.trim();
        let header = parse_header(trimmed)?;
        let payload_chunk = &trimmed[BBQR_HEADER_LEN..];
        header.encoding.validate_chunk_chars(payload_chunk)?;

        if let Some(expected_total) = self.total {
            if self.encoding != Some(header.encoding) {
                return Err(AirgapError::Bbqr(format!(
                    "mismatched BBQr encoding: expected '{}', got '{}'",
                    self.encoding.map(|e| e.as_char()).unwrap_or('?'),
                    header.encoding.as_char()
                )));
            }
            if self.file_type != Some(header.file_type) {
                return Err(AirgapError::Bbqr(format!(
                    "mismatched BBQr file type: expected '{}', got '{}'",
                    self.file_type.map(|t| t.as_char()).unwrap_or('?'),
                    header.file_type.as_char()
                )));
            }
            if expected_total != header.total {
                return Err(AirgapError::Bbqr(format!(
                    "mismatched BBQr total parts: expected {expected_total}, got {}",
                    header.total
                )));
            }
        } else {
            self.encoding = Some(header.encoding);
            self.file_type = Some(header.file_type);
            self.total = Some(header.total);
        }

        if let Some(existing) = self.parts.get(&header.index) {
            if existing == payload_chunk {
                return Ok(JoinStatus::Duplicate {
                    received: self.parts.len() as u16,
                    total: header.total,
                });
            }
            return Err(AirgapError::Bbqr(format!(
                "conflicting payload for duplicate BBQr part index {}",
                header.index
            )));
        }

        self.parts.insert(header.index, payload_chunk.to_string());
        let received = self.parts.len() as u16;
        if received == header.total {
            Ok(JoinStatus::Complete {
                total: header.total,
            })
        } else {
            Ok(JoinStatus::InProgress {
                received,
                total: header.total,
            })
        }
    }

    /// Number of unique frames received so far.
    pub fn received_count(&self) -> u16 {
        self.parts.len() as u16
    }

    /// Expected total number of frames, once at least one valid frame has been seen.
    pub fn total_count(&self) -> Option<u16> {
        self.total
    }

    /// File type from the first accepted frame.
    pub fn file_type(&self) -> Option<FileType> {
        self.file_type
    }

    /// Encoding from the first accepted frame.
    pub fn encoding(&self) -> Option<Encoding> {
        self.encoding
    }

    /// Completion progress as a percentage in `0.0..=100.0`.
    pub fn progress(&self) -> f32 {
        match self.total {
            Some(total) if total > 0 => (self.parts.len() as f32 / total as f32) * 100.0,
            _ => 0.0,
        }
    }

    /// Returns `true` when all frames `0..total` have been received.
    pub fn is_complete(&self) -> bool {
        matches!(self.total, Some(t) if self.parts.len() == t as usize)
    }

    /// Return the sorted list of frame indices still missing.
    pub fn missing_indices(&self) -> Vec<u16> {
        let Some(total) = self.total else {
            return Vec::new();
        };
        (0..total)
            .filter(|idx| !self.parts.contains_key(idx))
            .collect()
    }

    /// Assemble and decode the final payload once all frames have been received.
    pub fn finish(&self) -> Result<BbqrPayload> {
        let total = self
            .total
            .ok_or_else(|| AirgapError::Bbqr("no BBQr frames received yet".into()))?;
        let encoding = self
            .encoding
            .ok_or_else(|| AirgapError::Bbqr("no BBQr encoding established".into()))?;
        let file_type = self
            .file_type
            .ok_or_else(|| AirgapError::Bbqr("no BBQr file type established".into()))?;

        if self.parts.len() != total as usize {
            return Err(AirgapError::Bbqr(format!(
                "incomplete BBQr sequence: received {} of {} parts",
                self.parts.len(),
                total
            )));
        }

        let total_chars: usize = self.parts.values().map(String::len).sum();
        let mut combined = String::with_capacity(total_chars);
        for idx in 0..total {
            let chunk = self
                .parts
                .get(&idx)
                .ok_or_else(|| AirgapError::Bbqr(format!("missing BBQr part index {idx}")))?;
            combined.push_str(chunk);
        }

        let data = encoding.decode(&combined)?;
        Ok(BbqrPayload {
            file_type,
            encoding,
            data,
        })
    }

    /// Assemble and parse the final payload as a [`rustywallet_psbt::Psbt`].
    pub fn finish_psbt(&self) -> Result<Psbt> {
        let payload = self.finish()?;
        if payload.file_type != FileType::Psbt {
            return Err(AirgapError::Bbqr(format!(
                "expected BBQr file type 'P' (PSBT), got '{}'",
                payload.file_type
            )));
        }
        Ok(Psbt::from_bytes(&payload.data)?)
    }
}

/// One-shot helper that joins a slice of BBQr frames (in any order) into a [`BbqrPayload`].
pub fn try_join<S: AsRef<str>>(parts: &[S]) -> Result<BbqrPayload> {
    let mut joiner = BbqrJoiner::new();
    for part in parts {
        joiner.add_part(part.as_ref())?;
    }
    joiner.finish()
}

/// Encode an integer `0..=1295` as 2 uppercase base-36 ASCII characters (`00`..=`ZZ`).
pub fn encode_base36_2(value: u16) -> Result<[u8; 2]> {
    const DIGITS: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if value > MAX_BBQR_PARTS {
        return Err(AirgapError::Bbqr(format!(
            "base-36 value {value} exceeds maximum {MAX_BBQR_PARTS}"
        )));
    }
    let hi = (value / 36) as usize;
    let lo = (value % 36) as usize;
    Ok([DIGITS[hi], DIGITS[lo]])
}

/// Decode a 2-character uppercase base-36 ASCII string (`00`..=`ZZ`) into `0..=1295`.
pub fn decode_base36_2(s: &str) -> Result<u16> {
    let bytes = s.as_bytes();
    if bytes.len() != 2 {
        return Err(AirgapError::Bbqr(format!(
            "base-36 field must be 2 bytes, got {}",
            bytes.len()
        )));
    }
    let hi = decode_base36_digit(bytes[0])?;
    let lo = decode_base36_digit(bytes[1])?;
    Ok(hi * 36 + lo)
}

fn decode_base36_digit(b: u8) -> Result<u16> {
    match b {
        b'0'..=b'9' => Ok((b - b'0') as u16),
        b'A'..=b'Z' => Ok((b - b'A' + 10) as u16),
        _ => Err(AirgapError::Bbqr(format!(
            "invalid uppercase base-36 character 0x{b:02x}"
        ))),
    }
}

/// Encode bytes as uppercase RFC 4648 Base32 without `=` padding.
pub fn encode_base32_nopad(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    if data.is_empty() {
        return String::new();
    }
    let out_len = (data.len() * 8).div_ceil(5);
    let mut out = String::with_capacity(out_len);

    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

/// Decode uppercase RFC 4648 Base32 without `=` padding, rejecting non-canonical trailing bits.
pub fn decode_base32_nopad(encoded: &str) -> Result<Vec<u8>> {
    let bytes = encoded.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if matches!(bytes.len() % 8, 1 | 3 | 6) {
        return Err(AirgapError::Bbqr(format!(
            "invalid unpadded Base32 length {}",
            bytes.len()
        )));
    }

    let mut out = Vec::with_capacity((bytes.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;

    for &b in bytes {
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'2'..=b'7' => u32::from(b - b'2' + 26),
            _ => {
                return Err(AirgapError::Bbqr(format!(
                    "invalid Base32 character 0x{b:02x}"
                )));
            }
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
            buffer &= (1u32 << bits) - 1;
        }
    }

    // RFC 4648 Section 3.5: non-zero trailing pad bits are non-canonical and rejected.
    if bits > 0 && buffer != 0 {
        return Err(AirgapError::Bbqr(
            "non-zero trailing bits in Base32 payload".into(),
        ));
    }

    Ok(out)
}

fn decode_hex_strict(encoded: &str) -> Result<Vec<u8>> {
    if encoded.len() % 2 != 0 {
        return Err(AirgapError::Bbqr(format!(
            "invalid hex payload length {} (must be even)",
            encoded.len()
        )));
    }
    hex::decode(encoded).map_err(|e| AirgapError::Bbqr(format!("invalid hex payload: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn base36_spec_boundaries() {
        assert_eq!(encode_base36_2(0).unwrap(), *b"00");
        assert_eq!(encode_base36_2(1).unwrap(), *b"01");
        assert_eq!(encode_base36_2(9).unwrap(), *b"09");
        assert_eq!(encode_base36_2(10).unwrap(), *b"0A");
        assert_eq!(encode_base36_2(35).unwrap(), *b"0Z");
        assert_eq!(encode_base36_2(36).unwrap(), *b"10");
        assert_eq!(encode_base36_2(1295).unwrap(), *b"ZZ");
        assert!(encode_base36_2(1296).is_err());

        for v in [0u16, 1, 9, 10, 35, 36, 37, 100, 500, 1294, 1295] {
            let enc = encode_base36_2(v).unwrap();
            let s = std::str::from_utf8(&enc).unwrap();
            assert_eq!(decode_base36_2(s).unwrap(), v);
        }
        // Lowercase base36 must be rejected per BBQr spec.
        assert!(decode_base36_2("0a").is_err());
        assert!(decode_base36_2("zz").is_err());
        assert!(decode_base36_2("0").is_err());
    }

    #[test]
    fn rfc4648_base32_nopad_vectors() {
        let vectors = [
            (b"".as_slice(), ""),
            (b"f".as_slice(), "MY"),
            (b"fo".as_slice(), "MZXQ"),
            (b"foo".as_slice(), "MZXW6"),
            (b"foob".as_slice(), "MZXW6YQ"),
            (b"fooba".as_slice(), "MZXW6YTB"),
            (b"foobar".as_slice(), "MZXW6YTBOI"),
        ];
        for (raw, expected) in vectors {
            let encoded = encode_base32_nopad(raw);
            assert_eq!(encoded, expected);
            assert_eq!(decode_base32_nopad(&encoded).unwrap(), raw);
        }

        // Invalid lengths & non-canonical trailing bits
        assert!(decode_base32_nopad("A").is_err());
        assert!(decode_base32_nopad("AAA").is_err());
        assert!(decode_base32_nopad("AAAAAA").is_err());
        assert!(decode_base32_nopad("MY======").is_err());
        // "MZ" has non-zero trailing pad bits (0x66 = 01100 110 -> 01100=M, 11000=Y; Z=11001 has trailing bit 1)
        assert!(decode_base32_nopad("MZ").is_err());
    }

    #[test]
    fn exact_header_format_and_all_file_types() {
        let all_types = [
            (FileType::Psbt, 'P'),
            (FileType::Transaction, 'T'),
            (FileType::Json, 'J'),
            (FileType::UnicodeText, 'U'),
            (FileType::Binary, 'B'),
            (FileType::Cbor, 'C'),
        ];
        for (ft, ch) in all_types {
            assert_eq!(ft.as_char(), ch);
            assert_eq!(FileType::from_char(ch).unwrap(), ft);

            let frames = split_bbqr(b"hello", ft, Encoding::Base32, SplitOptions::default())
                .expect("split failed");
            assert_eq!(frames.len(), 1);
            assert_eq!(&frames[0][0..8], format!("B$2{ch}0100"));

            let joined = try_join(&frames).expect("join failed");
            assert_eq!(joined.file_type, ft);
            assert_eq!(joined.encoding, Encoding::Base32);
            assert_eq!(joined.data, b"hello");
        }
    }

    #[test]
    fn real_psbt_multi_frame_out_of_order_and_duplicates() {
        // Construct a realistic unsigned transaction & PSBT.
        let mut unsigned_tx = vec![
            0x02, 0x00, 0x00, 0x00, // version 2
            0x01, // 1 input
        ];
        unsigned_tx.extend_from_slice(&[0xaa; 32]); // prev txid (32 bytes)
        unsigned_tx.extend_from_slice(&0u32.to_le_bytes()); // vout = 0
        unsigned_tx.push(0x00); // empty scriptSig
        unsigned_tx.extend_from_slice(&0xffff_fffdu32.to_le_bytes()); // sequence (RBF)
        unsigned_tx.push(0x01); // 1 output
        unsigned_tx.extend_from_slice(&100_000u64.to_le_bytes()); // value = 100_000 sats
        unsigned_tx.push(0x22); // scriptPubKey len = 34
        unsigned_tx.push(0x51); // OP_1
        unsigned_tx.push(0x20); // push 32 bytes
        unsigned_tx.extend_from_slice(&[0x11; 32]); // x-only output key
        unsigned_tx.extend_from_slice(&0u32.to_le_bytes()); // locktime 0
        let psbt = Psbt::from_unsigned_tx(unsigned_tx).expect("valid psbt");
        let psbt_bytes = psbt.to_bytes();

        for encoding in [Encoding::Base32, Encoding::Hex] {
            let opts = SplitOptions::with_max_chunk_chars(32);
            let frames = split_psbt(&psbt, encoding, opts).expect("split psbt");
            assert!(frames.len() >= 4, "expected multi-frame PSBT split");

            // Feed frames in reverse order + duplicate frames
            let mut joiner = BbqrJoiner::new();
            assert_eq!(joiner.progress(), 0.0);
            assert!(!joiner.is_complete());

            let total = frames.len() as u16;
            for (step, frame) in frames.iter().rev().enumerate() {
                let status = joiner.add_part(frame).expect("add part");
                if step + 1 < frames.len() {
                    assert_eq!(
                        status,
                        JoinStatus::InProgress {
                            received: (step + 1) as u16,
                            total
                        }
                    );
                    // Feed the same frame again -> Duplicate
                    let dup = joiner.add_part(frame).expect("duplicate");
                    assert_eq!(
                        dup,
                        JoinStatus::Duplicate {
                            received: (step + 1) as u16,
                            total
                        }
                    );
                } else {
                    assert_eq!(status, JoinStatus::Complete { total });
                }
            }

            assert!(joiner.is_complete());
            assert!(joiner.missing_indices().is_empty());
            assert!((joiner.progress() - 100.0).abs() < 1e-4);

            let recovered = joiner.finish_psbt().expect("finish psbt");
            assert_eq!(recovered.to_bytes(), psbt_bytes);
        }
    }

    #[test]
    fn joiner_rejects_mismatched_and_malformed_frames() {
        let frames_p = split_bbqr(
            &[0x42u8; 64],
            FileType::Psbt,
            Encoding::Base32,
            SplitOptions::with_max_chunk_chars(32),
        )
        .unwrap();
        let frames_t = split_bbqr(
            &[0x42u8; 64],
            FileType::Transaction,
            Encoding::Base32,
            SplitOptions::with_max_chunk_chars(32),
        )
        .unwrap();
        let frames_hex = split_bbqr(
            &[0x42u8; 64],
            FileType::Psbt,
            Encoding::Hex,
            SplitOptions::with_max_chunk_chars(32),
        )
        .unwrap();

        let mut joiner = BbqrJoiner::new();
        joiner.add_part(&frames_p[0]).unwrap();

        // Mismatched file type
        assert!(joiner.add_part(&frames_t[1]).is_err());
        // Mismatched encoding
        assert!(joiner.add_part(&frames_hex[1]).is_err());
        // Mismatched total count
        assert!(joiner.add_part("B$2P0901AAAAAAAA").is_err());
        // Conflicting payload on already-seen index 0
        let mut tampered = frames_p[0].clone();
        tampered.pop();
        tampered.push('Z');
        if tampered == frames_p[0] {
            tampered.pop();
            tampered.push('A');
        }
        assert!(joiner.add_part(&tampered).is_err());
        // Incomplete finish fails
        assert!(joiner.finish().is_err());

        // Malformed frames must never panic
        for evil in [
            "",
            "B$",
            "B$2P0000",
            "B$2P0101",
            "XX2P0100",
            "B$ZP0100AAAA",
            "B$2X0100AAAA",
            "B$2P0100🎉",
            "B$HP0100GGG",
            "B$2P0100====",
        ] {
            assert!(BbqrJoiner::new().add_part(evil).is_err());
        }
    }

    #[test]
    fn empty_payload_roundtrip() {
        let frames = split_bbqr(
            b"",
            FileType::Binary,
            Encoding::Base32,
            SplitOptions::default(),
        )
        .expect("empty split");
        assert_eq!(frames, vec!["B$2B0100"]);
        let joined = try_join(&frames).expect("empty join");
        assert!(joined.data.is_empty());

        // Cannot split empty payload into >1 parts
        assert!(split_bbqr(
            b"",
            FileType::Binary,
            Encoding::Hex,
            SplitOptions::default().with_split_range(2, 10)
        )
        .is_err());
    }

    proptest! {
        #[test]
        fn prop_bbqr_roundtrip(
            data in proptest::collection::vec(any::<u8>(), 0..600),
            use_base32 in any::<bool>(),
            max_chunk in 16usize..120usize,
            ft_idx in 0usize..6usize,
        ) {
            let file_type = [
                FileType::Psbt,
                FileType::Transaction,
                FileType::Json,
                FileType::UnicodeText,
                FileType::Binary,
                FileType::Cbor,
            ][ft_idx];
            let encoding = if use_base32 { Encoding::Base32 } else { Encoding::Hex };
            let opts = SplitOptions::with_max_chunk_chars(max_chunk);
            let frames = split_bbqr(&data, file_type, encoding, opts).unwrap();

            // Verify every frame fits within header + max_chunk
            for frame in &frames {
                prop_assert!(frame.len() <= BBQR_HEADER_LEN + max_chunk);
                let hdr = parse_header(frame).unwrap();
                prop_assert_eq!(hdr.encoding, encoding);
                prop_assert_eq!(hdr.file_type, file_type);
                prop_assert_eq!(hdr.total as usize, frames.len());
            }

            // Reassemble in reverse order (deterministic permutation)
            let reversed: Vec<&str> = frames.iter().rev().map(String::as_str).collect();
            let decoded = try_join(&reversed).unwrap();
            prop_assert_eq!(decoded.file_type, file_type);
            prop_assert_eq!(decoded.encoding, encoding);
            prop_assert_eq!(decoded.data, data);
        }
    }
}
