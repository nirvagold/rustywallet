//! Pure-Rust ISO/IEC 18004 QR Code encoder, Unicode terminal renderer, and SVG exporter.
//!
//! Zero external QR dependencies. Implements:
//! - ISO/IEC 18004 Versions `1..=15` (`21x21` up to `77x77` modules)
//! - Alphanumeric and Byte encoding modes (automatic optimal mode selection)
//! - Error Correction Levels `L` (~7%) and `M` (~15%)
//! - Exact Reed-Solomon error correction over `GF(256)` (`x^8 + x^4 + x^3 + x^2 + 1`)
//! - Finder, separator, alignment, timing, dark module, BCH(15,5) format, and Golay(18,6) version patterns
//! - All 8 mask patterns evaluated with full ISO/IEC 18004 N1–N4 penalty scoring
//! - Crisp Unicode half-block terminal rendering (`▀`, `▄`, `█`, ` `) and vector SVG output

use crate::error::{AirgapError, Result};

/// Minimum supported QR version.
pub const MIN_QR_VERSION: u8 = 1;

/// Maximum supported QR version.
pub const MAX_QR_VERSION: u8 = 15;

/// Default quiet zone width in modules (ISO/IEC 18004 standard = 4).
pub const DEFAULT_QUIET_ZONE: usize = 4;

/// QR Code error correction level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcLevel {
    /// Level L: ~7% error correction capacity (optimal density for BBQr frames).
    Low,
    /// Level M: ~15% error correction capacity.
    Medium,
}

impl EcLevel {
    /// 2-bit format indicator per ISO/IEC 18004 Table 12.
    const fn format_bits(self) -> u16 {
        match self {
            EcLevel::Low => 0b01,
            EcLevel::Medium => 0b00,
        }
    }
}

/// QR Code data encoding mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QrMode {
    /// Alphanumeric mode (45-character set `0-9A-Z $%*+-./:`, 11 bits per 2 chars).
    Alphanumeric,
    /// 8-bit Byte mode (arbitrary bytes).
    Byte,
}

impl QrMode {
    /// 4-bit mode indicator per ISO/IEC 18004 Table 2.
    const fn indicator(self) -> u16 {
        match self {
            QrMode::Alphanumeric => 0b0010,
            QrMode::Byte => 0b0100,
        }
    }

    /// Character count indicator bit width for `version` (1..=15).
    const fn char_count_bits(self, version: u8) -> usize {
        match (self, version <= 9) {
            (QrMode::Alphanumeric, true) => 9,
            (QrMode::Alphanumeric, false) => 11,
            (QrMode::Byte, true) => 8,
            (QrMode::Byte, false) => 16,
        }
    }
}

/// ISO/IEC 18004 Table 9 block layout for a single `(version, ec_level)` pair.
#[derive(Debug, Clone, Copy)]
struct EcSpec {
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
}

impl EcSpec {
    const fn total_data_codewords(self) -> usize {
        self.g1_blocks * self.g1_data + self.g2_blocks * self.g2_data
    }

    const fn total_blocks(self) -> usize {
        self.g1_blocks + self.g2_blocks
    }
}

/// ISO/IEC 18004 Table 9 for ECC Level L, Versions 1..=15.
const EC_TABLE_L: [EcSpec; 15] = [
    EcSpec {
        ec_per_block: 7,
        g1_blocks: 1,
        g1_data: 19,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 10,
        g1_blocks: 1,
        g1_data: 34,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 15,
        g1_blocks: 1,
        g1_data: 55,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 20,
        g1_blocks: 1,
        g1_data: 80,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 26,
        g1_blocks: 1,
        g1_data: 108,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 68,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 20,
        g1_blocks: 2,
        g1_data: 78,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data: 97,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 30,
        g1_blocks: 2,
        g1_data: 116,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 68,
        g2_blocks: 2,
        g2_data: 69,
    },
    EcSpec {
        ec_per_block: 20,
        g1_blocks: 4,
        g1_data: 81,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data: 92,
        g2_blocks: 2,
        g2_data: 93,
    },
    EcSpec {
        ec_per_block: 26,
        g1_blocks: 4,
        g1_data: 107,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 30,
        g1_blocks: 3,
        g1_data: 115,
        g2_blocks: 1,
        g2_data: 116,
    },
    EcSpec {
        ec_per_block: 22,
        g1_blocks: 5,
        g1_data: 87,
        g2_blocks: 1,
        g2_data: 88,
    },
];

/// ISO/IEC 18004 Table 9 for ECC Level M, Versions 1..=15.
const EC_TABLE_M: [EcSpec; 15] = [
    EcSpec {
        ec_per_block: 10,
        g1_blocks: 1,
        g1_data: 16,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 16,
        g1_blocks: 1,
        g1_data: 28,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 26,
        g1_blocks: 1,
        g1_data: 44,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 32,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data: 43,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 16,
        g1_blocks: 4,
        g1_data: 27,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 18,
        g1_blocks: 4,
        g1_data: 31,
        g2_blocks: 0,
        g2_data: 0,
    },
    EcSpec {
        ec_per_block: 22,
        g1_blocks: 2,
        g1_data: 38,
        g2_blocks: 2,
        g2_data: 39,
    },
    EcSpec {
        ec_per_block: 22,
        g1_blocks: 3,
        g1_data: 36,
        g2_blocks: 2,
        g2_data: 37,
    },
    EcSpec {
        ec_per_block: 26,
        g1_blocks: 4,
        g1_data: 43,
        g2_blocks: 1,
        g2_data: 44,
    },
    EcSpec {
        ec_per_block: 30,
        g1_blocks: 1,
        g1_data: 50,
        g2_blocks: 4,
        g2_data: 51,
    },
    EcSpec {
        ec_per_block: 22,
        g1_blocks: 6,
        g1_data: 36,
        g2_blocks: 2,
        g2_data: 37,
    },
    EcSpec {
        ec_per_block: 22,
        g1_blocks: 8,
        g1_data: 37,
        g2_blocks: 1,
        g2_data: 38,
    },
    EcSpec {
        ec_per_block: 24,
        g1_blocks: 4,
        g1_data: 40,
        g2_blocks: 5,
        g2_data: 41,
    },
    EcSpec {
        ec_per_block: 24,
        g1_blocks: 5,
        g1_data: 41,
        g2_blocks: 5,
        g2_data: 42,
    },
];

/// ISO/IEC 18004 Table E.1 alignment pattern center coordinates for Versions 1..=15.
const ALIGNMENT_COORDS: [&[usize]; 15] = [
    &[],
    &[6, 18],
    &[6, 22],
    &[6, 26],
    &[6, 30],
    &[6, 34],
    &[6, 22, 38],
    &[6, 24, 42],
    &[6, 26, 46],
    &[6, 28, 50],
    &[6, 30, 54],
    &[6, 32, 58],
    &[6, 34, 62],
    &[6, 26, 46, 66],
    &[6, 26, 48, 70],
];

/// ISO/IEC 18004 Table 1 remainder bit counts for Versions 1..=15.
const REMAINDER_BITS: [usize; 15] = [0, 7, 7, 7, 7, 7, 0, 0, 0, 0, 0, 0, 0, 3, 3];

fn ec_spec(version: u8, ec_level: EcLevel) -> EcSpec {
    let idx = (version - 1) as usize;
    match ec_level {
        EcLevel::Low => EC_TABLE_L[idx],
        EcLevel::Medium => EC_TABLE_M[idx],
    }
}

/// Map a byte to its ISO/IEC 18004 Alphanumeric value (`0..=44`), or `None` if not alphanumeric.
pub fn alphanumeric_value(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some(u16::from(b - b'0')),
        b'A'..=b'Z' => Some(u16::from(b - b'A' + 10)),
        b' ' => Some(36),
        b'$' => Some(37),
        b'%' => Some(38),
        b'*' => Some(39),
        b'+' => Some(40),
        b'-' => Some(41),
        b'.' => Some(42),
        b'/' => Some(43),
        b':' => Some(44),
        _ => None,
    }
}

/// Returns `true` if every byte of `data` belongs to the QR Alphanumeric character set.
pub fn is_alphanumeric(data: &[u8]) -> bool {
    data.iter().all(|&b| alphanumeric_value(b).is_some())
}

/// An encoded ISO/IEC 18004 QR Code matrix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrCode {
    version: u8,
    ec_level: EcLevel,
    mode: QrMode,
    mask: u8,
    size: usize,
    modules: Vec<bool>,
}

impl QrCode {
    /// Encode arbitrary data, automatically selecting Alphanumeric mode when possible
    /// and choosing the smallest QR version (`1..=15`) that fits.
    pub fn encode(data: &[u8], ec_level: EcLevel) -> Result<Self> {
        let mode = if is_alphanumeric(data) {
            QrMode::Alphanumeric
        } else {
            QrMode::Byte
        };
        let version = select_min_version(data.len(), mode, ec_level)?;
        Self::encode_with_version(data, ec_level, mode, version)
    }

    /// Encode a UTF-8 string, automatically selecting Alphanumeric mode when possible.
    pub fn encode_str(text: &str, ec_level: EcLevel) -> Result<Self> {
        Self::encode(text.as_bytes(), ec_level)
    }

    /// Encode an Alphanumeric-mode QR code (validates all characters are in `0-9A-Z $%*+-./:`).
    pub fn encode_alphanumeric(text: &str, ec_level: EcLevel) -> Result<Self> {
        let bytes = text.as_bytes();
        if !is_alphanumeric(bytes) {
            return Err(AirgapError::Qr(
                "input contains characters outside QR Alphanumeric set".into(),
            ));
        }
        let version = select_min_version(bytes.len(), QrMode::Alphanumeric, ec_level)?;
        Self::encode_with_version(bytes, ec_level, QrMode::Alphanumeric, version)
    }

    /// Encode a Byte-mode QR code.
    pub fn encode_bytes(data: &[u8], ec_level: EcLevel) -> Result<Self> {
        let version = select_min_version(data.len(), QrMode::Byte, ec_level)?;
        Self::encode_with_version(data, ec_level, QrMode::Byte, version)
    }

    /// Encode data into a specific QR version (`1..=15`) and mode.
    pub fn encode_with_version(
        data: &[u8],
        ec_level: EcLevel,
        mode: QrMode,
        version: u8,
    ) -> Result<Self> {
        if !(MIN_QR_VERSION..=MAX_QR_VERSION).contains(&version) {
            return Err(AirgapError::Qr(format!(
                "unsupported QR version {version}: supported range is {MIN_QR_VERSION}..={MAX_QR_VERSION}"
            )));
        }
        if mode == QrMode::Alphanumeric && !is_alphanumeric(data) {
            return Err(AirgapError::Qr(
                "input contains characters outside QR Alphanumeric set".into(),
            ));
        }

        let spec = ec_spec(version, ec_level);
        let data_codewords = encode_data_codewords(data, mode, version, spec)?;
        let final_bits = build_interleaved_bitstream(&data_codewords, spec, version);

        let size = 21 + 4 * usize::from(version - 1);
        let mut base = QrGrid::new(size);
        base.place_function_patterns(version);
        base.place_data_bits(&final_bits);

        // Evaluate all 8 ISO/IEC 18004 masks and choose the lowest-penalty pattern.
        let mut best_mask = 0u8;
        let mut best_score = u32::MAX;
        let mut best_modules = Vec::new();

        for mask in 0u8..8u8 {
            let mut candidate = base.clone();
            candidate.apply_mask(mask);
            candidate.place_format_bits(ec_level, mask);
            if version >= 7 {
                candidate.place_version_bits(version);
            }
            let score = candidate.penalty_score();
            if score < best_score {
                best_score = score;
                best_mask = mask;
                best_modules = candidate.modules;
            }
        }

        Ok(Self {
            version,
            ec_level,
            mode,
            mask: best_mask,
            size,
            modules: best_modules,
        })
    }

    /// QR code version (`1..=15`).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Error correction level used to build this QR code.
    pub fn ec_level(&self) -> EcLevel {
        self.ec_level
    }

    /// Encoding mode used to build this QR code.
    pub fn mode(&self) -> QrMode {
        self.mode
    }

    /// Selected mask pattern (`0..=7`).
    pub fn mask(&self) -> u8 {
        self.mask
    }

    /// Matrix side length in modules (`21 + 4 * (version - 1)`).
    pub fn size(&self) -> usize {
        self.size
    }

    /// Return `true` if the module at `(row, col)` is dark, or `false` if light (or out of bounds).
    pub fn get(&self, row: usize, col: usize) -> bool {
        if row < self.size && col < self.size {
            self.modules[row * self.size + col]
        } else {
            false
        }
    }

    /// Raw row-major module slice (`size * size`, `true` = dark).
    pub fn modules(&self) -> &[bool] {
        &self.modules
    }

    /// Render the QR code as crisp Unicode half-blocks (`▀`, `▄`, `█`, ` `) with a 4-module quiet zone.
    pub fn render_unicode(&self) -> String {
        self.render_unicode_with_options(DEFAULT_QUIET_ZONE, false)
    }

    /// Render the QR code as Unicode half-blocks with inverted polarity (ideal for dark terminals).
    pub fn render_unicode_inverted(&self) -> String {
        self.render_unicode_with_options(DEFAULT_QUIET_ZONE, true)
    }

    /// Render the QR code as Unicode half-blocks with custom quiet zone and polarity.
    pub fn render_unicode_with_options(&self, quiet_zone: usize, invert: bool) -> String {
        let total = self.size + 2 * quiet_zone;
        let module_filled = |r: usize, c: usize| -> bool {
            let dark = if r >= quiet_zone
                && r < quiet_zone + self.size
                && c >= quiet_zone
                && c < quiet_zone + self.size
            {
                self.get(r - quiet_zone, c - quiet_zone)
            } else {
                false
            };
            if invert {
                !dark
            } else {
                dark
            }
        };

        let rows_out = total.div_ceil(2);
        let mut out = String::with_capacity(rows_out * (total * 3 + 1));

        let mut r = 0;
        while r < total {
            for c in 0..total {
                let top = module_filled(r, c);
                let bot = if r + 1 < total {
                    module_filled(r + 1, c)
                } else {
                    invert
                };
                let ch = match (top, bot) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                out.push(ch);
            }
            if r + 2 < total {
                out.push('\n');
            }
            r += 2;
        }
        out
    }

    /// Render the QR code as a clean standalone vector SVG with a 4-module quiet zone.
    pub fn render_svg(&self) -> String {
        self.render_svg_with_options(DEFAULT_QUIET_ZONE, 8)
    }

    /// Render the QR code as a standalone SVG with custom quiet zone and module pixel scale.
    pub fn render_svg_with_options(&self, quiet_zone: usize, module_size: usize) -> String {
        let scale = module_size.max(1);
        let total_modules = self.size + 2 * quiet_zone;
        let px = total_modules * scale;

        let mut path = String::new();
        for r in 0..self.size {
            let y = r + quiet_zone;
            for c in 0..self.size {
                if self.get(r, c) {
                    let x = c + quiet_zone;
                    use std::fmt::Write as _;
                    let _ = write!(path, "M{x},{y}h1v1h-1z");
                }
            }
        }

        format!(
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                "<svg xmlns=\"http://www.w3.org/2000/svg\" ",
                "viewBox=\"0 0 {total} {total}\" width=\"{px}\" height=\"{px}\" ",
                "shape-rendering=\"crispEdges\">\n",
                "  <rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>\n",
                "  <path d=\"{path}\" fill=\"#000000\"/>\n",
                "</svg>\n"
            ),
            total = total_modules,
            px = px,
            path = path
        )
    }
}

fn required_data_bits(len: usize, mode: QrMode, version: u8) -> usize {
    let header_bits = 4 + mode.char_count_bits(version);
    let payload_bits = match mode {
        QrMode::Alphanumeric => (len / 2) * 11 + (len % 2) * 6,
        QrMode::Byte => len * 8,
    };
    header_bits + payload_bits
}

fn select_min_version(len: usize, mode: QrMode, ec_level: EcLevel) -> Result<u8> {
    for v in MIN_QR_VERSION..=MAX_QR_VERSION {
        let capacity_bits = ec_spec(v, ec_level).total_data_codewords() * 8;
        if required_data_bits(len, mode, v) <= capacity_bits {
            return Ok(v);
        }
    }
    Err(AirgapError::Qr(format!(
        "payload of {len} bytes exceeds maximum QR Version {MAX_QR_VERSION} ({ec_level:?}, {mode:?}) capacity"
    )))
}

struct BitBuffer {
    bits: Vec<bool>,
}

impl BitBuffer {
    fn new(capacity: usize) -> Self {
        Self {
            bits: Vec::with_capacity(capacity),
        }
    }

    fn push_bits(&mut self, value: u32, count: usize) {
        for shift in (0..count).rev() {
            self.bits.push(((value >> shift) & 1) != 0);
        }
    }

    fn len(&self) -> usize {
        self.bits.len()
    }

    fn into_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.bits.len() / 8);
        for chunk in self.bits.chunks_exact(8) {
            let mut b = 0u8;
            for &bit in chunk {
                b = (b << 1) | u8::from(bit);
            }
            out.push(b);
        }
        out
    }
}

fn encode_data_codewords(data: &[u8], mode: QrMode, version: u8, spec: EcSpec) -> Result<Vec<u8>> {
    let total_data_bytes = spec.total_data_codewords();
    let capacity_bits = total_data_bytes * 8;
    let needed = required_data_bits(data.len(), mode, version);
    if needed > capacity_bits {
        return Err(AirgapError::Qr(format!(
            "payload ({needed} bits) does not fit in QR Version {version} ({capacity_bits} data bits)"
        )));
    }

    let mut buf = BitBuffer::new(capacity_bits);
    buf.push_bits(u32::from(mode.indicator()), 4);
    buf.push_bits(data.len() as u32, mode.char_count_bits(version));

    match mode {
        QrMode::Alphanumeric => {
            let mut i = 0;
            while i + 1 < data.len() {
                let a = alphanumeric_value(data[i])
                    .ok_or_else(|| AirgapError::Qr("non-alphanumeric byte".into()))?;
                let b = alphanumeric_value(data[i + 1])
                    .ok_or_else(|| AirgapError::Qr("non-alphanumeric byte".into()))?;
                buf.push_bits(u32::from(a * 45 + b), 11);
                i += 2;
            }
            if i < data.len() {
                let a = alphanumeric_value(data[i])
                    .ok_or_else(|| AirgapError::Qr("non-alphanumeric byte".into()))?;
                buf.push_bits(u32::from(a), 6);
            }
        }
        QrMode::Byte => {
            for &b in data {
                buf.push_bits(u32::from(b), 8);
            }
        }
    }

    // Terminator (up to 4 zero bits)
    let term_len = (capacity_bits - buf.len()).min(4);
    buf.push_bits(0, term_len);

    // Pad to byte boundary
    let pad_bits = (8 - (buf.len() % 8)) % 8;
    buf.push_bits(0, pad_bits);

    // Alternate pad codewords 0xEC and 0x11
    let mut bytes = buf.into_bytes();
    let mut toggle = false;
    while bytes.len() < total_data_bytes {
        bytes.push(if toggle { 0x11 } else { 0xec });
        toggle = !toggle;
    }

    Ok(bytes)
}

/// Multiply two elements in GF(256) with primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    res
}

/// Build the Reed-Solomon generator polynomial of degree `ec_len` (omitting leading `1`).
fn rs_generator_poly(ec_len: usize) -> Vec<u8> {
    let mut poly = vec![0u8; ec_len];
    poly[ec_len - 1] = 1;
    let mut root = 1u8;
    for _ in 0..ec_len {
        for j in 0..ec_len {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < ec_len {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    poly
}

/// Compute `ec_len` Reed-Solomon error correction codewords for `data`.
fn rs_compute_remainder(data: &[u8], gen: &[u8]) -> Vec<u8> {
    let ec_len = gen.len();
    let mut rem = vec![0u8; ec_len];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.copy_within(1.., 0);
        rem[ec_len - 1] = 0;
        for (r, &g) in rem.iter_mut().zip(gen.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn build_interleaved_bitstream(data_codewords: &[u8], spec: EcSpec, version: u8) -> Vec<bool> {
    let gen = rs_generator_poly(spec.ec_per_block);
    let total_blocks = spec.total_blocks();
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(total_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(total_blocks);

    let mut offset = 0usize;
    for _ in 0..spec.g1_blocks {
        let slice = &data_codewords[offset..offset + spec.g1_data];
        data_blocks.push(slice);
        ec_blocks.push(rs_compute_remainder(slice, &gen));
        offset += spec.g1_data;
    }
    for _ in 0..spec.g2_blocks {
        let slice = &data_codewords[offset..offset + spec.g2_data];
        data_blocks.push(slice);
        ec_blocks.push(rs_compute_remainder(slice, &gen));
        offset += spec.g2_data;
    }

    let max_data_len = spec.g1_data.max(spec.g2_data);
    let rem_bits = REMAINDER_BITS[(version - 1) as usize];
    let total_codewords = spec.total_data_codewords() + total_blocks * spec.ec_per_block;
    let mut bits = Vec::with_capacity(total_codewords * 8 + rem_bits);

    for i in 0..max_data_len {
        for block in &data_blocks {
            if i < block.len() {
                push_byte_bits(&mut bits, block[i]);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for ec in &ec_blocks {
            push_byte_bits(&mut bits, ec[i]);
        }
    }
    bits.resize(bits.len() + rem_bits, false);
    bits
}

fn push_byte_bits(bits: &mut Vec<bool>, byte: u8) {
    for shift in (0..8).rev() {
        bits.push(((byte >> shift) & 1) != 0);
    }
}

/// Compute the 15-bit BCH(15,5) format information word masked with `0x5412`.
fn compute_format_bits(ec_level: EcLevel, mask: u8) -> u16 {
    let data = (ec_level.format_bits() << 3) | u16::from(mask & 0x07);
    let mut rem = data << 10;
    for shift in (0..=4).rev() {
        if (rem & (1 << (shift + 10))) != 0 {
            rem ^= 0x537 << shift;
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

/// Compute the 18-bit Golay(18,6) version information word for `version >= 7`.
fn compute_version_bits(version: u8) -> u32 {
    let data = u32::from(version);
    let mut rem = data << 12;
    for shift in (0..=5).rev() {
        if (rem & (1 << (shift + 12))) != 0 {
            rem ^= 0x1f25 << shift;
        }
    }
    (data << 12) | rem
}

#[derive(Clone)]
struct QrGrid {
    size: usize,
    modules: Vec<bool>,
    is_function: Vec<bool>,
}

impl QrGrid {
    fn new(size: usize) -> Self {
        Self {
            size,
            modules: vec![false; size * size],
            is_function: vec![false; size * size],
        }
    }

    fn set_function(&mut self, r: usize, c: usize, dark: bool) {
        let idx = r * self.size + c;
        self.modules[idx] = dark;
        self.is_function[idx] = true;
    }

    fn get(&self, r: usize, c: usize) -> bool {
        self.modules[r * self.size + c]
    }

    fn place_function_patterns(&mut self, version: u8) {
        let s = self.size;

        // 1. Timing patterns (row 6, col 6)
        for i in 0..s {
            let dark = i % 2 == 0;
            self.set_function(6, i, dark);
            self.set_function(i, 6, dark);
        }

        // 2. Three 7x7 finder patterns + 1-module white separators
        self.draw_finder(0, 0);
        self.draw_finder(0, s - 7);
        self.draw_finder(s - 7, 0);

        // 3. Alignment patterns (5x5)
        let coords = ALIGNMENT_COORDS[(version - 1) as usize];
        let last = coords.len().saturating_sub(1);
        for (ri, &r) in coords.iter().enumerate() {
            for (ci, &c) in coords.iter().enumerate() {
                if (ri == 0 && ci == 0) || (ri == 0 && ci == last) || (ri == last && ci == 0) {
                    continue;
                }
                self.draw_alignment(r, c);
            }
        }

        // 4. Reserve format information modules + dark module
        for i in 0..=8 {
            if i != 6 {
                self.set_function(8, i, false);
                self.set_function(i, 8, false);
            }
        }
        for i in (s - 8)..s {
            self.set_function(8, i, false);
            self.set_function(i, 8, false);
        }
        // Dark module at (4 * version + 9, 8)
        self.set_function(4 * usize::from(version) + 9, 8, true);

        // 5. Reserve version information modules for version >= 7
        if version >= 7 {
            for r in 0..6 {
                for c in (s - 11)..(s - 8) {
                    self.set_function(r, c, false);
                    self.set_function(c, r, false);
                }
            }
        }
    }

    fn draw_finder(&mut self, top: usize, left: usize) {
        let s = self.size as isize;
        for dr in -1isize..=7 {
            for dc in -1isize..=7 {
                let r = top as isize + dr;
                let c = left as isize + dc;
                if r < 0 || c < 0 || r >= s || c >= s {
                    continue;
                }
                let dark = (0..=6).contains(&dr)
                    && (0..=6).contains(&dc)
                    && (dr == 0
                        || dr == 6
                        || dc == 0
                        || dc == 6
                        || ((2..=4).contains(&dr) && (2..=4).contains(&dc)));
                self.set_function(r as usize, c as usize, dark);
            }
        }
    }

    fn draw_alignment(&mut self, center_r: usize, center_c: usize) {
        for dr in -2isize..=2 {
            for dc in -2isize..=2 {
                let dist = dr.abs().max(dc.abs());
                let dark = dist != 1;
                let r = (center_r as isize + dr) as usize;
                let c = (center_c as isize + dc) as usize;
                self.set_function(r, c, dark);
            }
        }
    }

    fn place_data_bits(&mut self, bits: &[bool]) {
        let s = self.size;
        let mut bit_idx = 0usize;
        let mut right = s as isize - 1;
        let mut upward = true;

        while right >= 1 {
            if right == 6 {
                right -= 1;
            }
            for step in 0..s {
                let r = if upward { s - 1 - step } else { step };
                for dx in 0..=1 {
                    let c = (right - dx) as usize;
                    let idx = r * s + c;
                    if !self.is_function[idx] {
                        let bit = bits.get(bit_idx).copied().unwrap_or(false);
                        self.modules[idx] = bit;
                        bit_idx += 1;
                    }
                }
            }
            upward = !upward;
            right -= 2;
        }
    }

    fn apply_mask(&mut self, mask: u8) {
        let s = self.size;
        for r in 0..s {
            for c in 0..s {
                let idx = r * s + c;
                if self.is_function[idx] {
                    continue;
                }
                let invert = match mask {
                    0 => (r + c) % 2 == 0,
                    1 => r % 2 == 0,
                    2 => c % 3 == 0,
                    3 => (r + c) % 3 == 0,
                    4 => (r / 2 + c / 3) % 2 == 0,
                    5 => (r * c) % 2 + (r * c) % 3 == 0,
                    6 => ((r * c) % 2 + (r * c) % 3) % 2 == 0,
                    7 => ((r + c) % 2 + (r * c) % 3) % 2 == 0,
                    _ => false,
                };
                if invert {
                    self.modules[idx] = !self.modules[idx];
                }
            }
        }
    }

    fn place_format_bits(&mut self, ec_level: EcLevel, mask: u8) {
        let bits = compute_format_bits(ec_level, mask);
        let s = self.size;
        let bit = |i: usize| -> bool { ((bits >> i) & 1) != 0 };

        // Copy 1 (around top-left finder: bit 0 at (0,8) .. bit 14 at (8,0))
        for i in 0..=5 {
            self.set_function(i, 8, bit(i));
        }
        self.set_function(7, 8, bit(6));
        self.set_function(8, 8, bit(7));
        self.set_function(8, 7, bit(8));
        for i in 9..15 {
            self.set_function(8, 14 - i, bit(i));
        }

        // Copy 2 (top-right horizontal: bit 0..=7, bottom-left vertical: bit 8..=14)
        for i in 0..8 {
            self.set_function(8, s - 1 - i, bit(i));
        }
        for i in 8..15 {
            self.set_function(s - 15 + i, 8, bit(i));
        }
    }

    fn place_version_bits(&mut self, version: u8) {
        let bits = compute_version_bits(version);
        let s = self.size;
        for i in 0..18 {
            let dark = ((bits >> i) & 1) != 0;
            let a = s - 11 + (i % 3);
            let b = i / 3;
            self.set_function(a, b, dark);
            self.set_function(b, a, dark);
        }
    }

    /// Evaluate the total ISO/IEC 18004 N1 + N2 + N3 + N4 mask penalty score.
    fn penalty_score(&self) -> u32 {
        let s = self.size;
        let mut penalty = 0u32;

        // N1: Adjacent modules in row/column in same color (run >= 5 adds 3 + (run - 5))
        for r in 0..s {
            let mut run_color = self.get(r, 0);
            let mut run_len = 1u32;
            for c in 1..s {
                let color = self.get(r, c);
                if color == run_color {
                    run_len += 1;
                } else {
                    if run_len >= 5 {
                        penalty += 3 + (run_len - 5);
                    }
                    run_color = color;
                    run_len = 1;
                }
            }
            if run_len >= 5 {
                penalty += 3 + (run_len - 5);
            }
        }
        for c in 0..s {
            let mut run_color = self.get(0, c);
            let mut run_len = 1u32;
            for r in 1..s {
                let color = self.get(r, c);
                if color == run_color {
                    run_len += 1;
                } else {
                    if run_len >= 5 {
                        penalty += 3 + (run_len - 5);
                    }
                    run_color = color;
                    run_len = 1;
                }
            }
            if run_len >= 5 {
                penalty += 3 + (run_len - 5);
            }
        }

        // N2: 2x2 blocks of same color (+3 each)
        for r in 0..(s - 1) {
            for c in 0..(s - 1) {
                let color = self.get(r, c);
                if self.get(r, c + 1) == color
                    && self.get(r + 1, c) == color
                    && self.get(r + 1, c + 1) == color
                {
                    penalty += 3;
                }
            }
        }

        // N3: 1:1:3:1:1 finder-like patterns adjacent to 4 light modules (+40 each)
        const PAT_A: [bool; 11] = [
            true, false, true, true, true, false, true, false, false, false, false,
        ];
        const PAT_B: [bool; 11] = [
            false, false, false, false, true, false, true, true, true, false, true,
        ];
        for r in 0..s {
            for c in 0..=(s - 11) {
                let mut matches_a = true;
                let mut matches_b = true;
                for k in 0..11 {
                    let m = self.get(r, c + k);
                    if m != PAT_A[k] {
                        matches_a = false;
                    }
                    if m != PAT_B[k] {
                        matches_b = false;
                    }
                    if !matches_a && !matches_b {
                        break;
                    }
                }
                if matches_a || matches_b {
                    penalty += 40;
                }
            }
        }
        for c in 0..s {
            for r in 0..=(s - 11) {
                let mut matches_a = true;
                let mut matches_b = true;
                for k in 0..11 {
                    let m = self.get(r + k, c);
                    if m != PAT_A[k] {
                        matches_a = false;
                    }
                    if m != PAT_B[k] {
                        matches_b = false;
                    }
                    if !matches_a && !matches_b {
                        break;
                    }
                }
                if matches_a || matches_b {
                    penalty += 40;
                }
            }
        }

        // N4: Dark module balance relative to 50% (+10 per 5% deviation)
        let dark = self.modules.iter().filter(|&&m| m).count();
        let total = s * s;
        let k = (dark * 20).abs_diff(total * 10) / total;
        penalty += (k as u32) * 10;

        penalty
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bbqr::{split_bbqr, Encoding, FileType, SplitOptions};

    /// Full ISO/IEC 18004 structural + BCH + Golay + Reed-Solomon syndrome + payload verifier.
    fn verify_and_decode_qr(qr: &QrCode) -> Vec<u8> {
        let v = qr.version();
        let s = qr.size();
        assert_eq!(s, 21 + 4 * usize::from(v - 1));

        // 1. Verify all 3 finder patterns (7x7) and separators
        for (top, left) in [(0usize, 0usize), (0, s - 7), (s - 7, 0)] {
            for dr in -1isize..=7 {
                for dc in -1isize..=7 {
                    let r = top as isize + dr;
                    let c = left as isize + dc;
                    if r < 0 || c < 0 || r >= s as isize || c >= s as isize {
                        continue;
                    }
                    let expected = (0..=6).contains(&dr)
                        && (0..=6).contains(&dc)
                        && (dr == 0
                            || dr == 6
                            || dc == 0
                            || dc == 6
                            || ((2..=4).contains(&dr) && (2..=4).contains(&dc)));
                    assert_eq!(
                        qr.get(r as usize, c as usize),
                        expected,
                        "finder mismatch at ({r},{c}) for V{v}"
                    );
                }
            }
        }

        // 2. Verify alignment patterns
        let coords = ALIGNMENT_COORDS[(v - 1) as usize];
        let last = coords.len().saturating_sub(1);
        for (ri, &r) in coords.iter().enumerate() {
            for (ci, &c) in coords.iter().enumerate() {
                if (ri == 0 && ci == 0) || (ri == 0 && ci == last) || (ri == last && ci == 0) {
                    continue;
                }
                for dr in -2isize..=2 {
                    for dc in -2isize..=2 {
                        let expected = dr.abs().max(dc.abs()) != 1;
                        assert_eq!(
                            qr.get((r as isize + dr) as usize, (c as isize + dc) as usize),
                            expected,
                            "alignment mismatch at ({r},{c}) offset ({dr},{dc}) for V{v}"
                        );
                    }
                }
            }
        }

        // 3. Verify timing patterns and dark module
        for i in 8..(s - 8) {
            assert_eq!(qr.get(6, i), i % 2 == 0);
            assert_eq!(qr.get(i, 6), i % 2 == 0);
        }
        assert!(qr.get(4 * usize::from(v) + 9, 8));

        // 4. Read BOTH copies of format info and verify BCH(15,5)
        let mut fmt1 = 0u16;
        for i in 0..=5 {
            fmt1 |= u16::from(qr.get(i, 8)) << i;
        }
        fmt1 |= u16::from(qr.get(7, 8)) << 6;
        fmt1 |= u16::from(qr.get(8, 8)) << 7;
        fmt1 |= u16::from(qr.get(8, 7)) << 8;
        for i in 9..15 {
            fmt1 |= u16::from(qr.get(8, 14 - i)) << i;
        }
        let mut fmt2 = 0u16;
        for i in 0..8 {
            fmt2 |= u16::from(qr.get(8, s - 1 - i)) << i;
        }
        for i in 8..15 {
            fmt2 |= u16::from(qr.get(s - 15 + i, 8)) << i;
        }
        assert_eq!(fmt1, fmt2, "format info copies disagree");
        let unmasked_fmt = fmt1 ^ 0x5412;
        // Verify BCH(15,5) divisibility by 0x537
        let mut bch_rem = unmasked_fmt;
        for shift in (0..=4).rev() {
            if (bch_rem & (1 << (shift + 10))) != 0 {
                bch_rem ^= 0x537 << shift;
            }
        }
        assert_eq!(bch_rem, 0, "format info BCH check failed");
        let ec_bits = (unmasked_fmt >> 13) & 0x03;
        let mask = ((unmasked_fmt >> 10) & 0x07) as u8;
        assert_eq!(ec_bits, qr.ec_level().format_bits());
        assert_eq!(mask, qr.mask());

        // 5. Verify version info (V >= 7) and Golay(18,6)
        if v >= 7 {
            let mut ver1 = 0u32;
            let mut ver2 = 0u32;
            for i in 0..18 {
                let a = s - 11 + (i % 3);
                let b = i / 3;
                ver1 |= u32::from(qr.get(a, b)) << i;
                ver2 |= u32::from(qr.get(b, a)) << i;
            }
            assert_eq!(ver1, ver2, "version info copies disagree");
            let mut golay_rem = ver1;
            for shift in (0..=5).rev() {
                if (golay_rem & (1 << (shift + 12))) != 0 {
                    golay_rem ^= 0x1f25 << shift;
                }
            }
            assert_eq!(golay_rem, 0, "version info Golay check failed");
            assert_eq!((ver1 >> 12) as u8, v);
        }

        // 6. Reconstruct function mask and read zigzag unmasked bits
        let mut func_grid = QrGrid::new(s);
        func_grid.place_function_patterns(v);
        let mut raw_bits = Vec::new();
        let mut right = s as isize - 1;
        let mut upward = true;
        while right >= 1 {
            if right == 6 {
                right -= 1;
            }
            for step in 0..s {
                let r = if upward { s - 1 - step } else { step };
                for dx in 0..=1 {
                    let c = (right - dx) as usize;
                    if !func_grid.is_function[r * s + c] {
                        let mask_bit = match mask {
                            0 => (r + c) % 2 == 0,
                            1 => r % 2 == 0,
                            2 => c % 3 == 0,
                            3 => (r + c) % 3 == 0,
                            4 => (r / 2 + c / 3) % 2 == 0,
                            5 => (r * c) % 2 + (r * c) % 3 == 0,
                            6 => ((r * c) % 2 + (r * c) % 3) % 2 == 0,
                            7 => ((r + c) % 2 + (r * c) % 3) % 2 == 0,
                            _ => unreachable!(),
                        };
                        raw_bits.push(qr.get(r, c) ^ mask_bit);
                    }
                }
            }
            upward = !upward;
            right -= 2;
        }

        let spec = ec_spec(v, qr.ec_level());
        let total_cw = spec.total_data_codewords() + spec.total_blocks() * spec.ec_per_block;
        assert_eq!(
            raw_bits.len(),
            total_cw * 8 + REMAINDER_BITS[(v - 1) as usize]
        );

        let codewords: Vec<u8> = raw_bits[..total_cw * 8]
            .chunks_exact(8)
            .map(|c| c.iter().fold(0u8, |acc, &b| (acc << 1) | u8::from(b)))
            .collect();

        // 7. De-interleave blocks and verify ALL Reed-Solomon syndromes are zero!
        let mut data_blocks: Vec<Vec<u8>> = Vec::with_capacity(spec.total_blocks());
        for _ in 0..spec.g1_blocks {
            data_blocks.push(Vec::with_capacity(spec.g1_data));
        }
        for _ in 0..spec.g2_blocks {
            data_blocks.push(Vec::with_capacity(spec.g2_data));
        }
        let max_data = spec.g1_data.max(spec.g2_data);
        let mut cursor = 0usize;
        for i in 0..max_data {
            for (bi, blk) in data_blocks.iter_mut().enumerate() {
                let target_len = if bi < spec.g1_blocks {
                    spec.g1_data
                } else {
                    spec.g2_data
                };
                if i < target_len {
                    blk.push(codewords[cursor]);
                    cursor += 1;
                }
            }
        }
        let mut ec_blocks = vec![Vec::with_capacity(spec.ec_per_block); spec.total_blocks()];
        for _ in 0..spec.ec_per_block {
            for ec in &mut ec_blocks {
                ec.push(codewords[cursor]);
                cursor += 1;
            }
        }
        assert_eq!(cursor, codewords.len());

        // Check every RS syndrome S_k = sum(c_j * (alpha^k)^j) == 0
        for (data_blk, ec_blk) in data_blocks.iter().zip(ec_blocks.iter()) {
            let mut full = Vec::with_capacity(data_blk.len() + ec_blk.len());
            full.extend_from_slice(data_blk);
            full.extend_from_slice(ec_blk);
            let mut root = 1u8;
            for _ in 0..spec.ec_per_block {
                let mut eval = 0u8;
                for &coeff in &full {
                    eval = gf_mul(eval, root) ^ coeff;
                }
                assert_eq!(eval, 0, "RS syndrome non-zero for V{v}");
                root = gf_mul(root, 2);
            }
        }

        // 8. Decode data bitstream back into bytes
        let mut data_bits = Vec::new();
        for blk in &data_blocks {
            for &b in blk {
                push_byte_bits(&mut data_bits, b);
            }
        }
        let read_u32 = |pos: &mut usize, count: usize| -> u32 {
            let mut val = 0u32;
            for _ in 0..count {
                val = (val << 1) | u32::from(data_bits[*pos]);
                *pos += 1;
            }
            val
        };
        let mut pos = 0usize;
        let mode_ind = read_u32(&mut pos, 4) as u16;
        if mode_ind == QrMode::Alphanumeric.indicator() {
            const AN_TABLE: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
            let len = read_u32(&mut pos, QrMode::Alphanumeric.char_count_bits(v)) as usize;
            let mut out = Vec::with_capacity(len);
            let pairs = len / 2;
            for _ in 0..pairs {
                let pair = read_u32(&mut pos, 11) as usize;
                out.push(AN_TABLE[pair / 45]);
                out.push(AN_TABLE[pair % 45]);
            }
            if len % 2 == 1 {
                let single = read_u32(&mut pos, 6) as usize;
                out.push(AN_TABLE[single]);
            }
            out
        } else if mode_ind == QrMode::Byte.indicator() {
            let len = read_u32(&mut pos, QrMode::Byte.char_count_bits(v)) as usize;
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                out.push(read_u32(&mut pos, 8) as u8);
            }
            out
        } else {
            panic!("unexpected mode indicator {mode_ind:#b}");
        }
    }

    #[test]
    fn verify_all_versions_1_through_15_both_modes_and_ec_levels() {
        for version in MIN_QR_VERSION..=MAX_QR_VERSION {
            for ec_level in [EcLevel::Low, EcLevel::Medium] {
                let an_payload = format!("B$2P0100VERSION{:02}", version);
                let qr_an = QrCode::encode_with_version(
                    an_payload.as_bytes(),
                    ec_level,
                    QrMode::Alphanumeric,
                    version,
                )
                .expect("encode alphanumeric");
                assert_eq!(qr_an.size(), 21 + 4 * usize::from(version - 1));
                assert_eq!(verify_and_decode_qr(&qr_an), an_payload.as_bytes());

                let byte_payload = format!("rw-v{version:02} utf8");
                let qr_byte = QrCode::encode_with_version(
                    byte_payload.as_bytes(),
                    ec_level,
                    QrMode::Byte,
                    version,
                )
                .expect("encode byte");
                assert_eq!(verify_and_decode_qr(&qr_byte), byte_payload.as_bytes());
            }
        }

        // Also test near-max capacity for Version 15 (Byte & Alphanumeric)
        let big_an = "B$2P0100".to_string() + &"A".repeat(740);
        let qr_big_an = QrCode::encode_alphanumeric(&big_an, EcLevel::Low).unwrap();
        assert_eq!(qr_big_an.version(), 15);
        assert_eq!(verify_and_decode_qr(&qr_big_an), big_an.as_bytes());

        let big_bytes: Vec<u8> = (0u8..=255).cycle().take(500).collect();
        let qr_big_bytes = QrCode::encode_bytes(&big_bytes, EcLevel::Low).unwrap();
        assert_eq!(qr_big_bytes.version(), 15);
        assert_eq!(verify_and_decode_qr(&qr_big_bytes), big_bytes);
    }

    #[test]
    fn iso18004_format_and_version_vectors() {
        // ISO/IEC 18004 Annex C:
        // Level L (01), Mask 0 (000) -> 0b111011111000100 = 0x77C4
        assert_eq!(compute_format_bits(EcLevel::Low, 0), 0x77c4);
        // Level M (00), Mask 0 (000) -> 0b101010000010010 = 0x5412
        assert_eq!(compute_format_bits(EcLevel::Medium, 0), 0x5412);
        // ISO/IEC 18004 Annex D:
        // Version 7 -> 000111 110010010100 = 0x07C94
        assert_eq!(compute_version_bits(7), 0x07c94);
        // Version 15 -> 001111 100100101000 = 0x0F928
        assert_eq!(compute_version_bits(15), 0x0f928);
    }

    #[test]
    fn bbqr_frames_encode_as_alphanumeric_qr_and_render_unicode_svg() {
        let payload = vec![0xab; 512];
        let frames = split_bbqr(
            &payload,
            FileType::Psbt,
            Encoding::Base32,
            SplitOptions::with_max_version(10),
        )
        .expect("split bbqr");
        assert!(frames.len() >= 2);

        for frame in &frames {
            let qr = QrCode::encode_str(frame, EcLevel::Low).expect("qr encode");
            assert_eq!(qr.mode(), QrMode::Alphanumeric);
            assert!(qr.version() <= 10);
            assert_eq!(verify_and_decode_qr(&qr), frame.as_bytes());

            let unicode = qr.render_unicode();
            assert!(
                unicode.contains('▀') || unicode.contains('▄') || unicode.contains('█'),
                "unicode render must contain half-block characters"
            );
            let inverted = qr.render_unicode_inverted();
            assert!(inverted.contains('█'));

            let svg = qr.render_svg();
            assert!(svg.starts_with("<?xml version=\"1.0\""));
            assert!(svg.contains("<svg "));
            assert!(svg.contains("<path d=\"M"));
            assert!(svg.ends_with("</svg>\n"));
        }
    }

    #[test]
    fn oversize_payload_returns_error_not_panic() {
        let huge = vec![0xffu8; 4096];
        assert!(QrCode::encode(&huge, EcLevel::Low).is_err());
        assert!(QrCode::encode_alphanumeric("lowercase_invalid", EcLevel::Low).is_err());
        assert!(QrCode::encode_with_version(b"hi", EcLevel::Low, QrMode::Byte, 0).is_err());
        assert!(QrCode::encode_with_version(b"hi", EcLevel::Low, QrMode::Byte, 16).is_err());
    }
}
