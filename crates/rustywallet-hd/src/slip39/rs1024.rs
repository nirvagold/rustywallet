//! RS1024 Reed-Solomon checksum over GF(1024) as defined in SLIP-0039.

use super::{CHECKSUM_LENGTH_WORDS, CUSTOMIZATION_STRING_EXTENDABLE, CUSTOMIZATION_STRING_ORIG};

const GEN: [u32; 10] = [
    0x00e0_e040,
    0x01c1_c080,
    0x0383_8100,
    0x0707_0200,
    0x0e0e_0009,
    0x1c0c_2412,
    0x3808_6c24,
    0x3090_fc48,
    0x21b1_f890,
    0x03f3_f120,
];

/// Return the RS1024 customization string for the given `extendable` flag.
pub fn customization_string(extendable: bool) -> &'static [u8] {
    if extendable {
        CUSTOMIZATION_STRING_EXTENDABLE
    } else {
        CUSTOMIZATION_STRING_ORIG
    }
}

/// Compute the RS1024 polynomial modulus over GF(1024).
pub fn polymod<I>(values: I) -> u32
where
    I: IntoIterator<Item = u16>,
{
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 20;
        chk = ((chk & 0x000f_ffff) << 10) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if (b >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

/// Compute the 3-word (30-bit) RS1024 checksum for share data words.
pub fn create_checksum(data: &[u16], extendable: bool) -> [u16; CHECKSUM_LENGTH_WORDS] {
    let cs = customization_string(extendable);
    let values = cs
        .iter()
        .map(|&b| u16::from(b))
        .chain(data.iter().copied())
        .chain([0u16; CHECKSUM_LENGTH_WORDS]);
    let p = polymod(values) ^ 1;
    [
        ((p >> 20) & 0x3ff) as u16,
        ((p >> 10) & 0x3ff) as u16,
        (p & 0x3ff) as u16,
    ]
}

/// Verify the 3-word RS1024 checksum over the full mnemonic word indices (data + checksum).
pub fn verify_checksum(data_with_checksum: &[u16], extendable: bool) -> bool {
    let cs = customization_string(extendable);
    let values = cs
        .iter()
        .map(|&b| u16::from(b))
        .chain(data_with_checksum.iter().copied());
    polymod(values) == 1
}
