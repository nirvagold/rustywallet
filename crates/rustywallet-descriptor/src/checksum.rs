//! BIP380 descriptor checksum.
//!
//! Implements the exact BIP380 checksum algorithm matching Bitcoin Core.

use crate::error::DescriptorError;

/// BIP380 allowed input character set (95 characters, 3 groups of 32/32/31).
const INPUT_CHARSET: &str =
    "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";

/// Character set for descriptor checksum (same as bech32).
const CHECKSUM_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Generator coefficients for the BIP380 checksum polynomial.
const GENERATOR: [u64; 5] = [
    0xf5dee51989,
    0xa9fdca3312,
    0x1bab10e32d,
    0x3706b1677a,
    0x644d626ffd,
];

/// Advance the BIP380 polymod accumulator by one 5-bit symbol.
fn polymod_step(mut c: u64, val: u8) -> u64 {
    let c0 = (c >> 35) as u8;
    c = ((c & 0x7ffffffff) << 5) ^ (val as u64);
    for (i, gen) in GENERATOR.iter().enumerate() {
        if (c0 >> i) & 1 != 0 {
            c ^= gen;
        }
    }
    c
}

/// Compute the BIP380 checksum for a descriptor string (without `#checksum`),
/// returning an error if any character is outside the BIP380 `INPUT_CHARSET`.
pub fn try_compute_checksum(descriptor: &str) -> Result<String, DescriptorError> {
    let mut c: u64 = 1;
    let mut cls: u8 = 0;
    let mut clscount: u8 = 0;

    for (pos_idx, ch) in descriptor.char_indices() {
        let Some(pos) = INPUT_CHARSET.find(ch) else {
            return Err(DescriptorError::parse_error(
                pos_idx,
                format!("Invalid descriptor character for BIP380 checksum: {:?}", ch),
            ));
        };
        c = polymod_step(c, (pos & 31) as u8);
        cls = cls * 3 + (pos >> 5) as u8;
        clscount += 1;
        if clscount == 3 {
            c = polymod_step(c, cls);
            cls = 0;
            clscount = 0;
        }
    }

    if clscount > 0 {
        c = polymod_step(c, cls);
    }

    for _ in 0..8 {
        c = polymod_step(c, 0);
    }
    c ^= 1;

    let mut checksum = String::with_capacity(8);
    for i in 0..8 {
        let idx = ((c >> (5 * (7 - i))) & 31) as usize;
        checksum.push(CHECKSUM_CHARSET[idx] as char);
    }

    Ok(checksum)
}

/// Compute the BIP380 checksum for a descriptor string (without existing checksum).
///
/// Returns an empty string if the input contains a character outside BIP380's
/// `INPUT_CHARSET`. Prefer [`try_compute_checksum`] for explicit error handling.
pub fn compute_checksum(descriptor: &str) -> String {
    try_compute_checksum(descriptor).unwrap_or_default()
}

/// Verify the BIP380 checksum of a descriptor string.
pub fn verify_checksum(descriptor_with_checksum: &str) -> Result<(), DescriptorError> {
    let hash_pos = descriptor_with_checksum
        .rfind('#')
        .ok_or(DescriptorError::MissingChecksum)?;

    let descriptor = &descriptor_with_checksum[..hash_pos];
    let checksum = &descriptor_with_checksum[hash_pos + 1..];

    if checksum.len() != 8 {
        return Err(DescriptorError::InvalidChecksum {
            expected: "8 characters".into(),
            got: format!("{} characters", checksum.len()),
        });
    }

    let expected = try_compute_checksum(descriptor)?;

    if checksum != expected {
        return Err(DescriptorError::InvalidChecksum {
            expected,
            got: checksum.to_string(),
        });
    }

    Ok(())
}

/// Add BIP380 checksum to a descriptor string.
pub fn add_checksum(descriptor: &str) -> String {
    let stripped = strip_checksum(descriptor);
    let checksum = compute_checksum(stripped);
    format!("{}#{}", stripped, checksum)
}

/// Strip checksum from descriptor string if present.
pub fn strip_checksum(descriptor: &str) -> &str {
    if let Some(hash_pos) = descriptor.rfind('#') {
        &descriptor[..hash_pos]
    } else {
        descriptor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bip380_official_checksum_vectors() {
        // Official BIP380 / Bitcoin Core descriptor checksum test vectors
        assert_eq!(compute_checksum("raw(deadbeef)"), "89f8spxm");
        assert_eq!(
            compute_checksum(
                "wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)"
            ),
            "8zl0zxma"
        );
        assert_eq!(
            compute_checksum(
                "pkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)"
            ),
            "8fhd9pwu"
        );
    }

    #[test]
    fn test_add_and_verify_checksum() {
        let desc = "pkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)";
        let with_checksum = add_checksum(desc);

        assert!(with_checksum.contains('#'));
        assert!(verify_checksum(&with_checksum).is_ok());
    }

    #[test]
    fn test_invalid_checksum_and_invalid_char() {
        let desc =
            "pkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)#xxxxxxxx";
        assert!(verify_checksum(desc).is_err());

        assert!(try_compute_checksum("wpkh(€)").is_err());
    }

    #[test]
    fn test_strip_checksum() {
        let with = "wpkh(key)#abcd1234";
        let without = "wpkh(key)";

        assert_eq!(strip_checksum(with), "wpkh(key)");
        assert_eq!(strip_checksum(without), "wpkh(key)");
    }
}
