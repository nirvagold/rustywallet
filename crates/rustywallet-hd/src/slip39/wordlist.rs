//! Official SLIP-0039 1024-word English wordlist and encoding/decoding helpers.
//!
//! Wordlist source: `satoshilabs/slips` (`slip-0039/wordlist.txt`), verified
//! byte-for-byte against `trezor/python-shamir-mnemonic`.
//! SHA-256: `bcc4555340332d169718aed8bf31dd9d5248cb7da6e5d355140ef4f1e601eec3`.

use crate::error::HdError;
use zeroize::Zeroizing;

/// Number of words in the official SLIP-0039 wordlist (`2^10`).
pub const RADIX: usize = 1024;

const RAW_WORDLIST: &[u8] = include_bytes!("wordlist.txt");

const fn parse_wordlist(mut remaining: &'static [u8]) -> [&'static str; RADIX] {
    let mut words = [""; RADIX];
    let mut count = 0usize;

    while !remaining.is_empty() {
        let mut line_len = 0usize;
        while line_len < remaining.len() && remaining[line_len] != b'\n' {
            line_len += 1;
        }
        let (line, rest) = remaining.split_at(line_len);
        let word_bytes = if !line.is_empty() && line[line.len() - 1] == b'\r' {
            line.split_at(line.len() - 1).0
        } else {
            line
        };

        if !word_bytes.is_empty() {
            assert!(count < RADIX, "SLIP-0039 wordlist has more than 1024 words");
            let word = match std::str::from_utf8(word_bytes) {
                Ok(s) => s,
                Err(_) => "",
            };
            assert!(
                !word.is_empty(),
                "SLIP-0039 wordlist contains invalid UTF-8"
            );
            words[count] = word;
            count += 1;
        }

        remaining = if rest.is_empty() {
            rest
        } else {
            rest.split_at(1).1
        };
    }

    assert!(
        count == RADIX,
        "SLIP-0039 wordlist must contain exactly 1024 words"
    );
    words
}

/// Official SLIP-0039 1024-word English wordlist (alphabetically sorted).
pub const WORDLIST: [&str; RADIX] = parse_wordlist(RAW_WORDLIST);

/// Look up a word by its 10-bit index (`0..1024`).
pub fn word_from_index(index: u16) -> Option<&'static str> {
    WORDLIST.get(usize::from(index)).copied()
}

/// Look up the 10-bit index (`0..1024`) of a word (case-insensitive ASCII).
pub fn index_from_word(word: &str) -> Option<u16> {
    let bytes = word.as_bytes();
    // Per SLIP-0039 spec, every word is 4..=8 lowercase ASCII letters.
    if !(4..=8).contains(&bytes.len()) || !word.is_ascii() {
        return None;
    }

    let mut lower = [0u8; 8];
    for (dst, &src) in lower.iter_mut().zip(bytes.iter()) {
        *dst = src.to_ascii_lowercase();
    }

    let key = std::str::from_utf8(&lower[..bytes.len()]).ok()?;
    WORDLIST.binary_search(&key).ok().map(|idx| idx as u16)
}

/// Convert a sequence of 10-bit word indices into a space-separated mnemonic string.
pub fn mnemonic_from_indices(indices: &[u16]) -> Result<Zeroizing<String>, HdError> {
    let mut out = Zeroizing::new(String::with_capacity(indices.len().saturating_mul(9)));
    for (i, &index) in indices.iter().enumerate() {
        let word = word_from_index(index)
            .ok_or_else(|| HdError::InvalidSlip39Word(format!("index {index} out of range")))?;
        if i > 0 {
            out.push(' ');
        }
        out.push_str(word);
    }
    Ok(out)
}

/// Parse a whitespace-separated SLIP-0039 mnemonic string into 10-bit word indices.
pub fn mnemonic_to_indices(mnemonic: &str) -> Result<Zeroizing<Vec<u16>>, HdError> {
    let mut indices = Zeroizing::new(Vec::new());
    for word in mnemonic.split_whitespace() {
        let idx =
            index_from_word(word).ok_or_else(|| HdError::InvalidSlip39Word(word.to_string()))?;
        indices.push(idx);
    }
    Ok(indices)
}
