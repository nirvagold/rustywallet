//! Error types and limits for Bloom filters.

/// Maximum allowed filter allocation size in bytes (1 GiB).
///
/// Used as a sanity cap by fallible constructors (`try_new`) and
/// deserializers (`from_bytes`) to prevent OOM from malformed inputs.
pub const MAX_BLOOM_BYTES: usize = 1024 * 1024 * 1024;

/// Errors that can occur during Bloom filter construction, set operations, or deserialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BloomError {
    /// False positive rate must be finite and strictly between 0.0 and 1.0.
    InvalidFalsePositiveRate,
    /// Requested capacity is zero or exceeds the maximum allowed allocation size.
    CapacityExceeded {
        /// Requested memory size in bytes.
        requested_bytes: usize,
        /// Maximum allowed memory size in bytes.
        max_bytes: usize,
    },
    /// Filters have incompatible bit widths or hash counts for union/intersection.
    IncompatibleFilters {
        /// Bit count of the target filter.
        expected_bits: usize,
        /// Bit count of the other filter.
        actual_bits: usize,
        /// Hash count of the target filter.
        expected_hashes: usize,
        /// Hash count of the other filter.
        actual_hashes: usize,
    },
    /// Serialized bytes are truncated, malformed, or have an unsupported header.
    InvalidFormat(String),
}

impl std::fmt::Display for BloomError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BloomError::InvalidFalsePositiveRate => {
                write!(
                    f,
                    "Invalid false positive rate: must be finite and in (0.0, 1.0)"
                )
            }
            BloomError::CapacityExceeded {
                requested_bytes,
                max_bytes,
            } => write!(
                f,
                "Bloom filter capacity exceeded: requested {} bytes (max {} bytes)",
                requested_bytes, max_bytes
            ),
            BloomError::IncompatibleFilters {
                expected_bits,
                actual_bits,
                expected_hashes,
                actual_hashes,
            } => write!(
                f,
                "Incompatible Bloom filters: expected ({} bits, {} hashes), got ({} bits, {} hashes)",
                expected_bits, expected_hashes, actual_bits, actual_hashes
            ),
            BloomError::InvalidFormat(msg) => write!(f, "Invalid Bloom filter format: {}", msg),
        }
    }
}

impl std::error::Error for BloomError {}
