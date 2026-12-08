//! Memory-mapped file output for batch key generation.
//!
//! This module provides efficient zero-allocation file output using memory-mapped
//! files, writing raw and hex keys directly into the mapped region and safely
//! unmapping before truncating to final size.

use crate::error::BatchError;
use crate::simd::encode_hex_into;
use memmap2::MmapMut;
use rustywallet_keys::private_key::PrivateKey;
use std::fs::{File, OpenOptions};
use std::path::Path;
use zeroize::Zeroizing;

/// Open or create a file intended for sensitive key material.
///
/// - Refuses to follow or overwrite symbolic links (including dangling symlinks).
/// - On Unix, creates the file with mode `0o600` (owner read/write only) and
///   enforces `0o600` permissions on the opened descriptor even if the file
///   already existed with looser permissions.
pub(crate) fn open_secret_file(
    path: &Path,
    read: bool,
    truncate: bool,
    append: bool,
) -> Result<File, BatchError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BatchError::io_error(format!(
                    "Refusing to write key material through symlink: {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(BatchError::io_error(format!(
                    "Target path is not a regular file: {}",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(BatchError::io_error(format!(
                "Failed to inspect target path: {}",
                e
            )));
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(read).write(true).create(true);
    if truncate {
        opts.truncate(true);
    }
    if append {
        opts.append(true);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let file = opts
        .open(path)
        .map_err(|e| BatchError::io_error(format!("Failed to create file: {}", e)))?;

    let meta = file
        .metadata()
        .map_err(|e| BatchError::io_error(format!("Failed to inspect opened file: {}", e)))?;
    if !meta.is_file() {
        return Err(BatchError::io_error(format!(
            "Opened path is not a regular file: {}",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| BatchError::io_error(format!("Failed to set 0600 permissions: {}", e)))?;
    }

    Ok(file)
}

/// Output format for memory-mapped file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Raw 32-byte private keys (most compact)
    Raw,
    /// Hex-encoded keys, one per line (64 chars + newline)
    Hex,
    /// WIF-encoded keys, one per line
    Wif,
}

impl OutputFormat {
    /// Get the maximum size in bytes per key for this format.
    pub fn bytes_per_key(&self) -> usize {
        match self {
            OutputFormat::Raw => 32,
            OutputFormat::Hex => 65, // 64 hex chars + newline
            OutputFormat::Wif => 53, // up to 52 chars + newline (compressed WIF)
        }
    }
}

/// Memory-mapped file writer for batch key output.
///
/// # Example
///
/// ```no_run
/// use rustywallet_batch::mmap::{MmapWriter, OutputFormat};
/// use rustywallet_keys::private_key::PrivateKey;
///
/// let mut writer = MmapWriter::create("keys.txt", 1000, OutputFormat::Hex).unwrap();
///
/// for _ in 0..1000 {
///     let key = PrivateKey::random();
///     writer.write_key(&key).unwrap();
/// }
///
/// writer.finish().unwrap();
/// ```
pub struct MmapWriter {
    /// Underlying file descriptor (kept open so `finish` truncates the same file)
    file: File,
    /// Memory-mapped region (`None` when capacity == 0)
    mmap: Option<MmapMut>,
    /// Current write position
    position: usize,
    /// Output format
    format: OutputFormat,
    /// Total capacity in keys
    capacity: usize,
    /// Number of keys written
    written: usize,
    /// File path for reference
    path: String,
}

impl MmapWriter {
    /// Create a new memory-mapped file writer.
    pub fn create<P: AsRef<Path>>(
        path: P,
        capacity: usize,
        format: OutputFormat,
    ) -> Result<Self, BatchError> {
        let path_str = path.as_ref().to_string_lossy().to_string();
        let file_size = capacity
            .checked_mul(format.bytes_per_key())
            .ok_or_else(|| BatchError::invalid_config("mmap file size overflow"))?;

        let file = open_secret_file(path.as_ref(), true, true, false)?;

        file.set_len(file_size as u64)
            .map_err(|e| BatchError::io_error(format!("Failed to set file size: {}", e)))?;

        let mmap = if file_size > 0 {
            // SAFETY: File is newly created/truncated and exclusively owned by this writer; we
            // flush and drop the mapping before truncating in `finish`.
            let m = unsafe {
                MmapMut::map_mut(&file)
                    .map_err(|e| BatchError::io_error(format!("Failed to mmap file: {}", e)))?
            };
            Some(m)
        } else {
            None
        };

        Ok(Self {
            file,
            mmap,
            position: 0,
            format,
            capacity,
            written: 0,
            path: path_str,
        })
    }

    /// Write a single key directly into the memory-mapped region (zero heap allocation for Raw/Hex).
    pub fn write_key(&mut self, key: &PrivateKey) -> Result<(), BatchError> {
        if self.written >= self.capacity {
            return Err(BatchError::io_error("Writer capacity exceeded"));
        }

        let mmap = self
            .mmap
            .as_mut()
            .ok_or_else(|| BatchError::io_error("Writer has zero capacity"))?;

        match self.format {
            OutputFormat::Raw => {
                let end = self.position + 32;
                if end > mmap.len() {
                    return Err(BatchError::io_error("Mmap buffer bounds exceeded"));
                }
                mmap[self.position..end].copy_from_slice(key.as_bytes());
                self.position = end;
            }
            OutputFormat::Hex => {
                let end = self.position + 65;
                if end > mmap.len() {
                    return Err(BatchError::io_error("Mmap buffer bounds exceeded"));
                }
                encode_hex_into(key.as_bytes(), &mut mmap[self.position..self.position + 64]);
                mmap[self.position + 64] = b'\n';
                self.position = end;
            }
            OutputFormat::Wif => {
                let wif = Zeroizing::new(key.to_wif(rustywallet_keys::network::Network::Mainnet));
                let len = wif.len() + 1;
                let end = self.position + len;
                if end > mmap.len() {
                    return Err(BatchError::io_error("Mmap buffer bounds exceeded"));
                }
                mmap[self.position..self.position + wif.len()].copy_from_slice(wif.as_bytes());
                mmap[self.position + wif.len()] = b'\n';
                self.position = end;
            }
        }

        self.written += 1;
        Ok(())
    }

    /// Write multiple keys to the file.
    pub fn write_keys(&mut self, keys: &[PrivateKey]) -> Result<usize, BatchError> {
        let mut count = 0;
        for key in keys {
            if self.written >= self.capacity {
                break;
            }
            self.write_key(key)?;
            count += 1;
        }
        Ok(count)
    }

    /// Get the number of keys written.
    pub fn written(&self) -> usize {
        self.written
    }

    /// Get the remaining capacity.
    pub fn remaining(&self) -> usize {
        self.capacity - self.written
    }

    /// Get the file path.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Flush, unmap, and safely truncate the file to its exact written size.
    pub fn finish(mut self) -> Result<usize, BatchError> {
        if let Some(mmap) = self.mmap.take() {
            mmap.flush()
                .map_err(|e| BatchError::io_error(format!("Failed to flush mmap: {}", e)))?;
            // Explicitly unmap before truncating the underlying file.
            drop(mmap);
        }

        self.file
            .set_len(self.position as u64)
            .map_err(|e| BatchError::io_error(format!("Failed to truncate file: {}", e)))?;

        Ok(self.written)
    }
}

/// Batch file generator using memory-mapped output.
pub struct MmapBatchGenerator {
    path: String,
    count: usize,
    format: OutputFormat,
    chunk_size: usize,
    parallel: bool,
}

impl MmapBatchGenerator {
    /// Create a new mmap batch generator.
    pub fn new<P: AsRef<Path>>(path: P, count: usize) -> Self {
        Self {
            path: path.as_ref().to_string_lossy().to_string(),
            count,
            format: OutputFormat::Hex,
            chunk_size: 10_000,
            parallel: true,
        }
    }

    /// Set the output format.
    pub fn format(mut self, format: OutputFormat) -> Self {
        self.format = format;
        self
    }

    /// Set the chunk size for parallel generation.
    pub fn chunk_size(mut self, size: usize) -> Self {
        self.chunk_size = size.max(1);
        self
    }

    /// Enable or disable parallel generation.
    pub fn parallel(mut self, enabled: bool) -> Self {
        self.parallel = enabled;
        self
    }

    /// Generate keys and write directly to file.
    pub fn generate(self) -> Result<usize, BatchError> {
        use crate::fast_gen::FastKeyGenerator;

        let mut writer = MmapWriter::create(&self.path, self.count, self.format)?;

        let mut remaining = self.count;
        while remaining > 0 {
            let chunk_count = remaining.min(self.chunk_size);
            let keys = FastKeyGenerator::new(chunk_count)
                .parallel(self.parallel)
                .generate();

            writer.write_keys(&keys)?;
            remaining -= chunk_count;
        }

        writer.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_mmap_writer_hex() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("keys.txt");

        let mut writer = MmapWriter::create(&path, 100, OutputFormat::Hex).unwrap();
        for _ in 0..100 {
            let key = PrivateKey::random();
            writer.write_key(&key).unwrap();
        }

        let written = writer.finish().unwrap();
        assert_eq!(written, 100);

        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = content.lines().collect();
        assert_eq!(lines.len(), 100);
        assert!(lines.iter().all(|l| l.len() == 64));
    }

    #[test]
    fn test_mmap_writer_raw() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("keys.bin");

        let mut writer = MmapWriter::create(&path, 50, OutputFormat::Raw).unwrap();
        for _ in 0..50 {
            let key = PrivateKey::random();
            writer.write_key(&key).unwrap();
        }

        let written = writer.finish().unwrap();
        assert_eq!(written, 50);

        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.len(), 50 * 32);
    }

    #[test]
    fn test_mmap_writer_zero_capacity() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("empty.txt");
        let writer = MmapWriter::create(&path, 0, OutputFormat::Hex).unwrap();
        let written = writer.finish().unwrap();
        assert_eq!(written, 0);
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    }

    #[test]
    fn test_mmap_writer_size_overflow_rejected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("overflow.txt");
        assert!(MmapWriter::create(&path, usize::MAX, OutputFormat::Hex).is_err());
    }

    #[test]
    fn test_mmap_batch_generator() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("batch.txt");

        let written = MmapBatchGenerator::new(&path, 1000)
            .format(OutputFormat::Hex)
            .chunk_size(100)
            .parallel(true)
            .generate()
            .unwrap();

        assert_eq!(written, 1000);

        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = content.lines().collect();
        assert_eq!(lines.len(), 1000);
    }

    #[cfg(unix)]
    #[test]
    fn test_mmap_writer_sets_0600_and_rejects_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempdir().unwrap();
        let path = dir.path().join("secret_keys.txt");

        let mut writer = MmapWriter::create(&path, 2, OutputFormat::Hex).unwrap();
        writer.write_key(&PrivateKey::random()).unwrap();
        writer.finish().unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "key file must be mode 0600, got {:o}", mode);

        // Overwriting an existing world-readable file must tighten it to 0600
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let writer = MmapWriter::create(&path, 1, OutputFormat::Raw).unwrap();
        writer.finish().unwrap();
        let mode_after = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after, 0o600);

        // Symlink target must be refused
        let link_path = dir.path().join("symlink_keys.txt");
        symlink(&path, &link_path).unwrap();
        assert!(MmapWriter::create(&link_path, 1, OutputFormat::Hex).is_err());

        // Dangling symlink must also be refused
        let dangling_link = dir.path().join("dangling_keys.txt");
        symlink(dir.path().join("nonexistent.txt"), &dangling_link).unwrap();
        assert!(MmapWriter::create(&dangling_link, 1, OutputFormat::Hex).is_err());
    }
}
