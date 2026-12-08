//! Checkpoint and resume support for batch generation.
//!
//! This module provides checkpoint functionality to save and resume
//! both random and incremental batch generation progress.

use crate::error::BatchError;
use crate::fast_gen::{add_u128_to_bytes, FastKeyGenerator, IncrementalKeyGenerator};
use crate::mmap::open_secret_file;
use rustywallet_keys::private_key::PrivateKey;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// Checkpoint data for resumable batch generation.
///
/// Key material (`last_key`, `start_key`) is redacted in [`fmt::Debug`].
#[derive(Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Unique job identifier
    pub job_id: String,
    /// Total keys to generate
    pub total_count: usize,
    /// Keys generated so far
    pub generated_count: usize,
    /// Output file path
    pub output_path: String,
    /// Last key generated (hex)
    pub last_key: Option<String>,
    /// Timestamp of last update
    pub updated_at: u64,
    /// Generation mode
    pub mode: GenerationMode,
    /// Starting key for incremental mode
    pub start_key: Option<String>,
    /// Current position for incremental mode
    pub current_position: u64,
}

impl fmt::Debug for Checkpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Checkpoint")
            .field("job_id", &self.job_id)
            .field("total_count", &self.total_count)
            .field("generated_count", &self.generated_count)
            .field("output_path", &self.output_path)
            .field("last_key", &self.last_key.as_ref().map(|_| "[REDACTED]"))
            .field("updated_at", &self.updated_at)
            .field("mode", &self.mode)
            .field("start_key", &self.start_key.as_ref().map(|_| "[REDACTED]"))
            .field("current_position", &self.current_position)
            .finish()
    }
}

impl Drop for Checkpoint {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.last_key {
            k.zeroize();
        }
        if let Some(ref mut k) = self.start_key {
            k.zeroize();
        }
    }
}

/// Generation mode for checkpointing.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum GenerationMode {
    /// Random key generation
    Random,
    /// Incremental key generation from a starting point
    Incremental,
}

impl Checkpoint {
    /// Create a new checkpoint for random generation.
    pub fn new_random(job_id: &str, total_count: usize, output_path: &str) -> Self {
        Self {
            job_id: job_id.to_string(),
            total_count,
            generated_count: 0,
            output_path: output_path.to_string(),
            last_key: None,
            updated_at: current_timestamp(),
            mode: GenerationMode::Random,
            start_key: None,
            current_position: 0,
        }
    }

    /// Create a new checkpoint for incremental generation.
    pub fn new_incremental(
        job_id: &str,
        total_count: usize,
        output_path: &str,
        start_key: &str,
    ) -> Self {
        Self {
            job_id: job_id.to_string(),
            total_count,
            generated_count: 0,
            output_path: output_path.to_string(),
            last_key: None,
            updated_at: current_timestamp(),
            mode: GenerationMode::Incremental,
            start_key: Some(start_key.to_string()),
            current_position: 0,
        }
    }

    /// Update checkpoint with progress.
    pub fn update(&mut self, generated: usize, last_key: Option<String>) {
        self.generated_count = generated;
        self.last_key = last_key;
        self.updated_at = current_timestamp();
    }

    /// Update position for incremental mode.
    pub fn update_position(&mut self, position: u64) {
        self.current_position = position;
        self.updated_at = current_timestamp();
    }

    /// Check if generation is complete.
    pub fn is_complete(&self) -> bool {
        self.generated_count >= self.total_count
    }

    /// Get remaining keys to generate.
    pub fn remaining(&self) -> usize {
        self.total_count.saturating_sub(self.generated_count)
    }

    /// Get progress as percentage.
    pub fn progress_percent(&self) -> f64 {
        if self.total_count == 0 {
            100.0
        } else {
            (self.generated_count as f64 / self.total_count as f64) * 100.0
        }
    }

    /// Save checkpoint to file (created with `0o600` permissions on Unix; refuses symlinks).
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<(), BatchError> {
        let file = open_secret_file(path.as_ref(), false, true, false)?;
        let writer = BufWriter::new(file);
        serde_json::to_writer_pretty(writer, self)
            .map_err(|e| BatchError::io_error(format!("Failed to write checkpoint: {}", e)))?;
        Ok(())
    }

    /// Load checkpoint from file.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, BatchError> {
        let file = File::open(path)
            .map_err(|e| BatchError::io_error(format!("Failed to open checkpoint file: {}", e)))?;
        let reader = BufReader::new(file);
        let checkpoint: Self = serde_json::from_reader(reader)
            .map_err(|e| BatchError::io_error(format!("Failed to parse checkpoint: {}", e)))?;
        Ok(checkpoint)
    }

    /// Check if checkpoint file exists.
    pub fn exists<P: AsRef<Path>>(path: P) -> bool {
        path.as_ref().exists()
    }

    /// Delete checkpoint file.
    pub fn delete<P: AsRef<Path>>(path: P) -> Result<(), BatchError> {
        if path.as_ref().exists() {
            fs::remove_file(path)
                .map_err(|e| BatchError::io_error(format!("Failed to delete checkpoint: {}", e)))?;
        }
        Ok(())
    }
}

/// Get current Unix timestamp.
fn current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resumable batch generator with checkpoint support.
pub struct ResumableBatchGenerator {
    checkpoint: Checkpoint,
    checkpoint_path: String,
    chunk_size: usize,
    checkpoint_interval: usize,
    parallel: bool,
}

impl ResumableBatchGenerator {
    /// Create a new resumable generator (random mode).
    pub fn new(job_id: &str, total_count: usize, output_path: &str, checkpoint_path: &str) -> Self {
        let checkpoint = if Checkpoint::exists(checkpoint_path) {
            Checkpoint::load(checkpoint_path)
                .unwrap_or_else(|_| Checkpoint::new_random(job_id, total_count, output_path))
        } else {
            Checkpoint::new_random(job_id, total_count, output_path)
        };

        Self {
            checkpoint,
            checkpoint_path: checkpoint_path.to_string(),
            chunk_size: 10_000,
            checkpoint_interval: 100_000,
            parallel: true,
        }
    }

    /// Create a new resumable generator for incremental mode.
    pub fn new_incremental(
        job_id: &str,
        total_count: usize,
        output_path: &str,
        checkpoint_path: &str,
        start_key: &str,
    ) -> Self {
        let checkpoint = if Checkpoint::exists(checkpoint_path) {
            Checkpoint::load(checkpoint_path).unwrap_or_else(|_| {
                Checkpoint::new_incremental(job_id, total_count, output_path, start_key)
            })
        } else {
            Checkpoint::new_incremental(job_id, total_count, output_path, start_key)
        };

        Self {
            checkpoint,
            checkpoint_path: checkpoint_path.to_string(),
            chunk_size: 10_000,
            checkpoint_interval: 100_000,
            parallel: true,
        }
    }

    /// Set the chunk size for generation.
    pub fn chunk_size(mut self, size: usize) -> Self {
        self.chunk_size = size.max(1);
        self
    }

    /// Set the checkpoint interval.
    pub fn checkpoint_interval(mut self, interval: usize) -> Self {
        self.checkpoint_interval = interval.max(1);
        self
    }

    /// Enable or disable parallel generation.
    pub fn parallel(mut self, enabled: bool) -> Self {
        self.parallel = enabled;
        self
    }

    /// Get current progress.
    pub fn progress(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// Generate keys with progress callback (supports both `Random` and `Incremental` modes).
    pub fn generate_with_progress<F>(
        &mut self,
        mut progress_callback: F,
    ) -> Result<usize, BatchError>
    where
        F: FnMut(f64),
    {
        if self.checkpoint.is_complete() {
            return Ok(self.checkpoint.generated_count);
        }

        let file = open_secret_file(Path::new(&self.checkpoint.output_path), false, false, true)?;
        let mut writer = BufWriter::new(file);

        let mut keys_since_checkpoint = 0usize;

        while !self.checkpoint.is_complete() {
            let chunk_count = self.checkpoint.remaining().min(self.chunk_size);

            let keys = match self.checkpoint.mode {
                GenerationMode::Random => FastKeyGenerator::new(chunk_count)
                    .parallel(self.parallel)
                    .generate(),
                GenerationMode::Incremental => {
                    let start_hex = self.checkpoint.start_key.as_deref().ok_or_else(|| {
                        BatchError::invalid_config("Incremental checkpoint missing start_key")
                    })?;
                    let base = PrivateKey::from_hex(start_hex).map_err(|e| {
                        BatchError::invalid_config(format!("Invalid start_key: {}", e))
                    })?;
                    let mut start_bytes = Zeroizing::new(base.to_bytes());
                    add_u128_to_bytes(&mut start_bytes, self.checkpoint.current_position as u128);
                    let chunk_start = PrivateKey::from_bytes(*start_bytes).map_err(|e| {
                        BatchError::generation_error(format!("Invalid offset key: {}", e))
                    })?;
                    IncrementalKeyGenerator::from_key(&chunk_start, chunk_count).generate()
                }
            };

            for key in &keys {
                writeln!(writer, "{}", key.to_hex())
                    .map_err(|e| BatchError::io_error(format!("Failed to write key: {}", e)))?;
            }

            let last_key = keys.last().map(|k| k.to_hex());
            let produced = keys.len();
            self.checkpoint
                .update(self.checkpoint.generated_count + produced, last_key);
            if self.checkpoint.mode == GenerationMode::Incremental {
                self.checkpoint
                    .update_position(self.checkpoint.current_position + produced as u64);
            }

            keys_since_checkpoint += produced;

            if keys_since_checkpoint >= self.checkpoint_interval {
                writer
                    .flush()
                    .map_err(|e| BatchError::io_error(format!("Failed to flush output: {}", e)))?;
                self.checkpoint.save(&self.checkpoint_path)?;
                keys_since_checkpoint = 0;
            }

            progress_callback(self.checkpoint.progress_percent());
        }

        writer
            .flush()
            .map_err(|e| BatchError::io_error(format!("Failed to flush output: {}", e)))?;
        self.checkpoint.save(&self.checkpoint_path)?;

        Ok(self.checkpoint.generated_count)
    }

    /// Generate keys without progress callback.
    pub fn generate(&mut self) -> Result<usize, BatchError> {
        self.generate_with_progress(|_| {})
    }

    /// Clean up checkpoint file after successful completion.
    pub fn cleanup(&self) -> Result<(), BatchError> {
        Checkpoint::delete(&self.checkpoint_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_checkpoint_save_load() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("checkpoint.json");

        let mut checkpoint = Checkpoint::new_random("test-job", 1000, "output.txt");
        checkpoint.update(500, Some("abc123".to_string()));
        checkpoint.save(&path).unwrap();

        let loaded = Checkpoint::load(&path).unwrap();
        assert_eq!(loaded.job_id, "test-job");
        assert_eq!(loaded.total_count, 1000);
        assert_eq!(loaded.generated_count, 500);
        assert_eq!(loaded.last_key, Some("abc123".to_string()));

        // Debug must redact keys
        let dbg = format!("{:?}", loaded);
        assert!(!dbg.contains("abc123"));
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn test_checkpoint_progress() {
        let mut checkpoint = Checkpoint::new_random("test", 1000, "out.txt");
        assert_eq!(checkpoint.progress_percent(), 0.0);
        assert_eq!(checkpoint.remaining(), 1000);
        assert!(!checkpoint.is_complete());

        checkpoint.update(500, None);
        assert_eq!(checkpoint.progress_percent(), 50.0);
        assert_eq!(checkpoint.remaining(), 500);

        checkpoint.update(1000, None);
        assert_eq!(checkpoint.progress_percent(), 100.0);
        assert!(checkpoint.is_complete());
    }

    #[test]
    fn test_resumable_generator() {
        let dir = tempdir().unwrap();
        let output_path = dir.path().join("keys.txt");
        let checkpoint_path = dir.path().join("checkpoint.json");

        let mut generator = ResumableBatchGenerator::new(
            "test-job",
            100,
            output_path.to_str().unwrap(),
            checkpoint_path.to_str().unwrap(),
        )
        .chunk_size(10)
        .checkpoint_interval(50);

        let count = generator.generate().unwrap();
        assert_eq!(count, 100);

        let content = std::fs::read_to_string(&output_path).unwrap();
        let lines: Vec<_> = content.lines().collect();
        assert_eq!(lines.len(), 100);

        generator.cleanup().unwrap();
        assert!(!checkpoint_path.exists());
    }

    #[test]
    fn test_resumable_incremental_generator() {
        let dir = tempdir().unwrap();
        let output_path = dir.path().join("inc_keys.txt");
        let checkpoint_path = dir.path().join("inc_checkpoint.json");

        let start = "000000000000000000000000000000000000000000000000000000000000000a";
        let mut generator = ResumableBatchGenerator::new_incremental(
            "inc-job",
            15,
            output_path.to_str().unwrap(),
            checkpoint_path.to_str().unwrap(),
            start,
        )
        .chunk_size(5)
        .checkpoint_interval(5);

        let count = generator.generate().unwrap();
        assert_eq!(count, 15);
        assert_eq!(generator.progress().current_position, 15);

        let content = std::fs::read_to_string(&output_path).unwrap();
        let lines: Vec<_> = content.lines().collect();
        assert_eq!(lines.len(), 15);
        for (i, line) in lines.iter().enumerate() {
            assert_eq!(*line, format!("{:064x}", 10 + i));
        }
    }

    #[test]
    fn test_incremental_checkpoint() {
        let checkpoint = Checkpoint::new_incremental(
            "inc-job",
            1000,
            "output.txt",
            "0000000000000000000000000000000000000000000000000000000000000001",
        );

        assert_eq!(checkpoint.mode, GenerationMode::Incremental);
        assert!(checkpoint.start_key.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn test_checkpoint_and_output_file_permissions_0600() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempdir().unwrap();
        let output_path = dir.path().join("keys.txt");
        let checkpoint_path = dir.path().join("checkpoint.json");

        let mut generator = ResumableBatchGenerator::new(
            "perm-job",
            5,
            output_path.to_str().unwrap(),
            checkpoint_path.to_str().unwrap(),
        )
        .chunk_size(5)
        .checkpoint_interval(5);
        generator.generate().unwrap();

        let out_mode = fs::metadata(&output_path).unwrap().permissions().mode() & 0o777;
        let cp_mode = fs::metadata(&checkpoint_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(out_mode, 0o600);
        assert_eq!(cp_mode, 0o600);

        let cp_link = dir.path().join("cp_link.json");
        symlink(&checkpoint_path, &cp_link).unwrap();
        assert!(generator.progress().save(&cp_link).is_err());
    }
}
