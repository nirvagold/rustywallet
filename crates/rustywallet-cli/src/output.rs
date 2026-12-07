use anyhow::Result;
use serde::Serialize;
use std::fmt;

/// Output rendering mode for CLI commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    Human,
    Json,
}

impl OutputMode {
    pub fn from_json_flag(json: bool) -> Self {
        if json {
            Self::Json
        } else {
            Self::Human
        }
    }

    pub fn is_json(self) -> bool {
        matches!(self, Self::Json)
    }
}

/// Emit a value as pretty-printed JSON to stdout.
pub fn print_json<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Sentinel error indicating a command already printed its structured output
/// (e.g. `verify` returning invalid) and should exit with a specific non-zero code
/// without printing an extra `Error:` prefix to stderr.
#[derive(Debug)]
pub struct SilentExit {
    pub code: i32,
}

impl fmt::Display for SilentExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "exited with status {}", self.code)
    }
}

impl std::error::Error for SilentExit {}
