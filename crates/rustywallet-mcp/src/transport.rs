//! Bounded dual-framing stdio transport for MCP JSON-RPC 2.0.
//!
//! Supports both:
//! 1. **Newline-delimited JSON-RPC** (modern MCP stdio standard)
//! 2. **`Content-Length` header framing** (`Content-Length: <N>\r\n\r\n<payload>`)
//!
//! All reads enforce a strict 4 MiB ([`MAX_MESSAGE_BYTES`]) upper bound to prevent
//! memory exhaustion DoS attacks and never panic on malformed UTF-8 or truncated frames.

use crate::protocol::JsonRpcResponse;
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Hard maximum size for any single inbound MCP JSON-RPC message (4 MiB).
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of header lines accepted in a `Content-Length` frame.
const MAX_HEADER_LINES: usize = 32;

/// Maximum length of a single header line in bytes.
const MAX_HEADER_LINE_BYTES: usize = 4096;

/// Wire framing mode detected on the transport stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportFraming {
    /// One compact JSON object per `\n`-terminated line (MCP default).
    #[default]
    Newline,
    /// LSP-style `Content-Length: N\r\n\r\n<N bytes>` framing.
    ContentLength,
}

/// Inbound frame decoded from the transport reader.
#[derive(Debug, Clone)]
pub struct InboundFrame {
    /// Validated UTF-8 JSON payload.
    pub payload: String,
    /// Framing mode used by this message.
    pub framing: TransportFraming,
}

/// Transport-layer read/write errors.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Message exceeded [`MAX_MESSAGE_BYTES`].
    #[error("Message exceeds maximum allowed size of {max} bytes")]
    MessageTooLarge {
        /// Configured upper bound in bytes.
        max: usize,
        /// Framing detected for the oversized message.
        framing: TransportFraming,
        /// Whether the stream remains aligned for subsequent messages.
        recoverable: bool,
    },

    /// Payload contained invalid UTF-8 bytes.
    #[error("Message payload is not valid UTF-8")]
    InvalidUtf8 {
        /// Framing detected for the malformed message.
        framing: TransportFraming,
    },

    /// Malformed `Content-Length` header block.
    #[error("Malformed framing header: {0}")]
    MalformedHeader(String),

    /// Unexpected EOF inside a framed payload.
    #[error("Unexpected EOF while reading framed message")]
    UnexpectedEof,

    /// Underlying I/O error.
    #[error("Transport I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Read a single bounded line (raw bytes, excluding trailing `\n` / `\r\n`).
///
/// Returns `Ok(None)` on clean EOF with zero bytes read.
/// If a line exceeds `max_bytes`, drains until `\n` (or EOF) without allocating
/// beyond `max_bytes` and returns `Err(TransportError::MessageTooLarge { recoverable: true, .. })`.
async fn read_bounded_line<R>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, TransportError>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::new();
    let mut overflowed = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if overflowed {
                return Err(TransportError::MessageTooLarge {
                    max: max_bytes,
                    framing: TransportFraming::Newline,
                    recoverable: false,
                });
            }
            if buf.is_empty() {
                return Ok(None);
            }
            // Strip optional trailing '\r'
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..nl_pos];
            if !overflowed {
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    overflowed = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(chunk);
                }
            }
            reader.consume(nl_pos + 1);

            if overflowed {
                return Err(TransportError::MessageTooLarge {
                    max: max_bytes,
                    framing: TransportFraming::Newline,
                    recoverable: true,
                });
            }

            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(buf));
        }

        // No newline in this buffer chunk yet
        let chunk_len = available.len();
        if !overflowed {
            if buf.len().saturating_add(chunk_len) > max_bytes {
                overflowed = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(chunk_len);
    }
}

/// Check if a header line starts with `Content-Length:` (ASCII case-insensitive) and parse its value.
fn parse_content_length_header(line: &str) -> Option<Result<usize, TransportError>> {
    let colon = line.find(':')?;
    let name = line[..colon].trim();
    if !name.eq_ignore_ascii_case("content-length") {
        return None;
    }
    let val_str = line[colon + 1..].trim();
    match val_str.parse::<usize>() {
        Ok(len) => Some(Ok(len)),
        Err(_) => Some(Err(TransportError::MalformedHeader(format!(
            "Invalid Content-Length value: '{}'",
            val_str
        )))),
    }
}

/// Check if an ASCII line looks like an HTTP/LSP header (`Content-Length:` or `Content-Type:`).
fn is_framing_header_line(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = s.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return false;
    }
    if let Some(colon) = trimmed.find(':') {
        let name = trimmed[..colon].trim();
        name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("content-type")
    } else {
        false
    }
}

/// Read the next MCP JSON-RPC message frame from an async buffered reader.
///
/// Automatically detects newline-delimited JSON vs `Content-Length` framing.
/// Returns `Ok(None)` on clean EOF.
pub async fn read_message<R>(reader: &mut R) -> Result<Option<InboundFrame>, TransportError>
where
    R: AsyncBufRead + Unpin,
{
    loop {
        let Some(first_line) = read_bounded_line(reader, MAX_MESSAGE_BYTES).await? else {
            return Ok(None);
        };

        // Skip empty / whitespace-only separator lines between newline-delimited frames
        if first_line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }

        // Auto-detect Content-Length / Content-Type header framing
        if is_framing_header_line(&first_line) {
            if first_line.len() > MAX_HEADER_LINE_BYTES {
                return Err(TransportError::MalformedHeader(
                    "Header line exceeds maximum length".to_string(),
                ));
            }
            let first_str =
                String::from_utf8(first_line).map_err(|_| TransportError::InvalidUtf8 {
                    framing: TransportFraming::ContentLength,
                })?;

            let mut content_length: Option<usize> = None;
            if let Some(parsed) = parse_content_length_header(&first_str) {
                content_length = Some(parsed?);
            }

            let mut header_count = 1usize;
            loop {
                if header_count >= MAX_HEADER_LINES {
                    return Err(TransportError::MalformedHeader(
                        "Too many framing headers".to_string(),
                    ));
                }
                let Some(header_line) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES)
                    .await
                    .map_err(|e| match e {
                        TransportError::MessageTooLarge { .. } => TransportError::MalformedHeader(
                            "Header line exceeds maximum length".to_string(),
                        ),
                        other => other,
                    })?
                else {
                    return Err(TransportError::UnexpectedEof);
                };
                if header_line.is_empty() {
                    break;
                }
                header_count += 1;
                let line_str =
                    String::from_utf8(header_line).map_err(|_| TransportError::InvalidUtf8 {
                        framing: TransportFraming::ContentLength,
                    })?;
                if let Some(parsed) = parse_content_length_header(&line_str) {
                    if content_length.is_some() {
                        return Err(TransportError::MalformedHeader(
                            "Duplicate Content-Length header".to_string(),
                        ));
                    }
                    content_length = Some(parsed?);
                }
            }

            let len = content_length.ok_or_else(|| {
                TransportError::MalformedHeader("Missing Content-Length header".to_string())
            })?;

            if len > MAX_MESSAGE_BYTES {
                return Err(TransportError::MessageTooLarge {
                    max: MAX_MESSAGE_BYTES,
                    framing: TransportFraming::ContentLength,
                    recoverable: false,
                });
            }

            let mut payload_bytes = vec![0u8; len];
            reader
                .read_exact(&mut payload_bytes)
                .await
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::UnexpectedEof => TransportError::UnexpectedEof,
                    _ => TransportError::Io(e),
                })?;

            let payload =
                String::from_utf8(payload_bytes).map_err(|_| TransportError::InvalidUtf8 {
                    framing: TransportFraming::ContentLength,
                })?;

            return Ok(Some(InboundFrame {
                payload,
                framing: TransportFraming::ContentLength,
            }));
        }

        // Standard newline-delimited JSON-RPC frame
        let payload = String::from_utf8(first_line).map_err(|_| TransportError::InvalidUtf8 {
            framing: TransportFraming::Newline,
        })?;
        return Ok(Some(InboundFrame {
            payload,
            framing: TransportFraming::Newline,
        }));
    }
}

/// Write a JSON-RPC 2.0 response frame using the chosen framing mode and flush.
pub async fn write_response<W>(
    writer: &mut W,
    response: &JsonRpcResponse,
    framing: TransportFraming,
) -> Result<(), TransportError>
where
    W: AsyncWrite + Unpin,
{
    let mut encoded = serde_json::to_vec(response).map_err(|e| {
        TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Failed to serialize JSON-RPC response: {}", e),
        ))
    })?;

    match framing {
        TransportFraming::Newline => {
            encoded.push(b'\n');
            writer.write_all(&encoded).await?;
        }
        TransportFraming::ContentLength => {
            let header = format!("Content-Length: {}\r\n\r\n", encoded.len());
            writer.write_all(header.as_bytes()).await?;
            writer.write_all(&encoded).await?;
        }
    }
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::RequestId;
    use serde_json::json;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn test_read_write_both_framings() {
        let mut cursor = BufReader::new(std::io::Cursor::new(
            b"\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n".to_vec(),
        ));
        let frame = read_message(&mut cursor).await.unwrap().unwrap();
        assert_eq!(frame.framing, TransportFraming::Newline);
        assert!(frame.payload.contains("\"ping\""));
        assert!(read_message(&mut cursor).await.unwrap().is_none());

        let payload = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
        let framed = format!(
            "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        );
        let mut cl_cursor = BufReader::new(std::io::Cursor::new(framed.into_bytes()));
        let frame2 = read_message(&mut cl_cursor).await.unwrap().unwrap();
        assert_eq!(frame2.framing, TransportFraming::ContentLength);
        assert_eq!(frame2.payload, payload);

        let mut out = Vec::new();
        let resp = JsonRpcResponse::ok(RequestId::Number(1), json!({}));
        write_response(&mut out, &resp, TransportFraming::ContentLength)
            .await
            .unwrap();
        let out_str = String::from_utf8(out).unwrap();
        assert!(out_str.starts_with("Content-Length: "));
        assert!(out_str.contains("\r\n\r\n"));
    }

    #[tokio::test]
    async fn test_malformed_headers_rejected() {
        let bad = b"Content-Length: notanumber\r\n\r\n";
        let mut c = BufReader::new(std::io::Cursor::new(bad.to_vec()));
        assert!(matches!(
            read_message(&mut c).await,
            Err(TransportError::MalformedHeader(_))
        ));

        let dup = b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        let mut c2 = BufReader::new(std::io::Cursor::new(dup.to_vec()));
        assert!(matches!(
            read_message(&mut c2).await,
            Err(TransportError::MalformedHeader(_))
        ));
    }
}
