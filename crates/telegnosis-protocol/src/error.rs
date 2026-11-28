//! Error types.

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq)]
pub enum ProtocolError {
    #[error("bad magic: expected FL")]
    BadMagic,
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("unknown message type: {0}")]
    UnknownType(u8),
    #[error("payload too large: {0} bytes (max {1})")]
    PayloadTooLarge(usize, usize),
    #[error("envelope too large: {0} bytes (max {1})")]
    EnvelopeTooLarge(usize, usize),
    #[error("truncated envelope: need {need} bytes, have {have}")]
    Truncated { need: usize, have: usize },
    #[error("CRC32C mismatch")]
    BadCrc,
    #[error("bad signature")]
    BadSignature,
    #[error("message expired")]
    Expired,
    #[error("duplicate message id")]
    Duplicate,
    #[error("malformed payload: {0}")]
    Malformed(&'static str),
    #[error("encryption error: {0}")]
    Crypto(String),
}

pub type ProtocolResult<T> = Result<T, ProtocolError>;
