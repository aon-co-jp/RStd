//! Dependency-free base64 compatible with the `base64` 0.22 engine API
//! (`Engine`, `engine::general_purpose::{STANDARD, ...}`, `alphabet`,
//! `prelude`). Decoding errors match `base64` 0.22.1 byte for byte.
//! Not provided: `display`, `read`, `write` modules.

use std::fmt;

pub mod alphabet;
pub mod engine;
pub mod prelude;

pub use engine::Engine;

const PAD_BYTE: u8 = b'=';

/// Errors from decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    InvalidByte(usize, u8),
    InvalidLength(usize),
    InvalidLastSymbol(usize, u8),
    InvalidPadding,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidByte(index, byte) => write!(f, "Invalid symbol {}, offset {}.", byte, index),
            Self::InvalidLength(len) => write!(f, "Invalid input length: {}", len),
            Self::InvalidLastSymbol(index, byte) => {
                write!(f, "Invalid last symbol {}, offset {}.", byte, index)
            }
            Self::InvalidPadding => write!(f, "Invalid padding"),
        }
    }
}
impl std::error::Error for DecodeError {}

/// Errors from decoding into a slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeSliceError {
    DecodeError(DecodeError),
    OutputSliceTooSmall,
}

impl fmt::Display for DecodeSliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DecodeError(e) => write!(f, "DecodeError: {}", e),
            Self::OutputSliceTooSmall => write!(f, "Output slice too small"),
        }
    }
}
impl std::error::Error for DecodeSliceError {}

impl From<DecodeError> for DecodeSliceError {
    fn from(e: DecodeError) -> Self {
        DecodeSliceError::DecodeError(e)
    }
}

/// Errors from encoding into a slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncodeSliceError {
    OutputSliceTooSmall,
}

impl fmt::Display for EncodeSliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Output slice too small")
    }
}
impl std::error::Error for EncodeSliceError {}

/// Length of the encoding of `bytes_len` bytes, or `None` on overflow.
pub const fn encoded_len(bytes_len: usize, padding: bool) -> Option<usize> {
    let rem = bytes_len % 3;
    let chunks = match (bytes_len / 3).checked_mul(4) {
        Some(c) => c,
        None => return None,
    };
    if rem == 0 {
        Some(chunks)
    } else if padding {
        chunks.checked_add(4)
    } else {
        chunks.checked_add(if rem == 1 { 2 } else { 3 })
    }
}

/// Conservative estimate of the decoded length.
pub fn decoded_len_estimate(encoded_len: usize) -> usize {
    (encoded_len / 4 + (encoded_len % 4 > 0) as usize) * 3
}

#[deprecated(since = "0.21.0", note = "Use Engine::encode")]
pub fn encode<T: AsRef<[u8]>>(input: T) -> String {
    engine::general_purpose::STANDARD.encode(input)
}

#[deprecated(since = "0.21.0", note = "Use Engine::decode")]
pub fn decode<T: AsRef<[u8]>>(input: T) -> Result<Vec<u8>, DecodeError> {
    engine::general_purpose::STANDARD.decode(input)
}

#[deprecated(since = "0.21.0", note = "Use Engine::encode")]
pub fn encode_engine<E: Engine, T: AsRef<[u8]>>(input: T, engine: &E) -> String {
    engine.encode(input)
}

#[deprecated(since = "0.21.0", note = "Use Engine::decode")]
pub fn decode_engine<E: Engine, T: AsRef<[u8]>>(input: T, engine: &E) -> Result<Vec<u8>, DecodeError> {
    engine.decode(input)
}
