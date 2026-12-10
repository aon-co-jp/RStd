//! Hex encoding with the `hex` 0.4 API: `encode`, `encode_upper`, `decode`,
//! `decode_to_slice`, `encode_to_slice`, `ToHex`, `FromHex`, `FromHexError`.
//! Errors (kind, character, position, order of checks) match hex 0.4.3.
//! Not provided: the optional `serde` helpers.

use std::fmt;

const LOWER: &[u8; 16] = b"0123456789abcdef";
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Decoding error.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FromHexError {
    InvalidHexCharacter { c: char, index: usize },
    OddLength,
    InvalidStringLength,
}

impl std::error::Error for FromHexError {}

impl fmt::Display for FromHexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            FromHexError::InvalidHexCharacter { c, index } => {
                write!(f, "Invalid character {:?} at position {}", c, index)
            }
            FromHexError::OddLength => write!(f, "Odd number of digits"),
            FromHexError::InvalidStringLength => write!(f, "Invalid string length"),
        }
    }
}

fn chars<'a>(data: &'a [u8], table: &'static [u8; 16]) -> impl Iterator<Item = char> + 'a {
    data.iter().flat_map(move |&b| [table[(b >> 4) as usize] as char, table[(b & 15) as usize] as char])
}

/// Types that can be hex-encoded.
pub trait ToHex {
    fn encode_hex<T: std::iter::FromIterator<char>>(&self) -> T;
    fn encode_hex_upper<T: std::iter::FromIterator<char>>(&self) -> T;
}

impl<T: AsRef<[u8]>> ToHex for T {
    fn encode_hex<U: std::iter::FromIterator<char>>(&self) -> U {
        chars(self.as_ref(), LOWER).collect()
    }
    fn encode_hex_upper<U: std::iter::FromIterator<char>>(&self) -> U {
        chars(self.as_ref(), UPPER).collect()
    }
}

/// Types that can be decoded from hex.
pub trait FromHex: Sized {
    type Error;
    fn from_hex<T: AsRef<[u8]>>(hex: T) -> Result<Self, Self::Error>;
}

fn val(c: u8, index: usize) -> Result<u8, FromHexError> {
    match c {
        b'A'..=b'F' => Ok(c - b'A' + 10),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'0'..=b'9' => Ok(c - b'0'),
        _ => Err(FromHexError::InvalidHexCharacter { c: c as char, index }),
    }
}

impl FromHex for Vec<u8> {
    type Error = FromHexError;
    fn from_hex<T: AsRef<[u8]>>(hex: T) -> Result<Self, FromHexError> {
        let hex = hex.as_ref();
        if hex.len() % 2 != 0 {
            return Err(FromHexError::OddLength);
        }
        let mut out = Vec::with_capacity(hex.len() / 2);
        for (i, pair) in hex.chunks(2).enumerate() {
            out.push(val(pair[0], 2 * i)? << 4 | val(pair[1], 2 * i + 1)?);
        }
        Ok(out)
    }
}

impl<const N: usize> FromHex for [u8; N] {
    type Error = FromHexError;
    fn from_hex<T: AsRef<[u8]>>(hex: T) -> Result<Self, FromHexError> {
        let mut out = [0u8; N];
        decode_to_slice(hex, &mut out)?;
        Ok(out)
    }
}

/// Lower-case hex string.
pub fn encode<T: AsRef<[u8]>>(data: T) -> String {
    data.encode_hex()
}

/// Upper-case hex string.
pub fn encode_upper<T: AsRef<[u8]>>(data: T) -> String {
    data.encode_hex_upper()
}

/// Decode hex (either case) into bytes.
pub fn decode<T: AsRef<[u8]>>(data: T) -> Result<Vec<u8>, FromHexError> {
    FromHex::from_hex(data)
}

/// Decode into `out`, whose length must be exactly half the input.
pub fn decode_to_slice<T: AsRef<[u8]>>(data: T, out: &mut [u8]) -> Result<(), FromHexError> {
    let data = data.as_ref();
    if data.len() % 2 != 0 {
        return Err(FromHexError::OddLength);
    }
    if data.len() / 2 != out.len() {
        return Err(FromHexError::InvalidStringLength);
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = val(data[2 * i], 2 * i)? << 4 | val(data[2 * i + 1], 2 * i + 1)?;
    }
    Ok(())
}

/// Lower-case encode into `output`, whose length must be exactly twice the input.
pub fn encode_to_slice<T: AsRef<[u8]>>(input: T, output: &mut [u8]) -> Result<(), FromHexError> {
    let input = input.as_ref();
    if input.len() * 2 != output.len() {
        return Err(FromHexError::InvalidStringLength);
    }
    for (i, &b) in input.iter().enumerate() {
        output[2 * i] = LOWER[(b >> 4) as usize];
        output[2 * i + 1] = LOWER[(b & 15) as usize];
    }
    Ok(())
}
