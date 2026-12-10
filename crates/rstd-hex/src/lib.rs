//! Hex encoding with the `hex` 0.4 API: `encode`, `encode_upper`, `decode`,
//! `decode_to_slice`, `encode_to_slice`, `ToHex`, `FromHex`, `FromHexError`.
//! Errors (kind, character, position, order of checks) match hex 0.4.3.
//! Encoding and decoding are branch-free and table-free (secrets such as
//! keys do not leak through timing); only the error path branches.
//! Not provided: the optional `serde` helpers.

use std::fmt;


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

fn chars(data: &[u8], upper: bool) -> impl Iterator<Item = char> + '_ {
    data.iter()
        .flat_map(move |&b| [nibble_to_char(b >> 4, upper) as char, nibble_to_char(b & 15, upper) as char])
}

/// Types that can be hex-encoded.
pub trait ToHex {
    fn encode_hex<T: std::iter::FromIterator<char>>(&self) -> T;
    fn encode_hex_upper<T: std::iter::FromIterator<char>>(&self) -> T;
}

impl<T: AsRef<[u8]>> ToHex for T {
    fn encode_hex<U: std::iter::FromIterator<char>>(&self) -> U {
        chars(self.as_ref(), false).collect()
    }
    fn encode_hex_upper<U: std::iter::FromIterator<char>>(&self) -> U {
        chars(self.as_ref(), true).collect()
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
        let mut out = vec![0u8; hex.len() / 2];
        if ct_decode(hex, &mut out) {
            Ok(out)
        } else {
            Err(first_error(hex))
        }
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
    if ct_decode(data, out) {
        Ok(())
    } else {
        Err(first_error(data))
    }
}

/// Lower-case encode into `output`, whose length must be exactly twice the input.
pub fn encode_to_slice<T: AsRef<[u8]>>(input: T, output: &mut [u8]) -> Result<(), FromHexError> {
    let input = input.as_ref();
    if input.len() * 2 != output.len() {
        return Err(FromHexError::InvalidStringLength);
    }
    for (i, &b) in input.iter().enumerate() {
        output[2 * i] = nibble_to_char(b >> 4, false);
        output[2 * i + 1] = nibble_to_char(b & 15, false);
    }
    Ok(())
}

// Branch-free, table-free nibble conversion so secrets (keys, tokens) do not
// leak through cache or branch timing. Only the error path branches, and it
// only runs once the input is already known to be invalid.

/// -1 (all ones) if lo <= x <= hi, else 0. x, lo, hi in 0..=255.
#[inline]
fn in_range(x: i16, lo: i16, hi: i16) -> i16 {
    ((lo - 1 - x) & (x - hi - 1)) >> 15
}

#[inline]
fn nibble_to_char(n: u8, upper: bool) -> u8 {
    let n = n as i16;
    // '0'..'9' for 0..9; then 'a' (or 'A') for 10..15.
    let letter_off: i16 = if upper { 7 } else { 39 };
    let is_letter = in_range(n, 10, 15);
    (n + 48 + (is_letter & letter_off)) as u8
}

/// (value, valid mask): valid is 0xFF when `c` is a hex digit, else 0.
#[inline]
fn char_to_nibble(c: u8) -> (u8, u8) {
    let c = c as i16;
    let dig = in_range(c, 48, 57);
    let up = in_range(c, 65, 70);
    let lo = in_range(c, 97, 102);
    let v = (dig & (c - 48)) | (up & (c - 55)) | (lo & (c - 87));
    (v as u8, (dig | up | lo) as u8)
}

/// Decode pairs into `out` without data-dependent branches; returns false
/// if any character was invalid.
fn ct_decode(data: &[u8], out: &mut [u8]) -> bool {
    let mut ok: u8 = 0xFF;
    for (i, byte) in out.iter_mut().enumerate() {
        let (h, vh) = char_to_nibble(data[2 * i]);
        let (l, vl) = char_to_nibble(data[2 * i + 1]);
        ok &= vh & vl;
        *byte = (h << 4) | l;
    }
    ok == 0xFF
}

/// Exact error (position and character) for input known to be invalid.
fn first_error(data: &[u8]) -> FromHexError {
    for (i, &c) in data.iter().enumerate() {
        if let Err(e) = val(c, i) {
            return e;
        }
    }
    unreachable!("first_error called on valid input")
}
