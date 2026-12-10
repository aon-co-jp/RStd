//! Base64 alphabets.
use std::fmt;

const ALPHABET_SIZE: usize = 64;

/// An alphabet of 64 distinct printable ASCII bytes (not `=`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alphabet {
    pub(crate) symbols: [u8; ALPHABET_SIZE],
}

impl Alphabet {
    const fn from_str_unchecked(alphabet: &str) -> Self {
        let mut symbols = [0_u8; ALPHABET_SIZE];
        let source = alphabet.as_bytes();
        let mut i = 0;
        while i < ALPHABET_SIZE {
            symbols[i] = source[i];
            i += 1;
        }
        Self { symbols }
    }

    pub const fn new(alphabet: &str) -> Result<Self, ParseAlphabetError> {
        let bytes = alphabet.as_bytes();
        if bytes.len() != ALPHABET_SIZE {
            return Err(ParseAlphabetError::InvalidLength);
        }
        let mut i = 0;
        while i < ALPHABET_SIZE {
            let b = bytes[i];
            if !(b >= 32 && b <= 126) {
                return Err(ParseAlphabetError::UnprintableByte(b));
            }
            if b == b'=' {
                return Err(ParseAlphabetError::ReservedByte(b));
            }
            let mut j = 0;
            while j < ALPHABET_SIZE {
                if j != i && bytes[j] == b {
                    return Err(ParseAlphabetError::DuplicatedByte(b));
                }
                j += 1;
            }
            i += 1;
        }
        Ok(Self::from_str_unchecked(alphabet))
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.symbols).expect("alphabet is ASCII")
    }
}

impl TryFrom<&str> for Alphabet {
    type Error = ParseAlphabetError;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// Errors from [`Alphabet::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseAlphabetError {
    InvalidLength,
    DuplicatedByte(u8),
    UnprintableByte(u8),
    ReservedByte(u8),
}

impl fmt::Display for ParseAlphabetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => write!(f, "Invalid length - must be 64 bytes"),
            Self::DuplicatedByte(b) => write!(f, "Duplicated byte: {:#04x}", b),
            Self::UnprintableByte(b) => write!(f, "Unprintable byte: {:#04x}", b),
            Self::ReservedByte(b) => write!(f, "Reserved byte: {:#04x}", b),
        }
    }
}
impl std::error::Error for ParseAlphabetError {}

pub const STANDARD: Alphabet =
    Alphabet::from_str_unchecked("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
pub const URL_SAFE: Alphabet =
    Alphabet::from_str_unchecked("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");
pub const CRYPT: Alphabet =
    Alphabet::from_str_unchecked("./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
pub const BCRYPT: Alphabet =
    Alphabet::from_str_unchecked("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789");
pub const IMAP_MUTF7: Alphabet =
    Alphabet::from_str_unchecked("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,");
pub const BIN_HEX: Alphabet =
    Alphabet::from_str_unchecked("!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr");
