//! The `Engine` trait and the general-purpose engine.

use crate::alphabet::Alphabet;
use crate::{encoded_len, DecodeError, DecodeSliceError, EncodeSliceError, PAD_BYTE};

/// How padding is treated when decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodePaddingMode {
    Indifferent,
    RequireCanonical,
    RequireNone,
}

/// Engine configuration access, as in `base64::engine::Config`.
pub trait Config {
    fn encode_padding(&self) -> bool;
}

/// Base64 encoder/decoder. All methods are provided; only
/// [`general_purpose::GeneralPurpose`] implements it.
pub trait Engine: Send + Sync {
    #[doc(hidden)]
    fn gp(&self) -> &GeneralPurpose;

    fn config(&self) -> &GeneralPurposeConfig {
        &self.gp().config
    }

    fn encode<T: AsRef<[u8]>>(&self, input: T) -> String {
        let mut s = String::new();
        self.encode_string(input, &mut s);
        s
    }

    fn encode_string<T: AsRef<[u8]>>(&self, input: T, output_buf: &mut String) {
        let input = input.as_ref();
        let len = encoded_len(input.len(), self.config().encode_padding)
            .expect("integer overflow when calculating buffer size");
        let mut buf = vec![0u8; len];
        self.gp().encode_into(input, &mut buf);
        output_buf.push_str(std::str::from_utf8(&buf).expect("base64 is ASCII"));
    }

    fn encode_slice<T: AsRef<[u8]>>(&self, input: T, output_buf: &mut [u8]) -> Result<usize, EncodeSliceError> {
        let input = input.as_ref();
        let len = encoded_len(input.len(), self.config().encode_padding)
            .expect("usize overflow when calculating buffer size");
        if output_buf.len() < len {
            return Err(EncodeSliceError::OutputSliceTooSmall);
        }
        self.gp().encode_into(input, &mut output_buf[..len]);
        Ok(len)
    }

    fn decode<T: AsRef<[u8]>>(&self, input: T) -> Result<Vec<u8>, DecodeError> {
        let input = input.as_ref();
        let mut buf = vec![0u8; crate::decoded_len_estimate(input.len())];
        let n = self.gp().decode_into(input, &mut buf).map_err(unwrap_slice_err)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn decode_vec<T: AsRef<[u8]>>(&self, input: T, buffer: &mut Vec<u8>) -> Result<(), DecodeError> {
        let input = input.as_ref();
        let start = buffer.len();
        buffer.resize(start + crate::decoded_len_estimate(input.len()), 0);
        match self.gp().decode_into(input, &mut buffer[start..]) {
            Ok(n) => {
                buffer.truncate(start + n);
                Ok(())
            }
            Err(e) => {
                buffer.truncate(start);
                Err(unwrap_slice_err(e))
            }
        }
    }

    fn decode_slice<T: AsRef<[u8]>>(&self, input: T, output: &mut [u8]) -> Result<usize, DecodeSliceError> {
        self.gp().decode_into(input.as_ref(), output)
    }

    fn decode_slice_unchecked<T: AsRef<[u8]>>(&self, input: T, output: &mut [u8]) -> Result<usize, DecodeError> {
        self.gp().decode_into(input.as_ref(), output).map_err(|e| match e {
            DecodeSliceError::DecodeError(e) => e,
            DecodeSliceError::OutputSliceTooSmall => panic!("Output slice is too small"),
        })
    }
}

fn unwrap_slice_err(e: DecodeSliceError) -> DecodeError {
    match e {
        DecodeSliceError::DecodeError(e) => e,
        DecodeSliceError::OutputSliceTooSmall => unreachable!("Vec is sized conservatively"),
    }
}

/// Configuration for [`GeneralPurpose`].
#[derive(Clone, Copy, Debug)]
pub struct GeneralPurposeConfig {
    encode_padding: bool,
    decode_allow_trailing_bits: bool,
    decode_padding_mode: DecodePaddingMode,
}

impl GeneralPurposeConfig {
    pub const fn new() -> Self {
        Self {
            encode_padding: true,
            decode_allow_trailing_bits: false,
            decode_padding_mode: DecodePaddingMode::RequireCanonical,
        }
    }
    pub const fn with_encode_padding(self, padding: bool) -> Self {
        Self { encode_padding: padding, ..self }
    }
    pub const fn with_decode_allow_trailing_bits(self, allow: bool) -> Self {
        Self { decode_allow_trailing_bits: allow, ..self }
    }
    pub const fn with_decode_padding_mode(self, mode: DecodePaddingMode) -> Self {
        Self { decode_padding_mode: mode, ..self }
    }
}

impl Default for GeneralPurposeConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl Config for GeneralPurposeConfig {
    fn encode_padding(&self) -> bool {
        self.encode_padding
    }
}

const INVALID: u8 = 255;

/// Table-driven engine for any [`Alphabet`].
#[derive(Debug, Clone)]
pub struct GeneralPurpose {
    encode_table: [u8; 64],
    decode_table: [u8; 256],
    config: GeneralPurposeConfig,
}

impl GeneralPurpose {
    pub const fn new(alphabet: &Alphabet, config: GeneralPurposeConfig) -> Self {
        let mut decode_table = [INVALID; 256];
        let mut i = 0;
        while i < 64 {
            decode_table[alphabet.symbols[i] as usize] = i as u8;
            i += 1;
        }
        Self { encode_table: alphabet.symbols, decode_table, config }
    }

    fn encode_into(&self, input: &[u8], out: &mut [u8]) {
        let t = &self.encode_table;
        let mut o = 0;
        let mut chunks = input.chunks_exact(3);
        for c in &mut chunks {
            let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
            out[o] = t[(n >> 18) as usize & 63];
            out[o + 1] = t[(n >> 12) as usize & 63];
            out[o + 2] = t[(n >> 6) as usize & 63];
            out[o + 3] = t[n as usize & 63];
            o += 4;
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let b1 = rem.get(1).copied().unwrap_or(0);
            let n = (u32::from(rem[0]) << 16) | (u32::from(b1) << 8);
            out[o] = t[(n >> 18) as usize & 63];
            out[o + 1] = t[(n >> 12) as usize & 63];
            o += 2;
            if rem.len() == 2 {
                out[o] = t[(n >> 6) as usize & 63];
                o += 1;
            }
            if self.config.encode_padding {
                while o % 4 != 0 {
                    out[o] = PAD_BYTE;
                    o += 1;
                }
            }
        }
        debug_assert_eq!(o, out.len());
    }

    /// Same algorithm and error positions as base64 0.22.1.
    fn decode_into(&self, input: &[u8], output: &mut [u8]) -> Result<usize, DecodeSliceError> {
        let table = &self.decode_table;
        let len = input.len();
        let rem = len % 4;
        if rem == 1 {
            let last = input[len - 1];
            if last != PAD_BYTE && table[last as usize] == INVALID {
                return Err(DecodeError::InvalidByte(len - 1, last).into());
            }
        }
        let quads_len = len.saturating_sub(rem).saturating_sub((rem == 0) as usize * 4);
        if output.len() < quads_len / 4 * 3 {
            return Err(DecodeSliceError::OutputSliceTooSmall);
        }
        let mut o = 0;
        for (qi, quad) in input[..quads_len].chunks_exact(4).enumerate() {
            let mut n: u32 = 0;
            for (j, &b) in quad.iter().enumerate() {
                let m = table[b as usize];
                if m == INVALID {
                    return Err(DecodeError::InvalidByte(qi * 4 + j, b).into());
                }
                n = (n << 6) | u32::from(m);
            }
            output[o] = (n >> 16) as u8;
            output[o + 1] = (n >> 8) as u8;
            output[o + 2] = n as u8;
            o += 3;
        }
        self.decode_suffix(input, quads_len, output, o)
    }

    fn decode_suffix(
        &self,
        input: &[u8],
        start: usize,
        output: &mut [u8],
        mut o: usize,
    ) -> Result<usize, DecodeSliceError> {
        let mut morsel_count = 0;
        let mut pad_count = 0;
        let mut first_pad = 0;
        let mut last_symbol = 0u8;
        let mut morsels = [0u8; 4];
        for (i, &b) in input[start..].iter().enumerate() {
            if b == PAD_BYTE {
                if i < 2 {
                    return Err(DecodeError::InvalidByte(start + i, b).into());
                }
                if pad_count == 0 {
                    first_pad = i;
                }
                pad_count += 1;
                continue;
            }
            if pad_count > 0 {
                return Err(DecodeError::InvalidByte(start + first_pad, PAD_BYTE).into());
            }
            last_symbol = b;
            let m = self.decode_table[b as usize];
            if m == INVALID {
                return Err(DecodeError::InvalidByte(start + i, b).into());
            }
            morsels[morsel_count] = m;
            morsel_count += 1;
        }
        if !input.is_empty() && morsel_count < 2 {
            return Err(DecodeError::InvalidLength(start + morsel_count).into());
        }
        match self.config.decode_padding_mode {
            DecodePaddingMode::Indifferent => {}
            DecodePaddingMode::RequireCanonical => {
                if (pad_count + morsel_count) % 4 != 0 {
                    return Err(DecodeError::InvalidPadding.into());
                }
            }
            DecodePaddingMode::RequireNone => {
                if pad_count > 0 {
                    return Err(DecodeError::InvalidPadding.into());
                }
            }
        }
        let nbytes = morsel_count * 6 / 8;
        let mut num = (u32::from(morsels[0]) << 26)
            | (u32::from(morsels[1]) << 20)
            | (u32::from(morsels[2]) << 14)
            | (u32::from(morsels[3]) << 8);
        let mask = !0u32 >> (nbytes * 8);
        if !self.config.decode_allow_trailing_bits && (num & mask) != 0 {
            return Err(DecodeError::InvalidLastSymbol(start + morsel_count - 1, last_symbol).into());
        }
        for _ in 0..nbytes {
            *output.get_mut(o).ok_or(DecodeSliceError::OutputSliceTooSmall)? = (num >> 24) as u8;
            num <<= 8;
            o += 1;
        }
        Ok(o)
    }
}

impl Engine for GeneralPurpose {
    fn gp(&self) -> &GeneralPurpose {
        self
    }
}

pub mod general_purpose {
    //! Ready-made engines and configs.
    pub use super::{GeneralPurpose, GeneralPurposeConfig};
    use crate::alphabet;

    pub const PAD: GeneralPurposeConfig = GeneralPurposeConfig::new();
    pub const NO_PAD: GeneralPurposeConfig = GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(super::DecodePaddingMode::RequireNone);

    pub const STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, PAD);
    pub const STANDARD_NO_PAD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, NO_PAD);
    pub const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, PAD);
    pub const URL_SAFE_NO_PAD: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, NO_PAD);
}
