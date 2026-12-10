//! HMAC (RFC 2104) with the common `hmac` 0.12 API: `Hmac<Sha256>`,
//! `Mac` (`new_from_slice`, `update`, `chain_update`, `finalize().into_bytes()`,
//! `verify_slice`, ...) and `KeyInit`. Works with the hashes of `rstd-sha2`
//! (swap `sha2` and `hmac` together). Tag comparison is constant time
//! (`rstd_crypto::ct_eq`).
//!
//! Not provided: `Mac::new` taking a `GenericArray` key (use
//! `new_from_slice`), and HMAC over hashes outside `rstd-sha2` (SHA-1, MD5).

use std::fmt;

pub use sha2::digest;
use sha2::digest::{InvalidLength, MacError};
use sha2::Digest;

/// HMAC over the hash `D`.
#[derive(Clone)]
pub struct Hmac<D: Digest> {
    inner: D,
    outer: D,
    inner_start: D,
}

/// Same as [`Hmac`] (the `hmac` crate's simpler variant has the same API).
pub type SimpleHmac<D> = Hmac<D>;

impl<D: Digest> fmt::Debug for Hmac<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hmac { ... }")
    }
}

/// Key-based construction, as in `digest::KeyInit`.
pub trait KeyInit: Sized {
    fn new_from_slice(key: &[u8]) -> Result<Self, InvalidLength>;
}

impl<D: Digest> Hmac<D> {
    /// Any key length is accepted (keys longer than the block are hashed).
    pub fn new_from_slice(key: &[u8]) -> Result<Self, InvalidLength> {
        let mut block = vec![0u8; D::BLOCK_SIZE];
        if key.len() > D::BLOCK_SIZE {
            let h = D::digest(key);
            block[..D::OUTPUT_SIZE].copy_from_slice(h.as_ref());
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let ipad: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
        let inner = D::new_with_prefix(&ipad);
        let outer = D::new_with_prefix(&opad);
        for b in block.iter_mut() {
            *b = 0;
        }
        Ok(Hmac { inner_start: inner.clone(), inner, outer })
    }
}

impl<D: Digest> KeyInit for Hmac<D> {
    fn new_from_slice(key: &[u8]) -> Result<Self, InvalidLength> {
        Hmac::new_from_slice(key)
    }
}

/// Finished MAC value; `==` compares in constant time.
#[derive(Clone)]
pub struct CtOutput<M: Mac> {
    bytes: M::Output,
}

impl<M: Mac> CtOutput<M> {
    pub fn new(bytes: M::Output) -> Self {
        CtOutput { bytes }
    }
    pub fn into_bytes(self) -> M::Output {
        self.bytes
    }
}

impl<M: Mac> PartialEq for CtOutput<M> {
    fn eq(&self, other: &Self) -> bool {
        rstd_crypto::ct_eq(self.bytes.as_ref(), other.bytes.as_ref())
    }
}
impl<M: Mac> Eq for CtOutput<M> {}


/// Message authentication code interface, as in `digest::Mac`.
pub trait Mac: Sized + Clone {
    type Output: AsRef<[u8]> + Clone + Default + PartialEq + fmt::Debug;

    fn update(&mut self, data: &[u8]);
    fn finalize(self) -> CtOutput<Self>;
    fn reset(&mut self);

    fn new_from_slice(key: &[u8]) -> Result<Self, InvalidLength>
    where
        Self: KeyInit,
    {
        <Self as KeyInit>::new_from_slice(key)
    }
    fn chain_update(mut self, data: impl AsRef<[u8]>) -> Self {
        self.update(data.as_ref());
        self
    }
    fn output_size() -> usize;
    fn finalize_reset(&mut self) -> CtOutput<Self> {
        let out = self.clone().finalize();
        self.reset();
        out
    }
    fn verify(self, tag: &Self::Output) -> Result<(), MacError> {
        self.verify_slice(tag.as_ref())
    }
    fn verify_reset(&mut self, tag: &Self::Output) -> Result<(), MacError> {
        let r = self.clone().verify(tag);
        self.reset();
        r
    }
    fn verify_slice(self, tag: &[u8]) -> Result<(), MacError> {
        let out = self.finalize().into_bytes();
        let out = out.as_ref();
        if out.len() == tag.len() && rstd_crypto::ct_eq(out, tag) {
            Ok(())
        } else {
            Err(MacError)
        }
    }
    fn verify_slice_reset(&mut self, tag: &[u8]) -> Result<(), MacError> {
        let r = self.clone().verify_slice(tag);
        self.reset();
        r
    }
    /// Check the leftmost `tag.len()` bytes; an empty or over-long tag fails.
    fn verify_truncated_left(self, tag: &[u8]) -> Result<(), MacError> {
        let out = self.finalize().into_bytes();
        let out = out.as_ref();
        let n = tag.len();
        if n == 0 || n > out.len() {
            return Err(MacError);
        }
        if rstd_crypto::ct_eq(&out[..n], tag) {
            Ok(())
        } else {
            Err(MacError)
        }
    }
    /// Check the rightmost `tag.len()` bytes; an empty or over-long tag fails.
    fn verify_truncated_right(self, tag: &[u8]) -> Result<(), MacError> {
        let out = self.finalize().into_bytes();
        let out = out.as_ref();
        let n = tag.len();
        if n == 0 || n > out.len() {
            return Err(MacError);
        }
        if rstd_crypto::ct_eq(&out[out.len() - n..], tag) {
            Ok(())
        } else {
            Err(MacError)
        }
    }
}

impl<D: Digest> Mac for Hmac<D> {
    type Output = D::Output;

    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }
    fn finalize(self) -> CtOutput<Self> {
        let ih = self.inner.finalize();
        CtOutput::new(self.outer.chain_update(ih.as_ref()).finalize())
    }
    fn reset(&mut self) {
        self.inner = self.inner_start.clone();
    }
    fn output_size() -> usize {
        D::OUTPUT_SIZE
    }
}

impl<D: Digest> std::io::Write for Hmac<D> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
