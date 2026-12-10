//! The `Digest` trait and the error types shared with `rstd-hmac`
//! (the parts of the `digest` 0.10 crate that applications use).

use std::fmt;

/// Hash function interface, as in `digest::Digest`.
pub trait Digest: Sized + Clone + Default {
    /// Hash output (`Output<N>`).
    type Output: AsRef<[u8]> + AsMut<[u8]> + Clone + Default + PartialEq + fmt::Debug;
    /// Output length in bytes.
    const OUTPUT_SIZE: usize;
    /// Internal block length in bytes (used by HMAC).
    const BLOCK_SIZE: usize;

    fn update(&mut self, data: impl AsRef<[u8]>);
    fn finalize(self) -> Self::Output;
    fn reset(&mut self);

    fn new() -> Self {
        Self::default()
    }
    fn new_with_prefix(data: impl AsRef<[u8]>) -> Self {
        let mut s = Self::new();
        s.update(data);
        s
    }
    fn chain_update(mut self, data: impl AsRef<[u8]>) -> Self {
        self.update(data);
        self
    }
    fn finalize_into(self, out: &mut Self::Output) {
        *out = self.finalize();
    }
    fn finalize_reset(&mut self) -> Self::Output {
        let out = self.clone().finalize();
        self.reset();
        out
    }
    fn finalize_into_reset(&mut self, out: &mut Self::Output) {
        *out = self.finalize_reset();
    }
    fn output_size() -> usize {
        Self::OUTPUT_SIZE
    }
    fn digest(data: impl AsRef<[u8]>) -> Self::Output {
        Self::new_with_prefix(data).finalize()
    }
}

/// Wrong key or output length.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InvalidLength;

impl fmt::Display for InvalidLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid Length")
    }
}
impl std::error::Error for InvalidLength {}

/// MAC verification failed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacError;

impl fmt::Display for MacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MAC tag mismatch")
    }
}
impl std::error::Error for MacError {}

pub use crate::Output;
