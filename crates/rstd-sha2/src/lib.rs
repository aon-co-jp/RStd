//! SHA-2 hashes with the common `sha2` 0.10 API (`Digest` trait, `Sha224`,
//! `Sha256`, `Sha384`, `Sha512`, `Sha512_224`, `Sha512_256`). The hashing
//! itself is `rstd-crypto`, checked against the FIPS 180-4 vectors.
//!
//! Differences from `sha2`: the output is [`Output<N>`] (a fixed array
//! wrapper with the same everyday behaviour as `GenericArray`: deref to
//! `[u8]`, `{:x}`, `as_slice`, `to_vec`, `into()` an array) rather than
//! `GenericArray<u8, U32>`. The `*VarCore` types and `digest`'s
//! `typenum`-based traits are not provided.

use std::fmt;
use std::ops::{Deref, DerefMut};

pub mod digest;
pub use digest::Digest;

/// Fixed-size hash output.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Output<const N: usize>(pub(crate) [u8; N]);

impl<const N: usize> Output<N> {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
    /// Copy out of a slice; panics if the length differs (like `GenericArray::clone_from_slice`).
    pub fn clone_from_slice(s: &[u8]) -> Self {
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Output(a)
    }
    pub fn from_slice(s: &[u8]) -> Self {
        Self::clone_from_slice(s)
    }
    pub fn into_array(self) -> [u8; N] {
        self.0
    }
}

impl<const N: usize> Default for Output<N> {
    fn default() -> Self {
        Output([0u8; N])
    }
}
impl<const N: usize> Deref for Output<N> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl<const N: usize> DerefMut for Output<N> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}
impl<const N: usize> AsRef<[u8]> for Output<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl<const N: usize> AsMut<[u8]> for Output<N> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}
impl<const N: usize> std::borrow::Borrow<[u8]> for Output<N> {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}
impl<const N: usize> From<[u8; N]> for Output<N> {
    fn from(a: [u8; N]) -> Self {
        Output(a)
    }
}
impl<const N: usize> From<Output<N>> for [u8; N] {
    fn from(o: Output<N>) -> Self {
        o.0
    }
}
impl<const N: usize> From<Output<N>> for Vec<u8> {
    fn from(o: Output<N>) -> Self {
        o.0.to_vec()
    }
}
impl<const N: usize> PartialEq<[u8; N]> for Output<N> {
    fn eq(&self, other: &[u8; N]) -> bool {
        &self.0 == other
    }
}
impl<const N: usize> PartialEq<[u8]> for Output<N> {
    fn eq(&self, other: &[u8]) -> bool {
        self.0[..] == *other
    }
}
impl<const N: usize> IntoIterator for Output<N> {
    type Item = u8;
    type IntoIter = std::array::IntoIter<u8, N>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}
impl<'a, const N: usize> IntoIterator for &'a Output<N> {
    type Item = &'a u8;
    type IntoIter = std::slice::Iter<'a, u8>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}
impl<const N: usize> fmt::Debug for Output<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0[..], f)
    }
}
impl<const N: usize> fmt::LowerHex for Output<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}
impl<const N: usize> fmt::UpperHex for Output<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

macro_rules! hasher {
    ($name:ident, $inner:ty, $out:expr, $block:expr, $alg:expr) => {
        #[doc = concat!($alg, " hasher (`Digest`).")]
        #[derive(Clone, Default)]
        pub struct $name($inner);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " { ... }"))
            }
        }

        impl Digest for $name {
            type Output = Output<$out>;
            const OUTPUT_SIZE: usize = $out;
            const BLOCK_SIZE: usize = $block;

            fn update(&mut self, data: impl AsRef<[u8]>) {
                self.0.update(data.as_ref());
            }
            fn finalize(self) -> Output<$out> {
                Output(self.0.finalize())
            }
            fn reset(&mut self) {
                *self = Self::default();
            }
        }

        impl std::io::Write for $name {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.update(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
    };
}

hasher!(Sha224, rstd_crypto::Sha224, 28, 64, "SHA-224");
hasher!(Sha256, rstd_crypto::Sha256, 32, 64, "SHA-256");
hasher!(Sha384, rstd_crypto::Sha384, 48, 128, "SHA-384");
hasher!(Sha512, rstd_crypto::Sha512, 64, 128, "SHA-512");
hasher!(Sha512_224, rstd_crypto::Sha512_224, 28, 128, "SHA-512/224");
hasher!(Sha512_256, rstd_crypto::Sha512_256, 32, 128, "SHA-512/256");
