//! SHA-1 with the `sha1` 0.10/0.11 API (`Sha1` + `Digest`), built on
//! `rstd-crypto`. Shares `Digest`/`Output` with `rstd-sha2`, so
//! `rstd-hmac`'s `Hmac<Sha1>` works.
//!
//! SHA-1 collisions are practical. Keep it for protocols that require it
//! (WebSocket `Sec-WebSocket-Accept`, Git object ids, legacy HMAC-SHA1).

use std::fmt;

pub use sha2::digest;
pub use sha2::{Digest, Output};

/// SHA-1 hasher.
#[derive(Clone, Default)]
pub struct Sha1(rstd_crypto::Sha1);

impl fmt::Debug for Sha1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sha1 { ... }")
    }
}

impl Digest for Sha1 {
    type Output = Output<20>;
    const OUTPUT_SIZE: usize = 20;
    const BLOCK_SIZE: usize = 64;

    fn update(&mut self, data: impl AsRef<[u8]>) {
        self.0.update(data.as_ref());
    }
    fn finalize(self) -> Output<20> {
        Output::from(self.0.finalize())
    }
    fn reset(&mut self) {
        *self = Self::default();
    }
}

impl std::io::Write for Sha1 {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
