//! RStd SSH — stage 1: the cryptographic building blocks an SSH
//! implementation needs, all dependency-free and checked against official
//! test vectors in `rstd-crypto`. No protocol code (key exchange, user
//! authentication, channels) exists yet.
//!
//! | SSH algorithm name               | Provided by                     |
//! |----------------------------------|---------------------------------|
//! | `curve25519-sha256` (RFC 8731)   | [`crypto::x25519_shared`], [`crypto::Sha256`] |
//! | `ssh-ed25519` (RFC 8709)         | [`crypto::ed25519_sign`] / [`crypto::ed25519_verify`] |
//! | `chacha20-poly1305@openssh.com`  | [`crypto::OpenSshChaCha`]       |
//! | `hmac-sha2-256` / `hmac-sha2-512`| [`crypto::HmacSha256`] / [`crypto::HmacSha512`] |
//!
//! AES-CTR is intentionally not provided: a software AES with lookup tables
//! leaks key bits through cache timing, and a constant-time bitsliced AES
//! has not been written and verified yet.

/// Re-export of the primitives (also usable directly as `rstd_crypto`).
pub mod crypto {
    pub use rstd_crypto::{
        ct_eq, ed25519_public, ed25519_sign, ed25519_verify, os_random, x25519, x25519_public, x25519_shared,
        HmacSha256, HmacSha512, OpenSshChaCha, Sha256, Sha512, X25519_BASEPOINT,
    };
}

/// Algorithm names this crate has primitives for, in preference order.
pub mod names {
    pub const KEX: &[&str] = &["curve25519-sha256", "curve25519-sha256@libssh.org"];
    pub const HOST_KEY: &[&str] = &["ssh-ed25519"];
    pub const CIPHER: &[&str] = &["chacha20-poly1305@openssh.com"];
    pub const MAC: &[&str] = &["hmac-sha2-256", "hmac-sha2-512"];
}
