//! RStd SSH — a dependency-free blocking SSH-2 client.
//!
//! * [`client`]: version exchange, KEXINIT, `curve25519-sha256` key exchange
//!   with strict KEX, `ssh-ed25519` host key verified against `known_hosts`
//!   (unknown or changed keys are refused), `chacha20-poly1305@openssh.com`,
//!   public-key authentication, session channels (`exec`, subsystems).
//! * [`sftp`]: minimal SFTP v3 (read/write/list/stat/mkdir/remove).
//! * [`keys`], [`known_hosts`]: OpenSSH key and known_hosts formats.
//!
//! Interoperability is tested against a real OpenSSH sshd
//! (`scripts/wsl-sshd-test.sh`, `tests/openssh.rs`).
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

pub mod cert;
pub mod client;
pub mod keys;
pub mod known_hosts;
pub mod server;
pub mod sftp;
pub mod sftp_server;
mod transport;
mod wire;

pub use client::{Channel, ChannelMsg};
pub use keys::{PrivateKey, PublicKey};
pub use known_hosts::KnownHosts;
pub use wire::{Error, Result};

/// Re-export of the primitives (also usable directly as `rstd_crypto`).
pub mod crypto {
    pub use rstd_crypto::{
        b64_decode, b64_encode, ct_eq, ed25519_public, ed25519_sign, ed25519_verify, os_random, x25519, x25519_public, x25519_shared,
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
