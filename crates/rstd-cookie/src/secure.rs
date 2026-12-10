//! Signed (HMAC-SHA256) and private (ChaCha20-Poly1305) cookies.

use std::borrow::{Borrow, BorrowMut};
use std::fmt;

use crate::crypto::{aead_open, aead_seal, b64_decode, b64_encode, ct_eq, hkdf_sha256, os_random, HmacSha256};
use crate::{Cookie, CookieJar};

const SIGNED_LEN: usize = 44; // base64 of a 32-byte HMAC-SHA256
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// 64-byte master key: the first half signs, the second half encrypts.
#[derive(Clone)]
pub struct Key([u8; 64]);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

impl PartialEq for Key {
    fn eq(&self, o: &Self) -> bool {
        ct_eq(&self.0, &o.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    TooShort(usize),
}
impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let KeyError::TooShort(n) = self;
        write!(f, "key material is {n} bytes; at least 64 are required")
    }
}
impl std::error::Error for KeyError {}

impl Key {
    /// Panics if `key` is shorter than 64 bytes (same as `cookie`).
    pub fn from(key: &[u8]) -> Key {
        Key::try_from(key).expect("key must be at least 64 bytes")
    }
    pub fn try_from(key: &[u8]) -> Result<Key, KeyError> {
        if key.len() < 64 {
            return Err(KeyError::TooShort(key.len()));
        }
        let mut k = [0u8; 64];
        k.copy_from_slice(&key[..64]);
        Ok(Key(k))
    }
    /// Derive 64 bytes with HKDF-SHA256 from a master secret of >= 32 bytes.
    /// (Output is not identical to `cookie::Key::derive_from`.)
    pub fn derive_from(master: &[u8]) -> Key {
        assert!(master.len() >= 32, "master key must be at least 32 bytes");
        let mut k = [0u8; 64];
        hkdf_sha256(b"rstd-cookie", master, b"COOKIE;SIGNED:HMAC-SHA256;PRIVATE:CHACHA20-POLY1305", &mut k);
        Key(k)
    }
    /// A fresh key from the OS CSPRNG.
    pub fn generate() -> Key {
        let mut k = [0u8; 64];
        os_random(&mut k);
        Key(k)
    }
    pub fn try_generate() -> Option<Key> {
        Some(Self::generate())
    }
    pub fn master(&self) -> &[u8] {
        &self.0
    }
    pub fn signing(&self) -> &[u8] {
        &self.0[..32]
    }
    pub fn encryption(&self) -> &[u8] {
        &self.0[32..]
    }
}

// ---------------------------------------------------------------- signed

/// A view of a jar that signs on `add` and verifies on `get`.
/// The stored value is `base64(HMAC-SHA256(key, name || value)) || value`.
pub struct SignedJar<J> {
    parent: J,
    key: [u8; 32],
}

impl<J> SignedJar<J> {
    pub(crate) fn new(parent: J, key: &Key) -> Self {
        let mut k = [0u8; 32];
        k.copy_from_slice(key.signing());
        SignedJar { parent, key: k }
    }

    fn mac(&self, name: &str, value: &str) -> [u8; 32] {
        let mut m = HmacSha256::new(&self.key);
        m.update(name.as_bytes());
        m.update(value.as_bytes());
        m.finalize()
    }

    /// Sign `cookie` in place.
    pub fn sign_cookie(&self, cookie: &mut Cookie<'_>) {
        let tag = b64_encode(&self.mac(cookie.name(), &cookie.value));
        let v = format!("{tag}{}", cookie.value);
        cookie.set_value(v);
    }

    /// Verify a signed cookie and return it with the plain value.
    pub fn verify(&self, mut cookie: Cookie<'static>) -> Option<Cookie<'static>> {
        let raw = cookie.value.clone();
        if raw.len() < SIGNED_LEN || !raw.is_char_boundary(SIGNED_LEN) {
            return None;
        }
        let (tag, value) = raw.split_at(SIGNED_LEN);
        let tag = b64_decode(tag)?;
        if !ct_eq(&tag, &self.mac(cookie.name(), value)) {
            return None;
        }
        cookie.set_value(value.to_string());
        Some(cookie)
    }
}

impl<J: Borrow<CookieJar>> SignedJar<J> {
    pub fn get(&self, name: &str) -> Option<Cookie<'static>> {
        self.parent.borrow().get(name).cloned().and_then(|c| self.verify(c))
    }
}

impl<J: BorrowMut<CookieJar>> SignedJar<J> {
    pub fn add<C: Into<Cookie<'static>>>(&mut self, cookie: C) {
        let mut c = cookie.into();
        self.sign_cookie(&mut c);
        self.parent.borrow_mut().add(c);
    }
    pub fn add_original<C: Into<Cookie<'static>>>(&mut self, cookie: C) {
        let mut c = cookie.into();
        self.sign_cookie(&mut c);
        self.parent.borrow_mut().add_original(c);
    }
    pub fn remove<C: Into<Cookie<'static>>>(&mut self, cookie: C) {
        self.parent.borrow_mut().remove(cookie);
    }
}

// ---------------------------------------------------------------- private

/// A view of a jar that encrypts and authenticates values.
/// The stored value is `base64(nonce(12) || ciphertext || tag(16))`, with the
/// cookie name as associated data. The nonce is read from the OS CSPRNG for
/// every cookie (no per-process counter or cached RNG state), so forked
/// processes cannot reuse nonces (cf. RUSTSEC-2026-0594).
pub struct PrivateJar<J> {
    parent: J,
    key: [u8; 32],
}

impl<J> PrivateJar<J> {
    pub(crate) fn new(parent: J, key: &Key) -> Self {
        let mut k = [0u8; 32];
        k.copy_from_slice(key.encryption());
        PrivateJar { parent, key: k }
    }

    pub fn encrypt_cookie(&self, cookie: &mut Cookie<'_>) {
        let mut nonce = [0u8; NONCE_LEN];
        os_random(&mut nonce);
        let sealed = aead_seal(&self.key, &nonce, cookie.name().as_bytes(), cookie.value.as_bytes());
        let mut buf = nonce.to_vec();
        buf.extend_from_slice(&sealed);
        cookie.set_value(b64_encode(&buf));
    }

    pub fn decrypt(&self, mut cookie: Cookie<'static>) -> Option<Cookie<'static>> {
        let data = b64_decode(&cookie.value)?;
        if data.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&data[..NONCE_LEN]);
        let plain = aead_open(&self.key, &nonce, cookie.name().as_bytes(), &data[NONCE_LEN..])?;
        cookie.set_value(String::from_utf8(plain).ok()?);
        Some(cookie)
    }
}

impl<J: Borrow<CookieJar>> PrivateJar<J> {
    pub fn get(&self, name: &str) -> Option<Cookie<'static>> {
        self.parent.borrow().get(name).cloned().and_then(|c| self.decrypt(c))
    }
}

impl<J: BorrowMut<CookieJar>> PrivateJar<J> {
    pub fn add<C: Into<Cookie<'static>>>(&mut self, cookie: C) {
        let mut c = cookie.into();
        self.encrypt_cookie(&mut c);
        self.parent.borrow_mut().add(c);
    }
    pub fn add_original<C: Into<Cookie<'static>>>(&mut self, cookie: C) {
        let mut c = cookie.into();
        self.encrypt_cookie(&mut c);
        self.parent.borrow_mut().add_original(c);
    }
    pub fn remove<C: Into<Cookie<'static>>>(&mut self, cookie: C) {
        self.parent.borrow_mut().remove(cookie);
    }
}
