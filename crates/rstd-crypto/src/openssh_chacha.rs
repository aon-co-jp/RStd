//! `chacha20-poly1305@openssh.com` (OpenSSH PROTOCOL.chacha20poly1305).
//!
//! The 64-byte key is split into K_2 (first 32 bytes: payload and Poly1305
//! key) and K_1 (last 32 bytes: the 4-byte packet length). The nonce is the
//! packet sequence number as a 64-bit big-endian integer in the original
//! (64-bit counter / 64-bit nonce) ChaCha20 layout, which equals the
//! RFC 8439 block function with nonce = 0u32 || seqnr_be and the low counter
//! word — so it reuses the RFC 8439-verified `chacha20_block`.

use crate::{chacha20_xor, chacha20_block, ct_eq, Poly1305};

pub struct OpenSshChaCha {
    k_main: [u8; 32],
    k_len: [u8; 32],
}

fn nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

impl OpenSshChaCha {
    pub fn new(key: &[u8; 64]) -> Self {
        let mut k_main = [0u8; 32];
        let mut k_len = [0u8; 32];
        k_main.copy_from_slice(&key[..32]);
        k_len.copy_from_slice(&key[32..]);
        OpenSshChaCha { k_main, k_len }
    }

    fn tag(&self, seq: u64, data: &[u8]) -> [u8; 16] {
        let b0 = chacha20_block(&self.k_main, 0, &nonce(seq));
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&b0[..32]);
        let mut p = Poly1305::new(&pk);
        p.update(data);
        p.finalize()
    }

    /// Encrypt a packet whose first 4 bytes are the big-endian length.
    /// Returns enc(length) || enc(rest) || tag.
    pub fn seal(&self, seq: u64, packet: &[u8]) -> Vec<u8> {
        assert!(packet.len() >= 4);
        let mut out = packet.to_vec();
        chacha20_xor(&self.k_len, 0, &nonce(seq), &mut out[..4]);
        chacha20_xor(&self.k_main, 1, &nonce(seq), &mut out[4..]);
        let t = self.tag(seq, &out);
        out.extend_from_slice(&t);
        out
    }

    /// Decrypt only the 4-byte length field (needed before the full packet
    /// has arrived). The caller must still authenticate with `open`.
    pub fn decrypt_length(&self, seq: u64, enc_len: &[u8; 4]) -> u32 {
        let mut b = *enc_len;
        chacha20_xor(&self.k_len, 0, &nonce(seq), &mut b);
        u32::from_be_bytes(b)
    }

    /// Verify the tag (constant time) then decrypt; returns length || payload.
    pub fn open(&self, seq: u64, sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < 4 + 16 {
            return None;
        }
        let (body, tag) = sealed.split_at(sealed.len() - 16);
        if !ct_eq(&self.tag(seq, body), tag) {
            return None;
        }
        let mut out = body.to_vec();
        chacha20_xor(&self.k_len, 0, &nonce(seq), &mut out[..4]);
        chacha20_xor(&self.k_main, 1, &nonce(seq), &mut out[4..]);
        Some(out)
    }

    /// Open data sealed with no length prefix (aadlen 0, sequence number 0),
    /// as OpenSSH uses this cipher for `openssh-key-v1` private key files.
    pub fn open_no_length(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < 16 {
            return None;
        }
        let (body, tag) = sealed.split_at(sealed.len() - 16);
        if !ct_eq(&self.tag(0, body), tag) {
            return None;
        }
        let mut out = body.to_vec();
        chacha20_xor(&self.k_main, 1, &nonce(0), &mut out);
        Some(out)
    }
}