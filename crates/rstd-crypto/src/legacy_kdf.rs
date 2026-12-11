//! Key derivation used by encrypted PEM / PKCS#8 private key files:
//! MD5 (RFC 1321) for OpenSSL's legacy `EVP_BytesToKey`, and PBKDF2
//! (RFC 8018) with HMAC-SHA256 or HMAC-SHA1. MD5 is broken for
//! collisions; it is here only to read old key files.

use crate::{HmacSha256, Sha1};

/// MD5 digest (RFC 1321).
pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11,
        16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    // K[i] = floor(|sin(i + 1)| * 2^32)
    let k: Vec<u32> = (0..64).map(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32).collect();
    let mut st = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_le_bytes());
    for block in msg.chunks(64) {
        let m: Vec<u32> = block.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        let [mut a, mut b, mut c, mut d] = st;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let t = d;
            d = c;
            c = b;
            b = b.wrapping_add(a.wrapping_add(f).wrapping_add(k[i]).wrapping_add(m[g]).rotate_left(S[i]));
            a = t;
        }
        st = [st[0].wrapping_add(a), st[1].wrapping_add(b), st[2].wrapping_add(c), st[3].wrapping_add(d)];
    }
    let mut out = [0u8; 16];
    for (i, w) in st.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// OpenSSL `EVP_BytesToKey(MD5, count = 1)` as used by `Proc-Type: 4,ENCRYPTED`
/// PEM files (salt = first 8 bytes of the IV).
pub fn evp_bytes_to_key_md5(pass: &[u8], salt: &[u8], out: &mut [u8]) {
    let mut prev: Vec<u8> = Vec::new();
    let mut pos = 0;
    while pos < out.len() {
        let mut input = prev.clone();
        input.extend_from_slice(pass);
        input.extend_from_slice(salt);
        let d = md5(&input);
        let n = (out.len() - pos).min(16);
        out[pos..pos + n].copy_from_slice(&d[..n]);
        pos += n;
        prev = d.to_vec();
    }
}

/// HMAC-SHA1 (RFC 2104). Only for formats that require it, such as
/// hashed OpenSSH known_hosts entries and PBKDF2-HMAC-SHA1.
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha1::new();
        h.update(key);
        k[..20].copy_from_slice(&h.finalize());
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha1::new();
    inner.update(&k.map(|b| b ^ 0x36));
    inner.update(data);
    let ih = inner.finalize();
    let mut outer = Sha1::new();
    outer.update(&k.map(|b| b ^ 0x5c));
    outer.update(&ih);
    outer.finalize()
}

/// PBKDF1 (RFC 8018 section 5.1) with MD5 or SHA-1, for PBES1 key files.
pub fn pbkdf1(sha1: bool, pass: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    let h = |d: &[u8]| -> Vec<u8> {
        if sha1 {
            let mut s = Sha1::new();
            s.update(d);
            s.finalize().to_vec()
        } else {
            md5(d).to_vec()
        }
    };
    let mut t = h(&[pass, salt].concat());
    for _ in 1..iterations {
        t = h(&t);
    }
    t
}

/// PKCS#12 key derivation (RFC 7292 appendix B.2) with SHA-1. `id` is 1
/// for key material, 2 for an IV. The password is encoded as a big-endian
/// UTF-16 string with a terminating zero, as the RFC requires.
pub fn pkcs12_kdf_sha1(pass: &str, salt: &[u8], iterations: u32, id: u8, out: &mut [u8]) {
    const V: usize = 64;
    let mut p: Vec<u8> = pass.encode_utf16().flat_map(|c| c.to_be_bytes()).collect();
    p.extend_from_slice(&[0, 0]);
    let fill = |src: &[u8]| -> Vec<u8> {
        if src.is_empty() {
            return Vec::new();
        }
        let n = V * src.len().div_ceil(V);
        (0..n).map(|i| src[i % src.len()]).collect()
    };
    let mut i_buf = fill(salt);
    i_buf.extend(fill(&p));
    let d = [id; V];
    let mut pos = 0;
    while pos < out.len() {
        let mut s = Sha1::new();
        s.update(&d);
        s.update(&i_buf);
        let mut a = s.finalize();
        for _ in 1..iterations {
            let mut s = Sha1::new();
            s.update(&a);
            a = s.finalize();
        }
        let n = (out.len() - pos).min(20);
        out[pos..pos + n].copy_from_slice(&a[..n]);
        pos += n;
        if pos >= out.len() {
            break;
        }
        // I_j = (I_j + B + 1) mod 2^(8v) for each v-byte block of I.
        let b: Vec<u8> = (0..V).map(|k| a[k % 20]).collect();
        for chunk in i_buf.chunks_mut(V) {
            let mut carry = 1u16;
            for k in (0..V).rev() {
                let v = chunk[k] as u16 + b[k] as u16 + carry;
                chunk[k] = v as u8;
                carry = v >> 8;
            }
        }
    }
}

/// PRF for [`pbkdf2`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pbkdf2Prf {
    HmacSha1,
    HmacSha256,
}

/// PBKDF2 (RFC 8018 section 5.2).
pub fn pbkdf2(prf: Pbkdf2Prf, pass: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mac = |data: &[u8]| -> Vec<u8> {
        match prf {
            Pbkdf2Prf::HmacSha1 => hmac_sha1(pass, data).to_vec(),
            Pbkdf2Prf::HmacSha256 => HmacSha256::mac(pass, data).to_vec(),
        }
    };
    let mut block = 1u32;
    let mut pos = 0;
    while pos < out.len() {
        let mut s = salt.to_vec();
        s.extend_from_slice(&block.to_be_bytes());
        let mut u = mac(&s);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = mac(&u);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        let n = (out.len() - pos).min(t.len());
        out[pos..pos + n].copy_from_slice(&t[..n]);
        pos += n;
        block += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    #[test]
    fn md5_rfc1321() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(&md5(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890")), "57edf4a22be3c955ac49da2e2107b67a");
    }
    #[test]
    fn hmac_sha1_rfc2202() {
        assert_eq!(hex(&hmac_sha1(&[0x0b; 20], b"Hi There")), "b617318655057264e28bc0b6fb378c8ef146be00");
        assert_eq!(hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    }
    #[test]
    fn pbkdf2_vectors() {
        // RFC 6070 (SHA-1) and RFC 7914 section 11 (SHA-256)
        let mut o = [0u8; 20];
        pbkdf2(Pbkdf2Prf::HmacSha1, b"password", b"salt", 4096, &mut o);
        assert_eq!(hex(&o), "4b007901b765489abead49d926f721d065a429c1");
        let mut o = [0u8; 64];
        pbkdf2(Pbkdf2Prf::HmacSha256, b"passwd", b"salt", 1, &mut o);
        assert_eq!(hex(&o), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783");
    }
}
