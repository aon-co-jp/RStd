//! scrypt (RFC 7914), only to read PKCS#8 key files encrypted with
//! `openssl pkcs8 -scrypt`. Memory use is 128 * r * N bytes; callers cap it.

use crate::{pbkdf2, Pbkdf2Prf};

fn salsa20_8(b: &mut [u32; 16]) {
    let mut x = *b;
    for _ in 0..4 {
        macro_rules! qr {
            ($a:expr, $b:expr, $c:expr, $d:expr) => {
                x[$b] ^= x[$a].wrapping_add(x[$d]).rotate_left(7);
                x[$c] ^= x[$b].wrapping_add(x[$a]).rotate_left(9);
                x[$d] ^= x[$c].wrapping_add(x[$b]).rotate_left(13);
                x[$a] ^= x[$d].wrapping_add(x[$c]).rotate_left(18);
            };
        }
        // columns
        qr!(0, 4, 8, 12);
        qr!(5, 9, 13, 1);
        qr!(10, 14, 2, 6);
        qr!(15, 3, 7, 11);
        // rows
        qr!(0, 1, 2, 3);
        qr!(5, 6, 7, 4);
        qr!(10, 11, 8, 9);
        qr!(15, 12, 13, 14);
    }
    for i in 0..16 {
        b[i] = b[i].wrapping_add(x[i]);
    }
}

/// BlockMix with Salsa20/8 over 2r 64-byte blocks.
fn block_mix(input: &[u32], out: &mut [u32], r: usize) {
    let mut x = [0u32; 16];
    x.copy_from_slice(&input[(2 * r - 1) * 16..]);
    for i in 0..2 * r {
        for k in 0..16 {
            x[k] ^= input[i * 16 + k];
        }
        salsa20_8(&mut x);
        // even blocks first, then odd
        let dst = if i % 2 == 0 { i / 2 } else { r + i / 2 };
        out[dst * 16..dst * 16 + 16].copy_from_slice(&x);
    }
}

fn ro_mix(b: &mut [u8], r: usize, n: usize) {
    let words = 32 * r;
    let mut x: Vec<u32> = b.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    let mut v = vec![0u32; words * n];
    let mut y = vec![0u32; words];
    for i in 0..n {
        v[i * words..(i + 1) * words].copy_from_slice(&x);
        block_mix(&x, &mut y, r);
        std::mem::swap(&mut x, &mut y);
    }
    for _ in 0..n {
        let j = (x[(2 * r - 1) * 16] as usize) & (n - 1);
        for k in 0..words {
            x[k] ^= v[j * words + k];
        }
        block_mix(&x, &mut y, r);
        std::mem::swap(&mut x, &mut y);
    }
    for (c, w) in b.chunks_mut(4).zip(x.iter()) {
        c.copy_from_slice(&w.to_le_bytes());
    }
}

/// scrypt(P, S, N, r, p) into `out`. Returns `None` if N is not a power of
/// two greater than 1, r or p is zero, or the work would use more than
/// `max_mem` bytes.
pub fn scrypt(pass: &[u8], salt: &[u8], n: u64, r: u32, p: u32, max_mem: usize, out: &mut [u8]) -> Option<()> {
    if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 {
        return None;
    }
    let (n, r, p) = (n as usize, r as usize, p as usize);
    let mem = 128usize.checked_mul(r)?.checked_mul(n)?;
    if mem > max_mem || p > 64 {
        return None;
    }
    let mut b = vec![0u8; p * 128 * r];
    pbkdf2(Pbkdf2Prf::HmacSha256, pass, salt, 1, &mut b);
    for chunk in b.chunks_mut(128 * r) {
        ro_mix(chunk, r, n);
    }
    pbkdf2(Pbkdf2Prf::HmacSha256, pass, &b, 1, out);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    #[test]
    fn rfc7914_vectors() {
        let mut o = [0u8; 64];
        scrypt(b"", b"", 16, 1, 1, 1 << 30, &mut o).unwrap();
        assert_eq!(hex(&o), "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906");
        scrypt(b"password", b"NaCl", 1024, 8, 16, 1 << 30, &mut o).unwrap();
        assert_eq!(hex(&o), "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640");
        assert!(scrypt(b"x", b"y", 1 << 20, 8, 1, 1 << 20, &mut o).is_none(), "memory cap");
    }
}
