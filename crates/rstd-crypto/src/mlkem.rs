//! ML-KEM-768 (FIPS 203), written from the specification.
//!
//! Secret-dependent arithmetic avoids division and branches: reductions use
//! multiply-and-shift (Barrett) and the implicit-rejection choice in
//! decapsulation is a constant-time select (see KyberSlash, TCHES 2025).
//! Not externally audited.

use crate::sha3::{sha3_256, sha3_512, shake128, shake256};

const N: usize = 256;
const Q: u32 = 3329;
const K: usize = 3;
const ETA1: usize = 2;
const ETA2: usize = 2;
const DU: u32 = 10;
const DV: u32 = 4;

/// Encapsulation (public) key length.
pub const MLKEM768_EK_LEN: usize = 384 * K + 32; // 1184
/// Decapsulation (private) key length.
pub const MLKEM768_DK_LEN: usize = 768 * K + 96; // 2400
/// Ciphertext length.
pub const MLKEM768_CT_LEN: usize = 32 * (DU as usize * K + DV as usize); // 1088

type Poly = [u32; N];

/// x mod q for x < 2^28, without division.
#[inline]
fn modq(x: u32) -> u32 {
    const M: u64 = (1u64 << 40) / Q as u64 + 1;
    let quot = ((x as u64 * M) >> 40) as u32;
    let r = x - quot * Q; // exact for x < 2^28
    // r < 2q is impossible here, but keep a branch-free final subtract anyway.
    let t = r.wrapping_sub(Q);
    let mask = 0u32.wrapping_sub(t >> 31); // all ones if r < q
    (r & mask) | (t & !mask)
}

fn bitrev7(i: u32) -> u32 {
    (i as u8).reverse_bits() as u32 >> 1
}

fn pow17(e: u32) -> u32 {
    let mut r = 1;
    for _ in 0..e {
        r = modq(r * 17);
    }
    r
}

struct Tables {
    zetas: [u32; 128],
    gammas: [u32; 128],
}

fn tables() -> &'static Tables {
    use std::sync::OnceLock;
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut zetas = [0; 128];
        let mut gammas = [0; 128];
        for i in 0..128 {
            zetas[i] = pow17(bitrev7(i as u32));
            gammas[i] = pow17(2 * bitrev7(i as u32) + 1);
        }
        Tables { zetas, gammas }
    })
}

fn ntt(f: &mut Poly) {
    let z = &tables().zetas;
    let mut i = 1;
    let mut len = 128;
    while len >= 2 {
        let mut start = 0;
        while start < N {
            let zeta = z[i];
            i += 1;
            for j in start..start + len {
                let t = modq(zeta * f[j + len]);
                f[j + len] = modq(f[j] + Q - t);
                f[j] = modq(f[j] + t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

fn ntt_inv(f: &mut Poly) {
    let z = &tables().zetas;
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = z[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = modq(t + f[j + len]);
                f[j + len] = modq(zeta * modq(f[j + len] + Q - t));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = modq(*c * 3303);
    }
}

fn mul_ntt(a: &Poly, b: &Poly) -> Poly {
    let g = &tables().gammas;
    let mut c = [0u32; N];
    for i in 0..128 {
        let (a0, a1, b0, b1) = (a[2 * i], a[2 * i + 1], b[2 * i], b[2 * i + 1]);
        c[2 * i] = modq(modq(a0 * b0) + modq(modq(a1 * b1) * g[i]));
        c[2 * i + 1] = modq(modq(a0 * b1) + modq(a1 * b0));
    }
    c
}

fn add(a: &mut Poly, b: &Poly) {
    for i in 0..N {
        a[i] = modq(a[i] + b[i]);
    }
}

fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut x = shake128();
    x.update(rho);
    x.update(&[j, i]);
    let mut a = [0u32; N];
    let mut n = 0;
    let mut c = [0u8; 3];
    while n < N {
        x.squeeze(&mut c);
        let d1 = c[0] as u32 + 256 * (c[1] as u32 & 15);
        let d2 = (c[1] as u32 >> 4) + 16 * c[2] as u32;
        // Rejection sampling works on public data (rho), so branching is fine.
        if d1 < Q {
            a[n] = d1;
            n += 1;
        }
        if d2 < Q && n < N {
            a[n] = d2;
            n += 1;
        }
    }
    a
}

fn cbd(eta: usize, b: &[u8]) -> Poly {
    let bit = |k: usize| ((b[k / 8] >> (k % 8)) & 1) as u32;
    let mut f = [0u32; N];
    for i in 0..N {
        let mut x = 0;
        let mut y = 0;
        for j in 0..eta {
            x += bit(2 * i * eta + j);
            y += bit(2 * i * eta + eta + j);
        }
        f[i] = modq(x + Q - y);
    }
    f
}

fn prf(eta: usize, s: &[u8; 32], n: u8) -> Poly {
    let mut x = shake256();
    x.update(s);
    x.update(&[n]);
    let mut buf = vec![0u8; 64 * eta];
    x.squeeze(&mut buf);
    cbd(eta, &buf)
}

fn encode(d: u32, f: &Poly, out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut bits = 0;
    for &c in f {
        acc |= (c as u64) << bits;
        bits += d;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
}

fn decode(d: u32, b: &[u8]) -> Poly {
    let mut f = [0u32; N];
    let mut acc: u64 = 0;
    let mut bits = 0;
    let mut k = 0;
    let mask = (1u64 << d) - 1;
    for c in f.iter_mut() {
        while bits < d {
            acc |= (b[k] as u64) << bits;
            k += 1;
            bits += 8;
        }
        *c = (acc & mask) as u32;
        acc >>= d;
        bits -= d;
    }
    f
}

/// round(2^d / q * x) mod 2^d, by multiply-and-shift (no division).
fn compress(d: u32, x: u32) -> u32 {
    const M: u64 = (1u64 << 40) / Q as u64 + 1;
    let v = ((x as u64) << d) + (Q as u64 / 2);
    ((v * M) >> 40) as u32 & ((1 << d) - 1)
}

fn decompress(d: u32, y: u32) -> u32 {
    (y * Q + (1 << (d - 1))) >> d
}

fn matrix(rho: &[u8; 32]) -> Vec<Vec<Poly>> {
    (0..K).map(|i| (0..K).map(|j| sample_ntt(rho, j as u8, i as u8)).collect()).collect()
}

fn pke_keygen(d: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let g = sha3_512(&[d, &[K as u8]]);
    let rho: [u8; 32] = g[..32].try_into().unwrap();
    let sigma: [u8; 32] = g[32..].try_into().unwrap();
    let a = matrix(&rho);
    let mut n = 0u8;
    let mut s = Vec::new();
    for _ in 0..K {
        let mut p = prf(ETA1, &sigma, n);
        n += 1;
        ntt(&mut p);
        s.push(p);
    }
    let mut ek = Vec::with_capacity(MLKEM768_EK_LEN);
    let mut dk = Vec::with_capacity(384 * K);
    for i in 0..K {
        let mut e = prf(ETA1, &sigma, n + i as u8);
        ntt(&mut e);
        let mut t = e;
        for j in 0..K {
            add(&mut t, &mul_ntt(&a[i][j], &s[j]));
        }
        encode(12, &t, &mut ek);
    }
    ek.extend_from_slice(&rho);
    for p in &s {
        encode(12, p, &mut dk);
    }
    (ek, dk)
}

fn pke_encrypt(ek: &[u8], m: &[u8; 32], r: &[u8; 32]) -> Vec<u8> {
    let t: Vec<Poly> = (0..K).map(|i| decode(12, &ek[384 * i..384 * (i + 1)])).collect();
    let rho: [u8; 32] = ek[384 * K..].try_into().unwrap();
    let a = matrix(&rho);
    let mut n = 0u8;
    let mut y = Vec::new();
    for _ in 0..K {
        let mut p = prf(ETA1, r, n);
        n += 1;
        ntt(&mut p);
        y.push(p);
    }
    let mut c = Vec::with_capacity(MLKEM768_CT_LEN);
    for i in 0..K {
        let mut u = [0u32; N];
        for j in 0..K {
            add(&mut u, &mul_ntt(&a[j][i], &y[j]));
        }
        ntt_inv(&mut u);
        add(&mut u, &prf(ETA2, r, n));
        n += 1;
        for x in u.iter_mut() {
            *x = compress(DU, *x);
        }
        encode(DU, &u, &mut c);
    }
    let mut v = [0u32; N];
    for j in 0..K {
        add(&mut v, &mul_ntt(&t[j], &y[j]));
    }
    ntt_inv(&mut v);
    add(&mut v, &prf(ETA2, r, n));
    let mu = decode(1, m);
    for i in 0..N {
        v[i] = modq(v[i] + decompress(1, mu[i]));
        v[i] = compress(DV, v[i]);
    }
    encode(DV, &v, &mut c);
    c
}

fn pke_decrypt(dk: &[u8], c: &[u8]) -> [u8; 32] {
    let du = 32 * DU as usize;
    let mut w = decode(DV, &c[du * K..]);
    for x in w.iter_mut() {
        *x = decompress(DV, *x);
    }
    for i in 0..K {
        let mut u = decode(DU, &c[du * i..du * (i + 1)]);
        for x in u.iter_mut() {
            *x = decompress(DU, *x);
        }
        ntt(&mut u);
        let s = decode(12, &dk[384 * i..384 * (i + 1)]);
        let mut p = mul_ntt(&s, &u);
        ntt_inv(&mut p);
        for k in 0..N {
            w[k] = modq(w[k] + Q - p[k]);
        }
    }
    for x in w.iter_mut() {
        *x = compress(1, *x);
    }
    let mut m = Vec::with_capacity(32);
    encode(1, &w, &mut m);
    m.try_into().unwrap()
}

/// Derive a key pair from the 64-byte seed d || z (FIPS 203 KeyGen_internal).
/// Returns (encapsulation key, decapsulation key).
pub fn mlkem768_keygen_from_seed(d: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (ek, dk_pke) = pke_keygen(d);
    let mut dk = dk_pke;
    dk.extend_from_slice(&ek);
    dk.extend_from_slice(&sha3_256(&[&ek]));
    dk.extend_from_slice(z);
    (ek, dk)
}

/// Fresh key pair from the OS random generator.
pub fn mlkem768_keygen() -> (Vec<u8>, Vec<u8>) {
    let mut seed = [0u8; 64];
    crate::os_random(&mut seed);
    let d: [u8; 32] = seed[..32].try_into().unwrap();
    let z: [u8; 32] = seed[32..].try_into().unwrap();
    mlkem768_keygen_from_seed(&d, &z)
}

/// FIPS 203 §7.2 encapsulation key check: right length and every
/// coefficient already reduced mod q.
pub fn mlkem768_check_ek(ek: &[u8]) -> bool {
    if ek.len() != MLKEM768_EK_LEN {
        return false;
    }
    (0..K).all(|i| {
        // ByteDecode12 reduces mod q, so re-encoding matches only when every
        // coefficient is already below q.
        decode(12, &ek[384 * i..384 * (i + 1)]).iter().all(|&c| c < Q)
    })
}

/// Deterministic encapsulation with message `m` (for tests).
/// Returns (shared secret, ciphertext).
pub fn mlkem768_encaps_with(ek: &[u8], m: &[u8; 32]) -> Option<([u8; 32], Vec<u8>)> {
    if !mlkem768_check_ek(ek) {
        return None;
    }
    let g = sha3_512(&[m, &sha3_256(&[ek])]);
    let key: [u8; 32] = g[..32].try_into().unwrap();
    let r: [u8; 32] = g[32..].try_into().unwrap();
    Some((key, pke_encrypt(ek, m, &r)))
}

/// Encapsulate to `ek` with fresh randomness. `None` if `ek` fails the check.
pub fn mlkem768_encaps(ek: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
    let mut m = [0u8; 32];
    crate::os_random(&mut m);
    mlkem768_encaps_with(ek, &m)
}

/// Decapsulate. Wrong-length inputs give `None`; a tampered ciphertext gives
/// the implicit-rejection key, selected in constant time.
pub fn mlkem768_decaps(dk: &[u8], c: &[u8]) -> Option<[u8; 32]> {
    if dk.len() != MLKEM768_DK_LEN || c.len() != MLKEM768_CT_LEN {
        return None;
    }
    let dk_pke = &dk[..384 * K];
    let ek = &dk[384 * K..768 * K + 32];
    let h = &dk[768 * K + 32..768 * K + 64];
    let z = &dk[768 * K + 64..];
    // FIPS 203 §7.3 decapsulation key check (hash check).
    if sha3_256(&[ek]) != h {
        return None;
    }
    let m = pke_decrypt(dk_pke, c);
    let g = sha3_512(&[&m, h]);
    let mut key: [u8; 32] = g[..32].try_into().unwrap();
    let r: [u8; 32] = g[32..].try_into().unwrap();
    let mut kbar = [0u8; 32];
    let mut j = shake256();
    j.update(z);
    j.update(c);
    j.squeeze(&mut kbar);
    let c2 = pke_encrypt(ek, &m, &r);
    let mut diff = 0u8;
    for (a, b) in c.iter().zip(&c2) {
        diff |= a ^ b;
    }
    // mask = 0xff when the ciphertexts differ.
    let mask = 0u8.wrapping_sub(((diff as u16 + 0xff) >> 8) as u8);
    for i in 0..32 {
        key[i] = (key[i] & !mask) | (kbar[i] & mask);
    }
    Some(key)
}
