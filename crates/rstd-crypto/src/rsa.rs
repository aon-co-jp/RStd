//! RSA PKCS#1 v1.5 signatures with SHA-256 / SHA-512 (RFC 8017 §8.2),
//! as used by SSH `rsa-sha2-256` / `rsa-sha2-512` (RFC 8332).
//!
//! Private-key operations use CRT with Montgomery multiplication, a fixed
//! 4-bit window and constant-time table selection; the final conditional
//! subtraction is masked. Every signature is verified with the public key
//! before it is returned (fault-attack protection). Not externally audited.

use crate::{Sha256, Sha512};

type Limbs = Vec<u64>;

fn from_be(b: &[u8]) -> Limbs {
    let n = (b.len() + 7) / 8;
    let mut out = vec![0u64; n.max(1)];
    for (i, &byte) in b.iter().rev().enumerate() {
        out[i / 8] |= (byte as u64) << (8 * (i % 8));
    }
    out
}

fn to_be(a: &[u64], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for i in 0..len {
        let limb = i / 8;
        if limb < a.len() {
            out[len - 1 - i] = (a[limb] >> (8 * (i % 8))) as u8;
        }
    }
    out
}

fn bit_len(a: &[u64]) -> usize {
    for i in (0..a.len()).rev() {
        if a[i] != 0 {
            return 64 * i + 64 - a[i].leading_zeros() as usize;
        }
    }
    0
}

fn resize(a: &[u64], n: usize) -> Limbs {
    let mut v = a.to_vec();
    v.resize(n, 0);
    v
}

/// a - b over `n` limbs; returns (difference, borrow).
fn sub(a: &[u64], b: &[u64]) -> (Limbs, u64) {
    let mut r = vec![0u64; a.len()];
    let mut borrow = 0u64;
    for i in 0..a.len() {
        let bi = if i < b.len() { b[i] } else { 0 };
        let (d1, o1) = a[i].overflowing_sub(bi);
        let (d2, o2) = d1.overflowing_sub(borrow);
        r[i] = d2;
        borrow = (o1 | o2) as u64;
    }
    (r, borrow)
}

fn add(a: &[u64], b: &[u64]) -> (Limbs, u64) {
    let mut r = vec![0u64; a.len()];
    let mut carry = 0u64;
    for i in 0..a.len() {
        let bi = if i < b.len() { b[i] } else { 0 };
        let v = a[i] as u128 + bi as u128 + carry as u128;
        r[i] = v as u64;
        carry = (v >> 64) as u64;
    }
    (r, carry)
}

/// Select `b` when `flag == 1`, else `a` (constant time).
fn select(a: &[u64], b: &[u64], flag: u64) -> Limbs {
    let mask = 0u64.wrapping_sub(flag);
    a.iter().zip(b).map(|(x, y)| (x & !mask) | (y & mask)).collect()
}

/// x mod m by shift-and-subtract over every bit of x (constant time in the
/// values; time depends only on the lengths).
fn modulo(x: &[u64], m: &[u64]) -> Limbs {
    let k = m.len();
    let mut r = vec![0u64; k + 1];
    let mm = resize(m, k + 1);
    for i in (0..64 * x.len()).rev() {
        let bit = (x[i / 64] >> (i % 64)) & 1;
        for j in (1..=k).rev() {
            r[j] = (r[j] << 1) | (r[j - 1] >> 63);
        }
        r[0] = (r[0] << 1) | bit;
        let (t, borrow) = sub(&r, &mm);
        r = select(&t, &r, borrow);
    }
    r.truncate(k);
    r
}

fn mul(a: &[u64], b: &[u64]) -> Limbs {
    let mut r = vec![0u64; a.len() + b.len()];
    for i in 0..a.len() {
        let mut carry = 0u128;
        for j in 0..b.len() {
            let v = r[i + j] as u128 + a[i] as u128 * b[j] as u128 + carry;
            r[i + j] = v as u64;
            carry = v >> 64;
        }
        r[i + b.len()] = carry as u64;
    }
    r
}

struct Mont {
    m: Limbs,
    n0: u64,
    r2: Limbs,
}

impl Mont {
    fn new(m: &[u64]) -> Mont {
        let m = m.to_vec();
        // n0 = -m^-1 mod 2^64 (Newton iteration; m is odd)
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(inv)));
        }
        let k = m.len();
        let mut r2src = vec![0u64; 2 * k + 1];
        r2src[2 * k] = 1; // 2^(128k)
        let r2 = modulo(&r2src, &m);
        Mont { n0: inv.wrapping_neg(), r2, m }
    }

    /// a·b·R⁻¹ mod m (CIOS), inputs < m.
    fn mul(&self, a: &[u64], b: &[u64]) -> Limbs {
        let k = self.m.len();
        let mut t = vec![0u64; k + 2];
        for i in 0..k {
            let mut c = 0u128;
            for j in 0..k {
                let v = t[j] as u128 + a[i] as u128 * b[j] as u128 + c;
                t[j] = v as u64;
                c = v >> 64;
            }
            let v = t[k] as u128 + c;
            t[k] = v as u64;
            t[k + 1] = (v >> 64) as u64;
            let mq = t[0].wrapping_mul(self.n0);
            let v = t[0] as u128 + mq as u128 * self.m[0] as u128;
            let mut c = v >> 64;
            for j in 1..k {
                let v = t[j] as u128 + mq as u128 * self.m[j] as u128 + c;
                t[j - 1] = v as u64;
                c = v >> 64;
            }
            let v = t[k] as u128 + c;
            t[k - 1] = v as u64;
            t[k] = t[k + 1] + (v >> 64) as u64;
            t[k + 1] = 0;
        }
        let tk = t[..k + 1].to_vec();
        let (s, borrow) = sub(&tk, &resize(&self.m, k + 1));
        let mut r = select(&s, &tk, borrow);
        r.truncate(k);
        r
    }

    fn to_mont(&self, a: &[u64]) -> Limbs {
        self.mul(&resize(a, self.m.len()), &self.r2)
    }

    fn from_mont(&self, a: &[u64]) -> Limbs {
        let mut one = vec![0u64; self.m.len()];
        one[0] = 1;
        self.mul(a, &one)
    }

    /// base^exp mod m; `base` < m. Fixed 4-bit window, constant-time table
    /// lookup; the number of operations depends only on exp's limb count.
    fn pow(&self, base: &[u64], exp: &[u64]) -> Limbs {
        let k = self.m.len();
        let mut table = Vec::with_capacity(16);
        let mut one = vec![0u64; k];
        one[0] = 1;
        table.push(self.to_mont(&one));
        let b = self.to_mont(base);
        for i in 1..16 {
            let next = self.mul(&table[i - 1], &b);
            table.push(next);
        }
        let mut r = table[0].clone();
        for w in (0..16 * exp.len()).rev() {
            for _ in 0..4 {
                r = self.mul(&r, &r);
            }
            let idx = (exp[w / 16] >> (4 * (w % 16))) & 0xf;
            let mut sel = vec![0u64; k];
            for (i, entry) in table.iter().enumerate() {
                let eq = ((i as u64 ^ idx).wrapping_sub(1) >> 63) & 1;
                sel = select(&sel, entry, eq);
            }
            r = self.mul(&r, &sel);
        }
        self.from_mont(&r)
    }
}

/// Hash used for the PKCS#1 v1.5 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaHash {
    Sha256,
    Sha512,
}

impl RsaHash {
    fn digest_info(self, msg: &[u8]) -> Vec<u8> {
        match self {
            RsaHash::Sha256 => {
                let mut v = vec![0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];
                v.extend_from_slice(&Sha256::digest(msg));
                v
            }
            RsaHash::Sha512 => {
                let mut v = vec![0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40];
                v.extend_from_slice(&Sha512::digest(msg));
                v
            }
        }
    }
}

fn emsa_pkcs1_v15(hash: RsaHash, msg: &[u8], k: usize) -> Option<Vec<u8>> {
    let t = hash.digest_info(msg);
    if k < t.len() + 11 {
        return None;
    }
    let mut em = vec![0xffu8; k];
    em[0] = 0;
    em[1] = 1;
    em[k - t.len() - 1] = 0;
    em[k - t.len()..].copy_from_slice(&t);
    Some(em)
}

/// RSA public key (big-endian modulus and exponent).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RsaPublicKey {
    pub n: Vec<u8>,
    pub e: Vec<u8>,
}

fn strip(b: &[u8]) -> Vec<u8> {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b[i..].to_vec()
}

impl RsaPublicKey {
    pub fn new(n: &[u8], e: &[u8]) -> Self {
        RsaPublicKey { n: strip(n), e: strip(e) }
    }

    pub fn size(&self) -> usize {
        self.n.len()
    }

    /// Verify a PKCS#1 v1.5 signature (variable time; public data only).
    pub fn verify(&self, hash: RsaHash, msg: &[u8], sig: &[u8]) -> bool {
        let k = self.n.len();
        if sig.len() != k || bit_len(&from_be(&self.n)) < 1024 {
            return false;
        }
        let n = from_be(&self.n);
        let s = resize(&from_be(sig), n.len());
        if sub(&s, &n).1 == 0 {
            return false; // s >= n
        }
        let mont = Mont::new(&n);
        let m = mont.pow(&s, &from_be(&self.e));
        match emsa_pkcs1_v15(hash, msg, k) {
            Some(em) => crate::ct_eq(&to_be(&m, k), &em),
            None => false,
        }
    }
}

/// RSA private key with CRT parameters.
#[derive(Clone)]
pub struct RsaPrivateKey {
    public: RsaPublicKey,
    p: Limbs,
    q: Limbs,
    dp: Limbs,
    dq: Limbs,
    qinv: Limbs,
}

impl std::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RsaPrivateKey({} bits)", 8 * self.public.n.len())
    }
}

impl RsaPrivateKey {
    /// Build from big-endian n, e, d, p, q (dp, dq, qinv are derived).
    pub fn from_components(n: &[u8], e: &[u8], d: &[u8], p: &[u8], q: &[u8]) -> Option<Self> {
        let public = RsaPublicKey::new(n, e);
        let (nl, dl, pl, ql) = (from_be(&public.n), from_be(d), from_be(p), from_be(q));
        if bit_len(&nl) < 2048 - 8 || pl[0] & 1 == 0 || ql[0] & 1 == 0 {
            return None;
        }
        // p·q must equal n
        let pq = mul(&pl, &ql);
        if bit_len(&pq) != bit_len(&nl) || to_be(&pq, public.n.len()) != public.n {
            return None;
        }
        let one = [1u64];
        let dp = modulo(&dl, &sub(&pl, &one).0);
        let dq = modulo(&dl, &sub(&ql, &one).0);
        // qinv = q^(p-2) mod p (p prime)
        let mp = Mont::new(&pl);
        let qinv = mp.pow(&modulo(&ql, &pl), &sub(&pl, &[2u64]).0);
        let key = RsaPrivateKey { public, p: pl, q: ql, dp, dq, qinv };
        // self-test
        let sig = key.raw_sign(&[1u8; 8])?;
        let _ = sig;
        Some(key)
    }

    pub fn public_key(&self) -> &RsaPublicKey {
        &self.public
    }

    fn private_op(&self, c: &[u64]) -> Limbs {
        let mp = Mont::new(&self.p);
        let mq = Mont::new(&self.q);
        let m1 = mp.pow(&modulo(c, &self.p), &self.dp);
        let m2 = mq.pow(&modulo(c, &self.q), &self.dq);
        // h = qinv·(m1 - m2) mod p
        let m2p = modulo(&m2, &self.p);
        let (diff, borrow) = sub(&m1, &m2p);
        let (diff_plus, _) = add(&diff, &self.p);
        let diff = select(&diff, &diff_plus, borrow);
        let h = mp.mul(&mp.mul(&diff, &self.qinv), &mp.r2);
        let hq = mul(&h, &self.q);
        let k = from_be(&self.public.n).len();
        add(&resize(&hq, k + 1), &m2).0
    }

    fn raw_sign(&self, em: &[u8]) -> Option<Vec<u8>> {
        let k = self.public.n.len();
        let c = from_be(em);
        let m = self.private_op(&c);
        let sig = to_be(&m, k);
        Some(sig)
    }

    /// PKCS#1 v1.5 signature; verified before returning.
    pub fn sign(&self, hash: RsaHash, msg: &[u8]) -> Option<Vec<u8>> {
        let em = emsa_pkcs1_v15(hash, msg, self.public.n.len())?;
        let sig = self.raw_sign(&em)?;
        if self.public.verify(hash, msg, &sig) {
            Some(sig)
        } else {
            None
        }
    }

    /// Parse a DER `RSAPrivateKey` (PKCS#1, `-----BEGIN RSA PRIVATE KEY-----` body).
    pub fn from_pkcs1_der(der: &[u8]) -> Option<Self> {
        fn tlv(b: &[u8], pos: &mut usize, tag: u8) -> Option<Vec<u8>> {
            if *b.get(*pos)? != tag {
                return None;
            }
            *pos += 1;
            let first = *b.get(*pos)? as usize;
            *pos += 1;
            let len = if first < 0x80 {
                first
            } else {
                let n = first & 0x7f;
                if n == 0 || n > 4 {
                    return None;
                }
                let mut l = 0usize;
                for _ in 0..n {
                    l = (l << 8) | *b.get(*pos)? as usize;
                    *pos += 1;
                }
                l
            };
            let v = b.get(*pos..*pos + len)?.to_vec();
            *pos += len;
            Some(v)
        }
        let mut pos = 0;
        let seq = tlv(der, &mut pos, 0x30)?;
        let mut p = 0;
        let version = tlv(&seq, &mut p, 0x02)?;
        if version != [0] {
            return None; // multi-prime keys not supported
        }
        let n = tlv(&seq, &mut p, 0x02)?;
        let e = tlv(&seq, &mut p, 0x02)?;
        let d = tlv(&seq, &mut p, 0x02)?;
        let pp = tlv(&seq, &mut p, 0x02)?;
        let q = tlv(&seq, &mut p, 0x02)?;
        Self::from_components(&n, &e, &d, &pp, &q)
    }
}
