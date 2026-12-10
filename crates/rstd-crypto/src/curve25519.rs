//! Curve25519: X25519 (RFC 7748) and Ed25519 (RFC 8032).
//!
//! Field arithmetic uses 5×51-bit limbs; every operation on secret data is
//! branch-free and uses no secret-indexed memory (Montgomery ladder with
//! masked conditional swap for X25519, double-and-always-add with masked
//! conditional move for Ed25519). Exponentiations use public exponents only.

use crate::sha512::Sha512;

const M51: u64 = (1 << 51) - 1;

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Fe = Fe([0; 5]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    fn small(n: u64) -> Fe {
        Fe([n, 0, 0, 0, 0])
    }

    fn carry(mut a: [u64; 5]) -> Fe {
        for i in 0..4 {
            a[i + 1] += a[i] >> 51;
            a[i] &= M51;
        }
        a[0] += (a[4] >> 51) * 19;
        a[4] &= M51;
        a[1] += a[0] >> 51;
        a[0] &= M51;
        Fe(a)
    }

    fn add(&self, b: &Fe) -> Fe {
        let mut r = [0u64; 5];
        for i in 0..5 {
            r[i] = self.0[i] + b.0[i];
        }
        Fe::carry(r)
    }

    fn sub(&self, b: &Fe) -> Fe {
        // add 2p before subtracting so limbs never underflow
        const TWO_P: [u64; 5] = [0xFFFFFFFFFFFDA, 0xFFFFFFFFFFFFE, 0xFFFFFFFFFFFFE, 0xFFFFFFFFFFFFE, 0xFFFFFFFFFFFFE];
        let mut r = [0u64; 5];
        for i in 0..5 {
            r[i] = self.0[i] + TWO_P[i] - b.0[i];
        }
        Fe::carry(r)
    }

    fn neg(&self) -> Fe {
        Fe::ZERO.sub(self)
    }

    fn mul(&self, b: &Fe) -> Fe {
        let a = self.0.map(|x| x as u128);
        let b = b.0.map(|x| x as u128);
        let (b1, b2, b3, b4) = (b[1] * 19, b[2] * 19, b[3] * 19, b[4] * 19);
        let r0 = a[0] * b[0] + a[1] * b4 + a[2] * b3 + a[3] * b2 + a[4] * b1;
        let mut r1 = a[0] * b[1] + a[1] * b[0] + a[2] * b4 + a[3] * b3 + a[4] * b2;
        let mut r2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4 + a[4] * b3;
        let mut r3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4;
        let mut r4 = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];
        let m = M51 as u128;
        r1 += r0 >> 51;
        let o0 = r0 & m;
        r2 += r1 >> 51;
        let o1 = r1 & m;
        r3 += r2 >> 51;
        let o2 = r2 & m;
        r4 += r3 >> 51;
        let o3 = r3 & m;
        let c = r4 >> 51;
        let o4 = r4 & m;
        let o0 = o0 + c * 19;
        Fe::carry([o0 as u64, o1 as u64, o2 as u64, o3 as u64, o4 as u64])
    }

    fn sq(&self) -> Fe {
        self.mul(self)
    }

    fn mul_small(&self, k: u64) -> Fe {
        let mut r = [0u128; 5];
        for i in 0..5 {
            r[i] = self.0[i] as u128 * k as u128;
        }
        let m = M51 as u128;
        for i in 0..4 {
            r[i + 1] += r[i] >> 51;
            r[i] &= m;
        }
        r[0] += (r[4] >> 51) * 19;
        r[4] &= m;
        Fe::carry(r.map(|x| x as u64))
    }

    /// Exponentiation by a public little-endian exponent.
    fn pow(&self, exp_le: &[u8; 32]) -> Fe {
        let mut r = Fe::ONE;
        for i in (0..256).rev() {
            r = r.sq();
            if (exp_le[i / 8] >> (i % 8)) & 1 == 1 {
                r = r.mul(self);
            }
        }
        r
    }

    fn invert(&self) -> Fe {
        // p - 2 = 2^255 - 21
        let mut e = [0xffu8; 32];
        e[0] = 0xeb;
        e[31] = 0x7f;
        self.pow(&e)
    }

    fn from_bytes(b: &[u8; 32]) -> Fe {
        let w = |i: usize| {
            let mut x = [0u8; 8];
            x.copy_from_slice(&b[8 * i..8 * i + 8]);
            u64::from_le_bytes(x)
        };
        let (w0, w1, w2, w3) = (w(0), w(1), w(2), w(3));
        Fe([
            w0 & M51,
            ((w0 >> 51) | (w1 << 13)) & M51,
            ((w1 >> 38) | (w2 << 26)) & M51,
            ((w2 >> 25) | (w3 << 39)) & M51,
            (w3 >> 12) & M51,
        ])
    }

    fn to_bytes(&self) -> [u8; 32] {
        let mut a = Fe::carry(Fe::carry(self.0).0).0;
        // compute a mod p fully: q = 1 iff a >= p
        let mut q = (a[0] + 19) >> 51;
        q = (a[1] + q) >> 51;
        q = (a[2] + q) >> 51;
        q = (a[3] + q) >> 51;
        q = (a[4] + q) >> 51;
        a[0] += 19 * q;
        for i in 0..4 {
            a[i + 1] += a[i] >> 51;
            a[i] &= M51;
        }
        a[4] &= M51;
        let w = [
            a[0] | (a[1] << 51),
            (a[1] >> 13) | (a[2] << 38),
            (a[2] >> 26) | (a[3] << 25),
            (a[3] >> 39) | (a[4] << 12),
        ];
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[8 * i..8 * i + 8].copy_from_slice(&w[i].to_le_bytes());
        }
        out
    }

    fn ct_eq(&self, b: &Fe) -> bool {
        crate::ct_eq(&self.to_bytes(), &b.to_bytes())
    }

    fn is_negative(&self) -> u8 {
        self.to_bytes()[0] & 1
    }

    /// Swap `a` and `b` when `swap == 1`, without branching.
    fn cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
        let mask = 0u64.wrapping_sub(swap);
        for i in 0..5 {
            let t = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    }

    /// `a = b` when `flag == 1`, without branching.
    fn cmov(a: &mut Fe, b: &Fe, flag: u64) {
        let mask = 0u64.wrapping_sub(flag);
        for i in 0..5 {
            a.0[i] ^= mask & (a.0[i] ^ b.0[i]);
        }
    }
}

// ---------------------------------------------------------------- X25519

/// The X25519 base point u = 9.
pub const X25519_BASEPOINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// X25519 scalar multiplication (RFC 7748 §5).
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let mut ub = *u;
    ub[31] &= 127;
    let x1 = Fe::from_bytes(&ub);
    let (mut x2, mut z2, mut x3, mut z3) = (Fe::ONE, Fe::ZERO, x1, Fe::ONE);
    let mut swap = 0u64;
    for t in (0..255).rev() {
        let kt = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= kt;
        Fe::cswap(&mut x2, &mut x3, swap);
        Fe::cswap(&mut z2, &mut z3, swap);
        swap = kt;
        let a = x2.add(&z2);
        let aa = a.sq();
        let b = x2.sub(&z2);
        let bb = b.sq();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add(&cb).sq();
        z3 = x1.mul(&da.sub(&cb).sq());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add(&e.mul_small(121665)));
    }
    Fe::cswap(&mut x2, &mut x3, swap);
    Fe::cswap(&mut z2, &mut z3, swap);
    x2.mul(&z2.invert()).to_bytes()
}

/// Public key for an X25519 secret.
pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519(secret, &X25519_BASEPOINT)
}

/// Shared secret; `None` if the result is all-zero (low-order peer key,
/// RFC 7748 §6.1 / RFC 8731 require rejecting it).
pub fn x25519_shared(secret: &[u8; 32], peer: &[u8; 32]) -> Option<[u8; 32]> {
    let s = x25519(secret, peer);
    if crate::ct_eq(&s, &[0u8; 32]) {
        None
    } else {
        Some(s)
    }
}

// ---------------------------------------------------------------- Ed25519

#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

struct Consts {
    d2: Fe,
    d: Fe,
    sqrt_m1: Fe,
    base: Point,
}

fn consts() -> Consts {
    let d = Fe::small(121665).neg().mul(&Fe::small(121666).invert());
    // (p-1)/4 = 2^253 - 5
    let mut e = [0xffu8; 32];
    e[0] = 0xfb;
    e[31] = 0x1f;
    let sqrt_m1 = Fe::small(2).pow(&e);
    let by = Fe::small(4).mul(&Fe::small(5).invert()).to_bytes();
    let mut c = Consts { d2: d.add(&d), d, sqrt_m1, base: Point::IDENTITY };
    c.base = Point::decode(&by, &c).expect("base point");
    c
}

impl Point {
    const IDENTITY: Point = Point { x: Fe::ZERO, y: Fe::ONE, z: Fe::ONE, t: Fe::ZERO };

    // add-2008-hwcd-3 (complete for a = -1); also used for doubling.
    fn add(&self, o: &Point, c: &Consts) -> Point {
        let a = self.y.sub(&self.x).mul(&o.y.sub(&o.x));
        let b = self.y.add(&self.x).mul(&o.y.add(&o.x));
        let cc = self.t.mul(&c.d2).mul(&o.t);
        let d = self.z.add(&self.z).mul(&o.z);
        let e = b.sub(&a);
        let f = d.sub(&cc);
        let g = d.add(&cc);
        let h = b.add(&a);
        Point { x: e.mul(&f), y: g.mul(&h), t: e.mul(&h), z: f.mul(&g) }
    }

    fn neg(&self) -> Point {
        Point { x: self.x.neg(), y: self.y, z: self.z, t: self.t.neg() }
    }

    /// Constant-time scalar multiplication (scalar as 32 LE bytes).
    fn mul(&self, k: &[u8; 32], c: &Consts) -> Point {
        let mut r = Point::IDENTITY;
        for i in (0..256).rev() {
            r = r.add(&r, c);
            let s = r.add(self, c);
            let bit = ((k[i / 8] >> (i % 8)) & 1) as u64;
            Fe::cmov(&mut r.x, &s.x, bit);
            Fe::cmov(&mut r.y, &s.y, bit);
            Fe::cmov(&mut r.z, &s.z, bit);
            Fe::cmov(&mut r.t, &s.t, bit);
        }
        r
    }

    fn encode(&self) -> [u8; 32] {
        let zi = self.z.invert();
        let x = self.x.mul(&zi);
        let y = self.y.mul(&zi);
        let mut b = y.to_bytes();
        b[31] |= x.is_negative() << 7;
        b
    }

    /// RFC 8032 §5.1.3 decoding; rejects non-canonical y.
    fn decode(b: &[u8; 32], c: &Consts) -> Option<Point> {
        let sign = b[31] >> 7;
        let mut yb = *b;
        yb[31] &= 0x7f;
        let y = Fe::from_bytes(&yb);
        if y.to_bytes() != yb {
            return None;
        }
        let y2 = y.sq();
        let u = y2.sub(&Fe::ONE);
        let v = c.d.mul(&y2).add(&Fe::ONE);
        let v3 = v.sq().mul(&v);
        let v7 = v3.sq().mul(&v);
        // (p-5)/8 = 2^252 - 3
        let mut e = [0xffu8; 32];
        e[0] = 0xfd;
        e[31] = 0x0f;
        let mut x = u.mul(&v3).mul(&u.mul(&v7).pow(&e));
        let vx2 = v.mul(&x.sq());
        if vx2.ct_eq(&u) {
        } else if vx2.ct_eq(&u.neg()) {
            x = x.mul(&c.sqrt_m1);
        } else {
            return None;
        }
        let x_zero = x.to_bytes() == [0u8; 32];
        if x_zero && sign == 1 {
            return None;
        }
        if x.is_negative() != sign {
            x = x.neg();
        }
        Some(Point { x, y, z: Fe::ONE, t: x.mul(&y) })
    }
}

// ------------------------------------------------ scalars mod L

const L: [u64; 4] = [0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0, 0x1000000000000000];

/// Reduce a 512-bit little-endian integer modulo L (constant time).
fn reduce512(n: &[u8; 64]) -> [u8; 32] {
    let mut r = [0u64; 5];
    for i in (0..512).rev() {
        // r = 2r + bit
        let bit = ((n[i / 8] >> (i % 8)) & 1) as u64;
        for j in (1..5).rev() {
            r[j] = (r[j] << 1) | (r[j - 1] >> 63);
        }
        r[0] = (r[0] << 1) | bit;
        // t = r - L; keep t if no borrow
        let mut t = [0u64; 5];
        let mut borrow = 0u64;
        for j in 0..5 {
            let lj = if j < 4 { L[j] } else { 0 };
            let (d1, b1) = r[j].overflowing_sub(lj);
            let (d2, b2) = d1.overflowing_sub(borrow);
            t[j] = d2;
            borrow = (b1 | b2) as u64;
        }
        let keep_t = 0u64.wrapping_sub(1 - borrow);
        for j in 0..5 {
            r[j] = (t[j] & keep_t) | (r[j] & !keep_t);
        }
    }
    let mut out = [0u8; 32];
    for j in 0..4 {
        out[8 * j..8 * j + 8].copy_from_slice(&r[j].to_le_bytes());
    }
    out
}

fn limbs(b: &[u8; 32]) -> [u64; 4] {
    core::array::from_fn(|i| {
        let mut x = [0u8; 8];
        x.copy_from_slice(&b[8 * i..8 * i + 8]);
        u64::from_le_bytes(x)
    })
}

/// (a·b + c) mod L.
fn mul_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let (a, b, c) = (limbs(a), limbs(b), limbs(c));
    let mut p = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = p[i + j] as u128 + a[i] as u128 * b[j] as u128 + carry;
            p[i + j] = v as u64;
            carry = v >> 64;
        }
        p[i + 4] = carry as u64;
    }
    let mut carry = 0u128;
    for i in 0..8 {
        let v = p[i] as u128 + if i < 4 { c[i] as u128 } else { 0 } + carry;
        p[i] = v as u64;
        carry = v >> 64;
    }
    let mut bytes = [0u8; 64];
    for i in 0..8 {
        bytes[8 * i..8 * i + 8].copy_from_slice(&p[i].to_le_bytes());
    }
    reduce512(&bytes)
}

fn hash_mod_l(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    reduce512(&h.finalize())
}

fn expand(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let h = Sha512::digest(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&h[32..]);
    (a, prefix)
}

/// Ed25519 public key from a 32-byte secret seed.
pub fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    let c = consts();
    let (a, _) = expand(seed);
    c.base.mul(&a, &c).encode()
}

/// Ed25519 signature (RFC 8032 §5.1.6).
pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let c = consts();
    let (a, prefix) = expand(seed);
    let pk = c.base.mul(&a, &c).encode();
    let r = hash_mod_l(&[&prefix, msg]);
    let rb = c.base.mul(&r, &c).encode();
    let k = hash_mod_l(&[&rb, &pk, msg]);
    let s = mul_add(&k, &a, &r);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&rb);
    sig[32..].copy_from_slice(&s);
    sig
}

/// Ed25519 verification (RFC 8032 §5.1.7, cofactorless equation).
pub fn ed25519_verify(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let c = consts();
    let Some(a) = Point::decode(public, &c) else { return false };
    let mut rb = [0u8; 32];
    rb.copy_from_slice(&sig[..32]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&sig[32..]);
    // reject s >= L
    let mut s64 = [0u8; 64];
    s64[..32].copy_from_slice(&s);
    if reduce512(&s64) != s {
        return false;
    }
    if Point::decode(&rb, &c).is_none() {
        return false;
    }
    let k = hash_mod_l(&[&rb, public, msg]);
    let check = c.base.mul(&s, &c).add(&a.mul(&k, &c).neg(), &c).encode();
    crate::ct_eq(&check, &rb)
}
