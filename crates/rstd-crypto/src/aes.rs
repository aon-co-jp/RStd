//! Constant-time AES-128/256 (FIPS 197) and CTR mode (SP 800-38A).
//!
//! No lookup tables: SubBytes is computed as the GF(2^8) inverse (x^254)
//! followed by the affine map, on bit-sliced planes (64 bytes in parallel
//! in u64 lanes), so the instruction trace and memory accesses do not
//! depend on key or data. It is slower than table AES (a few MB/s) but
//! does not leak through cache timing.

/// Bit-sliced GF(2^8) multiply (modulus x^8 + x^4 + x^3 + x + 1).
fn gf_mul(a: &[u64; 8], b: &[u64; 8]) -> [u64; 8] {
    let mut p = [0u64; 15];
    for i in 0..8 {
        for j in 0..8 {
            p[i + j] ^= a[i] & b[j];
        }
    }
    for k in (8..15).rev() {
        let v = p[k];
        p[k - 8] ^= v;
        p[k - 7] ^= v;
        p[k - 5] ^= v;
        p[k - 4] ^= v;
    }
    let mut r = [0u64; 8];
    r.copy_from_slice(&p[..8]);
    r
}

/// SubBytes (or InvSubBytes when `inverse`) on up to 64 bytes.
fn sub_bytes(bytes: &mut [u8]) {
    sbox(bytes, false)
}

fn sbox(bytes: &mut [u8], inverse: bool) {
    debug_assert!(bytes.len() <= 64);
    let mut x = [0u64; 8];
    for (j, &b) in bytes.iter().enumerate() {
        for (i, plane) in x.iter_mut().enumerate() {
            *plane |= (((b >> i) & 1) as u64) << j;
        }
    }
    if inverse {
        // inverse affine: b_i ^ b_{i+2} ^ b_{i+5} ^ b_{i+7} ... = x_{i+2} ^ x_{i+5} ^ x_{i+7} ^ d_i, d = 0x05
        let mut y = [0u64; 8];
        for i in 0..8 {
            let d = if (0x05 >> i) & 1 == 1 { u64::MAX } else { 0 };
            y[i] = x[(i + 2) % 8] ^ x[(i + 5) % 8] ^ x[(i + 7) % 8] ^ d;
        }
        x = y;
    }
    // x^254 = x^240 · x^12 · x^2
    let x2 = gf_mul(&x, &x);
    let x3 = gf_mul(&x2, &x);
    let x6 = gf_mul(&x3, &x3);
    let x12 = gf_mul(&x6, &x6);
    let x15 = gf_mul(&x12, &x3);
    let x30 = gf_mul(&x15, &x15);
    let x60 = gf_mul(&x30, &x30);
    let x120 = gf_mul(&x60, &x60);
    let x240 = gf_mul(&x120, &x120);
    let x252 = gf_mul(&x240, &x12);
    let inv = gf_mul(&x252, &x2);
    if inverse {
        write_planes(bytes, &inv);
        return;
    }
    // affine: b_i ^ b_{i+4} ^ b_{i+5} ^ b_{i+6} ^ b_{i+7} ^ c_i, c = 0x63
    let mut y = [0u64; 8];
    for i in 0..8 {
        let c = if (0x63 >> i) & 1 == 1 { u64::MAX } else { 0 };
        y[i] = inv[i] ^ inv[(i + 4) % 8] ^ inv[(i + 5) % 8] ^ inv[(i + 6) % 8] ^ inv[(i + 7) % 8] ^ c;
    }
    write_planes(bytes, &y);
}

fn write_planes(bytes: &mut [u8], y: &[u64; 8]) {
    for (j, b) in bytes.iter_mut().enumerate() {
        let mut v = 0u8;
        for (i, plane) in y.iter().enumerate() {
            v |= (((plane >> j) & 1) as u8) << i;
        }
        *b = v;
    }
}

/// x * k in GF(2^8) for a public constant k (branches only on k).
fn gmul(mut x: u8, mut k: u8) -> u8 {
    let mut r = 0;
    while k != 0 {
        if k & 1 == 1 {
            r ^= x;
        }
        x = xtime(x);
        k >>= 1;
    }
    r
}

fn xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1b & 0u8.wrapping_sub(x >> 7))
}

#[derive(Clone)]
pub struct Aes {
    rk: Vec<[u8; 16]>,
}

impl Aes {
    /// Key of 16 (AES-128), 24 (AES-192) or 32 (AES-256) bytes.
    pub fn new(key: &[u8]) -> Self {
        let nk = key.len() / 4;
        assert!(matches!(key.len(), 16 | 24 | 32), "AES key must be 16, 24 or 32 bytes");
        let nr = nk + 6;
        let total = 4 * (nr + 1);
        let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
        let mut rcon = 1u8;
        for i in nk..total {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = [t[1], t[2], t[3], t[0]];
                sub_bytes(&mut t);
                t[0] ^= rcon;
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                sub_bytes(&mut t);
            }
            let p = w[i - nk];
            w.push([p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3]]);
        }
        let rk = w
            .chunks(4)
            .map(|c| {
                let mut k = [0u8; 16];
                for (j, word) in c.iter().enumerate() {
                    k[4 * j..4 * j + 4].copy_from_slice(word);
                }
                k
            })
            .collect();
        Aes { rk }
    }

    /// Encrypt up to 4 blocks in parallel (bit-slicing shares SubBytes).
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        assert!(blocks.len() <= 4);
        let nr = self.rk.len() - 1;
        let n = blocks.len();
        for b in blocks.iter_mut() {
            for i in 0..16 {
                b[i] ^= self.rk[0][i];
            }
        }
        let mut flat = [0u8; 64];
        for round in 1..=nr {
            for (k, b) in blocks.iter().enumerate() {
                flat[16 * k..16 * k + 16].copy_from_slice(b);
            }
            sub_bytes(&mut flat[..16 * n]);
            for (k, b) in blocks.iter_mut().enumerate() {
                let s = &flat[16 * k..16 * k + 16];
                // ShiftRows (state is column-major: s[4c + r])
                let mut t = [0u8; 16];
                for c in 0..4 {
                    for r in 0..4 {
                        t[4 * c + r] = s[4 * ((c + r) % 4) + r];
                    }
                }
                if round != nr {
                    for c in 0..4 {
                        let a = [t[4 * c], t[4 * c + 1], t[4 * c + 2], t[4 * c + 3]];
                        let x = [xtime(a[0]), xtime(a[1]), xtime(a[2]), xtime(a[3])];
                        t[4 * c] = x[0] ^ x[1] ^ a[1] ^ a[2] ^ a[3];
                        t[4 * c + 1] = a[0] ^ x[1] ^ x[2] ^ a[2] ^ a[3];
                        t[4 * c + 2] = a[0] ^ a[1] ^ x[2] ^ x[3] ^ a[3];
                        t[4 * c + 3] = x[0] ^ a[0] ^ a[1] ^ a[2] ^ x[3];
                    }
                }
                for i in 0..16 {
                    b[i] = t[i] ^ self.rk[round][i];
                }
            }
        }
    }

    /// Inverse cipher (FIPS 197 section 5.3) on one block.
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let nr = self.rk.len() - 1;
        let mut s = *block;
        for i in 0..16 {
            s[i] ^= self.rk[nr][i];
        }
        for round in (0..nr).rev() {
            // InvShiftRows
            let mut t = [0u8; 16];
            for c in 0..4 {
                for r in 0..4 {
                    t[4 * ((c + r) % 4) + r] = s[4 * c + r];
                }
            }
            sbox(&mut t, true);
            for i in 0..16 {
                t[i] ^= self.rk[round][i];
            }
            if round != 0 {
                for c in 0..4 {
                    let a = [t[4 * c], t[4 * c + 1], t[4 * c + 2], t[4 * c + 3]];
                    let m = |x: u8, k: u8| gmul(x, k);
                    t[4 * c] = m(a[0], 14) ^ m(a[1], 11) ^ m(a[2], 13) ^ m(a[3], 9);
                    t[4 * c + 1] = m(a[0], 9) ^ m(a[1], 14) ^ m(a[2], 11) ^ m(a[3], 13);
                    t[4 * c + 2] = m(a[0], 13) ^ m(a[1], 9) ^ m(a[2], 14) ^ m(a[3], 11);
                    t[4 * c + 3] = m(a[0], 11) ^ m(a[1], 13) ^ m(a[2], 9) ^ m(a[3], 14);
                }
            }
            s = t;
        }
        *block = s;
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut b = [*block];
        self.encrypt_blocks(&mut b);
        *block = b[0];
    }
}

/// AES in CTR mode with a 128-bit big-endian counter (as SSH uses it).
#[derive(Clone)]
pub struct AesCtr {
    aes: Aes,
    counter: [u8; 16],
    ks: [u8; 64],
    pos: usize,
}

impl AesCtr {
    pub fn new(key: &[u8], iv: &[u8; 16]) -> Self {
        AesCtr { aes: Aes::new(key), counter: *iv, ks: [0; 64], pos: 64 }
    }

    fn refill(&mut self) {
        let mut blocks = [[0u8; 16]; 4];
        for b in blocks.iter_mut() {
            *b = self.counter;
            for i in (0..16).rev() {
                self.counter[i] = self.counter[i].wrapping_add(1);
                if self.counter[i] != 0 {
                    break;
                }
            }
        }
        self.aes.encrypt_blocks(&mut blocks);
        for (k, b) in blocks.iter().enumerate() {
            self.ks[16 * k..16 * k + 16].copy_from_slice(b);
        }
        self.pos = 0;
    }

    /// XOR the keystream into `data` (encrypts or decrypts).
    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos == 64 {
                self.refill();
            }
            *b ^= self.ks[self.pos];
            self.pos += 1;
        }
    }
}

/// AES-CBC decryption in place (`data` must be whole blocks). Padding is
/// left to the caller.
pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], data: &mut [u8]) {
    assert!(data.len() % 16 == 0, "CBC data must be whole blocks");
    let aes = Aes::new(key);
    let mut prev = *iv;
    for chunk in data.chunks_mut(16) {
        let ct: [u8; 16] = chunk.try_into().unwrap();
        let mut b = ct;
        aes.decrypt_block(&mut b);
        for i in 0..16 {
            chunk[i] = b[i] ^ prev[i];
        }
        prev = ct;
    }
}

/// GF(2^128) multiply for GHASH (SP 800-38D 6.3), branch-free on the data.
fn ghash_mul(x: u128, h: u128) -> u128 {
    let mut z = 0u128;
    let mut v = h;
    for i in 0..128 {
        let bit = (x >> (127 - i)) & 1;
        z ^= v & 0u128.wrapping_sub(bit);
        let lsb = v & 1;
        v = (v >> 1) ^ (0xe1u128 << 120 & 0u128.wrapping_sub(lsb));
    }
    z
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
    let mut y = 0u128;
    for part in [aad, ct] {
        for c in part.chunks(16) {
            let mut b = [0u8; 16];
            b[..c.len()].copy_from_slice(c);
            y = ghash_mul(y ^ u128::from_be_bytes(b), h);
        }
    }
    let lens = ((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8);
    ghash_mul(y ^ lens, h)
}

fn gcm_ctr(aes: &Aes, j0: [u8; 16], data: &mut [u8]) {
    let mut ctr = u128::from_be_bytes(j0);
    for c in data.chunks_mut(16) {
        ctr = (ctr & !0xffff_ffffu128) | ((ctr as u32).wrapping_add(1) as u128);
        let mut ks = ctr.to_be_bytes();
        aes.encrypt_block(&mut ks);
        for (d, k) in c.iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
    }
}

fn gcm_setup(key: &[u8], iv: &[u8; 12]) -> (Aes, u128, [u8; 16]) {
    let aes = Aes::new(key);
    let mut h = [0u8; 16];
    aes.encrypt_block(&mut h);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;
    (aes, u128::from_be_bytes(h), j0)
}

/// AES-GCM encryption with a 96-bit IV; returns the 16-byte tag.
pub fn aes_gcm_encrypt(key: &[u8], iv: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    let (aes, h, j0) = gcm_setup(key, iv);
    gcm_ctr(&aes, j0, data);
    let mut tag = j0;
    aes.encrypt_block(&mut tag);
    (u128::from_be_bytes(tag) ^ ghash(h, aad, data)).to_be_bytes()
}

/// AES-GCM decryption with a 96-bit IV. The tag is checked in constant
/// time before anything is decrypted; on mismatch `data` is unchanged.
pub fn aes_gcm_decrypt(key: &[u8], iv: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8; 16]) -> bool {
    let (aes, h, j0) = gcm_setup(key, iv);
    let mut t = j0;
    aes.encrypt_block(&mut t);
    let want = (u128::from_be_bytes(t) ^ ghash(h, aad, data)).to_be_bytes();
    if !crate::ct_eq(&want, tag) {
        return false;
    }
    gcm_ctr(&aes, j0, data);
    true
}
