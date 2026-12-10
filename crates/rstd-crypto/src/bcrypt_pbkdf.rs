//! `bcrypt_pbkdf` (OpenBSD, used by OpenSSH to derive the key that
//! protects `openssh-key-v1` private key files) on top of Blowfish.
//!
//! Blowfish's initial P-array and S-boxes are the hexadecimal digits of
//! pi. Instead of embedding a 4 KiB table they are computed once with the
//! Bailey-Borwein-Plouffe digit formula and checked against the first
//! words published with Blowfish (0x243F6A88 ... and S0[0] = 0xD1310BA6).
//!
//! Blowfish uses key-dependent table lookups, so it is not constant-time.
//! Here it only runs locally on a passphrase while a key file is loaded.

use std::sync::OnceLock;

use crate::Sha512;

const WORDS: usize = 18 + 4 * 256;

/// Hex digit of pi's fractional part at position `n` (0-based), by BBP.
fn pi_hex_digit(n: u64) -> u32 {
    fn series(j: u64, n: u64) -> f64 {
        // sum_{k=0}^{n} 16^(n-k) mod (8k+j) / (8k+j)  +  tail
        let mut s = 0.0f64;
        for k in 0..=n {
            let m = 8 * k + j;
            let mut r: u64 = 1;
            let mut base: u64 = 16 % m;
            let mut e = n - k;
            while e > 0 {
                if e & 1 == 1 {
                    r = r * base % m;
                }
                base = base * base % m;
                e >>= 1;
            }
            s += r as f64 / m as f64;
            s -= s.floor();
        }
        let mut k = n + 1;
        let mut p = 1.0 / 16.0;
        loop {
            let t = p / (8 * k + j) as f64;
            if t < 1e-17 {
                break;
            }
            s += t;
            p /= 16.0;
            k += 1;
        }
        s - s.floor()
    }
    let mut x = 4.0 * series(1, n) - 2.0 * series(4, n) - series(5, n) - series(6, n);
    x -= x.floor();
    (x * 16.0) as u32
}

fn pi_words() -> &'static [u32; WORDS] {
    static T: OnceLock<Box<[u32; WORDS]>> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = Box::new([0u32; WORDS]);
        for (i, w) in t.iter_mut().enumerate() {
            let mut v = 0u32;
            for d in 0..8 {
                v = (v << 4) | pi_hex_digit((i * 8 + d) as u64);
            }
            *w = v;
        }
        assert_eq!(t[0], 0x243F_6A88, "pi digit generation failed");
        assert_eq!(t[17], 0x8979_FB1B, "pi digit generation failed");
        assert_eq!(t[18], 0xD131_0BA6, "pi digit generation failed");
        assert_eq!(t[WORDS - 1], 0x3AC3_72E6, "pi digit generation failed");
        t
    })
}

struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Blowfish {
    fn initial() -> Self {
        let t = pi_words();
        let mut b = Blowfish { p: [0; 18], s: [[0; 256]; 4] };
        b.p.copy_from_slice(&t[..18]);
        for i in 0..4 {
            b.s[i].copy_from_slice(&t[18 + 256 * i..18 + 256 * (i + 1)]);
        }
        b
    }

    #[inline]
    fn f(&self, x: u32) -> u32 {
        let a = self.s[0][(x >> 24) as usize];
        let b = self.s[1][((x >> 16) & 0xff) as usize];
        let c = self.s[2][((x >> 8) & 0xff) as usize];
        let d = self.s[3][(x & 0xff) as usize];
        (a.wrapping_add(b) ^ c).wrapping_add(d)
    }

    fn encipher(&self, l: u32, r: u32) -> (u32, u32) {
        let (mut xl, mut xr) = (l, r);
        xl ^= self.p[0];
        let mut i = 1;
        while i <= 16 {
            xr ^= self.f(xl) ^ self.p[i];
            xl ^= self.f(xr) ^ self.p[i + 1];
            i += 2;
        }
        xr ^= self.p[17];
        (xr, xl)
    }

    /// Fill P and S by repeatedly encrypting, xoring in `data` words if given.
    fn fill(&mut self, data: Option<&[u8]>) {
        let mut j = 0;
        let (mut l, mut r) = (0u32, 0u32);
        let mut next = |l: &mut u32, r: &mut u32| {
            if let Some(d) = data {
                *l ^= stream2word(d, &mut j);
                *r ^= stream2word(d, &mut j);
            }
        };
        for i in (0..18).step_by(2) {
            next(&mut l, &mut r);
            (l, r) = self.encipher(l, r);
            self.p[i] = l;
            self.p[i + 1] = r;
        }
        for sb in 0..4 {
            for k in (0..256).step_by(2) {
                next(&mut l, &mut r);
                (l, r) = self.encipher(l, r);
                self.s[sb][k] = l;
                self.s[sb][k + 1] = r;
            }
        }
    }

    fn xor_key(&mut self, key: &[u8]) {
        let mut j = 0;
        for p in self.p.iter_mut() {
            *p ^= stream2word(key, &mut j);
        }
    }

    /// Blowfish_expandstate(data, key).
    fn expand_state(&mut self, data: &[u8], key: &[u8]) {
        self.xor_key(key);
        self.fill(Some(data));
    }

    /// Blowfish_expand0state(key).
    fn expand0_state(&mut self, key: &[u8]) {
        self.xor_key(key);
        self.fill(None);
    }
}

/// Next 32-bit big-endian word of `data`, wrapping around.
fn stream2word(data: &[u8], j: &mut usize) -> u32 {
    let mut w = 0u32;
    for _ in 0..4 {
        if *j >= data.len() {
            *j = 0;
        }
        w = (w << 8) | data[*j] as u32;
        *j += 1;
    }
    w
}

fn bcrypt_hash(sha2pass: &[u8; 64], sha2salt: &[u8; 64]) -> [u8; 32] {
    let mut st = Blowfish::initial();
    st.expand_state(sha2salt, sha2pass);
    for _ in 0..64 {
        st.expand0_state(sha2salt);
        st.expand0_state(sha2pass);
    }
    let magic = b"OxychromaticBlowfishSwatDynamite";
    let mut cdata = [0u32; 8];
    let mut j = 0;
    for w in cdata.iter_mut() {
        *w = stream2word(magic, &mut j);
    }
    for _ in 0..64 {
        for k in (0..8).step_by(2) {
            let (l, r) = st.encipher(cdata[k], cdata[k + 1]);
            cdata[k] = l;
            cdata[k + 1] = r;
        }
    }
    let mut out = [0u8; 32];
    for (i, w) in cdata.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// OpenBSD `bcrypt_pbkdf(pass, salt, rounds)` filling `out`.
/// Returns `None` for zero rounds, an empty salt or a too-long output
/// (the same inputs the reference rejects).
pub fn bcrypt_pbkdf(pass: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) -> Option<()> {
    if rounds == 0 || salt.is_empty() || out.is_empty() || out.len() > 32 * 32 || salt.len() > 1 << 20 {
        return None;
    }
    let keylen = out.len();
    let stride = keylen.div_ceil(32);
    let amt = keylen.div_ceil(stride);
    let sha2pass = Sha512::digest(pass);
    let mut remaining = keylen;
    let mut count: u32 = 1;
    while remaining > 0 {
        let mut s = Sha512::new();
        s.update(salt);
        s.update(&count.to_be_bytes());
        let mut sha2salt = s.finalize();
        let mut tmp = bcrypt_hash(&sha2pass, &sha2salt);
        let mut acc = tmp;
        for _ in 1..rounds {
            sha2salt = Sha512::digest(&tmp);
            tmp = bcrypt_hash(&sha2pass, &sha2salt);
            for (a, t) in acc.iter_mut().zip(tmp.iter()) {
                *a ^= t;
            }
        }
        let take = amt.min(remaining);
        let mut written = 0;
        for (i, byte) in acc.iter().take(take).enumerate() {
            let dest = i * stride + (count as usize - 1);
            if dest >= keylen {
                break;
            }
            out[dest] = *byte;
            written += 1;
        }
        if written == 0 {
            break;
        }
        remaining -= written;
        count += 1;
    }
    Some(())
}
