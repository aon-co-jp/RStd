//! Generators.

use crate::{CryptoRng, Rng, SeedableRng};

/// OS CSPRNG, read on every call (BCryptGenRandom / /dev/urandom).
#[derive(Clone, Copy, Debug, Default)]
pub struct SysRng;

impl Rng for SysRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        rstd_crypto::os_random(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        rstd_crypto::os_random(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        rstd_crypto::os_random(dst)
    }
}
impl CryptoRng for SysRng {}

/// What `rand::rng()` returns. Here it is the OS CSPRNG with no buffered
/// state (safe across `fork`, nothing to reseed).
#[derive(Clone, Debug, Default)]
pub struct ThreadRng(SysRng);

impl Rng for ThreadRng {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.0.fill_bytes(dst)
    }
}
impl CryptoRng for ThreadRng {}

/// ChaCha with `R` double rounds, 64-bit counter, stream 0; a word stream
/// identical to `rand`'s / `chacha20`'s ChaChaNRng for the same seed.
#[derive(Clone, Debug)]
pub struct ChaChaRng<const R: usize> {
    key: [u8; 32],
    counter: u64,
    stream: u64,
    buf: [u32; 16],
    idx: usize,
}

impl<const R: usize> ChaChaRng<R> {
    fn next_word(&mut self) -> u32 {
        if self.idx >= 16 {
            self.buf = rstd_crypto::chacha_block_words(&self.key, self.counter, self.stream, R);
            self.counter = self.counter.wrapping_add(1);
            self.idx = 0;
        }
        let w = self.buf[self.idx];
        self.idx += 1;
        w
    }

    /// Select one of 2^64 independent streams (resets the position).
    pub fn set_stream(&mut self, stream: u64) {
        self.stream = stream;
        self.counter = 0;
        self.idx = 16;
    }

    pub fn get_stream(&self) -> u64 {
        self.stream
    }

    pub fn get_seed(&self) -> [u8; 32] {
        self.key
    }
}

impl<const R: usize> Rng for ChaChaRng<R> {
    fn next_u32(&mut self) -> u32 {
        self.next_word()
    }
    fn next_u64(&mut self) -> u64 {
        let lo = u64::from(self.next_word());
        let hi = u64::from(self.next_word());
        (hi << 32) | lo
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        // Whole words, little endian; a partial tail still consumes a word.
        for chunk in dst.chunks_mut(4) {
            let w = self.next_word().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&w[..n]);
        }
    }
}
impl<const R: usize> CryptoRng for ChaChaRng<R> {}

impl<const R: usize> SeedableRng for ChaChaRng<R> {
    type Seed = [u8; 32];
    fn from_seed(seed: [u8; 32]) -> Self {
        ChaChaRng { key: seed, counter: 0, stream: 0, buf: [0; 16], idx: 16 }
    }
}

impl<const R: usize> PartialEq for ChaChaRng<R> {
    fn eq(&self, other: &Self) -> bool {
        // Same keystream position (word offset) on the same key and stream.
        let pos = |s: &Self| (s.counter as u128) * 16 + s.idx as u128 - 16;
        self.key == other.key && self.stream == other.stream && pos(self) == pos(other)
    }
}
impl<const R: usize> Eq for ChaChaRng<R> {}

pub type ChaCha8Rng = ChaChaRng<4>;
pub type ChaCha12Rng = ChaChaRng<6>;
pub type ChaCha20Rng = ChaChaRng<10>;

/// Standard seedable CSPRNG: ChaCha12, as in rand 0.10.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StdRng(ChaCha12Rng);

impl Rng for StdRng {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.0.fill_bytes(dst)
    }
}
impl CryptoRng for StdRng {}

impl SeedableRng for StdRng {
    type Seed = [u8; 32];
    fn from_seed(seed: [u8; 32]) -> Self {
        StdRng(ChaCha12Rng::from_seed(seed))
    }
}

/// Xoshiro256++ (not for secrets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xoshiro256PlusPlus {
    s: [u64; 4],
}

impl Rng for Xoshiro256PlusPlus {
    fn next_u32(&mut self) -> u32 {
        // The low bits are weaker; take the high half.
        (self.next_u64() >> 32) as u32
    }
    fn next_u64(&mut self) -> u64 {
        let s = &mut self.s;
        let res = s[0].wrapping_add(s[3]).rotate_left(23).wrapping_add(s[0]);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        res
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let w = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&w[..n]);
        }
    }
}

impl SeedableRng for Xoshiro256PlusPlus {
    type Seed = [u8; 32];
    fn from_seed(seed: [u8; 32]) -> Self {
        let mut s = [0u64; 4];
        for (w, c) in s.iter_mut().zip(seed.chunks_exact(8)) {
            *w = u64::from_le_bytes(c.try_into().unwrap());
        }
        if s.iter().all(|&x| x == 0) {
            return Self::seed_from_u64(0);
        }
        Xoshiro256PlusPlus { s }
    }
    /// SplitMix64 expansion (same as rand 0.10).
    fn seed_from_u64(mut state: u64) -> Self {
        const PHI: u64 = 0x9e3779b97f4a7c15;
        let mut s = [0u64; 4];
        for w in s.iter_mut() {
            state = state.wrapping_add(PHI);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
            *w = z ^ (z >> 31);
        }
        Xoshiro256PlusPlus { s }
    }
}

/// Small fast generator (not for secrets): Xoshiro256++, as rand 0.10 on
/// 64-bit targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmallRng(Xoshiro256PlusPlus);

impl Rng for SmallRng {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.0.fill_bytes(dst)
    }
}

impl SeedableRng for SmallRng {
    type Seed = [u8; 32];
    fn from_seed(seed: [u8; 32]) -> Self {
        SmallRng(Xoshiro256PlusPlus::from_seed(seed))
    }
    fn seed_from_u64(state: u64) -> Self {
        SmallRng(Xoshiro256PlusPlus::seed_from_u64(state))
    }
}
