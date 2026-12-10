//! Random numbers with the common `rand` 0.10 API, on `rstd-crypto`.
//!
//! * `rand::rng()` / [`rngs::ThreadRng`] / [`rngs::SysRng`]: read the OS
//!   CSPRNG on every call (no user-space state, so `fork()` can never repeat
//!   output, and no logging or other foreign code runs while generating —
//!   the RUSTSEC-2026-0097 failure mode).
//! * [`rngs::StdRng`] (ChaCha12) and [`rngs::SmallRng`] (Xoshiro256++)
//!   produce exactly the same streams as `rand` 0.10 for the same seed, and
//!   `random`, `random_range`, `random_bool`, `random_ratio`, `fill`,
//!   `Alphanumeric` and `choose` turn them into the same values (checked
//!   against rand 0.10.5 in the tests).
//!
//! Differences: `shuffle`, `partial_shuffle`, `IteratorRandom::choose` and
//! `IndexedRandom::sample` are unbiased but use simpler algorithms than
//! `rand`, so seeded results differ. `Uniform`, weighted sampling, `char`
//! and SIMD types are not provided.

pub mod distr;
pub mod prelude;
pub mod rngs;
pub mod seq;

use distr::{Distribution, SampleRange, SampleUniform, StandardUniform};

/// Core random number generator (as `rand_core::Rng` in 0.10).
pub trait Rng {
    fn next_u32(&mut self) -> u32;
    fn next_u64(&mut self) -> u64;
    fn fill_bytes(&mut self, dst: &mut [u8]);
}

impl<R: Rng + ?Sized> Rng for &mut R {
    fn next_u32(&mut self) -> u32 {
        (**self).next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        (**self).next_u64()
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        (**self).fill_bytes(dst)
    }
}

impl<R: Rng + ?Sized> Rng for Box<R> {
    fn next_u32(&mut self) -> u32 {
        (**self).next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        (**self).next_u64()
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        (**self).fill_bytes(dst)
    }
}

/// Marker for generators fit for keys and tokens.
pub trait CryptoRng: Rng {}
impl<R: CryptoRng + ?Sized> CryptoRng for &mut R {}
impl<R: CryptoRng + ?Sized> CryptoRng for Box<R> {}

/// Seedable generators (as `rand_core::SeedableRng`).
pub trait SeedableRng: Sized {
    type Seed: Clone + Default + AsRef<[u8]> + AsMut<[u8]>;

    fn from_seed(seed: Self::Seed) -> Self;

    /// Expand a `u64` into a full seed with PCG32 (same as rand_core 0.10).
    fn seed_from_u64(mut state: u64) -> Self {
        fn pcg32(state: &mut u64) -> [u8; 4] {
            const MUL: u64 = 0x5851_F42D_4C95_7F2D;
            const INC: u64 = 0xA176_54E4_6FBE_17F3;
            *state = state.wrapping_mul(MUL).wrapping_add(INC);
            let s = *state;
            let xorshifted = (((s >> 18) ^ s) >> 27) as u32;
            xorshifted.rotate_right((s >> 59) as u32).to_le_bytes()
        }
        let mut seed = Self::Seed::default();
        for chunk in seed.as_mut().chunks_mut(4) {
            let w = pcg32(&mut state);
            let n = chunk.len();
            chunk.copy_from_slice(&w[..n]);
        }
        Self::from_seed(seed)
    }

    fn from_rng<R: Rng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Self::Seed::default();
        rng.fill_bytes(seed.as_mut());
        Self::from_seed(seed)
    }

    /// Seed from the OS CSPRNG.
    fn from_os_rng() -> Self {
        let mut seed = Self::Seed::default();
        rstd_crypto::os_random(seed.as_mut());
        Self::from_seed(seed)
    }

    fn fork(&mut self) -> Self
    where
        Self: Rng,
    {
        Self::from_rng(self)
    }
}

/// Slices that can be filled with random data.
pub trait Fill: Sized {
    fn fill_slice<R: Rng + ?Sized>(this: &mut [Self], rng: &mut R);
}

impl Fill for u8 {
    fn fill_slice<R: Rng + ?Sized>(this: &mut [Self], rng: &mut R) {
        rng.fill_bytes(this)
    }
}

macro_rules! fill_int {
    ($($t:ty),*) => {$(
        impl Fill for $t {
            fn fill_slice<R: Rng + ?Sized>(this: &mut [Self], rng: &mut R) {
                const W: usize = std::mem::size_of::<$t>();
                let mut bytes = vec![0u8; this.len() * W];
                rng.fill_bytes(&mut bytes);
                for (x, c) in this.iter_mut().zip(bytes.chunks_exact(W)) {
                    *x = <$t>::from_le_bytes(c.try_into().unwrap());
                }
            }
        }
    )*};
}
fill_int!(u16, u32, u64, u128, i8, i16, i32, i64, i128);

/// Convenience methods on every [`Rng`] (as `rand::RngExt` in 0.10).
pub trait RngExt: Rng {
    fn random<T>(&mut self) -> T
    where
        StandardUniform: Distribution<T>,
    {
        StandardUniform.sample(self)
    }

    /// Uniform value in `range`. Panics if the range is empty.
    fn random_range<T, R>(&mut self, range: R) -> T
    where
        T: SampleUniform,
        R: SampleRange<T>,
    {
        assert!(!range.is_empty(), "cannot sample empty range");
        range.sample_single(self).unwrap()
    }

    /// `true` with probability `p`. Panics unless `0 <= p <= 1`.
    fn random_bool(&mut self, p: f64) -> bool {
        match distr::Bernoulli::new(p) {
            Ok(d) => d.sample(self),
            Err(_) => panic!("p={:?} is outside range [0.0, 1.0]", p),
        }
    }

    /// `true` with probability `numerator / denominator`.
    fn random_ratio(&mut self, numerator: u32, denominator: u32) -> bool {
        match distr::Bernoulli::from_ratio(numerator, denominator) {
            Ok(d) => d.sample(self),
            Err(_) => panic!(
                "p={}/{} is outside range [0.0, 1.0]",
                numerator, denominator
            ),
        }
    }

    fn sample<T, D: Distribution<T>>(&mut self, distr: D) -> T {
        distr.sample(self)
    }

    fn sample_iter<T, D>(self, distr: D) -> distr::Iter<D, Self, T>
    where
        D: Distribution<T>,
        Self: Sized,
    {
        distr.sample_iter(self)
    }

    fn random_iter<T>(self) -> distr::Iter<StandardUniform, Self, T>
    where
        StandardUniform: Distribution<T>,
        Self: Sized,
    {
        StandardUniform.sample_iter(self)
    }

    fn fill<T: Fill>(&mut self, dest: &mut [T]) {
        T::fill_slice(dest, self)
    }
}

impl<R: Rng + ?Sized> RngExt for R {}

/// The thread's OS-backed generator.
pub fn rng() -> rngs::ThreadRng {
    rngs::ThreadRng::default()
}

/// A random value from the OS-backed generator.
pub fn random<T>() -> T
where
    StandardUniform: Distribution<T>,
{
    rng().random()
}

pub fn random_iter<T>() -> distr::Iter<StandardUniform, rngs::ThreadRng, T>
where
    StandardUniform: Distribution<T>,
{
    rng().random_iter()
}

pub fn random_range<T, R>(range: R) -> T
where
    T: SampleUniform,
    R: SampleRange<T>,
{
    rng().random_range(range)
}

pub fn random_bool(p: f64) -> bool {
    rng().random_bool(p)
}

pub fn random_ratio(numerator: u32, denominator: u32) -> bool {
    rng().random_ratio(numerator, denominator)
}

pub fn fill<T: Fill>(dest: &mut [T]) {
    rng().fill(dest)
}

/// A seedable generator seeded from the OS.
pub fn make_rng<R: SeedableRng>() -> R {
    R::from_os_rng()
}
