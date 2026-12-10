//! Distributions: `StandardUniform`, uniform ranges, `Bernoulli`,
//! `Alphanumeric`. Integer and float range sampling and Bernoulli use the
//! same arithmetic as rand 0.10, so seeded generators give the same values.

use crate::Rng;
use std::fmt;
use std::marker::PhantomData;
use std::ops::{Range, RangeInclusive, RangeTo, RangeToInclusive};

/// Something that produces values of `T` from a generator.
pub trait Distribution<T> {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> T;

    fn sample_iter<R: Rng>(self, rng: R) -> Iter<Self, R, T>
    where
        Self: Sized,
    {
        Iter { distr: self, rng, _t: PhantomData }
    }
}

impl<T, D: Distribution<T> + ?Sized> Distribution<T> for &D {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> T {
        (**self).sample(rng)
    }
}

/// Endless iterator of samples.
#[derive(Debug)]
pub struct Iter<D, R, T> {
    distr: D,
    rng: R,
    _t: PhantomData<fn() -> T>,
}

impl<D: Distribution<T>, R: Rng, T> Iterator for Iter<D, R, T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        Some(self.distr.sample(&mut self.rng))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (usize::MAX, None)
    }
}

/// Every value of the type equally likely; floats in `[0, 1)`.
#[derive(Clone, Copy, Debug, Default)]
pub struct StandardUniform;

macro_rules! std_small_uint {
    ($($t:ty),*) => {$(
        impl Distribution<$t> for StandardUniform {
            fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> $t {
                rng.next_u32() as $t
            }
        }
    )*};
}
std_small_uint!(u8, u16, u32);

impl Distribution<u64> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> u64 {
        rng.next_u64()
    }
}

impl Distribution<u128> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> u128 {
        let lo = u128::from(rng.next_u64());
        let hi = u128::from(rng.next_u64());
        (hi << 64) | lo
    }
}

impl Distribution<usize> for StandardUniform {
    #[cfg(target_pointer_width = "64")]
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> usize {
        rng.next_u64() as usize
    }
    #[cfg(not(target_pointer_width = "64"))]
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> usize {
        rng.next_u32() as usize
    }
}

macro_rules! std_signed {
    ($($i:ty => $u:ty),*) => {$(
        impl Distribution<$i> for StandardUniform {
            fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> $i {
                <Self as Distribution<$u>>::sample(self, rng) as $i
            }
        }
    )*};
}
std_signed!(i8 => u8, i16 => u16, i32 => u32, i64 => u64, i128 => u128, isize => usize);

impl Distribution<bool> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> bool {
        // Most significant bit.
        (rng.next_u32() as i32) < 0
    }
}

impl Distribution<f64> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> f64 {
        // 53 high bits, scaled into [0, 1).
        (rng.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }
}

impl Distribution<f32> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> f32 {
        (rng.next_u32() >> 8) as f32 * (1.0 / (1u32 << 24) as f32)
    }
}

impl<T, const N: usize> Distribution<[T; N]> for StandardUniform
where
    StandardUniform: Distribution<T>,
{
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> [T; N] {
        std::array::from_fn(|_| self.sample(rng))
    }
}

impl<A, B> Distribution<(A, B)> for StandardUniform
where
    StandardUniform: Distribution<A> + Distribution<B>,
{
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> (A, B) {
        let a = self.sample(rng);
        (a, self.sample(rng))
    }
}

impl<A, B, C> Distribution<(A, B, C)> for StandardUniform
where
    StandardUniform: Distribution<A> + Distribution<B> + Distribution<C>,
{
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> (A, B, C) {
        let a = self.sample(rng);
        let b = self.sample(rng);
        (a, b, self.sample(rng))
    }
}

// ---------------------------------------------------------------- uniform ranges

/// Errors from range sampling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    EmptyRange,
    NonFinite,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::EmptyRange => "low > high (or equal if exclusive) in uniform distribution",
            Error::NonFinite => "Non-finite range in uniform distribution",
        })
    }
}
impl std::error::Error for Error {}

/// Types that can be sampled from a range.
pub trait SampleUniform: Sized {
    fn sample_single<R: Rng + ?Sized>(low: Self, high: Self, rng: &mut R) -> Result<Self, Error>;
    fn sample_single_inclusive<R: Rng + ?Sized>(low: Self, high: Self, rng: &mut R) -> Result<Self, Error>;
}

/// Range types accepted by `random_range`.
pub trait SampleRange<T> {
    fn sample_single<R: Rng + ?Sized>(self, rng: &mut R) -> Result<T, Error>;
    fn is_empty(&self) -> bool;
}

impl<T: SampleUniform + PartialOrd> SampleRange<T> for Range<T> {
    fn sample_single<R: Rng + ?Sized>(self, rng: &mut R) -> Result<T, Error> {
        T::sample_single(self.start, self.end, rng)
    }
    fn is_empty(&self) -> bool {
        !(self.start < self.end)
    }
}

impl<T: SampleUniform + PartialOrd> SampleRange<T> for RangeInclusive<T> {
    fn sample_single<R: Rng + ?Sized>(self, rng: &mut R) -> Result<T, Error> {
        let (low, high) = self.into_inner();
        T::sample_single_inclusive(low, high, rng)
    }
    fn is_empty(&self) -> bool {
        !(self.start() <= self.end())
    }
}

/// 2-word widening multiply: (high, low).
trait WMul: Sized {
    fn wmul(self, x: Self) -> (Self, Self);
}
impl WMul for u32 {
    fn wmul(self, x: u32) -> (u32, u32) {
        let t = u64::from(self) * u64::from(x);
        ((t >> 32) as u32, t as u32)
    }
}
impl WMul for u64 {
    fn wmul(self, x: u64) -> (u64, u64) {
        let t = u128::from(self) * u128::from(x);
        ((t >> 64) as u64, t as u64)
    }
}
impl WMul for u128 {
    fn wmul(self, b: u128) -> (u128, u128) {
        const M: u128 = (1 << 64) - 1;
        let (a_hi, a_lo) = (self >> 64, self & M);
        let (b_hi, b_lo) = (b >> 64, b & M);
        let ll = a_lo * b_lo;
        let lh = a_lo * b_hi;
        let hl = a_hi * b_lo;
        let hh = a_hi * b_hi;
        let mid = (ll >> 64) + (lh & M) + (hl & M);
        let lo = (ll & M) | (mid << 64);
        let hi = hh + (lh >> 64) + (hl >> 64) + (mid >> 64);
        (hi, lo)
    }
}

macro_rules! uniform_int {
    ($ty:ty, $uty:ty, $sty:ty) => {
        impl SampleUniform for $ty {
            fn sample_single<R: Rng + ?Sized>(low: $ty, high: $ty, rng: &mut R) -> Result<$ty, Error> {
                if !(low < high) {
                    return Err(Error::EmptyRange);
                }
                Self::sample_single_inclusive(low, high - 1, rng)
            }
            fn sample_single_inclusive<R: Rng + ?Sized>(low: $ty, high: $ty, rng: &mut R) -> Result<$ty, Error> {
                if !(low <= high) {
                    return Err(Error::EmptyRange);
                }
                let range = high.wrapping_sub(low).wrapping_add(1) as $uty as $sty;
                if range == 0 {
                    // The whole type.
                    return Ok(<StandardUniform as Distribution<$ty>>::sample(&StandardUniform, rng));
                }
                // Canon's method with one extra word for the bias correction.
                let draw = <StandardUniform as Distribution<$sty>>::sample(&StandardUniform, rng);
                let (mut result, lo_order) = draw.wmul(range);
                if lo_order > range.wrapping_neg() {
                    let draw2 = <StandardUniform as Distribution<$sty>>::sample(&StandardUniform, rng);
                    let (new_hi, _) = draw2.wmul(range);
                    result += lo_order.checked_add(new_hi).is_none() as $sty;
                }
                Ok(low.wrapping_add(result as $ty))
            }
        }

        impl SampleRange<$ty> for RangeTo<$ty> {
            fn sample_single<R: Rng + ?Sized>(self, rng: &mut R) -> Result<$ty, Error> {
                <$ty>::sample_single(0, self.end, rng)
            }
            fn is_empty(&self) -> bool {
                !(0 < self.end)
            }
        }

        impl SampleRange<$ty> for RangeToInclusive<$ty> {
            fn sample_single<R: Rng + ?Sized>(self, rng: &mut R) -> Result<$ty, Error> {
                <$ty>::sample_single_inclusive(0, self.end, rng)
            }
            fn is_empty(&self) -> bool {
                #[allow(unused_comparisons)]
                let empty = !(0 <= self.end);
                empty
            }
        }
    };
}

uniform_int!(i8, u8, u32);
uniform_int!(i16, u16, u32);
uniform_int!(i32, u32, u32);
uniform_int!(i64, u64, u64);
uniform_int!(i128, u128, u128);
uniform_int!(u8, u8, u32);
uniform_int!(u16, u16, u32);
uniform_int!(u32, u32, u32);
uniform_int!(u64, u64, u64);
uniform_int!(u128, u128, u128);

impl SampleUniform for usize {
    fn sample_single<R: Rng + ?Sized>(low: usize, high: usize, rng: &mut R) -> Result<usize, Error> {
        if !(low < high) {
            return Err(Error::EmptyRange);
        }
        if high as u64 > u64::from(u32::MAX) {
            return u64::sample_single(low as u64, high as u64, rng).map(|x| x as usize);
        }
        u32::sample_single(low as u32, high as u32, rng).map(|x| x as usize)
    }
    fn sample_single_inclusive<R: Rng + ?Sized>(low: usize, high: usize, rng: &mut R) -> Result<usize, Error> {
        if !(low <= high) {
            return Err(Error::EmptyRange);
        }
        if high as u64 > u64::from(u32::MAX) {
            return u64::sample_single_inclusive(low as u64, high as u64, rng).map(|x| x as usize);
        }
        u32::sample_single_inclusive(low as u32, high as u32, rng).map(|x| x as usize)
    }
}

impl SampleRange<usize> for RangeTo<usize> {
    fn sample_single<R: Rng + ?Sized>(self, rng: &mut R) -> Result<usize, Error> {
        usize::sample_single(0, self.end, rng)
    }
    fn is_empty(&self) -> bool {
        self.end == 0
    }
}

impl SampleRange<usize> for RangeToInclusive<usize> {
    fn sample_single<R: Rng + ?Sized>(self, rng: &mut R) -> Result<usize, Error> {
        usize::sample_single_inclusive(0, self.end, rng)
    }
    fn is_empty(&self) -> bool {
        false
    }
}

macro_rules! uniform_float {
    ($ty:ty, $uty:ty, $discard:expr, $bias:expr, $frac:expr) => {
        impl SampleUniform for $ty {
            fn sample_single<R: Rng + ?Sized>(low: $ty, high: $ty, rng: &mut R) -> Result<$ty, Error> {
                Self::sample_single_inclusive(low, high, rng)
            }
            fn sample_single_inclusive<R: Rng + ?Sized>(low: $ty, high: $ty, rng: &mut R) -> Result<$ty, Error> {
                if !low.is_finite() || !high.is_finite() {
                    return Err(Error::NonFinite);
                }
                if !(low <= high) {
                    return Err(Error::EmptyRange);
                }
                let scale = high - low;
                if !scale.is_finite() {
                    return Err(Error::NonFinite);
                }
                // Mantissa bits under exponent 0 give [1, 2); shift to [0, 1).
                let bits = <StandardUniform as Distribution<$uty>>::sample(&StandardUniform, rng) >> $discard;
                let value1_2 = <$ty>::from_bits(bits | (($bias as $uty) << $frac));
                Ok((value1_2 - 1.0) * scale + low)
            }
        }
    };
}
uniform_float!(f64, u64, 12, 1023u64, 52);
uniform_float!(f32, u32, 9, 127u32, 23);

// ---------------------------------------------------------------- Bernoulli

/// `true` with a fixed probability.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Bernoulli {
    p_int: u64,
}

/// Invalid probability for [`Bernoulli`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BernoulliError {
    InvalidProbability,
}

impl fmt::Display for BernoulliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("p is outside [0, 1] in Bernoulli distribution")
    }
}
impl std::error::Error for BernoulliError {}

const ALWAYS_TRUE: u64 = u64::MAX;
const SCALE: f64 = 2.0 * (1u64 << 63) as f64;

impl Bernoulli {
    pub fn new(p: f64) -> Result<Bernoulli, BernoulliError> {
        if !(0.0..1.0).contains(&p) {
            if p == 1.0 {
                return Ok(Bernoulli { p_int: ALWAYS_TRUE });
            }
            return Err(BernoulliError::InvalidProbability);
        }
        Ok(Bernoulli { p_int: (p * SCALE) as u64 })
    }

    pub fn from_ratio(numerator: u32, denominator: u32) -> Result<Bernoulli, BernoulliError> {
        if numerator >= denominator {
            if numerator == denominator {
                return Ok(Bernoulli { p_int: ALWAYS_TRUE });
            }
            return Err(BernoulliError::InvalidProbability);
        }
        let p_int = ((f64::from(numerator) / f64::from(denominator)) * SCALE) as u64;
        Ok(Bernoulli { p_int })
    }

    pub fn p(&self) -> f64 {
        if self.p_int == ALWAYS_TRUE {
            1.0
        } else {
            (self.p_int as f64) / SCALE
        }
    }
}

impl Distribution<bool> for Bernoulli {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> bool {
        if self.p_int == ALWAYS_TRUE {
            return true;
        }
        rng.next_u64() < self.p_int
    }
}

// ---------------------------------------------------------------- Alphanumeric

/// Uniform over `A-Z a-z 0-9` (as `u8`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Alphanumeric;

const ALNUM: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

impl Distribution<u8> for Alphanumeric {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> u8 {
        // Top 6 bits with rejection of 62 and 63.
        loop {
            let v = rng.next_u32() >> 26;
            if v < 62 {
                return ALNUM[v as usize];
            }
        }
    }
}

/// Distributions that can build strings.
pub trait SampleString {
    fn append_string<R: Rng + ?Sized>(&self, rng: &mut R, string: &mut String, len: usize);

    fn sample_string<R: Rng + ?Sized>(&self, rng: &mut R, len: usize) -> String {
        let mut s = String::new();
        self.append_string(rng, &mut s, len);
        s
    }
}

impl SampleString for Alphanumeric {
    fn append_string<R: Rng + ?Sized>(&self, rng: &mut R, string: &mut String, len: usize) {
        string.reserve(len);
        for _ in 0..len {
            string.push(self.sample(rng) as char);
        }
    }
}
