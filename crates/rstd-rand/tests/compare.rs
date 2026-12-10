//! Compares rstd-rand with rand 0.10.5 (dev-dependency, comparison only):
//! seeded StdRng / SmallRng streams and every value-producing helper.
use rand::distr::{Alphanumeric, SampleString};
use rand::rngs::{SmallRng, StdRng};
use rand::seq::{IndexedRandom, SliceRandom};
use rand::{Rng, RngExt, SeedableRng};
use rand_ref::RngExt as _;
use rand_ref::SeedableRng as _;

macro_rules! same_stream {
    ($ours:ty, $theirs:ty) => {{
        for seed in [0u64, 1, 42, u64::MAX, 0xDEADBEEF] {
            let mut a = <$ours>::seed_from_u64(seed);
            let mut b = <$theirs>::seed_from_u64(seed);
            for i in 0..300 {
                match i % 5 {
                    0 => assert_eq!(a.next_u32(), rand_ref::Rng::next_u32(&mut b)),
                    1 | 2 => assert_eq!(a.next_u64(), rand_ref::Rng::next_u64(&mut b)),
                    _ => {
                        let n = (i * 7) % 37;
                        let mut x = vec![0u8; n];
                        let mut y = vec![0u8; n];
                        a.fill_bytes(&mut x);
                        rand_ref::Rng::fill_bytes(&mut b, &mut y);
                        assert_eq!(x, y, "fill {n}");
                    }
                }
            }
            let s: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(seed as u8));
            let mut a = <$ours>::from_seed(s);
            let mut b = <$theirs>::from_seed(s);
            for _ in 0..200 {
                assert_eq!(a.next_u64(), rand_ref::Rng::next_u64(&mut b));
            }
        }
        // all-zero seed
        let mut a = <$ours>::from_seed([0; 32]);
        let mut b = <$theirs>::from_seed([0; 32]);
        assert_eq!(a.next_u64(), rand_ref::Rng::next_u64(&mut b));
    }};
}

#[test]
fn seeded_streams_match() {
    same_stream!(StdRng, rand_ref::rngs::StdRng);
    same_stream!(SmallRng, rand_ref::rngs::SmallRng);
}

macro_rules! same_values {
    ($a:ident, $b:ident, $($e:tt)*) => {{
        let x = $a.$($e)*;
        let y = $b.$($e)*;
        assert_eq!(x, y, "{}", stringify!($($e)*));
    }};
}

fn values_match<A: Rng, B: rand_ref::Rng>(a: &mut A, b: &mut B) {
    for _ in 0..2000 {
        same_values!(a, b, random::<u8>());
        same_values!(a, b, random::<u16>());
        same_values!(a, b, random::<u32>());
        same_values!(a, b, random::<u64>());
        same_values!(a, b, random::<u128>());
        same_values!(a, b, random::<i8>());
        same_values!(a, b, random::<i64>());
        same_values!(a, b, random::<bool>());
        same_values!(a, b, random::<[u8; 5]>());
        same_values!(a, b, random::<(u16, bool)>());
        let (x, y) = (a.random::<f64>(), b.random::<f64>());
        assert_eq!(x.to_bits(), y.to_bits());
        let (x, y) = (a.random::<f32>(), b.random::<f32>());
        assert_eq!(x.to_bits(), y.to_bits());
        same_values!(a, b, random_range(0..10u32));
        same_values!(a, b, random_range(1..=6u8));
        same_values!(a, b, random_range(-100..100i32));
        same_values!(a, b, random_range(i8::MIN..=i8::MAX));
        same_values!(a, b, random_range(0..=u64::MAX));
        same_values!(a, b, random_range(3..u64::MAX / 3 * 2));
        same_values!(a, b, random_range(0..u128::MAX / 7));
        same_values!(a, b, random_range(-5i128..=5));
        same_values!(a, b, random_range(..1000usize));
        same_values!(a, b, random_range(5usize..(1usize << 40)));
        same_values!(a, b, random_range(..=17u16));
        let (x, y) = (a.random_range(-2.5..7.25f64), b.random_range(-2.5..7.25f64));
        assert_eq!(x.to_bits(), y.to_bits());
        let (x, y) = (a.random_range(0.0..=1.0f32), b.random_range(0.0..=1.0f32));
        assert_eq!(x.to_bits(), y.to_bits());
        same_values!(a, b, random_bool(0.3));
        same_values!(a, b, random_bool(1.0));
        same_values!(a, b, random_bool(0.0));
        same_values!(a, b, random_ratio(2, 7));
        same_values!(a, b, random_ratio(5, 5));
        let s1 = Alphanumeric.sample_string(a, 16);
        let s2 = rand_ref::distr::SampleString::sample_string(&rand_ref::distr::Alphanumeric, b, 16);
        assert_eq!(s1, s2);
        let v = [10, 20, 30, 40, 50, 60, 70];
        assert_eq!(v.choose(a), rand_ref::seq::IndexedRandom::choose(&v[..], b));
        let mut f1 = [0u32; 3];
        let mut f2 = [0u32; 3];
        a.fill(&mut f1);
        b.fill(&mut f2);
        assert_eq!(f1, f2);
    }
}

#[test]
fn helpers_match_for_same_seed() {
    for seed in [7u64, 99, 123456789] {
        values_match(&mut StdRng::seed_from_u64(seed), &mut rand_ref::rngs::StdRng::seed_from_u64(seed));
        values_match(&mut SmallRng::seed_from_u64(seed), &mut rand_ref::rngs::SmallRng::seed_from_u64(seed));
    }
}

#[test]
fn shuffle_is_a_uniform_permutation() {
    let mut rng = SmallRng::seed_from_u64(5);
    let mut counts = std::collections::HashMap::new();
    for _ in 0..60_000 {
        let mut v = [0u8, 1, 2];
        v.shuffle(&mut rng);
        *counts.entry(v).or_insert(0u32) += 1;
    }
    assert_eq!(counts.len(), 6);
    for c in counts.values() {
        assert!((9_000..11_000).contains(c), "{counts:?}");
    }
    let mut v: Vec<u32> = (0..100).collect();
    let (chosen, rest) = v.partial_shuffle(&mut rng, 10);
    assert_eq!(chosen.len(), 10);
    assert_eq!(rest.len(), 90);
    let mut all: Vec<u32> = chosen.iter().chain(rest.iter()).copied().collect();
    all.sort();
    assert_eq!(all, (0..100).collect::<Vec<_>>());
}

#[test]
fn os_generators_work() {
    let a: [u8; 32] = rand::random();
    let b: [u8; 32] = rand::random();
    assert_ne!(a, b);
    let x = rand::random_range(10..20);
    assert!((10..20).contains(&x));
    let mut r = rand::rng();
    let n: u64 = r.random();
    let m: u64 = r.random();
    assert_ne!(n, m);
    let seeded: StdRng = rand::make_rng();
    let _ = seeded;
}

#[test]
#[should_panic(expected = "cannot sample empty range")]
fn empty_range_panics() {
    let _ = SmallRng::seed_from_u64(1).random_range(5..5);
}
