//! Compares rstd-sha2 with sha2 0.10.9 (dev-dependency, comparison only).
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use sha2_ref::Digest as _;

fn data(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect()
}

macro_rules! cmp {
    ($ours:ty, $theirs:ty) => {{
        for n in (0..300).chain([1000, 4096, 100_003]) {
            let d = data(n, n as u64 + 7);
            let a = <$ours>::digest(&d);
            let b = <$theirs>::digest(&d);
            assert_eq!(a.as_slice(), b.as_slice(), "{} len {}", stringify!($ours), n);
            assert_eq!(format!("{:x}", a), format!("{:x}", b));
            assert_eq!(format!("{:X}", a), format!("{:X}", b));
            assert_eq!(format!("{:?}", a), format!("{:?}", b));
            // split updates
            let cut = n / 3;
            let mut h = <$ours>::new();
            h.update(&d[..cut]);
            h.update(&d[cut..]);
            assert_eq!(h.finalize().as_slice(), b.as_slice());
            let mut h = <$ours>::new_with_prefix(&d[..cut]).chain_update(&d[cut..]);
            let r = h.finalize_reset();
            assert_eq!(r.as_slice(), b.as_slice());
            assert_eq!(h.finalize().as_slice(), <$theirs>::digest(b"").as_slice());
            let mut w = <$ours>::new();
            std::io::Write::write_all(&mut w, &d).unwrap();
            assert_eq!(w.finalize().to_vec(), b.to_vec());
        }
        assert_eq!(<$ours>::output_size(), <$theirs as sha2_ref::Digest>::output_size());
    }};
}

#[test]
fn all_hashes_match_sha2_crate() {
    cmp!(Sha224, sha2_ref::Sha224);
    cmp!(Sha256, sha2_ref::Sha256);
    cmp!(Sha384, sha2_ref::Sha384);
    cmp!(Sha512, sha2_ref::Sha512);
    cmp!(Sha512_224, sha2_ref::Sha512_224);
    cmp!(Sha512_256, sha2_ref::Sha512_256);
}

#[test]
fn output_conversions() {
    let o = Sha256::digest(b"abc");
    let arr: [u8; 32] = o.into();
    assert_eq!(hex(&arr), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let v: Vec<u8> = o.to_vec();
    assert_eq!(&o[..], &v[..]);
    assert_eq!(o, arr);
    assert_eq!(o.iter().count(), 32);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
