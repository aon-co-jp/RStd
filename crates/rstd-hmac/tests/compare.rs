//! Compares rstd-hmac with hmac 0.12.1 + sha2 0.10.9 (dev-dependencies,
//! comparison only), plus RFC 4231 vectors.
use hmac::{Hmac, Mac};
use hmac_ref::Mac as _;
use sha2::{Sha224, Sha256, Sha384, Sha512};

fn data(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect()
}

macro_rules! cmp {
    ($h:ty, $rh:ty) => {{
        for klen in [0usize, 1, 20, 31, 32, 63, 64, 65, 127, 128, 129, 200] {
            let key = data(klen, klen as u64 + 3);
            for mlen in [0usize, 1, 55, 56, 64, 111, 112, 128, 1000] {
                let msg = data(mlen, mlen as u64 + 11);
                let mut a = <Hmac<$h> as Mac>::new_from_slice(&key).unwrap();
                a.update(&msg);
                let mut b = <hmac_ref::Hmac<$rh> as hmac_ref::Mac>::new_from_slice(&key).unwrap();
                b.update(&msg);
                let tb = b.clone().finalize().into_bytes();
                let ta = a.clone().finalize().into_bytes();
                assert_eq!(ta.as_ref(), tb.as_slice(), "{} key {klen} msg {mlen}", stringify!($h));
                // verify paths agree
                assert!(a.clone().verify_slice(&tb).is_ok());
                assert!(a.clone().verify_truncated_left(&tb[..16]).is_ok());
                assert!(a.clone().verify_truncated_right(&tb[tb.len() - 16..]).is_ok());
                let mut bad = tb.to_vec();
                bad[0] ^= 1;
                assert_eq!(a.clone().verify_slice(&bad).is_err(), b.clone().verify_slice(&bad).is_err());
                assert_eq!(a.clone().verify_slice(&tb[..10]).is_err(), b.clone().verify_slice(&tb[..10]).is_err());
                assert_eq!(a.clone().verify_truncated_left(&[]).is_err(), b.clone().verify_truncated_left(&[]).is_err());
                // reset and chain
                let r = a.finalize_reset().into_bytes();
                assert_eq!(r.as_ref(), tb.as_slice());
                let again = a.chain_update(&msg).finalize().into_bytes();
                assert_eq!(again.as_ref(), tb.as_slice());
            }
        }
    }};
}

#[test]
fn matches_hmac_crate() {
    cmp!(Sha224, sha2_ref::Sha224);
    cmp!(Sha256, sha2_ref::Sha256);
    cmp!(Sha384, sha2_ref::Sha384);
    cmp!(Sha512, sha2_ref::Sha512);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn rfc4231_case_2_and_6() {
    type HmacSha256 = Hmac<Sha256>;
    let mut m = HmacSha256::new_from_slice(b"Jefe").unwrap();
    m.update(b"what do ya want for nothing?");
    assert_eq!(hex(m.finalize().into_bytes().as_slice()), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    let key = [0xaau8; 131];
    let m = Hmac::<Sha512>::new_from_slice(&key).unwrap()
        .chain_update(b"Test Using Larger Than Block-Size Key - Hash Key First");
    assert_eq!(hex(&m.finalize().into_bytes()), "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598");
}

#[test]
fn ct_output_eq_and_errors() {
    let a = Hmac::<Sha256>::new_from_slice(b"k").unwrap().chain_update(b"m").finalize();
    let b = Hmac::<Sha256>::new_from_slice(b"k").unwrap().chain_update(b"m").finalize();
    let c = Hmac::<Sha256>::new_from_slice(b"k").unwrap().chain_update(b"n").finalize();
    assert!(a == b);
    assert!(a != c);
    assert_eq!(hmac::digest::MacError.to_string(), hmac_ref::digest::MacError.to_string());
    assert_eq!(hmac::digest::InvalidLength.to_string(), hmac_ref::digest::InvalidLength.to_string());
}

#[test]
fn hmac_013_style_imports_compile() {
    // hmac 0.13 code imports both KeyInit and Mac; the call must not be ambiguous.
    use hmac::KeyInit;
    let a = Hmac::<Sha256>::new_from_slice(b"k").unwrap();
    let b = <Hmac<Sha256> as KeyInit>::new_from_slice(b"k").unwrap();
    assert!(a.finalize() == b.finalize());
}
