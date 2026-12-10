//! Compares rstd-sha1 with sha1 0.10.6 and HMAC-SHA1 with hmac 0.12.1
//! (dev-dependencies, comparison only), plus RFC 2202 vectors.
use hmac::{Hmac, Mac};
use sha1::{Digest, Sha1};
use sha1_ref::Digest as _;
use hmac_ref::Mac as _;

fn data(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn sha1_matches_crate() {
    for n in (0..300).chain([1000, 65_537]) {
        let d = data(n, n as u64 + 5);
        let a = Sha1::digest(&d);
        let b = sha1_ref::Sha1::digest(&d);
        assert_eq!(a.as_slice(), b.as_slice(), "len {n}");
        assert_eq!(format!("{a:x}"), format!("{b:x}"));
        let cut = n / 2;
        let mut h = Sha1::new();
        h.update(&d[..cut]);
        h.update(&d[cut..]);
        assert_eq!(h.finalize_reset().as_slice(), b.as_slice());
        assert_eq!(h.finalize().as_slice(), sha1_ref::Sha1::digest(b"").as_slice());
    }
}

#[test]
fn hmac_sha1_matches_crate() {
    for klen in [0usize, 1, 20, 63, 64, 65, 100] {
        let key = data(klen, klen as u64 + 1);
        for mlen in [0usize, 1, 55, 64, 200] {
            let msg = data(mlen, mlen as u64 + 9);
            let a = Hmac::<Sha1>::new_from_slice(&key).unwrap().chain_update(&msg).finalize().into_bytes();
            let mut b = <hmac_ref::Hmac<sha1_ref::Sha1> as hmac_ref::Mac>::new_from_slice(&key).unwrap();
            b.update(&msg);
            assert_eq!(a.as_slice(), b.finalize().into_bytes().as_slice(), "key {klen} msg {mlen}");
        }
    }
}

#[test]
fn rfc2202_and_websocket() {
    let t = Hmac::<Sha1>::new_from_slice(b"Jefe").unwrap().chain_update(b"what do ya want for nothing?").finalize().into_bytes();
    assert_eq!(hex(&t), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    // RFC 6455 section 1.3 example accept key input
    let h = Sha1::digest(b"dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    assert_eq!(hex(&h), "b37a4f2cc0624f1690f64606cf385945b2bec4ea");
}
