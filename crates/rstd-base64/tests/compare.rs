//! Compares rstd-base64 with base64 0.22.1 (dev-dependency, comparison only).

use base64::alphabet as a;
use base64::engine::{general_purpose as gp, DecodePaddingMode as M, GeneralPurpose, GeneralPurposeConfig as C};
use base64::Engine;
use base64_ref::alphabet as ra;
use base64_ref::engine::{general_purpose as rgp, DecodePaddingMode as RM, GeneralPurpose as RGeneralPurpose, GeneralPurposeConfig as RC};
use base64_ref::Engine as _;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn pairs() -> Vec<(GeneralPurpose, RGeneralPurpose, &'static str)> {
    let mut v = vec![
        (gp::STANDARD, rgp::STANDARD, "STANDARD"),
        (gp::STANDARD_NO_PAD, rgp::STANDARD_NO_PAD, "STANDARD_NO_PAD"),
        (gp::URL_SAFE, rgp::URL_SAFE, "URL_SAFE"),
        (gp::URL_SAFE_NO_PAD, rgp::URL_SAFE_NO_PAD, "URL_SAFE_NO_PAD"),
    ];
    let modes = [(M::Indifferent, RM::Indifferent), (M::RequireCanonical, RM::RequireCanonical), (M::RequireNone, RM::RequireNone)];
    for (m, rm) in modes {
        for pad in [true, false] {
            for trailing in [true, false] {
                let c = C::new().with_encode_padding(pad).with_decode_allow_trailing_bits(trailing).with_decode_padding_mode(m);
                let rc = RC::new().with_encode_padding(pad).with_decode_allow_trailing_bits(trailing).with_decode_padding_mode(rm);
                v.push((GeneralPurpose::new(&a::CRYPT, c), RGeneralPurpose::new(&ra::CRYPT, rc), "custom"));
                v.push((GeneralPurpose::new(&a::STANDARD, c), RGeneralPurpose::new(&ra::STANDARD, rc), "custom-std"));
            }
        }
    }
    v
}

#[test]
fn encode_matches() {
    let mut rng = Rng(0x9E3779B97F4A7C15);
    for (e, r, name) in pairs() {
        for len in 0..200 {
            let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            assert_eq!(e.encode(&data), r.encode(&data), "{name} len {len}");
            let mut s1 = String::from("x");
            let mut s2 = String::from("x");
            e.encode_string(&data, &mut s1);
            r.encode_string(&data, &mut s2);
            assert_eq!(s1, s2);
            for extra in [0usize, 1, 5] {
                let size = base64::encoded_len(len, true).unwrap().saturating_sub(extra);
                let mut b1 = vec![0u8; size];
                let mut b2 = vec![0u8; size];
                let x = e.encode_slice(&data, &mut b1).map_err(|e| e.to_string());
                let y = r.encode_slice(&data, &mut b2).map_err(|e| e.to_string());
                assert_eq!(x, y, "{name} encode_slice");
                assert_eq!(b1, b2);
            }
        }
    }
}

#[test]
fn decode_matches_including_errors() {
    let mut rng = Rng(12345);
    let symbols = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_.=,! \n";
    for (e, r, name) in pairs() {
        for _ in 0..4000 {
            let len = (rng.next() % 24) as usize;
            let s: Vec<u8> = (0..len).map(|_| {
                let x = rng.next();
                // mostly valid symbols so the tail logic gets exercised
                if x % 10 < 8 { symbols[(x >> 8) as usize % 64] } else { symbols[(x >> 8) as usize % symbols.len()] }
            }).collect();
            let x = e.decode(&s).map_err(|e| (format!("{e:?}"), e.to_string()));
            let y = r.decode(&s).map_err(|e| (format!("{e:?}"), e.to_string()));
            assert_eq!(x, y, "{name} decode {:?}", String::from_utf8_lossy(&s));
            for size in [0usize, 1, 3, 6, 18, 30] {
                let mut b1 = vec![0u8; size];
                let mut b2 = vec![0u8; size];
                let x = e.decode_slice(&s, &mut b1).map_err(|e| format!("{e:?} {e}"));
                let y = r.decode_slice(&s, &mut b2).map_err(|e| format!("{e:?} {e}"));
                assert_eq!(x, y, "{name} decode_slice {size} {:?}", String::from_utf8_lossy(&s));
                if x.is_ok() {
                    assert_eq!(b1, b2);
                }
            }
            let mut v1 = vec![7u8];
            let mut v2 = vec![7u8];
            let x = e.decode_vec(&s, &mut v1).map_err(|e| e.to_string());
            let y = r.decode_vec(&s, &mut v2).map_err(|e| e.to_string());
            assert_eq!(x, y);
            if x.is_ok() {
                assert_eq!(v1, v2);
            }
        }
    }
}

#[test]
fn roundtrip_and_known_vectors() {
    // RFC 4648 section 10
    let v = [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")];
    for (plain, enc) in v {
        assert_eq!(gp::STANDARD.encode(plain), enc);
        assert_eq!(gp::STANDARD.decode(enc).unwrap(), plain.as_bytes());
        assert_eq!(gp::STANDARD_NO_PAD.encode(plain), enc.trim_end_matches('='));
    }
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(gp::URL_SAFE.decode(gp::URL_SAFE.encode(&all)).unwrap(), all);
    use base64::prelude::*;
    assert_eq!(BASE64_URL_SAFE_NO_PAD.encode([0xfb, 0xff]), "-_8");
}

#[test]
fn alphabets_match() {
    let cases = ["", "short", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+=",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789++",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+\n",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"];
    for c in cases {
        let x = a::Alphabet::new(c).map(|a| a.as_str().to_string()).map_err(|e| e.to_string());
        let y = ra::Alphabet::new(c).map(|a| a.as_str().to_string()).map_err(|e| e.to_string());
        assert_eq!(x, y, "{c:?}");
    }
    for (o, r) in [(a::STANDARD, ra::STANDARD), (a::URL_SAFE, ra::URL_SAFE), (a::CRYPT, ra::CRYPT), (a::BCRYPT, ra::BCRYPT), (a::IMAP_MUTF7, ra::IMAP_MUTF7), (a::BIN_HEX, ra::BIN_HEX)] {
        assert_eq!(o.as_str(), r.as_str());
    }
    for n in 0..20 {
        assert_eq!(base64::decoded_len_estimate(n), base64_ref::decoded_len_estimate(n));
        assert_eq!(base64::encoded_len(n, false), base64_ref::encoded_len(n, false));
    }
}
