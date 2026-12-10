//! Compares rstd-hex with hex 0.4.3 (dev-dependency, comparison only).
use hex::{FromHex, ToHex};


#[test]
fn encode_matches() {
    let all: Vec<u8> = (0..=255).collect();
    for n in 0..=256 {
        let d = &all[..n.min(256)];
        assert_eq!(hex::encode(d), hex_ref::encode(d));
        assert_eq!(hex::encode_upper(d), hex_ref::encode_upper(d));
        let a: String = d.encode_hex();
        let b: String = hex_ref::ToHex::encode_hex(&d);
        assert_eq!(a, b);
        for extra in [0usize, 1] {
            let mut o1 = vec![0u8; n * 2 + extra];
            let mut o2 = vec![0u8; n * 2 + extra];
            assert_eq!(hex::encode_to_slice(d, &mut o1).map_err(|e| e.to_string()), hex_ref::encode_to_slice(d, &mut o2).map_err(|e| e.to_string()));
            assert_eq!(o1, o2);
        }
    }
}

#[test]
fn decode_matches_including_errors() {
    let alphabet = b"0123456789abcdefABCDEFgxyz G-\xff\x00";
    let mut x: u64 = 0x2545F4914F6CDD1D;
    for _ in 0..50_000 {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        let len = (x % 12) as usize;
        let s: Vec<u8> = (0..len).map(|i| {
            let r = x.rotate_left(i as u32 * 5);
            if r % 8 < 7 { alphabet[(r >> 8) as usize % 22] } else { alphabet[(r >> 8) as usize % alphabet.len()] }
        }).collect();
        let a = hex::decode(&s).map_err(|e| (format!("{e:?}"), e.to_string()));
        let b = hex_ref::decode(&s).map_err(|e| (format!("{e:?}"), e.to_string()));
        assert_eq!(a, b, "{:?}", s);
        let a = <[u8; 3]>::from_hex(&s).map_err(|e| e.to_string());
        let b = <[u8; 3] as hex_ref::FromHex>::from_hex(&s).map_err(|e| e.to_string());
        assert_eq!(a, b);
        let mut o1 = [0u8; 2];
        let mut o2 = [0u8; 2];
        assert_eq!(hex::decode_to_slice(&s, &mut o1).map_err(|e| e.to_string()), hex_ref::decode_to_slice(&s, &mut o2).map_err(|e| e.to_string()));
    }
    let v: Vec<u8> = Vec::from_hex("48656c6c6f").unwrap();
    assert_eq!(v, b"Hello");
    let _unused: String = hex_ref::ToHex::encode_hex(&v);
}

#[test]
fn every_byte_pair_matches() {
    // All 65,536 two-byte inputs, so the branch-free nibble decoder is checked
    // against hex 0.4.3 for every possible byte value.
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            let s = [a, b];
            let x = hex::decode(s).map_err(|e| format!("{e:?}"));
            let y = hex_ref::decode(s).map_err(|e| format!("{e:?}"));
            assert_eq!(x, y, "{a} {b}");
        }
    }
}
