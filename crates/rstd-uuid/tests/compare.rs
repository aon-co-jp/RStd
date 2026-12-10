//! Compares rstd-uuid with uuid 1.29.3 (dev-dependency, comparison only),
//! and checks the v7 monotonic rules (RFC 9562 section 6.2).
use uuid::{Uuid, Variant, Version};
use uuid_ref::Uuid as Ref;

fn lcg(s: &mut u64) -> u64 {
    *s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *s
}

#[test]
fn formatting_and_accessors_match() {
    let mut s = 1u64;
    let mut vals: Vec<u128> = vec![0, u128::MAX, 1, 1 << 127];
    for _ in 0..3000 {
        vals.push(((lcg(&mut s) as u128) << 64) | lcg(&mut s) as u128);
    }
    for v in vals {
        let a = Uuid::from_u128(v);
        let b = Ref::from_u128(v);
        assert_eq!(a.to_string(), b.to_string());
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
        assert_eq!(format!("{a:X}"), format!("{b:X}"));
        assert_eq!(a.simple().to_string(), b.simple().to_string());
        assert_eq!(format!("{:X}", a.simple()), format!("{:X}", b.simple()));
        assert_eq!(a.braced().to_string(), b.braced().to_string());
        assert_eq!(a.urn().to_string(), b.urn().to_string());
        assert_eq!(format!("{:>40}", a), format!("{:>40}", b));
        let mut b1 = Uuid::encode_buffer();
        let mut b2 = Ref::encode_buffer();
        assert_eq!(a.hyphenated().encode_upper(&mut b1), b.hyphenated().encode_upper(&mut b2));
        assert_eq!(a.get_version_num(), b.get_version_num());
        assert_eq!(format!("{:?}", a.get_version()), format!("{:?}", b.get_version()));
        assert_eq!(format!("{:?}", a.get_variant()), format!("{:?}", b.get_variant()));
        assert_eq!(a.as_u64_pair(), b.as_u64_pair());
        assert_eq!(a.to_bytes_le(), b.to_bytes_le());
        assert_eq!(Uuid::from_bytes_le(*a.as_bytes()).as_u128(), Ref::from_bytes_le(*b.as_bytes()).as_u128());
        let (x1, x2, x3, x4) = a.as_fields();
        let (y1, y2, y3, y4) = b.as_fields();
        assert_eq!((x1, x2, x3, x4), (y1, y2, y3, y4));
        assert_eq!(Uuid::from_fields(x1, x2, x3, x4), a);
        assert_eq!(a.to_fields_le().0, b.to_fields_le().0);
        assert_eq!(a.to_u128_le(), b.to_u128_le());
    }
}

#[test]
fn parsing_matches() {
    let mut inputs: Vec<String> = vec![
        "67e55044-10b1-426f-9247-bb680e5fe0c8".into(),
        "67E55044-10B1-426F-9247-BB680E5FE0C8".into(),
        "67e5504410b1426f9247bb680e5fe0c8".into(),
        "{67e55044-10b1-426f-9247-bb680e5fe0c8}".into(),
        "urn:uuid:67e55044-10b1-426f-9247-bb680e5fe0c8".into(),
        "URN:UUID:67e55044-10b1-426f-9247-bb680e5fe0c8".into(),
        "{67e5504410b1426f9247bb680e5fe0c8}".into(),
        "67e55044-10b1-426f-9247-bb680e5fe0c".into(),
        "67e55044-10b1-426f-9247bb680e5fe0c8-".into(),
        "67e55044+10b1-426f-9247-bb680e5fe0c8".into(),
        "g7e55044-10b1-426f-9247-bb680e5fe0c8".into(),
        "".into(),
        "urn:uuid:67e5504410b1426f9247bb680e5fe0c8".into(),
        "(67e55044-10b1-426f-9247-bb680e5fe0c8)".into(),
        "67e55044-10b1-426f-9247-bb680e5fe0c8 ".into(),
        " 67e5504410b1426f9247bb680e5fe0c8".into(),
        "6-e55044-10b1-426f-9247-bb680e5fe0c8".into(),
        "67e5504410b1426f9247bb680e5fe0cé".into(),
        "+7e5504410b1426f9247bb680e5fe0c8".into(),
    ];
    // Random mutations of valid strings.
    let alphabet = b"0123456789abcdefABCDEFg-{}:+ ";
    let mut s = 9u64;
    for _ in 0..20000 {
        let base = Ref::from_u128(((lcg(&mut s) as u128) << 64) | lcg(&mut s) as u128);
        let mut t: Vec<u8> = match lcg(&mut s) % 4 {
            0 => base.hyphenated().to_string(),
            1 => base.simple().to_string(),
            2 => base.braced().to_string(),
            _ => base.urn().to_string(),
        }
        .into_bytes();
        for _ in 0..(lcg(&mut s) % 3) {
            let i = (lcg(&mut s) as usize) % t.len();
            t[i] = alphabet[(lcg(&mut s) as usize) % alphabet.len()];
        }
        inputs.push(String::from_utf8(t).unwrap());
    }
    for inp in &inputs {
        let a = Uuid::parse_str(inp).map(|u| u.as_u128()).ok();
        let b = Ref::parse_str(inp).map(|u| u.as_u128()).ok();
        assert_eq!(a, b, "{inp:?}");
        let a = Uuid::try_parse_ascii(inp.as_bytes()).map(|u| u.as_u128()).ok();
        let b = Ref::try_parse_ascii(inp.as_bytes()).map(|u| u.as_u128()).ok();
        assert_eq!(a, b, "{inp:?}");
    }
    assert_eq!(Uuid::from_slice(&[1; 15]).is_err(), Ref::from_slice(&[1; 15]).is_err());
}

#[test]
fn v5_matches_and_v4_shape() {
    for name in ["", "rust-lang.org", "example.com", "日本語", "a/b?c"] {
        for (ns, rns) in [
            (Uuid::NAMESPACE_DNS, Ref::NAMESPACE_DNS),
            (Uuid::NAMESPACE_URL, Ref::NAMESPACE_URL),
            (Uuid::NAMESPACE_OID, Ref::NAMESPACE_OID),
            (Uuid::NAMESPACE_X500, Ref::NAMESPACE_X500),
        ] {
            assert_eq!(Uuid::new_v5(&ns, name.as_bytes()).to_string(), Ref::new_v5(&rns, name.as_bytes()).to_string());
        }
    }
    // RFC 9562 appendix A.4 example
    assert_eq!(Uuid::new_v5(&Uuid::NAMESPACE_DNS, b"www.example.com").to_string(), "2ed6657d-e927-568b-95e1-2665a8aea6a2");
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1000 {
        let u = Uuid::new_v4();
        assert_eq!(u.get_version(), Some(Version::Random));
        assert_eq!(u.get_variant(), Variant::RFC4122);
        assert!(seen.insert(u));
        // The reference parser agrees on version/variant.
        let r = Ref::parse_str(&u.to_string()).unwrap();
        assert_eq!(r.get_version_num(), 4);
    }
}

#[test]
fn v7_layout_matches_rfc_example() {
    // RFC 9562 appendix A.6: unix_ts_ms 0x017F22E279B0.
    let u = Uuid::v7_from_parts(0x017F22E279B0, 0, 0);
    assert!(u.to_string().starts_with("017f22e2-79b0-7"));
    assert_eq!(u.get_version(), Some(Version::SortRand));
    assert_eq!(u.get_variant(), Variant::RFC4122);
    assert_eq!(u.get_timestamp_millis_v7(), Some(0x017F22E279B0));
    // Counter bits land in rand_a / rand_b in order.
    let a = Uuid::v7_from_parts(5, (1 << 42) - 2, u32::MAX);
    let b = Uuid::v7_from_parts(5, (1 << 42) - 1, 0);
    assert!(a < b);
    // The reference reads the same timestamp.
    let r = Ref::parse_str(&Uuid::now_v7().to_string()).unwrap();
    let (secs, _) = r.get_timestamp().unwrap().to_unix();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert!(now.abs_diff(secs) <= 2);
}

#[test]
fn v7_is_strictly_increasing() {
    let mut prev = Uuid::now_v7();
    for _ in 0..200_000 {
        let u = Uuid::now_v7();
        assert!(u > prev, "{prev} !< {u}");
        assert!(u.to_string() > prev.to_string());
        prev = u;
    }
    // Across threads: all distinct.
    let handles: Vec<_> = (0..8).map(|_| std::thread::spawn(|| (0..20_000).map(|_| Uuid::now_v7()).collect::<Vec<_>>())).collect();
    let mut all = std::collections::HashSet::new();
    for h in handles {
        let v = h.join().unwrap();
        assert!(v.windows(2).all(|w| w[0] < w[1]));
        for u in v {
            assert!(all.insert(u));
        }
    }
}

#[test]
fn v7_clock_rollback_and_overflow() {
    use uuid::__test_support::simulate;
    // Clock: forward, standing, backwards by 1 s, then forward again.
    let clock = [1000, 1000, 1001, 1, 2, 999, 1001, 1002, 5000];
    let r = simulate(&clock, 7);
    for w in r.windows(2) {
        assert!(w[1] > w[0], "{r:?}");
    }
    // Backwards steps keep the last millisecond and count up.
    assert_eq!(r[3], (1001, 8));
    assert_eq!(r[6], (1001, 11));
    assert_eq!(r[7], (1002, 7));
    // Counter overflow borrows the next millisecond.
    let max = (1u64 << 42) - 1;
    let r = simulate(&[10, 10, 10], max - 1);
    assert_eq!(r, vec![(10, max - 1), (10, max), (11, max - 1)]);
}
