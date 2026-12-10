use rstd_crypto::*;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn sha256_vectors() {
    assert_eq!(Sha256::digest(b"").to_vec(), hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    assert_eq!(Sha256::digest(b"abc").to_vec(), hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    assert_eq!(
        Sha256::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_vec(),
        hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );
    // one million 'a', fed in odd-sized pieces
    let mut s = Sha256::new();
    let chunk = [b'a'; 997];
    let mut left = 1_000_000;
    while left > 0 {
        let n = left.min(997);
        s.update(&chunk[..n]);
        left -= n;
    }
    assert_eq!(s.finalize().to_vec(), hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
}

#[test]
fn hmac_sha256_rfc4231() {
    // Test case 1
    assert_eq!(HmacSha256::mac(&[0x0b; 20], b"Hi There").to_vec(), hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    // Test case 2
    assert_eq!(
        HmacSha256::mac(b"Jefe", b"what do ya want for nothing?").to_vec(),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    // Test case 3
    assert_eq!(HmacSha256::mac(&[0xaa; 20], &[0xdd; 50]).to_vec(), hex("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"));
    // Test case 4
    let key4: Vec<u8> = (1..=0x19).collect();
    assert_eq!(HmacSha256::mac(&key4, &[0xcd; 50]).to_vec(), hex("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"));
    // Test case 6 (key longer than block size)
    assert_eq!(
        HmacSha256::mac(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First").to_vec(),
        hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );
    // Test case 7
    assert_eq!(
        HmacSha256::mac(&[0xaa; 131], b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.").to_vec(),
        hex("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2")
    );
}

#[test]
fn hkdf_rfc5869_case1() {
    let mut okm = [0u8; 42];
    hkdf_sha256(&hex("000102030405060708090a0b0c"), &[0x0b; 22], &hex("f0f1f2f3f4f5f6f7f8f9"), &mut okm);
    assert_eq!(okm.to_vec(), hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
}

#[test]
fn chacha20_rfc8439_2_3_2() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce: [u8; 12] = hex("000000090000004a00000000").try_into().unwrap();
    let out = chacha20_block(&key, 1, &nonce);
    assert_eq!(
        out.to_vec(),
        hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
             d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")
    );
}

#[test]
fn poly1305_rfc8439_2_5_2() {
    let key: [u8; 32] = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b").try_into().unwrap();
    let mut p = Poly1305::new(&key);
    p.update(b"Cryptographic Forum Research Group");
    assert_eq!(p.finalize().to_vec(), hex("a8061dc1305136c6c22b8baf0c0127a9"));
}

#[test]
fn aead_rfc8439_2_8_2() {
    let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
    let nonce: [u8; 12] = hex("070000004041424344454647").try_into().unwrap();
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let sealed = aead_seal(&key, &nonce, &aad, pt);
    assert_eq!(&sealed[..16], &hex("d31a8d34648e60db7b86afbc53ef7ec2")[..]);
    assert_eq!(&sealed[sealed.len() - 16..], &hex("1ae10b594f09e26a7e902ecbd0600691")[..]);
    assert_eq!(aead_open(&key, &nonce, &aad, &sealed).unwrap(), pt.to_vec());
    let mut bad = sealed.clone();
    bad[3] ^= 1;
    assert!(aead_open(&key, &nonce, &aad, &bad).is_none());
    assert!(aead_open(&key, &nonce, b"other", &sealed).is_none());
}

#[test]
fn base64_roundtrip() {
    for (p, e) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
        assert_eq!(b64_encode(p.as_bytes()), e);
        assert_eq!(b64_decode(e).unwrap(), p.as_bytes());
    }
    assert!(b64_decode("Zm=v").is_none());
    assert!(b64_decode("Zm9").is_none());
}

#[test]
fn os_random_differs() {
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    os_random(&mut a);
    os_random(&mut b);
    assert_ne!(a, b);
}

#[test]
fn chacha_block_words_matches_chacha20_block() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8 * 7 + 1);
    for (counter, stream) in [(0u64, 0u64), (1, 0), (0x1_0000_0005, 0x0102030405060708)] {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&((counter >> 32) as u32).to_le_bytes());
        nonce[4..].copy_from_slice(&stream.to_le_bytes());
        let a = rstd_crypto::chacha20_block(&key, counter as u32, &nonce);
        let w = rstd_crypto::chacha_block_words(&key, counter, stream, 10);
        let b: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
        assert_eq!(&a[..], &b[..]);
    }
}
