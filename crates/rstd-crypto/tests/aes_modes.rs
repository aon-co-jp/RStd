use rstd_crypto::*;

fn h(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn aes_decrypt_fips197() {
    for (key, ct) in [("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"), ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"), ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089")] {
        let aes = Aes::new(&h(key));
        let mut b: [u8; 16] = h(ct).try_into().unwrap();
        aes.decrypt_block(&mut b);
        assert_eq!(b.to_vec(), h("00112233445566778899aabbccddeeff"));
        aes.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), h(ct));
    }
}

#[test]
fn cbc_sp800_38a() {
    // SP 800-38A F.2.2 (CBC-AES128.Decrypt) and F.2.6 (CBC-AES256.Decrypt)
    let pt = h("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
    let iv: [u8; 16] = h("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let mut c = h("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7");
    aes_cbc_decrypt(&h("2b7e151628aed2a6abf7158809cf4f3c"), &iv, &mut c);
    assert_eq!(c, pt);
    let mut c = h("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b");
    aes_cbc_decrypt(&h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"), &iv, &mut c);
    assert_eq!(c, pt);
}

#[test]
fn gcm_vectors() {
    // GCM spec (McGrew-Viega) test cases 2, 4 and 16.
    let mut d = vec![0u8; 16];
    let tag = aes_gcm_encrypt(&[0u8; 16], &[0u8; 12], &[], &mut d);
    assert_eq!(d, h("0388dace60b6a392f328c2b971b2fe78"));
    assert_eq!(tag.to_vec(), h("ab6e47d42cec13bdf53a67b21257bddf"));

    let key = h("feffe9928665731c6d6a8f9467308308");
    let iv: [u8; 12] = h("cafebabefacedbaddecaf888").try_into().unwrap();
    let aad = h("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let pt = h("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
    let mut d = pt.clone();
    let tag = aes_gcm_encrypt(&key, &iv, &aad, &mut d);
    assert_eq!(d, h("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"));
    assert_eq!(tag.to_vec(), h("5bc94fbc3221a5db94fae95ae7121a47"));
    assert!(aes_gcm_decrypt(&key, &iv, &aad, &mut d, &tag));
    assert_eq!(d, pt);

    let key = h("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let mut d = pt.clone();
    let tag = aes_gcm_encrypt(&key, &iv, &aad, &mut d);
    assert_eq!(d, h("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"));
    assert_eq!(tag.to_vec(), h("76fc6ece0f4e1768cddf8853bb2d551b"));
    let mut bad = tag;
    bad[0] ^= 1;
    let before = d.clone();
    assert!(!aes_gcm_decrypt(&key, &iv, &aad, &mut d, &bad));
    assert_eq!(d, before);
}

#[test]
fn evp_bytes_to_key_matches_openssl() {
    // openssl enc -aes-256-cbc -P -md md5 -pass pass:password -S 0102030405060708
    let mut k = [0u8; 48];
    evp_bytes_to_key_md5(b"password", &h("0102030405060708"), &mut k);
    assert_eq!(k.to_vec(), h("e7b0971e52ca5cc8d0539fb3412f6316f7ba2e6ee293d9f3457b99436b51ce028d450e2ed75a84a923d4eac9fe49226b"));
}

#[test]
fn des_ede3_cbc_matches_openssl() {
    // printf 'sixteen byte msg' | openssl enc -des-ede3-cbc -nopad -K 0123456789abcdeffedcba987654321089abcdef01234567 -iv 1122334455667788 | xxd -p
    let mut c = h("556267373800ff5eb98bbee6b9fbf69b");
    let iv: [u8; 8] = h("1122334455667788").try_into().unwrap();
    des_ede3_cbc_decrypt(&h("0123456789abcdeffedcba987654321089abcdef01234567"), &iv, &mut c);
    assert_eq!(c, b"sixteen byte msg");
}
