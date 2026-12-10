use rstd_crypto::{Aes, AesCtr};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn b16(s: &str) -> [u8; 16] {
    hex(s).try_into().unwrap()
}

#[test]
fn fips197_appendix_c() {
    let pt = b16("00112233445566778899aabbccddeeff");
    let mut b = pt;
    Aes::new(&hex("000102030405060708090a0b0c0d0e0f")).encrypt_block(&mut b);
    assert_eq!(b, b16("69c4e0d86a7b0430d8cdb78070b4c55a"));
    let mut b = pt;
    Aes::new(&hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")).encrypt_block(&mut b);
    assert_eq!(b, b16("8ea2b7ca516745bfeafc49904b496089"));
}

#[test]
fn fips197_appendix_b() {
    let mut b = b16("3243f6a8885a308d313198a2e0370734");
    Aes::new(&hex("2b7e151628aed2a6abf7158809cf4f3c")).encrypt_block(&mut b);
    assert_eq!(b, b16("3925841d02dc09fbdc118597196a0b32"));
}

const PT: &str = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";

#[test]
fn sp800_38a_f5_1_ctr_aes128() {
    let mut d = hex(PT);
    AesCtr::new(&hex("2b7e151628aed2a6abf7158809cf4f3c"), &b16("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")).apply(&mut d);
    assert_eq!(
        d,
        hex("874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee")
    );
}

#[test]
fn sp800_38a_f5_5_ctr_aes256() {
    let mut d = hex(PT);
    // applied in uneven pieces to exercise keystream buffering
    let mut c = AesCtr::new(&hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"), &b16("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"));
    let (a, b) = d.split_at_mut(7);
    c.apply(a);
    c.apply(b);
    assert_eq!(
        d,
        hex("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6")
    );
}

#[test]
fn ctr_counter_carries_across_bytes() {
    let key = [7u8; 16];
    let mut a = vec![0u8; 64 * 3];
    AesCtr::new(&key, &[0xff; 16]).apply(&mut a);
    // block 1 must use counter 0 (wrapped), i.e. equal AES(0)
    let mut z = [0u8; 16];
    Aes::new(&key).encrypt_block(&mut z);
    assert_eq!(&a[16..32], &z);
}
