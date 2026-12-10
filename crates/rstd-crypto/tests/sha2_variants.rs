//! FIPS 180-4 example vectors (NIST CSRC "Examples with Intermediate Values")
//! for SHA-224, SHA-384, SHA-512/224 and SHA-512/256.
use rstd_crypto::{Sha224, Sha384, Sha512_224, Sha512_256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const TWO_BLOCK_256: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const TWO_BLOCK_512: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

#[test]
fn sha224() {
    assert_eq!(hex(&Sha224::digest(b"abc")), "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
    assert_eq!(hex(&Sha224::digest(TWO_BLOCK_256)), "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525");
}

#[test]
fn sha384() {
    assert_eq!(hex(&Sha384::digest(b"abc")), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    assert_eq!(hex(&Sha384::digest(TWO_BLOCK_512)), "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039");
}

#[test]
fn sha512_truncated() {
    assert_eq!(hex(&Sha512_256::digest(b"abc")), "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
    assert_eq!(hex(&Sha512_224::digest(b"abc")), "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa");
    assert_eq!(hex(&Sha512_256::digest(TWO_BLOCK_512)), "3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a");
    assert_eq!(hex(&Sha512_224::digest(TWO_BLOCK_512)), "23fec5bb94d60b23308192640b0c453335d664734fe40e7268674af9");
}

#[test]
fn sha1_fips_and_rfc3174() {
    use rstd_crypto::Sha1;
    assert_eq!(hex(&Sha1::digest(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(hex(&Sha1::digest(TWO_BLOCK_256)), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    assert_eq!(hex(&Sha1::digest(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    let mut s = Sha1::new();
    for _ in 0..1_000_000 / 1000 {
        s.update(&[b'a'; 1000]);
    }
    assert_eq!(hex(&s.finalize()), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
}
