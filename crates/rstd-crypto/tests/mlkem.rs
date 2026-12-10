//! SHA-3 against Python's hashlib, ML-KEM-768 against OpenSSL 3.5.7
//! (keys, ciphertexts and shared secrets made by `openssl genpkey` /
//! `pkeyutl -encap` / `-decap`, including implicit rejection).

use rstd_crypto::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn sha3_and_shake_match_hashlib() {
    for line in include_str!("data/sha3_python.txt").lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let n: usize = f[0].parse().unwrap();
        let m: Vec<u8> = (0..n).map(|i| ((i * 7 + 3) & 255) as u8).collect();
        assert_eq!(sha3_256(&[&m]).to_vec(), hex(f[1]), "sha3-256 len {n}");
        assert_eq!(sha3_512(&[&m]).to_vec(), hex(f[2]), "sha3-512 len {n}");
        let mut o = vec![0u8; 200];
        let mut x = shake128();
        x.update(&m);
        x.squeeze(&mut o[..13]);
        x.squeeze(&mut o[13..]);
        assert_eq!(o, hex(f[3]), "shake128 len {n}");
        let mut o = vec![0u8; 300];
        let mut x = shake256();
        x.update(&m);
        x.squeeze(&mut o);
        assert_eq!(o, hex(f[4]), "shake256 len {n}");
    }
}

#[test]
fn mlkem768_matches_openssl() {
    let lines: Vec<&str> = include_str!("data/mlkem768_openssl.txt").lines().collect();
    assert_eq!(lines.len(), 18);
    for c in lines.chunks(6) {
        let v = |i: usize| hex(c[i].split(' ').nth(1).unwrap());
        let seed = v(0);
        let (ek, dk) = mlkem768_keygen_from_seed(seed[..32].try_into().unwrap(), seed[32..].try_into().unwrap());
        assert_eq!(ek, v(1), "public key from seed");
        assert_eq!(dk.len(), MLKEM768_DK_LEN);
        assert!(mlkem768_check_ek(&ek));
        assert_eq!(mlkem768_decaps(&dk, &v(2)).unwrap().to_vec(), v(3), "decaps of OpenSSL ciphertext");
        assert_eq!(mlkem768_decaps(&dk, &v(4)).unwrap().to_vec(), v(5), "implicit rejection");
    }
}

#[test]
fn mlkem768_roundtrip_and_checks() {
    for _ in 0..20 {
        let (ek, dk) = mlkem768_keygen();
        let (ss, ct) = mlkem768_encaps(&ek).unwrap();
        assert_eq!(ct.len(), MLKEM768_CT_LEN);
        assert_eq!(mlkem768_decaps(&dk, &ct).unwrap(), ss);
    }
    let (mut ek, mut dk) = mlkem768_keygen();
    // A coefficient >= q must fail the encapsulation key check.
    ek[0] = 0xff;
    ek[1] |= 0x0f;
    assert!(mlkem768_encaps(&ek).is_none());
    // A corrupted H(ek) must fail the decapsulation key check.
    dk[768 * 3 + 40] ^= 1;
    assert!(mlkem768_decaps(&dk, &[0u8; MLKEM768_CT_LEN]).is_none());
    assert!(mlkem768_decaps(&dk, &[0u8; 10]).is_none());
}
