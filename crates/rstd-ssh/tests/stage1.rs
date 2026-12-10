use rstd_ssh::crypto::*;

#[test]
fn x25519_key_agreement_roundtrip() {
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    os_random(&mut a);
    os_random(&mut b);
    let s1 = x25519_shared(&a, &x25519_public(&b)).unwrap();
    let s2 = x25519_shared(&b, &x25519_public(&a)).unwrap();
    assert_eq!(s1, s2);
    // low-order point (u = 0) must be rejected
    assert!(x25519_shared(&a, &[0u8; 32]).is_none());
}

#[test]
fn ed25519_sign_verify_random() {
    let mut seed = [0u8; 32];
    os_random(&mut seed);
    let pk = ed25519_public(&seed);
    let sig = ed25519_sign(&seed, b"exchange hash");
    assert!(ed25519_verify(&pk, b"exchange hash", &sig));
    assert!(!ed25519_verify(&pk, b"exchange hasH", &sig));
}

#[test]
fn openssh_chacha_packet_roundtrip() {
    let mut key = [0u8; 64];
    os_random(&mut key);
    let c = OpenSshChaCha::new(&key);
    let mut pkt = 12u32.to_be_bytes().to_vec();
    pkt.extend_from_slice(b"\x04hello-world");
    let sealed = c.seal(7, &pkt);
    let mut l = [0u8; 4];
    l.copy_from_slice(&sealed[..4]);
    assert_eq!(c.decrypt_length(7, &l), 12);
    assert_eq!(c.open(7, &sealed).unwrap(), pkt);
    assert!(c.open(8, &sealed).is_none(), "wrong sequence number must fail");
    let mut bad = sealed.clone();
    bad[1] ^= 0x80; // tampered length
    assert!(c.open(7, &bad).is_none());
}
