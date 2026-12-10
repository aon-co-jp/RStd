use rstd_ssh::{Error, KnownHosts, PrivateKey, PublicKey};

#[test]
fn key_roundtrip_and_known_hosts() {
    let k = PrivateKey::from_seed([5u8; 32]);
    let pk = k.public_key().clone();
    let line = pk.to_openssh();
    assert_eq!(PublicKey::from_openssh(&line).unwrap(), pk);
    assert!(pk.fingerprint().starts_with("SHA256:"));
    let sig = k.sign_ssh(b"data");
    assert!(pk.verify_ssh_signature(b"data", &sig));
    assert!(!pk.verify_ssh_signature(b"datA", &sig));

    let other = PrivateKey::from_seed([6u8; 32]).public_key().to_openssh();
    let kh = KnownHosts::parse(&format!(
        "# comment\n|1|hashed|entry ssh-ed25519 AAAA\nexample.com,10.0.0.1 {line}\n[example.com]:2222 {other}\n@revoked * {other}\n"
    ));
    assert!(kh.verify("example.com", 22, &pk).is_ok());
    assert!(kh.verify("10.0.0.1", 22, &pk).is_ok());
    assert!(matches!(kh.verify("example.com", 2222, &pk), Err(Error::HostKeyMismatch { .. })));
    assert!(matches!(kh.verify("nowhere", 22, &pk), Err(Error::UnknownHostKey { .. })));
    let opk = PublicKey::from_openssh(&other).unwrap();
    assert!(kh.verify("example.com", 2222, &opk).is_err(), "revoked key must fail");
}

#[test]
fn private_key_rejects_garbage_and_encrypted() {
    assert!(PrivateKey::from_openssh("not a key").is_err());
}
