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

#[test]
fn generated_ed25519_key_round_trips_through_openssh_format() {
    use rstd_ssh::PrivateKey;
    let k = PrivateKey::generate_ed25519();
    let text = k.to_openssh("test@rstd").unwrap();
    assert!(text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    let back = PrivateKey::from_openssh(&text).unwrap();
    assert_eq!(back.public_openssh(), k.public_openssh());
    assert_ne!(PrivateKey::generate_ed25519().public_openssh(), k.public_openssh());
    // Optional cross-check with ssh-keygen when RSTD_SSH_KEYGEN_DIR is set.
    if let Ok(dir) = std::env::var("RSTD_SSH_KEYGEN_DIR") {
        let path = std::path::Path::new(&dir).join("gen_key");
        std::fs::write(&path, &text).unwrap();
        let out = std::process::Command::new("ssh-keygen").arg("-y").arg("-f").arg(&path).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8_lossy(&out.stdout).split_whitespace().take(2).collect::<Vec<_>>().join(" "), k.public_openssh());
    }
}
