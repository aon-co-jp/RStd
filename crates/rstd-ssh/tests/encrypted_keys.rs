//! ssh-keygen (OpenSSH 10.3) で作った、パスフレーズ付きの使い捨て鍵を復号する試験。
//! Throwaway passphrase-protected keys made by ssh-keygen are decrypted here.
use rstd_ssh::PrivateKey;

const PASS: &str = "test pass phrase";

fn check(name: &str) {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/");
    let key = std::fs::read_to_string(format!("{dir}{name}.key")).unwrap();
    let want = std::fs::read_to_string(format!("{dir}{name}.pub")).unwrap();
    let k = PrivateKey::from_openssh_with_passphrase(&key, Some(PASS)).unwrap();
    assert_eq!(k.public_openssh().trim(), want.trim(), "{name}");
    assert!(PrivateKey::from_openssh_with_passphrase(&key, Some("wrong")).is_err(), "{name}");
    assert!(PrivateKey::from_openssh(&key).is_err(), "{name}");
}

#[test]
fn ed25519_aes256ctr_bcrypt() {
    check("enc_ed25519_916");
}

#[test]
fn rsa_aes256ctr_bcrypt() {
    check("enc_rsa_488");
}

#[test]
fn other_ciphers_are_refused_clearly() {
    let key = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/enc_gcm.key")).unwrap();
    let e = PrivateKey::from_openssh_with_passphrase(&key, Some("x")).unwrap_err().to_string();
    assert!(e.contains("aes256-gcm"), "{e}");
}
