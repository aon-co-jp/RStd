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
fn openssh_aead_ciphers() {
    for n in ["enc_gcm256", "enc_gcm128", "enc_chacha"] {
        check(n);
    }
}

#[test]
fn legacy_pem_aes_cbc() {
    // ssh-keygen -m PEM (AES-128-CBC) and openssl rsa -traditional -aes256
    check("pem_aes128");
    check("pem_aes256");
    // openssl rsa -traditional -aes192 / -des3 (old guides use -des3)
    check("pem_aes192");
    check("pem_des3");
}

#[test]
fn pkcs8_pbes2() {
    // openssl pkcs8 -topk8: PBKDF2 HMAC-SHA256 / AES-256-CBC, HMAC-SHA1 / AES-128-CBC, and Ed25519
    for n in ["p8_rsa_sha256", "p8_rsa_sha1", "p8_ed25519", "p8_rsa_des3", "p8_rsa_aes192", "p8_rsa_scrypt", "p8_v1_md5des", "p8_v1_sha1des", "p8_v1_sha13des"] {
        check(n);
    }
}

#[test]
fn pkcs8_unencrypted() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/");
    let key = std::fs::read_to_string(format!("{dir}p8_plain_rsa.key")).unwrap();
    let want = std::fs::read_to_string(format!("{dir}p8_plain_rsa.pub")).unwrap();
    assert_eq!(PrivateKey::from_openssh(&key).unwrap().public_openssh().trim(), want.trim());
}

#[test]
fn unsupported_formats_are_refused_clearly() {
    let des = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/pem_des3.key")).unwrap();
    let e = PrivateKey::from_openssh_with_passphrase(&des.replace("DES-EDE3-CBC", "BF-CBC"), Some(PASS)).unwrap_err().to_string();
    assert!(e.contains("BF-CBC"), "{e}");
    for n in ["enc_gcm256", "pem_aes128", "pem_des3", "p8_rsa_sha256", "p8_rsa_des3"] {
        let key = std::fs::read_to_string(format!("{}/tests/data/{n}.key", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let e = PrivateKey::from_openssh_with_passphrase(&key, Some("wrong-secret-xyz")).unwrap_err().to_string();
        assert!(!e.contains("wrong-secret-xyz"), "{e}");
    }
}
