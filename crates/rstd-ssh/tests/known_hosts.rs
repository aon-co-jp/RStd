//! known_hosts の照合: ssh-keygen -H でハッシュ化した行、ワイルドカード、否定。
use rstd_ssh::{KnownHosts, PublicKey};

fn key(name: &str) -> PublicKey {
    let t = std::fs::read_to_string(format!("{}/tests/data/{name}.pub", env!("CARGO_MANIFEST_DIR"))).unwrap();
    PublicKey::from_openssh(t.trim()).unwrap()
}

#[test]
fn hashed_entries_from_ssh_keygen() {
    let kh = KnownHosts::load(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/kh_hashed")).unwrap();
    let (p, q) = (key("enc_ed25519_916"), key("enc_gcm256"));
    assert!(kh.verify("example.com", 22, &p).is_ok());
    assert!(kh.verify("10.0.0.5", 2222, &q).is_ok());
    // 違う鍵は不一致、知らないホストは未知
    assert!(matches!(kh.verify("example.com", 22, &q), Err(rstd_ssh::Error::HostKeyMismatch { .. })));
    assert!(matches!(kh.verify("10.0.0.5", 22, &q), Err(rstd_ssh::Error::UnknownHostKey { .. })));
    assert!(matches!(kh.verify("other.example", 22, &p), Err(rstd_ssh::Error::UnknownHostKey { .. })));
}

#[test]
fn wildcards_and_negation() {
    let p = key("enc_ed25519_916");
    let kh = KnownHosts::parse(&format!("*.example.com,!bad.example.com,[db?.internal]:2222 {}\n", p.to_openssh()));
    assert!(kh.verify("www.EXAMPLE.com", 22, &p).is_ok());
    assert!(kh.verify("db1.internal", 2222, &p).is_ok());
    assert!(kh.verify("bad.example.com", 22, &p).is_err());
    assert!(kh.verify("example.com", 22, &p).is_err());
    assert!(kh.verify("db10.internal", 2222, &p).is_err());
    assert!(kh.verify("db1.internal", 22, &p).is_err());
}
