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

// ---- @cert-authority (certificates made by ssh-keygen -s) ----
use rstd_ssh::cert::HostCert;

fn data(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap().trim().to_string()
}

fn cert(name: &str) -> HostCert {
    HostCert::from_openssh(&data(name)).unwrap()
}

const NOW: u64 = 1_800_000_000; // 2027-01-15

#[test]
fn cert_authority_accepts_valid_host_certificates() {
    let kh = KnownHosts::parse(&format!("@cert-authority *.example.com,10.0.0.7 {}\n@cert-authority sftp.example.com {}\n", data("cert_ca.pub"), data("cert_rsaca.pub")));
    let ok = cert("cert_host_ok.pub");
    assert_eq!(ok.principals(), ["sftp.example.com", "10.0.0.7"]);
    assert_eq!(ok.serial(), 7);
    assert!(kh.verify_cert_at("sftp.example.com", 22, &ok, NOW).is_ok());
    assert!(kh.verify_cert_at("10.0.0.7", 22, &ok, NOW).is_ok());
    // RSA CA, rsa-sha2-512 signature
    assert!(kh.verify_cert_at("sftp.example.com", 22, &cert("cert_host_rsaca.pub"), NOW).is_ok());
}

#[test]
fn cert_authority_refuses_bad_certificates() {
    let kh = KnownHosts::parse(&format!("@cert-authority *.example.com {}\n", data("cert_ca.pub")));
    let ok = cert("cert_host_ok.pub");
    // principal mismatch (CA line matches, certificate does not name the host)
    assert!(kh.verify_cert_at("other.example.com", 22, &ok, NOW).is_err());
    // outside the validity window
    assert!(kh.verify_cert_at("sftp.example.com", 22, &cert("cert_host_expired.pub"), NOW).is_err());
    assert!(kh.verify_cert_at("sftp.example.com", 22, &ok, 1_700_000_000).is_err());
    // a user certificate is not a host certificate
    assert!(kh.verify_cert_at("sftp.example.com", 22, &cert("cert_user.pub"), NOW).is_err());
    // a CA that is not trusted for this host, with no plain entry either
    assert!(kh.verify_cert_at("sftp.example.com", 22, &cert("cert_host_rsaca.pub"), NOW).is_err());
    // tampered signature data
    // one byte of the signed part changed (the key id text): the CA signature must fail
    let line = data("cert_host_ok.pub");
    let mut f = line.split_whitespace();
    let (alg, b64) = (f.next().unwrap(), f.next().unwrap());
    let mut blob = rstd_ssh::crypto::b64_decode(b64).unwrap();
    let pos = blob.windows(8).position(|w| w == b"hostcert").unwrap();
    blob[pos] = b'H';
    let forged = HostCert::from_openssh(&format!("{alg} {}", rstd_ssh::crypto::b64_encode(&blob))).unwrap();
    assert_eq!(forged.key_id(), "Hostcert");
    assert!(kh.verify_cert_at("sftp.example.com", 22, &forged, NOW).is_err(), "tampered certificate");
}

#[test]
fn certificate_falls_back_to_plain_key_and_honours_revocation() {
    let ok = cert("cert_host_ok.pub");
    let kh = KnownHosts::parse(&format!("sftp.example.com {}\n", data("cert_hostkey.pub")));
    assert!(kh.verify_cert_at("sftp.example.com", 22, &ok, NOW).is_ok(), "plain key entry still works");
    let kh = KnownHosts::parse(&format!("@cert-authority * {}\n@revoked * {}\n", data("cert_ca.pub"), data("cert_ca.pub")));
    assert!(kh.verify_cert_at("sftp.example.com", 22, &ok, NOW).is_err(), "revoked CA");
    let kh = KnownHosts::parse(&format!("@cert-authority * {}\n@revoked * {}\n", data("cert_ca.pub"), data("cert_hostkey.pub")));
    assert!(kh.verify_cert_at("sftp.example.com", 22, &ok, NOW).is_err(), "revoked host key");
}
