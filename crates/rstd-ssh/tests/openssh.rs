//! Interop tests against a real OpenSSH sshd.
//! Start one with `scripts/wsl-sshd-test.sh <dir>` and set
//! RSTD_SSH_TEST_DIR=<dir>; without it these tests are skipped.

use std::sync::Arc;

use rstd_ssh::client::{self, Config, KnownHostsHandler};
use rstd_ssh::sftp::SftpSession;
use rstd_ssh::{Error, KnownHosts, PrivateKey};

struct Env {
    dir: std::path::PathBuf,
    port: u16,
    user: String,
}

fn env() -> Option<Env> {
    let dir = std::path::PathBuf::from(std::env::var_os("RSTD_SSH_TEST_DIR")?);
    let rd = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap().trim().to_string();
    Some(Env { port: rd("port").parse().unwrap(), user: rd("user"), dir })
}

fn connect(e: &Env, known_hosts_file: &str) -> rstd_ssh::Result<client::Handle> {
    let kh = KnownHosts::load(e.dir.join(known_hosts_file))?;
    client::connect(Arc::new(Config::default()), ("127.0.0.1", e.port), KnownHostsHandler::new("127.0.0.1", e.port, kh))
}

fn login(e: &Env) -> client::Handle {
    let mut h = connect(e, "known_hosts").expect("connect");
    let key = PrivateKey::from_openssh(&std::fs::read_to_string(e.dir.join("id_ed25519")).unwrap()).unwrap();
    assert!(h.authenticate_publickey(&e.user, &key).unwrap(), "publickey auth refused");
    h
}

macro_rules! need_env {
    () => {
        match env() {
            Some(e) => e,
            None => {
                eprintln!("RSTD_SSH_TEST_DIR not set; skipping OpenSSH interop test");
                return;
            }
        }
    };
}

#[test]
fn exec_roundtrip() {
    let e = need_env!();
    let mut h = login(&e);
    assert!(h.server_version().starts_with("SSH-2.0-OpenSSH"));
    let mut ch = h.channel_open_session().unwrap();
    let (out, err, status) = ch.exec_collect("echo hello-rstd; echo oops >&2; exit 3").unwrap();
    assert_eq!(String::from_utf8_lossy(&out), "hello-rstd\n");
    assert_eq!(String::from_utf8_lossy(&err), "oops\n");
    assert_eq!(status, Some(3));
    // a second channel on the same connection
    let mut ch = h.channel_open_session().unwrap();
    let (out, _, status) = ch.exec_collect("id -un").unwrap();
    assert_eq!(String::from_utf8_lossy(&out).trim(), e.user);
    assert_eq!(status, Some(0));
    h.disconnect(11, "bye", "").unwrap();
}

#[test]
fn large_output_and_input_use_windows() {
    let e = need_env!();
    let mut h = login(&e);
    // 6 MB of output forces several WINDOW_ADJUSTs from us.
    let mut ch = h.channel_open_session().unwrap();
    let (out, _, status) = ch.exec_collect("head -c 6000000 /dev/zero").unwrap();
    assert_eq!(status, Some(0));
    assert_eq!(out.len(), 6_000_000);
    assert!(out.iter().all(|&b| b == 0));
    // 3 MB of input: we must wait for the server's window adjusts.
    let mut ch = h.channel_open_session().unwrap();
    ch.exec(true, "wc -c").unwrap();
    let input = vec![b'x'; 3_000_000];
    ch.data(&input).unwrap();
    ch.eof().unwrap();
    let mut out = Vec::new();
    while let Some(m) = ch.wait().unwrap() {
        if let rstd_ssh::ChannelMsg::Data { data } = m {
            out.extend_from_slice(&data);
        }
    }
    assert_eq!(String::from_utf8_lossy(&out).trim(), "3000000");
}

#[test]
fn unknown_and_mismatched_host_keys_are_refused() {
    let e = need_env!();
    match connect(&e, "wrong_known_hosts") {
        Err(Error::HostKeyMismatch { .. }) => {}
        other => panic!("expected HostKeyMismatch, got {:?}", other.err()),
    }
    let empty = KnownHosts::parse("");
    let r = client::connect(Arc::new(Config::default()), ("127.0.0.1", e.port), KnownHostsHandler::new("127.0.0.1", e.port, empty));
    assert!(matches!(r, Err(Error::UnknownHostKey { .. })), "unknown host must be refused");
}

#[test]
fn wrong_user_key_is_refused() {
    let e = need_env!();
    let mut h = connect(&e, "known_hosts").unwrap();
    let mut seed = [0u8; 32];
    rstd_ssh::crypto::os_random(&mut seed);
    assert!(!h.authenticate_publickey(&e.user, &PrivateKey::from_seed(seed)).unwrap());
    assert!(h.channel_open_session().is_err());
}

#[test]
fn sftp_basic_operations() {
    let e = need_env!();
    let mut h = login(&e);
    let ch = h.channel_open_session().unwrap();
    let mut sftp = SftpSession::new(ch).unwrap();
    assert_eq!(sftp.version, 3);
    let dir = "rstd-sftp-test";
    let _ = sftp.remove_file(&format!("{dir}/data.bin"));
    let _ = sftp.remove_dir(dir);
    sftp.create_dir(dir).unwrap();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let path = format!("{dir}/data.bin");
    sftp.write(&path, &data).unwrap();
    assert_eq!(sftp.metadata(&path).unwrap().size, Some(200_000));
    assert_eq!(sftp.read(&path).unwrap(), data);
    let names: Vec<String> = sftp.read_dir(dir).unwrap().into_iter().map(|d| d.file_name).collect();
    assert_eq!(names, ["data.bin"]);
    assert!(sftp.metadata(dir).unwrap().is_dir());
    match sftp.read("does-not-exist") {
        Err(Error::Sftp { code: 2, .. }) => {}
        other => panic!("expected NO_SUCH_FILE, got {other:?}"),
    }
    sftp.remove_file(&path).unwrap();
    sftp.remove_dir(dir).unwrap();
    sftp.close().unwrap();
}

#[test]
fn rsa_user_keys_pem_and_openssh() {
    let e = need_env!();
    for f in ["id_rsa_pem", "id_rsa"] {
        let Ok(text) = std::fs::read_to_string(e.dir.join(f)) else { continue };
        let key = PrivateKey::from_openssh(&text).unwrap();
        assert_eq!(key.algorithm(), "rsa-sha2-256");
        let mut h = connect(&e, "known_hosts").expect("connect");
        assert!(h.authenticate_publickey(&e.user, &key).unwrap(), "rsa auth refused for {f}");
        let mut ch = h.channel_open_session().unwrap();
        let (out, _err, code) = ch.exec_collect("echo rsa-ok").unwrap();
        assert_eq!(String::from_utf8_lossy(&out).trim(), "rsa-ok");
        assert_eq!(code, Some(0));
    }
}

#[test]
fn rekey_server_initiated_explicit_and_by_limit() {
    let e = need_env!();
    // Server side: the test sshd has `RekeyLimit 1M`, so 4 MB of output
    // makes it send KEXINIT several times.
    let mut h = login(&e);
    let mut ch = h.channel_open_session().unwrap();
    let (out, _, status) = ch.exec_collect("head -c 4000000 /dev/zero").unwrap();
    assert_eq!((out.len(), status), (4_000_000, Some(0)));
    let server_rekeys = h.rekey_count();
    assert!(server_rekeys >= 2, "expected server-initiated re-keys, got {server_rekeys}");
    // Explicit re-key, then the connection still works.
    h.rekey_now().unwrap();
    assert_eq!(h.rekey_count(), server_rekeys + 1);
    let mut ch = h.channel_open_session().unwrap();
    let (out, _, _) = ch.exec_collect("echo after-rekey").unwrap();
    assert_eq!(String::from_utf8_lossy(&out), "after-rekey\n");
    h.disconnect(11, "bye", "").unwrap();

    // Client side: a small limit makes us start the re-keys while sending.
    let kh = KnownHosts::load(e.dir.join("known_hosts")).unwrap();
    let cfg = Config { rekey_limit: 200_000, ..Config::default() };
    let mut h = client::connect(Arc::new(cfg), ("127.0.0.1", e.port), KnownHostsHandler::new("127.0.0.1", e.port, kh)).unwrap();
    let key = PrivateKey::from_openssh(&std::fs::read_to_string(e.dir.join("id_ed25519")).unwrap()).unwrap();
    assert!(h.authenticate_publickey(&e.user, &key).unwrap());
    let mut ch = h.channel_open_session().unwrap();
    ch.exec(true, "wc -c").unwrap();
    ch.data(&vec![b'y'; 2_000_000]).unwrap();
    ch.eof().unwrap();
    let mut out = Vec::new();
    while let Some(m) = ch.wait().unwrap() {
        if let rstd_ssh::ChannelMsg::Data { data } = m {
            out.extend_from_slice(&data);
        }
    }
    assert_eq!(String::from_utf8_lossy(&out).trim(), "2000000");
    assert!(h.rekey_count() >= 5, "expected client-initiated re-keys, got {}", h.rekey_count());
}

#[test]
fn aes_ctr_with_every_mac() {
    let e = need_env!();
    let key = PrivateKey::from_openssh(&std::fs::read_to_string(e.dir.join("id_ed25519")).unwrap()).unwrap();
    for cipher in ["aes128-ctr", "aes256-ctr"] {
        for mac in client::MACS {
            let kh = KnownHosts::load(e.dir.join("known_hosts")).unwrap();
            let cfg = Config { ciphers: vec![cipher.into()], macs: vec![mac.to_string()], ..Config::default() };
            let mut h = client::connect(Arc::new(cfg), ("127.0.0.1", e.port), KnownHostsHandler::new("127.0.0.1", e.port, kh))
                .unwrap_or_else(|err| panic!("{cipher}/{mac}: {err}"));
            assert!(h.authenticate_publickey(&e.user, &key).unwrap(), "{cipher}/{mac}: auth");
            // 1.5 MB out crosses the server's 1M rekey limit under this cipher.
            let mut ch = h.channel_open_session().unwrap();
            let (out, _, st) = ch.exec_collect("head -c 1500000 /dev/urandom | tee /tmp/rstd-aes.bin | sha256sum; cat /tmp/rstd-aes.bin").unwrap();
            assert_eq!(st, Some(0), "{cipher}/{mac}");
            let (sum, data) = out.split_at(out.iter().position(|&b| b == b'\n').unwrap() + 1);
            assert_eq!(data.len(), 1_500_000, "{cipher}/{mac}");
            let ours: String = rstd_ssh::crypto::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
            assert!(String::from_utf8_lossy(sum).starts_with(&ours), "{cipher}/{mac}: data corrupted");
            h.rekey_now().unwrap();
            let mut ch = h.channel_open_session().unwrap();
            ch.exec(true, "wc -c").unwrap();
            ch.data(&vec![b'z'; 300_000]).unwrap();
            ch.eof().unwrap();
            let mut got = Vec::new();
            while let Some(m) = ch.wait().unwrap() {
                if let rstd_ssh::ChannelMsg::Data { data } = m {
                    got.extend_from_slice(&data);
                }
            }
            assert_eq!(String::from_utf8_lossy(&got).trim(), "300000", "{cipher}/{mac}");
            assert!(h.rekey_count() >= 2, "{cipher}/{mac}: rekeys {}", h.rekey_count());
            h.disconnect(11, "bye", "").unwrap();
        }
    }
}

#[test]
fn host_certificate_via_cert_authority() {
    let e = need_env!();
    // trusted only through @cert-authority (no plain key line)
    let mut h = connect(&e, "ca_known_hosts").expect("certificate accepted");
    let key = PrivateKey::from_openssh(&std::fs::read_to_string(e.dir.join("id_ed25519")).unwrap()).unwrap();
    assert!(h.authenticate_publickey(&e.user, &key).unwrap());
    let mut ch = h.channel_open_session().unwrap();
    let (out, _, _) = ch.exec_collect("echo cert-ok").unwrap();
    assert_eq!(String::from_utf8_lossy(&out), "cert-ok\n");
    h.rekey_now().unwrap();
    // a different CA is refused; the plain known_hosts entry still works
    assert!(connect(&e, "wrong_ca_known_hosts").is_err());
    assert!(connect(&e, "known_hosts").is_ok());
}
