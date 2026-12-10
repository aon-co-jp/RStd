//! mlkem768x25519-sha256 against a real OpenSSH 9.9+ server. Runs only when
//! RSTD_SSH_PQ_HOST, RSTD_SSH_PQ_USER, RSTD_SSH_PQ_KEY (private key path) and
//! RSTD_SSH_PQ_KNOWN_HOSTS are set; the command run is read-only.

use std::sync::Arc;

use rstd_ssh::client::{self, Config, KnownHostsHandler};
use rstd_ssh::{KnownHosts, PrivateKey};

#[test]
fn mlkem768x25519_against_real_openssh() {
    let (Ok(host), Ok(user), Ok(key), Ok(kh)) = (
        std::env::var("RSTD_SSH_PQ_HOST"),
        std::env::var("RSTD_SSH_PQ_USER"),
        std::env::var("RSTD_SSH_PQ_KEY"),
        std::env::var("RSTD_SSH_PQ_KNOWN_HOSTS"),
    ) else {
        eprintln!("skipped: RSTD_SSH_PQ_* not set");
        return;
    };
    let port: u16 = std::env::var("RSTD_SSH_PQ_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(22);
    let key = PrivateKey::from_openssh(&std::fs::read_to_string(key).unwrap()).unwrap();
    // Only the hybrid is offered, so the connection fails unless it is used.
    let cfg = Config { kex: vec!["mlkem768x25519-sha256".into()], ..Config::default() };
    let kh = KnownHosts::load(kh).unwrap();
    let mut h = client::connect(Arc::new(cfg), (host.as_str(), port), KnownHostsHandler::new(&host, port, kh)).unwrap();
    assert!(h.authenticate_publickey(&user, &key).unwrap());
    let mut ch = h.channel_open_session().unwrap();
    let (out, _, st) = ch.exec_collect("echo rstd-pq-ok").unwrap();
    assert_eq!(st, Some(0));
    assert_eq!(String::from_utf8_lossy(&out).trim(), "rstd-pq-ok");
    h.rekey_now().unwrap();
    let mut ch = h.channel_open_session().unwrap();
    let (out, _, _) = ch.exec_collect("head -c 300000 /dev/zero | wc -c").unwrap();
    assert_eq!(String::from_utf8_lossy(&out).trim(), "300000");
    assert!(h.rekey_count() >= 1);
    h.disconnect(11, "bye", "").unwrap();
}
