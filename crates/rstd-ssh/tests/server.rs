//! Our client against our server (both key exchanges, publickey and
//! password, SFTP), plus an optional run of the real OpenSSH `sftp` client
//! when `RSTD_SSH_OPENSSH_SFTP` names its executable.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rstd_ssh::client::{self, Config, KnownHostsHandler};
use rstd_ssh::server::{self, AuthKey, Subsystem};
use rstd_ssh::sftp::SftpSession;
use rstd_ssh::sftp_server::SftpServer;
use rstd_ssh::{KnownHosts, PrivateKey};

struct H {
    allowed: Vec<AuthKey>,
    root: PathBuf,
}

impl server::Handler for H {
    fn auth_publickey(&mut self, _user: &str, key: &AuthKey) -> bool {
        self.allowed.contains(key)
    }
    fn auth_password(&mut self, user: &str, password: &str) -> bool {
        user == "u" && server::password_eq("pw-123", password)
    }
    fn subsystem(&mut self, _user: &str, name: &str) -> Option<Box<dyn Subsystem>> {
        (name == "sftp").then(|| Box::new(SftpServer::new(&self.root).unwrap()) as Box<dyn Subsystem>)
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rstd-ssh-server-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Start a server accepting `conns` connections; returns its port.
fn start(host: PrivateKey, allowed: Vec<AuthKey>, root: &Path, conns: usize) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let root = root.to_path_buf();
    let mut cfg = server::Config::new(host);
    cfg.auth_rejection_time = std::time::Duration::from_millis(10);
    std::thread::spawn(move || {
        for s in l.incoming().take(conns) {
            let s = s.unwrap();
            let cfg = cfg.clone();
            let mut h = H { allowed: allowed.clone(), root: root.clone() };
            std::thread::spawn(move || {
                let _ = server::serve(&cfg, s, &mut h);
            });
        }
    });
    port
}

fn known(host: &PrivateKey, port: u16) -> KnownHostsHandler {
    let kh = KnownHosts::parse(&format!("[127.0.0.1]:{port} {}\n", host.public_key().to_openssh()));
    KnownHostsHandler::new("127.0.0.1", port, kh)
}

#[test]
fn rstd_client_against_rstd_server() {
    let host = PrivateKey::generate_ed25519();
    let user = PrivateKey::generate_ed25519();
    let root = scratch("self");
    std::fs::write(root.join("hello.txt"), b"hi").unwrap();
    let allowed = vec![AuthKey::from_openssh(&user.public_openssh()).unwrap()];
    let port = start(host.clone(), allowed, &root, 6);

    for kex in ["mlkem768x25519-sha256", "curve25519-sha256"] {
        for cipher in ["chacha20-poly1305@openssh.com", "aes256-ctr"] {
            let cfg = Config { kex: vec![kex.into()], ciphers: vec![cipher.into()], ..Config::default() };
            let mut h = client::connect(Arc::new(cfg), ("127.0.0.1", port), known(&host, port)).unwrap();
            assert!(h.authenticate_publickey("u", &user).unwrap(), "{kex} {cipher}");
            let mut ch = h.channel_open_session().unwrap();
            ch.request_subsystem(true, "sftp").unwrap();
            let mut s = SftpSession::new(ch).unwrap();
            assert_eq!(s.read("/hello.txt").unwrap(), b"hi");
            let big: Vec<u8> = (0..700_000u32).map(|i| (i * 7 % 251) as u8).collect();
            let name = format!("/d-{kex}-{cipher}");
            s.create_dir(&name).unwrap();
            s.write(&format!("{name}/big.bin"), &big).unwrap();
            assert_eq!(s.read(&format!("{name}/big.bin")).unwrap(), big);
            assert_eq!(s.metadata(&format!("{name}/big.bin")).unwrap().size, Some(big.len() as u64));
            let list: Vec<String> = s.read_dir(&name).unwrap().into_iter().map(|e| e.file_name).collect();
            assert_eq!(list, vec!["big.bin".to_string()]);
            // Escaping the root is refused.
            assert!(s.read("/../outside.txt").is_err());
            assert!(s.read("../../etc/passwd").is_err());
            s.rename(&format!("{name}/big.bin"), &format!("{name}/b2.bin")).unwrap();
            s.set_metadata(&format!("{name}/b2.bin"), Some(10), None, Some(1_700_000_000)).unwrap();
            let m = std::fs::metadata(root.join(name.trim_start_matches('/')).join("b2.bin")).unwrap();
            assert_eq!(m.len(), 10);
            assert_eq!(m.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(), 1_700_000_000);
            s.remove_file(&format!("{name}/b2.bin")).unwrap();
            s.remove_dir(&name).unwrap();
            s.close().unwrap();
            h.disconnect(11, "bye", "").unwrap();
        }
    }

    // Password auth; wrong password and unknown key are refused.
    let mut h = client::connect(Arc::new(Config::default()), ("127.0.0.1", port), known(&host, port)).unwrap();
    assert!(!h.authenticate_password("u", "wrong").unwrap());
    assert!(!h.authenticate_publickey("u", &PrivateKey::generate_ed25519()).unwrap());
    assert!(h.authenticate_password("u", "pw-123").unwrap());
    // exec is not offered.
    let mut ch = h.channel_open_session().unwrap();
    ch.exec(true, "id").unwrap();
    assert!(matches!(ch.wait().unwrap(), Some(rstd_ssh::ChannelMsg::Failure)));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn wrong_host_key_is_refused_by_the_client() {
    let host = PrivateKey::generate_ed25519();
    let root = scratch("wrong");
    let port = start(host, vec![], &root, 1);
    let other = PrivateKey::generate_ed25519();
    assert!(client::connect(Arc::new(Config::default()), ("127.0.0.1", port), known(&other, port)).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn openssh_sftp_client_against_rstd_server() {
    let Ok(sftp) = std::env::var("RSTD_SSH_OPENSSH_SFTP") else { return };
    let host = PrivateKey::generate_ed25519();
    let user = PrivateKey::generate_ed25519();
    let root = scratch("openssh");
    let work = scratch("openssh-client");
    let key_path = work.join("id_ed25519");
    std::fs::write(&key_path, user.to_openssh("test").unwrap()).unwrap();
    #[cfg(windows)]
    {
        // OpenSSH for Windows refuses keys other users can read.
        let me = std::env::var("USERNAME").unwrap();
        let ok = std::process::Command::new("icacls")
            .arg(&key_path)
            .args(["/inheritance:r", "/grant:r", &format!("{me}:F")])
            .output()
            .unwrap();
        assert!(ok.status.success());
    }
    let allowed = vec![AuthKey::from_openssh(&user.public_openssh()).unwrap()];
    let kex_list = ["mlkem768x25519-sha256", "curve25519-sha256"];
    let port = start(host.clone(), allowed, &root, kex_list.len());
    std::fs::write(work.join("known_hosts"), format!("[127.0.0.1]:{port} {}\n", host.public_key().to_openssh())).unwrap();
    let up: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(work.join("up.bin"), &up).unwrap();
    for kex in kex_list {
        let down = work.join(format!("down-{kex}.bin"));
        let batch = work.join("batch.txt");
        std::fs::write(
            &batch,
            format!("mkdir sub\nput {} sub/up.bin\nls -l sub\nrename sub/up.bin sub/moved.bin\nget sub/moved.bin {}\nrm sub/moved.bin\nrmdir sub\n", fwd(&work.join("up.bin")), fwd(&down)),
        )
        .unwrap();
        let out = std::process::Command::new(&sftp)
            .args(["-b"])
            .arg(&batch)
            .args(["-P", &port.to_string(), "-i"])
            .arg(&key_path)
            .arg(format!("-oUserKnownHostsFile={}", fwd(&work.join("known_hosts"))))
            .args(["-oStrictHostKeyChecking=yes", "-oIdentitiesOnly=yes", "-oBatchMode=yes", &format!("-oKexAlgorithms={kex}"), "u@127.0.0.1"])
            .output()
            .unwrap();
        let log = format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "{kex}: {log}");
        assert!(log.contains("up.bin"), "{log}");
        assert_eq!(std::fs::read(&down).unwrap(), up, "{kex}");
        assert!(!root.join("sub").exists());
    }
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&work);
}

fn fwd(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}
