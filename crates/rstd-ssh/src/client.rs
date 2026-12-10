//! Blocking SSH-2 client. Names follow `russh::client` where the shapes fit
//! (`Config`, `Handler::check_server_key`, `connect`, `Handle`,
//! `authenticate_publickey`, `channel_open_session`, `Channel::exec`,
//! `Channel::wait` returning `ChannelMsg`), but calls are synchronous.
//!
//! Algorithms: kex `curve25519-sha256` (RFC 8731) with OpenSSH strict KEX
//! (`kex-strict-c-v00@openssh.com`, Terrapin countermeasure), host key
//! `ssh-ed25519` (RFC 8709), cipher `chacha20-poly1305@openssh.com`,
//! compression `none`. Re-keying (RFC 4253 §9) is done when the server
//! sends KEXINIT and when `Config::rekey_limit` bytes have passed; the
//! session id stays the first exchange hash and the host key must not change.

use std::collections::VecDeque;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rstd_crypto::{os_random, x25519_public, x25519_shared, OpenSshChaCha, Sha256};

use crate::keys::{PrivateKey, PublicKey, ED25519};
use crate::known_hosts::KnownHosts;
use crate::transport::Transport;
use crate::wire::{proto, Error, Reader, Result, Writer};

pub(crate) mod msg {
    pub const DISCONNECT: u8 = 1;
    pub const IGNORE: u8 = 2;
    pub const UNIMPLEMENTED: u8 = 3;
    pub const DEBUG: u8 = 4;
    pub const SERVICE_REQUEST: u8 = 5;
    pub const SERVICE_ACCEPT: u8 = 6;
    pub const EXT_INFO: u8 = 7;
    pub const KEXINIT: u8 = 20;
    pub const NEWKEYS: u8 = 21;
    pub const KEX_ECDH_INIT: u8 = 30;
    pub const KEX_ECDH_REPLY: u8 = 31;
    pub const USERAUTH_REQUEST: u8 = 50;
    pub const USERAUTH_FAILURE: u8 = 51;
    pub const USERAUTH_SUCCESS: u8 = 52;
    pub const USERAUTH_BANNER: u8 = 53;
    pub const GLOBAL_REQUEST: u8 = 80;
    pub const REQUEST_FAILURE: u8 = 82;
    pub const CHANNEL_OPEN: u8 = 90;
    pub const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
    pub const CHANNEL_OPEN_FAILURE: u8 = 92;
    pub const CHANNEL_WINDOW_ADJUST: u8 = 93;
    pub const CHANNEL_DATA: u8 = 94;
    pub const CHANNEL_EXTENDED_DATA: u8 = 95;
    pub const CHANNEL_EOF: u8 = 96;
    pub const CHANNEL_CLOSE: u8 = 97;
    pub const CHANNEL_REQUEST: u8 = 98;
    pub const CHANNEL_SUCCESS: u8 = 99;
    pub const CHANNEL_FAILURE: u8 = 100;
}

const KEX_ALGS: &[&str] = &["curve25519-sha256", "curve25519-sha256@libssh.org"];
const KEX_STRICT_C: &str = "kex-strict-c-v00@openssh.com";
const KEX_STRICT_S: &str = "kex-strict-s-v00@openssh.com";
const CIPHER: &str = "chacha20-poly1305@openssh.com";
// The AEAD cipher ignores the MAC, but the lists still have to intersect.
const MACS: &[&str] = &["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512"];

const WINDOW: u32 = 2 * 1024 * 1024;
const MAX_PACKET: u32 = 32 * 1024;

/// Client settings (subset of `russh::client::Config`).
#[derive(Debug, Clone)]
pub struct Config {
    pub client_id: String,
    pub inactivity_timeout: Option<Duration>,
    pub connect_timeout: Option<Duration>,
    /// Re-key after this many bytes (sent plus received) under one set of
    /// keys. Default 1 GiB.
    pub rekey_limit: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            client_id: format!("SSH-2.0-RStd_{}", env!("CARGO_PKG_VERSION")),
            inactivity_timeout: Some(Duration::from_secs(60)),
            connect_timeout: Some(Duration::from_secs(15)),
            rekey_limit: 1 << 30,
        }
    }
}

/// Decides whether the server's host key is trusted. There is deliberately
/// no implementation that accepts every key.
pub trait Handler {
    /// Return `Ok(true)` to trust the key; `Ok(false)` or an error aborts.
    fn check_server_key(&mut self, server_public_key: &PublicKey) -> Result<bool>;
}

/// Checks the host key against an OpenSSH `known_hosts` file.
pub struct KnownHostsHandler {
    pub host: String,
    pub port: u16,
    pub known_hosts: KnownHosts,
}

impl KnownHostsHandler {
    pub fn new(host: impl Into<String>, port: u16, known_hosts: KnownHosts) -> Self {
        KnownHostsHandler { host: host.into(), port, known_hosts }
    }
}

impl Handler for KnownHostsHandler {
    fn check_server_key(&mut self, key: &PublicKey) -> Result<bool> {
        self.known_hosts.verify(&self.host, self.port, key).map(|()| true)
    }
}

/// An authenticated-or-not SSH connection.
pub struct Handle {
    t: Transport,
    session_id: Vec<u8>,
    server_version: String,
    server_key: PublicKey,
    next_channel: u32,
    authenticated: bool,
    client_id: String,
    strict: bool,
    rekey_limit: u64,
    rekeys: u32,
    /// Packets that arrived while we waited for the server's KEXINIT.
    inbox: VecDeque<Vec<u8>>,
}

fn name_list(v: &[&str]) -> String {
    v.join(",")
}

fn choose(category: &'static str, ours: &[&str], theirs: &str) -> Result<String> {
    let t: Vec<&str> = theirs.split(',').collect();
    ours.iter().find(|a| t.contains(a)).map(|a| a.to_string()).ok_or(Error::NoCommonAlgorithm(category))
}

/// Connect, run the key exchange and verify the host key through `handler`.
pub fn connect<A: ToSocketAddrs, H: Handler>(config: Arc<Config>, addrs: A, mut handler: H) -> Result<Handle> {
    let mut last = None;
    let mut stream = None;
    for a in addrs.to_socket_addrs()? {
        let r = match config.connect_timeout {
            Some(t) => TcpStream::connect_timeout(&a, t),
            None => TcpStream::connect(a),
        };
        match r {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let stream = match stream {
        Some(s) => s,
        None => return Err(last.map(Error::Io).unwrap_or_else(|| Error::Protocol("no address".into()))),
    };
    stream.set_read_timeout(config.inactivity_timeout)?;
    stream.set_nodelay(true)?;
    let mut t = Transport::new(stream)?;
    let server_version = t.exchange_versions(&config.client_id)?;

    let i_c = our_kexinit(true);
    t.send(&i_c)?;
    let i_s = t.recv()?;
    if i_s.first() != Some(&msg::KEXINIT) {
        return proto("first server packet is not KEXINIT");
    }
    let strict = read_server_kexinit(&mut t, &i_s)?;
    let mut check = |k: &PublicKey| handler.check_server_key(k);
    let (session_id, server_key) = run_kex(&mut t, &config.client_id, &server_version, &i_c, &i_s, !strict, strict, None, &mut check)?;

    let mut h = Handle {
        t,
        session_id,
        server_version,
        server_key,
        next_channel: 0,
        authenticated: false,
        client_id: config.client_id.clone(),
        strict,
        rekey_limit: config.rekey_limit,
        rekeys: 0,
        inbox: VecDeque::new(),
    };
    let mut w = Writer::new();
    w.byte(msg::SERVICE_REQUEST).str("ssh-userauth");
    h.t.send(&w.0)?;
    loop {
        let p = h.next()?;
        match p[0] {
            msg::SERVICE_ACCEPT => break,
            msg::EXT_INFO => continue,
            m => return proto(format!("expected SERVICE_ACCEPT, got {m}")),
        }
    }
    Ok(h)
}

fn our_kexinit(initial: bool) -> Vec<u8> {
    let mut cookie = [0u8; 16];
    os_random(&mut cookie);
    let mut kex_list: Vec<&str> = KEX_ALGS.to_vec();
    if initial {
        kex_list.push(KEX_STRICT_C);
    }
    let mut w = Writer::new();
    w.byte(msg::KEXINIT).raw(&cookie);
    w.str(&name_list(&kex_list)).str(ED25519).str(CIPHER).str(CIPHER);
    w.str(&name_list(MACS)).str(&name_list(MACS)).str("none").str("none").str("").str("");
    w.bool(false).u32(0);
    w.0
}

/// Check the server's KEXINIT; returns whether it offers strict KEX.
/// A wrongly guessed first kex packet is read and dropped.
fn read_server_kexinit(t: &mut Transport, i_s: &[u8]) -> Result<bool> {
    let mut r = Reader::new(&i_s[1..]);
    r.raw(16)?;
    let s_kex = r.str()?;
    let s_hostkey = r.str()?;
    let s_enc_cs = r.str()?;
    let s_enc_sc = r.str()?;
    let s_mac_cs = r.str()?;
    let s_mac_sc = r.str()?;
    let s_cmp_cs = r.str()?;
    let s_cmp_sc = r.str()?;
    let _ = (r.str()?, r.str()?);
    let first_follows = r.bool()?;
    choose("kex", KEX_ALGS, s_kex)?;
    choose("host key", &[ED25519], s_hostkey)?;
    choose("cipher (client to server)", &[CIPHER], s_enc_cs)?;
    choose("cipher (server to client)", &[CIPHER], s_enc_sc)?;
    choose("mac", MACS, s_mac_cs)?;
    choose("mac", MACS, s_mac_sc)?;
    choose("compression", &["none"], s_cmp_cs)?;
    choose("compression", &["none"], s_cmp_sc)?;
    if first_follows && !s_kex.starts_with(KEX_ALGS[0]) {
        t.recv()?;
    }
    Ok(s_kex.split(',').any(|a| a == KEX_STRICT_S))
}

/// ECDH, host key check, NEWKEYS and switch to the new keys. `session_id`
/// is `None` for the first exchange (H becomes the session id) and the
/// original id on re-key (RFC 4253 §7.2). Returns (H, host key).
#[allow(clippy::too_many_arguments)]
fn run_kex(
    t: &mut Transport,
    client_id: &str,
    server_version: &str,
    i_c: &[u8],
    i_s: &[u8],
    allow_noise: bool,
    reset_seq: bool,
    session_id: Option<&[u8]>,
    check: &mut dyn FnMut(&PublicKey) -> Result<bool>,
) -> Result<(Vec<u8>, PublicKey)> {
    let mut e = [0u8; 32];
    os_random(&mut e);
    let q_c = x25519_public(&e);
    let mut w = Writer::new();
    w.byte(msg::KEX_ECDH_INIT).string(&q_c);
    t.send(&w.0)?;

    let reply = loop {
        let p = t.recv()?;
        match p.first() {
            Some(&msg::KEX_ECDH_REPLY) => break p,
            Some(&(msg::IGNORE | msg::DEBUG)) if allow_noise => continue,
            Some(&msg::DISCONNECT) => return Err(disconnect_err(&p)),
            other => return proto(format!("unexpected message {other:?} during key exchange")),
        }
    };
    let mut r = Reader::new(&reply[1..]);
    let k_s = r.string()?;
    let q_s: [u8; 32] = r.string()?.try_into().or_else(|_| proto("bad server ephemeral key length"))?;
    let sig = r.string()?;
    let server_key = PublicKey::from_blob(k_s)?;
    if !check(&server_key)? {
        return Err(Error::UnknownHostKey { fingerprint: server_key.fingerprint() });
    }
    let k = x25519_shared(&e, &q_s).ok_or_else(|| Error::Protocol("invalid server ephemeral key".into()))?;
    let mut hw = Writer::new();
    hw.str(client_id).str(server_version).string(i_c).string(i_s).string(k_s);
    hw.string(&q_c).string(&q_s).mpint(&k);
    let h = Sha256::digest(&hw.0);
    if !server_key.verify_ssh_signature(&h, sig) {
        return Err(Error::BadHostSignature);
    }
    let sid: Vec<u8> = session_id.map(|s| s.to_vec()).unwrap_or_else(|| h.to_vec());

    let mut kw = Writer::new();
    kw.mpint(&k);
    let k_mpint = kw.0;
    let derive = |letter: u8| -> [u8; 64] {
        let mut s = Sha256::new();
        s.update(&k_mpint);
        s.update(&h);
        s.update(&[letter]);
        s.update(&sid);
        let k1 = s.finalize();
        let mut s = Sha256::new();
        s.update(&k_mpint);
        s.update(&h);
        s.update(&k1);
        let k2 = s.finalize();
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&k1);
        out[32..].copy_from_slice(&k2);
        out
    };
    let key_cs = derive(b'C');
    let key_sc = derive(b'D');

    t.send(&[msg::NEWKEYS])?;
    t.set_tx(OpenSshChaCha::new(&key_cs));
    if reset_seq {
        t.tx_seq = 0;
    }
    loop {
        let p = t.recv()?;
        match p.first() {
            Some(&msg::NEWKEYS) => break,
            Some(&(msg::IGNORE | msg::DEBUG)) if allow_noise => continue,
            Some(&msg::DISCONNECT) => return Err(disconnect_err(&p)),
            other => return proto(format!("expected NEWKEYS, got {other:?}")),
        }
    }
    t.set_rx(OpenSshChaCha::new(&key_sc));
    if reset_seq {
        t.rx_seq = 0;
    }
    t.bytes = 0;
    Ok((h.to_vec(), server_key))
}

fn disconnect_err(p: &[u8]) -> Error {
    let mut r = Reader::new(&p[1..]);
    let reason = r.u32().unwrap_or(0);
    let description = r.str().unwrap_or("").to_string();
    Error::Disconnect { reason, description }
}

impl Handle {
    pub fn server_version(&self) -> &str {
        &self.server_version
    }
    pub fn server_key(&self) -> &PublicKey {
        &self.server_key
    }
    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Next message for the upper layers; transport-level noise is handled here.
    fn next(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(p) = self.inbox.pop_front() {
                return Ok(p);
            }
            if self.t.bytes >= self.rekey_limit {
                self.rekey(None)?;
                continue;
            }
            let p = self.t.recv()?;
            match p.first() {
                None => return proto("empty packet"),
                Some(&msg::DISCONNECT) => return Err(disconnect_err(&p)),
                Some(&(msg::IGNORE | msg::DEBUG | msg::UNIMPLEMENTED)) => continue,
                Some(&msg::KEXINIT) => {
                    self.rekey(Some(p))?;
                    continue;
                }
                Some(&msg::GLOBAL_REQUEST) => {
                    let mut r = Reader::new(&p[1..]);
                    let _name = r.string()?;
                    if r.bool()? {
                        self.send(&[msg::REQUEST_FAILURE])?;
                    }
                    continue;
                }
                Some(_) => return Ok(p),
            }
        }
    }

    /// Send a packet, re-keying first once `Config::rekey_limit` bytes
    /// have passed under the current keys.
    pub(crate) fn send(&mut self, payload: &[u8]) -> Result<()> {
        if self.t.bytes >= self.rekey_limit {
            self.rekey(None)?;
        }
        self.t.send(payload)
    }

    /// Start a key re-exchange now (RFC 4253 §9).
    pub fn rekey_now(&mut self) -> Result<()> {
        self.rekey(None)
    }

    /// Number of completed re-key exchanges on this connection.
    pub fn rekey_count(&self) -> u32 {
        self.rekeys
    }

    /// Re-key. `server_kexinit` is set when the server started it. Packets
    /// that arrive before the server's KEXINIT are queued for the caller.
    /// The host key must be the same as in the first exchange.
    fn rekey(&mut self, server_kexinit: Option<Vec<u8>>) -> Result<()> {
        let i_c = our_kexinit(false);
        self.t.send(&i_c)?;
        let i_s = match server_kexinit {
            Some(p) => p,
            None => loop {
                let p = self.t.recv()?;
                match p.first() {
                    Some(&msg::KEXINIT) => break p,
                    Some(&msg::DISCONNECT) => return Err(disconnect_err(&p)),
                    Some(&(msg::IGNORE | msg::DEBUG | msg::UNIMPLEMENTED)) => continue,
                    None => return proto("empty packet"),
                    Some(_) => self.inbox.push_back(p),
                }
            },
        };
        read_server_kexinit(&mut self.t, &i_s)?;
        let expected = self.server_key.clone();
        let mut check = |k: &PublicKey| -> Result<bool> {
            if *k == expected {
                Ok(true)
            } else {
                proto("host key changed during re-key")
            }
        };
        let sid = self.session_id.clone();
        run_kex(&mut self.t, &self.client_id, &self.server_version, &i_c, &i_s, true, self.strict, Some(&sid), &mut check)?;
        self.rekeys += 1;
        Ok(())
    }

    /// Public-key authentication (signature sent directly, no probe).
    /// Returns `Ok(false)` if the server refused the key.
    pub fn authenticate_publickey(&mut self, user: &str, key: &PrivateKey) -> Result<bool> {
        let blob = key.public_blob();
        let alg = key.algorithm();
        let mut signed = Writer::new();
        signed.string(&self.session_id).byte(msg::USERAUTH_REQUEST).str(user).str("ssh-connection");
        signed.str("publickey").bool(true).str(alg).string(&blob);
        let sig = key.sign_ssh(&signed.0);
        let mut w = Writer::new();
        w.byte(msg::USERAUTH_REQUEST).str(user).str("ssh-connection").str("publickey").bool(true);
        w.str(alg).string(&blob).string(&sig);
        self.send(&w.0)?;
        loop {
            let p = self.next()?;
            match p[0] {
                msg::USERAUTH_BANNER | msg::EXT_INFO => continue,
                msg::USERAUTH_SUCCESS => {
                    self.authenticated = true;
                    return Ok(true);
                }
                msg::USERAUTH_FAILURE => return Ok(false),
                m => return proto(format!("unexpected message {m} during authentication")),
            }
        }
    }

    /// Open a `session` channel.
    pub fn channel_open_session(&mut self) -> Result<Channel<'_>> {
        if !self.authenticated {
            return Err(Error::Channel("not authenticated".into()));
        }
        let local = self.next_channel;
        self.next_channel += 1;
        let mut w = Writer::new();
        w.byte(msg::CHANNEL_OPEN).str("session").u32(local).u32(WINDOW).u32(MAX_PACKET);
        self.send(&w.0)?;
        let p = self.next()?;
        let mut r = Reader::new(&p[1..]);
        match p[0] {
            msg::CHANNEL_OPEN_CONFIRMATION => {
                if r.u32()? != local {
                    return proto("confirmation for another channel");
                }
                let remote = r.u32()?;
                let remote_window = r.u32()?;
                let remote_max = r.u32()?;
                return Ok(Channel {
                    h: self,
                    local,
                    remote,
                    remote_window,
                    remote_max,
                    consumed: 0,
                    pending: VecDeque::new(),
                    closed: false,
                    close_sent: false,
                });
            }
            msg::CHANNEL_OPEN_FAILURE => {
                r.u32()?;
                let code = r.u32()?;
                let desc = r.str()?;
                return Err(Error::Channel(format!("open failed ({code}): {desc}")));
            }
            m => return proto(format!("unexpected message {m} while opening channel")),
        }
    }

    /// Send SSH_MSG_DISCONNECT and close the socket.
    pub fn disconnect(mut self, reason: u32, description: &str, language: &str) -> Result<()> {
        let mut w = Writer::new();
        w.byte(msg::DISCONNECT).u32(reason).str(description).str(language);
        let r = self.t.send(&w.0);
        self.t.shutdown();
        r
    }
}

/// Events delivered by [`Channel::wait`] (same names as `russh::ChannelMsg`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelMsg {
    Data { data: Vec<u8> },
    ExtendedData { data: Vec<u8>, ext: u32 },
    Eof,
    Close,
    Success,
    Failure,
    ExitStatus { exit_status: u32 },
    ExitSignal { signal_name: String, core_dumped: bool, error_message: String },
}

pub struct Channel<'a> {
    h: &'a mut Handle,
    local: u32,
    remote: u32,
    remote_window: u32,
    remote_max: u32,
    consumed: u32,
    pending: VecDeque<ChannelMsg>,
    closed: bool,
    close_sent: bool,
}

impl Channel<'_> {
    pub fn id(&self) -> u32 {
        self.local
    }

    fn request(&mut self, kind: &str, want_reply: bool, extra: &[u8]) -> Result<()> {
        let mut w = Writer::new();
        w.byte(msg::CHANNEL_REQUEST).u32(self.remote).str(kind).bool(want_reply).raw(extra);
        self.h.send(&w.0)
    }

    /// Run a command (`exec` request).
    pub fn exec(&mut self, want_reply: bool, command: impl AsRef<[u8]>) -> Result<()> {
        let mut x = Writer::new();
        x.string(command.as_ref());
        self.request("exec", want_reply, &x.0)
    }

    /// Start a subsystem such as `sftp`.
    pub fn request_subsystem(&mut self, want_reply: bool, name: &str) -> Result<()> {
        let mut x = Writer::new();
        x.str(name);
        self.request("subsystem", want_reply, &x.0)
    }

    /// Send data, respecting the peer's window and maximum packet size.
    pub fn data(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            while self.remote_window == 0 {
                if self.closed {
                    return Err(Error::Channel("closed by peer".into()));
                }
                if let Some(m) = self.read_one()? {
                    self.pending.push_back(m);
                }
            }
            let n = data.len().min(self.remote_window as usize).min(self.remote_max.saturating_sub(64).max(1) as usize);
            let mut w = Writer::new();
            w.byte(msg::CHANNEL_DATA).u32(self.remote).string(&data[..n]);
            self.h.send(&w.0)?;
            self.remote_window -= n as u32;
            data = &data[n..];
        }
        Ok(())
    }

    pub fn eof(&mut self) -> Result<()> {
        let mut w = Writer::new();
        w.byte(msg::CHANNEL_EOF).u32(self.remote);
        self.h.send(&w.0)
    }

    pub fn close(&mut self) -> Result<()> {
        if self.close_sent {
            return Ok(());
        }
        self.close_sent = true;
        let mut w = Writer::new();
        w.byte(msg::CHANNEL_CLOSE).u32(self.remote);
        self.h.send(&w.0)
    }

    /// Next event, or `None` once the channel is closed.
    pub fn wait(&mut self) -> Result<Option<ChannelMsg>> {
        if let Some(m) = self.pending.pop_front() {
            return Ok(Some(m));
        }
        loop {
            if self.closed {
                return Ok(None);
            }
            if let Some(m) = self.read_one()? {
                return Ok(Some(m));
            }
        }
    }

    /// Read one packet; returns an event for the caller, or `None` for
    /// internal bookkeeping (window adjust).
    fn read_one(&mut self) -> Result<Option<ChannelMsg>> {
        let p = self.h.next()?;
        let mut r = Reader::new(&p[1..]);
        let id = r.u32()?;
        if id != self.local {
            return proto(format!("message {} for unknown channel {id}", p[0]));
        }
        Ok(Some(match p[0] {
            msg::CHANNEL_WINDOW_ADJUST => {
                self.remote_window = self.remote_window.saturating_add(r.u32()?);
                return Ok(None);
            }
            msg::CHANNEL_DATA | msg::CHANNEL_EXTENDED_DATA => {
                let ext = if p[0] == msg::CHANNEL_EXTENDED_DATA { Some(r.u32()?) } else { None };
                let data = r.string()?.to_vec();
                self.consumed += data.len() as u32;
                if self.consumed >= WINDOW / 2 {
                    let mut w = Writer::new();
                    w.byte(msg::CHANNEL_WINDOW_ADJUST).u32(self.remote).u32(self.consumed);
                    self.h.send(&w.0)?;
                    self.consumed = 0;
                }
                match ext {
                    Some(ext) => ChannelMsg::ExtendedData { data, ext },
                    None => ChannelMsg::Data { data },
                }
            }
            msg::CHANNEL_EOF => ChannelMsg::Eof,
            msg::CHANNEL_CLOSE => {
                self.closed = true;
                self.close()?;
                ChannelMsg::Close
            }
            msg::CHANNEL_SUCCESS => ChannelMsg::Success,
            msg::CHANNEL_FAILURE => ChannelMsg::Failure,
            msg::CHANNEL_REQUEST => {
                let kind = r.str()?.to_string();
                let want_reply = r.bool()?;
                match kind.as_str() {
                    "exit-status" => ChannelMsg::ExitStatus { exit_status: r.u32()? },
                    "exit-signal" => ChannelMsg::ExitSignal {
                        signal_name: r.str()?.to_string(),
                        core_dumped: r.bool()?,
                        error_message: r.str()?.to_string(),
                    },
                    _ => {
                        if want_reply {
                            let mut w = Writer::new();
                            w.byte(msg::CHANNEL_FAILURE).u32(self.remote);
                            self.h.send(&w.0)?;
                        }
                        return Ok(None);
                    }
                }
            }
            m => return proto(format!("unexpected channel message {m}")),
        }))
    }

    /// Convenience: run `command`, collect stdout/stderr and the exit status.
    pub fn exec_collect(&mut self, command: &str) -> Result<(Vec<u8>, Vec<u8>, Option<u32>)> {
        self.exec(true, command)?;
        let (mut out, mut err, mut status) = (Vec::new(), Vec::new(), None);
        while let Some(m) = self.wait()? {
            match m {
                ChannelMsg::Data { data } => out.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, .. } => err.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                ChannelMsg::Failure => return Err(Error::Channel("exec refused".into())),
                _ => {}
            }
        }
        Ok((out, err, status))
    }
}
