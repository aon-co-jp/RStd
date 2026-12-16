//! SSH-2 server side (synchronous, one connection per call).
//!
//! [`serve`] runs one accepted TCP connection to the end: version
//! exchange, key exchange (mlkem768x25519-sha256 or curve25519-sha256 with
//! OpenSSH strict KEX), user authentication through a [`Handler`]
//! (publickey with ssh-ed25519 / rsa-sha2-256 / rsa-sha2-512, and
//! password), then session channels whose `subsystem` requests are served
//! by a [`Subsystem`] (for example [`crate::sftp_server::SftpServer`]).
//! Client-initiated re-keying is answered. `exec`, `shell`, `pty-req`,
//! port forwarding and agent forwarding are refused.
//!
//! Before authentication only USERAUTH messages are accepted; anything else
//! ends the connection (the Erlang/OTP CVE-2025-32433 lesson). The
//! signature algorithm must equal the one named in the request (russh
//! CVE-2026-111062), ssh-rsa (SHA-1) and RSA under 2048 bits are refused,
//! at most 16 channels may be open and a zero max packet size is refused.
//!
//! The listener loop (threads, limits) is left to the caller.

use std::collections::HashMap;
use std::net::TcpStream;
use std::time::Duration;

use rstd_crypto::{ct_eq, mlkem768_encaps, os_random, x25519_public, x25519_shared, RsaHash, RsaPublicKey, Sha256, MLKEM768_EK_LEN};

use crate::client::{make_cipher, msg, CIPHERS, KEX_ALGS, MACS};
use crate::keys::{PrivateKey, PublicKey, ED25519};
use crate::transport::Transport;
use crate::wire::{proto, Error, Reader, Result, Writer};

const MLKEM_KEX: &str = "mlkem768x25519-sha256";
const KEX_STRICT_C: &str = "kex-strict-c-v00@openssh.com";
const KEX_STRICT_S: &str = "kex-strict-s-v00@openssh.com";
const USERAUTH_PK_OK: u8 = 60;
const WINDOW: u32 = 2 * 1024 * 1024;
const MAX_PACKET: u32 = 32 * 1024;
/// Most authentication attempts per connection before disconnecting.
const MAX_AUTH_ATTEMPTS: u32 = 10;
/// Most channels open at once on one connection.
const MAX_CHANNELS: usize = 16;
/// Most output buffered for a channel whose window is exhausted.
const MAX_PENDING: usize = 8 * 1024 * 1024;

/// Server settings.
#[derive(Clone)]
pub struct Config {
    pub server_id: String,
    /// Host key (ssh-ed25519; see [`PrivateKey::generate_ed25519`]).
    pub host_key: PrivateKey,
    /// Delay after each failed authentication attempt.
    pub auth_rejection_time: Duration,
    pub inactivity_timeout: Option<Duration>,
    pub kex: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
}

impl Config {
    pub fn new(host_key: PrivateKey) -> Self {
        Config {
            server_id: format!("SSH-2.0-RStd_{}", env!("CARGO_PKG_VERSION")),
            host_key,
            auth_rejection_time: Duration::from_secs(1),
            inactivity_timeout: Some(Duration::from_secs(600)),
            kex: KEX_ALGS.iter().map(|s| s.to_string()).collect(),
            ciphers: CIPHERS.iter().map(|s| s.to_string()).collect(),
            macs: MACS.iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// A byte-stream service behind a `subsystem` request (e.g. SFTP).
pub trait Subsystem: Send {
    /// Feed bytes from the client; return bytes to send back.
    fn data(&mut self, input: &[u8]) -> Vec<u8>;
}

/// Authentication and subsystem decisions for one connection.
pub trait Handler {
    /// Is this public key allowed for `user`? Called before the signature
    /// is checked; the signature is verified by [`serve`].
    fn auth_publickey(&mut self, user: &str, key: &AuthKey) -> bool;
    /// Check a password (compare in constant time, e.g. with `ct_eq`).
    fn auth_password(&mut self, _user: &str, _password: &str) -> bool {
        false
    }
    /// Start a subsystem for an authenticated user, or refuse with `None`.
    fn subsystem(&mut self, user: &str, name: &str) -> Option<Box<dyn Subsystem>>;
}

/// A client public key offered for authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthKey {
    Ed25519(PublicKey),
    /// RSA modulus and public exponent (big-endian, no leading zeros).
    Rsa { n: Vec<u8>, e: Vec<u8> },
}

fn strip(b: &[u8]) -> Vec<u8> {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b[i..].to_vec()
}

impl AuthKey {
    /// Parse an SSH public key blob (`ssh-ed25519` or `ssh-rsa`).
    pub fn from_blob(blob: &[u8]) -> Result<Self> {
        let mut r = Reader::new(blob);
        match r.str()? {
            ED25519 => Ok(AuthKey::Ed25519(PublicKey::from_blob(blob)?)),
            "ssh-rsa" => {
                let e = strip(r.string()?);
                let n = strip(r.string()?);
                if !r.rest().is_empty() {
                    return proto("trailing data in RSA key");
                }
                Ok(AuthKey::Rsa { n, e })
            }
            other => Err(Error::Unsupported(format!("key type {other}"))),
        }
    }

    /// Parse an `authorized_keys` line (`<type> <base64> [comment]`, no options).
    pub fn from_openssh(line: &str) -> Result<Self> {
        let b64 = line.split_whitespace().nth(1).ok_or_else(|| Error::Protocol("missing base64 field".into()))?;
        let blob = rstd_crypto::b64_decode(b64).ok_or_else(|| Error::Protocol("bad base64 in public key".into()))?;
        Self::from_blob(&blob)
    }

    pub(crate) fn verify(&self, alg: &str, data: &[u8], sig_blob: &[u8]) -> bool {
        match self {
            AuthKey::Ed25519(k) => alg == ED25519 && k.verify_ssh_signature(data, sig_blob),
            AuthKey::Rsa { n, e } => {
                let mut r = Reader::new(sig_blob);
                let (Ok(sig_alg), Ok(sig)) = (r.str(), r.string()) else { return false };
                if sig_alg != alg || !r.rest().is_empty() {
                    return false;
                }
                let hash = match alg {
                    "rsa-sha2-256" => RsaHash::Sha256,
                    "rsa-sha2-512" => RsaHash::Sha512,
                    _ => return false, // ssh-rsa (SHA-1) is not accepted
                };
                // RSA keys under 2048 bits are refused.
                n.len() >= 256 && RsaPublicKey::new(n, e).verify(hash, data, sig)
            }
        }
    }
}

fn choose(category: &'static str, client: &str, ours: &[String]) -> Result<String> {
    client
        .split(',')
        .find(|a| ours.iter().any(|o| o == a))
        .map(str::to_string)
        .ok_or(Error::NoCommonAlgorithm(category))
}

struct Negotiated {
    kex: String,
    enc_cs: String,
    enc_sc: String,
    mac_cs: String,
    mac_sc: String,
    /// The client guessed a different kex and sent a packet we must drop.
    drop_guess: bool,
    strict: bool,
}

fn server_kexinit(initial: bool, c: &Config) -> Vec<u8> {
    let mut cookie = [0u8; 16];
    os_random(&mut cookie);
    let mut kex = c.kex.join(",");
    if initial {
        kex.push(',');
        kex.push_str(KEX_STRICT_S);
    }
    let ciphers = c.ciphers.join(",");
    let macs = c.macs.join(",");
    let mut w = Writer::new();
    w.byte(msg::KEXINIT).raw(&cookie);
    w.str(&kex).str(ED25519).str(&ciphers).str(&ciphers).str(&macs).str(&macs);
    w.str("none").str("none").str("").str("").bool(false).u32(0);
    w.0
}

fn negotiate(i_c: &[u8], c: &Config) -> Result<Negotiated> {
    let mut r = Reader::new(&i_c[1..]);
    r.raw(16)?;
    let c_kex = r.str()?;
    let c_hostkey = r.str()?;
    let (c_enc_cs, c_enc_sc, c_mac_cs, c_mac_sc) = (r.str()?, r.str()?, r.str()?, r.str()?);
    let (c_cmp_cs, c_cmp_sc) = (r.str()?, r.str()?);
    let _ = (r.str()?, r.str()?);
    let first_follows = r.bool()?;
    let kex = choose("kex", c_kex, &c.kex)?;
    choose("host key", c_hostkey, &[ED25519.to_string()])?;
    let none = ["none".to_string()];
    choose("compression", c_cmp_cs, &none)?;
    choose("compression", c_cmp_sc, &none)?;
    Ok(Negotiated {
        drop_guess: first_follows && c_kex.split(',').next() != Some(kex.as_str()),
        strict: c_kex.split(',').any(|a| a == KEX_STRICT_C),
        kex,
        enc_cs: choose("cipher (client to server)", c_enc_cs, &c.ciphers)?,
        enc_sc: choose("cipher (server to client)", c_enc_sc, &c.ciphers)?,
        mac_cs: choose("mac (client to server)", c_mac_cs, &c.macs)?,
        mac_sc: choose("mac (server to client)", c_mac_sc, &c.macs)?,
    })
}

struct Conn<'c> {
    t: Transport,
    c: &'c Config,
    client_version: String,
    session_id: Vec<u8>,
    strict: bool,
}

impl<'c> Conn<'c> {
    /// One key exchange. `i_c` is the client's KEXINIT; we send ours now.
    fn kex(&mut self, i_c: Vec<u8>, initial: bool) -> Result<()> {
        if i_c.first() != Some(&msg::KEXINIT) {
            return proto("first client packet is not KEXINIT");
        }
        let i_s = server_kexinit(initial, self.c);
        self.t.send(&i_s)?;
        let neg = negotiate(&i_c, self.c)?;
        if initial {
            self.strict = neg.strict;
        }
        let noise_ok = !(initial && self.strict);
        let mut dropped = !neg.drop_guess;
        let init = loop {
            let p = self.t.recv()?;
            match p.first() {
                Some(&msg::KEX_ECDH_INIT) if dropped => break p,
                Some(_) if !dropped => dropped = true,
                Some(&(msg::IGNORE | msg::DEBUG)) if noise_ok => continue,
                Some(&msg::DISCONNECT) => return Err(Error::Disconnect { reason: 0, description: "client disconnected".into() }),
                other => return proto(format!("unexpected message {other:?} during key exchange")),
            }
        };
        let mut r = Reader::new(&init[1..]);
        let c_init = r.string()?.to_vec();
        let hybrid = neg.kex == MLKEM_KEX;
        let (ek, q_c) = if hybrid {
            if c_init.len() != MLKEM768_EK_LEN + 32 {
                return proto("bad hybrid key exchange init length");
            }
            c_init.split_at(MLKEM768_EK_LEN)
        } else {
            (&c_init[..0], &c_init[..])
        };
        let q_c: [u8; 32] = q_c.try_into().or_else(|_| proto("bad client ephemeral key length"))?;
        let mut f = [0u8; 32];
        os_random(&mut f);
        let q_s = x25519_public(&f);
        let k = x25519_shared(&f, &q_c).ok_or_else(|| Error::Protocol("invalid client ephemeral key".into()))?;
        let mut kw = Writer::new();
        let mut s_reply = Vec::new();
        if hybrid {
            let (k_pq, ct) = mlkem768_encaps(ek).ok_or_else(|| Error::Protocol("invalid ML-KEM encapsulation key".into()))?;
            let mut s = Sha256::new();
            s.update(&k_pq);
            s.update(&k);
            kw.string(&s.finalize());
            s_reply.extend_from_slice(&ct);
        } else {
            kw.mpint(&k);
        }
        s_reply.extend_from_slice(&q_s);
        let k_enc = kw.0;
        let k_s = self.c.host_key.public_blob();
        let mut hw = Writer::new();
        hw.str(&self.client_version).str(&self.c.server_id).string(&i_c).string(&i_s).string(&k_s);
        hw.string(&c_init).string(&s_reply).raw(&k_enc);
        let h = Sha256::digest(&hw.0);
        if initial {
            self.session_id = h.to_vec();
        }
        let sig = self.c.host_key.sign_ssh(&h);
        let mut w = Writer::new();
        w.byte(msg::KEX_ECDH_REPLY).string(&k_s).string(&s_reply).string(&sig);
        self.t.send(&w.0)?;

        let sid = self.session_id.clone();
        let derive = |letter: u8| -> [u8; 64] {
            let mut s = Sha256::new();
            s.update(&k_enc);
            s.update(&h);
            s.update(&[letter]);
            s.update(&sid);
            let k1 = s.finalize();
            let mut s = Sha256::new();
            s.update(&k_enc);
            s.update(&h);
            s.update(&k1);
            let k2 = s.finalize();
            let mut out = [0u8; 64];
            out[..32].copy_from_slice(&k1);
            out[32..].copy_from_slice(&k2);
            out
        };
        let rx = make_cipher(&neg.enc_cs, &neg.mac_cs, &derive(b'A'), &derive(b'C'), &derive(b'E'));
        let tx = make_cipher(&neg.enc_sc, &neg.mac_sc, &derive(b'B'), &derive(b'D'), &derive(b'F'));
        self.t.send(&[msg::NEWKEYS])?;
        self.t.set_tx(tx);
        if self.strict {
            self.t.tx_seq = 0;
        }
        loop {
            let p = self.t.recv()?;
            match p.first() {
                Some(&msg::NEWKEYS) => break,
                Some(&(msg::IGNORE | msg::DEBUG)) if noise_ok => continue,
                other => return proto(format!("expected NEWKEYS, got {other:?}")),
            }
        }
        self.t.set_rx(rx);
        if self.strict {
            self.t.rx_seq = 0;
        }
        self.t.bytes = 0;
        Ok(())
    }

    /// Next packet for the upper layers. `None` when the client disconnected.
    fn next(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            let p = match self.t.recv() {
                Ok(p) => p,
                Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(Error::Protocol(m)) if m.contains("closed") => return Ok(None),
                Err(e) => return Err(e),
            };
            match p.first() {
                None => return proto("empty packet"),
                Some(&msg::DISCONNECT) => return Ok(None),
                Some(&(msg::IGNORE | msg::DEBUG | msg::UNIMPLEMENTED)) => continue,
                Some(&msg::KEXINIT) => self.kex(p, false)?,
                Some(&msg::GLOBAL_REQUEST) => {
                    let mut r = Reader::new(&p[1..]);
                    let _ = r.string()?;
                    if r.bool()? {
                        self.t.send(&[msg::REQUEST_FAILURE])?;
                    }
                }
                Some(_) => return Ok(Some(p)),
            }
        }
    }

    fn disconnect(&mut self, reason: u32, text: &str) {
        let mut w = Writer::new();
        w.byte(msg::DISCONNECT).u32(reason).str(text).str("");
        let _ = self.t.send(&w.0);
    }
}

struct Chan {
    peer: u32,
    peer_window: u64,
    peer_max: usize,
    our_window: u32,
    sub: Option<Box<dyn Subsystem>>,
    pending: Vec<u8>,
    closed_sent: bool,
}

fn send_data(conn: &mut Conn<'_>, ch: &mut Chan) -> Result<()> {
    while !ch.pending.is_empty() && ch.peer_window > 0 {
        let n = ch.pending.len().min(ch.peer_max).min(ch.peer_window as usize);
        let mut w = Writer::new();
        w.byte(msg::CHANNEL_DATA).u32(ch.peer).string(&ch.pending[..n]);
        conn.t.send(&w.0)?;
        ch.pending.drain(..n);
        ch.peer_window -= n as u64;
    }
    Ok(())
}

fn close_chan(conn: &mut Conn<'_>, ch: &mut Chan) -> Result<()> {
    if !ch.closed_sent {
        let mut w = Writer::new();
        w.byte(msg::CHANNEL_EOF).u32(ch.peer);
        conn.t.send(&w.0)?;
        let mut w = Writer::new();
        w.byte(msg::CHANNEL_CLOSE).u32(ch.peer);
        conn.t.send(&w.0)?;
        ch.closed_sent = true;
    }
    Ok(())
}

/// Serve one connection until the client disconnects. Returns the
/// authenticated user name (if any) on a clean end.
pub fn serve<H: Handler>(config: &Config, stream: TcpStream, handler: &mut H) -> Result<Option<String>> {
    if config.host_key.algorithm() != ED25519 {
        return Err(Error::Unsupported("host keys other than ssh-ed25519".into()));
    }
    stream.set_read_timeout(config.inactivity_timeout)?;
    stream.set_nodelay(true)?;
    let mut t = Transport::new(stream)?;
    let client_version = t.exchange_versions(&config.server_id)?;
    let mut conn = Conn { t, c: config, client_version, session_id: Vec::new(), strict: false };
    let first = conn.t.recv()?;
    conn.kex(first, true)?;

    // ssh-userauth service.
    let Some(p) = conn.next()? else { return Ok(None) };
    let mut r = Reader::new(&p[1..]);
    if p[0] != msg::SERVICE_REQUEST || r.str()? != "ssh-userauth" {
        conn.disconnect(7, "service not available");
        return proto("expected ssh-userauth service request");
    }
    let mut w = Writer::new();
    w.byte(msg::SERVICE_ACCEPT).str("ssh-userauth");
    conn.t.send(&w.0)?;

    let user = match authenticate(&mut conn, handler)? {
        Some(u) => u,
        None => return Ok(None),
    };

    let mut chans: HashMap<u32, Chan> = HashMap::new();
    let mut next_id = 0u32;
    while let Some(p) = conn.next()? {
        let mut r = Reader::new(&p[1..]);
        match p[0] {
            msg::CHANNEL_OPEN => {
                let kind = r.str()?.to_string();
                let peer = r.u32()?;
                let peer_window = r.u32()? as u64;
                let peer_max = (r.u32()? as usize).min(MAX_PACKET as usize);
                // A zero maximum packet size would stall output forever (cf. the 2026
                // russh advisory on zero max packet sizes); refuse such channels.
                if kind != "session" || chans.len() >= MAX_CHANNELS || peer_max == 0 {
                    let mut w = Writer::new();
                    w.byte(msg::CHANNEL_OPEN_FAILURE).u32(peer).u32(1).str("only session channels are allowed").str("");
                    conn.t.send(&w.0)?;
                    continue;
                }
                let id = next_id;
                next_id += 1;
                chans.insert(id, Chan { peer, peer_window, peer_max, our_window: WINDOW, sub: None, pending: Vec::new(), closed_sent: false });
                let mut w = Writer::new();
                w.byte(msg::CHANNEL_OPEN_CONFIRMATION).u32(id).u32(peer).u32(WINDOW).u32(MAX_PACKET);
                conn.t.send(&w.0)?;
            }
            msg::CHANNEL_REQUEST => {
                let id = r.u32()?;
                let kind = r.str()?.to_string();
                let want_reply = r.bool()?;
                let Some(ch) = chans.get_mut(&id) else { return proto("request on unknown channel") };
                let ok = if kind == "subsystem" && ch.sub.is_none() {
                    let name = r.str()?;
                    match handler.subsystem(&user, name) {
                        Some(s) => {
                            ch.sub = Some(s);
                            true
                        }
                        None => false,
                    }
                } else {
                    // env, pty-req, exec, shell, x11, auth-agent ... are refused.
                    false
                };
                if want_reply {
                    let mut w = Writer::new();
                    w.byte(if ok { msg::CHANNEL_SUCCESS } else { msg::CHANNEL_FAILURE }).u32(ch.peer);
                    conn.t.send(&w.0)?;
                }
            }
            msg::CHANNEL_DATA => {
                let id = r.u32()?;
                let data = r.string()?;
                let Some(ch) = chans.get_mut(&id) else { return proto("data on unknown channel") };
                if data.len() as u32 > ch.our_window {
                    return proto("client exceeded the channel window");
                }
                ch.our_window -= data.len() as u32;
                if let Some(sub) = ch.sub.as_mut() {
                    let out = sub.data(data);
                    ch.pending.extend_from_slice(&out);
                    if ch.pending.len() > MAX_PENDING {
                        return proto("client is not reading channel output");
                    }
                }
                send_data(&mut conn, ch)?;
                if ch.our_window < WINDOW / 2 {
                    let mut w = Writer::new();
                    w.byte(msg::CHANNEL_WINDOW_ADJUST).u32(ch.peer).u32(WINDOW - ch.our_window);
                    conn.t.send(&w.0)?;
                    ch.our_window = WINDOW;
                }
            }
            msg::CHANNEL_EXTENDED_DATA => {}
            msg::CHANNEL_WINDOW_ADJUST => {
                let id = r.u32()?;
                let add = r.u32()? as u64;
                if let Some(ch) = chans.get_mut(&id) {
                    ch.peer_window = (ch.peer_window + add).min(u32::MAX as u64);
                    send_data(&mut conn, ch)?;
                }
            }
            msg::CHANNEL_EOF => {
                let id = r.u32()?;
                if let Some(ch) = chans.get_mut(&id) {
                    send_data(&mut conn, ch)?;
                    close_chan(&mut conn, ch)?;
                }
            }
            msg::CHANNEL_CLOSE => {
                let id = r.u32()?;
                if let Some(mut ch) = chans.remove(&id) {
                    if !ch.closed_sent {
                        let mut w = Writer::new();
                        w.byte(msg::CHANNEL_CLOSE).u32(ch.peer);
                        conn.t.send(&w.0)?;
                        ch.closed_sent = true;
                    }
                }
            }
            msg::USERAUTH_REQUEST => {} // late requests after success are ignored (RFC 4252 §5.1)
            m => {
                let mut w = Writer::new();
                w.byte(msg::UNIMPLEMENTED).u32(conn.t.rx_seq.wrapping_sub(1));
                conn.t.send(&w.0)?;
                let _ = m;
            }
        }
    }
    conn.t.shutdown();
    Ok(Some(user))
}

fn authenticate<H: Handler>(conn: &mut Conn<'_>, handler: &mut H) -> Result<Option<String>> {
    let mut failures = 0u32;
    let methods = "publickey,password";
    loop {
        let Some(p) = conn.next()? else { return Ok(None) };
        if p[0] != msg::USERAUTH_REQUEST {
            return proto(format!("expected USERAUTH_REQUEST, got {}", p[0]));
        }
        let mut r = Reader::new(&p[1..]);
        let user = r.str()?.to_string();
        let service = r.str()?.to_string();
        let method = r.str()?.to_string();
        let mut ok = false;
        let mut pk_ok: Option<(String, Vec<u8>)> = None;
        if service == "ssh-connection" {
            match method.as_str() {
                "publickey" => {
                    let has_sig = r.bool()?;
                    let alg = r.str()?.to_string();
                    let blob = r.string()?.to_vec();
                    let key_alg_ok = matches!(alg.as_str(), "ssh-ed25519" | "rsa-sha2-256" | "rsa-sha2-512");
                    if let (true, Ok(key)) = (key_alg_ok, AuthKey::from_blob(&blob)) {
                        if handler.auth_publickey(&user, &key) {
                            if has_sig {
                                let sig = r.string()?;
                                let mut d = Writer::new();
                                d.string(&conn.session_id).byte(msg::USERAUTH_REQUEST).str(&user).str(&service);
                                d.str("publickey").bool(true).str(&alg).string(&blob);
                                ok = key.verify(&alg, &d.0, sig);
                            } else {
                                pk_ok = Some((alg, blob));
                            }
                        }
                    }
                }
                "password" => {
                    let change = r.bool()?;
                    let password = r.str()?.to_string();
                    ok = !change && handler.auth_password(&user, &password);
                }
                _ => {}
            }
        }
        if ok {
            conn.t.send(&[msg::USERAUTH_SUCCESS])?;
            return Ok(Some(user));
        }
        if let Some((alg, blob)) = pk_ok {
            let mut w = Writer::new();
            w.byte(USERAUTH_PK_OK).str(&alg).string(&blob);
            conn.t.send(&w.0)?;
            continue;
        }
        if method != "none" {
            failures += 1;
            std::thread::sleep(conn.c.auth_rejection_time);
            if failures >= MAX_AUTH_ATTEMPTS {
                conn.disconnect(14, "too many authentication failures");
                return Ok(None);
            }
        }
        let mut w = Writer::new();
        w.byte(msg::USERAUTH_FAILURE).str(methods).bool(false);
        conn.t.send(&w.0)?;
    }
}

/// Constant-time password comparison helper for [`Handler::auth_password`].
pub fn password_eq(expected: &str, provided: &str) -> bool {
    expected.len() == provided.len() && ct_eq(expected.as_bytes(), provided.as_bytes())
}
