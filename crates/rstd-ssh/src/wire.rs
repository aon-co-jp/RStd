//! SSH wire encoding (RFC 4251 §5) and the crate error type.

use std::fmt;
use std::io;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// Malformed or unexpected data from the peer.
    Protocol(String),
    /// No algorithm in common for the named category.
    NoCommonAlgorithm(&'static str),
    /// The server's host key is not in known_hosts (connection refused).
    UnknownHostKey { fingerprint: String },
    /// known_hosts has a different key for this host (possible MITM).
    HostKeyMismatch { fingerprint: String },
    /// Host key signature over the exchange hash did not verify.
    BadHostSignature,
    /// Packet authentication tag mismatch.
    Mac,
    /// The peer sent SSH_MSG_DISCONNECT.
    Disconnect { reason: u32, description: String },
    /// Unsupported key format/feature (e.g. encrypted private keys).
    Unsupported(String),
    /// Channel was closed or the request was refused.
    Channel(String),
    /// SFTP status error (code, message).
    Sftp { code: u32, message: String },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Protocol(s) => write!(f, "protocol error: {s}"),
            Error::NoCommonAlgorithm(c) => write!(f, "no common {c} algorithm"),
            Error::UnknownHostKey { fingerprint } => write!(f, "unknown host key {fingerprint} (not in known_hosts)"),
            Error::HostKeyMismatch { fingerprint } => {
                write!(f, "HOST KEY MISMATCH: server presented {fingerprint}, known_hosts has a different key")
            }
            Error::BadHostSignature => f.write_str("host key signature verification failed"),
            Error::Mac => f.write_str("packet authentication failed"),
            Error::Disconnect { reason, description } => write!(f, "disconnected by peer ({reason}): {description}"),
            Error::Unsupported(s) => write!(f, "unsupported: {s}"),
            Error::Channel(s) => write!(f, "channel error: {s}"),
            Error::Sftp { code, message } => write!(f, "sftp error {code}: {message}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn proto<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Protocol(msg.into()))
}

#[derive(Default, Clone)]
pub(crate) struct Writer(pub Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Writer(Vec::new())
    }
    pub fn byte(&mut self, b: u8) -> &mut Self {
        self.0.push(b);
        self
    }
    pub fn bool(&mut self, b: bool) -> &mut Self {
        self.byte(b as u8)
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn string(&mut self, s: &[u8]) -> &mut Self {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s);
        self
    }
    pub fn str(&mut self, s: &str) -> &mut Self {
        self.string(s.as_bytes())
    }
    /// Unsigned big-endian bytes as an mpint.
    pub fn mpint(&mut self, be: &[u8]) -> &mut Self {
        let mut b = be;
        while let [0, rest @ ..] = b {
            b = rest;
        }
        if b.first().is_some_and(|x| x & 0x80 != 0) {
            self.u32(b.len() as u32 + 1);
            self.0.push(0);
        } else {
            self.u32(b.len() as u32);
        }
        self.0.extend_from_slice(b);
        self
    }
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
}

pub(crate) struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() - self.p < n {
            return proto("truncated message");
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn bool(&mut self) -> Result<bool> {
        Ok(self.byte()? != 0)
    }
    pub fn u32(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    pub fn u64(&mut self) -> Result<u64> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_be_bytes(a))
    }
    pub fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    pub fn str(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.string()?).or_else(|_| proto("invalid UTF-8"))
    }
    pub fn raw(&mut self, n: usize) -> Result<&'a [u8]> {
        self.take(n)
    }
    pub fn rest(&mut self) -> &'a [u8] {
        let s = &self.b[self.p..];
        self.p = self.b.len();
        s
    }
}
