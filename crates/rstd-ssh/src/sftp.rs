//! Minimal SFTP v3 client (draft-ietf-secsh-filexfer-02) over a session
//! channel: read/write whole files, list directories, stat, mkdir, remove.

use crate::client::{Channel, ChannelMsg};
use crate::wire::{proto, Error, Reader, Result, Writer};

const INIT: u8 = 1;
const VERSION: u8 = 2;
const OPEN: u8 = 3;
const CLOSE: u8 = 4;
const READ: u8 = 5;
const WRITE: u8 = 6;
const OPENDIR: u8 = 11;
const READDIR: u8 = 12;
const REMOVE: u8 = 13;
const MKDIR: u8 = 14;
const RMDIR: u8 = 15;
const SETSTAT: u8 = 9;
const STAT: u8 = 17;
const RENAME: u8 = 18;
const STATUS: u8 = 101;
const HANDLE: u8 = 102;
const DATA: u8 = 103;
const NAME: u8 = 104;
const ATTRS: u8 = 105;

const FX_OK: u32 = 0;
const FX_EOF: u32 = 1;

pub const OPEN_READ: u32 = 0x01;
pub const OPEN_WRITE: u32 = 0x02;
pub const OPEN_CREATE: u32 = 0x08;
pub const OPEN_TRUNCATE: u32 = 0x10;

const CHUNK: usize = 30 * 1024;

/// File attributes (only the fields SFTP v3 defines).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metadata {
    pub size: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub permissions: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
}

impl Metadata {
    pub fn is_dir(&self) -> bool {
        self.permissions.is_some_and(|p| p & 0o170000 == 0o040000)
    }
    fn parse(r: &mut Reader<'_>) -> Result<Self> {
        let flags = r.u32()?;
        let mut m = Metadata::default();
        if flags & 1 != 0 {
            m.size = Some(r.u64()?);
        }
        if flags & 2 != 0 {
            m.uid = Some(r.u32()?);
            m.gid = Some(r.u32()?);
        }
        if flags & 4 != 0 {
            m.permissions = Some(r.u32()?);
        }
        if flags & 8 != 0 {
            m.atime = Some(r.u32()?);
            m.mtime = Some(r.u32()?);
        }
        if flags & 0x8000_0000 != 0 {
            for _ in 0..r.u32()? {
                r.string()?;
                r.string()?;
            }
        }
        Ok(m)
    }
}

/// A directory entry from [`SftpSession::read_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub file_name: String,
    pub metadata: Metadata,
}

pub struct SftpSession<'a> {
    ch: Channel<'a>,
    buf: Vec<u8>,
    next_id: u32,
    pub version: u32,
}

impl<'a> SftpSession<'a> {
    /// Start the `sftp` subsystem on an open session channel.
    pub fn new(mut ch: Channel<'a>) -> Result<Self> {
        ch.request_subsystem(true, "sftp")?;
        loop {
            match ch.wait()? {
                Some(ChannelMsg::Success) => break,
                Some(ChannelMsg::Failure) | None => return Err(Error::Channel("sftp subsystem refused".into())),
                _ => {}
            }
        }
        let mut s = SftpSession { ch, buf: Vec::new(), next_id: 1, version: 0 };
        let mut w = Writer::new();
        w.byte(INIT).u32(3);
        s.send(&w.0)?;
        let p = s.recv()?;
        if p[0] != VERSION {
            return proto("expected SSH_FXP_VERSION");
        }
        s.version = Reader::new(&p[1..]).u32()?;
        Ok(s)
    }

    fn send(&mut self, body: &[u8]) -> Result<()> {
        let mut w = Writer::new();
        w.string(body);
        self.ch.data(&w.0)
    }

    fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            if self.buf.len() >= 4 {
                let n = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
                if n == 0 || n > 1024 * 1024 {
                    return proto("bad sftp packet length");
                }
                if self.buf.len() >= 4 + n {
                    let p = self.buf[4..4 + n].to_vec();
                    self.buf.drain(..4 + n);
                    return Ok(p);
                }
            }
            match self.ch.wait()? {
                Some(ChannelMsg::Data { data }) => self.buf.extend_from_slice(&data),
                Some(_) => {}
                None => return Err(Error::Channel("sftp channel closed".into())),
            }
        }
    }

    /// Send a request and return (type, body after the id).
    fn call(&mut self, kind: u8, args: &[u8]) -> Result<(u8, Vec<u8>)> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let mut w = Writer::new();
        w.byte(kind).u32(id).raw(args);
        self.send(&w.0)?;
        let p = self.recv()?;
        let mut r = Reader::new(&p[1..]);
        if r.u32()? != id {
            return proto("sftp response id mismatch");
        }
        Ok((p[0], r.rest().to_vec()))
    }

    fn status(body: &[u8]) -> Result<u32> {
        let mut r = Reader::new(body);
        let code = r.u32()?;
        if code == FX_OK || code == FX_EOF {
            return Ok(code);
        }
        let message = r.str().unwrap_or("").to_string();
        Err(Error::Sftp { code, message })
    }

    fn expect_ok(&mut self, kind: u8, args: &[u8]) -> Result<()> {
        match self.call(kind, args)? {
            (STATUS, b) => Self::status(&b).map(|_| ()),
            (t, _) => proto(format!("unexpected sftp reply {t}")),
        }
    }

    fn handle(&mut self, kind: u8, args: &[u8]) -> Result<Vec<u8>> {
        match self.call(kind, args)? {
            (HANDLE, b) => Ok(Reader::new(&b).string()?.to_vec()),
            (STATUS, b) => {
                Self::status(&b)?;
                proto("expected a handle")
            }
            (t, _) => proto(format!("unexpected sftp reply {t}")),
        }
    }

    fn close_handle(&mut self, h: &[u8]) -> Result<()> {
        let mut w = Writer::new();
        w.string(h);
        self.expect_ok(CLOSE, &w.0)
    }

    pub fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.str(path).u32(OPEN_READ).u32(0);
        let h = self.handle(OPEN, &w.0)?;
        let mut out = Vec::new();
        loop {
            let mut w = Writer::new();
            w.string(&h).u64(out.len() as u64).u32(CHUNK as u32);
            match self.call(READ, &w.0)? {
                (DATA, b) => out.extend_from_slice(Reader::new(&b).string()?),
                (STATUS, b) if Self::status(&b)? == FX_EOF => break,
                (t, _) => return proto(format!("unexpected sftp reply {t}")),
            }
        }
        self.close_handle(&h)?;
        Ok(out)
    }

    /// Create or truncate `path` and write `data`.
    pub fn write(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let mut w = Writer::new();
        w.str(path).u32(OPEN_WRITE | OPEN_CREATE | OPEN_TRUNCATE).u32(0);
        let h = self.handle(OPEN, &w.0)?;
        for (i, c) in data.chunks(CHUNK).enumerate() {
            let mut w = Writer::new();
            w.string(&h).u64((i * CHUNK) as u64).string(c);
            self.expect_ok(WRITE, &w.0)?;
        }
        self.close_handle(&h)
    }

    pub fn read_dir(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        let mut w = Writer::new();
        w.str(path);
        let h = self.handle(OPENDIR, &w.0)?;
        let mut out = Vec::new();
        loop {
            let mut w = Writer::new();
            w.string(&h);
            match self.call(READDIR, &w.0)? {
                (NAME, b) => {
                    let mut r = Reader::new(&b);
                    for _ in 0..r.u32()? {
                        let file_name = String::from_utf8_lossy(r.string()?).into_owned();
                        let _long = r.string()?;
                        let metadata = Metadata::parse(&mut r)?;
                        if file_name != "." && file_name != ".." {
                            out.push(DirEntry { file_name, metadata });
                        }
                    }
                }
                (STATUS, b) if Self::status(&b)? == FX_EOF => break,
                (t, _) => return proto(format!("unexpected sftp reply {t}")),
            }
        }
        self.close_handle(&h)?;
        Ok(out)
    }

    pub fn metadata(&mut self, path: &str) -> Result<Metadata> {
        let mut w = Writer::new();
        w.str(path);
        match self.call(STAT, &w.0)? {
            (ATTRS, b) => Metadata::parse(&mut Reader::new(&b)),
            (STATUS, b) => {
                Self::status(&b)?;
                proto("expected attributes")
            }
            (t, _) => proto(format!("unexpected sftp reply {t}")),
        }
    }

    pub fn create_dir(&mut self, path: &str) -> Result<()> {
        let mut w = Writer::new();
        w.str(path).u32(0);
        self.expect_ok(MKDIR, &w.0)
    }
    pub fn remove_dir(&mut self, path: &str) -> Result<()> {
        let mut w = Writer::new();
        w.str(path);
        self.expect_ok(RMDIR, &w.0)
    }
    pub fn remove_file(&mut self, path: &str) -> Result<()> {
        let mut w = Writer::new();
        w.str(path);
        self.expect_ok(REMOVE, &w.0)
    }

    /// Rename `from` to `to` (SSH_FXP_RENAME; fails if `to` exists on most servers).
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let mut w = Writer::new();
        w.str(from).str(to);
        self.expect_ok(RENAME, &w.0)
    }

    /// SSH_FXP_SETSTAT with the given size, permissions and mtime (each optional;
    /// atime is set to the same value as mtime).
    pub fn set_metadata(&mut self, path: &str, size: Option<u64>, permissions: Option<u32>, mtime: Option<u32>) -> Result<()> {
        let mut flags = 0u32;
        let mut a = Writer::new();
        if let Some(s) = size {
            flags |= 1;
            a.u64(s);
        }
        if let Some(p) = permissions {
            flags |= 4;
            a.u32(p);
        }
        if let Some(t) = mtime {
            flags |= 8;
            a.u32(t).u32(t);
        }
        let mut w = Writer::new();
        w.str(path).u32(flags).raw(&a.0);
        self.expect_ok(SETSTAT, &w.0)
    }

    /// Close the channel.
    pub fn close(mut self) -> Result<()> {
        self.ch.eof()?;
        self.ch.close()?;
        while self.ch.wait()?.is_some() {}
        Ok(())
    }
}
