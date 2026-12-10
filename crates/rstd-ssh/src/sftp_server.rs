//! SFTP v3 server (draft-ietf-secsh-filexfer-02) over the local file
//! system, confined to one root directory. Plug it into
//! [`crate::server::Handler::subsystem`].
//!
//! Every path from the client is resolved inside the root: `..` that
//! would climb above the root is refused, and the deepest existing
//! ancestor is canonicalized and must stay under the root, so symlinks
//! cannot lead outside. Clients see the root as `/`.
//!
//! Supported: open/close/read/write, opendir/readdir, stat/lstat/fstat,
//! setstat/fsetstat (size, permissions on Unix, mtime), remove, mkdir,
//! rmdir, realpath, rename. readlink/symlink and extensions answer
//! `SSH_FX_OP_UNSUPPORTED`.

use std::collections::HashMap;
use std::fs::{File, OpenOptions, ReadDir};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use crate::server::Subsystem;
use crate::wire::{Reader, Writer};

const INIT: u8 = 1;
const VERSION: u8 = 2;
const OPEN: u8 = 3;
const CLOSE: u8 = 4;
const READ: u8 = 5;
const WRITE: u8 = 6;
const LSTAT: u8 = 7;
const FSTAT: u8 = 8;
const SETSTAT: u8 = 9;
const FSETSTAT: u8 = 10;
const OPENDIR: u8 = 11;
const READDIR: u8 = 12;
const REMOVE: u8 = 13;
const MKDIR: u8 = 14;
const RMDIR: u8 = 15;
const REALPATH: u8 = 16;
const STAT: u8 = 17;
const RENAME: u8 = 18;
const STATUS: u8 = 101;
const HANDLE: u8 = 102;
const DATA: u8 = 103;
const NAME: u8 = 104;
const ATTRS: u8 = 105;

pub const FX_OK: u32 = 0;
pub const FX_EOF: u32 = 1;
pub const FX_NO_SUCH_FILE: u32 = 2;
pub const FX_PERMISSION_DENIED: u32 = 3;
pub const FX_FAILURE: u32 = 4;
pub const FX_BAD_MESSAGE: u32 = 5;
pub const FX_OP_UNSUPPORTED: u32 = 8;

const PF_READ: u32 = 1;
const PF_WRITE: u32 = 2;
const PF_APPEND: u32 = 4;
const PF_CREAT: u32 = 8;
const PF_TRUNC: u32 = 0x10;
const PF_EXCL: u32 = 0x20;

/// Largest SFTP packet accepted from the client.
const MAX_PACKET: usize = 256 * 1024;
/// Largest READ reply.
const MAX_READ: u32 = 64 * 1024;
/// Most open handles per session.
const MAX_HANDLES: usize = 256;
const READDIR_BATCH: usize = 64;

enum Open {
    File(File),
    Dir(ReadDir),
}

/// SFTP server state for one subsystem channel.
pub struct SftpServer {
    root: PathBuf,
    buf: Vec<u8>,
    handles: HashMap<u32, Open>,
    next_handle: u32,
    initialized: bool,
    broken: bool,
}

type Fx<T> = std::result::Result<T, u32>;

fn io_status(e: &std::io::Error) -> u32 {
    match e.kind() {
        std::io::ErrorKind::NotFound => FX_NO_SUCH_FILE,
        std::io::ErrorKind::PermissionDenied => FX_PERMISSION_DENIED,
        _ => FX_FAILURE,
    }
}

fn attrs(meta: &std::fs::Metadata) -> Vec<u8> {
    let mut w = Writer::new();
    let mode = if meta.is_dir() {
        0o040755
    } else if meta.file_type().is_symlink() {
        0o120777
    } else {
        0o100644
    };
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        (mode & 0o170000) | (meta.permissions().mode() & 0o7777)
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
        .unwrap_or(0);
    w.u32(1 | 4 | 8).u64(meta.len()).u32(mode).u32(mtime).u32(mtime);
    w.0
}

/// Parsed SETSTAT attributes we act on.
struct SetAttrs {
    size: Option<u64>,
    permissions: Option<u32>,
    mtime: Option<u32>,
}

fn read_attrs(r: &mut Reader<'_>) -> Option<SetAttrs> {
    let flags = r.u32().ok()?;
    let mut a = SetAttrs { size: None, permissions: None, mtime: None };
    if flags & 1 != 0 {
        a.size = Some(r.u64().ok()?);
    }
    if flags & 2 != 0 {
        r.u32().ok()?;
        r.u32().ok()?;
    }
    if flags & 4 != 0 {
        a.permissions = Some(r.u32().ok()?);
    }
    if flags & 8 != 0 {
        r.u32().ok()?;
        a.mtime = Some(r.u32().ok()?);
    }
    if flags & 0x8000_0000 != 0 {
        for _ in 0..r.u32().ok()? {
            r.string().ok()?;
            r.string().ok()?;
        }
    }
    Some(a)
}

fn apply(path: &Path, a: &SetAttrs) -> Fx<()> {
    if let Some(size) = a.size {
        let f = OpenOptions::new().write(true).open(path).map_err(|e| io_status(&e))?;
        f.set_len(size).map_err(|e| io_status(&e))?;
    }
    #[cfg(unix)]
    if let Some(mode) = a.permissions {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o7777)).map_err(|e| io_status(&e))?;
    }
    #[cfg(not(unix))]
    let _ = a.permissions;
    if let Some(mtime) = a.mtime {
        if path.is_file() {
            let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::from(mtime));
            let f = OpenOptions::new().write(true).open(path).map_err(|e| io_status(&e))?;
            f.set_modified(t).map_err(|e| io_status(&e))?;
        }
    }
    Ok(())
}

impl SftpServer {
    /// Serve files under `root` (must exist; it is canonicalized here).
    pub fn new(root: impl AsRef<Path>) -> std::io::Result<Self> {
        Ok(SftpServer {
            root: root.as_ref().canonicalize()?,
            buf: Vec::new(),
            handles: HashMap::new(),
            next_handle: 0,
            initialized: false,
            broken: false,
        })
    }

    /// Client path -> clean path relative to the root (`..` may not climb
    /// above the root).
    fn clean(path: &str) -> Fx<PathBuf> {
        let mut out = PathBuf::new();
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    if !out.pop() {
                        return Err(FX_PERMISSION_DENIED);
                    }
                }
                p => {
                    if p.contains('\\') || p.contains(':') || Path::new(p).components().count() != 1 {
                        return Err(FX_PERMISSION_DENIED);
                    }
                    out.push(p);
                }
            }
        }
        Ok(out)
    }

    /// Resolve a client path to a real path inside the root. The deepest
    /// existing ancestor is canonicalized and must stay under the root.
    pub fn resolve(&self, path: &str) -> Fx<PathBuf> {
        let rel = Self::clean(path)?;
        let full = self.root.join(&rel);
        let mut probe = full.as_path();
        loop {
            match probe.canonicalize() {
                Ok(c) => {
                    if !c.starts_with(&self.root) {
                        return Err(FX_PERMISSION_DENIED);
                    }
                    break;
                }
                Err(_) => match probe.parent() {
                    Some(p) if p.starts_with(&self.root) => probe = p,
                    _ => return Err(FX_NO_SUCH_FILE),
                },
            }
        }
        // A dangling symlink as the last component could point outside.
        if let Ok(m) = std::fs::symlink_metadata(&full) {
            if m.file_type().is_symlink() {
                let c = full.canonicalize().map_err(|_| FX_NO_SUCH_FILE)?;
                if !c.starts_with(&self.root) {
                    return Err(FX_PERMISSION_DENIED);
                }
            }
        }
        Ok(full)
    }

    fn status(id: u32, code: u32) -> Vec<u8> {
        let text = match code {
            FX_OK => "Success",
            FX_EOF => "End of file",
            FX_NO_SUCH_FILE => "No such file",
            FX_PERMISSION_DENIED => "Permission denied",
            FX_BAD_MESSAGE => "Bad message",
            FX_OP_UNSUPPORTED => "Operation unsupported",
            _ => "Failure",
        };
        let mut w = Writer::new();
        w.byte(STATUS).u32(id).u32(code).str(text).str("");
        w.0
    }

    fn new_handle(&mut self, o: Open) -> Fx<Vec<u8>> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(FX_FAILURE);
        }
        let h = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1);
        self.handles.insert(h, o);
        Ok(h.to_be_bytes().to_vec())
    }

    fn handle_id(h: &[u8]) -> Fx<u32> {
        let b: [u8; 4] = h.try_into().map_err(|_| FX_FAILURE)?;
        Ok(u32::from_be_bytes(b))
    }

    /// The client-visible path for a real path (`/` is the root).
    fn display(&self, p: &Path) -> String {
        let rel = p.strip_prefix(&self.root).unwrap_or(Path::new(""));
        let mut s = String::from("/");
        let parts: Vec<String> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        s.push_str(&parts.join("/"));
        s
    }

    fn op(&mut self, kind: u8, id: u32, r: &mut Reader<'_>) -> Fx<Vec<u8>> {
        let bad = |_| FX_BAD_MESSAGE;
        match kind {
            OPEN => {
                let path = r.str().map_err(bad)?.to_string();
                let pflags = r.u32().map_err(bad)?;
                let _ = read_attrs(r);
                let p = self.resolve(&path)?;
                let mut o = OpenOptions::new();
                o.read(pflags & PF_READ != 0).write(pflags & PF_WRITE != 0);
                if pflags & PF_APPEND != 0 {
                    o.append(true);
                }
                if pflags & PF_CREAT != 0 {
                    if pflags & PF_EXCL != 0 {
                        o.create_new(true);
                    } else {
                        o.create(true);
                    }
                }
                if pflags & PF_TRUNC != 0 {
                    o.truncate(true);
                }
                if p.is_dir() {
                    return Err(FX_FAILURE);
                }
                let f = o.open(&p).map_err(|e| io_status(&e))?;
                let h = self.new_handle(Open::File(f))?;
                let mut w = Writer::new();
                w.byte(HANDLE).u32(id).string(&h);
                Ok(w.0)
            }
            CLOSE => {
                let h = Self::handle_id(r.string().map_err(bad)?)?;
                self.handles.remove(&h).ok_or(FX_FAILURE)?;
                Ok(Self::status(id, FX_OK))
            }
            READ => {
                let h = Self::handle_id(r.string().map_err(bad)?)?;
                let offset = r.u64().map_err(bad)?;
                let len = r.u32().map_err(bad)?.min(MAX_READ) as usize;
                let Some(Open::File(f)) = self.handles.get_mut(&h) else { return Err(FX_FAILURE) };
                f.seek(SeekFrom::Start(offset)).map_err(|e| io_status(&e))?;
                let mut data = vec![0u8; len];
                let mut n = 0;
                while n < len {
                    match f.read(&mut data[n..]) {
                        Ok(0) => break,
                        Ok(k) => n += k,
                        Err(e) => return Err(io_status(&e)),
                    }
                }
                if n == 0 && len > 0 {
                    return Err(FX_EOF);
                }
                let mut w = Writer::new();
                w.byte(DATA).u32(id).string(&data[..n]);
                Ok(w.0)
            }
            WRITE => {
                let h = Self::handle_id(r.string().map_err(bad)?)?;
                let offset = r.u64().map_err(bad)?;
                let data = r.string().map_err(bad)?;
                let Some(Open::File(f)) = self.handles.get_mut(&h) else { return Err(FX_FAILURE) };
                f.seek(SeekFrom::Start(offset)).map_err(|e| io_status(&e))?;
                f.write_all(data).map_err(|e| io_status(&e))?;
                Ok(Self::status(id, FX_OK))
            }
            STAT | LSTAT => {
                let p = self.resolve(r.str().map_err(bad)?)?;
                let m = if kind == STAT { std::fs::metadata(&p) } else { std::fs::symlink_metadata(&p) };
                let m = m.map_err(|e| io_status(&e))?;
                let mut w = Writer::new();
                w.byte(ATTRS).u32(id).raw(&attrs(&m));
                Ok(w.0)
            }
            FSTAT => {
                let h = Self::handle_id(r.string().map_err(bad)?)?;
                let Some(Open::File(f)) = self.handles.get(&h) else { return Err(FX_FAILURE) };
                let m = f.metadata().map_err(|e| io_status(&e))?;
                let mut w = Writer::new();
                w.byte(ATTRS).u32(id).raw(&attrs(&m));
                Ok(w.0)
            }
            SETSTAT => {
                let p = self.resolve(r.str().map_err(bad)?)?;
                let a = read_attrs(r).ok_or(FX_BAD_MESSAGE)?;
                apply(&p, &a)?;
                Ok(Self::status(id, FX_OK))
            }
            FSETSTAT => {
                let h = Self::handle_id(r.string().map_err(bad)?)?;
                let a = read_attrs(r).ok_or(FX_BAD_MESSAGE)?;
                let Some(Open::File(f)) = self.handles.get(&h) else { return Err(FX_FAILURE) };
                if let Some(size) = a.size {
                    f.set_len(size).map_err(|e| io_status(&e))?;
                }
                if let Some(mtime) = a.mtime {
                    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::from(mtime));
                    f.set_modified(t).map_err(|e| io_status(&e))?;
                }
                Ok(Self::status(id, FX_OK))
            }
            OPENDIR => {
                let p = self.resolve(r.str().map_err(bad)?)?;
                let d = std::fs::read_dir(&p).map_err(|e| io_status(&e))?;
                let h = self.new_handle(Open::Dir(d))?;
                let mut w = Writer::new();
                w.byte(HANDLE).u32(id).string(&h);
                Ok(w.0)
            }
            READDIR => {
                let h = Self::handle_id(r.string().map_err(bad)?)?;
                let Some(Open::Dir(d)) = self.handles.get_mut(&h) else { return Err(FX_FAILURE) };
                let mut items = Vec::new();
                for e in d.by_ref().take(READDIR_BATCH) {
                    let Ok(e) = e else { continue };
                    let Ok(m) = e.metadata() else { continue };
                    items.push((e.file_name().to_string_lossy().into_owned(), m));
                }
                if items.is_empty() {
                    return Err(FX_EOF);
                }
                let mut w = Writer::new();
                w.byte(NAME).u32(id).u32(items.len() as u32);
                for (name, m) in &items {
                    let kind = if m.is_dir() { 'd' } else { '-' };
                    let long = format!("{kind}rw-r--r--    1 owner    group    {:>10} Jan  1 00:00 {name}", m.len());
                    w.str(name).str(&long).raw(&attrs(m));
                }
                Ok(w.0)
            }
            REMOVE => {
                let p = self.resolve(r.str().map_err(bad)?)?;
                if p.is_dir() {
                    return Err(FX_FAILURE);
                }
                std::fs::remove_file(&p).map_err(|e| io_status(&e))?;
                Ok(Self::status(id, FX_OK))
            }
            MKDIR => {
                let p = self.resolve(r.str().map_err(bad)?)?;
                std::fs::create_dir(&p).map_err(|e| io_status(&e))?;
                Ok(Self::status(id, FX_OK))
            }
            RMDIR => {
                let p = self.resolve(r.str().map_err(bad)?)?;
                if p == self.root {
                    return Err(FX_PERMISSION_DENIED);
                }
                std::fs::remove_dir(&p).map_err(|e| io_status(&e))?;
                Ok(Self::status(id, FX_OK))
            }
            REALPATH => {
                let path = r.str().map_err(bad)?;
                let p = self.root.join(Self::clean(path)?);
                let shown = self.display(&p);
                let mut w = Writer::new();
                w.byte(NAME).u32(id).u32(1).str(&shown).str(&shown).u32(0);
                Ok(w.0)
            }
            RENAME => {
                let from = self.resolve(r.str().map_err(bad)?)?;
                let to = self.resolve(r.str().map_err(bad)?)?;
                if from == self.root || to.exists() {
                    return Err(FX_FAILURE);
                }
                std::fs::rename(&from, &to).map_err(|e| io_status(&e))?;
                Ok(Self::status(id, FX_OK))
            }
            _ => Err(FX_OP_UNSUPPORTED),
        }
    }

    fn packet(&mut self, p: &[u8]) -> Vec<u8> {
        let kind = p[0];
        let mut r = Reader::new(&p[1..]);
        if kind == INIT {
            self.initialized = true;
            let mut w = Writer::new();
            w.byte(VERSION).u32(3);
            return w.0;
        }
        let Ok(id) = r.u32() else {
            self.broken = true;
            return Vec::new();
        };
        if !self.initialized {
            return Self::status(id, FX_BAD_MESSAGE);
        }
        match self.op(kind, id, &mut r) {
            Ok(reply) => reply,
            Err(code) => Self::status(id, code),
        }
    }
}

impl Subsystem for SftpServer {
    fn data(&mut self, input: &[u8]) -> Vec<u8> {
        if self.broken {
            return Vec::new();
        }
        self.buf.extend_from_slice(input);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 4 {
                break;
            }
            let len = u32::from_be_bytes(self.buf[..4].try_into().unwrap()) as usize;
            if len == 0 || len > MAX_PACKET {
                self.broken = true;
                self.buf.clear();
                break;
            }
            if self.buf.len() < 4 + len {
                break;
            }
            let p: Vec<u8> = self.buf.drain(..4 + len).skip(4).collect();
            let reply = self.packet(&p);
            if !reply.is_empty() {
                out.extend_from_slice(&(reply.len() as u32).to_be_bytes());
                out.extend_from_slice(&reply);
            }
        }
        out
    }
}
