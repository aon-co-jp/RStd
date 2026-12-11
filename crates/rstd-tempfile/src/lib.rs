//! tempfile 3-compatible temporary files and directories (RStd).
//!
//! Names are `prefix + random + suffix`, the random part drawn from the OS
//! random generator on every call (no in-process state, so forks cannot repeat
//! names). Files are created with `create_new` (never opening an existing
//! path), mode 0600 on Unix; directories 0700.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::mem;
use std::ops::Deref;
use std::path::{Path, PathBuf};

pub mod env;
mod spooled;

pub use spooled::{spooled_tempfile, spooled_tempfile_in, SpooledData, SpooledTempFile};

const NUM_RETRIES: u32 = 1 << 16;
const NUM_RAND_CHARS: usize = 6;

// ---------------------------------------------------------------------------
// helpers

#[derive(Debug)]
struct PathError {
    path: PathBuf,
    err: io::Error,
}
impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at path {:?}", self.err, self.path)
    }
}
impl std::error::Error for PathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.err.source()
    }
}

fn with_path<T>(r: io::Result<T>, path: &Path) -> io::Result<T> {
    r.map_err(|e| io::Error::new(e.kind(), PathError { path: path.to_path_buf(), err: e }))
}

const ALNUM: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn random_chars(n: usize) -> String {
    let mut out = String::with_capacity(n);
    let mut buf = [0u8; 64];
    while out.len() < n {
        rstd_crypto::os_random(&mut buf);
        for &b in buf.iter() {
            // 248 = 4 * 62: reject the top values so every character is equally likely
            if b < 248 && out.len() < n {
                out.push(ALNUM[(b % 62) as usize] as char);
            }
        }
    }
    out
}

fn tmpname(prefix: &OsStr, suffix: &OsStr, rand_len: usize) -> OsString {
    let mut s = OsString::with_capacity(prefix.len() + suffix.len() + rand_len);
    s.push(prefix);
    s.push(random_chars(rand_len));
    s.push(suffix);
    s
}

fn create_helper<R>(
    base: &Path,
    prefix: &OsStr,
    suffix: &OsStr,
    rand_len: usize,
    mut f: impl FnMut(PathBuf) -> io::Result<R>,
) -> io::Result<R> {
    let abs;
    let base = if base.is_absolute() {
        base
    } else {
        abs = std::env::current_dir()?.join(base);
        &abs
    };
    let retries = if rand_len != 0 { NUM_RETRIES } else { 1 };
    for _ in 0..retries {
        let path = base.join(tmpname(prefix, suffix, rand_len));
        return match f(path) {
            Err(ref e) if retries > 1 && matches!(e.kind(), io::ErrorKind::AlreadyExists | io::ErrorKind::AddrInUse) => {
                continue
            }
            r => r,
        };
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "too many temporary files exist"))
}

fn create_named(path: &Path, opts: &mut OpenOptions, perms: Option<&fs::Permissions>) -> io::Result<File> {
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(perms.map(|p| p.mode()).unwrap_or(0o600));
    }
    #[cfg(not(unix))]
    {
        if perms.map_or(false, |p| p.readonly()) {
            return Err(io::Error::new(io::ErrorKind::Other, "changing permissions is not supported on this platform"));
        }
    }
    opts.open(path)
}

fn create_dir(path: &Path, perms: Option<&fs::Permissions>) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut b = fs::DirBuilder::new();
        b.mode(perms.map(|p| p.mode()).unwrap_or(0o700));
        b.create(path)
    }
    #[cfg(not(unix))]
    {
        if perms.map_or(false, |p| p.readonly()) {
            return Err(io::Error::new(io::ErrorKind::Other, "changing permissions is not supported on this platform"));
        }
        fs::create_dir(path)
    }
}

/// Moves `old` to `new`; without `overwrite` an existing `new` is an error.
fn persist_path(old: &Path, new: &Path, overwrite: bool) -> io::Result<()> {
    if overwrite {
        return fs::rename(old, new);
    }
    // A hard link fails if the name exists, so nothing is ever replaced.
    fs::hard_link(old, new)?;
    let _ = fs::remove_file(old);
    Ok(())
}

// ---------------------------------------------------------------------------
// unnamed temporary files

/// A temporary file with no name that the OS deletes when it is closed.
pub fn tempfile() -> io::Result<File> {
    tempfile_in(env::temp_dir())
}

/// Like [`tempfile`] in `dir`.
pub fn tempfile_in<P: AsRef<Path>>(dir: P) -> io::Result<File> {
    let dir = dir.as_ref();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x100;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
        create_helper(dir, OsStr::new(".tmp"), OsStr::new(""), NUM_RAND_CHARS, |path| {
            OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .share_mode(0)
                .custom_flags(FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE)
                .open(path)
        })
    }
    #[cfg(not(windows))]
    {
        create_helper(dir, OsStr::new(".tmp"), OsStr::new(""), NUM_RAND_CHARS, |path| {
            let f = create_named(&path, &mut OpenOptions::new(), None)?;
            let _ = fs::remove_file(&path);
            Ok(f)
        })
    }
}

// ---------------------------------------------------------------------------
// TempDir

/// Creates a temporary directory in [`env::temp_dir`].
pub fn tempdir() -> io::Result<TempDir> {
    TempDir::new()
}
/// Creates a temporary directory in `dir`.
pub fn tempdir_in<P: AsRef<Path>>(dir: P) -> io::Result<TempDir> {
    TempDir::new_in(dir)
}

/// A directory removed with everything in it when dropped.
pub struct TempDir {
    path: Box<Path>,
    disable_cleanup: bool,
}

impl TempDir {
    pub fn new() -> io::Result<TempDir> {
        Builder::new().tempdir()
    }
    pub fn new_in<P: AsRef<Path>>(dir: P) -> io::Result<TempDir> {
        Builder::new().tempdir_in(dir)
    }
    pub fn with_prefix<S: AsRef<OsStr>>(prefix: S) -> io::Result<TempDir> {
        Builder::new().prefix(&prefix).tempdir()
    }
    pub fn with_suffix<S: AsRef<OsStr>>(suffix: S) -> io::Result<TempDir> {
        Builder::new().suffix(&suffix).tempdir()
    }
    pub fn with_prefix_in<S: AsRef<OsStr>, P: AsRef<Path>>(prefix: S, dir: P) -> io::Result<TempDir> {
        Builder::new().prefix(&prefix).tempdir_in(dir)
    }
    pub fn with_suffix_in<S: AsRef<OsStr>, P: AsRef<Path>>(suffix: S, dir: P) -> io::Result<TempDir> {
        Builder::new().suffix(&suffix).tempdir_in(dir)
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    #[deprecated = "use TempDir::keep()"]
    pub fn into_path(self) -> PathBuf {
        self.keep()
    }
    /// Stops the cleanup and returns the path.
    pub fn keep(mut self) -> PathBuf {
        self.disable_cleanup = true;
        mem::replace(&mut self.path, PathBuf::new().into_boxed_path()).into()
    }
    pub fn disable_cleanup(&mut self, disable_cleanup: bool) {
        self.disable_cleanup = disable_cleanup;
    }
    /// Removes the directory now and reports any error.
    pub fn close(mut self) -> io::Result<()> {
        let r = with_path(fs::remove_dir_all(&self.path), &self.path);
        self.disable_cleanup = true;
        r
    }
}
impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}
impl fmt::Debug for TempDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TempDir").field("path", &self.path()).finish()
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.disable_cleanup {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

// ---------------------------------------------------------------------------
// TempPath

/// A path to a temporary file, deleted when dropped.
pub struct TempPath {
    path: Box<Path>,
    disable_cleanup: bool,
}

/// Error from [`TempPath::persist`].
#[derive(Debug)]
pub struct PathPersistError {
    pub error: io::Error,
    pub path: TempPath,
}
impl From<PathPersistError> for io::Error {
    fn from(e: PathPersistError) -> io::Error {
        e.error
    }
}
impl From<PathPersistError> for TempPath {
    fn from(e: PathPersistError) -> TempPath {
        e.path
    }
}
impl fmt::Display for PathPersistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "failed to persist temporary file path: {}", self.error)
    }
}
impl std::error::Error for PathPersistError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl TempPath {
    pub fn close(mut self) -> io::Result<()> {
        let r = with_path(fs::remove_file(&self.path), &self.path);
        self.disable_cleanup = true;
        r
    }
    pub fn persist<P: AsRef<Path>>(mut self, new_path: P) -> Result<(), PathPersistError> {
        match persist_path(&self.path, new_path.as_ref(), true) {
            Ok(()) => {
                self.disable_cleanup = true;
                Ok(())
            }
            Err(e) => Err(PathPersistError { error: e, path: self }),
        }
    }
    pub fn persist_noclobber<P: AsRef<Path>>(mut self, new_path: P) -> Result<(), PathPersistError> {
        match persist_path(&self.path, new_path.as_ref(), false) {
            Ok(()) => {
                self.disable_cleanup = true;
                Ok(())
            }
            Err(e) => Err(PathPersistError { error: e, path: self }),
        }
    }
    pub fn keep(mut self) -> Result<PathBuf, PathPersistError> {
        self.disable_cleanup = true;
        Ok(mem::replace(&mut self.path, PathBuf::new().into_boxed_path()).into())
    }
    pub fn disable_cleanup(&mut self, disable_cleanup: bool) {
        self.disable_cleanup = disable_cleanup;
    }
    /// Takes ownership of an existing path; it is deleted on drop.
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        TempPath { path: path.into().into_boxed_path(), disable_cleanup: false }
    }
    /// Like [`TempPath::from_path`], made absolute against the current directory.
    pub fn try_from_path(path: impl Into<PathBuf>) -> io::Result<Self> {
        let mut path = path.into();
        if !path.is_absolute() {
            path = std::env::current_dir()?.join(path);
        }
        Ok(Self::from_path(path))
    }
}
impl fmt::Debug for TempPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.path.fmt(f)
    }
}
impl Drop for TempPath {
    fn drop(&mut self) {
        if !self.disable_cleanup {
            let _ = fs::remove_file(&self.path);
        }
    }
}
impl Deref for TempPath {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}
impl AsRef<Path> for TempPath {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}
impl AsRef<OsStr> for TempPath {
    fn as_ref(&self) -> &OsStr {
        self.path.as_os_str()
    }
}

// ---------------------------------------------------------------------------
// NamedTempFile

/// A named temporary file, deleted when dropped.
pub struct NamedTempFile<F = File> {
    path: TempPath,
    file: F,
}

/// Error from [`NamedTempFile::persist`].
pub struct PersistError<F = File> {
    pub error: io::Error,
    pub file: NamedTempFile<F>,
}
impl<F> fmt::Debug for PersistError<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PersistError({:?})", self.error)
    }
}
impl<F> From<PersistError<F>> for io::Error {
    fn from(e: PersistError<F>) -> io::Error {
        e.error
    }
}
impl<F> From<PersistError<F>> for NamedTempFile<F> {
    fn from(e: PersistError<F>) -> NamedTempFile<F> {
        e.file
    }
}
impl<F> fmt::Display for PersistError<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "failed to persist temporary file: {}", self.error)
    }
}
impl<F> std::error::Error for PersistError<F> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl<F> fmt::Debug for NamedTempFile<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NamedTempFile({:?})", self.path)
    }
}
impl<F> AsRef<Path> for NamedTempFile<F> {
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

impl NamedTempFile<File> {
    pub fn new() -> io::Result<NamedTempFile> {
        Builder::new().tempfile()
    }
    pub fn new_in<P: AsRef<Path>>(dir: P) -> io::Result<NamedTempFile> {
        Builder::new().tempfile_in(dir)
    }
    pub fn with_suffix<S: AsRef<OsStr>>(suffix: S) -> io::Result<NamedTempFile> {
        Builder::new().suffix(&suffix).tempfile()
    }
    pub fn with_suffix_in<S: AsRef<OsStr>, P: AsRef<Path>>(suffix: S, dir: P) -> io::Result<NamedTempFile> {
        Builder::new().suffix(&suffix).tempfile_in(dir)
    }
    pub fn with_prefix<S: AsRef<OsStr>>(prefix: S) -> io::Result<NamedTempFile> {
        Builder::new().prefix(&prefix).tempfile()
    }
    pub fn with_prefix_in<S: AsRef<OsStr>, P: AsRef<Path>>(prefix: S, dir: P) -> io::Result<NamedTempFile> {
        Builder::new().prefix(&prefix).tempfile_in(dir)
    }
    /// Opens the same file again; fails if the path now names another file.
    pub fn reopen(&self) -> io::Result<File> {
        let new = with_path(OpenOptions::new().read(true).write(true).open(self.path()), self.path())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let a = self.file.metadata()?;
            let b = new.metadata()?;
            if a.dev() != b.dev() || a.ino() != b.ino() {
                return Err(io::Error::new(io::ErrorKind::NotFound, "original tempfile has been replaced"));
            }
        }
        Ok(new)
    }
}

impl<F> NamedTempFile<F> {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn close(self) -> io::Result<()> {
        let NamedTempFile { path, file } = self;
        drop(file);
        path.close()
    }
    pub fn persist<P: AsRef<Path>>(self, new_path: P) -> Result<F, PersistError<F>> {
        let NamedTempFile { path, file } = self;
        match path.persist(new_path) {
            Ok(()) => Ok(file),
            Err(e) => Err(PersistError { file: NamedTempFile { path: e.path, file }, error: e.error }),
        }
    }
    pub fn persist_noclobber<P: AsRef<Path>>(self, new_path: P) -> Result<F, PersistError<F>> {
        let NamedTempFile { path, file } = self;
        match path.persist_noclobber(new_path) {
            Ok(()) => Ok(file),
            Err(e) => Err(PersistError { file: NamedTempFile { path: e.path, file }, error: e.error }),
        }
    }
    pub fn keep(self) -> Result<(F, PathBuf), PersistError<F>> {
        let (file, path) = (self.file, self.path);
        match path.keep() {
            Ok(p) => Ok((file, p)),
            Err(e) => Err(PersistError { file: NamedTempFile { path: e.path, file }, error: e.error }),
        }
    }
    pub fn disable_cleanup(&mut self, disable_cleanup: bool) {
        self.path.disable_cleanup(disable_cleanup);
    }
    pub fn as_file(&self) -> &F {
        &self.file
    }
    pub fn as_file_mut(&mut self) -> &mut F {
        &mut self.file
    }
    pub fn into_file(self) -> F {
        self.file
    }
    pub fn into_temp_path(self) -> TempPath {
        self.path
    }
    pub fn into_parts(self) -> (F, TempPath) {
        (self.file, self.path)
    }
    pub fn from_parts(file: F, path: TempPath) -> Self {
        NamedTempFile { file, path }
    }
}

impl<F: Read> Read for NamedTempFile<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}
impl Read for &NamedTempFile<File> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.file).read(buf)
    }
}
impl<F: Write> Write for NamedTempFile<F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
impl Write for &NamedTempFile<File> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&self.file).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&self.file).flush()
    }
}
impl<F: Seek> Seek for NamedTempFile<F> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}
impl Seek for &NamedTempFile<File> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        (&self.file).seek(pos)
    }
}
#[cfg(unix)]
impl<F: std::os::unix::io::AsRawFd> std::os::unix::io::AsRawFd for NamedTempFile<F> {
    fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        self.file.as_raw_fd()
    }
}
#[cfg(unix)]
impl<F: std::os::fd::AsFd> std::os::fd::AsFd for NamedTempFile<F> {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.file.as_fd()
    }
}
#[cfg(windows)]
impl<F: std::os::windows::io::AsRawHandle> std::os::windows::io::AsRawHandle for NamedTempFile<F> {
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.file.as_raw_handle()
    }
}
#[cfg(windows)]
impl<F: std::os::windows::io::AsHandle> std::os::windows::io::AsHandle for NamedTempFile<F> {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.file.as_handle()
    }
}

// ---------------------------------------------------------------------------
// Builder

/// Sets the name pattern and options of temporary files and directories.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Builder<'a, 'b> {
    random_len: usize,
    prefix: &'a OsStr,
    suffix: &'b OsStr,
    append: bool,
    permissions: Option<fs::Permissions>,
    disable_cleanup: bool,
}

impl Default for Builder<'_, '_> {
    fn default() -> Self {
        Builder {
            random_len: NUM_RAND_CHARS,
            prefix: OsStr::new(".tmp"),
            suffix: OsStr::new(""),
            append: false,
            permissions: None,
            disable_cleanup: false,
        }
    }
}

impl<'a, 'b> Builder<'a, 'b> {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn prefix<S: AsRef<OsStr> + ?Sized>(&mut self, prefix: &'a S) -> &mut Self {
        self.prefix = prefix.as_ref();
        self
    }
    pub fn suffix<S: AsRef<OsStr> + ?Sized>(&mut self, suffix: &'b S) -> &mut Self {
        self.suffix = suffix.as_ref();
        self
    }
    pub fn rand_bytes(&mut self, rand: usize) -> &mut Self {
        self.random_len = rand;
        self
    }
    pub fn append(&mut self, append: bool) -> &mut Self {
        self.append = append;
        self
    }
    pub fn permissions(&mut self, permissions: fs::Permissions) -> &mut Self {
        self.permissions = Some(permissions);
        self
    }
    pub fn disable_cleanup(&mut self, disable_cleanup: bool) -> &mut Self {
        self.disable_cleanup = disable_cleanup;
        self
    }
    #[deprecated = "use Builder::disable_cleanup"]
    pub fn keep(&mut self, keep: bool) -> &mut Self {
        self.disable_cleanup(keep)
    }
    pub fn tempfile(&self) -> io::Result<NamedTempFile> {
        self.tempfile_in(env::temp_dir())
    }
    pub fn tempfile_in<P: AsRef<Path>>(&self, dir: P) -> io::Result<NamedTempFile> {
        create_helper(dir.as_ref(), self.prefix, self.suffix, self.random_len, |path| {
            let mut opts = OpenOptions::new();
            opts.append(self.append);
            let file = with_path(create_named(&path, &mut opts, self.permissions.as_ref()), &path)?;
            Ok(NamedTempFile {
                path: TempPath { path: path.into_boxed_path(), disable_cleanup: self.disable_cleanup },
                file,
            })
        })
    }
    pub fn tempdir(&self) -> io::Result<TempDir> {
        self.tempdir_in(env::temp_dir())
    }
    pub fn tempdir_in<P: AsRef<Path>>(&self, dir: P) -> io::Result<TempDir> {
        create_helper(dir.as_ref(), self.prefix, self.suffix, self.random_len, |path| {
            with_path(create_dir(&path, self.permissions.as_ref()), &path)?;
            Ok(TempDir { path: path.into_boxed_path(), disable_cleanup: self.disable_cleanup })
        })
    }
    /// Lets `f` create whatever lives at the random path (a socket, a FIFO ...).
    pub fn make<F, R>(&self, f: F) -> io::Result<NamedTempFile<R>>
    where
        F: FnMut(&Path) -> io::Result<R>,
    {
        self.make_in(env::temp_dir(), f)
    }
    pub fn make_in<F, R, P>(&self, dir: P, mut f: F) -> io::Result<NamedTempFile<R>>
    where
        F: FnMut(&Path) -> io::Result<R>,
        P: AsRef<Path>,
    {
        create_helper(dir.as_ref(), self.prefix, self.suffix, self.random_len, |path| {
            let file = f(&path)?;
            Ok(NamedTempFile {
                path: TempPath { path: path.into_boxed_path(), disable_cleanup: self.disable_cleanup },
                file,
            })
        })
    }
}
