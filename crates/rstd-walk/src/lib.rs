//! walkdir 互換の、依存ゼロのディレクトリ走査。
//! A dependency-free directory walker with a walkdir-compatible subset of the API.
//!
//! Cargo.toml で `walkdir = { package = "rstd-walk", git = "https://github.com/aon-co-jp/RStd" }`
//! と書けば、`walkdir::WalkDir` を使う既存のコードはそのまま動く。
//! 既定ではシンボリックリンクをたどらないので、リンクの輪で止まらない。

use std::fs::{self, FileType, Metadata};
use std::io;
use std::path::{Path, PathBuf};

/// 走査の設定。`WalkDir::new(root)` で作る。
pub struct WalkDir {
    root: PathBuf,
    min_depth: usize,
    max_depth: usize,
    follow_links: bool,
    sort: bool,
}

impl WalkDir {
    pub fn new<P: AsRef<Path>>(root: P) -> Self {
        WalkDir { root: root.as_ref().to_path_buf(), min_depth: 0, max_depth: usize::MAX, follow_links: false, sort: false }
    }
    pub fn min_depth(mut self, depth: usize) -> Self {
        self.min_depth = depth;
        self
    }
    pub fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = depth;
        self
    }
    /// シンボリックリンクの先をたどる。輪は祖先と同じ場所かで検出してエラーにする。
    pub fn follow_links(mut self, yes: bool) -> Self {
        self.follow_links = yes;
        self
    }
    /// 同じフォルダーの中を名前順にする(既定は OS の返す順)。
    pub fn sort_by_file_name(mut self) -> Self {
        self.sort = true;
        self
    }
}

impl IntoIterator for WalkDir {
    type Item = Result<DirEntry>;
    type IntoIter = IntoIter;
    fn into_iter(self) -> IntoIter {
        let start = Pending { path: self.root.clone(), depth: 0, ancestors: Vec::new() };
        IntoIter { opts: self, stack: vec![Work::Visit(start)] }
    }
}

/// 見つけた1件。
#[derive(Debug, Clone)]
pub struct DirEntry {
    path: PathBuf,
    depth: usize,
    file_type: FileType,
    follow: bool,
}

impl DirEntry {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn into_path(self) -> PathBuf {
        self.path
    }
    pub fn depth(&self) -> usize {
        self.depth
    }
    pub fn file_type(&self) -> FileType {
        self.file_type
    }
    pub fn path_is_symlink(&self) -> bool {
        fs::symlink_metadata(&self.path).map(|m| m.file_type().is_symlink()).unwrap_or(false)
    }
    /// 名前(ルートで名前が無いときはパス全体)。
    pub fn file_name(&self) -> &std::ffi::OsStr {
        self.path.file_name().unwrap_or(self.path.as_os_str())
    }
    pub fn metadata(&self) -> Result<Metadata> {
        let m = if self.follow { fs::metadata(&self.path) } else { fs::symlink_metadata(&self.path) };
        m.map_err(|e| Error::io(&self.path, self.depth, e))
    }
}

/// 走査中のエラー(読めないフォルダー、リンクの輪など)。
#[derive(Debug)]
pub struct Error {
    path: Option<PathBuf>,
    depth: usize,
    inner: io::Error,
}

impl Error {
    fn io(path: &Path, depth: usize, inner: io::Error) -> Self {
        Error { path: Some(path.to_path_buf()), depth, inner }
    }
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
    pub fn depth(&self) -> usize {
        self.depth
    }
    pub fn io_error(&self) -> Option<&io::Error> {
        Some(&self.inner)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.path {
            Some(p) => write!(f, "{}: {}", p.display(), self.inner),
            None => write!(f, "{}", self.inner),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        e.inner
    }
}

pub type Result<T> = std::result::Result<T, Error>;

struct Pending {
    path: PathBuf,
    depth: usize,
    /// たどってきたフォルダーの実体の場所(リンクの輪の検出用)。
    ancestors: Vec<PathBuf>,
}

enum Work {
    Visit(Pending),
    Fail(Error),
}

/// 深さ優先(親が先、子が後)で返す反復子。
pub struct IntoIter {
    opts: WalkDir,
    stack: Vec<Work>,
}

impl IntoIter {
    /// `pred` が偽のものは返さず、フォルダーなら中にも入らない。
    pub fn filter_entry<P: FnMut(&DirEntry) -> bool>(self, pred: P) -> FilterEntry<P> {
        FilterEntry { it: self, pred }
    }

    fn step<P: FnMut(&DirEntry) -> bool>(&mut self, pred: &mut P) -> Option<Result<DirEntry>> {
        while let Some(work) = self.stack.pop() {
            let p = match work {
                Work::Fail(e) => return Some(Err(e)),
                Work::Visit(p) => p,
            };
            let meta = if self.opts.follow_links { fs::metadata(&p.path) } else { fs::symlink_metadata(&p.path) };
            let meta = match meta {
                Ok(m) => m,
                Err(e) => return Some(Err(Error::io(&p.path, p.depth, e))),
            };
            let entry = DirEntry { path: p.path.clone(), depth: p.depth, file_type: meta.file_type(), follow: self.opts.follow_links };
            if !pred(&entry) {
                continue;
            }
            if meta.is_dir() && p.depth < self.opts.max_depth {
                if let Err(e) = self.push_children(&p) {
                    self.stack.push(Work::Fail(e));
                }
            }
            if p.depth >= self.opts.min_depth {
                return Some(Ok(entry));
            }
        }
        None
    }

    fn push_children(&mut self, p: &Pending) -> Result<()> {
        let mut ancestors = p.ancestors.clone();
        if self.opts.follow_links {
            let real = fs::canonicalize(&p.path).map_err(|e| Error::io(&p.path, p.depth, e))?;
            if ancestors.contains(&real) {
                let e = io::Error::new(io::ErrorKind::Other, "file system loop found");
                return Err(Error::io(&p.path, p.depth, e));
            }
            ancestors.push(real);
        }
        let mut kids: Vec<PathBuf> = Vec::new();
        for item in fs::read_dir(&p.path).map_err(|e| Error::io(&p.path, p.depth, e))? {
            match item {
                Ok(d) => kids.push(d.path()),
                Err(e) => self.stack.push(Work::Fail(Error::io(&p.path, p.depth + 1, e))),
            }
        }
        if self.opts.sort {
            kids.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        }
        // 後に積んだものから取り出すので、逆順に積む
        for path in kids.into_iter().rev() {
            self.stack.push(Work::Visit(Pending { path, depth: p.depth + 1, ancestors: ancestors.clone() }));
        }
        Ok(())
    }
}

impl Iterator for IntoIter {
    type Item = Result<DirEntry>;
    fn next(&mut self) -> Option<Self::Item> {
        self.step(&mut |_: &DirEntry| true)
    }
}

/// `filter_entry` の結果。
pub struct FilterEntry<P> {
    it: IntoIter,
    pred: P,
}

impl<P: FnMut(&DirEntry) -> bool> Iterator for FilterEntry<P> {
    type Item = Result<DirEntry>;
    fn next(&mut self) -> Option<Self::Item> {
        self.it.step(&mut self.pred)
    }
}
