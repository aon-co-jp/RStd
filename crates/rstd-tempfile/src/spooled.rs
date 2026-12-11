//! A temporary file kept in memory until it grows past a size limit.

use std::fs::File;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Where the data of a [`SpooledTempFile`] lives.
#[derive(Debug)]
pub enum SpooledData {
    InMemory(Cursor<Vec<u8>>),
    OnDisk(File),
}

/// Memory first; moved to an unnamed temporary file past `max_size` bytes.
#[derive(Debug)]
pub struct SpooledTempFile {
    max_size: usize,
    dir: Option<PathBuf>,
    inner: SpooledData,
}

pub fn spooled_tempfile(max_size: usize) -> SpooledTempFile {
    SpooledTempFile::new(max_size)
}
pub fn spooled_tempfile_in<P: AsRef<Path>>(max_size: usize, dir: P) -> SpooledTempFile {
    SpooledTempFile::new_in(max_size, dir)
}

fn to_file(cur: &Cursor<Vec<u8>>, dir: &Option<PathBuf>) -> io::Result<File> {
    let mut f = match dir {
        Some(d) => crate::tempfile_in(d)?,
        None => crate::tempfile()?,
    };
    f.write_all(cur.get_ref())?;
    f.seek(SeekFrom::Start(cur.position()))?;
    Ok(f)
}

impl SpooledTempFile {
    pub fn new(max_size: usize) -> SpooledTempFile {
        SpooledTempFile { max_size, dir: None, inner: SpooledData::InMemory(Cursor::new(Vec::new())) }
    }
    pub fn new_in<P: AsRef<Path>>(max_size: usize, dir: P) -> SpooledTempFile {
        SpooledTempFile {
            max_size,
            dir: Some(dir.as_ref().to_owned()),
            inner: SpooledData::InMemory(Cursor::new(Vec::new())),
        }
    }
    pub fn is_rolled(&self) -> bool {
        matches!(self.inner, SpooledData::OnDisk(_))
    }
    pub fn roll(&mut self) -> io::Result<()> {
        if let SpooledData::InMemory(c) = &self.inner {
            self.inner = SpooledData::OnDisk(to_file(c, &self.dir)?);
        }
        Ok(())
    }
    pub fn set_len(&mut self, size: u64) -> io::Result<()> {
        if size > self.max_size as u64 {
            self.roll()?;
        }
        match &mut self.inner {
            SpooledData::InMemory(c) => {
                c.get_mut().resize(size as usize, 0);
                Ok(())
            }
            SpooledData::OnDisk(f) => f.set_len(size),
        }
    }
    pub fn into_inner(self) -> SpooledData {
        self.inner
    }
    pub fn into_file(self) -> io::Result<File> {
        match self.inner {
            SpooledData::InMemory(c) => to_file(&c, &self.dir),
            SpooledData::OnDisk(f) => Ok(f),
        }
    }
}

impl Read for SpooledTempFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.inner {
            SpooledData::InMemory(c) => c.read(buf),
            SpooledData::OnDisk(f) => f.read(buf),
        }
    }
}
impl Write for SpooledTempFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let SpooledData::InMemory(c) = &self.inner {
            if c.position().saturating_add(buf.len() as u64) > self.max_size as u64 {
                self.roll()?;
            }
        }
        match &mut self.inner {
            SpooledData::InMemory(c) => c.write(buf),
            SpooledData::OnDisk(f) => f.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            SpooledData::InMemory(c) => c.flush(),
            SpooledData::OnDisk(f) => f.flush(),
        }
    }
}
impl Seek for SpooledTempFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match &mut self.inner {
            SpooledData::InMemory(c) => c.seek(pos),
            SpooledData::OnDisk(f) => f.seek(pos),
        }
    }
}
