//! Runs the same scenarios against rstd-tempfile and tempfile 3.27.0 and
//! compares what is observable: names, existence, contents, error kinds.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use tempfile as ours;
use tempfile_ref as theirs;

fn name_shape(p: &Path, prefix: &str, suffix: &str, n: usize) -> bool {
    let name = p.file_name().unwrap().to_str().unwrap();
    name.len() == prefix.len() + n + suffix.len()
        && name.starts_with(prefix)
        && name.ends_with(suffix)
        && name[prefix.len()..prefix.len() + n].bytes().all(|b| b.is_ascii_alphanumeric())
}

#[test]
fn names_and_cleanup_match() {
    let base = theirs::tempdir().unwrap();
    for (prefix, suffix, n) in [(".tmp", "", 6usize), ("pre-", ".txt", 6), ("", "", 12), ("x", "y", 1), ("日本", ".語", 4)] {
        let a = ours::Builder::new().prefix(prefix).suffix(suffix).rand_bytes(n).tempfile_in(base.path()).unwrap();
        let b = theirs::Builder::new().prefix(prefix).suffix(suffix).rand_bytes(n).tempfile_in(base.path()).unwrap();
        assert!(name_shape(a.path(), prefix, suffix, n), "{:?}", a.path());
        assert!(name_shape(b.path(), prefix, suffix, n), "{:?}", b.path());
        assert_eq!(a.path().parent(), b.path().parent());
        let (pa, pb) = (a.path().to_path_buf(), b.path().to_path_buf());
        assert!(pa.exists() && pb.exists());
        drop(a);
        drop(b);
        assert_eq!(pa.exists(), pb.exists());
        assert!(!pa.exists());

        let a = ours::Builder::new().prefix(prefix).suffix(suffix).rand_bytes(n).tempdir_in(base.path()).unwrap();
        let b = theirs::Builder::new().prefix(prefix).suffix(suffix).rand_bytes(n).tempdir_in(base.path()).unwrap();
        assert!(name_shape(a.path(), prefix, suffix, n) && name_shape(b.path(), prefix, suffix, n));
        fs::create_dir_all(a.path().join("sub/deeper")).unwrap();
        fs::write(a.path().join("sub/deeper/f"), b"x").unwrap();
        fs::create_dir_all(b.path().join("sub/deeper")).unwrap();
        fs::write(b.path().join("sub/deeper/f"), b"x").unwrap();
        let (pa, pb) = (a.path().to_path_buf(), b.path().to_path_buf());
        a.close().unwrap();
        b.close().unwrap();
        assert!(!pa.exists() && !pb.exists());
    }
    // default names: ".tmp" + 6 characters, in env::temp_dir()
    let a = ours::NamedTempFile::new().unwrap();
    let b = theirs::NamedTempFile::new().unwrap();
    assert!(name_shape(a.path(), ".tmp", "", 6) && name_shape(b.path(), ".tmp", "", 6));
    assert_eq!(a.path().parent(), b.path().parent());
    assert_eq!(ours::env::temp_dir(), theirs::env::temp_dir());
    let a = ours::tempdir().unwrap();
    let b = theirs::tempdir().unwrap();
    assert_eq!(a.path().parent(), b.path().parent());
    // relative directories become absolute
    fs::create_dir_all("target/rel-tmp").unwrap();
    let rel = Path::new("target/rel-tmp");
    let a = ours::NamedTempFile::new_in(rel).unwrap();
    let b = theirs::NamedTempFile::new_in(rel).unwrap();
    assert!(a.path().is_absolute() && b.path().is_absolute());
    assert_eq!(a.path().parent(), b.path().parent());
}

#[test]
fn names_are_unique_and_random() {
    let base = theirs::tempdir().unwrap();
    let mut seen = HashSet::new();
    let mut keep = Vec::new();
    for _ in 0..3000 {
        // keep the names, not the open files (Linux allows 1024 descriptors by default)
        let f = ours::NamedTempFile::new_in(base.path()).unwrap().into_temp_path();
        assert!(seen.insert(f.to_path_buf()));
        keep.push(f);
    }
    // every alphanumeric character appears in some position
    let mut chars = HashSet::new();
    for p in &seen {
        chars.extend(p.file_name().unwrap().to_str().unwrap()[4..].chars());
    }
    assert_eq!(chars.len(), 62);
}

#[test]
fn zero_random_chars_and_collisions_match() {
    let base = theirs::tempdir().unwrap();
    let a1 = ours::Builder::new().prefix("same").rand_bytes(0).tempfile_in(base.path()).unwrap();
    let a2 = ours::Builder::new().prefix("same").rand_bytes(0).tempfile_in(base.path());
    let b2 = theirs::Builder::new().prefix("same").rand_bytes(0).tempfile_in(base.path());
    assert_eq!(a2.as_ref().unwrap_err().kind(), b2.as_ref().unwrap_err().kind());
    assert_eq!(a2.unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
    drop(a1);
    let ad = ours::Builder::new().prefix("d").rand_bytes(0).tempdir_in(base.path()).unwrap();
    let ad2 = ours::Builder::new().prefix("d").rand_bytes(0).tempdir_in(base.path());
    let bd2 = theirs::Builder::new().prefix("d").rand_bytes(0).tempdir_in(base.path());
    assert_eq!(ad2.unwrap_err().kind(), bd2.unwrap_err().kind());
    drop(ad);
    // missing parent directory
    let missing = base.path().join("no/such/dir");
    let a = ours::NamedTempFile::new_in(&missing).unwrap_err();
    let b = theirs::NamedTempFile::new_in(&missing).unwrap_err();
    assert_eq!(a.kind(), b.kind());
    let mask = |s: String| s.rsplit_once(".tmp").map(|(h, _)| h.to_string()).unwrap();
    assert_eq!(mask(a.to_string()), mask(b.to_string()));
    let a = ours::tempdir_in(&missing).unwrap_err();
    let b = theirs::tempdir_in(&missing).unwrap_err();
    assert_eq!(a.kind(), b.kind());
    assert_eq!(ours::tempfile_in(&missing).unwrap_err().kind(), theirs::tempfile_in(&missing).unwrap_err().kind());
}

#[test]
fn persist_keep_and_errors_match() {
    let base = theirs::tempdir().unwrap();
    let d = base.path();
    for (i, data) in [b"hello".to_vec(), vec![0u8; 100_000], Vec::new()].into_iter().enumerate() {
        let mut a = ours::NamedTempFile::new_in(d).unwrap();
        let mut b = theirs::NamedTempFile::new_in(d).unwrap();
        a.write_all(&data).unwrap();
        b.write_all(&data).unwrap();
        // reopen sees the same contents
        let mut ra = String::new();
        let mut rb = String::new();
        let _ = a.reopen().unwrap().read_to_string(&mut ra);
        let _ = b.reopen().unwrap().read_to_string(&mut rb);
        assert_eq!(ra, rb);
        a.seek(SeekFrom::Start(0)).unwrap();
        let mut va = Vec::new();
        a.read_to_end(&mut va).unwrap();
        assert_eq!(va, data);
        // persist over an existing file replaces it
        let ta = d.join(format!("a{i}"));
        let tb = d.join(format!("b{i}"));
        fs::write(&ta, b"old").unwrap();
        fs::write(&tb, b"old").unwrap();
        a.persist(&ta).unwrap();
        b.persist(&tb).unwrap();
        assert_eq!(fs::read(&ta).unwrap(), fs::read(&tb).unwrap());
        // persist_noclobber refuses an existing target and keeps the temp file
        let a = ours::NamedTempFile::new_in(d).unwrap();
        let b = theirs::NamedTempFile::new_in(d).unwrap();
        let ea = a.persist_noclobber(&ta).unwrap_err();
        let eb = b.persist_noclobber(&tb).unwrap_err();
        assert_eq!(ea.error.kind(), eb.error.kind());
        assert!(ea.file.path().exists() && eb.file.path().exists());
        assert_eq!(fs::read(&ta).unwrap(), fs::read(&tb).unwrap());
        assert_eq!(format!("{ea}").split(':').next(), format!("{eb}").split(':').next());
        // ... and works when the target is free
        let na = d.join(format!("na{i}"));
        let nb = d.join(format!("nb{i}"));
        let fa = ea.file;
        let fb = eb.file;
        let pa = fa.path().to_path_buf();
        let pb = fb.path().to_path_buf();
        fa.persist_noclobber(&na).unwrap();
        fb.persist_noclobber(&nb).unwrap();
        assert_eq!((pa.exists(), na.exists()), (pb.exists(), nb.exists()));
        // keep leaves the file behind
        let a = ours::NamedTempFile::new_in(d).unwrap();
        let b = theirs::NamedTempFile::new_in(d).unwrap();
        let (_, ka) = a.keep().unwrap();
        let (_, kb) = b.keep().unwrap();
        assert!(ka.exists() && kb.exists());
        // into_temp_path / TempPath
        let a = ours::NamedTempFile::new_in(d).unwrap().into_temp_path();
        let b = theirs::NamedTempFile::new_in(d).unwrap().into_temp_path();
        let (pa, pb) = (a.to_path_buf(), b.to_path_buf());
        drop(a);
        drop(b);
        assert_eq!(pa.exists(), pb.exists());
        // disable_cleanup
        let mut a = ours::NamedTempFile::new_in(d).unwrap();
        let mut b = theirs::NamedTempFile::new_in(d).unwrap();
        a.disable_cleanup(true);
        b.disable_cleanup(true);
        let (pa, pb) = (a.path().to_path_buf(), b.path().to_path_buf());
        drop(a);
        drop(b);
        assert!(pa.exists() && pb.exists());
        // close on an already-deleted file reports the same kind
        let a = ours::NamedTempFile::new_in(d).unwrap();
        let b = theirs::NamedTempFile::new_in(d).unwrap();
        let a = a.into_temp_path();
        let b = b.into_temp_path();
        fs::remove_file(&*a).unwrap();
        fs::remove_file(&*b).unwrap();
        assert_eq!(a.close().unwrap_err().kind(), b.close().unwrap_err().kind());
    }
    // TempDir::keep
    let a = ours::tempdir_in(d).unwrap().keep();
    let b = theirs::tempdir_in(d).unwrap().keep();
    assert!(a.exists() && b.exists());
}

#[test]
fn unnamed_and_spooled_match() {
    let base = theirs::tempdir().unwrap();
    let mut a = ours::tempfile_in(base.path()).unwrap();
    let mut b = theirs::tempfile_in(base.path()).unwrap();
    for f in [&mut a, &mut b] {
        f.write_all(b"abcdef").unwrap();
        f.seek(SeekFrom::Start(2)).unwrap();
    }
    let (mut sa, mut sb) = (String::new(), String::new());
    a.read_to_string(&mut sa).unwrap();
    b.read_to_string(&mut sb).unwrap();
    assert_eq!(sa, sb);
    // the unnamed file leaves nothing visible behind once closed
    drop(a);
    drop(b);
    assert_eq!(fs::read_dir(base.path()).unwrap().count(), 0);

    for max in [0usize, 5, 100] {
        let mut a = ours::spooled_tempfile_in(max, base.path());
        let mut b = theirs::spooled_tempfile_in(max, base.path());
        for chunk in [&b"hello"[..], b" world", &[7u8; 50][..]] {
            a.write_all(chunk).unwrap();
            b.write_all(chunk).unwrap();
            assert_eq!(a.is_rolled(), b.is_rolled(), "max {max}");
        }
        a.set_len(3).unwrap();
        b.set_len(3).unwrap();
        a.seek(SeekFrom::Start(0)).unwrap();
        b.seek(SeekFrom::Start(0)).unwrap();
        let (mut va, mut vb) = (Vec::new(), Vec::new());
        a.read_to_end(&mut va).unwrap();
        b.read_to_end(&mut vb).unwrap();
        assert_eq!(va, vb);
        a.set_len(200).unwrap();
        b.set_len(200).unwrap();
        assert_eq!(a.is_rolled(), b.is_rolled());
    }
}

#[cfg(unix)]
#[test]
fn unix_modes_match() {
    use std::os::unix::fs::PermissionsExt;
    let base = theirs::tempdir().unwrap();
    let a = ours::NamedTempFile::new_in(base.path()).unwrap();
    let b = theirs::NamedTempFile::new_in(base.path()).unwrap();
    let m = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(m(a.path()), m(b.path()));
    // Directories: ours are always 0700; tempfile uses 0777 minus the umask.
    let a = ours::tempdir_in(base.path()).unwrap();
    assert_eq!(m(a.path()), 0o700);
    let a = ours::Builder::new().permissions(fs::Permissions::from_mode(0o640)).tempfile_in(base.path()).unwrap();
    let b = theirs::Builder::new().permissions(fs::Permissions::from_mode(0o640)).tempfile_in(base.path()).unwrap();
    assert_eq!(m(a.path()), m(b.path()));
}
