//! The default directory for temporary files.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static DEFAULT_TEMPDIR: OnceLock<PathBuf> = OnceLock::new();

/// Sets the default directory once; later calls return the one already set.
pub fn override_temp_dir(path: &Path) -> Result<(), PathBuf> {
    let mut we_set = false;
    let v = DEFAULT_TEMPDIR.get_or_init(|| {
        we_set = true;
        path.to_path_buf()
    });
    if we_set {
        Ok(())
    } else {
        Err(v.to_owned())
    }
}

/// The override if set, else [`std::env::temp_dir`] (read every time).
pub fn temp_dir() -> PathBuf {
    DEFAULT_TEMPDIR.get().cloned().unwrap_or_else(std::env::temp_dir)
}
