use std::fs;
use walkdir::WalkDir;

fn tree() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("rstd-walk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("a/b")).unwrap();
    fs::create_dir_all(d.join("skip/x")).unwrap();
    fs::write(d.join("a/1.txt"), "1").unwrap();
    fs::write(d.join("a/b/2.txt"), "2").unwrap();
    fs::write(d.join("skip/x/3.txt"), "3").unwrap();
    d
}

fn rel(root: &std::path::Path, v: Vec<walkdir::DirEntry>) -> Vec<String> {
    v.iter().map(|e| e.path().strip_prefix(root).unwrap().to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/")).collect()
}

#[test]
fn preorder_sorted_with_depth() {
    let d = tree();
    let all: Vec<_> = WalkDir::new(&d).sort_by_file_name().into_iter().map(|e| e.unwrap()).collect();
    assert_eq!(rel(&d, all.clone()), ["", "a", "a/1.txt", "a/b", "a/b/2.txt", "skip", "skip/x", "skip/x/3.txt"]);
    assert_eq!(all[4].depth(), 3);
    assert!(all[1].file_type().is_dir());
    assert_eq!(all[2].file_name(), "1.txt");
    assert_eq!(all[2].metadata().unwrap().len(), 1);
}

#[test]
fn filter_entry_prunes_and_depth_limits() {
    let d = tree();
    let v: Vec<_> = WalkDir::new(&d).sort_by_file_name().into_iter().filter_entry(|e| e.file_name() != "skip").filter_map(|e| e.ok()).collect();
    assert_eq!(rel(&d, v), ["", "a", "a/1.txt", "a/b", "a/b/2.txt"]);
    let v: Vec<_> = WalkDir::new(&d).min_depth(1).max_depth(1).sort_by_file_name().into_iter().map(|e| e.unwrap()).collect();
    assert_eq!(rel(&d, v), ["a", "skip"]);
}

#[test]
fn missing_root_is_one_error() {
    let v: Vec<_> = WalkDir::new("/no/such/rstd/dir").into_iter().collect();
    assert_eq!(v.len(), 1);
    assert!(v[0].is_err());
}
