//! 公式 JSON-Schema-Test-Suite の合格率を測る(既定では走らない)。
//! `JSTS=<suite>/validation/tests cargo test -p rstd-jsonschema --test official -- --ignored --nocapture`
//! Measures the official suite; ignored by default because the suite is not vendored.
use rstd_jsonschema::{parse_light, Draft, LightValue, Validator};
use std::collections::BTreeMap;

fn compatible(c: Option<&str>, v: u32) -> bool {
    let Some(c) = c else { return true };
    let mut ok = true;
    for part in c.split(',') {
        let (op, num) = if let Some(n) = part.strip_prefix("<=") {
            ("<=", n)
        } else if let Some(n) = part.strip_prefix('=') {
            ("=", n)
        } else {
            ("", part)
        };
        let n: u32 = num.trim().parse().unwrap();
        ok = match op {
            "<=" => v <= n,
            "=" => v == n,
            _ => v >= n,
        };
        if v <= n {
            break;
        }
    }
    ok
}

#[derive(Default)]
struct Tally {
    pass: usize,
    total: usize,
}

fn run(dir: &std::path::Path, version: u32, draft: Draft, optional: bool) -> BTreeMap<&'static str, Tally> {
    let mut out: BTreeMap<&'static str, Tally> = BTreeMap::new();
    let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).collect();
    files.sort();
    for f in files.iter().filter(|p| p.extension().is_some_and(|x| x == "json")) {
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        let text = std::fs::read_to_string(f).unwrap();
        let doc = parse_light(&text).unwrap();
        let raw = rstd_jsonschema::bignum::raw_numbers(&text).unwrap();
        // 原文の表を、接頭辞で切り出して付け直す。
        let sub = |pre: &str| -> std::collections::HashMap<String, String> {
            raw.iter().filter_map(|(k, v)| k.strip_prefix(pre).filter(|r| r.is_empty() || r.starts_with('/')).map(|r| (r.to_string(), v.clone()))).collect()
        };
        for (ci, case) in doc.get("tests").and_then(LightValue::as_array).unwrap_or(&[]).iter().enumerate() {
            if !compatible(case.get("compatibility").and_then(LightValue::as_str), version) {
                continue;
            }
            let tags: Vec<&str> = case.get("tags").and_then(LightValue::as_array).unwrap_or(&[]).iter().filter_map(LightValue::as_str).collect();
            let bucket: &'static str = if case.get("externalSchemas").is_some() {
                "remote ($ref to external schemas)"
            } else if tags.contains(&"format-assertion") || (name.starts_with("format") && (version == 7 || optional)) {
                "format (assertion, optional)"
            } else if optional {
                "optional"
            } else {
                "required"
            };
            let t = out.entry(bucket).or_default();
            let ext: Vec<(&str, &LightValue)> = case
                .get("externalSchemas")
                .and_then(LightValue::as_object)
                .map(|o| o.iter().map(|(k, v)| (k.as_str(), v)).collect())
                .unwrap_or_default();
            let fmt = bucket == "format (assertion, optional)" || name.starts_with("format");
            let v = Validator::with_resources(case.get("schema").unwrap(), draft, &ext).map(|v| v.with_raw_number_map(&sub(&format!("/tests/{ci}/schema")))).map(|v| if fmt && !tags.contains(&"format-annotation") { v.assert_formats(true) } else { v });
            for (ti, test) in case.get("tests").and_then(LightValue::as_array).unwrap().iter().enumerate() {
                t.total += 1;
                let want = test.get("valid").and_then(LightValue::as_bool).unwrap();
                let got = match &v {
                    Ok(v) => {
                        let d = test.get("data").unwrap();
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| v.validate_with_raw(d, sub(&format!("/tests/{ci}/tests/{ti}/data"))).is_ok())).ok()
                    }
                    Err(_) => None,
                };
                if got == Some(want) {
                    t.pass += 1;
                } else if bucket != "required" || !name.starts_with("format") {
                    eprintln!(
                        "FAIL [{version}] {bucket} {name}: {} / {}{}",
                        case.get("description").and_then(LightValue::as_str).unwrap_or(""),
                        test.get("description").and_then(LightValue::as_str).unwrap_or(""),
                        match &v { Err(e) => format!(" (schema error: {e})"), _ => String::new() }
                    );
                }
            }
        }
    }
    out
}

#[test]
#[ignore]
fn official_suite() {
    let root = std::path::PathBuf::from(std::env::var("JSTS").expect("set JSTS to validation/tests"));
    for (version, draft) in [(2020, Draft::Draft202012), (7, Draft::Draft7)] {
        for (sub, optional) in [("", false), ("optional", true)] {
            for (bucket, t) in run(&root.join(sub), version, draft, optional) {
                println!("RESULT draft {version} {bucket}: {}/{} ({:.1}%)", t.pass, t.total, 100.0 * t.pass as f64 / t.total.max(1) as f64);
            }
        }
    }
}
