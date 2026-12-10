//! Bowtie(https://bowtie.report/)用の試験枠組み。標準入力から1行1件の JSON 命令を読み、1行で答える。
//! Bowtie harness: reads one JSON command per line on stdin and answers with one line.
//!
//! 命令 / commands: start, dialect, run, stop.
use rstd_jsonschema::{parse_light, Draft, LightValue, Validator};
use std::io::{BufRead, Write};

fn draft_of(uri: &str) -> Option<Draft> {
    if uri.contains("draft/2020-12") {
        Some(Draft::Draft202012)
    } else if uri.contains("draft/2019-09") {
        Some(Draft::Draft201909)
    } else if uri.contains("draft-07") {
        Some(Draft::Draft7)
    } else {
        None
    }
}

fn esc(s: &str) -> String {
    LightValue::Str(s.to_string()).to_json()
}

/// 1件の命令に答える。`None` は終了。 / Answer one command; `None` means stop.
fn handle(line: &str, draft: &mut Draft) -> Option<String> {
    let Ok(req) = parse_light(line) else {
        return Some(r#"{"error":"invalid JSON"}"#.into());
    };
    match req.get("cmd").and_then(|c| c.as_str()) {
        Some("start") => Some(format!(
            r#"{{"version":1,"implementation":{{"language":"rust","name":"rstd-jsonschema","version":{},"homepage":"https://github.com/aon-co-jp/RStd","issues":"https://github.com/aon-co-jp/RStd/issues","source":"https://github.com/aon-co-jp/RStd","dialects":["https://json-schema.org/draft/2020-12/schema","https://json-schema.org/draft/2019-09/schema","http://json-schema.org/draft-07/schema#"]}}}}"#,
            esc(env!("CARGO_PKG_VERSION"))
        )),
        Some("dialect") => {
            let ok = req.get("dialect").and_then(|d| d.as_str()).and_then(draft_of).map(|d| *draft = d).is_some();
            Some(format!(r#"{{"ok":{ok}}}"#))
        }
        Some("run") => {
            let seq = req.get("seq").map(|s| s.to_json()).unwrap_or_else(|| "null".into());
            let case = req.get("case")?;
            let empty = LightValue::Object(Vec::new());
            let reg = match case.get("registry").unwrap_or(&empty) {
                LightValue::Object(o) => o.iter().map(|(k, v)| (k.as_str(), v)).collect::<Vec<_>>(),
                _ => Vec::new(),
            };
            let v = match Validator::with_resources(case.get("schema")?, *draft, &reg) {
                Ok(v) => v,
                Err(e) => {
                    let msg = e.to_string();
                    return Some(format!(r#"{{"seq":{seq},"errored":true,"context":{{"message":{}}}}}"#, esc(&msg)));
                }
            };
            let results: Vec<String> = match case.get("tests") {
                Some(LightValue::Array(t)) => t
                    .iter()
                    .map(|t| format!(r#"{{"valid":{}}}"#, t.get("instance").is_some_and(|i| v.is_valid(i))))
                    .collect(),
                _ => Vec::new(),
            };
            Some(format!(r#"{{"seq":{seq},"results":[{}]}}"#, results.join(",")))
        }
        Some("stop") => None,
        _ => Some(r#"{"error":"unknown command"}"#.into()),
    }
}

fn main() {
    let mut draft = Draft::Draft202012;
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        match handle(&line, &mut draft) {
            Some(r) => {
                let _ = writeln!(out, "{r}");
                let _ = out.flush();
            }
            None => break,
        }
    }
}
