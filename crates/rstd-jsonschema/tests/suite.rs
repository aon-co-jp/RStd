//! 公式 JSON-Schema-Test-Suite と同じ書式の手書き事例を流し、合格率を出す。
use rstd_jsonschema::{parse_light, LightValue, Validator};

fn run(file: &str, text: &str) -> (usize, usize) {
    let groups = parse_light(text).expect("case file parses");
    let (mut pass, mut total) = (0, 0);
    for g in groups.as_array().unwrap() {
        let gd = g.get("description").and_then(LightValue::as_str).unwrap();
        let v = Validator::new(g.get("schema").unwrap()).unwrap_or_else(|e| panic!("{file}: {gd}: {e}"));
        for t in g.get("tests").and_then(LightValue::as_array).unwrap() {
            total += 1;
            let want = t.get("valid").and_then(LightValue::as_bool).unwrap();
            let got = v.is_valid(t.get("data").unwrap());
            let full = v.validate(t.get("data").unwrap()).is_ok();
            if got == want && full == want {
                pass += 1;
            } else {
                eprintln!("FAIL {file}: {gd} / {}", t.get("description").and_then(LightValue::as_str).unwrap());
            }
        }
    }
    eprintln!("{file}: {pass}/{total}");
    (pass, total)
}

#[test]
fn hand_written_suite() {
    let a = run("cases_2020_12.json", include_str!("cases_2020_12.json"));
    let b = run("cases_draft7.json", include_str!("cases_draft7.json"));
    assert_eq!(a.0, a.1);
    assert_eq!(b.0, b.1);
}
