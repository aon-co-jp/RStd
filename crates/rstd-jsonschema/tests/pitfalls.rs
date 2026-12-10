//! 他実装で報告された落とし穴の再発防止(Stranger6667/jsonschema の issue を読んで自前で書いた試験)。
//! Regression tests for pitfalls reported against other implementations (written from the issue descriptions).
use rstd_jsonschema::{parse_light, Draft, LightValue, Validator};

fn p(s: &str) -> LightValue {
    parse_light(s).unwrap()
}

/// #2046: `additionalProperties: false` で余分なプロパティを全部報告する。
#[test]
fn additional_false_reports_every_property() {
    let v = Validator::new(&p(r#"{"additionalProperties":false}"#)).unwrap();
    let e = v.validate(&p(r#"{"a":1,"b":2,"c":3}"#)).unwrap_err();
    let paths: Vec<_> = e.iter().map(|x| x.instance_path.as_str()).collect();
    assert_eq!(paths, ["/a", "/b", "/c"]);
}

/// #1923: `$ref` が `$dynamicAnchor` を指しても静的に解決する(動的スコープは `$dynamicRef` だけ)。
#[test]
fn plain_ref_to_dynamic_anchor_is_static() {
    let schema = p(r##"{
        "$id": "https://example.com/root",
        "$ref": "inner",
        "$defs": {
            "inner": {"$id": "inner", "$ref": "#meta", "$defs": {"m": {"$dynamicAnchor": "meta", "type": "string"}}},
            "outer": {"$dynamicAnchor": "meta", "type": "number"}
        }
    }"##);
    let v = Validator::new(&schema).unwrap();
    assert!(v.is_valid(&p(r#""s""#)));
    assert!(!v.is_valid(&p("1")));
}

/// #1862: 登録した資源の中の相対 `$id` は、その資源の URI を基準に解決する。
#[test]
fn relative_id_in_registered_resource() {
    let ext = p(r##"{"$defs":{"x":{"$id":"sub/x.json","type":"integer"}}}"##);
    let root = p(r##"{"$ref":"https://example.com/a/sub/x.json"}"##);
    let v = Validator::with_resources(&root, Draft::Draft202012, &[("https://example.com/a/main.json", &ext)]).unwrap();
    assert!(v.is_valid(&p("1")));
    assert!(!v.is_valid(&p(r#""1""#)));
}

/// #1858: `const`・`enum`・`default`・`examples` の中の `$ref` は参照ではなく値。
#[test]
fn ref_inside_const_is_data() {
    let v = Validator::new(&p(r##"{"const":{"$ref":"#/nowhere"},"default":{"$ref":"#/nowhere"}}"##)).unwrap();
    assert!(v.is_valid(&p(r##"{"$ref":"#/nowhere"}"##)));
    assert!(!v.is_valid(&p("{}")));
}

/// #2069: 共有された `$ref` を深く重ねても `unevaluatedProperties` の読み込みが爆発しない。
#[test]
fn unevaluated_with_shared_refs_stays_fast() {
    let mut defs = String::from(r#""d0":{"properties":{"a":true}}"#);
    for i in 1..30 {
        defs.push_str(&format!(r##","d{i}":{{"allOf":[{{"$ref":"#/$defs/d{}"}},{{"$ref":"#/$defs/d{}"}}]}}"##, i - 1, i - 1));
    }
    let schema = format!(r##"{{"$defs":{{{defs}}},"$ref":"#/$defs/d5","unevaluatedProperties":false}}"##);
    let t = std::time::Instant::now();
    let v = Validator::new(&p(&schema)).unwrap();
    assert!(t.elapsed().as_secs() < 2, "load took {:?}", t.elapsed());
    assert!(v.is_valid(&p(r#"{"a":1}"#)));
    assert!(!v.is_valid(&p(r#"{"b":1}"#)));
}
