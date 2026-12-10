use rstd_jsonschema::{parse_light, Validator};

fn p(s: &str) -> rstd_jsonschema::LightValue {
    parse_light(s).unwrap()
}

#[test]
fn reports_json_pointers() {
    let v = Validator::new(&p(r##"{"$defs":{"n":{"type":"integer"}},"properties":{"a/b":{"items":{"$ref":"#/$defs/n"}}}}"##)).unwrap();
    let e = v.validate(&p(r#"{"a/b":[1,"x",2,"y"]}"#)).unwrap_err();
    assert_eq!(e.len(), 2);
    assert_eq!(e[0].instance_path, "/a~1b/1");
    assert_eq!(e[0].schema_path, "/properties/a~1b/items/$ref/type");
    assert_eq!(e[1].instance_path, "/a~1b/3");
}

#[test]
fn unsupported_regex_is_schema_error() {
    for pat in [r"(?=a)", r"\1", r"\bword", r"\p{Greek}", "(a"] {
        let s = format!(r#"{{"pattern":{}}}"#, rjson::quote_json(pat));
        let err = Validator::new(&p(&s)).err().unwrap_or_else(|| panic!("{pat} should be rejected"));
        assert_eq!(err.schema_path, "/pattern");
    }
}

#[test]
fn unresolvable_ref_is_schema_error() {
    let err = Validator::new(&p(r##"{"$ref":"https://example.com/other.json#/x"}"##)).err().unwrap();
    assert_eq!(err.schema_path, "/$ref");
    assert!(Validator::new(&p(r##"{"$ref":"#/$defs/missing"}"##)).is_err());
}

#[test]
fn depth_limit_stops_infinite_ref_loop() {
    // 自分自身を参照し続けるスキーマでもスタックを溢れさせない。
    let v = Validator::new(&p(r##"{"$defs":{"a":{"$ref":"#/$defs/a"}},"$ref":"#/$defs/a"}"##)).unwrap().max_depth(32);
    let e = v.validate(&p("1")).unwrap_err();
    assert!(e[0].message.contains("depth"));
}

#[test]
fn deep_instance_limited() {
    let v = Validator::new(&p(r##"{"items":{"$ref":"#"}}"##)).unwrap().max_depth(10);
    let deep = format!("{}{}", "[".repeat(20), "]".repeat(20));
    assert!(!v.is_valid(&p(&deep)));
    let shallow = format!("{}{}", "[".repeat(5), "]".repeat(5));
    assert!(v.is_valid(&p(&shallow)));
}
