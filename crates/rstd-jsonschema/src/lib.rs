//! # rstd-jsonschema
//!
//! **日本語**: 外部依存なしの JSON Schema 検証器。JSON の値は RJSON の `LightValue`
//! (依存ゼロ)を使う。Draft 2020-12 と Draft 7 の主要キーワードに対応し、エラーごとに
//! インスタンス側とスキーマ側の位置(JSON Pointer)を返す。再帰の深さには上限がある。
//!
//! **English**: Dependency-free JSON Schema validator over RJSON's `LightValue`.
//! Supports the core keywords of Draft 2020-12 and Draft 7, reports each error with
//! JSON Pointers into the instance and the schema, and bounds recursion depth.
//!
//! ```
//! use rstd_jsonschema::{parse_light, Validator};
//! let schema = parse_light(r#"{"type":"object","required":["a"]}"#).unwrap();
//! let v = Validator::new(&schema).unwrap();
//! assert!(v.is_valid(&parse_light(r#"{"a":1}"#).unwrap()));
//! let errs = v.validate(&parse_light("{}").unwrap()).unwrap_err();
//! assert_eq!(errs[0].instance_path, "");
//! assert_eq!(errs[0].schema_path, "/required");
//! ```

#![forbid(unsafe_code)]

pub mod regex;

pub use rjson::{parse_light, LightValue};
use regex::Regex;
use std::collections::HashMap;
use std::fmt;

/// 対応する仕様の版。 / Supported drafts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Draft {
    Draft7,
    Draft202012,
}

/// スキーマ自体の誤り(読めない正規表現、解決できない `$ref` など)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaError {
    pub schema_path: String,
    pub message: String,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid schema at '{}': {}", self.schema_path, self.message)
    }
}
impl std::error::Error for SchemaError {}

/// 検証エラー 1 件。 / One validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    /// インスタンス側の JSON Pointer(根は `""`)。
    pub instance_path: String,
    /// スキーマ側の JSON Pointer(`$ref` をたどった後の経路)。
    pub schema_path: String,
    pub message: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (at '{}', schema '{}')", self.message, self.instance_path, self.schema_path)
    }
}
impl std::error::Error for ValidationError {}

/// 既定の再帰の深さ上限。 / Default recursion depth limit.
pub const DEFAULT_MAX_DEPTH: usize = 128;

/// 検証器。スキーマを読んだ時点で正規表現と `$ref` を確かめる。
pub struct Validator {
    root: LightValue,
    draft: Draft,
    max_depth: usize,
    regexes: HashMap<String, Regex>,
}

/// 1 回で検証して真偽だけ返す。 / One-shot boolean check.
pub fn is_valid(schema: &LightValue, instance: &LightValue) -> Result<bool, SchemaError> {
    Ok(Validator::new(schema)?.is_valid(instance))
}

fn esc(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

fn kind(v: &LightValue) -> &'static str {
    match v {
        LightValue::Null => "null",
        LightValue::Bool(_) => "boolean",
        LightValue::Number(n) if n.fract() == 0.0 && n.is_finite() => "integer",
        LightValue::Number(_) => "number",
        LightValue::Str(_) => "string",
        LightValue::Array(_) => "array",
        LightValue::Object(_) => "object",
    }
}

/// JSON の意味での等しさ(数値は値で、オブジェクトはキー順を無視)。
pub fn json_eq(a: &LightValue, b: &LightValue) -> bool {
    use LightValue::*;
    match (a, b) {
        (Null, Null) => true,
        (Bool(x), Bool(y)) => x == y,
        (Number(x), Number(y)) => x == y,
        (Str(x), Str(y)) => x == y,
        (Array(x), Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| json_eq(p, q)),
        (Object(x), Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && json_eq(v, v2)))
        }
        _ => false,
    }
}

fn detect_draft(schema: &LightValue) -> Draft {
    match schema.get("$schema").and_then(|s| s.as_str()) {
        Some(s) if s.contains("draft-07") || s.contains("draft-06") || s.contains("draft-04") => Draft::Draft7,
        _ => Draft::Draft202012,
    }
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `#/a/b` 形式の参照を根から解決する。 / Resolve a `#/...` pointer from the root.
fn resolve_pointer<'a>(root: &'a LightValue, r: &str) -> Option<&'a LightValue> {
    let frag = r.strip_prefix('#')?;
    let frag = pct_decode(frag)?;
    if frag.is_empty() {
        return Some(root);
    }
    let mut cur = root;
    for tok in frag.strip_prefix('/')?.split('/') {
        let tok = tok.replace("~1", "/").replace("~0", "~");
        cur = match cur {
            LightValue::Object(_) => cur.get(&tok)?,
            LightValue::Array(a) => a.get(tok.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn find_anchor<'a>(v: &'a LightValue, name: &str, depth: usize) -> Option<&'a LightValue> {
    if depth > DEFAULT_MAX_DEPTH {
        return None;
    }
    match v {
        LightValue::Object(o) => {
            if v.get("$anchor").and_then(|a| a.as_str()) == Some(name) {
                return Some(v);
            }
            if v.get("$id").and_then(|a| a.as_str()) == Some(&format!("#{name}")) {
                return Some(v); // Draft 7 の位置 ID
            }
            o.iter().find_map(|(k, c)| if k == "enum" || k == "const" { None } else { find_anchor(c, name, depth + 1) })
        }
        LightValue::Array(a) => a.iter().find_map(|c| find_anchor(c, name, depth + 1)),
        _ => None,
    }
}

impl Validator {
    /// スキーマを読み込む。`$schema` で版を判定(無ければ 2020-12)。
    pub fn new(schema: &LightValue) -> Result<Validator, SchemaError> {
        Self::with_draft(schema, detect_draft(schema))
    }

    pub fn with_draft(schema: &LightValue, draft: Draft) -> Result<Validator, SchemaError> {
        let mut v = Validator { root: schema.clone(), draft, max_depth: DEFAULT_MAX_DEPTH, regexes: HashMap::new() };
        let mut errs = Vec::new();
        let root = v.root.clone();
        v.precheck(&root, String::new(), 0, &mut errs);
        match errs.into_iter().next() {
            Some(e) => Err(e),
            None => Ok(v),
        }
    }

    /// 再帰の深さ上限を変える。 / Change the recursion depth limit.
    pub fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = depth;
        self
    }

    pub fn draft(&self) -> Draft {
        self.draft
    }

    fn resolve<'a>(&'a self, r: &str) -> Option<&'a LightValue> {
        if r.starts_with("#/") || r == "#" {
            return resolve_pointer(&self.root, r);
        }
        if let Some(name) = r.strip_prefix('#') {
            return find_anchor(&self.root, name, 0);
        }
        // 自分自身の $id と同じなら根を指す。
        if let Some(id) = self.root.get("$id").and_then(|v| v.as_str()) {
            let (base, frag) = match r.find('#') {
                Some(i) => (&r[..i], &r[i..]),
                None => (r, "#"),
            };
            if base == id.trim_end_matches('#') {
                return resolve_pointer(&self.root, frag);
            }
        }
        None
    }

    /// 正規表現をすべて読み、`$ref` を解決できるか確かめる。
    fn precheck(&mut self, s: &LightValue, path: String, depth: usize, errs: &mut Vec<SchemaError>) {
        if depth > self.max_depth {
            errs.push(SchemaError { schema_path: path, message: "schema nested too deeply".into() });
            return;
        }
        match s {
            LightValue::Object(o) => {
                for (k, v) in o {
                    let p = format!("{path}/{}", esc(k));
                    match k.as_str() {
                        "enum" | "const" | "examples" | "default" => continue,
                        "pattern" => {
                            if let Some(pat) = v.as_str() {
                                self.compile(pat, &p, errs);
                            }
                        }
                        "patternProperties" => {
                            if let Some(po) = v.as_object() {
                                for (pat, _) in po {
                                    self.compile(pat, &format!("{p}/{}", esc(pat)), errs);
                                }
                            }
                        }
                        "$ref" => {
                            if let Some(r) = v.as_str() {
                                if self.resolve(r).is_none() {
                                    errs.push(SchemaError {
                                        schema_path: p.clone(),
                                        message: format!("unresolvable $ref '{r}' (only same-document refs are supported)"),
                                    });
                                }
                            }
                        }
                        "$dynamicRef" | "$recursiveRef" => errs.push(SchemaError {
                            schema_path: p.clone(),
                            message: format!("unsupported keyword '{k}'"),
                        }),
                        _ => {}
                    }
                    self.precheck(v, p, depth + 1, errs);
                }
            }
            LightValue::Array(a) => {
                for (i, v) in a.iter().enumerate() {
                    self.precheck(v, format!("{path}/{i}"), depth + 1, errs);
                }
            }
            _ => {}
        }
    }

    fn compile(&mut self, pat: &str, path: &str, errs: &mut Vec<SchemaError>) {
        if self.regexes.contains_key(pat) {
            return;
        }
        match Regex::new(pat) {
            Ok(r) => {
                self.regexes.insert(pat.to_string(), r);
            }
            Err(e) => errs.push(SchemaError { schema_path: path.to_string(), message: format!("pattern '{pat}': {e}") }),
        }
    }

    pub fn is_valid(&self, instance: &LightValue) -> bool {
        let mut errs = Vec::new();
        self.check(&self.root, instance, &mut String::new(), "", 0, &mut errs, true);
        errs.is_empty()
    }

    /// すべてのエラーを集める。 / Collect every error.
    pub fn validate(&self, instance: &LightValue) -> Result<(), Vec<ValidationError>> {
        let mut errs = Vec::new();
        self.check(&self.root, instance, &mut String::new(), "", 0, &mut errs, false);
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    fn sub_valid(&self, s: &LightValue, inst: &LightValue, ip: &str, sp: &str, depth: usize) -> bool {
        let mut e = Vec::new();
        self.check(s, inst, &mut ip.to_string(), sp, depth, &mut e, true);
        e.is_empty()
    }

    #[allow(clippy::too_many_arguments)]
    fn check(
        &self,
        s: &LightValue,
        inst: &LightValue,
        ip: &mut String,
        sp: &str,
        depth: usize,
        errs: &mut Vec<ValidationError>,
        fast: bool,
    ) {
        macro_rules! fail {
            ($kw:expr, $($m:tt)*) => {{
                errs.push(ValidationError { instance_path: ip.clone(), schema_path: format!("{sp}/{}", $kw), message: format!($($m)*) });
                if fast { return; }
            }};
        }
        if depth > self.max_depth {
            errs.push(ValidationError {
                instance_path: ip.clone(),
                schema_path: sp.to_string(),
                message: format!("recursion depth limit ({}) exceeded", self.max_depth),
            });
            return;
        }
        let o = match s {
            LightValue::Bool(true) => return,
            LightValue::Bool(false) => {
                errs.push(ValidationError { instance_path: ip.clone(), schema_path: sp.to_string(), message: "false schema".into() });
                return;
            }
            LightValue::Object(_) => s,
            _ => return,
        };
        let get = |k: &str| o.get(k);
        let d7 = self.draft == Draft::Draft7;
        let sub = |sch: &LightValue, inst: &LightValue, ip: &mut String, kw: String, errs: &mut Vec<ValidationError>| {
            self.check(sch, inst, ip, &format!("{sp}/{kw}"), depth + 1, errs, fast);
        };

        // $ref(Draft 7 では兄弟キーワードを無視する)
        if let Some(r) = get("$ref").and_then(|r| r.as_str()) {
            match self.resolve(r) {
                Some(t) => {
                    let n = errs.len();
                    sub(t, inst, ip, "$ref".into(), errs);
                    if fast && errs.len() > n {
                        return;
                    }
                }
                None => fail!("$ref", "unresolvable $ref '{r}'"),
            }
            if d7 {
                return;
            }
        }

        // type
        if let Some(t) = get("type") {
            let k = kind(inst);
            let ok = |name: &str| name == k || (name == "number" && k == "integer");
            let pass = match t {
                LightValue::Str(n) => ok(n),
                LightValue::Array(a) => a.iter().any(|n| n.as_str().is_some_and(ok)),
                _ => true,
            };
            if !pass {
                fail!("type", "expected type {}, got {}", t.to_json(), k);
            }
        }
        if let Some(LightValue::Array(e)) = get("enum") {
            if !e.iter().any(|x| json_eq(x, inst)) {
                fail!("enum", "value is not one of the enum values");
            }
        }
        if let Some(c) = get("const") {
            if !json_eq(c, inst) {
                fail!("const", "value does not equal const {}", c.to_json());
            }
        }

        // 合成 / applicators
        if let Some(LightValue::Array(all)) = get("allOf") {
            for (i, x) in all.iter().enumerate() {
                let n = errs.len();
                sub(x, inst, ip, format!("allOf/{i}"), errs);
                if fast && errs.len() > n {
                    return;
                }
            }
        }
        if let Some(LightValue::Array(any)) = get("anyOf") {
            if !any.iter().enumerate().any(|(i, x)| self.sub_valid(x, inst, ip, &format!("{sp}/anyOf/{i}"), depth + 1)) {
                fail!("anyOf", "value does not match any schema in anyOf");
            }
        }
        if let Some(LightValue::Array(one)) = get("oneOf") {
            let n = one.iter().enumerate().filter(|(i, x)| self.sub_valid(x, inst, ip, &format!("{sp}/oneOf/{i}"), depth + 1)).count();
            if n != 1 {
                fail!("oneOf", "value matches {n} schemas in oneOf (expected exactly 1)");
            }
        }
        if let Some(not) = get("not") {
            if self.sub_valid(not, inst, ip, &format!("{sp}/not"), depth + 1) {
                fail!("not", "value must not match the 'not' schema");
            }
        }
        if let Some(cond) = get("if") {
            let branch = if self.sub_valid(cond, inst, ip, &format!("{sp}/if"), depth + 1) { "then" } else { "else" };
            if let Some(b) = get(branch) {
                let n = errs.len();
                sub(b, inst, ip, branch.into(), errs);
                if fast && errs.len() > n {
                    return;
                }
            }
        }

        match inst {
            LightValue::Number(x) => {
                let x = *x;
                let num = |k: &str| get(k).and_then(|v| v.as_f64());
                if let Some(m) = num("minimum") {
                    if x < m { fail!("minimum", "{x} is less than minimum {m}"); }
                }
                if let Some(m) = num("maximum") {
                    if x > m { fail!("maximum", "{x} is greater than maximum {m}"); }
                }
                if let Some(m) = num("exclusiveMinimum") {
                    if x <= m { fail!("exclusiveMinimum", "{x} is not greater than {m}"); }
                }
                if let Some(m) = num("exclusiveMaximum") {
                    if x >= m { fail!("exclusiveMaximum", "{x} is not less than {m}"); }
                }
                if let Some(m) = num("multipleOf") {
                    if m > 0.0 && !multiple_of(x, m) {
                        fail!("multipleOf", "{x} is not a multiple of {m}");
                    }
                }
            }
            LightValue::Str(st) => {
                let len = st.chars().count() as f64;
                if let Some(m) = get("minLength").and_then(|v| v.as_f64()) {
                    if len < m { fail!("minLength", "string shorter than {m} characters"); }
                }
                if let Some(m) = get("maxLength").and_then(|v| v.as_f64()) {
                    if len > m { fail!("maxLength", "string longer than {m} characters"); }
                }
                if let Some(p) = get("pattern").and_then(|v| v.as_str()) {
                    match self.regexes.get(p).map(|r| r.is_match(st)) {
                        Some(Ok(true)) => {}
                        Some(Ok(false)) => fail!("pattern", "string does not match pattern '{p}'"),
                        Some(Err(e)) => fail!("pattern", "pattern '{p}': {e}"),
                        None => fail!("pattern", "pattern '{p}' was not compiled"),
                    }
                }
            }
            LightValue::Array(arr) => {
                let n = arr.len() as f64;
                if let Some(m) = get("minItems").and_then(|v| v.as_f64()) {
                    if n < m { fail!("minItems", "array has fewer than {m} items"); }
                }
                if let Some(m) = get("maxItems").and_then(|v| v.as_f64()) {
                    if n > m { fail!("maxItems", "array has more than {m} items"); }
                }
                if get("uniqueItems").and_then(|v| v.as_bool()) == Some(true) {
                    let dup = (0..arr.len()).any(|i| (i + 1..arr.len()).any(|j| json_eq(&arr[i], &arr[j])));
                    if dup { fail!("uniqueItems", "array items are not unique"); }
                }
                // タプル部分: 2020-12 は prefixItems、Draft 7 は配列形の items
                let (tuple, tuple_kw, rest, rest_kw) = if d7 {
                    match get("items") {
                        Some(LightValue::Array(t)) => (Some(t.as_slice()), "items", get("additionalItems"), "additionalItems"),
                        other => (None, "items", other, "items"),
                    }
                } else {
                    (get("prefixItems").and_then(|v| v.as_array()), "prefixItems", get("items"), "items")
                };
                let skip = tuple.map_or(0, |t| t.len());
                if let Some(t) = tuple {
                    for (i, (sch, it)) in t.iter().zip(arr).enumerate() {
                        let n0 = errs.len();
                        let base = ip.len();
                        ip.push_str(&format!("/{i}"));
                        sub(sch, it, ip, format!("{tuple_kw}/{i}"), errs);
                        ip.truncate(base);
                        if fast && errs.len() > n0 { return; }
                    }
                }
                if let Some(r) = rest {
                    for (i, it) in arr.iter().enumerate().skip(skip) {
                        let n0 = errs.len();
                        let base = ip.len();
                        ip.push_str(&format!("/{i}"));
                        sub(r, it, ip, rest_kw.into(), errs);
                        ip.truncate(base);
                        if fast && errs.len() > n0 { return; }
                    }
                }
                if let Some(c) = get("contains") {
                    let hits = arr
                        .iter()
                        .enumerate()
                        .filter(|(i, it)| self.sub_valid(c, it, &format!("{ip}/{i}"), &format!("{sp}/contains"), depth + 1))
                        .count() as f64;
                    let minc = if d7 { 1.0 } else { get("minContains").and_then(|v| v.as_f64()).unwrap_or(1.0) };
                    if hits < minc { fail!("contains", "array contains {hits} matching items, fewer than {minc}"); }
                    if !d7 {
                        if let Some(m) = get("maxContains").and_then(|v| v.as_f64()) {
                            if hits > m { fail!("maxContains", "array contains more than {m} matching items"); }
                        }
                    }
                }
            }
            LightValue::Object(obj) => {
                let n = obj.len() as f64;
                if let Some(m) = get("minProperties").and_then(|v| v.as_f64()) {
                    if n < m { fail!("minProperties", "object has fewer than {m} properties"); }
                }
                if let Some(m) = get("maxProperties").and_then(|v| v.as_f64()) {
                    if n > m { fail!("maxProperties", "object has more than {m} properties"); }
                }
                if let Some(LightValue::Array(req)) = get("required") {
                    for r in req.iter().filter_map(|r| r.as_str()) {
                        if !obj.iter().any(|(k, _)| k == r) {
                            fail!("required", "missing required property '{r}'");
                        }
                    }
                }
                let deps_kw = if d7 { "dependencies" } else { "dependentRequired" };
                if let Some(LightValue::Object(deps)) = get(deps_kw) {
                    for (key, need) in deps {
                        if !obj.iter().any(|(k, _)| k == key) {
                            continue;
                        }
                        match need {
                            LightValue::Array(names) => {
                                for r in names.iter().filter_map(|r| r.as_str()) {
                                    if !obj.iter().any(|(k, _)| k == r) {
                                        fail!(deps_kw, "property '{key}' requires property '{r}'");
                                    }
                                }
                            }
                            sch if d7 => {
                                let n0 = errs.len();
                                sub(sch, inst, ip, format!("{deps_kw}/{}", esc(key)), errs);
                                if fast && errs.len() > n0 { return; }
                            }
                            _ => {}
                        }
                    }
                }
                if !d7 {
                    if let Some(LightValue::Object(deps)) = get("dependentSchemas") {
                        for (key, sch) in deps {
                            if obj.iter().any(|(k, _)| k == key) {
                                let n0 = errs.len();
                                sub(sch, inst, ip, format!("dependentSchemas/{}", esc(key)), errs);
                                if fast && errs.len() > n0 { return; }
                            }
                        }
                    }
                }
                let props = get("properties").and_then(|v| v.as_object());
                let pprops = get("patternProperties").and_then(|v| v.as_object());
                let addl = get("additionalProperties");
                let pnames = get("propertyNames");
                for (k, v) in obj {
                    let base = ip.len();
                    ip.push('/');
                    ip.push_str(&esc(k));
                    let mut matched = false;
                    if let Some(ps) = props {
                        if let Some((_, sch)) = ps.iter().find(|(pk, _)| pk == k) {
                            matched = true;
                            let n0 = errs.len();
                            sub(sch, v, ip, format!("properties/{}", esc(k)), errs);
                            if fast && errs.len() > n0 { ip.truncate(base); return; }
                        }
                    }
                    if let Some(pp) = pprops {
                        for (pat, sch) in pp {
                            if self.regexes.get(pat.as_str()).and_then(|r| r.is_match(k).ok()) == Some(true) {
                                matched = true;
                                let n0 = errs.len();
                                sub(sch, v, ip, format!("patternProperties/{}", esc(pat)), errs);
                                if fast && errs.len() > n0 { ip.truncate(base); return; }
                            }
                        }
                    }
                    if !matched {
                        if let Some(a) = addl {
                            let n0 = errs.len();
                            sub(a, v, ip, "additionalProperties".into(), errs);
                            if fast && errs.len() > n0 { ip.truncate(base); return; }
                        }
                    }
                    ip.truncate(base);
                    if let Some(pn) = pnames {
                        let name = LightValue::Str(k.clone());
                        let n0 = errs.len();
                        sub(pn, &name, ip, "propertyNames".into(), errs);
                        if fast && errs.len() > n0 { return; }
                    }
                }
            }
            _ => {}
        }
    }
}

fn multiple_of(x: f64, m: f64) -> bool {
    if x.fract() == 0.0 && m.fract() == 0.0 && x.abs() < 9.0e15 && m < 9.0e15 {
        return (x as i64) % (m as i64) == 0;
    }
    let q = x / m;
    if !q.is_finite() {
        return false;
    }
    (q - q.round()).abs() <= 1e-9 * q.abs().max(1.0)
}
