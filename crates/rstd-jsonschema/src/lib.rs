//! # rstd-jsonschema
//!
//! **日本語**: 外部依存なしの JSON Schema 検証器。JSON の値は RJSON の `LightValue`
//! (依存ゼロ)を使う。Draft 2020-12 と Draft 7 に対応し、エラーごとにインスタンス側と
//! スキーマ側の位置(JSON Pointer)を返す。`$id` による基底 URI、`$anchor`、
//! `$dynamicRef`、`unevaluated*`、登録した外部スキーマへの `$ref` を扱う。
//! 再帰の深さには上限がある。`format` は注釈として扱い、検査しない。
//!
//! **English**: Dependency-free JSON Schema validator over RJSON's `LightValue`.
//! Draft 2020-12 and Draft 7; every error carries JSON Pointers into the instance
//! and the schema. Handles `$id` base URIs, `$anchor`, `$dynamicRef`,
//! `unevaluated*` and `$ref` into schemas you register. Recursion depth is
//! bounded. `format` is treated as an annotation and not asserted.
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

pub mod bignum;
pub mod formats;
pub mod regex;

use regex::Regex;
pub use rjson::{parse_light, LightValue};
use std::collections::{HashMap, HashSet};
use std::fmt;

/// 対応する仕様の版。 / Supported drafts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Draft {
    Draft7,
    /// 2019-09: 配列形の `items` と `additionalItems`。`$recursiveRef` は非対応(読み込み時にエラー)。
    Draft201909,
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

/// `$id` が無い根の基底 URI。 / Base URI for a root without `$id`.
const DEFAULT_BASE: &str = "https://rstd.invalid/root.json";

#[derive(Debug, Clone)]
struct Target {
    doc: usize,
    ptr: String,
    /// 参照先を含む資源の URI(動的スコープ用)。
    res: String,
}

/// 検証器。読み込み時に `$id`・`$anchor` を索引し、すべての `$ref` と正規表現を確かめる。
pub struct Validator {
    /// 根の番地を固定するため Box に入れる(`$ref` の索引が番地を鍵にする)。
    #[allow(clippy::vec_box)]
    docs: Vec<Box<LightValue>>,
    draft: Draft,
    max_depth: usize,
    regexes: HashMap<String, Regex>,
    /// `$ref` を持つスキーマ(アドレス)→ 解決先
    refs: HashMap<usize, Target>,
    /// `$dynamicRef` を持つスキーマ → (静的な解決先, 動的に探すアンカー名)
    dynrefs: HashMap<usize, (Target, Option<String>)>,
    /// `$id` を持つスキーマ → その資源の URI
    node_res: HashMap<usize, String>,
    /// `資源URI#名前` → `$dynamicAnchor` の位置
    dyn_anchors: HashMap<String, Target>,
    /// 登録した外部スキーマ内の解決できない参照(使われた時にエラー)
    broken: HashMap<usize, String>,
    /// `$schema` で版が変わる資源の根
    node_draft: HashMap<usize, Draft>,
    /// メタスキーマの `$vocabulary` に validation が無い
    no_validation: bool,
    /// `format` を検査する(既定は注釈のみ)
    assert_formats: bool,
    /// スキーマ内の数値の原文(番地 → 文字列)。f64 を超える数の比較に使う。
    raw: HashMap<usize, String>,
}

/// 1 回で検証して真偽だけ返す。 / One-shot boolean check.
pub fn is_valid(schema: &LightValue, instance: &LightValue) -> Result<bool, SchemaError> {
    Ok(Validator::new(schema)?.is_valid(instance))
}

fn esc(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

fn addr(v: &LightValue) -> usize {
    v as *const LightValue as usize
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

fn draft_of_uri(s: &str) -> Option<Draft> {
    if s.contains("draft-07") || s.contains("draft-06") || s.contains("draft-04") {
        Some(Draft::Draft7)
    } else if s.contains("draft/2019-09/") {
        Some(Draft::Draft201909)
    } else if s.contains("draft/2020-12/") {
        Some(Draft::Draft202012)
    } else {
        None
    }
}

fn detect_draft(schema: &LightValue) -> Draft {
    schema.get("$schema").and_then(|s| s.as_str()).and_then(draft_of_uri).unwrap_or(Draft::Draft202012)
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

/// 復号済みの JSON Pointer(`/a/b`、空は自身)をたどる。
fn walk_pointer<'a>(root: &'a LightValue, ptr: &str) -> Option<&'a LightValue> {
    if ptr.is_empty() {
        return Some(root);
    }
    let mut cur = root;
    for tok in ptr.strip_prefix('/')?.split('/') {
        let tok = tok.replace("~1", "/").replace("~0", "~");
        cur = match cur {
            LightValue::Object(_) => cur.get(&tok)?,
            LightValue::Array(a) => a.get(tok.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn split_frag(u: &str) -> (&str, &str) {
    match u.find('#') {
        Some(i) => (&u[..i], &u[i + 1..]),
        None => (u, ""),
    }
}

fn has_scheme(r: &str) -> bool {
    match r.find(':') {
        Some(i) => {
            let s = &r[..i];
            !s.is_empty()
                && s.chars().next().unwrap().is_ascii_alphabetic()
                && s.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        }
        None => false,
    }
}

fn remove_dots(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let segs: Vec<&str> = path.split('/').collect();
    for (i, s) in segs.iter().enumerate() {
        match *s {
            "." => {
                if i == segs.len() - 1 {
                    out.push("");
                }
            }
            ".." => {
                if out.len() > 1 {
                    out.pop();
                }
                if i == segs.len() - 1 {
                    out.push("");
                }
            }
            s => out.push(s),
        }
    }
    out.join("/")
}

/// RFC 3986 の参照解決(必要な部分だけ)。 / Minimal RFC 3986 reference resolution.
fn resolve_uri(base: &str, r: &str) -> String {
    if has_scheme(r) {
        return r.to_string();
    }
    let (base_nf, _) = split_frag(base);
    if r.is_empty() {
        return base_nf.to_string();
    }
    if r.starts_with('#') {
        return format!("{base_nf}{r}");
    }
    let scheme_end = base_nf.find(':').map(|i| i + 1).unwrap_or(0);
    let scheme = &base_nf[..scheme_end];
    let rest = &base_nf[scheme_end..];
    if let Some(stripped) = r.strip_prefix("//") {
        return format!("{scheme}//{stripped}");
    }
    let (authority, path) = if let Some(a) = rest.strip_prefix("//") {
        match a.find('/') {
            Some(i) => (format!("//{}", &a[..i]), a[i..].to_string()),
            None => (format!("//{a}"), String::new()),
        }
    } else {
        (String::new(), rest.to_string())
    };
    let path = path.split('?').next().unwrap_or("").to_string();
    if r.starts_with('?') {
        return format!("{scheme}{authority}{path}{r}");
    }
    let (rpath, tail) = match r.find(['?', '#']) {
        Some(i) => (&r[..i], &r[i..]),
        None => (r, ""),
    };
    let merged = if rpath.starts_with('/') {
        rpath.to_string()
    } else if !authority.is_empty() && path.is_empty() {
        format!("/{rpath}")
    } else {
        match path.rfind('/') {
            Some(i) => format!("{}{rpath}", &path[..=i]),
            None => rpath.to_string(),
        }
    };
    format!("{scheme}{authority}{}{tail}", remove_dots(&merged))
}

/// 下位スキーマを持つキーワード(この形の所だけを索引する)。
const SINGLE: &[&str] = &[
    "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames",
    "additionalItems", "unevaluatedItems", "unevaluatedProperties", "items",
];
const LIST: &[&str] = &["allOf", "anyOf", "oneOf", "prefixItems", "items"];
const MAP: &[&str] = &["properties", "patternProperties", "$defs", "definitions", "dependentSchemas", "dependencies"];

struct Indexer<'a> {
    node_draft: HashMap<usize, Draft>,
    res_draft: HashMap<String, Draft>,
    docs: &'a [Box<LightValue>],
    resources: HashMap<String, (usize, String)>,
    anchors: HashMap<String, (usize, String)>,
    dyn_anchors: HashMap<String, (usize, String)>,
    node_res: HashMap<usize, String>,
    /// (アドレス, doc, ptr, 基底, 資源URI, 参照文字列, 動的か)
    pending: Vec<(usize, usize, String, String, String, String, bool)>,
    visited: HashSet<usize>,
    patterns: Vec<(String, String)>,
    errs: Vec<SchemaError>,
}

impl<'a> Indexer<'a> {
    #[allow(clippy::too_many_arguments)]
    fn walk(&mut self, doc: usize, node: &'a LightValue, ptr: String, base: String, res: String, depth: usize, draft: Draft) {
        if depth > DEFAULT_MAX_DEPTH * 4 {
            self.errs.push(SchemaError { schema_path: ptr, message: "schema nested too deeply".into() });
            return;
        }
        if !matches!(node, LightValue::Object(_)) || !self.visited.insert(addr(node)) {
            return;
        }
        // 資源の根に `$schema` があれば、その版で解釈する(cross-draft)。
        let mut draft = draft;
        if depth == 0 || node.get("$id").is_some() {
            if let Some(d) = node.get("$schema").and_then(|v| v.as_str()).and_then(draft_of_uri) {
                if d != draft {
                    draft = d;
                    self.node_draft.insert(addr(node), d);
                }
            }
        }
        let d7 = draft == Draft::Draft7;
        if draft == Draft::Draft201909 && node.get("$recursiveRef").is_some() {
            self.errs.push(SchemaError { schema_path: format!("{ptr}/$recursiveRef"), message: "unsupported keyword '$recursiveRef' (2019-09)".into() });
        }
        let mut base = base;
        let mut res = res;
        let has_ref = node.get("$ref").is_some();
        if let Some(id) = node.get("$id").and_then(|v| v.as_str()).filter(|_| !(d7 && has_ref)) {
            if d7 && id.starts_with('#') {
                self.anchors.insert(format!("{}{id}", split_frag(&base).0), (doc, ptr.clone()));
            } else {
                let abs = resolve_uri(&base, id);
                let abs = split_frag(&abs).0.to_string();
                self.resources.insert(abs.clone(), (doc, ptr.clone()));
                self.node_res.insert(addr(node), abs.clone());
                self.res_draft.insert(abs.clone(), draft);
                base = abs.clone();
                res = abs;
            }
        }
        if !d7 {
            if let Some(a) = node.get("$anchor").and_then(|v| v.as_str()) {
                self.anchors.insert(format!("{base}#{a}"), (doc, ptr.clone()));
            }
            if let Some(a) = node.get("$dynamicAnchor").and_then(|v| v.as_str()) {
                self.anchors.insert(format!("{base}#{a}"), (doc, ptr.clone()));
                self.dyn_anchors.insert(format!("{base}#{a}"), (doc, ptr.clone()));
            }
        }
        if let Some(r) = node.get("$ref").and_then(|v| v.as_str()) {
            self.pending.push((addr(node), doc, format!("{ptr}/$ref"), base.clone(), res.clone(), r.to_string(), false));
        }
        if !d7 {
            if let Some(r) = node.get("$dynamicRef").and_then(|v| v.as_str()) {
                self.pending.push((addr(node), doc, format!("{ptr}/$dynamicRef"), base.clone(), res.clone(), r.to_string(), true));
            }
        }
        if d7 && has_ref {
            return; // Draft 7: $ref の兄弟は無視
        }
        if let Some(p) = node.get("pattern").and_then(|v| v.as_str()) {
            self.patterns.push((p.to_string(), format!("{ptr}/pattern")));
        }
        if let Some(pp) = node.get("patternProperties").and_then(|v| v.as_object()) {
            for (p, _) in pp {
                self.patterns.push((p.clone(), format!("{ptr}/patternProperties/{}", esc(p))));
            }
        }
        for kw in SINGLE {
            if let Some(s) = node.get(kw) {
                if !(matches!(s, LightValue::Array(_))) {
                    self.walk(doc, s, format!("{ptr}/{kw}"), base.clone(), res.clone(), depth + 1, draft);
                }
            }
        }
        for kw in LIST {
            if let Some(LightValue::Array(a)) = node.get(kw) {
                for (i, s) in a.iter().enumerate() {
                    self.walk(doc, s, format!("{ptr}/{kw}/{i}"), base.clone(), res.clone(), depth + 1, draft);
                }
            }
        }
        for kw in MAP {
            if let Some(LightValue::Object(m)) = node.get(kw) {
                for (k, s) in m {
                    self.walk(doc, s, format!("{ptr}/{kw}/{}", esc(k)), base.clone(), res.clone(), depth + 1, draft);
                }
            }
        }
    }

    fn lookup(&self, abs: &str) -> Option<(usize, String)> {
        let (d, f) = split_frag(abs);
        if f.is_empty() || f.starts_with('/') {
            let (doc, p) = self.resources.get(d)?;
            let f = pct_decode(f)?;
            let full = format!("{p}{f}");
            walk_pointer(&self.docs[*doc], &full)?;
            Some((*doc, full))
        } else {
            self.anchors.get(&format!("{d}#{}", pct_decode(f)?)).cloned()
        }
    }

    /// 解決先を含む資源 URI(ポインタの最長一致)。
    fn res_of(&self, doc: usize, ptr: &str) -> (String, String) {
        let mut best: Option<(&String, &String)> = None;
        for (u, (d, p)) in &self.resources {
            if *d == doc && (ptr == p || ptr.starts_with(&format!("{p}/"))) && best.map_or(true, |(_, bp)| p.len() > bp.len()) {
                best = Some((u, p));
            }
        }
        best.map(|(u, _)| (u.clone(), u.clone())).unwrap_or_default()
    }
}

/// 評価済みの注釈(unevaluated* 用)。
#[derive(Default, Clone)]
struct Ann {
    all_props: bool,
    props: HashSet<String>,
    all_items: bool,
    items: usize,
    item_set: HashSet<usize>,
}

impl Ann {
    fn merge(&mut self, o: Ann) {
        self.all_props |= o.all_props;
        self.props.extend(o.props);
        self.all_items |= o.all_items;
        self.items = self.items.max(o.items);
        self.item_set.extend(o.item_set);
    }
}

struct Ctx<'v> {
    errs: Vec<ValidationError>,
    /// 正規表現の手数切れなど、判定できなかった(`not` などで反転させてはいけない)
    hard: bool,
    fast: bool,
    scope: Vec<&'v str>,
    drafts: Vec<Draft>,
    /// インスタンスの数値の原文(JSON Pointer → 文字列)
    iraw: Option<std::rc::Rc<HashMap<String, String>>>,
}

impl Validator {
    /// スキーマを読み込む。`$schema` で版を判定(無ければ 2020-12)。
    pub fn new(schema: &LightValue) -> Result<Validator, SchemaError> {
        Self::with_resources(schema, detect_draft(schema), &[])
    }

    pub fn with_draft(schema: &LightValue, draft: Draft) -> Result<Validator, SchemaError> {
        Self::with_resources(schema, draft, &[])
    }

    /// 外部スキーマを URI 付きで登録して読み込む(ネットワークやファイルは読まない)。
    /// Load with extra schemas registered under URIs (nothing is fetched).
    pub fn with_resources(schema: &LightValue, draft: Draft, resources: &[(&str, &LightValue)]) -> Result<Validator, SchemaError> {
        let mut docs = vec![Box::new(schema.clone())];
        let mut bases = vec![DEFAULT_BASE.to_string()];
        for (u, s) in resources {
            docs.push(Box::new((*s).clone()));
            bases.push(split_frag(u).0.to_string());
        }
        let mut v = Validator {
            docs,
            draft,
            max_depth: DEFAULT_MAX_DEPTH,
            regexes: HashMap::new(),
            refs: HashMap::new(),
            dynrefs: HashMap::new(),
            node_res: HashMap::new(),
            dyn_anchors: HashMap::new(),
            broken: HashMap::new(),
            node_draft: HashMap::new(),
            no_validation: false,
            assert_formats: false,
            raw: HashMap::new(),
        };
        let mut ix = Indexer {
            node_draft: HashMap::new(),
            res_draft: HashMap::new(),
            docs: &v.docs,
            resources: HashMap::new(),
            anchors: HashMap::new(),
            dyn_anchors: HashMap::new(),
            node_res: HashMap::new(),
            pending: Vec::new(),
            visited: HashSet::new(),
            patterns: Vec::new(),
            errs: Vec::new(),
        };
        for (i, b) in bases.iter().enumerate() {
            ix.resources.insert(b.clone(), (i, String::new()));
        }
        for (i, b) in bases.iter().enumerate() {
            ix.res_draft.insert(b.clone(), draft);
            ix.walk(i, &v.docs[i], String::new(), b.clone(), b.clone(), 0, draft);
            ix.node_res.entry(addr(&v.docs[i])).or_insert_with(|| b.clone());
        }
        // 参照を解決する。参照先が未索引(未知のキーワードの中など)なら、そこも索引する。
        let mut refs = HashMap::new();
        let mut dynrefs = HashMap::new();
        let mut broken: HashMap<usize, String> = HashMap::new();
        let mut i = 0;
        while i < ix.pending.len() {
            let (a, from_doc, path, base, _res, r, dynamic) = ix.pending[i].clone();
            i += 1;
            let abs = resolve_uri(&base, &r);
            let Some((tdoc, tptr)) = ix.lookup(&abs) else {
                let message = format!("unresolvable reference '{r}' (resolved to '{abs}'; register external schemas with Validator::with_resources)");
                if from_doc == 0 {
                    ix.errs.push(SchemaError { schema_path: path, message });
                } else {
                    // 登録した外部スキーマの中の参照は、実際に使われた時だけエラーにする。
                    broken.insert(a, message);
                }
                continue;
            };
            let node = walk_pointer(&v.docs[tdoc], &tptr).unwrap();
            if !ix.visited.contains(&addr(node)) {
                let (b, rs) = ix.res_of(tdoc, &tptr);
                let d = ix.res_draft.get(&rs).copied().unwrap_or(draft);
                ix.walk(tdoc, node, tptr.clone(), b, rs, 1, d);
            }
            let (res, _) = ix.res_of(tdoc, &tptr);
            let t = Target { doc: tdoc, ptr: tptr, res };
            if dynamic {
                let frag = split_frag(&abs).1;
                let anchor = (!frag.is_empty() && !frag.starts_with('/')
                    && node.get("$dynamicAnchor").and_then(|x| x.as_str()) == Some(frag))
                    .then(|| frag.to_string());
                dynrefs.insert(a, (t, anchor));
            } else {
                refs.insert(a, t);
            }
        }
        let patterns = std::mem::take(&mut ix.patterns);
        let mut errs = std::mem::take(&mut ix.errs);
        let node_res = std::mem::take(&mut ix.node_res);
        let node_draft = std::mem::take(&mut ix.node_draft);
        // `$vocabulary`: 根の `$schema` が登録済みのメタスキーマなら、その語彙に従う。
        let mut no_validation = false;
        if let Some(ms) = v.docs[0].get("$schema").and_then(|x| x.as_str()) {
            if let Some((d, p)) = ix.lookup(split_frag(ms).0) {
                if let Some(LightValue::Object(voc)) = walk_pointer(&v.docs[d], &p).and_then(|m| m.get("$vocabulary")) {
                    const KNOWN: &[&str] = &["core", "applicator", "unevaluated", "validation", "meta-data", "format-annotation", "format-assertion", "format", "content"];
                    let known = |u: &str| {
                        (u.starts_with("https://json-schema.org/draft/2020-12/vocab/") || u.starts_with("https://json-schema.org/draft/2019-09/vocab/"))
                            && KNOWN.contains(&u.rsplit('/').next().unwrap_or(""))
                    };
                    for (u, req) in voc {
                        if req.as_bool() == Some(true) && !known(u) {
                            errs.push(SchemaError { schema_path: "/$schema".into(), message: format!("required vocabulary '{u}' is not supported") });
                        }
                    }
                    no_validation = !voc.iter().any(|(u, _)| u.ends_with("/vocab/validation"));
                    if voc.iter().any(|(u, _)| u.ends_with("/vocab/format-assertion")) {
                        v.assert_formats = true;
                    }
                }
            }
        }
        let dyn_anchors: HashMap<String, Target> = ix
            .dyn_anchors
            .iter()
            .map(|(k, (d, p))| (k.clone(), Target { doc: *d, ptr: p.clone(), res: String::new() }))
            .collect();
        drop(ix);
        v.refs = refs;
        v.dynrefs = dynrefs;
        v.node_res = node_res;
        v.dyn_anchors = dyn_anchors;
        v.broken = broken;
        v.node_draft = node_draft;
        v.no_validation = no_validation;
        for (p, path) in patterns {
            if v.regexes.contains_key(&p) {
                continue;
            }
            match Regex::new(&p) {
                Ok(r) => {
                    v.regexes.insert(p, r);
                }
                Err(e) => errs.push(SchemaError { schema_path: path, message: format!("pattern '{p}': {e}") }),
            }
        }
        match errs.into_iter().next() {
            Some(e) => Err(e),
            None => Ok(v),
        }
    }

    /// `format` を検査するかどうか(既定は false: 注釈として扱う)。
    /// Whether to assert `format` (default false: annotation only).
    pub fn assert_formats(mut self, on: bool) -> Self {
        self.assert_formats = on;
        self
    }

    /// 再帰の深さ上限を変える。 / Change the recursion depth limit.
    pub fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = depth;
        self
    }

    pub fn draft(&self) -> Draft {
        self.draft
    }

    fn node(&self, t: &Target) -> &LightValue {
        walk_pointer(&self.docs[t.doc], &t.ptr).expect("checked at load time")
    }

    pub fn is_valid(&self, instance: &LightValue) -> bool {
        let mut cx = Ctx { errs: Vec::new(), hard: false, fast: true, scope: Vec::new(), drafts: Vec::new(), iraw: None };
        self.check(&self.docs[0], instance, &mut String::new(), "", 0, &mut cx);
        cx.errs.is_empty()
    }

    /// スキーマの JSON 原文から数値の原文を拾い、f64 を超える数を 10 進で比べられるようにする。
    /// Keep the schema's original number texts so numbers beyond f64 compare exactly in decimal.
    pub fn with_raw_numbers(self, schema_text: &str) -> Self {
        match bignum::raw_numbers(schema_text) {
            Some(m) => self.with_raw_number_map(&m),
            None => self,
        }
    }

    /// 数値の原文の表(JSON Pointer → 文字列、`bignum::raw_numbers` の結果)を直接渡す。
    /// Pass a number-text map (JSON Pointer → text, as from `bignum::raw_numbers`).
    pub fn with_raw_number_map(mut self, m: &HashMap<String, String>) -> Self {
        for (ptr, raw) in m {
            if let Some(n) = walk_pointer(&self.docs[0], ptr) {
                self.raw.insert(addr(n), raw.clone());
            }
        }
        self
    }

    /// 解析済みのインスタンスを、数値の原文の表とともに検証する。
    /// Validate a parsed instance together with its number-text map.
    pub fn validate_with_raw(&self, inst: &LightValue, raw: HashMap<String, String>) -> Result<(), Vec<ValidationError>> {
        let mut cx = Ctx { errs: Vec::new(), hard: false, fast: false, scope: Vec::new(), drafts: Vec::new(), iraw: Some(std::rc::Rc::new(raw)) };
        self.check(&self.docs[0], inst, &mut String::new(), "", 0, &mut cx);
        if cx.errs.is_empty() { Ok(()) } else { Err(cx.errs) }
    }

    /// JSON 文字列からスキーマを読む(数値の原文も保つ)。 / Load a schema from JSON text, keeping number texts.
    pub fn from_json_str(schema_text: &str) -> Result<Validator, SchemaError> {
        let v = parse_light(schema_text).map_err(|e| SchemaError { schema_path: String::new(), message: format!("invalid JSON: {e}") })?;
        Ok(Validator::new(&v)?.with_raw_numbers(schema_text))
    }

    /// JSON 文字列のインスタンスを検証する(f64 を超える数も正確に比べる)。壊れた JSON はエラー1件。
    /// Validate JSON text, comparing big numbers exactly. Malformed JSON gives one error.
    pub fn validate_json_str(&self, text: &str) -> Result<(), Vec<ValidationError>> {
        let bad = |m: String| vec![ValidationError { instance_path: String::new(), schema_path: String::new(), message: m }];
        let inst = parse_light(text).map_err(|e| bad(format!("invalid JSON: {e}")))?;
        let raw = bignum::raw_numbers(text).ok_or_else(|| bad("invalid JSON".into()))?;
        self.validate_with_raw(&inst, raw)
    }

    /// `validate_json_str` の成否だけ。 / Pass/fail of `validate_json_str`.
    pub fn is_valid_json_str(&self, text: &str) -> bool {
        self.validate_json_str(text).is_ok()
    }

    fn big(&self, cx: &Ctx) -> bool {
        !self.raw.is_empty() || cx.iraw.is_some()
    }

    /// 数値を 10 進で得る(スキーマの原文、インスタンスの原文、f64 の順)。
    fn dec(&self, v: &LightValue, ip: Option<&str>, cx: &Ctx) -> Option<bignum::Dec> {
        if let Some(r) = self.raw.get(&addr(v)) {
            return bignum::Dec::parse(r);
        }
        if let (Some(p), Some(m)) = (ip, cx.iraw.as_ref()) {
            if let Some(r) = m.get(p) {
                return bignum::Dec::parse(r);
            }
        }
        bignum::Dec::from_f64(v.as_f64()?)
    }

    /// 原文を考えた等価判定。 / Equality that honours original number texts.
    fn deq(&self, a: &LightValue, ap: Option<&str>, b: &LightValue, bp: Option<&str>, cx: &Ctx) -> bool {
        if !self.big(cx) {
            return json_eq(a, b);
        }
        let sub = |p: Option<&str>, k: &str| p.map(|p| format!("{p}/{}", k.replace('~', "~0").replace('/', "~1")));
        match (a, b) {
            (LightValue::Number(_), LightValue::Number(_)) => match (self.dec(a, ap, cx), self.dec(b, bp, cx)) {
                (Some(x), Some(y)) => x == y,
                _ => json_eq(a, b),
            },
            (LightValue::Array(x), LightValue::Array(y)) => {
                x.len() == y.len()
                    && x.iter().zip(y).enumerate().all(|(i, (p, q))| {
                        let k = i.to_string();
                        self.deq(p, sub(ap, &k).as_deref(), q, sub(bp, &k).as_deref(), cx)
                    })
            }
            (LightValue::Object(x), LightValue::Object(y)) => {
                x.len() == y.len()
                    && x.iter().all(|(k, p)| {
                        y.iter().find(|(k2, _)| k2 == k).is_some_and(|(_, q)| self.deq(p, sub(ap, k).as_deref(), q, sub(bp, k).as_deref(), cx))
                    })
            }
            _ => json_eq(a, b),
        }
    }

    /// すべてのエラーを集める。 / Collect every error.
    pub fn validate(&self, instance: &LightValue) -> Result<(), Vec<ValidationError>> {
        let mut cx = Ctx { errs: Vec::new(), hard: false, fast: false, scope: Vec::new(), drafts: Vec::new(), iraw: None };
        self.check(&self.docs[0], instance, &mut String::new(), "", 0, &mut cx);
        if cx.errs.is_empty() { Ok(()) } else { Err(cx.errs) }
    }

    /// 下位スキーマを試す(エラーは捨て、成否と注釈を返す)。
    fn try_sub<'v>(&'v self, s: &'v LightValue, inst: &LightValue, ip: &str, sp: &str, depth: usize, cx: &mut Ctx<'v>) -> (bool, Ann) {
        let mut sub = Ctx { errs: Vec::new(), hard: false, fast: true, scope: std::mem::take(&mut cx.scope), drafts: std::mem::take(&mut cx.drafts), iraw: cx.iraw.clone() };
        let ann = self.check(s, inst, &mut ip.to_string(), sp, depth, &mut sub);
        cx.scope = sub.scope;
        cx.drafts = sub.drafts;
        if sub.hard {
            // 判定不能は成否に関わらず外へ出す(他実装の #1715: `not` が反転して通してしまう誤り)。
            cx.hard = true;
            cx.errs.extend(sub.errs);
            return (false, Ann::default());
        }
        (sub.errs.is_empty(), ann)
    }

    fn check<'v>(&'v self, s: &'v LightValue, inst: &LightValue, ip: &mut String, sp: &str, depth: usize, cx: &mut Ctx<'v>) -> Ann {
        if depth > self.max_depth {
            cx.errs.push(ValidationError {
                instance_path: ip.clone(),
                schema_path: sp.to_string(),
                message: format!("recursion depth limit ({}) exceeded", self.max_depth),
            });
            return Ann::default();
        }
        match s {
            LightValue::Bool(true) => return Ann::default(),
            LightValue::Bool(false) => {
                cx.errs.push(ValidationError { instance_path: ip.clone(), schema_path: sp.to_string(), message: "false schema".into() });
                return Ann::default();
            }
            LightValue::Object(_) => {}
            _ => return Ann::default(),
        }
        let pushed = match self.node_res.get(&addr(s)) {
            Some(u) => {
                cx.scope.push(u.as_str());
                true
            }
            None => false,
        };
        let dpushed = match self.node_draft.get(&addr(s)) {
            Some(d) => {
                cx.drafts.push(*d);
                true
            }
            None => false,
        };
        let ann = self.check_obj(s, inst, ip, sp, depth, cx);
        if dpushed {
            cx.drafts.pop();
        }
        if pushed {
            cx.scope.pop();
        }
        ann
    }

    fn check_obj<'v>(&'v self, o: &'v LightValue, inst: &LightValue, ip: &mut String, sp: &str, depth: usize, cx: &mut Ctx<'v>) -> Ann {
        let mut ann = Ann::default();
        macro_rules! fail {
            ($kw:expr, $($m:tt)*) => {{
                cx.errs.push(ValidationError { instance_path: ip.clone(), schema_path: format!("{sp}/{}", $kw), message: format!($($m)*) });
                if cx.fast { return ann; }
            }};
        }
        macro_rules! apply {
            ($sch:expr, $inst:expr, $kw:expr) => {{
                let n0 = cx.errs.len();
                let a = self.check($sch, $inst, ip, &format!("{sp}/{}", $kw), depth + 1, cx);
                if cx.errs.len() > n0 {
                    if cx.fast { return ann; }
                    None
                } else {
                    Some(a)
                }
            }};
        }
        let get = |k: &str| o.get(k);
        let dr = cx.drafts.last().copied().unwrap_or(self.draft);
        let d7 = dr == Draft::Draft7;
        let tuple_items = d7 || dr == Draft::Draft201909;
        let val = !self.no_validation;
        if let Some(m) = self.broken.get(&addr(o)) {
            fail!("$ref", "{m}");
        }

        if let Some(t) = self.refs.get(&addr(o)) {
            let node = self.node(t);
            let push = cx.scope.last().copied() != Some(t.res.as_str()) && !t.res.is_empty();
            if push {
                cx.scope.push(t.res.as_str());
            }
            let r = apply!(node, inst, "$ref");
            if push {
                cx.scope.pop();
            }
            if let Some(a) = r {
                ann.merge(a);
            }
            if d7 {
                return ann;
            }
        }
        if let Some((t, anchor)) = self.dynrefs.get(&addr(o)) {
            let mut target = t;
            if let Some(name) = anchor {
                for u in cx.scope.iter() {
                    if let Some(d) = self.dyn_anchors.get(&format!("{u}#{name}")) {
                        target = d;
                        break;
                    }
                }
            }
            let node = self.node(target);
            if let Some(a) = apply!(node, inst, "$dynamicRef") {
                ann.merge(a);
            }
        }

        if let Some(t) = get("type").filter(|_| val) {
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
        if let Some(LightValue::Array(e)) = get("enum").filter(|_| val) {
            if !e.iter().any(|x| self.deq(x, None, inst, Some(ip.as_str()), cx)) {
                fail!("enum", "value is not one of the enum values");
            }
        }
        if let Some(c) = get("const").filter(|_| val) {
            if !self.deq(c, None, inst, Some(ip.as_str()), cx) {
                fail!("const", "value does not equal const {}", c.to_json());
            }
        }

        if let Some(LightValue::Array(all)) = get("allOf") {
            for (i, x) in all.iter().enumerate() {
                if let Some(a) = apply!(x, inst, format!("allOf/{i}")) {
                    ann.merge(a);
                }
            }
        }
        if let Some(LightValue::Array(any)) = get("anyOf") {
            let mut okc = 0;
            for (i, x) in any.iter().enumerate() {
                let (ok, a) = self.try_sub(x, inst, ip, &format!("{sp}/anyOf/{i}"), depth + 1, cx);
                if ok {
                    okc += 1;
                    ann.merge(a);
                }
            }
            if okc == 0 {
                fail!("anyOf", "value does not match any schema in anyOf");
            }
        }
        if let Some(LightValue::Array(one)) = get("oneOf") {
            let mut okc = 0;
            for (i, x) in one.iter().enumerate() {
                let (ok, a) = self.try_sub(x, inst, ip, &format!("{sp}/oneOf/{i}"), depth + 1, cx);
                if ok {
                    okc += 1;
                    ann.merge(a);
                }
            }
            if okc != 1 {
                fail!("oneOf", "value matches {okc} schemas in oneOf (expected exactly 1)");
            }
        }
        if let Some(not) = get("not") {
            if self.try_sub(not, inst, ip, &format!("{sp}/not"), depth + 1, cx).0 {
                fail!("not", "value must not match the 'not' schema");
            }
        }
        if let Some(cond) = get("if") {
            let (ok, a) = self.try_sub(cond, inst, ip, &format!("{sp}/if"), depth + 1, cx);
            if ok {
                ann.merge(a);
            }
            let branch = if ok { "then" } else { "else" };
            if let Some(b) = get(branch) {
                if let Some(a) = apply!(b, inst, branch) {
                    ann.merge(a);
                }
            }
        }

        if let (true, LightValue::Str(st), Some(f)) = (self.assert_formats, inst, get("format").and_then(|f| f.as_str())) {
            if formats::check(f, st) == Some(false) {
                fail!("format", "string is not a valid '{f}'");
            }
        }
        match inst {
            LightValue::Number(_) if val && self.big(cx) => {
                let xd = self.dec(inst, Some(ip.as_str()), cx);
                let cmp = |k: &str| -> Option<(std::cmp::Ordering, String)> {
                    let b = get(k)?;
                    b.as_f64()?;
                    let bd = self.dec(b, None, cx)?;
                    Some((xd.as_ref()?.cmp(&bd), b.to_json()))
                };
                use std::cmp::Ordering::*;
                let (lo, hi, xlo, xhi) = (cmp("minimum"), cmp("maximum"), cmp("exclusiveMinimum"), cmp("exclusiveMaximum"));
                if let Some((o, m)) = lo {
                    if o == Less { fail!("minimum", "value is less than minimum {m}"); }
                }
                if let Some((o, m)) = hi {
                    if o == Greater { fail!("maximum", "value is greater than maximum {m}"); }
                }
                if let Some((o, m)) = xlo {
                    if o != Greater { fail!("exclusiveMinimum", "value is not greater than {m}"); }
                }
                if let Some((o, m)) = xhi {
                    if o != Less { fail!("exclusiveMaximum", "value is not less than {m}"); }
                }
                if let Some(mv) = get("multipleOf").filter(|m| m.as_f64().is_some_and(|m| m > 0.0)) {
                    let exact = match (xd.as_ref(), self.dec(mv, None, cx)) {
                        (Some(x), Some(m)) => x.divisible_by(&m),
                        _ => None,
                    };
                    let ok = exact.unwrap_or_else(|| multiple_of(inst.as_f64().unwrap_or(0.0), mv.as_f64().unwrap_or(1.0)));
                    if !ok {
                        fail!("multipleOf", "value is not a multiple of {}", mv.to_json());
                    }
                }
            }
            LightValue::Number(x) if val => {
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
            LightValue::Str(st) if val => {
                let len = st.chars().count() as f64;
                if let Some(m) = get("minLength").and_then(|v| v.as_f64()) {
                    if len < m { fail!("minLength", "string shorter than {m} characters"); }
                }
                if let Some(m) = get("maxLength").and_then(|v| v.as_f64()) {
                    if len > m { fail!("maxLength", "string longer than {m} characters"); }
                }
                if d7 {
                    let enc = get("contentEncoding").and_then(|v| v.as_str());
                    let decoded: Option<Vec<u8>> = match enc {
                        Some(e) if e.eq_ignore_ascii_case("base64") => match base64_decode(st) {
                            Some(b) => Some(b),
                            None => {
                                fail!("contentEncoding", "string is not valid base64");
                                None
                            }
                        },
                        _ => Some(st.as_bytes().to_vec()),
                    };
                    if let (Some(b), Some(mt)) = (decoded, get("contentMediaType").and_then(|v| v.as_str())) {
                        if mt.eq_ignore_ascii_case("application/json")
                            && std::str::from_utf8(&b).ok().and_then(|t| parse_light(t).ok()).is_none()
                        {
                            fail!("contentMediaType", "content is not valid JSON");
                        }
                    }
                }
                if let Some(p) = get("pattern").and_then(|v| v.as_str()) {
                    match self.regexes.get(p).map(|r| r.is_match(st)) {
                        Some(Ok(true)) => {}
                        Some(Ok(false)) => fail!("pattern", "string does not match pattern '{p}'"),
                        Some(Err(e)) => {
                            cx.hard = true;
                            fail!("pattern", "pattern '{p}': {e}")
                        }
                        None => fail!("pattern", "pattern '{p}' was not compiled"),
                    }
                }
            }
            LightValue::Array(arr) => {
                let n = arr.len() as f64;
                if let Some(m) = get("minItems").filter(|_| val).and_then(|v| v.as_f64()) {
                    if n < m { fail!("minItems", "array has fewer than {m} items"); }
                }
                if let Some(m) = get("maxItems").filter(|_| val).and_then(|v| v.as_f64()) {
                    if n > m { fail!("maxItems", "array has more than {m} items"); }
                }
                if get("uniqueItems").filter(|_| val).and_then(|v| v.as_bool()) == Some(true) {
                    let dup = (0..arr.len()).any(|i| {
                        (i + 1..arr.len()).any(|j| self.deq(&arr[i], Some(&format!("{ip}/{i}")), &arr[j], Some(&format!("{ip}/{j}")), cx))
                    });
                    if dup { fail!("uniqueItems", "array items are not unique"); }
                }
                let (tuple, tuple_kw, rest, rest_kw) = if tuple_items {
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
                        let base = ip.len();
                        ip.push_str(&format!("/{i}"));
                        let n0 = cx.errs.len();
                        self.check(sch, it, ip, &format!("{sp}/{tuple_kw}/{i}"), depth + 1, cx);
                        ip.truncate(base);
                        if cx.fast && cx.errs.len() > n0 { return ann; }
                    }
                    ann.items = ann.items.max(t.len().min(arr.len()));
                }
                if let Some(r) = rest {
                    for (i, it) in arr.iter().enumerate().skip(skip) {
                        let base = ip.len();
                        ip.push_str(&format!("/{i}"));
                        let n0 = cx.errs.len();
                        self.check(r, it, ip, &format!("{sp}/{rest_kw}"), depth + 1, cx);
                        ip.truncate(base);
                        if cx.fast && cx.errs.len() > n0 { return ann; }
                    }
                    ann.all_items = true;
                }
                if let Some(c) = get("contains") {
                    let mut hits = 0usize;
                    for (i, it) in arr.iter().enumerate() {
                        if self.try_sub(c, it, &format!("{ip}/{i}"), &format!("{sp}/contains"), depth + 1, cx).0 {
                            hits += 1;
                            ann.item_set.insert(i);
                        }
                    }
                    let hits = hits as f64;
                    let minc = if d7 { 1.0 } else { get("minContains").and_then(|v| v.as_f64()).unwrap_or(1.0) };
                    if hits < minc { fail!("contains", "array contains {hits} matching items, fewer than {minc}"); }
                    if !d7 {
                        if let Some(m) = get("maxContains").and_then(|v| v.as_f64()) {
                            if hits > m { fail!("maxContains", "array contains more than {m} matching items"); }
                        }
                    }
                }
                if !d7 {
                    if let Some(u) = get("unevaluatedItems") {
                        if !ann.all_items {
                            for (i, it) in arr.iter().enumerate().skip(ann.items) {
                                if ann.item_set.contains(&i) {
                                    continue;
                                }
                                let base = ip.len();
                                ip.push_str(&format!("/{i}"));
                                let n0 = cx.errs.len();
                                self.check(u, it, ip, &format!("{sp}/unevaluatedItems"), depth + 1, cx);
                                ip.truncate(base);
                                if cx.fast && cx.errs.len() > n0 { return ann; }
                            }
                        }
                        ann.all_items = true;
                    }
                }
            }
            LightValue::Object(obj) => {
                let n = obj.len() as f64;
                if let Some(m) = get("minProperties").filter(|_| val).and_then(|v| v.as_f64()) {
                    if n < m { fail!("minProperties", "object has fewer than {m} properties"); }
                }
                if let Some(m) = get("maxProperties").filter(|_| val).and_then(|v| v.as_f64()) {
                    if n > m { fail!("maxProperties", "object has more than {m} properties"); }
                }
                let has = |name: &str| obj.iter().any(|(k, _)| k == name);
                if let Some(LightValue::Array(req)) = get("required").filter(|_| val) {
                    for r in req.iter().filter_map(|r| r.as_str()) {
                        if !has(r) {
                            fail!("required", "missing required property '{r}'");
                        }
                    }
                }
                // `dependencies`(Draft 7)は 2019-09 以降でも互換のため受け付ける。
                for deps_kw in ["dependencies", "dependentRequired"] {
                if deps_kw == "dependentRequired" && (d7 || !val) {
                    continue;
                }
                if let Some(LightValue::Object(deps)) = get(deps_kw) {
                    for (key, need) in deps {
                        if !has(key) {
                            continue;
                        }
                        match need {
                            LightValue::Array(names) => {
                                for r in names.iter().filter_map(|r| r.as_str()) {
                                    if !has(r) {
                                        fail!(deps_kw, "property '{key}' requires property '{r}'");
                                    }
                                }
                            }
                            sch if deps_kw == "dependencies" => {
                                apply!(sch, inst, format!("{deps_kw}/{}", esc(key)));
                            }
                            _ => {}
                        }
                    }
                }
                }
                if !d7 {
                    if let Some(LightValue::Object(deps)) = get("dependentSchemas") {
                        for (key, sch) in deps {
                            if has(key) {
                                if let Some(a) = apply!(sch, inst, format!("dependentSchemas/{}", esc(key))) {
                                    ann.merge(a);
                                }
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
                            ann.props.insert(k.clone());
                            let n0 = cx.errs.len();
                            self.check(sch, v, ip, &format!("{sp}/properties/{}", esc(k)), depth + 1, cx);
                            if cx.fast && cx.errs.len() > n0 { ip.truncate(base); return ann; }
                        }
                    }
                    if let Some(pp) = pprops {
                        for (pat, sch) in pp {
                            let hit = match self.regexes.get(pat.as_str()).map(|r| r.is_match(k)) {
                                Some(Ok(b)) => b,
                                Some(Err(e)) => {
                                    cx.hard = true;
                                    ip.truncate(base);
                                    fail!("patternProperties", "pattern '{pat}': {e}");
                                    false
                                }
                                None => false,
                            };
                            if hit {
                                matched = true;
                                ann.props.insert(k.clone());
                                let n0 = cx.errs.len();
                                self.check(sch, v, ip, &format!("{sp}/patternProperties/{}", esc(pat)), depth + 1, cx);
                                if cx.fast && cx.errs.len() > n0 { ip.truncate(base); return ann; }
                            }
                        }
                    }
                    if !matched {
                        if let Some(a) = addl {
                            ann.props.insert(k.clone());
                            let n0 = cx.errs.len();
                            self.check(a, v, ip, &format!("{sp}/additionalProperties"), depth + 1, cx);
                            if cx.fast && cx.errs.len() > n0 { ip.truncate(base); return ann; }
                        }
                    }
                    ip.truncate(base);
                    if let Some(pn) = pnames {
                        let name = LightValue::Str(k.clone());
                        apply!(pn, &name, "propertyNames");
                    }
                }
                if !d7 {
                    if let Some(u) = get("unevaluatedProperties") {
                        if !ann.all_props {
                            for (k, v) in obj {
                                if ann.props.contains(k) {
                                    continue;
                                }
                                let base = ip.len();
                                ip.push('/');
                                ip.push_str(&esc(k));
                                let n0 = cx.errs.len();
                                self.check(u, v, ip, &format!("{sp}/unevaluatedProperties"), depth + 1, cx);
                                ip.truncate(base);
                                if cx.fast && cx.errs.len() > n0 { return ann; }
                            }
                        }
                        ann.all_props = true;
                    }
                }
            }
            _ => {}
        }
        ann
    }
}

/// 標準の base64(パディング必須)を復号する。 / Decode standard padded base64.
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 4 != 0 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::new();
    for (ci, ch) in b.chunks(4).enumerate() {
        let last = ci == b.len() / 4 - 1;
        let pad = ch.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for &c in &ch[..4 - pad] {
            n = (n << 6) | val(c)?;
        }
        n <<= 6 * pad as u32;
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    Some(out)
}

fn multiple_of(x: f64, m: f64) -> bool {
    // 整数は、逆数が整数の除数(0.5 など)の倍数。割り算のあふれを避ける。
    if x.fract() == 0.0 && (1.0 / m).fract() == 0.0 && (1.0 / m).is_finite() {
        return true;
    }
    if x.fract() == 0.0 && m.fract() == 0.0 && x.abs() < 9.0e15 && m < 9.0e15 {
        return (x as i64) % (m as i64) == 0;
    }
    let q = x / m;
    if !q.is_finite() {
        return false;
    }
    // 割った結果の丸め誤差(数 ulp)だけを許す。 / Allow only a few ulps of rounding error.
    (q - q.round()).abs() <= q.abs() * 4.0 * f64::EPSILON
}
