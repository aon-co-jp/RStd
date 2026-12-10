//! `#[derive(Error)]` compatible with thiserror 2.x, written with only the
//! compiler's built-in `proc_macro` crate (no syn, quote or proc-macro2).
//!
//! Supported: `#[error("...")]` with `{0}`, `{field}`, format specs and
//! extra arguments (`.0`, `.field`, `name = expr`); `#[error(transparent)]`;
//! `#[from]` (generates `From`), `#[source]`, a field named `source`
//! (sources may be `Option<_>` or `Box<dyn Error + ...>`); `Path`/`PathBuf`
//! fields shown with `.display()` in `{}`; structs and enums, with generics.
//! Not supported: `#[backtrace]` / `Backtrace` fields, `#[error(fmt = ...)]`.

extern crate proc_macro;

use proc_macro::{Delimiter, Group, Spacing, TokenStream, TokenTree};

#[proc_macro_derive(Error, attributes(error, from, source, backtrace))]
pub fn derive_error(input: TokenStream) -> TokenStream {
    match expand(input) {
        Ok(s) => s.parse().expect("rstd-thiserror generated invalid code"),
        Err(msg) => format!("::core::compile_error!({:?});", msg).parse().unwrap(),
    }
}

// ---------------------------------------------------------------- parsing

#[derive(Default, Clone)]
struct Attrs {
    error: Option<Vec<TokenTree>>, // contents of #[error(...)]
    from: bool,
    source: bool,
}

struct Field {
    name: Option<String>, // None for tuple fields
    ty: String,
    attrs: Attrs,
}

enum Shape {
    Unit,
    Tuple(Vec<Field>),
    Named(Vec<Field>),
}

struct Variant {
    name: Option<String>, // None for a struct
    attrs: Attrs,
    shape: Shape,
}

fn tt_str(ts: &[TokenTree]) -> String {
    let mut out = String::new();
    for (i, t) in ts.iter().enumerate() {
        out.push_str(&t.to_string());
        let joint = matches!(t, TokenTree::Punct(p) if p.spacing() == Spacing::Joint);
        if !joint && i + 1 < ts.len() {
            out.push(' ');
        }
    }
    out
}

/// Consume leading `#[...]` attributes and return the relevant ones.
fn take_attrs(toks: &[TokenTree], i: &mut usize) -> Result<Attrs, String> {
    let mut a = Attrs::default();
    while *i + 1 < toks.len() {
        match (&toks[*i], &toks[*i + 1]) {
            (TokenTree::Punct(p), TokenTree::Group(g)) if p.as_char() == '#' && g.delimiter() == Delimiter::Bracket => {
                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                if let Some(TokenTree::Ident(id)) = inner.first() {
                    match id.to_string().as_str() {
                        "error" => match inner.get(1) {
                            Some(TokenTree::Group(args)) if args.delimiter() == Delimiter::Parenthesis => {
                                a.error = Some(args.stream().into_iter().collect());
                            }
                            _ => return Err("expected #[error(...)]".into()),
                        },
                        "from" => a.from = true,
                        "source" => a.source = true,
                        "backtrace" => return Err("rstd-thiserror: #[backtrace] is not supported".into()),
                        _ => {}
                    }
                }
                *i += 2;
            }
            _ => break,
        }
    }
    Ok(a)
}

fn skip_vis(toks: &[TokenTree], i: &mut usize) {
    if let Some(TokenTree::Ident(id)) = toks.get(*i) {
        if id.to_string() == "pub" {
            *i += 1;
            if let Some(TokenTree::Group(g)) = toks.get(*i) {
                if g.delimiter() == Delimiter::Parenthesis {
                    *i += 1;
                }
            }
        }
    }
}

/// Split on top-level commas, tracking `<...>` depth.
fn split_commas(toks: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    let mut out = vec![Vec::new()];
    let mut depth = 0i32;
    for t in toks {
        if let TokenTree::Punct(p) = t {
            match p.as_char() {
                '<' => depth += 1,
                '>' if !prev_is_dash(out.last().unwrap()) => depth -= 1,
                ',' if depth == 0 => {
                    out.push(Vec::new());
                    continue;
                }
                _ => {}
            }
        }
        out.last_mut().unwrap().push(t.clone());
    }
    if out.last().map_or(false, |v| v.is_empty()) {
        out.pop();
    }
    out
}

fn prev_is_dash(v: &[TokenTree]) -> bool {
    matches!(v.last(), Some(TokenTree::Punct(p)) if p.as_char() == '-')
}

fn parse_fields(g: &Group) -> Result<Shape, String> {
    let toks: Vec<TokenTree> = g.stream().into_iter().collect();
    let parts = split_commas(&toks);
    let mut fields = Vec::new();
    let named = g.delimiter() == Delimiter::Brace;
    for p in parts {
        let mut i = 0;
        let attrs = take_attrs(&p, &mut i)?;
        skip_vis(&p, &mut i);
        let name = if named {
            let n = match p.get(i) {
                Some(TokenTree::Ident(id)) => id.to_string(),
                _ => return Err("expected field name".into()),
            };
            i += 2; // name and ':'
            Some(n)
        } else {
            None
        };
        fields.push(Field { name, ty: tt_str(&p[i..]), attrs });
    }
    Ok(if named { Shape::Named(fields) } else { Shape::Tuple(fields) })
}

struct Input {
    name: String,
    is_enum: bool,
    impl_generics: String,
    ty_generics: String,
    where_clause: String,
    top_attrs: Attrs,
    variants: Vec<Variant>,
}

fn parse(input: TokenStream) -> Result<Input, String> {
    let toks: Vec<TokenTree> = input.into_iter().collect();
    let mut i = 0;
    let top_attrs = take_attrs(&toks, &mut i)?;
    skip_vis(&toks, &mut i);
    let kw = match toks.get(i) {
        Some(TokenTree::Ident(id)) => id.to_string(),
        _ => return Err("expected struct or enum".into()),
    };
    if kw != "struct" && kw != "enum" {
        return Err("#[derive(Error)] supports structs and enums only".into());
    }
    i += 1;
    let name = toks[i].to_string();
    i += 1;

    // Generics.
    let mut impl_generics = String::new();
    let mut ty_generics = String::new();
    if matches!(toks.get(i), Some(TokenTree::Punct(p)) if p.as_char() == '<') {
        let start = i + 1;
        let mut depth = 1;
        i += 1;
        while depth > 0 {
            if let TokenTree::Punct(p) = &toks[i] {
                match p.as_char() {
                    '<' => depth += 1,
                    '>' if !(i > 0 && matches!(&toks[i - 1], TokenTree::Punct(q) if q.as_char() == '-')) => depth -= 1,
                    _ => {}
                }
            }
            i += 1;
        }
        let params = &toks[start..i - 1];
        impl_generics = format!("<{}>", tt_str(params));
        let names: Vec<String> = split_commas(params)
            .iter()
            .map(|p| {
                let mut j = 0;
                let mut lifetime = false;
                if matches!(p.first(), Some(TokenTree::Punct(q)) if q.as_char() == '\'') {
                    lifetime = true;
                    j = 1;
                } else if matches!(p.first(), Some(TokenTree::Ident(id)) if id.to_string() == "const") {
                    j = 1;
                }
                let id = p.get(j).map(|t| t.to_string()).unwrap_or_default();
                if lifetime { format!("'{id}") } else { id }
            })
            .collect();
        ty_generics = format!("<{}>", names.join(", "));
    }

    // Body and where clause.
    let mut where_toks = Vec::new();
    let mut body = None;
    while i < toks.len() {
        match &toks[i] {
            TokenTree::Group(g) if g.delimiter() == Delimiter::Brace || g.delimiter() == Delimiter::Parenthesis => {
                if body.is_none() {
                    body = Some(g.clone());
                } else {
                    where_toks.push(toks[i].clone());
                }
            }
            TokenTree::Punct(p) if p.as_char() == ';' => {}
            t => where_toks.push(t.clone()),
        }
        i += 1;
    }
    let where_clause = tt_str(&where_toks);

    let mut variants = Vec::new();
    if kw == "struct" {
        let shape = match &body {
            None => Shape::Unit,
            Some(g) => parse_fields(g)?,
        };
        variants.push(Variant { name: None, attrs: top_attrs.clone(), shape });
    } else {
        let g = body.ok_or("enum without body")?;
        let vt: Vec<TokenTree> = g.stream().into_iter().collect();
        for p in split_commas(&vt) {
            let mut j = 0;
            let attrs = take_attrs(&p, &mut j)?;
            let vname = p.get(j).ok_or("expected variant")?.to_string();
            j += 1;
            let shape = match p.get(j) {
                Some(TokenTree::Group(g)) => parse_fields(g)?,
                _ => Shape::Unit,
            };
            variants.push(Variant { name: Some(vname), attrs, shape });
        }
    }
    Ok(Input { name, is_enum: kw == "enum", impl_generics, ty_generics, where_clause, top_attrs, variants })
}

// ---------------------------------------------------------------- codegen

fn binding(f: &Field, idx: usize) -> String {
    match &f.name {
        Some(n) => n.clone(),
        None => format!("_{idx}"),
    }
}

fn fields_of(s: &Shape) -> &[Field] {
    match s {
        Shape::Unit => &[],
        Shape::Tuple(f) | Shape::Named(f) => f,
    }
}

fn pattern(path: &str, s: &Shape) -> String {
    match s {
        Shape::Unit => path.to_string(),
        Shape::Tuple(f) => format!("{path}({})", (0..f.len()).map(|i| format!("_{i}")).collect::<Vec<_>>().join(", ")),
        Shape::Named(f) => format!("{path} {{ {} }}", f.iter().map(|x| x.name.clone().unwrap()).collect::<Vec<_>>().join(", ")),
    }
}

fn is_path_type(ty: &str) -> bool {
    let t = ty.replace(' ', "");
    let t = t.trim_start_matches('&');
    let t = t.trim_start_matches("'static").trim_start_matches("mut");
    matches!(t, "Path" | "PathBuf" | "std::path::Path" | "std::path::PathBuf" | "::std::path::Path" | "::std::path::PathBuf")
}

/// Rewrite `{0}` -> `{_0}` and plain `{field}` of Path types to a display
/// shadow. Returns the new literal and the `let` lines to emit.
fn rewrite_fmt(lit: &str, fields: &[Field]) -> (String, Vec<String>) {
    let mut out = String::new();
    let mut lets = Vec::new();
    let chars: Vec<char> = lit.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '{' && chars.get(i + 1) == Some(&'{') {
            out.push_str("{{");
            i += 2;
            continue;
        }
        if c == '{' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != '}' {
                j += 1;
            }
            let inner: String = chars[i + 1..j].iter().collect();
            let (arg, spec) = match inner.find(':') {
                Some(k) => (inner[..k].to_string(), inner[k..].to_string()),
                None => (inner.clone(), String::new()),
            };
            let field = if !arg.is_empty() && arg.chars().all(|c| c.is_ascii_digit()) {
                let n: usize = arg.parse().unwrap();
                fields.get(n).filter(|f| f.name.is_none()).map(|f| (format!("_{n}"), f))
            } else {
                fields.iter().find(|f| f.name.as_deref() == Some(arg.as_str())).map(|f| (arg.clone(), f))
            };
            let new_arg = match field {
                Some((b, f)) if spec.is_empty() && is_path_type(&f.ty) => {
                    let shadow = format!("__display_{}", b.trim_start_matches('_'));
                    let l = format!("let {shadow} = {b}.display();");
                    if !lets.contains(&l) {
                        lets.push(l);
                    }
                    shadow
                }
                Some((b, _)) => b,
                None => arg,
            };
            out.push('{');
            out.push_str(&new_arg);
            out.push_str(&spec);
            out.push('}');
            i = j + 1;
            continue;
        }
        if c == '}' && chars.get(i + 1) == Some(&'}') {
            out.push_str("}}");
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }
    (out, lets)
}

/// `.0` / `.field` at the start of an extra argument becomes the binding.
fn rewrite_args(toks: &[TokenTree]) -> String {
    let mut out = String::new();
    let mut at_start = true;
    let mut i = 0;
    while i < toks.len() {
        let t = &toks[i];
        if at_start {
            if let TokenTree::Punct(p) = t {
                if p.as_char() == '.' {
                    if let Some(next) = toks.get(i + 1) {
                        let s = next.to_string();
                        let b = if s.chars().all(|c| c.is_ascii_digit()) { format!("_{s}") } else { s };
                        out.push_str(&b);
                        i += 2;
                        at_start = false;
                        continue;
                    }
                }
            }
        }
        at_start = matches!(t, TokenTree::Punct(p) if (p.as_char() == ',' || (p.as_char() == '=' && p.spacing() == Spacing::Alone)));
        out.push_str(&t.to_string());
        let joint = matches!(t, TokenTree::Punct(p) if p.spacing() == Spacing::Joint);
        if !joint {
            out.push(' ');
        }
        i += 1;
    }
    out
}

fn is_transparent(a: &Attrs) -> bool {
    matches!(a.error.as_deref(), Some([TokenTree::Ident(id)]) if id.to_string() == "transparent")
}

fn source_field(v: &Variant) -> Option<(usize, &Field)> {
    let f = fields_of(&v.shape);
    f.iter().enumerate().find(|(_, x)| x.attrs.source || x.attrs.from).or_else(|| f.iter().enumerate().find(|(_, x)| x.name.as_deref() == Some("source")))
}

fn is_option(ty: &str) -> bool {
    let t = ty.replace(' ', "");
    t.starts_with("Option<") || t.starts_with("std::option::Option<") || t.starts_with("::std::option::Option<") || t.starts_with("core::option::Option<")
}

fn expand(input: TokenStream) -> Result<String, String> {
    let inp = parse(input)?;
    let name = &inp.name;
    let (ig, tg, wc) = (&inp.impl_generics, &inp.ty_generics, &inp.where_clause);

    let mut display_arms = String::new();
    let mut source_arms = String::new();
    let mut from_impls = String::new();

    for v in &inp.variants {
        let path = match &v.name {
            Some(n) => format!("{name}::{n}"),
            None => name.clone(),
        };
        let pat = pattern(&path, &v.shape);
        let fields = fields_of(&v.shape);
        let attrs = if v.attrs.error.is_some() { &v.attrs } else { &inp.top_attrs };

        // Display.
        if is_transparent(attrs) {
            if fields.len() != 1 {
                return Err("#[error(transparent)] requires exactly one field".into());
            }
            let b = binding(&fields[0], 0);
            display_arms.push_str(&format!("{pat} => ::core::fmt::Display::fmt({b}, __f),\n"));
            source_arms.push_str(&format!("{pat} => {{ use ::std::error::Error as _; {b}.source() }}\n"));
        } else {
            let e = attrs.error.as_ref().ok_or_else(|| format!("missing #[error(\"...\")] on {}", v.name.as_deref().unwrap_or(name)))?;
            let lit = match e.first() {
                Some(TokenTree::Literal(l)) => l.to_string(),
                _ => return Err("#[error(...)] needs a string literal or `transparent`".into()),
            };
            let (lit, lets) = rewrite_fmt(&lit, fields);
            let rest = if e.len() > 1 { rewrite_args(&e[1..]) } else { String::new() };
            display_arms.push_str(&format!(
                "#[allow(unused_variables)] {pat} => {{ {} ::core::write!(__f, {lit} {rest}) }}\n",
                lets.join(" ")
            ));

            // Source.
            match source_field(v) {
                Some((i, f)) => {
                    let b = binding(f, i);
                    if is_option(&f.ty) {
                        source_arms.push_str(&format!(
                            "#[allow(unused_variables)] {pat} => {b}.as_ref().map(|__s| __s.__as_dyn_error()),\n"
                        ));
                    } else {
                        source_arms.push_str(&format!(
                            "#[allow(unused_variables)] {pat} => ::core::option::Option::Some({b}.__as_dyn_error()),\n"
                        ));
                    }
                }
                None => source_arms.push_str(&format!("#[allow(unused_variables)] {pat} => ::core::option::Option::None,\n")),
            }
        }

        // From.
        if let Some((i, f)) = fields.iter().enumerate().find(|(_, f)| f.attrs.from) {
            if fields.len() != 1 {
                return Err("#[from] must be the only field of its variant".into());
            }
            let ctor = match &f.name {
                Some(n) => format!("{path} {{ {n}: __source }}"),
                None => format!("{path}(__source)"),
            };
            let _ = i;
            from_impls.push_str(&format!(
                "impl {ig} ::core::convert::From<{ty}> for {name} {tg} {wc} {{ fn from(__source: {ty}) -> Self {{ {ctor} }} }}\n",
                ty = f.ty
            ));
        }
    }

    let _ = inp.is_enum;
    Ok(format!(
        r#"
const _: () = {{
    trait __AsDynError {{
        fn __as_dyn_error(&self) -> &(dyn ::std::error::Error + 'static);
    }}
    impl<__T: ::std::error::Error + 'static> __AsDynError for __T {{
        fn __as_dyn_error(&self) -> &(dyn ::std::error::Error + 'static) {{ self }}
    }}
    impl __AsDynError for dyn ::std::error::Error + 'static {{
        fn __as_dyn_error(&self) -> &(dyn ::std::error::Error + 'static) {{ self }}
    }}
    impl __AsDynError for dyn ::std::error::Error + ::core::marker::Send + 'static {{
        fn __as_dyn_error(&self) -> &(dyn ::std::error::Error + 'static) {{ self }}
    }}
    impl __AsDynError for dyn ::std::error::Error + ::core::marker::Send + ::core::marker::Sync + 'static {{
        fn __as_dyn_error(&self) -> &(dyn ::std::error::Error + 'static) {{ self }}
    }}
    impl __AsDynError for dyn ::std::error::Error + ::core::marker::Sync + 'static {{
        fn __as_dyn_error(&self) -> &(dyn ::std::error::Error + 'static) {{ self }}
    }}

    impl {ig} ::core::fmt::Display for {name} {tg} {wc} {{
        fn fmt(&self, __f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {{
            #[allow(unused_variables, unreachable_patterns)]
            match self {{
                {display_arms}
            }}
        }}
    }}

    impl {ig} ::std::error::Error for {name} {tg} {wc} {{
        fn source(&self) -> ::core::option::Option<&(dyn ::std::error::Error + 'static)> {{
            #[allow(unused_variables, unreachable_patterns)]
            match self {{
                {source_arms}
            }}
        }}
    }}

    {from_impls}
}};
"#
    ))
}
