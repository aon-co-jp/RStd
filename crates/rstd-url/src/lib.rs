//! Dependency-free WHATWG URL parser with an API compatible with the common
//! parts of the `url` crate. No function here recurses, so deeply nested
//! input (for example `blob:blob:blob:...`) cannot overflow the stack.

use std::cmp::Ordering;
use std::fmt;
use std::hash;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

pub mod form_urlencoded;
mod host;
mod percent;

pub use host::Host;
use percent::*;

/// Errors returned by [`Url::parse`] and the setters, with the same names and
/// messages as the `url` crate.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    EmptyHost,
    IdnaError,
    InvalidPort,
    InvalidIpv4Address,
    InvalidIpv6Address,
    InvalidDomainCharacter,
    RelativeUrlWithoutBase,
    RelativeUrlWithCannotBeABaseBase,
    SetHostOnCannotBeABaseUrl,
    Overflow,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ParseError::EmptyHost => "empty host",
            ParseError::IdnaError => "invalid international domain name",
            ParseError::InvalidPort => "invalid port number",
            ParseError::InvalidIpv4Address => "invalid IPv4 address",
            ParseError::InvalidIpv6Address => "invalid IPv6 address",
            ParseError::InvalidDomainCharacter => "invalid domain character",
            ParseError::RelativeUrlWithoutBase => "relative URL without a base",
            ParseError::RelativeUrlWithCannotBeABaseBase => {
                "relative URL with a cannot-be-a-base base"
            }
            ParseError::SetHostOnCannotBeABaseUrl => {
                "a cannot-be-a-base URL doesn't have a host to set"
            }
            ParseError::Overflow => "URLs more than 4 GB are not supported",
        })
    }
}

impl std::error::Error for ParseError {}

#[derive(Clone)]
enum PathRepr {
    Opaque(String),
    Segments(Vec<String>),
}

/// A parsed URL.
#[derive(Clone)]
pub struct Url {
    scheme: String,
    username: String,
    password: String,
    has_authority: bool,
    host: Option<Host<String>>,
    port: Option<u16>,
    path: PathRepr,
    query: Option<String>,
    fragment: Option<String>,
    // Cached serialization and byte offsets into it.
    ser: String,
    host_range: (usize, usize),
    path_range: (usize, usize),
}

pub(crate) fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    }
}

fn is_special(scheme: &str) -> bool {
    matches!(scheme, "http" | "https" | "ws" | "wss" | "ftp" | "file")
}

fn is_windows_drive_letter(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && (b[1] == b':' || b[1] == b'|')
}

fn is_normalized_drive_letter(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn starts_with_drive_letter(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && is_windows_drive_letter(&s[..2])
        && (b.len() == 2 || matches!(b[2], b'/' | b'\\' | b'?' | b'#'))
}

fn is_single_dot(s: &str) -> bool {
    s == "." || s.eq_ignore_ascii_case("%2e")
}

fn is_double_dot(s: &str) -> bool {
    matches!(s, "..")
        || s.eq_ignore_ascii_case(".%2e")
        || s.eq_ignore_ascii_case("%2e.")
        || s.eq_ignore_ascii_case("%2e%2e")
}

/// Splits `rest` into (path, query, fragment).
fn split_pqf(rest: &str) -> (&str, Option<&str>, Option<&str>) {
    let (before, frag) = match rest.find('#') {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    let (path, query) = match before.find('?') {
        Some(i) => (&before[..i], Some(&before[i + 1..])),
        None => (before, None),
    };
    (path, query, frag)
}

fn shorten(segs: &mut Vec<String>, is_file: bool) {
    if is_file && segs.len() == 1 && is_normalized_drive_letter(&segs[0]) {
        return;
    }
    segs.pop();
}

/// The WHATWG "path state", done with a loop over segments.
fn parse_path(segs: &mut Vec<String>, input: &str, special: bool, is_file: bool) {
    let is_sep = |c: char| c == '/' || (special && c == '\\');
    if input.is_empty() {
        if special {
            segs.push(String::new());
        }
        return;
    }
    let body = match input.chars().next() {
        Some(c) if is_sep(c) => &input[1..],
        _ => input,
    };
    let pieces: Vec<&str> = body.split(is_sep).collect();
    let n = pieces.len();
    for (i, raw) in pieces.into_iter().enumerate() {
        let last = i + 1 == n;
        let mut buf = String::new();
        encode_into(&mut buf, raw, path_set);
        if is_double_dot(&buf) {
            shorten(segs, is_file);
            if last {
                segs.push(String::new());
            }
        } else if is_single_dot(&buf) {
            if last {
                segs.push(String::new());
            }
        } else {
            if is_file && segs.is_empty() && is_windows_drive_letter(&buf) {
                buf.replace_range(1..2, ":");
            }
            segs.push(buf);
        }
    }
}

fn encode_query(q: &str, special: bool) -> String {
    let mut s = String::new();
    encode_into(&mut s, q, if special { special_query_set } else { query_set });
    s
}

fn encode_fragment(f: &str) -> String {
    let mut s = String::new();
    encode_into(&mut s, f, fragment_set);
    s
}

fn parse_port(s: &str, scheme: &str) -> Result<Option<u16>, ParseError> {
    if s.is_empty() {
        return Ok(None);
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidPort);
    }
    let mut v: u32 = 0;
    for b in s.bytes() {
        v = v * 10 + (b - b'0') as u32;
        if v > 65535 {
            return Err(ParseError::InvalidPort);
        }
    }
    let p = v as u16;
    Ok(if default_port(scheme) == Some(p) { None } else { Some(p) })
}

fn split_scheme(input: &str) -> Option<(String, &str)> {
    let b = input.as_bytes();
    if b.is_empty() || !b[0].is_ascii_alphabetic() {
        return None;
    }
    let mut i = 1;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'+' | b'-' | b'.')) {
        i += 1;
    }
    if i < b.len() && b[i] == b':' {
        Some((input[..i].to_ascii_lowercase(), &input[i + 1..]))
    } else {
        None
    }
}

fn preprocess(input: &str) -> String {
    input
        .trim_matches(|c: char| c <= ' ')
        .chars()
        .filter(|&c| c != '\t' && c != '\n' && c != '\r')
        .collect()
}

impl Url {
    fn empty(scheme: &str) -> Url {
        Url {
            scheme: scheme.to_string(),
            username: String::new(),
            password: String::new(),
            has_authority: false,
            host: None,
            port: None,
            path: PathRepr::Segments(Vec::new()),
            query: None,
            fragment: None,
            ser: String::new(),
            host_range: (0, 0),
            path_range: (0, 0),
        }
    }

    fn special(&self) -> bool {
        is_special(&self.scheme)
    }

    fn segs(&self) -> Vec<String> {
        match &self.path {
            PathRepr::Segments(v) => v.clone(),
            PathRepr::Opaque(_) => Vec::new(),
        }
    }

    fn copy_authority(&mut self, b: &Url) {
        self.username = b.username.clone();
        self.password = b.password.clone();
        self.has_authority = b.has_authority;
        self.host = b.host.clone();
        self.port = b.port;
    }

    fn rebuild(&mut self) {
        let mut s = String::with_capacity(self.ser.len().max(32));
        s.push_str(&self.scheme);
        s.push(':');
        if self.has_authority {
            s.push_str("//");
            if !self.username.is_empty() || !self.password.is_empty() {
                s.push_str(&self.username);
                if !self.password.is_empty() {
                    s.push(':');
                    s.push_str(&self.password);
                }
                s.push('@');
            }
            let hs = s.len();
            if let Some(h) = &self.host {
                s.push_str(&h.to_string());
            }
            self.host_range = (hs, s.len());
            if let Some(p) = self.port {
                s.push(':');
                s.push_str(&p.to_string());
            }
        } else {
            self.host_range = (s.len(), s.len());
            if let PathRepr::Segments(v) = &self.path {
                if v.len() > 1 && v[0].is_empty() {
                    s.push_str("/.");
                }
            }
        }
        let ps = s.len();
        match &self.path {
            PathRepr::Opaque(p) => s.push_str(p),
            PathRepr::Segments(v) => {
                for seg in v {
                    s.push('/');
                    s.push_str(seg);
                }
            }
        }
        self.path_range = (ps, s.len());
        if let Some(q) = &self.query {
            s.push('?');
            s.push_str(q);
        }
        if let Some(f) = &self.fragment {
            s.push('#');
            s.push_str(f);
        }
        self.ser = s;
    }

    fn finish(mut self) -> Result<Url, ParseError> {
        self.rebuild();
        if self.ser.len() > u32::MAX as usize {
            return Err(ParseError::Overflow);
        }
        Ok(self)
    }

    /// Parse an absolute URL.
    pub fn parse(input: &str) -> Result<Url, ParseError> {
        Url::parse_with_base(input, None)
    }

    /// Parse an absolute URL and append the given name/value pairs as an
    /// `application/x-www-form-urlencoded` query.
    pub fn parse_with_params<I, K, V>(input: &str, iter: I) -> Result<Url, ParseError>
    where
        I: IntoIterator,
        I::Item: std::borrow::Borrow<(K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut url = Url::parse(input)?;
        {
            let mut pairs = url.query_pairs_mut();
            for item in iter {
                let (k, v) = std::borrow::Borrow::<(K, V)>::borrow(&item);
                pairs.append_pair(k.as_ref(), v.as_ref());
            }
        }
        Ok(url)
    }

    /// Parse `input` relative to this URL.
    pub fn join(&self, input: &str) -> Result<Url, ParseError> {
        Url::parse_with_base(input, Some(self))
    }

    fn parse_with_base(input: &str, base: Option<&Url>) -> Result<Url, ParseError> {
        let input = preprocess(input);
        if let Some((scheme, rest)) = split_scheme(&input) {
            let mut url = Url::empty(&scheme);
            if scheme == "file" {
                let b = base.filter(|b| b.scheme == "file");
                return Url::parse_file(url, rest, b);
            }
            if is_special(&scheme) {
                if let Some(b) = base {
                    if b.scheme == scheme && !rest.starts_with(['/', '\\']) {
                        return Url::parse_relative(url, rest, b);
                    }
                }
                let rest = rest.trim_start_matches(['/', '\\']);
                return Url::parse_authority(url, rest);
            }
            if let Some(r) = rest.strip_prefix("//") {
                return Url::parse_authority(url, r);
            }
            if rest.starts_with('/') {
                return Url::parse_pqf(url, rest, Vec::new());
            }
            let (p, q, f) = split_pqf(rest);
            let mut op = String::new();
            encode_into(&mut op, p, c0_set);
            url.path = PathRepr::Opaque(op);
            url.query = q.map(|q| encode_query(q, false));
            url.fragment = f.map(encode_fragment);
            return url.finish();
        }
        let b = base.ok_or(ParseError::RelativeUrlWithoutBase)?;
        if let PathRepr::Opaque(_) = b.path {
            if let Some(f) = input.strip_prefix('#') {
                let mut url = b.clone();
                url.fragment = Some(encode_fragment(f));
                return url.finish();
            }
            return Err(ParseError::RelativeUrlWithCannotBeABaseBase);
        }
        let url = Url::empty(&b.scheme);
        if b.scheme == "file" {
            return Url::parse_file(url, &input, Some(b));
        }
        Url::parse_relative(url, &input, b)
    }

    fn parse_pqf(mut url: Url, rest: &str, mut segs: Vec<String>) -> Result<Url, ParseError> {
        let special = url.special();
        let is_file = url.scheme == "file";
        let (p, q, f) = split_pqf(rest);
        parse_path(&mut segs, p, special, is_file);
        url.path = PathRepr::Segments(segs);
        url.query = q.map(|q| encode_query(q, special));
        url.fragment = f.map(encode_fragment);
        url.finish()
    }

    /// Fills path/query/fragment from the base when `rest` is empty or starts
    /// with `?` / `#`. Returns `None` when `rest` holds a path.
    fn inherit_from_base(url: &mut Url, rest: &str, b: &Url) -> Option<()> {
        let special = url.special();
        if rest.is_empty() {
            url.path = b.path.clone();
            url.query = b.query.clone();
        } else if let Some(r) = rest.strip_prefix('?') {
            url.path = b.path.clone();
            let (q, f) = match r.find('#') {
                Some(i) => (&r[..i], Some(&r[i + 1..])),
                None => (r, None),
            };
            url.query = Some(encode_query(q, special));
            url.fragment = f.map(encode_fragment);
        } else if let Some(r) = rest.strip_prefix('#') {
            url.path = b.path.clone();
            url.query = b.query.clone();
            url.fragment = Some(encode_fragment(r));
        } else {
            return None;
        }
        Some(())
    }

    fn parse_relative(mut url: Url, rest: &str, b: &Url) -> Result<Url, ParseError> {
        let special = url.special();
        let is_sep = |c: char| c == '/' || (special && c == '\\');
        let mut chars = rest.chars();
        let c0 = chars.next();
        if c0.map_or(false, is_sep) {
            if chars.next().map_or(false, is_sep) {
                let r = &rest[2..];
                let r = if special { r.trim_start_matches(['/', '\\']) } else { r };
                return Url::parse_authority(url, r);
            }
            url.copy_authority(b);
            return Url::parse_pqf(url, rest, Vec::new());
        }
        url.copy_authority(b);
        if Url::inherit_from_base(&mut url, rest, b).is_some() {
            return url.finish();
        }
        let mut segs = b.segs();
        segs.pop();
        Url::parse_pqf(url, rest, segs)
    }

    fn parse_authority(mut url: Url, rest: &str) -> Result<Url, ParseError> {
        let special = url.special();
        let end = rest
            .find(|c: char| c == '/' || c == '?' || c == '#' || (special && c == '\\'))
            .unwrap_or(rest.len());
        let auth = &rest[..end];
        let hostport = match auth.rfind('@') {
            Some(i) => {
                let userinfo = &auth[..i];
                let (u, p) = match userinfo.find(':') {
                    Some(j) => (&userinfo[..j], &userinfo[j + 1..]),
                    None => (userinfo, ""),
                };
                encode_into(&mut url.username, u, userinfo_set);
                encode_into(&mut url.password, p, userinfo_set);
                &auth[i + 1..]
            }
            None => auth,
        };
        let (host_str, port_str) = split_host_port(hostport)?;
        if host_str.is_empty() && (special || auth.contains('@') || port_str.is_some()) {
            return Err(ParseError::EmptyHost);
        }
        url.host = if special {
            Some(Host::parse(host_str)?)
        } else if host_str.is_empty() {
            None
        } else {
            Some(Host::parse_opaque(host_str)?)
        };
        url.port = parse_port(port_str.unwrap_or(""), &url.scheme)?;
        url.has_authority = true;
        Url::parse_pqf(url, &rest[end..], Vec::new())
    }

    fn parse_file(mut url: Url, rest: &str, base: Option<&Url>) -> Result<Url, ParseError> {
        url.has_authority = true;
        let is_sep = |c: char| c == '/' || c == '\\';
        let mut chars = rest.chars();
        if chars.next().map_or(false, is_sep) {
            let r1 = &rest[1..];
            if r1.chars().next().map_or(false, is_sep) {
                let r2 = &r1[1..];
                let end = r2
                    .find(|c: char| matches!(c, '/' | '\\' | '?' | '#'))
                    .unwrap_or(r2.len());
                let h = &r2[..end];
                if is_windows_drive_letter(h) {
                    return Url::parse_pqf(url, r2, Vec::new());
                }
                if !h.is_empty() {
                    let host = Host::parse(h)?;
                    if !matches!(&host, Host::Domain(d) if d == "localhost") {
                        url.host = Some(host);
                    }
                }
                return Url::parse_pqf(url, &r2[end..], Vec::new());
            }
            let mut segs = Vec::new();
            if let Some(b) = base {
                url.host = b.host.clone();
                if !starts_with_drive_letter(r1) {
                    if let Some(first) = b.segs().first() {
                        if is_normalized_drive_letter(first) {
                            segs.push(first.clone());
                        }
                    }
                }
            }
            return Url::parse_pqf(url, rest, segs);
        }
        if let Some(b) = base {
            url.host = b.host.clone();
            if Url::inherit_from_base(&mut url, rest, b).is_some() {
                return url.finish();
            }
            let mut segs = Vec::new();
            if !starts_with_drive_letter(rest) {
                segs = b.segs();
                shorten(&mut segs, true);
            }
            return Url::parse_pqf(url, rest, segs);
        }
        Url::parse_pqf(url, rest, Vec::new())
    }

    // ---- getters ----

    /// The full serialization.
    pub fn as_str(&self) -> &str {
        &self.ser
    }

    /// Consume the URL and return its serialization.
    pub fn into_string(self) -> String {
        self.ser
    }

    pub fn scheme(&self) -> &str {
        &self.ser[..self.scheme.len()]
    }

    pub fn has_authority(&self) -> bool {
        self.has_authority
    }

    pub fn cannot_be_a_base(&self) -> bool {
        matches!(self.path, PathRepr::Opaque(_))
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> Option<&str> {
        if self.password.is_empty() {
            None
        } else {
            Some(&self.password)
        }
    }

    pub fn has_host(&self) -> bool {
        self.host.is_some()
    }

    pub fn host_str(&self) -> Option<&str> {
        self.host.as_ref().map(|_| &self.ser[self.host_range.0..self.host_range.1])
    }

    pub fn host(&self) -> Option<Host<&str>> {
        self.host.as_ref().map(|h| match h {
            Host::Domain(_) => Host::Domain(&self.ser[self.host_range.0..self.host_range.1]),
            Host::Ipv4(a) => Host::Ipv4(*a),
            Host::Ipv6(a) => Host::Ipv6(*a),
        })
    }

    pub fn domain(&self) -> Option<&str> {
        match self.host {
            Some(Host::Domain(_)) => self.host_str(),
            _ => None,
        }
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    pub fn port_or_known_default(&self) -> Option<u16> {
        self.port.or_else(|| default_port(&self.scheme))
    }

    pub fn path(&self) -> &str {
        &self.ser[self.path_range.0..self.path_range.1]
    }

    /// Path segments split on `/`, or `None` for a cannot-be-a-base URL.
    pub fn path_segments(&self) -> Option<std::str::Split<'_, char>> {
        let p = self.path();
        p.strip_prefix('/').map(|r| r.split('/'))
    }

    pub fn query(&self) -> Option<&str> {
        self.query.as_ref().map(|_| {
            let start = self.path_range.1 + 1;
            let end = start + self.query.as_ref().map_or(0, |q| q.len());
            &self.ser[start..end]
        })
    }

    pub fn query_pairs(&self) -> form_urlencoded::Parse<'_> {
        form_urlencoded::parse(self.query().unwrap_or("").as_bytes())
    }

    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_ref().map(|f| &self.ser[self.ser.len() - f.len()..])
    }

    pub fn origin(&self) -> Origin {
        // URL Standard "origin": a blob: URL takes the origin of its inner
        // URL only when that URL is http(s) (file is opaque anyway); anything
        // else, including another blob:, is opaque. One level, no recursion
        // (RUSTSEC-2026-0592; same behaviour as url 2.5.9).
        let tuple = |u: &Url| match (u.host.clone(), u.port_or_known_default()) {
            (Some(h), Some(p)) => Origin::Tuple(u.scheme.clone(), h, p),
            _ => Origin::new_opaque(),
        };
        match self.scheme() {
            "blob" => match Url::parse(self.path()) {
                Ok(inner) if matches!(inner.scheme(), "http" | "https") => tuple(&inner),
                _ => Origin::new_opaque(),
            },
            "ftp" | "http" | "https" | "ws" | "wss" => tuple(self),
            _ => Origin::new_opaque(),
        }
    }

    // ---- setters ----

    pub fn set_fragment(&mut self, fragment: Option<&str>) {
        self.fragment = fragment.map(|f| encode_fragment(&preprocess_setter(f)));
        self.rebuild();
    }

    pub fn set_query(&mut self, query: Option<&str>) {
        let special = self.special();
        self.query = query.map(|q| encode_query(&preprocess_setter(q), special));
        self.rebuild();
    }

    pub fn query_pairs_mut(&mut self) -> QueryPairsMut<'_> {
        let existing = self.query.take().unwrap_or_default();
        QueryPairsMut { url: Some(self), query: existing }
    }

    pub fn set_path(&mut self, path: &str) {
        let path = preprocess_setter(path);
        match &mut self.path {
            PathRepr::Opaque(p) => {
                p.clear();
                let rest = match path.strip_prefix('/') {
                    Some(r) => {
                        p.push_str("%2F");
                        r
                    }
                    None => &path,
                };
                encode_into(p, rest, c0_set);
            }
            PathRepr::Segments(_) => {
                let mut segs = Vec::new();
                let special = self.special();
                let is_file = self.scheme == "file";
                let mut raw = String::new();
                // '?' and '#' are part of the path here, so encode them up front.
                for c in path.chars() {
                    match c {
                        '?' => raw.push_str("%3F"),
                        '#' => raw.push_str("%23"),
                        _ => raw.push(c),
                    }
                }
                parse_path(&mut segs, &raw, special, is_file);
                self.path = PathRepr::Segments(segs);
            }
        }
        self.rebuild();
    }

    pub fn set_port(&mut self, port: Option<u16>) -> Result<(), ()> {
        if self.host.is_none() || self.is_empty_domain() || self.scheme == "file" {
            return Err(());
        }
        self.port = port.filter(|&p| default_port(&self.scheme) != Some(p));
        self.rebuild();
        Ok(())
    }

    fn is_empty_domain(&self) -> bool {
        matches!(&self.host, Some(Host::Domain(d)) if d.is_empty())
    }

    pub fn set_host(&mut self, host: Option<&str>) -> Result<(), ParseError> {
        if self.cannot_be_a_base() {
            return Err(ParseError::SetHostOnCannotBeABaseUrl);
        }
        let special = self.special();
        let is_file = self.scheme == "file";
        match host {
            Some(h) => {
                let h = preprocess_setter(h);
                let end = if h.starts_with('[') {
                    h.find(']').map_or(h.len(), |i| i + 1)
                } else {
                    h.find(|c: char| matches!(c, ':' | '/' | '?' | '#') || (special && c == '\\'))
                        .unwrap_or(h.len())
                };
                let h = &h[..end];
                if h.is_empty() && special {
                    return Err(ParseError::EmptyHost);
                }
                let parsed = if h.is_empty() {
                    None
                } else if special {
                    let p = Host::parse(h)?;
                    if is_file && matches!(&p, Host::Domain(d) if d == "localhost") {
                        None
                    } else {
                        Some(p)
                    }
                } else {
                    Some(Host::parse_opaque(h)?)
                };
                self.host = parsed;
                self.has_authority = true;
            }
            None => {
                if self.host.is_none() {
                    return Ok(());
                }
                if special && !is_file {
                    return Err(ParseError::EmptyHost);
                }
                self.host = None;
                self.port = None;
                if !is_file {
                    self.has_authority = false;
                    self.username.clear();
                    self.password.clear();
                }
                if let PathRepr::Segments(v) = &mut self.path {
                    if v.is_empty() {
                        v.push(String::new());
                    }
                }
            }
        }
        self.rebuild();
        Ok(())
    }

    pub fn set_ip_host(&mut self, address: std::net::IpAddr) -> Result<(), ()> {
        if self.cannot_be_a_base() {
            return Err(());
        }
        self.host = Some(match address {
            std::net::IpAddr::V4(a) => Host::Ipv4(a),
            std::net::IpAddr::V6(a) => Host::Ipv6(a),
        });
        self.has_authority = true;
        self.rebuild();
        Ok(())
    }

    fn cannot_have_credentials(&self) -> bool {
        self.host.is_none() || self.is_empty_domain() || self.cannot_be_a_base() || self.scheme == "file"
    }

    pub fn set_username(&mut self, username: &str) -> Result<(), ()> {
        if self.cannot_have_credentials() {
            return Err(());
        }
        self.username.clear();
        encode_into(&mut self.username, username, userinfo_set);
        self.rebuild();
        Ok(())
    }

    pub fn set_password(&mut self, password: Option<&str>) -> Result<(), ()> {
        if self.cannot_have_credentials() {
            return Err(());
        }
        self.password.clear();
        if let Some(p) = password {
            encode_into(&mut self.password, p, userinfo_set);
        }
        self.rebuild();
        Ok(())
    }

    pub fn set_scheme(&mut self, scheme: &str) -> Result<(), ()> {
        let s = scheme.strip_suffix(':').unwrap_or(scheme);
        match split_scheme(&format!("{s}:")) {
            Some((new, rest)) if rest.is_empty() => {
                let old_special = self.special();
                if old_special != is_special(&new) {
                    return Err(());
                }
                if new == "file"
                    && (!self.username.is_empty() || !self.password.is_empty() || self.port.is_some())
                {
                    return Err(());
                }
                if self.scheme == "file" && self.host.is_none() {
                    return Err(());
                }
                if self.port.is_some() && default_port(&new) == self.port {
                    self.port = None;
                }
                self.scheme = new;
                self.rebuild();
                Ok(())
            }
            _ => Err(()),
        }
    }
}

fn preprocess_setter(s: &str) -> String {
    s.chars().filter(|&c| c != '\t' && c != '\n' && c != '\r').collect()
}

fn split_host_port(s: &str) -> Result<(&str, Option<&str>), ParseError> {
    if s.starts_with('[') {
        let close = s.find(']').ok_or(ParseError::InvalidIpv6Address)?;
        let after = &s[close + 1..];
        return match after.strip_prefix(':') {
            Some(p) => Ok((&s[..=close], Some(p))),
            None if after.is_empty() => Ok((&s[..=close], None)),
            None => Err(ParseError::InvalidIpv6Address),
        };
    }
    Ok(match s.find(':') {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    })
}

/// Mutable query-pair writer returned by [`Url::query_pairs_mut`]. The new
/// query is written back to the URL when this value is dropped.
pub struct QueryPairsMut<'a> {
    url: Option<&'a mut Url>,
    query: String,
}

impl<'a> QueryPairsMut<'a> {
    pub fn append_pair(&mut self, name: &str, value: &str) -> &mut Self {
        if !self.query.is_empty() {
            self.query.push('&');
        }
        form_urlencoded::append_encoded(&mut self.query, name);
        self.query.push('=');
        form_urlencoded::append_encoded(&mut self.query, value);
        self
    }

    pub fn append_key_only(&mut self, name: &str) -> &mut Self {
        if !self.query.is_empty() {
            self.query.push('&');
        }
        form_urlencoded::append_encoded(&mut self.query, name);
        self
    }

    pub fn extend_pairs<I, K, V>(&mut self, iter: I) -> &mut Self
    where
        I: IntoIterator,
        I::Item: std::borrow::Borrow<(K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        for item in iter {
            let (k, v) = std::borrow::Borrow::<(K, V)>::borrow(&item);
            self.append_pair(k.as_ref(), v.as_ref());
        }
        self
    }

    pub fn clear(&mut self) -> &mut Self {
        self.query.clear();
        self
    }

    /// Write the query back and return the URL.
    pub fn finish(&mut self) -> &mut Url {
        let url = self.url.take().expect("finish called twice");
        url.query = Some(std::mem::take(&mut self.query));
        url.rebuild();
        url
    }
}

impl Drop for QueryPairsMut<'_> {
    fn drop(&mut self) {
        if let Some(url) = self.url.take() {
            url.query = Some(std::mem::take(&mut self.query));
            url.rebuild();
        }
    }
}

// ---- trait impls ----

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.ser)
    }
}

impl fmt::Debug for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Url")
            .field("scheme", &self.scheme())
            .field("cannot_be_a_base", &self.cannot_be_a_base())
            .field("username", &self.username())
            .field("password", &self.password())
            .field("host", &self.host())
            .field("port", &self.port())
            .field("path", &self.path())
            .field("query", &self.query())
            .field("fragment", &self.fragment())
            .finish()
    }
}

impl FromStr for Url {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Url, ParseError> {
        Url::parse(s)
    }
}

impl TryFrom<&str> for Url {
    type Error = ParseError;
    fn try_from(s: &str) -> Result<Url, ParseError> {
        Url::parse(s)
    }
}

impl From<Url> for String {
    fn from(u: Url) -> String {
        u.ser
    }
}

impl AsRef<str> for Url {
    fn as_ref(&self) -> &str {
        &self.ser
    }
}

impl PartialEq for Url {
    fn eq(&self, other: &Url) -> bool {
        self.ser == other.ser
    }
}
impl Eq for Url {}

impl PartialOrd for Url {
    fn partial_cmp(&self, other: &Url) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Url {
    fn cmp(&self, other: &Url) -> Ordering {
        self.ser.cmp(&other.ser)
    }
}

impl hash::Hash for Url {
    fn hash<H: hash::Hasher>(&self, state: &mut H) {
        self.ser.hash(state)
    }
}

// ---- Origin ----

/// The origin of a URL.
#[derive(PartialEq, Eq, Hash, Clone, Debug)]
pub enum Origin {
    Opaque(OpaqueOrigin),
    Tuple(String, Host<String>, u16),
}

/// An opaque origin, unique per creation.
#[derive(Eq, PartialEq, Hash, Clone, Debug)]
pub struct OpaqueOrigin(usize);

impl Origin {
    pub fn new_opaque() -> Origin {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        Origin::Opaque(OpaqueOrigin(COUNTER.fetch_add(1, AtomicOrdering::SeqCst)))
    }

    pub fn is_tuple(&self) -> bool {
        matches!(self, Origin::Tuple(..))
    }

    pub fn ascii_serialization(&self) -> String {
        match self {
            Origin::Opaque(_) => "null".to_owned(),
            Origin::Tuple(scheme, host, port) => {
                if default_port(scheme) == Some(*port) {
                    format!("{scheme}://{host}")
                } else {
                    format!("{scheme}://{host}:{port}")
                }
            }
        }
    }

    pub fn unicode_serialization(&self) -> String {
        match self {
            Origin::Tuple(scheme, Host::Domain(d), port) => {
                let d = host::domain_to_unicode(d);
                if default_port(scheme) == Some(*port) {
                    format!("{scheme}://{d}")
                } else {
                    format!("{scheme}://{d}:{port}")
                }
            }
            _ => self.ascii_serialization(),
        }
    }
}
