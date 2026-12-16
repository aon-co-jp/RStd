//! regex 1.x-compatible regular expressions on std only (RStd).
//!
//! Matching uses a Pike VM: time is linear in the haystack for a fixed
//! pattern, so there is no catastrophic backtracking. Syntax, leftmost-first
//! semantics, Unicode classes (Unicode 16.0 tables), case folding, captures,
//! iteration over empty matches and replacement expansion follow regex 1.x.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::ops::{Index, Range};
use std::sync::Arc;

mod engine;
mod tables;

use engine::{Flags, Options, Program};

// ---------------------------------------------------------------------------
// errors

/// An error from compiling a pattern.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum Error {
    Syntax(String),
    CompiledTooBig(usize),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Syntax(s) => f.write_str(s),
            Error::CompiledTooBig(n) => write!(f, "Compiled regex exceeds size limit of {n} bytes."),
        }
    }
}
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Syntax(s) => {
                let bar = "~".repeat(79);
                writeln!(f, "Syntax(")?;
                writeln!(f, "{bar}")?;
                writeln!(f, "{s}")?;
                writeln!(f, "{bar}")?;
                write!(f, ")")
            }
            Error::CompiledTooBig(n) => f.debug_tuple("CompiledTooBig").field(n).finish(),
        }
    }
}
impl std::error::Error for Error {}

/// Escapes all regular expression meta characters in `text`.
pub fn escape(text: &str) -> String {
    let mut s = String::with_capacity(text.len());
    for c in text.chars() {
        if r"\.+*?()|[]{}^$#&-~".contains(c) {
            s.push('\\');
        }
        s.push(c);
    }
    s
}

// ---------------------------------------------------------------------------
// builder

/// Configures and builds a [`Regex`].
#[derive(Clone, Debug)]
pub struct RegexBuilder {
    pattern: String,
    flags: Flags,
    size_limit: usize,
    nest_limit: u32,
    octal: bool,
}

impl RegexBuilder {
    pub fn new(pattern: &str) -> RegexBuilder {
        RegexBuilder { pattern: pattern.to_string(), flags: Flags::default(), size_limit: 10 * (1 << 20), nest_limit: 250, octal: false }
    }
    pub fn build(&self) -> Result<Regex, Error> {
        Regex::build(&self.pattern, self)
    }
    pub fn case_insensitive(&mut self, yes: bool) -> &mut Self {
        self.flags.i = yes;
        self
    }
    pub fn multi_line(&mut self, yes: bool) -> &mut Self {
        self.flags.m = yes;
        self
    }
    pub fn dot_matches_new_line(&mut self, yes: bool) -> &mut Self {
        self.flags.s = yes;
        self
    }
    pub fn crlf(&mut self, yes: bool) -> &mut Self {
        self.flags.crlf = yes;
        self
    }
    pub fn swap_greed(&mut self, yes: bool) -> &mut Self {
        self.flags.swap = yes;
        self
    }
    pub fn ignore_whitespace(&mut self, yes: bool) -> &mut Self {
        self.flags.x = yes;
        self
    }
    pub fn unicode(&mut self, yes: bool) -> &mut Self {
        self.flags.u_off = !yes;
        self
    }
    pub fn octal(&mut self, yes: bool) -> &mut Self {
        self.octal = yes;
        self
    }
    pub fn size_limit(&mut self, bytes: usize) -> &mut Self {
        self.size_limit = bytes;
        self
    }
    pub fn dfa_size_limit(&mut self, _bytes: usize) -> &mut Self {
        self
    }
    pub fn nest_limit(&mut self, limit: u32) -> &mut Self {
        self.nest_limit = limit;
        self
    }
}

// ---------------------------------------------------------------------------
// Regex

struct Inner {
    pattern: String,
    prog: Program,
    names: Vec<Option<String>>,
    name_map: HashMap<String, usize>,
}

/// A compiled regular expression.
#[derive(Clone)]
pub struct Regex(Arc<Inner>);

impl fmt::Display for Regex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.pattern)
    }
}
impl fmt::Debug for Regex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Regex").field(&self.0.pattern).finish()
    }
}
impl std::str::FromStr for Regex {
    type Err = Error;
    fn from_str(s: &str) -> Result<Regex, Error> {
        Regex::new(s)
    }
}
impl TryFrom<&str> for Regex {
    type Error = Error;
    fn try_from(s: &str) -> Result<Regex, Error> {
        Regex::new(s)
    }
}
impl TryFrom<String> for Regex {
    type Error = Error;
    fn try_from(s: String) -> Result<Regex, Error> {
        Regex::new(&s)
    }
}

fn syntax_error(pattern: &str, msg: &str) -> Error {
    Error::Syntax(format!("regex parse error:\n    {pattern}\nerror: {msg}"))
}

impl Regex {
    pub fn new(re: &str) -> Result<Regex, Error> {
        RegexBuilder::new(re).build()
    }

    fn build(pattern: &str, b: &RegexBuilder) -> Result<Regex, Error> {
        let opts = Options { flags: b.flags, nest_limit: b.nest_limit, octal: b.octal };
        let parsed = engine::parse(pattern, &opts).map_err(|m| syntax_error(pattern, &m))?;
        let insts = engine::Compiler::compile(&parsed.hir, b.size_limit).map_err(Error::CompiledTooBig)?;
        let first = parsed.hir.first();
        let anchored = parsed.hir.anchored_start();
        let nslots = parsed.names.len() * 2;
        let name_map = parsed.names.iter().enumerate().filter_map(|(i, n)| n.clone().map(|n| (n, i))).collect();
        Ok(Regex(Arc::new(Inner {
            pattern: pattern.to_string(),
            prog: Program { insts, nslots, first, anchored },
            names: parsed.names,
            name_map,
        })))
    }

    pub fn as_str(&self) -> &str {
        &self.0.pattern
    }

    fn search(&self, h: &str, start: usize, nslots: usize, earliest: bool) -> Option<Vec<usize>> {
        if start > h.len() {
            return None;
        }
        self.0.prog.search(h, start, nslots, earliest)
    }

    pub fn is_match(&self, haystack: &str) -> bool {
        self.is_match_at(haystack, 0)
    }
    pub fn is_match_at(&self, haystack: &str, start: usize) -> bool {
        self.search(haystack, start, 2, true).is_some()
    }
    pub fn shortest_match(&self, haystack: &str) -> Option<usize> {
        self.shortest_match_at(haystack, 0)
    }
    pub fn shortest_match_at(&self, haystack: &str, start: usize) -> Option<usize> {
        self.search(haystack, start, 2, false).map(|s| s[1])
    }
    pub fn find<'h>(&self, haystack: &'h str) -> Option<Match<'h>> {
        self.find_at(haystack, 0)
    }
    pub fn find_at<'h>(&self, haystack: &'h str, start: usize) -> Option<Match<'h>> {
        self.search(haystack, start, 2, false).map(|s| Match::new(haystack, s[0], s[1]))
    }
    pub fn find_iter<'r, 'h>(&'r self, haystack: &'h str) -> Matches<'r, 'h> {
        Matches { it: Searcher::new(self, haystack, 2) }
    }
    pub fn captures<'h>(&self, haystack: &'h str) -> Option<Captures<'h>> {
        self.captures_at(haystack, 0)
    }
    pub fn captures_at<'h>(&self, haystack: &'h str, start: usize) -> Option<Captures<'h>> {
        let s = self.search(haystack, start, self.0.prog.nslots, false)?;
        Some(Captures::new(self, haystack, s))
    }
    pub fn captures_iter<'r, 'h>(&'r self, haystack: &'h str) -> CaptureMatches<'r, 'h> {
        CaptureMatches { it: Searcher::new(self, haystack, self.0.prog.nslots) }
    }
    pub fn split<'r, 'h>(&'r self, haystack: &'h str) -> Split<'r, 'h> {
        Split { finder: self.find_iter(haystack), last: 0, done: false }
    }
    pub fn splitn<'r, 'h>(&'r self, haystack: &'h str, limit: usize) -> SplitN<'r, 'h> {
        SplitN { splits: self.split(haystack), limit }
    }
    pub fn captures_len(&self) -> usize {
        self.0.names.len()
    }
    pub fn static_captures_len(&self) -> Option<usize> {
        None
    }
    pub fn capture_names(&self) -> CaptureNames<'_> {
        CaptureNames(self.0.names.iter())
    }
    pub fn capture_locations(&self) -> CaptureLocations {
        CaptureLocations(vec![None; self.0.prog.nslots])
    }
    pub fn captures_read<'h>(&self, locs: &mut CaptureLocations, haystack: &'h str) -> Option<Match<'h>> {
        self.captures_read_at(locs, haystack, 0)
    }
    pub fn captures_read_at<'h>(&self, locs: &mut CaptureLocations, haystack: &'h str, start: usize) -> Option<Match<'h>> {
        locs.0.iter_mut().for_each(|s| *s = None);
        let s = self.search(haystack, start, self.0.prog.nslots, false)?;
        for (d, v) in locs.0.iter_mut().zip(&s) {
            *d = if *v == usize::MAX { None } else { Some(*v) };
        }
        Some(Match::new(haystack, s[0], s[1]))
    }

    pub fn replace<'h, R: Replacer>(&self, haystack: &'h str, rep: R) -> Cow<'h, str> {
        self.replacen(haystack, 1, rep)
    }
    pub fn replace_all<'h, R: Replacer>(&self, haystack: &'h str, rep: R) -> Cow<'h, str> {
        self.replacen(haystack, 0, rep)
    }
    pub fn replacen<'h, R: Replacer>(&self, haystack: &'h str, limit: usize, mut rep: R) -> Cow<'h, str> {
        if let Some(fixed) = rep.no_expansion() {
            let mut it = self.find_iter(haystack).enumerate().peekable();
            if it.peek().is_none() {
                return Cow::Borrowed(haystack);
            }
            let mut out = String::with_capacity(haystack.len());
            let mut last = 0;
            for (i, m) in it {
                if limit > 0 && i >= limit {
                    break;
                }
                out.push_str(&haystack[last..m.start()]);
                out.push_str(&fixed);
                last = m.end();
            }
            out.push_str(&haystack[last..]);
            return Cow::Owned(out);
        }
        let mut it = self.captures_iter(haystack).enumerate().peekable();
        if it.peek().is_none() {
            return Cow::Borrowed(haystack);
        }
        let mut out = String::with_capacity(haystack.len());
        let mut last = 0;
        for (i, caps) in it {
            if limit > 0 && i >= limit {
                break;
            }
            let m = caps.get(0).unwrap();
            out.push_str(&haystack[last..m.start()]);
            rep.replace_append(&caps, &mut out);
            last = m.end();
        }
        out.push_str(&haystack[last..]);
        Cow::Owned(out)
    }
}

// ---------------------------------------------------------------------------
// iteration (regex 1.x rule: an empty match right where the previous match
// ended is skipped, and the search moves on by one character)

struct Searcher<'r, 'h> {
    re: &'r Regex,
    h: &'h str,
    nslots: usize,
    at: usize,
    last_end: Option<usize>,
}

impl<'r, 'h> Searcher<'r, 'h> {
    fn new(re: &'r Regex, h: &'h str, nslots: usize) -> Self {
        Searcher { re, h, nslots, at: 0, last_end: None }
    }
    fn next(&mut self) -> Option<Vec<usize>> {
        loop {
            if self.at > self.h.len() {
                return None;
            }
            let s = self.re.search(self.h, self.at, self.nslots, false)?;
            let (start, end) = (s[0], s[1]);
            if start == end && Some(end) == self.last_end {
                // advance one character past this position and retry
                match self.h[end..].chars().next() {
                    Some(c) => self.at = end + c.len_utf8(),
                    None => return None,
                }
                continue;
            }
            self.at = end;
            self.last_end = Some(end);
            return Some(s);
        }
    }
}

/// Iterator over successive non-overlapping matches.
pub struct Matches<'r, 'h> {
    it: Searcher<'r, 'h>,
}
impl<'r, 'h> Iterator for Matches<'r, 'h> {
    type Item = Match<'h>;
    fn next(&mut self) -> Option<Match<'h>> {
        let h = self.it.h;
        self.it.next().map(|s| Match::new(h, s[0], s[1]))
    }
}
impl std::iter::FusedIterator for Matches<'_, '_> {}

/// Iterator over successive non-overlapping captures.
pub struct CaptureMatches<'r, 'h> {
    it: Searcher<'r, 'h>,
}
impl<'r, 'h> Iterator for CaptureMatches<'r, 'h> {
    type Item = Captures<'h>;
    fn next(&mut self) -> Option<Captures<'h>> {
        let (re, h) = (self.it.re, self.it.h);
        self.it.next().map(|s| Captures::new(re, h, s))
    }
}
impl std::iter::FusedIterator for CaptureMatches<'_, '_> {}

/// Iterator over substrings between matches.
pub struct Split<'r, 'h> {
    finder: Matches<'r, 'h>,
    last: usize,
    done: bool,
}
impl<'r, 'h> Iterator for Split<'r, 'h> {
    type Item = &'h str;
    fn next(&mut self) -> Option<&'h str> {
        if self.done {
            return None;
        }
        let h = self.finder.it.h;
        match self.finder.next() {
            Some(m) => {
                let piece = &h[self.last..m.start()];
                self.last = m.end();
                Some(piece)
            }
            None => {
                self.done = true;
                Some(&h[self.last..])
            }
        }
    }
}
impl std::iter::FusedIterator for Split<'_, '_> {}

/// Iterator over at most `limit` substrings between matches.
pub struct SplitN<'r, 'h> {
    splits: Split<'r, 'h>,
    limit: usize,
}
impl<'r, 'h> Iterator for SplitN<'r, 'h> {
    type Item = &'h str;
    fn next(&mut self) -> Option<&'h str> {
        if self.limit == 0 {
            return None;
        }
        self.limit -= 1;
        if self.limit > 0 {
            return self.splits.next();
        }
        if self.splits.done {
            return None;
        }
        self.splits.done = true;
        Some(&self.splits.finder.it.h[self.splits.last..])
    }
}
impl std::iter::FusedIterator for SplitN<'_, '_> {}

/// Iterator over capture group names (`None` for unnamed groups).
#[derive(Clone, Debug)]
pub struct CaptureNames<'r>(std::slice::Iter<'r, Option<String>>);
impl<'r> Iterator for CaptureNames<'r> {
    type Item = Option<&'r str>;
    fn next(&mut self) -> Option<Option<&'r str>> {
        self.0.next().map(|n| n.as_deref())
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
impl ExactSizeIterator for CaptureNames<'_> {}

/// Reusable capture positions for [`Regex::captures_read`].
#[derive(Clone, Debug)]
pub struct CaptureLocations(Vec<Option<usize>>);
impl CaptureLocations {
    pub fn get(&self, i: usize) -> Option<(usize, usize)> {
        Some((self.0.get(i * 2).copied()??, self.0.get(i * 2 + 1).copied()??))
    }
    pub fn len(&self) -> usize {
        self.0.len() / 2
    }
}

// ---------------------------------------------------------------------------
// Match / Captures

/// One match: a byte range of the haystack.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct Match<'h> {
    haystack: &'h str,
    start: usize,
    end: usize,
}
impl<'h> Match<'h> {
    fn new(haystack: &'h str, start: usize, end: usize) -> Match<'h> {
        Match { haystack, start, end }
    }
    pub fn start(&self) -> usize {
        self.start
    }
    pub fn end(&self) -> usize {
        self.end
    }
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }
    pub fn len(&self) -> usize {
        self.end - self.start
    }
    pub fn range(&self) -> Range<usize> {
        self.start..self.end
    }
    pub fn as_str(&self) -> &'h str {
        &self.haystack[self.range()]
    }
}
impl fmt::Debug for Match<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Match").field("start", &self.start).field("end", &self.end).field("string", &self.as_str()).finish()
    }
}
impl<'h> From<Match<'h>> for &'h str {
    fn from(m: Match<'h>) -> &'h str {
        m.as_str()
    }
}
impl<'h> From<Match<'h>> for Range<usize> {
    fn from(m: Match<'h>) -> Range<usize> {
        m.range()
    }
}

/// The groups of one match.
pub struct Captures<'h> {
    haystack: &'h str,
    slots: Vec<usize>,
    re: Arc<Inner>,
}

impl<'h> Captures<'h> {
    fn new(re: &Regex, haystack: &'h str, slots: Vec<usize>) -> Captures<'h> {
        Captures { haystack, slots, re: re.0.clone() }
    }
    pub fn get(&self, i: usize) -> Option<Match<'h>> {
        let (s, e) = (*self.slots.get(i * 2)?, *self.slots.get(i * 2 + 1)?);
        if s == usize::MAX || e == usize::MAX {
            return None;
        }
        Some(Match::new(self.haystack, s, e))
    }
    pub fn get_match(&self) -> Match<'h> {
        self.get(0).unwrap()
    }
    pub fn name(&self, name: &str) -> Option<Match<'h>> {
        self.get(*self.re.name_map.get(name)?)
    }
    pub fn len(&self) -> usize {
        self.re.names.len()
    }
    pub fn iter<'c>(&'c self) -> SubCaptureMatches<'c, 'h> {
        SubCaptureMatches { caps: self, i: 0 }
    }
    /// Expands `$name`, `${name}`, `$1` and `$$` in `replacement` into `dst`.
    pub fn expand(&self, replacement: &str, dst: &mut String) {
        expand(self, replacement, dst)
    }
    /// The overall match and the N groups, which must all have matched.
    pub fn extract<const N: usize>(&self) -> (&'h str, [&'h str; N]) {
        let len = self.len() - 1;
        assert_eq!(len, N, "asked for {N} groups, but must ask for {len}");
        let mut out = [""; N];
        for (i, o) in out.iter_mut().enumerate() {
            *o = self.get(i + 1).map(|m| m.as_str()).expect("all groups must participate in the match");
        }
        (self.get_match().as_str(), out)
    }
}

impl fmt::Debug for Captures<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Captures(")?;
        let mut m = f.debug_map();
        for i in 0..self.len() {
            let key = match &self.re.names[i] {
                Some(n) => format!("{i}/{n:?}"),
                None => format!("{i}"),
            };
            match self.get(i) {
                Some(g) => m.entry(&format_args!("{key}"), &format_args!("{}..{}/{:?}", g.start, g.end, g.as_str())),
                None => m.entry(&format_args!("{key}"), &format_args!("None")),
            };
        }
        m.finish()?;
        f.write_str(")")
    }
}

impl Index<usize> for Captures<'_> {
    type Output = str;
    fn index(&self, i: usize) -> &str {
        self.get(i).map(|m| m.as_str()).unwrap_or_else(|| panic!("no group at index '{i}'"))
    }
}
impl<'n> Index<&'n str> for Captures<'_> {
    type Output = str;
    fn index(&self, name: &'n str) -> &str {
        self.name(name).map(|m| m.as_str()).unwrap_or_else(|| panic!("no group named '{name}'"))
    }
}

/// Iterator over all groups of one match.
pub struct SubCaptureMatches<'c, 'h> {
    caps: &'c Captures<'h>,
    i: usize,
}
impl<'c, 'h> Iterator for SubCaptureMatches<'c, 'h> {
    type Item = Option<Match<'h>>;
    fn next(&mut self) -> Option<Option<Match<'h>>> {
        if self.i >= self.caps.len() {
            return None;
        }
        self.i += 1;
        Some(self.caps.get(self.i - 1))
    }
}

fn expand(caps: &Captures<'_>, mut rep: &str, dst: &mut String) {
    while !rep.is_empty() {
        match rep.find('$') {
            None => break,
            Some(i) => {
                dst.push_str(&rep[..i]);
                rep = &rep[i..];
            }
        }
        if rep.as_bytes().get(1) == Some(&b'$') {
            dst.push('$');
            rep = &rep[2..];
            continue;
        }
        // $name or ${name}
        let (name, used) = if rep.as_bytes().get(1) == Some(&b'{') {
            match rep[2..].find('}') {
                Some(end) if end > 0 => (&rep[2..2 + end], end + 3),
                _ => ("", 0),
            }
        } else {
            let n = rep[1..].bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
            (&rep[1..1 + n], n + 1)
        };
        if used == 0 || name.is_empty() {
            dst.push('$');
            rep = &rep[1..];
            continue;
        }
        let m = match name.parse::<usize>() {
            Ok(i) => caps.get(i),
            Err(_) => caps.name(name),
        };
        if let Some(m) = m {
            dst.push_str(m.as_str());
        }
        rep = &rep[used..];
    }
    dst.push_str(rep);
}

// ---------------------------------------------------------------------------
// Replacer

/// Something that can produce the replacement for a match.
pub trait Replacer {
    fn replace_append(&mut self, caps: &Captures<'_>, dst: &mut String);
    fn no_expansion(&mut self) -> Option<Cow<'_, str>> {
        None
    }
    fn by_ref(&mut self) -> ReplacerRef<'_, Self> {
        ReplacerRef(self)
    }
}

/// A borrowed [`Replacer`].
#[derive(Debug)]
pub struct ReplacerRef<'a, R: ?Sized>(&'a mut R);
impl<R: Replacer + ?Sized> Replacer for ReplacerRef<'_, R> {
    fn replace_append(&mut self, caps: &Captures<'_>, dst: &mut String) {
        self.0.replace_append(caps, dst)
    }
    fn no_expansion(&mut self) -> Option<Cow<'_, str>> {
        self.0.no_expansion()
    }
}

/// Inserts the string as is, without `$` expansion.
#[derive(Clone, Debug)]
pub struct NoExpand<'t>(pub &'t str);
impl Replacer for NoExpand<'_> {
    fn replace_append(&mut self, _: &Captures<'_>, dst: &mut String) {
        dst.push_str(self.0);
    }
    fn no_expansion(&mut self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(self.0))
    }
}

fn str_no_expansion(s: &str) -> Option<Cow<'_, str>> {
    if s.contains('$') {
        None
    } else {
        Some(Cow::Borrowed(s))
    }
}

impl<'a> Replacer for &'a str {
    fn replace_append(&mut self, caps: &Captures<'_>, dst: &mut String) {
        caps.expand(self, dst)
    }
    fn no_expansion(&mut self) -> Option<Cow<'_, str>> {
        str_no_expansion(self)
    }
}
impl<'a> Replacer for &'a String {
    fn replace_append(&mut self, caps: &Captures<'_>, dst: &mut String) {
        caps.expand(self, dst)
    }
    fn no_expansion(&mut self) -> Option<Cow<'_, str>> {
        str_no_expansion(self)
    }
}
impl Replacer for String {
    fn replace_append(&mut self, caps: &Captures<'_>, dst: &mut String) {
        caps.expand(self, dst)
    }
    fn no_expansion(&mut self) -> Option<Cow<'_, str>> {
        str_no_expansion(self)
    }
}
impl<'a> Replacer for Cow<'a, str> {
    fn replace_append(&mut self, caps: &Captures<'_>, dst: &mut String) {
        caps.expand(self, dst)
    }
    fn no_expansion(&mut self) -> Option<Cow<'_, str>> {
        str_no_expansion(self)
    }
}
impl<'a> Replacer for &'a Cow<'a, str> {
    fn replace_append(&mut self, caps: &Captures<'_>, dst: &mut String) {
        caps.expand(self, dst)
    }
    fn no_expansion(&mut self) -> Option<Cow<'_, str>> {
        str_no_expansion(self)
    }
}
impl<F, T> Replacer for F
where
    F: FnMut(&Captures<'_>) -> T,
    T: AsRef<str>,
{
    fn replace_append(&mut self, caps: &Captures<'_>, dst: &mut String) {
        dst.push_str((*self)(caps).as_ref());
    }
}

// ---------------------------------------------------------------------------
// RegexSet

/// Several patterns matched together; reports which ones match.
#[derive(Clone, Debug)]
pub struct RegexSet {
    res: Vec<Regex>,
    pats: Vec<String>,
}

impl RegexSet {
    pub fn new<I, S>(exprs: I) -> Result<RegexSet, Error>
    where
        S: AsRef<str>,
        I: IntoIterator<Item = S>,
    {
        RegexSetBuilder::new(exprs).build()
    }
    pub fn empty() -> RegexSet {
        RegexSet { res: Vec::new(), pats: Vec::new() }
    }
    pub fn is_match(&self, haystack: &str) -> bool {
        self.res.iter().any(|r| r.is_match(haystack))
    }
    pub fn is_match_at(&self, haystack: &str, start: usize) -> bool {
        self.res.iter().any(|r| r.is_match_at(haystack, start))
    }
    pub fn matches(&self, haystack: &str) -> SetMatches {
        self.matches_at(haystack, 0)
    }
    pub fn matches_at(&self, haystack: &str, start: usize) -> SetMatches {
        SetMatches(self.res.iter().map(|r| r.is_match_at(haystack, start)).collect())
    }
    pub fn len(&self) -> usize {
        self.res.len()
    }
    pub fn is_empty(&self) -> bool {
        self.res.is_empty()
    }
    pub fn patterns(&self) -> &[String] {
        &self.pats
    }
}

/// Builds a [`RegexSet`] with shared options.
#[derive(Clone, Debug)]
pub struct RegexSetBuilder {
    pats: Vec<String>,
    b: RegexBuilder,
}
impl RegexSetBuilder {
    pub fn new<I, S>(patterns: I) -> RegexSetBuilder
    where
        S: AsRef<str>,
        I: IntoIterator<Item = S>,
    {
        RegexSetBuilder { pats: patterns.into_iter().map(|s| s.as_ref().to_string()).collect(), b: RegexBuilder::new("") }
    }
    pub fn build(&self) -> Result<RegexSet, Error> {
        let mut res = Vec::new();
        for p in &self.pats {
            res.push(Regex::build(p, &self.b)?);
        }
        Ok(RegexSet { res, pats: self.pats.clone() })
    }
    pub fn case_insensitive(&mut self, yes: bool) -> &mut Self {
        self.b.case_insensitive(yes);
        self
    }
    pub fn multi_line(&mut self, yes: bool) -> &mut Self {
        self.b.multi_line(yes);
        self
    }
    pub fn dot_matches_new_line(&mut self, yes: bool) -> &mut Self {
        self.b.dot_matches_new_line(yes);
        self
    }
    pub fn ignore_whitespace(&mut self, yes: bool) -> &mut Self {
        self.b.ignore_whitespace(yes);
        self
    }
    pub fn unicode(&mut self, yes: bool) -> &mut Self {
        self.b.unicode(yes);
        self
    }
    pub fn swap_greed(&mut self, yes: bool) -> &mut Self {
        self.b.swap_greed(yes);
        self
    }
    pub fn size_limit(&mut self, bytes: usize) -> &mut Self {
        self.b.size_limit(bytes);
        self
    }
}

/// Which patterns of a [`RegexSet`] matched.
#[derive(Clone, Debug)]
pub struct SetMatches(Vec<bool>);
impl SetMatches {
    pub fn matched_any(&self) -> bool {
        self.0.iter().any(|&b| b)
    }
    pub fn matched_all(&self) -> bool {
        self.0.iter().all(|&b| b)
    }
    pub fn matched(&self, i: usize) -> bool {
        self.0[i]
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn iter(&self) -> SetMatchesIter<'_> {
        SetMatchesIter(self.0.iter().enumerate())
    }
}
/// Indices of matched patterns.
pub struct SetMatchesIter<'a>(std::iter::Enumerate<std::slice::Iter<'a, bool>>);
impl Iterator for SetMatchesIter<'_> {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        self.0.by_ref().find(|(_, &b)| b).map(|(i, _)| i)
    }
}
impl IntoIterator for SetMatches {
    type Item = usize;
    type IntoIter = std::vec::IntoIter<usize>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter().enumerate().filter(|(_, &b)| b).map(|(i, _)| i).collect::<Vec<_>>().into_iter()
    }
}
impl<'a> IntoIterator for &'a SetMatches {
    type Item = usize;
    type IntoIter = SetMatchesIter<'a>;
    fn into_iter(self) -> SetMatchesIter<'a> {
        self.iter()
    }
}
