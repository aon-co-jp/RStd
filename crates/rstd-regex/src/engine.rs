//! Parser, compiler and Pike VM.
//!
//! The VM runs in time O(pattern × haystack): every position is visited once
//! with at most one thread per instruction, so no pattern can backtrack
//! exponentially (the same guarantee the regex crate gives).

use crate::tables;

pub const MAX_CHAR: u32 = 0x10FFFF;

// ---------------------------------------------------------------------------
// character classes as sorted, merged u32 ranges

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Class(pub Vec<(u32, u32)>);

impl Class {
    pub fn empty() -> Class {
        Class(Vec::new())
    }
    pub fn single(c: char) -> Class {
        Class(vec![(c as u32, c as u32)])
    }
    pub fn from_chars(t: &[(char, char)]) -> Class {
        Class::new(t.iter().map(|&(a, b)| (a as u32, b as u32)).collect())
    }
    pub fn new(mut v: Vec<(u32, u32)>) -> Class {
        v.sort_unstable();
        let mut out: Vec<(u32, u32)> = Vec::with_capacity(v.len());
        for (a, b) in v {
            if let Some(last) = out.last_mut() {
                if a <= last.1.saturating_add(1) {
                    if b > last.1 {
                        last.1 = b;
                    }
                    continue;
                }
            }
            out.push((a, b));
        }
        Class(out)
    }
    pub fn contains(&self, c: u32) -> bool {
        self.0
            .binary_search_by(|&(a, b)| {
                if b < c {
                    std::cmp::Ordering::Less
                } else if a > c {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }
    pub fn union(&self, o: &Class) -> Class {
        let mut v = self.0.clone();
        v.extend_from_slice(&o.0);
        Class::new(v)
    }
    pub fn negate(&self) -> Class {
        let mut out = Vec::new();
        let mut next = 0u32;
        for &(a, b) in &self.0 {
            if a > next {
                out.push((next, a - 1));
            }
            next = b + 1;
        }
        if next <= MAX_CHAR {
            out.push((next, MAX_CHAR));
        }
        Class(out)
    }
    pub fn intersect(&self, o: &Class) -> Class {
        self.negate().union(&o.negate()).negate()
    }
    pub fn difference(&self, o: &Class) -> Class {
        self.intersect(&o.negate())
    }
    pub fn symmetric_difference(&self, o: &Class) -> Class {
        self.union(o).difference(&self.intersect(o))
    }
    /// Adds every simple case folding equivalent (Unicode CaseFolding.txt, all pairs).
    pub fn case_fold(&self, unicode: bool) -> Class {
        let mut v = self.0.clone();
        if unicode {
            let t = tables::case_folding_simple::CASE_FOLDING_SIMPLE;
            for &(a, b) in &self.0 {
                let mut i = t.partition_point(|&(c, _)| (c as u32) < a);
                while i < t.len() && (t[i].0 as u32) <= b {
                    for &m in t[i].1 {
                        v.push((m as u32, m as u32));
                    }
                    i += 1;
                }
            }
        } else {
            for &(a, b) in &self.0 {
                for c in a.max(b'A' as u32)..=b.min(b'z' as u32) {
                    let ch = c as u8;
                    if ch.is_ascii_alphabetic() {
                        let o = (ch ^ 0x20) as u32;
                        v.push((o, o));
                    }
                }
            }
        }
        Class::new(v)
    }
    pub fn is_ascii(&self) -> bool {
        self.0.last().map_or(true, |&(_, b)| b < 0x80)
    }
}

fn ascii(ranges: &[(u8, u8)]) -> Class {
    Class::new(ranges.iter().map(|&(a, b)| (a as u32, b as u32)).collect())
}

fn perl_class(c: char, unicode: bool) -> Class {
    match (c, unicode) {
        ('d', true) => Class::from_chars(tables::perl_decimal::DECIMAL_NUMBER),
        ('s', true) => Class::from_chars(tables::perl_space::WHITE_SPACE),
        ('w', true) => Class::from_chars(tables::perl_word::PERL_WORD),
        ('d', false) => ascii(&[(b'0', b'9')]),
        ('s', false) => ascii(&[(b'\t', b'\r'), (b' ', b' ')]),
        _ => ascii(&[(b'0', b'9'), (b'A', b'Z'), (b'_', b'_'), (b'a', b'z')]),
    }
}

fn posix_class(name: &str) -> Option<Class> {
    Some(match name {
        "alnum" => ascii(&[(b'0', b'9'), (b'A', b'Z'), (b'a', b'z')]),
        "alpha" => ascii(&[(b'A', b'Z'), (b'a', b'z')]),
        "ascii" => ascii(&[(0, 0x7F)]),
        "blank" => ascii(&[(b'\t', b'\t'), (b' ', b' ')]),
        "cntrl" => ascii(&[(0, 0x1F), (0x7F, 0x7F)]),
        "digit" => ascii(&[(b'0', b'9')]),
        "graph" => ascii(&[(b'!', b'~')]),
        "lower" => ascii(&[(b'a', b'z')]),
        "print" => ascii(&[(b' ', b'~')]),
        "punct" => ascii(&[(b'!', b'/'), (b':', b'@'), (b'[', b'`'), (b'{', b'~')]),
        "space" => ascii(&[(b'\t', b'\r'), (b' ', b' ')]),
        "upper" => ascii(&[(b'A', b'Z')]),
        "word" => ascii(&[(b'0', b'9'), (b'A', b'Z'), (b'_', b'_'), (b'a', b'z')]),
        "xdigit" => ascii(&[(b'0', b'9'), (b'A', b'F'), (b'a', b'f')]),
        _ => return None,
    })
}

fn norm(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, ' ' | '_' | '-')).flat_map(|c| c.to_lowercase()).collect()
}

const GC_ALIASES: &[(&str, &str)] = &[
    ("c", "Other"), ("cc", "Control"), ("cf", "Format"), ("cn", "Unassigned"), ("co", "Private_Use"),
    ("cs", "Surrogate"), ("l", "Letter"), ("lc", "Cased_Letter"), ("ll", "Lowercase_Letter"),
    ("lm", "Modifier_Letter"), ("lo", "Other_Letter"), ("lt", "Titlecase_Letter"), ("lu", "Uppercase_Letter"),
    ("m", "Mark"), ("mc", "Spacing_Mark"), ("me", "Enclosing_Mark"), ("mn", "Nonspacing_Mark"), ("n", "Number"),
    ("nd", "Decimal_Number"), ("nl", "Letter_Number"), ("no", "Other_Number"), ("p", "Punctuation"),
    ("pc", "Connector_Punctuation"), ("pd", "Dash_Punctuation"), ("pe", "Close_Punctuation"),
    ("pf", "Final_Punctuation"), ("pi", "Initial_Punctuation"), ("po", "Other_Punctuation"),
    ("ps", "Open_Punctuation"), ("s", "Symbol"), ("sc", "Currency_Symbol"), ("sk", "Modifier_Symbol"),
    ("sm", "Math_Symbol"), ("so", "Other_Symbol"), ("z", "Separator"), ("zl", "Line_Separator"),
    ("zp", "Paragraph_Separator"), ("zs", "Space_Separator"), ("digit", "Decimal_Number"),
    ("punct", "Punctuation"), ("combiningmark", "Mark"),
];

fn lookup(t: &[(&str, &'static [(char, char)])], want: &str) -> Option<Class> {
    t.iter().find(|(n, _)| norm(n) == want).map(|(_, r)| Class::from_chars(r))
}

fn unicode_class(name: &str) -> Option<Class> {
    let (key, val) = match name.find(|c| c == '=' || c == ':') {
        Some(i) => (Some(norm(&name[..i])), norm(&name[i + 1..])),
        None => (None, norm(name)),
    };
    let gc = |v: &str| -> Option<Class> {
        let v = GC_ALIASES.iter().find(|(a, _)| *a == v).map(|(_, l)| norm(l)).unwrap_or_else(|| v.to_string());
        match v.as_str() {
            "any" => Some(Class(vec![(0, MAX_CHAR)])),
            "assigned" => lookup(tables::general_category::BY_NAME, "unassigned").map(|c| c.negate()),
            "ascii" => Some(Class(vec![(0, 0x7F)])),
            _ => lookup(tables::general_category::BY_NAME, &v),
        }
    };
    let sc = |v: &str| lookup(tables::script::BY_NAME, v);
    match key.as_deref() {
        None => gc(&val).or_else(|| sc(&val)).or_else(|| match val.as_str() {
            "whitespace" | "space" => Some(Class::from_chars(tables::perl_space::WHITE_SPACE)),
            _ => None,
        }),
        Some("gc" | "generalcategory") => gc(&val),
        Some("sc" | "script") => sc(&val),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// syntax tree

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Start,
    End,
    LineStart,
    LineEnd,
    LineStartCrlf,
    LineEndCrlf,
    Word(bool),
    NotWord(bool),
    WordStart(bool),
    WordEnd(bool),
    WordStartHalf(bool),
    WordEndHalf(bool),
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub enum Hir {
    Empty,
    Class(Class),
    Look(Look),
    Concat(Vec<Hir>),
    Alt(Vec<Hir>),
    Repeat { h: Box<Hir>, min: u32, max: Option<u32>, greedy: bool },
    Group { idx: usize, h: Box<Hir> },
}

impl Hir {
    /// Shortest possible match length, as regex-syntax computes it (None: never matches).
    fn min_len(&self) -> Option<usize> {
        match self {
            Hir::Empty | Hir::Look(_) => Some(0),
            Hir::Class(c) => if c.0.is_empty() { None } else { Some(1) },
            Hir::Concat(v) => v.iter().try_fold(0usize, |a, h| Some(a + h.min_len()?)),
            Hir::Alt(v) => v.iter().filter_map(|h| h.min_len()).min(),
            Hir::Repeat { h, min, .. } => if *min == 0 { Some(0) } else { h.min_len().map(|l| l * *min as usize) },
            Hir::Group { h, .. } => h.min_len(),
        }
    }
    fn max_len_zero(&self) -> bool {
        match self {
            Hir::Empty | Hir::Look(_) => true,
            Hir::Class(_) => false,
            Hir::Concat(v) | Hir::Alt(v) => v.iter().all(|h| h.max_len_zero()),
            Hir::Repeat { h, max, .. } => *max == Some(0) || h.max_len_zero(),
            Hir::Group { h, .. } => h.max_len_zero(),
        }
    }
    pub fn groups(&self, out: &mut Vec<usize>) {
        match self {
            Hir::Group { idx, h } => {
                out.push(*idx);
                h.groups(out)
            }
            Hir::Concat(v) | Hir::Alt(v) => v.iter().for_each(|h| h.groups(out)),
            Hir::Repeat { h, .. } => h.groups(out),
            _ => {}
        }
    }
    /// Can this match without consuming a character?
    fn can_be_empty(&self) -> bool {
        match self {
            Hir::Empty | Hir::Look(_) => true,
            Hir::Class(_) => false,
            Hir::Concat(v) => v.iter().all(|h| h.can_be_empty()),
            Hir::Alt(v) => v.iter().any(|h| h.can_be_empty()),
            Hir::Repeat { h, min, .. } => *min == 0 || h.can_be_empty(),
            Hir::Group { h, .. } => h.can_be_empty(),
        }
    }
    /// Characters a non-empty match must start with (None = unknown / any).
    pub fn first(&self) -> Option<Class> {
        if self.can_be_empty() {
            return None;
        }
        match self {
            Hir::Class(c) => Some(c.clone()),
            Hir::Concat(v) => {
                let mut acc = Class::empty();
                for h in v {
                    if let Hir::Look(_) = h {
                        continue;
                    }
                    acc = acc.union(&h.first_or_all()?);
                    if !h.can_be_empty() {
                        return Some(acc);
                    }
                }
                Some(acc)
            }
            Hir::Alt(v) => {
                let mut acc = Class::empty();
                for h in v {
                    acc = acc.union(&h.first()?);
                }
                Some(acc)
            }
            Hir::Repeat { h, .. } | Hir::Group { h, .. } => h.first(),
            _ => None,
        }
    }
    fn first_or_all(&self) -> Option<Class> {
        if let Some(c) = self.first() {
            return Some(c);
        }
        // an element that may be empty contributes its possible first chars
        match self {
            Hir::Repeat { h, .. } | Hir::Group { h, .. } => h.first_or_all(),
            Hir::Alt(v) => {
                let mut acc = Class::empty();
                for h in v {
                    match h {
                        Hir::Empty => {}
                        h => acc = acc.union(&h.first_or_all()?),
                    }
                }
                Some(acc)
            }
            Hir::Concat(v) => {
                let mut acc = Class::empty();
                for h in v {
                    match h {
                        Hir::Look(_) | Hir::Empty => continue,
                        h => {
                            acc = acc.union(&h.first_or_all()?);
                            if !h.can_be_empty() {
                                break;
                            }
                        }
                    }
                }
                Some(acc)
            }
            Hir::Empty | Hir::Look(_) => Some(Class::empty()),
            Hir::Class(c) => Some(c.clone()),
        }
    }
    pub fn anchored_start(&self) -> bool {
        match self {
            Hir::Look(Look::Start) => true,
            Hir::Concat(v) => v.first().map_or(false, |h| h.anchored_start()),
            Hir::Group { h, .. } => h.anchored_start(),
            Hir::Alt(v) => !v.is_empty() && v.iter().all(|h| h.anchored_start()),
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------------
// parser

#[derive(Clone, Copy, Debug, Default)]
pub struct Flags {
    pub i: bool,
    pub m: bool,
    pub s: bool,
    pub u_off: bool,
    pub x: bool,
    pub swap: bool,
    pub crlf: bool,
}

pub struct Options {
    pub flags: Flags,
    pub nest_limit: u32,
    pub octal: bool,
}

pub struct Parsed {
    pub hir: Hir,
    pub names: Vec<Option<String>>,
}

struct Parser<'a> {
    p: &'a str,
    pos: usize,
    names: Vec<Option<String>>,
    nest_limit: u32,
    octal: bool,
}

type R<T> = Result<T, String>;

pub fn parse(pattern: &str, opts: &Options) -> R<Parsed> {
    let mut p = Parser { p: pattern, pos: 0, names: vec![None], nest_limit: opts.nest_limit, octal: opts.octal };
    let mut flags = opts.flags;
    let hir = p.alt(&mut flags, 0)?;
    if p.pos < p.p.len() {
        return Err("unopened group".into());
    }
    let mut present = Vec::new();
    hir.groups(&mut present);
    let mut names = p.names;
    let top = present.iter().copied().max().unwrap_or(0);
    names.truncate(top + 1);
    for (i, n) in names.iter_mut().enumerate() {
        if i > 0 && !present.contains(&i) {
            *n = None;
        }
    }
    Ok(Parsed { hir, names })
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> {
        self.p[self.pos..].chars().next()
    }
    fn peek2(&self) -> Option<char> {
        let mut it = self.p[self.pos..].chars();
        it.next();
        it.next()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }
    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += c.len_utf8();
            true
        } else {
            false
        }
    }
    fn skip_ws(&mut self, f: &Flags) {
        if !f.x {
            return;
        }
        loop {
            match self.peek() {
                Some(c) if c.is_whitespace() => {
                    self.bump();
                }
                Some('#') => {
                    while let Some(c) = self.bump() {
                        if c == '\n' {
                            break;
                        }
                    }
                }
                _ => return,
            }
        }
    }

    fn alt(&mut self, flags: &mut Flags, depth: u32) -> R<Hir> {
        if depth > self.nest_limit {
            return Err("exceed the maximum number of nested parentheses/brackets".into());
        }
        let mut branches = vec![self.concat(flags, depth)?];
        while self.eat('|') {
            branches.push(self.concat(flags, depth)?);
        }
        Ok(if branches.len() == 1 { branches.pop().unwrap() } else { Hir::Alt(branches) })
    }

    fn concat(&mut self, flags: &mut Flags, depth: u32) -> R<Hir> {
        let mut items: Vec<Hir> = Vec::new();
        loop {
            self.skip_ws(flags);
            match self.peek() {
                None | Some('|') | Some(')') => break,
                Some('*') | Some('+') | Some('?') => {
                    if items.is_empty() {
                        return Err("repetition operator missing expression".into());
                    }
                    let c = self.bump().unwrap();
                    let (min, max) = match c {
                        '*' => (0, None),
                        '+' => (1, None),
                        _ => (0, Some(1)),
                    };
                    self.repeat(&mut items, min, max, flags)?;
                }
                Some('{') => {
                    if items.is_empty() {
                        return Err("repetition operator missing expression".into());
                    }
                    self.bump();
                    let (min, max) = self.counted(flags)?;
                    self.repeat(&mut items, min, max, flags)?;
                }
                Some(_) => {
                    if let Some(h) = self.atom(flags, depth)? {
                        items.push(h);
                    } else {
                        // a flag group like (?i): it produced nothing to repeat
                        items.push(Hir::Concat(Vec::new()));
                        if matches!(self.peek(), Some('*' | '+' | '?' | '{')) {
                            return Err("repetition operator missing expression".into());
                        }
                        items.pop();
                    }
                }
            }
        }
        Ok(if items.len() == 1 { items.pop().unwrap() } else { Hir::Concat(items) })
    }

    fn number(&mut self, f: &Flags) -> R<Option<u32>> {
        self.skip_ws(f);
        let start = self.pos;
        while matches!(self.peek(), Some('0'..='9')) {
            self.bump();
        }
        if start == self.pos {
            return Ok(None);
        }
        let n: u32 = self.p[start..self.pos].parse().map_err(|_| "repetition quantifier expects a valid decimal".to_string())?;
        self.skip_ws(f);
        Ok(Some(n))
    }

    fn counted(&mut self, f: &Flags) -> R<(u32, Option<u32>)> {
        let min = self.number(f)?.ok_or("repetition quantifier expects a valid decimal")?;
        let max = if self.eat(',') {
            self.number(f)?
        } else {
            Some(min)
        };
        if !self.eat('}') {
            return Err("repetition quantifier expects a valid decimal".into());
        }
        if let Some(m) = max {
            if min > m {
                return Err("invalid repetition count range, the start must be <= the end".into());
            }
        }
        Ok((min, max))
    }

    fn repeat(&mut self, items: &mut Vec<Hir>, min: u32, max: Option<u32>, f: &Flags) -> R<()> {
        let lazy = self.eat('?');
        let greedy = lazy == f.swap;
        let h = items.pop().unwrap();
        // the same simplifications regex-syntax makes (they change which groups exist)
        let (mut min, mut max) = (min, max);
        if h.max_len_zero() {
            min = min.min(1);
            max = Some(max.map_or(1, |m| m.min(1)));
        }
        items.push(match (min, max) {
            (0, Some(0)) => Hir::Concat(Vec::new()),
            (1, Some(1)) => h,
            _ => Hir::Repeat { h: Box::new(h), min, max, greedy },
        });
        Ok(())
    }

    fn lit(&self, c: char, f: &Flags) -> Hir {
        let cls = Class::single(c);
        Hir::Class(if f.i { cls.case_fold(!f.u_off) } else { cls })
    }

    fn atom(&mut self, flags: &mut Flags, depth: u32) -> R<Option<Hir>> {
        let c = self.bump().unwrap();
        Ok(Some(match c {
            '(' => return self.group(flags, depth),
            '[' => {
                let cls = self.class(flags, depth + 1)?;
                if flags.u_off && !cls.is_ascii() {
                    return Err("pattern can match invalid UTF-8".into());
                }
                Hir::Class(cls)
            }
            '.' => {
                if flags.u_off {
                    return Err("pattern can match invalid UTF-8".into());
                }
                let mut ex = Vec::new();
                if !flags.s {
                    ex.push((b'\n' as u32, b'\n' as u32));
                    if flags.crlf {
                        ex.push((b'\r' as u32, b'\r' as u32));
                    }
                }
                Hir::Class(Class::new(ex).negate())
            }
            '^' => Hir::Look(match (flags.m, flags.crlf) {
                (false, _) => Look::Start,
                (true, false) => Look::LineStart,
                (true, true) => Look::LineStartCrlf,
            }),
            '$' => Hir::Look(match (flags.m, flags.crlf) {
                (false, _) => Look::End,
                (true, false) => Look::LineEnd,
                (true, true) => Look::LineEndCrlf,
            }),
            '\\' => self.escape(flags, false)?,
            ')' => return Err("unopened group".into()),
            c => self.lit(c, flags),
        }))
    }

    fn group(&mut self, flags: &mut Flags, depth: u32) -> R<Option<Hir>> {
        let mut inner = *flags;
        let mut capture: Option<Option<String>> = Some(None);
        if self.eat('?') {
            if self.p[self.pos..].starts_with("P<") || (self.peek() == Some('<') && self.peek2() != Some('=') && self.peek2() != Some('!')) {
                if self.peek() == Some('P') {
                    self.bump();
                }
                self.bump();
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c == '>' {
                        break;
                    }
                    self.bump();
                }
                let name = &self.p[start..self.pos];
                if !self.eat('>') {
                    return Err("unclosed capture group name".into());
                }
                let valid = !name.is_empty()
                    && name.chars().next().map_or(false, |c| c == '_' || c.is_alphabetic())
                    && name.chars().all(|c| c == '_' || c == '.' || c == '[' || c == ']' || c.is_alphanumeric());
                if !valid {
                    return Err("invalid capture group character".into());
                }
                if self.names.iter().any(|n| n.as_deref() == Some(name)) {
                    return Err("duplicate capture group name".into());
                }
                capture = Some(Some(name.to_string()));
            } else {
                // flags
                let mut neg = false;
                let mut any = false;
                loop {
                    let c = self.bump().ok_or("unclosed group")?;
                    let v = !neg;
                    match c {
                        'i' => inner.i = v,
                        'm' => inner.m = v,
                        's' => inner.s = v,
                        'u' => inner.u_off = !v,
                        'x' => inner.x = v,
                        'U' => inner.swap = v,
                        'R' => inner.crlf = v,
                        '-' => {
                            if neg {
                                return Err("repeated negation".into());
                            }
                            neg = true;
                            any = false;
                            continue;
                        }
                        ':' => {
                            if neg && !any {
                                return Err("expected flag but got end".into());
                            }
                            capture = None;
                            break;
                        }
                        ')' => {
                            if neg && !any {
                                return Err("expected flag but got end".into());
                            }
                            *flags = inner;
                            return Ok(None);
                        }
                        '<' | '=' | '!' => return Err("look-around, including look-ahead and look-behind, is not supported".into()),
                        _ => return Err("unrecognized flag".into()),
                    }
                    any = true;
                }
            }
        }
        let idx = if let Some(name) = capture {
            self.names.push(name);
            Some(self.names.len() - 1)
        } else {
            None
        };
        let h = self.alt(&mut inner, depth + 1)?;
        if !self.eat(')') {
            return Err("unclosed group".into());
        }
        Ok(Some(match idx {
            Some(idx) => Hir::Group { idx, h: Box::new(h) },
            None => h,
        }))
    }

    fn hex(&mut self, digits: usize) -> R<char> {
        let v = if self.eat('{') {
            let start = self.pos;
            while self.peek().map_or(false, |c| c != '}') {
                self.bump();
            }
            let s = &self.p[start..self.pos];
            if !self.eat('}') {
                return Err("unclosed hexadecimal literal".into());
            }
            if s.is_empty() || s.len() > 8 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid hexadecimal digit".into());
            }
            u32::from_str_radix(s, 16).unwrap()
        } else {
            let mut v = 0u32;
            for _ in 0..digits {
                let d = self.bump().and_then(|c| c.to_digit(16)).ok_or("invalid hexadecimal digit")?;
                v = v * 16 + d;
            }
            v
        };
        char::from_u32(v).ok_or_else(|| "hexadecimal literal is not a Unicode scalar value".into())
    }

    fn unicode_prop(&mut self, neg: bool, f: &Flags) -> R<Class> {
        if f.u_off {
            return Err("Unicode not allowed here".into());
        }
        let name: String = if self.eat('{') {
            let start = self.pos;
            while self.peek().map_or(false, |c| c != '}') {
                self.bump();
            }
            let s = self.p[start..self.pos].to_string();
            if !self.eat('}') {
                return Err("unclosed Unicode class".into());
            }
            s
        } else {
            self.bump().ok_or("incomplete escape sequence")?.to_string()
        };
        let (neg, name) = match name.strip_prefix('^') {
            Some(n) => (!neg, n.to_string()),
            None => (neg, name),
        };
        let (neg, name) = match name.find("!=") {
            Some(i) => (!neg, format!("{}={}", &name[..i], &name[i + 2..])),
            None => (neg, name),
        };
        let mut c = unicode_class(&name).ok_or("Unicode property not found")?;
        if f.i {
            c = c.case_fold(true);
        }
        Ok(if neg { c.negate() } else { c })
    }

    /// After a backslash. `in_class` limits what is allowed.
    fn escape(&mut self, f: &Flags, in_class: bool) -> R<Hir> {
        let c = self.bump().ok_or("incomplete escape sequence")?;
        let u = !f.u_off;
        let lit = |c: char| Ok(Hir::Class(if f.i { Class::single(c).case_fold(u) } else { Class::single(c) }));
        let look = |l: Look| if in_class { Err("escape sequence not allowed in class".to_string()) } else { Ok(Hir::Look(l)) };
        match c {
            'd' | 's' | 'w' => Ok(Hir::Class(perl_class(c, u))),
            'D' | 'S' | 'W' => {
                if !u {
                    return Err("pattern can match invalid UTF-8".into());
                }
                Ok(Hir::Class(perl_class(c.to_ascii_lowercase(), u).negate()))
            }
            'p' | 'P' => Ok(Hir::Class(self.unicode_prop(c == 'P', f)?)),
            'n' => lit('\n'),
            't' => lit('\t'),
            'r' => lit('\r'),
            'f' => lit('\x0C'),
            'v' => lit('\x0B'),
            'a' => lit('\x07'),
            'e' => lit('\x1B'),
            'x' => lit(self.hex(2)?),
            'u' => lit(self.hex(4)?),
            'U' => lit(self.hex(8)?),
            'A' => look(Look::Start),
            'z' => look(Look::End),
            '<' => look(Look::WordStart(u)),
            '>' => look(Look::WordEnd(u)),
            'b' => {
                if !in_class && self.peek() == Some('{') {
                    let rest = &self.p[self.pos..];
                    for (k, l) in [
                        ("{start}", Look::WordStart(u)),
                        ("{end}", Look::WordEnd(u)),
                        ("{start-half}", Look::WordStartHalf(u)),
                        ("{end-half}", Look::WordEndHalf(u)),
                    ] {
                        if rest.starts_with(k) {
                            self.pos += k.len();
                            return look(l);
                        }
                    }
                    // `\b{` followed by something else: a repetition of \b
                }
                look(Look::Word(u))
            }
            'B' => look(Look::NotWord(u)),
            '0'..='7' if self.octal => {
                let mut v = c.to_digit(8).unwrap();
                for _ in 0..2 {
                    match self.peek().and_then(|c| c.to_digit(8)) {
                        Some(d) => {
                            v = v * 8 + d;
                            self.bump();
                        }
                        None => break,
                    }
                }
                lit(char::from_u32(v).unwrap())
            }
            '0'..='9' => Err("backreferences are not supported".into()),
            c if c.is_ascii() && !c.is_ascii_alphanumeric() => lit(c),
            _ => Err("unrecognized escape sequence".into()),
        }
    }

    fn class_char(&mut self, f: &Flags) -> R<Option<char>> {
        // a single character usable as a range endpoint
        match self.peek() {
            Some('\\') => {
                let save = self.pos;
                self.bump();
                let c = self.peek();
                match c {
                    Some('d' | 's' | 'w' | 'D' | 'S' | 'W' | 'p' | 'P') => {
                        self.pos = save;
                        Ok(None)
                    }
                    _ => {
                        let mut g = *f;
                        g.i = false;
                        match self.escape(&g, true)? {
                            Hir::Class(c) if c.0.len() == 1 && c.0[0].0 == c.0[0].1 => Ok(char::from_u32(c.0[0].0)),
                            _ => Err("escape sequence not allowed in class".into()),
                        }
                    }
                }
            }
            Some(c) => {
                self.bump();
                Ok(Some(c))
            }
            None => Err("unclosed character class".into()),
        }
    }

    fn class(&mut self, f: &Flags, depth: u32) -> R<Class> {
        if depth > self.nest_limit {
            return Err("exceed the maximum number of nested parentheses/brackets".into());
        }
        let neg = self.eat('^');
        let mut acc = self.class_union(f, depth, true)?;
        loop {
            self.skip_ws_class(f);
            let rest = &self.p[self.pos..];
            let op = if rest.starts_with("&&") {
                1
            } else if rest.starts_with("--") {
                2
            } else if rest.starts_with("~~") {
                3
            } else {
                0
            };
            if op == 0 {
                break;
            }
            self.pos += 2;
            let rhs = self.class_union(f, depth, false)?;
            acc = match op {
                1 => acc.intersect(&rhs),
                2 => acc.difference(&rhs),
                _ => acc.symmetric_difference(&rhs),
            };
        }
        if !self.eat(']') {
            return Err("unclosed character class".into());
        }
        if f.i {
            acc = acc.case_fold(!f.u_off);
        }
        Ok(if neg { acc.negate() } else { acc })
    }

    fn skip_ws_class(&mut self, f: &Flags) {
        if f.x {
            while self.peek().map_or(false, |c| c.is_whitespace()) {
                self.bump();
            }
        }
    }

    fn class_union(&mut self, f: &Flags, depth: u32, first: bool) -> R<Class> {
        let mut acc = Class::empty();
        let mut leading = first;
        loop {
            self.skip_ws_class(f);
            let rest = &self.p[self.pos..];
            match self.peek() {
                None => return Err("unclosed character class".into()),
                Some(']') if !leading => break,
                _ if !leading && (rest.starts_with("&&") || rest.starts_with("--") || rest.starts_with("~~")) => break,
                Some('[') => {
                    if rest.starts_with("[:") {
                        if let Some(end) = rest.find(":]") {
                            let inner = &rest[2..end];
                            let (neg, name) = match inner.strip_prefix('^') {
                                Some(n) => (true, n),
                                None => (false, inner),
                            };
                            if let Some(c) = posix_class(name) {
                                self.pos += end + 2;
                                let c = if neg { c.negate() } else { c };
                                acc = acc.union(&c);
                                leading = false;
                                continue;
                            }
                        }
                    }
                    self.bump();
                    let mut g = *f;
                    g.i = false;
                    acc = acc.union(&self.class(&g, depth + 1)?);
                }
                Some('\\') if matches!(self.peek2(), Some('d' | 's' | 'w' | 'D' | 'S' | 'W' | 'p' | 'P')) => {
                    self.bump();
                    let mut g = *f;
                    g.i = false;
                    match self.escape(&g, true)? {
                        Hir::Class(c) => acc = acc.union(&c),
                        _ => unreachable!(),
                    }
                }
                _ => {
                    let a = self.class_char(f)?.ok_or("unclosed character class")?;
                    let save = self.pos;
                    if self.eat('-') && self.peek() != Some(']') && self.peek().is_some() {
                        let b = self.class_char(f)?.ok_or("invalid range")?;
                        if a > b {
                            return Err("invalid character class range, the start must be <= the end".into());
                        }
                        acc = acc.union(&Class(vec![(a as u32, b as u32)]));
                    } else {
                        self.pos = save;
                        acc = acc.union(&Class::single(a));
                    }
                }
            }
            leading = false;
        }
        Ok(acc)
    }
}

// ---------------------------------------------------------------------------
// program

#[derive(Clone, Debug)]
pub enum Inst {
    Char(u32),
    Class(Box<[(u32, u32)]>),
    Split(usize, usize),
    Jmp(usize),
    Save(usize),
    Look(Look),
    Match,
}

pub struct Compiler {
    pub prog: Vec<Inst>,
    limit: usize,
}

impl Compiler {
    pub fn compile(hir: &Hir, limit: usize) -> Result<Vec<Inst>, usize> {
        let mut c = Compiler { prog: Vec::new(), limit };
        c.push(Inst::Save(0))?;
        c.emit(hir)?;
        c.push(Inst::Save(1))?;
        c.push(Inst::Match)?;
        Ok(c.prog)
    }
    fn push(&mut self, i: Inst) -> Result<usize, usize> {
        if self.prog.len() * std::mem::size_of::<Inst>() > self.limit {
            return Err(self.limit);
        }
        self.prog.push(i);
        Ok(self.prog.len() - 1)
    }
    fn emit(&mut self, h: &Hir) -> Result<(), usize> {
        match h {
            Hir::Empty => {}
            Hir::Class(c) => {
                if c.0.len() == 1 && c.0[0].0 == c.0[0].1 {
                    self.push(Inst::Char(c.0[0].0))?;
                } else {
                    self.push(Inst::Class(c.0.clone().into_boxed_slice()))?;
                }
            }
            Hir::Look(l) => {
                self.push(Inst::Look(*l))?;
            }
            Hir::Concat(v) => {
                for h in v {
                    self.emit(h)?;
                }
            }
            Hir::Alt(v) => {
                let mut jumps = Vec::new();
                for (i, h) in v.iter().enumerate() {
                    if i + 1 < v.len() {
                        let split = self.push(Inst::Split(0, 0))?;
                        self.emit(h)?;
                        jumps.push(self.push(Inst::Jmp(0))?);
                        let next = self.prog.len();
                        self.prog[split] = Inst::Split(split + 1, next);
                    } else {
                        self.emit(h)?;
                    }
                }
                let end = self.prog.len();
                for j in jumps {
                    self.prog[j] = Inst::Jmp(end);
                }
            }
            Hir::Group { idx, h } => {
                self.push(Inst::Save(idx * 2))?;
                self.emit(h)?;
                self.push(Inst::Save(idx * 2 + 1))?;
            }
            Hir::Repeat { h, min, max, greedy } => {
                match max {
                    None => {
                        // x{n,} = x{n-1} x+ and x* = (x+)?, as regex-automata compiles it
                        for _ in 1..(*min).max(1) {
                            self.emit(h)?;
                        }
                        if *min == 0 && h.min_len().map_or(false, |l| l > 0) {
                            // U: split(body, end); body; jmp U
                            let u = self.push(Inst::Split(0, 0))?;
                            self.emit(h)?;
                            self.push(Inst::Jmp(u))?;
                            let end = self.prog.len();
                            self.prog[u] = if *greedy { Inst::Split(u + 1, end) } else { Inst::Split(end, u + 1) };
                            return Ok(());
                        }
                        let skip = if *min == 0 { Some(self.push(Inst::Split(0, 0))?) } else { None };
                        let body = self.prog.len();
                        self.emit(h)?;
                        let back = self.push(Inst::Split(0, 0))?;
                        let end = self.prog.len();
                        self.prog[back] = if *greedy { Inst::Split(body, end) } else { Inst::Split(end, body) };
                        if let Some(s) = skip {
                            self.prog[s] = if *greedy { Inst::Split(body, end) } else { Inst::Split(end, body) };
                        }
                    }
                    Some(max) => {
                        for _ in 0..*min {
                            self.emit(h)?;
                        }
                        let mut splits = Vec::new();
                        for _ in *min..*max {
                            splits.push(self.push(Inst::Split(0, 0))?);
                            self.emit(h)?;
                        }
                        let end = self.prog.len();
                        for s in splits {
                            self.prog[s] = if *greedy { Inst::Split(s + 1, end) } else { Inst::Split(end, s + 1) };
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Pike VM

fn is_word(c: Option<char>, unicode: bool) -> bool {
    match c {
        None => false,
        Some(c) if unicode => {
            if c.is_ascii() {
                c.is_ascii_alphanumeric() || c == '_'
            } else {
                let t = tables::perl_word::PERL_WORD;
                t.binary_search_by(|&(a, b)| {
                    if b < c {
                        std::cmp::Ordering::Less
                    } else if a > c {
                        std::cmp::Ordering::Greater
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .is_ok()
            }
        }
        Some(c) => c.is_ascii_alphanumeric() || c == '_',
    }
}

fn look_holds(l: Look, text: &str, pos: usize) -> bool {
    let prev = text[..pos].chars().next_back();
    let next = text[pos..].chars().next();
    match l {
        Look::Start => pos == 0,
        Look::End => pos == text.len(),
        Look::LineStart => prev.map_or(true, |c| c == '\n'),
        Look::LineEnd => next.map_or(true, |c| c == '\n'),
        Look::LineStartCrlf => match prev {
            None | Some('\n') => true,
            Some('\r') => next != Some('\n'),
            _ => false,
        },
        Look::LineEndCrlf => match next {
            None | Some('\r') => true,
            Some('\n') => prev != Some('\r'),
            _ => false,
        },
        Look::Word(u) => is_word(prev, u) != is_word(next, u),
        Look::NotWord(u) => is_word(prev, u) == is_word(next, u),
        Look::WordStart(u) => !is_word(prev, u) && is_word(next, u),
        Look::WordEnd(u) => is_word(prev, u) && !is_word(next, u),
        Look::WordStartHalf(u) => !is_word(prev, u),
        Look::WordEndHalf(u) => !is_word(next, u),
    }
}

const NONE: usize = usize::MAX;

struct Threads {
    dense: Vec<usize>,
    seen: Vec<u32>,
    gen: u32,
    slots: Vec<usize>,
}

impl Threads {
    fn new(n: usize, nslots: usize) -> Threads {
        Threads { dense: Vec::new(), seen: vec![0; n], gen: 1, slots: vec![NONE; n * nslots] }
    }
    fn clear(&mut self) {
        self.dense.clear();
        self.gen = self.gen.wrapping_add(1);
        if self.gen == 0 {
            self.seen.iter_mut().for_each(|s| *s = 0);
            self.gen = 1;
        }
    }
}

enum Frame {
    Explore(usize),
    Restore(usize, usize),
}

pub struct Program {
    pub insts: Vec<Inst>,
    pub nslots: usize,
    pub first: Option<Class>,
    pub anchored: bool,
}

impl Program {
    /// Leftmost-first search from `start`. `nslots` of the result are filled
    /// (pass 2 for just the overall match). `earliest` stops at the first
    /// match state seen.
    pub fn search(&self, text: &str, start: usize, nslots: usize, earliest: bool) -> Option<Vec<usize>> {
        let ns = nslots.min(self.nslots).max(2);
        let n = self.insts.len();
        let mut clist = Threads::new(n, ns);
        let mut nlist = Threads::new(n, ns);
        let mut stack = Vec::new();
        let mut tmp = vec![NONE; ns];
        let mut best: Option<Vec<usize>> = None;
        let mut pos = start;
        let me = SearchCtx { p: self, ns };
        loop {
            if clist.dense.is_empty() {
                // marks left by a closure that died at an earlier position must not block this one
                clist.clear();
            }
            if best.is_none() && clist.dense.is_empty() {
                if self.anchored && pos > 0 {
                    break;
                }
                if let Some(first) = &self.first {
                    // jump to the next position where a match could start
                    match text[pos..].char_indices().find(|&(_, c)| first.contains(c as u32)) {
                        Some((i, _)) => pos += i,
                        None => break,
                    }
                }
            }
            if best.is_none() && !(self.anchored && pos > 0) {
                tmp.iter_mut().for_each(|s| *s = NONE);
                me.add(&mut clist, &mut stack, 0, &mut tmp, text, pos);
            }
            let c = text[pos..].chars().next();
            let clen = c.map_or(0, |c| c.len_utf8());
            if clist.dense.is_empty() {
                if c.is_none() || best.is_some() {
                    break;
                }
                clist.clear();
                pos += clen;
                continue;
            }
            let mut i = 0;
            while i < clist.dense.len() {
                let pc = clist.dense[i];
                i += 1;
                let ok = match (&self.insts[pc], c) {
                    (Inst::Match, _) => {
                        best = Some(clist.slots[pc * ns..pc * ns + ns].to_vec());
                        if earliest {
                            let mut b = best.unwrap();
                            b[1] = pos;
                            return Some(b);
                        }
                        break;
                    }
                    (Inst::Char(x), Some(c)) => *x == c as u32,
                    (Inst::Class(r), Some(c)) => {
                        let c = c as u32;
                        r.binary_search_by(|&(a, b)| {
                            if b < c {
                                std::cmp::Ordering::Less
                            } else if a > c {
                                std::cmp::Ordering::Greater
                            } else {
                                std::cmp::Ordering::Equal
                            }
                        })
                        .is_ok()
                    }
                    _ => false,
                };
                if ok {
                    tmp.copy_from_slice(&clist.slots[pc * ns..pc * ns + ns]);
                    me.add(&mut nlist, &mut stack, pc + 1, &mut tmp, text, pos + clen);
                }
            }
            std::mem::swap(&mut clist, &mut nlist);
            nlist.clear();
            if c.is_none() {
                break;
            }
            pos += clen;
        }
        best
    }
}

struct SearchCtx<'a> {
    p: &'a Program,
    ns: usize,
}
impl SearchCtx<'_> {
    fn add(&self, list: &mut Threads, stack: &mut Vec<Frame>, pc: usize, slots: &mut [usize], text: &str, pos: usize) {
        let ns = self.ns;
        stack.push(Frame::Explore(pc));
        while let Some(f) = stack.pop() {
            match f {
                Frame::Restore(i, v) => slots[i] = v,
                Frame::Explore(pc) => {
                    if list.seen[pc] == list.gen {
                        continue;
                    }
                    list.seen[pc] = list.gen;
                    match &self.p.insts[pc] {
                        Inst::Jmp(t) => stack.push(Frame::Explore(*t)),
                        Inst::Split(a, b) => {
                            stack.push(Frame::Explore(*b));
                            stack.push(Frame::Explore(*a));
                        }
                        Inst::Save(i) => {
                            if *i < ns {
                                stack.push(Frame::Restore(*i, slots[*i]));
                                slots[*i] = pos;
                            }
                            stack.push(Frame::Explore(pc + 1));
                        }
                        Inst::Look(l) => {
                            if look_holds(*l, text, pos) {
                                stack.push(Frame::Explore(pc + 1));
                            }
                        }
                        Inst::Char(_) | Inst::Class(_) | Inst::Match => {
                            list.dense.push(pc);
                            list.slots[pc * ns..pc * ns + ns].copy_from_slice(slots);
                        }
                    }
                }
            }
        }
    }
}
