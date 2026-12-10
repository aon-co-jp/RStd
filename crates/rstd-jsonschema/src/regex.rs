//! 依存ゼロの小さな正規表現(ECMA-262 の部分集合)。
//! A tiny dependency-free regex (subset of ECMA-262).
//!
//! 対応: リテラル, `.`, `[...]`/`[^...]`(範囲), `\d \D \w \W \s \S`, エスケープ,
//! `^ $`, `( )`, `(?: )`, `|`, `* + ? {n} {n,} {n,m}`(と `?` 付きの非貪欲)。
//! `\p{L}`・`\p{Lu}`・`\p{Ll}`・`\p{N}`(とその長い名前、`\P`)は char の分類で近似する。
//! 非対応(エラー): 先読み/後読み, 後方参照, 名前付きグループ, `\b`, その他の `\p{..}` など。
//! 照合は未アンカーの検索。位置集合で評価するので最悪でも多項式時間。手数の上限を超えたら `Err(TooComplex)`。

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegexError {
    Unsupported(String),
    Syntax(String),
    TooComplex,
}

impl std::fmt::Display for RegexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegexError::Unsupported(s) => write!(f, "unsupported regex feature: {s}"),
            RegexError::Syntax(s) => write!(f, "regex syntax error: {s}"),
            RegexError::TooComplex => write!(f, "regex step budget exceeded"),
        }
    }
}

#[derive(Debug, Clone)]
enum ClassItem {
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
    /// `\p{..}` / `\P{..}`(近似: Letter は char::is_alphabetic など)
    Prop(PropKind, bool),
}

#[derive(Debug, Clone, Copy)]
enum PropKind {
    Letter,
    Upper,
    Lower,
    Number,
}

#[derive(Debug, Clone)]
enum Node {
    Char(char),
    Any,
    Class(Vec<ClassItem>, bool),
    Start,
    End,
    Group(Box<Node>),
    Alt(Vec<Node>),
    Concat(Vec<Node>),
    Repeat(Box<Node>, u32, Option<u32>, bool),
}

#[derive(Debug, Clone)]
pub struct Regex {
    node: Node,
}

const STEP_LIMIT: u64 = 1_000_000;

impl Regex {
    pub fn new(pat: &str) -> Result<Regex, RegexError> {
        let chars: Vec<char> = pat.chars().collect();
        let mut p = Parser { c: &chars, i: 0 };
        let node = p.alt()?;
        if p.i != chars.len() {
            return Err(RegexError::Syntax(format!("unexpected ')' at {}", p.i)));
        }
        Ok(Regex { node })
    }

    /// 文字列のどこかに一致するか(ECMA の `test` と同じ)。
    pub fn is_match(&self, s: &str) -> Result<bool, RegexError> {
        let text: Vec<char> = s.chars().collect();
        let mut m = Matcher { t: &text, steps: 0 };
        let starts: Vec<usize> = (0..=text.len()).collect();
        Ok(!m.ends(&self.node, &starts)?.is_empty())
    }
}

struct Parser<'a> {
    c: &'a [char],
    i: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }
    fn alt(&mut self) -> Result<Node, RegexError> {
        let mut branches = vec![self.concat()?];
        while self.peek() == Some('|') {
            self.i += 1;
            branches.push(self.concat()?);
        }
        Ok(if branches.len() == 1 { branches.pop().unwrap() } else { Node::Alt(branches) })
    }
    fn concat(&mut self) -> Result<Node, RegexError> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.atom()?;
            items.push(self.quant(atom)?);
        }
        Ok(Node::Concat(items))
    }
    fn number(&mut self) -> Option<u32> {
        let s = self.i;
        while matches!(self.peek(), Some('0'..='9')) {
            self.i += 1;
        }
        if s == self.i {
            return None;
        }
        self.c[s..self.i].iter().collect::<String>().parse().ok()
    }
    fn quant(&mut self, atom: Node) -> Result<Node, RegexError> {
        let (min, max) = match self.peek() {
            Some('*') => { self.i += 1; (0, None) }
            Some('+') => { self.i += 1; (1, None) }
            Some('?') => { self.i += 1; (0, Some(1)) }
            Some('{') => {
                let save = self.i;
                self.i += 1;
                match self.number() {
                    Some(n) => {
                        let r = if self.peek() == Some('}') {
                            self.i += 1;
                            Some((n, Some(n)))
                        } else if self.peek() == Some(',') {
                            self.i += 1;
                            let m = self.number();
                            if self.peek() == Some('}') { self.i += 1; Some((n, m)) } else { None }
                        } else { None };
                        match r {
                            Some(v) => v,
                            None => return Err(RegexError::Syntax("bad {} quantifier".into())),
                        }
                    }
                    None => { self.i = save; return Err(RegexError::Unsupported("literal '{'".into())); }
                }
            }
            _ => return Ok(atom),
        };
        if let Some(m) = max {
            if m < min { return Err(RegexError::Syntax("quantifier max < min".into())); }
        }
        if matches!(atom, Node::Start | Node::End) {
            return Err(RegexError::Syntax("quantified anchor".into()));
        }
        let lazy = if self.peek() == Some('?') { self.i += 1; true } else { false };
        if matches!(self.peek(), Some('*' | '+' | '?' | '{')) {
            return Err(RegexError::Syntax("nested quantifier".into()));
        }
        Ok(Node::Repeat(Box::new(atom), min, max, lazy))
    }
    fn atom(&mut self) -> Result<Node, RegexError> {
        let c = self.peek().unwrap();
        self.i += 1;
        Ok(match c {
            '.' => Node::Any,
            '^' => Node::Start,
            '$' => Node::End,
            '(' => {
                if self.peek() == Some('?') {
                    if self.c.get(self.i + 1) == Some(&':') {
                        self.i += 2;
                    } else {
                        return Err(RegexError::Unsupported("(?...) group".into()));
                    }
                }
                let inner = self.alt()?;
                if self.peek() != Some(')') {
                    return Err(RegexError::Syntax("missing ')'".into()));
                }
                self.i += 1;
                Node::Group(Box::new(inner))
            }
            '[' => self.class()?,
            '\\' => self.escape(false)?,
            '*' | '+' | '?' => return Err(RegexError::Syntax("nothing to repeat".into())),
            '{' | '}' | ']' => return Err(RegexError::Unsupported(format!("literal '{c}'"))),
            _ => Node::Char(c),
        })
    }
    fn escape(&mut self, in_class: bool) -> Result<Node, RegexError> {
        let c = self.peek().ok_or_else(|| RegexError::Syntax("trailing '\\'".into()))?;
        self.i += 1;
        let cls = |it| Node::Class(vec![it], false);
        Ok(match c {
            'd' => cls(ClassItem::Digit(true)),
            'D' => cls(ClassItem::Digit(false)),
            'w' => cls(ClassItem::Word(true)),
            'W' => cls(ClassItem::Word(false)),
            's' => cls(ClassItem::Space(true)),
            'S' => cls(ClassItem::Space(false)),
            'n' => Node::Char('\n'),
            't' => Node::Char('\t'),
            'r' => Node::Char('\r'),
            'f' => Node::Char('\x0c'),
            'v' => Node::Char('\x0b'),
            '0' => Node::Char('\0'),
            'b' if in_class => Node::Char('\x08'),
            'p' | 'P' => {
                if self.peek() != Some('{') {
                    return Err(RegexError::Syntax("\\p needs {..}".into()));
                }
                let start = self.i + 1;
                let end = start + self.c[start..].iter().position(|&x| x == '}').ok_or_else(|| RegexError::Syntax("missing '}'".into()))?;
                let name: String = self.c[start..end].iter().collect();
                self.i = end + 1;
                let k = match name.as_str() {
                    "L" | "Letter" => PropKind::Letter,
                    "Lu" | "Uppercase_Letter" => PropKind::Upper,
                    "Ll" | "Lowercase_Letter" => PropKind::Lower,
                    "N" | "Number" | "Nd" | "Decimal_Number" | "digit" => PropKind::Number,
                    _ => return Err(RegexError::Unsupported(format!("unicode property \\p{{{name}}}"))),
                };
                cls(ClassItem::Prop(k, c == 'p'))
            }
            'c' => match self.peek() {
                Some(l) if l.is_ascii_alphabetic() => {
                    self.i += 1;
                    Node::Char(char::from(l as u8 % 32))
                }
                _ => return Err(RegexError::Unsupported("\\c without a letter".into())),
            },
            'x' => Node::Char(self.hex(2)?),
            'u' => Node::Char(self.hex(4)?),
            c if c.is_ascii_alphanumeric() => {
                return Err(RegexError::Unsupported(format!("escape \\{c}")))
            }
            c => Node::Char(c),
        })
    }
    fn hex(&mut self, n: usize) -> Result<char, RegexError> {
        if self.i + n > self.c.len() {
            return Err(RegexError::Syntax("short hex escape".into()));
        }
        let s: String = self.c[self.i..self.i + n].iter().collect();
        self.i += n;
        u32::from_str_radix(&s, 16)
            .ok()
            .and_then(char::from_u32)
            .ok_or_else(|| RegexError::Unsupported("hex escape (surrogate?)".into()))
    }
    fn class(&mut self) -> Result<Node, RegexError> {
        let neg = if self.peek() == Some('^') { self.i += 1; true } else { false };
        let mut items = Vec::new();
        let mut first = true;
        loop {
            let c = self.peek().ok_or_else(|| RegexError::Syntax("missing ']'".into()))?;
            if c == ']' && !first {
                self.i += 1;
                break;
            }
            first = false;
            let lo = self.class_atom()?;
            if self.peek() == Some('-') && self.c.get(self.i + 1).is_some_and(|&x| x != ']') {
                self.i += 1;
                let hi = self.class_atom()?;
                match (lo, hi) {
                    (Ok(a), Ok(b)) if a <= b => items.push(ClassItem::Range(a, b)),
                    (Ok(_), Ok(_)) => return Err(RegexError::Syntax("range out of order".into())),
                    _ => return Err(RegexError::Unsupported("class escape in range".into())),
                }
            } else {
                match lo {
                    Ok(a) => items.push(ClassItem::Range(a, a)),
                    Err(it) => items.push(it),
                }
            }
        }
        Ok(Node::Class(items, neg))
    }
    fn class_atom(&mut self) -> Result<Result<char, ClassItem>, RegexError> {
        let c = self.peek().unwrap();
        self.i += 1;
        if c != '\\' {
            return Ok(Ok(c));
        }
        match self.escape(true)? {
            Node::Char(ch) => Ok(Ok(ch)),
            Node::Class(mut v, _) => Ok(Err(v.pop().unwrap())),
            _ => unreachable!(),
        }
    }
}

fn is_space(c: char) -> bool {
    c.is_whitespace() || c == '\u{feff}'
}

fn class_has(items: &[ClassItem], c: char) -> bool {
    items.iter().any(|it| match *it {
        ClassItem::Range(a, b) => a <= c && c <= b,
        ClassItem::Digit(p) => c.is_ascii_digit() == p,
        ClassItem::Word(p) => (c.is_ascii_alphanumeric() || c == '_') == p,
        ClassItem::Space(p) => is_space(c) == p,
        ClassItem::Prop(k, p) => {
            (match k {
                PropKind::Letter => c.is_alphabetic() && !c.is_numeric(),
                PropKind::Upper => c.is_uppercase(),
                PropKind::Lower => c.is_lowercase(),
                PropKind::Number => c.is_numeric(),
            }) == p
        }
    })
}

struct Matcher<'a> {
    t: &'a [char],
    steps: u64,
}

/// 位置の集合で照合する(捕獲が不要なので多項式時間、ReDoS にならない)。
impl<'a> Matcher<'a> {
    fn tick(&mut self, n: usize) -> Result<(), RegexError> {
        self.steps += n as u64 + 1;
        if self.steps > STEP_LIMIT { Err(RegexError::TooComplex) } else { Ok(()) }
    }

    fn ends(&mut self, n: &Node, starts: &[usize]) -> Result<Vec<usize>, RegexError> {
        self.tick(starts.len())?;
        let len = self.t.len();
        let mut out: Vec<usize> = match n {
            Node::Char(c) => starts.iter().filter(|&&i| self.t.get(i) == Some(c)).map(|i| i + 1).collect(),
            Node::Any => starts
                .iter()
                .filter(|&&i| matches!(self.t.get(i), Some(&c) if !matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')))
                .map(|i| i + 1)
                .collect(),
            Node::Class(items, neg) => starts
                .iter()
                .filter(|&&i| matches!(self.t.get(i), Some(&c) if class_has(items, c) != *neg))
                .map(|i| i + 1)
                .collect(),
            Node::Start => starts.iter().copied().filter(|&i| i == 0).collect(),
            Node::End => starts.iter().copied().filter(|&i| i == len).collect(),
            Node::Group(inner) => self.ends(inner, starts)?,
            Node::Alt(bs) => {
                let mut v = Vec::new();
                for b in bs {
                    v.extend(self.ends(b, starts)?);
                }
                v
            }
            Node::Concat(items) => {
                let mut cur = starts.to_vec();
                for it in items {
                    if cur.is_empty() {
                        break;
                    }
                    cur = self.ends(it, &cur)?;
                }
                cur
            }
            Node::Repeat(inner, min, max, _lazy) => {
                let mut cur = starts.to_vec();
                for _ in 0..*min {
                    if cur.is_empty() {
                        break;
                    }
                    cur = self.ends(inner, &cur)?;
                    norm(&mut cur);
                }
                let mut all = cur.clone();
                let mut seen = vec![false; len + 1];
                for &i in &all {
                    seen[i] = true;
                }
                let mut count = *min;
                while !cur.is_empty() && max.map_or(true, |m| count < m) {
                    let next = self.ends(inner, &cur)?;
                    cur = next.into_iter().filter(|&i| !std::mem::replace(&mut seen[i], true)).collect();
                    norm(&mut cur);
                    all.extend(&cur);
                    count += 1;
                }
                all
            }
        };
        norm(&mut out);
        Ok(out)
    }
}

fn norm(v: &mut Vec<usize>) {
    v.sort_unstable();
    v.dedup();
}
