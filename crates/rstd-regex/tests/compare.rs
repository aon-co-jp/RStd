//! Compares rstd-regex with regex 1.13.2 on the same patterns and haystacks.

use regex as ours;
use regex_ref as theirs;

fn spans_ours(re: &ours::Regex, h: &str) -> Vec<Vec<Option<(usize, usize)>>> {
    re.captures_iter(h).map(|c| c.iter().map(|m| m.map(|m| (m.start(), m.end()))).collect()).collect()
}
fn spans_theirs(re: &theirs::Regex, h: &str) -> Vec<Vec<Option<(usize, usize)>>> {
    re.captures_iter(h).map(|c| c.iter().map(|m| m.map(|m| (m.start(), m.end()))).collect()).collect()
}

fn check(pat: &str, hays: &[&str]) {
    let a = ours::Regex::new(pat);
    let b = theirs::Regex::new(pat);
    assert_eq!(a.is_ok(), b.is_ok(), "compile {pat:?}: ours {:?} theirs {:?}", a.as_ref().err(), b.as_ref().err());
    let (Ok(a), Ok(b)) = (a, b) else { return };
    assert_eq!(a.captures_len(), b.captures_len(), "{pat:?}");
    assert_eq!(a.capture_names().collect::<Vec<_>>(), b.capture_names().collect::<Vec<_>>(), "{pat:?}");
    for h in hays {
        assert_eq!(a.is_match(h), b.is_match(h), "is_match {pat:?} on {h:?}");
        let fa: Vec<_> = a.find_iter(h).map(|m| m.range()).collect();
        let fb: Vec<_> = b.find_iter(h).map(|m| m.range()).collect();
        assert_eq!(fa, fb, "find_iter {pat:?} on {h:?}");
        assert_eq!(spans_ours(&a, h), spans_theirs(&b, h), "captures {pat:?} on {h:?}");
        // the end reported by shortest_match depends on the engine; only presence is fixed
        assert_eq!(a.shortest_match(h).is_some(), b.shortest_match(h).is_some(), "shortest {pat:?} on {h:?}");
        for rep in ["<$0>", "$1-${1}x$$", "[$name]", "${2}$9$", "plain"] {
            assert_eq!(a.replace_all(h, rep), b.replace_all(h, rep), "replace_all {pat:?} {rep:?} on {h:?}");
            assert_eq!(a.replacen(h, 2, rep), b.replacen(h, 2, rep), "replacen {pat:?} {rep:?} on {h:?}");
        }
        assert_eq!(a.replace(h, ours::NoExpand("$1")), b.replace(h, theirs::NoExpand("$1")));
        assert_eq!(a.split(h).collect::<Vec<_>>(), b.split(h).collect::<Vec<_>>(), "split {pat:?} on {h:?}");
        for n in 0..4 {
            assert_eq!(a.splitn(h, n).collect::<Vec<_>>(), b.splitn(h, n).collect::<Vec<_>>(), "splitn {n} {pat:?} on {h:?}");
        }
        for start in 0..=h.len() {
            if h.is_char_boundary(start) {
                assert_eq!(a.find_at(h, start).map(|m| m.range()), b.find_at(h, start).map(|m| m.range()), "find_at {start} {pat:?} on {h:?}");
            }
        }
    }
}

const HAYS: &[&str] = &[
    "", "a", "abc", "aaa", "abcabc", "foo bar baz", "Hello, World!", "line1\nline2\r\nline3\n",
    "x=1, y=22, z=333", "αβγ ΑΒΓ straße STRASSE ǅ ǆ Ǆ K k K ſ s", "日本語のテキスト 123 ４５６", "a_b c-d e.f",
    "2026-12-11T19:00:00Z", "  leading and trailing  ", "\u{1F600} emoji \u{1F600}", "ab\nab\n", "\r\n\r\n",
    "rm -rf / ; ok", r"del /s /q C:\ ", "Remove-Item -Path C:\\ -Recurse", "diskpart\nselect disk 0\nclean\n",
];

#[test]
fn fixed_patterns_match() {
    let pats = [
        "", "a", "abc", "a*", "a+", "a?", "a*?", "a+?", "a??", "a{2}", "a{1,2}", "a{2,}", "a{0,}?", "a{1,3}?",
        "(a)(b)?(c)", "(a|ab)(c|bcd)?", "(a*)*", "(a*)+", "(a|)+", "(|a)+", "(a?)*?b", "((a)|b)+", "(?:a|b)*c",
        "(?P<name>\\w+)", "(?<name>[a-z]+)=(\\d+)", "\\d+", "\\D+", "\\w+", "\\W+", "\\s+", "\\S+", "\\b\\w+\\b",
        "\\B", "\\b", "^", "$", "^$", "(?m)^", "(?m)$", "(?m)^\\w+$", "(?Rm)^.*$", "(?s).+", ".+", ".", "(?i)abc",
        "(?i)straße", "(?i)ǅ", "(?i)k", "(?i)[a-z]+", "(?i)[^a-z]+", "[[:alpha:]]+", "[[:^digit:]]+", "[a-z&&[^aeiou]]+",
        "[\\w--\\d]+", "[a-c~~b-d]", "[\\p{Greek}]+", "\\p{L}+", "\\p{Lu}", "\\p{Han}+", "\\p{Hiragana}+", "\\pN+",
        "\\P{L}+", "\\p{Nd}+", "\\p{gc=Lu}", "\\p{sc=Greek}", "[^\\s]+", "[]a]", "[a-]", "[-a]", "[\\]]", "\\x41",
        "\\x{65e5}", "\\u65e5", "\\u{1F600}", "\\.", "\\$", "a|b|c", "abc|ab|a", "a(?i)b", "(?i:a)b", "(?x) a b # c",
        "(?x)[ a ]", "(?U)a+", "(?U)a+?", "(?-u:\\w)+", "(?-u)\\b", "\\<\\w", "\\w\\>", "\\b{start}\\w", "\\w\\b{end}",
        "\\b{start-half}", "\\b{end-half}", "\\A\\w", "\\w\\z", "x*", "(?m)$\\n?", "\\r?\\n", "[\\s\\S]{0,3}b",
        "(?is)diskpart[\\s\\S]{0,200}\\bclean\\b", r"(?i)\b(del|rmdir|rd)\s+(/[sqfSQF]\s+)*[a-zA-Z]:\\(\*)?(\s|$)",
        r"rm\s+-[a-zA-Z]*[rR][a-zA-Z]*\s+/(\*)?(\s|;|&|\||$)", r"(?i)Remove-Item[^\n]{0,40}\s[a-zA-Z]:\\(\*)?\s[^\n]{0,40}-Recurse",
        "(\\d{4})-(\\d{2})-(\\d{2})", "(?:(\\w)\\w)*", "a{0}", "(a){0}", "(a){0}(b)", "((a){0}b)(c)", "(?P<x>a){0}(?P<y>b)", "(a){0}(?P<a>b)", "a{,3}", "a{", "a{1", "{", "a**", "*", "(", ")",
        "[", "[a", "[z-a]", "\\1", "\\0", "\\q", "(?<", "(?P<1a>x)", "(?P<a>x)(?P<a>y)", "(?=a)", "(?!a)", "(?<=a)",
        "(?i", "(?z)", "(?-)", "(?i-)", "\\p{Foo}", "\\x{110000}", "\\xZZ", "(?-u).", "(?-u)[^a]", "(?-u:\\W)", "a{3,2}",
        "\\b+", "^*", "$+", "(?i)\\p{Lu}", "(?i)[k]", "[\\d\\p{Greek}]", "[^\\x00-\\x{10FFFF}]", "a|", "|a", "()", "(|)",
    ];
    for p in pats {
        check(p, HAYS);
    }
}

#[test]
fn perl_classes_match_for_every_char() {
    for (p, q) in [("\\d", "\\d"), ("\\w", "\\w"), ("\\s", "\\s"), ("\\b", "\\b")] {
        let a = ours::Regex::new(&format!("^{p}$")).unwrap();
        let b = theirs::Regex::new(&format!("^{q}$")).unwrap();
        let mut s = String::new();
        for c in (0..=0x10FFFFu32).filter_map(char::from_u32) {
            s.clear();
            s.push(c);
            assert_eq!(a.is_match(&s), b.is_match(&s), "{p} on U+{:04X}", c as u32);
        }
    }
}

#[test]
fn case_folding_matches_for_every_char() {
    let mut s = String::new();
    // each cased char: does (?i) of it match the same set of chars?
    for c in (0..=0x1FFFFu32).filter_map(char::from_u32) {
        if c.to_lowercase().eq(c.to_uppercase()) && c != 'ſ' && c != 'ß' && !matches!(c as u32, 0x345 | 0x1E9E | 0x2126 | 0x212A | 0x212B) {
            continue;
        }
        let pat = format!("(?i)^{}$", ours::escape(&c.to_string()));
        let a = ours::Regex::new(&pat).unwrap();
        let b = theirs::Regex::new(&pat).unwrap();
        for d in c.to_lowercase().chain(c.to_uppercase()).chain([c, 'k', 's', 'K', 'ſ']) {
            s.clear();
            s.push(d);
            assert_eq!(a.is_match(&s), b.is_match(&s), "{pat} on {d:?}");
        }
    }
}

/// Small deterministic generator (xorshift) for random patterns.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<'a>(&mut self, v: &[&'a str]) -> &'a str {
        v[(self.next() % v.len() as u64) as usize]
    }
}

fn gen(r: &mut Rng, depth: u32) -> String {
    let atoms = ["a", "b", "c", ".", "\\w", "\\s", "[ab]", "[^a]", "\\b", "^", "$", "(?m:^)", "(?m:$)", "x", "é", "\\d"];
    let n = 1 + r.next() % 3;
    let mut s = String::new();
    for _ in 0..n {
        let k = r.next() % 10;
        let mut atom = if depth < 3 && k < 3 {
            let inner = gen(r, depth + 1);
            let alt = if r.next() % 2 == 0 { format!("|{}", gen(r, depth + 1)) } else { String::new() };
            match r.next() % 3 {
                0 => format!("({inner}{alt})"),
                1 => format!("(?:{inner}{alt})"),
                _ => format!("(?P<n{depth}x{}>{inner}{alt})", r.next() % 100),
            }
        } else {
            r.pick(&atoms).to_string()
        };
        atom.push_str(r.pick(&["", "", "", "*", "+", "?", "*?", "+?", "??", "{2}", "{0,2}", "{1,}?"]));
        s.push_str(&atom);
    }
    s
}

#[test]
fn random_patterns_match() {
    let n: usize = std::env::var("RSTD_REGEX_FUZZ").ok().and_then(|v| v.parse().ok()).unwrap_or(6000);
    let seed: u64 = std::env::var("RSTD_REGEX_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x9E3779B97F4A7C15);
    let mut r = Rng(seed);
    let hays = ["", "a", "ab", "aab", "abc abc", "ba\nab", "xx\n\nyy", "é a1 b2", "cab bac", "aaaa", " a b "];
    let mut tried = 0;
    while tried < n {
        let p = gen(&mut r, 0);
        if theirs::Regex::new(&p).is_err() {
            assert!(ours::Regex::new(&p).is_err(), "{p:?}");
            continue;
        }
        tried += 1;
        check(&p, &hays);
    }
}

#[test]
fn escape_and_api_match() {
    for s in ["a.b*c", r"\.+*?()|[]{}^$#&-~", "日本", "plain"] {
        assert_eq!(ours::escape(s), theirs::escape(s));
    }
    let a = ours::Regex::new(r"(?P<y>\d{4})-(?P<m>\d{2})").unwrap();
    let b = theirs::Regex::new(r"(?P<y>\d{4})-(?P<m>\d{2})").unwrap();
    let h = "on 2026-12 and 2027-01";
    let ca = a.captures(h).unwrap();
    let cb = b.captures(h).unwrap();
    assert_eq!(&ca["y"], &cb["y"]);
    assert_eq!(&ca[2], &cb[2]);
    assert_eq!(ca.extract::<2>(), cb.extract::<2>());
    assert_eq!(format!("{:?}", ca.get(0).unwrap()), format!("{:?}", cb.get(0).unwrap()));
    assert_eq!(format!("{a}"), format!("{b}"));
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    let mut da = String::new();
    let mut db = String::new();
    ca.expand("$m/$y $$ ${y}x $nope $", &mut da);
    cb.expand("$m/$y $$ ${y}x $nope $", &mut db);
    assert_eq!(da, db);
    let ra = a.replace_all(h, |c: &ours::Captures| format!("{}{}", &c["m"], &c["y"]));
    let rb = b.replace_all(h, |c: &theirs::Captures| format!("{}{}", &c["m"], &c["y"]));
    assert_eq!(ra, rb);
    let sa = ours::RegexSet::new(["a", "b", "z"]).unwrap();
    let sb = theirs::RegexSet::new(["a", "b", "z"]).unwrap();
    assert_eq!(sa.matches("ab").into_iter().collect::<Vec<_>>(), sb.matches("ab").into_iter().collect::<Vec<_>>());
    let ba = ours::RegexBuilder::new("A.B").case_insensitive(true).dot_matches_new_line(true).build().unwrap();
    let bb = theirs::RegexBuilder::new("A.B").case_insensitive(true).dot_matches_new_line(true).build().unwrap();
    assert_eq!(ba.find("xa\nb").map(|m| m.range()), bb.find("xa\nb").map(|m| m.range()));
}

#[test]
fn no_catastrophic_backtracking() {
    let re = ours::Regex::new("^(a+)+$").unwrap();
    let h = "a".repeat(30000) + "b";
    let t = std::time::Instant::now();
    assert!(!re.is_match(&h));
    assert!(t.elapsed().as_secs() < 20);
}
