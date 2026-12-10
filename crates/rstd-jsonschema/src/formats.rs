//! `format` の検査(任意。`Validator::assert_formats(true)` で有効)。
//! Format assertions (opt-in via `Validator::assert_formats(true)`).
//!
//! 知らない書式名は通す(仕様どおり)。`idn-email`・`idn-hostname`・`iri`・`iri-reference`
//! は国際化文字を許す簡易版。 / Unknown format names pass, as the spec says.

use crate::regex::Regex;

/// 書式を確かめる。`None` は「この書式名は知らない」。
pub fn check(name: &str, s: &str) -> Option<bool> {
    Some(match name {
        "date" => date(s),
        "time" => time(s),
        "date-time" => date_time(s),
        "duration" => duration(s),
        "email" => email(s, false),
        "idn-email" => email(s, true),
        "hostname" => hostname(s, false),
        "idn-hostname" => hostname(s, true),
        "ipv4" => ipv4(s),
        "ipv6" => ipv6(s),
        "uri" => uri(s, false, true),
        "uri-reference" => uri(s, false, false),
        "iri" => uri(s, true, true),
        "iri-reference" => uri(s, true, false),
        "uri-template" => uri_template(s),
        "uuid" => uuid(s),
        "json-pointer" => json_pointer(s),
        "relative-json-pointer" => relative_json_pointer(s),
        // 未対応の機能(名前付きグループ・後読みなど)は構文として正しいので通す。
        "regex" => ecma_syntax_ok(s) && (s.contains("[]") || s.contains("[^]") || !matches!(Regex::new(s), Err(crate::regex::RegexError::Syntax(_)))),
        _ => return None,
    })
}

fn digits(s: &str, n: usize) -> Option<u32> {
    // RFC 3339 は ASCII 数字だけ(他実装の #1829 の誤りを避ける)。
    if s.len() == n && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse().ok()
    } else {
        None
    }
}

fn days_in_month(y: u32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

fn date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    match (digits(&s[0..4], 4), digits(&s[5..7], 2), digits(&s[8..10], 2)) {
        (Some(y), Some(m), Some(d)) => (1..=12).contains(&m) && d >= 1 && d <= days_in_month(y, m),
        _ => false,
    }
}

fn time(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 9 || b[2] != b':' || b[5] != b':' {
        return false;
    }
    let (Some(h), Some(mi), Some(sec)) = (digits(&s[0..2], 2), digits(&s[3..5], 2), digits(&s[6..8], 2)) else {
        return false;
    };
    let mut rest = &s[8..];
    if let Some(r) = rest.strip_prefix('.') {
        let n = r.bytes().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 {
            return false;
        }
        rest = &r[n..];
    }
    // オフセット
    let (oh, om, sign) = if rest.eq_ignore_ascii_case("z") {
        (0, 0, 0i32)
    } else {
        let rb = rest.as_bytes();
        if rb.len() != 6 || !(rb[0] == b'+' || rb[0] == b'-') || rb[3] != b':' {
            return false;
        }
        match (digits(&rest[1..3], 2), digits(&rest[4..6], 2)) {
            (Some(a), Some(c)) if a <= 23 && c <= 59 => (a as i32, c as i32, if rb[0] == b'+' { 1 } else { -1 }),
            _ => return false,
        }
    };
    if h > 23 || mi > 59 || sec > 60 {
        return false;
    }
    if sec == 60 {
        // 閏秒は UTC に直して 23:59:60 の時だけ。
        let utc = (h as i32 * 60 + mi as i32 - sign * (oh * 60 + om)).rem_euclid(24 * 60);
        return utc == 23 * 60 + 59;
    }
    true
}

fn date_time(s: &str) -> bool {
    match s.find(['T', 't']) {
        Some(10) => date(&s[..10]) && time(&s[11..]),
        _ => false,
    }
}

fn duration(s: &str) -> bool {
    let Some(r) = s.strip_prefix('P') else { return false };
    if r.is_empty() {
        return false;
    }
    let (datep, timep) = match r.find('T') {
        Some(i) => (&r[..i], Some(&r[i + 1..])),
        None => (r, None),
    };
    fn units(p: &str, order: &str) -> Option<Vec<char>> {
        let mut out = Vec::new();
        let mut num = 0;
        for c in p.chars() {
            if c.is_ascii_digit() {
                num += 1;
            } else {
                if num == 0 || !order.contains(c) {
                    return None;
                }
                out.push(c);
                num = 0;
            }
        }
        if num != 0 {
            return None;
        }
        // 順序どおり・重複なし・途中の単位を飛ばさない(RFC 3339 附属書 A)
        let idx: Vec<usize> = out.iter().map(|c| order.find(*c).unwrap()).collect();
        idx.windows(2).all(|w| w[0] + 1 == w[1]).then_some(out)
    }
    let Some(du) = units(datep, "YMDW") else { return false };
    if du.contains(&'W') && du.len() > 1 {
        return false;
    }
    match timep {
        Some(t) => match units(t, "HMS") {
            Some(tu) if !tu.is_empty() => !du.contains(&'W'),
            _ => false,
        },
        None => !du.is_empty(),
    }
}

fn hostname(s: &str, idn: bool) -> bool {
    // 末尾の '.' は許さない(公式試験に合わせる)。全角などの区切りも '.' とみなす。
    let s: String = if idn { idn_map(s) } else { s.to_string() };
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let mut ulabels = Vec::new();
    let ok = s.split('.').all(|l| {
        let n = l.chars().count();
        if !(1..=63).contains(&n) || l.starts_with('-') || l.ends_with('-') {
            return false;
        }
        let lower = l.to_ascii_lowercase();
        if let Some(p) = lower.strip_prefix("xn--") {
            // A-label は punycode を復号して U-label の規則で確かめる。
            return match punycode_decode(p) {
                Some(u) if !u.is_empty() && !u.is_ascii() && idn_label_ok(&u) && punycode_encode(&u).as_deref() == Some(p) => {
                    ulabels.push(u);
                    true
                }
                _ => false,
            };
        }
        if l.is_ascii() {
            return !(l.len() >= 4 && &l[2..4] == "--") && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
        }
        if idn && idn_label_ok(l) && punycode_encode(l).is_some_and(|a| a.len() + 4 <= 63) {
            ulabels.push(l.to_string());
            return true;
        }
        false
    });
    ok && bidi_ok(&s, &ulabels)
}

#[derive(PartialEq, Clone, Copy)]
enum Bidi {
    L,
    R,
    AN,
    EN,
    Nsm,
    Other,
}

fn bidi_class(c: char) -> Bidi {
    match c as u32 {
        0x0660..=0x0669 | 0x066B..=0x066C => Bidi::AN,
        0x0030..=0x0039 | 0x06F0..=0x06F9 => Bidi::EN,
        x if is_mark(c) && !(0x0900..=0x0DFF).contains(&x) => Bidi::Nsm,
        0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF | 0x10800..=0x10FFF | 0x1E800..=0x1EFFF => Bidi::R,
        _ if c.is_alphabetic() || is_mark(c) => Bidi::L,
        _ => Bidi::Other,
    }
}

/// RFC 5893 の Bidi 規則(R・AL・AN を含むドメインだけ)。 / RFC 5893 Bidi rule, applied to Bidi domains only.
fn bidi_ok(domain: &str, ulabels: &[String]) -> bool {
    let is_bidi_domain = domain.split('.').chain(ulabels.iter().map(|x| x.as_str())).any(|l| l.chars().any(|c| matches!(bidi_class(c), Bidi::R | Bidi::AN)));
    if !is_bidi_domain {
        return true;
    }
    let labels: Vec<String> = domain
        .split('.')
        .map(|l| if l.to_ascii_lowercase().starts_with("xn--") { punycode_decode(&l[4..]).unwrap_or_default() } else { l.to_string() })
        .collect();
    labels.iter().all(|l| {
        let cl: Vec<Bidi> = l.chars().map(bidi_class).collect();
        let Some(&first) = cl.first() else { return true };
        let last = cl.iter().rev().find(|&&c| c != Bidi::Nsm).copied().unwrap_or(first);
        if first == Bidi::R {
            !cl.contains(&Bidi::L)
                && !(cl.contains(&Bidi::EN) && cl.contains(&Bidi::AN))
                && matches!(last, Bidi::R | Bidi::EN | Bidi::AN)
        } else if first == Bidi::L {
            !cl.iter().any(|c| matches!(c, Bidi::R | Bidi::AN)) && matches!(last, Bidi::L | Bidi::EN)
        } else {
            false
        }
    })
}

/// RFC 3492 の punycode 復号。 / RFC 3492 decoding.
fn punycode_decode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    let (mut out, rest): (Vec<char>, &str) = match input.rfind('-') {
        Some(i) => (input[..i].chars().collect(), &input[i + 1..]),
        None => (Vec::new(), input),
    };
    if !out.iter().all(|c| c.is_ascii()) {
        return None;
    }
    let (mut n, mut i, mut bias) = (128u32, 0u32, 72u32);
    let digit = |c: u8| -> Option<u32> {
        match c {
            b'a'..=b'z' => Some((c - b'a') as u32),
            b'0'..=b'9' => Some((c - b'0') as u32 + 26),
            _ => None,
        }
    };
    let mut it = rest.bytes().peekable();
    while it.peek().is_some() {
        let old = i;
        let mut w = 1u32;
        let mut k = BASE;
        loop {
            let d = digit(it.next()?)?;
            i = i.checked_add(d.checked_mul(w)?)?;
            let t = if k <= bias { 1 } else if k >= bias + 26 { 26 } else { k - bias };
            if d < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let len = out.len() as u32 + 1;
        let mut delta = if old == 0 { (i - old) / 700 } else { (i - old) / 2 };
        delta += delta / len;
        let mut kk = 0;
        while delta > ((BASE - 1) * 26) / 2 {
            delta /= BASE - 1;
            kk += BASE;
        }
        bias = kk + (BASE * delta) / (delta + 38);
        n = n.checked_add(i / len)?;
        i %= len;
        out.insert(i as usize, char::from_u32(n)?);
        i += 1;
    }
    Some(out.into_iter().collect())
}

fn is_mark(c: char) -> bool {
    matches!(c as u32,
        0x0300..=0x036F | 0x0483..=0x0489 | 0x0591..=0x05BD | 0x05BF | 0x05C1..=0x05C2 | 0x05C4..=0x05C5 | 0x05C7
        | 0x0610..=0x061A | 0x064B..=0x065F | 0x0670 | 0x06D6..=0x06DC | 0x06DF..=0x06E4 | 0x06E7..=0x06E8 | 0x06EA..=0x06ED
        | 0x0900..=0x0903 | 0x093A..=0x093C | 0x093E..=0x094F | 0x0951..=0x0957 | 0x0962..=0x0963
        | 0x0981..=0x0983 | 0x09BC | 0x09BE..=0x09CD | 0x0A01..=0x0A03 | 0x0A3C..=0x0A51 | 0x0B01..=0x0B03 | 0x0BBE..=0x0BCD
        | 0x0C00..=0x0C04 | 0x0C3E..=0x0C56 | 0x0D00..=0x0D03 | 0x0D3E..=0x0D4D | 0x0E31 | 0x0E34..=0x0E3A | 0x0E47..=0x0E4E
        | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0x302A..=0x302F | 0x3099..=0x309A | 0xFE20..=0xFE2F)
}

fn is_virama(c: char) -> bool {
    matches!(c as u32, 0x094D | 0x09CD | 0x0A4D | 0x0ACD | 0x0B4D | 0x0BCD | 0x0C4D | 0x0CCD | 0x0D4D | 0x0DCA | 0x0E3A | 0x0F84 | 0x1039 | 0x103A | 0x1714 | 0x1734 | 0x17D2 | 0xA806 | 0xA8C4)
}

/// U-label の簡易検査(RFC 5891・5892 の文脈規則と禁止文字の一部)。
/// Simplified U-label check: RFC 5892 contextual rules and some disallowed code points.
fn idn_label_ok(l: &str) -> bool {
    let cs: Vec<char> = l.chars().collect();
    if cs.len() >= 4 && cs[2] == '-' && cs[3] == '-' {
        return false;
    }
    if cs.first().is_some_and(|&c| is_mark(c)) {
        return false;
    }
    let han_kana = |c: char| matches!(c as u32, 0x3040..=0x309F | 0x30A0..=0x30FA | 0x30FC..=0x30FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF);
    let arabic_indic = cs.iter().any(|&c| ('\u{0660}'..='\u{0669}').contains(&c));
    let ext_arabic = cs.iter().any(|&c| ('\u{06F0}'..='\u{06F9}').contains(&c));
    if arabic_indic && ext_arabic {
        return false;
    }
    for (i, &c) in cs.iter().enumerate() {
        let prev = i.checked_sub(1).map(|j| cs[j]);
        let next = cs.get(i + 1).copied();
        let ok = match c as u32 {
            0x00A0..=0x00B6 | 0x00B8..=0x00BF | 0x00D7 | 0x00F7 | 0x0640 | 0x07FA | 0x302E | 0x302F | 0x3031..=0x3035 | 0x303B => false,
            0x00B7 => prev == Some('l') && next == Some('l'),
            0x0375 => next.is_some_and(|n| matches!(n as u32, 0x0370..=0x03FF | 0x1F00..=0x1FFF)),
            0x05F3 | 0x05F4 => prev.is_some_and(|p| ('\u{0590}'..='\u{05FF}').contains(&p)),
            0x30FB => cs.iter().any(|&x| x != '\u{30FB}' && han_kana(x)),
            0x200D => prev.is_some_and(is_virama),
            0x200C => prev.is_some_and(is_virama) || zwnj_joining(&cs, i),
            _ => !(c.is_whitespace() || c.is_control() || (c.is_ascii() && !(c.is_ascii_alphanumeric() || c == '-'))),
        };
        if !ok {
            return false;
        }
    }
    true
}

fn email(s: &str, idn: bool) -> bool {
    let Some(at) = s.rfind('@') else { return false };
    let (local, domain) = (&s[..at], &s[at + 1..]);
    if local.is_empty() || local.len() > 64 {
        return false;
    }
    let local_ok = if local.starts_with('"') && local.ends_with('"') && local.len() >= 2 {
        idn || local.is_ascii()
    } else {
        !local.starts_with('.')
            && !local.ends_with('.')
            && !local.contains("..")
            && local.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c) || (idn && !c.is_ascii()))
    };
    let domain_ok = if let Some(ip) = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) {
        match ip.get(..5).filter(|p| p.eq_ignore_ascii_case("ipv6:")).map(|_| &ip[5..]) {
            Some(v6) => ipv6(v6),
            None => ipv4(ip),
        }
    } else {
        hostname(domain, idn)
    };
    local_ok && domain_ok
}

fn ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            // 先頭の 0 は不可(8 進と紛れるため)。
            !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) && (p.len() == 1 || !p.starts_with('0'))
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

fn ipv6(s: &str) -> bool {
    if s.contains('%') || s.is_empty() {
        return false;
    }
    let (head, tail_v4) = match s.rfind(':') {
        Some(i) if s[i + 1..].contains('.') => {
            if !ipv4(&s[i + 1..]) {
                return false;
            }
            (&s[..=i], true)
        }
        _ => (s, false),
    };
    let head = if tail_v4 { format!("{head}0:0") } else { head.to_string() };
    let dbl = head.matches("::").count();
    if dbl > 1 {
        return false;
    }
    let group_ok = |g: &str| !g.is_empty() && g.len() <= 4 && g.bytes().all(|b| b.is_ascii_hexdigit());
    if dbl == 1 {
        let (a, b) = head.split_once("::").unwrap();
        let ga: Vec<&str> = if a.is_empty() { vec![] } else { a.split(':').collect() };
        let gb: Vec<&str> = if b.is_empty() { vec![] } else { b.split(':').collect() };
        ga.iter().chain(&gb).all(|g| group_ok(g)) && ga.len() + gb.len() <= 7
    } else {
        let g: Vec<&str> = head.split(':').collect();
        g.len() == 8 && g.iter().all(|g| group_ok(g))
    }
}

fn uri_chars_ok(s: &str, iri: bool) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'%' {
            if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                return false;
            }
            i += 3;
            continue;
        }
        if c >= 0x80 {
            if !iri {
                return false;
            }
        } else if !(c.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&c)) {
            return false;
        }
        i += 1;
    }
    true
}

fn uri(s: &str, iri: bool, absolute: bool) -> bool {
    if !uri_chars_ok(s, iri) {
        return false;
    }
    let scheme_end = s.find(':').filter(|&i| {
        let sc = &s[..i];
        !sc.is_empty() && sc.as_bytes()[0].is_ascii_alphabetic() && sc.bytes().all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
            && !s[..i].contains(['/', '?', '#'])
    });
    if absolute && scheme_end.is_none() {
        return false;
    }
    let rest = match scheme_end {
        Some(i) => &s[i + 1..],
        None => {
            // 相対参照の最初の区切りの前に ':' があってはならない。
            let first = s.split(['/', '?', '#']).next().unwrap_or("");
            if first.contains(':') {
                return false;
            }
            s
        }
    };
    // `[` `]` は IPv6 のホストの中だけ。
    if let Some(auth) = rest.strip_prefix("//") {
        let auth = auth.split(['/', '?', '#']).next().unwrap_or("");
        if auth.matches('@').count() > 1 {
            return false;
        }
        let host = auth.rsplit_once('@').map(|x| x.1).unwrap_or(auth);
        if auth.rsplit_once('@').is_some_and(|(u, _)| u.contains(['[', ']'])) {
            return false;
        }
        if !host.starts_with('[') {
            if let Some((_, port)) = host.split_once(':') {
                if !port.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
            }
        }
        if let Some(h) = host.strip_prefix('[') {
            let Some((v6, port)) = h.split_once(']') else { return false };
            if !ipv6(v6) || !(port.is_empty() || port.strip_prefix(':').is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()))) {
                return false;
            }
        } else if host.contains(['[', ']']) {
            return false;
        }
        let after = &rest[2 + auth.len()..];
        if after.contains(['[', ']']) {
            return false;
        }
    } else if rest.contains(['[', ']']) {
        return false;
    }
    !s.contains('\\') && !(s.matches('#').count() > 1)
}

/// RFC 6570 の文法どおりに確かめる。 / Checked against the RFC 6570 grammar.
fn uri_template(s: &str) -> bool {
    let b = s.as_bytes();
    let pct = |i: usize| i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'{' {
            let Some(end) = s[i..].find('}').map(|e| i + e) else { return false };
            if !expression(&s[i + 1..end]) {
                return false;
            }
            i = end + 1;
            continue;
        }
        if c == b'%' {
            if !pct(i) {
                return false;
            }
            i += 3;
            continue;
        }
        if c < 0x80 && (c <= 0x20 || c == 0x7f || b"\"%<>\\^`{|}".contains(&c)) {
            return false;
        }
        i += 1;
    }
    true
}

fn expression(e: &str) -> bool {
    let e = match e.chars().next() {
        Some(c) if "+#./;?&".contains(c) => &e[1..],
        Some(c) if "=,!@|".contains(c) => return false,
        _ => e,
    };
    !e.is_empty() && e.split(',').all(varspec)
}

fn varspec(v: &str) -> bool {
    let (name, ok_mod) = if let Some(n) = v.strip_suffix('*') {
        (n, true)
    } else if let Some((n, len)) = v.split_once(':') {
        let good = !len.is_empty() && len.len() <= 4 && !len.starts_with('0') && len.bytes().all(|c| c.is_ascii_digit());
        (n, good)
    } else {
        (v, true)
    };
    if !ok_mod || name.is_empty() || name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return false;
    }
    let b = name.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if !(i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit()) {
                    return false;
                }
                i += 3;
            }
            c if c.is_ascii_alphanumeric() || c == b'_' || c == b'.' => i += 1,
            _ => return false,
        }
    }
    true
}

fn uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| if [8, 13, 18, 23].contains(&i) { c == b'-' } else { c.is_ascii_hexdigit() })
}

fn json_pointer(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if !s.starts_with('/') {
        return false;
    }
    let b = s.as_bytes();
    (0..b.len()).all(|i| b[i] != b'~' || matches!(b.get(i + 1), Some(b'0') | Some(b'1')))
}

fn relative_json_pointer(s: &str) -> bool {
    let n = s.bytes().take_while(|c| c.is_ascii_digit()).count();
    if n == 0 || (n > 1 && s.starts_with('0')) {
        return false;
    }
    let rest = &s[n..];
    rest == "#" || json_pointer(rest)
}

/// ECMAScript 正規表現の構文の大まかな検査(括弧の対応、他言語の書き方を拒否)。
/// Rough ECMAScript syntax check: balanced groups, reject other dialects' syntax.
fn ecma_syntax_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let (mut i, mut depth, mut in_class) = (0, 0i32, false);
    while i < b.len() {
        match b[i] {
            b'\\' => {
                if matches!(b.get(i + 1), None | Some(b'a')) {
                    return false;
                }
                i += 2;
                continue;
            }
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class => {
                depth += 1;
                if b.get(i + 1) == Some(&b'?') {
                    let r = &s[i + 2..];
                    let ok = r.starts_with(':') || r.starts_with('=') || r.starts_with('!') || r.starts_with("<=") || r.starts_with("<!")
                        || (r.starts_with('<') && r[1..].find('>').is_some_and(|e| e > 0));
                    if !ok {
                        return false;
                    }
                }
            }
            b')' if !in_class => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    depth == 0 && !in_class
}

/// IDNA の対応付けの一部: 全角 ASCII を半角に、大文字を小文字に、全角などの区切りを '.' に。
/// Part of the IDNA mapping: full-width ASCII to ASCII, lowercase, ideographic full stops to '.'.
fn idn_map(s: &str) -> String {
    s.chars()
        .map(|c| match c as u32 {
            0x3002 | 0xFF0E | 0xFF61 => '.',
            0xFF01..=0xFF5E => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
            _ => c,
        })
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// RFC 3492 の符号化(A-label の xn-- を除いた部分)。
/// RFC 3492 encoding (the part of an A-label after xn--).
fn punycode_encode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    let cps: Vec<u32> = input.chars().map(|c| c as u32).collect();
    let mut out: String = input.chars().filter(|c| c.is_ascii()).collect();
    let b = out.len() as u32;
    let mut h = b;
    if b > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias) = (128u32, 0u32, 72u32);
    let enc = |d: u32| (if d < 26 { b'a' + d as u8 } else { b'0' + (d - 26) as u8 }) as char;
    while (h as usize) < cps.len() {
        let m = *cps.iter().filter(|&&c| c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(h + 1)?)?;
        n = m;
        for &c in &cps {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias { 1 } else if k >= bias + 26 { 26 } else { k - bias };
                    if q < t {
                        break;
                    }
                    out.push(enc(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(enc(q));
                let mut d = if h == b { delta / 700 } else { delta / 2 };
                d += d / (h + 1);
                let mut kk = 0;
                while d > ((BASE - 1) * 26) / 2 {
                    d /= BASE - 1;
                    kk += BASE;
                }
                bias = kk + (BASE * d) / (d + 38);
                delta = 0;
                h += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Some(out)
}

/// ZWNJ の正規表現の規則(RFC 5892 附属書 A.1)。結合型は主なアラビア・シリア・ンコ・モンゴル文字で近似する。
/// The ZWNJ regexp rule (RFC 5892 A.1), with joining types approximated for the main Arabic, Syriac, NKo and Mongolian letters.
fn zwnj_joining(cs: &[char], i: usize) -> bool {
    fn right_only(c: u32) -> bool {
        matches!(c, 0x0622..=0x0625 | 0x0627 | 0x0629 | 0x062F..=0x0632 | 0x0648 | 0x0671..=0x0673 | 0x0675..=0x0677
            | 0x0688..=0x0699 | 0x06C0 | 0x06C3..=0x06CB | 0x06CD | 0x06CF | 0x06D2..=0x06D3 | 0x06D5 | 0x06EE..=0x06EF
            | 0x0710 | 0x0715..=0x0719 | 0x071E | 0x0728 | 0x072A | 0x072C | 0x072F)
    }
    fn joining(c: u32) -> bool {
        matches!(c, 0x0620..=0x064A | 0x066E..=0x066F | 0x0671..=0x06D5 | 0x06EE..=0x06EF | 0x06FA..=0x06FC | 0x06FF
            | 0x0710..=0x072F | 0x074D..=0x077F | 0x07CA..=0x07EA | 0x0860..=0x086A | 0x08A0..=0x08C9 | 0x1820..=0x1878 | 0xA840..=0xA872)
    }
    let before = cs[..i].iter().rev().find(|&&c| !is_mark(c)).map(|&c| c as u32);
    let after = cs[i + 1..].iter().find(|&&c| !is_mark(c)).map(|&c| c as u32);
    before.is_some_and(|c| joining(c) && !right_only(c)) && after.is_some_and(joining)
}
