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
        "regex" => Regex::new(s).is_ok(),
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
        // 順序どおり・重複なし
        let idx: Vec<usize> = out.iter().map(|c| order.find(*c).unwrap()).collect();
        idx.windows(2).all(|w| w[0] < w[1]).then_some(out)
    }
    let Some(du) = units(datep, "YMWD") else { return false };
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
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(|l| {
        let n = l.chars().count();
        (1..=63).contains(&n)
            && !l.starts_with('-')
            && !l.ends_with('-')
            && !(l.len() >= 4 && l.as_bytes()[2..4] == *b"--" && !l.to_ascii_lowercase().starts_with("xn--"))
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || (idn && !c.is_ascii() && c.is_alphanumeric()))
    })
}

fn email(s: &str, idn: bool) -> bool {
    let Some(at) = s.rfind('@') else { return false };
    let (local, domain) = (&s[..at], &s[at + 1..]);
    if local.is_empty() || local.len() > 64 {
        return false;
    }
    let local_ok = if local.starts_with('"') && local.ends_with('"') && local.len() >= 2 {
        true
    } else {
        !local.starts_with('.')
            && !local.ends_with('.')
            && !local.contains("..")
            && local.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c) || (idn && !c.is_ascii()))
    };
    let domain_ok = if let Some(ip) = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) {
        match ip.strip_prefix("IPv6:") {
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
        let host = auth.rsplit_once('@').map(|x| x.1).unwrap_or(auth);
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

fn uri_template(s: &str) -> bool {
    let mut depth = 0;
    for c in s.chars() {
        match c {
            '{' => {
                if depth > 0 {
                    return false;
                }
                depth += 1
            }
            '}' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1
            }
            _ => {}
        }
    }
    depth == 0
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
