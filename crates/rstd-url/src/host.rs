//! Host parsing: domains (with minimal IDNA / punycode), IPv4 and IPv6.

use crate::percent::{c0_set, encode_into, percent_decode};
use crate::ParseError;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The host name of a URL.
#[derive(Clone, Debug, Eq, Ord, PartialOrd, Hash, PartialEq)]
pub enum Host<S = String> {
    Domain(S),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

impl Host<&str> {
    pub fn to_owned(&self) -> Host<String> {
        match *self {
            Host::Domain(d) => Host::Domain(d.to_owned()),
            Host::Ipv4(a) => Host::Ipv4(a),
            Host::Ipv6(a) => Host::Ipv6(a),
        }
    }
}

impl<S: AsRef<str>> fmt::Display for Host<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Domain(d) => f.write_str(d.as_ref()),
            Host::Ipv4(a) => write!(f, "{a}"),
            Host::Ipv6(a) => {
                f.write_str("[")?;
                write_ipv6(f, a)?;
                f.write_str("]")
            }
        }
    }
}

fn write_ipv6(f: &mut fmt::Formatter<'_>, a: &Ipv6Addr) -> fmt::Result {
    let seg = a.segments();
    // Longest run (length >= 2) of zero pieces, first one on ties.
    let (mut best_start, mut best_len) = (8usize, 0usize);
    let mut i = 0;
    while i < 8 {
        if seg[i] == 0 {
            let s = i;
            while i < 8 && seg[i] == 0 {
                i += 1;
            }
            if i - s > best_len && i - s >= 2 {
                best_start = s;
                best_len = i - s;
            }
        } else {
            i += 1;
        }
    }
    let mut i = 0;
    while i < 8 {
        if i == best_start {
            f.write_str(if i == 0 { "::" } else { ":" })?;
            i += best_len;
            continue;
        }
        write!(f, "{:x}", seg[i])?;
        if i != 7 {
            f.write_str(":")?;
        }
        i += 1;
    }
    Ok(())
}

impl Host<String> {
    /// Parse a host the way special schemes (http, https, ...) do.
    pub fn parse(input: &str) -> Result<Host<String>, ParseError> {
        if let Some(inner) = input.strip_prefix('[') {
            let inner = inner.strip_suffix(']').ok_or(ParseError::InvalidIpv6Address)?;
            return parse_ipv6(inner.as_bytes())
                .map(Host::Ipv6)
                .ok_or(ParseError::InvalidIpv6Address);
        }
        let decoded = String::from_utf8_lossy(&percent_decode(input.as_bytes())).into_owned();
        let ascii = domain_to_ascii(&decoded)?;
        if ascii.is_empty() {
            return Err(ParseError::EmptyHost);
        }
        if ascii.bytes().any(is_forbidden_domain) {
            return Err(ParseError::IdnaError);
        }
        if ends_in_number(&ascii) {
            return parse_ipv4(&ascii).map(Host::Ipv4);
        }
        Ok(Host::Domain(ascii))
    }

    /// Parse a host the way non-special schemes do.
    pub fn parse_opaque(input: &str) -> Result<Host<String>, ParseError> {
        if let Some(inner) = input.strip_prefix('[') {
            let inner = inner.strip_suffix(']').ok_or(ParseError::InvalidIpv6Address)?;
            return parse_ipv6(inner.as_bytes())
                .map(Host::Ipv6)
                .ok_or(ParseError::InvalidIpv6Address);
        }
        if input.bytes().any(|b| is_forbidden_host(b)) {
            return Err(ParseError::InvalidDomainCharacter);
        }
        let mut s = String::new();
        encode_into(&mut s, input, c0_set);
        Ok(Host::Domain(s))
    }
}

fn is_forbidden_host(b: u8) -> bool {
    matches!(
        b,
        0 | b'\t' | b'\n' | b'\r' | b' ' | b'#' | b'/' | b':' | b'<' | b'>' | b'?' | b'@' | b'['
            | b'\\' | b']' | b'^' | b'|'
    )
}

fn is_forbidden_domain(b: u8) -> bool {
    is_forbidden_host(b) || b <= 0x1F || b == b'%' || b == 0x7F
}

// ---- IDNA (minimal: case folding, full-width mapping, punycode) ----

fn map_char(c: char, out: &mut String) {
    match c {
        '\u{3002}' | '\u{FF0E}' | '\u{FF61}' => out.push('.'),
        '\u{FF01}'..='\u{FF5E}' => {
            let a = char::from_u32(c as u32 - 0xFEE0).unwrap_or(c);
            out.extend(a.to_lowercase());
        }
        '\u{00AD}' | '\u{200B}' | '\u{2060}' | '\u{FEFF}' => {}
        _ => out.extend(c.to_lowercase()),
    }
}

pub(crate) fn domain_to_ascii(domain: &str) -> Result<String, ParseError> {
    let mut mapped = String::with_capacity(domain.len());
    for c in domain.chars() {
        map_char(c, &mut mapped);
    }
    let mut out = String::with_capacity(mapped.len());
    for (i, label) in mapped.split('.').enumerate() {
        if i > 0 {
            out.push('.');
        }
        if label.is_ascii() {
            if let Some(p) = label.strip_prefix("xn--") {
                if !punycode_decode(p).map_or(false, |d| !d.is_empty() && !d.iter().all(char::is_ascii)) {
                    return Err(ParseError::IdnaError);
                }
            }
            out.push_str(label);
        } else {
            let chars: Vec<char> = label.chars().collect();
            let enc = punycode_encode(&chars).ok_or(ParseError::IdnaError)?;
            out.push_str("xn--");
            out.push_str(&enc);
        }
    }
    Ok(out)
}

pub(crate) fn domain_to_unicode(domain: &str) -> String {
    let mut out = String::new();
    for (i, label) in domain.split('.').enumerate() {
        if i > 0 {
            out.push('.');
        }
        match label.strip_prefix("xn--").and_then(punycode_decode) {
            Some(chars) => out.extend(chars),
            None => out.push_str(label),
        }
    }
    out
}

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

fn adapt(mut delta: u32, num_points: u32, first: bool) -> u32 {
    delta /= if first { DAMP } else { 2 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (BASE - TMIN + 1) * delta / (delta + SKEW)
}

fn digit(d: u32) -> char {
    (if d < 26 { b'a' + d as u8 } else { b'0' + (d - 26) as u8 }) as char
}

fn threshold(k: u32, bias: u32) -> u32 {
    if k <= bias {
        TMIN
    } else if k >= bias + TMAX {
        TMAX
    } else {
        k - bias
    }
}

/// RFC 3492 punycode encoding. `None` on overflow.
pub(crate) fn punycode_encode(input: &[char]) -> Option<String> {
    let mut out: String = input.iter().filter(|c| c.is_ascii()).collect();
    let b = out.len() as u32;
    let mut h = b;
    if b > 0 {
        out.push('-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let total = input.len() as u32;
    while h < total {
        let m = input.iter().map(|&c| c as u32).filter(|&c| c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(h + 1)?)?;
        n = m;
        for &c in input {
            let c = c as u32;
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = threshold(k, bias);
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, h + 1, h == b);
                delta = 0;
                h += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n += 1;
    }
    Some(out)
}

/// RFC 3492 punycode decoding. `None` on malformed input.
pub(crate) fn punycode_decode(input: &str) -> Option<Vec<char>> {
    let (basic, rest) = match input.rfind('-') {
        Some(i) => (&input[..i], &input[i + 1..]),
        None => ("", input),
    };
    if !basic.is_ascii() {
        return None;
    }
    let mut out: Vec<char> = basic.chars().collect();
    let mut n = INITIAL_N;
    let mut i: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let mut it = rest.bytes().peekable();
    while it.peek().is_some() {
        let old_i = i;
        let mut w: u32 = 1;
        let mut k = BASE;
        loop {
            let c = it.next()?;
            let d = match c {
                b'a'..=b'z' => c - b'a',
                b'A'..=b'Z' => c - b'A',
                b'0'..=b'9' => c - b'0' + 26,
                _ => return None,
            } as u32;
            i = i.checked_add(d.checked_mul(w)?)?;
            let t = threshold(k, bias);
            if d < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let len = out.len() as u32 + 1;
        bias = adapt(i - old_i, len, old_i == 0);
        n = n.checked_add(i / len)?;
        i %= len;
        out.insert(i as usize, char::from_u32(n)?);
        i += 1;
    }
    Some(out)
}

// ---- IPv4 ----

fn ends_in_number(s: &str) -> bool {
    let mut parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    let last = parts.last().copied().unwrap_or("");
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    match last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
        Some(h) => h.bytes().all(|b| b.is_ascii_hexdigit()),
        None => false,
    }
}

fn parse_ipv4_number(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let (digits, radix) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (h, 16)
    } else if s.len() > 1 && s.starts_with('0') {
        (&s[1..], 8)
    } else {
        (s, 10)
    };
    if digits.is_empty() {
        return Some(0);
    }
    let mut v: u64 = 0;
    for c in digits.chars() {
        let d = c.to_digit(radix)? as u64;
        v = v.checked_mul(radix as u64)?.checked_add(d)?;
        if v > u32::MAX as u64 * 256 {
            return Some(u64::MAX);
        }
    }
    Some(v)
}

fn parse_ipv4(s: &str) -> Result<Ipv4Addr, ParseError> {
    let mut parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    if parts.len() > 4 {
        return Err(ParseError::InvalidIpv4Address);
    }
    let mut nums = Vec::with_capacity(4);
    for p in &parts {
        nums.push(parse_ipv4_number(p).ok_or(ParseError::InvalidIpv4Address)?);
    }
    let last = nums.pop().unwrap_or(0);
    if nums.iter().any(|&n| n > 255) {
        return Err(ParseError::InvalidIpv4Address);
    }
    if last >= 256u64.pow(4 - nums.len() as u32) {
        return Err(ParseError::InvalidIpv4Address);
    }
    let mut v = last;
    for (i, n) in nums.iter().enumerate() {
        v += n << (8 * (3 - i));
    }
    Ok(Ipv4Addr::from(v as u32))
}

// ---- IPv6 (WHATWG algorithm, iterative) ----

fn parse_ipv6(s: &[u8]) -> Option<Ipv6Addr> {
    let mut a = [0u16; 8];
    let n = s.len();
    let mut piece = 0usize;
    let mut compress: Option<usize> = None;
    let mut i = 0usize;
    if n > 0 && s[0] == b':' {
        if n < 2 || s[1] != b':' {
            return None;
        }
        i = 2;
        piece = 1;
        compress = Some(piece);
    }
    while i < n {
        if piece == 8 {
            return None;
        }
        if s[i] == b':' {
            if compress.is_some() {
                return None;
            }
            i += 1;
            piece += 1;
            compress = Some(piece);
            continue;
        }
        let mut value: u16 = 0;
        let mut len = 0;
        while len < 4 && i < n && s[i].is_ascii_hexdigit() {
            value = value * 16 + (s[i] as char).to_digit(16).unwrap() as u16;
            i += 1;
            len += 1;
        }
        if i < n && s[i] == b'.' {
            if len == 0 {
                return None;
            }
            i -= len;
            if piece > 6 {
                return None;
            }
            let mut seen = 0;
            while i < n {
                let mut v: Option<u16> = None;
                if seen > 0 {
                    if s[i] == b'.' && seen < 4 {
                        i += 1;
                    } else {
                        return None;
                    }
                }
                if i >= n || !s[i].is_ascii_digit() {
                    return None;
                }
                while i < n && s[i].is_ascii_digit() {
                    let d = (s[i] - b'0') as u16;
                    v = match v {
                        None => Some(d),
                        Some(0) => return None,
                        Some(x) => Some(x * 10 + d),
                    };
                    if v > Some(255) {
                        return None;
                    }
                    i += 1;
                }
                a[piece] = a[piece] * 0x100 + v.unwrap_or(0);
                seen += 1;
                if seen == 2 || seen == 4 {
                    piece += 1;
                }
            }
            if seen != 4 {
                return None;
            }
            break;
        } else if i < n && s[i] == b':' {
            i += 1;
            if i >= n {
                return None;
            }
        } else if i < n {
            return None;
        }
        a[piece] = value;
        piece += 1;
    }
    if let Some(c) = compress {
        let mut swaps = piece - c;
        piece = 7;
        while piece != 0 && swaps > 0 {
            a.swap(piece, c + swaps - 1);
            piece -= 1;
            swaps -= 1;
        }
    } else if piece != 8 {
        return None;
    }
    Some(Ipv6Addr::new(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]))
}
