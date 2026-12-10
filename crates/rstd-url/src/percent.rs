//! Percent-encoding sets matching the `url` crate.

pub(crate) fn c0_set(b: u8) -> bool {
    b < 0x20 || b > 0x7E
}
pub(crate) fn fragment_set(b: u8) -> bool {
    c0_set(b) || matches!(b, b' ' | b'"' | b'<' | b'>' | b'`')
}
pub(crate) fn query_set(b: u8) -> bool {
    c0_set(b) || matches!(b, b' ' | b'"' | b'#' | b'<' | b'>')
}
pub(crate) fn special_query_set(b: u8) -> bool {
    query_set(b) || b == b'\''
}
pub(crate) fn path_set(b: u8) -> bool {
    fragment_set(b) || matches!(b, b'#' | b'?' | b'{' | b'}')
}
pub(crate) fn userinfo_set(b: u8) -> bool {
    path_set(b)
        || matches!(b, b'/' | b':' | b';' | b'=' | b'@' | b'[' | b'\\' | b']' | b'^' | b'|')
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

pub(crate) fn push_pct(out: &mut String, b: u8) {
    out.push('%');
    out.push(HEX[(b >> 4) as usize] as char);
    out.push(HEX[(b & 15) as usize] as char);
}

pub(crate) fn encode_into(out: &mut String, s: &str, set: fn(u8) -> bool) {
    for &b in s.as_bytes() {
        if set(b) {
            push_pct(out, b);
        } else {
            out.push(b as char);
        }
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(h), Some(l)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}
