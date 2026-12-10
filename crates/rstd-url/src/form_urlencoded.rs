//! `application/x-www-form-urlencoded` parsing and serialization.

use std::borrow::Cow;

/// Parse `input` into name/value pairs.
pub fn parse(input: &[u8]) -> Parse<'_> {
    Parse { input }
}

/// Iterator over decoded name/value pairs.
#[derive(Copy, Clone)]
pub struct Parse<'a> {
    input: &'a [u8],
}

impl<'a> Iterator for Parse<'a> {
    type Item = (Cow<'a, str>, Cow<'a, str>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.input.is_empty() {
                return None;
            }
            let (seq, rest) = match self.input.iter().position(|&b| b == b'&') {
                Some(i) => (&self.input[..i], &self.input[i + 1..]),
                None => (self.input, &[][..]),
            };
            self.input = rest;
            if seq.is_empty() {
                continue;
            }
            let (name, value) = match seq.iter().position(|&b| b == b'=') {
                Some(i) => (&seq[..i], &seq[i + 1..]),
                None => (seq, &[][..]),
            };
            return Some((decode(name), decode(value)));
        }
    }
}

impl<'a> Parse<'a> {
    /// Return an iterator of owned pairs.
    pub fn into_owned(self) -> impl Iterator<Item = (String, String)> + 'a {
        self.map(|(k, v)| (k.into_owned(), v.into_owned()))
    }
}

fn decode(input: &[u8]) -> Cow<'_, str> {
    if !input.iter().any(|&b| b == b'+' || b == b'%') {
        return String::from_utf8_lossy(input);
    }
    let replaced: Vec<u8> = input.iter().map(|&b| if b == b'+' { b' ' } else { b }).collect();
    let decoded = crate::percent::percent_decode(&replaced);
    Cow::Owned(String::from_utf8_lossy(&decoded).into_owned())
}

pub(crate) fn append_encoded(out: &mut String, s: &str) {
    for &b in s.as_bytes() {
        match b {
            b'*' | b'-' | b'.' | b'_' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => crate::percent::push_pct(out, b),
        }
    }
}

/// Percent-encode `input` for a form body; returns the whole encoded string
/// as one item (the `url` crate yields pieces; `.collect::<String>()` gives
/// the same result).
pub fn byte_serialize(input: &[u8]) -> std::iter::Once<String> {
    let mut s = String::new();
    append_encoded(&mut s, &String::from_utf8_lossy(input));
    std::iter::once(s)
}

/// Builds an `application/x-www-form-urlencoded` string.
pub struct Serializer {
    target: String,
    start: usize,
}

impl Serializer {
    pub fn new(target: String) -> Serializer {
        let start = target.len();
        Serializer { target, start }
    }

    pub fn for_suffix(target: String, start_position: usize) -> Serializer {
        Serializer { target, start: start_position }
    }

    fn sep(&mut self) {
        if self.target.len() > self.start {
            self.target.push('&');
        }
    }

    pub fn append_pair(&mut self, name: &str, value: &str) -> &mut Self {
        self.sep();
        append_encoded(&mut self.target, name);
        self.target.push('=');
        append_encoded(&mut self.target, value);
        self
    }

    pub fn append_key_only(&mut self, name: &str) -> &mut Self {
        self.sep();
        append_encoded(&mut self.target, name);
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
        self.target.truncate(self.start);
        self
    }

    pub fn finish(&mut self) -> String {
        std::mem::take(&mut self.target)
    }
}
