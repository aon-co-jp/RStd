//! f64 に収まらない数の扱い。JSON の原文から数値の文字列を JSON Pointer ごとに拾い、10 進で比べる。
//! Numbers beyond f64: collect each number's original text by JSON Pointer and compare in decimal.
//!
//! RJSON の `LightValue` は変えない(列挙子を足すと利用側の網羅的な match が壊れるため)。
//! RJSON's `LightValue` is left as is (a new variant would break exhaustive matches downstream).

use std::cmp::Ordering;
use std::collections::HashMap;

/// JSON 文字列の中の数値を、JSON Pointer → 原文 の表にする。壊れた JSON なら `None`。
/// Map JSON Pointer → original number text. `None` for malformed JSON.
pub fn raw_numbers(text: &str) -> Option<HashMap<String, String>> {
    let mut out = HashMap::new();
    let mut p = Scan { b: text.as_bytes(), i: 0 };
    p.value(&mut String::new(), &mut out, 0)?;
    p.ws();
    (p.i == p.b.len()).then_some(out)
}

struct Scan<'a> {
    b: &'a [u8],
    i: usize,
}

impl Scan<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn string(&mut self) -> Option<String> {
        // 鍵の復号は RJSON に任せず、ここで最小限に行う(\uXXXX とサロゲート対を含む)。
        self.i += 1;
        let mut s = String::new();
        loop {
            let c = *self.b.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => return Some(s),
                b'\\' => {
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'n' => s.push('\n'),
                        b't' => s.push('\t'),
                        b'r' => s.push('\r'),
                        b'b' => s.push('\u{8}'),
                        b'f' => s.push('\u{c}'),
                        b'u' => {
                            let hex = |sc: &mut Self| -> Option<u32> {
                                let h = std::str::from_utf8(sc.b.get(sc.i..sc.i + 4)?).ok()?;
                                sc.i += 4;
                                u32::from_str_radix(h, 16).ok()
                            };
                            let mut cp = hex(self)?;
                            if (0xD800..0xDC00).contains(&cp) && self.b.get(self.i..self.i + 2) == Some(b"\\u") {
                                self.i += 2;
                                let lo = hex(self)?;
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo.wrapping_sub(0xDC00) & 0x3FF);
                            }
                            s.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                        other => s.push(other as char),
                    }
                }
                _ => {
                    // UTF-8 の続きのバイトもそのまま足す。
                    let start = self.i - 1;
                    let len = match c {
                        0..=0x7F => 1,
                        0xC0..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        _ => 4,
                    };
                    s.push_str(std::str::from_utf8(self.b.get(start..start + len)?).ok()?);
                    self.i = start + len;
                }
            }
        }
    }

    fn value(&mut self, ptr: &mut String, out: &mut HashMap<String, String>, depth: usize) -> Option<()> {
        if depth > 1000 {
            return None;
        }
        self.ws();
        match *self.b.get(self.i)? {
            b'{' => {
                self.i += 1;
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Some(());
                }
                loop {
                    self.ws();
                    if self.b.get(self.i) != Some(&b'"') {
                        return None;
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return None;
                    }
                    self.i += 1;
                    let base = ptr.len();
                    ptr.push('/');
                    ptr.push_str(&k.replace('~', "~0").replace('/', "~1"));
                    self.value(ptr, out, depth + 1)?;
                    ptr.truncate(base);
                    self.ws();
                    match *self.b.get(self.i)? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.i += 1;
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Some(());
                }
                let mut n = 0;
                loop {
                    let base = ptr.len();
                    ptr.push('/');
                    ptr.push_str(&n.to_string());
                    self.value(ptr, out, depth + 1)?;
                    ptr.truncate(base);
                    n += 1;
                    self.ws();
                    match *self.b.get(self.i)? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(|_| ()),
            b't' | b'f' | b'n' => {
                while self.i < self.b.len() && self.b[self.i].is_ascii_alphabetic() {
                    self.i += 1;
                }
                Some(())
            }
            _ => {
                let start = self.i;
                while self.i < self.b.len() && matches!(self.b[self.i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                    self.i += 1;
                }
                let raw = std::str::from_utf8(&self.b[start..self.i]).ok()?;
                Dec::parse(raw)?;
                out.insert(ptr.clone(), raw.to_string());
                Some(())
            }
        }
    }
}

/// 10 進数: 符号・桁(先頭と末尾の 0 なし)・指数。値は digits × 10^exp。
/// Decimal: sign, digits without leading/trailing zeros, exponent; value = digits × 10^exp.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Dec {
    neg: bool,
    digits: Vec<u8>,
    exp: i64,
}

impl Dec {
    pub fn parse(s: &str) -> Option<Dec> {
        let (neg, s) = match s.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, s),
        };
        let (mant, e) = match s.find(['e', 'E']) {
            Some(i) => (&s[..i], s[i + 1..].trim_start_matches('+').parse::<i64>().ok()?),
            None => (s, 0),
        };
        let (int, frac) = mant.split_once('.').unwrap_or((mant, ""));
        if int.is_empty() || !int.bytes().all(|c| c.is_ascii_digit()) || !frac.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let mut digits: Vec<u8> = int.bytes().chain(frac.bytes()).map(|c| c - b'0').collect();
        let mut exp = e.checked_sub(frac.len() as i64)?;
        while digits.first() == Some(&0) {
            digits.remove(0);
        }
        while digits.last() == Some(&0) {
            digits.pop();
            exp += 1;
        }
        if digits.is_empty() {
            return Some(Dec { neg: false, digits, exp: 0 });
        }
        Some(Dec { neg, digits, exp })
    }

    /// f64 から(最短の往復表記を使う)。 / From f64 via its shortest round-trip text.
    pub fn from_f64(x: f64) -> Option<Dec> {
        if !x.is_finite() {
            return None;
        }
        Dec::parse(&format!("{x:e}"))
    }

    fn cmp_abs(&self, o: &Dec) -> Ordering {
        let (ma, mb) = (self.digits.len() as i64 + self.exp, o.digits.len() as i64 + o.exp);
        if self.digits.is_empty() || o.digits.is_empty() {
            return self.digits.len().min(1).cmp(&o.digits.len().min(1));
        }
        ma.cmp(&mb).then_with(|| {
            let n = self.digits.len().max(o.digits.len());
            (0..n).map(|i| self.digits.get(i).unwrap_or(&0).cmp(o.digits.get(i).unwrap_or(&0))).find(|c| c.is_ne()).unwrap_or(Ordering::Equal)
        })
    }

    pub fn is_integer(&self) -> bool {
        self.exp >= 0
    }

    /// 整数どうしの割り切れ判定(除数は u64 に収まる整数)。 / Divisibility for integers with a u64 divisor.
    pub fn divisible_by(&self, m: &Dec) -> Option<bool> {
        if !self.is_integer() || !m.is_integer() || m.digits.is_empty() {
            return None;
        }
        let mut d: u128 = 0;
        for &x in &m.digits {
            d = d.checked_mul(10)?.checked_add(x as u128)?;
        }
        for _ in 0..m.exp {
            d = d.checked_mul(10)?;
        }
        if d > u64::MAX as u128 {
            return None;
        }
        let mut r: u128 = 0;
        for &x in &self.digits {
            r = (r * 10 + x as u128) % d;
        }
        for _ in 0..self.exp {
            r = (r * 10) % d;
        }
        Some(r == 0)
    }
}

impl PartialOrd for Dec {
    fn partial_cmp(&self, o: &Dec) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl Ord for Dec {
    fn cmp(&self, o: &Dec) -> Ordering {
        let zero_a = self.digits.is_empty();
        let zero_b = o.digits.is_empty();
        let sa = if zero_a { 0 } else if self.neg { -1 } else { 1 };
        let sb = if zero_b { 0 } else if o.neg { -1 } else { 1 };
        sa.cmp(&sb).then_with(|| if sa < 0 { o.cmp_abs(self) } else { self.cmp_abs(o) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_order_and_equality() {
        let d = |s| Dec::parse(s).unwrap();
        assert!(d("18446744073709551616") > d("18446744073709551615"));
        assert!(d("-18446744073709551616") < d("-18446744073709551615"));
        assert_eq!(d("1.0"), d("1"));
        assert_eq!(d("10e-1"), d("1"));
        assert!(d("0.0000000000000000000000000000001") > d("0"));
        assert_eq!(d("-0"), d("0"));
        assert_eq!(d("100000000000000000000").divisible_by(&d("3")), Some(false));
        let r = raw_numbers(r#"{"a":[1, 2.50e3], "b~/c": 123456789012345678901234567890}"#).unwrap();
        assert_eq!(r["/a/1"], "2.50e3");
        assert_eq!(r["/b~0~1c"], "123456789012345678901234567890");
    }
}
