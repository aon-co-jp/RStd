//! Dependency-free HTTP cookies with an API compatible with the common parts
//! of the `cookie` crate (RStd). Parsing and serialisation follow RFC 6265.
//!
//! Differences from `cookie`: times use `std::time` (`Duration` for
//! `Max-Age`, `SystemTime` for `Expires`) instead of the `time` crate, and
//! private cookies use ChaCha20-Poly1305 instead of AES-256-GCM (so they are
//! not interchangeable with cookies written by the `cookie` crate).

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[doc(hidden)]
pub use rstd_crypto as crypto;
mod jar;
mod secure;

pub use jar::{CookieJar, Delta, Iter};
pub use secure::{Key, KeyError, PrivateJar, SignedJar};

/// The `SameSite` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

impl fmt::Display for SameSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SameSite::Strict => "Strict",
            SameSite::Lax => "Lax",
            SameSite::None => "None",
        })
    }
}

/// Cookie expiration: a point in time or end of session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Expiration {
    DateTime(SystemTime),
    Session,
}

impl Expiration {
    pub fn is_datetime(&self) -> bool {
        matches!(self, Expiration::DateTime(_))
    }
    pub fn is_session(&self) -> bool {
        matches!(self, Expiration::Session)
    }
    pub fn datetime(self) -> Option<SystemTime> {
        match self {
            Expiration::DateTime(t) => Some(t),
            Expiration::Session => None,
        }
    }
}

impl From<SystemTime> for Expiration {
    fn from(t: SystemTime) -> Self {
        Expiration::DateTime(t)
    }
}
impl From<Option<SystemTime>> for Expiration {
    fn from(t: Option<SystemTime>) -> Self {
        t.map_or(Expiration::Session, Expiration::DateTime)
    }
}

/// Parse errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    MissingPair,
    EmptyName,
    Utf8Error,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ParseError::MissingPair => "the cookie is missing a name/value pair",
            ParseError::EmptyName => "the cookie's name is empty",
            ParseError::Utf8Error => "the cookie is not valid UTF-8 after decoding",
        })
    }
}
impl std::error::Error for ParseError {}

/// An HTTP cookie. The lifetime parameter exists for source compatibility
/// with `cookie::Cookie<'c>`; data is always owned.
#[derive(Clone, PartialEq, Eq)]
pub struct Cookie<'c> {
    name: String,
    value: String,
    expires: Option<Expiration>,
    max_age: Option<Duration>,
    domain: Option<String>,
    path: Option<String>,
    secure: Option<bool>,
    http_only: Option<bool>,
    same_site: Option<SameSite>,
    partitioned: Option<bool>,
    _p: PhantomData<&'c str>,
}

impl fmt::Debug for Cookie<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cookie({self})")
    }
}

const DAY: u64 = 86_400;

impl<'c> Cookie<'c> {
    pub fn new<N: Into<Cow<'c, str>>, V: Into<Cow<'c, str>>>(name: N, value: V) -> Self {
        Cookie {
            name: name.into().into_owned(),
            value: value.into().into_owned(),
            expires: None,
            max_age: None,
            domain: None,
            path: None,
            secure: None,
            http_only: None,
            same_site: None,
            partitioned: None,
            _p: PhantomData,
        }
    }

    pub fn named<N: Into<Cow<'c, str>>>(name: N) -> Self {
        Self::new(name, "")
    }

    pub fn build<C: Into<Cookie<'c>>>(base: C) -> CookieBuilder<'c> {
        CookieBuilder { cookie: base.into() }
    }

    /// Parse a `Set-Cookie` / single `Cookie` string (RFC 6265 §5.2).
    pub fn parse<S: Into<Cow<'c, str>>>(s: S) -> Result<Cookie<'c>, ParseError> {
        parse(&s.into(), false)
    }

    /// Like `parse`, but percent-decodes the name and value.
    pub fn parse_encoded<S: Into<Cow<'c, str>>>(s: S) -> Result<Cookie<'c>, ParseError> {
        parse(&s.into(), true)
    }

    /// Split a `Cookie:` request header (`a=1; b=2`) into cookies, skipping bad pairs.
    pub fn split_parse<S: Into<Cow<'c, str>>>(s: S) -> impl Iterator<Item = Result<Cookie<'c>, ParseError>> {
        let s = s.into().into_owned();
        s.split(';').filter(|p| !p.trim().is_empty()).map(|p| parse(p, false)).collect::<Vec<_>>().into_iter()
    }

    pub fn into_owned(self) -> Cookie<'static> {
        Cookie {
            name: self.name,
            value: self.value,
            expires: self.expires,
            max_age: self.max_age,
            domain: self.domain,
            path: self.path,
            secure: self.secure,
            http_only: self.http_only,
            same_site: self.same_site,
            partitioned: self.partitioned,
            _p: PhantomData,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    /// The value with one pair of surrounding double quotes removed.
    pub fn value(&self) -> &str {
        let v = self.value.as_str();
        if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
            &v[1..v.len() - 1]
        } else {
            v
        }
    }
    pub fn value_trimmed(&self) -> &str {
        self.value()
    }
    pub fn name_value(&self) -> (&str, &str) {
        (self.name(), self.value())
    }
    pub fn http_only(&self) -> Option<bool> {
        self.http_only
    }
    pub fn secure(&self) -> Option<bool> {
        self.secure
    }
    pub fn same_site(&self) -> Option<SameSite> {
        self.same_site
    }
    pub fn partitioned(&self) -> Option<bool> {
        self.partitioned
    }
    pub fn max_age(&self) -> Option<Duration> {
        self.max_age
    }
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }
    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref().map(|d| d.strip_prefix('.').unwrap_or(d))
    }
    pub fn expires(&self) -> Option<Expiration> {
        self.expires
    }
    pub fn expires_datetime(&self) -> Option<SystemTime> {
        self.expires.and_then(|e| e.datetime())
    }

    pub fn set_name<N: Into<Cow<'c, str>>>(&mut self, name: N) {
        self.name = name.into().into_owned();
    }
    pub fn set_value<V: Into<Cow<'c, str>>>(&mut self, value: V) {
        self.value = value.into().into_owned();
    }
    pub fn set_http_only<T: Into<Option<bool>>>(&mut self, v: T) {
        self.http_only = v.into();
    }
    pub fn set_secure<T: Into<Option<bool>>>(&mut self, v: T) {
        self.secure = v.into();
    }
    pub fn set_same_site<T: Into<Option<SameSite>>>(&mut self, v: T) {
        self.same_site = v.into();
    }
    pub fn set_partitioned<T: Into<Option<bool>>>(&mut self, v: T) {
        self.partitioned = v.into();
    }
    pub fn set_max_age<D: Into<Option<Duration>>>(&mut self, v: D) {
        self.max_age = v.into();
    }
    pub fn set_path<P: Into<Cow<'c, str>>>(&mut self, p: P) {
        self.path = Some(p.into().into_owned());
    }
    pub fn unset_path(&mut self) {
        self.path = None;
    }
    pub fn set_domain<D: Into<Cow<'c, str>>>(&mut self, d: D) {
        self.domain = Some(d.into().into_owned());
    }
    pub fn unset_domain(&mut self) {
        self.domain = None;
    }
    pub fn set_expires<E: Into<Expiration>>(&mut self, e: E) {
        self.expires = Some(e.into());
    }
    pub fn unset_expires(&mut self) {
        self.expires = None;
    }
    /// Expire 20 years from now (same as `cookie`).
    pub fn make_permanent(&mut self) {
        let d = Duration::from_secs(365 * DAY * 20);
        self.max_age = Some(d);
        self.expires = Some(Expiration::DateTime(SystemTime::now() + d));
    }
    /// Empty value, `Max-Age=0`, expiry one year in the past.
    pub fn make_removal(&mut self) {
        self.value.clear();
        self.max_age = Some(Duration::ZERO);
        self.expires = Some(Expiration::DateTime(SystemTime::now() - Duration::from_secs(365 * DAY)));
    }

    /// `name=value` with name and value percent-encoded.
    pub fn encoded(&self) -> Encoded<'_, 'c> {
        Encoded(self)
    }
    /// `name=value` only.
    pub fn stripped(&self) -> Stripped<'_, 'c> {
        Stripped(self)
    }

    fn fmt_parameters(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.http_only == Some(true) {
            f.write_str("; HttpOnly")?;
        }
        if let Some(ss) = self.same_site {
            write!(f, "; SameSite={ss}")?;
        }
        if self.partitioned == Some(true) {
            f.write_str("; Partitioned")?;
        }
        // Browsers reject SameSite=None without Secure; add it unless Secure
        // was explicitly set to false (same rule as `cookie`).
        let secure = self.secure == Some(true)
            || (self.secure.is_none() && (self.same_site == Some(SameSite::None) || self.partitioned == Some(true)));
        if secure {
            f.write_str("; Secure")?;
        }
        if let Some(p) = &self.path {
            write!(f, "; Path={p}")?;
        }
        if let Some(d) = self.domain() {
            write!(f, "; Domain={d}")?;
        }
        if let Some(ma) = self.max_age {
            write!(f, "; Max-Age={}", ma.as_secs())?;
        }
        if let Some(Expiration::DateTime(t)) = self.expires {
            write!(f, "; Expires={}", http_date(t))?;
        }
        Ok(())
    }
}

impl fmt::Display for Cookie<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.name, self.value)?;
        self.fmt_parameters(f)
    }
}

pub struct Encoded<'a, 'c>(&'a Cookie<'c>);
impl fmt::Display for Encoded<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", pct_encode(&self.0.name), pct_encode(&self.0.value))?;
        self.0.fmt_parameters(f)
    }
}
impl<'a, 'c> Encoded<'a, 'c> {
    pub fn stripped(self) -> impl fmt::Display + 'a {
        struct S<'a, 'c>(&'a Cookie<'c>);
        impl fmt::Display for S<'_, '_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}={}", pct_encode(&self.0.name), pct_encode(&self.0.value))
            }
        }
        S(self.0)
    }
}

pub struct Stripped<'a, 'c>(&'a Cookie<'c>);
impl fmt::Display for Stripped<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.0.name, self.0.value)
    }
}

impl<'a> From<&'a str> for Cookie<'a> {
    fn from(name: &'a str) -> Self {
        Cookie::new(name, "")
    }
}
impl From<String> for Cookie<'static> {
    fn from(name: String) -> Self {
        Cookie::new(name, "")
    }
}
impl<'a, N: Into<Cow<'a, str>>, V: Into<Cow<'a, str>>> From<(N, V)> for Cookie<'a> {
    fn from((n, v): (N, V)) -> Self {
        Cookie::new(n, v)
    }
}
impl<'a> From<CookieBuilder<'a>> for Cookie<'a> {
    fn from(b: CookieBuilder<'a>) -> Self {
        b.cookie
    }
}
impl<'a> AsRef<Cookie<'a>> for Cookie<'a> {
    fn as_ref(&self) -> &Cookie<'a> {
        self
    }
}

impl std::str::FromStr for Cookie<'static> {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        parse(s, false)
    }
}

/// Builder returned by [`Cookie::build`].
#[derive(Debug, Clone, PartialEq)]
pub struct CookieBuilder<'c> {
    cookie: Cookie<'c>,
}

impl<'c> CookieBuilder<'c> {
    pub fn new<N: Into<Cow<'c, str>>, V: Into<Cow<'c, str>>>(name: N, value: V) -> Self {
        CookieBuilder { cookie: Cookie::new(name, value) }
    }
    pub fn expires<E: Into<Expiration>>(mut self, e: E) -> Self {
        self.cookie.set_expires(e);
        self
    }
    pub fn max_age(mut self, d: Duration) -> Self {
        self.cookie.set_max_age(d);
        self
    }
    pub fn domain<D: Into<Cow<'c, str>>>(mut self, d: D) -> Self {
        self.cookie.set_domain(d);
        self
    }
    pub fn path<P: Into<Cow<'c, str>>>(mut self, p: P) -> Self {
        self.cookie.set_path(p);
        self
    }
    pub fn secure(mut self, v: bool) -> Self {
        self.cookie.set_secure(v);
        self
    }
    pub fn http_only(mut self, v: bool) -> Self {
        self.cookie.set_http_only(v);
        self
    }
    pub fn same_site(mut self, v: SameSite) -> Self {
        self.cookie.set_same_site(v);
        self
    }
    pub fn partitioned(mut self, v: bool) -> Self {
        self.cookie.set_partitioned(v);
        self
    }
    pub fn permanent(mut self) -> Self {
        self.cookie.make_permanent();
        self
    }
    pub fn removal(mut self) -> Self {
        self.cookie.make_removal();
        self
    }
    pub fn inner(&self) -> &Cookie<'c> {
        &self.cookie
    }
    pub fn inner_mut(&mut self) -> &mut Cookie<'c> {
        &mut self.cookie
    }
    pub fn build(self) -> Cookie<'c> {
        self.cookie
    }
    pub fn finish(self) -> Cookie<'c> {
        self.cookie
    }
}

impl fmt::Display for CookieBuilder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.cookie.fmt(f)
    }
}

// ---------------------------------------------------------------- parsing

fn parse<'c>(s: &str, decode: bool) -> Result<Cookie<'c>, ParseError> {
    let mut attrs = s.split(';');
    let pair = attrs.next().unwrap_or("");
    let eq = pair.find('=').ok_or(ParseError::MissingPair)?;
    let name = pair[..eq].trim();
    let value = pair[eq + 1..].trim();
    if name.is_empty() {
        return Err(ParseError::EmptyName);
    }
    let (name, value) = if decode {
        (pct_decode(name).ok_or(ParseError::Utf8Error)?, pct_decode(value).ok_or(ParseError::Utf8Error)?)
    } else {
        (name.to_string(), value.to_string())
    };
    let mut c = Cookie::new(name, value);
    for attr in attrs {
        let (k, v) = match attr.find('=') {
            Some(i) => (attr[..i].trim(), Some(attr[i + 1..].trim())),
            None => (attr.trim(), None),
        };
        match (k.to_ascii_lowercase().as_str(), v) {
            ("secure", _) => c.secure = Some(true),
            ("httponly", _) => c.http_only = Some(true),
            ("partitioned", _) => c.partitioned = Some(true),
            ("max-age", Some(v)) => {
                // RFC 6265 §5.2.2: digits with optional leading '-'; <=0 means expire now.
                let neg = v.starts_with('-');
                let digits = if neg { &v[1..] } else { v };
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    let secs = if neg { 0 } else { digits.parse::<u64>().unwrap_or(u64::MAX) };
                    c.max_age = Some(Duration::from_secs(secs));
                }
            }
            ("domain", Some(v)) if !v.is_empty() => c.domain = Some(v.to_string()),
            ("path", Some(v)) => c.path = Some(v.to_string()),
            ("samesite", Some(v)) => {
                c.same_site = match v.to_ascii_lowercase().as_str() {
                    "strict" => Some(SameSite::Strict),
                    "lax" => Some(SameSite::Lax),
                    "none" => Some(SameSite::None),
                    _ => None,
                }
            }
            ("expires", Some(v)) => {
                if let Some(t) = parse_http_date(v) {
                    c.expires = Some(Expiration::DateTime(t));
                }
            }
            _ => {}
        }
    }
    Ok(c)
}

fn pct_encode(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"!#$&'*+-.^_`|~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(v) = h {
                o.push(v);
                i += 3;
                continue;
            }
        }
        o.push(b[i]);
        i += 1;
    }
    String::from_utf8(o).ok()
}

// ---------------------------------------------------------------- HTTP dates

const WD: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MON: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { yoe + era * 400 + 1 } else { yoe + era * 400 }, m, d)
}

/// Format as IMF-fixdate, e.g. `Sun, 06 Nov 1994 08:49:37 GMT`.
pub(crate) fn http_date(t: SystemTime) -> String {
    let secs: i64 = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    let days = secs.div_euclid(DAY as i64);
    let rem = secs.rem_euclid(DAY as i64);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WD[days.rem_euclid(7) as usize],
        d,
        MON[m as usize - 1],
        y,
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// Parse a cookie date per RFC 6265 §5.1.1 (tolerant token-based algorithm;
/// handles IMF-fixdate, RFC 850 and asctime forms).
pub(crate) fn parse_http_date(s: &str) -> Option<SystemTime> {
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    let is_delim = |c: char| {
        c == '\t' || (' '..='/').contains(&c) || (';'..='@').contains(&c) || ('['..='`').contains(&c) || ('{'..='~').contains(&c)
    };
    for tok in s.split(is_delim).filter(|t| !t.is_empty()) {
        if time.is_none() {
            let parts: Vec<&str> = tok.split(':').collect();
            if parts.len() == 3 && parts.iter().all(|p| (1..=2).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())) {
                let v: Vec<u32> = parts.iter().map(|p| p.parse().unwrap()).collect();
                time = Some((v[0], v[1], v[2]));
                continue;
            }
        }
        let lead: String = tok.chars().take_while(|c| c.is_ascii_digit()).collect();
        if day.is_none() && (1..=2).contains(&lead.len()) && tok.len() <= 2 {
            day = lead.parse::<u32>().ok();
            continue;
        }
        if month.is_none() && tok.len() >= 3 {
            let p = tok[..3].to_ascii_lowercase();
            if let Some(i) = MON.iter().position(|m| m.to_ascii_lowercase() == p) {
                month = Some(i as u32 + 1);
                continue;
            }
        }
        if year.is_none() && (2..=4).contains(&lead.len()) {
            year = lead.parse::<i64>().ok();
            continue;
        }
    }
    let (h, mi, se) = time?;
    let mut y = year?;
    if (70..=99).contains(&y) {
        y += 1900;
    } else if (0..=69).contains(&y) {
        y += 2000;
    }
    let (m, d) = (month?, day?);
    if !(1..=31).contains(&d) || y < 1601 || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let secs = days_from_civil(y, m, d) * DAY as i64 + (h * 3600 + mi * 60 + se) as i64;
    Some(if secs >= 0 {
        UNIX_EPOCH + Duration::from_secs(secs as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs((-secs) as u64)
    })
}
