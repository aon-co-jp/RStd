//! UUIDs with the common `uuid` 1.x API, on `rstd-crypto`.
//!
//! * `new_v4`: 122 random bits from the OS CSPRNG on every call.
//! * `now_v7` (RFC 9562 section 6.2, method 1 + method 3): 48-bit Unix
//!   milliseconds, then a 42-bit counter (12 bits `rand_a` + top 30 bits of
//!   `rand_b`), then 32 fresh random bits. Within one process every value is
//!   strictly greater than the previous one, even when the clock stands still
//!   or goes backwards: the generator keeps the last millisecond, increments
//!   the counter and, on counter overflow, moves its own millisecond forward.
//!   A new millisecond reseeds the counter from the OS with its top bit clear,
//!   leaving at least 2^41 increments of headroom.
//! * `new_v5`: SHA-1 name-based (rstd-crypto).
//!
//! Parsing and formatting accept and produce exactly what uuid 1.29 does
//! (hyphenated, simple, braced, `urn:uuid:`), checked in the tests.

use std::fmt as sfmt;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub mod fmt_types;

/// Formatting adapters, as `uuid::fmt`.
pub mod fmt {
    pub use crate::fmt_types::{Braced, Hyphenated, Simple, Urn};
}

pub type Bytes = [u8; 16];

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Uuid([u8; 16]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Version {
    Nil = 0,
    Mac = 1,
    Dce = 2,
    Md5 = 3,
    Random = 4,
    Sha1 = 5,
    SortMac = 6,
    SortRand = 7,
    Custom = 8,
    Max = 0x0f,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Variant {
    NCS = 0,
    RFC4122,
    Microsoft,
    Future,
}

/// Parse error.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Error(String);

impl sfmt::Display for Error {
    fn fmt(&self, f: &mut sfmt::Formatter<'_>) -> sfmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn parse_hex32(s: &[u8]) -> Option<[u8; 16]> {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (hexval(s[2 * i])? << 4) | hexval(s[2 * i + 1])?;
    }
    Some(out)
}

fn parse_hyphenated(s: &[u8]) -> Option<[u8; 16]> {
    if s.len() != 36 {
        return None;
    }
    let mut hex = [0u8; 32];
    let mut j = 0;
    for (i, &c) in s.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return None;
            }
        } else {
            hex[j] = c;
            j += 1;
        }
    }
    parse_hex32(&hex)
}

fn try_parse(input: &[u8]) -> Option<[u8; 16]> {
    match input.len() {
        32 => parse_hex32(input),
        36 => parse_hyphenated(input),
        38 if input[0] == b'{' && input[37] == b'}' => parse_hyphenated(&input[1..37]),
        45 if input[..9].eq_ignore_ascii_case(b"urn:uuid:") => parse_hyphenated(&input[9..]),
        _ => None,
    }
}

impl Uuid {
    pub const NAMESPACE_DNS: Uuid = Uuid([0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8]);
    pub const NAMESPACE_URL: Uuid = Uuid([0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8]);
    pub const NAMESPACE_OID: Uuid = Uuid([0x6b, 0xa7, 0xb8, 0x12, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8]);
    pub const NAMESPACE_X500: Uuid = Uuid([0x6b, 0xa7, 0xb8, 0x14, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8]);

    pub const fn nil() -> Uuid {
        Uuid([0; 16])
    }
    pub const fn max() -> Uuid {
        Uuid([0xff; 16])
    }
    pub const fn from_bytes(b: Bytes) -> Uuid {
        Uuid(b)
    }
    pub const fn from_bytes_ref(b: &Bytes) -> &Uuid {
        // SAFETY: Uuid is #[repr(transparent)] over [u8; 16].
        unsafe { &*(b as *const Bytes as *const Uuid) }
    }
    pub fn from_slice(b: &[u8]) -> Result<Uuid, Error> {
        <[u8; 16]>::try_from(b)
            .map(Uuid)
            .map_err(|_| Error(format!("invalid length: expected 16 bytes, found {}", b.len())))
    }
    pub fn from_bytes_le(b: Bytes) -> Uuid {
        Uuid([b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]])
    }
    pub fn from_slice_le(b: &[u8]) -> Result<Uuid, Error> {
        Uuid::from_slice(b).map(|u| Uuid::from_bytes_le(u.0))
    }
    pub const fn from_u128(v: u128) -> Uuid {
        Uuid(v.to_be_bytes())
    }
    pub const fn from_u128_le(v: u128) -> Uuid {
        Uuid(v.to_le_bytes())
    }
    pub const fn from_u64_pair(hi: u64, lo: u64) -> Uuid {
        Uuid::from_u128(((hi as u128) << 64) | lo as u128)
    }
    pub fn from_fields(d1: u32, d2: u16, d3: u16, d4: &[u8; 8]) -> Uuid {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&d1.to_be_bytes());
        b[4..6].copy_from_slice(&d2.to_be_bytes());
        b[6..8].copy_from_slice(&d3.to_be_bytes());
        b[8..].copy_from_slice(d4);
        Uuid(b)
    }
    pub fn from_fields_le(d1: u32, d2: u16, d3: u16, d4: &[u8; 8]) -> Uuid {
        Uuid::from_fields(d1.swap_bytes(), d2.swap_bytes(), d3.swap_bytes(), d4)
    }

    pub fn parse_str(input: &str) -> Result<Uuid, Error> {
        Uuid::try_parse_ascii(input.as_bytes())
    }
    pub fn try_parse(input: &str) -> Result<Uuid, Error> {
        Uuid::try_parse_ascii(input.as_bytes())
    }
    pub fn try_parse_ascii(input: &[u8]) -> Result<Uuid, Error> {
        try_parse(input).map(Uuid).ok_or_else(|| Error("failed to parse a UUID".into()))
    }

    pub const fn as_bytes(&self) -> &Bytes {
        &self.0
    }
    pub const fn into_bytes(self) -> Bytes {
        self.0
    }
    pub fn to_bytes_le(&self) -> Bytes {
        Uuid::from_bytes_le(self.0).0
    }
    pub const fn as_u128(&self) -> u128 {
        u128::from_be_bytes(self.0)
    }
    pub const fn to_u128_le(&self) -> u128 {
        u128::from_le_bytes(self.0)
    }
    pub const fn as_u64_pair(&self) -> (u64, u64) {
        let v = self.as_u128();
        ((v >> 64) as u64, v as u64)
    }
    pub fn as_fields(&self) -> (u32, u16, u16, &[u8; 8]) {
        let b = &self.0;
        (
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_be_bytes([b[4], b[5]]),
            u16::from_be_bytes([b[6], b[7]]),
            b[8..].try_into().unwrap(),
        )
    }
    pub fn to_fields_le(&self) -> (u32, u16, u16, &[u8; 8]) {
        let (a, b, c, d) = self.as_fields();
        (a.swap_bytes(), b.swap_bytes(), c.swap_bytes(), d)
    }

    pub const fn is_nil(&self) -> bool {
        self.as_u128() == 0
    }
    pub const fn is_max(&self) -> bool {
        self.as_u128() == u128::MAX
    }
    pub const fn get_version_num(&self) -> usize {
        (self.0[6] >> 4) as usize
    }
    pub fn get_version(&self) -> Option<Version> {
        Some(match self.0[6] >> 4 {
            0 if self.is_nil() => Version::Nil,
            1 => Version::Mac,
            2 => Version::Dce,
            3 => Version::Md5,
            4 => Version::Random,
            5 => Version::Sha1,
            6 => Version::SortMac,
            7 => Version::SortRand,
            8 => Version::Custom,
            0xf if self.is_max() => Version::Max,
            _ => return None,
        })
    }
    pub fn get_variant(&self) -> Variant {
        match self.0[8] {
            x if x & 0x80 == 0 => Variant::NCS,
            x if x & 0x40 == 0 => Variant::RFC4122,
            x if x & 0x20 == 0 => Variant::Microsoft,
            _ => Variant::Future,
        }
    }

    /// Unix milliseconds of a version 7 UUID.
    pub fn get_timestamp_millis_v7(&self) -> Option<u64> {
        if self.get_version_num() != 7 {
            return None;
        }
        let b = &self.0;
        Some(u64::from_be_bytes([0, 0, b[0], b[1], b[2], b[3], b[4], b[5]]))
    }

    pub const fn hyphenated(self) -> fmt_types::Hyphenated {
        fmt_types::Hyphenated(self)
    }
    pub const fn simple(self) -> fmt_types::Simple {
        fmt_types::Simple(self)
    }
    pub const fn braced(self) -> fmt_types::Braced {
        fmt_types::Braced(self)
    }
    pub const fn urn(self) -> fmt_types::Urn {
        fmt_types::Urn(self)
    }
    pub fn as_hyphenated(&self) -> &fmt_types::Hyphenated {
        // SAFETY: Hyphenated is #[repr(transparent)] over Uuid.
        unsafe { &*(self as *const Uuid as *const fmt_types::Hyphenated) }
    }
    pub fn as_simple(&self) -> &fmt_types::Simple {
        // SAFETY: Simple is #[repr(transparent)] over Uuid.
        unsafe { &*(self as *const Uuid as *const fmt_types::Simple) }
    }
    pub fn as_braced(&self) -> &fmt_types::Braced {
        // SAFETY: Braced is #[repr(transparent)] over Uuid.
        unsafe { &*(self as *const Uuid as *const fmt_types::Braced) }
    }
    pub fn as_urn(&self) -> &fmt_types::Urn {
        // SAFETY: Urn is #[repr(transparent)] over Uuid.
        unsafe { &*(self as *const Uuid as *const fmt_types::Urn) }
    }

    pub const fn encode_buffer() -> [u8; 45] {
        [0; 45]
    }

    // ------------------------------------------------------------ generators

    /// Version 4: random.
    pub fn new_v4() -> Uuid {
        let mut b = [0u8; 16];
        rstd_crypto::os_random(&mut b);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        Uuid(b)
    }

    /// Version 4 from caller-supplied random bytes (version/variant are set).
    pub fn from_random_bytes(mut b: Bytes) -> Uuid {
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        Uuid(b)
    }

    /// Version 5: SHA-1 of namespace || name.
    pub fn new_v5(namespace: &Uuid, name: &[u8]) -> Uuid {
        let mut h = rstd_crypto::Sha1::new();
        h.update(&namespace.0);
        h.update(name);
        let d = h.finalize();
        let mut b = [0u8; 16];
        b.copy_from_slice(&d[..16]);
        b[6] = (b[6] & 0x0f) | 0x50;
        b[8] = (b[8] & 0x3f) | 0x80;
        Uuid(b)
    }

    /// Version 7, strictly increasing within this process (see crate docs).
    pub fn now_v7() -> Uuid {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let (ms, counter) = V7_STATE.lock().unwrap_or_else(|e| e.into_inner()).next(now);
        let mut tail = [0u8; 4];
        rstd_crypto::os_random(&mut tail);
        Uuid::v7_from_parts(ms, counter, u32::from_be_bytes(tail))
    }

    /// Version 7 from explicit parts: 48-bit milliseconds, 42-bit counter,
    /// 32 random bits.
    pub fn v7_from_parts(millis: u64, counter: u64, random: u32) -> Uuid {
        let ms = millis & ((1 << 48) - 1);
        let c = counter & ((1 << 42) - 1);
        let rand_a = (c >> 30) as u128; // 12 bits
        let c_low = (c & ((1 << 30) - 1)) as u128; // 30 bits
        let v = ((ms as u128) << 80)
            | (0x7u128 << 76)
            | (rand_a << 64)
            | (0b10u128 << 62)
            | (c_low << 32)
            | random as u128;
        Uuid::from_u128(v)
    }

    /// Version 7 for a given Unix time in milliseconds, using fresh random
    /// bits (not monotonic across calls).
    pub fn new_v7_from_millis(millis: u64) -> Uuid {
        let mut r = [0u8; 10];
        rstd_crypto::os_random(&mut r);
        let counter = u64::from_be_bytes([0, 0, r[0], r[1], r[2], r[3], r[4], r[5]]);
        Uuid::v7_from_parts(millis, counter, u32::from_be_bytes([r[6], r[7], r[8], r[9]]))
    }
}

// ---------------------------------------------------------------- v7 state

const COUNTER_MAX: u64 = (1 << 42) - 1;

struct V7State {
    last_ms: u64,
    counter: u64,
}

static V7_STATE: Mutex<V7State> = Mutex::new(V7State { last_ms: 0, counter: 0 });

impl V7State {
    fn reseed() -> u64 {
        let mut r = [0u8; 8];
        rstd_crypto::os_random(&mut r);
        // 41 random bits: top counter bit clear for >= 2^41 increments.
        u64::from_le_bytes(r) & ((1 << 41) - 1)
    }

    /// Returns (millis, counter) strictly greater than the previous pair.
    fn next(&mut self, now_ms: u64) -> (u64, u64) {
        advance(self, now_ms, V7State::reseed)
    }
}

fn advance(st: &mut V7State, now_ms: u64, reseed: impl Fn() -> u64) -> (u64, u64) {
    if now_ms > st.last_ms {
        st.last_ms = now_ms;
        st.counter = reseed();
    } else if st.counter < COUNTER_MAX {
        // Same millisecond, or the clock went backwards: keep our time.
        st.counter += 1;
    } else {
        // Counter exhausted: borrow the next millisecond.
        st.last_ms += 1;
        st.counter = reseed();
    }
    (st.last_ms, st.counter)
}

#[doc(hidden)]
pub mod __test_support {
    /// Drive the v7 state machine with a fixed clock (tests only).
    pub fn simulate(clock: &[u64], start_counter: u64) -> Vec<(u64, u64)> {
        let mut st = super::V7State { last_ms: 0, counter: 0 };

        clock
            .iter()
            .map(|&t| {
                super::advance(&mut st, t, || {

                    start_counter
                })
            })
            .collect()
    }
}

// ---------------------------------------------------------------- traits

impl sfmt::Display for Uuid {
    fn fmt(&self, f: &mut sfmt::Formatter<'_>) -> sfmt::Result {
        sfmt::Display::fmt(&self.hyphenated(), f)
    }
}
impl sfmt::Debug for Uuid {
    fn fmt(&self, f: &mut sfmt::Formatter<'_>) -> sfmt::Result {
        sfmt::Display::fmt(&self.hyphenated(), f)
    }
}
impl sfmt::LowerHex for Uuid {
    fn fmt(&self, f: &mut sfmt::Formatter<'_>) -> sfmt::Result {
        sfmt::LowerHex::fmt(&self.hyphenated(), f)
    }
}
impl sfmt::UpperHex for Uuid {
    fn fmt(&self, f: &mut sfmt::Formatter<'_>) -> sfmt::Result {
        sfmt::UpperHex::fmt(&self.hyphenated(), f)
    }
}
impl FromStr for Uuid {
    type Err = Error;
    fn from_str(s: &str) -> Result<Uuid, Error> {
        Uuid::parse_str(s)
    }
}
impl TryFrom<&str> for Uuid {
    type Error = Error;
    fn try_from(s: &str) -> Result<Uuid, Error> {
        Uuid::parse_str(s)
    }
}
impl TryFrom<String> for Uuid {
    type Error = Error;
    fn try_from(s: String) -> Result<Uuid, Error> {
        Uuid::parse_str(&s)
    }
}
impl TryFrom<Vec<u8>> for Uuid {
    type Error = Error;
    fn try_from(v: Vec<u8>) -> Result<Uuid, Error> {
        Uuid::from_slice(&v)
    }
}
impl From<Uuid> for String {
    fn from(u: Uuid) -> String {
        u.to_string()
    }
}
impl From<Uuid> for Vec<u8> {
    fn from(u: Uuid) -> Vec<u8> {
        u.0.to_vec()
    }
}
impl From<Uuid> for Bytes {
    fn from(u: Uuid) -> Bytes {
        u.0
    }
}
impl From<Bytes> for Uuid {
    fn from(b: Bytes) -> Uuid {
        Uuid(b)
    }
}
impl From<u128> for Uuid {
    fn from(v: u128) -> Uuid {
        Uuid::from_u128(v)
    }
}
impl From<Uuid> for u128 {
    fn from(u: Uuid) -> u128 {
        u.as_u128()
    }
}
impl AsRef<[u8]> for Uuid {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl AsRef<Bytes> for Uuid {
    fn as_ref(&self) -> &Bytes {
        &self.0
    }
}
impl std::borrow::Borrow<[u8]> for Uuid {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}
