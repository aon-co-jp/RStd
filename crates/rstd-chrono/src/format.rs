//! strftime-style formatting and parsing, RFC 3339 and RFC 2822.

use std::fmt::{self, Write};

use crate::{
    write_time, write_year, Datelike, DateTime, FixedOffset, MappedLocalTime, NaiveDate,
    NaiveDateTime, NaiveTime, TimeDelta, TimeZone, Timelike, Weekday, MONTH_NAMES,
};

/// How many fraction digits [`DateTime::to_rfc3339_opts`] writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SecondsFormat {
    Secs,
    Millis,
    Micros,
    Nanos,
    AutoSi,
}

#[derive(Debug, Clone, PartialEq, Eq, Copy, Hash)]
#[non_exhaustive]
pub enum ParseErrorKind {
    OutOfRange,
    Impossible,
    NotEnough,
    Invalid,
    TooShort,
    TooLong,
    BadFormat,
}

#[derive(Debug, Clone, PartialEq, Eq, Copy, Hash)]
pub struct ParseError(pub(crate) ParseErrorKind);

impl ParseError {
    pub const fn kind(&self) -> ParseErrorKind {
        self.0
    }
}
impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            ParseErrorKind::OutOfRange => "input is out of range",
            ParseErrorKind::Impossible => "no possible date and time matching input",
            ParseErrorKind::NotEnough => "input is not enough for unique date and time",
            ParseErrorKind::Invalid => "input contains invalid characters",
            ParseErrorKind::TooShort => "premature end of input",
            ParseErrorKind::TooLong => "trailing input",
            ParseErrorKind::BadFormat => "bad or unsupported format string",
        })
    }
}
impl std::error::Error for ParseError {}

pub type ParseResult<T> = Result<T, ParseError>;

const OUT_OF_RANGE: ParseError = ParseError(ParseErrorKind::OutOfRange);
const IMPOSSIBLE: ParseError = ParseError(ParseErrorKind::Impossible);
const NOT_ENOUGH: ParseError = ParseError(ParseErrorKind::NotEnough);
const INVALID: ParseError = ParseError(ParseErrorKind::Invalid);
const TOO_SHORT: ParseError = ParseError(ParseErrorKind::TooShort);
const TOO_LONG: ParseError = ParseError(ParseErrorKind::TooLong);
const BAD_FORMAT: ParseError = ParseError(ParseErrorKind::BadFormat);

// ---------------------------------------------------------------------------
// format items

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Pad {
    None,
    Zero,
    Space,
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Num {
    Year,
    YearDiv100,
    YearMod100,
    IsoYear,
    IsoYearDiv100,
    IsoYearMod100,
    Quarter,
    Month,
    Day,
    WeekFromSun,
    WeekFromMon,
    IsoWeek,
    NumDaysFromSun,
    WeekdayFromMon,
    Ordinal,
    Hour,
    Hour12,
    Minute,
    Second,
    Nanosecond,
    Timestamp,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Fix {
    ShortMonthName,
    LongMonthName,
    ShortWeekdayName,
    LongWeekdayName,
    LowerAmPm,
    UpperAmPm,
    Nanosecond,
    Nanosecond3,
    Nanosecond6,
    Nanosecond9,
    Nano3NoDot,
    Nano6NoDot,
    Nano9NoDot,
    TimezoneName,
    TzOffset,
    TzOffsetColon,
    TzOffsetDoubleColon,
    TzOffsetTripleColon,
    TzOffsetPermissive,
    Rfc3339,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Item {
    Literal(String),
    Space(String),
    Numeric(Num, Pad),
    Fixed(Fix),
    Error,
}

fn n0(k: Num) -> Item {
    Item::Numeric(k, Pad::Zero)
}
fn ns(k: Num) -> Item {
    Item::Numeric(k, Pad::Space)
}
fn nn(k: Num) -> Item {
    Item::Numeric(k, Pad::None)
}
fn lit(s: &str) -> Item {
    Item::Literal(s.to_string())
}
fn fx(f: Fix) -> Item {
    Item::Fixed(f)
}

/// Splits a strftime format string into items.
pub(crate) fn strftime_items(fmt: &str) -> Vec<Item> {
    let mut out = Vec::new();
    let mut rest = fmt;
    while let Some(c) = rest.chars().next() {
        if c != '%' {
            let pred: fn(char) -> bool =
                if c.is_whitespace() { |c| !c.is_whitespace() } else { |c| c.is_whitespace() || c == '%' };
            let end = rest.find(pred).unwrap_or(rest.len());
            let piece = rest[..end].to_string();
            out.push(if c.is_whitespace() { Item::Space(piece) } else { Item::Literal(piece) });
            rest = &rest[end..];
            continue;
        }
        rest = &rest[1..];
        let mut chars = rest.chars();
        let Some(mut spec) = chars.next() else {
            out.push(Item::Error);
            break;
        };
        let pad = match spec {
            '-' => Some(Pad::None),
            '0' => Some(Pad::Zero),
            '_' => Some(Pad::Space),
            _ => None,
        };
        let alternate = spec == '#';
        if pad.is_some() || alternate {
            match chars.next() {
                Some(c) => spec = c,
                None => {
                    out.push(Item::Error);
                    break;
                }
            }
        }
        if alternate && spec != 'z' {
            out.push(Item::Error);
            rest = chars.as_str();
            continue;
        }
        let mut items: Vec<Item> = match spec {
            'A' => vec![fx(Fix::LongWeekdayName)],
            'B' => vec![fx(Fix::LongMonthName)],
            'C' => vec![n0(Num::YearDiv100)],
            'D' | 'x' => vec![n0(Num::Month), lit("/"), n0(Num::Day), lit("/"), n0(Num::YearMod100)],
            'F' => vec![n0(Num::Year), lit("-"), n0(Num::Month), lit("-"), n0(Num::Day)],
            'G' => vec![n0(Num::IsoYear)],
            'H' => vec![n0(Num::Hour)],
            'I' => vec![n0(Num::Hour12)],
            'M' => vec![n0(Num::Minute)],
            'P' => vec![fx(Fix::LowerAmPm)],
            'R' => vec![n0(Num::Hour), lit(":"), n0(Num::Minute)],
            'S' => vec![n0(Num::Second)],
            'T' | 'X' => vec![n0(Num::Hour), lit(":"), n0(Num::Minute), lit(":"), n0(Num::Second)],
            'U' => vec![n0(Num::WeekFromSun)],
            'V' => vec![n0(Num::IsoWeek)],
            'W' => vec![n0(Num::WeekFromMon)],
            'Y' => vec![n0(Num::Year)],
            'Z' => vec![fx(Fix::TimezoneName)],
            'a' => vec![fx(Fix::ShortWeekdayName)],
            'b' | 'h' => vec![fx(Fix::ShortMonthName)],
            'c' => vec![
                fx(Fix::ShortWeekdayName),
                Item::Space(" ".into()),
                fx(Fix::ShortMonthName),
                Item::Space(" ".into()),
                ns(Num::Day),
                Item::Space(" ".into()),
                n0(Num::Hour),
                lit(":"),
                n0(Num::Minute),
                lit(":"),
                n0(Num::Second),
                Item::Space(" ".into()),
                n0(Num::Year),
            ],
            'd' => vec![n0(Num::Day)],
            'e' => vec![ns(Num::Day)],
            'f' => vec![n0(Num::Nanosecond)],
            'g' => vec![n0(Num::IsoYearMod100)],
            'j' => vec![n0(Num::Ordinal)],
            'k' => vec![ns(Num::Hour)],
            'l' => vec![ns(Num::Hour12)],
            'm' => vec![n0(Num::Month)],
            'n' => vec![Item::Space("\n".into())],
            'p' => vec![fx(Fix::UpperAmPm)],
            'q' => vec![nn(Num::Quarter)],
            'r' => vec![
                n0(Num::Hour12),
                lit(":"),
                n0(Num::Minute),
                lit(":"),
                n0(Num::Second),
                Item::Space(" ".into()),
                fx(Fix::UpperAmPm),
            ],
            's' => vec![nn(Num::Timestamp)],
            't' => vec![Item::Space("\t".into())],
            'u' => vec![nn(Num::WeekdayFromMon)],
            'v' => vec![ns(Num::Day), lit("-"), fx(Fix::ShortMonthName), lit("-"), n0(Num::Year)],
            'w' => vec![nn(Num::NumDaysFromSun)],
            'y' => vec![n0(Num::YearMod100)],
            'z' => vec![fx(if alternate { Fix::TzOffsetPermissive } else { Fix::TzOffset })],
            '+' => vec![fx(Fix::Rfc3339)],
            ':' => {
                let r = chars.as_str();
                if let Some(r2) = r.strip_prefix("::z") {
                    chars = r2.chars();
                    vec![fx(Fix::TzOffsetTripleColon)]
                } else if let Some(r2) = r.strip_prefix(":z") {
                    chars = r2.chars();
                    vec![fx(Fix::TzOffsetDoubleColon)]
                } else if let Some(r2) = r.strip_prefix('z') {
                    chars = r2.chars();
                    vec![fx(Fix::TzOffsetColon)]
                } else {
                    vec![Item::Error]
                }
            }
            '.' => {
                let r = chars.as_str();
                let (item, adv) = if r.starts_with("3f") {
                    (fx(Fix::Nanosecond3), 2)
                } else if r.starts_with("6f") {
                    (fx(Fix::Nanosecond6), 2)
                } else if r.starts_with("9f") {
                    (fx(Fix::Nanosecond9), 2)
                } else if r.starts_with('f') {
                    (fx(Fix::Nanosecond), 1)
                } else {
                    // consume what chrono would have consumed before failing
                    let mut cs = r.chars();
                    let first = cs.next();
                    let adv = match first {
                        Some(c @ ('3' | '6' | '9')) => c.len_utf8() + cs.next().map_or(0, |c| c.len_utf8()),
                        Some(c) => c.len_utf8(),
                        None => 0,
                    };
                    (Item::Error, adv)
                };
                chars = r[adv..].chars();
                vec![item]
            }
            '3' | '6' | '9' => {
                let r = chars.as_str();
                match r.chars().next() {
                    Some('f') => {
                        chars = r[1..].chars();
                        vec![fx(match spec {
                            '3' => Fix::Nano3NoDot,
                            '6' => Fix::Nano6NoDot,
                            _ => Fix::Nano9NoDot,
                        })]
                    }
                    Some(c) => {
                        chars = r[c.len_utf8()..].chars();
                        vec![Item::Error]
                    }
                    None => vec![Item::Error],
                }
            }
            '%' => vec![lit("%")],
            _ => vec![Item::Error],
        };
        if let Some(p) = pad {
            if items.len() == 1 {
                if let Item::Numeric(k, _) = items[0] {
                    items[0] = Item::Numeric(k, p);
                } else {
                    items = vec![Item::Error];
                }
            } else {
                items = vec![Item::Error];
            }
        }
        out.extend(items);
        rest = chars.as_str();
    }
    out
}

// ---------------------------------------------------------------------------
// formatting

/// The result of `format(...)`; writes when displayed.
#[derive(Debug, Clone)]
pub struct DelayedFormat<'a> {
    date: Option<NaiveDate>,
    time: Option<NaiveTime>,
    off: Option<(String, FixedOffset)>,
    fmt: &'a str,
}

impl<'a> DelayedFormat<'a> {
    pub(crate) fn new(
        date: Option<NaiveDate>,
        time: Option<NaiveTime>,
        off: Option<(String, FixedOffset)>,
        fmt: &'a str,
    ) -> Self {
        DelayedFormat { date, time, off, fmt }
    }
    pub(crate) fn new_with_offset(
        date: Option<NaiveDate>,
        time: Option<NaiveTime>,
        off: FixedOffset,
        name: String,
        fmt: &'a str,
    ) -> Self {
        DelayedFormat { date, time, off: Some((name, off)), fmt }
    }
    /// Writes into any `fmt::Write`.
    pub fn write_to(&self, w: &mut impl Write) -> fmt::Result {
        for item in strftime_items(self.fmt) {
            self.write_item(w, &item)?;
        }
        Ok(())
    }

    fn write_item(&self, w: &mut impl Write, item: &Item) -> fmt::Result {
        match item {
            Item::Literal(s) | Item::Space(s) => w.write_str(s),
            Item::Numeric(k, pad) => self.write_num(w, *k, *pad),
            Item::Fixed(f) => self.write_fixed(w, *f),
            Item::Error => Err(fmt::Error),
        }
    }

    fn write_num(&self, w: &mut impl Write, k: Num, pad: Pad) -> fmt::Result {
        fn two(w: &mut impl Write, v: u8, pad: Pad) -> fmt::Result {
            match (v / 10, pad) {
                (0, Pad::None) => {}
                (0, Pad::Space) => w.write_char(' ')?,
                (t, _) => w.write_char((b'0'.wrapping_add(t)) as char)?,
            }
            w.write_char((b'0' + v % 10) as char)
        }
        fn n(w: &mut impl Write, width: usize, v: i64, pad: Pad, sign: bool) -> fmt::Result {
            if sign {
                match pad {
                    Pad::None => write!(w, "{v:+}"),
                    Pad::Zero => write!(w, "{:+01$}", v, width + 1),
                    Pad::Space => write!(w, "{:+1$}", v, width + 1),
                }
            } else {
                match pad {
                    Pad::None => write!(w, "{v}"),
                    Pad::Zero => write!(w, "{v:0width$}"),
                    Pad::Space => write!(w, "{v:width$}"),
                }
            }
        }
        fn year(w: &mut impl Write, y: i32, pad: Pad) -> fmt::Result {
            if (1000..=9999).contains(&y) {
                write!(w, "{y}")
            } else {
                n(w, 4, y as i64, pad, !(0..10_000).contains(&y))
            }
        }
        fn weeks_from(d: &NaiveDate, start: Weekday) -> i32 {
            (d.ordinal() as i32 - d.weekday().days_since(start) as i32 + 6) / 7
        }
        match (k, self.date, self.time) {
            (Num::Year, Some(d), _) => year(w, d.year(), pad),
            (Num::YearDiv100, Some(d), _) => two(w, d.year().div_euclid(100) as u8, pad),
            (Num::YearMod100, Some(d), _) => two(w, d.year().rem_euclid(100) as u8, pad),
            (Num::IsoYear, Some(d), _) => year(w, d.iso_week().year(), pad),
            (Num::IsoYearDiv100, Some(d), _) => two(w, d.iso_week().year().div_euclid(100) as u8, pad),
            (Num::IsoYearMod100, Some(d), _) => two(w, d.iso_week().year().rem_euclid(100) as u8, pad),
            (Num::Quarter, Some(d), _) => w.write_char((b'0' + d.quarter() as u8) as char),
            (Num::Month, Some(d), _) => two(w, d.month() as u8, pad),
            (Num::Day, Some(d), _) => two(w, d.day() as u8, pad),
            (Num::WeekFromSun, Some(d), _) => two(w, weeks_from(&d, Weekday::Sun) as u8, pad),
            (Num::WeekFromMon, Some(d), _) => two(w, weeks_from(&d, Weekday::Mon) as u8, pad),
            (Num::IsoWeek, Some(d), _) => two(w, d.iso_week().week() as u8, pad),
            (Num::NumDaysFromSun, Some(d), _) => {
                w.write_char((b'0' + d.weekday().num_days_from_sunday() as u8) as char)
            }
            (Num::WeekdayFromMon, Some(d), _) => {
                w.write_char((b'0' + d.weekday().number_from_monday() as u8) as char)
            }
            (Num::Ordinal, Some(d), _) => n(w, 3, d.ordinal() as i64, pad, false),
            (Num::Hour, _, Some(t)) => two(w, t.hour() as u8, pad),
            (Num::Hour12, _, Some(t)) => two(w, t.hour12().1 as u8, pad),
            (Num::Minute, _, Some(t)) => two(w, t.minute() as u8, pad),
            (Num::Second, _, Some(t)) => two(w, (t.second() + t.nanosecond() / 1_000_000_000) as u8, pad),
            (Num::Nanosecond, _, Some(t)) => n(w, 9, (t.nanosecond() % 1_000_000_000) as i64, pad, false),
            (Num::Timestamp, Some(d), Some(t)) => {
                let off = self.off.as_ref().map_or(0, |(_, o)| o.local_minus_utc() as i64);
                let ts = d.and_time(t).utc_timestamp() - off;
                n(w, 9, ts, pad, false)
            }
            _ => Err(fmt::Error),
        }
    }

    fn write_fixed(&self, w: &mut impl Write, f: Fix) -> fmt::Result {
        let off = self.off.as_ref();
        match (f, self.date, self.time, off) {
            (Fix::ShortMonthName, Some(d), _, _) => w.write_str(&MONTH_NAMES[d.month0() as usize][..3]),
            (Fix::LongMonthName, Some(d), _, _) => w.write_str(MONTH_NAMES[d.month0() as usize]),
            (Fix::ShortWeekdayName, Some(d), _, _) => w.write_str(&d.weekday().name()[..3]),
            (Fix::LongWeekdayName, Some(d), _, _) => w.write_str(d.weekday().name()),
            (Fix::LowerAmPm, _, Some(t), _) => w.write_str(if t.hour12().0 { "pm" } else { "am" }),
            (Fix::UpperAmPm, _, Some(t), _) => w.write_str(if t.hour12().0 { "PM" } else { "AM" }),
            (Fix::Nanosecond, _, Some(t), _) => {
                let nano = t.nanosecond() % 1_000_000_000;
                if nano == 0 {
                    Ok(())
                } else if nano % 1_000_000 == 0 {
                    write!(w, ".{:03}", nano / 1_000_000)
                } else if nano % 1000 == 0 {
                    write!(w, ".{:06}", nano / 1000)
                } else {
                    write!(w, ".{nano:09}")
                }
            }
            (Fix::Nanosecond3, _, Some(t), _) => write!(w, ".{:03}", t.nanosecond() / 1_000_000 % 1000),
            (Fix::Nanosecond6, _, Some(t), _) => write!(w, ".{:06}", t.nanosecond() / 1000 % 1_000_000),
            (Fix::Nanosecond9, _, Some(t), _) => write!(w, ".{:09}", t.nanosecond() % 1_000_000_000),
            (Fix::Nano3NoDot, _, Some(t), _) => write!(w, "{:03}", t.nanosecond() / 1_000_000 % 1000),
            (Fix::Nano6NoDot, _, Some(t), _) => write!(w, "{:06}", t.nanosecond() / 1000 % 1_000_000),
            (Fix::Nano9NoDot, _, Some(t), _) => write!(w, "{:09}", t.nanosecond() % 1_000_000_000),
            (Fix::TimezoneName, _, _, Some((name, _))) => w.write_str(name),
            (Fix::TzOffset, _, _, Some((_, o))) => write_offset(w, *o, OffPrec::Minutes, false, false),
            (Fix::TzOffsetColon, _, _, Some((_, o))) => write_offset(w, *o, OffPrec::Minutes, true, false),
            (Fix::TzOffsetDoubleColon, _, _, Some((_, o))) => write_offset(w, *o, OffPrec::Seconds, true, false),
            (Fix::TzOffsetTripleColon, _, _, Some((_, o))) => write_offset(w, *o, OffPrec::Hours, false, false),
            (Fix::Rfc3339, Some(d), Some(t), Some((_, o))) => {
                write_rfc3339(w, d.and_time(t), *o, SecondsFormat::AutoSi, false)
            }
            _ => Err(fmt::Error),
        }
    }
}

impl fmt::Display for DelayedFormat<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = String::new();
        self.write_to(&mut s)?;
        f.pad(&s)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OffPrec {
    Hours,
    Minutes,
    Seconds,
}

fn write_offset(w: &mut impl Write, off: FixedOffset, prec: OffPrec, colons: bool, zulu: bool) -> fmt::Result {
    let off = off.local_minus_utc();
    if zulu && off == 0 {
        return w.write_char('Z');
    }
    let (sign, off) = if off < 0 { ('-', -off) } else { ('+', off) };
    let (h, m, s) = match prec {
        OffPrec::Hours => (off / 3600, 0, 0),
        OffPrec::Minutes => {
            let mins = (off + 30) / 60;
            (mins / 60, mins % 60, 0)
        }
        OffPrec::Seconds => (off / 3600, off / 60 % 60, off % 60),
    };
    write!(w, "{sign}{h:02}")?;
    if prec != OffPrec::Hours {
        if colons {
            w.write_char(':')?;
        }
        write!(w, "{m:02}")?;
    }
    if prec == OffPrec::Seconds {
        if colons {
            w.write_char(':')?;
        }
        write!(w, "{s:02}")?;
    }
    Ok(())
}

pub(crate) fn write_rfc3339(
    w: &mut impl Write,
    dt: NaiveDateTime,
    off: FixedOffset,
    secform: SecondsFormat,
    use_z: bool,
) -> fmt::Result {
    let d = dt.date();
    write_year(w, d.year())?;
    write!(w, "-{:02}-{:02}T", d.month(), d.day())?;
    let t = dt.time();
    let mut nano = t.nanosecond();
    let mut sec = t.second();
    if nano >= 1_000_000_000 {
        sec += 1;
        nano -= 1_000_000_000;
    }
    write!(w, "{:02}:{:02}:{:02}", t.hour(), t.minute(), sec)?;
    match secform {
        SecondsFormat::Secs => {}
        SecondsFormat::Millis => write!(w, ".{:03}", nano / 1_000_000)?,
        SecondsFormat::Micros => write!(w, ".{:06}", nano / 1000)?,
        SecondsFormat::Nanos => write!(w, ".{nano:09}")?,
        SecondsFormat::AutoSi => {
            if nano == 0 {
            } else if nano % 1_000_000 == 0 {
                write!(w, ".{:03}", nano / 1_000_000)?
            } else if nano % 1000 == 0 {
                write!(w, ".{:06}", nano / 1000)?
            } else {
                write!(w, ".{nano:09}")?
            }
        }
    }
    write_offset(w, off, OffPrec::Minutes, true, use_z)
}

pub(crate) fn write_rfc2822(w: &mut impl Write, dt: NaiveDateTime, off: FixedOffset) -> fmt::Result {
    let y = dt.year();
    if !(0..=9999).contains(&y) {
        return Err(fmt::Error);
    }
    let t = dt.time();
    write!(
        w,
        "{}, {} {} {:04} {:02}:{:02}:{:02} ",
        &dt.weekday().name()[..3],
        dt.day(),
        &MONTH_NAMES[dt.month0() as usize][..3],
        y,
        t.hour(),
        t.minute(),
        t.second() + t.nanosecond() / 1_000_000_000
    )?;
    write_offset(w, off, OffPrec::Minutes, false, false)
}

// keep `write_time` reachable for callers that format naive times directly
#[allow(dead_code)]
fn _write_time(w: &mut impl Write, t: &NaiveTime) -> fmt::Result {
    write_time(w, t)
}

// ---------------------------------------------------------------------------
// parsing

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Parsed {
    year: Option<i32>,
    year_div_100: Option<i32>,
    year_mod_100: Option<i32>,
    isoyear: Option<i32>,
    isoyear_div_100: Option<i32>,
    isoyear_mod_100: Option<i32>,
    quarter: Option<u32>,
    month: Option<u32>,
    week_from_sun: Option<u32>,
    week_from_mon: Option<u32>,
    isoweek: Option<u32>,
    weekday: Option<Weekday>,
    ordinal: Option<u32>,
    day: Option<u32>,
    hour_div_12: Option<u32>,
    hour_mod_12: Option<u32>,
    minute: Option<u32>,
    second: Option<u32>,
    nanosecond: Option<u32>,
    timestamp: Option<i64>,
    offset: Option<i32>,
}

fn set<T: PartialEq + Copy>(slot: &mut Option<T>, v: T) -> ParseResult<()> {
    match slot {
        Some(old) if *old != v => Err(IMPOSSIBLE),
        _ => {
            *slot = Some(v);
            Ok(())
        }
    }
}

fn in_range(v: i64, lo: i64, hi: i64) -> ParseResult<i64> {
    if v < lo || v > hi {
        Err(OUT_OF_RANGE)
    } else {
        Ok(v)
    }
}

impl Parsed {
    fn set_num(&mut self, k: Num, v: i64) -> ParseResult<()> {
        let i32v = || i32::try_from(v).map_err(|_| OUT_OF_RANGE);
        match k {
            Num::Year => set(&mut self.year, i32v()?),
            Num::YearDiv100 => set(&mut self.year_div_100, in_range(v, 0, i32::MAX as i64)? as i32),
            Num::YearMod100 => set(&mut self.year_mod_100, in_range(v, 0, 99)? as i32),
            Num::IsoYear => set(&mut self.isoyear, i32v()?),
            Num::IsoYearDiv100 => set(&mut self.isoyear_div_100, in_range(v, 0, i32::MAX as i64)? as i32),
            Num::IsoYearMod100 => set(&mut self.isoyear_mod_100, in_range(v, 0, 99)? as i32),
            Num::Quarter => set(&mut self.quarter, in_range(v, 1, 4)? as u32),
            Num::Month => set(&mut self.month, in_range(v, 1, 12)? as u32),
            Num::Day => set(&mut self.day, in_range(v, 1, 31)? as u32),
            Num::WeekFromSun => set(&mut self.week_from_sun, in_range(v, 0, 53)? as u32),
            Num::WeekFromMon => set(&mut self.week_from_mon, in_range(v, 0, 53)? as u32),
            Num::IsoWeek => set(&mut self.isoweek, in_range(v, 1, 53)? as u32),
            Num::NumDaysFromSun => {
                let w = match v {
                    0 => Weekday::Sun,
                    1..=6 => Weekday::from_monday0(v as u32 - 1),
                    _ => return Err(OUT_OF_RANGE),
                };
                set(&mut self.weekday, w)
            }
            Num::WeekdayFromMon => {
                let w = match v {
                    1..=7 => Weekday::from_monday0(v as u32 - 1),
                    _ => return Err(OUT_OF_RANGE),
                };
                set(&mut self.weekday, w)
            }
            Num::Ordinal => set(&mut self.ordinal, in_range(v, 1, 366)? as u32),
            Num::Hour => {
                let h = in_range(v, 0, 23)? as u32;
                set(&mut self.hour_div_12, h / 12)?;
                set(&mut self.hour_mod_12, h % 12)
            }
            Num::Hour12 => {
                let h = in_range(v, 1, 12)? as u32;
                set(&mut self.hour_mod_12, if h == 12 { 0 } else { h })
            }
            Num::Minute => set(&mut self.minute, in_range(v, 0, 59)? as u32),
            Num::Second => set(&mut self.second, in_range(v, 0, 60)? as u32),
            Num::Nanosecond => set(&mut self.nanosecond, in_range(v, 0, 999_999_999)? as u32),
            Num::Timestamp => set(&mut self.timestamp, v),
        }
    }
    fn set_offset(&mut self, v: i64) -> ParseResult<()> {
        set(&mut self.offset, i32::try_from(v).map_err(|_| OUT_OF_RANGE)?)
    }

    pub(crate) fn to_naive_date(&self) -> ParseResult<NaiveDate> {
        fn resolve_year(y: Option<i32>, q: Option<i32>, r: Option<i32>) -> ParseResult<Option<i32>> {
            match (y, q, r) {
                (y, None, None) => Ok(y),
                (Some(y), q, r @ (Some(0..=99) | None)) => {
                    if y < 0 {
                        return Err(IMPOSSIBLE);
                    }
                    let (q_, r_) = (y / 100, y % 100);
                    if q.unwrap_or(q_) == q_ && r.unwrap_or(r_) == r_ {
                        Ok(Some(y))
                    } else {
                        Err(IMPOSSIBLE)
                    }
                }
                (None, Some(q), Some(r @ 0..=99)) => {
                    if q < 0 {
                        return Err(IMPOSSIBLE);
                    }
                    let y = q.checked_mul(100).and_then(|v| v.checked_add(r));
                    Ok(Some(y.ok_or(OUT_OF_RANGE)?))
                }
                (None, None, Some(r @ 0..=99)) => Ok(Some(r + if r < 70 { 2000 } else { 1900 })),
                (None, Some(_), None) => Err(NOT_ENOUGH),
                (_, _, Some(_)) => Err(OUT_OF_RANGE),
            }
        }
        fn weeks_from(d: &NaiveDate, start: Weekday) -> i32 {
            (d.ordinal() as i32 - d.weekday().days_since(start) as i32 + 6) / 7
        }
        fn resolve_week_date(year: i32, week: u32, weekday: Weekday, start: Weekday) -> ParseResult<NaiveDate> {
            if week > 53 {
                return Err(OUT_OF_RANGE);
            }
            let first = NaiveDate::from_yo_opt(year, 1).ok_or(OUT_OF_RANGE)?;
            let first_week_start = 1 + start.days_since(first.weekday()) as i32;
            let wd = weekday.days_since(start) as i32;
            let ordinal = first_week_start + (week as i32 - 1) * 7 + wd;
            if ordinal <= 0 {
                return Err(IMPOSSIBLE);
            }
            first.with_ordinal(ordinal as u32).ok_or(IMPOSSIBLE)
        }

        let given_year = resolve_year(self.year, self.year_div_100, self.year_mod_100)?;
        let given_isoyear = resolve_year(self.isoyear, self.isoyear_div_100, self.isoyear_mod_100)?;

        let verify_ymd = |d: NaiveDate| {
            let y = d.year();
            let (q, r) = if y >= 0 { (Some(y / 100), Some(y % 100)) } else { (None, None) };
            self.year.unwrap_or(y) == y
                && self.year_div_100.or(q) == q
                && self.year_mod_100.or(r) == r
                && self.month.unwrap_or(d.month()) == d.month()
                && self.day.unwrap_or(d.day()) == d.day()
        };
        let verify_iso = |d: NaiveDate| {
            let w = d.iso_week();
            let iy = w.year();
            let (q, r) = if iy >= 0 { (Some(iy / 100), Some(iy % 100)) } else { (None, None) };
            self.isoyear.unwrap_or(iy) == iy
                && self.isoyear_div_100.or(q) == q
                && self.isoyear_mod_100.or(r) == r
                && self.isoweek.unwrap_or(w.week()) == w.week()
                && self.weekday.unwrap_or(d.weekday()) == d.weekday()
        };
        let verify_ord = |d: NaiveDate| {
            let o = d.ordinal();
            let ws = weeks_from(&d, Weekday::Sun);
            let wm = weeks_from(&d, Weekday::Mon);
            self.ordinal.unwrap_or(o) == o
                && self.week_from_sun.map_or(ws, |v| v as i32) == ws
                && self.week_from_mon.map_or(wm, |v| v as i32) == wm
        };

        let (ok, date) = match (given_year, given_isoyear) {
            (Some(y), _) if self.month.is_some() && self.day.is_some() => {
                let d = NaiveDate::from_ymd_opt(y, self.month.unwrap(), self.day.unwrap()).ok_or(OUT_OF_RANGE)?;
                (verify_iso(d) && verify_ord(d), d)
            }
            (Some(y), _) if self.ordinal.is_some() => {
                let d = NaiveDate::from_yo_opt(y, self.ordinal.unwrap()).ok_or(OUT_OF_RANGE)?;
                (verify_ymd(d) && verify_iso(d) && verify_ord(d), d)
            }
            (Some(y), _) if self.week_from_sun.is_some() && self.weekday.is_some() => {
                let d = resolve_week_date(y, self.week_from_sun.unwrap(), self.weekday.unwrap(), Weekday::Sun)?;
                (verify_ymd(d) && verify_iso(d) && verify_ord(d), d)
            }
            (Some(y), _) if self.week_from_mon.is_some() && self.weekday.is_some() => {
                let d = resolve_week_date(y, self.week_from_mon.unwrap(), self.weekday.unwrap(), Weekday::Mon)?;
                (verify_ymd(d) && verify_iso(d) && verify_ord(d), d)
            }
            (_, Some(iy)) if self.isoweek.is_some() && self.weekday.is_some() => {
                let d = NaiveDate::from_isoywd_opt(iy, self.isoweek.unwrap(), self.weekday.unwrap())
                    .ok_or(OUT_OF_RANGE)?;
                (verify_ymd(d) && verify_ord(d), d)
            }
            _ => return Err(NOT_ENOUGH),
        };
        if !ok {
            return Err(IMPOSSIBLE);
        }
        if let Some(q) = self.quarter {
            if q != date.quarter() {
                return Err(IMPOSSIBLE);
            }
        }
        Ok(date)
    }

    pub(crate) fn to_naive_time(&self) -> ParseResult<NaiveTime> {
        let hd = match self.hour_div_12 {
            Some(v @ 0..=1) => v,
            Some(_) => return Err(OUT_OF_RANGE),
            None => return Err(NOT_ENOUGH),
        };
        let hm = match self.hour_mod_12 {
            Some(v @ 0..=11) => v,
            Some(_) => return Err(OUT_OF_RANGE),
            None => return Err(NOT_ENOUGH),
        };
        let minute = match self.minute {
            Some(v @ 0..=59) => v,
            Some(_) => return Err(OUT_OF_RANGE),
            None => return Err(NOT_ENOUGH),
        };
        let (second, mut nano) = match self.second.unwrap_or(0) {
            v @ 0..=59 => (v, 0),
            60 => (59, 1_000_000_000),
            _ => return Err(OUT_OF_RANGE),
        };
        nano += match self.nanosecond {
            Some(v @ 0..=999_999_999) if self.second.is_some() => v,
            Some(0..=999_999_999) => return Err(NOT_ENOUGH),
            Some(_) => return Err(OUT_OF_RANGE),
            None => 0,
        };
        NaiveTime::from_hms_nano_opt(hd * 12 + hm, minute, second, nano).ok_or(OUT_OF_RANGE)
    }

    pub(crate) fn to_naive_datetime_with_offset(&self, offset: i32) -> ParseResult<NaiveDateTime> {
        let date = self.to_naive_date();
        let time = self.to_naive_time();
        if let (Ok(date), Ok(time)) = (date, time) {
            let dt = date.and_time(time);
            let ts = dt.utc_timestamp() - offset as i64;
            if let Some(given) = self.timestamp {
                if given != ts && !(dt.nanosecond() >= 1_000_000_000 && given == ts + 1) {
                    return Err(IMPOSSIBLE);
                }
            }
            Ok(dt)
        } else if let Some(ts) = self.timestamp {
            match (date, time) {
                (Err(ParseError(ParseErrorKind::OutOfRange)), _)
                | (_, Err(ParseError(ParseErrorKind::OutOfRange))) => return Err(OUT_OF_RANGE),
                (Err(ParseError(ParseErrorKind::Impossible)), _)
                | (_, Err(ParseError(ParseErrorKind::Impossible))) => return Err(IMPOSSIBLE),
                _ => {}
            }
            let ts = ts.checked_add(offset as i64).ok_or(OUT_OF_RANGE)?;
            let mut dt = DateTime::from_timestamp_secs(ts).ok_or(OUT_OF_RANGE)?.naive_utc();
            let mut p = self.clone();
            if p.second == Some(60) {
                match dt.second() {
                    59 => {}
                    0 => dt = dt - TimeDelta::seconds(1),
                    _ => return Err(IMPOSSIBLE),
                }
            } else {
                p.set_num(Num::Second, dt.second() as i64)?;
            }
            p.set_num(Num::Year, dt.year() as i64)?;
            p.set_num(Num::Ordinal, dt.ordinal() as i64)?;
            p.set_num(Num::Hour, dt.hour() as i64)?;
            p.set_num(Num::Minute, dt.minute() as i64)?;
            let d = p.to_naive_date()?;
            let t = p.to_naive_time()?;
            Ok(d.and_time(t))
        } else {
            date?;
            time?;
            unreachable!()
        }
    }

    pub(crate) fn to_datetime(&self) -> ParseResult<DateTime<FixedOffset>> {
        let offset = match (self.offset, self.timestamp) {
            (Some(o), _) => o,
            (None, Some(_)) => 0,
            (None, None) => return Err(NOT_ENOUGH),
        };
        let dt = self.to_naive_datetime_with_offset(offset)?;
        let off = FixedOffset::east_opt(offset).ok_or(OUT_OF_RANGE)?;
        match off.from_local_datetime(&dt) {
            MappedLocalTime::Single(t) => Ok(t),
            MappedLocalTime::None => Err(IMPOSSIBLE),
            MappedLocalTime::Ambiguous(..) => Err(NOT_ENOUGH),
        }
    }
}

// --- scanners

fn scan_number(s: &str, min: usize, max: usize) -> ParseResult<(&str, i64)> {
    let b = s.as_bytes();
    if b.len() < min {
        return Err(TOO_SHORT);
    }
    let mut n = 0i64;
    for (i, &c) in b.iter().take(max).enumerate() {
        if !c.is_ascii_digit() {
            return if i < min { Err(INVALID) } else { Ok((&s[i..], n)) };
        }
        n = n.checked_mul(10).and_then(|n| n.checked_add((c - b'0') as i64)).ok_or(OUT_OF_RANGE)?;
    }
    Ok((&s[max.min(b.len())..], n))
}

fn scan_nanosecond(s: &str) -> ParseResult<(&str, i64)> {
    let orig = s.len();
    let (s, v) = scan_number(s, 1, 9)?;
    let used = orig - s.len();
    const SCALE: [i64; 10] = [0, 100_000_000, 10_000_000, 1_000_000, 100_000, 10_000, 1000, 100, 10, 1];
    let v = v.checked_mul(SCALE[used]).ok_or(OUT_OF_RANGE)?;
    Ok((s.trim_start_matches(|c: char| c.is_ascii_digit()), v))
}

fn scan_nanosecond_fixed(s: &str, digits: usize) -> ParseResult<(&str, i64)> {
    let (s, v) = scan_number(s, digits, digits)?;
    const SCALE: [i64; 10] = [0, 100_000_000, 10_000_000, 1_000_000, 100_000, 10_000, 1000, 100, 10, 1];
    Ok((s, v * SCALE[digits]))
}

fn short_month0(s: &str) -> ParseResult<(&str, u32)> {
    if s.len() < 3 {
        return Err(TOO_SHORT);
    }
    let b = s.as_bytes();
    let key = [b[0] | 32, b[1] | 32, b[2] | 32];
    for (i, name) in MONTH_NAMES.iter().enumerate() {
        if name.as_bytes()[..3].eq_ignore_ascii_case(&key) {
            return Ok((&s[3..], i as u32));
        }
    }
    Err(INVALID)
}

fn short_or_long_month0(s: &str) -> ParseResult<(&str, u32)> {
    let (mut s, m) = short_month0(s)?;
    let suffix = &MONTH_NAMES[m as usize].as_bytes()[3..];
    if s.len() >= suffix.len() && s.as_bytes()[..suffix.len()].eq_ignore_ascii_case(suffix) {
        s = &s[suffix.len()..];
    }
    Ok((s, m))
}

fn short_weekday(s: &str) -> ParseResult<(&str, Weekday)> {
    if s.len() < 3 {
        return Err(TOO_SHORT);
    }
    let b = s.as_bytes();
    for w in 0..7 {
        let wd = Weekday::from_monday0(w);
        if wd.name().as_bytes()[..3].eq_ignore_ascii_case(&b[..3]) {
            return Ok((&s[3..], wd));
        }
    }
    Err(INVALID)
}

fn short_or_long_weekday(s: &str) -> ParseResult<(&str, Weekday)> {
    let (mut s, w) = short_weekday(s)?;
    let suffix = &w.name().as_bytes()[3..];
    if s.len() >= suffix.len() && s.as_bytes()[..suffix.len()].eq_ignore_ascii_case(suffix) {
        s = &s[suffix.len()..];
    }
    Ok((s, w))
}

pub(crate) fn scan_weekday(s: &str, long: bool) -> Option<(&str, Weekday)> {
    if long {
        short_or_long_weekday(s).ok()
    } else {
        short_weekday(s).ok()
    }
}

pub(crate) fn scan_month(s: &str, long: bool) -> Option<(&str, u32)> {
    let r = if long { short_or_long_month0(s) } else { short_month0(s) };
    r.ok().map(|(s, m)| (s, m + 1))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Colon {
    /// Exactly what `colon_or_space` accepts: any run of ':' and whitespace.
    Optional,
    /// A single mandatory ':'.
    Required,
    /// Nothing between hours and minutes.
    None,
}

pub(crate) fn scan_offset(
    mut s: &str,
    colon: Colon,
    allow_zulu: bool,
    allow_missing_minutes: bool,
    allow_minus_sign: bool,
) -> ParseResult<(&str, i32)> {
    if allow_zulu {
        if let Some(b'Z' | b'z') = s.as_bytes().first() {
            return Ok((&s[1..], 0));
        }
    }
    let neg = match s.chars().next() {
        Some('+') => {
            s = &s[1..];
            false
        }
        Some('-') => {
            s = &s[1..];
            true
        }
        Some('\u{2212}') => {
            if !allow_minus_sign {
                return Err(INVALID);
            }
            s = &s['\u{2212}'.len_utf8()..];
            true
        }
        Some(_) => return Err(INVALID),
        None => return Err(TOO_SHORT),
    };
    let two = |s: &str| -> ParseResult<(u8, u8)> {
        let b = s.as_bytes();
        if b.len() < 2 {
            Err(TOO_SHORT)
        } else {
            Ok((b[0], b[1]))
        }
    };
    let hours = match two(s)? {
        (a @ b'0'..=b'9', b @ b'0'..=b'9') => ((a - b'0') * 10 + (b - b'0')) as i32,
        _ => return Err(INVALID),
    };
    s = &s[2..];
    s = match colon {
        Colon::Optional => s.trim_start_matches(|c: char| c == ':' || c.is_whitespace()),
        Colon::Required => match s.as_bytes().first() {
            Some(b':') => &s[1..],
            Some(_) => return Err(INVALID),
            None => return Err(TOO_SHORT),
        },
        Colon::None => s,
    };
    let minutes = if let Ok(ds) = two(s) {
        match ds {
            (a @ b'0'..=b'5', b @ b'0'..=b'9') => ((a - b'0') * 10 + (b - b'0')) as i32,
            (b'6'..=b'9', b'0'..=b'9') => return Err(OUT_OF_RANGE),
            _ => return Err(INVALID),
        }
    } else if allow_missing_minutes {
        0
    } else {
        return Err(TOO_SHORT);
    };
    s = match s.len() {
        l if l >= 2 => &s[2..],
        0 => s,
        _ => return Err(TOO_SHORT),
    };
    let secs = hours * 3600 + minutes * 60;
    Ok((s, if neg { -secs } else { secs }))
}

fn scan_offset_2822(s: &str) -> ParseResult<(&str, i32)> {
    let upto = s.as_bytes().iter().position(|c| !c.is_ascii_alphabetic()).unwrap_or(s.len());
    if upto > 0 {
        let name = &s.as_bytes()[..upto];
        let rest = &s[upto..];
        let hours = |h: i32| Ok((rest, h * 3600));
        let is = |n: &str| name.eq_ignore_ascii_case(n.as_bytes());
        if is("gmt") || is("ut") || is("z") {
            return hours(0);
        } else if is("edt") {
            return hours(-4);
        } else if is("est") || is("cdt") {
            return hours(-5);
        } else if is("cst") || is("mdt") {
            return hours(-6);
        } else if is("mst") || is("pdt") {
            return hours(-7);
        } else if is("pst") {
            return hours(-8);
        } else if name.len() == 1 {
            if let b'a'..=b'i' | b'k'..=b'y' | b'A'..=b'I' | b'K'..=b'Y' = name[0] {
                return Ok((rest, 0));
            }
        }
        Err(INVALID)
    } else {
        scan_offset(s, Colon::None, false, false, false)
    }
}

fn scan_comment_2822(s: &str) -> ParseResult<&str> {
    let s = s.trim_start();
    #[derive(Clone, Copy)]
    enum St {
        Start,
        Next(usize),
        Escape(usize),
    }
    let mut st = St::Start;
    for (i, c) in s.bytes().enumerate() {
        st = match (st, c) {
            (St::Start, b'(') => St::Next(1),
            (St::Next(1), b')') => return Ok(&s[i + 1..]),
            (St::Next(d), b'\\') => St::Escape(d),
            (St::Next(d), b'(') => St::Next(d + 1),
            (St::Next(d), b')') => St::Next(d - 1),
            (St::Next(d), _) | (St::Escape(d), _) => St::Next(d),
            _ => return Err(INVALID),
        };
    }
    Err(TOO_SHORT)
}

fn scan_space(s: &str) -> ParseResult<&str> {
    let t = s.trim_start();
    if t.len() < s.len() {
        Ok(t)
    } else if s.is_empty() {
        Err(TOO_SHORT)
    } else {
        Err(INVALID)
    }
}

fn scan_char(s: &str, c: u8) -> ParseResult<&str> {
    match s.as_bytes().first() {
        Some(&x) if x == c => Ok(&s[1..]),
        Some(_) => Err(INVALID),
        None => Err(TOO_SHORT),
    }
}

fn parse_rfc2822_into<'a>(p: &mut Parsed, mut s: &'a str) -> ParseResult<&'a str> {
    s = s.trim_start();
    if let Ok((s2, wd)) = short_weekday(s) {
        if !s2.starts_with(',') {
            return Err(INVALID);
        }
        s = &s2[1..];
        set(&mut p.weekday, wd)?;
    }
    s = s.trim_start();
    let (s2, day) = scan_number(s, 1, 2)?;
    p.set_num(Num::Day, day)?;
    s = scan_space(s2)?;
    let (s2, m0) = short_month0(s)?;
    p.set_num(Num::Month, m0 as i64 + 1)?;
    s = scan_space(s2)?;
    let before = s.len();
    let (s2, mut year) = scan_number(s, 2, usize::MAX)?;
    let len = before - s2.len();
    match (len, year) {
        (2, 0..=49) => year += 2000,
        (2, 50..=99) => year += 1900,
        (3, _) => year += 1900,
        _ => {}
    }
    p.set_num(Num::Year, year)?;
    s = scan_space(s2)?;
    let (s2, h) = scan_number(s, 2, 2)?;
    p.set_num(Num::Hour, h)?;
    s = scan_char(s2.trim_start(), b':')?.trim_start();
    let (s2, m) = scan_number(s, 2, 2)?;
    p.set_num(Num::Minute, m)?;
    s = s2;
    if let Ok(s3) = scan_char(s.trim_start(), b':') {
        let (s4, sec) = scan_number(s3, 2, 2)?;
        p.set_num(Num::Second, sec)?;
        s = s4;
    }
    s = scan_space(s)?;
    let (s2, off) = scan_offset_2822(s)?;
    p.set_offset(off as i64)?;
    s = s2;
    while let Ok(s2) = scan_comment_2822(s) {
        s = s2;
    }
    Ok(s)
}

pub(crate) fn parse_rfc2822(s: &str) -> ParseResult<DateTime<FixedOffset>> {
    let mut p = Parsed::default();
    let rest = parse_rfc2822_into(&mut p, s)?;
    if !rest.is_empty() {
        return Err(TOO_LONG);
    }
    p.to_datetime()
}

pub(crate) fn parse_rfc3339(s: &str) -> ParseResult<DateTime<FixedOffset>> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return Err(TOO_SHORT);
    }
    let digit = |i: usize| -> ParseResult<u32> {
        if b[i].is_ascii_digit() {
            Ok((b[i] - b'0') as u32)
        } else {
            Err(INVALID)
        }
    };
    let year = digit(0)? * 1000 + digit(1)? * 100 + digit(2)? * 10 + digit(3)?;
    if b[4] != b'-' {
        return Err(INVALID);
    }
    let month = digit(5)? * 10 + digit(6)?;
    if b[7] != b'-' {
        return Err(INVALID);
    }
    let day = digit(8)? * 10 + digit(9)?;
    let date = NaiveDate::from_ymd_opt(year as i32, month, day).ok_or(OUT_OF_RANGE)?;
    if !matches!(b[10], b't' | b'T' | b' ') {
        return Err(INVALID);
    }
    let hour = digit(11)? * 10 + digit(12)?;
    if b[13] != b':' {
        return Err(INVALID);
    }
    let min = digit(14)? * 10 + digit(15)?;
    if b[16] != b':' {
        return Err(INVALID);
    }
    let sec = digit(17)? * 10 + digit(18)?;
    let (sec, extra) = if sec == 60 { (59, 1_000_000_000) } else { (sec, 0) };
    let mut rest = &s[19..];
    let nano = if b.get(19) == Some(&b'.') {
        let (r, n) = scan_nanosecond(&s[20..])?;
        rest = r;
        extra + n as u32
    } else {
        extra
    };
    let time = NaiveTime::from_hms_nano_opt(hour, min, sec, nano).ok_or(OUT_OF_RANGE)?;
    let (rest, off) = scan_offset(rest, Colon::Required, true, false, true)?;
    if !rest.is_empty() {
        return Err(TOO_LONG);
    }
    let tz = FixedOffset::east_opt(off).ok_or(OUT_OF_RANGE)?;
    match tz.from_local_datetime(&date.and_time(time)) {
        MappedLocalTime::Single(d) => Ok(d),
        _ => Err(OUT_OF_RANGE),
    }
}

pub(crate) fn relaxed_date_items() -> Vec<Item> {
    vec![
        n0(Num::Year),
        Item::Space(String::new()),
        lit("-"),
        n0(Num::Month),
        Item::Space(String::new()),
        lit("-"),
        n0(Num::Day),
    ]
}
pub(crate) fn relaxed_time_items() -> Vec<Item> {
    vec![
        n0(Num::Hour),
        Item::Space(String::new()),
        lit(":"),
        n0(Num::Minute),
        Item::Space(String::new()),
        lit(":"),
        n0(Num::Second),
        fx(Fix::Nanosecond),
        Item::Space(String::new()),
    ]
}
pub(crate) fn naive_date_items() -> Vec<Item> {
    let mut v = relaxed_date_items();
    v.push(Item::Space(String::new()));
    v
}
pub(crate) fn naive_time_from_str(s: &str) -> ParseResult<NaiveTime> {
    let mut p = Parsed::default();
    let hm = [n0(Num::Hour), Item::Space(String::new()), lit(":"), n0(Num::Minute)];
    let s = parse_items_inner(&mut p, s, &hm)?;
    let sec = [Item::Space(String::new()), lit(":"), n0(Num::Second), fx(Fix::Nanosecond), Item::Space(String::new())];
    let mut p2 = p.clone();
    let s = match parse_items_inner(&mut p2, s, &sec) {
        Ok(rest) => {
            p = p2;
            rest
        }
        Err(_) => s,
    };
    parse_items(&mut p, s, &[Item::Space(String::new())], true)?;
    p.to_naive_time()
}
pub(crate) fn relaxed_datetime_items() -> Vec<Item> {
    let mut v = relaxed_date_items();
    v.push(Item::Space(String::new()));
    v.push(lit("T"));
    v.extend(relaxed_time_items());
    v
}

fn parse_rfc3339_relaxed_into<'a>(p: &mut Parsed, s: &'a str) -> ParseResult<&'a str> {
    let mut s = parse_items_inner(p, s, &relaxed_date_items())?;
    s = match s.as_bytes().first() {
        Some(b't' | b'T' | b' ') => &s[1..],
        Some(_) => return Err(INVALID),
        None => return Err(TOO_SHORT),
    };
    s = parse_items_inner(p, s, &relaxed_time_items())?;
    s = s.trim_start();
    let (s, off) = if s.len() >= 3 && s.as_bytes()[..3].eq_ignore_ascii_case(b"UTC") {
        (&s[3..], 0)
    } else {
        scan_offset(s, Colon::Optional, true, false, true)?
    };
    p.set_offset(off as i64)?;
    Ok(s)
}

pub(crate) fn parse_rfc3339_relaxed(s: &str) -> ParseResult<DateTime<FixedOffset>> {
    let mut p = Parsed::default();
    let rest = parse_rfc3339_relaxed_into(&mut p, s)?;
    if !rest.trim_start().is_empty() {
        return Err(TOO_LONG);
    }
    p.to_datetime()
}

fn parse_items_inner<'a>(p: &mut Parsed, mut s: &'a str, items: &[Item]) -> ParseResult<&'a str> {
    for item in items {
        match item {
            Item::Literal(prefix) => {
                if s.len() < prefix.len() {
                    return Err(TOO_SHORT);
                }
                if !s.starts_with(prefix.as_str()) {
                    return Err(INVALID);
                }
                s = &s[prefix.len()..];
            }
            Item::Space(_) => s = s.trim_start(),
            Item::Numeric(k, _) => {
                let (width, signed) = match k {
                    Num::Year | Num::IsoYear => (4, true),
                    Num::Quarter | Num::NumDaysFromSun | Num::WeekdayFromMon => (1, false),
                    Num::Ordinal => (3, false),
                    Num::Nanosecond => (9, false),
                    Num::Timestamp => (usize::MAX, false),
                    _ => (2, false),
                };
                s = s.trim_start();
                let v = if signed && s.starts_with('-') {
                    let (r, v) = scan_number(&s[1..], 1, usize::MAX)?;
                    s = r;
                    0i64.checked_sub(v).ok_or(OUT_OF_RANGE)?
                } else if signed && s.starts_with('+') {
                    let (r, v) = scan_number(&s[1..], 1, usize::MAX)?;
                    s = r;
                    v
                } else {
                    let (r, v) = scan_number(s, 1, width)?;
                    s = r;
                    v
                };
                p.set_num(*k, v)?;
            }
            Item::Fixed(f) => match f {
                Fix::ShortMonthName => {
                    let (r, m) = short_month0(s)?;
                    s = r;
                    p.set_num(Num::Month, m as i64 + 1)?;
                }
                Fix::LongMonthName => {
                    let (r, m) = short_or_long_month0(s)?;
                    s = r;
                    p.set_num(Num::Month, m as i64 + 1)?;
                }
                Fix::ShortWeekdayName => {
                    let (r, w) = short_weekday(s)?;
                    s = r;
                    set(&mut p.weekday, w)?;
                }
                Fix::LongWeekdayName => {
                    let (r, w) = short_or_long_weekday(s)?;
                    s = r;
                    set(&mut p.weekday, w)?;
                }
                Fix::LowerAmPm | Fix::UpperAmPm => {
                    if s.len() < 2 {
                        return Err(TOO_SHORT);
                    }
                    let b = s.as_bytes();
                    let pm = match (b[0] | 32, b[1] | 32) {
                        (b'a', b'm') => false,
                        (b'p', b'm') => true,
                        _ => return Err(INVALID),
                    };
                    set(&mut p.hour_div_12, pm as u32)?;
                    s = &s[2..];
                }
                Fix::Nanosecond => {
                    if let Some(r) = s.strip_prefix('.') {
                        let (r, n) = scan_nanosecond(r)?;
                        s = r;
                        p.set_num(Num::Nanosecond, n)?;
                    }
                }
                Fix::Nanosecond3 | Fix::Nanosecond6 | Fix::Nanosecond9 => {
                    if let Some(r) = s.strip_prefix('.') {
                        let digits = match f {
                            Fix::Nanosecond3 => 3,
                            Fix::Nanosecond6 => 6,
                            _ => 9,
                        };
                        let (r, n) = scan_nanosecond_fixed(r, digits)?;
                        s = r;
                        p.set_num(Num::Nanosecond, n)?;
                    }
                }
                Fix::Nano3NoDot | Fix::Nano6NoDot | Fix::Nano9NoDot => {
                    let digits = match f {
                        Fix::Nano3NoDot => 3,
                        Fix::Nano6NoDot => 6,
                        _ => 9,
                    };
                    if s.len() < digits {
                        return Err(TOO_SHORT);
                    }
                    let (r, n) = scan_nanosecond_fixed(s, digits)?;
                    s = r;
                    p.set_num(Num::Nanosecond, n)?;
                }
                Fix::TimezoneName => {
                    s = s.trim_start_matches(|c: char| !c.is_whitespace());
                }
                Fix::TzOffset | Fix::TzOffsetColon | Fix::TzOffsetDoubleColon | Fix::TzOffsetTripleColon => {
                    let (r, o) = scan_offset(s.trim_start(), Colon::Optional, false, false, true)?;
                    s = r;
                    p.set_offset(o as i64)?;
                }
                Fix::TzOffsetPermissive => {
                    let (r, o) = scan_offset(s.trim_start(), Colon::Optional, true, true, true)?;
                    s = r;
                    p.set_offset(o as i64)?;
                }
                Fix::Rfc3339 => {
                    s = parse_rfc3339_relaxed_into(p, s)?;
                }
            },
            Item::Error => return Err(BAD_FORMAT),
        }
    }
    Ok(s)
}

pub(crate) fn parse_items(p: &mut Parsed, s: &str, items: &[Item], whole: bool) -> ParseResult<()> {
    let rest = parse_items_inner(p, s, items)?;
    if whole && !rest.is_empty() {
        return Err(TOO_LONG);
    }
    Ok(())
}

pub(crate) fn parse(p: &mut Parsed, s: &str, fmt: &str) -> ParseResult<()> {
    parse_items(p, s, &strftime_items(fmt), true)
}

pub(crate) fn parse_and_remainder<'a>(p: &mut Parsed, s: &'a str, fmt: &str) -> ParseResult<&'a str> {
    parse_items_inner(p, s, &strftime_items(fmt))
}
