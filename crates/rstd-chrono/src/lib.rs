//! chrono 0.4-compatible dates and times built on `std` only (RStd).
//!
//! The proleptic Gregorian calendar, `TimeDelta`, naive and zoned date-times,
//! `Utc`, `FixedOffset`, `Local` (read from the OS), strftime-style
//! formatting and parsing, RFC 3339 and RFC 2822.

#![forbid(unsafe_op_in_unsafe_fn)]

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::{Add, AddAssign, Neg, Sub, SubAssign};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

pub mod format;
mod local;

pub use format::{DelayedFormat, ParseError, ParseErrorKind, ParseResult, SecondsFormat};
pub use local::Local;

pub mod offset {
    pub use crate::{FixedOffset, Local, LocalResult, MappedLocalTime, Offset, TimeZone, Utc};
}
pub mod naive {
    pub use crate::{IsoWeek, NaiveDate, NaiveDateTime, NaiveTime};
}

pub mod prelude {
    pub use crate::{
        DateTime, Datelike, FixedOffset, Local, Month, NaiveDate, NaiveDateTime, NaiveTime,
        Offset, SecondsFormat, TimeDelta, TimeZone, Timelike, Utc, Weekday,
    };
}

/// Old name of [`TimeDelta`].
pub type Duration = TimeDelta;

const NANOS: i64 = 1_000_000_000;
pub(crate) const MIN_YEAR: i32 = -262_143;
pub(crate) const MAX_YEAR: i32 = 262_142;

// ---------------------------------------------------------------------------
// calendar arithmetic (days are counted from 1970-01-01)

pub(crate) fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

pub(crate) fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
    }
}

pub(crate) const fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------------------------------------------------------------------------
// Weekday and Month

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Weekday {
    Mon = 0,
    Tue = 1,
    Wed = 2,
    Thu = 3,
    Fri = 4,
    Sat = 5,
    Sun = 6,
}

const WEEKDAYS: [Weekday; 7] = [
    Weekday::Mon,
    Weekday::Tue,
    Weekday::Wed,
    Weekday::Thu,
    Weekday::Fri,
    Weekday::Sat,
    Weekday::Sun,
];
const WEEKDAY_NAMES: [&str; 7] =
    ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

impl Weekday {
    pub const fn succ(&self) -> Weekday {
        WEEKDAYS[(*self as usize + 1) % 7]
    }
    pub const fn pred(&self) -> Weekday {
        WEEKDAYS[(*self as usize + 6) % 7]
    }
    pub const fn number_from_monday(&self) -> u32 {
        *self as u32 + 1
    }
    pub const fn number_from_sunday(&self) -> u32 {
        (*self as u32 + 1) % 7 + 1
    }
    pub const fn num_days_from_monday(&self) -> u32 {
        *self as u32
    }
    pub const fn num_days_from_sunday(&self) -> u32 {
        (*self as u32 + 1) % 7
    }
    pub const fn days_since(&self, other: Weekday) -> u32 {
        (*self as u32 + 7 - other as u32) % 7
    }
    pub(crate) fn from_monday0(n: u32) -> Weekday {
        WEEKDAYS[(n % 7) as usize]
    }
    pub(crate) fn name(&self) -> &'static str {
        WEEKDAY_NAMES[*self as usize]
    }
}

impl fmt::Display for Weekday {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.name()[..3])
    }
}

/// Error returned when a weekday or month name cannot be parsed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ParseWeekdayError {
    _dummy: (),
}
impl fmt::Display for ParseWeekdayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid weekday")
    }
}
impl std::error::Error for ParseWeekdayError {}

impl FromStr for Weekday {
    type Err = ParseWeekdayError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match format::scan_weekday(s, true) {
            Some((rest, w)) if rest.is_empty() => Ok(w),
            _ => Err(ParseWeekdayError { _dummy: () }),
        }
    }
}

impl TryFrom<u8> for Weekday {
    type Error = OutOfRange;
    fn try_from(v: u8) -> Result<Self, OutOfRange> {
        if v < 7 {
            Ok(WEEKDAYS[v as usize])
        } else {
            Err(OutOfRange { _private: () })
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Month {
    January = 0,
    February = 1,
    March = 2,
    April = 3,
    May = 4,
    June = 5,
    July = 6,
    August = 7,
    September = 8,
    October = 9,
    November = 10,
    December = 11,
}

const MONTHS: [Month; 12] = [
    Month::January,
    Month::February,
    Month::March,
    Month::April,
    Month::May,
    Month::June,
    Month::July,
    Month::August,
    Month::September,
    Month::October,
    Month::November,
    Month::December,
];
pub(crate) const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

impl Month {
    pub const fn succ(&self) -> Month {
        MONTHS[(*self as usize + 1) % 12]
    }
    pub const fn pred(&self) -> Month {
        MONTHS[(*self as usize + 11) % 12]
    }
    pub const fn number_from_month(&self) -> u32 {
        *self as u32 + 1
    }
    pub const fn name(&self) -> &'static str {
        MONTH_NAMES[*self as usize]
    }
    pub fn num_days(&self, year: i32) -> Option<u8> {
        Some(days_in_month(year as i64, self.number_from_month()) as u8)
    }
}

impl TryFrom<u8> for Month {
    type Error = OutOfRange;
    fn try_from(v: u8) -> Result<Self, OutOfRange> {
        if (1..=12).contains(&v) {
            Ok(MONTHS[v as usize - 1])
        } else {
            Err(OutOfRange { _private: () })
        }
    }
}

/// Error returned when a month name cannot be parsed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ParseMonthError {
    _dummy: (),
}
impl fmt::Display for ParseMonthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ParseMonthError { .. }")
    }
}
impl std::error::Error for ParseMonthError {}

impl FromStr for Month {
    type Err = ParseMonthError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match format::scan_month(s, true) {
            Some((rest, m)) if rest.is_empty() => Ok(MONTHS[m as usize - 1]),
            _ => Err(ParseMonthError { _dummy: () }),
        }
    }
}

/// Out of range error for conversions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OutOfRange {
    _private: (),
}
impl fmt::Display for OutOfRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("out of range")
    }
}
impl std::error::Error for OutOfRange {}

/// Error from [`TimeDelta::to_std`] / [`TimeDelta::from_std`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OutOfRangeError(());
impl fmt::Display for OutOfRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Source duration value is out of range for the target type")
    }
}
impl std::error::Error for OutOfRangeError {}

// ---------------------------------------------------------------------------
// Datelike / Timelike

pub trait Datelike: Sized {
    fn year(&self) -> i32;
    fn year_ce(&self) -> (bool, u32) {
        let y = self.year();
        if y < 1 {
            (false, (1 - y) as u32)
        } else {
            (true, y as u32)
        }
    }
    fn quarter(&self) -> u32 {
        (self.month() - 1) / 3 + 1
    }
    fn month(&self) -> u32;
    fn month0(&self) -> u32 {
        self.month() - 1
    }
    fn day(&self) -> u32;
    fn day0(&self) -> u32 {
        self.day() - 1
    }
    fn ordinal(&self) -> u32;
    fn ordinal0(&self) -> u32 {
        self.ordinal() - 1
    }
    fn weekday(&self) -> Weekday;
    fn iso_week(&self) -> IsoWeek;
    fn with_year(&self, year: i32) -> Option<Self>;
    fn with_month(&self, month: u32) -> Option<Self>;
    fn with_month0(&self, month0: u32) -> Option<Self> {
        self.with_month(month0.checked_add(1)?)
    }
    fn with_day(&self, day: u32) -> Option<Self>;
    fn with_day0(&self, day0: u32) -> Option<Self> {
        self.with_day(day0.checked_add(1)?)
    }
    fn with_ordinal(&self, ordinal: u32) -> Option<Self>;
    fn with_ordinal0(&self, ordinal0: u32) -> Option<Self> {
        self.with_ordinal(ordinal0.checked_add(1)?)
    }
    fn num_days_from_ce(&self) -> i32 {
        let mut year = self.year() - 1;
        let mut ndays = 0;
        if year < 0 {
            let excess = 1 + (-year) / 400;
            year += excess * 400;
            ndays -= excess * 146_097;
        }
        let div_100 = year / 100;
        ndays += ((year * 1461) >> 2) - div_100 + (div_100 >> 2);
        ndays + self.ordinal() as i32
    }
}

pub trait Timelike: Sized {
    fn hour(&self) -> u32;
    fn hour12(&self) -> (bool, u32) {
        let h = self.hour();
        let h12 = match h % 12 {
            0 => 12,
            x => x,
        };
        (h >= 12, h12)
    }
    fn minute(&self) -> u32;
    fn second(&self) -> u32;
    fn nanosecond(&self) -> u32;
    fn with_hour(&self, hour: u32) -> Option<Self>;
    fn with_minute(&self, min: u32) -> Option<Self>;
    fn with_second(&self, sec: u32) -> Option<Self>;
    fn with_nanosecond(&self, nano: u32) -> Option<Self>;
    fn num_seconds_from_midnight(&self) -> u32 {
        self.hour() * 3600 + self.minute() * 60 + self.second()
    }
}

// ---------------------------------------------------------------------------
// TimeDelta

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct TimeDelta {
    secs: i64,
    nanos: i32, // always 0..NANOS
}

const MAX_SECS: i64 = i64::MAX / 1000;
const MAX_NANOS_PART: i32 = ((i64::MAX % 1000) * 1_000_000) as i32;

impl TimeDelta {
    pub const MIN: TimeDelta = TimeDelta { secs: -MAX_SECS - 1, nanos: NANOS as i32 - MAX_NANOS_PART };
    pub const MAX: TimeDelta = TimeDelta { secs: MAX_SECS, nanos: MAX_NANOS_PART };

    pub const fn new(secs: i64, nanos: u32) -> Option<TimeDelta> {
        if nanos >= 1_000_000_000 {
            return None;
        }
        let d = TimeDelta { secs, nanos: nanos as i32 };
        if d.lt_min() || d.gt_max() {
            return None;
        }
        Some(d)
    }
    const fn lt_min(&self) -> bool {
        self.secs < Self::MIN.secs || (self.secs == Self::MIN.secs && self.nanos < Self::MIN.nanos)
    }
    const fn gt_max(&self) -> bool {
        self.secs > Self::MAX.secs || (self.secs == Self::MAX.secs && self.nanos > Self::MAX.nanos)
    }
    fn checked_new(secs: i128, nanos: i128) -> Option<TimeDelta> {
        let total = secs.checked_mul(NANOS as i128)?.checked_add(nanos)?;
        let s = total.div_euclid(NANOS as i128);
        let n = total.rem_euclid(NANOS as i128) as i32;
        if s < i64::MIN as i128 || s > i64::MAX as i128 {
            return None;
        }
        let d = TimeDelta { secs: s as i64, nanos: n };
        if d.lt_min() || d.gt_max() {
            None
        } else {
            Some(d)
        }
    }

    pub const fn zero() -> TimeDelta {
        TimeDelta { secs: 0, nanos: 0 }
    }
    pub const fn is_zero(&self) -> bool {
        self.secs == 0 && self.nanos == 0
    }
    pub const fn min_value() -> TimeDelta {
        Self::MIN
    }
    pub const fn max_value() -> TimeDelta {
        Self::MAX
    }

    pub fn try_weeks(weeks: i64) -> Option<TimeDelta> {
        Self::try_seconds(weeks.checked_mul(604_800)?)
    }
    pub fn weeks(weeks: i64) -> TimeDelta {
        Self::try_weeks(weeks).expect("TimeDelta::weeks out of bounds")
    }
    pub fn try_days(days: i64) -> Option<TimeDelta> {
        Self::try_seconds(days.checked_mul(86_400)?)
    }
    pub fn days(days: i64) -> TimeDelta {
        Self::try_days(days).expect("TimeDelta::days out of bounds")
    }
    pub fn try_hours(hours: i64) -> Option<TimeDelta> {
        Self::try_seconds(hours.checked_mul(3600)?)
    }
    pub fn hours(hours: i64) -> TimeDelta {
        Self::try_hours(hours).expect("TimeDelta::hours out of bounds")
    }
    pub fn try_minutes(minutes: i64) -> Option<TimeDelta> {
        Self::try_seconds(minutes.checked_mul(60)?)
    }
    pub fn minutes(minutes: i64) -> TimeDelta {
        Self::try_minutes(minutes).expect("TimeDelta::minutes out of bounds")
    }
    pub fn try_seconds(seconds: i64) -> Option<TimeDelta> {
        Self::checked_new(seconds as i128, 0)
    }
    pub fn seconds(seconds: i64) -> TimeDelta {
        Self::try_seconds(seconds).expect("TimeDelta::seconds out of bounds")
    }
    pub fn try_milliseconds(ms: i64) -> Option<TimeDelta> {
        Self::checked_new(0, ms as i128 * 1_000_000)
    }
    pub fn milliseconds(ms: i64) -> TimeDelta {
        Self::try_milliseconds(ms).expect("TimeDelta::milliseconds out of bounds")
    }
    pub fn microseconds(us: i64) -> TimeDelta {
        Self::checked_new(0, us as i128 * 1000).expect("TimeDelta::microseconds out of bounds")
    }
    pub fn nanoseconds(ns: i64) -> TimeDelta {
        Self::checked_new(0, ns as i128).expect("TimeDelta::nanoseconds out of bounds")
    }

    pub const fn num_weeks(&self) -> i64 {
        self.num_days() / 7
    }
    pub const fn num_days(&self) -> i64 {
        self.num_seconds() / 86_400
    }
    pub const fn num_hours(&self) -> i64 {
        self.num_seconds() / 3600
    }
    pub const fn num_minutes(&self) -> i64 {
        self.num_seconds() / 60
    }
    pub const fn num_seconds(&self) -> i64 {
        if self.secs < 0 && self.nanos > 0 {
            self.secs + 1
        } else {
            self.secs
        }
    }
    pub fn as_seconds_f64(self) -> f64 {
        self.secs as f64 + self.nanos as f64 / NANOS as f64
    }
    pub fn as_seconds_f32(self) -> f32 {
        self.secs as f32 + self.nanos as f32 / NANOS as f32
    }
    pub const fn subsec_nanos(&self) -> i32 {
        if self.secs < 0 && self.nanos > 0 {
            self.nanos - NANOS as i32
        } else {
            self.nanos
        }
    }
    pub const fn subsec_micros(&self) -> i32 {
        self.subsec_nanos() / 1000
    }
    pub const fn subsec_millis(&self) -> i32 {
        self.subsec_nanos() / 1_000_000
    }
    pub const fn num_milliseconds(&self) -> i64 {
        self.num_seconds() * 1000 + (self.subsec_nanos() / 1_000_000) as i64
    }
    pub fn num_microseconds(&self) -> Option<i64> {
        let s = self.num_seconds().checked_mul(1_000_000)?;
        s.checked_add((self.subsec_nanos() / 1000) as i64)
    }
    pub fn num_nanoseconds(&self) -> Option<i64> {
        let s = self.num_seconds().checked_mul(NANOS)?;
        s.checked_add(self.subsec_nanos() as i64)
    }

    pub fn checked_add(&self, rhs: &TimeDelta) -> Option<TimeDelta> {
        Self::checked_new(self.secs as i128 + rhs.secs as i128, self.nanos as i128 + rhs.nanos as i128)
    }
    pub fn checked_sub(&self, rhs: &TimeDelta) -> Option<TimeDelta> {
        Self::checked_new(self.secs as i128 - rhs.secs as i128, self.nanos as i128 - rhs.nanos as i128)
    }
    pub fn checked_mul(&self, rhs: i32) -> Option<TimeDelta> {
        let total_nanos = self.nanos as i64 * rhs as i64;
        let extra = total_nanos.div_euclid(NANOS);
        let nanos = total_nanos.rem_euclid(NANOS) as i32;
        let secs = self.secs as i128 * rhs as i128 + extra as i128;
        if secs <= i64::MIN as i128 || secs >= i64::MAX as i128 {
            return None;
        }
        Some(TimeDelta { secs: secs as i64, nanos })
    }
    pub fn checked_div(&self, rhs: i32) -> Option<TimeDelta> {
        if rhs == 0 {
            return None;
        }
        let secs = self.secs / rhs as i64;
        let carry = self.secs % rhs as i64;
        let extra = carry * NANOS / rhs as i64;
        let nanos = self.nanos / rhs + extra as i32;
        let (secs, nanos) = if nanos < 0 {
            (secs - 1, nanos + NANOS as i32)
        } else if nanos >= NANOS as i32 {
            (secs + 1, nanos - NANOS as i32)
        } else {
            (secs, nanos)
        };
        Some(TimeDelta { secs, nanos })
    }
    pub fn abs(&self) -> TimeDelta {
        if self.secs < 0 {
            -*self
        } else {
            *self
        }
    }
    pub fn to_std(&self) -> Result<std::time::Duration, OutOfRangeError> {
        if self.secs < 0 {
            return Err(OutOfRangeError(()));
        }
        Ok(std::time::Duration::new(self.secs as u64, self.nanos as u32))
    }
    pub fn from_std(d: std::time::Duration) -> Result<TimeDelta, OutOfRangeError> {
        if d.as_secs() > MAX_SECS as u64 {
            return Err(OutOfRangeError(()));
        }
        TimeDelta::new(d.as_secs() as i64, d.subsec_nanos()).ok_or(OutOfRangeError(()))
    }
}

impl Neg for TimeDelta {
    type Output = TimeDelta;
    fn neg(self) -> TimeDelta {
        if self.nanos == 0 {
            TimeDelta { secs: -self.secs, nanos: 0 }
        } else {
            TimeDelta { secs: -self.secs - 1, nanos: NANOS as i32 - self.nanos }
        }
    }
}
impl Add for TimeDelta {
    type Output = TimeDelta;
    fn add(self, rhs: TimeDelta) -> TimeDelta {
        self.checked_add(&rhs).expect("`TimeDelta + TimeDelta` overflowed")
    }
}
impl Sub for TimeDelta {
    type Output = TimeDelta;
    fn sub(self, rhs: TimeDelta) -> TimeDelta {
        self.checked_sub(&rhs).expect("`TimeDelta - TimeDelta` overflowed")
    }
}
impl AddAssign for TimeDelta {
    fn add_assign(&mut self, rhs: TimeDelta) {
        *self = *self + rhs;
    }
}
impl SubAssign for TimeDelta {
    fn sub_assign(&mut self, rhs: TimeDelta) {
        *self = *self - rhs;
    }
}
impl std::ops::Mul<i32> for TimeDelta {
    type Output = TimeDelta;
    fn mul(self, rhs: i32) -> TimeDelta {
        self.checked_mul(rhs).expect("`TimeDelta * i32` overflowed")
    }
}
impl std::ops::Div<i32> for TimeDelta {
    type Output = TimeDelta;
    fn div(self, rhs: i32) -> TimeDelta {
        self.checked_div(rhs).expect("`i32` is zero")
    }
}
impl std::iter::Sum for TimeDelta {
    fn sum<I: Iterator<Item = TimeDelta>>(iter: I) -> TimeDelta {
        iter.fold(TimeDelta::zero(), |a, b| a + b)
    }
}
impl<'a> std::iter::Sum<&'a TimeDelta> for TimeDelta {
    fn sum<I: Iterator<Item = &'a TimeDelta>>(iter: I) -> TimeDelta {
        iter.fold(TimeDelta::zero(), |a, b| a + *b)
    }
}

impl fmt::Display for TimeDelta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (abs, sign) = if self.secs < 0 { (-*self, "-") } else { (*self, "") };
        write!(f, "{sign}P")?;
        if abs.is_zero() {
            return f.write_str("0D");
        }
        write!(f, "T{}", abs.secs)?;
        if abs.nanos > 0 {
            let mut digits = 9usize;
            let mut v = abs.nanos;
            while v % 10 == 0 {
                v /= 10;
                digits -= 1;
            }
            write!(f, ".{v:0digits$}")?;
        }
        f.write_str("S")
    }
}

// ---------------------------------------------------------------------------
// NaiveDate

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NaiveDate {
    days: i32, // since 1970-01-01
}

/// ISO 8601 week.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IsoWeek {
    year: i32,
    week: u32,
}
impl IsoWeek {
    pub const fn year(&self) -> i32 {
        self.year
    }
    pub const fn week(&self) -> u32 {
        self.week
    }
    pub const fn week0(&self) -> u32 {
        self.week - 1
    }
}
impl fmt::Debug for IsoWeek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if (0..=9999).contains(&self.year) {
            write!(f, "{:04}-W{:02}", self.year, self.week)
        } else {
            write!(f, "{:+05}-W{:02}", self.year, self.week)
        }
    }
}

const MIN_DAYS: i64 = days_from_civil(MIN_YEAR as i64, 1, 1);
const MAX_DAYS: i64 = days_from_civil(MAX_YEAR as i64, 12, 31);

impl NaiveDate {
    pub const MIN: NaiveDate = NaiveDate { days: MIN_DAYS as i32 };
    pub const MAX: NaiveDate = NaiveDate { days: MAX_DAYS as i32 };
    pub const UNIX_EPOCH: NaiveDate = NaiveDate { days: 0 };

    pub(crate) fn from_days(days: i64) -> Option<NaiveDate> {
        if (MIN_DAYS..=MAX_DAYS).contains(&days) {
            Some(NaiveDate { days: days as i32 })
        } else {
            None
        }
    }
    pub(crate) fn days(&self) -> i64 {
        self.days as i64
    }
    fn ymd(&self) -> (i32, u32, u32) {
        let (y, m, d) = civil_from_days(self.days as i64);
        (y as i32, m, d)
    }

    pub fn from_ymd_opt(year: i32, month: u32, day: u32) -> Option<NaiveDate> {
        if !(MIN_YEAR..=MAX_YEAR).contains(&year) || !(1..=12).contains(&month) {
            return None;
        }
        if day == 0 || day > days_in_month(year as i64, month) {
            return None;
        }
        Self::from_days(days_from_civil(year as i64, month, day))
    }
    pub fn from_ymd(year: i32, month: u32, day: u32) -> NaiveDate {
        Self::from_ymd_opt(year, month, day).expect("invalid or out-of-range date")
    }
    pub fn from_yo_opt(year: i32, ordinal: u32) -> Option<NaiveDate> {
        if !(MIN_YEAR..=MAX_YEAR).contains(&year) {
            return None;
        }
        let len = if is_leap(year as i64) { 366 } else { 365 };
        if ordinal == 0 || ordinal > len {
            return None;
        }
        Self::from_days(days_from_civil(year as i64, 1, 1) + ordinal as i64 - 1)
    }
    pub fn from_yo(year: i32, ordinal: u32) -> NaiveDate {
        Self::from_yo_opt(year, ordinal).expect("invalid or out-of-range date")
    }
    pub fn from_isoywd_opt(year: i32, week: u32, weekday: Weekday) -> Option<NaiveDate> {
        if !(MIN_YEAR..=MAX_YEAR).contains(&year) || week == 0 {
            return None;
        }
        let weeks = iso_weeks_in_year(year as i64);
        if week > weeks {
            return None;
        }
        let jan4 = days_from_civil(year as i64, 1, 4);
        let jan4_wd = (jan4 + 3).rem_euclid(7); // 0 = Monday
        let week1_monday = jan4 - jan4_wd;
        Self::from_days(week1_monday + (week as i64 - 1) * 7 + weekday as i64)
    }
    pub fn from_isoywd(year: i32, week: u32, weekday: Weekday) -> NaiveDate {
        Self::from_isoywd_opt(year, week, weekday).expect("invalid or out-of-range date")
    }
    pub fn from_num_days_from_ce_opt(days: i32) -> Option<NaiveDate> {
        Self::from_days(days as i64 - 719_163)
    }
    pub fn from_weekday_of_month_opt(year: i32, month: u32, weekday: Weekday, n: u8) -> Option<NaiveDate> {
        if n == 0 {
            return None;
        }
        let first = NaiveDate::from_ymd_opt(year, month, 1)?;
        let first_to_dow = (7 + weekday as u32 - first.weekday() as u32) % 7;
        let day = (n as u32 - 1) * 7 + first_to_dow + 1;
        NaiveDate::from_ymd_opt(year, month, day)
    }
    pub fn parse_from_str(s: &str, fmt: &str) -> ParseResult<NaiveDate> {
        let mut p = format::Parsed::default();
        format::parse(&mut p, s, fmt)?;
        p.to_naive_date()
    }
    pub fn parse_and_remainder<'a>(s: &'a str, fmt: &str) -> ParseResult<(NaiveDate, &'a str)> {
        let mut p = format::Parsed::default();
        let rest = format::parse_and_remainder(&mut p, s, fmt)?;
        Ok((p.to_naive_date()?, rest))
    }

    pub fn and_time(&self, time: NaiveTime) -> NaiveDateTime {
        NaiveDateTime { date: *self, time }
    }
    pub fn and_hms_opt(&self, hour: u32, min: u32, sec: u32) -> Option<NaiveDateTime> {
        NaiveTime::from_hms_opt(hour, min, sec).map(|t| self.and_time(t))
    }
    pub fn and_hms(&self, hour: u32, min: u32, sec: u32) -> NaiveDateTime {
        self.and_hms_opt(hour, min, sec).expect("invalid time")
    }
    pub fn and_hms_milli_opt(&self, hour: u32, min: u32, sec: u32, milli: u32) -> Option<NaiveDateTime> {
        NaiveTime::from_hms_milli_opt(hour, min, sec, milli).map(|t| self.and_time(t))
    }
    pub fn and_hms_micro_opt(&self, hour: u32, min: u32, sec: u32, micro: u32) -> Option<NaiveDateTime> {
        NaiveTime::from_hms_micro_opt(hour, min, sec, micro).map(|t| self.and_time(t))
    }
    pub fn and_hms_nano_opt(&self, hour: u32, min: u32, sec: u32, nano: u32) -> Option<NaiveDateTime> {
        NaiveTime::from_hms_nano_opt(hour, min, sec, nano).map(|t| self.and_time(t))
    }
    pub fn succ_opt(&self) -> Option<NaiveDate> {
        Self::from_days(self.days as i64 + 1)
    }
    pub fn pred_opt(&self) -> Option<NaiveDate> {
        Self::from_days(self.days as i64 - 1)
    }
    pub fn checked_add_signed(self, rhs: TimeDelta) -> Option<NaiveDate> {
        Self::from_days(self.days as i64 + rhs.num_days())
    }
    pub fn checked_sub_signed(self, rhs: TimeDelta) -> Option<NaiveDate> {
        Self::from_days(self.days as i64 - rhs.num_days())
    }
    pub fn checked_add_days(self, days: Days) -> Option<NaiveDate> {
        Self::from_days((self.days as i64).checked_add(i64::try_from(days.0).ok()?)?)
    }
    pub fn checked_sub_days(self, days: Days) -> Option<NaiveDate> {
        Self::from_days((self.days as i64).checked_sub(i64::try_from(days.0).ok()?)?)
    }
    pub fn checked_add_months(self, months: Months) -> Option<NaiveDate> {
        self.add_months(months.0 as i64)
    }
    pub fn checked_sub_months(self, months: Months) -> Option<NaiveDate> {
        self.add_months(-(months.0 as i64))
    }
    fn add_months(self, delta: i64) -> Option<NaiveDate> {
        let (y, m, d) = self.ymd();
        let total = y as i64 * 12 + (m as i64 - 1) + delta;
        let ny = total.div_euclid(12);
        let nm = total.rem_euclid(12) as u32 + 1;
        if ny < MIN_YEAR as i64 || ny > MAX_YEAR as i64 {
            return None;
        }
        let nd = d.min(days_in_month(ny, nm));
        NaiveDate::from_ymd_opt(ny as i32, nm, nd)
    }
    pub fn signed_duration_since(self, rhs: NaiveDate) -> TimeDelta {
        TimeDelta::days(self.days as i64 - rhs.days as i64)
    }
    pub fn years_since(&self, base: NaiveDate) -> Option<u32> {
        let (y1, m1, d1) = self.ymd();
        let (y0, m0, d0) = base.ymd();
        let mut years = y1 - y0;
        if (m1, d1) < (m0, d0) {
            years -= 1;
        }
        if years >= 0 {
            Some(years as u32)
        } else {
            None
        }
    }
    pub fn iter_days(&self) -> impl Iterator<Item = NaiveDate> + '_ {
        let mut cur = Some(*self);
        std::iter::from_fn(move || {
            let c = cur?;
            cur = c.succ_opt();
            Some(c)
        })
    }
    pub fn leap_year(&self) -> bool {
        is_leap(self.year() as i64)
    }
    pub fn format<'a>(&self, fmt: &'a str) -> DelayedFormat<'a> {
        DelayedFormat::new(Some(*self), None, None, fmt)
    }
    pub fn week(&self, start: Weekday) -> NaiveWeek {
        NaiveWeek { date: *self, start }
    }
}

fn iso_weeks_in_year(y: i64) -> u32 {
    // A year has 53 ISO weeks when Jan 1 is a Thursday, or a Wednesday in a leap year.
    let jan1 = (days_from_civil(y, 1, 1) + 3).rem_euclid(7); // 0 = Monday
    if jan1 == 3 || (jan1 == 2 && is_leap(y)) {
        53
    } else {
        52
    }
}

/// A week containing a date, starting on a chosen weekday.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NaiveWeek {
    date: NaiveDate,
    start: Weekday,
}
impl NaiveWeek {
    pub fn first_day(&self) -> NaiveDate {
        let back = self.date.weekday().days_since(self.start);
        NaiveDate::from_days(self.date.days() - back as i64).expect("first weekday out of range")
    }
    pub fn last_day(&self) -> NaiveDate {
        NaiveDate::from_days(self.first_day().days() + 6).expect("last weekday out of range")
    }
}

/// A number of days, for [`NaiveDate::checked_add_days`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Days(u64);
impl Days {
    pub const fn new(num: u64) -> Self {
        Days(num)
    }
}
/// A number of months, for [`NaiveDate::checked_add_months`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Months(u32);
impl Months {
    pub const fn new(num: u32) -> Self {
        Months(num)
    }
    pub const fn as_u32(&self) -> u32 {
        self.0
    }
}

impl Datelike for NaiveDate {
    fn year(&self) -> i32 {
        self.ymd().0
    }
    fn month(&self) -> u32 {
        self.ymd().1
    }
    fn day(&self) -> u32 {
        self.ymd().2
    }
    fn ordinal(&self) -> u32 {
        let y = self.year() as i64;
        (self.days as i64 - days_from_civil(y, 1, 1) + 1) as u32
    }
    fn weekday(&self) -> Weekday {
        Weekday::from_monday0((self.days as i64 + 3).rem_euclid(7) as u32)
    }
    fn iso_week(&self) -> IsoWeek {
        let y = self.year();
        let wd = self.weekday() as i64; // 0 = Monday
        let ord = self.ordinal() as i64;
        let week = (ord - wd + 9) / 7; // ISO: (ordinal - weekday(1..7) + 10) / 7
        if week < 1 {
            let py = y - 1;
            IsoWeek { year: py, week: iso_weeks_in_year(py as i64) }
        } else if week as u32 > iso_weeks_in_year(y as i64) {
            IsoWeek { year: y + 1, week: 1 }
        } else {
            IsoWeek { year: y, week: week as u32 }
        }
    }
    fn with_year(&self, year: i32) -> Option<NaiveDate> {
        let (_, m, d) = self.ymd();
        NaiveDate::from_ymd_opt(year, m, d)
    }
    fn with_month(&self, month: u32) -> Option<NaiveDate> {
        let (y, _, d) = self.ymd();
        NaiveDate::from_ymd_opt(y, month, d)
    }
    fn with_day(&self, day: u32) -> Option<NaiveDate> {
        let (y, m, _) = self.ymd();
        NaiveDate::from_ymd_opt(y, m, day)
    }
    fn with_ordinal(&self, ordinal: u32) -> Option<NaiveDate> {
        NaiveDate::from_yo_opt(self.year(), ordinal)
    }
}

pub(crate) fn write_year(f: &mut impl fmt::Write, year: i32) -> fmt::Result {
    if (0..=9999).contains(&year) {
        write!(f, "{year:04}")
    } else {
        write!(f, "{year:+05}")
    }
}

impl fmt::Debug for NaiveDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = self.ymd();
        write_year(f, y)?;
        write!(f, "-{m:02}-{d:02}")
    }
}
impl fmt::Display for NaiveDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}
impl FromStr for NaiveDate {
    type Err = ParseError;
    fn from_str(s: &str) -> ParseResult<NaiveDate> {
        let mut p = format::Parsed::default();
        format::parse_items(&mut p, s, &format::naive_date_items(), true)?;
        p.to_naive_date()
    }
}
impl Default for NaiveDate {
    fn default() -> Self {
        NaiveDate::UNIX_EPOCH
    }
}
impl Add<TimeDelta> for NaiveDate {
    type Output = NaiveDate;
    fn add(self, rhs: TimeDelta) -> NaiveDate {
        self.checked_add_signed(rhs).expect("`NaiveDate + TimeDelta` overflowed")
    }
}
impl Sub<TimeDelta> for NaiveDate {
    type Output = NaiveDate;
    fn sub(self, rhs: TimeDelta) -> NaiveDate {
        self.checked_sub_signed(rhs).expect("`NaiveDate - TimeDelta` overflowed")
    }
}
impl AddAssign<TimeDelta> for NaiveDate {
    fn add_assign(&mut self, rhs: TimeDelta) {
        *self = *self + rhs;
    }
}
impl SubAssign<TimeDelta> for NaiveDate {
    fn sub_assign(&mut self, rhs: TimeDelta) {
        *self = *self - rhs;
    }
}
impl Sub<NaiveDate> for NaiveDate {
    type Output = TimeDelta;
    fn sub(self, rhs: NaiveDate) -> TimeDelta {
        self.signed_duration_since(rhs)
    }
}
impl Add<Days> for NaiveDate {
    type Output = NaiveDate;
    fn add(self, d: Days) -> NaiveDate {
        self.checked_add_days(d).expect("`NaiveDate + Days` out of range")
    }
}
impl Sub<Days> for NaiveDate {
    type Output = NaiveDate;
    fn sub(self, d: Days) -> NaiveDate {
        self.checked_sub_days(d).expect("`NaiveDate - Days` out of range")
    }
}
impl Add<Months> for NaiveDate {
    type Output = NaiveDate;
    fn add(self, m: Months) -> NaiveDate {
        self.checked_add_months(m).expect("`NaiveDate + Months` out of range")
    }
}
impl Sub<Months> for NaiveDate {
    type Output = NaiveDate;
    fn sub(self, m: Months) -> NaiveDate {
        self.checked_sub_months(m).expect("`NaiveDate - Months` out of range")
    }
}

// ---------------------------------------------------------------------------
// NaiveTime

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NaiveTime {
    secs: u32,
    frac: u32, // may be >= 1e9 for a leap second (only when secs % 60 == 59)
}

impl NaiveTime {
    pub const MIN: NaiveTime = NaiveTime { secs: 0, frac: 0 };

    pub const fn from_hms_opt(hour: u32, min: u32, sec: u32) -> Option<NaiveTime> {
        Self::from_hms_nano_opt(hour, min, sec, 0)
    }
    pub fn from_hms(hour: u32, min: u32, sec: u32) -> NaiveTime {
        Self::from_hms_opt(hour, min, sec).expect("invalid time")
    }
    pub const fn from_hms_milli_opt(hour: u32, min: u32, sec: u32, milli: u32) -> Option<NaiveTime> {
        if milli >= 2000 {
            return None;
        }
        Self::from_hms_nano_opt(hour, min, sec, milli * 1_000_000)
    }
    pub const fn from_hms_micro_opt(hour: u32, min: u32, sec: u32, micro: u32) -> Option<NaiveTime> {
        if micro >= 2_000_000 {
            return None;
        }
        Self::from_hms_nano_opt(hour, min, sec, micro * 1000)
    }
    pub const fn from_hms_nano_opt(hour: u32, min: u32, sec: u32, nano: u32) -> Option<NaiveTime> {
        if hour >= 24 || min >= 60 || sec >= 60 || nano >= 2_000_000_000 {
            return None;
        }
        if nano >= 1_000_000_000 && sec != 59 {
            return None;
        }
        Some(NaiveTime { secs: hour * 3600 + min * 60 + sec, frac: nano })
    }
    pub const fn from_num_seconds_from_midnight_opt(secs: u32, nano: u32) -> Option<NaiveTime> {
        if secs >= 86_400 || nano >= 2_000_000_000 || (nano >= 1_000_000_000 && secs % 60 != 59) {
            return None;
        }
        Some(NaiveTime { secs, frac: nano })
    }
    pub fn parse_from_str(s: &str, fmt: &str) -> ParseResult<NaiveTime> {
        let mut p = format::Parsed::default();
        format::parse(&mut p, s, fmt)?;
        p.to_naive_time()
    }
    pub fn format<'a>(&self, fmt: &'a str) -> DelayedFormat<'a> {
        DelayedFormat::new(None, Some(*self), None, fmt)
    }
    fn hms(&self) -> (u32, u32, u32) {
        (self.secs / 3600, self.secs / 60 % 60, self.secs % 60)
    }
    pub fn signed_duration_since(self, rhs: NaiveTime) -> TimeDelta {
        // Leap seconds count as the second they extend.
        let a = self.secs as i64 * NANOS + self.frac as i64;
        let b = rhs.secs as i64 * NANOS + rhs.frac as i64;
        TimeDelta::nanoseconds(a - b)
    }
    /// Adds a delta, wrapping around midnight; returns the time and the whole
    /// seconds that wrapped over (a multiple of 86 400).
    pub fn overflowing_add_signed(&self, rhs: TimeDelta) -> (NaiveTime, i64) {
        let frac = if self.frac >= NANOS as u32 { self.frac - NANOS as u32 } else { self.frac };
        let total = self.secs as i128 * NANOS as i128 + frac as i128
            + rhs.secs as i128 * NANOS as i128
            + rhs.nanos as i128;
        let day = 86_400i128 * NANOS as i128;
        let days = total.div_euclid(day);
        let rem = total.rem_euclid(day);
        (
            NaiveTime { secs: (rem / NANOS as i128) as u32, frac: (rem % NANOS as i128) as u32 },
            (days * 86_400) as i64,
        )
    }
}

impl Timelike for NaiveTime {
    fn hour(&self) -> u32 {
        self.secs / 3600
    }
    fn minute(&self) -> u32 {
        self.secs / 60 % 60
    }
    fn second(&self) -> u32 {
        self.secs % 60
    }
    fn nanosecond(&self) -> u32 {
        self.frac
    }
    fn with_hour(&self, hour: u32) -> Option<NaiveTime> {
        if hour >= 24 {
            return None;
        }
        Some(NaiveTime { secs: hour * 3600 + self.secs % 3600, frac: self.frac })
    }
    fn with_minute(&self, min: u32) -> Option<NaiveTime> {
        if min >= 60 {
            return None;
        }
        Some(NaiveTime { secs: self.secs / 3600 * 3600 + min * 60 + self.secs % 60, frac: self.frac })
    }
    fn with_second(&self, sec: u32) -> Option<NaiveTime> {
        if sec >= 60 {
            return None;
        }
        Self::from_hms_nano_opt(self.hour(), self.minute(), sec, self.frac)
    }
    fn with_nanosecond(&self, nano: u32) -> Option<NaiveTime> {
        Self::from_hms_nano_opt(self.hour(), self.minute(), self.second(), nano)
    }
    fn num_seconds_from_midnight(&self) -> u32 {
        self.secs
    }
}

pub(crate) fn write_time(f: &mut impl fmt::Write, t: &NaiveTime) -> fmt::Result {
    let (h, m, s) = t.hms();
    let (s, nano) = if t.frac >= NANOS as u32 { (s + 1, t.frac - NANOS as u32) } else { (s, t.frac) };
    write!(f, "{h:02}:{m:02}:{s:02}")?;
    if nano == 0 {
        Ok(())
    } else if nano % 1_000_000 == 0 {
        write!(f, ".{:03}", nano / 1_000_000)
    } else if nano % 1000 == 0 {
        write!(f, ".{:06}", nano / 1000)
    } else {
        write!(f, ".{nano:09}")
    }
}

impl fmt::Debug for NaiveTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_time(f, self)
    }
}
impl fmt::Display for NaiveTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_time(f, self)
    }
}
impl FromStr for NaiveTime {
    type Err = ParseError;
    fn from_str(s: &str) -> ParseResult<NaiveTime> {
        format::naive_time_from_str(s)
    }
}
impl Default for NaiveTime {
    fn default() -> Self {
        NaiveTime::MIN
    }
}
impl Add<TimeDelta> for NaiveTime {
    type Output = NaiveTime;
    fn add(self, rhs: TimeDelta) -> NaiveTime {
        self.overflowing_add_signed(rhs).0
    }
}
impl Sub<TimeDelta> for NaiveTime {
    type Output = NaiveTime;
    fn sub(self, rhs: TimeDelta) -> NaiveTime {
        self.overflowing_add_signed(-rhs).0
    }
}
impl Sub<NaiveTime> for NaiveTime {
    type Output = TimeDelta;
    fn sub(self, rhs: NaiveTime) -> TimeDelta {
        self.signed_duration_since(rhs)
    }
}

// ---------------------------------------------------------------------------
// NaiveDateTime

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NaiveDateTime {
    date: NaiveDate,
    time: NaiveTime,
}

impl NaiveDateTime {
    pub const MIN: NaiveDateTime = NaiveDateTime { date: NaiveDate::MIN, time: NaiveTime::MIN };
    pub const MAX: NaiveDateTime =
        NaiveDateTime { date: NaiveDate::MAX, time: NaiveTime { secs: 86_399, frac: 1_999_999_999 } };
    pub const UNIX_EPOCH: NaiveDateTime =
        NaiveDateTime { date: NaiveDate::UNIX_EPOCH, time: NaiveTime::MIN };

    pub const fn new(date: NaiveDate, time: NaiveTime) -> NaiveDateTime {
        NaiveDateTime { date, time }
    }
    pub const fn date(&self) -> NaiveDate {
        self.date
    }
    pub const fn time(&self) -> NaiveTime {
        self.time
    }
    pub(crate) fn from_timestamp_parts(secs: i64, nsecs: u32) -> Option<NaiveDateTime> {
        if nsecs >= 2_000_000_000 {
            return None;
        }
        let days = secs.div_euclid(86_400);
        let sod = secs.rem_euclid(86_400) as u32;
        let date = NaiveDate::from_days(days)?;
        let time = NaiveTime::from_num_seconds_from_midnight_opt(sod, nsecs)?;
        Some(NaiveDateTime { date, time })
    }
    #[deprecated(note = "use `DateTime::from_timestamp` instead")]
    pub fn from_timestamp_opt(secs: i64, nsecs: u32) -> Option<NaiveDateTime> {
        Self::from_timestamp_parts(secs, nsecs)
    }
    pub(crate) fn utc_timestamp(&self) -> i64 {
        self.date.days() * 86_400 + self.time.secs as i64
    }
    pub fn and_utc(&self) -> DateTime<Utc> {
        DateTime::from_naive_utc_and_offset(*self, Utc)
    }
    pub fn and_local_timezone<Tz: TimeZone>(&self, tz: Tz) -> MappedLocalTime<DateTime<Tz>> {
        tz.from_local_datetime(self)
    }
    pub fn parse_from_str(s: &str, fmt: &str) -> ParseResult<NaiveDateTime> {
        let mut p = format::Parsed::default();
        format::parse(&mut p, s, fmt)?;
        p.to_naive_datetime_with_offset(0)
    }
    pub fn parse_and_remainder<'a>(s: &'a str, fmt: &str) -> ParseResult<(NaiveDateTime, &'a str)> {
        let mut p = format::Parsed::default();
        let rest = format::parse_and_remainder(&mut p, s, fmt)?;
        Ok((p.to_naive_datetime_with_offset(0)?, rest))
    }
    pub fn format<'a>(&self, fmt: &'a str) -> DelayedFormat<'a> {
        DelayedFormat::new(Some(self.date), Some(self.time), None, fmt)
    }
    pub fn checked_add_signed(self, rhs: TimeDelta) -> Option<NaiveDateTime> {
        let (time, wrapped) = self.time.overflowing_add_signed(rhs);
        let date = NaiveDate::from_days(self.date.days().checked_add(wrapped / 86_400)?)?;
        Some(NaiveDateTime { date, time })
    }
    pub fn checked_sub_signed(self, rhs: TimeDelta) -> Option<NaiveDateTime> {
        self.checked_add_signed(-rhs)
    }
    pub fn checked_add_days(self, days: Days) -> Option<NaiveDateTime> {
        Some(NaiveDateTime { date: self.date.checked_add_days(days)?, time: self.time })
    }
    pub fn checked_sub_days(self, days: Days) -> Option<NaiveDateTime> {
        Some(NaiveDateTime { date: self.date.checked_sub_days(days)?, time: self.time })
    }
    pub fn checked_add_months(self, m: Months) -> Option<NaiveDateTime> {
        Some(NaiveDateTime { date: self.date.checked_add_months(m)?, time: self.time })
    }
    pub fn checked_sub_months(self, m: Months) -> Option<NaiveDateTime> {
        Some(NaiveDateTime { date: self.date.checked_sub_months(m)?, time: self.time })
    }
    pub fn signed_duration_since(self, rhs: NaiveDateTime) -> TimeDelta {
        TimeDelta::days(self.date.days() - rhs.date.days()) + self.time.signed_duration_since(rhs.time)
    }
    /// Shifts by an offset, keeping a leap-second fraction as it is.
    pub(crate) fn add_offset_secs(self, secs: i32) -> Option<NaiveDateTime> {
        let total = self.date.days() * 86_400 + self.time.secs as i64 + secs as i64;
        let date = NaiveDate::from_days(total.div_euclid(86_400))?;
        let time = NaiveTime { secs: total.rem_euclid(86_400) as u32, frac: self.time.frac };
        Some(NaiveDateTime { date, time })
    }
    /// Kept so code written for older chrono compiles.
    #[deprecated(note = "use `.and_utc().timestamp()` instead")]
    pub fn timestamp(&self) -> i64 {
        self.utc_timestamp()
    }
    #[deprecated(note = "use `.and_utc().timestamp_millis()` instead")]
    pub fn timestamp_millis(&self) -> i64 {
        self.and_utc().timestamp_millis()
    }
}

impl Datelike for NaiveDateTime {
    fn year(&self) -> i32 {
        self.date.year()
    }
    fn month(&self) -> u32 {
        self.date.month()
    }
    fn day(&self) -> u32 {
        self.date.day()
    }
    fn ordinal(&self) -> u32 {
        self.date.ordinal()
    }
    fn weekday(&self) -> Weekday {
        self.date.weekday()
    }
    fn iso_week(&self) -> IsoWeek {
        self.date.iso_week()
    }
    fn with_year(&self, y: i32) -> Option<Self> {
        Some(NaiveDateTime { date: self.date.with_year(y)?, time: self.time })
    }
    fn with_month(&self, m: u32) -> Option<Self> {
        Some(NaiveDateTime { date: self.date.with_month(m)?, time: self.time })
    }
    fn with_day(&self, d: u32) -> Option<Self> {
        Some(NaiveDateTime { date: self.date.with_day(d)?, time: self.time })
    }
    fn with_ordinal(&self, o: u32) -> Option<Self> {
        Some(NaiveDateTime { date: self.date.with_ordinal(o)?, time: self.time })
    }
}
impl Timelike for NaiveDateTime {
    fn hour(&self) -> u32 {
        self.time.hour()
    }
    fn minute(&self) -> u32 {
        self.time.minute()
    }
    fn second(&self) -> u32 {
        self.time.second()
    }
    fn nanosecond(&self) -> u32 {
        self.time.nanosecond()
    }
    fn with_hour(&self, v: u32) -> Option<Self> {
        Some(NaiveDateTime { date: self.date, time: self.time.with_hour(v)? })
    }
    fn with_minute(&self, v: u32) -> Option<Self> {
        Some(NaiveDateTime { date: self.date, time: self.time.with_minute(v)? })
    }
    fn with_second(&self, v: u32) -> Option<Self> {
        Some(NaiveDateTime { date: self.date, time: self.time.with_second(v)? })
    }
    fn with_nanosecond(&self, v: u32) -> Option<Self> {
        Some(NaiveDateTime { date: self.date, time: self.time.with_nanosecond(v)? })
    }
}

impl fmt::Debug for NaiveDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}T{:?}", self.date, self.time)
    }
}
impl fmt::Display for NaiveDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.date, self.time)
    }
}
impl FromStr for NaiveDateTime {
    type Err = ParseError;
    fn from_str(s: &str) -> ParseResult<NaiveDateTime> {
        let mut p = format::Parsed::default();
        format::parse_items(&mut p, s, &format::relaxed_datetime_items(), true)?;
        p.to_naive_datetime_with_offset(0)
    }
}
impl Add<TimeDelta> for NaiveDateTime {
    type Output = NaiveDateTime;
    fn add(self, rhs: TimeDelta) -> NaiveDateTime {
        self.checked_add_signed(rhs).expect("`NaiveDateTime + TimeDelta` overflowed")
    }
}
impl Sub<TimeDelta> for NaiveDateTime {
    type Output = NaiveDateTime;
    fn sub(self, rhs: TimeDelta) -> NaiveDateTime {
        self.checked_sub_signed(rhs).expect("`NaiveDateTime - TimeDelta` overflowed")
    }
}
impl AddAssign<TimeDelta> for NaiveDateTime {
    fn add_assign(&mut self, rhs: TimeDelta) {
        *self = *self + rhs;
    }
}
impl SubAssign<TimeDelta> for NaiveDateTime {
    fn sub_assign(&mut self, rhs: TimeDelta) {
        *self = *self - rhs;
    }
}
impl Sub<NaiveDateTime> for NaiveDateTime {
    type Output = TimeDelta;
    fn sub(self, rhs: NaiveDateTime) -> TimeDelta {
        self.signed_duration_since(rhs)
    }
}
impl Add<std::time::Duration> for NaiveDateTime {
    type Output = NaiveDateTime;
    fn add(self, rhs: std::time::Duration) -> NaiveDateTime {
        self + TimeDelta::from_std(rhs).expect("overflow converting from core::time::Duration to TimeDelta")
    }
}
impl Sub<std::time::Duration> for NaiveDateTime {
    type Output = NaiveDateTime;
    fn sub(self, rhs: std::time::Duration) -> NaiveDateTime {
        self - TimeDelta::from_std(rhs).expect("overflow converting from core::time::Duration to TimeDelta")
    }
}
impl Add<Days> for NaiveDateTime {
    type Output = NaiveDateTime;
    fn add(self, d: Days) -> NaiveDateTime {
        self.checked_add_days(d).expect("`NaiveDateTime + Days` out of range")
    }
}
impl Sub<Days> for NaiveDateTime {
    type Output = NaiveDateTime;
    fn sub(self, d: Days) -> NaiveDateTime {
        self.checked_sub_days(d).expect("`NaiveDateTime - Days` out of range")
    }
}
impl Add<Months> for NaiveDateTime {
    type Output = NaiveDateTime;
    fn add(self, m: Months) -> NaiveDateTime {
        self.checked_add_months(m).expect("`NaiveDateTime + Months` out of range")
    }
}
impl Sub<Months> for NaiveDateTime {
    type Output = NaiveDateTime;
    fn sub(self, m: Months) -> NaiveDateTime {
        self.checked_sub_months(m).expect("`NaiveDateTime - Months` out of range")
    }
}

// ---------------------------------------------------------------------------
// offsets and time zones

/// The result of mapping a local time to a concrete instant.
#[derive(Clone, PartialEq, Debug, Copy, Eq, Hash)]
pub enum MappedLocalTime<T> {
    Single(T),
    Ambiguous(T, T),
    None,
}
pub type LocalResult<T> = MappedLocalTime<T>;

impl<T> MappedLocalTime<T> {
    pub fn single(self) -> Option<T> {
        match self {
            MappedLocalTime::Single(t) => Some(t),
            _ => None,
        }
    }
    pub fn earliest(self) -> Option<T> {
        match self {
            MappedLocalTime::Single(t) | MappedLocalTime::Ambiguous(t, _) => Some(t),
            MappedLocalTime::None => None,
        }
    }
    pub fn latest(self) -> Option<T> {
        match self {
            MappedLocalTime::Single(t) | MappedLocalTime::Ambiguous(_, t) => Some(t),
            MappedLocalTime::None => None,
        }
    }
    pub fn map<U, F: FnMut(T) -> U>(self, mut f: F) -> MappedLocalTime<U> {
        match self {
            MappedLocalTime::Single(t) => MappedLocalTime::Single(f(t)),
            MappedLocalTime::Ambiguous(a, b) => MappedLocalTime::Ambiguous(f(a), f(b)),
            MappedLocalTime::None => MappedLocalTime::None,
        }
    }
}
impl<T: fmt::Debug> MappedLocalTime<T> {
    pub fn unwrap(self) -> T {
        match self {
            MappedLocalTime::None => panic!("No such local time"),
            MappedLocalTime::Single(t) => t,
            MappedLocalTime::Ambiguous(t1, t2) => {
                panic!("Ambiguous local time, ranging from {t1:?} to {t2:?}")
            }
        }
    }
}

pub trait Offset: Sized + Clone + fmt::Debug {
    fn fix(&self) -> FixedOffset;
}

pub trait TimeZone: Sized + Clone {
    type Offset: Offset;

    fn from_offset(offset: &Self::Offset) -> Self;
    fn offset_from_local_datetime(&self, local: &NaiveDateTime) -> MappedLocalTime<Self::Offset>;
    fn offset_from_utc_datetime(&self, utc: &NaiveDateTime) -> Self::Offset;

    fn offset_from_local_date(&self, local: &NaiveDate) -> MappedLocalTime<Self::Offset> {
        self.offset_from_local_datetime(&local.and_time(NaiveTime::MIN))
    }
    fn offset_from_utc_date(&self, utc: &NaiveDate) -> Self::Offset {
        self.offset_from_utc_datetime(&utc.and_time(NaiveTime::MIN))
    }

    fn with_ymd_and_hms(
        &self,
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        min: u32,
        sec: u32,
    ) -> MappedLocalTime<DateTime<Self>> {
        match NaiveDate::from_ymd_opt(year, month, day).and_then(|d| d.and_hms_opt(hour, min, sec)) {
            Some(dt) => self.from_local_datetime(&dt),
            None => MappedLocalTime::None,
        }
    }
    fn timestamp_opt(&self, secs: i64, nsecs: u32) -> MappedLocalTime<DateTime<Self>> {
        match NaiveDateTime::from_timestamp_parts(secs, nsecs) {
            Some(dt) => MappedLocalTime::Single(self.from_utc_datetime(&dt)),
            None => MappedLocalTime::None,
        }
    }
    fn timestamp_millis_opt(&self, millis: i64) -> MappedLocalTime<DateTime<Self>> {
        match DateTime::from_timestamp_millis(millis) {
            Some(dt) => MappedLocalTime::Single(self.from_utc_datetime(&dt.naive_utc())),
            None => MappedLocalTime::None,
        }
    }
    fn timestamp_micros(&self, micros: i64) -> MappedLocalTime<DateTime<Self>> {
        match DateTime::from_timestamp_micros(micros) {
            Some(dt) => MappedLocalTime::Single(self.from_utc_datetime(&dt.naive_utc())),
            None => MappedLocalTime::None,
        }
    }
    fn timestamp_nanos(&self, nanos: i64) -> DateTime<Self> {
        self.from_utc_datetime(&DateTime::from_timestamp_nanos(nanos).naive_utc())
    }
    fn from_local_datetime(&self, local: &NaiveDateTime) -> MappedLocalTime<DateTime<Self>> {
        let one = |off: Self::Offset| -> Option<DateTime<Self>> {
            let utc = local.add_offset_secs(-off.fix().local_minus_utc())?;
            Some(DateTime::from_naive_utc_and_offset(utc, off))
        };
        match self.offset_from_local_datetime(local) {
            MappedLocalTime::Single(o) => match one(o) {
                Some(d) => MappedLocalTime::Single(d),
                None => MappedLocalTime::None,
            },
            MappedLocalTime::Ambiguous(a, b) => match (one(a), one(b)) {
                (Some(a), Some(b)) => MappedLocalTime::Ambiguous(a, b),
                _ => MappedLocalTime::None,
            },
            MappedLocalTime::None => MappedLocalTime::None,
        }
    }
    fn from_utc_datetime(&self, utc: &NaiveDateTime) -> DateTime<Self> {
        DateTime::from_naive_utc_and_offset(*utc, self.offset_from_utc_datetime(utc))
    }
}

/// The UTC time zone.
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub struct Utc;

impl Utc {
    pub fn now() -> DateTime<Utc> {
        DateTime::from(SystemTime::now())
    }
    pub fn today() -> NaiveDate {
        Utc::now().date_naive()
    }
}
impl TimeZone for Utc {
    type Offset = Utc;
    fn from_offset(_: &Utc) -> Utc {
        Utc
    }
    fn offset_from_local_datetime(&self, _: &NaiveDateTime) -> MappedLocalTime<Utc> {
        MappedLocalTime::Single(Utc)
    }
    fn offset_from_utc_datetime(&self, _: &NaiveDateTime) -> Utc {
        Utc
    }
}
impl Offset for Utc {
    fn fix(&self) -> FixedOffset {
        FixedOffset { secs: 0 }
    }
}
impl fmt::Debug for Utc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Z")
    }
}
impl fmt::Display for Utc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UTC")
    }
}

/// A fixed offset from UTC, between -24 and +24 hours (exclusive).
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub struct FixedOffset {
    secs: i32,
}

impl FixedOffset {
    pub const fn east_opt(secs: i32) -> Option<FixedOffset> {
        if -86_400 < secs && secs < 86_400 {
            Some(FixedOffset { secs })
        } else {
            None
        }
    }
    pub const fn west_opt(secs: i32) -> Option<FixedOffset> {
        if -86_400 < secs && secs < 86_400 {
            Some(FixedOffset { secs: -secs })
        } else {
            None
        }
    }
    pub fn east(secs: i32) -> FixedOffset {
        Self::east_opt(secs).expect("FixedOffset::east out of bounds")
    }
    pub fn west(secs: i32) -> FixedOffset {
        Self::west_opt(secs).expect("FixedOffset::west out of bounds")
    }
    pub const fn local_minus_utc(&self) -> i32 {
        self.secs
    }
    pub const fn utc_minus_local(&self) -> i32 {
        -self.secs
    }
}
impl TimeZone for FixedOffset {
    type Offset = FixedOffset;
    fn from_offset(o: &FixedOffset) -> FixedOffset {
        *o
    }
    fn offset_from_local_datetime(&self, _: &NaiveDateTime) -> MappedLocalTime<FixedOffset> {
        MappedLocalTime::Single(*self)
    }
    fn offset_from_utc_datetime(&self, _: &NaiveDateTime) -> FixedOffset {
        *self
    }
}
impl Offset for FixedOffset {
    fn fix(&self) -> FixedOffset {
        *self
    }
}
impl fmt::Debug for FixedOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (sign, off) = if self.secs < 0 { ('-', -self.secs) } else { ('+', self.secs) };
        let (h, m, s) = (off / 3600, off / 60 % 60, off % 60);
        if s == 0 {
            write!(f, "{sign}{h:02}:{m:02}")
        } else {
            write!(f, "{sign}{h:02}:{m:02}:{s:02}")
        }
    }
}
impl fmt::Display for FixedOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}
impl FromStr for FixedOffset {
    type Err = ParseError;
    fn from_str(s: &str) -> ParseResult<FixedOffset> {
        let (rest, off) = format::scan_offset(s, format::Colon::Optional, false, false, true)?;
        if !rest.is_empty() {
            return Err(ParseError(ParseErrorKind::TooLong));
        }
        FixedOffset::east_opt(off).ok_or(ParseError(ParseErrorKind::OutOfRange))
    }
}

// ---------------------------------------------------------------------------
// DateTime

/// A date and time in a time zone. Stored as UTC plus the offset.
#[derive(Clone)]
pub struct DateTime<Tz: TimeZone> {
    datetime: NaiveDateTime,
    offset: Tz::Offset,
}

impl<Tz: TimeZone + Copy> Copy for DateTime<Tz> where Tz::Offset: Copy {}

impl DateTime<Utc> {
    pub const MIN_UTC: DateTime<Utc> = DateTime { datetime: NaiveDateTime::MIN, offset: Utc };
    pub const MAX_UTC: DateTime<Utc> = DateTime { datetime: NaiveDateTime::MAX, offset: Utc };
    pub const UNIX_EPOCH: DateTime<Utc> = DateTime { datetime: NaiveDateTime::UNIX_EPOCH, offset: Utc };

    pub fn from_timestamp(secs: i64, nsecs: u32) -> Option<DateTime<Utc>> {
        Some(NaiveDateTime::from_timestamp_parts(secs, nsecs)?.and_utc())
    }
    pub fn from_timestamp_secs(secs: i64) -> Option<DateTime<Utc>> {
        Self::from_timestamp(secs, 0)
    }
    pub fn from_timestamp_millis(millis: i64) -> Option<DateTime<Utc>> {
        Self::from_timestamp(millis.div_euclid(1000), (millis.rem_euclid(1000) * 1_000_000) as u32)
    }
    pub fn from_timestamp_micros(micros: i64) -> Option<DateTime<Utc>> {
        Self::from_timestamp(micros.div_euclid(1_000_000), (micros.rem_euclid(1_000_000) * 1000) as u32)
    }
    pub fn from_timestamp_nanos(nanos: i64) -> DateTime<Utc> {
        Self::from_timestamp(nanos.div_euclid(NANOS), nanos.rem_euclid(NANOS) as u32)
            .expect("timestamp in nanos is always in range")
    }
}

impl<Tz: TimeZone> DateTime<Tz> {
    pub fn from_naive_utc_and_offset(datetime: NaiveDateTime, offset: Tz::Offset) -> DateTime<Tz> {
        DateTime { datetime, offset }
    }
    #[deprecated(note = "Use TimeZone::from_utc_datetime() or DateTime::from_naive_utc_and_offset instead")]
    pub fn from_utc(datetime: NaiveDateTime, offset: Tz::Offset) -> DateTime<Tz> {
        DateTime { datetime, offset }
    }
    pub fn date_naive(&self) -> NaiveDate {
        self.naive_local().date()
    }
    pub fn time(&self) -> NaiveTime {
        self.naive_local().time()
    }
    pub fn timestamp(&self) -> i64 {
        self.datetime.utc_timestamp()
    }
    pub fn timestamp_millis(&self) -> i64 {
        self.timestamp() * 1000 + (self.datetime.time.frac % NANOS as u32 / 1_000_000) as i64
    }
    pub fn timestamp_micros(&self) -> i64 {
        self.timestamp() * 1_000_000 + (self.datetime.time.frac % NANOS as u32 / 1000) as i64
    }
    pub fn timestamp_nanos_opt(&self) -> Option<i64> {
        self.timestamp().checked_mul(NANOS)?.checked_add((self.datetime.time.frac % NANOS as u32) as i64)
    }
    #[deprecated(note = "use `timestamp_nanos_opt()` instead")]
    pub fn timestamp_nanos(&self) -> i64 {
        self.timestamp_nanos_opt().expect("value can not be represented in a timestamp with nanosecond precision.")
    }
    pub fn timestamp_subsec_millis(&self) -> u32 {
        self.datetime.time.frac % NANOS as u32 / 1_000_000
    }
    pub fn timestamp_subsec_micros(&self) -> u32 {
        self.datetime.time.frac % NANOS as u32 / 1000
    }
    pub fn timestamp_subsec_nanos(&self) -> u32 {
        self.datetime.time.frac % NANOS as u32
    }
    pub fn offset(&self) -> &Tz::Offset {
        &self.offset
    }
    pub fn timezone(&self) -> Tz {
        TimeZone::from_offset(&self.offset)
    }
    pub fn with_timezone<Tz2: TimeZone>(&self, tz: &Tz2) -> DateTime<Tz2> {
        tz.from_utc_datetime(&self.datetime)
    }
    pub fn fixed_offset(&self) -> DateTime<FixedOffset> {
        DateTime { datetime: self.datetime, offset: self.offset.fix() }
    }
    pub fn to_utc(&self) -> DateTime<Utc> {
        DateTime { datetime: self.datetime, offset: Utc }
    }
    pub fn naive_utc(&self) -> NaiveDateTime {
        self.datetime
    }
    pub fn naive_local(&self) -> NaiveDateTime {
        self.datetime
            .add_offset_secs(self.offset.fix().local_minus_utc())
            .expect("Local time out of range for `NaiveDateTime`")
    }
    pub fn years_since(&self, base: Self) -> Option<u32> {
        let mut years = self.year() - base.year();
        let earlier_time = (self.month(), self.day(), self.time()) < (base.month(), base.day(), base.time());
        years -= if earlier_time { 1 } else { 0 };
        if years >= 0 {
            Some(years as u32)
        } else {
            None
        }
    }
    pub fn checked_add_signed(self, rhs: TimeDelta) -> Option<DateTime<Tz>> {
        let datetime = self.datetime.checked_add_signed(rhs)?;
        let tz = self.timezone();
        Some(tz.from_utc_datetime(&datetime))
    }
    pub fn checked_sub_signed(self, rhs: TimeDelta) -> Option<DateTime<Tz>> {
        self.checked_add_signed(-rhs)
    }
    pub fn checked_add_days(self, days: Days) -> Option<Self> {
        self.map_local(|l| l.checked_add_days(days))
    }
    pub fn checked_sub_days(self, days: Days) -> Option<Self> {
        self.map_local(|l| l.checked_sub_days(days))
    }
    pub fn checked_add_months(self, m: Months) -> Option<Self> {
        self.map_local(|l| l.checked_add_months(m))
    }
    pub fn checked_sub_months(self, m: Months) -> Option<Self> {
        self.map_local(|l| l.checked_sub_months(m))
    }
    fn map_local<F: FnOnce(NaiveDateTime) -> Option<NaiveDateTime>>(&self, f: F) -> Option<Self> {
        let local = f(self.naive_local())?;
        self.timezone().from_local_datetime(&local).single()
    }
    pub fn signed_duration_since<Tz2: TimeZone>(self, rhs: impl std::borrow::Borrow<DateTime<Tz2>>) -> TimeDelta {
        self.datetime.signed_duration_since(rhs.borrow().datetime)
    }
    pub fn format<'a>(&self, fmt: &'a str) -> DelayedFormat<'a>
    where
        Tz::Offset: fmt::Display,
    {
        let local = self.naive_local();
        DelayedFormat::new_with_offset(
            Some(local.date),
            Some(local.time),
            self.offset.fix(),
            self.offset.to_string(),
            fmt,
        )
    }
    pub fn to_rfc2822(&self) -> String {
        let mut s = String::new();
        format::write_rfc2822(&mut s, self.naive_local(), self.offset.fix())
            .expect("writing rfc2822 datetime to string should never fail");
        s
    }
    pub fn to_rfc3339(&self) -> String {
        self.to_rfc3339_opts(SecondsFormat::AutoSi, false)
    }
    pub fn to_rfc3339_opts(&self, secform: SecondsFormat, use_z: bool) -> String {
        let mut s = String::with_capacity(38);
        format::write_rfc3339(&mut s, self.naive_local(), self.offset.fix(), secform, use_z)
            .expect("writing rfc3339 datetime to string should never fail");
        s
    }
    pub fn with_time(&self, time: NaiveTime) -> MappedLocalTime<Self> {
        self.timezone().from_local_datetime(&self.date_naive().and_time(time))
    }
}

impl DateTime<FixedOffset> {
    pub fn parse_from_rfc2822(s: &str) -> ParseResult<DateTime<FixedOffset>> {
        format::parse_rfc2822(s)
    }
    pub fn parse_from_rfc3339(s: &str) -> ParseResult<DateTime<FixedOffset>> {
        format::parse_rfc3339(s)
    }
    pub fn parse_from_str(s: &str, fmt: &str) -> ParseResult<DateTime<FixedOffset>> {
        let mut p = format::Parsed::default();
        format::parse(&mut p, s, fmt)?;
        p.to_datetime()
    }
    pub fn parse_and_remainder<'a>(s: &'a str, fmt: &str) -> ParseResult<(DateTime<FixedOffset>, &'a str)> {
        let mut p = format::Parsed::default();
        let rest = format::parse_and_remainder(&mut p, s, fmt)?;
        Ok((p.to_datetime()?, rest))
    }
}

impl<Tz: TimeZone> Datelike for DateTime<Tz> {
    fn year(&self) -> i32 {
        self.naive_local().year()
    }
    fn month(&self) -> u32 {
        self.naive_local().month()
    }
    fn day(&self) -> u32 {
        self.naive_local().day()
    }
    fn ordinal(&self) -> u32 {
        self.naive_local().ordinal()
    }
    fn weekday(&self) -> Weekday {
        self.naive_local().weekday()
    }
    fn iso_week(&self) -> IsoWeek {
        self.naive_local().iso_week()
    }
    fn with_year(&self, v: i32) -> Option<Self> {
        self.map_local(|l| l.with_year(v))
    }
    fn with_month(&self, v: u32) -> Option<Self> {
        self.map_local(|l| l.with_month(v))
    }
    fn with_day(&self, v: u32) -> Option<Self> {
        self.map_local(|l| l.with_day(v))
    }
    fn with_ordinal(&self, v: u32) -> Option<Self> {
        self.map_local(|l| l.with_ordinal(v))
    }
}
impl<Tz: TimeZone> Timelike for DateTime<Tz> {
    fn hour(&self) -> u32 {
        self.naive_local().hour()
    }
    fn minute(&self) -> u32 {
        self.naive_local().minute()
    }
    fn second(&self) -> u32 {
        self.naive_local().second()
    }
    fn nanosecond(&self) -> u32 {
        self.naive_local().nanosecond()
    }
    fn with_hour(&self, v: u32) -> Option<Self> {
        self.map_local(|l| l.with_hour(v))
    }
    fn with_minute(&self, v: u32) -> Option<Self> {
        self.map_local(|l| l.with_minute(v))
    }
    fn with_second(&self, v: u32) -> Option<Self> {
        self.map_local(|l| l.with_second(v))
    }
    fn with_nanosecond(&self, v: u32) -> Option<Self> {
        self.map_local(|l| l.with_nanosecond(v))
    }
}

impl<Tz: TimeZone, Tz2: TimeZone> PartialEq<DateTime<Tz2>> for DateTime<Tz> {
    fn eq(&self, other: &DateTime<Tz2>) -> bool {
        self.datetime == other.datetime
    }
}
impl<Tz: TimeZone> Eq for DateTime<Tz> {}
impl<Tz: TimeZone, Tz2: TimeZone> PartialOrd<DateTime<Tz2>> for DateTime<Tz> {
    fn partial_cmp(&self, other: &DateTime<Tz2>) -> Option<Ordering> {
        self.datetime.partial_cmp(&other.datetime)
    }
}
impl<Tz: TimeZone> Ord for DateTime<Tz> {
    fn cmp(&self, other: &DateTime<Tz>) -> Ordering {
        self.datetime.cmp(&other.datetime)
    }
}
impl<Tz: TimeZone> Hash for DateTime<Tz> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.datetime.hash(state)
    }
}

impl<Tz: TimeZone> Add<TimeDelta> for DateTime<Tz> {
    type Output = DateTime<Tz>;
    fn add(self, rhs: TimeDelta) -> DateTime<Tz> {
        self.checked_add_signed(rhs).expect("`DateTime + TimeDelta` overflowed")
    }
}
impl<Tz: TimeZone> Sub<TimeDelta> for DateTime<Tz> {
    type Output = DateTime<Tz>;
    fn sub(self, rhs: TimeDelta) -> DateTime<Tz> {
        self.checked_sub_signed(rhs).expect("`DateTime - TimeDelta` overflowed")
    }
}
impl<Tz: TimeZone> AddAssign<TimeDelta> for DateTime<Tz> {
    fn add_assign(&mut self, rhs: TimeDelta) {
        *self = self.clone() + rhs;
    }
}
impl<Tz: TimeZone> SubAssign<TimeDelta> for DateTime<Tz> {
    fn sub_assign(&mut self, rhs: TimeDelta) {
        *self = self.clone() - rhs;
    }
}
impl<Tz: TimeZone> Add<std::time::Duration> for DateTime<Tz> {
    type Output = DateTime<Tz>;
    fn add(self, rhs: std::time::Duration) -> DateTime<Tz> {
        self + TimeDelta::from_std(rhs).expect("overflow converting from core::time::Duration to TimeDelta")
    }
}
impl<Tz: TimeZone> Sub<std::time::Duration> for DateTime<Tz> {
    type Output = DateTime<Tz>;
    fn sub(self, rhs: std::time::Duration) -> DateTime<Tz> {
        self - TimeDelta::from_std(rhs).expect("overflow converting from core::time::Duration to TimeDelta")
    }
}
impl<Tz: TimeZone> Sub<DateTime<Tz>> for DateTime<Tz> {
    type Output = TimeDelta;
    fn sub(self, rhs: DateTime<Tz>) -> TimeDelta {
        self.datetime.signed_duration_since(rhs.datetime)
    }
}
impl<Tz: TimeZone> Sub<&DateTime<Tz>> for DateTime<Tz> {
    type Output = TimeDelta;
    fn sub(self, rhs: &DateTime<Tz>) -> TimeDelta {
        self.datetime.signed_duration_since(rhs.datetime)
    }
}
impl<Tz: TimeZone> Add<Days> for DateTime<Tz> {
    type Output = DateTime<Tz>;
    fn add(self, d: Days) -> Self {
        self.checked_add_days(d).expect("`DateTime + Days` out of range")
    }
}
impl<Tz: TimeZone> Sub<Days> for DateTime<Tz> {
    type Output = DateTime<Tz>;
    fn sub(self, d: Days) -> Self {
        self.checked_sub_days(d).expect("`DateTime - Days` out of range")
    }
}
impl<Tz: TimeZone> Add<Months> for DateTime<Tz> {
    type Output = DateTime<Tz>;
    fn add(self, m: Months) -> Self {
        self.checked_add_months(m).expect("`DateTime + Months` out of range")
    }
}
impl<Tz: TimeZone> Sub<Months> for DateTime<Tz> {
    type Output = DateTime<Tz>;
    fn sub(self, m: Months) -> Self {
        self.checked_sub_months(m).expect("`DateTime - Months` out of range")
    }
}

impl<Tz: TimeZone> fmt::Debug for DateTime<Tz> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}{:?}", self.naive_local(), self.offset)
    }
}
impl<Tz: TimeZone> fmt::Display for DateTime<Tz>
where
    Tz::Offset: fmt::Display,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.naive_local(), self.offset)
    }
}

impl FromStr for DateTime<FixedOffset> {
    type Err = ParseError;
    fn from_str(s: &str) -> ParseResult<DateTime<FixedOffset>> {
        format::parse_rfc3339_relaxed(s)
    }
}
impl FromStr for DateTime<Utc> {
    type Err = ParseError;
    fn from_str(s: &str) -> ParseResult<DateTime<Utc>> {
        s.parse::<DateTime<FixedOffset>>().map(|d| d.with_timezone(&Utc))
    }
}
impl FromStr for DateTime<Local> {
    type Err = ParseError;
    fn from_str(s: &str) -> ParseResult<DateTime<Local>> {
        s.parse::<DateTime<FixedOffset>>().map(|d| d.with_timezone(&Local))
    }
}

impl From<SystemTime> for DateTime<Utc> {
    fn from(t: SystemTime) -> DateTime<Utc> {
        let (sec, nsec) = match t.duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
            Err(e) => {
                let d = e.duration();
                let (s, n) = (d.as_secs() as i64, d.subsec_nanos());
                if n == 0 {
                    (-s, 0)
                } else {
                    (-s - 1, 1_000_000_000 - n)
                }
            }
        };
        DateTime::from_timestamp(sec, nsec).expect("SystemTime out of range for DateTime")
    }
}
impl From<SystemTime> for DateTime<Local> {
    fn from(t: SystemTime) -> DateTime<Local> {
        DateTime::<Utc>::from(t).with_timezone(&Local)
    }
}
impl<Tz: TimeZone> From<DateTime<Tz>> for SystemTime {
    fn from(dt: DateTime<Tz>) -> SystemTime {
        let sec = dt.timestamp();
        let nsec = dt.timestamp_subsec_nanos();
        if sec < 0 {
            UNIX_EPOCH - std::time::Duration::new(sec.unsigned_abs(), 0) + std::time::Duration::new(0, nsec)
        } else {
            UNIX_EPOCH + std::time::Duration::new(sec as u64, nsec)
        }
    }
}
impl From<DateTime<Utc>> for DateTime<FixedOffset> {
    fn from(d: DateTime<Utc>) -> Self {
        d.fixed_offset()
    }
}
impl From<DateTime<Utc>> for DateTime<Local> {
    fn from(d: DateTime<Utc>) -> Self {
        d.with_timezone(&Local)
    }
}
impl From<DateTime<FixedOffset>> for DateTime<Utc> {
    fn from(d: DateTime<FixedOffset>) -> Self {
        d.to_utc()
    }
}
impl From<DateTime<Local>> for DateTime<Utc> {
    fn from(d: DateTime<Local>) -> Self {
        d.to_utc()
    }
}
impl From<DateTime<Local>> for DateTime<FixedOffset> {
    fn from(d: DateTime<Local>) -> Self {
        d.fixed_offset()
    }
}
impl From<DateTime<FixedOffset>> for DateTime<Local> {
    fn from(d: DateTime<FixedOffset>) -> Self {
        d.with_timezone(&Local)
    }
}
impl Default for DateTime<Utc> {
    fn default() -> Self {
        DateTime::UNIX_EPOCH
    }
}
impl Default for DateTime<FixedOffset> {
    fn default() -> Self {
        DateTime::UNIX_EPOCH.fixed_offset()
    }
}
impl Default for DateTime<Local> {
    fn default() -> Self {
        DateTime::UNIX_EPOCH.with_timezone(&Local)
    }
}
