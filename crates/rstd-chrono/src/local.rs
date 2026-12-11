//! The system's local time zone, read from the OS on every call.
//!
//! Windows: `GetTimeZoneInformationForYear` (kernel32). Unix: the `TZ`
//! variable, else `/etc/localtime`, as a TZif file (RFC 8536) whose POSIX TZ
//! footer covers times after the last transition.

use crate::{DateTime, FixedOffset, MappedLocalTime, NaiveDate, NaiveDateTime, TimeZone, Utc};

/// The local time zone of the machine.
#[derive(Copy, Clone, Debug)]
pub struct Local;

impl Local {
    pub fn now() -> DateTime<Local> {
        Utc::now().with_timezone(&Local)
    }
    #[deprecated(note = "use `Local::now().date_naive()` instead")]
    pub fn today() -> NaiveDate {
        Local::now().date_naive()
    }
}

impl TimeZone for Local {
    type Offset = FixedOffset;
    fn from_offset(_: &FixedOffset) -> Local {
        Local
    }
    fn offset_from_utc_datetime(&self, utc: &NaiveDateTime) -> FixedOffset {
        let secs = os::offset_at_utc(utc).unwrap_or(0);
        FixedOffset::east_opt(secs).unwrap_or(FixedOffset::east_opt(0).unwrap())
    }
    fn offset_from_local_datetime(&self, local: &NaiveDateTime) -> MappedLocalTime<FixedOffset> {
        // An offset `o` fits when the UTC instant `local - o` really has offset `o`.
        // Candidates are the offsets in force a little before and after.
        let mut cands: Vec<i32> = Vec::new();
        for shift in [-2 * 86_400i64, 0, 2 * 86_400] {
            let probe = match local.checked_add_signed(crate::TimeDelta::seconds(shift)) {
                Some(p) => p,
                None => continue,
            };
            if let Some(o) = os::offset_at_utc(&probe) {
                if !cands.contains(&o) {
                    cands.push(o);
                }
            }
        }
        let mut fits: Vec<(NaiveDateTime, i32)> = Vec::new();
        for o in cands {
            if let Some(utc) = local.add_offset_secs(-o) {
                if os::offset_at_utc(&utc) == Some(o) {
                    fits.push((utc, o));
                }
            }
        }
        fits.sort();
        // chrono lists the smaller offset first on Unix and the earlier instant first on Windows.
        #[cfg(not(windows))]
        fits.sort_by_key(|f| f.1);
        let fo = |o: i32| FixedOffset::east_opt(o).unwrap();
        match fits.len() {
            0 => MappedLocalTime::None,
            1 => MappedLocalTime::Single(fo(fits[0].1)),
            _ => MappedLocalTime::Ambiguous(fo(fits[0].1), fo(fits[fits.len() - 1].1)),
        }
    }
}

#[cfg(windows)]
mod os {
    use crate::{Datelike, NaiveDate, NaiveDateTime, NaiveTime, Weekday};

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }

    #[repr(C)]
    struct TimeZoneInformation {
        bias: i32,
        standard_name: [u16; 32],
        standard_date: SystemTime,
        standard_bias: i32,
        daylight_name: [u16; 32],
        daylight_date: SystemTime,
        daylight_bias: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetTimeZoneInformationForYear(
            year: u16,
            dtzi: *const core::ffi::c_void,
            tzi: *mut TimeZoneInformation,
        ) -> i32;
    }

    struct Rules {
        std_off: i32,
        dst_off: i32,
        std_start: Option<NaiveDateTime>, // local wall time when standard time begins
        dst_start: Option<NaiveDateTime>, // local wall time when daylight time begins
    }

    fn transition(st: &SystemTime, year: i32) -> Option<Option<NaiveDateTime>> {
        if st.year == 0 && st.month == 0 {
            return Some(None);
        }
        let time = NaiveTime::from_hms_milli_opt(st.hour as u32, st.minute as u32, st.second as u32, st.milliseconds as u32)?;
        if st.year != 0 {
            return Some(Some(NaiveDate::from_ymd_opt(st.year as i32, st.month as u32, st.day as u32)?.and_time(time)));
        }
        let wd = match st.day_of_week {
            0 => Weekday::Sun,
            1..=6 => Weekday::from_monday0(st.day_of_week as u32 - 1),
            _ => return None,
        };
        if !(1..=5).contains(&st.day) {
            return None;
        }
        // day 5 means "the last such weekday of the month"
        let date = NaiveDate::from_weekday_of_month_opt(year, st.month as u32, wd, st.day as u8)
            .or_else(|| NaiveDate::from_weekday_of_month_opt(year, st.month as u32, wd, 4))?;
        Some(Some(date.and_time(time)))
    }

    fn rules(year: i32) -> Option<Rules> {
        let y = year.clamp(1601, 30827) as u16;
        let mut tzi = std::mem::MaybeUninit::<TimeZoneInformation>::uninit();
        // SAFETY: the out pointer is valid for one TIME_ZONE_INFORMATION and the
        // dynamic-zone pointer may be null (current zone).
        let ok = unsafe { GetTimeZoneInformationForYear(y, std::ptr::null(), tzi.as_mut_ptr()) };
        if ok == 0 {
            return None;
        }
        // SAFETY: the call succeeded, so the structure is initialised.
        let tzi = unsafe { tzi.assume_init() };
        let std_off = -(tzi.bias.checked_add(tzi.standard_bias)?.checked_mul(60)?);
        let dst_off = -(tzi.bias.checked_add(tzi.daylight_bias)?.checked_mul(60)?);
        if std_off.abs() >= 86_400 || dst_off.abs() >= 86_400 {
            return None;
        }
        Some(Rules {
            std_off,
            dst_off,
            std_start: transition(&tzi.standard_date, year)?,
            dst_start: transition(&tzi.daylight_date, year)?,
        })
    }

    pub(super) fn offset_at_utc(utc: &NaiveDateTime) -> Option<i32> {
        let r = rules(utc.year())?;
        let to_utc = |local: NaiveDateTime, off: i32| local.add_offset_secs(-off);
        Some(match (r.std_start, r.dst_start) {
            (Some(s), Some(d)) => {
                let s_utc = to_utc(s, r.dst_off)?;
                let d_utc = to_utc(d, r.std_off)?;
                if d_utc < s_utc {
                    if *utc >= d_utc && *utc < s_utc {
                        r.dst_off
                    } else {
                        r.std_off
                    }
                } else if *utc >= s_utc && *utc < d_utc {
                    r.std_off
                } else {
                    r.dst_off
                }
            }
            (Some(s), None) => {
                if *utc < to_utc(s, r.dst_off)? {
                    r.dst_off
                } else {
                    r.std_off
                }
            }
            (None, Some(d)) => {
                if *utc < to_utc(d, r.std_off)? {
                    r.std_off
                } else {
                    r.dst_off
                }
            }
            (None, None) => r.std_off,
        })
    }
}

#[cfg(unix)]
mod os {
    use crate::{days_from_civil, is_leap, NaiveDateTime};

    pub(super) fn offset_at_utc(utc: &NaiveDateTime) -> Option<i32> {
        let tz = load()?;
        Some(tz.offset_at(utc.utc_timestamp()))
    }

    struct Zone {
        transitions: Vec<(i64, usize)>,
        types: Vec<(i32, bool)>,
        footer: Option<Posix>,
    }

    impl Zone {
        fn offset_at(&self, t: i64) -> i32 {
            if self.transitions.is_empty() {
                if let Some(p) = &self.footer {
                    return p.offset_at(t);
                }
                return self.types.first().map_or(0, |x| x.0);
            }
            if t < self.transitions[0].0 {
                return self.types.first().map_or(0, |x| x.0);
            }
            let last = self.transitions.last().unwrap();
            if t >= last.0 {
                if let Some(p) = &self.footer {
                    return p.offset_at(t);
                }
                return self.types[last.1].0;
            }
            let i = match self.transitions.binary_search_by(|x| x.0.cmp(&t)) {
                Ok(i) => i,
                Err(i) => i - 1,
            };
            self.types[self.transitions[i].1].0
        }
    }

    fn load() -> Option<Zone> {
        let tz = std::env::var("TZ").ok();
        match tz.as_deref() {
            None | Some("") => parse_tzif(&std::fs::read("/etc/localtime").ok()?),
            Some(v) => {
                let name = v.strip_prefix(':').unwrap_or(v);
                let data = if name.starts_with('/') {
                    std::fs::read(name).ok()
                } else if !name.contains("..") {
                    ["/usr/share/zoneinfo", "/usr/lib/zoneinfo", "/usr/share/lib/zoneinfo"]
                        .iter()
                        .find_map(|d| std::fs::read(format!("{d}/{name}")).ok())
                } else {
                    None
                };
                match data {
                    Some(d) => parse_tzif(&d),
                    None => {
                        let p = Posix::parse(name)?;
                        Some(Zone { transitions: Vec::new(), types: vec![(p.std_off, false)], footer: Some(p) })
                    }
                }
            }
        }
    }

    fn be32(b: &[u8], i: usize) -> Option<i64> {
        Some(i32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?) as i64)
    }
    fn be64(b: &[u8], i: usize) -> Option<i64> {
        Some(i64::from_be_bytes(b.get(i..i + 8)?.try_into().ok()?))
    }

    fn parse_tzif(b: &[u8]) -> Option<Zone> {
        if b.get(..4)? != b"TZif" {
            return None;
        }
        let version = *b.get(4)?;
        let counts = |at: usize| -> Option<[usize; 6]> {
            let mut c = [0usize; 6];
            for (k, slot) in c.iter_mut().enumerate() {
                *slot = be32(b, at + 20 + 4 * k)? as u32 as usize;
            }
            Some(c)
        };
        let [isut, isstd, leap, timecnt, typecnt, charcnt] = counts(0)?;
        let v1_len = timecnt * 5 + typecnt * 6 + charcnt + leap * 8 + isstd + isut;
        let (base, tsize, c) = if version >= b'2' {
            let at = 44 + v1_len;
            (at, 8usize, counts(at)?)
        } else {
            (0, 4usize, [isut, isstd, leap, timecnt, typecnt, charcnt])
        };
        let [isut, isstd, leap, timecnt, typecnt, charcnt] = c;
        let mut p = base + 44;
        let mut times = Vec::with_capacity(timecnt);
        for k in 0..timecnt {
            times.push(if tsize == 8 { be64(b, p + 8 * k)? } else { be32(b, p + 4 * k)? });
        }
        p += timecnt * tsize;
        let idx: Vec<usize> = b.get(p..p + timecnt)?.iter().map(|&x| x as usize).collect();
        p += timecnt;
        let mut types = Vec::with_capacity(typecnt);
        for k in 0..typecnt {
            let off = be32(b, p + 6 * k)? as i32;
            let dst = *b.get(p + 6 * k + 4)? != 0;
            types.push((off, dst));
        }
        if types.is_empty() || idx.iter().any(|&i| i >= types.len()) {
            return None;
        }
        p += typecnt * 6 + charcnt + leap * (tsize + 4) + isstd + isut;
        let footer = if version >= b'2' {
            let rest = b.get(p..)?;
            let s = std::str::from_utf8(rest).ok()?;
            let s = s.trim_start_matches('\n');
            let line = s.split('\n').next().unwrap_or("");
            if line.is_empty() {
                None
            } else {
                Posix::parse(line)
            }
        } else {
            None
        };
        Some(Zone { transitions: times.into_iter().zip(idx).collect(), types, footer })
    }

    #[derive(Clone, Copy)]
    enum Day {
        Julian1(u32),       // Jn, 1..=365, Feb 29 never counted
        Julian0(u32),       // n, 0..=365
        Mwd(u32, u32, u32), // month, week 1..=5, weekday 0 = Sunday
    }

    struct Posix {
        std_off: i32, // seconds east of UTC
        dst: Option<(i32, Day, i32, Day, i32)>, // dst offset, start day, start time, end day, end time
    }

    impl Posix {
        fn parse(s: &str) -> Option<Posix> {
            let mut r = s;
            r = skip_name(r)?;
            let (rest, std_west) = parse_time(r, true)?;
            r = rest;
            let std_off = -std_west;
            if r.is_empty() {
                return Some(Posix { std_off, dst: None });
            }
            r = skip_name(r)?;
            let mut dst_off = std_off + 3600;
            if !r.is_empty() && !r.starts_with(',') {
                let (rest, w) = parse_time(r, true)?;
                dst_off = -w;
                r = rest;
            }
            let (start, st, end, et) = if r.is_empty() {
                (Day::Mwd(3, 2, 0), 7200, Day::Mwd(11, 1, 0), 7200)
            } else {
                let r1 = r.strip_prefix(',')?;
                let (r2, start, st) = parse_rule(r1)?;
                let r3 = r2.strip_prefix(',')?;
                let (r4, end, et) = parse_rule(r3)?;
                if !r4.is_empty() {
                    return None;
                }
                (start, st, end, et)
            };
            Some(Posix { std_off, dst: Some((dst_off, start, st, end, et)) })
        }

        fn offset_at(&self, t: i64) -> i32 {
            let Some((dst_off, start, st, end, et)) = self.dst else {
                return self.std_off;
            };
            let year = crate::civil_from_days((t + self.std_off as i64).div_euclid(86_400)).0;
            let start_utc = day_of(year, start) * 86_400 + st as i64 - self.std_off as i64;
            let end_utc = day_of(year, end) * 86_400 + et as i64 - dst_off as i64;
            let in_dst = if start_utc < end_utc {
                t >= start_utc && t < end_utc
            } else {
                !(t >= end_utc && t < start_utc)
            };
            if in_dst {
                dst_off
            } else {
                self.std_off
            }
        }
    }

    fn day_of(year: i64, d: Day) -> i64 {
        let jan1 = days_from_civil(year, 1, 1);
        match d {
            Day::Julian1(n) => {
                let mut n = n as i64 - 1;
                if is_leap(year) && n >= 59 {
                    n += 1;
                }
                jan1 + n
            }
            Day::Julian0(n) => jan1 + n as i64,
            Day::Mwd(m, w, wd) => {
                let first = days_from_civil(year, m, 1);
                let first_wd = (first + 4).rem_euclid(7); // 0 = Sunday
                let mut day = first + (wd as i64 - first_wd).rem_euclid(7) + (w as i64 - 1) * 7;
                let dim = crate::days_in_month(year, m) as i64;
                while day >= first + dim {
                    day -= 7;
                }
                day
            }
        }
    }

    fn skip_name(s: &str) -> Option<&str> {
        if let Some(r) = s.strip_prefix('<') {
            let end = r.find('>')?;
            return Some(&r[end + 1..]);
        }
        let end = s.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(s.len());
        if end < 3 {
            return None;
        }
        Some(&s[end..])
    }

    /// `[+-]hh[:mm[:ss]]`; returns seconds (sign as written).
    fn parse_time(s: &str, signed: bool) -> Option<(&str, i32)> {
        let (neg, mut r) = match s.as_bytes().first() {
            Some(b'-') if signed => (true, &s[1..]),
            Some(b'+') if signed => (false, &s[1..]),
            _ => (false, s),
        };
        let mut total = 0i32;
        for (k, mult) in [3600, 60, 1].iter().enumerate() {
            if k > 0 {
                match r.strip_prefix(':') {
                    Some(x) => r = x,
                    None => break,
                }
            }
            let end = r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len());
            if end == 0 || end > 3 {
                return None;
            }
            total += r[..end].parse::<i32>().ok()? * mult;
            r = &r[end..];
        }
        Some((r, if neg { -total } else { total }))
    }

    fn parse_rule(s: &str) -> Option<(&str, Day, i32)> {
        let (mut r, day) = if let Some(x) = s.strip_prefix('J') {
            let end = x.find(|c: char| !c.is_ascii_digit()).unwrap_or(x.len());
            let n: u32 = x[..end].parse().ok()?;
            if !(1..=365).contains(&n) {
                return None;
            }
            (&x[end..], Day::Julian1(n))
        } else if let Some(x) = s.strip_prefix('M') {
            let mut parts = [0u32; 3];
            let mut rest = x;
            for (k, part) in parts.iter_mut().enumerate() {
                if k > 0 {
                    rest = rest.strip_prefix('.')?;
                }
                let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
                *part = rest[..end].parse().ok()?;
                rest = &rest[end..];
            }
            if !(1..=12).contains(&parts[0]) || !(1..=5).contains(&parts[1]) || parts[2] > 6 {
                return None;
            }
            (rest, Day::Mwd(parts[0], parts[1], parts[2]))
        } else {
            let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
            let n: u32 = s[..end].parse().ok()?;
            if n > 365 {
                return None;
            }
            (&s[end..], Day::Julian0(n))
        };
        let mut time = 7200;
        if let Some(x) = r.strip_prefix('/') {
            let (rest, t) = parse_time(x, true)?;
            time = t;
            r = rest;
        }
        Some((r, day, time))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn posix_rules() {
            let p = Posix::parse("EST5EDT,M3.2.0,M11.1.0").unwrap();
            // 2024-07-01T00:00Z is daylight time (-4h), 2024-01-01 is standard (-5h).
            assert_eq!(p.offset_at(1_719_792_000), -4 * 3600);
            assert_eq!(p.offset_at(1_704_067_200), -5 * 3600);
            let p = Posix::parse("<+1030>-10:30<+11>-11,M10.1.0,M4.1.0").unwrap();
            assert_eq!(p.offset_at(1_704_067_200), 11 * 3600);
            assert_eq!(p.offset_at(1_719_792_000), 10 * 3600 + 1800);
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod os {
    pub(super) fn offset_at_utc(_: &crate::NaiveDateTime) -> Option<i32> {
        Some(0)
    }
}
