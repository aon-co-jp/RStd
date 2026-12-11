//! Compares rstd-chrono with chrono 0.4.45 on the same inputs.

use std::fmt::Write as _;

use chrono as ours;
use chrono_ref as theirs;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn range(&mut self, lo: i64, hi: i64) -> i64 {
        lo + (self.next() % (hi - lo + 1) as u64) as i64
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[(self.next() % v.len() as u64) as usize]
    }
}

fn r<T: std::fmt::Debug>(v: T) -> String {
    format!("{v:?}")
}

/// A random instant, mostly in ordinary years, sometimes far away.
fn random_ts(rng: &mut Rng) -> (i64, u32) {
    let secs = match rng.next() % 6 {
        0 => rng.range(-62_135_596_800 * 2, 253_402_300_799 * 2), // around year 1 .. 9999 and beyond
        1 => rng.range(-2_208_988_800, 4_102_444_800),           // 1900 .. 2100
        2 => rng.range(-100_000, 100_000),
        3 => rng.range(951_782_400 - 200_000, 951_782_400 + 200_000), // around 2000-02-29
        _ => rng.range(1_600_000_000, 1_900_000_000),
    };
    let nanos = match rng.next() % 5 {
        0 => 0,
        1 => (rng.next() % 1000) as u32 * 1_000_000,
        2 => (rng.next() % 1_000_000) as u32 * 1000,
        _ => (rng.next() % 1_000_000_000) as u32,
    };
    (secs, nanos)
}

fn random_offset(rng: &mut Rng) -> i32 {
    match rng.next() % 4 {
        0 => 0,
        1 => *rng.pick(&[9 * 3600, -5 * 3600, 5 * 3600 + 1800, -(3 * 3600 + 1800), 14 * 3600, -12 * 3600]),
        2 => rng.range(-86_399, 86_399) as i32,
        _ => rng.range(-24, 24) as i32 * 900,
    }
}

const FORMATS: &[&str] = &[
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S%.f%:z",
    "%a %b %e %T %Y",
    "%A, %B %d, %Y %I:%M:%S %p",
    "%C %y %G %g %V %U %W %j %u %w %q",
    "%D %F %R %T %r %c %x %X %v",
    "%f %.f %.3f %.6f %.9f %3f %6f %9f",
    "%z %:z %::z %:::z %Z %#z",
    "%s",
    "%k %l %P %p %h",
    "%-d %-m %_d %_m %0e %-H %_H %-j %_j %-Y %_Y %0Y",
    "%n%t%%",
    "%+",
    "%Q",
    "%-",
    "%",
    "%:x",
    "%.x",
    "%3x",
    "%-a",
    "%#Y",
    "%-D",
    "plain text",
    "日付 %Y年%m月%d日",
];

#[test]
fn naive_dates_match() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for _ in 0..20_000 {
        let y = match rng.next() % 4 {
            0 => rng.range(-262_200, 262_200) as i32,
            1 => rng.range(-5, 10_005) as i32,
            _ => rng.range(1890, 2110) as i32,
        };
        let m = rng.range(0, 13) as u32;
        let d = rng.range(0, 32) as u32;
        let a = ours::NaiveDate::from_ymd_opt(y, m, d);
        let b = theirs::NaiveDate::from_ymd_opt(y, m, d);
        assert_eq!(r(a), r(b), "from_ymd_opt({y},{m},{d})");
        let o = rng.range(0, 367) as u32;
        assert_eq!(r(ours::NaiveDate::from_yo_opt(y, o)), r(theirs::NaiveDate::from_yo_opt(y, o)));
        let w = rng.range(0, 54) as u32;
        let wd = rng.range(0, 6) as u8;
        assert_eq!(
            r(ours::NaiveDate::from_isoywd_opt(y, w, ours::Weekday::try_from(wd).unwrap())),
            r(theirs::NaiveDate::from_isoywd_opt(y, w, theirs::Weekday::try_from(wd).unwrap())),
            "isoywd {y} {w} {wd}"
        );
        if let (Some(a), Some(b)) = (a, b) {
            use chrono::Datelike as _;
            use chrono_ref::Datelike as _;
            assert_eq!(a.to_string(), b.to_string());
            assert_eq!(
                (a.year(), a.month(), a.day(), a.ordinal(), a.weekday() as u8, a.num_days_from_ce()),
                (b.year(), b.month(), b.day(), b.ordinal(), b.weekday() as u8, b.num_days_from_ce())
            );
            assert_eq!(r(a.iso_week()), r(b.iso_week()));
            assert_eq!(r(a.succ_opt()), r(b.succ_opt()));
            assert_eq!(r(a.pred_opt()), r(b.pred_opt()));
            let k = rng.range(-40, 40) as u32;
            let months = k.max(0);
            assert_eq!(
                r(a.checked_add_months(ours::Months::new(months))),
                r(b.checked_add_months(theirs::Months::new(months)))
            );
            assert_eq!(
                r(a.checked_sub_months(ours::Months::new(months))),
                r(b.checked_sub_months(theirs::Months::new(months)))
            );
            for wd in [ours::Weekday::Mon, ours::Weekday::Sun] {
                let wb = theirs::Weekday::try_from(wd as u8).unwrap();
                assert_eq!(r(a.week(wd).first_day()), r(b.week(wb).first_day()));
            }
        }
    }
    assert_eq!(r(ours::NaiveDate::MIN), r(theirs::NaiveDate::MIN));
    assert_eq!(r(ours::NaiveDate::MAX), r(theirs::NaiveDate::MAX));
}

#[test]
fn formatting_matches() {
    let mut rng = Rng(0xfeed_beef_cafe_0001);
    for i in 0..6000 {
        let (secs, nanos) = random_ts(&mut rng);
        let off = random_offset(&mut rng);
        let a = ours::DateTime::from_timestamp(secs, nanos);
        let b = theirs::DateTime::from_timestamp(secs, nanos);
        assert_eq!(r(a), r(b), "from_timestamp({secs},{nanos})");
        let (Some(a), Some(b)) = (a, b) else { continue };
        let fa = ours::FixedOffset::east_opt(off).unwrap();
        let fb = theirs::FixedOffset::east_opt(off).unwrap();
        let ao = a.with_timezone(&fa);
        let bo = b.with_timezone(&fb);
        assert_eq!(a.to_string(), b.to_string());
        assert_eq!(r(a), r(b));
        assert_eq!(ao.to_string(), bo.to_string());
        assert_eq!(r(ao), r(bo));
        assert_eq!(ao.naive_local().to_string(), bo.naive_local().to_string());
        assert_eq!(r(ao.naive_local()), r(bo.naive_local()));
        assert_eq!(ao.time().to_string(), bo.time().to_string());
        assert_eq!(ao.to_rfc3339(), bo.to_rfc3339());
        let forms = [
            (ours::SecondsFormat::Secs, theirs::SecondsFormat::Secs),
            (ours::SecondsFormat::Millis, theirs::SecondsFormat::Millis),
            (ours::SecondsFormat::Micros, theirs::SecondsFormat::Micros),
            (ours::SecondsFormat::Nanos, theirs::SecondsFormat::Nanos),
            (ours::SecondsFormat::AutoSi, theirs::SecondsFormat::AutoSi),
        ];
        for (x, y) in forms {
            for z in [false, true] {
                assert_eq!(ao.to_rfc3339_opts(x, z), bo.to_rfc3339_opts(y, z));
                assert_eq!(a.to_rfc3339_opts(x, z), b.to_rfc3339_opts(y, z));
            }
        }
        use chrono::Datelike as _;
        if (0..=9999).contains(&ao.year()) {
            assert_eq!(ao.to_rfc2822(), bo.to_rfc2822());
        }
        assert_eq!(
            (ao.timestamp(), ao.timestamp_millis(), ao.timestamp_micros(), ao.timestamp_nanos_opt()),
            (bo.timestamp(), bo.timestamp_millis(), bo.timestamp_micros(), bo.timestamp_nanos_opt())
        );
        let f = FORMATS[i % FORMATS.len()];
        let mut sa = String::new();
        let mut sb = String::new();
        let ra = write!(sa, "{}", ao.format(f));
        let rb = write!(sb, "{}", bo.format(f));
        assert_eq!(ra.is_ok(), rb.is_ok(), "format {f:?} on {bo:?}");
        if ra.is_ok() {
            assert_eq!(sa, sb, "format {f:?} on {bo:?}");
        }
        // naive formats (no offset available)
        let mut sa = String::new();
        let mut sb = String::new();
        let ra = write!(sa, "{}", ao.naive_local().format(f));
        let rb = write!(sb, "{}", bo.naive_local().format(f));
        assert_eq!(ra.is_ok(), rb.is_ok(), "naive format {f:?}");
        if ra.is_ok() {
            assert_eq!(sa, sb);
        }
        let mut sa = String::new();
        let mut sb = String::new();
        let ra = write!(sa, "{}", ao.date_naive().format(f));
        let rb = write!(sb, "{}", bo.date_naive().format(f));
        assert_eq!(ra.is_ok(), rb.is_ok(), "date format {f:?}");
        if ra.is_ok() {
            assert_eq!(sa, sb);
        }
    }
}

fn mutate(rng: &mut Rng, s: &str) -> String {
    let mut c: Vec<char> = s.chars().collect();
    let n = rng.next() % 3;
    for _ in 0..=n {
        if c.is_empty() {
            break;
        }
        let i = (rng.next() % c.len() as u64) as usize;
        let ch = *rng.pick(&['0', '9', '5', ' ', ':', '-', 'T', 'Z', '+', '.', 'a', 'x', '6', '3', '1', '\u{2212}']);
        match rng.next() % 4 {
            0 => {
                c.remove(i);
            }
            1 => c[i] = ch,
            2 => c.insert(i, ch),
            _ => {
                c.truncate(i);
            }
        }
    }
    c.into_iter().collect()
}

#[test]
fn rfc_parsers_match() {
    let mut rng = Rng(0x0bad_f00d_dead_beef);
    let fixed = [
        "2024-02-29T23:59:60.5+09:00",
        "2024-02-30T00:00:00Z",
        "2024-01-01 00:00:00z",
        "2024-01-01t00:00:00.1234567891234+00:00",
        "2024-01-01T00:00:00+24:00",
        "2024-01-01T00:00:00+23:59",
        "2024-01-01T00:00:00\u{2212}05:00",
        "2024-01-01T00:00:00 UTC",
        "2024-1-1 1:2:3+0900",
        "+12345-01-01T00:00:00Z",
        "-0001-12-31 23:59:59 -00:30",
        "Tue, 1 Jul 2003 10:52:37 +0200",
        "Fri, 31 Dec 99 23:59:59 GMT",
        "Wed, 01 Jan 2020 00:00:00 EST (comment (nested) \\) )",
        "Mon, 01 Jan 2020 00:00:00 +0000",
        "1 Jan 112 00:00 PDT",
        "  01 Jan 2020 00:00:60 z",
    ];
    let mut inputs: Vec<String> = fixed.iter().map(|s| s.to_string()).collect();
    for _ in 0..4000 {
        let (secs, nanos) = random_ts(&mut rng);
        let off = random_offset(&mut rng) / 60 * 60;
        let Some(b) = theirs::DateTime::from_timestamp(secs, nanos) else { continue };
        let bo = b.with_timezone(&theirs::FixedOffset::east_opt(off).unwrap());
        let base = match rng.next() % 4 {
            0 => bo.to_rfc3339(),
            1 => bo.to_string(),
            2 => {
                use chrono_ref::Datelike as _;
                if (0..=9999).contains(&bo.year()) {
                    bo.to_rfc2822()
                } else {
                    bo.to_rfc3339()
                }
            }
            _ => format!("{bo:?}"),
        };
        inputs.push(base.clone());
        for _ in 0..3 {
            inputs.push(mutate(&mut rng, &base));
        }
    }
    for s in &inputs {
        assert_eq!(
            r(ours::DateTime::parse_from_rfc3339(s)),
            r(theirs::DateTime::parse_from_rfc3339(s)),
            "rfc3339 {s:?}"
        );
        assert_eq!(
            r(ours::DateTime::parse_from_rfc2822(s)),
            r(theirs::DateTime::parse_from_rfc2822(s)),
            "rfc2822 {s:?}"
        );
        assert_eq!(
            r(s.parse::<ours::DateTime<ours::FixedOffset>>()),
            r(s.parse::<theirs::DateTime<theirs::FixedOffset>>()),
            "FromStr {s:?}"
        );
        assert_eq!(
            r(s.parse::<ours::DateTime<ours::Utc>>()),
            r(s.parse::<theirs::DateTime<theirs::Utc>>()),
            "FromStr Utc {s:?}"
        );
    }
}

#[test]
fn strftime_parsing_matches() {
    let mut rng = Rng(0x5eed_5eed_5eed_5eed);
    let fmts = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%.3f %z",
        "%d/%m/%Y %I:%M %p",
        "%a %b %e %T %Y",
        "%A, %B %d, %Y %H:%M",
        "%Y%m%d%H%M%S",
        "%s",
        "%y-%j %H:%M",
        "%G-W%V-%u %H:%M:%S",
        "%Y %U %w %H:%M",
        "%C%y-%m-%d %R %#z",
        "%F %T%.6f",
        "%+",
        "%Y-%m-%d",
        "%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S %Z",
        "%Q %Y",
    ];
    for _ in 0..3000 {
        let (secs, nanos) = random_ts(&mut rng);
        let off = random_offset(&mut rng) / 60 * 60;
        let Some(b) = theirs::DateTime::from_timestamp(secs, nanos) else { continue };
        let bo = b.with_timezone(&theirs::FixedOffset::east_opt(off).unwrap());
        let f = *rng.pick(&fmts);
        let mut base = String::new();
        if write!(base, "{}", bo.format(f)).is_err() {
            base = "2024-01-01 00:00:00".into();
        }
        let mut cands = vec![base.clone()];
        for _ in 0..3 {
            cands.push(mutate(&mut rng, &base));
        }
        for s in &cands {
            assert_eq!(
                r(ours::NaiveDateTime::parse_from_str(s, f)),
                r(theirs::NaiveDateTime::parse_from_str(s, f)),
                "NaiveDateTime {s:?} {f:?}"
            );
            assert_eq!(
                r(ours::NaiveDate::parse_from_str(s, f)),
                r(theirs::NaiveDate::parse_from_str(s, f)),
                "NaiveDate {s:?} {f:?}"
            );
            assert_eq!(
                r(ours::NaiveTime::parse_from_str(s, f)),
                r(theirs::NaiveTime::parse_from_str(s, f)),
                "NaiveTime {s:?} {f:?}"
            );
            assert_eq!(
                r(ours::DateTime::parse_from_str(s, f)),
                r(theirs::DateTime::parse_from_str(s, f)),
                "DateTime {s:?} {f:?}"
            );
            assert_eq!(r(s.parse::<ours::NaiveDateTime>()), r(s.parse::<theirs::NaiveDateTime>()), "{s:?}");
            assert_eq!(r(s.parse::<ours::NaiveDate>()), r(s.parse::<theirs::NaiveDate>()), "{s:?}");
            assert_eq!(r(s.parse::<ours::NaiveTime>()), r(s.parse::<theirs::NaiveTime>()), "{s:?}");
        }
    }
}

#[test]
fn time_delta_matches() {
    let mut rng = Rng(0xdead_0000_1111_2222);
    for _ in 0..20_000 {
        let v = match rng.next() % 3 {
            0 => rng.next() as i64,
            1 => rng.range(-10_000_000_000, 10_000_000_000),
            _ => rng.range(-1000, 1000),
        };
        let pairs: Vec<(Option<ours::TimeDelta>, Option<theirs::TimeDelta>)> = vec![
            (ours::TimeDelta::try_seconds(v), theirs::TimeDelta::try_seconds(v)),
            (ours::TimeDelta::try_milliseconds(v), theirs::TimeDelta::try_milliseconds(v)),
            (ours::TimeDelta::try_minutes(v), theirs::TimeDelta::try_minutes(v)),
            (ours::TimeDelta::try_days(v), theirs::TimeDelta::try_days(v)),
            (ours::TimeDelta::try_weeks(v), theirs::TimeDelta::try_weeks(v)),
            (Some(ours::TimeDelta::nanoseconds(v)), Some(theirs::TimeDelta::nanoseconds(v))),
            (Some(ours::TimeDelta::microseconds(v)), Some(theirs::TimeDelta::microseconds(v))),
            (ours::TimeDelta::new(v, (v as u32) % 1_100_000_000), theirs::TimeDelta::new(v, (v as u32) % 1_100_000_000)),
        ];
        let mut prev: Option<(ours::TimeDelta, theirs::TimeDelta)> = None;
        for (a, b) in pairs {
            assert_eq!(a.is_some(), b.is_some(), "{v}");
            let (Some(a), Some(b)) = (a, b) else { continue };
            assert_eq!(a.to_string(), b.to_string());
            assert_eq!(
                (a.num_weeks(), a.num_days(), a.num_hours(), a.num_minutes(), a.num_seconds(), a.num_milliseconds()),
                (b.num_weeks(), b.num_days(), b.num_hours(), b.num_minutes(), b.num_seconds(), b.num_milliseconds())
            );
            assert_eq!((a.num_microseconds(), a.num_nanoseconds()), (b.num_microseconds(), b.num_nanoseconds()));
            assert_eq!((a.subsec_nanos(), a.subsec_millis()), (b.subsec_nanos(), b.subsec_millis()));
            assert_eq!(r(a.to_std().ok()), r(b.to_std().ok()));
            assert_eq!((-a).to_string(), (-b).to_string());
            assert_eq!(a.abs().to_string(), b.abs().to_string());
            let k = rng.range(-5, 5) as i32;
            assert_eq!(r(a.checked_mul(k).map(|x| x.to_string())), r(b.checked_mul(k).map(|x| x.to_string())));
            assert_eq!(r(a.checked_div(k).map(|x| x.to_string())), r(b.checked_div(k).map(|x| x.to_string())));
            if let Some((pa, pb)) = prev {
                assert_eq!(
                    r(a.checked_add(&pa).map(|x| x.to_string())),
                    r(b.checked_add(&pb).map(|x| x.to_string()))
                );
                assert_eq!(
                    r(a.checked_sub(&pa).map(|x| x.to_string())),
                    r(b.checked_sub(&pb).map(|x| x.to_string()))
                );
                assert_eq!(a.cmp(&pa), b.cmp(&pb));
            }
            prev = Some((a, b));
        }
    }
    assert_eq!(ours::TimeDelta::MAX.to_string(), theirs::TimeDelta::MAX.to_string());
    assert_eq!(ours::TimeDelta::MIN.to_string(), theirs::TimeDelta::MIN.to_string());
    assert_eq!(ours::TimeDelta::zero().to_string(), theirs::TimeDelta::zero().to_string());
}

#[test]
fn arithmetic_matches() {
    let mut rng = Rng(0x7777_8888_9999_aaaa);
    for _ in 0..20_000 {
        let (secs, nanos) = random_ts(&mut rng);
        let off = random_offset(&mut rng);
        let (Some(a), Some(b)) = (ours::DateTime::from_timestamp(secs, nanos), theirs::DateTime::from_timestamp(secs, nanos)) else {
            continue;
        };
        let a = a.with_timezone(&ours::FixedOffset::east_opt(off).unwrap());
        let b = b.with_timezone(&theirs::FixedOffset::east_opt(off).unwrap());
        let d = rng.range(-10_000_000_000, 10_000_000_000);
        let n = rng.range(-999_999_999, 999_999_999);
        let da = ours::TimeDelta::seconds(d) + ours::TimeDelta::nanoseconds(n);
        let db = theirs::TimeDelta::seconds(d) + theirs::TimeDelta::nanoseconds(n);
        assert_eq!(r(a.checked_add_signed(da)), r(b.checked_add_signed(db)));
        assert_eq!(r(a.checked_sub_signed(da)), r(b.checked_sub_signed(db)));
        let m = rng.range(0, 500) as u32;
        assert_eq!(r(a.checked_add_months(ours::Months::new(m))), r(b.checked_add_months(theirs::Months::new(m))));
        assert_eq!(r(a.checked_sub_days(ours::Days::new(m as u64))), r(b.checked_sub_days(theirs::Days::new(m as u64))));
        let (s2, n2) = random_ts(&mut rng);
        if let (Some(a2), Some(b2)) = (ours::DateTime::from_timestamp(s2, n2), theirs::DateTime::from_timestamp(s2, n2)) {
            assert_eq!(a.signed_duration_since(a2).to_string(), b.signed_duration_since(b2).to_string());
            assert_eq!(a.partial_cmp(&a2), b.partial_cmp(&b2));
        }
        let ms = rng.next() as i64 >> rng.range(0, 40);
        assert_eq!(r(ours::DateTime::from_timestamp_millis(ms)), r(theirs::DateTime::from_timestamp_millis(ms)));
        assert_eq!(r(ours::DateTime::from_timestamp_micros(ms)), r(theirs::DateTime::from_timestamp_micros(ms)));
        assert_eq!(r(ours::DateTime::from_timestamp_nanos(ms)), r(theirs::DateTime::from_timestamp_nanos(ms)));
        use chrono::TimeZone as _;
        use chrono_ref::TimeZone as _;
        let (y, mo, dd, h, mi, se) = (
            rng.range(1890, 2110) as i32,
            rng.range(0, 13) as u32,
            rng.range(0, 32) as u32,
            rng.range(0, 24) as u32,
            rng.range(0, 60) as u32,
            rng.range(0, 60) as u32,
        );
        assert_eq!(
            r(ours::Utc.with_ymd_and_hms(y, mo, dd, h, mi, se)),
            r(theirs::Utc.with_ymd_and_hms(y, mo, dd, h, mi, se))
        );
        let fa = ours::FixedOffset::east_opt(off).unwrap();
        let fb = theirs::FixedOffset::east_opt(off).unwrap();
        assert_eq!(r(fa.with_ymd_and_hms(y, mo, dd, h, mi, se)), r(fb.with_ymd_and_hms(y, mo, dd, h, mi, se)));
        assert_eq!(r(fa.timestamp_opt(secs, nanos)), r(fb.timestamp_opt(secs, nanos)));
    }
}

#[test]
fn local_time_matches_os() {
    use chrono::TimeZone as _;
    use chrono_ref::TimeZone as _;
    let mut rng = Rng(0x1010_2020_3030_4040);
    for _ in 0..20_000 {
        let secs = rng.range(-2_208_988_800, 4_102_444_800);
        let a = ours::Local.timestamp_opt(secs, 0);
        let b = theirs::Local.timestamp_opt(secs, 0);
        assert_eq!(r(a), r(b), "utc {secs}");
        let na = ours::DateTime::from_timestamp(secs, 0).unwrap().naive_utc();
        let nb = theirs::DateTime::from_timestamp(secs, 0).unwrap().naive_utc();
        assert_eq!(r(ours::Local.from_local_datetime(&na)), r(theirs::Local.from_local_datetime(&nb)), "local {na:?}");
    }
    let a = ours::Local::now();
    let b = theirs::Local::now();
    assert_eq!(r(a.offset()), r(b.offset()));
}
