//! Compares rstd-anyhow with anyhow 1.0.105 (dev-dependency, comparison only).
use anyhow::{anyhow, bail, ensure, Result};
use std::fmt;
use std::io;

#[derive(Debug)]
struct Leaf;
impl fmt::Display for Leaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("leaf failed\nsecond line")
    }
}
impl std::error::Error for Leaf {}

#[derive(Debug)]
struct Mid(Leaf);
impl fmt::Display for Mid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("mid failed")
    }
}
impl std::error::Error for Mid {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

fn all_formats_ours(e: &anyhow::Error) -> Vec<String> {
    vec![format!("{e}"), format!("{e:#}"), format!("{e:?}"), format!("{e:#?}"), e.root_cause().to_string(), e.chain().count().to_string(), e.chain().rev().map(|c| c.to_string()).collect::<Vec<_>>().join("|")]
}
fn all_formats_ref(e: &anyhow_ref::Error) -> Vec<String> {
    vec![format!("{e}"), format!("{e:#}"), format!("{e:?}"), format!("{e:#?}"), e.root_cause().to_string(), e.chain().count().to_string(), e.chain().rev().map(|c| c.to_string()).collect::<Vec<_>>().join("|")]
}

macro_rules! both {
    (|$a:ident| $build:expr) => {{
        let ours = { use anyhow as $a; let _ = stringify!($a); $build };
        let theirs = { use anyhow_ref as $a; let _ = stringify!($a); $build };
        assert_eq!(all_formats_ours(&ours), all_formats_ref(&theirs));
    }};
}

#[test]
fn display_and_debug_match() {
    both!(|a| a::Error::msg("plain"));
    both!(|a| a::Error::msg(String::from("two\nlines")));
    both!(|a| a::Error::new(Leaf));
    both!(|a| a::Error::new(Mid(Leaf)));
    both!(|a| a::Error::new(Mid(Leaf)).context("ctx one"));
    both!(|a| a::Error::new(Mid(Leaf)).context("ctx one").context(format!("ctx {}", 2)));
    both!(|a| a::Error::msg("base").context("outer\nmultiline"));
    both!(|a| a::Error::new(io::Error::new(io::ErrorKind::NotFound, "no file")).context("reading config"));
    both!(|a| { use a::Context as _; Err::<(), _>(Mid(Leaf)).context("c1").context("c2").unwrap_err() });
    both!(|a| { use a::Context as _; None::<u8>.context("missing value").unwrap_err() });
    both!(|a| { use a::Context as _; None::<u8>.with_context(|| format!("missing {}", 5)).context("outer").unwrap_err() });
    let n = 3;
    both!(|a| a::anyhow!("x = {n}"));
    both!(|a| a::anyhow!("x = {}, y = {:?}", n, "q"));
    both!(|a| a::anyhow!(Mid(Leaf)));
    both!(|a| a::anyhow!(String::from("owned message")));
    both!(|a| a::anyhow!(a::anyhow!("inner")).context("wrapped"));
    // Many causes: numbering width.
    both!(|a| {
        let mut e = a::Error::msg("root");
        for i in 0..12 {
            e = e.context(format!("level {i}"));
        }
        e
    });
}

fn ours_bail(x: i32) -> Result<i32> {
    ensure!(x >= 0);
    ensure!(x < 100, "too big: {}", x);
    if x == 7 {
        bail!("seven is not allowed");
    }
    if x == 8 {
        bail!(Mid(Leaf));
    }
    Ok(x)
}

fn ref_bail(x: i32) -> anyhow_ref::Result<i32> {
    anyhow_ref::ensure!(x >= 0);
    anyhow_ref::ensure!(x < 100, "too big: {}", x);
    if x == 7 {
        anyhow_ref::bail!("seven is not allowed");
    }
    if x == 8 {
        anyhow_ref::bail!(Mid(Leaf));
    }
    Ok(x)
}

#[test]
fn bail_and_ensure_match() {
    for x in [-1, 0, 7, 8, 50, 100] {
        let a = ours_bail(x).map_err(|e| format!("{e:?}"));
        let b = ref_bail(x).map_err(|e| format!("{e:?}"));
        assert_eq!(a, b, "{x}");
    }
}

#[test]
fn downcast_through_context() {
    let e = anyhow::Error::new(io::Error::new(io::ErrorKind::Other, "boom")).context("ctx").context(42u32);
    assert!(e.is::<io::Error>());
    assert!(e.is::<&str>());
    assert_eq!(e.downcast_ref::<u32>(), Some(&42));
    assert_eq!(e.downcast_ref::<io::Error>().unwrap().kind(), io::ErrorKind::Other);
    assert!(e.downcast_ref::<Leaf>().is_none());
    let e = e.downcast::<Leaf>().unwrap_err();
    assert_eq!(format!("{e:#}"), "42: ctx: boom");
    let io = e.downcast::<io::Error>().unwrap();
    assert_eq!(io.to_string(), "boom");

    let mut m = anyhow!(String::from("abc"));
    m.downcast_mut::<String>().unwrap().push('d');
    assert_eq!(m.to_string(), "abcd");

    // Same with the reference, for the observable pieces.
    let r = anyhow_ref::Error::new(io::Error::new(io::ErrorKind::Other, "boom")).context("ctx").context(42u32);
    assert!(r.is::<io::Error>() && r.is::<&str>());
    assert_eq!(r.downcast_ref::<u32>(), Some(&42));
}

#[test]
fn question_mark_and_boxing() {
    use anyhow::Context;
    fn parse(s: &str) -> Result<u32> {
        let n: u32 = s.parse()?;
        let _ = std::fs::read("/definitely/not/here/rstd").with_context(|| format!("reading {s}")).or_else(|_| Ok::<_, anyhow::Error>(vec![]))?;
        Ok(n)
    }
    assert_eq!(parse("5").unwrap(), 5);
    let e = parse("x").unwrap_err();
    assert_eq!(e.to_string(), "invalid digit found in string");
    let b: Box<dyn std::error::Error + Send + Sync> = e.into();
    assert_eq!(b.to_string(), "invalid digit found in string");
    let e = anyhow::Error::from_boxed(b);
    assert_eq!(e.to_string(), "invalid digit found in string");
    let main_like = || -> Result<()> { Err(anyhow!("fail"))? };
    assert!(main_like().is_err());
    assert_eq!(anyhow::Ok(3).unwrap(), 3);
}

struct NoDebug(u8);
impl PartialEq for NoDebug {
    fn eq(&self, o: &Self) -> bool {
        self.0 == o.0
    }
}

macro_rules! ensure_cases {
    ($name:ident, $m:ident) => {
        fn $name(i: usize) -> $m::Result<()> {
            let v = vec![1, 2, 3];
            let s = "has space";
            let long = "x".repeat(50);
            match i {
                0 => $m::ensure!(v.len() == 4),
                1 => $m::ensure!(v[0] != 1),
                2 => $m::ensure!(v.len() <= 2),
                3 => $m::ensure!(-1 > 0),
                4 => $m::ensure!(s == "x"),
                5 => $m::ensure!(long.len() == 1 && true),
                6 => $m::ensure!(long == "y"),
                7 => $m::ensure!(NoDebug(1) == NoDebug(2)),
                8 => $m::ensure!(v.iter().all(|x| *x < 2)),
                9 => $m::ensure!(v.len() == 4,),
                10 => $m::ensure!(v.len() == 4, "custom {}", v.len()),
                11 => $m::ensure!(Vec::<u8>::new().len() == 1),
                12 => $m::ensure!(2.5f64 < 1.0),
                _ => $m::ensure!((1, "a") == (2, "b")),
            }
            Ok(())
        }
    };
}
ensure_cases!(ours_cases, anyhow);
ensure_cases!(ref_cases, anyhow_ref);

#[test]
fn ensure_messages_match() {
    for i in 0..14 {
        let a = ours_cases(i).unwrap_err().to_string();
        let b = ref_cases(i).unwrap_err().to_string();
        if i == 11 {
            // Turbofish: we fall back to the plain message.
            assert!(a.starts_with("Condition failed: `Vec"), "{a}");
            continue;
        }
        assert_eq!(a, b, "case {i}");
    }
}
