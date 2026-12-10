//! Compares rstd-thiserror with thiserror 2.0.21 (test-only crate, comparison
//! only): the same type definitions are derived by both and their Display,
//! source chains and From conversions are checked to agree.
use std::error::Error as _;
use std::io;
use std::path::PathBuf;

mod m_ours {
    use ::ours::Error;
    include!("common/defs.rs");
}
mod m_theirs {
    use ::thiserror::Error;
    include!("common/defs.rs");
}

fn chain(e: &dyn std::error::Error) -> Vec<String> {
    let mut v = vec![e.to_string()];
    let mut cur = e.source();
    while let Some(s) = cur {
        v.push(s.to_string());
        cur = s.source();
    }
    v
}

macro_rules! same {
    ($e:expr) => {{
        let a = { use m_ours::*; let _x: Basic; $e };
        let b = { use m_theirs::*; let _x: Basic; $e };
        assert_eq!(chain(&a), chain(&b));
    }};
}

#[test]
fn display_and_source_match() {
    same!(Basic::Eof(3));
    same!(Basic::Char(7, 'x'));
    same!(Basic::Named { name: "n".into(), count: 42 });
    same!(Basic::Unit);
    same!(Basic::from(io::Error::new(io::ErrorKind::Other, "disk")));
    same!(Basic::WithSource { source: io::Error::new(io::ErrorKind::Other, "s"), extra: 1 });
    same!(Basic::Marked { msg: "m".into(), cause: io::Error::new(io::ErrorKind::Other, "c") });
    same!(Basic::Opt { cause: None });
    same!(Basic::Opt { cause: Some(io::Error::new(io::ErrorKind::Other, "o")) });
    same!(Basic::Boxed("boxed inner".into()));
    same!(Basic::Paths(PathBuf::from("a/b.txt"), PathBuf::from("c d")));
    same!(Basic::File { path: PathBuf::from("/tmp/x") });
    same!(Basic::Args(vec![9, 8, 7]));
    same!(Basic::Args(vec![]));
    same!(Basic::from(std::fmt::Error));
    same!(Plain { code: -1, msg: "bad".into() });
    same!(Tup(vec![1, 2]));
    same!(Wrapper::from(Basic::Marked { msg: "w".into(), cause: io::Error::new(io::ErrorKind::Other, "inner") }));
    same!(Wrapper(Basic::Unit));
    same!(Generic::<u32>::Value(5));
    same!(Generic::<String>::Nested(Plain { code: 2, msg: "p".into() }));
}

#[test]
fn question_mark_uses_from() {
    fn f() -> Result<(), m_ours::Basic> {
        Err(io::Error::new(io::ErrorKind::NotFound, "nf"))?;
        Ok(())
    }
    let e = f().unwrap_err();
    assert_eq!(e.to_string(), "io: nf");
    assert!(e.source().is_some());
    fn g() -> Result<(), m_ours::Wrapper> {
        Err(m_ours::Basic::Unit)?;
        Ok(())
    }
    assert_eq!(g().unwrap_err().to_string(), "unit variant");
}
