    use std::io;
    use std::path::PathBuf;

    #[derive(Debug, Error)]
    pub enum Basic {
        #[error("unexpected end of input at byte {0}")]
        Eof(usize),
        #[error("unexpected character '{1}' at byte {0}")]
        Char(usize, char),
        #[error("named {name} and {count:>5} / {count:?} {{literal}}")]
        Named { name: String, count: u32 },
        #[error("unit variant")]
        Unit,
        #[error("io: {0}")]
        Io(#[from] io::Error),
        #[error("with source field")]
        WithSource { source: io::Error, extra: u8 },
        #[error("marked source {msg}")]
        Marked { msg: String, #[source] cause: io::Error },
        #[error("optional source")]
        Opt { #[source] cause: Option<io::Error> },
        #[error("boxed")]
        Boxed(#[source] Box<dyn std::error::Error + Send + Sync>),
        #[error("path {0} and {path}", path = .1.display())]
        Paths(PathBuf, PathBuf),
        #[error("file {path}")]
        File { path: PathBuf },
        #[error("len {} first {:?}", .0.len(), .0.first())]
        Args(Vec<u8>),
        #[error(transparent)]
        Other(#[from] std::fmt::Error),
    }

    #[derive(Debug, Error)]
    #[error("struct error {code}: {msg}")]
    pub struct Plain {
        pub code: i32,
        pub msg: String,
    }

    #[derive(Debug, Error)]
    #[error("tuple struct {0:?}")]
    pub struct Tup(pub Vec<u8>);

    #[derive(Debug, Error)]
    #[error(transparent)]
    pub struct Wrapper(#[from] pub Basic);

    #[derive(Debug, Error)]
    pub enum Generic<T: std::fmt::Debug + std::fmt::Display> {
        #[error("value {0}")]
        Value(T),
        #[error("nested")]
        Nested(#[source] Plain),
    }
