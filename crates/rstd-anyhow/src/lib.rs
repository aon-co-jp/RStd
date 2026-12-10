//! `anyhow` 1.x-compatible error handling with no dependencies.
//!
//! `Error`, `Result`, `Ok`, `Context`, `Chain`, `anyhow!`, `bail!`,
//! `ensure!`, `format_err!`. `Display` (`{}` and `{:#}`) and `Debug`
//! (`{:?}`, "Caused by:" list) print the same text as anyhow 1.0.105.
//!
//! `ensure!(a == b)` without a message appends "(lhs vs rhs)" like anyhow.
//!
//! Differences: no backtrace capture (`{:?}` never adds "Stack backtrace");
//! conditions with `&&`, `||`, turbofish, `if`, `match` or `as` get the plain
//! "Condition failed" message, and with turbofish its spacing differs.

use std::any::{Any, TypeId};
use std::error::Error as StdError;
use std::fmt::{self, Debug, Display, Write};
use std::ops::{Deref, DerefMut};

type DynStd = dyn StdError + Send + Sync + 'static;

/// Storage behind an [`Error`]: the outer error object plus typed lookup
/// through context layers.
trait Inner: Send + Sync + 'static {
    fn as_std(&self) -> &DynStd;
    fn as_std_mut(&mut self) -> &mut DynStd;
    fn into_std(self: Box<Self>) -> Box<DynStd>;
    fn find(&self, t: TypeId) -> Option<&dyn Any>;
    fn find_mut(&mut self, t: TypeId) -> Option<&mut dyn Any>;
    /// Take out the value of type `t`, or give the error back unchanged.
    fn take(self: Box<Self>, t: TypeId) -> Result<Box<dyn Any>, Box<dyn Inner>>;
    fn debug_alt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result;
}

/// A concrete `std::error::Error`.
struct Wrap<E>(E);

impl<E: StdError + Send + Sync + 'static> Inner for Wrap<E> {
    fn as_std(&self) -> &DynStd {
        &self.0
    }
    fn as_std_mut(&mut self) -> &mut DynStd {
        &mut self.0
    }
    fn into_std(self: Box<Self>) -> Box<DynStd> {
        Box::new(self.0)
    }
    fn find(&self, t: TypeId) -> Option<&dyn Any> {
        (t == TypeId::of::<E>()).then_some(&self.0 as &dyn Any)
    }
    fn find_mut(&mut self, t: TypeId) -> Option<&mut dyn Any> {
        (t == TypeId::of::<E>()).then_some(&mut self.0 as &mut dyn Any)
    }
    fn take(self: Box<Self>, t: TypeId) -> Result<Box<dyn Any>, Box<dyn Inner>> {
        if t == TypeId::of::<E>() {
            std::result::Result::Ok(Box::new(self.0))
        } else {
            Err(self)
        }
    }
    fn debug_alt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Debug::fmt(&self.0, f)
    }
}

/// A boxed `dyn Error` (from `Error::from_boxed`).
struct Boxed(Box<DynStd>);

impl Inner for Boxed {
    fn as_std(&self) -> &DynStd {
        &*self.0
    }
    fn as_std_mut(&mut self) -> &mut DynStd {
        &mut *self.0
    }
    fn into_std(self: Box<Self>) -> Box<DynStd> {
        self.0
    }
    fn find(&self, t: TypeId) -> Option<&dyn Any> {
        let _ = t;
        None
    }
    fn find_mut(&mut self, t: TypeId) -> Option<&mut dyn Any> {
        let _ = t;
        None
    }
    fn take(self: Box<Self>, _t: TypeId) -> Result<Box<dyn Any>, Box<dyn Inner>> {
        Err(self)
    }
    fn debug_alt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Debug::fmt(&*self.0, f)
    }
}

/// A plain message (`Error::msg`, `anyhow!("...")`).
struct MessageError<M>(M);

impl<M: Display> Display for MessageError<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}
impl<M: Debug> Debug for MessageError<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Debug::fmt(&self.0, f)
    }
}
impl<M: Display + Debug> StdError for MessageError<M> {}

impl<M: Display + Debug + Send + Sync + 'static> Inner for MessageError<M> {
    fn as_std(&self) -> &DynStd {
        self
    }
    fn as_std_mut(&mut self) -> &mut DynStd {
        self
    }
    fn into_std(self: Box<Self>) -> Box<DynStd> {
        self
    }
    fn find(&self, t: TypeId) -> Option<&dyn Any> {
        (t == TypeId::of::<M>()).then_some(&self.0 as &dyn Any)
    }
    fn find_mut(&mut self, t: TypeId) -> Option<&mut dyn Any> {
        (t == TypeId::of::<M>()).then_some(&mut self.0 as &mut dyn Any)
    }
    fn take(self: Box<Self>, t: TypeId) -> Result<Box<dyn Any>, Box<dyn Inner>> {
        if t == TypeId::of::<M>() {
            std::result::Result::Ok(Box::new(self.0))
        } else {
            Err(self)
        }
    }
    fn debug_alt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Debug::fmt(&self.0, f)
    }
}

/// A context message wrapped around an inner error.
struct ContextError<C> {
    context: C,
    source: Error,
}

impl<C: Display> Display for ContextError<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.context, f)
    }
}

struct Quoted<C>(C);
impl<C: Display> Debug for Quoted<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        write!(EscapeDebug(f), "{}", self.0)?;
        f.write_char('"')
    }
}
struct EscapeDebug<'a, 'b>(&'a mut fmt::Formatter<'b>);
impl Write for EscapeDebug<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let e = format!("{:?}", s);
        self.0.write_str(&e[1..e.len() - 1])
    }
}

impl<C: Display> Debug for ContextError<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Error")
            .field("context", &Quoted(&self.context))
            .field("source", &self.source)
            .finish()
    }
}

impl<C: Display> StdError for ContextError<C> {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.source.inner.as_std())
    }
}

impl<C: Display + Send + Sync + 'static> Inner for ContextError<C> {
    fn as_std(&self) -> &DynStd {
        self
    }
    fn as_std_mut(&mut self) -> &mut DynStd {
        self
    }
    fn into_std(self: Box<Self>) -> Box<DynStd> {
        self
    }
    fn find(&self, t: TypeId) -> Option<&dyn Any> {
        if t == TypeId::of::<C>() {
            return Some(&self.context);
        }
        self.source.inner.find(t)
    }
    fn find_mut(&mut self, t: TypeId) -> Option<&mut dyn Any> {
        if t == TypeId::of::<C>() {
            return Some(&mut self.context);
        }
        self.source.inner.find_mut(t)
    }
    fn take(self: Box<Self>, t: TypeId) -> Result<Box<dyn Any>, Box<dyn Inner>> {
        if t == TypeId::of::<C>() {
            return std::result::Result::Ok(Box::new(self.context));
        }
        let ContextError { context, source } = *self;
        match source.inner.take(t) {
            std::result::Result::Ok(v) => std::result::Result::Ok(v),
            Err(inner) => Err(Box::new(ContextError { context, source: Error { inner } })),
        }
    }
    fn debug_alt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Debug::fmt(self, f)
    }
}

// ---------------------------------------------------------------- Error

/// A dynamic error with an optional chain of context messages.
pub struct Error {
    inner: Box<dyn Inner>,
}

/// `Result<T, anyhow::Error>`.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// `Ok(value)` with the error type fixed to [`Error`].
#[allow(non_snake_case)]
pub fn Ok<T>(t: T) -> Result<T> {
    Result::Ok(t)
}

impl Error {
    pub fn new<E: StdError + Send + Sync + 'static>(error: E) -> Error {
        Error { inner: Box::new(Wrap(error)) }
    }

    pub fn msg<M: Display + Debug + Send + Sync + 'static>(message: M) -> Error {
        Error { inner: Box::new(MessageError(message)) }
    }

    pub fn from_boxed(boxed: Box<dyn StdError + Send + Sync + 'static>) -> Error {
        Error { inner: Box::new(Boxed(boxed)) }
    }

    pub fn context<C: Display + Send + Sync + 'static>(self, context: C) -> Error {
        Error { inner: Box::new(ContextError { context, source: self }) }
    }

    pub fn chain(&self) -> Chain<'_> {
        Chain::new(self.inner.as_std())
    }

    pub fn root_cause(&self) -> &(dyn StdError + 'static) {
        self.chain().last().unwrap()
    }

    pub fn is<E: Display + Debug + Send + Sync + 'static>(&self) -> bool {
        self.downcast_ref::<E>().is_some()
    }

    pub fn downcast<E: Display + Debug + Send + Sync + 'static>(self) -> Result<E, Error> {
        match self.inner.take(TypeId::of::<E>()) {
            Result::Ok(b) => Result::Ok(*b.downcast::<E>().unwrap()),
            Err(inner) => Err(Error { inner }),
        }
    }

    pub fn downcast_ref<E: Display + Debug + Send + Sync + 'static>(&self) -> Option<&E> {
        self.inner.find(TypeId::of::<E>()).and_then(|a| a.downcast_ref::<E>())
    }

    pub fn downcast_mut<E: Display + Debug + Send + Sync + 'static>(&mut self) -> Option<&mut E> {
        self.inner.find_mut(TypeId::of::<E>()).and_then(|a| a.downcast_mut::<E>())
    }

    /// Box as a standard error object.
    pub fn into_boxed_dyn_error(self) -> Box<dyn StdError + Send + Sync + 'static> {
        self.inner.into_std()
    }

    pub fn reallocate_into_boxed_dyn_error_without_backtrace(self) -> Box<dyn StdError + Send + Sync + 'static> {
        self.inner.into_std()
    }
}

impl<E: StdError + Send + Sync + 'static> From<E> for Error {
    fn from(error: E) -> Error {
        Error::new(error)
    }
}

impl Deref for Error {
    type Target = dyn StdError + Send + Sync + 'static;
    fn deref(&self) -> &Self::Target {
        self.inner.as_std()
    }
}

impl DerefMut for Error {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner.as_std_mut()
    }
}

impl AsRef<dyn StdError + Send + Sync> for Error {
    fn as_ref(&self) -> &(dyn StdError + Send + Sync + 'static) {
        self.inner.as_std()
    }
}

impl AsRef<dyn StdError> for Error {
    fn as_ref(&self) -> &(dyn StdError + 'static) {
        self.inner.as_std()
    }
}

impl From<Error> for Box<dyn StdError + Send + Sync + 'static> {
    fn from(e: Error) -> Self {
        e.inner.into_std()
    }
}

impl From<Error> for Box<dyn StdError + Send + 'static> {
    fn from(e: Error) -> Self {
        e.inner.into_std()
    }
}

impl From<Error> for Box<dyn StdError + 'static> {
    fn from(e: Error) -> Self {
        e.inner.into_std()
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.inner.as_std())?;
        if f.alternate() {
            for cause in self.chain().skip(1) {
                write!(f, ": {}", cause)?;
            }
        }
        Result::Ok(())
    }
}

impl Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            return self.inner.debug_alt(f);
        }
        let error = self.inner.as_std();
        write!(f, "{}", error)?;
        if let Some(cause) = error.source() {
            write!(f, "\n\nCaused by:")?;
            let multiple = cause.source().is_some();
            for (n, error) in Chain::new(cause).enumerate() {
                writeln!(f)?;
                let mut ind = Indented { inner: f, number: if multiple { Some(n) } else { None }, started: false };
                write!(ind, "{}", error)?;
            }
        }
        Result::Ok(())
    }
}

struct Indented<'a, D> {
    inner: &'a mut D,
    number: Option<usize>,
    started: bool,
}

impl<T: Write> Write for Indented<'_, T> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for (i, line) in s.split('\n').enumerate() {
            if !self.started {
                self.started = true;
                match self.number {
                    Some(n) => write!(self.inner, "{: >5}: ", n)?,
                    None => self.inner.write_str("    ")?,
                }
            } else if i > 0 {
                self.inner.write_char('\n')?;
                self.inner.write_str(if self.number.is_some() { "       " } else { "    " })?;
            }
            self.inner.write_str(line)?;
        }
        Result::Ok(())
    }
}

// ---------------------------------------------------------------- Chain

type DynRef<'a> = &'a (dyn StdError + 'static);

/// Iterator over an error and its sources.
#[derive(Clone)]
pub struct Chain<'a> {
    state: ChainState<'a>,
}

#[derive(Clone)]
enum ChainState<'a> {
    Linked { next: Option<DynRef<'a>> },
    Buffered { rest: std::vec::IntoIter<DynRef<'a>> },
}

impl<'a> Chain<'a> {
    pub fn new(head: &'a (dyn StdError + 'static)) -> Self {
        Chain { state: ChainState::Linked { next: Some(head) } }
    }
}

impl<'a> Iterator for Chain<'a> {
    type Item = DynRef<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.state {
            ChainState::Linked { next } => {
                let cur = (*next)?;
                *next = cur.source();
                Some(cur)
            }
            ChainState::Buffered { rest } => rest.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.len();
        (n, Some(n))
    }
}

impl DoubleEndedIterator for Chain<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        if let ChainState::Linked { next } = &mut self.state {
            let mut v = Vec::new();
            let mut cur = next.take();
            while let Some(e) = cur {
                v.push(e);
                cur = e.source();
            }
            self.state = ChainState::Buffered { rest: v.into_iter() };
        }
        match &mut self.state {
            ChainState::Buffered { rest } => rest.next_back(),
            ChainState::Linked { .. } => None,
        }
    }
}

impl ExactSizeIterator for Chain<'_> {
    fn len(&self) -> usize {
        match &self.state {
            ChainState::Linked { next } => {
                let mut n = 0;
                let mut cur = *next;
                while let Some(e) = cur {
                    n += 1;
                    cur = e.source();
                }
                n
            }
            ChainState::Buffered { rest } => rest.len(),
        }
    }
}

impl Default for Chain<'_> {
    fn default() -> Self {
        Chain { state: ChainState::Buffered { rest: Vec::new().into_iter() } }
    }
}

// ---------------------------------------------------------------- Context

mod ext {
    use super::*;

    pub trait StdErrorExt {
        fn ext_context<C: Display + Send + Sync + 'static>(self, context: C) -> Error;
    }

    impl<E: StdError + Send + Sync + 'static> StdErrorExt for E {
        fn ext_context<C: Display + Send + Sync + 'static>(self, context: C) -> Error {
            Error::new(self).context(context)
        }
    }

    impl StdErrorExt for Error {
        fn ext_context<C: Display + Send + Sync + 'static>(self, context: C) -> Error {
            self.context(context)
        }
    }
}

/// `.context()` / `.with_context()` on `Result` and `Option`.
pub trait Context<T, E>: private::Sealed {
    fn context<C: Display + Send + Sync + 'static>(self, context: C) -> Result<T, Error>;
    fn with_context<C: Display + Send + Sync + 'static, F: FnOnce() -> C>(self, f: F) -> Result<T, Error>;
}

mod private {
    pub trait Sealed {}
    impl<T, E> Sealed for Result<T, E> {}
    impl<T> Sealed for Option<T> {}
}

impl<T, E: ext::StdErrorExt + Send + Sync + 'static> Context<T, E> for Result<T, E> {
    fn context<C: Display + Send + Sync + 'static>(self, context: C) -> Result<T, Error> {
        match self {
            Result::Ok(t) => Result::Ok(t),
            Err(e) => Err(e.ext_context(context)),
        }
    }
    fn with_context<C: Display + Send + Sync + 'static, F: FnOnce() -> C>(self, f: F) -> Result<T, Error> {
        match self {
            Result::Ok(t) => Result::Ok(t),
            Err(e) => Err(e.ext_context(f())),
        }
    }
}

impl<T> Context<T, std::convert::Infallible> for Option<T> {
    fn context<C: Display + Send + Sync + 'static>(self, context: C) -> Result<T, Error> {
        self.ok_or_else(|| Error::msg(DisplayOnly(context)))
    }
    fn with_context<C: Display + Send + Sync + 'static, F: FnOnce() -> C>(self, f: F) -> Result<T, Error> {
        self.ok_or_else(|| Error::msg(DisplayOnly(f())))
    }
}

/// Context on `None`: anyhow stores the context as the message and its
/// `{:#?}` shows the Display text; downcasting finds `C`.
struct DisplayOnly<C>(C);
impl<C: Display> Display for DisplayOnly<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}
impl<C: Display> Debug for DisplayOnly<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}

// ---------------------------------------------------------------- macros

#[doc(hidden)]
pub mod __private {
    pub use std::{concat, format, format_args, stringify};

    use std::fmt::{Debug, Write as _};

    /// Operands are shown only when each Debug form is short (<= 40 bytes,
    /// no spaces or newlines), as anyhow does.
    fn render(msg: &'static str, lhs: &dyn Debug, rhs: &dyn Debug) -> crate::Error {
        fn short(v: &dyn Debug) -> Option<String> {
            let mut s = String::new();
            write!(s, "{:?}", v).ok()?;
            (s.len() <= 40 && !s.contains(' ') && !s.contains('\n')).then_some(s)
        }
        match (short(lhs), short(rhs)) {
            (Some(l), Some(r)) => crate::Error::msg(format!("{msg} ({l} vs {r})")),
            _ => crate::Error::msg(msg),
        }
    }

    pub trait BothDebug {
        fn __dispatch_ensure(self, msg: &'static str) -> crate::Error;
    }
    impl<A: Debug, B: Debug> BothDebug for (A, B) {
        fn __dispatch_ensure(self, msg: &'static str) -> crate::Error {
            render(msg, &self.0, &self.1)
        }
    }
    pub trait NotBothDebug {
        fn __dispatch_ensure(self, msg: &'static str) -> crate::Error;
    }
    impl<A, B> NotBothDebug for &(A, B) {
        fn __dispatch_ensure(self, msg: &'static str) -> crate::Error {
            crate::Error::msg(msg)
        }
    }

    pub fn format_err(args: std::fmt::Arguments<'_>) -> crate::Error {
        match args.as_str() {
            Some(s) => crate::Error::msg(s),
            None => crate::Error::msg(std::fmt::format(args)),
        }
    }

    pub mod kind {
        use crate::Error;
        use std::fmt::{Debug, Display};

        pub struct Adhoc;
        pub trait AdhocKind: Sized {
            #[inline]
            fn anyhow_kind(&self) -> Adhoc {
                Adhoc
            }
        }
        impl<T: ?Sized + Display + Debug + Send + Sync + 'static> AdhocKind for &T {}
        impl Adhoc {
            pub fn new<M: Display + Debug + Send + Sync + 'static>(self, message: M) -> Error {
                Error::msg(message)
            }
        }

        pub struct Trait;
        pub trait TraitKind: Sized {
            #[inline]
            fn anyhow_kind(&self) -> Trait {
                Trait
            }
        }
        impl<E: Into<Error>> TraitKind for E {}
        impl Trait {
            pub fn new<E: Into<Error>>(self, error: E) -> Error {
                error.into()
            }
        }
    }
}

/// Build an [`Error`] from a format string, a message or an error value.
#[macro_export]
macro_rules! anyhow {
    ($msg:literal $(,)?) => {
        $crate::__private::format_err($crate::__private::format_args!($msg))
    };
    ($err:expr $(,)?) => {{
        use $crate::__private::kind::*;
        match $err {
            error => (&error).anyhow_kind().new(error),
        }
    }};
    ($fmt:expr, $($arg:tt)*) => {
        $crate::Error::msg($crate::__private::format!($fmt, $($arg)*))
    };
}

/// Same as [`anyhow!`].
#[macro_export]
macro_rules! format_err {
    ($($t:tt)*) => { $crate::anyhow!($($t)*) };
}

/// `return Err(anyhow!(...))`.
#[macro_export]
macro_rules! bail {
    ($($t:tt)*) => {
        return ::core::result::Result::Err($crate::anyhow!($($t)*))
    };
}

/// `if !cond { bail!(...) }`. A bare comparison without a message reports
/// both operands like anyhow: "Condition failed: `a == b` (1 vs 2)".
#[macro_export]
macro_rules! ensure {
    ($($t:tt)+) => { $crate::__ensure_split!(() $($t)+) };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __ensure_split {
    (($($c:tt)+) , ) => { $crate::__ensure_scan!(($($c)+) $($c)+) };
    (($($c:tt)+) , $($msg:tt)+) => {
        if !($($c)+) {
            return ::core::result::Result::Err($crate::anyhow!($($msg)+));
        }
    };
    (($($c:tt)*) $t:tt $($rest:tt)*) => { $crate::__ensure_split!(($($c)* $t) $($rest)*) };
    (($($c:tt)+)) => { $crate::__ensure_scan!(($($c)+) $($c)+) };
}

/// Fall back to the plain message for anything that is not a simple
/// top-level comparison.
#[doc(hidden)]
#[macro_export]
macro_rules! __ensure_scan {
    (($($c:tt)+)) => { $crate::__ensure_cmp!(() ($($c)+) $($c)+) };
    (($($c:tt)+) && $($rest:tt)*) => { $crate::__ensure_plain!($($c)+) };
    (($($c:tt)+) || $($rest:tt)*) => { $crate::__ensure_plain!($($c)+) };
    (($($c:tt)+) :: < $($rest:tt)*) => { $crate::__ensure_plain!($($c)+) };
    (($($c:tt)+) if $($rest:tt)*) => { $crate::__ensure_plain!($($c)+) };
    (($($c:tt)+) match $($rest:tt)*) => { $crate::__ensure_plain!($($c)+) };
    (($($c:tt)+) let $($rest:tt)*) => { $crate::__ensure_plain!($($c)+) };
    (($($c:tt)+) | $($rest:tt)*) => { $crate::__ensure_plain!($($c)+) };
    (($($c:tt)+) as $($rest:tt)*) => { $crate::__ensure_plain!($($c)+) };
    (($($c:tt)+) $t:tt $($rest:tt)*) => { $crate::__ensure_scan!(($($c)+) $($rest)*) };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __ensure_cmp {
    (($($l:tt)+) $full:tt == $($r:tt)+) => { $crate::__ensure_fancy!(($($l)+) == ($($r)+)) };
    (($($l:tt)+) $full:tt != $($r:tt)+) => { $crate::__ensure_fancy!(($($l)+) != ($($r)+)) };
    (($($l:tt)+) $full:tt <= $($r:tt)+) => { $crate::__ensure_fancy!(($($l)+) <= ($($r)+)) };
    (($($l:tt)+) $full:tt >= $($r:tt)+) => { $crate::__ensure_fancy!(($($l)+) >= ($($r)+)) };
    (($($l:tt)+) $full:tt < $($r:tt)+) => { $crate::__ensure_fancy!(($($l)+) < ($($r)+)) };
    (($($l:tt)+) $full:tt > $($r:tt)+) => { $crate::__ensure_fancy!(($($l)+) > ($($r)+)) };
    (($($l:tt)*) $full:tt $t:tt $($rest:tt)*) => { $crate::__ensure_cmp!(($($l)* $t) $full $($rest)*) };
    (($($l:tt)*) ($($c:tt)+)) => { $crate::__ensure_plain!($($c)+) };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __ensure_plain {
    ($($c:tt)+) => { $crate::__ensure_plain_expr!($($c)+) };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __ensure_plain_expr {
    ($c:expr) => {
        if !($c) {
            return ::core::result::Result::Err($crate::Error::msg(
                $crate::__private::concat!("Condition failed: `", $crate::__private::stringify!($c), "`"),
            ));
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __ensure_fancy {
    (($($l:tt)+) $op:tt ($($r:tt)+)) => {
        match (&($($l)+), &($($r)+)) {
            (lhs, rhs) => {
                if !(lhs $op rhs) {
                    #[allow(unused_imports)]
                    use $crate::__private::{BothDebug, NotBothDebug};
                    return ::core::result::Result::Err((lhs, rhs).__dispatch_ensure($crate::__private::concat!(
                        "Condition failed: `",
                        $crate::__private::stringify!($($l)+),
                        " ",
                        $crate::__private::stringify!($op),
                        " ",
                        $crate::__private::stringify!($($r)+),
                        "`",
                    )));
                }
            }
        }
    };
}
