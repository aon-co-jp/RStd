//! `CookieJar`: tracks original cookies and the changes (delta) made to them.

use std::collections::HashMap;

use crate::{Cookie, Key, PrivateJar, SignedJar};

#[derive(Debug, Clone)]
struct Entry {
    cookie: Cookie<'static>,
    removed: bool,
}

/// A collection of cookies that remembers which ones were added or removed.
#[derive(Debug, Clone, Default)]
pub struct CookieJar {
    original: HashMap<String, Cookie<'static>>,
    delta: HashMap<String, Entry>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, name: &str) -> Option<&Cookie<'static>> {
        match self.delta.get(name) {
            Some(e) if e.removed => None,
            Some(e) => Some(&e.cookie),
            None => self.original.get(name),
        }
    }

    /// Add a cookie that came from the client; it is not part of the delta.
    pub fn add_original<C: Into<Cookie<'static>>>(&mut self, cookie: C) {
        let c = cookie.into();
        self.original.insert(c.name().to_string(), c);
    }

    /// Add (or replace) a cookie; it will appear in `delta()`.
    pub fn add<C: Into<Cookie<'static>>>(&mut self, cookie: C) {
        let c = cookie.into();
        self.delta.insert(c.name().to_string(), Entry { cookie: c, removed: false });
    }

    /// Remove a cookie. If the client sent it, a removal cookie (empty value,
    /// `Max-Age=0`, past `Expires`) is put in the delta, keeping the given
    /// path/domain so the browser matches it.
    pub fn remove<C: Into<Cookie<'static>>>(&mut self, cookie: C) {
        let mut c = cookie.into();
        let name = c.name().to_string();
        if self.original.contains_key(&name) {
            c.make_removal();
            self.delta.insert(name, Entry { cookie: c, removed: true });
        } else {
            self.delta.remove(&name);
        }
    }

    /// Remove without emitting a removal cookie.
    pub fn force_remove<N: AsRef<str>>(&mut self, name: N) {
        self.original.remove(name.as_ref());
        self.delta.remove(name.as_ref());
    }

    pub fn reset_delta(&mut self) {
        self.delta.clear();
    }

    /// Cookies to send back as `Set-Cookie` (additions and removal cookies).
    pub fn delta(&self) -> Delta<'_> {
        Delta { iter: self.delta.values() }
    }

    /// All live cookies (originals overridden by additions, minus removals).
    pub fn iter(&self) -> Iter<'_> {
        let mut v: Vec<&Cookie<'static>> = self.delta.values().filter(|e| !e.removed).map(|e| &e.cookie).collect();
        v.extend(self.original.values().filter(|c| !self.delta.contains_key(c.name())));
        Iter { inner: v.into_iter() }
    }

    pub fn signed<'a>(&'a self, key: &Key) -> SignedJar<&'a Self> {
        SignedJar::new(self, key)
    }
    pub fn signed_mut<'a>(&'a mut self, key: &Key) -> SignedJar<&'a mut Self> {
        SignedJar::new(self, key)
    }
    pub fn private<'a>(&'a self, key: &Key) -> PrivateJar<&'a Self> {
        PrivateJar::new(self, key)
    }
    pub fn private_mut<'a>(&'a mut self, key: &Key) -> PrivateJar<&'a mut Self> {
        PrivateJar::new(self, key)
    }
}

pub struct Delta<'a> {
    iter: std::collections::hash_map::Values<'a, String, Entry>,
}
impl<'a> Iterator for Delta<'a> {
    type Item = &'a Cookie<'static>;
    fn next(&mut self) -> Option<Self::Item> {
        self.iter.next().map(|e| &e.cookie)
    }
}

pub struct Iter<'a> {
    inner: std::vec::IntoIter<&'a Cookie<'static>>,
}
impl<'a> Iterator for Iter<'a> {
    type Item = &'a Cookie<'static>;
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }
}
