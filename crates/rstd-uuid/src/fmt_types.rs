//! Formatting adapters (as `uuid::fmt`).

use crate::Uuid;
use std::fmt;

const LOWER: &[u8; 16] = b"0123456789abcdef";
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn hyphenated(u: &Uuid, upper: bool) -> [u8; 36] {
    let t = if upper { UPPER } else { LOWER };
    let mut out = [0u8; 36];
    let mut j = 0;
    for (i, b) in u.as_bytes().iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out[j] = b'-';
            j += 1;
        }
        out[j] = t[(b >> 4) as usize];
        out[j + 1] = t[(b & 15) as usize];
        j += 2;
    }
    out
}

fn simple(u: &Uuid, upper: bool) -> [u8; 32] {
    let t = if upper { UPPER } else { LOWER };
    let mut out = [0u8; 32];
    for (i, b) in u.as_bytes().iter().enumerate() {
        out[2 * i] = t[(b >> 4) as usize];
        out[2 * i + 1] = t[(b & 15) as usize];
    }
    out
}

fn write_into<'a>(buf: &'a mut [u8], parts: &[&[u8]]) -> &'a mut str {
    let n: usize = parts.iter().map(|p| p.len()).sum();
    assert!(buf.len() >= n, "buffer too small for UUID: need {n} bytes, got {}", buf.len());
    let mut k = 0;
    for p in parts {
        buf[k..k + p.len()].copy_from_slice(p);
        k += p.len();
    }
    std::str::from_utf8_mut(&mut buf[..n]).unwrap()
}

macro_rules! adapter {
    ($name:ident, $len:expr, |$u:ident, $up:ident| $body:expr) => {
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        pub struct $name(pub(crate) Uuid);

        impl $name {
            pub const LENGTH: usize = $len;

            pub const fn from_uuid(u: Uuid) -> Self {
                $name(u)
            }
            pub const fn as_uuid(&self) -> &Uuid {
                &self.0
            }
            pub const fn into_uuid(self) -> Uuid {
                self.0
            }
            pub fn encode_lower<'b>(&self, buf: &'b mut [u8]) -> &'b mut str {
                let $u = &self.0;
                let $up = false;
                let v: Vec<Vec<u8>> = $body;
                let parts: Vec<&[u8]> = v.iter().map(|p| p.as_slice()).collect();
                write_into(buf, &parts)
            }
            pub fn encode_upper<'b>(&self, buf: &'b mut [u8]) -> &'b mut str {
                let $u = &self.0;
                let $up = true;
                let v: Vec<Vec<u8>> = $body;
                let parts: Vec<&[u8]> = v.iter().map(|p| p.as_slice()).collect();
                write_into(buf, &parts)
            }
            fn render(&self, upper: bool) -> String {
                let mut b = [0u8; 45];
                if upper { self.encode_upper(&mut b).to_string() } else { self.encode_lower(&mut b).to_string() }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.render(false))
            }
        }
        impl fmt::LowerHex for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.render(false))
            }
        }
        impl fmt::UpperHex for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.render(true))
            }
        }
        impl From<Uuid> for $name {
            fn from(u: Uuid) -> Self {
                $name(u)
            }
        }
        impl From<$name> for Uuid {
            fn from(a: $name) -> Uuid {
                a.0
            }
        }
        impl AsRef<Uuid> for $name {
            fn as_ref(&self) -> &Uuid {
                &self.0
            }
        }
    };
}

adapter!(Hyphenated, 36, |u, up| vec![hyphenated(u, up).to_vec()]);
adapter!(Simple, 32, |u, up| vec![simple(u, up).to_vec()]);
adapter!(Braced, 38, |u, up| vec![b"{".to_vec(), hyphenated(u, up).to_vec(), b"}".to_vec()]);
adapter!(Urn, 45, |u, up| vec![b"urn:uuid:".to_vec(), hyphenated(u, up).to_vec()]);
