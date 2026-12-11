//! OpenSSH `known_hosts` lookup. Unknown hosts are rejected (no
//! trust-on-first-use); a different key for a known host is a hard error.
//! Host fields may be hashed (`|1|salt|hash`, HMAC-SHA1 as written by
//! `HashKnownHosts yes` / `ssh-keygen -H`), comma lists, wildcards (`*`, `?`)
//! and negations (`!pattern`), as in sshd(8) "SSH_KNOWN_HOSTS FILE FORMAT".
//! `@cert-authority` lines are skipped.

use crate::keys::PublicKey;
use crate::wire::{Error, Result};

#[derive(Debug, Clone, Default)]
pub struct KnownHosts {
    entries: Vec<(bool, Vec<String>, String)>, // (revoked, host patterns, "alg base64")
}

/// The host name as written in known_hosts (`host` for port 22, else `[host]:port`).
pub fn host_pattern(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    }
}

impl KnownHosts {
    pub fn parse(text: &str) -> Self {
        let mut entries = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut f = line.split_whitespace();
            let mut first = f.next().unwrap_or("");
            let mut revoked = false;
            if first.starts_with('@') {
                if first == "@revoked" {
                    revoked = true;
                } else {
                    continue; // @cert-authority: not supported
                }
                first = f.next().unwrap_or("");
            }
            let (Some(alg), Some(b64)) = (f.next(), f.next()) else { continue };
            entries.push((revoked, first.split(',').map(str::to_string).collect(), format!("{alg} {b64}")));
        }
        KnownHosts { entries }
    }

    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Ok(Self::parse(&std::fs::read_to_string(path)?))
    }

    /// `Ok(())` only if an entry for this host has exactly this key.
    pub fn verify(&self, host: &str, port: u16, key: &PublicKey) -> Result<()> {
        let pat = host_pattern(host, port);
        // @revoked wins over any matching entry, wherever it appears.
        for (revoked, _, k) in &self.entries {
            if *revoked && PublicKey::from_openssh(k).ok().as_ref() == Some(key) {
                return Err(Error::HostKeyMismatch { fingerprint: format!("{} (revoked)", key.fingerprint()) });
            }
        }
        let mut seen_other = false;
        for (revoked, hosts, k) in &self.entries {
            let parsed = PublicKey::from_openssh(k).ok();
            if *revoked || !host_matches(hosts, &pat) {
                continue;
            }
            match parsed {
                Some(p) if &p == key => return Ok(()),
                Some(_) => seen_other = true,
                None => {} // other key type for the same host
            }
        }
        if seen_other {
            Err(Error::HostKeyMismatch { fingerprint: key.fingerprint() })
        } else {
            Err(Error::UnknownHostKey { fingerprint: key.fingerprint() })
        }
    }
}

/// Does a known_hosts host field (already split on commas) match `pat`?
/// A matching negated pattern excludes the line even if another pattern matches.
fn host_matches(fields: &[String], pat: &str) -> bool {
    let pat_lc = pat.to_ascii_lowercase();
    let mut hit = false;
    for f in fields {
        if let Some(h) = f.strip_prefix("|1|") {
            if hashed_matches(h, pat) {
                hit = true;
            }
        } else if let Some(neg) = f.strip_prefix('!') {
            if glob(&neg.to_ascii_lowercase(), &pat_lc) {
                return false;
            }
        } else if glob(&f.to_ascii_lowercase(), &pat_lc) {
            hit = true;
        }
    }
    hit
}

/// `salt_b64|hash_b64`: hash = HMAC-SHA1(salt, host pattern).
fn hashed_matches(h: &str, pat: &str) -> bool {
    let Some((salt, hash)) = h.split_once('|') else { return false };
    let (Some(salt), Some(hash)) = (rstd_crypto::b64_decode(salt), rstd_crypto::b64_decode(hash)) else { return false };
    salt.len() == 20 && rstd_crypto::ct_eq(&rstd_crypto::hmac_sha1(&salt, pat.as_bytes()), &hash)
}

/// `*` matches any run, `?` one character (no backtracking blow-up: iterative).
fn glob(p: &str, s: &str) -> bool {
    let (p, s) = (p.as_bytes(), s.as_bytes());
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
