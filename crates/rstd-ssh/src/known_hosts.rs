//! OpenSSH `known_hosts` lookup. Unknown hosts are rejected (no
//! trust-on-first-use); a different key for a known host is a hard error.
//! Hashed entries (`|1|...`, HMAC-SHA1) are not supported and are skipped.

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
            if first.starts_with('|') {
                continue;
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
            if *revoked || !hosts.iter().any(|h| h == &pat) {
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
