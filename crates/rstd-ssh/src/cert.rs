//! OpenSSH host certificates (`ssh-ed25519-cert-v01@openssh.com`, see
//! OpenSSH PROTOCOL.certkeys) for `@cert-authority` lines in known_hosts.

use crate::keys::{PublicKey, ED25519};
use crate::server::AuthKey;
use crate::wire::{proto, Error, Reader, Result};

pub const ED25519_CERT: &str = "ssh-ed25519-cert-v01@openssh.com";
const SSH_CERT_TYPE_HOST: u32 = 2;

/// A parsed host certificate. Parsing does not check anything; use
/// [`HostCert::check`]. Fields are read-only so that what is checked is
/// always what the CA signed.
#[derive(Debug, Clone)]
pub struct HostCert {
    /// The certified host key (it signs the key exchange).
    pub(crate) key: PublicKey,
    pub(crate) serial: u64,
    pub(crate) cert_type: u32,
    pub(crate) key_id: String,
    pub(crate) principals: Vec<String>,
    pub(crate) valid_after: u64,
    pub(crate) valid_before: u64,
    critical_options: Vec<u8>,
    /// The CA's public key blob.
    pub(crate) ca_blob: Vec<u8>,
    signed: Vec<u8>,
    signature: Vec<u8>,
}

impl HostCert {
    /// The certified host key (it signs the key exchange).
    pub fn key(&self) -> &PublicKey {
        &self.key
    }
    pub fn serial(&self) -> u64 {
        self.serial
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    pub fn principals(&self) -> &[String] {
        &self.principals
    }
    /// Validity window in Unix seconds: `[valid_after, valid_before)`.
    pub fn validity(&self) -> (u64, u64) {
        (self.valid_after, self.valid_before)
    }
    /// The CA's public key blob.
    pub fn ca_blob(&self) -> &[u8] {
        &self.ca_blob
    }

    /// Parse a `*-cert.pub` line (`<type> <base64> [comment]`).
    pub fn from_openssh(line: &str) -> Result<Self> {
        let b64 = line.split_whitespace().nth(1).ok_or_else(|| Error::Protocol("missing base64 field".into()))?;
        Self::from_blob(&rstd_crypto::b64_decode(b64).ok_or_else(|| Error::Protocol("bad base64 in certificate".into()))?)
    }

    pub fn from_blob(blob: &[u8]) -> Result<Self> {
        let mut r = Reader::new(blob);
        if r.str()? != ED25519_CERT {
            return Err(Error::Unsupported("host certificate type".into()));
        }
        let _nonce = r.string()?;
        let pk: [u8; 32] = r.string()?.try_into().or_else(|_| proto("bad certified key length"))?;
        let serial = r.u64()?;
        let cert_type = r.u32()?;
        let key_id = String::from_utf8_lossy(r.string()?).into_owned();
        let packed = r.string()?;
        let mut pr = Reader::new(packed);
        let mut principals = Vec::new();
        let mut left = packed.len();
        while left > 0 {
            let p = pr.string()?;
            left -= 4 + p.len();
            principals.push(String::from_utf8_lossy(p).into_owned());
        }
        let valid_after = r.u64()?;
        let valid_before = r.u64()?;
        let critical_options = r.string()?.to_vec();
        let _extensions = r.string()?;
        let _reserved = r.string()?;
        let ca_blob = r.string()?.to_vec();
        let tail = r.rest(); // the signature string
        let signed = blob[..blob.len() - tail.len()].to_vec();
        let mut sr = Reader::new(tail);
        let signature = sr.string()?.to_vec();
        if 4 + signature.len() != tail.len() {
            return proto("trailing data in host certificate");
        }
        let mut kb = crate::wire::Writer::new();
        kb.str(ED25519).string(&pk);
        Ok(HostCert { key: PublicKey::from_blob(&kb.0)?, serial, cert_type, key_id, principals, valid_after, valid_before, critical_options, ca_blob, signed, signature })
    }

    /// Check the CA signature (ssh-ed25519, rsa-sha2-256/512), that this is a
    /// host certificate naming `host` among its principals, that `now` (Unix
    /// seconds) is inside the validity window, and that there are no critical
    /// options (none are defined for host certificates). An empty principal
    /// list is refused (OpenSSH treats it as "any host"; we do not).
    pub fn check(&self, host: &str, now: u64) -> Result<()> {
        let fail = |m: &str| Err(Error::Protocol(format!("host certificate {}: {m}", self.key_id)));
        let ca = AuthKey::from_blob(&self.ca_blob)?;
        let alg = Reader::new(&self.signature).str()?.to_string();
        if alg == "ssh-rsa" || !ca.verify(&alg, &self.signed, &self.signature) {
            return fail("bad CA signature");
        }
        if self.cert_type != SSH_CERT_TYPE_HOST {
            return fail("not a host certificate");
        }
        if !self.principals.iter().any(|p| p.eq_ignore_ascii_case(host)) {
            return fail("host name is not among the principals");
        }
        if now < self.valid_after || now >= self.valid_before {
            return fail("outside its validity period");
        }
        if !self.critical_options.is_empty() {
            return fail("unknown critical options");
        }
        Ok(())
    }
}
