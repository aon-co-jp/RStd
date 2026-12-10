//! Ed25519 keys in OpenSSH formats (`ssh-ed25519 AAAA...` public keys and
//! unencrypted `openssh-key-v1` private keys).

use rstd_crypto::{b64_decode, b64_encode, ed25519_public, ed25519_sign, ed25519_verify, Sha256};

use crate::wire::{proto, Error, Reader, Result, Writer};

pub const ED25519: &str = "ssh-ed25519";

/// An `ssh-ed25519` public key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    key: [u8; 32],
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({})", self.fingerprint())
    }
}

impl PublicKey {
    pub fn from_bytes(key: [u8; 32]) -> Self {
        PublicKey { key }
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }
    pub fn algorithm(&self) -> &'static str {
        ED25519
    }

    /// SSH wire blob: string "ssh-ed25519" || string key.
    pub fn to_blob(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.str(ED25519).string(&self.key);
        w.0
    }

    pub fn from_blob(blob: &[u8]) -> Result<Self> {
        let mut r = Reader::new(blob);
        let alg = r.str()?;
        if alg != ED25519 {
            return Err(Error::Unsupported(format!("host key type {alg}")));
        }
        let k = r.string()?;
        let key: [u8; 32] = k.try_into().or_else(|_| proto("bad ed25519 key length"))?;
        if !r.rest().is_empty() {
            return proto("trailing data in key blob");
        }
        Ok(PublicKey { key })
    }

    /// Parse `ssh-ed25519 AAAA... [comment]`.
    pub fn from_openssh(line: &str) -> Result<Self> {
        let mut it = line.split_whitespace();
        let alg = it.next().unwrap_or("");
        let b64 = it.next().unwrap_or("");
        if alg != ED25519 {
            return Err(Error::Unsupported(format!("key type {alg}")));
        }
        let blob = b64_decode(b64).ok_or_else(|| Error::Protocol("bad base64 in public key".into()))?;
        Self::from_blob(&blob)
    }

    pub fn to_openssh(&self) -> String {
        format!("{ED25519} {}", b64_encode(&self.to_blob()))
    }

    /// `SHA256:...` fingerprint as printed by `ssh-keygen -l`.
    pub fn fingerprint(&self) -> String {
        let h = Sha256::digest(&self.to_blob());
        format!("SHA256:{}", b64_encode(&h).trim_end_matches('='))
    }

    /// Verify an SSH signature blob (string "ssh-ed25519" || string sig).
    pub fn verify_ssh_signature(&self, data: &[u8], sig_blob: &[u8]) -> bool {
        let mut r = Reader::new(sig_blob);
        let (Ok(alg), Ok(sig)) = (r.str(), r.string()) else { return false };
        if alg != ED25519 || sig.len() != 64 || !r.rest().is_empty() {
            return false;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(sig);
        ed25519_verify(&self.key, data, &s)
    }
}

/// An Ed25519 private key.
#[derive(Clone)]
pub struct PrivateKey {
    seed: [u8; 32],
    public: PublicKey,
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrivateKey({})", self.public.fingerprint())
    }
}

impl PrivateKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        PrivateKey { seed, public: PublicKey::from_bytes(ed25519_public(&seed)) }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// SSH signature blob over `data`.
    pub fn sign_ssh(&self, data: &[u8]) -> Vec<u8> {
        let sig = ed25519_sign(&self.seed, data);
        let mut w = Writer::new();
        w.str(ED25519).string(&sig);
        w.0
    }

    /// Parse an unencrypted `-----BEGIN OPENSSH PRIVATE KEY-----` file.
    pub fn from_openssh(text: &str) -> Result<Self> {
        let body: String = text
            .lines()
            .map(str::trim)
            .skip_while(|l| *l != "-----BEGIN OPENSSH PRIVATE KEY-----")
            .skip(1)
            .take_while(|l| *l != "-----END OPENSSH PRIVATE KEY-----")
            .collect();
        let data = b64_decode(&body).ok_or_else(|| Error::Protocol("bad base64 in private key".into()))?;
        const MAGIC: &[u8] = b"openssh-key-v1\0";
        if !data.starts_with(MAGIC) {
            return proto("not an openssh-key-v1 private key");
        }
        let mut r = Reader::new(&data[MAGIC.len()..]);
        let cipher = r.str()?;
        let _kdf = r.str()?;
        let _kdfopts = r.string()?;
        if cipher != "none" {
            return Err(Error::Unsupported("encrypted private keys (decrypt with ssh-keygen -p first)".into()));
        }
        if r.u32()? != 1 {
            return Err(Error::Unsupported("multiple keys in one file".into()));
        }
        let _pub_blob = r.string()?;
        let mut p = Reader::new(r.string()?);
        if p.u32()? != p.u32()? {
            return proto("private key check bytes differ");
        }
        let alg = p.str()?;
        if alg != ED25519 {
            return Err(Error::Unsupported(format!("private key type {alg}")));
        }
        let pk: [u8; 32] = p.string()?.try_into().or_else(|_| proto("bad public key length"))?;
        let sk = p.string()?;
        if sk.len() != 64 {
            return proto("bad ed25519 private key length");
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&sk[..32]);
        let key = Self::from_seed(seed);
        if key.public.key != pk || sk[32..] != pk {
            return proto("private key does not match its public key");
        }
        Ok(key)
    }
}
