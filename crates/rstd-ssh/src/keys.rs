//! Ed25519 keys in OpenSSH formats (`ssh-ed25519 AAAA...` public keys and
//! unencrypted `openssh-key-v1` private keys).

use rstd_crypto::{b64_decode, b64_encode, ed25519_public, ed25519_sign, ed25519_verify, RsaHash, RsaPrivateKey, Sha256};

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

/// A user private key: Ed25519 (`ssh-ed25519`) or RSA (signs with `rsa-sha2-256`).
#[derive(Clone)]
pub struct PrivateKey {
    kind: Kind,
}

#[derive(Clone)]
enum Kind {
    Ed25519 { seed: [u8; 32], public: PublicKey },
    Rsa(RsaPrivateKey),
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            Kind::Ed25519 { public, .. } => write!(f, "PrivateKey({})", public.fingerprint()),
            Kind::Rsa(k) => write!(f, "{k:?}"),
        }
    }
}

pub const RSA: &str = "ssh-rsa";
pub const RSA_SHA2_256: &str = "rsa-sha2-256";

impl PrivateKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        PrivateKey { kind: Kind::Ed25519 { seed, public: PublicKey::from_bytes(ed25519_public(&seed)) } }
    }

    /// A new random Ed25519 key from the OS random number generator.
    pub fn generate_ed25519() -> Self {
        let mut seed = [0u8; 32];
        rstd_crypto::os_random(&mut seed);
        Self::from_seed(seed)
    }

    /// Write an unencrypted `openssh-key-v1` private key file (what
    /// `ssh-keygen -N ""` writes). Ed25519 only; RSA keys return an error.
    pub fn to_openssh(&self, comment: &str) -> Result<String> {
        let Kind::Ed25519 { seed, public } = &self.kind else {
            return Err(Error::Unsupported("writing RSA private keys".into()));
        };
        let mut check = [0u8; 4];
        rstd_crypto::os_random(&mut check);
        let mut sk = Vec::with_capacity(64);
        sk.extend_from_slice(seed);
        sk.extend_from_slice(&public.key);
        let mut p = Writer::new();
        p.raw(&check).raw(&check).str(ED25519).string(&public.key).string(&sk).str(comment);
        let mut pad = 1u8;
        while p.0.len() % 8 != 0 {
            p.byte(pad);
            pad += 1;
        }
        let mut w = Writer::new();
        w.raw(b"openssh-key-v1\0").str("none").str("none").string(b"").u32(1).string(&public.to_blob()).string(&p.0);
        for b in sk.iter_mut() {
            *b = 0;
        }
        let b64 = b64_encode(&w.0);
        let mut out = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(70) {
            out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            out.push('\n');
        }
        out.push_str("-----END OPENSSH PRIVATE KEY-----\n");
        Ok(out)
    }

    /// The Ed25519 public key. Panics for RSA keys; use [`PrivateKey::public_blob`].
    pub fn public_key(&self) -> &PublicKey {
        match &self.kind {
            Kind::Ed25519 { public, .. } => public,
            Kind::Rsa(_) => panic!("public_key() is only for ssh-ed25519 keys; use public_blob()"),
        }
    }

    /// Algorithm name used in userauth requests (`ssh-ed25519` or `rsa-sha2-256`).
    pub fn algorithm(&self) -> &'static str {
        match &self.kind {
            Kind::Ed25519 { .. } => ED25519,
            Kind::Rsa(_) => RSA_SHA2_256,
        }
    }

    /// SSH public key blob.
    pub fn public_blob(&self) -> Vec<u8> {
        match &self.kind {
            Kind::Ed25519 { public, .. } => public.to_blob(),
            Kind::Rsa(k) => {
                let mut w = Writer::new();
                w.str(RSA).mpint(&k.public_key().e).mpint(&k.public_key().n);
                w.0
            }
        }
    }

    /// `ssh-... AAAA...` public key line.
    pub fn public_openssh(&self) -> String {
        let alg = match &self.kind {
            Kind::Ed25519 { .. } => ED25519,
            Kind::Rsa(_) => RSA,
        };
        format!("{alg} {}", b64_encode(&self.public_blob()))
    }

    /// SSH signature blob over `data`.
    pub fn sign_ssh(&self, data: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        match &self.kind {
            Kind::Ed25519 { seed, .. } => {
                w.str(ED25519).string(&ed25519_sign(seed, data));
            }
            Kind::Rsa(k) => {
                let sig = k.sign(RsaHash::Sha256, data).expect("RSA signature self-check failed");
                w.str(RSA_SHA2_256).string(&sig);
            }
        }
        w.0
    }

    /// Parse an unencrypted private key file: `-----BEGIN OPENSSH PRIVATE KEY-----`
    /// (ssh-ed25519 or ssh-rsa) or `-----BEGIN RSA PRIVATE KEY-----` (PKCS#1).
    pub fn from_openssh(text: &str) -> Result<Self> {
        Self::from_openssh_with_passphrase(text, None)
    }

    /// Like [`PrivateKey::from_openssh`], but also decrypts `openssh-key-v1`
    /// files protected with a passphrase (kdf `bcrypt`, cipher `aes256-ctr`
    /// (the ssh-keygen default) or `aes128-ctr`). Encrypted PEM (PKCS#1 with
    /// `Proc-Type`) and other ciphers return [`Error::Unsupported`]; a wrong
    /// passphrase returns a protocol error.
    pub fn from_openssh_with_passphrase(text: &str, passphrase: Option<&str>) -> Result<Self> {
        let pem = |label: &str| -> Option<Vec<u8>> {
            let begin = format!("-----BEGIN {label}-----");
            let end = format!("-----END {label}-----");
            let lines: Vec<&str> = text.lines().map(str::trim).skip_while(|l| *l != begin).skip(1).take_while(|l| *l != end).collect();
            if lines.is_empty() {
                return None;
            }
            if lines.iter().any(|l| l.contains(':')) {
                return Some(Vec::new()); // Proc-Type/DEK-Info: encrypted
            }
            b64_decode(&lines.concat())
        };
        if let Some(der) = pem("RSA PRIVATE KEY") {
            if der.is_empty() {
                return Err(Error::Unsupported("encrypted private keys (decrypt with ssh-keygen -p first)".into()));
            }
            let k = RsaPrivateKey::from_pkcs1_der(&der).ok_or_else(|| Error::Protocol("bad or unsupported RSA private key (2048 bits or more required)".into()))?;
            return Ok(PrivateKey { kind: Kind::Rsa(k) });
        }
        let data = pem("OPENSSH PRIVATE KEY").ok_or_else(|| Error::Protocol("bad base64 in private key".into()))?;
        const MAGIC: &[u8] = b"openssh-key-v1\0";
        if !data.starts_with(MAGIC) {
            return proto("not an openssh-key-v1 private key");
        }
        let mut r = Reader::new(&data[MAGIC.len()..]);
        let cipher = r.str()?;
        let kdf = r.str()?;
        let kdfopts = r.string()?;
        if r.u32()? != 1 {
            return Err(Error::Unsupported("multiple keys in one file".into()));
        }
        let _pub_blob = r.string()?;
        let mut private = r.string()?.to_vec();
        match (cipher, kdf) {
            ("none", "none") => {}
            ("aes256-ctr" | "aes128-ctr", "bcrypt") => {
                let pass = passphrase.ok_or_else(|| Error::Unsupported("encrypted private key: a passphrase is required".into()))?;
                let mut o = Reader::new(kdfopts);
                let salt = o.string()?;
                let rounds = o.u32()?;
                if rounds == 0 || rounds > 1 << 16 {
                    return proto("unreasonable bcrypt rounds in private key");
                }
                let klen = if cipher == "aes256-ctr" { 32 } else { 16 };
                let mut km = vec![0u8; klen + 16];
                rstd_crypto::bcrypt_pbkdf(pass.as_bytes(), salt, rounds, &mut km).ok_or_else(|| Error::Protocol("bad bcrypt parameters".into()))?;
                let iv: [u8; 16] = km[klen..].try_into().unwrap();
                if private.len() % 16 != 0 {
                    return proto("encrypted private key is not a whole number of blocks");
                }
                rstd_crypto::AesCtr::new(&km[..klen], &iv).apply(&mut private);
                for b in km.iter_mut() {
                    *b = 0;
                }
            }
            (c, k) => return Err(Error::Unsupported(format!("private key encryption {c} / kdf {k} (re-encrypt with ssh-keygen -p, which uses aes256-ctr)"))),
        }
        let mut p = Reader::new(&private);
        if p.u32()? != p.u32()? {
            return proto(if cipher == "none" { "private key check bytes differ" } else { "wrong passphrase (private key check bytes differ)" });
        }
        let alg = p.str()?;
        if alg == RSA {
            let (n, e, d, _iqmp, pp, q) = (p.string()?, p.string()?, p.string()?, p.string()?, p.string()?, p.string()?);
            let k = RsaPrivateKey::from_components(n, e, d, pp, q).ok_or_else(|| Error::Protocol("bad or unsupported RSA private key (2048 bits or more required)".into()))?;
            return Ok(PrivateKey { kind: Kind::Rsa(k) });
        }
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
        if key.public_key().key != pk || sk[32..] != pk {
            return proto("private key does not match its public key");
        }
        Ok(key)
    }
}
