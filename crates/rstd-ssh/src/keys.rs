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

    /// Like [`PrivateKey::from_openssh`], but also decrypts files protected
    /// with a passphrase:
    /// - `openssh-key-v1` with kdf `bcrypt` and cipher aes256-ctr (the
    ///   ssh-keygen default), aes128-ctr, aes256-gcm@openssh.com,
    ///   aes128-gcm@openssh.com or chacha20-poly1305@openssh.com;
    /// - legacy PEM `RSA PRIVATE KEY` with `Proc-Type: 4,ENCRYPTED` and
    ///   `DEK-Info` AES-128-CBC or AES-256-CBC (OpenSSL `EVP_BytesToKey`, MD5);
    /// - PKCS#8 `PRIVATE KEY` (RSA or Ed25519) and `ENCRYPTED PRIVATE KEY`
    ///   (PBES2: PBKDF2 with HMAC-SHA256 or HMAC-SHA1, AES-128/256-CBC).
    ///
    /// Also AES-192-CBC and DES-EDE3-CBC (old `openssl -des3` files) in both
    /// PEM forms, and scrypt (RFC 7914, up to 256 MiB) in PKCS#8.
    /// PKCS#8 PBES1 (MD5/SHA-1 with DES) and PKCS#12 SHA-1 with 3DES are
    /// read too. Other ciphers (for example BF-CBC, RC2) return
    /// [`Error::Unsupported`]; a wrong passphrase returns a protocol error
    /// that never contains the passphrase.
    pub fn from_openssh_with_passphrase(text: &str, passphrase: Option<&str>) -> Result<Self> {
        if let Some((headers, der)) = pem_block(text, "RSA PRIVATE KEY") {
            let der = decrypt_legacy_pem(&headers, der, passphrase)?;
            let k = RsaPrivateKey::from_pkcs1_der(&der).ok_or_else(|| Error::Protocol(pem_err(&headers, "bad or unsupported RSA private key (2048 bits or more required)")))?;
            return Ok(PrivateKey { kind: Kind::Rsa(k) });
        }
        if let Some((_, der)) = pem_block(text, "PRIVATE KEY") {
            return Self::from_pkcs8_der(&der);
        }
        if let Some((_, der)) = pem_block(text, "ENCRYPTED PRIVATE KEY") {
            let pass = passphrase.ok_or_else(|| Error::Unsupported("encrypted private key: a passphrase is required".into()))?;
            let plain = pkcs8::decrypt(&der, pass.as_bytes())?;
            return Self::from_pkcs8_der(&plain);
        }
        let pem = |label: &str| pem_block(text, label).map(|(_, d)| d);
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
            ("aes256-ctr" | "aes128-ctr" | "aes256-gcm@openssh.com" | "aes128-gcm@openssh.com" | "chacha20-poly1305@openssh.com", "bcrypt") => {
                let pass = passphrase.ok_or_else(|| Error::Unsupported("encrypted private key: a passphrase is required".into()))?;
                let mut o = Reader::new(kdfopts);
                let salt = o.string()?;
                let rounds = o.u32()?;
                if rounds == 0 || rounds > 1 << 16 {
                    return proto("unreasonable bcrypt rounds in private key");
                }
                // (key length, iv length) as in OpenSSH's cipher table.
                let (klen, ivlen) = match cipher {
                    "aes256-ctr" => (32, 16),
                    "aes128-ctr" => (16, 16),
                    "aes256-gcm@openssh.com" => (32, 12),
                    "aes128-gcm@openssh.com" => (16, 12),
                    _ => (64, 0),
                };
                let mut km = vec![0u8; klen + ivlen];
                rstd_crypto::bcrypt_pbkdf(pass.as_bytes(), salt, rounds, &mut km).ok_or_else(|| Error::Protocol("bad bcrypt parameters".into()))?;
                let wrong = || Error::Protocol("wrong passphrase (private key authentication tag differs)".into());
                let ok = if cipher.ends_with("-ctr") {
                    if private.len() % 16 != 0 {
                        return proto("encrypted private key is not a whole number of blocks");
                    }
                    let iv: [u8; 16] = km[klen..].try_into().unwrap();
                    rstd_crypto::AesCtr::new(&km[..klen], &iv).apply(&mut private);
                    Ok(())
                } else if cipher.contains("-gcm") {
                    // The 16-byte tag follows the encrypted string.
                    let tag: [u8; 16] = r.raw(16)?.try_into().unwrap();
                    let iv: [u8; 12] = km[klen..].try_into().unwrap();
                    if rstd_crypto::aes_gcm_decrypt(&km[..klen], &iv, &[], &mut private, &tag) { Ok(()) } else { Err(wrong()) }
                } else {
                    let tag = r.raw(16)?;
                    let key: [u8; 64] = km[..64].try_into().unwrap();
                    let sealed = [private.as_slice(), tag].concat();
                    match rstd_crypto::OpenSshChaCha::new(&key).open_no_length(&sealed) {
                        Some(p) => {
                            private = p;
                            Ok(())
                        }
                        None => Err(wrong()),
                    }
                };
                for b in km.iter_mut() {
                    *b = 0;
                }
                ok?;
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

/// Find a PEM block; returns its `Key: value` headers and the decoded body.
fn pem_block(text: &str, label: &str) -> Option<(Vec<(String, String)>, Vec<u8>)> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let lines: Vec<&str> = text.lines().map(str::trim).skip_while(|l| *l != begin).skip(1).take_while(|l| *l != end).collect();
    if lines.is_empty() {
        return None;
    }
    let mut headers = Vec::new();
    let mut body = String::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        } else {
            body.push_str(l);
        }
    }
    Some((headers, b64_decode(&body).unwrap_or_default()))
}

fn pem_err(headers: &[(String, String)], msg: &str) -> String {
    if headers.iter().any(|(k, _)| k == "DEK-Info") {
        format!("{msg} (or wrong passphrase)")
    } else {
        msg.to_string()
    }
}

/// Undo `Proc-Type: 4,ENCRYPTED` / `DEK-Info: AES-xxx-CBC,<iv hex>`.
fn decrypt_legacy_pem(headers: &[(String, String)], der: Vec<u8>, passphrase: Option<&str>) -> Result<Vec<u8>> {
    let Some((_, dek)) = headers.iter().find(|(k, _)| k == "DEK-Info") else {
        return Ok(der);
    };
    let (alg, iv_hex) = dek.split_once(',').ok_or_else(|| Error::Protocol("bad DEK-Info".into()))?;
    let cbc = match alg {
        "AES-128-CBC" => Cbc::Aes(16),
        "AES-192-CBC" => Cbc::Aes(24),
        "AES-256-CBC" => Cbc::Aes(32),
        "DES-EDE3-CBC" => Cbc::Des3,
        other => return Err(Error::Unsupported(format!("PEM encryption {other} (re-encrypt with ssh-keygen -p)"))),
    };
    let pass = passphrase.ok_or_else(|| Error::Unsupported("encrypted private key: a passphrase is required".into()))?;
    let iv = hex_decode(iv_hex).filter(|v| v.len() == cbc.block()).ok_or_else(|| Error::Protocol("bad DEK-Info IV".into()))?;
    let mut key = vec![0u8; cbc.key_len()];
    rstd_crypto::evp_bytes_to_key_md5(pass.as_bytes(), &iv[..8], &mut key);
    let out = cbc_unpad(cbc, &key, &iv, der);
    for b in key.iter_mut() {
        *b = 0;
    }
    out
}

/// CBC ciphers used by encrypted PEM / PKCS#8 key files.
#[derive(Clone, Copy)]
enum Cbc {
    Aes(usize),
    /// Triple-DES (deprecated; read-only support for old key files).
    Des3,
    /// Single DES (broken; only PBES1 key files).
    Des,
}

impl Cbc {
    fn block(self) -> usize {
        match self {
            Cbc::Aes(_) => 16,
            Cbc::Des3 | Cbc::Des => 8,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Cbc::Aes(k) => k,
            Cbc::Des3 => 24,
            Cbc::Des => 8,
        }
    }
}

/// CBC decrypt and strip PKCS#7 padding.
fn cbc_unpad(cbc: Cbc, key: &[u8], iv: &[u8], mut data: Vec<u8>) -> Result<Vec<u8>> {
    let bs = cbc.block();
    if data.is_empty() || data.len() % bs != 0 {
        return proto("encrypted private key is not a whole number of blocks");
    }
    match cbc {
        Cbc::Aes(_) => rstd_crypto::aes_cbc_decrypt(key, iv.try_into().unwrap(), &mut data),
        Cbc::Des3 => rstd_crypto::des_ede3_cbc_decrypt(key, iv.try_into().unwrap(), &mut data),
        Cbc::Des => rstd_crypto::des_cbc_decrypt(key.try_into().unwrap(), iv.try_into().unwrap(), &mut data),
    }
    let n = *data.last().unwrap() as usize;
    if n == 0 || n > bs || data[data.len() - n..].iter().any(|&b| b as usize != n) {
        return proto("wrong passphrase (bad padding)");
    }
    data.truncate(data.len() - n);
    Ok(data)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Minimal DER reading for PKCS#8 (RFC 5958) and PBES2 (RFC 8018).
mod pkcs8 {
    use crate::{Error, Result};

    pub(super) struct Der<'a> {
        b: &'a [u8],
    }

    impl<'a> Der<'a> {
        pub(super) fn new(b: &'a [u8]) -> Self {
            Der { b }
        }
        pub(super) fn is_empty(&self) -> bool {
            self.b.is_empty()
        }
        pub(super) fn peek(&self) -> Option<u8> {
            self.b.first().copied()
        }
        /// Next TLV with the given tag; returns its contents.
        pub(super) fn take(&mut self, tag: u8) -> Result<&'a [u8]> {
            let bad = || Error::Protocol("bad DER in private key".into());
            if self.b.len() < 2 || self.b[0] != tag {
                return Err(bad());
            }
            let (len, hdr) = match self.b[1] {
                l if l < 0x80 => (l as usize, 2),
                0x81 if self.b.len() > 2 => (self.b[2] as usize, 3),
                0x82 if self.b.len() > 3 => (((self.b[2] as usize) << 8) | self.b[3] as usize, 4),
                0x83 if self.b.len() > 4 => (((self.b[2] as usize) << 16) | ((self.b[3] as usize) << 8) | self.b[4] as usize, 5),
                _ => return Err(bad()),
            };
            if self.b.len() < hdr + len {
                return Err(bad());
            }
            let v = &self.b[hdr..hdr + len];
            self.b = &self.b[hdr + len..];
            Ok(v)
        }
    }

    // OIDs (DER contents)
    pub(super) const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    pub(super) const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
    const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
    /// 1.3.6.1.4.1.11591.4.11 (RFC 7914 section 7)
    const SCRYPT: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x04, 0x0b];
    /// scrypt memory cap (128 * r * N bytes).
    const SCRYPT_MAX_MEM: usize = 256 << 20;
    const HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
    const HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
    const AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
    const AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
    const AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
    const DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];

    const PBE_MD5_DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x03];
    const PBE_SHA1_DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0a];
    const PBE_SHA1_3DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03];

    #[derive(Clone, Copy)]
    enum Pbes1 {
        Md5Des,
        Sha1Des,
        Pkcs12Sha13Des,
    }

    fn pbes1_scheme(oid: &[u8]) -> Option<Pbes1> {
        match oid {
            PBE_MD5_DES => Some(Pbes1::Md5Des),
            PBE_SHA1_DES => Some(Pbes1::Sha1Des),
            PBE_SHA1_3DES => Some(Pbes1::Pkcs12Sha13Des),
            _ => None,
        }
    }

    /// PBES1 (RFC 8018 section 6.1, PBKDF1 + single DES) and the PKCS#12
    /// scheme pbeWithSHAAnd3-KeyTripleDES-CBC (RFC 7292 appendix C), the
    /// defaults of `openssl pkcs8 -topk8` before OpenSSL 1.1.0 and of `-v1`.
    fn pbes1_decrypt(scheme: Pbes1, pass: &[u8], salt: &[u8], iterations: u32, data: &[u8]) -> Result<Vec<u8>> {
        match scheme {
            Pbes1::Md5Des | Pbes1::Sha1Des => {
                let mut dk = rstd_crypto::pbkdf1(matches!(scheme, Pbes1::Sha1Des), pass, salt, iterations);
                let (key, iv): ([u8; 8], [u8; 8]) = (dk[..8].try_into().unwrap(), dk[8..16].try_into().unwrap());
                let out = super::cbc_unpad(super::Cbc::Des, &key, &iv, data.to_vec());
                dk.iter_mut().for_each(|b| *b = 0);
                out
            }
            Pbes1::Pkcs12Sha13Des => {
                let pass = std::str::from_utf8(pass).map_err(|_| Error::Protocol("passphrase is not UTF-8".into()))?;
                let mut key = [0u8; 24];
                let mut iv = [0u8; 8];
                rstd_crypto::pkcs12_kdf_sha1(pass, salt, iterations, 1, &mut key);
                rstd_crypto::pkcs12_kdf_sha1(pass, salt, iterations, 2, &mut iv);
                let out = super::cbc_unpad(super::Cbc::Des3, &key, &iv, data.to_vec());
                key.iter_mut().for_each(|b| *b = 0);
                out
            }
        }
    }

    fn uint(b: &[u8]) -> Result<u32> {
        if b.is_empty() || b.len() > 5 || (b.len() == 5 && b[0] != 0) {
            return Err(Error::Unsupported("PBKDF2 parameter out of range".into()));
        }
        Ok(b.iter().fold(0u64, |a, &x| (a << 8) | x as u64) as u32)
    }

    /// EncryptedPrivateKeyInfo -> PrivateKeyInfo DER.
    pub(super) fn decrypt(der: &[u8], pass: &[u8]) -> Result<Vec<u8>> {
        let mut top = Der::new(der);
        let mut epki = Der::new(top.take(0x30)?);
        let mut alg = Der::new(epki.take(0x30)?);
        let data = epki.take(0x04)?;
        let alg_oid = alg.take(0x06)?;
        if let Some(scheme) = pbes1_scheme(alg_oid) {
            // PBES1 / PKCS#12 PBE: params are SEQUENCE { salt, iterations }.
            let mut p = Der::new(alg.take(0x30)?);
            let salt = p.take(0x04)?;
            let iterations = uint(p.take(0x02)?)?;
            if iterations == 0 || iterations > 10_000_000 {
                return Err(Error::Protocol("unreasonable PBE iteration count".into()));
            }
            return pbes1_decrypt(scheme, pass, salt, iterations, data);
        }
        if alg_oid != PBES2 {
            return Err(Error::Unsupported("PKCS#8 encryption scheme not supported (re-encrypt with ssh-keygen -p)".into()));
        }
        let mut params = Der::new(alg.take(0x30)?);
        let mut kdf = Der::new(params.take(0x30)?);
        let mut enc = Der::new(params.take(0x30)?);
        enum Kdf {
            Pbkdf2 { salt: Vec<u8>, iterations: u32, prf: rstd_crypto::Pbkdf2Prf },
            Scrypt { salt: Vec<u8>, n: u64, r: u32, p: u32 },
        }
        let kdf_oid = kdf.take(0x06)?;
        let mut kp = Der::new(kdf.take(0x30)?);
        let kdf = if kdf_oid == PBKDF2 {
            let salt = kp.take(0x04)?.to_vec();
            let iterations = uint(kp.take(0x02)?)?;
            if iterations == 0 || iterations > 10_000_000 {
                return Err(Error::Protocol("unreasonable PBKDF2 iteration count".into()));
            }
            if kp.peek() == Some(0x02) {
                kp.take(0x02)?; // keyLength (optional)
            }
            let prf = if kp.is_empty() {
                rstd_crypto::Pbkdf2Prf::HmacSha1
            } else {
                let mut a = Der::new(kp.take(0x30)?);
                match a.take(0x06)? {
                    HMAC_SHA256 => rstd_crypto::Pbkdf2Prf::HmacSha256,
                    HMAC_SHA1 => rstd_crypto::Pbkdf2Prf::HmacSha1,
                    _ => return Err(Error::Unsupported("PBKDF2 PRF other than HMAC-SHA256/SHA1".into())),
                }
            };
            Kdf::Pbkdf2 { salt, iterations, prf }
        } else if kdf_oid == SCRYPT {
            let salt = kp.take(0x04)?.to_vec();
            let n = uint(kp.take(0x02)?)? as u64;
            let r = uint(kp.take(0x02)?)?;
            let p = uint(kp.take(0x02)?)?;
            Kdf::Scrypt { salt, n, r, p }
        } else {
            return Err(Error::Unsupported("PKCS#8 key derivation other than PBKDF2 and scrypt".into()));
        };
        let cbc = match enc.take(0x06)? {
            AES128_CBC => super::Cbc::Aes(16),
            AES192_CBC => super::Cbc::Aes(24),
            AES256_CBC => super::Cbc::Aes(32),
            DES_EDE3_CBC => super::Cbc::Des3,
            _ => return Err(Error::Unsupported("PKCS#8 cipher other than AES-CBC and DES-EDE3-CBC".into())),
        };
        let iv = enc.take(0x04)?;
        if iv.len() != cbc.block() {
            return Err(Error::Protocol("bad CBC IV".into()));
        }
        let mut key = vec![0u8; cbc.key_len()];
        match kdf {
            Kdf::Pbkdf2 { salt, iterations, prf } => rstd_crypto::pbkdf2(prf, pass, &salt, iterations, &mut key),
            Kdf::Scrypt { salt, n, r, p } => rstd_crypto::scrypt(pass, &salt, n, r, p, SCRYPT_MAX_MEM, &mut key)
                .ok_or_else(|| Error::Unsupported(format!("scrypt parameters N={n} r={r} p={p} are invalid or need more than 256 MiB")))?,
        }
        let out = super::cbc_unpad(cbc, &key, iv, data.to_vec());
        for b in key.iter_mut() {
            *b = 0;
        }
        out
    }
}

impl PrivateKey {
    /// Unencrypted PKCS#8 `PrivateKeyInfo` holding an RSA or Ed25519 key.
    fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let wrong = || Error::Protocol("bad PKCS#8 private key (or wrong passphrase)".into());
        let mut top = pkcs8::Der::new(der);
        let mut pki = pkcs8::Der::new(top.take(0x30).map_err(|_| wrong())?);
        pki.take(0x02).map_err(|_| wrong())?;
        let mut alg = pkcs8::Der::new(pki.take(0x30)?);
        let oid = alg.take(0x06)?;
        let inner = pki.take(0x04)?;
        if oid == pkcs8::RSA {
            let k = RsaPrivateKey::from_pkcs1_der(inner).ok_or_else(|| Error::Protocol("bad or unsupported RSA private key (2048 bits or more required)".into()))?;
            return Ok(PrivateKey { kind: Kind::Rsa(k) });
        }
        if oid == pkcs8::ED25519 {
            let seed: [u8; 32] = pkcs8::Der::new(inner).take(0x04)?.try_into().map_err(|_| Error::Protocol("bad Ed25519 private key".into()))?;
            return Ok(Self::from_seed(seed));
        }
        Err(Error::Unsupported("PKCS#8 key type other than RSA and Ed25519".into()))
    }
}
