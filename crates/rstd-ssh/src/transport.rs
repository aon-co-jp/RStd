//! SSH binary packet protocol (RFC 4253 §6) over a byte stream, with
//! per-direction protection: chacha20-poly1305@openssh.com, or aes128/256-ctr
//! with hmac-sha2-256/512 (RFC 4344 / RFC 6668), either the classic
//! MAC-then-encrypt layout or OpenSSH's encrypt-then-MAC (`-etm@openssh.com`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;

use rstd_crypto::{ct_eq, os_random, AesCtr, HmacSha256, HmacSha512, OpenSshChaCha};

use crate::wire::{proto, Error, Result};

/// Largest packet we accept (RFC 4253 requires at least 35000).
const MAX_PACKET: usize = 256 * 1024;

/// Keys and state for one direction.
pub(crate) enum Cipher {
    ChaCha(OpenSshChaCha),
    Ctr { ctr: AesCtr, mac_key: Vec<u8>, sha512: bool, etm: bool },
}

impl Cipher {
    fn mac_len(&self) -> usize {
        match self {
            Cipher::ChaCha(_) => 16,
            Cipher::Ctr { sha512: true, .. } => 64,
            Cipher::Ctr { .. } => 32,
        }
    }
}

fn hmac(key: &[u8], sha512: bool, seq: u32, parts: &[&[u8]]) -> Vec<u8> {
    if sha512 {
        let mut m = HmacSha512::new(key);
        m.update(&seq.to_be_bytes());
        for p in parts {
            m.update(p);
        }
        m.finalize().to_vec()
    } else {
        let mut m = HmacSha256::new(key);
        m.update(&seq.to_be_bytes());
        for p in parts {
            m.update(p);
        }
        m.finalize().to_vec()
    }
}

pub(crate) struct Transport {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    pub tx_seq: u32,
    pub rx_seq: u32,
    /// Bytes sent plus received since the last key exchange.
    pub bytes: u64,
    tx: Option<Cipher>,
    rx: Option<Cipher>,
}

impl Transport {
    pub fn new(stream: TcpStream) -> Result<Self> {
        let writer = stream.try_clone()?;
        Ok(Transport { reader: BufReader::new(stream), writer, tx_seq: 0, rx_seq: 0, bytes: 0, tx: None, rx: None })
    }

    /// Send our identification string and read the server's (RFC 4253 §4.2).
    pub fn exchange_versions(&mut self, ours: &str) -> Result<String> {
        self.writer.write_all(format!("{ours}\r\n").as_bytes())?;
        for _ in 0..64 {
            let mut line = Vec::new();
            (&mut self.reader).take(256).read_until(b'\n', &mut line)?;
            if line.is_empty() {
                return proto("connection closed during version exchange");
            }
            if !line.ends_with(b"\n") {
                return proto("identification line too long");
            }
            while matches!(line.last(), Some(b'\n' | b'\r')) {
                line.pop();
            }
            if line.starts_with(b"SSH-") {
                let v = String::from_utf8(line).or_else(|_| proto("non-UTF-8 identification"))?;
                if !(v.starts_with("SSH-2.0-") || v.starts_with("SSH-1.99-")) {
                    return Err(Error::Unsupported(format!("server protocol {v}")));
                }
                return Ok(v);
            }
        }
        proto("no SSH identification line from server")
    }

    pub fn set_tx(&mut self, c: Cipher) {
        self.tx = Some(c);
    }
    pub fn set_rx(&mut self, c: Cipher) {
        self.rx = Some(c);
    }

    pub fn send(&mut self, payload: &[u8]) -> Result<()> {
        // (block size, bytes before the payload that count toward alignment)
        let (block, head) = match &self.tx {
            None => (8, 5),
            Some(Cipher::ChaCha(_)) => (8, 1),
            Some(Cipher::Ctr { etm: true, .. }) => (16, 1),
            Some(Cipher::Ctr { etm: false, .. }) => (16, 5),
        };
        let mut pad = block - (head + payload.len()) % block;
        if pad < 4 {
            pad += block;
        }
        let mut pkt = Vec::with_capacity(5 + payload.len() + pad + 64);
        pkt.extend_from_slice(&((1 + payload.len() + pad) as u32).to_be_bytes());
        pkt.push(pad as u8);
        pkt.extend_from_slice(payload);
        let mut padding = vec![0u8; pad];
        os_random(&mut padding);
        pkt.extend_from_slice(&padding);
        let seq = self.tx_seq;
        let out = match &mut self.tx {
            None => pkt,
            Some(Cipher::ChaCha(c)) => c.seal(seq as u64, &pkt),
            Some(Cipher::Ctr { ctr, mac_key, sha512, etm: true }) => {
                ctr.apply(&mut pkt[4..]);
                let tag = hmac(mac_key, *sha512, seq, &[&pkt]);
                pkt.extend_from_slice(&tag);
                pkt
            }
            Some(Cipher::Ctr { ctr, mac_key, sha512, etm: false }) => {
                let tag = hmac(mac_key, *sha512, seq, &[&pkt]);
                ctr.apply(&mut pkt);
                pkt.extend_from_slice(&tag);
                pkt
            }
        };
        self.writer.write_all(&out)?;
        self.bytes += out.len() as u64;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        Ok(())
    }

    pub fn recv(&mut self) -> Result<Vec<u8>> {
        let seq = self.rx_seq;
        let mut head = [0u8; 4];
        self.reader.read_exact(&mut head)?;
        let mac_len = self.rx.as_ref().map(Cipher::mac_len).unwrap_or(0);
        let body = match &mut self.rx {
            Some(Cipher::ChaCha(c)) => {
                let len = c.decrypt_length(seq as u64, &head) as usize;
                if !(8..=MAX_PACKET).contains(&len) || len % 8 != 0 {
                    return proto(format!("bad packet length {len}"));
                }
                let mut all = vec![0u8; 4 + len + 16];
                all[..4].copy_from_slice(&head);
                self.reader.read_exact(&mut all[4..])?;
                let plain = c.open(seq as u64, &all).ok_or(Error::Mac)?;
                plain[4..].to_vec()
            }
            Some(Cipher::Ctr { ctr, mac_key, sha512, etm: true }) => {
                // Length is in the clear; check the MAC before decrypting.
                let len = u32::from_be_bytes(head) as usize;
                if !(16..=MAX_PACKET).contains(&len) || len % 16 != 0 {
                    return proto(format!("bad packet length {len}"));
                }
                let mut rest = vec![0u8; len + mac_len];
                self.reader.read_exact(&mut rest)?;
                let (ct, tag) = rest.split_at_mut(len);
                if !ct_eq(&hmac(mac_key, *sha512, seq, &[&head, ct]), tag) {
                    return Err(Error::Mac);
                }
                ctr.apply(ct);
                ct.to_vec()
            }
            Some(Cipher::Ctr { ctr, mac_key, sha512, etm: false }) => {
                // Decrypt the first block to learn the length.
                let mut first = [0u8; 16];
                first[..4].copy_from_slice(&head);
                self.reader.read_exact(&mut first[4..])?;
                ctr.apply(&mut first);
                let len = u32::from_be_bytes(first[..4].try_into().unwrap()) as usize;
                if !(12..=MAX_PACKET).contains(&len) || (len + 4) % 16 != 0 {
                    return proto(format!("bad packet length {len}"));
                }
                let mut plain = vec![0u8; 4 + len];
                plain[..16].copy_from_slice(&first);
                let mut tag = vec![0u8; mac_len];
                self.reader.read_exact(&mut plain[16..])?;
                self.reader.read_exact(&mut tag)?;
                ctr.apply(&mut plain[16..]);
                if !ct_eq(&hmac(mac_key, *sha512, seq, &[&plain]), &tag) {
                    return Err(Error::Mac);
                }
                plain[4..].to_vec()
            }
            None => {
                let len = u32::from_be_bytes(head) as usize;
                if !(12..=MAX_PACKET).contains(&len) || (len + 4) % 8 != 0 {
                    return proto(format!("bad packet length {len}"));
                }
                let mut b = vec![0u8; len];
                self.reader.read_exact(&mut b)?;
                b
            }
        };
        self.rx_seq = self.rx_seq.wrapping_add(1);
        self.bytes += (4 + body.len() + mac_len) as u64;
        let pad = body[0] as usize;
        if pad < 4 || pad + 1 > body.len() {
            return proto("bad padding length");
        }
        Ok(body[1..body.len() - pad].to_vec())
    }

    pub fn shutdown(&mut self) {
        let _ = self.writer.shutdown(std::net::Shutdown::Both);
    }
}
