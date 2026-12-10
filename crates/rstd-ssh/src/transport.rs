//! SSH binary packet protocol (RFC 4253 §6) over a byte stream, with
//! optional chacha20-poly1305@openssh.com protection per direction.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;

use rstd_crypto::{os_random, OpenSshChaCha};

use crate::wire::{proto, Error, Result};

/// Largest packet we accept (RFC 4253 requires at least 35000).
const MAX_PACKET: usize = 256 * 1024;

pub(crate) struct Transport {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    pub tx_seq: u32,
    pub rx_seq: u32,
    /// Bytes sent plus received since the last key exchange.
    pub bytes: u64,
    tx: Option<OpenSshChaCha>,
    rx: Option<OpenSshChaCha>,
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

    pub fn set_tx(&mut self, c: OpenSshChaCha) {
        self.tx = Some(c);
    }
    pub fn set_rx(&mut self, c: OpenSshChaCha) {
        self.rx = Some(c);
    }

    pub fn send(&mut self, payload: &[u8]) -> Result<()> {
        let aead = self.tx.is_some();
        // With the AEAD the 4-byte length is not part of block alignment.
        let head = if aead { 1 } else { 5 };
        let mut pad = 8 - (head + payload.len()) % 8;
        if pad < 4 {
            pad += 8;
        }
        let mut pkt = Vec::with_capacity(5 + payload.len() + pad + 16);
        pkt.extend_from_slice(&((1 + payload.len() + pad) as u32).to_be_bytes());
        pkt.push(pad as u8);
        pkt.extend_from_slice(payload);
        let mut padding = vec![0u8; pad];
        os_random(&mut padding);
        pkt.extend_from_slice(&padding);
        let out = match &self.tx {
            Some(c) => c.seal(self.tx_seq as u64, &pkt),
            None => pkt,
        };
        self.writer.write_all(&out)?;
        self.bytes += out.len() as u64;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        Ok(())
    }

    pub fn recv(&mut self) -> Result<Vec<u8>> {
        let mut head = [0u8; 4];
        self.reader.read_exact(&mut head)?;
        let body = match &self.rx {
            Some(c) => {
                let len = c.decrypt_length(self.rx_seq as u64, &head) as usize;
                if !(8..=MAX_PACKET).contains(&len) || len % 8 != 0 {
                    return proto(format!("bad packet length {len}"));
                }
                let mut all = vec![0u8; 4 + len + 16];
                all[..4].copy_from_slice(&head);
                self.reader.read_exact(&mut all[4..])?;
                let plain = c.open(self.rx_seq as u64, &all).ok_or(Error::Mac)?;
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
        self.bytes += 4 + body.len() as u64;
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
