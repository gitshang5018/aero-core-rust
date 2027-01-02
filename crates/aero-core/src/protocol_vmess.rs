//! VMess AEAD client (alterId=0 only), hand-written per VMess spec.
//! Wire: EAuID(16) || ALength(18) || ConnNonce(8) || AHeader || chunks.
//! Client requests minimal options (chunk stream only); response decoding
//! handles masking+padding if the server sets them.
use crate::config::{BoxErr, Outbound};
use crate::stream::{boxed, encode_addr_vless, parse_uuid, random_bytes, BoxStream};
use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Key as GcmKey, Nonce as GcmNonce};
use chacha20poly1305::{ChaCha20Poly1305, Key as ChaKey, Nonce as ChaNonce};
use md5::Digest as _;
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, XofReader};
use sha3::Shake128;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskCtx, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

enum HashFn {
    Sha256,
    Hmac(Box<HashFn>, Vec<u8>),
}

impl HashFn {
    fn hash(&self, data: &[u8]) -> [u8; 32] {
        match self {
            HashFn::Sha256 => Sha256::digest(data).into(),
            HashFn::Hmac(prev, key) => hmac_with(prev, key, data),
        }
    }
}

fn hmac_with(hash: &HashFn, key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&hash.hash(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = hash.hash(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    hash.hash(&outer)
}

/// VMess AEAD KDF: nested HMAC chain, innermost key "VMess AEAD KDF",
/// then each path element wraps the hash function; final hash over key.
fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut hash = HashFn::Hmac(Box::new(HashFn::Sha256), b"VMess AEAD KDF".to_vec());
    for p in path {
        hash = HashFn::Hmac(Box::new(hash), p.to_vec());
    }
    hash.hash(key)
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    kdf(key, path)[..16].try_into().unwrap()
}

fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    kdf(key, path)[..12].try_into().unwrap()
}

#[derive(Clone, Copy, PartialEq)]
enum Security {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl Security {
    fn id(self) -> u8 {
        match self {
            Security::Aes128Gcm => 3,
            Security::ChaCha20Poly1305 => 4,
        }
    }
    fn chacha_key(key: &[u8; 16]) -> [u8; 32] {
        let k1 = md5::Md5::digest(key);
        let k2 = md5::Md5::digest(k1);
        let mut full = [0u8; 32];
        full[..16].copy_from_slice(&k1);
        full[16..].copy_from_slice(&k2);
        full
    }
    fn encrypt(self, key: &[u8; 16], nonce: &[u8; 12], plain: &[u8]) -> Vec<u8> {
        match self {
            Security::Aes128Gcm => Aes128Gcm::new(GcmKey::<Aes128Gcm>::from_slice(key))
                .encrypt(GcmNonce::from_slice(nonce), plain)
                .unwrap(),
            Security::ChaCha20Poly1305 => {
                ChaCha20Poly1305::new(ChaKey::from_slice(&Self::chacha_key(key)))
                    .encrypt(ChaNonce::from_slice(nonce), plain)
                    .unwrap()
            }
        }
    }
    fn decrypt(
        self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        cipher_text: &[u8],
    ) -> Result<Vec<u8>, BoxErr> {
        match self {
            Security::Aes128Gcm => Aes128Gcm::new(GcmKey::<Aes128Gcm>::from_slice(key))
                .decrypt(GcmNonce::from_slice(nonce), cipher_text)
                .map_err(|_| "vmess chunk decrypt failed".into()),
            Security::ChaCha20Poly1305 => {
                ChaCha20Poly1305::new(ChaKey::from_slice(&Self::chacha_key(key)))
                    .decrypt(ChaNonce::from_slice(nonce), cipher_text)
                    .map_err(|_| "vmess chunk decrypt failed".into())
            }
        }
    }
}

fn chunk_nonce(count: u16, iv: &[u8; 16]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..2].copy_from_slice(&count.to_be_bytes());
    nonce[2..].copy_from_slice(&iv[2..12]);
    nonce
}

pub async fn handshake(
    mut stream: BoxStream,
    o: &Outbound,
    host: &str,
    port: u16,
) -> Result<BoxStream, BoxErr> {
    if let Some(alter) = o.extra.get("alter_id").and_then(|v| v.as_u64()) {
        if alter > 0 {
            return Err("vmess alter_id > 0 not supported (AEAD only)".into());
        }
    }
    let uuid_str = o
        .extra
        .get("uuid")
        .and_then(|v| v.as_str())
        .ok_or("vmess outbound missing uuid")?;
    let uuid = parse_uuid(uuid_str)?;
    let security = match o
        .extra
        .get("security")
        .and_then(|v| v.as_str())
        .unwrap_or("auto")
    {
        "aes-128-gcm" | "auto" => Security::Aes128Gcm,
        "chacha20-poly1305" => Security::ChaCha20Poly1305,
        other => return Err(format!("unsupported vmess security: {other}").into()),
    };

    let mut md = md5::Md5::new();
    md5::Digest::update(&mut md, uuid);
    md5::Digest::update(&mut md, b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let cmd_key: [u8; 16] = md.finalize().into();

    let body_iv: [u8; 16] = random_bytes(16).try_into().unwrap();
    let body_key: [u8; 16] = random_bytes(16).try_into().unwrap();
    let resp_auth_v = random_bytes(1)[0];
    let option: u8 = 0x01;

    let mut inner = Vec::with_capacity(64);
    inner.push(1);
    inner.extend_from_slice(&body_iv);
    inner.extend_from_slice(&body_key);
    inner.push(resp_auth_v);
    inner.push(option);
    inner.push(security.id()); // padding len high nibble (0), security low nibble
    inner.push(0);
    inner.push(1);
    inner.extend_from_slice(&port.to_be_bytes());
    let addr = encode_addr_vless(host, port)?;
    inner.extend_from_slice(&addr[..addr.len() - 2]);
    let mut fnv: u32 = 0x811c9dc5;
    for b in &inner {
        fnv ^= *b as u32;
        fnv = fnv.wrapping_mul(0x01000193);
    }
    inner.extend_from_slice(&fnv.to_be_bytes());

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut auid_plain = Vec::with_capacity(16);
    auid_plain.extend_from_slice(&ts.to_be_bytes());
    auid_plain.extend_from_slice(&random_bytes(4));
    let crc = crc32fast::hash(&auid_plain);
    auid_plain.extend_from_slice(&crc.to_be_bytes());
    let auid_key = kdf16(&cmd_key, &[b"AES Auth ID Encryption"]);
    let cipher = aes::Aes128::new_from_slice(&auid_key).unwrap();
    let mut block = aes::Block::clone_from_slice(&auid_plain);
    cipher.encrypt_block(&mut block);
    let eauid: [u8; 16] = block.into();

    let conn_nonce: [u8; 8] = random_bytes(8).try_into().unwrap();

    let len_key = kdf16(
        &cmd_key,
        &[b"VMess Header AEAD Key_Length", &eauid, &conn_nonce],
    );
    let len_nonce = kdf12(
        &cmd_key,
        &[b"VMess Header AEAD Nonce_Length", &eauid, &conn_nonce],
    );
    let enc_len = Aes128Gcm::new(GcmKey::<Aes128Gcm>::from_slice(&len_key))
        .encrypt(
            GcmNonce::from_slice(&len_nonce),
            Payload {
                msg: &(inner.len() as u16).to_be_bytes(),
                aad: &eauid,
            },
        )
        .unwrap();

    let hdr_key = kdf16(&cmd_key, &[b"VMess Header AEAD Key", &eauid, &conn_nonce]);
    let hdr_nonce = kdf12(
        &cmd_key,
        &[b"VMess Header AEAD Nonce", &eauid, &conn_nonce],
    );
    let enc_hdr = Aes128Gcm::new(GcmKey::<Aes128Gcm>::from_slice(&hdr_key))
        .encrypt(
            GcmNonce::from_slice(&hdr_nonce),
            Payload {
                msg: &inner,
                aad: &eauid,
            },
        )
        .unwrap();

    let mut wire = Vec::with_capacity(16 + 18 + 8 + enc_hdr.len());
    wire.extend_from_slice(&eauid);
    wire.extend_from_slice(&enc_len);
    wire.extend_from_slice(&conn_nonce);
    wire.extend_from_slice(&enc_hdr);
    stream.write_all(&wire).await?;
    stream.flush().await?;

    let resp_key: [u8; 16] = Sha256::digest(body_key)[..16].try_into().unwrap();
    let resp_iv: [u8; 16] = Sha256::digest(body_iv)[..16].try_into().unwrap();

    Ok(boxed(VmessStream {
        inner: stream,
        security,
        req_key: body_key,
        req_iv: body_iv,
        resp_key,
        resp_iv,
        resp_auth_v,
        write_count: 0,
        write_buf: Vec::new(),
        pending_frame: Vec::new(),
        read_state: ReadState::RespHeaderLen,
        read_raw: VecDeque::new(),
        plain: VecDeque::new(),
        read_count: 0,
        resp_option: 0,
        pending_pad: 0,
        shake: None,
        eof: false,
    }))
}

enum ReadState {
    RespHeaderLen,
    RespHeader(usize),
    ChunkLen,
    ChunkData(usize),
    ChunkPadding(usize),
    Done,
}

struct VmessStream {
    inner: BoxStream,
    security: Security,
    req_key: [u8; 16],
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_auth_v: u8,
    write_count: u16,
    write_buf: Vec<u8>,
    pending_frame: Vec<u8>,
    read_state: ReadState,
    read_raw: VecDeque<u8>,
    plain: VecDeque<u8>,
    read_count: u16,
    resp_option: u8,
    pending_pad: usize,
    shake: Option<sha3::Shake128Reader>,
    eof: bool,
}

impl VmessStream {
    fn shake_byte(&mut self) -> u8 {
        if self.shake.is_none() {
            let mut h = Shake128::default();
            sha3::digest::Update::update(&mut h, &self.resp_iv);
            self.shake = Some(h.finalize_xof());
        }
        let mut b = [0u8; 1];
        self.shake.as_mut().unwrap().read(&mut b);
        b[0]
    }

    fn decode(&mut self) -> io::Result<bool> {
        match self.read_state {
            ReadState::RespHeaderLen => {
                if self.read_raw.len() < 18 {
                    return Ok(false);
                }
                let enc: Vec<u8> = self.read_raw.drain(..18).collect();
                let key = kdf16(&self.resp_key, &[b"AEAD Resp Header Len Key"]);
                let nonce = kdf12(&self.resp_iv, &[b"AEAD Resp Header Len IV"]);
                let plain = Aes128Gcm::new(GcmKey::<Aes128Gcm>::from_slice(&key))
                    .decrypt(GcmNonce::from_slice(&nonce), enc.as_slice())
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "vmess resp header len")
                    })?;
                let len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
                self.read_state = ReadState::RespHeader(len + 16);
                Ok(true)
            }
            ReadState::RespHeader(n) => {
                if self.read_raw.len() < n {
                    return Ok(false);
                }
                let enc: Vec<u8> = self.read_raw.drain(..n).collect();
                let key = kdf16(&self.resp_key, &[b"AEAD Resp Header Key"]);
                let nonce = kdf12(&self.resp_iv, &[b"AEAD Resp Header IV"]);
                let plain = Aes128Gcm::new(GcmKey::<Aes128Gcm>::from_slice(&key))
                    .decrypt(GcmNonce::from_slice(&nonce), enc.as_slice())
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "vmess resp header")
                    })?;
                if plain.is_empty() || plain[0] != self.resp_auth_v {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vmess resp auth mismatch",
                    ));
                }
                self.resp_option = if plain.len() > 1 { plain[1] } else { 0 };
                self.read_state = ReadState::ChunkLen;
                Ok(true)
            }
            ReadState::ChunkLen => {
                if self.read_raw.len() < 2 {
                    return Ok(false);
                }
                let mut len = u16::from_be_bytes([self.read_raw[0], self.read_raw[1]]) as usize;
                self.read_raw.drain(..2);
                self.pending_pad = 0;
                if self.resp_option & 0x0c != 0 {
                    self.pending_pad = (self.shake_byte() % 64) as usize;
                }
                if self.resp_option & 0x04 != 0 {
                    let hi = self.shake_byte();
                    let lo = self.shake_byte();
                    len ^= u16::from_be_bytes([hi, lo]) as usize;
                }
                self.read_state = if len == 0 {
                    ReadState::Done
                } else {
                    ReadState::ChunkData(len)
                };
                Ok(true)
            }
            ReadState::ChunkData(n) => {
                if self.read_raw.len() < n {
                    return Ok(false);
                }
                let enc: Vec<u8> = self.read_raw.drain(..n).collect();
                let nonce = chunk_nonce(self.read_count, &self.resp_iv);
                self.read_count = self.read_count.wrapping_add(1);
                let plain = self
                    .security
                    .decrypt(&self.resp_key, &nonce, &enc)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                self.plain.extend(plain);
                let pad = self.pending_pad;
                self.pending_pad = 0;
                self.read_state = if pad > 0 {
                    ReadState::ChunkPadding(pad)
                } else {
                    ReadState::ChunkLen
                };
                Ok(true)
            }
            ReadState::ChunkPadding(n) => {
                if self.read_raw.len() < n {
                    return Ok(false);
                }
                self.read_raw.drain(..n);
                self.read_state = ReadState::ChunkLen;
                Ok(true)
            }
            ReadState::Done => Ok(false),
        }
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.plain.is_empty() {
                let n = buf.remaining().min(self.plain.len());
                let data: Vec<u8> = self.plain.drain(..n).collect();
                buf.put_slice(&data);
                return Poll::Ready(Ok(()));
            }
            if matches!(self.read_state, ReadState::Done) || self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.decode() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            let mut tmp = [0u8; 16384];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        self.eof = true;
                        if self.plain.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                    } else {
                        self.read_raw.extend(rb.filled().iter().copied());
                    }
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_buf.len() > 256 * 1024 {
            return Poll::Pending;
        }
        self.write_buf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        if self.pending_frame.is_empty() && !self.write_buf.is_empty() {
            let data = std::mem::take(&mut self.write_buf);
            let mut frame = Vec::with_capacity(data.len() + 64);
            for chunk in data.chunks(16384) {
                let nonce = chunk_nonce(self.write_count, &self.req_iv);
                self.write_count = self.write_count.wrapping_add(1);
                let enc = self.security.encrypt(&self.req_key, &nonce, chunk);
                frame.extend_from_slice(&(enc.len() as u16).to_be_bytes());
                frame.extend_from_slice(&enc);
            }
            self.pending_frame = frame;
        }
        while !self.pending_frame.is_empty() {
            let frame = self.pending_frame.clone();
            match Pin::new(&mut self.inner).poll_write(cx, &frame) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_frame.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}
