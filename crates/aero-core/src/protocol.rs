//! Node protocol clients: vless, trojan, shadowsocks (2022 + classic AEAD
//! aes-gcm/chacha), socks, http. VMess is batch 3 (protocol_vmess).
use crate::config::{BoxErr, Outbound};
use crate::stream::{
    base64_decode, base64_encode, boxed, encode_addr, encode_addr_vless, parse_uuid,
    random_bytes, BoxStream,
};
use serde_json::Value;
use sha2::Digest;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskCtx, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

fn extra_str<'a>(o: &'a Outbound, key: &str) -> Option<&'a str> {
    o.extra.get(key).and_then(Value::as_str)
}

/// After transport is up, speak the node protocol and return the stream.
/// Request header bytes for protocols that can ride ws early data.
pub fn request_header(o: &Outbound, host: &str, port: u16) -> Option<Vec<u8>> {
    match o.kind.as_str() {
        "vless" => vless_header(o, host, port).ok(),
        "trojan" => trojan_header(o, host, port).ok(),
        _ => None,
    }
}

pub async fn handshake(
    mut stream: BoxStream,
    o: &Outbound,
    host: &str,
    port: u16,
    header_sent: bool,
    direct_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<BoxStream, BoxErr> {
    match o.kind.as_str() {
        "vless" => vless(stream, o, host, port, header_sent, direct_flag).await,
        "trojan" => trojan(stream, o, host, port, header_sent).await,
        "shadowsocks" => shadowsocks(stream, o, host, port).await,
        "socks" => socks(stream, o, host, port).await,
        "http" => http_proxy(stream, o, host, port).await,
        "vmess" => crate::protocol_vmess::handshake(stream, o, host, port).await,
        _ => {
            let _ = &mut stream;
            Err(format!("unsupported outbound type {} ({})", o.kind, o.tag()).into())
        }
    }
}

fn vless_header(o: &Outbound, host: &str, port: u16) -> Result<Vec<u8>, BoxErr> {
    let flow = extra_str(o, "flow").unwrap_or("");
    if !flow.is_empty() && flow != "xtls-rprx-vision" {
        return Err(format!("unsupported vless flow {flow}").into());
    }
    let uuid = parse_uuid(extra_str(o, "uuid").ok_or("vless outbound missing uuid")?)?;
    let mut req = Vec::with_capacity(64);
    req.push(0); // version
    req.extend_from_slice(&uuid);
    if flow.is_empty() {
        req.push(0); // addon length
    } else {
        // addon protobuf: field 1 (flow) as length-delimited string
        let mut addon = vec![0x0a, flow.len() as u8];
        addon.extend_from_slice(flow.as_bytes());
        req.push(addon.len() as u8);
        req.extend_from_slice(&addon);
    }
    req.push(1); // command TCP
    // vless wants port before address, address types 1/2/3
    let addr = encode_addr_vless(host, port)?;
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&addr[..addr.len() - 2]);
    Ok(req)
}

async fn vless(
    mut stream: BoxStream,
    o: &Outbound,
    host: &str,
    port: u16,
    header_sent: bool,
    direct_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<BoxStream, BoxErr> {
    if !header_sent {
        stream.write_all(&vless_header(o, host, port)?).await?;
        stream.flush().await?;
    }
    let skipped = boxed(SkipHeaderStream {
        inner: stream,
        state: SkipState::Version,
        buf: VecDeque::new(),
    });
    if extra_str(o, "flow") == Some("xtls-rprx-vision") {
        let uuid = parse_uuid(extra_str(o, "uuid").ok_or("vless outbound missing uuid")?)?;
        Ok(boxed(VisionStream::new(skipped, uuid, direct_flag)))
    } else {
        Ok(skipped)
    }
}

enum SkipState {
    Version,
    AddonLen,
    Addon(usize),
    Done,
}

/// VLESS response header stripper.
struct SkipHeaderStream {
    inner: BoxStream,
    state: SkipState,
    buf: VecDeque<u8>,
}

impl AsyncRead for SkipHeaderStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.state {
                SkipState::Done => {
                    if !self.buf.is_empty() {
                        let n = buf.remaining().min(self.buf.len());
                        let data: Vec<u8> = self.buf.drain(..n).collect();
                        buf.put_slice(&data);
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut self.inner).poll_read(cx, buf);
                }
                _ => {
                    if self.buf.is_empty() {
                        let mut tmp = [0u8; 4096];
                        let mut rb = ReadBuf::new(&mut tmp);
                        match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                if rb.filled().is_empty() {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "vless response header eof",
                                    )));
                                }
                                self.buf.extend(rb.filled().iter().copied());
                            }
                            other => return other,
                        }
                    }
                    match self.state {
                        SkipState::Version => {
                            self.buf.pop_front();
                            self.state = SkipState::AddonLen;
                        }
                        SkipState::AddonLen => {
                            let n = self.buf.pop_front().unwrap() as usize;
                            self.state = SkipState::Addon(n);
                        }
                        SkipState::Addon(n) => {
                            let take = n.min(self.buf.len());
                            self.buf.drain(..take);
                            self.state = if take == n {
                                SkipState::Done
                            } else {
                                SkipState::Addon(n - take)
                            };
                        }
                        SkipState::Done => unreachable!(),
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SkipHeaderStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn trojan_header(o: &Outbound, host: &str, port: u16) -> Result<Vec<u8>, BoxErr> {
    let password = extra_str(o, "password").ok_or("trojan outbound missing password")?;
    let hash = sha2::Sha224::digest(password.as_bytes());
    let mut req = Vec::with_capacity(128);
    for b in hash {
        req.extend_from_slice(format!("{b:02x}").as_bytes());
    }
    req.extend_from_slice(b"\r\n");
    req.push(1); // CONNECT
    req.extend_from_slice(&encode_addr(host, port)?);
    req.extend_from_slice(b"\r\n");
    Ok(req)
}

async fn trojan(
    mut stream: BoxStream,
    o: &Outbound,
    host: &str,
    port: u16,
    header_sent: bool,
) -> Result<BoxStream, BoxErr> {
    if !header_sent {
        stream.write_all(&trojan_header(o, host, port)?).await?;
    }
    Ok(stream)
}

async fn socks(
    mut stream: BoxStream,
    o: &Outbound,
    host: &str,
    port: u16,
) -> Result<BoxStream, BoxErr> {
    let username = extra_str(o, "username");
    let password = extra_str(o, "password");
    if username.is_some() {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[1] == 0x02 {
        let u = username.unwrap_or("");
        let p = password.unwrap_or("");
        let mut auth = vec![0x01, u.len() as u8];
        auth.extend_from_slice(u.as_bytes());
        auth.push(p.len() as u8);
        auth.extend_from_slice(p.as_bytes());
        stream.write_all(&auth).await?;
        stream.read_exact(&mut resp).await?;
        if resp[1] != 0 {
            return Err("socks outbound auth failed".into());
        }
    } else if resp[1] != 0x00 {
        return Err("socks outbound: no acceptable auth method".into());
    }
    let mut req = vec![0x05, 0x01, 0x00];
    req.extend_from_slice(&encode_addr(host, port)?);
    stream.write_all(&req).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[1] != 0 {
        return Err(format!("socks outbound connect failed: reply {}", head[1]).into());
    }
    let skip = match head[3] {
        0x01 => 4,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            len[0] as usize
        }
        0x04 => 16,
        _ => return Err("socks outbound: bad address type in reply".into()),
    };
    let mut tail = vec![0u8; skip + 2];
    stream.read_exact(&mut tail).await?;
    Ok(stream)
}

async fn http_proxy(
    mut stream: BoxStream,
    o: &Outbound,
    host: &str,
    port: u16,
) -> Result<BoxStream, BoxErr> {
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(u) = extra_str(o, "username") {
        let p = extra_str(o, "password").unwrap_or("");
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(format!("{u}:{p}").as_bytes())
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    let (head, rest) = crate::transport::read_http_head(&mut stream).await?;
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(format!("http outbound CONNECT failed: HTTP {status}").into());
    }
    if rest.is_empty() {
        Ok(stream)
    } else {
        Ok(boxed(crate::transport::PrefixStream {
            prefix: VecDeque::from(rest),
            inner: stream,
        }))
    }
}

// ---------------- Shadowsocks ----------------

enum SsKind {
    Aead2022 { key_len: usize, aes256: bool },
    Classic { key_len: usize, chacha: bool },
}

fn ss_kind(method: &str) -> Result<SsKind, BoxErr> {
    Ok(match method {
        "2022-blake3-aes-128-gcm" => SsKind::Aead2022 { key_len: 16, aes256: false },
        "2022-blake3-aes-256-gcm" => SsKind::Aead2022 { key_len: 32, aes256: true },
        "2022-blake3-chacha20-ietf-poly1305" => {
            return Err("shadowsocks 2022 chacha not implemented yet".into())
        }
        "aes-128-gcm" => SsKind::Classic { key_len: 16, chacha: false },
        "aes-256-gcm" => SsKind::Classic { key_len: 32, chacha: false },
        "chacha20-ietf-poly1305" => SsKind::Classic { key_len: 32, chacha: true },
        other => return Err(format!("unsupported shadowsocks method: {other}").into()),
    })
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    use md5::Digest as _;
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = md5::Md5::new();
        h.update(&prev);
        h.update(password);
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

fn hkdf_sha1_subkey(master: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    let mut extract = Hmac::<Sha1>::new_from_slice(salt).unwrap();
    extract.update(master);
    let prk = extract.finalize().into_bytes();
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < key_len {
        let mut expand = Hmac::<Sha1>::new_from_slice(&prk).unwrap();
        expand.update(&prev);
        expand.update(b"ss-subkey");
        expand.update(&[counter]);
        prev = expand.finalize().into_bytes().to_vec();
        out.extend_from_slice(&prev);
        counter += 1;
    }
    out.truncate(key_len);
    out
}

enum Aead {
    Aes128(aes_gcm::Aes128Gcm),
    Aes256(aes_gcm::Aes256Gcm),
    ChaCha(chacha20poly1305::ChaCha20Poly1305),
}

impl Aead {
    fn new(key: &[u8], chacha: bool) -> Aead {
        use aes_gcm::KeyInit;
        if chacha {
            Aead::ChaCha(chacha20poly1305::ChaCha20Poly1305::new(
                chacha20poly1305::Key::from_slice(key),
            ))
        } else if key.len() == 16 {
            Aead::Aes128(aes_gcm::Aes128Gcm::new(aes_gcm::Key::<aes_gcm::Aes128Gcm>::from_slice(key)))
        } else {
            Aead::Aes256(aes_gcm::Aes256Gcm::new(aes_gcm::Key::<aes_gcm::Aes256Gcm>::from_slice(key)))
        }
    }
    fn seal(&self, nonce_counter: u64, plaintext: &[u8]) -> Vec<u8> {
        use aes_gcm::aead::Aead as _;
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&nonce_counter.to_le_bytes());
        match self {
            Aead::Aes128(c) => c.encrypt(aes_gcm::Nonce::from_slice(&nonce), plaintext).unwrap(),
            Aead::Aes256(c) => c.encrypt(aes_gcm::Nonce::from_slice(&nonce), plaintext).unwrap(),
            Aead::ChaCha(c) => c
                .encrypt(chacha20poly1305::Nonce::from_slice(&nonce), plaintext)
                .unwrap(),
        }
    }
    fn open(&self, nonce_counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>, BoxErr> {
        use aes_gcm::aead::Aead as _;
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&nonce_counter.to_le_bytes());
        let r = match self {
            Aead::Aes128(c) => c.decrypt(aes_gcm::Nonce::from_slice(&nonce), ciphertext),
            Aead::Aes256(c) => c.decrypt(aes_gcm::Nonce::from_slice(&nonce), ciphertext),
            Aead::ChaCha(c) => c.decrypt(chacha20poly1305::Nonce::from_slice(&nonce), ciphertext),
        };
        r.map_err(|_| "shadowsocks aead decrypt failed".into())
    }
}

struct SsStream {
    inner: BoxStream,
    enc: Aead,
    enc_nonce: u64,
    dec: Option<Aead>,
    dec_nonce: u64,
    salt_len: usize,
    chacha: bool,
    /// 2022: verify response header (type/timestamp/request-salt echo)
    verify_2022: Option<Vec<u8>>, // request salt
    master_key: Vec<u8>,
    read_raw: VecDeque<u8>,
    plain: VecDeque<u8>,
    write_buf: Vec<u8>,
    state: SsReadState,
}

#[derive(PartialEq)]
enum SsReadState {
    Salt,
    Header,       // 2022 fixed header chunk
    HeaderVar(usize), // 2022 variable chunk plaintext len
    Len,
    Payload(usize),
}

impl SsStream {
    fn seal_chunk(&mut self, data: &[u8]) {
        let len_ct = self.enc.seal(self.enc_nonce, &(data.len() as u16).to_be_bytes());
        self.enc_nonce += 1;
        let payload_ct = self.enc.seal(self.enc_nonce, data);
        self.enc_nonce += 1;
        self.write_buf.extend_from_slice(&len_ct);
        self.write_buf.extend_from_slice(&payload_ct);
    }
}

impl AsyncRead for SsStream {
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
            // how many raw bytes the current state needs
            let need = match self.state {
                SsReadState::Salt => self.salt_len,
                SsReadState::Header => (if self.salt_len == 16 { 27 } else { 43 }) + 16,
                SsReadState::HeaderVar(n) => n + 16,
                SsReadState::Len => 2 + 16,
                SsReadState::Payload(n) => n + 16,
            };
            if self.read_raw.len() < need {
                let mut tmp = [0u8; 16384];
                let mut rb = ReadBuf::new(&mut tmp);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        if rb.filled().is_empty() {
                            return Poll::Ready(Ok(())); // EOF
                        }
                        self.read_raw.extend(rb.filled().iter().copied());
                        continue;
                    }
                    other => return other,
                }
            }
            let chunk: Vec<u8> = self.read_raw.drain(..need).collect();
            let bad = |msg: &str| {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, msg.to_string())))
            };
            match self.state {
                SsReadState::Salt => {
                    let subkey = if self.verify_2022.is_some() {
                        let mut material = self.master_key.clone();
                        material.extend_from_slice(&chunk);
                        blake3::derive_key("shadowsocks 2022 session subkey", &material)
                            .to_vec()
                    } else {
                        hkdf_sha1_subkey(&self.master_key, &chunk, self.salt_len)
                    };
                    let key = if subkey.len() > self.salt_len {
                        subkey[..self.salt_len].to_vec()
                    } else {
                        subkey
                    };
                    self.dec = Some(Aead::new(&key, self.chacha));
                    self.state = if self.verify_2022.is_some() {
                        SsReadState::Header
                    } else {
                        SsReadState::Len
                    };
                }
                SsReadState::Header => {
                    let dec = self.dec.as_ref().unwrap();
                    let plain = match dec.open(self.dec_nonce, &chunk) {
                        Ok(p) => p,
                        Err(e) => return bad(&e.to_string()),
                    };
                    self.dec_nonce += 1;
                    // type(1) timestamp(8) request-salt(key_len) length(2)
                    if plain[0] != 1 {
                        return bad("ss2022 response header type != 1");
                    }
                    let echo = &plain[9..9 + self.salt_len];
                    if let Some(req_salt) = &self.verify_2022 {
                        if echo != req_salt.as_slice() {
                            return bad("ss2022 response salt echo mismatch");
                        }
                    }
                    let var_len =
                        u16::from_be_bytes([plain[plain.len() - 2], plain[plain.len() - 1]])
                            as usize;
                    self.state = SsReadState::HeaderVar(var_len);
                }
                SsReadState::HeaderVar(_) => {
                    let dec = self.dec.as_ref().unwrap();
                    match dec.open(self.dec_nonce, &chunk) {
                        Ok(p) => {
                            self.dec_nonce += 1;
                            self.plain.extend(p);
                            self.state = SsReadState::Len;
                        }
                        Err(e) => return bad(&e.to_string()),
                    }
                }
                SsReadState::Len => {
                    let dec = self.dec.as_ref().unwrap();
                    match dec.open(self.dec_nonce, &chunk) {
                        Ok(p) => {
                            self.dec_nonce += 1;
                            let n = u16::from_be_bytes([p[0], p[1]]) as usize & 0x3fff;
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            self.state = SsReadState::Payload(n);
                        }
                        Err(e) => return bad(&e.to_string()),
                    }
                }
                SsReadState::Payload(_) => {
                    let dec = self.dec.as_ref().unwrap();
                    match dec.open(self.dec_nonce, &chunk) {
                        Ok(p) => {
                            self.dec_nonce += 1;
                            self.plain.extend(p);
                            self.state = SsReadState::Len;
                        }
                        Err(e) => return bad(&e.to_string()),
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Same buffering contract as WsStream: accept into internal
        // buffer, never Pending after sealing (retry would re-seal).
        if self.write_buf.len() > 262144 {
            match self.as_mut().poll_flush(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(0x3fff);
        self.seal_chunk(&buf[..n]);
        let data = std::mem::take(&mut self.write_buf);
        match Pin::new(&mut self.inner).poll_write(cx, &data) {
            Poll::Ready(Ok(w)) => {
                if w < data.len() {
                    self.write_buf = data[w..].to_vec();
                }
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                self.write_buf = data;
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let data = std::mem::take(&mut self.write_buf);
            match Pin::new(&mut self.inner).poll_write(cx, &data) {
                Poll::Ready(Ok(w)) => {
                    if w < data.len() {
                        self.write_buf = data[w..].to_vec();
                        return Poll::Pending;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    self.write_buf = data;
                    return Poll::Pending;
                }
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

async fn shadowsocks(
    mut stream: BoxStream,
    o: &Outbound,
    host: &str,
    port: u16,
) -> Result<BoxStream, BoxErr> {
    let method = extra_str(o, "method").ok_or("shadowsocks outbound missing method")?;
    let password = extra_str(o, "password").ok_or("shadowsocks outbound missing password")?;
    let addr = encode_addr(host, port)?;
    match ss_kind(method)? {
        SsKind::Aead2022 { key_len, aes256 } => {
            let _ = aes256;
            let master = base64_decode(password)?;
            if master.len() != key_len {
                return Err(format!(
                    "shadowsocks 2022 password must decode to {key_len} bytes, got {}",
                    master.len()
                )
                .into());
            }
            let salt = random_bytes(key_len);
            let mut material = master.clone();
            material.extend_from_slice(&salt);
            let subkey =
                blake3::derive_key("shadowsocks 2022 session subkey", &material).to_vec();
            let enc = Aead::new(&subkey[..key_len], false);
            // variable header: addr + padding_len(2) + padding
            // (padding required when no initial payload follows)
            let padding = random_bytes(64);
            let mut var = addr.clone();
            var.extend_from_slice(&(padding.len() as u16).to_be_bytes());
            var.extend_from_slice(&padding);
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut fixed = vec![0u8];
            fixed.extend_from_slice(&timestamp.to_be_bytes());
            fixed.extend_from_slice(&(var.len() as u16).to_be_bytes());
            let mut out = salt.clone();
            out.extend_from_slice(&enc.seal(0, &fixed));
            out.extend_from_slice(&enc.seal(1, &var));
            stream.write_all(&out).await?;
            Ok(boxed(SsStream {
                inner: stream,
                enc,
                enc_nonce: 2,
                dec: None,
                dec_nonce: 0,
                salt_len: key_len,
                chacha: false,
                verify_2022: Some(salt),
                master_key: master,
                read_raw: VecDeque::new(),
                plain: VecDeque::new(),
                write_buf: Vec::new(),
                state: SsReadState::Salt,
            }))
        }
        SsKind::Classic { key_len, chacha } => {
            let master = evp_bytes_to_key(password.as_bytes(), key_len);
            let salt = random_bytes(key_len);
            let subkey = hkdf_sha1_subkey(&master, &salt, key_len);
            let mut ss = SsStream {
                inner: stream,
                enc: Aead::new(&subkey, chacha),
                enc_nonce: 0,
                dec: None,
                dec_nonce: 0,
                salt_len: key_len,
                chacha,
                verify_2022: None,
                master_key: master,
                read_raw: VecDeque::new(),
                plain: VecDeque::new(),
                write_buf: Vec::new(),
                state: SsReadState::Salt,
            };
            ss.write_buf.extend_from_slice(&salt);
            ss.seal_chunk(&addr);
            let data = std::mem::take(&mut ss.write_buf);
            ss.inner.write_all(&data).await?;
            Ok(boxed(ss))
        }
    }
}

// ---------------- XTLS Vision padding ----------------
// Block: command(1) || content_len(2 BE) || padding_len(2 BE) ||
// content || padding. Commands: 0 continue, 1 end padding, 2 direct.
struct VisionStream {
    inner: BoxStream,
    direct_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    uuid: [u8; 16],
    wrote_uuid: bool,
    read_uuid: bool,
    write_done: bool,
    write_total: usize,
    write_buf: Vec<u8>,
    pending: Vec<u8>,
    read_raw: VecDeque<u8>,
    plain: VecDeque<u8>,
    read_done: bool,
    eof: bool,
}

impl VisionStream {
    fn new(
        inner: BoxStream,
        uuid: [u8; 16],
        direct_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ) -> Self {
        VisionStream {
            inner,
            direct_flag,
            uuid,
            wrote_uuid: false,
            read_uuid: false,
            write_done: false,
            write_total: 0,
            write_buf: Vec::new(),
            pending: Vec::new(),
            read_raw: VecDeque::new(),
            plain: VecDeque::new(),
            read_done: false,
            eof: false,
        }
    }
    fn decode(&mut self) -> io::Result<bool> {
        if self.read_done {
            if self.read_raw.is_empty() {
                return Ok(false);
            }
            self.plain.extend(self.read_raw.drain(..));
            return Ok(true);
        }
        if !self.read_uuid {
            if self.read_raw.len() < 16 {
                return Ok(false);
            }
            if self.read_raw.iter().take(16).eq(self.uuid.iter()) {
                self.read_raw.drain(..16);
            }
            self.read_uuid = true;
        }
        if self.read_raw.len() < 5 {
            return Ok(false);
        }
        let cmd = self.read_raw[0];
        let content_len =
            u16::from_be_bytes([self.read_raw[1], self.read_raw[2]]) as usize;
        let pad_len = u16::from_be_bytes([self.read_raw[3], self.read_raw[4]]) as usize;
        if self.read_raw.len() < 5 + content_len + pad_len {
            return Ok(false);
        }
        self.read_raw.drain(..5);
        let content: Vec<u8> = self.read_raw.drain(..content_len).collect();
        self.read_raw.drain(..pad_len);
        self.plain.extend(content);
        if cmd == 1 || cmd == 2 {
            self.read_done = true;
        }
        if cmd == 2 {
            // Direct splice: peer now sends raw inner-TLS records.
            if let Some(flag) = &self.direct_flag {
                flag.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        Ok(true)
    }
}

impl AsyncRead for VisionStream {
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
            if self.eof {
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
                        return Poll::Ready(Ok(()));
                    }
                    self.read_raw.extend(rb.filled().iter().copied());
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_buf.len() > 256 * 1024 {
            return Poll::Pending;
        }
        self.write_buf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        if !self.write_buf.is_empty() {
            let data = std::mem::take(&mut self.write_buf);
            if self.write_done {
                self.pending.extend_from_slice(&data);
            } else {
                // Pad early packets; end padding once enough content sent.
                let mut out = Vec::new();
                if !self.wrote_uuid {
                    out.extend_from_slice(&self.uuid);
                    self.wrote_uuid = true;
                }
                for chunk in data.chunks(8192) {
                    self.write_total += chunk.len();
                    let end = true; // end padding immediately: avoids XTLS direct splice, plain TLS framing throughout
                    let pad_len = if end {
                        0
                    } else {
                        64 + (random_bytes(1)[0] as usize % 256)
                    };
                    out.push(if end { 1 } else { 0 });
                    out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                    out.extend_from_slice(&(pad_len as u16).to_be_bytes());
                    out.extend_from_slice(chunk);
                    out.extend_from_slice(&random_bytes(pad_len));
                    if end {
                        self.write_done = true;
                    }
                }
                self.pending.extend_from_slice(&out);
            }
        }
        while !self.pending.is_empty() {
            let data = self.pending.clone();
            match Pin::new(&mut self.inner).poll_write(cx, &data) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending.drain(..n);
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
