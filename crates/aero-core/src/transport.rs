//! V2Ray-style transports over an established (possibly TLS) stream:
//! ws, httpupgrade, grpc (gun-lite over h2), http (h2 POST stream).
//! xhttp is batch 2 in transport_xhttp.
use crate::config::BoxErr;
use crate::stream::{base64_encode, boxed, random_bytes, BoxStream};
use bytes::Bytes;
use serde_json::Value;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskCtx, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

#[derive(Clone)]
pub struct TransportOptions {
    pub kind: Option<String>,
    pub path: String,
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
    pub service_name: String,
    pub mode: Option<String>,
    pub max_early_data: usize,
    pub early_data_header_name: String,
}

impl TransportOptions {
    pub fn from_value(v: Option<&Value>) -> TransportOptions {
        let get = |k: &str| v.and_then(|t| t.get(k));
        let headers = get("headers")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        // http transport host is an array, xhttp/httpupgrade a string
        let host = match get("host") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Array(a)) => a.first().and_then(Value::as_str).map(String::from),
            _ => None,
        };
        TransportOptions {
            kind: get("type").and_then(Value::as_str).map(String::from),
            path: get("path").and_then(Value::as_str).unwrap_or("/").to_string(),
            host,
            headers,
            service_name: get("service_name")
                .and_then(Value::as_str)
                .unwrap_or("grpc")
                .to_string(),
            mode: get("mode").and_then(Value::as_str).map(String::from),
            max_early_data: get("max_early_data").and_then(Value::as_u64).unwrap_or(0) as usize,
            early_data_header_name: get("early_data_header_name")
                .and_then(Value::as_str)
                .unwrap_or("Sec-WebSocket-Protocol")
                .to_string(),
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Host to put in HTTP requests: transport host, else Host header,
    /// else TLS SNI / server host (caller passes fallback).
    pub fn effective_host(&self, fallback: &str) -> String {
        self.host
            .clone()
            .or_else(|| self.header("host").map(String::from))
            .unwrap_or_else(|| fallback.to_string())
    }
}

pub async fn wrap(
    stream: BoxStream,
    opts: &TransportOptions,
    fallback_host: &str,
    early_data: Option<&[u8]>,
    alpn: Option<&str>,
    redial: Option<crate::stream::Redial>,
    reality: bool,
) -> Result<BoxStream, BoxErr> {
    match opts.kind.as_deref() {
        None | Some("") => Ok(stream),
        Some("ws") => ws_connect(stream, opts, fallback_host, early_data).await,
        Some("httpupgrade") => httpupgrade_connect(stream, opts, fallback_host).await,
        Some("grpc") => {
            let path = format!("/{}/Tun", opts.service_name.trim_matches('/'));
            h2_connect(stream, &opts.effective_host(fallback_host), &path, true).await
        }
        Some("http") => {
            h2_connect(stream, &opts.effective_host(fallback_host), &opts.path, false).await
        }
        Some("xhttp") => {
            crate::transport_xhttp::connect(stream, opts, fallback_host, alpn, redial, reality).await
        }
        Some(other) => Err(format!("unsupported transport type: {other}").into()),
    }
}

// ---------------- WebSocket ----------------

async fn ws_connect(
    mut stream: BoxStream,
    opts: &TransportOptions,
    fallback_host: &str,
    early_data: Option<&[u8]>,
) -> Result<BoxStream, BoxErr> {
    let host = opts.effective_host(fallback_host);
    let key = base64_encode(&random_bytes(16));
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n",
        opts.path
    );
    for (k, v) in &opts.headers {
        if !k.eq_ignore_ascii_case("host") {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if let Some(data) = early_data {
        if !data.is_empty() && data.len() <= opts.max_early_data {
            let encoded = base64_encode(data)
                .replace('+', "-")
                .replace('/', "_")
                .trim_end_matches('=')
                .to_string();
            req.push_str(&format!("{}: {encoded}\r\n", opts.early_data_header_name));
        }
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    let (head, rest) = read_http_head(&mut stream).await?;
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if status != "101" {
        return Err(format!("ws handshake failed: HTTP {status}").into());
    }
    Ok(boxed(WsStream {
        inner: stream,
        read_buf: VecDeque::from(rest),
        frame_buf: VecDeque::new(),
        frag_opcode: 0,
        write_buf: Vec::new(),
        closed: false,
    }))
}

pub async fn read_http_head(stream: &mut BoxStream) -> Result<(String, Vec<u8>), BoxErr> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            return Ok((head, buf[pos + 4..].to_vec()));
        }
        if buf.len() > 65536 {
            return Err("http response head too large".into());
        }
        let n = tokio::time::timeout(std::time::Duration::from_secs(30), stream.read(&mut chunk))
            .await
            .map_err(|_| "http handshake head timeout")??;
        if n == 0 {
            return Err("connection closed during http handshake".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

struct WsStream {
    inner: BoxStream,
    read_buf: VecDeque<u8>,
    frame_buf: VecDeque<u8>,
    frag_opcode: u8,
    write_buf: Vec<u8>,
    closed: bool,
}

impl WsStream {
    fn encode_frame(&mut self, opcode: u8, payload: &[u8]) {
        let mask = random_bytes(4);
        self.write_buf.push(0x80 | opcode);
        let len = payload.len();
        if len < 126 {
            self.write_buf.push(0x80 | len as u8);
        } else if len <= 0xffff {
            self.write_buf.push(0x80 | 126);
            self.write_buf.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            self.write_buf.push(0x80 | 127);
            self.write_buf.extend_from_slice(&(len as u64).to_be_bytes());
        }
        self.write_buf.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            self.write_buf.push(b ^ mask[i % 4]);
        }
    }

    /// Try to parse one frame from read_buf. Returns payload for data frames.
    fn parse_frame(&mut self) -> Option<Result<Option<Vec<u8>>, io::Error>> {
        let buf: Vec<u8> = self.read_buf.iter().copied().collect();
        if buf.len() < 2 {
            return None;
        }
        let fin = buf[0] & 0x80 != 0;
        let opcode = buf[0] & 0x0f;
        let masked = buf[1] & 0x80 != 0;
        let mut len = (buf[1] & 0x7f) as usize;
        let mut off = 2;
        if len == 126 {
            if buf.len() < off + 2 {
                return None;
            }
            len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
            off += 2;
        } else if len == 127 {
            if buf.len() < off + 8 {
                return None;
            }
            len = u64::from_be_bytes(buf[off..off + 8].try_into().unwrap()) as usize;
            off += 8;
        }
        // A single frame must not buffer unboundedly while waiting
        // for its payload to arrive.
        if len > 16 * 1024 * 1024 {
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ws frame too large",
            )));
        }
        let mask = if masked {
            if buf.len() < off + 4 {
                return None;
            }
            let m: [u8; 4] = buf[off..off + 4].try_into().unwrap();
            off += 4;
            Some(m)
        } else {
            None
        };
        if buf.len() < off + len {
            return None;
        }
        let mut payload = buf[off..off + len].to_vec();
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }
        self.read_buf.drain(..off + len);
        match opcode {
            0x8 => {
                self.closed = true;
                Some(Ok(None))
            }
            0x9 => {
                self.encode_frame(0xA, &payload); // pong
                Some(Ok(Some(Vec::new())))
            }
            0xA => Some(Ok(Some(Vec::new()))),
            0x0 | 0x1 | 0x2 => {
                if opcode != 0 {
                    self.frag_opcode = opcode;
                }
                let _ = fin;
                Some(Ok(Some(payload)))
            }
            _ => Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ws bad opcode {opcode}"),
            ))),
        }
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.frame_buf.is_empty() {
                let n = buf.remaining().min(self.frame_buf.len());
                let data: Vec<u8> = self.frame_buf.drain(..n).collect();
                buf.put_slice(&data);
                return Poll::Ready(Ok(()));
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            match self.parse_frame() {
                Some(Ok(Some(payload))) => {
                    self.frame_buf.extend(payload);
                    continue;
                }
                Some(Ok(None)) => return Poll::Ready(Ok(())),
                Some(Err(e)) => return Poll::Ready(Err(e)),
                None => {}
            }
            // flush pending pong frames opportunistically
            if !self.write_buf.is_empty() {
                let data = std::mem::take(&mut self.write_buf);
                match Pin::new(&mut self.inner).poll_write(cx, &data) {
                    Poll::Ready(Ok(n)) if n < data.len() => {
                        self.write_buf = data[n..].to_vec();
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    _ => {}
                }
            }
            let mut tmp = [0u8; 16384];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        self.closed = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.read_buf.extend(filled.iter().copied());
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Buffer internally and report consumption immediately; returning
        // Pending after encoding would make write_all retry the same buf
        // and duplicate the frame. Only apply backpressure before
        // accepting new data when the buffer is already large.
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
        let n = buf.len().min(65536);
        self.encode_frame(0x2, &buf[..n]);
        // opportunistic flush, ignore Pending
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
        if !self.closed {
            self.closed = true;
            self.encode_frame(0x8, &[]);
        }
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

// ---------------- httpupgrade ----------------

async fn httpupgrade_connect(
    mut stream: BoxStream,
    opts: &TransportOptions,
    fallback_host: &str,
) -> Result<BoxStream, BoxErr> {
    let host = opts.effective_host(fallback_host);
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
        opts.path
    );
    for (k, v) in &opts.headers {
        if !k.eq_ignore_ascii_case("host") {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    let (head, rest) = read_http_head(&mut stream).await?;
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if status != "101" {
        return Err(format!("httpupgrade handshake failed: HTTP {status}").into());
    }
    if rest.is_empty() {
        Ok(stream)
    } else {
        Ok(boxed(PrefixStream {
            prefix: VecDeque::from(rest),
            inner: stream,
        }))
    }
}

/// Stream that first yields leftover bytes from a handshake read.
pub struct PrefixStream {
    pub prefix: VecDeque<u8>,
    pub inner: BoxStream,
}

impl AsyncRead for PrefixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = buf.remaining().min(self.prefix.len());
            let data: Vec<u8> = self.prefix.drain(..n).collect();
            buf.put_slice(&data);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixStream {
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

// ---------------- h2 (grpc gun-lite / http) ----------------

pub struct H2Stream {
    send: h2::SendStream<Bytes>,
    recv: Option<h2::RecvStream>,
    response: Option<
        std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<http::Response<h2::RecvStream>, h2::Error>,
                    > + Send,
            >,
        >,
    >,
    read_buf: Bytes,
    grpc: bool,
    /// decoded grpc payload waiting to be read
    plain_buf: VecDeque<u8>,
    write_pending: Option<Bytes>,
    write_pending_user_len: usize,
}

pub async fn h2_connect(
    stream: BoxStream,
    authority: &str,
    path: &str,
    grpc: bool,
) -> Result<BoxStream, BoxErr> {
    let (mut send_request, connection) = h2::client::handshake(stream)
        .await
        .map_err(|e| format!("h2 handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut builder = http::Request::builder()
        .method("POST")
        .uri(format!("https://{authority}{path}"));
    if grpc {
        builder = builder
            .header("content-type", "application/grpc")
            .header("user-agent", "grpc-go/1.0")
            .header("te", "trailers");
    } else {
        builder = builder.header("content-type", "application/octet-stream");
    }
    let request = builder.body(()).map_err(|e| format!("h2 request: {e}"))?;
    let (response, send) = send_request
        .send_request(request, false)
        .map_err(|e| format!("h2 send_request: {e}"))?;
    // Do not await response headers here: gun-lite servers may wait for
    // the first data frame (carrying the protocol header) before
    // responding, which would deadlock.
    Ok(boxed(H2Stream {
        send,
        recv: None,
        response: Some(Box::pin(response)),
        read_buf: Bytes::new(),
        grpc,
        plain_buf: VecDeque::new(),
        write_pending: None,
        write_pending_user_len: 0,
    }))
}

/// Wrap one payload chunk in a grpc frame: flag + len + protobuf(Hunk{data}).
fn grpc_frame(data: &[u8]) -> Bytes {
    let mut msg = Vec::with_capacity(data.len() + 10);
    msg.push(0x0a); // field 1, wire type 2
    let mut len = data.len();
    loop {
        let mut b = (len & 0x7f) as u8;
        len >>= 7;
        if len > 0 {
            b |= 0x80;
        }
        msg.push(b);
        if len == 0 {
            break;
        }
    }
    msg.extend_from_slice(data);
    let mut frame = Vec::with_capacity(msg.len() + 5);
    frame.push(0); // not compressed
    frame.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    frame.extend_from_slice(&msg);
    Bytes::from(frame)
}

/// Decode complete grpc frames from the front of `buf`, appending payloads
/// to `out`. Leaves incomplete tail in `buf`.
fn grpc_decode(buf: &mut VecDeque<u8>, out: &mut VecDeque<u8>) {
    loop {
        if buf.len() < 5 {
            return;
        }
        let msg_len =
            u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if buf.len() < 5 + msg_len {
            return;
        }
        let msg: Vec<u8> = buf.drain(..5 + msg_len).skip(5).collect();
        // protobuf: field 1 (0x0a) varint len data; skip unknown fields
        let mut i = 0;
        while i < msg.len() {
            let tag = msg[i];
            i += 1;
            let (mut len, mut shift) = (0usize, 0);
            loop {
                if i >= msg.len() {
                    break;
                }
                let b = msg[i];
                i += 1;
                len |= ((b & 0x7f) as usize) << shift;
                shift += 7;
                if b & 0x80 == 0 {
                    break;
                }
            }
            if tag == 0x0a {
                let end = (i + len).min(msg.len());
                out.extend(&msg[i..end]);
            }
            i += len;
        }
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.grpc {
                if !self.plain_buf.is_empty() {
                    let n = buf.remaining().min(self.plain_buf.len());
                    let data: Vec<u8> = self.plain_buf.drain(..n).collect();
                    buf.put_slice(&data);
                    return Poll::Ready(Ok(()));
                }
            } else if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf = self.read_buf.slice(n..);
                return Poll::Ready(Ok(()));
            }
            if self.recv.is_none() {
                match self.response.as_mut().unwrap().as_mut().poll(cx) {
                    std::task::Poll::Ready(Ok(resp)) => {
                        if !resp.status().is_success() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                format!("h2 transport HTTP {}", resp.status()),
                            )));
                        }
                        self.recv = Some(resp.into_body());
                        self.response = None;
                    }
                    std::task::Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                    }
                    std::task::Poll::Pending => return Poll::Pending,
                }
            }
            match self.recv.as_mut().unwrap().poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    let _ = self.recv.as_mut().unwrap().flow_control().release_capacity(data.len());
                    if self.grpc {
                        let mut raw: VecDeque<u8> =
                            std::mem::take(&mut self.plain_buf);
                        // plain_buf holds decoded; use read_buf as raw staging
                        let mut staging: VecDeque<u8> =
                            self.read_buf.iter().copied().collect();
                        staging.extend(data.iter().copied());
                        grpc_decode(&mut staging, &mut raw);
                        self.read_buf = Bytes::from(staging.into_iter().collect::<Vec<u8>>());
                        self.plain_buf = raw;
                    } else {
                        self.read_buf = data;
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_pending.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let n = buf.len().min(16384);
            let data = if self.grpc {
                grpc_frame(&buf[..n])
            } else {
                Bytes::copy_from_slice(&buf[..n])
            };
            let cap = data.len();
            self.write_pending = Some(data);
            self.write_pending_user_len = n;
            self.send.reserve_capacity(cap);
            return self.poll_write_pending(cx);
        }
        self.poll_write_pending(cx)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

impl H2Stream {
    fn poll_write_pending(&mut self, cx: &mut TaskCtx<'_>) -> Poll<io::Result<usize>> {
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(_cap))) => {
                let data = self.write_pending.take().unwrap();
                match self.send.send_data(data, false) {
                    Ok(()) => Poll::Ready(Ok(self.write_pending_user_len)),
                    Err(e) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e))),
                }
            }
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_frame_roundtrip() {
        let frame = grpc_frame(b"hello");
        let mut raw: VecDeque<u8> = frame.iter().copied().collect();
        let mut out = VecDeque::new();
        grpc_decode(&mut raw, &mut out);
        assert_eq!(out.into_iter().collect::<Vec<u8>>(), b"hello");
        assert!(raw.is_empty());
    }

    #[test]
    fn grpc_decode_partial() {
        let frame = grpc_frame(b"hello world");
        let mut raw: VecDeque<u8> = frame[..6].iter().copied().collect();
        let mut out = VecDeque::new();
        grpc_decode(&mut raw, &mut out);
        assert!(out.is_empty());
        raw.extend(frame[6..].iter().copied());
        grpc_decode(&mut raw, &mut out);
        assert_eq!(out.into_iter().collect::<Vec<u8>>(), b"hello world");
    }
}
