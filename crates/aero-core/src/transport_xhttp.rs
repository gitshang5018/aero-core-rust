//! XHTTP transport client (Xray semantics, default placements):
//! - packet-up: GET {path}/{session} download, POST {path}/{session}/{seq}
//! - stream-up: POST {path}/{session} streaming body + response body
//! - stream-one: POST {path} streaming both ways
//! - auto: packet-up (reality resolves to stream-one; reality is batch 3)
//! Padding: Referer with ?x_padding=<100-1000 'x'> (Xray default).
//! h2 when ALPN negotiated h2, else HTTP/1.1 (packet-up uploads redial).
use crate::config::BoxErr;
use crate::stream::{boxed, random_bytes, BoxStream, Redial};
use crate::transport::{read_http_head, PrefixStream, TransportOptions};
use bytes::Bytes;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::future::Future;
use std::task::{Context as TaskCtx, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

fn session_id() -> String {
    let b = random_bytes(16);
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
        b[13], b[14], b[15]
    )
}

fn padding_referer(host: &str, path: &str) -> String {
    let n = 100 + (random_bytes(2)[0] as usize * 900 / 256);
    format!("https://{host}{path}?x_padding={}", "x".repeat(n))
}

fn join_path(base: &str, parts: &[&str]) -> String {
    let mut p = base.trim_end_matches('/').to_string();
    if p.is_empty() {
        p.push('/');
    }
    for part in parts {
        if !p.ends_with('/') {
            p.push('/');
        }
        p.push_str(part);
    }
    p
}

pub async fn connect(
    stream: BoxStream,
    opts: &TransportOptions,
    fallback_host: &str,
    alpn: Option<&str>,
    redial: Option<Redial>,
    reality: bool,
) -> Result<BoxStream, BoxErr> {
    let host = opts.effective_host(fallback_host);
    let mode = match opts.mode.as_deref().unwrap_or("auto") {
        // Xray auto semantics: Reality -> stream-one, otherwise packet-up.
        "auto" if reality => "stream-up",
        "auto" | "packet-up" => "packet-up",
        "stream-up" => "stream-up",
        "stream-one" => "stream-one",
        other => return Err(format!("unsupported xhttp mode: {other}").into()),
    };
    let session = session_id();
    let use_h2 = alpn == Some("h2") || reality; // reality EE carries no ALPN; server is h2
    match (mode, use_h2) {
        ("packet-up", true) => packet_up_h2(stream, opts, &host, &session).await,
        ("packet-up", false) => {
            let redial = redial.ok_or("xhttp packet-up over http/1.1 needs redial")?;
            packet_up_h1(stream, opts, &host, &session, redial).await
        }
        ("stream-up", true) => stream_up_h2(stream, opts, &host, &session).await,
        ("stream-one", true) => stream_post_h2(stream, opts, &host, &opts.path).await,
        ("stream-up", false) => {
            let redial = redial.ok_or("xhttp stream-up over http/1.1 needs redial")?;
            stream_up_h1(stream, opts, &host, &session, redial).await
        }
        ("stream-one", false) => stream_post_h1(stream, opts, &host, &opts.path).await,
        _ => unreachable!(),
    }
}

fn h2_request(
    opts: &TransportOptions,
    host: &str,
    method: &str,
    path: &str,
) -> Result<http::Request<()>, BoxErr> {
    let mut builder = http::Request::builder()
        .method(method)
        .uri(format!("https://{host}{path}"))
        .header("referer", padding_referer(host, &opts.path))
        .header("content-type", "application/octet-stream");
    for (k, v) in &opts.headers {
        if !k.eq_ignore_ascii_case("host") {
            builder = builder.header(k.as_str(), v.as_str());
        }
    }
    builder.body(()).map_err(|e| format!("xhttp request: {e}").into())
}

async fn h2_handshake(stream: BoxStream) -> Result<h2::client::SendRequest<Bytes>, BoxErr> {
    let (send_request, connection) = h2::client::handshake(stream)
        .await
        .map_err(|e| format!("xhttp h2 handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(send_request)
}

struct H2Download {
    recv: h2::RecvStream,
    buf: Bytes,
}

impl AsyncRead for H2Download {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.buf.is_empty() {
                let n = buf.remaining().min(self.buf.len());
                buf.put_slice(&self.buf[..n]);
                self.buf = self.buf.slice(n..);
                return Poll::Ready(Ok(()));
            }
            match self.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    let _ = self.recv.flow_control().release_capacity(data.len());
                    self.buf = data;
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


impl AsyncWrite for H2Download {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>, _buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "read only")))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
}

struct SplitStream {
    download: BoxStream,
    upload_tx: mpsc::Sender<Bytes>,
    write_buf: Vec<u8>,
    reserve: Option<
        Pin<Box<dyn std::future::Future<Output = Result<mpsc::OwnedPermit<Bytes>, mpsc::error::SendError<()>>> + Send>>,
    >,
}

impl AsyncRead for SplitStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.download).poll_read(cx, buf)
    }
}

impl AsyncWrite for SplitStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(65536);
        self.write_buf.extend_from_slice(&buf[..n]);
        if self.write_buf.len() >= 65536 {
            let _ = self.as_mut().poll_flush(cx);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        if self.write_buf.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if self.reserve.is_none() {
            self.reserve = Some(Box::pin(self.upload_tx.clone().reserve_owned()));
        }
        let fut = self.reserve.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                self.reserve = None;
                let data = Bytes::from(std::mem::take(&mut self.write_buf));
                permit.send(data);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                self.reserve = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "xhttp upload task closed",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                let (tx, _rx) = mpsc::channel(1);
                self.upload_tx = tx;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

fn lazy_h2_download(
    response: h2::client::ResponseFuture,
) -> BoxStream {
    let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(64);
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let resp = match response.await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                let _ = tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("xhttp HTTP {}", r.status()),
                    )))
                    .await;
                return;
            }
            Err(e) => {
                let _ = tx
                    .send(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())))
                    .await;
                return;
            }
        };
        let mut dl = H2Download {
            recv: resp.into_body(),
            buf: Bytes::new(),
        };
        let mut buf = [0u8; 16384];
        loop {
            match dl.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(Ok(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });
    boxed(ChannelStream {
        rx,
        buf: Bytes::new(),
    })
}

async fn packet_up_h2(
    stream: BoxStream,
    opts: &TransportOptions,
    host: &str,
    session: &str,
) -> Result<BoxStream, BoxErr> {
    let mut send_request = h2_handshake(stream).await?;
    let request = h2_request(opts, host, "GET", &join_path(&opts.path, &[session]))?;
    let (response, _send) = send_request
        .send_request(request, true)
        .map_err(|e| format!("xhttp download request: {e}"))?;
    // Server may hold download response headers until first upload
    // creates the session: resolve lazily, never block writes on it.
    let download = lazy_h2_download(response);
    let (tx, mut rx) = mpsc::channel::<Bytes>(64);
    let opts = opts.clone();
    let host = host.to_string();
    let session = session.to_string();
    tokio::spawn(async move {
        let mut seq: u64 = 0;
        while let Some(data) = rx.recv().await {
            let path = join_path(&opts.path, &[&session, &seq.to_string()]);
            seq += 1;
            let Ok(request) = h2_request(&opts, &host, "POST", &path) else {
                break;
            };
            let mut sr = send_request.clone();
            if std::future::poll_fn(|cx| sr.poll_ready(cx)).await.is_err() {
                break;
            }
            match sr.send_request(request, false) {
                Ok((response, mut send)) => {
                    if send.send_data(data, true).is_err() {
                        break;
                    }
                    tokio::spawn(async move {
                        let _ = response.await;
                    });
                }
                Err(_) => break,
            }
        }
    });
    Ok(boxed(SplitStream {
        download,
        upload_tx: tx,
        write_buf: Vec::new(),
        reserve: None,
    }))
}

async fn stream_up_h2(
    stream: BoxStream,
    opts: &TransportOptions,
    host: &str,
    session: &str,
) -> Result<BoxStream, BoxErr> {
    let mut send_request = h2_handshake(stream).await?;
    let path = join_path(&opts.path, &[session]);
    let post_req = h2_request(opts, host, "POST", &path)?;
    let (post_resp, send) = send_request
        .send_request(post_req, false)
        .map_err(|e| format!("xhttp upload request: {e}"))?;
    let get_req = h2_request(opts, host, "GET", &path)?;
    let (get_resp, _s) = send_request
        .send_request(get_req, true)
        .map_err(|e| format!("xhttp download request: {e}"))?;
    let download = lazy_h2_download(get_resp);
    tokio::spawn(async move {
        let _ = post_resp.await;
    });
    let (tx, mut rx) = mpsc::channel::<Bytes>(64);
    tokio::spawn(async move {
        let mut send = send;
        while let Some(data) = rx.recv().await {
            send.reserve_capacity(data.len());
            let cap = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
            if !matches!(cap, Some(Ok(_))) {
                break;
            }
            if send.send_data(data, false).is_err() {
                break;
            }
        }
        let _ = send.send_data(Bytes::new(), true);
    });
    Ok(boxed(SplitStream {
        download,
        upload_tx: tx,
        write_buf: Vec::new(),
        reserve: None,
    }))
}

async fn stream_post_h2(
    stream: BoxStream,
    opts: &TransportOptions,
    host: &str,
    path: &str,
) -> Result<BoxStream, BoxErr> {
    let mut send_request = h2_handshake(stream).await?;
    let request = h2_request(opts, host, "POST", path)?;
    let (response, send) = send_request
        .send_request(request, false)
        .map_err(|e| format!("xhttp stream request: {e}"))?;
    let download = lazy_h2_download(response);
    let (tx, mut rx) = mpsc::channel::<Bytes>(64);
    tokio::spawn(async move {
        let mut send = send;
        while let Some(data) = rx.recv().await {
            send.reserve_capacity(data.len());
            let cap = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
            if !matches!(cap, Some(Ok(_))) {
                break;
            }
            if send.send_data(data, false).is_err() {
                break;
            }
        }
        let _ = send.send_data(Bytes::new(), true);
    });
    Ok(boxed(SplitStream {
        download,
        upload_tx: tx,
        write_buf: Vec::new(),
        reserve: None,
    }))
}

// ---------------- HTTP/1.1 ----------------

fn h1_request_head(
    opts: &TransportOptions,
    host: &str,
    method: &str,
    path: &str,
    extra: &str,
) -> String {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nReferer: {}\r\nContent-Type: application/octet-stream\r\n{extra}",
        padding_referer(host, &opts.path)
    );
    for (k, v) in &opts.headers {
        if !k.eq_ignore_ascii_case("host") {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req.push_str("\r\n");
    req
}

struct ChunkedStream {
    inner: BoxStream,
    raw: VecDeque<u8>,
    plain: VecDeque<u8>,
    state: ChunkState,
}

enum ChunkState {
    Size,
    Data(usize),
    SkipCrlf,
    Trailer,
    Done,
}

impl ChunkedStream {
    fn new(inner: BoxStream, prefix: Vec<u8>) -> Self {
        ChunkedStream {
            inner,
            raw: VecDeque::from(prefix),
            plain: VecDeque::new(),
            state: ChunkState::Size,
        }
    }

    fn find_crlf(&self) -> Option<usize> {
        let v: Vec<u8> = self.raw.iter().copied().collect();
        v.windows(2).position(|w| w == b"\r\n")
    }

    fn decode(&mut self) -> io::Result<bool> {
        match self.state {
            ChunkState::Size => {
                let Some(pos) = self.find_crlf() else {
                    if self.raw.len() > 8192 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk size line too large",
                        ));
                    }
                    return Ok(false);
                };
                if pos == 0 {
                    self.raw.drain(..2);
                    return Ok(true);
                }
                let line: Vec<u8> = self.raw.drain(..pos + 2).collect();
                let text = String::from_utf8_lossy(&line[..line.len() - 2]).into_owned();
                let size = usize::from_str_radix(text.trim().split(';').next().unwrap_or("0"), 16)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
                self.state = if size == 0 {
                    ChunkState::Trailer
                } else {
                    ChunkState::Data(size)
                };
                Ok(true)
            }
            ChunkState::Data(n) => {
                if self.raw.is_empty() {
                    return Ok(false);
                }
                let take = n.min(self.raw.len());
                let data: Vec<u8> = self.raw.drain(..take).collect();
                self.plain.extend(data);
                self.state = if take == n {
                    ChunkState::SkipCrlf
                } else {
                    ChunkState::Data(n - take)
                };
                Ok(true)
            }
            ChunkState::SkipCrlf => {
                if self.raw.len() < 2 {
                    return Ok(false);
                }
                self.raw.drain(..2);
                self.state = ChunkState::Size;
                Ok(true)
            }
            ChunkState::Trailer => {
                if self.raw.len() < 2 {
                    return Ok(false);
                }
                if self.raw[0] == b'\r' && self.raw[1] == b'\n' {
                    self.raw.drain(..2);
                    self.state = ChunkState::Done;
                    return Ok(true);
                }
                let v: Vec<u8> = self.raw.iter().copied().collect();
                match v.windows(4).position(|w| w == b"\r\n\r\n") {
                    Some(p) => {
                        self.raw.drain(..p + 4);
                        self.state = ChunkState::Done;
                        Ok(true)
                    }
                    None => {
                        if self.raw.len() > 8192 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "chunk trailer too large",
                            ));
                        }
                        Ok(false)
                    }
                }
            }
            ChunkState::Done => Ok(false),
        }
    }
}

impl AsyncRead for ChunkedStream {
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
            if matches!(self.state, ChunkState::Done) {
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
                        self.state = ChunkState::Done;
                        return Poll::Ready(Ok(()));
                    }
                    self.raw.extend(rb.filled().iter().copied());
                }
                other => return other,
            }
        }
    }
}


impl AsyncWrite for ChunkedStream {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>, _buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "read only")))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
}

fn body_stream(head: &str, stream: BoxStream, rest: Vec<u8>) -> BoxStream {
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        boxed(ChunkedStream::new(stream, rest))
    } else if rest.is_empty() {
        stream
    } else {
        boxed(PrefixStream {
            prefix: VecDeque::from(rest),
            inner: stream,
        })
    }
}

async fn packet_up_h1(
    mut stream: BoxStream,
    opts: &TransportOptions,
    host: &str,
    session: &str,
    redial: Redial,
) -> Result<BoxStream, BoxErr> {
    let head = h1_request_head(opts, host, "GET", &join_path(&opts.path, &[session]), "");
    stream.write_all(head.as_bytes()).await?;
    // CF holds download headers until first upload: resolve lazily.
    let download = lazy_h1_download(stream);
    let (tx, mut rx) = mpsc::channel::<Bytes>(64);
    let opts = opts.clone();
    let host = host.to_string();
    let session = session.to_string();
    tokio::spawn(async move {
        let mut seq: u64 = 0;
        while let Some(data) = rx.recv().await {
            let path = join_path(&opts.path, &[&session, &seq.to_string()]);
            seq += 1;
            let Ok(mut conn) = redial().await else { break };
            let head = h1_request_head(
                &opts,
                &host,
                "POST",
                &path,
                &format!("Content-Length: {}\r\nConnection: close\r\n", data.len()),
            );
            if conn.write_all(head.as_bytes()).await.is_err() {
                break;
            }
            if conn.write_all(&data).await.is_err() {
                break;
            }
            let _ = conn.flush().await;
            tokio::spawn(async move {
                let _ = read_http_head(&mut conn).await;
            });
        }
    });
    Ok(boxed(SplitStream {
        download,
        upload_tx: tx,
        write_buf: Vec::new(),
        reserve: None,
    }))
}

fn lazy_h1_download(mut stream: BoxStream) -> BoxStream {
    let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(64);
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        match read_http_head(&mut stream).await {
            Ok((head, rest)) => {
                let status = head.split_whitespace().nth(1).unwrap_or("").to_string();
                if status != "200" {
                    let _ = tx
                        .send(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("xhttp download HTTP {status}"),
                        )))
                        .await;
                    return;
                }
                let mut body = body_stream(&head, stream, rest);
                let mut buf = [0u8; 16384];
                loop {
                    match body.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if tx.send(Ok(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e)).await;
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                let _ = tx
                    .send(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())))
                    .await;
            }
        }
    });
    boxed(ChannelStream {
        rx,
        buf: Bytes::new(),
    })
}

async fn stream_up_h1(
    mut stream: BoxStream,
    opts: &TransportOptions,
    host: &str,
    session: &str,
    redial: Redial,
) -> Result<BoxStream, BoxErr> {
    let path = join_path(&opts.path, &[session]);
    let head = h1_request_head(opts, host, "GET", &path, "");
    stream.write_all(head.as_bytes()).await?;
    let download = lazy_h1_download(stream);
    let (tx, mut rx) = mpsc::channel::<Bytes>(64);
    let opts = opts.clone();
    let host = host.to_string();
    tokio::spawn(async move {
        let Ok(mut conn) = redial().await else { return };
        let head = h1_request_head(&opts, &host, "POST", &path, "Transfer-Encoding: chunked\r\n");
        if conn.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        while let Some(data) = rx.recv().await {
            let frame = format!("{:x}\r\n", data.len());
            if conn.write_all(frame.as_bytes()).await.is_err()
                || conn.write_all(&data).await.is_err()
                || conn.write_all(b"\r\n").await.is_err()
            {
                return;
            }
            let _ = conn.flush().await;
        }
        let _ = conn.write_all(b"0\r\n\r\n").await;
        let _ = conn.flush().await;
        let _ = read_http_head(&mut conn).await;
    });
    Ok(boxed(SplitStream {
        download,
        upload_tx: tx,
        write_buf: Vec::new(),
        reserve: None,
    }))
}

async fn stream_post_h1(
    mut stream: BoxStream,
    opts: &TransportOptions,
    host: &str,
    path: &str,
) -> Result<BoxStream, BoxErr> {
    let head = h1_request_head(opts, host, "POST", path, "Transfer-Encoding: chunked\r\n");
    stream.write_all(head.as_bytes()).await?;
    let (dl_tx, dl_rx) = mpsc::channel::<io::Result<Bytes>>(64);
    let (up_tx, mut up_rx) = mpsc::channel::<Bytes>(64);
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    tokio::spawn(async move {
        while let Some(data) = up_rx.recv().await {
            let frame = format!("{:x}\r\n", data.len());
            if write_half.write_all(frame.as_bytes()).await.is_err()
                || write_half.write_all(&data).await.is_err()
                || write_half.write_all(b"\r\n").await.is_err()
            {
                break;
            }
            let _ = write_half.flush().await;
        }
        let _ = write_half.write_all(b"0\r\n\r\n").await;
        let _ = write_half.flush().await;
    });
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let rest = loop {
            match read_half.read(&mut chunk).await {
                Ok(0) => return,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        // Validate before treating the body as a
                        // chunked tunnel: an error page must surface
                        // as an error, not as proxy data.
                        let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
                        let status = head.split_whitespace().nth(1).unwrap_or("");
                        let chunked = head
                            .to_ascii_lowercase()
                            .contains("transfer-encoding: chunked");
                        if status != "200" || !chunked {
                            let _ = dl_tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("xhttp stream HTTP {status} chunked={chunked}"),
                                )))
                                .await;
                            return;
                        }
                        break buf[pos + 4..].to_vec();
                    }
                    if buf.len() > 65536 {
                        return;
                    }
                }
                Err(_) => return,
            }
        };
        if !rest.is_empty() && dl_tx.send(Ok(Bytes::from(rest))).await.is_err() {
            return;
        }
        loop {
            match read_half.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    if dl_tx
                        .send(Ok(Bytes::copy_from_slice(&chunk[..n])))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    let _ = dl_tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });
    let download = boxed(ChunkedStream::new(
        boxed(ChannelStream {
            rx: dl_rx,
            buf: Bytes::new(),
        }),
        Vec::new(),
    ));
    Ok(boxed(SplitStream {
        download,
        upload_tx: up_tx,
        write_buf: Vec::new(),
        reserve: None,
    }))
}

struct ChannelStream {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    buf: Bytes,
}

impl AsyncRead for ChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.buf.is_empty() {
                let n = buf.remaining().min(self.buf.len());
                buf.put_slice(&self.buf[..n]);
                self.buf = self.buf.slice(n..);
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(data))) => self.buf = data,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for ChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut TaskCtx<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "read only")))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_paths() {
        assert_eq!(join_path("/argox-xh", &["sid"]), "/argox-xh/sid");
        assert_eq!(join_path("/argox-xh/", &["sid", "0"]), "/argox-xh/sid/0");
        assert_eq!(join_path("/", &["sid"]), "/sid");
    }
}
