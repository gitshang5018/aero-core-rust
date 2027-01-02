//! Clash API panel (sing-box compatible subset):
//! GET /version, GET /proxies, GET /proxies/{name},
//! PUT /proxies/{name} (selector switch), GET /proxies/{name}/delay,
//! GET /connections, DELETE /connections/{id}, DELETE /connections,
//! GET /traffic and GET /logs (WebSocket upgrade or chunked JSON
//! lines), GET /rules, GET /configs, PATCH /configs {mode}.
//! When experimental.clash_api.secret is set, every endpoint
//! requires `Authorization: Bearer <secret>` or `?token=<secret>`
//! (OPTIONS preflight excepted).
use crate::config::BoxErr;
use crate::inbound::conn::{level_enabled, ConnRegistry, LogEntry};
use crate::inbound::{split_host_port, Context};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

pub async fn serve(addr: &str, ctx: Arc<Context>) -> Result<(), BoxErr> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("clash api bind {addr}: {e}"))?;
    eprintln!("[aero-core] clash api listening on {addr}");
    ctx.router
        .logs
        .info(format!("clash api listening on {addr}"));
    loop {
        let (stream, _) = listener.accept().await?;
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _ = handle(stream, &ctx).await;
        });
    }
}

/// Secret check: no secret configured means open; otherwise the
/// Bearer header or the `token` query parameter must match.
pub fn authorized(secret: Option<&str>, auth_header: Option<&str>, token: Option<&str>) -> bool {
    let Some(secret) = secret.filter(|s| !s.is_empty()) else {
        return true;
    };
    if let Some(header) = auth_header {
        if let Some(bearer) = header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "))
        {
            if bearer.trim() == secret {
                return true;
            }
        }
    }
    token == Some(secret)
}

async fn handle(mut stream: TcpStream, ctx: &Context) -> Result<(), BoxErr> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let (head_end, content_length) = loop {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk))
            .await
            .map_err(|_| "clash api read timeout")??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            let cl = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if buf.len() >= pos + 4 + cl {
                break (pos, cl);
            }
        }
        if buf.len() > 1_048_576 {
            return Ok(());
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let body = buf[head_end + 4..head_end + 4 + content_length].to_vec();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    let header = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_path.clone(), String::new()),
    };
    let params = parse_query(&query);
    let segments: Vec<String> = path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| percent_decode(s))
        .collect();

    // CORS preflight carries no credentials by design.
    if method == "OPTIONS" {
        return write_response(&mut stream, 204, &Value::Null).await;
    }
    if !authorized(
        ctx.router.secret(),
        header("authorization"),
        params.get("token").map(String::as_str),
    ) {
        ctx.router
            .logs
            .warning(format!("clash api unauthorized {method} {path}"));
        return write_response(&mut stream, 401, &json!({"message": "Unauthorized"})).await;
    }

    // Streaming endpoints take over the socket.
    if method == "GET" && segments.len() == 1 && (segments[0] == "traffic" || segments[0] == "logs")
    {
        let ws_key = if header("upgrade")
            .map(|u| u.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false)
        {
            header("sec-websocket-key").map(String::from)
        } else {
            None
        };
        let level = params
            .get("level")
            .cloned()
            .unwrap_or_else(|| "info".to_string());
        return if segments[0] == "traffic" {
            stream_traffic(stream, ctx, ws_key).await
        } else {
            stream_logs(stream, ctx, ws_key, &level).await
        };
    }

    let (status, payload): (u16, Value) = match (method.as_str(), segments.as_slice()) {
        ("GET", [s]) if s == "version" => (
            200,
            json!({"version": concat!("aero-core ", env!("CARGO_PKG_VERSION")), "premium": true}),
        ),
        ("GET", [s]) if s == "proxies" => (200, proxies_json(ctx)),
        ("GET", [s, name]) if s == "proxies" => match proxy_json(ctx, name) {
            Some(v) => (200, v),
            None => (404, json!({"message": "proxy not found"})),
        },
        ("PUT", [s, name]) if s == "proxies" => {
            let member = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(String::from));
            match member {
                Some(m) => match ctx.outbounds.select(name, &m) {
                    Ok(()) => {
                        ctx.router
                            .logs
                            .info(format!("selector {name} switched to {m}"));
                        (204, Value::Null)
                    }
                    Err(e) => (400, json!({"message": e.to_string()})),
                },
                None => (400, json!({"message": "missing name"})),
            }
        }
        ("GET", [s, name, d]) if s == "proxies" && d == "delay" => {
            let timeout_ms: u64 = params
                .get("timeout")
                .and_then(|v| v.parse().ok())
                .unwrap_or(5000);
            let url = params
                .get("url")
                .cloned()
                .unwrap_or_else(|| "https://cp.cloudflare.com/generate_204".into());
            match delay_test(&ctx.outbounds, name, &url, timeout_ms).await {
                Ok(ms) => {
                    ctx.outbounds.set_delay(name, ms as i64);
                    (200, json!({"delay": ms}))
                }
                Err(e) => {
                    ctx.outbounds.set_delay(name, -1);
                    let msg = if e.to_string().contains("timeout") {
                        "Timeout"
                    } else {
                        "An error occurred in the delay test"
                    };
                    (503, json!({"message": msg}))
                }
            }
        }
        ("GET", [s]) if s == "connections" => (200, connections_json(&ctx.router.conns)),
        ("DELETE", [s]) if s == "connections" => {
            let n = ctx.router.conns.close_all();
            ctx.router
                .logs
                .info(format!("clash api closed all connections ({n})"));
            (204, Value::Null)
        }
        ("DELETE", [s, id]) if s == "connections" => {
            if ctx.router.conns.close(id) {
                ctx.router
                    .logs
                    .info(format!("clash api closed connection {id}"));
                (204, Value::Null)
            } else {
                (404, json!({"message": "connection not found"}))
            }
        }
        ("GET", [s]) if s == "rules" => (200, rules_json(&ctx.router.rules_snapshot())),
        ("GET", [s]) if s == "configs" => (
            200,
            configs_json(&ctx.router.mode(), &ctx.router.mode_list()),
        ),
        ("PATCH", [s]) if s == "configs" => {
            let mode = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v.get("mode").and_then(|m| m.as_str()).map(String::from));
            match mode.filter(|m| !m.trim().is_empty()) {
                Some(m) => {
                    ctx.router.set_mode(&m);
                    (204, Value::Null)
                }
                None => (400, json!({"message": "missing mode"})),
            }
        }
        _ => (404, json!({"message": "not found"})),
    };

    write_response(&mut stream, status, &payload).await
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    payload: &Value,
) -> Result<(), BoxErr> {
    let body = if payload.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(payload).unwrap_or_default()
    };
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, PUT, PATCH, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(&body).await?;
    Ok(())
}

/// GET /connections payload from the live registry.
pub fn connections_json(registry: &ConnRegistry) -> Value {
    let (upload_total, download_total) = registry.totals();
    let connections: Vec<Value> = registry.snapshot().iter().map(|e| e.to_json()).collect();
    json!({
        "downloadTotal": download_total,
        "uploadTotal": upload_total,
        "connections": connections,
    })
}

/// GET /rules payload from Router::rules_snapshot rows.
pub fn rules_json(rows: &[(String, String, String)]) -> Value {
    let rules: Vec<Value> = rows
        .iter()
        .map(|(rule_type, payload, proxy)| {
            json!({"type": rule_type, "payload": payload, "proxy": proxy})
        })
        .collect();
    json!({"rules": rules})
}

/// GET /configs payload. Mode is emitted lowercase (Clash
/// spelling); the router stores the canonical sing-box form.
pub fn configs_json(mode: &str, mode_list: &[String]) -> Value {
    json!({
        "port": 0,
        "socks-port": 0,
        "redir-port": 0,
        "tproxy-port": 0,
        "mixed-port": 0,
        "allow-lan": true,
        "bind-address": "*",
        "mode": mode.to_ascii_lowercase(),
        "mode-list": mode_list,
        "log-level": "info",
        "ipv6": true,
    })
}

fn proxy_json(ctx: &Context, name: &str) -> Option<Value> {
    let o = ctx.outbounds.get(name)?;
    let kind = match o.kind.as_str() {
        "selector" => "Selector",
        "urltest" => "URLTest",
        "direct" => "Direct",
        "vless" => "VLESS",
        "vmess" => "VMess",
        "trojan" => "Trojan",
        "shadowsocks" => "Shadowsocks",
        "hysteria2" => "Hysteria2",
        "tsubasa" => "Tsubasa",
        "tuic" => "Tuic",
        "anytls" => "AnyTLS",
        "wireguard" => "WireGuard",
        other => other,
    };
    let delay = ctx.outbounds.delay(name);
    let history = if delay > 0 {
        json!([{"time": "", "delay": delay}])
    } else {
        json!([])
    };
    let mut v = json!({
        "name": name,
        "type": kind,
        "udp": true,
        "history": history,
    });
    if matches!(o.kind.as_str(), "selector" | "urltest") {
        v["all"] = json!(o.outbounds);
        v["now"] = json!(ctx.outbounds.selected(name).unwrap_or_default());
    }
    Some(v)
}

fn proxies_json(ctx: &Context) -> Value {
    let mut map = serde_json::Map::new();
    for tag in ctx.outbounds.tags() {
        if let Some(v) = proxy_json(ctx, tag) {
            map.insert(tag.clone(), v);
        }
    }
    json!({"proxies": map})
}

// ---------- streaming: /traffic and /logs ----------

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// RFC6455 Sec-WebSocket-Accept for a client key.
pub fn ws_accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.trim().as_bytes());
    hasher.update(WS_GUID.as_bytes());
    crate::stream::base64_encode(&hasher.finalize())
}

/// One unmasked server->client WebSocket frame (FIN set).
pub fn ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= 0xffff {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

/// Parse one client->server frame from the front of `buf`.
/// Returns (opcode, unmasked payload, bytes consumed), or None
/// when more bytes are needed.
pub fn ws_parse_client_frame(buf: &[u8]) -> Option<(u8, Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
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
        len = u64::from_be_bytes(buf[off..off + 8].try_into().ok()?) as usize;
        off += 8;
    }
    let mask = if masked {
        if buf.len() < off + 4 {
            return None;
        }
        let m = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
        off += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < off + len {
        return None;
    }
    let mut payload = buf[off..off + len].to_vec();
    if let Some(mask) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Some((opcode, payload, off + len))
}

/// A /traffic or /logs sink: WebSocket text frames when the
/// client upgraded, otherwise chunked JSON lines. A reader task
/// watches the client side (WS close/ping, or plain EOF) and
/// signals `closed` so idle streams end promptly.
struct StreamSink {
    write: Arc<tokio::sync::Mutex<OwnedWriteHalf>>,
    websocket: bool,
    closed: Arc<tokio::sync::Notify>,
    reader: tokio::task::JoinHandle<()>,
}

impl StreamSink {
    async fn open(stream: TcpStream, ws_key: Option<String>) -> Result<StreamSink, BoxErr> {
        let (read_half, mut write_half) = stream.into_split();
        let websocket = ws_key.is_some();
        let head = match &ws_key {
            Some(key) => format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nAccess-Control-Allow-Origin: *\r\n\r\n",
                ws_accept_key(key)
            ),
            None => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n".to_string(),
        };
        write_half.write_all(head.as_bytes()).await?;
        let write = Arc::new(tokio::sync::Mutex::new(write_half));
        let closed = Arc::new(tokio::sync::Notify::new());
        let reader = tokio::spawn(client_reader(
            read_half,
            write.clone(),
            websocket,
            closed.clone(),
        ));
        Ok(StreamSink {
            write,
            websocket,
            closed,
            reader,
        })
    }

    async fn send_json(&self, value: &Value) -> Result<(), BoxErr> {
        let text = serde_json::to_vec(value).unwrap_or_default();
        let bytes = if self.websocket {
            ws_frame(0x1, &text)
        } else {
            let mut chunk = format!("{:x}\r\n", text.len() + 1).into_bytes();
            chunk.extend_from_slice(&text);
            chunk.extend_from_slice(b"\n\r\n");
            chunk
        };
        let mut write = self.write.lock().await;
        write.write_all(&bytes).await?;
        write.flush().await?;
        Ok(())
    }

    async fn wait_closed(&self) {
        self.closed.notified().await;
    }
}

impl Drop for StreamSink {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Watch the client side of a streaming connection: answer WS
/// pings with pongs, signal on WS close frame or TCP EOF.
async fn client_reader(
    mut read: OwnedReadHalf,
    write: Arc<tokio::sync::Mutex<OwnedWriteHalf>>,
    websocket: bool,
    closed: Arc<tokio::sync::Notify>,
) {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match read.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if !websocket {
                    continue;
                }
                buf.extend_from_slice(&chunk[..n]);
                loop {
                    let Some((opcode, payload, consumed)) = ws_parse_client_frame(&buf) else {
                        break;
                    };
                    buf.drain(..consumed);
                    match opcode {
                        0x8 => {
                            closed.notify_waiters();
                            return;
                        }
                        0x9 => {
                            let pong = ws_frame(0xa, &payload);
                            let mut write = write.lock().await;
                            if write.write_all(&pong).await.is_err() {
                                closed.notify_waiters();
                                return;
                            }
                        }
                        _ => {}
                    }
                }
                if buf.len() > 1_048_576 {
                    break;
                }
            }
        }
    }
    closed.notify_waiters();
}

/// GET /traffic: {"up":bytes/s,"down":bytes/s} every second.
async fn stream_traffic(
    stream: TcpStream,
    ctx: &Context,
    ws_key: Option<String>,
) -> Result<(), BoxErr> {
    let sink = StreamSink::open(stream, ws_key).await?;
    let (mut last_up, mut last_down) = ctx.router.conns.totals();
    if sink.send_json(&json!({"up": 0, "down": 0})).await.is_err() {
        return Ok(());
    }
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            _ = sink.wait_closed() => return Ok(()),
        }
        let (up_total, down_total) = ctx.router.conns.totals();
        let rate = json!({
            "up": up_total.saturating_sub(last_up),
            "down": down_total.saturating_sub(last_down),
        });
        last_up = up_total;
        last_down = down_total;
        if sink.send_json(&rate).await.is_err() {
            return Ok(());
        }
    }
}

/// GET /logs: replay the ring buffer, then stream live entries
/// as {"type":level,"payload":...}, filtered by ?level=.
async fn stream_logs(
    stream: TcpStream,
    ctx: &Context,
    ws_key: Option<String>,
    level: &str,
) -> Result<(), BoxErr> {
    // Subscribe before replaying so nothing is missed in between
    // (a rare duplicate at the seam is preferable to a gap).
    let mut rx = ctx.router.logs.subscribe();
    let sink = StreamSink::open(stream, ws_key).await?;
    for entry in ctx.router.logs.snapshot() {
        if level_enabled(&entry.level, level) && sink.send_json(&entry.to_json()).await.is_err() {
            return Ok(());
        }
    }
    loop {
        let entry: LogEntry = tokio::select! {
            r = rx.recv() => match r {
                Ok(entry) => entry,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
            _ = sink.wait_closed() => return Ok(()),
        };
        if level_enabled(&entry.level, level) && sink.send_json(&entry.to_json()).await.is_err() {
            return Ok(());
        }
    }
}

/// Delay test: dial through the named outbound and issue an HTTP(S) GET.
/// https URLs are used as given (no silent rewrite).
pub async fn delay_test(
    outbounds: &Arc<crate::outbound::Outbounds>,
    name: &str,
    url: &str,
    timeout_ms: u64,
) -> Result<u64, BoxErr> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("bad test url {url}"))?;
    if scheme != "http" && scheme != "https" {
        return Err(format!("unsupported test url scheme {scheme}").into());
    }
    let authority = rest.split('/').next().unwrap_or("");
    let path = &rest[authority.len()..];
    let path = if path.is_empty() { "/" } else { path };
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = split_host_port(authority, default_port);
    let start = Instant::now();
    let fut = async {
        let stream = outbounds.dial_tcp(name, &host, port).await?;
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: aero-core\r\nConnection: close\r\n\r\n"
        );
        if scheme == "https" {
            let mut tls = tls_connect(stream, &host).await?;
            tls.write_all(req.as_bytes()).await?;
            let mut buf = [0u8; 512];
            let n = tls.read(&mut buf).await?;
            check_status(&buf[..n])
        } else {
            let mut stream = stream;
            stream.write_all(req.as_bytes()).await?;
            let mut buf = [0u8; 512];
            let n = stream.read(&mut buf).await?;
            check_status(&buf[..n])
        }
    };
    match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
        Ok(Ok(())) => Ok(start.elapsed().as_millis() as u64),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("timeout".into()),
    }
}

fn check_status(buf: &[u8]) -> Result<(), BoxErr> {
    let text = String::from_utf8_lossy(buf);
    let code: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    if (200..400).contains(&code) {
        Ok(())
    } else {
        Err(format!("delay test http status {code}").into())
    }
}

pub async fn tls_connect(
    stream: crate::stream::BoxStream,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<crate::stream::BoxStream>, BoxErr> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("bad server name {host}: {e}"))?;
    Ok(connector.connect(server_name, stream).await?)
}

fn parse_query(q: &str) -> std::collections::HashMap<String, String> {
    q.split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((percent_decode(k), percent_decode(&v.replace('+', " "))))
        })
        .collect()
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbound::conn::ConnMetadata;

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("%E9%A6%99%E6%B8%AF"), "香港");
        assert_eq!(percent_decode("plain"), "plain");
    }

    #[test]
    fn ws_accept_key_rfc6455() {
        // RFC 6455 section 1.3 example.
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn ws_frame_lengths() {
        assert_eq!(ws_frame(0x1, b"hi"), vec![0x81, 2, b'h', b'i']);
        let frame = ws_frame(0x1, &[b'x'; 200]);
        assert_eq!(&frame[..4], &[0x81, 126, 0, 200]);
        assert_eq!(frame.len(), 204);
        let frame = ws_frame(0x1, &[b'x'; 70000]);
        assert_eq!(frame[1], 127);
        assert_eq!(u64::from_be_bytes(frame[2..10].try_into().unwrap()), 70000);
    }

    #[test]
    fn ws_client_frame_masked_parse() {
        // Masked text frame "Hi" with mask 01 02 03 04.
        let buf = [0x81, 0x82, 0x01, 0x02, 0x03, 0x04, b'H' ^ 0x01, b'i' ^ 0x02];
        let (opcode, payload, consumed) = ws_parse_client_frame(&buf).unwrap();
        assert_eq!(opcode, 0x1);
        assert_eq!(payload, b"Hi");
        assert_eq!(consumed, buf.len());
        // Incomplete frame waits for more bytes.
        assert!(ws_parse_client_frame(&buf[..5]).is_none());
        // Unmasked ping.
        let (opcode, payload, _) = ws_parse_client_frame(&[0x89, 0x00]).unwrap();
        assert_eq!(opcode, 0x9);
        assert!(payload.is_empty());
    }

    #[test]
    fn secret_authorization() {
        assert!(authorized(None, None, None));
        assert!(authorized(Some(""), None, None));
        assert!(authorized(Some("s3cret"), Some("Bearer s3cret"), None));
        assert!(authorized(Some("s3cret"), None, Some("s3cret")));
        assert!(!authorized(Some("s3cret"), None, None));
        assert!(!authorized(Some("s3cret"), Some("Bearer wrong"), None));
        assert!(!authorized(Some("s3cret"), Some("s3cret"), None));
        assert!(!authorized(Some("s3cret"), None, Some("wrong")));
    }

    #[test]
    fn configs_and_rules_shapes() {
        let v = configs_json("Global", &["rule".into(), "global".into(), "direct".into()]);
        assert_eq!(v["mode"], "global");
        assert_eq!(v["mode-list"], json!(["rule", "global", "direct"]));
        assert_eq!(v["mixed-port"], 0);
        assert_eq!(v["allow-lan"], true);

        let rows = vec![
            ("DomainSuffix".into(), "example.com".into(), "direct".into()),
            ("Match".into(), "".into(), "proxy".into()),
        ];
        let v = rules_json(&rows);
        assert_eq!(v["rules"][0]["type"], "DomainSuffix");
        assert_eq!(v["rules"][0]["payload"], "example.com");
        assert_eq!(v["rules"][0]["proxy"], "direct");
        assert_eq!(v["rules"][1]["type"], "Match");
    }

    #[test]
    fn connections_shape() {
        let reg = ConnRegistry::new();
        let empty = connections_json(&reg);
        assert_eq!(empty["downloadTotal"], 0);
        assert_eq!(empty["uploadTotal"], 0);
        assert_eq!(empty["connections"], json!([]));

        let guard = reg.register(
            ConnMetadata {
                network: "udp".into(),
                inbound: "mixed-in".into(),
                source_ip: "10.0.0.2".into(),
                source_port: 5353,
                destination_ip: "8.8.8.8".into(),
                host: "".into(),
                destination_port: 53,
                dns_mode: "normal".into(),
            },
            vec!["direct".into()],
            "DstPort".into(),
            "53".into(),
        );
        guard.add_upload(40);
        guard.add_download(80);
        let v = connections_json(&reg);
        assert_eq!(v["uploadTotal"], 40);
        assert_eq!(v["downloadTotal"], 80);
        assert_eq!(v["connections"][0]["metadata"]["network"], "udp");
        assert_eq!(v["connections"][0]["rule"], "DstPort");
        assert_eq!(v["connections"][0]["chains"], json!(["direct"]));
    }
}
