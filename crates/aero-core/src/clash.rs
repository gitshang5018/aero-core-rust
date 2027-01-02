//! Minimal Clash API: GET /proxies, GET /proxies/{name},
//! PUT /proxies/{name} (selector switch), GET /proxies/{name}/delay,
//! GET /connections (empty in phase 1), GET /version.
use crate::config::BoxErr;
use crate::inbound::{split_host_port, Context};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub async fn serve(addr: &str, ctx: Arc<Context>) -> Result<(), BoxErr> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("clash api bind {addr}: {e}"))?;
    eprintln!("[aero-core] clash api listening on {addr}");
    loop {
        let (stream, _) = listener.accept().await?;
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _ = handle(stream, &ctx).await;
        });
    }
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
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_path.to_string(), String::new()),
    };
    let segments: Vec<String> = path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| percent_decode(s))
        .collect();

    let (status, payload): (u16, Value) = match (method, segments.as_slice()) {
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
                    Ok(()) => (204, Value::Null),
                    Err(e) => (400, json!({"message": e.to_string()})),
                },
                None => (400, json!({"message": "missing name"})),
            }
        }
        ("GET", [s, name, d]) if s == "proxies" && d == "delay" => {
            let params = parse_query(&query);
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
        ("GET", [s]) if s == "connections" => (
            200,
            json!({"downloadTotal": 0, "uploadTotal": 0, "connections": []}),
        ),
        _ => (404, json!({"message": "not found"})),
    };

    let body = if payload.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(&payload).unwrap_or_default()
    };
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(&body).await?;
    Ok(())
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

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("%E9%A6%99%E6%B8%AF"), "香港");
        assert_eq!(percent_decode("plain"), "plain");
    }
}
