//! Remote rule-set fetching (batch C): plain HTTP/1.1 GET over an
//! outbound detour (direct by default), ETag conditional requests,
//! redirect following, and the update/backoff schedule. Parsing and
//! hot-swap live in router.rs; persistence in cache.rs.
use crate::config::BoxErr;
use crate::outbound::Outbounds;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 3600); // 1d
const MAX_CONTENT: usize = 64 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct RemoteDef {
    pub tag: String,
    pub url: String,
    pub url_hash: Vec<u8>,
    pub format: String, // "binary" | "source"
    pub initial_path: Option<String>,
    pub update_interval: Duration,
    pub download_detour: Option<String>,
}

impl RemoteDef {
    pub fn url_hash(url: &str) -> Vec<u8> {
        Sha256::digest(url.as_bytes()).to_vec()
    }
}

/// sing-box duration strings: compound units ms/s/m/h/d/w
/// ("1d", "24h", "1h30m"); a bare number is seconds.
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<f64>() {
        return (n >= 0.0).then(|| Duration::from_secs_f64(n));
    }
    let mut total = Duration::ZERO;
    let mut rest = s;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if num_end == 0 {
            return None;
        }
        let value: f64 = rest[..num_end].parse().ok()?;
        let unit_end = rest[num_end..]
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .map(|i| num_end + i)
            .unwrap_or(rest.len());
        let mult = match &rest[num_end..unit_end] {
            "ms" => 0.001,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            "d" => 86400.0,
            "w" => 604800.0,
            _ => return None,
        };
        total += Duration::from_secs_f64(value * mult);
        rest = &rest[unit_end..];
    }
    Some(total)
}

pub fn update_interval_of(def: &serde_json::Value) -> Duration {
    match def.get("update_interval") {
        Some(serde_json::Value::String(s)) => {
            parse_duration(s).filter(|d| !d.is_zero()).unwrap_or(DEFAULT_UPDATE_INTERVAL)
        }
        Some(serde_json::Value::Number(n)) => n
            .as_f64()
            .filter(|v| *v > 0.0)
            .map(Duration::from_secs_f64)
            .unwrap_or(DEFAULT_UPDATE_INTERVAL),
        _ => DEFAULT_UPDATE_INTERVAL,
    }
}

/// Failure backoff: 30s doubling, capped at 1h and at the update
/// interval itself (a 1m interval never backs off past 1m).
pub fn backoff(failures: u32, interval: Duration) -> Duration {
    let secs = 30u64
        .checked_shl(failures.saturating_sub(1).min(10))
        .unwrap_or(3600)
        .min(3600);
    Duration::from_secs(secs).min(interval.max(Duration::from_secs(1)))
}

pub enum FetchOutcome {
    Updated { content: Vec<u8>, etag: String },
    NotModified,
}

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path: String, // path + query
}

fn parse_url(url: &str) -> Result<ParsedUrl, BoxErr> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("rule-set url must be http(s): {url}").into());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, p) = stripped
            .split_once(']')
            .ok_or_else(|| format!("bad rule-set url host: {url}"))?;
        let port = p
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|_| format!("bad rule-set url port: {url}"))?;
        (h.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (
            h.to_string(),
            Some(p.parse::<u16>().map_err(|_| format!("bad rule-set url port: {url}"))?),
        )
    } else {
        (authority.to_string(), None)
    };
    if host.is_empty() {
        return Err(format!("rule-set url missing host: {url}").into());
    }
    Ok(ParsedUrl {
        https,
        host,
        port: port.unwrap_or(if https { 443 } else { 80 }),
        path: if path.is_empty() { "/".into() } else { path.to_string() },
    })
}

fn resolve_redirect(base: &ParsedUrl, location: &str) -> Result<String, BoxErr> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_string());
    }
    let scheme = if base.https { "https" } else { "http" };
    let host = if base.host.contains(':') {
        format!("[{}]", base.host)
    } else {
        base.host.clone()
    };
    let default_port = if base.https { 443 } else { 80 };
    let authority = if base.port == default_port {
        host
    } else {
        format!("{host}:{}", base.port)
    };
    if let Some(rest) = location.strip_prefix("//") {
        return Ok(format!("{scheme}://{rest}"));
    }
    if location.starts_with('/') {
        return Ok(format!("{scheme}://{authority}{location}"));
    }
    // Relative to the current directory.
    let dir = base
        .path
        .rsplit_once('/')
        .map(|(d, _)| d)
        .unwrap_or("");
    Ok(format!("{scheme}://{authority}{dir}/{location}"))
}

/// GET the rule-set URL through the detour outbound. `etag` sends
/// If-None-Match; a 304 comes back as NotModified.
pub async fn fetch(
    def: &RemoteDef,
    etag: &str,
    outbounds: &Arc<Outbounds>,
) -> Result<FetchOutcome, BoxErr> {
    let detour = def.download_detour.as_deref().unwrap_or("direct");
    let mut url = def.url.clone();
    for _ in 0..=5 {
        let parsed = parse_url(&url)?;
        let outcome = tokio::time::timeout(
            FETCH_TIMEOUT,
            fetch_once(&parsed, etag, detour, outbounds),
        )
        .await
        .map_err(|_| format!("rule-set {} fetch timeout", def.tag))??;
        match outcome {
            FetchOnce::Done(o) => return Ok(o),
            FetchOnce::Redirect(location) => {
                url = resolve_redirect(&parsed, &location)?;
            }
        }
    }
    Err(format!("rule-set {} too many redirects", def.tag).into())
}

enum FetchOnce {
    Done(FetchOutcome),
    Redirect(String),
}

async fn fetch_once(
    url: &ParsedUrl,
    etag: &str,
    detour: &str,
    outbounds: &Arc<Outbounds>,
) -> Result<FetchOnce, BoxErr> {
    let stream = outbounds.dial_tcp(detour, &url.host, url.port).await?;
    let host_header = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: aero-core\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        url.path
    );
    if !etag.is_empty() {
        req.push_str(&format!("If-None-Match: {etag}\r\n"));
    }
    req.push_str("\r\n");

    let raw = if url.https {
        let mut tls = crate::clash::tls_connect(stream, &url.host).await?;
        tls.write_all(req.as_bytes()).await?;
        read_all(&mut tls).await?
    } else {
        let mut stream = stream;
        stream.write_all(req.as_bytes()).await?;
        read_all(&mut stream).await?
    };
    parse_response(&raw)
}

async fn read_all<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, BoxErr> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > MAX_CONTENT + 65536 {
                    return Err("rule-set content too large".into());
                }
            }
            // TLS close without close_notify after a full body is
            // common; keep what arrived and let the parser judge.
            Err(_) if !raw.is_empty() => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(raw)
}

fn parse_response(raw: &[u8]) -> Result<FetchOnce, BoxErr> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("rule-set http: bad response (no header end)")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("rule-set http: bad status line")?;
    let header = |name: &str| -> Option<String> {
        head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_string())
        })
    };
    match status {
        200 => {
            let body = &raw[split + 4..];
            let content = if header("transfer-encoding")
                .map(|v| v.to_ascii_lowercase().contains("chunked"))
                .unwrap_or(false)
            {
                dechunk_strict(body)?
            } else if let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
                body.get(..len)
                    .ok_or("rule-set http: body shorter than content-length")?
                    .to_vec()
            } else {
                body.to_vec()
            };
            if content.len() > MAX_CONTENT {
                return Err("rule-set content too large".into());
            }
            Ok(FetchOnce::Done(FetchOutcome::Updated {
                content,
                etag: header("etag").unwrap_or_default(),
            }))
        }
        304 => Ok(FetchOnce::Done(FetchOutcome::NotModified)),
        301 | 302 | 303 | 307 | 308 => {
            let location = header("location").ok_or("rule-set http redirect without Location")?;
            Ok(FetchOnce::Redirect(location))
        }
        other => Err(format!("rule-set http status {other}").into()),
    }
}

/// Strict chunked decoding for rule-set downloads: any framing
/// error rejects the whole body (the previous set stays in place)
/// instead of silently truncating.
fn dechunk_strict(body: &[u8]) -> Result<Vec<u8>, BoxErr> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let pos = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("rule-set http: chunked body truncated")?;
        let size_text = String::from_utf8_lossy(&rest[..pos]).into_owned();
        let size = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
            .map_err(|_| "rule-set http: bad chunk size")?;
        if size == 0 {
            return Ok(out);
        }
        let start = pos + 2;
        let end = start
            .checked_add(size)
            .filter(|e| *e + 2 <= rest.len())
            .ok_or("rule-set http: chunked body truncated")?;
        if &rest[end..end + 2] != b"\r\n" {
            return Err("rule-set http: chunk missing CRLF".into());
        }
        out.extend_from_slice(&rest[start..end]);
        if out.len() > MAX_CONTENT {
            return Err("rule-set content too large".into());
        }
        rest = &rest[end + 2..];
    }
}

pub fn dechunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..pos]).trim(), 16)
            .unwrap_or(0);
        if size == 0 || pos + 2 + size > rest.len() {
            break;
        }
        out.extend_from_slice(&rest[pos + 2..pos + 2 + size]);
        let advance = pos + 2 + size + 2;
        if advance >= rest.len() {
            break;
        }
        rest = &rest[advance..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_parse() {
        assert_eq!(parse_duration("1d"), Some(Duration::from_secs(86400)));
        assert_eq!(parse_duration("24h"), Some(Duration::from_secs(86400)));
        assert_eq!(parse_duration("1h30m"), Some(Duration::from_secs(5400)));
        assert_eq!(parse_duration("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(parse_duration("90"), Some(Duration::from_secs(90)));
        assert_eq!(parse_duration("bogus"), None);
        assert_eq!(parse_duration(""), None);
        // default when absent/invalid/zero
        assert_eq!(update_interval_of(&serde_json::json!({})), DEFAULT_UPDATE_INTERVAL);
        assert_eq!(
            update_interval_of(&serde_json::json!({"update_interval": "0s"})),
            DEFAULT_UPDATE_INTERVAL
        );
        assert_eq!(
            update_interval_of(&serde_json::json!({"update_interval": "12h"})),
            Duration::from_secs(43200)
        );
    }

    #[test]
    fn backoff_schedule() {
        let day = DEFAULT_UPDATE_INTERVAL;
        assert_eq!(backoff(1, day), Duration::from_secs(30));
        assert_eq!(backoff(2, day), Duration::from_secs(60));
        assert_eq!(backoff(3, day), Duration::from_secs(120));
        assert_eq!(backoff(20, day), Duration::from_secs(3600));
        // capped by a short interval
        assert_eq!(backoff(5, Duration::from_secs(60)), Duration::from_secs(60));
    }

    #[test]
    fn url_and_redirect() {
        let u = parse_url("https://example.com:8443/a/b.srs?x=1").unwrap();
        assert!(u.https && u.host == "example.com" && u.port == 8443 && u.path == "/a/b.srs?x=1");
        let u = parse_url("http://[2001:db8::1]/x.json").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port, 80);
        assert!(parse_url("ftp://example.com/x").is_err());
        let base = parse_url("https://example.com/a/b.srs").unwrap();
        assert_eq!(resolve_redirect(&base, "/c.srs").unwrap(), "https://example.com/c.srs");
        assert_eq!(resolve_redirect(&base, "c.srs").unwrap(), "https://example.com/a/c.srs");
        assert_eq!(
            resolve_redirect(&base, "https://cdn.example.com/c.srs").unwrap(),
            "https://cdn.example.com/c.srs"
        );
    }

    #[test]
    fn response_parse() {
        let raw = b"HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 3\r\n\r\nabc";
        match parse_response(raw).unwrap() {
            FetchOnce::Done(FetchOutcome::Updated { content, etag }) => {
                assert_eq!(content, b"abc");
                assert_eq!(etag, "\"v1\"");
            }
            _ => panic!("expected updated"),
        }
        let raw = b"HTTP/1.1 304 Not Modified\r\n\r\n";
        assert!(matches!(
            parse_response(raw).unwrap(),
            FetchOnce::Done(FetchOutcome::NotModified)
        ));
        let raw = b"HTTP/1.1 500 Server Error\r\n\r\n";
        assert!(parse_response(raw).is_err());
        // Truncated chunked / content-length bodies are rejected,
        // not silently shortened.
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc";
        assert!(parse_response(raw).is_err());
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
        assert!(parse_response(raw).is_err());
        // chunked
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        match parse_response(raw).unwrap() {
            FetchOnce::Done(FetchOutcome::Updated { content, .. }) => {
                assert_eq!(content, b"abcde")
            }
            _ => panic!("expected updated"),
        }
    }
}
