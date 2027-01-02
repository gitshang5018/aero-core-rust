//! Hysteria2 outbound (phase 3, batch 1).
//!
//! Wire behavior follows the public Hysteria 2 protocol specification
//! (QUIC + RFC 9221 datagrams, HTTP/3 masqueraded auth, TCPRequest
//! streams, UDPMessage datagrams, Salamander obfs, Brutal rate
//! signalling via `Hysteria-CC-RX`). Implemented from the spec; no
//! reference implementation code is copied. The HPACK/QPACK Huffman
//! code table below is the normative constant table of RFC 7541
//! Appendix B (code components of IETF documents are Simplified BSD).
//!
//! Config fields (AeroWrt generator output, sing-box subset):
//! - `server` / `server_port`, `password`
//! - `tls.server_name` (SNI), `tls.insecure` (generator always emits
//!   true for HY2; absent also defaults to true, self-signed airport
//!   certs), `tls.alpn` (default `["h3"]`)
//! - certificate pin: `pin_sha256` / `pinSHA256` (top level or under
//!   `tls`) is the SHA256 fingerprint of the certificate DER, as in
//!   `hysteria2://...?pinSHA256=`. `tls.certificate_public_key_sha256`
//!   (string or list, sing-box semantics) is the SHA256 of the SPKI.
//!   The AeroWrt generator never emits either (pinSHA256 has no
//!   sing-box equivalent and is dropped there with a warning), but if
//!   present here the pin is enforced even when `insecure` is true.
//!   A configured pin matches against either the DER or the SPKI
//!   fingerprint, so a DER pin placed in the SPKI field still pins
//!   exactly one certificate/key. Values may be hex (with or without
//!   `:` separators) or base64.
//! - `up_mbps` / `down_mbps`: Brutal fixed rate. `down_mbps` is sent
//!   as `Hysteria-CC-RX` (bytes/s); `up_mbps` drives the local Brutal
//!   congestion controller, capped by the server's `Hysteria-CC-RX`
//!   reply. 0/absent means BBR. If the server replies `auto` the
//!   controller falls back to BBR for that connection.
//! - `obfs: {type: "salamander", password}` (gecko is not supported)
//! - `server_ports: ["40000:50000", ...]` + `hop_interval: "30s"`:
//!   port hopping is done at the socket layer (destination port is
//!   rotated, replies are presented from the canonical server
//!   address), so the QUIC connection/CID survives hops.
//!
//! One QUIC connection per outbound is cached and multiplexed across
//! TCP streams and UDP sessions; a closed connection is re-dialed on
//! next use (one transparent retry for TCP dials that fail because
//! the cached connection died).
use crate::config::{BoxErr, Outbound};
use crate::stream::{base64_decode, boxed, random_bytes, BoxStream};
use bytes::Bytes;
use serde_json::Value;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

const TCP_REQUEST_ID: u64 = 0x401;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Per-datagram debug logging, off unless `AERO_HY2_DEBUG=1`.
/// Auth result, UDP session creation, unknown-session datagrams and
/// pump shutdown are always logged (once per connection/session).
pub fn debug_enabled() -> bool {
    static DEBUG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DEBUG.get_or_init(|| {
        std::env::var("AERO_HY2_DEBUG")
            .map(|v| v != "0" && !v.is_empty())
            .unwrap_or(false)
    })
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Hy2Config {
    pub tag: String,
    pub server: String,
    pub server_port: Option<u16>,
    pub password: String,
    /// Brutal tx rate, bytes/s (0 = BBR).
    pub up_bps: u64,
    /// Advertised rx rate, bytes/s (0 = unknown, server uses BBR).
    pub down_bps: u64,
    pub obfs_password: Option<String>,
    pub server_ports: Vec<(u16, u16)>,
    pub hop_interval: Duration,
    pub server_name: Option<String>,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub pins: Vec<[u8; 32]>,
}

fn mbps_to_bps(v: Option<&Value>) -> u64 {
    let mbps = match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    };
    if mbps > 0.0 {
        (mbps * 1_000_000.0 / 8.0) as u64
    } else {
        0
    }
}

/// Parse a duration like "30s" / "500ms" / "2m" / bare seconds.
pub(crate) fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let (num, mult_ms) = if let Some(n) = s.strip_suffix("ms") {
        (n, 1u64)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1_000)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60_000)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3_600_000)
    } else {
        (s, 1_000)
    };
    let v: f64 = num.trim().parse().ok()?;
    if v <= 0.0 {
        return None;
    }
    Some(Duration::from_millis((v * mult_ms as f64) as u64))
}

/// Parse `server_ports` entries: "40000:50000", "40000-50000", "40000",
/// possibly comma-joined. Returns inclusive ranges.
pub fn parse_server_ports(v: Option<&Value>) -> Result<Vec<(u16, u16)>, BoxErr> {
    let mut items: Vec<String> = Vec::new();
    match v {
        Some(Value::Array(a)) => {
            for it in a {
                match it {
                    Value::String(s) => items.push(s.clone()),
                    Value::Number(n) => items.push(n.to_string()),
                    _ => return Err("hysteria2 server_ports entries must be strings".into()),
                }
            }
        }
        Some(Value::String(s)) => items.push(s.clone()),
        Some(_) => return Err("hysteria2 server_ports must be a list of ranges".into()),
        None => {}
    }
    let mut out = Vec::new();
    for item in items {
        for part in item.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (lo, hi) = match part.split_once([':', '-']) {
                Some((a, b)) => (a.trim().parse::<u16>(), b.trim().parse::<u16>()),
                None => {
                    let p = part.parse::<u16>();
                    (p.clone(), p)
                }
            };
            let (lo, hi) = match (lo, hi) {
                (Ok(lo), Ok(hi)) if lo > 0 && lo <= hi => (lo, hi),
                _ => return Err(format!("hysteria2 bad server_ports range {part:?}").into()),
            };
            out.push((lo, hi));
        }
    }
    Ok(out)
}

/// Decode a pin value: hex (optional `:` separators) or base64, 32 bytes.
pub fn parse_pin(s: &str) -> Result<[u8; 32], BoxErr> {
    let t = s.trim();
    let hex: String = t
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    let bytes = if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        (0..32)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    } else {
        base64_decode(t).map_err(|_| format!("hysteria2 pin is not hex or base64: {s:?}"))?
    };
    bytes
        .try_into()
        .map_err(|_| format!("hysteria2 pin must decode to 32 bytes: {s:?}").into())
}

pub(crate) fn collect_pins(o: &Outbound) -> Result<Vec<[u8; 32]>, BoxErr> {
    let tls = o.extra.get("tls");
    let mut raw: Vec<String> = Vec::new();
    let mut push = |v: Option<&Value>| match v {
        Some(Value::String(s)) if !s.trim().is_empty() => raw.push(s.clone()),
        Some(Value::Array(a)) => {
            for it in a {
                if let Value::String(s) = it {
                    if !s.trim().is_empty() {
                        raw.push(s.clone());
                    }
                }
            }
        }
        _ => {}
    };
    for key in [
        "pin_sha256",
        "pinSHA256",
        "pin-sha256",
        "certificate_public_key_sha256",
    ] {
        push(o.extra.get(key));
        push(tls.and_then(|t| t.get(key)));
    }
    raw.iter().map(|s| parse_pin(s)).collect()
}

impl Hy2Config {
    pub fn from_outbound(o: &Outbound) -> Result<Hy2Config, BoxErr> {
        let tag = o.tag().to_string();
        if let Some(detour) = o.extra.get("detour").and_then(Value::as_str) {
            if !detour.is_empty() {
                return Err(format!(
                    "hysteria2 outbound {tag}: detour ({detour}) is not supported yet"
                )
                .into());
            }
        }
        let server = o
            .server
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("hysteria2 outbound {tag} missing server"))?;
        let server_ports = parse_server_ports(o.extra.get("server_ports"))?;
        if o.server_port.is_none() && server_ports.is_empty() {
            return Err(format!(
                "hysteria2 outbound {tag} missing server_port (and no server_ports)"
            )
            .into());
        }
        let password = o
            .extra
            .get("password")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("hysteria2 outbound {tag} missing password"))?
            .to_string();
        let obfs_password = match o.extra.get("obfs") {
            None | Some(Value::Null) => None,
            Some(obfs) => {
                let kind = obfs.get("type").and_then(Value::as_str).unwrap_or("");
                if kind.is_empty() {
                    None
                } else if kind != "salamander" {
                    return Err(format!(
                        "hysteria2 outbound {tag}: obfs type {kind:?} not supported (salamander only)"
                    )
                    .into());
                } else {
                    let pw = obfs
                        .get("password")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            format!("hysteria2 outbound {tag}: obfs salamander missing password")
                        })?;
                    if pw.len() < 4 {
                        return Err(format!(
                            "hysteria2 outbound {tag}: obfs salamander password too short (<4)"
                        )
                        .into());
                    }
                    Some(pw.to_string())
                }
            }
        };
        let hop_interval = o
            .extra
            .get("hop_interval")
            .and_then(|v| match v {
                Value::String(s) => parse_duration(s),
                Value::Number(n) => n.as_f64().map(|s| Duration::from_secs_f64(s.max(0.0))),
                _ => None,
            })
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_secs(30));
        let tls = o.extra.get("tls");
        let alpn = tls
            .and_then(|t| t.get("alpn"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect::<Vec<String>>()
            })
            .filter(|a: &Vec<String>| !a.is_empty())
            .unwrap_or_else(|| vec!["h3".to_string()]);
        Ok(Hy2Config {
            tag,
            server,
            server_port: o.server_port,
            password,
            up_bps: mbps_to_bps(o.extra.get("up_mbps")),
            down_bps: mbps_to_bps(o.extra.get("down_mbps")),
            obfs_password,
            server_ports,
            hop_interval,
            server_name: tls
                .and_then(|t| t.get("server_name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from),
            // HY2 servers commonly use self-signed certs; the AeroWrt
            // generator always emits insecure:true. Absent = true;
            // an explicit false turns on full WebPKI verification
            // (a configured pin is enforced either way).
            insecure: tls
                .and_then(|t| t.get("insecure"))
                .and_then(Value::as_bool)
                .unwrap_or(true),
            alpn,
            pins: collect_pins(o)?,
        })
    }

    fn canonical_port(&self) -> u16 {
        self.server_port
            .unwrap_or_else(|| self.server_ports.first().map(|r| r.0).unwrap_or(443))
    }
    fn sni(&self) -> String {
        self.server_name
            .clone()
            .unwrap_or_else(|| self.server.clone())
    }
}

// ---------------------------------------------------------------------------
// QUIC varint (RFC 9000 §16)
// ---------------------------------------------------------------------------

pub fn encode_varint(v: u64, out: &mut Vec<u8>) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16_384 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1_073_741_824 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// Decode a varint from `buf`; returns (value, bytes consumed).
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        v = (v << 8) | b as u64;
    }
    Some((v, len))
}

async fn read_varint_stream(recv: &mut quinn::RecvStream) -> Result<u64, BoxErr> {
    let mut first = [0u8; 1];
    recv.read_exact(&mut first)
        .await
        .map_err(|e| format!("hysteria2 stream read: {e}"))?;
    let len = 1usize << (first[0] >> 6);
    let mut v = (first[0] & 0x3f) as u64;
    if len > 1 {
        let mut rest = vec![0u8; len - 1];
        recv.read_exact(&mut rest)
            .await
            .map_err(|e| format!("hysteria2 stream read: {e}"))?;
        for b in rest {
            v = (v << 8) | b as u64;
        }
    }
    Ok(v)
}

// ---------------------------------------------------------------------------
// Salamander obfs: [8-byte salt][payload XOR BLAKE2b-256(psk || salt) cycled]
// ---------------------------------------------------------------------------

type Blake2b256 = blake2::Blake2b<blake2::digest::consts::U32>;

#[derive(Clone)]
pub struct Salamander {
    psk: Vec<u8>,
}

impl Salamander {
    pub fn new(password: &str) -> Salamander {
        Salamander {
            psk: password.as_bytes().to_vec(),
        }
    }
    fn keystream(&self, salt: &[u8; 8]) -> [u8; 32] {
        use blake2::Digest;
        let mut h = Blake2b256::new();
        h.update(&self.psk);
        h.update(salt);
        h.finalize().into()
    }
    pub fn obfuscate(&self, packet: &[u8], salt: [u8; 8]) -> Vec<u8> {
        let key = self.keystream(&salt);
        let mut out = Vec::with_capacity(packet.len() + 8);
        out.extend_from_slice(&salt);
        out.extend(packet.iter().enumerate().map(|(i, b)| b ^ key[i % 32]));
        out
    }
    /// Deobfuscate in place; returns payload length, or None if the
    /// datagram is too short to carry a salt (caller drops it).
    pub fn deobfuscate_in_place(&self, buf: &mut [u8]) -> Option<usize> {
        if buf.len() <= 8 {
            return None;
        }
        let mut salt = [0u8; 8];
        salt.copy_from_slice(&buf[..8]);
        let key = self.keystream(&salt);
        for i in 8..buf.len() {
            buf[i] ^= key[(i - 8) % 32];
        }
        buf.copy_within(8.., 0);
        Some(buf.len() - 8)
    }
}

// ---------------------------------------------------------------------------
// Certificate pinning
// ---------------------------------------------------------------------------

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

/// Read one DER TLV at `off`; returns (tag, header_len, content_len).
fn der_tlv(buf: &[u8], off: usize) -> Option<(u8, usize, usize)> {
    let tag = *buf.get(off)?;
    let first_len = *buf.get(off + 1)? as usize;
    if first_len < 0x80 {
        Some((tag, 2, first_len))
    } else {
        let n = first_len & 0x7f;
        if n == 0 || n > 4 || buf.len() < off + 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | buf[off + 2 + i] as usize;
        }
        Some((tag, 2 + n, len))
    }
}

/// Extract the subjectPublicKeyInfo TLV (raw DER) from a certificate.
pub fn cert_spki_der(cert: &[u8]) -> Option<&[u8]> {
    // Certificate ::= SEQ { tbsCertificate SEQ { [0] version?, serial,
    // signature, issuer, validity, subject, subjectPublicKeyInfo, ... } }
    let (tag, hdr, _) = der_tlv(cert, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs_hdr, _) = der_tlv(cert, hdr)?;
    if tag != 0x30 {
        return None;
    }
    let mut off = hdr + tbs_hdr;
    // optional [0] EXPLICIT version
    if cert.get(off) == Some(&0xa0) {
        let (_, h, l) = der_tlv(cert, off)?;
        off += h + l;
    }
    // skip serial, signature, issuer, validity, subject (5 TLVs)
    for _ in 0..5 {
        let (_, h, l) = der_tlv(cert, off)?;
        off += h + l;
    }
    let (tag, h, l) = der_tlv(cert, off)?;
    if tag != 0x30 || off + h + l > cert.len() {
        return None;
    }
    Some(&cert[off..off + h + l])
}

/// True if `cert_der` matches any pin, by DER or by SPKI fingerprint.
pub fn pin_matches(pins: &[[u8; 32]], cert_der: &[u8]) -> bool {
    if pins.is_empty() {
        return false;
    }
    let der_hash = sha256(cert_der);
    if pins.contains(&der_hash) {
        return true;
    }
    match cert_spki_der(cert_der) {
        Some(spki) => pins.contains(&sha256(spki)),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Minimal QPACK (RFC 9204) for the auth exchange: literal/indexed field
// lines against the static table only, no dynamic table (we advertise
// QPACK_MAX_TABLE_CAPACITY=0). String literals may be Huffman coded
// (RFC 7541 Appendix B) on decode; we never Huffman-encode.
// ---------------------------------------------------------------------------

/// QPACK static table (RFC 9204 Appendix A): (name, value).
const QPACK_STATIC: &[(&str, &str)] = &[
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// HPACK Huffman codes (RFC 7541 Appendix B): (code, bit length) for
/// symbols 0..=256 (256 = EOS, only used as padding).
const HUFFMAN_CODES: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

/// Decode an HPACK Huffman-coded string. Padding must be a <8-bit run
/// of ones (prefix of EOS); an actual EOS symbol is an error.
pub fn huffman_decode(data: &[u8]) -> Result<Vec<u8>, BoxErr> {
    let mut out = Vec::with_capacity(data.len() * 2);
    let mut acc: u64 = 0;
    let mut acc_bits: u32 = 0;
    for &byte in data {
        acc = (acc << 8) | byte as u64;
        acc_bits += 8;
        loop {
            // Find a code that is a prefix of the accumulated bits.
            // Codes are 5..=30 bits; only try lengths we have.
            let mut matched: Option<(usize, u8)> = None;
            if acc_bits >= 5 {
                for (sym, &(code, len)) in HUFFMAN_CODES.iter().enumerate() {
                    let len = len as u32;
                    if len <= acc_bits && (acc >> (acc_bits - len)) as u32 == code {
                        matched = Some((sym, len as u8));
                        break;
                    }
                }
            }
            match matched {
                Some((256, _)) => return Err("qpack huffman: EOS symbol in string".into()),
                Some((sym, len)) => {
                    out.push(sym as u8);
                    acc_bits -= len as u32;
                    acc &= (1u64 << acc_bits) - 1;
                }
                None => break,
            }
        }
    }
    if acc_bits >= 8 {
        return Err("qpack huffman: trailing bits too long".into());
    }
    if acc_bits > 0 && acc != (1u64 << acc_bits) - 1 {
        return Err("qpack huffman: padding is not all ones".into());
    }
    Ok(out)
}

fn encode_prefix_int(out: &mut Vec<u8>, first_byte_base: u8, prefix_bits: u32, mut value: u64) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if value < max_prefix {
        out.push(first_byte_base | value as u8);
        return;
    }
    out.push(first_byte_base | max_prefix as u8);
    value -= max_prefix;
    while value >= 128 {
        out.push(((value % 128) + 128) as u8);
        value /= 128;
    }
    out.push(value as u8);
}

fn encode_string(out: &mut Vec<u8>, s: &[u8]) {
    // H=0, 7-bit prefix length, raw bytes.
    encode_prefix_int(out, 0x00, 7, s.len() as u64);
    out.extend_from_slice(s);
}

fn encode_literal_name_ref(out: &mut Vec<u8>, static_index: u64, value: &str) {
    // 01 N=0 T=1, 4-bit prefix index.
    encode_prefix_int(out, 0x50, 4, static_index);
    encode_string(out, value.as_bytes());
}

fn encode_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    // 001 N=0, name as string with 3-bit prefix length (H=0).
    encode_prefix_int(out, 0x20, 3, name.len() as u64);
    out.extend_from_slice(name.as_bytes());
    encode_string(out, value.as_bytes());
}

/// Build the HTTP/3 HEADERS frame for `POST https://hysteria/auth`.
pub fn build_auth_request(password: &str, cc_rx_bps: u64, padding: &str) -> Vec<u8> {
    let mut section = vec![0x00, 0x00]; // Required Insert Count=0, Base=0
    section.push(0xc0 | 20); // indexed :method POST (static 20)
    section.push(0xc0 | 23); // indexed :scheme https (static 23)
    encode_literal_name_ref(&mut section, 1, "/auth"); // :path
    encode_literal_name_ref(&mut section, 0, "hysteria"); // :authority
    encode_literal(&mut section, "hysteria-auth", password);
    encode_literal(&mut section, "hysteria-cc-rx", &cc_rx_bps.to_string());
    encode_literal(&mut section, "hysteria-padding", padding);
    let mut frame = Vec::with_capacity(section.len() + 4);
    encode_varint(0x01, &mut frame); // HEADERS frame type
    encode_varint(section.len() as u64, &mut frame);
    frame.extend_from_slice(&section);
    frame
}

struct QpackCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> QpackCursor<'a> {
    fn byte(&mut self) -> Result<u8, BoxErr> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or("qpack: unexpected end of field section")?;
        self.pos += 1;
        Ok(b)
    }
    fn prefix_int(&mut self, first: u8, prefix_bits: u32) -> Result<u64, BoxErr> {
        let max_prefix = (1u64 << prefix_bits) - 1;
        let mut value = (first as u64) & max_prefix;
        if value < max_prefix {
            return Ok(value);
        }
        let mut shift = 0u32;
        loop {
            let b = self.byte()?;
            value += ((b & 0x7f) as u64) << shift;
            shift += 7;
            if shift > 56 {
                return Err("qpack: prefix integer too large".into());
            }
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
    }
    /// String literal; `first` is its first byte, `prefix_bits` the
    /// length prefix width (7 for values, 3 for literal names).
    fn string(&mut self, first: u8, prefix_bits: u32) -> Result<Vec<u8>, BoxErr> {
        let huffman = first & (1u8 << prefix_bits) != 0;
        let len = self.prefix_int(first, prefix_bits)? as usize;
        if self.pos + len > self.buf.len() {
            return Err("qpack: string overruns field section".into());
        }
        let raw = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        if huffman {
            huffman_decode(raw)
        } else {
            Ok(raw.to_vec())
        }
    }
}

/// Decode a QPACK field section (static table + literals only).
pub fn qpack_decode_section(buf: &[u8]) -> Result<Vec<(String, String)>, BoxErr> {
    let mut cur = QpackCursor { buf, pos: 0 };
    let first = cur.byte()?;
    let _required_insert_count = cur.prefix_int(first, 8)?;
    let first = cur.byte()?;
    let _base = cur.prefix_int(first, 7)?; // sign bit ignored: no dynamic refs accepted
    let mut fields = Vec::new();
    while cur.pos < buf.len() {
        let b = cur.byte()?;
        if b & 0x80 != 0 {
            // Indexed field line.
            if b & 0x40 == 0 {
                return Err("qpack: dynamic table reference not supported".into());
            }
            let idx = cur.prefix_int(b, 6)? as usize;
            let (name, value) = QPACK_STATIC
                .get(idx)
                .ok_or_else(|| format!("qpack: static index {idx} out of range"))?;
            fields.push((name.to_string(), value.to_string()));
        } else if b & 0x40 != 0 {
            // Literal with name reference (01 N T, T = static table).
            if b & 0x10 == 0 {
                return Err("qpack: dynamic table reference not supported".into());
            }
            let idx = cur.prefix_int(b, 4)? as usize;
            let name = QPACK_STATIC
                .get(idx)
                .map(|(n, _)| n.to_string())
                .ok_or_else(|| format!("qpack: static index {idx} out of range"))?;
            let vfirst = cur.byte()?;
            let value = cur.string(vfirst, 7)?;
            fields.push((name, String::from_utf8_lossy(&value).into_owned()));
        } else if b & 0x20 != 0 {
            // Literal without name reference; name length is in `b`.
            let name = cur.string(b, 3)?;
            let vfirst = cur.byte()?;
            let value = cur.string(vfirst, 7)?;
            fields.push((
                String::from_utf8_lossy(&name).into_owned(),
                String::from_utf8_lossy(&value).into_owned(),
            ));
        } else {
            return Err("qpack: post-base field line not supported".into());
        }
    }
    Ok(fields)
}

fn header<'a>(fields: &'a [(String, String)], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

// ---------------------------------------------------------------------------
// Brutal congestion control: fixed-rate sender that does not back off
// on loss. Window = rate * smoothed RTT, scaled up by the ratio of
// target rate to measured ACK rate (loss compensation, capped).
// Falls back to delegating to quinn's BBR when switched off (server
// replied `Hysteria-CC-RX: auto`, or rate adjusted to 0).
// ---------------------------------------------------------------------------

/// Pure window computation, split out for unit tests.
pub fn brutal_window(
    rate_bps: u64,
    rtt: Duration,
    ack_rate_bps: f64,
    app_limited: bool,
    mtu: u64,
) -> u64 {
    if rate_bps == 0 {
        return 16 * mtu.max(1200);
    }
    let rtt_secs = rtt.as_secs_f64().clamp(0.001, 2.0);
    let base = rate_bps as f64 * rtt_secs;
    let compensation = if !app_limited && ack_rate_bps > 0.0 {
        (rate_bps as f64 / ack_rate_bps).clamp(1.0, 2.5)
    } else {
        1.0
    };
    let window = base * compensation;
    let min_window = (16 * mtu.max(1200)) as f64;
    let max_window = (rate_bps as f64 * 2.0).max(min_window);
    window.clamp(min_window, max_window) as u64
}

struct BrutalFactory {
    rate_bps: Arc<AtomicU64>,
    enabled: Arc<AtomicBool>,
}

impl quinn_proto::congestion::ControllerFactory for BrutalFactory {
    fn build(
        self: Arc<Self>,
        now: Instant,
        current_mtu: u16,
    ) -> Box<dyn quinn_proto::congestion::Controller> {
        Box::new(Brutal {
            rate_bps: self.rate_bps.clone(),
            enabled: self.enabled.clone(),
            bbr: Arc::new(quinn_proto::congestion::BbrConfig::default()).build(now, current_mtu),
            mtu: current_mtu as u64,
            rtt: Duration::from_millis(100),
            ack_rate_bps: 0.0,
            ack_window_start: None,
            acked_in_window: 0,
            app_limited: false,
        })
    }
}

struct Brutal {
    rate_bps: Arc<AtomicU64>,
    enabled: Arc<AtomicBool>,
    bbr: Box<dyn quinn_proto::congestion::Controller>,
    mtu: u64,
    rtt: Duration,
    ack_rate_bps: f64,
    ack_window_start: Option<Instant>,
    acked_in_window: u64,
    app_limited: bool,
}

impl Brutal {
    fn active(&self) -> bool {
        self.enabled.load(Ordering::Relaxed) && self.rate_bps.load(Ordering::Relaxed) > 0
    }
}

impl quinn_proto::congestion::Controller for Brutal {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        if !self.active() {
            self.bbr.on_sent(now, bytes, last_packet_number);
        }
    }
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        // Keep the BBR delegate warm so an `auto` fallback is seamless.
        self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        if !self.active() {
            return;
        }
        self.rtt = rtt.get();
        self.app_limited = app_limited;
        let start = *self.ack_window_start.get_or_insert(now);
        self.acked_in_window += bytes;
        let elapsed = now.duration_since(start);
        if elapsed >= Duration::from_millis(10) && elapsed >= self.rtt / 4 {
            let inst = self.acked_in_window as f64 / elapsed.as_secs_f64();
            self.ack_rate_bps = if self.ack_rate_bps == 0.0 {
                inst
            } else {
                self.ack_rate_bps * 0.7 + inst * 0.3
            };
            self.ack_window_start = Some(now);
            self.acked_in_window = 0;
        }
    }
    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.bbr
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        self.app_limited = app_limited;
    }
    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.bbr
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        // Brutal: loss does not reduce the window; the ACK-rate
        // compensation in window() is the only adjustment.
    }
    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu as u64;
        self.bbr.on_mtu_update(new_mtu);
    }
    fn window(&self) -> u64 {
        if !self.active() {
            return self.bbr.window();
        }
        brutal_window(
            self.rate_bps.load(Ordering::Relaxed),
            self.rtt,
            self.ack_rate_bps,
            self.app_limited,
            self.mtu,
        )
    }
    fn metrics(&self) -> quinn_proto::congestion::ControllerMetrics {
        let mut m = self.bbr.metrics();
        m.congestion_window = self.window();
        if self.active() {
            m.pacing_rate = Some(self.rate_bps.load(Ordering::Relaxed) * 8);
        }
        m
    }
    fn clone_box(&self) -> Box<dyn quinn_proto::congestion::Controller> {
        Box::new(Brutal {
            rate_bps: self.rate_bps.clone(),
            enabled: self.enabled.clone(),
            bbr: self.bbr.clone_box(),
            mtu: self.mtu,
            rtt: self.rtt,
            ack_rate_bps: self.ack_rate_bps,
            ack_window_start: self.ack_window_start,
            acked_in_window: self.acked_in_window,
            app_limited: self.app_limited,
        })
    }
    fn initial_window(&self) -> u64 {
        if !self.active() {
            return self.bbr.initial_window();
        }
        (self.rate_bps.load(Ordering::Relaxed) / 10).clamp(16_384, 262_144)
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

// ---------------------------------------------------------------------------
// UDP socket wrapper: Salamander obfs + port hopping below QUIC.
// No GSO/GRO/ECN on this path (max 1 segment); the plain path (no
// obfs, no hopping) uses quinn's own optimized socket instead.
// ---------------------------------------------------------------------------

fn splitmix64(state: &AtomicU64) -> u64 {
    let mut z = state
        .fetch_add(0x9e37_79b9_7f4a7c15, Ordering::Relaxed)
        .wrapping_add(0x9e37_79b9_7f4a7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

pub fn pick_hop_port(ports: &[(u16, u16)], rand: u64) -> u16 {
    let total: u64 = ports.iter().map(|(lo, hi)| (hi - lo) as u64 + 1).sum();
    if total == 0 {
        return 443;
    }
    let mut n = rand % total;
    for (lo, hi) in ports {
        let span = (hi - lo) as u64 + 1;
        if n < span {
            return lo + n as u16;
        }
        n -= span;
    }
    ports[0].0
}

struct HopState {
    ports: Vec<(u16, u16)>,
    interval: Duration,
    inner: Mutex<(u16, Instant)>,
    rand_state: AtomicU64,
}

impl HopState {
    fn new(ports: Vec<(u16, u16)>, interval: Duration) -> HopState {
        let seed = u64::from_be_bytes(random_bytes(8).try_into().unwrap());
        let rand_state = AtomicU64::new(seed);
        let port = pick_hop_port(&ports, splitmix64(&rand_state));
        HopState {
            ports,
            interval,
            inner: Mutex::new((port, Instant::now())),
            rand_state,
        }
    }
    fn current_port(&self) -> u16 {
        let mut guard = self.inner.lock().unwrap();
        if guard.1.elapsed() >= self.interval {
            let mut next = pick_hop_port(&self.ports, splitmix64(&self.rand_state));
            if next == guard.0 {
                next = pick_hop_port(&self.ports, splitmix64(&self.rand_state));
            }
            guard.0 = next;
            guard.1 = Instant::now();
        }
        guard.0
    }
}

struct Hy2Socket {
    inner: tokio::net::UdpSocket,
    obfs: Option<Salamander>,
    hop: Option<HopState>,
    /// Address quinn believes the peer has; hop replies arriving from
    /// a different source port are presented as coming from here.
    canonical: SocketAddr,
    salt_state: AtomicU64,
}

impl std::fmt::Debug for Hy2Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hy2Socket")
            .field("canonical", &self.canonical)
            .field("obfs", &self.obfs.is_some())
            .field("hop", &self.hop.is_some())
            .finish()
    }
}

#[derive(Debug)]
struct Hy2Poller {
    socket: Arc<Hy2Socket>,
}

impl quinn::UdpPoller for Hy2Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.socket.inner.poll_send_ready(cx)
    }
}

impl quinn::AsyncUdpSocket for Hy2Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(Hy2Poller { socket: self })
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        debug_assert!(
            transmit.segment_size.is_none()
                || transmit.segment_size == Some(transmit.contents.len())
        );
        let mut dst = transmit.destination;
        if let Some(hop) = &self.hop {
            if dst.ip() == self.canonical.ip() {
                dst.set_port(hop.current_port());
            }
        }
        match &self.obfs {
            Some(obfs) => {
                let salt = splitmix64(&self.salt_state).to_be_bytes();
                let packet = obfs.obfuscate(transmit.contents, salt);
                self.inner.try_send_to(&packet, dst)?;
            }
            None => {
                self.inner.try_send_to(transmit.contents, dst)?;
            }
        }
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut read_buf = ReadBuf::new(&mut bufs[0][..]);
            match self.inner.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(mut addr)) => {
                    let mut len = read_buf.filled().len();
                    if let Some(obfs) = &self.obfs {
                        match obfs.deobfuscate_in_place(&mut bufs[0][..len]) {
                            Some(n) => len = n,
                            None => continue, // too short: drop, poll again
                        }
                    }
                    if self.hop.is_some() && addr.ip() == self.canonical.ip() {
                        addr.set_port(self.canonical.port());
                    }
                    meta[0] = quinn::udp::RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                other => return other.map(|r| r.map(|_| 0)),
            }
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn may_fragment(&self) -> bool {
        false
    }
}

fn bind_udp_socket(server_ip: IpAddr) -> Result<tokio::net::UdpSocket, BoxErr> {
    let bind: SocketAddr = if server_ip.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let std_sock =
        std::net::UdpSocket::bind(bind).map_err(|e| format!("hysteria2 udp bind {bind}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = std_sock.as_raw_fd();
        // Best effort: larger buffers, don't fragment (quinn does MTU
        // discovery above us).
        unsafe {
            let buf_size: libc::c_int = 1 << 20;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &buf_size as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &buf_size as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if server_ip.is_ipv6() {
                let one: libc::c_int = 1;
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_DONTFRAG,
                    &one as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            } else {
                let val: libc::c_int = 2; // IP_PMTUDISC_DO
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    &val as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
    std_sock.set_nonblocking(true)?;
    Ok(tokio::net::UdpSocket::from_std(std_sock)?)
}

// ---------------------------------------------------------------------------
// TLS (rustls, ring) for QUIC
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Hy2Verifier {
    pins: Vec<[u8; 32]>,
    /// Used only for handshake signature verification, so a copied
    /// certificate without the private key is still rejected even in
    /// insecure/pinned mode.
    sig_verifier: Arc<rustls::client::WebPkiServerVerifier>,
}

impl rustls::client::danger::ServerCertVerifier for Hy2Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if !self.pins.is_empty() && !pin_matches(&self.pins, end_entity.as_ref()) {
            return Err(rustls::Error::General(
                "hysteria2 certificate pin mismatch".into(),
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.sig_verifier.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.sig_verifier.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.sig_verifier.supported_verify_schemes()
    }
}

fn rustls_client_config(cfg: &Hy2Config) -> Result<Arc<rustls::ClientConfig>, BoxErr> {
    quic_client_tls(cfg.insecure, &cfg.alpn, &cfg.pins, false, None)
}

pub(crate) fn parse_pem_certs(pem: &str) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start + 27..];
        let Some(end) = after.find("-----END CERTIFICATE-----") else { break };
        let b64: String = after[..end].chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = base64_decode(&b64) {
            out.push(rustls::pki_types::CertificateDer::from(der));
        }
        rest = &after[end + 25..];
    }
    out
}

/// Shared QUIC TLS 1.3 client config (hysteria2 + tuic): WebPKI roots
/// plus optional extra PEM roots, insecure/pin verifier, ALPN, SNI toggle.
#[allow(deprecated)] // ring is the chosen backend (no PQ key exchange)
pub(crate) fn quic_client_tls(
    insecure: bool,
    alpn: &[String],
    pins: &[[u8; 32]],
    disable_sni: bool,
    certificate_pem: Option<&str>,
) -> Result<Arc<rustls::ClientConfig>, BoxErr> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("hysteria2 tls config: {e}"))?;
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(pem) = certificate_pem {
        for cert in parse_pem_certs(pem) {
            let _ = roots.add(cert);
        }
    }
    let mut config = if insecure || !pins.is_empty() {
        let sig_verifier =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| format!("hysteria2 tls verifier: {e}"))?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Hy2Verifier {
                pins: pins.to_vec(),
                sig_verifier,
            }))
            .with_no_client_auth()
    } else {
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    config.enable_sni = !disable_sni;
    Ok(Arc::new(config))
}

// ---------------------------------------------------------------------------
// Connection: one cached QUIC connection per outbound, multiplexed.
// ---------------------------------------------------------------------------

struct FragBuf {
    frag_count: u8,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    bytes: usize,
    addr: String,
    created: Instant,
}

pub struct Hy2Conn {
    tag: String,
    conn: quinn::Connection,
    // Kept alive for the connection's lifetime (socket + driver).
    _endpoint: quinn::Endpoint,
    // HTTP/3 control + QPACK encoder/decoder uni streams; closing the
    // control stream is an H3 connection error, so hold them open.
    _h3_streams: Mutex<Vec<quinn::SendStream>>,
    pub udp_enabled: bool,
    sessions: Mutex<HashMap<u32, mpsc::Sender<(String, Vec<u8>)>>>,
    frags: Mutex<HashMap<(u32, u16), FragBuf>>,
}

impl Hy2Conn {
    fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }
    fn route_datagram(&self, data: &[u8]) {
        let Some(msg) = parse_udp_message(data) else {
            eprintln!(
                "[aero-core] hy2 {}: dropping unparseable datagram ({} bytes)",
                self.tag,
                data.len()
            );
            return;
        };
        if debug_enabled() {
            eprintln!(
                "[aero-core] hy2 {}: datagram recv session={} packet={} frag={}/{} addr={} payload={}B",
                self.tag,
                msg.session_id,
                msg.packet_id,
                msg.frag_id,
                msg.frag_count,
                msg.addr,
                msg.payload.len()
            );
        }
        if msg.frag_count <= 1 {
            self.deliver(msg.session_id, msg.addr, msg.payload.to_vec());
            return;
        }
        if msg.frag_id >= msg.frag_count {
            return;
        }
        let complete = {
            let mut frags = self.frags.lock().unwrap();
            // Opportunistic expiry + bound on reassembly state.
            if frags.len() > 256 {
                frags.retain(|_, f| f.created.elapsed() < Duration::from_secs(10));
            }
            if frags.len() > 1024 {
                return;
            }
            let entry = frags
                .entry((msg.session_id, msg.packet_id))
                .or_insert_with(|| FragBuf {
                    frag_count: msg.frag_count,
                    parts: vec![None; msg.frag_count as usize],
                    received: 0,
                    bytes: 0,
                    addr: msg.addr.clone(),
                    created: Instant::now(),
                });
            if entry.frag_count != msg.frag_count {
                return;
            }
            if entry.parts[msg.frag_id as usize].is_none() {
                // Reassembled UDP payload cannot exceed 65535.
                if entry.bytes + msg.payload.len() > 65535 {
                    frags.remove(&(msg.session_id, msg.packet_id));
                    return;
                }
                entry.bytes += msg.payload.len();
                entry.parts[msg.frag_id as usize] = Some(msg.payload.to_vec());
                entry.received += 1;
            }
            if entry.received == entry.frag_count as usize {
                let done = frags.remove(&(msg.session_id, msg.packet_id)).unwrap();
                let mut payload = Vec::new();
                for part in done.parts {
                    payload.extend_from_slice(&part.unwrap_or_default());
                }
                Some((done.addr, payload))
            } else {
                None
            }
        };
        if let Some((addr, payload)) = complete {
            self.deliver(msg.session_id, addr, payload);
        }
    }
    fn deliver(&self, session_id: u32, addr: String, payload: Vec<u8>) {
        let sender = self.sessions.lock().unwrap().get(&session_id).cloned();
        match sender {
            Some(tx) => {
                // Drop on a full queue rather than stall the pump.
                if tx.try_send((addr, payload)).is_err() && debug_enabled() {
                    eprintln!(
                        "[aero-core] hy2 {}: udp session {session_id} queue full/closed, dropping reply",
                        self.tag
                    );
                }
            }
            None => {
                eprintln!(
                    "[aero-core] hy2 {}: datagram for unknown udp session {session_id} from {addr} ({}B), dropping",
                    self.tag,
                    payload.len()
                );
            }
        }
    }
}

async fn datagram_pump(conn: quinn::Connection, weak: Weak<Hy2Conn>) {
    loop {
        match tokio::time::timeout(Duration::from_secs(30), conn.read_datagram()).await {
            Ok(Ok(data)) => match weak.upgrade() {
                Some(hy2) => hy2.route_datagram(&data),
                None => return,
            },
            Ok(Err(e)) => {
                eprintln!(
                    "[aero-core] hy2 datagram pump exit: {e} (close_reason={:?})",
                    conn.close_reason()
                );
                return;
            }
            Err(_) => {
                if weak.upgrade().is_none() || conn.close_reason().is_some() {
                    return;
                }
            }
        }
    }
}

async fn drain_uni_streams(conn: quinn::Connection, weak: Weak<Hy2Conn>) {
    loop {
        let accepted = tokio::time::timeout(Duration::from_secs(30), conn.accept_uni()).await;
        let accepted = match accepted {
            Ok(r) => r,
            Err(_) => {
                if weak.upgrade().is_none() || conn.close_reason().is_some() {
                    return;
                }
                continue;
            }
        };
        match accepted {
            Ok(mut recv) => {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match recv.read(&mut buf).await {
                            Ok(Some(_)) => continue,
                            _ => break,
                        }
                    }
                });
            }
            Err(_) => return,
        }
    }
}

fn random_padding_string() -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let raw = random_bytes(96);
    let len = 64 + (raw[0] as usize % 128);
    raw[1..]
        .iter()
        .cycle()
        .take(len)
        .map(|b| CHARS[(*b as usize) % CHARS.len()] as char)
        .collect()
}

struct AuthResult {
    udp_enabled: bool,
    /// Server rx rate: None = "auto", Some(0) = unlimited.
    cc_rx: Option<u64>,
}

async fn read_h3_headers(recv: &mut quinn::RecvStream) -> Result<Vec<(String, String)>, BoxErr> {
    loop {
        let frame_type = read_varint_stream(recv).await?;
        let frame_len = read_varint_stream(recv).await? as usize;
        if frame_len > 65_536 {
            return Err(format!("hysteria2 auth: H3 frame too large ({frame_len})").into());
        }
        let mut payload = vec![0u8; frame_len];
        recv.read_exact(&mut payload)
            .await
            .map_err(|e| format!("hysteria2 auth read: {e}"))?;
        if frame_type == 0x01 {
            return qpack_decode_section(&payload);
        }
        // Skip DATA / unknown frames while waiting for HEADERS.
    }
}

/// H3 control stream prologue: stream type 0x00 + SETTINGS frame.
/// SETTINGS_H3_DATAGRAM (0x33) = 1 is required: HY2 UDP rides QUIC
/// datagrams, and HTTP/3-stack servers (quic-go http3, as in xray)
/// may refuse to *send* datagrams to a peer that never declared
/// datagram support in its SETTINGS, even though the QUIC transport
/// parameter already allows them. Symptom without it: TCP works,
/// UDP datagrams go out, no reply ever comes back.
pub fn build_h3_control_stream() -> Vec<u8> {
    let mut settings = vec![0x00u8]; // control stream type
    encode_varint(0x04, &mut settings); // SETTINGS frame
    let mut body = Vec::new();
    encode_varint(0x01, &mut body); // QPACK_MAX_TABLE_CAPACITY
    encode_varint(0, &mut body);
    encode_varint(0x07, &mut body); // QPACK_BLOCKED_STREAMS
    encode_varint(0, &mut body);
    encode_varint(0x33, &mut body); // SETTINGS_H3_DATAGRAM
    encode_varint(1, &mut body);
    encode_varint(body.len() as u64, &mut settings);
    settings.extend_from_slice(&body);
    settings
}

async fn authenticate(
    conn: &quinn::Connection,
    cfg: &Hy2Config,
) -> Result<(AuthResult, Vec<quinn::SendStream>), BoxErr> {
    // Open H3 control stream (SETTINGS: no QPACK dynamic table,
    // datagrams enabled) and QPACK encoder/decoder streams, like a
    // real HTTP/3 client.
    let mut h3_streams = Vec::new();
    let control = tokio::time::timeout(Duration::from_secs(2), conn.open_uni()).await;
    if let Ok(Ok(mut control)) = control {
        let _ = control.write_all(&build_h3_control_stream()).await;
        h3_streams.push(control);
    } else {
        eprintln!(
            "[aero-core] hy2 {}: could not open H3 control stream (server may reject datagrams)",
            cfg.tag
        );
    }
    for stream_type in [0x02u8, 0x03] {
        let opened = tokio::time::timeout(Duration::from_secs(2), conn.open_uni()).await;
        if let Ok(Ok(mut s)) = opened {
            let _ = s.write_all(&[stream_type]).await;
            h3_streams.push(s);
        }
    }
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("hysteria2 auth stream: {e}"))?;
    let request = build_auth_request(&cfg.password, cfg.down_bps, &random_padding_string());
    send.write_all(&request)
        .await
        .map_err(|e| format!("hysteria2 auth write: {e}"))?;
    let _ = send.finish();
    let fields = read_h3_headers(&mut recv).await?;
    let status = header(&fields, ":status").unwrap_or("");
    // Always log the raw auth verdict: distinguishes "server says
    // UDP disabled/absent" from every downstream datagram failure.
    eprintln!(
        "[aero-core] hy2 {}: auth status={status:?} hysteria-udp={:?} hysteria-cc-rx={:?} max_datagram_size={:?}",
        cfg.tag,
        header(&fields, "hysteria-udp"),
        header(&fields, "hysteria-cc-rx"),
        conn.max_datagram_size()
    );
    if status != "233" {
        return Err(format!(
            "hysteria2 auth failed for {} (status {status:?}, check password/obfs)",
            cfg.tag
        )
        .into());
    }
    let udp_enabled = header(&fields, "hysteria-udp")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let cc_rx = match header(&fields, "hysteria-cc-rx") {
        Some(v) if v.eq_ignore_ascii_case("auto") => None,
        Some(v) => Some(v.trim().parse::<u64>().unwrap_or(0)),
        None => Some(0),
    };
    Ok((AuthResult { udp_enabled, cc_rx }, h3_streams))
}

async fn connect_once(cfg: &Hy2Config, server_addr: SocketAddr) -> Result<Arc<Hy2Conn>, BoxErr> {
    let brutal_rate = Arc::new(AtomicU64::new(cfg.up_bps));
    let brutal_on = Arc::new(AtomicBool::new(cfg.up_bps > 0));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(60)).unwrap(),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.stream_receive_window(quinn::VarInt::from_u32(4 * 1024 * 1024));
    transport.receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    transport.send_window(16 * 1024 * 1024);
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    if cfg.obfs_password.is_some() {
        // Keep the on-wire packet (QUIC + 8-byte salt) within the
        // 1200-byte QUIC minimum path MTU at handshake time.
        transport.initial_mtu(1192);
    }
    if cfg.up_bps > 0 {
        transport.congestion_controller_factory(Arc::new(BrutalFactory {
            rate_bps: brutal_rate.clone(),
            enabled: brutal_on.clone(),
        }));
    } else {
        // Hysteria's default congestion control is BBR (quinn's own
        // default is Cubic).
        transport
            .congestion_controller_factory(Arc::new(quinn_proto::congestion::BbrConfig::default()));
    }

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_client_config(cfg)?)
        .map_err(|e| format!("hysteria2 quic tls config: {e}"))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(Arc::new(transport));

    let canonical = SocketAddr::new(server_addr.ip(), cfg.canonical_port());
    let mut endpoint = if cfg.obfs_password.is_some() || !cfg.server_ports.is_empty() {
        let socket = Hy2Socket {
            inner: bind_udp_socket(server_addr.ip())?,
            obfs: cfg.obfs_password.as_deref().map(Salamander::new),
            hop: if cfg.server_ports.is_empty() {
                None
            } else {
                Some(HopState::new(cfg.server_ports.clone(), cfg.hop_interval))
            },
            canonical,
            salt_state: AtomicU64::new(u64::from_be_bytes(random_bytes(8).try_into().unwrap())),
        };
        quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            Arc::new(socket),
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| format!("hysteria2 endpoint: {e}"))?
    } else {
        let bind: SocketAddr = if server_addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        quinn::Endpoint::client(bind).map_err(|e| format!("hysteria2 endpoint: {e}"))?
    };
    endpoint.set_default_client_config(client_config);

    let sni = cfg.sni();
    let connecting = endpoint
        .connect(canonical, &sni)
        .map_err(|e| format!("hysteria2 connect {} {canonical}: {e}", cfg.tag))?;
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| format!("hysteria2 connect {} {canonical}: timeout", cfg.tag))?
        .map_err(|e| format!("hysteria2 connect {} {canonical}: {e}", cfg.tag))?;
    let (auth, h3_streams) = tokio::time::timeout(CONNECT_TIMEOUT, authenticate(&conn, cfg))
        .await
        .map_err(|_| format!("hysteria2 auth {}: timeout", cfg.tag))??;

    // Apply the server's rx rate to Brutal: cap our tx rate, or fall
    // back to BBR when the server insists on `auto`.
    if cfg.up_bps > 0 {
        match auth.cc_rx {
            None => brutal_on.store(false, Ordering::Relaxed),
            Some(0) => {}
            Some(server_rx) => {
                brutal_rate.store(cfg.up_bps.min(server_rx), Ordering::Relaxed);
            }
        }
    }

    let hy2 = Arc::new(Hy2Conn {
        tag: cfg.tag.clone(),
        conn: conn.clone(),
        _endpoint: endpoint,
        _h3_streams: Mutex::new(h3_streams),
        udp_enabled: auth.udp_enabled,
        sessions: Mutex::new(HashMap::new()),
        frags: Mutex::new(HashMap::new()),
    });
    tokio::spawn(datagram_pump(conn.clone(), Arc::downgrade(&hy2)));
    tokio::spawn(drain_uni_streams(conn, Arc::downgrade(&hy2)));
    Ok(hy2)
}

// ---------------------------------------------------------------------------
// TCP streams
// ---------------------------------------------------------------------------

pub fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn build_tcp_request(host: &str, port: u16, padding: &[u8]) -> Vec<u8> {
    let addr = format_host_port(host, port);
    let mut out = Vec::with_capacity(addr.len() + padding.len() + 8);
    encode_varint(TCP_REQUEST_ID, &mut out);
    encode_varint(addr.len() as u64, &mut out);
    out.extend_from_slice(addr.as_bytes());
    encode_varint(padding.len() as u64, &mut out);
    out.extend_from_slice(padding);
    out
}

struct Hy2Stream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    // Keep the connection/endpoint alive while the stream is open.
    _conn: Arc<Hy2Conn>,
}

impl AsyncRead for Hy2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for Hy2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

async fn dial_tcp_on(
    hy2: &Arc<Hy2Conn>,
    host: &str,
    port: u16,
) -> Result<BoxStream, (BoxErr, bool)> {
    // (error, retryable-with-fresh-connection)
    let (mut send, mut recv) = hy2
        .conn
        .open_bi()
        .await
        .map_err(|e| (format!("hysteria2 open stream: {e}").into(), true))?;
    let padding = random_bytes(64);
    let request = build_tcp_request(host, port, &padding);
    send.write_all(&request)
        .await
        .map_err(|e| (format!("hysteria2 tcp request write: {e}").into(), true))?;
    let mut status = [0u8; 1];
    recv.read_exact(&mut status)
        .await
        .map_err(|e| (format!("hysteria2 tcp response read: {e}").into(), true))?;
    let msg_len = read_varint_stream(&mut recv).await.map_err(|e| (e, true))? as usize;
    if msg_len > 65_536 {
        return Err(("hysteria2 tcp response message too large".into(), false));
    }
    let mut msg = vec![0u8; msg_len];
    recv.read_exact(&mut msg)
        .await
        .map_err(|e| (format!("hysteria2 tcp response read: {e}").into(), true))?;
    let pad_len = read_varint_stream(&mut recv).await.map_err(|e| (e, true))? as usize;
    if pad_len > 65_536 {
        return Err(("hysteria2 tcp response padding too large".into(), false));
    }
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        recv.read_exact(&mut pad)
            .await
            .map_err(|e| (format!("hysteria2 tcp response read: {e}").into(), true))?;
    }
    if status[0] != 0 {
        return Err((
            format!(
                "hysteria2 tcp dial {host}:{port} failed: {}",
                String::from_utf8_lossy(&msg)
            )
            .into(),
            false,
        ));
    }
    Ok(boxed(Hy2Stream {
        send,
        recv,
        _conn: hy2.clone(),
    }))
}

// ---------------------------------------------------------------------------
// UDP sessions (QUIC datagrams, UDPMessage framing + fragmentation)
// ---------------------------------------------------------------------------

pub struct UdpMessage<'a> {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub payload: &'a [u8],
}

pub fn build_udp_message(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + addr.len() + payload.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_id);
    out.push(frag_count);
    encode_varint(addr.len() as u64, &mut out);
    out.extend_from_slice(addr.as_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn parse_udp_message(data: &[u8]) -> Option<UdpMessage<'_>> {
    if data.len() < 8 {
        return None;
    }
    let session_id = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let packet_id = u16::from_be_bytes(data[4..6].try_into().ok()?);
    let frag_id = data[6];
    let frag_count = data[7];
    let (addr_len, consumed) = decode_varint(&data[8..])?;
    let addr_start = 8 + consumed;
    let addr_end = addr_start + addr_len as usize;
    if addr_end > data.len() {
        return None;
    }
    Some(UdpMessage {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr: String::from_utf8_lossy(&data[addr_start..addr_end]).into_owned(),
        payload: &data[addr_end..],
    })
}

/// Split `payload` into fragments that each fit `max_datagram` once
/// framed. Returns the payload chunks.
pub fn fragment_payload<'a>(
    addr: &str,
    payload: &'a [u8],
    max_datagram: usize,
) -> Result<Vec<&'a [u8]>, BoxErr> {
    let mut header = Vec::new();
    encode_varint(addr.len() as u64, &mut header);
    let overhead = 8 + header.len() + addr.len();
    if max_datagram <= overhead {
        return Err("hysteria2 max datagram size too small for udp framing".into());
    }
    let chunk = max_datagram - overhead;
    if payload.len() <= chunk {
        return Ok(vec![payload]);
    }
    let chunks: Vec<&[u8]> = payload.chunks(chunk).collect();
    if chunks.len() > 255 {
        return Err(format!(
            "hysteria2 udp packet too large to fragment ({} bytes)",
            payload.len()
        )
        .into());
    }
    Ok(chunks)
}

pub struct Hy2UdpSession {
    hy2: Arc<Hy2Conn>,
    session_id: u32,
    packet_id: AtomicU32,
    rx: tokio::sync::Mutex<mpsc::Receiver<(String, Vec<u8>)>>,
}

impl Drop for Hy2UdpSession {
    fn drop(&mut self) {
        self.hy2.sessions.lock().unwrap().remove(&self.session_id);
    }
}

impl Hy2UdpSession {
    pub async fn send_to(&self, host: &str, port: u16, data: &[u8]) -> Result<(), BoxErr> {
        let addr = format_host_port(host, port);
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed) as u16;
        // max_datagram_size can shrink (MTU); retry framing once if
        // the first fragment is rejected as too large.
        let mut max = self
            .hy2
            .conn
            .max_datagram_size()
            .ok_or("hysteria2 server does not support QUIC datagrams (udp disabled?)")?;
        for attempt in 0..3 {
            let chunks = fragment_payload(&addr, data, max)?;
            let frag_count = chunks.len() as u8;
            let mut too_large = false;
            for (i, chunk) in chunks.iter().enumerate() {
                let msg = build_udp_message(
                    self.session_id,
                    packet_id,
                    i as u8,
                    frag_count,
                    &addr,
                    chunk,
                );
                match self.hy2.conn.send_datagram(Bytes::from(msg)) {
                    Ok(()) => {
                        if debug_enabled() {
                            eprintln!(
                                "[aero-core] hy2 {}: datagram send session={} packet={} frag={}/{} addr={} payload={}B max_datagram={}",
                                self.hy2.tag,
                                self.session_id,
                                packet_id,
                                i,
                                frag_count,
                                addr,
                                chunk.len(),
                                max
                            );
                        }
                    }
                    Err(quinn::SendDatagramError::TooLarge) if i == 0 && attempt < 2 => {
                        too_large = true;
                        break;
                    }
                    Err(e) => return Err(format!("hysteria2 udp send: {e}").into()),
                }
            }
            if !too_large {
                return Ok(());
            }
            max = self
                .hy2
                .conn
                .max_datagram_size()
                .ok_or("hysteria2 server does not support QUIC datagrams")?;
            if max <= 64 {
                return Err("hysteria2 udp: max datagram size collapsed".into());
            }
            max -= 64;
        }
        Err("hysteria2 udp send: datagram too large".into())
    }

    /// Receive one UDP packet: (source "host:port", payload).
    pub async fn recv_from(&self) -> Result<(String, Vec<u8>), BoxErr> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| "hysteria2 udp session closed".into())
    }
}

// ---------------------------------------------------------------------------
// Client: cached connection + reconnect
// ---------------------------------------------------------------------------

pub struct Hy2Client {
    cfg: Hy2Config,
    conn: tokio::sync::Mutex<Option<Arc<Hy2Conn>>>,
}

impl Hy2Client {
    pub fn new(o: &Outbound) -> Result<Arc<Hy2Client>, BoxErr> {
        Ok(Arc::new(Hy2Client {
            cfg: Hy2Config::from_outbound(o)?,
            conn: tokio::sync::Mutex::new(None),
        }))
    }

    async fn connection(&self) -> Result<Arc<Hy2Conn>, BoxErr> {
        let mut guard = self.conn.lock().await;
        if let Some(existing) = guard.as_ref() {
            if !existing.is_closed() {
                return Ok(existing.clone());
            }
        }
        // Resolve and try each address until one connects+auths.
        let resolve_port = self.cfg.canonical_port();
        let addrs: Vec<SocketAddr> =
            tokio::net::lookup_host((self.cfg.server.as_str(), resolve_port))
                .await
                .map_err(|e| {
                    format!(
                        "hysteria2 resolve {}:{}: {e}",
                        self.cfg.server, resolve_port
                    )
                })?
                .collect();
        if addrs.is_empty() {
            return Err(format!("hysteria2 resolve {}: no addresses", self.cfg.server).into());
        }
        let mut last_err: Option<BoxErr> = None;
        for addr in addrs.iter().take(4) {
            match connect_once(&self.cfg, *addr).await {
                Ok(hy2) => {
                    *guard = Some(hy2.clone());
                    return Ok(hy2);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| "hysteria2 connect failed".into()))
    }

    async fn evict(&self, dead: &Arc<Hy2Conn>) {
        let mut guard = self.conn.lock().await;
        if let Some(current) = guard.as_ref() {
            if Arc::ptr_eq(current, dead) {
                *guard = None;
            }
        }
    }

    pub async fn dial_tcp(&self, host: &str, port: u16) -> Result<BoxStream, BoxErr> {
        let hy2 = self.connection().await?;
        match dial_tcp_on(&hy2, host, port).await {
            Ok(stream) => Ok(stream),
            Err((err, retryable)) => {
                if !retryable {
                    return Err(err);
                }
                // Cached connection died under us: re-dial once.
                self.evict(&hy2).await;
                let hy2 = self.connection().await?;
                dial_tcp_on(&hy2, host, port).await.map_err(|(e, _)| e)
            }
        }
    }

    pub async fn dial_udp(&self) -> Result<Arc<Hy2UdpSession>, BoxErr> {
        let hy2 = self.connection().await?;
        if !hy2.udp_enabled {
            return Err(format!(
                "hysteria2 outbound {}: server does not support UDP relay \
                 (auth hysteria-udp was not \"true\"; see auth log line)",
                self.cfg.tag
            )
            .into());
        }
        if hy2.conn.max_datagram_size().is_none() {
            return Err(format!(
                "hysteria2 outbound {}: server did not advertise QUIC datagram support \
                 (max_datagram_frame_size absent) despite hysteria-udp=true",
                self.cfg.tag
            )
            .into());
        }
        let (tx, rx) = mpsc::channel(256);
        let session_id = {
            let mut sessions = hy2.sessions.lock().unwrap();
            loop {
                let id = u32::from_be_bytes(random_bytes(4).try_into().unwrap());
                if id != 0 && !sessions.contains_key(&id) {
                    sessions.insert(id, tx);
                    break id;
                }
            }
        };
        eprintln!(
            "[aero-core] hy2 {}: udp session {session_id} created (max_datagram_size={:?})",
            self.cfg.tag,
            hy2.conn.max_datagram_size()
        );
        Ok(Arc::new(Hy2UdpSession {
            hy2,
            session_id,
            packet_id: AtomicU32::new(0),
            rx: tokio::sync::Mutex::new(rx),
        }))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn varint_roundtrip() {
        for (v, bytes) in [
            (0u64, vec![0x00]),
            (63, vec![0x3f]),
            (64, vec![0x40, 0x40]),
            (0x401, vec![0x44, 0x01]),
            (16_383, vec![0x7f, 0xff]),
            (16_384, vec![0x80, 0x00, 0x40, 0x00]),
            (1_073_741_823, vec![0xbf, 0xff, 0xff, 0xff]),
            (
                1_073_741_824,
                vec![0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00],
            ),
        ] {
            let mut out = Vec::new();
            encode_varint(v, &mut out);
            assert_eq!(out, bytes, "encode {v}");
            assert_eq!(decode_varint(&out), Some((v, bytes.len())), "decode {v}");
        }
        assert_eq!(decode_varint(&[0x44]), None);
        assert_eq!(decode_varint(&[]), None);
    }

    #[test]
    fn salamander_roundtrip_and_vector() {
        let obfs = Salamander::new("password");
        // keystream = BLAKE2b-256("password" || 8 zero bytes), computed
        // independently (Python hashlib.blake2b digest_size=32).
        let packet = obfs.obfuscate(&[0u8; 32], [0u8; 8]);
        assert_eq!(&packet[..8], &[0u8; 8]);
        let expected: Vec<u8> = (0..32)
            .map(|i| {
                u8::from_str_radix(
                    &"dd0c77a34b83444146a47028a665977dcc5f10ee38a30aa739fcd5c0c547e54a"
                        [i * 2..i * 2 + 2],
                    16,
                )
                .unwrap()
            })
            .collect();
        assert_eq!(&packet[8..], &expected[..]);
        // Roundtrip with a payload longer than the 32-byte keystream.
        let payload: Vec<u8> = (0..500u32).map(|i| (i % 251) as u8).collect();
        let mut wire = obfs.obfuscate(&payload, [7u8; 8]);
        let n = obfs.deobfuscate_in_place(&mut wire).unwrap();
        assert_eq!(&wire[..n], &payload[..]);
        assert_eq!(obfs.deobfuscate_in_place(&mut [0u8; 8]), None);
    }

    #[test]
    fn auth_request_construction() {
        let frame = build_auth_request("s3cret", 12_500_000, "paddingpadding");
        let (frame_type, n1) = decode_varint(&frame).unwrap();
        let (frame_len, n2) = decode_varint(&frame[n1..]).unwrap();
        assert_eq!(frame_type, 0x01);
        assert_eq!(frame_len as usize, frame.len() - n1 - n2);
        let fields = qpack_decode_section(&frame[n1 + n2..]).unwrap();
        assert_eq!(header(&fields, ":method"), Some("POST"));
        assert_eq!(header(&fields, ":scheme"), Some("https"));
        assert_eq!(header(&fields, ":path"), Some("/auth"));
        assert_eq!(header(&fields, ":authority"), Some("hysteria"));
        assert_eq!(header(&fields, "hysteria-auth"), Some("s3cret"));
        assert_eq!(header(&fields, "hysteria-cc-rx"), Some("12500000"));
        assert_eq!(header(&fields, "hysteria-padding"), Some("paddingpadding"));
    }

    fn huffman_encode(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut acc: u64 = 0;
        let mut acc_bits = 0u32;
        for &b in data {
            let (code, len) = HUFFMAN_CODES[b as usize];
            acc = (acc << len) | code as u64;
            acc_bits += len as u32;
            while acc_bits >= 8 {
                acc_bits -= 8;
                out.push((acc >> acc_bits) as u8);
            }
            acc &= (1u64 << acc_bits) - 1;
        }
        if acc_bits > 0 {
            let pad = 8 - acc_bits;
            out.push(((acc << pad) | ((1u64 << pad) - 1)) as u8);
        }
        out
    }

    #[test]
    fn huffman_rfc_vectors() {
        // RFC 7541 Appendix C.4 Huffman-coded strings.
        let cases: &[(&str, &str)] = &[
            ("www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"),
            ("no-cache", "a8eb10649cbf"),
            ("custom-key", "25a849e95ba97d7f"),
            ("custom-value", "25a849e95bb8e8b4bf"),
            ("private", "aec3771a4b"),
        ];
        for (plain, hex) in cases {
            let coded: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
                .collect();
            assert_eq!(huffman_decode(&coded).unwrap(), plain.as_bytes(), "{plain}");
            assert_eq!(huffman_encode(plain.as_bytes()), coded, "encode {plain}");
        }
        // Roundtrip every byte value through encode/decode.
        let all: Vec<u8> = (0..=255u8).collect();
        assert_eq!(huffman_decode(&huffman_encode(&all)).unwrap(), all);
        // Table sanity: complete prefix code (Kraft sum == 1).
        let kraft: f64 = HUFFMAN_CODES
            .iter()
            .map(|&(_, len)| 2f64.powi(-(len as i32)))
            .sum();
        assert!((kraft - 1.0).abs() < 1e-12, "kraft {kraft}");
        for (i, &(code_a, len_a)) in HUFFMAN_CODES.iter().enumerate() {
            for (j, &(code_b, len_b)) in HUFFMAN_CODES.iter().enumerate() {
                if i != j && len_a <= len_b {
                    assert_ne!(
                        code_b >> (len_b - len_a),
                        code_a,
                        "symbol {i} is a prefix of {j}"
                    );
                }
            }
        }
    }

    #[test]
    fn qpack_decode_huffman_response() {
        // Simulate a Go http3 server response: :status via name ref,
        // hysteria-* as Huffman-coded literal names/values.
        let mut section = vec![0x00, 0x00];
        encode_literal_name_ref(&mut section, 25, "233"); // :status
        for (name, value) in [("hysteria-udp", "true"), ("hysteria-cc-rx", "auto")] {
            let coded_name = huffman_encode(name.as_bytes());
            encode_prefix_int(&mut section, 0x28, 3, coded_name.len() as u64); // 001 N=0 H=1
            section.extend_from_slice(&coded_name);
            let coded_value = huffman_encode(value.as_bytes());
            encode_prefix_int(&mut section, 0x80, 7, coded_value.len() as u64); // H=1
            section.extend_from_slice(&coded_value);
        }
        let fields = qpack_decode_section(&section).unwrap();
        assert_eq!(header(&fields, ":status"), Some("233"));
        assert_eq!(header(&fields, "hysteria-udp"), Some("true"));
        assert_eq!(header(&fields, "hysteria-cc-rx"), Some("auto"));
        assert_eq!(QPACK_STATIC.len(), 99);
        for idx in [24, 25, 26, 27, 28, 63, 64, 65, 66, 67, 68, 69, 70, 71] {
            assert_eq!(QPACK_STATIC[idx].0, ":status", "static {idx}");
        }
    }

    #[test]
    fn pin_parsing_and_matching() {
        let pin = [0xabu8; 32];
        let hex: String = pin.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(parse_pin(&hex).unwrap(), pin);
        let colon: String = pin
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(parse_pin(&colon).unwrap(), pin);
        assert_eq!(parse_pin(&crate::stream::base64_encode(&pin)).unwrap(), pin);
        assert!(parse_pin("not a pin!!").is_err());
        assert!(parse_pin("abcd").is_err());

        // Synthetic certificate DER with a known SPKI.
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if content.len() < 128 {
                out.push(content.len() as u8);
            } else {
                out.push(0x81);
                out.push(content.len() as u8);
            }
            out.extend_from_slice(content);
            out
        }
        let spki = tlv(
            0x30,
            &[
                tlv(0x30, &[0x06, 0x03, 0x2a, 0x03, 0x04]),
                tlv(0x03, &[0, 1, 2, 3]),
            ]
            .concat(),
        );
        let tbs = tlv(
            0x30,
            &[
                tlv(0xa0, &tlv(0x02, &[2])),
                tlv(0x02, &[1]),
                tlv(0x30, &[]),
                tlv(0x30, &[]),
                tlv(0x30, &[]),
                tlv(0x30, &[]),
                spki.clone(),
            ]
            .concat(),
        );
        let cert = tlv(0x30, &[tbs, tlv(0x30, &[]), tlv(0x03, &[0, 9])].concat());
        assert_eq!(cert_spki_der(&cert), Some(&spki[..]));
        assert!(pin_matches(&[sha256(&cert)], &cert));
        assert!(pin_matches(&[sha256(&spki)], &cert));
        assert!(!pin_matches(&[[0u8; 32]], &cert));
        assert!(!pin_matches(&[], &cert));
    }

    #[test]
    fn server_ports_and_hop_pick() {
        let v = serde_json::json!(["40000:50000", "8443", "9000-9010"]);
        assert_eq!(
            parse_server_ports(Some(&v)).unwrap(),
            vec![(40000, 50000), (8443, 8443), (9000, 9010)]
        );
        assert!(parse_server_ports(Some(&serde_json::json!(["50000:40000"]))).is_err());
        assert!(parse_server_ports(Some(&serde_json::json!(["abc"]))).is_err());
        assert_eq!(parse_server_ports(None).unwrap(), vec![]);
        for rand in 0..1000u64 {
            let p = pick_hop_port(&[(40000, 50000), (8443, 8443)], rand * 7919);
            assert!((40000..=50000).contains(&p) || p == 8443, "{p}");
        }
    }

    #[test]
    fn brutal_window_math() {
        // 10 MB/s, 100ms RTT, ACK rate at target: window = 1 MB.
        let w = brutal_window(
            10_000_000,
            Duration::from_millis(100),
            10_000_000.0,
            false,
            1200,
        );
        assert_eq!(w, 1_000_000);
        // 50% loss (ACK rate half of target): compensation x2.
        let w = brutal_window(
            10_000_000,
            Duration::from_millis(100),
            5_000_000.0,
            false,
            1200,
        );
        assert_eq!(w, 2_000_000);
        // App-limited: no compensation.
        let w = brutal_window(
            10_000_000,
            Duration::from_millis(100),
            5_000_000.0,
            true,
            1200,
        );
        assert_eq!(w, 1_000_000);
        // Compensation capped at 2.5x, window capped at 2s of rate.
        let w = brutal_window(10_000_000, Duration::from_secs(1), 100_000.0, false, 1200);
        assert_eq!(w, 20_000_000);
        // Tiny rate: minimum window floor.
        let w = brutal_window(1_000, Duration::from_millis(10), 0.0, false, 1200);
        assert_eq!(w, 16 * 1200);
    }

    #[test]
    fn udp_message_and_fragmentation() {
        let msg = build_udp_message(0xdeadbeef, 7, 0, 1, "example.com:53", b"hello");
        let parsed = parse_udp_message(&msg).unwrap();
        assert_eq!(parsed.session_id, 0xdeadbeef);
        assert_eq!(parsed.packet_id, 7);
        assert_eq!(parsed.addr, "example.com:53");
        assert_eq!(parsed.payload, b"hello");
        assert!(parse_udp_message(&msg[..5]).is_none());

        let payload = vec![0x5au8; 5000];
        let chunks = fragment_payload("1.2.3.4:53", &payload, 1200).unwrap();
        assert!(chunks.len() > 1);
        for chunk in &chunks {
            let framed = build_udp_message(1, 2, 0, chunks.len() as u8, "1.2.3.4:53", chunk);
            assert!(framed.len() <= 1200);
        }
        assert_eq!(chunks.concat(), payload);
        assert_eq!(
            fragment_payload("1.2.3.4:53", b"small", 1200)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn udp_message_golden_bytes() {
        // Spec layout: [u32 session][u16 packet][u8 frag_id]
        // [u8 frag_count=1][varint addr_len][addr "host:port"][payload]
        let msg = build_udp_message(1, 0, 0, 1, "8.8.8.8:53", &[0xab, 0xcd]);
        assert_eq!(
            msg,
            [
                0, 0, 0, 1, // session id
                0, 0, // packet id
                0, 1, // frag id / count
                10, // addr length
            ]
            .into_iter()
            .chain(b"8.8.8.8:53".iter().copied())
            .chain([0xab, 0xcd])
            .collect::<Vec<u8>>()
        );
        // IPv6 address string is bracketed host:port.
        assert_eq!(format_host_port("2001:db8::1", 53), "[2001:db8::1]:53");
        assert_eq!(format_host_port("8.8.8.8", 53), "8.8.8.8:53");
    }

    #[test]
    fn h3_settings_declare_datagrams() {
        let stream = build_h3_control_stream();
        assert_eq!(stream[0], 0x00); // control stream type
        let (frame_type, n1) = decode_varint(&stream[1..]).unwrap();
        let (frame_len, n2) = decode_varint(&stream[1 + n1..]).unwrap();
        assert_eq!(frame_type, 0x04); // SETTINGS
        let body = &stream[1 + n1 + n2..];
        assert_eq!(frame_len as usize, body.len());
        let mut settings = Vec::new();
        let mut rest = body;
        while !rest.is_empty() {
            let (id, used) = decode_varint(rest).unwrap();
            rest = &rest[used..];
            let (value, used) = decode_varint(rest).unwrap();
            rest = &rest[used..];
            settings.push((id, value));
        }
        assert!(settings.contains(&(0x33, 1)), "H3_DATAGRAM=1: {settings:?}");
        assert!(settings.contains(&(0x01, 0)), "QPACK capacity 0");
    }

    #[test]
    fn tcp_request_bytes() {
        let req = build_tcp_request("example.com", 443, &[0u8; 4]);
        assert_eq!(&req[..2], &[0x44, 0x01]); // varint 0x401
        assert_eq!(req[2] as usize, "example.com:443".len());
        assert_eq!(&req[3..18], b"example.com:443");
        assert_eq!(req[18], 4); // padding length
        assert_eq!(&build_tcp_request("::1", 53, &[])[3..9], b"[::1]:");
    }

    #[test]
    fn config_fields() {
        let cfg = Config::parse(
            r#"{"outbounds":[{"type":"hysteria2","tag":"hy2","server":"hk.example.com",
               "server_port":443,"password":"pw","up_mbps":50,"down_mbps":100,
               "obfs":{"type":"salamander","password":"obfs-pw"},
               "server_ports":["40000:50000"],"hop_interval":"30s",
               "tls":{"server_name":"sni.example.com","insecure":true,
                      "certificate_public_key_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}],
               "route":{"final":"hy2"}}"#,
        )
        .unwrap();
        let o = cfg.outbound("hy2").unwrap();
        assert!(!o.is_placeholder_node());
        let hy2 = Hy2Config::from_outbound(o).unwrap();
        assert_eq!(hy2.up_bps, 50_000_000 / 8);
        assert_eq!(hy2.down_bps, 100_000_000 / 8);
        assert_eq!(hy2.obfs_password.as_deref(), Some("obfs-pw"));
        assert_eq!(hy2.server_ports, vec![(40000, 50000)]);
        assert_eq!(hy2.hop_interval, Duration::from_secs(30));
        assert_eq!(hy2.sni(), "sni.example.com");
        assert!(hy2.insecure);
        assert_eq!(hy2.pins, vec![[0u8; 32]]);
        assert_eq!(hy2.alpn, vec!["h3".to_string()]);

        // Defaults: insecure on, BBR (up/down 0), no obfs/ports/pin.
        let cfg = Config::parse(
            r#"{"outbounds":[{"type":"hysteria2","tag":"hy2","server":"1.2.3.4",
               "server_port":8443,"password":"pw"}],"route":{"final":"hy2"}}"#,
        )
        .unwrap();
        let hy2 = Hy2Config::from_outbound(cfg.outbound("hy2").unwrap()).unwrap();
        assert!(hy2.insecure);
        assert_eq!(hy2.up_bps, 0);
        assert_eq!(hy2.down_bps, 0);
        assert!(hy2.obfs_password.is_none());
        assert!(hy2.pins.is_empty());

        // Gecko obfs and detour are clear errors, not silent ignores.
        let cfg = Config::parse(
            r#"{"outbounds":[{"type":"hysteria2","tag":"hy2","server":"1.2.3.4",
               "server_port":8443,"password":"pw",
               "obfs":{"type":"gecko","password":"obfs-pw"}}],"route":{"final":"hy2"}}"#,
        )
        .unwrap();
        let err = Hy2Config::from_outbound(cfg.outbound("hy2").unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("gecko"), "{err}");
    }

    #[test]
    fn tls_config_construction() {
        for extra in [
            "",
            r#","pin_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=""#,
        ] {
            let json = format!(
                r#"{{"outbounds":[{{"type":"hysteria2","tag":"hy2","server":"127.0.0.1",
                   "server_port":443,"password":"pw",
                   "tls":{{"server_name":"localhost","insecure":true}}{extra}}}],
                   "route":{{"final":"hy2"}}}}"#
            );
            let cfg = Config::parse(&json).unwrap();
            let hy2 = Hy2Config::from_outbound(cfg.outbound("hy2").unwrap()).unwrap();
            let tls = rustls_client_config(&hy2).unwrap();
            assert_eq!(tls.alpn_protocols, vec![b"h3".to_vec()]);
            // QUIC crypto wrapper accepts the config.
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        }
        // Secure mode (insecure:false, no pin) also constructs.
        let cfg = Config::parse(
            r#"{"outbounds":[{"type":"hysteria2","tag":"hy2","server":"example.com",
               "server_port":443,"password":"pw",
               "tls":{"server_name":"example.com","insecure":false}}],
               "route":{"final":"hy2"}}"#,
        )
        .unwrap();
        let hy2 = Hy2Config::from_outbound(cfg.outbound("hy2").unwrap()).unwrap();
        assert!(!hy2.insecure);
        rustls_client_config(&hy2).unwrap();
    }

    // -- Mock HY2 server (loopback) -------------------------------------
    // Throwaway self-signed cert for tests only (CN=localhost).
    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
        MIIBmTCCAT+gAwIBAgIUIZVn5F/cV/fwLIIb7q9jLvWag3cwCgYIKoZIzj0EAwIw\n\
        FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI3MDEwMTEzMTcxNVoXDTM2MTIyOTEz\n\
        MTcxNVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\n\
        AQcDQgAERBEyfAJpkZFFFt2NSJO0OnAyr2TgteK78NKkNZIKki1XD3GbP52d1Kun\n\
        vKOAr6/sxn6mnwEnYB8OAphtm91c8KNvMG0wHQYDVR0OBBYEFDUfxKOf5FfDo1Ws\n\
        5WIC44KObGbSMB8GA1UdIwQYMBaAFDUfxKOf5FfDo1Ws5WIC44KObGbSMA8GA1Ud\n\
        EwEB/wQFMAMBAf8wGgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAoGCCqGSM49\n\
        BAMCA0gAMEUCIQDFlLK10eFNeSLF6EDQFRcJ35cG7j9HHlUs0TXrMveX5AIgWquW\n\
        Tg/TUtGOnlZL9wG/OZDpTZs4FzZWOalcGESKv80=\n\
        -----END CERTIFICATE-----";
    const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg8/YZg3s4JmtBjSFQ\n\
        qpiY2MhbiZbpMZjFyIRvVXUmfImhRANCAAREETJ8AmmRkUUW3Y1Ik7Q6cDKvZOC1\n\
        4rvw0qQ1kgqSLVcPcZs/nZ3Uq6e8o4Cvr+zGfqafASdgHw4CmG2b3Vzw\n\
        -----END PRIVATE KEY-----";

    fn pem_der(pem: &str) -> Vec<u8> {
        let b64: String = pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        base64_decode(&b64).unwrap()
    }

    async fn spawn_mock_hy2(obfs: Option<&str>, cc_rx: &'static str) -> u16 {
        let cert = rustls::pki_types::CertificateDer::from(pem_der(TEST_CERT_PEM));
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(pem_der(TEST_KEY_PEM)),
        );
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
        server_config.transport_config(Arc::new(transport));
        let endpoint = match obfs {
            Some(pw) => {
                let socket = Hy2Socket {
                    inner: bind_udp_socket("127.0.0.1".parse().unwrap()).unwrap(),
                    obfs: Some(Salamander::new(pw)),
                    hop: None,
                    canonical: "127.0.0.1:0".parse().unwrap(),
                    salt_state: AtomicU64::new(0x1234_5678),
                };
                quinn::Endpoint::new_with_abstract_socket(
                    quinn::EndpointConfig::default(),
                    Some(server_config),
                    Arc::new(socket),
                    Arc::new(quinn::TokioRuntime),
                )
                .unwrap()
            }
            None => quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap(),
        };
        let port = endpoint.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    tokio::spawn(drain_uni_streams(conn.clone(), Weak::new()));
                    // UDP echo: reflect datagrams verbatim (fragments too).
                    {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            while let Ok(data) = conn.read_datagram().await {
                                let _ = conn.send_datagram(data);
                            }
                        });
                    }
                    // First bidi stream is auth; the rest are TCP echo.
                    let mut authed = false;
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        if !authed {
                            authed = true;
                            let fields = read_h3_headers(&mut recv).await.unwrap();
                            assert_eq!(header(&fields, ":method"), Some("POST"));
                            assert_eq!(header(&fields, ":path"), Some("/auth"));
                            assert_eq!(header(&fields, "hysteria-auth"), Some("test-password"));
                            let mut section = vec![0x00, 0x00];
                            encode_literal_name_ref(&mut section, 25, "233");
                            encode_literal(&mut section, "hysteria-udp", "true");
                            encode_literal(&mut section, "hysteria-cc-rx", cc_rx);
                            encode_literal(&mut section, "hysteria-padding", "mockpadding");
                            let mut frame = Vec::new();
                            encode_varint(0x01, &mut frame);
                            encode_varint(section.len() as u64, &mut frame);
                            frame.extend_from_slice(&section);
                            send.write_all(&frame).await.unwrap();
                            let _ = send.finish();
                            continue;
                        }
                        tokio::spawn(async move {
                            // TCPRequest, then echo.
                            let id = read_varint_stream(&mut recv).await.unwrap();
                            assert_eq!(id, TCP_REQUEST_ID);
                            let addr_len = read_varint_stream(&mut recv).await.unwrap() as usize;
                            let mut addr = vec![0u8; addr_len];
                            recv.read_exact(&mut addr).await.unwrap();
                            let pad_len = read_varint_stream(&mut recv).await.unwrap() as usize;
                            let mut pad = vec![0u8; pad_len];
                            recv.read_exact(&mut pad).await.unwrap();
                            send.write_all(&[0x00, 0x00, 0x00]).await.unwrap();
                            let mut buf = [0u8; 8192];
                            loop {
                                match recv.read(&mut buf).await {
                                    Ok(Some(n)) => {
                                        if send.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                    _ => break,
                                }
                            }
                            let _ = send.finish();
                        });
                    }
                });
            }
        });
        port
    }

    fn mock_client(port: u16, extra: &str) -> Arc<Hy2Client> {
        let json = format!(
            r#"{{"outbounds":[{{"type":"hysteria2","tag":"hy2","server":"127.0.0.1",
               "server_port":{port},"password":"test-password",
               "tls":{{"server_name":"localhost","insecure":true}}{extra}}}],
               "route":{{"final":"hy2"}}}}"#
        );
        let cfg = Config::parse(&json).unwrap();
        Hy2Client::new(cfg.outbound("hy2").unwrap()).unwrap()
    }

    async fn assert_echo(client: &Hy2Client) {
        let mut stream =
            tokio::time::timeout(Duration::from_secs(10), client.dial_tcp("example.com", 443))
                .await
                .expect("dial timeout")
                .unwrap();
        stream.write_all(b"hello hy2").await.unwrap();
        let mut buf = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
            .await
            .expect("read timeout")
            .unwrap();
        assert_eq!(&buf, b"hello hy2");
        // Second stream reuses the same QUIC connection.
        let mut stream2 = client.dial_tcp("example.org", 80).await.unwrap();
        stream2.write_all(b"second").await.unwrap();
        let mut buf2 = [0u8; 6];
        stream2.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"second");

        let udp = client.dial_udp().await.unwrap();
        udp.send_to("8.8.8.8", 53, b"dns-query").await.unwrap();
        let (addr, data) = tokio::time::timeout(Duration::from_secs(10), udp.recv_from())
            .await
            .expect("udp timeout")
            .unwrap();
        assert_eq!(addr, "8.8.8.8:53");
        assert_eq!(data, b"dns-query");
        // Fragmented packet (> max datagram) reassembles.
        let big = vec![0xabu8; 5000];
        udp.send_to("8.8.4.4", 53, &big).await.unwrap();
        let (addr, data) = tokio::time::timeout(Duration::from_secs(10), udp.recv_from())
            .await
            .expect("udp big timeout")
            .unwrap();
        assert_eq!(addr, "8.8.4.4:53");
        assert_eq!(data, big);
    }

    // Requires UDP loopback (blocked in some sandboxes):
    // cargo test -- --ignored mock_server_tcp_udp_echo
    #[tokio::test]
    #[ignore = "requires UDP loopback"]
    async fn mock_server_tcp_udp_echo() {
        let port = spawn_mock_hy2(None, "0").await;
        assert_echo(&mock_client(port, "")).await;
    }

    // Requires UDP loopback (blocked in some sandboxes):
    // cargo test -- --ignored mock_server_obfs_and_brutal
    #[tokio::test]
    #[ignore = "requires UDP loopback"]
    async fn mock_server_obfs_and_brutal() {
        let port = spawn_mock_hy2(Some("obfs-password"), "auto").await;
        let client = mock_client(
            port,
            r#","up_mbps":50,"down_mbps":100,"obfs":{"type":"salamander","password":"obfs-password"}"#,
        );
        assert_echo(&client).await;
    }

    // Requires UDP loopback (blocked in some sandboxes):
    // cargo test -- --ignored mock_server_pin
    #[tokio::test]
    #[ignore = "requires UDP loopback"]
    async fn mock_server_pin() {
        let port = spawn_mock_hy2(None, "0").await;
        let pin_hex: String = sha256(&pem_der(TEST_CERT_PEM))
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let client = mock_client(port, &format!(r#","pin_sha256":"{pin_hex}""#));
        assert_echo(&client).await;
        // Wrong pin must fail the handshake.
        let bad = mock_client(
            port,
            r#","pin_sha256":"0000000000000000000000000000000000000000000000000000000000000000""#,
        );
        let result =
            tokio::time::timeout(Duration::from_secs(10), bad.dial_tcp("example.com", 443))
                .await
                .expect("dial timeout");
        assert!(result.is_err(), "wrong pin must not connect");
    }
}
