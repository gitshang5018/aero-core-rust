//! TUIC v5 outbound (batch A).
//!
//! Wire format verified against EAimTY/tuic protocol v5 as implemented
//! by sing-quic `tuic` (the transport sing-box uses), NOT the draft in
//! docs-tuic-deepseek.md (several of its guesses were wrong):
//! - Every command starts with version byte 5, then command byte:
//!   0 Authenticate, 1 Connect, 2 Packet, 3 Dissociate, 4 Heartbeat.
//! - Authenticate rides a unidirectional stream:
//!   `[5, 0, uuid(16), token(32)]` where
//!   `token = TLS-Exporter(label = uuid bytes, context = password, 32)`
//!   (Go `ExportKeyingMaterial(string(uuid[:]), []byte(password), 32)`).
//!   There is no auth acknowledgement; a bad token makes the server
//!   close the QUIC connection.
//! - Connect is the head of a bidirectional stream: `[5, 1, addr]`,
//!   then raw TCP bytes. Address family bytes are TUIC-specific:
//!   0x00 FQDN (len byte + name), 0x01 IPv4, 0x02 IPv6, 0xff empty
//!   (no port follows an empty address); port is u16 BE otherwise.
//! - Packet (UDP): `[5, 2, session_id u16 BE, packet_id u16 BE,
//!   fragment_total u8, fragment_id u8, data_len u16 BE, addr, data]`.
//!   `udp_relay_mode: native` sends it as a QUIC datagram (fragmenting
//!   to the datagram MTU; fragments after the first carry the empty
//!   address), `quic` sends each packet on its own unidirectional
//!   stream. Session ids count up from 0 per connection.
//! - Dissociate is a unidirectional stream `[5, 3, session_id u16 BE]`.
//! - Heartbeat is a datagram `[5, 4]` every `heartbeat` (default 10s).
//!
//! Config fields align with sing-box TUIC outbound: server/server_port,
//! uuid, password, congestion_control (cubic|new_reno|bbr, default
//! cubic), udp_relay_mode (native|quic, default native),
//! udp_over_stream (UoT v2 over a Connect stream to the magic address,
//! conflicts with udp_relay_mode), zero_rtt_handshake, heartbeat, tls
//! (required in sing-box; absent tls object is tolerated here with a
//! warning, explicit `enabled:false` is an error), QUIC fields
//! (idle_timeout, keep_alive_period, stream_receive_window,
//! connection_receive_window, max_concurrent_streams,
//! initial_packet_size, disable_path_mtu_discovery).
//!
//! zero_rtt_handshake: accepted but NOT used for early data. The auth
//! token derives from the TLS exporter, which only exists after the
//! 1-RTT handshake, and early data is replayable; we warn once and
//! behave exactly like false (documented downgrade, per task spec).
//! detour is rejected loudly (QUIC cannot ride a TCP detour stream).
use crate::config::{BoxErr, Outbound};
use crate::protocol_hy2::{collect_pins, parse_duration, quic_client_tls};
use crate::stream::{boxed, parse_uuid, BoxStream};
use bytes::Bytes;
use serde_json::Value;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Once, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

pub const VERSION: u8 = 5;
pub const CMD_AUTHENTICATE: u8 = 0;
pub const CMD_CONNECT: u8 = 1;
pub const CMD_PACKET: u8 = 2;
pub const CMD_DISSOCIATE: u8 = 3;
pub const CMD_HEARTBEAT: u8 = 4;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq)]
pub enum UdpMode {
    Native,
    Quic,
    OverStream,
}

#[derive(Debug, Clone)]
pub struct TuicConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub uuid: [u8; 16],
    pub password: String,
    pub congestion: String,
    pub udp_mode: UdpMode,
    pub zero_rtt: bool,
    pub heartbeat: Duration,
    pub server_name: Option<String>,
    pub disable_sni: bool,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub pins: Vec<[u8; 32]>,
    pub certificate_pem: Option<String>,
    pub idle_timeout: Duration,
    pub keep_alive: Option<Duration>,
    pub stream_window: u32,
    pub conn_window: u32,
    pub max_concurrent_streams: Option<u64>,
    pub initial_packet_size: Option<u16>,
    pub disable_path_mtu: bool,
}

fn duration_field(v: Option<&Value>) -> Option<Duration> {
    match v {
        Some(Value::String(s)) => parse_duration(s),
        Some(Value::Number(n)) => n.as_f64().filter(|s| *s > 0.0).map(Duration::from_secs_f64),
        _ => None,
    }
}

fn bytes_field(v: Option<&Value>) -> Option<u64> {
    match v {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

impl TuicConfig {
    pub fn from_outbound(o: &Outbound) -> Result<TuicConfig, BoxErr> {
        let tag = o.tag().to_string();
        if let Some(detour) = o.extra.get("detour").and_then(Value::as_str) {
            if !detour.is_empty() {
                return Err(format!(
                    "tuic outbound {tag}: detour ({detour}) is not supported (QUIC/UDP cannot ride a TCP detour)"
                )
                .into());
            }
        }
        let server = o
            .server
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("tuic outbound {tag} missing server"))?;
        let server_port = o
            .server_port
            .ok_or_else(|| format!("tuic outbound {tag} missing server_port"))?;
        let uuid_str = o
            .extra
            .get("uuid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("tuic outbound {tag} missing uuid"))?;
        let uuid = parse_uuid(uuid_str)
            .map_err(|_| format!("tuic outbound {tag}: invalid uuid {uuid_str:?}"))?;
        let password = o
            .extra
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let congestion = o
            .extra
            .get("congestion_control")
            .and_then(Value::as_str)
            .unwrap_or("cubic")
            .to_string();
        if !matches!(congestion.as_str(), "cubic" | "new_reno" | "bbr") {
            return Err(format!(
                "tuic outbound {tag}: unknown congestion_control {congestion:?} (cubic|new_reno|bbr)"
            )
            .into());
        }
        let udp_over_stream = o
            .extra
            .get("udp_over_stream")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let relay = o.extra.get("udp_relay_mode").and_then(Value::as_str);
        if udp_over_stream && relay.is_some() {
            return Err(format!(
                "tuic outbound {tag}: udp_over_stream conflicts with udp_relay_mode"
            )
            .into());
        }
        let udp_mode = if udp_over_stream {
            UdpMode::OverStream
        } else {
            match relay.unwrap_or("native") {
                "native" => UdpMode::Native,
                "quic" => UdpMode::Quic,
                other => {
                    return Err(format!(
                        "tuic outbound {tag}: unknown udp_relay_mode {other:?} (native|quic)"
                    )
                    .into())
                }
            }
        };
        if let Some(network) = o.extra.get("network") {
            let nets: Vec<&str> = match network {
                Value::String(s) => vec![s.as_str()],
                Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            };
            for n in nets {
                if !matches!(n, "tcp" | "udp") {
                    return Err(format!("tuic outbound {tag}: unknown network {n:?}").into());
                }
            }
        }
        let tls = o.extra.get("tls");
        match tls {
            None => {
                static WARN: Once = Once::new();
                WARN.call_once(|| {
                    eprintln!(
                        "[aero-core] warning: tuic outbound without tls object; TUIC always uses TLS, proceeding with defaults (sing-box requires tls.enabled)"
                    );
                });
            }
            Some(t) if t.get("enabled").and_then(Value::as_bool) == Some(false) => {
                return Err(format!(
                    "tuic outbound {tag}: tls.enabled=false is invalid, TUIC requires TLS"
                )
                .into());
            }
            _ => {}
        }
        if let Some(reality) = tls.and_then(|t| t.get("reality")) {
            if reality.get("enabled").and_then(Value::as_bool) == Some(true) {
                return Err(format!(
                    "tuic outbound {tag}: tls.reality is not supported for TUIC"
                )
                .into());
            }
        }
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
        let certificate_pem = tls.and_then(|t| {
            t.get("certificate")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| {
                    t.get("certificate_path")
                        .and_then(Value::as_str)
                        .and_then(|p| std::fs::read_to_string(p).ok())
                })
        });
        Ok(TuicConfig {
            tag,
            server,
            server_port,
            uuid,
            password,
            congestion,
            udp_mode,
            zero_rtt: o
                .extra
                .get("zero_rtt_handshake")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            heartbeat: duration_field(o.extra.get("heartbeat"))
                .unwrap_or(Duration::from_secs(10)),
            server_name: tls
                .and_then(|t| t.get("server_name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from),
            disable_sni: tls
                .and_then(|t| t.get("disable_sni"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            insecure: tls
                .and_then(|t| t.get("insecure"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            alpn,
            pins: collect_pins(o)?,
            certificate_pem,
            idle_timeout: duration_field(o.extra.get("idle_timeout"))
                .unwrap_or(Duration::from_secs(60)),
            keep_alive: duration_field(o.extra.get("keep_alive_period")),
            stream_window: bytes_field(o.extra.get("stream_receive_window"))
                .map(|v| v.clamp(65_536, 64 * 1024 * 1024) as u32)
                .unwrap_or(4 * 1024 * 1024),
            conn_window: bytes_field(o.extra.get("connection_receive_window"))
                .map(|v| v.clamp(65_536, 128 * 1024 * 1024) as u32)
                .unwrap_or(16 * 1024 * 1024),
            max_concurrent_streams: bytes_field(o.extra.get("max_concurrent_streams")),
            initial_packet_size: bytes_field(o.extra.get("initial_packet_size"))
                .and_then(|v| u16::try_from(v).ok()),
            disable_path_mtu: o
                .extra
                .get("disable_path_mtu_discovery")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }

    fn sni(&self) -> String {
        self.server_name
            .clone()
            .unwrap_or_else(|| self.server.clone())
    }
}

// ---------------------------------------------------------------------------
// Address + packet codec (golden-tested below)
// ---------------------------------------------------------------------------

/// TUIC address: 0x00 FQDN / 0x01 IPv4 / 0x02 IPv6 / 0xff empty.
pub fn encode_addr(host: &str, port: u16) -> Result<Vec<u8>, BoxErr> {
    let mut out = Vec::with_capacity(host.len() + 4);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            out.push(0x02);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(format!("tuic: fqdn too long ({})", host.len()).into());
            }
            out.push(0x00);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Decode a TUIC address at `buf[0..]`; returns (host, port, consumed).
/// The empty address (0xff) decodes to ("", 0, 1) with no port.
pub fn decode_addr(buf: &[u8]) -> Option<(String, u16, usize)> {
    let family = *buf.first()?;
    let (host, addr_len) = match family {
        0xff => return Some((String::new(), 0, 1)),
        0x01 => {
            let ip: [u8; 4] = buf.get(1..5)?.try_into().ok()?;
            (IpAddr::from(ip).to_string(), 5)
        }
        0x02 => {
            let ip: [u8; 16] = buf.get(1..17)?.try_into().ok()?;
            (IpAddr::from(ip).to_string(), 17)
        }
        0x00 => {
            let len = *buf.get(1)? as usize;
            let name = buf.get(2..2 + len)?;
            (String::from_utf8_lossy(name).into_owned(), 2 + len)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(buf.get(addr_len..addr_len + 2)?.try_into().ok()?);
    Some((host, port, addr_len + 2))
}

pub fn build_authenticate(uuid: &[u8; 16], token: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(50);
    out.push(VERSION);
    out.push(CMD_AUTHENTICATE);
    out.extend_from_slice(uuid);
    out.extend_from_slice(token);
    out
}

pub fn build_packet(
    session_id: u16,
    packet_id: u16,
    fragment_total: u8,
    fragment_id: u8,
    addr: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + addr.len() + data.len());
    out.push(VERSION);
    out.push(CMD_PACKET);
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(fragment_total);
    out.push(fragment_id);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(addr);
    out.extend_from_slice(data);
    out
}

pub struct PacketMsg {
    pub session_id: u16,
    pub packet_id: u16,
    pub fragment_total: u8,
    pub fragment_id: u8,
    pub host: String,
    pub port: u16,
    pub data: Vec<u8>,
}

/// Parse a Packet command body (after the version+command bytes).
pub fn parse_packet(body: &[u8]) -> Option<PacketMsg> {
    if body.len() < 8 {
        return None;
    }
    let session_id = u16::from_be_bytes(body[0..2].try_into().ok()?);
    let packet_id = u16::from_be_bytes(body[2..4].try_into().ok()?);
    let fragment_total = body[4];
    let fragment_id = body[5];
    let data_len = u16::from_be_bytes(body[6..8].try_into().ok()?) as usize;
    let (host, port, consumed) = decode_addr(&body[8..])?;
    let data_start = 8 + consumed;
    if body.len() - data_start != data_len {
        return None;
    }
    Some(PacketMsg {
        session_id,
        packet_id,
        fragment_total,
        fragment_id,
        host,
        port,
        data: body[data_start..].to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

struct FragBuf {
    total: u8,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    bytes: usize,
    host: String,
    port: u16,
    created: Instant,
}

pub struct TuicConn {
    tag: String,
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    udp_stream: bool,
    sessions: Mutex<HashMap<u16, mpsc::Sender<(String, Vec<u8>)>>>,
    next_session: AtomicU32,
    frags: Mutex<HashMap<(u16, u16), FragBuf>>,
}

impl TuicConn {
    fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    fn route_packet(&self, msg: PacketMsg) {
        if msg.fragment_total <= 1 {
            self.deliver(msg.session_id, msg.host, msg.port, msg.data);
            return;
        }
        if msg.fragment_id >= msg.fragment_total {
            return;
        }
        let complete = {
            let mut frags = self.frags.lock().unwrap();
            if frags.len() > 256 {
                frags.retain(|_, f| f.created.elapsed() < Duration::from_secs(10));
            }
            if frags.len() > 1024 {
                return;
            }
            let entry = frags
                .entry((msg.session_id, msg.packet_id))
                .or_insert_with(|| FragBuf {
                    total: msg.fragment_total,
                    parts: vec![None; msg.fragment_total as usize],
                    received: 0,
                    bytes: 0,
                    host: String::new(),
                    port: 0,
                    created: Instant::now(),
                });
            if entry.total != msg.fragment_total {
                return;
            }
            if msg.fragment_id == 0 {
                entry.host = msg.host.clone();
                entry.port = msg.port;
            }
            if entry.parts[msg.fragment_id as usize].is_none() {
                if entry.bytes + msg.data.len() > 65535 {
                    frags.remove(&(msg.session_id, msg.packet_id));
                    return;
                }
                entry.bytes += msg.data.len();
                entry.parts[msg.fragment_id as usize] = Some(msg.data);
                entry.received += 1;
            }
            if entry.received == entry.total as usize {
                let done = frags.remove(&(msg.session_id, msg.packet_id)).unwrap();
                let mut payload = Vec::new();
                for part in done.parts {
                    payload.extend_from_slice(&part.unwrap_or_default());
                }
                Some((done.host, done.port, payload))
            } else {
                None
            }
        };
        if let Some((host, port, payload)) = complete {
            self.deliver(msg.session_id, host, port, payload);
        }
    }

    fn deliver(&self, session_id: u16, host: String, port: u16, data: Vec<u8>) {
        let sender = self.sessions.lock().unwrap().get(&session_id).cloned();
        if let Some(tx) = sender {
            let source = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let _ = tx.try_send((source, data));
        }
    }
}

async fn datagram_pump(conn: quinn::Connection, weak: Weak<TuicConn>) {
    loop {
        match conn.read_datagram().await {
            Ok(data) => {
                let Some(tuic) = weak.upgrade() else { return };
                if data.len() < 2 || data[0] != VERSION {
                    continue;
                }
                match data[1] {
                    CMD_PACKET => {
                        if let Some(msg) = parse_packet(&data[2..]) {
                            tuic.route_packet(msg);
                        }
                    }
                    CMD_HEARTBEAT => {}
                    _ => {}
                }
            }
            Err(_) => return,
        }
    }
}

async fn uni_stream_pump(conn: quinn::Connection, weak: Weak<TuicConn>) {
    loop {
        let mut recv = match conn.accept_uni().await {
            Ok(r) => r,
            Err(_) => return,
        };
        let weak = weak.clone();
        tokio::spawn(async move {
            // One Packet command per uni stream (quic UDP mode).
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match recv.read(&mut chunk).await {
                    Ok(Some(n)) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > 70_000 {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
            if buf.len() >= 2 && buf[0] == VERSION && buf[1] == CMD_PACKET {
                if let (Some(tuic), Some(msg)) = (weak.upgrade(), parse_packet(&buf[2..])) {
                    tuic.route_packet(msg);
                }
            }
        });
    }
}

async fn heartbeat_task(conn: quinn::Connection, interval: Duration, tag: String) {
    let mut ticker = tokio::time::interval(interval);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        if conn.close_reason().is_some() {
            return;
        }
        if let Err(e) = conn.send_datagram(Bytes::from_static(&[VERSION, CMD_HEARTBEAT])) {
            eprintln!("[aero-core] tuic {tag}: heartbeat send failed: {e}");
            return;
        }
    }
}

async fn connect_once(cfg: &TuicConfig, server_addr: SocketAddr) -> Result<Arc<TuicConn>, BoxErr> {
    if cfg.zero_rtt {
        static WARN: Once = Once::new();
        WARN.call_once(|| {
            eprintln!(
                "[aero-core] warning: tuic zero_rtt_handshake=true ignored: auth token needs the TLS exporter (1-RTT) and early data is replayable; behaving as false"
            );
        });
    }
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(cfg.idle_timeout)
            .map_err(|e| format!("tuic idle_timeout: {e}"))?,
    ));
    transport.keep_alive_interval(Some(
        cfg.keep_alive.unwrap_or(Duration::from_secs(15)),
    ));
    transport.stream_receive_window(quinn::VarInt::from_u32(cfg.stream_window));
    transport.receive_window(quinn::VarInt::from_u32(cfg.conn_window));
    transport.send_window(16 * 1024 * 1024);
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    if let Some(max) = cfg.max_concurrent_streams {
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u64(max).unwrap_or(quinn::VarInt::MAX));
        transport.max_concurrent_uni_streams(quinn::VarInt::from_u64(max).unwrap_or(quinn::VarInt::MAX));
    }
    if let Some(size) = cfg.initial_packet_size {
        transport.initial_mtu(size.max(1200));
    }
    if cfg.disable_path_mtu {
        transport.mtu_discovery_config(None);
    }
    match cfg.congestion.as_str() {
        "bbr" => transport.congestion_controller_factory(Arc::new(
            quinn_proto::congestion::BbrConfig::default(),
        )),
        "new_reno" => transport.congestion_controller_factory(Arc::new(
            quinn_proto::congestion::NewRenoConfig::default(),
        )),
        _ => transport.congestion_controller_factory(Arc::new(
            quinn_proto::congestion::CubicConfig::default(),
        )),
    };
    let tls_config = quic_client_tls(
        cfg.insecure,
        &cfg.alpn,
        &cfg.pins,
        cfg.disable_sni,
        cfg.certificate_pem.as_deref(),
    )?;
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|e| format!("tuic quic tls config: {e}"))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(Arc::new(transport));
    let bind: SocketAddr = if server_addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let mut endpoint =
        quinn::Endpoint::client(bind).map_err(|e| format!("tuic endpoint: {e}"))?;
    endpoint.set_default_client_config(client_config);
    let sni = cfg.sni();
    let connecting = endpoint
        .connect(server_addr, &sni)
        .map_err(|e| format!("tuic connect {} {server_addr}: {e}", cfg.tag))?;
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| format!("tuic connect {} {server_addr}: timeout", cfg.tag))?
        .map_err(|e| format!("tuic connect {} {server_addr}: {e}", cfg.tag))?;
    // Authenticate: token = exporter(label=uuid bytes, context=password).
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, &cfg.uuid, cfg.password.as_bytes())
        .map_err(|e| format!("tuic export keying material: {e:?}"))?;
    let mut auth_stream = tokio::time::timeout(CONNECT_TIMEOUT, conn.open_uni())
        .await
        .map_err(|_| format!("tuic auth {}: timeout opening stream", cfg.tag))?
        .map_err(|e| format!("tuic auth {}: {e}", cfg.tag))?;
    auth_stream
        .write_all(&build_authenticate(&cfg.uuid, &token))
        .await
        .map_err(|e| format!("tuic auth write {}: {e}", cfg.tag))?;
    let _ = auth_stream.finish();
    eprintln!(
        "[aero-core] tuic {}: connected {server_addr} congestion={} udp={:?} max_datagram={:?}",
        cfg.tag,
        cfg.congestion,
        cfg.udp_mode,
        conn.max_datagram_size()
    );
    let tuic = Arc::new(TuicConn {
        tag: cfg.tag.clone(),
        conn: conn.clone(),
        _endpoint: endpoint,
        udp_stream: cfg.udp_mode == UdpMode::Quic,
        sessions: Mutex::new(HashMap::new()),
        next_session: AtomicU32::new(0),
        frags: Mutex::new(HashMap::new()),
    });
    tokio::spawn(datagram_pump(conn.clone(), Arc::downgrade(&tuic)));
    if tuic.udp_stream {
        tokio::spawn(uni_stream_pump(conn.clone(), Arc::downgrade(&tuic)));
    }
    tokio::spawn(heartbeat_task(conn, cfg.heartbeat, cfg.tag.clone()));
    Ok(tuic)
}

struct TuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _conn: Arc<TuicConn>,
}

impl AsyncRead for TuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}
impl AsyncWrite for TuicStream {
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
    tuic: &Arc<TuicConn>,
    host: &str,
    port: u16,
) -> Result<BoxStream, (BoxErr, bool)> {
    let addr = encode_addr(host, port).map_err(|e| (e, false))?;
    let (mut send, recv) = tuic
        .conn
        .open_bi()
        .await
        .map_err(|e| (format!("tuic open stream: {e}").into(), true))?;
    let mut header = vec![VERSION, CMD_CONNECT];
    header.extend_from_slice(&addr);
    send.write_all(&header)
        .await
        .map_err(|e| (format!("tuic connect header write: {e}").into(), true))?;
    Ok(boxed(TuicStream {
        send,
        recv,
        _conn: tuic.clone(),
    }))
}

pub struct TuicUdpSession {
    tuic: Arc<TuicConn>,
    session_id: u16,
    packet_id: AtomicU32,
    rx: tokio::sync::Mutex<mpsc::Receiver<(String, Vec<u8>)>>,
}

impl Drop for TuicUdpSession {
    fn drop(&mut self) {
        self.tuic.sessions.lock().unwrap().remove(&self.session_id);
        // Best-effort Dissociate on a fresh uni stream.
        let conn = self.tuic.conn.clone();
        let session_id = self.session_id;
        tokio::spawn(async move {
            if let Ok(mut s) = conn.open_uni().await {
                let mut frame = vec![VERSION, CMD_DISSOCIATE];
                frame.extend_from_slice(&session_id.to_be_bytes());
                let _ = s.write_all(&frame).await;
                let _ = s.finish();
            }
        });
    }
}

impl TuicUdpSession {
    pub async fn send_to(&self, host: &str, port: u16, data: &[u8]) -> Result<(), BoxErr> {
        if data.len() > 0xffff {
            return Err("tuic udp packet too large (>65535)".into());
        }
        let addr = encode_addr(host, port)?;
        let packet_id = (self.packet_id.fetch_add(1, Ordering::Relaxed) % 0xffff) as u16;
        if self.tuic.udp_stream {
            let frame = build_packet(self.session_id, packet_id, 1, 0, &addr, data);
            let mut s = self
                .tuic
                .conn
                .open_uni()
                .await
                .map_err(|e| format!("tuic udp stream open: {e}"))?;
            s.write_all(&frame)
                .await
                .map_err(|e| format!("tuic udp stream write: {e}"))?;
            let _ = s.finish();
            return Ok(());
        }
        // Native: fragment to the datagram MTU like sing-quic
        // (initial estimate 1200-3, then the negotiated maximum).
        let mut max = self
            .tuic
            .conn
            .max_datagram_size()
            .map(|m| m.saturating_sub(3))
            .unwrap_or(1197);
        for _attempt in 0..3 {
            let header = 10 + addr.len();
            if max <= header {
                return Err("tuic max datagram size too small for udp framing".into());
            }
            let chunk = max - header;
            let fragments: Vec<&[u8]> = if data.len() <= chunk {
                vec![data]
            } else {
                data.chunks(chunk).collect()
            };
            if fragments.len() > 255 {
                return Err("tuic udp packet too large to fragment".into());
            }
            let total = fragments.len() as u8;
            let mut too_large = false;
            for (i, frag) in fragments.iter().enumerate() {
                let frag_addr: &[u8] = if i == 0 { &addr } else { &[0xff] };
                let frame =
                    build_packet(self.session_id, packet_id, total, i as u8, frag_addr, frag);
                match self.tuic.conn.send_datagram(Bytes::from(frame)) {
                    Ok(()) => {}
                    Err(quinn::SendDatagramError::TooLarge) if i == 0 => {
                        too_large = true;
                        break;
                    }
                    Err(e) => return Err(format!("tuic udp send: {e}").into()),
                }
            }
            if !too_large {
                return Ok(());
            }
            max = self
                .tuic
                .conn
                .max_datagram_size()
                .map(|m| m.saturating_sub(3))
                .ok_or("tuic server does not support QUIC datagrams")?;
            if max <= 64 {
                return Err("tuic udp: max datagram size collapsed".into());
            }
            max -= 64;
        }
        Err("tuic udp send: datagram too large".into())
    }

    pub async fn recv_from(&self) -> Result<(String, Vec<u8>), BoxErr> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| "tuic udp session closed".into())
    }
}

pub struct TuicClient {
    cfg: TuicConfig,
    conn: tokio::sync::Mutex<Option<Arc<TuicConn>>>,
}

impl TuicClient {
    pub fn new(o: &Outbound) -> Result<Arc<TuicClient>, BoxErr> {
        Ok(Arc::new(TuicClient {
            cfg: TuicConfig::from_outbound(o)?,
            conn: tokio::sync::Mutex::new(None),
        }))
    }

    pub fn udp_mode(&self) -> &UdpMode {
        &self.cfg.udp_mode
    }

    async fn connection(&self) -> Result<Arc<TuicConn>, BoxErr> {
        let mut guard = self.conn.lock().await;
        if let Some(existing) = guard.as_ref() {
            if !existing.is_closed() {
                return Ok(existing.clone());
            }
        }
        let addrs: Vec<SocketAddr> =
            tokio::net::lookup_host((self.cfg.server.as_str(), self.cfg.server_port))
                .await
                .map_err(|e| {
                    format!(
                        "tuic resolve {}:{}: {e}",
                        self.cfg.server, self.cfg.server_port
                    )
                })?
                .collect();
        if addrs.is_empty() {
            return Err(format!("tuic resolve {}: no addresses", self.cfg.server).into());
        }
        let mut last_err: Option<BoxErr> = None;
        for addr in addrs.iter().take(4) {
            match connect_once(&self.cfg, *addr).await {
                Ok(tuic) => {
                    *guard = Some(tuic.clone());
                    return Ok(tuic);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| "tuic connect failed".into()))
    }

    async fn evict(&self, dead: &Arc<TuicConn>) {
        let mut guard = self.conn.lock().await;
        if let Some(current) = guard.as_ref() {
            if Arc::ptr_eq(current, dead) {
                *guard = None;
            }
        }
    }

    pub async fn dial_tcp(&self, host: &str, port: u16) -> Result<BoxStream, BoxErr> {
        let tuic = self.connection().await?;
        match dial_tcp_on(&tuic, host, port).await {
            Ok(stream) => Ok(stream),
            Err((err, retryable)) => {
                if !retryable {
                    return Err(err);
                }
                self.evict(&tuic).await;
                let tuic = self.connection().await?;
                dial_tcp_on(&tuic, host, port).await.map_err(|(e, _)| e)
            }
        }
    }

    pub async fn dial_udp(&self) -> Result<Arc<TuicUdpSession>, BoxErr> {
        let tuic = self.connection().await?;
        if !tuic.udp_stream && tuic.conn.max_datagram_size().is_none() {
            return Err(format!(
                "tuic outbound {}: server did not advertise QUIC datagram support (native udp_relay_mode needs it; try udp_relay_mode=quic)",
                self.cfg.tag
            )
            .into());
        }
        let (tx, rx) = mpsc::channel(256);
        let session_id = {
            let mut sessions = tuic.sessions.lock().unwrap();
            loop {
                let id = (tuic.next_session.fetch_add(1, Ordering::Relaxed) & 0xffff) as u16;
                if !sessions.contains_key(&id) {
                    sessions.insert(id, tx);
                    break id;
                }
            }
        };
        Ok(Arc::new(TuicUdpSession {
            tuic,
            session_id,
            packet_id: AtomicU32::new(0),
            rx: tokio::sync::Mutex::new(rx),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn addr_golden() {
        // TUIC family bytes differ from SOCKS5: fqdn=0, v4=1, v6=2.
        assert_eq!(
            encode_addr("example.com", 443).unwrap(),
            [vec![0x00, 11], b"example.com".to_vec(), vec![0x01, 0xbb]].concat()
        );
        assert_eq!(
            encode_addr("1.2.3.4", 53).unwrap(),
            vec![0x01, 1, 2, 3, 4, 0, 53]
        );
        let v6 = encode_addr("::1", 53).unwrap();
        assert_eq!(v6[0], 0x02);
        assert_eq!(v6.len(), 19);
        assert_eq!(decode_addr(&[0xff]), Some((String::new(), 0, 1)));
        let (h, p, n) = decode_addr(&encode_addr("example.com", 443).unwrap()).unwrap();
        assert_eq!((h.as_str(), p, n), ("example.com", 443, 15));
    }

    #[test]
    fn packet_golden() {
        let addr = encode_addr("8.8.8.8", 53).unwrap();
        let frame = build_packet(1, 2, 1, 0, &addr, b"hi");
        assert_eq!(
            frame,
            vec![5, 2, 0, 1, 0, 2, 1, 0, 0, 2, 1, 8, 8, 8, 8, 0, 53, b'h', b'i']
        );
        let msg = parse_packet(&frame[2..]).unwrap();
        assert_eq!(msg.session_id, 1);
        assert_eq!(msg.host, "8.8.8.8");
        assert_eq!(msg.port, 53);
        assert_eq!(msg.data, b"hi");
        // Authenticate frame: 50 bytes.
        let auth = build_authenticate(&[7u8; 16], &[9u8; 32]);
        assert_eq!(auth.len(), 50);
        assert_eq!(&auth[..2], &[5, 0]);
    }

    #[test]
    fn config_parse_and_reject() {
        let c = Config::parse(
            r#"{"outbounds":[{"type":"tuic","tag":"t","server":"192.0.2.1","server_port":443,
               "uuid":"2DD61D93-75D8-4DA4-AC0E-6AECE7EAC365","password":"hello",
               "congestion_control":"bbr","udp_relay_mode":"quic","zero_rtt_handshake":true,
               "heartbeat":"10s","tls":{"enabled":true,"server_name":"example.com","insecure":true}}],
               "route":{"final":"t"}}"#,
        )
        .unwrap();
        let cfg = TuicConfig::from_outbound(c.outbound("t").unwrap()).unwrap();
        assert_eq!(cfg.congestion, "bbr");
        assert_eq!(cfg.udp_mode, UdpMode::Quic);
        assert!(cfg.zero_rtt);
        assert_eq!(cfg.heartbeat, Duration::from_secs(10));

        let bad = Config::parse(
            r#"{"outbounds":[{"type":"tuic","tag":"t","server":"x","server_port":443,
               "uuid":"2DD61D93-75D8-4DA4-AC0E-6AECE7EAC365","congestion_control":"reno",
               "tls":{"enabled":true}}],"route":{"final":"t"}}"#,
        )
        .unwrap();
        assert!(TuicConfig::from_outbound(bad.outbound("t").unwrap()).is_err());
        let conflict = Config::parse(
            r#"{"outbounds":[{"type":"tuic","tag":"t","server":"x","server_port":443,
               "uuid":"2DD61D93-75D8-4DA4-AC0E-6AECE7EAC365","udp_over_stream":true,
               "udp_relay_mode":"native","tls":{"enabled":true}}],"route":{"final":"t"}}"#,
        )
        .unwrap();
        assert!(TuicConfig::from_outbound(conflict.outbound("t").unwrap()).is_err());
    }
}
