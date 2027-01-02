//! Client: config validation, the UDP session task, and TCP forwarding
//! over a userspace stack (smoltcp) whose IP packets ride DATA frames.
//! With `stream = "auto" | "require"` in the node config, TCP instead
//! rides the stream layer (capability bit 3, STREAM frames, stripe
//! repair); `auto` falls back to the IP path, UDP always uses it.

use crate::crypto;
use crate::fec::{FecDecoder, FecEncoder};
use crate::stream_conn::{
    Action as StreamAction, Config as StreamConfig, Frame as StreamFrame, PathView, SentFrame,
    SentKind, StreamConn,
};
use crate::stream_stripe::{LossShare, PathCaps, RepairSymbol, StripeReceiver, StripeSender};
use crate::stream_wire;
use crate::wire::{self, field_tag, DecodedPacket, Field, Frame};
use crate::Error;
use sha2::{Digest, Sha256};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv4Cidr};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

/// Node fields as they appear in the sing-box config subset.
#[derive(Debug, Clone, Default)]
pub struct NodeConfig {
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub transport: String,
    pub obfs: String,
    pub look: String,
    pub sni: String,
    pub hello: String,
    pub ip: String,
    /// Pool slot: offset added to the derived inner address so
    /// parallel sessions declare distinct inner IPs (the server
    /// routes replies by inner address; sharing one blackholes
    /// all but the last session).
    pub inner_offset: u32,
    pub also: Vec<String>,
    pub ports: Vec<u16>,
    pub via: String,
    /// Stream layer mode: "" or "off" (default, IP-packet tunnel
    /// only, byte-identical to before), "auto" (announce capability
    /// bit 3, use streams when negotiated, fall back to IP), or
    /// "require" (announce bit 3, fail rather than fall back).
    pub stream: String,
}

/// Stream layer mode for a node (see `NodeConfig::stream`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamMode {
    #[default]
    Off,
    Auto,
    Require,
}

impl StreamMode {
    /// Capabilities announced in the handshake for this mode. Off
    /// announces nothing; auto/require announce bit 3 only.
    fn announced_capabilities(self) -> u64 {
        match self {
            StreamMode::Off => 0,
            StreamMode::Auto | StreamMode::Require => wire::CAP_STREAM,
        }
    }
}

/// A node config this client can actually run.
#[derive(Debug, Clone)]
pub struct Validated {
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub obfs: bool,
    pub inner: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
    pub stream: StreamMode,
}

fn lower(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

/// Validate a node config. Anything this client does not implement is a
/// hard error naming the field — never a silent downgrade to a weaker
/// wire appearance or fewer paths.
pub fn validate(cfg: &NodeConfig) -> Result<Validated, Error> {
    if cfg.server.trim().is_empty() {
        return Err("tsubasa outbound: missing server".into());
    }
    if cfg.server_port == 0 {
        return Err("tsubasa outbound: missing server_port".into());
    }
    if cfg.password.is_empty() {
        return Err("tsubasa outbound: missing password".into());
    }
    match lower(&cfg.transport).as_str() {
        "" | "udp" => {}
        // faketcp-auto means the server listens on both transports and
        // the client may pick; UDP is a valid pick (same obfs/auth),
        // matching yamabiko's fallback on platforms without raw sockets.
        "faketcp-auto" => {
            eprintln!("[aero-tsubasa] transport faketcp-auto: using UDP path");
        }
        "faketcp" => {
            return Err(format!(
                "tsubasa outbound: transport {:?} not implemented in aero-tsubasa \
                 (raw TCP headers, PROTOCOL.md section 9); use transport \"udp\" \
                 or the Go sing-box-aero core for this node",
                cfg.transport
            )
            .into())
        }
        other => {
            return Err(format!(
                "tsubasa outbound: bad transport {other:?}: want udp, faketcp or faketcp-auto"
            )
            .into())
        }
    }
    let obfs = match lower(&cfg.obfs).as_str() {
        "" | "none" => false,
        "tls" => true,
        other => {
            return Err(
                format!("tsubasa outbound: bad obfs {other:?}: want \"tls\" or \"none\"").into(),
            )
        }
    };
    if !lower(&cfg.look).is_empty() {
        return Err(format!(
            "tsubasa outbound: look {:?} not implemented in aero-tsubasa \
             (QUIC/TLS look, PROTOCOL.md sections 8-9); refusing to silently \
             downgrade this node to plain obfuscation",
            cfg.look
        )
        .into());
    }
    if !lower(&cfg.hello).is_empty() {
        return Err(
            "tsubasa outbound: hello not implemented in aero-tsubasa (browser \
             ClientHello look); refusing to silently downgrade this node"
                .into(),
        );
    }
    if !cfg.via.trim().is_empty() {
        return Err(
            "tsubasa outbound: via (carried session chain) not implemented in aero-tsubasa".into(),
        );
    }
    if !cfg.also.is_empty() || !cfg.ports.is_empty() {
        return Err(
            "tsubasa outbound: also/ports (multi-path) not implemented in aero-tsubasa; \
             refusing to silently use only the primary path"
                .into(),
        );
    }
    let stream = match lower(&cfg.stream).as_str() {
        "" | "off" => StreamMode::Off,
        "auto" => StreamMode::Auto,
        "require" => StreamMode::Require,
        other => {
            return Err(format!(
                "tsubasa outbound: bad stream {other:?}: want \"off\", \"auto\" or \"require\""
            )
            .into())
        }
    };
    let (inner, prefix_len, gateway) = parse_inner(&cfg.ip, &cfg.password, &cfg.server, cfg.inner_offset)?;
    Ok(Validated {
        server: cfg.server.trim().to_string(),
        server_port: cfg.server_port,
        password: cfg.password.clone(),
        obfs,
        inner,
        prefix_len,
        gateway,
        stream,
    })
}

/// The `ip` field is the inner prefix (e.g. 10.9.0.0/24). With a bare
/// network address, pick a deterministic host address in the prefix
/// (derived from password+server, so reconnects keep the same inner
/// address and different nodes rarely collide); with host bits set,
/// use the address as given. The gateway is network+1.
fn parse_inner(ip: &str, password: &str, server: &str, inner_offset: u32) -> Result<(Ipv4Addr, u8, Ipv4Addr), Error> {
    let ip = ip.trim();
    if ip.is_empty() {
        return Err(
            "tsubasa outbound: missing ip (inner prefix, e.g. \"10.9.0.0/24\"); \
             aero-tsubasa forwards IP packets and needs an inner address"
                .into(),
        );
    }
    let (addr_s, prefix_len) = match ip.split_once('/') {
        Some((a, p)) => (
            a,
            p.parse::<u8>()
                .map_err(|_| format!("tsubasa outbound: bad ip {ip:?}"))?,
        ),
        None => (ip, 32),
    };
    if prefix_len > 32 {
        return Err(format!("tsubasa outbound: bad ip {ip:?}").into());
    }
    let addr: Ipv4Addr = addr_s
        .parse()
        .map_err(|_| format!("tsubasa outbound: bad ip {ip:?} (IPv4 inner prefix required)"))?;
    let addr_u = u32::from(addr);
    let mask: u32 = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    };
    let network = addr_u & mask;
    let broadcast = network | !mask;
    let host_bits = addr_u & !mask;
    let inner_u = if host_bits != 0 || prefix_len == 32 {
        addr_u
    } else {
        // Hosts network+2 ..= broadcast-1 (network+1 is the gateway).
        let lo = network + 2;
        let hi = broadcast.saturating_sub(1);
        if lo > hi {
            return Err(format!(
                "tsubasa outbound: ip {ip:?} has no room for a client address beside the gateway"
            )
            .into());
        }
        let mut h = Sha256::new();
        h.update(b"aero-tsubasa inner address|");
        h.update(password.as_bytes());
        h.update(b"|");
        h.update(server.as_bytes());
        let digest = h.finalize();
        let span = (hi - lo + 1) as u64;
        let pick = u64::from_be_bytes(digest[..8].try_into().unwrap()) % span;
        lo + pick as u32
    };
    let inner_u = if inner_offset == 0 {
        inner_u
    } else {
        inner_u.checked_add(inner_offset).filter(|u| {
            *u > network + 1 && *u < broadcast
        }).ok_or_else(|| format!("tsubasa outbound: ip {ip:?} has no room for inner_offset {inner_offset}"))?
    };
    let gateway_u = if network + 1 != inner_u {
        network + 1
    } else {
        network + 2
    };
    Ok((
        Ipv4Addr::from(inner_u),
        prefix_len,
        Ipv4Addr::from(gateway_u),
    ))
}

// ------------------------------------------------------------- public API

enum Cmd {
    Dial {
        /// Original host as given by the caller (domain names are
        /// passed through to the server on the stream path).
        host: String,
        port: u16,
        /// Pre-resolved IPv4 for the IP-packet path / auto fallback,
        /// when local resolution produced a usable address.
        dst: Option<SocketAddrV4>,
        /// Why there is no usable `dst`, for the error if the IP
        /// path ends up being the one taken.
        resolve_err: Option<String>,
        reply: oneshot::Sender<Result<ConnStream, Error>>,
    },
    UdpOpen {
        reply: oneshot::Sender<Result<UdpSession, Error>>,
    },
    UdpSend {
        id: u64,
        dst: SocketAddrV4,
        data: Vec<u8>,
    },
    UdpDrop {
        id: u64,
    },
    Data {
        id: u64,
        bytes: Vec<u8>,
    },
    CloseWrite {
        id: u64,
    },
    Drop {
        id: u64,
    },
}

/// Per-session counters for pool diagnostics (lane assignment and
/// the periodic pool summary log in aero-core).
#[derive(Default)]
pub struct ClientStats {
    pub dials: AtomicU64,
    pub active: AtomicUsize,
    pub up_bytes: AtomicU64,
    pub down_bytes: AtomicU64,
}
impl ClientStats {
    pub fn snapshot(&self) -> (u64, usize, u64, u64) {
        (self.dials.load(Ordering::Relaxed), self.active.load(Ordering::Relaxed),
         self.up_bytes.load(Ordering::Relaxed), self.down_bytes.load(Ordering::Relaxed))
    }
}

/// One TCP connection through the tunnel.
pub struct ConnStream {
    id: u64,
    cmd: mpsc::UnboundedSender<Cmd>,
    rx: mpsc::Receiver<Result<Vec<u8>, String>>,
    read_buf: VecDeque<u8>,
    flow: Arc<FlowControl>,
    write_closed: bool,
    stats: Arc<ClientStats>,
}

struct FlowControl {
    buffered: AtomicUsize,
    waker: Mutex<Option<Waker>>,
}

const WRITE_CAP: usize = 256 * 1024;

impl AsyncRead for ConnStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.read_buf.is_empty() {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => { self.stats.down_bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed); self.read_buf.extend(chunk) }
                Poll::Ready(Some(Err(message))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        message,
                    )))
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())), // EOF
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = self.read_buf.len().min(buf.remaining());
        let (a, b) = self.read_buf.as_slices();
        let first = a.len().min(n);
        buf.put_slice(&a[..first]);
        if n > first {
            buf.put_slice(&b[..n - first]);
        }
        self.read_buf.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ConnStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "tsubasa stream write side closed",
            )));
        }
        if self.flow.buffered.load(Ordering::Relaxed) > WRITE_CAP {
            *self.flow.waker.lock().unwrap() = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let chunk = buf[..buf.len().min(64 * 1024)].to_vec();
        let n = chunk.len();
        self.flow.buffered.fetch_add(n, Ordering::Relaxed);
        self.stats.up_bytes.fetch_add(n as u64, Ordering::Relaxed);
        if self
            .cmd
            .send(Cmd::Data {
                id: self.id,
                bytes: chunk,
            })
            .is_err()
        {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "tsubasa client task gone",
            )));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            let _ = self.cmd.send(Cmd::CloseWrite { id: self.id });
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for ConnStream {
    fn drop(&mut self) {
        self.stats.active.fetch_sub(1, Ordering::Relaxed);
        let _ = self.cmd.send(Cmd::Drop { id: self.id });
    }
}

/// One UDP session through the tunnel: datagrams ride IP packets in
/// DATA frames; replies are demultiplexed by inner destination port.
pub struct UdpSession {
    id: u64,
    cmd: mpsc::UnboundedSender<Cmd>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(SocketAddrV4, Vec<u8>)>>,
}

impl UdpSession {
    pub async fn send_to(&self, host: &str, port: u16, data: &[u8]) -> Result<(), Error> {
        let dst = resolve_destination(host, port).await?;
        self.cmd
            .send(Cmd::UdpSend {
                id: self.id,
                dst,
                data: data.to_vec(),
            })
            .map_err(|_| "tsubasa client task gone".into())
    }

    /// Next reply datagram: (source, payload).
    pub async fn recv_from(&self) -> Result<(SocketAddrV4, Vec<u8>), Error> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| "tsubasa udp session closed (idle timeout or client gone)".into())
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        let _ = self.cmd.send(Cmd::UdpDrop { id: self.id });
    }
}

/// A tsubasa node client. Cheap to clone the handle via Arc at the
/// call site; one session + one userspace stack per node.
pub struct Client {
    cmd: mpsc::UnboundedSender<Cmd>,
    stats: Arc<ClientStats>,
    stream_mode: StreamMode,
}

impl Client {
    /// Validate, derive the psk (Argon2id, 64 MiB — on a blocking
    /// thread), resolve the server, and spawn the session task.
    /// The handshake itself is lazy: it starts on the first dial.
    pub async fn new(cfg: NodeConfig) -> Result<Client, Error> {
        let validated = validate(&cfg)?;
        let password = validated.password.clone();
        let psk = tokio::task::spawn_blocking(move || crypto::derive_psk(&password))
            .await
            .map_err(|e| format!("tsubasa psk derivation task failed: {e}"))?;
        Self::with_psk(validated, psk).await
    }

    async fn with_psk(validated: Validated, psk: [u8; 32]) -> Result<Client, Error> {
        let server_addr = resolve_server(&validated.server, validated.server_port).await?;
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let stats = Arc::new(ClientStats::default());
        let stream_mode = validated.stream;
        let mut task = Task::new(validated, psk, server_addr, cmd_tx.clone());
        task.stats = stats.clone();
        tokio::spawn(task.run(cmd_rx));
        Ok(Client {
            cmd: cmd_tx,
            stats,
            stream_mode,
        })
    }

    /// Test-only: in-memory wire instead of UDP (sandbox forbids
    /// UDP loopback). The peer end of the channels is the mock server.
    #[cfg(test)]
    async fn with_psk_memory(
        validated: Validated,
        psk: [u8; 32],
        server_addr: SocketAddr,
        tx: mpsc::UnboundedSender<Vec<u8>>,
        rx: mpsc::UnboundedReceiver<Vec<u8>>,
    ) -> Client {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let stats = Arc::new(ClientStats::default());
        let stream_mode = validated.stream;
        let mut task = Task::new(validated, psk, server_addr, cmd_tx.clone());
        task.memory_wire = Some((tx, rx));
        task.stats = stats.clone();
        tokio::spawn(task.run(cmd_rx));
        Client {
            cmd: cmd_tx,
            stats,
            stream_mode,
        }
    }

    pub fn stats(&self) -> (u64, usize, u64, u64) { self.stats.snapshot() }

    /// Open a UDP session through the tunnel. The session starts the
    /// handshake if needed; datagrams queue until it is up.
    pub async fn dial_udp(&self) -> Result<UdpSession, Error> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd
            .send(Cmd::UdpOpen { reply: reply_tx })
            .map_err(|_| "tsubasa client task gone")?;
        match tokio::time::timeout(Duration::from_secs(25), reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("tsubasa client task gone during udp open".into()),
            Err(_) => Err("tsubasa udp open timed out".into()),
        }
    }

    /// Dial a TCP connection to host:port through the tunnel.
    ///
    /// With the stream layer off this is the IP-packet tunnel: the
    /// name is resolved locally and a FakeIP-range result is an
    /// explicit error, not a silent send into the tunnel. With
    /// `stream = "auto" | "require"` and capability bit 3 negotiated,
    /// the original host name is passed to the server to dial; the
    /// locally resolved IPv4 (when usable) is kept for the IP path /
    /// auto fallback, and a name that only resolves to FakeIP (or
    /// not at all locally) can still be dialed by the server.
    ///
    /// Stream-path semantics: `Ok` means the OPEN was queued, not
    /// that the target accepted; a refused target surfaces as a
    /// reset/EOF on the first read (the IP path instead errors here
    /// when the inner TCP connect is refused).
    pub async fn dial(&self, host: &str, port: u16) -> Result<ConnStream, Error> {
        let (dst, resolve_err) = match resolve_destination(host, port).await {
            Ok(dst) => (Some(dst), None),
            Err(e) => (None, Some(e.to_string())),
        };
        if self.stream_mode == StreamMode::Off {
            if let Some(message) = resolve_err {
                return Err(message.into());
            }
        }
        self.dial_cmd(host, port, dst, resolve_err).await
    }

    /// Dial `host:port`, with `fallback` as the pre-resolved IPv4
    /// for the IP-packet path / auto fallback (callers with their
    /// own DNS, e.g. aero-core's kernel resolver, pass the address
    /// they resolved while keeping the original name for the stream
    /// path's server-side dial).
    pub async fn dial_target(
        &self,
        host: &str,
        fallback: Option<Ipv4Addr>,
        port: u16,
    ) -> Result<ConnStream, Error> {
        let dst = fallback.map(|ip| SocketAddrV4::new(ip, port));
        let resolve_err = if dst.is_none() {
            Some(format!(
                "tsubasa dial {host}:{port}: no IPv4 address for the IP-packet path"
            ))
        } else {
            None
        };
        if self.stream_mode == StreamMode::Off {
            if let Some(message) = resolve_err {
                return Err(message.into());
            }
        }
        self.dial_cmd(host, port, dst, resolve_err).await
    }

    async fn dial_cmd(
        &self,
        host: &str,
        port: u16,
        dst: Option<SocketAddrV4>,
        resolve_err: Option<String>,
    ) -> Result<ConnStream, Error> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd
            .send(Cmd::Dial {
                host: host.to_string(),
                port,
                dst,
                resolve_err,
                reply: reply_tx,
            })
            .map_err(|_| "tsubasa client task gone")?;
        match tokio::time::timeout(Duration::from_secs(25), reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("tsubasa client task gone during dial".into()),
            Err(_) => {
                Err(format!("tsubasa dial {host}:{port} timed out (session or TCP connect)").into())
            }
        }
    }
}

async fn resolve_server(server: &str, port: u16) -> Result<SocketAddr, Error> {
    if let Ok(ip) = server.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((server, port))
        .await
        .map_err(|e| format!("tsubasa: resolve server {server}: {e}"))?
        .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .copied()
        .or_else(|| addrs.first().copied())
        .ok_or_else(|| format!("tsubasa: resolve server {server}: no addresses").into())
}

async fn resolve_destination(host: &str, port: u16) -> Result<SocketAddrV4, Error> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => Ok(SocketAddrV4::new(v4, port)),
            IpAddr::V6(_) => Err(format!(
                "tsubasa dial {host}:{port}: IPv6 destinations not supported \
                 (inner prefix is IPv4)"
            )
            .into()),
        };
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("tsubasa dial: resolve {host} locally: {e}"))?
        .collect();
    let v4 = addrs.iter().find_map(|a| match a {
        SocketAddr::V4(v4) => Some(*v4),
        _ => None,
    });
    let dst = v4.ok_or_else(|| {
        format!("tsubasa dial {host}:{port}: no IPv4 address (IPv6 destinations not supported)")
    })?;
    let o = dst.ip().octets();
    if o[0] == 198 && (o[1] & 0xfe) == 18 {
        return Err(format!(
            "tsubasa dial {host}:{port}: local resolution returned FakeIP-range \
             address {}; the tunnel needs a real address (check DNS setup)",
            dst.ip()
        )
        .into());
    }
    Ok(dst)
}

// ------------------------------------------------------------ session task

const MTU: usize = 1280;
/// Largest UDP datagram we send (before IP/UDP headers), and the
/// `largest` we declare for what the peer sends us.
const MAX_WIRE: usize = 1400;
const KEEPALIVE_AFTER: Duration = Duration::from_secs(15);
const SESSION_DEAD_AFTER: Duration = Duration::from_secs(50);
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(15);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const FEC_FLUSH_AFTER: Duration = Duration::from_millis(100);
/// How long an out-of-order gap may hold later packets before the
/// gap is skipped and delivery resumes. FEC repairs ride the same
/// burst as their sources, so most gaps fill in milliseconds; a
/// NACK round trip on a 300-600ms path needs the longer end.
/// Delivering across the gap instead triggers dupACKs and the
/// sender cuts its window before the repair can arrive.
const REORDER_DEADLINE: Duration = Duration::from_millis(60);
const REORDER_MAX_BUFFERED: usize = 4096;
/// Stream-layer inflight cap (sent own bytes not yet acked by
/// TALLY). The stream state machine has its own flow-control
/// windows; this bounds bursts into the UDP socket on slow paths
/// until path-rate estimation (stream_cc) is wired in. Repairs are
/// exempt: they are what unblocks acks.
const STREAM_INFLIGHT_CAP: usize = 2 * 1024 * 1024;

struct VirtDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl Device for VirtDevice {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;
    fn receive(&mut self, _t: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((RxToken(packet), TxToken(&mut self.tx)))
    }
    fn transmit(&mut self, _t: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TxToken(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps.max_burst_size = Some(256);
        caps
    }
}

struct RxToken(Vec<u8>);
impl smoltcp::phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
struct TxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl smoltcp::phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

struct UdpSess {
    local_port: u16,
    to_app: mpsc::Sender<(SocketAddrV4, Vec<u8>)>,
    last_active: Instant,
}

struct Conn {
    backend: Backend,
    to_app: Option<mpsc::Sender<Result<Vec<u8>, String>>>,
    pending_out: Option<Vec<u8>>,
    /// Stream Deliver held in `pending_out`, not yet confirmed to
    /// the stream state machine via `app_read` (backpressure: the
    /// receive window does not advance until the app takes it).
    pending_deliver_len: usize,
    pending_eof: bool,
    pending_error: Option<String>,
    inbox: VecDeque<Vec<u8>>,
    flow: Arc<FlowControl>,
    reply: Option<oneshot::Sender<Result<ConnStream, Error>>>,
    stream: Option<ConnStream>,
    /// Original host (domain names go to the server on the stream
    /// path) and the pre-resolved IPv4 for the IP path / fallback.
    host: String,
    port: u16,
    dst: Option<SocketAddrV4>,
    resolve_err: Option<String>,
    /// Auto fallback already used / forced: next backend choice is
    /// the IP path regardless of negotiation.
    force_ip: bool,
    close_write: bool,
    dropped: bool,
    drop_deadline: Option<Instant>,
    connect_deadline: Instant,
}

enum Backend {
    /// Auto/require dial waiting for the session handshake to learn
    /// whether bit 3 negotiated. No IP socket yet: a SYN must not
    /// leave before the backend is chosen (double dial).
    Pending,
    Ip {
        handle: SocketHandle,
    },
    Stream {
        stream_id: u64,
        /// OPEN acked by TALLY, or data/EOF received from the peer:
        /// the stream is proven, auto fallback is over.
        established: bool,
        received_data: bool,
        /// Application bytes actually packetized onto the wire.
        /// Auto fallback requires this to be zero.
        sent_data: u64,
        /// Copy of bytes handed to the stream state machine while
        /// `sent_data == 0`, replayed into the IP connection on
        /// fallback. Bounded; overflow clears `shadow_complete`.
        shadow: VecDeque<u8>,
        shadow_complete: bool,
        opened_at: Instant,
        fin_queued: bool,
    },
}

impl Conn {
    fn ip_handle(&self) -> Option<SocketHandle> {
        match self.backend {
            Backend::Ip { handle } => Some(handle),
            _ => None,
        }
    }
    fn stream_id(&self) -> Option<u64> {
        match self.backend {
            Backend::Stream { stream_id, .. } => Some(stream_id),
            _ => None,
        }
    }
    /// Bytes the app has queued that have not left this client on
    /// either backend (for flow-control accounting on fallback).
    fn dst_label(&self) -> String {
        match self.dst {
            Some(dst) => dst.to_string(),
            None => format!("{}:{}", self.host, self.port),
        }
    }
}

/// One stream-layer connection (per session): the StreamConn state
/// machine plus stripe sender/receiver and the tally bookkeeping
/// that glues them to the tunnel session.
struct StreamSession {
    token: u32,
    conn: StreamConn,
    sender: StripeSender,
    receiver: StripeReceiver,
    next_pn: u64,
    /// Sent own packets not yet acked by TALLY, by packet number.
    /// Removal from this map is the exactly-once ack ledger.
    sent: BTreeMap<u64, SentPacket>,
    inflight_bytes: usize,
    loss: LossShare,
    report_pending: bool,
    report_repeats_left: usize,
    next_report_repeat: Option<Instant>,
    last_member_at: Option<Instant>,
    /// TALLY `settled` we report: monotonic; below it we no longer
    /// wait for missing packets (repair may still rebuild them,
    /// and the receiver store dedups by packet number).
    recv_settled: u64,
    gap_since: Option<Instant>,
    last_tally: (u64, u64, u64), // largest, settled, next
    srtt_ms: f64,
    rttvar_ms: f64,
    probe_pending: bool,
}

struct SentPacket {
    frames: Vec<SentFrame>,
    bytes: usize,
    at: Instant,
}

impl StreamSession {
    fn new() -> StreamSession {
        // Token: highest bit set, last byte nonzero and (per
        // connection) unique within this session; each lane has its
        // own session/socket, so the token scope is this session.
        let mut raw = crypto::random_bytes::<4>();
        raw[0] |= 0x80;
        if raw[3] == 0 {
            raw[3] = 1;
        }
        // Local-policy loss prior: the router path is lossy, so
        // tail repair supply starts generous and adapts from TALLY
        // settled ranges.
        let mut loss = LossShare::new();
        loss.remember(0.05);
        StreamSession {
            token: u32::from_be_bytes(raw),
            conn: StreamConn::new(StreamConfig::default()),
            sender: StripeSender::new(),
            receiver: StripeReceiver::new(crate::stream_conn::DEFAULT_CONN_WINDOW),
            next_pn: 1,
            sent: BTreeMap::new(),
            inflight_bytes: 0,
            loss,
            report_pending: false,
            report_repeats_left: 0,
            next_report_repeat: None,
            last_member_at: None,
            recv_settled: 1,
            gap_since: None,
            last_tally: (0, 0, 0),
            srtt_ms: 0.0,
            rttvar_ms: 0.0,
            probe_pending: false,
        }
    }
}

/// The session's datagram socket. The memory variant exists only for
/// tests (the CI sandbox forbids UDP loopback); production is UDP.
enum WireSocket {
    Udp(UdpSocket),
    #[cfg(test)]
    Memory {
        tx: mpsc::UnboundedSender<Vec<u8>>,
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
        peer: SocketAddr,
    },
}

impl WireSocket {
    async fn send_to(&self, datagram: &[u8], addr: SocketAddr) {
        match self {
            WireSocket::Udp(udp) => {
                let _ = udp.send_to(datagram, addr).await;
            }
            #[cfg(test)]
            WireSocket::Memory { tx, .. } => {
                let _ = tx.send(datagram.to_vec());
            }
        }
    }
    fn try_recv_from(&self, buf: &mut [u8]) -> Option<(usize, SocketAddr)> {
        match self {
            WireSocket::Udp(udp) => udp.try_recv_from(buf).ok(),
            #[cfg(test)]
            WireSocket::Memory { rx, peer, .. } => {
                let mut rx = rx.try_lock().ok()?;
                let datagram = rx.try_recv().ok()?;
                let len = datagram.len().min(buf.len());
                buf[..len].copy_from_slice(&datagram[..len]);
                Some((len, *peer))
            }
        }
    }
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            WireSocket::Udp(udp) => udp.recv_from(buf).await,
            #[cfg(test)]
            WireSocket::Memory { rx, peer, .. } => {
                let mut rx = rx.lock().await;
                match rx.recv().await {
                    Some(datagram) => {
                        let len = datagram.len().min(buf.len());
                        buf[..len].copy_from_slice(&datagram[..len]);
                        Ok((len, *peer))
                    }
                    None => Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "memory transport closed",
                    )),
                }
            }
        }
    }
}

struct Session {
    udp: WireSocket,
    session_id: u32,
    /// Announced ∩ peer-announced capabilities.
    negotiated_capabilities: u64,
    key_c2s: [u8; 32],
    key_s2c: [u8; 32],
    counter: u64,
    seq: u32,
    message: u16,
    replay: wire::ReplayWindow,
    fec: FecDecoder,
    fec_enc: FecEncoder,
    /// Repairs per generation the peer declared it wants (5.5).
    peer_repairs_wanted: usize,
    fec_open_since: Option<Instant>,
    frags: HashMap<u16, FragState>,
    seen_seqs: HashSet<u32>,
    max_seq: Option<u32>,
    /// In-order delivery: next DATA seq to hand to the stack and
    /// packets held behind a gap (None = already delivered UDP).
    reorder_next: Option<u32>,
    reorder_buf: BTreeMap<u32, Option<Vec<u8>>>,
    reorder_gap_since: Option<Instant>,
    /// (field, acked) declarations we owe the peer until `seen`.
    declarations: Vec<(Field, bool)>,
    /// Fields queued to ride the next packet or go standalone:
    /// seen replies and reports.
    pending_fields: Vec<Field>,
    server_decls: HashMap<u8, u16>,
    /// Peer's declared sizes: (low, high, largest); 0 = none.
    peer_sizes: (u16, u16, u16),
    last_send: Instant,
    last_recv: Instant,
    last_decl_send: Instant,
    recv_packets: u64,
    recv_bytes: u64,
    highest_counter: u64,
    highest_recv_at: Instant,
    started: Instant,
    /// Peer's `reports wanted` interval (5.3), if declared.
    report_interval: Option<Duration>,
    last_report_sent: Instant,
    recv_since_report: bool,
    /// Bit-21 came bitmap relative to highest_counter.
    came: [u64; 2],
    probe_since_report: bool,
    /// Adaptive reorder deadline from measured gap-fill times.
    reorder_deadline: Duration,
    gap_fill_ewma_ms: f64,
}

struct FragState {
    total: usize,
    buf: Vec<u8>,
    filled: Vec<bool>,
    seq: u32,
    expires: Instant,
}

struct Handshake {
    udp: WireSocket,
    init: wire::HandshakeInit,
    attempt_deadline: Instant,
    attempt_timeout: Duration,
    deadline: Instant,
}

struct Task {
    cfg: Validated,
    psk: [u8; 32],
    obfs_key: [u8; 32],
    server_addr: SocketAddr,
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    session: Option<Session>,
    handshake: Option<Handshake>,
    queued_packets: VecDeque<Vec<u8>>,
    iface: Interface,
    device: VirtDevice,
    sockets: SocketSet<'static>,
    conns: HashMap<u64, Conn>,
    stream: Option<StreamSession>,
    udp_sessions: HashMap<u64, UdpSess>,
    next_conn_id: u64,
    stats: Arc<ClientStats>,
    next_local_port: u16,
    epoch: Instant,
    #[cfg(test)]
    memory_wire: Option<(
        mpsc::UnboundedSender<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    )>,
}

impl Task {
    fn new(
        cfg: Validated,
        psk: [u8; 32],
        server_addr: SocketAddr,
        cmd_tx: mpsc::UnboundedSender<Cmd>,
    ) -> Task {
        let epoch = Instant::now();
        let mut device = VirtDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::from_millis(0),
        );
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(
                Ipv4Address::from(cfg.inner.octets()),
                cfg.prefix_len,
            )));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::from(cfg.gateway.octets()));
        Task {
            obfs_key: crypto::obfs_key(&psk),
            cfg,
            psk,
            server_addr,
            cmd_tx,
            session: None,
            handshake: None,
            queued_packets: VecDeque::new(),
            iface,
            device,
            sockets: SocketSet::new(Vec::new()),
            conns: HashMap::new(),
            stream: None,
            udp_sessions: HashMap::new(),
            next_conn_id: 1,
            stats: Arc::new(ClientStats::default()),
            next_local_port: 49152,
            epoch,
            #[cfg(test)]
            memory_wire: None,
        }
    }

    fn alloc_local_port(&mut self) -> u16 {
        let port = self.next_local_port;
        self.next_local_port = if self.next_local_port >= 65535 {
            49152
        } else {
            self.next_local_port + 1
        };
        port
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_millis(self.epoch.elapsed().as_millis() as i64)
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    async fn run(mut self, mut cmd_rx: mpsc::UnboundedReceiver<Cmd>) {
        let mut buf = vec![0u8; 65535];
        loop {
            let timeout = self.loop_timeout();
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(cmd) => self.handle_cmd(cmd),
                        None => break,
                    }
                }
                received = self.recv_datagram(&mut buf) => {
                    if let Some((len, from)) = received {
                        let datagram = buf[..len].to_vec();
                        self.handle_datagram(&datagram, from).await;
                        // Batch-drain queued datagrams: one packet
                        // per loop iteration capped downloads at
                        // ~200KB/s regardless of window size.
                        for i in 0..512 {
                            match self.try_recv_datagram(&mut buf) {
                                Some((len, from)) => {
                                    let datagram = buf[..len].to_vec();
                                    self.handle_datagram(&datagram, from).await;
                                    // ACK clock: service the stack
                                    // mid-batch so TCP ACKs leave
                                    // while the burst is still
                                    // arriving, not after it.
                                    if i % 8 == 7 {
                                        self.service_stack().await;
                                        self.service_stream().await;
                                    }
                                }
                                None => break,
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(timeout) => {}
            }
            self.timers().await;
            self.service_stack().await;
            self.service_stream().await;
        }
    }

    fn loop_timeout(&mut self) -> Duration {
        let mut timeout = Duration::from_millis(250);
        if !self.conns.is_empty() || !self.udp_sessions.is_empty() || self.handshake.is_some() {
            timeout = Duration::from_millis(20);
        }
        if self
            .session
            .as_ref()
            .map(|s| s.reorder_gap_since.is_some())
            .unwrap_or(false)
        {
            timeout = timeout.min(Duration::from_millis(10));
        }
        if let Some(delay) = self.iface.poll_delay(self.now(), &self.sockets) {
            let d = Duration::from_micros(delay.total_micros());
            timeout = timeout.min(d.max(Duration::from_millis(1)));
        }
        if let Some(stream) = &self.stream {
            // ack_delay (5ms) / PTO / stopped-reset deadlines from
            // the state machine, stripe quiet-close, report repeats
            // and stream-open fallback deadlines.
            let now_ms = self.now_ms();
            if let Some(deadline) = stream.conn.next_deadline_ms(now_ms) {
                timeout = timeout.min(
                    Duration::from_millis(deadline.saturating_sub(now_ms))
                        .max(Duration::from_millis(1)),
                );
            }
            if stream.sender.open_first().is_some() || stream.report_pending {
                timeout = timeout.min(Duration::from_millis(3));
            }
            if let Some(at) = stream.next_report_repeat {
                timeout = timeout.min(
                    at.saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(1)),
                );
            }
            if stream.conn.has_unsent() {
                timeout = timeout.min(Duration::from_millis(1));
            }
        }
        timeout
    }

    fn try_recv_datagram(&self, buf: &mut [u8]) -> Option<(usize, SocketAddr)> {
        let udp = match (&self.session, &self.handshake) {
            (Some(s), _) => &s.udp,
            (None, Some(h)) => &h.udp,
            (None, None) => return None,
        };
        udp.try_recv_from(buf)
    }

    async fn recv_datagram(&self, buf: &mut [u8]) -> Option<(usize, SocketAddr)> {
        // Only the server's address is read; anything else on the
        // socket is ignored by the caller. The socket is not
        // connected, so a roaming server port would still work.
        let udp = match (&self.session, &self.handshake) {
            (Some(s), _) => &s.udp,
            (None, Some(h)) => &h.udp,
            (None, None) => {
                std::future::pending::<()>().await;
                return None;
            }
        };
        match udp.recv_from(buf).await {
            Ok((len, from)) => Some((len, from)),
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                None
            }
        }
    }

    fn handle_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Dial {
                host,
                port,
                dst,
                resolve_err,
                reply,
            } => {
                let id = self.next_conn_id;
                self.next_conn_id += 1;
                let (to_app_tx, to_app_rx) =
                    mpsc::channel::<Result<Vec<u8>, String>>(64);
                let flow = Arc::new(FlowControl {
                    buffered: AtomicUsize::new(0),
                    waker: Mutex::new(None),
                });
                self.stats.dials.fetch_add(1, Ordering::Relaxed);
                self.stats.active.fetch_add(1, Ordering::Relaxed);
                let stream = ConnStream {
                    stats: self.stats.clone(),
                    id,
                    cmd: self.cmd_tx.clone(),
                    rx: to_app_rx,
                    read_buf: VecDeque::new(),
                    flow: flow.clone(),
                    write_closed: false,
                };
                self.conns.insert(
                    id,
                    Conn {
                        backend: Backend::Pending,
                        to_app: Some(to_app_tx),
                        pending_out: None,
                        pending_deliver_len: 0,
                        pending_eof: false,
                        pending_error: None,
                        inbox: VecDeque::new(),
                        flow,
                        reply: Some(reply),
                        stream: Some(stream),
                        host,
                        port,
                        dst,
                        resolve_err,
                        force_ip: false,
                        close_write: false,
                        dropped: false,
                        drop_deadline: None,
                        connect_deadline: Instant::now() + Duration::from_secs(20),
                    },
                );
                // Off: the IP path starts immediately, exactly as
                // before (SYN queues behind the handshake).
                // Auto/require with a live session: choose now.
                // Auto/require without one: stay Pending until the
                // handshake negotiates (timers start it because a
                // reply is outstanding).
                if self.cfg.stream == StreamMode::Off || self.session.is_some() {
                    self.choose_backend(id);
                }
            }
            Cmd::UdpOpen { reply } => {
                let id = self.next_conn_id;
                self.next_conn_id += 1;
                let local_port = self.alloc_local_port();
                let (tx, rx) = mpsc::channel::<(SocketAddrV4, Vec<u8>)>(256);
                self.udp_sessions.insert(
                    id,
                    UdpSess {
                        local_port,
                        to_app: tx,
                        last_active: Instant::now(),
                    },
                );
                let _ = reply.send(Ok(UdpSession {
                    id,
                    cmd: self.cmd_tx.clone(),
                    rx: tokio::sync::Mutex::new(rx),
                }));
            }
            Cmd::UdpSend { id, dst, data } => {
                if let Some(sess) = self.udp_sessions.get_mut(&id) {
                    sess.last_active = Instant::now();
                    let packet = build_udp_packet(self.cfg.inner, sess.local_port, dst, &data);
                    // Rides the stack's outgoing queue: service_stack
                    // sends it as an IP packet (queueing behind the
                    // handshake if the session is not up yet).
                    if self.device.tx.len() < 1024 {
                        self.device.tx.push_back(packet);
                    }
                }
            }
            Cmd::UdpDrop { id } => {
                self.udp_sessions.remove(&id);
            }
            Cmd::Data { id, bytes } => {
                if let Some(conn) = self.conns.get_mut(&id) {
                    conn.inbox.push_back(bytes);
                }
            }
            Cmd::CloseWrite { id } => {
                if let Some(conn) = self.conns.get_mut(&id) {
                    conn.close_write = true;
                }
            }
            Cmd::Drop { id } => {
                if let Some(conn) = self.conns.get_mut(&id) {
                    conn.dropped = true;
                    conn.drop_deadline = Some(Instant::now() + Duration::from_secs(5));
                    conn.to_app = None;
                    if conn.reply.is_some() {
                        // Dial was abandoned before establishment.
                        conn.reply = None;
                        conn.stream = None;
                    }
                }
            }
        }
    }

    // ------------------------------------------------------- backends

    /// Pick IP vs stream for a Pending conn. Called at dial time
    /// (off mode, or session already up) and for every Pending conn
    /// when a session is established.
    fn choose_backend(&mut self, id: u64) {
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        if !matches!(conn.backend, Backend::Pending) || conn.dropped {
            return;
        }
        let negotiated_stream = self
            .session
            .as_ref()
            .map(|s| s.negotiated_capabilities & wire::CAP_STREAM != 0)
            .unwrap_or(false);
        match self.cfg.stream {
            StreamMode::Off => self.start_ip(id),
            StreamMode::Auto => {
                if negotiated_stream && !conn.force_ip {
                    self.start_stream(id);
                } else {
                    if self.session.is_some() && !negotiated_stream {
                        eprintln!(
                            "[aero-tsubasa] stream auto: peer did not negotiate                              capability bit 3, dialing {} over IP",
                            conn.dst_label()
                        );
                    }
                    self.start_ip(id);
                }
            }
            StreamMode::Require => {
                if negotiated_stream {
                    self.start_stream(id);
                } else if self.session.is_some() {
                    let label = conn.dst_label();
                    self.fail_conn(
                        id,
                        &format!(
                            "tsubasa dial {label}: stream=require but the peer                              did not negotiate capability bit 3"
                        ),
                    );
                }
                // No session yet: stay Pending; the handshake
                // outcome decides (fail_pending_dials on timeout).
            }
        }
    }

    /// Start the IP-packet backend: smoltcp socket, SYN queued into
    /// the device (and behind the handshake if needed).
    fn start_ip(&mut self, id: u64) {
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        let Some(dst) = conn.dst else {
            let message = conn
                .resolve_err
                .clone()
                .unwrap_or_else(|| format!("tsubasa dial {}: no IPv4 address", conn.dst_label()));
            self.fail_conn(id, &message);
            return;
        };
        // Window scaling: smoltcp derives the RFC 1323 shift from
        // the rx buffer size (2MiB -> shift 6) and advertises it in
        // the SYN; Cubic keeps the in-flight burst sane on lossy
        // paths. 64KiB capped downloads at ~145KB/s on the 600ms
        // router path (real-machine finding).
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 2 * 1024 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 1024 * 1024]),
        );
        socket.set_congestion_control(tcp::CongestionControl::Reno);
        let handle = self.sockets.add(socket);
        let local_port = self.alloc_local_port();
        let connect_result = {
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            socket.set_nagle_enabled(false);
            socket.set_ack_delay(None);
            let cx = self.iface.context();
            socket.connect(
                cx,
                IpEndpoint::new(
                    IpAddress::Ipv4(Ipv4Address::from(dst.ip().octets())),
                    dst.port(),
                ),
                local_port,
            )
        };
        if let Err(e) = connect_result {
            self.sockets.remove(handle);
            self.fail_conn(id, &format!("tsubasa dial {dst}: {e}"));
            return;
        }
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.backend = Backend::Ip { handle };
            conn.connect_deadline = Instant::now() + Duration::from_secs(20);
        }
    }

    /// Start the stream backend: OPEN with the original host name.
    /// The dial reply resolves Ok once the OPEN is queued (upstream
    /// semantics); target refusal surfaces on first read.
    fn start_stream(&mut self, id: u64) {
        if self.stream.is_none() {
            self.stream = Some(StreamSession::new());
        }
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        let addr = if conn.host.contains(':') && !conn.host.starts_with('[') {
            format!("[{}]:{}", conn.host, conn.port)
        } else {
            format!("{}:{}", conn.host, conn.port)
        };
        let opened = self
            .stream
            .as_mut()
            .unwrap()
            .conn
            .open(addr.as_bytes());
        match opened {
            Ok(stream_id) => {
                let conn = self.conns.get_mut(&id).unwrap();
                conn.backend = Backend::Stream {
                    stream_id,
                    established: false,
                    received_data: false,
                    sent_data: 0,
                    shadow: VecDeque::new(),
                    shadow_complete: true,
                    opened_at: Instant::now(),
                    fin_queued: false,
                };
                if let Some(reply) = conn.reply.take() {
                    if let Some(stream) = conn.stream.take() {
                        let _ = reply.send(Ok(stream));
                    }
                }
            }
            Err(e) => {
                // Nothing went on the wire: auto may fall back.
                eprintln!(
                    "[aero-tsubasa] stream open {addr} failed locally ({e:?})"
                );
                if self.cfg.stream == StreamMode::Auto {
                    self.fallback_to_ip(id, "stream open failed before sending");
                } else {
                    self.fail_conn(
                        id,
                        &format!("tsubasa dial {addr}: stream open failed ({e:?})"),
                    );
                }
            }
        }
    }

    /// Auto fallback to the IP path. Only when no application data
    /// was sent on the stream and none was received: replaying
    /// bytes the peer may already have would duplicate them at the
    /// target. Returns false when fallback is not allowed.
    fn fallback_to_ip(&mut self, id: u64, reason: &str) -> bool {
        if self.cfg.stream != StreamMode::Auto {
            return false;
        }
        let Some(conn) = self.conns.get(&id) else {
            return false;
        };
        if conn.dst.is_none() || conn.force_ip {
            return false;
        }
        let (stream_id, shadow) = match &conn.backend {
            Backend::Pending => (None, VecDeque::new()),
            Backend::Stream {
                stream_id,
                established,
                received_data,
                sent_data,
                shadow,
                shadow_complete,
                ..
            } => {
                // `established` (OPEN packet acked) alone does not
                // block fallback: no application data has moved.
                let _ = established;
                if *received_data || *sent_data > 0 || !shadow_complete {
                    return false;
                }
                (Some(*stream_id), shadow.clone())
            }
            Backend::Ip { .. } => return false,
        };
        eprintln!(
            "[aero-tsubasa] stream auto: falling back to IP for {} ({reason})",
            conn.dst_label()
        );
        if let (Some(stream_id), Some(stream)) = (stream_id, &mut self.stream) {
            stream
                .conn
                .reset(stream_id, crate::stream_conn::RESET_ENDED);
        }
        let conn = self.conns.get_mut(&id).unwrap();
        conn.force_ip = true;
        conn.backend = Backend::Pending;
        conn.pending_out = None;
        conn.pending_deliver_len = 0;
        conn.pending_eof = false;
        conn.pending_error = None;
        if !shadow.is_empty() {
            // Bytes written into the stream state machine but never
            // packetized go back ahead of the inbox.
            let mut inbox = VecDeque::new();
            inbox.push_back(shadow.into_iter().collect::<Vec<u8>>());
            inbox.extend(conn.inbox.drain(..));
            conn.inbox = inbox;
        }
        self.start_ip(id);
        true
    }

    /// Fail a conn: dial reply error if still pending, otherwise a
    /// read error after any queued bytes. The conn is removed (its
    /// ConnStream, if never handed out, drops and balances stats).
    fn fail_conn(&mut self, id: u64, message: &str) {
        if let Some(stream_id) = self.conns.get(&id).and_then(|c| c.stream_id()) {
            if let Some(stream) = &mut self.stream {
                stream
                    .conn
                    .reset(stream_id, crate::stream_conn::RESET_ENDED);
            }
        }
        if let Some(mut conn) = self.conns.remove(&id) {
            if let Some(handle) = conn.ip_handle() {
                self.sockets.remove(handle);
            }
            if let Some(reply) = conn.reply.take() {
                let _ = reply.send(Err(message.into()));
                conn.stream = None;
            } else if let Some(to_app) = &conn.to_app {
                // Best effort: queued data first is not possible on a
                // full channel; the error still beats a silent EOF.
                let _ = to_app.try_send(Err(message.to_string()));
            }
        }
    }

    /// Session is gone (silence, peer keepalive end, GONE, protocol
    /// error): stream conns fail, except auto conns that sent and
    /// received nothing, which fall back to IP (the SYN queues
    /// behind the next handshake). IP conns keep their sockets;
    /// their packets queue/retry as before.
    fn drop_session(&mut self, reason: &str) {
        self.session = None;
        if let Some(mut stream) = self.stream.take() {
            stream.conn.drop_conn(false);
        }
        let ids: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.stream_id().is_some())
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if !self.fallback_to_ip(id, reason) {
                self.fail_conn(
                    id,
                    &format!("tsubasa stream connection lost ({reason})"),
                );
            }
        }
    }

    // ------------------------------------------------------------ timers

    async fn timers(&mut self) {
        let now = Instant::now();
        // Handshake retry / deadline.
        if let Some(h) = &self.handshake {
            if now >= h.deadline {
                self.handshake = None;
                self.fail_pending_dials(
                    "tsubasa session handshake timed out (server unreachable, \
                     or password/transport mismatch)",
                );
            } else if now >= h.attempt_deadline {
                self.send_handshake_init().await;
            }
        }
        if let Some(s) = &self.session {
            if now.duration_since(s.last_recv) > SESSION_DEAD_AFTER {
                eprintln!(
                    "[aero-tsubasa] session silent for {:?}, dropping it",
                    SESSION_DEAD_AFTER
                );
                self.drop_session("session silent");
            }
        }
        if let Some(s) = &mut self.session {
            let unacked = s.declarations.iter().any(|(_, acked)| !acked);
            if unacked && now.duration_since(s.last_decl_send) > Duration::from_secs(1) {
                s.last_decl_send = now;
                let fields: Vec<Field> = s
                    .declarations
                    .iter()
                    .filter(|(_, acked)| !acked)
                    .map(|(f, _)| f.clone())
                    .collect();
                self.send_frame(&[wire::frame_type::NONE], &fields, 0).await;
            } else if now.duration_since(s.last_send) > KEEPALIVE_AFTER {
                let frame = wire::encode_keepalive_frame(true);
                self.send_frame(&frame, &[], 0).await;
            }
        }
        // Periodic report if the peer declared `reports wanted`.
        let report_due = match &self.session {
            Some(s) => {
                s.recv_since_report
                    && s.report_interval.map_or(false, |iv| {
                        now.duration_since(s.last_report_sent) >= iv
                    })
            }
            None => false,
        };
        if report_due {
            let report = {
                let s = self.session.as_mut().unwrap();
                s.last_report_sent = now;
                s.recv_since_report = false;
                let came: Option<[u64; 2]> = None; // bit 21 not announced
                s.probe_since_report = false;
                wire::report_field_came(
                    0,
                    s.highest_counter,
                    s.recv_packets,
                    s.recv_bytes,
                    unix_micros().saturating_sub(now.duration_since(s.highest_recv_at).as_micros() as u64),
                    now.duration_since(s.highest_recv_at).as_micros() as u32,
                    came,
                )
            };
            self.session.as_mut().unwrap().pending_fields.push(report);
            self.send_frame(&[wire::frame_type::NONE], &[], 0).await;
        }
        self.flush_reorder_gap();
        // NACK incomplete FEC generations (5.5) so the peer sends
        // fresh-seed repairs instead of TCP eating the loss.
        let nack_entries = match &mut self.session {
            Some(s) => s.fec.nack_entries(now),
            None => Vec::new(),
        };
        if !nack_entries.is_empty() {
            let frame = wire::encode_nack_frame(&nack_entries);
            self.send_frame(&frame, &[], 0).await;
        }
        // Start a handshake when there is work and no session.
        if self.session.is_none()
            && self.handshake.is_none()
            && (!self.queued_packets.is_empty()
                || !self.device.tx.is_empty()
                || self.conns.values().any(|c| {
                    c.reply.is_some() || matches!(c.backend, Backend::Pending)
                }))
        {
            self.start_handshake().await;
        }
        // UDP session idle expiry.
        self.udp_sessions
            .retain(|_, sess| now.duration_since(sess.last_active) < UDP_IDLE_TIMEOUT);
        // FEC generation timer flush: repairs for a partial
        // generation go out promptly, sources already left.
        let fec_flush_due = match &self.session {
            Some(s) => {
                s.fec_enc.has_open()
                    && s.fec_open_since
                        .map(|t| now.duration_since(t) >= FEC_FLUSH_AFTER)
                        .unwrap_or(false)
            }
            None => false,
        };
        if fec_flush_due {
            let repairs = {
                let s = self.session.as_mut().unwrap();
                s.fec_open_since = None;
                let wanted = s.peer_repairs_wanted;
                s.fec_enc.flush(wanted)
            };
            for repair in repairs {
                let frame = wire::encode_fec_repair_frame(
                    repair.generation,
                    repair.k,
                    repair.e,
                    repair.seed,
                    &repair.coded,
                );
                self.send_frame(&frame, &[], 0).await;
            }
        }
        // Connect deadlines (Pending/IP dials still awaiting a
        // reply; stream dials reply at OPEN and have their own
        // open timeout in service_stream).
        let expired: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.reply.is_some() && now >= c.connect_deadline)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            let label = self
                .conns
                .get(&id)
                .map(|c| c.dst_label())
                .unwrap_or_default();
            self.fail_conn(
                id,
                &format!("tsubasa dial {label} timed out (connect through tunnel)"),
            );
        }
    }

    fn fail_pending_dials(&mut self, message: &str) {
        let ids: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.reply.is_some())
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.fail_conn(id, message);
        }
    }

    // --------------------------------------------------------- handshake

    async fn start_handshake(&mut self) {
        let bind: SocketAddr = if self.server_addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        #[cfg(test)]
        if let Some((tx, rx)) = self.memory_wire.take() {
            self.handshake = Some(Handshake {
                udp: WireSocket::Memory {
                    tx,
                    rx: tokio::sync::Mutex::new(rx),
                    peer: self.server_addr,
                },
                init: wire::build_handshake_init(
                    &self.psk,
                    unix_seconds(),
                    self.cfg.stream.announced_capabilities(),
                ),
                attempt_deadline: Instant::now(),
                attempt_timeout: Duration::from_millis(1000),
                deadline: Instant::now() + HANDSHAKE_DEADLINE,
            });
            self.send_handshake_init().await;
            return;
        }
        // Large socket buffers: the default 256KiB receive buffer
        // drops bursts at multi-MB/s and the inner TCP collapses.
        let bind_result = (|| -> std::io::Result<UdpSocket> {
            let domain = if bind.is_ipv6() {
                socket2::Domain::IPV6
            } else {
                socket2::Domain::IPV4
            };
            let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, None)?;
            let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
            let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
            sock.set_nonblocking(true)?;
            sock.bind(&bind.into())?;
            UdpSocket::from_std(sock.into())
        })();
        let udp = match bind_result {
            Ok(u) => WireSocket::Udp(u),
            Err(e) => {
                self.fail_pending_dials(&format!("tsubasa: bind UDP socket: {e}"));
                return;
            }
        };
        self.handshake = Some(Handshake {
            udp,
            init: wire::build_handshake_init(
                    &self.psk,
                    unix_seconds(),
                    self.cfg.stream.announced_capabilities(),
                ),
            attempt_deadline: Instant::now(),
            attempt_timeout: Duration::from_millis(1000),
            deadline: Instant::now() + HANDSHAKE_DEADLINE,
        });
        self.send_handshake_init().await;
    }

    /// Each attempt is a new handshake with a new ephC (section 3.6:
    /// a responder accepts one ephC once).
    async fn send_handshake_init(&mut self) {
        if let Some(h) = &mut self.handshake {
            h.init = wire::build_handshake_init(
                    &self.psk,
                    unix_seconds(),
                    self.cfg.stream.announced_capabilities(),
                );
            h.attempt_deadline = Instant::now() + h.attempt_timeout;
            h.attempt_timeout = (h.attempt_timeout * 2).min(Duration::from_secs(2));
            let init_datagram = h.init.datagram.clone();
            let datagram = if self.cfg.obfs {
                crypto::obfs_wrap(&self.obfs_key, &init_datagram)
            } else {
                init_datagram
            };
            let server_addr = self.server_addr;
            h.udp.send_to(&datagram, server_addr).await;
        }
    }

    fn wrap(&self, datagram: &[u8]) -> Vec<u8> {
        if self.cfg.obfs {
            crypto::obfs_wrap(&self.obfs_key, datagram)
        } else {
            datagram.to_vec()
        }
    }

    /// Candidate unwrappings of a received datagram, best first.
    /// Authentication (AEAD) decides which, if any, is real; this
    /// tolerates a peer whose prefix choice differs from ours.
    fn unwrap_candidates(&self, datagram: &[u8]) -> Vec<Vec<u8>> {
        if !self.cfg.obfs {
            return vec![datagram.to_vec()];
        }
        let mut out = Vec::new();
        if let Some(inner) = crypto::obfs_unwrap(&self.obfs_key, datagram) {
            out.push(inner);
        }
        out.push(datagram.to_vec());
        out
    }

    async fn handle_datagram(&mut self, datagram: &[u8], from: SocketAddr) {
        if from.ip() != self.server_addr.ip() {
            return;
        }
        if self.session.is_none() {
            if let Some(h) = &self.handshake {
                for candidate in self.unwrap_candidates(datagram) {
                    match wire::parse_handshake_response(&self.psk, &h.init, &candidate) {
                        Some(wire::HandshakeResponse::Accepted {
                            session_id,
                            version,
                            capabilities,
                            key_c2s,
                            key_s2c,
                        }) => {
                            let h = self.handshake.take().unwrap();
                            let announced = self.cfg.stream.announced_capabilities();
                            let negotiated = announced & capabilities;
                            eprintln!(
                                "[aero-tsubasa] session {session_id:#010x} with {} \
                                 (protocol v{version}, capabilities announced {announced:#x} \
                                 peer {capabilities:#x} negotiated {negotiated:#x}, inner {})",
                                self.server_addr, self.cfg.inner
                            );
                            let now = Instant::now();
                            self.session = Some(Session {
                                udp: h.udp,
                                session_id,
                                negotiated_capabilities: negotiated,
                                key_c2s,
                                key_s2c,
                                counter: 0,
                                seq: 0,
                                message: 0,
                                replay: wire::ReplayWindow::new(),
                                fec: FecDecoder::new(),
                                fec_enc: FecEncoder::new(),
                                peer_repairs_wanted: 0,
                                fec_open_since: None,
                                frags: HashMap::new(),
                                seen_seqs: HashSet::new(),
                                max_seq: None,
                                reorder_next: None,
                                reorder_buf: BTreeMap::new(),
                                reorder_gap_since: None,
                                came: [0; 2],
                                probe_since_report: false,
                                reorder_deadline: REORDER_DEADLINE,
                                gap_fill_ewma_ms: 30.0,
                                declarations: self.initial_declarations(),
                                pending_fields: Vec::new(),
                                server_decls: HashMap::new(),
                                peer_sizes: (0, 0, 0),
                                last_send: now,
                                last_recv: now,
                                last_decl_send: now - Duration::from_secs(2),
                                recv_packets: 0,
                                recv_bytes: 0,
                                highest_counter: 0,
                                highest_recv_at: now,
                                started: now,
                                report_interval: None,
                                last_report_sent: now,
                                recv_since_report: false,
                            });
                            // Declarations first (inner address above
                            // all), then whatever queued behind them.
                            let fields: Vec<Field> = self
                                .session
                                .as_ref()
                                .unwrap()
                                .declarations
                                .iter()
                                .map(|(f, _)| f.clone())
                                .collect();
                            self.send_frame(&[wire::frame_type::NONE], &fields, 0).await;
                            if negotiated & wire::CAP_STREAM != 0 {
                                self.stream = Some(StreamSession::new());
                            }
                            let queued: Vec<Vec<u8>> = self.queued_packets.drain(..).collect();
                            for packet in queued {
                                self.send_ip_packet(&packet).await;
                            }
                            // Pending auto/require dials choose
                            // their backend now that negotiation
                            // is known.
                            let pending: Vec<u64> = self
                                .conns
                                .iter()
                                .filter(|(_, c)| matches!(c.backend, Backend::Pending))
                                .map(|(id, _)| *id)
                                .collect();
                            for id in pending {
                                self.choose_backend(id);
                            }
                            return;
                        }
                        Some(wire::HandshakeResponse::Refused { lowest, highest }) => {
                            self.handshake = None;
                            self.fail_pending_dials(&format!(
                                "tsubasa server speaks protocol versions {lowest}..={highest}, \
                                 this client speaks {}",
                                wire::PROTOCOL_VERSION
                            ));
                            return;
                        }
                        None => continue,
                    }
                }
            }
            return;
        }
        self.handle_data_datagram(datagram).await;
    }

    fn initial_declarations(&self) -> Vec<(Field, bool)> {
        let mut addresses = Vec::new();
        addresses.extend_from_slice(&self.cfg.inner.octets());
        addresses.push(32); // one address, 32 bits (section 5.10)
        let mut sizes = Vec::new();
        sizes.extend_from_slice(&0u16.to_be_bytes()); // low
        sizes.extend_from_slice(&0u16.to_be_bytes()); // high
        sizes.extend_from_slice(&(MAX_WIRE as u16).to_be_bytes()); // largest
        let mut repairs = Vec::new();
        // 6 repairs per 16-source generation: the router path loses
        // 20-30% in bad spells, and 2 repairs left the rest to TCP,
        // whose window collapsed to ~2 segments (~200KB/s). NACKs
        // (timers) ask for more when even 6 fall short.
        repairs.extend_from_slice(&6u16.to_be_bytes()); // repairs wanted per generation
        repairs.extend_from_slice(&0u16.to_be_bytes()); // loss
        repairs.push(0x01); // flags: answers NACKs
        vec![
            (
                wire::declaration(field_tag::ADDRESSES, 1, &addresses),
                false,
            ),
            (wire::declaration(field_tag::SIZES, 1, &sizes), false),
            (wire::declaration(field_tag::REPAIRS, 1, &repairs), false),
        ]
    }

    // -------------------------------------------------------------- data

    async fn handle_data_datagram(&mut self, datagram: &[u8]) {
        let mut decoded: Option<(u64, DecodedPacket)> = None;
        {
            let session = self.session.as_ref().unwrap();
            for candidate in self.unwrap_candidates(datagram) {
                if let Some(packet) = wire::open_data_packet(&session.key_s2c, &candidate) {
                    if packet.session_id != session.session_id {
                        continue;
                    }
                    // Phase and path must be 0: we announced no
                    // capability that would make them anything else.
                    if packet.counter >> 56 != 0 {
                        continue;
                    }
                    if let Some(d) = wire::decode_packet_plaintext(&packet.plaintext) {
                        decoded = Some((packet.counter, d));
                        break;
                    }
                }
            }
        }
        let (counter, decoded) = match decoded {
            Some(v) => v,
            None => return,
        };
        let now = Instant::now();
        {
            let session = self.session.as_mut().unwrap();
            if !session.replay.accept(counter & ((1u64 << 56) - 1)) {
                return;
            }
            session.last_recv = now;
            session.recv_since_report = true;
            session.recv_packets += 1;
            session.recv_bytes += (datagram.len() - if self.cfg.obfs { 17 } else { 0 }) as u64;
            if counter >= session.highest_counter {
                let shift = (counter - session.highest_counter).min(128) as u32;
                if shift >= 128 {
                    session.came = [0; 2];
                } else if shift > 0 {
                    let (lo, hi) = (session.came[0], session.came[1]);
                    session.came = if shift >= 64 {
                        [hi << (shift - 64), 0]
                    } else {
                        [(lo << shift) | (hi >> (64 - shift)), hi << shift]
                    };
                }
                session.came[0] |= 1;
                session.highest_counter = counter;
                session.highest_recv_at = now;
            } else {
                let back = session.highest_counter - counter;
                if back < 128 {
                    session.came[(back / 64) as usize] |= 1u64 << (back % 64);
                }
            }
        }
        self.handle_fields(&decoded.fields, matches!(decoded.frame, Frame::None));
        if decoded.ask_report {
            let report = {
                let s = self.session.as_mut().unwrap();
                let came: Option<[u64; 2]> = None; // bit 21 not announced
                s.probe_since_report = false;
                wire::report_field_came(
                    0,
                    s.highest_counter,
                    s.recv_packets,
                    s.recv_bytes,
                    unix_micros().saturating_sub(now.duration_since(s.highest_recv_at).as_micros() as u64),
                    now.duration_since(s.highest_recv_at).as_micros() as u32,
                    came,
                )
            };
            self.session.as_mut().unwrap().pending_fields.push(report);
        }
        self.handle_frame(decoded.frame).await;
        // Flush queued fields promptly if nothing else is going out.
        if self
            .session
            .as_ref()
            .map(|s| !s.pending_fields.is_empty())
            .unwrap_or(false)
        {
            self.send_frame(&[wire::frame_type::NONE], &[], 0).await;
        }
    }

    fn handle_fields(&mut self, fields: &[Field], frame_was_none: bool) {
        let mut seen_replies: Vec<(u8, u16)> = Vec::new();
        for field in fields {
            match field.kind {
                field_tag::SEEN => {
                    let entries = wire::parse_seen(&field.value);
                    if let Some(s) = &mut self.session {
                        for (tag, version) in entries {
                            for (decl, acked) in s.declarations.iter_mut() {
                                if decl.kind == tag
                                    && decl.value.len() >= 2
                                    && u16::from_be_bytes([decl.value[0], decl.value[1]]) == version
                                {
                                    *acked = true;
                                }
                            }
                        }
                    }
                }
                tag if tag >= 0x10 && field.value.len() >= 2 => {
                    let version = u16::from_be_bytes([field.value[0], field.value[1]]);
                    let is_newer = {
                        let s = self.session.as_mut().unwrap();
                        let known = s.server_decls.get(&tag).copied();
                        let newer = match known {
                            None => true,
                            Some(old) => (version.wrapping_sub(old) as i16) > 0,
                        };
                        if newer {
                            s.server_decls.insert(tag, version);
                            if tag == field_tag::REPORTS_WANTED && field.value.len() >= 6 {
                                let micros = u32::from_be_bytes([
                                    field.value[2],
                                    field.value[3],
                                    field.value[4],
                                    field.value[5],
                                ]);
                                s.report_interval = if micros == 0 {
                                    None
                                } else {
                                    Some(Duration::from_micros(micros as u64))
                                };
                            }
                            if tag == field_tag::REPAIRS && field.value.len() >= 7 {
                                let wanted =
                                    u16::from_be_bytes([field.value[2], field.value[3]]) as usize;
                                s.peer_repairs_wanted = wanted;
                            }
                            if tag == field_tag::SIZES && field.value.len() >= 8 {
                                s.peer_sizes = (
                                    u16::from_be_bytes([field.value[2], field.value[3]]),
                                    u16::from_be_bytes([field.value[4], field.value[5]]),
                                    u16::from_be_bytes([field.value[6], field.value[7]]),
                                );
                            }
                        }
                        newer
                    };
                    if is_newer || frame_was_none {
                        seen_replies.push((tag, version));
                    }
                }
                _ => {}
            }
        }
        if !seen_replies.is_empty() {
            if let Some(s) = &mut self.session {
                s.pending_fields.push(wire::seen_field(&seen_replies));
            }
        }
    }

    async fn handle_frame(&mut self, frame: Frame) {
        match frame {
            Frame::Data { seq, data } => self.deliver_ip_packet(seq, data),
            Frame::Frag {
                message,
                seq,
                offset,
                total,
                data,
            } => {
                let now = Instant::now();
                let complete = {
                    let s = self.session.as_mut().unwrap();
                    s.frags.retain(|_, f| f.expires > now);
                    let state = s.frags.entry(message).or_insert_with(|| FragState {
                        total: total as usize,
                        buf: vec![0u8; total as usize],
                        filled: vec![false; total as usize],
                        seq,
                        expires: now + Duration::from_secs(10),
                    });
                    if state.total == total as usize {
                        let start = offset as usize;
                        let end = (start + data.len()).min(state.total);
                        if start < end {
                            state.buf[start..end].copy_from_slice(&data[..end - start]);
                            for f in &mut state.filled[start..end] {
                                *f = true;
                            }
                        }
                    }
                    if state.filled.iter().all(|f| *f) {
                        Some((state.seq, state.buf.clone()))
                    } else {
                        None
                    }
                };
                if let Some((seq, packet)) = complete {
                    self.session.as_mut().unwrap().frags.remove(&message);
                    self.deliver_ip_packet(seq, packet);
                }
            }
            Frame::Keepalive { body } => {
                if body.first() == Some(&2) {
                    eprintln!(
                        "[aero-tsubasa] server ended the session, will re-handshake on demand"
                    );
                    self.drop_session("server ended the session");
                }
            }
            Frame::Stream { token, data } => {
                // Stream packets bypass tunnel FEC and the DATA seq
                // reorder buffer entirely; token must match the
                // current stream connection.
                let matches = self
                    .stream
                    .as_ref()
                    .map(|s| s.token == token)
                    .unwrap_or(false);
                if matches {
                    self.handle_stream_packet(&data).await;
                }
            }
            Frame::ProbeReq { round, sizes } => {
                for (size, count) in sizes {
                    for _ in 0..count.min(8) {
                        self.send_probe(round, size).await;
                    }
                }
            }
            Frame::FecData {
                generation,
                index,
                inner,
            } => {
                let recovered =
                    self.session
                        .as_mut()
                        .unwrap()
                        .fec
                        .add_source(generation, index, inner.clone());
                if let Some(inner_frame) = wire::decode_frame(&inner) {
                    // Avoid recursion through Box::pin on the common path
                    // by handling DATA/FRAG inline via a small loop.
                    let mut stack = vec![inner_frame];
                    for f in recovered {
                        if let Some(rf) = wire::decode_frame(&f) {
                            stack.push(rf);
                        }
                    }
                    for f in stack {
                        self.handle_inner_frame(f).await;
                    }
                }
            }
            Frame::FecRepair {
                generation,
                k,
                e,
                seed,
                coded,
            } => {
                let recovered = self
                    .session
                    .as_mut()
                    .unwrap()
                    .fec
                    .add_repair(generation, k, e, seed, coded);
                for f in recovered {
                    if let Some(rf) = wire::decode_frame(&f) {
                        self.handle_inner_frame(rf).await;
                    }
                }
            }
            Frame::Nack { entries } => {
                let mut repairs = Vec::new();
                if let Some(s) = &mut self.session {
                    for (generation, have, try_count) in entries {
                        repairs.extend(s.fec_enc.answer_nack(generation, have, try_count));
                    }
                }
                for repair in repairs {
                    let frame = wire::encode_fec_repair_frame(
                        repair.generation,
                        repair.k,
                        repair.e,
                        repair.seed,
                        &repair.coded,
                    );
                    self.send_frame(&frame, &[], 0).await;
                }
            }
            Frame::Probe { .. } => {
                if let Some(s) = &mut self.session {
                    s.probe_since_report = true;
                    s.recv_since_report = true;
                }
            }
            Frame::None | Frame::Unknown { .. } => {}
        }
    }

    /// Frames recovered from FEC generations: DATA/FRAG in practice.
    /// STREAM frames never ride tunnel FEC (they have their own
    /// stripe repair), so there is deliberately no arm for them.
    async fn handle_inner_frame(&mut self, frame: Frame) {
        match frame {
            Frame::Data { .. } | Frame::Frag { .. } => Box::pin(self.handle_frame(frame)).await,
            _ => {}
        }
    }

    fn deliver_ip_packet(&mut self, seq: u32, packet: Vec<u8>) {
        if packet.is_empty() || packet[0] >> 4 != 4 {
            return; // inner tunnel is IPv4
        }
        {
            let s = self.session.as_mut().unwrap();
            if !s.seen_seqs.insert(seq) {
                return; // duplicate (e.g. source plus FEC recovery)
            }
            let max = s.max_seq.get_or_insert(seq);
            if seq > *max {
                *max = seq;
            }
            let floor = max.saturating_sub(8192);
            if s.seen_seqs.len() > 16384 {
                s.seen_seqs.retain(|n| *n >= floor);
            }
        }
        // UDP replies demultiplex to sessions by inner port and are
        // delivered immediately; a marker keeps the seq order for
        // the TCP packets behind them.
        let mut held = Some(packet);
        if let Some((src, dst_port, payload)) = parse_udp_packet(held.as_ref().unwrap()) {
            if let Some(sess) = self
                .udp_sessions
                .values_mut()
                .find(|sess| sess.local_port == dst_port)
            {
                sess.last_active = Instant::now();
                let _ = sess.to_app.try_send((src, payload));
                held = None;
            }
        }
        let late = {
            let s = self.session.as_mut().unwrap();
            match s.reorder_next {
                None => {
                    s.reorder_next = Some(seq);
                    false
                }
                Some(next) => (seq.wrapping_sub(next) as i32) < 0,
            }
        };
        if late {
            // Gap already skipped past this seq; hand it to the
            // stack directly (TCP still wants the bytes).
            if let Some(packet) = held {
                if self.device.rx.len() < 4096 {
                    self.device.rx.push_back(packet);
                }
            }
            return;
        }
        {
            let s = self.session.as_mut().unwrap();
            s.reorder_buf.insert(seq, held);
            if s.reorder_buf.len() > REORDER_MAX_BUFFERED {
                // Buffer bound: skip the gap rather than grow.
                if let Some((&smallest, _)) = s.reorder_buf.iter().next() {
                    s.reorder_next = Some(smallest);
                }
            }
        }
        self.drain_reorder();
    }

    /// Hand buffered packets to the stack in DATA seq order while
    /// the sequence is contiguous.
    fn drain_reorder(&mut self) {
        loop {
            let packet = {
                let s = self.session.as_mut().unwrap();
                let Some(next) = s.reorder_next else { return };
                match s.reorder_buf.remove(&next) {
                    Some(held) => {
                        s.reorder_next = Some(next.wrapping_add(1));
                        held
                    }
                    None => {
                        if s.reorder_buf.is_empty() {
                            if let Some(since) = s.reorder_gap_since.take() {
                                let fill_ms = since.elapsed().as_secs_f64() * 1000.0;
                                s.gap_fill_ewma_ms =
                                    s.gap_fill_ewma_ms * 0.8 + fill_ms * 0.2;
                                s.reorder_deadline = Duration::from_millis(
                                    (s.gap_fill_ewma_ms * 2.0).clamp(60.0, 250.0) as u64,
                                );
                            }
                        } else if s.reorder_gap_since.is_none() {
                            s.reorder_gap_since = Some(Instant::now());
                        }
                        return;
                    }
                }
            };
            if let Some(packet) = packet {
                if self.device.rx.len() < 4096 {
                    self.device.rx.push_back(packet);
                }
            }
        }
    }

    /// Skip a reorder gap that outlived the deadline (loss the FEC
    /// layer could not repair): delivery resumes at the oldest
    /// buffered packet and TCP retransmission fills the hole.
    fn flush_reorder_gap(&mut self) {
        let skip_to = {
            let s = match self.session.as_mut() {
                Some(s) => s,
                None => return,
            };
            match s.reorder_gap_since {
                Some(since) if since.elapsed() >= s.reorder_deadline => {
                    s.reorder_gap_since = None;
                    s.reorder_buf.iter().next().map(|(&seq, _)| seq)
                }
                _ => None,
            }
        };
        if let Some(seq) = skip_to {
            if let Some(s) = self.session.as_mut() {
                s.reorder_next = Some(seq);
            }
            self.drain_reorder();
        }
    }

    fn overhead(&self) -> usize {
        // Data packet 28 (section 4) + obfuscation 17 (section 7).
        28 + if self.cfg.obfs { 17 } else { 0 }
    }

    fn max_wire(&self) -> usize {
        match self.session.as_ref().map(|s| s.peer_sizes.2) {
            Some(largest) if largest > 0 => (largest as usize).min(MAX_WIRE),
            _ => MAX_WIRE,
        }
    }

    /// Send one frame, attaching queued fields and any explicitly
    /// given fields when they fit, padding the frame region to
    /// `pad_frame_to` when asked (PROBE sizes, size-range avoidance).
    async fn send_frame(&mut self, frame: &[u8], extra_fields: &[Field], pad_frame_to: usize) {
        if self.session.is_none() {
            return;
        }
        let max_wire = self.max_wire();
        let overhead = self.overhead();
        let mut fields: Vec<Field> = extra_fields.to_vec();
        let lost_range = self.session.as_ref().map(|s| s.peer_sizes);
        let in_lost = |len: usize| match lost_range {
            Some((low, high, _)) if low > 0 && high >= low => {
                len >= low as usize && len <= high as usize
            }
            _ => false,
        };
        {
            let s = self.session.as_mut().unwrap();
            // Attach pending fields if the packet stays within limits
            // and out of the peer's lost-size range.
            let base = frame.len().max(pad_frame_to) + overhead;
            let pending_len: usize = s
                .pending_fields
                .iter()
                .map(|f| 2 + f.value.len())
                .sum::<usize>()
                + if s.pending_fields.is_empty() { 0 } else { 2 };
            let extra_len: usize = fields.iter().map(|f| 2 + f.value.len()).sum::<usize>()
                + if fields.is_empty() { 0 } else { 2 };
            if !s.pending_fields.is_empty()
                && base + pending_len + extra_len <= max_wire
                && !in_lost(base + pending_len + extra_len)
            {
                fields.extend(s.pending_fields.drain(..));
            }
        }
        let plaintext = wire::encode_packet_plaintext(frame, pad_frame_to, &fields);
        let datagram = {
            let s = self.session.as_mut().unwrap();
            let counter = s.counter;
            s.counter += 1;
            s.last_send = Instant::now();
            wire::seal_data_packet(&s.key_c2s, s.session_id, counter, &plaintext)
        };
        let wrapped = self.wrap(&datagram);
        if let Some(s) = &self.session {
            s.udp.send_to(&wrapped, self.server_addr).await;
        }
    }

    fn in_lost_range(&self, wire_len: usize) -> bool {
        match self.session.as_ref().map(|s| s.peer_sizes) {
            Some((low, high, _)) if low > 0 && high >= low => {
                wire_len >= low as usize && wire_len <= high as usize
            }
            _ => false,
        }
    }

    async fn send_probe(&mut self, round: u32, size: u16) {
        // PROBE frames are padded so the UDP payload is `size` bytes.
        let frame = wire::encode_probe_frame(round, size);
        let overhead = self.overhead();
        if (size as usize) < frame.len() + overhead {
            return;
        }
        let pad_to = size as usize - overhead;
        self.send_frame(&frame, &[], pad_to).await;
    }

    /// Send one application frame (DATA/FRAG), wrapping it in a FEC
    /// generation when the peer declared it wants repairs (5.5).
    async fn send_app_frame(&mut self, frame: Vec<u8>, pad_to: usize) {
        let wanted = self
            .session
            .as_ref()
            .map(|s| s.peer_repairs_wanted)
            .unwrap_or(0);
        if wanted == 0 {
            self.send_frame(&frame, &[], pad_to).await;
            return;
        }
        let (generation, index, repairs) = {
            let s = self.session.as_mut().unwrap();
            if !s.fec_enc.has_open() {
                s.fec_open_since = Some(Instant::now());
            }
            s.fec_enc.push(frame.clone(), wanted)
        };
        let wrapped = wire::encode_fec_data_frame(generation, index, &frame);
        self.send_frame(&wrapped, &[], pad_to).await;
        if !repairs.is_empty() {
            if let Some(s) = &mut self.session {
                s.fec_open_since = None;
            }
            for repair in repairs {
                let frame = wire::encode_fec_repair_frame(
                    repair.generation,
                    repair.k,
                    repair.e,
                    repair.seed,
                    &repair.coded,
                );
                self.send_frame(&frame, &[], 0).await;
            }
        }
    }

    async fn send_ip_packet(&mut self, packet: &[u8]) {
        if self.session.is_none() {
            if self.queued_packets.len() < 256 {
                self.queued_packets.push_back(packet.to_vec());
            }
            return;
        }
        let max_wire = self.max_wire();
        let overhead = self.overhead();
        let seq = {
            let s = self.session.as_mut().unwrap();
            let seq = s.seq;
            s.seq = s.seq.wrapping_add(1);
            seq
        };
        let data_frame_len = 7 + packet.len();
        let wire_len = data_frame_len + overhead;
        if wire_len <= max_wire && !self.in_lost_range(wire_len) {
            let frame = wire::encode_data_frame(seq, packet);
            self.send_app_frame(frame, 0).await;
            return;
        }
        if wire_len <= max_wire && self.in_lost_range(wire_len) {
            // Pad above the lost range when there is room.
            let (low, high, _) = self.session.as_ref().unwrap().peer_sizes;
            let target = high as usize + 1;
            if target <= max_wire {
                let frame = wire::encode_data_frame(seq, packet);
                self.send_app_frame(frame, target - overhead).await;
                return;
            }
            let _ = low;
        }
        // Fragment (section 5.1 FRAG).
        let message = {
            let s = self.session.as_mut().unwrap();
            let m = s.message;
            s.message = s.message.wrapping_add(1);
            m
        };
        let mut offset = 0usize;
        while offset < packet.len() {
            let room = max_wire.saturating_sub(overhead + 13);
            if room == 0 {
                return;
            }
            let mut chunk = room.min(packet.len() - offset);
            // Keep the datagram out of the lost-size range by
            // shortening this fragment when padding cannot help.
            let mut wire_len = 13 + chunk + overhead;
            if self.in_lost_range(wire_len) {
                let (low, high, _) = self.session.as_ref().unwrap().peer_sizes;
                if (high as usize) + 1 <= max_wire && offset + chunk >= packet.len() {
                    let frame = wire::encode_frag_frame(
                        message,
                        seq,
                        offset as u16,
                        packet.len() as u16,
                        &packet[offset..offset + chunk],
                    );
                    self.send_app_frame(frame, high as usize + 1 - overhead)
                        .await;
                    return;
                }
                let shrink = wire_len - (low as usize) + 1;
                if shrink < chunk {
                    chunk -= shrink;
                    wire_len = 13 + chunk + overhead;
                }
                let _ = wire_len;
            }
            let frame = wire::encode_frag_frame(
                message,
                seq,
                offset as u16,
                packet.len() as u16,
                &packet[offset..offset + chunk],
            );
            self.send_app_frame(frame, 0).await;
            offset += chunk;
        }
    }

    // ---------------------------------------------------- stream layer

    /// Own-part budget for one stream packet: wire limit minus
    /// tunnel STREAM header (7) minus session sealing overhead.
    fn stream_budget(&self) -> usize {
        self.max_wire()
            .saturating_sub(self.overhead() + 7)
            .max(256)
    }

    fn stream_caps(&self) -> PathCaps {
        PathCaps {
            reads312: false,
            max_packet: self.stream_budget(),
            overhead: self.overhead() + 7,
            passes: 0,
            drops: 0,
            scarce: false,
            tail_repair: true,
        }
    }

    /// Drive the stream layer: timers, actions, app writes, packet
    /// sending (data, repairs, reports). No-op without a negotiated
    /// stream session (off mode never creates one).
    async fn service_stream(&mut self) {
        // Reap dropped Pending conns even without a stream session.
        let dropped_pending: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.dropped && matches!(c.backend, Backend::Pending))
            .map(|(id, _)| *id)
            .collect();
        for id in dropped_pending {
            self.conns.remove(&id);
        }
        if self.stream.is_none() || self.session.is_none() {
            return;
        }
        // Stream-open timeout: OPEN neither acked nor answered for
        // 8s. Auto falls back (nothing sent yet by construction of
        // the fallback check); require fails. Once data was sent,
        // PTO probes and the session-death timer govern.
        let open_timed_out: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| match &c.backend {
                Backend::Stream {
                    established,
                    sent_data,
                    opened_at,
                    ..
                } => {
                    !established
                        && *sent_data == 0
                        && opened_at.elapsed() > Duration::from_secs(8)
                }
                _ => false,
            })
            .map(|(id, _)| *id)
            .collect();
        for id in open_timed_out {
            if !self.fallback_to_ip(id, "stream open timed out") {
                self.fail_conn(id, "tsubasa stream open timed out");
            }
        }
        if self.stream.is_none() {
            return;
        }
        let now_ms = self.now_ms();
        let view = {
            let stream = self.stream.as_ref().unwrap();
            PathView {
                srtt_ms: stream.srtt_ms as u64,
                rttvar_ms: stream.rttvar_ms as u64,
                cwnd_bytes: STREAM_INFLIGHT_CAP as u64,
                max_packet: self.stream_budget(),
                unsettled: stream.sent.len() as u64,
                reports_queue: false,
            }
        };
        self.stream.as_mut().unwrap().conn.tick(now_ms, view);
        self.drain_stream_actions();
        if self.stream.is_none() {
            return;
        }
        self.feed_stream_writes();
        self.flush_stream_pending();
        // Quiet-close the open stripe once sending pauses, so tail
        // repair supply can start (upstream stripeQuiet = 2ms).
        let quiet_due = {
            let stream = self.stream.as_ref().unwrap();
            stream.sender.open_first().is_some()
                && !stream.conn.has_unsent()
                && stream
                    .last_member_at
                    .map(|t| t.elapsed() >= Duration::from_millis(2))
                    .unwrap_or(false)
        };
        if quiet_due {
            let caps = self.stream_caps();
            let stream = self.stream.as_mut().unwrap();
            let loss = stream.loss.share();
            stream
                .sender
                .quiet_close_all(now_ms, &caps, loss, false, true);
        }
        // Send loop: repairs and data interleaved, report piggyback
        // when due, report-only when nothing else goes out.
        let mut data_sent = 0usize;
        let mut repairs_sent = 0usize;
        for _ in 0..256 {
            if self.stream.is_none() || self.session.is_none() {
                break;
            }
            // Scheduled report repeats (whole-stripe news is told
            // REPORT_REPEAT times against loss).
            let repeat_due = self
                .stream
                .as_ref()
                .and_then(|s| s.next_report_repeat)
                .map(|at| Instant::now() >= at)
                .unwrap_or(false);
            if repeat_due {
                self.send_stream_report_only().await;
                continue;
            }
            if self.stream.as_ref().unwrap().probe_pending {
                let caps = self.stream_caps();
                let stream = self.stream.as_mut().unwrap();
                stream.probe_pending = false;
                let loss = stream.loss.clone();
                let ctx = crate::stream_stripe::SupplyCtx {
                    loss: &loss,
                    spells_share: 0.0,
                    lost_again: 0.0,
                    haste_worst: 0.0,
                    loss_below: None,
                };
                stream
                    .sender
                    .probe(now_ms, &caps, loss.share(), &ctx);
            }
            let inflight = self.stream.as_ref().unwrap().inflight_bytes;
            let has_unsent = self.stream.as_ref().unwrap().conn.has_unsent();
            // Repair first (upstream order), but interleave with
            // data so ahead-supply cannot starve new data.
            // Repairs are exempt from the inflight cap: they are
            // what unblocks acks when data is capped.
            let want_repair =
                repairs_sent <= data_sent || !has_unsent || inflight >= STREAM_INFLIGHT_CAP;
            if want_repair {
                let caps = self.stream_caps();
                let repair = {
                    let stream = self.stream.as_mut().unwrap();
                    let loss = stream.loss.clone();
                    let ctx = crate::stream_stripe::SupplyCtx {
                        loss: &loss,
                        spells_share: 0.0,
                        lost_again: 0.0,
                        haste_worst: 0.0,
                        loss_below: None,
                    };
                    match stream.sender.owing(None, &ctx, &caps, 0) {
                        Some(first) => {
                            let carrier = stream.next_pn;
                            stream.sender.next_repair(first, Some(carrier))
                        }
                        None => None,
                    }
                };
                if let Some(repair) = repair {
                    self.send_stream_repair(repair).await;
                    repairs_sent += 1;
                    continue;
                }
            }
            if has_unsent && inflight < STREAM_INFLIGHT_CAP {
                if self.send_stream_data_packet().await {
                    data_sent += 1;
                    continue;
                }
            }
            if self.stream.as_ref().unwrap().report_pending {
                self.send_stream_report_only().await;
                continue;
            }
            break;
        }
        self.drain_stream_actions();
        self.flush_stream_pending();
    }

    /// Drain StreamConn actions into app channels / fallback logic.
    fn drain_stream_actions(&mut self) {
        loop {
            let Some(action) = self
                .stream
                .as_mut()
                .and_then(|s| s.conn.poll_action())
            else {
                return;
            };
            match action {
                StreamAction::Deliver { id, data } => {
                    let len = data.len();
                    let conn_id = self
                        .conns
                        .iter()
                        .find(|(_, c)| c.stream_id() == Some(id))
                        .map(|(cid, _)| *cid);
                    let Some(conn_id) = conn_id else {
                        // App went away; confirm so the window moves.
                        if let Some(stream) = &mut self.stream {
                            stream.conn.app_read(id, len);
                        }
                        continue;
                    };
                    let conn = self.conns.get_mut(&conn_id).unwrap();
                    if let Backend::Stream {
                        established,
                        received_data,
                        ..
                    } = &mut conn.backend
                    {
                        *established = true;
                        *received_data = true;
                    }
                    if conn.pending_out.is_some() {
                        // Earlier Deliver still held: append, confirm
                        // both when the app takes the buffer.
                        conn.pending_out.as_mut().unwrap().extend_from_slice(&data);
                        conn.pending_deliver_len += len;
                        continue;
                    }
                    match conn.to_app.as_ref().map(|tx| tx.try_send(Ok(data))) {
                        Some(Ok(())) => {
                            if let Some(stream) = &mut self.stream {
                                stream.conn.app_read(id, len);
                            }
                        }
                        Some(Err(mpsc::error::TrySendError::Full(Ok(data)))) => {
                            let conn = self.conns.get_mut(&conn_id).unwrap();
                            conn.pending_out = Some(data);
                            conn.pending_deliver_len = len;
                        }
                        Some(Err(mpsc::error::TrySendError::Full(Err(_)))) => unreachable!(),
                        _ => {
                            let conn = self.conns.get_mut(&conn_id).unwrap();
                            conn.to_app = None;
                            if let Some(stream) = &mut self.stream {
                                stream.conn.app_read(id, len);
                            }
                        }
                    }
                }
                StreamAction::Eof { id } => {
                    if std::env::var_os("AERO_STREAM_DEBUG").is_some() {
                        eprintln!("[stream-debug] eof {id}");
                    }
                    if let Some(conn) = self
                        .conns
                        .values_mut()
                        .find(|c| c.stream_id() == Some(id))
                    {
                        if let Backend::Stream {
                            established,
                            received_data,
                            ..
                        } = &mut conn.backend
                        {
                            *established = true;
                            *received_data = true;
                        }
                        if conn.pending_out.is_none() {
                            conn.to_app = None;
                        } else {
                            conn.pending_eof = true;
                        }
                    }
                }
                StreamAction::Failed { id, code } => {
                    if std::env::var_os("AERO_STREAM_DEBUG").is_some() {
                        eprintln!("[stream-debug] failed {id} {code:?}");
                    }
                    let conn_id = self
                        .conns
                        .iter()
                        .find(|(_, c)| c.stream_id() == Some(id))
                        .map(|(cid, _)| *cid);
                    if let Some(conn_id) = conn_id {
                        let reason = match code {
                            Some(code) => format!("stream reset by peer (code {code})"),
                            None => "stream connection closed".to_string(),
                        };
                        if !self.fallback_to_ip(conn_id, &reason) {
                            self.fail_conn(
                                conn_id,
                                &format!("tsubasa dial failed: {reason}"),
                            );
                        }
                    }
                }
                StreamAction::ReportDue => {
                    if let Some(stream) = &mut self.stream {
                        stream.report_pending = true;
                    }
                }
                StreamAction::ProbeDue => {
                    if let Some(stream) = &mut self.stream {
                        stream.probe_pending = true;
                    }
                }
                StreamAction::Closed { ended_there } => {
                    self.drop_session(if ended_there {
                        "peer ended the stream connection"
                    } else {
                        "stream connection closed"
                    });
                    return;
                }
                StreamAction::Accepted { .. } => {
                    // Client mode never accepts; StreamConn resets
                    // peer-opened streams itself.
                }
            }
        }
    }

    /// Retry held Deliver buffers (and trailing EOF) for stream
    /// conns whose app channel was full.
    fn flush_stream_pending(&mut self) {
        let ids: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.stream_id().is_some() && c.pending_out.is_some())
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let conn = self.conns.get_mut(&id).unwrap();
            let Some(pending) = conn.pending_out.take() else {
                continue;
            };
            let stream_id = conn.stream_id().unwrap();
            let deliver_len = conn.pending_deliver_len;
            match conn.to_app.as_ref().map(|tx| tx.try_send(Ok(pending))) {
                Some(Ok(())) => {
                    conn.pending_deliver_len = 0;
                    if conn.pending_eof {
                        conn.pending_eof = false;
                        conn.to_app = None;
                    }
                    if let Some(stream) = &mut self.stream {
                        stream.conn.app_read(stream_id, deliver_len);
                    }
                }
                Some(Err(mpsc::error::TrySendError::Full(Ok(pending)))) => {
                    conn.pending_out = Some(pending);
                }
                Some(Err(mpsc::error::TrySendError::Full(Err(_)))) => unreachable!(),
                _ => {
                    conn.to_app = None;
                    conn.pending_deliver_len = 0;
                    if let Some(stream) = &mut self.stream {
                        stream.conn.app_read(stream_id, deliver_len);
                    }
                }
            }
        }
    }

    /// Move app bytes from Conn inboxes into the stream state
    /// machine (bounded by its send-room share), queue FIN on
    /// half-close, RESET on drop.
    fn feed_stream_writes(&mut self) {
        let ids: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.stream_id().is_some())
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let (stream_id, dropped) = {
                let conn = self.conns.get(&id).unwrap();
                (conn.stream_id().unwrap(), conn.dropped)
            };
            if dropped {
                if let Some(stream) = &mut self.stream {
                    stream
                        .conn
                        .reset(stream_id, crate::stream_conn::RESET_ENDED);
                }
                self.conns.remove(&id);
                continue;
            }
            loop {
                let chunk = {
                    let conn = self.conns.get(&id).unwrap();
                    conn.inbox.front().cloned()
                };
                let Some(chunk) = chunk else { break };
                let written = self
                    .stream
                    .as_mut()
                    .unwrap()
                    .conn
                    .write(stream_id, &chunk);
                match written {
                    Ok(0) => break,
                    Ok(n) => {
                        let conn = self.conns.get_mut(&id).unwrap();
                        if let Backend::Stream {
                            sent_data,
                            shadow,
                            shadow_complete,
                            ..
                        } = &mut conn.backend
                        {
                            if *sent_data == 0 && *shadow_complete {
                                if shadow.len() + n > WRITE_CAP {
                                    shadow.clear();
                                    *shadow_complete = false;
                                } else {
                                    shadow.extend(&chunk[..n]);
                                }
                            }
                        }
                        conn.flow.buffered.fetch_sub(n, Ordering::Relaxed);
                        if n == chunk.len() {
                            conn.inbox.pop_front();
                        } else if let Some(front) = conn.inbox.front_mut() {
                            front.drain(..n);
                        }
                        if conn.flow.buffered.load(Ordering::Relaxed) <= WRITE_CAP {
                            if let Some(waker) = conn.flow.waker.lock().unwrap().take() {
                                waker.wake();
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let conn = self.conns.get_mut(&id).unwrap();
            if conn.close_write && conn.inbox.is_empty() {
                if let Backend::Stream { fin_queued, .. } = &mut conn.backend {
                    if !*fin_queued {
                        *fin_queued = true;
                        if let Some(stream) = &mut self.stream {
                            stream.conn.close_write(stream_id);
                        }
                    }
                }
            }
        }
    }

    /// Poll one data/control packet from StreamConn and send it,
    /// piggybacking a due TALLY report. False when nothing sendable.
    async fn send_stream_data_packet(&mut self) -> bool {
        let report = if self.stream.as_ref().unwrap().report_pending {
            self.build_tally_frame()
        } else {
            None
        };
        let report_len = report
            .as_ref()
            .map(|f| {
                let mut buf = Vec::new();
                let _ = stream_wire::encode_frame(f, &mut buf);
                buf.len() + 2
            })
            .unwrap_or(0);
        let budget = self.stream_budget().saturating_sub(report_len);
        let now_ms = self.now_ms();
        let Some(out) = self
            .stream
            .as_mut()
            .unwrap()
            .conn
            .poll_packet(budget, now_ms)
        else {
            return false;
        };
        // Ledger: application bytes in this packet have left the
        // client once we hand it to send_frame; auto fallback is
        // over for those streams from here on.
        for sent in &out.sent {
            if sent.kind == SentKind::Stream && sent.len > 0 {
                if let Some(conn) = self
                    .conns
                    .values_mut()
                    .find(|c| c.stream_id() == Some(sent.id))
                {
                    if let Backend::Stream {
                        sent_data, shadow, ..
                    } = &mut conn.backend
                    {
                        *sent_data += sent.len;
                        shadow.clear();
                    }
                }
            }
        }
        let frames: Vec<stream_wire::Frame> =
            out.frames.iter().map(convert_conn_frame).collect();
        self.send_stream_own(frames, out.sent, report).await;
        true
    }

    async fn send_stream_repair(&mut self, repair: RepairSymbol) {
        if std::env::var_os("AERO_STREAM_DEBUG").is_some() {
            eprintln!(
                "[stream-debug] repair first={} span={} k={} coded={}",
                repair.first,
                repair.span,
                repair.k,
                repair.coded.len()
            );
        }
        let report = if self.stream.as_ref().unwrap().report_pending {
            self.build_tally_frame()
        } else {
            None
        };
        let frame = stream_wire::Frame::Repair {
            first: repair.first,
            span: repair.span,
            k: repair.k as u64,
            seed: repair.seed,
            coded: repair.coded,
            brief: repair.brief,
            uncut: repair.uncut,
        };
        self.send_stream_own(vec![frame], Vec::new(), report).await;
    }

    /// Send one own stream packet: assign stripe membership, encode,
    /// register with the stripe sender, seal into a bare STREAM
    /// tunnel frame (never tunnel FEC, never DATA seq reorder).
    async fn send_stream_own(
        &mut self,
        mut frames: Vec<stream_wire::Frame>,
        sent: Vec<SentFrame>,
        report: Option<stream_wire::Frame>,
    ) {
        let now_ms = self.now_ms();
        let caps = self.stream_caps();
        let (token, packet) = {
            let stream = self.stream.as_mut().unwrap();
            let pn = stream.next_pn;
            let kinds: Vec<crate::stream_stripe::FrameKind> = frames
                .iter()
                .map(|f| match f {
                    stream_wire::Frame::Ping => crate::stream_stripe::FrameKind::Ping,
                    stream_wire::Frame::Repair { .. } => {
                        crate::stream_stripe::FrameKind::Repair
                    }
                    stream_wire::Frame::Datagram { .. } => {
                        crate::stream_stripe::FrameKind::Datagram
                    }
                    _ => crate::stream_stripe::FrameKind::Other,
                })
                .collect();
            let (is_member, must) = crate::stream_stripe::member_of_kinds(&kinds);
            let assignment = if is_member {
                Some(stream.sender.assignment(
                    pn,
                    false,
                    false,
                    0,
                    now_ms,
                    &caps,
                    stream.loss.share(),
                    false,
                ))
            } else {
                None
            };
            if let Some(assignment) = assignment {
                frames.push(stream_wire::Frame::Member {
                    index: assignment.index as u64,
                    off: pn - assignment.first,
                    brief: false,
                });
            }
            let watermark = stream.sender.watermark(pn);
            let below = pn.saturating_sub(watermark);
            let report_frames: Vec<stream_wire::Frame> =
                report.iter().cloned().collect();
            let packet = match stream_wire::encode_packet(
                &report_frames,
                Some((pn, below, &frames)),
            ) {
                Ok(packet) => packet,
                Err(e) => {
                    eprintln!("[aero-tsubasa] stream packet encode failed: {e}");
                    return;
                }
            };
            if is_member {
                let own = stream_wire::own_part(&packet).to_vec();
                stream.sender.add(
                    pn,
                    own,
                    packet.len(),
                    must,
                    false,
                    false,
                    false,
                    false,
                    0,
                    now_ms,
                );
                stream.last_member_at = Some(Instant::now());
            }
            stream.inflight_bytes += packet.len();
            stream.sent.insert(
                pn,
                SentPacket {
                    frames: sent,
                    bytes: packet.len(),
                    at: Instant::now(),
                },
            );
            stream.next_pn += 1;
            (stream.token, packet)
        };
        if packet.len() + 7 + self.overhead() > self.max_wire() {
            eprintln!(
                "[aero-tsubasa] stream packet {}B exceeds wire budget {}B",
                packet.len() + 7 + self.overhead(),
                self.max_wire()
            );
        }
        let frame = wire::encode_stream_frame(token, &packet);
        let pad_to = self.stream_pad_to(frame.len());
        self.send_frame(&frame, &[], pad_to).await;
        if report.is_some() {
            self.after_report_sent();
        }
    }

    /// Padding to keep a STREAM frame out of the peer's lost-size
    /// range, mirroring send_ip_packet.
    fn stream_pad_to(&self, frame_len: usize) -> usize {
        let overhead = self.overhead();
        let wire_len = frame_len + overhead;
        if self.in_lost_range(wire_len) {
            if let Some(s) = &self.session {
                let (_, high, _) = s.peer_sizes;
                let target = high as usize + 1;
                if target <= self.max_wire() && target > overhead {
                    return target - overhead;
                }
            }
        }
        0
    }

    fn after_report_sent(&mut self) {
        if let Some(stream) = &mut self.stream {
            stream.report_pending = false;
            stream.conn.report_sent();
            if stream.receiver.tell_whole > 0 {
                stream.receiver.tell_whole = 0;
                stream.report_repeats_left = crate::stream_stripe::REPORT_REPEAT - 1;
                stream.next_report_repeat =
                    Some(Instant::now() + Duration::from_millis(20));
            }
        }
    }

    async fn send_stream_report_only(&mut self) {
        let Some(tally) = self.build_tally_frame() else {
            if let Some(stream) = &mut self.stream {
                stream.report_pending = false;
                stream.next_report_repeat = None;
                stream.report_repeats_left = 0;
                stream.conn.report_sent();
            }
            return;
        };
        let token = self.stream.as_ref().unwrap().token;
        let packet = match stream_wire::encode_packet(&[tally], None) {
            Ok(packet) => packet,
            Err(e) => {
                eprintln!("[aero-tsubasa] stream report encode failed: {e}");
                return;
            }
        };
        let frame = wire::encode_stream_frame(token, &packet);
        let pad_to = self.stream_pad_to(frame.len());
        self.send_frame(&frame, &[], pad_to).await;
        // Repeat bookkeeping: a scheduled repeat consumes one slot;
        // a fresh ReportDue report may schedule repeats via
        // after_report_sent.
        let was_repeat = self
            .stream
            .as_ref()
            .map(|s| s.next_report_repeat.is_some())
            .unwrap_or(false);
        if was_repeat {
            if let Some(stream) = &mut self.stream {
                if stream.report_repeats_left > 0 {
                    stream.report_repeats_left -= 1;
                    stream.next_report_repeat = if stream.report_repeats_left > 0 {
                        Some(Instant::now() + Duration::from_millis(20))
                    } else {
                        None
                    };
                } else {
                    stream.next_report_repeat = None;
                }
                stream.report_pending = false;
                stream.conn.report_sent();
            }
        } else {
            self.after_report_sent();
        }
    }

    /// Build the TALLY report frame for what we hold of the peer's
    /// packets. None before the first peer packet arrives.
    fn build_tally_frame(&mut self) -> Option<stream_wire::Frame> {
        let stream = self.stream.as_mut()?;
        let top = stream.receiver.top();
        if top == 0 {
            return None;
        }
        let next = stream.receiver.next_missing();
        let now = Instant::now();
        if next <= top {
            let since = *stream.gap_since.get_or_insert(now);
            if since.elapsed() > Duration::from_millis(250) {
                // Gap outlived reordering: declare settled past it
                // so the sender supplies repair; a rebuilt packet
                // below settled is still dispatched (dedup by pn
                // in the receiver store).
                stream.recv_settled = stream.recv_settled.max(top + 1);
            }
        } else {
            stream.gap_since = None;
        }
        stream.recv_settled = stream.recv_settled.max(next).min(top + 1);
        let settled = stream.recv_settled;
        if std::env::var_os("AERO_STREAM_DEBUG").is_some() {
            eprintln!(
                "[stream-debug] report top={top} next={next} settled={settled} sets={:?}",
                stream
                    .receiver
                    .sets()
                    .iter()
                    .map(|set| (set.first, set.whole, set.got, set.k, set.repairs.len()))
                    .collect::<Vec<_>>()
            );
        }
        let (held, more) = stream.receiver.held_report(32);
        Some(stream_wire::Frame::Tally(stream_wire::Tally {
            largest: top,
            settled,
            next,
            more,
            stripes: held
                .into_iter()
                .map(|h| stream_wire::HeldStripe {
                    first: h.first,
                    whole: h.whole,
                    packets: h.packets as u64,
                    repairs: h.repairs as u64,
                })
                .collect(),
        }))
    }

    /// One inbound stream packet (token already matched).
    async fn handle_stream_packet(&mut self, data: &[u8]) {
        let packet = match stream_wire::parse_packet(data) {
            Ok(packet) => packet,
            Err(_) => return,
        };
        let mut tally = None;
        let mut gone = false;
        for frame in &packet.frames {
            match frame {
                stream_wire::Frame::Tally(t) => tally = Some(t.clone()),
                stream_wire::Frame::Gone => gone = true,
                _ => {}
            }
        }
        if gone {
            self.drop_session("peer sent GONE");
            return;
        }
        if let Some(tally) = tally {
            self.on_stream_tally(&tally);
            if self.stream.is_none() {
                return;
            }
        }
        if packet.pn == 0 {
            return; // report-only packet
        }
        if packet.below > packet.pn {
            return;
        }
        let now_ms = self.now_ms();
        let eliciting = packet.frames.iter().any(|f| {
            !matches!(
                f,
                stream_wire::Frame::Member { .. } | stream_wire::Frame::Tally(_)
            )
        });
        let mut rebuilt_packets: Vec<Vec<u8>> = Vec::new();
        let duplicate = {
            let stream = self.stream.as_mut().unwrap();
            stream
                .receiver
                .advance_watermark(packet.pn - packet.below);
            let duplicate = match stream_wire::member_of(packet.pn, &packet.frames) {
                Some((first, index, brief)) => {
                    let outcome = stream.receiver.on_member(
                        packet.pn,
                        data.to_vec(),
                        first,
                        index as usize,
                        brief,
                        0,
                        false,
                        false,
                    );
                    // A member arrival can complete a rebuild just
                    // as a repair arrival can; both outcomes carry
                    // rebuilt packets that must be dispatched.
                    rebuilt_packets.extend(
                        outcome.rebuilt.into_iter().filter(|b| !b.is_empty()),
                    );
                    outcome.duplicate
                }
                None => !stream.receiver.on_plain(packet.pn),
            };
            if !duplicate {
                // Repair frames are processed whether or not the
                // carrier packet is itself a stripe member
                // (repair-only packets carry no MEMBER).
                for frame in &packet.frames {
                    if let stream_wire::Frame::Repair {
                        first,
                        span,
                        k,
                        seed,
                        coded,
                        brief,
                        uncut,
                    } = frame
                    {
                        let repair = RepairSymbol {
                            first: *first,
                            span: *span,
                            k: *k as usize,
                            seed: *seed,
                            coded: coded.clone(),
                            brief: *brief,
                            uncut: *uncut,
                            r: 0,
                        };
                        let outcome = stream.receiver.on_repair(&repair);
                        rebuilt_packets.extend(
                            outcome.rebuilt.into_iter().filter(|b| !b.is_empty()),
                        );
                    }
                }
            }
            duplicate
        };
        if !duplicate {
            self.dispatch_stream_frames(&packet.frames, now_ms);
            for rebuilt in rebuilt_packets {
                if std::env::var_os("AERO_STREAM_DEBUG").is_some() {
                    eprintln!(
                        "[stream-debug] rebuilt {}B parse={:?}",
                        rebuilt.len(),
                        stream_wire::parse_packet(&rebuilt)
                            .map(|p| (p.pn, p.frames.len()))
                    );
                }
                if let Ok(rebuilt_packet) = stream_wire::parse_packet(&rebuilt) {
                    if let Some(stream) = &mut self.stream {
                        stream.receiver.note_rebuilt(rebuilt_packet.pn);
                    }
                    // Rebuilt packets do not count as arrivals for
                    // report eliciting (upstream onRebuilt).
                    self.dispatch_stream_frames(&rebuilt_packet.frames, now_ms);
                }
            }
        }
        if let Some(stream) = &mut self.stream {
            let late = eliciting && packet.pn < stream.recv_settled;
            stream.conn.on_packet_meta(eliciting, false, late, now_ms);
            if stream.receiver.ack_now {
                stream.receiver.ack_now = false;
                stream.report_pending = true;
            }
        }
    }

    fn dispatch_stream_frames(&mut self, frames: &[stream_wire::Frame], now_ms: u64) {
        let converted: Vec<StreamFrame> = frames
            .iter()
            .filter_map(|f| match f {
                stream_wire::Frame::Open { id, addr } => Some(StreamFrame::Open {
                    id: *id,
                    addr: addr.clone(),
                }),
                stream_wire::Frame::Stream { id, off, fin, data } => {
                    Some(StreamFrame::Stream {
                        id: *id,
                        off: *off,
                        fin: *fin,
                        data: data.clone(),
                    })
                }
                stream_wire::Frame::MaxData { id, max } => {
                    Some(StreamFrame::MaxData { id: *id, max: *max })
                }
                stream_wire::Frame::Windows { stream, conn } => {
                    Some(StreamFrame::Windows {
                        stream: *stream,
                        conn: *conn,
                    })
                }
                stream_wire::Frame::Reset { id, code } => Some(StreamFrame::Reset {
                    id: *id,
                    code: *code,
                }),
                stream_wire::Frame::Ping => Some(StreamFrame::Ping),
                stream_wire::Frame::AckFreq { seq, every, delay_us } => {
                    Some(StreamFrame::AckFreq {
                        seq: *seq,
                        every: *every,
                        delay_us: *delay_us,
                    })
                }
                stream_wire::Frame::Datagram { .. } => {
                    Some(StreamFrame::Other { eliciting: true })
                }
                _ => None,
            })
            .collect();
        if !converted.is_empty() {
            if let Some(stream) = &mut self.stream {
                stream.conn.on_frames(&converted, now_ms);
            }
        }
    }

    /// Peer TALLY: ack exactly-once by packet number, update stripe
    /// sender state, review missing stripes for repair supply.
    fn on_stream_tally(&mut self, tally: &stream_wire::Tally) {
        if std::env::var_os("AERO_STREAM_DEBUG").is_some() {
            eprintln!(
                "[stream-debug] tally largest={} settled={} next={} stripes={:?} sent={} inflight={}",
                tally.largest,
                tally.settled,
                tally.next,
                tally
                    .stripes
                    .iter()
                    .map(|h| (h.first, h.whole, h.packets, h.repairs))
                    .collect::<Vec<_>>(),
                self.stream.as_ref().map(|s| s.sent.len()).unwrap_or(0),
                self.stream
                    .as_ref()
                    .map(|s| s.inflight_bytes)
                    .unwrap_or(0),
            );
        }
        let caps = self.stream_caps();
        let now_ms = self.now_ms();
        let (ack_pns, prev_settled) = {
            let stream = self.stream.as_ref().unwrap();
            if tally.largest > stream.next_pn.saturating_sub(1) {
                // Peer is tallying packets we never sent: it is
                // talking about another connection.
                eprintln!(
                    "[aero-tsubasa] stream tally largest {} beyond sent {}",
                    tally.largest,
                    stream.next_pn - 1
                );
                self.drop_session("tally beyond sent packets");
                return;
            }
            let (last_largest, last_settled, last_next) = stream.last_tally;
            if tally.largest < last_largest
                || tally.settled < last_settled
                || tally.next < last_next
            {
                return; // stale report, arrived out of order
            }
            let mut ack_pns: Vec<u64> = stream
                .sent
                .keys()
                .copied()
                .filter(|pn| *pn < tally.next)
                .collect();
            for held in &tally.stripes {
                if held.whole {
                    if let Some(stripe) = stream.sender.stripe(held.first) {
                        ack_pns.extend(stripe.members.iter().map(|m| m.pn));
                    }
                }
            }
            (ack_pns, last_settled)
        };
        let acked_in_range = ack_pns
            .iter()
            .filter(|pn| **pn >= prev_settled && **pn < tally.settled)
            .count();
        self.ack_stream_packets(ack_pns);
        let stream = self.stream.as_mut().unwrap();
        stream.last_tally = (tally.largest, tally.settled, tally.next);
        for held in &tally.stripes {
            stream.sender.apply_held(
                held.first,
                held.whole,
                held.packets as usize,
                held.repairs as usize,
            );
        }
        stream.sender.apply_settled(tally.settled);
        // Stripes entirely below `next` are whole by construction
        // (contiguous arrival/rebuild), even when the report no
        // longer names them; without this the sender probes the
        // oldest such stripe forever and starves tail repair.
        let implied_whole: Vec<(u64, usize, usize)> = stream
            .sender
            .stripes()
            .iter()
            .filter(|stripe| {
                stripe
                    .members
                    .iter()
                    .map(|m| m.pn)
                    .max()
                    .map(|last| last < tally.next)
                    .unwrap_or(false)
            })
            .map(|stripe| (stripe.first, stripe.k(), stripe.rep_got))
            .collect();
        for (first, k, rep_got) in implied_whole {
            stream.sender.apply_held(first, true, k, rep_got);
        }
        // Loss estimate from the settled range: packets in it that
        // were not ack-known count as lost (arrived-but-not-yet-
        // contiguous packets overcount slightly; that only makes
        // repair supply more generous).
        if tally.settled > prev_settled {
            let n = (tally.settled - prev_settled) as usize;
            let lost = n.saturating_sub(acked_in_range);
            stream.loss.fates(n, lost.min(n));
        }
        let loss = stream.loss.clone();
        let ctx = crate::stream_stripe::SupplyCtx {
            loss: &loss,
            spells_share: 0.0,
            lost_again: 0.0,
            haste_worst: 0.0,
            loss_below: None,
        };
        let mut review_firsts: Vec<u64> =
            tally.stripes.iter().map(|h| h.first).collect();
        for stripe in stream.sender.stripes().iter().take(8) {
            if !review_firsts.contains(&stripe.first) {
                review_firsts.push(stripe.first);
            }
        }
        for first in review_firsts {
            stream
                .sender
                .review(first, &ctx, &caps, now_ms, loss.share());
        }
        let next_pn = stream.next_pn;
        stream.sender.watermark(next_pn);
    }

    /// Ack sent packets by number, exactly once (removal from the
    /// sent ledger is the guard against repeated/overlapping
    /// TALLYs).
    fn ack_stream_packets(&mut self, pns: Vec<u64>) {
        let mut acked_frames: Vec<SentFrame> = Vec::new();
        let mut newest_sample: Option<Duration> = None;
        let mut newest_pn = 0u64;
        {
            let stream = self.stream.as_mut().unwrap();
            for pn in pns {
                if let Some(packet) = stream.sent.remove(&pn) {
                    stream.inflight_bytes =
                        stream.inflight_bytes.saturating_sub(packet.bytes);
                    if pn >= newest_pn {
                        newest_pn = pn;
                        newest_sample = Some(packet.at.elapsed());
                    }
                    acked_frames.extend(packet.frames);
                }
            }
            if let Some(sample) = newest_sample {
                let sample_ms = sample.as_secs_f64() * 1000.0;
                if stream.srtt_ms == 0.0 {
                    stream.srtt_ms = sample_ms;
                    stream.rttvar_ms = sample_ms / 2.0;
                } else {
                    let err = (stream.srtt_ms - sample_ms).abs();
                    stream.rttvar_ms = stream.rttvar_ms * 0.75 + err * 0.25;
                    stream.srtt_ms = stream.srtt_ms * 0.875 + sample_ms * 0.125;
                }
            }
        }
        for frame in &acked_frames {
            if frame.kind == SentKind::Open {
                if let Some(conn) = self
                    .conns
                    .values_mut()
                    .find(|c| c.stream_id() == Some(frame.id))
                {
                    if let Backend::Stream { established, .. } = &mut conn.backend {
                        *established = true;
                    }
                }
            }
        }
        if !acked_frames.is_empty() {
            let now_ms = self.now_ms();
            if let Some(stream) = &mut self.stream {
                stream.conn.on_acked_frames(&acked_frames, now_ms);
            }
        }
    }

    // ------------------------------------------------------------- stack

    async fn service_stack(&mut self) {
        for _ in 0..32 {
            let now = self.now();
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            let outgoing: Vec<Vec<u8>> = self.device.tx.drain(..).collect();
            let had_outgoing = !outgoing.is_empty();
            for packet in outgoing {
                self.send_ip_packet(&packet).await;
            }
            let progressed = self.service_conns();
            if !had_outgoing && !progressed {
                break;
            }
        }
        // Reap finished IP connections (stream/pending conns are
        // reaped in service_stream / on drop).
        let now = Instant::now();
        let mut remove = Vec::new();
        for (id, conn) in self.conns.iter() {
            let Some(handle) = conn.ip_handle() else {
                continue;
            };
            let socket = self.sockets.get::<tcp::Socket>(handle);
            let done = conn.dropped
                && (!socket.is_active() || conn.drop_deadline.map(|d| now >= d).unwrap_or(false));
            if done {
                remove.push(*id);
            }
        }
        for id in remove {
            if let Some(conn) = self.conns.remove(&id) {
                if let Some(handle) = conn.ip_handle() {
                    self.sockets.remove(handle);
                }
            }
        }
    }

    /// Move bytes between app channels and TCP sockets. Returns true
    /// if anything moved (another stack poll is worthwhile).
    fn service_conns(&mut self) -> bool {
        let mut progressed = false;
        let ids: Vec<u64> = self.conns.keys().copied().collect();
        for id in ids {
            let (handle, state) = {
                let conn = match self.conns.get(&id) {
                    Some(c) => c,
                    None => continue,
                };
                let Some(handle) = conn.ip_handle() else {
                    continue;
                };
                let socket = self.sockets.get::<tcp::Socket>(handle);
                (handle, socket.state())
            };
            // Established: hand the stream to the dialer.
            {
                let conn = self.conns.get_mut(&id).unwrap();
                if conn.reply.is_some()
                    && matches!(
                        state,
                        tcp::State::Established
                            | tcp::State::FinWait1
                            | tcp::State::FinWait2
                            | tcp::State::CloseWait
                    )
                {
                    let reply = conn.reply.take().unwrap();
                    let stream = conn.stream.take().unwrap();
                    let _ = reply.send(Ok(stream));
                    progressed = true;
                } else if conn.reply.is_some()
                    && matches!(state, tcp::State::Closed | tcp::State::TimeWait)
                {
                    let reply = conn.reply.take().unwrap();
                    let _ = reply.send(Err(format!(
                        "tsubasa dial {} refused or reset through tunnel",
                        conn.dst_label()
                    )
                    .into()));
                    conn.stream = None;
                    conn.dropped = true;
                    conn.drop_deadline = Some(Instant::now() + Duration::from_secs(5));
                }
            }
            // App -> socket.
            loop {
                let chunk = {
                    let conn = self.conns.get_mut(&id).unwrap();
                    if conn.dropped {
                        conn.inbox.clear();
                        None
                    } else {
                        conn.inbox.front().cloned()
                    }
                };
                let chunk = match chunk {
                    Some(c) => c,
                    None => break,
                };
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                if !socket.can_send() {
                    break;
                }
                match socket.send_slice(&chunk) {
                    Ok(sent) if sent > 0 => {
                        progressed = true;
                        let conn = self.conns.get_mut(&id).unwrap();
                        conn.flow.buffered.fetch_sub(sent, Ordering::Relaxed);
                        if sent == chunk.len() {
                            conn.inbox.pop_front();
                        } else if let Some(front) = conn.inbox.front_mut() {
                            front.drain(..sent);
                        }
                        if conn.flow.buffered.load(Ordering::Relaxed) <= WRITE_CAP {
                            if let Some(waker) = conn.flow.waker.lock().unwrap().take() {
                                waker.wake();
                            }
                        }
                    }
                    _ => break,
                }
            }
            // Half-close once the inbox has drained into the socket.
            {
                let conn = self.conns.get_mut(&id).unwrap();
                if (conn.close_write || conn.dropped) && conn.inbox.is_empty() {
                    let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                    if conn.dropped && conn.reply.is_none() && socket.is_active() {
                        // App went away: abort rather than linger.
                        // (Only after establishment; a pending dial
                        // keeps its socket until the reply resolves.)
                        if conn.stream.is_none() {
                            socket.abort();
                        }
                    } else if socket.may_send() {
                        socket.close();
                    }
                }
            }
            // Socket -> app.
            loop {
                let conn = self.conns.get_mut(&id).unwrap();
                if conn.to_app.is_none() {
                    break;
                }
                if let Some(pending) = conn.pending_out.take() {
                    let tx = conn.to_app.as_ref().unwrap();
                    match tx.try_send(Ok(pending)) {
                        Ok(()) => {
                            progressed = true;
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Full(Ok(p))) => {
                            conn.pending_out = Some(p);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Full(Err(_))) => unreachable!(),
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            conn.to_app = None;
                            break;
                        }
                    }
                }
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                if !socket.can_recv() {
                    break;
                }
                let mut buf = vec![0u8; 32 * 1024];
                match socket.recv_slice(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.truncate(n);
                        progressed = true;
                        let conn = self.conns.get_mut(&id).unwrap();
                        conn.pending_out = Some(buf);
                    }
                    Err(_) => break,
                }
            }
            // EOF to the app when the peer has closed and all data
            // has been handed over.
            {
                let conn = self.conns.get_mut(&id).unwrap();
                let socket = self.sockets.get::<tcp::Socket>(handle);
                if conn.to_app.is_some()
                    && conn.pending_out.is_none()
                    && !socket.may_recv()
                    && !socket.can_recv()
                    && state != tcp::State::SynSent
                    && state != tcp::State::SynReceived
                    && state != tcp::State::Listen
                {
                    conn.to_app = None;
                    progressed = true;
                }
            }
        }
        progressed
    }
}

/// StreamConn frame -> stream_wire frame (the two enums mirror each
/// other; stream_wire is the wire authority).
fn convert_conn_frame(frame: &StreamFrame) -> stream_wire::Frame {
    match frame {
        StreamFrame::Open { id, addr } => stream_wire::Frame::Open {
            id: *id,
            addr: addr.clone(),
        },
        StreamFrame::Stream { id, off, fin, data } => stream_wire::Frame::Stream {
            id: *id,
            off: *off,
            fin: *fin,
            data: data.clone(),
        },
        StreamFrame::MaxData { id, max } => {
            stream_wire::Frame::MaxData { id: *id, max: *max }
        }
        StreamFrame::Windows { stream, conn } => stream_wire::Frame::Windows {
            stream: *stream,
            conn: *conn,
        },
        StreamFrame::Reset { id, code } => stream_wire::Frame::Reset {
            id: *id,
            code: *code,
        },
        StreamFrame::Ping => stream_wire::Frame::Ping,
        StreamFrame::AckFreq { seq, every, delay_us } => stream_wire::Frame::AckFreq {
            seq: *seq,
            every: *every,
            delay_us: *delay_us,
        },
        StreamFrame::Gone => stream_wire::Frame::Gone,
        StreamFrame::Other { .. } => stream_wire::Frame::Ping,
    }
}

fn ip_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = header.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv4/UDP packet for one datagram (inner src = our tunnel address).
fn build_udp_packet(src_ip: Ipv4Addr, src_port: u16, dst: SocketAddrV4, data: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + data.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst.ip().octets());
    let csum = ip_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
    pkt[24..26].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    pkt[28..].copy_from_slice(data);
    // UDP checksum over pseudo-header + segment.
    let mut pseudo = Vec::with_capacity(12 + 8 + data.len());
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst.ip().octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let mut ucsum = ip_checksum(&pseudo);
    if ucsum == 0 {
        ucsum = 0xffff;
    }
    pkt[26..28].copy_from_slice(&ucsum.to_be_bytes());
    pkt
}

/// Parse an IPv4/UDP packet: (source, destination port, payload).
fn parse_udp_packet(packet: &[u8]) -> Option<(SocketAddrV4, u16, Vec<u8>)> {
    if packet.len() < 28 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < 20 || packet.len() < ihl + 8 || packet[9] != 17 {
        return None;
    }
    // No fragment reassembly for UDP replies (DF path, small replies).
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    if frag & 0x3fff != 0 {
        return None;
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let udp = &packet[ihl..];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if len < 8 || len > udp.len() {
        return None;
    }
    Some((
        SocketAddrV4::new(src_ip, src_port),
        dst_port,
        udp[8..len].to_vec(),
    ))
}

fn unix_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn node() -> NodeConfig {
        NodeConfig {
            server: "192.0.2.1".into(),
            server_port: 15300,
            password: "secret".into(),
            transport: "udp".into(),
            obfs: "tls".into(),
            ip: "10.9.0.0/24".into(),
            inner_offset: 0,
            ..Default::default()
        }
    }

    #[test]
    fn validate_accepts_udp_obfs() {
        let v = validate(&node()).unwrap();
        assert!(v.obfs);
        assert_eq!(v.prefix_len, 24);
        assert_eq!(v.gateway, Ipv4Addr::new(10, 9, 0, 1));
        assert_ne!(v.inner, v.gateway);
        assert_eq!(&v.inner.octets()[..3], &[10, 9, 0]);
        // Deterministic across calls.
        assert_eq!(validate(&node()).unwrap().inner, v.inner);
        // Pool slots get distinct inner addresses.
        let mut slot = node();
        slot.inner_offset = 3;
        assert_eq!(u32::from(validate(&slot).unwrap().inner), u32::from(v.inner) + 3);
        // Explicit host address is used as given.
        let mut n = node();
        n.ip = "10.9.0.5/24".into();
        assert_eq!(validate(&n).unwrap().inner, Ipv4Addr::new(10, 9, 0, 5));
    }

    #[test]
    fn validate_rejects_unimplemented_without_downgrade() {
        for (mutate, needle) in [
            (
                |n: &mut NodeConfig| n.transport = "faketcp".into(),
                "faketcp",
            ),
            (|n: &mut NodeConfig| n.look = "quic".into(), "look"),
            (|n: &mut NodeConfig| n.look = "tls".into(), "look"),
            (|n: &mut NodeConfig| n.hello = "browser".into(), "hello"),
            (|n: &mut NodeConfig| n.via = "chain".into(), "via"),
            (
                |n: &mut NodeConfig| n.also = vec!["203.0.113.1".into()],
                "also/ports",
            ),
            (|n: &mut NodeConfig| n.ports = vec![8443], "also/ports"),
            (|n: &mut NodeConfig| n.ip = String::new(), "missing ip"),
            (|n: &mut NodeConfig| n.password = String::new(), "password"),
            (|n: &mut NodeConfig| n.obfs = "quic".into(), "obfs"),
            (|n: &mut NodeConfig| n.stream = "sometimes".into(), "stream"),
        ] as [(fn(&mut NodeConfig), &str); 11]
        {
            let mut n = node();
            mutate(&mut n);
            let err = validate(&n).unwrap_err().to_string();
            assert!(err.contains(needle), "{err} should mention {needle}");
        }
    }

    struct MockWire<'a> {
        rx: &'a mut mpsc::UnboundedReceiver<Vec<u8>>,
        tx: &'a mpsc::UnboundedSender<Vec<u8>>,
    }
    impl MockWire<'_> {
        async fn recv_from(&mut self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
            match self.rx.recv().await {
                Some(datagram) => {
                    let len = datagram.len().min(buf.len());
                    buf[..len].copy_from_slice(&datagram[..len]);
                    Ok((len, "127.0.0.1:40000".parse().unwrap()))
                }
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "mock wire closed",
                )),
            }
        }
        async fn send_to(&self, datagram: &[u8], _addr: SocketAddr) -> std::io::Result<usize> {
            self.tx
                .send(datagram.to_vec())
                .map(|_| datagram.len())
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "mock wire closed")
                })
        }
    }

    /// A responder + gateway written from PROTOCOL.md sections 3-5 and
    /// 7, with a smoltcp TCP echo server at 203.0.113.7:80 behind it.
    /// This is the strongest local check available without a real
    /// server: the client must handshake under obfuscation, declare
    /// its inner address, and move TCP bytes as IP packets in DATA
    /// frames both ways.
    /// Returns (server address to configure, client constructor
    /// channels): datagrams the client sends arrive on the first
    /// receiver; datagrams for the client go into the second sender.
    fn mock_gateway(
        psk: [u8; 32],
    ) -> (
        SocketAddr,
        mpsc::UnboundedSender<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        // Off mode: client must announce zero capabilities even
        // though the mock announces bit 3.
        mock_gateway_opts(psk, false, 0, 0, (1 << 0) | (1 << 3) | (1 << 15) | (1 << 17), false, None)
    }

    fn mock_gateway_opts(
        psk: [u8; 32],
        fec_down: bool,
        download_bytes: usize,
        expected_client_caps: u64,
        peer_caps: u64,
        stream_echo: bool,
        expected_stream_addr: Option<&'static str>,
    ) -> (
        SocketAddr,
        mpsc::UnboundedSender<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let addr: SocketAddr = "127.0.0.1:15300".parse().unwrap();
        let (client_tx, mut server_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (server_tx, client_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            let mut udp = MockWire {
                rx: &mut server_rx,
                tx: &server_tx,
            };
            let obfs_key = crypto::obfs_key(&psk);
            let mut buf = vec![0u8; 65535];
            // --- handshake (sections 3.1/3.2), obfuscated (section 7)
            let (len, client_addr) = udp.recv_from(&mut buf).await.unwrap();
            let init = crypto::obfs_unwrap(&obfs_key, &buf[..len]).unwrap();
            assert_eq!(&init[..4], &[0, 0, 0, 0], "handshake-init marker");
            assert!((128..=280).contains(&init.len()));
            let eph_c: [u8; 32] = init[4..36].try_into().unwrap();
            let mut info = b"tsubasa-handshake-v1|".to_vec();
            info.extend_from_slice(&eph_c);
            let key = crypto::expand32(&psk, &info);
            let nonce: [u8; 12] = init[36..48].try_into().unwrap();
            let pt = crypto::aead_open(&key, &nonce, &init[48..], &eph_c).unwrap();
            let ts = u64::from_be_bytes(pt[..8].try_into().unwrap());
            assert!(ts.abs_diff(unix_seconds()) <= 120);
            let fields = wire::parse_fields(&pt[8..]);
            assert_eq!(fields[0].value, vec![2, 2], "versions field");
            let caps_field = fields.iter().find(|f| f.kind == 2).expect("caps field");
            assert_eq!(
                caps_field.value,
                expected_client_caps.to_le_bytes().to_vec(),
                "client announced capabilities"
            );

            let secret = x25519_dalek::StaticSecret::from(crypto::random_bytes::<32>());
            let eph_s = *x25519_dalek::PublicKey::from(&secret).as_bytes();
            let session_id = 0x00c0ffeeu32;
            let mut resp_fields = Vec::new();
            wire::encode_fields(
                &[
                    wire::Field {
                        kind: 1,
                        value: vec![2],
                    },
                    wire::Field {
                        kind: 2,
                        value: peer_caps.to_le_bytes().to_vec(),
                    },
                ],
                &mut resp_fields,
            );
            let mut resp_pt = Vec::new();
            resp_pt.extend_from_slice(&unix_seconds().to_be_bytes());
            resp_pt.extend_from_slice(&session_id.to_be_bytes());
            resp_pt.extend_from_slice(&resp_fields);
            resp_pt.resize(100, 0);
            let mut info = b"tsubasa-handshake-v1|".to_vec();
            info.extend_from_slice(&eph_c);
            info.extend_from_slice(&eph_s);
            let key = crypto::expand32(&psk, &info);
            let nonce = crypto::random_bytes::<12>();
            let sealed = crypto::aead_seal(&key, &nonce, &resp_pt, &eph_s);
            let mut resp = Vec::new();
            resp.extend_from_slice(&eph_s);
            resp.extend_from_slice(&nonce);
            resp.extend_from_slice(&sealed);
            udp.send_to(&crypto::obfs_wrap(&obfs_key, &resp), client_addr)
                .await
                .unwrap();

            // Session keys (section 3.5).
            let dh = secret.diffie_hellman(&x25519_dalek::PublicKey::from(eph_c));
            let prk = crypto::hkdf_extract(&psk, dh.as_bytes());
            let mut transcript = Vec::new();
            transcript.extend_from_slice(&eph_c);
            transcript.extend_from_slice(&eph_s);
            transcript.push(2);
            let mut i1 = b"tsubasa key c2s v0|".to_vec();
            i1.extend_from_slice(&transcript);
            let mut i2 = b"tsubasa key s2c v0|".to_vec();
            i2.extend_from_slice(&transcript);
            let key_c2s = crypto::expand32(&prk, &i1);
            let key_s2c = crypto::expand32(&prk, &i2);

            // --- gateway stack: echo server at 203.0.113.7:80
            let epoch = Instant::now();
            let mut device = VirtDevice {
                rx: VecDeque::new(),
                tx: VecDeque::new(),
            };
            let mut iface = Interface::new(
                IfaceConfig::new(HardwareAddress::Ip),
                &mut device,
                SmolInstant::from_millis(0),
            );
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(
                    Ipv4Address::new(203, 0, 113, 7),
                    24,
                )));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::new(203, 0, 113, 1));
            let mut sockets = SocketSet::new(Vec::new());
            let mut echo = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 1024 * 1024]),
                tcp::SocketBuffer::new(vec![0u8; 1024 * 1024]),
            );
            // Default Reno: models a Linux sender. smoltcp Cubic's
            // byte-unit K makes recovery ~30s, unlike Linux Cubic.
            let mut echo_pending: VecDeque<u8> = VecDeque::new();
            echo.listen(80).unwrap();
            let echo_handle = sockets.add(echo);

            let mut counter = 0u64;
            let mut seq = 0u32;
            let mut fec_enc_down = FecEncoder::new();
            let mut fec_open_since: Option<Instant> = None;
            let mut download_left = download_bytes;
            let mut declared_inner = false;
            let mut mock_stream = if stream_echo {
                Some(MockStream::new(expected_stream_addr))
            } else {
                None
            };
            loop {
                tokio::select! {
                    received = udp.recv_from(&mut buf) => {
                        let (len, from) = received.unwrap();
                        assert_eq!(from, client_addr);
                        let inner = crypto::obfs_unwrap(&obfs_key, &buf[..len]).unwrap();
                        let packet = match wire::open_data_packet(&key_c2s, &inner) {
                            Some(p) => p,
                            // Duplicate handshake-init (WAN retry) or
                            // stray: a real server ignores these.
                            None => continue,
                        };
                        assert_eq!(packet.session_id, session_id);
                        let decoded = wire::decode_packet_plaintext(&packet.plaintext).unwrap();
                        let mut seen = Vec::new();
                        for f in &decoded.fields {
                            if f.kind >= 0x10 && f.value.len() >= 2 {
                                seen.push((f.kind, u16::from_be_bytes([f.value[0], f.value[1]])));
                                if f.kind == field_tag::ADDRESSES {
                                    assert_eq!(f.value.len(), 2 + 5);
                                    assert_eq!(&f.value[2..5], &[10, 9, 0]);
                                    assert_eq!(f.value[6], 32);
                                    declared_inner = true;
                                }
                            }
                        }
                        if !seen.is_empty() {
                            // Declare repairs wanted = 2 (5.5) so the
                            // client FEC-wraps its DATA frames.
                            let mut repairs_decl = Vec::new();
                            repairs_decl.extend_from_slice(&2u16.to_be_bytes());
                            repairs_decl.extend_from_slice(&0u16.to_be_bytes());
                            repairs_decl.push(0);
                            let pt = wire::encode_packet_plaintext(
                                &[wire::frame_type::NONE],
                                0,
                                &[
                                    wire::seen_field(&seen),
                                    wire::declaration(field_tag::REPAIRS, 1, &repairs_decl),
                                ],
                            );
                            let dg = wire::seal_data_packet(&key_s2c, session_id, counter, &pt);
                            counter += 1;
                            udp.send_to(&crypto::obfs_wrap(&obfs_key, &dg), client_addr).await.unwrap();
                        }
                        if decoded.ask_report {
                            let pt = wire::encode_packet_plaintext(
                                &[wire::frame_type::NONE],
                                0,
                                &[wire::report_field(0, packet.counter, 1, 100, 0, 0)],
                            );
                            let dg = wire::seal_data_packet(&key_s2c, session_id, counter, &pt);
                            counter += 1;
                            udp.send_to(&crypto::obfs_wrap(&obfs_key, &dg), client_addr).await.unwrap();
                        }
                        // Unwrap FEC generations (client sends them
                        // once we declared repairs wanted).
                        if let Frame::Nack { entries } = &decoded.frame {
                            let mut repairs = Vec::new();
                            for (generation, have, try_count) in entries {
                                repairs.extend(fec_enc_down.answer_nack(*generation, *have, *try_count));
                            }
                            for repair in repairs {
                                let frame = wire::encode_fec_repair_frame(repair.generation, repair.k, repair.e, repair.seed, &repair.coded);
                                let pt = wire::encode_packet_plaintext(&frame, 0, &[]);
                                let dg = wire::seal_data_packet(&key_s2c, session_id, counter, &pt);
                                counter += 1;
                                udp.send_to(&crypto::obfs_wrap(&obfs_key, &dg), client_addr).await.unwrap();
                            }
                        }
                        let frame = match decoded.frame {
                            Frame::FecData { inner, .. } => {
                                wire::decode_frame(&inner).unwrap_or(Frame::None)
                            }
                            Frame::FecRepair { .. } => Frame::None,
                            other => other,
                        };
                        if let Frame::Stream { token, data } = &frame {
                            assert_ne!(*token, 0);
                            if let Some(mock) = &mut mock_stream {
                                mock.token = Some(*token);
                                for out_frame in mock.on_packet(data) {
                                    let pt = wire::encode_packet_plaintext(&out_frame, 0, &[]);
                                    let dg = wire::seal_data_packet(
                                        &key_s2c, session_id, counter, &pt,
                                    );
                                    counter += 1;
                                    udp.send_to(
                                        &crypto::obfs_wrap(&obfs_key, &dg),
                                        client_addr,
                                    )
                                    .await
                                    .unwrap();
                                }
                            }
                        }
                        if let Frame::Data { data, .. } = frame {
                            if !declared_inner {
                                // Reordered ahead of the declaration:
                                // a real gateway drops it; TCP retries.
                                continue;
                            }
                            if let Some((src, dst_port, payload)) = parse_udp_packet(&data) {
                                // UDP echo at 203.0.113.7:53.
                                if dst_port == 53 {
                                    let reply = build_udp_packet(
                                        Ipv4Addr::new(203, 0, 113, 7),
                                        53,
                                        src,
                                        &payload,
                                    );
                                    let frame = wire::encode_data_frame(seq, &reply);
                                    seq += 1;
                                    let pt = wire::encode_packet_plaintext(&frame, 0, &[]);
                                    let dg = wire::seal_data_packet(
                                        &key_s2c, session_id, counter, &pt,
                                    );
                                    counter += 1;
                                    udp.send_to(
                                        &crypto::obfs_wrap(&obfs_key, &dg),
                                        client_addr,
                                    )
                                    .await
                                    .unwrap();
                                }
                            } else {
                                device.rx.push_back(data);
                            }
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(2)) => {}
                }
                if let Some(mock) = &mut mock_stream {
                    for out_frame in mock.tick() {
                        let pt = wire::encode_packet_plaintext(&out_frame, 0, &[]);
                        let dg = wire::seal_data_packet(&key_s2c, session_id, counter, &pt);
                        counter += 1;
                        udp.send_to(&crypto::obfs_wrap(&obfs_key, &dg), client_addr)
                            .await
                            .unwrap();
                    }
                }
                let now = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
                iface.poll(now, &mut device, &mut sockets);
                {
                    let socket = sockets.get_mut::<tcp::Socket>(echo_handle);
                    if socket.can_recv() && echo_pending.len() < 512 * 1024 {
                        let mut data = vec![0u8; 64 * 1024];
                        if let Ok(n) = socket.recv_slice(&mut data) {
                            if download_left > 0 && data[..n].starts_with(b"DOWNLOAD") {
                                let chunk = vec![b'x'; download_left];
                                echo_pending.extend(chunk);
                                download_left = 0;
                            } else {
                                echo_pending.extend(&data[..n]);
                            }
                        }
                    }
                    if socket.can_send() && !echo_pending.is_empty() {
                        let chunk: Vec<u8> =
                            echo_pending.iter().take(64 * 1024).copied().collect();
                        if let Ok(sent) = socket.send_slice(&chunk) {
                            echo_pending.drain(..sent);
                        }
                    }
                    if !socket.may_recv() && !socket.can_recv() && echo_pending.is_empty() && socket.may_send() {
                        socket.close();
                    }
                }
                iface.poll(now, &mut device, &mut sockets);
                let mut out_frames: Vec<Vec<u8>> = Vec::new();
                for packet in device.tx.drain(..) {
                    let frame = wire::encode_data_frame(seq, &packet);
                    seq += 1;
                    if fec_down {
                        if !fec_enc_down.has_open() { fec_open_since = Some(Instant::now()); }
                        let (generation, index, repairs) = fec_enc_down.push(frame.clone(), 6);
                        out_frames.push(wire::encode_fec_data_frame(generation, index, &frame));
                        if !repairs.is_empty() { fec_open_since = None; }
                        for repair in repairs {
                            out_frames.push(wire::encode_fec_repair_frame(repair.generation, repair.k, repair.e, repair.seed, &repair.coded));
                        }
                    } else {
                        out_frames.push(frame);
                    }
                }
                if fec_down && fec_enc_down.has_open()
                    && fec_open_since.map(|t| t.elapsed() >= Duration::from_millis(10)).unwrap_or(false) {
                    fec_open_since = None;
                    for repair in fec_enc_down.flush(6) {
                        out_frames.push(wire::encode_fec_repair_frame(repair.generation, repair.k, repair.e, repair.seed, &repair.coded));
                    }
                }
                for frame in out_frames {
                    let pt = wire::encode_packet_plaintext(&frame, 0, &[]);
                    let dg = wire::seal_data_packet(&key_s2c, session_id, counter, &pt);
                    counter += 1;
                    udp.send_to(&crypto::obfs_wrap(&obfs_key, &dg), client_addr)
                        .await
                        .unwrap();
                }
            }
        });
        (addr, client_tx, client_rx)
    }


    /// Simplified stream-layer echo server for tests: server-mode
    /// StreamConn + stripe sender/receiver (member/repair/rebuild,
    /// TALLY reports both ways), mirroring the client's glue at
    /// reduced fidelity (no pacing, no loss estimation beyond a
    /// prior). Enough to prove the client OPENs with the original
    /// host name, moves bytes both ways under loss, acks via TALLY,
    /// and half-closes cleanly.
    struct MockStream {
        conn: StreamConn,
        sender: StripeSender,
        receiver: StripeReceiver,
        loss: LossShare,
        last_member_at: Option<Instant>,
        probe_pending: bool,
        token: Option<u32>,
        next_pn: u64,
        sent: BTreeMap<u64, Vec<SentFrame>>,
        report_pending: bool,
        expected_addr: Option<&'static str>,
        epoch: Instant,
    }

    impl MockStream {
        fn new(expected_addr: Option<&'static str>) -> MockStream {
            let mut loss = LossShare::new();
            loss.remember(0.05);
            MockStream {
                conn: StreamConn::new(StreamConfig {
                    client: false,
                    ..StreamConfig::default()
                }),
                sender: StripeSender::new(),
                receiver: StripeReceiver::new(crate::stream_conn::DEFAULT_CONN_WINDOW),
                loss,
                last_member_at: None,
                probe_pending: false,
                token: None,
                next_pn: 1,
                sent: BTreeMap::new(),
                report_pending: false,
                expected_addr,
                epoch: Instant::now(),
            }
        }

        fn now_ms(&self) -> u64 {
            self.epoch.elapsed().as_millis() as u64
        }

        fn on_packet(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
            let Ok(packet) = stream_wire::parse_packet(data) else {
                return Vec::new();
            };
            for frame in &packet.frames {
                if let stream_wire::Frame::Tally(tally) = frame {
                    if std::env::var_os("AERO_STREAM_DEBUG").is_some() {
                        eprintln!(
                            "[mock-debug] tally largest={} settled={} next={} stripes={:?} sent={}",
                            tally.largest,
                            tally.settled,
                            tally.next,
                            tally
                                .stripes
                                .iter()
                                .map(|h| (h.first, h.whole, h.packets, h.repairs))
                                .collect::<Vec<_>>(),
                            self.sent.len()
                        );
                    }
                    let mut acked: Vec<u64> = self
                        .sent
                        .keys()
                        .copied()
                        .filter(|pn| *pn < tally.next)
                        .collect();
                    for held in &tally.stripes {
                        if held.whole {
                            if let Some(stripe) = self.sender.stripe(held.first) {
                                acked.extend(stripe.members.iter().map(|m| m.pn));
                            }
                        }
                        self.sender.apply_held(
                            held.first,
                            held.whole,
                            held.packets as usize,
                            held.repairs as usize,
                        );
                    }
                    self.sender.apply_settled(tally.settled);
                    let implied_whole: Vec<(u64, usize, usize)> = self
                        .sender
                        .stripes()
                        .iter()
                        .filter(|stripe| {
                            stripe
                                .members
                                .iter()
                                .map(|m| m.pn)
                                .max()
                                .map(|last| last < tally.next)
                                .unwrap_or(false)
                        })
                        .map(|stripe| (stripe.first, stripe.k(), stripe.rep_got))
                        .collect();
                    for (first, k, rep_got) in implied_whole {
                        self.sender.apply_held(first, true, k, rep_got);
                    }
                    let caps = PathCaps::default();
                    let loss = self.loss.clone();
                    let ctx = crate::stream_stripe::SupplyCtx {
                        loss: &loss,
                        ..Default::default()
                    };
                    let now_ms = self.now_ms();
                    let mut review_firsts: Vec<u64> =
                        tally.stripes.iter().map(|h| h.first).collect();
                    for stripe in self.sender.stripes().iter().take(8) {
                        if !review_firsts.contains(&stripe.first) {
                            review_firsts.push(stripe.first);
                        }
                    }
                    for first in review_firsts {
                        self.sender
                            .review(first, &ctx, &caps, now_ms, loss.share());
                    }
                    let mut frames = Vec::new();
                    for pn in acked {
                        if let Some(sent) = self.sent.remove(&pn) {
                            frames.extend(sent);
                        }
                    }
                    if !frames.is_empty() {
                        let now_ms = self.now_ms();
                        self.conn.on_acked_frames(&frames, now_ms);
                    }
                }
            }
            if packet.pn == 0 {
                return self.drain_and_send();
            }
            let eliciting = packet.frames.iter().any(|f| {
                !matches!(
                    f,
                    stream_wire::Frame::Member { .. } | stream_wire::Frame::Tally(_)
                )
            });
            let mut rebuilt = Vec::new();
            let duplicate = match stream_wire::member_of(packet.pn, &packet.frames) {
                Some((first, index, brief)) => {
                    let outcome = self.receiver.on_member(
                        packet.pn,
                        data.to_vec(),
                        first,
                        index as usize,
                        brief,
                        0,
                        false,
                        false,
                    );
                    rebuilt.extend(
                        outcome.rebuilt.into_iter().filter(|b| !b.is_empty()),
                    );
                    outcome.duplicate
                }
                None => !self.receiver.on_plain(packet.pn),
            };
            if !duplicate {
                for frame in &packet.frames {
                    if let stream_wire::Frame::Repair {
                        first,
                        span,
                        k,
                        seed,
                        coded,
                        brief,
                        uncut,
                    } = frame
                    {
                        let outcome = self.receiver.on_repair(&RepairSymbol {
                            first: *first,
                            span: *span,
                            k: *k as usize,
                            seed: *seed,
                            coded: coded.clone(),
                            brief: *brief,
                            uncut: *uncut,
                            r: 0,
                        });
                        rebuilt.extend(
                            outcome.rebuilt.into_iter().filter(|b| !b.is_empty()),
                        );
                    }
                }
            }
            if !duplicate {
                self.dispatch(&packet.frames);
                for bytes in rebuilt {
                    if let Ok(rebuilt_packet) = stream_wire::parse_packet(&bytes) {
                        self.receiver.note_rebuilt(rebuilt_packet.pn);
                        self.dispatch(&rebuilt_packet.frames);
                    }
                }
            }
            let now_ms = self.now_ms();
            self.conn.on_packet_meta(eliciting, false, false, now_ms);
            if self.receiver.ack_now {
                self.receiver.ack_now = false;
                self.report_pending = true;
            }
            self.drain_and_send()
        }

        fn dispatch(&mut self, frames: &[stream_wire::Frame]) {
            let converted: Vec<StreamFrame> = frames
                .iter()
                .filter_map(|f| match f {
                    stream_wire::Frame::Open { id, addr } => Some(StreamFrame::Open {
                        id: *id,
                        addr: addr.clone(),
                    }),
                    stream_wire::Frame::Stream { id, off, fin, data } => {
                        Some(StreamFrame::Stream {
                            id: *id,
                            off: *off,
                            fin: *fin,
                            data: data.clone(),
                        })
                    }
                    stream_wire::Frame::MaxData { id, max } => {
                        Some(StreamFrame::MaxData { id: *id, max: *max })
                    }
                    stream_wire::Frame::Windows { stream, conn } => {
                        Some(StreamFrame::Windows {
                            stream: *stream,
                            conn: *conn,
                        })
                    }
                    stream_wire::Frame::Reset { id, code } => Some(StreamFrame::Reset {
                        id: *id,
                        code: *code,
                    }),
                    stream_wire::Frame::Ping => Some(StreamFrame::Ping),
                    stream_wire::Frame::AckFreq { seq, every, delay_us } => {
                        Some(StreamFrame::AckFreq {
                            seq: *seq,
                            every: *every,
                            delay_us: *delay_us,
                        })
                    }
                    _ => None,
                })
                .collect();
            if !converted.is_empty() {
                let now_ms = self.now_ms();
                self.conn.on_frames(&converted, now_ms);
            }
        }

        fn tick(&mut self) -> Vec<Vec<u8>> {
            let now_ms = self.now_ms();
            if self.sender.open_first().is_some()
                && !self.conn.has_unsent()
                && self
                    .last_member_at
                    .map(|t| t.elapsed() >= Duration::from_millis(2))
                    .unwrap_or(false)
            {
                let caps = PathCaps::default();
                let loss = self.loss.share();
                self.sender
                    .quiet_close_all(now_ms, &caps, loss, false, true);
            }
            self.conn.tick(
                now_ms,
                PathView {
                    srtt_ms: 60,
                    rttvar_ms: 20,
                    cwnd_bytes: 1 << 20,
                    max_packet: 1100,
                    unsettled: self.sent.len() as u64,
                    reports_queue: false,
                },
            );
            self.drain_and_send()
        }

        fn drain_and_send(&mut self) -> Vec<Vec<u8>> {
            loop {
                let Some(action) = self.conn.poll_action() else {
                    break;
                };
                match action {
                    StreamAction::Accepted { addr, .. } => {
                        if let Some(expected) = self.expected_addr {
                            assert_eq!(
                                String::from_utf8_lossy(&addr),
                                expected,
                                "OPEN must carry the original host name"
                            );
                        }
                    }
                    StreamAction::Deliver { id, data } => {
                        let len = data.len();
                        self.conn.app_read(id, len);
                        let mut rest = &data[..];
                        while !rest.is_empty() {
                            match self.conn.write(id, rest) {
                                Ok(0) => {
                                    if std::env::var_os("AERO_STREAM_DEBUG").is_some() {
                                        eprintln!("[mock-debug] write room 0, {} left", rest.len());
                                    }
                                    break;
                                }
                                Ok(n) => rest = &rest[n..],
                                Err(e) => {
                                    if std::env::var_os("AERO_STREAM_DEBUG").is_some() {
                                        eprintln!("[mock-debug] write err {e:?}, {} left", rest.len());
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    StreamAction::Eof { id } => self.conn.close_write(id),
                    StreamAction::ReportDue => self.report_pending = true,
                    StreamAction::ProbeDue => self.probe_pending = true,
                    _ => {}
                }
            }
            if self.probe_pending {
                self.probe_pending = false;
                let caps = PathCaps::default();
                let loss = self.loss.clone();
                let ctx = crate::stream_stripe::SupplyCtx {
                    loss: &loss,
                    ..Default::default()
                };
                let now_ms = self.now_ms();
                self.sender.probe(now_ms, &caps, loss.share(), &ctx);
            }
            let mut out = Vec::new();
            let mut data_sent = 0usize;
            let mut repairs_sent = 0usize;
            for _ in 0..128 {
                // Repairs interleaved with data (repair-first
                // absolute would starve echo data/FIN behind
                // ahead-supply).
                let repair = if repairs_sent <= data_sent || !self.conn.has_unsent() {
                    let caps = PathCaps::default();
                    let loss = self.loss.clone();
                    let ctx = crate::stream_stripe::SupplyCtx {
                        loss: &loss,
                        ..Default::default()
                    };
                    match self.sender.owing(None, &ctx, &caps, 0) {
                        Some(first) => {
                            let carrier = self.next_pn;
                            self.sender.next_repair(first, Some(carrier))
                        }
                        None => None,
                    }
                } else {
                    None
                };
                if let Some(repair) = repair {
                    if std::env::var_os("AERO_STREAM_DEBUG").is_some() {
                        eprintln!(
                            "[mock-debug] repair first={} span={} k={}",
                            repair.first, repair.span, repair.k
                        );
                    }
                    repairs_sent += 1;
                    let frame = stream_wire::Frame::Repair {
                        first: repair.first,
                        span: repair.span,
                        k: repair.k as u64,
                        seed: repair.seed,
                        coded: repair.coded,
                        brief: repair.brief,
                        uncut: repair.uncut,
                    };
                    if let Some(bytes) = self.send_own(vec![frame], Vec::new()) {
                        out.push(bytes);
                    }
                    continue;
                }
                let now_ms = self.now_ms();
                match self.conn.poll_packet(1100, now_ms) {
                    Some(packet) => {
                        data_sent += 1;
                        let frames: Vec<stream_wire::Frame> =
                            packet.frames.iter().map(convert_conn_frame).collect();
                        if let Some(bytes) = self.send_own(frames, packet.sent) {
                            out.push(bytes);
                        }
                    }
                    None => {
                        if self.report_pending {
                            if let Some(tally) = self.build_tally() {
                                if let Ok(bytes) =
                                    stream_wire::encode_packet(&[tally], None)
                                {
                                    out.push(self.wrap(bytes));
                                }
                            }
                            self.report_pending = false;
                            self.conn.report_sent();
                        }
                        break;
                    }
                }
            }
            out
        }

        fn send_own(
            &mut self,
            mut frames: Vec<stream_wire::Frame>,
            sent: Vec<SentFrame>,
        ) -> Option<Vec<u8>> {
            let report = if self.report_pending {
                self.build_tally()
            } else {
                None
            };
            let pn = self.next_pn;
            let kinds: Vec<crate::stream_stripe::FrameKind> = frames
                .iter()
                .map(|f| match f {
                    stream_wire::Frame::Ping => crate::stream_stripe::FrameKind::Ping,
                    stream_wire::Frame::Repair { .. } => {
                        crate::stream_stripe::FrameKind::Repair
                    }
                    _ => crate::stream_stripe::FrameKind::Other,
                })
                .collect();
            let (is_member, must) = crate::stream_stripe::member_of_kinds(&kinds);
            let now_ms = self.now_ms();
            if is_member {
                let caps = PathCaps::default();
                let assignment = self.sender.assignment(
                    pn,
                    false,
                    false,
                    0,
                    now_ms,
                    &caps,
                    self.loss.share(),
                    false,
                );
                frames.push(stream_wire::Frame::Member {
                    index: assignment.index as u64,
                    off: pn - assignment.first,
                    brief: false,
                });
            }
            let watermark = self.sender.watermark(pn);
            let report_frames: Vec<stream_wire::Frame> =
                report.iter().cloned().collect();
            let bytes = stream_wire::encode_packet(
                &report_frames,
                Some((pn, pn - watermark, &frames)),
            )
            .ok()?;
            if is_member {
                let own = stream_wire::own_part(&bytes).to_vec();
                self.sender.add(
                    pn,
                    own,
                    bytes.len(),
                    must,
                    false,
                    false,
                    false,
                    false,
                    0,
                    now_ms,
                );
                self.last_member_at = Some(Instant::now());
            }
            self.sent.insert(pn, sent);
            self.next_pn += 1;
            if report.is_some() {
                self.report_pending = false;
                self.conn.report_sent();
            }
            Some(self.wrap(bytes))
        }

        fn build_tally(&mut self) -> Option<stream_wire::Frame> {
            let top = self.receiver.top();
            if top == 0 {
                return None;
            }
            let next = self.receiver.next_missing();
            let (held, more) = self.receiver.held_report(32);
            Some(stream_wire::Frame::Tally(stream_wire::Tally {
                largest: top,
                settled: next,
                next,
                more,
                stripes: held
                    .into_iter()
                    .map(|h| stream_wire::HeldStripe {
                        first: h.first,
                        whole: h.whole,
                        packets: h.packets as u64,
                        repairs: h.repairs as u64,
                    })
                    .collect(),
            }))
        }

        fn wrap(&mut self, packet: Vec<u8>) -> Vec<u8> {
            // Token is learned from the client's first STREAM frame
            // via on_packet's caller; tests set it through the
            // frame handler below. Default keeps the frame shape.
            wire::encode_stream_frame(self.token.unwrap_or(0x8000_0001), &packet)
        }
    }

    #[tokio::test]
    async fn tcp_echo_through_mock_gateway() {
        let psk = [42u8; 32];
        let (server, tx, rx) = mock_gateway(psk);
        let mut cfg = node();
        cfg.server = server.ip().to_string();
        cfg.server_port = server.port();
        let validated = validate(&cfg).unwrap();
        let client = Client::with_psk_memory(validated, psk, server, tx, rx).await;

        let mut stream =
            tokio::time::timeout(Duration::from_secs(10), client.dial("203.0.113.7", 80))
                .await
                .expect("dial must not hang")
                .expect("dial through mock gateway");

        stream.write_all(b"hello tsubasa").await.unwrap();
        let mut got = [0u8; 13];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut got))
            .await
            .expect("echo must not hang")
            .unwrap();
        assert_eq!(&got, b"hello tsubasa");

        // Larger transfer: segmentation, windows, reassembly.
        let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        let (mut rd, mut wr) = tokio::io::split(stream);
        let payload2 = payload.clone();
        let writer = tokio::spawn(async move {
            wr.write_all(&payload2).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let mut received = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(20), rd.read_exact(&mut received))
            .await
            .expect("bulk echo must not hang")
            .unwrap();
        assert_eq!(received, payload);
        writer.await.unwrap();
        // Peer closes after our FIN: clean EOF.
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), rd.read_to_end(&mut tail))
            .await
            .expect("EOF must arrive")
            .unwrap();
        assert!(tail.is_empty());
    }

    #[test]
    fn validate_stream_modes() {
        assert_eq!(validate(&node()).unwrap().stream, StreamMode::Off);
        for (value, mode) in [
            ("off", StreamMode::Off),
            ("auto", StreamMode::Auto),
            ("require", StreamMode::Require),
            (" AUTO ", StreamMode::Auto),
        ] {
            let mut n = node();
            n.stream = value.into();
            assert_eq!(validate(&n).unwrap().stream, mode, "{value}");
        }
        // Announced capabilities: off is zero (byte-identical
        // handshake), auto/require announce bit 3 only.
        assert_eq!(StreamMode::Off.announced_capabilities(), 0);
        assert_eq!(StreamMode::Auto.announced_capabilities(), wire::CAP_STREAM);
        assert_eq!(
            StreamMode::Require.announced_capabilities(),
            wire::CAP_STREAM
        );
    }

    /// Stream echo through the mock: client announces bit 3 only,
    /// OPEN carries the original host name (mock asserts), bytes
    /// echo both ways including a bulk transfer, half-close EOFs.
    #[tokio::test]
    async fn stream_echo_through_mock_gateway() {
        for mode in ["auto", "require"] {
            let psk = [44u8; 32];
            let (server, tx, rx) = mock_gateway_opts(
                psk,
                false,
                0,
                wire::CAP_STREAM,
                (1 << 3) | (1 << 15),
                true,
                Some("echo.example:80"),
            );
            let mut cfg = node();
            cfg.server = server.ip().to_string();
            cfg.server_port = server.port();
            cfg.stream = mode.into();
            let validated = validate(&cfg).unwrap();
            let client =
                Client::with_psk_memory(validated, psk, server, tx, rx).await;
            let mut stream = tokio::time::timeout(
                Duration::from_secs(10),
                client.dial_target(
                    "echo.example",
                    Some(Ipv4Addr::new(203, 0, 113, 7)),
                    80,
                ),
            )
            .await
            .expect("stream dial must not hang")
            .expect("stream dial through mock gateway");
            stream.write_all(b"hello stream").await.unwrap();
            let mut got = [0u8; 12];
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut got))
                .await
                .expect("stream echo must not hang")
                .unwrap();
            assert_eq!(&got, b"hello stream", "{mode}");

            let payload: Vec<u8> =
                (0..256 * 1024u32).map(|i| (i % 251) as u8).collect();
            let (mut rd, mut wr) = tokio::io::split(stream);
            let payload2 = payload.clone();
            let writer = tokio::spawn(async move {
                wr.write_all(&payload2).await.unwrap();
                wr.shutdown().await.unwrap();
            });
            let mut received = vec![0u8; payload.len()];
            tokio::time::timeout(Duration::from_secs(20), rd.read_exact(&mut received))
                .await
                .expect("stream bulk echo must not hang")
                .unwrap();
            assert_eq!(received, payload, "{mode}");
            writer.await.unwrap();
            let mut tail = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), rd.read_to_end(&mut tail))
                .await
                .expect("stream EOF must arrive")
                .unwrap();
            assert!(tail.is_empty(), "{mode}");
        }
    }

    /// Auto with a peer that does not negotiate bit 3 falls back to
    /// the IP-packet path (mock gateway TCP echo), even though the
    /// client announced bit 3.
    #[tokio::test]
    async fn stream_auto_falls_back_without_bit3() {
        let psk = [45u8; 32];
        let (server, tx, rx) = mock_gateway_opts(
            psk,
            false,
            0,
            wire::CAP_STREAM,
            1 << 15, // no CapStream
            false,
            None,
        );
        let mut cfg = node();
        cfg.server = server.ip().to_string();
        cfg.server_port = server.port();
        cfg.stream = "auto".into();
        let validated = validate(&cfg).unwrap();
        let client = Client::with_psk_memory(validated, psk, server, tx, rx).await;
        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_target("echo.example", Some(Ipv4Addr::new(203, 0, 113, 7)), 80),
        )
        .await
        .expect("fallback dial must not hang")
        .expect("fallback dial through mock gateway");
        stream.write_all(b"hello fallback").await.unwrap();
        let mut got = [0u8; 14];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut got))
            .await
            .expect("fallback echo must not hang")
            .unwrap();
        assert_eq!(&got, b"hello fallback");
    }

    /// Require with a peer that does not negotiate bit 3 fails the
    /// dial instead of falling back.
    #[tokio::test]
    async fn stream_require_fails_without_bit3() {
        let psk = [46u8; 32];
        let (server, tx, rx) =
            mock_gateway_opts(psk, false, 0, wire::CAP_STREAM, 0, false, None);
        let mut cfg = node();
        cfg.server = server.ip().to_string();
        cfg.server_port = server.port();
        cfg.stream = "require".into();
        let validated = validate(&cfg).unwrap();
        let client = Client::with_psk_memory(validated, psk, server, tx, rx).await;
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_target("echo.example", Some(Ipv4Addr::new(203, 0, 113, 7)), 80),
        )
        .await
        .expect("require dial must resolve");
        let err = match result {
            Ok(_) => panic!("require without bit 3 must fail"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("bit 3"), "{err}");
    }

    /// Stream echo under WAN-like impairment (30ms each way, 3%
    /// loss both directions): stripe repair + TALLY + PTO must
    /// still deliver every byte.
    #[tokio::test]
    async fn stream_echo_under_loss() {
        let psk = [47u8; 32];
        let (server, to_server, from_server) = mock_gateway_opts(
            psk,
            false,
            0,
            wire::CAP_STREAM,
            1 << 3,
            true,
            Some("echo.example:80"),
        );
        let (client_tx, impair_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        impair(impair_rx, to_server, 30, 30, 0x1234567);
        let (impair_tx, client_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        impair(from_server, impair_tx, 30, 30, 0x89abcdef);
        let mut cfg = node();
        cfg.server = server.ip().to_string();
        cfg.server_port = server.port();
        cfg.stream = "auto".into();
        let validated = validate(&cfg).unwrap();
        let client =
            Client::with_psk_memory(validated, psk, server, client_tx, client_rx).await;
        let mut stream = tokio::time::timeout(
            Duration::from_secs(15),
            client.dial_target("echo.example", Some(Ipv4Addr::new(203, 0, 113, 7)), 80),
        )
        .await
        .expect("lossy stream dial must not hang")
        .expect("lossy stream dial");
        let payload: Vec<u8> = (0..256 * 1024u32).map(|i| (i % 251) as u8).collect();
        let (mut rd, mut wr) = tokio::io::split(stream);
        let payload2 = payload.clone();
        let writer = tokio::spawn(async move {
            wr.write_all(&payload2).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let mut received = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(60), rd.read_exact(&mut received))
            .await
            .expect("lossy stream echo must not hang")
            .unwrap();
        assert_eq!(received, payload);
        writer.await.unwrap();
    }

    /// UDP stays on the IP-packet path in stream auto mode.
    #[tokio::test]
    async fn udp_echo_in_stream_auto_mode() {
        let psk = [48u8; 32];
        let (server, tx, rx) =
            mock_gateway_opts(psk, false, 0, wire::CAP_STREAM, 1 << 3, true, None);
        let mut cfg = node();
        cfg.server = server.ip().to_string();
        cfg.server_port = server.port();
        cfg.stream = "auto".into();
        let validated = validate(&cfg).unwrap();
        let client = Client::with_psk_memory(validated, psk, server, tx, rx).await;
        let session = client.dial_udp().await.unwrap();
        session
            .send_to("203.0.113.7", 53, b"hello udp auto")
            .await
            .unwrap();
        let (src, payload) = tokio::time::timeout(Duration::from_secs(10), session.recv_from())
            .await
            .expect("udp reply must not hang")
            .unwrap();
        assert_eq!(src, SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 53));
        assert_eq!(payload, b"hello udp auto");
    }

    #[test]
    fn udp_packet_roundtrip_and_checksum() {
        let pkt = build_udp_packet(
            Ipv4Addr::new(10, 9, 0, 5),
            49152,
            SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53),
            b"dns-query",
        );
        assert_eq!(ip_checksum(&pkt[..20]), 0);
        let (src, dst_port, payload) = parse_udp_packet(&pkt).unwrap();
        assert_eq!(src, SocketAddrV4::new(Ipv4Addr::new(10, 9, 0, 5), 49152));
        assert_eq!(dst_port, 53);
        assert_eq!(payload, b"dns-query");
        assert!(parse_udp_packet(&pkt[..20]).is_none());
    }

    #[tokio::test]
    async fn udp_echo_through_mock_gateway() {
        let psk = [43u8; 32];
        let (server, tx, rx) = mock_gateway(psk);
        let mut cfg = node();
        cfg.server = server.ip().to_string();
        cfg.server_port = server.port();
        let validated = validate(&cfg).unwrap();
        let client = Client::with_psk_memory(validated, psk, server, tx, rx).await;
        let session = client.dial_udp().await.unwrap();
        session
            .send_to("203.0.113.7", 53, b"hello udp")
            .await
            .unwrap();
        let (src, payload) = tokio::time::timeout(Duration::from_secs(10), session.recv_from())
            .await
            .expect("udp reply must not hang")
            .unwrap();
        assert_eq!(src, SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 53));
        assert_eq!(payload, b"hello udp");
        // Second datagram on the same session (demux by port).
        session.send_to("203.0.113.7", 53, b"again").await.unwrap();
        let (_, payload) = tokio::time::timeout(Duration::from_secs(10), session.recv_from())
            .await
            .expect("second udp reply")
            .unwrap();
        assert_eq!(payload, b"again");
    }

    #[tokio::test]
    async fn dial_wrong_password_times_out_cleanly() {
        let (server, tx, rx) = mock_gateway([1u8; 32]);
        let mut cfg = node();
        cfg.server = server.ip().to_string();
        cfg.server_port = server.port();
        let validated = validate(&cfg).unwrap();
        // Wrong psk: the mock's response will not authenticate; the
        // dial must fail with a handshake error, not hang or panic.
        // (Shorten by racing against a generous bound: the client
        // deadline is 15s, so just check it eventually errors.)
        let client = Client::with_psk_memory(validated, [2u8; 32], server, tx, rx).await;
        let result = tokio::time::timeout(Duration::from_secs(20), client.dial("203.0.113.7", 80))
            .await
            .expect("dial must resolve");
        assert!(result.is_err());
    }

    fn impair(
        mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
        tx: mpsc::UnboundedSender<Vec<u8>>,
        delay_ms: u64,
        loss_permille: u64,
        mut seed: u64,
    ) {
        tokio::spawn(async move {
            while let Some(dg) = rx.recv().await {
                seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                if seed % 1000 < loss_permille { continue; }
                let jitter = seed % 20;
                let tx = tx.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay_ms + jitter)).await;
                    let _ = tx.send(dg);
                });
            }
        });
    }

    /// WAN simulation: 150ms each way (~300ms RTT + jitter), loss,
    /// bulk download. Run: cargo test -p aero-tsubasa wan_download -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn wan_download_simulation() {
        let scenarios: Vec<(bool, u64)> = match std::env::var("WAN_SCENARIOS") {
                Ok(v) => v.split(',').filter_map(|p| { let mut it = p.split(':'); Some((it.next()? == "1", it.next()?.parse().ok()?)) }).collect(),
                Err(_) => vec![(true, 0), (true, 10), (true, 30), (false, 10), (false, 30)],
            };
            for (fec_down, loss) in scenarios {
            let psk = [77u8; 32];
            let bytes: usize = std::env::var("WAN_BYTES").ok().and_then(|v| v.parse().ok()).unwrap_or(2_000_000);
            let (server, to_server, from_server) = mock_gateway_opts(psk, fec_down, bytes, 0, 1 << 3, false, None);
            let (client_tx, impair_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            impair(impair_rx, to_server, 150, loss, 0x1234567);
            let (impair_tx, client_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            impair(from_server, impair_tx, 150, loss, 0x89abcdef);
            let mut cfg = node();
            cfg.server = server.ip().to_string();
            cfg.server_port = server.port();
            let validated = validate(&cfg).unwrap();
            let client = Client::with_psk_memory(validated, psk, server, client_tx, client_rx).await;
            let start = Instant::now();
            let mut stream = tokio::time::timeout(Duration::from_secs(30), client.dial("203.0.113.7", 80))
                .await.expect("dial timeout").expect("dial");
            stream.write_all(b"DOWNLOAD\n").await.unwrap();
            let mut received = vec![0u8; bytes];
            let ok = tokio::time::timeout(Duration::from_secs(90), async {
                let mut off = 0;
                while off < bytes {
                    let n = stream.read(&mut received[off..]).await?;
                    if n == 0 { break; }
                    off += n;
                    if off % 262144 < n { println!("  progress {off}B at {:.2}s", start.elapsed().as_secs_f64()); }
                }
                Ok::<usize, std::io::Error>(off)
            }).await;
            let secs = start.elapsed().as_secs_f64();
            match ok {
                Ok(Ok(_)) => println!("fec={fec_down} loss={}%% {bytes}B in {secs:.2}s = {:.0} KB/s", loss as f64 / 10.0, bytes as f64 / secs / 1024.0),
                other => println!("fec={fec_down} loss={}%% FAILED after {secs:.2}s: {:?}", loss as f64 / 10.0, other.map(|r| r.map(|_| ()))),
            }
        }
    }
}
