//! WireGuard endpoint outbound (batch A), WARP-capable.
//!
//! Selection (per audit): boringtun 0.7.1 `noise::Tunn` only (Noise
//! IKpsk2 handshake, transport crypto, timers, cookie replies) +
//! smoltcp userspace TCP + hand-built UDP IP packets, all owned by a
//! single task per peer so Tunn/smoltcp state needs no locks.
//!
//! Reserved bytes: boringtun has no API for the 3 reserved bytes and
//! its packet parser reads the type as u32 LE, so a WARP reply with
//! non-zero reserved bytes would be rejected as InvalidPacket.
//! Therefore every outbound packet gets `reserved` written into
//! bytes 1..4 before sending, and every inbound packet has bytes
//! 1..4 zeroed before decapsulate. (Standard WireGuard peers use
//! reserved=[0,0,0], which is a no-op both ways.)
//!
//! Config shapes:
//! - sing-box endpoint: `{type:wireguard, tag, mtu, address:[prefix],
//!   private_key, listen_port, peers:[{address, port, public_key,
//!   pre_shared_key, allowed_ips:[prefix],
//!   persistent_keepalive_interval, reserved:[b,b,b]}]}`.
//!   `system:true` is rejected loudly (no system interface here).
//! - legacy outbound: `{type:wireguard, server, server_port,
//!   local_address, private_key, peer_public_key, pre_shared_key,
//!   reserved, mtu, allowed_ips, persistent_keepalive}`.
//! Multiple peers: destination is routed to the peer with the longest
//! matching allowed_ips prefix; no match is a clear error. Each peer
//! gets its own tunnel task/stack over the shared local addresses.
//! detour is rejected loudly.
use crate::config::{BoxErr, Outbound};
use crate::stream::{base64_decode, boxed, random_bytes, BoxStream};
use boringtun::noise::{Tunn, TunnResult};
use serde_json::Value;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Clone)]
pub struct WgPeer {
    pub address: String,
    pub port: u16,
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub allowed_ips: Vec<(IpAddr, u8)>,
    pub keepalive: Option<u16>,
    pub reserved: [u8; 3],
}

#[derive(Debug, Clone)]
pub struct WgConfig {
    pub tag: String,
    pub mtu: usize,
    pub addresses: Vec<(IpAddr, u8)>,
    pub private_key: [u8; 32],
    pub listen_port: Option<u16>,
    pub peers: Vec<WgPeer>,
}

fn key32(value: Option<&Value>, what: &str, tag: &str) -> Result<[u8; 32], BoxErr> {
    let s = value
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("wireguard {tag}: missing {what}"))?;
    let bytes = base64_decode(s)
        .map_err(|_| format!("wireguard {tag}: {what} is not valid base64"))?;
    bytes
        .try_into()
        .map_err(|_| format!("wireguard {tag}: {what} must decode to 32 bytes").into())
}

fn parse_prefix(s: &str, tag: &str, what: &str) -> Result<(IpAddr, u8), BoxErr> {
    let (ip, prefix) = match s.trim().split_once('/') {
        Some((ip, p)) => (
            ip.parse::<IpAddr>()
                .map_err(|_| format!("wireguard {tag}: bad {what} {s:?}"))?,
            p.parse::<u8>()
                .map_err(|_| format!("wireguard {tag}: bad {what} prefix {s:?}"))?,
        ),
        None => {
            let ip = s
                .trim()
                .parse::<IpAddr>()
                .map_err(|_| format!("wireguard {tag}: bad {what} {s:?}"))?;
            (ip, if ip.is_ipv4() { 32 } else { 128 })
        }
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(format!("wireguard {tag}: {what} prefix /{prefix} too large for {ip}").into());
    }
    Ok((ip, prefix))
}

fn prefix_list(v: Option<&Value>, tag: &str, what: &str) -> Result<Vec<(IpAddr, u8)>, BoxErr> {
    let mut items: Vec<String> = Vec::new();
    match v {
        Some(Value::String(s)) => {
            items.extend(s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()))
        }
        Some(Value::Array(a)) => {
            for it in a {
                match it.as_str() {
                    Some(s) => items.push(s.to_string()),
                    None => return Err(format!("wireguard {tag}: {what} entries must be strings").into()),
                }
            }
        }
        Some(_) => return Err(format!("wireguard {tag}: {what} must be a string or list").into()),
        None => {}
    }
    items.iter().map(|s| parse_prefix(s, tag, what)).collect()
}

fn parse_reserved(v: Option<&Value>, tag: &str) -> Result<[u8; 3], BoxErr> {
    match v {
        None | Some(Value::Null) => Ok([0, 0, 0]),
        Some(Value::Array(a)) => {
            if a.len() != 3 {
                return Err(format!(
                    "wireguard {tag}: reserved must be 3 bytes, got {}",
                    a.len()
                )
                .into());
            }
            let mut out = [0u8; 3];
            for (i, it) in a.iter().enumerate() {
                out[i] = it
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| format!("wireguard {tag}: reserved[{i}] is not a byte"))?;
            }
            Ok(out)
        }
        Some(Value::String(s)) => {
            // Clash-style base64 reserved.
            let bytes = base64_decode(s)
                .map_err(|_| format!("wireguard {tag}: reserved is not valid base64"))?;
            bytes
                .try_into()
                .map_err(|_| format!("wireguard {tag}: reserved must decode to 3 bytes").into())
        }
        Some(_) => Err(format!("wireguard {tag}: reserved must be [b,b,b]").into()),
    }
}

impl WgConfig {
    pub fn from_outbound(o: &Outbound) -> Result<WgConfig, BoxErr> {
        let tag = o.tag().to_string();
        if let Some(detour) = o.extra.get("detour").and_then(Value::as_str) {
            if !detour.is_empty() {
                return Err(format!(
                    "wireguard {tag}: detour ({detour}) is not supported"
                )
                .into());
            }
        }
        if o.extra.get("system").and_then(Value::as_bool) == Some(true) {
            return Err(format!(
                "wireguard {tag}: system interface is not supported (userspace endpoint only)"
            )
            .into());
        }
        let private_key = key32(o.extra.get("private_key"), "private_key", &tag)?;
        let mtu = o
            .extra
            .get("mtu")
            .and_then(Value::as_u64)
            .map(|m| m as usize)
            .unwrap_or(1408);
        if !(576..=9000).contains(&mtu) {
            return Err(format!("wireguard {tag}: mtu {mtu} out of range 576..=9000").into());
        }
        let mut peers = Vec::new();
        let addresses;
        if let Some(peer_list) = o.extra.get("peers").and_then(Value::as_array) {
            addresses = prefix_list(o.extra.get("address"), &tag, "address")?;
            if peer_list.is_empty() {
                return Err(format!("wireguard {tag}: peers is empty").into());
            }
            for (i, p) in peer_list.iter().enumerate() {
                let allowed = prefix_list(p.get("allowed_ips"), &tag, "allowed_ips")?;
                if allowed.is_empty() {
                    return Err(format!(
                        "wireguard {tag}: peers[{i}] missing allowed_ips"
                    )
                    .into());
                }
                peers.push(WgPeer {
                    address: p
                        .get("address")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    port: p.get("port").and_then(Value::as_u64).unwrap_or(0) as u16,
                    public_key: key32(p.get("public_key"), "peers.public_key", &tag)?,
                    preshared_key: match p.get("pre_shared_key") {
                        Some(v) if v.as_str().map(|s| !s.is_empty()).unwrap_or(false) => {
                            Some(key32(Some(v), "peers.pre_shared_key", &tag)?)
                        }
                        _ => None,
                    },
                    allowed_ips: allowed,
                    keepalive: p
                        .get("persistent_keepalive_interval")
                        .and_then(Value::as_u64)
                        .filter(|k| *k > 0)
                        .map(|k| k.min(65535) as u16),
                    reserved: parse_reserved(p.get("reserved"), &tag)?,
                });
            }
        } else {
            // Legacy outbound shape.
            addresses = prefix_list(
                o.extra.get("local_address").or_else(|| o.extra.get("address")),
                &tag,
                "local_address",
            )?;
            let mut allowed = prefix_list(o.extra.get("allowed_ips"), &tag, "allowed_ips")?;
            if allowed.is_empty() {
                allowed = vec![
                    (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                ];
            }
            peers.push(WgPeer {
                address: o.server.clone().unwrap_or_default(),
                port: o.server_port.unwrap_or(0),
                public_key: key32(o.extra.get("peer_public_key"), "peer_public_key", &tag)?,
                preshared_key: match o.extra.get("pre_shared_key") {
                    Some(v) if v.as_str().map(|s| !s.is_empty()).unwrap_or(false) => {
                        Some(key32(Some(v), "pre_shared_key", &tag)?)
                    }
                    _ => None,
                },
                allowed_ips: allowed,
                keepalive: o
                    .extra
                    .get("persistent_keepalive")
                    .and_then(Value::as_u64)
                    .filter(|k| *k > 0)
                    .map(|k| k.min(65535) as u16),
                reserved: parse_reserved(o.extra.get("reserved"), &tag)?,
            });
        }
        if addresses.is_empty() {
            return Err(format!("wireguard {tag}: missing address/local_address").into());
        }
        for (i, peer) in peers.iter().enumerate() {
            if peer.address.is_empty() || peer.port == 0 {
                return Err(format!(
                    "wireguard {tag}: peers[{i}] missing address/port (endpoint-less peers cannot be dialed)"
                )
                .into());
            }
        }
        Ok(WgConfig {
            tag,
            mtu,
            addresses,
            private_key,
            listen_port: o
                .extra
                .get("listen_port")
                .and_then(Value::as_u64)
                .filter(|p| *p > 0)
                .map(|p| p as u16),
            peers,
        })
    }

    fn peer_for(&self, dest: IpAddr) -> Option<usize> {
        let mut best: Option<(u8, usize)> = None;
        for (i, peer) in self.peers.iter().enumerate() {
            for (net, prefix) in &peer.allowed_ips {
                if prefix_contains(*net, *prefix, dest) {
                    if best.map(|(p, _)| *prefix > p).unwrap_or(true) {
                        best = Some((*prefix, i));
                    }
                }
            }
        }
        best.map(|(_, i)| i)
    }
}

pub fn prefix_contains(net: IpAddr, prefix: u8, addr: IpAddr) -> bool {
    match (net, addr) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix.min(32));
            (u32::from(net) & mask) == (u32::from(addr) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix.min(128));
            (u128::from(net) & mask) == (u128::from(addr) & mask)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Manual UDP IP packets
// ---------------------------------------------------------------------------

fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn build_udp_packet(src: IpAddr, src_port: u16, dst: SocketAddr, data: &[u8]) -> Vec<u8> {
    // IP/UDP length fields are u16 (v4 total includes the IP header);
    // oversize payloads return empty, which callers treat as drop.
    let max = match src {
        IpAddr::V4(_) => 65535 - 20 - 8,
        IpAddr::V6(_) => 65535 - 8,
    };
    if data.len() > max {
        return Vec::new();
    }
    match (src, dst.ip()) {
        (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) => {
            let total = 20 + 8 + data.len();
            let mut pkt = vec![0u8; total];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            pkt[6] = 0x40; // DF
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&src_ip.octets());
            pkt[16..20].copy_from_slice(&dst_ip.octets());
            let csum = ip_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&csum.to_be_bytes());
            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
            pkt[24..26].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
            pkt[28..].copy_from_slice(data);
            let mut pseudo = Vec::with_capacity(12 + 8 + data.len());
            pseudo.extend_from_slice(&src_ip.octets());
            pseudo.extend_from_slice(&dst_ip.octets());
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
        (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) => {
            let payload_len = 8 + data.len();
            let mut pkt = vec![0u8; 40 + payload_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&src_ip.octets());
            pkt[24..40].copy_from_slice(&dst_ip.octets());
            pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
            pkt[42..44].copy_from_slice(&dst.port().to_be_bytes());
            pkt[44..46].copy_from_slice(&(payload_len as u16).to_be_bytes());
            pkt[48..].copy_from_slice(data);
            let mut pseudo = Vec::with_capacity(40 + payload_len);
            pseudo.extend_from_slice(&src_ip.octets());
            pseudo.extend_from_slice(&dst_ip.octets());
            pseudo.extend_from_slice(&(payload_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 17]);
            pseudo.extend_from_slice(&pkt[40..]);
            let mut ucsum = ip_checksum(&pseudo);
            if ucsum == 0 {
                ucsum = 0xffff;
            }
            pkt[46..48].copy_from_slice(&ucsum.to_be_bytes());
            pkt
        }
        _ => Vec::new(),
    }
}

/// Parse an IP/UDP packet: (source, destination port, payload).
pub fn parse_udp_packet(packet: &[u8]) -> Option<(SocketAddr, u16, Vec<u8>)> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 28 || packet[9] != 17 {
                return None;
            }
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || packet.len() < ihl + 8 {
                return None;
            }
            // Fragmented packets are not reassembled here.
            let frag = u16::from_be_bytes(packet[6..8].try_into().ok()?);
            if frag & 0x3fff != 0 {
                return None;
            }
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let udp = &packet[ihl..];
            let src_port = u16::from_be_bytes(udp[0..2].try_into().ok()?);
            let dst_port = u16::from_be_bytes(udp[2..4].try_into().ok()?);
            let len = u16::from_be_bytes(udp[4..6].try_into().ok()?) as usize;
            if len < 8 || ihl + len > packet.len() {
                return None;
            }
            Some((
                SocketAddr::new(IpAddr::V4(src), src_port),
                dst_port,
                udp[8..len].to_vec(),
            ))
        }
        6 => {
            if packet.len() < 48 || packet[6] != 17 {
                return None;
            }
            let src: [u8; 16] = packet[8..24].try_into().ok()?;
            let udp = &packet[40..];
            let src_port = u16::from_be_bytes(udp[0..2].try_into().ok()?);
            let dst_port = u16::from_be_bytes(udp[2..4].try_into().ok()?);
            let len = u16::from_be_bytes(udp[4..6].try_into().ok()?) as usize;
            if len < 8 || 40 + len > packet.len() {
                return None;
            }
            Some((
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src)), src_port),
                dst_port,
                udp[8..len].to_vec(),
            ))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// smoltcp device
// ---------------------------------------------------------------------------

struct VirtDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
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
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = Some(64);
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

// ---------------------------------------------------------------------------
// Stream / UDP session handles
// ---------------------------------------------------------------------------

struct FlowControl {
    buffered: AtomicUsize,
    waker: Mutex<Option<Waker>>,
}
const WRITE_CAP: usize = 256 * 1024;

enum Cmd {
    Dial {
        dst: SocketAddr,
        reply: oneshot::Sender<Result<WgStream, BoxErr>>,
    },
    UdpOpen2 {
        reply: oneshot::Sender<(u64, mpsc::Receiver<(String, Vec<u8>)>)>,
    },
    Data { id: u64, bytes: Vec<u8> },
    CloseWrite { id: u64 },
    Drop { id: u64 },
    UdpSend { id: u64, dst: SocketAddr, data: Vec<u8> },
    UdpDrop { id: u64 },
}

pub struct WgStream {
    id: u64,
    cmd: mpsc::UnboundedSender<Cmd>,
    rx: mpsc::Receiver<Vec<u8>>,
    read_buf: VecDeque<u8>,
    flow: Arc<FlowControl>,
    write_closed: bool,
}

impl AsyncRead for WgStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_buf.is_empty() {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => self.read_buf.extend(chunk),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = self.read_buf.len().min(buf.remaining());
        let chunk: Vec<u8> = self.read_buf.drain(..n).collect();
        buf.put_slice(&chunk);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for WgStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "wireguard stream write side closed",
            )));
        }
        if self.flow.buffered.load(Ordering::Relaxed) > WRITE_CAP {
            *self.flow.waker.lock().unwrap() = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let chunk = buf[..buf.len().min(64 * 1024)].to_vec();
        let n = chunk.len();
        self.flow.buffered.fetch_add(n, Ordering::Relaxed);
        if self.cmd.send(Cmd::Data { id: self.id, bytes: chunk }).is_err() {
            self.flow.buffered.fetch_sub(n, Ordering::Relaxed);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "wireguard tunnel task gone",
            )));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            let _ = self.cmd.send(Cmd::CloseWrite { id: self.id });
        }
        Poll::Ready(Ok(()))
    }
}
impl Drop for WgStream {
    fn drop(&mut self) {
        let _ = self.cmd.send(Cmd::Drop { id: self.id });
    }
}

pub struct WgUdpSessionInner {
    id: u64,
    cmd: mpsc::UnboundedSender<Cmd>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(String, Vec<u8>)>>,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    peer: Arc<PeerClient>,
}

impl Drop for WgUdpSessionInner {
    fn drop(&mut self) {
        let _ = self.cmd.send(Cmd::UdpDrop { id: self.id });
    }
}

impl WgUdpSessionInner {
    pub async fn send_to(&self, host: &str, port: u16, data: &[u8]) -> Result<(), BoxErr> {
        // Destination must be an IP (resolved by outbound.rs); the
        // tunnel has no DNS of its own.
        let ip: IpAddr = host.parse().map_err(|_| {
            format!("wireguard udp destination {host} is not an IP (resolve first)")
        })?;
        let _ = (self.local_v4, self.local_v6, &self.peer);
        self.cmd
            .send(Cmd::UdpSend {
                id: self.id,
                dst: SocketAddr::new(ip, port),
                data: data.to_vec(),
            })
            .map_err(|_| "wireguard tunnel task gone".into())
    }
    pub async fn recv_from(&self) -> Result<(String, Vec<u8>), BoxErr> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| "wireguard udp session closed".into())
    }
}

// ---------------------------------------------------------------------------
// Peer task: single owner of Tunn + smoltcp stack
// ---------------------------------------------------------------------------

struct Conn {
    handle: SocketHandle,
    to_app: Option<mpsc::Sender<Vec<u8>>>,
    pending_out: Option<Vec<u8>>,
    inbox: VecDeque<Vec<u8>>,
    flow: Arc<FlowControl>,
    reply: Option<oneshot::Sender<Result<WgStream, BoxErr>>>,
    stream: Option<WgStream>,
    close_write: bool,
    dropped: bool,
    drop_deadline: Option<Instant>,
    connect_deadline: Instant,
}

struct UdpSess {
    local_port: u16,
    to_app: mpsc::Sender<(String, Vec<u8>)>,
    last_active: Instant,
}

/// Write the 3 reserved bytes into a WireGuard packet header
/// (bytes 1..4) just before it goes on the wire. boringtun always
/// emits zeroes there; WARP peers identify the client by these
/// bytes, so every outbound packet type (handshake, transport,
/// keepalive, cookie reply) must carry them.
pub fn stamp_reserved(packet: &mut [u8], reserved: [u8; 3]) {
    if packet.len() >= 4 {
        packet[1] = reserved[0];
        packet[2] = reserved[1];
        packet[3] = reserved[2];
    }
}

/// Validate reserved bytes on an inbound packet. WARP echoes the
/// client's reserved bytes on replies; a non-zero value that does
/// not match the configured reserved bytes is not our session and
/// the packet is dropped. An all-zero reply is accepted (standard
/// WireGuard peers, and servers that do not echo, send zeroes).
pub fn inbound_reserved_ok(datagram: &[u8], reserved: [u8; 3]) -> bool {
    if datagram.len() < 4 || reserved == [0, 0, 0] {
        return datagram.len() >= 4;
    }
    let got = [datagram[1], datagram[2], datagram[3]];
    got == reserved || got == [0, 0, 0]
}

struct PeerTask {
    tag: String,
    cfg: WgConfig,
    peer: WgPeer,
    server_addr: SocketAddr,
    udp: UdpSocket,
    tunn: Tunn,
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    iface: Interface,
    device: VirtDevice,
    sockets: SocketSet<'static>,
    conns: HashMap<u64, Conn>,
    udp_sessions: HashMap<u64, UdpSess>,
    next_id: u64,
    next_local_port: u16,
    epoch: Instant,
    handshake_done: bool,
}

impl PeerTask {
    fn new_tunn(cfg: &WgConfig, peer: &WgPeer) -> Tunn {
        let index = (u32::from_be_bytes(random_bytes(4).try_into().unwrap()) & 0x00ff_ffff).max(1);
        Tunn::new(
            boringtun::x25519::StaticSecret::from(cfg.private_key),
            boringtun::x25519::PublicKey::from(peer.public_key),
            peer.preshared_key,
            peer.keepalive,
            index,
            None,
        )
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_millis(self.epoch.elapsed().as_millis() as i64)
    }

    fn local_ip_for(&self, dest: IpAddr) -> Option<IpAddr> {
        self.cfg
            .addresses
            .iter()
            .map(|(ip, _)| *ip)
            .find(|ip| ip.is_ipv4() == dest.is_ipv4())
    }

    async fn send_wire(&self, packet: &mut [u8]) {
        stamp_reserved(packet, self.peer.reserved);
        let _ = self.udp.send_to(packet, self.server_addr).await;
    }

    async fn run(mut self, mut cmd_rx: mpsc::UnboundedReceiver<Cmd>) {
        let mut buf = vec![0u8; 65535];
        let mut dst = vec![0u8; 65535 + 64];
        loop {
            let timeout = self.loop_timeout();
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(cmd) => self.handle_cmd(cmd),
                        None => break,
                    }
                }
                received = self.udp.recv_from(&mut buf) => {
                    if let Ok((len, from)) = received {
                        if from.ip() == self.server_addr.ip() {
                            let datagram = buf[..len].to_vec();
                            self.handle_datagram(&datagram, &mut dst).await;
                            for _ in 0..512 {
                                match self.udp.try_recv_from(&mut buf) {
                                    Ok((len, from)) if from.ip() == self.server_addr.ip() => {
                                        let datagram = buf[..len].to_vec();
                                        self.handle_datagram(&datagram, &mut dst).await;
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(timeout) => {}
            }
            self.timers(&mut dst).await;
            self.service_stack(&mut dst).await;
        }
    }

    fn loop_timeout(&mut self) -> Duration {
        let mut timeout = Duration::from_millis(250);
        if !self.conns.is_empty() || !self.udp_sessions.is_empty() {
            timeout = Duration::from_millis(20);
        }
        if let Some(delay) = self.iface.poll_delay(self.now(), &self.sockets) {
            let d = Duration::from_micros(delay.total_micros());
            timeout = timeout.min(d.max(Duration::from_millis(1)));
        }
        timeout
    }

    async fn handle_datagram(&mut self, datagram: &[u8], dst: &mut [u8]) {
        if datagram.len() < 4 {
            return;
        }
        if !inbound_reserved_ok(datagram, self.peer.reserved) {
            eprintln!(
                "[aero-core] wireguard {}: dropping packet with mismatched reserved bytes {:?} (expected {:?})",
                self.tag,
                &datagram[1..4],
                self.peer.reserved
            );
            return;
        }
        // Zero reserved bytes: boringtun rejects non-zero reserved.
        let mut cleaned;
        let input: &[u8] = if datagram[1..4] != [0, 0, 0] {
            cleaned = datagram.to_vec();
            cleaned[1] = 0;
            cleaned[2] = 0;
            cleaned[3] = 0;
            &cleaned
        } else {
            datagram
        };
        let mut current: Vec<u8> = input.to_vec();
        loop {
            match self.tunn.decapsulate(Some(self.server_addr.ip()), &current, dst) {
                TunnResult::Done => break,
                TunnResult::Err(e) => {
                    eprintln!("[aero-core] wireguard {}: decapsulate error: {e:?}", self.tag);
                    break;
                }
                TunnResult::WriteToNetwork(packet) => {
                    let mut packet = packet.to_vec();
                    self.send_wire(&mut packet).await;
                    if !self.handshake_done {
                        self.handshake_done = true;
                        eprintln!(
                            "[aero-core] wireguard {}: handshake complete with {}",
                            self.tag, self.server_addr
                        );
                    }
                    current = Vec::new(); // drain queued packets
                }
                TunnResult::WriteToTunnelV4(packet, _src) => {
                    let packet = packet.to_vec();
                    self.handle_inner_packet(packet);
                    current = Vec::new();
                }
                TunnResult::WriteToTunnelV6(packet, _src) => {
                    let packet = packet.to_vec();
                    self.handle_inner_packet(packet);
                    current = Vec::new();
                }
            }
            if current.is_empty() {
                // One empty decapsulate drains one queued packet; loop
                // until Done, but avoid spinning forever.
                match self.tunn.decapsulate(None, &[], dst) {
                    TunnResult::WriteToNetwork(packet) => {
                        let mut packet = packet.to_vec();
                        self.send_wire(&mut packet).await;
                        continue;
                    }
                    _ => break,
                }
            }
        }
    }

    fn handle_inner_packet(&mut self, packet: Vec<u8>) {
        if let Some((src, dst_port, payload)) = parse_udp_packet(&packet) {
            let mut delivered = false;
            for sess in self.udp_sessions.values_mut() {
                if sess.local_port == dst_port {
                    sess.last_active = Instant::now();
                    let _ = sess.to_app.try_send((src.to_string(), payload.clone()));
                    delivered = true;
                    break;
                }
            }
            if delivered {
                return;
            }
        }
        if self.device.rx.len() < 1024 {
            self.device.rx.push_back(packet);
        }
    }

    fn handle_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Dial { dst, reply } => {
                let id = self.next_id;
                self.next_id += 1;
                let (to_app_tx, to_app_rx) = mpsc::channel::<Vec<u8>>(64);
                let flow = Arc::new(FlowControl {
                    buffered: AtomicUsize::new(0),
                    waker: Mutex::new(None),
                });
                let stream = WgStream {
                    id,
                    cmd: self.cmd_tx.clone(),
                    rx: to_app_rx,
                    read_buf: VecDeque::new(),
                    flow: flow.clone(),
                    write_closed: false,
                };
                let mut socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; 2 * 1024 * 1024]),
                    tcp::SocketBuffer::new(vec![0u8; 1024 * 1024]),
                );
                socket.set_congestion_control(tcp::CongestionControl::Cubic);
                let handle = self.sockets.add(socket);
                let local_port = self.alloc_local_port();
                let remote = match dst.ip() {
                    IpAddr::V4(ip) => IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from(ip.octets())), dst.port()),
                    IpAddr::V6(ip) => IpEndpoint::new(IpAddress::Ipv6(Ipv6Address::from(ip.octets())), dst.port()),
                };
                let connect_result = {
                    let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                    socket.set_nagle_enabled(false);
                    socket.set_ack_delay(None);
                    let cx = self.iface.context();
                    socket.connect(cx, remote, local_port)
                };
                if let Err(e) = connect_result {
                    self.sockets.remove(handle);
                    let _ = reply.send(Err(format!("wireguard dial {dst}: {e}").into()));
                    return;
                }
                self.conns.insert(
                    id,
                    Conn {
                        handle,
                        to_app: Some(to_app_tx),
                        pending_out: None,
                        inbox: VecDeque::new(),
                        flow,
                        reply: Some(reply),
                        stream: Some(stream),
                        close_write: false,
                        dropped: false,
                        drop_deadline: None,
                        connect_deadline: Instant::now() + Duration::from_secs(20),
                    },
                );
            }
            Cmd::UdpOpen2 { reply } => {
                let id = self.next_id;
                self.next_id += 1;
                let local_port = self.alloc_local_port();
                let (tx, rx) = mpsc::channel::<(String, Vec<u8>)>(256);
                self.udp_sessions.insert(
                    id,
                    UdpSess {
                        local_port,
                        to_app: tx,
                        last_active: Instant::now(),
                    },
                );
                let _ = reply.send((id, rx));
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
                        conn.reply = None;
                        conn.stream = None;
                    }
                }
            }
            Cmd::UdpSend { id, dst, data } => {
                let local_port = self.udp_sessions.get_mut(&id).map(|sess| {
                    sess.last_active = Instant::now();
                    sess.local_port
                });
                if let (Some(local_port), Some(src)) =
                    (local_port, self.local_ip_for(dst.ip()))
                {
                    let packet = build_udp_packet(src, local_port, dst, &data);
                    if !packet.is_empty() && self.device.tx.len() < 1024 {
                        self.device.tx.push_back(packet);
                    }
                }
            }
            Cmd::UdpDrop { id } => {
                self.udp_sessions.remove(&id);
            }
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

    async fn timers(&mut self, dst: &mut [u8]) {
        match self.tunn.update_timers(dst) {
            TunnResult::WriteToNetwork(packet) => {
                let mut packet = packet.to_vec();
                self.send_wire(&mut packet).await;
            }
            TunnResult::Err(e) => {
                // boringtun Tunn expires permanently (handshake gave
                // up / reject-after-time); recreate it so the next
                // packet starts a fresh handshake.
                eprintln!(
                    "[aero-core] wireguard {}: tunnel expired ({e:?}), recreating",
                    self.tag
                );
                self.tunn = Self::new_tunn(&self.cfg, &self.peer);
                self.handshake_done = false;
            }
            _ => {}
        }
        let now = Instant::now();
        let expired: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.reply.is_some() && now >= c.connect_deadline)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            if let Some(mut conn) = self.conns.remove(&id) {
                self.sockets.get_mut::<tcp::Socket>(conn.handle).abort();
                self.sockets.remove(conn.handle);
                if let Some(reply) = conn.reply.take() {
                    let _ = reply.send(Err(format!(
                        "wireguard {}: tcp connect timed out (handshake or peer unreachable)",
                        self.tag
                    )
                    .into()));
                }
            }
        }
        self.udp_sessions
            .retain(|_, sess| now.duration_since(sess.last_active) < Duration::from_secs(300));
    }

    async fn service_stack(&mut self, dst: &mut [u8]) {
        // Move app data into sockets, poll iface, drain device tx
        // through the tunnel, move socket data to apps.
        let ids: Vec<u64> = self.conns.keys().copied().collect();
        for id in &ids {
            let (handle, close_write) = {
                let conn = &self.conns[id];
                (conn.handle, conn.close_write)
            };
            loop {
                let chunk = {
                    let conn = self.conns.get_mut(id).unwrap();
                    match conn.inbox.front() {
                        Some(c) => c.clone(),
                        None => break,
                    }
                };
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                if !socket.can_send() {
                    break;
                }
                match socket.send_slice(&chunk) {
                    Ok(n) if n > 0 => {
                        let conn = self.conns.get_mut(id).unwrap();
                        conn.flow.buffered.fetch_sub(n, Ordering::Relaxed);
                        if conn.flow.buffered.load(Ordering::Relaxed) <= WRITE_CAP {
                            if let Some(waker) = conn.flow.waker.lock().unwrap().take() {
                                waker.wake();
                            }
                        }
                        if n == chunk.len() {
                            conn.inbox.pop_front();
                        } else {
                            conn.inbox.front_mut().unwrap().drain(..n);
                        }
                    }
                    _ => break,
                }
            }
            let (close_write, dropped, reply_pending) = {
                let conn = &self.conns[id];
                (close_write, conn.dropped, conn.reply.is_some())
            };
            if (close_write || dropped) && !reply_pending {
                let conn = self.conns.get(id).unwrap();
                if conn.inbox.is_empty() {
                    let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                    if socket.state() == tcp::State::Established
                        || socket.state() == tcp::State::CloseWait
                    {
                        // FIN to the peer: completes CloseWait ->
                        // LastAck after the app half-closes/drops
                        // (e.g. copy_bidirectional saw our EOF and
                        // shut down the client side).
                        socket.close();
                    }
                }
            }
        }

        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);

        // Encapsulate outgoing IP packets.
        while let Some(packet) = self.device.tx.pop_front() {
            match self.tunn.encapsulate(&packet, dst) {
                TunnResult::WriteToNetwork(out) => {
                    let mut out = out.to_vec();
                    self.send_wire(&mut out).await;
                }
                TunnResult::Err(e) => {
                    eprintln!("[aero-core] wireguard {}: encapsulate error: {e:?}", self.tag);
                }
                _ => {}
            }
        }

        // Deliver established streams + read socket data.
        let mut remove = Vec::new();
        for id in ids {
            let Some(conn) = self.conns.get_mut(&id) else {
                continue;
            };
            let handle = conn.handle;
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            if conn.reply.is_some() {
                match socket.state() {
                    tcp::State::Established | tcp::State::CloseWait => {
                        let reply = conn.reply.take().unwrap();
                        let stream = conn.stream.take().unwrap();
                        let _ = reply.send(Ok(stream));
                    }
                    tcp::State::Closed => {
                        let reply = conn.reply.take().unwrap();
                        conn.stream = None;
                        let _ = reply.send(Err(format!(
                            "wireguard {}: tcp connect refused/reset by peer",
                            self.tag
                        )
                        .into()));
                        remove.push(id);
                        continue;
                    }
                    _ => {}
                }
            }
            // Read available data to app (bounded channel + pending).
            loop {
                if conn.pending_out.is_none() {
                    let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                    if !socket.can_recv() {
                        break;
                    }
                    let mut buf = vec![0u8; 65536];
                    match socket.recv_slice(&mut buf) {
                        Ok(n) if n > 0 => {
                            buf.truncate(n);
                            conn.pending_out = Some(buf);
                        }
                        _ => break,
                    }
                }
                let pending = conn.pending_out.take().unwrap();
                match &conn.to_app {
                    Some(tx) => match tx.try_send(pending) {
                        Ok(()) => continue,
                        Err(mpsc::error::TrySendError::Full(p)) => {
                            conn.pending_out = Some(p);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(p)) => {
                            conn.pending_out = Some(p);
                            conn.to_app = None;
                            break;
                        }
                    },
                    None => {
                        conn.pending_out = Some(pending);
                        break;
                    }
                }
            }
            // EOF to the app once the peer has closed (FIN/RST) and
            // every buffered byte has been handed to the channel.
            // Without this, a peer that sends data+FIN (HTTP
            // Connection: close) leaves copy_bidirectional waiting
            // forever: data arrives but the SOCKS client never sees
            // EOF. Dropping the sender still delivers queued chunks
            // before poll_read reports EOF.
            {
                let socket = self.sockets.get::<tcp::Socket>(handle);
                if conn.to_app.is_some()
                    && conn.pending_out.is_none()
                    && !socket.may_recv()
                    && !socket.can_recv()
                    && !matches!(
                        socket.state(),
                        tcp::State::SynSent | tcp::State::SynReceived | tcp::State::Listen
                    )
                {
                    conn.to_app = None;
                }
            }
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            let state = socket.state();
            let done = state == tcp::State::Closed
                || (conn.dropped
                    && conn
                        .drop_deadline
                        .map(|d| Instant::now() >= d)
                        .unwrap_or(false));
            if done {
                if state != tcp::State::Closed {
                    socket.abort();
                }
                remove.push(id);
            }
        }
        for id in remove {
            if let Some(conn) = self.conns.remove(&id) {
                self.sockets.remove(conn.handle);
            }
        }
        // Poll again so ACKs/FINs generated above leave promptly.
        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        while let Some(packet) = self.device.tx.pop_front() {
            match self.tunn.encapsulate(&packet, dst) {
                TunnResult::WriteToNetwork(out) => {
                    let mut out = out.to_vec();
                    self.send_wire(&mut out).await;
                }
                _ => {}
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

pub struct PeerClient {
    cmd: mpsc::UnboundedSender<Cmd>,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
}

impl PeerClient {
    async fn dial_tcp(&self, dst: SocketAddr) -> Result<BoxStream, BoxErr> {
        let (reply, rx) = oneshot::channel();
        self.cmd
            .send(Cmd::Dial { dst, reply })
            .map_err(|_| "wireguard tunnel task gone")?;
        let stream = rx
            .await
            .map_err(|_| "wireguard tunnel task gone")??;
        Ok(boxed(stream))
    }
}

pub struct WgClient {
    cfg: WgConfig,
    peers: Vec<Arc<PeerClient>>,
}

impl WgClient {
    /// `peer_addrs` are pre-resolved by outbound.rs (kernel DNS).
    pub async fn new(cfg: WgConfig, peer_addrs: Vec<SocketAddr>) -> Result<Arc<WgClient>, BoxErr> {
        if peer_addrs.len() != cfg.peers.len() {
            return Err("wireguard: peer address count mismatch".into());
        }
        let mut peers = Vec::new();
        for (peer, server_addr) in cfg.peers.iter().zip(peer_addrs) {
            let bind: SocketAddr = if server_addr.is_ipv6() {
                format!("[::]:{}", cfg.listen_port.unwrap_or(0)).parse().unwrap()
            } else {
                format!("0.0.0.0:{}", cfg.listen_port.unwrap_or(0)).parse().unwrap()
            };
            let udp = UdpSocket::bind(bind)
                .await
                .map_err(|e| format!("wireguard {}: udp bind {bind}: {e}", cfg.tag))?;
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<Cmd>();
            let epoch = Instant::now();
            let mut device = VirtDevice {
                rx: VecDeque::new(),
                tx: VecDeque::new(),
                mtu: cfg.mtu,
            };
            let mut iface = Interface::new(
                IfaceConfig::new(HardwareAddress::Ip),
                &mut device,
                SmolInstant::from_millis(0),
            );
            let mut local_v4 = None;
            let mut local_v6 = None;
            iface.update_ip_addrs(|addrs| {
                for (ip, prefix) in &cfg.addresses {
                    let cidr = match ip {
                        IpAddr::V4(v4) => IpCidr::new(IpAddress::Ipv4(Ipv4Address::from(v4.octets())), *prefix),
                        IpAddr::V6(v6) => IpCidr::new(IpAddress::Ipv6(Ipv6Address::from(v6.octets())), *prefix),
                    };
                    let _ = addrs.push(cidr);
                }
            });
            for (ip, _) in &cfg.addresses {
                match ip {
                    IpAddr::V4(v4) => local_v4 = Some(*v4),
                    IpAddr::V6(v6) => local_v6 = Some(*v6),
                }
            }
            // Medium-IP point-to-point: gateway value is not used on
            // the wire, a default route just needs to exist.
            if let Some(v4) = local_v4 {
                let _ = iface
                    .routes_mut()
                    .add_default_ipv4_route(Ipv4Address::from(v4.octets()));
            }
            if let Some(v6) = local_v6 {
                let _ = iface
                    .routes_mut()
                    .add_default_ipv6_route(Ipv6Address::from(v6.octets()));
            }
            let tunn = PeerTask::new_tunn(&cfg, peer);
            let task = PeerTask {
                tag: cfg.tag.clone(),
                cfg: cfg.clone(),
                peer: peer.clone(),
                server_addr,
                udp,
                tunn,
                cmd_tx: cmd_tx.clone(),
                iface,
                device,
                sockets: SocketSet::new(Vec::new()),
                conns: HashMap::new(),
                udp_sessions: HashMap::new(),
                next_id: 1,
                next_local_port: 49152,
                epoch,
                handshake_done: false,
            };
            tokio::spawn(task.run(cmd_rx));
            eprintln!(
                "[aero-core] wireguard {}: peer {} mtu {} reserved {:?} keepalive {:?}",
                cfg.tag, server_addr, cfg.mtu, peer.reserved, peer.keepalive
            );
            peers.push(Arc::new(PeerClient {
                cmd: cmd_tx.clone(),
                local_v4,
                local_v6,
            }));
        }
        Ok(Arc::new(WgClient { cfg, peers }))
    }

    pub fn config(&self) -> &WgConfig {
        &self.cfg
    }

    pub async fn dial_tcp(&self, host: &str, port: u16) -> Result<BoxStream, BoxErr> {
        let ip: IpAddr = host.parse().map_err(|_| {
            format!("wireguard destination {host} is not an IP (resolve first)")
        })?;
        let idx = self.cfg.peer_for(ip).ok_or_else(|| {
            format!(
                "wireguard {}: no peer allowed_ips matches {ip}",
                self.cfg.tag
            )
        })?;
        self.peers[idx].dial_tcp(SocketAddr::new(ip, port)).await
    }

    pub async fn dial_udp(self: &Arc<Self>) -> Result<Arc<WgUdpSession>, BoxErr> {
        Ok(Arc::new(WgUdpSession {
            client: self.clone(),
            inner: tokio::sync::Mutex::new(None),
        }))
    }

    async fn dial_udp_for(
        self: &Arc<Self>,
        dest: IpAddr,
    ) -> Result<Arc<WgUdpSessionInner>, BoxErr> {
        let idx = self.cfg.peer_for(dest).ok_or_else(|| {
            format!(
                "wireguard {}: no peer allowed_ips matches {dest}",
                self.cfg.tag
            )
        })?;
        let peer = self.peers[idx].clone();
        let (id_tx, id_rx) = oneshot::channel::<(u64, mpsc::Receiver<(String, Vec<u8>)>)>();
        peer.cmd
            .send(Cmd::UdpOpen2 { reply: id_tx })
            .map_err(|_| "wireguard tunnel task gone")?;
        let (id, rx) = id_rx.await.map_err(|_| "wireguard tunnel task gone")?;
        Ok(Arc::new(WgUdpSessionInner {
            id,
            cmd: peer.cmd.clone(),
            rx: tokio::sync::Mutex::new(rx),
            local_v4: peer.local_v4,
            local_v6: peer.local_v6,
            peer,
        }))
    }
}

/// UDP session handle: peer is selected by the first packet's
/// destination (allowed_ips longest-prefix), session created lazily.
pub struct WgUdpSession {
    client: Arc<WgClient>,
    inner: tokio::sync::Mutex<Option<Arc<WgUdpSessionInner>>>,
}

impl WgUdpSession {
    pub async fn send_to(&self, host: &str, port: u16, data: &[u8]) -> Result<(), BoxErr> {
        let ip: IpAddr = host.parse().map_err(|_| {
            format!("wireguard udp destination {host} is not an IP (resolve first)")
        })?;
        let inner = {
            let mut guard = self.inner.lock().await;
            match guard.as_ref() {
                Some(existing) => existing.clone(),
                None => {
                    let created = self.client.dial_udp_for(ip).await?;
                    *guard = Some(created.clone());
                    created
                }
            }
        };
        inner.send_to(host, port, data).await
    }
    pub async fn recv_from(&self) -> Result<(String, Vec<u8>), BoxErr> {
        loop {
            let inner = self.inner.lock().await.clone();
            match inner {
                Some(inner) => return inner.recv_from().await,
                None => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    const PRIV: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const PUB: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn endpoint_config_parse() {
        let c = Config::parse(&format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
               "endpoints":[{{"type":"wireguard","tag":"warp","mtu":1280,
                 "address":["172.16.0.2/32","2606:4700:110:1234::2/128"],
                 "private_key":"{PRIV}",
                 "peers":[{{"address":"engage.cloudflareclient.com","port":2408,
                   "public_key":"{PUB}","allowed_ips":["0.0.0.0/0","::/0"],
                   "persistent_keepalive_interval":25,"reserved":[1,2,3]}}]}}],
               "route":{{"final":"warp"}}}}"#
        ))
        .unwrap();
        // Endpoint is converted to an outbound by config layer.
        let o = c.outbound("warp").expect("endpoint as outbound");
        let cfg = WgConfig::from_outbound(o).unwrap();
        assert_eq!(cfg.mtu, 1280);
        assert_eq!(cfg.addresses.len(), 2);
        assert_eq!(cfg.peers[0].reserved, [1, 2, 3]);
        assert_eq!(cfg.peers[0].keepalive, Some(25));
        assert_eq!(cfg.peer_for("8.8.8.8".parse().unwrap()), Some(0));
        assert_eq!(cfg.peer_for("2606:4700::1".parse().unwrap()), Some(0));
    }

    #[test]
    fn legacy_config_and_rejects() {
        let c = Config::parse(&format!(
            r#"{{"outbounds":[{{"type":"wireguard","tag":"wg","server":"192.0.2.1","server_port":51820,
               "local_address":"10.0.0.2/32","private_key":"{PRIV}","peer_public_key":"{PUB}",
               "reserved":[9,9,9]}}],"route":{{"final":"wg"}}}}"#
        ))
        .unwrap();
        let cfg = WgConfig::from_outbound(c.outbound("wg").unwrap()).unwrap();
        assert_eq!(cfg.peers[0].reserved, [9, 9, 9]);
        assert_eq!(cfg.mtu, 1408);

        let bad = Config::parse(&format!(
            r#"{{"outbounds":[{{"type":"wireguard","tag":"wg","server":"x","server_port":1,
               "local_address":"10.0.0.2/32","private_key":"{PRIV}","peer_public_key":"{PUB}",
               "reserved":[1,2]}}],"route":{{"final":"wg"}}}}"#
        ))
        .unwrap();
        assert!(WgConfig::from_outbound(bad.outbound("wg").unwrap()).is_err());
    }

    #[test]
    fn udp_packet_roundtrip() {
        let pkt = build_udp_packet(
            "172.16.0.2".parse().unwrap(),
            12345,
            "8.8.8.8:53".parse().unwrap(),
            b"dnsquery",
        );
        let (src, dst_port, payload) = parse_udp_packet(&pkt).unwrap();
        assert_eq!(src.to_string(), "172.16.0.2:12345");
        assert_eq!(dst_port, 53);
        assert_eq!(payload, b"dnsquery");
        let pkt6 = build_udp_packet(
            "2606:4700:110::2".parse().unwrap(),
            12345,
            "[2606:4700:4700::1111]:53".parse().unwrap(),
            b"dnsquery",
        );
        let (src, dst_port, payload) = parse_udp_packet(&pkt6).unwrap();
        assert_eq!(dst_port, 53);
        assert_eq!(payload, b"dnsquery");
        assert!(src.to_string().contains("2606"));
        // Oversize payloads are dropped, not length-truncated.
        assert!(build_udp_packet(
            "172.16.0.2".parse().unwrap(),
            12345,
            "8.8.8.8:53".parse().unwrap(),
            &vec![0u8; 65508],
        )
        .is_empty());
    }

    #[test]
    fn reserved_stamp_and_inbound_check() {
        let mut pkt = vec![4u8, 0, 0, 0, 1, 2, 3];
        stamp_reserved(&mut pkt, [1, 2, 3]);
        assert_eq!(pkt, vec![4, 1, 2, 3, 1, 2, 3]);
        // WARP reply echoing our reserved bytes: accepted.
        assert!(inbound_reserved_ok(&pkt, [1, 2, 3]));
        // Zero reply (peer does not echo): accepted.
        assert!(inbound_reserved_ok(&[4, 0, 0, 0, 9], [1, 2, 3]));
        // Non-zero mismatch: not our session, dropped.
        assert!(!inbound_reserved_ok(&[4, 9, 9, 9, 9], [1, 2, 3]));
        // Standard peer: anything with zero reserved accepted,
        // short packets rejected.
        assert!(inbound_reserved_ok(&[4, 0, 0, 0], [0, 0, 0]));
        assert!(!inbound_reserved_ok(&[4, 0], [1, 2, 3]));
        // Stamp is a no-op for standard peers / short buffers.
        let mut pkt2 = vec![1u8, 0, 0, 0];
        stamp_reserved(&mut pkt2, [0, 0, 0]);
        assert_eq!(pkt2, vec![1, 0, 0, 0]);
    }

    #[test]
    fn prefix_matching() {
        assert!(prefix_contains("0.0.0.0".parse().unwrap(), 0, "8.8.8.8".parse().unwrap()));
        assert!(prefix_contains("10.0.0.0".parse().unwrap(), 8, "10.1.2.3".parse().unwrap()));
        assert!(!prefix_contains("10.0.0.0".parse().unwrap(), 8, "11.1.2.3".parse().unwrap()));
        assert!(!prefix_contains("::".parse().unwrap(), 0, "8.8.8.8".parse().unwrap()));
    }
}
