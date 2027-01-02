//! TUN inbound (batch B, v0.10.0): Linux /dev/net/tun via tun-rs,
//! userspace TCP/UDP stack on smoltcp (the one supported `stack`,
//! named "gvisor" after sing-box; "system"/"mixed" fail in check).
//!
//! Manual mode only (`auto_route: false`, the default): we create the
//! device, assign its configured addresses and bring it up, and run
//! the stack. We never touch the routing table, policy rules or
//! firewall — the operator adds whatever routes should enter the TUN
//! (e.g. one test prefix for bypass verification). `auto_route: true`
//! is an explicit check/run error until implemented, never a silent
//! no-op. Assigning the device address makes the kernel add the
//! connected subnet route for that address, as with sing-box.
//!
//! TCP: a SYN to an unknown flow creates a smoltcp listen socket bound
//! to the destination (any_ip interface), then the flow is sniffed
//! (first chunk), routed and relayed like other inbounds; FakeIP
//! domain recovery happens in route_and_dial. UDP: per-flow sessions
//! routed once (hijack-dns / node UDP session / direct socket), reply
//! packets are crafted back into the TUN. ICMP echo is answered
//! locally. Fragmented packets are dropped (no reassembly in v1).
use crate::config::{BoxErr, Config, Inbound};
use crate::inbound::{route_and_dial, Context, DialOutcome};
use crate::router::{Destination, RouteAction};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskCtx, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};

#[derive(Clone, Debug)]
pub struct TunConfig {
    pub interface_name: String,
    pub addresses: Vec<(IpAddr, u8)>,
    pub mtu: u16,
    pub udp_timeout: Duration,
}

fn parse_cidr(s: &str) -> Result<(IpAddr, u8), BoxErr> {
    let (ip, prefix) = s
        .rsplit_once('/')
        .ok_or_else(|| format!("tun address {s:?} is not CIDR (want e.g. 172.19.0.1/30)"))?;
    let ip: IpAddr = ip.parse().map_err(|_| format!("tun address {s:?}: bad IP"))?;
    let prefix: u8 = prefix.parse().map_err(|_| format!("tun address {s:?}: bad prefix"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(format!("tun address {s:?}: prefix > {max}").into());
    }
    Ok((ip, prefix))
}

pub fn parse_tun_config(ib: &Inbound) -> Result<TunConfig, BoxErr> {
    let tag = ib.tag.as_deref().unwrap_or("tun");
    let extra = &ib.extra;
    if let Some(stack) = extra.get("stack").and_then(|v| v.as_str()) {
        if stack != "gvisor" {
            return Err(format!(
                "tun inbound {tag}: stack {stack:?} not supported (only \"gvisor\" userspace stack in this build; system/mixed need sing-box-aero)"
            )
            .into());
        }
    }
    if extra.get("auto_route").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(format!(
            "tun inbound {tag}: auto_route:true not implemented (manual mode only: auto_route:false + operator routes; refusing to silently skip route setup)"
        )
        .into());
    }
    if extra.get("strict_route").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(format!(
            "tun inbound {tag}: strict_route requires auto_route, not implemented"
        )
        .into());
    }
    let interface_name = extra
        .get("interface_name")
        .and_then(|v| v.as_str())
        .unwrap_or("aero-tun")
        .to_string();
    if interface_name.is_empty() || interface_name.len() > 15 || interface_name.contains('/') {
        return Err(format!("tun inbound {tag}: bad interface_name {interface_name:?} (1-15 chars)").into());
    }
    let mut addresses = Vec::new();
    match extra.get("address") {
        Some(serde_json::Value::String(s)) => addresses.push(parse_cidr(s)?),
        Some(serde_json::Value::Array(a)) => {
            for v in a {
                let s = v.as_str().ok_or("tun address entries must be strings")?;
                addresses.push(parse_cidr(s)?);
            }
        }
        _ => {}
    }
    if addresses.is_empty() {
        addresses.push((IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 30));
    }
    let mtu = extra.get("mtu").and_then(|v| v.as_u64()).unwrap_or(9000) as u16;
    if !(576..=16384).contains(&mtu) {
        return Err(format!("tun inbound {tag}: mtu {mtu} out of range 576..=16384").into());
    }
    let udp_timeout = extra
        .get("udp_timeout")
        .and_then(|v| v.as_str())
        .and_then(|s| s.strip_suffix('s'))
        .and_then(|n| n.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(300));
    Ok(TunConfig { interface_name, addresses, mtu, udp_timeout })
}

pub fn validate_tun_inbounds(cfg: &Config) -> Result<(), BoxErr> {
    for ib in &cfg.inbounds {
        if ib.kind == "tun" {
            parse_tun_config(ib)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Packet parsing / crafting
// ---------------------------------------------------------------------------

struct IpPacket<'a> {
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    payload: &'a [u8],
}

fn parse_ip(packet: &[u8]) -> Option<IpPacket<'_>> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = (packet[0] & 0x0f) as usize * 4;
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if frag & 0x3fff != 0 {
                return None; // fragmented: dropped in v1
            }
            if ihl < 20 || packet.len() < ihl || total < ihl {
                return None;
            }
            Some(IpPacket {
                src: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
                dst: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
                protocol: packet[9],
                payload: &packet[ihl..total.min(packet.len())],
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let next = packet[6];
            if next == 44 {
                return None; // fragment header
            }
            Some(IpPacket {
                src: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
                dst: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
                protocol: next,
                payload: &packet[40..(40 + payload_len).min(packet.len())],
            })
        }
        _ => None,
    }
}

fn checksum(data: &[u8]) -> u16 {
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

fn build_ip_packet(src: IpAddr, dst: IpAddr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = 20 + payload.len();
            let mut pkt = Vec::with_capacity(total);
            pkt.push(0x45);
            pkt.push(0);
            pkt.extend_from_slice(&(total as u16).to_be_bytes());
            pkt.extend_from_slice(&[0, 0, 0x40, 0]); // id, DF
            pkt.push(64);
            pkt.push(protocol);
            pkt.extend_from_slice(&[0, 0]);
            pkt.extend_from_slice(&s.octets());
            pkt.extend_from_slice(&d.octets());
            let csum = checksum(&pkt);
            pkt[10..12].copy_from_slice(&csum.to_be_bytes());
            pkt.extend_from_slice(payload);
            pkt
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut pkt = Vec::with_capacity(40 + payload.len());
            pkt.extend_from_slice(&[0x60, 0, 0, 0]);
            pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            pkt.push(protocol);
            pkt.push(64);
            pkt.extend_from_slice(&s.octets());
            pkt.extend_from_slice(&d.octets());
            pkt.extend_from_slice(payload);
            pkt
        }
        _ => Vec::new(),
    }
}

fn build_udp_packet(src: SocketAddr, dst: SocketAddr, data: &[u8]) -> Vec<u8> {
    // UDP length is u16; oversize payloads cannot be represented
    // (callers already treat an empty packet as "drop").
    if data.len() > 65535 - 8 {
        return Vec::new();
    }
    let mut udp = Vec::with_capacity(8 + data.len());
    udp.extend_from_slice(&src.port().to_be_bytes());
    udp.extend_from_slice(&dst.port().to_be_bytes());
    udp.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(data);
    // checksum over pseudo-header + udp
    let mut pseudo = Vec::new();
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.push(0);
            pseudo.push(17);
            pseudo.extend_from_slice(&(udp.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.extend_from_slice(&(udp.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 17]);
        }
        _ => return Vec::new(),
    }
    pseudo.extend_from_slice(&udp);
    let mut csum = checksum(&pseudo);
    if csum == 0 {
        csum = 0xffff;
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    build_ip_packet(src.ip(), dst.ip(), 17, &udp)
}

fn icmp_echo_reply(packet: &[u8], ip: &IpPacket) -> Option<Vec<u8>> {
    let payload = ip.payload;
    match (ip.protocol, payload.first()?) {
        (1, 8) => {
            // ICMPv4 echo request -> reply, checksum recomputed
            let mut icmp = payload.to_vec();
            icmp[0] = 0;
            icmp[2] = 0;
            icmp[3] = 0;
            let csum = checksum(&icmp);
            icmp[2..4].copy_from_slice(&csum.to_be_bytes());
            Some(build_ip_packet(ip.dst, ip.src, 1, &icmp))
        }
        (58, 128) => {
            let mut icmp = payload.to_vec();
            icmp[0] = 129;
            icmp[2] = 0;
            icmp[3] = 0;
            let mut pseudo = Vec::new();
            if let (IpAddr::V6(s), IpAddr::V6(d)) = (ip.dst, ip.src) {
                pseudo.extend_from_slice(&s.octets());
                pseudo.extend_from_slice(&d.octets());
                pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
                pseudo.extend_from_slice(&[0, 0, 0, 58]);
            }
            pseudo.extend_from_slice(&icmp);
            let csum = checksum(&pseudo);
            icmp[2..4].copy_from_slice(&csum.to_be_bytes());
            let _ = packet;
            Some(build_ip_packet(ip.dst, ip.src, 58, &icmp))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// smoltcp device over packet queues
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
// Flow relay channels
// ---------------------------------------------------------------------------

enum Cmd {
    TcpCloseWrite { id: u64 },
    TcpAbort { id: u64 },
    Inject(Vec<u8>),
}

/// AsyncRead/Write over the stack task channels (one TCP flow).
struct FlowStream {
    id: u64,
    cmd: mpsc::UnboundedSender<Cmd>,
    /// Bounded per-flow write channel: poll_write backpressures the
    /// relay when the stack cannot drain into the smoltcp socket,
    /// instead of queueing unboundedly / silently dropping bytes
    /// past an inbox cap (which corrupted the TCP stream).
    data_tx: mpsc::Sender<Vec<u8>>,
    write_waker: Arc<Mutex<Option<Waker>>>,
    wake: Arc<Notify>,
    rx: mpsc::Receiver<Vec<u8>>,
    read_buf: VecDeque<u8>,
    write_closed: bool,
}
impl AsyncRead for FlowStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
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
impl AsyncWrite for FlowStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut TaskCtx<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "tun flow closed")));
        }
        // try_send + waker registration (tokio mpsc has no
        // poll_reserve). Register then retry once so a drain racing
        // the registration cannot lose the wakeup: if the retry
        // still finds the channel full, the next drain that frees a
        // slot will see the stored waker.
        for attempt in 0..2 {
            match self.data_tx.try_send(buf.to_vec()) {
                Ok(()) => {
                    self.wake.notify_one();
                    return Poll::Ready(Ok(buf.len()));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    if attempt == 0 {
                        *self.write_waker.lock().unwrap() = Some(cx.waker().clone());
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "tun flow closed",
                    )));
                }
            }
        }
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            let _ = self.cmd.send(Cmd::TcpCloseWrite { id: self.id });
        }
        Poll::Ready(Ok(()))
    }
}
impl Drop for FlowStream {
    fn drop(&mut self) {
        let _ = self.cmd.send(Cmd::TcpCloseWrite { id: self.id });
    }
}

struct TcpFlow {
    handle: SocketHandle,
    to_relay: Option<mpsc::Sender<Vec<u8>>>,
    data_rx: mpsc::Receiver<Vec<u8>>,
    write_waker: Arc<Mutex<Option<Waker>>>,
    inbox: VecDeque<u8>,
    close_write: bool,
    last_active: Instant,
}

struct UdpFlow {
    tx: mpsc::Sender<Vec<u8>>,
    last_active: Instant,
}

pub async fn serve_tun(cfg: TunConfig, tag: String, ctx: Arc<Context>) -> Result<(), BoxErr> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cfg, tag, ctx);
        return Err("tun inbound is Linux-only in this build".into());
    }
    #[cfg(target_os = "linux")]
    {
        let mut builder = tun_rs::DeviceBuilder::new()
            .name(cfg.interface_name.clone())
            .mtu(cfg.mtu);
        for (ip, prefix) in &cfg.addresses {
            builder = match ip {
                IpAddr::V4(v4) => builder.ipv4(*v4, *prefix, None),
                IpAddr::V6(v6) => builder.ipv6(*v6, *prefix),
            };
        }
        let device = builder
            .build_async()
            .map_err(|e| format!("tun inbound {tag}: create {}: {e} (needs CAP_NET_ADMIN/root)", cfg.interface_name))?;
        eprintln!(
            "[aero-core] tun inbound {tag} device {} mtu {} addresses {:?} (manual route mode, stack gvisor)",
            cfg.interface_name, cfg.mtu, cfg.addresses
        );
        run_stack(Arc::new(device), cfg, tag, ctx).await
    }
}

async fn run_stack(
    device: Arc<tun_rs::AsyncDevice>,
    cfg: TunConfig,
    tag: String,
    ctx: Arc<Context>,
) -> Result<(), BoxErr> {
    let epoch = Instant::now();
    let mut virt = VirtDevice { rx: VecDeque::new(), tx: VecDeque::new(), mtu: cfg.mtu as usize };
    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut virt, SmolInstant::from_millis(0));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        for (ip, prefix) in &cfg.addresses {
            let cidr = match ip {
                IpAddr::V4(v4) => IpCidr::new(IpAddress::Ipv4(Ipv4Address::from(v4.octets())), *prefix),
                IpAddr::V6(v6) => IpCidr::new(IpAddress::Ipv6(Ipv6Address::from(v6.octets())), *prefix),
            };
            let _ = addrs.push(cidr);
        }
    });
    // Default routes inside the stack only (not the kernel table).
    for (ip, _) in &cfg.addresses {
        match ip {
            IpAddr::V4(v4) => {
                let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::from(v4.octets()));
            }
            IpAddr::V6(v6) => {
                let _ = iface.routes_mut().add_default_ipv6_route(Ipv6Address::from(v6.octets()));
            }
        }
    }
    let mut sockets = SocketSet::new(Vec::new());
    let mut tcp_flows: HashMap<u64, TcpFlow> = HashMap::new();
    let mut tcp_by_tuple: HashMap<(SocketAddr, SocketAddr), u64> = HashMap::new();
    let mut udp_flows: HashMap<(SocketAddr, SocketAddr), UdpFlow> = HashMap::new();
    let mut next_id: u64 = 1;
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<Cmd>();
    let wake = Arc::new(Notify::new());
    let mut recv_buf = vec![0u8; cfg.mtu as usize + 64];

    loop {
        // Drain relay writes into flow inboxes, capped per flow; the
        // bounded per-flow channel backpressures the relay beyond
        // this, so no bytes are ever silently dropped.
        for flow in tcp_flows.values_mut() {
            let mut freed = false;
            while flow.inbox.len() < 4 * 1024 * 1024 {
                match flow.data_rx.try_recv() {
                    Ok(bytes) => {
                        flow.inbox.extend(bytes);
                        flow.last_active = Instant::now();
                        freed = true;
                    }
                    Err(_) => break,
                }
            }
            if freed {
                if let Some(w) = flow.write_waker.lock().unwrap().take() {
                    w.wake();
                }
            }
        }
        // Service stack: relay data into sockets, poll, drain tx.
        let ids: Vec<u64> = tcp_flows.keys().copied().collect();
        for id in &ids {
            let Some(flow) = tcp_flows.get_mut(id) else { continue };
            let handle = flow.handle;
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            while !flow.inbox.is_empty() && socket.can_send() {
                let chunk: Vec<u8> = flow.inbox.iter().take(16384).copied().collect();
                match socket.send_slice(&chunk) {
                    Ok(n) if n > 0 => {
                        flow.inbox.drain(..n);
                        flow.last_active = Instant::now();
                    }
                    _ => break,
                }
            }
            if flow.close_write && flow.inbox.is_empty() {
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                if matches!(socket.state(), tcp::State::Established | tcp::State::CloseWait) {
                    socket.close();
                }
            }
        }
        let now = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
        iface.poll(now, &mut virt, &mut sockets);
        while let Some(packet) = virt.tx.pop_front() {
            let _ = device.send(&packet).await;
        }
        // Socket -> relay, flow cleanup.
        let mut remove = Vec::new();
        for id in &ids {
            let Some(flow) = tcp_flows.get_mut(id) else { continue };
            let handle = flow.handle;
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            if socket.can_recv() {
                let mut buf = vec![0u8; 65536];
                if let Ok(n) = socket.recv_slice(&mut buf) {
                    if n > 0 {
                        buf.truncate(n);
                        flow.last_active = Instant::now();
                        if let Some(tx) = &flow.to_relay {
                            if tx.try_send(buf).is_err() {
                                // Relay gone or backpressured: drop flow.
                                remove.push(*id);
                                continue;
                            }
                        }
                    }
                }
            }
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            if matches!(
                socket.state(),
                tcp::State::CloseWait
                    | tcp::State::Closing
                    | tcp::State::LastAck
                    | tcp::State::TimeWait
                    | tcp::State::Closed
            ) && !socket.can_recv()
            {
                // Peer FIN drained: signal relay EOF once. (Not in
                // Listen/SynReceived, where may_recv is also false.)
                if flow.to_relay.is_some() {
                    flow.to_relay = None;
                }
            }
            if socket.state() == tcp::State::Closed
                || flow.last_active.elapsed() > Duration::from_secs(3600)
            {
                remove.push(*id);
            }
        }
        for id in remove {
            if let Some(flow) = tcp_flows.remove(&id) {
                sockets.remove(flow.handle);
                tcp_by_tuple.retain(|_, v| *v != id);
            }
        }
        udp_flows.retain(|_, f| f.last_active.elapsed() < cfg.udp_timeout);

        let poll_delay = iface
            .poll_delay(SmolInstant::from_millis(epoch.elapsed().as_millis() as i64), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_millis(100))
            .min(Duration::from_millis(100));
        tokio::select! {
            result = device.recv(&mut recv_buf) => {
                match result {
                    Ok(n) => {
                        let packet = recv_buf[..n.min(recv_buf.len())].to_vec();
                        handle_packet(packet, &mut virt, &mut sockets, &mut tcp_flows,
                            &mut tcp_by_tuple, &mut udp_flows, &mut next_id,
                            &cmd_tx, &wake, &tag, &ctx).await;
                    }
                    Err(e) => return Err(format!("tun inbound {tag}: device read: {e}").into()),
                }
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(Cmd::TcpCloseWrite { id }) => {
                        if let Some(flow) = tcp_flows.get_mut(&id) {
                            flow.close_write = true;
                        }
                    }
                    Some(Cmd::TcpAbort { id }) => {
                        if let Some(flow) = tcp_flows.remove(&id) {
                            let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
                            socket.abort();
                            sockets.remove(flow.handle);
                            tcp_by_tuple.retain(|_, v| *v != id);
                        }
                    }
                    Some(Cmd::Inject(packet)) => {
                        let _ = device.send(&packet).await;
                    }
                    None => return Ok(()),
                }
            }
            _ = wake.notified() => {}
            _ = tokio::time::sleep(poll_delay) => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_packet(
    packet: Vec<u8>,
    virt: &mut VirtDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<u64, TcpFlow>,
    tcp_by_tuple: &mut HashMap<(SocketAddr, SocketAddr), u64>,
    udp_flows: &mut HashMap<(SocketAddr, SocketAddr), UdpFlow>,
    next_id: &mut u64,
    cmd_tx: &mpsc::UnboundedSender<Cmd>,
    wake: &Arc<Notify>,
    tag: &str,
    ctx: &Arc<Context>,
) {
    let Some(ip) = parse_ip(&packet) else { return };
    match ip.protocol {
        6 => {
            // TCP
            if ip.payload.len() < 20 {
                return;
            }
            let src = SocketAddr::new(ip.src, u16::from_be_bytes([ip.payload[0], ip.payload[1]]));
            let dst = SocketAddr::new(ip.dst, u16::from_be_bytes([ip.payload[2], ip.payload[3]]));
            let flags = ip.payload[13];
            let is_syn = flags & 0x02 != 0 && flags & 0x10 == 0;
            if is_syn && !tcp_by_tuple.contains_key(&(src, dst)) {
                let mut socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; 256 * 1024]),
                    tcp::SocketBuffer::new(vec![0u8; 256 * 1024]),
                );
                socket.set_nagle_enabled(false);
                socket.set_ack_delay(None);
                let listen_addr = match dst.ip() {
                    IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from(v4.octets())),
                    IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from(v6.octets())),
                };
                if socket.listen((listen_addr, dst.port())).is_err() {
                    return;
                }
                let handle = sockets.add(socket);
                let id = *next_id;
                *next_id += 1;
                let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(32);
                let write_waker = Arc::new(Mutex::new(None));
                tcp_flows.insert(
                    id,
                    TcpFlow {
                        handle,
                        to_relay: Some(tx),
                        data_rx,
                        write_waker: write_waker.clone(),
                        inbox: VecDeque::new(),
                        close_write: false,
                        last_active: Instant::now(),
                    },
                );
                tcp_by_tuple.insert((src, dst), id);
                let stream = FlowStream {
                    id,
                    cmd: cmd_tx.clone(),
                    data_tx,
                    write_waker,
                    wake: wake.clone(),
                    rx,
                    read_buf: VecDeque::new(),
                    write_closed: false,
                };
                tokio::spawn(relay_tcp(stream, src, dst, tag.to_string(), ctx.clone(), cmd_tx.clone(), id));
            }
            virt.rx.push_back(packet);
        }
        17 => {
            // UDP
            if ip.payload.len() < 8 {
                return;
            }
            let src = SocketAddr::new(ip.src, u16::from_be_bytes([ip.payload[0], ip.payload[1]]));
            let dst = SocketAddr::new(ip.dst, u16::from_be_bytes([ip.payload[2], ip.payload[3]]));
            let data = ip.payload[8..].to_vec();
            let key = (src, dst);
            if !udp_flows.contains_key(&key) {
                let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                udp_flows.insert(key, UdpFlow { tx, last_active: Instant::now() });
                tokio::spawn(relay_udp(rx, src, dst, tag.to_string(), ctx.clone(), cmd_tx.clone()));
            }
            if let Some(flow) = udp_flows.get_mut(&key) {
                flow.last_active = Instant::now();
                let _ = flow.tx.try_send(data);
            }
        }
        1 | 58 => {
            if let Some(reply) = icmp_echo_reply(&packet, &ip) {
                virt.tx.push_back(reply);
            }
        }
        _ => {}
    }
}

async fn relay_tcp(
    mut stream: FlowStream,
    src: SocketAddr,
    dst: SocketAddr,
    tag: String,
    ctx: Arc<Context>,
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    id: u64,
) {
    let mut dest = Destination::new(&dst.ip().to_string(), dst.port(), "tcp", &tag);
    dest.source_ip = Some(src.ip());
    dest.source_port = Some(src.port());
    // Sniff first chunk when routing needs it (SNI/Host/protocol).
    let mut first: Vec<u8> = Vec::new();
    if ctx.router.needs_sniff(&dest) {
        let mut buf = vec![0u8; 4096];
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await {
            first = buf[..n].to_vec();
            let sniffed = crate::sniff::sniff_bytes(&first);
            dest.protocol = sniffed.protocol;
            if dest.domain.is_none() {
                dest.domain = sniffed.domain;
            }
        }
    }
    let dial_result = route_and_dial(&ctx, &mut dest).await;
    if std::env::var_os("AERO_DEBUG_TUN").is_some() {
        eprintln!("[aero-core] tun {tag} tcp {src} -> {dst} dial: {}", match &dial_result { Ok(_) => "ok".to_string(), Err(e) => e.to_string() });
    }
    match dial_result {
        Ok(DialOutcome::Stream(mut remote)) => {
            if !first.is_empty() && remote.write_all(&first).await.is_err() {
                let _ = cmd_tx.send(Cmd::TcpAbort { id });
                return;
            }
            let copied = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
            if std::env::var_os("AERO_DEBUG_TUN").is_some() {
                eprintln!("[aero-core] tun {tag} tcp {src} -> {dst} copied: {copied:?} first={}", first.len());
            }
        }
        Ok(DialOutcome::HijackDns) => {
            // DNS over TCP through TUN: length-prefixed queries.
            let mut buf = first;
            loop {
                while buf.len() < 2 {
                    let mut chunk = vec![0u8; 4096];
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                while buf.len() < 2 + len {
                    let mut chunk = vec![0u8; 4096];
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let query: Vec<u8> = buf.drain(..2 + len).skip(2).collect();
                if let Some(resp) = ctx.dns.handle(&query, &ctx.router, &ctx.outbounds).await {
                    let mut out = (resp.len() as u16).to_be_bytes().to_vec();
                    out.extend_from_slice(&resp);
                    if stream.write_all(&out).await.is_err() {
                        return;
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("[aero-core] tun {tag} tcp {src} -> {dst}: {e}");
            let _ = cmd_tx.send(Cmd::TcpAbort { id });
        }
    }
}

async fn relay_udp(
    mut rx: mpsc::Receiver<Vec<u8>>,
    src: SocketAddr,
    dst: SocketAddr,
    tag: String,
    ctx: Arc<Context>,
    cmd_tx: mpsc::UnboundedSender<Cmd>,
) {
    let Some(first) = rx.recv().await else { return };
    let mut dest = Destination::new(&dst.ip().to_string(), dst.port(), "udp", &tag);
    dest.source_ip = Some(src.ip());
    dest.source_port = Some(src.port());
    // FakeIP recovery + sniff on the first packet, like tproxy.
    if let Some(domain) = ctx.dns.fakeip_domain(dst.ip()) {
        dest.domain = Some(domain);
    }
    let sniffed = crate::sniff::sniff_udp(&first);
    dest.protocol = sniffed.protocol;
    if dest.domain.is_none() {
        dest.domain = sniffed.domain;
    }
    let inject = |data: &[u8]| {
        let packet = build_udp_packet(dst, src, data);
        if !packet.is_empty() {
            let _ = cmd_tx.send(Cmd::Inject(packet));
        }
    };
    match ctx.router.evaluate(&dest) {
        RouteAction::Reject => {}
        RouteAction::HijackDns => {
            let mut packet = first;
            loop {
                if let Some(resp) = ctx.dns.handle(&packet, &ctx.router, &ctx.outbounds).await {
                    inject(&resp);
                }
                match rx.recv().await {
                    Some(next) => packet = next,
                    None => return,
                }
            }
        }
        RouteAction::Outbound(out_tag) => {
            let concrete = ctx.outbounds.resolve(&out_tag).unwrap_or(out_tag);
            let kind = ctx.outbounds.get(&concrete).map(|o| o.kind.clone()).unwrap_or_default();
            if kind == "direct" {
                let bind = if dst.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                let Ok(sock) = UdpSocket::bind(bind).await else { return };
                let sock = Arc::new(sock);
                let recv_sock = sock.clone();
                let cmd2 = cmd_tx.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65535];
                    loop {
                        match recv_sock.recv_from(&mut buf).await {
                            Ok((n, _)) => {
                                let packet = build_udp_packet(dst, src, &buf[..n]);
                                if !packet.is_empty() {
                                    let _ = cmd2.send(Cmd::Inject(packet));
                                }
                            }
                            Err(_) => return,
                        }
                    }
                });
                let host = dest.domain.clone().unwrap_or_else(|| dst.ip().to_string());
                let target = (host.as_str(), dst.port());
                if sock.send_to(&first, target).await.is_err() {
                    return;
                }
                while let Some(packet) = rx.recv().await {
                    if sock.send_to(&packet, target).await.is_err() {
                        return;
                    }
                }
            } else if matches!(kind.as_str(), "hysteria2" | "tsubasa" | "tuic" | "anytls" | "wireguard") {
                match ctx.outbounds.dial_udp(&concrete).await {
                    Ok(session) => {
                        let host = dest.domain.clone().unwrap_or_else(|| dst.ip().to_string());
                        let recv_session = session.clone();
                        let cmd2 = cmd_tx.clone();
                        tokio::spawn(async move {
                            loop {
                                match recv_session.recv_from().await {
                                    Ok((_src, resp)) => {
                                        let packet = build_udp_packet(dst, src, &resp);
                                        if !packet.is_empty() {
                                            let _ = cmd2.send(Cmd::Inject(packet));
                                        }
                                    }
                                    Err(_) => return,
                                }
                            }
                        });
                        if session.send_to(&host, dst.port(), &first).await.is_err() {
                            return;
                        }
                        while let Some(packet) = rx.recv().await {
                            if session.send_to(&host, dst.port(), &packet).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(e) => eprintln!("[aero-core] tun {tag} udp via {concrete}: {e}"),
                }
            } else {
                eprintln!("[aero-core] tun {tag} udp via outbound {concrete} not implemented, dropping");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inbound(extra: serde_json::Value) -> Inbound {
        let mut map = std::collections::HashMap::new();
        if let serde_json::Value::Object(o) = extra {
            for (k, v) in o {
                map.insert(k, v);
            }
        }
        Inbound { kind: "tun".into(), tag: Some("tun-in".into()), listen: None, listen_port: None, extra: map }
    }

    #[test]
    fn tun_config_manual_mode_defaults() {
        let cfg = parse_tun_config(&inbound(serde_json::json!({
            "interface_name": "aero-tun0",
            "address": ["172.19.0.1/30", "fd00::1/126"],
            "mtu": 9000,
            "auto_route": false,
            "stack": "gvisor"
        })))
        .unwrap();
        assert_eq!(cfg.interface_name, "aero-tun0");
        assert_eq!(cfg.addresses.len(), 2);
        assert_eq!(cfg.mtu, 9000);
    }

    #[test]
    fn tun_config_rejects_unsupported() {
        for extra in [
            serde_json::json!({"stack": "system"}),
            serde_json::json!({"stack": "mixed"}),
            serde_json::json!({"auto_route": true}),
            serde_json::json!({"strict_route": true}),
            serde_json::json!({"address": ["172.19.0.1"]}),
            serde_json::json!({"address": ["172.19.0.1/33"]}),
            serde_json::json!({"mtu": 100}),
            serde_json::json!({"interface_name": "way-too-long-name-16"}),
        ] {
            assert!(parse_tun_config(&inbound(extra.clone())).is_err(), "{extra}");
        }
    }

    #[test]
    fn udp_packet_roundtrip_and_checksum() {
        let src: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let dst: SocketAddr = "172.19.0.2:12345".parse().unwrap();
        let pkt = build_udp_packet(src, dst, b"hello-dns");
        let ip = parse_ip(&pkt).unwrap();
        assert_eq!(ip.src, src.ip());
        assert_eq!(ip.dst, dst.ip());
        assert_eq!(ip.protocol, 17);
        assert_eq!(&ip.payload[8..], b"hello-dns");
        // IPv4 header checksum verifies to zero.
        assert_eq!(checksum(&pkt[..20]), 0);
        // UDP checksum verifies to zero over pseudo-header.
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&[8, 8, 8, 8, 172, 19, 0, 2, 0, 17]);
        pseudo.extend_from_slice(&(ip.payload.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(ip.payload);
        assert_eq!(checksum(&pseudo), 0);

        let src6: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();
        let dst6: SocketAddr = "[fd00::2]:5353".parse().unwrap();
        let pkt6 = build_udp_packet(src6, dst6, b"v6");
        let ip6 = parse_ip(&pkt6).unwrap();
        assert_eq!(ip6.src, src6.ip());
        assert_eq!(&ip6.payload[8..], b"v6");
    }

    #[test]
    fn icmp_echo_reply_built() {
        let src: SocketAddr = "172.19.0.2:0".parse().unwrap();
        let dst: SocketAddr = "172.19.0.1:0".parse().unwrap();
        let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0, 1];
        icmp.extend_from_slice(b"pingdata");
        let csum = checksum(&icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        let pkt = build_ip_packet(src.ip(), dst.ip(), 1, &icmp);
        let ip = parse_ip(&pkt).unwrap();
        let reply = icmp_echo_reply(&pkt, &ip).unwrap();
        let rip = parse_ip(&reply).unwrap();
        assert_eq!(rip.src, dst.ip());
        assert_eq!(rip.dst, src.ip());
        assert_eq!(rip.payload[0], 0);
        assert_eq!(checksum(rip.payload), 0);
    }

    #[test]
    fn flow_stream_write_backpressures_when_full() {
        use std::task::{Context as StdCtx, Wake, Waker};
        struct Noop;
        impl Wake for Noop {
            fn wake(self: Arc<Self>) {}
        }
        let (cmd_tx, _cmd_rx) = mpsc::unbounded_channel::<Cmd>();
        let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(2);
        let (_tx, rx) = mpsc::channel::<Vec<u8>>(1);
        let mut stream = FlowStream {
            id: 1,
            cmd: cmd_tx,
            data_tx,
            write_waker: Arc::new(Mutex::new(None)),
            wake: Arc::new(Notify::new()),
            rx,
            read_buf: VecDeque::new(),
            write_closed: false,
        };
        let waker = Waker::from(Arc::new(Noop));
        let mut cx = StdCtx::from_waker(&waker);
        for _ in 0..2 {
            assert!(matches!(
                Pin::new(&mut stream).poll_write(&mut cx, b"x"),
                Poll::Ready(Ok(1))
            ));
        }
        // Channel full: Pending, not silent drop / unbounded queue.
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"x"),
            Poll::Pending
        ));
        assert!(data_rx.try_recv().is_ok());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"x"),
            Poll::Ready(Ok(1))
        ));
        // Oversize UDP payload cannot be represented: dropped empty.
        let src: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let dst: SocketAddr = "172.19.0.2:12345".parse().unwrap();
        assert!(build_udp_packet(src, dst, &vec![0u8; 65528]).is_empty());
    }
}
