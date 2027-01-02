//! Inbounds: mixed/socks/http proxy, direct (DNS hijack), and tproxy
//! (TCP + UDP with original-destination recovery). Sniffing and FakeIP
//! domain recovery feed routing; destination address is preserved.
use crate::config::BoxErr;
use crate::dns::DnsEngine;
use crate::outbound::Outbounds;
use crate::router::{Destination, RouteAction, Router};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// Connection registry + log hub for the Clash API. Declared here
/// (path points at src/conn.rs) so main.rs needs no new `mod`
/// line; the coordinator may later move it to `mod conn;` in
/// main.rs and update the `crate::inbound::conn` imports.
#[path = "conn.rs"]
pub mod conn;

use conn::{ConnGuard, ConnMetadata, TrackedStream};
pub use conn::ConnRegistry;

pub struct Context {
    pub router: Router,
    pub outbounds: Arc<Outbounds>,
    pub dns: Arc<DnsEngine>,
}

impl Context {
    /// Preferred construction. The Clash connection registry and
    /// log hub live on `Router` (built from the config, including
    /// clash_api default_mode/secret), so no extra field is
    /// needed here and the struct-literal form keeps working.
    #[allow(dead_code)] // for the coordinator's main.rs switch-over
    pub fn new(router: Router, outbounds: Arc<Outbounds>, dns: Arc<DnsEngine>) -> Context {
        Context {
            router,
            outbounds,
            dns,
        }
    }
}

pub enum DialOutcome {
    Stream(crate::stream::BoxStream),
    HijackDns,
}

/// Outbound chain for the Clash panel, concrete node first and
/// the routed selector last (e.g. ["HK2", "proxy"]).
pub fn outbound_chains(ctx: &Context, tag: &str) -> Vec<String> {
    let mut chain = Vec::new();
    let mut cur = tag.to_string();
    for _ in 0..16 {
        chain.push(cur.clone());
        match ctx.outbounds.selected(&cur) {
            Some(next) if next != cur => cur = next,
            _ => break,
        }
    }
    chain.reverse();
    chain
}

fn conn_metadata(dst: &Destination, fakeip: bool) -> ConnMetadata {
    let host_is_ip = dst.host.parse::<IpAddr>().is_ok();
    ConnMetadata {
        network: dst.network.to_string(),
        inbound: dst.inbound.clone(),
        source_ip: dst.source_ip.map(|ip| ip.to_string()).unwrap_or_default(),
        source_port: dst.source_port.unwrap_or(0),
        destination_ip: if host_is_ip {
            dst.host.clone()
        } else {
            String::new()
        },
        host: dst.effective_domain().unwrap_or_default(),
        destination_port: dst.port,
        dns_mode: if fakeip { "fake-ip" } else { "normal" }.to_string(),
    }
}

/// Recover FakeIP domain, evaluate route, dial the chosen outbound.
/// A successful dial is registered in the Clash connection
/// registry and the stream wrapped in `TrackedStream`, so every
/// TCP path through here (mixed/socks/http, direct, tproxy, TUN)
/// is counted and can be closed from the panel; dropping the
/// stream unregisters it.
pub async fn route_and_dial(ctx: &Context, dst: &mut Destination) -> Result<DialOutcome, BoxErr> {
    let mut fakeip = false;
    if dst.domain.is_none() {
        if let Ok(ip) = dst.host.parse::<IpAddr>() {
            if ctx.dns.is_fakeip(ip) {
                fakeip = true;
            }
            if let Some(domain) = ctx.dns.fakeip_domain(ip) {
                dst.domain = Some(domain);
                fakeip = true;
            }
        }
    }
    let decision = ctx.router.evaluate_described(dst);
    match decision.action {
        RouteAction::Reject => {
            ctx.router.logs.warning(format!(
                "[{}] {} --> {}:{} blocked by {} {}",
                dst.network.to_uppercase(),
                dst.source_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_default(),
                dst.effective_domain().unwrap_or_else(|| dst.host.clone()),
                dst.port,
                decision.rule,
                decision.rule_payload
            ));
            Err("blocked by route rule".into())
        }
        RouteAction::HijackDns => Ok(DialOutcome::HijackDns),
        RouteAction::Outbound(tag) => {
            let mut dial_host = dst.host.clone();
            if let Some(domain) = &dst.domain {
                if ctx.dns.is_fakeip(dst.host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))) {
                    // FakeIP: proxy outbounds get the domain; direct
                    // resolves through the DNS engine first.
                    let concrete = ctx.outbounds.resolve(&tag).unwrap_or_else(|_| tag.clone());
                    let is_direct = ctx
                        .outbounds
                        .get(&concrete)
                        .map(|o| o.kind == "direct")
                        .unwrap_or(false);
                    // Both direct and proxy get the domain: direct
                    // resolves via kernel DNS in connect_host, proxy
                    // nodes resolve server-side or pre-resolve there.
                    if is_direct {
                        dial_host = domain.clone();
                    } else {
                        dial_host = domain.clone();
                    }
                }
            }
            let stream = ctx.outbounds.dial_tcp(&tag, &dial_host, dst.port).await?;
            let guard = ctx.router.conns.register(
                conn_metadata(dst, fakeip),
                outbound_chains(ctx, &tag),
                decision.rule,
                decision.rule_payload,
            );
            ctx.router.logs.info(format!(
                "[{}] {} --> {}:{} using {}",
                dst.network.to_uppercase(),
                dst.source_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_default(),
                dst.effective_domain().unwrap_or_else(|| dst.host.clone()),
                dst.port,
                tag
            ));
            Ok(DialOutcome::Stream(crate::stream::boxed(
                TrackedStream::new(stream, guard),
            )))
        }
    }
}

async fn sniff_into(stream: &TcpStream, ctx: &Context, dst: &mut Destination) {
    if ctx.router.needs_sniff(dst) {
        let result = crate::sniff::sniff_tcp(stream).await;
        if result.protocol.is_some() {
            dst.protocol = result.protocol;
        }
        if dst.domain.is_none() {
            dst.domain = result.domain;
        }
    }
}

/// One relay direction: copy until EOF, then half-close the
/// write side so the peer sees FIN while the opposite direction
/// keeps flowing. Errors (including Clash-API close, surfaced by
/// `TrackedStream`) abort the whole relay.
async fn copy_direction<R, W>(mut read: R, mut write: W) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = read.read(&mut buf).await?;
        if n == 0 {
            let _ = write.shutdown().await;
            return Ok(());
        }
        write.write_all(&buf[..n]).await?;
    }
}

/// Bidirectional relay with correct half-close handling. Byte
/// counting and external close live in the `TrackedStream`
/// wrapping `remote` (see route_and_dial): reads there are
/// download, writes upload, and a panel close makes both fail,
/// which terminates the relay here. The two directions run as
/// separate tasks so a blocked write in one direction never
/// stalls the other (the copy_bidirectional deadlock shape).
async fn relay(client: TcpStream, remote: crate::stream::BoxStream) -> Result<(), BoxErr> {
    let (client_read, client_write) = client.into_split();
    let (remote_read, remote_write) = tokio::io::split(remote);
    let mut up = tokio::spawn(copy_direction(client_read, remote_write));
    let mut down = tokio::spawn(copy_direction(remote_read, client_write));
    tokio::select! {
        r = &mut up => {
            match r {
                Ok(Ok(())) => { let _ = down.await; }
                _ => { down.abort(); }
            }
        }
        r = &mut down => {
            match r {
                Ok(Ok(())) => { let _ = up.await; }
                _ => { up.abort(); }
            }
        }
    }
    Ok(())
}

/// DNS-over-TCP hijack: length-prefixed queries in, responses out.
async fn serve_dns_tcp(mut stream: TcpStream, ctx: &Context) -> Result<(), BoxErr> {
    loop {
        let mut len_buf = [0u8; 2];
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(_) => return Ok(()),
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 65535 {
            return Ok(());
        }
        let mut query = vec![0u8; len];
        stream.read_exact(&mut query).await?;
        if let Some(resp) = ctx.dns.handle(&query, &ctx.router, &ctx.outbounds).await {
            stream
                .write_all(&(resp.len() as u16).to_be_bytes())
                .await?;
            stream.write_all(&resp).await?;
        }
    }
}

// ---------- mixed / socks / http ----------
pub async fn serve_mixed(
    listen: &str,
    port: u16,
    tag: String,
    ctx: Arc<Context>,
) -> Result<(), BoxErr> {
    let listener = TcpListener::bind((listen, port))
        .await
        .map_err(|e| format!("mixed inbound {tag} bind {listen}:{port}: {e}"))?;
    eprintln!("[aero-core] mixed inbound {tag} listening on {listen}:{port}");
    loop {
        let (stream, peer) = listener.accept().await?;
        let ctx = ctx.clone();
        let tag = tag.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(stream, peer, &tag, &ctx).await {
                // early eof: peer closed during handshake/delay
                // test; benign, do not alarm in the log.
                if !e.to_string().contains("early eof") {
                    eprintln!("[aero-core] connection error: {e}");
                    ctx.router.logs.warning(format!("connection error: {e}"));
                }
            }
        });
    }
}

async fn handle(
    mut stream: TcpStream,
    peer: SocketAddr,
    inbound_tag: &str,
    ctx: &Context,
) -> Result<(), BoxErr> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    if first[0] == 0x05 {
        handle_socks5(stream, peer, inbound_tag, ctx).await
    } else {
        handle_http(stream, first[0], peer, inbound_tag, ctx).await
    }
}

async fn handle_socks5(
    mut stream: TcpStream,
    peer: SocketAddr,
    inbound_tag: &str,
    ctx: &Context,
) -> Result<(), BoxErr> {
    let mut hdr = [0u8; 1];
    stream.read_exact(&mut hdr).await?;
    let mut methods = vec![0u8; hdr[0] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err("socks5: bad version".into());
    }
    let cmd = req[1];
    let (host, port) = read_socks_addr(&mut stream, req[3]).await?;
    match cmd {
        0x01 => {
            let mut dst = Destination::new(&host, port, "tcp", inbound_tag);
            dst.source_ip = Some(peer.ip());
            dst.source_port = Some(peer.port());
            sniff_into(&stream, ctx, &mut dst).await;
            match route_and_dial(ctx, &mut dst).await {
                Ok(DialOutcome::Stream(remote)) => {
                    stream
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await?;
                    relay(stream, remote).await
                }
                Ok(DialOutcome::HijackDns) => {
                    stream
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await?;
                    serve_dns_tcp(stream, ctx).await
                }
                Err(e) => {
                    let _ = stream
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    Err(e)
                }
            }
        }
        0x03 => udp_associate(stream, peer, inbound_tag, ctx).await,
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(format!("socks5: unsupported command {cmd}").into())
        }
    }
}

async fn read_socks_addr(stream: &mut TcpStream, atyp: u8) -> Result<(String, u16), BoxErr> {
    let host = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b)).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize];
            stream.read_exact(&mut b).await?;
            String::from_utf8_lossy(&b).into_owned()
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b)).to_string()
        }
        _ => return Err(format!("socks5: unsupported address type {atyp}").into()),
    };
    let mut p = [0u8; 2];
    stream.read_exact(&mut p).await?;
    Ok((host, u16::from_be_bytes(p)))
}

async fn udp_associate(
    mut stream: TcpStream,
    peer: SocketAddr,
    inbound_tag: &str,
    ctx: &Context,
) -> Result<(), BoxErr> {
    let relay = UdpSocket::bind(if peer.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).await?;
    let local = relay.local_addr()?;
    // BND.ADDR must be an address the client can actually send to.
    // The relay socket is bound to the unspecified address, so report
    // the TCP control connection's local IP instead of 0.0.0.0/:: —
    // some SOCKS clients send to BND.ADDR verbatim and 0.0.0.0 never
    // reaches us (silent UDP timeout, TCP unaffected).
    let bnd_ip = if local.ip().is_unspecified() {
        stream
            .local_addr()
            .map(|a| a.ip())
            .unwrap_or_else(|_| local.ip())
    } else {
        local.ip()
    };
    eprintln!(
        "[aero-core] socks udp associate from {peer}: relay BND {bnd_ip}:{}",
        local.port()
    );
    let mut reply = vec![0x05, 0x00, 0x00];
    match bnd_ip {
        IpAddr::V4(ip) => {
            reply.push(0x01);
            reply.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            reply.push(0x04);
            reply.extend_from_slice(&ip.octets());
        }
    }
    reply.extend_from_slice(&local.port().to_be_bytes());
    stream.write_all(&reply).await?;

    let outbound = UdpSocket::bind(if peer.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).await?;
    let mut buf = vec![0u8; 65535];
    let mut obuf = vec![0u8; 65535];
    let mut ctrl = [0u8; 1];
    let mut client_addr: Option<SocketAddr> = None;
    // Hysteria2 UDP session for this associate, created on first use
    // (recreated if routing switches to a different HY2 outbound).
    let mut hy2_session: Option<std::sync::Arc<crate::outbound::UdpSession>> = None;
    let mut hy2_tag: Option<String> = None;
    // Clash panel flows for this associate, keyed by destination.
    // Guards unregister on drop (associate end / panel close).
    let mut flows: HashMap<(String, u16), ConnGuard> = HashMap::new();
    loop {
        let hy2_recv = hy2_session.clone();
        tokio::select! {
            r = relay.recv_from(&mut buf) => {
                let (n, from) = r?;
                // Only the TCP control connection's client may use
                // this association; otherwise any sender could
                // hijack the reply destination.
                if from.ip() != peer.ip() {
                    continue;
                }
                client_addr = Some(from);
                if n < 4 || buf[2] != 0 {
                    if crate::protocol_hy2::debug_enabled() {
                        eprintln!("[aero-core] socks udp: dropping {n}B from {from} (short or FRAG!=0)");
                    }
                    continue;
                }
                let Some((host, port, hdr_len)) = parse_udp_header(&buf[..n]) else {
                    if crate::protocol_hy2::debug_enabled() {
                        eprintln!("[aero-core] socks udp: dropping {n}B from {from} (bad header)");
                    }
                    continue;
                };
                let data = buf[hdr_len..n].to_vec();
                let mut dst = Destination::new(&host, port, "udp", inbound_tag);
                dst.source_ip = Some(from.ip());
                dst.source_port = Some(from.port());
                let sniffed = crate::sniff::sniff_udp(&data);
                dst.protocol = sniffed.protocol;
                dst.domain = sniffed.domain;
                // FakeIP recovery for routing + panel metadata,
                // mirroring route_and_dial (TCP).
                let mut fakeip = false;
                if dst.domain.is_none() {
                    if let Ok(ip) = host.parse::<IpAddr>() {
                        if ctx.dns.is_fakeip(ip) {
                            fakeip = true;
                            dst.domain = ctx.dns.fakeip_domain(ip);
                        }
                    }
                }
                let decision = ctx.router.evaluate_described(&dst);
                let action = &decision.action;
                if crate::protocol_hy2::debug_enabled() {
                    eprintln!(
                        "[aero-core] socks udp {from} -> {host}:{port} {}B route={}",
                        data.len(),
                        match &action {
                            RouteAction::Reject => "reject".to_string(),
                            RouteAction::HijackDns => "hijack-dns".to_string(),
                            RouteAction::Outbound(t) => format!("outbound {t}"),
                        }
                    );
                }
                match decision.action {
                    RouteAction::Reject => continue,
                    RouteAction::HijackDns => {
                        if let Some(resp) = ctx.dns.handle(&data, &ctx.router, &ctx.outbounds).await {
                            let pkt = socks_udp_packet(&host, port, &resp);
                            let _ = relay.send_to(&pkt, from).await;
                        }
                    }
                    RouteAction::Outbound(tag) => {
                        let concrete = ctx.outbounds.resolve(&tag).unwrap_or_else(|_| tag.clone());
                        let kind = ctx.outbounds.get(&concrete).map(|o| o.kind.clone()).unwrap_or_default();
                        let supported = kind == "direct"
                            || matches!(kind.as_str(), "hysteria2" | "tsubasa" | "tuic" | "anytls" | "wireguard");
                        // Register/count the flow in the Clash
                        // panel. A panel-closed flow drops this
                        // packet and unregisters; the next packet
                        // starts a fresh flow.
                        let flow_key = (host.clone(), port);
                        if flows.get(&flow_key).map(|g| g.is_closed()).unwrap_or(false) {
                            flows.remove(&flow_key);
                            continue;
                        }
                        if supported && !flows.contains_key(&flow_key) {
                            let guard = ctx.router.conns.register(
                                conn_metadata(&dst, fakeip),
                                outbound_chains(ctx, &tag),
                                decision.rule.clone(),
                                decision.rule_payload.clone(),
                            );
                            ctx.router.logs.info(format!(
                                "[UDP] {} --> {}:{} using {}",
                                from.ip(),
                                dst.effective_domain().unwrap_or_else(|| host.clone()),
                                port,
                                tag
                            ));
                            flows.insert(flow_key.clone(), guard);
                        }
                        let flow = flows.get(&flow_key).map(|g| g.entry().clone());
                        // Destination domain/FakeIP: resolve real IP via
                        // kernel DNS (tsubasa IP tunnel + direct need it;
                        // hy2 could take the domain, IP is fine too).
                        let send_host = if let Ok(ip) = host.parse::<IpAddr>() {
                            if ctx.dns.is_fakeip(ip) {
                                match ctx.dns.fakeip_domain(ip) {
                                    Some(d) => ctx
                                        .outbounds
                                        .resolve_ips(&d)
                                        .await
                                        .first()
                                        .map(|i| i.to_string())
                                        .unwrap_or_else(|| host.clone()),
                                    None => host.clone(),
                                }
                            } else {
                                host.clone()
                            }
                        } else {
                            ctx.outbounds
                                .resolve_ips(&host)
                                .await
                                .first()
                                .map(|i| i.to_string())
                                .unwrap_or_else(|| host.clone())
                        };
                        if kind == "direct" {
                            if outbound.send_to(&data, (send_host.as_str(), port)).await.is_ok() {
                                if let Some(entry) = &flow {
                                    entry.add_upload(data.len() as u64);
                                }
                            }
                        } else if matches!(kind.as_str(), "hysteria2" | "tsubasa" | "tuic" | "anytls" | "wireguard") {
                            if hy2_session.is_none() || hy2_tag.as_deref() != Some(concrete.as_str()) {
                                match ctx.outbounds.dial_udp(&concrete).await {
                                    Ok(session) => {
                                        hy2_session = Some(session);
                                        hy2_tag = Some(concrete.clone());
                                    }
                                    Err(e) => {
                                        eprintln!("[aero-core] udp via outbound {concrete}: {e}");
                                        hy2_session = None;
                                        hy2_tag = None;
                                    }
                                }
                            }
                            if let Some(session) = &hy2_session {
                                match session.send_to(&send_host, port, &data).await {
                                    Ok(()) => {
                                        if let Some(entry) = &flow {
                                            entry.add_upload(data.len() as u64);
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!("[aero-core] udp via outbound {concrete}: {e}");
                                        // Dead connection: drop the session
                                        // so the next packet re-dials.
                                        hy2_session = None;
                                        hy2_tag = None;
                                    }
                                }
                            }
                        } else {
                            eprintln!("[aero-core] udp via outbound {concrete} not implemented, dropping");
                        }
                    }
                }
            }
            r = outbound.recv_from(&mut obuf) => {
                let (n, from) = r?;
                count_udp_download(ctx, &flows, &from.ip().to_string(), from.port(), n as u64);
                if let Some(client) = client_addr {
                    let pkt = socks_udp_packet(&from.ip().to_string(), from.port(), &obuf[..n]);
                    let _ = relay.send_to(&pkt, client).await;
                }
            }
            r = async {
                match &hy2_recv {
                    Some(session) => session.recv_from().await,
                    None => std::future::pending().await,
                }
            } => {
                match r {
                    Ok((host, data)) => {
                        if let Some(client) = client_addr {
                            if crate::protocol_hy2::debug_enabled() {
                                eprintln!(
                                    "[aero-core] socks udp reply {host} -> {client} {}B",
                                    data.len()
                                );
                            }
                            // Source is "host:port"; split for the SOCKS header.
                            let (src_host, src_port) = split_host_port(&host, 0);
                            count_udp_download(ctx, &flows, &src_host, src_port, data.len() as u64);
                            let pkt = socks_udp_packet(&src_host, src_port, &data);
                            let _ = relay.send_to(&pkt, client).await;
                        }
                    }
                    Err(e) => {
                        eprintln!("[aero-core] socks udp hy2 recv error: {e}");
                        hy2_session = None;
                        hy2_tag = None;
                    }
                }
            }
            r = stream.read(&mut ctrl) => {
                if matches!(r, Ok(0) | Err(_)) { return Ok(()); }
            }
        }
    }
}

/// Attribute a UDP reply to its panel flow: exact destination
/// match first, then the only flow when unambiguous (replies to
/// a domain destination come back from a resolved IP), else
/// registry totals only.
fn count_udp_download(
    ctx: &Context,
    flows: &HashMap<(String, u16), ConnGuard>,
    src_host: &str,
    src_port: u16,
    n: u64,
) {
    if let Some(guard) = flows.get(&(src_host.to_string(), src_port)) {
        guard.add_download(n);
    } else if flows.len() == 1 {
        if let Some(guard) = flows.values().next() {
            guard.add_download(n);
        }
    } else {
        ctx.router.conns.count_download(n);
    }
}

fn socks_udp_packet(host: &str, port: u16, data: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0, 0, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            pkt.push(0x01);
            pkt.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            pkt.push(0x04);
            pkt.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            pkt.push(0x03);
            pkt.push(host.len() as u8);
            pkt.extend_from_slice(host.as_bytes());
        }
    }
    pkt.extend_from_slice(&port.to_be_bytes());
    pkt.extend_from_slice(data);
    pkt
}

fn parse_udp_header(buf: &[u8]) -> Option<(String, u16, usize)> {
    if buf.len() < 4 {
        return None;
    }
    let (host, mut off) = match buf[3] {
        0x01 => {
            if buf.len() < 10 {
                return None;
            }
            (IpAddr::V4(Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7])).to_string(), 8)
        }
        0x03 => {
            let len = *buf.get(4)? as usize;
            if buf.len() < 5 + len + 2 {
                return None;
            }
            (String::from_utf8_lossy(&buf[5..5 + len]).into_owned(), 5 + len)
        }
        0x04 => {
            if buf.len() < 22 {
                return None;
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[4..20]);
            (IpAddr::V6(Ipv6Addr::from(b)).to_string(), 20)
        }
        _ => return None,
    };
    if buf.len() < off + 2 {
        return None;
    }
    let port = u16::from_be_bytes([buf[off], buf[off + 1]]);
    off += 2;
    Some((host, port, off))
}

async fn handle_http(
    mut stream: TcpStream,
    first: u8,
    peer: SocketAddr,
    inbound_tag: &str,
    ctx: &Context,
) -> Result<(), BoxErr> {
    let mut buf = vec![first];
    let mut chunk = [0u8; 4096];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 65536 {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err("http proxy: connection closed before headers".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    if !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        return Err("http proxy: headers too large or incomplete".into());
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let mut parts = text.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(&target, 443);
        let mut dst = Destination::new(&host, port, "tcp", inbound_tag);
        dst.source_ip = Some(peer.ip());
        dst.source_port = Some(peer.port());
        match route_and_dial(ctx, &mut dst).await {
            Ok(DialOutcome::Stream(remote)) => {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let rest = &buf[pos + 4..];
                    if !rest.is_empty() {
                        let mut remote = remote;
                        remote.write_all(rest).await?;
                        return relay(stream, remote).await;
                    }
                }
                relay(stream, remote).await
            }
            Ok(DialOutcome::HijackDns) => {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                serve_dns_tcp(stream, ctx).await
            }
            Err(e) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                Err(e)
            }
        }
    } else if target.starts_with("http://") {
        let rest = &target["http://".len()..];
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = split_host_port(authority, 80);
        let mut dst = Destination::new(&host, port, "tcp", inbound_tag);
        dst.source_ip = Some(peer.ip());
        dst.source_port = Some(peer.port());
        dst.protocol = Some("http".into());
        let mut remote = match route_and_dial(ctx, &mut dst).await? {
            DialOutcome::Stream(s) => s,
            DialOutcome::HijackDns => return Err("hijack-dns on http proxy".into()),
        };
        let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(buf.len() - 4);
        let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = head.lines();
        let _request_line = lines.next();
        let mut rewritten = format!("{method} {path} HTTP/1.1\r\n");
        for line in lines {
            if line.to_ascii_lowercase().starts_with("proxy-connection:") {
                continue;
            }
            rewritten.push_str(line);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("\r\n");
        remote.write_all(rewritten.as_bytes()).await?;
        let body = &buf[header_end + 4..];
        if !body.is_empty() {
            remote.write_all(body).await?;
        }
        relay(stream, remote).await
    } else {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        Err(format!("http proxy: unsupported request {method} {target}").into())
    }
}

pub fn split_host_port(s: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match s.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (
            host.to_string(),
            port.parse().unwrap_or(default_port),
        ),
        _ => (s.to_string(), default_port),
    }
}

// ---------- direct inbound ----------
pub async fn serve_direct(
    listen: &str,
    port: u16,
    tag: String,
    override_host: Option<String>,
    override_port: Option<u16>,
    ctx: Arc<Context>,
) -> Result<(), BoxErr> {
    let listener = TcpListener::bind((listen, port))
        .await
        .map_err(|e| format!("direct inbound {tag} bind {listen}:{port}: {e}"))?;
    eprintln!("[aero-core] direct inbound {tag} listening on {listen}:{port} (tcp+udp)");
    let udp = UdpSocket::bind((listen, port)).await.ok();
    if let Some(udp) = udp {
        let ctx = ctx.clone();
        let tag = tag.clone();
        let oh = override_host.clone();
        let listen_owned = listen.to_string();
        tokio::spawn(async move {
            let listen = listen_owned.as_str();
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((n, from)) = udp.recv_from(&mut buf).await else {
                    break;
                };
                let data = buf[..n].to_vec();
                let host = oh.clone().unwrap_or_else(|| listen.to_string());
                let dport = override_port.unwrap_or(port);
                let mut dst = Destination::new(&host, dport, "udp", &tag);
                dst.source_ip = Some(from.ip());
                dst.source_port = Some(from.port());
                let sniffed = crate::sniff::sniff_udp(&data);
                dst.protocol = sniffed.protocol;
                dst.domain = sniffed.domain;
                match ctx.router.evaluate(&dst) {
                    RouteAction::Reject => {}
                    RouteAction::HijackDns => {
                        if let Some(resp) =
                            ctx.dns.handle(&data, &ctx.router, &ctx.outbounds).await
                        {
                            let _ = udp.send_to(&resp, from).await;
                        }
                    }
                    RouteAction::Outbound(_) => {
                        // forward directly and relay one response
                        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
                            if sock.send_to(&data, (host.as_str(), dport)).await.is_ok() {
                                let mut rbuf = vec![0u8; 65535];
                                if let Ok(Ok((rn, _))) = tokio::time::timeout(
                                    std::time::Duration::from_secs(5),
                                    sock.recv_from(&mut rbuf),
                                )
                                .await
                                {
                                    let _ = udp.send_to(&rbuf[..rn], from).await;
                                }
                            }
                        }
                    }
                }
            }
        });
    }
    loop {
        let (stream, peer) = listener.accept().await?;
        let ctx = ctx.clone();
        let tag = tag.clone();
        let oh = override_host.clone();
        tokio::spawn(async move {
            if let Err(e) =
                handle_direct_tcp(stream, peer, &tag, oh, override_port, port, &ctx).await
            {
                // early eof: peer closed during handshake/delay
                // test; benign, do not alarm in the log.
                if !e.to_string().contains("early eof") {
                    eprintln!("[aero-core] connection error: {e}");
                    ctx.router.logs.warning(format!("connection error: {e}"));
                }
            }
        });
    }
}

async fn handle_direct_tcp(
    stream: TcpStream,
    peer: SocketAddr,
    tag: &str,
    override_host: Option<String>,
    override_port: Option<u16>,
    listen_port: u16,
    ctx: &Context,
) -> Result<(), BoxErr> {
    let local = stream.local_addr()?;
    let host = override_host.unwrap_or_else(|| local.ip().to_string());
    let port = override_port.unwrap_or(listen_port);
    let mut dst = Destination::new(&host, port, "tcp", tag);
    dst.source_ip = Some(peer.ip());
    dst.source_port = Some(peer.port());
    sniff_into(&stream, ctx, &mut dst).await;
    match route_and_dial(ctx, &mut dst).await? {
        DialOutcome::Stream(remote) => relay(stream, remote).await,
        DialOutcome::HijackDns => serve_dns_tcp(stream, ctx).await,
    }
}

// ---------- tproxy inbound ----------
#[cfg(unix)]
fn set_transparent(fd: std::os::unix::io::RawFd, v6: bool) {
    unsafe {
        let one: libc::c_int = 1;
        if v6 {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_TRANSPARENT,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        } else {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_TRANSPARENT,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

pub async fn serve_tproxy(
    listen: &str,
    port: u16,
    tag: String,
    ctx: Arc<Context>,
) -> Result<(), BoxErr> {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let addr: SocketAddr = format!("{}:{}", if listen.contains(':') && !listen.starts_with('[') {
            format!("[{listen}]")
        } else {
            listen.to_string()
        }, port)
        .parse()
        .map_err(|e| format!("tproxy listen {listen}:{port}: {e}"))?;
        let std_listener = std::net::TcpListener::bind(addr)
            .map_err(|e| format!("tproxy inbound {tag} bind {addr}: {e}"))?;
        set_transparent(std_listener.as_raw_fd(), addr.is_ipv6());
        if addr.is_ipv6() {
            set_transparent(std_listener.as_raw_fd(), false);
        }
        std_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std_listener)?;
        eprintln!("[aero-core] tproxy inbound {tag} listening on {addr} (tcp+udp)");
        // UDP side
        {
            let ctx = ctx.clone();
            let tag = tag.clone();
            tokio::spawn(async move {
                if let Err(e) = serve_tproxy_udp(addr, &tag, ctx).await {
                    eprintln!("[aero-core] tproxy udp {tag}: {e}");
                }
            });
        }
        loop {
            let (stream, peer) = listener.accept().await?;
            let ctx = ctx.clone();
            let tag = tag.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_tproxy_tcp(stream, peer, &tag, &ctx).await {
                    eprintln!("[aero-core] connection error: {e}");
                    ctx.router.logs.warning(format!("connection error: {e}"));
                }
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (listen, port, tag, ctx);
        Err("tproxy inbound requires unix".into())
    }
}

async fn handle_tproxy_tcp(
    stream: TcpStream,
    peer: SocketAddr,
    tag: &str,
    ctx: &Context,
) -> Result<(), BoxErr> {
    let local = stream.local_addr()?;
    let mut dst = Destination::new(&local.ip().to_string(), local.port(), "tcp", tag);
    dst.source_ip = Some(peer.ip());
    dst.source_port = Some(peer.port());
    sniff_into(&stream, ctx, &mut dst).await;
    match route_and_dial(ctx, &mut dst).await? {
        DialOutcome::Stream(remote) => relay(stream, remote).await,
        DialOutcome::HijackDns => serve_dns_tcp(stream, ctx).await,
    }
}

#[cfg(unix)]
async fn serve_tproxy_udp(
    addr: SocketAddr,
    tag: &str,
    ctx: Arc<Context>,
) -> Result<(), BoxErr> {
    use std::os::unix::io::AsRawFd;
    let std_sock = std::net::UdpSocket::bind(addr)
        .map_err(|e| format!("tproxy udp bind {addr}: {e}"))?;
    let fd = std_sock.as_raw_fd();
    set_transparent(fd, addr.is_ipv6());
    if addr.is_ipv6() {
        set_transparent(fd, false);
    }
    unsafe {
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_RECVORIGDSTADDR,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVORIGDSTADDR,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    std_sock.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(std_sock)?;
    loop {
        socket.readable().await?;
        let (data, from, orig_dst) = match recvmsg_origdst(socket.as_raw_fd()) {
            Some(v) => v,
            None => continue,
        };
        let ctx = ctx.clone();
        let tag = tag.to_string();
        tokio::spawn(async move {
            handle_tproxy_udp_packet(data, from, orig_dst, &tag, &ctx).await;
        });
    }
}

#[cfg(unix)]
fn recvmsg_origdst(fd: std::os::unix::io::RawFd) -> Option<(Vec<u8>, SocketAddr, SocketAddr)> {
    unsafe {
        let mut buf = vec![0u8; 65535];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut src: libc::sockaddr_storage = std::mem::zeroed();
        let mut control = [0u8; 256];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = &mut src as *mut _ as *mut libc::c_void;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = control.len() as _;
        let n = libc::recvmsg(fd, &mut msg, 0);
        if n < 0 {
            return None;
        }
        buf.truncate(n as usize);
        let from = sockaddr_to_socketaddr(&src)?;
        let mut orig_dst = None;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let level = (*cmsg).cmsg_level;
            let ty = (*cmsg).cmsg_type;
            if (level == libc::IPPROTO_IP && ty == libc::IP_ORIGDSTADDR)
                || (level == libc::IPPROTO_IPV6 && ty == libc::IPV6_ORIGDSTADDR)
            {
                let data = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_storage;
                orig_dst = sockaddr_to_socketaddr(&*data);
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        Some((buf, from, orig_dst?))
    }
}

#[cfg(unix)]
fn sockaddr_to_socketaddr(sa: &libc::sockaddr_storage) -> Option<SocketAddr> {
    unsafe {
        match sa.ss_family as i32 {
            libc::AF_INET => {
                let sin = &*(sa as *const _ as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                Some(SocketAddr::new(IpAddr::V4(ip), u16::from_be(sin.sin_port)))
            }
            libc::AF_INET6 => {
                let sin6 = &*(sa as *const _ as *const libc::sockaddr_in6);
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                Some(SocketAddr::new(IpAddr::V6(ip), u16::from_be(sin6.sin6_port)))
            }
            _ => None,
        }
    }
}

async fn handle_tproxy_udp_packet(
    data: Vec<u8>,
    from: SocketAddr,
    orig_dst: SocketAddr,
    tag: &str,
    ctx: &Context,
) {
    let mut dst = Destination::new(&orig_dst.ip().to_string(), orig_dst.port(), "udp", tag);
    dst.source_ip = Some(from.ip());
    dst.source_port = Some(from.port());
    let sniffed = crate::sniff::sniff_udp(&data);
    dst.protocol = sniffed.protocol;
    dst.domain = sniffed.domain;
    match ctx.router.evaluate(&dst) {
        RouteAction::Reject => {}
        RouteAction::HijackDns => {
            if let Some(resp) = ctx.dns.handle(&data, &ctx.router, &ctx.outbounds).await {
                send_spoofed(orig_dst, from, &resp);
            }
        }
        RouteAction::Outbound(tag) => {
            let concrete = ctx.outbounds.resolve(&tag).unwrap_or(tag);
            let kind = ctx
                .outbounds
                .get(&concrete)
                .map(|o| o.kind.clone())
                .unwrap_or_default();
            if matches!(kind.as_str(), "hysteria2" | "tsubasa" | "tuic" | "anytls" | "wireguard") {
                // Per-packet node session: fine for request/response
                // UDP (DNS etc.); multi-packet flows get a fresh
                // session per packet until tproxy gains a session
                // cache.
                match ctx.outbounds.dial_udp(&concrete).await {
                    Ok(session) => {
                        let host = orig_dst.ip().to_string();
                        if session.send_to(&host, orig_dst.port(), &data).await.is_ok() {
                            if let Ok(Ok((_src, resp))) = tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                session.recv_from(),
                            )
                            .await
                            {
                                send_spoofed(orig_dst, from, &resp);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("[aero-core] udp via outbound {concrete}: {e}");
                    }
                }
                return;
            }
            if kind != "direct" {
                eprintln!("[aero-core] udp via outbound {concrete} not implemented, dropping");
                return;
            }
            // direct forward, reply spoofed from original destination
            let bind = if orig_dst.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            if let Ok(sock) = UdpSocket::bind(bind).await {
                if sock.send_to(&data, orig_dst).await.is_ok() {
                    let mut rbuf = vec![0u8; 65535];
                    if let Ok(Ok((rn, _))) = tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        sock.recv_from(&mut rbuf),
                    )
                    .await
                    {
                        send_spoofed(orig_dst, from, &rbuf[..rn]);
                    }
                }
            }
        }
    }
}

/// Send UDP reply with source = original destination (transparent bind).
fn send_spoofed(src: SocketAddr, dst: SocketAddr, data: &[u8]) {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        if let Ok(sock) = std::net::UdpSocket::bind(src) {
            set_transparent(sock.as_raw_fd(), src.is_ipv6());
            let _ = sock.send_to(data, dst);
            return;
        }
        // bind may fail without transparent set first: create via libc
        unsafe {
            let domain = if src.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET };
            let fd = libc::socket(domain, libc::SOCK_DGRAM, 0);
            if fd < 0 {
                return;
            }
            set_transparent(fd, src.is_ipv6());
            let (sa, len) = socketaddr_to_sockaddr(src);
            if libc::bind(fd, &sa as *const _ as *const libc::sockaddr, len) == 0 {
                let (da, dlen) = socketaddr_to_sockaddr(dst);
                libc::sendto(
                    fd,
                    data.as_ptr() as *const libc::c_void,
                    data.len(),
                    0,
                    &da as *const _ as *const libc::sockaddr,
                    dlen,
                );
            }
            libc::close(fd);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (src, dst, data);
    }
}

#[cfg(unix)]
fn socketaddr_to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    unsafe {
        let mut sa: libc::sockaddr_storage = std::mem::zeroed();
        match addr {
            SocketAddr::V4(v4) => {
                let sin = &mut *(&mut sa as *mut _ as *mut libc::sockaddr_in);
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = v4.port().to_be();
                sin.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
                (sa, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
            }
            SocketAddr::V6(v6) => {
                let sin6 = &mut *(&mut sa as *mut _ as *mut libc::sockaddr_in6);
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin6.sin6_port = v6.port().to_be();
                sin6.sin6_addr.s6_addr = v6.ip().octets();
                (sa, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port_splitting() {
        assert_eq!(split_host_port("example.com:443", 80), ("example.com".into(), 443));
        assert_eq!(split_host_port("example.com", 443), ("example.com".into(), 443));
        assert_eq!(split_host_port("[2001:db8::1]:8443", 443), ("2001:db8::1".into(), 8443));
        assert_eq!(split_host_port("[2001:db8::1]", 443), ("2001:db8::1".into(), 443));
    }

    #[tokio::test]
    async fn relay_half_close_and_counting() {
        // Client sends, half-closes; remote must see EOF, still be
        // able to reply, and the relay ends when remote closes.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();

        let reg = ConnRegistry::new();
        let guard = reg.register(
            ConnMetadata {
                network: "tcp".into(),
                inbound: "mixed-in".into(),
                ..Default::default()
            },
            vec!["direct".into()],
            "Match".into(),
            "".into(),
        );
        let entry = guard.entry().clone();
        let (mut remote_peer, remote_mine) = tokio::io::duplex(1024);
        let remote = crate::stream::boxed(TrackedStream::new(remote_mine, guard));
        let relay_task = tokio::spawn(relay(accepted, remote));

        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        let mut buf = Vec::new();
        remote_peer.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"ping");
        remote_peer.write_all(b"pong!").await.unwrap();
        remote_peer.shutdown().await.unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"pong!");
        tokio::time::timeout(std::time::Duration::from_secs(5), relay_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(entry.upload(), 4);
        assert_eq!(entry.download(), 5);
        assert_eq!(reg.totals(), (4, 5));
        assert_eq!(reg.count(), 0, "guard dropped with the stream");
    }

    #[tokio::test]
    async fn relay_terminates_on_panel_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(addr).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let reg = ConnRegistry::new();
        let guard = reg.register(
            ConnMetadata::default(),
            vec!["direct".into()],
            "Match".into(),
            "".into(),
        );
        let id = guard.id().to_string();
        let (_remote_peer, remote_mine) = tokio::io::duplex(1024);
        let remote = crate::stream::boxed(TrackedStream::new(remote_mine, guard));
        let relay_task = tokio::spawn(relay(accepted, remote));
        // Both directions idle; panel close must wake the parked
        // read (waker registration in conn.rs) and end the relay
        // without any peer traffic.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(reg.close(&id));
        tokio::time::timeout(std::time::Duration::from_secs(5), relay_task)
            .await
            .expect("relay must terminate after panel close")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires UDP loopback"]
    async fn udp_associate_registers_and_counts_flow() {
        // Full path: SOCKS5 UDP associate -> direct outbound ->
        // UDP echo, with the flow visible in the registry.
        let cfg = crate::config::Config::parse(
            r#"{"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080}],
                "outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"final":"direct"}}"#,
        )
        .unwrap();
        let ctx = Context::new(
            Router::new(&cfg).unwrap(),
            Arc::new(Outbounds::new(&cfg)),
            Arc::new(DnsEngine::new(&cfg).unwrap()),
        );

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, from)) = echo.recv_from(&mut buf).await else {
                    return;
                };
                let mut resp = b"u:".to_vec();
                resp.extend_from_slice(&buf[..n]);
                let _ = echo.send_to(&resp, from).await;
            }
        });

        // TCP control connection pair for the associate.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (accepted, peer) = listener.accept().await.unwrap();
        let ctx = Arc::new(ctx);
        let associate = {
            let ctx = ctx.clone();
            tokio::spawn(async move {
                udp_associate(accepted, peer, "mixed-in", &ctx).await
            })
        };
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0);
        let bnd_port = u16::from_be_bytes([reply[8], reply[9]]);

        let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![0, 0, 0, 0x01, 127, 0, 0, 1];
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(b"pingudp");
        udp_client
            .send_to(&pkt, ("127.0.0.1", bnd_port))
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            udp_client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(buf[..n].ends_with(b"u:pingudp"), "{:?}", &buf[..n]);

        let snap = ctx.router.conns.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].metadata.network, "udp");
        assert_eq!(snap[0].metadata.destination_port, echo_addr.port());
        assert_eq!(snap[0].chains, vec!["direct".to_string()]);
        assert_eq!(snap[0].upload(), 7);
        assert_eq!(snap[0].download(), 9);
        assert_eq!(ctx.router.conns.totals(), (7, 9));

        drop(client);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), associate).await;
        assert_eq!(ctx.router.conns.count(), 0, "flows unregister at associate end");
    }

    #[test]
    fn udp_header_parse() {
        let pkt = [0, 0, 0, 0x01, 8, 8, 8, 8, 0, 53, 1, 2, 3];
        assert_eq!(parse_udp_header(&pkt), Some(("8.8.8.8".into(), 53, 10)));
        let mut pkt = vec![0, 0, 0, 0x03, 3];
        pkt.extend_from_slice(b"a.b");
        pkt.extend_from_slice(&[0, 80, 9]);
        assert_eq!(parse_udp_header(&pkt), Some(("a.b".into(), 80, 10)));
    }
}
