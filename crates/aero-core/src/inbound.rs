//! Mixed inbound: SOCKS5 (CONNECT + UDP ASSOCIATE) and HTTP CONNECT /
//! plain HTTP proxy on one port, distinguished by the first byte.
use crate::config::BoxErr;
use crate::outbound::Outbounds;
use crate::router::{Destination, Router};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub struct Context {
    pub router: Router,
    pub outbounds: Arc<Outbounds>,
}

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
        let (stream, _peer) = listener.accept().await?;
        let ctx = ctx.clone();
        let tag = tag.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(stream, &tag, &ctx).await {
                eprintln!("[aero-core] connection error: {e}");
            }
        });
    }
}

async fn handle(mut stream: TcpStream, inbound_tag: &str, ctx: &Context) -> Result<(), BoxErr> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    if first[0] == 0x05 {
        handle_socks5(stream, inbound_tag, ctx).await
    } else {
        handle_http(stream, first[0], inbound_tag, ctx).await
    }
}

async fn relay(mut client: TcpStream, mut remote: crate::stream::BoxStream) -> Result<(), BoxErr> {
    tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
    Ok(())
}

async fn dial(ctx: &Context, inbound: &str, host: &str, port: u16) -> Result<crate::stream::BoxStream, BoxErr> {
    let dst = Destination {
        host: host.to_string(),
        port,
        network: "tcp",
        inbound: inbound.to_string(),
    };
    let tag = ctx.router.route(&dst).to_string();
    ctx.outbounds.dial_tcp(&tag, host, port).await
}

// ---------- SOCKS5 ----------
async fn handle_socks5(
    mut stream: TcpStream,
    inbound_tag: &str,
    ctx: &Context,
) -> Result<(), BoxErr> {
    // greeting: VER already consumed, NMETHODS + METHODS
    let mut hdr = [0u8; 1];
    stream.read_exact(&mut hdr).await?;
    let mut methods = vec![0u8; hdr[0] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?; // no auth

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err("socks5: bad version".into());
    }
    let cmd = req[1];
    let (host, port) = read_socks_addr(&mut stream, req[3]).await?;
    match cmd {
        0x01 => {
            // CONNECT
            match dial(ctx, inbound_tag, &host, port).await {
                Ok(remote) => {
                    stream
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await?;
                    relay(stream, remote).await
                }
                Err(e) => {
                    let _ = stream
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    Err(e)
                }
            }
        }
        0x03 => udp_associate(stream, inbound_tag, ctx).await,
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
    _inbound_tag: &str,
    _ctx: &Context,
) -> Result<(), BoxErr> {
    // Phase 1: UDP relay is direct-only (route/outbound UDP in phase 2).
    let relay = UdpSocket::bind("0.0.0.0:0").await?;
    let local = relay.local_addr()?;
    let mut reply = vec![0x05, 0x00, 0x00, 0x01];
    match local.ip() {
        IpAddr::V4(ip) => reply.extend_from_slice(&ip.octets()),
        IpAddr::V6(_) => reply.extend_from_slice(&[0, 0, 0, 0]),
    }
    reply.extend_from_slice(&local.port().to_be_bytes());
    stream.write_all(&reply).await?;

    let outbound = UdpSocket::bind("0.0.0.0:0").await?;
    let mut buf = vec![0u8; 65535];
    let mut obuf = vec![0u8; 65535];
    let mut ctrl = [0u8; 1];
    let mut client_addr: Option<SocketAddr> = None;
    loop {
        tokio::select! {
            r = relay.recv_from(&mut buf) => {
                let (n, from) = r?;
                client_addr = Some(from);
                // SOCKS5 UDP header: RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT DATA
                if n < 4 || buf[2] != 0 { continue; }
                let (host, port, hdr_len) = match parse_udp_header(&buf[..n]) {
                    Some(v) => v,
                    None => continue,
                };
                let _ = outbound.send_to(&buf[hdr_len..n], (host.as_str(), port)).await;
            }
            r = outbound.recv_from(&mut obuf) => {
                let (n, from) = r?;
                if let Some(client) = client_addr {
                    let mut pkt = vec![0, 0, 0];
                    match from.ip() {
                        IpAddr::V4(ip) => { pkt.push(0x01); pkt.extend_from_slice(&ip.octets()); }
                        IpAddr::V6(ip) => { pkt.push(0x04); pkt.extend_from_slice(&ip.octets()); }
                    }
                    pkt.extend_from_slice(&from.port().to_be_bytes());
                    pkt.extend_from_slice(&obuf[..n]);
                    let _ = relay.send_to(&pkt, client).await;
                }
            }
            r = stream.read(&mut ctrl) => {
                // TCP control connection closed -> end association
                if matches!(r, Ok(0) | Err(_)) { return Ok(()); }
            }
        }
    }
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

// ---------- HTTP proxy ----------
async fn handle_http(
    mut stream: TcpStream,
    first: u8,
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
    let text = String::from_utf8_lossy(&buf).into_owned();
    let mut parts = text.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(&target, 443);
        match dial(ctx, inbound_tag, &host, port).await {
            Ok(remote) => {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                // any bytes after headers belong to the tunnel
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
            Err(e) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                Err(e)
            }
        }
    } else if target.starts_with("http://") {
        // plain HTTP proxy: rewrite absolute URI to origin form
        let rest = &target["http://".len()..];
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = split_host_port(authority, 80);
        let mut remote = dial(ctx, inbound_tag, &host, port).await?;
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
