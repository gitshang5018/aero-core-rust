//! Protocol sniffing: TLS ClientHello SNI, HTTP Host, BitTorrent and
//! DNS detection from the first bytes of a connection. Sniffed domain
//! is used for routing only; the destination address is unchanged
//! (except FakeIP recovery, handled by the DNS engine).
use std::time::Duration;
use tokio::net::TcpStream;

#[derive(Debug, Default, Clone)]
pub struct SniffResult {
    pub protocol: Option<String>,
    pub domain: Option<String>,
}

/// Peek at the first bytes without consuming them.
pub async fn sniff_tcp(stream: &TcpStream) -> SniffResult {
    let mut buf = vec![0u8; 4096];
    let n = match tokio::time::timeout(Duration::from_millis(300), stream.peek(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => return SniffResult::default(),
    };
    sniff_bytes(&buf[..n])
}

pub fn sniff_bytes(data: &[u8]) -> SniffResult {
    if data.len() >= 5 && data[0] == 0x16 && data[1] == 0x03 {
        return SniffResult {
            protocol: Some("tls".into()),
            domain: parse_tls_sni(data),
        };
    }
    if data.starts_with(b"\x13BitTorrent protocol") {
        return SniffResult {
            protocol: Some("bittorrent".into()),
            domain: None,
        };
    }
    // DNS over TCP: 2-byte length + header with qdcount >= 1
    if data.len() >= 14 {
        let len = u16::from_be_bytes([data[0], data[1]]) as usize;
        if len + 2 <= data.len() + 512 && len >= 12 {
            if let Some((name, _)) = parse_dns_question(&data[2..]) {
                let qd = u16::from_be_bytes([data[6], data[7]]);
                if qd >= 1 && data[4] & 0x80 == 0 {
                    return SniffResult {
                        protocol: Some("dns".into()),
                        domain: Some(name),
                    };
                }
            }
        }
    }
    if let Some(domain) = parse_http_host(data) {
        return SniffResult {
            protocol: Some("http".into()),
            domain,
        };
    }
    SniffResult::default()
}

pub fn sniff_udp(data: &[u8]) -> SniffResult {
    if data.len() >= 12 {
        let qd = u16::from_be_bytes([data[4], data[5]]);
        if qd >= 1 && data[2] & 0x80 == 0 {
            if let Some((name, _)) = parse_dns_question(data) {
                return SniffResult {
                    protocol: Some("dns".into()),
                    domain: Some(name),
                };
            }
        }
    }
    // QUIC long header
    if data.len() > 5 && data[0] & 0xc0 == 0xc0 {
        return SniffResult {
            protocol: Some("quic".into()),
            domain: None,
        };
    }
    SniffResult::default()
}

/// Parse DNS question name + qtype from a DNS message.
pub fn parse_dns_question(msg: &[u8]) -> Option<(String, u16)> {
    if msg.len() < 12 {
        return None;
    }
    let mut off = 12;
    let mut labels = Vec::new();
    loop {
        let len = *msg.get(off)? as usize;
        if len == 0 {
            off += 1;
            break;
        }
        if len & 0xc0 == 0xc0 {
            return None; // compression in question: not expected
        }
        off += 1;
        let label = msg.get(off..off + len)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        off += len;
        if off > msg.len() || labels.len() > 32 {
            return None;
        }
    }
    let qtype = u16::from_be_bytes([*msg.get(off)?, *msg.get(off + 1)?]);
    Some((labels.join("."), qtype))
}

fn parse_tls_sni(data: &[u8]) -> Option<String> {
    // record: type(1) ver(2) len(2); handshake: type(1) len(3) ver(2)
    // random(32) session_id(len+data) cipher_suites(len+data)
    // compression(len+data) extensions(len+data)
    let mut off = 5;
    if data.len() < off + 4 || data[off] != 1 {
        return None;
    }
    off += 4 + 2 + 32;
    let sid_len = *data.get(off)? as usize;
    off += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*data.get(off)?, *data.get(off + 1)?]) as usize;
    off += 2 + cs_len;
    let comp_len = *data.get(off)? as usize;
    off += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*data.get(off)?, *data.get(off + 1)?]) as usize;
    off += 2;
    let ext_end = (off + ext_len).min(data.len());
    while off + 4 <= ext_end {
        let ty = u16::from_be_bytes([data[off], data[off + 1]]);
        let len = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
        off += 4;
        if ty == 0 && off + len <= data.len() && len >= 5 {
            // server_name_list(2) name_type(1) name_len(2) name
            let name_len = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
            if off + 5 + name_len <= data.len() {
                return Some(
                    String::from_utf8_lossy(&data[off + 5..off + 5 + name_len]).into_owned(),
                );
            }
        }
        off += len;
    }
    None
}

fn parse_http_host(data: &[u8]) -> Option<Option<String>> {
    let text = std::str::from_utf8(&data[..data.len().min(4096)]).ok()?;
    let mut lines = text.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    const METHODS: &[&str] = &[
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT",
    ];
    if !METHODS.contains(&method) {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let host = v.trim().split(':').next().unwrap_or("").to_string();
                return Some(Some(host));
            }
        }
    }
    Some(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_host() {
        let r = sniff_bytes(b"GET / HTTP/1.1\r\nHost: example.com:80\r\n\r\n");
        assert_eq!(r.protocol.as_deref(), Some("http"));
        assert_eq!(r.domain.as_deref(), Some("example.com"));
    }

    #[test]
    fn dns_udp() {
        let mut msg = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        let r = sniff_udp(&msg);
        assert_eq!(r.protocol.as_deref(), Some("dns"));
        assert_eq!(r.domain.as_deref(), Some("example.com"));
    }

    #[test]
    fn tls_sni() {
        // minimal ClientHello with SNI example.com
        let mut ext = Vec::new();
        let name = b"example.com";
        let mut sni = Vec::new();
        sni.extend_from_slice(&((3 + name.len()) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![1u8];
        hs.extend_from_slice(&[(body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8]);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 3, 1];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        let r = sniff_bytes(&rec);
        assert_eq!(r.protocol.as_deref(), Some("tls"));
        assert_eq!(r.domain.as_deref(), Some("example.com"));
    }
}
