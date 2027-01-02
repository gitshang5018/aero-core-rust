//! Shared stream type and small helpers (address encoding, base64, random).
use crate::config::BoxErr;
use std::net::IpAddr;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

pub type BoxStream = Pin<Box<dyn AsyncReadWrite>>;

/// Factory for extra connections to the same node server (xhttp packet-up
/// over HTTP/1.1 needs one connection per upload POST).
pub type Redial = std::sync::Arc<
    dyn Fn() -> Pin<Box<dyn std::future::Future<Output = Result<BoxStream, BoxErr>> + Send>>
        + Send
        + Sync,
>;

pub fn boxed<S: AsyncReadWrite + 'static>(s: S) -> BoxStream {
    Box::pin(s)
}

/// SOCKS5-style address: ATYP + addr + port(BE). Used by trojan/ss/socks.
pub fn encode_addr(host: &str, port: u16) -> Result<Vec<u8>, BoxErr> {
    encode_addr_typed(host, port, false)
}

/// VLESS/VMess address types differ: 1=IPv4, 2=domain, 3=IPv6.
pub fn encode_addr_vless(host: &str, port: u16) -> Result<Vec<u8>, BoxErr> {
    encode_addr_typed(host, port, true)
}

fn encode_addr_typed(host: &str, port: u16, vless: bool) -> Result<Vec<u8>, BoxErr> {
    let mut out = Vec::with_capacity(host.len() + 4);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            out.push(if vless { 0x03 } else { 0x04 });
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(format!("domain too long for address encoding: {} bytes", host.len()).into());
            }
            out.push(if vless { 0x02 } else { 0x03 });
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    use ring::rand::SecureRandom;
    let mut buf = vec![0u8; n];
    ring::rand::SystemRandom::new()
        .fill(&mut buf)
        .expect("system random");
    buf
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>, BoxErr> {
    let mut vals = Vec::with_capacity(s.len());
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return Err(format!("invalid base64 character: {}", c as char).into()),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return Err("invalid base64 length".into());
        }
        let mut n: u32 = 0;
        for i in 0..4 {
            n = (n << 6) | (*chunk.get(i).unwrap_or(&0) as u32);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16], BoxErr> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(format!("invalid uuid: {s}").into());
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid uuid: {s}"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addr_encoding() {
        assert_eq!(encode_addr("1.2.3.4", 443).unwrap(), vec![1, 1, 2, 3, 4, 0x01, 0xbb]);
        let d = encode_addr("example.com", 80).unwrap();
        assert!(encode_addr(&"a".repeat(256), 80).is_err());
        assert_eq!(d[0], 3);
        assert_eq!(d[1], 11);
        assert_eq!(&d[d.len() - 2..], &[0, 80]);
    }

    #[test]
    fn base64_roundtrip() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"hello world!"] {
            assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
        }
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
    }

    #[test]
    fn uuid_parse() {
        let u = parse_uuid("00000000-0000-4000-8000-000000000001").unwrap();
        assert_eq!(u[15], 1);
        assert!(parse_uuid("nope").is_err());
    }
}
