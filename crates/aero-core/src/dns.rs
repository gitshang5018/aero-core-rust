//! DNS engine: rule-based server selection, FakeIP allocation with
//! reverse lookup, predefined/reject actions, TTL rewrite, cache, and
//! upstream UDP / DoH (https) / DoT (tls) servers, optionally via an
//! outbound detour.
use crate::config::{BoxErr, Config, RouteRule};
use crate::outbound::Outbounds;
use crate::router::{cidr_range, Router};
use crate::ruleset::MatchCtx;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

#[derive(Debug, Deserialize, Clone, Default)]
pub struct DnsServer {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub inet4_range: Option<String>,
    #[serde(default)]
    pub inet6_range: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub bind_interface: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct DnsRule {
    #[serde(flatten)]
    pub rule: RouteRule,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub rcode: Option<String>,
    #[serde(default)]
    pub rewrite_ttl: Option<u32>,
    #[serde(default)]
    pub disable_cache: bool,
}

pub fn query_type_list<'de, D>(deserializer: D) -> Result<Vec<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(serde_json::Value),
        Many(Vec<serde_json::Value>),
    }
    let values = match Option::<OneOrMany>::deserialize(deserializer)? {
        Some(OneOrMany::One(v)) => vec![v],
        Some(OneOrMany::Many(v)) => v,
        None => Vec::new(),
    };
    Ok(values
        .iter()
        .filter_map(|v| match v {
            serde_json::Value::Number(n) => n.as_u64().map(|n| n as u16),
            serde_json::Value::String(s) => qtype_from_name(s),
            _ => None,
        })
        .collect())
}

pub fn qtype_from_name(s: &str) -> Option<u16> {
    Some(match s.to_ascii_uppercase().as_str() {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "HTTPS" => 65,
        "SVCB" => 64,
        _ => return s.parse().ok(),
    })
}

struct FakeIp {
    v4_range: Option<(u32, u32)>,
    v6_range: Option<(u128, u128)>,
    next4: u32,
    next6: u128,
    by_domain: HashMap<String, IpAddr>,
    by_ip: HashMap<IpAddr, String>,
}

impl FakeIp {
    fn allocate(&mut self, domain: &str, v6: bool) -> Option<IpAddr> {
        let key = domain.to_ascii_lowercase();
        if let Some(ip) = self.by_domain.get(&key) {
            if ip.is_ipv6() == v6 {
                return Some(*ip);
            }
        }
        let ip = if v6 {
            let (start, end) = self.v6_range?;
            if self.next6 == 0 {
                self.next6 = start + 1;
            }
            let cur = self.next6;
            self.next6 = if cur >= end { start + 1 } else { cur + 1 };
            IpAddr::V6(Ipv6Addr::from(cur))
        } else {
            let (start, end) = self.v4_range?;
            if self.next4 == 0 {
                self.next4 = start + 1;
            }
            let cur = self.next4;
            self.next4 = if cur >= end { start + 1 } else { cur + 1 };
            IpAddr::V4(Ipv4Addr::from(cur))
        };
        self.by_domain.insert(key.clone(), ip);
        self.by_ip.insert(ip, key);
        Some(ip)
    }
    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self
                .v4_range
                .map(|(s, e)| s <= u32::from(v4) && u32::from(v4) <= e)
                .unwrap_or(false),
            IpAddr::V6(v6) => self
                .v6_range
                .map(|(s, e)| s <= u128::from(v6) && u128::from(v6) <= e)
                .unwrap_or(false),
        }
    }
}

pub struct DnsEngine {
    servers: HashMap<String, DnsServer>,
    rules: Vec<DnsRule>,
    final_server: Option<String>,
    default_resolver: Option<String>,
    fakeip: Mutex<FakeIp>,
    cache: Mutex<HashMap<(String, u16), (Instant, Vec<u8>)>>,
}

impl DnsEngine {
    pub fn new(cfg: &Config) -> Result<DnsEngine, BoxErr> {
        let mut servers = HashMap::new();
        let mut rules = Vec::new();
        let mut final_server = None;
        let mut fakeip = FakeIp {
            v4_range: None,
            v6_range: None,
            next4: 0,
            next6: 0,
            by_domain: HashMap::new(),
            by_ip: HashMap::new(),
        };
        if let Some(dns) = &cfg.dns {
            for v in &dns.servers {
                let server: DnsServer = serde_json::from_value(v.clone())
                    .map_err(|e| format!("dns server parse: {e}"))?;
                let tag = server.tag.clone().unwrap_or_else(|| server.kind.clone());
                if server.kind == "fakeip" {
                    if let Some(r) = &server.inet4_range {
                        if let Some((IpAddr::V4(s), IpAddr::V4(e))) = cidr_range(r) {
                            fakeip.v4_range = Some((u32::from(s), u32::from(e)));
                        }
                    }
                    if let Some(r) = &server.inet6_range {
                        if let Some((IpAddr::V6(s), IpAddr::V6(e))) = cidr_range(r) {
                            fakeip.v6_range = Some((u128::from(s), u128::from(e)));
                        }
                    }
                }
                servers.insert(tag, server);
            }
            for v in &dns.rules {
                let rule: DnsRule =
                    serde_json::from_value(v.clone()).map_err(|e| format!("dns rule parse: {e}"))?;
                rules.push(rule);
            }
            final_server = dns.final_server.clone();
        }
        let default_resolver = cfg.route.as_ref().and_then(|r| {
            r.default_domain_resolver.as_ref().and_then(|v| {
                v.as_str().map(String::from).or_else(|| {
                    v.get("server").and_then(|s| s.as_str()).map(String::from)
                })
            })
        });
        Ok(DnsEngine {
            servers,
            rules,
            final_server,
            default_resolver,
            fakeip: Mutex::new(fakeip),
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn fakeip_domain(&self, ip: IpAddr) -> Option<String> {
        let fake = self.fakeip.lock().unwrap();
        if fake.contains(ip) {
            fake.by_ip.get(&ip).cloned()
        } else {
            None
        }
    }
    pub fn is_fakeip(&self, ip: IpAddr) -> bool {
        self.fakeip.lock().unwrap().contains(ip)
    }

    fn rule_matches(&self, rule: &DnsRule, router: &Router, domain: &str, qtype: u16) -> bool {
        if !rule.rule.query_types().is_empty() && !rule.rule.query_types().contains(&qtype) {
            return false;
        }
        // Reuse route-rule matching with a synthetic destination.
        let mut dst = crate::router::Destination::new(domain, 53, "udp", "");
        dst.domain = Some(domain.to_string());
        dst.query_type = Some(qtype);
        // Rule-set conditions need query_type context: handle separately
        // when the rule is only rule_set based.
        if !rule.rule.rule_set.is_empty()
            && rule.rule.domain.is_empty()
            && rule.rule.domain_suffix.is_empty()
            && rule.rule.domain_regex.is_empty()
            && rule.rule.domain_keyword.is_empty()
            && rule.rule.rules.is_empty()
        {
            let ctx = MatchCtx {
                domain: Some(domain),
                ip: None,
                source_ip: None,
                source_port: None,
                port: Some(53),
                network: Some("udp"),
                query_type: Some(qtype),
            };
            let matched = rule.rule.rule_set.iter().any(|tag| {
                router
                    .rule_sets
                    .get(tag)
                    .map(|s| s.matches(&ctx))
                    .unwrap_or(false)
            });
            return matched != rule.rule.invert;
        }
        router.matches(&rule.rule, &dst)
    }

    /// Handle one DNS query packet; returns response packet.
    pub async fn handle(
        &self,
        query: &[u8],
        router: &Router,
        outbounds: &Arc<Outbounds>,
    ) -> Option<Vec<u8>> {
        let (domain, qtype) = crate::sniff::parse_dns_question(query)?;
        let domain = domain.trim_end_matches('.').to_string();
        for rule in &self.rules {
            if !self.rule_matches(rule, router, &domain, qtype) {
                continue;
            }
            match rule.rule.action.as_deref() {
                Some("reject") => {
                    return Some(build_response(query, 5, &[])); // REFUSED
                }
                Some("predefined") => {
                    let rcode = match rule.rcode.as_deref() {
                        Some("NXDOMAIN") => 3,
                        Some("SERVFAIL") => 2,
                        Some("REFUSED") => 5,
                        _ => 0,
                    };
                    return Some(build_response(query, rcode, &[]));
                }
                _ => {}
            }
            if let Some(server_tag) = &rule.server {
                return self
                    .query_server(server_tag, query, &domain, qtype, rule, outbounds)
                    .await;
            }
        }
        if let Some(final_tag) = &self.final_server {
            let rule = DnsRule::default();
            return self
                .query_server(final_tag, query, &domain, qtype, &rule, outbounds)
                .await;
        }
        Some(build_response(query, 2, &[]))
    }

    async fn query_server(
        &self,
        tag: &str,
        query: &[u8],
        domain: &str,
        qtype: u16,
        rule: &DnsRule,
        outbounds: &Arc<Outbounds>,
    ) -> Option<Vec<u8>> {
        let server = self.servers.get(tag)?;
        if server.kind == "fakeip" {
            let ttl = rule.rewrite_ttl.unwrap_or(60);
            let mut fake = self.fakeip.lock().unwrap();
            return match qtype {
                1 => match fake.allocate(domain, false) {
                    Some(IpAddr::V4(ip)) => Some(build_response(
                        query,
                        0,
                        &[answer_record(1, ttl, &ip.octets())],
                    )),
                    _ => Some(build_response(query, 0, &[])),
                },
                28 => match fake.allocate(domain, true) {
                    Some(IpAddr::V6(ip)) => Some(build_response(
                        query,
                        0,
                        &[answer_record(28, ttl, &ip.octets())],
                    )),
                    _ => Some(build_response(query, 0, &[])),
                },
                _ => Some(build_response(query, 0, &[])),
            };
        }
        let cache_key = (domain.to_ascii_lowercase(), qtype);
        if !rule.disable_cache {
            if let Some((expiry, resp)) = self.cache.lock().unwrap().get(&cache_key) {
                if *expiry > Instant::now() {
                    let mut resp = resp.clone();
                    if resp.len() >= 2 && query.len() >= 2 {
                        resp[0] = query[0];
                        resp[1] = query[1];
                    }
                    return Some(resp);
                }
            }
        }
        let resp = self.upstream(server, query, outbounds).await;
        match resp {
            Ok(mut resp) => {
                if let Some(ttl) = rule.rewrite_ttl {
                    rewrite_ttls(&mut resp, ttl);
                }
                if !rule.disable_cache {
                    if let Some(min_ttl) = min_answer_ttl(&resp) {
                        self.cache.lock().unwrap().insert(
                            cache_key,
                            (Instant::now() + Duration::from_secs(min_ttl as u64), resp.clone()),
                        );
                    }
                }
                Some(resp)
            }
            Err(e) => {
                eprintln!("[aero-core] dns upstream {tag} failed: {e}");
                Some(build_response(query, 2, &[]))
            }
        }
    }

    async fn upstream(
        &self,
        server: &DnsServer,
        query: &[u8],
        outbounds: &Arc<Outbounds>,
    ) -> Result<Vec<u8>, BoxErr> {
        let host = server
            .server
            .clone()
            .ok_or("dns server missing server address")?;
        match server.kind.as_str() {
            "udp" => {
                let port = server.server_port.unwrap_or(53);
                if let Some(detour) = &server.detour {
                    if detour != "direct" {
                        return Err(format!(
                            "dns udp detour via {detour} not implemented (udp outbound)"
                        )
                        .into());
                    }
                }
                let socket = UdpSocket::bind(if host.contains(':') {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                })
                .await?;
                // bind_interface (pppoe-wan on the router): SO_BINDTODEVICE
                // so the query bypasses tproxy DNS hijack / FakeIP.
                #[cfg(target_os = "linux")]
                if let Some(iface) = &server.bind_interface {
                    use std::os::unix::io::AsRawFd;
                    let cname = std::ffi::CString::new(iface.as_str())
                        .map_err(|_| "bad bind_interface")?;
                    let rc = unsafe {
                        libc::setsockopt(
                            socket.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_BINDTODEVICE,
                            cname.as_ptr() as *const libc::c_void,
                            (iface.len() + 1) as libc::socklen_t,
                        )
                    };
                    if rc != 0 {
                        eprintln!(
                            "[aero-core] dns bind_interface {iface} failed: {}",
                            std::io::Error::last_os_error()
                        );
                    }
                }
                // DNS server address itself: IP in practice (bootstrap);
                // a domain here falls back to system lookup but a
                // FakeIP answer is refused, never dialed.
                let addr: IpAddr = match host.parse() {
                    Ok(ip) => ip,
                    Err(_) => tokio::net::lookup_host((host.as_str(), port))
                        .await?
                        .map(|a| a.ip())
                        .find(|ip| !self.is_fakeip(*ip))
                        .ok_or_else(|| format!("dns server {host}: only FakeIP answers"))?,
                };
                let _ = outbounds;
                socket.connect((addr, port)).await?;
                socket.send(query).await?;
                let mut buf = vec![0u8; 4096];
                let n = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf))
                    .await
                    .map_err(|_| "dns udp timeout")??;
                buf.truncate(n);
                Ok(buf)
            }
            "tcp" | "tls" => {
                let port = server
                    .server_port
                    .unwrap_or(if server.kind == "tls" { 853 } else { 53 });
                let detour = server.detour.as_deref().unwrap_or("direct");
                let stream = outbounds.dial_tcp(detour, &host, port).await?;
                let mut stream: crate::stream::BoxStream = if server.kind == "tls" {
                    let tls = crate::clash::tls_connect(stream, &host).await?;
                    crate::stream::boxed(tls)
                } else {
                    stream
                };
                stream
                    .write_all(&(query.len() as u16).to_be_bytes())
                    .await?;
                stream.write_all(query).await?;
                let mut len_buf = [0u8; 2];
                tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len_buf))
                    .await
                    .map_err(|_| "dns tcp timeout")??;
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut resp = vec![0u8; len];
                stream.read_exact(&mut resp).await?;
                Ok(resp)
            }
            "https" => {
                let port = server.server_port.unwrap_or(443);
                let path = server.path.clone().unwrap_or_else(|| "/dns-query".into());
                let detour = server.detour.as_deref().unwrap_or("direct");
                let stream = outbounds.dial_tcp(detour, &host, port).await?;
                let mut tls = crate::clash::tls_connect(stream, &host).await?;
                let req = format!(
                    "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    query.len()
                );
                tls.write_all(req.as_bytes()).await?;
                tls.write_all(query).await?;
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match tokio::time::timeout(Duration::from_secs(5), tls.read(&mut chunk)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => raw.extend_from_slice(&chunk[..n]),
                        // Servers often close without TLS close_notify;
                        // keep whatever body already arrived.
                        Ok(Err(_)) if !raw.is_empty() => break,
                        Ok(Err(e)) => return Err(e.into()),
                        Err(_) if !raw.is_empty() => break,
                        Err(_) => return Err("doh timeout".into()),
                    }
                }
                let split = raw
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .ok_or("doh bad http response")?;
                let head = String::from_utf8_lossy(&raw[..split]).into_owned();
                if !head.contains(" 200") {
                    return Err(format!("doh http error: {}", head.lines().next().unwrap_or("")).into());
                }
                let body = &raw[split + 4..];
                if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
                    Ok(dechunk(body))
                } else {
                    Ok(body.to_vec())
                }
            }
            other => Err(format!("unsupported dns server type {other}").into()),
        }
    }

    /// Resolve a domain to real IPs through the kernel DNS config,
    /// never the system resolver (on the router that returns FakeIP).
    /// Order: route.default_domain_resolver, then non-fakeip servers
    /// with direct/no detour, then final. FakeIP-range answers are
    /// discarded. A first, then AAAA.
    pub async fn resolve_real(
        &self,
        domain: &str,
        outbounds: &Arc<Outbounds>,
    ) -> Vec<IpAddr> {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return vec![ip];
        }
        let mut tags: Vec<String> = Vec::new();
        let mut push = |t: &str| {
            if self.servers.get(t).map(|s| s.kind != "fakeip").unwrap_or(false)
                && !tags.iter().any(|x| x == t)
            {
                tags.push(t.to_string());
            }
        };
        if let Some(t) = &self.default_resolver {
            push(t);
        }
        for (t, s) in &self.servers {
            if s.detour.as_deref().map(|d| d == "direct").unwrap_or(true) {
                push(t);
            }
        }
        if let Some(t) = &self.final_server {
            push(t);
        }
        for qtype in [1u16, 28] {
            let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in domain.trim_end_matches('.').split('.') {
                query.push(label.len() as u8);
                query.extend_from_slice(label.as_bytes());
            }
            query.push(0);
            query.extend_from_slice(&qtype.to_be_bytes());
            query.extend_from_slice(&1u16.to_be_bytes());
            for tag in &tags {
                let rule = DnsRule::default();
                if let Some(resp) = self
                    .query_server(tag, &query, domain, qtype, &rule, outbounds)
                    .await
                {
                    let ips: Vec<IpAddr> = parse_answers(&resp)
                        .into_iter()
                        .filter(|ip| !self.is_fakeip(*ip))
                        .collect();
                    if !ips.is_empty() {
                        return ips;
                    }
                }
            }
        }
        Vec::new()
    }

    pub async fn resolve(
        &self,
        domain: &str,
        _router: &Router,
        outbounds: &Arc<Outbounds>,
    ) -> Option<IpAddr> {
        self.resolve_real(domain, outbounds).await.into_iter().next()
    }
}

fn dechunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&rest[..pos]).trim(),
            16,
        )
        .unwrap_or(0);
        if size == 0 || pos + 2 + size > rest.len() {
            break;
        }
        out.extend_from_slice(&rest[pos + 2..pos + 2 + size]);
        rest = &rest[pos + 2 + size + 2.min(rest.len() - (pos + 2 + size))..];
    }
    out
}

pub fn build_response(query: &[u8], rcode: u8, answers: &[Vec<u8>]) -> Vec<u8> {
    let mut resp = Vec::new();
    if query.len() < 12 {
        return resp;
    }
    resp.extend_from_slice(&query[..2]); // id
    let rd = query[2] & 0x01;
    resp.push(0x80 | rd); // QR + RD
    resp.push(0x80 | (rcode & 0x0f)); // RA + rcode
    resp.extend_from_slice(&query[4..6]); // qdcount
    resp.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    resp.extend_from_slice(&[0, 0, 0, 0]);
    // question section
    if let Some(qend) = question_end(query) {
        resp.extend_from_slice(&query[12..qend]);
    }
    for a in answers {
        resp.extend_from_slice(a);
    }
    resp
}

fn answer_record(rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut rec = vec![0xc0, 0x0c];
    rec.extend_from_slice(&rtype.to_be_bytes());
    rec.extend_from_slice(&1u16.to_be_bytes()); // IN
    rec.extend_from_slice(&ttl.to_be_bytes());
    rec.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    rec.extend_from_slice(rdata);
    rec
}

pub fn question_end(msg: &[u8]) -> Option<usize> {
    let mut off = 12;
    loop {
        let len = *msg.get(off)? as usize;
        if len == 0 {
            return Some(off + 1 + 4);
        }
        if len & 0xc0 == 0xc0 {
            return Some(off + 2 + 4);
        }
        off += 1 + len;
        if off > msg.len() {
            return None;
        }
    }
}

fn skip_name(msg: &[u8], mut off: usize) -> Option<usize> {
    loop {
        let len = *msg.get(off)? as usize;
        if len == 0 {
            return Some(off + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(off + 2);
        }
        off += 1 + len;
        if off > msg.len() {
            return None;
        }
    }
}

fn rr_offsets(msg: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    if msg.len() < 12 {
        return offsets;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12;
    for _ in 0..qd {
        match skip_name(msg, off) {
            Some(n) => off = n + 4,
            None => return offsets,
        }
    }
    for _ in 0..an {
        let Some(name_end) = skip_name(msg, off) else {
            break;
        };
        if name_end + 10 > msg.len() {
            break;
        }
        offsets.push(name_end);
        let rdlen = u16::from_be_bytes([msg[name_end + 8], msg[name_end + 9]]) as usize;
        off = name_end + 10 + rdlen;
    }
    offsets
}

fn rewrite_ttls(msg: &mut [u8], ttl: u32) {
    for off in rr_offsets(msg) {
        if off + 8 <= msg.len() {
            msg[off + 4..off + 8].copy_from_slice(&ttl.to_be_bytes());
        }
    }
}

fn min_answer_ttl(msg: &[u8]) -> Option<u32> {
    rr_offsets(msg)
        .iter()
        .filter(|off| **off + 8 <= msg.len())
        .map(|off| u32::from_be_bytes(msg[off + 4..off + 8].try_into().unwrap()))
        .min()
        .filter(|ttl| *ttl > 0)
}

pub fn parse_answers(msg: &[u8]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for off in rr_offsets(msg) {
        if off + 10 > msg.len() {
            continue;
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        if rtype == 1 && rdlen == 4 && off + 14 <= msg.len() {
            out.push(IpAddr::V4(Ipv4Addr::new(msg[off+10],msg[off+11],msg[off+12],msg[off+13])));
        } else if rtype == 28 && rdlen == 16 && off + 26 <= msg.len() {
            let mut b = [0u8; 16];
            b.copy_from_slice(&msg[off + 10..off + 26]);
            out.push(IpAddr::V6(Ipv6Addr::from(b)));
        }
    }
    out
}

pub fn parse_first_a(msg: &[u8]) -> Option<IpAddr> {
    for off in rr_offsets(msg) {
        if off + 10 > msg.len() {
            continue;
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        if rtype == 1 && rdlen == 4 && off + 14 <= msg.len() {
            return Some(IpAddr::V4(Ipv4Addr::new(
                msg[off + 10],
                msg[off + 11],
                msg[off + 12],
                msg[off + 13],
            )));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(domain: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in domain.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    #[test]
    fn dns_rule_query_type_parse() {
        let rule: DnsRule = serde_json::from_value(serde_json::json!({
            "action": "reject", "query_type": [65]
        }))
        .unwrap();
        assert_eq!(rule.rule.query_types(), vec![65]);
        let rule: DnsRule = serde_json::from_value(serde_json::json!({
            "type": "logical", "mode": "and",
            "rules": [{"query_type": ["A", "AAAA"]}],
            "server": "dns-fakeip"
        }))
        .unwrap();
        assert_eq!(rule.rule.rules[0].query_types(), vec![1, 28]);
    }

    #[test]
    fn fakeip_response() {
        let q = query("example.com", 1);
        let resp = build_response(&q, 0, &[answer_record(1, 60, &[198, 18, 0, 1])]);
        assert_eq!(parse_first_a(&resp), Some("198.18.0.1".parse().unwrap()));
        assert_eq!(min_answer_ttl(&resp), Some(60));
    }
}
