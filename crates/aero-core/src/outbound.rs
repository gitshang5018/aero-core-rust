//! Outbound dispatch: direct, selector/urltest resolution, node
//! protocols (vless/vmess/trojan/shadowsocks/socks/http, hysteria2,
//! tsubasa, tuic, anytls, wireguard endpoint).
use crate::config::{BoxErr, Config, Outbound};
use crate::stream::{boxed, BoxStream};
use crate::tls::TlsOptions;
use crate::transport::TransportOptions;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

pub struct Outbounds {
    map: HashMap<String, Outbound>,
    order: Vec<String>,
    /// selector/urltest tag -> currently selected member tag
    selected: Mutex<HashMap<String, String>>,
    /// last measured delay per tag (ms), -1 unknown
    delays: Mutex<HashMap<String, i64>>,
    /// Lazily created hysteria2 clients by tag (phase 3 batch 1);
    /// each caches one multiplexed QUIC connection.
    hy2_clients: Mutex<HashMap<String, Arc<crate::protocol_hy2::Hy2Client>>>,
    tuic_clients: Mutex<HashMap<String, Arc<crate::protocol_tuic::TuicClient>>>,
    anytls_clients: Mutex<HashMap<String, Arc<crate::protocol_anytls::AnyTlsClient>>>,
    wg_clients: tokio::sync::Mutex<HashMap<String, Arc<crate::protocol_wireguard::WgClient>>>,
    /// Kernel DNS engine for real (non-FakeIP) resolution of node
    /// server and destination domains; set after construction.
    dns: Mutex<Option<Arc<crate::dns::DnsEngine>>>,
    addr_cache: Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>,
    /// Lazily created tsubasa node clients by tag (phase 3 batch 2).
    #[cfg(feature = "tsubasa")]
    tsubasa_clients: tokio::sync::Mutex<HashMap<String, Arc<aero_tsubasa::Client>>>,
}

impl Outbounds {
    pub fn new(cfg: &Config) -> Outbounds {
        let mut map = HashMap::new();
        let mut order = Vec::new();
        let mut selected = HashMap::new();
        for o in &cfg.outbounds {
            order.push(o.tag().to_string());
            if matches!(o.kind.as_str(), "selector" | "urltest") {
                let cur = o
                    .default
                    .clone()
                    .filter(|d| o.outbounds.contains(d))
                    .unwrap_or_else(|| o.outbounds[0].clone());
                selected.insert(o.tag().to_string(), cur);
            }
            map.insert(o.tag().to_string(), o.clone());
        }
        Outbounds {
            map,
            order,
            selected: Mutex::new(selected),
            delays: Mutex::new(HashMap::new()),
            hy2_clients: Mutex::new(HashMap::new()),
            tuic_clients: Mutex::new(HashMap::new()),
            anytls_clients: Mutex::new(HashMap::new()),
            wg_clients: tokio::sync::Mutex::new(HashMap::new()),
            dns: Mutex::new(None),
            addr_cache: Mutex::new(HashMap::new()),
            #[cfg(feature = "tsubasa")]
            tsubasa_clients: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn tags(&self) -> &[String] {
        &self.order
    }
    pub fn get(&self, tag: &str) -> Option<&Outbound> {
        self.map.get(tag)
    }
    pub fn selected(&self, tag: &str) -> Option<String> {
        self.selected.lock().unwrap().get(tag).cloned()
    }
    pub fn select(&self, group: &str, member: &str) -> Result<(), BoxErr> {
        let o = self
            .map
            .get(group)
            .ok_or_else(|| format!("outbound not found: {group}"))?;
        if !matches!(o.kind.as_str(), "selector" | "urltest") {
            return Err(format!("outbound {group} is not a selector").into());
        }
        if !o.outbounds.iter().any(|m| m == member) {
            return Err(format!("{member} is not a member of {group}").into());
        }
        self.selected
            .lock()
            .unwrap()
            .insert(group.to_string(), member.to_string());
        Ok(())
    }
    pub fn set_delay(&self, tag: &str, ms: i64) {
        self.delays.lock().unwrap().insert(tag.to_string(), ms);
    }
    pub fn delay(&self, tag: &str) -> i64 {
        *self.delays.lock().unwrap().get(tag).unwrap_or(&-1)
    }

    pub fn set_dns(&self, dns: Arc<crate::dns::DnsEngine>) {
        *self.dns.lock().unwrap() = Some(dns);
    }

    fn is_fakeip(&self, ip: IpAddr) -> bool {
        if let Some(dns) = self.dns.lock().unwrap().as_ref() {
            if dns.is_fakeip(ip) {
                return true;
            }
        }
        matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
    }

    /// Real IPs for a host via kernel DNS config (default domain
    /// resolver first), cached 60s. System DNS is only a last resort
    /// and FakeIP answers are filtered out, never dialed.
    pub async fn resolve_ips(self: &Arc<Self>, host: &str) -> Vec<IpAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return vec![ip];
        }
        let key = host.to_ascii_lowercase();
        if let Some((at, ips)) = self.addr_cache.lock().unwrap().get(&key) {
            if at.elapsed() < Duration::from_secs(60) {
                return ips.clone();
            }
        }
        let dns = self.dns.lock().unwrap().clone();
        let mut ips = match &dns {
            Some(d) => d.resolve_real(host, self).await,
            None => Vec::new(),
        };
        if ips.is_empty() {
            if let Ok(addrs) = tokio::net::lookup_host((host, 443)).await {
                ips = addrs.map(|a| a.ip()).filter(|ip| !self.is_fakeip(*ip)).collect();
            }
        }
        ips.dedup();
        if ips.is_empty() {
            // Negative cache 10s: avoid repeating slow DNS timeouts
            // on every dial (delay tests especially).
            self.addr_cache
                .lock()
                .unwrap()
                .insert(key.clone(), (Instant::now() - Duration::from_secs(50), Vec::new()));
        }
        if !ips.is_empty() {
            self.addr_cache
                .lock()
                .unwrap()
                .insert(key, (Instant::now(), ips.clone()));
        }
        ips
    }

    /// TCP connect with happy-eyeballs stagger over resolved IPs.
    pub async fn connect_host(
        self: &Arc<Self>,
        host: &str,
        port: u16,
    ) -> Result<TcpStream, BoxErr> {
        let ips = self.resolve_ips(host).await;
        if ips.is_empty() {
            return Err(format!(
                "resolve {host}: no real addresses (kernel DNS failed, system DNS only FakeIP?)"
            )
            .into());
        }
        let mut last_err: Option<BoxErr> = None;
        let mut pending: Vec<tokio::task::JoinHandle<Result<TcpStream, std::io::Error>>> =
            Vec::new();
        for (i, ip) in ips.iter().take(4).enumerate() {
            let addr = SocketAddr::new(*ip, port);
            pending.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(250 * i as u64)).await;
                tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout"))?
            }));
        }
        while !pending.is_empty() {
            let (done, _idx, rest) = futures_join_first(pending).await;
            pending = rest;
            match done {
                Ok(Ok(stream)) => {
                    for h in pending {
                        h.abort();
                    }
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Ok(Err(e)) => last_err = Some(e.into()),
                Err(e) => last_err = Some(e.to_string().into()),
            }
        }
        Err(format!("dial {host}:{port}: {}", last_err.map(|e| e.to_string()).unwrap_or_default()).into())
    }

    /// Resolve selector/urltest chains to a concrete outbound tag.
    pub fn resolve(&self, tag: &str) -> Result<String, BoxErr> {
        let mut cur = tag.to_string();
        for _ in 0..16 {
            let o = self
                .map
                .get(&cur)
                .ok_or_else(|| format!("outbound not found: {cur}"))?;
            match o.kind.as_str() {
                "selector" | "urltest" => {
                    cur = self
                        .selected(&cur)
                        .ok_or_else(|| format!("selector {cur} has no selection"))?;
                }
                _ => return Ok(cur),
            }
        }
        Err("selector chain too deep (cycle?)".into())
    }

    pub fn dial_tcp(
        self: &Arc<Self>,
        tag: &str,
        host: &str,
        port: u16,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<BoxStream, BoxErr>> + Send>,
    > {
        let this = self.clone();
        let tag = tag.to_string();
        let host = host.to_string();
        Box::pin(async move {
            if tag == "block" {
                return Err("blocked by route rule".into());
            }
            let concrete = this.resolve(&tag)?;
            let o = this.map.get(&concrete).unwrap().clone();
            match o.kind.as_str() {
                "direct" => {
                    let stream = this.connect_host(&host, port).await?;
                    Ok(boxed(stream))
                }
                "block" => Err("blocked by route rule".into()),
                "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http" => {
                    this.dial_node(&o, &host, port).await
                }
                "hysteria2" => this.hy2_client(&o).await?.dial_tcp(&host, port).await,
                "tuic" => this.tuic_client(&o).await?.dial_tcp(&host, port).await,
                "anytls" => this.anytls_client(&o)?.dial_tcp(&host, port).await,
                "wireguard" => this.dial_wireguard(&o, &host, port).await,
                "tsubasa" => this.dial_tsubasa(&o, &host, port).await,
                k if o.is_placeholder_node() => Err(format!(
                    "outbound {concrete} ({k}) not implemented yet (phase 2/3)"
                )
                .into()),
                k => Err(format!("unsupported outbound type {k} ({concrete})").into()),
            }
        })
    }

    async fn hy2_client(
        self: &Arc<Self>,
        o: &Outbound,
    ) -> Result<Arc<crate::protocol_hy2::Hy2Client>, BoxErr> {
        if let Some(c) = self.hy2_clients.lock().unwrap().get(o.tag()) {
            return Ok(c.clone());
        }
        // Pre-resolve server domain via kernel DNS (system DNS on the
        // router returns FakeIP); keep original name as SNI.
        let mut node = o.clone();
        if let Some(server) = &o.server {
            if server.parse::<IpAddr>().is_err() {
                let ips = self.resolve_ips(server).await;
                let ip = ips.first().ok_or_else(|| {
                    format!("hysteria2 {}: resolve {server}: no real addresses", o.tag())
                })?;
                let tls = node
                    .extra
                    .entry("tls".into())
                    .or_insert_with(|| serde_json::json!({}));
                if tls.get("server_name").and_then(|v| v.as_str()).is_none() {
                    tls["server_name"] = serde_json::json!(server);
                }
                node.server = Some(ip.to_string());
            }
        }
        let client = crate::protocol_hy2::Hy2Client::new(&node)?;
        self.hy2_clients
            .lock()
            .unwrap()
            .insert(o.tag().to_string(), client.clone());
        Ok(client)
    }

    /// Pre-resolve a node server domain via kernel DNS (system DNS on
    /// the router returns FakeIP); keep the original name as TLS SNI.
    async fn preresolve_server(self: &Arc<Self>, o: &Outbound, proto: &str) -> Result<Outbound, BoxErr> {
        let mut node = o.clone();
        if let Some(server) = &o.server {
            if server.parse::<IpAddr>().is_err() {
                let ips = self.resolve_ips(server).await;
                let ip = ips
                    .iter()
                    .find(|i| i.is_ipv4())
                    .or_else(|| ips.first())
                    .ok_or_else(|| {
                        format!("{proto} {}: resolve {server}: no real addresses", o.tag())
                    })?;
                let tls = node
                    .extra
                    .entry("tls".into())
                    .or_insert_with(|| serde_json::json!({}));
                if tls.get("server_name").and_then(|v| v.as_str()).is_none() {
                    tls["server_name"] = serde_json::json!(server);
                }
                node.server = Some(ip.to_string());
            }
        }
        Ok(node)
    }

    async fn tuic_client(
        self: &Arc<Self>,
        o: &Outbound,
    ) -> Result<Arc<crate::protocol_tuic::TuicClient>, BoxErr> {
        if let Some(c) = self.tuic_clients.lock().unwrap().get(o.tag()) {
            return Ok(c.clone());
        }
        let node = self.preresolve_server(o, "tuic").await?;
        let client = crate::protocol_tuic::TuicClient::new(&node)?;
        self.tuic_clients
            .lock()
            .unwrap()
            .insert(o.tag().to_string(), client.clone());
        Ok(client)
    }

    fn anytls_client(
        self: &Arc<Self>,
        o: &Outbound,
    ) -> Result<Arc<crate::protocol_anytls::AnyTlsClient>, BoxErr> {
        if let Some(c) = self.anytls_clients.lock().unwrap().get(o.tag()) {
            return Ok(c.clone());
        }
        // Dial closure: detour stream or direct TCP, then TLS wrap
        // (AnyTLS always TLS; reality/utls handled by tls::wrap).
        let weak = Arc::downgrade(self);
        let node = o.clone();
        let dial: crate::protocol_anytls::DialFn = Arc::new(move || {
            let weak = weak.clone();
            let node = node.clone();
            Box::pin(async move {
                let this = weak
                    .upgrade()
                    .ok_or_else(|| -> BoxErr { "anytls: outbounds gone".into() })?;
                let server = node
                    .server
                    .clone()
                    .ok_or_else(|| format!("anytls {} missing server", node.tag()))?;
                let server_port = node
                    .server_port
                    .ok_or_else(|| format!("anytls {} missing server_port", node.tag()))?;
                let stream: BoxStream =
                    if let Some(detour) = node.extra.get("detour").and_then(|v| v.as_str()) {
                        if detour.is_empty() {
                            crate::stream::boxed(this.connect_host(&server, server_port).await?)
                        } else {
                            this.dial_tcp(detour, &server, server_port).await?
                        }
                    } else {
                        crate::stream::boxed(this.connect_host(&server, server_port).await?)
                    };
                let mut tls_opts = TlsOptions::from_outbound(&node);
                tls_opts.enabled = true;
                let (stream, _, _) =
                    crate::tls::wrap(stream, &tls_opts, &server, &[]).await?;
                Ok(stream)
            })
        });
        let client = crate::protocol_anytls::AnyTlsClient::new(o, dial)?;
        self.anytls_clients
            .lock()
            .unwrap()
            .insert(o.tag().to_string(), client.clone());
        Ok(client)
    }

    async fn wg_client(
        self: &Arc<Self>,
        o: &Outbound,
    ) -> Result<Arc<crate::protocol_wireguard::WgClient>, BoxErr> {
        let mut clients = self.wg_clients.lock().await;
        if let Some(c) = clients.get(o.tag()) {
            return Ok(c.clone());
        }
        let cfg = crate::protocol_wireguard::WgConfig::from_outbound(o)?;
        let mut peer_addrs = Vec::new();
        for peer in &cfg.peers {
            let ip = if let Ok(ip) = peer.address.parse::<IpAddr>() {
                ip
            } else {
                let ips = self.resolve_ips(&peer.address).await;
                *ips.iter()
                    .find(|i| i.is_ipv4())
                    .or_else(|| ips.first())
                    .ok_or_else(|| {
                        format!(
                            "wireguard {}: resolve {}: no real addresses",
                            o.tag(),
                            peer.address
                        )
                    })?
            };
            peer_addrs.push(SocketAddr::new(ip, peer.port));
        }
        let client = crate::protocol_wireguard::WgClient::new(cfg, peer_addrs).await?;
        clients.insert(o.tag().to_string(), client.clone());
        Ok(client)
    }

    async fn dial_wireguard(
        self: &Arc<Self>,
        o: &Outbound,
        host: &str,
        port: u16,
    ) -> Result<BoxStream, BoxErr> {
        let client = self.wg_client(o).await?;
        // Tunnel needs a real destination IP: resolve via kernel DNS.
        let dial_host = if host.parse::<IpAddr>().is_ok() {
            host.to_string()
        } else {
            let ips = self.resolve_ips(host).await;
            let has_v4 = client
                .config()
                .addresses
                .iter()
                .any(|(ip, _)| ip.is_ipv4());
            ips.iter()
                .find(|i| i.is_ipv4() == has_v4)
                .or_else(|| ips.first())
                .map(|i| i.to_string())
                .ok_or_else(|| format!("wireguard dial {host}:{port}: no real addresses"))?
        };
        client.dial_tcp(&dial_host, port).await
    }

    /// Open a UDP session through an outbound (hysteria2 or
    /// tsubasa); direct UDP is handled by the inbound's own socket,
    /// other node types return a clear error.
    pub async fn dial_udp(self: &Arc<Self>, tag: &str) -> Result<Arc<UdpSession>, BoxErr> {
        if tag == "block" {
            return Err("blocked by route rule".into());
        }
        let concrete = self.resolve(tag)?;
        let o = self.map.get(&concrete).unwrap().clone();
        match o.kind.as_str() {
            "hysteria2" => Ok(Arc::new(UdpSession::Hy2(
                self.hy2_client(&o).await?.dial_udp().await?,
            ))),
            "tuic" => {
                let client = self.tuic_client(&o).await?;
                if *client.udp_mode() == crate::protocol_tuic::UdpMode::OverStream {
                    let stream = client
                        .dial_tcp(crate::protocol_anytls::UOT_MAGIC, 0)
                        .await?;
                    Ok(Arc::new(UdpSession::Uot(Arc::new(
                        crate::protocol_anytls::UotUdpSession::new(stream),
                    ))))
                } else {
                    Ok(Arc::new(UdpSession::Tuic(client.dial_udp().await?)))
                }
            }
            "anytls" => Ok(Arc::new(UdpSession::Uot(
                self.anytls_client(&o)?.dial_udp().await?,
            ))),
            "wireguard" => Ok(Arc::new(UdpSession::Wg {
                session: self.wg_client(&o).await?.dial_udp().await?,
                outbounds: Arc::downgrade(self),
            })),
            "tsubasa" => Ok(Arc::new(UdpSession::Tsubasa(
                self.tsubasa_client(&o).await?.dial_udp().await?,
            ))),
            k => Err(format!(
                "udp via outbound {concrete} ({k}) not implemented yet"
            )
            .into()),
        }
    }

    /// Tsubasa node (phase 3 batch 2): UDP + obfuscation subset via the
    /// aero-tsubasa crate; unsupported node options (faketcp, look,
    /// via, also/ports) fail loudly there, never silently downgrade.
    #[cfg(feature = "tsubasa")]
    async fn tsubasa_client(
        self: &Arc<Self>,
        o: &Outbound,
    ) -> Result<Arc<aero_tsubasa::Client>, BoxErr> {
        let mut clients = self.tsubasa_clients.lock().await;
        match clients.get(o.tag()) {
            Some(c) => Ok(c.clone()),
            None => {
                let mut cfg = tsubasa_node_config(o)?;
                if cfg.server.parse::<IpAddr>().is_err() {
                    let ips = self.resolve_ips(&cfg.server).await;
                    let ip = ips.iter().find(|i| i.is_ipv4()).or_else(|| ips.first()).ok_or_else(|| {
                        format!("tsubasa {}: resolve {}: no real addresses", o.tag(), cfg.server)
                    })?;
                    cfg.server = ip.to_string();
                }
                let client = Arc::new(aero_tsubasa::Client::new(cfg).await?);
                clients.insert(o.tag().to_string(), client.clone());
                Ok(client)
            }
        }
    }

    #[cfg(not(feature = "tsubasa"))]
    async fn tsubasa_client(
        self: &Arc<Self>,
        o: &Outbound,
    ) -> Result<Arc<()>, BoxErr> {
        Err(format!(
            "outbound {} (tsubasa): built without the tsubasa feature;              rebuild with default features or use sing-box-aero for this node",
            o.tag()
        )
        .into())
    }

    #[cfg(feature = "tsubasa")]
    async fn dial_tsubasa(
        self: &Arc<Self>,
        o: &Outbound,
        host: &str,
        port: u16,
    ) -> Result<BoxStream, BoxErr> {
        // IP-packet tunnel needs a real destination IP: resolve via
        // kernel DNS, never system DNS (FakeIP on the router).
        let dial_host = if host.parse::<IpAddr>().is_ok() {
            host.to_string()
        } else {
            let ips = self.resolve_ips(host).await;
            ips.iter()
                .find(|i| i.is_ipv4())
                .or_else(|| ips.first())
                .map(|i| i.to_string())
                .ok_or_else(|| format!("tsubasa dial {host}:{port}: no real addresses"))?
        };
        let stream = self.tsubasa_client(o).await?.dial(&dial_host, port).await?;
        Ok(boxed(stream))
    }

    #[cfg(not(feature = "tsubasa"))]
    async fn dial_tsubasa(
        self: &Arc<Self>,
        o: &Outbound,
        _host: &str,
        _port: u16,
    ) -> Result<BoxStream, BoxErr> {
        Err(format!(
            "outbound {} (tsubasa): built without the tsubasa feature; \
             rebuild with default features or use sing-box-aero for this node",
            o.tag()
        )
        .into())
    }

    async fn dial_server_stream(
        self: &Arc<Self>,
        o: &Outbound,
    ) -> Result<(BoxStream, Option<String>, Option<Arc<std::sync::atomic::AtomicBool>>), BoxErr> {
        let server = o
            .server
            .clone()
            .ok_or_else(|| format!("outbound {} missing server", o.tag()))?;
        let server_port = o
            .server_port
            .ok_or_else(|| format!("outbound {} missing server_port", o.tag()))?;
        let stream: BoxStream =
            if let Some(detour) = o.extra.get("detour").and_then(|v| v.as_str()) {
                self.dial_tcp(detour, &server, server_port).await?
            } else {
                let tcp = self.connect_host(&server, server_port).await?;
                boxed(tcp)
            };
        let transport = TransportOptions::from_value(o.extra.get("transport"));
        let default_alpn: &[&str] = match transport.kind.as_deref() {
            Some("ws") | Some("httpupgrade") => &["http/1.1"],
            Some("grpc") | Some("http") => &["h2"],
            _ => &[],
        };
        let tls_opts = TlsOptions::from_outbound(o);
        crate::tls::wrap(stream, &tls_opts, &server, default_alpn).await
    }

    async fn dial_node(
        self: &Arc<Self>,
        o: &Outbound,
        host: &str,
        port: u16,
    ) -> Result<BoxStream, BoxErr> {
        let server = o.server.clone().unwrap_or_default();
        let transport = TransportOptions::from_value(o.extra.get("transport"));
        let tls_opts = TlsOptions::from_outbound(o);
        let fallback_host = tls_opts
            .server_name
            .clone()
            .unwrap_or_else(|| server.clone());
        let (stream, alpn, direct_flag) = self.dial_server_stream(o).await?;
        let redial: Option<crate::stream::Redial> =
            if transport.kind.as_deref() == Some("xhttp") {
                let this = self.clone();
                let node = o.clone();
                Some(Arc::new(move || {
                    let this = this.clone();
                    let node = node.clone();
                    Box::pin(async move {
                        let (s, _, _) = this.dial_server_stream(&node).await?;
                        Ok(s)
                    })
                }))
            } else {
                None
            };
        let header = crate::protocol::request_header(o, host, port);
        let early = match (&header, transport.kind.as_deref()) {
            (Some(h), Some("ws")) if transport.max_early_data > 0 && h.len() <= transport.max_early_data => {
                Some(h.as_slice())
            }
            _ => None,
        };
        let header_sent = early.is_some();
        let stream = crate::transport::wrap(
            stream,
            &transport,
            &fallback_host,
            early,
            alpn.as_deref(),
            redial,
            tls_opts.reality,
        )
        .await?;
        crate::protocol::handshake(stream, o, host, port, header_sent, direct_flag).await
    }
}

async fn futures_join_first(
    mut pending: Vec<tokio::task::JoinHandle<Result<TcpStream, std::io::Error>>>,
) -> (
    Result<Result<TcpStream, std::io::Error>, tokio::task::JoinError>,
    usize,
    Vec<tokio::task::JoinHandle<Result<TcpStream, std::io::Error>>>,
) {
    loop {
        for i in 0..pending.len() {
            if pending[i].is_finished() {
                let h = pending.remove(i);
                return (h.await, i, pending);
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Extract tsubasa node fields from an outbound's extra map.
/// String fields pass through; also[]/ports[] keep their shapes so the
/// crate can reject them explicitly instead of dropping them.
#[cfg(feature = "tsubasa")]
pub fn tsubasa_node_config(o: &Outbound) -> Result<aero_tsubasa::NodeConfig, BoxErr> {
    if o.extra.contains_key("detour") {
        return Err(format!(
            "tsubasa outbound {} does not support detour: the wire is dialed directly",
            o.tag()
        )
        .into());
    }
    let s = |key: &str| -> String {
        o.extra
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let also = o
        .extra
        .get("also")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let ports = o
        .extra
        .get("ports")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_u64().and_then(|n| u16::try_from(n).ok()))
                .collect()
        })
        .unwrap_or_default();
    Ok(aero_tsubasa::NodeConfig {
        server: o.server.clone().unwrap_or_default(),
        server_port: o.server_port.unwrap_or(0),
        password: s("password"),
        transport: s("transport"),
        obfs: s("obfs"),
        look: s("look"),
        sni: s("sni"),
        hello: s("hello"),
        ip: s("ip"),
        also,
        ports,
        via: s("via"),
    })
}

/// A UDP session through a node outbound, protocol-erased for the
/// inbounds: `send_to(host, port, data)` /
/// `recv_from() -> (source "host:port", payload)`.
pub enum UdpSession {
    Hy2(Arc<crate::protocol_hy2::Hy2UdpSession>),
    Tuic(Arc<crate::protocol_tuic::TuicUdpSession>),
    Uot(Arc<crate::protocol_anytls::UotUdpSession>),
    Wg {
        session: Arc<crate::protocol_wireguard::WgUdpSession>,
        outbounds: std::sync::Weak<Outbounds>,
    },
    #[cfg(feature = "tsubasa")]
    Tsubasa(aero_tsubasa::UdpSession),
}

impl UdpSession {
    pub async fn send_to(&self, host: &str, port: u16, data: &[u8]) -> Result<(), BoxErr> {
        match self {
            UdpSession::Hy2(s) => s.send_to(host, port, data).await,
            UdpSession::Tuic(s) => s.send_to(host, port, data).await,
            UdpSession::Uot(s) => s.send_to(host, port, data).await,
            UdpSession::Wg { session, outbounds } => {
                // Tunnel needs a real IP; resolve domains via kernel DNS.
                if host.parse::<IpAddr>().is_ok() {
                    session.send_to(host, port, data).await
                } else {
                    let this = outbounds
                        .upgrade()
                        .ok_or_else(|| -> BoxErr { "wireguard udp: outbounds gone".into() })?;
                    let ips = this.resolve_ips(host).await;
                    let ip = ips
                        .iter()
                        .find(|i| i.is_ipv4())
                        .or_else(|| ips.first())
                        .ok_or_else(|| {
                            format!("wireguard udp resolve {host}: no real addresses")
                        })?;
                    session.send_to(&ip.to_string(), port, data).await
                }
            }
            #[cfg(feature = "tsubasa")]
            UdpSession::Tsubasa(s) => Ok(s.send_to(host, port, data).await?),
        }
    }

    pub async fn recv_from(&self) -> Result<(String, Vec<u8>), BoxErr> {
        match self {
            UdpSession::Hy2(s) => s.recv_from().await,
            UdpSession::Tuic(s) => s.recv_from().await,
            UdpSession::Uot(s) => s.recv_from().await,
            UdpSession::Wg { session, .. } => session.recv_from().await,
            #[cfg(feature = "tsubasa")]
            UdpSession::Tsubasa(s) => {
                let (src, data) = s.recv_from().await?;
                Ok((src.to_string(), data))
            }
        }
    }
}

/// Validate every hysteria2 outbound in the config (check + run), so
/// a bad node (missing password, gecko obfs, detour, bad pin/ports)
/// fails at startup instead of first dial.
pub fn validate_hy2_outbounds(cfg: &Config) -> Result<(), BoxErr> {
    for o in &cfg.outbounds {
        if o.kind == "hysteria2" {
            crate::protocol_hy2::Hy2Config::from_outbound(o)?;
        }
    }
    Ok(())
}

/// Validate every tuic/anytls/wireguard outbound (incl. wireguard
/// endpoints, absorbed into outbounds) at startup.
pub fn validate_batch_a_outbounds(cfg: &Config) -> Result<(), BoxErr> {
    for o in &cfg.outbounds {
        match o.kind.as_str() {
            "tuic" => {
                crate::protocol_tuic::TuicConfig::from_outbound(o)?;
            }
            "anytls" => {
                crate::protocol_anytls::AnyTlsConfig::from_outbound(o)?;
            }
            "wireguard" => {
                crate::protocol_wireguard::WgConfig::from_outbound(o)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validate every tsubasa outbound in the config (check + run), so an
/// unsupported node fails at startup instead of first dial.
pub fn validate_tsubasa_outbounds(cfg: &Config) -> Result<(), BoxErr> {
    for o in &cfg.outbounds {
        if o.kind != "tsubasa" {
            continue;
        }
        #[cfg(feature = "tsubasa")]
        {
            let node = tsubasa_node_config(o)?;
            aero_tsubasa::validate(&node)
                .map_err(|e| format!("outbound {}: {e}", o.tag()))?;
        }
        #[cfg(not(feature = "tsubasa"))]
        {
            return Err(format!(
                "outbound {} (tsubasa): built without the tsubasa feature; \
                 rebuild with default features or use sing-box-aero for this node",
                o.tag()
            )
            .into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn selector_default_and_switch() {
        let cfg = Config::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},
               {"type":"vless","tag":"n1","server":"example.com","server_port":443},
               {"type":"selector","tag":"proxy","outbounds":["direct","n1"],"default":"n1"}],
               "route":{"final":"proxy"}}"#,
        )
        .unwrap();
        let obs = Outbounds::new(&cfg);
        assert_eq!(obs.resolve("proxy").unwrap(), "n1");
        obs.select("proxy", "direct").unwrap();
        assert_eq!(obs.resolve("proxy").unwrap(), "direct");
        assert!(obs.select("proxy", "nope").is_err());
        assert!(obs.select("direct", "n1").is_err());
    }
}
