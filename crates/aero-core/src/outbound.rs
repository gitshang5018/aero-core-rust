//! Outbound dispatch. Phase 1: direct works, selector/urltest resolve to
//! a member, node protocols are placeholders with a clear error.
use crate::config::{BoxErr, Config, Outbound};
use crate::stream::{boxed, BoxStream};
use crate::tls::TlsOptions;
use crate::transport::TransportOptions;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpStream;

pub struct Outbounds {
    map: HashMap<String, Outbound>,
    order: Vec<String>,
    /// selector/urltest tag -> currently selected member tag
    selected: Mutex<HashMap<String, String>>,
    /// last measured delay per tag (ms), -1 unknown
    delays: Mutex<HashMap<String, i64>>,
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
                    let stream = TcpStream::connect((host.as_str(), port))
                        .await
                        .map_err(|e| format!("direct dial {host}:{port}: {e}"))?;
                    let _ = stream.set_nodelay(true);
                    Ok(boxed(stream))
                }
                "block" => Err("blocked by route rule".into()),
                "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http" => {
                    this.dial_node(&o, &host, port).await
                }
                k if o.is_placeholder_node() => Err(format!(
                    "outbound {concrete} ({k}) not implemented yet (phase 2/3)"
                )
                .into()),
                k => Err(format!("unsupported outbound type {k} ({concrete})").into()),
            }
        })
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
                let tcp = TcpStream::connect((server.as_str(), server_port))
                    .await
                    .map_err(|e| format!("dial {} {server}:{server_port}: {e}", o.tag()))?;
                let _ = tcp.set_nodelay(true);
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
