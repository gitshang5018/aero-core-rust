//! Outbound dispatch. Phase 1: direct works, selector/urltest resolve to
//! a member, node protocols are placeholders with a clear error.
use crate::config::{BoxErr, Config, Outbound};
use std::collections::HashMap;
use std::sync::Mutex;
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

    pub async fn dial_tcp(&self, tag: &str, host: &str, port: u16) -> Result<TcpStream, BoxErr> {
        if tag == "block" {
            return Err("blocked by route rule".into());
        }
        let concrete = self.resolve(tag)?;
        let o = self.map.get(&concrete).unwrap();
        match o.kind.as_str() {
            "direct" => {
                let stream = TcpStream::connect((host, port))
                    .await
                    .map_err(|e| format!("direct dial {host}:{port}: {e}"))?;
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
            "block" => Err("blocked by route rule".into()),
            k if o.is_placeholder_node() => Err(format!(
                "outbound {concrete} ({k}) not implemented yet (phase 2)"
            )
            .into()),
            k => Err(format!("unsupported outbound type {k} ({concrete})").into()),
        }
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
