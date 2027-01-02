//! AeroWrt-generated sing-box config subset.
//! Unknown fields are tolerated everywhere (serde default); missing
//! required fields produce a clear error naming the section and index.
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;

pub type BoxErr = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub log: Option<Log>,
    #[serde(default)]
    pub dns: Option<Dns>,
    #[serde(default)]
    pub inbounds: Vec<Inbound>,
    #[serde(default)]
    pub outbounds: Vec<Outbound>,
    #[serde(default)]
    pub route: Option<Route>,
    #[serde(default)]
    pub experimental: Option<Experimental>,
    #[serde(default)]
    pub endpoints: Vec<Value>,
    #[serde(default)]
    pub certificate: Option<Value>,
}

#[derive(Debug, Deserialize, Default)]
pub struct Log {
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub timestamp: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
pub struct Dns {
    #[serde(default)]
    pub servers: Vec<Value>,
    #[serde(default)]
    pub rules: Vec<Value>,
    #[serde(default, rename = "final")]
    pub final_server: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Inbound {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Outbound {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub tag: Option<String>,
    /// selector/urltest members
    #[serde(default)]
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<String>,
    /// urltest: pause delay tests after the group has had no
    /// connection use for this long (e.g. "30m"). Absent = never
    /// pause (previous behaviour). Note tuic nodes also carry an
    /// `idle_timeout` field; Config::parse copies it back into
    /// `extra` for them, where the tuic client reads it.
    #[serde(default)]
    pub idle_timeout: Option<String>,
    #[serde(default)]
    pub tolerance: Option<u64>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl Outbound {
    pub fn tag(&self) -> &str {
        self.tag.as_deref().unwrap_or(&self.kind)
    }
    /// Node protocol types parsed as placeholders (not yet implemented).
    /// hysteria2 landed in phase 3 batch 1, tsubasa in batch 2,
    /// tuic/anytls/wireguard in batch A (v0.9.0): none remain.
    pub fn is_placeholder_node(&self) -> bool {
        false
    }
}

/// Parse a sing-box duration string: one or more `<number><unit>`
/// segments (ms/s/m/h/d), or a bare number meaning seconds.
/// Returns None on any unparseable input.
pub fn parse_duration_str(s: &str) -> Option<Duration> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let mut total_ms: u64 = 0;
    let mut rest = s;
    while !rest.is_empty() {
        let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        let (num, tail) = rest.split_at(digits);
        let num: u64 = num.parse().ok()?;
        let (mult_ms, tail) = if let Some(t) = tail.strip_prefix("ms") {
            (1u64, t)
        } else if let Some(t) = tail.strip_prefix('s') {
            (1_000, t)
        } else if let Some(t) = tail.strip_prefix('m') {
            (60_000, t)
        } else if let Some(t) = tail.strip_prefix('h') {
            (3_600_000, t)
        } else if let Some(t) = tail.strip_prefix('d') {
            (86_400_000, t)
        } else {
            return None;
        };
        total_ms = total_ms.checked_add(num.checked_mul(mult_ms)?)?;
        rest = tail.trim_start();
    }
    Some(Duration::from_millis(total_ms))
}

/// urltest `interval` parsing, same semantics as the old main.rs
/// helper: default 3m, unparseable falls back to 180s, floor 1s.
pub fn parse_interval(s: Option<&str>) -> Duration {
    match s {
        None => Duration::from_secs(180),
        Some(s) => parse_duration_str(s)
            .unwrap_or_else(|| Duration::from_secs(180))
            .max(Duration::from_secs(1)),
    }
}

/// urltest `idle_timeout` parsing: absent, empty, zero or
/// unparseable means "never pause" (None) — a typo must not
/// silently stop delay tests. No 1s floor, so sub-second values
/// stay exact.
pub fn parse_idle_timeout(s: Option<&str>) -> Option<Duration> {
    parse_duration_str(s?).filter(|d| !d.is_zero())
}

#[derive(Debug, Deserialize, Default)]
pub struct Route {
    #[serde(default)]
    pub rules: Vec<RouteRule>,
    #[serde(default)]
    pub rule_set: Vec<Value>,
    #[serde(default, rename = "final")]
    pub final_outbound: Option<String>,
    #[serde(default)]
    pub auto_detect_interface: Option<bool>,
    #[serde(default)]
    pub default_domain_resolver: Option<Value>,
}

pub fn string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Option::<OneOrMany>::deserialize(deserializer)? {
        Some(OneOrMany::One(s)) => vec![s],
        Some(OneOrMany::Many(v)) => v,
        None => Vec::new(),
    })
}

#[derive(Debug, Deserialize, Default, Clone)]
pub struct RouteRule {
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub rules: Vec<RouteRule>,
    #[serde(default)]
    pub invert: bool,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub inbound: Vec<String>,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub domain: Vec<String>,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub domain_suffix: Vec<String>,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub domain_keyword: Vec<String>,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub domain_regex: Vec<String>,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub ip_cidr: Vec<String>,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub source_ip_cidr: Vec<String>,
    #[serde(default)]
    pub ip_is_private: bool,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub rule_set: Vec<String>,
    /// DNS rules: match only when one of these servers prefers the
    /// domain (hosts exact hit). Route rules: parsed, not evaluated
    /// (no outbound implements preferred-domain yet).
    #[serde(default, deserialize_with = "string_or_vec")]
    pub preferred_by: Vec<String>,
    #[serde(default)]
    pub port: Vec<u16>,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub port_range: Vec<String>,
    #[serde(default)]
    pub source_port: Vec<u16>,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub source_port_range: Vec<String>,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub network: Vec<String>,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub protocol: Vec<String>,
    /// Clash API mode condition (sing-box `clash_mode`): the rule
    /// only matches while the current Clash mode equals one of
    /// these (case-insensitive, e.g. "Global" / "Direct").
    #[serde(default, deserialize_with = "string_or_vec")]
    pub clash_mode: Vec<String>,
    #[serde(default)]
    pub outbound: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub query_type: Vec<Value>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl RouteRule {
    pub fn query_types(&self) -> Vec<u16> {
        self.query_type
            .iter()
            .filter_map(|v| match v {
                Value::Number(n) => n.as_u64().map(|n| n as u16),
                Value::String(s) => crate::dns::qtype_from_name(s),
                _ => None,
            })
            .collect()
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct Experimental {
    #[serde(default)]
    pub clash_api: Option<ClashApi>,
    #[serde(default)]
    pub cache_file: Option<Value>,
}

#[derive(Debug, Deserialize, Default)]
pub struct ClashApi {
    #[serde(default)]
    pub external_controller: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub default_mode: Option<String>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, BoxErr> {
        let mut cfg: Config =
            serde_json::from_str(text).map_err(|e| format!("config parse error: {e}"))?;
        // `idle_timeout` is a typed Outbound field now (urltest), so
        // it no longer lands in `extra`; tuic nodes read theirs from
        // `extra`, copy it back for them.
        for o in &mut cfg.outbounds {
            if o.kind == "tuic" {
                if let Some(v) = &o.idle_timeout {
                    o.extra
                        .entry("idle_timeout".to_string())
                        .or_insert_with(|| Value::String(v.clone()));
                }
            }
        }
        cfg.absorb_wireguard_endpoints();
        cfg.validate()?;
        Ok(cfg)
    }

    /// sing-box WireGuard endpoints are selectable like outbounds
    /// (selector members and route.final reference the endpoint tag),
    /// so each wireguard endpoint is also exposed as an outbound with
    /// the endpoint fields in `extra`. Other endpoint types (e.g.
    /// tailscale) stay in `endpoints` for the unsupported check.
    fn absorb_wireguard_endpoints(&mut self) {
        for ep in &self.endpoints {
            if ep.get("type").and_then(Value::as_str) != Some("wireguard") {
                continue;
            }
            let Some(obj) = ep.as_object() else { continue };
            let mut extra: HashMap<String, Value> = HashMap::new();
            for (k, v) in obj {
                if k != "type" && k != "tag" {
                    extra.insert(k.clone(), v.clone());
                }
            }
            self.outbounds.push(Outbound {
                kind: "wireguard".to_string(),
                tag: ep.get("tag").and_then(Value::as_str).map(String::from),
                outbounds: Vec::new(),
                default: None,
                url: None,
                interval: None,
                idle_timeout: None,
                tolerance: None,
                server: None,
                server_port: None,
                extra,
            });
        }
    }

    pub fn load(path: &str) -> Result<Config, BoxErr> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read config {path}: {e}"))?;
        Self::parse(&text)
    }

    fn validate(&self) -> Result<(), BoxErr> {
        if self.outbounds.is_empty() {
            return Err("config error: outbounds is empty, at least one outbound required".into());
        }
        let mut tags = std::collections::HashSet::new();
        for (i, o) in self.outbounds.iter().enumerate() {
            if o.kind.is_empty() {
                return Err(format!("config error: outbounds[{i}] missing \"type\"").into());
            }
            if !tags.insert(o.tag().to_string()) {
                return Err(format!("config error: duplicate outbound tag \"{}\"", o.tag()).into());
            }
            if matches!(o.kind.as_str(), "selector" | "urltest") && o.outbounds.is_empty() {
                return Err(format!(
                    "config error: outbounds[{i}] ({}) missing \"outbounds\" members",
                    o.tag()
                )
                .into());
            }
        }
        for (i, o) in self.outbounds.iter().enumerate() {
            for m in &o.outbounds {
                if !tags.contains(m) {
                    return Err(format!(
                        "config error: outbounds[{i}] ({}) references unknown outbound \"{m}\"",
                        o.tag()
                    )
                    .into());
                }
            }
        }
        for (i, ib) in self.inbounds.iter().enumerate() {
            if ib.kind.is_empty() {
                return Err(format!("config error: inbounds[{i}] missing \"type\"").into());
            }
            if matches!(ib.kind.as_str(), "mixed" | "tproxy" | "socks" | "http" | "direct")
                && ib.listen_port.is_none()
            {
                return Err(format!(
                    "config error: inbounds[{i}] ({}) missing \"listen_port\"",
                    ib.tag.as_deref().unwrap_or(&ib.kind)
                )
                .into());
            }
        }
        if let Some(r) = &self.route {
            if let Some(f) = &r.final_outbound {
                if !tags.contains(f) {
                    return Err(
                        format!("config error: route.final references unknown outbound \"{f}\"")
                            .into(),
                    );
                }
            }
            fn check_rule(
                rule: &RouteRule,
                tags: &std::collections::HashSet<String>,
                path: &str,
            ) -> Result<(), BoxErr> {
                if let Some(o) = &rule.outbound {
                    if !tags.contains(o) {
                        return Err(format!(
                            "config error: {path} references unknown outbound \"{o}\""
                        )
                        .into());
                    }
                }
                for (i, sub) in rule.rules.iter().enumerate() {
                    check_rule(sub, tags, &format!("{path}.rules[{i}]"))?;
                }
                Ok(())
            }
            for (i, rule) in r.rules.iter().enumerate() {
                check_rule(rule, &tags, &format!("route.rules[{i}]"))?;
            }
        }
        Ok(())
    }

    pub fn outbound(&self, tag: &str) -> Option<&Outbound> {
        self.outbounds.iter().find(|o| o.tag() == tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tolerates_unknown_fields() {
        let c = Config::parse(
            r#"{"future_field":1,"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080,"sniff":true}],
                "outbounds":[{"type":"direct","tag":"direct","detour":"x"}],
                "route":{"final":"direct","rules":[{"domain_suffix":["example.com"],"outbound":"direct","unknown":1}]},
                "dns":{"servers":[{"type":"fakeip","tag":"dns-fakeip","inet4_range":"198.18.0.0/15"}],"final":"dns-fakeip"},
                "experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}}"#,
        )
        .unwrap();
        assert_eq!(c.inbounds.len(), 1);
        assert_eq!(c.outbounds[0].tag(), "direct");
    }

    #[test]
    fn missing_listen_port_is_clear() {
        let e = Config::parse(
            r#"{"inbounds":[{"type":"mixed","tag":"mixed-in"}],"outbounds":[{"type":"direct"}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("listen_port"), "{e}");
    }

    #[test]
    fn unknown_final_is_clear() {
        let e = Config::parse(
            r#"{"outbounds":[{"type":"direct"}],"route":{"final":"nope"}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("route.final"), "{e}");
    }

    #[test]
    fn placeholder_nodes_parse() {
        let c = Config::parse(
            r#"{"outbounds":[{"type":"vless","tag":"n1","server":"example.com","server_port":443,
               "uuid":"00000000-0000-0000-0000-000000000000","transport":{"type":"xhttp","mode":"auto"}},
               {"type":"tsubasa","tag":"HK2","server":"192.0.2.1","server_port":15300},
               {"type":"hysteria2","tag":"hy2","server":"192.0.2.2","server_port":443,"password":"pw"},
               {"type":"tuic","tag":"tuic1","server":"192.0.2.3","server_port":443},
               {"type":"selector","tag":"proxy","outbounds":["n1","HK2"],"default":"HK2"}],
               "route":{"final":"proxy"}}"#,
        )
        .unwrap();
        assert!(!c.outbound("n1").unwrap().is_placeholder_node());
        assert!(!c.outbound("HK2").unwrap().is_placeholder_node());
        assert!(!c.outbound("hy2").unwrap().is_placeholder_node());
        assert!(!c.outbound("tuic1").unwrap().is_placeholder_node());
        assert_eq!(c.outbound("proxy").unwrap().default.as_deref(), Some("HK2"));
    }

    #[test]
    fn urltest_idle_timeout_and_duration_parsing() {
        let c = Config::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},
               {"type":"urltest","tag":"auto","outbounds":["direct"],"interval":"3m","idle_timeout":"30m"},
               {"type":"tuic","tag":"tuic1","server":"192.0.2.3","server_port":443,"idle_timeout":"10s"}],
               "route":{"final":"auto"}}"#,
        )
        .unwrap();
        assert_eq!(
            c.outbound("auto").unwrap().idle_timeout.as_deref(),
            Some("30m")
        );
        // tuic keeps reading idle_timeout from extra
        assert_eq!(
            c.outbound("tuic1").unwrap().extra["idle_timeout"].as_str(),
            Some("10s")
        );
        // parse_interval: old main.rs semantics
        assert_eq!(parse_interval(None), Duration::from_secs(180));
        assert_eq!(parse_interval(Some("3m")), Duration::from_secs(180));
        assert_eq!(parse_interval(Some("90s")), Duration::from_secs(90));
        assert_eq!(parse_interval(Some("500ms")), Duration::from_secs(1));
        assert_eq!(parse_interval(Some("garbage")), Duration::from_secs(180));
        // parse_idle_timeout: absent/zero/garbage = never pause
        assert_eq!(parse_idle_timeout(None), None);
        assert_eq!(parse_idle_timeout(Some("")), None);
        assert_eq!(parse_idle_timeout(Some("0s")), None);
        assert_eq!(parse_idle_timeout(Some("garbage")), None);
        assert_eq!(
            parse_idle_timeout(Some("30m")),
            Some(Duration::from_secs(1800))
        );
        assert_eq!(
            parse_idle_timeout(Some("1h30m")),
            Some(Duration::from_secs(5400))
        );
        assert_eq!(
            parse_idle_timeout(Some("500ms")),
            Some(Duration::from_millis(500))
        );
    }
}
