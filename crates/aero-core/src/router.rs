//! Route matching: domain/ip/port/source/protocol/inbound conditions,
//! logical rules with invert, binary .srs rule-sets, and actions
//! (route / reject / sniff / hijack-dns).
use crate::config::{BoxErr, Config, RouteRule};
use crate::ruleset::{HeadlessRule, MatchCtx, RuleSet};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

#[derive(Debug, Clone)]
pub struct Destination {
    pub host: String,
    pub port: u16,
    pub network: &'static str, // "tcp" | "udp"
    pub inbound: String,
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub protocol: Option<String>,
    /// Sniffed (SNI/Host) or FakeIP-recovered domain, when host is an IP.
    pub domain: Option<String>,
    pub query_type: Option<u16>,
}

impl Destination {
    pub fn new(host: &str, port: u16, network: &'static str, inbound: &str) -> Destination {
        Destination {
            host: host.to_string(),
            port,
            network,
            inbound: inbound.to_string(),
            source_ip: None,
            source_port: None,
            protocol: None,
            domain: None,
            query_type: None,
        }
    }
    pub fn effective_domain(&self) -> Option<String> {
        if let Some(d) = &self.domain {
            return Some(d.clone());
        }
        if self.host.parse::<IpAddr>().is_err() {
            Some(self.host.clone())
        } else {
            None
        }
    }
    pub fn effective_ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum RouteAction {
    Outbound(String),
    Reject,
    HijackDns,
}

pub struct Router {
    rules: Vec<RouteRule>,
    final_outbound: String,
    pub rule_sets: HashMap<String, RuleSet>,
}

impl Router {
    pub fn new(cfg: &Config) -> Result<Router, BoxErr> {
        let (rules, final_outbound, rule_set_defs) = match &cfg.route {
            Some(r) => (
                r.rules.clone(),
                r.final_outbound
                    .clone()
                    .unwrap_or_else(|| cfg.outbounds[0].tag().to_string()),
                r.rule_set.clone(),
            ),
            None => (Vec::new(), cfg.outbounds[0].tag().to_string(), Vec::new()),
        };
        let mut rule_sets = HashMap::new();
        for def in &rule_set_defs {
            let tag = def.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            let kind = def.get("type").and_then(|v| v.as_str()).unwrap_or("local");
            let format = def.get("format").and_then(|v| v.as_str()).unwrap_or("binary");
            if tag.is_empty() {
                return Err("config error: route.rule_set entry missing tag".into());
            }
            match kind {
                "local" => {
                    let path = def
                        .get("path")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| format!("rule-set {tag} missing path"))?;
                    let set = if format == "source" {
                        load_source_rule_set(path)?
                    } else {
                        RuleSet::load(path)?
                    };
                    eprintln!(
                        "[aero-core] rule-set {tag} loaded: {} rule(s)",
                        set.rules.len()
                    );
                    rule_sets.insert(tag.to_string(), set);
                }
                other => {
                    return Err(format!(
                        "unsupported rule-set type {other} ({tag}): only local is implemented"
                    )
                    .into());
                }
            }
        }
        Ok(Router {
            rules,
            final_outbound,
            rule_sets,
        })
    }

    pub fn evaluate(&self, dst: &Destination) -> RouteAction {
        for rule in &self.rules {
            match rule.action.as_deref() {
                Some("sniff") => continue,
                Some("reject") => {
                    if self.matches(rule, dst) {
                        return RouteAction::Reject;
                    }
                }
                Some("hijack-dns") => {
                    if self.matches(rule, dst) {
                        return RouteAction::HijackDns;
                    }
                }
                _ => {
                    if let Some(out) = &rule.outbound {
                        if self.matches(rule, dst) {
                            return RouteAction::Outbound(out.clone());
                        }
                    }
                }
            }
        }
        RouteAction::Outbound(self.final_outbound.clone())
    }

    /// True when a sniff action rule applies to this connection.
    pub fn needs_sniff(&self, dst: &Destination) -> bool {
        self.rules.iter().any(|r| {
            r.action.as_deref() == Some("sniff") && self.matches(r, dst)
        })
    }

    pub fn matches(&self, rule: &RouteRule, dst: &Destination) -> bool {
        let matched = if rule.kind.as_deref() == Some("logical") || !rule.rules.is_empty() {
            let is_and = rule.mode.as_deref() != Some("or");
            if is_and {
                rule.rules.iter().all(|r| self.matches(r, dst))
            } else {
                rule.rules.iter().any(|r| self.matches(r, dst))
            }
        } else {
            self.matches_default(rule, dst)
        };
        matched != rule.invert
    }

    fn matches_default(&self, rule: &RouteRule, dst: &Destination) -> bool {
        if !rule.inbound.is_empty() && !rule.inbound.iter().any(|i| i == &dst.inbound) {
            return false;
        }
        if !rule.network.is_empty()
            && !rule
                .network
                .iter()
                .flat_map(|n| n.split(','))
                .any(|x| x.trim() == dst.network)
        {
            return false;
        }
        if !rule.protocol.is_empty() {
            match &dst.protocol {
                Some(p) if rule.protocol.iter().any(|x| x == p) => {}
                _ => return false,
            }
        }
        if !rule.port.is_empty() || !rule.port_range.is_empty() {
            if !crate::ruleset::port_matches(&rule.port, &rule.port_range, dst.port) {
                return false;
            }
        }
        if !rule.source_port.is_empty() || !rule.source_port_range.is_empty() {
            match dst.source_port {
                Some(p)
                    if crate::ruleset::port_matches(
                        &rule.source_port,
                        &rule.source_port_range,
                        p,
                    ) => {}
                _ => return false,
            }
        }
        let query_types = rule.query_types();
        if !query_types.is_empty() {
            match dst.query_type {
                Some(q) if query_types.contains(&q) => {}
                _ => return false,
            }
        }
        let domain = dst.effective_domain();
        let mut has_condition = !query_types.is_empty();
        if !rule.domain.is_empty() {
            has_condition = true;
            match &domain {
                Some(d) if rule.domain.iter().any(|x| x.eq_ignore_ascii_case(d)) => {}
                _ => return false,
            }
        }
        if !rule.domain_suffix.is_empty() {
            has_condition = true;
            match &domain {
                Some(d) => {
                    let host = d.trim_end_matches('.').to_ascii_lowercase();
                    if !rule.domain_suffix.iter().any(|s| {
                        let s = s.trim_start_matches('.').to_ascii_lowercase();
                        host == s || host.ends_with(&format!(".{s}"))
                    }) {
                        return false;
                    }
                }
                None => return false,
            }
        }
        if !rule.domain_keyword.is_empty() {
            has_condition = true;
            match &domain {
                Some(d) => {
                    let host = d.to_ascii_lowercase();
                    if !rule
                        .domain_keyword
                        .iter()
                        .any(|k| host.contains(&k.to_ascii_lowercase()))
                    {
                        return false;
                    }
                }
                None => return false,
            }
        }
        if !rule.domain_regex.is_empty() {
            has_condition = true;
            match &domain {
                Some(d) if rule.domain_regex.iter().any(|p| regex_match(p, d)) => {}
                _ => return false,
            }
        }
        if !rule.ip_cidr.is_empty() {
            has_condition = true;
            match dst.effective_ip() {
                Some(ip) if rule.ip_cidr.iter().any(|c| cidr_contains(c, ip)) => {}
                _ => return false,
            }
        }
        if rule.ip_is_private {
            has_condition = true;
            match dst.effective_ip() {
                Some(ip) if is_private_ip(ip) => {}
                _ => return false,
            }
        }
        if !rule.source_ip_cidr.is_empty() {
            has_condition = true;
            match dst.source_ip {
                Some(ip) if rule.source_ip_cidr.iter().any(|c| cidr_contains(c, ip)) => {}
                _ => return false,
            }
        }
        if !rule.rule_set.is_empty() {
            has_condition = true;
            let ctx = MatchCtx {
                domain: domain.as_deref(),
                ip: dst.effective_ip(),
                source_ip: dst.source_ip,
                source_port: dst.source_port,
                port: Some(dst.port),
                network: Some(dst.network),
                query_type: None,
            };
            let any = rule.rule_set.iter().any(|tag| {
                self.rule_sets
                    .get(tag)
                    .map(|set| set.matches(&ctx))
                    .unwrap_or(false)
            });
            if !any {
                return false;
            }
        }
        has_condition
            || !rule.inbound.is_empty()
            || !rule.port.is_empty()
            || !rule.port_range.is_empty()
            || !rule.source_port.is_empty()
            || !rule.network.is_empty()
            || !rule.protocol.is_empty()
    }
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64 // CGNAT 100.64/10
                || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique local
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link local
        }
    }
}

pub fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let Some((addr, prefix)) = cidr.split_once('/') else {
        return cidr.parse::<IpAddr>() == Ok(ip);
    };
    let (Ok(net), Ok(prefix)) = (addr.parse::<IpAddr>(), prefix.parse::<u32>()) else {
        return false;
    };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

fn load_source_rule_set(path: &str) -> Result<RuleSet, BoxErr> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read rule-set {path}: {e}"))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("rule-set {path} parse: {e}"))?;
    let mut set = RuleSet::default();
    if let Some(rules) = value.get("rules").and_then(|v| v.as_array()) {
        for r in rules {
            set.rules.push(headless_from_json(r));
        }
    }
    Ok(set)
}

fn json_string_list(v: Option<&serde_json::Value>) -> Vec<String> {
    match v {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

pub fn headless_from_json(v: &serde_json::Value) -> HeadlessRule {
    let mut rule = HeadlessRule {
        invert: v.get("invert").and_then(|x| x.as_bool()).unwrap_or(false),
        ..Default::default()
    };
    if v.get("type").and_then(|x| x.as_str()) == Some("logical") {
        let is_and = v.get("mode").and_then(|x| x.as_str()) != Some("or");
        let subs = v
            .get("rules")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().map(headless_from_json).collect())
            .unwrap_or_default();
        rule.logical = Some((is_and, subs));
        return rule;
    }
    for d in json_string_list(v.get("domain")) {
        rule.domain_exact.insert(d.to_ascii_lowercase());
    }
    for d in json_string_list(v.get("domain_suffix")) {
        if let Some(rest) = d.strip_prefix('.') {
            rule.domain_suffix_sub.insert(rest.to_ascii_lowercase());
        } else {
            rule.domain_suffix_root.insert(d.to_ascii_lowercase());
        }
    }
    rule.domain_keyword = json_string_list(v.get("domain_keyword"));
    rule.domain_regex = json_string_list(v.get("domain_regex"));
    rule.network = json_string_list(v.get("network"));
    for c in json_string_list(v.get("ip_cidr")) {
        if let Some(range) = cidr_range(&c) {
            rule.ip_ranges.push(range);
        }
    }
    for c in json_string_list(v.get("source_ip_cidr")) {
        if let Some(range) = cidr_range(&c) {
            rule.source_ip_ranges.push(range);
        }
    }
    if let Some(ports) = v.get("port").and_then(|x| x.as_array()) {
        rule.port = ports
            .iter()
            .filter_map(|x| x.as_u64().map(|n| n as u16))
            .collect();
    }
    rule.port_range = json_string_list(v.get("port_range"));
    rule
}

pub fn cidr_range(cidr: &str) -> Option<(IpAddr, IpAddr)> {
    let (addr, prefix) = match cidr.split_once('/') {
        Some((a, p)) => (a.parse::<IpAddr>().ok()?, p.parse::<u32>().ok()?),
        None => {
            let ip = cidr.parse::<IpAddr>().ok()?;
            return Some((ip, ip));
        }
    };
    match addr {
        IpAddr::V4(n) => {
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            let start = u32::from(n) & mask;
            Some((
                IpAddr::V4(start.into()),
                IpAddr::V4((start | !mask).into()),
            ))
        }
        IpAddr::V6(n) => {
            if prefix > 128 {
                return None;
            }
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            let start = u128::from(n) & mask;
            Some((
                IpAddr::V6(start.into()),
                IpAddr::V6((start | !mask).into()),
            ))
        }
    }
}

/// Compiled-regex cache (domain_regex patterns repeat every connection).
pub fn regex_match(pattern: &str, text: &str) -> bool {
    static CACHE: Mutex<Option<HashMap<String, Option<regex_lite::Regex>>>> =
        Mutex::new(None);
    let mut guard = CACHE.lock().unwrap();
    let cache = guard.get_or_insert_with(HashMap::new);
    let entry = cache
        .entry(pattern.to_string())
        .or_insert_with(|| regex_lite::Regex::new(pattern).ok());
    match entry {
        Some(re) => re.is_match(text),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn router() -> Router {
        let cfg = Config::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","outbounds":["direct"]}],
               "route":{"final":"proxy","rules":[
                 {"domain_suffix":["example.com"],"outbound":"direct"},
                 {"ip_cidr":["198.18.0.0/15"],"outbound":"proxy"},
                 {"port":[53],"network":"udp","outbound":"direct"},
                 {"action":"reject","domain_regex":["(^|\\.)dns\\.google[^.]+$"]},
                 {"type":"logical","mode":"and","rules":[{"protocol":"dns"},{"invert":true,"source_ip_cidr":["172.19.0.1/30"]}],"action":"hijack-dns"},
                 {"ip_is_private":true,"outbound":"direct"},
                 {"source_port":[22,443],"outbound":"direct"}]}}"#,
        )
        .unwrap();
        Router::new(&cfg).unwrap()
    }
    fn dst(host: &str, port: u16, net: &'static str) -> Destination {
        Destination::new(host, port, net, "mixed-in")
    }

    #[test]
    fn domain_suffix_and_final() {
        let r = router();
        assert_eq!(r.evaluate(&dst("www.example.com", 443, "tcp")), RouteAction::Outbound("direct".into()));
        assert_eq!(r.evaluate(&dst("example.com", 443, "tcp")), RouteAction::Outbound("direct".into()));
        assert_eq!(r.evaluate(&dst("notexample.com", 443, "tcp")), RouteAction::Outbound("proxy".into()));
        assert_eq!(r.evaluate(&dst("other.org", 443, "tcp")), RouteAction::Outbound("proxy".into()));
    }

    #[test]
    fn ip_cidr_fakeip_range() {
        let r = router();
        assert_eq!(r.evaluate(&dst("198.18.4.94", 443, "tcp")), RouteAction::Outbound("proxy".into()));
        assert_eq!(r.evaluate(&dst("8.8.8.8", 53, "udp")), RouteAction::Outbound("direct".into()));
    }

    #[test]
    fn reject_regex_and_hijack_logical() {
        let r = router();
        assert_eq!(r.evaluate(&dst("dns.googlecom", 443, "tcp")), RouteAction::Reject);
        assert_eq!(r.evaluate(&dst("x.dns.googleevil", 443, "tcp")), RouteAction::Reject);
        let mut d = dst("8.8.8.8", 5353, "udp");
        d.protocol = Some("dns".into());
        d.source_ip = "10.10.10.5".parse().ok();
        assert_eq!(r.evaluate(&d), RouteAction::HijackDns);
        d.source_ip = "172.19.0.1".parse().ok();
        assert_ne!(r.evaluate(&d), RouteAction::HijackDns);
    }

    #[test]
    fn private_and_source_port() {
        let r = router();
        assert_eq!(r.evaluate(&dst("192.168.1.1", 80, "tcp")), RouteAction::Outbound("direct".into()));
        let mut d = dst("8.8.8.8", 80, "tcp");
        d.source_port = Some(443);
        assert_eq!(r.evaluate(&d), RouteAction::Outbound("direct".into()));
    }

    #[test]
    fn cidr_edges() {
        assert!(cidr_contains("0.0.0.0/0", "1.2.3.4".parse().unwrap()));
        assert!(cidr_contains("10.0.0.1/32", "10.0.0.1".parse().unwrap()));
        assert!(!cidr_contains("10.0.0.1/32", "10.0.0.2".parse().unwrap()));
        assert!(cidr_contains("2001:db8::/32", "2001:db8::1".parse().unwrap()));
        assert!(!cidr_contains("2001:db8::/32", "2001:db9::1".parse().unwrap()));
    }
}
