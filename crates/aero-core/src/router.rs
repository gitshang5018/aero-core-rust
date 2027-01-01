//! Minimal route matching: domain / domain_suffix / domain_keyword /
//! ip_cidr / port / network / inbound. rule_set entries are placeholders
//! in phase 1: they never match (binary .srs loading is phase 2) and are
//! reported once at startup by the caller.
use crate::config::{Config, RouteRule};
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct Destination {
    pub host: String,
    pub port: u16,
    pub network: &'static str, // "tcp" | "udp"
    pub inbound: String,
}

pub struct Router {
    rules: Vec<RouteRule>,
    final_outbound: String,
    pub rule_set_placeholders: usize,
}

impl Router {
    pub fn new(cfg: &Config) -> Router {
        let (rules, final_outbound) = match &cfg.route {
            Some(r) => (
                r.rules.clone(),
                r.final_outbound
                    .clone()
                    .unwrap_or_else(|| cfg.outbounds[0].tag().to_string()),
            ),
            None => (Vec::new(), cfg.outbounds[0].tag().to_string()),
        };
        let rule_set_placeholders = rules.iter().filter(|r| !r.rule_set.is_empty()).count();
        Router {
            rules,
            final_outbound,
            rule_set_placeholders,
        }
    }

    pub fn route(&self, dst: &Destination) -> &str {
        for rule in &self.rules {
            if rule.action.as_deref() == Some("reject") {
                if matches(rule, dst) {
                    return "block";
                }
                continue;
            }
            if let Some(out) = &rule.outbound {
                if matches(rule, dst) {
                    return out;
                }
            }
        }
        &self.final_outbound
    }
}

fn matches(rule: &RouteRule, dst: &Destination) -> bool {
    if !rule.inbound.is_empty() && !rule.inbound.iter().any(|i| i == &dst.inbound) {
        return false;
    }
    if let Some(n) = &rule.network {
        if !n.split(',').any(|x| x.trim() == dst.network) {
            return false;
        }
    }
    if !rule.port.is_empty() && !rule.port.contains(&dst.port) {
        return false;
    }
    let mut has_condition = false;
    if !rule.domain.is_empty() {
        has_condition = true;
        if !rule.domain.iter().any(|d| d.eq_ignore_ascii_case(&dst.host)) {
            return false;
        }
    }
    if !rule.domain_suffix.is_empty() {
        has_condition = true;
        let host = dst.host.to_ascii_lowercase();
        if !rule.domain_suffix.iter().any(|s| {
            let s = s.trim_start_matches('.').to_ascii_lowercase();
            host == s || host.ends_with(&format!(".{s}"))
        }) {
            return false;
        }
    }
    if !rule.domain_keyword.is_empty() {
        has_condition = true;
        let host = dst.host.to_ascii_lowercase();
        if !rule
            .domain_keyword
            .iter()
            .any(|k| host.contains(&k.to_ascii_lowercase()))
        {
            return false;
        }
    }
    if !rule.ip_cidr.is_empty() {
        has_condition = true;
        let Ok(ip) = dst.host.parse::<IpAddr>() else {
            return false;
        };
        if !rule.ip_cidr.iter().any(|c| cidr_contains(c, ip)) {
            return false;
        }
    }
    if !rule.rule_set.is_empty() {
        // Phase 1 placeholder: .srs rule sets are not loaded yet.
        return false;
    }
    has_condition
        || !rule.inbound.is_empty()
        || !rule.port.is_empty()
        || rule.network.is_some()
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
                 {"rule_set":["geosite-cn"],"outbound":"direct"},
                 {"port":[53],"network":"udp","outbound":"direct"}]}}"#,
        )
        .unwrap();
        Router::new(&cfg)
    }
    fn dst(host: &str, port: u16, net: &'static str) -> Destination {
        Destination {
            host: host.into(),
            port,
            network: net,
            inbound: "mixed-in".into(),
        }
    }

    #[test]
    fn domain_suffix_and_final() {
        let r = router();
        assert_eq!(r.route(&dst("www.example.com", 443, "tcp")), "direct");
        assert_eq!(r.route(&dst("example.com", 443, "tcp")), "direct");
        assert_eq!(r.route(&dst("notexample.com", 443, "tcp")), "proxy");
        assert_eq!(r.route(&dst("other.org", 443, "tcp")), "proxy");
    }

    #[test]
    fn ip_cidr_fakeip_range() {
        let r = router();
        assert_eq!(r.route(&dst("198.18.4.94", 443, "tcp")), "proxy");
        assert_eq!(r.route(&dst("8.8.8.8", 53, "udp")), "direct");
        assert_eq!(r.route(&dst("8.8.8.8", 53, "tcp")), "proxy");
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
