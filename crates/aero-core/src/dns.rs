//! DNS engine: rule-based server selection, FakeIP allocation with
//! reverse lookup (optionally persisted via cache_file.store_fakeip),
//! predefined/reject actions, TTL rewrite, cache, hosts and dhcp
//! servers, and upstream UDP / DoH (https) / DoT (tls) servers,
//! optionally via an outbound detour.
use crate::cache::{CacheStore, FakeIpState};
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
    /// DoH path (string) or hosts file path(s) (string | list).
    #[serde(default)]
    pub path: Option<serde_json::Value>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    /// dhcp: logical interface name for ubus (e.g. "wan").
    #[serde(default)]
    pub interface: Option<String>,
    /// hosts: {domain: ip | [ip, ...]} exact entries.
    #[serde(default)]
    pub predefined: Option<serde_json::Value>,
    /// Per-server strategy override (prefer_ipv4 / prefer_ipv6 /
    /// ipv4_only / ipv6_only); falls back to dns.strategy.
    #[serde(default)]
    pub strategy: Option<String>,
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
            serde_json::Value::Number(n) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
            serde_json::Value::String(s) => qtype_from_name(s),
            _ => None,
        })
        .collect())
}

/// sing-box dns strategy (global `dns.strategy`, overridable per
/// server): prefer_* orders dual-stack results with that family
/// first; *_only suppresses the other family entirely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsStrategy {
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

impl DnsStrategy {
    pub fn parse(s: &str) -> Option<DnsStrategy> {
        Some(match s {
            "prefer_ipv4" => DnsStrategy::PreferIpv4,
            "prefer_ipv6" => DnsStrategy::PreferIpv6,
            "ipv4_only" => DnsStrategy::Ipv4Only,
            "ipv6_only" => DnsStrategy::Ipv6Only,
            _ => return None,
        })
    }
    /// Whether an A (1) / AAAA (28) query may be answered at all.
    /// Other qtypes are never blocked by strategy.
    pub fn allows_qtype(&self, qtype: u16) -> bool {
        match self {
            DnsStrategy::Ipv4Only => qtype != 28,
            DnsStrategy::Ipv6Only => qtype != 1,
            _ => true,
        }
    }
    pub fn is_prefer(&self) -> bool {
        matches!(self, DnsStrategy::PreferIpv4 | DnsStrategy::PreferIpv6)
    }
}

/// Apply a strategy to a dual-stack result list: *_only filters
/// the other family out, prefer_* stable-sorts the preferred
/// family first (order within a family is preserved).
pub fn apply_strategy(strategy: DnsStrategy, mut ips: Vec<IpAddr>) -> Vec<IpAddr> {
    match strategy {
        DnsStrategy::Ipv4Only => ips.retain(|ip| ip.is_ipv4()),
        DnsStrategy::Ipv6Only => ips.retain(|ip| ip.is_ipv6()),
        DnsStrategy::PreferIpv4 => ips.sort_by_key(|ip| !ip.is_ipv4()),
        DnsStrategy::PreferIpv6 => ips.sort_by_key(|ip| !ip.is_ipv6()),
    }
    ips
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
    v4_range_str: Option<String>,
    v6_range_str: Option<String>,
    next4: u32,
    next6: u128,
    /// (domain, is_ipv6) -> ip; a domain holds A and AAAA at once.
    by_domain: HashMap<(String, bool), IpAddr>,
    by_ip: HashMap<IpAddr, String>,
}

impl FakeIp {
    /// Sequential allocation with wrap-around. Returns (ip, is_new);
    /// is_new means the caller must persist mapping+pointer.
    /// Wrapping onto an address still mapped evicts the old domain
    /// (both directions), so reverse lookup never lies.
    fn allocate(&mut self, domain: &str, v6: bool) -> Option<(IpAddr, bool)> {
        let key = domain.to_ascii_lowercase();
        if let Some(ip) = self.by_domain.get(&(key.clone(), v6)) {
            return Some((*ip, false));
        }
        let ip = if v6 {
            let (start, end) = self.v6_range?;
            if self.next6 == 0 || self.next6 < start + 1 || self.next6 > end {
                self.next6 = start + 1;
            }
            let cur = self.next6;
            self.next6 = if cur >= end { start + 1 } else { cur + 1 };
            IpAddr::V6(Ipv6Addr::from(cur))
        } else {
            let (start, end) = self.v4_range?;
            if self.next4 == 0 || self.next4 < start + 1 || self.next4 > end {
                self.next4 = start + 1;
            }
            let cur = self.next4;
            self.next4 = if cur >= end { start + 1 } else { cur + 1 };
            IpAddr::V4(Ipv4Addr::from(cur))
        };
        if let Some(old_domain) = self.by_ip.insert(ip, key.clone()) {
            if old_domain != key {
                self.by_domain.remove(&(old_domain, v6));
            }
        }
        self.by_domain.insert((key, v6), ip);
        Some((ip, true))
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
    fn snapshot(&self) -> FakeIpState {
        let mut mappings: Vec<(String, String)> = self
            .by_domain
            .iter()
            .map(|((domain, _), ip)| (domain.clone(), ip.to_string()))
            .collect();
        mappings.sort();
        FakeIpState {
            inet4_range: self.v4_range_str.clone(),
            inet6_range: self.v6_range_str.clone(),
            next4: (self.next4 != 0).then(|| IpAddr::V4(self.next4.into()).to_string()),
            next6: (self.next6 != 0).then(|| IpAddr::V6(self.next6.into()).to_string()),
            mappings,
        }
    }
    /// Load persisted/imported state. Range mismatch resets (Go
    /// behaviour); out-of-range mappings/pointers are dropped.
    fn load_state(&mut self, state: &FakeIpState) -> usize {
        let norm = |r: &Option<String>| r.as_deref().and_then(normalize_cidr);
        if norm(&state.inet4_range) != norm(&self.v4_range_str)
            || norm(&state.inet6_range) != norm(&self.v6_range_str)
        {
            eprintln!(
                "[aero-core] fakeip cache range {:?}/{:?} != configured {:?}/{:?}; resetting mappings",
                state.inet4_range, state.inet6_range, self.v4_range_str, self.v6_range_str
            );
            return 0;
        }
        let mut loaded = 0;
        for (domain, ip) in &state.mappings {
            let Ok(ip) = ip.parse::<IpAddr>() else { continue };
            if !self.contains(ip) {
                continue;
            }
            let key = domain.trim_end_matches('.').to_ascii_lowercase();
            self.by_domain.insert((key.clone(), ip.is_ipv6()), ip);
            self.by_ip.insert(ip, key);
            loaded += 1;
        }
        if let Some(next) = state.next4.as_deref().and_then(|s| s.parse::<IpAddr>().ok()) {
            if let IpAddr::V4(v4) = next {
                if self.contains(next) {
                    self.next4 = u32::from(v4);
                }
            }
        }
        if let Some(next) = state.next6.as_deref().and_then(|s| s.parse::<IpAddr>().ok()) {
            if let IpAddr::V6(v6) = next {
                if self.contains(next) {
                    self.next6 = u128::from(v6);
                }
            }
        }
        loaded
    }
}

pub fn normalize_cidr(cidr: &str) -> Option<String> {
    let (addr, prefix) = cidr.split_once('/')?;
    let ip: IpAddr = addr.parse().ok()?;
    let prefix: u32 = prefix.parse().ok()?;
    let (start, _) = cidr_range(cidr)?;
    let _ = ip;
    Some(format!("{start}/{prefix}"))
}

// ---- hosts server ----

struct HostsFile {
    path: String,
    cache: Mutex<Option<(Instant, Option<std::time::SystemTime>, u64, HashMap<String, Vec<IpAddr>>)>>,
}

impl HostsFile {
    fn lookup(&self, domain: &str) -> Vec<IpAddr> {
        let mut guard = self.cache.lock().unwrap();
        let fresh = guard
            .as_ref()
            .map(|(expiry, _, _, _)| *expiry > Instant::now())
            .unwrap_or(false);
        if !fresh {
            let meta = std::fs::metadata(&self.path).ok();
            let mtime = meta.as_ref().and_then(|m| m.modified().ok());
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let unchanged = guard
                .as_ref()
                .map(|(_, m, s, _)| *m == mtime && *s == size)
                .unwrap_or(false);
            if unchanged {
                if let Some(entry) = guard.as_mut() {
                    entry.0 = Instant::now() + Duration::from_secs(5);
                }
            } else {
                let map = std::fs::read_to_string(&self.path)
                    .map(|text| parse_hosts(&text))
                    .unwrap_or_default();
                *guard = Some((Instant::now() + Duration::from_secs(5), mtime, size, map));
            }
        }
        guard
            .as_ref()
            .and_then(|(_, _, _, map)| map.get(domain).cloned())
            .unwrap_or_default()
    }
}

pub fn parse_hosts(text: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut fields = line.split_whitespace();
        let Some(first) = fields.next() else { continue };
        let Ok(ip) = first.parse::<IpAddr>() else { continue };
        for name in fields {
            let key = name.trim_end_matches('.').to_ascii_lowercase();
            if !key.is_empty() {
                map.entry(key).or_default().push(ip);
            }
        }
    }
    map
}

pub struct Hosts {
    files: Vec<HostsFile>,
    predefined: HashMap<String, Vec<IpAddr>>,
}

impl Hosts {
    fn from_server(server: &DnsServer) -> Hosts {
        let mut paths: Vec<String> = Vec::new();
        match &server.path {
            Some(serde_json::Value::String(p)) => paths.push(p.clone()),
            Some(serde_json::Value::Array(a)) => {
                paths.extend(a.iter().filter_map(|v| v.as_str().map(String::from)))
            }
            _ => {}
        }
        if paths.is_empty() {
            paths.push("/etc/hosts".to_string());
        }
        let mut predefined: HashMap<String, Vec<IpAddr>> = HashMap::new();
        if let Some(obj) = server.predefined.as_ref().and_then(|v| v.as_object()) {
            for (domain, value) in obj {
                let ips: Vec<IpAddr> = match value {
                    serde_json::Value::String(s) => s.parse().into_iter().collect(),
                    serde_json::Value::Array(a) => a
                        .iter()
                        .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                        .collect(),
                    _ => Vec::new(),
                };
                if !ips.is_empty() {
                    predefined.insert(
                        domain.trim_end_matches('.').to_ascii_lowercase(),
                        ips,
                    );
                }
            }
        }
        Hosts {
            files: paths
                .into_iter()
                .map(|path| HostsFile {
                    path,
                    cache: Mutex::new(None),
                })
                .collect(),
            predefined,
        }
    }
    /// Exact match only (no suffix/wildcard), like Go hosts.
    pub fn lookup(&self, domain: &str) -> Vec<IpAddr> {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some(ips) = self.predefined.get(&key) {
            return ips.clone();
        }
        for file in &self.files {
            let ips = file.lookup(&key);
            if !ips.is_empty() {
                return ips;
            }
        }
        Vec::new()
    }
    pub fn preferred(&self, domain: &str) -> bool {
        !self.lookup(domain).is_empty()
    }
}

// ---- dhcp server discovery (no broadcast) ----

/// nameserver lines from a resolv.conf-style file, loopback and
/// unspecified filtered (on the router /etc/resolv.conf points at
/// the local dnsmasq/aero itself — querying it would loop).
pub fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("");
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        if let Some(ip) = fields.next().and_then(|s| s.parse::<IpAddr>().ok()) {
            if !ip.is_loopback() && !ip.is_unspecified() && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// `ubus call network.interface.<name> status` JSON: "dns-server".
pub fn parse_ubus_dns(text: &str) -> Vec<IpAddr> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(servers) = value.get("dns-server").and_then(|v| v.as_array()) {
        for s in servers {
            if let Some(ip) = s.as_str().and_then(|s| s.parse::<IpAddr>().ok()) {
                if !ip.is_loopback() && !ip.is_unspecified() && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

pub struct DnsEngine {
    servers: HashMap<String, DnsServer>,
    rules: Vec<DnsRule>,
    final_server: Option<String>,
    /// Global dns.strategy; a server's own strategy overrides it.
    strategy: Option<DnsStrategy>,
    default_resolver: Option<String>,
    fakeip: Mutex<FakeIp>,
    cache: Mutex<HashMap<(String, u16), (Instant, Vec<u8>)>>,
    hosts: HashMap<String, Hosts>,
    dhcp_cache: Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>,
    cache_file: Arc<CacheStore>,
}

impl DnsEngine {
    pub fn new(cfg: &Config) -> Result<DnsEngine, BoxErr> {
        Self::new_with_cache(cfg, CacheStore::open(cfg)?)
    }

    pub fn new_with_cache(cfg: &Config, cache_file: Arc<CacheStore>) -> Result<DnsEngine, BoxErr> {
        let mut servers = HashMap::new();
        let mut rules = Vec::new();
        let mut final_server = None;
        let mut strategy = None;
        let mut hosts = HashMap::new();
        let mut fakeip = FakeIp {
            v4_range: None,
            v6_range: None,
            v4_range_str: None,
            v6_range_str: None,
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
                            fakeip.v4_range_str = Some(r.clone());
                        }
                    }
                    if let Some(r) = &server.inet6_range {
                        if let Some((IpAddr::V6(s), IpAddr::V6(e))) = cidr_range(r) {
                            fakeip.v6_range = Some((u128::from(s), u128::from(e)));
                            fakeip.v6_range_str = Some(r.clone());
                        }
                    }
                }
                if server.kind == "hosts" {
                    hosts.insert(tag.clone(), Hosts::from_server(&server));
                }
                if let Some(s) = &server.strategy {
                    if DnsStrategy::parse(s).is_none() {
                        eprintln!("[aero-core] dns server {tag}: unknown strategy {s:?}, ignoring");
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
            if let Some(s) = &dns.strategy {
                strategy = DnsStrategy::parse(s);
                if strategy.is_none() {
                    eprintln!("[aero-core] dns: unknown strategy {s:?}, ignoring");
                }
            }
        }
        // FakeIP persistence: cache_file.enabled && store_fakeip.
        // State may come from our sidecar or the one-time Go bbolt
        // import (cache.rs); either way mappings survive restart.
        if cache_file.store_fakeip() {
            if let Some(state) = cache_file.fakeip_state() {
                let loaded = fakeip.load_state(&state);
                if loaded > 0 {
                    eprintln!("[aero-core] fakeip: restored {loaded} mapping(s) from cache");
                }
            }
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
            strategy,
            default_resolver,
            fakeip: Mutex::new(fakeip),
            cache: Mutex::new(HashMap::new()),
            hosts,
            dhcp_cache: Mutex::new(HashMap::new()),
            cache_file,
        })
    }

    /// preferred_by support: does this server prefer the domain?
    /// Only hosts implements it (exact hit), like Go.
    pub fn preferred_domain(&self, server_tag: &str, domain: &str) -> bool {
        self.hosts
            .get(server_tag)
            .map(|h| h.preferred(domain))
            .unwrap_or(false)
    }

    /// DHCP upstream discovery without sending any broadcast:
    /// OpenWrt resolv.conf.auto first, then ubus interface status,
    /// then /etc/resolv.conf (loopback filtered). Cached 30s.
    fn dhcp_servers(&self, server: &DnsServer) -> Vec<IpAddr> {
        let tag = server.tag.clone().unwrap_or_else(|| server.kind.clone());
        {
            let cache = self.dhcp_cache.lock().unwrap();
            if let Some((expiry, servers)) = cache.get(&tag) {
                if *expiry > Instant::now() && !servers.is_empty() {
                    return servers.clone();
                }
            }
        }
        let mut found: Vec<IpAddr> = Vec::new();
        for path in [
            "/tmp/resolv.conf.auto",
            "/tmp/resolv.conf.d/resolv.conf.auto",
            "/etc/resolv.conf.auto",
        ] {
            if let Ok(text) = std::fs::read_to_string(path) {
                found = parse_resolv_conf(&text)
                    .into_iter()
                    .filter(|ip| !self.is_fakeip(*ip))
                    .collect();
                if !found.is_empty() {
                    break;
                }
            }
        }
        if found.is_empty() {
            let iface = server.interface.as_deref().unwrap_or("wan");
            // Interface name goes into a ubus object path; keep it to
            // a conservative charset, never shell-interpreted.
            if iface
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                let object = format!("network.interface.{iface}");
                if let Ok(output) = std::process::Command::new("ubus")
                    .args(["call", &object, "status"])
                    .output()
                {
                    if output.status.success() {
                        found = parse_ubus_dns(&String::from_utf8_lossy(&output.stdout))
                            .into_iter()
                            .filter(|ip| !self.is_fakeip(*ip))
                            .collect();
                    }
                }
            }
        }
        if found.is_empty() {
            if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
                found = parse_resolv_conf(&text)
                    .into_iter()
                    .filter(|ip| !self.is_fakeip(*ip))
                    .collect();
            }
        }
        if !found.is_empty() {
            eprintln!("[aero-core] dhcp dns ({tag}): using {found:?}");
            self.dhcp_cache.lock().unwrap().insert(
                tag,
                (Instant::now() + Duration::from_secs(30), found.clone()),
            );
        }
        found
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
        self.route_rule_matches(&rule.rule, router, domain, qtype)
    }

    fn route_rule_matches(
        &self,
        rule: &RouteRule,
        router: &Router,
        domain: &str,
        qtype: u16,
    ) -> bool {
        if rule.kind.as_deref() == Some("logical") || !rule.rules.is_empty() {
            let is_and = rule.mode.as_deref() != Some("or");
            let matched = if is_and {
                rule.rules
                    .iter()
                    .all(|r| self.route_rule_matches(r, router, domain, qtype))
            } else {
                rule.rules
                    .iter()
                    .any(|r| self.route_rule_matches(r, router, domain, qtype))
            };
            return matched != rule.invert;
        }
        if !rule.query_types().is_empty() && !rule.query_types().contains(&qtype) {
            return false;
        }
        // preferred_by: at least one listed server must prefer this
        // domain (hosts exact hit). Combined with any other
        // conditions on the same rule (AND), like Go rule items.
        if !rule.preferred_by.is_empty() {
            let preferred = rule
                .preferred_by
                .iter()
                .any(|tag| self.preferred_domain(tag, domain));
            if !preferred {
                return rule.invert;
            }
            let mut rest = rule.clone();
            rest.preferred_by.clear();
            rest.invert = false;
            let has_other = !rest.domain.is_empty()
                || !rest.domain_suffix.is_empty()
                || !rest.domain_keyword.is_empty()
                || !rest.domain_regex.is_empty()
                || !rest.rule_set.is_empty()
                || !rest.ip_cidr.is_empty()
                || !rest.query_types().is_empty();
            if !has_other {
                return !rule.invert;
            }
            return self.route_rule_matches(&rest, router, domain, qtype) != rule.invert;
        }
        // Reuse route-rule matching with a synthetic destination.
        let mut dst = crate::router::Destination::new(domain, 53, "udp", "");
        dst.domain = Some(domain.to_string());
        dst.query_type = Some(qtype);
        // Rule-set conditions need query_type context: handle separately
        // when the rule is only rule_set based.
        if !rule.rule_set.is_empty()
            && rule.domain.is_empty()
            && rule.domain_suffix.is_empty()
            && rule.domain_regex.is_empty()
            && rule.domain_keyword.is_empty()
            && rule.rules.is_empty()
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
            let matched = rule.rule_set.iter().any(|tag| {
                router
                    .rule_sets
                    .get(tag)
                    .map(|s| s.matches(&ctx))
                    .unwrap_or(false)
            });
            return matched != rule.invert;
        }
        router.matches(rule, &dst)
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

    /// Effective strategy for a server: its own `strategy` field
    /// wins over the global dns.strategy.
    fn effective_strategy(&self, server: &DnsServer) -> Option<DnsStrategy> {
        server
            .strategy
            .as_deref()
            .and_then(DnsStrategy::parse)
            .or(self.strategy)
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
        // ipv4_only/ipv6_only: the suppressed family gets NOERROR
        // with no answers (same shape as fakeip/hosts answering a
        // family they have nothing for), before cache or upstream.
        if let Some(strategy) = self.effective_strategy(server) {
            if !strategy.allows_qtype(qtype) {
                return Some(build_response(query, 0, &[]));
            }
        }
        if server.kind == "fakeip" {
            let ttl = rule.rewrite_ttl.unwrap_or(60);
            let allocated = {
                let mut fake = self.fakeip.lock().unwrap();
                let allocated = match qtype {
                    1 => fake.allocate(domain, false),
                    28 => fake.allocate(domain, true),
                    _ => None,
                };
                // Persist mapping + pointer in one atomic write
                // before answering, so a restart (or crash) keeps
                // this exact mapping.
                if let Some((_, true)) = allocated {
                    if self.cache_file.store_fakeip() {
                        if let Err(e) = self.cache_file.save_fakeip(fake.snapshot()) {
                            eprintln!("[aero-core] fakeip persist failed: {e}");
                        }
                    }
                }
                allocated
            };
            return match (qtype, allocated) {
                (1, Some((IpAddr::V4(ip), _))) => Some(build_response(
                    query,
                    0,
                    &[answer_record(1, ttl, &ip.octets())],
                )),
                (28, Some((IpAddr::V6(ip), _))) => Some(build_response(
                    query,
                    0,
                    &[answer_record(28, ttl, &ip.octets())],
                )),
                _ => Some(build_response(query, 0, &[])),
            };
        }
        if server.kind == "hosts" {
            // Exact match; miss (or non-address qtype) is NXDOMAIN,
            // name present without the asked family is NOERROR/empty
            // — same as Go hosts transport. Pair with preferred_by
            // so misses fall through to the next rule instead.
            let ttl = rule.rewrite_ttl.unwrap_or(600);
            let ips = self
                .hosts
                .get(tag)
                .map(|h| h.lookup(domain))
                .unwrap_or_default();
            if ips.is_empty() || !matches!(qtype, 1 | 28) {
                return Some(build_response(query, 3, &[])); // NXDOMAIN
            }
            let answers: Vec<Vec<u8>> = ips
                .iter()
                .filter_map(|ip| match (qtype, ip) {
                    (1, IpAddr::V4(v4)) => Some(answer_record(1, ttl, &v4.octets())),
                    (28, IpAddr::V6(v6)) => Some(answer_record(28, ttl, &v6.octets())),
                    _ => None,
                })
                .collect();
            return Some(build_response(query, 0, &answers));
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
        if server.kind == "dhcp" {
            // First version: discover upstreams from
            // resolv.conf.auto / ubus (no DHCP broadcast), then
            // plain UDP to each in turn.
            let upstreams = self.dhcp_servers(server);
            if upstreams.is_empty() {
                return Err(
                    "dhcp dns: no upstream found in resolv.conf.auto/ubus/resolv.conf".into(),
                );
            }
            let mut last_err: Option<BoxErr> = None;
            for ip in upstreams {
                let mut synthetic = server.clone();
                synthetic.kind = "udp".to_string();
                synthetic.server = Some(ip.to_string());
                synthetic.server_port = Some(server.server_port.unwrap_or(53));
                match Box::pin(self.upstream(&synthetic, query, outbounds)).await {
                    Ok(resp) => return Ok(resp),
                    Err(e) => last_err = Some(e),
                }
            }
            return Err(last_err.unwrap_or_else(|| "dhcp dns failed".into()));
        }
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
                tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut resp))
                    .await
                    .map_err(|_| "dns tcp timeout")??;
                Ok(resp)
            }
            "https" => {
                let port = server.server_port.unwrap_or(443);
                let path = server.path.as_ref().and_then(|v| v.as_str()).unwrap_or("/dns-query").to_string();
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
                        Ok(Ok(n)) => {
                            raw.extend_from_slice(&chunk[..n]);
                            // DNS message max 64 KiB + headers; a
                            // streaming upstream must not grow this
                            // without bound (per-read timeout only
                            // bounds idle gaps).
                            if raw.len() > 128 * 1024 {
                                return Err("doh response too large".into());
                            }
                        }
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

    /// One qtype through the candidate servers in order; first
    /// server with a non-empty, non-FakeIP answer wins.
    async fn resolve_real_qtype(
        &self,
        domain: &str,
        qtype: u16,
        tags: &[String],
        outbounds: &Arc<Outbounds>,
    ) -> Vec<IpAddr> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in domain.trim_end_matches('.').split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&qtype.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        for tag in tags {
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
        Vec::new()
    }

    /// Resolve a domain to real IPs through the kernel DNS config,
    /// never the system resolver (on the router that returns FakeIP).
    /// Order: route.default_domain_resolver, then non-fakeip servers
    /// with direct/no detour, then final. FakeIP-range answers are
    /// discarded.
    ///
    /// Strategy: the global dns.strategy governs here, falling back
    /// to the first candidate server's own strategy when no global
    /// is set (per-server *_only is additionally enforced inside
    /// query_server). prefer_* queries both families and orders the
    /// preferred one first; *_only queries only the allowed family;
    /// no strategy keeps the old A-then-AAAA, first-hit behaviour.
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
        let strategy = self.strategy.or_else(|| {
            tags.first()
                .and_then(|t| self.servers.get(t))
                .and_then(|s| s.strategy.as_deref())
                .and_then(DnsStrategy::parse)
        });
        match strategy {
            Some(strategy) if strategy.is_prefer() => {
                // Preferred family first, then the other; merge and
                // order so dialers see the preferred family first
                // but still have the other as fallback.
                let order: [u16; 2] = if strategy == DnsStrategy::PreferIpv6 {
                    [28, 1]
                } else {
                    [1, 28]
                };
                let mut ips = Vec::new();
                for qtype in order {
                    for ip in self
                        .resolve_real_qtype(domain, qtype, &tags, outbounds)
                        .await
                    {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                apply_strategy(strategy, ips)
            }
            Some(strategy) => {
                // ipv4_only / ipv6_only: only the allowed family.
                let qtype = if strategy == DnsStrategy::Ipv6Only {
                    28
                } else {
                    1
                };
                let ips = self
                    .resolve_real_qtype(domain, qtype, &tags, outbounds)
                    .await;
                apply_strategy(strategy, ips)
            }
            None => {
                for qtype in [1u16, 28] {
                    let ips = self
                        .resolve_real_qtype(domain, qtype, &tags, outbounds)
                        .await;
                    if !ips.is_empty() {
                        return ips;
                    }
                }
                Vec::new()
            }
        }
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
    fn strategy_parse_filter_and_sort() {
        assert_eq!(DnsStrategy::parse("prefer_ipv4"), Some(DnsStrategy::PreferIpv4));
        assert_eq!(DnsStrategy::parse("prefer_ipv6"), Some(DnsStrategy::PreferIpv6));
        assert_eq!(DnsStrategy::parse("ipv4_only"), Some(DnsStrategy::Ipv4Only));
        assert_eq!(DnsStrategy::parse("ipv6_only"), Some(DnsStrategy::Ipv6Only));
        assert_eq!(DnsStrategy::parse(""), None);
        assert_eq!(DnsStrategy::parse("prefer-ipv4"), None);

        assert!(!DnsStrategy::Ipv4Only.allows_qtype(28));
        assert!(DnsStrategy::Ipv4Only.allows_qtype(1));
        assert!(DnsStrategy::Ipv4Only.allows_qtype(65)); // HTTPS untouched
        assert!(!DnsStrategy::Ipv6Only.allows_qtype(1));
        assert!(DnsStrategy::Ipv6Only.allows_qtype(28));
        assert!(DnsStrategy::PreferIpv4.allows_qtype(28));

        let ips: Vec<IpAddr> = ["2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let v4: Vec<IpAddr> = ["192.0.2.1", "192.0.2.2"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let v6: Vec<IpAddr> = ["2001:db8::1", "2001:db8::2"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(apply_strategy(DnsStrategy::Ipv4Only, ips.clone()), v4);
        assert_eq!(apply_strategy(DnsStrategy::Ipv6Only, ips.clone()), v6);
        // prefer: preferred family first, stable within family
        let mut expect = v4.clone();
        expect.extend(v6.clone());
        assert_eq!(apply_strategy(DnsStrategy::PreferIpv4, ips.clone()), expect);
        let mut expect = v6;
        expect.extend(v4);
        assert_eq!(apply_strategy(DnsStrategy::PreferIpv6, ips), expect);
    }

    #[tokio::test]
    async fn strategy_only_suppresses_family_and_server_overrides() {
        // global ipv4_only: AAAA via fakeip final is NOERROR/empty,
        // A still allocated
        let cfg = engine_cfg(
            r#""servers":[{"type":"fakeip","tag":"dns-fakeip","inet4_range":"198.18.0.0/15","inet6_range":"2001:2::/48"}],
               "final":"dns-fakeip","strategy":"ipv4_only""#,
            r#"{"enabled":false}"#,
        );
        let cache = CacheStore::open(&cfg).unwrap();
        let router = Router::new_with_cache(&cfg, cache.clone()).unwrap();
        let engine = DnsEngine::new_with_cache(&cfg, cache).unwrap();
        let outbounds = Arc::new(Outbounds::new(&cfg));
        let resp = engine
            .handle(&query("example.com", 28), &router, &outbounds)
            .await
            .unwrap();
        assert_eq!(resp[3] & 0x0f, 0, "suppressed family is NOERROR");
        assert!(parse_answers(&resp).is_empty());
        let resp = engine
            .handle(&query("example.com", 1), &router, &outbounds)
            .await
            .unwrap();
        assert_eq!(parse_first_a(&resp), Some("198.18.0.1".parse().unwrap()));

        // server-level ipv6_only overrides global ipv4_only
        let cfg = engine_cfg(
            r#""servers":[{"type":"fakeip","tag":"dns-fakeip","inet4_range":"198.18.0.0/15","inet6_range":"2001:2::/48","strategy":"ipv6_only"}],
               "final":"dns-fakeip","strategy":"ipv4_only""#,
            r#"{"enabled":false}"#,
        );
        let cache = CacheStore::open(&cfg).unwrap();
        let router = Router::new_with_cache(&cfg, cache.clone()).unwrap();
        let engine = DnsEngine::new_with_cache(&cfg, cache).unwrap();
        let outbounds = Arc::new(Outbounds::new(&cfg));
        let resp = engine
            .handle(&query("example.com", 1), &router, &outbounds)
            .await
            .unwrap();
        assert_eq!(resp[3] & 0x0f, 0);
        assert!(
            parse_answers(&resp).is_empty(),
            "server strategy wins over global"
        );
        let resp = engine
            .handle(&query("example.com", 28), &router, &outbounds)
            .await
            .unwrap();
        assert_eq!(
            parse_answers(&resp),
            vec!["2001:2::1".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn strategy_resolve_real_dual_stack_order() {
        let hosts = r#""servers":[{"type":"hosts","tag":"dns-hosts","predefined":{"dual.lan":["10.10.10.2","fd00::2"]}}],
               "final":"dns-hosts""#;
        for (strategy, expect) in [
            ("prefer_ipv6", vec!["fd00::2", "10.10.10.2"]),
            ("prefer_ipv4", vec!["10.10.10.2", "fd00::2"]),
            ("ipv4_only", vec!["10.10.10.2"]),
            ("ipv6_only", vec!["fd00::2"]),
        ] {
            let cfg = engine_cfg(
                &format!(r#"{hosts},"strategy":"{strategy}""#),
                r#"{"enabled":false}"#,
            );
            let cache = CacheStore::open(&cfg).unwrap();
            let engine = DnsEngine::new_with_cache(&cfg, cache).unwrap();
            let outbounds = Arc::new(Outbounds::new(&cfg));
            let ips = engine.resolve_real("dual.lan", &outbounds).await;
            let expect: Vec<IpAddr> = expect.iter().map(|s| s.parse().unwrap()).collect();
            assert_eq!(ips, expect, "strategy {strategy}");
        }
        // no strategy: old A-first single-family behaviour
        let cfg = engine_cfg(hosts, r#"{"enabled":false}"#);
        let cache = CacheStore::open(&cfg).unwrap();
        let engine = DnsEngine::new_with_cache(&cfg, cache).unwrap();
        let outbounds = Arc::new(Outbounds::new(&cfg));
        assert_eq!(
            engine.resolve_real("dual.lan", &outbounds).await,
            vec!["10.10.10.2".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn fakeip_response() {
        let q = query("example.com", 1);
        let resp = build_response(&q, 0, &[answer_record(1, 60, &[198, 18, 0, 1])]);
        assert_eq!(parse_first_a(&resp), Some("198.18.0.1".parse().unwrap()));
        assert_eq!(min_answer_ttl(&resp), Some(60));
    }

    // ---- batch C: hosts / dhcp / preferred_by / fakeip persistence ----

    fn engine_cfg(extra_dns: &str, cache_json: &str) -> Config {
        Config::parse(&format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
                "dns":{{{extra_dns}}},
                "experimental":{{"cache_file":{cache_json}}}}}"#
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn hosts_preferred_by_and_nxdomain() {
        let cfg = engine_cfg(
            r#""servers":[
                 {"type":"hosts","tag":"dns-hosts","predefined":{"router.lan":"10.10.10.1","dual.lan":["10.10.10.2","fd00::2"]}},
                 {"type":"fakeip","tag":"dns-fakeip","inet4_range":"198.18.0.0/15"}],
               "rules":[{"preferred_by":["dns-hosts"],"server":"dns-hosts"}],
               "final":"dns-fakeip""#,
            r#"{"enabled":false}"#,
        );
        let cache = CacheStore::open(&cfg).unwrap();
        let router = Router::new_with_cache(&cfg, cache.clone()).unwrap();
        let engine = DnsEngine::new_with_cache(&cfg, cache).unwrap();
        let outbounds = Arc::new(Outbounds::new(&cfg));

        // preferred hit -> hosts answer
        let resp = engine
            .handle(&query("router.lan", 1), &router, &outbounds)
            .await
            .unwrap();
        assert_eq!(parse_first_a(&resp), Some("10.10.10.1".parse().unwrap()));
        // exact match only: subdomain is not preferred, falls to fakeip
        let resp = engine
            .handle(&query("www.router.lan", 1), &router, &outbounds)
            .await
            .unwrap();
        let ip = parse_first_a(&resp).unwrap();
        assert!(engine.is_fakeip(ip), "miss must fall through, got {ip}");
        // dual-stack predefined
        let resp = engine
            .handle(&query("dual.lan", 28), &router, &outbounds)
            .await
            .unwrap();
        assert_eq!(parse_answers(&resp), vec!["fd00::2".parse::<IpAddr>().unwrap()]);
        // name exists, no AAAA -> NOERROR empty (not NXDOMAIN)
        let resp = engine
            .handle(&query("router.lan", 28), &router, &outbounds)
            .await
            .unwrap();
        assert_eq!(resp[3] & 0x0f, 0);
        assert!(parse_answers(&resp).is_empty());
    }

    #[tokio::test]
    async fn hosts_direct_miss_is_nxdomain() {
        let cfg = engine_cfg(
            r#""servers":[{"type":"hosts","tag":"dns-hosts","predefined":{"a.lan":"10.0.0.1"}}],
               "final":"dns-hosts""#,
            r#"{"enabled":false}"#,
        );
        let cache = CacheStore::open(&cfg).unwrap();
        let router = Router::new_with_cache(&cfg, cache.clone()).unwrap();
        let engine = DnsEngine::new_with_cache(&cfg, cache).unwrap();
        let outbounds = Arc::new(Outbounds::new(&cfg));
        let resp = engine
            .handle(&query("missing.lan", 1), &router, &outbounds)
            .await
            .unwrap();
        assert_eq!(resp[3] & 0x0f, 3, "hosts miss must be NXDOMAIN");
        // hosts file parsing
        let map = parse_hosts("# c\n10.0.0.1 NAS.lan nas # inline\nfd00::1 nas.lan\nbad line\n");
        assert_eq!(map["nas.lan"].len(), 2);
        assert_eq!(map["nas"].len(), 1);
    }

    #[test]
    fn dhcp_discovery_parsers() {
        let servers = parse_resolv_conf(
            "nameserver 127.0.0.1\nnameserver 223.5.5.5\nsearch lan\nnameserver 223.5.5.5\nnameserver ::1\nnameserver 2400:3200::1\n",
        );
        assert_eq!(
            servers,
            vec![
                "223.5.5.5".parse::<IpAddr>().unwrap(),
                "2400:3200::1".parse::<IpAddr>().unwrap()
            ],
            "loopback filtered, deduped"
        );
        let servers = parse_ubus_dns(
            r#"{"up":true,"dns-server":["192.168.2.1","127.0.0.1"],"dns-search":["lan"]}"#,
        );
        assert_eq!(servers, vec!["192.168.2.1".parse::<IpAddr>().unwrap()]);
        assert!(parse_ubus_dns("not json").is_empty());
    }

    #[tokio::test]
    async fn fakeip_persistence_restart_and_pointer() {
        let dir = std::env::temp_dir().join(format!("aero-fakeip-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cache_json = format!(
            r#"{{"enabled":true,"path":"{}/cache.db","store_fakeip":true}}"#,
            dir.display()
        );
        let dns = r#""servers":[{"type":"fakeip","tag":"dns-fakeip","inet4_range":"198.18.0.0/15","inet6_range":"2001:2::/48"}],
                     "final":"dns-fakeip""#;
        let cfg = engine_cfg(dns, &cache_json);
        let outbounds = Arc::new(Outbounds::new(&cfg));

        let cache = CacheStore::open(&cfg).unwrap();
        let router = Router::new_with_cache(&cfg, cache.clone()).unwrap();
        let engine = DnsEngine::new_with_cache(&cfg, cache).unwrap();
        let a1 = parse_first_a(
            &engine.handle(&query("example.com", 1), &router, &outbounds).await.unwrap(),
        )
        .unwrap();
        let aaaa1 = parse_answers(
            &engine.handle(&query("example.com", 28), &router, &outbounds).await.unwrap(),
        );
        assert_eq!(a1, "198.18.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(aaaa1, vec!["2001:2::1".parse::<IpAddr>().unwrap()]);
        drop(engine);

        // Restart: same mappings, pointer advanced (next new domain
        // gets .2, not a reused .1), reverse lookup intact.
        let cache = CacheStore::open(&cfg).unwrap();
        let router = Router::new_with_cache(&cfg, cache.clone()).unwrap();
        let engine = DnsEngine::new_with_cache(&cfg, cache).unwrap();
        let a2 = parse_first_a(
            &engine.handle(&query("example.com", 1), &router, &outbounds).await.unwrap(),
        )
        .unwrap();
        assert_eq!(a2, a1, "mapping must survive restart");
        assert_eq!(engine.fakeip_domain(a1).as_deref(), Some("example.com"));
        let b = parse_first_a(
            &engine.handle(&query("other.org", 1), &router, &outbounds).await.unwrap(),
        )
        .unwrap();
        assert_eq!(b, "198.18.0.2".parse::<IpAddr>().unwrap(), "pointer must persist");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fakeip_wrap_evicts_oldest() {
        let cfg = engine_cfg(
            r#""servers":[{"type":"fakeip","tag":"dns-fakeip","inet4_range":"198.18.0.0/30"}],
               "final":"dns-fakeip""#,
            r#"{"enabled":false}"#,
        );
        let cache = CacheStore::open(&cfg).unwrap();
        let router = Router::new_with_cache(&cfg, cache.clone()).unwrap();
        let engine = DnsEngine::new_with_cache(&cfg, cache).unwrap();
        let outbounds = Arc::new(Outbounds::new(&cfg));
        let mut alloc = |domain: &'static str| {
            let engine = &engine;
            let router = &router;
            let outbounds = &outbounds;
            async move {
                parse_first_a(
                    &engine.handle(&query(domain, 1), router, outbounds).await.unwrap(),
                )
                .unwrap()
            }
        };
        assert_eq!(alloc("a.example").await, "198.18.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(alloc("b.example").await, "198.18.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(alloc("c.example").await, "198.18.0.3".parse::<IpAddr>().unwrap());
        // wrap to .1, evicting a.example both ways
        assert_eq!(alloc("d.example").await, "198.18.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(
            engine.fakeip_domain("198.18.0.1".parse().unwrap()).as_deref(),
            Some("d.example")
        );
        // a.example is gone: reallocating takes the next pointer (.2)
        assert_eq!(alloc("a.example").await, "198.18.0.2".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn fakeip_imported_go_mapping_reused() {
        // One-time bbolt import feeds FakeIP: example.com keeps its
        // Go-assigned 198.18.0.2, new domains resume after the
        // reserved window (next = 198.18.0.11).
        let dir = std::env::temp_dir().join(format!("aero-fakeip-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("cache.db"),
            crate::cache::test_fixture::build_cache_db(),
        )
        .unwrap();
        let cache_json = format!(
            r#"{{"enabled":true,"path":"{}/cache.db","store_fakeip":true}}"#,
            dir.display()
        );
        let cfg = engine_cfg(
            r#""servers":[{"type":"fakeip","tag":"dns-fakeip","inet4_range":"198.18.0.0/15"}],
               "final":"dns-fakeip""#,
            &cache_json,
        );
        let cache = CacheStore::open(&cfg).unwrap();
        assert!(cache.imported_now);
        let router = Router::new_with_cache(&cfg, cache.clone()).unwrap();
        let engine = DnsEngine::new_with_cache(&cfg, cache).unwrap();
        let outbounds = Arc::new(Outbounds::new(&cfg));
        let ip = parse_first_a(
            &engine.handle(&query("example.com", 1), &router, &outbounds).await.unwrap(),
        )
        .unwrap();
        assert_eq!(ip, "198.18.0.2".parse::<IpAddr>().unwrap());
        let ip = parse_first_a(
            &engine.handle(&query("new.example", 1), &router, &outbounds).await.unwrap(),
        )
        .unwrap();
        assert_eq!(ip, "198.18.0.11".parse::<IpAddr>().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
