//! Route matching: domain/ip/port/source/protocol/inbound conditions,
//! logical rules with invert, binary .srs rule-sets (local / inline /
//! remote with timed update, cache-file persistence and hot swap),
//! and actions (route / reject / sniff / hijack-dns).
use crate::cache::{CacheStore, SavedRuleSet};
use crate::config::{BoxErr, Config, RouteRule};
use crate::inbound::conn::{ConnRegistry, LogHub};
use crate::outbound::Outbounds;
use crate::remote_ruleset::{self, FetchOutcome, RemoteDef};
use crate::ruleset::{HeadlessRule, MatchCtx, RuleSet};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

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

/// Route action plus the Clash-style description of the deciding
/// rule (see `Router::evaluate_described`).
#[derive(Debug, Clone, PartialEq)]
pub struct RouteDecision {
    pub action: RouteAction,
    pub rule: String,
    pub rule_payload: String,
}

/// Clash-style (type, payload) rows for one route rule: one row
/// per condition value, logical rules as a single row.
pub fn rule_entries(rule: &RouteRule) -> Vec<(String, String)> {
    if rule.kind.as_deref() == Some("logical") || !rule.rules.is_empty() {
        let mode = if rule.mode.as_deref() == Some("or") {
            "or"
        } else {
            "and"
        };
        return vec![("Logical".to_string(), mode.to_string())];
    }
    let mut rows: Vec<(String, String)> = Vec::new();
    fn push(rows: &mut Vec<(String, String)>, kind: &str, values: &[String]) {
        for v in values {
            rows.push((kind.to_string(), v.clone()));
        }
    }
    push(&mut rows, "Domain", &rule.domain);
    push(&mut rows, "DomainSuffix", &rule.domain_suffix);
    push(&mut rows, "DomainKeyword", &rule.domain_keyword);
    push(&mut rows, "DomainRegex", &rule.domain_regex);
    push(&mut rows, "IPCIDR", &rule.ip_cidr);
    if rule.ip_is_private {
        rows.push(("IPIsPrivate".to_string(), String::new()));
    }
    push(&mut rows, "SrcIPCIDR", &rule.source_ip_cidr);
    push(&mut rows, "RuleSet", &rule.rule_set);
    for p in &rule.port {
        rows.push(("DstPort".to_string(), p.to_string()));
    }
    push(&mut rows, "DstPort", &rule.port_range);
    for p in &rule.source_port {
        rows.push(("SrcPort".to_string(), p.to_string()));
    }
    push(&mut rows, "SrcPort", &rule.source_port_range);
    push(&mut rows, "Network", &rule.network);
    push(&mut rows, "Protocol", &rule.protocol);
    push(&mut rows, "Inbound", &rule.inbound);
    push(&mut rows, "ClashMode", &rule.clash_mode);
    if rows.is_empty() {
        rows.push(("Match".to_string(), String::new()));
    }
    rows
}

/// Hot-swappable rule-set content: remote updates replace the inner
/// Arc after a successful parse; in-flight matches keep the old set.
pub struct RuleSetHandle {
    inner: RwLock<Arc<RuleSet>>,
}

impl RuleSetHandle {
    fn new(set: RuleSet) -> Arc<RuleSetHandle> {
        Arc::new(RuleSetHandle {
            inner: RwLock::new(Arc::new(set)),
        })
    }
    pub fn matches(&self, ctx: &MatchCtx) -> bool {
        self.inner.read().unwrap().matches(ctx)
    }
    pub fn rule_count(&self) -> usize {
        self.inner.read().unwrap().rules.len()
    }
    fn replace(&self, set: RuleSet) {
        *self.inner.write().unwrap() = Arc::new(set);
    }
}

#[derive(Default, Clone)]
struct RemoteState {
    loaded: bool,
    last_updated: i64,
    etag: String,
}

struct RemoteShared {
    defs: Vec<RemoteDef>,
    state: Mutex<HashMap<String, RemoteState>>,
    cache: Arc<CacheStore>,
}

pub struct Router {
    rules: Vec<RouteRule>,
    final_outbound: String,
    pub rule_sets: HashMap<String, Arc<RuleSetHandle>>,
    remote: Arc<RemoteShared>,
    /// Current Clash mode, canonical sing-box spelling
    /// ("Rule" / "Global" / "Direct", or a custom clash_mode
    /// value as configured). Matched case-insensitively.
    mode: RwLock<String>,
    /// Clash API secret from experimental.clash_api.secret.
    secret: Option<String>,
    /// Live connection registry for the Clash panel. Lives here
    /// (not on Context) so every inbound path and the API share
    /// it without changing Context's construction.
    pub conns: Arc<ConnRegistry>,
    /// Log ring + broadcast for Clash /logs.
    pub logs: Arc<LogHub>,
}

/// Canonical Clash mode spelling: the three sing-box modes are
/// title-case, custom modes keep their configured spelling.
pub fn normalize_mode(mode: &str) -> String {
    match mode.trim().to_ascii_lowercase().as_str() {
        "rule" => "Rule".to_string(),
        "global" => "Global".to_string(),
        "direct" => "Direct".to_string(),
        _ => mode.trim().to_string(),
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn default_format(path_or_url: &str) -> &'static str {
    let path = path_or_url.split(['?', '#']).next().unwrap_or(path_or_url);
    if path.ends_with(".json") {
        "source"
    } else {
        "binary"
    }
}

pub fn parse_rule_set_bytes(format: &str, content: &[u8]) -> Result<RuleSet, BoxErr> {
    match format {
        "source" => {
            let value: serde_json::Value = serde_json::from_slice(content)
                .map_err(|e| format!("rule-set source parse: {e}"))?;
            let mut set = RuleSet::default();
            if let Some(rules) = value.get("rules").and_then(|v| v.as_array()) {
                for r in rules {
                    set.rules.push(headless_from_json(r));
                }
            }
            Ok(set)
        }
        _ => RuleSet::parse(content),
    }
}

impl Router {
    pub fn new(cfg: &Config) -> Result<Router, BoxErr> {
        Self::new_with_cache(cfg, CacheStore::open(cfg)?)
    }

    pub fn new_with_cache(cfg: &Config, cache: Arc<CacheStore>) -> Result<Router, BoxErr> {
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
        let mut rule_sets: HashMap<String, Arc<RuleSetHandle>> = HashMap::new();
        let mut remote_defs: Vec<RemoteDef> = Vec::new();
        let mut remote_state: HashMap<String, RemoteState> = HashMap::new();
        for def in &rule_set_defs {
            let tags: Vec<String> = match def.get("tag") {
                Some(serde_json::Value::String(t)) => vec![t.clone()],
                Some(serde_json::Value::Array(a)) => a
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect(),
                _ => Vec::new(),
            };
            if tags.is_empty() || tags.iter().any(|t| t.is_empty()) {
                return Err("config error: route.rule_set entry missing tag".into());
            }
            let kind = def.get("type").and_then(|v| v.as_str()).unwrap_or("inline");
            for tag in &tags {
                let expand = |s: &str| s.replace("{tag}", tag);
                match kind {
                    "local" => {
                        let path = def
                            .get("path")
                            .and_then(|v| v.as_str())
                            .map(expand)
                            .ok_or_else(|| format!("rule-set {tag} missing path"))?;
                        let format = def
                            .get("format")
                            .and_then(|v| v.as_str())
                            .unwrap_or_else(|| default_format(&path));
                        let set = match format {
                            "source" => load_source_rule_set(&path)?,
                            "binary" => RuleSet::load(&path)?,
                            other => {
                                return Err(format!(
                                    "rule-set {tag} unknown format {other}"
                                )
                                .into())
                            }
                        };
                        eprintln!(
                            "[aero-core] rule-set {tag} loaded: {} rule(s)",
                            set.rules.len()
                        );
                        rule_sets.insert(tag.clone(), RuleSetHandle::new(set));
                    }
                    "inline" | "" => {
                        let mut set = RuleSet::default();
                        match def.get("rules") {
                            Some(serde_json::Value::Array(rules)) => {
                                for r in rules {
                                    set.rules.push(headless_from_json(r));
                                }
                            }
                            Some(_) => {
                                return Err(format!(
                                    "rule-set {tag}: inline \"rules\" must be an array"
                                )
                                .into())
                            }
                            None => {}
                        }
                        rule_sets.insert(tag.clone(), RuleSetHandle::new(set));
                    }
                    "remote" => {
                        let url = def
                            .get("url")
                            .and_then(|v| v.as_str())
                            .map(expand)
                            .ok_or_else(|| format!("rule-set {tag} missing url"))?;
                        let format = def
                            .get("format")
                            .and_then(|v| v.as_str())
                            .unwrap_or_else(|| default_format(&url))
                            .to_string();
                        if format != "binary" && format != "source" {
                            return Err(format!(
                                "rule-set {tag} unknown format {format}"
                            )
                            .into());
                        }
                        let remote = RemoteDef {
                            tag: tag.clone(),
                            url_hash: RemoteDef::url_hash(&url),
                            url,
                            format,
                            initial_path: def
                                .get("initial_path")
                                .and_then(|v| v.as_str())
                                .map(expand),
                            update_interval: remote_ruleset::update_interval_of(def),
                            download_detour: def
                                .get("download_detour")
                                .and_then(|v| v.as_str())
                                .map(String::from)
                                .or_else(|| {
                                    def.get("http_client")
                                        .and_then(|h| h.get("detour"))
                                        .and_then(|v| v.as_str())
                                        .map(String::from)
                                }),
                        };
                        // Startup path 1: cache-file hit (url hash
                        // must match when present, like Go).
                        let mut state = RemoteState::default();
                        let mut set = RuleSet::default();
                        if let Some(saved) = cache.rule_set(tag) {
                            if saved.url_hash.is_empty() || saved.url_hash == remote.url_hash {
                                match parse_rule_set_bytes(&remote.format, &saved.content) {
                                    Ok(parsed) => {
                                        eprintln!(
                                            "[aero-core] rule-set {tag} restored from cache: {} rule(s)",
                                            parsed.rules.len()
                                        );
                                        set = parsed;
                                        state = RemoteState {
                                            loaded: true,
                                            last_updated: saved.last_updated,
                                            etag: saved.etag,
                                        };
                                    }
                                    Err(e) => eprintln!(
                                        "[aero-core] rule-set {tag} cached content unusable ({e}); will refetch"
                                    ),
                                }
                            } else {
                                eprintln!(
                                    "[aero-core] rule-set {tag} cached from another url; will refetch"
                                );
                            }
                        }
                        // Startup path 1b: initial_path seed file.
                        if !state.loaded {
                            if let Some(path) = &remote.initial_path {
                                match std::fs::read(path)
                                    .map_err(|e| e.to_string())
                                    .and_then(|c| {
                                        parse_rule_set_bytes(&remote.format, &c)
                                            .map_err(|e| e.to_string())
                                    }) {
                                    Ok(parsed) => {
                                        eprintln!(
                                            "[aero-core] rule-set {tag} loaded from initial_path: {} rule(s)",
                                            parsed.rules.len()
                                        );
                                        set = parsed;
                                        state.loaded = true;
                                        // last_updated stays 0: first
                                        // background update is due now.
                                    }
                                    Err(e) => eprintln!(
                                        "[aero-core] rule-set {tag} initial_path {path}: {e}"
                                    ),
                                }
                            }
                        }
                        rule_sets.insert(tag.clone(), RuleSetHandle::new(set));
                        remote_state.insert(tag.clone(), state);
                        remote_defs.push(remote);
                    }
                    other => {
                        return Err(format!(
                            "unsupported rule-set type {other} ({tag})"
                        )
                        .into());
                    }
                }
            }
        }
        let clash_api = cfg
            .experimental
            .as_ref()
            .and_then(|e| e.clash_api.as_ref());
        let default_mode = clash_api
            .and_then(|c| c.default_mode.as_deref())
            .map(normalize_mode)
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "Rule".to_string());
        let secret = clash_api
            .and_then(|c| c.secret.clone())
            .filter(|s| !s.is_empty());
        Ok(Router {
            rules,
            final_outbound,
            rule_sets,
            remote: Arc::new(RemoteShared {
                defs: remote_defs,
                state: Mutex::new(remote_state),
                cache,
            }),
            mode: RwLock::new(default_mode),
            secret,
            conns: ConnRegistry::new(),
            logs: LogHub::new(),
        })
    }

    pub fn remote_tags(&self) -> Vec<String> {
        self.remote.defs.iter().map(|d| d.tag.clone()).collect()
    }

    pub fn remote_loaded(&self, tag: &str) -> bool {
        self.remote
            .state
            .lock()
            .unwrap()
            .get(tag)
            .map(|s| s.loaded)
            .unwrap_or(false)
    }

    /// One fetch attempt for a remote rule-set. On success the new
    /// content is parsed first, then hot-swapped and persisted; a
    /// parse/fetch failure leaves the previous set untouched.
    pub async fn fetch_remote(
        &self,
        tag: &str,
        outbounds: &Arc<Outbounds>,
    ) -> Result<bool, BoxErr> {
        fetch_remote_shared(&self.remote, &self.rule_sets, tag, outbounds).await
    }

    /// Serve-time startup for remote rule-sets, then the timed
    /// update loops. Startup paths: cache/initial_path hit starts
    /// immediately (stale content refreshes in background); no cache
    /// fetches once before serving; fetch failure starts with an
    /// empty set and retries with backoff — the proxy still serves
    /// (unlike Go, which refuses to start; documented difference).
    pub async fn start_remote(&self, outbounds: &Arc<Outbounds>) {
        for def in &self.remote.defs {
            let state = self
                .remote
                .state
                .lock()
                .unwrap()
                .get(&def.tag)
                .cloned()
                .unwrap_or_default();
            let mut failures = 0u32;
            let initial_delay = if !state.loaded {
                match self.fetch_remote(&def.tag, outbounds).await {
                    Ok(_) => def.update_interval,
                    Err(e) => {
                        eprintln!(
                            "[aero-core] rule-set {} initial fetch failed: {e}; starting empty, will retry",
                            def.tag
                        );
                        failures = 1;
                        remote_ruleset::backoff(failures, def.update_interval)
                    }
                }
            } else if state.last_updated == 0 {
                Duration::ZERO // initial_path seed: refresh now
            } else {
                let due = state.last_updated + def.update_interval.as_secs() as i64;
                let wait = due - now_unix();
                if wait <= 0 {
                    Duration::ZERO
                } else {
                    Duration::from_secs(wait as u64)
                }
            };
            let shared = self.remote.clone();
            let handles = self.rule_sets.clone();
            let def = def.clone();
            let outbounds = outbounds.clone();
            tokio::spawn(async move {
                let mut delay = initial_delay;
                let mut failures = failures;
                loop {
                    tokio::time::sleep(delay).await;
                    match fetch_remote_shared(&shared, &handles, &def.tag, &outbounds).await {
                        Ok(_) => {
                            failures = 0;
                            delay = def.update_interval;
                        }
                        Err(e) => {
                            failures += 1;
                            delay = remote_ruleset::backoff(failures, def.update_interval);
                            eprintln!(
                                "[aero-core] rule-set {} update failed: {e}; retry in {}s",
                                def.tag,
                                delay.as_secs()
                            );
                        }
                    }
                }
            });
        }
    }

    /// Current Clash mode, canonical spelling ("Rule" default).
    pub fn mode(&self) -> String {
        self.mode.read().unwrap().clone()
    }

    /// Switch Clash mode (PATCH /configs). Case-insensitive for
    /// the built-in modes; returns the canonical spelling stored.
    pub fn set_mode(&self, mode: &str) -> String {
        let normalized = normalize_mode(mode);
        *self.mode.write().unwrap() = normalized.clone();
        self.logs.info(format!("clash mode switched to {normalized}"));
        normalized
    }

    /// Clash API secret, when configured.
    pub fn secret(&self) -> Option<&str> {
        self.secret.as_deref()
    }

    /// Mode names for GET /configs, lowercase Clash spelling:
    /// the three built-ins plus any custom clash_mode values the
    /// route rules reference.
    pub fn mode_list(&self) -> Vec<String> {
        fn collect(rules: &[RouteRule], out: &mut Vec<String>) {
            for rule in rules {
                for m in &rule.clash_mode {
                    let lower = m.to_ascii_lowercase();
                    if !out.contains(&lower) {
                        out.push(lower);
                    }
                }
                collect(&rule.rules, out);
            }
        }
        let mut list = vec![
            "rule".to_string(),
            "global".to_string(),
            "direct".to_string(),
        ];
        collect(&self.rules, &mut list);
        list
    }

    pub fn evaluate(&self, dst: &Destination) -> RouteAction {
        self.evaluate_described(dst).action
    }

    /// Evaluate plus the Clash-style description of the rule that
    /// decided it ("DomainSuffix" / "example.com", final falls
    /// back to "Match" / "") for the connections panel.
    pub fn evaluate_described(&self, dst: &Destination) -> RouteDecision {
        for rule in &self.rules {
            let action = match rule.action.as_deref() {
                Some("sniff") => continue,
                Some("reject") => RouteAction::Reject,
                Some("hijack-dns") => RouteAction::HijackDns,
                _ => match &rule.outbound {
                    Some(out) => RouteAction::Outbound(out.clone()),
                    None => continue,
                },
            };
            if self.matches(rule, dst) {
                let (rule_type, rule_payload) = self.describe_matched(rule, dst);
                return RouteDecision {
                    action,
                    rule: rule_type,
                    rule_payload,
                };
            }
        }
        RouteDecision {
            action: RouteAction::Outbound(self.final_outbound.clone()),
            rule: "Match".to_string(),
            rule_payload: String::new(),
        }
    }

    /// Clash GET /rules rows: (type, payload, proxy). Multi-value
    /// conditions expand to one row per value; the final outbound
    /// closes the list as Match.
    pub fn rules_snapshot(&self) -> Vec<(String, String, String)> {
        let mut rows = Vec::new();
        for rule in &self.rules {
            let proxy = rule
                .outbound
                .clone()
                .or_else(|| rule.action.clone())
                .unwrap_or_default();
            for (rule_type, payload) in rule_entries(rule) {
                rows.push((rule_type, payload, proxy.clone()));
            }
        }
        rows.push((
            "Match".to_string(),
            String::new(),
            self.final_outbound.clone(),
        ));
        rows
    }

    /// Description of a matched rule, preferring the condition
    /// value that actually matched over the first listed value.
    fn describe_matched(&self, rule: &RouteRule, dst: &Destination) -> (String, String) {
        let domain = dst.effective_domain();
        if let Some(d) = &domain {
            if let Some(v) = rule.domain.iter().find(|x| x.eq_ignore_ascii_case(d)) {
                return ("Domain".into(), v.clone());
            }
            let host = d.trim_end_matches('.').to_ascii_lowercase();
            if let Some(v) = rule.domain_suffix.iter().find(|s| {
                let s = s.trim_start_matches('.').to_ascii_lowercase();
                host == s || host.ends_with(&format!(".{s}"))
            }) {
                return ("DomainSuffix".into(), v.clone());
            }
            if let Some(v) = rule
                .domain_keyword
                .iter()
                .find(|k| host.contains(&k.to_ascii_lowercase()))
            {
                return ("DomainKeyword".into(), v.clone());
            }
            if let Some(v) = rule.domain_regex.iter().find(|p| regex_match(p, d)) {
                return ("DomainRegex".into(), v.clone());
            }
        }
        if let Some(ip) = dst.effective_ip() {
            if let Some(v) = rule.ip_cidr.iter().find(|c| cidr_contains(c, ip)) {
                return ("IPCIDR".into(), v.clone());
            }
        }
        if !rule.rule_set.is_empty() {
            let ctx = MatchCtx {
                domain: domain.as_deref(),
                ip: dst.effective_ip(),
                source_ip: dst.source_ip,
                source_port: dst.source_port,
                port: Some(dst.port),
                network: Some(dst.network),
                query_type: None,
            };
            if let Some(tag) = rule.rule_set.iter().find(|tag| {
                self.rule_sets
                    .get(tag.as_str())
                    .map(|set| set.matches(&ctx))
                    .unwrap_or(false)
            }) {
                return ("RuleSet".into(), tag.clone());
            }
        }
        if rule.port.contains(&dst.port) {
            return ("DstPort".into(), dst.port.to_string());
        }
        rule_entries(rule)
            .into_iter()
            .next()
            .unwrap_or_else(|| ("Match".into(), String::new()))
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
            if rule.rules.is_empty() {
                false
            } else if is_and {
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
        // clash_mode gate: non-empty means the rule only applies
        // in one of the listed Clash modes (case-insensitive).
        // This is how Global/Direct switching is expressed:
        // {"clash_mode":"Global","outbound":"proxy"} first.
        if !rule.clash_mode.is_empty() {
            let current = self.mode.read().unwrap();
            if !rule
                .clash_mode
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&current))
            {
                return false;
            }
        }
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
        // A clash_mode-only rule (the Global/Direct switch) is a
        // complete condition by itself once the gate above passed.
        let mut has_condition = !query_types.is_empty() || !rule.clash_mode.is_empty();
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

async fn fetch_remote_shared(
    shared: &Arc<RemoteShared>,
    handles: &HashMap<String, Arc<RuleSetHandle>>,
    tag: &str,
    outbounds: &Arc<Outbounds>,
) -> Result<bool, BoxErr> {
    let def = shared
        .defs
        .iter()
        .find(|d| d.tag == tag)
        .cloned()
        .ok_or_else(|| format!("rule-set {tag} is not remote"))?;
    let etag = shared
        .state
        .lock()
        .unwrap()
        .get(tag)
        .map(|s| s.etag.clone())
        .unwrap_or_default();
    match remote_ruleset::fetch(&def, &etag, outbounds).await? {
        FetchOutcome::NotModified => {
            let now = now_unix();
            {
                let mut state = shared.state.lock().unwrap();
                if let Some(s) = state.get_mut(tag) {
                    s.last_updated = now;
                    s.loaded = true;
                }
            }
            shared.cache.touch_rule_set(tag, now, &def.url_hash);
            eprintln!("[aero-core] rule-set {tag} not modified");
            Ok(false)
        }
        FetchOutcome::Updated { content, etag } => {
            // Parse before swap: a bad download never evicts the
            // working set.
            let set = parse_rule_set_bytes(&def.format, &content)
                .map_err(|e| format!("rule-set {tag} downloaded content: {e}"))?;
            let count = set.rules.len();
            if let Some(handle) = handles.get(tag) {
                handle.replace(set);
            }
            let now = now_unix();
            {
                let mut state = shared.state.lock().unwrap();
                state.insert(
                    tag.to_string(),
                    RemoteState {
                        loaded: true,
                        last_updated: now,
                        etag: etag.clone(),
                    },
                );
            }
            if let Err(e) = shared.cache.save_rule_set(
                tag,
                &SavedRuleSet {
                    content,
                    last_updated: now,
                    etag,
                    url_hash: def.url_hash.clone(),
                },
            ) {
                eprintln!("[aero-core] rule-set {tag} cache save failed: {e}");
            }
            eprintln!("[aero-core] rule-set {tag} updated: {count} rule(s)");
            Ok(true)
        }
    }
}

fn load_source_rule_set(path: &str) -> Result<RuleSet, BoxErr> {
    let content = std::fs::read(path)
        .map_err(|e| format!("cannot read rule-set {path}: {e}"))?;
    parse_rule_set_bytes("source", &content)
        .map_err(|e| format!("rule-set {path}: {e}").into())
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
    rule.query_type = match v.get("query_type") {
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|x| match x {
                serde_json::Value::Number(n) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
                serde_json::Value::String(s) => crate::dns::qtype_from_name(s),
                _ => None,
            })
            .collect(),
        Some(serde_json::Value::Number(n)) => {
            n.as_u64().and_then(|n| u16::try_from(n).ok()).map(|n| vec![n]).unwrap_or_default()
        }
        Some(serde_json::Value::String(s)) => {
            crate::dns::qtype_from_name(s).into_iter().collect()
        }
        _ => Vec::new(),
    };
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
            .filter_map(|x| x.as_u64().and_then(|n| u16::try_from(n).ok()))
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

    #[test]
    fn clash_mode_gates_rules() {
        let cfg = Config::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","outbounds":["direct"]}],
               "route":{"final":"proxy","rules":[
                 {"clash_mode":"Global","outbound":"proxy"},
                 {"clash_mode":["direct"],"outbound":"direct"},
                 {"domain_suffix":["example.com"],"outbound":"direct"}]},
               "experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","secret":"s3cret"}}}"#,
        )
        .unwrap();
        let r = Router::new(&cfg).unwrap();
        assert_eq!(r.mode(), "Rule");
        assert_eq!(r.secret(), Some("s3cret"));
        // Rule mode: clash_mode rules skipped, domain rule applies.
        assert_eq!(r.evaluate(&dst("www.example.com", 443, "tcp")), RouteAction::Outbound("direct".into()));
        assert_eq!(r.evaluate(&dst("other.org", 443, "tcp")), RouteAction::Outbound("proxy".into()));
        // Global (any case): everything via proxy, domain rule shadowed.
        assert_eq!(r.set_mode("global"), "Global");
        assert_eq!(r.evaluate(&dst("www.example.com", 443, "tcp")), RouteAction::Outbound("proxy".into()));
        let d = r.evaluate_described(&dst("www.example.com", 443, "tcp"));
        assert_eq!(d.rule, "ClashMode");
        assert_eq!(d.rule_payload, "Global");
        // Direct: everything direct.
        assert_eq!(r.set_mode("DIRECT"), "Direct");
        assert_eq!(r.evaluate(&dst("other.org", 443, "tcp")), RouteAction::Outbound("direct".into()));
        assert_eq!(r.mode_list(), vec!["rule", "global", "direct"]);
    }

    #[test]
    fn clash_default_mode_and_custom_mode() {
        let cfg = Config::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","outbounds":["direct"]}],
               "route":{"final":"direct","rules":[
                 {"clash_mode":"Gaming","domain_suffix":["game.example"],"outbound":"proxy"}]},
               "experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","default_mode":"global"}}}"#,
        )
        .unwrap();
        let r = Router::new(&cfg).unwrap();
        assert_eq!(r.mode(), "Global");
        assert_eq!(r.secret(), None);
        // Custom mode not active yet; also needs the domain to match.
        assert_eq!(r.evaluate(&dst("www.game.example", 443, "tcp")), RouteAction::Outbound("direct".into()));
        r.set_mode("gaming");
        assert_eq!(r.mode(), "gaming");
        assert_eq!(r.evaluate(&dst("www.game.example", 443, "tcp")), RouteAction::Outbound("proxy".into()));
        assert_eq!(r.evaluate(&dst("other.org", 443, "tcp")), RouteAction::Outbound("direct".into()));
        assert_eq!(r.mode_list(), vec!["rule", "global", "direct", "gaming"]);
    }

    #[test]
    fn described_and_rules_snapshot() {
        let r = router();
        let d = r.evaluate_described(&dst("www.example.com", 443, "tcp"));
        assert_eq!(d.action, RouteAction::Outbound("direct".into()));
        assert_eq!(d.rule, "DomainSuffix");
        assert_eq!(d.rule_payload, "example.com");
        let d = r.evaluate_described(&dst("other.org", 443, "tcp"));
        assert_eq!(d.rule, "Match");
        assert_eq!(d.rule_payload, "");
        let rows = r.rules_snapshot();
        assert!(rows.contains(&("DomainSuffix".into(), "example.com".into(), "direct".into())));
        assert!(rows.contains(&("IPCIDR".into(), "198.18.0.0/15".into(), "proxy".into())));
        assert!(rows.contains(&("DstPort".into(), "53".into(), "direct".into())));
        assert_eq!(rows.last().unwrap(), &("Match".into(), "".into(), "proxy".into()));
    }

    // ---- batch C: remote rule-set acceptance ----

    struct TestHttp {
        port: u16,
        state: Arc<Mutex<(u16, String, String, usize)>>, // status, etag, body, count
    }

    async fn test_http(body: &str, etag: &str) -> TestHttp {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new((200u16, etag.to_string(), body.to_string(), 0usize)));
        let shared = state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let shared = shared.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let (status, etag, body) = {
                        let mut g = shared.lock().unwrap();
                        g.3 += 1;
                        (g.0, g.1.clone(), g.2.clone())
                    };
                    let resp = if status == 200
                        && !etag.is_empty()
                        && req.contains(&format!("If-None-Match: {etag}"))
                    {
                        "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n".to_string()
                    } else {
                        format!(
                            "HTTP/1.1 {status} X\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        TestHttp { port, state }
    }

    fn remote_cfg(dir: &std::path::Path, url: &str, extra: &str) -> Config {
        Config::parse(&format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}},{{"type":"selector","tag":"proxy","outbounds":["direct"]}}],
                "route":{{"final":"proxy","rules":[{{"rule_set":["geosite"],"outbound":"direct"}}],
                          "rule_set":[{{"type":"remote","tag":"geosite","format":"source","url":"{url}","update_interval":"1d"{extra}}}]}},
                "experimental":{{"cache_file":{{"enabled":true,"path":"{}/cache.db","store_fakeip":true}}}}}}"#,
            dir.display()
        ))
        .unwrap()
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("aero-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn remote_no_cache_fetch_hot_swap_and_cache_restart() {
        let dir = temp_dir("remote-fetch");
        let http = test_http(
            r#"{"rules":[{"domain_suffix":["example.com"]}]}"#,
            "\"v1\"",
        )
        .await;
        let url = format!("http://127.0.0.1:{}/geosite.json", http.port);
        let cfg = remote_cfg(&dir, &url, "");
        let cache = CacheStore::open(&cfg).unwrap();
        let router = Router::new_with_cache(&cfg, cache.clone()).unwrap();
        // Startup path 2: no cache -> not loaded until fetch.
        assert!(!router.remote_loaded("geosite"));
        assert_eq!(
            router.evaluate(&dst("www.example.com", 443, "tcp")),
            RouteAction::Outbound("proxy".into())
        );
        let outbounds = Arc::new(Outbounds::new(&cfg));
        assert!(router.fetch_remote("geosite", &outbounds).await.unwrap());
        assert!(router.remote_loaded("geosite"));
        assert_eq!(
            router.evaluate(&dst("www.example.com", 443, "tcp")),
            RouteAction::Outbound("direct".into())
        );
        assert!(dir.join("cache.db.aero.json").exists(), "cache must落盘");

        // ETag 304: no swap, still loaded.
        assert!(!router.fetch_remote("geosite", &outbounds).await.unwrap());

        // Hot swap: new content replaces old atomically.
        {
            let mut g = http.state.lock().unwrap();
            g.1 = "\"v2\"".to_string();
            g.2 = r#"{"rules":[{"domain_suffix":["other.org"]}]}"#.to_string();
        }
        assert!(router.fetch_remote("geosite", &outbounds).await.unwrap());
        assert_eq!(
            router.evaluate(&dst("www.example.com", 443, "tcp")),
            RouteAction::Outbound("proxy".into())
        );
        assert_eq!(
            router.evaluate(&dst("www.other.org", 443, "tcp")),
            RouteAction::Outbound("direct".into())
        );
        let count_before = http.state.lock().unwrap().3;

        // Startup path 1: cache hit -> loaded without any fetch.
        let cache2 = CacheStore::open(&cfg).unwrap();
        let router2 = Router::new_with_cache(&cfg, cache2).unwrap();
        assert!(router2.remote_loaded("geosite"));
        assert_eq!(
            router2.evaluate(&dst("www.other.org", 443, "tcp")),
            RouteAction::Outbound("direct".into())
        );
        assert_eq!(http.state.lock().unwrap().3, count_before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn remote_fetch_failure_empty_then_retains_old() {
        let dir = temp_dir("remote-fail");
        // Closed port: startup path 3 (no cache + fetch failure).
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        let cfg = remote_cfg(&dir, &format!("http://127.0.0.1:{dead_port}/g.json"), "");
        let router = Router::new(&cfg).unwrap();
        let outbounds = Arc::new(Outbounds::new(&cfg));
        assert!(router.fetch_remote("geosite", &outbounds).await.is_err());
        assert!(!router.remote_loaded("geosite"));

        // Good fetch, then 500 and garbage body: old set retained.
        let http = test_http(r#"{"rules":[{"domain_suffix":["example.com"]}]}"#, "\"v1\"").await;
        let cfg = remote_cfg(&dir, &format!("http://127.0.0.1:{}/g.json", http.port), "");
        let router = Router::new(&cfg).unwrap();
        assert!(router.fetch_remote("geosite", &outbounds).await.unwrap());
        http.state.lock().unwrap().0 = 500;
        assert!(router.fetch_remote("geosite", &outbounds).await.is_err());
        assert_eq!(
            router.evaluate(&dst("www.example.com", 443, "tcp")),
            RouteAction::Outbound("direct".into())
        );
        {
            let mut g = http.state.lock().unwrap();
            g.0 = 200;
            g.1 = "\"v2\"".to_string();
            g.2 = "not json".to_string();
        }
        assert!(router.fetch_remote("geosite", &outbounds).await.is_err());
        assert_eq!(
            router.evaluate(&dst("www.example.com", 443, "tcp")),
            RouteAction::Outbound("direct".into()),
            "bad download must not evict working set"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn remote_initial_path_seed() {
        let dir = temp_dir("remote-initial");
        let seed = dir.join("seed.json");
        std::fs::write(&seed, r#"{"rules":[{"domain_suffix":["seed.example"]}]}"#).unwrap();
        let cfg = remote_cfg(
            &dir,
            "http://127.0.0.1:1/g.json",
            &format!(r#","initial_path":"{}""#, seed.display()),
        );
        let router = Router::new(&cfg).unwrap();
        assert!(router.remote_loaded("geosite"));
        assert_eq!(
            router.evaluate(&dst("www.seed.example", 443, "tcp")),
            RouteAction::Outbound("direct".into())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
