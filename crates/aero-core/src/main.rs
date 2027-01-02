mod clash;
mod dns;
mod sniff;
mod protocol;
mod protocol_vmess;
mod protocol_hy2;
mod protocol_tuic;
mod protocol_anytls;
mod protocol_wireguard;
mod stream;
mod tls;
mod tls_reality;
mod transport;
mod transport_xhttp;
mod config;
mod inbound;
mod inbound_tun;
mod outbound;
mod cache;
mod remote_ruleset;
mod router;
mod ruleset;

use config::{BoxErr, Config};
use inbound::Context;
use outbound::Outbounds;
use router::Router;
use std::sync::Arc;

fn usage() -> &'static str {
    "aero-core — Rust proxy core (AeroWrt config subset)\n\
     usage:\n  aero-core run -c <config.json>\n  aero-core check -c <config.json>\n  aero-core version"
}

fn main() {
    // Router CPUs are small; cap workers at 4 to bound memory.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(e) = runtime.block_on(run()) {
        eprintln!("[aero-core] fatal: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), BoxErr> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    match cmd {
        "version" | "--version" | "-v" => {
            println!("aero-core {}", env!("CARGO_PKG_VERSION"));
            println!(
                "aero-features: mixed,selector,urltest,clash-api-panel,clash-mode,hot-reload,vless,vmess,trojan,shadowsocks,socks,http,ws,grpc,httpupgrade,xhttp,reality,vision,utls,tun,dns,fakeip,hosts,dhcp,remote-ruleset,cache-file,sniff,tproxy,hysteria2,tuic,anytls,wireguard{}",
                if cfg!(feature = "tsubasa") {
                    ",tsubasa-udp-obfs-fec-stream"
                } else {
                    ""
                }
            );
            Ok(())
        }
        "check" | "run" => {
            let path = args
                .windows(2)
                .find(|w| w[0] == "-c" || w[0] == "--config")
                .map(|w| w[1].clone())
                .ok_or_else(|| format!("missing -c <config.json>\n{}", usage()))?;
            let cfg = Config::load(&path)?;
            validate_config(&cfg)?;
            if cmd == "check" {
                // Check validates and loads cache/initial_path only;
                // it never fetches remote rule-sets.
                let cache = cache::CacheStore::open(&cfg)?;
                let router = Router::new_with_cache(&cfg, cache.clone())?;
                let _dns = dns::DnsEngine::new_with_cache(&cfg, cache)?;
                println!(
                    "config ok: {} inbounds, {} outbounds, {} rule-set(s)",
                    cfg.inbounds.len(),
                    cfg.outbounds.len(),
                    router.rule_sets.len()
                );
                return Ok(());
            }
            serve(&path, cfg).await
        }
        _ => Err(usage().into()),
    }
}


fn validate_config(cfg: &Config) -> Result<(), BoxErr> {
    // Unsupported-by-design features must fail loudly, never
    // silently half-work (Tailscale / ACME deferred).
    for ep in &cfg.endpoints {
        let kind = ep.get("type").and_then(|v| v.as_str()).unwrap_or("?");
        if kind == "tailscale" {
            return Err("unsupported: tailscale endpoint is deferred, remove it or use sing-box-aero".into());
        }
    }
    if cfg.certificate.is_some() {
        return Err("unsupported: certificate/ACME is deferred, remove it or use sing-box-aero".into());
    }
    tls::validate_tls_fingerprints(cfg)?;
    inbound_tun::validate_tun_inbounds(cfg)?;
    outbound::validate_hy2_outbounds(cfg)?;
    outbound::validate_batch_a_outbounds(cfg)?;
    outbound::validate_tsubasa_outbounds(cfg)?;
    Ok(())
}

fn config_mtime(path: &str) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Hot reload: SIGHUP (unix) or config file mtime change rebuilds
/// the whole generation (inbounds/outbounds/dns/router/clash).
/// The new config is loaded and validated first; a bad config
/// keeps the old generation running. Existing connections are
/// closed on reload (listeners rebind).
async fn serve(path: &str, mut cfg: Config) -> Result<(), BoxErr> {
    let mut mtime = config_mtime(path);
    loop {
        let mut tasks = start_generation(&cfg).await?;
        loop {
            match wait_wake(path, &mut mtime).await {
                Wake::Shutdown => {
                    for t in tasks.drain(..) { t.abort(); }
                    eprintln!("[aero-core] shutting down");
                    return Ok(());
                }
                Wake::Reload => match Config::load(path).and_then(|c| validate_config(&c).map(|_| c)) {
                    Ok(new_cfg) => {
                        for t in tasks.drain(..) { t.abort(); }
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        eprintln!("[aero-core] config reloaded");
                        cfg = new_cfg;
                        mtime = config_mtime(path);
                        break;
                    }
                    Err(e) => {
                        eprintln!("[aero-core] reload rejected, keeping current config: {e}");
                        mtime = config_mtime(path);
                    }
                },
            }
        }
    }
}

async fn wait_wake(path: &str, mtime: &mut Option<std::time::SystemTime>) -> Wake {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return Wake::Shutdown,
                _ = async { match &mut term { Some(t) => { t.recv().await; } None => std::future::pending().await } } => return Wake::Shutdown,
                _ = async { match &mut hup { Some(h) => { h.recv().await; } None => std::future::pending().await } } => return Wake::Reload,
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {
                    let now = config_mtime(path);
                    if now.is_some() && now != *mtime {
                        // debounce partial writes
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                        return Wake::Reload;
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return Wake::Shutdown,
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {
                    let now = config_mtime(path);
                    if now.is_some() && now != *mtime {
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                        return Wake::Reload;
                    }
                }
            }
        }
    }
}

enum Wake { Shutdown, Reload }

async fn start_generation(cfg: &Config) -> Result<Vec<tokio::task::JoinHandle<Result<(), BoxErr>>>, BoxErr> {
    let cache = cache::CacheStore::open(cfg)?;
    let router = Router::new_with_cache(cfg, cache.clone())?;
    let placeholders: Vec<&str> = cfg
        .outbounds
        .iter()
        .filter(|o| o.is_placeholder_node())
        .map(|o| o.tag())
        .collect();
    if !placeholders.is_empty() {
        eprintln!(
            "[aero-core] warning: {} node outbound(s) are not implemented yet: {}",
            placeholders.len(),
            placeholders.join(", ")
        );
    }
    let outbounds = Arc::new(Outbounds::new(cfg));
    let restored = outbounds.attach_cache(cache.clone());
    if restored > 0 {
        eprintln!("[aero-core] cache: restored {restored} selector choice(s)");
    }
    let dns = Arc::new(dns::DnsEngine::new_with_cache(cfg, cache)?);
    outbounds.set_dns(dns.clone());
    // Remote rule-sets: initial fetch (no-cache path) before
    // serving, timed updates with backoff in background.
    router.start_remote(&outbounds).await;
    let ctx = Arc::new(Context {
        router,
        outbounds,
        dns,
    });

    // Prewarm multiplexed node sessions (hy2/tsubasa) so the first
    // delay test / connection does not pay handshake on a lossy line.
    for o in &cfg.outbounds {
        if o.kind == "tsubasa" {
            let ctx = ctx.clone();
            let tag = o.tag().to_string();
            tokio::spawn(async move {
                ctx.outbounds.prewarm_tsubasa(&tag).await;
            });
        } else if matches!(o.kind.as_str(), "hysteria2" | "tuic") {
            let ctx = ctx.clone();
            let tag = o.tag().to_string();
            tokio::spawn(async move {
                match ctx.outbounds.dial_udp(&tag).await {
                    // Hold the session so it stays warm instead of
                    // being dropped (and torn down) immediately.
                    Ok(sess) => {
                        eprintln!("[aero-core] prewarmed {tag}");
                        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                        drop(sess);
                    }
                    Err(e) => eprintln!("[aero-core] prewarm {tag} failed: {e}"),
                }
            });
        }
    }
    let mut tasks = Vec::new();
    for ib in &cfg.inbounds {
        let tag = ib.tag.clone().unwrap_or_else(|| ib.kind.clone());
        let listen = ib.listen.clone().unwrap_or_else(|| "0.0.0.0".into());
        match ib.kind.as_str() {
            "mixed" | "socks" | "http" => {
                let port = ib.listen_port.unwrap();
                let ctx = ctx.clone();
                tasks.push(tokio::spawn(async move {
                    inbound::serve_mixed(&listen, port, tag, ctx).await
                }));
            }
            "tproxy" => {
                let port = ib.listen_port.unwrap();
                let ctx = ctx.clone();
                tasks.push(tokio::spawn(async move {
                    inbound::serve_tproxy(&listen, port, tag, ctx).await
                }));
            }
            "direct" => {
                let port = ib.listen_port.unwrap();
                let override_host = ib
                    .extra
                    .get("override_address")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let override_port = ib
                    .extra
                    .get("override_port")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as u16);
                let ctx = ctx.clone();
                tasks.push(tokio::spawn(async move {
                    inbound::serve_direct(&listen, port, tag, override_host, override_port, ctx)
                        .await
                }));
            }
            "tun" => {
                match inbound_tun::parse_tun_config(ib) {
                    Ok(tun_cfg) => {
                        let ctx = ctx.clone();
                        tasks.push(tokio::spawn(async move {
                            if let Err(e) = inbound_tun::serve_tun(tun_cfg, tag, ctx).await {
                                eprintln!("[aero-core] tun inbound failed: {e}");
                                return Err(e);
                            }
                            Ok(())
                        }));
                    }
                    Err(e) => return Err(e),
                }
            }
            other => {
                eprintln!("[aero-core] warning: inbound type {other} ({tag}) not served");
            }
        }
    }
    for o in &cfg.outbounds {
        if o.kind == "urltest" {
            let ctx = ctx.clone();
            let group = o.clone();
            tasks.push(tokio::spawn(async move {
                urltest_loop(group, ctx).await;
                Ok(())
            }));
        }
    }
    if let Some(api) = cfg
        .experimental
        .as_ref()
        .and_then(|e| e.clash_api.as_ref())
        .and_then(|c| c.external_controller.clone())
    {
        let ctx = ctx.clone();
        tasks.push(tokio::spawn(async move { clash::serve(&api, ctx).await }));
    }
    if tasks.is_empty() {
        return Err("no servable inbounds in config".into());
    }
    Ok(tasks)
}


/// urltest auto-selection: periodically delay-test members (bounded
/// concurrency), keep current selection within tolerance of the best.
async fn urltest_loop(group: config::Outbound, ctx: Arc<Context>) {
    let url = group
        .url
        .clone()
        .unwrap_or_else(|| "https://cp.cloudflare.com/generate_204".into());
    let interval = config::parse_interval(group.interval.as_deref());
    let idle_timeout = config::parse_idle_timeout(group.idle_timeout.as_deref());
    let tolerance = group.tolerance.unwrap_or(50);
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    loop {
        if let Some(idle) = idle_timeout {
            if ctx.outbounds.group_idle(group.tag(), idle) {
                tokio::time::sleep(interval.min(std::time::Duration::from_secs(10))).await;
                continue;
            }
        }
        let mut results: Vec<(String, u64)> = Vec::new();
        // bounded concurrency: batches of 4 delay tests
        for chunk in group.outbounds.chunks(4) {
            let mut handles = Vec::new();
            for member in chunk {
                let outbounds = ctx.outbounds.clone();
                let member = member.clone();
                let url = url.clone();
                handles.push(tokio::spawn(async move {
                    let result = clash::delay_test(&outbounds, &member, &url, 5000).await;
                    (member, result)
                }));
            }
            for h in handles {
                if let Ok((member, Ok(ms))) = h.await {
                    ctx.outbounds.set_delay(&member, ms as i64);
                    results.push((member, ms));
                }
            }
        }
        if let Some((best, best_ms)) = results.iter().min_by_key(|(_, ms)| *ms) {
            let current = ctx.outbounds.selected(group.tag());
            let current_ms = current
                .as_ref()
                .and_then(|c| results.iter().find(|(m, _)| m == c).map(|(_, ms)| *ms));
            let switch = match current_ms {
                Some(ms) => ms > best_ms + tolerance,
                None => true,
            };
            if switch {
                if let Ok(()) = ctx.outbounds.select(group.tag(), best) {
                    eprintln!(
                        "[aero-core] urltest {} selected {} ({}ms)",
                        group.tag(),
                        best,
                        best_ms
                    );
                }
            }
        }
        tokio::time::sleep(interval).await;
    }
}
