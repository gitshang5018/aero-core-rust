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
                "aero-features: mixed,selector,urltest,clash-api,vless,vmess,trojan,shadowsocks,socks,http,ws,grpc,httpupgrade,xhttp,reality,vision,utls,tun,dns,fakeip,hosts,dhcp,remote-ruleset,cache-file,sniff,tproxy,hysteria2,tuic,anytls,wireguard{}",
                if cfg!(feature = "tsubasa") {
                    ",tsubasa-udp-obfs-fec"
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
            // Unsupported-by-design features must fail loudly in check,
            // never silently half-work (Tailscale / ACME deferred).
            for ep in &cfg.endpoints {
                let kind = ep.get("type").and_then(|v| v.as_str()).unwrap_or("?");
                if kind == "tailscale" {
                    return Err("unsupported: tailscale endpoint is deferred, remove it or use sing-box-aero".into());
                }
            }
            if cfg.certificate.is_some() {
                return Err("unsupported: certificate/ACME is deferred, remove it or use sing-box-aero".into());
            }
            // Tsubasa nodes with options this build does not implement
            // (faketcp, look, via, also/ports) fail here, not at dial.
            tls::validate_tls_fingerprints(&cfg)?;
            inbound_tun::validate_tun_inbounds(&cfg)?;
            outbound::validate_hy2_outbounds(&cfg)?;
            outbound::validate_batch_a_outbounds(&cfg)?;
            outbound::validate_tsubasa_outbounds(&cfg)?;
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
            serve(cfg).await
        }
        _ => Err(usage().into()),
    }
}

async fn serve(cfg: Config) -> Result<(), BoxErr> {
    let cache = cache::CacheStore::open(&cfg)?;
    let router = Router::new_with_cache(&cfg, cache.clone())?;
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
    let outbounds = Arc::new(Outbounds::new(&cfg));
    let dns = Arc::new(dns::DnsEngine::new_with_cache(&cfg, cache)?);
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
        if matches!(o.kind.as_str(), "hysteria2" | "tsubasa" | "tuic") {
            let ctx = ctx.clone();
            let tag = o.tag().to_string();
            tokio::spawn(async move {
                match ctx.outbounds.dial_udp(&tag).await {
                    Ok(_) => eprintln!("[aero-core] prewarmed {tag}"),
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
    // SIGTERM (service stop) and Ctrl-C both shut down promptly;
    // tasks are dropped with the runtime, well inside 3s.
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    eprintln!("[aero-core] shutting down");
    Ok(())
}


fn parse_interval(s: Option<&str>) -> std::time::Duration {
    let s = s.unwrap_or("3m");
    let (num, mult) = if let Some(n) = s.strip_suffix("ms") {
        (n, 1u64)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1000)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60_000)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3_600_000)
    } else {
        (s, 1000)
    };
    let ms = num.parse::<u64>().unwrap_or(180) * mult;
    std::time::Duration::from_millis(ms.max(1000))
}

/// urltest auto-selection: periodically delay-test members (bounded
/// concurrency), keep current selection within tolerance of the best.
async fn urltest_loop(group: config::Outbound, ctx: Arc<Context>) {
    let url = group
        .url
        .clone()
        .unwrap_or_else(|| "https://cp.cloudflare.com/generate_204".into());
    let interval = parse_interval(group.interval.as_deref());
    let tolerance = group.tolerance.unwrap_or(50);
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    loop {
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
