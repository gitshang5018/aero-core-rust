mod clash;
mod protocol;
mod protocol_vmess;
mod stream;
mod tls;
mod tls_reality;
mod transport;
mod transport_xhttp;
mod config;
mod inbound;
mod outbound;
mod router;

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
            println!("aero-features: mixed,selector,urltest,clash-api,vless,vmess,trojan,shadowsocks,socks,http,ws,grpc,httpupgrade,xhttp,reality,vision");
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
            if cmd == "check" {
                println!(
                    "config ok: {} inbounds, {} outbounds",
                    cfg.inbounds.len(),
                    cfg.outbounds.len()
                );
                return Ok(());
            }
            serve(cfg).await
        }
        _ => Err(usage().into()),
    }
}

async fn serve(cfg: Config) -> Result<(), BoxErr> {
    let router = Router::new(&cfg);
    if router.rule_set_placeholders > 0 {
        eprintln!(
            "[aero-core] warning: {} route rule(s) use rule_set, not loaded in phase 1 (never match)",
            router.rule_set_placeholders
        );
    }
    let placeholders: Vec<&str> = cfg
        .outbounds
        .iter()
        .filter(|o| o.is_placeholder_node())
        .map(|o| o.tag())
        .collect();
    if !placeholders.is_empty() {
        eprintln!(
            "[aero-core] warning: {} node outbound(s) are phase-2 placeholders: {}",
            placeholders.len(),
            placeholders.join(", ")
        );
    }
    let ctx = Arc::new(Context {
        router,
        outbounds: Arc::new(Outbounds::new(&cfg)),
    });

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
                eprintln!(
                    "[aero-core] warning: tproxy inbound {tag} parsed but not served in phase 1"
                );
            }
            other => {
                eprintln!("[aero-core] warning: inbound type {other} ({tag}) not served in phase 1");
            }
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
