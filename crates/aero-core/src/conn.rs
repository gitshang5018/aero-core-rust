//! Connection registry and log hub backing the Clash API panel
//! (GET/DELETE /connections, /traffic totals, /logs).
//!
//! One `ConnRegistry` and one `LogHub` live on the `Router` (see
//! router.rs), so every inbound path and the Clash API share them
//! without changing `Context`'s shape. Both provide `Default` /
//! `new()` construction for whoever wires them up.
//!
//! Lifecycle: `register` returns a `ConnGuard`; dropping the guard
//! unregisters the connection (RAII). `close(id)` / `close_all()`
//! (Clash DELETE) flag the entry closed, wake `close_notify`
//! waiters and drop it from the visible list immediately; the
//! relay observes the flag through `TrackedStream` (reads/writes
//! fail with ConnectionAborted) or by polling `is_closed()` (UDP
//! flows), then drops its guard.
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskCtx, Poll, Waker};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{broadcast, Notify};

/// Clash API connection metadata. Ports are emitted as strings and
/// `type` carries the inbound tag, matching the Clash/sing-box
/// panel shape dashboards expect.
#[derive(Debug, Clone, Default)]
pub struct ConnMetadata {
    pub network: String, // "tcp" | "udp"
    pub inbound: String, // inbound tag -> metadata.type
    pub source_ip: String,
    pub source_port: u16,
    pub destination_ip: String, // "" when the destination is a domain
    pub host: String,           // domain (sniffed/FakeIP-recovered) or ""
    pub destination_port: u16,
    pub dns_mode: String, // "normal" | "fake-ip"
}

impl ConnMetadata {
    pub fn to_json(&self) -> Value {
        json!({
            "network": self.network,
            "type": self.inbound,
            "sourceIP": self.source_ip,
            "sourcePort": self.source_port.to_string(),
            "destinationIP": self.destination_ip,
            "destinationPort": self.destination_port.to_string(),
            "host": self.host,
            "dnsMode": if self.dns_mode.is_empty() { "normal" } else { &self.dns_mode },
            "processPath": "",
        })
    }
}

pub struct ConnEntry {
    pub id: String,
    pub metadata: ConnMetadata,
    /// Outbound chain, concrete node first, selector last
    /// (Clash order, e.g. ["HK2", "proxy"]).
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    start_unix_ms: u64,
    upload: AtomicU64,
    download: AtomicU64,
    closed: AtomicBool,
    pub close_notify: Notify,
    /// Wakers of tasks parked in TrackedStream poll_read/write.
    /// A Notify alone cannot wake a pending socket read, so the
    /// stream registers its waker here and close wakes them all.
    close_wakers: Mutex<Vec<Waker>>,
    registry: Weak<ConnRegistry>,
}

impl ConnEntry {
    /// Client -> remote bytes. Also feeds the registry totals.
    pub fn add_upload(&self, n: u64) {
        if n == 0 {
            return;
        }
        self.upload.fetch_add(n, Ordering::Relaxed);
        if let Some(reg) = self.registry.upgrade() {
            reg.upload_total.fetch_add(n, Ordering::Relaxed);
        }
    }
    /// Remote -> client bytes. Also feeds the registry totals.
    pub fn add_download(&self, n: u64) {
        if n == 0 {
            return;
        }
        self.download.fetch_add(n, Ordering::Relaxed);
        if let Some(reg) = self.registry.upgrade() {
            reg.download_total.fetch_add(n, Ordering::Relaxed);
        }
    }
    pub fn upload(&self) -> u64 {
        self.upload.load(Ordering::Relaxed)
    }
    pub fn download(&self) -> u64 {
        self.download.load(Ordering::Relaxed)
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.close_notify.notify_waiters();
        let wakers: Vec<Waker> = self.close_wakers.lock().unwrap().drain(..).collect();
        for waker in wakers {
            waker.wake();
        }
    }
    /// Register a task parked on this connection so a panel
    /// close wakes it. Callers re-check `is_closed` afterwards
    /// to close the check/register race.
    pub fn register_close_waker(&self, waker: &Waker) {
        let mut wakers = self.close_wakers.lock().unwrap();
        if !wakers.iter().any(|w| w.will_wake(waker)) {
            wakers.push(waker.clone());
        }
    }
    pub fn start_rfc3339(&self) -> String {
        rfc3339_utc(self.start_unix_ms)
    }
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "metadata": self.metadata.to_json(),
            "upload": self.upload(),
            "download": self.download(),
            "start": self.start_rfc3339(),
            "chains": self.chains,
            "rule": self.rule,
            "rulePayload": self.rule_payload,
        })
    }
}

/// RAII registration handle: dropping it unregisters the entry.
/// Deliberately not `Clone` — clone `entry()` (an `Arc`) for
/// counting from other tasks; the guard itself has one owner.
pub struct ConnGuard {
    entry: Arc<ConnEntry>,
}

impl ConnGuard {
    pub fn entry(&self) -> &Arc<ConnEntry> {
        &self.entry
    }
    pub fn id(&self) -> &str {
        &self.entry.id
    }
    pub fn is_closed(&self) -> bool {
        self.entry.is_closed()
    }
    pub fn add_upload(&self, n: u64) {
        self.entry.add_upload(n);
    }
    pub fn add_download(&self, n: u64) {
        self.entry.add_download(n);
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(reg) = self.entry.registry.upgrade() {
            reg.remove(&self.entry.id);
        }
    }
}

#[derive(Default)]
pub struct ConnRegistry {
    conns: Mutex<HashMap<String, Arc<ConnEntry>>>,
    upload_total: AtomicU64,
    download_total: AtomicU64,
}

impl ConnRegistry {
    pub fn new() -> Arc<ConnRegistry> {
        Arc::new(ConnRegistry::default())
    }

    pub fn register(
        self: &Arc<Self>,
        metadata: ConnMetadata,
        chains: Vec<String>,
        rule: String,
        rule_payload: String,
    ) -> ConnGuard {
        let entry = Arc::new(ConnEntry {
            id: new_uuid(),
            metadata,
            chains,
            rule,
            rule_payload,
            start_unix_ms: now_unix_ms(),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
            close_wakers: Mutex::new(Vec::new()),
            registry: Arc::downgrade(self),
        });
        self.conns
            .lock()
            .unwrap()
            .insert(entry.id.clone(), entry.clone());
        ConnGuard { entry }
    }

    fn remove(&self, id: &str) {
        self.conns.lock().unwrap().remove(id);
    }

    /// Visible connections, oldest first.
    pub fn snapshot(&self) -> Vec<Arc<ConnEntry>> {
        let mut list: Vec<Arc<ConnEntry>> = self.conns.lock().unwrap().values().cloned().collect();
        list.sort_by_key(|e| e.start_unix_ms);
        list
    }

    pub fn count(&self) -> usize {
        self.conns.lock().unwrap().len()
    }

    /// (upload_total, download_total) over the process lifetime,
    /// including connections already closed.
    pub fn totals(&self) -> (u64, u64) {
        (
            self.upload_total.load(Ordering::Relaxed),
            self.download_total.load(Ordering::Relaxed),
        )
    }

    /// Totals-only accounting for bytes that cannot be attributed
    /// to a live entry (e.g. a UDP reply whose flow is unknown).
    pub fn count_download(&self, n: u64) {
        self.download_total.fetch_add(n, Ordering::Relaxed);
    }

    /// Clash DELETE /connections/{id}: flag closed, wake waiters,
    /// and remove from the visible list right away. The relay
    /// still holds its guard and unregisters (idempotently) when
    /// it actually stops. Returns false for an unknown id.
    pub fn close(&self, id: &str) -> bool {
        let entry = self.conns.lock().unwrap().remove(id);
        match entry {
            Some(entry) => {
                entry.mark_closed();
                true
            }
            None => false,
        }
    }

    /// Clash DELETE /connections. Returns how many were closed.
    pub fn close_all(&self) -> usize {
        let entries: Vec<Arc<ConnEntry>> = {
            let mut guard = self.conns.lock().unwrap();
            guard.drain().map(|(_, e)| e).collect()
        };
        let n = entries.len();
        for entry in entries {
            entry.mark_closed();
        }
        n
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn new_uuid() -> String {
    let mut b = crate::stream::random_bytes(16);
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
        b[13], b[14], b[15]
    )
}

/// RFC3339 UTC timestamp for a unix-millis instant, e.g.
/// "2027-01-02T03:04:05.006Z". Hand-rolled civil-date conversion
/// (Howard Hinnant's algorithm) — no chrono dependency.
pub fn rfc3339_utc(unix_ms: u64) -> String {
    let secs = (unix_ms / 1000) as i64;
    let ms = unix_ms % 1000;
    let days = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400);
    let (hh, mm, ss) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    // Civil from days since 1970-01-01.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{ms:03}Z")
}

/// Stream wrapper that counts relayed bytes into a registered
/// connection and fails reads/writes once the connection is
/// closed from the Clash API. Wrapping the dialed remote stream
/// in `route_and_dial` makes every TCP path (mixed/socks/http,
/// direct, tproxy and TUN) counted and closeable with a single
/// counting point — the relay itself stays a plain bidirectional
/// copy. Reads count as download, writes as upload.
pub struct TrackedStream<S> {
    inner: S,
    guard: ConnGuard,
}

impl<S> TrackedStream<S> {
    pub fn new(inner: S, guard: ConnGuard) -> TrackedStream<S> {
        TrackedStream { inner, guard }
    }
    fn closed_err() -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionAborted, "closed by clash api")
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrackedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.guard.is_closed() {
            return Poll::Ready(Err(Self::closed_err()));
        }
        // Wake this task on panel close even while the inner
        // read is parked; re-check after registering for the race
        // where close lands between the flag check and register.
        self.guard.entry().register_close_waker(cx.waker());
        if self.guard.is_closed() {
            return Poll::Ready(Err(Self::closed_err()));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            let n = buf.filled().len() - before;
            self.guard.add_download(n as u64);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrackedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.guard.is_closed() {
            return Poll::Ready(Err(Self::closed_err()));
        }
        self.guard.entry().register_close_waker(cx.waker());
        if self.guard.is_closed() {
            return Poll::Ready(Err(Self::closed_err()));
        }
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.guard.add_upload(n as u64);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------- log hub (Clash /logs) ----------

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub level: String, // "debug" | "info" | "warning" | "error"
    pub payload: String,
}

impl LogEntry {
    pub fn to_json(&self) -> Value {
        json!({"type": self.level, "payload": self.payload})
    }
}

const LOG_RING_CAP: usize = 512;

/// Ring buffer + broadcast for Clash /logs. Producers call `log`;
/// the API replays the ring on connect, then streams live entries.
pub struct LogHub {
    ring: Mutex<VecDeque<LogEntry>>,
    tx: broadcast::Sender<LogEntry>,
}

impl Default for LogHub {
    fn default() -> LogHub {
        let (tx, _) = broadcast::channel(256);
        LogHub {
            ring: Mutex::new(VecDeque::new()),
            tx,
        }
    }
}

impl LogHub {
    pub fn new() -> Arc<LogHub> {
        Arc::new(LogHub::default())
    }

    pub fn log(&self, level: &str, payload: impl Into<String>) {
        let entry = LogEntry {
            level: level.to_string(),
            payload: payload.into(),
        };
        {
            let mut ring = self.ring.lock().unwrap();
            if ring.len() >= LOG_RING_CAP {
                ring.pop_front();
            }
            ring.push_back(entry.clone());
        }
        // No subscribers is fine; the ring keeps it for replay.
        let _ = self.tx.send(entry);
    }

    pub fn info(&self, payload: impl Into<String>) {
        self.log("info", payload);
    }
    pub fn warning(&self, payload: impl Into<String>) {
        self.log("warning", payload);
    }

    pub fn snapshot(&self) -> Vec<LogEntry> {
        self.ring.lock().unwrap().iter().cloned().collect()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.tx.subscribe()
    }
}

/// Clash log levels, low to high. Unknown levels rank as info.
pub fn level_rank(level: &str) -> u8 {
    match level.to_ascii_lowercase().as_str() {
        "debug" => 0,
        "info" => 1,
        "warning" | "warn" => 2,
        "error" => 3,
        _ => 1,
    }
}

/// True when an entry at `entry_level` passes a `?level=` filter.
pub fn level_enabled(entry_level: &str, filter: &str) -> bool {
    level_rank(entry_level) >= level_rank(filter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn metadata() -> ConnMetadata {
        ConnMetadata {
            network: "tcp".into(),
            inbound: "mixed-in".into(),
            source_ip: "10.10.10.5".into(),
            source_port: 12345,
            destination_ip: "1.2.3.4".into(),
            host: "example.com".into(),
            destination_port: 443,
            dns_mode: "fake-ip".into(),
        }
    }

    #[test]
    fn register_count_close_unregister() {
        let reg = ConnRegistry::new();
        let guard = reg.register(
            metadata(),
            vec!["HK2".into(), "proxy".into()],
            "DomainSuffix".into(),
            "example.com".into(),
        );
        let id = guard.id().to_string();
        assert_eq!(id.len(), 36);
        assert_eq!(reg.count(), 1);
        guard.add_upload(100);
        guard.add_download(250);
        assert_eq!(guard.entry().upload(), 100);
        assert_eq!(guard.entry().download(), 250);
        assert_eq!(reg.totals(), (100, 250));

        let snap = reg.snapshot();
        assert_eq!(snap.len(), 1);
        let v = snap[0].to_json();
        assert_eq!(v["id"], id);
        assert_eq!(v["upload"], 100);
        assert_eq!(v["download"], 250);
        assert_eq!(v["chains"], json!(["HK2", "proxy"]));
        assert_eq!(v["rule"], "DomainSuffix");
        assert_eq!(v["rulePayload"], "example.com");
        assert_eq!(v["metadata"]["network"], "tcp");
        assert_eq!(v["metadata"]["type"], "mixed-in");
        assert_eq!(v["metadata"]["sourceIP"], "10.10.10.5");
        assert_eq!(v["metadata"]["sourcePort"], "12345");
        assert_eq!(v["metadata"]["destinationIP"], "1.2.3.4");
        assert_eq!(v["metadata"]["destinationPort"], "443");
        assert_eq!(v["metadata"]["host"], "example.com");
        assert_eq!(v["metadata"]["dnsMode"], "fake-ip");
        assert_eq!(v["metadata"]["processPath"], "");
        assert!(v["start"].as_str().unwrap().ends_with('Z'));

        // Close: visible list drops it at once, flag set, totals kept.
        assert!(reg.close(&id));
        assert!(!reg.close(&id));
        assert_eq!(reg.count(), 0);
        assert!(guard.is_closed());
        assert_eq!(reg.totals(), (100, 250));
        drop(guard);
        assert_eq!(reg.count(), 0);
    }

    #[test]
    fn guard_drop_unregisters_and_close_all() {
        let reg = ConnRegistry::new();
        let g1 = reg.register(metadata(), vec!["direct".into()], "Match".into(), "".into());
        let _g2 = reg.register(metadata(), vec!["direct".into()], "Match".into(), "".into());
        assert_eq!(reg.count(), 2);
        drop(g1);
        assert_eq!(reg.count(), 1);
        assert_eq!(reg.close_all(), 1);
        assert_eq!(reg.count(), 0);
        assert_eq!(reg.close_all(), 0);
    }

    #[tokio::test]
    async fn tracked_stream_counts_and_close_aborts() {
        let reg = ConnRegistry::new();
        let guard = reg.register(metadata(), vec!["direct".into()], "Match".into(), "".into());
        let id = guard.id().to_string();
        let entry = guard.entry().clone();
        let (mut peer, mine) = tokio::io::duplex(1024);
        let mut tracked = TrackedStream::new(mine, guard);

        tracked.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        peer.read_exact(&mut buf).await.unwrap();
        peer.write_all(b"world!!").await.unwrap();
        let mut buf = [0u8; 7];
        tracked.read_exact(&mut buf).await.unwrap();
        assert_eq!(entry.upload(), 5);
        assert_eq!(entry.download(), 7);
        assert_eq!(reg.totals(), (5, 7));

        assert!(reg.close(&id));
        assert!(tracked.write_all(b"x").await.is_err());
        let mut buf = [0u8; 1];
        assert!(tracked.read(&mut buf).await.is_err());
        drop(tracked);
        assert_eq!(reg.count(), 0);
    }

    #[tokio::test]
    async fn log_hub_ring_and_broadcast() {
        let hub = LogHub::new();
        hub.info("first");
        let mut rx = hub.subscribe();
        hub.warning("second");
        let entry = rx.recv().await.unwrap();
        assert_eq!(entry.level, "warning");
        assert_eq!(entry.payload, "second");
        let snap = hub.snapshot();
        assert_eq!(snap.len(), 2);
        assert_eq!(
            snap[0].to_json(),
            json!({"type": "info", "payload": "first"})
        );
        for i in 0..(LOG_RING_CAP + 10) {
            hub.info(format!("line {i}"));
        }
        assert_eq!(hub.snapshot().len(), LOG_RING_CAP);
        assert!(level_enabled("error", "info"));
        assert!(level_enabled("info", "info"));
        assert!(!level_enabled("debug", "info"));
        assert!(level_enabled("warning", "warn"));
    }

    #[test]
    fn rfc3339_formatting() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00.000Z");
        // 2027-01-02T03:04:05.006Z
        assert_eq!(rfc3339_utc(1_798_859_045_006), "2027-01-02T03:04:05.006Z");
        // Leap day: 2024-02-29T23:59:59.999Z
        assert_eq!(rfc3339_utc(1_709_251_199_999), "2024-02-29T23:59:59.999Z");
    }
}
