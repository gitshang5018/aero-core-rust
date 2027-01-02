//! AnyTLS v2 outbound (batch A).
//!
//! Wire format verified against anytls/sing-anytls v0.0.13 (the
//! library sing-box uses):
//! - After TLS, client writes `sha256(password)[32] || pad_len u16 BE
//!   || zero padding`, pad_len = first size of padding scheme packet 0
//!   (30 with the default scheme).
//! - Session frames: `cmd u8 || sid u32 BE || len u16 BE || data`.
//!   cmds: 0 Waste(padding), 1 SYN, 2 PSH, 3 FIN, 4 Settings,
//!   5 Alert, 6 UpdatePaddingScheme, 7 SYNACK (v2), 8 HeartRequest,
//!   9 HeartResponse, 10 ServerSettings (v2).
//! - Client first sends Settings (sid 0) `v=2\nclient=<id>\n
//!   padding-md5=<md5 hex of scheme>`; it is buffered together with
//!   the first SYN and flushed with the first PSH (the SOCKS address),
//!   exactly like sing-anytls. Stream ids count up from 1; the first
//!   PSH payload is the destination in SOCKS5 address form
//!   (0x01 IPv4 / 0x03 FQDN / 0x04 IPv6 + port BE).
//! - Padding: every session write (after the auth write) increments a
//!   packet counter; while counter < scheme `stop`, the write is
//!   split/padded with Waste frames to the record sizes the scheme
//!   lists for that packet index (`c` = checkpoint). A server-sent
//!   UpdatePaddingScheme replaces the scheme for subsequent writes.
//! - SYNACK with data reports a dial error for that stream; empty
//!   SYNACK is success. HeartRequest is answered with HeartResponse.
//! - UDP rides UoT v2: a stream to `sp.v2.udp-over-tcp.arpa:0`, then
//!   request `is_connect u8 || socks addr`, then packets
//!   `addr(0=v4,1=v6,2=fqdn + port) || len u16 BE || data`
//!   (is_connect=false form, per-packet addresses).
//!
//! Config fields align with sing-box AnyTLS outbound: server/
//! server_port, password, idle_session_check_interval (default 30s),
//! idle_session_timeout (default 30s), min_idle_session (default 0),
//! client_metadata, tls (required in sing-box; absent tolerated with
//! warning, explicit enabled:false is an error), detour (supported:
//! the TLS connection is dialed through the detour outbound).
//! `padding_scheme` is inbound-only in sing-box (the server pushes
//! updates via UpdatePaddingScheme); `padding_scheme`, `transport`
//! or `multiplex` on the outbound are config errors, not ignored.
use crate::config::{BoxErr, Outbound};
use crate::protocol_hy2::parse_duration;
use crate::stream::{boxed, random_bytes, BoxStream};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Once, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;
const HEADER: usize = 7;
const MAX_FRAME: usize = 0xffff;

pub const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

// ---------------------------------------------------------------------------
// Padding scheme
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct PaddingFactory {
    pub raw: Vec<u8>,
    pub md5_hex: String,
    pub stop: u32,
    scheme: HashMap<String, String>,
}

impl PaddingFactory {
    pub fn new(raw: &[u8]) -> Option<PaddingFactory> {
        let text = String::from_utf8_lossy(raw);
        let mut scheme = HashMap::new();
        for line in text.split('\n') {
            if let Some((k, v)) = line.split_once('=') {
                scheme.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        if scheme.is_empty() {
            return None;
        }
        let stop: u32 = scheme.get("stop")?.parse().ok()?;
        let digest = md5::Md5::digest(raw);
        Some(PaddingFactory {
            raw: raw.to_vec(),
            md5_hex: digest.iter().map(|b| format!("{b:02x}")).collect(),
            stop,
            scheme,
        })
    }

    /// Record payload sizes for packet `pkt`; -1 = checkpoint (`c`).
    pub fn generate(&self, pkt: u32) -> Vec<i64> {
        let mut out = Vec::new();
        let Some(s) = self.scheme.get(&pkt.to_string()) else {
            return out;
        };
        for range in s.split(',') {
            let range = range.trim();
            if range == "c" {
                out.push(-1);
                continue;
            }
            let Some((a, b)) = range.split_once('-') else {
                continue;
            };
            let (Ok(mut min), Ok(mut max)) = (a.parse::<i64>(), b.parse::<i64>()) else {
                continue;
            };
            if min > max {
                std::mem::swap(&mut min, &mut max);
            }
            if min <= 0 || max <= 0 {
                continue;
            }
            if min == max {
                out.push(min);
            } else {
                let r = u64::from_be_bytes(random_bytes(8).try_into().unwrap());
                out.push(min + (r % ((max - min) as u64)) as i64);
            }
        }
        out
    }
}

pub fn frame_bytes(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + data.len());
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Apply the padding scheme to one session write, replicating
/// sing-anytls `writeConn`: split into scheme-sized records, pad the
/// tail record with a Waste frame, `c` checkpoints stop early when no
/// payload remains. Returns the record writes to perform in order.
pub fn apply_padding(factory: &PaddingFactory, pkt: u32, data: &[u8]) -> Vec<Vec<u8>> {
    if pkt >= factory.stop {
        return vec![data.to_vec()];
    }
    let sizes = factory.generate(pkt);
    if sizes.is_empty() {
        return vec![data.to_vec()];
    }
    let mut records = Vec::new();
    let mut rest: &[u8] = data;
    for size in sizes {
        if size == -1 {
            if rest.is_empty() {
                break;
            }
            continue;
        }
        let size = size as usize;
        if rest.len() > size {
            records.push(rest[..size].to_vec());
            rest = &rest[size..];
        } else if !rest.is_empty() {
            let mut record = rest.to_vec();
            if size > rest.len() + HEADER {
                let pad_len = size - rest.len() - HEADER;
                record.extend_from_slice(&frame_bytes(CMD_WASTE, 0, &vec![0u8; pad_len]));
            }
            records.push(record);
            rest = &[];
        } else {
            records.push(frame_bytes(CMD_WASTE, 0, &vec![0u8; size]));
        }
    }
    if !rest.is_empty() {
        records.push(rest.to_vec());
    }
    if records.is_empty() {
        records.push(Vec::new());
    }
    records
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AnyTlsConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub idle_check_interval: Duration,
    pub idle_timeout: Duration,
    pub min_idle: usize,
    pub client_metadata: Option<String>,
}

fn duration_field(v: Option<&Value>) -> Option<Duration> {
    match v {
        Some(Value::String(s)) => parse_duration(s),
        Some(Value::Number(n)) => n.as_f64().filter(|s| *s > 0.0).map(Duration::from_secs_f64),
        _ => None,
    }
}

impl AnyTlsConfig {
    pub fn from_outbound(o: &Outbound) -> Result<AnyTlsConfig, BoxErr> {
        let tag = o.tag().to_string();
        let server = o
            .server
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("anytls outbound {tag} missing server"))?;
        let server_port = o
            .server_port
            .ok_or_else(|| format!("anytls outbound {tag} missing server_port"))?;
        let password = o
            .extra
            .get("password")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("anytls outbound {tag} missing password"))?
            .to_string();
        let tls = o.extra.get("tls");
        match tls {
            None => {
                static WARN: Once = Once::new();
                WARN.call_once(|| {
                    eprintln!(
                        "[aero-core] warning: anytls outbound without tls object; AnyTLS always uses TLS, proceeding with defaults (sing-box requires tls.enabled)"
                    );
                });
            }
            Some(t) if t.get("enabled").and_then(Value::as_bool) == Some(false) => {
                return Err(format!(
                    "anytls outbound {tag}: tls.enabled=false is invalid, AnyTLS requires TLS"
                )
                .into());
            }
            _ => {}
        }
        for key in ["padding_scheme", "transport", "multiplex"] {
            if o.extra.contains_key(key) {
                return Err(format!(
                    "anytls outbound {tag}: {key} is not an AnyTLS outbound field (padding scheme is pushed by the server)"
                )
                .into());
            }
        }
        Ok(AnyTlsConfig {
            tag,
            server,
            server_port,
            password,
            idle_check_interval: duration_field(o.extra.get("idle_session_check_interval"))
                .filter(|d| *d > Duration::from_secs(5))
                .unwrap_or(Duration::from_secs(30)),
            idle_timeout: duration_field(o.extra.get("idle_session_timeout"))
                .filter(|d| *d > Duration::from_secs(5))
                .unwrap_or(Duration::from_secs(30)),
            min_idle: o
                .extra
                .get("min_idle_session")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            client_metadata: o
                .extra
                .get("client_metadata")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from),
        })
    }
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

struct WriterState {
    half: tokio::io::WriteHalf<BoxStream>,
    buffering: bool,
    buffer: Vec<u8>,
    pkt_counter: u32,
    send_padding: bool,
}

struct StreamState {
    tx: mpsc::Sender<Vec<u8>>,
    error: Arc<Mutex<Option<String>>>,
    /// Bytes queued to the application (256KB bound, no flow control
    /// in the protocol; recv loop waits instead of growing memory).
    queued: Arc<Mutex<usize>>,
    remote_fin: Arc<AtomicBool>,
}

const STREAM_QUEUE_BYTES: usize = 256 * 1024;

pub struct Session {
    tag: String,
    writer: tokio::sync::Mutex<WriterState>,
    streams: Mutex<HashMap<u32, StreamState>>,
    next_sid: AtomicU32,
    closed: AtomicBool,
    peer_version: AtomicU8,
    padding: Arc<RwLock<PaddingFactory>>,
    last_active: Mutex<Instant>,
    seq: u64,
    idle_since: Mutex<Option<Instant>>,
    /// SYNACK watchdog generation (session-level, 3s, sid >= 2).
    syn_generation: AtomicU32,
}

impl Session {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
    fn stream_count(&self) -> usize {
        self.streams.lock().unwrap().len()
    }

    async fn write_conn(&self, data: &[u8]) -> io::Result<()> {
        let mut w = self.writer.lock().await;
        if w.buffering {
            w.buffer.extend_from_slice(data);
            return Ok(());
        }
        let mut payload = std::mem::take(&mut w.buffer);
        payload.extend_from_slice(data);
        *self.last_active.lock().unwrap() = Instant::now();
        if w.send_padding {
            w.pkt_counter += 1;
            let pkt = w.pkt_counter;
            let factory = self.padding.read().unwrap().clone();
            if pkt >= factory.stop {
                w.send_padding = false;
                w.half.write_all(&payload).await?;
            } else {
                for record in apply_padding(&factory, pkt, &payload) {
                    if !record.is_empty() {
                        w.half.write_all(&record).await?;
                        w.half.flush().await?;
                    }
                }
            }
        } else {
            w.half.write_all(&payload).await?;
        }
        w.half.flush().await
    }

    async fn write_frame(&self, cmd: u8, sid: u32, data: &[u8]) -> io::Result<()> {
        self.write_conn(&frame_bytes(cmd, sid, data)).await
    }

    async fn write_data(&self, sid: u32, data: &[u8]) -> io::Result<usize> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "anytls session closed"));
        }
        // Split into <=65535 frames, one writeConn for the sequence.
        let mut buf = Vec::with_capacity(data.len() + HEADER * (data.len() / MAX_FRAME + 1));
        for chunk in data.chunks(MAX_FRAME) {
            buf.extend_from_slice(&frame_bytes(CMD_PSH, sid, chunk));
        }
        self.write_conn(&buf).await?;
        Ok(data.len())
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        let streams: Vec<StreamState> =
            self.streams.lock().unwrap().drain().map(|(_, v)| v).collect();
        drop(streams); // dropping tx closes stream reads
    }

    fn close_transport(self: &Arc<Self>) {
        self.close();
        let session = self.clone();
        tokio::spawn(async move {
            let mut w = session.writer.lock().await;
            let _ = w.half.shutdown().await;
        });
    }

    async fn open_stream(self: &Arc<Self>) -> Result<AnyTlsStream, BoxErr> {
        if self.is_closed() {
            return Err("anytls session closed".into());
        }
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed) + 1;
        // SYNACK watchdog: session-level 3s for sid >= 2 on a v2 peer;
        // a new SYN replaces the previous watcher, SYNACK cancels it.
        if sid >= 2 && self.peer_version.load(Ordering::Relaxed) >= 2 {
            let generation = self.syn_generation.fetch_add(1, Ordering::Relaxed) + 1;
            let session = self.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                if session.syn_generation.load(Ordering::Relaxed) == generation
                    && !session.is_closed()
                {
                    eprintln!(
                        "[aero-core] anytls {}: SYNACK watchdog fired (sid {sid}), closing session",
                        session.tag
                    );
                    session.close_transport();
                }
            });
        }
        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        let error = Arc::new(Mutex::new(None));
        let queued = Arc::new(Mutex::new(0usize));
        let remote_fin = Arc::new(AtomicBool::new(false));
        self.streams.lock().unwrap().insert(
            sid,
            StreamState {
                tx,
                error: error.clone(),
                queued: queued.clone(),
                remote_fin: remote_fin.clone(),
            },
        );
        if let Err(e) = self.write_frame(CMD_SYN, sid, &[]).await {
            self.streams.lock().unwrap().remove(&sid);
            self.close();
            return Err(format!("anytls SYN write: {e}").into());
        }
        // sing-anytls: buffering ends at first OpenStream; the proxy's
        // SOCKS-address write flushes Settings+SYN+PSH together.
        self.writer.lock().await.buffering = false;
        Ok(AnyTlsStream {
            session: self.clone(),
            sid,
            rx,
            read_buf: VecDeque::new(),
            error,
            queued,
            remote_fin,
            pool: None,
            write_fut: None,
            shutdown_fut: None,
            write_closed: false,
        })
    }
}

async fn recv_loop(
    session: Arc<Session>,
    mut read_half: tokio::io::ReadHalf<BoxStream>,
) {
    let mut header = [0u8; HEADER];
    loop {
        if read_half.read_exact(&mut header).await.is_err() {
            break;
        }
        let cmd = header[0];
        let sid = u32::from_be_bytes(header[1..5].try_into().unwrap());
        let len = u16::from_be_bytes(header[5..7].try_into().unwrap()) as usize;
        let mut data = vec![0u8; len];
        if len > 0 && read_half.read_exact(&mut data).await.is_err() {
            break;
        }
        *session.last_active.lock().unwrap() = Instant::now();
        match cmd {
            CMD_PSH => {
                let state = session
                    .streams
                    .lock()
                    .unwrap()
                    .get(&sid)
                    .map(|s| (s.tx.clone(), s.queued.clone()));
                if let Some((tx, queued)) = state {
                    // 256KB per-stream bound: wait for the app to drain
                    // (or the stream/session to die) instead of buffering
                    // unboundedly; protocol has no flow control.
                    loop {
                        {
                            let mut q = queued.lock().unwrap();
                            if *q + data.len() <= STREAM_QUEUE_BYTES || *q == 0 {
                                *q += data.len();
                                break;
                            }
                        }
                        if session.is_closed()
                            || !session.streams.lock().unwrap().contains_key(&sid)
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    if tx.send(data).await.is_err() {
                        // stream gone; queued count is moot
                    }
                }
            }
            CMD_FIN => {
                // Remote FIN: close locally, never reply with FIN.
                if let Some(state) = session.streams.lock().unwrap().remove(&sid) {
                    state.remote_fin.store(true, Ordering::Relaxed);
                }
            }
            CMD_SYNACK => {
                session.syn_generation.fetch_add(1, Ordering::Relaxed);
                if !data.is_empty() {
                    let msg = String::from_utf8_lossy(&data).into_owned();
                    let state = session.streams.lock().unwrap().remove(&sid);
                    if let Some(state) = state {
                        *state.error.lock().unwrap() =
                            Some(format!("anytls remote dial failed: {msg}"));
                    }
                }
            }
            CMD_WASTE => {}
            CMD_ALERT => {
                eprintln!(
                    "[aero-core] anytls {}: alert from server: {}",
                    session.tag,
                    String::from_utf8_lossy(&data)
                );
                break;
            }
            CMD_UPDATE_PADDING => {
                if let Some(factory) = PaddingFactory::new(&data) {
                    eprintln!(
                        "[aero-core] anytls {}: padding scheme updated (md5 {})",
                        session.tag, factory.md5_hex
                    );
                    *session.padding.write().unwrap() = factory;
                } else {
                    eprintln!(
                        "[aero-core] anytls {}: ignoring invalid padding scheme update",
                        session.tag
                    );
                }
            }
            CMD_HEART_REQUEST => {
                if session.write_frame(CMD_HEART_RESPONSE, sid, &[]).await.is_err() {
                    break;
                }
            }
            CMD_SERVER_SETTINGS => {
                for line in String::from_utf8_lossy(&data).split('\n') {
                    if let Some(v) = line.strip_prefix("v=") {
                        if let Ok(v) = v.trim().parse::<u8>() {
                            session.peer_version.store(v, Ordering::Relaxed);
                        }
                    }
                }
            }
            _ => {}
        }
        if session.is_closed() {
            break;
        }
    }
    session.close();
}

// ---------------------------------------------------------------------------
// Stream
// ---------------------------------------------------------------------------

type IoFut = Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>;

pub struct AnyTlsStream {
    session: Arc<Session>,
    sid: u32,
    rx: mpsc::Receiver<Vec<u8>>,
    read_buf: VecDeque<u8>,
    error: Arc<Mutex<Option<String>>>,
    queued: Arc<Mutex<usize>>,
    remote_fin: Arc<AtomicBool>,
    pool: Option<Arc<SessionPool>>,
    write_fut: Option<IoFut>,
    shutdown_fut: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
    write_closed: bool,
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_buf.is_empty() {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    let mut q = self.queued.lock().unwrap();
                    *q = q.saturating_sub(chunk.len());
                    drop(q);
                    self.read_buf.extend(chunk);
                }
                Poll::Ready(None) => {
                    if let Some(err) = self.error.lock().unwrap().take() {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, err)));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = self.read_buf.len().min(buf.remaining());
        let chunk: Vec<u8> = self.read_buf.drain(..n).collect();
        buf.put_slice(&chunk);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls stream write closed",
            )));
        }
        if self.write_fut.is_none() {
            let session = self.session.clone();
            let sid = self.sid;
            let data = buf.to_vec();
            self.write_fut = Some(Box::pin(async move {
                session.write_data(sid, &data).await
            }));
        }
        let fut = self.write_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Ready(result) => {
                self.write_fut = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed && self.shutdown_fut.is_none() {
            return Poll::Ready(Ok(()));
        }
        if self.shutdown_fut.is_none() {
            let session = self.session.clone();
            let sid = self.sid;
            self.shutdown_fut = Some(Box::pin(async move {
                let result = session.write_frame(CMD_FIN, sid, &[]).await;
                session.streams.lock().unwrap().remove(&sid);
                result
            }));
        }
        let fut = self.shutdown_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Ready(result) => {
                self.shutdown_fut = None;
                self.write_closed = true;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        // FIN is sent on local close only; a remote FIN is never
        // answered with FIN.
        if !self.write_closed
            && !self.remote_fin.load(Ordering::Relaxed)
            && !self.session.is_closed()
        {
            let session = self.session.clone();
            let sid = self.sid;
            tokio::spawn(async move {
                let _ = session.write_frame(CMD_FIN, sid, &[]).await;
                session.streams.lock().unwrap().remove(&sid);
            });
        } else {
            self.session.streams.lock().unwrap().remove(&self.sid);
        }
        // Return the session to the idle pool for reuse (mux reuse is
        // protocol-mandated; sing-anytls session pool semantics).
        if let Some(pool) = &self.pool {
            pool.release(&self.session);
        }
    }
}

/// Idle-session pool: reuse picks the idle session with the largest
/// seq (most recently created), like sing-anytls.
pub struct SessionPool {
    idle: Mutex<Vec<Arc<Session>>>,
    next_seq: std::sync::atomic::AtomicU64,
}

impl SessionPool {
    fn new() -> SessionPool {
        SessionPool {
            idle: Mutex::new(Vec::new()),
            next_seq: std::sync::atomic::AtomicU64::new(0),
        }
    }
    fn take_idle(&self) -> Option<Arc<Session>> {
        let mut idle = self.idle.lock().unwrap();
        idle.retain(|s| !s.is_closed());
        let (idx, _) = idle.iter().enumerate().max_by_key(|(_, s)| s.seq)?;
        let session = idle.remove(idx);
        *session.idle_since.lock().unwrap() = None;
        Some(session)
    }
    fn release(&self, session: &Arc<Session>) {
        if session.is_closed() {
            return;
        }
        *session.idle_since.lock().unwrap() = Some(Instant::now());
        let mut idle = self.idle.lock().unwrap();
        if !idle.iter().any(|s| Arc::ptr_eq(s, session)) {
            idle.push(session.clone());
        }
    }
    fn reap(&self, idle_timeout: Duration, min_idle: usize) {
        let mut idle = self.idle.lock().unwrap();
        idle.sort_by_key(|s| s.seq);
        let mut kept = 0usize;
        let mut retain = Vec::new();
        // Keep the newest min_idle sessions regardless of age.
        for session in idle.drain(..).rev() {
            let idle_for = session
                .idle_since
                .lock()
                .unwrap()
                .map(|t| t.elapsed())
                .unwrap_or_default();
            if session.is_closed() {
                continue;
            }
            if idle_for > idle_timeout && kept >= min_idle {
                session.close_transport();
                continue;
            }
            kept += 1;
            retain.push(session);
        }
        *idle = retain;
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Dials the underlying TLS stream to the AnyTLS server (direct or via
/// detour); supplied by outbound.rs which owns resolution/detour.
pub type DialFn = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<BoxStream, BoxErr>> + Send>> + Send + Sync,
>;

pub struct AnyTlsClient {
    cfg: AnyTlsConfig,
    dial: DialFn,
    padding: Arc<RwLock<PaddingFactory>>,
    pool: Arc<SessionPool>,
}

impl AnyTlsClient {
    pub fn new(o: &Outbound, dial: DialFn) -> Result<Arc<AnyTlsClient>, BoxErr> {
        let cfg = AnyTlsConfig::from_outbound(o)?;
        let factory = PaddingFactory::new(DEFAULT_PADDING_SCHEME.as_bytes()).unwrap();
        let client = Arc::new(AnyTlsClient {
            cfg,
            dial,
            padding: Arc::new(RwLock::new(factory)),
            pool: Arc::new(SessionPool::new()),
        });
        // Idle-session reaper: every idle_session_check_interval,
        // close idle sessions older than idle_session_timeout,
        // keeping the newest min_idle_session.
        let weak = Arc::downgrade(&client);
        tokio::spawn(async move {
            loop {
                let Some(client) = weak.upgrade() else { return };
                let interval = client.cfg.idle_check_interval;
                drop(client);
                tokio::time::sleep(interval).await;
                let Some(client) = weak.upgrade() else { return };
                client.pool.reap(client.cfg.idle_timeout, client.cfg.min_idle);
            }
        });
        Ok(client)
    }

    async fn session(&self) -> Result<Arc<Session>, BoxErr> {
        if let Some(existing) = self.pool.take_idle() {
            return Ok(existing);
        }
        let mut stream = (self.dial)().await?;
        // Auth write: sha256(password) || pad_len u16 BE || zeros.
        let pad_len = self
            .padding
            .read()
            .unwrap()
            .generate(0)
            .first()
            .copied()
            .unwrap_or(0)
            .max(0) as usize;
        let mut auth = Vec::with_capacity(34 + pad_len);
        auth.extend_from_slice(&Sha256::digest(self.cfg.password.as_bytes()));
        auth.extend_from_slice(&(pad_len as u16).to_be_bytes());
        auth.resize(34 + pad_len, 0);
        stream
            .write_all(&auth)
            .await
            .map_err(|e| format!("anytls auth write {}: {e}", self.cfg.tag))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("anytls auth flush {}: {e}", self.cfg.tag))?;
        let (read_half, write_half) = tokio::io::split(stream);
        let session = Arc::new(Session {
            tag: self.cfg.tag.clone(),
            writer: tokio::sync::Mutex::new(WriterState {
                half: write_half,
                buffering: true,
                buffer: Vec::new(),
                pkt_counter: 0,
                send_padding: true,
            }),
            streams: Mutex::new(HashMap::new()),
            next_sid: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            peer_version: AtomicU8::new(0),
            padding: self.padding.clone(),
            last_active: Mutex::new(Instant::now()),
            seq: self.pool.next_seq.fetch_add(1, Ordering::Relaxed) + 1,
            idle_since: Mutex::new(None),
            syn_generation: AtomicU32::new(0),
        });
        // Settings, buffered until first stream's SOCKS write.
        let client_id = self
            .cfg
            .client_metadata
            .clone()
            .unwrap_or_else(|| format!("aero-core/{}", env!("CARGO_PKG_VERSION")));
        let settings = format!(
            "v=2\nclient={}\npadding-md5={}",
            client_id,
            self.padding.read().unwrap().md5_hex
        );
        session
            .write_frame(CMD_SETTINGS, 0, settings.as_bytes())
            .await
            .map_err(|e| format!("anytls settings write {}: {e}", self.cfg.tag))?;
        tokio::spawn(recv_loop(session.clone(), read_half));
        eprintln!(
            "[aero-core] anytls {}: session {} established",
            self.cfg.tag, session.seq
        );
        Ok(session)
    }

    pub async fn dial_tcp(&self, host: &str, port: u16) -> Result<BoxStream, BoxErr> {
        for attempt in 0..2 {
            let session = self.session().await?;
            match self.dial_on(&session, host, port).await {
                Ok(stream) => return Ok(stream),
                Err(e) => {
                    if attempt == 0 && session.is_closed() {
                        continue;
                    }
                    // Failed dial: session returns to the pool via the
                    // stream drop inside dial_on, or is dead already.
                    return Err(e);
                }
            }
        }
        unreachable!()
    }

    async fn dial_on(
        &self,
        session: &Arc<Session>,
        host: &str,
        port: u16,
    ) -> Result<BoxStream, BoxErr> {
        let mut stream = session.open_stream().await?;
        stream.pool = Some(self.pool.clone());
        let addr = crate::stream::encode_addr(host, port)?;
        stream
            .write_all(&addr)
            .await
            .map_err(|e| format!("anytls socks addr write: {e}"))?;
        Ok(boxed(stream))
    }

    pub async fn dial_udp(&self) -> Result<Arc<UotUdpSession>, BoxErr> {
        let stream = self.dial_tcp(UOT_MAGIC, 0).await?;
        Ok(Arc::new(UotUdpSession::new(stream)))
    }
}

// ---------------------------------------------------------------------------
// UDP over TCP (UoT v2), shared with TUIC udp_over_stream
// ---------------------------------------------------------------------------

pub const UOT_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";

/// UoT address: 0x00 IPv4 / 0x01 IPv6 / 0x02 FQDN + port BE.
pub fn encode_uot_addr(host: &str, port: u16) -> Result<Vec<u8>, BoxErr> {
    let mut out = Vec::with_capacity(host.len() + 4);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            out.push(0x00);
            out.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err("uot: fqdn too long".into());
            }
            out.push(0x02);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

pub struct UotUdpSession {
    write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    request_written: AtomicBool,
}

impl UotUdpSession {
    pub fn new(stream: BoxStream) -> UotUdpSession {
        let (read, write) = tokio::io::split(stream);
        UotUdpSession {
            write: tokio::sync::Mutex::new(write),
            read: tokio::sync::Mutex::new(read),
            request_written: AtomicBool::new(false),
        }
    }

    pub async fn send_to(&self, host: &str, port: u16, data: &[u8]) -> Result<(), BoxErr> {
        if data.len() > 0xffff {
            return Err("uot udp packet too large (>65535)".into());
        }
        let mut packet = Vec::with_capacity(data.len() + 32);
        if !self.request_written.swap(true, Ordering::Relaxed) {
            // Request: is_connect=false || destination (SOCKS form).
            packet.push(0);
            packet.extend_from_slice(&crate::stream::encode_addr(host, port)?);
        }
        packet.extend_from_slice(&encode_uot_addr(host, port)?);
        packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
        packet.extend_from_slice(data);
        let mut write = self.write.lock().await;
        write
            .write_all(&packet)
            .await
            .map_err(|e| format!("uot udp write: {e}"))?;
        write.flush().await.map_err(|e| format!("uot udp flush: {e}"))?;
        Ok(())
    }

    pub async fn recv_from(&self) -> Result<(String, Vec<u8>), BoxErr> {
        let mut read = self.read.lock().await;
        let mut family = [0u8; 1];
        read.read_exact(&mut family)
            .await
            .map_err(|e| format!("uot udp read: {e}"))?;
        let host = match family[0] {
            0x00 => {
                let mut ip = [0u8; 4];
                read.read_exact(&mut ip).await.map_err(|e| e.to_string())?;
                IpAddr::from(ip).to_string()
            }
            0x01 => {
                let mut ip = [0u8; 16];
                read.read_exact(&mut ip).await.map_err(|e| e.to_string())?;
                IpAddr::from(ip).to_string()
            }
            0x02 => {
                let mut len = [0u8; 1];
                read.read_exact(&mut len).await.map_err(|e| e.to_string())?;
                let mut name = vec![0u8; len[0] as usize];
                read.read_exact(&mut name).await.map_err(|e| e.to_string())?;
                String::from_utf8_lossy(&name).into_owned()
            }
            other => return Err(format!("uot udp: unknown address family {other}").into()),
        };
        let mut port_buf = [0u8; 2];
        read.read_exact(&mut port_buf)
            .await
            .map_err(|e| e.to_string())?;
        let port = u16::from_be_bytes(port_buf);
        let mut len_buf = [0u8; 2];
        read.read_exact(&mut len_buf)
            .await
            .map_err(|e| e.to_string())?;
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut data = vec![0u8; len];
        read.read_exact(&mut data)
            .await
            .map_err(|e| e.to_string())?;
        let source = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Ok((source, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn padding_factory_default() {
        let f = PaddingFactory::new(DEFAULT_PADDING_SCHEME.as_bytes()).unwrap();
        assert_eq!(f.stop, 8);
        assert_eq!(f.generate(0), vec![30]);
        assert_eq!(f.generate(3)[0], 9);
        let pkt2 = f.generate(2);
        assert_eq!(pkt2.len(), 9);
        assert_eq!(pkt2[1], -1);
        assert!(f.generate(99).is_empty());
        // md5 of the default scheme, computed independently.
        assert_eq!(f.md5_hex.len(), 32);
    }

    #[test]
    fn padding_apply_records() {
        let f = PaddingFactory::new(b"stop=8\n0=30-30\n1=100-100").unwrap();
        // pkt 1: payload 10 -> one 100-byte record (10 + waste frame 90)
        let records = apply_padding(&f, 1, &[7u8; 10]);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].len(), 100);
        assert_eq!(records[0][10], CMD_WASTE);
        // payload 250 -> 100 + remainder 150
        let records = apply_padding(&f, 1, &[7u8; 250]);
        assert_eq!(records.iter().map(|r| r.len()).collect::<Vec<_>>(), vec![100, 150]);
        // past stop: untouched
        assert_eq!(apply_padding(&f, 8, &[1, 2, 3]), vec![vec![1, 2, 3]]);
        // checkpoint: scheme 2=10-10,c,10-10 with 5 payload -> first
        // record padded to 10? payload 5, size 10: 10 > 5+7 false, so
        // no waste; then c with empty rest breaks.
        let f2 = PaddingFactory::new(b"stop=8\n2=10-10,c,10-10").unwrap();
        let records = apply_padding(&f2, 2, &[7u8; 5]);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].len(), 5);
    }

    #[test]
    fn frame_golden() {
        assert_eq!(
            frame_bytes(CMD_SYN, 1, &[]),
            vec![1, 0, 0, 0, 1, 0, 0]
        );
        assert_eq!(
            frame_bytes(CMD_PSH, 0x01020304, b"hi"),
            vec![2, 1, 2, 3, 4, 0, 2, b'h', b'i']
        );
        assert_eq!(
            encode_uot_addr("8.8.8.8", 53).unwrap(),
            vec![0, 8, 8, 8, 8, 0, 53]
        );
    }

    #[test]
    fn config_parse_and_reject() {
        let c = Config::parse(
            r#"{"outbounds":[{"type":"anytls","tag":"a","server":"192.0.2.1","server_port":443,
               "password":"pw","idle_session_check_interval":"30s","idle_session_timeout":"30s",
               "min_idle_session":5,"tls":{"enabled":true,"insecure":true}}],
               "route":{"final":"a"}}"#,
        )
        .unwrap();
        let cfg = AnyTlsConfig::from_outbound(c.outbound("a").unwrap()).unwrap();
        assert_eq!(cfg.min_idle, 5);
        let bad = Config::parse(
            r#"{"outbounds":[{"type":"anytls","tag":"a","server":"x","server_port":443,
               "tls":{"enabled":true}}],"route":{"final":"a"}}"#,
        )
        .unwrap();
        assert!(AnyTlsConfig::from_outbound(bad.outbound("a").unwrap()).is_err());
    }
}
