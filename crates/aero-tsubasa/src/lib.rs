//! aero-tsubasa: an independent Rust client for a subset of the tsubasa
//! wire protocol version 2, implemented from the protocol specification
//! (PROTOCOL.md) published by the tsubasa project. See NOTICE and
//! LICENSE (PolyForm Noncommercial 1.0.0) in this crate's directory.
//!
//! What is implemented (the minimal usable subset):
//! - UDP transport, optional section-7 obfuscation (`obfs = "tls"`)
//! - Section 3 handshake (Argon2id psk, X25519, AES-256-GCM), protocol
//!   version 2; no capabilities announced by default, capability bit 3
//!   (stream layer) only when the node config opts in (`stream =
//!   "auto" | "require"`, default `"off"` = byte-identical to the
//!   IP-only client)
//! - Section 4 data packets, section 5 DATA/FRAG frames carrying IP
//!   packets, declarations/reports/seen, PROBE replies, keepalives
//! - Section 5.5 FEC generations both ways: decoding on receipt, and
//!   sending sources in FECDATA plus repairs when the peer declares
//!   it wants them; NACKs answered with fresh-seed repairs
//! - TCP and UDP forwarding through a userspace TCP stack (smoltcp) over the
//!   IP-packet tunnel: the server is a TUN gateway.
//! - Optional stream layer (capability bit 3, opt-in per node): TCP
//!   streams multiplexed over STREAM frames with stripe repair and
//!   TALLY reports, the original host name passed to the server for
//!   dialing. `auto` falls back to the IP path when the peer does not
//!   negotiate bit 3 or the stream fails before any application data
//!   was sent; `require` never falls back. UDP always rides IP
//!   packets. Only bit 3 is ever announced (no Cap312/Cap310/
//!   CapDatagram), so the peer sends long-form frames and plain
//!   stripes; the receive side still parses every form.
//!
//! What is explicitly rejected instead of silently downgraded:
//! faketcp (section 9 raw TCP headers; faketcp-auto uses the UDP path), the QUIC/TLS look
//! (sections 8/9, `look`/`hello`/`sni`), carried sessions (`via`),
//! and multi-path (`also`/`ports`). A node configured with any of those
//! fails validation with a clear error.

mod client;
mod crypto;
mod fec;
#[allow(dead_code)]
mod stream_cc;
#[allow(dead_code)]
mod stream_reorder;
#[allow(dead_code)]
mod stream_report;
#[allow(dead_code)]
mod stream_conn;
#[allow(dead_code)]
mod stream_stripe;
#[allow(dead_code)]
mod stream_wire;
mod wire;

pub use client::{
    validate, Client, ClientStats, ConnStream, NodeConfig, StreamMode, UdpSession, Validated,
};

pub type Error = Box<dyn std::error::Error + Send + Sync>;
