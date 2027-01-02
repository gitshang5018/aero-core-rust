//! aero-tsubasa: an independent Rust client for a subset of the tsubasa
//! wire protocol version 2, implemented from the protocol specification
//! (PROTOCOL.md) published by the tsubasa project. See NOTICE and
//! LICENSE (PolyForm Noncommercial 1.0.0) in this crate's directory.
//!
//! What is implemented (the minimal usable subset):
//! - UDP transport, optional section-7 obfuscation (`obfs = "tls"`)
//! - Section 3 handshake (Argon2id psk, X25519, AES-256-GCM), protocol
//!   version 2, capability bit 21 only
//! - Section 4 data packets, section 5 DATA/FRAG frames carrying IP
//!   packets, declarations/reports/seen, PROBE replies, keepalives
//! - Section 5.5 FEC generations both ways: decoding on receipt, and
//!   sending sources in FECDATA plus repairs when the peer declares
//!   it wants them; NACKs answered with fresh-seed repairs
//! - TCP and UDP forwarding through a userspace TCP stack (smoltcp) over the
//!   IP-packet tunnel: the server is a TUN gateway, so no stream layer
//!   is needed. (The stream layer, capability bit 3, is explicitly not
//!   specified by PROTOCOL.md, so it is not implemented.)
//!
//! What is explicitly rejected instead of silently downgraded:
//! faketcp (section 9 raw TCP headers; faketcp-auto uses the UDP path), the QUIC/TLS look
//! (sections 8/9, `look`/`hello`/`sni`), carried sessions (`via`),
//! and multi-path (`also`/`ports`). A node configured with any of those
//! fails validation with a clear error.

mod client;
mod crypto;
mod fec;
mod wire;

pub use client::{validate, Client, ClientStats, ConnStream, NodeConfig, UdpSession, Validated};

pub type Error = Box<dyn std::error::Error + Send + Sync>;
