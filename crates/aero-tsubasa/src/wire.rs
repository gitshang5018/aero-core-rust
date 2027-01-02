//! Wire formats of PROTOCOL.md sections 3 (handshake), 4 (data packets)
//! and 5 (frames and fields), restricted to what this client speaks:
//! protocol version 2, no capabilities by default (so no post-quantum
//! exchange, no short headers, no repairs-among-packets); the stream
//! layer's capability bit 3 is announced only when the node config
//! opts in. One path (path 0), application data as DATA/FRAG frames
//! carrying IP packets (plus STREAM frames when bit 3 negotiated),
//! and FEC generations decoded on receipt.

use crate::crypto;

pub const PROTOCOL_VERSION: u8 = 2;
/// Capability bit 3: the stream layer (STREAM frames, stripe repair).
/// The only capability this client ever announces, and only when the
/// node config sets `stream = "auto" | "require"`.
pub const CAP_STREAM: u64 = 1 << 3;
/// Handshake datagrams are 128..=280 bytes before obfuscation (section 3).
pub const HANDSHAKE_MIN: usize = 128;
pub const HANDSHAKE_MAX: usize = 280;

// ---------------------------------------------------------------- fields

/// One `type u8 | length u8 | value` field (sections 3.3 and 5.2 share
/// the shape; the type spaces differ).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub kind: u8,
    pub value: Vec<u8>,
}

pub fn encode_fields(fields: &[Field], out: &mut Vec<u8>) {
    for f in fields {
        debug_assert!(f.value.len() <= 255);
        out.push(f.kind);
        out.push(f.value.len() as u8);
        out.extend_from_slice(&f.value);
    }
}

/// Parse fields until a zero type (the padding) or the buffer ends.
/// Unknown types are returned as-is; callers skip what they do not know.
pub fn parse_fields(mut buf: &[u8]) -> Vec<Field> {
    let mut fields = Vec::new();
    while buf.len() >= 2 {
        let kind = buf[0];
        if kind == 0 {
            break;
        }
        let len = buf[1] as usize;
        if buf.len() < 2 + len {
            break;
        }
        fields.push(Field {
            kind,
            value: buf[2..2 + len].to_vec(),
        });
        buf = &buf[2 + len..];
    }
    fields
}

// ------------------------------------------------------------- handshake

/// What the initiator keeps from one handshake attempt.
pub struct HandshakeInit {
    pub datagram: Vec<u8>,
    pub eph_secret: x25519_dalek::StaticSecret,
    pub eph_public: [u8; 32],
}

/// Section 3.1: `0x00 0x00 0x00 0x00 | ephC[32] | nonce[12] | sealed`,
/// sealed under Expand(psk, "tsubasa-handshake-v1|" || ephC) with
/// associated data ephC. Plaintext: timestamp u64 | fields | zero
/// padding, at least 64 bytes; the whole datagram 128..=280 bytes.
/// `capabilities` is the announced capability set (kind 2 field,
/// 8 bytes little-endian). Zero announces nothing and is
/// byte-identical to the pre-stream client.
pub fn build_handshake_init(psk: &[u8; 32], timestamp: u64, capabilities: u64) -> HandshakeInit {
    let secret = x25519_dalek::StaticSecret::from(crypto::random_bytes::<32>());
    let public = x25519_dalek::PublicKey::from(&secret);
    let eph_c = *public.as_bytes();

    let mut fields = Vec::new();
    encode_fields(
        &[
            Field {
                kind: 1, // versions: lowest, highest
                value: vec![PROTOCOL_VERSION, PROTOCOL_VERSION],
            },
            Field {
                // Capabilities. Announcing changes peer behaviour:
                // bit 21 (report `came`) was tried in v0.12.2 and
                // the real line timed out (without it the sender
                // shrinks packets to 1220 bytes, 5.4, which
                // survives the lossy path). So this stays zero
                // unless the node opted into the stream layer, and
                // then carries bit 3 only.
                kind: 2,
                value: capabilities.to_le_bytes().to_vec(),
            },
        ],
        &mut fields,
    );
    let total =
        HANDSHAKE_MIN + crypto::random_below((HANDSHAKE_MAX - HANDSHAKE_MIN + 1) as u32) as usize;
    // 4 zero + 32 ephC + 12 nonce + sealed(plaintext + 16 tag)
    let plaintext_len = total - 4 - 32 - 12 - 16;
    let mut plaintext = Vec::with_capacity(plaintext_len);
    plaintext.extend_from_slice(&timestamp.to_be_bytes());
    plaintext.extend_from_slice(&fields);
    plaintext.resize(plaintext_len, 0);

    let mut info = b"tsubasa-handshake-v1|".to_vec();
    info.extend_from_slice(&eph_c);
    let key = crypto::expand32(psk, &info);
    let nonce = crypto::random_bytes::<12>();
    let sealed = crypto::aead_seal(&key, &nonce, &plaintext, &eph_c);

    let mut datagram = Vec::with_capacity(total);
    datagram.extend_from_slice(&[0, 0, 0, 0]);
    datagram.extend_from_slice(&eph_c);
    datagram.extend_from_slice(&nonce);
    datagram.extend_from_slice(&sealed);
    debug_assert_eq!(datagram.len(), total);
    HandshakeInit {
        datagram,
        eph_secret: secret,
        eph_public: eph_c,
    }
}

/// A parsed handshake response (section 3.2), or a refusal (3.4).
pub enum HandshakeResponse {
    Accepted {
        session_id: u32,
        version: u8,
        capabilities: u64,
        key_c2s: [u8; 32],
        key_s2c: [u8; 32],
    },
    /// Session id zero: no common version; carries the responder's range.
    Refused { lowest: u8, highest: u8 },
}

/// Parse and authenticate a handshake response to `init`.
/// Returns None for anything that does not authenticate (a prober's
/// datagram, a late answer to an earlier attempt, corruption).
pub fn parse_handshake_response(
    psk: &[u8; 32],
    init: &HandshakeInit,
    datagram: &[u8],
) -> Option<HandshakeResponse> {
    if datagram.len() < HANDSHAKE_MIN {
        return None;
    }
    let eph_s: [u8; 32] = datagram[..32].try_into().ok()?;
    let nonce: [u8; 12] = datagram[32..44].try_into().ok()?;
    let mut info = b"tsubasa-handshake-v1|".to_vec();
    info.extend_from_slice(&init.eph_public);
    info.extend_from_slice(&eph_s);
    let key = crypto::expand32(psk, &info);
    let plaintext = crypto::aead_open(&key, &nonce, &datagram[44..], &eph_s)?;
    if plaintext.len() < 8 + 4 {
        return None;
    }
    let session_id = u32::from_be_bytes(plaintext[8..12].try_into().ok()?);
    let fields = parse_fields(&plaintext[12..]);
    let versions = fields.iter().find(|f| f.kind == 1).map(|f| f.value.clone());
    if session_id == 0 {
        let v = versions?;
        if v.len() >= 2 {
            return Some(HandshakeResponse::Refused {
                lowest: v[0],
                highest: v[1],
            });
        }
        return None;
    }
    let version = versions
        .and_then(|v| v.first().copied())
        .unwrap_or(PROTOCOL_VERSION);
    if version != PROTOCOL_VERSION {
        return None;
    }
    let mut capabilities = 0u64;
    if let Some(f) = fields.iter().find(|f| f.kind == 2) {
        for (i, b) in f.value.iter().take(8).enumerate() {
            capabilities |= (*b as u64) << (8 * i);
        }
    }
    // Section 3.5 session keys. Capabilities in use are the
    // intersection (the caller computes it); we announce at most
    // bit 3, so the post-quantum chain never applies.
    let dh = init
        .eph_secret
        .diffie_hellman(&x25519_dalek::PublicKey::from(eph_s));
    let prk = crypto::hkdf_extract(psk, dh.as_bytes());
    let mut transcript = Vec::with_capacity(65);
    transcript.extend_from_slice(&init.eph_public);
    transcript.extend_from_slice(&eph_s);
    transcript.push(version);
    let mut info_c2s = b"tsubasa key c2s v0|".to_vec();
    info_c2s.extend_from_slice(&transcript);
    let mut info_s2c = b"tsubasa key s2c v0|".to_vec();
    info_s2c.extend_from_slice(&transcript);
    Some(HandshakeResponse::Accepted {
        session_id,
        version,
        capabilities,
        key_c2s: crypto::expand32(&prk, &info_c2s),
        key_s2c: crypto::expand32(&prk, &info_s2c),
    })
}

// ----------------------------------------------------------- data packet

/// Section 4: `session id u32 | counter u64 | AEAD(...)`, nonce four
/// zero bytes followed by the counter, associated data the first
/// 12 bytes. Counter: bit 63 key phase, bits 62-56 path, bits 55-0
/// number. This client only ever sends phase 0, path 0.
pub fn seal_data_packet(
    key: &[u8; 32],
    session_id: u32,
    counter: u64,
    plaintext: &[u8],
) -> Vec<u8> {
    let mut header = [0u8; 12];
    header[..4].copy_from_slice(&session_id.to_be_bytes());
    header[4..].copy_from_slice(&counter.to_be_bytes());
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    let sealed = crypto::aead_seal(key, &nonce, plaintext, &header);
    let mut out = Vec::with_capacity(12 + sealed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sealed);
    out
}

pub struct DataPacket {
    pub session_id: u32,
    pub counter: u64,
    pub plaintext: Vec<u8>,
}

/// Open a data packet. The AEAD is checked before the caller touches
/// any replay window (section 4).
pub fn open_data_packet(key: &[u8; 32], datagram: &[u8]) -> Option<DataPacket> {
    if datagram.len() < 12 + 16 {
        return None;
    }
    let session_id = u32::from_be_bytes(datagram[..4].try_into().ok()?);
    let counter = u64::from_be_bytes(datagram[4..12].try_into().ok()?);
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    let plaintext = crypto::aead_open(key, &nonce, &datagram[12..], &datagram[..12])?;
    Some(DataPacket {
        session_id,
        counter,
        plaintext,
    })
}

/// Replay window over packet numbers of one (phase, path): each number
/// accepted once, 8128 wide as in the reference implementation.
pub struct ReplayWindow {
    highest: Option<u64>,
    seen: std::collections::HashSet<u64>,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub const WIDTH: u64 = 8128;
    pub fn new() -> Self {
        ReplayWindow {
            highest: None,
            seen: std::collections::HashSet::new(),
        }
    }
    /// True if `number` is fresh (and records it); false for a replay
    /// or a number older than the window.
    pub fn accept(&mut self, number: u64) -> bool {
        match self.highest {
            None => {
                self.highest = Some(number);
                self.seen.insert(number);
                true
            }
            Some(high) => {
                if number > high {
                    self.highest = Some(number);
                    self.seen.insert(number);
                    let floor = number.saturating_sub(Self::WIDTH);
                    self.seen.retain(|n| *n > floor);
                    true
                } else if high - number >= Self::WIDTH {
                    false
                } else {
                    self.seen.insert(number)
                }
            }
        }
    }
}

// ---------------------------------------------------------------- frames

pub mod frame_type {
    pub const NONE: u8 = 0x00;
    pub const DATA: u8 = 0x01;
    pub const FRAG: u8 = 0x02;
    pub const KEEPALIVE: u8 = 0x03;
    pub const PROBEREQ: u8 = 0x04;
    pub const PROBE: u8 = 0x05;
    pub const FECDATA: u8 = 0x07;
    pub const FECREPAIR: u8 = 0x08;
    pub const NACK: u8 = 0x0D;
    pub const STREAM: u8 = 0x0F;
}

/// A decoded frame. `raw_len` is the frame's exact length inside the
/// plaintext (before zero padding), which FEC symbols are made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    None,
    Data {
        seq: u32,
        data: Vec<u8>,
    },
    Frag {
        message: u16,
        seq: u32,
        offset: u16,
        total: u16,
        data: Vec<u8>,
    },
    Keepalive {
        body: Vec<u8>,
    },
    ProbeReq {
        round: u32,
        sizes: Vec<(u16, u8)>,
    },
    Probe {
        round: u32,
        size: u16,
    },
    FecData {
        generation: u32,
        index: u16,
        inner: Vec<u8>,
    },
    FecRepair {
        generation: u32,
        k: u16,
        e: u16,
        seed: u32,
        coded: Vec<u8>,
    },
    Nack {
        entries: Vec<(u32, u16, u8)>, // generation, have, try
    },
    /// Stream-layer packet (long form): token names the stream
    /// connection, data is one stream packet (see stream_wire).
    Stream {
        token: u32,
        data: Vec<u8>,
    },
    Unknown {
        kind: u8,
    },
}

pub struct DecodedPacket {
    pub frame: Frame,
    /// Bit 6 of the type byte: the sender asks for a report (5.3).
    pub ask_report: bool,
    pub fields: Vec<Field>,
}

fn frame_exact_len(buf: &[u8]) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }
    let kind = buf[0] & 0x3f;
    let len = match kind {
        frame_type::NONE => 1,
        frame_type::DATA => {
            if buf.len() < 7 {
                return None;
            }
            7 + u16::from_be_bytes([buf[1], buf[2]]) as usize
        }
        frame_type::FRAG => {
            if buf.len() < 13 {
                return None;
            }
            13 + u16::from_be_bytes([buf[11], buf[12]]) as usize
        }
        frame_type::KEEPALIVE => {
            // Nothing, zeros, or 2|anew / 1|session. Trailing zeros are
            // padding; a nonzero body is at most 5 bytes.
            let mut end = 1;
            while end < buf.len() && end < 6 && buf[end] != 0 {
                end += 1;
            }
            // Body "2 u8 | anew u8" where anew may be 0: keep 2 bytes.
            if buf.len() > 1 && buf[1] == 2 {
                end = end.max(3.min(buf.len()));
            }
            end
        }
        frame_type::PROBEREQ => {
            if buf.len() < 6 {
                return None;
            }
            6 + 3 * buf[5] as usize
        }
        frame_type::PROBE => 7,
        frame_type::FECDATA => {
            if buf.len() < 7 {
                return None;
            }
            7 + frame_exact_len(&buf[7..])?
        }
        frame_type::FECREPAIR => {
            // type | generation u32 | k u16 | e u16 | seed u32 | coded[e]
            if buf.len() < 13 {
                return None;
            }
            13 + u16::from_be_bytes([buf[7], buf[8]]) as usize
        }
        frame_type::NACK => {
            if buf.len() < 2 {
                return None;
            }
            2 + 7 * buf[1] as usize
        }
        frame_type::STREAM => {
            if buf.len() < 7 {
                return None;
            }
            7 + u16::from_be_bytes([buf[1], buf[2]]) as usize
        }
        _ => return None,
    };
    if len > buf.len() {
        None
    } else {
        Some(len)
    }
}

/// Decode one frame from the front of `buf` (padding may follow).
pub fn decode_frame(buf: &[u8]) -> Option<Frame> {
    let kind = *buf.first()? & 0x3f;
    let exact = frame_exact_len(buf)?;
    let b = &buf[..exact];
    Some(match kind {
        frame_type::NONE => Frame::None,
        frame_type::DATA => Frame::Data {
            seq: u32::from_be_bytes(b[3..7].try_into().ok()?),
            data: b[7..].to_vec(),
        },
        frame_type::FRAG => Frame::Frag {
            message: u16::from_be_bytes([b[1], b[2]]),
            seq: u32::from_be_bytes(b[3..7].try_into().ok()?),
            offset: u16::from_be_bytes([b[7], b[8]]),
            total: u16::from_be_bytes([b[9], b[10]]),
            data: b[13..].to_vec(),
        },
        frame_type::KEEPALIVE => Frame::Keepalive {
            body: b[1..].to_vec(),
        },
        frame_type::PROBEREQ => {
            let mut sizes = Vec::new();
            for i in 0..b[5] as usize {
                let at = 6 + 3 * i;
                sizes.push((u16::from_be_bytes([b[at], b[at + 1]]), b[at + 2]));
            }
            Frame::ProbeReq {
                round: u32::from_be_bytes(b[1..5].try_into().ok()?),
                sizes,
            }
        }
        frame_type::PROBE => Frame::Probe {
            round: u32::from_be_bytes(b[1..5].try_into().ok()?),
            size: u16::from_be_bytes([b[5], b[6]]),
        },
        frame_type::FECDATA => Frame::FecData {
            generation: u32::from_be_bytes(b[1..5].try_into().ok()?),
            index: u16::from_be_bytes([b[5], b[6]]),
            inner: b[7..].to_vec(),
        },
        frame_type::FECREPAIR => Frame::FecRepair {
            generation: u32::from_be_bytes(b[1..5].try_into().ok()?),
            k: u16::from_be_bytes([b[5], b[6]]),
            e: u16::from_be_bytes([b[7], b[8]]),
            seed: u32::from_be_bytes(b[9..13].try_into().ok()?),
            // NOTE: header is generation u32 | k u16 | e u16 | seed u32
            // = 1 + 4 + 2 + 2 + 4 = 13 bytes, coded[e] follows.
            coded: b[13..].to_vec(),
        },
        frame_type::STREAM => Frame::Stream {
            token: u32::from_be_bytes(b[3..7].try_into().ok()?),
            data: b[7..].to_vec(),
        },
        frame_type::NACK => {
            let mut entries = Vec::new();
            for i in 0..b[1] as usize {
                let at = 2 + 7 * i;
                entries.push((
                    u32::from_be_bytes(b[at..at + 4].try_into().ok()?),
                    u16::from_be_bytes([b[at + 4], b[at + 5]]),
                    b[at + 6],
                ));
            }
            Frame::Nack { entries }
        }
        _ => Frame::Unknown { kind },
    })
}

/// Decode a data packet's plaintext: one frame, zero padding, and —
/// when bit 7 of the type byte is set — fields and their u16 length.
pub fn decode_packet_plaintext(plaintext: &[u8]) -> Option<DecodedPacket> {
    let first = *plaintext.first()?;
    let ask_report = first & 0x40 != 0;
    let (frame_region, fields) = if first & 0x80 != 0 {
        if plaintext.len() < 3 {
            return None;
        }
        let fields_len = u16::from_be_bytes([
            plaintext[plaintext.len() - 2],
            plaintext[plaintext.len() - 1],
        ]) as usize;
        if fields_len + 2 > plaintext.len() {
            return None;
        }
        let split = plaintext.len() - 2 - fields_len;
        (
            &plaintext[..split],
            parse_fields(&plaintext[split..plaintext.len() - 2]),
        )
    } else {
        (plaintext, Vec::new())
    };
    let frame = decode_frame(frame_region).unwrap_or(Frame::Unknown { kind: first & 0x3f });
    Some(DecodedPacket {
        frame,
        ask_report,
        fields,
    })
}

/// Build a packet plaintext from frame bytes, optional zero padding to
/// `pad_to` (frame region length), and fields behind it.
pub fn encode_packet_plaintext(frame: &[u8], pad_to: usize, fields: &[Field]) -> Vec<u8> {
    let mut out = frame.to_vec();
    if out.len() < pad_to {
        out.resize(pad_to, 0);
    }
    if !fields.is_empty() {
        out[0] |= 0x80;
        let start = out.len();
        encode_fields(fields, &mut out);
        let fields_len = (out.len() - start) as u16;
        out.extend_from_slice(&fields_len.to_be_bytes());
    }
    out
}

pub fn encode_data_frame(seq: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + data.len());
    out.push(frame_type::DATA);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub fn encode_frag_frame(message: u16, seq: u32, offset: u16, total: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + data.len());
    out.push(frame_type::FRAG);
    out.extend_from_slice(&message.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub fn encode_fec_data_frame(generation: u32, index: u16, inner: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + inner.len());
    out.push(frame_type::FECDATA);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(inner);
    out
}

pub fn encode_fec_repair_frame(
    generation: u32,
    k: u16,
    e: u16,
    seed: u32,
    coded: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + coded.len());
    out.push(frame_type::FECREPAIR);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&k.to_be_bytes());
    out.extend_from_slice(&e.to_be_bytes());
    out.extend_from_slice(&seed.to_be_bytes());
    out.extend_from_slice(coded);
    out
}

/// NACK (5.5): `n u8 | n × (generation u32 | have u16 | try u8)`.
pub fn encode_nack_frame(entries: &[(u32, u16, u8)]) -> Vec<u8> {
    let mut out = vec![frame_type::NACK, entries.len().min(255) as u8];
    for (generation, have, try_count) in entries.iter().take(255) {
        out.extend_from_slice(&generation.to_be_bytes());
        out.extend_from_slice(&have.to_be_bytes());
        out.push(*try_count);
    }
    out
}

pub fn encode_keepalive_frame(ask_report: bool) -> Vec<u8> {
    vec![frame_type::KEEPALIVE | if ask_report { 0x40 } else { 0 }]
}

/// STREAM long form: `0x0F | len u16be | token u32be | data[len]`.
pub fn encode_stream_frame(token: u32, data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() <= u16::MAX as usize);
    let mut out = Vec::with_capacity(7 + data.len());
    out.push(frame_type::STREAM);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(&token.to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub fn encode_probe_frame(round: u32, size: u16) -> Vec<u8> {
    let mut out = vec![frame_type::PROBE];
    out.extend_from_slice(&round.to_be_bytes());
    out.extend_from_slice(&size.to_be_bytes());
    out
}

// ------------------------------------------------------- field tags (5.2)

#[allow(dead_code)] // full tag table from section 5.2, for reference
pub mod field_tag {
    pub const REPORT: u8 = 0x01;
    pub const SEEN: u8 = 0x02;
    pub const REPAIRS: u8 = 0x10;
    pub const SIZES: u8 = 0x11;
    pub const CARRY: u8 = 0x12;
    pub const PORTS: u8 = 0x13;
    pub const ADDRESSES: u8 = 0x14;
    pub const ADDRESSES6: u8 = 0x15;
    pub const REPORTS_WANTED: u8 = 0x17;
}

/// A declaration field value starts with a version u16 (5.2).
pub fn declaration(tag: u8, version: u16, body: &[u8]) -> Field {
    let mut value = version.to_be_bytes().to_vec();
    value.extend_from_slice(body);
    Field { kind: tag, value }
}

/// `seen`: n × (tag u8 | version u16).
pub fn seen_field(entries: &[(u8, u16)]) -> Field {
    let mut value = Vec::with_capacity(entries.len() * 3);
    for (tag, version) in entries {
        value.push(*tag);
        value.extend_from_slice(&version.to_be_bytes());
    }
    Field {
        kind: field_tag::SEEN,
        value,
    }
}

pub fn parse_seen(value: &[u8]) -> Vec<(u8, u16)> {
    value
        .chunks_exact(3)
        .map(|c| (c[0], u16::from_be_bytes([c[1], c[2]])))
        .collect()
}

/// `report` (5.3): path u8 | counter u64 | packets u64 | bytes u64 |
/// received-at u64 | held u32. No `came` numbers: those belong to
/// `came` added by report_field_came when a probe arrived (bit 21).
pub fn report_field(
    path: u8,
    counter: u64,
    packets: u64,
    bytes: u64,
    received_at_us: u64,
    held_us: u32,
) -> Field {
    report_field_came(path, counter, packets, bytes, received_at_us, held_us, None)
}

/// Report with the bit-21 `came` bitmap: which of the last 128
/// packets arrived, lowest bit of the first number = `counter`.
pub fn report_field_came(
    path: u8,
    counter: u64,
    packets: u64,
    bytes: u64,
    received_at_us: u64,
    held_us: u32,
    came: Option<[u64; 2]>,
) -> Field {
    let mut value = Vec::with_capacity(53);
    value.push(path);
    value.extend_from_slice(&counter.to_be_bytes());
    value.extend_from_slice(&packets.to_be_bytes());
    value.extend_from_slice(&bytes.to_be_bytes());
    value.extend_from_slice(&received_at_us.to_be_bytes());
    value.extend_from_slice(&held_us.to_be_bytes());
    if let Some(came) = came {
        value.extend_from_slice(&came[0].to_be_bytes());
        value.extend_from_slice(&came[1].to_be_bytes());
    }
    Field {
        kind: field_tag::REPORT,
        value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_init_shape() {
        let psk = [9u8; 32];
        let init = build_handshake_init(&psk, 1_700_000_000, 0);
        assert!((HANDSHAKE_MIN..=HANDSHAKE_MAX).contains(&init.datagram.len()));
        assert_eq!(&init.datagram[..4], &[0, 0, 0, 0]);
        assert_eq!(&init.datagram[4..36], &init.eph_public);
        // The sealed part opens with the section 3.1 key and shows the
        // timestamp, versions [2,2] and bit-21 capabilities.
        let mut info = b"tsubasa-handshake-v1|".to_vec();
        info.extend_from_slice(&init.eph_public);
        let key = crypto::expand32(&psk, &info);
        let nonce: [u8; 12] = init.datagram[36..48].try_into().unwrap();
        let pt = crypto::aead_open(&key, &nonce, &init.datagram[48..], &init.eph_public).unwrap();
        assert_eq!(
            u64::from_be_bytes(pt[..8].try_into().unwrap()),
            1_700_000_000
        );
        let fields = parse_fields(&pt[8..]);
        assert_eq!(fields[0].kind, 1);
        assert_eq!(fields[0].value, vec![2, 2]);
        assert_eq!(fields[1].kind, 2);
        assert_eq!(fields[1].value, vec![0; 8]); // no capabilities

        // Opting into the stream layer announces bit 3 and nothing
        // else; every other byte of the field layout is unchanged.
        let init = build_handshake_init(&psk, 1_700_000_000, CAP_STREAM);
        let mut info = b"tsubasa-handshake-v1|".to_vec();
        info.extend_from_slice(&init.eph_public);
        let key = crypto::expand32(&psk, &info);
        let nonce: [u8; 12] = init.datagram[36..48].try_into().unwrap();
        let pt = crypto::aead_open(&key, &nonce, &init.datagram[48..], &init.eph_public).unwrap();
        let fields = parse_fields(&pt[8..]);
        assert_eq!(fields[0].value, vec![2, 2]);
        assert_eq!(fields[1].kind, 2);
        assert_eq!(fields[1].value, CAP_STREAM.to_le_bytes().to_vec());
    }

    #[test]
    fn stream_frame_roundtrip() {
        let frame = encode_stream_frame(0x8000_0001, b"stream-packet");
        assert_eq!(frame[0], frame_type::STREAM);
        assert_eq!(
            decode_frame(&frame).unwrap(),
            Frame::Stream {
                token: 0x8000_0001,
                data: b"stream-packet".to_vec()
            }
        );
        // Padding after the frame is ignored (exact length rules).
        let mut padded = frame.clone();
        padded.resize(64, 0);
        assert_eq!(decode_frame(&padded).unwrap(), decode_frame(&frame).unwrap());
    }

    #[test]
    fn data_packet_roundtrip_and_tamper() {
        let key = [3u8; 32];
        let pkt = seal_data_packet(&key, 0xdeadbeef, 41, b"hello frame");
        assert_eq!(pkt.len(), 12 + 11 + 16);
        let opened = open_data_packet(&key, &pkt).unwrap();
        assert_eq!(opened.session_id, 0xdeadbeef);
        assert_eq!(opened.counter, 41);
        assert_eq!(opened.plaintext, b"hello frame");
        let mut bad = pkt.clone();
        bad[20] ^= 1;
        assert!(open_data_packet(&key, &bad).is_none());
        assert!(open_data_packet(&[4u8; 32], &pkt).is_none());
    }

    #[test]
    fn replay_window() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(0));
        assert!(w.accept(2));
        assert!(w.accept(1)); // reorder within window
        assert!(!w.accept(1)); // replay
        assert!(w.accept(9000));
        assert!(!w.accept(0)); // older than window
        assert!(w.accept(9000 - 8127));
        assert!(!w.accept(9000 - 8128));
    }

    #[test]
    fn packet_plaintext_with_fields_and_padding() {
        let frame = encode_data_frame(7, b"ip-packet-bytes");
        let fields = vec![
            seen_field(&[(field_tag::PORTS, 3)]),
            report_field(0, 99, 10, 1234, 555, 42),
        ];
        let pt = encode_packet_plaintext(&frame, 100, &fields);
        assert_eq!(pt[0] & 0x80, 0x80);
        let decoded = decode_packet_plaintext(&pt).unwrap();
        assert_eq!(
            decoded.frame,
            Frame::Data {
                seq: 7,
                data: b"ip-packet-bytes".to_vec()
            }
        );
        assert_eq!(decoded.fields.len(), 2);
        assert_eq!(
            parse_seen(&decoded.fields[0].value),
            vec![(field_tag::PORTS, 3)]
        );
        assert_eq!(decoded.fields[1].value.len(), 37);
        // No fields: plain frame, no bit 7.
        let pt = encode_packet_plaintext(&frame, 0, &[]);
        assert_eq!(pt[0], frame_type::DATA);
        assert!(decode_packet_plaintext(&pt).unwrap().fields.is_empty());
    }

    #[test]
    fn frag_and_keepalive_decode() {
        let f = encode_frag_frame(5, 9, 100, 250, b"chunk");
        assert_eq!(
            decode_frame(&f).unwrap(),
            Frame::Frag {
                message: 5,
                seq: 9,
                offset: 100,
                total: 250,
                data: b"chunk".to_vec()
            }
        );
        // Session-over keepalive: body 2 | anew.
        assert_eq!(
            decode_frame(&[frame_type::KEEPALIVE, 2, 1, 0, 0]).unwrap(),
            Frame::Keepalive { body: vec![2, 1] }
        );
        let decoded = decode_packet_plaintext(&encode_keepalive_frame(true)).unwrap();
        assert!(decoded.ask_report);
    }
}
