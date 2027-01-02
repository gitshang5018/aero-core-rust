//! Stream-layer packet wire codec (stage 1, module A): the two-part
//! packet format and its internal frames, implemented from the port
//! specification in `docs/stream-port-spec-stream.md` (frame formats
//! section), which was derived from the upstream tsubasa v1.314.3
//! `internal/stream` wire format. See the crate LICENSE/NOTICE
//! (PolyForm Noncommercial 1.0.0).
//!
//! A packet is `[0x00 | n uv | report frames][pn uv | below uv | own
//! frames]`, either part optional. Report frames (TALLY/GONE/AGAIN/
//! WAYS/COPY) carry no packet number and belong to no stripe; the own
//! part is what a stripe encodes. Short tail forms LAST/LREPAIR and
//! the brief/whole variants BMEMBER/BREPAIR/WREPAIR are normalized on
//! decode into `Frame::Stream`+`Frame::Member` / `Frame::Repair`.
//! `uv` is Go `encoding/binary` Uvarint (non-minimal forms accepted).
//!
//! This module is not yet wired into `lib.rs`.

use std::fmt;

pub const LAST_NUMBER: u64 = (1 << 62) - 1;
pub const STREAM_FRAME_OVERHEAD: usize = 32;
pub const MEMBER_ROOM: usize = 6;
pub const LAST_TAIL: usize = 3;
pub const LAST_MORE: usize = 6;
pub const STRIPE_MAX: u64 = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Short,
    WrongPart,
    UnknownFrame(u8),
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Short => write!(f, "short input"),
            Self::WrongPart => write!(f, "frame in wrong packet part"),
            Self::UnknownFrame(t) => write!(f, "unknown frame type {t:#04x}"),
            Self::Invalid(s) => write!(f, "invalid input: {s}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldStripe {
    pub first: u64,
    pub whole: bool,
    pub packets: u64,
    pub repairs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    pub largest: u64,
    pub settled: u64,
    pub next: u64,
    pub more: bool,
    pub stripes: Vec<HeldStripe>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Stream {
        id: u64,
        off: u64,
        fin: bool,
        data: Vec<u8>,
    },
    MaxData {
        id: u64,
        max: u64,
    },
    Windows {
        stream: u64,
        conn: u64,
    },
    Reset {
        id: u64,
        code: u8,
    },
    Open {
        id: u64,
        addr: Vec<u8>,
    },
    Ping,
    AckFreq {
        seq: u64,
        every: u64,
        delay_us: u64,
    },
    Datagram {
        id: u64,
        data: Vec<u8>,
    },
    Member {
        index: u64,
        off: u64,
        brief: bool,
    },
    Repair {
        first: u64,
        span: u64,
        k: u64,
        seed: u32,
        coded: Vec<u8>,
        brief: bool,
        uncut: bool,
    },
    Tally(Tally),
    Gone,
    Again {
        thousandths: u64,
    },
    Ways {
        entries: Vec<(u8, u64)>,
    },
    Copy,
}

impl Frame {
    pub fn is_report(&self) -> bool {
        matches!(
            self,
            Self::Tally(_) | Self::Gone | Self::Again { .. } | Self::Ways { .. } | Self::Copy
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub pn: u64,
    pub below: u64,
    pub frames: Vec<Frame>,
}

pub fn put_uv(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub fn uv_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

pub fn repair_seed(gen: u32, r: u32) -> u32 {
    let mut z = ((gen as u64) << 32) | (r as u64);
    z = (z ^ (z >> 33)).wrapping_mul(0xff51afd7ed558ccd);
    z = (z ^ (z >> 33)).wrapping_mul(0xc4ceb9fe1a85ec53);
    z ^= z >> 33;
    z as u32
}

pub fn is_report_type(t: u8) -> bool {
    matches!(t, 0x0D | 0x0F | 0x12 | 0x13 | 0x15)
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let b = *self.data.get(self.pos).ok_or(Error::Short)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Short)?;
        let bytes = self.data.get(self.pos..end).ok_or(Error::Short)?;
        self.pos = end;
        Ok(bytes)
    }

    fn uv(&mut self) -> Result<u64, Error> {
        let mut value = 0u64;
        for i in 0..10 {
            let b = self.byte()?;
            if i == 9 && b > 1 {
                return Err(Error::Short);
            }
            value |= ((b & 0x7f) as u64) << (i * 7);
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Error::Short)
    }

    fn u16be(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24be(&mut self) -> Result<u32, Error> {
        let b = self.take(3)?;
        Ok(((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32)
    }

    fn u32be(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

fn parse_tally(r: &mut Reader<'_>) -> Result<Frame, Error> {
    let largest = r.uv()?;
    let settled_diff = r.uv()?;
    let next_diff = r.uv()?;
    let count_more = r.uv()?;
    let n = count_more >> 1;
    let more = count_more & 1 != 0;
    let limit = largest.wrapping_add(1);
    if settled_diff > limit || next_diff > limit || n > 400 {
        return Err(Error::Short);
    }
    let settled = limit.wrapping_sub(settled_diff);
    let next = limit.wrapping_sub(next_diff);
    let mut stripes = Vec::with_capacity((n as usize).min(r.remaining() / 2));
    let mut previous: Option<u64> = None;
    for _ in 0..n {
        let gap = r.uv()?;
        let first = match previous {
            None => largest.checked_sub(gap).ok_or(Error::Short)?,
            Some(prev) if gap != 0 && gap <= largest.wrapping_sub(prev) => prev + gap,
            Some(_) => return Err(Error::Short),
        };
        if first == 0 {
            return Err(Error::Short);
        }
        let value = r.uv()?;
        let stripe = if value == 0 {
            HeldStripe {
                first,
                whole: true,
                packets: 0,
                repairs: 0,
            }
        } else {
            let packets = value - 1;
            let repairs = r.uv()?;
            if packets > STRIPE_MAX || repairs > 1024 {
                return Err(Error::Short);
            }
            HeldStripe {
                first,
                whole: false,
                packets,
                repairs,
            }
        };
        previous = Some(first);
        stripes.push(stripe);
    }
    Ok(Frame::Tally(Tally {
        largest,
        settled,
        next,
        more,
        stripes,
    }))
}

fn parse_frame(
    r: &mut Reader<'_>,
    pn: u64,
    report: bool,
    out: &mut Vec<Frame>,
) -> Result<(), Error> {
    let raw = r.byte()?;
    if is_report_type(raw) != report {
        return Err(Error::WrongPart);
    }
    let frame = match raw {
        0x01 => {
            let flags = r.byte()?;
            let id = r.uv()?;
            let off = r.uv()?;
            let len = usize::try_from(r.uv()?).map_err(|_| Error::Short)?;
            Frame::Stream {
                id,
                off,
                fin: flags & 1 != 0,
                data: r.take(len)?.to_vec(),
            }
        }
        0x03 => Frame::MaxData {
            id: r.uv()?,
            max: r.uv()?,
        },
        0x04 => {
            let id = r.uv()?;
            Frame::Reset {
                id,
                code: r.byte()?,
            }
        }
        0x05 => {
            let id = r.uv()?;
            let len = r.byte()? as usize;
            Frame::Open {
                id,
                addr: r.take(len)?.to_vec(),
            }
        }
        0x06 => Frame::Ping,
        0x07 | 0x11 | 0x14 => {
            let first = r.uv()?;
            let span = r.uv()?;
            let k_field = r.uv()?;
            let seed = r.u32be()?;
            let len = r.uv()?.min(65536) as usize;
            let coded = r.take(len)?.to_vec();
            let brief = raw == 0x11;
            Frame::Repair {
                first: if first >= pn { 0 } else { first },
                span,
                k: if brief { k_field >> 1 } else { k_field },
                seed,
                coded,
                brief,
                uncut: raw == 0x14 || (brief && k_field & 1 != 0),
            }
        }
        0x09 => Frame::AckFreq {
            seq: r.uv()?,
            every: r.uv()?,
            delay_us: r.uv()?,
        },
        0x0A => {
            let id = r.uv()?;
            let len = usize::try_from(r.uv()?).map_err(|_| Error::Short)?;
            Frame::Datagram {
                id,
                data: r.take(len)?.to_vec(),
            }
        }
        0x0B | 0x10 => Frame::Member {
            index: r.uv()?,
            off: r.uv()?,
            brief: raw == 0x10,
        },
        0x0D => parse_tally(r)?,
        0x0E => Frame::Windows {
            stream: r.uv()?,
            conn: r.uv()?,
        },
        0x0F => Frame::Gone,
        0x12 => Frame::Again {
            thousandths: r.uv()?,
        },
        0x13 => {
            let n = usize::try_from(r.uv()?).map_err(|_| Error::Short)?;
            let mut entries = Vec::with_capacity(n.min(r.remaining() / 2));
            for _ in 0..n {
                entries.push((r.byte()?, r.uv()?));
            }
            Frame::Ways { entries }
        }
        0x15 => Frame::Copy,
        0x18..=0x1B => {
            let id = r.uv()?;
            let off = r.uv()?;
            if r.remaining() < LAST_TAIL {
                return Err(Error::Short);
            }
            let data = r.take(r.remaining() - LAST_TAIL)?.to_vec();
            let index = r.byte()? as u64;
            let member_off = r.u16be()? as u64;
            out.push(Frame::Stream {
                id,
                off,
                fin: raw & 1 != 0,
                data,
            });
            Frame::Member {
                index,
                off: member_off,
                brief: raw & 2 != 0,
            }
        }
        0x1C..=0x1F => {
            if r.remaining() < 8 {
                return Err(Error::Short);
            }
            let back = r.u24be()? as u64;
            let span = r.u16be()? as u64;
            let k = r.byte()? as u64 + 1;
            let repair_r = r.u16be()? as u32;
            let coded = r.take(r.remaining())?.to_vec();
            Frame::Repair {
                first: pn - back.min(pn),
                span,
                k,
                seed: repair_seed(0, repair_r),
                coded,
                brief: raw & 2 != 0,
                uncut: raw & 1 != 0,
            }
        }
        _ => return Err(Error::UnknownFrame(raw)),
    };
    out.push(frame);
    Ok(())
}

pub fn parse_packet(p: &[u8]) -> Result<Packet, Error> {
    if p.is_empty() {
        return Err(Error::Short);
    }
    let mut r = Reader::new(p);
    let mut frames = Vec::new();
    if p[0] == 0 {
        r.byte()?;
        let report_len = usize::try_from(r.uv()?).map_err(|_| Error::Short)?;
        let report_bytes = r.take(report_len)?;
        let mut rr = Reader::new(report_bytes);
        while rr.remaining() != 0 {
            parse_frame(&mut rr, 0, true, &mut frames)?;
        }
        if r.remaining() == 0 {
            return Ok(Packet {
                pn: 0,
                below: 0,
                frames,
            });
        }
    }
    let pn = r.uv()?;
    if pn == 0 || pn > LAST_NUMBER {
        return Err(Error::Short);
    }
    let below = r.uv()?;
    while r.remaining() != 0 {
        parse_frame(&mut r, pn, false, &mut frames)?;
    }
    Ok(Packet { pn, below, frames })
}

pub fn encode_frame(f: &Frame, out: &mut Vec<u8>) -> Result<(), Error> {
    match f {
        Frame::Stream { id, off, fin, data } => {
            out.push(0x01);
            out.push(*fin as u8);
            put_uv(out, *id);
            put_uv(out, *off);
            put_uv(out, data.len() as u64);
            out.extend_from_slice(data);
        }
        Frame::MaxData { id, max } => {
            out.push(0x03);
            put_uv(out, *id);
            put_uv(out, *max);
        }
        Frame::Windows { stream, conn } => {
            out.push(0x0E);
            put_uv(out, *stream);
            put_uv(out, *conn);
        }
        Frame::Reset { id, code } => {
            out.push(0x04);
            put_uv(out, *id);
            out.push(*code);
        }
        Frame::Open { id, addr } => {
            if addr.len() > u8::MAX as usize {
                return Err(Error::Invalid("open addr too long"));
            }
            out.push(0x05);
            put_uv(out, *id);
            out.push(addr.len() as u8);
            out.extend_from_slice(addr);
        }
        Frame::Ping => out.push(0x06),
        Frame::AckFreq {
            seq,
            every,
            delay_us,
        } => {
            out.push(0x09);
            put_uv(out, *seq);
            put_uv(out, *every);
            put_uv(out, *delay_us);
        }
        Frame::Datagram { id, data } => {
            out.push(0x0A);
            put_uv(out, *id);
            put_uv(out, data.len() as u64);
            out.extend_from_slice(data);
        }
        Frame::Member { index, off, brief } => {
            out.push(if *brief { 0x10 } else { 0x0B });
            put_uv(out, *index);
            put_uv(out, *off);
        }
        Frame::Repair {
            first,
            span,
            k,
            seed,
            coded,
            brief,
            uncut,
        } => {
            out.push(if *brief {
                0x11
            } else if *uncut {
                0x14
            } else {
                0x07
            });
            put_uv(out, *first);
            put_uv(out, *span);
            put_uv(
                out,
                if *brief {
                    k.wrapping_mul(2).wrapping_add(*uncut as u64)
                } else {
                    *k
                },
            );
            out.extend_from_slice(&seed.to_be_bytes());
            put_uv(out, coded.len() as u64);
            out.extend_from_slice(coded);
        }
        Frame::Tally(tally) => {
            if tally.stripes.len() > 400 {
                return Err(Error::Invalid("too many tally stripes"));
            }
            let end = tally.largest.wrapping_add(1);
            if tally.largest < u64::MAX && (tally.settled > end || tally.next > end) {
                return Err(Error::Invalid("tally bound exceeds largest"));
            }
            let mut prev_first = 0;
            for (i, stripe) in tally.stripes.iter().enumerate() {
                if stripe.first == 0
                    || stripe.first > tally.largest
                    || (i != 0 && stripe.first <= prev_first)
                {
                    return Err(Error::Invalid("invalid tally stripe"));
                }
                if !stripe.whole && (stripe.packets > 256 || stripe.repairs > 1024) {
                    return Err(Error::Invalid("tally stripe count exceeds limit"));
                }
                prev_first = stripe.first;
            }

            out.push(0x0D);
            put_uv(out, tally.largest);
            put_uv(out, end.wrapping_sub(tally.settled));
            put_uv(out, end.wrapping_sub(tally.next));
            put_uv(
                out,
                (tally.stripes.len() as u64)
                    .wrapping_mul(2)
                    .wrapping_add(tally.more as u64),
            );
            prev_first = tally.largest;
            for (i, stripe) in tally.stripes.iter().enumerate() {
                put_uv(
                    out,
                    if i == 0 {
                        prev_first.wrapping_sub(stripe.first)
                    } else {
                        stripe.first.wrapping_sub(prev_first)
                    },
                );
                if stripe.whole {
                    out.push(0);
                } else {
                    put_uv(out, stripe.packets.wrapping_add(1));
                    put_uv(out, stripe.repairs);
                }
                prev_first = stripe.first;
            }
        }
        Frame::Gone => out.push(0x0F),
        Frame::Again { thousandths } => {
            out.push(0x12);
            put_uv(out, *thousandths);
        }
        Frame::Ways { entries } => {
            out.push(0x13);
            put_uv(out, entries.len() as u64);
            for (path, back) in entries {
                out.push(*path);
                put_uv(out, *back);
            }
        }
        Frame::Copy => out.push(0x15),
    }
    Ok(())
}

pub fn encode_packet(
    report: &[Frame],
    own: Option<(u64, u64, &[Frame])>,
) -> Result<Vec<u8>, Error> {
    if report.iter().any(|f| !f.is_report())
        || own
            .as_ref()
            .is_some_and(|(_, _, frames)| frames.iter().any(Frame::is_report))
    {
        return Err(Error::WrongPart);
    }

    if let Some((pn, _, _)) = own {
        if pn == 0 || pn > LAST_NUMBER {
            return Err(Error::Invalid("invalid packet number"));
        }
    }
    if report.is_empty() && own.is_none() {
        return Err(Error::Invalid("empty packet"));
    }

    let mut out = Vec::new();
    if !report.is_empty() {
        let mut encoded = Vec::new();
        for frame in report {
            encode_frame(frame, &mut encoded)?;
        }
        append_report_part(&mut out, &encoded);
    }
    if let Some((pn, below, frames)) = own {
        put_uv(&mut out, pn);
        put_uv(&mut out, below);
        for frame in frames {
            encode_frame(frame, &mut out)?;
        }
    }
    Ok(out)
}

pub fn append_report_part(out: &mut Vec<u8>, reports: &[u8]) {
    if reports.is_empty() {
        return;
    }
    out.push(0);
    put_uv(out, reports.len() as u64);
    out.extend_from_slice(reports);
}

pub fn append_last(
    out: &mut Vec<u8>,
    id: u64,
    off: u64,
    fin: bool,
    brief: bool,
    data: &[u8],
    index: u64,
    member_off: u64,
) -> Result<(), Error> {
    if index > 255 || member_off > 65535 {
        return Err(Error::Invalid("last field out of range"));
    }
    out.push(0x18 | (fin as u8) | ((brief as u8) << 1));
    put_uv(out, id);
    put_uv(out, off);
    out.extend_from_slice(data);
    out.push(index as u8);
    out.push((member_off >> 8) as u8);
    out.push(member_off as u8);
    Ok(())
}

pub fn append_last_repair(
    out: &mut Vec<u8>,
    back: u64,
    span: u64,
    k: u64,
    brief: bool,
    uncut: bool,
    r: u64,
    coded: &[u8],
) -> Result<(), Error> {
    if back >= (1 << 24) || span > 65535 || k == 0 || k > 256 || r > 65535 {
        return Err(Error::Invalid("last repair field out of range"));
    }
    out.push(0x1C | (uncut as u8) | ((brief as u8) << 1));
    out.push((back >> 16) as u8);
    out.push((back >> 8) as u8);
    out.push(back as u8);
    out.push((span >> 8) as u8);
    out.push(span as u8);
    out.push((k - 1) as u8);
    out.push((r >> 8) as u8);
    out.push(r as u8);
    out.extend_from_slice(coded);
    Ok(())
}

pub fn append_repair_r(
    out: &mut Vec<u8>,
    first: u64,
    span: u64,
    k: u64,
    brief: bool,
    uncut: bool,
    r: u32,
    coded: &[u8],
) {
    out.push(if brief {
        0x11
    } else if uncut {
        0x14
    } else {
        0x07
    });
    put_uv(out, first);
    put_uv(out, span);
    put_uv(
        out,
        if brief {
            k.wrapping_mul(2).wrapping_add(uncut as u64)
        } else {
            k
        },
    );
    out.extend_from_slice(&repair_seed(0, r).to_be_bytes());
    put_uv(out, coded.len() as u64);
    out.extend_from_slice(coded);
}

fn enc_read_uv(p: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *p.get(i)?;
        if i == 9 && byte > 1 {
            return None;
        }
        value |= ((byte & 0x7f) as u64) << (i * 7);
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

pub fn own_part(p: &[u8]) -> &[u8] {
    if p.first() != Some(&0) {
        return p;
    }
    let Some((len, used)) = enc_read_uv(p.get(1..).unwrap_or(&[])) else {
        return &p[p.len()..];
    };
    let start = 1usize.saturating_add(used);
    let Ok(len) = usize::try_from(len) else {
        return &p[p.len()..];
    };
    let Some(end) = start.checked_add(len) else {
        return &p[p.len()..];
    };
    if end > p.len() {
        return &p[p.len()..];
    }
    &p[end..]
}

pub fn idle(p: &[u8]) -> bool {
    let own = own_part(p);
    let Some((_, first_len)) = enc_read_uv(own) else {
        return true;
    };
    let Some((_, second_len)) = enc_read_uv(own.get(first_len..).unwrap_or(&[])) else {
        return true;
    };
    let rest = own
        .get(first_len.saturating_add(second_len)..)
        .unwrap_or(&[]);
    rest == [0x06]
}

pub fn ack_eliciting(p: &[u8]) -> bool {
    !own_part(p).is_empty()
}

pub fn member_of(pn: u64, frames: &[Frame]) -> Option<(u64, u64, bool)> {
    frames.iter().find_map(|frame| match frame {
        Frame::Member { index, off, brief } if *off < pn && *index < 256 => {
            Some((pn - *off, *index, *brief))
        }
        _ => None,
    })
}

pub fn stream_head(id: u64, off: u64, n: usize) -> usize {
    2 + uv_len(id) + uv_len(off) + uv_len(n as u64)
}

pub fn repair_head(first: u64, shorts: bool) -> usize {
    if shorts {
        11
    } else {
        1 + uv_len(first) + 2 + 2 + 4 + 2 + 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hx(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        bytes
            .chunks_exact(2)
            .map(|pair| {
                let digit = |b: u8| match b {
                    b'0'..=b'9' => b - b'0',
                    b'a'..=b'f' => b - b'a' + 10,
                    b'A'..=b'F' => b - b'A' + 10,
                    _ => panic!("invalid hex digit"),
                };
                digit(pair[0]) * 16 + digit(pair[1])
            })
            .collect()
    }

    fn head(pn: u64, below: u64) -> Vec<u8> {
        let mut out = Vec::new();
        put_uv(&mut out, pn);
        put_uv(&mut out, below);
        out
    }

    fn golden_packet() -> Vec<u8> {
        hx("000f0db0090b650788023d034000400101b5080c05030f6578616d706c652e636f6d3a343433010003000e474554202f20485454502f312e3101010580808080802000030080808080040407020607e807ac028002d54c55750c636f6465642073796d626f6c0bff010c")
    }

    #[test]
    fn golden_packet_round_trip() {
        let pkt = golden_packet();
        let parsed = parse_packet(&pkt).unwrap();
        let frames = vec![
            Frame::Tally(Tally {
                largest: 1200,
                settled: 1190,
                next: 1100,
                more: true,
                stripes: vec![
                    HeldStripe {
                        first: 936,
                        whole: false,
                        packets: 60,
                        repairs: 3,
                    },
                    HeldStripe {
                        first: 1000,
                        whole: true,
                        packets: 0,
                        repairs: 0,
                    },
                    HeldStripe {
                        first: 1064,
                        whole: false,
                        packets: 0,
                        repairs: 1,
                    },
                ],
            }),
            Frame::Open {
                id: 3,
                addr: b"example.com:443".to_vec(),
            },
            Frame::Stream {
                id: 3,
                off: 0,
                fin: false,
                data: b"GET / HTTP/1.1".to_vec(),
            },
            Frame::Stream {
                id: 5,
                off: 1 << 40,
                fin: true,
                data: vec![],
            },
            Frame::MaxData {
                id: 0,
                max: 1 << 30,
            },
            Frame::Reset { id: 7, code: 2 },
            Frame::Ping,
            Frame::Repair {
                first: 1000,
                span: 300,
                k: 256,
                seed: 0xd54c5575,
                coded: b"coded symbol".to_vec(),
                brief: false,
                uncut: false,
            },
            Frame::Member {
                index: 255,
                off: 12,
                brief: false,
            },
        ];
        assert_eq!(parsed.pn, 1077);
        assert_eq!(parsed.below, 12);
        assert_eq!(parsed.frames, frames);
        assert_eq!(
            member_of(parsed.pn, &parsed.frames),
            Some((1065, 255, false))
        );
        assert_eq!(own_part(&pkt), &pkt[17..]);
        assert_eq!(
            encode_packet(&frames[..1], Some((1077, 12, &frames[1..]))).unwrap(),
            pkt
        );
    }

    #[test]
    fn empty_and_report_only() {
        let p = parse_packet(&[0, 0]).unwrap();
        assert_eq!(p.pn, 0);
        assert!(p.frames.is_empty());

        let p = parse_packet(&[1, 0]).unwrap();
        assert_eq!(p.pn, 1);
        assert_eq!(p.below, 0);

        assert_eq!(parse_packet(&[]), Err(Error::Short));
        assert_eq!(parse_packet(&[0]), Err(Error::Short));

        let pkt = golden_packet();
        let p = parse_packet(&pkt[..17]).unwrap();
        assert_eq!(p.pn, 0);
        assert_eq!(p.frames.len(), 1);
        assert!(own_part(&pkt[..17]).is_empty());
        assert!(idle(&pkt[..17]));
        assert!(!ack_eliciting(&pkt[..17]));
    }

    #[test]
    fn wrong_part_and_unknown_frames() {
        let mut own = vec![1, 0];
        encode_frame(
            &Frame::Tally(Tally {
                largest: 1,
                settled: 1,
                next: 1,
                more: false,
                stripes: vec![],
            }),
            &mut own,
        )
        .unwrap();
        assert_eq!(parse_packet(&own), Err(Error::WrongPart));

        let mut report = Vec::new();
        append_report_part(&mut report, &[0x06]);
        assert_eq!(parse_packet(&report), Err(Error::WrongPart));

        assert_eq!(parse_packet(&[0, 0, 0, 0]), Err(Error::Short));
        assert_eq!(parse_packet(&[1, 0, 0x0c]), Err(Error::UnknownFrame(0x0c)));
        assert_eq!(parse_packet(&[1, 0, 0x02]), Err(Error::UnknownFrame(0x02)));

        let mut too_large = Vec::new();
        put_uv(&mut too_large, LAST_NUMBER + 1);
        put_uv(&mut too_large, 0);
        assert!(parse_packet(&too_large).is_err());
    }

    #[test]
    fn short_forms_match_long_forms() {
        for flags in 0..4 {
            let fin = flags & 1 != 0;
            let brief = flags & 2 != 0;
            let mut long = head(70_000, 900);
            encode_frame(
                &Frame::Stream {
                    id: 5,
                    off: 1 << 40,
                    fin,
                    data: b"some data".to_vec(),
                },
                &mut long,
            )
            .unwrap();
            encode_frame(
                &Frame::Member {
                    index: 255,
                    off: 1023,
                    brief,
                },
                &mut long,
            )
            .unwrap();

            let mut short = head(70_000, 900);
            append_last(&mut short, 5, 1 << 40, fin, brief, b"some data", 255, 1023).unwrap();
            assert_eq!(
                parse_packet(&short).unwrap().frames,
                parse_packet(&long).unwrap().frames
            );
            assert!(short.len() < long.len());

            let mut long_repair = head(70_000, 900);
            append_repair_r(
                &mut long_repair,
                70_000 - 1500,
                1023,
                256,
                brief,
                fin,
                517,
                b"a symbol",
            );
            let mut short_repair = head(70_000, 900);
            append_last_repair(
                &mut short_repair,
                1500,
                1023,
                256,
                brief,
                fin,
                517,
                b"a symbol",
            )
            .unwrap();
            assert_eq!(
                parse_packet(&short_repair).unwrap().frames,
                parse_packet(&long_repair).unwrap().frames
            );
        }

        let mut last = head(70_000, 900);
        last.extend(hx("1b05808080808020736f6d652064617461ff03ff"));
        assert_eq!(
            parse_packet(&last).unwrap().frames,
            vec![
                Frame::Stream {
                    id: 5,
                    off: 1 << 40,
                    fin: true,
                    data: b"some data".to_vec(),
                },
                Frame::Member {
                    index: 255,
                    off: 1023,
                    brief: true,
                },
            ]
        );

        let mut lrepair = head(70_000, 900);
        lrepair.extend(hx("1f0005dc03ffff0205612073796d626f6c"));
        assert_eq!(
            parse_packet(&lrepair).unwrap().frames,
            vec![Frame::Repair {
                first: 68_500,
                span: 1023,
                k: 256,
                seed: 0xc7fefd3e,
                coded: b"a symbol".to_vec(),
                brief: true,
                uncut: true,
            }]
        );

        let mut back_past_packet = head(9, 0);
        append_last_repair(&mut back_past_packet, 10, 5, 4, false, false, 0, b"x").unwrap();
        match &parse_packet(&back_past_packet).unwrap().frames[0] {
            Frame::Repair { first, .. } => assert_eq!(*first, 0),
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn report_and_misc_golden() {
        let mut report = Vec::new();
        append_report_part(&mut report, &hx("130201050300"));
        assert_eq!(
            parse_packet(&report).unwrap().frames,
            vec![Frame::Ways {
                entries: vec![(1, 5), (3, 0)]
            }]
        );

        let mut again = Vec::new();
        append_report_part(&mut again, &hx("12fa01"));
        assert_eq!(
            parse_packet(&again).unwrap().frames,
            vec![Frame::Again { thousandths: 250 }]
        );

        let mut ack = head(1, 0);
        ack.extend(hx("0903088827"));
        assert_eq!(
            parse_packet(&ack).unwrap().frames,
            vec![Frame::AckFreq {
                seq: 3,
                every: 8,
                delay_us: 5000
            }]
        );

        let mut windows = head(1, 0);
        windows.extend(hx("0e8080800480808010"));
        assert_eq!(
            parse_packet(&windows).unwrap().frames,
            vec![Frame::Windows {
                stream: 8 << 20,
                conn: 32 << 20
            }]
        );

        let mut repair = head(100, 0);
        repair.extend(hx("110a0509e468d1dd027879"));
        assert_eq!(
            parse_packet(&repair).unwrap().frames,
            vec![Frame::Repair {
                first: 10,
                span: 5,
                k: 4,
                seed: 0xe468d1dd,
                coded: b"xy".to_vec(),
                brief: true,
                uncut: true,
            }]
        );

        let report_frames = vec![
            Frame::Gone,
            Frame::Copy,
            Frame::Copy,
            Frame::Again { thousandths: 1000 },
            Frame::Ways {
                entries: vec![(0, 1), (255, 999)],
            },
        ];
        let own_frames = vec![
            Frame::Datagram {
                id: 3,
                data: b"hello".to_vec(),
            },
            Frame::Member {
                index: 0,
                off: 41,
                brief: true,
            },
            Frame::Repair {
                first: 1,
                span: 40,
                k: 2,
                seed: 123,
                coded: vec![9; 10],
                brief: false,
                uncut: true,
            },
        ];
        let encoded = encode_packet(&report_frames, Some((42, 41, &own_frames))).unwrap();
        let parsed = parse_packet(&encoded).unwrap();
        assert_eq!(parsed.pn, 42);
        assert_eq!(parsed.below, 41);
        assert_eq!(parsed.frames, [report_frames, own_frames].concat());
    }

    #[test]
    fn varint_edges() {
        assert_eq!(parse_packet(&[0x81, 0x00, 0x00]).unwrap().pn, 1);

        let mut overflow = vec![0xff; 9];
        overflow.push(0x7f);
        overflow.push(0);
        assert!(parse_packet(&overflow).is_err());
        assert!(parse_packet(&[0x80]).is_err());

        for (value, expected) in [(0, 1), (127, 1), (128, 2), (300, 2), (u64::MAX, 10)] {
            assert_eq!(uv_len(value), expected);
            let mut encoded = Vec::new();
            put_uv(&mut encoded, value);
            assert_eq!(encoded.len(), expected);
        }

        let mut encoded = Vec::new();
        put_uv(&mut encoded, 300);
        assert_eq!(encoded, vec![0xac, 0x02]);
    }

    #[test]
    fn repair_clamp_and_normalize() {
        let mut normalized = head(50, 0);
        append_repair_r(&mut normalized, 50, 1, 1, false, false, 0, b"xy");
        match &parse_packet(&normalized).unwrap().frames[0] {
            Frame::Repair { first, .. } => assert_eq!(*first, 0),
            other => panic!("unexpected frame: {other:?}"),
        }

        let mut clamped = head(50, 0);
        clamped.push(0x07);
        put_uv(&mut clamped, 1);
        put_uv(&mut clamped, 1);
        put_uv(&mut clamped, 1);
        clamped.extend(0u32.to_be_bytes());
        put_uv(&mut clamped, 70_000);
        clamped.extend(vec![7u8; 65_536]);
        clamped.push(0x06);
        let frames = parse_packet(&clamped).unwrap().frames;
        assert_eq!(frames.len(), 2);
        match &frames[0] {
            Frame::Repair { coded, .. } => assert_eq!(coded.len(), 65_536),
            other => panic!("unexpected frame: {other:?}"),
        }
        assert_eq!(frames[1], Frame::Ping);

        let mut short_coded = head(50, 0);
        short_coded.push(0x07);
        put_uv(&mut short_coded, 1);
        put_uv(&mut short_coded, 1);
        put_uv(&mut short_coded, 1);
        short_coded.extend(0u32.to_be_bytes());
        put_uv(&mut short_coded, 70_000);
        short_coded.extend([7; 3]);
        assert_eq!(parse_packet(&short_coded), Err(Error::Short));
    }

    #[test]
    fn tally_validation() {
        let tally = Frame::Tally(Tally {
            largest: 9,
            settled: 8,
            next: 3,
            more: false,
            stripes: vec![
                HeldStripe {
                    first: 1,
                    whole: false,
                    packets: 2,
                    repairs: 0,
                },
                HeldStripe {
                    first: 5,
                    whole: true,
                    packets: 0,
                    repairs: 0,
                },
            ],
        });
        let encoded = encode_packet(&[tally.clone()], None).unwrap();
        assert_eq!(parse_packet(&encoded).unwrap().frames, vec![tally]);

        // settled_diff > largest+1; packets=257; n=401; first=0.
        let invalids: [&[u64]; 4] = [
            &[9, 11, 0, 0],
            &[9, 1, 1, 2, 8, 258, 0],
            &[9, 1, 1, 802],
            &[9, 1, 1, 2, 9, 0],
        ];
        for fields in invalids {
            let mut body = vec![0x0d];
            for v in fields {
                put_uv(&mut body, *v);
            }
            let mut packet = Vec::new();
            append_report_part(&mut packet, &body);
            assert!(parse_packet(&packet).is_err(), "{fields:?}");
        }
    }

    #[test]
    fn truncations_never_panic_or_complete_all_frames() {
        let pkt = golden_packet();
        for n in 0..pkt.len() {
            if let Ok(parsed) = parse_packet(&pkt[..n]) {
                assert!(parsed.frames.len() < 9);
            }
        }
    }

    #[test]
    fn idle_and_ack_eliciting() {
        assert!(idle(&[1, 0, 0x06]));
        assert!(ack_eliciting(&[1, 0, 0x06]));
        assert!(!idle(&[1, 0])); // bare pn/below: Go Idle() is false

        let packet = encode_packet(
            &[],
            Some((
                1,
                0,
                &[Frame::Stream {
                    id: 1,
                    off: 0,
                    fin: false,
                    data: vec![1],
                }],
            )),
        )
        .unwrap();
        assert!(!idle(&packet));
        assert!(idle(&[0x80]));
    }

    #[test]
    fn encode_validation() {
        let mut out = Vec::new();
        assert!(matches!(
            encode_frame(
                &Frame::Open {
                    id: 1,
                    addr: vec![0; 256],
                },
                &mut out
            ),
            Err(Error::Invalid(_))
        ));

        assert!(matches!(
            append_last(&mut out, 1, 0, false, false, b"x", 256, 0),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            append_last(&mut out, 1, 0, false, false, b"x", 0, 65_536),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            append_last_repair(&mut out, 1 << 24, 1, 0, false, false, 65_536, b"x"),
            Err(Error::Invalid(_))
        ));

        assert!(matches!(
            encode_packet(&[], Some((0, 0, &[]))),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(encode_packet(&[], None), Err(Error::Invalid(_))));
        assert_eq!(encode_packet(&[Frame::Ping], None), Err(Error::WrongPart));
        assert_eq!(
            encode_packet(&[], Some((1, 0, &[Frame::Gone]))),
            Err(Error::WrongPart)
        );
    }

    #[test]
    fn seeds_heads_and_constants() {
        assert_eq!(repair_seed(0, 0), 0);
        assert_eq!(repair_seed(0, 5), 0xd54c5575);
        assert_eq!(repair_seed(0, 517), 0xc7fefd3e);
        assert_eq!(repair_seed(0, 7), 0xe468d1dd);

        assert_eq!(repair_head(70_000, true), 11);
        assert_eq!(repair_head(1, false), 1 + 1 + 2 + 2 + 4 + 2 + 2);
        assert_eq!(stream_head(3, 0, 14), 2 + 1 + 1 + 1);

        assert_eq!(STREAM_FRAME_OVERHEAD, 32);
        assert_eq!(MEMBER_ROOM, 6);
        assert_eq!(LAST_TAIL, 3);
        assert_eq!(LAST_MORE, 6);
        assert_eq!(STRIPE_MAX, 256);
    }
    #[test]
    fn mutations_never_panic() {
        // Deterministic byte mutations of the golden packet: parsing
        // must always return, never panic (upstream FuzzParsePacket).
        let pkt = golden_packet();
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2000 {
            let mut m = pkt.clone();
            for _ in 0..(next() % 8 + 1) {
                let i = (next() as usize) % m.len();
                m[i] = next() as u8;
            }
            let _ = parse_packet(&m);
            let _ = idle(&m);
            let _ = ack_eliciting(&m);
            let _ = own_part(&m);
        }
    }
}
