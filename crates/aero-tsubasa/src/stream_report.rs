// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! 移植 tsubasa v1.314.3 的 stream report/tally 编码。
//! arrivals/order 状态机与 scorecard 渲染不在本模块。

use std::error::Error;
use std::fmt;
use std::time::Duration;

pub const F_TALLY: u8 = 0x0D;
pub const F_GONE: u8 = 0x0F;
pub const F_AGAIN: u8 = 0x12;
pub const F_WAYS: u8 = 0x13;
pub const F_COPY: u8 = 0x15;

pub const STRIPES_NAMED: usize = 32;
pub const STRIPES_ALL: usize = 400;
pub const WHOLE_ROOM: usize = 3;
pub const SHORT_ROOM: usize = 6;
pub const TALLY_ROOM: usize = 84;
pub const STRIPE_MAX: u32 = 256;
pub const AGAIN_SPAN: u64 = 128;
pub const AGAIN_UNIT: u64 = 1000;

pub const FIELD_REPORT: u8 = 0x01;
pub const FIELD_BRIEF: u8 = 0x05;
pub const ACK_LEN: usize = 37;
pub const BRIEF_LEN: usize = 17;
pub const CAME_LEN: usize = 16;
pub const BRIEF_MASK: u32 = 0xFF_FFFF;

pub fn is_report_frame(typ: u8) -> bool {
    matches!(typ, F_TALLY | F_GONE | F_AGAIN | F_WAYS | F_COPY)
}

pub fn put_uv(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub fn get_uv(b: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *b.get(i)?;
        if i == 9 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << (i * 7);
        if byte < 0x80 {
            return Some((value, i + 1));
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportError {
    LargestOverflow,
    InvalidRange,
    TooManyStripes,
    InvalidStripe,
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LargestOverflow => write!(f, "largest + 1 overflows u64"),
            Self::InvalidRange => write!(f, "settled or next exceeds largest + 1"),
            Self::TooManyStripes => write!(f, "too many stripes"),
            Self::InvalidStripe => write!(f, "invalid stripe"),
        }
    }
}

impl Error for ReportError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldStripe {
    Whole {
        first: u64,
    },
    Held {
        first: u64,
        packets: u32,
        repairs: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    pub largest: u64,
    pub settled: u64,
    pub next: u64,
    pub stripes: Vec<HeldStripe>,
    pub more: bool,
}

pub fn append_tally(out: &mut Vec<u8>, t: &Tally) -> Result<(), ReportError> {
    // Reject u64::MAX so all wire differences can use checked, unambiguous u64 arithmetic.
    let limit = t
        .largest
        .checked_add(1)
        .ok_or(ReportError::LargestOverflow)?;
    if t.settled > limit || t.next > limit {
        return Err(ReportError::InvalidRange);
    }
    if t.stripes.len() > STRIPES_ALL {
        return Err(ReportError::TooManyStripes);
    }

    let mut previous = 0u64;
    for stripe in &t.stripes {
        let first = match stripe {
            HeldStripe::Whole { first } => *first,
            HeldStripe::Held {
                first,
                packets,
                repairs,
            } => {
                if *packets > STRIPE_MAX || *repairs > 1024 {
                    return Err(ReportError::InvalidStripe);
                }
                *first
            }
        };
        if first == 0 || first > t.largest || first <= previous {
            return Err(ReportError::InvalidStripe);
        }
        previous = first;
    }

    let mut encoded = Vec::new();
    encoded.push(F_TALLY);
    put_uv(&mut encoded, t.largest);
    put_uv(&mut encoded, limit - t.settled);
    put_uv(&mut encoded, limit - t.next);
    put_uv(
        &mut encoded,
        ((t.stripes.len() as u64) << 1) | u64::from(t.more),
    );

    let mut previous = 0u64;
    for stripe in &t.stripes {
        let first = match stripe {
            HeldStripe::Whole { first } | HeldStripe::Held { first, .. } => *first,
        };
        let gap = if previous == 0 {
            t.largest - first
        } else {
            first - previous
        };
        put_uv(&mut encoded, gap);
        match stripe {
            HeldStripe::Whole { .. } => put_uv(&mut encoded, 0),
            HeldStripe::Held {
                packets, repairs, ..
            } => {
                put_uv(&mut encoded, u64::from(*packets) + 1);
                put_uv(&mut encoded, u64::from(*repairs));
            }
        }
        previous = first;
    }

    out.extend_from_slice(&encoded);
    Ok(())
}

pub fn read_tally(b: &[u8]) -> Option<(Tally, usize)> {
    let (largest, mut used) = get_uv(b)?;
    let limit = largest.checked_add(1)?;
    let (settled_diff, n) = get_uv(b.get(used..)?)?;
    used += n;
    let (next_diff, n) = get_uv(b.get(used..)?)?;
    used += n;
    if settled_diff > limit || next_diff > limit {
        return None;
    }
    let (count_more, n) = get_uv(b.get(used..)?)?;
    used += n;
    let count = count_more >> 1;
    if count > STRIPES_ALL as u64 {
        return None;
    }

    let mut stripes = Vec::with_capacity(count as usize);
    let mut previous = 0u64;
    for index in 0..count {
        let (gap, n) = get_uv(b.get(used..)?)?;
        used += n;
        let first = if index == 0 {
            if gap > largest {
                return None;
            }
            largest - gap
        } else {
            if gap == 0 || gap > largest.checked_sub(previous)? {
                return None;
            }
            previous.checked_add(gap)?
        };
        if first == 0 {
            return None;
        }

        let (st, n) = get_uv(b.get(used..)?)?;
        used += n;
        let stripe = if st == 0 {
            HeldStripe::Whole { first }
        } else {
            let packets = st.checked_sub(1)?;
            if packets > u64::from(STRIPE_MAX) {
                return None;
            }
            let (repairs, n) = get_uv(b.get(used..)?)?;
            used += n;
            if repairs > 1024 {
                return None;
            }
            HeldStripe::Held {
                first,
                packets: packets as u32,
                repairs: repairs as u32,
            }
        };
        stripes.push(stripe);
        previous = first;
    }

    Some((
        Tally {
            largest,
            settled: limit - settled_diff,
            next: limit - next_diff,
            stripes,
            more: count_more & 1 != 0,
        },
        used,
    ))
}

pub fn append_again(out: &mut Vec<u8>, lost_again: f64) {
    out.push(F_AGAIN);
    let value = if !lost_again.is_finite() || lost_again <= 0.0 {
        0
    } else {
        (lost_again * AGAIN_UNIT as f64 + 0.5) as u64
    };
    put_uv(out, value);
}

pub fn again_value(thousandths: u64) -> f64 {
    (thousandths as f64 / AGAIN_UNIT as f64).min(1.0)
}

pub fn lost_again(passed: u64, gone: u64, again: f64, after: f64) -> f64 {
    if passed == 0 || gone == 0 {
        return 0.0;
    }
    let p = gone as f64 / passed as f64;
    ((again + 8.0 * p) / (after + 8.0)).max(p)
}

pub fn append_ways(out: &mut Vec<u8>, largest: u64, settled: u64, ways: &[(u8, u64)]) -> bool {
    let Some(limit) = largest.checked_add(1) else {
        return false;
    };
    let entries: Vec<(u8, u64)> = ways
        .iter()
        .copied()
        .filter(|(_, below)| *below > settled && *below <= limit)
        .collect();
    if entries.is_empty() {
        return false;
    }

    // Entries above largest + 1 cannot be encoded as a nonnegative short difference.
    let mut encoded = Vec::new();
    encoded.push(F_WAYS);
    put_uv(&mut encoded, entries.len() as u64);
    for (path, below) in entries {
        encoded.push(path);
        put_uv(&mut encoded, limit - below);
    }
    out.extend_from_slice(&encoded);
    true
}

pub fn read_ways_body(b: &[u8], largest: u64) -> Option<(Vec<(u8, u64)>, usize)> {
    let limit = largest.checked_add(1)?;
    let (count, mut used) = get_uv(b)?;
    // Cap preallocation by input size: each entry needs at least 2 bytes.
    let mut ways = Vec::with_capacity((count as usize).min(b.len() / 2 + 1));
    for _ in 0..count {
        let path = *b.get(used)?;
        used += 1;
        let (short, n) = get_uv(b.get(used..)?)?;
        used += n;
        if short > limit {
            return None;
        }
        ways.push((path, limit - short));
    }
    Some((ways, used))
}

pub fn apply_ways(ways: &mut Vec<u64>, b: &[u8], largest: u64) {
    let Some(limit) = largest.checked_add(1) else {
        return;
    };
    let Some((count, mut used)) = get_uv(b) else {
        return;
    };
    for _ in 0..count {
        let Some(&path) = b.get(used) else {
            return;
        };
        used += 1;
        let Some((short, n)) = get_uv(b.get(used..).unwrap_or(&[])) else {
            return;
        };
        used += n;
        if short > limit {
            return;
        }
        let below = limit - short;
        let index = usize::from(path);
        if ways.len() <= index {
            ways.resize(index + 1, 0);
        }
        ways[index] = ways[index].max(below);
    }
}

pub fn append_report(
    out: &mut Vec<u8>,
    t: &Tally,
    again: Option<f64>,
    ways: Option<&[(u8, u64)]>,
) -> Result<(), ReportError> {
    let mut encoded = Vec::new();
    append_tally(&mut encoded, t)?;
    if let Some(value) = again {
        append_again(&mut encoded, value);
    }
    if let Some(entries) = ways {
        append_ways(&mut encoded, t.largest, t.settled, entries);
    }
    out.extend_from_slice(&encoded);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FarState {
    pub largest: u64,
    pub settled: u64,
    pub next: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TallyVerdict {
    Accept,
    Stale,
    BeyondSent,
}

pub fn tally_verdict(far: &FarState, t: &Tally, sent_max: u64) -> TallyVerdict {
    if t.largest > sent_max {
        return TallyVerdict::BeyondSent;
    }
    if t.largest < far.largest || t.settled < far.settled || t.next < far.next {
        return TallyVerdict::Stale;
    }
    TallyVerdict::Accept
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    pub path: u8,
    pub ctr: u64,
    pub packets: u64,
    pub bytes: u64,
    pub recv_at: u64,
    pub hold: u32,
    pub came: [u64; 2],
}

fn put_be(out: &mut Vec<u8>, value: u64, len: usize) {
    for shift in (0..len).rev() {
        out.push((value >> (shift * 8)) as u8);
    }
}

fn get_be(b: &[u8]) -> u64 {
    b.iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte))
}

pub fn append_ack(out: &mut Vec<u8>, a: &Ack) {
    out.push(a.path);
    put_be(out, a.ctr, 8);
    put_be(out, a.packets, 8);
    put_be(out, a.bytes, 8);
    put_be(out, a.recv_at, 8);
    put_be(out, u64::from(a.hold), 4);
    if a.came != [0, 0] {
        put_be(out, a.came[0], 8);
        put_be(out, a.came[1], 8);
    }
}

pub fn parse_ack(v: &[u8]) -> Option<Ack> {
    if v.len() < ACK_LEN {
        return None;
    }
    let came = if v.len() >= ACK_LEN + CAME_LEN {
        [get_be(&v[37..45]), get_be(&v[45..53])]
    } else {
        [0, 0]
    };
    Some(Ack {
        path: v[0],
        ctr: get_be(&v[1..9]),
        packets: get_be(&v[9..17]),
        bytes: get_be(&v[17..25]),
        recv_at: get_be(&v[25..33]),
        hold: get_be(&v[33..37]) as u32,
        came,
    })
}

pub fn append_brief(out: &mut Vec<u8>, a: &Ack) {
    out.push(a.path);
    put_be(out, a.ctr & u64::from(BRIEF_MASK), 3);
    put_be(out, a.packets & u64::from(BRIEF_MASK), 3);
    put_be(out, a.bytes & u64::from(u32::MAX), 4);
    put_be(out, a.recv_at & u64::from(BRIEF_MASK), 3);
    put_be(out, u64::from(a.hold).min(u64::from(BRIEF_MASK)), 3);
    if a.came != [0, 0] {
        put_be(out, a.came[0], 8);
        put_be(out, a.came[1], 8);
    }
}

pub fn parse_brief(v: &[u8]) -> Option<Ack> {
    if v.len() < BRIEF_LEN {
        return None;
    }
    let raw_hold = get_be(&v[14..17]) as u32;
    let came = if v.len() >= BRIEF_LEN + CAME_LEN {
        [get_be(&v[17..25]), get_be(&v[25..33])]
    } else {
        [0, 0]
    };
    Some(Ack {
        path: v[0],
        ctr: get_be(&v[1..4]),
        packets: get_be(&v[4..7]),
        bytes: get_be(&v[7..11]),
        recv_at: get_be(&v[11..14]),
        hold: if raw_hold == BRIEF_MASK {
            u32::MAX
        } else {
            raw_hold
        },
        came,
    })
}

/// Number nearest to `by` whose low `bits` bits are `low`'s (bits in 1..=63).
pub fn near(by: u64, low: u64, bits: u32) -> u64 {
    let half = 1u64 << (bits - 1);
    by.wrapping_sub(half).wrapping_add(
        low.wrapping_sub(by).wrapping_add(half) & (half.wrapping_mul(2).wrapping_sub(1)),
    )
}

#[derive(Debug, Clone, PartialEq)]
pub struct PathSample {
    pub active: bool,
    pub carries_in: bool,
    pub srtt: Duration,
    pub rtt_var: Duration,
    pub loss_out: f64,
    pub out_known: bool,
    pub loss_in: f64,
    pub in_known: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub at_secs: f64,
    pub paths: Vec<PathSample>,
    pub silent: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LineState {
    pub known: bool,
    pub silent: bool,
    pub delay: f64,
    pub loss: f64,
}

pub fn state_of(s: &Sample) -> LineState {
    let mut delay_sum = 0.0;
    let mut delay_count = 0usize;
    let mut out_sum = 0.0;
    let mut out_count = 0usize;
    let mut in_sum = 0.0;
    let mut in_count = 0usize;

    for path in &s.paths {
        if path.active && !path.srtt.is_zero() {
            delay_sum += path
                .srtt
                .saturating_add(path.rtt_var.saturating_mul(4))
                .as_secs_f64();
            delay_count += 1;
        }
        if path.active && path.out_known {
            out_sum += path.loss_out;
            out_count += 1;
        }
        if path.carries_in && path.in_known {
            in_sum += path.loss_in;
            in_count += 1;
        }
    }

    let out = out_sum / out_count.max(1) as f64;
    let incoming = in_sum / in_count.max(1) as f64;
    LineState {
        known: delay_count != 0,
        silent: s.silent,
        delay: delay_sum / delay_count.max(1) as f64,
        loss: 1.0 - (1.0 - out) * (1.0 - incoming),
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ScoreTally {
    pub up: f64,
    pub down: f64,
    pub delay: f64,
    pub loss: f64,
}

impl ScoreTally {
    pub fn add(&mut self, s: &LineState, held_secs: f64) {
        if held_secs <= 0.0 {
            return;
        }
        if s.silent {
            self.down += held_secs;
        } else if s.known {
            self.up += held_secs;
            self.delay += s.delay * held_secs;
            self.loss += s.loss * held_secs;
        }
    }

    pub fn score(&self) -> Option<i32> {
        let total = self.up + self.down;
        if total == 0.0 {
            return None;
        }
        let cost = self.delay / 0.015 + self.loss / 0.01 + 100.0 * self.down;
        Some((100.0 - cost / total).max(0.0).round() as i32)
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Recent {
    looks: Vec<(f64, LineState)>,
}

impl Recent {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, s: &Sample) {
        let mut past = 0usize;
        while past + 1 < self.looks.len() && s.at_secs - self.looks[past + 1].0 >= 120.0 {
            past += 1;
        }
        self.looks.drain(..past);
        self.looks.push((s.at_secs, state_of(s)));
    }

    pub fn score(&self, now_secs: f64) -> Option<i32> {
        let start = now_secs - 120.0;
        let mut tally = ScoreTally::default();
        for (index, (at, state)) in self.looks.iter().enumerate() {
            let segment_start = at.max(start);
            let segment_end = self
                .looks
                .get(index + 1)
                .map(|next| next.0)
                .unwrap_or(now_secs);
            tally.add(state, segment_end - segment_start);
        }
        tally.score()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn sample(at_secs: f64, silent: bool) -> Sample {
        Sample {
            at_secs,
            paths: vec![PathSample {
                active: true,
                carries_in: true,
                srtt: Duration::from_millis(10),
                rtt_var: Duration::from_millis(5),
                loss_out: 0.02,
                out_known: true,
                loss_in: 0.0,
                in_known: true,
            }],
            silent,
        }
    }

    #[test]
    fn uvarint_boundaries_and_noncanonical() {
        for value in [0, 127, 128, u64::MAX] {
            let mut encoded = Vec::new();
            put_uv(&mut encoded, value);
            assert_eq!(get_uv(&encoded), Some((value, encoded.len())));
        }
        assert_eq!(get_uv(&[0x80]), None);
        assert_eq!(
            get_uv(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]),
            None
        );
        assert_eq!(get_uv(&[0x80, 0x00]), Some((0, 2)));
    }

    #[test]
    fn tally_goldens_and_round_trip() {
        let t = Tally {
            largest: 100,
            settled: 90,
            next: 95,
            stripes: vec![
                HeldStripe::Whole { first: 80 },
                HeldStripe::Held {
                    first: 90,
                    packets: 10,
                    repairs: 3,
                },
            ],
            more: true,
        };
        let mut out = Vec::new();
        append_tally(&mut out, &t).unwrap();
        assert_eq!(hex(&out), "0d640b060514000a0b03");
        assert_eq!(read_tally(&out[1..]), Some((t, 9)));

        let empty = Tally {
            largest: 0,
            settled: 0,
            next: 0,
            stripes: vec![],
            more: false,
        };
        let mut out = Vec::new();
        append_tally(&mut out, &empty).unwrap();
        assert_eq!(hex(&out), "0d00010100");

        let maxed = Tally {
            largest: 300,
            settled: 1,
            next: 300,
            stripes: vec![HeldStripe::Held {
                first: 1,
                packets: 256,
                repairs: 1024,
            }],
            more: false,
        };
        let mut out = Vec::new();
        append_tally(&mut out, &maxed).unwrap();
        assert_eq!(hex(&out), "0dac02ac020102ab0281028008");
    }

    #[test]
    fn tally_invalid_inputs() {
        assert!(read_tally(&[10, 12, 0, 0]).is_none()); // settled diff > largest+1
        assert!(read_tally(&[0, 1, 1, 0xa2, 0x06]).is_none());
        assert!(read_tally(&[10, 0, 0, 4, 0, 0, 0]).is_none());
        assert!(read_tally(&[10, 0, 0, 2, 10, 0]).is_none());
        assert!(read_tally(&[10, 0, 0, 2, 0, 0x82, 0x02, 0]).is_none()); // packets=257
        assert!(read_tally(&[10, 0, 0, 2, 0, 1, 0x81, 0x08]).is_none());
        assert!(read_tally(&[10, 0, 0]).is_none());

        let invalid = Tally {
            largest: 10,
            settled: 0,
            next: 0,
            stripes: vec![HeldStripe::Held {
                first: 1,
                packets: 257,
                repairs: 0,
            }],
            more: false,
        };
        let mut out = vec![0xaa];
        assert_eq!(
            append_tally(&mut out, &invalid),
            Err(ReportError::InvalidStripe)
        );
        assert_eq!(out, vec![0xaa]);
    }

    #[test]
    fn again_and_ways_goldens() {
        let mut out = Vec::new();
        append_again(&mut out, 0.333);
        assert_eq!(hex(&out), "12cd02");
        assert_eq!(again_value(2000), 1.0);
        assert_eq!(lost_again(0, 1, 0.0, 0.0), 0.0);

        let mut out = Vec::new();
        assert!(append_ways(
            &mut out,
            100,
            90,
            &[(1, 95), (3, 101), (2, 90)]
        ));
        assert_eq!(hex(&out), "130201060300");
        assert_eq!(
            read_ways_body(&[2, 1, 6, 3, 0], 100),
            Some((vec![(1, 95), (3, 101)], 5))
        );
        let mut applied = Vec::new();
        apply_ways(&mut applied, &[2, 1, 6, 3, 0], 100);
        assert_eq!(applied, vec![0, 95, 0, 101]);
        apply_ways(&mut applied, &[1, 1, 20], 100);
        assert_eq!(applied, vec![0, 95, 0, 101]);
    }

    #[test]
    fn ack_and_brief_goldens() {
        let ack = Ack {
            path: 2,
            ctr: 0x0102030405060708,
            packets: 1000,
            bytes: 1_500_000,
            recv_at: 123_456_789,
            hold: 2500,
            came: [5, 0],
        };
        let mut full = Vec::new();
        append_ack(&mut full, &ack);
        assert_eq!(
            hex(&full),
            "02010203040506070800000000000003e8000000000016e36000000000075bcd15000009c400000000000000050000000000000000"
        );
        assert_eq!(full.len(), 53);
        assert_eq!(parse_ack(&full), Some(ack.clone()));

        let mut no_came = ack.clone();
        no_came.came = [0, 0];
        let mut full = Vec::new();
        append_ack(&mut full, &no_came);
        assert_eq!(
            hex(&full),
            "02010203040506070800000000000003e8000000000016e36000000000075bcd15000009c4"
        );
        assert_eq!(full.len(), ACK_LEN);

        // Brief with came=[5,0]: 17B brief value + 16B came, as upstream appendCame.
        let mut brief = Vec::new();
        append_brief(&mut brief, &ack);
        assert_eq!(
            hex(&brief),
            "020607080003e80016e3605bcd150009c400000000000000050000000000000000"
        );
        assert_eq!(brief.len(), BRIEF_LEN + CAME_LEN);
        assert_eq!(
            parse_brief(&brief),
            Some(Ack {
                path: 2,
                ctr: 0x060708,
                packets: 1000,
                bytes: 1_500_000,
                recv_at: 0x5bcd15,
                hold: 2500,
                came: [5, 0],
            })
        );
        // Brief without came is exactly the 17B golden.
        let mut brief = Vec::new();
        append_brief(&mut brief, &no_came);
        assert_eq!(hex(&brief), "020607080003e80016e3605bcd150009c4");
        assert_eq!(brief.len(), BRIEF_LEN);

        no_came.hold = u32::MAX;
        let mut brief = Vec::new();
        append_brief(&mut brief, &no_came);
        assert_eq!(hex(&brief[14..17]), "ffffff");
        assert_eq!(parse_brief(&brief).unwrap().hold, u32::MAX);
        assert_eq!(near(0x12345678, 0x12, 24), 0x12000012);
    }

    #[test]
    fn report_composition_and_verdict() {
        assert!(is_report_frame(F_TALLY) && is_report_frame(F_GONE));
        assert!(is_report_frame(F_AGAIN) && is_report_frame(F_WAYS) && is_report_frame(F_COPY));
        assert!(!is_report_frame(0x01) && !is_report_frame(0x0C));

        let t = Tally {
            largest: 100,
            settled: 90,
            next: 95,
            stripes: vec![
                HeldStripe::Whole { first: 80 },
                HeldStripe::Held {
                    first: 90,
                    packets: 10,
                    repairs: 3,
                },
            ],
            more: true,
        };
        let mut out = Vec::new();
        append_report(&mut out, &t, Some(0.333), Some(&[(1, 95)])).unwrap();
        // TALLY | AGAIN | WAYS, in that order.
        assert_eq!(hex(&out), "0d640b060514000a0b0312cd0213010106");

        let far = FarState {
            largest: 100,
            settled: 90,
            next: 95,
        };
        assert_eq!(tally_verdict(&far, &t, 100), TallyVerdict::Accept);
        let mut stale = t.clone();
        stale.next = 94;
        assert_eq!(tally_verdict(&far, &stale, 100), TallyVerdict::Stale);
        assert_eq!(tally_verdict(&far, &t, 99), TallyVerdict::BeyondSent);

        // Upstream wire_test.go TestPacketRoundTrip tally, byte-exact.
        let told = Tally {
            largest: 1200,
            settled: 1190,
            next: 1100,
            more: true,
            stripes: vec![
                HeldStripe::Held {
                    first: 936,
                    packets: 60,
                    repairs: 3,
                },
                HeldStripe::Whole { first: 1000 },
                HeldStripe::Held {
                    first: 1064,
                    packets: 0,
                    repairs: 1,
                },
            ],
        };
        let mut out = Vec::new();
        append_tally(&mut out, &told).unwrap();
        assert_eq!(hex(&out), "0db0090b650788023d034000400101");
        assert_eq!(read_tally(&out[1..]).unwrap().0, told);

        assert!((lost_again(100, 10, 5.0, 20.0) - 5.8 / 28.0).abs() < 1e-12);
        let mut out = vec![0xaa];
        assert!(!append_ways(&mut out, 100, 90, &[(1, 90)]));
        assert_eq!(out, vec![0xaa]);
        assert!(parse_ack(&[0u8; 36]).is_none());
        assert!(parse_brief(&[0u8; 16]).is_none());
        // Huge WAYS count must not preallocate or panic.
        assert!(read_ways_body(&[0xff, 0xff, 0xff, 0xff, 0x0f], 100).is_none());
    }

    #[test]
    fn scoring_and_recent_window() {
        let known = state_of(&sample(0.0, false));
        assert!(known.known);
        assert!((known.delay - 0.03).abs() < 1e-12);
        assert!((known.loss - 0.02).abs() < 1e-12);

        let mut tally = ScoreTally::default();
        tally.add(&known, 10.0);
        // cost/s = 0.03/0.015 + 0.02/0.01 = 4 points -> 96.
        assert_eq!(tally.score(), Some(96));

        let mut mixed = ScoreTally::default();
        mixed.add(
            &LineState {
                known: false,
                silent: true,
                delay: 0.0,
                loss: 0.0,
            },
            10.0,
        );
        mixed.add(&known, 10.0);
        assert_eq!(mixed.score(), Some(48));

        let mut recent = Recent::new();
        recent.observe(&sample(0.0, false));
        recent.observe(&sample(200.0, true));
        // Known state holds [0,200), clipped to the window [80,200): 120s at
        // 4 points/s. The silent look at t=200 has zero duration by then.
        assert_eq!(recent.score(200.0), Some(96));
    }
}
