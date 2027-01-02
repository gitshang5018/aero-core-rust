//! Stripe send/receive layer (stage 2): grouping sent packets into
//! stripes of 64..=256, coding them in halves (or whole/`uncut`),
//! supplying repair symbols to a probability target, and the receiver
//! side that keeps member packets, rebuilds lost ones from repairs,
//! and advances the watermark. Implemented from
//! `docs/stream-port-spec-stream.md` section 6 (derived from upstream
//! tsubasa v1.314.3 `internal/stream/{stripe,brief,haste}.go` and
//! `internal/fec` block coding). See crate LICENSE/NOTICE
//! (PolyForm Noncommercial 1.0.0).
//!
//! Interop-critical facts, all verified against upstream:
//! - A stripe's source symbols are the members' *own parts*
//!   (`pn|below|frames|MEMBER`), never the report part.
//! - Halves: each own part splits at `h=(len+1)/2`; `uncut` codes it
//!   whole. Symbol length `E = max(source len) + 2`, the 2 being a
//!   big-endian length prefix inside each coded symbol.
//! - Repair coefficients are the *mixed* (splitmix64) derivation, as
//!   `fec.Block` uses — NOT the xorshift derivation in `fec.rs`
//!   (that one serves tunnel FEC generations). Seed is
//!   `repair_seed(0, r)` for the stripe's r-th repair; this matches
//!   `stream_wire::repair_seed` / `append_repair_r`.
//! - `RepairSymbol` mirrors `stream_wire::Frame::Repair` fields
//!   (plus `r`); `HeldReport` mirrors `stream_report::HeldStripe`.
//!   Conversion is field-for-field; this module stays self-contained
//!   (std only, not yet wired into `lib.rs`).
//!
//! Local-policy inputs the connection layer supplies per call:
//! sized loss (`LossShare`), path caps (`PathCaps`), millisecond
//! timestamps, lane/path ids. Pacing, lane choice, report timing and
//! frame dispatch stay in the connection layer.

pub const STRIPE_MIN: usize = 64;
pub const STRIPE_MAX: usize = 256;
pub const MAX_STRIPE_SPAN: u64 = 4 * 256;
pub const STRIPE_QUIET_MS: u64 = 2;
pub const SURE: f64 = 0.97;
pub const DOUBT: f64 = 1.0 - SURE;
pub const BULK: f64 = 0.5;
pub const CERTAIN: f64 = 0.999;
pub const SMALL: usize = 512;
pub const WHOLE_FROM: f64 = 0.005;
pub const MAX_LOSS: f64 = 0.8;
pub const REPAIR_HEADER: usize = 1 + 10 + 2 + 2 + 4 + 3;
pub const REPORT_REPEAT: usize = 3;
pub const REPORT_MOST: usize = 16;
pub const MAX_RECV_SPAN: u64 = 1 << 18;
pub const MAX_RECV_SETS: usize = 1 << 12;
pub const BRIEF_SPAN_MS: u64 = 8;
pub const DATAGRAM_LIFE_MS: u64 = 1000;
pub const AT_ONCE: usize = 4;

/// Own part of a stream packet: strips a leading report part
/// (`0x00 | n uv | report[n]`). Same semantics as
/// `stream_wire::own_part`; duplicated to keep this module
/// self-contained until integration.
pub fn own_part_of(p: &[u8]) -> &[u8] {
    if p.first() != Some(&0) {
        return p;
    }
    let mut len: u64 = 0;
    let mut used = 0usize;
    for i in 0..10 {
        let Some(&byte) = p.get(1 + i) else {
            return &p[p.len()..];
        };
        if i == 9 && byte > 1 {
            return &p[p.len()..];
        }
        len |= ((byte & 0x7f) as u64) << (i * 7);
        used = i + 1;
        if byte & 0x80 == 0 {
            break;
        }
        if i == 9 {
            return &p[p.len()..];
        }
    }
    let start = 1 + used;
    let Ok(len) = usize::try_from(len) else {
        return &p[p.len()..];
    };
    match start.checked_add(len) {
        Some(end) if end <= p.len() => &p[end..],
        _ => &p[p.len()..],
    }
}

pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    product
}

pub fn gf_inv(a: u8) -> u8 {
    assert_ne!(a, 0);
    let mut power = a;
    let mut exponent = 254u8;
    let mut result = 1;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, power);
        }
        power = gf_mul(power, power);
        exponent >>= 1;
    }
    result
}

pub fn repair_seed(gen: u32, r: u32) -> u32 {
    let mut z = ((gen as u64) << 32) | r as u64;
    z = (z ^ (z >> 33)).wrapping_mul(0xff51afd7ed558ccd);
    z = (z ^ (z >> 33)).wrapping_mul(0xc4ceb9fe1a85ec53);
    z ^= z >> 33;
    z as u32
}

pub fn coefficients_mixed(seed: u32, k: usize) -> Vec<u8> {
    const STEP: u64 = 0x9e3779b97f4a7c15;
    const LO7: u64 = 0x7f7f7f7f7f7f7f7f;
    let mut x = (seed as u64).wrapping_mul(STEP);
    let mut coefficients = Vec::with_capacity(k);
    while coefficients.len() < k {
        x = x.wrapping_add(STEP);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^= z >> 31;
        let zero = !(((z & LO7).wrapping_add(LO7)) | z | LO7);
        let bytes = (z | (zero >> 7)).to_le_bytes();
        let take = (k - coefficients.len()).min(bytes.len());
        coefficients.extend_from_slice(&bytes[..take]);
    }
    coefficients
}

pub fn split_symbols(members: &[Vec<u8>], uncut: bool) -> Vec<Vec<u8>> {
    if uncut {
        return members.to_vec();
    }
    let mut symbols = Vec::with_capacity(members.len() * 2);
    for member in members {
        let h = (member.len() + 1) / 2;
        symbols.push(member[..h].to_vec());
        symbols.push(member[h..].to_vec());
    }
    symbols
}

pub fn symbol_len(sources: &[Vec<u8>]) -> usize {
    sources.iter().map(|source| source.len()).max().unwrap_or(0) + 2
}

fn gf_add_scaled(dst: &mut [u8], src: &[u8], coefficient: u8) {
    if coefficient == 1 {
        for (d, &s) in dst.iter_mut().zip(src) {
            *d ^= s;
        }
    } else if coefficient != 0 {
        for (d, &s) in dst.iter_mut().zip(src) {
            *d ^= gf_mul(coefficient, s);
        }
    }
}

fn add_source(dst: &mut [u8], source: &[u8], coefficient: u8) {
    let prefix = (source.len() as u16).to_be_bytes();
    gf_add_scaled(&mut dst[..2], &prefix, coefficient);
    gf_add_scaled(&mut dst[2..], source, coefficient);
}

pub fn encode_repair(sources: &[Vec<u8>], r: u32) -> (u32, Vec<u8>) {
    let seed = repair_seed(0, r);
    let coefficients = coefficients_mixed(seed, sources.len());
    let mut coded = vec![0; symbol_len(sources)];
    for (source, coefficient) in sources.iter().zip(coefficients) {
        assert!(source.len() <= u16::MAX as usize);
        add_source(&mut coded, source, coefficient);
    }
    (seed, coded)
}

pub fn rebuild(
    have: &[Option<Vec<u8>>],
    repairs: &[(u32, Vec<u8>)],
    e: usize,
) -> Option<Vec<(usize, Vec<u8>)>> {
    if e < 2 {
        return None;
    }
    let mut missing = Vec::new();
    let mut present = Vec::new();
    for (index, source) in have.iter().enumerate() {
        match source {
            Some(source) if source.len() <= e - 2 => {
                present.push((index, source.as_slice()));
            }
            Some(_) => return None,
            None => missing.push(index),
        }
    }

    let count = missing.len();
    if count == 0 {
        return Some(Vec::new());
    }

    let mut pivots: Vec<Option<(Vec<u8>, Vec<u8>)>> = vec![None; count];
    let mut rank = 0;
    for (seed, coded) in repairs {
        if coded.len() != e {
            continue;
        }
        let coefficients = coefficients_mixed(*seed, have.len());
        let mut rhs = coded.clone();
        for &(index, source) in &present {
            add_source(&mut rhs, source, coefficients[index]);
        }
        let mut row: Vec<u8> = missing.iter().map(|&index| coefficients[index]).collect();

        for col in 0..count {
            let factor = row[col];
            if factor == 0 {
                continue;
            }
            if let Some((pivot_row, pivot_rhs)) = &pivots[col] {
                gf_add_scaled(&mut row[col..], &pivot_row[col..], factor);
                gf_add_scaled(&mut rhs, pivot_rhs, factor);
            } else {
                let inv = gf_inv(factor);
                if inv != 1 {
                    for value in row[col..].iter_mut().chain(rhs.iter_mut()) {
                        *value = gf_mul(*value, inv);
                    }
                }
                pivots[col] = Some((row, rhs));
                rank += 1;
                break;
            }
        }
        if rank == count {
            break;
        }
    }
    if rank < count {
        return None;
    }

    let mut symbols: Vec<Vec<u8>> = vec![Vec::new(); count];
    for col in (0..count).rev() {
        let (row, mut rhs) = pivots[col].take()?;
        for (&coefficient, symbol) in row[col + 1..].iter().zip(&symbols[col + 1..]) {
            gf_add_scaled(&mut rhs, symbol, coefficient);
        }
        symbols[col] = rhs;
    }

    let mut recovered = Vec::with_capacity(count);
    for (index, symbol) in missing.into_iter().zip(symbols) {
        let len = u16::from_be_bytes([symbol[0], symbol[1]]) as usize;
        if len > e - 2 {
            return None;
        }
        recovered.push((index, symbol[2..2 + len].to_vec()));
    }
    Some(recovered)
}

pub fn log_factorial(x: usize) -> f64 {
    // Table for the counts of a stripe (upstream caches 1200 too);
    // beyond it, extend from the table end.
    static TABLE: std::sync::OnceLock<Vec<f64>> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = vec![0.0; 1200];
        for i in 2..1200 {
            t[i] = t[i - 1] + (i as f64).ln();
        }
        t
    });
    if x < table.len() {
        table[x]
    } else {
        table[table.len() - 1] + (table.len()..=x).map(|i| (i as f64).ln()).sum::<f64>()
    }
}

pub fn binom_row(n: usize, q: f64) -> Vec<f64> {
    let mut row = vec![0.0; n + 1];
    if n == 0 || q <= 0.0 {
        row[0] = 1.0;
        return row;
    }
    if q >= 1.0 {
        row[n] = 1.0;
        return row;
    }

    let mode = (((n as f64 + 1.0) * q) as usize).min(n);
    let top = (log_factorial(n) - log_factorial(mode) - log_factorial(n - mode)
        + mode as f64 * q.ln()
        + (n - mode) as f64 * (-q).ln_1p())
    .exp();
    row[mode] = top;
    for k in (1..=mode).rev() {
        row[k - 1] = row[k] * (k as f64 * (1.0 - q) / ((n - k + 1) as f64 * q));
    }
    for k in mode..n {
        row[k + 1] = row[k] * ((n - k) as f64 * q / ((k + 1) as f64 * (1.0 - q)));
    }

    let total: f64 = row.iter().sum();
    if total > 0.0 {
        for value in &mut row {
            *value /= total;
        }
    }
    row
}

pub const LOSS_ALARM: f64 = 5e-4;

pub fn too_many(n: usize, k: usize, q: f64) -> bool {
    let expected = n as f64 * q;
    let d = k as f64 - expected;
    d > 0.0 && d * d > 4.0 * expected * (1.0 - q) && at_least(n, k, q) < LOSS_ALARM
}

pub fn too_few(n: usize, k: usize, q: f64) -> bool {
    k <= n && too_many(n, n - k, 1.0 - q)
}

pub fn at_least(n: usize, k: usize, q: f64) -> f64 {
    if k == 0 {
        return 1.0;
    }
    if k > n || q <= 0.0 {
        return 0.0;
    }
    if q >= 1.0 {
        return 1.0;
    }
    binom_row(n, q)[k..].iter().sum::<f64>().clamp(0.0, 1.0)
}

pub fn covered_cut(p: f64, cut: usize, need: i64, mut srcs: usize, mut reps: usize) -> f64 {
    // Chance the repairs in flight cover the current shortfall plus
    // whatever the own packets still in flight lose (each lost one
    // raises the shortfall by `cut`). Note need <= 0 is NOT already
    // covered while srcs > 0: ahead-of-loss supply sizes exactly
    // that case (need = 0, srcs = members in flight, reps = 0..).
    let mut need = need as i128;
    if cut == 1 {
        // A packet that arrives is worth what a repair that does is.
        need += srcs as i128;
        reps += srcs;
        srcs = 0;
    }
    if p <= 0.0 {
        return if reps as i128 >= need { 1.0 } else { 0.0 };
    }
    if srcs == 0 || cut == 0 {
        return at_least(reps, need.max(0) as usize, 1.0 - p);
    }
    if need > reps as i128 {
        return 0.0;
    }
    if p >= 1.0 {
        return 0.0;
    }
    // tail[m] = chance at least m of the repairs arrive.
    let mut tail = binom_row(reps, 1.0 - p);
    for k in (0..reps).rev() {
        tail[k] += tail[k + 1];
    }
    let at = |m: i128| -> f64 {
        if m <= 0 {
            1.0
        } else if m > reps as i128 {
            0.0
        } else {
            tail[m as usize]
        }
    };
    let lost = binom_row(srcs, p);
    let mut probability = 0.0;
    for (y, &weight) in lost.iter().enumerate() {
        let m = need + (cut * y) as i128;
        if m > reps as i128 {
            break;
        }
        probability += weight * at(m);
    }
    probability.clamp(0.0, 1.0)
}

pub fn covered(p: f64, need: i64, srcs: usize, reps: usize) -> f64 {
    covered_cut(p, 2, need, srcs, reps)
}

pub fn covered_spells(p: f64, q: f64, cut: usize, need: i64, srcs: usize, reps: usize) -> f64 {
    let probability = if need > 0 || q <= 0.0 {
        covered_cut(q, cut, need, srcs, reps)
    } else {
        1.0 - p / q * (1.0 - covered_cut(q, cut, 0, srcs, reps))
    };
    probability.clamp(0.0, 1.0)
}

#[derive(Default)]
#[derive(Clone)]
pub struct LossShare {
    share: f64,
    seen: usize,
    recent: u64,
    filled: usize,
    settle: usize,
    uneven: Uneven,
}

impl LossShare {
    pub const ZERO: Self = Self {
        share: 0.0,
        seen: 0,
        recent: 0,
        filled: 0,
        settle: 0,
        uneven: Uneven::ZERO,
    };

    pub fn new() -> Self {
        Self::default()
    }

    pub fn remember(&mut self, loss: f64) {
        if loss > 0.0 && self.seen == 0 {
            self.share = loss.min(1.0);
            self.seen = 64;
        }
    }

    pub fn fates(&mut self, n: usize, lost: usize) {
        let n_wide = n as u128;
        let lost = lost as u128;
        for i in 0..n {
            let i = i as u128;
            self.fate(lost > 0 && (i + 1) * lost / n_wide > i * lost / n_wide);
        }
    }

    pub fn fate(&mut self, lost: bool) {
        if self.seen < 512 {
            self.seen += 1;
        }
        self.share += ((lost as u8 as f64) - self.share) / self.seen as f64;
        self.recent = (self.recent << 1) | lost as u64;
        self.filled = (self.filled + 1).min(64);
        if self.filled < 64 {
            return;
        }

        let k = self.recent.count_ones() as usize;
        if self.settle > 0 {
            self.settle -= 1;
            if self.settle == 0 {
                self.share = k as f64 / 64.0;
                self.seen = 64;
            }
            return;
        }
        if self.seen <= 64 {
            return;
        }

        let p = self.share.clamp(1.0 / 512.0, 1.0 - 1.0 / 512.0);
        if too_few(64, k, p) || too_many(64, k, p) {
            self.share = k as f64 / 64.0;
            self.seen = 64;
            self.settle = 64;
        }
    }

    pub fn own_fates(&mut self, n: f64, lost: f64) {
        self.uneven.fates(n, lost);
    }

    pub fn sized(&self, margin: bool, surely: bool) -> f64 {
        let mut p = self.share;
        if margin && self.seen > 0 && p > 0.0 && p < 1.0 {
            p += (p * (1.0 - p) / self.seen as f64).sqrt();
        }
        if surely {
            p += 2.0 * self.uneven.by();
        }
        p.min(0.8)
    }

    pub fn share(&self) -> f64 {
        self.share
    }

    pub fn seen(&self) -> usize {
        self.seen
    }
}

#[derive(Clone, Default)]
pub struct Uneven {
    n: f64,
    lost: f64,
    runs: f64,
    mean: f64,
    v: f64,
}

impl Uneven {
    pub const ZERO: Self = Self {
        n: 0.0,
        lost: 0.0,
        runs: 0.0,
        mean: 0.0,
        v: 0.0,
    };

    pub fn new() -> Self {
        Self::default()
    }

    pub fn fates(&mut self, mut n: f64, mut lost: f64) {
        while n > 0.0 {
            let part = ((64.0 - self.n) / n).min(1.0);
            self.n += n * part;
            self.lost += lost * part;
            n *= 1.0 - part;
            lost *= 1.0 - part;
            if part == 1.0 && self.n < 64.0 {
                return;
            }

            self.runs = (self.runs + 1.0).min(64.0);
            let x = self.lost / 64.0 - self.mean;
            let a = 1.0 / self.runs;
            self.mean += a * x;
            self.v = (1.0 - a) * (self.v + a * x * x);
            self.n = 0.0;
            self.lost = 0.0;
        }
    }

    pub fn by(&self) -> f64 {
        if self.runs < 4.0 {
            0.0
        } else {
            (self.v - self.mean * (1.0 - self.mean) / 64.0)
                .max(0.0)
                .sqrt()
        }
    }
}

#[derive(Default)]
pub struct Spells {
    n: f64,
    lost: f64,
    at_ms: Option<u64>,
}

impl Spells {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a built packet's own part in its stripe (creating it
    /// on first member). `packet_size` is the full packet length
    /// (report part included, overhead excluded).
    pub fn add(&mut self, n: f64, lost: f64, now_ms: u64) {
        if let Some(at) = self.at_ms {
            let elapsed = (now_ms as i128 - at as i128) as f64;
            let k = (-elapsed / 10_000.0).exp();
            self.n *= k;
            self.lost *= k;
        }
        self.n += n;
        self.lost += lost;
        self.at_ms = Some(now_ms);
    }

    pub fn share(&self) -> f64 {
        if self.n == 0.0 {
            0.0
        } else {
            (self.lost / self.n).min(0.8)
        }
    }
}

#[cfg(test)]
mod tests_fec_odds {
    use super::*;

    #[test]
    fn coefficients_are_nonzero_and_deterministic() {
        for seed in [0, 1, 0x12345678, u32::MAX].iter().copied() {
            let coefficients = coefficients_mixed(seed, 1027);
            assert!(coefficients.iter().all(|&x| x != 0));
            assert_eq!(coefficients, coefficients_mixed(seed, 1027));
            assert_eq!(&coefficients[..11], coefficients_mixed(seed, 11).as_slice());
        }
        assert!(coefficients_mixed(0, 0).is_empty());
    }

    fn roundtrip(uncut: bool) {
        let members = vec![
            vec![0, 1, 2],
            vec![255],
            vec![9, 0, 8, 7],
            vec![42, 17, 0, 9, 255],
            Vec::new(),
        ];
        let sources = split_symbols(&members, uncut);
        let per_member = if uncut { 1 } else { 2 };
        let have: Vec<_> = sources
            .iter()
            .enumerate()
            .map(|(i, source)| match i / per_member {
                1 | 3 => None,
                _ => Some(source.clone()),
            })
            .collect();
        let repairs: Vec<_> = (0..16).map(|r| encode_repair(&sources, r)).collect();
        let expected: Vec<_> = have
            .iter()
            .enumerate()
            .filter(|&(_, source)| source.is_none())
            .map(|(i, _)| (i, sources[i].clone()))
            .collect();
        assert_eq!(
            rebuild(&have, &repairs, symbol_len(&sources)),
            Some(expected)
        );
    }

    #[test]
    fn rebuild_halves() {
        roundtrip(false);
    }

    #[test]
    fn rebuild_uncut() {
        roundtrip(true);
    }

    #[test]
    fn rebuild_insufficient() {
        let sources = vec![vec![1, 2], vec![3], vec![4, 5, 6]];
        let have = [None, Some(sources[1].clone()), None];
        let repair = encode_repair(&sources, 0);
        let repairs = [repair.clone(), repair, (0, vec![0])];
        assert_eq!(rebuild(&have, &repairs, symbol_len(&sources)), None);
    }

    #[test]
    fn covered_cut_sanity() {
        assert_eq!(covered_cut(0.0, 2, 3, 5, 3), 1.0);
        assert_eq!(covered_cut(0.0, 2, 4, 5, 3), 0.0);
        // need <= 0 with packets still in flight is not covered:
        // each lost one raises the shortfall by cut.
        assert_eq!(covered_cut(1.0, 2, 0, 5, 0), 0.0);
        assert!((covered_cut(0.4, 2, -1, 5, 0) - 0.6f64.powi(5)).abs() < 1e-12);
        assert_eq!(covered_cut(0.4, 2, 0, 0, 0), 1.0);
        assert!((covered_cut(0.25, 1, 0, 2, 0) - 0.5625).abs() < 1e-12);

        let mut previous = 0.0;
        for reps in 0..20 {
            let current = covered_cut(0.3, 2, 3, 5, reps);
            assert!(current + 1e-12 >= previous);
            previous = current;
        }
    }

    #[test]
    fn at_least_matches_brute_force() {
        for n in 0usize..=8 {
            for q in [0.0_f64, 0.01, 0.2, 0.5, 0.93, 1.0].iter().copied() {
                for k in 0..=n + 1 {
                    let mut expected = 0.0;
                    for mask in 0..(1usize << n) {
                        let successes = mask.count_ones() as usize;
                        if successes >= k {
                            expected +=
                                q.powi(successes as i32) * (1.0 - q).powi((n - successes) as i32);
                        }
                    }
                    assert!((at_least(n, k, q) - expected).abs() < 1e-12);
                }
            }
        }
    }

    #[test]
    fn loss_share_converges() {
        let mut estimate = LossShare::new();
        for _ in 0..100 {
            estimate.fates(100, 20);
        }
        assert_eq!(estimate.seen(), 512);
        assert!((estimate.share() - 0.2).abs() < 0.002);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairSymbol {
    pub first: u64,
    pub span: u64,
    pub k: usize,
    pub seed: u32,
    pub coded: Vec<u8>,
    pub brief: bool,
    pub uncut: bool,
    pub r: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Ping,
    Repair,
    Datagram,
    Other,
}

pub fn member_of_kinds(kinds: &[FrameKind]) -> (bool, bool) {
    let is = kinds
        .iter()
        .any(|kind| !matches!(kind, FrameKind::Ping | FrameKind::Repair));
    let must = kinds.iter().any(|kind| {
        !matches!(
            kind,
            FrameKind::Ping | FrameKind::Repair | FrameKind::Datagram
        )
    });
    (is, must)
}

pub fn stripe_size(bdp: usize, mss: usize) -> usize {
    (bdp / mss.max(1)).clamp(STRIPE_MIN, STRIPE_MAX)
}

pub struct SupplyCtx<'a> {
    pub loss: &'a LossShare,
    pub spells_share: f64,
    pub lost_again: f64,
    pub haste_worst: f64,
    pub loss_below: Option<f64>,
}

impl Default for SupplyCtx<'static> {
    fn default() -> Self {
        static LOSS: LossShare = LossShare::ZERO;
        Self {
            loss: &LOSS,
            spells_share: 0.0,
            lost_again: 0.0,
            haste_worst: 0.0,
            loss_below: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PathCaps {
    pub reads312: bool,
    pub max_packet: usize,
    pub overhead: usize,
    pub passes: usize,
    pub drops: usize,
    pub scarce: bool,
    pub tail_repair: bool,
}

impl Default for PathCaps {
    fn default() -> Self {
        Self {
            reads312: false,
            max_packet: 1200,
            overhead: 0,
            passes: 0,
            drops: 0,
            scarce: false,
            tail_repair: true,
        }
    }
}

pub fn whole_coding(loss_share: f64, caps: &PathCaps) -> bool {
    loss_share > WHOLE_FROM
        && (caps.drops == 0 || caps.max_packet.saturating_add(caps.overhead) < caps.drops)
        && caps.passes >= caps.max_packet.saturating_mul(15) / 16
        && caps.reads312
}

pub fn uv_len(mut v: u64) -> usize {
    let mut len = 1;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

pub fn repair_head(first: u64, shorts: bool) -> usize {
    if shorts {
        11
    } else {
        1 + uv_len(first) + 2 + 2 + 4 + 2 + 2
    }
}

pub fn repair_fits(
    longest_own: usize,
    first: u64,
    caps: &PathCaps,
    pto_count: usize,
    shorts: bool,
) -> bool {
    let n = repair_head(first, shorts).saturating_add(longest_own);
    n <= caps.max_packet
        && pto_count < 2
        && (caps.drops == 0 || n.saturating_add(caps.overhead) < caps.drops)
}

#[derive(Debug, Clone)]
pub struct SentMember {
    pub pn: u64,
    pub own: Vec<u8>,
    pub must: bool,
    pub packet_size: usize,
}

#[derive(Debug, Clone)]
pub struct SendStripe {
    pub first: u64,
    pub lane: u8,
    pub brief: bool,
    pub beside: bool,
    pub sooner: bool,
    pub burst: bool,
    pub began_ms: u64,
    pub members: Vec<SentMember>,
    pub span: u64,
    pub size: usize,
    pub m_bytes: usize,
    pub longest: usize,
    pub longest_packet: usize,
    pub closed: bool,
    pub done: bool,
    pub tail: bool,
    pub crowded: bool,
    pub uncut: bool,
    pub ahead: bool,
    pub aim: f64,
    pub poke: usize,
    pub next_r: u32,
    pub fly: usize,
    pub must_count: usize,
    pub got: usize,
    pub rep_got: usize,
    pub rep_fly: usize,
    pub rep_unrecorded: usize,
    pub repair_pns: Vec<u64>,
    pub ride_by_ms: Option<u64>,
    pub sources: Option<Vec<Vec<u8>>>,
    pub e: usize,
    pub queued: bool,
}

impl SendStripe {
    pub fn k(&self) -> usize {
        self.members.len()
    }

    pub fn cut(&self) -> usize {
        if self.uncut {
            1
        } else {
            2
        }
    }

    pub fn missing(&self) -> usize {
        self.k().saturating_sub(self.fly.saturating_add(self.got))
    }

    pub fn need(&self) -> i64 {
        (self.cut().saturating_mul(self.missing()) as i64).saturating_sub(self.rep_got as i64)
    }

    pub fn waited(&self) -> bool {
        self.brief || self.sooner || self.size <= SMALL
    }

    pub fn sure_conf(&self) -> f64 {
        if (self.brief || self.beside || self.size <= SMALL || (self.sooner && self.k() <= 4))
            && !self.crowded
        {
            CERTAIN
        } else {
            SURE
        }
    }

    pub fn settled(&self) -> bool {
        self.closed
            && self.fly == 0
            && (self.missing() == 0
                || (self.must_count == 0 && self.rep_fly == 0 && self.aim == 0.0 && self.poke == 0))
    }

    pub fn symbol_e(&self) -> usize {
        if let Some(sources) = &self.sources {
            symbol_len(sources)
        } else {
            let symbols = split_symbols(
                &self
                    .members
                    .iter()
                    .map(|member| member.own.clone())
                    .collect::<Vec<_>>(),
                self.uncut,
            );
            symbol_len(&symbols)
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Assignment {
    pub first: u64,
    pub index: usize,
    pub brief: bool,
}

pub struct StripeSender {
    stripes: Vec<SendStripe>,
    open: Option<u64>,
    open_brief: Option<u64>,
    supply: Vec<u64>,
    pub last_member: u64,
    pub live: usize,
    pub stripes_closed: u64,
    pub stripe_packets: u64,
}

impl StripeSender {
    pub fn new() -> Self {
        Self {
            stripes: Vec::new(),
            open: None,
            open_brief: None,
            supply: Vec::new(),
            last_member: 0,
            live: 0,
            stripes_closed: 0,
            stripe_packets: 0,
        }
    }

    fn find(&self, first: u64) -> Option<usize> {
        self.stripes.iter().position(|stripe| stripe.first == first)
    }

    pub fn stripe(&self, first: u64) -> Option<&SendStripe> {
        self.find(first).map(|index| &self.stripes[index])
    }

    pub fn stripes(&self) -> &[SendStripe] {
        &self.stripes
    }

    /// Mark a brief stripe crowded (path has no room to make it
    /// certain) before `open_close`/`brief_close` reads it.
    pub fn set_crowded(&mut self, first: u64, crowded: bool) {
        if let Some(index) = self.find(first) {
            self.stripes[index].crowded = crowded;
        }
    }

    pub fn open_first(&self) -> Option<u64> {
        self.open
    }

    pub fn open_brief_first(&self) -> Option<u64> {
        self.open_brief
    }

    pub fn supply_queue(&self) -> &[u64] {
        &self.supply
    }

    /// Which stripe the packet about to be built will belong to,
    /// closing the open stripe first if this packet falls outside
    /// its span/count/lane. Call before encoding the MEMBER frame,
    /// then `add` the built packet. If the packet turns out to
    /// carry nothing stripe-worthy, simply do not call `add`.
    pub fn assignment(
        &mut self,
        pn: u64,
        brief: bool,
        beside: bool,
        lane: u8,
        now_ms: u64,
        caps: &PathCaps,
        lane_loss_share: f64,
        limited: bool,
    ) -> Assignment {
        let is_brief = brief || beside;
        let slot = if is_brief { self.open_brief } else { self.open };
        if let Some(first) = slot {
            let should_close = self.find(first).is_some_and(|index| {
                let stripe = &self.stripes[index];
                pn.saturating_sub(first) >= MAX_STRIPE_SPAN
                    || stripe.members.len() >= STRIPE_MAX
                    || stripe.lane != lane
            });
            if should_close {
                self.open_close(first, now_ms, caps, lane_loss_share, limited);
            }
        }
        let slot = if is_brief { self.open_brief } else { self.open };
        if let Some(first) = slot {
            if let Some(index) = self.find(first) {
                return Assignment {
                    first,
                    index: self.stripes[index].members.len(),
                    brief: is_brief,
                };
            }
        }
        Assignment {
            first: pn,
            index: 0,
            brief: is_brief,
        }
    }

    pub fn add(
        &mut self,
        pn: u64,
        own: Vec<u8>,
        packet_size: usize,
        must: bool,
        brief: bool,
        beside: bool,
        sooner: bool,
        burst: bool,
        lane: u8,
        now_ms: u64,
    ) -> Assignment {
        let is_brief = brief || beside;
        let current = if is_brief { self.open_brief } else { self.open };
        let first = match current {
            Some(first) if first <= pn && self.find(first).is_some() => first,
            _ => {
                let stripe = SendStripe {
                    first: pn,
                    lane,
                    brief,
                    beside,
                    sooner,
                    burst,
                    began_ms: now_ms,
                    members: Vec::new(),
                    span: 0,
                    size: 0,
                    m_bytes: 0,
                    longest: 0,
                    longest_packet: 0,
                    closed: false,
                    done: false,
                    tail: false,
                    crowded: false,
                    uncut: false,
                    ahead: false,
                    aim: 0.0,
                    poke: 0,
                    next_r: 0,
                    fly: 0,
                    must_count: 0,
                    got: 0,
                    rep_got: 0,
                    rep_fly: 0,
                    rep_unrecorded: 0,
                    repair_pns: Vec::new(),
                    ride_by_ms: None,
                    sources: None,
                    e: 0,
                    queued: false,
                };
                let index = self
                    .stripes
                    .binary_search_by_key(&pn, |item| item.first)
                    .unwrap_or_else(|index| index);
                self.stripes.insert(index, stripe);
                if is_brief {
                    self.open_brief = Some(pn);
                } else {
                    self.open = Some(pn);
                }
                self.live = self.live.saturating_add(1);
                pn
            }
        };
        let index = self.find(first).expect("newly selected stripe exists");
        let member_index = self.stripes[index].members.len();
        let own_len = own.len();
        let stripe = &mut self.stripes[index];
        stripe.sooner |= sooner;
        stripe.brief |= brief;
        stripe.beside |= beside;
        stripe.burst |= burst;
        stripe.span = pn.saturating_sub(stripe.first);
        stripe.size = stripe.size.saturating_add(own_len);
        stripe.m_bytes = stripe.m_bytes.saturating_add(packet_size);
        stripe.longest = stripe.longest.max(own_len);
        stripe.longest_packet = stripe.longest_packet.max(packet_size);
        stripe.fly = stripe.fly.saturating_add(1);
        stripe.must_count = stripe.must_count.saturating_add(usize::from(must));
        stripe.members.push(SentMember {
            pn,
            own,
            must,
            packet_size,
        });
        self.last_member = self.last_member.max(pn);
        Assignment {
            first,
            index: member_index,
            brief: is_brief,
        }
    }

    pub fn open_close(
        &mut self,
        first: u64,
        now_ms: u64,
        caps: &PathCaps,
        lane_loss_share: f64,
        limited: bool,
    ) {
        let Some(index) = self.find(first) else {
            return;
        };
        let stripe = &self.stripes[index];
        if stripe.brief {
            self.brief_close(first, now_ms, caps, stripe.crowded);
        } else if stripe.beside {
            let ride = stripe.size <= stripe.k().saturating_mul(caps.max_packet) / 4;
            if ride {
                self.stripes[index].ride_by_ms = Some(now_ms.saturating_add(BRIEF_SPAN_MS));
            }
            self.stripes[index].tail = true;
            let conf = self.stripes[index].sure_conf();
            self.close(first, conf, now_ms, caps, lane_loss_share);
        } else {
            let conf = if limited || stripe.sooner { SURE } else { BULK };
            self.close(first, conf, now_ms, caps, lane_loss_share);
        }
    }

    pub fn brief_close(&mut self, first: u64, now_ms: u64, caps: &PathCaps, crowded: bool) {
        let Some(index) = self.find(first) else {
            return;
        };
        let stripe = &mut self.stripes[index];
        stripe.longest_packet = stripe
            .members
            .iter()
            .map(|member| member.packet_size)
            .max()
            .unwrap_or(0);
        stripe.uncut = !stripe.beside
            && stripe.longest_packet.saturating_add(REPAIR_HEADER)
                <= caps.max_packet.saturating_mul(7) / 8;
        if stripe.longest_packet.saturating_add(REPAIR_HEADER) <= caps.max_packet / 4 {
            stripe.ride_by_ms = Some(now_ms.saturating_add(BRIEF_SPAN_MS));
        }
        stripe.crowded = crowded;
        stripe.tail = !crowded;
        let conf = if crowded { BULK } else { CERTAIN };
        self.close(first, conf, now_ms, caps, 0.0);
    }

    pub fn close(
        &mut self,
        first: u64,
        conf: f64,
        now_ms: u64,
        caps: &PathCaps,
        lane_loss_share: f64,
    ) {
        let Some(index) = self.find(first) else {
            return;
        };
        if self.stripes[index].closed {
            return;
        }
        {
            let stripe = &mut self.stripes[index];
            stripe.closed = true;
            if !stripe.brief {
                stripe.longest = stripe
                    .members
                    .iter()
                    .map(|member| member.own.len())
                    .max()
                    .unwrap_or(0);
                if !stripe.beside {
                    stripe.uncut = stripe.longest > caps.max_packet / 2
                        && whole_coding(lane_loss_share, caps)
                        && repair_fits(stripe.longest, first, caps, 0, caps.reads312);
                }
            }
        }
        if self.open == Some(first) {
            self.open = None;
        }
        if self.open_brief == Some(first) {
            self.open_brief = None;
        }
        self.stripes_closed = self.stripes_closed.saturating_add(1);
        self.stripe_packets = self
            .stripe_packets
            .saturating_add(self.stripes[index].k() as u64);
        if conf > 0.0 {
            self.ahead_supply(first, conf, caps);
        }
        let _ = now_ms;
    }

    pub fn ahead_supply(&mut self, first: u64, conf: f64, caps: &PathCaps) {
        let Some(index) = self.find(first) else {
            return;
        };
        let stripe = &self.stripes[index];
        if !caps.tail_repair || stripe.done || stripe.got == stripe.k() || caps.scarce {
            return;
        }
        self.aim_to(first, conf, true);
    }

    pub fn aim_to(&mut self, first: u64, conf: f64, ahead: bool) {
        let Some(index) = self.find(first) else {
            return;
        };
        let stripe = &mut self.stripes[index];
        if conf > stripe.aim {
            stripe.aim = conf;
            stripe.ahead |= ahead;
        } else if !ahead || stripe.ahead {
            return;
        } else {
            stripe.ahead = true;
        }
        self.queue(first);
    }

    pub fn queue(&mut self, first: u64) {
        let Some(index) = self.find(first) else {
            return;
        };
        if self.stripes[index].queued || self.stripes[index].done {
            return;
        }
        self.supply.push(first);
        let keys: std::collections::HashMap<u64, (bool, bool)> = self
            .stripes
            .iter()
            .map(|s| (s.first, (s.brief, s.waited())))
            .collect();
        self.supply.sort_by(|a, b| {
            let (ba, wa) = keys.get(a).copied().unwrap_or((false, false));
            let (bb, wb) = keys.get(b).copied().unwrap_or((false, false));
            bb.cmp(&ba).then_with(|| wb.cmp(&wa)).then_with(|| a.cmp(b))
        });
        self.stripes[index].queued = true;
    }

    pub fn stripe_full(
        &mut self,
        now_ms: u64,
        bdp: usize,
        mss: usize,
        caps: &PathCaps,
        lane_loss_share: f64,
        limited: bool,
    ) {
        let opens = [self.open, self.open_brief];
        for first in opens.into_iter().flatten() {
            let Some(index) = self.find(first) else {
                continue;
            };
            let stripe = &self.stripes[index];
            let most = if stripe.brief {
                STRIPE_MAX
            } else {
                stripe_size(bdp, mss)
            };
            if stripe.members.len() >= most
                || self.last_member.saturating_add(1).saturating_sub(first) >= MAX_STRIPE_SPAN
            {
                self.open_close(first, now_ms, caps, lane_loss_share, limited);
            }
        }
    }

    pub fn grants(&self, first: u64, poke: usize, fly: usize, ctx: &SupplyCtx<'_>) -> bool {
        let Some(stripe) = self.stripe(first) else {
            return false;
        };
        if poke > 0 {
            return true;
        }
        if stripe.aim <= 0.0
            || fly
                >= 2usize
                    .saturating_mul(stripe.cut())
                    .saturating_mul(stripe.k())
                    .saturating_add(8)
        {
            return false;
        }
        let mut p = ctx
            .loss
            .sized(stripe.tail || stripe.size <= SMALL, stripe.aim >= CERTAIN);
        if stripe.burst && stripe.aim >= CERTAIN {
            p = p.max(ctx.haste_worst).min(MAX_LOSS);
        }
        if stripe.aim < SURE {
            if let Some(lb) = ctx.loss_below {
                p = p.min(lb);
            }
        }
        let need = (stripe.cut().saturating_mul(stripe.missing()) as i64)
            .saturating_sub(stripe.rep_got as i64);
        if stripe.brief {
            p = p.max(ctx.spells_share);
            covered_spells(
                p,
                p.max(ctx.lost_again.min(MAX_LOSS)),
                stripe.cut(),
                need,
                if stripe.ahead { stripe.fly } else { 0 },
                fly,
            ) < stripe.aim
        } else {
            covered_cut(
                p,
                stripe.cut(),
                need,
                if stripe.ahead { stripe.fly } else { 0 },
                fly,
            ) < stripe.aim
        }
    }

    pub fn wants(
        &mut self,
        first: u64,
        ctx: &SupplyCtx<'_>,
        caps: &PathCaps,
        pto_count: usize,
    ) -> bool {
        let Some(index) = self.find(first) else {
            return false;
        };
        if self.stripes[index].done {
            return false;
        }
        if self.stripes[index].brief
            && self.stripes[index].uncut
            && self.stripes[index]
                .longest_packet
                .saturating_add(2 * REPAIR_HEADER)
                > caps.max_packet
        {
            self.give_up(first);
            return false;
        }
        if !self.stripes[index].brief
            && self.stripes[index].uncut
            && !repair_fits(
                self.stripes[index].longest,
                first,
                caps,
                pto_count,
                caps.reads312,
            )
        {
            self.halve(first);
        }
        let poke = self.stripe(first).map_or(0, |stripe| stripe.poke);
        let fly = self.stripe(first).map_or(0, |stripe| stripe.rep_fly);
        if self.grants(first, poke, fly, ctx) {
            true
        } else {
            let stripe = &mut self.stripes[index];
            stripe.aim = 0.0;
            stripe.ahead = false;
            false
        }
    }

    pub fn due_count(&self, first: u64, ctx: &SupplyCtx<'_>) -> usize {
        let Some(stripe) = self.stripe(first) else {
            return 0;
        };
        let mut count = 0;
        for n in 1..=64 {
            let remaining_poke = stripe.poke.saturating_sub(n - 1);
            if !self.grants(
                first,
                remaining_poke,
                stripe.rep_fly.saturating_add(n - 1),
                ctx,
            ) {
                break;
            }
            count += 1;
        }
        count
    }

    pub fn next_repair(&mut self, first: u64, carrier_pn: Option<u64>) -> Option<RepairSymbol> {
        let index = self.find(first)?;
        if !self.stripes[index].closed || self.stripes[index].done || self.stripes[index].k() == 0 {
            return None;
        }
        if self.stripes[index].sources.is_none() {
            let sources = split_symbols(
                &self.stripes[index]
                    .members
                    .iter()
                    .map(|member| member.own.clone())
                    .collect::<Vec<_>>(),
                self.stripes[index].uncut,
            );
            self.stripes[index].e = symbol_len(&sources);
            self.stripes[index].sources = Some(sources);
        }
        let stripe = &mut self.stripes[index];
        let sources = stripe.sources.as_ref()?;
        let r = stripe.next_r;
        stripe.next_r = stripe.next_r.wrapping_add(1);
        stripe.poke = stripe.poke.saturating_sub(1);
        stripe.rep_fly = stripe.rep_fly.saturating_add(1);
        if let Some(pn) = carrier_pn {
            stripe.repair_pns.push(pn);
        } else {
            stripe.rep_unrecorded = stripe.rep_unrecorded.saturating_add(1);
        }
        let (seed, coded) = encode_repair(sources, r);
        Some(RepairSymbol {
            first,
            span: stripe.span,
            k: stripe.k(),
            seed,
            coded,
            brief: stripe.brief,
            uncut: stripe.uncut,
            r,
        })
    }

    pub fn owing(
        &mut self,
        lane: Option<u8>,
        ctx: &SupplyCtx<'_>,
        caps: &PathCaps,
        pto_count: usize,
    ) -> Option<u64> {
        let queued = self.supply.clone();
        for first in queued {
            let Some(index) = self.find(first) else {
                continue;
            };
            if lane.is_some_and(|lane| self.stripes[index].lane != lane) {
                continue;
            }
            if self.wants(first, ctx, caps, pto_count) {
                return Some(first);
            }
            self.supply.retain(|item| *item != first);
            if let Some(index) = self.find(first) {
                self.stripes[index].queued = false;
            }
        }
        None
    }

    pub fn review(
        &mut self,
        first: u64,
        ctx: &SupplyCtx<'_>,
        caps: &PathCaps,
        now_ms: u64,
        lane_loss_share: f64,
    ) {
        let Some(index) = self.find(first) else {
            return;
        };
        if self.stripes[index].done {
            return;
        }
        if self.stripes[index].settled() {
            self.mark_done(first);
            return;
        }
        if self.stripes[index].must_count == 0 || self.stripes[index].missing() == 0 {
            return;
        }
        if !self.stripes[index].closed {
            self.close(first, 0.0, now_ms, caps, lane_loss_share);
        }
        let need = self.stripes[index].need();
        if need <= 0 {
            let stripe = &mut self.stripes[index];
            if stripe.rep_fly == 0 && stripe.fly == 0 && stripe.aim == 0.0 && stripe.poke == 0 {
                stripe.poke = 1;
                self.queue(first);
            }
            return;
        }
        let conf = self.stripes[index].sure_conf();
        let share = ctx.loss.sized(false, false);
        if self.stripes[index].aim < conf
            && covered(share, need, 0, self.stripes[index].rep_fly) < 1.0 - conf
        {
            self.aim_to(first, conf, false);
        }
    }

    pub fn probe(
        &mut self,
        now_ms: u64,
        caps: &PathCaps,
        lane_loss_share: f64,
        ctx: &SupplyCtx<'_>,
    ) -> Option<u64> {
        let first = self
            .stripes
            .iter()
            .find(|stripe| !stripe.done && stripe.must_count > 0 && stripe.got < stripe.k())?
            .first;
        let index = self.find(first)?;
        if !self.stripes[index].closed {
            self.close(first, 0.0, now_ms, caps, lane_loss_share);
        }
        if self.stripes[index].uncut
            && !self.stripes[index].brief
            && !repair_fits(self.stripes[index].longest, first, caps, 0, caps.reads312)
        {
            self.halve(first);
        }
        if self.stripes[index].poke == 0 {
            let stripe = &mut self.stripes[index];
            stripe.poke = 2usize.saturating_mul(stripe.cut());
            while stripe.poke < 16
                && covered(
                    ctx.loss.sized(true, stripe.sure_conf() >= CERTAIN),
                    stripe.cut() as i64,
                    0,
                    stripe.poke,
                ) < stripe.sure_conf()
            {
                stripe.poke += 1;
            }
        }
        self.queue(first);
        Some(first)
    }

    pub fn halve(&mut self, first: u64) {
        if let Some(index) = self.find(first) {
            let stripe = &mut self.stripes[index];
            stripe.uncut = false;
            stripe.sources = None;
            stripe.e = 0;
            stripe.rep_got = 0;
            stripe.rep_fly = 0;
            stripe.rep_unrecorded = 0;
            stripe.repair_pns.clear();
        }
    }

    pub fn give_up(&mut self, first: u64) {
        if let Some(index) = self.find(first) {
            if self.stripes[index].beside {
                return;
            }
            let stripe = &mut self.stripes[index];
            stripe.must_count = 0;
            stripe.aim = 0.0;
            stripe.poke = 0;
        }
    }

    pub fn mark_done(&mut self, first: u64) {
        if let Some(index) = self.find(first) {
            let stripe = &mut self.stripes[index];
            if stripe.done {
                return;
            }
            stripe.done = true;
            stripe.aim = 0.0;
            stripe.poke = 0;
            stripe.sources = None;
            stripe
                .members
                .iter_mut()
                .for_each(|member| member.own.clear());
            self.live = self.live.saturating_sub(1);
            self.supply.retain(|item| *item != first);
        }
    }

    pub fn watermark(&mut self, next_pn: u64) -> u64 {
        while self.stripes.first().is_some_and(|stripe| stripe.done) {
            let first = self.stripes.remove(0).first;
            self.supply.retain(|item| *item != first);
        }
        self.stripes.first().map_or(next_pn, |stripe| stripe.first)
    }

    pub fn apply_held(&mut self, first: u64, whole: bool, packets: usize, repairs: usize) {
        if let Some(index) = self.find(first) {
            let stripe = &mut self.stripes[index];
            stripe.got = if whole {
                stripe.k()
            } else {
                packets.min(stripe.k())
            };
            stripe.rep_got = repairs;
        }
    }

    pub fn apply_settled(&mut self, settled: u64) {
        for stripe in &mut self.stripes {
            stripe.fly = stripe
                .members
                .iter()
                .filter(|member| member.pn >= settled)
                .count();
            // Repairs whose carrier packet number was not recorded
            // never settle here (conservative: they stay in flight).
            stripe.rep_fly = stripe
                .repair_pns
                .iter()
                .filter(|pn| **pn >= settled)
                .count()
                .saturating_add(stripe.rep_unrecorded);
        }
    }

    pub fn quiet_close_all(
        &mut self,
        now_ms: u64,
        caps: &PathCaps,
        lane_loss_share: f64,
        limited: bool,
        held: bool,
    ) -> Vec<u64> {
        let mut affected = Vec::new();
        if let Some(first) = self.open {
            let sooner = self.stripe(first).is_some_and(|stripe| stripe.sooner);
            self.close(first, 0.0, now_ms, caps, lane_loss_share);
            if held {
                self.ahead_supply(first, if limited || sooner { SURE } else { BULK }, caps);
                if let Some(index) = self.find(first) {
                    self.stripes[index].tail = true;
                }
            }
            affected.push(first);
        }
        if !held {
            let firsts: Vec<u64> = self
                .stripes
                .iter()
                .filter(|stripe| stripe.closed && !stripe.done)
                .map(|stripe| stripe.first)
                .collect();
            for first in firsts {
                if let Some(index) = self.find(first) {
                    self.stripes[index].tail = true;
                    let conf = self.stripes[index].sure_conf();
                    self.ahead_supply(first, conf, caps);
                }
                if !affected.contains(&first) {
                    affected.push(first);
                }
            }
        }
        affected
    }

    pub fn certainty(&mut self, caps: &PathCaps) -> bool {
        let firsts: Vec<u64> = self
            .stripes
            .iter()
            .filter(|stripe| stripe.tail && !stripe.done && !stripe.crowded)
            .map(|stripe| stripe.first)
            .collect();
        for first in &firsts {
            self.ahead_supply(*first, CERTAIN, caps);
        }
        !firsts.is_empty()
    }

    pub fn brief_expired(&mut self, now_ms: u64) {
        let firsts: Vec<u64> = self
            .stripes
            .iter()
            .filter(|stripe| {
                stripe.brief
                    && self.open_brief != Some(stripe.first)
                    && (stripe.done || now_ms.saturating_sub(stripe.began_ms) > DATAGRAM_LIFE_MS)
            })
            .map(|stripe| stripe.first)
            .collect();
        for first in firsts {
            self.give_up(first);
        }
    }
}

pub struct BriefClock {
    at_ms: Option<u64>,
    // f64: upstream decays a Duration by 1/16; integer ms would
    // stick at 8 (8 - 8/16 == 8) and close every brief stripe at once.
    gap_ms: f64,
}

impl Default for BriefClock {
    fn default() -> Self {
        Self::new()
    }
}

impl BriefClock {
    pub fn new() -> Self {
        Self {
            at_ms: None,
            gap_ms: 0.0,
        }
    }

    /// When the open brief stripe begun at `began_ms` should close,
    /// a datagram having gone at `now_ms` (upstream `briefEnd`).
    pub fn end(&mut self, began_ms: u64, now_ms: u64) -> u64 {
        let span = BRIEF_SPAN_MS as f64;
        let mut gap = span;
        if let Some(at) = self.at_ms {
            gap = (now_ms.saturating_sub(at) as f64).min(span);
        }
        self.at_ms = Some(now_ms);
        self.gap_ms = gap.max(self.gap_ms - self.gap_ms / 16.0);
        let end = began_ms.saturating_add(BRIEF_SPAN_MS);
        if self.gap_ms >= span || now_ms as f64 + self.gap_ms > end as f64 {
            return now_ms;
        }
        let quiet = now_ms as f64 + 2.0 * self.gap_ms;
        if quiet < end as f64 {
            quiet.ceil() as u64
        } else {
            end
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct HasteView {
    pub queue_ms: f64,
    pub srtt_ms: f64,
    pub mss: usize,
    pub bandwidth: f64,
}

#[derive(Debug, Clone, Copy)]
pub struct Fared {
    pub speed: f64,
    pub lost: f64,
    pub bytes: usize,
}

pub struct Haste {
    pub rate: f64,
    pub held: bool,
    pub after: usize,
    pub well: usize,
    pub ill: usize,
    pub again: f64,
    pub past: Vec<Fared>,
    pub on: bool,
    pub over: bool,
    pub more: bool,
    pub pace: f64,
    pub at_ms: u64,
    pub last_ms: u64,
    pub n: usize,
    pub bytes: usize,
    pub trail: usize,
    pub behind: usize,
    pub told: usize,
    pub gone: f64,
    pub queue_ms: f64,
}

impl Default for Haste {
    fn default() -> Self {
        Self {
            rate: 0.0,
            held: false,
            after: 0,
            well: 0,
            ill: 0,
            again: 0.0,
            past: Vec::new(),
            on: false,
            over: false,
            more: false,
            pace: 0.0,
            at_ms: 0,
            last_ms: 0,
            n: 0,
            bytes: 0,
            trail: 0,
            behind: 0,
            told: 0,
            gone: 0.0,
            queue_ms: -1.0,
        }
    }
}

impl Haste {
    pub fn worst(&self) -> f64 {
        self.past
            .iter()
            .filter(|fared| fared.speed <= self.pace * START_GAIN)
            .map(|fared| fared.lost)
            .fold(0.0, f64::max)
    }

    pub fn begin(&mut self, rate: f64, first: f64, now_ms: u64) {
        self.on = true;
        self.over = false;
        self.more = false;
        self.at_ms = now_ms;
        self.last_ms = now_ms;
        self.n = 0;
        self.bytes = 0;
        self.trail = 0;
        self.behind = 0;
        self.told = 0;
        self.gone = 0.0;
        self.queue_ms = -1.0;

        let known = self.rate;
        if known == 0.0 {
            self.pace = rate.max(first);
        } else if self.again > 0.0 {
            self.pace = self.again;
            self.more = true;
        } else if !self.held {
            self.pace = rate.max(START_GAIN * known);
            self.more = true;
        } else if self.well >= self.after {
            self.pace = HASTE_MORE * known;
            self.more = true;
        } else {
            self.pace = known;
        }
    }

    pub fn sent(&mut self, size: usize, data: bool, now_ms: u64) {
        self.trail = self.trail.saturating_add(1);
        self.behind = self.behind.saturating_add(size);
        if data {
            self.n = self.n.saturating_add(self.trail);
            self.bytes = self.bytes.saturating_add(self.behind);
            self.last_ms = now_ms;
            self.trail = 0;
            self.behind = 0;
        }
    }

    pub fn fates(&mut self, n: usize, lost: usize, view: &HasteView) {
        if !self.on || self.told >= self.n || n == 0 {
            return;
        }
        if self.queue_ms < 0.0 {
            self.queue_ms = view.queue_ms;
        }
        let of = n.min(self.n.saturating_sub(self.told));
        self.told = self.told.saturating_add(of);
        self.gone += lost as f64 * of as f64 / n as f64;
        self.judge(view);
    }

    pub fn end(&mut self, view: &HasteView) {
        if self.on && !self.over {
            self.over = true;
            self.judge(view);
        }
    }

    pub fn judge(&mut self, view: &HasteView) {
        if !self.on || !self.over || self.told < self.n {
            return;
        }
        self.on = false;
        let came_bytes = self.bytes as f64 * (self.n as f64 - self.gone) / self.n.max(1) as f64;
        if came_bytes < (10usize.saturating_mul(view.mss)) as f64 {
            return;
        }
        let took_ms = (self.last_ms.saturating_sub(self.at_ms) as f64)
            .max(self.bytes as f64 / self.pace * 1000.0);
        if took_ms <= 0.0 {
            return;
        }
        let went = self.bytes as f64 / (took_ms / 1000.0);
        let share = self.gone / self.n.max(1) as f64;
        let own = self.own(went, share);
        self.past.push(Fared {
            speed: went,
            lost: share,
            bytes: self.bytes,
        });
        if self.past.len() > 16 {
            self.past.remove(0);
        }
        let mut grew = view.queue_ms - self.queue_ms;
        if grew < 1.0_f64.max(took_ms / 4.0) {
            grew = 0.0;
        }
        let denominator = 1.0 - own.min(0.8);
        let through = (((1.0 - share) / denominator).min(1.0)) * took_ms / (took_ms + grew);
        let came = (went * through).max(view.bandwidth);
        let whole = through >= 1.0 / HASTE_MORE;
        let brief = took_ms < view.srtt_ms / 32.0;
        if whole && went < self.pace / HASTE_MORE {
            return;
        }
        self.ill = self.ill.saturating_add(1);
        if whole {
            self.ill = 0;
        }
        if !self.held && whole {
            self.again = 0.0;
            if !brief {
                self.rate = came;
            } else if self.rate == 0.0 {
                self.rate = came / START_GAIN;
            }
        } else if !self.held && self.ill < 2 {
            self.again = self.pace;
        } else if !self.held {
            self.held = true;
            self.after = 1;
            self.set(came);
        } else if self.more && whole && came > self.rate * (1.0 + HASTE_MORE) / 2.0 {
            self.after = 1;
            self.set(came);
        } else if self.more {
            self.after = (2 * self.after).min(64);
            self.well = 0;
            self.ill = 0;
        } else if self.ill > 2 || (self.ill > 1 && self.well == 0) {
            self.set(came);
        } else if whole && !brief {
            self.well = self.well.saturating_add(1);
        }
    }

    pub fn own(&self, speed: f64, share: f64) -> f64 {
        let mut slower: f64 = 1.0;
        let mut faster: f64 = 1.0;
        for fared in &self.past {
            if fared.speed * HASTE_MORE <= speed {
                slower = slower.min(fared.lost);
            } else if fared.speed >= speed * HASTE_MORE && fared.bytes >= self.bytes {
                faster = faster.min(fared.lost);
            }
        }
        if faster < 1.0 && share >= faster / HASTE_MORE {
            share
        } else if slower < 1.0 {
            slower
        } else {
            0.0
        }
    }

    fn set(&mut self, rate: f64) {
        self.rate = rate;
        self.again = 0.0;
        self.well = 0;
        self.ill = 0;
    }
}

pub const FIRST_BURST: usize = 256 << 10;
pub const HASTE_MORE: f64 = 1.25;
pub const START_GAIN: f64 = 2.885;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldReport {
    pub first: u64,
    pub whole: bool,
    pub packets: usize,
    pub repairs: usize,
}

#[derive(Debug, Clone, Default)]
pub struct RecvSlot {
    pub b: Option<Vec<u8>>,
    pub first: u64,
    pub index: u32,
    pub got: bool,
}

struct RecvBlock {
    slots: [RecvSlot; 64],
}

pub struct RecvStore {
    base: u64,
    blocks: Vec<Option<RecvBlock>>,
    held: usize,
}

impl RecvStore {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            blocks: Vec::new(),
            held: 0,
        }
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn held_bytes(&self) -> usize {
        self.held
    }

    fn block_idx(&self, pn: u64) -> u64 {
        pn / 64 - self.base / 64
    }

    pub fn slot(&self, pn: u64) -> Option<&RecvSlot> {
        if pn < self.base {
            return None;
        }
        let bi = self.block_idx(pn) as usize;
        self.blocks
            .get(bi)
            .and_then(Option::as_ref)
            .map(|b| &b.slots[(pn % 64) as usize])
    }

    pub fn got(&self, pn: u64) -> bool {
        pn < self.base || self.slot(pn).map(|s| s.got).unwrap_or(false)
    }

    pub fn put(&mut self, pn: u64, b: Option<Vec<u8>>, first: u64, index: u32) -> bool {
        if pn < self.base {
            return true;
        }
        if pn - self.base >= MAX_RECV_SPAN {
            return false;
        }

        let bi = self.block_idx(pn) as usize;
        if bi >= self.blocks.len() {
            self.blocks.resize_with(bi + 1, || None);
        }
        if self.blocks[bi].is_none() {
            self.blocks[bi] = Some(RecvBlock {
                slots: std::array::from_fn(|_| RecvSlot::default()),
            });
        }

        let slot = &mut self.blocks[bi].as_mut().unwrap().slots[(pn % 64) as usize];
        if !slot.got {
            if let Some(ref bytes) = b {
                self.held += bytes.len();
            }
            *slot = RecvSlot {
                b,
                first,
                index,
                got: true,
            };
        }
        true
    }

    pub fn free(&mut self, pn: u64) {
        if pn < self.base {
            return;
        }
        let bi = self.block_idx(pn) as usize;
        if let Some(Some(block)) = self.blocks.get_mut(bi) {
            let slot = &mut block.slots[(pn % 64) as usize];
            if let Some(bytes) = slot.b.take() {
                self.held = self.held.saturating_sub(bytes.len());
            }
        }
    }

    pub fn advance(&mut self, w: u64) {
        if w <= self.base {
            return;
        }

        let old_base = self.base;
        let end_idx = w / 64 - old_base / 64;
        // Include the partial block w falls in; only whole blocks
        // before it are dropped below.
        let stop = (end_idx + 1).min(self.blocks.len() as u64);
        for bi in 0..stop as usize {
            if let Some(block) = self.blocks[bi].as_mut() {
                let block_first = (old_base / 64 + bi as u64) * 64;
                let from = old_base.saturating_sub(block_first).min(64) as usize;
                let to = w.saturating_sub(block_first).min(64) as usize;
                for slot in &mut block.slots[from..to] {
                    if let Some(bytes) = slot.b.take() {
                        self.held = self.held.saturating_sub(bytes.len());
                    }
                }
            }
        }

        let drop_count = (w / 64 - old_base / 64).min(self.blocks.len() as u64) as usize;
        self.blocks.drain(..drop_count);
        self.base = w;
    }

    pub fn whole_from_base(&self) -> u64 {
        let mut pn = self.base;
        loop {
            match self.slot(pn) {
                Some(slot) if slot.got && slot.b.is_none() => pn += 1,
                _ => return pn,
            }
        }
    }

    pub fn next_missing(&self, top: u64) -> u64 {
        let mut pn = self.base.max(1);
        while pn <= top && self.got(pn) {
            pn += 1;
        }
        pn
    }
}

#[derive(Debug, Clone)]
pub struct RecvSet {
    pub brief: bool,
    pub uncut: bool,
    pub first: u64,
    pub span: u64,
    pub k: usize,
    pub e: usize,
    pub got: usize,
    pub next: usize,
    pub path: u8,
    pub whole: bool,
    pub repairs: Vec<(u32, Vec<u8>)>,
    pub last: u64,
    pub end: u64,
    pub bare: bool,
}

#[derive(Debug, Default)]
pub struct RecvOutcome {
    pub accepted: bool,
    pub duplicate: bool,
    /// When `became_whole` is set by a rebuild: one entry per member
    /// index, the rebuilt own part for members that were missing and
    /// empty for members that arrived. Empty otherwise. The caller
    /// parses each non-empty own part and calls `note_rebuilt(pn)`.
    pub rebuilt: Vec<Vec<u8>>,
    pub became_whole: Option<u64>,
}

pub struct StripeReceiver {
    store: RecvStore,
    sets: Vec<RecvSet>,
    conn_window: u64,
    pub repairs_in: u64,
    pub repairs_late: u64,
    pub repairs_over: u64,
    pub ack_now: bool,
    pub news: bool,
    pub tell_whole: usize,
    top: u64,
}

impl StripeReceiver {
    pub fn new(conn_window: u64) -> Self {
        Self::with_base(conn_window, 1)
    }

    pub fn with_base(conn_window: u64, base: u64) -> Self {
        Self {
            store: RecvStore::new(base),
            sets: Vec::new(),
            conn_window,
            repairs_in: 0,
            repairs_late: 0,
            repairs_over: 0,
            ack_now: false,
            news: false,
            tell_whole: 0,
            top: 0,
        }
    }

    pub fn base(&self) -> u64 {
        self.store.base()
    }

    pub fn held_bytes(&self) -> usize {
        self.store.held_bytes()
    }

    pub fn sets(&self) -> &[RecvSet] {
        &self.sets
    }

    pub fn recv_cap(&self) -> usize {
        2usize
            .saturating_mul(self.conn_window as usize)
            .saturating_add(4 << 20)
    }

    pub fn top(&self) -> u64 {
        self.top
    }

    /// First packet number at/after the watermark that has not
    /// arrived (or been rebuilt): the TALLY `next` value. Everything
    /// below it is contiguous.
    pub fn next_missing(&self) -> u64 {
        self.store.next_missing(self.top)
    }

    fn find_set(&self, first: u64) -> Result<usize, usize> {
        self.sets.binary_search_by_key(&first, |s| s.first)
    }

    fn set_fits(&self, first: u64, last: u64) -> bool {
        if last >= self.store.base().saturating_add(MAX_RECV_SPAN) {
            return false;
        }
        self.find_set(first).is_ok()
            || self.sets.len() < MAX_RECV_SETS
            || self.sets.first().map(|s| first < s.first).unwrap_or(false)
    }

    fn set_of(&mut self, first: u64, brief: bool) -> usize {
        match self.find_set(first) {
            Ok(idx) => idx,
            Err(idx) => {
                self.sets.insert(
                    idx,
                    RecvSet {
                        brief,
                        uncut: false,
                        first,
                        span: 0,
                        k: 0,
                        e: 0,
                        got: 0,
                        next: 0,
                        path: 0,
                        whole: false,
                        repairs: Vec::new(),
                        last: first,
                        end: 0,
                        bare: false,
                    },
                );
                idx
            }
        }
    }

    pub fn advance_watermark(&mut self, w: u64) {
        if w <= self.store.base() {
            return;
        }
        self.store.advance(w);
        let idx = self.sets.partition_point(|s| s.first < w);
        self.sets.drain(..idx);
    }

    pub fn on_member(
        &mut self,
        pn: u64,
        packet: Vec<u8>,
        first: u64,
        index: usize,
        brief: bool,
        path: u8,
        copy: bool,
        reads312: bool,
    ) -> RecvOutcome {
        if self.store.got(pn) {
            return RecvOutcome {
                accepted: true,
                duplicate: true,
                ..RecvOutcome::default()
            };
        }
        if index >= STRIPE_MAX
            || first == 0
            || first > pn
            || self.store.held_bytes() > self.recv_cap()
            || !self.set_fits(first, pn)
        {
            return RecvOutcome::default();
        }
        if !self.store.put(pn, Some(packet), first, index as u32) {
            return RecvOutcome::default();
        }

        self.top = self.top.max(pn);
        let idx = self.set_of(first, brief);
        self.sets[idx].got += 1;

        let mut begun = false;
        if !copy {
            if reads312 {
                self.sets[idx].path = path;
            }
            begun = self.sets[idx].next == 0;
            if index >= self.sets[idx].next {
                self.sets[idx].next = index + 1;
                self.sets[idx].last = pn;
            }
        }
        if begun {
            self.set_begun(idx);
        }

        self.set_bare(first);
        let (rebuilt, became_whole) = self.set_try(first);
        RecvOutcome {
            accepted: true,
            duplicate: false,
            rebuilt,
            became_whole,
        }
    }

    pub fn on_plain(&mut self, pn: u64) -> bool {
        if self.store.got(pn) {
            return false;
        }
        if !self.store.put(pn, None, 0, 0) {
            return false;
        }
        self.top = self.top.max(pn);
        true
    }

    pub fn note_rebuilt(&mut self, pn: u64) -> bool {
        if self.store.got(pn) {
            return false;
        }
        if !self.store.put(pn, None, 0, 0) {
            return false;
        }
        self.top = self.top.max(pn);
        true
    }

    pub fn on_repair(&mut self, rep: &RepairSymbol) -> RecvOutcome {
        self.repairs_in += 1;
        let first = rep.first;

        if first != 0 && first < self.store.base() {
            self.repairs_late += 1;
        }
        if rep.k == 0
            || rep.k > STRIPE_MAX
            || rep.span >= MAX_STRIPE_SPAN
            || rep.k as u64 > rep.span + 1
            || rep.coded.is_empty()
            || first < self.store.base()
            || first == 0
            || !self.set_fits(first, first.saturating_add(rep.span))
        {
            return RecvOutcome::default();
        }

        let existing = self.find_set(first).ok();
        if existing.is_none() && first < self.store.next_missing(self.top)
            || existing.map(|idx| self.sets[idx].whole).unwrap_or(false)
        {
            self.repairs_late += 1;
            if rep.brief {
                self.news = true;
            } else {
                self.report_whole();
            }
            return RecvOutcome {
                accepted: true,
                ..RecvOutcome::default()
            };
        }

        let idx = self.set_of(first, rep.brief);
        if self.sets[idx].uncut && !rep.uncut && !rep.brief {
            self.sets[idx].k = 0;
            self.sets[idx].repairs.clear();
        }

        if self.sets[idx].k == 0 {
            self.sets[idx].span = rep.span;
            self.sets[idx].k = rep.k;
            self.sets[idx].e = rep.coded.len();
            self.sets[idx].uncut = rep.uncut;
        } else if self.sets[idx].span != rep.span
            || self.sets[idx].k != rep.k
            || self.sets[idx].e != rep.coded.len()
            || self.sets[idx].uncut != rep.uncut
        {
            return RecvOutcome::default();
        }

        if self.sets[idx].repairs.len() >= 2 * rep.k + 8 {
            return RecvOutcome::default();
        }
        self.sets[idx].repairs.push((rep.seed, rep.coded.clone()));
        let (rebuilt, became_whole) = self.set_try(first);
        RecvOutcome {
            accepted: true,
            duplicate: false,
            rebuilt,
            became_whole,
        }
    }

    fn gather(&self, set: &RecvSet) -> Option<(Vec<Option<Vec<u8>>>, usize)> {
        let mut have = vec![None; set.k];
        let mut missing = set.k;
        for pn in set.first..=set.first.saturating_add(set.span) {
            let Some(slot) = self.store.slot(pn) else {
                continue;
            };
            if slot.got && slot.first == set.first && (slot.index as usize) < set.k {
                let index = slot.index as usize;
                if have[index].is_none() {
                    match &slot.b {
                        None => return None,
                        Some(bytes) => {
                            have[index] = Some(own_part_of(bytes).to_vec());
                            missing -= 1;
                        }
                    }
                }
            }
        }
        Some((have, missing))
    }

    fn set_try(&mut self, first: u64) -> (Vec<Vec<u8>>, Option<u64>) {
        let Ok(idx) = self.find_set(first) else {
            return (Vec::new(), None);
        };
        if self.sets[idx].k == 0 || self.sets[idx].whole {
            return (Vec::new(), None);
        }

        let cut = if self.sets[idx].uncut { 1 } else { 2 };
        let missing0 = self.sets[idx].k.saturating_sub(self.sets[idx].got);
        if self.sets[idx].bare {
            if missing0 == 0 {
                self.set_whole(first);
                return (Vec::new(), Some(first));
            }
            return (Vec::new(), None);
        }
        if missing0 > 0 && self.sets[idx].repairs.len() < cut * missing0 {
            return (Vec::new(), None);
        }

        let Some((have, missing)) = self.gather(&self.sets[idx]) else {
            return (Vec::new(), None);
        };
        if missing == 0 {
            self.repairs_over += self.sets[idx].repairs.len() as u64;
            self.set_whole(first);
            return (Vec::new(), Some(first));
        }
        if self.sets[idx].repairs.len() < cut * missing {
            return (Vec::new(), None);
        }

        let k = self.sets[idx].k;
        let uncut = self.sets[idx].uncut;
        let e = self.sets[idx].e;
        let repairs = self.sets[idx].repairs.clone();
        let mut sources = vec![None; cut * k];
        for (i, own) in have.into_iter().enumerate() {
            if let Some(own) = own {
                if uncut {
                    sources[i] = Some(own);
                } else {
                    let h = (own.len() + 1) / 2;
                    sources[2 * i] = Some(own[..h].to_vec());
                    sources[2 * i + 1] = Some(own[h..].to_vec());
                }
            }
        }

        let Some(pieces) = rebuild(&sources, &repairs, e) else {
            return (Vec::new(), None);
        };

        self.repairs_over += repairs.len().saturating_sub(cut * missing) as u64;
        self.set_whole(first);

        let mut rebuilt = vec![Vec::new(); k];
        for (symbol_index, bytes) in pieces {
            if uncut {
                if symbol_index < k {
                    rebuilt[symbol_index] = bytes;
                }
            } else {
                let packet_index = symbol_index / 2;
                if packet_index < k {
                    rebuilt[packet_index].extend_from_slice(&bytes);
                }
            }
        }
        (rebuilt, Some(first))
    }

    fn set_free(&mut self, first: u64, last: u64) {
        let end = last.min(first.saturating_add(MAX_STRIPE_SPAN));
        for pn in first..=end {
            if self
                .store
                .slot(pn)
                .map(|s| s.first == first)
                .unwrap_or(false)
            {
                self.store.free(pn);
            }
        }
    }

    fn set_whole(&mut self, first: u64) {
        let Ok(idx) = self.find_set(first) else {
            return;
        };
        let span = self.sets[idx].span;
        let rebuilt_flag = self.sets[idx].got < self.sets[idx].k;
        self.set_free(first, first.saturating_add(span));
        if let Ok(idx) = self.find_set(first) {
            self.sets[idx].whole = true;
            self.sets[idx].repairs.clear();
            if self.sets[idx].brief {
                if rebuilt_flag {
                    self.ack_now = true;
                    self.news = true;
                }
            } else {
                self.report_whole();
            }
        }
    }

    fn report_whole(&mut self) {
        self.tell_whole = REPORT_REPEAT;
        self.ack_now = true;
        self.news = true;
    }

    fn set_begun(&mut self, idx: usize) {
        let path = self.sets[idx].path;
        let brief = self.sets[idx].brief;
        let first = self.sets[idx].first;
        for j in (0..idx).rev() {
            if self.sets[j].path == path && self.sets[j].brief == brief && self.sets[j].next > 0 {
                self.sets[j].end = first;
                let previous_first = self.sets[j].first;
                self.set_bare(previous_first);
                return;
            }
        }
    }

    fn set_bare(&mut self, first: u64) {
        let Ok(idx) = self.find_set(first) else {
            return;
        };
        let set = &self.sets[idx];
        if set.end == 0 || set.bare || set.whole || set.got < set.next {
            return;
        }
        let last = set.last;
        let end = set.end;
        for pn in last.saturating_add(1)..end {
            match self.store.slot(pn) {
                // Every number up to the next stripe must be here
                // and none of them this stripe's own (a copy says
                // nothing of the places before it).
                Some(slot) if slot.got && slot.first != first => {}
                _ => return,
            }
        }
        self.sets[idx].bare = true;
        self.set_free(first, last);
    }

    fn sets_below(&mut self, next: u64) {
        let n = self.sets.partition_point(|s| s.first <= next);
        let mut after = [0u32; 2];
        let mut kept_rev = Vec::new();
        let mut free = Vec::new();

        for set in self.sets[..n].iter().rev() {
            let kind = set.brief as usize;
            let bit = 1u32.checked_shl(set.path as u32).unwrap_or(0);
            let redundant = set.next > 0 && after[kind] & bit != 0;
            if !redundant {
                kept_rev.push(set.clone());
            } else {
                free.push((set.first, next.saturating_sub(1)));
            }
            if set.next > 0 {
                after[kind] |= bit;
            }
        }

        for (first, last) in free {
            self.set_free(first, last);
        }
        kept_rev.reverse();
        let mut new_sets = kept_rev;
        new_sets.extend_from_slice(&self.sets[n..]);
        self.sets = new_sets;
    }

    pub fn held_report(&mut self, max_named: usize) -> (Vec<HeldReport>, bool) {
        let next = self.store.next_missing(self.top);
        self.sets_below(next);
        let named: Vec<HeldReport> = self
            .sets
            .iter()
            .take(max_named)
            .map(|s| HeldReport {
                first: s.first,
                whole: s.whole,
                packets: s.got,
                repairs: s.repairs.len(),
            })
            .collect();
        let more = named.len() < self.sets.len();
        (named, more)
    }
}

pub fn report_times(loss_sized: f64) -> usize {
    let mut n = 1;
    let mut miss = loss_sized;
    while miss > 0.03 && n < 16 {
        miss *= loss_sized;
        n += 1;
    }
    n
}

pub fn report_gap_ms(rtt_ms: f64) -> f64 {
    (rtt_ms / 16.0).clamp(2.0, 20.0)
}

#[cfg(test)]
mod tests_receiver {
    use super::*;

    fn own_packet(pn: u64, len: usize) -> Vec<u8> {
        // Own part: pn uv (nonzero first byte) | below uv | payload.
        let mut packet = vec![pn as u8, 0];
        packet.resize(len.max(8), pn as u8);
        packet
    }

    fn make_repairs(packets: &[Vec<u8>], uncut: bool, count: usize) -> Vec<RepairSymbol> {
        let split = split_symbols(packets, uncut);
        let mut repairs = Vec::new();
        for seed in 0..count {
            let (actual_seed, coded) = encode_repair(&split, seed as u32);
            repairs.push(RepairSymbol {
                first: 1,
                span: packets.len() as u64 - 1,
                k: packets.len(),
                seed: actual_seed,
                coded,
                brief: false,
                uncut,
                r: seed as u32,
            });
        }
        repairs
    }

    #[test]
    fn duplicate_member_does_not_increase_count() {
        let mut receiver = StripeReceiver::new(1024);
        let packet = own_packet(1, 100);
        assert!(
            receiver
                .on_member(1, packet.clone(), 1, 0, false, 0, false, false)
                .accepted
        );
        assert!(
            receiver
                .on_member(1, packet, 1, 0, false, 0, false, false)
                .duplicate
        );
        assert_eq!(receiver.sets()[0].got, 1);
    }

    #[test]
    fn watermark_frees_held_bytes_and_drops_sets() {
        let mut receiver = StripeReceiver::new(1024);
        let packet = own_packet(1, 120);
        receiver.on_member(1, packet, 1, 0, false, 0, false, false);
        assert_eq!(receiver.held_bytes(), 120);
        receiver.advance_watermark(2);
        assert_eq!(receiver.held_bytes(), 0);
        assert!(receiver.sets().is_empty());
    }

    #[test]
    fn half_symbols_rebuild_two_missing_members() {
        let packets: Vec<Vec<u8>> = (1..=8)
            .map(|pn| own_packet(pn, 100 + pn as usize * 7))
            .collect();
        let mut receiver = StripeReceiver::new(4096);

        for (i, packet) in packets.iter().enumerate() {
            if i != 1 && i != 4 {
                receiver.on_member(i as u64 + 1, packet.clone(), 1, i, false, 0, false, false);
            }
        }

        let repairs = make_repairs(&packets, false, 4);
        let mut result = RecvOutcome::default();
        for repair in &repairs {
            result = receiver.on_repair(repair);
            if result.became_whole.is_some() {
                break;
            }
        }

        assert_eq!(result.became_whole, Some(1));
        assert_eq!(result.rebuilt[1], packets[1]);
        assert_eq!(result.rebuilt[4], packets[4]);
        let (reports, _) = receiver.held_report(8);
        assert!(reports.iter().any(|r| r.first == 1 && r.whole));
    }

    #[test]
    fn uncut_rebuilds_one_missing_member() {
        let packets: Vec<Vec<u8>> = (1..=4)
            .map(|pn| own_packet(pn, 120 + pn as usize * 9))
            .collect();
        let mut receiver = StripeReceiver::new(4096);

        for (i, packet) in packets.iter().enumerate() {
            if i != 2 {
                receiver.on_member(i as u64 + 1, packet.clone(), 1, i, false, 0, false, false);
            }
        }

        let repair = make_repairs(&packets, true, 1).remove(0);
        let result = receiver.on_repair(&repair);
        assert_eq!(result.became_whole, Some(1));
        assert_eq!(result.rebuilt[2], packets[2]);
    }

    #[test]
    fn repair_after_watermark_is_late() {
        let mut receiver = StripeReceiver::new(1024);
        receiver.advance_watermark(2);
        let repair = RepairSymbol {
            first: 1,
            span: 0,
            k: 1,
            seed: 0,
            coded: vec![1],
            brief: false,
            uncut: true,
            r: 0,
        };
        let result = receiver.on_repair(&repair);
        assert!(!result.accepted);
        assert_eq!(receiver.repairs_late, 1);
    }
}

#[cfg(test)]
mod tests_stripe_mock {
    use super::*;

    fn caps() -> PathCaps {
        PathCaps {
            reads312: true,
            max_packet: 1200,
            overhead: 40,
            passes: 1200,
            drops: 0,
            scarce: false,
            tail_repair: true,
        }
    }

    fn own(pn: u64, len: usize) -> Vec<u8> {
        let mut v = vec![(pn % 251 + 1) as u8, 0];
        v.extend_from_slice(&pn.to_be_bytes());
        v.resize(len.max(10), 0);
        for i in 10..v.len() {
            v[i] = (pn.wrapping_mul(31).wrapping_add(i as u64)) as u8;
        }
        v
    }

    fn fill(sender: &mut StripeSender, start: u64, count: u64, len: usize) {
        for pn in start..start + count {
            let a = sender.assignment(pn, false, false, 0, pn, &caps(), 0.0, false);
            let got = sender.add(
                pn,
                own(pn, len),
                len,
                true,
                false,
                false,
                false,
                false,
                0,
                pn,
            );
            assert_eq!(a.first, got.first);
            assert_eq!(a.index, got.index);
        }
    }

    #[test]
    fn golden_seed_and_coefficients() {
        assert_eq!(repair_seed(0, 0), 0);
        assert_eq!(repair_seed(0, 1), 0x34c2_cb2c);
        assert_eq!(repair_seed(0, 2), 0x6506_83e7);
        assert_eq!(
            coefficients_mixed(repair_seed(0, 1), 16),
            vec![77, 183, 233, 46, 238, 230, 51, 151, 23, 122, 253, 155, 222, 117, 81, 116]
        );
    }

    #[test]
    fn grouping_size_span_and_lane_rollover() {
        assert_eq!(stripe_size(10_000, 1200), 64);
        assert_eq!(stripe_size(1200 * 100, 1200), 100);
        assert_eq!(stripe_size(1200 * 1000, 1200), 256);
        assert_eq!(member_of_kinds(&[FrameKind::Ping]), (false, false));
        assert_eq!(member_of_kinds(&[FrameKind::Repair]), (false, false));
        assert_eq!(member_of_kinds(&[FrameKind::Datagram]), (true, false));
        assert_eq!(
            member_of_kinds(&[FrameKind::Datagram, FrameKind::Other]),
            (true, true)
        );

        let mut sender = StripeSender::new();
        fill(&mut sender, 1, 260, 100);
        assert_eq!(sender.stripes().len(), 2);
        assert_eq!(sender.stripes()[0].first, 1);
        assert_eq!(sender.stripes()[0].k(), 256);
        assert!(sender.stripes()[0].closed);
        assert_eq!(sender.stripes()[1].first, 257);
        assert_eq!(sender.stripes()[1].k(), 4);
        assert_eq!(sender.watermark(261), 1);

        // Span rollover: next pn outside first+1024 closes the stripe.
        let mut sender = StripeSender::new();
        fill(&mut sender, 1, 1, 100);
        let a = sender.assignment(1025, false, false, 0, 10, &caps(), 0.0, false);
        assert_eq!(a.first, 1025);
        assert!(sender.stripes()[0].closed);
        // Lane change closes too.
        let mut sender = StripeSender::new();
        fill(&mut sender, 1, 1, 100);
        let a = sender.assignment(2, false, false, 1, 10, &caps(), 0.0, false);
        assert_eq!(a.first, 2);
        assert!(sender.stripes()[0].closed);
    }

    #[test]
    fn mock_loss_halves_rebuild_end_to_end() {
        let mut sender = StripeSender::new();
        fill(&mut sender, 1, 64, 900);
        sender.open_close(1, 100, &caps(), 0.0, true); // limited: SURE
        let stripe = sender.stripe(1).unwrap();
        assert!(!stripe.uncut);
        assert_eq!(stripe.aim, SURE);
        assert_eq!(stripe.symbol_e(), 450 + 2);

        let mut loss = LossShare::new();
        loss.remember(0.2);
        let ctx = SupplyCtx {
            loss: &loss,
            ..SupplyCtx::default()
        };
        let mut receiver = StripeReceiver::new(32 << 20);
        // Drop every fifth member (12 of 64).
        let mut dropped = Vec::new();
        for pn in 1..=64u64 {
            if pn % 5 == 0 {
                dropped.push(pn);
            } else {
                let o = receiver.on_member(
                    pn,
                    own(pn, 900),
                    1,
                    (pn - 1) as usize,
                    false,
                    0,
                    false,
                    true,
                );
                assert!(o.accepted && !o.duplicate);
            }
        }
        // Supply rounds: ahead-of-loss repairs, then review-driven
        // top-ups from the receiver's held report, until whole.
        let mut carrier = 1000u64;
        let mut whole = None;
        for _round in 0..6 {
            while sender.owing(None, &ctx, &caps(), 0) == Some(1) {
                carrier += 1;
                let rep = sender.next_repair(1, Some(carrier)).unwrap();
                assert_eq!(rep.coded.len(), 452);
                assert_eq!(rep.seed, repair_seed(0, rep.r));
                let o = receiver.on_repair(&rep);
                if o.became_whole.is_some() {
                    whole = Some(o);
                    break;
                }
            }
            if whole.is_some() {
                break;
            }
            let (held, _) = receiver.held_report(32);
            let h = held.iter().find(|h| h.first == 1).unwrap();
            sender.apply_held(1, h.whole, h.packets, h.repairs);
            sender.apply_settled(carrier + 1);
            sender.review(1, &ctx, &caps(), 200, 0.2);
        }
        let whole = whole.expect("stripe rebuilt under mock loss");
        for pn in &dropped {
            assert_eq!(whole.rebuilt[(pn - 1) as usize], own(*pn, 900));
        }
        let (held, more) = receiver.held_report(32);
        assert!(!more);
        assert!(held.iter().any(|h| h.first == 1 && h.whole));

        sender.apply_held(1, true, 64, 0);
        sender.apply_settled(carrier + 1);
        sender.review(1, &ctx, &caps(), 300, 0.2);
        assert!(sender.stripe(1).unwrap().done);
        assert_eq!(sender.watermark(2000), 2000);

        receiver.advance_watermark(65);
        assert_eq!(receiver.held_bytes(), 0);
        assert!(receiver.sets().is_empty());
        assert_eq!(receiver.base(), 65);
    }

    #[test]
    fn uncut_selection_rules() {
        // Loss above WHOLE_FROM, path passes full packets, longest
        // over half of MaxPacket: coded whole, E = longest + 2.
        let mut sender = StripeSender::new();
        fill(&mut sender, 1, 8, 1100);
        sender.open_close(1, 10, &caps(), 0.1, true);
        assert!(sender.stripe(1).unwrap().uncut);
        assert_eq!(sender.stripe(1).unwrap().symbol_e(), 1102);

        // Negligible loss: halves.
        let mut sender = StripeSender::new();
        fill(&mut sender, 1, 8, 1100);
        sender.open_close(1, 10, &caps(), 0.001, true);
        assert!(!sender.stripe(1).unwrap().uncut);
        assert_eq!(sender.stripe(1).unwrap().symbol_e(), 552);

        // Beside stripes never code whole.
        let mut sender = StripeSender::new();
        for pn in 1..=4u64 {
            sender.add(
                pn,
                own(pn, 1100),
                1100,
                true,
                false,
                true,
                false,
                false,
                0,
                pn,
            );
        }
        sender.open_close(1, 10, &caps(), 0.1, true);
        assert!(!sender.stripe(1).unwrap().uncut);

        // Brief datagrams: whole when a repair fits 7/8 of a packet.
        let mut sender = StripeSender::new();
        sender.add(1, own(1, 100), 100, false, true, false, false, false, 0, 0);
        sender.brief_close(1, 10, &caps(), false);
        let s = sender.stripe(1).unwrap();
        assert!(s.uncut && s.aim == CERTAIN && s.tail);
        let mut sender = StripeSender::new();
        sender.add(
            1,
            own(1, 1100),
            1100,
            false,
            true,
            false,
            false,
            false,
            0,
            0,
        );
        sender.brief_close(1, 10, &caps(), false);
        assert!(!sender.stripe(1).unwrap().uncut);
    }

    #[test]
    fn supply_probability_targets() {
        let due = |limited: bool, loss_share: f64| {
            let mut sender = StripeSender::new();
            fill(&mut sender, 1, 64, 900);
            sender.open_close(1, 100, &caps(), 0.0, limited);
            let mut loss = LossShare::new();
            loss.remember(loss_share);
            let ctx = SupplyCtx {
                loss: &loss,
                ..SupplyCtx::default()
            };
            sender.due_count(1, &ctx)
        };
        assert_eq!(due(true, 0.0), 0);
        let bulk = due(false, 0.2);
        let sure = due(true, 0.2);
        assert!(bulk > 0 && sure > bulk, "bulk={bulk} sure={sure}");
        // In-flight cap: never grant past 2*cut*k+8 repairs.
        let mut sender = StripeSender::new();
        fill(&mut sender, 1, 4, 900);
        sender.open_close(1, 100, &caps(), 0.0, true);
        let mut loss = LossShare::new();
        loss.remember(0.8);
        let ctx = SupplyCtx {
            loss: &loss,
            ..SupplyCtx::default()
        };
        assert!(!sender.grants(1, 0, 2 * 2 * 4 + 8, &ctx));
    }

    #[test]
    fn review_pokes_when_covered_but_not_whole() {
        let mut sender = StripeSender::new();
        fill(&mut sender, 1, 8, 900);
        sender.open_close(1, 100, &caps(), 0.0, true);
        sender.apply_held(1, false, 7, 2); // need = 2*1-2 = 0
        sender.apply_settled(1000);
        let loss = LossShare::ZERO;
        let ctx = SupplyCtx {
            loss: &loss,
            ..SupplyCtx::default()
        };
        // wants() finds the in-flight coverage sufficient and clears
        // the aim; review then pokes once to draw a fresh report.
        assert!(!sender.wants(1, &ctx, &caps(), 0));
        sender.review(1, &ctx, &caps(), 200, 0.0);
        assert_eq!(sender.stripe(1).unwrap().poke, 1);
        assert_eq!(sender.supply_queue(), &[1]);
    }

    #[test]
    fn halve_downgrade_resets_receiver_repairs() {
        let packets: Vec<Vec<u8>> = (1..=4u64).map(|pn| own(pn, 400)).collect();
        let mut receiver = StripeReceiver::new(4096);
        for i in 0..2 {
            receiver.on_member(
                i as u64 + 1,
                packets[i].clone(),
                1,
                i,
                false,
                0,
                false,
                true,
            );
        }
        let (seed, coded) = encode_repair(&split_symbols(&packets, true), 0);
        receiver.on_repair(&RepairSymbol {
            first: 1,
            span: 3,
            k: 4,
            seed,
            coded,
            brief: false,
            uncut: true,
            r: 0,
        });
        assert!(receiver.sets()[0].uncut);
        // Sender halves: first non-brief halves repair clears the rest.
        let halves = split_symbols(&packets, false);
        let (seed, coded) = encode_repair(&halves, 1);
        receiver.on_repair(&RepairSymbol {
            first: 1,
            span: 3,
            k: 4,
            seed,
            coded,
            brief: false,
            uncut: false,
            r: 1,
        });
        let set = &receiver.sets()[0];
        assert!(!set.uncut);
        assert_eq!(set.repairs.len(), 1);
        assert_eq!(set.e, 202);
        let mut whole = None;
        for r in 2..8u32 {
            let (seed, coded) = encode_repair(&halves, r);
            let o = receiver.on_repair(&RepairSymbol {
                first: 1,
                span: 3,
                k: 4,
                seed,
                coded,
                brief: false,
                uncut: false,
                r,
            });
            if o.became_whole.is_some() {
                whole = Some(o);
                break;
            }
        }
        let whole = whole.expect("rebuilt after halve");
        assert_eq!(whole.rebuilt[2], packets[2]);
        assert_eq!(whole.rebuilt[3], packets[3]);
    }

    #[test]
    fn brief_clock_and_haste_smoke() {
        let mut clock = BriefClock::new();
        assert_eq!(clock.end(0, 0), 0); // first: gap unknown, close now
                                        // Frequent datagrams: gap estimate decays below the span.
        let mut due = 0;
        for t in 1..=40u64 {
            due = clock.end(t, t);
        }
        assert!(due >= 40 && due <= 48);

        let mut haste = Haste::default();
        haste.begin(1_000_000.0, 500_000.0, 0);
        assert_eq!(haste.pace, 1_000_000.0);
        for _ in 0..100 {
            haste.sent(1200, true, 100);
        }
        let view = HasteView {
            queue_ms: 0.0,
            srtt_ms: 10_000.0,
            mss: 1200,
            bandwidth: 500_000.0,
        };
        haste.end(&view);
        haste.fates(100, 0, &view);
        assert!(haste.rate > 0.0);
        assert_eq!(haste.worst(), 0.0);
    }
}
