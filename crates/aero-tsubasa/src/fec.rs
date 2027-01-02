//! Error-correction generations of PROTOCOL.md section 5.5, both
//! directions. Receive: decode FECDATA/FECREPAIR generations a peer
//! sends. Send: group outgoing DATA/FRAG frames into generations and
//! add as many repairs as the peer declared it wants (section 5.5:
//! the receiver declares `repairs` per generation); sources go out
//! immediately inside FECDATA, repairs when the generation closes
//! (full, or flushed by the caller's timer). Recent generations are
//! kept so NACKs can be answered with fresh-seed repairs.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// GF(256) with polynomial x^8+x^4+x^3+x^2+1 (0x11D).
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u16;
    let mut aa = a as u16;
    while b != 0 {
        if b & 1 != 0 {
            result ^= aa;
        }
        aa <<= 1;
        if aa & 0x100 != 0 {
            aa ^= 0x11d;
        }
        b >>= 1;
        let _ = &mut a;
    }
    result as u8
}

pub fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    // a^254 by square-and-multiply.
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u16;
    while exp > 0 {
        if exp & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

/// Repair coefficients from a seed (section 5.5):
/// s = (seed << 1) | 1; per source, xorshift64 (13, 7, 17) and take
/// the low byte, or 1 where that is 0.
pub fn coefficients(seed: u32, k: usize) -> Vec<u8> {
    let mut s: u64 = ((seed as u64) << 1) | 1;
    let mut out = Vec::with_capacity(k);
    for _ in 0..k {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let c = (s & 0xff) as u8;
        out.push(if c == 0 { 1 } else { c });
    }
    out
}

struct Generation {
    k: Option<usize>,
    e: Option<usize>,
    /// index -> inner frame bytes (exact frame, no padding)
    sources: HashMap<u16, Vec<u8>>,
    /// (seed, coded[e])
    repairs: Vec<(u32, Vec<u8>)>,
    delivered: bool,
    first_seen: Instant,
    last_seen: Instant,
    nack_try: u8,
    last_nack: Option<Instant>,
}

/// Reassembles generations; yields inner frames that were recovered
/// from repairs (sources are yielded by the caller as they arrive,
/// since a source frame is usable immediately).
pub struct FecDecoder {
    generations: HashMap<u32, Generation>,
    order: Vec<u32>,
}

const MAX_GENERATIONS: usize = 512;
const MAX_K: usize = 256;
const MAX_E: usize = 4096;

impl Default for FecDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FecDecoder {
    pub fn new() -> Self {
        FecDecoder {
            generations: HashMap::new(),
            order: Vec::new(),
        }
    }

    fn generation(&mut self, id: u32) -> &mut Generation {
        if !self.generations.contains_key(&id) {
            self.order.push(id);
            if self.order.len() > MAX_GENERATIONS {
                let old = self.order.remove(0);
                self.generations.remove(&old);
            }
            self.generations.insert(
                id,
                Generation {
                    k: None,
                    e: None,
                    sources: HashMap::new(),
                    repairs: Vec::new(),
                    delivered: false,
                    first_seen: Instant::now(),
                    last_seen: Instant::now(),
                    nack_try: 0,
                    last_nack: None,
                },
            );
        }
        self.generations.get_mut(&id).unwrap()
    }

    /// Record a source frame. Returns frames recovered by this arrival
    /// (usually empty: sources themselves are delivered by the caller).
    pub fn add_source(&mut self, generation: u32, index: u16, inner: Vec<u8>) -> Vec<Vec<u8>> {
        let g = self.generation(generation);
        g.last_seen = Instant::now();
        g.sources.entry(index).or_insert(inner);
        self.try_recover(generation)
    }

    /// Record a repair. Returns any inner frames it lets us recover.
    pub fn add_repair(
        &mut self,
        generation: u32,
        k: u16,
        e: u16,
        seed: u32,
        coded: Vec<u8>,
    ) -> Vec<Vec<u8>> {
        if k == 0 || k as usize > MAX_K || e == 0 || e as usize > MAX_E || coded.len() != e as usize
        {
            return Vec::new();
        }
        let g = self.generation(generation);
        g.last_seen = Instant::now();
        g.k = Some(k as usize);
        g.e = Some(e as usize);
        if !g.repairs.iter().any(|(s, _)| *s == seed) {
            g.repairs.push((seed, coded));
        }
        self.try_recover(generation)
    }

    /// Generations still short of symbols after a grace period, as
    /// NACK entries (5.5): the peer answers with fresh-seed repairs.
    /// Without this, loss past the declared repairs reaches TCP and
    /// collapses its window on a lossy path. Each generation is
    /// asked at most 8 times, 350ms apart; `try` counts up so a
    /// duplicated request is answered once. The grace runs from
    /// the generation's last arrival: repairs ride the same burst
    /// as sources, so 60ms of silence means the rest is lost, and
    /// waiting longer only delays recovery past the sender's
    /// dupACK reaction.
    pub fn nack_entries(&mut self, now: Instant) -> Vec<(u32, u16, u8)> {
        let mut out = Vec::new();
        for id in self.order.clone() {
            let Some(g) = self.generations.get_mut(&id) else {
                continue;
            };
            if g.delivered || g.nack_try >= 8 {
                continue;
            }
            let have = g.sources.len() + g.repairs.len();
            let short = match g.k {
                Some(k) => have < k,
                // No repair seen yet: k unknown, but a generation
                // with missing sources cannot be told from a whole
                // one; only ask once it is clearly old.
                None => now.duration_since(g.first_seen) > Duration::from_millis(600),
            };
            if !short || now.duration_since(g.last_seen) < Duration::from_millis(60) {
                continue;
            }
            if g.last_nack
                .map(|t| now.duration_since(t) < Duration::from_millis(350))
                .unwrap_or(false)
            {
                continue;
            }
            g.nack_try += 1;
            g.last_nack = Some(now);
            out.push((id, have.min(u16::MAX as usize) as u16, g.nack_try));
            if out.len() >= 32 {
                break;
            }
        }
        out
    }

    fn try_recover(&mut self, generation: u32) -> Vec<Vec<u8>> {
        let g = match self.generations.get_mut(&generation) {
            Some(g) if !g.delivered => g,
            _ => return Vec::new(),
        };
        let (k, e) = match (g.k, g.e) {
            (Some(k), Some(e)) => (k, e),
            _ => return Vec::new(),
        };
        let missing: Vec<usize> = (0..k)
            .filter(|i| !g.sources.contains_key(&(*i as u16)))
            .collect();
        if missing.is_empty() {
            g.delivered = true;
            return Vec::new();
        }
        if g.sources.len() + g.repairs.len() < k {
            return Vec::new();
        }
        // Build equations over the missing symbols only: each repair,
        // minus the contribution of the sources we already hold.
        // Symbol form: length u16 | frame | zero padding to e bytes.
        let symbol = |frame: &[u8]| -> Vec<u8> {
            let mut s = vec![0u8; e];
            if e >= 2 {
                s[..2].copy_from_slice(&(frame.len() as u16).to_be_bytes());
                let n = frame.len().min(e - 2);
                s[2..2 + n].copy_from_slice(&frame[..n]);
            }
            s
        };
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (seed, coded) in &g.repairs {
            let coeffs = coefficients(*seed, k);
            let mut rhs = coded.clone();
            for (idx, frame) in &g.sources {
                let c = coeffs[*idx as usize];
                if c != 0 {
                    let sym = symbol(frame);
                    for i in 0..e {
                        rhs[i] ^= gf_mul(c, sym[i]);
                    }
                }
            }
            let row: Vec<u8> = missing.iter().map(|i| coeffs[*i]).collect();
            rows.push((row, rhs));
        }
        // Gaussian elimination over GF(256).
        let n = missing.len();
        let mut pivot_row = 0;
        let mut where_pivot = vec![usize::MAX; n];
        for col in 0..n {
            let sel = (pivot_row..rows.len()).find(|&r| rows[r].0[col] != 0);
            let sel = match sel {
                Some(s) => s,
                None => continue,
            };
            rows.swap(pivot_row, sel);
            where_pivot[col] = pivot_row;
            let inv = gf_inv(rows[pivot_row].0[col]);
            for j in col..n {
                rows[pivot_row].0[j] = gf_mul(rows[pivot_row].0[j], inv);
            }
            for i in 0..e {
                rows[pivot_row].1[i] = gf_mul(rows[pivot_row].1[i], inv);
            }
            for r in 0..rows.len() {
                if r != pivot_row && rows[r].0[col] != 0 {
                    let factor = rows[r].0[col];
                    for j in col..n {
                        let v = gf_mul(factor, rows[pivot_row].0[j]);
                        rows[r].0[j] ^= v;
                    }
                    for i in 0..e {
                        let v = gf_mul(factor, rows[pivot_row].1[i]);
                        rows[r].1[i] ^= v;
                    }
                }
            }
            pivot_row += 1;
        }
        if where_pivot.iter().any(|w| *w == usize::MAX) {
            return Vec::new();
        }
        g.delivered = true;
        let mut out = Vec::new();
        for (col, idx) in missing.iter().enumerate() {
            let sym = &rows[where_pivot[col]].1;
            if sym.len() < 2 {
                continue;
            }
            let len = u16::from_be_bytes([sym[0], sym[1]]) as usize;
            if len + 2 <= sym.len() {
                out.push(sym[2..2 + len].to_vec());
                let _ = idx;
            }
        }
        out
    }
}


/// One coded repair ready to wrap in a FECREPAIR frame.
pub struct Repair {
    pub generation: u32,
    pub k: u16,
    pub e: u16,
    pub seed: u32,
    pub coded: Vec<u8>,
}

fn symbol(frame: &[u8], e: usize) -> Vec<u8> {
    let mut s = vec![0u8; e];
    if e >= 2 {
        s[..2].copy_from_slice(&(frame.len() as u16).to_be_bytes());
        let n = frame.len().min(e - 2);
        s[2..2 + n].copy_from_slice(&frame[..n]);
    }
    s
}

fn make_repair(generation: u32, sources: &[Vec<u8>], seed: u32) -> Repair {
    let e = sources.iter().map(|f| f.len()).max().unwrap_or(0) + 2;
    let coeffs = coefficients(seed, sources.len());
    let mut coded = vec![0u8; e];
    for (frame, c) in sources.iter().zip(&coeffs) {
        let sym = symbol(frame, e);
        for i in 0..e {
            coded[i] ^= gf_mul(*c, sym[i]);
        }
    }
    Repair {
        generation,
        k: sources.len() as u16,
        e: e as u16,
        seed,
        coded,
    }
}

/// Send-side generation builder. `repairs_wanted` is the peer's
/// declared repairs per generation; 0 disables FEC wrapping entirely
/// (caller sends plain frames).
pub struct FecEncoder {
    generation: u32,
    sources: Vec<Vec<u8>>,
    /// Closed generations kept for NACK answers: (id, sources, seeds used, last try answered)
    recent: Vec<(u32, Vec<Vec<u8>>, Vec<u32>, u8)>,
    seed_counter: u32,
}

pub const GENERATION_K: usize = 16;
const MAX_RECENT: usize = 256;

impl Default for FecEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FecEncoder {
    pub fn new() -> Self {
        FecEncoder {
            generation: 0,
            sources: Vec::new(),
            recent: Vec::new(),
            seed_counter: 1,
        }
    }

    fn next_seed(&mut self) -> u32 {
        // Spread seeds; exact values are ours to choose, they only
        // have to be unused within the generation.
        self.seed_counter = self.seed_counter.wrapping_add(0x9e3779b9);
        self.seed_counter
    }

    /// Add one source frame. Returns (generation, index) to wrap it
    /// in FECDATA, plus repairs to send if this filled the generation.
    pub fn push(&mut self, frame: Vec<u8>, repairs_wanted: usize) -> (u32, u16, Vec<Repair>) {
        let generation = self.generation;
        let index = self.sources.len() as u16;
        self.sources.push(frame);
        let mut repairs = Vec::new();
        if self.sources.len() >= GENERATION_K {
            repairs = self.close(repairs_wanted);
        }
        (generation, index, repairs)
    }

    pub fn has_open(&self) -> bool {
        !self.sources.is_empty()
    }

    /// Close the open generation (timer flush) and emit its repairs.
    pub fn flush(&mut self, repairs_wanted: usize) -> Vec<Repair> {
        if self.sources.is_empty() {
            return Vec::new();
        }
        self.close(repairs_wanted)
    }

    fn close(&mut self, repairs_wanted: usize) -> Vec<Repair> {
        let generation = self.generation;
        self.generation = self.generation.wrapping_add(1);
        let sources = std::mem::take(&mut self.sources);
        let mut seeds = Vec::new();
        let mut repairs = Vec::new();
        for _ in 0..repairs_wanted.min(64) {
            let seed = self.next_seed();
            seeds.push(seed);
            repairs.push(make_repair(generation, &sources, seed));
        }
        self.recent.push((generation, sources, seeds, 0));
        if self.recent.len() > MAX_RECENT {
            self.recent.remove(0);
        }
        repairs
    }

    /// Answer a NACK entry: fresh repairs for a kept generation.
    /// A repeated `try` is answered once (section 5.5).
    pub fn answer_nack(&mut self, generation: u32, have: u16, try_count: u8) -> Vec<Repair> {
        let Some(entry) = self.recent.iter_mut().find(|(id, ..)| *id == generation) else {
            return Vec::new();
        };
        if try_count <= entry.3 && entry.3 != 0 {
            return Vec::new();
        }
        entry.3 = try_count;
        let missing = (entry.1.len() as u16).saturating_sub(have).max(1);
        let sources = entry.1.clone();
        let used = entry.2.clone();
        let mut seeds = Vec::new();
        for _ in 0..missing.min(64) {
            let seed = loop {
                let seed = self.next_seed();
                if !used.contains(&seed) && !seeds.contains(&seed) {
                    break seed;
                }
            };
            seeds.push(seed);
        }
        if let Some(entry) = self.recent.iter_mut().find(|(id, ..)| *id == generation) {
            entry.2.extend(&seeds);
        }
        seeds
            .iter()
            .map(|seed| make_repair(generation, &sources, *seed))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_arithmetic() {
        // 0x57 * 0x83 = 0xc1 in AES's field (0x11B); here 0x11D differs.
        // Cross-check with the defining polynomial by hand for x^7*x:
        // x^8 mod (x^8+x^4+x^3+x^2+1) = x^4+x^3+x^2+1 = 0x1d.
        assert_eq!(gf_mul(0x80, 0x02), 0x1d);
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1);
            assert_eq!(gf_mul(a, 1), a);
            assert_eq!(gf_mul(a, 0), 0);
        }
    }

    #[test]
    fn coefficient_vector() {
        // Computed independently from the section 5.5 recurrence.
        assert_eq!(
            coefficients(0x12345678, 8),
            vec![232, 43, 201, 100, 46, 32, 30, 46]
        );
    }

    fn make_repair(frames: &[Vec<u8>], seed: u32) -> (u16, Vec<u8>) {
        let e = frames.iter().map(|f| f.len()).max().unwrap() + 2;
        let coeffs = coefficients(seed, frames.len());
        let mut coded = vec![0u8; e];
        for (frame, c) in frames.iter().zip(coeffs) {
            let mut sym = vec![0u8; e];
            sym[..2].copy_from_slice(&(frame.len() as u16).to_be_bytes());
            sym[2..2 + frame.len()].copy_from_slice(frame);
            for i in 0..e {
                coded[i] ^= gf_mul(c, sym[i]);
            }
        }
        (e as u16, coded)
    }

    #[test]
    fn recover_missing_sources() {
        let frames: Vec<Vec<u8>> = (0..6)
            .map(|i| format!("frame-number-{i}-{}", "x".repeat(i * 3)).into_bytes())
            .collect();
        let mut dec = FecDecoder::new();
        // Sources 0,2,4 arrive; 1,3,5 are lost. Three repairs recover them.
        for i in [0u16, 2, 4] {
            assert!(dec.add_source(42, i, frames[i as usize].clone()).is_empty());
        }
        let mut recovered = Vec::new();
        for seed in [11u32, 22, 33] {
            let (e, coded) = make_repair(&frames, seed);
            recovered.extend(dec.add_repair(42, 6, e, seed, coded));
        }
        recovered.sort();
        let mut want: Vec<Vec<u8>> = [1usize, 3, 5].iter().map(|i| frames[*i].clone()).collect();
        want.sort();
        assert_eq!(recovered, want);
    }

    #[test]
    fn insufficient_symbols_recover_nothing() {
        let frames: Vec<Vec<u8>> = (0..4).map(|i| vec![i as u8; 10]).collect();
        let mut dec = FecDecoder::new();
        dec.add_source(1, 0, frames[0].clone());
        let (e, coded) = make_repair(&frames, 7);
        assert!(dec.add_repair(1, 4, e, 7, coded).is_empty());
    }

    #[test]
    fn encoder_repairs_recover_under_loss() {
        // Simulate 20% loss over many generations: drop every 5th
        // source, keep repairs; decoder must recover all missing.
        let mut enc = FecEncoder::new();
        let mut dec = FecDecoder::new();
        let mut total = 0usize;
        let mut recovered = 0usize;
        let mut missing_total = 0usize;
        for gen in 0..40u32 {
            let frames: Vec<Vec<u8>> = (0..GENERATION_K)
                .map(|i| format!("gen{gen}-frame{i}-{}", "y".repeat(i * 7 % 200)).into_bytes())
                .collect();
            let mut repairs = Vec::new();
            for (i, f) in frames.iter().enumerate() {
                let (g, idx, r) = enc.push(f.clone(), 4);
                assert_eq!(g, gen);
                assert_eq!(idx as usize, i);
                repairs.extend(r);
                total += 1;
                if i % 5 == 4 {
                    missing_total += 1; // lost on the path
                } else {
                    recovered += dec.add_source(g, idx, f.clone()).len();
                }
            }
            assert_eq!(repairs.len(), 4);
            for r in repairs {
                recovered += dec.add_repair(r.generation, r.k, r.e, r.seed, r.coded).len();
            }
        }
        assert_eq!(total, 40 * GENERATION_K);
        assert_eq!(recovered, missing_total, "all lost sources rebuilt");
    }

    #[test]
    fn encoder_flush_partial_and_nack() {
        let mut enc = FecEncoder::new();
        let mut dec = FecDecoder::new();
        let frames: Vec<Vec<u8>> = (0..3).map(|i| vec![i as u8; 50]).collect();
        for f in &frames {
            enc.push(f.clone(), 2);
        }
        assert!(enc.has_open());
        let repairs = enc.flush(2);
        assert_eq!(repairs.len(), 2);
        assert!(!enc.has_open());
        // Only one source arrives; two repairs recover the other two.
        dec.add_source(0, 0, frames[0].clone());
        let mut got = Vec::new();
        for r in repairs {
            got.extend(dec.add_repair(r.generation, r.k, r.e, r.seed, r.coded));
        }
        got.sort();
        assert_eq!(got, vec![frames[1].clone(), frames[2].clone()]);
        // NACK answered once per try, fresh seeds.
        let extra = enc.answer_nack(0, 1, 1);
        assert_eq!(extra.len(), 2);
        assert!(enc.answer_nack(0, 1, 1).is_empty());
        assert_eq!(enc.answer_nack(0, 2, 2).len(), 1);
        assert!(enc.answer_nack(999, 0, 1).is_empty());
    }

    #[test]
    fn decoder_nacks_incomplete_generation() {
        let mut enc = FecEncoder::new();
        let mut dec = FecDecoder::new();
        let frames: Vec<Vec<u8>> = (0..4).map(|i| vec![i as u8; 40]).collect();
        for f in &frames {
            enc.push(f.clone(), 1);
        }
        let repairs = enc.flush(1);
        // Two sources and the one repair arrive: 3 of 4, still short.
        dec.add_source(0, 0, frames[0].clone());
        dec.add_source(0, 1, frames[1].clone());
        for r in &repairs {
            dec.add_repair(r.generation, r.k, r.e, r.seed, r.coded.clone());
        }
        let t0 = Instant::now();
        assert!(dec.nack_entries(t0).is_empty(), "grace period first");
        let entries = dec.nack_entries(t0 + Duration::from_millis(200));
        assert_eq!(entries, vec![(0, 3, 1)]);
        assert!(
            dec.nack_entries(t0 + Duration::from_millis(300)).is_empty(),
            "rate limited"
        );
        // The peer answers the NACK; the missing source recovers.
        let extra = enc.answer_nack(0, 3, 1);
        assert_eq!(extra.len(), 1);
        let mut got = Vec::new();
        for r in extra {
            got.extend(dec.add_repair(r.generation, r.k, r.e, r.seed, r.coded));
        }
        assert_eq!(got.len(), 2);
        assert!(dec.nack_entries(t0 + Duration::from_secs(2)).is_empty());
    }
}
