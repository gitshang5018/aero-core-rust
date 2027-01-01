//! Error-correction generations of PROTOCOL.md section 5.5, receive
//! side only. This client declares `repairs = 0`, but a peer may still
//! wrap application frames in FECDATA and add FECREPAIRs; decoding them
//! keeps the session usable either way. Nothing here sends repairs.

use std::collections::HashMap;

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
}

/// Reassembles generations; yields inner frames that were recovered
/// from repairs (sources are yielded by the caller as they arrive,
/// since a source frame is usable immediately).
pub struct FecDecoder {
    generations: HashMap<u32, Generation>,
    order: Vec<u32>,
}

const MAX_GENERATIONS: usize = 128;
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
                },
            );
        }
        self.generations.get_mut(&id).unwrap()
    }

    /// Record a source frame. Returns frames recovered by this arrival
    /// (usually empty: sources themselves are delivered by the caller).
    pub fn add_source(&mut self, generation: u32, index: u16, inner: Vec<u8>) -> Vec<Vec<u8>> {
        let g = self.generation(generation);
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
        g.k = Some(k as usize);
        g.e = Some(e as usize);
        if !g.repairs.iter().any(|(s, _)| *s == seed) {
            g.repairs.push((seed, coded));
        }
        self.try_recover(generation)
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
}
