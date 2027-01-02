// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Stream congestion control skeleton: Estimator (per-path ledger),
//! Rate (BBR-variant four-mode controller) and Pacer (token bucket).
//!
//! Ported from the cc package design in docs/stream-port-spec-cc.md
//! (tsubasa v1.314.3 internal/cc). This is the P0 skeleton with P1
//! simplifications marked `P1-simplified:` at each site: knee
//! judgement, giveWay, beside, Careful Resume, lengths
//! (Vanished/Suspect), againOnLine/overrun/topOpen, probeRose,
//! held()-triggered ProbeRTT, thirds sampling and the keep-queue
//! pacing gain boost are not implemented yet. Loss is not a
//! congestion signal: random loss is compensated by
//! `loss_factor = 1/(1-p)` instead of slowing down.
//!
//! Times are i64 nanoseconds on a caller-chosen monotonic clock
//! (signed, because one-way-delay readings include an unknown clock
//! offset and may be negative); durations that cannot be negative
//! use `std::time::Duration`. Not thread-safe: one owner per path,
//! one Pacer per send loop.

use std::time::{Duration, Instant};

pub const HIGH_GAIN: f64 = 2.885; // 2/ln2: doubles the rate each round
pub const PROBE_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
pub const PROBE_OVER: f64 = 0.25;
pub const FULL_GROWTH: f64 = 1.25;
pub const FULL_ROUNDS: u32 = 3;
pub const STARTUP_QUEUE_RTT: f64 = 1.25;
pub const BW_ROUNDS: u64 = 10;
pub const MIN_RTT_WINDOW_NS: i64 = 10_000_000_000;
pub const MIN_CWND_PACKETS: i64 = 4;
pub const INIT_CWND_PACKETS: i64 = 32;
pub const MARGIN: f64 = 0.012;
pub const INITIAL_RTT: Duration = Duration::from_millis(300);
pub const LOSS_ROUND_PACKETS: f64 = 32.0;
pub const PHASE_CRUISE: u8 = 1;
pub const PHASE_UNCOUNTED: u8 = 3;
const SEND_RING_SIZE: usize = 1 << 14;
const LOSS_TAU_SECS: f64 = 15.0;
const MAX_HOLD: Duration = Duration::from_micros(u32::MAX as u64);

pub fn dur_ns(d: Duration) -> i64 {
    d.as_nanos().min(i64::MAX as u128) as i64
}

fn ns_dur(ns: i64) -> Duration {
    Duration::from_nanos(ns.max(0) as u64)
}

/// Minimum of the samples of the last window to two windows: two
/// halves, the older dropped when the newer is full.
#[derive(Clone, Debug)]
pub struct WindowedMin {
    pub window_ns: i64,
    cur: i64,
    prev: i64,
    cur_at_ns: i64,
    have_cur: bool,
    have_prev: bool,
}

impl WindowedMin {
    pub fn new(window_ns: i64) -> Self {
        Self {
            window_ns,
            cur: 0,
            prev: 0,
            cur_at_ns: 0,
            have_cur: false,
            have_prev: false,
        }
    }

    pub fn add(&mut self, v: i64, now_ns: i64) -> i64 {
        if !self.have_cur {
            self.cur = v;
            self.cur_at_ns = now_ns;
            self.have_cur = true;
        } else if now_ns.saturating_sub(self.cur_at_ns) > self.window_ns {
            self.prev = self.cur;
            self.have_prev = true;
            self.cur = v;
            self.cur_at_ns = now_ns;
        } else if v < self.cur {
            self.cur = v;
        }
        self.min().unwrap_or(v)
    }

    pub fn min(&self) -> Option<i64> {
        if !self.have_cur {
            return None;
        }
        if self.have_prev && self.prev < self.cur {
            Some(self.prev)
        } else {
            Some(self.cur)
        }
    }
}

/// Highest value seen over the last BW_ROUNDS rounds.
#[derive(Clone, Debug)]
pub struct MaxFilter {
    slots: [(u64, f64, bool); BW_ROUNDS as usize],
    max: f64,
}

impl Default for MaxFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl MaxFilter {
    pub fn new() -> Self {
        Self {
            slots: [(0, 0.0, false); BW_ROUNDS as usize],
            max: 0.0,
        }
    }

    pub fn update(&mut self, round: u64, v: f64) {
        let slot = &mut self.slots[(round % BW_ROUNDS) as usize];
        if !slot.2 || slot.0 != round {
            *slot = (round, v, true);
        } else if v > slot.1 {
            slot.1 = v;
        }
        self.max = 0.0;
        for s in &self.slots {
            if s.2 && round.wrapping_sub(s.0) < BW_ROUNDS && s.1 > self.max {
                self.max = s.1;
            }
        }
    }

    pub fn get(&self) -> f64 {
        self.max
    }

    pub fn scale(&mut self, by: f64) {
        for s in &mut self.slots {
            s.1 *= by;
        }
        self.max *= by;
    }

    pub fn reset(&mut self, round: u64, v: f64) {
        *self = Self::new();
        self.update(round, v);
    }
}

/// Token bucket spacing a send stream to a target byte rate: bursts
/// are smoothed, and under sustained overload datagrams are shed
/// (drop) rather than queued. Bucket depth is 2ms of rate, capped
/// by max_burst, never less than the datagram in hand.
#[derive(Debug)]
pub struct Pacer {
    tokens: f64,
    max_burst: f64,
    held: bool,
    last_ns: Option<i64>,
    base: Instant,
}

impl Pacer {
    pub fn new(max_burst: f64) -> Self {
        Self {
            tokens: 0.0,
            max_burst: if max_burst <= 0.0 {
                64.0 * 1024.0
            } else {
                max_burst
            },
            held: false,
            last_ns: None,
            base: Instant::now(),
        }
    }

    /// Whether the last datagram Pace was asked about waited or was shed.
    pub fn held(&self) -> bool {
        self.held
    }

    pub fn tokens(&self) -> f64 {
        self.tokens
    }

    fn depth(&self, rate: f64, n: usize) -> f64 {
        (rate * 0.002).min(self.max_burst).max(n as f64)
    }

    /// Admit one datagram of n bytes at rate bytes/sec on the real
    /// clock. rate <= 0 means no limit. Returns drop=true when more
    /// than max_wait would be needed.
    pub fn pace(&mut self, rate: f64, n: usize, max_wait: Duration) -> bool {
        let base = self.base;
        let now_ns = dur_ns(base.elapsed());
        self.pace_at(rate, n, max_wait, now_ns, &mut |wait| {
            std::thread::sleep(wait);
            dur_ns(base.elapsed())
        })
    }

    /// pace with an injected clock: now_ns is the current reading,
    /// sleep_fn waits and returns the new reading. Tokens are
    /// counted from the time that really passed, so a sleep that
    /// overruns earns credit for the following datagrams (clamped
    /// to depth at the next refill).
    pub fn pace_at(
        &mut self,
        rate: f64,
        n: usize,
        max_wait: Duration,
        now_ns: i64,
        sleep_fn: &mut dyn FnMut(Duration) -> i64,
    ) -> bool {
        self.held = false;
        if rate <= 0.0 {
            if self.last_ns.is_none() {
                self.last_ns = Some(now_ns);
            }
            return false;
        }
        let last = self.last_ns.unwrap_or(now_ns);
        self.tokens += rate * (now_ns.saturating_sub(last).max(0) as f64 / 1e9);
        let depth = self.depth(rate, n);
        if self.tokens > depth {
            self.tokens = depth;
        }
        self.last_ns = Some(now_ns);
        if self.tokens >= n as f64 {
            self.tokens -= n as f64;
            return false;
        }
        self.held = true;
        let wait_secs = (n as f64 - self.tokens) / rate;
        if wait_secs > max_wait.as_secs_f64() {
            return true; // shed rather than queue unboundedly
        }
        let after_ns = sleep_fn(Duration::from_secs_f64(wait_secs.max(0.0)));
        self.tokens += rate * (after_ns.saturating_sub(now_ns).max(0) as f64 / 1e9) - n as f64;
        self.last_ns = Some(after_ns);
        false
    }

    /// Take n more bytes out of what may be sent (what went beyond
    /// what Pace let through); tokens may go negative.
    pub fn spend(&mut self, n: usize) {
        self.tokens -= n as f64;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Startup => "startup",
            Mode::Drain => "drain",
            Mode::ProbeBw => "probe-bw",
            Mode::ProbeRtt => "probe-rtt",
        }
    }
}

/// Bytes sent under one gain that arrived and were lost (f64:
/// fate is shared out proportionally over a reported span).
#[derive(Clone, Copy, Debug, Default)]
pub struct PhaseFate {
    pub delivered: f64,
    pub lost: f64,
}

/// What one report says about delivery.
#[derive(Clone, Copy, Debug, Default)]
pub struct RateSample {
    pub rate: f64, // bytes/sec; 0 when no sample
    pub prior_delivered: u64,
    pub app_limited: bool,
    pub rtt: Duration,   // 0 when none
    pub out: Duration,   // shortest RTT + forward queue; 0 when none
    pub queue: Duration, // forward queue, valid when out is
    pub sent_ns: i64,
    pub cruised: bool,
}

/// BBR-variant rate controller: Startup / Drain / ProbeBW /
/// ProbeRTT, bandwidth max-filter over 10 rounds, min-RTT window
/// 10s, random-loss compensation via loss_factor.
#[derive(Clone, Debug)]
pub struct Rate {
    pub mss: usize,
    pub init_cwnd: i64,
    pub mode: Mode,
    pub pacing_gain: f64,
    pub cwnd_gain: f64,
    pub bw: MaxFilter,
    pub bw_round: u64,
    fed: bool,
    pub min_rtt: Duration,
    pub min_at_ns: i64,
    pub own: Duration,
    pub least: WindowedMin,
    pub round: u64,
    pub next_round_at: u64,
    full_bw: f64,
    full_bw_rounds: u32,
    pub filled: bool,
    pub path_sampled: bool,
    pub cycle_idx: usize,
    pub cycle_at_ns: i64,
    probe_rtt_from: u64,
    probe_rtt_min: Duration,
    inflated_round: u32,
    inflated_bw: f64,
    round_min_rtt: Duration,
    pub q_last: Duration,
    q_round: Option<Duration>,
    pub trip: Duration,
    pub back: Duration,
    pub fate: [PhaseFate; 2],
    pub loss_down: f64,
    pub loss_up: f64,
    pub fate_runs: u64,
    pub congested: bool,
    pub over: f64,
    empty_for: Duration,
    gap_mean: Duration,
    gap_dev: Duration,
    pub drained: bool,
    pub ceiling: f64,
    pub hold: bool,
    pub still_ns: i64,
}

impl Rate {
    pub fn new(mss: usize) -> Self {
        let mss = mss.max(1);
        let mut r = Self {
            mss,
            init_cwnd: INIT_CWND_PACKETS * mss as i64,
            mode: Mode::Startup,
            pacing_gain: HIGH_GAIN,
            cwnd_gain: HIGH_GAIN,
            bw: MaxFilter::new(),
            bw_round: 0,
            fed: false,
            min_rtt: Duration::ZERO,
            min_at_ns: 0,
            own: Duration::ZERO,
            least: WindowedMin::new(MIN_RTT_WINDOW_NS),
            round: 0,
            next_round_at: 0,
            full_bw: 0.0,
            full_bw_rounds: 0,
            filled: false,
            path_sampled: false,
            cycle_idx: 0,
            cycle_at_ns: 0,
            probe_rtt_from: 0,
            probe_rtt_min: Duration::ZERO,
            inflated_round: 0,
            inflated_bw: 0.0,
            round_min_rtt: Duration::ZERO,
            q_last: Duration::ZERO,
            q_round: None,
            trip: Duration::ZERO,
            back: Duration::ZERO,
            fate: [PhaseFate::default(); 2],
            loss_down: 0.0,
            loss_up: 0.0,
            fate_runs: 0,
            congested: false,
            over: PROBE_OVER,
            empty_for: Duration::ZERO,
            gap_mean: Duration::ZERO,
            gap_dev: Duration::ZERO,
            drained: false,
            ceiling: 0.0,
            hold: false,
            still_ns: i64::MIN,
        };
        r.enter_startup();
        r
    }

    pub fn enter_startup(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = HIGH_GAIN;
        self.cwnd_gain = HIGH_GAIN;
    }

    pub fn enter_probe_bw(&mut self, now_ns: i64) {
        self.mode = Mode::ProbeBw;
        self.cwnd_gain = 2.0;
        // P1-simplified: fixed start at a cruise slot instead of a
        // random one in 2..=7 (must not always start at the probe).
        self.cycle_idx = 2;
        self.pacing_gain = PROBE_GAINS[self.cycle_idx];
        self.cycle_at_ns = now_ns;
    }

    /// Find out how long the path is with no more in flight than
    /// share of what it holds.
    pub fn ask(&mut self, share: f64) {
        self.mode = Mode::ProbeRtt;
        self.pacing_gain = 1.0;
        self.cwnd_gain = share;
        self.probe_rtt_from = 0;
        self.probe_rtt_min = Duration::ZERO;
    }

    /// Gain bucket a packet sent now falls in, for fate:
    /// 0 below rate, 1 cruise, 2 probe, 3 uncounted.
    pub fn phase(&self, app_limited: bool) -> u8 {
        if app_limited && self.mode != Mode::Startup && self.pacing_gain <= 1.0 {
            return 0;
        }
        match self.mode {
            Mode::Drain => {
                if self.drained {
                    0
                } else {
                    PHASE_UNCOUNTED
                }
            }
            Mode::ProbeBw => {
                if self.pacing_gain < 1.0 {
                    0
                } else if self.pacing_gain > 1.0 {
                    2
                } else {
                    PHASE_CRUISE
                }
            }
            _ => PHASE_UNCOUNTED,
        }
    }

    pub fn fate_of(&mut self, phase: u8, delivered: f64, lost: f64) {
        if phase > 1 {
            return;
        }
        self.fate[phase as usize].delivered += delivered;
        self.fate[phase as usize].lost += lost;
        // First word on path loss once enough below-rate fate is in.
        if self.fate_runs == 0
            && self.fate[0].delivered + self.fate[0].lost >= LOSS_ROUND_PACKETS * self.mss as f64
        {
            self.weigh_loss();
        }
    }

    pub fn weigh_loss(&mut self) {
        let (d, u) = (self.fate[0], self.fate[1]);
        let nd = d.delivered + d.lost;
        let nu = u.delivered + u.lost;
        let some = LOSS_ROUND_PACKETS * self.mss as f64;
        if self.fate_runs == 0 && nd < some {
            return;
        }
        self.fate_runs += 1;
        self.loss_down = d.lost / nd.max(1.0);
        self.loss_up = u.lost / nu.max(1.0);
        self.congested =
            nu > 0.0 && self.loss_up > self.loss_down + 0.02f64.max(self.loss_down / 2.0);
        // Forgotten in about a gain cycle, unless the total is small.
        let keep = 1.0 - 1.0 / PROBE_GAINS.len() as f64;
        if nd * keep >= 2.0 * some {
            for f in &mut self.fate {
                f.delivered *= keep;
                f.lost *= keep;
            }
        }
    }

    /// How much more than the estimated rate to send so the estimate
    /// arrives: 1/(1-p) for random loss p, uncapped; 1 when loss
    /// looks congestive or is not yet measured.
    pub fn loss_factor(&self) -> f64 {
        if self.fate_runs < 1 || self.congested || self.loss_down >= 1.0 {
            1.0
        } else {
            1.0 / (1.0 - self.loss_down)
        }
    }

    fn check_full_pipe(&mut self, app_limited: bool) {
        if self.filled || self.hold || app_limited {
            return;
        }
        if self.ceiling > 0.0 && self.bw.get() >= 0.9 * self.ceiling {
            self.filled = true;
            return;
        }
        if self.bw.get() >= self.full_bw * FULL_GROWTH {
            self.full_bw = self.bw.get();
            self.full_bw_rounds = 0;
            return;
        }
        self.full_bw_rounds += 1;
        if self.full_bw_rounds >= FULL_ROUNDS {
            self.filled = true;
        }
    }

    fn check_startup_queue(&mut self, app_limited: bool) {
        if self.mode != Mode::Startup
            || self.filled
            || self.hold
            || app_limited
            || self.min_rtt.is_zero()
            || self.round_min_rtt.is_zero()
        {
            return;
        }
        let line = ns_dur((dur_ns(self.min_rtt) as f64 * STARTUP_QUEUE_RTT) as i64)
            + Duration::from_millis(2);
        if self.round_min_rtt <= line {
            self.inflated_round = 0;
            return;
        }
        self.inflated_round += 1;
        if self.inflated_round == 1 {
            self.inflated_bw = self.bw.get();
        }
        if self.inflated_round >= FULL_ROUNDS {
            self.filled = self.bw.get() <= FULL_GROWTH * self.inflated_bw;
            self.inflated_round = 0;
        }
    }

    fn advance_cycle(&mut self, now_ns: i64, inflight: i64) {
        let elapsed = now_ns.saturating_sub(self.cycle_at_ns) > dur_ns(self.min_rtt);
        let g = self.pacing_gain;
        if g < 1.0 {
            if now_ns.saturating_sub(self.cycle_at_ns) <= dur_ns(self.empty_for)
                && inflight as f64 > self.bdp() as f64 * self.loss_factor()
            {
                return;
            }
        } else if !elapsed {
            return;
        }
        self.cycle_idx = (self.cycle_idx + 1) % PROBE_GAINS.len();
        // P1-simplified: fixed over=0.25 cycle, no skip/probeRose.
        self.pacing_gain = match self.cycle_idx {
            0 => 1.0 + self.over,
            1 => {
                let gain = (1.0 - self.over).max(0.25);
                self.empty_for =
                    ns_dur((dur_ns(self.min_rtt) as f64 * self.over / (1.0 - gain)) as i64);
                gain
            }
            _ => 1.0,
        };
        self.cycle_at_ns = now_ns;
    }

    /// Fold in a report: delivered is cumulative delivered bytes
    /// after it, inflight the bytes still unacknowledged.
    pub fn on_ack(&mut self, now_ns: i64, delivered: u64, rs: RateSample, inflight: i64) {
        let inflight = inflight - self.unheard();
        // Return-path queue is the other direction's traffic: it
        // neither counts as this sender's queue nor lengthens the path.
        let mut rtt = rs.rtt;
        let mut back = Duration::ZERO;
        if !rs.out.is_zero() {
            back = rs.rtt.saturating_sub(rs.out);
            rtt = rs.rtt.saturating_sub(back);
            if self.round_min_rtt.is_zero() || rs.out < self.round_min_rtt {
                self.round_min_rtt = rs.out;
            }
            self.q_round = Some(match self.q_round {
                Some(q) => q.min(rs.queue),
                None => rs.queue,
            });
        }
        self.back = back;
        if !rtt.is_zero() {
            self.trip = rtt;
        }

        if rs.prior_delivered >= self.next_round_at {
            self.round += 1;
            self.next_round_at = delivered;
            if self.fed {
                self.bw_round += 1;
            }
            self.check_full_pipe(rs.app_limited);
            self.check_startup_queue(rs.app_limited);
            if let Some(q) = self.q_round.take() {
                self.q_last = q;
            }
            self.weigh_loss();
            self.round_min_rtt = Duration::ZERO;
            self.fed = false;
        }

        // P1-simplified: no knee cap on the bw sample.
        if rs.rate > 0.0 && (!rs.app_limited || rs.rate > self.bw.get()) {
            self.bw.update(self.bw_round, rs.rate);
            if !rs.app_limited {
                self.fed = true;
                self.path_sampled = true;
            }
        }

        if !rtt.is_zero() {
            self.least.add(dur_ns(rs.rtt), now_ns);
            let stale = now_ns.saturating_sub(self.min_at_ns) > MIN_RTT_WINDOW_NS;
            if self.min_rtt.is_zero()
                || rtt <= self.min_rtt
                || (stale && rs.app_limited && self.mode != Mode::ProbeRtt)
            {
                self.min_rtt = rtt;
                self.min_at_ns = now_ns;
            } else if rtt <= self.min_rtt + self.keep() {
                // Own keep-queue does not trigger ProbeRTT.
                self.min_at_ns = now_ns;
            }
            if self.mode == Mode::ProbeRtt
                && self.probe_rtt_from > 0
                && (self.probe_rtt_min.is_zero() || rtt < self.probe_rtt_min)
            {
                self.probe_rtt_min = rtt;
            }
        }

        match self.mode {
            Mode::Startup => {
                if self.filled {
                    self.mode = Mode::Drain;
                    self.pacing_gain = 1.0 / HIGH_GAIN;
                    self.cwnd_gain = HIGH_GAIN;
                    self.drained = false;
                    // P1-simplified: no topOpen/againOnLine detour.
                }
            }
            Mode::Drain => {
                if inflight as f64 <= self.bdp() as f64 * self.loss_factor() {
                    self.drained = true;
                    self.enter_probe_bw(now_ns);
                }
            }
            Mode::ProbeBw => {
                if now_ns < self.still_ns {
                    self.pacing_gain = 1.0;
                    self.cycle_idx = self.cycle_idx.max(2);
                    self.cycle_at_ns = now_ns;
                } else {
                    self.advance_cycle(now_ns, inflight);
                }
            }
            Mode::ProbeRtt => {
                if self.probe_rtt_from == 0 {
                    if inflight <= self.out() {
                        self.probe_rtt_from = self.round + 1;
                        self.next_round_at = delivered;
                    }
                } else if self.round >= self.probe_rtt_from {
                    if !self.probe_rtt_min.is_zero() {
                        self.min_rtt = self.probe_rtt_min;
                    }
                    self.trip = self.min_rtt;
                    self.own = self.min_rtt;
                    self.min_at_ns = now_ns;
                    if self.filled {
                        self.enter_probe_bw(now_ns);
                    } else {
                        self.enter_startup();
                    }
                }
            }
        }

        // P1-simplified: only min-RTT expiry triggers ProbeRTT,
        // not the held() window-bound check.
        if self.mode != Mode::ProbeRtt
            && !self.min_rtt.is_zero()
            && now_ns >= self.still_ns
            && now_ns.saturating_sub(self.min_at_ns) > MIN_RTT_WINDOW_NS
        {
            self.ask(0.5);
        }
    }

    pub fn bdp(&self) -> i64 {
        self.bdp_gain(1.0)
    }

    pub fn bdp_gain(&self, g: f64) -> i64 {
        if self.bw.get() == 0.0 || self.min_rtt.is_zero() {
            self.init_cwnd
        } else {
            (g * self.bw.get() * self.min_rtt.as_secs_f64()) as i64
        }
    }

    /// Bytes that may be on the way out.
    pub fn out(&self) -> i64 {
        if self.mode == Mode::ProbeRtt {
            let least = self.least.min().map(ns_dur).unwrap_or(self.min_rtt);
            return (MIN_CWND_PACKETS * self.mss as i64).max(
                (self.bw.get() * least.as_secs_f64() * self.cwnd_gain * self.loss_factor()) as i64,
            );
        }
        // P1-simplified: no ProbeBW own/minRTT or Startup trip extras.
        let mut w = (self.bdp_gain(self.cwnd_gain) as f64 * self.loss_factor()) as i64
            + 3 * self.mss as i64;
        if self.bw.get() == 0.0 || (!self.path_sampled && w < self.init_cwnd) {
            w = self.init_cwnd;
        }
        w.max(MIN_CWND_PACKETS * self.mss as i64)
    }

    /// Arrived bytes whose report is still on the way back.
    pub fn unheard(&self) -> i64 {
        (self.bw.get() * self.back.as_secs_f64() * self.loss_factor()) as i64
    }

    pub fn cwnd(&self) -> i64 {
        self.out() + self.unheard()
    }

    /// Queue deliberately kept on the way out while cruising.
    pub fn keep(&self) -> Duration {
        self.gap_mean + self.gap_dev * 2
    }

    pub fn gap(&mut self, d: Duration) {
        if self.gap_mean.is_zero() {
            self.gap_mean = d;
            self.gap_dev = d / 2;
            return;
        }
        let (mean, dev, s) = (dur_ns(self.gap_mean), dur_ns(self.gap_dev), dur_ns(d));
        self.gap_dev = ns_dur(dev + ((mean - s).abs() - dev) / 4);
        self.gap_mean = ns_dur(mean + (s - mean) / 8);
    }

    /// Bytes/sec; srtt is used until the path rate is known. Never
    /// below the smallest window per round trip.
    pub fn pacing_rate(&self, srtt: Duration) -> f64 {
        let srtt = if srtt.is_zero() { INITIAL_RTT } else { srtt };
        let mut floor = (MIN_CWND_PACKETS * self.mss as i64) as f64 / srtt.as_secs_f64();
        let initial = self.pacing_gain * self.init_cwnd as f64 / srtt.as_secs_f64();
        let bw = self.bw.get() * (1.0 - MARGIN);
        if bw > 0.0 {
            if !self.filled {
                floor = floor.max(initial);
            }
            if self.mode == Mode::ProbeBw && self.pacing_gain < 1.0 {
                // Below the rate, nothing made up for.
                return (self.pacing_gain * bw).max(floor);
            }
            // P1-simplified: gain() keep-queue boost omitted.
            return (self.pacing_gain * bw * self.loss_factor()).max(floor);
        }
        initial.max(floor)
    }
}

/// Why a packet goes, for what its delivery says of the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Offered, // sender declared what it has to send
    Unsaid,  // application datagram, nobody declared
    Filler,  // keepalive / report / ping
}

/// What the receiving end reports about one path.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ack {
    pub ctr: u64,        // highest packet received, by send counter
    pub number: u64,     // that packet's number on the path (sent before it + 1)
    pub packets: u64,    // cumulative received packets on the path
    pub bytes: u64,      // cumulative received bytes
    pub recv_at_ns: i64, // receiver clock when ctr arrived
    pub hold: Duration,  // how long it then waited to report
}

/// What one report told the sender.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sample {
    pub rtt: Duration,   // hold taken out; 0 if not tracked
    pub queue: Duration, // forward queueing, valid when rtt is
    pub bytes: usize,    // length of the reported packet
    // P1-simplified: lengths judgement not implemented, always 0.
    pub vanished: usize,
    pub suspect: usize,
    pub drops: usize,
}

#[derive(Clone, Copy, Debug)]
struct SendInfo {
    ctr: u64,
    at_ns: i64,
    sum: u64, // non-filler bytes sent up to and including this one
    tag: usize,
    bytes: u16,
    #[allow(dead_code)]
    kind: Kind,
    told: bool,
}

/// What packets sent between two reports, under one controller
/// state, have in common: the baseline a report is measured from.
#[derive(Clone, Copy, Debug, Default)]
struct SentTag {
    delivered: u64,
    recv_at_ns: i64,
    sent_at_ns: i64,
    clocked: bool,
    limited: bool,
    pushed: bool,
    phase: u8,
}

/// Per-path ledger feeding one Rate. P1-simplified: fixed
/// 16384-entry send ring (no growth), tags kept in a Vec, no
/// Marks/Lend/Outstanding/Out, Unsaid always app-limited
/// (beside omitted), no Careful Resume.
#[derive(Clone, Debug)]
pub struct Estimator {
    epoch_ns: i64,
    ring: Vec<Option<SendInfo>>,
    tags: Vec<SentTag>,
    current_tag: Option<usize>,
    pub sum: u64,
    pub ack_sum: u64,
    last_sent_ns: i64,
    pub srtt: Duration,
    pub rttvar: Duration,
    pub last_rtt: Duration,
    pub rtt_samples: u64,
    seeded: bool,
    owd: WindowedMin,
    least: WindowedMin,
    pub queue: Duration,
    pub rate: Rate,
    last: Option<Ack>,
    first: bool,
    pub heard_ns: i64,
    pub fated: u64,
    pub lost: u64,
    late: u64,
    loss_sent: f64,
    loss_recv: f64,
    loss_at_ns: i64,
    pub told: bool,
    pub limited_until: u64,
    pub changes: u64,
}

impl Estimator {
    pub fn new(epoch_ns: i64) -> Self {
        Self {
            epoch_ns,
            ring: vec![None; SEND_RING_SIZE],
            tags: Vec::new(),
            current_tag: None,
            sum: 0,
            ack_sum: 0,
            last_sent_ns: epoch_ns,
            srtt: Duration::ZERO,
            rttvar: Duration::ZERO,
            last_rtt: Duration::ZERO,
            rtt_samples: 0,
            seeded: false,
            owd: WindowedMin::new(MIN_RTT_WINDOW_NS),
            least: WindowedMin::new(MIN_RTT_WINDOW_NS),
            queue: Duration::ZERO,
            rate: Rate::new(1200),
            last: None,
            first: true,
            heard_ns: epoch_ns,
            fated: 0,
            lost: 0,
            late: 0,
            loss_sent: 0.0,
            loss_recv: 0.0,
            loss_at_ns: epoch_ns,
            told: false,
            limited_until: 0,
            changes: 0,
        }
    }

    pub fn sizes(&mut self, mss: usize) {
        if mss > 0 && self.rate.mss != mss {
            self.rate.mss = mss;
            self.rate.init_cwnd = INIT_CWND_PACKETS * mss as i64;
        }
        self.changes += 1;
    }

    pub fn on_send(&mut self, ctr: u64, bytes: usize, now_ns: i64, kind: Kind, _asks: bool) {
        self.changes += 1;
        let idle = self.sum == self.ack_sum;
        let filler = kind == Kind::Filler;
        // P1-simplified: beside omitted, Unsaid is always app-limited.
        let limited = filler
            || kind == Kind::Unsaid
            || self.limited_until > 0
            || self.rate.mode == Mode::ProbeRtt
            || now_ns < self.rate.still_ns;
        let phase = if filler {
            PHASE_UNCOUNTED
        } else {
            self.rate.phase(limited)
        };
        // P1-simplified: pushed approximated as not-limited, not idle.
        let pushed = self.told && !limited && !idle;
        let need_tag = match self.current_tag.and_then(|i| self.tags.get(i)) {
            None => true,
            Some(t) => idle || t.limited != limited || t.pushed != pushed || t.phase != phase,
        };
        let tag_idx = if need_tag {
            let (delivered, recv_at_ns, sent_at_ns, clocked) = match (idle, self.last) {
                (true, last) => (last.map(|a| a.bytes).unwrap_or(0), now_ns, now_ns, false),
                (false, Some(a)) => (a.bytes, a.recv_at_ns, self.last_sent_ns, true),
                (false, None) => (0, now_ns, now_ns, false),
            };
            self.tags.push(SentTag {
                delivered,
                recv_at_ns,
                sent_at_ns,
                clocked,
                limited,
                pushed,
                phase,
            });
            self.current_tag = Some(self.tags.len() - 1);
            self.tags.len() - 1
        } else {
            self.current_tag.unwrap()
        };
        if !filler {
            self.sum += bytes as u64;
        }
        let slot = (ctr as usize) & (SEND_RING_SIZE - 1);
        self.ring[slot] = Some(SendInfo {
            ctr,
            at_ns: now_ns,
            sum: self.sum,
            tag: tag_idx,
            bytes: bytes.min(u16::MAX as usize) as u16,
            kind,
            told: false,
        });
        self.last_sent_ns = now_ns;
    }

    fn decay_loss(&mut self, now_ns: i64) {
        let dt = now_ns.saturating_sub(self.loss_at_ns).max(0) as f64 / 1e9;
        let decay = (-dt / LOSS_TAU_SECS).exp();
        self.loss_sent *= decay;
        self.loss_recv *= decay;
        self.loss_at_ns = now_ns;
    }

    pub fn on_ack(&mut self, ack: Ack, now_ns: i64) -> Sample {
        self.changes += 1;
        let slot = (ack.ctr as usize) & (SEND_RING_SIZE - 1);
        let info = self.ring[slot].filter(|si| si.ctr == ack.ctr);
        let mut sample = Sample::default();
        let mut rs = RateSample::default();
        if let Some(si) = info {
            sample.bytes = si.bytes as usize;
            let tag = self.tags.get(si.tag).copied().unwrap_or_default();
            if !si.told && ack.hold < MAX_HOLD {
                if let Some(entry) = &mut self.ring[slot] {
                    entry.told = true;
                }
                let rtt_ns = (now_ns
                    .saturating_sub(self.epoch_ns)
                    .saturating_sub(si.at_ns.saturating_sub(self.epoch_ns))
                    .saturating_sub(dur_ns(ack.hold)))
                .max(1_000);
                sample.rtt = ns_dur(rtt_ns);
                self.last_rtt = sample.rtt;
                self.rtt_samples += 1;
                if !self.seeded {
                    self.srtt = sample.rtt;
                    self.rttvar = sample.rtt / 2;
                    self.seeded = true;
                } else {
                    let err = (dur_ns(self.srtt) - rtt_ns).abs();
                    self.rttvar = ns_dur((3 * dur_ns(self.rttvar) + err) / 4);
                    self.srtt = ns_dur((7 * dur_ns(self.srtt) + rtt_ns) / 8);
                }
                // Forward queue from the receiver's clock: the
                // unknown clock offset is a constant the window
                // minimum removes; return-path queue never enters.
                let owd = ack.recv_at_ns.saturating_sub(si.at_ns);
                let queue_ns = owd.saturating_sub(self.owd.add(owd, now_ns)).max(0);
                sample.queue = ns_dur(queue_ns);
                self.queue = sample.queue;
                let least = self.least.add(rtt_ns, now_ns).min(rtt_ns);
                rs.rtt = sample.rtt;
                rs.out = ns_dur(least + queue_ns);
                rs.queue = sample.queue;
                rs.sent_ns = si.at_ns;
            }
            // Delivery-rate sample measured from the tag baseline,
            // on the receiver's clock when known.
            let mut interval = if tag.clocked {
                ack.recv_at_ns.saturating_sub(tag.recv_at_ns)
            } else {
                now_ns.saturating_sub(self.epoch_ns) - tag.sent_at_ns.saturating_sub(self.epoch_ns)
            };
            interval = interval.max(si.at_ns.saturating_sub(tag.sent_at_ns));
            let floor_ns = if self.rate.min_rtt.is_zero() {
                1_000_000
            } else {
                dur_ns(self.rate.min_rtt)
            };
            let denom = interval.max(floor_ns / 2).max(1) as f64 / 1e9;
            rs.rate = ack.bytes.saturating_sub(tag.delivered) as f64 / denom;
            rs.prior_delivered = tag.delivered;
            rs.app_limited = tag.limited;
            rs.cruised = tag.phase == PHASE_CRUISE;
            self.ack_sum = self.ack_sum.max(si.sum);
            if self.limited_until > 0 && ack.bytes >= self.limited_until {
                self.limited_until = 0;
            }
        }

        // Stale report: RTT part only, never touch rate/loss.
        if let Some(last) = self.last {
            if ack.bytes < last.bytes || ack.packets < last.packets || ack.number < last.number {
                return sample;
            }
        }
        let last = self.last.unwrap_or_default();
        let advanced = self.first || ack.bytes > last.bytes || ack.number > last.number;

        if (self.first || self.last.is_some()) && ack.number > last.number {
            self.decay_loss(now_ns);
            let sent_n = ack.number - last.number;
            let got = ack.packets.saturating_sub(last.packets) + self.late;
            let arrived = got.min(sent_n);
            self.late = got - arrived;
            self.fated += sent_n;
            self.lost += sent_n - arrived;
            self.loss_sent += sent_n as f64;
            self.loss_recv += arrived as f64;
            // Fate by phase: arrival share spread over the span's
            // known send records. P1-simplified: pushed/tooLong
            // exclusions and cycle fate omitted.
            let share = arrived as f64 / sent_n.max(1) as f64;
            let base = ack.ctr.wrapping_sub(ack.number);
            let mut by_phase = [0f64; 5];
            let mut known = 0f64;
            for n in (last.number + 1)..=ack.number {
                let ctr = base.wrapping_add(n);
                if let Some(si) =
                    self.ring[(ctr as usize) & (SEND_RING_SIZE - 1)].filter(|si| si.ctr == ctr)
                {
                    let phase = self
                        .tags
                        .get(si.tag)
                        .map(|t| t.phase)
                        .unwrap_or(PHASE_UNCOUNTED);
                    by_phase[(phase as usize).min(4)] += si.bytes as f64;
                    known += si.bytes as f64;
                }
            }
            if known > 0.0 {
                for (phase, bytes) in by_phase.iter().enumerate() {
                    if *bytes > 0.0 {
                        self.rate
                            .fate_of(phase as u8, bytes * share, bytes * (1.0 - share));
                    }
                }
            }
        } else if ack.packets > last.packets {
            // Late arrivals: backfill the loss ledger, capped.
            let late_now = ack.packets - last.packets;
            self.late += late_now;
            self.decay_loss(now_ns);
            self.loss_recv += (late_now as f64)
                .min(self.loss_sent - self.loss_recv)
                .max(0.0);
        }

        self.last = Some(ack);
        self.first = false;
        self.heard_ns = now_ns;
        if advanced {
            let inflight = self.sum.saturating_sub(self.ack_sum) as i64;
            self.rate.on_ack(now_ns, ack.bytes, rs, inflight);
        }
        sample
    }

    /// Decayed loss estimate, once at least 50 packets measured.
    pub fn loss(&self) -> Option<f64> {
        if self.loss_sent >= 50.0 {
            Some((1.0 - self.loss_recv / self.loss_sent).clamp(0.0, 1.0))
        } else {
            None
        }
    }

    pub fn pacing_rate(&self) -> f64 {
        self.rate.pacing_rate(self.srtt)
    }

    pub fn cwnd(&self) -> i64 {
        self.rate.cwnd()
    }

    pub fn inflight(&self) -> i64 {
        self.sum.saturating_sub(self.ack_sum) as i64
    }

    pub fn mode(&self) -> Mode {
        self.rate.mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: i64 = 1_000_000;

    #[test]
    fn pacer_admit_wait_drop_held_spend() {
        let mut p = Pacer::new(0.0); // default 64KiB cap
                                     // rate<=0: no limit, not held.
        assert!(!p.pace_at(0.0, 100_000, Duration::ZERO, 0, &mut |_| 0));
        assert!(!p.held());
        // 1MB/s, depth=2ms*rate=2000; after 10ms idle tokens clamp
        // to depth, a 1500B datagram goes at once and is deducted.
        assert!(!p.pace_at(1e6, 1500, Duration::ZERO, 10 * MS, &mut |_| 10 * MS));
        assert!(!p.held());
        assert_eq!(p.tokens(), 500.0);
        // Next 1500B needs 1ms wait: held, sleeps, admitted.
        let mut slept = Duration::ZERO;
        assert!(
            !p.pace_at(1e6, 1500, Duration::from_millis(50), 10 * MS, &mut |w| {
                slept = w;
                10 * MS + dur_ns(w)
            })
        );
        assert!(p.held());
        assert_eq!(slept, Duration::from_millis(1));
        assert_eq!(p.tokens(), 0.0);
        // Wait beyond max_wait: shed, still held.
        assert!(
            p.pace_at(1e6, 1500, Duration::from_micros(100), 11 * MS, &mut |_| 11
                * MS)
        );
        assert!(p.held());
        // Spend may drive tokens negative.
        p.spend(2000);
        assert_eq!(p.tokens(), -2000.0);
    }

    #[test]
    fn pacer_depth_at_least_datagram() {
        // Low rate, sparse stream: depth floor is the datagram, so
        // after a long silence it is admitted without waiting.
        let mut p = Pacer::new(0.0);
        assert!(!p.pace_at(1000.0, 1200, Duration::ZERO, 0, &mut |_| 0) || p.held());
        assert!(!p.pace_at(1000.0, 1200, Duration::ZERO, 10_000 * MS, &mut |_| 0));
        assert!(!p.held());
    }

    #[test]
    fn windowed_min_two_halves() {
        let mut w = WindowedMin::new(100);
        assert_eq!(w.add(10, 0), 10);
        assert_eq!(w.add(5, 50), 5);
        assert_eq!(w.add(8, 101), 5); // prev half still counts
        assert_eq!(w.add(7, 202), 7); // rotated again
        assert_eq!(w.min(), Some(7));
    }

    #[test]
    fn max_filter_window() {
        let mut f = MaxFilter::new();
        f.update(0, 10.0);
        f.update(1, 8.0);
        assert_eq!(f.get(), 10.0);
        f.update(9, 9.0);
        assert_eq!(f.get(), 10.0);
        f.update(10, 3.0); // round 0 falls out of the 10-round window
        assert_eq!(f.get(), 9.0);
        f.scale(0.5);
        assert_eq!(f.get(), 4.5);
        f.reset(20, 7.0);
        assert_eq!(f.get(), 7.0);
    }

    fn ack_sample(rate: f64, prior: u64, rtt_ms: u64) -> RateSample {
        RateSample {
            rate,
            prior_delivered: prior,
            app_limited: false,
            rtt: Duration::from_millis(rtt_ms),
            out: Duration::from_millis(rtt_ms),
            queue: Duration::ZERO,
            sent_ns: 0,
            cruised: false,
        }
    }

    #[test]
    fn rate_startup_drain_probe_bw() {
        let mut r = Rate::new(1200);
        assert_eq!(r.mode, Mode::Startup);
        assert_eq!(r.pacing_gain, HIGH_GAIN);
        // Bandwidth plateaus: full pipe after 3 flat rounds.
        let mut delivered = 0u64;
        for i in 0..8 {
            delivered += 100_000;
            r.on_ack(
                i * 100 * MS,
                delivered,
                ack_sample(1e6, delivered - 100_000, 50),
                50_000,
            );
            if r.filled {
                break;
            }
        }
        assert!(r.filled, "startup should fill on a plateau");
        // filled and Startup->Drain happen in the same on_ack
        // upstream; keep inflight above BDP so it stays in Drain.
        r.on_ack(
            900 * MS,
            delivered + 100_000,
            ack_sample(1e6, delivered, 50),
            100_000,
        );
        assert_eq!(r.mode, Mode::Drain);
        assert!((r.pacing_gain - 1.0 / HIGH_GAIN).abs() < 1e-9);
        // Inflight drained to BDP: ProbeBW at a cruise slot.
        delivered += 200_000;
        r.on_ack(
            1000 * MS,
            delivered,
            ack_sample(1e6, delivered - 100_000, 50),
            0,
        );
        assert_eq!(r.mode, Mode::ProbeBw);
        assert_eq!(r.cycle_idx, 2);
        assert_eq!(r.pacing_gain, 1.0);
        assert_eq!(r.cwnd_gain, 2.0);
    }

    #[test]
    fn rate_probe_bw_cycle_gains() {
        let mut r = Rate::new(1200);
        r.filled = true;
        r.min_rtt = Duration::from_millis(50);
        r.min_at_ns = 0;
        r.bw.update(0, 1e6);
        r.enter_probe_bw(0);
        // Cruise slots advance after >min_rtt each; walk to probe.
        let mut now = 0i64;
        for _ in 0..6 {
            now += 51 * MS;
            r.on_ack(now, 1_000_000 + now as u64, ack_sample(0.0, 0, 50), 0);
        }
        assert_eq!(r.cycle_idx, 0);
        assert_eq!(r.pacing_gain, 1.25);
        now += 51 * MS;
        r.on_ack(now, 2_000_000, ack_sample(0.0, 0, 50), 0);
        assert_eq!(r.cycle_idx, 1);
        assert_eq!(r.pacing_gain, 0.75);
    }

    #[test]
    fn rate_probe_rtt_on_min_rtt_expiry() {
        let mut r = Rate::new(1200);
        r.filled = true;
        r.min_rtt = Duration::from_millis(50);
        r.min_at_ns = 0;
        r.bw.update(0, 1e6);
        r.enter_probe_bw(0);
        // 11s later, RTT well above min+keep: min_at not refreshed.
        r.on_ack(11_000 * MS, 100_000, ack_sample(1e6, 0, 200), 100_000);
        assert_eq!(r.mode, Mode::ProbeRtt);
        assert_eq!(r.cwnd_gain, 0.5);
        // Inflight falls to the ProbeRTT window, one round passes,
        // back to ProbeBW with the probed minimum.
        r.on_ack(11_100 * MS, 200_000, ack_sample(1e6, 100_000, 60), 0);
        r.on_ack(11_200 * MS, 300_000, ack_sample(1e6, 200_000, 55), 0);
        r.on_ack(11_300 * MS, 400_000, ack_sample(1e6, 300_000, 55), 0);
        assert_eq!(r.mode, Mode::ProbeBw);
        assert_eq!(r.min_rtt, Duration::from_millis(55));
    }

    #[test]
    fn pacing_rate_floor_and_probe_down() {
        let mut r = Rate::new(1000);
        // No bw yet: initial = gain*init_cwnd/srtt.
        let p = r.pacing_rate(Duration::from_millis(100));
        assert!((p - HIGH_GAIN * 32_000.0 / 0.1).abs() < 1.0);
        r.bw.update(0, 1e6);
        r.filled = true;
        r.fate_runs = 1;
        r.loss_down = 0.5; // loss_factor = 2
        assert_eq!(r.loss_factor(), 2.0);
        r.mode = Mode::ProbeBw;
        r.pacing_gain = 1.0;
        let cruise = r.pacing_rate(Duration::from_millis(100));
        assert!((cruise - 1e6 * 0.988 * 2.0).abs() < 1.0);
        r.pacing_gain = 0.75; // probe down: no loss compensation
        let down = r.pacing_rate(Duration::from_millis(100));
        assert!((down - 0.75 * 1e6 * 0.988).abs() < 1.0);
        // Floor: 4*mss/srtt.
        r.bw.reset(1, 1.0);
        assert_eq!(r.pacing_rate(Duration::from_millis(100)), 40_000.0);
    }

    #[test]
    fn loss_factor_and_phases() {
        let mut r = Rate::new(100);
        assert_eq!(r.loss_factor(), 1.0); // unmeasured
        r.fate_of(0, 9000.0, 1000.0);
        r.weigh_loss();
        assert!((r.loss_down - 0.1).abs() < 1e-9);
        assert!((r.loss_factor() - 1.0 / 0.9).abs() < 1e-9);
        // Cruise losing markedly more: congested, no compensation.
        r.fate_of(1, 8000.0, 2000.0);
        r.weigh_loss();
        assert!(r.congested);
        assert_eq!(r.loss_factor(), 1.0);
        // Phases.
        assert_eq!(r.phase(false), PHASE_UNCOUNTED); // startup
        r.mode = Mode::Drain;
        assert_eq!(r.phase(false), PHASE_UNCOUNTED);
        r.drained = true;
        assert_eq!(r.phase(false), 0);
        r.mode = Mode::ProbeBw;
        r.pacing_gain = 0.75;
        assert_eq!(r.phase(false), 0);
        r.pacing_gain = 1.0;
        assert_eq!(r.phase(false), PHASE_CRUISE);
        r.pacing_gain = 1.25;
        assert_eq!(r.phase(false), 2);
        assert_eq!(r.phase(true), 2); // app-limited only below/at rate
        r.pacing_gain = 1.0;
        assert_eq!(r.phase(true), 0);
    }

    #[test]
    fn estimator_send_ack_rtt_loss_inflight() {
        let mut e = Estimator::new(0);
        e.sizes(1000);
        e.on_send(1, 1000, 0, Kind::Offered, true);
        assert_eq!(e.inflight(), 1000);
        let s = e.on_ack(
            Ack {
                ctr: 1,
                number: 1,
                packets: 1,
                bytes: 1000,
                recv_at_ns: 10 * MS,
                hold: Duration::ZERO,
            },
            20 * MS,
        );
        assert_eq!(s.rtt, Duration::from_millis(20));
        assert_eq!(s.queue, Duration::ZERO);
        assert_eq!(s.bytes, 1000);
        assert_eq!(e.srtt, Duration::from_millis(20));
        assert_eq!(e.inflight(), 0);
        assert_eq!(e.fated, 1);
        assert_eq!(e.lost, 0);
        // Second packet reported lost (number advances, packets do not).
        e.on_send(2, 1000, 20 * MS, Kind::Offered, true);
        e.on_send(3, 1000, 21 * MS, Kind::Offered, true);
        let s = e.on_ack(
            Ack {
                ctr: 3,
                number: 3,
                packets: 2,
                bytes: 2000,
                recv_at_ns: 31 * MS,
                hold: Duration::ZERO,
            },
            41 * MS,
        );
        assert_eq!(s.rtt, Duration::from_millis(20));
        assert_eq!(e.fated, 3);
        assert_eq!(e.lost, 1);
        assert!(e.loss().is_none()); // <50 measured
        assert!(e.pacing_rate() > 0.0);
        assert!(e.cwnd() >= 4 * 1000);
    }

    #[test]
    fn estimator_stale_ack_ignored() {
        let mut e = Estimator::new(0);
        e.on_send(1, 1000, 0, Kind::Offered, true);
        e.on_ack(
            Ack {
                ctr: 1,
                number: 1,
                packets: 1,
                bytes: 1000,
                recv_at_ns: 10 * MS,
                hold: Duration::ZERO,
            },
            20 * MS,
        );
        let fated = e.fated;
        e.on_send(2, 1000, 20 * MS, Kind::Offered, true);
        // Regressing report: no fate/loss movement.
        e.on_ack(
            Ack {
                ctr: 2,
                number: 0,
                packets: 0,
                bytes: 0,
                recv_at_ns: 5 * MS,
                hold: Duration::ZERO,
            },
            30 * MS,
        );
        assert_eq!(e.fated, fated);
        assert_eq!(e.lost, 0);
    }

    #[test]
    fn estimator_queue_from_receiver_clock() {
        let mut e = Estimator::new(0);
        // Receiver clock offset +5s; first packet sets owd minimum.
        e.on_send(1, 1000, 0, Kind::Offered, true);
        e.on_ack(
            Ack {
                ctr: 1,
                number: 1,
                packets: 1,
                bytes: 1000,
                recv_at_ns: 5010 * MS,
                hold: Duration::ZERO,
            },
            20 * MS,
        );
        e.on_send(2, 1000, 20 * MS, Kind::Offered, true);
        let s = e.on_ack(
            Ack {
                ctr: 2,
                number: 2,
                packets: 2,
                bytes: 2000,
                recv_at_ns: 5040 * MS,
                hold: Duration::ZERO,
            },
            50 * MS,
        );
        assert_eq!(s.queue, Duration::from_millis(10));
    }
}
