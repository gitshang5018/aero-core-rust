// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! stream 移植阶段 1 模块 B：reorder（内层数据报按 seq 重排）+ bytequeue
//! （分块 FIFO 字节队列）。
//!
//! 移植自 tsubasa v1.314.3 `internal/reorder/reorder.go` 与
//! `internal/stream/bytequeue.go`（规格见 docs/stream-port-spec-cc.md §4），
//! 语义逐条对齐上游。std-only，尚未接入 lib.rs（阶段 1 先独立交付、
//! `rustc --edition 2021 --test` 验证）。
//!
//! 与上游的表示差异（不改变语义）：
//! - 时间用 `Instant`/`Duration`；上游 `time.Time` 零值对应 `Option::None`
//!   （`deadline()` 返回 `None`），负时长（now 早于记录时刻）按上游
//!   `Sub` 为负的结果处理：release 不触发、迟到交付仍成立。
//! - payload 为所有权 `Vec<u8>`，emit 回调借用 `&[u8]`；槽中 payload 在
//!   emit 前先 take 出来。
//! - byteQueue 的全局 sync.Pool 分档（4/8/16/32K）改为每队列私有的
//!   free 表，档位选择公式与上游 `poolOf` 等价；`segment` 的
//!   `of *lent` 引用计数不在本模块内，`Segment { off, data }` 取完后经
//!   `take_done()` 交还调用方回收（对应上游 `readQ.done`/`backLocked`）。
//! - `ahead` 的预取（上游 near.Read）用逐 cacheline 触碰 + black_box
//!   近似，无语义效果。
//! - `accept_late` 的 window 为 `Duration`，零即关闭（上游负值亦关闭，
//!   Rust 无负 Duration）。

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// 按序缓存并释放带序号的数据包。
pub struct ReorderBuffer {
    start: u32,
    head: u32,
    ring: Vec<Slot>,
    mask: usize,
    hold: Duration,
    held: usize,
    span: usize,
    since: Option<Instant>,
    late: Duration,
    skipped: HashMap<u32, Instant>,
    skip_order: VecDeque<u32>,
}

struct Slot {
    payload: Vec<u8>,
    at: Option<Instant>,
    full: bool,
}

impl Slot {
    fn empty() -> Self {
        Self {
            payload: Vec::new(),
            at: None,
            full: false,
        }
    }

    fn clear(&mut self) {
        self.payload = Vec::new();
        self.at = None;
        self.full = false;
    }
}

impl ReorderBuffer {
    /// 创建重排缓冲区，深度取不小于 8 的 2 的幂。
    pub fn new(start: u32, depth: usize, hold: Duration) -> Self {
        let mut len = 8usize;
        while len < depth {
            len = len.checked_mul(2).expect("ring depth is too large");
        }

        Self {
            start,
            head: start,
            ring: (0..len).map(|_| Slot::empty()).collect(),
            mask: len - 1,
            hold: hold.max(Duration::from_millis(1)),
            held: 0,
            span: 0,
            since: None,
            late: Duration::ZERO,
            skipped: HashMap::new(),
            skip_order: VecDeque::new(),
        }
    }

    /// 插入数据包，并立即释放当前可连续处理的数据。
    pub fn push(&mut self, seq: u32, payload: Vec<u8>, now: Instant, emit: &mut impl FnMut(&[u8])) {
        let d = seq.wrapping_sub(self.head);

        if d == 0 {
            emit(&payload);
            self.head = self.head.wrapping_add(1);
            if self.span > 0 {
                self.span -= 1;
            }
            self.retire(emit);
            return;
        }

        if (d as i32) < 0 {
            if let Some(skipped_at) = self.skipped.remove(&seq) {
                if now <= skipped_at || now.duration_since(skipped_at) <= self.late {
                    emit(&payload);
                }
            }
            return;
        }

        if d as usize >= self.ring.len() {
            let to = seq.wrapping_sub(self.ring.len() as u32).wrapping_add(1);
            self.skip_to(to, now, emit);
            self.push(seq, payload, now, emit);
            return;
        }

        let index = (seq as usize) & self.mask;
        if self.ring[index].full {
            return;
        }

        if self.held == 0 {
            self.since = Some(now);
        }
        let slot = &mut self.ring[index];
        slot.payload = payload;
        slot.at = Some(now);
        slot.full = true;
        self.held += 1;
        self.span = self.span.max(d as usize + 1);
    }

    /// 返回当前等待数据的释放时限。
    pub fn deadline(&self) -> Option<Instant> {
        if self.held == 0 {
            None
        } else {
            self.since.map(|since| since + self.hold)
        }
    }

    /// 释放已等待达到时限的数据包，并跳过其前方缺口。
    pub fn release(&mut self, now: Instant, emit: &mut impl FnMut(&[u8])) {
        loop {
            if self.held == 0 {
                break;
            }
            let Some(since) = self.since else {
                break;
            };
            if now < since || now.duration_since(since) < self.hold {
                break;
            }

            // held > 0 保证 span 内必有已填槽，扫描必终止（与上游一致）。
            let mut first = self.head;
            while !self.ring[(first as usize) & self.mask].full {
                first = first.wrapping_add(1);
            }
            self.skip_to(first, now, emit);
        }
    }

    /// 返回当前缓冲区中已缓存的数据包数。
    pub fn pending(&self) -> usize {
        self.held
    }

    /// 返回下一个期望的序号。
    pub fn head(&self) -> u32 {
        self.head
    }

    /// 设置迟到包接收窗口，零时长会清除跳过记录。
    pub fn accept_late(&mut self, window: Duration) {
        self.late = window;
        if window.is_zero() {
            self.skipped.clear();
            self.skip_order.clear();
        }
    }

    /// 清空缓冲区并恢复初始序号，保留迟到接收窗口。
    pub fn reset(&mut self) {
        self.head = self.start;
        self.held = 0;
        self.span = 0;
        self.since = None;
        for slot in &mut self.ring {
            slot.clear();
        }
        self.skipped.clear();
        self.skip_order.clear();
    }

    fn skip_to(&mut self, to: u32, now: Instant, emit: &mut impl FnMut(&[u8])) {
        let mut gap = self.head;
        let walk = (to.wrapping_sub(self.head) as usize).min(self.span);

        for offset in 0..walk {
            let seq = self.head.wrapping_add(offset as u32);
            let index = (seq as usize) & self.mask;
            if self.ring[index].full {
                self.note_skipped(gap, seq, now);
                let payload = std::mem::take(&mut self.ring[index].payload);
                self.ring[index].clear();
                self.held -= 1;
                emit(&payload);
                gap = seq.wrapping_add(1);
            }
        }

        self.note_skipped(gap, to, now);
        self.span -= walk;
        self.head = to;
        self.retire(emit);
    }

    fn retire(&mut self, emit: &mut impl FnMut(&[u8])) {
        while self.span > 0 {
            let index = (self.head as usize) & self.mask;
            if !self.ring[index].full {
                break;
            }

            let payload = std::mem::take(&mut self.ring[index].payload);
            self.ring[index].clear();
            self.held -= 1;
            emit(&payload);
            self.head = self.head.wrapping_add(1);
            self.span -= 1;
        }

        if self.held == 0 {
            self.span = 0;
            self.since = None;
            return;
        }

        self.since = (0..self.span)
            .filter_map(|offset| {
                let seq = self.head.wrapping_add(offset as u32);
                let slot = &self.ring[(seq as usize) & self.mask];
                if slot.full {
                    slot.at
                } else {
                    None
                }
            })
            .min();
    }

    fn note_skipped(&mut self, mut from: u32, to: u32, now: Instant) {
        if self.late.is_zero() || from == to {
            return;
        }

        let limit = self.ring.len().saturating_mul(4);
        let distance = to.wrapping_sub(from) as usize;
        if distance > limit {
            from = to.wrapping_sub(limit as u32);
        }

        let mut seq = from;
        while seq != to {
            self.skipped.insert(seq, now);
            self.skip_order.push_back(seq);
            seq = seq.wrapping_add(1);
        }

        while let Some(&oldest) = self.skip_order.front() {
            let retain = self.skipped.get(&oldest).is_some_and(|at| {
                self.skip_order.len() <= limit
                    && (now <= *at || now.duration_since(*at) <= self.late)
            });
            if retain {
                break;
            }
            self.skipped.remove(&oldest);
            self.skip_order.pop_front();
        }
    }
}

/// 带有偏移量的字节段。
#[derive(Debug)]
pub struct Segment {
    /// 字节段的起始偏移量。
    pub off: u64,
    /// 字节段持有的数据。
    pub data: Vec<u8>,
}

enum Chunk {
    Pooled(Vec<u8>),
    Given(Segment),
}

impl Chunk {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Pooled(v) => v,
            Self::Given(sg) => &sg.data,
        }
    }
}

fn pool_of(n: usize) -> (usize, usize) {
    match n {
        0..=4096 => (0, 4096),
        4097..=8192 => (1, 8192),
        8193..=16384 => (2, 16384),
        _ => (3, 32768),
    }
}

/// 支持分档缓冲区复用和字节段回收的字节队列。
#[derive(Default)]
pub struct ByteQueue {
    chunks: VecDeque<Chunk>,
    head: usize,
    n: usize,
    run: usize,
    done: Vec<Segment>,
    free: [Vec<Vec<u8>>; 4],
}

impl ByteQueue {
    /// 创建空字节队列。
    pub fn new() -> Self {
        Self::default()
    }

    /// 返回队列中尚未取走的字节数。
    pub fn len(&self) -> usize {
        self.n
    }

    /// 判断队列中是否没有可读字节。
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    fn let_go(&mut self, k: Chunk) {
        match k {
            Chunk::Given(sg) => self.done.push(sg),
            Chunk::Pooled(mut v) => {
                let (i, _) = pool_of(v.capacity());
                v.clear();
                self.free[i].push(v);
            }
        }
    }

    fn slices(&self) -> impl Iterator<Item = &[u8]> + '_ {
        let head = self.head;
        self.chunks.iter().enumerate().map(move |(i, chunk)| {
            let bytes = chunk.bytes();
            if i == 0 {
                &bytes[head..]
            } else {
                bytes
            }
        })
    }

    /// 将字节拷贝到队列尾部，优先复用已有缓冲区。
    pub fn push(&mut self, mut p: &[u8]) {
        self.n += p.len();
        self.run += p.len();

        while !p.is_empty() {
            if let Some(Chunk::Pooled(v)) = self.chunks.back_mut() {
                let room = v.capacity() - v.len();
                if room > 0 {
                    let m = room.min(p.len());
                    v.extend_from_slice(&p[..m]);
                    p = &p[m..];
                    continue;
                }
            }

            let (i, capacity) = pool_of(self.n.min(self.run));
            let v = self.free[i]
                .pop()
                .unwrap_or_else(|| Vec::with_capacity(capacity));
            self.chunks.push_back(Chunk::Pooled(v));
        }
    }

    /// 接管字节段并追加到队列尾部，不拷贝其数据。
    pub fn give(&mut self, sg: Segment) {
        self.n += sg.data.len();
        self.run = 0;
        self.chunks.push_back(Chunk::Given(sg));
    }

    /// 从指定偏移量起向目标追加至多 n 个字节，不消耗队列数据。
    pub fn append_at(&self, dst: &mut Vec<u8>, mut off: usize, mut n: usize) {
        if off >= self.n || n == 0 {
            return;
        }

        for bytes in self.slices() {
            if off >= bytes.len() {
                off -= bytes.len();
                continue;
            }

            let m = n.min(bytes.len() - off);
            dst.extend_from_slice(&bytes[off..off + m]);
            off = 0;
            n -= m;

            if n == 0 {
                break;
            }
        }
    }

    /// 按每 64 字节触碰一字节的方式预取首块中的可读数据。
    pub fn ahead(&self, n: usize) {
        if let Some(chunk) = self.chunks.front() {
            let bytes = &chunk.bytes()[self.head..];
            let m = n.min(bytes.len());
            for i in (0..m).step_by(64) {
                std::hint::black_box(bytes[i]);
            }
        }
    }

    /// 丢弃队首至多 n 个字节，并回收已取完的数据块。
    pub fn discard(&mut self, n: usize) {
        let mut n = n.min(self.n);
        self.n -= n;

        while n > 0 {
            let left = self.chunks[0].bytes().len() - self.head;
            if n < left {
                self.head += n;
                return;
            }

            n -= left;
            self.head = 0;
            let chunk = self.chunks.pop_front().unwrap();
            self.let_go(chunk);
        }

        if self.n == 0 && !self.chunks.is_empty() && self.head == self.chunks[0].bytes().len() {
            self.reset();
        }
    }

    /// 将队首数据读入目标切片，消耗已读字节并返回实际读取量。
    pub fn read(&mut self, p: &mut [u8]) -> usize {
        let m = p.len().min(self.n);
        let mut copied = 0;

        for bytes in self.slices() {
            if copied == m {
                break;
            }

            let count = (m - copied).min(bytes.len());
            p[copied..copied + count].copy_from_slice(&bytes[..count]);
            copied += count;
        }

        self.discard(m);
        m
    }

    /// 清空队列并回收所有数据块，保留累计推入量和待交还字节段。
    pub fn reset(&mut self) {
        while let Some(chunk) = self.chunks.pop_front() {
            self.let_go(chunk);
        }
        self.head = 0;
        self.n = 0;
    }

    /// 取走所有待交还的字节段。
    pub fn take_done(&mut self) -> Vec<Segment> {
        std::mem::take(&mut self.done)
    }

    /// 返回待交还的字节段数量。
    pub fn done_len(&self) -> usize {
        self.done.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> Instant {
        Instant::now()
    }
    fn ms(t: Instant, n: u64) -> Instant {
        t + Duration::from_millis(n)
    }
    fn seg(off: u64, data: &[u8]) -> Segment {
        Segment {
            off,
            data: data.to_vec(),
        }
    }

    // ---------- reorder ----------

    #[test]
    fn reorder_in_order_retire() {
        let t = t0();
        let mut b = ReorderBuffer::new(0, 256, Duration::from_millis(40));
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(2, vec![2], t, &mut |p| out.push(p.to_vec()));
        b.push(1, vec![1], t, &mut |p| out.push(p.to_vec()));
        assert!(out.is_empty());
        assert_eq!(b.pending(), 2);
        assert_eq!(b.deadline(), Some(ms(t, 40)));
        b.push(0, vec![0], t, &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![0], vec![1], vec![2]]);
        assert_eq!(b.head(), 3);
        assert_eq!(b.pending(), 0);
        assert_eq!(b.deadline(), None);
    }

    #[test]
    fn reorder_duplicates_dropped() {
        let t = t0();
        let mut b = ReorderBuffer::new(0, 8, Duration::from_millis(40));
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(1, vec![1], t, &mut |p| out.push(p.to_vec()));
        b.push(1, vec![9], t, &mut |p| out.push(p.to_vec())); // held 的重复
        b.push(0, vec![0], t, &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![0], vec![1]]);
        out.clear();
        b.push(0, vec![0], t, &mut |p| out.push(p.to_vec())); // 已交付
        b.push(1, vec![1], t, &mut |p| out.push(p.to_vec()));
        assert!(out.is_empty());
    }

    #[test]
    fn reorder_release_after_hold() {
        let t = t0();
        let mut b = ReorderBuffer::new(0, 8, Duration::from_millis(40));
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(1, vec![1], t, &mut |p| out.push(p.to_vec()));
        b.release(ms(t, 39), &mut |p| out.push(p.to_vec()));
        assert!(out.is_empty());
        assert_eq!(b.head(), 0);
        b.release(ms(t, 40), &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![1]]);
        assert_eq!(b.head(), 2);
        out.clear();
        b.push(2, vec![2], ms(t, 41), &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![2]]);
    }

    #[test]
    fn reorder_release_second_gap_waits_from_its_first_arrival() {
        let t = t0();
        let mut b = ReorderBuffer::new(0, 8, Duration::from_millis(40));
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(1, vec![1], t, &mut |p| out.push(p.to_vec()));
        b.push(3, vec![3], ms(t, 10), &mut |p| out.push(p.to_vec()));
        // t+40：跳过 0 交付 1；缺口 2 的等待从 3 到达的 t+10 起算，未到期。
        b.release(ms(t, 40), &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![1]]);
        assert_eq!(b.head(), 2);
        assert_eq!(b.pending(), 1);
        assert_eq!(b.deadline(), Some(ms(t, 50)));
        b.release(ms(t, 50), &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![1], vec![3]]);
    }

    #[test]
    fn reorder_since_is_oldest_held() {
        let t = t0();
        let mut b = ReorderBuffer::new(0, 8, Duration::from_millis(40));
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(2, vec![2], t, &mut |p| out.push(p.to_vec()));
        b.push(1, vec![1], ms(t, 30), &mut |p| out.push(p.to_vec()));
        assert_eq!(b.deadline(), Some(ms(t, 40)));
        b.release(ms(t, 40), &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![1], vec![2]]);
    }

    #[test]
    fn reorder_far_ahead_forces_skip() {
        let t = t0();
        let mut b = ReorderBuffer::new(0, 8, Duration::from_millis(40));
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(1, vec![1], t, &mut |p| out.push(p.to_vec()));
        // d=20 >= ring 8：head 强行推进到 13，沿途的 1 先交付，20 入槽。
        b.push(20, vec![20], t, &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![1]]);
        assert_eq!(b.head(), 13);
        assert_eq!(b.pending(), 1);
        for s in 13..20u32 {
            b.push(s, vec![s as u8], t, &mut |p| out.push(p.to_vec()));
        }
        let want: Vec<Vec<u8>> = std::iter::once(1u8)
            .chain(13..=20)
            .map(|x| vec![x])
            .collect();
        assert_eq!(out, want);
        assert_eq!(b.head(), 21);
    }

    #[test]
    fn reorder_wraparound() {
        let t = t0();
        let start = u32::MAX - 1;
        let mut b = ReorderBuffer::new(start, 8, Duration::from_millis(40));
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(u32::MAX, vec![2], t, &mut |p| out.push(p.to_vec()));
        assert_eq!(b.pending(), 1);
        b.push(start, vec![1], t, &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![1], vec![2]]);
        assert_eq!(b.head(), 0);
        b.push(1, vec![4], t, &mut |p| out.push(p.to_vec()));
        b.push(0, vec![3], t, &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![1], vec![2], vec![3], vec![4]]);
        assert_eq!(b.head(), 2);
        out.clear();
        b.push(start, vec![1], t, &mut |p| out.push(p.to_vec())); // 回绕前的旧包
        assert!(out.is_empty());
    }

    #[test]
    fn reorder_late_accepted_once_within_window() {
        let t = t0();
        let mut b = ReorderBuffer::new(0, 8, Duration::from_millis(40));
        b.accept_late(Duration::from_secs(1));
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(1, vec![1], t, &mut |p| out.push(p.to_vec()));
        b.release(ms(t, 40), &mut |p| out.push(p.to_vec())); // 0 被跳过
        assert_eq!(out, vec![vec![1]]);
        b.push(0, vec![0], ms(t, 500), &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![1], vec![0]]);
        out.clear();
        b.push(0, vec![0], ms(t, 600), &mut |p| out.push(p.to_vec())); // 只交付一次
        assert!(out.is_empty());
    }

    #[test]
    fn reorder_late_expired_or_disabled() {
        let t = t0();
        // 默认不接受迟到。
        let mut b = ReorderBuffer::new(0, 8, Duration::from_millis(40));
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(1, vec![1], t, &mut |p| out.push(p.to_vec()));
        b.release(ms(t, 40), &mut |p| out.push(p.to_vec()));
        b.push(0, vec![0], ms(t, 41), &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![1]]);
        // 窗口 100ms，跳过时刻 t+40：t+140 恰好可交付，t+141 不可。
        for (at, want) in [(140u64, true), (141, false)] {
            let mut b = ReorderBuffer::new(0, 8, Duration::from_millis(40));
            b.accept_late(Duration::from_millis(100));
            let mut out: Vec<Vec<u8>> = Vec::new();
            b.push(1, vec![1], t, &mut |p| out.push(p.to_vec()));
            b.release(ms(t, 40), &mut |p| out.push(p.to_vec()));
            b.push(0, vec![0], ms(t, at), &mut |p| out.push(p.to_vec()));
            assert_eq!(out.len(), if want { 2 } else { 1 }, "at={at}");
        }
        // accept_late(0) 关闭并清表。
        let mut b = ReorderBuffer::new(0, 8, Duration::from_millis(40));
        b.accept_late(Duration::from_secs(1));
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(1, vec![1], t, &mut |p| out.push(p.to_vec()));
        b.release(ms(t, 40), &mut |p| out.push(p.to_vec()));
        b.accept_late(Duration::ZERO);
        b.push(0, vec![0], ms(t, 50), &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![1]]);
    }

    #[test]
    fn reorder_skipped_set_bounded_to_four_rings() {
        let t = t0();
        let mut b = ReorderBuffer::new(0, 8, Duration::from_millis(40));
        b.accept_late(Duration::from_secs(10));
        let mut out: Vec<Vec<u8>> = Vec::new();
        // 强行推进到 93：跳过 0..93，只记最近 4*8=32 个（61..93）。
        b.push(100, vec![100], t, &mut |p| out.push(p.to_vec()));
        assert_eq!(b.head(), 93);
        b.push(60, vec![60], t, &mut |p| out.push(p.to_vec()));
        assert!(out.is_empty());
        b.push(61, vec![61], t, &mut |p| out.push(p.to_vec()));
        b.push(92, vec![92], t, &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![61], vec![92]]);
    }

    #[test]
    fn reorder_reset() {
        let t = t0();
        let mut b = ReorderBuffer::new(5, 8, Duration::from_millis(40));
        b.accept_late(Duration::from_secs(1));
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(7, vec![7], t, &mut |p| out.push(p.to_vec()));
        b.reset();
        assert_eq!(b.head(), 5);
        assert_eq!(b.pending(), 0);
        assert_eq!(b.deadline(), None);
        b.push(5, vec![5], t, &mut |p| out.push(p.to_vec()));
        b.push(6, vec![6], t, &mut |p| out.push(p.to_vec()));
        b.push(7, vec![7], t, &mut |p| out.push(p.to_vec())); // 旧 held 已清，正常交付
        assert_eq!(out, vec![vec![5], vec![6], vec![7]]);
    }

    #[test]
    fn reorder_depth_and_hold_floors() {
        let t = t0();
        let mut b = ReorderBuffer::new(0, 1, Duration::ZERO); // depth->8, hold->1ms
        let mut out: Vec<Vec<u8>> = Vec::new();
        b.push(7, vec![7], t, &mut |p| out.push(p.to_vec()));
        assert_eq!(b.pending(), 1);
        assert_eq!(b.deadline(), Some(ms(t, 1)));
        // 8 距 head 恰为 ring 长度：推进到 1 后入槽，7 仍 held。
        b.push(8, vec![8], t, &mut |p| out.push(p.to_vec()));
        assert_eq!(b.head(), 1);
        assert_eq!(b.pending(), 2);
        b.release(ms(t, 1), &mut |p| out.push(p.to_vec()));
        assert_eq!(out, vec![vec![7], vec![8]]);
    }

    // ---------- bytequeue ----------

    #[test]
    fn bytequeue_pool_tiers() {
        assert_eq!(pool_of(0), (0, 4096));
        assert_eq!(pool_of(4096), (0, 4096));
        assert_eq!(pool_of(4097), (1, 8192));
        assert_eq!(pool_of(8192), (1, 8192));
        assert_eq!(pool_of(8193), (2, 16384));
        assert_eq!(pool_of(16384), (2, 16384));
        assert_eq!(pool_of(16385), (3, 32768));
        assert_eq!(pool_of(1 << 30), (3, 32768));
    }

    #[test]
    fn bytequeue_push_read_across_chunks() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let mut q = ByteQueue::new();
        q.push(&data[..60_000]);
        q.push(&data[60_000..]);
        assert_eq!(q.len(), 100_000);
        let mut buf = vec![0u8; 60_000];
        assert_eq!(q.read(&mut buf), 60_000);
        assert_eq!(buf, data[..60_000]);
        let mut tail = Vec::new();
        q.append_at(&mut tail, 0, usize::MAX);
        assert_eq!(tail, data[60_000..]);
        let mut buf = vec![0u8; 50_000];
        assert_eq!(q.read(&mut buf), 40_000);
        assert_eq!(buf[..40_000], data[60_000..]);
        assert!(q.is_empty());
        assert_eq!(q.read(&mut buf), 0);
    }

    #[test]
    fn bytequeue_append_at_offset_and_clamp() {
        let mut q = ByteQueue::new();
        q.push(b"hello ");
        q.give(seg(6, b"world"));
        let mut dst = b">>".to_vec();
        q.append_at(&mut dst, 3, 100);
        assert_eq!(dst, b">>lo world");
        q.append_at(&mut dst, 11, 5); // off == len
        q.append_at(&mut dst, 999, 5);
        q.append_at(&mut dst, 0, 0);
        assert_eq!(dst, b">>lo world");
        assert_eq!(q.len(), 11); // append_at 不消耗
    }

    #[test]
    fn bytequeue_discard_partial_and_over() {
        let mut q = ByteQueue::new();
        q.push(b"abcdef");
        q.discard(2);
        let mut buf = [0u8; 8];
        assert_eq!(q.read(&mut buf), 4);
        assert_eq!(&buf[..4], b"cdef");
        q.push(b"xy");
        q.discard(100);
        assert_eq!(q.len(), 0);
        q.discard(0);
        assert_eq!(q.len(), 0);
    }

    #[test]
    fn bytequeue_give_done_in_order() {
        let mut q = ByteQueue::new();
        q.give(seg(10, b"aa"));
        q.push(b"bb");
        q.give(seg(14, b"cc"));
        let mut buf = [0u8; 3];
        assert_eq!(q.read(&mut buf), 3);
        assert_eq!(&buf, b"aab");
        assert_eq!(q.done_len(), 1); // aa 已取完交还，cc 未取
        let mut buf = [0u8; 8];
        assert_eq!(q.read(&mut buf), 3);
        assert_eq!(&buf[..3], b"bcc");
        let done = q.take_done();
        assert_eq!(done.iter().map(|s| s.off).collect::<Vec<_>>(), vec![10, 14]);
        assert_eq!(done[0].data, b"aa");
        assert!(q.take_done().is_empty());
    }

    #[test]
    fn bytequeue_push_fills_pooled_not_given() {
        let mut q = ByteQueue::new();
        q.push(b"a");
        q.push(b"b");
        assert_eq!(q.chunks.len(), 1); // 填入同一 pooled chunk
        q.give(seg(2, b"cc"));
        q.push(b"d");
        assert_eq!(q.chunks.len(), 3); // 不填 given chunk，新开 pooled
        let mut buf = [0u8; 8];
        assert_eq!(q.read(&mut buf), 5);
        assert_eq!(&buf[..5], b"abccd");
    }

    #[test]
    fn bytequeue_chunk_sizing_and_reuse() {
        let mut q = ByteQueue::new();
        q.push(&vec![7u8; 40_000]); // 首块 32K，余量再开一块 32K
        assert_eq!(q.chunks.len(), 2);
        q.discard(40_000);
        assert_eq!(q.free[3].len(), 2);
        q.push(b"x"); // 小 push 用 4K 档，不动 32K 空闲表
        assert_eq!(q.free[3].len(), 2);
        q.push(&vec![7u8; 20_000]); // 填满 4K 后按 min(n,run) 取 32K 档复用
        assert_eq!(q.free[3].len(), 1);
        assert_eq!(q.len(), 20_001);
    }

    #[test]
    fn bytequeue_give_resets_run_for_sizing() {
        let mut q = ByteQueue::new();
        q.push(&vec![1u8; 30_000]);
        q.give(seg(30_000, b"g"));
        q.push(&vec![2u8; 10]); // run=10，新块按 4K 档而非队列总长
        match q.chunks.back() {
            Some(Chunk::Pooled(v)) => assert_eq!(v.capacity(), 4096),
            _ => panic!("last chunk should be pooled"),
        }
    }

    #[test]
    fn bytequeue_reset_returns_given_keeps_done_and_run() {
        let mut q = ByteQueue::new();
        q.give(seg(0, b"aa"));
        let mut buf = [0u8; 2];
        assert_eq!(q.read(&mut buf), 2);
        assert_eq!(q.done_len(), 1);
        q.give(seg(2, b"bb"));
        q.push(b"ccc");
        let run = q.run;
        q.reset();
        assert_eq!(q.len(), 0);
        assert_eq!(q.done_len(), 2); // reset 不清 done，bb 一并交还
        assert_eq!(q.run, run); // reset 不清 run（与上游一致）
        let done = q.take_done();
        assert_eq!(done.iter().map(|s| s.off).collect::<Vec<_>>(), vec![0, 2]);
    }

    #[test]
    fn bytequeue_empty_push_and_empty_segment() {
        let mut q = ByteQueue::new();
        q.push(b"");
        assert_eq!(q.chunks.len(), 0);
        q.give(seg(0, b""));
        q.push(b"x");
        q.discard(1); // 空 given 段先交还，再取 x
        assert_eq!(q.len(), 0);
        assert_eq!(q.done_len(), 1);
        let mut q = ByteQueue::new();
        q.give(seg(0, b""));
        q.discard(0); // 队首已耗尽时触发 reset 交还
        assert_eq!(q.done_len(), 1);
        assert_eq!(q.chunks.len(), 0);
    }

    #[test]
    fn bytequeue_ahead_is_noop() {
        let mut q = ByteQueue::new();
        q.ahead(100);
        q.push(b"hello");
        q.ahead(3);
        q.ahead(usize::MAX);
        assert_eq!(q.len(), 5);
        let mut buf = [0u8; 5];
        assert_eq!(q.read(&mut buf), 5);
        assert_eq!(&buf, b"hello");
    }

    #[test]
    fn bytequeue_model_against_vecdeque() {
        // 确定性 LCG 驱动混合操作，与 VecDeque<u8> 模型逐轮对账。
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut rnd = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        let mut q = ByteQueue::new();
        let mut model: VecDeque<u8> = VecDeque::new();
        let mut off = 0u64;
        let mut last_done_off: Option<u64> = None;
        for round in 0..300 {
            match rnd() % 4 {
                0 => {
                    let n = rnd() % 9000;
                    let data: Vec<u8> = (0..n).map(|i| (round + i) as u8).collect();
                    q.push(&data);
                    model.extend(&data);
                    off += n as u64;
                }
                1 => {
                    let n = rnd() % 9000;
                    let data: Vec<u8> = (0..n).map(|i| (round * 3 + i) as u8).collect();
                    q.give(Segment {
                        off,
                        data: data.clone(),
                    });
                    model.extend(&data);
                    off += n as u64;
                }
                2 => {
                    let n = rnd() % 9000;
                    let mut buf = vec![0u8; n];
                    let m = q.read(&mut buf);
                    let want: Vec<u8> = model.drain(..m).collect();
                    assert_eq!(buf[..m], want[..], "round {round}");
                }
                _ => {
                    let n = rnd() % 9000;
                    q.discard(n);
                    let m = n.min(model.len());
                    model.drain(..m);
                }
            }
            assert_eq!(q.len(), model.len(), "round {round}");
            let mut all = Vec::new();
            q.append_at(&mut all, 0, usize::MAX);
            assert_eq!(
                all,
                model.iter().copied().collect::<Vec<_>>(),
                "round {round}"
            );
            for s in q.take_done() {
                if let Some(prev) = last_done_off {
                    assert!(s.off > prev, "done 顺序 round {round}");
                }
                last_done_off = Some(s.off);
            }
        }
    }
}
