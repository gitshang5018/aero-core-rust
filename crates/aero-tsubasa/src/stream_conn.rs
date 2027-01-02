// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! stream 移植阶段 3：Conn/Stream 状态机骨架（最小可互操作子集）。
//!
//! 规格见 `docs/stream-port-conn-design.md`，语义对齐上游 tsubasa
//! v1.314.3 `internal/stream/{conn,stream}.go`（规格提取见
//! `docs/stream-port-spec-stream.md`）。std-only 纯状态机：无 IO、无
//! tokio、无 socket；时间以毫秒注入（`now_ms`，单调），输入是事件
//! （本地 open/write/close/reset、对端帧、report 判定、tick），输出是
//! 动作队列（`poll_action`）与按预算组好的包（`poll_packet`）。
//! 尚未接入 lib.rs/client.rs；独立验证：
//! `rustc --edition 2021 --test stream_conn.rs`。
//!
//! 分工边界：
//! - 本模块管流语义：OPEN/数据/FIN/RESET、MAXDATA 流控、report 节奏
//!   计数、PTO 探测时机、finished/reap/forgotten。
//! - stripe 层（阶段 2）管 packet 号、MEMBER、repair 供给与重建、
//!   TALLY 构建/解析；它把每个已发包的帧清单（`SentFrame`）登记，
//!   在 report 判定该包到达时经 `on_acked_frames` **恰好一次**回告
//!   （tally 的 settled 单调推进保证恰好一次；重复回告会重复扣
//!   unacked，属调用方违约）。
//! - report 帧本身（TALLY/AGAIN/WAYS/COPY）不进本模块；收包的
//!   eliciting/settled 信息经 `on_packet_meta` 喂入，`Action::ReportDue`
//!   通知 stripe/tally 层组 report，组好后调 `report_sent` 清计数。
//! - `Frame` 镜像已有 `stream_wire::Frame` 的子集；接入时二选一合并，
//!   不要长期维护两份枚举。DATAGRAM/MEMBER/REPAIR 与 report 帧在本层
//!   只以 `Frame::Other { eliciting }` 出现（eliciting 判定：own 帧中
//!   MEMBER 与 TALLY 不 eliciting，其余 eliciting）。
//!
//! 最小子集的取舍（与上游的已知差异，见设计文档 §2）：单 session、
//! 单 path、client 主开流（对端 OPEN 回 RESET 1）、不宣告
//! Cap312/Cap310/CapDatagram、接收窗口恒定（无 readerPace 自适应）、
//! stopped reset 带超时兜底、FIN offset 一致性校验比上游严。

use std::collections::{BTreeMap, VecDeque};

/// 默认单流窗口（上游 defaultStreamWindow）。改默认值即改协议：
/// 对端在收到 WINDOWS 前按此假设本端窗口。
pub const DEFAULT_STREAM_WINDOW: u64 = 8 << 20;
/// 默认全连接窗口（上游 defaultConnWindow）。
pub const DEFAULT_CONN_WINDOW: u64 = 32 << 20;
/// report 触发：eliciting 包计数阈值（上游 ackEvery，ACKFREQ 可下调）。
pub const ACK_EVERY: u32 = 8;
/// 信用步长分母（上游 creditStep）：读端每推进 window/32 发一次 MAXDATA。
pub const CREDIT_STEP: u64 = 32;
/// 窗口步长分母（上游 windowStep）：tellDue 的第二触发条件用。
pub const WINDOW_STEP: u64 = 8;
/// reset code：拨号失败 / 流数超限 / 本端不接受对端开流。
pub const RESET_DIAL_FAILED: u8 = 1;
/// reset code：对端违反流控或 FIN offset 不一致。
pub const RESET_FLOW_CONTROL: u8 = 2;
/// reset code：流所连的已不存在（上游 resetEnded；本地 Drop 亦用此码）。
pub const RESET_ENDED: u8 = 3;
/// reset code：本端已关闭读端、对端仍在发（上游 resetStopped）。
pub const RESET_STOPPED: u8 = 4;
/// OPEN 地址上限（alen u8）。
pub const MAX_ADDR_LEN: usize = 255;
/// forgotten 表保留上限（上游 reap：最后 1024 个且至少留 1 分钟）。
pub const FORGOTTEN_KEEP: usize = 1024;
pub const FORGOTTEN_MIN_AGE_MS: u64 = 60_000;
/// PTO 每次到期发的 probe 数（上游 maxPTOProbes）。
pub const MAX_PTO_PROBES: u32 = 2;
/// 组包时为 pn/below varint + MEMBER 预留的字节（上游 memberRoom=6，
/// pn/below 各至多 10B varint，实际通常 2-4B；骨架按保守值预留，
/// stripe 层组包时以真实长度为准）。
pub const PACKET_RESERVE: usize = 6 + 8;
/// 单个 Deliver 动作的最大字节（与 client.rs to_app 通道粒度对齐）。
pub const DELIVER_CHUNK: usize = 64 * 1024;

/// 本层认识的帧（镜像 stream_wire::Frame 子集）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Open { id: u64, addr: Vec<u8> },
    Stream { id: u64, off: u64, fin: bool, data: Vec<u8> },
    /// id=0 为全连接（累计新字节上限），否则单流最大 offset。绝对值。
    MaxData { id: u64, max: u64 },
    /// 发送方初始窗口（单流/全连接），仅非默认窗口时发一次。
    Windows { stream: u64, conn: u64 },
    Reset { id: u64, code: u8 },
    Ping,
    AckFreq { seq: u64, every: u64, delay_us: u64 },
    /// report 部分的 GONE：对端已结束此连接，或根本没有此连接。
    Gone,
    /// 本层不处理的帧（DATAGRAM/MEMBER/REPAIR/report 类）。
    Other { eliciting: bool },
}

impl Frame {
    fn eliciting(&self) -> bool {
        match self {
            Frame::Gone => false,
            Frame::Other { eliciting } => *eliciting,
            _ => true,
        }
    }
    /// 编码长度估算（组包预算用；与 stream_wire 编码一致）。
    fn encoded_len(&self) -> usize {
        fn uv(mut v: u64) -> usize {
            let mut n = 1;
            while v >= 0x80 {
                v >>= 7;
                n += 1;
            }
            n
        }
        match self {
            Frame::Open { id, addr } => 1 + uv(*id) + 1 + addr.len(),
            Frame::Stream { id, off, data, .. } => {
                1 + 1 + uv(*id) + uv(*off) + uv(data.len() as u64) + data.len()
            }
            Frame::MaxData { id, max } => 1 + uv(*id) + uv(*max),
            Frame::Windows { stream, conn } => 1 + uv(*stream) + uv(*conn),
            Frame::Reset { id, .. } => 1 + uv(*id) + 1,
            Frame::Ping | Frame::Gone => 1,
            Frame::AckFreq { seq, every, delay_us } => {
                1 + uv(*seq) + uv(*every) + uv(*delay_us)
            }
            Frame::Other { .. } => 0,
        }
    }
}

/// 已发包中一帧的登记项，report 判定到达后原样回告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentFrame {
    pub kind: SentKind,
    pub id: u64,
    pub len: u64,
    pub fin: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentKind {
    Open,
    Stream,
    Reset,
    Control,
}

/// `poll_packet` 组好的一个包（own 部分帧；report 部分由 stripe 层
/// 按 `Action::ReportDue` 另行搭车或独发，纯 report 包不消耗 pn）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutPacket {
    pub frames: Vec<Frame>,
    pub sent: Vec<SentFrame>,
    /// 包里没有“在等着发”的东西（只有控制帧）：路径速率测量不应
    /// 以它为准（上游 filler 语义）。
    pub filler: bool,
}

/// 状态机输出动作。Task 每轮 drain；Deliver 必须经 `app_read` 确认
/// 后才推进 consumed（背压环路，见设计文档 §6）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// 按序交付应用的字节。确认前不会对同一流重复发出。
    Deliver { id: u64, data: Vec<u8> },
    /// 对端 FIN 已连续到达且 read_q 已排空。
    Eof { id: u64 },
    /// 流失败：对端 reset（code 为对端码）或连接关闭（code=None）。
    Failed { id: u64, code: Option<u8> },
    /// server 模式下对端开流已宣告（数据可先于 OPEN 到达，占位后
    /// OPEN 到达才发此动作，且只发一次）。client 模式不产生。
    Accepted { id: u64, addr: Vec<u8> },
    /// 该发 report 了（计数阈值/ack_delay 到期/settled 推进/迟到包）。
    /// 合并触发：清掉前只发一次。组好 report 后调 `report_sent`。
    ReportDue,
    /// PTO 到期：发至多 MAX_PTO_PROBES 个 probe（stripe repair poke
    /// 或 PING），不受流控/窗口限制。
    ProbeDue,
    /// 连接已关闭（本端 close 的 farewell 由调用方重复发送 GONE；
    /// 对端 GONE 则 ended_there=true）。
    Closed { ended_there: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Closed,
    AddrTooLong,
    WriteClosed,
    Reset(Option<u8>),
    NoSuchStream,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// true=本端开流（奇数 id）；false=接受端（偶数 id，mock/服务端）。
    pub client: bool,
    pub stream_window: u64,
    pub conn_window: u64,
    /// 所有流未发字节总上限（上游 SendBuffer，默认 8MiB）。
    pub send_buffer: usize,
    /// 对端同时打开的流数上限，超限回 RESET 1（上游默认 4096）。
    pub max_streams: usize,
    /// 接收端最长扣留 report 的时间（上游 MaxAckDelay，默认 5ms）。
    pub max_ack_delay_ms: u64,
    /// read_closed 后 stopped reset 的超时兜底：正常路径等本端 FIN
    /// 被 ack 且 unacked 清零（上游语义，避免 reset 抢在待 repair 的
    /// 应答之前）；对端永不 ack 时超时强制发，防流泄漏。
    pub stopped_timeout_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            client: true,
            stream_window: DEFAULT_STREAM_WINDOW,
            conn_window: DEFAULT_CONN_WINDOW,
            send_buffer: 8 << 20,
            max_streams: 4096,
            max_ack_delay_ms: 5,
            stopped_timeout_ms: 10_000,
        }
    }
}

/// tick 时喂入的路径账号快照（来自 stream_cc Estimator；骨架只消费
/// 结论，不测 RTT/带宽，与上游 Config.Paths 分工一致）。
#[derive(Debug, Clone, Copy, Default)]
pub struct PathView {
    pub srtt_ms: u64,
    pub rttvar_ms: u64,
    pub cwnd_bytes: u64,
    pub max_packet: usize,
    /// 未被 report 结算的已发包数（上游 listed）。
    pub unsettled: u64,
    /// report 在途排队超过 SRTT/4（上游 reportsQueue）：此时计数
    /// 阈值不立即触发 report，靠 ack_delay。
    pub reports_queue: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnState {
    Active,
    /// 本端主动 close：不再组包，调用方重复发 farewell（GONE）。
    Closing,
    Closed,
}

struct Stream {
    id: u64,
    local: bool,
    addr: Vec<u8>,
    accepted: bool,
    // 发送
    send_q: VecDeque<u8>,
    send_next: u64,
    unacked: u64,
    lately: u64,
    write_closed: bool,
    fin_sent: bool,
    fin_acked: bool,
    open_sent: bool,
    open_acked: bool,
    peer_max: u64,
    peer_told: bool,
    heard_at: u64,
    // 接收
    read_q: VecDeque<u8>,
    segs: Vec<(u64, Vec<u8>)>, // 按 off 升序，gap 之后的段
    read_closed: bool,
    consumed: u64,
    recv_next: u64,
    recv_high: u64,
    recv_max: u64,
    said: u64,
    step: u64,
    fin_recv: bool,
    fin_off: u64,
    // reset/关闭
    reset_sent: bool,
    reset_recv: bool,
    reset_acked: bool,
    reset_code: u8,
    want_reset: bool,
    stopped: bool,
    stopped_since_ms: Option<u64>,
    // 交付
    deliver_pending: usize,
    eof_sent: bool,
    failed_sent: bool,
}

impl Stream {
    fn new(id: u64, local: bool, addr: Vec<u8>, peer_window: u64, cfg: &Config) -> Stream {
        Stream {
            id,
            local,
            addr,
            accepted: false,
            send_q: VecDeque::new(),
            send_next: 0,
            unacked: 0,
            lately: 0,
            write_closed: false,
            fin_sent: false,
            fin_acked: false,
            open_sent: false,
            open_acked: false,
            peer_max: peer_window,
            peer_told: false,
            heard_at: 0,
            read_q: VecDeque::new(),
            segs: Vec::new(),
            read_closed: false,
            consumed: 0,
            recv_next: 0,
            recv_high: 0,
            recv_max: cfg.stream_window,
            said: 0,
            step: (cfg.conn_window / CREDIT_STEP).max(1),
            fin_recv: false,
            fin_off: 0,
            reset_sent: false,
            reset_recv: false,
            reset_acked: false,
            reset_code: 0,
            want_reset: false,
            stopped: false,
            stopped_since_ms: None,
            deliver_pending: 0,
            eof_sent: false,
            failed_sent: false,
        }
    }

    fn fin_off_total(&self) -> u64 {
        self.send_next + self.send_q.len() as u64
    }
    fn fin_queued(&self) -> bool {
        self.write_closed
    }
    /// 上游 sendLimit：对端单流上限、连接剩余信用、以及“自对端上次
    /// 说话以来至多用掉剩余信用的四分之一”三者取小。最后一条防
    /// 没人读的流吃光连接信用。
    fn send_limit(&self, credit_left: u64) -> u64 {
        let quarter = self.heard_at + (credit_left + self.send_next - self.heard_at) / 4;
        self.peer_max.min(self.send_next + credit_left).min(quarter)
    }
    fn has_sendable(&self, credit_left: u64) -> bool {
        if self.reset_sent || self.reset_recv || self.want_reset {
            return false;
        }
        if self.local && !self.open_sent {
            return true;
        }
        if self.send_next < self.fin_off_total() && self.send_next < self.send_limit(credit_left) {
            return true;
        }
        self.fin_queued() && !self.fin_sent && self.send_next == self.fin_off_total()
    }
    /// 上游 kept：读端跟上的位置。gap 后字节算跟上（读端读不到，
    /// 不该扣窗口），但 read_q 已积压一个 step 时不再算。
    fn kept(&self) -> u64 {
        if self.recv_next - self.consumed >= self.step.max(1) {
            self.consumed
        } else {
            self.consumed + (self.recv_high - self.recv_next)
        }
    }
    fn tell_due(&self, window: u64) -> bool {
        let kept = self.kept();
        if kept >= self.said + self.step {
            return true;
        }
        kept + window >= self.recv_max + window / WINDOW_STEP
    }
    fn write_off(&mut self) {
        // reset 的流：已到达字节全算已读，归还连接窗口；丢 gap 段。
        self.consumed = self.consumed.max(self.recv_high);
        self.segs.clear();
    }
    fn finished(&self) -> bool {
        if self.reset_recv || (self.reset_sent && self.reset_acked) {
            return true;
        }
        let send_done = self.write_closed
            && self.fin_acked
            && self.send_q.is_empty()
            && self.unacked == 0;
        let recv_done = self.fin_recv
            && self.recv_next >= self.fin_off
            && (self.read_closed || self.read_q.is_empty());
        send_done && recv_done
    }
}

struct Forgotten {
    high: u64,
    at_ms: u64,
}

pub struct StreamConn {
    cfg: Config,
    state: ConnState,
    ended_there: bool,
    streams: BTreeMap<u64, Stream>,
    theirs: usize,
    next_id: u64,
    forgotten: BTreeMap<u64, Forgotten>,
    forgotten_order: VecDeque<u64>,
    ctrl: VecDeque<Frame>,
    actions: VecDeque<Action>,
    windows_pending: bool,
    // 发送信用（对端给本端的）
    peer_window: u64,
    conn_peer_max: u64,
    conn_told: bool,
    conn_sent: u64,
    // 接收信用（本端给对端的）
    conn_recvd: u64,
    conn_consumed_base: u64,
    conn_recv_max: u64,
    // report 节奏（接收侧）
    ack_thresh: u32,
    ack_delay_ms: u64,
    elicited_no_ack: u32,
    ack_due_ms: Option<u64>,
    report_due: bool,
    peer_af_seq: u64,
    // ACKFREQ（发送侧要求对端）
    af_seq: u64,
    af_every: u64,
    af_delay_ms: u64,
    // PTO
    last_eliciting_sent_ms: Option<u64>,
    pto_count: u32,
    view: PathView,
}

impl StreamConn {
    pub fn new(cfg: Config) -> StreamConn {
        let windows_pending = cfg.stream_window != DEFAULT_STREAM_WINDOW
            || cfg.conn_window != DEFAULT_CONN_WINDOW;
        StreamConn {
            next_id: if cfg.client { 1 } else { 2 },
            peer_window: DEFAULT_STREAM_WINDOW,
            conn_peer_max: DEFAULT_CONN_WINDOW,
            conn_recv_max: cfg.conn_window,
            ack_thresh: ACK_EVERY,
            ack_delay_ms: cfg.max_ack_delay_ms,
            windows_pending,
            cfg,
            state: ConnState::Active,
            ended_there: false,
            streams: BTreeMap::new(),
            theirs: 0,
            forgotten: BTreeMap::new(),
            forgotten_order: VecDeque::new(),
            ctrl: VecDeque::new(),
            actions: VecDeque::new(),
            conn_told: false,
            conn_sent: 0,
            conn_recvd: 0,
            conn_consumed_base: 0,
            elicited_no_ack: 0,
            ack_due_ms: None,
            report_due: false,
            peer_af_seq: 0,
            af_seq: 0,
            af_every: 0,
            af_delay_ms: 0,
            last_eliciting_sent_ms: None,
            pto_count: 0,
            view: PathView::default(),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.state == ConnState::Closed
    }
    pub fn ended_there(&self) -> bool {
        self.ended_there
    }
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    // ------------------------------------------------ 本地事件

    /// 开流：立即返回 id，不等对端应答；OPEN 与首批数据同包发出
    /// （0-RTT）。拨号失败表现为 Failed{code:Some(1)}，不是此处报错。
    pub fn open(&mut self, addr: &[u8]) -> Result<u64, Error> {
        if self.state != ConnState::Active {
            return Err(Error::Closed);
        }
        if addr.len() > MAX_ADDR_LEN {
            return Err(Error::AddrTooLong);
        }
        let id = self.next_id;
        self.next_id += 2;
        let s = Stream::new(id, true, addr.to_vec(), self.peer_window, &self.cfg);
        self.streams.insert(id, s);
        Ok(id)
    }

    /// 入队待发字节，返回接受数（受 send_buffer 份额限制；0 表示
    /// 暂时没份额，调用方等 `send_room` 变大后重试，不要无界积压）。
    pub fn write(&mut self, id: u64, data: &[u8]) -> Result<usize, Error> {
        if self.state != ConnState::Active {
            return Err(Error::Closed);
        }
        let room = self.send_room(id);
        let s = self.streams.get_mut(&id).ok_or(Error::NoSuchStream)?;
        if s.reset_sent || s.reset_recv {
            return Err(Error::Reset(None));
        }
        if s.write_closed {
            return Err(Error::WriteClosed);
        }
        let n = data.len().min(room);
        s.send_q.extend(&data[..n]);
        Ok(n)
    }

    /// 该流当前可再入队的字节数（份额 = send_buffer / 有待发数据的
    /// 流数，至少 32KiB、至多 send_buffer；上游 grant 的简化）。
    pub fn send_room(&self, id: u64) -> usize {
        let Some(s) = self.streams.get(&id) else { return 0 };
        let filling = self
            .streams
            .values()
            .filter(|x| !x.send_q.is_empty() || x.id == id)
            .count()
            .max(1);
        let share = (self.cfg.send_buffer / filling)
            .max(32 * 1024)
            .min(self.cfg.send_buffer);
        share.saturating_sub(s.send_q.len())
    }

    /// 半关闭：已排队字节发完后发 FIN（搭最后一字节或单独发）。
    pub fn close_write(&mut self, id: u64) {
        if let Some(s) = self.streams.get_mut(&id) {
            s.write_closed = true;
        }
    }

    /// 双向关闭：FIN 照发；之后到达的数据确认后丢弃并触发
    /// resetStopped（等本端已写数据 ack 后，带超时兜底）。
    pub fn close(&mut self, id: u64) {
        if let Some(s) = self.streams.get_mut(&id) {
            s.write_closed = true;
            s.read_closed = true;
            // read_q 中未交付的算已消费，归还窗口。
            let unread = s.read_q.len() as u64;
            s.read_q.clear();
            s.consumed += unread;
            s.deliver_pending = 0;
        }
    }

    /// 双向中止：清 send_q，排 RESET 控制帧（可靠性靠 stripe 保管
    /// 该包；finished 等 reset_acked）。
    pub fn reset(&mut self, id: u64, code: u8) {
        if let Some(s) = self.streams.get_mut(&id) {
            if !s.reset_sent && !s.reset_recv {
                s.reset_code = code;
                s.want_reset = true;
            }
        }
        self.flush_want_resets();
    }

    /// 催发一个 eliciting 包（路径变化后让对端学新路径/探活）。
    pub fn request_ping(&mut self) {
        if self.state == ConnState::Active {
            self.ctrl.push_back(Frame::Ping);
        }
    }

    /// 本端主动结束连接：之后 poll_packet 不再组包，调用方在每条
    /// path 上重复发 farewell（report 部分装 GONE，次数/间隔/长度
    /// 随机化在调用方），发完调 `mark_closed`。
    pub fn close_conn(&mut self) {
        if self.state == ConnState::Active {
            self.state = ConnState::Closing;
            self.fail_all_streams();
        }
    }

    /// 不通知对端直接结束（对端已结束/session 死亡时用）。
    pub fn drop_conn(&mut self, ended_there: bool) {
        if self.state != ConnState::Closed {
            self.state = ConnState::Closed;
            self.ended_there = ended_there;
            self.fail_all_streams();
            self.actions.push_back(Action::Closed { ended_there });
        }
    }

    pub fn mark_closed(&mut self) {
        if self.state == ConnState::Closing {
            self.state = ConnState::Closed;
            self.actions.push_back(Action::Closed { ended_there: false });
        }
    }

    fn fail_all_streams(&mut self) {
        for s in self.streams.values_mut() {
            if !s.failed_sent && !s.finished() {
                s.failed_sent = true;
                self.actions.push_back(Action::Failed { id: s.id, code: None });
            }
        }
    }

    // ------------------------------------------------ 对端帧

    /// 喂一个到达包的 own 帧（report 帧已由 stripe/tally 层剥离；
    /// GONE 例外，可经此喂入）。帧按序处理，与上游 onFrames 一致。
    pub fn on_frames(&mut self, frames: &[Frame], now_ms: u64) {
        for f in frames {
            match f {
                Frame::Gone => {
                    self.drop_conn(true);
                    return;
                }
                Frame::Open { id, addr } => self.on_open(*id, addr),
                Frame::Stream { id, off, fin, data } => {
                    self.on_stream_data(*id, *off, data, *fin, now_ms)
                }
                Frame::MaxData { id, max } => self.on_max_data(*id, *max),
                Frame::Windows { stream, conn } => self.on_windows(*stream, *conn),
                Frame::Reset { id, code } => self.on_reset(*id, *code, now_ms),
                Frame::AckFreq { seq, every, delay_us } => {
                    if *seq > self.peer_af_seq {
                        self.peer_af_seq = *seq;
                        self.ack_thresh = (*every).clamp(1, ACK_EVERY as u64) as u32;
                        self.ack_delay_ms =
                            (delay_us / 1000).min(self.cfg.max_ack_delay_ms);
                    }
                }
                Frame::Ping | Frame::Other { .. } => {}
            }
            if self.state == ConnState::Closed {
                return;
            }
        }
        self.reap(now_ms);
    }

    fn on_open(&mut self, id: u64, addr: &[u8]) {
        let Some(s) = self.peer_stream(id) else { return };
        if self.cfg.client {
            // 最小子集不接受对端开流：回 RESET 1（占位流保留，
            // 后续数据按 reset_sent 的 write_off 归还连接信用）。
            let s = self.streams.get_mut(&s).unwrap();
            if !s.reset_sent {
                s.reset_code = RESET_DIAL_FAILED;
                s.want_reset = true;
            }
            self.flush_want_resets();
            return;
        }
        let s = self.streams.get_mut(&s).unwrap();
        let announce = s.addr.is_empty() && !s.accepted;
        if announce {
            s.addr = addr.to_vec();
            s.accepted = true;
            self.actions.push_back(Action::Accepted { id, addr: addr.to_vec() });
        }
    }

    fn on_max_data(&mut self, id: u64, max: u64) {
        if id == 0 {
            self.conn_told = true;
            if max > self.conn_peer_max {
                self.conn_peer_max = max;
            }
        } else if let Some(s) = self.streams.get_mut(&id) {
            // 等值重发表示读端已推进：同样更新 heard_at（sendLimit
            // 的四分之一项据此放行）。
            if max >= s.peer_max || !s.peer_told {
                s.peer_max = max;
                s.heard_at = s.send_next;
            }
            s.peer_told = true;
        }
    }

    fn on_windows(&mut self, stream: u64, conn: u64) {
        if !self.conn_told {
            self.conn_peer_max = conn;
        }
        self.peer_window = stream;
        for s in self.streams.values_mut() {
            if !s.peer_told {
                s.peer_max = stream;
            }
        }
    }

    fn on_reset(&mut self, id: u64, code: u8, now_ms: u64) {
        if let Some(s) = self.streams.get_mut(&id) {
            s.reset_recv = true;
            s.write_off();
            s.send_q.clear();
            if !s.failed_sent {
                s.failed_sent = true;
                self.actions.push_back(Action::Failed { id, code: Some(code) });
            }
        } else if (id % 2 == 1) != self.cfg.client && !self.forgotten.contains_key(&id) {
            // 对端 reset 了自己刚开、我还没见过的流：记 forgotten，
            // 迟到的 OPEN 不得把它复活。
            self.forget(id, 0, now_ms);
        }
    }

    /// 找对端流，不存在则占位建（数据可先于 OPEN 到达）。返回 None
    /// 表示不建：奇偶非法/已 forgotten/连接已关；超 MaxStreams 时
    /// 回 RESET 1 并 forget。
    fn peer_stream(&mut self, id: u64) -> Option<u64> {
        if self.streams.contains_key(&id) {
            return Some(id);
        }
        let peer_odd = !self.cfg.client;
        if id == 0 || (id % 2 == 1) != peer_odd || self.state != ConnState::Active {
            return None;
        }
        if self.forgotten.contains_key(&id) {
            return None;
        }
        if self.theirs >= self.cfg.max_streams {
            self.forget(id, 0, 0);
            self.ctrl.push_back(Frame::Reset { id, code: RESET_DIAL_FAILED });
            return None;
        }
        let s = Stream::new(id, false, Vec::new(), self.peer_window, &self.cfg);
        self.streams.insert(id, s);
        self.theirs += 1;
        Some(id)
    }

    fn on_stream_data(&mut self, id: u64, off: u64, data: &[u8], fin: bool, now_ms: u64) {
        let end = off.saturating_add(data.len() as u64);
        // 本端开的流必须已存在；对端流占位建；forgotten 的迟到数据
        // 按已读归还连接信用（只归还一次，high 单调）。
        let exists = if self.streams.contains_key(&id) {
            true
        } else if (id % 2 == 1) == self.cfg.client {
            self.late_data(id, end);
            false
        } else {
            match self.peer_stream(id) {
                Some(_) => true,
                None => {
                    self.late_data(id, end);
                    false
                }
            }
        };
        if !exists {
            return;
        }
        // 流控校验（上游 onStreamData）：对端未听说本端窗口时按默认
        // 窗口发送的量要收下——本端用默认窗口时 slack=0；非默认时
        // 首包 WINDOWS 告知后对端才收紧，此前按默认放行。
        let slack = DEFAULT_STREAM_WINDOW.saturating_sub(self.cfg.stream_window);
        let mut violation = end < off;
        {
            let s = self.streams.get_mut(&id).unwrap();
            if !violation && end > s.recv_max + slack {
                violation = true;
            }
            if !violation && end > s.recv_high {
                self.conn_recvd += end - s.recv_high;
                s.recv_high = end;
                let conn_slack =
                    DEFAULT_CONN_WINDOW.max(self.cfg.conn_window) - self.cfg.conn_window;
                if self.conn_recvd > self.conn_recv_max + conn_slack {
                    violation = true;
                }
            }
            if s.reset_recv || s.reset_sent {
                s.write_off();
                return;
            }
        }
        if violation {
            self.reset(id, RESET_FLOW_CONTROL);
            return;
        }
        let s = self.streams.get_mut(&id).unwrap();
        if fin {
            // FIN offset 首个为准；冲突或小于已收范围是协议错误
            // （比上游严：上游直接覆盖，骨架选择 reset 防误判完成）。
            if (s.fin_recv && s.fin_off != end) || end < s.recv_next {
                self.reset(id, RESET_FLOW_CONTROL);
                return;
            }
            s.fin_recv = true;
            s.fin_off = end;
        }
        if s.fin_recv && end > s.fin_off {
            self.reset(id, RESET_FLOW_CONTROL);
            return;
        }
        if s.read_closed && end > s.recv_next && !data.is_empty() {
            // 本端已关读端对端仍发：置 stopped，等本端已写数据 ack
            // 后 resetStopped（tick 里判定，带超时兜底）。数据确认
            // 后丢弃：consumed 跟上 recv_high 归还窗口。
            if !s.stopped {
                s.stopped = true;
                s.stopped_since_ms = Some(now_ms);
                if !s.want_reset {
                    s.reset_code = RESET_STOPPED;
                }
            }
            s.consumed = s.consumed.max(s.recv_high);
            s.recv_next = s.recv_next.max(end.min(s.recv_high));
            s.segs.clear();
            return;
        }
        if end > s.recv_next && !data.is_empty() {
            if off > s.recv_next {
                keep_segment(&mut s.segs, off, data);
            } else {
                let skip = (s.recv_next - off) as usize;
                deliver(s, &data[skip..]);
                // 拉入 gap 后已接上的段（可重叠，逐段裁剪）。
                while let Some(&(seg_off, _)) = s.segs.first() {
                    if seg_off > s.recv_next {
                        break;
                    }
                    let (_, seg) = s.segs.remove(0);
                    let have = (s.recv_next - seg_off) as usize;
                    if have < seg.len() {
                        deliver(s, &seg[have..]);
                    }
                }
            }
        }
    }

    fn late_data(&mut self, id: u64, end: u64) {
        if let Some(g) = self.forgotten.get_mut(&id) {
            if end > g.high {
                self.conn_consumed_base += end - g.high;
                self.conn_recvd += end - g.high;
                g.high = end;
            }
        }
    }

    // ------------------------------------------------ report / ack 回告

    /// 收包元信息（stripe 层在 on_frames 前后调用）：eliciting 包
    /// 计数达阈值或 ack_delay 到期触发 ReportDue；settled 推进发现
    /// 丢失、或迟到的 eliciting 包（pn < settled）立即触发。
    pub fn on_packet_meta(
        &mut self,
        eliciting: bool,
        settled_advanced: bool,
        late_eliciting: bool,
        now_ms: u64,
    ) {
        if settled_advanced || late_eliciting {
            self.queue_report();
        }
        if eliciting {
            self.elicited_no_ack += 1;
            if self.elicited_no_ack >= self.ack_thresh && !self.view.reports_queue {
                self.queue_report();
            } else if self.ack_due_ms.is_none() {
                self.ack_due_ms = Some(now_ms + self.ack_delay_ms);
            }
        }
    }

    fn queue_report(&mut self) {
        if !self.report_due {
            self.report_due = true;
            self.actions.push_back(Action::ReportDue);
        }
    }

    /// report 已组好发出（或搭车发出）：清计数与 ack_due。
    pub fn report_sent(&mut self) {
        self.report_due = false;
        self.elicited_no_ack = 0;
        self.ack_due_ms = None;
    }

    /// stripe/tally 层判定某已发包到达后回告其帧清单（恰好一次）。
    /// 更新 unacked/fin_acked/reset_acked/open_acked，并复位 PTO。
    pub fn on_acked_frames(&mut self, sent: &[SentFrame], now_ms: u64) {
        for f in sent {
            if let Some(s) = self.streams.get_mut(&f.id) {
                match f.kind {
                    SentKind::Stream => {
                        s.unacked = s.unacked.saturating_sub(f.len);
                        if f.fin {
                            s.fin_acked = true;
                        }
                    }
                    SentKind::Open => s.open_acked = true,
                    SentKind::Reset => s.reset_acked = true,
                    SentKind::Control => {}
                }
            }
        }
        self.pto_count = 0;
        self.reap(now_ms);
    }

    /// 应用确认已取走 Deliver 的 n 字节（或从 read_q 直接读走）：
    /// 推进 consumed，窗口更新在下一次 tick/poll_packet 时排队。
    pub fn app_read(&mut self, id: u64, n: usize) {
        if let Some(s) = self.streams.get_mut(&id) {
            let n = n.min(s.read_q.len());
            s.read_q.drain(..n);
            s.consumed += n as u64;
            s.deliver_pending = s.deliver_pending.saturating_sub(n);
        }
    }

    // ------------------------------------------------ 组包

    fn credit_left(&self) -> u64 {
        self.conn_peer_max - self.conn_sent.min(self.conn_peer_max)
    }

    pub fn has_unsent(&self) -> bool {
        if self.state != ConnState::Active {
            return false;
        }
        if self.windows_pending || !self.ctrl.is_empty() {
            return true;
        }
        let left = self.credit_left();
        self.streams.values().any(|s| s.has_sendable(left))
    }

    /// 按预算组一个包：WINDOWS（若待发）-> ctrl（MAXDATA/RESET/
    /// ACKFREQ/PING 按入队序）-> 流数据（lately 小的优先，OPEN 在
    /// 首个 STREAM 前同包，FIN 搭车或独发）。budget 是 own 部分
    /// 可用字节（调用方已扣 tunnel 帧头/封包开销与 report 搭车
    /// 长度）；骨架再预留 PACKET_RESERVE 给 pn/below/MEMBER。
    /// 无可发返回 None。组包即记账（send_next/conn_sent/unacked），
    /// 发送失败也按已发计，靠 stripe repair 兜底（上游语义）。
    pub fn poll_packet(&mut self, budget: usize, now_ms: u64) -> Option<OutPacket> {
        if self.state != ConnState::Active {
            return None;
        }
        self.queue_window_updates(now_ms);
        let mut room = budget.saturating_sub(PACKET_RESERVE);
        let mut frames: Vec<Frame> = Vec::new();
        let mut sent: Vec<SentFrame> = Vec::new();
        let mut has_data = false;

        if self.windows_pending {
            let f = Frame::Windows { stream: self.cfg.stream_window, conn: self.cfg.conn_window };
            if f.encoded_len() <= room {
                room -= f.encoded_len();
                frames.push(f);
                self.windows_pending = false;
            }
        }
        while let Some(f) = self.ctrl.front() {
            let len = f.encoded_len();
            if len > room {
                break;
            }
            room -= len;
            let f = self.ctrl.pop_front().unwrap();
            if let Frame::Reset { id, .. } = f {
                sent.push(SentFrame { kind: SentKind::Reset, id, len: 0, fin: false });
            }
            frames.push(f);
        }
        // 流数据：lately 升序（发得少的先发），同值按 id。
        let mut order: Vec<u64> = self.streams.keys().copied().collect();
        order.sort_by_key(|id| (self.streams[id].lately, *id));
        for id in order {
            if room == 0 {
                break;
            }
            let left = self.credit_left();
            let s = self.streams.get_mut(&id).unwrap();
            if s.reset_sent || s.reset_recv || s.want_reset {
                continue;
            }
            if s.local && !s.open_sent {
                let f = Frame::Open { id, addr: s.addr.clone() };
                // 上游：OPEN 后须还能装下 STREAM 头才同包发，否则等
                // 下一个包（避免 OPEN 独占小包）。
                if f.encoded_len() + 32 >= room + PACKET_RESERVE {
                    continue;
                }
                room -= f.encoded_len();
                frames.push(f);
                sent.push(SentFrame { kind: SentKind::Open, id, len: 0, fin: false });
                s.open_sent = true;
                has_data = true;
            }
            // 数据/FIN 段（一个流在一个包里至多一段，简化上游的
            // fillStream 循环；小包场景多包即可，语义不变）。
            let head = Frame::Stream { id, off: s.send_next, fin: false, data: Vec::new() }
                .encoded_len();
            if room <= head {
                continue;
            }
            let end = s.fin_off_total().min(s.send_limit(left));
            let (off, n, mut fin) = if s.send_next >= end {
                if s.fin_queued() && !s.fin_sent && s.send_next == s.fin_off_total() {
                    (s.send_next, 0usize, true)
                } else {
                    continue;
                }
            } else {
                let n = ((end - s.send_next) as usize)
                    .min(s.send_q.len())
                    .min(room - head);
                (s.send_next, n, false)
            };
            if s.fin_queued() && off + n as u64 == s.fin_off_total() {
                fin = true;
            }
            let data: Vec<u8> = s.send_q.drain(..n).collect();
            s.send_next += n as u64;
            s.unacked += n as u64;
            s.lately += n as u64;
            if fin {
                s.fin_sent = true;
            }
            self.conn_sent += n as u64;
            let f = Frame::Stream { id, off, fin, data };
            room -= f.encoded_len().min(room);
            frames.push(f);
            sent.push(SentFrame { kind: SentKind::Stream, id, len: n as u64, fin });
            has_data = true;
        }
        if frames.is_empty() {
            return None;
        }
        let eliciting = frames.iter().any(|f| f.eliciting());
        if eliciting {
            self.last_eliciting_sent_ms = Some(now_ms);
        }
        Some(OutPacket { frames, sent, filler: !has_data })
    }

    // ------------------------------------------------ tick / 定时

    fn pto_ms(&self) -> u64 {
        let (srtt, var) = if self.view.srtt_ms == 0 {
            (300, 150) // 上游 InitialRTT
        } else {
            (self.view.srtt_ms, self.view.rttvar_ms.max(1))
        };
        (srtt + 4 * var + self.cfg.max_ack_delay_ms) << self.pto_count.min(10)
    }

    /// 每轮调用：ack_delay 到期、PTO、stopped 超时、窗口更新排队、
    /// ACKFREQ 排队、reap。view 是路径账号快照。
    pub fn tick(&mut self, now_ms: u64, view: PathView) {
        self.view = view;
        if self.state != ConnState::Active {
            return;
        }
        if let Some(due) = self.ack_due_ms {
            if now_ms >= due {
                self.queue_report();
            }
        }
        // PTO：有未结算包、或想发但连接窗口不开，且距上次 eliciting
        // 发送超过 PTO。probe 不受流控限制（stripe 层执行）。
        let unanswered = view.unsettled > 0
            || (self.has_unsent() && self.credit_left() == 0);
        if unanswered {
            if let Some(last) = self.last_eliciting_sent_ms {
                if now_ms >= last + self.pto_ms() {
                    self.pto_count = (self.pto_count + 1).min(10);
                    self.last_eliciting_sent_ms = Some(now_ms);
                    self.actions.push_back(Action::ProbeDue);
                }
            }
        }
        self.queue_window_updates(now_ms);
        self.queue_ack_frequency();
        self.reap(now_ms);
    }

    /// 下一个定时唤醒时刻（ack_due / PTO / stopped 超时），供
    /// Task 的 sleep_until 取 min。None 表示无定时需求。
    pub fn next_deadline_ms(&self, now_ms: u64) -> Option<u64> {
        if self.state != ConnState::Active {
            return None;
        }
        let mut best: Option<u64> = self.ack_due_ms;
        if let Some(last) = self.last_eliciting_sent_ms {
            if self.view.unsettled > 0 || self.has_unsent() {
                let d = last + self.pto_ms();
                best = Some(best.map_or(d, |b| b.min(d)));
            }
        }
        for s in self.streams.values() {
            if let Some(since) = s.stopped_since_ms {
                if s.stopped && !s.reset_sent {
                    let d = since + self.cfg.stopped_timeout_ms;
                    best = Some(best.map_or(d, |b| b.min(d)));
                }
            }
        }
        best.map(|d| d.max(now_ms))
    }

    fn queue_ack_frequency(&mut self) {
        let mp = self.view.max_packet;
        if self.view.srtt_ms == 0 || mp < 256 {
            return;
        }
        let every = (self.view.cwnd_bytes / (4 * mp as u64)).clamp(1, ACK_EVERY as u64);
        let delay = (self.view.srtt_ms / 4).clamp(1, self.cfg.max_ack_delay_ms);
        if every == self.af_every && delay > self.af_delay_ms * 3 / 4 && delay < self.af_delay_ms * 5 / 4 {
            return;
        }
        self.af_seq += 1;
        self.af_every = every;
        self.af_delay_ms = delay;
        self.ctrl.push_back(Frame::AckFreq {
            seq: self.af_seq,
            every,
            delay_us: delay * 1000,
        });
    }

    /// 读端推进 -> MAXDATA 排队（单流 + 连接级）；stopped/cut 的
    /// reset 判定也在此（上游 queueWindowUpdates 同轮做）。
    fn queue_window_updates(&mut self, now_ms: u64) {
        if self.state != ConnState::Active {
            return;
        }
        let window = self.cfg.stream_window;
        let ids: Vec<u64> = self.streams.keys().copied().collect();
        let mut consumed_sum: u64 = 0;
        for id in ids {
            let s = self.streams.get_mut(&id).unwrap();
            // stopped reset：等本端 FIN acked 且 unacked 清零且已写
            // 字节都已发出（或已达 peer_max），或超时兜底。
            if s.stopped && !s.reset_sent && !s.reset_recv {
                let drained = s.fin_acked
                    && s.unacked == 0
                    && s.send_next >= s.fin_off_total().min(s.peer_max);
                let timed_out = s
                    .stopped_since_ms
                    .is_some_and(|t| now_ms >= t + self.cfg.stopped_timeout_ms);
                if drained || timed_out {
                    s.want_reset = true;
                }
            }
            consumed_sum += s.consumed;
            if !s.fin_recv && !s.reset_recv && !s.reset_sent && !s.stopped && s.tell_due(window) {
                s.recv_max = s.recv_max.max(s.kept() + window);
                s.said = s.kept();
                let max = s.recv_max;
                self.ctrl.push_back(Frame::MaxData { id, max });
            }
        }
        self.flush_want_resets();
        // 连接级：consumed 总量 + conn_window，步长为剩余信用/32。
        let conn_consumed = self.conn_consumed_base + consumed_sum;
        let held = self.conn_recvd.saturating_sub(conn_consumed.min(self.conn_recvd));
        let free = self.cfg.conn_window.saturating_sub(held.min(self.cfg.conn_window));
        let step = (free / CREDIT_STEP).max(1);
        let next = conn_consumed + self.cfg.conn_window;
        if next >= self.conn_recv_max + step {
            self.conn_recv_max = next;
            self.ctrl.push_back(Frame::MaxData { id: 0, max: next });
        }
    }

    fn flush_want_resets(&mut self) {
        let ids: Vec<u64> = self
            .streams
            .values()
            .filter(|s| s.want_reset && !s.reset_sent)
            .map(|s| s.id)
            .collect();
        for id in ids {
            let s = self.streams.get_mut(&id).unwrap();
            s.reset_sent = true;
            s.want_reset = false;
            s.write_off();
            s.send_q.clear();
            let code = s.reset_code;
            if !s.failed_sent && !s.read_closed {
                // 本地 reset 不算 Failed（应用自己发起）；stopped 的
                // reset 也不报 Failed（应用已 close）。此处不发动作。
            }
            self.ctrl.push_back(Frame::Reset { id, code });
        }
    }

    fn forget(&mut self, id: u64, high: u64, now_ms: u64) {
        if self.forgotten.insert(id, Forgotten { high, at_ms: now_ms }).is_none() {
            self.forgotten_order.push_back(id);
        }
    }

    fn reap(&mut self, now_ms: u64) {
        let finished: Vec<u64> = self
            .streams
            .values()
            .filter(|s| s.finished())
            .map(|s| s.id)
            .collect();
        for id in finished {
            if let Some(s) = self.streams.remove(&id) {
                self.conn_consumed_base += s.consumed;
                if !s.local {
                    self.theirs = self.theirs.saturating_sub(1);
                }
                self.forget(id, s.recv_high, now_ms);
            }
        }
        while self.forgotten_order.len() > FORGOTTEN_KEEP {
            let front = self.forgotten_order[0];
            let old_enough = self
                .forgotten
                .get(&front)
                .is_some_and(|g| now_ms >= g.at_ms + FORGOTTEN_MIN_AGE_MS);
            if !old_enough {
                break;
            }
            self.forgotten_order.pop_front();
            self.forgotten.remove(&front);
        }
    }

    // ------------------------------------------------ 动作出口

    /// 取下一个动作。Deliver/Eof 在此现生成（read_q 有数据且未确认
    /// 交付时），其余来自动作队列。Task 应 drain 到 None 为止；
    /// 某流 to_app 满时不要确认其 Deliver，骨架不会重复发，其余
    /// 流的动作不受影响（动作队列不阻塞）。
    pub fn poll_action(&mut self) -> Option<Action> {
        if let Some(a) = self.actions.pop_front() {
            return Some(a);
        }
        for s in self.streams.values_mut() {
            if s.read_closed || s.reset_recv {
                continue;
            }
            if s.deliver_pending == 0 && !s.read_q.is_empty() {
                let n = s.read_q.len().min(DELIVER_CHUNK);
                let data: Vec<u8> = s.read_q.iter().take(n).copied().collect();
                s.deliver_pending = n;
                return Some(Action::Deliver { id: s.id, data });
            }
            if s.fin_recv
                && s.recv_next >= s.fin_off
                && s.read_q.is_empty()
                && !s.eof_sent
            {
                s.eof_sent = true;
                return Some(Action::Eof { id: s.id });
            }
        }
        None
    }
}

fn deliver(s: &mut Stream, data: &[u8]) {
    if s.read_closed {
        s.consumed += data.len() as u64;
    } else {
        s.read_q.extend(data.iter().copied());
    }
    s.recv_next += data.len() as u64;
}

/// gap 后段保管：按 off 升序插入；同 off 保留更长者（上游
/// keepSegment）。重叠但 off 不同的段都保留，交付时裁剪。
fn keep_segment(segs: &mut Vec<(u64, Vec<u8>)>, off: u64, data: &[u8]) {
    match segs.binary_search_by_key(&off, |(o, _)| *o) {
        Ok(i) => {
            if segs[i].1.len() < data.len() {
                segs[i].1 = data.to_vec();
            }
        }
        Err(i) => segs.insert(i, (off, data.to_vec())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> StreamConn {
        StreamConn::new(Config::default())
    }
    fn drain(c: &mut StreamConn) -> Vec<Action> {
        let mut v = Vec::new();
        while let Some(a) = c.poll_action() {
            v.push(a);
        }
        v
    }

    #[test]
    fn open_and_first_data_same_packet() {
        let mut c = client();
        let id = c.open(b"example.com:443").unwrap();
        assert_eq!(id, 1);
        assert_eq!(c.write(id, b"hello").unwrap(), 5);
        let p = c.poll_packet(1200, 0).unwrap();
        assert!(matches!(p.frames[0], Frame::Open { id: 1, .. }));
        assert!(matches!(&p.frames[1], Frame::Stream { off: 0, fin: false, data, .. } if data == b"hello"));
        assert!(!p.filler);
        // 第二条流 id +2
        assert_eq!(c.open(b"a:1").unwrap(), 3);
        // addr 过长
        assert_eq!(c.open(&vec![b'x'; 256]), Err(Error::AddrTooLong));
    }

    #[test]
    fn fin_piggyback_and_alone() {
        let mut c = client();
        let id = c.open(b"a:1").unwrap();
        c.write(id, b"hi").unwrap();
        c.close_write(id);
        let p = c.poll_packet(1200, 0).unwrap();
        assert!(matches!(p.frames.last(), Some(Frame::Stream { fin: true, data, .. }) if data == b"hi"));
        // 无数据只有 FIN
        let mut c = client();
        let id = c.open(b"a:1").unwrap();
        c.close_write(id);
        let p = c.poll_packet(1200, 0).unwrap();
        assert!(matches!(p.frames.last(), Some(Frame::Stream { fin: true, data, .. }) if data.is_empty()));
    }

    #[test]
    fn send_limit_quarter_rule_and_maxdata() {
        let mut c = client();
        let id = c.open(b"a:1").unwrap();
        // peer_max=8MiB, conn credit=32MiB, heard_at=0:
        // limit = min(8M, 0+32M, 0+(32M+0)/4=8M) = 8M
        let big = vec![0u8; 16 << 20];
        let mut written = 0;
        while written < big.len() {
            let n = c.write(id, &big[written..]).unwrap();
            if n == 0 { break; }
            written += n;
            // 组包把 send_q 抽走，腾份额
            while c.poll_packet(1 << 20, 0).is_some() {}
        }
        // 未收到 MAXDATA 前最多发 8MiB（单流窗口）
        let s = &c.streams[&id];
        assert_eq!(s.send_next, DEFAULT_STREAM_WINDOW);
        // 对端推进单流 MAXDATA 到 16MiB，heard_at=send_next=8M
        c.on_frames(&[Frame::MaxData { id, max: 16 << 20 }], 0);
        while c.poll_packet(1 << 20, 0).is_some() {}
        let s = &c.streams[&id];
        // limit = min(16M, 8M+(32M-8M), 8M+(24M+8M-8M)/4=14M) = 14M
        assert_eq!(s.send_next, 14 << 20);
        // 连接级 MAXDATA 推进后 credit 变大，quarter 项随之放行
        c.on_frames(&[Frame::MaxData { id: 0, max: 64 << 20 }], 0);
        c.on_frames(&[Frame::MaxData { id, max: 16 << 20 }], 0); // 等值重发更新 heard_at
        while c.poll_packet(1 << 20, 0).is_some() {}
        assert_eq!(c.streams[&id].send_next, 16 << 20);
    }

    #[test]
    fn recv_reorder_dup_fin_eof() {
        let mut c = client();
        let id = c.open(b"a:1").unwrap();
        // gap 后段先到
        c.on_frames(&[Frame::Stream { id, off: 5, fin: true, data: b"world".to_vec() }], 0);
        assert!(drain(&mut c).is_empty());
        // 重复段 + 填 gap（重叠裁剪）
        c.on_frames(&[Frame::Stream { id, off: 0, fin: false, data: b"hello".to_vec() }], 0);
        let acts = drain(&mut c);
        assert_eq!(acts.len(), 1);
        match &acts[0] {
            Action::Deliver { data, .. } => assert_eq!(data, b"helloworld"),
            a => panic!("{a:?}"),
        }
        // 未确认前不重复发
        assert!(drain(&mut c).is_empty());
        c.app_read(id, 10);
        assert_eq!(drain(&mut c), vec![Action::Eof { id }]);
    }

    #[test]
    fn fin_offset_conflict_resets() {
        let mut c = client();
        let id = c.open(b"a:1").unwrap();
        c.on_frames(&[Frame::Stream { id, off: 0, fin: true, data: b"hi".to_vec() }], 0);
        c.on_frames(&[Frame::Stream { id, off: 5, fin: true, data: vec![] }], 0);
        let p = c.poll_packet(1200, 0).unwrap();
        assert!(p.frames.iter().any(|f| matches!(f, Frame::Reset { code: 2, .. })));
    }

    #[test]
    fn flow_control_violation_resets() {
        let mut cfg = Config::default();
        cfg.stream_window = 1024;
        cfg.conn_window = 4096;
        let mut c = StreamConn::new(cfg);
        let id = c.open(b"a:1").unwrap();
        // 非默认窗口：首包应带 WINDOWS
        let p = c.poll_packet(1200, 0).unwrap();
        assert!(matches!(p.frames[0], Frame::Windows { stream: 1024, conn: 4096 }));
        // 对端按默认窗口发 8MiB 内的数据要收下（slack），但超过
        // recv_max+slack 才 reset
        let data = vec![0u8; 2048];
        c.on_frames(&[Frame::Stream { id, off: DEFAULT_STREAM_WINDOW, fin: false, data }], 0);
        let p = c.poll_packet(1200, 0).unwrap();
        assert!(p.frames.iter().any(|f| matches!(f, Frame::Reset { code: 2, .. })));
    }

    #[test]
    fn window_update_after_app_read() {
        let mut cfg = Config::default();
        cfg.stream_window = 64 * 1024;
        cfg.conn_window = 256 * 1024;
        let mut c = StreamConn::new(cfg);
        let id = c.open(b"a:1").unwrap();
        c.poll_packet(1200, 0); // 发 WINDOWS+OPEN
        let data = vec![7u8; 64 * 1024];
        c.on_frames(&[Frame::Stream { id, off: 0, fin: false, data }], 0);
        // 还没读：kept=0（read_q 积压 >= step=8KiB），不发 MAXDATA
        c.tick(1, PathView::default());
        let p = c.poll_packet(1200, 1);
        assert!(p.is_none() || !p.unwrap().frames.iter().any(|f| matches!(f, Frame::MaxData { .. })));
        // 读走全部 -> kept=64KiB >= said+step -> MAXDATA{128KiB}
        let acts = drain(&mut c);
        assert_eq!(acts.len(), 1);
        c.app_read(id, 64 * 1024);
        c.tick(2, PathView::default());
        let p = c.poll_packet(1200, 2).unwrap();
        assert!(p.frames.iter().any(|f| matches!(f, Frame::MaxData { id: x, max: 131072 } if *x == id)));
    }

    #[test]
    fn reset_unknown_peer_stream_forgotten_no_revive() {
        let mut c = client();
        // 对端（偶数）reset 了我没见过的流 2
        c.on_frames(&[Frame::Reset { id: 2, code: 1 }], 0);
        // 迟到 OPEN 不得复活
        c.on_frames(&[Frame::Open { id: 2, addr: b"a:1".to_vec() }], 0);
        assert_eq!(c.stream_count(), 0);
        assert!(drain(&mut c).is_empty());
    }

    #[test]
    fn peer_open_rejected_in_client_mode() {
        let mut c = client();
        c.on_frames(&[Frame::Open { id: 2, addr: b"a:1".to_vec() }], 0);
        let p = c.poll_packet(1200, 0).unwrap();
        assert!(p.frames.iter().any(|f| matches!(f, Frame::Reset { id: 2, code: 1 })));
    }

    #[test]
    fn server_mode_data_before_open_accepted_once() {
        let mut cfg = Config::default();
        cfg.client = false;
        let mut c = StreamConn::new(cfg);
        // 数据先于 OPEN
        c.on_frames(&[Frame::Stream { id: 1, off: 0, fin: false, data: b"hi".to_vec() }], 0);
        let acts = drain(&mut c);
        assert!(matches!(&acts[0], Action::Deliver { data, .. } if data == b"hi"));
        c.app_read(1, 2);
        c.on_frames(&[Frame::Open { id: 1, addr: b"a:1".to_vec() }], 0);
        assert_eq!(drain(&mut c), vec![Action::Accepted { id: 1, addr: b"a:1".to_vec() }]);
        // 重复 OPEN 不再宣告
        c.on_frames(&[Frame::Open { id: 1, addr: b"a:1".to_vec() }], 0);
        assert!(drain(&mut c).is_empty());
    }

    #[test]
    fn max_streams_rejected() {
        let mut cfg = Config::default();
        cfg.client = false;
        cfg.max_streams = 1;
        let mut c = StreamConn::new(cfg);
        c.on_frames(&[Frame::Open { id: 1, addr: b"a:1".to_vec() }], 0);
        c.on_frames(&[Frame::Open { id: 3, addr: b"b:2".to_vec() }], 0);
        let p = c.poll_packet(1200, 0).unwrap();
        assert!(p.frames.iter().any(|f| matches!(f, Frame::Reset { id: 3, code: 1 })));
    }

    #[test]
    fn report_rhythm_thresh_delay_and_ackfreq() {
        let mut c = client();
        // 7 个 eliciting 不触发，第 8 个触发
        for i in 0..7 {
            c.on_packet_meta(true, false, false, i);
        }
        assert!(drain(&mut c).is_empty());
        c.on_packet_meta(true, false, false, 7);
        assert_eq!(drain(&mut c), vec![Action::ReportDue]);
        // 合并：未 report_sent 前不重复
        c.on_packet_meta(true, true, false, 8);
        assert!(drain(&mut c).is_empty());
        c.report_sent();
        // ack_delay 到期触发（默认 5ms）
        c.on_packet_meta(true, false, false, 100);
        c.tick(104, PathView::default());
        assert!(drain(&mut c).is_empty());
        c.tick(105, PathView::default());
        assert_eq!(drain(&mut c), vec![Action::ReportDue]);
        c.report_sent();
        // ACKFREQ 下调阈值并钳制
        c.on_frames(&[Frame::AckFreq { seq: 1, every: 2, delay_us: 1000 }], 200);
        c.on_packet_meta(true, false, false, 200);
        c.on_packet_meta(true, false, false, 200);
        assert_eq!(drain(&mut c), vec![Action::ReportDue]);
        // 旧 seq 忽略；every 超上限钳到 8
        c.report_sent();
        c.on_frames(&[Frame::AckFreq { seq: 1, every: 1, delay_us: 0 }], 300);
        assert_eq!(c.ack_thresh, 2);
        c.on_frames(&[Frame::AckFreq { seq: 2, every: 99, delay_us: 999_000 }], 300);
        assert_eq!(c.ack_thresh, 8);
        assert_eq!(c.ack_delay_ms, 5);
    }

    #[test]
    fn ackfreq_sent_from_path_view() {
        let mut c = client();
        let view = PathView { srtt_ms: 300, rttvar_ms: 50, cwnd_bytes: 64 * 1200, max_packet: 1200, unsettled: 0, reports_queue: false };
        c.tick(0, view);
        let p = c.poll_packet(1200, 0).unwrap();
        // every=clamp(76800/4800=16,1,8)=8, delay=clamp(75,1,5)=5ms
        assert!(p.frames.iter().any(|f| matches!(f, Frame::AckFreq { seq: 1, every: 8, delay_us: 5000 })));
        assert!(p.filler);
        // 无变化不重发
        c.tick(10, view);
        assert!(c.poll_packet(1200, 10).is_none());
    }

    #[test]
    fn pto_probe_and_backoff() {
        let mut c = client();
        let id = c.open(b"a:1").unwrap();
        c.write(id, b"x").unwrap();
        let view = PathView { srtt_ms: 300, rttvar_ms: 50, cwnd_bytes: 1 << 20, max_packet: 1200, unsettled: 1, reports_queue: false };
        c.tick(0, view);
        c.poll_packet(1200, 0).unwrap();
        // PTO = 300+200+5 = 505ms
        c.tick(504, view);
        assert!(!drain(&mut c).contains(&Action::ProbeDue));
        c.tick(505, view);
        assert!(drain(&mut c).contains(&Action::ProbeDue));
        // 退避后下一次 PTO 翻倍：505+1010
        c.tick(1514, view);
        assert!(!drain(&mut c).contains(&Action::ProbeDue));
        c.tick(1515, view);
        assert!(drain(&mut c).contains(&Action::ProbeDue));
        // ack 回告复位 pto_count
        c.on_acked_frames(&[SentFrame { kind: SentKind::Stream, id, len: 1, fin: false }], 1600);
        assert_eq!(c.pto_count, 0);
    }

    #[test]
    fn finished_reap_and_late_data_credit() {
        let mut c = client();
        let id = c.open(b"a:1").unwrap();
        c.write(id, b"hi").unwrap();
        c.close(id);
        let p = c.poll_packet(1200, 0).unwrap();
        // 对端数据+FIN 到达（read_closed，确认后丢弃）
        c.on_frames(&[Frame::Stream { id, off: 0, fin: true, data: b"yo".to_vec() }], 0);
        // 本端包被 ack（fin_acked, unacked=0）-> finished -> reap
        c.on_acked_frames(&p.sent, 1);
        assert_eq!(c.stream_count(), 0);
        // 迟到数据归还连接信用且只归还一次
        let base = c.conn_consumed_base;
        c.on_frames(&[Frame::Stream { id, off: 2, fin: false, data: b"zz".to_vec() }], 2);
        assert_eq!(c.conn_consumed_base, base + 2);
        c.on_frames(&[Frame::Stream { id, off: 2, fin: false, data: b"zz".to_vec() }], 3);
        assert_eq!(c.conn_consumed_base, base + 2);
    }

    #[test]
    fn stopped_reset_after_fin_acked() {
        let mut c = client();
        let id = c.open(b"a:1").unwrap();
        c.write(id, b"req").unwrap();
        c.close(id);
        let p = c.poll_packet(1200, 0).unwrap();
        // 对端继续发数据（下载未停）：stopped 置位但 reset 未发
        // （本端 FIN 还没被 ack，reset 不能抢在应答 repair 之前）
        c.on_frames(&[Frame::Stream { id, off: 0, fin: false, data: vec![0u8; 100] }], 10);
        c.tick(20, PathView::default());
        let p2 = c.poll_packet(1200, 20);
        assert!(p2.is_none() || !p2.unwrap().frames.iter().any(|f| matches!(f, Frame::Reset { .. })));
        // FIN acked + unacked 清零 -> resetStopped 发出
        c.on_acked_frames(&p.sent, 30);
        c.tick(31, PathView::default());
        let p3 = c.poll_packet(1200, 31).unwrap();
        assert!(p3.frames.iter().any(|f| matches!(f, Frame::Reset { code: 4, .. })));
    }

    #[test]
    fn stopped_reset_timeout_fallback() {
        let mut cfg = Config::default();
        cfg.stopped_timeout_ms = 1000;
        let mut c = StreamConn::new(cfg);
        let id = c.open(b"a:1").unwrap();
        c.close(id);
        c.poll_packet(1200, 0);
        c.on_frames(&[Frame::Stream { id, off: 0, fin: false, data: vec![0u8; 10] }], 100);
        c.tick(1099, PathView::default());
        assert!(c.poll_packet(1200, 1099).is_none());
        c.tick(1100, PathView::default());
        let p = c.poll_packet(1200, 1100).unwrap();
        assert!(p.frames.iter().any(|f| matches!(f, Frame::Reset { code: 4, .. })));
    }

    #[test]
    fn gone_closes_all_streams() {
        let mut c = client();
        let id = c.open(b"a:1").unwrap();
        c.write(id, b"x").unwrap();
        c.on_frames(&[Frame::Gone], 0);
        let acts = drain(&mut c);
        assert!(acts.contains(&Action::Failed { id, code: None }));
        assert!(acts.contains(&Action::Closed { ended_there: true }));
        assert!(c.is_closed() && c.ended_there());
        assert_eq!(c.open(b"b:2"), Err(Error::Closed));
    }

    #[test]
    fn reset_recv_fails_and_reaps() {
        let mut c = client();
        let id = c.open(b"a:1").unwrap();
        c.write(id, b"x").unwrap();
        c.poll_packet(1200, 0);
        c.on_frames(&[Frame::Reset { id, code: 1 }], 0);
        assert_eq!(drain(&mut c), vec![Action::Failed { id, code: Some(1) }]);
        // reset_recv 即 finished，reap 后迟到 OPEN（本端 id）不复活
        assert_eq!(c.stream_count(), 0);
    }

    #[test]
    fn windows_frame_adjusts_peer_max() {
        let mut c = client();
        let id = c.open(b"a:1").unwrap();
        c.on_frames(&[Frame::Windows { stream: 1024, conn: 4096 }], 0);
        assert_eq!(c.streams[&id].peer_max, 1024);
        assert_eq!(c.conn_peer_max, 4096);
        // MAXDATA 推进后 WINDOWS 不再改该流
        c.on_frames(&[Frame::MaxData { id, max: 2048 }], 0);
        c.on_frames(&[Frame::Windows { stream: 512, conn: 1024 }], 0);
        assert_eq!(c.streams[&id].peer_max, 2048);
        // conn 已 told 后 WINDOWS 不改 conn_peer_max
        c.on_frames(&[Frame::MaxData { id: 0, max: 8192 }], 0);
        c.on_frames(&[Frame::Windows { stream: 512, conn: 1024 }], 0);
        assert_eq!(c.conn_peer_max, 8192);
    }

    #[test]
    fn write_room_share() {
        let mut cfg = Config::default();
        cfg.send_buffer = 64 * 1024;
        let mut c = StreamConn::new(cfg);
        let a = c.open(b"a:1").unwrap();
        let b = c.open(b"b:2").unwrap();
        // 上游 grant 语义：share 按有待发数据的流数分。a 先写独占
        // 全部 64KiB；b 开始写后两条流各 share 32KiB，a 已超份额。
        assert_eq!(c.write(a, &vec![0u8; 64 * 1024]).unwrap(), 64 * 1024);
        assert_eq!(c.write(b, &vec![0u8; 64 * 1024]).unwrap(), 32 * 1024);
        assert_eq!(c.write(a, b"x").unwrap(), 0);
    }
}
