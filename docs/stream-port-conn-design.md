# stream 移植阶段 3：Conn/Stream 状态机规格与骨架设计

> 前置：`stream-port-plan.md`（阶段划分）、`stream-port-spec-stream.md`
> （帧/stripe/API/capability 规格）、`stream-port-spec-cc.md`（cc/report/
> reorder）、`stream-port-integration.md`（现有 Rust 接入点）。
> 产物：`crates/aero-tsubasa/src/stream_conn.rs`（std-only 纯状态机骨架，
> 21 个单元测试，`rustc --edition 2021 --test` 通过；未接入
> lib.rs/client.rs）。设计经 GPT-6.3 Astra 两批审核（状态机正确性、
> 接入面），采纳项标注「审核」；凭据/节点参数未外发，只发了抽象设计。

## 1. 最小可互操作子集（本阶段范围）

目标：与完整上游服务端（relay accept + TCP 拨号 splice）互操作所需的
最小集合。只做 client 侧 TCP stream：

| 维度 | 子集 | 不做（及理由） |
|---|---|---|
| session | 单 session 一条 StreamConn，随机 32 位 token（最高位置 1、末字节非 0 递增），长形式 tunnel 帧 `0x0F\|len u16be\|token u32be\|packet` | 跨 session 续命/freeze（session 死亡即 Drop 整 conn、流报错、上层重拨；与现有 IP 连接同等对待） |
| 方向 | 本端开流（奇数 id 从 1 起 +2）；对端 OPEN 回 RESET 1 | 接受对端开流（服务端不会主动开 TCP 流；骨架保留 server 模式供 mock 测试，`Accepted` 动作） |
| 帧 | OPEN / STREAM(+FIN) / MAXDATA / WINDOWS / RESET / PING / ACKFREQ / GONE；DATAGRAM/MEMBER/REPAIR/report 帧归 stripe/tally 层 | DATAGRAM（不宣告 CapDatagram，UDP 继续走 IP 包）、brief/beside/uncut/短形式发送（不宣告 Cap312/Cap310；解析侧由 stream_wire 归一化照单全收） |
| capability | 只宣告 bit3 CapStream，配置 `stream=off\|auto\|require` 默认 off | bit4/5/7/8/15/19/23 一律不宣告（宣告即承诺；bit21 教训：宣告改变对端行为） |
| path | 单 path，路径账号只消费 stream_cc Estimator 结论 | 多路径 lane/COPY/WAYS（不宣告 312 后对端也不发 WAYS；COPY 上游未显式门控，解析忽略） |
| 可靠性 | 不重传原包：stripe repair（阶段 2）保管已发包，report 判定到达后回告帧清单 | 本层不做重传计时器；PTO 只发 probe（repair poke/PING） |

不宣告 312/310 的连带效果（对端发送方门控，spec-stream §8.3）：对端只发
长形式帧、普通 stripe（halves，cut=2）、TALLY 点名 ≤32 个 stripe、无
AGAIN/WAYS。这把阶段 2 的接收面压到最小；代价是 datagram/小应答与下载
同 stripe、repair 符号半包长——功能正确，性能后补（宣告 312 前必须先
实现 brief/uncut/短形式**解析**，stream_wire 已归一化，stripe 层待补）。

## 2. 与上游的已知差异（骨架取舍）

1. **接收窗口恒定**：上游 `window()` 按 readerPace 自适应（4×每 RTT
   读量，钳 [FirstWindow×MaxPacket, conn/2]）；骨架恒定 `stream_window`
   （8MiB）。互操作安全（窗口只是本端给对端的上限），代价：没人读的流
   可占满单流窗口、连接窗口靠 conn 级 MAXDATA 兜底。接入真机测速后
   再移植 readerPace。
2. **stopped reset 超时兜底**（审核 P0-4）：上游 read_closed 后对端仍
   发数据时，等本端 FIN acked 且 unacked 清零才发 resetStopped=4
   （避免 reset 抢在待 repair 的应答之前）；骨架加 `stopped_timeout_ms`
   （默认 10s）兜底，对端永不 ack 时防流泄漏。上游无此超时。
3. **FIN offset 一致性校验**（审核 P0-2）：上游直接覆盖
   `finRecv/recvFinOff`；骨架首个 FIN 定终点，冲突 FIN、FIN 小于已收
   范围、数据越过 FIN 一律 RESET 2。更严，防误判 finished。
4. **send buffer 份额简化**：上游 grant 含全局内存仲裁（asking 计数、
   memory.Limit）；骨架 `share = clamp(send_buffer/有待发流数, 32KiB,
   send_buffer)`。本地策略，不影响互操作。
5. **一包一流一段**：上游 fillStream 在一包内可对同一流循环填多段；
   骨架每流每包至多一段（小 budget 时多包）。语义不变，包数略多。
6. **组包预留保守**：`PACKET_RESERVE=14B`（MEMBER 6 + pn/below 8）；
   stripe 层组包时以真实 varint 长度为准，可回收差额。
7. **Drop 语义**（审核）：应用 Drop = `reset(RESET_ENDED=3)`，不是
   close+stopped；CloseWrite 才是 有序 FIN。code 3 与上游 resetEnded
   （Cut 用）同义。
8. **reply 兑现时机**（审核高风险 1）：stream 后端 OPEN 组包入队即回
   `Ok(ConnStream)`（上游 Open 立即返回语义），与 IP 后端 Established
   才回不同——`Ok` 只代表请求已提交，拨号失败表现为首次 Read 的
   reset 错误。此语义差必须在接入时写进 Client::dial 文档并让上层
   拨号超时覆盖「已 Ok 但首读 reset」；`auto` 回退边界 = 协商无 bit3
   或 OPEN 尚未进入任何可能发送路径时失败，OPEN 一旦可能上网绝不
   回退（防双拨）。

## 3. 状态机规格

### 3.1 Conn

```
Active ──close_conn()──▶ Closing ──mark_closed()──▶ Closed{ended_there:false}
  │                        （调用方重复发 farewell：report 部分装 GONE，
  │                          每 path ≥3 次、间隔 ~reportGap 随机、长度 1..40 随机）
  ├──drop_conn(ended_there)────────────────────────▶ Closed
  └──收 GONE───────────────────────────────────────▶ Closed{ended_there:true}
```
关闭时所有未 finished 流发 `Failed{code:None}`；Closed 后 open/write
报 `Error::Closed`，poll_packet 返回 None。未知 token 的包由 Task 层
处理（不建 conn、回 Farewell；非 Begins 包同理，spec-stream §5.6）——
骨架不持有 token，token 路由在 Task。

### 3.2 Stream（字段即状态，无显式枚举，与上游一致）

发送侧：`open_sent/open_acked`、`send_next/send_q/unacked`、
`write_closed/fin_sent/fin_acked`、`peer_max/peer_told/heard_at`。
接收侧：`recv_next/recv_high/recv_max/consumed/said/step`、`segs`
（gap 后段）、`fin_recv/fin_off`、`read_closed`。
终止：`reset_sent/reset_recv/reset_acked/reset_code/want_reset`、
`stopped/stopped_since`。

关键转移：

- **open(addr≤255B)** 立即返回 id，不等应答；OPEN 在首个数据包里排在
  STREAM 前同包（组包时若 OPEN 后装不下 STREAM 头则整流等下一包，
  上游 fillStream 同规则）。
- **write** 入队受份额限制，返回接受数（0=暂无份额，调用方等
  `send_room` 变大；未接受部分由调用方持有，不得无界积压——审核）。
  已发字节不在流里留副本，可靠性靠 stripe 保管 packet。
- **close_write** 后 FIN 搭最后一字节或单独发（纯 FIN 帧合法）；
  FIN 不受流控限制（send_next==fin_off 时即使 credit 为 0 也发）。
- **close** = close_write + read_closed；read_q 未交付部分算 consumed
  归还窗口；之后到达的新数据置 `stopped`，确认后丢弃，resetStopped
  按 §2.2 时序发出。
- **reset(code)** 双向中止：清 send_q、排 RESET 控制帧；finished 等
  `reset_acked`（RESET 所在包被 report 判定到达）。本地 reset 不发
  Failed 动作（应用自己发起）。
- **收 RESET**：清 send_q、write_off（已到达字节算已读归还连接
  窗口）、发 `Failed{code:Some(code)}`，立即 finished。未知流的
  RESET（对端自开、我未见过）记 forgotten，迟到 OPEN 不得复活
  （审核 P0-5）。
- **收 STREAM**：占位建流（数据可先于 OPEN）；offset 重排，重复/重叠
  段裁剪，gap 后段按 off 保管（同 off 留更长者）；FIN 按 §2.3 校验；
  越流控窗口（`end > recv_max + slack`，slack = 默认窗口与本端窗口
  差——对端未听说本端非默认窗口前按默认发送的量要收下）回 RESET 2；
  连接级同理校验 conn_recvd。唯一新字节才计 conn_recvd（recv_high
  增量），重复段不重复计（审核 P1-6）。
- **收 MAXDATA**：绝对值，只增；等值重发表示读端推进，更新
  `heard_at=send_next`（sendLimit 四分之一项据此放行）。id=0 为连接
  级累计新字节上限。
- **收 WINDOWS**：只修正未被 MAXDATA 推进过的流的 peer_max 与未 told
  的 conn_peer_max。
- **finished**（上游公式）：`reset_recv || (reset_sent && reset_acked)
  || (write_closed && fin_acked && send_q 空 && unacked==0 &&
  fin_recv && recv_next>=fin_off && (read_closed || read_q 空))`。
  reap 时 consumed 归入 conn_consumed_base、进 forgotten
  `{high: recv_high, at}`；迟到数据按 high 单调归还连接信用、只
  归还一次（late_data）。forgotten 保留最后 1024 个且至少 1 分钟。

### 3.3 fin_acked/reset_acked/open_acked 的来源（审核 P0-3）

三者都来自 stripe/tally 层对**已发包**的到达判定：组包时登记
`SentFrame` 清单，report 判定该包到达（settled 推进/whole stripe）
时经 `on_acked_frames` 恰好一次回告。FIN 搭车数据段时 fin 标志随
该段登记；不存在 FIN 重发（原包不重传，repair 重建的是原包），
故无「旧包 ack 误清」问题。unacked 按登记 len 扣减，重复回告会
重复扣——恰好一次是调用方契约（tally settled 单调保证）。

## 4. 流控（MAXDATA）

默认值即协议：单流 8MiB、连接 32MiB；非默认才在首个装得下的包里发
一次 WINDOWS。骨架默认用默认值，WINDOWS 路径保留给配置/测试。

发送限额（上游 sendLimit 原样）：
```
send_limit = min(peer_max,
                 send_next + conn_credit_left,
                 heard_at + (conn_credit_left + send_next - heard_at)/4)
conn_credit_left = conn_peer_max - min(conn_sent, conn_peer_max)
```
第三项防没人读的流吃光连接信用：自对端上次 MAXDATA 以来，单流至多
用掉剩余信用的四分之一。conn_sent 只计新字节（FIN/OPEN 不计）。

接收信用（上游 kept/tellDue 原样，window 恒定简化）：
```
kept     = recv_next - consumed >= step ? consumed
                                         : consumed + (recv_high - recv_next)
step     = conn_window / 32          （creditStep）
tell_due = kept >= said + step
        || kept + window >= recv_max + window/8    （windowStep）
发 MAXDATA{id, max: kept + window}（可与现值相等），said = kept
```
gap 后字节算 kept（读端读不到不该扣窗口），但 read_q 积压达 step 后
不再算（防没人读的流被反复续窗吃光连接窗口）。连接级：
`next = conn_consumed + conn_window`，当
`next >= conn_recv_max + max(free/32,1)` 时发 MAXDATA{0,next}，
free 为连接窗口剩余。窗口更新在 tick 与 poll_packet 前排队
（queue_window_updates），MAXDATA 进 ctrl 队列按序组包。

注意（审核 P1-7）：said 初值 0 与初始 recv_max=window 对齐，首个
tell_due 在 kept 达 step 时触发，新上限 kept+window 严格大于旧上限
（kept>0 时）；kept=0 时靠第二条件且 max 不倒退（recv_max 取 max）。

## 5. report 节奏与 PTO

接收侧（本端何时发 report）：eliciting 包（own 帧中除 MEMBER/TALLY
外）计数达 `ack_thresh`（默认 8，ACKFREQ 可下调、钳 1..8）或首个
eliciting 包后 `ack_delay`（默认 MaxAckDelay=5ms，ACKFREQ 可下调、
钳 ≤MaxAckDelay）到期，触发 `ReportDue`（合并触发，清前只发一次，
防 report 反馈放大——审核 P1-10）。settled 推进发现丢失、迟到
eliciting 包（pn<settled）立即触发。reportsQueue（report 在途排队
>SRTT/4）时计数阈值不立即触发、靠 ack_delay（上游同规则）。
report 内容（TALLY 点名 ≤32、无 AGAIN/WAYS）由 tally 层组，搭车或
独发后调 `report_sent` 清计数。report 重复发送（reportTimes/whole
至少 3 次）归 stripe 层。

发送侧（要求对端）：ACKFREQ `every=clamp(cwnd/(4×max_packet),1,8)`、
`delay=clamp(srtt/4,1ms,MaxAckDelay)`，变化超 ±25% 才下发，seq 单调。
300ms RTT 线路：delay 钳到 5ms，every 随 cwnd 涨到 8——report 频率
由包计数主导，5ms 只是尾部延迟上限。

PTO：`(srtt + 4×rttvar + max_ack_delay) << pto_count`（pto_count 上限
10，ack 回告复位；srtt 未测时 300/150ms）。到期且 unanswered
（有未结算包，或想发但连接信用为 0）发 `ProbeDue`（至多 2 个 probe，
stripe repair poke 优先、否则 PING），不受流控限制。300ms RTT、
rttvar 50ms 时首 PTO ≈505ms。probe 本身 eliciting，发出后
last_eliciting_sent 更新，退避翻倍。

## 6. 与现有 client.rs Task 的接入点（阶段 4 实施）

骨架是纯状态机，接入不改应用面（ConnStream/Cmd 语义除 §2.8 外不变）：

```
Client ──Cmd──▶ Task（单 task 状态机，client.rs:750）
                  ├─ conns: HashMap<u64, Conn{共享字段, backend}>
                  │    enum ConnBackend { Ip{handle}, Stream{stream_id} }
                  ├─ stream_conn: Option<StreamConn>   ★新增（单 session 一条）
                  ├─ handle_frame: Stream 臂 ──token 校验──▶ on_packet
                  │    （不进 tunnel FEC、不进 DATA seq 重排；
                  │     handle_inner_frame 不加臂，FEC 里永不出现 stream 帧）
                  └─ 发送: poll_packet ─▶ stripe 组 pn/member ─▶ send_frame 裸发
                       （send_frame 唯一出口：fields/AEAD/counter/obfs 全复用）
```

逐点（对应 integration 文档 §4.2，细化如下）：

1. **Cmd::Dial** 增 `host: String`（原始域名透传，服务端拨号；stream
   后端用 host，IP 后端/回退用已解析 dst）+ `dst: Option<SocketAddrV4>`。
   `Client::dial(host,port)` 公共签名不变，内部解析改为「能解析出
   IPv4 就备好、解析不出不立刻失败」。
2. **选后端**：协商交集含 bit3 且模式 auto/require → stream；off 或
   交集无 bit3 → IP（auto）/报错（require）。reply 时机与回退边界
   见 §2.8。pending stream open 加入 timers 握手触发条件（否则纯
   stream 首拨等不到握手）。
3. **协商**：`Session.negotiated_capabilities = 宣告 ∩ 对端`（现代码
   丢弃对端 capabilities，须补字段）；宣告值由配置决定，off=0 逐字节
   不变，auto/require 只加 bit3。日志同时打宣告/对端/交集。
4. **wire.rs**：Frame 加 `Stream{token, data}` 变体 + encode/decode
   0x0F 长形式（frame_exact_len 现有 7+u16 假设与规格一致，保留）；
   build_handshake_init 增 capabilities 参数。
5. **收包**：handle_frame Stream 臂 → token 与当前 conn 一致才喂
   `on_frames`+`on_packet_meta`（stripe 层先剥 report 部分、做
   dedup/重建，再把 own 帧喂骨架；重建包的帧同样喂，但不计
   eliciting 到达账号——stripe 层职责）。token 不一致丢弃（旧 session
   残包靠 session 密钥/counter 校验先行拒绝，token 再筛一层）。
6. **发包**：每轮 Task drain 动作队列后，`while has_unsent &&
   cwnd/pacing 允许 { poll_packet(budget) }`，budget = MaxPacket −
   tunnel 帧头 7 − 封包开销 − report 搭车长度。OutPacket.sent 登记
   进 stripe 未结算表。filler 标志传给路径账号（不计速率测量）。
7. **Deliver 背压环路**（审核高风险 2）：Deliver 进 to_app
   （channel 64）；满则留 Conn.pending_out 且**不确认**该流 Deliver
   （骨架不重复发、read_q 保留、consumed 不推进 → MAXDATA 不续窗 →
   对端停发，压力传回对端）；其余流动作继续 drain，不阻塞动作队列。
   app 真正取走后调 `app_read(id,n)`。read_q 上限由接收窗口天然
    bounded（recv_max−consumed ≤ window+gap 段，gap 段另受 stripe
   保管上限约束）。
8. **写背压**：Cmd::Data → `write()` 接受数，未接受留 Conn.inbox；
   FlowControl 按 send_q 水位（send_room）唤醒写者。CloseWrite →
   close_write；Drop → reset(3)（§2.7）。
9. **定时器**（审核中风险 3）：`next_deadline_ms` 并入 Task
   `select!` 的 sleep_until 取 min，不常驻高频轮询；ack_delay 5ms
   只在 stream 活跃且有 eliciting 包未 report 时生效。现有 20/250ms
   两档保留给 IP 路径。
10. **session 死亡**：drop_conn(false)，所有 stream 连接 Failed，
    上层重拨；重握手新 token、新 StreamConn。8 lane pool 每 lane
    独立 session/协商/StreamConn/token，连接固定归属 lane，不跨 lane
    重试同一 token（审核中风险 5）。
11. **Frame 枚举合并**：骨架 Frame 与 stream_wire::Frame 二选一，
    接入时以 stream_wire 为准、骨架改用之（或反之），不要长期两份。
    骨架当前独立是为了 std-only 单文件验证。

## 7. 骨架 API 一览

```rust
StreamConn::new(Config)                      // client/server、窗口、限额
open(addr) -> Result<u64, Error>             // 立即返回，0-RTT
write(id, data) -> Result<usize, Error>      // 接受数，份额限制
send_room(id) -> usize
close_write(id) / close(id) / reset(id, code) / request_ping()
close_conn() / mark_closed() / drop_conn(ended_there)
on_frames(&[Frame], now_ms)                  // 对端 own 帧（含 GONE）
on_packet_meta(eliciting, settled_advanced, late_eliciting, now_ms)
on_acked_frames(&[SentFrame], now_ms)        // stripe 判定到达，恰好一次
app_read(id, n)                              // Deliver 确认，推进 consumed
tick(now_ms, PathView)                       // ack到期/PTO/窗口/ACKFREQ/reap
poll_packet(budget, now_ms) -> Option<OutPacket>
poll_action() -> Option<Action>              // Deliver/Eof/Failed/Accepted/
                                             // ReportDue/ProbeDue/Closed
report_sent() / has_unsent() / next_deadline_ms(now_ms)
```

`poll_packet` 与 `poll_action` 分工（审核建议 6）：动作队列是事件
出口（交付/失败/节奏），poll_packet 是预算驱动的组包出口——两者不
重叠，Task 每轮先 drain 动作、再按 cwnd/pacing 组包。

## 8. 验证状态与未验项

已验（本地）：骨架 21 个单元测试覆盖 OPEN+首数据同包、FIN 搭车/独发、
sendLimit 四分之一规则与 MAXDATA 放行、乱序/重复/FIN/EOF、FIN 冲突
reset、流控越界 reset 与 WINDOWS slack、窗口更新步长、forgotten 防
复活、client 拒对端开流、server 数据先于 OPEN、MaxStreams、report
阈值/延迟/ACKFREQ 钳制、ACKFREQ 下发公式、PTO 与退避、finished
reap 与迟到信用、stopped 时序与超时、GONE 关全流、WINDOWS 修正
规则、write 份额。

未验（阶段 4/5）：与 stripe 层拼装后的整包往返、mock 服务端互操作、
真实节点 bit3 宣告行为（是否仍收 DATA 帧 IP 包、发包尺寸变化）、
WAN 模拟（300ms+丢包）下 report/PTO 节奏、Windows 真机。宣告 bit3
前实现必须完整且真机验证，默认 off 时现行为逐字节不变。
