# tsubasa v1.314.3 stream 层 Rust 移植规格

> 来源：`~/go/pkg/mod/github.com/!a!f!k-in-!r!l/tsubasa@v1.314.3`（Go module cache 中的 `!` 转义目录名），重点 `internal/stream`，并追踪其调用方 `relay/`、`link/`、`internal/frame/`、`crypto/`、`internal/fec/`。
> 方法：只读静态分析，未修改上游代码，未执行仓库代码。下文行号均为该版本文件行号；引用格式 `internal/stream/wire.go:46`。
> 注意：上游文件头为 `SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0`（如 `internal/stream/wire.go:1`）。本文只提取互操作规格（字段、常量、状态语义），Rust 实现应按规格独立编写，不要逐行翻译上游实现。

## 0. 三个容易混淆的 “STREAM”

移植时必须先分清三层，否则帧类型值会串：

| 名称 | 所在层 | 值/含义 |
|---|---|---|
| tunnel 帧 `frame.TypeStream` | 加密 session 内的 tunnel 帧 | `0x0F`，载荷是**一个完整的 stream 层 packet**；`internal/frame/frame.go:295-298` |
| tunnel 短帧 `frame.TypeStreamShort` | 同上，Cap312 对端 | `0x13`，`token u8 \| data`，无长度；`internal/frame/frame.go:305-309` |
| stream 层内部帧 `fStream` | stream packet 内部 | `0x01`，一条流的一段有序字节；`internal/stream/wire.go:47` |

stream 层本身（`internal/stream/conn.go:3-20`）：在不可靠 datagram 通道（tunnel 的加密 session）上提供可靠、有序、双向字节流。核心思想与 QUIC 类似但可靠性机制不同：**不重传原包**，而是把发出的 packet 分组为 stripe，用随机线性组合的 repair symbol 在对端重建丢失包（`internal/stream/stripe.go:17-25`）。速率由路径账号（`internal/cc`，经 `Config.Paths` 注入）决定，stream 层自己不测 RTT/带宽，只消费账号结论并做 pacing/窗口执行（`internal/stream/conn.go:14-20`）。

两类反馈回发送方（`internal/stream/conn.go:14-20`）：

1. 对端 stream 层发的 **report（TALLY 等）**：对端收到了哪些 packet 号、每个 stripe 持有多少——是“账号状态全量快照”，不是增量 ACK 列表（`internal/stream/tally.go:10-15`）。
2. tunnel 层对路径的账号（RTT、速率、inflight 窗口、丢失率）：经 `Config.Paths` 每轮读入。

## 1. `internal/stream` 文件清单

共 18 个文件、9055 行；其中非测试 13 个文件 8115 行，测试 5 个文件 940 行。

| 文件 | 行数 | 职责 |
|---|---:|---|
| `conn.go` | 2789 | 包文档、`Config`/`Path`/`Conn`/`Stats`、连接主循环 `run`、收包分发 `onPacketOn`/`onFrames`、组包 `sendPacket`/`fill`、流控窗口、定时器/PTO、farewell |
| `stripe.go` | 1542 | stripe 概念本体：发送端分组/关闭/供给 repair 的概率策略、接收端 `recvStore`/`recvSet`、重建、watermark、report 重复策略 |
| `lane.go` | 807 | 多路径调度：哪个 packet 走哪条 path（主路径/辅助路径/试探/让行） |
| `tally.go` | 658 | report 编解码（TALLY/AGAIN/WAYS）、接收端到达账号 `arrivals`/`order`（settled 判定、乱序迟到测量）、发送端读 report |
| `stream.go` | 559 | 单条 `Stream`：`net.Conn` 语义、读写队列、FIN/reset、deadline、收发偏移与窗口 |
| `wire.go` | 441 | packet 与内部帧的线格式：帧类型常量、编码函数、解析器 `parsePacketInto`/`parseFrames` |
| `freeze.go` | 333 | 连接跨进程续命：`Halt`/`Freeze`/`Thaw` 与 `Frozen` 快照结构 |
| `brief.go` | 208 | brief stripe：datagram 与“下载旁的小应答”走独立短 stripe；`reads312`/`reads310` 门控 |
| `haste.go` | 196 | 静默后首个 burst 的发送速率学习（页面/应答类短突发 pacing） |
| `bytequeue.go` | 167 | 分块 FIFO 字节队列（发送/接收缓冲，避免切片反复拷贝） |
| `datagram.go` | 248 | 流上 datagram（RFC 9221/9298 式 UDP 承载）：队列、限龄丢弃、独立 tunnel packet 旁路 |
| `aside.go` | 120 | 批量发送旁路 goroutine：多 packet 一批封包/发送与主循环并行 |
| `learned.go` | 47 | `Learned`：上一条连接学到的路径知识传给下一条连接 |
| `conn_test.go` | 610 | 丢包下批量传输、多流双向 echo、OPEN+首字节一趟、reset、流控等行为测试 |
| `wire_test.go` | 219 | 线格式往返、短形式等价、截断拒绝、fuzz 入口——Rust golden vector 的首选来源 |
| `way_test.go` | 91 | 路径相关测试 |
| `race_on_test.go` / `race_off_test.go` | 12 / 8 | race detector 开关常量 |

包内依赖（非测试）：标准库 + `internal/cc`（路径账号/拥塞估计）、`internal/fec`（repair 编解码）、`internal/near`（预读提示）、`memory`（内存限额）。见各文件 import，如 `internal/stream/conn.go:23-42`、`internal/stream/wire.go:5-10`。

## 2. 公开 API

`internal/stream` 是 internal 包，公开符号只供同 module 使用；实际调用方是 `relay/`（别名 `rstream`，`relay/streams.go:34`）。Rust 移植对应一个 crate/module 边界即可。

### 2.1 `Config`（`internal/stream/conn.go:44-153`）

`Config` 是 stream 层与 transport/session 层的**全部接口面**，以回调字段注入。逐项：

| 字段 | 类型（Go） | 语义 |
|---|---|---|
| `Client` | `bool` | 本端开流（client，流号奇数）；false 为接受端（流号偶数）。`conn.go:46-48` |
| `Send` | `func(path uint8, p []byte, filler bool) error` | 发一个 stream packet 到编号 path。由连接自己的 goroutine 调用，可短暂阻塞。`filler=true` 表示包里没有“在等着发”的东西（report/ping/窗口更新），路径速率测量不应以它为准。**`p` 是连接的缓冲，`Send` 返回后会被复写**，调用方要留必须拷贝/封包。`conn.go:49-54` |
| `SendBatch` | `func(path uint8, pkts [][]byte, filler []bool) error` | 设置时替代 `Send`：一轮循环在一条 path 上发的多个 packet 一次调用（`filler` 与 `pkts` 等长对应）。`conn.go:55-59` |
| `Overhead` | `int` | tunnel 在每个 packet 外加的字节数（封包头+tag+tunnel 帧头）；pacing 与窗口按含 overhead 的线长计。`conn.go:60-63` |
| `Datagrams` | `func(stream uint64, ps [][]byte) bool` | 设置时，流的 datagram 改走 tunnel 自己的 packet（见 §7.3）；返回是否已接手，false 则回落到 stream packet 内发送。`conn.go:64-66` |
| `Paths` | `func(room []Path) (paths []Path, most int)` | 每轮调用，追加当前可用 path 及其账号；至少一条。`most` = 数据可摊到几条 path 上。`conn.go:67-72` |
| `Reporting` | `func(path uint8, again bool)` | stream report 即将发往某 path 时回调，tunnel 自己的路径 report 搭车同发或紧随其后；`again` 表示这是重复 report。`conn.go:73-78` |
| `Owed` | `func() int` | tunnel report 在 packet 尾部要占的字节数；每轮第一个可切分的数据 packet 给它留位。`conn.go:79-81` |
| `Reads312` | `func() bool` | 对端是否读 Cap312 起的新形式（见 §8）。是函数而非 bool，因为 stream 连接可跨 session 存活、对端能力逐 session 变。`conn.go:82-88` |
| `Reads310` | `func() bool` | 312 之前的对端是否读 Cap310 形式（大 report + AGAIN）。`conn.go:89-92` |
| `MaxPacket` | `func() int` | `Send` 能载的最大 packet；0 = 一个都发不了。`conn.go:93-95` |
| `Tells` | `bool` | `MaxPacket` 变化时外部会主动通知（`Wake`/`Ping`），连接不轮询。`conn.go:93-96` |
| `StreamWindow` / `ConnWindow` | `uint64` | 本端允许对端超前已读量的上限：单流 / 全连接。默认连接 32 MiB、单流其 1/4（8 MiB），读得跟上的流可涨到 1/2。非默认值时用 WINDOWS 帧告知对端。`conn.go:97-107` |
| `SendBuffer` | `int` | 所有流未发字节总上限，`Write` 超过则阻塞；0 = 8 MiB。`conn.go:109-112` |
| `Room` | `func() (left uint64, full bool)` | 内存余量；据此收缩接收窗口，full 时不收 gap 之后的数据、不收 writer 的新数据。`conn.go:113-117` |
| `MaxAckDelay` | `time.Duration` | 接收端最长扣留 report 的时间；默认 5 ms。`conn.go:118-119,182-184` |
| `MaxStreams` | `int` | 对端同时打开的流数上限，超限的流被 reset；默认 4096。`conn.go:120-123,185-187` |
| `Reserve` | `func(n int) time.Time` | 全局速率上限钩子：告知每包大小，返回下一包最早发送时刻。`conn.go:124-127` |
| `Resume` | `*cc.Resume` | 上一条连接测得的路径速率，起步接近它而非初始窗口。`conn.go:128-131` |
| `TailRepair` | `bool` | 是否在 stripe 关闭时**预先**发 repair（不等发现丢失）。纯发送方选择，对端无感知。`conn.go:132-137` |
| `IdleTimeout` | `time.Duration` | 无到达多久关闭连接；0 = 永不。`conn.go:138-140` |
| `Keepalive` | `func() time.Duration` | 有流打开时，多久没发就发 PING；nil/0 = 不发。`conn.go:141-143` |
| `Heard` | `func() time.Time` | 任何途径最后听到对端的时刻（有流时据此判 idle）；nil = 只看 `Receive`。`conn.go:144-146` |
| `Learned` | `Learned` | 同 session 上一条连接学到的路径知识。`conn.go:147-148` |
| `Carried` | `*atomic.Uint64` | 应用层字节计数（流带来的 + 写进流的），不含 repair 等开销。`conn.go:149-151` |
| `Logf` | `func(string, ...any)` | 日志；nil = 静默。`conn.go:152` |

默认值填充在 `Config.defaults()`（`conn.go:168-202`）：`ConnWindow=32<<20`、`StreamWindow=ConnWindow/4`（`streamTop=ConnWindow/2`，有 `Room` 时 `3/4`）、`SendBuffer=8<<20`、`MaxAckDelay=5ms`、`MaxStreams=4096`、`MaxPacket` 默认恒 1200、`Paths` 默认单 path 且账号为新建 `cc.Estimator`（只放行首个窗口）、`Carried`/`Logf` 补空。

`Path` 结构（`conn.go:155-161`）：`ID uint8`、`Account *cc.Estimator`、`Doubt bool`（该 path 当前可能到不了对端，有别的 path 时不用它）。`OnePath(e)` 是单 path 的 `Config.Paths` 便捷构造（`conn.go:163-166`）。

### 2.2 `Conn` 方法

| 方法 | 位置 | 语义 |
|---|---|---|
| `New(cfg) *Conn` | `conn.go:492-497` | 建连接并启动主循环 goroutine。之后用 `Receive` 喂到达的 packet。 |
| `Receive(p)` / `ReceiveOn(path, p)` | `conn.go:544-549` | 喂一个到达的 stream packet（内部拷贝，不阻塞）。`Receive` = path 0。拷贝与限额见 inbox：总量超过 `ConnWindow` 字节的到达包被丢弃（读作路径丢失）；内存紧张时只保留 report 部分（`conn.go:626-644`）。 |
| `Open(addr) (*Stream, error)` | `conn.go:857-875` | 开一条到 `addr` 的流（对端负责连过去）。`addr` ≤255 字节，否则报错。**立即返回，不等对端应答**；写入的数据可与 OPEN 同包发出（0-RTT 式）。流号从本端奇偶起点每次 +2（`conn.go:527-531,869-870`）。 |
| `Accept(ctx) (*Stream, error)` | `conn.go:877-905` | 等对端开的流；连接关闭返回 `ErrClosed`，ctx 取消返回 ctx 错误，freeze 中返回 `ErrHalted`。 |
| `Close()` / `Drop()` | `conn.go:688-695` | `Close` 结束连接并通知对端（farewell，见 §5.6），流以 `ErrClosed` 失败；`Drop` 不通知直接结束（对端已结束/已不在原地时用）。 |
| `Done() <-chan struct{}` | `conn.go:854-855` | 连接关闭时关闭。 |
| `Ended() <-chan struct{}` / `EndedThere() bool` | `conn.go:697-701` | `Ended` 在主循环退出、最后一包发完后关闭；`EndedThere` 表示是对端先说结束。 |
| `Ping()` / `Astray()` | `conn.go:762-779` | `Ping` 催发一个要 ACK 的包（路径变化后让对端学新路径；对端可能已重启，report 会暴露“报了没发过的号”）；`Astray` 是在途包确定到不了时的 `Ping`，立即重发。 |
| `Wake()` | `conn.go:1556` | 外部条件变化（`MaxPacket` 等）时唤醒主循环。 |
| `Streams() int` | `conn.go:1826` | 当前流数。 |
| `Stats() Stats` / `Measured() (Stats, time.Time)` | `conn.go:915-997` | 路径估计快照（SRTT/带宽/cwnd/inflight、repair 计数、stripe 计数、datagram 计数、pacing 模式等，字段见 `conn.go:916-978`）；`Measured` 返回最近一次“测准”时的快照及时间。 |
| `Dump() string` | `conn.go:781-792` | 诊断状态文本。 |
| `MaxDatagram() int` | `datagram.go:45-47` | datagram 最大载荷 = `MaxPacket() - 64`。 |
| `Datagram(stream, p)` | `datagram.go:100-111` | 注入一条经 tunnel 独立 packet 到达的流 datagram；流可能尚未 OPEN，先建占位。`p` 所有权归连接。 |
| `Halt()` / `Freeze() *Frozen` | `freeze.go:126-159` | 跨进程续命：先让所有等待者以 `ErrHalted` 返回，再静默结束并导出快照。 |
| `Learned() Learned` | `learned.go:31-40` | 连接结束后取回路径知识（须已 `Ended`）。 |

包级函数：`Idle(p) bool`（packet 无流数据：只有 report 或保活 ping，`wire.go:321-328`）、`AckEliciting(p) bool`（有 report 之外的内容、需要回 report，`wire.go:330-332`）、`IsFarewell(p)` / `Farewell()` / `Begins(p)`（见 §5.6，`conn.go:737-752`）、`Thaw(cfg, *Frozen) (*Conn, []*Stream)`（`freeze.go:242-310`）。

错误：`ErrClosed`（连接已关）、`ErrReset`（流被任一端中止）、`ResetError{Code byte}`（对端 reset 及原因码，`errors.Is(err, ErrReset)` 为真），见 `conn.go:204-215`；`ErrDatagramTooLarge`（`datagram.go:29`）；`ErrHalted`（`freeze.go:25`）。

### 2.3 `Stream` 方法（`stream.go:18-20`：满足 `net.Conn`，只认读 deadline，另有 `CloseWrite`）

| 方法 | 位置 | 语义 |
|---|---|---|
| `Addr() string` / `ID() uint64` / `Conn() *Conn` | `stream.go:96-105` | 开流方请求的目标地址、流号、所属连接。 |
| `Fresh() bool` / `Over() bool` | `stream.go:107-120` | `Fresh`：对端开的流且本地还没读写过；`Over`：本地读写都已关闭。 |
| `Write(p) (int, error)` | `stream.go:122-158` | 入队待发，超过发送缓冲份额时阻塞。已发字节不在流里留副本——可靠性靠 stripe 保管 packet（`stream.go:32-35`）。 |
| `Read(p) (int, error)` | `stream.go:169-185` | 按序读；到达对端 FIN 后 `io.EOF`。 |
| `WaitRead() bool` | `stream.go:187-193` | 等到 `Read` 不会阻塞为止（ferry.Waiter 接口）。 |
| `CloseWrite() error` | `stream.go:218-226` | 写完已排队字节后发 FIN（半关闭）。 |
| `Close() error` | `stream.go:228-243` | 双向结束：FIN 照发，之后到达的数据确认后丢弃。 |
| `Reset(code byte)` | `stream.go:245-257` | 双向中止；对端以 `ErrReset` 失败并看到 code。 |
| `Cut()` | `stream.go:259-272` | 先把已写字节送达、再 reset（code=`resetEnded=3`），模拟连接故障式结束。 |
| `SetReadDeadline` / `SetDeadline` / `SetWriteDeadline` | `stream.go:283-311` | 只读 deadline 生效；写 deadline 接受但忽略。 |
| `LocalAddr` / `RemoteAddr` | `stream.go:313-319` | `net.Addr`，Network 为 `"tsubasa-stream"`，Remote 为目标 addr。 |
| `SendDatagram(p)` / `SendDatagrams(ps)` | `datagram.go:52-98` | 流上发 datagram，立即返回；太大的报 `ErrDatagramTooLarge`（其余照发），排队太久/队列满的静默丢弃。优先走 `Config.Datagrams` 旁路。 |
| `ReadDatagram() ([]byte, error)` / `WaitDatagram()` | `datagram.go:113-130` | 阻塞读下一条 datagram；对端关闭流且无剩余时 `io.EOF`。 |
| `MaxDatagram() int` | `datagram.go:49-50` | 同 `Conn.MaxDatagram`。 |

### 2.4 client 如何 dial stream（relay 侧用法）

应用层入口在 `relay/streams.go`：

1. 前置条件：session 双端都宣布 `CapStream` 才可用，`Client.StreamsAvailable()` 查 `link.Has(crypto.CapStream)`（`relay/streams.go:831-835`）；UDP 还需 `CapDatagram`（`relay/streams.go:840-845`）。
2. `Client.OpenStream(addr)`（`relay/streams.go:882-890`）/ `Client.OpenUDP(addr)`（`relay/streams.go:860-867`，地址加 `udp:` 前缀）→ 内部 `open(addr)`（`relay/streams.go:869-880`）：取/建 stream 连接后 `conn.Open(addr)`；若恰逢连接刚结束（`ErrClosed`）重试一次。目标连不上表现为首次 `Read` 上的 reset，而不是 `Open` 报错。
3. stream 连接的建立 `Client.streamConn()`（`relay/streams.go:908-1000`）：随机抽 32 位 **token** 命名这条 stream 连接（最高位置 1、末字节递增且非 0，`relay/streams.go:926-931`）；`rstream.New(Config{Client: true, Send/SendBatch→sendStreams(token,...), Datagrams→sendDatagrams, MaxPacket→link.MaxStreamPayload(token), Paths/Reporting/Owed→link, Reads312/Reads310→link.Has(Cap312/Cap310), TailRepair, 窗口, Learned, ...})`（`relay/streams.go:945-985`）。连接按 server 归属缓存，换 server 则 `Drop` 旧连接（`relay/streams.go:914-925`）；新 session 握手后若仍同 server 且支持 stream，发 `Ping` 让 server 改往新 session 回包（`relay/streams.go:1077-1097`）。
4. 地址字符串约定（stream 层不解析、原样透传，≤255 字节）：普通 `host:port` = TCP；`udp:host:port` = datagram 流（需 `CapDatagram`）；`dns:RESOLVER/NAME:PORT` = 按名连接（需 `CapNamed`，`crypto/crypto.go:200-203`）。

### 2.5 服务端如何 accept

1. tunnel 解封出 `TypeStream` 帧后，relay 按 `(serverKey, token)` 查 stream 连接（`relay/streams.go:101-141` 的 `Server.onStream`）：
   - 未见过的 token：若是 farewell 包则不建连接（`IsFarewell`）；若不是“新连接的开始”（`!Begins`，见 §5.6）则回一个 `Farewell()` 告知对方此连接不存在；否则新建。
   - 新建 `newServerStreams`（`relay/streams.go:282-314`）：`Config{Client: false（默认）, Send→sendStream(token), SendBatch, Datagrams, MaxPacket→link.MaxStreamPayload(token), Paths, Reporting, Reads312/Reads310→link.Has(...), IdleTimeout, TailRepair, 窗口, Room, Resume/Learned...}`（`relay/streams.go:325-377`），`rstream.New(cfg)` 后启动 accept 循环；早到的独立 datagram 补喂 `conn.Datagram`（`relay/streams.go:306-311`）。
   - 已有连接：更新其当前 session（同一 token 可跨 session 续命，回复走 client 最近用的 session，`relay/streams.go:12-14,137-140`），`conn.ReceiveOn(ev.Path, ev.Data)`。
2. accept 循环 `acceptStreams`（`relay/streams.go:476-507`）：反复 `conn.Accept(ctx)`，每条流起 goroutine `serveStream`；`ErrHalted` 表示连接被 freeze 到别处，静默退出。
3. `serveStream`（`relay/streams.go:509-535`）：按 `str.Addr()` 分发——`udp:` 前缀走 datagram 服务（服务端保持一个到目标的 UDP socket）；`dns:` 前缀走按名拨号；其余 TCP 拨号后与流 splice（`serveTCP`，`relay/streams.go:537-550`）。拨号失败以 reset code 1 回告（`relay/streams.go:40-48,552-560`）。
4. 服务端是否宣布 `CapStream` 由配置决定：`Streams` 关闭时从宣布集里摘掉 `CapStream|CapDatagram|CapDatagramPacket|Cap310|CapWaits`（`relay/peers.go:261-264`）——即“能接 stream”本身就是 capability 协商的一部分（`crypto/crypto.go:119-122`）。

mesh 节点间还有一套同样的用法（`relay/talk.go:200-264` 的 `talk.config/begin`，`Client` 角色按发起方定），接口面与上相同，不再展开。


## 3. 与 transport/session 层的接口

### 3.1 发送方向：回调即接口

stream 层不持有 socket/session，只通过 `Config` 回调把**组好的 stream packet** 交给下层（§2.1）。下层职责：

- `Send(path, p, filler)` / `SendBatch(path, pkts, filler)`：把 packet 封进 tunnel 帧并发出。relay 的实现：client 侧 `sendStreams`（`relay/streams.go:1023-1046`）、server 侧 `sendStream`/`sendStreamBatch`（`relay/streams.go:412-474`），最终都调 `link.Link.AppendStream(dst, path, token, pkt, filler, now)`（`link/link.go:1089-1125`）。
- `AppendStream` 做三件事（`link/link.go:1072-1078,1091-1125`）：① 按 path 的 MTU/禁区窗口规划长度，packet 必须装进**一个 datagram**，装不下报错（stream 层靠 `MaxPacket` 保证不超）；② 套 tunnel 帧头（长/短形式，见 §3.3）；③ 用 session 密钥封包（AEAD），并把 `filler` 语义传给路径账号（filler 包不计入速率测量）。它**绕过 tunnel 层的 FEC 与重排序**——stream 层自己 repair、自己排序。
- `Paths(room)`：下层每轮提供 path 列表与每条的 `cc.Estimator` 账号（RTT、cwnd、pacing 速率、丢失率、inflight 等）。stream 层只读账号结论做选路与 pacing（`lane.go`），并通过账号的 `Offer/Gap/Dry` 等方法回告“有多少在等”（`conn.go:1964-1992,2071-2077,2040-2054`）。
- `Reporting(path, again)` / `Owed()`：stream report 与 tunnel 路径 report 搭车协调（`conn.go:1996-1998,2141-2144`；relay 侧接 `link.ReportNow`/`link.Owed`，`relay/streams.go:337-348,955-971`）。
- `MaxPacket()` / `Overhead`：下层告知单包上限与封包开销。relay 侧 `MaxPacket = link.MaxStreamPayload(token)`（`link/link.go:1044-1057`：path MTU 减 session 开销减帧头），`Overhead = link.StreamOverhead()` 的 sealed 值（`link/link.go:1032-1042`）。
- `Datagrams(stream, ps) bool`：datagram 旁路（§7.3），返回 false 表示下层不接、stream 层自己用 DATAGRAM 帧发。
- `Reads312/Reads310`：把 session 的 capability 交集翻译成布尔回调（§8）。
- `Reserve/Room/Heard/Keepalive/Carried/Logf`：全局限速、内存、idle 判定、保活、计数、日志等横切注入。

发送节奏归 stream 层：主循环每轮 `sendAll`（`conn.go:1940-2069`）在 cwnd 与 pacing 允许时逐包 `sendPacket` 组包（`conn.go:2079-2285`），经 `emit`（`conn.go:2369-2393`）进 batch（上限 `maxBatch=64`，`conn.go:223`）或直接 `Send`。`Send` 返回 error 时该包仍按“已发”计数、靠丢包检测与 repair 兜底（`conn.go:2418-2420`）。

### 3.2 接收方向：分发链

```
UDP datagram
  → session 解封（crypto.Session.Open，含防重放）
  → frame.Parse：TypeStream(0x0F)/TypeStreamShort(0x13) → Frame{Token, Data=stream packet}
  → link 层产出 Event{Path, Token, Data}，并用 stream.Idle/AckEliciting 判断是否唤醒/回 report
  → relay 按 token 路由：server onStream / client onStream
  → conn.ReceiveOn(path, data)（拷贝入 inbox，不阻塞）
  → Conn 主循环 onPacketOn 解析分发
```

要点：

- tunnel 帧解析：长形式 `0x0F | len u16be | token u32be | data[len]`（头 7 字节，`internal/frame/frame.go:346,618-632,812-820`），可零填充到规划长度，`len` 是真实长度；短形式 `0x13 | token u8（token 末字节）| data（至包尾）`（头 2 字节，`internal/frame/frame.go:348,588-592,821-825`），只对已用过该 token 的对端、且双端 Cap312 时使用，接收方按末字节反查完整 token（`link/link.go:1020-1030` 附近）。
- link 层用 `stream.AckEliciting(f.Data)` / `stream.Idle(f.Data)` 决定是否立即回路径 report、是否算活跃流量（`link/link.go:1860-1866`）。Rust 移植时这两个纯函数要保留在 wire 模块供下层调用。
- client 侧分发 `Client.onStream`（`relay/streams.go:1062-1075`）：token 与当前 stream 连接一致才 `ReceiveOn`，否则丢弃。server 侧见 §2.5。
- 独立 datagram packet（CapDatagramPacket）不走这条链，见 §7.3。

### 3.3 并发与所有权模型（Rust 对应 actor）

- `Conn` 有一条主循环 goroutine（`run`，`conn.go:1036-1118`），**绝大多数状态只归它所有**（`conn.go:277` 注释以下全部字段）。每轮：取到达包（至多 `inTurn=64` 个，`conn.go:219,1052-1071`）→ `onTimers` → `sendAll` → 发布 `Stats` 快照 → 按 `nextDeadline` 定时唤醒。
- 跨 goroutine 的面只有：`inbox`（到达包队列，带字节限额，`conn.go:607-686`）、`mu` 保护的流表/`opened`/`nextID`（`conn.go:270-275`）、每条 `Stream` 自己的 `mu+cond`（`stream.go:26-27`）、几个 atomic 标志与 channel 信号（`wake/pingReq/dumpReq/freezeReq`）。`Open/Accept/Write/Read` 等公开方法只动这些面 + 发信号，不直接组包。
- `SendBatch` 存在且多核时，封包+发送可放到旁路 goroutine 与组包并行（`aside.go:7-9,58-76`）；单批则主循环自己发。
- Rust 建议：`Conn` = 一个 actor task 独占状态，`Stream` handle 经 channel/共享状态与 actor 通信，`Transport` trait 对应 `Config` 回调集；`ReceiveOn` 对应把 `Bytes` 投递进 actor 的有界队列（超限丢弃语义保留）。

## 4. stream packet 线格式（总览）

定义在 `internal/stream/wire.go:12-45`。一个 stream packet = 下层一个 datagram 的载荷（封包前），由两部分组成，任一部分可缺：

```
packet = [ 0x00 | n uv | report[n] ] [ pn uv | below uv | frame... ]
report = TALLY | AGAIN | WAYS | GONE | COPY        （report 类帧，见 §5.5）
frame  = STREAM | OPEN | MAXDATA | WINDOWS | RESET | PING | ACKFREQ
       | DATAGRAM | MEMBER | BMEMBER | REPAIR | BREPAIR | WREPAIR
       | LAST... | LREPAIR...                      （own 类帧，见 §5.1-5.4）
```

- `uv` = unsigned varint，Go `binary.AppendUvarint/Uvarint` 编码（小端 base-128，每字节低 7 位数据、高位续位），见 `wire.go:78,86-97`。Rust 侧需与 Go 完全一致，包括超长/溢出时 `Uvarint` 返回 `n<=0` → 解析错误 `errShort`（`wire.go:90-94`）。注意 Go 接受非最短编码（如 `0x80 0x00` = 0）；编码方永远写最短形式。
- **report 部分**：以字节 `0x00` 开头，后跟 `n uv` = report 字节数，再跟 n 字节 report 帧。它**没有 packet 号、不要求 ACK、不属于任何 stripe**——丢了下一份 report 会重说（`wire.go:18-22`）。只有 report 的 packet 就是 `0x00|n|report`，解析结果 `pn=0`（`wire.go:282-284`）。
- **own 部分**：`pn uv` = packet 号，**从 1 起**（所以首字节永不为 0，与 report 标记区分），上限 `lastNumber = 1<<62 - 1`（`wire.go:264-265,288`）；`below uv` = `pn - watermark`，watermark 是发送方仍保留的最老 stripe 的首包号（无 stripe 时 = pn 本身，即 below=0），见 §6.4。own 部分要求对端回 report，且是 stripe 编码的对象。
- **stripe 编码的源字节 = own 部分**（含 `pn|below|frames|MEMBER`），不含 report 部分：发送时 `stripeAdd` 记录 own 起始偏移（`conn.go:2162-2164,2254-2256`，`stripe.go:433-456`），接收端 gather 时取 `ownPart(packet)`（`wire.go:307-319`，`stripe.go:1372-1385`）。重建出的 packet 因此自带 pn 与帧，可直接再走一遍帧分发（`conn.go:1312-1322`），但不算“到达”来 ACK。
- 组包顺序（`sendPacket`，`conn.go:2079-2285`）：先决定 report 是否搭车（report 在前），再写 `pn|below`，然后至多一个 repair 帧（单独或搭车），然后 `fill` 填控制帧与流数据（§5.7），最后若本包属于 stripe，尾部追加 MEMBER（或已用 LAST 形式则补 3 字节尾）。纯 report 包不消耗 pn（组包时先占号、确认无 own 帧后退号，`conn.go:2209-2218`）；无帧无 report 则什么都不发（`conn.go:2200-2204`）。
- 解析校验（`parsePacketInto`，`wire.go:267-296`；`parseFrames`，`wire.go:340-441`）：
  - report 长度超过剩余字节 → 错误；own 部分 `pn==0` 或 `pn>lastNumber` → 错误；`below>pn` 由 `onPacketOn` 拒绝（`conn.go:1153-1155`）。
  - report 部分只能含 report 类帧、own 部分不能含 report 类帧，混放 → 错误（`wire.go:334-347`）。
  - 未知帧类型 → 错误（`wire.go:432-433`）；任一帧截断 → `errShort`（`wire.go:76,99-117`）。整个 packet 解析失败即整包丢弃，不部分执行（`conn.go:1150-1168`）。
  - 空包 `[]` 解析错误；`{0,0}`（空 report）与 `{1,0}`（pn=1、无帧）合法（`wire_test.go:18-24`）。
- 解析结果归一化为内部 `frame` 结构（`wire.go:119-133`），字段复用：`typ`（短形式归一化为长形式类型）、`id`、`off`、`fin`、`data`（别名指向 packet 字节）、`max`、`code`、`addr`、`seed`、`brief`、`uncut`、`tally`。Rust 侧建议用 enum 表达，但要注意下文各帧的字段复用语义别丢。

## 5. 内部帧格式逐项

帧类型常量表（`wire.go:46-74`）。未分配值：`0x00` 是 report 标记不是帧；`0x02`、`0x08` 未用；`0x0C` 只在注释里出现（旧 SEEN，`wire.go:31`），无常量、无编码、无解析——收到即未知帧错误。`0x09 ACKFREQ`、`0x0A DATAGRAM` 不在文件头注释的清单里但有常量与实现（`wire.go:53-54`），以代码为准。

| 值 | 名 | 类别 | 格式 |
|---:|---|---|---|
| `0x01` | STREAM | own | `0x01 \| flags u8 \| id uv \| off uv \| len uv \| data[len]` |
| `0x03` | MAXDATA | own | `0x03 \| id uv \| max uv` |
| `0x04` | RESET | own | `0x04 \| id uv \| code u8` |
| `0x05` | OPEN | own | `0x05 \| id uv \| alen u8 \| addr[alen]` |
| `0x06` | PING | own | `0x06` |
| `0x07` | REPAIR | own | `0x07 \| first uv \| span uv \| k uv \| seed u32be \| len uv \| coded[len]` |
| `0x09` | ACKFREQ | own | `0x09 \| seq uv \| every uv \| delayUs uv` |
| `0x0A` | DATAGRAM | own | `0x0A \| id uv \| len uv \| data[len]` |
| `0x0B` | MEMBER | own（包尾） | `0x0B \| index uv \| off uv` |
| `0x0D` | TALLY | report | 见 §5.5 |
| `0x0E` | WINDOWS | own | `0x0E \| stream uv \| conn uv` |
| `0x0F` | GONE | report | `0x0F` |
| `0x10` | BMEMBER | own（包尾） | 同 MEMBER，brief stripe 版 |
| `0x11` | BREPAIR | own | `0x11 \| first uv \| span uv \| 2k+uncut uv \| seed u32be \| len uv \| coded[len]` |
| `0x12` | AGAIN | report | `0x12 \| thousandths uv` |
| `0x13` | WAYS | report | `0x13 \| n uv \| n×(path u8 \| largest+1-below uv)` |
| `0x14` | WREPAIR | own | 同 REPAIR，整包编码（uncut）版 |
| `0x15` | COPY | report | `0x15`，可重复多次 |
| `0x18+flags` | LAST | own（包尾） | `0x18\|fin\|brief<<1 \| id uv \| off uv \| data... \| index u8 \| off u16be` |
| `0x1C+flags` | LREPAIR | own（包尾） | `0x1C\|uncut\|brief<<1 \| back u24be \| span u16be \| k-1 u8 \| r u16be \| coded...` |

flags 常量：`flagFIN=0x01`、`flagUncut=0x01`、`flagBrief=0x02`（`wire.go:71-73`，按帧复用同一 bit 位）。

### 5.1 流数据与开流

**STREAM**（编码 `wire.go:150-160`，解析 `wire.go:349-358`）：`flags` 只有 bit0=FIN 有定义，其余 bit 发送方写 0、解析方忽略。`id` 流号，`off` 该段数据在流中的字节偏移，`len` 数据长。`len=0` 且 FIN 是合法的纯 FIN 帧（`conn.go:2685-2687`）。头部最长 `streamFrameOverhead = 1+1+10+10+10 = 32`（`wire.go:135-136`）；实际头长 `2+uvLen(id)+uvLen(off)+uvLen(n)`（`wire.go:138-139`）。

**LAST**（STREAM 的包尾短形式，Cap312，编码 `wire.go:162-177`，解析 `wire.go:395-404`）：当一个 STREAM 恰好填满 packet 尾部时省掉 `len` 与独立 MEMBER：类型字节 `0x18 | (fin?1:0) | (brief?2:0)`，后跟 `id uv | off uv | data（至倒数第 3 字节）| index u8 | memberOff u16be`。尾 3 字节即 MEMBER 的 `index` 与 `off=pn-first`（定宽大端）。解析时拆回一个 STREAM 帧 + 一个 MEMBER 帧（brief 标志随行）。发送条件：对端读 312、且该段数据填满剩余空间（`conn.go:2693-2699,2710-2714`），数据因此可多带 `lastMore = 1+2+memberRoom-lastTail = 6` 字节（`wire.go:179-184`，`memberRoom=6` 见 `wire.go:216-218`）。注意 LAST 的 `memberOff` 是 u16：stripe span 上限 1024（§6.2），不会溢出。

**OPEN**（编码 `wire.go:233-238`，解析 `wire.go:365-368`）：`id` 流号，`alen u8` + 地址字节（无 NUL 结尾，≤255）。地址是原始字节串，Go 以 `string` 承载不做 UTF-8 校验；Rust 侧若用 `String` 需决定非法 UTF-8 的处理（上游是透传）。语义：宣告“流 id 要去 addr”。数据帧可以先于 OPEN 到达——接收端会先建流占位、缓存数据，OPEN 到达才把流放入 accept 队列且只宣告一次（`conn.go:1355-1374,1438-1471`）。发送端在流的第一个数据包里把 OPEN 放在 STREAM 之前同包发出（`conn.go:2668-2676`）。

流号规则：client 开奇数、server 开偶数，从 1/2 起每次 +2（`conn.go:46-48,527-531,869-870`）。接收端校验对端流号奇偶与非 0，非法或已遗忘的流号不建流（`conn.go:1452-1471`）；同时打开的对端流超过 `MaxStreams` 时回 RESET code 1 并遗忘该号（`conn.go:1439-1450`）。

### 5.2 流控与控制

**MAXDATA**（编码 `wire.go:244-248`，解析 `wire.go:359-361`，处理 `conn.go:1392-1405`）：`id=0` 表示全连接，`max` 是**绝对值**上限——全连接为“累计可发新字节总数”，单流为“可发到的最大偏移”。只增不减（单流允许等值重发表示读端已推进）。发送时机由读端推进量触发，步长为窗口的 `1/creditStep=1/32`（`conn.go:243-248,2499-2502,2526-2529`）。

**WINDOWS**（编码 `wire.go:240-242`，解析同 MAXDATA 分支，处理 `conn.go:1375-1391`）：`stream`、`conn` 是发送方的初始窗口（单流/全连接）。仅当本端窗口非默认值（8 MiB/32 MiB）时，在第一个能装下的 packet 里发一次（`conn.go:513-517,2585-2592`）；对端据此修正尚未被 MAXDATA 推进过的流的初始额度。默认窗口下永不发此帧，对端按默认值假设——改默认值即改协议。

**RESET**（编码 `wire.go:254-258`，解析 `wire.go:362-364`，处理 `conn.go:1406-1417`）：`id` + `code u8`。收到后本地流以 `ResetError{code}` 失败；若本地无此流（对端 reset 了自己刚开、我还没见过的流），记入遗忘表防止迟到的 OPEN 把它复活（`conn.go:1421-1430`）。已用 code：`1`=拨号失败（relay，`relay/streams.go:45`）/流数超限（`conn.go:1447`），`3`=对端连接已结束 `resetEnded`、`4`=本地已关闭仍收到数据 `resetStopped`（`conn.go:221-222`），`5`=无权访问、`6`=按名无地址（relay，`relay/streams.go:46-47`）。其余值透传给应用。

**PING**（`wire.go:369`，发送 `conn.go:2179-2182`）：单字节，无字段。作用是让 packet 成为 ack-eliciting（要回 report）以探活/让对端学路径/携带 watermark。单独 PING 的 packet 不属于 stripe（`stripe.go:418-429`）。

**ACKFREQ**（编码 `wire.go:250-252`，解析 `wire.go:383-386`，处理 `conn.go:1349-1354`）：`seq` 单调序号（只接受更大的），`every` = 每多少个 ack-eliciting 包回一次 report（钳制 1..8），`delayUs` = 最长扣留微秒（钳制不超过本端 `MaxAckDelay`）。默认 `every=8`（`ackEvery`，`conn.go:218`）、delay=`MaxAckDelay`（默认 5 ms）。发送方按 cwnd/包大小自适应调整并在变化时下发（`conn.go:1604-1632`）。

**DATAGRAM**（编码 `wire.go:228-231`，解析 `wire.go:387-394`，处理 `conn.go:1347-1348`）：`id` 流号 + `len` + 数据。一条 datagram 占一个 packet 的一帧（可与其它帧同包时见 §7），不重传、不保序、丢了靠 brief stripe repair 兜底或直接丢。语义细节见 §7。

### 5.3 MEMBER / BMEMBER：packet 属于哪个 stripe

编码 `wire.go:220-226`，解析 `wire.go:414-417`，归属判定 `memberOf`（`conn.go:1301-1310`）：

- `index uv`：本包在 stripe 内的序号（0 起，<256 才有效）。
- `off uv`：`pn - first`，即 stripe 首包号 `first = pn - off`；要求 `off < pn`（`first>=1`）才有效。
- MEMBER 必须在 packet **最后**（发送方最后追加，`conn.go:2183-2197`）；解析方不强制位置，`memberOf` 取第一个满足 `off<pn && index<stripeMax(256)` 的 MEMBER 帧。无效 MEMBER（index≥256 或 off≥pn）不报错，只是该包被当作不属于任何 stripe（不保管、不参与重建）。
- BMEMBER（`0x10`）格式相同，表示 brief stripe（datagram/旁路小应答的 stripe，§6.5）；解析后归一化为 MEMBER + `brief=true`。
- 发送方为 MEMBER 预留 `memberRoom = 1+2+3 = 6` 字节：可能入 stripe 的 packet 填充时留出这 6 字节（`wire.go:216-218`，`conn.go:2133`）。LAST 形式把这 6 字节压成尾部 3 字节（§5.1）。

哪些 packet 入 stripe（`member()`，`stripe.go:418-429`）：帧集合里只要有非 PING、非 REPAIR 的帧即入 stripe；其中只要有非 DATAGRAM 帧即 `must=true`（必须送达）。纯 PING、纯 REPAIR 的 packet 不入 stripe（repair 本身是为别的 stripe 服务的；repair 搭车在数据包里时，该包按数据帧入自己的 stripe）。纯 DATAGRAM 包 `must=false`：对端读 312 时入 brief stripe，否则入普通 stripe（`conn.go:2183-2185`）。

### 5.4 REPAIR 家族：repair symbol 帧

四种形式表达同一件事：“这是 stripe `first` 的一个 repair symbol”：

**REPAIR `0x07`**（编码 `wire.go:200-214`，解析 `wire.go:418-431`）：
```
0x07 | first uv | span uv | k uv | seed u32be | len uv | coded[len]
```
- `first`：stripe 首包号。解析时若 `first>=pn`（repair 不可能先于它修的包）归一化为 0 = 无效 stripe，后续丢弃（`wire.go:420-422`）。
- `span`：stripe 末包号 - first（包号跨度，成员包号不连续，因为中间可夹别的 stripe 的 repair 等）。
- `k`：stripe 成员 packet 数（1..256）。
- `seed`：系数种子 u32 大端。发送方恒为 `fec.RepairSeed(0, r)`，r 是该 stripe 的第 r 个 repair（0 起）（`wire.go:211`，`internal/fec/fec.go:240-251` 的哈希式种子：`z=gen<<32|r` 两轮 splitmix 式乘法混合，gen 对 stripe 恒 0）。接收方只用 seed 重演系数，不关心 r。
- `coded`：repair symbol 字节，长度 = 符号长 E（§6.3）。解析时 `len` 被钳制 `min(len, 1<<16)` 再读（`wire.go:431`）——超长 len 会导致后续字节被当帧解析、大概率整包报错，移植时保持此行为或明确收紧并记录差异。

**WREPAIR `0x14`**：同 REPAIR，但 stripe 的 packet 是整包编码（uncut，cut=1，§6.3）。解析归一化为 REPAIR + `uncut=true`。

**BREPAIR `0x11`**：brief stripe 的 repair。`k` 字段编码为 `2k+uncut`（低位是 uncut 标志），其余同 REPAIR（`wire.go:201-206,425-427`）。解析归一化为 REPAIR + `brief=true` + 解出的 `k/uncut`。

**LREPAIR `0x1C+flags`**（包尾短形式，Cap312，编码 `wire.go:186-198`，解析 `wire.go:405-413`）：
```
0x1C | (uncut?1:0) | (brief?2:0) | back u24be | span u16be | k-1 u8 | r u16be | coded（至包尾）
```
- `back = pn - first`（定宽 24 位），解析 `first = pn - min(back, pn)`，back≥pn 时 first=0 无效。
- `span u16be`、`k-1 u8`（k=1..256）、`r u16be` 是 repair 序号，seed 由 `fec.RepairSeed(0, r)` 现算，不上线传输。
- 无 len 字段，coded 占满包尾——所以 LREPAIR 必须是 packet 的最后一帧且其后不能再有帧（发送条件还要求 repair 不搭车、`back<1<<24`、`r<1<<16`，`conn.go:2168-2173`）。
- 头长：短形式 `repairHead(shorts=true)=1+3+2+1+2+2=11`（含符号多出的 2 字节长度前缀，见 §6.3）；长形式 `1+uvLen(first)+2+2+4+2+2`（`wire.go:141-148`）。

repair 帧处理与校验见 §6.6（`onRepair`，`stripe.go:1335-1368`）。

### 5.5 report 类帧（packet 前部）

report 部分的帧集合由 `isReport` 定义：TALLY、GONE、AGAIN、WAYS、COPY（`wire.go:334-338`）。发送方组 report 的顺序固定：TALLY → AGAIN（读 310 时）→ WAYS（读 312 时）（`tally.go:428-464`）；COPY 由多路径复制时插在 report 之后、own 之前（`conn.go:2348-2354`）；GONE 单独成包（farewell）。

**TALLY `0x0D`**（编码 `tally.go:78-100`，解析 `tally.go:102-143`）。⚠️ `tally.go:69-77` 的注释格式已过期（写了 delay/missing/bytes/ahead 等不存在的字段），**以代码为准**，实际格式：

```
TALLY  = 0x0D | largest uv | largest+1-settled uv | largest+1-next uv | 2n+more uv | stripe[n]
stripe = gap uv | 0                          （whole：该 stripe 已完整）
       | gap uv | packets+1 uv | repairs uv  （持有 packets 个成员包、repairs 个 repair）
gap    = 首个 stripe：largest - first；其后：first - prevFirst
```

字段语义（`tally` 结构 `tally.go:49-67`）：
- `largest`：到达过的最大 packet 号。
- `settled`：此号以下不再等待（更低的号没到即判定丢失）。settled 的推进由接收端按乱序迟到测量决定（`tally.go:22-28,147-241`），不是简单的连续水位。
- `next`：从 watermark 起、连续齐全（到达或重建）到的第一个缺口号；`next` 以下全齐。
- `n` 与 `more`：本 report 点名的 stripe 数与“后面还有没点名的”标志。默认只点名最老的 `stripesNamed=32` 个未完整 stripe；对端读 310 时每 RTT/8 可点名至多 `stripesAll=400` 个（受 packet 容量约束）（`tally.go:37-46,438-455`）。
- 每个 stripe 条目：`first`（gap 编码）、whole 或持有计数。计数是“持有多少个成员包 + 多少个 repair”，**不说具体哪几个**——发送方只关心还差几个 symbol（`stripe.go:296-300`）。

解析校验（`tally.go:103-143`）：`settled`、`next` 的差值不得超过 `largest+1`；`n/2 ≤ 400`；gap 必须使 first 落在 `(prev, largest]`（首个 `first≤largest`）且 first≠0；`packets≤256`、`repairs≤1024`。任一不满足整份 TALLY 无效（`readTally` 返回 nil → 整包解析错误，`wire.go:379-382`）。

发送方读 TALLY（`onTally`，`tally.go:484-503`）：`largest > 本端已发最大 pn` 说明对端在跟另一个连接说话 → 关闭本连接（`gone()`，`conn.go:754-760`）；比已见 report 更旧的（settled/next/largest 任一倒退）直接忽略（report 无序号、可能乱序到达）；据此结算哪些已发包到达/丢失、每个 stripe 还差多少、是否整 stripe 完成。

**AGAIN `0x12`**（编码 `tally.go:457-459`，解析 `wire.go:370-371`，处理 `conn.go:1338-1339`）：`thousandths uv` = “丢了一个包之后下一个也丢”的概率×1000（钳制 ≤1000 读作 ≤1.0）。接收端按 settled 推进统计（`tally.go:248-266`）。仅对端读 310 时发送；用于 brief stripe 的 repair 供给按“成串丢失”估算（`stripe.go:696-699`）。

**WAYS `0x13`**（编码 `tally.go:390-411`，解析 `wire.go:372-378`，处理 `tally.go:505-527`）：`n uv | n×(path u8 | largest+1-below uv)`，表示每条 path 上 settled 水位（该 path 上此号以下不再等待），只报超过全局 settled 的 path。仅对端读 312 时发送。解析时整段原始字节留给 `readWays` 二次解析。

**GONE `0x0F`**（处理 `conn.go:1340-1344`）：单字节。“我已结束此连接，或根本没有此连接”。收到即标记 `EndedThere` 并 `Drop` 本端。见 §5.6 farewell。

**COPY `0x15`**（`wire.go:65`，发送 `conn.go:2322-2363`，处理 `conn.go:1165,1211`）：单字节，可重复任意多次。表示“本 packet 的 own 部分也经其 stripe 的原 path 发过一份，这份是另一条 path 上的副本；不要用它推断原 path 的到达情况”。重复次数是为凑长度（避免多路径副本都是同一长度的特征），`copies = 1 + rand(0..copyRoom*8)` 并受 MaxPacket 约束（`conn.go:2347-2354`，`copyRoom=4`，`conn.go:2365`）。多路径复制只用于“有人在等”的小 packet（`conn.go:2089,2281-2283`）。

### 5.6 farewell 与 Begins：连接生死的带外信号

- `farewell(times)` = report 部分装 `times` 个 GONE 字节（`conn.go:735`）。`Close()` 时主循环在每条 path 上重复发 `max(reportTimes, 3)` 次、间隔约 reportGap 的 0.5–1.5 倍随机、每次长度随机 1..40 个 GONE（`conn.go:720-733,743-744`）——因为之后再无包能补，靠重复对抗丢失；随机长度/间隔是反指纹。
- `IsFarewell(p)`：packet 只有 report 部分且全是 GONE（`conn.go:737-741`）。服务端收到未知 token 的 farewell 不建连接（§2.5）。
- `Begins(p)`：own 部分满足 `pn - below == 1`，即 watermark=1、发送方还没完成任何 stripe——“可能是一个新连接的开始”（`conn.go:746-752`）。服务端对未知 token 且非 Begins 的包回 Farewell，拒绝为旧连接复活（§2.5）。
- 注意 farewell 的 GONE 在 report 部分，因此**不受 packet 号/watermark 约束**，对端无论怎么看待号码都会读它（`conn.go:720-722`）。

### 5.7 一个 packet 里帧的排列（发送方）

`fill` 的填充顺序（`conn.go:2574-2640`）：

1. 读 312 时，datagram 帧最先（且独占：填了 datagram 就不再填别的，`conn.go:2580-2584`）；
2. WINDOWS（若待发）；
3. 控制帧队列 `ctrl`：MAXDATA / RESET / ACKFREQ，按入队序；
4. 不读 312 时，datagram 帧在此处；
5. 流数据：按“最近发送量”调度（发得少的流优先，`conn.go:2506,2614-2638`），每条流先 OPEN（若未发）后 STREAM 段（`fillStream`，`conn.go:2662-2724`）；同一 packet 不混“旁路小应答（beside）”与下载数据（分属不同 stripe，`conn.go:2618-2621`）。
6. repair 帧在 fill 之前写入（`conn.go:2168-2175`）：要么独占 packet，要么“搭车”在下载 packet 里（brief repair 的 rides 逻辑，`brief.go:62-83`，`conn.go:2107-2114`）。
7. MEMBER/LAST 尾最后追加（§5.3）。

接收方不依赖此顺序（除 MEMBER 位置与 LAST/LREPAIR 必须在尾的格式约束外），按帧逐个分发（`onFrames`，`conn.go:1324-1419`）：report 帧先于 own 帧处理（`conn.go:1160-1168`），own 帧中 TALLY/MEMBER 不触发 ack-eliciting，其余（含 REPAIR）都触发（`conn.go:1172-1183`）。


## 6. stripe 概念

### 6.1 定义

stripe 是发送方把连续发出的一批 packet 分成的一组 FEC 编码单元（`stripe.go:17-45`）：

- 成员 packet 的 own 部分（§4）是源符号；repair symbol 是源符号的随机线性组合（`internal/fec`，GF(256) 系数由 seed 决定）。
- 接收端只要凑齐“成员数 × cut”个独立符号（成员包本身或 repair，cut 见 §6.3），就能重建全部成员包。丢哪个包无所谓，只差几个符号。
- **永不重传原包**。可靠性 = 预先/事后供给足够 repair + report 反馈还差多少。PTO 超时也不重传数据，而是给最老 stripe 发 repair 探针（`stripe.go:826-859`）。
- stripe 是单方向的：每个方向各有自己的 pn 空间、stripe 序列与 watermark。两端互为发送方/接收方。

发送端记录 `stripe` 结构（`stripe.go:275-328`）关键字段：`first`（首包号）、`span`（末包号-first）、`k`（成员数）、`members`（成员包，顺序即 index）、`on`（所属 lane/path）、`closed/done`、`fly/must/repFly`（在途计数）、`got/repGot`（对端 report 说持有的成员/repair 数）、`aim`（供给目标概率）、`uncut/brief/beside/sooner/burst/tail` 等分类标志、`nextR`（下一个 repair 序号）、`block`（FEC 编码块，懒建）。

### 6.2 分组、关闭与大小

- 目标大小：一个 RTT 能发的包数，`stripeSize = clamp(BDP/MSS, stripeMin=64, stripeMax=256)`（`stripe.go:47-60,480-484`）。brief stripe 上限 256（`stripe.go:494-497`）。
- 跨度上限：`maxStripeSpan = 4*stripeMax = 1024` 个包号；下一个包号将超出 `first+1024`、或成员数达目标、或换了 lane 时，先关旧 stripe 再开新（`stripe.go:403-416,486-502`）。因此 `span < 1024`、`index < 256`，与 MEMBER/LAST 定宽字段匹配。
- 同时至多两个开放 stripe：普通 `open` 与 brief/beside 用的 `openBrief`（`conn.go:389-413`）；每个 lane 上至多一个开放的普通 stripe（`lane.open`，`lane.go:64`）。
- 关闭时机（`stripeClose`/`openClose`，`stripe.go:504-518,569-597`）：满员/超跨度、发送方静默 `stripeQuiet=2ms`（`stripe.go:65,891-952`）、需要 repair 时强制关闭、brief stripe 到期（§6.5）。关闭时决定供给概率（§6.4）并（非 brief 时）决定整包/半包编码（§6.3）。

### 6.3 符号切分：halves 与 uncut

每个成员 packet 的 own 部分按 `cut` 切成源符号（`stripe.go:353-360,861-887`）：

- 默认 `cut=2`（halves）：`h=(len+1)/2`，前半 `b[:h]`、后半 `b[h:]` 各为一个源符号。好处：repair symbol 约半个 packet 长，任何满包 stripe 的 repair 都装得进一个 packet。代价：丢一个包要 2 个 repair 符号补。
- `uncut` 时 `cut=1`（whole）：整个 own 部分一个源符号，丢一包补一个 repair，但 repair 约一个满 packet 长，发送前 packet 要预留 repair 头空间（`conn.go:2134-2136`）。
- 符号长 `E = max(源符号长) + 2`：每个源符号编码时前置 2 字节大端原始长度、尾部补零到 E，repair symbol 即 E 字节（`internal/fec/block.go:53-74,105-106`，`internal/fec/fec.go:13-19,230-238`）。接收端由 coded 长度得知 E，重建后按长度前缀剥掉补零。
- 选 uncut 的条件（`whole()`，`stripe.go:532-541`；`stripeClose`，`stripe.go:576-584`）：对端读 312、路径丢失率 > `wholeFrom=0.005`、路径已知能通过满长包、且 stripe 最长成员 > MaxPacket/2、且 repair 装得下（`fits`，`stripe.go:543-553`）。beside stripe 永不 uncut。
- 降级 `halve`（`stripe.go:555-567`）：uncut stripe 的 repair 若变得装不下（路径 MTU 变小/PTO 两次），整 stripe 改回 halves 重新编码，已发 repair 作废；接收端看到同 stripe 先 uncut 后非 uncut 的非 brief repair 时，清空已存 repair 重来（`stripe.go:1357-1359`）。brief stripe 不降级、直接放弃供给（`brief.go:168-177`，`stripe.go:656-659`）。

### 6.4 供给策略：概率目标

核心规则（`stripe.go:27-36`）：当“在途符号使 stripe 完整的概率”跌破目标时，补发 repair。目标概率三档（`stripe.go:66-77,99-107`）：

| 档 | 值 | 用途 |
|---|---:|---|
| `bulk` | 0.5 | 发送方还有多于路径能载的数据时，stripe 关闭的预先供给（repair 挤占数据，差的很快会被发现） |
| `sure` | 0.97 | 发送方将静默/发得比路径慢、或发现丢失后补供、或 PTO 探针 |
| `certain` | 0.999 | 小 stripe（≤`small=512` 字节）、brief/beside、有人在等的小应答、全部数据发完后的尾部 |

供给时机：① 关闭时预先供给（需 `Config.TailRepair`，`stripe.go:599-607`）；② report 显示有成员丢失且在途 repair 覆盖概率 < `1-sure` 时补供到 sure/certain（`stripeReview`，`stripe.go:737-777`）；③ PTO 时给最老未完整 stripe 发 `poke` 个探针 repair（`stripe.go:838-859`）；④ stripe 已被 report 证明差额被 repair 覆盖却迟迟不完整时，发 1 个 poke 催 report（`stripe.go:754-764`）。

数量计算（`stripeGrants`，`stripe.go:670-705`）：按当前测得丢失率（上限 `maxLoss=0.8`，`stripe.go:81`；brief 用成串丢失模型 `coveredSpells`）算“还差 need 个符号、在途 fly 个 repair、（预先供给时）在途成员也按丢失率打折”的完整概率，低于 aim 就再发一个；上限在途 repair < `2*cut*k+8`。`need = cut*missing - repGot`，`missing = max(k-fly-got, 0)`（`stripe.go:343-351`）。丢失率估计在 `lossShare`（`stripe.go:109-271`：512 包窗口 + 64 包近期变化检测 + 成串不均匀度）。

供给优先级（`stripeQueue`，`stripe.go:623-644`）：brief stripe 最先，其次有人在等的，其内按 first 升序（对端卡在最老的后面）。repair 排在新数据之前发（`conn.go:2095-2121`），但 brief 数据包优先于下载的 repair。

### 6.5 brief stripe 与 beside stripe

- **brief stripe**（`brief.go:10-23`）：datagram 独占的 stripe，避免 datagram 跟下载的 256 包 stripe 绑在一起等 repair。开放至多 `briefSpan=8ms`，预期下一个 datagram 不会很快来时立即关闭（`brief.go:25-29,114-166`）；按成串丢失预先供给到 certain；datagram 超过 `datagramLife=1s` 后不再追补（`brief.go:168-177`）。brief 的 repair 可搭车在下载 packet 里（rides，`brief.go:62-83`），datagram 与其 repair 优先于下载、且不受下载填满的窗口限制。
- **beside stripe**：下载进行中、有人在等的小应答（`waited`：自对端上次说话以来发的字节 < 一个 RTT 的量，`conn.go:2561-2572`）走 brief 通道（`openBrief`）但成员是 STREAM 包，MEMBER 带 brief 标志（`conn.go:2184,2193-2195`）。接收端按 (path, brief 类别) 区分同路径上先后 stripe（`stripe.go:1266-1277`）。
- 两者都要求对端读 312（`conn.go:2184,2572`）；对端不读时 datagram/小应答混入普通 stripe（`datagram.go:18-21`）。

### 6.6 接收端：保管、重建、watermark

接收端状态（`stripe.go:1039-1222`）：

- `recvStore`：按 pn 保管到达的成员 packet 原字节（供重建），块大小 64 包；`base` 即接收 watermark，base 以下全部遗忘。保管上限：pn 距 base < `maxRecvSpan=1<<18`（`stripe.go:95,1097-1124`），保管字节 ≤ `2*ConnWindow+4MiB`（`stripe.go:1322-1327`）；超限的包整包丢弃且不 ACK（读作路径丢失，`conn.go:1188-1208`）。
- `recvSet`：每个已知 stripe 一份：`first/span/k/e/got/next/whole/repairs[]`（`stripe.go:1199-1222`）。k/span/e/uncut 由第一个 repair 帧告知，此前只知道成员到达数。sets 上限 `maxRecvSets=4096`（`stripe.go:96,1297-1309`）。
- 到达成员包：按 MEMBER 归入 set，`got++`，原字节保管（`conn.go:1197-1220`）。重复包（pn 已有）只更新到达账号、不重复分发帧（`conn.go:1184-1186,1249-1251`）。
- repair 到达 `onRepair`（`stripe.go:1335-1368`）校验：`1≤k≤256`、`span<1024`、`k≤span+1`、coded 非空、`first≥base` 且 first≠0、set 装得下；已完整/已遗忘的 stripe 的 repair 计 late 并回 report 告知；与已存 set 的 span/k/E/uncut 不一致的 repair 丢弃；每 set 至多存 `2k+8` 个 repair。
- 重建 `setTry`（`stripe.go:1407-1464`）：成员缺 `missing` 个且 repair ≥ `cut*missing` 时尝试：gather 已有成员 own 部分切 halves（或 uncut 整包），`fec.Rebuild` 解线性方程；成功则 set 标记 whole、释放保管字节、逐个把重建 packet 喂回帧分发（`onRebuilt`，`conn.go:1312-1322`：删去其中搭车的 REPAIR 帧——已过期；不计入到达账号）。repair 不独立（解不出）就等下一个。
- whole 的判定也可以不靠 repair：同 path 同类别的下一个 stripe 已开始、且本 stripe 全部包号都已到达时，推定完整并释放保管（`setsBelow/setBegun/setBare`，`stripe.go:1238-1295`）。
- **watermark 双向推进**：发送方 watermark = 最老未 done stripe 的 first（`stripe.go:362-376`），随每个 own packet 的 `below` 告知对端；接收方据此 `recvAdvance` 释放 base 以下的保管与 sets（`stripe.go:1224-1236`，`conn.go:1169`）。stripe done 的条件 `settled()`（`stripe.go:330-341`）：已关闭、无在途成员、且（不缺符号，或缺的只是 datagram 且无 repair 在途/待发）。
- report 触发：ack-eliciting 包计数达 `ackThresh`（默认 8）或 `ackDelay`（默认 5 ms）到期、或 settled 推进发现丢失、或 stripe 变 whole 时立即（`conn.go:1221-1248`，`stripe.go:1476-1493`）。新 report 内容首次出现时按丢失率重复发送 `reportTimes` 次（上限 `reportMost=16`，间隔 RTT/16 钳制 2–20 ms），whole 的 report 至少重复 `reportRepeat=3` 次（`stripe.go:85-86,1495-1542`）。

### 6.7 与拥塞/路径账号的耦合（移植时可后置的部分）

stripe 供给量、选路（`lane.go`）、burst pacing（`haste.go`）都依赖 `cc.Estimator` 的 View（BDP/MSS/SRTT/丢失率/cwnd/pacing）。线格式互操作只要求：packet 号、MEMBER、repair 帧、TALLY 语义正确；供给策略与选路是本地策略，Rust 第一版可用简化策略（如固定 k、关闭即补 sure 档、单 path），但必须能**接收**对端按完整策略发来的一切（多 path 到达、brief/beside/uncut、COPY 副本、LREPAIR/LAST 短形式）。

## 7. datagram 语义

### 7.1 模型

流可承载 datagram（`datagram.go:13-26`）：流开到 `udp:host:port`，对端保持到目标的 UDP socket；datagram 在流上双向传递。一条 datagram = 一个 packet 里的一帧（或 §7.3 的独立 tunnel packet），不分片、不重传、与流数据共享路径速率（同一 cwnd/pacing）。

### 7.2 队列与丢弃（本地策略，但影响可观察行为）

- 发送队列全连接至多 `maxDatagramsOut=64` 条，满时丢最旧（`datagram.go:31-37,87-94`）；排队超过 `datagramMaxAge=50ms` 未发出的丢弃（`datagram.go:216-224`）。`MaxDatagram = MaxPacket-64`（`datagramOverhead=64` 预留 pn+帧头+report，`datagram.go:36,47`），超限 `ErrDatagramTooLarge`。
- 接收队列每流按字节限：有人读过后 `maxDatagramsIn=4MiB`，没人读过时 `maxDatagramsYet=128KiB`，超限丢最旧未读并计 overrun（`datagram.go:163-180`）。
- datagram 包入 brief stripe（对端 312）时丢失可被 repair 重建；否则入普通 stripe、靠其 repair 或直接丢（`datagram.go:18-21`）。`must=false` 意味着 stripe 供给不会为 datagram 无限追补（§6.4、6.5 的 life 上限）。

### 7.3 独立 tunnel packet 旁路（CapDatagramPacket）

双端宣布 `CapDatagramPacket` 且本地未限速时，datagram 不进 stream packet，而是 tunnel 自己的 packet（`relay/streams.go:199-280`）：

```
datagramPacket = 0x01 | token u32be | stream uv | payload...
```

首字节 `0x01` 与 IP 包区分；经 tunnel 层 FEC/排序后到达，对端解析出 `(token, stream, payload)` 调 `conn.Datagram(stream, p)`（`relay/streams.go:163-176,210-216`）。`Config.Datagrams` 回调返回 false（对端不支持/限速/无 session）时回落 DATAGRAM 帧。过大的 QUIC 形 datagram（>1200 且 QUIC bit）会被故意丢弃以触发其自身 PMTU 发现（`relay/streams.go:218-239`）。Rust 移植若暂不支持此旁路，必须**不宣布** `CapDatagramPacket`，对端会自动回落帧内发送；反之宣布了就必须实现收发两端。

## 8. 握手 capability bit

### 8.1 机制

- `crypto.Caps` 是 u64 位集（`crypto/crypto.go:109-112`）。握手可选字段 `fieldCaps=2`：`type u8 | len u8=8 | caps u64 小端`（byte k 装 bit 8k..8k+7；超过 8 字节的尾部为将来保留，解析时截断补零）（`crypto/crypto.go:230-240,254-287`）。字段在加密的握手明文里，与版本字段一起（`putFields`）。
- 语义：**双端都宣布才启用**。session 保存交集 `caps = mine & peer`，`Session.Has(c)` 要求 c 的每一位都在交集里；`PeerAnnounced(c)` 是对端宣布了 c 中任一位（`crypto/crypto.go:456-501,748-765`）。link 层透传 `Has/PeerAnnounced`（`link/link.go:892-895`）。
- 本 build 宣布集 `Capabilities`（`crypto/crypto.go:227-228`），但角色/配置会摘位：服务端未开 Streams 时摘 stream 相关位（`relay/peers.go:261-264`）；`Announce` 可整体替换宣布集（`crypto/crypto.go:801-810,959-978`）。
- 协议版本与 capability 的分工：老对端会误读的改动升版本（当前 `Version=MinVersion=2`），老对端只是用不了的改动加 capability bit（`crypto/crypto.go:95-107`）。bit 1、2、9–11、13、14 是历史占用、永不复用（`crypto/crypto.go:223-225`）。

### 8.2 与 stream 层相关的 bit

| bit | 名 | 含义与 stream 层影响 |
|---:|---|---|
| 3 | `CapStream` | session 可载可靠流（tunnel `TypeStream` 帧、stripe）。client 能开流才宣布；server 愿意接流并代拨才宣布。`crypto/crypto.go:119-122` |
| 4 | `CapDatagram` | 流可开到 `udp:host:port` 载 datagram（DATAGRAM 帧）。仅与 CapStream 同用。`crypto/crypto.go:124-127` |
| 5 | `CapCarry` | 中继承载：`TypeStream` packet 作为裸载荷转发（token 是 channel），不 repair 不排序。`crypto/crypto.go:129-133` |
| 7+8 | `Cap310` | 两位一体：读 >32 stripe 的大 report、读 datagram 独立 stripe 的帧。312 包含两者；为兼容 310.34 而保留宣布。仅与 CapStream 同用。`crypto/crypto.go:140-145`。⚠️ 当前代码里 brief stripe 实际要求 312（§6.5），310 只解锁大 report + AGAIN（`conn.go:89-92`，`tally.go:439,457-459`），以代码为准 |
| 12 | `CapBack` | QUIC 式外观下 flow 休眠/回来、session 长时间静置。影响 stream 连接 idle 保留。`crypto/crypto.go:147-152` |
| 15 | `Cap312` | 读 312 起的全部新形式（见 §8.3）。`crypto/crypto.go:154-163` |
| 18 | `CapWaits` | server 为沉默 client 保留 session 与其流最长一天（有余量时）；client 同样保留。影响 `IdleTimeout` 取值（`relay/streams.go:50-57`）。`crypto/crypto.go:175-178` |
| 19 | `CapDatagramPacket` | datagram 可走 tunnel 独立 packet（§7.3）。仅与 CapDatagram 同用。`crypto/crypto.go:180-182` |
| 23 | `CapNamed` | 流可开到 `dns:RESOLVER/NAME:PORT`。`crypto/crypto.go:200-203` |

其余 bit（PQ、Hops、TwoKeys、Along、AnyCut、Probed、Elsewhere、Thirds、Brief、Runs、Outsiders、Credit 等，`crypto/crypto.go:114-221`）属 tunnel/外观层，不直接改变 stream packet 格式，但 Cap312 同时决定 tunnel 短帧头与 `TypeStreamShort`（§3.2）。

### 8.3 Cap312 / Cap310 在 stream 层的具体门控

stream 层不直接读 capability，而是经 `Config.Reads312/Reads310` 回调（因为连接跨 session、对端可变，§2.1）。relay 的接法：client 侧 `has(cap)` 查当前 link 的 `Has`（`relay/streams.go:939-944,972-973`）；server 侧查当前 session link，link 为 nil（连接被 hold、client 未回）时用记住的 `before312`（`relay/streams.go:349-356`）。`reads310()` 蕴含 `reads312()`（`brief.go:34-37`）。

发送方门控（不读就不发；**解析方不设门**，收到新形式一律按格式解析）：

| 形式 | 门控 | 位置 |
|---|---|---|
| BMEMBER / BREPAIR（brief stripe） | Reads312 | `conn.go:2184`，`brief.go:39-51` |
| WREPAIR（uncut 整包编码） | Reads312（`whole()` 内） | `stripe.go:538-541` |
| LAST / LREPAIR 包尾短形式 | Reads312（`c.shorts`） | `conn.go:2088,2169,2694-2696` |
| WAYS report 帧 | Reads312 | `tally.go:460-462` |
| AGAIN report 帧 | Reads310 | `tally.go:457-459` |
| TALLY 点名 >32 个 stripe | Reads310 | `tally.go:438-443` |
| beside 小应答独立 stripe | Reads312 | `conn.go:2572` |
| datagram 帧排在控制帧之前 | Reads312 | `conn.go:2580-2613` |
| COPY 多路径副本 | 注释归 Cap312 组（`wire.go:60-66`），但发送代码未显式查 Reads312，只查多 path 与小包条件 | `conn.go:2089,2281-2283,2327-2363` ⚠️ 移植时建议补门控或与上游确认 |

wire.go 的分组注释（`wire.go:60`）把 `0x10-0x1F` 全部归为“只发给宣布 Cap312 的对端”。Rust 发送方应按此从严门控；接收方照单全收。

## 9. 常量速查

线格式相关（改动即不兼容）：

| 常量 | 值 | 位置 |
|---|---|---|
| packet 号上限 `lastNumber` | `1<<62-1` | `wire.go:265` |
| MEMBER 预留 `memberRoom` | 6 | `wire.go:218` |
| LAST 尾 `lastTail` / 多带 `lastMore` | 3 / 6 | `wire.go:181-184` |
| STREAM 头上限 `streamFrameOverhead` | 32 | `wire.go:136` |
| `inlineFrames` | 4 | `wire.go:262` |
| 默认单流/连接窗口 | 8 MiB / 32 MiB | `conn.go:253-254` |
| reset code ended/stopped | 3 / 4 | `conn.go:221-222` |
| `ackEvery` | 8 | `conn.go:218` |
| stripe 大小 `stripeMin/stripeMax` | 64 / 256 | `stripe.go:59-60` |
| `maxStripeSpan` | 1024 | `stripe.go:64` |
| `stripesNamed/stripesAll` | 32 / 400 | `tally.go:42-43` |
| AGAIN 单位 `againUnit` | 1000 | `tally.go:250` |
| datagram 预留 `datagramOverhead` | 64 | `datagram.go:36` |
| tunnel 帧头 StreamHdr/StreamShort | 7 / 2 | `internal/frame/frame.go:346-348` |

本地策略（可调，不影响互操作）：`stripeQuiet=2ms`、`sure=0.97`、`certain=0.999`、`bulk=0.5`、`small=512`、`wholeFrom=0.005`、`maxLoss=0.8`（`stripe.go:65-95,107`）；`briefSpan=8ms`、`datagramLife=1s`（`brief.go:25-29`）；`maxRecvSpan=1<<18`、`maxRecvSets=4096`（`stripe.go:95-96`）；`arrivalSpan=4096`、`lateSpan=512`（`tally.go:30-36`）；`maxBatch=64`、`pacingQuantum=1ms`、`minPacketBytes=256`、`windowStep=8`、`creditStep=32`（`conn.go:217-255`）；datagram 队列限额（`datagram.go:31-37`）。

## 10. Rust 移植建议

1. **模块切分**（对应上游文件但按 Rust 习惯）：`wire`（帧编解码+packet 解析，纯函数，先行并配 golden vector）、`tally`（report 编解码+到达账号）、`stripe`（发送供给/接收重建）、`conn`（actor 主循环+组包+分发）、`stream`（handle+队列）、`datagram`、`lane`（选路，后置）、`freeze`（后置）。`cc`（路径账号）与 `fec`（GF 编解码+seed 系数）是独立依赖，stream 层只用其接口面：`cc.Estimator/View` 与 `fec.Block/Rebuild/RepairSeed`（`internal/fec/block.go:19-164`）。
2. **先做互操作子集**：wire 全帧解析（含短形式归一化）、TALLY 全语义、MEMBER/stripe 保管与重建、OPEN/STREAM/FIN/RESET/MAXDATA/WINDOWS、farewell/Begins、capability 门控。发送策略可简化（单 path、固定 stripe 大小、TailRepair 开、sure 档供给），但**不要**简化接收校验——对端会发 brief/beside/uncut/COPY/LAST/LREPAIR。
3. **golden vector**：从 `wire_test.go` 的用例构造字节向量（往返包 `wire_test.go:74-141`、短形式等价 `wire_test.go:144-170`、截断拒绝 `wire_test.go:186-206`、fuzz 种子 `wire_test.go:208-215`），在 Rust 侧断言解析结果与再编码字节一致。注意 Go varint 非最短编码的接受行为、REPAIR len 钳制、无效 MEMBER 不报错等边角（§4、§5.3、§5.4）。
4. **所有权**：packet 字节在 stripe 保管期间不可变；`frame.data` 别名 packet 的做法在 Rust 用 `Bytes` 切片或索引区间替代，避免拷贝。`Send` 回调的缓冲复用语义（§2.1）在 Rust trait 里用所有权转移表达更安全，但要保持“filler”标志与 batch 语义。
5. **不要宣布没实现的能力**：capability 是承诺。未实现 brief/uncut/短形式发送可以（不发即可），但宣布 Cap312 意味着对端会发这些形式，必须能解析；未实现独立 datagram packet 就不要宣布 CapDatagramPacket（§7.3）；服务端不接流就不要宣布 CapStream（§2.5）。
6. **已知上游不一致**（移植时以代码为准并记录）：TALLY 注释格式过期（§5.5）；SEEN 0x0C 只有注释（§5）；Cap310 注释称含 datagram stripe 帧、代码实际要求 312（§8.2）；COPY 发送未显式门控 312（§8.3）。

## 11. 未覆盖范围

本文只提取 stream 层规格。以下属相邻层、移植时需另行提取：`internal/cc` 拥塞/路径账号算法、`internal/fec` 系数生成与 GF 运算细节（seed→系数、mixed 系数）、`link` 层封包/分片/路径管理、`crypto` 握手与 session 封包格式、`relay` 的拨号/splice/mesh 逻辑。stream 层对它们的依赖面已在 §2.1、§3、§8 列全。
