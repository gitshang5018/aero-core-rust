# tsubasa stream 层接入点分析（只读盘点）

> 范围：`crates/aero-tsubasa/src/{lib,client,wire,fec,crypto}.rs` 与
> `crates/aero-core` 中 tsubasa outbound 调用，外加 Windows 工具
> `~/workspace/aero-proxy-windows` 的配置生成侧。
> 基于 2027-01-02 工作区现状（工作树有未提交修改，行号会漂移，以符号名为准）。
> 本文只做接入设计，不改代码；stream 层的线格式本身不在本文臆测范围内（见 §7）。

## 0. 结论先行

- 现有实现是 **IP 包隧道**：TCP 经 smoltcp 用户态栈、UDP 手工拼 IP 包，
  全部以 DATA/FRAG 帧承载，服务端是 TUN 网关。`lib.rs:14-18` 明说
  stream 层（capability bit 3）未被 PROTOCOL.md 规格化、未实现。
- **接入点很干净**：对 aero-core 暴露的只有 `Client::dial() -> ConnStream`
  （`AsyncRead + AsyncWrite`）和 `Client::dial_udp() -> UdpSession`。
  stream 路径可以完全收在 aero-tsubasa crate 内部，aero-core 的
  `BoxStream` / `UdpSession` 枚举、`dial_tsubasa` 都不用动结构。
- 需要动的只有四处：① capability 宣告（现在恒为全零、且对端 capability
  只打日志不保存）；② `wire.rs` 的 STREAM 帧编解码（帧类型常量已预留，
  解码目前落入 `Unknown` 被忽略）；③ `client.rs` 的 `Task` 内连接状态机
  分叉（IP 连接 vs stream 连接）；④ 配置开关的透传链
  （outbound extra → `NodeConfig` → `Validated`）。
- 回退天然成立：capability 是握手时取交集的，不宣告 bit 3 时对端只能走
  IP 路径——**默认关 = 现行为逐字节不变**。开关设计见 §5，建议三档
  `off`（默认）/ `auto` / `require`。

## 1. 现有接口盘点

### 1.1 crate 公共 API（`lib.rs:31`）

```rust
pub use client::{validate, Client, ClientStats, ConnStream, NodeConfig, UdpSession, Validated};
```

| 接口 | 位置 | 说明 |
|---|---|---|
| `validate(&NodeConfig) -> Result<Validated>` | `client.rs:66` | 未实现选项（faketcp/look/hello/via/also/ports）硬报错，绝不静默降级；`ip`（内层前缀）必填 |
| `Client::new(NodeConfig)` | `client.rs:416` | 校验 → Argon2id 派生 psk（spawn_blocking）→ 解析服务器 → spawn session task；**握手是懒的**，首个 dial 才发 |
| `Client::dial(host, port) -> ConnStream` | `client.rs:475` | 本地解析域名（拒绝 IPv6 目标、拒绝 FakeIP 段结果），25s 超时 |
| `Client::dial_udp() -> UdpSession` | `client.rs:458` | 立即返回，数据报排队等握手 |
| `ConnStream: AsyncRead + AsyncWrite` | `client.rs:274` | 写侧 64KiB 分块、`WRITE_CAP=256KiB` 背压（`FlowControl` waker）；`poll_shutdown` → 半关；Drop → abort |
| `UdpSession::send_to / recv_from` | `client.rs:379/391` | 目标同样本地解析为 IPv4 |
| `Client::stats()` | `client.rs:454` | (dials, active, up, down)，供 pool 选 lane 与日志 |

`NodeConfig`（`client.rs:27`）字段：`server/server_port/password/transport/
obfs/look/sni/hello/ip/inner_offset/also/ports/via`。**没有 stream 相关字段**，
这是配置开关要加的第一处。

### 1.2 aero-core 侧调用

- **连接池**：`outbound.rs:46-110`，每 tag 一个 `TsubasaPool`，
  `TSUBASA_LANES=8` 条 lane，每 lane 一个独立 `aero_tsubasa::Client`
  （独立 session、`inner_offset=slot` 区分内层 IP），按
  pending+active 最小负载选 lane。stream 模式是节点级配置，8 条 lane
  一致即可，不需要 per-lane 差异。
- **TCP**：`dial_tcp` 分发（`outbound.rs:448`）→ `dial_tsubasa`
  （`outbound.rs:817`）：先用内核 DNS 把域名解析成真实 IPv4
  （路由器上系统 DNS 给 FakeIP），再 `client.dial(&dial_host, port)`，
  结果 `boxed(stream)` 成 `BoxStream`（`stream.rs:11`）。
  **注意：传给 crate 的已经是 IP，原始域名丢了**——stream 层若支持
  服务端解析域名，这里是必须改的传参点（见 §4.3）。
- **UDP**：`dial_udp`（`outbound.rs:677`）→ `UdpSession::Tsubasa`，
  `send_to/recv_from` 直通（`outbound.rs:1047/1058`）。域名不预解析，
  在 crate 内 `resolve_destination` 本地解析。
- **配置提取**：`tsubasa_node_config`（`outbound.rs:955`）从
  `Outbound.extra`（serde flatten 的 HashMap，`config.rs:93`）逐字段取
  字符串；未知字段**静默忽略**（对旧内核写新字段不会报错，见 §6 的坑）。
  `detour` 在此硬拒绝。
- **启动校验**：`validate_tsubasa_outbounds`（`outbound.rs:1101`）在
  `check` 和 `run` 时都跑（`main.rs:109`），坏节点启动即失败。
- **预热**：`main.rs:224-234` 对每个 tsubasa outbound spawn
  `prewarm_tsubasa`（`outbound.rs:753`），8 lane 并行建 Client 并各持
  一个 UDP session 600s。
- **feature 隔离**：`crates/aero-core/Cargo.toml` 中 `tsubasa` 是默认
  feature，`--no-default-features` 可排除整个 crate（PolyForm
  Noncommercial 隔离）；无 feature 时 dial/校验给出明确报错。
  `aero-core version` 的 features 串含 `tsubasa-udp-obfs-fec`
  （`main.rs:56`）——stream 落地后应在此追加标记，供 Windows 工具探测。

### 1.3 session task 内部结构（`client.rs:750` 起）

单 task、单线程状态机，所有连接共享一个 session：

- `Client` 句柄只持 `mpsc::UnboundedSender<Cmd>` + stats；
  `Cmd` 枚举（`client.rs:229`）：`Dial{dst: SocketAddrV4, reply}` /
  `UdpOpen` / `UdpSend` / `UdpDrop` / `Data{id, bytes}` /
  `CloseWrite{id}` / `Drop{id}`。应用侧与 task 之间全靠这条通道 +
  每连接一条 `mpsc::channel::<Vec<u8>>(64)` 回程通道。
- `Task::run`（`client.rs:838`）：`tokio::select!` 三路——Cmd、
  UDP 收包（首包后批量 drain 最多 512 个、每 8 个 service 一次栈保
  ACK 时钟）、定时器 sleep；每轮末尾 `timers()` + `service_stack()`。
- `Task` 持有：`session: Option<Session>`、`handshake: Option<Handshake>`、
  `queued_packets`（握手未完成时排队的 IP 包，上限 256）、
  smoltcp `iface/device/sockets`、`conns: HashMap<u64, Conn>`、
  `udp_sessions`。`Conn`（`client.rs:610`）把 smoltcp `SocketHandle`
  与应用通道、inbox、flow、reply、dst 绑在一起。
- `Session`（`client.rs:684`）：socket、session_id、双向密钥、发送
  counter、DATA seq、replay 窗口、FEC 编/解码器、对端声明
  （repairs/sizes/reports_wanted）、FRAG 重组、DATA 乱序重排缓冲、
  declarations 待确认表、pending_fields、report/came 统计等。
  **没有保存协商后的 capability**（见 §2）。

### 1.4 发送路径（datagram）

```
ConnStream::poll_write ─Cmd::Data→ Conn.inbox
  → service_conns: smoltcp socket.send_slice        (client.rs:2103)
  → iface.poll → VirtDevice.tx (IP 包队列)           (client.rs:2069)
  → send_ip_packet: 分配 seq, DATA 或 FRAG 切分,
    避开对端 lost-size 区间（填充/缩短）              (client.rs:1984)
  → send_app_frame: 对端声明要 repairs 时包进 FEC
    generation（FECDATA + 满 16 源或 100ms flush 出
    FECREPAIR），否则裸发                             (client.rs:1948)
  → send_frame: 附 pending_fields（seen/report），
    encode_packet_plaintext，seal_data_packet
    (counter++), obfs_wrap                            (client.rs:1878)
  → WireSocket::send_to (UDP, 4MiB socket buffer)    (client.rs:637)
```

UDP 出站走同一后半段：`Cmd::UdpSend` → `build_udp_packet` 手工拼
IPv4/UDP 包 → 直接塞 `device.tx`（`client.rs:1028`），与 TCP 的 IP 包
混在同一队列、同一 seq 空间。

关键分层：`send_frame` 是**所有帧的唯一出口**（keepalive、probe、
NACK 应答、declaration、DATA/FRAG 都过它），统一处理 fields 附带、
AEAD 封包、counter、obfs。`send_app_frame` 在其上多一层 FEC 包装，
目前只服务 DATA/FRAG。stream 帧应复用这两层（是否进 FEC 见 §4.2）。

### 1.5 接收路径（datagram）

```
WireSocket::recv_from → handle_datagram               (client.rs:1315)
  ├─ 无 session: parse_handshake_response → 建 Session,
  │   先发 declarations，再 flush queued_packets
  └─ 有 session: handle_data_datagram                 (client.rs:1439)
       unwrap_candidates(obfs) → open_data_packet(key_s2c)
       → session_id 校验 → counter 高 8 位须为 0（phase/path）
       → decode_packet_plaintext → replay 窗口 → came 位图
       → handle_fields（seen/reports_wanted/repairs/sizes）
       → ask_report 时排 report field
       → handle_frame 分发                            (client.rs:1598)
            Data/Frag → deliver_ip_packet
            FecData/FecRepair → fec 解码 → handle_inner_frame
            Nack → fec_enc.answer_nack 回 fresh-seed repairs
            ProbeReq → send_probe; Keepalive(body=2) → 弃 session
            None/Unknown → 忽略
       → pending_fields 非空则补发 NONE 帧带出
deliver_ip_packet                                     (client.rs:1735)
  seq 去重 → UDP 回包按内层目的端口分发给 UdpSession（立即交付，
  原 seq 留 marker 占位）→ 其余进 reorder_buf 按 seq 有序交付
  → device.rx → iface.poll → service_conns recv_slice
  → to_app 通道 → ConnStream::poll_read
```

两个对 stream 接入有直接影响的现状：

1. `handle_inner_frame`（`client.rs:1728`）**只处理 FEC 恢复出的
   DATA/FRAG，其余帧直接丢弃**。stream 帧若进 FEC generation，
   恢复路径必须同步加臂，否则丢包恢复出的 stream 帧被吞。
2. `deliver_ip_packet` 的 seq 去重+重排是 IP 路径专属语义
   （DATA seq 全局有序）。stream 层若有自己的序号/确认，
   **不能复用这条交付路径**，要在 `handle_frame` 层就分叉。

### 1.6 wire / fec / crypto 边界

- `wire.rs`：握手（§3）、数据包封/开（§4，counter 高位 phase/path
  本客户端恒 0）、帧编解码（§5）、field 编解码与 declaration/report/
  seen 构造。帧类型表 `frame_type`（`wire.rs:300`）**已有
  `STREAM = 0x0F`**；`frame_exact_len` 对 STREAM 已按
  `7 + u16 长度` 算了精确长度（`wire.rs:425`，与 DATA 同形）；
  但 `Frame` 枚举**没有 Stream 变体**，`decode_frame` 对 0x0F
  落入 `Unknown{kind}`，`handle_frame` 忽略之。也没有
  `encode_stream_frame`。
- `fec.rs`：与帧内容无关的 generation 编解码。编码器
  `push(frame, repairs_wanted) -> (generation, index, repairs)` /
  `flush` / `answer_nack`，`GENERATION_K=16`；解码器
  `add_source/add_repair -> Vec<恢复帧>` / `nack_entries`。
  内层帧是不透明字节，stream 帧可直接复用，无需改 fec.rs。
- `crypto.rs`：psk 派生（Argon2id）、HKDF、AES-256-GCM、obfs
  （AES-CTR + TLS 记录头前缀）。stream 层预期复用 session 密钥与
  数据包封包，**不需要新密码学**；唯一相关点是握手密钥派生与
  capability 交集的关系（§2）。

## 2. capability 宣告位置

现状三处，缺一环：

1. **宣告**：`wire::build_handshake_init`（`wire.rs:69`）写死两个
   field：kind=1 版本 `[2,2]`，kind=2 capability **8 字节全零**。
   函数签名只有 `(psk, timestamp)`，没有 capability 参数——
   每次重试握手都重建 init（`send_handshake_init`，`client.rs:1276`），
   所以参数要从 `Task`/`Validated` 一路传进来。
   注释记录了血泪教训（`wire.rs:82-88`）：v0.12.2 试过宣告 bit 21
   （report `came`），真实线路超时——宣告与否会改变对端发包尺寸
   行为（不宣告时对端把包缩到 1220 字节）。**推论：bit 3 的宣告
   也可能改变对端行为（发 STREAM 帧、甚至不再走 TUN 网关），
   必须 opt-in、默认不宣告，且宣告前实现必须完整。**
   （注：`lib.rs:9` 注释写 "capability bit 21 only" 与代码现状
   不符，属过期注释，接入时顺手修正。）
2. **解析**：`parse_handshake_response`（`wire.rs:137`）已解析对端
   kind=2 field 为小端 u64 `capabilities` 并随 `Accepted` 返回；
   注释明说"在用 capability 是交集"（`wire.rs:180`），且因我方
   宣告全零，PQ 密钥链永不触发。只加 bit 3 不触碰 PQ 位，
   密钥派生应不变，但接入前需对照规格确认。
3. **缺失的一环**：`handle_datagram` 拿到 `capabilities` 后
   **只打一行日志就丢弃**（`client.rs:1326-1335`），`Session`
   结构体没有对应字段。接入时需新增
   `Session.negotiated_capabilities: u64`（= 我方宣告 ∩ 对端宣告），
   并在日志里同时打印宣告值/对端值/交集，方便真机对账。
   mock 网关测试已在响应里宣告 bits 0/3/15/17
   （`client.rs:2510`，注释 "streams+PQ+short headers"），
   可直接用来验证"对端宣告了但我方没宣告 → 不得使用"的交集语义。

宣告值应由配置决定（§5）：`off` → 0（现状）；`auto`/`require` →
`1 << 3`。不要顺带宣告其他位（尤其 bit 21，见上）。

## 3. IP 包路径如何保留回退

原则：**IP 路径代码不动，stream 是并行新增的连接后端**；
选择发生在两个粒度：

- **session 粒度（握手时）**：协商交集含 bit 3 才允许 stream；
  不含（对端不支持或我方 `off`）→ 该 session 全部连接走 IP，
  与现在完全一致。declarations（addresses/sizes/repairs，
  `initial_declarations`，`client.rs:1411`）照常发送——即使 stream
  可用，UDP 与回退 TCP 仍依赖内层地址声明，服务端按内层地址路由
  回包。`ip` 字段在 `auto`/`off` 下保持必填；仅 `require` 且规格
  确认 stream 不需要内层地址后，才考虑放宽（且放宽是校验层的事，
  不影响已建 session）。
- **连接粒度（dial 时）**：`auto` 模式下 stream 建连失败
  （对端拒绝、超时、协议错误）且**尚未发送任何应用数据**时，
  同一次 dial 回退到 IP 路径重拨；已建立后断开不回退（数据已
  可能送达，重拨会重复）。回退次数上限 1 次，并打日志标明原因，
  避免静默掩盖 stream 实现 bug——真机调试期尤其重要。
  `require` 模式下不回退、直接报错，与现有 validate
  "不静默降级"哲学一致（`client.rs:64`）。
- **UDP 不变**：stream 层规格未知前，UDP 继续走 IP 包
  （`UdpSession` 全链路不动）。若规格含 UDP-over-stream，
  另行评估，不与 TCP stream 捆绑上线。
- **pool/lane 不变**：8 lane 各自握手、各自协商；某 lane 协商
  失败只影响该 lane 的新连接走 IP，不需要池级状态同步。
  prewarm 持有的 UDP session 顺带把握手与协商提前完成，
  首个 TCP dial 不必等握手——此行为 stream 模式下继续成立。
  （注意现状细节：`UdpOpen` 本身不触发握手，`timers` 的触发条件是
  queued_packets/device.tx/pending dial，`client.rs:1157`；
  stream 的 pending open 必须加入该条件，否则纯 stream 首拨
  可能等不到握手启动。）
- **session 失效重建**：现有逻辑（50s 静默弃 session、keepalive
  body=2 弃 session、握手 15s 截止）对两种后端一视同仁；
  重握手时按同一配置重新宣告、重新协商。已建立的 stream 连接在
  session 死亡时的处置（报错关闭 vs 迁移）取决于规格，
  默认按 IP 连接同等对待：连接报错，由上层重拨。

## 4. stream 路径应插入的抽象层

### 4.1 分层位置

```
aero-core: dial_tsubasa ──boxed()── BoxStream        ← 不动
                │ Client::dial(host, port)
aero-tsubasa: ConnStream (AsyncRead/Write, 背压)     ← 不动（应用面）
                │ Cmd 通道
              Task 状态机
                ├─ Conn 后端分叉 ★ 新增抽象层在此
                │    ├─ IpConn: smoltcp socket（现状 Conn）
                │    └─ StreamConn: stream 状态机（新增）
                ├─ handle_frame 分叉: Data/Frag → IP 交付（现状）
                │                     Stream   → stream 交付（新增）
                └─ send_app_frame / send_frame（复用）
wire.rs: Frame::Stream 变体 + encode/decode          ← 新增
fec.rs / crypto.rs                                   ← 不动
```

理由：`ConnStream` 的应用面语义（字节流、背压、半关、Drop abort）
与后端无关；`Cmd` 通道已是唯一入口。把分叉放在 `Task` 内部，
aero-core 与应用侧零感知，回退也只需在 task 内换后端重拨。

### 4.2 具体改造点（按文件）

**`wire.rs`**
- `Frame` 新增 `Stream { .. }` 变体，字段按规格（stream id、
  序号/确认、标志位、payload 等，待规格确认，见 §7）；
  `decode_frame` 加 0x0F 臂；新增 `encode_stream_frame`。
  `frame_exact_len` 现有 `7 + u16` 假设须与规格核对后保留或修正——
  它决定 FEC symbol 边界与 padding 切分，错了会连带污染 FEC 恢复。
- `build_handshake_init` 增加 `capabilities: u64` 参数，
  kind=2 field 写小端 8 字节；更新其单元测试
  （`wire.rs:720` 附近现断言全零）。

**`client.rs`**
- `NodeConfig`/`Validated` 增加 stream 模式字段（§5），
  `validate` 校验取值。
- `Task` 保存宣告值，`start_handshake`/`send_handshake_init`
  传给 `build_handshake_init`；`Session` 新增
  `negotiated_capabilities` 与 stream 连接表
  （stream id → conn id、下一个 stream id、待确认 open 等，
  具体形态待规格）。
- `Conn` 拆后端：共享字段（to_app/inbox/flow/reply/dst/
  close_write/dropped/deadline）留在 `Conn`，后端专属状态进
  `enum ConnBackend { Ip { handle: SocketHandle }, Stream { .. } }`。
  不用 trait object——`Task` 单所有者状态机里枚举分发更简单，
  且 `service_conns`/`service_stack`/`timers` 都要按后端分支：
  IP 后端走 smoltcp poll，stream 后端走自己的收发窗口推进。
- `handle_cmd(Cmd::Dial)`：按 §3 决策选后端建 `Conn`；
  `reply` 的兑现时机对齐现状语义——IP 后端在 smoltcp 进入
  Established 时回 `Ok(ConnStream)`（`client.rs:2115`），
  stream 后端应在对端确认 open 后回，拒绝/超时回 `Err`
  （`auto` 时先内部回退 IP 再决定是否回 Err）。
- `handle_frame` 加 `Frame::Stream` 臂 → stream 交付
  （查 stream id、序号/重排、写入对应 conn 的 to_app 通道，
  背压策略对齐 `service_conns` 的 pending_out 模式）；
  `handle_inner_frame` 同步加臂（FEC 恢复路径，§1.5）。
- 发送：stream 帧经 `send_app_frame`（进 FEC）还是 `send_frame`
  （裸发）取决于规格的可靠性设计：若 stream 层自带重传/确认，
  FEC 是冗余但可能仍有收益（高丢包线路上 FEC 先于重传恢复）；
  若 stream 层依赖下层可靠交付，则必须进 FEC 且 NACK 机制
  一并覆盖。**此决策等规格，不预设。** 无论哪种，
  `send_frame` 的 fields 附带/counter/obfs 全部复用。
- `timers`：pending stream open 加入握手触发条件（§3）；
  stream 自己的重传/保活/超时定时并入现有 timers 节奏
  （loop_timeout 现有 20ms/250ms 两档，stream 若需更细粒度
  需评估对路由器 CPU 的影响）。

**`lib.rs`**：更新模块文档（stream 已实现/模式说明），修正
bit 21 过期注释；公共 API 不新增类型（模式枚举可只以字符串
进 `NodeConfig`，与 transport/obfs 现有风格一致）。

**aero-core**：仅 `tsubasa_node_config` 透传新字段 +
`version` features 串追加标记；`dial_tsubasa` 传参调整见 §4.3。

### 4.3 域名与地址族

现状 TCP 目标在 aero-core 侧已被解析成 IPv4（§1.2），crate 内
`dial` 再解析一次并拒绝 IPv6/FakeIP。stream 层若支持域名目标
（`client.rs:472` 注释暗示 stream 层有服务端解析）与 IPv6，
接入时应把**原始 host 与已解析 IPv4 一并**传给 crate：
`Cmd::Dial` 携带 `host: String` + `dst: Option<SocketAddrV4>`；
stream 后端用 host，IP 后端（及回退）用 dst。这样内核 DNS
避 FakeIP 的既有逻辑保留，stream 又能拿到域名。
`Client::dial` 公共签名可保持 `(host, port)`，内部解析改为
"能解析出 IPv4 就备好、解析不出也不立刻失败（stream 可能可用）"，
仅当最终走 IP 且无 IPv4 时才报现有错误。

## 5. 配置开关设计

节点级字段，放在 tsubasa outbound 内（与 transport/obfs 同级），
不做全局开关——不同节点服务端版本可能不同，且 pool 按 tag 隔离。

```json
{
  "type": "tsubasa",
  "tag": "HK2",
  "server": "...", "server_port": 15300,
  "password": "...", "obfs": "tls", "ip": "10.9.0.0/24",
  "stream": "auto"
}
```

| 取值 | 宣告 bit 3 | 协商成功 | 协商失败/建连失败 |
|---|---|---|---|
| 缺省 / `"off"` | 否 | — | 全部 IP 路径（现状） |
| `"auto"` | 是 | TCP 走 stream | 回退 IP 路径（§3），日志标明 |
| `"require"` | 是 | TCP 走 stream | dial 报错，不回退 |

- 字段名建议 `stream`（字符串三档，与 `transport`/`obfs` 的
  字符串枚举风格一致）；若上游 sing-box tsubasa 节点已有同名字段
  语义，接入前先核对，避免与 AeroWrt 生成配置冲突。
  非法取值在 `validate` 硬报错（沿用现有哲学）。
- 透传链：`Outbound.extra["stream"]` →
  `tsubasa_node_config`（`outbound.rs:955`）→
  `NodeConfig.stream: String` → `validate` → `Validated` 枚举 →
  `Task` 宣告值。`check` 阶段即可发现非法取值。
- 调试覆盖（可选）：环境变量 `AERO_TSUBASA_STREAM=auto|off`
  覆盖配置，便于真机 A/B 时不改配置文件（先例：
  `AERO_HY2_DEBUG`，`protocol_hy2.rs:60`）。仅作调试，
  正式启用走配置；覆盖生效时打日志。
- 热重载：aero-core 已有配置 mtime 热重载（`main.rs:129`，
  整代重建、旧连接关闭），改开关写回配置文件即可生效，
  无需新增机制。

## 6. Windows 工具如何启用

Windows 工具（`~/workspace/aero-proxy-windows`）是外层壳：
内嵌 aero-core.exe（`build.rs` 打包、`win.rs:141` include_bytes，
运行时按哈希释放；程序目录/数据目录有 `aero-core.exe` 时优先用
外部的，`win.rs:1375`），生成 sing-box 风格 config.json，
启动前跑 `aero-core check -c`（`win.rs:842`），再 `run -c`
（`win.rs:900`）。启用 stream 需要三步，缺一不可：

1. **换内核**：把含 stream 实现的 aero-core.exe 重新内嵌打包，
   或测试期直接把新 exe 放到程序目录（外部优先逻辑现成）。
   工具启动/导入时可跑 `aero-core version` 检查 features 串含
   stream 标记（§1.2 建议新增），不含则不写开关字段并提示
   内核过旧——因为旧内核对未知 extra 字段静默忽略（§1.2），
   写了 `stream` 也只会悄悄走 IP 路径，用户会以为已启用。
2. **写配置**：两条入口任选或并存——
   - 链接导入：`links.rs:468` 的 tsubasa 分支已透传
     obfs/sni/ip/transport 查询参数，同法加
     `?stream=auto` → outbound `"stream": "auto"`；
   - 界面开关：仿 `cn_direct`/`media_proxy` 的
     `RoutingSettings` + `apply_routing` 模式（`logic.rs:264/314`），
     加一个"tsubasa stream（实验）"复选框，apply 时给所有
     tsubasa outbound 注入/移除 `stream` 字段。默认关。
3. **验证**：导入/切换后工具已有的 check 流程会先校验；
   运行日志里看 session 建立行（宣告/对端/交集 capability，
   §2 建议的日志）与每连接后端标记，确认真走了 stream 而非
   回退；回退日志出现即说明对端未协商成功或建连失败。

路由器侧（AeroWrt）同理：生成配置时给 tsubasa outbound 写
`stream` 字段即可，内核热重载生效；默认不写 = 现行为。

## 7. 前置条件与未决问题（动手前必须确认）

1. **stream 层规格来源**：PROTOCOL.md 未规格化（`lib.rs:17`）。
   线格式（帧头布局、stream id 分配、open/close/reset 语义、
   序号/确认/窗口、域名与 IPv6 目标编码、UDP 是否覆盖、
   与 FEC 的关系）必须有据可依——上游实现行为或补充规格，
   不能照 `frame_exact_len` 现有 `7 + u16` 假设反推。
   本 crate 的既有纪律是"依据规格独立实现"（`crypto.rs:1`），
   stream 层应延续；许可隔离（PolyForm Noncommercial）不变。
2. **capability bit 位号**：lib.rs 注释称 bit 3 为 stream，
   mock 测试宣告 bits 0/3/15/17 对应 streams+PQ+short headers
   但未逐位标注。宣告前逐位核对，且只宣告 bit 3 一位。
3. **宣告 bit 3 对对端行为的影响**：是否仍接受 DATA 帧 IP 包
   （回退与 UDP 的前提）、发包尺寸是否变化（bit 21 前车之鉴）、
   declarations 是否仍需 addresses。`auto` 模式的安全性全系于此，
   需真机节点验证后再考虑把 `auto` 设为任何默认。
4. **可靠性模型**：stream 层自带重传还是依赖 FEC/下层，
   决定 §4.2 的发送层选择与 timers 设计。
5. **与 8 lane pool 的关系**：stream 多路复用后单 session 吞吐
   上限是否仍需 8 lane 分摊（现状 lane 是为绕单 session pacing
   上限，`outbound.rs:46`）。先保持 8 lane 不变，真机测速后再议，
   不要与 stream 接入同批改动。
