# TUIC v5 客户端出站实现方案（aero-core-rust）

> 说明：本文对 TUIC v5 的帧格式与认证细节保持保守描述。凡标注 **⚠️ 待核对** 的字段/字节序/构造方式，必须在开工前对照 [EAimTY/tuic 的 v5 protocol 规格](https://github.com/EAimTY/tuic/blob/dev/tuic-protocol.md) 与 sing-box `transport/tuic` 源码逐一确认，禁止凭记忆实现。

---

## 1. TUIC v5 协议要点

### 1.1 传输与 TLS

- 基于 **QUIC over UDP**，强制 **TLS 1.3**；ALPN 通常为 `["h3"]`（伪装为 HTTP/3，需核对 sing-box 默认值）。
- 复用一个 QUIC 连接承载多路 TCP 双向流与 UDP 关联（assoc）。
- 命令与数据分离：数据走双向/单向流，控制信息以 **Command** 形式发送（是否统一走单向控制流 **⚠️ 待核对**）。
- 地址编码复用 **SOCKS5 地址格式**：`ATYP(1B) + Addr + Port(2B BE)`，ATYP 支持 `0x01` IPv4、`0x03` 域名（1B 长度前缀）、`0x04` IPv6。

### 1.2 认证（TLS keying material exporter）

TUIC v5 相比 v4 的核心变化是**用 TLS 会话派生的 exporter 做认证**，避免密码在线上明文/可重放传输：

1. 客户端完成 TLS 1.3 握手。
2. 双方调用 TLS exporter 导出共享密钥：
   - label：`"EXPORTER-TUIC"` **⚠️ 待核对大小写/拼写**
   - context：空 或 UUID 字节 **⚠️ 待核对**
   - 长度：32 字节
3. 客户端在 **Authenticate 命令** 中发送 `uuid`（明文）与该密钥派生的 `token`：
   - 常见构造：`token = HMAC-SHA256(key = keying_material, data = password)` **⚠️ 待核对**（是否先对 password 做 SHA-224/SHA-256、是否 `data=password_hash`、是否有方向位）。
4. 服务端根据 `uuid` 查到 `password`，导出相同 keying material，重算 token 并比较；失败则关闭连接。
5. quinn 0.11 侧对应 API 大致为 `Connection::export_keying_material(&mut out, label, context)` **⚠️ 待核对 quinn 0.11 实际签名**。

> **安全要点**：exporter 依赖**当前** TLS 会话的握手密钥，因此认证天然绑定到该 QUIC 连接，不能跨连接复用 token。

### 1.3 命令帧格式

所有命令共用一个**类型字节**，随后是类型相关的变长字段。QUIC 内部长度/整数使用 **QUIC varint**（RFC 9000）。

| 命令 | 建议类型码（**⚠️ 待核对**） | 载荷 |
|---|---|---|
| Authenticate | `0x00` | `uuid[16]` + `token[32]` |
| Connect | `0x01` | `stream_id(varint)` + `addr(socks5)` **⚠️ 是否含 stream_id 待核对** |
| Packet | `0x02` | `assoc_id(varint)` + `addr(socks5)` + `len(varint)` + `payload` **⚠️ 是否由 datagram 承载待核对** |
| Dissociate | `0x03` | `assoc_id(varint)` |
| Heartbeat | `0x04` | 无 |

待核对清单（务必不要凭此文档直接写 encoder）：
- 帧首是否有**协议版本字节**（如 `0x05`）。
- 类型码具体取值。
- `Connect` 是否在**独立单向流**上发送并引用 `stream_id`，还是直接在数据双向流首帧内联发送。
- `Packet` 在 native 模式下是否走 QUIC datagram（RFC 9221），在 quic 模式下是否走 stream + 长度前缀。
- 字段是大端还是 varint、域名长度是 1B 还是 varint。

### 1.4 UDP 两种模式

- **native**：使用 **QUIC datagram（RFC 9221）** 承载 UDP。需在 TLS/传输层协商 `max_datagram_frame_size`，quinn 侧要显式开启 datagram 缓冲。单包大小受路径 MTU 与对端 `max_udp_payload_size` 限制，超限需丢弃或回退。**⚠️ 需核对 sing-box native 模式是否严格等同 RFC 9221。**
- **quic**：把每个 UDP 数据包封装为 **Packet 命令** 写入单向流（长度前缀），兼容不支持 datagram 的服务端。开销更大，但可穿越更多中间设备。
- 每个 UDP "会话" 由客户端生成的 `assoc_id` 标识；`Dissociate` 主动释放；超时/空闲需客户端侧兜底清理。

### 1.5 拥塞控制三档

映射到 quinn 0.11 `quinn_proto::congestion`：

| sing-box 值 | quinn
### 1.5 拥塞控制三档映射

sign-box 侧只暴露三档字符串，映射到 `quinn_proto::congestion`。三档均为纯客户端本地的发送侧算法选择，不参与线上协商。

| sing-box 值 | quinn 0.11 类型 | aero-core 枚举 | 备注 |
|---|---|---|---|
| `"cubic"` | `congestion::CubicConfig` | `Cubic` | 默认档位（**⚠️ 核对 sing-box 当前默认是否仍为 cubic**） |
| `"new_reno"` | `congestion::NewRenoConfig` | `NewReno` | 老式实现，仅作兼容 |
| `"bbr"` | `congestion::BbrConfig` | `Bbr` | **⚠️ 核对 quinn 0.11 是否默认编译 BBR、是否需要 feature** |

实现约定：

1. 未知字符串在配置解析阶段直接报错并列出合法值，不静默回退，避免“以为开了 BBR 实际是 cubic”的排障黑洞。
2. `TransportConfig::congestion_controller_factory(Arc<dyn CongestionControllerFactory>)`，**⚠️ 核对 0.11 实际方法名与 `CubicConfig` 是否直接实现该工厂 trait**。
3. BBR 在高丢包链路上表现依赖 `initial_rtt` 与 pacing，若启用应同时设置 `initial_rtt`，否则前几秒退化为慢启动估算。
4. 三档与 UDP 模式、0-RTT 均无耦合，可独立测试：同一账号同一服务器分别用三档跑 `iperf3`/大文件，对比 `qlog` 里的 cwnd 曲线，确认配置真的生效。

```rust
fn build_transport(cfg: &TuicConfig) -> Result<quinn::TransportConfig, ConfigError> {
    let mut t = quinn::TransportConfig::default();

    // 拥塞控制
    let cc: Arc<dyn CongestionControllerFactory> = match cfg.congestion_control {
        Congestion::Cubic   => Arc::new(quinn_proto::congestion::CubicConfig::default()),
        Congestion::NewReno => Arc::new(quinn_proto::congestion::NewRenoConfig::default()),
        Congestion::Bbr     => Arc::new(quinn_proto::congestion::BbrConfig::default()),
    };
    t.congestion_controller_factory(cc); // ⚠️ 校验签名

    // 生命周期与保活：keep_alive 必须显著小于 idle_timeout
    t.max_idle_timeout(Some(Duration::from_millis(cfg.idle_timeout_ms).try_into()?));
    t.keep_alive_interval(Some(cfg.keep_alive_interval));

    // 流与窗口：按吞吐目标给足，别用默认值跑大文件
    t.max_concurrent_bidi_streams(cfg.max_bidi_streams.into());
    t.stream_receive_window(VarInt::from_u32(cfg.stream_window));
    t.receive_window(VarInt::from_u32(cfg.conn_window));
    t.send_window(cfg.conn_send_window);

    // 仅在 native 模式下开启 datagram 缓冲；None 表示禁用 RFC 9221
    if cfg.udp_relay_mode == UdpRelayMode::Native {
        t.datagram_receive_buffer_size(Some(cfg.datagram_buffer));
        t.datagram_send_buffer_size(cfg.datagram_buffer);
    }
    t.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));
    Ok(t)
}
```

UDP 模式与 datagram 缓冲的细节：native 模式下必须同时设置 `datagram_receive_buffer_size` 和 `datagram_send_buffer_size`，只设其中一侧，会导致 `send_datagram` 返回 `TooLarge`/`UnsupportedByPeer` 之类的错误，排查时很容易误判为服务端不支持。quic 模式不需要 datagram，**不要**开启，否则会与 TLS 层的 `max_datagram_frame_size` 协商结果互相干扰。单包上限取 `min(路径 MTU, 对端 max_udp_payload_size, 本地配置)`，超限包按策略丢弃并计数，不拆分——TUIC 不做 UDP 分片。

### 1.6 zero-RTT

结论先行：**TUIC v5 客户端不应启用 QUIC 0-RTT 发送认证帧，建议实现为“接受配置、强制关闭、打印一次 warn”。**

理由：

- 认证 token 由 TLS exporter 派生，而 exporter 只在握手完成后（1-RTT 密钥）才可用。0-RTT 早数据阶段既拿不到该密钥，服务端也无法在未完成握手时校验 token，**⚠️ 核对 v5 规格是否明确允许 0-RTT 携带 Authenticate**。
- 即使规格允许，0-RTT 数据可被重放，而 Authenticate 是连接级一次性动作，重放语义与“绑定当前会话”冲突（见 1.2 安全要点）。
- 会话恢复（ticket）本身有价值（省一次完整握手、复用传输参数），但它与“发送早数据”是两件事。可保留 ticket 存储以加速后续握手，但仍走 1-RTT 认证。

因此实现上：

```rust
// 不使用 Connecting::into_0rtt()，也不读取 ZeroRttAccepted。
// zero_rtt=true 时仅记录告警，行为与 false 完全一致。
let connecting = endpoint.connect(addr, &server_name)?;
let conn: quinn::Connection = tokio::time::timeout(connect_timeout, connecting).await??;
```

**⚠️ 核对**：某些服务端配置下开启 0-RTT 会导 ClientHello 中的 early_data 扩展被对端拒绝并回退，设置 `max_early_data_size` 不影响这里；如果未来要支持，必须同时处理“早数据被拒 → 重发”路径，成本高于收益。测试矩阵中保留“zero_rtt=true 与服务端 0-RTT 开启”的组合，期望是行为与关闭时一致且不报错。

---

## 2. 模块划分与结构体签名

以下签名是骨架，字段名以 aero-core 现有 `Outbound`/`Dialer` 抽象为准，`⚠️` 处仍需对齐。

```text
src/outbound/tuic/
├── mod.rs          # TuicOutbound：配置→Quic 连接→能力入口
├── config.rs       # TuicConfig、枚举、字段校验
├── tls.rs          # rustls ClientConfig：TLS1.3、ALPN、SNI、cert
├── auth.rs         # exporter 派生 + Authenticate 帧
├── codec.rs        # Command 编解码（varint / socks5 addr）
├── conn.rs         # TuicConnection：复用连接、锁、重连、heartbeat 任务
├── tcp.rs          # 双向流：open_bi → Connect 命令 → 转发
├── udp.rs          # UdpAssoc、native(datagram) / quic(stream) 两条发送路径
└── tests/
    ├── codec_golden.rs   # 与抓包字节逐位比对
    └── interop.rs        # 标记 #[ignore]，跑真 server
```

```rust
// config.rs
pub struct TuicConfig {
    pub server: String,             // 域名或 IP
    pub server_port: u16,
    pub uuid: Uuid,
    pub password: String,           // 仅内存保留，Debug 脱敏
    pub congestion_control: Congestion,
    pub udp_relay_mode: UdpRelayMode, // Native | Quic
    pub zero_rtt: bool,             // 兼容字段，强制不生效
    pub heartbeat: Option<Duration>,
    pub connect_timeout: Duration,
    pub auth_timeout: Duration,     // 等 Authenticate 回执/被接受的上限
    pub idle_timeout: Duration,
    pub keep_alive_interval: Duration,
    pub stream_window: u32,
    pub conn_window: u32,
    pub conn_send_window: u64,
    pub max_bidi_streams: u64,
    pub tls: TuicTlsConfig,         // server_name, insecure, alpn, disable_sni, cert
}

// mod.rs
pub struct TuicOutbound {
    cfg: Arc<TuicConfig>,
    endpoint: quinn::Endpoint,
    dialer: Arc<dyn Dialer>,                 // 底层 UDP socket / 可选 detour
    tls: Arc<rustls::ClientConfig>,
    lan: Arc<LanCheck>,                      // 目标地址是否需要 resolve / 是否拒绝
    state: tokio::sync::Mutex<Option<Arc<TuicConnection>>>,
    cancel: CancellationToken,
}

#[async_trait]
impl Outbound for TuicOutbound {
    async fn connect_tcp(&self, req: &ConnectRequest) -> Result<Box<dyn ProxyStream>, ProxyError>;
    async fn associates_udp(&self, req: &UdpRequest) -> Result<Arc<dyn UdpChannel>, ProxyError>;
    async fn close(&self) -> Result<(), ProxyError>;
}
```

```rust
// conn.rs
pub(crate) struct TuicConnection {
    inner: quinn::Connection,
    cfg: Arc<TuicConfig>,
    next_assoc: AtomicU32,                    // 从 1 起，回绕跳过 0
    udp: DashMap<u32, Arc<UdpAssoc>>,
    tasks: JoinSet<()>,                       // heartbeat / datagram / cleanup
}

impl TuicConnection {
    pub async fn establish(cfg: Arc<TuicConfig>, endpoint: &quinn::Endpoint,
                           dialer: &dyn Dialer) -> Result<Arc<Self>, TuicError>;
    pub async fn open_tcp(&self, addr: SocksAddr) -> Result<ProxyStream, TuicError>;
    pub fn assoc(&self) -> Result<Arc<UdpAssoc>, TuicError>;
    pub async fn dissociate(&self, id: u32);
    fn is_alive(&self) -> bool;               // close_reason().is_none() && 认证已完成
}
```

```rust
// auth.rs
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthToken([u8; 32]);               // Debug 只显示长度

pub fn derive_keying_material(conn: &quinn::Connection) -> Result<[u8; 32], TuicError>;
pub fn derive_token(km: &[u8; 32], uuid: &Uuid, password: &str) -> AuthToken;
pub async fn authenticate(conn: &quinn::Connection, cfg: &TuicConfig)
    -> Result<(), AuthError>;
// 伪码：open_uni() → 写 [type=Authenticate][uuid][token] → finish()
//       等待服务端关闭或显式确认（⚠️ 规格待核对：是否要求回执）
```

```rust
// codec.rs
pub trait Command: Sized {
    const TY: u8;
    fn encode(&self, w: &mut bytes::BytesMut);
    fn decode(r: &mut bytes::Bytes) -> Result<Self, CodecError>;
}

pub struct Authenticate { pub uuid: [u8; 16], pub token: [u8; 32] }
pub struct Connect      { pub stream_id: VarInt, pub addr: SocksAddr } // ⚠️ 字段组成待核对
pub struct Packet       { pub assoc_id: VarInt, pub addr: SocksAddr, pub payload: Bytes }
pub struct Dissociate   { pub assoc_id: VarInt }
pub struct Heartbeat;

pub fn encode_socks_addr(w: &mut BytesMut, a: &SocksAddr); // ATYP + addr + port(BE)
pub fn decode_socks_addr(r: &mut Bytes) -> Result<SocksAddr, CodecError>;
```

```rust
// udp.rs
pub struct UdpAssoc {
    pub id: u32,
    mode: UdpRelayMode,
    tx: mpsc::Sender<OutboundDatagram>,       // (dest, payload)，带背压
    inbound: mpsc::Receiver<Bytes>,           // 入口：本地发来的 UDP
    last_active: AtomicU64,                   // 毫秒时间戳，供清理用
}

async fn run_native(conn: Arc<TuicConnection>, assoc: Arc<UdpAssoc>); // recv_datagram
async fn run_quic(conn: Arc<TuicConnection>, assoc: Arc<UdpAssoc>);   // open_uni + 长度前缀
```

要点：

- 连接复用：`TuicOutbound` 内用 `tokio::Mutex<Option<Arc<TuicConnection>>>` 做单飞，持锁期间只允许一个 `establish`，其余任务等待后复用；`is_alive()` 为假时丢弃重建，重建带指数退避。
- 任务归属：每条 TCP 流一个 task，由 `ProxyStream` 的 `Drop` 触发半关闭（`send.finish()`）→ 反向结束后 `stop_stream`。`TuicConnection` 持 `JoinSet`，连接死亡时统一 `abort`，防止任务泄漏。
- 顺序约束：必须先 `open_bi()` 拿到 `stream_id`，再发送引用该 id 的 Connect 命令；顺序反过来，服务端会收到指向未打开流的命令。
- `assoc_id` 生成用 `AtomicU32::fetch_add`，跳过 0；`Dissociate` 为尽力而为，发送失败不阻塞本地回收，超时（空闲 + 宽限）必须由客户端强制清理并关闭对应本地 socket。

---

## 3. sing-box 字段映射表

以 sing-box TUIC outbound 的 JSON 为输入，兼容层只做“读取 + 校验 + 转换”。未知字段必须报错，不忽略。**⚠️ 字段存在性与默认值需对照目标版本的 sing-box 文档/源码确认。**

| sing-box 字段 | 类型 | aero-core 字段 | 处理 / 默认 | 备注 |
|---|---|---|---|---|
| `server` | string | `server` | 必填 | 域名或 IP；不在此处预解析 |
| `server_port` | u16 | `server_port` | 必填 | 1..=65535 |
| `uuid` | string | `uuid` | 必填 | 解析失败即报错；注意大小写/连字符 |
| `password` | string | `password` | 必填 | 仅用于 token 派生，不落盘、不写日志 |
| `congestion_control` | string | `congestion_control` | 缺省 `cubic` | `cubic`/`new_reno`/`bbr`，其余报错 |
| `udp_relay_mode` | string | `udp_relay_mode` | 缺省 `native`（**⚠️ 核对**） | 无 UDP 需求也应校验值合法 |
| `zero_rtt` | bool | `zero_rtt` | 缺省 false | 强制不启用，true 时 warn |
| `heartbeat` | duration | `heartbeat` | 缺省取 `idle_timeout/3` 或规格建议值 | **⚠️ 是否存在于该版本**；需小于服务端超时 |
| `tls.enabled` | bool | `tls.enabled` | 必须为 true（TUIC 不支持明文） | 为 false 报错 |
| `tls.server_name` | string | `tls.server_name` | 缺省 `server` | IP 字面量时见 `disable_sni` |
| `tls.disable_sni` | bool | `tls.disable_sni` | 缺省 false | true 时不发送 SNI；证书校验仍按 server_name |
| `tls.insecure` | bool | `tls.insecure` | 缺省 false | 仅调试；开启时建议每次 warn |
| `tls.alpn` | []string | `tls.alpn` | 缺省 `["h3"]` | **⚠️ 核对 sing-box 默认值**；为空时按默认 |
| `tls.certificate` / `certificate_path` | string | `tls.roots` | 可选 | 追加到 webpki roots |
| `tls.utls` | object | — | 支持需引入 uTLS；首版拒绝并明确报错 | 不能用“忽略”蒙混 |
| `tls.reality` | object | — | 首版拒绝 | 与 TLS1.3+exporter 可共存但需单独验证 |
| `connect_timeout` | duration | `connect_timeout` | 缺省 5s | 覆盖 TCP/UDP 建连 + 握手 |
| `dial.detour` | string | 交给 `Dialer` 链 | 可选 | 依赖核心的出站链能力 |
| `dial.bind_interface` / `routing_mark` | string/uint | `dialer` 选项 | 可选 | 由平台层实现，客户端不关心 |
| `domain_resolver` | object | 交给 `LanCheck`/resolver | 可选 | 目标域名解析策略 |

隐式常量（不来自配置）：TLS 最低/最高版本均锁 `TLS 1.3`；QUIC 必须禁用 0-RTT 早数据；初始 `max_udp_payload_size` 保持 quinn 默认，靠 MTU 发现自适应。

---

## 4. oracle 互通测试矩阵

oracle 指**真实服务端/客户端实现**，测试目的不是“自己和自己通”，而是逐字节与行为对齐：

- O1：sing-box（同版本固定二进制，开启 TUIC server）
- O2：EAimTY/tuic 官方 `tuic-server`（v5）
- O3：sing-box 作为客户端连 O2（仅在需要对照客户端行为时）

方法论：

1. **金样（golden bytes）**：用 O1 跑最小场景，通过 `qlog` + 在 sing-box 侧打临时日志/抓包，记录每个命令帧的字节序列，固化到 `codec_golden.rs`。任何编码改动必须让金样通过——这比读文档可靠，也是核对 1.3 待核对项的直接手段。
2. **行为对齐**：同场景下分别用 sing-box 客户端与本实现连接同一 O1/O2，比较结果集合（连接成功/失败、UDP 回显、被关闭时机），不比较时序细节。
3. **失败可诊断**：每个用例失败时输出 `qlog` 路径与最后 N 字节明文帧。

| ID | 场景 | 对端 | 期望 |
|---|---|---|---|
| T01 | 域名目标 TCP 小包 | O1/O2 | 回显一致；金样匹配 |
| T02 | IPv4 字面量目标、IPv6 字面量目标 | O1/O2 | ATYP 分别 `0x01`/`0x04`，均通 |
| T03 | 目标域名长度 1/63/255 字节边界 | O1 | 长度前缀按规格编码，不溢出 |
| T04 | 空载荷写完即半关闭 | O1 | 服务端收到 FIN 语义，回包后流正常结束 |
| T05 | 单连接并发 64 条双向流 | O1 | 全部成功，无 stream_id 串扰 |
| T06 | 大流量单流（> 100MB） | O1 | 吞吐不低于 sing-box 同参数 80%，无窗口卡死 |
| T07 | UDP native：单包回显、连续 1000 包 | O1（支持 datagram） | 全通；对端不支持时给出明确错误 |
| T08 | UDP native：超过 MTU 的包 | O1 | 本地丢弃并计数，不 panic、不断连 |
| T09 | UDP quic：同 T07/T08 | O1/O2 | 全通；超长包按规格处理 |
| T10 | native ↔ quic 服务端配置不匹配 | O1 | 客户端失败可诊断，不静默挂起 |
| T11 | 错误 password / 错误 uuid / 空 password | O1 | 认证失败，在 `auth_timeout` 内返回明确错误 |
| T12 | 服务端主动断连（重启） | O1 | 在途流报错，下一次请求触发重连，旧 assoc 清理干净 |
| T13 | 空闲超过服务端超时 | O1 | 连接被回收；heartbeat 配置正确时不被误杀 |
| T14 | 三条拥塞档分别建立连接并跑 T06 | O1 | 均能完成；`qlog` 中 drizzle 类型符合预期 |
| T15 | `zero_rtt=true` | O1（开 0-RTT） | 行为等同关闭，不发送早数据 |
| T16 | ALPN 不匹配、证书校验失败、SNI 关闭 | O1 | 各自返回可区分的 TLS 错误 |
| T17 | 大量 UDP assoc（100 个并发目标）后批量 Dissociate | O1 | 服务端无残留，本地表清空 |
| T18 | 连接复用：同配置 200 个 TCP 请求 | O1 | 仅 1 条 QUIC 连接（除重启外） |
| T19 | 认证帧顺序：Connect 先于 Authenticate | O1（观察） | 确认服务端行为并记录，客户端永不产生此顺序 |
| T20 | 连续重放同一 token 到新连接 | O1 | 失败（exporter 绑定会话），验证 token 不可跨连接 |

T01–T20 中打 `#[ignore]` 的集成用例由 CI 的 `interop` job 拉起 docker 化 O1/O2；默认 `cargo test` 只跑 T03 的纯编解码与金样。

---

## 5. 问题清单

协议/编码类：

1. **把待核对项当已知项**：1.3 表中版本字节、类型码、Connect 是否带 `stream_id`、Packet 是否走 datagram、域名长度是 1 字节还是 varint、端口是否大端——在拿到金样前一律不在代码里写死常量名，集中放 `codec.rs` 顶部并附出处链接。
2. **混淆 QUIC varint 与定长字段**：`stream_id`、`assoc_id`、包长用 varint；端口是 2 字节大端；域名长度按金样确定。不要图省事全用 `u32::to_be_bytes`。
3. **认证材料顺序**：exporter label、context、token 是否先哈希 password、HMAC 的参数顺序（key/data 谁是谁）都是“一错全错且无提示”的点；单独写单元测试锁定金样，禁止在多个文件里各算一遍。
4. **password 处理**：不做 trim、不做编码归一化；日志与 `Debug` 必须脱敏（uuid 可留，password 不可）。
5. **先开流后发命令**：顺序反了服务端拿到悬空 `stream_id`。
6. **Assoc 生命周期**：`Dissociate` 丢失服务端会残留；客户端必须本地超时清理，且不能因发送失败阻塞。
7. **UDP 大包**：native 模式下 `send_datagram` 在超限/缓冲满时返回错误，必须分类处理（丢弃 vs 断连），不要 `unwrap`。
8. **quic 模式下每包开流或复用流**：取决于规格（**⚠️ 待核对**），复用则需处理流被对端关闭后的重建；开新流则要控制并发流上限与背压。

QUIC/TLS 类：

9. **ALPN**：必须与 sing-box 默认严格一致；自定 alpn 时不要悄悄追加 `h3`。
10. **TLS 1.3 锁定**：rustls 侧只允许 `TLS13`；同时 `dangerous` 配置里禁止回落。
11. **SNI 与 IP**：`server` 为 IP 字面量时 rustls 默认不发 SNI，`server_name` 用于证书校验；不要用 `disable_sni` 去掩盖校验失败。
12. **keep_alive 与 idle_timeout 关系**：`keep_alive_interval >= idle_timeout` 等价于没有保活，且在服务端超时后客户端才发现；配置校验阶段强制 `keep_alive < idle_timeout / 2`。
13. **0-RTT 早数据**：任何路径调用 `into_0rtt()` 都视为缺陷，见 1.6。
14. **datagram 只需一侧开启**：native 才设缓冲；quic 模式开启会污染协商结果。
15. **MTU 发现与 init_rtt**：BBR 下不给 `initial_rtt` 会明显拖慢起步。

异步/工程类：

16. **连接重建风暴**：认证失败不要重试；网络类失败指数退避并加抖动；单飞锁内不做超长等待。
17. **任务泄漏**：`JoinSet` 必须随连接释放清空；`ProxyStream` 被 drop 时确保 `finish()` 与 `stop_stream` 都走到，避免服务端半开堆积。
18. **背压**：UDP 入口用有界 `mpsc`，满了按策略丢弃（UDP 语义允许）而不是无限缓冲；TCP 直接依赖 QUIC 流控，不要额外加无界通道。
19. **错误映射**：认证失败、TLS 失败、目标不可达、流被重置要映射成不同的代理错误码，别统一成 “timeout”，否则上层无法决定是否重试。
20. **配置兼容**：未实现的字段（`utls`、`reality` 等）必须显式报错；`zero_rtt` 例外，接受但告警——这是唯一允许的“接受但不生效”，且必须写进文档。

---

## 6. 落地顺序（递增可验证）

1. `codec.rs` + 金样：先在 O1 上抓出 Authenticate/Connect/Packet/Dissociate 的真实字节，锁定所有待核对项；这一步不通过不写传输层。
2. `tls.rs` + `conn.rs` + `auth.rs`：打通“握手 → 认证 → 断连”，用 T11/T12/T20 验证。
3. `tcp.rs`：T01–T06、T18。
4. `udp.rs` native → quic：T07–T10、T17。
5. 拥塞档、heartbeat、配置映射与错误归类：T13–T16。

每一阶段结束都跑一次 T01 金样与一次 O2（非 sing-box 实现）验证，避免只在单一实现上“自洽”。

---

## 附录：v0.9.0 实现核对结论（对照 sing-quic tuic 源码）

上文多处 ⚠️ 猜测与真实 TUIC v5 不符，实现以 sing-quic（sing-box 的
TUIC 传输层）为准，纠正如下：

- 帧首有版本字节 `5`，命令码 Authenticate=0 / Connect=1 /
  Packet=2 / Dissociate=3 / Heartbeat=4。
- 认证 token 不是 HMAC：`token = TLS Exporter(label = uuid 原始
  16 字节, context = password 字节, 32)`，Authenticate 走单向流
  `[5,0,uuid,token]`，无回执，失败服务端关连接。
- Connect 是双向流首部 `[5,1,addr]` 后接原始 TCP，无 stream_id。
- 地址族字节非 SOCKS5：FQDN=0x00（长度字节+域名）、IPv4=0x01、
  IPv6=0x02、空=0xff（空地址后无端口）；端口 u16 大端。
- Packet 定长头：`[5,2,session_id u16 BE,packet_id u16 BE,
  fragment_total u8,fragment_id u8,data_len u16 BE,addr,data]`；
  native=QUIC datagram（超 MTU 分片，后续片空地址），
  quic=每包一条单向流；session_id 从 0 递增。
- Dissociate 单向流 `[5,3,session_id u16 BE]`；
  Heartbeat 是 datagram `[5,4]`，默认 10s。
- ALPN 默认 `h3`；congestion 默认 cubic；udp_relay_mode 默认 native。
- zero_rtt_handshake：接受配置但不发早数据（exporter 需 1-RTT、
  早数据可重放），warn 一次，行为等同 false。
