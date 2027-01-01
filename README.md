# aero-core-rust

用 Rust 独立实现的代理内核，兼容 AeroWrt 生成的 sing-box 配置子集。
参考对象是 sing-box-aero fork（含 XHTTP/tsubasa 原生）的**行为**，
不复制其 Go 代码。目标：路由器上更小的二进制与内存占用。

## 范围

只做 AeroWrt 实际生成的配置子集，不追求 sing-box 全功能兼容。

### 阶段 1（v0.1.0）

- 配置解析：inbounds（mixed/tproxy）、outbounds（direct/selector/urltest
  + 节点类型占位）、dns、route、experimental.clash_api；
  未知字段容忍，缺失必填字段报错指明位置
- mixed 入站：SOCKS5（CONNECT + UDP ASSOCIATE）+ HTTP CONNECT/普通 HTTP 代理
- direct 出站 TCP/UDP 转发
- selector 切换；urltest 结构解析（自动测速选线阶段 2）
- 路由规则最小集：domain/domain_suffix/domain_keyword/ip_cidr/port/
  network/inbound/final；rule_set 占位不匹配（.srs 加载阶段 2）
- Clash API 最小集：`GET /proxies`、`GET /proxies/{name}`、
  `PUT /proxies/{name}`、`GET /proxies/{name}/delay`（https 测速地址原样使用，
  不静默改写）、`GET /connections`（空）、`GET /version`
- 节点协议（vless/vmess/trojan/ss/hy2/tsubasa 等）只解析占位，
  拨号返回明确的 phase 2 错误

### 阶段 2（进行中，v0.3.0 批次 2）

- 已完成：TLS 客户端（rustls+ring，SNI/ALPN/insecure）+
  vless/trojan/shadowsocks(2022+经典 AEAD)/socks/http 出站 +
  ws（含 early data）/httpupgrade/grpc(gun-lite)/http 传输；
  真实节点验证 alice10g vless-ws、trojan-ws、ss2022、alice vless-ws
- 已完成：xhttp 传输三 mode（packet-up/stream-up/stream-one，auto 默认
  packet-up，Reality 节点 generator 侧解析为 stream-one）+ 双 ALPN
  h2/http1.1 + Referer x_padding；alice10g/alice CDN 节点 packet-up
  h2 与 http/1.1 均验证 204/出口 HK；stream-up/stream-one 经 CF CDN
  流式 body 被缓冲不可用（CDN 节点本就用 packet-up），直连/Reality
  场景随批次 3 验证
- vmess AEAD 手写 + Reality 已落地（阶段 2 后续批次）；
  tuic/anytls/wireguard 见阶段 3 批次 A
- TLS 双后端：普通 TLS 用 rustls+ring；uTLS 指纹/Reality 用 boring
  fork 小补丁（预置 X25519 keyshare + 改写 session_id）
- 加密原语 RustCrypto，VMess AEAD 手写，SS2022 用 shadowsocks crate
  （注意 aws-lc 后端冲突）；ws 用 tokio-tungstenite，
  grpc 手写 h2 帧前缀不用 tonic
- route.rule_set local binary .srs 读取（sing-box .srs 格式）；
  sniff + protocol 识别不覆盖目的地址
- DNS：hickory proto 只做编解码，FakeIP 自拼；hosts、optimistic 缓存
- tproxy 入站完整实现（socket2+libc，UDP IP_RECVORIGDSTADDR 手写 cmsg）；
  direct 入站
- urltest 自动测速选线、Clash API /connections 实时连接
- WireGuard endpoint 已落地（批次 A，见下）；
  Tailscale/ACME 暂缓，check 明确报错不静默

### 阶段 3

- hysteria2（阶段 3 批次 1 已落地，v0.7.0）：quinn（rustls ring）
  + 手写 H3/QPACK 认证（233 + Hysteria-UDP/CC-RX/Padding）+
  TCPRequest 流 + UDPMessage datagram（含分片/重组、session 映射）
  + Salamander obfs + 端口跳跃（socket 层换端口、CID 不变）+
  Brutal 固定速率 congestion（up_mbps 驱动、server CC-RX 封顶、
  auto 回落 BBR；0 走 BBR）+ 证书 pin（pin_sha256 证书指纹 /
  tls.certificate_public_key_sha256 SPKI 指纹，insecure 时仍强制）。
  单 outbound 缓存一条 QUIC 连接多路复用、断开重连；UDP 出站
  接口 `Outbounds::dial_udp`，socks UDP ASSOCIATE 与 tproxy UDP
  已接（tproxy 为逐包 session）。未做：gecko obfs、detour、
  ECH/uTLS 指纹。真实节点未验（本地沙箱禁 UDP，mock server
  集成测试标 ignore，`cargo test -- --ignored mock_server`）
- tsubasa（阶段 3 已落地，v0.8.0）：独立 crate
  `crates/aero-tsubasa` + feature `tsubasa`（默认开，
  `--no-default-features` 可排除），附 LICENSE/NOTICE
  （PolyForm Noncommercial 1.0.0，非商业使用）。依据 PROTOCOL.md
  独立实现 UDP + obfs=tls 子集：握手/数据包/DATA·FRAG 帧，
  TCP 经 smoltcp 用户态栈、UDP 手工 IP 包走 IP 包隧道
  （socks UDP ASSOCIATE / tproxy UDP 已接，stream 层未在
  PROTOCOL.md 规格化）；FEC 双向：接收解码 + 按对端声明的
  repairs/generation 发送 FECDATA/FECREPAIR、NACK 应答。
  faketcp/look/hello/via/also/ports 节点 check 直接报错、
  不静默降级，继续用 Go 版。细节与限制见
  `crates/aero-tsubasa/README.md`；HK2/HK 真实节点已验
  TCP/UDP DNS/出口与服务端路由一致
- tuic/anytls/wireguard（批次 A 已落地，v0.9.0）：
  - TUIC v5：quinn QUIC + Authenticate（TLS exporter）+
    Connect 流 + Packet（native datagram / quic uni stream /
    udp_over_stream 三种 UDP 模式）+ Dissociate + Heartbeat，
    cubic/bbr/new_reno、0-RTT 开关；本地 oracle 服务端验证
    TCP 204 / UDP DNS / 连接复用
  - AnyTLS v2：TLS + session 多路复用（SYN/PSH/FIN、
    settings、padding scheme、UDP over TCP magic 地址）；
    sing-box anytls inbound oracle 验证 TCP 204 / UDP DNS /
    复用
  - WireGuard endpoint（WARP 可用）：boringtun `noise::Tunn`
    + smoltcp 用户态 TCP + 手工 UDP IP 包，单 peer 单任务；
    sing-box endpoint 与 legacy outbound 两种配置形，
    多 peer 按 allowed_ips 最长前缀选路，detour/system
    明确报错。reserved 三字节发送前改写包头 byte1-3、
    入站校验 WARP 回包（非零不符丢弃、零回包兼容）后
    清零再 decapsulate；peer FIN 后数据排空即向应用交付
    EOF（Connection: close 不挂死）。本地 boringtun oracle
    + reserved relay 验证握手 / TCP 204 / UDP DNS / 复用；
    真实 WARP 节点未验
- 路由器实机替换验证，与 Go 版 sing-box-aero 做内存/CPU/速度对比

## 契约

- CLI：`run -c` / `check -c` / `version`（含 aero-features 行）
- SIGTERM 3 秒内清理退出
- Clash API 实际用到的只有 `PUT /proxies/proxy` 与
  `GET /proxies/{name}/delay`，其余为兼容保留
- cache.db 容忍旧文件：忽略重建，不报错
- 类型坑：http transport host 是数组、xhttp host 是单字符串；
  port 是 int、source_port 是数组；dns query_type int/string 混排；
  urltest interval 是 duration 字符串（如 "10m"）

## 兼容决策（默认）

- 兼容基线：同一份配置 Go/Rust 行为等价；Go 拒绝的配置 Rust 以
  可比错误拒绝。错误文案不对齐，只保证 check 失败且原因明确
- cache.db 跨核：忽略旧文件重建，不读 Go 版 bbolt
- FakeIP：只要求分配在配置段内，不要求与 Go 版逐值一致
  （1.14 起 FakeIP 是 DNS server 类型；independent_cache 已废弃；
  DNS 规则含 evaluate + match_response，阶段 2 对齐）
- 热重载：换配置靠重启进程，不做 SIGHUP 热重载
- 最高风险项：Reality/uTLS/Vision、hy2 Brutal、grpc gun-lite、
  VMess 线格式——阶段 2/3 逐项真节点验证

## 用法

```sh
aero-core check -c config.json
aero-core run   -c config.json
aero-core version
```

示例配置见 `examples/config.json`。

## 构建

```sh
cargo build --release
# 路由器 aarch64 musl
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
```

CI（GitHub Actions）构建 linux amd64 + arm64 musl 并发布 artifact/release。

## 许可证

GPL-3.0-or-later。tsubasa 相关代码（阶段 3）另受 PolyForm
Noncommercial 1.0.0 约束，隔离在独立 crate 中。
