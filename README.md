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
- TLS 双后端：普通 TLS 用 rustls+ring；uTLS 指纹/Reality 用手写
  TLS 1.3（批次 B，见下），不上 boring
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
  （socks UDP ASSOCIATE / tproxy UDP 已接）；stream 层
  （capability bit 3）已接入，节点配置 `stream` 三档：
  `off`（默认，IP 包路径，行为不变）/ `auto`（协商到
  bit 3 走 STREAM 帧多路复用，未协商自动回落 IP 路径）/
  `require`（未协商直接报错）；FEC 双向：接收解码 + 按对端声明的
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
- uTLS 指纹 + TUN 入站（批次 B 已落地，v0.10.0）：
  - 手写 TLS 1.3 客户端共用 ClientHello 构造器（Reality 与普通
    TLS 节点同一套）：chrome/firefox/safari/randomized 四种指纹
    （edge/360/qq/android→chrome、ios→safari 别名，未知指纹 check
    报错），每连接随机 GREASE、Chrome 扩展乱序、ALPS(17613)、
    证书压缩(27，brotli/zlib 收端解压)、ECH GREASE(65037)、
    GREASE+X25519MLKEM768+独立 X25519 share（Reality 模式两
    share 同一密钥对保证 auth 派生一致，普通模式独立密钥对）；
    HelloRetryRequest（含 secp256r1/384r1）、0x1301/1302/1303
    三套件（SHA-256/384 密钥调度）、KeyUpdate 轮换、普通模式
    WebPKI 证书链 + CertificateVerify 校验（insecure 跳过，
    $SSL_CERT_FILE 追加系统根）。服务端选 TLS 1.2 时明确报错
    （去掉 utls 指纹走 rustls）。QUIC 节点（hy2/tuic）指纹未做
  - TUN 入站：Linux /dev/net/tun（tun-rs）+ smoltcp 用户态栈
    （stack 只认 "gvisor"，system/mixed check 报错）；
    auto_route:false 手动模式只建设备+配地址+起栈，零改路由表，
    auto_route:true/strict_route 明确报错不静默。TCP SYN 建
    listen socket 嗅探后按路由中继（FakeIP 域名恢复），UDP
    per-flow 会话（hijack-dns/节点 UDP/direct），ICMP echo 本地
    应答；分片包丢弃。netns 本地验证 TCP 端到端 HTTP 200
- 规则集远程更新 + DNS hosts/dhcp + cache 兼容（批次 C 已落地，
  v0.11.0）：
  - route.rule_set remote：update_interval 定时拉取（默认 1d，
    支持 24h/1h30m 等 duration 串），download_detour /
    http_client.detour 走指定出站，ETag 条件请求（304 只更新
    时间戳）、重定向跟随、binary .srs 与 source JSON 两种格式、
    tag 数组 + {tag} 占位、initial_path 种子。拉取成功先解析
    再热替换（坏内容不顶掉旧集），失败指数退避（30s 起翻倍，
    上限 1h 且不超过 update_interval）。启动三路径：有缓存
    （cache_file）直接恢复、过期后台刷新；无缓存先拉一次再
    服务；拉取失败以空集启动并退避重试（与 Go 版拒绝启动
    不同，代理先可用）。check 只校验+读缓存，绝不拉取。
    inline 规则集一并支持
  - DNS hosts：predefined + path 文件（默认 /etc/hosts，5s
    缓存、mtime 变化重读），精确匹配（大小写/尾点不敏感，
    不做后缀），命中按地址族应答（TTL 600），未命中或非
    A/AAAA 返回 NXDOMAIN，有名无该族返回 NOERROR 空应答；
    dns rule preferred_by:["dns-hosts"] 只在 hosts 命中时
    匹配，未命中自然落到下一条规则
  - DNS dhcp（首版不发广播）：依次读 /tmp/resolv.conf.auto
    等 OpenWrt 文件、ubus call network.interface.<interface>
    status 的 dns-server、/etc/resolv.conf；回环/未指定/
    FakeIP 段地址过滤防回环，30s 缓存，逐个 UDP 上游重试
  - cache.db 兼容：experimental.cache_file.enabled 时，
    首次启动只读导入 Go 版 bbolt cache.db 的 FakeIP 映射+
    元数据与已保存的远程规则集（手写 bbolt 页解析，含
    inline bucket、cache_id 嵌套的 rule_set 桶、SavedBinary
    v1/v2），原文件永不写入/加锁；自有状态落
    <path>.aero.json sidecar（临时文件+fsync+rename 原子
    写），之后只读 sidecar、不再读 bbolt。两核不要并发共用
    同一 cache（映射会分叉）。损坏/异类 cache.db 容忍跳过、
    不破坏原文件，修好后下次仍可导入
  - FakeIP 持久化：cache_file.enabled && store_fakeip 时
    映射与分配指针同一次原子写落盘，应答前完成；重启映射
    不变、指针续排、顺序递增、回绕淘汰最旧映射（双向清理），
    A/AAAA 双栈映射并存；导入 Go 映射时指针从其预留窗末尾
    +1 续排，段变更则重置映射（同 Go）。未开启则纯内存
- 路由器实机替换验证，与 Go 版 sing-box-aero 做内存/CPU/速度对比

## 契约

- CLI：`run -c` / `check -c` / `version`（含 aero-features 行）
- SIGTERM 3 秒内清理退出
- Clash API 实际用到的只有 `PUT /proxies/proxy` 与
  `GET /proxies/{name}/delay`，其余为兼容保留
- cache.db：Go 版 bbolt 只读一次性导入、原文件不破坏；
  损坏/异类文件容忍跳过不报错（批次 C，见上）
- 类型坑：http transport host 是数组、xhttp host 是单字符串；
  port 是 int、source_port 是数组；dns query_type int/string 混排；
  urltest interval 是 duration 字符串（如 "10m"）

## 兼容决策（默认）

- 兼容基线：同一份配置 Go/Rust 行为等价；Go 拒绝的配置 Rust 以
  可比错误拒绝。错误文案不对齐，只保证 check 失败且原因明确
- cache.db 跨核：只读导入 FakeIP/规则集到 sidecar，
  不与 Go 版并发共享同一文件
- FakeIP：新分配顺序递增（与 Go 预留窗分配逐值不同）；
  导入的 Go 映射逐值保留，store_fakeip 时重启不变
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

### v0.12.0 常用功能补齐（GPT-6.3 评估排序）

- Clash API 面板完整接口：真实 `/connections`（连接列表、累计
  上下行、DELETE 单连接/全部）、`/traffic` 与 `/logs`
  （WebSocket + chunked）、`/rules`、`/configs` 模式读写、
  secret 鉴权
- `clash_mode` 路由规则 + `default_mode`（Rule/Global/Direct）
- 配置热重载：SIGHUP 或配置文件变更自动重建，坏配置拒绝
  并保持旧配置运行
- selector 选择持久化（cache_file `store_selected`）
- DNS `strategy`（prefer_ipv4/prefer_ipv6/ipv4_only/ipv6_only，
  全局与 server 级）
- urltest `idle_timeout`（组空闲暂停测速）
