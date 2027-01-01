# aero-tsubasa

独立 Rust 实现的 tsubasa 线协议 v2 客户端子集，依据上游发布的
`PROTOCOL.md` 规格编写，不复制参考 Go 实现的代码。许可证
PolyForm Noncommercial 1.0.0（见 LICENSE / NOTICE），与 aero-core 的
GPL-3.0-or-later 隔离在独立 crate + feature 中
（`cargo build -p aero-core --no-default-features` 可排除）。

## 实现范围（最小可用）

- transport `udp`，`obfs = "tls"`（PROTOCOL.md §7 混淆）或无混淆
- §3 握手：Argon2id 派生 psk（64 MiB，首次拨号时在阻塞线程算一次，
  按节点缓存）、X25519、AES-256-GCM，协议版本 2，不宣布任何
  capability bit（无 PQ 交换、无 stream 层、无短头、无包间修复）
- §4 数据包（重放窗口 8128）、§5 DATA/FRAG 帧、声明/seen/report、
  PROBEREQ 应答、keepalive、会话结束重握手
- §5.5 FEC 双向：声明想要 2 repairs/generation 并解码对端
  FECDATA/FECREPAIR；发送侧按对端声明的 repairs 分组
  （k=16，源帧即时发、代关闭/100ms 定时发 repairs），
  NACK 以新 seed 应答
- TCP/UDP 转发：服务端是 TUN 网关，IP 包走 DATA 帧；TCP 用
  smoltcp 用户态栈终结（MTU 1280），UDP 手工构造 IP 包、
  回包按内层端口 demux、会话 120s 空闲过期。stream 层
  （capability bit 3）在 PROTOCOL.md 中明确未规格化，故不实现，
  改走规格完整的 IP 包路径

## 明确拒绝（不静默降级）

以下节点配置在 `check` 阶段直接报错：`transport = faketcp /
faketcp`（§9 原始 TCP 头；faketcp-auto 走 UDP 路径）、`look = quic / tls` 与 `hello`
（§8/§9 伪装）、`via`（链式 carried session）、`also[] / ports[]`
（多路径）。这类节点请继续用 Go 版 sing-box-aero。

## 已知限制

- 域名在本机解析（IP 包隧道没有服务端解析；stream 层才有）。
  解析结果落入 FakeIP 段时明确报错。
- 只支持 IPv4 目的与 IPv4 内层前缀；UDP 回包不做 IP 分片重组。
- 内层地址：`ip` 为网段（如 `10.9.0.0/24`）时按 password+server
  确定性选一个主机地址（网关假定为网段 +1）；`ip` 带主机位
  （如 `10.9.0.5/24`）则原样使用。若与其它客户端撞址，改带主机位。
- 单路径、无拥塞/速率自适应；FEC 只按对端声明发送，
  对端不声明 repairs 时走普通 DATA 帧。
- 真实服务端已验（HK2/HK 两台 tsubasa-tun）：TCP 出口/hark、
  UDP DNS 回包（含服务端 DNS 劫持）、FEC 发送互通；
  本地另有 mock responder + 网关端到端测试（握手、声明、
  TCP/UDP echo、200 KB 传输、FIN/EOF、错密码超时）。

## 测试

```sh
cargo test -p aero-tsubasa
```

注：测试环境沙箱禁止 UDP loopback，端到端测试走 cfg(test) 内存
传输；生产 UDP 路径是同一会话状态机上的薄封装。
