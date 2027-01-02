# tsubasa stream 层移植计划

上游：github.com/AFK-in-RL/tsubasa v1.314.3，PolyForm Noncommercial 1.0.0。
本移植为衍生作品，仅非商用；stream 相关代码隔离在 aero-tsubasa crate。

## 阶段
1. 基础模块（GPT-6.3 Astra 分模块生成、逐模块核对编译测试）
   - stream_wire：packet 两段式、18 种内部帧编解码、golden vector
   - stream_reorder：reorder 环 + bytequeue
   - stream_cc：Estimator 骨架、Pacer、Rate BBR 四模式
   - stream_report：tally/report 编码
2. stripe 发送/接收：分组、符号切分、修复、watermark
3. Conn/Stream 状态机：OPEN/数据/关闭、0-RTT、datagram
4. 接入 session：capability bit3 opt-in（配置 stream=off|auto|require，默认 off）、
   STREAM 0x0F 分发、IP 包路径回退保留、域名原始 host 透传
5. 验证：mock 服务端、真实 HK2 节点、WAN 模拟、Windows 版真机

## 规格文档
- stream-port-spec-stream.md（帧/stripe/API/capability）
- stream-port-spec-cc.md（cc/report/reorder/frame）
- stream-port-integration.md（现有 Rust 接入点）

## 纪律
- capability 宣告改变对端行为（bit21 教训），bit3 必须 opt-in 且真机验证
- 默认 off 时现行为逐字节不变
- GPT 生成代码逐模块核对上游规格与 golden vector，不照抄
- 凭据/节点参数不外发
