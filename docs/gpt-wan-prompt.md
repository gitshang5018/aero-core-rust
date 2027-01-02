你是 Rust 网络协议工程师，审核 tsubasa 客户端 WAN 吞吐修复方案。只给结论，不编造协议规格。

背景：独立实现客户端，IP 包路径，内层 smoltcp TCP（rx 2MiB 窗口缩放、Cubic、ACK delay 关、无 SACK），FEC generation k=16、声明 repairs=6、loss 字段=0、NACK 宽限150ms/重发间隔400ms/最多4次，decoder 保留128 generation、encoder recent 32 generation，device.rx 队列1024包、batch drain 512、每64包 service 栈发 ACK，report 按服务端要求间隔发送（字段 path/counter/packets/bytes/received_at_us/held_us，held=距最高 counter 到达时长）。源包到达即交付内层 TCP（乱序也交付），FEC 恢复包后到补齐。

实测：同机 15.3MB/s；用户电信线路 RTT 300-600ms 丢包，YouTube 约100KB/s；本地模拟 150ms单向+20ms抖动、FEC开、1%双向丢包，2MB下载 88KB/s。握手重试初始超时300ms已改为1s（RTT下旧响应被丢弃）。

请审核并排序：
1. 根因：乱序交付触发 dupACK/快速重传砍 cwnd、FEC 恢复时延、NACK 时序、generation 保留量、rx 队列、report pacing、repairs loss=0，哪个主导？用 BDP/Mathis 公式估算 300ms RTT 1%丢包时内层 TCP 期望吞吐，与88KB/s对账。
2. 修复方案逐项评估：a) FEC generation 内重排缓冲（源包暂存，generation 完整或超时才按序交付）超时取多少；b) NACK 宽限/间隔改多少（按 RTT 自适应？）；c) repairs 声明数与 loss 字段填真实丢包率；d) generation 保留量放大；e) rx 队列放大；f) smoltcp SACK/ACK 策略；g) 多连接并行是否绕过。
3. 给出最小修复集与验证指标（模拟参数、目标吞吐量级）。
