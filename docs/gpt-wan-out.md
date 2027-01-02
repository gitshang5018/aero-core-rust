**结论排序**

1. **主因是乱序包立即交付内层 TCP，触发无效 dupACK；其次是 FEC 恢复/NACK 时序。**  
   源包在 generation 尚未补齐时直接交付，丢失包后到达的包会形成 TCP 乱序。smoltcp 无 SACK 时，重复 ACK 的信息更弱，容易进入快速重传和拥塞窗口收缩。FEC 恢复后才补齐，已经发生的拥塞控制反应不会自动撤销。

2. **88KB/s 与 300ms RTT、1% 丢包的 TCP 量级基本对得上。**  
   用 Mathis 估算：

   \[
   T \approx \frac{1.22 \times MSS}{RTT\sqrt p}
   \]

   取 MSS=1460、RTT=300ms、p=1%：

   \[
   T \approx 59KB/s
   \]

   RTT=600ms 时约为 30KB/s。实际 Cubic、ACK 行为、FEC、丢包突发会使结果偏离，88KB/s 不构成反证；它更像是 TCP 被持续丢包/乱序限制后的结果，而不是 2MiB 窗口不足。300ms RTT 下 88KB/s 的 BDP 只有约 26KB，rx 2MiB 已远大于此。

3. **generation FEC 没有真正隐藏丢包。**  
   `repairs=6` 只能在每个 generation 的丢包数不超过 6 且恢复及时的前提下有效。`loss=0` 如果服务端据此安排 repair 或判断路径质量，会导致错误决策；如果只是统计字段，则不会直接改变吞吐。不能仅凭字段名断定其协议语义，必须按服务端实现确认。

4. **NACK 宽限 150ms 对 300-600ms RTT 明显可疑。**  
   如果它是等待缺包的单向时间，可能在修复包或晚到源包到达前就发送 NACK；如果它是 RTT 级别的等待，则在高 RTT 路径上仍可能不足。400ms 重发间隔也可能小于高 RTT 加排队和处理时间，造成重复请求或恢复竞争。

5. **generation 保留量、rx 队列和 report pacing 目前不是首要嫌疑。**  
   128 个 generation 的 decoder 保留量通常已经很大，除非 counter 跳跃、重排跨度或长期阻塞超过该范围。1024 包队列和单次 drain 512 只有在出现丢包、溢出或 service 不及时的证据时才应优先处理。每 64 包 service 一次可能造成突发 ACK/report，但应通过队列水位和调度延迟数据确认。

**逐项评估**

- **a. generation 内重排缓冲：优先实施。**  
  源包先按 generation 和包序缓存，generation 完整或达到 deadline 后，按序交付内层 TCP。deadline 不应固定为 150ms；应根据实测 RTT、单向抖动和 FEC 恢复延迟自适应。工程初始值可取“估计单向时延 + 2-3 倍抖动 + 处理余量”，并设置上限，避免单个坏 generation 无限阻塞。  
  完整 generation 立即交付；超时后应明确选择：交付现有连续前缀，还是丢弃缺口后的包。不能在缺口存在时继续把后续源包交给 TCP。

- **b. NACK：按 RTT 自适应。**  
  宽限至少覆盖单向传输、抖动和 decoder/FEC 处理时间；重发间隔至少覆盖一个完整 RTT 加余量。对 300-600ms RTT，固定 150ms/400ms 不可靠。应使用平滑 RTT 和抖动估计，并记录 NACK 到 repair/source 到达的延迟分布。

- **c. `repairs` 和 `loss`：必须与实际协议语义一致。**  
  `repairs=6` 只有在服务端确实按最多 6 个 repair 编码和调度时才合理。`loss=0` 不应继续伪造；若字段表示观测丢包，应填窗口内真实值或协议规定的编码值。真实 loss 不能替代 FEC 解码结果，且不应把“被 FEC 恢复的包”简单当成零损失而丢失路径质量信息。

- **d. generation 保留量：次要优化。**  
  先确认是否发生 eviction、counter gap 或 late repair 被丢弃。若存在，按“最大 RTT/重传周期 × generation 产生速率”计算并留余量放大；不能只凭 128 这个数字盲目扩大。

- **e. rx 队列：有证据再放大。**  
  监控 enqueue drop、峰值水位、最长排队时间和 drain 后剩余量。若有丢包或明显排队，放大队列并改善 service 调度；单纯放大队列不能修复 TCP 乱序。

- **f. SACK/ACK：应优先于多连接。**  
  如果 smoltcp 版本和实现边界允许，启用 SACK；同时确认 ACK 不会因批处理过度延迟。SACK 能降低乱序时的重传歧义，但不能替代 generation 重排，因为当前架构本身把“尚未恢复的缺口”暴露给 TCP。

- **g. 多连接并行：只能绕过，不能修复。**  
  多连接可能提高总吞吐，因为单连接拥塞窗口损失被摊薄，但会增加包量、FEC 状态、调度和服务端公平性问题。它不应作为根因修复，只能作为对照实验或临时 workaround。

**最小修复集**

1. generation 内缓存并按序交付，禁止跨缺口向 TCP 交付乱序包。  
2. NACK 宽限和重发间隔改为基于 RTT/抖动的自适应值。  
3. 修正 `loss`，并确认 `repairs=6` 与服务端实际编码/调度约定一致。  
4. 记录并验证 FEC 恢复前后的 TCP 乱序、dupACK、fast retransmit、cwnd 和 repair 到达延迟。  
5. 若可行，启用 SACK；否则至少保证 ACK 调度不因 64 包批处理造成额外延迟。  
6. 只有在确认有 eviction、队列溢出或 report 延迟后，才扩大 generation 保留量和 rx 队列。

**验证目标**

使用同一条模拟链路分别测试：

- RTT：300ms、600ms
- 单向抖动：20ms
- 双向随机丢包：1%
- 突发丢包：连续 2、4、6、8 个包
- FEC：关闭、16+6、16+不同 repair 数
- 对照组：立即交付、generation 按序交付
- 单连接和多连接

核心指标应包括：TCP goodput、cwnd、dupACK、fast retransmit、RTO、FEC recovery rate、NACK 数量、repair 命中率、generation 等待时间、队列丢包和 report 延迟。

目标不是直接承诺线速；在 300ms、1% 丢包下，按 Mathis 公式单连接基线约为 **几十 KB/s**。修复后应首先看到吞吐稳定在 **百 KB/s 量级或更高**、dupACK/fast retransmit 显著下降，并且 2MB 测试不再稳定落在 88KB/s。若按序交付后仍只有几十 KB/s，再继续定位真实丢包、NACK/repair 时序和服务端 `loss` 字段语义。
