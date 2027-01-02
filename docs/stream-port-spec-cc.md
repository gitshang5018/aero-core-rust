# tsubasa v1.314.3 stream 移植规格：cc / report / reorder / frame

> 只读分析上游 Go 源码提取，供 Rust 移植（aero-core-rust）使用，未改任何代码。
> 源码根：`~/go/pkg/mod/github.com/!a!f!k-in-!r!l/tsubasa@v1.314.3`
> 文中 `文件:行号` 均相对该根目录。四个包每个文件头均为 `SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0`（如 `internal/cc/cc.go:1`），移植/分发前注意许可隔离（与 sing-box fork 的 `with_tsubasa` 同理）。
> 为说清「发送节奏」，少量引用了调用方 `link/`、`relay/`，均单独标注，不在四个包内。

## 0. 总览与文件清单

| 包 | 文件（行数） | 职责 |
|---|---|---|
| `internal/cc` | `cc.go`(965) `rate.go`(1177) `view.go`(270) `lengths.go`(231) `resume.go`(182) `chance.go`(125) `pacer.go`(98) `beside.go`(60) | 每条路径一份账（Estimator）+ 一个速率控制器（Rate，BBR 变体）+ 令牌桶 Pacer |
| `internal/report` | `card.go`(295) `score.go`(117) | 本地 scorecard 累积与评分，**不上线**；上线的是 frame 的 FieldReport（见 §3.1） |
| `internal/reorder` | `reorder.go`(229) | 内层数据报按 seq 重排（环形槽 + 超时跳过 + 迟到交付） |
| `internal/frame` | `frame.go`(866) `reasm.go`(81) `frame_test.go`(222) | AEAD 内明文帧编解码、尾部 fields、FRAG 重组 |

数据流（`internal/cc/cc.go:3-23` 包注释）：

```
发送: OnSend(ctr, bytes, now, kind, asks) ──► Estimator.sent 环 + sentTag
接收端报告: frame FieldReport/FieldBrief ──► cc.Ack ──► Estimator.OnAck ──► Sample + rateSample
                                                              └─► Rate.onAck（BBR 状态机）
输出: Estimator.View() / PacingRate() ──► 发送方问「能发多少」；Pacer.Pace(rate,n,maxWait) 整形/丢弃
接收: frame.Parse ──► DATA.seq ──► reorder.Buffer.Push/Release ──► 按序交付；FRAG ──► Reassembler
```

核心设计取向（移植时不要丢）：

1. **一条路径一份账、一个速率答案**：stream 层与 relay 共用同一 Estimator/Rate（`cc.go:20-23`）。
2. **队列与速率用接收端时钟读**：两端时钟差是未知常数，用窗口最小值消掉；报告回程时间不进队列/速率，所以反方向队列不会被误读成正向队列（`cc.go:14-18`）。
3. **丢包不是拥塞信号**：Rate 按 BBR 建模（瓶颈速率 + 最小 RTT），随机丢包靠 `lossFactor=1/(1-p)` 多发补偿，而不是降速（`rate.go:11-15,876-881`）。只有「在速率处比低于速率处丢得显著更多」才判定拥塞/限速膝点（knee）。

---

## 1. cc：Estimator（路径账本）

### 1.1 状态（`cc.go:34-113`）

`Estimator` 并发安全（`mu sync.Mutex` + `changes atomic.Uint64`，`cc.go:33-37`）；Rust 侧建议单所有者 + 通道，或 `Mutex<Estimator>`，不要把锁拆到字段级。

状态分组：

| 组 | 字段 | 说明 |
|---|---|---|
| 发送环 | `sent []sendInfo`、`tags []sentTag`、`tag sentTag`、`retag bool`（48-54） | `sent[ctr & (len-1)]`，只记最近若干发送；`sendInfo{ctr, at, sum, tag, bytes u16, kind, told}`（217-225） |
| RTT | `lastRTT, rttSamples, srtt, rttvar, seeded`（56-59） | srtt/rttvar 为 RFC6298 式平滑（见 §1.4） |
| 字节账 | `sum`（非 filler 累计发送）、`ackSum`（报告已越过的累计）、`lastSentAt`、`limitedUntil`、`told`（61-67） | `inflight = sum - ackSum` |
| 命运账 | `fated, lost`（只增）、`late`（迟到欠账）、`lengths *lengths`、`wentAt`、`longest`、`vanished`（70-75） | 见 §1.5、`lengths.go` |
| 控制器 | `rate *Rate`、`heldAt`（76-77） | |
| 单向时延 | `epoch`（本端时钟零点=首次发送）、`owd/near/far windowedMin`、`queue`、`out/outOK`（79-86） | owd 窗口 10s（`New`，248-254）；near/far 窗口 = `max(8*srtt, 1s)`（OnAck 内，约 509-513 行） |
| 报告基线 | `last Ack`、`haveLast`、`heard`、`oldest/newest`（asked 包计数器范围）、`first`（88-97） | |
| 丢包估计 | `lossSent/lossRecv`（衰减和）、`lossCounted`（不衰减）、`lossAt`、`own{sent,recv}`、`ownFated/ownLost`、`since [16]{sent,recv}`（99-110） | `Marks=16`（117） |
| 信用 | `lends credit{from, n}`（112, 227-230） | `Lend`：某 flow 在该路径最多再占 n 包 |

常量：`tagShare=8`（159，每 tag 约记 8 次发送）、`lossTau=15s`（168，丢包衰减时间常数）、`sendRing=1<<14`、`sendLeast=1<<6`（242-245，发送环初始 64、翻倍至 16384，还可为窗口内发送继续翻倍，`lengthen` 387-400）、`restAfter=5s`（413，`Rest` 释放发送环）、`moment=5ms`（458）、`maxHold=MaxUint32 µs ≈ 71min`（462）、`minLossPackets=50`（934）。

`windowedMin`（183-215）：两半窗口最小值——当前半 + 上一半，当前半超时（`window`）后轮换；实际覆盖 `window ~ 2*window`。Rust 直接照抄这个小结构，owd/near/far/least 共用。

### 1.2 输入类型

```go
// cc.go:120-127 接收端对一条路径的报告（已从 frame.Ack 换算，见 §3.1）
type Ack struct {
    Ctr     uint64        // 收到的最高包计数器（发送时所用计数器）
    Number  uint64        // 该包在本路径的序号（= 它之前发送包数+1）
    Packets uint64        // 本路径累计收到包数
    Bytes   uint64        // 累计收到字节数
    RecvAt  time.Duration // 接收端时钟：Ctr 到达时刻
    Hold    time.Duration // 接收端之后等了多久才发这份报告
}

// cc.go:130-140 OnAck 的返回值：这份报告说了什么
type Sample struct {
    RTT     time.Duration // 被报告包的 RTT（已扣 Hold）；0=未跟踪到
    Queue   time.Duration // 正向排队时延，RTT 有效时有效
    Bytes   int           // 被报告包长度
    Vanished int          // 某长度起整段不通（lengths 判定）；0=无/已报过
    Suspect, Drops int    // 疑似不通长度 / View.Drops
}

// cc.go:277-289 发送种类
type Kind uint8  // Offered=发送方声明了待发量；Unsaid=应用数据报没人声明；Filler=keepalive/报告/ping
```

`sentTag`（145-155）：两次报告之间、在同一控制器状态下发出的一批包的共同标记：`{n, delivered, recvAt, sentAt, clocked, limited, pushed, phase, cycle}`。速率样本与命运归属都靠它回溯。`phase` 见 §2.4，`pushed`=发送方有更多待发且高于路径速率（或速率未知）时发出——这类包的丢失不算路径自身丢包（`own` 账排除之）。

### 1.3 OnSend（`cc.go:294-385`）

签名：`OnSend(ctr uint64, bytes int, now time.Time, kind Kind, asks bool)`。`asks`=对端会立即应答此包（区别于周期报告）。

关键判定（逐条对应代码）：

- `idle = sum == ackSum`（无在途）；`still = now < rate.still`（§2.7 Still 冻结期）。
- `alone = kind==Unsaid && !rate.beside.full()`：未声明的应用数据报默认按「这就是全部待发」处理（app-limited），除非 beside 判定已有通话/游戏流量在旁（§2.6）。Unsaid 每次发送都 `beside.goes(now)` 计数。
- `limited = filler || alone || limitedUntil>0 || mode==ProbeRTT || still`。
- phase/cycle：filler 不扰动增益周期（`phase(true), cycle=0`）；其余 `rate.sendPhase(limited)`（Careful Resume 未验证期返回 phase 4）与 `rate.cycleID(limited)`。
- 修正规则：limited 且非 idle、phase==0、且距上一非 filler 包的间隔按 pacing 速率折算 < 2 包长 → phase 改 `phaseUncounted(3)`（紧跟前包发出的不算「低于速率」）；`still` 期间一律 phase 3。
- `pushed = still || (told && !alone && limitedUntil==0 && !idle && sendPhase(false)>1)`。
- tag 切换条件：`retag || idle || tag.n==0 || limited/pushed/phase/cycle 任一变化` → 新 tag，基线取上一份报告的 `Bytes/RecvAt` 与 `lastSentAt`；idle 时基线改为「现在」+ owd 最小值（暂停是发送方的，不算路径的）。
- phase==4（CR 未验证）时累加 `rate.cr.sent += bytes`。
- 非 filler 才 `sum += bytes`（filler 不占窗口）；`asks` 时更新 `oldest`；`newest=max(newest,ctr)`。
- 写发送环：若槽位被未越过报告的旧记录占用则 `lengthen()` 翻倍（条件在 370-375 行附近）；`bytes` 截断到 u16。

### 1.4 OnAck（`cc.go:466-622`）：报告 → 样本

顺序不可乱，移植照此流水线：

1. 查 `si = sentAt(a.Ctr)`；`sample.Bytes = si.bytes`。若 `si.told`（同一包重复报告）或 `a.Hold >= maxHold` → `si=nil`（不测 RTT）。
2. RTT：`rtt = max(now-epoch - si.at - a.Hold, 1µs)`。srtt 首样本或 seeded 时 `srtt=rtt, rttvar=rtt/2`；否则 `rttvar=(3*rttvar+|srtt-rtt|)/4; srtt=(7*srtt+rtt)/8`（约 491-497 行）。
3. 队列：`owd = a.RecvAt - si.at`（含时钟差常数）；`sample.Queue = owd - owdWindow.add(owd, now)`。`out` 为 owd 的 EWMA，权重 `w=clamp(8*(now-heard)/srtt, 0.25, 1)`，首样本 w=1。near/far 同步喂 owd / -owd。
4. 组 `rateSample`：`rs.rtt=rtt`，`rs.out = min(least.min(), rtt) + queue`（只算正向队列的「等效 RTT」），`rs.queue=queue`，`rs.sent=epoch+si.at`；`rate.crRTT(rs.out)`。
5. 过时报告拦截：`haveLast && (a.Bytes<last.Bytes || a.Packets<last.Packets || a.Number<last.Number)` → 直接返回 sample（只带 RTT 部分），不碰速率/丢包（防 u64 差下溢）。
6. 速率样本（靠 tag 回溯）：`interval = a.RecvAt - tag.recvAt`（clocked 时，用接收端时钟；否则本端 `now-epoch-tag.sentAt`），再 `interval=max(interval, si.at-tag.sentAt)`（不短于发送耗时）；`rs.rate = (a.Bytes-tag.delivered) / max(interval, floor/2)`，`floor = rate.minRTT`（≤0 时 1ms）。即区间下限半个 minRTT。`rs.priorDelivered=tag.delivered, rs.appLimited=tag.limited, rs.cruised=(tag.phase==1)`。
7. `ackSum=max(ackSum, si.sum)`；`limitedUntil` 被 `a.Bytes` 越过则清零。
8. 丢包/命运（`haveLast||first` 且 `a.Number>last.Number` 时）：`decayLoss(now)` 后 `span(a)`（§1.5），`sent -= tooLong`，累加 `lossSent/lossCounted/lossRecv`，`own/since[16]` 按 own 比例分摊收到数。若 `a.Number` 没推进但 `a.Packets` 增加了（迟到包）：记 `late` 欠账并回补各丢包账（不超过已记丢失）。
9. 更新基线 `last=a, haveLast=true, first=false, heard=now`；推进 `oldest`；`retag=true`。
10. 若报告有推进（`advanced`：首份或 Bytes/Number 增长）→ `rate.onAck(now, a.Bytes, rs, int(sum-ackSum))`。
11. `sample.Drops = lengths.drops`。

注意 `first` 语义：首份报告从 0 计数（路径包号从首包起）；`SkipOutage()`（804-813）后 `haveLast=false` 但 `first` 不恢复，下一份报告只作新基线、不计入丢包；若当时 CR jump 在验证中则 `retreat(0.5*bw)`。

### 1.5 span：命运归属（`cc.go:631-712`）

报告只说「这段序号里到了几个、共多少字节」，不说哪几个。`span` 把到达比例均摊到段内每个包：

- `sent=a.Number-last.Number`，`got=a.Packets-last.Packets+late`，`arrived=min(got,sent)`，多余记回 `late`。
- 遍历段内发送记录（环不够则只看最近 `len(sent)` 个；`base=a.Ctr-a.Number` 换算计数器），按 `(phase,cycle)` 分组累加字节 `kinds[]`；`longest` 超长包计 `tooLong` 并从 own 中扣除；pushed 包从 own 扣除；每包喂 `lengths.add(bytes, early)`，`early = si.at <= lastSi.at+last.Hold+rttvar`（上一份报告本可提及它的，属「迟到」不作长度证据）。
- `lostBytes = 已知字节 - min(a.Bytes-last.Bytes, 1<<30)`；`lost` 仅在记录齐全且无欠账时确定，否则 -1（未知）。
- `lengths.doubt(...)`、`vanished=lengths.judge(lost, lostBytes)`（§2.8）。
- `fated += sent-tooLong; lost += sent-arrived-tooLong`（只增计数）。
- `share=arrived/max(sent-tooLong,1)`；每组 `in=k.bytes*share`，喂 `rate.fateOf(phase,in,k.bytes-in)`、`rate.cycleFateOf(cycle,phase,...)`，phase 4 另喂 `rate.crFate`。
- 返回 `(own, tooLong)`：own = 非 pushed、非超长包数（浮点）。

### 1.6 丢包读数与衰减

- `decayLoss`（765-778）：`decay=exp(-dt/lossTau)`，同乘 `lossSent/lossRecv/own/since[*]`（分子分母同衰减，比值跟随路径）。
- `Loss()`（743-747）：`clamp(1-lossRecv/lossSent,0,1)`，`ok = lossSent>=50`。
- `OwnLoss()`（751-755）：只算非 pushed 的；`LossSince(i)`（793-798）：自 `Mark(i)` 起；`LossSamples/LossCounted`（926-931/857-861）。
- `Tally`（867-916）：接收端版同类账（自己数 sent/recv），衰减步长 `lossTau/1000` 才算一次；`Skip()` 扣除换 flow 时的 gap。给「做报告的那一端」用。

### 1.7 其他 Estimator 接口

| 方法 | 行号 | 语义 |
|---|---|---|
| `New()` / `NewAt(epoch)` / `Sizes(mss)` | 248/270/258 | 默认 mss=1200、owd 窗口 10s；同 session 各路径共用 epoch 才能比 Out；Sizes 改 mss 与 initCwnd |
| `View()` | view.go:69-98 | 快照，字段见 §2.9 |
| `Offer(waiting, now) bool` | view.go:125-158 | 发送前声明待发量，判定 app-limited 并设 `limitedUntil`；waiting<0=无法声明（relay），靠 Held/队列推断；同时驱动 `crCheck` |
| `Held(now)` | view.go:163-168 | pacer 扣住过数据报 → 非 app-limited |
| `Gap(d)` | view.go:173-178 | 发送间隙喂 Rate.keep 估计 |
| `Still(until)` / `Seek(now)` / `Reach(now)` / `Dry()` | view.go:184/192/205/223 | 冻结速率 / 立即探速 / 大步探速（over=1）/ 无数据可发 |
| `Retained()` / `Resume(r)` / `Seed(rtt)` | view.go:232/247/256 | Careful Resume 的存/取（§2.5）；握手 RTT 种子 |
| `PacingRate()` | view.go:266-270 | `rate.pacingRate(srtt)` |
| `Out()` | cc.go:827-836 | 正向时延最短/最长（含时钟差，仅同 session 可比） |
| `Reset()` / `ResetLoss()` / `Elsewhere()` / `Passed(n)` / `Longest(n)` | 840/919/715/725/734 | 换 flow 全清（保留发送环与 epoch，rate 重建）；长度账维护 |
| `Outstanding(from, most)` | 436-456 | 未被报告越过的 asked 包「时刻数」（间隔 ≥5ms 算新时刻） |
| `Changes()` | 175 | 变更计数，View 缓存失效用 |
| `MinRTT()/LastRTT()/RTTSamples()/BtlBw()` | 938/953/947/961 | 读数 |


---

## 2. cc：Rate（BBR 变体速率控制）+ Pacer

### 2.1 状态（`rate.go:16-135`）

字段很多，按组理解（Rust struct 照组拆分即可，字段名可保留英文原名便于对照）：

| 组 | 字段 | 说明 |
|---|---|---|
| 基本 | `mss, initCwnd, mode, pacingGain, cwndGain` | initCwnd=32*mss |
| 带宽模型 | `bw maxFilter`（最近 10 个「有效轮」最大值）、`bwRound, fed, minRTT, minAt, own, least windowedMin(10s)` | `own`=上次问路径长度时 minRTT 的取值（ProbeRTT 用） |
| 轮次 | `trip/tripNow, back/backNow`（本轮/上轮最短 RTT 与回程多余）、`lastRTT/lastSent`、`round, nextRoundAt`（delivered 字节数到此结束一轮）、`fullBw, fullBwRounds, filled, pathSampled, cycleIdx, cycleAt, probeRTTFrom, probeRTTMin, rng` | |
| Startup 退出 | `roundMinRTT, inflatedRound, inflatedBw, hold`（CR 验证中冻结退出）、`ceiling`（CR 验证后上限） | |
| 随机丢包 | `fate [2]phaseFate`（phase 0/1）、`lossDown, lossUp, fateRuns, congested` | §2.4 |
| Knee（限速膝点） | `knee, kneeStep, raised, kneeWait, kneeClean, fruitless, cycles, since, skip, probeBw, probeQ, probed, over, emptyFor, probedFrom, sought, cyc [4]cycleFate, sum [3]phaseFate, sumCruise, sumCycles, mood` | §2.4 |
| Startup 越限 | `roundFate, roundAt, lastRound, prevRound, lossRounds` | overrun 判定 |
| Startup 顶部 | `lastFate, topFate, topOpen, drained` | againOnLine 判定 |
| 其它 | `cr careful`（resume.go）、`still`、`beside`、`gapMean/gapDev, qRound/qLast, qSeen, sentFrom/sentFor, thirds [3], seen [3], mixed, cutAt, qProbe, queues` | keep/giveWay 用 |

`phaseFate{delivered, lost float64}`（138，字节浮点，因为命运按比例均摊）。

模式（140-147）：`bbrStartup=0, bbrDrain=1, bbrProbeBW=2, bbrProbeRTT=3`；字符串 `"startup"/"drain"/"probe-bw"/"probe-rtt"`（178-190）。

常量（149-176, 192-194, 1102）：

| 常量 | 值 | 用途 |
|---|---|---|
| `bbrHighGain`（=StartGain） | 2.885（2/ln2） | Startup pacing/cwnd gain，每轮约翻倍 |
| `probeBWGains` | `[1.25, 0.75, 1,1,1,1,1,1]`（`probeOver=0.25`） | ProbeBW 8 轮增益周期；`CycleRounds=8` |
| `fullGrowth` | 1.25 | 3 轮增长 <25% 判定 pipe 已满 |
| `FullRounds` | 3 | 满判定确认轮数；也是 startupQueueRounds |
| `startupQueueRTT` | 1.25 | 轮内最短样本 >1.25*minRTT+2ms 视为有队列 |
| `bwRounds` | 10 | maxFilter 窗口（有效轮） |
| `minRTTWindow` | 10s | minRTT 过期 → ProbeRTT |
| `minCwndPackets / initCwndPackets` | 4 / 32 | 窗口下限 / 初始窗口（FirstWindow=32） |
| `lossRoundPackets / lossRoundsOver / alikeShare` | 32 / 2 / 0.6 | overrun 判定 |
| `kneePackets` | 30 | knee 判定每 gain 最少包数 |
| `moodRounds` | 32 | mood 方差跟随轮数 |
| `margin` | 0.012 | pacing 时留 1.2% 余量（Linux BBR 式） |
| `InitialRTT` | 300ms | view.go:66，无样本时 pacing 折算 |

`NewRate(mss)`（196-201）：`least` 窗口 10s、`over=0.25`、rng 以纳秒种子 PCG（仅用于 enterProbeBW 随机起始 cycleIdx，Rust 用任意随机/固定偏移均可，但注意不要总是从 probe 开始）、直接进 Startup。

### 2.2 onAck 主流水线（`rate.go:226-424`）

输入：`onAck(now, delivered u64, rs rateSample, inflight int)`；`rateSample{rate, priorDelivered, appLimited, rtt, out, queue, sent, cruised}`（208-222）。

1. `inflight -= unheard()`（已到达但报告还在回程的字节不算在途，1014）。
2. 回程修正：`back=max(rs.rtt-rs.out,0); rs.rtt-=back`——回程队列不算本端队列、也不拉长路径。更新 `roundMinRTT`（本轮 rs.out 最小）、`qRound`（本轮 queue 最小）、ProbeBW 前两轮的 `qProbe`（queue 最大）、`tripNow/backNow`（本轮最小）。
3. giveWay 的 thirds 采样：rs.cruised 的包按发送时刻落入上一轮时间的三等分，记每份最小 queue；非 cruised 置 `mixed`。
4. `startBeside(now, rs)`（§2.6）。
5. 轮次结束判定：`rs.priorDelivered >= nextRoundAt` → `round++`，`nextRoundAt=delivered`；若本轮 `fed`（有非 app-limited 样本）则 `bwRound++`，且整轮站在队列后（`qRound>keep()`）时再 `bwRound+=2`（该轮计数为三轮，加速淘汰旧 bw 样本）。随后依次：`checkFullPipe`、`giveWay`、`checkOverfull`（qSeen 时）、`checkStartupQueue`、结算 topFate/lastFate（Startup 时）、lossRounds 计数（本轮 ≥32 包且 `pastLine`）、`mood.round(mss)`、`weighLoss()`、保存 thirds 基线、`overrun()`。
6. bw 更新：`rs.rate>0 && (!appLimited || rs.rate>bw.get())` 时，`rate=min(rs.rate, knee)`（knee>0 时封顶，防限速器攒的突发冒充带宽），`bw.update(bwRound, rate)`，`fed/pathSampled |= !appLimited`。
7. minRTT 维护：`least.add(rs.rtt+back)`（含回程的真实最短）；「跳变」检测——`held(rs.rtt) && leapt>(rs.rtt-minRTT)/2 && leapt>2*(rs.sent-lastSent)` 时立即把 minRTT 抬到 rs.rtt（路由变长）。正常更新条件：`minRTT==0 || rs.rtt<=minRTT || (stale && appLimited && mode!=ProbeRTT)`；`rs.rtt<=minRTT+keep()` 时只刷新 `minAt`（自家 keep 队列不触发 ProbeRTT）。ProbeRTT 期间记 `probeRTTMin`。
8. 模式机（§2.3）。
9. ProbeRTT 触发：`mode!=ProbeRTT && minRTT>0 && now>=still && (now-minAt>10s || (!appLimited && held(trip)))` → `ask(0.5)`。`held(rtt)`（439-441）= ProbeBW 且 `rtt > minRTT+own+keep()`（窗口而非速率在限制发送，须立刻问清路径长度）。

### 2.3 模式机转移

```
Startup ──filled──► Drain ──inflight<=BDP*lossFactor──► ProbeBW ──(周期)──► ProbeBW
   ▲                  │  (topOpen 时先 pacingGain=0.75 等 fate[0] 判定)      │
   │                  └── againOnLine 判定随机丢包 ──► 回 Startup（带 lossDown 重爬）
   └────────────── ProbeRTT 结束且 !filled
ProbeBW/Drain/Startup ──minRTT 过期或 held──► ProbeRTT(ask 0.5) ──一轮后──► filled?ProbeBW:Startup
Drain 结束且 held(trip) ──► ask(1)（以全窗口问）
```

各模式 gain：

| 模式 | pacingGain | cwndGain | 进入/退出细节 |
|---|---|---|---|
| Startup | 2.885（beside 时 2，CR jump 时 1） | 2.885（beside 2，jump 2） | `enterStartup` 203-205；filled→Drain（350-360） |
| Drain | 1/2.885≈0.347；topOpen 且已 drained 时 0.75 | 2.885 | inflight 降到 `BDP*lossFactor` 即 drained（361-378） |
| ProbeBW | 周期 `[1+over, max(1-over,0.25), 1×6]`，over 动态（§2.4） | 2 | `enterProbeBW` 904-910：cycleIdx 随机 2..7 起 |
| ProbeRTT | 1 | share（0.5 或 1） | `ask(share)` 428-431；inflight≤out() 后等一整轮，minRTT=probeRTTMin（399-419） |

Startup 判定 filled 的四条路（任一）：

1. **checkFullPipe**（883-902）：非 app-limited 轮中，bw 连续 3 轮增长 <1.25 倍；或 CR ceiling 存在且 `bw>=0.9*ceiling`。appLimited/hold 时跳过。
2. **checkStartupQueue**（461-476）：连续 3 轮轮内最短 `rs.out > 1.25*minRTT+2ms`，且 bw 相对首轮 ≤1.25 倍 → filled（队列在涨、到达没涨）。appLimited 轮不计数也不清零（直接 return）。
3. **checkOverfull**（485-489）：单轮 queue 增长 `grew > t/2` 且 `grew > 0.25*minRTT` 且本轮到达 ≤1.25*上轮 → 立即 filled（已发到 2 倍速率以上，不等三轮）。
4. **overrun**（797-809）：连续 ≥2 轮「丢得超过路径线（pastLine）」且两轮到达量相近（`lo>=0.6*hi`）→ filled，且 bw 压到两轮到达速率的较高者。针对无队列限速器（policer）。

ProbeBW 周期推进 `advanceCycle`（912-950）：gain>1 或 =1 需满一个 minRTT 才进下一格；gain<1 需等 `emptyFor = minRTT*over/(1-pacingGain)` 且 inflight 已降到 BDP*lossFactor。cycleIdx→0 时 `beginProbe`（新周期，953-959：skip 时 gain=1）；→2 时 `judgeCycle(上一周期)` 并结算 queues 标志。probe 后一轮若 `probeRose()`（966-968：bw 涨过 `probeBw*(1+over/2)`、无 knee、queue 没涨）→ over 翻倍（上限 1.885）并立即再 probe；否则 over 复位 0.25。`still` 期间 ProbeBW 冻结在 gain=1、cycleIdx 至少 2（380-383）。

周期 skip（beginCycle，657-665）：非完整周期（app-limited 污染，cycleID 返回 0 并置 full=false）或 fruitless 时按 `2^min(fruitless,3)` 抽稀 probe（每 2/4/8 周期探一次）。

### 2.4 丢包分类、lossFactor 与 knee

**phase**（506-527）：包按发送时 gain 分桶——`0`=低于速率（drain 已排空 / ProbeBW gain<1 / app-limited 且非 Startup 且 gain≤1）、`1`=cruise（gain=1）、`2`=probe（gain>1）、`3`=uncounted（Startup、ProbeRTT、drain 未排空、still、紧跟前包的 limited 包）、`4`=CR 未验证（resume.go:66）。只有 phase 0/1 进 `fate[2]`；phase 0/1/2 进 cycleFate；phase 3 只进 roundFate。

**weighLoss**（598-615，每轮末）：`lossDown=fate[0] 丢失率`，`lossUp=fate[1] 丢失率`；首次需 fate[0] ≥32 包才开始（foldFate 578-586 亦可提前触发并处理 topOpen）；`congested = lossUp > lossDown + max(0.02, lossDown/2)`；fate 计数每轮乘 `keep=7/8` 衰减（约一个增益周期遗忘），但总量太小时不衰减。

**lossFactor**（876-881）：`fateRuns>=1 && !congested && lossDown<1` 时 `1/(1-lossDown)`，**无上限**；否则 1。pacing 与 cwnd 都乘它（probe 下探 gain<1 时 pacing 不乘，见 §2.7）。

**pastLine**（816-823）：一轮丢失是否超出随机：未测 lossDown 或 congested 时用 `lost>delivered`；否则二项检验 `TooMany(n, k, clamp(lossDown, 1/(n+2), 1-1/(n+2)))`（chance.go，§2.8）。

**againOnLine**（839-859）：Startup 结束时若 fate 未测、topFate 有丢失、无队列迹象（topOpen），等 drain 的 phase0 样本 ≥32 包后用 Fisher 精确检验 `moreThan(top, drain) < LossAlarm(5e-4)` 区分：顶部丢得显著更多 → 过了 knee（无队列且 BDP 足够大时 `setKnee(bw)`）；否则是随机丢包 → 合并 lossDown、清 filled、回 Startup 带补偿重爬。

**judgeCycle / knee**（688-776）：每周期结束两轮后判定（beginCycle 注释）。`sum[3]` 以 3/4 衰减累积各 gain 命运，`sumCruise/sumCycles` 同步。门槛：每 gain ≥30 包（kneePackets）且 sumCruise>0。统计量：各 gain 丢失率 `l[k]`，标准误 `sd[k]=sqrt(mood.v/rounds + p(1-p)/n)`（mood 为 cruise 丢失率的轮间方差，553-573，≥30 包/轮才计，EWMA 权重 1/min(n,32)）；`over = l[1]-l[0] > max(0.02, 2*hypot(sd1,sd0))`；probe 额外到达份额 `extra=(1.25*(1-l[2])-(1-l[1]))/0.25`，`room/none` 以 `(1-l[0])/2 ± 2*hypot(1.25*sd2,sd1)/0.25` 判定。分支：

- `over && (none || raised)` → `setKnee(cruise 到达速率)`：knee 封顶 bw 样本、bw 重置到 knee、kneeStep=1/32（765-770）；若是 raised 后失败，kneeWait 翻倍（上限 64）。
- `over` 但 extra 不明确 → 不表态。
- `knee>0 && (room || raised)` → raised 成功则 kneeWait=1，kneeStep≥0.25 时 knee 解除；room 连续 kneeWait 次后 `knee*=1+kneeStep`，kneeStep 翻倍（上限 0.25），bw 重置到新 knee，raised=true。
- `none` → fruitless++（probe 抽稀）；`room` → fruitless=0。
- 每次 setKnee/raise 后 `judgeAnew` 清 sum 并把 since 推到下一周期（旧周期命运不再参与）。

**giveWay**（981-994）：多发送方共享时主动让速。仅 ProbeBW、thirds 三份齐全、非 mixed、样本不早于上次 cutAt。queue 三段单调收缩且每段差 >keep → 立即 beginProbe；单调增长 `g=min(段差)`（以 keep 为地板）→ `bw.scale(1/(1+3g/sentFor))`，即按队列增长速率反推超发比例整体缩放 maxFilter。

### 2.5 Careful Resume（resume.go，RFC 9959 式）

输入 `Resume{Bandwidth, MinRTT, Loss, Seen, More}`（24-37），由 `Estimator.Retained()` 产出（view.go:232-243：More=!filled，Loss=LossBelow（已知时），Seen=整体 Loss）。状态机 `crOff→crRecon→crUnvalidated→crValidating→crDone`（39-47），常量（61-69）：RTT 容忍 [0.5, 2.0]×记忆值、queue 判定 1.5×minRTT+10ms、excessLoss 0.05、retreatShare 0.5、ceiling 0.9。

- `crStart`（71-76）：Bandwidth/MinRTT>0 且未启动过才进 Recon。
- `crCheck(now, waiting)`（80-107，Offer 时调用）：Recon 需已有 minRTT 且 waiting>initCwnd；RTT 超出容忍带 → 放弃（"not used: the round trip differs"）；More 且半速 BDP 小于 initCwnd → 放弃；否则 `jump`：bw 样本 = 0.5*Bandwidth，预置 lossDown=Loss（fate[0] 按 64kB 折算），mode=Startup、pacingGain=1、cwndGain=2、hold=true，进 Unvalidated 一个 minRTT。
- Unvalidated 期发送包 phase=4，`cr.sent` 累计；到期进 Validating 并 `crJudge`（短突发也判）。
- `crJudge`（123-143）：命运到齐（delivered+lost ≥ sent-0.5）才判。`loss > max(Loss,Seen)+max(0.05, usual/2)` 或 maxRTT 超 queue 线 → `retreat(0.5*delivered/实际时长)`（清 bw、回 Startup）；否则 `resumeStartup(ceiling)`：Startup 高增益、ceiling=Bandwidth（More 时 0=无上限），checkFullPipe 在 0.9*ceiling 处停。
- outcome 字符串（"waiting/jumped/validated/retreated/not used: ..."）经 View.Resume 暴露。

### 2.6 beside：旁路流量（beside.go）

未声明的应用数据报（通话/游戏）与本连接同路径时，Startup 不应把它们排队的份额也抢了：

- 状态（12-20）：`often`（约最近 1s 内的 Unsaid 包数，线性衰减 `lately` 28-30）、`queue/other/at/grown`（报告队列 vs 他人队列估计）。
- 常量（22-26）：`besideOften=15`/s、`besideGain=2`、`besideGrown=4`。
- `reported(queue, trip, now)`（38-47）：`other=min(queue, other+dt/8)`；`queue-other <= trip/50+2ms` → grown=0；`queue>=上次 queue` → grown++。`full()=grown>=4`（队列确由本端发送撑大）。
- `startBeside`（49-60，每次 onAck）：先喂 reported；仅 Startup 且未 filled/hold 时：默认高增益；若 `lately>=15` → pacing/cwnd gain 降为 2，且 `filled=beside.full()`（队列已撑大就结束 Startup，只翻倍一轮不等确认）。

### 2.7 输出公式：pacingRate / cwnd / keep / gain

- `keep()`（1068）= `gapMean + 2*gapDev`；`Gap(d)`（1072-1079）：首样本 `mean=d, dev=d/2`，之后 `dev += (|mean-d|-dev)/4; mean += (d-mean)/8`。keep 是巡航时故意在正向队列里留的量，防发送间隙让路径饿着。
- `gain()`（1088-1094）：ProbeBW cruise 且路径会排队（queues）且无 knee 时，gain 在 1 之上加 `clamp((keep-qLast)/minRTT, 0, 0.25)`，把队列补到 keep。
- `pacingRate(srtt)`（1108-1134）：srtt≤0 用 300ms。`floor=4*mss/srtt`；`initial=pacingGain*initCwnd/srtt`。bw>0 时 `bw*=0.988`；未 filled 时 floor 至少 initial（速率只升不降）；ProbeBW 下探（gain<1）返回 `max(pacingGain*bw, floor)`（不乘 lossFactor）；否则 `max(gain()*bw*lossFactor(), floor)`。bw=0 返回 `max(initial, floor)`。
- `bdpGain(g)`（998-1004）：bw 或 minRTT 为 0 → initCwnd；否则 `int(g*bw*minRTT)`。
- `out()`（1017-1057，正向在途上限）：ProbeRTT 时 `max(4*mss, bw*least*share*lossFactor)`；一般 `bdpGain(cwndGain)*lossFactor + 3*mss`；ProbeBW 且 own<minRTT 时按 `bw*(minRTT+own)`；Startup 且 trip>minRTT 时额外加他人队列一份 BDP；bw=0 或（未 pathSampled 且小于 initCwnd）→ initCwnd；下限 4*mss。
- `cwnd()`（1008）= `out() + unheard()`，`unheard=bw*back*lossFactor`（1014，回程时延里已到达未报告的字节）。
- `maxFilter`（1139-1177）：10 槽环，每槽记 (round, 该轮最大样本)，`get()`=窗口内最大（`round-槽round<10`）；`scale` 全乘（giveWay）；`reset` 清空后单样本（knee/overrun/retreat）。

### 2.8 chance.go 与 lengths.go（统计工具）

chance.go：`LossAlarm=5e-4`（13）。`BinomRow(row,n,q)`（20-41）从众数向外递推二项分布行（negligible=1e-15 截断，logFactorial 查 1200 表或 Lgamma）；`TooMany(n,k,q)`（67-70）：`k-nq>0` 且超 2σ 且尾概率 <5e-4；`TooFew` 对称；`AtLeast(n,k,q)`（75-85）尾概率（选短边算）；`moreThan(n1,k1,n2,k2)`（106-125）Fisher 精确检验单侧 p 值。Rust 移植需 `lgamma`（可用 `statrs` 或自带 Lanczos；注意与 Go `math.Lgamma` 的数值一致性不要求逐位，只要求判定一致，边界用例要测）。

lengths.go：探测「某长度以上/某长度段整段被过滤」。32 字节一步、64 步（至 2048）（46-55：`lengthStep=32, lengthDoubt=1e-9, lengthReports=3, lengthFew=4`）。`add(bytes, early)`（60-69）分 tells/early 两组记每步 {n,least,most,bytes}；`came(bytes)`（72-80）清除该步及以下怀疑、更新 passes/drops；`judge(lost,lostBytes)`（85-121）：先 `tooLong`（177-223，找「从某长度起无一到达」，KL 散度式似然 `u=n*(xlog(share,pass)+xlog(1-share,1-pass)) > -ln(1e-9)` 且 ≥3 份报告）再逐歩判定 gone（≥3 份报告且连续全丢概率 <1e-9）；`doubt`（126-148）单份报告的廉价怀疑（最长步 ≥4 包全丢而其他到达）；`among`（153-173）由丢失包数/字节数反推某步最多/最少丢了几个。输出经 Sample.Vanished/Suspect、View.Passes/Drops 给 sizing 层躲窗口。

### 2.9 View 输出（view.go:9-62）

`View` 是发送方/选路/scorecard 的统一读数：RTT 组（SRTT/RTTVar/LastRTT/MinRTT/Queue/Stood/Out/OutLeast/OutKnown）、OwnLoss（带 +1/+2 平滑：`(own.sent-own.recv+1)/(own.sent+2)`，89 行）、InFlight/Since/Heard、Window/First/Pacing/Bandwidth/BDP/MSS/ProbeRTT、Delivered/At、Fated/Lost/OwnFated/OwnLost、Passes/Drops、Mode/Round/Filled/Steady(=ProbeBW)/Sought/Sampled/Told/LimitedUntil/LossFactor/LossBelow/LossAt/LossKnown/Overdriven(=congested)/Knee/Resume/Keep、Scarce/Left（Lend 信用余量）。

### 2.10 Pacer（pacer.go）

令牌桶，非并发安全，一发送 goroutine 一个（7-21）。状态 `tokens f64, maxBurst f64, last, held bool` + 可注入时钟/睡眠（测试用）。

- `NewPacer(maxBurst)`（39-44）：≤0 → 64KiB。
- `burstAllowance=2ms`（35）：桶深按时间计 `depth=min(rate*2ms, maxBurst)`，且不小于当前数据报长（低速稀疏流不被误扣）。
- `Pace(rate, n, maxWait) (drop bool)`（59-94）：rate≤0 直接放行。先按真实流逝时间补 token 并截断到 depth；token≥n 则扣减放行（held=false）；否则 held=true，`wait=(n-tokens)/rate`，`wait>maxWait` → drop=true（宁丢不排队）；否则 sleep(wait)，醒后按**实际**流逝补 token 再扣 n（睡眠过冲的收益留给后续包，上限 depth；进程被调度走的几十 ms 不补）。
- `Held()`（25）：上一包是否被扣/被丢 → 调用方据此 `Estimator.Held()`。
- `Spend(n)`（98）：额外扣 token（超出 Pace 放行量的部分）。
- 调用方参数（relay）：`NewPacer(0)`，`maxPaceWait=50ms`（relay/relay.go:272），rate 取 `link.PacingRate()`。

Rust 注意：`sleep` 在 async 运行时里应换成定时器等待，但语义（等或丢、过冲补偿、depth 截断）必须保留；纯同步线程则可照抄。


---

## 3. report：上线报告字段与节奏 + 本地 scorecard

「report」有两层，不要混：(A) 线上报告 = frame 的 FieldReport/FieldBrief 字段，喂 cc.Ack；(B) `internal/report` 包 = 本地 scorecard 累积/评分，不上线。

### 3.1 线上报告字段（frame.go:57-131, 133-204, 577-586）

`frame.Ack{Path u8, Ctr u64, Packets u64, Bytes u64, RecvAt u64(µs, 报告方时钟), Hold u32(µs), Came [2]u64}`（578-586）。`Came` = 截至 Ctr 的最近 128 包到达位图（最新包在第一个 u64 最低位），仅 Source/Repair 路径带；全零表示不带（appendCame 省略，144-149）。

| 形式 | tag | 值长 | 布局（大端） |
|---|---|---|---|
| FieldReport | 0x01 | AckLen=37（+CameLen=16） | `path u8 \| ctr u64 \| packets u64 \| bytes u64 \| recvAt u64 \| hold u32 [\| came 2×u64]`（64-67, AppendAck 134-142, ParseAck 191-204） |
| FieldBrief | 0x05 | BriefLen=17（+16） | `path u8+ctr u24 \| packets u24+bytes 高字节 \| bytes 低 24 \| recvAt u24 \| hold u24 [\| came]`，各数只带低字节，读端用 `Near(by, low, bits)`（185-188）按已知近似值还原；hold 饱和值 0xFFFFFF 还原为 MaxUint32（159-182）。双方都声明 CapBrief 才用 |

换算到 cc.Ack：`Number` 不在线上——由接收方按路径包号计数推导（cc.Ack.Number，cc.go:122）；`RecvAt/Hold` µs → Duration。

发送节奏（frame.go:57-62, 101-104 + 调用方）：

- **按需**：数据报首字节 `FlagWant=0x40`（43-46）=「现在告诉我这条路径到了什么」，不占字节；收到即回一份报告（可搭车在要发的数据报尾部 fields 里，无车则发 TypeNone/keepalive 载体）。
- **周期**：`FieldEvery=0x17` 声明 `u32 µs`（101-104）：声明方包到达期间，对方至少每这么久报告一次；0/未声明 = 只按需。声明走版本化重发直到对方 FieldSeen 确认（59-62）。
- 调用方取值（link/relay，非四包内）：CC/Measure/Autotune 开时要求每 **20ms**（relay/relay.go:276 ackInterval、285-290 ackEvery）；仅选路需要时 **250ms**（link/paths.go:69 ReportEvery）；along 模式 20ms（link/along.go:45）。
- **值得发门控** `worthTelling`（link/fields.go:375-378）：距上份 ≥ every，且（其后到达字节 ≥ 3200，或距上份 ≥250ms）才发——报告开销不超过所报字节的约 1/32，低速路径不被报告本身排队。搭车等待上限 `rideFor=5ms`（link/fields.go:102）。

### 3.2 internal/report 输入字段（card.go:20-63）

```go
type PathSample struct {          // card.go:21-35，一条路径在 link 账本中的样子
    ID uint8; Active, CarriesIn bool   // 承载本端流量 / 也承载对端流量
    MinRTT, SRTT, RTTVar, Queue time.Duration
    Rate float64; Pressed bool         // Pressed=路径压满时测得，否则为见过的最高
    LossOut float64; OutKnown bool     // 修复前出向丢包
    LossIn float64; InKnown bool       // 修复前入向丢包
    Came, Went uint64                  // 累计收到字节 / 对端计数的本端字节
}
type Sample struct {              // card.go:38-45，一次观测
    At time.Time; Paths []PathSample; Silent bool  // Silent=所有路径问而不答
    Sent, Delivered, Recovered uint64  // 对端发出数据报 / 到达 / 修复重建（stream 不计）
    Window sizing.Window               // 丢弃窗口 [Lo,Hi]
}
type HopSample struct { Hop int; MinRTT; Loss float64; BtlBw float64; Win sizing.Window } // 49-55，链式中继逐跳
```

### 3.3 累积与渲染（card.go:79-295）

- `New(now)` 开新卡；`Observe(s)`（101-152）喂样本，注释要求**约每秒一次**（3-8, 99-100）。首样本只作计数基线；相邻样本间隔内按上一状态计 tally（§3.4）；Sent/Delivered/Recovered 用增量累加，计数回退（新 session）按从 0 计（`counted` 181-186）；Silent 上升沿计一次 silence。
- 每路径累积 `pathAcc`（66-77）：样本数/Active 数、MinRTT 最小、SRTT/RTTVar/Queue 求和（渲染取均值）、pressed/seen Rate 分别取最大、LossOut/LossIn 按已知样本求和取均值、Came/Went 增量总量与单秒峰值（增量/间隔，`counterDelta` 回退记 0，188-193）。
- `ObserveHops`（156-178）：逐跳 MinRTT 最小、BtlBw 峰值、Loss/Window 取最新。
- `Render(now)`（196-267）：文本 scorecard——每路径一行（own MinRTT、本端 queue 均值、±RTTVar、速率「压满测得/至少」）+ came/went 峰值与均值 Mbit/s + 修复前双向丢包%；数据报到达/重建/修复后与修复前丢失%；可用率与 silence 次数/总时长；window 显示为 IP 总长 `[Lo+28, Hi+28]`；逐跳段（renderChain 271-295）；末行 SCORE。无样本/无 RTT 测量时有专门文案。
- 调用方节奏（relay/relay.go:2660-2711 watchLoop）：有新闻时观测、至多每秒一次；`Report` 间隔（配置，0=关）到期 Render 并开新卡，结束时再 Render 一次。Recent 则每次观测都喂。

### 3.4 评分（score.go）

- `stateOf(s)`（34-55）：Active 路径的 `delay=mean(SRTT+4*RTTVar)`（RFC6298 超时量）；`loss=1-(1-mean LossOut)(1-mean LossIn)`（出向取 Active、入向取 CarriesIn，仅已知样本）；known=有 Active 且 SRTT>0；silent 直传。
- `tally{up, down, delay, loss}`（22-25）按状态持续时长加权：silent 计 down，known 计 up 并累加 delay*secs、loss*secs（58-66）。
- `score()`（69-75）：`cost = delay/LeastDelay + loss/LeastLoss + 100*down`；`points = round(max(100 - cost/(up+down), 0))`。标尺来自 link 选路最小差异：`LeastDelay=15ms`、`LeastLoss=0.01`（link/paths.go:43-48，lossMarginAbs=0.02 之半）——即每 15ms 应答时延扣 1 分、每 1% 往返丢包扣 1 分、断流时间 0 分。up+down=0 时 ok=false。
- `Recent`（77-117）：最近 **2 分钟**（`recent=2min`，88）的滚动分；`Observe` 保留窗口前最后一个状态作起点，`Score(now)` 按区间截断加权。带 Mutex（Card 本身不带锁，单 goroutine 使用）。

---

## 4. reorder（reorder.go）

目的（3-14）：多链路摊开导致内层数据报乱序，内层 TCP 会误判丢包；按发送 seq 重排。序号 u32 模 2^32 比较；Buffer 非并发安全。

### 4.1 状态与构造

`Buffer{start, head u32; ring []slot; mask u32; held int; span u32; since time.Time; hold Duration; late Duration; skipped map[u32]time; skipOrder []u32}`（26-39）；`slot{payload []byte, at time, full bool}`（19-23），seq s 的槽位 `ring[s&mask]`。

`New(start, depth, hold)`（46-55）：ring 深度向上取 2 的幂、下限 8；hold 下限 1ms；head=start。调用方默认（relay/relay.go:242-256, 320-325）：start=0（每 link 从 0）、depth=256、hold=40ms（> FEC flush 25ms，等重建填洞）、`AcceptLate(1s)`。

### 4.2 逻辑

- `Push(seq, payload, now, emit)`（61-98）：`d=seq-head`（u32 回绕算术）。
  - d==0：立即 emit，head++，span--（若 >0），`retire` 连带交付后续连续槽。
  - `int32(d)<0`（已越过）：若在 skipped 表中则删表项，距跳过 ≤late 时迟到交付一次；否则丢弃（重复/太旧）。
  - d>0 且 `d>=len(ring)`：`skipTo(seq-len(ring)+1)` 强行推进 head（沿途有的交付、缺的放弃），再递归 Push。
  - 否则入槽（槽满=重复，丢弃）；首个 held 记 `since=now`；`span=max(span, d+1)`。
- `Deadline()`（103-108）：held>0 时 `since+hold`，否则零时间。调用方据此设定时器。
- `Release(now, emit)`（113-121）：到期（`now-since>=hold`）则跳过 head 缺口到下一个有包处 `skipTo`，循环处理后续缺口（各自 since 已到期才继续）；未到期什么都不做。**只等 head 一个**：hold 从「head 之后第一个包到达」起算，不是每个缺口各等一份。
- `skipTo(to, now, emit)`（153-172）：走 span 内槽位，有包先 `noteSkipped(gap, seq)` 再 emit，缺口段记 skipped；最后 `noteSkipped(gap, to)`，head=to，retire。
- `retire(emit)`（176-200）：head 槽连续有包则逐个交付；held 清零则 span/since 清零；否则 since 更新为仍 held 中最早到达时刻（下一个 head 的等待起点）。
- `AcceptLate(window)`（131-138）：window≤0 关闭迟到交付并清表；>0 开启。`noteSkipped`（205-229）：只记最近 `4*len(ring)` 个被跳过 seq，且过期（>late）即忘，skipOrder 维护 FIFO 上限。
- `Pending()`（124）=held；`Reset()`（143-148）：head 回 start、清 ring/skipped（重握手时调用，防新低序号被当旧包）。

Rust 移植注意：emit 回调借用 payload——Go 是原样传出入参切片；Rust 用 `impl FnMut(&[u8])` 或返回 `Vec<Bytes>` 均可，但要保证交付顺序与「同一次 Push 内 head 先行、retire 跟随」一致；payload 所有权建议 `Bytes`/引用计数避免拷贝。

---

## 5. frame：编解码常量与规则（frame.go / reasm.go）

### 5.1 首字节与尾部 fields

- 明文首字节：低 6 位类型（`typeBits=0x3F`），高两位为数据报级标志（37-49）：`FlagFields=0x80`（帧+padding 之后有 fields，末尾 u16 大端为 fields 总长）、`FlagWant=0x40`（要报告，§3.1）。
- field 格式：`tag u8 | length u8 | value[length]`，值 ≤255 字节（AppendField 超限 panic，259-266；Rust 应返回错误而非 panic，但线上行为等价：不产生这种 field）。未知 tag 按长度跳过（51-54）。`NextField` 截断返回 ok=false（270-275）。
- `Split(plain)`（228-246）：拆 (body, fields, want)；body 首字节清标志位（**原地改写 plain[0]**，Rust 移植注意别名语义）；fields 长度越界 → `ErrFields`；空 → `ErrShort`。`Join(body, fields)`（250-257）拼新切片并置 FlagFields，不改原 body。
- 声明类 fields（FieldDeclLo..Hi = 0x10..0x1A，117-118）：值以 u16 版本开头，变更时发送、重发至对方 FieldSeen 点名该版本为止（59-62）。

field tag 表（63-119）：

| tag | 名 | 值布局 |
|---|---|---|
| 0x01 | FieldReport | §3.1，37B(+16) |
| 0x02 | FieldSeen | n×(tag u8 \| version u16) |
| 0x03 | FieldWantHops | 空 |
| 0x04 | FieldHops | n×13B（HopLen=122 行）：hop u8 \| rtt u16 ms \| loss u16/65535 \| rate u32 kbit/s \| winLo u16 \| winHi u16 |
| 0x05 | FieldBrief | §3.1，17B(+16) |
| 0x10 | FieldFEC | redundancy u16 \| lossQ16 u16 \| flags u8（FecCfg*，360-378：HARQ=1, Rest=2, Keep=4, Wide=8） |
| 0x11 | FieldShape | winLo u16 \| winHi u16 \| maxWire u16 |
| 0x12 | FieldCarry | u8 最大并发路径（0=不限） |
| 0x13 | FieldPorts | n×port u16（MaxPorts=64，499 行） |
| 0x14/0x15 | FieldAddrs4/6 | n×(addr 4/16B \| bits u8) |
| 0x16 | FieldPlace | 另一 session 的密封数据报（会话迁移） |
| 0x17 | FieldEvery | u32 µs 报告周期（§3.1） |
| 0x18 | FieldHave | u64 \| u32（mesh 摘要） |
| 0x19 | FieldFrom | len u8 \| addr \| port u16 |
| 0x1A | FieldCredit | n×(path u8 \| packets u16) |

### 5.2 帧类型与布局（大端；10-25 行总表，277-318 常量）

| type | 名 | 头长 | 布局 |
|---|---|---|---|
| 0x00 | TypeNone | 1 | 无帧，仅载 fields，padding 为零 |
| 0x01 | TypeData | DataHdr=7 | realLen u16 \| seq u32 \| data[realLen] \| pad |
| 0x02 | TypeFrag | FragHdr=13 | msgID u16 \| seq u32 \| off u16 \| total u16 \| fragLen u16 \| data \| pad |
| 0x03 | TypeKeepalive | 1 | pad；或 body 首字节 KeepMoved=1+sid u32 / KeepOver=2+anew u8（380-390） |
| 0x04 | TypeProbeReq | 6 | gen u32 \| n u8 \| n×(size u16, count u8) \| pad |
| 0x05 | TypeProbe | 7 | gen u32 \| size u16 \| pad |
| 0x07 | TypeFecData | FecDataHdr=7 | gen u32 \| idx u16 \| 内层帧（不再 padding） |
| 0x08 | TypeFecRepair | FecRepairHdr=13 | gen u32 \| k u16 \| e u16 \| seed u32 \| coded[e] \| pad |
| 0x0D | TypeNack | NackHdr=2 | n u8 \| n×(gen u32 \| have u16 \| try u8)=7B/条 \| pad |
| 0x0E | TypeKEM | KEMHdr=9 | kind u8 \| n u8 \| idx u8 \| seed u32 \| len u8 \| data[len] \| pad；kind 1..5（396-402） |
| 0x0F | TypeStream | StreamHdr=7 | realLen u16 \| token u32 \| data \| pad |
| 0x11 | TypeMap | MapHdr=1 | msgs（各自带长，零尾结束）\| pad |
| 0x12 | TypeVia | ViaHdr=12 | realLen u16 \| node [8]byte \| how u8 \| datagram \| pad；how 位 ViaToMaker=1, ViaPassedOn=2, ViaOutsider=4, ViaKept=8（328-333） |
| 0x13 | TypeStreamShort | StreamShort=2 | token u8（低字节）\| data（无长无 pad） |
| 0x14 | TypeDataShort | DataShort=4 | seq u24 \| data |
| 0x15 | TypeFecDataShort | FecDataShort=4 | gen u16 \| idx u8 \| 内层帧 |
| 0x16 | TypeFecRepairShort | FecRepairShort=5 | gen u16 \| k-1 u8 \| idx u8 \| coded（e=剩余长） |
| 0x17 | TypeSource | SourceHdr=4 | n u24 \| 内层帧 |
| 0x18 | TypeRepair | RepairHdr=5 | last u16 \| how u16 \| coded \| pad（零尾不改变解码） |

注意 0x06、0x09-0x0C、0x10 未用（Parse 返回 ErrType）。短形式仅对声明 Cap312 的对端使用（305-312 注释）：序号/token/gen 只带低字节，读端靠上下文还原；FecRepairShort 不带 seed。`TypeOf`（207-223）把短形式映射回长形式类型；`Parse` 保留 `Frame.Short=true` 且字段为截断值。

`Frame` 结构（428-451）：`Type, Short, Data（别名入参切片）, Seq, Num（Source/Repair 序号）, How, MsgID/Off/Total, Gen/ProbeSize/Specs, FecGen/FecIdx/FecK/FecE/FecSeed, Nacks, KEMKind/KEMN/KEMIdx/KEMSeed, Token, Keep, Node`。辅助结构 `NackEntry{Gen,Have,Try}`（408-412）、`ProbeSpec{Size,Count}`（415-418）。

### 5.3 编码规则（453-688）

- 通则：`padTo` 为明文目标长，实际长 `max(padTo, 头+数据)`，不足补零（zeroPad 453-458）；padding 在 AEAD 内不可见，sizing 层靠总长躲丢弃窗口（3-8）。**padTo 小于必需长不是错误**（自动抬高），`ErrPadSize` 实际未被这些 Build 使用。
- 长度上限错误 `ErrBounds`：Data/Frag/Stream/Via 数据 >0xFFFF；Frag `off+len>total`；ProbeReq specs>255；Nack entries>255；KEM data>255。
- 例外不 padding：FecData（内层已 sized，550-559）、四个短形式（590-604，截断写低字节：token u8、seq u24、gen u16、k-1 u8）、PutSource 原地写头（607-609，调用方预留 4B）。
- AppendStream/AppendVia 是往 dst 追加版（619-632/659-668），padTo 相对本帧而非 dst 全长（`zeroPad(b, len(dst)+padTo)`）。
- BuildKeepMoved 固定 6B（503-505）；BuildKeepOver `3+pad` B（509-515）；BuildMap 零尾结束（653-655）；BuildRepair padTo 同通则（612-616）。

### 5.4 解码规则（691-866）

- 空 → `ErrShort`；未知 type → `ErrType`；头截断 → `ErrShort`；声明长度越界（realLen/fragLen/e/nack 条数/KEM len/Via realLen 超出剩余，或 Frag `off+n>total`）→ `ErrBounds`（420-425 四个哨兵错误 + ErrFields 55 行）。
- Data/Frag/Stream/KEM/Via/FecRepair 按声明长度切 Data，尾部 padding 忽略；FecData/Map/Source/Repair/短形式 Data 取剩余全部（内层帧由调用方再 Parse）。
- Keepalive 宽容解析：≥6B 且 plain[1]==1 → KeepMoved+Token=sid；≥3B 且 plain[1]==2 → KeepOver+Token=anew；否则纯 keepalive（720-728）。
- Source 的 Num：`BE u32 & 0xFFFFFF`（首字节类型位被掩掉，857 行）；Repair Num=last u16、How u16。
- Parse 不处理 FlagFields/FlagWant——必须先 `Split` 再 Parse body（首字节已清标志）。

### 5.5 FRAG 重组（reasm.go）

`Reassembler{msgs map[u16]*partial, cap}`，`partial{seq u32, buf []byte, covered []bool, got int}`（9-19）。`NewReassembler(maxInFlight)` ≤0 → 512（23-28）。

`Push(f Frame) ([]byte, bool)`（32-71）：非 Frag 忽略；Total==0 立即完成（空数据报）并删同 MsgID 旧 partial；partial 身份 = (MsgID, Seq, Total) 三者，任一不符视为新消息覆盖（防 MsgID 回绕串话）；`off+len>total` 丢弃；逐字节 covered 去重计数（重复分片不重复计）；got≥Total 时删表并返回完整 buf。超 cap 时任意淘汰一个未完成消息（evict 73-81，Go map 迭代序随机；Rust 用 HashMap 同样任意淘汰即可，但注意可能淘汰刚建的——上游行为如此，移植保持等价即可，不必更聪明）。无超时清理，靠 cap  bound 内存。

---

## 6. 移植优先级与简化版建议

原则：**线上兼容的东西（frame/field/report 布局、reorder 语义）必须逐字节/逐语义等价；cc 是本地决策，可先简化再逼近**，但简化会直接体现在高延迟丢包线路（如 300ms+丢包）上的吞吐与队列上——那正是这套 cc 存在的理由，简化版只适合先通链路。

### P0 必须等价（先做，照抄）

| 项 | 依据 | 说明 |
|---|---|---|
| frame 全部类型编解码 + Split/Join + field TLV | frame.go 全文 | 与 Go 端互通的前提；用 frame_test.go(222 行) 案例做黄金向量 |
| FieldReport/FieldBrief 编解码 + Near 还原 | frame.go:133-204 | Brief 的截断/饱和细节易错，单独测 |
| reorder Buffer 全部语义（含 AcceptLate/skipTo/retire） | reorder.go 全文 | 纯逻辑、无依赖，照抄后用乱序序列做属性测试 |
| Reassembler | reasm.go 全文 | 同上 |
| Pacer | pacer.go 全文 | 98 行，语义（等/丢/过冲补偿/depth）照抄 |
| Estimator 骨架：OnSend/OnAck 的 RTT/queue/速率样本/丢包账 | cc.go:294-712 | 这是 Rate 的输入面，tag/phase 归属先保留，哪怕 Rate 先简化 |
| Rate 骨架：四模式 + gain 表 + pacingRate/cwnd 公式 + maxFilter + lossFactor | rate.go:140-205, 349-424, 876-881, 996-1177 | 标准 BBR 骨架 + 随机丢包补偿，是吞吐下限 |

### P1 简化版可先行（留接口，后补）

| 项 | 简化法 | 代价 |
|---|---|---|
| knee 判定 judgeCycle + mood | 先不做：knee 恒 0，probe 固定 over=0.25 | 遇 policer 型限速会长期超发丢包（上游注释：3-9% 持续丢失，rate.go:676-678） |
| giveWay | 先不做 | 多流共享时队列站立、后到流抢份额慢 |
| beside | 先不做（Unsaid 一律 app-limited 或一律不） | 通话/游戏旁路时 Startup 抢队列或爬升慢 |
| Careful Resume | 先不做（每次冷启动 Startup） | 230ms 路径每次传输头 2s 爬升（resume.go:7-9） |
| lengths（Vanished/Suspect） | 先返回 0 | sizing 层少一个躲窗口信号；不影响 cc 主环 |
| againOnLine/overrun/topOpen | 先只做 checkFullPipe+checkStartupQueue | 随机丢包路径 Startup 可能早停在低速；policer 路径超发多轮 |
| ProbeBW probeRose 连续探速 | 先固定 8 轮周期 | 低估后恢复慢（上游例：7→12 Mbit/s 用 8s，rate.go:963-964） |
| report scorecard/Recent | 先只做 Recent 评分或全不做 | 仅本地观测/选路参考，不影响数据面；Render 文案可后补 |
| chance.go | 先只做 TooMany（pastLine 用）；BinomRow/AtLeast 按需 | Fisher moreThan 随 againOnLine 一起后补 |
| Estimator 的 Marks/Lend/Outstanding/Out | 按调用方需要再加 | 选路/信用逻辑不在 stream 主环时可延后 |

### P2 后补（等价性细节）

- `held()` 立即 ProbeRTT、minRTT 跳变检测、thirds 采样、qProbe/queues/keep 补队列 gain——都是实测调出来的修正，简化版跑通后按真实线路日志逐个加回，并保留上游注释里的故障场景作回归用例。
- rng 起始 cycleIdx、evict 任意淘汰等非确定行为：保持「不确定但有界」即可，不必复现 Go 的随机序列。
- 时间源：Go 全程 `time.Time/time.Duration`（单调时钟）；Rust 用 `Instant` + `Duration`，RecvAt/Hold 的 µs 换算在 frame↔cc 边界做一次。注意 cc 内部多处用 `time.Duration` 存「时钟读数差」（owd 可为负），Rust `Duration` 无符号——owd/queue/out 等需用 `i64` 纳秒或 `signed` 包装，这是移植最容易踩的坑。
- 浮点：bw/rate/fate 全 f64，字节计数 u64；`int` 截断点（bdp/out/cwnd 的 `int(...)`）在 Rust 用 `as i64/usize` 时注意负值与溢出，上游靠 inflight 等非负假设。

### 建议的 Rust 模块划分

```
frame.rs      // 类型/field/编解码/Reassembler（P0，纯函数+小状态）
reorder.rs    // Buffer（P0）
cc/mod.rs     // Estimator + View + Offer 等接口
cc/rate.rs    // Rate 状态机（P0 骨架，P1 项以 feature/空实现占位）
cc/pacer.rs   // Pacer（P0）
cc/resume.rs  // Careful Resume（P1）
cc/lengths.rs // 长度探测（P1）
cc/chance.rs  // 二项/Fisher（P1，先 TooMany）
report.rs     // Card/Recent（P1，本地观测）
```

验证顺序建议：frame 黄金向量（对 Go 编码结果逐字节比）→ reorder/reasm 乱序属性测试 → Estimator 喂录制的 Ack 序列比对 View → Rate 在模拟链路（固定带宽/RTT/随机丢包/policer 四场景）比对 pacing 曲线 → 真机高延迟丢包线路。
