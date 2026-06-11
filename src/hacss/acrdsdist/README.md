# Distributed ACRDS Implementation Notes

本文档用于快速对照论文 `Rondo_MPC-5-22.pdf` 的 Fig. 4: `ACRDS for node P_i`，理解本目录新增的分布式 ACRDS 测试版本。

原始单机版本仍保留在 `src/hacss/acrds.go`。分布式版本放在本目录，不替换原文件。

## 日志在哪里

我最近一次本地 4 节点分布式测试是通过 shell 重定向 stdout/stderr 得到日志的：

```bash
/tmp/acrds0.log
/tmp/acrds1.log
/tmp/acrds2.log
/tmp/acrds3.log
/tmp/acrds_client.log
```

TRIO 调用 ACRDS 时的最新 Reti-ConstMVBA 版本测试日志在：

```bash
/tmp/trio_iacs0.log
/tmp/trio_iacs1.log
/tmp/trio_iacs2.log
/tmp/trio_iacs3.log
/tmp/trio_iacs_client.log
```

这组日志不是项目自动固定生成的文件，而是测试命令显式重定向出来的。

项目自带 `src/logging/log.go` 也可能写仓库内日志：

```text
<repo>/var/log/<node-id>/<YYYYMMDD>_Normal.log
<repo>/var/log/<node-id>/<YYYYMMDD>_Eva.log
<repo>/var/log/<node-id>/<YYYYMMDD>_Error.log
```

其中 `NormalLog` 通常受 `etc/conf.json` 的 `verbose` 控制。当前 `verbose=false`，
所以完整过程主要看 `/tmp/acrds*.log`。

ACRDS 完成时还会强制写一条 `EvaluationLog`，所以本次也生成了：

```text
var/log/0/20260528_Eva.log
var/log/1/20260528_Eva.log
var/log/2/20260528_Eva.log
var/log/3/20260528_Eva.log
```

## 如何重新跑分布式测试

在仓库根目录执行：

```bash
mkdir -p bin
go build -o bin/server src/main/server.go
go build -o bin/client src/main/client.go

./bin/server 0 > /tmp/acrds0.log 2>&1 &
./bin/server 1 > /tmp/acrds1.log 2>&1 &
./bin/server 2 > /tmp/acrds2.log 2>&1 &
./bin/server 3 > /tmp/acrds3.log 2>&1 &

sleep 2
./bin/client 100 6 2 2 > /tmp/acrds_client.log 2>&1
```

其中 `client 100 6 2 2` 的含义是：

- `100`: client id。
- `6`: 新增的 distributed ACRDS test 类型。
- 第一个 `2`: 请求 ACRDS 输出的普通 degree-t share 数量 `N=2`。
- 第二个 `2`: 请求 ACRDS 输出的 double-share 数量 `B=2`。

检查四个节点是否完成：

```bash
grep -h "ACRDS distributed instance 0 complete" /tmp/acrds0.log /tmp/acrds1.log /tmp/acrds2.log /tmp/acrds3.log
```

## 最近一次测试摘要

四个节点都完成了：

```text
[ACRDS] ========== ACRDS distributed instance 0 complete ==========
[ACRDS] ========== ACRDS distributed instance 0 complete ==========
[ACRDS] ========== ACRDS distributed instance 0 complete ==========
[ACRDS] ========== ACRDS distributed instance 0 complete ==========
```

四个节点的关键共识结果一致：

```text
Fig. 4 Lines 01-03: requested N=2 B=2; eN=1 eB=1; |CS|=3
Fig. 4 Lines 11-12: |S_i|=4, invoke archived Reti constmvba with S_i=[0 1 2 3]
Fig. 4 Line 13: archived Reti constmvba decided CS=[0 1 2]
Fig. 4 Lines 14-21: derived output: ordinary=2 double-t=2 double-2t=2
```

## 代码入口

### Client 入口

文件：`src/main/client.go`

新增 type `6`：

```text
client [id] 6 [N] [B]
```

它调用 `src/client/client.go` 的 `SendTestACRDSRequest(N, B)`，构造一个 `TEST_BLITZ` client request，但 payload 中带：

```json
{"protocol":"acrds","instance":0,"n":N,"b":B,"epoch":0}
```

这样做是为了复用现有 proto 和 client/server 框架，不额外生成 gRPC proto。

### Server / receiver 入口

文件：`src/communication/receiver/receiver.go`

关键点：

- `HandleRequest` 收到 `TEST_BLITZ` 后，先调用 `acrdsdist.HandleClientRequest`。
- 如果 payload 是 `protocol=acrds`，就启动分布式 ACRDS。
- 如果不是 ACRDS，就继续走旧的 Blitz 测试逻辑。
- `BlitzSendByteMsg` 中先调用 `acrdsdist.TryHandleRaw`，识别 ACRDS 控制消息。
- ACRDS 控制消息不是新的 gRPC endpoint，而是复用现有 BLITZ channel。

## Fig. 4 对照表

### Lines 01-03: 初始化 `eN`, `eB`, `S_i`, `CS`, `vdata`

实现位置：`src/hacss/acrdsdist/acrdsdist.go`

相关函数：

- `Start`
- `hacss.ACRDSSourceCounts`
- `protocolState`

代码做的事情：

```text
eN = ceil(N / (t + 1))
eB = ceil(B / (t + 1))
```

然后初始化：

- `S`: 当前节点本地完成的 dealer 集合，即论文中的 `S_i`。
- `CS`: MVBA 输出的 common set。
- `M`: 预计算 Vandermonde matrix，后续 Lines 14-21 用。

最新 Blitz 接口中直接使用论文布局：

```text
regular degree-t slots = sourceN + sourceB
high-threshold zero slots = sourceB
```

### Lines 04-05: 调用每个 dealer 的 Blitz.share

实现位置：`Start`

关键调用：

```go
hacss.InitBlitz(int64(localID), nNodes, sourceN+sourceB, sourceB, verbose)
hacss.Start_Blitz(localID, nil)
```

注意：这里的 Blitz instance id 等于 dealer id，方便 ACRDS 按 `dealer` 收集本地输出。

### Lines 06-07: Blitz 完成后加入 `S_i`

实现位置：`collectCompletedBlitz`

代码不断查询最新 Blitz 模块中的本地输出：

```go
hacss.CollectBlitzOutputsForCS([]int{dealer})
```

当某个 dealer 的 Blitz output 已到达时：

```go
st.BlitzOutputs[dealer] = adaptedOutput
st.S[dealer] = true
```

日志中对应：

```text
Fig. 4 Lines 06-10: dealer d completed locally; |S_i|=...
```

### Lines 08-10: 生成 double-share 的 degree-2t 侧

这是你之前特别指出要严格按论文修正的地方。

实现位置：

- `collectCompletedBlitz`
- `hacss.CollectBlitzOutputsForCS`

最新 Blitz 会给出：

```text
J s_{eN+k}^{(d)} K_t
J 0_k^{(d)} K_2t
```

adapter 直接计算论文 Line 09：

```go
TwoTShares[k] = TShares[sourceN+k] + Zero2TShares[k]
```

本实现额外让 dealer 采样 degree-2t 的 0 sharing：

```go
zeroPoly := cryptolib.GenRPloy(G, 2*t+1, G.Scalar().Zero(), ...)
```

每个节点收到自己的：

```text
J 0_k^{(d)} K_2t
```

最终严格按 Fig. 4 Line 09 做：

```go
corrected2T[k] = tShareOfS_eN_plus_k + zero2TShare[k]
```

也就是：

```text
J es_k^(d) K_2t = J s_{eN+k}^(d) K_t + J 0_k^(d) K_2t
```

不再使用旧代码里的“乘以 share of 1”作为 ACRDS 的 degree-2t 侧。

### Lines 11-13: MVBA 输出 common set `CS`

实现位置：

- `maybeStartRetiConstMVBA`
- `maybeDecideCS`
- `src/hacss/iacsmvba/bridge.go`

当前版本已经替换为项目内嵌的 `third_party/reti/src/mvba/constmvba`：

1. 当 `|S_i| >= 2t+1`，ACRDS 调用 `iacsmvba.StartSetAgreement`。
2. bridge 把论文中的 dealer set `S_i` 转成 Reti constmvba 使用的 0/1 vector。
3. Reti constmvba 内部执行 WRBC + PISA ABA + threshold coin。
4. bridge 读取 `constmvba.QueryValue`，把输出 vector 转回论文中的 common set `CS`。

日志中对应：

```text
Fig. 4 Lines 11-12: |S_i|=4, invoke archived Reti constmvba with S_i=[0 1 2 3]
[Reti-ConstMVBA] Fig. 4 Lines 11-12: start archived Reti constmvba, ACRDS instance=1000, mvba epoch=51000, local S_i=[0 1 2 3], bits=[1 1 1 1]
[Reti-ConstMVBA] Fig. 4 Line 13: archived Reti constmvba decided CS=[0 1 2]
Fig. 4 Line 13: archived Reti constmvba decided CS=[0 1 2]
```

为什么需要 bridge：

- 论文把 MVBA 当黑盒，ACRDS 只关心 `S_i -> CS`。
- Reti constmvba 的输入输出是长度为 `n` 的 0/1 vector。
- 当前项目已有自己的 gRPC/proto，内嵌 Reti 原本也有一套 proto。为了避免双 proto 注册冲突，Reti sender/message 被轻量改成复用当前项目的 `hacss/src/proto/communication`。

### Lines 14-21: Vandermonde 派生最终输出

实现位置：`maybeDeriveOutput`

核心调用：

```go
hacss.DeriveFromCS(
    hacss.CRS_blitz_bt.G,
    cs,
    outputs,
    t,
    requestedN,
    requestedB,
    sourceN,
    sourceB,
    M,
)
```

`DeriveFromCS` 位于原单机 ACRDS 文件 `src/hacss/acrds.go`，这里复用它保证单机版和分布式版的派生逻辑一致。

输出：

- `ordinary`: 普通 degree-t shares。
- `double-t`: double-share 的 degree-t 侧。
- `double-2t`: double-share 的 degree-2t 侧。

日志中对应：

```text
Fig. 4 Lines 14-21: derived output for node i: ordinary=2 double-t=2 double-2t=2
```

## 新增通信字段

文件：`src/message/def.go`

新增：

```go
ACRDS_ZERO2T     = 201
ACRDS_MVBA_INPUT = 202
```

`ACRDS_ZERO2T` 是旧兼容补丁常量；当前最新 Blitz 路径不再发送该消息。

`ACRDS_MVBA_INPUT` 是早期 adapter 留下的兼容常量；当前 Reti-ConstMVBA 版本不再通过 BLITZ channel 广播它。

### `ACRDS_ZERO2T`

旧兼容补丁消息类型。当前 Fig. 4 Lines 08-10 的 degree-2t zero shares 由最新 Blitz 直接输出。

### `ACRDS_MVBA_INPUT`

早期 adapter 中承载节点广播的 `S_i`。当前版本的 Lines 11-13 已由 `src/hacss/iacsmvba/bridge.go` 接管。

## Blitz 自投递修补

旧 `sender.SendToNode` 对本节点会直接 return：

```go
if id == dest { return }
```

这对 ACRDS 有影响，因为 ACRDS 需要每个节点也能获得自己作为 dealer 的 Blitz output。

因此补了三处本地 self-delivery：

- `Start_Blitz` 给自己发 `BLITZ_SHARE` 时，直接调用 `Handle_BLITZSend`。
- `Handle_BLITZSend` 回复自己时，直接调用 `Handle_BLITZReply`。
- `Handle_BLITZReply` confirm 广播给自己时，直接调用 `Handle_BLITZConfirm`。

这不改变网络路径，只是把原本会被 `SendToNode` 跳过的本地消息补回来。

## 快速阅读路线

如果你拿着论文 Fig. 4 看代码，建议按这个顺序：

1. `src/hacss/acrdsdist/acrdsdist.go: Start`
   看 Lines 01-05 的参数、状态、Blitz 启动。

2. `collectCompletedBlitz`
   看 Lines 06-10 中 latest Blitz output 的收集、`S_i` 更新，以及 Line 09 的 double-share 计算。
   看 Lines 06-10 中如何把 Blitz output 加入 `S_i`，以及如何做 Line 09 的加法。

4. `maybeStartRetiConstMVBA`, `maybeDecideCS`, `src/hacss/iacsmvba/bridge.go`
   看 Lines 11-13 如何把论文黑盒 MVBA 映射到 Reti constmvba。

5. `maybeDeriveOutput`
   看 Lines 14-21 如何调用 `DeriveFromCS` 派生最终输出。

6. `src/hacss/acrds.go: DeriveFromCS`
   看具体 Vandermonde matrix 乘法和 padding trimming。

## 当前限制

1. 当前已经直接调用 `third_party/reti/src/mvba/constmvba`，但 Reti constmvba 的全局 epoch 状态仍适合一次跑一个 ACRDS/TRIO 测试 instance。
2. 当前仍使用 `instance id == dealer id` 的收集约定，所以分布式 ACRDS 测试仍适合一次跑一个 ACRDS instance。
3. latest-Blitz Raw output 已保留，但 ACRDS 尚未导出 derived coefficient encodings，因此本实现主要输出 scalar shares，并在注释中标出 Fig. 4 的对应位置。
