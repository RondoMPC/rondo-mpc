# Distributed TRIO Implementation Notes

本文档用于对照 `Rondo_MPC-5-22.pdf` 的 Fig. 6:
`TRIO generates D Beaver triples per invocation for node P_i`。

实现目录：

```text
src/hacss/triodist/
```

TRIO 基于前一步实现的分布式 ACRDS：

```text
src/hacss/acrdsdist/
```

## 如何启动测试

在仓库根目录执行：

```bash
mkdir -p bin
go build -o bin/server src/main/server.go
go build -o bin/client src/main/client.go

./bin/server 0 > /tmp/trio0.log 2>&1 &
./bin/server 1 > /tmp/trio1.log 2>&1 &
./bin/server 2 > /tmp/trio2.log 2>&1 &
./bin/server 3 > /tmp/trio3.log 2>&1 &

sleep 2
./bin/client 100 7 2 > /tmp/trio_client.log 2>&1
```

其中：

- `7`: 新增的 distributed TRIO test 类型。
- `2`: `D=2`，表示本次 TRIO 生成 2 个 Beaver triple share。

检查完成：

```bash
grep -h "TRIO distributed instance 0 complete" /tmp/trio0.log /tmp/trio1.log /tmp/trio2.log /tmp/trio3.log
```

## 最近一次测试摘要

本地 4 server + 1 client 测试已通过，四个节点都输出：

```text
[TRIO] ========== TRIO distributed instance 0 complete ==========
```

关键日志：

```text
[TRIO] Fig. 6 Lines 01-02: invoke ACRDS(2D,D) with D=2, ACRDS instance=1000
[ACRDS] Fig. 4 Lines 11-12: |S_i|=4, invoke archived Reti constmvba with S_i=[0 1 2 3]
[Reti-ConstMVBA] Fig. 4 Line 13: archived Reti constmvba decided CS=[0 1 2]
[ACRDS] ========== ACRDS distributed instance 1000 complete ==========
[TRIO] Fig. 6 Lines 02-04: parsed ACRDS output into 2 triples' a,b,r shares and computed local p vector
[TRIO] Fig. 6 Line 05: broadcast open vector p_i with D=2
[TRIO] Fig. 6 Lines 10-14: output 2 Beaver triple shares ...
```

最新 Reti-ConstMVBA 版本完整日志位置：

```text
/tmp/trio_iacs0.log
/tmp/trio_iacs1.log
/tmp/trio_iacs2.log
/tmp/trio_iacs3.log
/tmp/trio_iacs_client.log
```

EvaluationLog 也会写入：

```text
var/log/0/20260529_Eva.log
var/log/1/20260529_Eva.log
var/log/2/20260529_Eva.log
var/log/3/20260529_Eva.log
```

## Fig. 6 对照表

### Lines 01-02: 初始化并调用 ACRDS(2D, D)

实现位置：

```text
src/hacss/triodist/triodist.go: Start
```

代码做的事情：

```go
acrdsdist.Start(acrdsdist.ClientStartRequest{
    Protocol: "acrds",
    Instance: acrdsInstance,
    N:        2 * D,
    B:        D,
})
```

根据论文，ACRDS(2D, D) 输出：

```text
{Ja_kK_t}_{k=1..D}
{Jb_kK_t}_{k=1..D}
{(Jr_kK_t, Jr_kK_2t)}_{k=1..D}
```

当前代码从 `acrdsdist.QueryOutput(acrdsInstance)` 读取本节点的 ACRDS output。

ACRDS 内部的 Fig. 4 Lines 11-13 已经由 `src/hacss/iacsmvba/bridge.go`
替换为项目内嵌的 `third_party/reti/src/mvba/constmvba`。TRIO 不直接调用 MVBA，而是通过
`ACRDS(2D,D)` 使用这个新的 MVBA 路径。

### Line 02: 解析 ACRDS 输出

实现位置：

```text
parseACRDSOutputAndBroadcastOpen
```

解析方式：

```text
out.TShares[0:D]     -> a shares
out.TShares[D:2D]    -> b shares
out.DoubleTShares    -> r degree-t shares
out.Double2TShares   -> r degree-2t shares
```

这和论文 Fig. 6 Line 02 对齐。

### Lines 03-04: 计算 masked product

实现位置：

```text
parseACRDSOutputAndBroadcastOpen
```

代码对应论文：

```text
p_k^(i) = Ja_kK_t^(i) * Jb_kK_t^(i) - Jr_kK_2t^(i)
```

代码：

```go
product := G.Scalar().Mul(st.A[k], st.B[k])
st.P[k] = G.Scalar().Sub(product, st.R2[k])
```

由于两个 degree-t share 相乘得到 degree-2t evaluation，减去 `Jr_kK_2t` 后，`p_k` 是 `a_k b_k - r_k` 的 degree-2t sharing。

### Line 05: 广播 opening vector

实现位置：

```text
parseACRDSOutputAndBroadcastOpen
```

消息类型：

```go
message.TRIO_OPEN = 301
```

仍复用现有 BLITZ gRPC channel，即 `BlitzSendByteMsg`，避免修改 proto。

广播内容：

```text
(open, i, p_i, vdata)
```

代码结构：

```go
OpenMessage{
    Protocol: "trio",
    Instance: ...,
    ACRDSInstance: ...,
    Source: i,
    D: D,
    VDataDigest: ...,
    P: serialized p_i vector,
}
```

### Lines 06-09: Verified batch opening

实现位置：

```text
handleOpenMessage
acceptOpen
```

论文要求：

1. 检查 `vdata_j = vdata`。
2. 执行 `CoeffCheck(vdata_j)`。
3. 从 vdata 的 encodings 得到 `A_k,j`, `B_k,j`, `R_k,j`。
4. 用随机线性组合执行 batched pairing check。

当前 latest-Blitz Raw output 已保留，但 ACRDS 尚未导出 Fig. 4/6 需要的 derived coefficient encodings，因此当前分布式实现做了可落地的 binding check：

```text
VDataDigest 一致
ACRDS instance 一致
p vector 长度为 D
source 合法
```

代码中已把这个验证块单独隔离在 `acceptOpen`，以后只要 ACRDS 暴露真实 `vdata`，就可以在这里替换为论文的 `CoeffCheck + batched pairing check`。

### Lines 10-14: 插值并输出 Beaver triples

实现位置：

```text
maybeDeriveTriples
lagrangeCoefficientsAtZero
```

当 `|Q_i| >= 2t+1`：

```text
choose J subset Q_i, |J|=2t+1
precompute lambda_j for interpolation at 0
```

对每个 triple：

```text
d_k = sum_{j in J} lambda_j * p_k^(j)
Jc_kK_t^(i) = d_k + Jr_kK_t^(i)
```

代码输出：

```go
BeaverTripleShare{
    A: a_i,
    B: b_i,
    C: c_i,
}
```

这对应论文输出：

```text
(Ja_kK_t^(i), Jb_kK_t^(i), Jc_kK_t^(i))
```

## Client / receiver 入口

### Reti-ConstMVBA bridge

实现位置：

```text
src/hacss/iacsmvba/bridge.go
```

它完成三件事情：

1. 初始化内嵌 Reti 的 `constmvba`、WRBC、PISA ABA 和 threshold coin。
2. 把 ACRDS 的 dealer set `S_i` 转成 Reti 使用的 0/1 vector。
3. 把 `constmvba.QueryValue` 的 vector 输出转回论文中的 `CS`。

为了让归档 Reti 复用当前项目的分布式框架，还做了兼容改动：

- Reti sender/message 复用当前项目的 `hacss/src/proto/communication`，避免两套 `communication.proto` 同时注册。

### Client

文件：

```text
src/main/client.go
src/client/client.go
src/client/txtype.go
```

新增 type：

```text
7 -> distributed TRIO test
```

命令：

```bash
./bin/client 100 7 D
```

### Receiver

文件：

```text
src/communication/receiver/receiver.go
```

新增逻辑：

- `HandleRequest(TEST_BLITZ)` 先检查 TRIO，再检查 ACRDS，再回退 direct Blitz test。
- `BlitzSendByteMsg` 先检查 TRIO control message，再检查 ACRDS control message，再回退 direct Blitz message。

## 关于 MVBA 的直接调用

当前版本已经通过 `src/hacss/iacsmvba/bridge.go` 直接调用：

```text
third_party/reti/src/mvba/constmvba
```

对应接口：

```go
constmvba.InitMVBA(...)
constmvba.StartMVBA(instanceid, epoch, input)
constmvba.QueryStatus(epoch)
constmvba.QueryValue(epoch)
```

为了让它接入当前分布式框架，本实现做了拆解：

- `go.mod` 增加 `replace reti => ./third_party/reti`。
- bridge 把 ACRDS 的 `S_i` 集合转成 Reti 的 0/1 vector。
- receiver 增加 Reti WRBC/ABA/coin/MVBA distribute 的入口映射。
- Reti sender/message 复用当前项目的 `hacss/src/proto/communication`，避免重复注册 `communication.proto`。

## 当前限制

1. TRIO 已按 Fig. 6 的数据流实现分布式版本，但 Lines 07-09 的真实 `CoeffCheck + pairing check` 依赖 ACRDS 暴露 derived `vdata` coefficient encodings；当前 ACRDS 尚未导出这一层。
2. 因此当前 `acceptOpen` 使用 `VDataDigest` 做 ACRDS output binding，并保留清晰替换点。
3. 和 ACRDS 一样，由于当前仍使用 `instance id == dealer id` 的收集约定，测试建议一次只跑一个 TRIO/ACRDS invocation。
