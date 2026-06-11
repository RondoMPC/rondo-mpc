# ACRDS / TRIO Distributed Implementation Guide

本文档整理当前工程中为 `Rondo_MPC-5-22.pdf` 实现的两段论文协议代码：

1. Fig. 4: `ACRDS for node P_i`
2. Fig. 6: `TRIO generates D Beaver triples per invocation for node P_i`
3. 分布式通信框架中的 client/server 接入
4. IACS-main `constmvba` 对论文黑盒 MVBA 的替换

文档目标是让你可以从论文步骤快速跳到代码实现，同时理解每个模块的封装边界。

## 1. 总体模块划分

### 1.1 新增和复用的核心模块

| 模块 | 路径 | 作用 |
| --- | --- | --- |
| 单机 ACRDS 工具函数 | `src/hacss/acrds.go` | 保存 ACRDS 的无网络版实现、source size padding、Vandermonde 生成和 `DeriveFromCS` 派生逻辑。 |
| 分布式 ACRDS | `src/hacss/acrdsdist/acrdsdist.go` | 实现 Fig. 4 的分布式版本，调用最新 Blitz 直接获得 degree-2t zero share、Reti-ConstMVBA、最终派生。 |
| 分布式 TRIO | `src/hacss/triodist/triodist.go` | 实现 Fig. 6 的分布式版本，通过 `ACRDS(2D,D)` 生成 double sharing，再生成 Beaver triples。 |
| IACS-MVBA bridge | `src/hacss/iacsmvba/bridge.go` | 把论文里的 MVBA 黑盒替换为 `IACS-main/src/mvba/constmvba`。 |
| 最新 Blitz | `src/hacss/hacss_blitz.go`, `src/hacss/handler_blitz.go` | 提供 `Start_Blitz` 和本地 Blitz output 收集。它直接生成 regular degree-t slots 和 0 的 degree-2t slots。 |
| 分布式 receiver | `src/communication/receiver/receiver.go` | server 端 gRPC 入口，负责分发 client request、Blitz channel、MVBA WRBC/ABA/coin/distribute 消息。 |
| client 测试入口 | `src/client/client.go`, `src/main/client.go` | 构造 ACRDS/TRIO 测试请求并广播给所有 server。 |

### 1.2 顶层调用链

TRIO 是最终上层协议。一次 TRIO 调用会自动调用一次 ACRDS，ACRDS 内部再调用 Blitz 和 MVBA：

```text
client
  -> SendTestTRIORequest(D)
  -> TEST_BLITZ request with {"protocol":"trio", "d":D}

server receiver
  -> triodist.HandleClientRequest
  -> triodist.Start
  -> acrdsdist.Start with N=2D, B=D
  -> latest Blitz Start_Blitz for dealer commitment
  -> iacsmvba.StartSetAgreement for Fig.4 MVBA
  -> acrdsdist.QueryOutput / QueryCS
  -> triodist open, interpolate, output Beaver triples
```

单独测试 ACRDS 时调用链更短：

```text
client
  -> SendTestACRDSRequest(N,B)
  -> TEST_BLITZ request with {"protocol":"acrds", "n":N, "b":B}

server receiver
  -> acrdsdist.HandleClientRequest
  -> acrdsdist.Start
  -> latest Blitz regular/zero2t slots + Reti-ConstMVBA + DeriveFromCS
```

## 2. Fig. 4 ACRDS 实现

ACRDS 分布式实现位于：

```text
src/hacss/acrdsdist/acrdsdist.go
```

它输出本节点的：

```go
hacss.ACRDSLocalOutput
```

其中包含：

- `TShares`: 普通 degree-t shares
- `DoubleTShares`: double sharing 的 degree-t 侧
- `Double2TShares`: double sharing 的 degree-2t 侧

### 2.1 ACRDS public API

`acrdsdist` 对外暴露的主要函数：

```go
func InitFromConfig(rid string)
func HandleClientRequest(raw []byte) bool
func TryHandleRaw(raw []byte) bool
func Start(req ClientStartRequest) error
func QueryOutput(instance int) (hacss.ACRDSLocalOutput, bool)
func QueryCS(instance int) ([]int, bool)
```

封装含义：

- `InitFromConfig`: server 启动时初始化本节点 id、`n`、`t`、日志配置。
- `HandleClientRequest`: 识别 client 的 `{"protocol":"acrds"}` 请求。
- `TryHandleRaw`: 识别复用 Blitz channel 传输的 ACRDS 控制消息。
- `Start`: 本节点完整执行 Fig. 4。
- `QueryOutput`: 给 TRIO 或测试读取 ACRDS 输出。
- `QueryCS`: 给 TRIO 或测试读取 MVBA 决定的 common set。

### 2.2 Fig. 4 Lines 01-03: 初始化、padding、Vandermonde

入口代码：

```go
func Start(req ClientStartRequest) error
```

对应实现内容：

1. 读取请求的 `N` 和 `B`。
2. 调用 `hacss.ACRDSSourceCounts(req.N, req.B, t)` 计算 padded source 数量：
   - `sourceN`
   - `sourceB`
3. 调用最新 Blitz 初始化：
   - `hacss.InitBlitz(int64(localID), nNodes, sourceN+sourceB, sourceB, verbose)`
   - `hacss.SetEpoch(req.Epoch)`
4. 预计算 Vandermonde matrix：
   - `hacss.GenerateVandermondeMatrix(hacss.CRS_blitz_bt.G, t+1, 2*t+1)`

日志对应：

```text
[ACRDS] [phase=Fig. 4 Lines 01-03 ...]
```

### 2.3 Fig. 4 Lines 04-05: 调用 Blitz.share

ACRDS 调用最新 Blitz 模块。

关键调用：

```go
hacss.Start_Blitz(localID, nil)
```

当前实现中，每个节点都作为 dealer 启动自己的 Blitz dealer instance。ACRDS 这里使用 `localID` 作为 `Start_Blitz` 的 instance id，便于按 dealer id 收集本地输出。

日志对应：

```text
[ACRDS] [phase=Fig. 4 Lines 04-05 ...]
```

### 2.4 Fig. 4 Lines 08-10: 从最新 Blitz 读取并添加 degree-2t 的 0 share

这是关键点：论文这里不是乘以 share of 1，而是直接加一个 degree-2t 的 0 sharing。最新 Blitz 已经直接生成这些 0 的 degree-2t slots，因此 ACRDS 不再额外发送 `ACRDS_ZERO2T` 消息。

实现函数：

```go
func collectCompletedBlitz(st *protocolState)
func hacss.CollectBlitzOutputsForCS(cs []int) ([]hacss.BlitzLocalOutput, bool)
```

Blitz 输出布局：

1. `Blitz_N = sourceN + sourceB` 个 regular degree-t slots。
2. `Blitz_B = sourceB` 个 high-threshold zero slots，常数项为 0、degree 为 `2t`。

接收方在 `collectCompletedBlitz` 中等待一个条件：

1. 最新 Blitz 已经输出 dealer `d` 的本地 shares。

然后计算：

```go
base.Zero2TShares[k] = [0_k]_{2t}
base.TwoTShares[k]   = base.TShares[st.SourceN+k] + base.Zero2TShares[k]
```

这对应论文里的：

```text
J es_k^(d) K_2t = J s_{eN+k}^(d) K_t + J 0_k^(d) K_2t
```

日志对应：

```text
[ACRDS] [phase=Fig. 4 Lines 08-10 ...]
[ACRDS] [phase=Fig. 4 Lines 06-10 ...]
```

### 2.5 Fig. 4 Lines 06-10: 形成本地完成集合 S_i

实现函数：

```go
func collectCompletedBlitz(st *protocolState)
```

当本节点对 dealer `d` 同时拿到：

- Blitz local output
- degree-2t zero share correction

就将 dealer `d` 加入：

```go
st.S[d] = true
```

也就是论文中的 `S_i`。

当 `|S_i| >= 2t+1` 时，就可以进入 MVBA。

### 2.6 Fig. 4 Lines 11-13: 调用 IACS-main constmvba

实现函数：

```go
func maybeStartIACSMVBA(st *protocolState)
func maybeDecideCS(st *protocolState)
```

关键调用：

```go
iacsmvba.StartSetAgreement(st.Instance, st.Epoch, si)
iacsmvba.QuerySetAgreement(st.Instance)
```

论文把 MVBA 当作黑盒：

```text
input  : S_i
output : CS
```

工程中，`iacsmvba` bridge 把它转换为 IACS-main `constmvba` 需要的形式：

```text
S_i set -> length-n 0/1 vector -> constmvba -> length-n 0/1 vector -> CS set
```

日志对应：

```text
[ACRDS] [phase=Fig. 4 Lines 11-12 ...]
[IACS-MVBA] Fig. 4 Lines 11-12: start IACS constmvba ...
[IACS-MVBA] Fig. 4 Line 13: IACS constmvba decided CS=...
[ACRDS] [phase=Fig. 4 Line 13 ...]
```

### 2.7 Fig. 4 Lines 14-21: 根据 CS 做 Vandermonde 派生

实现函数：

```go
func maybeDeriveOutput(st *protocolState)
```

最终调用单机版工具函数：

```go
hacss.DeriveFromCS(
    hacss.CRS_blitz_bt.G,
    cs,
    outputs,
    st.T,
    st.RequestN,
    st.RequestB,
    st.SourceN,
    st.SourceB,
    st.M,
)
```

这样分布式版和单机版共享同一份派生逻辑，避免两边实现不一致。

输出写入：

```go
st.Output = &out
st.Done = true
```

TRIO 后续通过：

```go
acrdsdist.QueryOutput(instance)
acrdsdist.QueryCS(instance)
```

读取结果。

## 3. Fig. 6 TRIO 实现

TRIO 分布式实现位于：

```text
src/hacss/triodist/triodist.go
```

它输出本节点的 Beaver triple shares：

```go
type BeaverTripleShare struct {
    A kyber.Scalar
    B kyber.Scalar
    C kyber.Scalar
}
```

### 3.1 TRIO public API

`triodist` 对外暴露的主要函数：

```go
func InitFromConfig(rid string)
func HandleClientRequest(raw []byte) bool
func TryHandleRaw(raw []byte) bool
func Start(req ClientStartRequest) error
func QueryTriples(instance int) ([]BeaverTripleShare, bool)
```

封装含义：

- `InitFromConfig`: server 启动时初始化本节点 id、`n`、`t`。
- `HandleClientRequest`: 识别 client 的 `{"protocol":"trio"}` 请求。
- `TryHandleRaw`: 识别复用 Blitz channel 传输的 TRIO open 消息。
- `Start`: 本节点完整执行 Fig. 6。
- `QueryTriples`: 给测试或后续 MPC 流程读取 triple shares。

### 3.2 Fig. 6 Lines 01-02: 调用 ACRDS(2D,D)

入口：

```go
func Start(req ClientStartRequest) error
```

TRIO 调用 ACRDS：

```go
acrdsdist.Start(acrdsdist.ClientStartRequest{
    Protocol: "acrds",
    Instance: acrdsInstance,
    N:        2 * req.D,
    B:        req.D,
    Epoch:    req.Epoch,
})
```

这里严格对应论文：

```text
ACRDS(2D, D)
```

当前使用：

```go
acrdsInstance := req.Instance + 1000
```

来避免 TRIO instance 和 ACRDS instance 混用。

TRIO 等待 ACRDS 完成：

```go
acrdsdist.QueryOutput(st.ACRDSInstance)
acrdsdist.QueryCS(st.ACRDSInstance)
```

### 3.3 Fig. 6 Line 02: 解析 ACRDS 输出

实现函数：

```go
func parseACRDSOutputAndBroadcastOpen(st *protocolState, out hacss.ACRDSLocalOutput, cs []int) error
```

ACRDS 输出被拆成：

```go
st.A  = out.TShares[:D]
st.B  = out.TShares[D:2D]
st.RT = out.DoubleTShares[:D]
st.R2 = out.Double2TShares[:D]
```

含义：

- `A`: Beaver triple 中的 `a` share
- `B`: Beaver triple 中的 `b` share
- `RT`: `r` 的 degree-t share
- `R2`: `r` 的 degree-2t share

### 3.4 Fig. 6 Lines 03-04: 计算 masked product

实现代码：

```go
for k := 0; k < st.D; k++ {
    product := G.Scalar().Mul(st.A[k], st.B[k])
    st.P[k] = G.Scalar().Sub(product, st.R2[k])
}
```

对应论文中的本地值：

```text
p_k^(i) = a_k^(i) * b_k^(i) - r_k^(i)
```

注意这里 `r_k^(i)` 使用的是 degree-2t 侧 `R2`，因为乘积 `a*b` 是 degree-2t。

### 3.5 Fig. 6 Line 05: 广播 open 向量

实现消息：

```go
type OpenMessage struct {
    Protocol      string   `json:"protocol"`
    Instance      int      `json:"instance"`
    ACRDSInstance int      `json:"acrds_instance"`
    Source        int      `json:"source"`
    D             int      `json:"d"`
    VDataDigest   []byte   `json:"vdata_digest"`
    P             [][]byte `json:"p"`
}
```

消息类型：

```go
message.TRIO_OPEN = 301
```

发送路径：

```go
sender.SendToNode(msgBytes, int64(dest), message.BLITZ)
```

也就是说 TRIO open 消息复用现有 BLITZ gRPC channel，不新增 gRPC service。

为了和论文顺序一致，当前状态机要求：

1. 本节点先完成 Line 05 broadcast。
2. 然后才处理已经缓存的 remote open。
3. 最后才可能进入 Lines 10-14 派生。

### 3.6 Fig. 6 Lines 06-09: 验证 open 并收集 Q_i

实现函数：

```go
func handleOpenMessage(st *protocolState, msg message.ReplicaMessage)
func acceptOpen(st *protocolState, open OpenMessage)
```

当前检查：

1. `source` 必须和 replica message 的 source 一致。
2. `D` 和 `ACRDSInstance` 必须匹配本地实例。
3. `VDataDigest` 必须等于本地 ACRDS output digest。
4. `P` 向量长度必须等于 `D`。

通过后加入：

```go
st.OpenShares[open.Source] = p
st.Q[open.Source] = true
```

当：

```text
|Q_i| >= 2t+1
```

进入最终插值。

实现说明：

论文 Lines 07-09 中包含 `vdata`、`CoeffCheck` 和 pairing check。当前 latest-Blitz Raw output 已保留，但 ACRDS 还没有导出 TRIO 所需的 derived coefficient encodings，所以当前实现做的是可运行的 binding check：所有 open 必须绑定到同一个 ACRDS output digest。代码已把该验证块隔离在 `acceptOpen`，以后 ACRDS 暴露真实 `vdata` 后，可以在这里替换为论文完整验证。

### 3.7 Fig. 6 Lines 10-14: 插值并输出 Beaver triples

实现函数：

```go
func maybeDeriveTriples(st *protocolState)
```

步骤：

1. 从 `Q_i` 中取前 `2t+1` 个节点组成 `J`。
2. 计算在 0 点的 Lagrange 系数：

```go
lambdas := lagrangeCoefficientsAtZero(hacss.CRS_blitz_bt.G, J)
```

3. 对每个 triple `k` 插值打开：

```go
dk = sum_j lambda_j * p_k^(j)
```

4. 构造 `c` share：

```go
ck := dk + rT[k]
```

5. 输出：

```go
triples[k] = BeaverTripleShare{
    A: aShares[k],
    B: bShares[k],
    C: ck,
}
```

这对应 Beaver triple：

```text
c = a*b
```

因为 `p = a*b - r` 被打开得到 `d`，再加回 degree-t 的 `r` share，得到 degree-t 的 `c` share。

## 4. 分布式通信框架接入

### 4.1 Client 入口

CLI 位于：

```text
src/main/client.go
```

新增测试类型：

```text
6 - distributed ACRDS test
7 - distributed TRIO test
```

命令：

```bash
./bin/client 100 6 N B
./bin/client 100 7 D
```

对应 client 函数：

```go
client.SendTestACRDSRequest(N, B)
client.SendTestTRIORequest(D)
```

它们都复用：

```go
pb.MessageType_TEST_BLITZ
```

但 `OP` payload 中带不同 protocol tag：

```json
{"protocol":"acrds","instance":0,"n":N,"b":B,"epoch":0}
{"protocol":"trio","instance":0,"d":D,"epoch":0}
```

### 4.2 Server request 分发

server 入口：

```text
src/communication/receiver/receiver.go
```

client request 分发顺序：

```go
case pb.MessageType_TEST_BLITZ:
    if triodist.HandleClientRequest(in.GetRequest()) { return rep }
    if acrdsdist.HandleClientRequest(in.GetRequest()) { return rep }
    go consensus.HandleTestBlitzMsg(in.GetRequest())
```

也就是说：

1. 先尝试 TRIO。
2. 再尝试 ACRDS。
3. 都不是才回退 direct Blitz test。

这样不会破坏原有 Blitz 测试。

### 4.3 Replica message 分发

消息类型定义：

```text
src/message/def.go
```

新增类型：

```go
ACRDS_ZERO2T     = 201
ACRDS_MVBA_INPUT = 202
TRIO_OPEN        = 301
```

说明：

- `ACRDS_ZERO2T`: 旧兼容补丁常量，当前最新 Blitz 路径不再发送该消息。
- `ACRDS_MVBA_INPUT`: 早期本地 MVBA adapter 留下的兼容常量；当前 IACS-MVBA 路径不再通过该消息广播 MVBA input。
- `TRIO_OPEN`: 当前 TRIO 使用，传输 Fig.6 Line 05 的 open vector。

BLITZ gRPC channel 分发顺序：

```go
func (s *server) BlitzSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
    if triodist.TryHandleRaw(in.GetMsg()) { return &pb.Empty{}, nil }
    if acrdsdist.TryHandleRaw(in.GetMsg()) { return &pb.Empty{}, nil }
    go hacss.HandleBlitzMsg(in.GetMsg())
    return &pb.Empty{}, nil
}
```

也就是说：

1. 先识别 TRIO open。
2. 再识别 ACRDS zero2t。
3. 都不是才交给 direct Blitz。

### 4.4 server 初始化

server 启动时：

```go
acrdsdist.InitFromConfig(rid)
iacsmvba.InitFromConfig(rid)
triodist.InitFromConfig(rid)
```

其中 `iacsmvba.InitFromConfig` 当前只在 consensus type 为 `Rondo` 时初始化：

```go
if consensus.ConsensusType(con) == consensus.Rondo {
    iacsmvba.InitFromConfig(rid)
}
```

因此要跑 ACRDS/TRIO + IACS-MVBA，配置中的 consensus 需要保持当前 Rondo 路径。

## 5. IACS-main MVBA 调用封装

MVBA bridge 位于：

```text
src/hacss/iacsmvba/bridge.go
```

### 5.1 bridge public API

```go
func InitFromConfig(rid string) error
func StartSetAgreement(instance int, epoch int, dealerSet []int) error
func QuerySetAgreement(instance int) ([]int, bool, error)

func HandleWRBC(raw []byte) bool
func HandleABA(raw []byte) bool
func HandleCoin(raw []byte) bool
func HandleMVBADistribute(raw []byte) bool
```

封装含义：

- `InitFromConfig`: 初始化 IACS-main 的 config、sender、WRBC、constmvba、threshold coin key。
- `StartSetAgreement`: ACRDS Fig.4 Lines 11-12 的黑盒 MVBA 输入。
- `QuerySetAgreement`: ACRDS Fig.4 Line 13 的黑盒 MVBA 输出。
- `HandleWRBC/HandleABA/HandleCoin/HandleMVBADistribute`: 把当前工程 gRPC endpoint 收到的消息转交给 IACS-main 内部模块。

### 5.2 ACRDS set 和 IACS vector 的转换

论文视角：

```text
input  S_i = {dealer ids}
output CS  = {dealer ids}
```

IACS-main `constmvba` 视角：

```text
input  bits = [0/1, 0/1, ..., 0/1]
output value = [0/1, 0/1, ..., 0/1]
```

bridge 中做转换：

```go
bits := setToBitVector(dealerSet, nNodes)
cs := bitVectorToSet(value, nNodes)
```

如果输出超过 `2t+1`，当前代码取排序后的前 `2t+1` 个 dealer 作为 CS：

```go
if len(cs) > 2*t+1 {
    cs = append([]int(nil), cs[:2*t+1]...)
}
```

### 5.3 IACS-main constmvba 的实际调用

初始化：

```go
acswrbc.InitRBC(id64, nNodes, verbose, sleepTimer)
acsmvba.InitMVBA(id64, nNodes, verbose, members, sleepTimer)
```

启动：

```go
acsmvba.InitParametersForEpoch(mvbaEpoch, allIDs)
acsmvba.UpdateList(bits)
acswrbc.SetEpoch(mvbaEpoch)
acsmvba.StartMVBA(localWRBCID, mvbaEpoch, bits)
```

查询：

```go
acsmvba.QueryStatus(run.MVBAEpoch)
acsmvba.QueryValue(run.MVBAEpoch)
```

### 5.4 MVBA 消息路由

receiver 中增加了 IACS-main 所需的消息入口：

```go
func (s *server) RBCSendByteMsg(...) {
    iacsmvba.HandleWRBC(...)
}

func (s *server) ABASendByteMsg(...) {
    if iacsmvba.HandleABA(...) { return ... }
    ...
}

func (s *server) PRFSendByteMsg(...) {
    iacsmvba.HandleCoin(...)
}

func (s *server) MVBASendByteMsg(...) {
    iacsmvba.HandleMVBADistribute(...)
}
```

这部分使 IACS-main 内部的 WRBC、ABA、threshold coin 和 distribute message 可以复用当前 Rondo-MPC 的 gRPC 框架。

## 6. 日志设计

### 6.1 ACRDS 日志

ACRDS 日志 prefix：

```text
[ACRDS]
```

每个关键阶段都会打印：

```text
[phase=Fig. 4 Lines ... elapsed=...]
```

结束时打印多行 phase summary：

```text
[ACRDS] PHASE SUMMARY BEGIN instance=1000 node=0
[ACRDS] PHASE SUMMARY Fig.4 Lines01-03 init_pad_vandermonde: ...
[ACRDS] PHASE SUMMARY Fig.4 Lines08-10 zero_2t_share: ...
[ACRDS] PHASE SUMMARY Fig.4 Lines04-10 commitment_quorum: ...
[ACRDS] PHASE SUMMARY Fig.4 Lines04-10 all_dealers: ...
[ACRDS] PHASE SUMMARY Fig.4 Lines11-13 IACS_MVBA: ...
[ACRDS] PHASE SUMMARY Fig.4 Lines14-21 derive_output: ...
[ACRDS] PHASE SUMMARY total: ...
[ACRDS] PHASE SUMMARY END instance=1000 node=0
```

### 6.2 TRIO 日志

TRIO 日志 prefix：

```text
[TRIO]
```

结束时打印多行 phase summary：

```text
[TRIO] PHASE SUMMARY BEGIN instance=0 node=0
[TRIO] PHASE SUMMARY Fig.6 Lines01-02 ACRDS_wait: ...
[TRIO] PHASE SUMMARY Fig.6 Line02 parse_ACRDS_output: ...
[TRIO] PHASE SUMMARY Fig.6 Lines03-04 product_mask: ...
[TRIO] PHASE SUMMARY Fig.6 Line05 broadcast_open: ...
[TRIO] PHASE SUMMARY Fig.6 Lines06-09 open_quorum: ...
[TRIO] PHASE SUMMARY Fig.6 Lines10-14 derive_triples: ...
[TRIO] PHASE SUMMARY total: ...
[TRIO] PHASE SUMMARY END instance=0 node=0
```

### 6.3 Evaluation log

除了 server stdout，ACRDS/TRIO 还会写入项目自己的 evaluation log：

```text
var/log/<node_id>/<YYYYMMDD>_Eva.log
```

例如：

```text
var/log/0/20260531_Eva.log
```

## 7. 本地四节点测试方式

### 7.1 编译

```bash
go build -o bin/server src/main/server.go
go build -o bin/client src/main/client.go
```

### 7.2 启动 4 个 server

```bash
./bin/server 0 > /tmp/trio_phase0.log 2>&1 &
./bin/server 1 > /tmp/trio_phase1.log 2>&1 &
./bin/server 2 > /tmp/trio_phase2.log 2>&1 &
./bin/server 3 > /tmp/trio_phase3.log 2>&1 &
```

### 7.3 单独测试 ACRDS

生成 `N=2` 个普通 shares 和 `B=2` 个 double shares：

```bash
./bin/client 100 6 2 2
```

### 7.4 测试 TRIO

生成 `D=2` 个 Beaver triples：

```bash
./bin/client 100 7 2
```

### 7.5 查看日志

```bash
rg "PHASE SUMMARY" /tmp/trio_phase0.log
rg "phase summary" var/log/0/*_Eva.log
```

## 8. 当前实现边界和后续替换点

### 8.1 ACRDS

当前 ACRDS 已经按照论文 Fig.4 的核心数据流实现：

- 调用 latest Blitz 得到 dealer commitment output，其中包含 regular degree-t slots 和 0 的 degree-2t slots。
- 正确实现 Lines 08-10 的 degree-2t zero share 加法。
- 用 IACS-main `constmvba` 替换 MVBA 黑盒。
- 用 `DeriveFromCS` 对 CS 做 Vandermonde 派生。

当前仍然使用 `instance id == dealer id` 的收集约定。因此本地测试建议一次只跑一个 ACRDS/TRIO invocation，避免全局 Blitz 状态互相覆盖。

### 8.2 TRIO

当前 TRIO 已经按照论文 Fig.6 的数据流实现：

- 调用 `ACRDS(2D,D)`。
- 拆出 `a,b,r_t,r_2t`。
- 计算并广播 `p_i`。
- 收集 `2t+1` 个 open。
- 插值打开 `p`，再加回 `r_t`，输出 Beaver triple shares。

主要保留替换点在 Fig.6 Lines 07-09：

```go
func acceptOpen(st *protocolState, open OpenMessage)
```

论文完整验证需要 ACRDS/Blitz 暴露 derived coefficient encodings，用于 `CoeffCheck + pairing check`。当前 latest-Blitz Raw output 已保留，但 ACRDS 尚未导出 TRIO 所需的派生 vdata，因此实现先使用 `VDataDigest` 绑定同一个 ACRDS output，并检查 shape 和 instance。后续只需要在 `acceptOpen` 中替换验证块即可。

### 8.3 MVBA

MVBA 已经被替换为 IACS-main 的 `constmvba`，但该库内部有全局 epoch/status 状态。当前 bridge 通过：

```go
mvbaEpochBase + epoch*100000 + instance
```

生成 IACS MVBA epoch，避免普通测试中的冲突。后续如果要高并发跑多个 ACRDS/TRIO 实例，需要进一步检查 IACS-main 全局变量是否完全按 epoch 隔离。

## 9. 快速阅读路线

如果你要对照论文读实现，推荐顺序如下：

1. `src/hacss/acrdsdist/acrdsdist.go`
   - 先看 `Start`
   - 再看 `collectCompletedBlitz`
   - 再看 `maybeStartIACSMVBA`, `maybeDecideCS`
   - 最后看 `maybeDeriveOutput`

2. `src/hacss/iacsmvba/bridge.go`
   - 看 `StartSetAgreement`
   - 看 `QuerySetAgreement`
   - 看 `HandleWRBC/HandleABA/HandleCoin/HandleMVBADistribute`

3. `src/hacss/triodist/triodist.go`
   - 先看 `Start`
   - 再看 `waitForACRDSAndOpen`
   - 再看 `parseACRDSOutputAndBroadcastOpen`
   - 再看 `acceptOpen`
   - 最后看 `maybeDeriveTriples`

4. `src/communication/receiver/receiver.go`
   - 看 `HandleRequest`
   - 看 `BlitzSendByteMsg`
   - 看 MVBA 相关 gRPC handler

这样读，基本就是论文 Fig.4 -> MVBA 黑盒 -> Fig.6 -> 分布式消息入口的顺序。
