# Reti ConstMVBA Bridge

这个目录把论文 `Rondo_MPC-5-22.pdf` 中 Fig. 4 ACRDS 的黑盒 MVBA
替换成项目内嵌的 `third_party/reti/src/mvba/constmvba`。

## Paper Boundary

ACRDS Fig. 4 Lines 11-13 只需要一个集合共识黑盒：

```text
Line 11 input:  S_i, 本节点已经完成的 B1itz dealer 集合
Line 13 output: CS, 所有节点一致采用的 common set
```

本桥接层保留这个接口：

```text
StartSetAgreement(instance, epoch, S_i)
QuerySetAgreement(instance) -> CS
```

因此 ACRDS/TRIO 外层代码仍然按论文写，只有黑盒内部从旧 MVBA 换成内嵌
Reti 的 `constmvba`。

## Encoding

Reti constmvba 的接口已经是 bit-vector：

```text
StartMVBA(instanceID, epoch, input []int)
QueryValue(epoch) []int
```

bridge 只负责把论文中的集合转换成长度为 `n` 的 0/1 vector：

```text
S_i=[0,1,2] -> bits=[1,1,1,0]
bits=[1,1,1,0] -> CS=[0,1,2]
```

这一版不再使用 APID-MVBA 的 `[]byte`/JSON 编码路径。

## Reti Subprotocols

`bridge.go` 初始化并调用：

```text
constmvba.InitMVBA / InitParametersForEpoch / UpdateList
constmvba.StartMVBA / QueryStatus / QueryValue / HandleDistributeMsg
wrbc.HandleRBCMsg
pisa.HandleABAMsg
coin.HandleCoinMsg
```

Reti constmvba 的 epoch 和 WRBC instance 使用 ACRDS instance 映射：

```text
mvbaEpoch = 50000 + epoch*100000 + acrdsInstance
wrbcInstanceID(node r) = 900000 + acrdsInstance*n + r
```

## Communication

当前项目的 gRPC server 继续作为唯一通信框架。内嵌 Reti 的 sender/message 已调整为复用：

```text
hacss/src/proto/communication
```

receiver 映射关系：

```text
RBCSendByteMsg  -> iacsmvba.HandleWRBC          -> Reti wrbc
ABASendByteMsg  -> iacsmvba.HandleABA           -> Reti pisa ABA
PRFSendByteMsg  -> iacsmvba.HandleCoin          -> Reti threshold coin
MVBASendByteMsg -> iacsmvba.HandleMVBADistribute -> Reti constmvba distribute
```

`RASendByteMsg` 和 `APIDSendByteMsg` 仍保留在 proto/receiver 中作为兼容字段，
但这版 constmvba 不使用 RA/APID。

## Runtime Files

Reti 作为库运行时仍会从 `bin/etc` 读取配置和 threshold coin 密钥。bridge 在
server 启动时自动准备：

```text
bin/etc/conf.json
bin/etc/thresprf_key/<node-id>/sec.key
bin/etc/thresprf_key/<node-id>/ver.key
```

日志统一输出到项目根目录：

```text
var/log/<node-id>/YYYYMMDD_Normal.log
var/log/<node-id>/YYYYMMDD_Breakdown.log
```

`Normal.log` 中能看到 Fig. 4 Lines 11-13 的 Reti constmvba 输入、输出和耗时；
`Breakdown.log` 中能看到 Reti constmvba 内部 WRBC/ABA 的粗粒度拆分。
