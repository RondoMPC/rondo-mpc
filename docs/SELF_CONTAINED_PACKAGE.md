# 自包含打包与运行说明

本文档说明如何把当前 `rondo-mpc_implement` 作为一个完整项目发给别人。

## 依赖状态

当前项目已经把 Reti 依赖内嵌到：

```text
third_party/reti
```

根目录 `go.mod` 使用：

```text
replace reti => ./third_party/reti
```

因此接收方不再需要额外准备外部目录：

```text
../归档/reti
```

ACRDS Fig. 4 的 agreement phase 仍然调用 Reti constMVBA，只是调用路径已经变成项目内路径：

```text
third_party/reti/src/mvba/constmvba
```

## 接收方环境

建议使用 Go 1.24.x。Reti 内嵌模块的 `toolchain` 是 Go 1.24.4；如果本机 Go 支持自动 toolchain，它会自动选择合适版本。

## 编译

在项目根目录执行：

```bash
go build -o bin/server ./src/main/server.go
go build -o bin/client ./src/main/client.go
```

## 配置

分布式节点配置文件位于：

```text
etc/conf.json
etc/join.json
etc/key/<node-id>/
```

当前打包会保留这些文件。Reti constMVBA 运行时需要的 `bin/etc/conf.json` 和 threshold coin 密钥由 bridge 在 server 启动时自动准备。

## 启动 4 个节点示例

打开 4 个终端，分别执行：

```bash
./bin/server 0
./bin/server 1
./bin/server 2
./bin/server 3
```

然后启动 client 测试 TRIO：

```bash
./bin/client 100 7 200
```

含义：

```text
100: request/instance 基础编号
7:   client 中的 distributed TRIO 测试类型
200: D，也就是本次 TRIO 生成的 Beaver triples 数量
```

## 日志

日志输出到项目根目录：

```text
var/log/<node-id>/
```

其中：

```text
*_Normal.log
*_Breakdown.log
```

`Normal.log` 主要看协议状态、集合大小、输出结果摘要；`Breakdown.log` 主要看阶段耗时。

## 打包建议

发送给别人时，应包含：

```text
go.mod
go.sum
src/
etc/
third_party/reti/
docs/
README.md
```

可以排除：

```text
.git/
.idea/
bin/
var/
dist/
*.log
```

本仓库生成的自包含压缩包位于：

```text
dist/
```
