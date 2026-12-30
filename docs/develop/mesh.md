# Mesh 协议

## TLS 与成员身份

QUIC、TCP 和中继电路内层均使用 TLS 1.3 双向认证。自定义 [ALPN](../portshare.md) 只影响分流，[签名域和 TLS exporter 标签](../../internal/protocol/mesh.go)保持固定。

[握手](../../handshake.go)先按普通根验证节点身份，再用绑定集群 CA 指纹的 TLS exporter 确认集群。满足[披露条件](../integration.md#跨机器连接)后，发起端先发送授权，响应端验证后回送。身份与授权须同钥，地址须符合本机策略。

## 传输与帧格式

[mesh.proto](../../internal/protocol/mesh.proto) 定义操作码和消息，[frame.go](../../internal/protocol/frame.go) 定义帧边界。扩展时保持字段语义，废弃编号用 `reserved` 占位。[生成 Go 代码](testing.md#协议代码生成)

TCP 和中继内层使用 yamux。QUIC v1 双方须支持 DATAGRAM。[跨路径分包](../../session.go)在数据报和流帧中共用序号格式。

## 签名介绍与查询

授权帧和 [CMS](../../internal/cms) 省略固定集群 CA。仅当本机两条链与握手时逐张相同时，介绍可省略整个证书集合。接收方还原完整 DER 后核对大小及授权。

[介绍](../../introduction_cache.go)按成员实例的 `revision` 整条更新，同版本须逐字节一致。Hello 的 `sequence` 只在会话内排序。[查询签名](../../lookup.go)绑定集群、起点、介绍摘要和 Query 原文。中继保留原文和未知字段。会合与路径查询由目标应答。

## 中继电路

[建链](../../circuit.go)逐跳核对来源、邻接和中继许可，拒绝环路。固定上游约束本机直连，电路两端仍须重新认证并过滤内层 IP。试用电路须经两端核准。[并行发送](../../multipath.go)、重排和换路须保持对端实例和双方授权一致。
