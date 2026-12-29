# Mesh 协议

## TLS 与成员身份

QUIC、TCP 和中继电路内层均使用 TLS 1.3 双向认证。自定义 [ALPN](../portshare.md) 只影响分流，[签名域和 TLS exporter 标签](../../internal/protocol/mesh.go)保持固定。

[握手](../../handshake.go)先按普通根验证节点身份，再用绑定集群 CA 指纹的 TLS exporter 确认集群。满足[披露条件](../integration.md#跨机器连接)后，发起端先发送授权，响应端验证后回送。双方确认身份与授权使用同一公钥，并核对地址和本机策略。

授权帧和 [CMS](../../internal/cms) 省略固定集群 CA。仅当本机介绍的两条链与握手时逐张相同，才可省略整个证书集合。接收方按还原后的完整 DER 检查大小和签名者授权。

## 传输与帧格式

[mesh.proto](../../internal/protocol/mesh.proto) 定义操作码和控制消息。扩展时保留字段编号和语义，废弃项用 `reserved` 占位。[生成 Go 代码](testing.md#协议代码生成)

- [应用流](../../session.go)首字节为操作码，握手和响应省略操作码。[帧长度](../../internal/protocol/frame.go)用四字节大端整数表示。TCP 直连和中继内层使用 yamux。
- QUIC v1 双方须支持 DATAGRAM。普通数据报直接承载 IP 包，超出预算时改走双向流。
- [跨路径分包](../../multipath.go)使用 `STRIPED_IP`，流帧和数据报共用流标识与序号格式。数据报首字节为操作码。[重排](../../ip_reorder.go)限于同一认证绑定和流标识。

## 签名介绍与查询

- [签名介绍](../../introduction_cache.go)按成员实例的 `revision` 整条更新，同版本须逐字节一致。Hello 的 `sequence` 只在会话内排序。
- [查询](../../lookup.go)签名绑定集群、起点、介绍摘要和 Query 原文。中继保留原文与未知字段。会合和路径查询须由目标应答，网关和 VIP 查询可用新版介绍撤回旧通告。

## 中继电路

[建链](../../circuit.go)时逐跳核对来源、直连会话和中继许可，拒绝环路。中继可见路径和握手元数据。两端重新认证并过滤内层 IP，试用电路须经两端独立核准。并行发送或按质量换路须保持对端实例和双方授权一致。
