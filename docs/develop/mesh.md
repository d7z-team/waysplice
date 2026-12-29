# Mesh 协议

## TLS 与成员身份

QUIC、TCP 和中继电路内层均使用 TLS 1.3 双向认证。自定义 [ALPN](../portshare.md) 只影响分流，[签名域和 TLS exporter 标签](../../internal/protocol/mesh.go)固定。

[握手](../../handshake.go)先按普通根验证节点身份，再用绑定集群 CA 指纹的 TLS exporter 确认集群。满足[披露条件](../integration.md#跨机器连接)后，发起端先发送授权，响应端验证后回送。双方核对同钥绑定、地址和本机策略。

授权帧和 [CMS](../../internal/cms) 省略固定集群 CA。仅当本机介绍的两条证书链与握手时逐张相同，才可省略整个证书集合。按还原后的完整 DER [检查大小](../../control_size.go)和[签名者授权](../../identity.go)。

## 传输与帧格式

[mesh.proto](../../internal/protocol/mesh.proto) 定义操作码和控制消息。扩展时保留字段编号和语义，废弃项用 `reserved` 占位。[生成 Go 代码](testing.md#协议代码生成)

[应用流](../../session.go)首字节指定操作，响应省略操作码。[帧](../../internal/protocol/frame.go)用四字节大端长度标明正文大小。Ping 携带随机数，Pong 回送该随机数和本会话的累计 IP 统计。拒收的包已到达对端，计算[传输丢包](../../multipath.go)时须计入到达数。

- TCP 直连和中继电路内层分别使用 yamux。`IP` 帧承载完整 IP 包，[`STRIPED_IP`](../../ip_transmit.go) 在包前增加流标识和序号。每个方向按类型复用流。
- QUIC v1 双方须支持 DATAGRAM。普通数据报直接承载 IP 包，带序号的数据报以单字节 `STRIPED_IP` 开头，后接同格式的帧正文。超出预算时改走对应的双向流。

[发送端](../../multipath.go)按流从零编号，序号用尽时更换流标识。[接收端](../../ip_reorder.go)只在同一认证绑定和流标识内限时重排，交付时复核授权和防火墙。

## 签名介绍与查询

- 同一成员实例按签名介绍的 `revision` 整条更新[缓存](../../introduction_cache.go)，同版本须逐字节一致。[Hello](../../discovery.go) 按会话内的 `sequence` 更新版本确认和 UDP 观测。
- [查询](../../lookup.go)签名绑定集群、起点、介绍摘要和 Query 原文。中继保留原文及未知字段。会合和路径查询须由目标应答，网关和 VIP 查询可用新版介绍撤回旧通告。

## 中继电路

[建链](../../circuit.go)时逐跳核对来源、直连会话和中继许可，拒绝环路。就绪后两端重新认证并过滤内层 IP。中继可见路径和握手元数据。

[试用电路](../../relay_trial.go)须经两端独立核准。并行发送或按质量换路须保持对端实例和双方授权一致。[跳数耗尽](../integration.md#ip-收发与网关)时，发送端验证[中继签名](../../circuit_probe.go)后在本机生成 ICMP 超时。
