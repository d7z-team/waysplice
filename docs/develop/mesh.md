# Mesh 协议

## TLS 与成员身份

TLS 1.3 双向认证节点，只发送叶证书和必要的中间 CA。[ALPN](../serve-config.md#外层传输与探活) 用于分流，WSS 网站证书只认证代理。

[握手](../../handshake.go)后用 TLS exporter 和集群 CA 指纹确认集群。身份与授权须同钥。发起端满足[披露条件](../integration.md#跨机器连接)后先发授权，响应端验证后回送。

## 传输与帧格式

QUIC v1 要求双方支持 DATAGRAM。TCP、WebSocket 二进制流和[中继电路](../../circuit.go)使用 TLS 和 yamux。中继逐跳校验，电路两端独立认证。

[Pong](../../internal/protocol/mesh.proto) 的回程偏好只在 [`auto`](../serve-config.md#路径策略) 下的入站直连生效。QUIC 大回显须先通过普通探活确认对端支持，重建前由原拨号端[独立复查](../../stream_check.go)。

扩展协议时保持字段语义和[帧边界](../../internal/protocol/frame.go)，废弃编号标为 `reserved`。

## 签名介绍与查询

同一成员实例的[签名介绍](../../introduction_cache.go)按版本整条更新，同版本须逐字节一致。用还原后的完整凭据检查大小和授权。

[成员查询](../../lookup.go)和[拓扑查询](../../topology_query.go)均转发签名原文，保留未知字段。成员查询切换备线时，发起端用新请求 ID 重签，保留原过期时间。`TOPOLOGY` 每跳验证发起者身份、[直签权限](../pki.md#拓扑查询权限)和时效，按发起者和请求 ID 跨会话去重。

[签名报告](../../topology_report.go)绑定请求摘要，用本轮公钥经 [HPKE](https://www.rfc-editor.org/rfc/rfc9180) 加密后沿原直连流回传。空帧结束分支，提前断流计为部分结果。
