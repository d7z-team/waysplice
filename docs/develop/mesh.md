# Mesh 协议

## TLS 与成员身份

TLS 1.3 双向验证节点身份，证书链只发送叶证书和必要的中间 CA。[ALPN](../serve-config.md#外层传输与探活) 用于分流，WSS 的网站证书只认证代理。

[握手](../../handshake.go)通过 TLS exporter 和集群 CA 指纹确认集群。身份与授权须同钥。发起端满足[披露条件](../integration.md#跨机器连接)后先发授权，响应端验证后回送。

## 传输与帧格式

QUIC v1 要求双方支持 DATAGRAM。TCP、WebSocket 二进制流和中继电路使用 TLS 和 yamux。中继逐跳校验，电路两端独立认证。

扩展[消息](../../internal/protocol/mesh.proto)时保留字段语义和[帧边界](../../internal/protocol/frame.go)，废弃编号用 `reserved` 占位。[重新生成协议代码](testing.md#协议代码生成)

`Pong.preferred` 仅影响该直连会话的回程选路。接收端在 [`auto`](../serve-config.md#路径策略) 下采纳，偏好不转发。

## 签名介绍与查询

同一成员实例的[签名介绍](../../introduction_cache.go)按版本整条更新，同版本须逐字节一致。按还原后的完整凭据检查大小和授权。[成员查询](../../lookup.go)的签名覆盖请求原文，中继转发须保留未知字段。

[拓扑查询](../../topology_query.go)沿直连控制流 `TOPOLOGY` 转发签名原文。每跳验证发起者身份、[直签权限](../pki.md#拓扑查询权限)和请求时效，按发起者和请求 ID 跨会话去重。

[签名报告](../../topology_report.go)绑定请求摘要，用本轮公钥经 [HPKE](https://www.rfc-editor.org/rfc/rfc9180) 加密后沿原流回传。空帧表示分支结束，提前断流计为部分结果。
