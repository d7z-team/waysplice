# Mesh 协议

## TLS 与成员身份

所有路径均使用 TLS 1.3，双方通过普通根 CA 验证节点身份。身份链仅携带叶证书和必要的中间 CA。[ALPN](../serve-config.md#外层传输与探活) 用于分流，WSS 的网站证书只认证代理。

[握手](../../handshake.go)通过 TLS exporter 绑定集群 CA。发起端满足[披露条件](../integration.md#跨机器连接)后先发授权，响应端验证后回送。身份与授权须同钥。[签名域和 exporter 标签](../../internal/protocol/mesh.go)须保持一致。

## 传输与帧格式

QUIC v1 要求双方支持 DATAGRAM。TCP、[WebSocket 二进制流](../../websocket.go)和中继电路通过 TLS 和 yamux 承载相同的 Mesh 消息。[中继](../../circuit.go)逐跳校验，电路两端独立认证。

[消息定义](../../internal/protocol/mesh.proto) · [帧边界](../../internal/protocol/frame.go) · [代码生成](testing.md#协议代码生成)。扩展消息时保留字段语义，废弃编号用 `reserved` 占位。

## 签名介绍与查询

[介绍](../../introduction_cache.go)按成员实例和版本整条更新，同版本须逐字节一致。验证前还原省略的证书，按完整凭据检查大小和授权。[查询签名](../../lookup.go)绑定集群、起点、介绍摘要和请求原文，中继须保留未知字段。
