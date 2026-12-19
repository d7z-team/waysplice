# Mesh v1 协议

1.0.0 发布前统一使用 [Mesh v1](../../internal/protocol/mesh.go)。帧格式变更时，同一集群的节点须一并升级。

## TLS 与成员身份

QUIC、直连 TCP 和中继内层均使用 TLS 1.3 双向认证，禁用会话票据。ClientHello 只提供约定的单个 ALPN，默认 `waysplice-mesh/1`。自定义值只影响协商与[端口分流](../portshare.md)，集群标记和查询签名的域保持固定。

TLS 用普通根验证[身份链](../pki.md#证书规范)，以公钥确定 [PeerID](../pki.md#身份标识)。内部地址、分组和路由权限在 TLS 握手后的授权交换中披露。

### 证书扩展编码

授权叶必须有两个 `iPAddress` SAN，分别为 4 字节 IPv4 和 16 字节原生 IPv6，顺序任意。[Mesh 扩展](../../pki/identity.go)的 OID 为 `1.2.840.113556.1.8000.2554.26659.52563.57837.16539.38613.9490006.11144251`，关键性标志为 false。私有节点 EKU 的 OID 在该值后追加 `.1`。扩展值采用以下 DER 编码。

```asn1
MeshScope ::= SEQUENCE {
    network UTF8String,
    routedPrefixes SEQUENCE OF Prefix,
    cluster BOOLEAN,
    anycastPools SEQUENCE OF Prefix,
    anycastIPs SEQUENCE OF OCTET STRING,
    groups IA5String OPTIONAL
}
Prefix ::= SEQUENCE { address OCTET STRING, bits INTEGER }
```

前缀地址按网络序编码，主机位置零。字段顺序固定，空列表编码为空序列。`groups` 按组名 ASCII 升序拼接，以半角逗号分隔，无组时省略该字段。

### 集群标记与授权交换

[授权交换](../../handshake.go)使用 QUIC 发起端的首条双向流，或 TCP 和中继上的 TLS 字节流。

1. 以集群 CA 完整 DER 的 SHA-256 为上下文，用[固定标签](../../internal/protocol/mesh.go)从 TLS [导出](https://www.rfc-editor.org/rfc/rfc8446#section-7.5) 64 字节。发起端发送前半段，响应端核对后返回后半段。标记只确认双方使用相同的集群指纹。
2. 发起端核对标记和[授权披露条件](../integration.md#跨机器连接)后先发授权。响应端验证授权后回送自己的授权。双方均须核对授权链与 TLS 身份的公钥绑定、地址和本机策略，验证通过才能登记会话。

授权帧携带 IP 收包上限、实例标识、授权叶和可选站点 CA。接收方补上本地固定的集群 CA。同一实例的各路径与签名介绍共用非零的实例标识。

## 传输与帧格式

QUIC v1 优先用一个 DATAGRAM 发送完整 IP 包，超出预算时改用双向流，两者可能乱序。TCP 和中继使用 [yamux](testing.md#联调与发布-yamux)。业务流首字节指定操作，应答沿原流返回。帧用四字节大端长度作前缀，控制帧正文最多 64 KiB。[编解码](../../wire.go) · [互操作用例](../../wire_test.go)

| 操作 | 流语义 |
| --- | --- |
| Ping、Hello | [会话](../../session.go)内回显或交换邻居通告。邻居确认介绍的到期时刻后可省略重复介绍。 |
| Lookup | [地址查询](../../lookup.go)可用有效缓存应答。[会合](../../discovery.go)须到达目标，核验签名与会合意图后才能向获准的 UDP 端点打洞。中继选路返回路径和目标介绍。 |
| Circuit、CircuitProbe | 仅限直连会话。分别用于建立中继电路和验证电路上的一跳。 |
| IP | 单向连续发送完整 IP 包，反向另开流。 |

### CMS 证书传输

[CMS](../pki.md#签名对象-api) 签名绑定授权叶指纹和完整证书集合（DER `SET OF`）的 SHA-256。线上有两种形式。

| 形式 | 适用条件 | 接收方补齐的证书 |
| --- | --- | --- |
| 省略 `certificates` | 本机签名双链与本连接握手双链逐张 DER 相同，且直接发送给该邻居 | 此会话的身份链和完整授权链 |
| 仅省略集群 CA | 转发介绍、探测应答或换证后沿用旧连接 | 本地固定集群 CA |

接收端先[还原规范 DER](../../internal/cms/transport.go)，再验证摘要、用途、签名、双链与宿主策略。缓存、复核和[容量预检](../pki.md#部署检查)均以完整对象为准。

### 签名介绍与查询

[介绍](../../introduction.go)的正文须与 Go `json.Marshal` 重新编码的结果逐字节一致，最长有效一分钟。[查询](../../lookup.go)最多有效 30 秒，截止时间受介绍有效期限制。两者检查到期上界时允许 5 秒时钟偏差。

[查询摘要](../../wire.go)绑定集群指纹、完整介绍、预算置零的查询头和路径起点。[签名](../../pki/cms.go)使用介绍的签名密钥和固定的查询域。每跳核对介绍、签名、起点和上一跳，拒绝环路。转发只更新剩余预算、追加本机身份并换用可转发的介绍，保留原始签名。

## 中继电路

[建电路](../../circuit.go)时逐跳核对路径、相邻直连会话和中继许可。下游就绪后才向上游确认，原流进入端到端 TLS。中继可见路径、握手元数据与流量时序，双方授权和 IP 载荷受端到端 TLS 保护。

### 中继跳数与路由跟踪

启用[中继跳数](../integration.md#ip-收发与网关)后，单播 TTL 或 Hop Limit 耗尽时，发送端沿活动电路[探测对应中继](../../circuit_probe.go)。流号仅在本段直连会话有效，转发时逐跳替换。

目标中继对跳号、随机数和全路径签名。发送端验证挑战、跃点身份、授权和活动电路后[在本机生成 ICMP 超时应答](../../ip_hop.go)，原包引文留在本机。
