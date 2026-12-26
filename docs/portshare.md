# 与网站共享 TCP 和 UDP 端口

同一进程可在 TCP/443 接收 HTTPS 和 Mesh TLS，在 UDP/443 接收 HTTP/3 和 Mesh QUIC。分流器只处理物理端口。网站可按 SNI 选证书，Mesh 内的 IP 服务仍按[防火墙规则](serve-config.md#防火墙)放行。

```sh
go run ./examples/portshare
# 指定回环监听端口和 mesh ALPN
go run ./examples/portshare -port 8443 -alpn acme-mesh
```

示例打印协商的 mesh ALPN，并分别用 HTTP/2 和 HTTP/3 访问两个虚拟主机。需要调整节点的入站建链名额时，可另传 `-max-inbound-handshakes`。

## 接入与关闭

在同一地址和端口分别绑定 TCP 和 UDP，调用 `portshare.NewTCP(listener, opts.Transport.ALPN)` 和 `portshare.NewUDP(socket, opts.Transport.ALPN)`。两者均返回分流器和错误。空字符串使用 [Mesh v1](develop/mesh.md) 的 `meshwire.ALPN`。双方节点和分流器使用相同的 mesh ALPN，网站使用其他 ALPN。

```go
opts.Transport.TCP4, opts.Transport.UDP4 = tcp.Mesh(), udp.Mesh()
httpsListener, http3Socket := tcp.Other(), udp.Other()
```

- TCP 和 UDP 可独立启用。双栈按地址族分别创建分流器，IPv6 分支传给 `TCP6`、`UDP6`。
- 构造成功后分流器接管物理套接字，失败时由调用方关闭。节点和网站各自管理所用分支。关闭一个分支不影响另一分支。已接收的 TCP 连接由接收方关闭。
- 退出时等待 `node.Close()` 和网站服务关闭后，再关闭分流器，给 QUIC 留出发送关闭通知的机会。[完整示例](../examples/portshare/main.go)

统计整个端口的流量时，在 `NewUDP` 前包装物理套接字。只统计 mesh 时，包装 `udp.Mesh()`，嵌入 [meshwire.SharedSocket](../meshwire/transport.go) 后覆盖 `ReadFrom` 或 `WriteTo`，保留节点调用的 `ConfigureMeshQUIC`。

## 自建 QUIC transport

`waysplice.Node` 会自动配置分流。自建 transport 时，在监听或拨号前调用 `ConfigureMeshQUIC`，保留它设置的连接 ID 生成器和 Tracer。监听和拨号共用 QUIC 配置，TLS 的 `NextProtos` 只填分流器使用的 mesh 标识。

```go
socket := udp.Mesh()
transport := &quic.Transport{Conn: socket}
config := &quic.Config{Versions: []quic.Version{quic.Version1}, EnableDatagrams: true}
socket.ConfigureMeshQUIC(transport, config)
```

## 部署边界

- TCP 分流用于客户端先发数据的服务。客户端 ALPN 列表只含约定的 mesh 标识时进入 `Mesh()`，其他可识别的 TCP 流量进入 `Other()`。TCP 交付从第一个原始字节开始，由接收方握手。
- mesh 使用 QUIC v1。网站可以独立使用 HTTP/3、QUIC v2、TLS 和客户端认证。mesh 认证及路径策略只影响 mesh 分支。UDP 单字节 `00` 保留给 NAT 打洞。
- TCP 分类与交付的总时限为 2 秒。UDP 分支各自设置读写截止时间。某一分支队满时只丢弃发往该分支的新报文。物理监听或读取失败会通知两个仍打开的分支。
- UDP 保留报文边界和源地址，支持零长度报文。`ReadFrom` 的缓冲区过小时，超出部分会被丢弃。逻辑分支不提供逐包目的地址或 ECN 信息。需要按入站目的 IP 选择回包源地址时，分别绑定本地 IP。内核缓冲在物理套接字上配置。
- 节点入站容量使用 `MaxInboundHandshakes`。网站接收方负责自己的连接容量。[节点参数](integration.md#拨号探活与容量参数)
