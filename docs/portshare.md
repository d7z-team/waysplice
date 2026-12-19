# 与网站共享 TCP 和 UDP 端口

同一进程可以在同一地址的 TCP/443 上接收 HTTPS 和 mesh TLS，在 UDP/443 上接收 HTTP/3 和 mesh QUIC。宿主各绑定一次物理端口，将两个 `Mesh()` 分支交给节点，把 `Other()` 交给原有服务。网站仍可按 SNI 选证书、按 HTTP Host 或 `:authority` 路由到多个站点。[可运行示例](../examples/portshare/main.go)

```sh
go run ./examples/portshare
# 指定回环监听端口和 mesh ALPN
go run ./examples/portshare -port 8443 -alpn acme-mesh
```

示例打印实际协商的 mesh ALPN，再分别从两个虚拟主机取回 HTTP/2 和 HTTP/3 响应。需要调整节点的入站建链名额时，可另传 `-max-inbound-handshakes`。

## 接入与关闭

以下示例使用 [Mesh v1](develop/mesh.md) 的默认标识 `meshwire.ALPN`。宿主先在同一地址和端口绑定 `listener`、`socket`，并准备好节点的 `opts`、网站证书和处理器。

```go
tcp := portshare.NewTCP(listener)
udp := portshare.NewUDP(socket)
defer tcp.Close()
defer udp.Close()

opts.Transport.TCP4, opts.Transport.UDP4 = tcp.Mesh(), udp.Mesh()
node, err := waysplice.New(ctx, opts)
if err != nil {
    return err
}
defer node.Close()
if err := node.Start(); err != nil {
    return err
}

https := &http.Server{Handler: sites, TLSConfig: websiteTLS.Clone()}
h3 := &http3.Server{Handler: sites, TLSConfig: websiteTLS.Clone()}
defer https.Close()
defer h3.Close()
serveErr := make(chan error, 2)
go func() { serveErr <- https.ServeTLS(tcp.Other(), "", "") }()
go func() { serveErr <- h3.Serve(udp.Other()) }()
select {
case err := <-serveErr:
    return err
case <-ctx.Done():
    return ctx.Err()
}
```

自定义 ALPN 时，将双方节点的 `opts.Transport.ALPN` 同时传给 `NewTCPWithALPN` 和 `NewUDPWithALPN`。网站和 mesh 使用不同的 ALPN。

- TCP 和 UDP 可独立启用。双栈按地址族分别创建分流器，IPv6 分支传给 `TCP6`、`UDP6`。
- 构造成功后，分流器接管物理套接字。关闭一个分支时，另一分支可继续工作。已经交出的 TCP 连接由接收方关闭。物理监听或读取循环异常退出时，仍打开的分支都会报告错误。
- 退出时先关闭节点和网站，再关闭分流器。节点关闭时为 QUIC 的最后一次写入留出最多一个 `DialTimeout`。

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
- TCP 分类与交付的总时限为 2 秒。两个 UDP 分支各自设置读写截止时间，队满时丢弃新报文。
- UDP 分支保留 `net.PacketConn` 的载荷、报文边界和源地址，包括零长度数据报。需按入站目的 IP 选择回包源地址时，分别绑定本地 IP。逻辑接口不传递逐包目的地址、ECN 或批量收发辅助信息。内核缓冲在物理套接字上配置。
- 节点入站容量使用 `MaxInboundHandshakes`。网站接收方负责自己的连接容量。[节点参数](integration.md#拨号探活与容量参数)
