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

自定义时，将双方节点的 `opts.Transport.ALPN` 同时传给 `NewTCPWithALPN` 和 `NewUDPWithALPN`。构造失败时套接字仍由调用方持有。共享端口上的网站和 mesh 使用不同的 ALPN。[示例源码](../examples/portshare/main.go)

- 物理 TCP 监听遇到暂时性错误时退避重试。TCP 监听或 UDP 读取循环因错误退出时，两个仍打开的分支都会报告该错误。主动关闭的分支返回 `net.ErrClosed`。
- TCP 和 UDP 可以分别启用。双栈部署为每个物理地址族分别创建分流器，IPv6 分支传给 `TCP6`、`UDP6`。将可达的公网地址和端口按通常方式放入拓扑端点或签名通告。
- `udp.Mesh()` 返回公开的 `meshwire.SharedSocket`，可以直接传入节点的 UDP 选项。宿主若只需统计 mesh 流量，可以在包装类型中嵌入该接口并覆盖 `ReadFrom` 或 `WriteTo`。节点会通过包装后的套接字调用 `ConfigureMeshQUIC`。统计整个物理端口的流量时，在调用 `NewUDP` 前包装原始套接字。[接口定义](../meshwire/transport.go)
- 分流器接管传入的物理套接字。关闭某个逻辑分支只结束该分支的监听或数据报 I/O，另一分支可以继续工作。已经交出的 TCP 连接由接收方关闭。每个逻辑 UDP 分支有独立的读写截止时间。节点关闭时为 QUIC 的最后一次写入留出最多一个 `DialTimeout`。整个服务退出时先关闭节点和网站，再关闭分流器以释放物理端口。

## 自建 QUIC transport

宿主自行创建 mesh QUIC transport 时，可直接在监听或拨号前调用配置方法。它设置 `transport.ConnectionIDGenerator` 和 `config.Tracer`，供分流器识别连接 ID 和无状态复位。监听和拨号使用同一份 QUIC 配置，TLS 的 `NextProtos` 只包含分流器使用的有效标识，可用 `meshwire.ResolveALPN` 将空配置解析为默认值。使用 `waysplice.Node` 时这些设置由节点完成。

```go
socket := udp.Mesh()
transport := &quic.Transport{Conn: socket}
config := &quic.Config{Versions: []quic.Version{quic.Version1}, EnableDatagrams: true}
socket.ConfigureMeshQUIC(transport, config)
```

## 部署边界

- TCP 分流用于客户端先发数据的服务。客户端 ALPN 列表只含约定的 mesh 标识时进入 `Mesh()`，其他可识别的 TCP 流量进入 `Other()`。TCP 交付从第一个原始字节开始，由接收方握手。
- mesh 使用 QUIC v1。网站可以独立使用 HTTP/3、QUIC v2、TLS 和客户端认证。mesh 认证及路径策略只影响 mesh 分支。UDP 单字节 `00` 保留给 NAT 打洞。
- TCP 分类与交付的总时限为 2 秒。逻辑 UDP 分支队满会丢弃新报文，应用按协议处理重传。[分流与容量](develop/architecture.md#共享端口)
- UDP 分支保留 `net.PacketConn` 的载荷、报文边界和源地址，包括零长度数据报。需按入站目的 IP 选择回包源地址时，分别绑定本地 IP。逻辑接口不传递逐包目的地址、ECN 或批量收发辅助信息。内核缓冲在物理套接字上配置。
- 节点入站容量使用 `MaxInboundHandshakes`。网站接收方负责自己的连接容量。[节点参数](integration.md#拨号探活与容量参数)
