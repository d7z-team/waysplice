# 与网站共享端口或使用 WebSocket

网站已经监听 443 时，可由它将指定路径[反代到节点](#websocket-入口)。需要同时提供原生 Mesh TCP、QUIC 和网站服务时，让节点监听公网端口并[转发网站流量](#转发给网站)。

## 转发给网站

将网站的 HTTPS 和 HTTP/3 监听改到回环地址的 8443。在本机 `node.yml` 中按需配置 TCP、UDP，重启节点。

```yaml
transport:
  listen:
    tcp: ['0.0.0.0:443']
    udp: ['0.0.0.0:443']
  tcp_fallback: '127.0.0.1:8443'
  udp_fallback: '127.0.0.1:8443'
```

客户端只提供一个匹配的 [ALPN](serve-config.md#外层传输与探活) 时进入 Mesh，认证失败即结束握手。其余应用流量转给对应后端，由网站自行处理 TLS。未设置后端的协议由节点直接处理。

**后端会接收未认证的公网流量**，看到的源地址是转发端。只接入适合对外开放的服务，UDP 后端应具备防放大保护。Mesh 防火墙只管内层 IP。

ALPN 用于分流。知道任一有效标识的客户端可在提交自己的证书前看到节点身份链。网站和 Mesh 应使用不同标识。

## WebSocket 入口

在节点上绑定回环地址，向反向代理开放一个路径。

```yaml
transport:
  listen:
    ws: ['ws://127.0.0.1:8080/mesh']
```

在网站上将同一路径反代到该监听。例如在 Caddy 站点内添加以下规则。

```caddyfile
reverse_proxy /mesh 127.0.0.1:8080
```

发起端设置 `static_peers: ['wss://mesh.example.com/mesh']`。代理须支持 HTTP/1.1 Upgrade，证书须受客户端信任且匹配域名。填写最终路径，客户端不跟随重定向。WS 和 WSS 都保留节点间的双向 TLS，WSS 另有网站 TLS 的握手和封装开销。

## 接入与关闭

Go 宿主可直接接管网站分支。[完整示例](../examples/portshare/main.go)在回环地址验证 Mesh、HTTP/2 和 HTTP/3。

```sh
go run ./examples/portshare -alpn lab/2,lab/1
```

用 `meshwire.ResolveALPN(opts.Transport.ALPN, opts.Auth.ClusterCA)` 取得接收列表，传给 `portshare.NewTCP` 和 `portshare.NewUDP`。双栈按地址族分别创建分流器。

```go
opts.Transport.TCP4, opts.Transport.UDP4 = tcp.Mesh(), udp.Mesh()
httpsListener, http3Socket := tcp.Other(), udp.Other()
```

- 构造成功后分流器接管套接字，失败时由调用方关闭。两个分支可独立关闭。退出时先关闭节点和网站，再关闭分流器。
- TCP 服务须由客户端先发送数据。分流和交付共限 2 秒。接收方从首字节开始读取，并负责关闭已接收的连接。
- UDP 分支保留报文边界和原始源地址。单字节 `00` 保留给 NAT 打洞。需要按入站目的 IP 选择回包源地址时，分别绑定本地 IP。

## 自建 QUIC transport

`waysplice.Node` 自动配置共享套接字。包装 `udp.Mesh()` 时应保留 [meshwire.SharedSocket](../meshwire/transport.go) 接口。自行管理 QUIC 时，在监听或拨号前配置分流，并保留连接 ID 生成器和 Tracer。

```go
socket := udp.Mesh()
transport := &quic.Transport{Conn: socket}
config := &quic.Config{Versions: []quic.Version{quic.Version1}, EnableDatagrams: true}
socket.ConfigureMeshQUIC(transport, config)
```
