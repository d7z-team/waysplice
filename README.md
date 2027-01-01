# Waysplice

Waysplice embeds a private IPv4/IPv6 network in Go applications. Nodes authenticate with X.509 identities, exchange separate cluster grants and carry IP packets over QUIC, TLS 1.3/TCP or WebSockets (WS/WSS). Signed discovery, UDP hole punching and authorized relays connect peers across NATs.

| Goal | Start here |
| --- | --- |
| Use VPN or port forwarding on Linux, macOS, Windows or Android | [Network client](docs/client.md) · [Port mappings and PROXY Protocol](docs/serve.md#用户态端口映射) |
| Manage CAs and enroll members | [Signing-only mode](docs/client.md#ca-与证书) · [Cluster setup](docs/client.md#创建集群与添加成员) · [Deployment templates](docs/client.md#配置模板) · [Offline issuance](docs/pki.md) |
| Run a node | [Two-node walkthrough](docs/quickstart.md) · [Node deployment](docs/serve.md) · [Cluster upgrades](docs/serve.md#升级集群) |
| Diagnose a connection | [Routes and paths](docs/serve.md#核对路由与路径) · [Mesh topology](docs/serve.md#网络拓扑) · [Stalls and idle disconnects](docs/serve.md#排查卡顿与空闲断线) · [Traceroute](docs/serve.md#跟踪物理路径与集群中继) |
| Connect networks through a gateway | [Access Waysplice from an existing VPN or LAN](docs/ingress.md) · [Per-peer egress](docs/egress.md) |
| Embed networking in a Go application | [Service and node APIs](docs/integration.md) · [Examples](#examples) |

## Installation

- [Network client](docs/client.md#安装与权限) · [Build from source](docs/develop/testing.md#网络客户端)
- Standalone node on [Linux](docs/serve.md#安装-linux-服务), [macOS](docs/serve.md#macos-原生-tun) or [Windows](docs/serve.md#windows-原生-tun) · [Build the CLI](docs/develop/testing.md#cli-构建与打包)
- For the development API, run `go get gopkg.d7z.net/waysplice@master` in your application module. Replace `master` with a commit hash to match a specific revision.

## Quick start

With the Go version specified in [go.mod](go.mod) or later, run two authenticated nodes on loopback from the repository root. The example creates temporary credentials.

```sh
go run ./examples/quickstart
```

Bob sends an IPv6 packet to Alice. The example prints the transport and key exchange group, followed by `IPv6 fd13::2 -> fd13::1 (40 bytes)`.

The [stateful firewall](docs/serve-config.md#防火墙) allows local outbound traffic and tracked replies by default. New inbound and forwarded traffic require explicit rules. In this example Alice allows packets from Bob.

## Reference

The guides are in Chinese. Run `go doc gopkg.d7z.net/waysplice` for the Go API.

- [CLI](docs/cli.md) · [Node and client YAML](docs/serve-config.md) · [Local HTTP API](docs/serve.md#unix-http-api)
- [Addressing](docs/addressing.md) · [Anycast and gateway selection](docs/addressing.md#自动选路) · [NAT traversal and relays](docs/serve.md#自动发现与中继) · [Pinned upstream](docs/serve.md#固定上游)
- [Path policy](docs/serve-config.md#路径策略) · [Path selection and failover](docs/serve.md#主线选择) · [Multipath transmission](docs/serve.md#双路径发送)
- [Share TCP and UDP ports with a website](docs/portshare.md#转发给网站) · [WebSocket reverse proxy](docs/portshare.md#websocket-入口)
- [Single-file YAML](docs/serve-config.md#单文件配置) · [Client exports and backups](docs/client.md#导出配置) · [Node credentials](docs/pki.md). Full configurations and workspace backups can contain plaintext node keys.

## Examples

Run `go run ./examples/<name>` from the repository root. The `tun` example requires [native TUN privileges](docs/integration.md#选择接入方式). The `vpn` example writes a temporary YAML file containing a private key. Delete the file after use.

| Scenario | Examples |
| --- | --- |
| Peer discovery, preferred static entry points and a pinned WebSocket upstream | [discovery](examples/discovery) |
| Relayed traffic and authorized topology queries | [relay](examples/relay) |
| Subnet gateways and service addresses | [gateway](examples/gateway), [addressing](examples/addressing), [anycast](examples/anycast) |
| Host sockets and interfaces | [netstack](examples/netstack), [tun](examples/tun) |
| Shared HTTPS and mesh listeners | [portshare](examples/portshare) |
| Embedded deployments and client profiles | [service](examples/service), [vpn](examples/vpn) |
| Offline issuance and verification | [pki](examples/pki) |

## Development

[Repository conventions](AGENTS.md) · [Architecture](docs/develop/architecture.md) · [Mesh protocol](docs/develop/mesh.md) · [Testing and fault replay](docs/develop/testing.md)

## License

Waysplice originated from [Slack's Nebula](https://github.com/slackhq/nebula) and is distributed under the [MIT license](LICENSE). The yamux fork uses the [Mozilla Public License 2.0](yamux/LICENSE).
