# Waysplice

Waysplice embeds a private IPv4/IPv6 network in Go applications. Nodes authenticate with X.509 identities, exchange separate cluster grants and carry IP packets over QUIC or TLS 1.3/TCP. Signed discovery, UDP hole punching and authorized relays connect peers across NATs.

| Goal | Start here |
| --- | --- |
| Use VPN or port forwarding on Linux, macOS, Windows or Android | [Network client](docs/client.md) |
| Create a cluster and enroll members | [Network client](docs/client.md#创建集群与添加成员) · [Separate signers](docs/client.md#分别签发) · [CLI](docs/pki.md#交付客户端配置) |
| Run a node or gateway | [Two-node walkthrough](docs/quickstart.md) · [Node deployment](docs/serve.md) |
| Embed networking in a Go application | [Service and node APIs](docs/integration.md) · [Examples](#examples) |

## Installation

Use the [client installation guide](docs/client.md#安装与权限) for desktop and Android. On macOS, run `Waysplice.pkg` from the [DMG](docs/client.md#macos-安装) to install the app and its VPN helper.

For a standalone node, see [Linux packages](docs/serve.md#安装-linux-服务), [macOS](docs/serve.md#macos-原生-tun) or [Windows](docs/serve.md#windows-原生-tun). Build from source using the [CLI](docs/develop/testing.md#cli-构建与打包) or [client](docs/develop/testing.md#网络客户端) instructions.

For the Go library, run `go get gopkg.d7z.net/waysplice@<commit>` in your application's module. Replace `<commit>` with the published commit matching your checkout.

## Quick start

With the Go version specified in [go.mod](go.mod) or later, run two authenticated nodes on loopback from the repository root. The example creates temporary credentials.

```sh
go run ./examples/quickstart
```

Bob connects to Alice and sends an IPv6 packet. The example prints the negotiated transport and key exchange group, followed by `IPv6 fd13::2 -> fd13::1 (40 bytes)`.

## Reference

The guides are in Chinese. Run `go doc gopkg.d7z.net/waysplice` for the Go API.

- [CLI](docs/cli.md) · [YAML configuration](docs/serve-config.md) · [Local HTTP API](docs/serve.md#unix-http-api)
- [Addressing and routing](docs/addressing.md) · [Firewall](docs/serve-config.md#防火墙) · [Shared TCP and UDP listeners](docs/portshare.md)
- [Single-file YAML](docs/serve-config.md#单文件配置) · [Client exports and backups](docs/client.md#导出配置). Full configurations and workspace backups can contain plaintext node keys.

## Examples

Run `go run ./examples/<name>` from the repository root. The `tun` example requires [native TUN privileges](docs/integration.md#选择接入方式). The `vpn` example writes a YAML file containing a private key. See `go run ./examples/vpn -h` for options and delete the profile after use.

| Scenario | Examples |
| --- | --- |
| Peer discovery and relaying | [discovery](examples/discovery), [relay](examples/relay) |
| Subnet gateways and service addresses | [gateway](examples/gateway), [addressing](examples/addressing), [anycast](examples/anycast) |
| Host sockets and interfaces | [netstack](examples/netstack), [tun](examples/tun) |
| Shared HTTPS and mesh listeners | [portshare](examples/portshare) |
| Embedded deployments and client profiles | [service](examples/service), [vpn](examples/vpn) |
| Offline issuance and verification | [pki](examples/pki) |

## Development

[Repository conventions](AGENTS.md) · [Architecture](docs/develop/architecture.md) · [Mesh protocol](docs/develop/mesh.md) · [Testing and fault replay](docs/develop/testing.md)

## License

Waysplice originated from [Slack's Nebula](https://github.com/slackhq/nebula) and is distributed under the [MIT license](LICENSE). The yamux fork uses the [Mozilla Public License 2.0](yamux/LICENSE).
