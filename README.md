# Waysplice

Waysplice embeds a private IPv4/IPv6 network in Go applications. Nodes authenticate with X.509 identities, exchange separate cluster grants and carry IP packets over QUIC or TLS 1.3/TCP. Signed discovery, UDP hole punching and authorized relays connect peers across NATs.

| Goal | Start here |
| --- | --- |
| Use VPN or port forwarding on Linux, Windows or Android | [Network client](docs/client.md) |
| Set up a CA and issue node credentials | [Client](docs/client.md#ca-与证书) · [Offline issuance](docs/pki.md) |
| Run a node or gateway | [Two-node walkthrough](docs/quickstart.md) · [Node deployment](docs/serve.md) |
| Embed networking in a Go application | [Service and node APIs](docs/integration.md) · [Examples](#examples) |

## Installation

[Linux packages](docs/serve.md#安装-linux-服务) include the CLI and node service. For source builds, see the [CLI](docs/develop/testing.md#cli-构建与打包) and [graphical client](docs/develop/testing.md#网络客户端) instructions.

Use a [complete `.waysplice` archive](docs/serve-config.md#客户端配置包) to run one identity in the CLI or the graphical client. To move all networks, their settings and CA records, use the [workspace backup](docs/client.md#导出配置). Transfer both formats securely. Node keys are plaintext by default.

For the Go library, run `go get gopkg.d7z.net/waysplice@<commit>` in your application's module. Replace `<commit>` with the published commit matching your checkout.

## Quick start

With the Go version specified in [go.mod](go.mod) or later, run two authenticated nodes on loopback from the repository root. The example creates temporary credentials.

```sh
go run ./examples/quickstart
```

Bob connects to Alice and sends an IPv6 packet. The example prints the negotiated transport and key exchange group, followed by `IPv6 fd13::2 -> fd13::1 (40 bytes)`.

## Packages and guides

The guides are in Chinese. Use `go doc gopkg.d7z.net/waysplice` for the Go API.

| Package | Guide |
| --- | --- |
| `waysplice` | [Embed a node](docs/integration.md) and [configure addressing and routing](docs/addressing.md) |
| `waysplicegvisor`, `waysplicetun` | [User-space sockets, native TUN and host VPN interfaces](docs/integration.md#选择接入方式) |
| `portshare`, `meshwire` | [Share TCP and UDP listeners with host services](docs/portshare.md) |
| `portmap` | [Forward TCP and UDP between host and mesh sockets](docs/serve-config.md#端口转发) |
| `service`, `service/localapi` | [Local HTTP API](docs/serve.md#unix-http-api), [YAML reference](docs/serve-config.md) and [CLI reference](docs/cli.md) |
| `firewall` | [Stateful rules for groups, peers, addresses, protocols and ports](docs/serve-config.md#防火墙) |
| `pki` | [Offline issuance, certificate verification and revocation checks](docs/pki.md) |

## Examples

Run `go run ./examples/<name>` from the repository root. The `tun` example requires [Linux TUN privileges](docs/serve.md#linux-主机与站点网关) or a [Windows administrator shell with Wintun](docs/serve.md#windows-原生-tun). The `vpn` example writes a temporary profile. Use `-forward` for port forwarding and `-password-file FILE` to encrypt the node key. Delete the profile after use.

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
