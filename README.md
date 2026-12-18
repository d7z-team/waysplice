# Waysplice

Waysplice embeds a private IPv4/IPv6 network in Go applications. Nodes authenticate with X.509 identities, exchange separate cluster grants and carry IP packets over QUIC or TLS 1.3/TCP. Signed discovery, UDP hole punching and authorized relays connect peers across NATs.

Use raw IP packets, a gVisor user-space stack or Linux TUN. The optional [stateful firewall](docs/serve-config.md#防火墙) matches certificate groups, peers, addresses, protocols and destination ports.

## Installation

Use Go 1.27.3 or later. Peers must agree on [Mesh v2](docs/develop/mesh.md) and the ALPN value, which defaults to `waysplice-mesh/2`.

```sh
# Add the library to a Go module
go get gopkg.d7z.net/waysplice

# Install the CLI
go install gopkg.d7z.net/waysplice/cmd/waysplice@latest
waysplice --help
```

To build this checkout, run `make build` and use `./build/waysplice`. [Linux packages and service setup](docs/serve.md#安装-linux-服务) cover amd64 and arm64.

## Quick start

Run two authenticated nodes on loopback with ephemeral credentials from the repository root.

```sh
go run ./examples/quickstart
```

- **Embed a node** using the [Go example](examples/quickstart/main.go) and [integration guide](docs/integration.md).
- **Run standalone nodes** with the [CLI walkthrough](docs/quickstart.md). It covers offline issuance, YAML configuration and an HTTP request through the mesh.

## Packages

| Package | Purpose |
| --- | --- |
| `waysplice` | Node lifecycle, authentication, discovery, routing, and IP delivery |
| `waysplicegvisor` | User-space TCP/UDP sockets and mesh NIC integration |
| `waysplicetun` | Linux TUN interfaces and host routes |
| `portshare`, `meshwire` | Sharing TCP/UDP listeners with host services |
| `portmap` | TCP/UDP forwarding between host and mesh sockets |
| `service`, `service/localapi` | YAML deployments and local node management |
| `firewall` | Inbound and outbound rules and per-attachment connection tracking |
| `pki` | Offline X.509 issuance, credential validation, and CMS signatures |

TUN and the local management socket require Linux. Embedded hosts can also [supply a VPN interface](docs/integration.md#接入宿主-vpn-接口) on Android or iOS.

## Examples

Run `go run ./examples/<name>` from the repository root. The `tun` example needs Linux, `/dev/net/tun` and `CAP_NET_ADMIN`.

| Scenario | Examples |
| --- | --- |
| Peer discovery and relaying | [discovery](examples/discovery), [relay](examples/relay) |
| Subnet gateways and service addresses | [gateway](examples/gateway), [addressing](examples/addressing), [anycast](examples/anycast) |
| Host sockets and interfaces | [netstack](examples/netstack), [tun](examples/tun) |
| Shared HTTPS and mesh listeners | [portshare](examples/portshare) |
| Embedded deployments | [service](examples/service) |
| Offline issuance and verification | [pki](examples/pki) |

## Documentation

Run `go doc gopkg.d7z.net/waysplice` for the Go API. Project guides are in Chinese.

- [CLI command reference](docs/cli.md) and [two-node walkthrough](docs/quickstart.md)
- [Go integration](docs/integration.md)
- [Node deployment](docs/serve.md) and [YAML reference](docs/serve-config.md)
- [Certificate issuance, replacement, and revocation](docs/pki.md)
- [Addressing and routing](docs/addressing.md)
- [Sharing listeners](docs/portshare.md)

## Development

```sh
make fmt
make lint
make check
make race
make chaos
```

The root module uses the released yamux version pinned in `go.mod`. Tests also cover the independent `yamux/` module. See the [repository conventions](AGENTS.md), [architecture](docs/develop/architecture.md), [mesh protocol](docs/develop/mesh.md), and [test and fault replay guide](docs/develop/testing.md).

## License

Waysplice originated from [Slack's Nebula](https://github.com/slackhq/nebula) and is distributed under the [MIT license](LICENSE). The yamux fork uses the [Mozilla Public License 2.0](yamux/LICENSE).
