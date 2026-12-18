# Waysplice

Waysplice embeds a private IPv4/IPv6 network in Go applications. Nodes authenticate with X.509 identities, exchange separate cluster grants and carry IP packets over QUIC or TLS 1.3/TCP. Signed discovery, UDP hole punching and authorized relays connect peers across NATs.

Use raw IP packets, a gVisor user-space stack or Linux TUN. The optional [stateful firewall](docs/serve-config.md#防火墙) matches certificate groups, peers, addresses, protocols and destination ports.

## Installation

Use Go 1.27.3 or later. Build the CLI from the repository root and add it to the current shell's path.

```sh
make build
export PATH="$PWD/build:$PATH"
waysplice --help
```

For a Go application, run `go get gopkg.d7z.net/waysplice@<commit>` in the application's module, replacing `<commit>` with a published commit matching your checkout. The root tags through `v0.0.3` declare the old module path.

Waysplice uses [Mesh v1](docs/develop/mesh.md). Peers and shared listeners must agree on the ALPN, which defaults to `waysplice-mesh/1`.

## Quick start

Run two authenticated nodes on loopback with ephemeral credentials from the repository root.

```sh
go run ./examples/quickstart
```

To run separate processes, follow the [two-node CLI walkthrough](docs/quickstart.md). It covers offline issuance, YAML configuration and an HTTP request through the mesh.

## Packages and guides

The guides are in Chinese. Use `go doc gopkg.d7z.net/waysplice` for the Go API.

| Package | Guide |
| --- | --- |
| `waysplice` | [Embed a node](docs/integration.md) and [configure addressing and routing](docs/addressing.md) |
| `waysplicegvisor`, `waysplicetun` | [User-space sockets, Linux TUN and host VPN interfaces](docs/integration.md#选择接入方式) |
| `portshare`, `meshwire` | [Share TCP and UDP listeners with host services](docs/portshare.md) |
| `portmap` | [Forward TCP and UDP between host and mesh sockets](docs/serve-config.md#端口转发) |
| `service`, `service/localapi` | [Deploy and manage a node](docs/serve.md), [YAML reference](docs/serve-config.md) and [CLI reference](docs/cli.md) |
| `firewall` | [Inbound and outbound rules and connection tracking](docs/serve-config.md#防火墙) |
| `pki` | [Offline issuance, certificate verification and revocation checks](docs/pki.md) |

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
