# Waysplice

Waysplice is a Go library for private IPv4/IPv6 networking inside applications. Nodes authenticate with X.509 identities and separate cluster grants, discover peers, and carry IP packets over QUIC or TLS 1.3 over TCP. UDP hole punching and authorized relays connect peers across NATs.

Use the library with raw IP packets, a gVisor user-space stack, or a Linux TUN device. The `waysplice` command runs nodes from YAML and provides certificate issuance, renewal, and revocation tools.

## Installation

Requires Go 1.27.3 or later.

For a Go application:

```sh
go get gopkg.d7z.net/waysplice
```

Install the command:

```sh
go install gopkg.d7z.net/waysplice/cmd/waysplice@latest
waysplice --help
```

Or build from the repository root:

```sh
make build
./build/waysplice --help
```

Linux packages are available for amd64 and arm64 in APK, DEB, RPM, and Arch Linux formats. [Installation and service setup](docs/serve.md#安装-linux-服务)

## Quick start

Run two authenticated nodes on loopback with ephemeral credentials:

```sh
go run gopkg.d7z.net/waysplice/examples/quickstart@latest
```

For application code, start with the [runnable Go example](examples/quickstart/main.go) and [integration guide](docs/integration.md). For standalone nodes, follow the [CLI walkthrough](docs/quickstart.md) to issue credentials, prepare YAML, and forward an HTTP request through the mesh.

A certificate service uses one initialized CA state directory and its signing key. The [PKI guide](docs/pki.md) covers offline issuance, initialization for a new CA or a complete inventory, issuing credentials, and exposing renewal and CRL endpoints.

Shell completion is available with `waysplice completion bash`, `zsh`, `fish`, or `powershell`. Linux packages install completion files and man pages. [CLI reference](docs/cli.md#shell-补全与手册)

## Packages

| Package | Purpose |
| --- | --- |
| `waysplice` | Node lifecycle, authentication, discovery, routing, and IP delivery |
| `waysplicegvisor` | User-space TCP/UDP sockets and mesh NIC integration |
| `waysplicetun` | Linux TUN interfaces and host routes |
| `portshare`, `meshwire` | Sharing TCP/UDP listeners with host services |
| `portmap` | TCP/UDP forwarding between host and mesh sockets |
| `service`, `service/localapi` | YAML deployments and local node management |
| `pki`, `pki/renewal` | Certificate profiles, validation, and renewal proofs |
| `pki/issuer`, `pki/issuerhttp` | Local CA history and HTTP renewal/CRL publication |

Linux TUN and the local management socket require Linux. The embedded service also supports host-provided VPN interfaces; Android/iOS integration is described in the [host interface guide](docs/integration.md#接入宿主-vpn-接口).

## Examples

From the repository root, run `go run ./examples/<name>`.

| Scenario | Examples |
| --- | --- |
| Peer discovery and relaying | [discovery](examples/discovery), [relay](examples/relay) |
| Subnet gateways and service addresses | [gateway](examples/gateway), [addressing](examples/addressing), [anycast](examples/anycast) |
| Host sockets and interfaces | [netstack](examples/netstack), [tun](examples/tun) |
| Shared HTTPS and mesh listeners | [portshare](examples/portshare) |
| Embedded deployments | [service](examples/service) |
| Certificate issuance and services | [pki](examples/pki), [authority](examples/authority) |

## Documentation

Run `go doc gopkg.d7z.net/waysplice` for the Go API. Project guides are in Chinese.

- [CLI command reference](docs/cli.md) and [two-node walkthrough](docs/quickstart.md)
- [Go integration](docs/integration.md)
- [Node deployment](docs/serve.md) and [YAML reference](docs/serve-config.md)
- [Certificate issuance, renewal, and revocation](docs/pki.md)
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

The root module uses the released yamux version pinned in `go.mod`; `yamux/` is tested as a separate module. See the [repository conventions](AGENTS.md), [architecture](docs/develop/architecture.md), [mesh protocol](docs/develop/mesh.md), and [test and fault replay guide](docs/develop/testing.md).

## License

Waysplice originated from [Slack's Nebula](https://github.com/slackhq/nebula) and is distributed under the [MIT license](LICENSE). The yamux fork uses the [Mozilla Public License 2.0](yamux/LICENSE).
