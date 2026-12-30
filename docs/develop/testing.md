# 构建、测试与故障重放

在仓库根目录执行[常规检查](../../AGENTS.md#验证)。[端到端测试](../../e2e)用 `-extended` 开启扩展场景，共享端口另加 `-portshare`。重放 `make chaos` 故障时将 `7` 换成日志中的种子。

```sh
go test -v -count=1 -timeout=3m -run '^TestSeededChaos$' ./e2e -args -extended -seed 7
```

| 专项检查 | 运行方式 |
| --- | --- |
| 共享 UDP 模糊测试 | 手动触发 [fuzz](../../.github/workflows/fuzz.yml) 工作流 |
| 中继容量 | `go test -count=1 -run '^TestRelayCapacity$' . -args -full-relay-capacity` |
| 中继规模 | `go test -count=1 -run '^TestRelayScale$' . -args -relay-scale` |
| IP 收发性能 | `go test -run '^$' -bench '^BenchmarkMeshIP$' -benchmem -count=3 .` |

## 协议代码生成

修改 [mesh.proto](../../internal/protocol/mesh.proto) 后用 `make proto` 生成并提交 `mesh.pb.go`。需安装 `protoc`。

## 联调与发布 yamux

```sh
root=$PWD
work=$(mktemp -d)
(cd "$work" && go work init "$root" "$root/client" "$root/yamux")
GOWORK="$work/go.work" make race
```

发布 `yamux/vX.Y.Z` 后，在仓库根目录确认 `go env GOWORK` 为空或 `off`，再执行 `go get gopkg.d7z.net/waysplice/yamux@vX.Y.Z`、`make tidy` 和 `make race`。

## CLI 构建与打包

`make build` 生成 `build/waysplice`，`make package` 生成 `build/packages/` 下的 Linux 包和校验和。用 `make cli-assets` 生成补全和手册。[离线源码包](../../.github/workflows/packages.yml)用 `go build -mod=vendor ./cmd/waysplice` 构建。

## 网络客户端

[构建产物](../../Makefile)位于 `build/client/` 或 `client/android/build/outputs/apk/debug/`。[安装与权限](../client.md#安装与权限)

| 目标 | 构建环境 |
| --- | --- |
| `make client-linux` | C 编译器、`pkg-config` 和 [CI 中的图形开发库](../../.github/workflows/test.yml)。 |
| [`make client-macos`](../../client/macos.sh) | Go ≥ 1.27.5、`zip`。macOS 需 Xcode 命令行工具，Linux 交叉构建另备 Python 3、`rsvg-convert`、Zig 和 `zig-macos-cross-toolchain`。 |
| [`make client-windows`](../../client/windows.sh) | amd64 和 arm64 的 MinGW 编译器、`zip`、`unzip`、`curl` 和 `sha256sum`。 |
| [`make client-android`](../../client/android/build.sh) | Linux x86_64、与[构建插件](../../client/android/build.gradle.kts)匹配的 JDK 和 Gradle。设置 `ANDROID_HOME` 和 `ANDROID_NDK_HOME`。 |

Android Lint 用 `bash client/android/build.sh lintDebug lintRelease`。修改 [SVG](../../logos/waysplice.svg) 后执行 `make logos`（依赖 `rsvg-convert`）。

## Linux 原生 TUN

需 sudo、`/dev/net/tun`、iproute2、util-linux 和网络、挂载命名空间权限。[网关测试](../../e2e/linux/tun.sh)另需 `CAP_NET_RAW`、ping、OpenSSL、Python 3 和支持 UDP、ICMP、TCP 的 traceroute。[客户端测试](../../client/test-linux.sh)在 systemd-resolved、resolvectl 和 dbus-daemon 齐备时另测 DNS。

```sh
make build
sudo bash e2e/linux/tun.sh "$PWD/build/waysplice"
bash client/test-linux.sh
```

## gVisor 网关

在宿主模块根目录应用 [IPv4 TTL 补丁](../../patches/gvisor-ipv4-ttl.patch)。按实际位置调整路径，`go mod vendor` 会重建 `vendor/`。

```sh
go mod vendor
git apply --directory=vendor/gvisor.dev/gvisor patches/gvisor-ipv4-ttl.patch
go build -mod=vendor ./...
```

升级 gVisor 或修改适配器后按 [CI 的 gateway 作业](../../.github/workflows/test.yml)验证。
