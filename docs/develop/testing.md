# 构建、测试与故障重放

在仓库根目录执行[常规检查](../../AGENTS.md#验证)。下表用于单独复现场景。

| 场景 | 命令 |
| --- | --- |
| 重放故障，将 7 换为日志中的种子 | `go test -v -count=1 -timeout=3m -run '^TestSeededChaos$' ./e2e -args -extended -seed 7` |
| NAT 穿透与重绑定 | `go test -race -count=1 -run NAT ./e2e -args -extended` |
| 移动切网、中继切换、撤权与换证 | `go test -race -count=1 -run '^TestChaos' ./e2e -args -extended` |
| 共享端口 | `go test -race -count=1 ./e2e -args -extended -portshare` |
| 中继电路容量 | `go test -count=1 -run '^TestRelayCapacity$' . -args -full-relay-capacity` |
| 多节点中继 | `go test -count=1 -run '^TestRelayScale$' . -args -relay-scale` |
| 收发基准 | `go test -run '^$' -bench '^BenchmarkMeshIP$' -benchmem -count=3 .` |

[收发基准](../../mesh_test.go)中 `tcp-burst32` 按 32 个包计时，其余按单包计时。[共享 UDP 模糊测试](../../.github/workflows/fuzz.yml)在 GitHub Actions 手动触发。

## 联调与发布 yamux

```sh
root=$PWD
work=$(mktemp -d)
(cd "$work" && go work init "$root" "$root/client" "$root/yamux")
GOWORK="$work/go.work" make race
```

发布 `yamux/vX.Y.Z` 后，执行 `go get gopkg.d7z.net/waysplice/yamux@vX.Y.Z` 和 `make tidy`，用发布版重新验证。

## CLI 构建与打包

`make build` 生成 `build/waysplice`，`make package` 将 Linux 包和校验和写入 `build/packages/`。单独生成补全与手册用 `make cli-assets`。离线构建在[含依赖的源码包](../../.github/workflows/packages.yml)内执行 `go build -mod=vendor ./cmd/waysplice`。

## 网络客户端

[桌面包](../../Makefile)在 `build/client/`，Android 调试包在 `client/android/build/outputs/apk/debug/`。[安装与权限](../client.md#安装与权限)

| 目标 | 构建环境 |
| --- | --- |
| `make client-linux` | Ubuntu 安装 `build-essential pkg-config libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev`。 |
| [`make client-macos`](../../client/macos.sh) | Go 1.27.5 及以上、`zip`。macOS 需 Xcode 命令行工具。Linux 需 Python 3、`rsvg-convert`、Zig 和 `zig-macos-cross-toolchain` 的 `zcc-darwin-arm64`、`zcc-darwin-amd64`。 |
| [`make client-windows`](../../client/windows.sh) | amd64 和 arm64 的 MinGW 编译器、`zip`、`unzip`、`curl` 和 `sha256sum`。 |
| [`make client-android`](../../client/android/build.sh) | Linux x86_64，按 [Gradle 配置](../../client/android/build.gradle.kts)安装 SDK，设置 `ANDROID_HOME` 和 `ANDROID_NDK_HOME`。参考环境为 JDK 21、Gradle 9.2.1 和 NDK 29。 |

用 `bash client/android/build.sh lintDebug lintRelease` 检查 Android Lint。修改 [SVG](../../logos/waysplice.svg) 后用 `make logos` 更新 PNG，需 `rsvg-convert`。

## Linux 原生 TUN

需要 sudo、`/dev/net/tun`、网络与挂载命名空间权限、iproute2 和 util-linux。

- [网关测试](../../e2e/linux/tun.sh)验证[物理跃点与集群中继](../serve.md#跟踪物理路径与集群中继)。需要 `CAP_NET_RAW`、ping、支持 UDP、ICMP 和 TCP 的 traceroute、OpenSSL 和 Python 3。
- [客户端测试](../../client/test-linux.sh)在 systemd-resolved、resolvectl 和 dbus-daemon 齐备时另测 DNS。

```sh
make build
sudo bash e2e/linux/tun.sh "$PWD/build/waysplice"
bash client/test-linux.sh
```

## gVisor 网关

在宿主模块根目录为 [IPv4 网关](../addressing.md#网关转发检查)应用 [TTL 补丁](../../patches/gvisor-ipv4-ttl.patch)。首条命令会重建 `vendor/`。

```sh
go mod vendor
git apply --directory=vendor/gvisor.dev/gvisor patches/gvisor-ipv4-ttl.patch
go build -mod=vendor ./...
```

升级 gVisor 或修改适配器后，按 [CI 的 gateway 作业](../../.github/workflows/test.yml)验证 IPv4 TTL 与 IPv6 Hop Limit。
