# 构建、测试与故障重放

常规检查见[验证约定](../../AGENTS.md#验证)。在仓库根目录按场景运行以下命令。重放故障时将 `-seed` 的值换成日志中的种子。

```sh
go test -race -count=1 -run '^TestNAT' ./e2e
go test -race -count=1 ./e2e -args -extended -portshare
go test -v -count=1 -timeout=3m -run '^TestSeededChaos$' ./e2e -args -extended -seed 7
go test -count=1 -run '^TestRelay(Capacity|Scale)$' . -args -full-relay-capacity -relay-scale
go test -run '^$' -bench '^BenchmarkMeshIP$' -benchmem -count=3 .
```

[`BenchmarkMeshIP`](../../mesh_test.go) 测量从写入到对端接收的耗时。`tcp-burst32` 按整批 32 个包统计，其余场景按单包统计。

[共享 UDP 队列模糊测试](../../.github/workflows/fuzz.yml)仅在 GitHub Actions 手动触发，作业上限为一小时。

## 联调与发布 yamux

用临时工作区联调本地 `yamux/` 和两个调用模块。

```sh
root=$PWD
work=$(mktemp -d)
(cd "$work" && go work init "$root" "$root/client" "$root/yamux")
GOWORK="$work/go.work" make race
```

发布 `yamux/vX.Y.Z` 后，在根目录执行 `go get gopkg.d7z.net/waysplice/yamux@vX.Y.Z` 和 `make tidy`。核对根模块与客户端的依赖变更，用发布版重新验证。

## CLI 构建与打包

- `make build` 生成 `build/waysplice`。本地运行示例时，可在仓库根目录用 `export PATH="$PWD/build:$PATH"` 将它加入当前终端的搜索路径。
- `make package` 输出 Linux 包和校验和到 `build/packages/`。`make cli-assets` 单独生成补全与手册。
- 解压[发布源码包](../../.github/workflows/packages.yml)后用 `go build -mod=vendor ./cmd/waysplice` 离线构建。

## 网络客户端

[桌面包](../../Makefile)输出到 `build/client/`。macOS 的 [DMG](../client.md#macos-安装) 和[含 CLI 的 ZIP](../serve.md#macos-原生-tun) 可用 `VERSION=X.Y.Z` 指定版本。

| 构建目标 | 环境 |
| --- | --- |
| `make client-linux` | Ubuntu 安装 `build-essential pkg-config libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev`。 |
| [`make client-macos`](../../client/macos.sh) | Go 1.27.5 及以上、`zip`。macOS 需 Xcode 命令行工具。Linux 需 Python 3、`rsvg-convert`、Zig 和 `zig-macos-cross-toolchain` 提供的 `zcc-darwin-arm64`、`zcc-darwin-amd64`。 |
| [`make client-windows`](../../client/windows.sh) | amd64 和 arm64 的 MinGW 编译器、`zip`、`unzip`、`curl` 和 `sha256sum`。 |
| [`make client-android`](../../client/android/build.sh) | Linux x86_64、JDK 21、Gradle 9.2.1、[SDK 36](../../client/android/build.gradle.kts) 和 NDK 29。设置 `ANDROID_HOME` 和 `ANDROID_NDK_HOME`。 |

Android 调试包位于 `client/android/build/outputs/apk/debug/`。用 `bash client/android/build.sh lintDebug lintRelease` 检查 Android Lint。更新 [SVG](../../logos/waysplice.svg) 后安装 `rsvg-convert`，运行 `make logos`。

## Linux 原生 TUN

需要 sudo、`/dev/net/tun`、网络与挂载命名空间权限、iproute2 和 util-linux。[网关测试](../../e2e/linux/tun.sh)还需 ping、traceroute（支持 `-U`、`-I`、`-T`）、OpenSSL 和 Python 3。[客户端测试](../../client/test-linux.sh)在 systemd-resolved、resolvectl 和 dbus-daemon 齐备时另测 DNS。

```sh
make build
sudo bash e2e/linux/tun.sh "$PWD/build/waysplice"
bash client/test-linux.sh
```

## gVisor 网关

[IPv4 网关](../addressing.md#网关转发检查)需应用 [TTL 补丁](../../patches/gvisor-ipv4-ttl.patch)。在宿主模块根目录执行，按需替换补丁路径。首条命令会重建 `vendor/`。

```sh
go mod vendor
git apply --directory=vendor/gvisor.dev/gvisor patches/gvisor-ipv4-ttl.patch
go build -mod=vendor ./...
```

升级 gVisor 或修改适配器时，按 [CI 的 gateway 作业](../../.github/workflows/test.yml)验证 IPv4 TTL 与 IPv6 Hop Limit。
