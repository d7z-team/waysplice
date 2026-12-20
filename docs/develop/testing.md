# 构建、测试与故障重放

在 Linux 上从仓库根目录执行[常规验证](../../AGENTS.md#验证)。Go 版本见 [go.mod](../../go.mod)，各模块的构建标签与命令见 [Makefile](../../Makefile)。

## 运行测试

用 `go test -list '^Test' ./e2e` 查找场景。验证 [NAT 首次建链](../../e2e/nat_test.go)时，普通和共享端口都要覆盖稳定映射与拨号中才出现的映射。

```sh
go test -race -count=1 -run '^TestNAT(Paths|MappingDuringDial)$' ./e2e
go test -race -count=1 -run '^TestNAT(Paths|MappingDuringDial)$' ./e2e -args -portshare
```

[扩展故障场景](../../e2e/chaos_test.go)加 `-args -extended`。重放失败种子时替换下例的 `7`，共享端口场景再加 `-portshare`。

```sh
go test -v -count=1 -timeout=3m -run '^TestSeededChaos$' ./e2e -args -extended -seed 7
```

[电路容量](../../circuit_capacity_test.go)和[多节点转发](../../relay_fairness_test.go)压力测试分别用 `-args -full-relay-capacity` 和 `-args -relay-scale` 开启。[双节点教程](../../cmd/waysplice/quickstart_test.go)和[控制帧模糊测试](../../wire_test.go)可单独运行。

```sh
go test -count=1 -run '^TestCLIQuickstart$' ./cmd/waysplice
go test -run '^$' -fuzz '^FuzzControlFrames$' -fuzztime=15s .
```

## 联调与发布 yamux

临时 Go 工作区可让根模块使用本地 `yamux/`，保持发布依赖不变。

```sh
root=$PWD
work=$(mktemp -d)
(cd "$work" && go work init "$root" "$root/yamux")
GOWORK="$work/go.work" go test -race ./...
```

发布使用 `yamux/vX.Y.Z` 标签。版本可用后，在根目录执行 `go get gopkg.d7z.net/waysplice/yamux@vX.Y.Z` 和 `make tidy`，核对依赖差异并重跑验证。

## CLI 构建与打包

`make build` 生成 `build/waysplice`。用 `export PATH="$PWD/build:$PATH"` 在当前终端运行[双节点示例](../quickstart.md)。

`make cli-assets` 生成补全和手册。`make package` 将 Linux 软件包及校验和写入 `build/packages/`。[发布作业](../../.github/workflows/packages.yml)另提供含根模块依赖的源码包。解压后在源码根目录用 `go build -mod=vendor ./cmd/waysplice` 离线构建 CLI。

## 网络客户端

| 目标 | 构建环境 |
| --- | --- |
| `make client-linux` | Ubuntu 安装 `build-essential pkg-config libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev`。 |
| `make client-windows` | 安装 amd64、arm64 的 MinGW 编译器和 `zip`、`unzip`。[脚本](../../client/windows.sh)自动下载并校验 Wintun，可用 `CC_AMD64`、`CC_ARM64` 和 `WINTUN_ARCHIVE` 指定编译器和本地 ZIP。 |
| `make client-android` | Linux x86_64 上可用 JDK 21、Gradle 9.2.1、[SDK 36](../../client/android/build.gradle.kts) 和 NDK 29。将 `gradle` 加入 PATH，设置 `ANDROID_HOME` 和 `ANDROID_NDK_HOME`。同时检查 Lint 用 `bash client/android/build.sh lintDebug lintRelease`。 |

桌面包位于 `build/client/`。Android 的 arm64-v8a 和 x86_64 调试包位于 `client/android/build/outputs/apk/debug/`。更新[图标](../../logos/waysplice.svg)后用 `make logos` 生成 PNG，需安装 `rsvg-convert`。

用 [VPN 示例](../../examples/vpn)生成导入样本，实机检查切网、休眠恢复和断开后的路由与 DNS。

## Linux 原生 TUN

需要 sudo、`/dev/net/tun`、网络与挂载命名空间权限、iproute2 和 util-linux。[网关与中继跟踪](../../e2e/linux/tun.sh)还需 ping、支持 `-U`、`-I`、`-T` 的 traceroute、OpenSSL 和 Python 3。[客户端验收](../../client/test-linux.sh)在有 systemd-resolved、resolvectl 和 dbus-daemon 时会验证 DNS 切换。

```sh
make build
sudo bash e2e/linux/tun.sh "$PWD/build/waysplice"
bash client/test-linux.sh
```

## gVisor 网关

当前版本的 gVisor 在 IPv4 单播转发时可能读到已复用的包头，导致 TTL 失真。部署[IPv4 网关](../addressing.md#网关转发检查)时，在宿主模块根目录应用[补丁](../../patches/gvisor-ipv4-ttl.patch)后构建。`go mod vendor` 会重建 `vendor/`。

以下命令在 Waysplice 仓库根目录执行。其他宿主需替换补丁路径，并使用自己的网关测试。

```sh
go mod vendor
git apply --directory=vendor/gvisor.dev/gvisor patches/gvisor-ipv4-ttl.patch
go test -mod=vendor -race -count=1 -run '^TestNodeGVisorForwardingAndDetach$' ./e2e -args -patched-gvisor
go build -mod=vendor ./...
```

升级 gVisor 或修改适配器时，在独立工作副本复跑 [CI 的 gateway 作业](../../.github/workflows/test.yml)。
