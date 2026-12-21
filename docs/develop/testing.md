# 构建、测试与故障重放

从仓库根目录执行[常规验证](../../AGENTS.md#验证)。Go 版本见 [go.mod](../../go.mod)，各模块的命令与构建标签见 [Makefile](../../Makefile)。

## 运行测试

`go test -list '^Test' ./e2e` 列出端到端场景。以下命令分别验证[普通与共享端口 NAT](../../e2e/nat_test.go)，并重放[故障种子](../../e2e/chaos_test.go) 7。重放共享端口故障时追加 `-portshare`。

```sh
go test -race -count=1 -run '^TestNAT' ./e2e
go test -race -count=1 -run '^TestNAT' ./e2e -args -portshare
go test -v -count=1 -timeout=3m -run '^TestSeededChaos$' ./e2e -args -extended -seed 7
```

根模块的[电路容量](../../circuit_capacity_test.go)与[多节点转发](../../relay_fairness_test.go)压力测试分别用 `-args -full-relay-capacity` 和 `-args -relay-scale` 开启。[双节点教程验证](../../cmd/waysplice/quickstart_test.go) · [控制帧模糊测试](../../wire_test.go)

## 联调与发布 yamux

临时工作区让根模块使用本地 `yamux/`，不改动发布依赖。

```sh
root=$PWD
work=$(mktemp -d)
(cd "$work" && go work init "$root" "$root/yamux")
GOWORK="$work/go.work" go test -race ./...
```

发布使用 `yamux/vX.Y.Z` 标签。版本可用后，在根目录执行 `go get gopkg.d7z.net/waysplice/yamux@vX.Y.Z` 和 `make tidy`，核对依赖差异并重跑验证。

## CLI 构建与打包

| 命令 | 产物 |
| --- | --- |
| `make build` | `build/waysplice`。执行 `export PATH="$PWD/build:$PATH"` 后可运行[双节点示例](../quickstart.md)。 |
| `make cli-assets` | `build/cli/` 下的补全与手册。 |
| `make package` | `build/packages/` 下的 Linux 软件包与校验和。 |

[发布作业](../../.github/workflows/packages.yml)另提供含根模块依赖的源码包。解压后在源码根目录用 `go build -mod=vendor ./cmd/waysplice` 离线构建 CLI。

## 网络客户端

| 命令 | 构建环境 |
| --- | --- |
| `make client-linux` | Ubuntu 安装 `build-essential pkg-config libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev`。 |
| `make client-windows` | amd64 和 arm64 的 MinGW 编译器、`zip`、`unzip`。[脚本](../../client/windows.sh)自动下载并校验 Wintun，可用 `CC_AMD64`、`CC_ARM64` 和 `WINTUN_ARCHIVE` 指定编译器和本地 ZIP。 |
| `make client-android` | Linux x86_64，JDK 21、Gradle 9.2.1、[SDK 36](../../client/android/build.gradle.kts) 和 NDK 29。将 `gradle` 加入 PATH，设置 `ANDROID_HOME` 和 `ANDROID_NDK_HOME`。 |

桌面包位于 `build/client/`。Android 两种架构的调试包位于 `client/android/build/outputs/apk/debug/`。可用 `bash client/android/build.sh lintDebug lintRelease` 同时检查 Lint。更新[图标](../../logos/waysplice.svg)后用 `make logos` 生成 PNG，需安装 `rsvg-convert`。

用 [VPN 示例](../../examples/vpn)生成导入样本，实机检查切网、休眠恢复和断开后的路由与 DNS。

## Linux 原生 TUN

需要 sudo、`/dev/net/tun`、网络与挂载命名空间权限、iproute2 和 util-linux。[网关与中继跟踪](../../e2e/linux/tun.sh)还需 ping、支持 `-U`、`-I`、`-T` 的 traceroute、OpenSSL 和 Python 3。[客户端验收](../../client/test-linux.sh)在有 systemd-resolved、resolvectl 和 dbus-daemon 时会验证 DNS 切换。

```sh
make build
sudo bash e2e/linux/tun.sh "$PWD/build/waysplice"
bash client/test-linux.sh
```

## gVisor 网关

当前 gVisor 版本的 [IPv4 网关](../addressing.md#网关转发检查)需应用 [TTL 修复](../../patches/gvisor-ipv4-ttl.patch)。在独立工作副本执行以下命令，`go mod vendor` 会重建 `vendor/`。其他宿主在自己的模块根目录执行，替换补丁路径。

```sh
go mod vendor
git apply --directory=vendor/gvisor.dev/gvisor patches/gvisor-ipv4-ttl.patch
go build -mod=vendor ./...
```

升级 gVisor 或修改适配器时，按 [CI 的 gateway 作业](../../.github/workflows/test.yml)验证 IPv4 TTL 与 IPv6 Hop Limit。
