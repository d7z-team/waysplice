# 构建、测试与故障重放

从仓库根目录按[验证约定](../../AGENTS.md#验证)运行 [Makefile](../../Makefile) 中的目标。Go 版本见 [go.mod](../../go.mod)。

用 `go test -list '^Test' ./e2e` 列出场景。以下命令分别验证 NAT 和重放故障种子。测试共享端口时将 `-portshare` 加在 `-args` 后。

```sh
go test -race -count=1 -run '^TestNAT' ./e2e
go test -v -count=1 -timeout=3m -run '^TestSeededChaos$' ./e2e -args -extended -seed 7
```

中继压力测试可用 `go test -count=1 -run '^TestRelay(Capacity|Scale)$' . -args -full-relay-capacity -relay-scale`。

## 联调与发布 yamux

在临时工作区联调三个模块，根模块和客户端都会使用本地 `yamux/`。

```sh
root=$PWD
work=$(mktemp -d)
(cd "$work" && go work init "$root" "$root/client" "$root/yamux")
GOWORK="$work/go.work" make race
```

发布使用 `yamux/vX.Y.Z` 标签。版本可用后，在根目录执行 `go get gopkg.d7z.net/waysplice/yamux@vX.Y.Z` 和 `make tidy`，核对依赖差异并重跑验证。

## CLI 构建与打包

`make build` 生成 `build/waysplice`。执行 `export PATH="$PWD/build:$PATH"` 后可运行[双节点示例](../quickstart.md)。使用[发布源码包](../../.github/workflows/packages.yml)离线构建时，在解压目录执行 `go build -mod=vendor ./cmd/waysplice`。

`make package` 将 Linux 软件包与校验和写入 `build/packages/`。单独生成补全与手册用 `make cli-assets`，产物在 `build/cli/`。

## 网络客户端

| 命令 | 构建环境 |
| --- | --- |
| `make client-linux` | Ubuntu 安装 `build-essential pkg-config libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev`。 |
| `make client-windows` | amd64 和 arm64 的 MinGW 编译器、`zip`、`unzip`。[脚本](../../client/windows.sh)自动下载并校验 Wintun，可用 `CC_AMD64`、`CC_ARM64` 和 `WINTUN_ARCHIVE` 指定编译器和本地 ZIP。 |
| `make client-android` | Linux x86_64，安装 [SDK 36](../../client/android/build.gradle.kts)。可用 JDK 21、Gradle 9.2.1 和 NDK 29。将 `gradle` 加入 PATH，设置 `ANDROID_HOME` 和 `ANDROID_NDK_HOME`。 |

桌面包位于 `build/client/`，Android 调试包位于 `client/android/build/outputs/apk/debug/`。用 `bash client/android/build.sh lintDebug lintRelease` 检查 Android Lint。更新[图标](../../logos/waysplice.svg)后用 `make logos` 生成 PNG，需安装 `rsvg-convert`。

用 [VPN 示例](../../examples/vpn)生成导入样本，实机检查切网、休眠恢复和断开后的路由与 DNS。界面验收关注[成员页](../client.md#ca-与证书)宽窄屏切换、长地址换行和中日韩字形。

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
