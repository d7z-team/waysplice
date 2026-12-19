# 构建、测试与故障重放

在 Linux 上从仓库根目录执行。Go 版本见 [go.mod](../../go.mod)，各目标覆盖范围见 [Makefile](../../Makefile)。

## 运行测试

按[仓库约定](../../AGENTS.md#验证)运行 `make fmt`、`make lint`、`make check`。涉及并发、节点生命周期或网络收发时加跑 `make race`。

| 场景 | 定向验证 |
| --- | --- |
| [握手与授权](mesh.md) | `go test -race . ./pki ./internal/cms ./internal/revocation` |
| 控制帧解析 | `go test -run '^$' -fuzz '^FuzzControlFrames$' -fuzztime=15s .` |
| 部署、管理与 CLI | `go test -race ./service/... ./cmd/...`，含[双节点实测](../../cmd/waysplice/quickstart_test.go) |
| NAT、选路与中继 | `go test -list . ./e2e` 列出场景，用 `-run` 选取 |
| 共享端口 | `go test -race -count=1 ./e2e -args -portshare` |

中继压力测试需显式开启，见[电路容量](../../circuit_capacity_test.go)和[多节点转发](../../relay_fairness_test.go)。

### 重放故障

`make chaos` 运行故障测试并重放十个[种子](../../e2e/chaos_test.go)。单独复现时将 `7` 换为失败种子，保留原运行的 `-portshare` 等参数。

```sh
go test -v -count=1 -timeout=3m -run '^TestSeededChaos$' ./e2e -args -extended -seed 7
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

```sh
make build
export PATH="$PWD/build:$PATH"
waysplice --help
```

`make cli-assets` 生成补全和手册。`make package` 将 Linux amd64 和 arm64 软件包及校验和写入 `build/packages/`。[发布作业](../../.github/workflows/packages.yml)

## 网络客户端

| 目标 | 构建环境 |
| --- | --- |
| `make client-linux` | Ubuntu 安装 `build-essential pkg-config libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev`。 |
| `make client-windows` | 安装 amd64、arm64 的 MinGW 编译器。[脚本](../../client/windows.sh)自动下载并校验 Wintun，可用 `CC_AMD64`、`CC_ARM64` 和 `WINTUN_ARCHIVE` 指定编译器和本地 ZIP。 |
| `make client-android` | Linux x86_64 上配置 JDK 21、Gradle 9.2.1、SDK 36 和 NDK 29，设置 `ANDROID_HOME` 和 `ANDROID_NDK_HOME`。同时检查 Lint 用 `bash client/android/build.sh lintDebug lintRelease`。 |

桌面包位于 `build/client/`。Android 的 arm64-v8a 和 x86_64 调试包位于 `client/android/build/outputs/apk/debug/`。更新[图标](../../logos/waysplice.svg)后用 `make logos` 生成 PNG，需安装 `rsvg-convert`。

用 [VPN 示例](../../README.md#examples)生成导入样本。实机检查[签发与换证](../client.md#ca-与证书)、工作目录迁移、切网与休眠恢复，以及断开后的路由与 DNS 清理。

## Linux 原生 TUN

需要 sudo、`/dev/net/tun`、网络与挂载命名空间权限、iproute2 和 util-linux。[网关与中继跟踪](../../e2e/linux/tun.sh)还需 ping、支持 `-U`、`-I`、`-T` 的 traceroute、OpenSSL 和 Python 3。[客户端验收](../../client/test-linux.sh)在有 systemd-resolved、resolvectl 和 dbus-daemon 时会验证 DNS 切换。

```sh
make build
sudo bash e2e/linux/tun.sh "$PWD/build/waysplice"
bash client/test-linux.sh
```

## gVisor 网关

当前固定的 gVisor 在 IPv4 单播转发时可能读到已复用的包头，导致 TTL 失真。部署[IPv4 网关](../addressing.md#网关转发检查)时，在宿主模块根目录应用[补丁](../../patches/gvisor-ipv4-ttl.patch)。请替换为实际路径，`go mod vendor` 会重建 `vendor/`。

```sh
go mod vendor
git apply --directory=vendor/gvisor.dev/gvisor /path/to/gvisor-ipv4-ttl.patch
go test -mod=vendor -race ./...
go build -mod=vendor ./...
```

升级 gVisor 或修改适配器时，在独立工作副本复跑 [CI 的 gateway 作业](../../.github/workflows/test.yml)。
