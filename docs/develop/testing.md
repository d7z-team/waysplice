# 构建、测试与故障重放

在 Linux 上从仓库根目录执行。Go 版本见 [`go.mod`](../../go.mod)，三模块检查遵循[仓库约定](../../AGENTS.md#验证)。[Makefile](../../Makefile) · [CI](../../.github/workflows/test.yml)

## 运行测试

```sh
make fmt
make lint
make check
make race
```

## 联调与发布 yamux

根模块默认使用发布版。联调本地 `yamux/` 时用临时模块文件覆盖依赖。

```sh
(
  set -eu
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cp go.mod "$tmp/local.mod"
  cp go.sum "$tmp/local.sum"
  go mod edit -modfile="$tmp/local.mod" -replace=gopkg.d7z.net/waysplice/yamux="$PWD/yamux"
  go test -modfile="$tmp/local.mod" -race ./...
)
```

发布使用 `yamux/vX.Y.Z` 标签。确认版本可用后，执行 `go get gopkg.d7z.net/waysplice/yamux@vX.Y.Z` 和 `make tidy`，检查依赖差异并重跑验证。

## CLI 构建与打包

```sh
make build
export PATH="$PWD/build:$PATH"
waysplice --help
```

`make cli-assets` 生成补全和手册。`make package` 将 Linux amd64 和 arm64 软件包及校验和写入 `build/packages/`。[发布作业](../../.github/workflows/packages.yml)

## 网络客户端

| 命令 | 环境与产物 |
| --- | --- |
| `make client-linux` | Ubuntu 安装 `build-essential pkg-config libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev`。产物为 `build/client/linux-<GOARCH>.tar.gz`。 |
| `make client-windows` | [构建脚本](../../client/windows.sh)使用 amd64、arm64 的 MinGW 编译器，下载并校验 Wintun。可用 `CC_AMD64`、`CC_ARM64` 和 `WINTUN_ARCHIVE` 指定编译器和本地 ZIP。产物为 `build/client/windows-{amd64,arm64}.zip`。 |
| `make client-android` | Linux x86_64 上配置 JDK 21、Gradle 9.2.1、SDK 36 和 NDK 29，设置 `ANDROID_HOME` 和 `ANDROID_NDK_HOME`。[脚本](../../client/android/build.sh)在 `client/android/build/outputs/apk/debug/` 生成 arm64-v8a 和 x86_64 两个 APK。 |

- 构建并检查 Android 用 `bash client/android/build.sh lintDebug lintRelease`。
- 更新[图标](../../logos/waysplice.svg)后用 `make logos` 生成 PNG，需安装 `rsvg-convert`。
- Go 测试使用 Fyne 的 `ci` 标签。用 `go run ./examples/vpn` 或追加 `-forward` 生成含明文私钥的导入样本，用完删除。实机验收[签发与换证](../client.md#ca-与证书)、系统授权、切网与休眠恢复、退出后路由与 DNS 清理。

## Linux 原生 TUN

需要 sudo、`/dev/net/tun`、网络与挂载命名空间权限、iproute2 和 util-linux。[网关与中继跟踪](../../e2e/linux/tun.sh)还需 ping、支持 `-U`、`-I`、`-T` 的 traceroute、OpenSSL 和 Python 3。[客户端验收](../../client/test-linux.sh)在有 systemd-resolved、resolvectl 和 dbus-daemon 时会验证 DNS 切换。

```sh
make build
sudo bash e2e/linux/tun.sh "$PWD/build/waysplice"
bash client/test-linux.sh
```

## gVisor 网关

当前固定的 gVisor 在 IPv4 单播转发时可能读取已复用的原包头，导致 TTL 失真。[补丁](../../patches/gvisor-ipv4-ttl.patch)改为读取转发副本的包头。部署[IPv4 网关](../addressing.md#网关转发检查)时，在宿主模块根目录执行以下命令，替换为实际补丁路径。`go mod vendor` 会重建 `vendor/`。

```sh
go mod vendor
git apply --directory=vendor/gvisor.dev/gvisor /path/to/gvisor-ipv4-ttl.patch
go test -mod=vendor -race ./...
go build -mod=vendor ./...
```

升级 gVisor 或修改适配器时，在独立工作副本复跑 [CI 的 gateway 作业](../../.github/workflows/test.yml)，用 `-patched-gvisor` 验证转发。

## 按问题选择测试

| 范围 | 运行方式 |
| --- | --- |
| 握手、授权、[帧格式](mesh.md) | `go test -race . ./pki ./internal/cms ./internal/revocation`，帧解析可用 `go test -run '^$' -fuzz '^FuzzControlFrames$' -fuzztime=15s .` |
| 部署、管理与 CLI | `go test -race ./service/... ./cmd/...`，含[按文档启动双节点](../../cmd/waysplice/quickstart_test.go) |
| NAT、选路与中继 | `go test -list . ./e2e` 列出场景，用 `-run` 选取 |
| 共享端口 | `go test -race -count=1 ./e2e -args -portshare` |
| 中继容量和规模 | `go test -count=1 -run '^TestRelayCapacity$' . -args -full-relay-capacity` 或 `go test -count=1 -run '^TestRelayScale$' . -args -relay-scale` |
| 性能对照 | 在相同主机、Go 版本和并行度下运行 `go test -run '^$' -bench '^BenchmarkMeshIP$' -benchmem -count=5 .` |

### 重放故障

`make chaos` 包含十个[故障种子](../../e2e/chaos_test.go)。复现时将 `7` 换成日志中的种子，保留原运行的 `-portshare` 等参数。

```sh
go test -v -count=1 -timeout=3m -run '^TestSeededChaos$' ./e2e -args -extended -seed 7
```
