# 构建、测试与故障重放

在 Linux 上从仓库根目录运行，Go 版本见 [`go.mod`](../../go.mod)。[Makefile](../../Makefile) 统一检查根模块、`client/` 和 `yamux/`。[仓库验证约定](../../AGENTS.md#验证) · [CI 工作流](../../.github/workflows/test.yml)

## 运行测试

```sh
make fmt
make lint
make check
make race
```

`make check` 运行 `go vet` 和 `go test`。客户端检查使用 Fyne 的 `ci` 标签，实机与系统权限相关的验证见[网络客户端](#网络客户端)。

### 联调与发布 yamux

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

发布时使用 `yamux/vX.Y.Z` 标签。确认版本可用后，在根目录执行 `go get gopkg.d7z.net/waysplice/yamux@vX.Y.Z` 和 `make tidy`，检查依赖差异。分别在三个模块执行 `go mod verify`，再运行根目录检查。

## CLI 构建与打包

```sh
make build
export PATH="$PWD/build:$PATH"
waysplice --help
```

`make cli-assets` 从命令树生成补全和手册。`make package` 将 Linux amd64 和 arm64 软件包及校验和写入 `build/packages/`。[发布作业](../../.github/workflows/packages.yml)另验证源码归档的离线构建。

## 网络客户端

| 命令 | 构建依赖 | 产物 |
| --- | --- | --- |
| `make client-linux` | Ubuntu 安装 `build-essential pkg-config libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev` | `build/client/linux/` 及 `build/client/linux-<GOARCH>.tar.gz` |
| `make client-windows` | 面向 amd64 和 arm64 的 MinGW 交叉编译器、curl、zip、unzip、sha256sum。可用 `CC_AMD64`、`CC_ARM64` 指定编译器 | `build/client/windows-{amd64,arm64}.zip`，含 CLI、客户端、辅助进程、Wintun DLL 和许可证 |
| `make client-android` | JDK 21、Gradle 9.2.1、SDK 36 和 NDK 29，设置 `ANDROID_HOME` 和 `ANDROID_NDK_HOME` | `client/android/build/outputs/apk/debug/waysplice-<ABI>-debug.apk`，分别生成 `arm64-v8a` 和 `x86_64` 两个包 |

Windows 构建自动下载并校验 Wintun，也可用 `WINTUN_ARCHIVE` 指定本地 ZIP 的绝对路径。

更新[图标](../../logos/waysplice.svg)后用 `make logos` 生成 PNG，需安装 `rsvg-convert`。

Android 运行 `gradle -p client/android lintDebug lintRelease`。依赖已缓存时，可用 `bash client/android/build.sh --offline lintDebug lintRelease` 一并构建和检查。发布前核对前台服务 `specialUse` 申报及[电池优化豁免要求](https://developer.android.com/training/monitoring-device-state/doze-standby)。

- 单独验证客户端用 `(cd client && go test -tags ci ./...)`。用 `go run ./examples/vpn` 或追加 `-forward` 生成导入样本。每次独立签发，包内含明文私钥，用完及时删除。
- 运行 [`bash client/test-linux.sh`](../../client/test-linux.sh) 验收 Linux 客户端，需要 sudo、网络命名空间、iproute2 和 `/dev/net/tun`。安装 systemd-resolved、resolvectl 和 dbus-daemon 后还会验证切网时的 DNS。
- 实机验证系统授权与撤销、切网与休眠恢复、路由和 DNS 清理。桌面端检查托盘和辅助进程退出，Android 检查通知与后台限制。布局、配色和多语言换行用实机或截图检查。

## Linux 原生 TUN

[站点网关与中继跟踪](../../e2e/linux/tun.sh)需要 `/dev/net/tun`、网络及挂载命名空间权限、iproute2、util-linux、ping、支持 `-U`、`-I`、`-T` 的 traceroute、OpenSSL 和 Python 3。

```sh
make build
sudo bash e2e/linux/tun.sh "$PWD/build/waysplice"
```

## gVisor 网关

当前固定的 gVisor 在 IPv4 单播转发时可能读取已复用的原包头，导致 TTL 失真。[补丁](../../patches/gvisor-ipv4-ttl.patch)改为读取转发副本的包头。部署[IPv4 网关](../addressing.md#网关转发检查)时，在宿主模块根目录执行以下命令，替换为实际补丁路径。`go mod vendor` 会重建 `vendor/`。

```sh
go mod vendor
git apply --directory=vendor/gvisor.dev/gvisor /path/to/gvisor-ipv4-ttl.patch
go test -mod=vendor -race ./...
go build -mod=vendor ./...
```

升级 gVisor 或修改适配器时，在独立工作副本复跑 [CI 的 gateway 作业](../../.github/workflows/test.yml)。其中 `-patched-gvisor` 让[转发测试](../../e2e/forwarding_test.go)直接验证打过补丁的栈。

## 按问题选择测试

| 范围 | 运行方式 |
| --- | --- |
| 握手、授权与帧格式 | `go test -race . ./pki ./internal/revocation`，互通细节对照[协议](mesh.md)和[固定编码用例](../../wire_test.go) |
| 配置、换证、管理接口与 CLI | `go test -race ./service/... ./cmd/...`，含[按文档启动双节点](../../cmd/waysplice/quickstart_test.go) |
| 防火墙与端口转发 | `go test -race . ./firewall ./portmap ./service` |
| NAT、选路与中继 | `go test -list . ./e2e` 列出场景，再用 `-run` 选取，例如 `go test -count=1 -run '^TestNATPaths$' ./e2e` |
| 共享端口 | `go test -race -count=1 ./e2e -args -portshare` |

排查失败先看 `--- FAIL` 下的断言或 `WARNING: DATA RACE` 的两处访问。quic-go 的 [UDP 缓冲区警告](https://github.com/quic-go/quic-go/wiki/UDP-Buffer-Sizes)可对照 `sysctl net.core.rmem_max net.core.wmem_max`。虚拟套接字也可能不支持调整缓冲区。

## 重放故障

`make chaos` 覆盖客户端、节点、吊销、服务和端到端故障，并重放种子 1 至 10。单独复现时，将 `7` 换成失败日志中的种子，保留原运行的 `-portshare` 等参数。[故障场景](../../e2e/chaos_test.go)

```sh
go test -v -count=1 -timeout=3m -run '^TestSeededChaos$' ./e2e -args -extended -seed 7
```

## 中继容量验收

```sh
go test -v -count=1 -run '^TestRelayCapacity$' . -args -full-relay-capacity
go test -v -count=1 -run '^TestRelayScale$' . -args -relay-scale
```

## 性能对照

在同一主机用相同的 Go 版本、并行度和采样次数对照两个工作树。用 `go test -list '^Benchmark' .` 列出当前包的基准。

```sh
go test -run '^$' -bench '^BenchmarkMeshIP$' -benchtime=500x -benchmem -count=5 -cpu=2 .
(cd yamux && go test -run '^$' -bench '^BenchmarkStreamTransfer$' -benchmem -count=5 -cpu=2 .)
```
