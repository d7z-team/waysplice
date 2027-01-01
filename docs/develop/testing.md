# 构建、测试与故障重放

在仓库根目录运行 `make fmt lint check`。并发和网络改动加跑 `make race`，故障场景用 `make chaos`。[专项验收要求](../../AGENTS.md#验证)

修改 [mesh.proto](../../internal/protocol/mesh.proto) 后运行 `make proto`（需 `protoc`），一并提交生成的 `mesh.pb.go`。

重放[端到端故障](../../e2e)时，将 `7` 换成失败的种子。

```sh
go test -v -count=1 -timeout=3m -run '^TestSeededChaos$' ./e2e -args -extended -seed 7
```

| 专项检查 | 运行方式 |
| --- | --- |
| 共享 UDP 模糊测试 | 手动触发 [fuzz](../../.github/workflows/fuzz.yml) 工作流 |
| 中继容量 | `go test -count=1 -run '^TestRelayCapacity$' . -args -full-relay-capacity` |
| 中继规模 | `go test -count=1 -run '^TestRelayScale$' . -args -relay-scale` |
| IP 收发性能 | `go test -run '^$' -bench '^BenchmarkMeshIP$' -benchmem -count=3 .` |

## 联调与发布 yamux

```sh
root=$PWD
work=$(mktemp -d)
(cd "$work" && go work init "$root" "$root/client" "$root/yamux")
GOWORK="$work/go.work" make race
```

发布 `yamux/vX.Y.Z` 后用 `GOWORK=off go get gopkg.d7z.net/waysplice/yamux@vX.Y.Z` 更新依赖，再用 `GOWORK=off make tidy race` 复测。

## CLI 构建与打包

`make build` 生成 `build/waysplice`，`make cli-assets` 生成补全和手册，`make package` 将 Linux 包和校验和写入 `build/packages/`。[离线源码包](../../.github/workflows/packages.yml)用 `go build -mod=vendor ./cmd/waysplice` 构建。

## 网络客户端

桌面包在 `build/client/`，Android 调试包在 `client/android/build/outputs/apk/debug/`。[安装与权限](../client.md#安装与权限)

| 目标 | 主要依赖 |
| --- | --- |
| [`make client-linux`](../../Makefile) | C 编译器、`pkg-config` 和 [CI 所用图形库](../../.github/workflows/test.yml) |
| [`make client-macos`](../../client/macos.sh) | 打包工具需 Go ≥ 1.27.5。macOS 需 Xcode 命令行工具，Linux 交叉构建需 Zig、`zig-macos-cross-toolchain`、Python 3 和 `rsvg-convert` |
| [`make client-windows`](../../client/windows.sh) | amd64 和 arm64 的 MinGW 编译器 |
| [`make client-android`](../../client/android/build.sh) | Linux x86_64、JDK 和 Gradle，设置 `ANDROID_HOME` 和 `ANDROID_NDK_HOME` |

Android Lint 用 `bash client/android/build.sh lintDebug lintRelease`。修改 [SVG](../../logos/waysplice.svg) 后执行 `make logos`（依赖 `rsvg-convert`）。

## Linux 原生 TUN

需 sudo、`/dev/net/tun`、`CAP_NET_RAW` 和网络、挂载命名空间权限。[网关测试](../../e2e/linux/tun.sh)依赖 iproute2、OpenSSL、Python 3、ping 和支持 UDP、ICMP、TCP 的 traceroute。[客户端测试](../../client/test-linux.sh)按环境检查 DNS。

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
