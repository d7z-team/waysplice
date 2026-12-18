# 测试与故障重放

在 Linux 上使用 Go 1.27.3 或更高版本，从仓库根目录运行。端到端测试在进程内创建独立的 gVisor 主机、网段和 NAT 网关。外层网络承载实际的 QUIC 或 TCP 会话。内层网络通过节点的虚拟网卡收发业务。测试同时检查物理端点、认证路径和业务回执。[虚拟网络](../../e2e/network_test.go) · [节点与业务栈](../../e2e/mesh_test.go)

## 运行测试

以下命令覆盖根模块、`yamux/` 和 `client/`。客户端静态检查与测试使用 Fyne 的 `ci` 标签，窗口和平台构建另见[网络客户端](#网络客户端)。`make check` 运行 `go vet` 与 `go test`。根模块使用 `go.mod` 固定的 yamux 发布版。[验证约定](../../AGENTS.md#验证) · [CI 作业](../../.github/workflows/test.yml)

```sh
make fmt
make lint
make check
make race
```

### 联调与发布 yamux

联调本地 `yamux/` 时，在临时模块文件中指定源码目录。流测试用虚拟时钟和 `net.Pipe` 覆盖打开超时、写入回执、窗口恢复和带数据的 FIN。[流测试](../../yamux/session_test.go)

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

发布子模块时使用 `yamux/vX.Y.Z` 形式的标签。标签可用后，在根模块执行 `go get gopkg.d7z.net/waysplice/yamux@vX.Y.Z`，运行 `make tidy` 同步三个模块。检查依赖差异，分别在根目录、`client/` 和 `yamux/` 运行 `go mod verify`，最后在根目录执行 `make check`。

### 定位失败

先定位 `--- FAIL` 下的断言或 `WARNING: DATA RACE` 下的两处访问。quic-go 的 UDP 缓冲区警告可对照 `sysctl net.core.rmem_max net.core.wmem_max`。虚拟套接字也可能不支持设置缓冲区。[缓冲区说明](https://github.com/quic-go/quic-go/wiki/UDP-Buffer-Sizes)

## 证书与本机管理

```sh
go test -race ./pki ./internal/revocation ./service/... ./cmd/...
```

| 场景 | 验证内容 |
| --- | --- |
| 离线签发 | [多算法、口令与证书扩展](../../cmd/internal/pki/main_test.go)、[委派限制](../../pki/boundaries_test.go)。 |
| 配置包与内存部署 | [独立 YAML 默认值、配置覆盖、整包重载与失败恢复](../../service/profile_test.go) |
| 本地换证 | [重载失败与恢复](../../service/reload_test.go)、[握手并发](../../authentication_test.go)、[权限缩减](../../policy_integration_test.go)。 |
| 吊销 | [OCSP 完整 CertID 与委托签名](../../internal/revocation/ocsp_test.go)、[CRL 并发与回退](../../internal/revocation/revocation_test.go)、[重启](../../internal/revocation/evidence_test.go)、[多源中断](../../e2e/revocation_test.go)。 |
| 端口转发 | [双栈、VIP 与端口冲突](../../service/settings_test.go)、[重载期间保持业务连接](../../service/reload_test.go)、[半关闭与取消](../../portmap/portmap_test.go)。 |
| 本机管理 | [套接字权限](../../service/internal/localsocket/socket_linux_test.go)、[双进程查询](../../cmd/waysplice/main_test.go)、[按文档签发并转发 HTTP](../../cmd/waysplice/quickstart_test.go)。 |

## CLI 构建与打包

在仓库根目录构建 CLI，并将产物目录加入当前终端的 `PATH`。

```sh
make build
export PATH="$PWD/build:$PATH"
waysplice --help
```

`make cli-assets` 从同一命令树生成补全和压缩手册，`SOURCE_DATE_EPOCH` 控制手册日期。`make package` 在 `build/packages/` 生成 amd64 和 arm64 的 Linux 软件包与 `SHA256SUMS`。[打包作业](../../.github/workflows/packages.yml)另附包含根模块依赖的源码归档，在空模块缓存下验证 CLI 离线构建。客户端由下方的独立目标构建。

## 嵌入式服务

`TestExternalDeviceRecovery` 对真实认证邻居收发整包，检查物理套接字回调、设备中断、故障返回和重新启动。运行 `go test -race -count=5 -run TestExternalDeviceRecovery ./service` 可重复这一场景。另用 `go run ./examples/service` 启动临时回环部署，读取状态和分配的端口后退出。CI 的 `mobile` 作业仅为 Android、iOS 的 arm64 目标交叉编译 `service` 和 `service/localapi`。系统 VPN 的权限、路由安装和平台桥接需在目标设备验证。

## 网络客户端

从仓库根目录在 Linux 上构建。[模块依赖](../../client/go.mod) · [使用说明](../client.md) · [平台分工](architecture.md#网络客户端)

| 命令 | 构建依赖 | 产物 |
| --- | --- | --- |
| `make client-linux` | Ubuntu 安装 `build-essential pkg-config libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev` | `build/client/linux/` 及 `build/client/linux-<GOARCH>.tar.gz` |
| `make client-windows` | 面向 amd64 和 arm64 的 MinGW 交叉编译器、curl、zip、unzip、sha256sum。可用 `CC_AMD64`、`CC_ARM64` 指定编译器 | `build/client/windows-{amd64,arm64}.zip`，含 CLI、客户端、辅助进程、Wintun DLL 和许可证 |
| `make client-android` | JDK 21、Gradle 9.2.1、SDK 36 和 NDK 29，设置 `ANDROID_HOME` 和 `ANDROID_NDK_HOME` | `client/android/build/outputs/apk/debug/waysplice-<ABI>-debug.apk`，分别生成 `arm64-v8a` 和 `x86_64` 两个包 |

[Windows 脚本](../../client/windows.sh)会下载并校验官方 Wintun 0.14.1 归档。可将 `WINTUN_ARCHIVE` 指向已有 ZIP 的绝对路径。

Android 调试包各含一份压缩的 `libwaysplice.so`，由系统在安装时解压。用 `adb shell getprop ro.product.cpu.abi` 确认设备架构。静态检查单独运行 `gradle -p client/android lintDebug lintRelease`。依赖已缓存时，可用 [`bash client/android/build.sh --offline lintDebug lintRelease`](../../client/android/build.sh) 离线构建并检查。升级 Fyne 时复核[模块缓存源码的 Lint 例外](../../client/android/lint.xml)。

Android 14 起转发前台服务使用 `specialUse`，上架时需申报具体用途。[电池优化豁免](../../client/android/src/main/java/org/golang/app/BackgroundSettings.kt)仅在用户点击时请求，`BatteryLife` 例外限定在该处。发布到 Google Play 前，按 [Doze 豁免政策](https://developer.android.com/training/monitoring-device-state/doze-standby)核实持续联网的必要性及休眠对核心功能的影响。

修改 [SVG](../../logos/waysplice.svg) 后运行 `make logos`，用 `rsvg-convert` 更新两个 512×512 PNG。Windows 使用圆角底版。Android 构建直接读取 SVG 的路径和颜色，检查[自适应和单色图标](../../client/android/src/main/res/mipmap-anydpi/waysplice.xml)以及通知图标。

### 验收客户端

`make check` 在无窗口环境验证功能，单独运行客户端用 `(cd client && go test -tags ci ./...)`。[CI](../../.github/workflows/test.yml) 另在 Windows 运行客户端测试，在 Linux 构建桌面程序。

| 验证范围 | 入口 |
| --- | --- |
| 配置导入、覆盖值合并、两种模式的导出和离线校验 | [网络记录](../../client/internal/profile/profile_test.go) |
| 编辑冲突、保存回滚和父页刷新 | [编辑流程](../../client/internal/ui/editor_test.go) |
| 网络切换、凭据到期、路径和查询结果 | [会话与导航](../../client/internal/ui/ui_test.go) |
| 语言匹配、译文参数、切换时保留草稿和连接 | [翻译](../../client/internal/i18n/i18n_test.go) · [应用设置](../../client/internal/ui/language_test.go) |
| 后台权限引导和系统状态刷新 | [后台运行](../../client/internal/ui/background_test.go) |

`go run ./examples/vpn` 和 `go run ./examples/vpn -forward` 分别生成短期 VPN 包和端口转发包，打印文件路径及根指纹。每次使用独立签发者，适合导入和启动验证。检查连通性需同集群对端。用完删除含私钥的临时包。

[`bash client/test-linux.sh`](../../client/test-linux.sh) 需要 sudo、网络命名空间、iproute2 和 `/dev/net/tun`，验证双栈策略、冲突回滚和辅助进程退出。具备 systemd-resolved、resolvectl 和 dbus-daemon 时，另用私有系统总线验证切网时的 DNS 重装。

实机或截图验收关注以下场景。

- **显示和交互**　在窄屏、分屏和桌面窗口下调整字号、语言及系统配色。检查中日韩字形、长文本换行、状态卡反馈、导航返回和草稿保留。
- **连接**　验证配置更新、私钥导出提示及在线修改防火墙和路径策略。切网或唤醒后检查路径、DNS、双栈路由和吊销查询。
- **桌面**　检查授权取消、托盘恢复、无托盘关闭和 Windows 网卡回收。
- **Android**　检查文件导入、VPN 授权撤销、其他 VPN 运行时的转发。分别允许和拒绝通知及电池豁免，检查通知断开、返回前台后的状态、锁屏和 Doze 时的实际收发。Android 13 起核对系统应用语言同步。

## Linux 原生 TUN

需要 `/dev/net/tun`、网络命名空间权限、iproute2、util-linux、ping、支持 `-U`、`-I`、`-T` 的 traceroute、OpenSSL 和 Python 3。[原生脚本](../../e2e/linux/tun.sh) 在隔离的网络与挂载命名空间中检查双栈站点和默认路由、两跳中继跟踪、换证、物理网卡重建、吊销源恢复和退出清理。[部署说明](../serve.md#linux-主机与站点网关)

```sh
make build
sudo bash e2e/linux/tun.sh "$PWD/build/waysplice"
```

## gVisor 网关

### 宿主构建

在[IPv4 网关](../addressing.md#网关转发检查)的宿主模块根目录执行，将示例路径替换为[补丁文件](../../patches/gvisor-ipv4-ttl.patch)的实际路径。

```sh
go mod vendor
git apply --directory=vendor/gvisor.dev/gvisor /path/to/gvisor-ipv4-ttl.patch
go test -mod=vendor -race ./...
go build -mod=vendor ./...
```

### 仓库验收

常规测试在 IPv4 转发期间持有原包头。升级 gVisor 或修改适配器时，在独立工作副本执行以下命令。`-patched-gvisor` 关闭该测试保护，直接检查打过补丁的栈。[补丁原理](architecture.md#gvisor-网关补丁) · [网关测试](../../e2e/forwarding_test.go)

```sh
go mod vendor
git apply --directory=vendor/gvisor.dev/gvisor patches/gvisor-ipv4-ttl.patch
go test -mod=vendor -race -count=1 -run '^TestNodeGVisorForwardingAndDetach$' ./e2e -args -patched-gvisor
```

## 按问题选择测试

| 现象 | 建议入口 |
| --- | --- |
| 握手、授权或换证 | [ALPN、集群标记与授权披露](../../authentication_test.go)、[策略复核](../../policy_integration_test.go)、[密钥协商](../../e2e/mesh_test.go) |
| 帧或签名不互通 | [操作码、JSON 顺序及长度](../../wire_test.go)、[查询签名域、转发与应答](../../lookup_test.go) |
| 端点已知但无法建链 | [传输回退](../../mesh_test.go)、[端点拨号](../../dial_test.go)、[探活与备线](../../interconnect_test.go) |
| NAT、换址或路径切换 | [映射与多层网关](../../e2e/nat_test.go)、[业务连接恢复](../../e2e/chaos_test.go) |
| 共享端口拒连或丢包 | [节点接入](../../portshare_test.go)、[UDP 分流](../../portshare/raw_test.go)。整组运行 `go test -race -count=1 ./e2e -args -portshare`。 |
| 分组或防火墙行为不符 | [积压与撤权](../../firewall_test.go)、[状态跟踪](../../firewall/conntrack_test.go)、[规则重载](../../service/reload_test.go) |
| 网关、VIP 或实例冲突 | [自动选路](../../automatic_test.go)、[实例裁决](../../instance_test.go)、[中继长连接](../../e2e/addressing_test.go)、[任播排空](../../examples/anycast/main.go) |
| 发送后没有回执 | `go test -v -run '^ExampleIPPort_WriteIP$' .` 查看异步提交示例，再核对[业务交付](../../e2e/mesh_test.go)。 |

## 重放故障

从根目录运行与 CI 相同的混沌测试。先以竞态检测运行客户端平台层、根包、吊销检查、节点服务及独占端口的 `TestChaos` 用例，再用共享端口运行完整扩展场景。最后重放种子 1 至 10。[测试入口](../../Makefile) · [混沌作业](../../.github/workflows/test.yml)

```sh
make chaos
```

复现单个问题时，可按拨号、NAT 或中继拓扑选择用例。

```sh
go test -race -count=10 -run '^(TestConnectEndpointSharesDial|TestPeerPolicyChangeDuringDirectDial|TestGroupSendUsesInboundPathWhileWaitingForDialSlot)$' .
go test -race -count=5 -run '^(TestColdCircuitAcrossSlowHops|TestChaosRelayOnlyWhileShaping|TestChaosDefaultExitWithdrawal)$' .
go test -v -count=1 -run '^TestNATPaths$/^(port|destination-specific)$' ./e2e
go test -race -v -count=1 -run '^TestChaos(HiddenTransit|RelayPartition)$' ./e2e -args -extended
```

`TestSeededChaos` 每个种子生成八步故障序列，每步在既有 TCP 连接上核对业务回执。将下面的 `7` 换成失败的种子即可重放，`-v` 显示步号和动作。[混沌场景](../../e2e/chaos_test.go)

```sh
go test -v -count=1 -timeout=3m -run '^TestSeededChaos$' ./e2e -args -extended -seed 7
```

## 中继容量验收

`TestRelayCapacity` 默认用 8 个源和 9 个目的建立 72 条电路。用下列参数分别在 TCP 和 QUIC 邻接上达到 512 条，检查满载时的探活、查询、收发和撤权释放。[容量测试](../../circuit_capacity_test.go)

```sh
go test -v -count=1 -run '^TestRelayCapacity$' . -args -full-relay-capacity
go test -v -count=1 -run '^TestRelayScale$' . -args -relay-scale
```

`TestRelayScale` 覆盖 208 个源、4 个服务和 832 条电路。可追加 `-backbone-weight 1` 对照等权，或 `-relay-flight 8` 增加积压。比较短请求 p95、各源交付分布、意外关闭和探活间隔。堆采样包含全部测试节点。[公平性、慢出口与规模](../../relay_fairness_test.go)

## 性能对照

在同一台机器上用相同的 Go 版本和并行度比较两个工作树。以下基准将准备拓扑或建立会话的时间排除在计时之外。

```sh
go test -run '^$' -bench '^BenchmarkValidateTopology$' -benchtime=200ms -benchmem -count=5 -cpu=2 .
go test -run '^$' -bench '^BenchmarkPacketAuthorization$' -benchtime=200ms -benchmem -count=5 -cpu=1 .
go test -run '^$' -bench '^BenchmarkFirewall$' -benchtime=200ms -benchmem -count=5 -cpu=1 ./firewall
go test -run '^$' -bench '^BenchmarkMeshIP$' -benchtime=500x -benchmem -count=5 -cpu=2 .
go test -run '^$' -bench '^BenchmarkPathStatus$' -benchmem -count=5 -cpu=2 .
go test -run '^$' -bench '^BenchmarkForwardBindings$' -benchmem -count=5 -cpu=2 ./service
(cd yamux && go test -run '^$' -bench '^BenchmarkStreamTransfer$' -benchmem -count=5 -cpu=2 .)
```

- `BenchmarkValidateTopology` 对照星形、全连接及打乱邻居顺序的拓扑。`BenchmarkPacketAuthorization` 覆盖主地址、VIP、下游前缀和组播。`BenchmarkFirewall` 对照末项匹配与状态命中。
- `BenchmarkMeshIP` 在独占 UDP、共享 UDP 和 TCP 上逐包发送 1 KiB，比较分配量与交付延迟。`BenchmarkStreamTransfer` 单独测量 yamux 已建流。
- `BenchmarkPathStatus` 对照全量路径快照与单地址查询。`BenchmarkForwardBindings` 测量不同规模的转发配置校验。
