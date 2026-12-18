# 仓库架构与维护边界

使用说明见[网络客户端](../client.md)、[CLI 参考](../cli.md)、[本机管理](../serve.md#unix-http-api)、[证书指南](../pki.md)和[接入指南](../integration.md)。修改代码时按以下职责定位，协议字节约定见 [Mesh 协议](mesh.md)，验证入口见[测试指南](testing.md)。

| 范围 | 职责 |
| --- | --- |
| 根包 `waysplice` | 节点认证、发现、路径、拓扑与 IP 收发。 |
| `firewall`、`internal/packet` | 双向规则、连接跟踪和选路共用的内层 IP 解析。 |
| [`internal/protocol`](../../internal/protocol/mesh.go) | 统一定义 Mesh 默认 ALPN、集群标记的 TLS 导出标签和查询签名域。 |
| `meshwire`、`portshare`、`internal/netlisten` | 共享套接字契约、物理监听分流、TCP 临时错误退避和 Windows 物理接口选择。 |
| `internal/ipdevice` | 在节点 IP 端口和整包读写设备之间传递报文。 |
| `waysplicegvisor`、`waysplicetun`、`portmap` | 用户态栈、原生接口和端口转发。`waysplicetun.Open` 统一校验并安装路由，释放网卡前回收宿主设置。 |
| [`client/`](#网络客户端) | Fyne 界面、本地存储和各平台的网络会话。 |
| `service` | [配置包读写](../../service/archive.go)、文件部署和[内存部署](../../service/profile.go)的校验与运行、[端口转发](../../service/forward.go)、[配置重载](../../service/reload.go)和[管理接口服务端](../../service/management.go)。 |
| `service/localapi` | 本机管理[客户端](../../service/localapi/client.go)与[共用响应类型](../../service/localapi/api.go)。 |
| `service/internal/localsocket` | Linux 本机管理套接字的路径、权限与监听。 |
| `pki` | 独立身份与授权、离线签发、证书路径和 CMS 校验。 |
| `internal/revocation` | OCSP 与完整 CRL 校验、证据缓存和持久化。 |
| `internal/atomicfile`、`internal/keyfile` | 文件原子写入、PKCS#8 私钥读取。 |
| `cmd/waysplice`、`cmd/internal/cli` | 进程入口、退出码、信号上下文与根命令树。 |
| `cmd/internal/{pki,run,status,command}` | 解析参数，共享命令元数据，调用签发、部署及本机管理 API。 |
| `cmd/internal/gendocs` | 构建时生成补全和手册。 |

`yamux/` 为 TCP 会话和中继内层提供流复用，独立维护和测试。根模块使用 `go.mod` 固定的发布版本。[本地联调和发布](testing.md#联调与发布-yamux)。

## 网络客户端

`client/go.mod` 通过 `replace` 引用根模块。客户端和 CLI 共用 `service` 的[配置包读写](../../service/archive.go)、[部署校验](../../service/profile.go)和[运行服务](../../service/service.go)。客户端持有自己的会话，通过平台层查询和控制。

| 模块 | 维护边界 |
| --- | --- |
| [`profile`](../../client/internal/profile) | 管理网络记录、申请和换证。[更新部署](../../client/internal/profile/profile.go)以旧部署为基准合并本机修改与新部署。[生效设置](../../client/internal/profile/settings.go)决定保存、在线应用或重连。 |
| [`ui`](../../client/internal/ui) | Fyne 线程持有[导航](../../client/internal/ui/navigation.go)、编辑草稿和文件选择。查看的网络与运行会话独立，子页提交到父草稿。[外层保存](../../client/internal/ui/profiles.go)协调在线更新和落盘，写入失败时尝试恢复原设置。 |
| [`platform`](../../client/internal/platform/host.go) | 串行处理启动、查询、重载和链路恢复。一次在线更新只提交证书对、防火墙或路径策略中的一项。检查重载报告，恢复失败时停止服务。转发在应用内运行，VPN 由平台管理设备和 DNS。 |
| [桌面辅助进程](../../client/cmd/waysplice-vpn) | Linux 用 Polkit 和私有 Unix 套接字，Windows 用 UAC 和命名管道。双方核对进程身份后传入部署快照，控制连接关闭时释放设备。 |
| [Android 宿主](../../client/android/src/main/java/org/golang/app) | `WayspliceActivity` 和 `BackgroundSettings` 对接系统授权与后台限制。`MeshVPN` 创建系统 VPN，`ForwardService` 维持后台转发。`NetworkSession` 管理通知和物理网络变化。 |
| [`i18n`](../../client/internal/i18n) 与[主题](../../client/internal/ui/theme.go) | 匹配系统和手动语言，翻译状态码与客户端错误，保留系统和服务的原始诊断。平台提供[显示参数与配色](../../client/internal/platform/appearance.go)，[字体选择](../../client/internal/ui/font.go)按语言匹配地区字形。 |

[应用设置](../../client/internal/ui/preferences.go)按平台能力提供选项。权限及通知渠道状态来自系统，返回前台时刷新。切换语言和显示参数时保留编辑草稿和连接。[诊断](../../client/internal/ui/diagnostics.go)使用当前会话采样，导出日志保留固定状态码。

[配置包规则](../serve-config.md#客户端配置包) · [宿主接口](../integration.md#接入宿主-vpn-接口) · [构建与平台验证](testing.md#网络客户端)

## 拓扑与选路

拓扑编译保留宿主指定的邻居顺序。会话通过授权和实例检查后，在节点锁内选择复用或替换的路径，解锁后关闭淘汰的连接。[拓扑](../../topology.go) · [会话注册](../../session.go) · [路径选择](../../paths.go)

[路径快照](../../status.go)和[地址查询](../../inspect.go)读取本机状态。`DefaultRoutes` 按导入的默认路由统计有效网关及可用路径，`PortStats` 读取当前 IP 端口计数。`Service.Status` 将结果汇总给 CLI、本机管理接口和客户端。

## 凭据与授权

`service` 解析配置，串行处理显式重载。`Node.ReloadCertificates` 在同一次策略复核中验证新凭据与在用会话，提交前失败则保留旧凭据。授权收窄时关闭持有更大范围的会话，复核保留有效的发现记录和物理路径观测。[重载](../../service/reload.go) · [策略提交](../../topology_update.go)

[`pki/key.go`](../../pki/key.go) 处理加密的 PKCS#8 私钥。加密格式使用 PBES2、PBKDF2-HMAC-SHA256、16 字节盐和 AES-256-CBC。生成时迭代 600,000 次，读取时接受 600,000 至 2,000,000 次。

身份、授权和 CMS 介绍共用 `chainDeadline`。`internal/revocation` 只查询已验证链上声明的来源，按签发者合并完整 CRL 请求，按签发者及序列号合并 OCSP 请求。[证书校验](../../identity.go) · [证据缓存](../../internal/revocation/evidence.go)

## 共享端口

TCP 跨 TLS record 提取首个 ClientHello，只有 ALPN 列表恰含 mesh 标识时进入 mesh。交给接收方的流保留原始字节。QUIC v1 Initial 使用公开 Initial 密钥提取 CRYPTO 帧，按源地址与初始目标 CID 重组并识别 ALPN，随后重放原始数据报。已知 mesh CID 和活动复位 token 直接进入 mesh，最终认证与解密由 QUIC 完成。[TCP](../../portshare/tcp.go) · [UDP](../../portshare/udp.go)

TCP 和 QUIC 的 ClientHello 上限均为 64 KiB。每个 TCP 监听最多同时分类 128 个连接，分类和交付共用 2 秒时限。

每个物理 UDP 套接字最多重组 128 个 ClientHello，每个保留最多 48 个数据报、96 KiB，2 秒过期。初始 CID 归属另缓存 4096 条、各 5 秒。两个逻辑分支各有独立的 256 数据报队列。分支关闭释放自己的积压，连接事件结束时清理复位 token。调整边界时核对共享端口故障场景与内存释放。[分支实现](../../portshare/packet_conn.go) · [共享端口验收](testing.md#按问题选择测试)

## gVisor 网关补丁

当前固定的 gVisor 版本在 IPv4 单播转发复制报文后继续读取借用的原包头，缓冲区复用可能使 TTL 失真。[补丁](../../patches/gvisor-ipv4-ttl.patch)从复制后的当前包头读取 TTL，保留过滤规则修改后的值。升级依赖时对照[上游实现](https://github.com/google/gvisor/blob/83df8eae069e6c607672f779f63f3538815cc037/pkg/tcpip/network/ipv4/ipv4.go#L788-L835)，按[宿主构建与网关验收](testing.md#gvisor-网关)复测。
