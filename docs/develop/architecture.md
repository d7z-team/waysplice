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
| [`client/`](#网络客户端) | Fyne 界面、配置包、本地存储和各平台的网络会话。 |
| `service` | 文件部署和[内存部署](../../service/profile.go)的校验与运行、[端口转发](../../service/forward.go)、[配置重载](../../service/reload.go)和[管理接口服务端](../../service/management.go)。 |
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

`client/go.mod` 通过 `replace` 引用仓库根模块。客户端与 CLI 共用 `service` 的配置、校验和节点生命周期。两者各自持有服务实例，客户端的连接控制与 Linux 的 [Unix HTTP 管理接口](../serve.md#unix-http-api)相互独立。

| 模块 | 维护边界 |
| --- | --- |
| [`ui`](../../client/internal/ui) | Fyne 线程持有视图状态。正在浏览的网络、活动连接和最近一次诊断记录分别按网络标识关联。 |
| [`i18n`](../../client/internal/i18n) | 匹配系统和应用语言，按需加载内置译文。界面翻译状态码和客户端错误，保留系统和服务的原始诊断信息。 |
| [`profile`](../../client/internal/profile) | 解包、核对签发结果、保存凭据及两种模式的设置。构建 VPN 部署时省略暂存的转发规则。 |
| [`platform`](../../client/internal/platform) | 串行处理启动、查询、换证和链路恢复。转发模式在应用进程中运行。VPN 模式按平台管理设备和 DNS。 |
| [桌面辅助进程](../../client/cmd/waysplice-vpn) | Linux 用 Polkit 和私有 Unix 套接字，Windows 用 UAC 和命名管道。双方核对进程身份后传入部署快照，在线换证只传身份链和授权链。控制连接关闭时释放设备。 |
| [Android 宿主](../../client/android/src/main/java/org/golang/app) | `WayspliceActivity` 处理系统授权，`MeshVPN` 创建系统 VPN，`ForwardService` 维持后台转发。`NetworkSession` 管理通知和物理网络变化。 |

Android 13 及以上通过 `LocaleManager` 读写应用语言，其他平台用 Fyne 偏好保存手动选择。[界面切换](../../client/internal/ui/language.go)在弹窗关闭、当前操作完成后应用最后一次选择。切换只刷新视图和通知，平台会话继续运行。诊断导出使用固定状态码，界面按当前语言显示。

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
