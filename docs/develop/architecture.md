# 仓库架构与维护边界

用户侧的 CLI、HTTP 和 Go API 见 [CLI 参考](../cli.md)、[本机管理](../serve.md#unix-http-api)、[证书指南](../pki.md)和[接入指南](../integration.md)。修改代码时按以下职责定位，协议字节约定见 [Mesh 协议](mesh.md)，验证入口见[测试指南](testing.md)。

| 范围 | 职责 |
| --- | --- |
| 根包 `waysplice` | 节点认证、发现、路径、拓扑与 IP 收发。 |
| `firewall`、`internal/packet` | 双向规则、连接跟踪和选路共用的内层 IP 解析。 |
| [`internal/protocol`](../../internal/protocol/mesh.go) | 统一定义 Mesh 默认 ALPN、集群标记的 TLS 导出标签和查询签名域。 |
| `meshwire`、`portshare`、`internal/netlisten` | 共享套接字契约、物理监听分流和 TCP 临时错误退避。 |
| `internal/ipdevice` | 在节点 IP 端口和整包读写设备之间传递报文。 |
| `waysplicegvisor`、`waysplicetun`、`portmap` | 用户态栈、Linux TUN 与 socket 转发。 |
| `service` | 部署资源生命周期、[端口转发](../../service/forward.go)、[配置重载](../../service/reload.go)和[管理接口服务端](../../service/management.go)。 |
| `service/localapi` | 本机管理[客户端](../../service/localapi/client.go)与[共用响应类型](../../service/localapi/api.go)。 |
| `service/internal/localsocket` | Linux 本机管理套接字的路径、权限与监听。 |
| `pki` | 独立身份与授权、离线签发、证书路径和 CMS 校验。 |
| `internal/revocation`、`internal/atomicfile`、`internal/keyfile` | OCSP 与完整 CRL 校验、证据持久化、私钥读取。 |
| `cmd/waysplice`、`cmd/internal/cli` | 进程入口、退出码、信号上下文与根命令树。 |
| `cmd/internal/{pki,run,status,command}` | 解析参数，共享命令元数据，调用签发、部署及本机管理 API。 |
| `cmd/internal/gendocs` | 构建时生成补全和手册。 |

`yamux/` 为 TCP 会话和中继内层提供流复用，独立维护和测试。根模块使用 `go.mod` 固定的发布版本。[本地联调和发布](testing.md#联调与发布-yamux)。

## 拓扑与选路

`Topology.compile` 复制成员和路由。双向邻接检查只排序临时编号，选路仍使用宿主指定的邻居顺序。会话通过授权和实例检查后，在节点锁内选择复用或替换的路径，解锁后关闭淘汰的连接。[拓扑](../../topology.go) · [会话注册](../../session.go) · [路径选择](../../paths.go)

路径快照按会话缓存握手证书的序列号，授权期限和路径质量每次读取。`InspectIP` 按地址或路由前缀筛选候选项，再生成证书指纹。返回的切片由调用方持有。[路径状态](../../status.go) · [地址查询](../../inspect.go)

## 凭据与授权

`service` 解析配置，串行处理显式重载。`Node.ReloadCertificates` 在同一次策略复核中验证新凭据与在用会话，提交前失败则保留旧凭据。授权收窄时关闭持有更大范围的会话，复核保留有效的发现记录和物理路径观测。[重载](../../service/reload.go) · [策略提交](../../topology_update.go)

身份、授权和 CMS 介绍共用 `chainDeadline`。`internal/revocation` 只查询已验证链上声明的来源，按签发者合并完整 CRL 请求，按签发者及序列号合并 OCSP 请求。[证书校验](../../identity.go) · [证据缓存](../../internal/revocation/evidence.go)

## 共享端口

TCP 跨 TLS record 提取首个 ClientHello，只有 ALPN 列表恰含 mesh 标识时进入 mesh。交给接收方的流保留原始字节。QUIC v1 Initial 使用公开 Initial 密钥提取 CRYPTO 帧，按源地址与初始目标 CID 重组并识别 ALPN，随后重放原始数据报。已知 mesh CID 和活动复位 token 直接进入 mesh，最终认证与解密由 QUIC 完成。[TCP](../../portshare/tcp.go) · [UDP](../../portshare/udp.go)

TCP 和 QUIC 的 ClientHello 上限均为 64 KiB。每个 TCP 监听最多同时分类 128 个连接，分类和交付共用 2 秒时限。

每个物理 UDP 套接字最多重组 128 个 ClientHello，每个保留最多 48 个数据报、96 KiB，2 秒过期。初始 CID 归属另缓存 4096 条、各 5 秒。两个逻辑分支各有独立的 256 数据报队列。分支关闭释放自己的积压，连接事件结束时清理复位 token。调整边界时核对共享端口故障场景与内存释放。[分支实现](../../portshare/packet_conn.go) · [共享端口验收](testing.md#按问题选择测试)

## gVisor 网关补丁

固定版本 `83df8eae069e` 的 IPv4 单播转发在复制报文后继续读取借用的原包头，缓冲池复用会使旧视图失效。普通转发测试可能未触发。通过让复制后的包继续持有有效 TTL、复用原缓冲，能够观察旧视图与当前视图不同。

`patches/gvisor-ipv4-ttl.patch` 在复制后重新读取当前包头的 TTL，保留过滤规则修改后的语义。升级依赖时核对上游并按[网关验收](testing.md#gvisor-网关)复测。宿主应用按[网关接入](../integration.md#gvisor-的-ipv4-网关构建)构建。[上游实现](https://github.com/google/gvisor/blob/83df8eae069e6c607672f779f63f3538815cc037/pkg/tcpip/network/ipv4/ipv4.go#L788-L835) · [补丁](../../patches/gvisor-ipv4-ttl.patch)
