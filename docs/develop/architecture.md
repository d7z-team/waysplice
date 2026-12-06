# 仓库架构与维护边界

用户侧的 CLI、HTTP 和 Go API 见 [CLI 参考](../cli.md)、[证书指南](../pki.md)和[接入指南](../integration.md)。修改代码时按以下职责定位，协议字节约定见 [Mesh 协议](mesh.md)，验证入口见[测试指南](testing.md)。

| 范围 | 职责 |
| --- | --- |
| 根包 `waysplice` | 节点认证、发现、路径、拓扑与 IP 收发。 |
| `meshwire`、`portshare` | 共享套接字契约和物理监听分流。 |
| `waysplicegvisor`、`waysplicetun`、`portmap` | 用户态栈、Linux TUN 与 socket 转发。 |
| `service`、`service/localapi` | 部署资源生命周期、换证、重载和本机管理 API。 |
| `pki`、`pki/issuer`、`pki/renewal`、`pki/issuerhttp` | 证书规范、本地单 CA 事务、续约证明、HTTP 发布。 |
| `internal/deploycfg`、`internal/pkihttp`、`internal/atomicfile` | 部署解析、节点证书服务传输与缓存、持久替换。 |
| `cmd/waysplice`、`cmd/internal/cli` | 进程入口、退出码、信号上下文与根命令树。 |
| `cmd/internal/{pki,serve,status,command}` | 子命令参数与共享元数据；调用签发、部署及本机管理 API。 |
| `cmd/internal/gendocs` | 构建时生成补全和手册。 |

`yamux/` 独立维护和测试，根模块使用 `go.mod` 固定的发布版本。修改本地模块不会自动改变根模块行为。

## 签发状态与持久化

`pki/issuer` 将一份状态绑定到完整公开 CA 链和外部私钥。`.lock` 串行化进程间写者，同进程门控也响应 context；获得锁后重新读取提交。`ca.pem` 保存初始绑定链，重绑定链随日志重放生效；`records/` 保存带前项摘要的 JSON 操作记录，`head.json` 确定已提交前缀。签名 DER 保留在记录中，内存保留查询索引、证书与 CRL，以及回执摘要。[状态索引](../../pki/issuer/store.go) · [日志事务](../../pki/issuer/journal.go)

事务先写 `intent.json`，再保存签名 `result.json`，最后更新记录和 head。意图落盘前可取消，之后完成可恢复提交；故障恢复遇到已签名结果时复用它。CRL 编号先预留，崩溃后不复用。历史损坏、CA 不匹配或已提交记录缺失必须报错。

`ReadStatus` 只使用公开链验证已提交记录，允许 CA 已过期，保留 pending 文件供签发端恢复。写路径打开状态时执行恢复。新增字段和索引须同时检查恢复、历史重放和撤权后继。[历史读取](../../pki/issuer/status.go) · [状态测试](../../pki/issuer/state_test.go)

每张目标最多一个持久后继，绑定证明和本地状态决定续约资格；补取已有结果不受旧叶到期限制。新旧叶自然重叠至各自到期。单证书、后继和公钥撤权范围显式指定，撤权记录与 CRL 原子提交。撤权历史独立于在线 CRL，清理到期条目不丢历史。[签发](../../pki/issuer/issuance.go) · [撤权](../../pki/issuer/crl.go)

节点每角色独立续约，候选验证后先原子持久化，再尝试完整准入。结构有效但过期的初始凭据允许管理和恢复运行，数据面保持未授权。磁盘发生人工改动时不覆盖，原子替换后的同步不确定性停止进程。[候选管理](../../service/renewal.go)

HTTP 层发布续约与 CRL；续约 CSR 只绑定版本、用途、直属 CA 和目标摘要。发布使用不可变签名快照和预计算 ETag。使用方缓存按 URL 保留新鲜度，按签发者统一保存版本和已知撤权，重启保留原始新鲜度，淘汰后从本地来源恢复；写盘故障保留已观察版本与撤权事实。[HTTP](../../pki/issuerhttp) · [证据](../../internal/pkihttp/evidence.go)

## 共享端口

TCP 跨 TLS record 提取首个 ClientHello，只有 ALPN 列表恰含 mesh 标识时进入 mesh；交给接收方的流保留原始字节。QUIC v1 Initial 使用公开 Initial 密钥提取 CRYPTO 帧，按源地址与初始目标 CID 重组并识别 ALPN，随后重放原始数据报。已知 mesh CID 和活动复位 token 直接进入 mesh，最终认证与解密由 QUIC 完成。[TCP](../../portshare/tcp.go) · [UDP](../../portshare/udp.go)

每个物理 UDP 套接字最多重组 128 个 ClientHello，每个保留最多 48 个数据报、96 KiB，2 秒过期；初始 CID 归属另缓存 4096 条、各 5 秒。两个逻辑分支各有独立的 256 数据报队列。分支关闭释放自己的积压，连接事件结束时清理复位 token。调整边界时核对共享端口故障场景与内存释放。[分支实现](../../portshare/packet_conn.go) · [共享端口验收](testing.md#按问题选择测试)

## gVisor 网关补丁

固定版本 `83df8eae069e` 的 IPv4 单播转发在复制报文后继续读取借用的原包头，缓冲池复用会使旧视图失效。普通转发测试可能未触发；通过让复制后的包继续持有有效 TTL、复用原缓冲，能够观察旧视图与当前视图不同。

`patches/gvisor-ipv4-ttl.patch` 在复制后重新获取包头再读 TTL，保持过滤规则修改后的语义。升级依赖时先核对上游，再用应用补丁的独立 vendor 副本运行网关竞态测试。用户必须执行的构建步骤留在[网关接入](../integration.md#gvisor-的-ipv4-网关构建)。[上游实现](https://github.com/google/gvisor/blob/83df8eae069e6c607672f779f63f3538815cc037/pkg/tcpip/network/ipv4/ipv4.go#L788-L835) · [补丁](../../patches/gvisor-ipv4-ttl.patch)
