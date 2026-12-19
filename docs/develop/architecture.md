# 架构与维护边界

[Go 宿主](../integration.md)可以直接使用根包 `waysplice`，自行提供拓扑、信任策略和网络接口。CLI 与图形客户端共用 [`service`](../../service)，由它将部署配置转换为节点选项并管理资源生命周期。

## 节点与宿主

| 需要调整的行为 | 负责范围 |
| --- | --- |
| 认证与授权 | [`pki`](../../pki) 定义身份和同钥集群授权，`internal/revocation` 验证吊销证据。节点把链验证结果与宿主策略合并，握手、换证和在用会话复核须遵守同一授权边界。[Mesh 协议](mesh.md) |
| 发现与选路 | 根包维护成员、实例、邻接和中继电路。发现提供候选路径，实际交付还要满足当前拓扑、路径策略及会话授权。[地址与路由](../addressing.md) |
| IP 收发 | 节点的 [IP 端口](../../ip_port.go)连接用户态栈 `waysplicegvisor`、原生设备 `waysplicetun` 或宿主 VPN。`firewall` 根据内层报文和端到端成员身份过滤，`portmap` 在用户态栈与宿主之间转发。 |
| 部署与管理 | `service` 统一校验独立 YAML、配置包和内存部署。CLI 负责命令与进程信号，`service/localapi` 提供 [Linux 本机管理](../serve.md#unix-http-api)的客户端与响应类型。 |

TCP 连接和端到端中继电路通过 `yamux` 复用流。根模块使用已发布版本，仓库中的 [`yamux/`](../../yamux) 独立维护。[本地联调与发布](testing.md#联调与发布-yamux)

## 网络客户端

[`client/`](../../client) 是独立 Go 模块，通过 `replace` 引用根模块。当前查看的网络、尚未保存的草稿和运行中的会话可以不同。

- [`ui`](../../client/internal/ui) 在 Fyne 线程管理页面和草稿。外层保存负责协调在线更新和持久化，写入失败时尝试恢复原设置。
- [`profile`](../../client/internal/profile) 用上次导入的部署区分本机修改与新配置，按生效值决定[保存、在线应用或重连](../client.md#编辑与生效)。
- [`platform`](../../client/internal/platform) 串行处理会话操作和链路恢复。转发在应用内运行，VPN 由[桌面辅助进程](../../client/cmd/waysplice-vpn)或 [Android 服务](../../client/android/src/main/java/org/golang/app)接入系统。DNS 随本机 VPN 生效。

## 共享端口

[`portshare`](../../portshare) 按 ALPN 将同一物理监听器交给 mesh 或其他服务。分流后各分支自行握手和认证。修改分流时须保留原始字节、数据报边界及已建立的 QUIC 连接归属。[宿主接入](../portshare.md) · [验证入口](testing.md#按问题选择测试)
