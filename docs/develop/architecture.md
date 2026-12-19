# 架构与维护边界

[Go 宿主](../integration.md)向 `waysplice` 提供拓扑、信任策略和网络接口。节点负责认证、发现、选路与 IP 收发。CLI 和图形客户端共用 [`service`](../../service) 管理部署与运行资源。

| 范围 | 职责 |
| --- | --- |
| [成员信任](mesh.md) | [`pki`](../../pki) 验证身份、同钥集群授权和签名对象，`internal/revocation` 校验吊销证据。`internal/cms` 负责精简和还原传输中的证书集合。节点在握手和会话复核时执行宿主策略。 |
| [路径与交付](../addressing.md) | 根包维护成员、实例、邻接和电路。发现提供候选路径，交付受当前拓扑、路径策略和会话授权约束。`firewall` 按内层报文和端到端身份过滤。 |
| [网络接入](../../ip_port.go) | `waysplicegvisor` 接入用户态栈，`portmap` 在栈与宿主之间转发。`waysplicetun` 接入原生设备，宿主 VPN 也可直接收发 IP 包。 |
| [共享端口](../portshare.md) | `portshare` 按 ALPN 分流，保留原始字节、数据报边界和已建立的 QUIC 连接归属。各分支自行握手和认证。 |
| [部署与管理](../serve.md) | `service` 将 YAML、配置包和内存部署转换为节点选项。CLI 处理命令与进程信号，`service/localapi` 提供本机管理客户端和响应类型。 |

TCP 与端到端中继电路用 `yamux` 复用流。根模块依赖其发布版，[联调与发布](testing.md#联调与发布-yamux)单独进行。

## 网络客户端

[`client/`](../../client) 是独立 Go 模块，通过 `replace` 引用根模块。当前浏览的网络、编辑中的草稿和活动会话可以不同。

- [`ui`](../../client/internal/ui) 在 Fyne 线程管理页面与草稿，协调在线应用与持久化。
- [`issuer`](../../client/internal/issuer) 管理离线 CA、委派、地址分配和签发记录。[`profile`](../../client/internal/profile) 保管成员私钥，合并导入配置与本机修改，决定[变更何时生效](../client.md#编辑与生效)。
- [`platform`](../../client/internal/platform) 串行处理连接和链路恢复。转发在应用内运行，VPN 和 DNS 由桌面辅助进程或 Android 服务接入系统。
