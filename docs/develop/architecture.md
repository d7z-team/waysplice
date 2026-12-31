# 架构与维护边界

[Go 宿主](../integration.md)提供凭据、拓扑与准入策略。CLI 和网络客户端共用 [service](../../service)，由它加载部署、管理监听与系统网络、维护静态入口和控制节点生命周期。

| 组件 | 职责 |
| --- | --- |
| [Node](../../node.go) | 认证与发现成员，校验授权，建立直连与中继电路，选择成员、网关和[发送路径](../../paths.go)。 |
| [IPPort](../../ip_port.go) | 在宿主与节点间收发 IP 包，管理排队与重排。 |
| [firewall](../../firewall) | 过滤本机与转发流量，跟踪连接。 |
| [pki](../../pki) | 签发与验证节点身份和集群授权。 |
| [internal/protocol](../../internal/protocol) | 定义 [Mesh 协议](mesh.md)的消息和帧格式。 |
| [portshare](../../portshare) | 在共享监听上区分 Mesh 与网站流量。 |
| [portmap](../../portmap) | 为端口映射和共享端口后端转发 TCP 与 UDP 流量。 |

## 网络客户端

- [ui](../../client/internal/ui) 管理交互和草稿，[profile](../../client/internal/profile) 合并部署与本机设置，决定[变更如何生效](../client.md#编辑与生效)。
- [issuer](../../client/internal/issuer) 管理 CA、签发和模板，复用服务层预检。
- [workspace](../../client/internal/workspace) 负责加锁与事务写入，[backup](../../client/internal/backup) 校验备份与恢复数据。
- [platform](../../client/internal/platform) 管理连接和 DNS。桌面 VPN 使用[提权辅助进程](../../client/cmd/waysplice-vpn)，Android 使用前台服务。
