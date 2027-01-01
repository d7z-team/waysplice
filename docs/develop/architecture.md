# 架构与维护边界

[Go 宿主](../integration.md)提供凭据、拓扑和准入策略。CLI 和网络客户端共用服务层。

| 组件 | 职责 |
| --- | --- |
| [service](../../service) | 加载配置，管理节点、静态入口和系统网络，按[转发规则](../../service/forward.go)绑定监听。 |
| [service/localapi](../../service/localapi) | 定义[本机管理接口](../serve.md#unix-http-api)的数据结构和 Unix 套接字客户端。 |
| [Node](../../node.go) | 发现成员，验证身份与授权，维护直连和中继电路，选择网关和[发送路径](../../paths.go)。 |
| [IPPort](../../ip_port.go) | 在宿主与节点之间收发、排队和重排 IP 包。 |
| [waysplicegvisor](../../waysplicegvisor) 与 [waysplicetun](../../waysplicetun) | 分别将 IP 端口接入用户态协议栈和系统 TUN 设备。 |
| [firewall](../../firewall) | 过滤本机与转发流量，跟踪连接。 |
| [pki](../../pki) | 签发与验证节点身份和集群授权。 |
| [internal/protocol](../../internal/protocol) | 定义 [Mesh 协议](mesh.md)的消息和帧格式。 |
| [portshare](../../portshare) | 在物理监听端口分流 Mesh 和网站流量。 |
| [portmap](../../portmap) | 在监听端和固定目标间转发 TCP、UDP，按需写入 [PROXY Protocol](../../portmap/proxy.go) 头。 |

## 网络客户端

- [ui](../../client/internal/ui) 管理交互和草稿，[profile](../../client/internal/profile) 合并部署与本机设置，决定[变更如何生效](../client.md#编辑与生效)。
- [issuer](../../client/internal/issuer) 管理 CA、签发和模板，复用服务层预检。
- [workspace](../../client/internal/workspace) 负责加锁与事务写入，[backup](../../client/internal/backup) 校验备份与恢复数据。
- [platform](../../client/internal/platform) 管理连接和 DNS。桌面 VPN 使用[提权辅助进程](../../client/cmd/waysplice-vpn)，Android 使用前台服务。
