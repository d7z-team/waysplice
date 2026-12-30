# 架构与维护边界

[宿主](../integration.md)提供凭据、拓扑与准入策略。[CLI](../../cmd/waysplice) 和图形客户端共用 [service](../../service) 解析部署、管理节点和接入系统网络。[本机 HTTP 接口](../../service/localapi)由服务层提供。

| 组件 | 职责 |
| --- | --- |
| [pki](../../pki) | 签发和验证节点身份、集群授权。[internal/cms](../../internal/cms) 处理签名对象。 |
| [internal/protocol](../../internal/protocol) | 定义 [Mesh 协议](mesh.md)的消息和帧格式。 |
| [Node](../../node.go) | 认证与发现成员，按拓扑和路径策略建立直连与中继电路，选择成员和网关。 |
| [IPPort](../../ip_port.go) | 收发 IP 包，维护流绑定、队列和重排。 |
| [firewall](../../firewall) | 对本机与下游流量执行策略并跟踪连接。 |

## 网络客户端

- [ui](../../client/internal/ui) 管理交互和草稿。[profile](../../client/internal/profile) 合并部署与本机设置，决定[变更如何生效](../client.md#编辑与生效)。
- [issuer](../../client/internal/issuer) 管理 CA、签发和模板，复用服务层预检部署。
- [workspace](../../client/internal/workspace) 负责加锁与事务写入。[backup](../../client/internal/backup) 校验备份和恢复的数据。
- [platform](../../client/internal/platform) 管理连接和 DNS。桌面 VPN 使用[提权辅助进程](../../client/cmd/waysplice-vpn)，端口转发在应用内运行。Android 使用前台服务。
