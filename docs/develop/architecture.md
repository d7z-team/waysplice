# 架构与维护边界

[Go 宿主](../integration.md)可直接管理节点。[CLI](../../cmd) 负责参数、口令与进程信号，与图形客户端共用 [service](../../service) 运行部署。

## 节点与部署

| 边界 | 职责 |
| --- | --- |
| [pki](../../pki) | 签发和验证身份链、集群授权链。宿主选定信任锚与准入策略。 |
| [Node](../../node.go) | 按 [Mesh 协议](mesh.md)认证成员，维护发现和路径。共享监听时节点只接管 Mesh 分支，[portshare](../portshare.md) 持有物理套接字。 |
| [IPPort](../../ip_port.go) | 按端到端身份和内层报文执行[防火墙](../../firewall)规则。出站先[解析目的地址](../../ip_discovery.go)，再[按成员发送](../../ip_transmit.go)。 |
| [waysplicetun](../../waysplicetun) · [waysplicegvisor](../../waysplicegvisor) | 将 IP 端口接入系统 TUN 或用户态协议栈。 |
| [service](../../service) | 加载和重载部署，管理物理出口、接口和[端口转发](../../portmap)。其他进程用 [localapi](../../service/localapi) 查询和控制服务。 |

## 网络客户端

[ui](../../client/internal/ui) 维护编辑草稿，[profile](../../client/internal/profile) 合并部署与本机设置并决定[生效方式](../client.md#编辑与生效)。[platform](../../client/internal/platform) 管理连接和系统 DNS。端口转发在应用内运行，VPN 由[桌面辅助进程](../../client/cmd/waysplice-vpn)或 Android 服务承载。

[issuer](../../client/internal/issuer) 负责离线签发、委派和地址分配。它与 `profile` 共用 [workspace](../../client/internal/workspace) 读写[工作目录](../client.md#工作目录)，[backup](../../client/internal/backup) 负责整目录备份和恢复。
