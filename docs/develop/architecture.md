# 架构与维护边界

[Go 宿主](../integration.md)可以直接管理节点。CLI 和图形客户端通过 `service` 运行节点。

## 节点与部署

| 边界 | 职责 |
| --- | --- |
| [pki](../../pki) | 签发和验证身份链、集群授权链。宿主决定信任锚与准入策略。 |
| [Node](../../node.go) | 按 [Mesh 协议](mesh.md)认证成员，维护发现结果和路径，执行宿主策略。 |
| [IPPort](../../ip_port.go) | 向宿主交付 IP 包。出站时[发现地址归属](../../ip_discovery.go)，[按成员排队发送](../../ip_transmit.go)。[防火墙](../../firewall)按端到端身份和内层报文过滤。 |
| [waysplicetun](../../waysplicetun) · [waysplicegvisor](../../waysplicegvisor) | 分别将 IP 端口接入系统 TUN 和用户态协议栈。原生 TUN 与宿主提供的 VPN 设备共用[设备读写](../../internal/ipdevice)。 |
| [service](../../service) | 加载和重载部署，管理物理出口、接口和转发。通过 [localapi](../../service/localapi) 向本机进程提供[查询与控制](../serve.md#unix-http-api)。 |
| [CLI](../../cmd) | 处理命令参数、口令和进程信号。 |

## 网络客户端

[ui](../../client/internal/ui) 管理交互和编辑草稿，[profile](../../client/internal/profile) 核对导入凭据、合并本机设置并决定[生效方式](../client.md#编辑与生效)。[platform](../../client/internal/platform) 管理连接和系统 DNS。端口转发在应用内运行，VPN 由[桌面辅助进程](../../client/cmd/waysplice-vpn)或 Android 服务承载。

[issuer](../../client/internal/issuer) 管理离线签发、委派和地址分配。它与 `profile` 通过 [workspace](../../client/internal/workspace) 读写[工作目录](../client.md#工作目录)，[backup](../../client/internal/backup) 负责整目录备份与恢复。
