# 架构与维护边界

[Go 宿主](../integration.md)提供拓扑、信任锚和准入策略。CLI 和图形客户端共用 [service](../../service) 管理部署和节点生命周期。

| 组件 | 职责 |
| --- | --- |
| [pki](../../pki) | 签发和验证身份与集群授权。[internal/cms](../../internal/cms) 处理签名对象和证书集合。 |
| [internal/protocol](../../internal/protocol) | 定义 [Mesh 协议](mesh.md)的操作码、消息和帧格式。[会话](../../session.go)负责分发。 |
| [Node](../../node.go) | 按宿主策略认证成员、[解析地址](../../ip_discovery.go)，在直连和中继电路之间[选择路径](../../paths.go)。 |
| [IPPort](../../ip_port.go) | [按流选择网关或任播成员](../../automatic.go)，按成员排队，逐包核对授权。 |
| [firewall](../../firewall) | 过滤本机与下游 IP 流量，维护[连接状态](../serve-config.md#连接跟踪)。 |
| [service](../../service) | 管理物理出口、静态入口、IP 接口和[端口映射](../../portmap)，提供[本机 HTTP 接口](../../service/management.go)。 |
| [localapi](../../service/localapi) | 定义管理接口的数据类型，提供 Unix 套接字客户端。 |

[诊断命令](../../cmd/internal/diagnostics)展示[节点快照](../../status.go)。服务负责[物理路径跟踪](../../service/traceroute.go)，节点负责[集群中继探测](mesh.md#中继电路)。

## 网络客户端

- [ui](../../client/internal/ui) 管理草稿，[profile](../../client/internal/profile) 合并部署与本机设置，决定[生效方式](../client.md#编辑与生效)。
- [platform](../../client/internal/platform) 管理连接和 DNS。桌面 VPN 使用[提权辅助进程](../../client/cmd/waysplice-vpn)，端口转发在应用内运行。Android 使用前台服务。
- [issuer](../../client/internal/issuer) 管理签发和地址分配，与 `profile` 共用 [workspace](../../client/internal/workspace) 读写工作目录。[backup](../../client/internal/backup) 负责整目录备份与恢复。
