# 架构与维护边界

[Go 宿主](../integration.md)可直接管理节点。[CLI](../../cmd) 和图形客户端通过 [service](../../service) 运行节点。

| 组件 | 职责 |
| --- | --- |
| [pki](../../pki) | 签发和验证身份链、集群授权链。宿主选定信任锚与准入策略。 |
| [Node](../../node.go) | 按 [Mesh 协议](mesh.md)认证、发现成员并维护路径。[自动选路](../../automatic.go)按流选网关或任播成员，[发包](../../ip_transmit.go)时再选到该成员的路径。 |
| [IPPort](../../ip_port.go) | 为宿主、[TUN](../../waysplicetun) 和[用户态栈](../../waysplicegvisor) 收发 IP 包，按成员排队。 |
| [firewall](../../firewall) | 按认证成员过滤本机与下游流量，跟踪连接。纯中继只转发电路密文。 |
| [service](../../service) | 校验和重载部署，管理物理出口、接口和[端口映射](../../portmap)。[localapi](../../service/localapi) 定义本机控制接口和客户端。 |

## 网络客户端

- [ui](../../client/internal/ui) 管理草稿，[profile](../../client/internal/profile) 合并部署与本机设置，决定[生效方式](../client.md#编辑与生效)。两份 YAML 共用[策略解析](../../internal/policyyaml)。
- [platform](../../client/internal/platform) 管理连接和 DNS。桌面 VPN 由[辅助进程](../../client/cmd/waysplice-vpn)运行，端口映射在应用内运行。Android 使用前台服务。
- [issuer](../../client/internal/issuer) 管理签发、委派和地址分配，与 `profile` 共用 [workspace](../../client/internal/workspace) 读写工作目录。[backup](../../client/internal/backup) 负责整目录备份和恢复。
