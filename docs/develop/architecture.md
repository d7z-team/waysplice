# 架构与维护边界

[Go 宿主](../integration.md)可直接管理节点。[CLI](../../cmd) 和图形客户端通过 [service](../../service) 启动和重载节点。

| 组件 | 职责 |
| --- | --- |
| [pki](../../pki) | 签发和验证身份链、集群授权链。宿主选定信任锚与准入策略。 |
| [Node](../../node.go) | 按 [Mesh 协议](mesh.md)认证和发现成员，维护路径。[自动选路](../../automatic.go)按流选择网关或任播成员，[发包](../../ip_transmit.go)时选择到该成员的路径。 |
| [IPPort](../../ip_port.go) | 按成员排队，双向执行[防火墙](../../firewall)规则。宿主、[系统 TUN](../../waysplicetun) 和[用户态协议栈](../../waysplicegvisor) 通过此端口收发 IP 包。 |
| [service](../../service) | 校验部署，管理物理出口、接口和[端口转发](../../portmap)。[localapi](../../service/localapi) 定义本机管理接口和客户端。 |

## 网络客户端

- [ui](../../client/internal/ui) 管理编辑草稿。[profile](../../client/internal/profile) 合并 `node.yml` 与 `client.yml`，根据差异决定[生效方式](../client.md#编辑与生效)。两份文件共用[防火墙和路径策略解析](../../internal/policyyaml)。
- [platform](../../client/internal/platform) 管理连接和系统 DNS。桌面 VPN 由[辅助进程](../../client/cmd/waysplice-vpn)运行，端口转发在应用内运行。Android 使用前台服务。
- [issuer](../../client/internal/issuer) 管理签发、委派和地址分配，与 `profile` 共用 [workspace](../../client/internal/workspace) 读写工作目录。[backup](../../client/internal/backup) 负责整目录备份和恢复。
