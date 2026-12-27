# 架构与维护边界

[Go 宿主](../integration.md)提供拓扑、信任锚和准入策略。CLI 和图形客户端共用 [service](../../service) 加载部署、启动节点和重载配置。

| 组件 | 职责 |
| --- | --- |
| [pki](../../pki) | 签发和验证节点身份与集群授权。 |
| [Node](../../node.go) | 按 [Mesh 协议](mesh.md)认证和发现成员，[探测已建路径](../../probe.go)并为每个成员[选择直连或中继](../../paths.go)。 |
| [IPPort](../../ip_port.go) | 收发 IP 包，[按流选择网关或任播成员](../../automatic.go)，发送时逐包核对授权。 |
| [firewall](../../firewall) | 过滤本机与下游 IP 流量。连接状态绑定对端身份、运行实例和双方授权，与传输路径无关。 |
| [service](../../service) | 管理物理出口、[静态入口重连](../../service/transport.go)、IP 接口、[端口映射](../../portmap)和[本机管理接口](../../service/localapi)。 |

## 网络客户端

- [ui](../../client/internal/ui) 管理草稿，[profile](../../client/internal/profile) 合并部署与本机设置，决定[生效方式](../client.md#编辑与生效)。
- [platform](../../client/internal/platform) 管理连接和 DNS。桌面 VPN 使用[提权辅助进程](../../client/cmd/waysplice-vpn)，端口转发在应用内运行。Android 使用前台服务。
- [issuer](../../client/internal/issuer) 管理签发和地址分配，与 `profile` 共用 [workspace](../../client/internal/workspace) 读写工作目录。[backup](../../client/internal/backup) 负责整目录备份与恢复。
