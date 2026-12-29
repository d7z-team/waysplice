# 架构与维护边界

[Go 宿主](../integration.md)提供拓扑、信任锚和准入策略。CLI 与图形客户端共用 [service](../../service) 解析部署配置、管理节点生命周期和接入系统网络。

| 组件 | 职责 |
| --- | --- |
| [pki](../../pki) | 分别签发和验证节点身份、集群授权。[internal/cms](../../internal/cms) 处理签名对象和证书集合。 |
| [internal/protocol](../../internal/protocol) | 定义 [Mesh 协议](mesh.md)的操作码、消息和帧格式。 |
| [Node](../../node.go) | 认证和发现成员，[选择网关或任播成员](../../automatic.go)，管理到同一成员的直连和中继路径。 |
| [IPPort](../../ip_port.go) | 维护[流与成员的绑定](../../ip_flow.go)，负责 IP 包的排队、重排与交付。 |
| [firewall](../../firewall) | 对本机与下游 IP 流量执行策略并[跟踪连接](../serve-config.md#连接跟踪)。 |
| [service/localapi](../../service/localapi) | 定义[本机管理接口](../serve.md#unix-http-api)的数据类型，提供 Unix 套接字客户端。 |

## 网络客户端

- [ui](../../client/internal/ui) 管理交互和草稿。[profile](../../client/internal/profile) 合并部署与本机设置，决定[变更如何生效](../client.md#编辑与生效)。
- [issuer](../../client/internal/issuer) 离线管理 CA、申请、模板、签发记录和地址分配。模板和成员部署共用 [service 的预检](../../service/template.go)。
- [workspace](../../client/internal/workspace) 为网络和签发数据提供加锁与事务写入。[backup](../../client/internal/backup) 在整目录备份和恢复时校验两类数据。
- [platform](../../client/internal/platform) 管理连接和 DNS。桌面 VPN 使用[提权辅助进程](../../client/cmd/waysplice-vpn)，端口转发在应用内运行。Android 使用前台服务。
