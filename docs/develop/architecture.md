# 架构与维护边界

[Go 宿主](../integration.md)提供拓扑、信任锚和准入策略。CLI 与图形客户端共用服务层。

| 组件 | 职责 |
| --- | --- |
| [pki](../../pki) | 签发和验证节点身份、集群授权。[internal/cms](../../internal/cms) 处理签名对象和证书集合。 |
| [internal/protocol](../../internal/protocol) | 定义 [Mesh 协议](mesh.md)的消息和帧格式。 |
| [Node](../../node.go) | 认证与发现成员，维护直连和中继电路，选择网关、任播成员和传输路径。 |
| [IPPort](../../ip_port.go) | 收发 IP 包，维护流绑定、队列和重排。 |
| [firewall](../../firewall) | 对本机与下游流量执行策略并[跟踪连接](../serve-config.md#连接跟踪)。 |
| [service](../../service) | 解析部署配置，管理节点、物理出口、网络接口与端口转发。通过 [localapi](../../service/localapi) 提供[本机管理接口](../serve.md#unix-http-api)。 |

## 网络客户端

- [ui](../../client/internal/ui) 管理交互和草稿。[profile](../../client/internal/profile) 合并部署与本机设置，决定[变更如何生效](../client.md#编辑与生效)。
- [issuer](../../client/internal/issuer) 管理 CA、申请、模板、签发记录和地址分配。签发前由服务层校验部署。
- [workspace](../../client/internal/workspace) 负责加锁与事务写入。[backup](../../client/internal/backup) 在备份和恢复时校验网络和签发数据。
- [platform](../../client/internal/platform) 管理连接和 DNS。桌面 VPN 使用[提权辅助进程](../../client/cmd/waysplice-vpn)，端口转发在应用内运行。Android 使用前台服务。
