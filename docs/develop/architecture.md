# 架构与维护边界

[Go 宿主](../integration.md)通过 `waysplice.Options` 提供凭据、拓扑和链路。CLI 与图形客户端共用 [service](../../service) 加载部署、管理设备和重载配置。

## 节点与部署

| 关注点 | 职责边界 |
| --- | --- |
| 准入 | [pki](../../pki) 验证证书和签名。[节点](../../handshake.go)按 [Mesh 协议](mesh.md)核对身份、集群授权与本机策略。 |
| 发现与建链 | [查询](../../lookup.go)和[邻居通告](../../discovery.go)提供成员与端点信息。[拨号](../../dial.go)建立路径，[路径管理](../../paths.go)负责选择与恢复。 |
| IP 交付 | [IP 端口](../../ip_port.go)按端到端身份和内层报文执行授权与[防火墙](../../firewall)规则。[适配器](../integration.md#选择接入方式)连接用户态栈或系统设备。 |
| 配置与管理 | [service](../../service/reload.go) 判断重载范围，与客户端共用[策略解析](../../internal/policyyaml)。[localapi](../../service/localapi) 定义本机管理接口，[CLI](../../cmd) 处理参数、口令与进程信号。 |

## 网络客户端

[界面](../../client/internal/ui)管理当前浏览的网络和编辑草稿，[platform](../../client/internal/platform) 管理活动连接。三者可以指向不同网络。端口转发在应用内运行，VPN 和 DNS 由桌面辅助进程或 Android 服务接入系统。

[profile](../../client/internal/profile) 合并部署与本机设置，判断[何时生效](../client.md#编辑与生效)。[issuer](../../client/internal/issuer) 管理 CA、委派和签发记录。两者共用 [workspace](../../client/internal/workspace) 读写[工作目录](../client.md#工作目录)，[backup](../../client/internal/backup) 协调整目录导入导出。
