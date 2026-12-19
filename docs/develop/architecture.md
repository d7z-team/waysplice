# 架构与维护边界

[Go 宿主](../integration.md)通过 [Options](../../options.go) 提供信任策略、拓扑和链路。根包负责成员准入、发现、选路与 IP 交付。CLI 和图形客户端共用 [service](../../service) 运行节点。

## 节点与部署

| 变更 | 职责边界 |
| --- | --- |
| 认证与发现 | [pki](../../pki) 验证证书和签名。节点按[握手顺序](mesh.md)核对集群授权与本机策略，维护[签名介绍及地址索引](../../introduction.go)。 |
| 选路与收发 | 节点管理直连与中继，[防火墙](../../firewall)按端到端身份和内层报文过滤。[接入层](../integration.md#选择接入方式)负责把 IP 包交给宿主、用户态栈或系统设备。 |
| 配置与重载 | 部署与客户端覆盖项共用[策略解析](../../internal/policyyaml)。[service](../../service/reload.go) 逐项判断能否热更新，节点执行变更。 |
| 本机管理 | [service](../../service/management.go) 处理本机请求，[localapi](../../service/localapi) 定义响应和调用接口。[CLI](../../cmd) 负责参数、口令来源与进程信号。 |

## 网络客户端

[客户端](../../client)是独立 Go 模块。当前浏览的网络、编辑中的草稿和活动会话可以不同。

- [ui](../../client/internal/ui) 管理页面和草稿，[platform](../../client/internal/platform) 管理连接、在线更新与链路恢复。转发在应用内运行，VPN 和 DNS 由桌面辅助进程或 Android 服务接入系统。
- [profile](../../client/internal/profile) 合并部署与本机设置，判断[何时生效](../client.md#编辑与生效)。[issuer](../../client/internal/issuer) 管理离线 CA、委派和签发记录。
- [workspace](../../client/internal/workspace) 负责[工作目录](../client.md#工作目录)的读写、进程锁和中断恢复。[backup](../../client/internal/backup) 在导入导出时调用 profile 和 issuer 校验整份工作目录。
