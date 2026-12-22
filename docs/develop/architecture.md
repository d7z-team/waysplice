# 架构与维护边界

[Go 宿主](../integration.md)可直接创建节点。CLI 和图形客户端共用 [service](../../service) 的部署与运行逻辑。

## 节点与部署

| 边界 | 职责 |
| --- | --- |
| [pki](../../pki) | 签发凭据、验证身份与授权链。信任锚和准入策略由宿主指定。 |
| [节点](../../handshake.go) | 按 [Mesh 协议](mesh.md)认证对端、执行信任策略、发现成员和维护路径。 |
| [IP 端口](../../ip_port.go) | 按端到端身份与内层报文执行授权和[防火墙](../../firewall)规则，对接[宿主网络栈或设备](../integration.md#选择接入方式)。 |
| [service](../../service) | 解析 YAML、管理设备和重载，提供[本机管理接口](../serve.md#unix-http-api)。[CLI](../../cmd) 处理参数、口令和进程信号。 |

## 网络客户端

[ui](../../client/internal/ui) 管理选择和编辑草稿，[platform](../../client/internal/platform) 管理活动连接。端口转发在应用内运行，VPN 和 DNS 由桌面辅助进程或 Android 服务接入系统。

[issuer](../../client/internal/issuer) 管理 CA、委派和签发记录。[profile](../../client/internal/profile) 核对导入凭据与本机身份，合并部署与本机设置并决定[生效方式](../client.md#编辑与生效)。两者通过 [workspace](../../client/internal/workspace) 读写[工作目录](../client.md#工作目录)，整目录备份由 [backup](../../client/internal/backup) 处理。
