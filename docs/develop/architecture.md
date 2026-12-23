# 架构与维护边界

[Go 宿主](../integration.md)可直接创建节点，或与 CLI、图形客户端一样通过 `service` 运行部署。

## 节点与部署

| 边界 | 职责 |
| --- | --- |
| [pki](../../pki) | 签发凭据、验证身份与授权链。宿主提供信任锚和准入策略。 |
| [节点](../../node.go) | 按 [Mesh 协议](mesh.md)认证对端、执行信任策略、发现成员和维护路径。 |
| [IP 端口](../../ip_port.go) | 按端到端身份和内层报文执行授权与[防火墙](../../firewall)规则，对接[宿主网络栈或设备](../integration.md#选择接入方式)。 |
| [设备接入](../../internal/ipdevice) | 在 IP 端口与宿主设备之间传递报文。[waysplicetun](../../waysplicetun) 配置原生接口和路由。 |
| [service](../../service) | 加载和重载部署，管理物理出口、接口生命周期和[本机管理接口](../serve.md#unix-http-api)。[localapi](../../service/localapi) 定义响应类型和 Go 客户端。 |
| [CLI](../../cmd) | 处理命令参数、口令和进程信号。 |

## 网络客户端

[ui](../../client/internal/ui) 管理页面和编辑草稿。[platform](../../client/internal/platform) 管理连接和系统 DNS。端口转发在应用内运行，VPN 由[桌面辅助进程](../../client/cmd/waysplice-vpn)或 Android 服务承载。

[issuer](../../client/internal/issuer) 管理离线签发、委派和地址分配。[profile](../../client/internal/profile) 核对导入凭据，合并部署与本机设置并决定[生效方式](../client.md#编辑与生效)。两者通过 [workspace](../../client/internal/workspace) 读写[工作目录](../client.md#工作目录)，[backup](../../client/internal/backup) 负责整目录备份与恢复。
