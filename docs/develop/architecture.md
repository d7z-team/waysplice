# 架构与维护边界

[Go 宿主](../integration.md)可以直接创建节点。CLI 和图形客户端通过 [service](../../service) 运行节点。

## 节点与部署

| 边界 | 职责 |
| --- | --- |
| [pki](../../pki) 与[节点](../../handshake.go) | pki 签发并验证凭据。节点按 [Mesh 协议](mesh.md)认证对端、核对集群授权，执行宿主的信任策略。 |
| [节点](../../paths.go)与 [IP 端口](../../ip_port.go) | 节点发现成员、建立并维护路径。IP 端口按端到端身份和内层报文执行授权与[防火墙](../../firewall)规则，对接[宿主网络栈或设备](../integration.md#选择接入方式)。 |
| [service](../../service) 与 [CLI](../../cmd) | service 负责部署解析、设备生命周期、重载和[本机管理接口](../serve.md#unix-http-api)。CLI 负责参数、口令与进程信号。 |

## 网络客户端

[ui](../../client/internal/ui) 管理当前浏览的网络和编辑草稿，[platform](../../client/internal/platform) 管理活动连接。浏览或编辑其他网络时，原连接保持运行。端口转发在应用内运行，VPN 和 DNS 由桌面辅助进程或 Android 服务接入系统。

[profile](../../client/internal/profile) 合并部署和本机设置，判断[保存后如何生效](../client.md#编辑与生效)。[issuer](../../client/internal/issuer) 管理 CA、委派和签发记录。两者通过 [workspace](../../client/internal/workspace) 读写[工作目录](../client.md#工作目录)。单个节点的 YAML 由 [service](../../service/yaml.go) 处理，整目录备份由 [backup](../../client/internal/backup) 处理。
