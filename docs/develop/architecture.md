# 架构与维护边界

[Go 宿主](../integration.md)提供凭据、拓扑与准入策略。[CLI](../../cmd/waysplice) 和网络客户端共用服务层。

| 组件 | 职责 |
| --- | --- |
| [service](../../service) | 校验部署，管理物理监听、节点生命周期、系统网络和[本机 HTTP 接口](../../service/localapi)。 |
| [Node](../../node.go) | 认证与发现成员，建立直连与中继电路，选择[任播成员和网关](../../automatic.go)。 |
| [成员路径](../../paths.go) | 按[探测质量](../../path_quality.go)选择主线，按队列压力和交付收益决定[分流](../../multipath.go)。 |
| [IPPort](../../ip_port.go) | 收发 IP 包，管理[发送队列](../../ip_queue.go)和[接收重排](../../ip_reorder.go)。 |
| [pki](../../pki) | 签发和验证节点身份与集群授权。[internal/cms](../../internal/cms) 处理签名对象。 |
| [internal/protocol](../../internal/protocol) | 定义 [Mesh 协议](mesh.md)的消息和帧格式。 |
| [portshare](../../portshare) | 按 [meshwire](../../meshwire) 约定分流 Mesh 和网站流量。 |
| [portmap](../../portmap) | 转发 TCP 字节流与 UDP 报文，供端口映射和共享端口后端复用。 |
| [firewall](../../firewall) | 过滤本机与下游流量，跟踪连接。 |

## 网络客户端

- [ui](../../client/internal/ui) 管理交互和草稿。[profile](../../client/internal/profile) 合并部署与本机设置，决定[变更如何生效](../client.md#编辑与生效)。
- [issuer](../../client/internal/issuer) 管理 CA、签发和模板，复用服务层预检。
- [workspace](../../client/internal/workspace) 负责加锁与事务写入。[backup](../../client/internal/backup) 校验备份和恢复的数据。
- [platform](../../client/internal/platform) 管理连接和 DNS。桌面 VPN 使用[提权辅助进程](../../client/cmd/waysplice-vpn)，端口转发在应用内运行。Android 使用前台服务。
