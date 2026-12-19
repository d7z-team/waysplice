# 架构与维护边界

[Go 宿主](../integration.md)提供拓扑和信任策略。根包负责成员认证、发现、选路与 IP 交付。CLI 和图形客户端共用 [`service`](../../service) 加载部署、管理接口和执行重载。

| 范围 | 职责 |
| --- | --- |
| [成员信任](mesh.md) | [`pki`](../../pki) 验证身份、同钥授权和签名对象。节点结合吊销证据与宿主策略决定准入。 |
| [路径与交付](../addressing.md) | 节点维护直连会话和中继电路。[`firewall`](../../firewall) 按内层报文和端到端身份过滤。 |
| [网络接入](../integration.md#选择接入方式) | `waysplicegvisor` 接入用户态栈，`portmap` 转发端口，`waysplicetun` 接入原生设备。宿主也可直接收发 IP 包。 |
| [共享端口](../portshare.md) | `portshare` 按 ALPN 分流。各分支自行握手和认证。 |
| [本机管理](../serve.md#unix-http-api) | `service/localapi` 提供管理客户端和响应类型。[CLI](../../cmd) 处理参数、口令来源和进程信号。 |

TCP 与中继电路通过 [`yamux`](../../yamux) 复用流。根模块使用其发布版。[本地联调](testing.md#联调与发布-yamux)

## 网络客户端

[`client/`](../../client) 单独构建。当前浏览的网络、编辑中的草稿和活动会话可以不同。

- [`ui`](../../client/internal/ui) 在 Fyne 线程管理页面和草稿，协调在线应用与保存。
- [`profile`](../../client/internal/profile) 合并部署与本机设置，管理节点密钥并判断[变更何时生效](../client.md#编辑与生效)。
- [`issuer`](../../client/internal/issuer) 管理离线 CA、委派、地址分配和签发记录。
- [`workspace`](../../client/internal/workspace) 负责[工作目录](../client.md#工作目录)的文件读写、进程锁和中断恢复。
- [`platform`](../../client/internal/platform) 管理连接和链路恢复。转发在应用内运行，VPN 和 DNS 由桌面辅助进程或 Android 服务接入系统。
