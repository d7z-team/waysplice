# 节点与客户端 YAML 配置参考

`node.yml` 描述节点部署，图形客户端的[本机设置](#客户端本机设置)单独保存在 `client.yml`。每个文件只接受一个 YAML 文档，未知字段会报错。路径相对配置文件所在目录。时长带单位，如 `500ms`、`4s` 或 `5m`，省略或写 `0s` 使用默认值。[最小配置](../examples/config/minimal.yml) · [命令与离线检查](cli.md#run) · [Linux 服务](serve.md#安装-linux-服务)

## 节点配置

字段使用点号表示嵌套层级。`transport.interface` 选择外层物理网卡，`interface` 配置内层 IP 接口。

### 凭据与服务

`pki` 支持混用文件路径和 `|` 多行 PEM。下表的缺省路径仅在从文件加载节点配置时生效。导入[单文件 YAML](#单文件配置) 时须内联凭据，Go 宿主也可[单独提供 PEM](integration.md#内存部署)。[证书链顺序](pki.md#签发证书) · [大小限制](pki.md#部署检查)

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `pki.root_ca` | `pki/root.pem` | 普通根 CA。 |
| `pki.cert`、`pki.key` | `pki/node.pem`、`pki/node.key` | 身份链与 PKCS#8 节点私钥（`PRIVATE KEY` 或 `ENCRYPTED PRIVATE KEY`）。`pki.key` 禁用 YAML 锚点和别名，避免私钥进入公开字段。加密密钥的[口令由启动方提供](cli.md#密钥口令)。 |
| `pki.grant` | `pki/grant.pem` | 同钥授权链，末张证书固定集群 CA。 |
| `static_peers` | 空列表 | 主动拨号并持续重试的可信入口。TCP、UDP 填物理 IP 和非零端口，如 `udp://192.0.2.1:4242`、`tcp://[2001:db8::1]:443`。WS、WSS 也支持域名，如 `wss://mesh.example.com/mesh`。目标须在成员网段与任播池外。[入口信任边界](serve.md#自动发现与中继) |
| `upstream_peer` | 未设置 | [固定上游](serve.md#固定上游)的完整 PeerID（64 个十六进制字符，非全零）。须指定另一成员，`static_peers` 至少填一个入口且全部属于该成员。本机自动隐藏端点。 |
| `keepalive_peers` | 空列表 | 填写其他成员的主地址，如 `[10.13.0.7, 'fd13::8']`。按[路径策略](#路径策略)建链，空闲时继续探活，断线后自动重试。同一成员填一个主地址即可。 |
| `management` | Linux、macOS 的 CLI 为 `true`，[Go 宿主](integration.md#通过-service-运行节点)默认 `false` | 仅 Linux 和 macOS 支持[同用户 Unix 管理接口](serve.md#查询正在运行的节点)。显式 [`--socket`](cli.md#run) 优先。 |
| `relay` | `false` | 允许本机为已认证的邻居[中转加密电路](serve.md#自动发现与中继)和转发[拓扑查询](serve.md#网络拓扑)。本机访问其他成员时的选路由 [`path_policy`](#路径策略) 控制。 |
| `firewall` | `{}` | [IP 防火墙](#防火墙)始终生效。默认允许本机出站，拒绝新入站和下游转发。 |
| `forwards` | 空列表 | 按列表顺序建立 [TCP、UDP 端口映射](#端口转发)，仅限 `netstack`。 |
| `forwarding` | [协议默认值](#端口转发) | 所有端口映射共用的空闲超时。 |

### 外层传输与探活

| `transport.listen` 的写法 | 监听行为 |
| --- | --- |
| 省略 | 在可用的 IPv4 和 IPv6 通配地址监听 UDP 4242。 |
| `{automatic: true}` | 在可用地址族上自动分配 UDP 端口。不能同时指定地址。 |
| `{udp: ['0.0.0.0:4242'], tcp: ['[::]:8443']}` | 按 `udp`、`tcp` 列表逐项绑定。端口 0 由系统分配。每种协议在每个地址族最多绑定一次，所列地址族均须可用。 |
| `{ws: ['ws://127.0.0.1:8080/mesh']}` | WS 填本机 IP、端口和可选路径。端口 0 由系统分配。可与 UDP、TCP 并用，每条 WS 监听独占一个 TCP 地址和端口。WSS 由[反向代理](portshare.md#websocket-入口)终止。 |
| `{}` | 仅主动连接 TCP、WS 或 WSS。 |

UDP 入口需要同地址族的 UDP 监听。WS、WSS 入口默认端口分别为 80、443，路径默认为 `/`。URL 只包含协议、主机、可选端口和路径。WebSocket 地址仅作静态入口，节点只通告 UDP 和 TCP 端点。启动后可查询[实际绑定端口](serve.md#读取状态)。

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `transport.advertise.udp`、`transport.advertise.tcp` | 无显式通告地址 | 填写成员网段和 VIP 池外可达的物理 IP 与非零端口。显式通告去重后最多 16 项。按剩余名额和帧容量依次补充具体监听地址、[通配监听对应的物理公网 IPv6](serve.md#物理出口与断线恢复) 和[邻居观测到的 UDP 端点](serve.md#排查-nat-直连)。 |
| `transport.hide_endpoints` | `false` | 签名介绍省略所有物理端点。跳过响应会合请求的 UDP 打洞和中继首包触发的反向试拨。本机仍可主动直连，直连邻居能看到连接地址。限制直连用[路径策略](#路径策略)。 |
| `transport.interface` | 空 | Linux [物理出口网卡](serve.md#物理出口与断线恢复)。 |
| `transport.socket_mark` | `0` | Linux 外层套接字的 fwmark，用于[策略路由](serve.md#配置默认路由)。 |
| `transport.alpn` | `waysplice-mesh/1`、集群 CA 指纹前缀 | 有序数组，如 `[lab/2, lab/1]`。非空数组替换默认值。主动连接只发首项，入站要求对方只提供一个数组内的标识。每项 1 至 255 字节，不能重复。指纹前缀取集群 CA 证书 DER 的 SHA-256 前 16 个小写十六进制字符。 |
| `transport.tcp_fallback`、`transport.udp_fallback` | 关闭 | [共享物理端口](portshare.md)的后端 IP 与非零端口。分别对应 TCP、UDP 监听，目标须在 Mesh 地址范围外并避开自身监听。仅限本机节点文件，导出时省略。 |
| `transport.curve_preferences` | Go TLS 默认 | TLS 密钥交换组名列表，可用名称为 CurveP256、CurveP384、CurveP521、X25519、X25519MLKEM768、SecP256r1MLKEM768、SecP384r1MLKEM1024、MLKEM1024，拼写和大小写与 Go 的 `tls.CurveID.String()` 一致。 |
| `dial_timeout` | `4s` | 单次拨号、握手、控制交换和流写入的基础超时。控制请求从等待开流起计时。探活可按链路质量缩短等待，多次尝试或多跳建链的总耗时可超过此值。 |
| `probe.interval` | 自动 | 路径探活的目标间隔。省略或写 `0s` 时，活跃路径为 2 秒，稳定空闲 1 分钟后延长至 10 秒。设为正值可固定间隔。签名介绍独立续期。 |
| `probe.failure_threshold` | `3` | 连续探测失败达到此次数时关闭路径，成功后重新计数。已有健康备线时，主线可在超时前补探一次，整轮失败即可切换。填 `0` 使用默认值。 |

网卡绑定和 fwmark 同时用于外层 TCP、UDP、WebSocket 及域名解析、[物理路径跟踪](serve.md#跟踪物理路径与集群中继)、吊销请求及其 DNS 查询。

自动探活时，空闲后恢复收发会在后台补做已到期的探测。UDP 探测间隔应短于 NAT 映射期限和 QUIC 空闲超时（默认 30 秒）。探活只维护节点路径，业务连接另有[空闲期限](serve.md#排查卡顿与空闲断线)。

### IP 接口与路由

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `interface.mode` | `netstack` | 用户态栈 `netstack`、自动管理的 `vpn`、Linux、macOS 或 Windows 原生 `tun`、[宿主接口](integration.md#接入宿主-vpn-接口) `external` 或仅传输、发现与中继的 `none`。 |
| `interface.name` | Linux、Windows 为 `waysplice0` | 仅用于 `tun`。[macOS](serve.md#macos-原生-tun) 由系统分配接口名，省略此项。Linux 接口名最多 15 字节。[Windows 适配器名](serve.md#windows-原生-tun)最多 128 个 UTF-16 代码单元。 |
| `interface.route_table` | `0`（主表） | 仅用于 Linux 的 `tun` 模式。253、255 保留，254 为主表。导入默认路由须使用独立表并设置[策略规则](serve.md#配置默认路由)。 |
| `interface.mtu` | `1300` | `vpn`、`tun`、`netstack` 和 `external` 的 MTU，可设为 1280～65535 字节。 |
| `routes.advertise` | 空列表 | 本机通告的下游 CIDR，须在授权内。[站点网关](serve.md#转发到站点-lan)还需放行 [`firewall.forward`](#防火墙) 并配置宿主转发。 |
| `routes.accept` | 空列表 | 每项包含目的 `prefix`，可选的 `via` 为另一成员的集群主地址。前缀须获集群许可，同一前缀只填一次。重叠时取最长前缀。[固定网关和自动选路](addressing.md#自动选路) |
| `anycast_ips` | 空列表 | 本机启用并通告的服务 VIP，每项须获本机授权。节点在 TUN 或 netstack 上配置这些地址。external 模式交给宿主安装。 |
| `broadcast` | `false` | 向有效发现视图中的成员尽力分发 IPv4 广播。[接收广播和组播](addressing.md#广播与组播)需显式放行目的地址。 |
| `multicast.enabled`、`multicast.groups` | `false`、空列表 | 启用组播后可订阅组播地址。IPv6 地址省略接口标识，作用域 0 和 15 保留。[组播投递范围](addressing.md#广播与组播) |

`vpn` 由平台管理接口、路由表和外层套接字策略，省略 `interface.name`、`interface.route_table`、`transport.interface` 和 `transport.socket_mark`。物理监听端口为 0 或至少 1024。Linux 使用表 31842、优先级 11000 和外层 mark `0x5753`，冲突时启动失败，退出时清理。[各平台的物理出口](serve.md#物理出口与断线恢复)

`external` 仅供嵌入式宿主使用。`run --check` 可离线检查该配置，实际启动须由宿主向 `service.Start` 提供 `OpenInterface`。`none` 不挂接 IP 接口，`routes`、`anycast_ips`、`interface.mtu` 和 `forwards` 留空。

### 连接与带宽上限

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `max_sessions` | `2048` | 直连和中继会话总上限，零使用默认值。达到上限后可回收超过一分钟没有 IP 业务的普通直连。探活和邻居通告不计入业务。 |
| `max_circuits` | `512` | 本机始发、终止和中继的在建与已建电路总数，零使用默认值。 |
| `circuits_per_neighbor` | 总量的一半，向上取整 | 每个认证邻居的入站电路上限，零使用默认值。单骨干需要集中承载时可设为总量。 |
| `bytes_per_second` | `0` | 本机发送的 IP 包与中继流量共享的字节速率上限。零表示不限速。持续超出时可查看[队列溢出计数](serve.md#读取状态)。 |

## 单文件配置

[CLI 导出](cli.md#config-export)会把文件引用展开为内联 PEM。手写时每项使用 YAML 字面量块，证书链按[叶证书在前](pki.md#签发证书)的顺序连续写入。下例为同钥换证，省略号代表证书正文。

```yaml
pki:
  cert: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
  grant: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
```

[客户端导入](client.md#导入与换证)和 [Go 的 `service.ReadProfile`](integration.md#内存部署) 只接受内联凭据。单文件导入和导出各限 2 MiB。

| 用途 | 网络设置 | `pki` 内容 |
| --- | --- | --- |
| 迁移节点 | 可省略，使用默认值 | `root_ca`、`cert`、`grant`、`key`。保留私钥原有的加密状态，口令另行传递。 |
| 交付签发结果 | 提供 | `root_ca`、`cert`、`grant`。申请设备补齐私钥。 |
| 同钥换证 | 省略，沿用原设置 | `cert`、`grant`，可附带原 `root_ca`。 |
| 更新部署 | 提供 | 省略 `pki` 沿用凭据，或同时提供 `cert` 和 `grant`。 |

**仅含 `pki` 且不含私钥的 YAML 才沿用原网络设置。** 提供私钥或任一网络字段时按完整部署读取。例如只写 `relay: false`，其余网络字段均取默认值。

通过 YAML 换证须同时提供两条链。只更换其中一条时，在客户端选择[分别导入证书](client.md#导入与换证)。

客户端和内存部署将 `netstack` 映射为端口转发，将 `vpn`、`tun` 和 `external` 映射为 VPN，不接受 `none`。省略模式和监听配置时默认使用端口转发并监听 UDP 4242。要沿用客户端新建集群的默认设置，显式填写以下两项。

```yaml
interface: {mode: vpn}
transport: {listen: {automatic: true}}
```

客户端和内存部署由宿主管理接口、物理出口和共享端口后端。配置中省略 `interface.name`、`interface.route_table`、`transport.interface`、`transport.socket_mark`、`transport.tcp_fallback` 和 `transport.udp_fallback`。`management` 可省略或设为 `false`。[证书拒绝名单](#吊销)须内联 PEM。[VPN DNS](client.md#vpn-dns) 留在本机。

## 客户端本机设置

[工作目录](client.md#工作目录)中每个网络的 `client.yml` 由客户端维护。待签发时可填写 `name` 和 `group`。签发后可设置 DNS 和部署覆盖项，省略的覆盖项沿用 `node.yml`。除拒绝名单外，各组整体替换，组内省略的字段取默认值。

| 字段 | 含义 |
| --- | --- |
| `name` | 必填，网络显示名，去掉首尾空白后须有 1 至 128 个字符且不含控制字符。 |
| `group` | 可选，本机分组名，命名规则同 `name`。省略或留空归入未分组。防火墙按授权证书中的 `groups` 匹配。 |
| `dns.servers`、`dns.search` | 按顺序填写服务器 IP 和搜索域。服务器须用 VPN 路由覆盖的单播地址，可用私网地址，排除回环和链路本地地址。设置搜索域时至少需要一个服务器。[VPN DNS](client.md#vpn-dns) |
| `overrides.mode` | `vpn` 或 `forward`，分别对应 `node.yml` 的 `interface.mode: vpn` 和 `interface.mode: netstack`。切换时保留另一模式的设置。 |
| `overrides.forwards`、`overrides.entrypoints`、`overrides.imports` | 分别覆盖 `forwards`、`static_peers`、`routes.accept`。`[]` 清空对应列表。 |
| `overrides.forwarding` | 覆盖[端口转发](#端口转发)的 TCP 和 UDP 空闲超时。 |
| `overrides.path_policy` | [路径策略](#路径策略)，`{}` 恢复自动选路。 |
| `overrides.firewall` | [防火墙策略](#防火墙)，`{}` 使用节点默认策略。 |
| `overrides.upstream_peer` | 覆盖固定上游。客户端用 64 个零表示清空继承值。 |
| `overrides.keepalive_peers` | 覆盖 `keepalive_peers`，`[]` 清空常连成员。 |
| `overrides.listen` | [`transport.listen`](#外层传输与探活)，`{}` 仅主动连接 TCP、WS 或 WSS。 |
| `overrides.publication`、`overrides.relay` | 前者用 `udp`、`tcp` 列表和 `hide` 设置端点通告。后者为中继服务开关。 |
| `overrides.announcements` | `prefixes` 和 `anycast_ips` 分别选择本机通告的网段和 VIP。 |
| `overrides.delivery` | `broadcast`、`multicast` 为开关。`groups` 保存[组播订阅](#ip-接口与路由)，关闭组播时仍校验地址。 |
| `overrides.mtu`、`overrides.timing` | 接口 MTU。计时设置中的 `dial_timeout`、`interval`、`failure_threshold` 分别对应[拨号超时、探测间隔和失败阈值](#外层传输与探活)。 |
| `overrides.limits` | `max_sessions`、`max_circuits`、`circuits_per_neighbor` 和 `bytes_per_second`。 |
| `overrides.tls` | [`alpn` 和 `curve_preferences`](#外层传输与探活)，均为数组。 |
| `overrides.deny_peers`、`overrides.deny_certificates` | 本机额外拒绝的 PeerID 和单张 PEM 证书，分别与部署名单取并集。 |

## 集群配置模板

`authorities/<集群目录>/templates/<名称>.yml` 保存[节点部署设置](#节点配置)，省略凭据、宿主管理的选项和客户端本机偏好。`ca.yml` 的 `default_template` 填模板名称，如 `default`。名称须为有效文件名且忽略大小写后唯一。

多名成员共用模板时，Mesh 入站转发可用 `:端口` 监听各自的双栈主地址。填写具体主地址会将模板限定给该地址的成员。远端网关、常连成员和路径策略的对端须使用其他成员的主地址。

客户端读取原集群目录下的 `node.yml` 作为 `default` 模板，首次保存签发数据时迁入 `templates/`。签发记录中的 `node.yml` 是当次部署快照。[编辑与使用模板](client.md#配置模板)

## 配置生效范围

下表适用于 CLI 和 Go 的 `Service.Reload`。[查看重载结果](serve.md#在线重载) · [图形客户端保存与重连](client.md#编辑与生效)

| 操作 | 生效方式 |
| --- | --- |
| 替换身份链和授权链、更改凭据路径或切换为内联 PEM | 公钥、双栈主地址、普通根和集群 CA 均不变时可在线重载。 |
| 更新 `trust`、`path_policy` 或 `firewall` | 各项独立重载。[防火墙](#防火墙)三个方向整体替换。 |
| 更换身份或信任锚，修改固定上游、常连成员、监听、端口映射、ALPN、后备地址或其他启动设置 | 重启。仅调整 `static_peers`、`keepalive_peers` 或 `routes.accept` 的顺序不影响运行。 |

## 端口转发

端口映射按 **Mesh 侧的目的端口** 匹配[本机防火墙](#防火墙)。下例用 `inbound` 放行 TCP 8080，宿主服务监听 18080。访问远端 UDP 53 使用本机 `outbound`，远端需放行入站。

```yaml
firewall:
  inbound:
    - {proto: tcp, port: 8080, groups: [Clients]}
forwards:
  - direction: in
    protocol: tcp
    listen: ':8080'
    target: '127.0.0.1:18080'
  - direction: out
    protocol: udp
    listen: '127.0.0.1:5353'
    target: '[fd13::2]:53'
```

仅 `interface.mode: netstack` 支持端口映射。每条规则须填写方向、协议、监听地址和目标地址。方向以本机为参照，导出与状态查询使用长名。

| 字段 | 约束 |
| --- | --- |
| `direction` | `in`（`mesh_to_host`）在集群监听、向宿主拨号。`out`（`host_to_mesh`）在宿主监听、向集群拨号。 |
| `protocol` | `tcp` 或 `udp`。 |
| `listen` | 明确 IP:端口。集群监听须为本机主地址或已启用的 VIP，也可用 `:端口` 同时监听两个主地址，端口为 1–65535。显式 IP 可用端口 0 自动分配。 |
| `target` | 明确单播 IP 和非零端口。IPv6 形如 `[fd13::2]:53`，集群目标使用无区域标识的地址。 |
| `proxy_protocol` | 可选，省略即关闭。仅 `in`（`mesh_to_host`）可传递[原始客户端地址](serve.md#用户态端口映射)。TCP 支持 `v1`、`v2`，UDP 仅支持 `v2`。目标服务须启用相同版本。 |

固定端口按网络侧、协议、地址族独立检查。不同的具体 IP 可共用端口，通配地址占用该地址族的全部 IP。`out` 监听还须避开[物理监听](#外层传输与探活)，WS 占用 TCP 端口。[查看实际监听端口](serve.md#用户态端口映射)

所有映射共用以下空闲超时。任一方向有数据转发就重新计时。拨号超时为 15 秒。

| 字段 | 默认值 | 作用范围 |
| --- | --- | --- |
| `forwarding.tcp_idle_timeout` | `5m` | 每条 TCP 连接。每个监听器最多 128 条，含正在拨号的连接。 |
| `forwarding.udp_idle_timeout` | `2m` | 每个 UDP 客户端会话。每个监听器最多 1024 个会话。 |

需要长时间等待服务端推送时，应用心跳间隔应短于转发和[防火墙连接跟踪](#连接跟踪)的空闲期限。

## 防火墙

防火墙在收发端按内层 IP 包和端到端认证成员过滤，放行匹配的新流量和有效回包，拒绝时静默丢包。省略的方向使用下表默认值。

| 规则 | 本机侧地址 | 省略时对新流量的处理 |
| --- | --- | --- |
| `inbound` | 目的为本机主地址、启用的 VIP 或接收的广播、组播地址 | 拒绝 |
| `outbound` | 源为本机主地址或启用的 VIP | 允许 |
| `forward` | 目的或源为本机获准转发的下游地址 | 拒绝 |

**`outbound: []` 拒绝本机发起的新流量，省略 `outbound` 则允许。** 重载时三个方向整体替换。例如只提交 `inbound` 会恢复默认出站，省略 `firewall` 或写 `firewall: {}` 会恢复全部默认值。

下例把本机出站限定为 ICMP，允许同时属于 `Ops` 和 `Web` 的成员访问本机 TCP 443，并允许 `Clients` 访问 VIP 上的 UDP 53 和下游 DNS。

```yaml
firewall:
  inbound:
    - {proto: tcp, port: 443, groups: [Ops, Web]}
    - {proto: udp, port: 53, groups: [Clients], local_cidr: 10.13.0.200/32}
  outbound:
    - {proto: icmp, peer: any}
  forward:
    - {direction: in, proto: udp, port: 53, groups: [Clients], local_cidr: 172.30.0.53/32}
    - {direction: in, proto: tcp, port: 53, groups: [Clients], local_cidr: 172.30.0.53/32}
```

每条规则至少指定 `groups`、`peer`、`cidr` 之一。同一条的条件全部满足，多条匹配任一即可。省略不用的条件，字段不能重复或留空。CIDR 主机位须为零，单个 IP 用 `/32` 或 `/128`。

| 字段 | 含义 |
| --- | --- |
| `direction` | 仅用于 `forward`，必填。只接受 `in`（Mesh → 下游）或 `out`（下游 → Mesh）。 |
| `proto` | 必填，`tcp`、`udp`、`icmp`（含 ICMPv6）或 `any`。 |
| `port` | 仅 TCP、UDP 必填。目的端口 `1` 至 `65535`、闭区间如 `8000-8099` 或 `any`。 |
| `groups` | 非空列表，要求对端具备全部列出的[证书分组](pki.md#证书分组)。单组也写成列表，如 `[Clients]`。 |
| `peer` | 对端完整的 PeerID（64 个十六进制字符）或 `any`。 |
| `cidr` | 远端前缀或 `any`。从 Mesh 收包时看源地址，向 Mesh 发包时看目的地址。 |
| `local_cidr` | 本机侧前缀或 `any`。省略时本机规则覆盖主地址与 VIP，转发规则覆盖下游地址。入站广播、组播需显式匹配目的前缀或 `any`。 |

`forward` 只管网关的三层转发。[端口映射](#端口转发)走本机入站或出站。`local_cidr: any` 仅覆盖所属方向。任播和网关按实际选中的成员匹配，仍须通过证书、路由和[路径策略](#路径策略)检查。

握手、发现、打洞和探活在外层进行。纯中继按 `relay` 和成员策略转发密文，两端分别过滤内层 IP。

### 连接跟踪

连接状态绑定对端公钥、对端运行实例和双方授权叶证书。仅改变传输路径时保留回包权限。换证或故障切换改变上述任一项时，流量须重新匹配规则。

- 每个节点最多跟踪 16,384 条流，满表时拒绝新增状态。TCP、UDP 和 ICMP Echo 空闲期限分别为 12 分钟、3 分钟和 30 秒。ICMP 错误须引用同一成员的有效流才能作为回包放行。
- 广播、组播逐成员检查，分片逐片检查，两者均不建立状态。非首片缺少端口信息，显式规则要放行 TCP 或 UDP 非首片须用 `port: any` 或 `proto: any`。
- 防火墙重载失败保留原规则。成功后已有流在下一包按原发起方向复核，拒绝全部新流量时立即清空跟踪状态。[检查生效策略与丢包](serve.md#读取状态)

## 路径策略

策略按成员生效，任播和下游流量使用[所选成员](addressing.md#自动选路)的策略。`path_policy: {}` 恢复默认策略。显式空值（如 `default: null`）会导致该项重载失败，原策略继续生效。

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `path_policy.default` | `auto` | 本机到其他成员的默认连接方式，可选 `auto`、`prefer-direct` 或 `direct-only`。 |
| `path_policy.peers` | 空映射 | 按其他成员的集群主地址配置例外，另可选 `prefer-static`、`static-only` 和 `relay-only`。同一 IP 只能配置一次。 |

```yaml
static_peers:
  - tcp://192.0.2.7:443
path_policy:
  default: auto
  peers:
    10.13.0.7: prefer-static
    10.13.0.8: relay-only
    fd13::9: direct-only
```

上例中，本机主动拨号到 [`static_peers`](#凭据与服务) 中的 `192.0.2.7:443`，确认对端是成员 `10.13.0.7` 后才优先使用这条直连。同一成员的多个静态入口同级。

- `auto` 按[端到端质量](serve.md#主线选择)比较直连和中继，质量接近时保持原路。
- `prefer-direct` 优先使用健康直连，直连失败或等待达到 `dial_timeout` 时可尝试中继，直连稳定恢复后回切。
- `prefer-static` 优先走静态入口，建链期间或故障时可用其他直连或中继。对端保持 `auto` 可[双向复用](serve.md#主线选择)。
- `static-only` 只允许本机向静态入口拨号，断线后等待重连。**双方都设置此限制将无法建链。**
- `direct-only` 只允许 UDP、TCP 或 WebSocket 直连。
- `relay-only` 只允许经中继到达目标。两端仍须允许直连各自的相邻中继。

成员的任一主地址均可预配规则，对双栈生效。两条规则同时存在时取交集，硬限制优先于偏好，`prefer-static` 优先于 `prefer-direct`。

[固定上游](serve.md#固定上游)时，上游只允许直连，其他成员只允许中继。`relay-only` 与 `direct-only` 或 `static-only` 冲突时，该成员不可达，[查询结果](serve.md#核对路由与路径)显示 `blocked`。

## 吊销

| 字段 | 默认值 | 行为 |
| --- | --- | --- |
| `trust.deny_peers` | 空列表 | 按 [PeerID](pki.md#身份标识) 拒绝使用该公钥的所有证书。 |
| `trust.deny_certificates` | 空列表 | 每项为一张多行 PEM 证书，文件部署也可填写证书路径。按 DER 去重，匹配身份链或授权链上的证书。拒绝 CA 会影响经它验证的成员。 |

证书中声明的 OCSP 和 CRL 地址由宿主网络访问，受 `transport.interface`、`transport.socket_mark` 和对应的 DNS 设置约束。每轮策略复核共用 15 秒的网络查询时限。

从文件启动时在配置目录下按需创建 `.waysplice/revocation`，保留签名证据、版本和已知吊销。凭据目录只需可读。重启后可复用仍在签名有效期内的缓存。内存部署只在本次运行中缓存证据。[触发复核](serve.md#在线重载) · [检查规则](pki.md#吊销检查) · [本地隔离](serve.md#证书吊销)
