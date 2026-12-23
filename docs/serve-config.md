# 节点与客户端 YAML 配置参考

`node.yml` 描述节点部署，图形客户端的[本机设置](#客户端本机设置)单独保存在 `client.yml`。每个文件只接受一个 YAML 文档，未知字段会报错。路径相对配置文件所在目录，时长可写 `500ms`、`4s` 或 `5m`。[最小配置](../examples/config/minimal.yml) · [命令与离线检查](cli.md#run) · [Linux 服务](serve.md#安装-linux-服务)

## 节点配置

字段使用点号表示嵌套层级。`transport.interface` 选择外层物理网卡，`interface` 配置内层 IP 接口。

### 凭据与服务

`pki` 支持混用文件路径和 `|` 多行 PEM。下表的缺省路径仅在从文件加载节点配置时生效。导入[单文件 YAML](#单文件配置) 时须内联凭据，Go 宿主也可[单独提供 PEM](integration.md#内存部署)。[证书链顺序](pki.md#签发证书) · [大小限制](pki.md#部署检查)

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `pki.root_ca` | `pki/root.pem` | 普通根 CA。 |
| `pki.cert`、`pki.key` | `pki/node.pem`、`pki/node.key` | 身份链与 PKCS#8 节点私钥（`PRIVATE KEY` 或 `ENCRYPTED PRIVATE KEY`）。`pki.key` 禁用 YAML 锚点和别名，避免私钥进入公开字段。加密密钥的[口令由启动方提供](cli.md#密钥口令)。 |
| `pki.grant` | `pki/grant.pem` | 同钥授权链，末张证书固定集群 CA。 |
| `static_peers` | 空列表 | 主动拨号并持续重试的可信入口，如 `udp://192.0.2.1:4242` 或 `tcp://[2001:db8::1]:443`。使用成员网段及任播池外的具体单播地址和非零端口。支持同一成员的多个端点。[入口信任边界](serve.md#自动发现与中继) |
| `management` | `false` | 在 Linux 和 macOS 启用同用户 Unix 管理接口。[路径与权限](serve.md#查询正在运行的节点) · [命令行覆盖](cli.md#run) |
| `relay` | `false` | 在已有认证邻接间为其他成员建立中继电路。端点可隐藏。 |
| `firewall` | 关闭 | [双向 IP 防火墙](#防火墙)。空映射 `{}` 拒绝双向新流量并清空连接跟踪状态。 |
| `forwards` | 空列表 | netstack 端口转发列表，见[端口转发](#端口转发)。 |

### 外层传输与探活

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `transport.listen.automatic` | `false` | `true` 时在可用地址族的通配地址自动分配 UDP 端口，与指定的 UDP、TCP 地址互斥。 |
| `transport.listen.udp`、`transport.listen.tcp` | 省略 `listen` 时在可用的 IPv4 和 IPv6 通配地址监听 UDP 4242 | 各为 IP:端口列表，端口 0 自动分配。每种协议和地址族最多一个。显式配置时只监听列出的地址。`listen: {}` 仅向外拨 TCP。静态 UDP 入口要求同族 UDP 监听。 |
| `transport.advertise.udp`、`transport.advertise.tcp` | 无显式通告地址 | 填写成员网段和 VIP 池外可达的物理 IP 与非零端口。显式通告去重后最多 16 项。按剩余名额和帧容量依次补充具体监听地址和 [NAT 映射](serve.md#排查-nat-直连)。 |
| `transport.hide_endpoints` | `false` | 签名介绍省略所有物理端点，收到会合请求时跳过 UDP 打洞。本机仍可主动直连，对端可看到连接地址。限制直连用[路径策略](#路径策略)。 |
| `transport.interface` | 空 | 仅 Linux 可指定物理网卡，绑定外层 TCP、UDP、OCSP、CRL 及其 DNS 请求。[物理出口与断线恢复](serve.md#物理出口与断线恢复) |
| `transport.socket_mark` | `0` | Linux 外层套接字的 fwmark，同样用于吊销请求和相关 DNS 查询。[策略路由](serve.md#配置默认路由) |
| `transport.alpn` | `waysplice-mesh/1` | [Mesh v1](develop/mesh.md) 的 ALPN，留空采用默认值，自定义时为 1 至 255 字节。互联节点和共享端口分流器使用相同值。 |
| `transport.curve_preferences` | Go TLS 默认 | TLS 密钥交换组名列表，可用名称为 CurveP256、CurveP384、CurveP521、X25519、X25519MLKEM768、SecP256r1MLKEM768、SecP384r1MLKEM1024、MLKEM1024，拼写和大小写与 Go 的 `tls.CurveID.String()` 一致。 |
| `dial_timeout` | `4s` | 拨号、握手和控制交换的基础超时。填零使用默认值。 |
| `probe.interval`、`probe.failure_threshold` | `2s`、`3` | 路径探测目标间隔、关闭路径所需的连续失败次数。填零使用默认值。 |

### IP 接口与路由

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `interface.mode` | `netstack` | 用户态栈 `netstack`、自动管理的 `vpn`、Linux、macOS 或 Windows 原生 `tun`、[宿主接口](integration.md#接入宿主-vpn-接口) `external` 或仅传输、发现与中继的 `none`。 |
| `interface.name` | Linux、Windows 为 `waysplice0` | 仅用于 `tun`。[macOS](serve.md#macos-原生-tun) 由系统分配接口名，省略此项。Linux 接口名最多 15 字节。[Windows 适配器名](serve.md#windows-原生-tun)最多 128 个 UTF-16 代码单元。 |
| `interface.route_table` | `0`（主表） | 仅用于 Linux 的 `tun` 模式。253、255 保留，254 为主表。导入默认路由须使用独立表并设置[策略规则](serve.md#配置默认路由)。 |
| `interface.mtu` | `1300` | `vpn`、`tun`、`netstack` 和 `external` 的 MTU，可设为 1280～65535 字节。 |
| `routes.advertise` | 空列表 | 本机提供的下游 CIDR，须在本机授权内。站点转发由 TUN 所在的系统网络栈或外部 VPN 宿主负责。[站点网关](serve.md#linux-主机与站点网关) |
| `routes.accept` | 空列表 | 每项包含目的 `prefix`，可选的 `via` 为另一成员的集群主地址。前缀须获集群许可，同一前缀只填一次。重叠时取最长前缀。[固定网关和自动选路](addressing.md#自动选路) |
| `anycast_ips` | 空列表 | 本机启用并通告的服务 VIP，每项须获本机授权。节点在 TUN 或 netstack 上配置这些地址。external 模式交给宿主安装。 |
| `broadcast` | `false` | 向有效发现视图中的成员尽力分发 IPv4 广播。 |
| `multicast.enabled`、`multicast.groups` | `false`、空列表 | 启用组播后可订阅组播地址。IPv6 地址省略接口标识，作用域 0 和 15 保留。[组播投递范围](addressing.md#广播与组播) |

`vpn` 由平台管理接口、路由表和外层套接字策略，省略 `interface.name`、`interface.route_table`、`transport.interface` 和 `transport.socket_mark`。物理监听端口为 0 或至少 1024。Linux 使用表 31842、优先级 11000 和外层 mark `0x5753`，冲突时启动失败，退出时清理。[各平台的物理出口](serve.md#物理出口与断线恢复)

`external` 仅供嵌入式宿主使用。`run --check` 可离线检查该配置，实际启动须由宿主向 `service.Start` 提供 `OpenInterface`。`none` 不挂接 IP 接口，`routes`、`anycast_ips`、`interface.mtu` 和 `forwards` 留空。

### 连接与带宽上限

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `max_sessions` | `2048` | 直连和中继会话总上限，零使用默认值。达到上限后可回收超过一分钟没有 IP 业务的普通直连。探活和邻居通告不计入业务。 |
| `max_circuits` | `512` | 本机始发、终止和中继的在建与已建电路总数，零使用默认值。 |
| `circuits_per_neighbor` | 总量的一半，向上取整 | 每个认证邻居的入站电路上限，零使用默认值。单骨干需要集中承载时可设为总量。变更电路上限需重启。 |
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

交给客户端或内存部署的配置应省略宿主管理的 `management`、`trust.deny_certificates`、`interface.name`、`interface.route_table`、`transport.interface` 和 `transport.socket_mark`。[VPN DNS](client.md#vpn-dns) 留在本机。

## 客户端本机设置

[工作目录](client.md#工作目录)中每个网络的 `client.yml` 由客户端维护。待签发时只允许 `name`。签发后可设置 DNS 和部署覆盖项，省略的覆盖项沿用 `node.yml`。除拒绝名单外，各组整体替换，组内省略的字段取默认值。

| 字段 | 含义 |
| --- | --- |
| `name` | 必填，网络显示名，去掉首尾空白后须有 1 至 128 个字符且不含控制字符。 |
| `dns.servers`、`dns.search` | 按顺序填写服务器 IP 和搜索域。服务器须用 VPN 路由覆盖的单播地址，可用私网地址，排除回环和链路本地地址。设置搜索域时至少需要一个服务器。[VPN DNS](client.md#vpn-dns) |
| `overrides.mode` | `vpn` 或 `forward`，分别对应 `node.yml` 的 `interface.mode: vpn` 和 `interface.mode: netstack`。切换时保留另一模式的设置。 |
| `overrides.forwards`、`overrides.entrypoints`、`overrides.imports` | 分别覆盖 `forwards`、`static_peers`、`routes.accept`。`[]` 清空对应列表。 |
| `overrides.path_policy` | 整体替换[路径策略](#路径策略)，`{}` 恢复自动选路。 |
| `overrides.firewall`、`overrides.disable_firewall` | 整体替换[双向规则](#防火墙)，`{}` 拒绝双向新流量。此处 `groups` 用非空列表，如 `[Ops, Web]`。设 `disable_firewall: true` 停用过滤并保留规则。 |
| `overrides.listen` | 用 `{automatic: true}` 自动分配 UDP 端口、`{}` 仅主动连接 TCP，或用 `udp`、`tcp` 列表显式绑定。三种写法互斥。 |
| `overrides.publication`、`overrides.relay` | 前者用 `udp`、`tcp` 列表和 `hide` 设置端点通告。后者为中继服务开关。 |
| `overrides.announcements` | `prefixes` 和 `anycast_ips` 分别选择本机通告的网段和 VIP。 |
| `overrides.delivery` | `broadcast`、`multicast` 为开关。`groups` 保存[组播订阅](#ip-接口与路由)，关闭组播时仍校验地址。 |
| `overrides.mtu`、`overrides.timing` | 接口 MTU。计时设置包含 `dial_timeout`、`interval`、`failure_threshold`。 |
| `overrides.limits` | `max_sessions`、`max_circuits`、`circuits_per_neighbor` 和 `bytes_per_second`。 |
| `overrides.tls` | `alpn` 和 `curve_preferences`。 |
| `overrides.deny_peers` | 本机额外拒绝的 PeerID 列表，与部署名单取并集。 |

## 配置生效范围

下表适用于 CLI 和 Go 的 `Service.Reload`。[查看重载结果](serve.md#在线重载) · [图形客户端保存与重连](client.md#编辑与生效)

| 操作 | 生效方式 |
| --- | --- |
| 替换身份链和授权链、更改凭据路径或切换为内联 PEM | 公钥、双栈主地址、普通根和集群 CA 均不变时可在线重载。 |
| 更新 `trust`、`path_policy`、新增或替换 `firewall` | 各项独立重载。防火墙两方向作为一个整体校验。 |
| 关闭已启用的防火墙 | 省略整个 `firewall` 并重启。`firewall: {}` 表示双向拒绝，可立即重载。 |
| 更换身份、信任锚或修改其他启动设置 | 重启。仅调整 `static_peers` 或 `routes.accept` 的顺序不影响运行。 |

## 端口转发

```yaml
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

每条规则须填齐四个字段，按声明顺序启动。方向以本机为参照。YAML 接受长名和短名，导出与状态查询统一使用长名。

| 字段 | 约束 |
| --- | --- |
| `direction` | `in`（`mesh_to_host`）在集群监听、向宿主拨号。`out`（`host_to_mesh`）在宿主监听、向集群拨号。 |
| `protocol` | `tcp` 或 `udp`。 |
| `listen` | 明确 IP:端口。集群监听须为本机主地址或已启用的 VIP，也可用 `:端口` 同时监听两个主地址，端口为 1–65535。显式 IP 可用端口 0 自动分配。 |
| `target` | 明确单播 IP 和非零端口。IPv6 形如 `[fd13::2]:53`，集群目标使用无区域标识的地址。 |

转发仅限 `interface.mode: netstack`，修改需重启。宿主和集群可使用相同端口。固定端口按网络侧、协议、地址族独立检查。不同的具体 IP 可共用端口，通配地址会占用对应地址族的全部 IP。例如 `0.0.0.0:8080` 与 `127.0.0.1:8080` 冲突，和 `[::]:8080` 可同时使用。

端口冲突按 `forwards[索引].listen` 定位，索引从 0 开始。[查看实际监听端口](serve.md#用户态端口映射)

TCP 和 UDP 转发拨号的超时均为 15 秒。每个 TCP 监听器最多 128 条连接，含正在拨号的连接，双向空闲 5 分钟释放。每个 UDP 监听器最多 1024 个客户端会话，双向空闲 2 分钟释放。

## 防火墙

启动时省略 `firewall` 会关闭过滤。启用后，每个方向只允许规则匹配的流量及有效回包。省略某个方向等于该方向没有放行规则。以下节点允许同时属于 `Ops` 和 `Web` 的成员访问本机 TCP 443，允许 `Clients` 访问本机 VIP 的 UDP 53，并可向任意成员发起 ping。

```yaml
firewall:
  inbound:
    - {proto: tcp, port: 443, groups: "Ops,Web"}
    - {proto: udp, port: 53, groups: Clients, local_cidr: 10.13.0.200/32}
  outbound:
    - {proto: icmp, peer: any}
```

同一条规则的所有条件必须满足，多条规则匹配任一即可。省略不需要的条件，字段不能重复或留空。CIDR 的主机位须为零，单个 IP 用 `/32` 或 `/128`。每条至少指定 `groups`、`peer`、`cidr` 之一。匹配对象是内层 IP 包及其端到端会话，任播和网关使用实际选中的成员身份。规则仍受证书、路由和路径策略约束。

| 字段 | 含义 |
| --- | --- |
| `proto` | 必填，`tcp`、`udp`、`icmp`（含 ICMPv6）或 `any`。 |
| `port` | 仅 TCP、UDP 必填。目的端口 `1` 至 `65535`、闭区间如 `8000-8099` 或 `any`。 |
| `groups` | 单个字符串，要求对端具备全部列出的[证书分组](pki.md#证书分组)。在行内映射中给多组值加引号，如 `"Ops,Web"`。 |
| `peer` | 对端完整的 PeerID（64 个十六进制字符）或 `any`。 |
| `cidr` | 对端网络前缀或 `any`。入站看源地址，出站看目的地址。 |
| `local_cidr` | 本地地址前缀或 `any`。入站看目的地址，出站看源地址。默认仅匹配本机双栈主地址，VIP、下游地址和入站广播、组播需显式放行。 |

拒绝时静默丢包。握手、发现和中继密文由[路径策略](#路径策略)及成员授权管理。

- 每个 IP 端口最多跟踪 16,384 条流，满表时拒绝新增状态。TCP、UDP 和 ICMP Echo 空闲期限分别为 12 分钟、3 分钟和 30 秒。TCP FIN 将期限缩短到 30 秒，RST 结束跟踪。ICMP 错误须引用同一成员的有效流才能作为回包放行。
- 广播、组播逐成员检查，分片逐片检查，两者均不建立状态。非首片缺少端口信息，放行 TCP 或 UDP 非首片须用 `port: any` 或 `proto: any`。
- 重载失败保留原规则。成功后已有流在下一包按原发起方向复核，空规则集立即清空连接状态。

## 路径策略

省略字段时使用缺省值。用 `path_policy: {}` 恢复自动选路。显式空值（如 `default: null`）会导致该项重载失败，原策略继续生效。

| 字段 | 缺省值 | 用法 |
| --- | --- | --- |
| `path_policy.default` | `auto` | 本机到其他成员的默认连接方式，可选 `auto`、`direct-only`。 |
| `path_policy.peers` | 空映射 | 按成员的集群主地址配置例外，可选 `auto`、`direct-only`、`relay-only`。同一 IP 只能配置一次，IPv6 的不同缩写视为同一地址。 |

```yaml
path_policy:
  default: auto
  peers:
    10.13.0.8: relay-only
    fd13::9: direct-only
```

`auto` 优先尝试直连，失败时可建中继电路，建立后按路径健康度选路。`direct-only` 允许 UDP 和 TCP 直连。`relay-only` 只允许经已认证的中继电路。限定方式不可用时，目标暂不可达。

任一主地址的规则作用于整个成员，可在目标离线时预配。两个主地址都有规则时，取允许方式的交集。若同时命中仅直连和仅中继，成员将没有可用路径。此时查询返回的 `blocked` 是计算结果，不能填入 YAML。任播实例和下游网关选定后，同样按该成员的策略建链。中继节点用自己的 `relay` 配置启用转发。[查询路径](serve.md#查询正在运行的节点)

## 吊销

| 字段 | 默认值 | 行为 |
| --- | --- | --- |
| `trust.deny_peers` | 空列表 | 按 [PeerID](pki.md#身份标识) 拒绝使用该公钥的所有证书。 |
| `trust.deny_certificates` | 空列表 | 每项为单张证书的路径或多行 PEM，按 DER 匹配身份链或授权链上的证书。仅限宿主本地配置。 |

证书中声明的 OCSP 和 CRL 地址由宿主网络访问，受 `transport.interface`、`transport.socket_mark` 和对应的 DNS 设置约束。每轮策略复核共用 15 秒的网络查询时限。

从文件启动时在配置目录下按需创建 `.waysplice/revocation`，保留签名证据、版本和已知吊销。凭据目录只需可读。重启后可复用仍在签名有效期内的缓存。内存部署只在本次运行中缓存证据。[触发复核](serve.md#在线重载) · [检查规则](pki.md#吊销检查) · [本地隔离](serve.md#证书吊销)
