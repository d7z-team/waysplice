# 运行节点

本页适用于 `waysplice run`。图形界面见[网络客户端](client.md)，在 Go 程序内运行见[接入指南](integration.md)。

准备 `node.yml` 和[节点凭据](pki.md#签发证书)，或使用[客户端导出的完整 YAML](client.md#导出配置)。限制私钥和完整配置的读取权限，迁移时先停用原实例。

[最小配置](../examples/config/minimal.yml)只选择用户态栈。主动加入网络需配置[入口](#自动发现与中继)。用用户态栈向 Mesh 提供宿主服务时，设置[端口映射](#用户态端口映射)并放行入站。确认后[校验并启动](cli.md#run)，也可按[双节点示例](quickstart.md)验证。

启动日志中的 `ready` 表示资源就绪，`authorized=true` 表示本机授权有效。若业务不通，先查[路径、凭据和丢包计数](#读取状态)。

下文 YAML 均为配置片段。按节点角色合并到 `node.yml`，相同的顶层键只写一次。任播和网关通告须在签发时取得[相应授权](cli.md#角色参数组合)。

## 升级集群

从 `10dc09d` 之前的版本升级时，因集群握手不同，须在同一维护窗口升级所有节点，包括网关、中继和客户端。

滚动升级期间保留双方都能使用的 TCP 或 UDP 入口。所有节点支持 [ALPN 数组](serve-config.md#外层传输与探活)后，轮换标识时先让各节点接收新旧两项，再把新项移到首位。

CLI 部署先用新版 [`waysplice run --check`](cli.md#run) 预检。升级后验证直连、中继和网关后的业务，用 [`paths` 和 `lookup`](#核对路由与路径) 核对路径和网关。图形客户端可查看[连接路径](client.md#连接状态)。

## 安装 Linux 服务

按目标架构选择 DEB、RPM、Arch Linux 或 Alpine Linux 的 APK 包，核对 `SHA256SUMS` 后用系统包管理器安装。[从源码打包](develop/testing.md#cli-构建与打包)

软件包安装 `/usr/bin/waysplice` 和 `/etc/waysplice/node.yml`，服务以 root 运行。将节点配置和引用的文件放入 `/etc/waysplice/`，保留相对路径，含私钥的文件设为仅 root 可读。

包内配置使用 netstack、UDP 4242 和[本机管理接口](#查询正在运行的节点)。

```sh
sudo waysplice run --check -c /etc/waysplice/node.yml
```

节点私钥加密时，在检查和服务启动命令中都追加 [`--password-file FILE`](cli.md#密钥口令)，口令文件设为仅 root 可读。

**systemd** 使用单个 `waysplice.service`。校验通过后启用服务。[服务单元](../packaging/waysplice.service)

```sh
sudo systemctl enable --now waysplice.service
sudo waysplice status
sudo journalctl -u waysplice.service
```

**Alpine** 使用 OpenRC 管理同名服务。[OpenRC 脚本](../packaging/waysplice.openrc)

```sh
sudo rc-service waysplice start
sudo rc-update add waysplice default
sudo waysplice status
```

升级时包管理器按各自的配置保护规则处理 `node.yml`。升级后重启服务，使用 systemd 时先执行 `sudo systemctl daemon-reload`。卸载前停止并取消开机启动，凭据和状态目录可用于恢复部署。

## macOS 原生 TUN

在 macOS 13 及以上版本，独立 CLI 位于[本地构建](develop/testing.md#网络客户端)生成的 `macos-arm64.zip`（Apple 芯片）或 `macos-amd64.zip`（Intel）。图形应用使用 [DMG 安装](client.md#macos-安装)。

设置 `interface: {mode: vpn}` 或 `interface: {mode: tun}`，省略接口名，由系统分配 `utunN`。在解压目录运行。

```sh
./waysplice run --check -c node.yml
sudo ./waysplice run -c node.yml
```

导入默认路由时，`utun` 用两条 `/1` 覆盖该地址族，更具体的路由仍优先。与已有路由发生同前缀冲突时启动失败。关闭接口时系统回收关联路由。

## Windows 原生 TUN

按架构将 [`windows-amd64.zip` 或 `windows-arm64.zip`](develop/testing.md#网络客户端) 解压到管理员维护的目录。包内的 `waysplice.exe` 和 `wintun.dll` 须放在同一目录。将 `interface.mode` 设为 `vpn` 或 `tun`，从管理员终端启动。

```powershell
.\waysplice.exe run --check -c node.yml
.\waysplice.exe run -c node.yml
```

导入默认路由时，若同族物理默认路由的总跃点数不超过 1，需先解决路由冲突再启动。

## 物理出口与断线恢复

导入默认路由时，节点间的外层连接仍需走物理网络。[VPN DNS](client.md#vpn-dns) 由图形客户端设置。

| 平台 | 外层连接与恢复条件 |
| --- | --- |
| Linux | `vpn` 自动设置[策略路由](serve-config.md#ip-接口与路由)。出口恢复、换址或 MTU 改变后复查对应地址族的 UDP 连接。若用 [`transport.interface`](serve-config.md#外层传输与探活) 绑定网卡，网卡停用、消失或索引变化后按名称重试。 |
| macOS、Windows | `vpn` 和 `tun` 按地址族绑定物理默认接口。所选接口改变时重新绑定。 |

Linux 服务为 UDP 和 IPv6 通配监听跟踪网络变化，每 15 秒复查出口。IPv6 通配监听会在 PPPoE 拨号取得公网 IPv6、更换前缀或撤回地址后更新通告，保留可用的 IPv4 连接。[隐藏端点](serve-config.md#外层传输与探活)或[固定上游](#固定上游)时省略物理地址。

需要重新绑定，或自动监听启动时跳过的地址族恢复可用时，`run` 关闭节点并重新加载部署。若出口仍不可用，每秒重试一次。设备清理失败时进程报错退出，需检查残留路由和策略规则。

## 查询正在运行的节点

Linux 和 macOS 上的 [`waysplice run`](cli.md#run) 默认开启管理接口。以启动节点的用户运行 [`waysplice status`](cli.md#节点诊断) 读取本机快照。无需管理接口时设置 [`management: false`](serve-config.md#凭据与服务)。

从启动日志的 `management socket` 行确认路径。启用管理接口的每个实例须独占一个路径。自定义路径时，[启动](cli.md#run)和[查询](cli.md#节点诊断)使用相同的 `--socket`。

- Linux 安装包默认使用 `/run/waysplice/waysplice.sock`，用 `sudo waysplice status` 查询。普通用户手动启动时，指定自己私有目录下的套接字或关闭管理接口。
- 其他构建默认使用 `$XDG_RUNTIME_DIR/waysplice.sock`。若运行目录未设或非绝对路径，使用系统临时目录下的 `waysplice-<有效 UID>/waysplice.sock`。

套接字的绝对路径在 Linux 上最长 107 字节，在 macOS 上最长 103 字节。套接字权限为 0600，父目录须由服务用户拥有且权限为 0700。

### 读取状态

用 [`waysplice status --json`](cli.md#节点诊断) 查看[完整状态](../service/localapi/api.go)。`node.Peer` 标识成员，`node.Instance` 标识本次运行，`node.Groups` 列出授权分组，`node.UpstreamPeer` 标识已配置的[固定上游](#固定上游)。

| 现象 | 检查项 |
| --- | --- |
| 凭据未就绪 | `node.Ready` 表示本机授权有效。`node.AuthorizedUntil` 受证书、吊销证据和本机策略共同限制。用 `status --verbose` 核对证书和吊销来源。 |
| 没有直连邻居 | 对照实际监听 `listeners` 与最近有效签名中的 `advertised`，检查 `node.ListenerErrors` 和 `node.LastError`。[仅主动连接](serve-config.md#外层传输与探活) 时省略 `listeners`。 |
| 路径数多于成员数 | `direct_neighbors` 按直连成员去重。`direct_paths` 和 `relay_paths` 包含备用路径和试用电路。 |
| 能 ping 通入口，但找不到其他成员 | 访问目标后用 `lookup 目标主地址 --verbose` 区分查询超时和无有效应答。在本机和入口用 `status --verbose` 对比下方的发现计数。 |
| 建立中继电路失败 | 在中继上检查 `relay.Draining`，对照[电路上限](serve-config.md#连接与带宽上限)核对总占用 `node.Circuits` 和各直连邻居占用 `relay.InboundCircuits`。自动选路可跳过已满的中继，此时拒绝计数不会增加。 |

对比一次请求前后各节点的计数。

- 成员发现看 `lookup_timeouts`（正常时限内未收到首个应答）和 `lookup_limit_drops`（超过限额）。[备线重试](#自动发现与中继)成功仍会记录首次超时。`time_window_drops` 增长时检查两端时钟与记录有效期。
- 防火墙拒绝看 `node.Firewall`。发起端看 `dropped_outbound`，服务端看 `dropped_inbound`，网关看 `dropped_forward`。文本中的 `outbound=allow (default)` 表示默认允许出站，`outbound=0` 表示拒绝新出站。[核对规则](serve-config.md#防火墙)
- `traffic.Queued` 汇总等待发送或地址发现的包。`traffic.PeerQueueDrops` 增长时检查[成员路径](#排查卡顿与空闲断线)和[限速](serve-config.md#连接与带宽上限)，`traffic.DiscoveryQueueDrops` 增长时检查入口和地址通告。两者计入 `traffic.RejectedOutbound`。
- quic-go 的 [UDP 缓冲区提示](https://github.com/quic-go/quic-go/wiki/UDP-Buffer-Sizes)来自外层套接字，仅凭该提示无法判断是否丢包。

### 核对路由与路径

以经网关 `10.13.0.3` 访问[站点 LAN](#转发到站点-lan) 中的 `172.30.0.2` 为例。以下查询只读本机快照。

```sh
waysplice routes
waysplice lookup 172.30.0.2
waysplice paths 10.13.0.3
```

1. 用 `routes` 确认 `Accept` 覆盖目的地址。默认出口的 `advertised` 统计有效通告，`established` 统计已有获准路径的网关。
2. 用 `lookup` 核对匹配规则、网关和各成员的已建路径。未导入的网段只显示本机观测。缺少候选时，核对 [`via`](addressing.md#自动选路) 和[路径策略](serve-config.md#路径策略)，再用 `lookup --verbose` 对照握手授权（`session`）与签名通告（`introduction`）。
3. 用网关主地址查全部路径。单独运行 [`waysplice paths`](cli.md#节点诊断) 只列出参与发送或近期收到流量的路径，加 `--all` 可查看空闲备线。尚未建链时，发起一次业务请求再查。

| 要确认的内容 | 如何判断 |
| --- | --- |
| 新流可能走哪个成员 | `lookup` 的 VIP 和自动网关候选中，`preferred` 表示[新流首选](addressing.md#自动选路)，`cost` 越低越好。已有流可能仍绑定其他成员。 |
| 哪条路径能访问目标 | [`lookup --json`](../service/localapi/api.go) 的 `paths[].Eligible` 表示会话允许同族本机主地址访问目标。`Selected` 表示预计路径，任播或多网关时只标 `Candidate`。实际交付还受防火墙和流量调度影响。 |
| 到同一成员的首选和备线 | `lookup --json` 的 `paths[]` 列出已建路径，`preferred_path` 只给出首选。`preferred` 对应 `Active`，`sending` 是[分担流量](#双路径发送)的另一条路径，`standby` 是备线。 |
| 双向是否走同一入口 | `outbound`（`Outgoing=true`）由本机发起建链，`inbound` 由对端发起。每条连接都可双向收发，实际流量看两端的 `SendBytesPerSecond` 和 `ReceiveBytesPerSecond`。 |
| 哪一端指定了偏好 | `Preference` 为 `static` 表示本机静态入口优先，`peer` 表示采纳对端偏好，`direct` 表示直连优先。 |
| 外层走 IPv4 还是 IPv6 | 直连看 `Endpoint`，中继看 `FirstHop` 的实际端点。`Circuit` 列出本机、各中继和对端的成员 ID，后续各段须在相应中继上检查。 |

### 网络拓扑

在[获授权的节点](pki.md#拓扑查询权限)上用 `waysplice status --json` 确认 `node.Ready` 和 `node.TopologyRead` 均为真，再运行 [`waysplice topology`](cli.md#节点诊断)。查询沿已有直连收集报告，只有未排空的中继继续转发。

- 对比两端的首选、分担和备用路径。直连显示传输和地址族，中继显示顺序和首跳。业务可达性需用实际请求验证。
- `Evidence` 表示双方确认同一连接关系（`both`）、仅单方观测（`single`）或报告冲突（`conflict`）。双方确认时，往返选路仍可能不同。
- `Partial` 表示结果不完整，包括超时、报告截断或冲突。`Missing` 列出本轮未应答的已知成员，不能据此判定离线。自动发现无法枚举所有成员。

### Unix HTTP API

| 方法和路径 | 含义 |
| --- | --- |
| `GET /status` | [节点状态](#读取状态)和[端口映射](#用户态端口映射)。`forwards[].listen` 为实际监听地址，启用 PROXY Protocol 时返回 `forwards[].proxy_protocol`。 |
| `GET /paths` | 全部已建路径，包括备用路径。含[每条路径的速率与排队情况](#排查卡顿与空闲断线)。 |
| `GET /routes` | 成员网段、已启用的 VIP、本机通告、导入规则和默认出口计数。 |
| `GET /lookup?ip=10.13.0.8` | [地址归属与候选网关](#核对路由与路径)，含路径策略、已建路径 `paths` 和本机观测 `observations`。 |
| `POST /topology` | 收集[网络拓扑](#网络拓扑)，返回本轮报告和覆盖情况。缺少查询权限返回 403。 |
| `POST /traceroute?ip=10.13.0.8` | [跟踪远端成员](#跟踪物理路径与集群中继)。首行 `path`，随后每跳一行 `hop`。流中出错时末行为 `error`。 |
| `POST /reload` | 等待本次[在线重载](#在线重载)结束，返回各项结果和吊销状态。 |
| `PUT /relay/drain` | `{"enabled":true}` 暂停接纳新中转电路和转发拓扑查询，已有电路继续使用。传 `{"enabled":false}` 或重启恢复。返回更新后的中继状态。 |

成功返回 HTTP 200。跟踪使用 `application/x-ndjson`，其余使用 `application/json`。[路径](../status.go)的 `RTT`、`Jitter`、`QualityCost` 和[跃点](../service/localapi/api.go)的 `rtt` 均以纳秒计。尚未测得往返时间时，这三项路径指标均为零。

`hop.status` 为 `hop`（中间跃点）、`timeout`（超时）、`reached`（到达）或 `unreachable`（不可达）。后两种结束跟踪。不可达时 `code` 为 ICMP 原因码，省略表示 0。

`ip` 使用不带区域标识的原生 IPv4 或 IPv6，跟踪目标须为远端成员主地址。排空请求体上限为 1024 字节。参数无效返回 400，排空操作失败返回 409，其他管理操作不可用时返回 503。

以下示例为 Linux 服务排空中继。其他部署用服务用户执行，将 `sock` 换为实际路径。等待 `relay.Draining` 为真且 `relay.TransitCircuits` 降到零后再停机。

```sh
sock=/run/waysplice/waysplice.sock
sudo curl --unix-socket "$sock" -X PUT -H 'Content-Type: application/json' \
  --data '{"enabled":true}' http://localhost/relay/drain
sudo waysplice status --socket "$sock" --json
```

如需在原进程恢复接纳，将上面的 `true` 改为 `false` 再执行一次。

## 自动发现与中继

在主动加入的一侧配置可信入口。节点自动重拨断开的静态入口，按需连接其他成员。[WebSocket 入口](portshare.md#websocket-入口)每次重拨都会重新解析域名，优先尝试 IPv6，各候选地址共用一次 `dial_timeout`。

```yaml
static_peers:
  - udp://192.0.2.10:4242
  - tcp://[2001:db8::10]:443
```

入口通过 TLS 身份认证与集群标记核对后即可接收本机授权，双方授权校验通过后才成为邻居。使用 TCP 透传或 WebSocket 代理时，须核对实际出口。[双节点示例](quickstart.md)

A 和 B 都连接入口 H 后，A 访问 B 的主地址即可经 H 发现 B。查询超时时，A 可在原时限内换用到 H 的健康备线重试一次。两端用 UDP 连接 H 时，可交换 H 看到的源地址和端口，尝试同时打洞。

H 设置 `relay: true` 并[重启](serve-config.md#配置生效范围)后可提供中继。多跳路径上每个中继都须开启中转并与相邻节点建立认证直连。默认先尝试直连，未及时连通时可先走中继。B 收到首个中继业务包后也可反向尝试 UDP 直连。

要在空闲时维持连接，在 A 的 [`keepalive_peers`](serve-config.md#凭据与服务) 中填入 B 的主地址。若双方必须经中继互访，在路径策略中为彼此设置 [`relay-only`](serve-config.md#路径策略)。

### 固定上游

要让 A 只与 H 直连，在 H 开启中继，用 `waysplice status --verbose` 读取 H 的完整 PeerID。在 A 的 [`static_peers`](serve-config.md#凭据与服务) 中只保留 H 的入口，添加同级字段 `upstream_peer: "<H 的 PeerID>"` 后重启 A。

A 自动隐藏端点。无论谁发起连接，A 与其他成员的电路都经过 H，之后可再经其他中继。防火墙仍按端到端身份匹配。在 A 上用 `waysplice lookup 对端主地址` 核对生效策略和首跳。

H 离线时 A 持续重拨，H 满载时新电路可能无法建立。H 换钥后须更新 A 上的 PeerID。此限制由 A 执行，作用于 Mesh 连接。宿主应用的流量仍由系统路由决定。

### 主线选择

按成员拨号时先试 UDP，同协议下先试 IPv6，再错峰尝试 IPv4。后到的 IPv6 地址也会参与探测。建链后，双方各自按[路径策略](serve-config.md#路径策略)和端到端质量选路。质量综合往返时间、抖动和丢包，直连和中继都可成为主线。

若 A 经加速入口连接 B，在 A 为 B 设置 `prefer-static`，B 保持 `auto`。即使业务由 B 发起，B 也会优先复用这条连接。两端可能短暂使用不同路径，旧节点仍按自己的策略选路。

回切到优先入口或改用同级中质量明显更好的备线，须能沿用[连接状态](serve-config.md#连接跟踪)并连续 3 轮探活确认。换路后有 30 秒保护期，期间的采样也计入。故障时可立即切换，同级换路后带载表现明显变差时可退回原路。

换路可能短暂乱序，内层 TCP 通常能继续使用。[更换网关](addressing.md#自动选路)时，原网关的 NAT 状态无法随之迁移。

### 双路径发送

持续排队、交付滞后或带载延迟升高时，节点可试用同级备线分担流量。两条直连须使用不同的对端 IP，两条中继电路须经过互不重叠的中继节点。分流共享本机限速，每条电路单独占用[中继额度](serve-config.md#连接与带宽上限)。

- TCP 和 UDP 单播按流分担。连续发送的 UDP 流保持原路，新流可走备线。
- 同类路径时延接近时，大流量 TCP 连接可逐包分配。重排超时会退回按流分担。

合计交付速率持续提升时才保留分流。收益不足或需求下降时，新流回到主线，已有流可在发送间隙切回。

### 排查卡顿与空闲断线

在两端运行 `waysplice paths 对端主地址 --json`，对比卡顿前后的变化。多个应用共用出口时，先查[到网关的路径](#核对路由与路径)。

| 现象 | 如何判断 |
| --- | --- |
| 备线 RTT 更低但未切换 | 先核对 `Preference`，同级路径再比较 `QualityCost`，越低越好。查看保护截止时间 `QualityHoldUntil` 和[改选条件](#主线选择)。空闲备线还会参考近期带载成本。 |
| 两条路径都显示 `Sending` | 这两条路径都参与调度，实际流量看发送和交付速率。主线的 `SplitState` 表示试用（`trial`）、分担（`active`）或收尾（`draining`）。`LastSplitReason` 记录最近一次退出原因。 |
| 小包正常，大包或成员查询超时 | 用 `paths --all --verbose` 查 QUIC 流检查失败次数 `stream_failures` 和拨号端的重建时间 `recovered_at`。若 PPPoE 刚重拨，核对[物理出口](#物理出口与断线恢复)的 MTU。 |
| 空闲后首包卡住 | 查连续失败次数 `Failures` 和最近探测成功时间 `LastProbeSuccess`，首次成功前省略时间。若 [NAT 映射](#排查-nat-直连)在两次探测间失效，可在 NAT 后的节点缩短[探测间隔](serve-config.md#外层传输与探活)。 |
| 业务中途停顿 | 查主线的 `LastSwitch` 和 `SwitchReason`。`load rollback` 表示新路径带载表现变差，已退回原路。若 `Degraded` 为真，检查持续丢包和写入阻塞。需要 TCP 备线时，确认对端[监听并通告](serve-config.md#外层传输与探活)了可达的 TCP 地址，或将它配置为静态入口。 |
| 发送快、交付慢 | 对比各路径的 `PathQueued`、`SendBytesPerSecond` 和 `DeliveryBytesPerSecond`。速率按相邻成功探活之间的内层 IP 字节计算。短时差值可能是在途数据。`RemoteDrops` 增长表示对端拒收，结合[两端的队满和防火墙计数](#读取状态)排查。 |
| 单条 TCP 连接提速不明显 | `StripedPackets` 增长表示正在跨路径分包。`ReorderTimeouts` 增长表示接收端重排超时或超限，检查两条路径的时延和带宽差异。 |
| 路径恢复后仍慢 | 首选路径的 `PeerQueued` 只统计该成员尚未出队的包。新路径接手队列，已提交的包由上层协议负责重传。队列排空后检查 TCP 重传和网关出口。 |
| 探测正常但空闲连接断开 | 核对[防火墙连接跟踪](serve-config.md#连接跟踪)和[端口转发超时](serve-config.md#端口转发)。多网关或任播场景还要检查[流绑定](addressing.md#自动选路)是否过期。 |

### 排查 NAT 直连

在 H 上用 [`waysplice lookup 成员主地址 --json`](cli.md#节点诊断) 分别检查 A 和 B。对照 `observations` 中同一 `Peer`、同一 `Instance` 的两类记录。

- `Source=session`、`Decision=accepted`、`Transport=udp` 的 `Endpoint` 是 H 看到的 UDP 源地址和端口。
- `Source=introduction`、`Decision=discovered` 的 `Advertised` 是成员签名通告的候选端点。通告可能晚于建链到达，候选地址也可能仅对部分节点可达。

多个成员可共用一个公网 IP。按成员身份核对映射端口，每个成员需要独立的凭据和集群主地址。

- 缺少公网端点时，检查 UDP 邻接、[端点通告设置](serve-config.md#外层传输与探活)和固定端点是否已占满名额。
- 通告优先列出由在线会话报告的映射，同类按最近变化排序。重复报告同一地址和端口只续期。观测一分钟后过期，实际映射的有效期由 NAT 网关决定。
- 同一局域网内无法通过公网地址互访时，可监听具体的局域网地址，或在 `transport.advertise.udp` 中通告可达的内网地址和端口。
- 若 NAT 按目的地址分配不同映射，H 看到的端点可能无法用于 A、B 直连。保留可用的中继路径。

### 跟踪物理路径与集群中继

| 想确认的路径 | 命令 | 探测范围 |
| --- | --- | --- |
| 物理网络 | `waysplice traceroute 10.13.0.6` | 直连时到对端，经中继时到第一中继。 |
| 集群内的中继顺序 | Linux 系统的 `traceroute -n 10.13.0.6` 或 `traceroute -6 -n fd13::6` | 经 TUN 或宿主 VPN 接口，显示沿途中继的集群主地址。 |

跟踪**物理网络**时，服务按需建链，跟踪探测开始时**首选路径**的物理 IP，沿用服务的出口网卡和 socket mark。跟踪站点或 VIP 时，先用 [`lookup`](#核对路由与路径) 找到网关或候选成员的主地址。

服务需要原始 ICMP 套接字权限（Linux 为 `CAP_NET_RAW`）。每跳发一个 ICMP Echo，等待 500 毫秒，最多 30 跳，含建链共限 20 秒。按 Ctrl+C 可停止。首行显示路径的端到端 RTT，尚无测量时显示 `-`。各跳 RTT 来自 ICMP 探测，`*` 表示超时。NAT、ICMP 过滤和多路径转发都可能影响结果。

跟踪**集群中继**时，每个中继消耗一跳，站点网关转发到 LAN 时内核另计一跳。发起端须允许探测包出站，目标端拒绝入站时末跳可能显示 `*`。中继通过电路应答，`interface.mode: none` 也可用，无需放行下游转发。限流、超时或电路切换可能导致缺跳。

## 用户态端口映射

`netstack` 模式可用普通用户运行，需有权使用监听端口和[管理套接字](#查询正在运行的节点)。按[端口转发配置](serve-config.md#端口转发)设置监听、目标和防火墙。TCP 保留半关闭，UDP 按客户端地址和端口维护独立会话。

用 [`waysplice status --verbose`](cli.md#节点诊断) 核对监听地址和 PROXY Protocol 版本。双栈简写对应两项，端口 0 显示分配后的端口。启动日志的 `forward` 行也会显示实际地址。[双节点 HTTP 验证](quickstart.md)

目标服务默认看到转发节点的源地址。为 Mesh 入站规则启用 `proxy_protocol` 后，后端可读取内层源、目的 IP 和端口，包括客户端访问的 VIP。**后端应只信任来自转发节点的 PROXY 头。**

TCP 在每条连接开始时发送一次头部。UDP 每个请求数据报都带头部，内层 IPv4 增加 28 字节，IPv6 增加 52 字节，超过目标 UDP 负载上限时整包丢弃。回包原样转发。

### 通过任播地址提供 DNS

在集群网段 `10.13.0.0/24` 中预留任播池 `10.13.0.192/27`。由站点签发时先委派相应范围。两台 DNS 节点使用不同的主地址，分别取得 VIP `10.13.0.200` 的授权。

每台宿主机在 `127.0.0.1:5353` 提供 UDP 和 TCP DNS 服务。两台节点都启用 VIP，放行对该地址的 TCP 和 UDP 53 端口访问。

```yaml
anycast_ips:
  - 10.13.0.200
firewall:
  inbound:
    - {proto: udp, port: 53, peer: any, local_cidr: 10.13.0.200/32}
    - {proto: tcp, port: 53, peer: any, local_cidr: 10.13.0.200/32}
forwards:
  - direction: in
    protocol: udp
    listen: "10.13.0.200:53"
    target: "127.0.0.1:5353"
  - direction: in
    protocol: tcp
    listen: "10.13.0.200:53"
    target: "127.0.0.1:5353"
```

客户端依据有效通告和[路径质量](addressing.md#自动选路)选择实例，`anycast_ips` 和 `routes.accept` 均可留空。实例离线后需新建 TCP 连接。

- TUN 客户端用 `dig @10.13.0.200 example.org` 查询。
- netstack 客户端为 UDP 和 TCP 各配一条 [`out` 规则](serve-config.md#端口转发)，从 `127.0.0.1:1053` 转到 `10.13.0.200:53`。用 `dig @127.0.0.1 -p 1053 example.org` 查询，加 `+tcp` 验证 TCP。

## Linux 主机与站点网关

使用 `interface.mode: vpn` 自动管理路由策略，或用 `tun` 自行指定接口名和路由表。进程需要访问 `/dev/net/tun`，并持有所处网络命名空间的 `CAP_NET_ADMIN`。TUN 的双栈地址取自本机授权，成员网段取自集群 CA。进程退出时内核回收接口及其路由。[接口名、MTU 和路由表](serve-config.md#ip-接口与路由)

### 转发到站点 LAN

先在 CA 和网关授权中许可下游前缀，再由站点网关通告。下例允许 `Clients` 组访问这两个下游网段。

```yaml
interface:
  mode: tun
routes:
  advertise:
    - 172.30.0.0/24
    - "2001:db8:42::/64"
firewall:
  forward:
    - {direction: in, proto: any, groups: [Clients]}
```

客户端通过可信入口加入，并导入需要访问的网段。

```yaml
static_peers:
  - udp://192.0.2.3:4242
interface:
  mode: tun
routes:
  accept:
    - prefix: 172.30.0.0/24
      via: 10.13.0.3
    - prefix: "2001:db8:42::/64"
```

IPv4 只经 `10.13.0.3`，该成员离线或撤回通告时停止转发。IPv6 自动选择满足条件的最长前缀。[网关匹配与回程](addressing.md#自动选路)

网关须开启 Linux IP 转发并放行对应流量。LAN 主机需有经网关返回成员网段的路由，或在网关配置 SNAT。

从[已有 VPN 或局域网主动访问 Waysplice](ingress.md) 时，接入网关用 `direction: out` 放行转发，目标成员接收来源网段的通告并放行相应的入站或转发流量。若宿主在流量进入 Waysplice 前把源地址改成本机主地址，节点按本机出站处理，原始来源由宿主过滤。

## 配置默认路由

在集群 CA、可选的站点 CA 和出口节点的授权中明确允许 `0.0.0.0/0` 或 `::/0`，由出口节点在 `routes.advertise` 中通告，并用 [`firewall.forward`](serve-config.md#防火墙) 的 `direction: in` 允许指定成员访问外部网络。仅接收路由的客户端使用普通成员授权。

有多张网卡或 WireGuard 隧道时，可以在同一台 Linux 网关上[按成员分配网络出口](egress.md)。

`vpn` 模式自动管理[物理出口](#物理出口与断线恢复)。以下步骤仅适用于 Linux 的 `tun` 模式。导入任一地址族的默认路由都需要独立路由表和策略规则。示例使用表 200，外层套接字使用 mark 42。

```yaml
interface:
  mode: tun
  route_table: 200
transport:
  interface: eth0
  socket_mark: 42
routes:
  accept:
    - prefix: 0.0.0.0/0
    - prefix: "::/0"
```

示例中的[物理网卡绑定](#物理出口与断线恢复)可选。使用时将 `eth0` 换成实际网卡名。

在运行节点的网络命名空间以管理员权限配置策略规则。表号、优先级和 mark 需与已有规则协调。示例为入口所在的物理网段保留主表路由，便于严格 IPv4 反向路径过滤通过校验。其他流量除 mark 42 外先查表 200。

将下例地址换成实际入口和业务地址。检查入口时带 mark，确认走物理网卡。检查业务地址时省略 mark，确认走 TUN。停用后用相同参数执行 `ip rule del` 回收规则。

```sh
ip -4 rule add pref 90 to 192.0.2.0/24 lookup main
ip -4 rule add pref 100 not fwmark 42 lookup 200
ip -6 rule add pref 100 not fwmark 42 lookup 200
ip -4 route get 192.0.2.3 mark 42
ip -6 route get 2001:db8:99::2
```

## 在线重载

修改 YAML 中的内联 PEM、凭据路径或相应文件。若同时更换私钥口令，先核对[口令来源与重启要求](cli.md#密钥口令)。所有文件就位后再重载。

各项[独立重载](serve-config.md#配置生效范围)，部分失败时已应用的更改仍然有效。下例沿用[本机管理接口](#unix-http-api)的 `sock`。即使返回 HTTP 200 也要检查 `failed` 和 `restart_required`，空列表会省略。

```sh
sudo curl --unix-socket "$sock" -X POST http://localhost/reload
```

| 响应字段 | 处理方式 |
| --- | --- |
| `applied`、`unchanged` | 分别列出已应用和未变化的项目。 |
| `failed` | 按错误修正后再次重载。配置文件读取或解析失败时，服务仍按上次有效配置读取凭据并按现行名单复核。 |
| `restart_required` | 安排重启。`pki.identity` 表示公钥或主地址变化，`pki.root_ca` 和 `pki.cluster_ca` 分别对应普通根和集群 CA。 |

也可用 `sudo systemctl reload waysplice`、`sudo rc-service waysplice reload` 或 `kill -HUP PID` 发送信号。信号命令返回后查看服务日志中的 `failed`、`restart` 和 `ready`。重载串行执行，开始处理后即使 HTTP 客户端超时也会继续。

同钥换证后，新握手和签名使用新凭据。已有会话仍按握手时的证书复核，超出新授权范围的会话关闭。新增分组在重新握手后生效。切换到不同授权时，[防火墙连接状态](serve-config.md#连接跟踪)无法沿用，长连接可能需要重建。要立即拒绝仍在有效期内的旧授权，需[吊销或在验证方禁用旧证书](#证书吊销)。

## 证书吊销

要在[本地拒绝名单](serve-config.md#吊销)中隔离 Alice 的授权，在验证节点的配置目录中提取授权链的第一张证书。

```sh
mkdir -p incidents
openssl x509 -in /path/to/alice/pki/grant.pem -out incidents/alice-grant.pem
```

```yaml
trust:
  deny_certificates:
    - incidents/alice-grant.pem
```

若 Alice 的节点私钥泄漏，将她的[公钥指纹](cli.md#两类指纹)加入 `trust.deny_peers`，一并拒绝使用该公钥的所有证书。

保存名单后触发[在线重载](#在线重载)，确认 `trust`（名单加载）和 `trust.policy`（本机与在用会话复核）的结果。

节点会定期复核，并在证据到期时重新检查。证据不足时相关路径停止使用，本机凭据因吊销源不可用而失去准入时会自动重试。[检查规则](pki.md#吊销检查) · [缓存](serve-config.md#吊销)
