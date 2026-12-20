# 运行节点

本页适用于 `waysplice run`。图形界面见[网络客户端](client.md)，在 Go 程序内运行见[接入指南](integration.md)。

| 部署方式 | 启动前检查 |
| --- | --- |
| 独立 YAML | 按[最小配置](../examples/config/minimal.yml)准备 `node.yml` 和[节点凭据](pki.md#签发证书)，默认从配置所在目录的 `pki/` 读取凭据。 |
| 完整配置包 | [从客户端导出](client.md#导出配置)后可直接运行。包内含节点私钥，迁移时先停用原实例。 |

两种输入的[默认模式、监听端口和 Linux 策略路由](serve-config.md#客户端配置包)不同。确认接口权限和路由后，用同一文件[离线校验并启动](cli.md#run)。

启动日志中的 `ready` 表示资源就绪，`authorized=true` 表示本机通过授权检查。实际连通性还取决于邻居路径和防火墙。若凭据过期或仍在等待吊销证据，可通过[本机管理接口](#查询正在运行的节点)排查。

下文 YAML 均为配置片段。按节点角色合并到 `node.yml`，相同的顶层键只写一次。任播和网关通告须在签发时取得[相应授权](cli.md#角色参数组合)。

## 安装 Linux 服务

按目标架构选择 DEB、RPM、Arch Linux 或 Alpine Linux 的 APK 包，核对 `SHA256SUMS` 后用系统包管理器安装。[从源码打包](develop/testing.md#cli-构建与打包)

软件包安装 `/usr/bin/waysplice` 和 `/etc/waysplice/node.yml`，默认配置使用 netstack、UDP 4242 和本机管理接口。安装后先将节点的配置和 `pki/` 目录交付到 `/etc/waysplice/`，保留相对路径，节点私钥设为仅 root 可读。如果替换默认 `node.yml`，在新配置中写入 `management: true` 以使用状态查询。服务以 root 运行。[凭据签发](pki.md#签发证书)

```sh
sudo waysplice run --check -c /etc/waysplice/node.yml
```

节点私钥加密时，手动检查可在终端输入口令。后台运行时，在服务启动命令中追加 [`--password-file FILE`](cli.md#密钥口令)，并将口令文件设为仅 root 可读。启动前用同一口令文件执行上述检查。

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

## Windows 原生 TUN

按[构建说明](develop/testing.md#网络客户端)生成对应架构的 `windows-amd64.zip` 或 `windows-arm64.zip`，将 `waysplice.exe` 和官方 [Wintun](https://www.wintun.net/) 的 `wintun.dll` 放在同一个由管理员维护的目录。在 `node.yml` 设置 `interface: {mode: tun}`，从管理员终端启动。

```powershell
.\waysplice.exe run --check -c node.yml
.\waysplice.exe run -c node.yml
```

服务按地址族选择物理默认接口。运行中所选接口或总跃点数变化时，`run` 在清理成功后自动重新选取接口并启动节点。导入默认路由时，若同族物理默认路由的总跃点数不超过 1，需先解决路由冲突再启动。按网络设置 DNS 请用[网络客户端](client.md#vpn-dns)。

## 查询正在运行的节点

在 Linux 上[启用管理接口](cli.md#run)后，以服务用户运行以下命令。查询只读取本机快照。

```sh
waysplice status
waysplice status --ip 10.13.0.8
waysplice status --ip fd13::2 --json
```

从启动日志的 `management socket` 行确认实际路径。套接字权限为 0600，父目录须由服务用户拥有且权限为 0700。只有同一有效 UID 的进程可访问。

| 部署方式 | 默认套接字 |
| --- | --- |
| Linux 安装包 | `/run/waysplice/waysplice.sock`，以 root 运行 `sudo waysplice status`。 |
| 源码构建 | 使用绝对路径 `$XDG_RUNTIME_DIR/waysplice.sock`。运行目录未设或非绝对路径时，使用系统临时目录下的 `waysplice-<有效 UID>/waysplice.sock`。 |
| 多实例 | 每个实例使用独立路径，启动和查询时指定相同的 [`--socket`](cli.md#status)。 |

### 读取状态

下表字段对应 `status --json` 输出，区分大小写。加 [`--ip`](cli.md#status) 时才会返回 `destination`。

| 要确认的事情 | 字段与含义 |
| --- | --- |
| 成员与运行实例 | `node.Peer` 标识公钥，`node.Instance` 标识本次运行。[身份标识](pki.md#身份标识) |
| 本机凭据是否有效 | `node.Ready` 对应 `Credentials ready`。`node.AuthorizedUntil` 受证书、吊销证据和本机策略共同限制。 |
| 拒绝名单与吊销 | `denied_peers`、`denied_certificates` 为已加载的公钥和证书拒绝项数，`evidence` 列出已查询的 CRL 和 OCSP 来源。 |
| 路径与邻居 | `direct_paths`、`relay_paths` 分别统计直连和中继路径。`direct_neighbors` 按直连成员去重。 |
| 证书分组和过滤 | `node.Groups` 为本机分组。启用后 `node.Firewall` 包含双向规则数、跟踪流数和当前 IP 端口的丢包数。 |
| 流量与默认出口 | `traffic` 为当前 IP 端口计数。`exits` 按默认路由列出通告该前缀的可选网关数 `Advertised` 和其中已有路径的网关数 `Established`。 |
| 地址归属 | `destination.kind` 区分地址类型。主地址查 `owner`，任播地址查 `observations` 中的实例，下游地址查 `route` 和 `gateway`。自动选路时不同流可能选中不同成员。 |
| 成员或网关的路径 | `destination.preferred_path` 是该成员的已建首选路径，`Addresses` 和 `Groups` 来自对端握手授权。`destination.path_policy.configured` 表示配置策略，已知对端另有 `effective`。出现 `blocked` 时检查[双栈规则](serve-config.md#路径策略)和拓扑限制。 |
| 中继能否维护停机 | `relay.Draining` 表示是否停止接纳新中转电路。`relay.TransitCircuits` 是仍在使用的中转电路数。 |

### Unix HTTP API

| 方法和路径 | 含义 |
| --- | --- |
| `GET /status` | [节点状态](#读取状态)和实际转发端口。加 `?ip=10.13.0.8` 获取 `destination` 诊断结果。 |
| `GET /paths` | 已建路径数组。`Active` 标记每个成员的首选路径，`RTT`、`Jitter` 单位为纳秒。中继路径的 `Circuit` 依次列出本机、中继和对端的成员 ID。 |
| `POST /reload` | 等待本次[在线重载](#在线重载)结束，返回各项结果和吊销状态。 |
| `PUT /relay/drain` | `{"enabled":true}` 暂停接纳新中转电路，已有电路继续使用。传 `{"enabled":false}` 恢复，重启也会复位。返回更新后的中继状态。 |

成功返回 HTTP 200 和 JSON。[状态与重载字段](../service/localapi/api.go) · [路径字段](../status.go) · [中继字段](../circuit.go)

无效的 `ip` 或排空请求返回 400，排空操作失败返回 409，其他管理操作不可用时返回 503。`ip` 使用原生 IPv4 或 IPv6，省略区域标识。排空请求体上限为 1024 字节。

以下示例使用安装包的套接字。暂停接纳后等待 `relay.TransitCircuits` 降到零。

```sh
sock=/run/waysplice/waysplice.sock
sudo curl --unix-socket "$sock" http://localhost/paths
sudo curl --unix-socket "$sock" -X PUT -H 'Content-Type: application/json' \
  --data '{"enabled":true}' http://localhost/relay/drain
sudo waysplice status --json
```

维护结束后恢复接纳。

```sh
sudo curl --unix-socket "$sock" -X PUT -H 'Content-Type: application/json' \
  --data '{"enabled":false}' http://localhost/relay/drain
```

## Linux 物理网卡绑定

独立 YAML 可用 [`transport.interface`](serve-config.md#外层传输与探活) 指定外层网卡。网卡停用、消失或索引变化时，`run` 关闭节点，每秒按名称重试并重新加载部署。若设备清理失败，进程会报错退出，需检查残留路由和策略规则。

## 自动发现与中继

在主动加入的一侧配置一个或多个可信入口。入口必须监听相应的传输协议，离线后节点会重试。

```yaml
static_peers:
  - udp://192.0.2.10:4242
  - tcp://[2001:db8::10]:443
```

入口在 TLS 身份认证与集群标记核对后即可接收本机授权，完成双方授权校验后才成为邻居。只填写可信的物理端点，尤其要核对 TCP 透传隧道的实际出口。[双节点示例](quickstart.md)

A 和 B 可以各自只连接入口 H。A 访问 B 的主地址时，可经 H 发现 B，再尝试直连。两端经 UDP 连接 H 时，H 可分别报告它看到的源地址和端口，供双方通过签名介绍交换并打洞。

若 NAT 按目的地址分配不同映射，H 看到的端点可能无法用于 A、B 直连。要允许回退，在 H 上设置 `relay: true`。多跳路径上的每个中继都需允许中转并与相邻节点建立认证连接。

如果 A 和 B 之间应当始终经中继，在两端的 `path_policy.peers` 里对彼此设为 `relay-only`，并保留各自到 H 的直连。同一个成员如果还是本机的静态入口，禁止直连也会切断经该邻居访问其他成员的路径。[路径策略配置](serve-config.md#路径策略)

### 排查 NAT 直连

在 H 上用 [`status --ip 成员主地址 --json`](#查询正在运行的节点) 分别检查 A 和 B。对照 `destination.observations` 中同一 `Peer`、同一 `Instance` 的两类记录。

- 在 `Source=session`、`Decision=accepted`、`Transport=udp` 的记录中，`Endpoint` 是 H 看到的 UDP 源地址和端口。
- `Source=introduction`、`Decision=discovered` 的 `Advertised` 是成员签名通告的候选。新建连接时通告可能稍晚到达。持续缺少公网映射时，检查 UDP 监听和[端点通告设置](serve-config.md#外层传输与探活)。

在 A 上向 B 发起业务请求，再查 B 的 `destination.preferred_path`。`Transport` 为 `udp` 或 `tcp` 表示直连，为 `relay` 时按 `Circuit` 查看经过的中继。

## 用户态端口映射

`netstack` 模式可在普通用户权限下提供 TCP 和 UDP 转发。所有映射共用一个用户态栈。目标服务看到转发端的源地址。TCP 保留半关闭，UDP 按客户端地址和端口维护独立会话。

按[端口转发配置](serve-config.md#端口转发)设置监听和目标。查看启动日志中的 `forward` 行。启用管理接口后也可在 `waysplice status --json` 的 `forwards` 数组中查看实际绑定的 `listen`。双栈简写会产生两项，端口 0 会显示系统分配的端口。[双节点 HTTP 验证](quickstart.md)

### 通过任播地址提供 DNS

在集群网段 `10.13.0.0/24` 中预留任播池 `10.13.0.192/27`。由站点签发时先委派相应范围。两台 DNS 节点使用不同的主地址，分别取得 VIP `10.13.0.200` 的授权。

每台宿主机在 `127.0.0.1:5353` 提供 UDP 和 TCP DNS 服务。两台节点都用 `anycast_ips` 启用 VIP，并将其 53 端口转发给本机服务。

```yaml
anycast_ips:
  - 10.13.0.200
forwards:
  - direction: mesh_to_host
    protocol: udp
    listen: "10.13.0.200:53"
    target: "127.0.0.1:5353"
  - direction: mesh_to_host
    protocol: tcp
    listen: "10.13.0.200:53"
    target: "127.0.0.1:5353"
```

部署后，已入网的 TUN 客户端可以用 `dig @10.13.0.200 example.org` 查询。netstack 客户端可将本机回环端口 1053 转发到该 VIP。

```yaml
forwards:
  - direction: host_to_mesh
    protocol: udp
    listen: "127.0.0.1:1053"
    target: "10.13.0.200:53"
  - direction: host_to_mesh
    protocol: tcp
    listen: "127.0.0.1:1053"
    target: "10.13.0.200:53"
```

```sh
dig @127.0.0.1 -p 1053 example.org
dig +tcp @127.0.0.1 -p 1053 example.org
```

客户端的 `anycast_ips` 和 `routes.accept` 均可留空。节点按[有效通告](addressing.md#任播服务)选择实例。用实际查询确认 DNS 服务可用，实例离线后需重新建立 TCP 连接。

## Linux 主机与站点网关

设置 `interface.mode: tun`。进程需要访问 `/dev/net/tun`，并持有所处网络命名空间的 `CAP_NET_ADMIN`。TUN 的双栈地址取自本机授权，成员网段取自集群 CA。进程退出时内核回收接口及其路由。[接口名、MTU 和路由表](serve-config.md#ip-接口与路由)

原生 TUN 和宿主 VPN 接口默认让每个中继消耗一跳。用 `traceroute -n 10.13.0.6` 或 `traceroute -6 -n fd13::6` 查看中继的集群主地址。中继节点设置 `relay: true` 后，即使 `interface.mode` 为 `none` 也能应答。站点网关转发到 LAN 时，内核另计一跳。中继耗时包含控制请求往返和签名校验。限流、超时或电路切换时可能出现 `*`。

### 转发到站点 LAN

先在 CA 和网关授权中许可下游前缀，再由站点网关通告这些网段。

```yaml
interface:
  mode: tun
routes:
  advertise:
    - 172.30.0.0/24
    - "2001:db8:42::/64"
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

网关须开启 Linux IP 转发，放行对应流量。LAN 主机需有经网关返回成员网段的路由，或在网关配置 SNAT。

### 配置默认路由

在集群 CA、可选的站点 CA 和出口节点的授权中明确允许 `0.0.0.0/0` 或 `::/0`，由出口节点在 `routes.advertise` 中通告。仅接收路由的客户端使用普通成员授权。

Linux 上，图形客户端和 CLI 运行 VPN 配置包时会自动设置[策略路由](serve-config.md#客户端配置包)。以下步骤适用于**独立 YAML**。导入任一地址族的默认路由都需要独立路由表和策略规则。示例使用表 200，外层套接字使用 mark 42。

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

示例中的[物理网卡绑定](#linux-物理网卡绑定)可选。使用时将 `eth0` 换成实际网卡名。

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

修改独立 YAML、替换原路径的凭据，或在原路径替换整个[配置包](serve-config.md#客户端配置包)。若同时更换私钥口令，先核对[口令来源与重启要求](cli.md#密钥口令)。所有文件就位后再重载。

凭据、防火墙、路径策略和本地拒绝名单[分别生效](serve-config.md#配置生效范围)。某项失败时，其他已应用的更改仍然有效。通过本机管理接口提交时，即使 HTTP 状态为 200，也要检查 `failed` 和 `restart_required`。空列表会省略。

```sh
sudo curl --unix-socket /run/waysplice/waysplice.sock -X POST http://localhost/reload
```

| 响应字段 | 处理方式 |
| --- | --- |
| `applied`、`unchanged` | 分别列出已应用和未变化的项目。 |
| `failed` | 按错误修正后再次重载。独立 YAML 解析失败时，服务仍从原路径读取凭据并按现行名单复核。配置包无法读取或 YAML 无法解码时，服务保留当前部署。 |
| `restart_required` | 安排重启。`pki.identity` 表示公钥或主地址变化，`pki.root_ca` 和 `pki.cluster_ca` 分别对应普通根和集群 CA。 |

也可用 `sudo systemctl reload waysplice`、`sudo rc-service waysplice reload` 或 `kill -HUP PID` 发送信号。信号命令返回后查看服务日志中的 `failed`、`restart` 和 `ready`。重载串行执行，开始处理后即使 HTTP 客户端超时也会继续。

同钥换证并保留双栈主地址和信任锚时，新握手和签名使用新凭据。已有会话仍按握手时的证书复核，超出新授权范围的会话关闭。新增分组在重新握手后生效。要立即拒绝仍在有效期内的旧授权，需[吊销或在验证方禁用旧证书](#证书吊销)。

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

保存名单后触发[在线重载](#在线重载)，确认 `trust`（名单加载）和 `trust.policy`（本机与在用会话复核）的结果。配置包读取失败会跳过本次复核，修正后重新加载。

节点会定期复核，并在证据到期时重新检查。证据不足时相关路径停止使用，本机凭据因吊销源不可用而失去准入时会自动重试。[检查规则](pki.md#吊销检查) · [缓存](serve-config.md#吊销)
