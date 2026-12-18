# 运行节点

先将 `node.yml` 和节点的 `pki/` 目录放到同一部署目录。默认布局需要 `root.pem`、`node.pem`、`node.key` 和 `grant.pem` 四个文件。[签发与部署](pki.md#签发证书) · [最小配置](../examples/config/minimal.yml) · [配置参考](serve-config.md)

```sh
waysplice run --check -c node.yml
waysplice run -c node.yml
```

`--check` 检查配置和凭据结构。启动后，日志中的 `ready` 表示资源已经就绪，`authorized` 表示当时的本机数据面资格。即使凭据过期或仍在等待吊销证据，已启用的管理接口也可以用于检查和恢复。默认使用用户态网络，监听可用地址族的 UDP 4242。[命令参数](cli.md#run) · [配置入口与中继](#自动发现与中继)

## 查询正在运行的节点

Linux 上在 `node.yml` 写入 `management: true` 并启动服务，以服务用户运行以下命令。查询读取运行中节点的凭据、吊销策略和路径快照。

```sh
waysplice status
waysplice status --ip 10.13.0.8
waysplice status --ip fd13::2 --json
```

从启动日志的 `management socket` 行确认实际路径。套接字权限为 0600，父目录须由服务用户拥有且权限为 0700。服务端校验连接方的有效 UID。

| 部署方式 | 默认套接字 |
| --- | --- |
| Linux 安装包 | `/run/waysplice/waysplice.sock`，以 root 运行 `sudo waysplice status`。 |
| 源码构建 | 使用绝对路径 `$XDG_RUNTIME_DIR/waysplice.sock`。运行目录未设或非绝对路径时，使用系统临时目录下的 `waysplice-<有效 UID>/waysplice.sock`。 |
| 多实例 | 每个实例使用独立路径，启动和查询时指定相同的 [`--socket`](cli.md#status)。 |

### 读取状态

`status` 读取本机快照。使用 [`status --ip`](cli.md#status) 查看某个地址的归属和已有路径。以下字段名对应 `--json` 输出，大小写有区别。

| 要确认的事情 | 字段与含义 |
| --- | --- |
| 本机凭据是否有效 | `node.Ready` 对应 `Credentials ready`。`node.AuthorizedUntil` 受证书、吊销证据和本机策略共同限制。`evidence` 列出已查询的 CRL 和 OCSP 来源。 |
| 证书分组和过滤 | `node.Groups` 为本机分组。启用后 `node.Firewall` 包含双向规则数、跟踪流数和当前 IP 端口的丢包数。 |
| 主地址走哪条路径 | `destination.owner` 为已知成员。`destination.path_policy` 区分配置和生效模式。`destination.preferred_path` 为已建首选路径，其中 `Groups` 取自握手授权。 |
| 任播或下游地址 | `destination.observations` 列出本机已知声明。下游地址另看 `destination.route` 和 `destination.gateway`。自动选路时不同流可能选中不同的成员。 |
| 中继能否维护停机 | `relay.Draining` 表示是否停止接纳新中转电路。排空后等待 `relay.TransitCircuits` 降到零。 |

### Unix HTTP API

| 方法和路径 | 含义 |
| --- | --- |
| `GET /status` | 节点状态、路径计数、实际转发端口、凭据及吊销检查结果。加 `?ip=10.13.0.8` 查看目的地址诊断。诊断结果见 `destination`。 |
| `GET /paths` | 各条已建路径的传输、跃点、测量值和授权状态。 |
| `POST /reload` | 与 SIGHUP 共用重载流程。JSON 结果列出已应用、未变、失败和需要重启的字段。单项失败也会返回已完成的其他操作。重载时复核在用证书链。 |
| `PUT /relay/drain` | 请求体 `{"enabled":true}` 排空中继，已有电路可继续使用。发送 `{"enabled":false}` 恢复新电路准入。重启后恢复默认值。 |

成功返回 HTTP 200 和 JSON。`POST /reload` 的 `failed` 仍可能包含单项错误。无效的 `ip` 或排空请求返回 400，排空操作失败返回 409，其他管理操作不可用时返回 503。`ip` 使用原生 IPv4 或 IPv6，省略区域标识。排空请求体上限为 1024 字节。

以下命令使用安装包的套接字路径。最后一条会暂停接纳新中转电路。

```sh
sock=/run/waysplice/waysplice.sock
sudo curl --unix-socket "$sock" http://localhost/paths
sudo curl --unix-socket "$sock" -X POST http://localhost/reload
sudo curl --unix-socket "$sock" -X PUT --json '{"enabled":true}' http://localhost/relay/drain
```

## 安装 Linux 服务

按目标架构下载对应的 DEB、RPM、Arch Linux 或 APK 包，核对发布校验和后用系统包管理器安装。

软件包安装 `/usr/bin/waysplice` 和 `/etc/waysplice/node.yml`，默认配置使用 netstack、UDP 4242 和本机管理接口。安装后先将节点的配置和 `pki/` 目录交付到 `/etc/waysplice/`，保留相对路径，节点私钥设为仅 root 可读。如果替换默认 `node.yml`，在新配置中写入 `management: true` 以使用状态查询。服务以 root 运行。[凭据签发](pki.md#签发证书)

```sh
sudo waysplice run --check -c /etc/waysplice/node.yml
```

**systemd** 使用单个 `waysplice.service`。校验通过后启用服务。[服务单元](../packaging/waysplice.service)

```sh
sudo systemctl enable --now waysplice.service
sudo waysplice status
sudo systemctl reload waysplice.service
sudo journalctl -u waysplice.service
```

**Alpine** 使用 OpenRC 管理同名服务。[OpenRC 脚本](../packaging/waysplice.openrc)

```sh
sudo rc-service waysplice start
sudo rc-update add waysplice default
sudo waysplice status
sudo rc-service waysplice reload
```

升级时包管理器按各自的配置保护规则处理 `node.yml`。升级后重启服务，使用 systemd 时先执行 `sudo systemctl daemon-reload`。卸载前停止并取消开机启动，凭据和状态目录可用于恢复部署。

## 自动发现与中继

下文 YAML 均为配置片段。按节点角色合并到同一份 `node.yml`，相同的顶层键只写一次。任播和网关通告须在签发时取得相应授权。[角色参数](cli.md#角色参数组合)

在主动加入的一侧配置一个或多个可信入口。入口必须监听相应的传输协议，离线后节点会重试。

```yaml
static_peers:
  - udp://192.0.2.10:4242
  - tcp://[2001:db8::10]:443
```

入口在 TLS 身份认证与集群标记核对后即可接收本机授权，完成双方授权校验后才成为邻居。只填写可信的物理端点，尤其要核对 TCP 透传隧道的实际出口。[双节点示例](quickstart.md)

A 和 B 可以各自只连接 H。访问一个未知的成员主地址会触发有界的邻居查询，节点验证签名介绍并尝试建链。若 A、B 无法直连，在 H 的配置中设置 `relay: true`。需要更多跃点时，每个中间节点都需允许中继并拥有实际的认证邻接。隐藏端点的成员也可通过这种方式接收连接或提供中继。

如果 A 和 B 之间应当始终经中继，在两端的 `path_policy.peers` 里对彼此设为 `relay-only`，并保留各自到 H 的直连。同一个成员如果还是本机的静态入口，禁止直连也会切断经该邻居访问其他成员的路径。[路径策略配置](serve-config.md#路径策略)

广播和组播需在各节点启用，覆盖范围受本机发现视图和订阅限制。[广播与组播](addressing.md#广播与组播)

## 用户态端口映射

默认 `netstack` 模式可在普通用户权限下提供 TCP 和 UDP 转发。所有映射共用一个用户态栈。目标服务看到转发端的源地址。TCP 保留半关闭，UDP 按客户端地址和端口维护独立会话。

按[端口转发配置](serve-config.md#端口转发)设置监听和目标。启动后在 `waysplice status --json` 的 `forwards` 数组中查看实际绑定的 `listen`。双栈简写会产生两项，端口 0 会显示系统分配的端口。[双节点 HTTP 验证](quickstart.md)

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

客户端只需可达的入网入口，`anycast_ips` 和 `routes.accept` 均可留空。节点按已发现的有效通告为流选择实例。DNS 进程的健康需要用实际查询检查。实例离线后，应用需重新建立 TCP 连接才能使用其他实例。

## Linux 主机与站点网关

仅接入主机时设置 `interface.mode` 为 `tun`。进程需要可访问的 `/dev/net/tun` 和所在网络命名空间的 `CAP_NET_ADMIN`。默认接口名为 `waysplice0`，双栈地址取自本机授权，成员网段取自集群 CA。默认 MTU 为 1300，受节点收包上限约束。可用 `interface.mtu` 调整，双栈下限为 1280。网卡为进程所有，关闭时内核回收接口及其路由。

Linux TUN 默认让每个中继消耗一跳。用 `traceroute -n 10.13.0.6` 或 `traceroute -6 -n fd13::6` 查看中继的集群主地址。中继只需开启转发，即使 `interface.mode` 为 `none` 也能应答。站点网关转发到 LAN 时，内核另计一跳。中继耗时包含控制请求往返和签名校验。限流、超时或电路切换时可能出现 `*`。

向站点 LAN 转发时，先在 CA 和网关授权中许可下游前缀，再由站点网关通告这些网段。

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

配置默认出口时，在集群 CA、可选的站点 CA 和出口节点的授权中明确允许 `0.0.0.0/0` 或 `::/0`，由出口节点在 `routes.advertise` 中通告。仅接收路由的客户端使用普通成员授权。

Linux TUN 只要导入任一族的默认路由就需要独立路由表。以下双栈客户端使用表 200，外层套接字使用 mark 42。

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

`transport.interface` 可选，使用 Linux 的 `SO_BINDTOIFINDEX` 固定物理网卡，可与 `socket_mark` 一起使用。网卡停用、消失或索引变化时，`run` 关闭本轮节点，每秒按名称重试并重新加载部署。恢复后已有连接需要重新建立。嵌入式宿主可在 `service.Start` 或 `Service.Wait` 返回 `service.ErrInterfaceUnavailable` 时重启服务，使用 `errors.Is` 判断。

在客户端的网络命名空间配置策略规则。表号、优先级和 mark 需与已有规则协调。以下配置让未标记流量查表 200，外层连接继续走宿主管理的物理路由。若物理接口启用了严格 IPv4 反向路径过滤，也要让来自入口的包通过宿主反向路由校验，例如为物理网段保留主表规则。用实际入口 IP 检查选路。查询入口时带上外层 mark。另用不带 mark 的 `ip route get` 检查业务目的是否经 TUN。停用部署后用相同参数执行 `ip rule del` 回收宿主规则。

```sh
ip -4 rule add pref 90 to 192.0.2.0/24 lookup main
ip -4 rule add pref 100 not fwmark 42 lookup 200
ip -6 rule add pref 100 not fwmark 42 lookup 200
ip -4 route get 192.0.2.3 mark 42
ip -6 route get 2001:db8:99::2
```

## 在线重载

将需要更换的身份链或授权链放到当前配置指定的原路径。所有文件就位后再重载。[可重载字段与重启条件](serve-config.md#配置生效范围)

```sh
sudo systemctl reload waysplice
sudo waysplice status
```

前台进程可用 `kill -HUP PID`，本机管理接口可用 `POST /reload`。凭据整组验证成功才切换。失败时继续使用仍有效的旧凭据，修正文件后再次重载。[防火墙](serve-config.md#防火墙)、路径策略与本地禁用名单各自独立生效。

同一公钥和双栈主地址换证时，新握手和签名使用新凭据，现有会话仍按握手时的证书复核。收窄授权后，超出新范围的会话关闭，后续流量重新建链。增添分组要在新握手后才能使用。要让验证方立即拒绝仍在有效期内的旧授权，需[吊销或在验证方禁用旧证书](#证书吊销)。更换公钥、主地址、普通根或集群 CA 时重启节点。

```text
reload applied=["credentials"] failed=[] restart=[] ready=true
```

日志中的 `ready` 报告复核后的本机资格。HTTP 报告用 `applied`、`unchanged`、`failed` 和 `restart_required` 分别列出已应用、未变、失败和待重启项，空列表省略。`pki.identity` 表示公钥或主地址变化，`pki.cluster_ca` 表示授权链中的集群 CA 变化。两者都是重启原因。即使配置解析失败，服务仍会从原路径读取凭据并复核信任策略。

## 证书吊销

要在本机隔离一张已签发的节点证书或集群授权，将该证书的单张 PEM 文件加入配置。以下命令在验证节点的配置目录中执行，从 Alice 的授权链提取第一张证书。

```sh
mkdir -p incidents
openssl x509 -in /path/to/alice/pki/grant.pem -out incidents/alice-grant.pem
```

```yaml
trust:
  deny_certificates:
    - incidents/alice-grant.pem
```

若 Alice 的节点私钥泄漏，在她的节点证书上运行 `waysplice pki inspect --fingerprint spki --in /path/to/alice/pki/node.pem`，将所得公钥指纹加入 `trust.deny_peers`，即可一并拒绝使用该公钥的所有证书。

保存名单后触发在线重载。每次重载都按当前生效的名单复核本机和在用会话，结果记在 `trust.policy`。复核中断后可直接再次重载。本机被吊销时显示 `ready=false`。

节点会定期复核，并在证据到期时重新检查。证据不足时相关路径停止使用，本机凭据因吊销源不可用而失去准入时会自动重试。[检查规则](pki.md#吊销检查) · [缓存](serve-config.md#吊销)
