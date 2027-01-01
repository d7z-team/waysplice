# 将节点嵌入 Go 应用

| 宿主已有的输入 | 接入方式 |
| --- | --- |
| 节点 YAML 文件 | [`service.Start`](#通过-service-运行节点) 管理部署、接口和转发。 |
| 单文件 YAML 或分开的设置与 PEM | 通过 `service.Options.Profile` 提供[内存快照](#内存部署)。 |
| 自行管理的凭据、套接字与拓扑 | `waysplice.New` 创建节点，通过 API 更新本机视图和信任策略。[节点 API](#从节点-api-接入) |

## 通过 service 运行节点

先用 `service.Check(ctx, path, opts)` 离线预检凭据结构、配置和授权范围。`service.Start` 加载[节点 YAML](serve-config.md#节点配置)，绑定监听后在后台连接静态入口。实际准入看 `status.Node.Ready`，取消父 context 可停止服务。[完整示例](../examples/service/main.go)

```go
svc, err := service.Start(ctx, path, service.Options{Diagnostics: os.Stderr})
if err != nil {
    return err
}
status, err := svc.Status(ctx)
if err != nil {
    return errors.Join(err, svc.Close())
}
log.Printf("peer=%s ready=%t", status.Node.Peer, status.Node.Ready)
return svc.Wait()
```

- `status.Listeners` 和 `status.Forwards` 给出实际绑定端口。`svc.Paths(ctx)`、`svc.Routes(ctx)` 和 `svc.Lookup(ctx, ip)` 分别读取[已建路径、路由和目标地址](serve.md#核对路由与路径)的本机快照。
- `Close` 主动停止服务，`Wait` 等待退出。两者在清理完成后返回相同结果。需要异步等待时监听 `svc.Done()`。
- 退出错误可能包含多个原因。先用 `errors.Is(err, service.ErrDeviceCleanup)` 检查清理失败。仅遇到 `service.ErrInterfaceUnavailable` 时，待物理网络可用后重新启动服务。
- `Reload(ctx)` 的 `ctx` 只限制排队时间。重载开始后调用方等待完成，即使没有返回错误也要检查 `Failed` 和 `Restart`。[生效范围](serve-config.md#配置生效范围) · [重载结果](serve.md#在线重载)

Linux 和 macOS 上，嵌入式服务默认关闭[本机管理接口](serve.md#unix-http-api)。跨进程查询时，将 `service.Options.SocketPath` 和同一用户的 [`localapi.Client.SocketPath`](../service/localapi/client.go) 设为[同一绝对路径](serve.md#查询正在运行的节点)。`Options.DefaultManagement` 仅在文件部署省略 `management` 时生效。

`client.Traceroute(ctx, ip, yield)` 以远端成员主地址为目标，服务按需建链。回调先收到 `Path`，再逐个收到 [`Hop`](serve.md#跟踪物理路径与集群中继)。取消 context 或让回调返回错误可停止跟踪。服务端的流内错误由 `Traceroute` 返回。

### 内存部署

用 `service.ReadProfile` 读取[单文件 YAML](serve-config.md#单文件配置)。它将网络设置与内联 PEM 分开，凭据和授权由 `Check` 或 `Start` 验证。下面的 `in` 是完整配置的 `io.Reader`，`readPassword` 由宿主提供，明文私钥可省略该回调。

```go
profile, err := service.ReadProfile(in)
if err != nil {
    return err
}
opts := service.Options{
    Profile:     func() *service.Profile { return profile },
    KeyPassword: readPassword,
}
return service.Check(ctx, "", opts)
```

用同一组选项调用 `service.Start(ctx, "", opts)`。设置 `Options.Profile` 后忽略文件路径。预检、启动和重载各读取一次不可变快照。若快照读取或配置解析失败，本次重载直接结束。

直接构造 [`Profile`](../service/profile.go) 时，`Config` 仅放[网络设置](serve-config.md#单文件配置)，PEM 分别放入 `Root`、`Node`、`Grant` 和 `Key`。仅换证时 `Config` 为空，补齐原设置、私钥和缺省的根证书后用 `profile.MissingFile()` 检查缺项。

### 预览和导出部署

`info, err := service.InspectProfile(ctx, profile)` 离线检查证书链、部署设置和明文私钥。部署到本机前用 `service.Check` 核对物理监听和端口映射是否冲突。加密私钥需同时提供 `Options.KeyPassword` 才能核对密钥。[完整示例](../examples/vpn/main.go) · [签发前预检集群模板与成员部署](pki.md#签发端预检与交付)

- `Profile` 可覆盖入口、接收路由、路径策略和防火墙。`Firewall == nil` 继承部署，`&firewall.Config{}` 恢复节点默认策略。
- [`Profile.Overrides`](../service/overrides.go) 按组替换，`nil` 继承。`UpstreamPeer` 指向零值时清空继承的上游。`DenyList` 与部署名单合并，证书逐张提供 PEM。
- `info.Settings(overrides)` 保留自动值，共享切片和指针只读。实际 MTU 和启用的 VIP 见 `info.MTU` 和 `info.AnycastIPs`。
- `Mode` 留空且 `Forwards == nil` 时沿用 YAML。`service.ModeVPN` 要求映射列表为空，`service.ModeForward` 替换[端口映射](../service/forward.go)。用 `info.ValidateForwards(rules)` 预检。
- `service.ForwardMeshToHost` 规则可将 `ForwardRule.ProxyProtocol` 设为 `portmap.ProxyV1`（TCP）或 `portmap.ProxyV2`（TCP、UDP），向后端传递[原始客户端地址](serve.md#用户态端口映射)。

| 导出方法 | 内容 |
| --- | --- |
| `profile.ExportYAML()` | 生效设置、证书和原始私钥。 |
| `profile.ExportSigned()` | 公开凭据和可选的部署设置。 |
| `profile.ExportTemplate(nil)` | 仅设置，包含合并后的拒绝名单。传入 `*service.DenyList` 时，非 nil 切片替换对应名单，空切片清空该名单。 |
| `service.ExportConfig(path, includeKey)` | 展开可信配置中的凭据和拒绝名单路径，省略共享端口后端。 |

导出带凭据的部署时会读取证书链，固定上游须使用集群地址范围外的物理入口。设置与 PEM 合计、格式化后的 YAML 各限 2 MiB。超限用 `errors.Is(err, service.ErrProfileTooLarge)` 判断。

### 接入宿主 VPN 接口

用 [`service.Options.OpenInterface`](../service/service.go) 接管 `vpn` 设备，或为文件配置的 `external` 模式提供设备。按 `InterfaceConfig` 设置双栈主地址、VIP、路由和 MTU。每次读写传递一个完整 IP 包。设备须支持并发写和关闭，`Close` 须唤醒阻塞的读写。创建失败由宿主清理，成功后由服务关闭。

使用原生 TUN 时，可在 `ConfigureLink` 里追加 DNS 等设置。服务在释放设备前调用返回的清理函数，即使回调同时返回错误。

用 `SocketControl` 让外层连接、物理路径跟踪和吊销查询（含 DNS）走物理网络，例如 Android 的 `VpnService.protect`。它与 Linux 网卡绑定及套接字 mark 互斥，在 macOS 和 Windows 上会接管[物理出口选择和变化检测](serve.md#物理出口与断线恢复)。自定义 `DialTCP` 和 WebSocket 域名解析 `LookupIP` 时使用传入的拨号器保留这些策略。

使用 `SocketControl` 时，由宿主通过 `service.Options.UplinkIPv6` 提供物理公网 IPv6。服务在通配监听启动时和运行期间定期采样，可用 `UplinkChanges` 通知服务提前刷新。地址失效时返回 `netip.Addr{}`。

## 从节点 API 接入

`Options.Auth` 指定普通根、固定集群 CA、节点证书和同钥授权链。`Options.Topology` 指定本机及获准成员，`Network` 默认取自集群 CA，显式填写时须一致。[加载证书](#热加载与宿主授权) · [创建节点](../examples/demo/nodes.go)

### 节点生命周期

1. `waysplice.New(ctx, opts)` 成功后节点接管传入的套接字和监听器，失败时由宿主关闭。创建成功即安排 `defer node.Close()`。
2. 要接收首包，在 `Start` 前配置[入站规则](#按分组放行)并调用 `OpenIPPort`。启动后才能建链、向邻居查询和写包。[运行状态](#运行状态)分别报告启动、本机授权和路径。
3. 取消父 context 会关闭已启动的节点。在收发和认证回调外调用 `Close` 等待后台任务退出。

[双节点示例](../examples/quickstart/main.go)可加 `-hybrid` 要求双方使用 `X25519MLKEM768`。

## 选择本机安全策略

| 需要限制的范围 | 接口与生效方式 |
| --- | --- |
| 证书或公钥 | 通过 `Auth.CheckChain` 检查链，策略变动后调用 `Revalidate`。[撤权示例](#热加载与宿主授权) |
| 邻接、中继、VIP 与下游前缀 | `ApplyTopology` 替换完整视图。删除成员条目收回其静态权限，有效集群授权仍可允许该成员使用主地址。 |
| 成员路径 | 按主地址和公钥限制[直连与中继](#选择直连或中继)。收紧策略会关闭不再获准的路径。 |
| 业务包 | [`Options.Firewall`](#按分组放行) 过滤本机与下游流量。`Options.InboundPolicy` 可按认证成员、源和目的地址逐包收紧入站授权。 |
| 物理地址披露 | `Transport.HideEndpoints` 让签名介绍省略端点。`AllowAdvertiseEndpoint` 可按来源筛选，直连邻居仍能看到实际地址。 |
| 主动联系的地址 | `Transport.AllowOutboundEndpoint` 过滤拨号、备线探测和打洞。显式直拨被拒返回 `ErrPathPolicy`，已有会话受成员路径策略约束。 |

`New` 和 `ApplyTopology` 保存私有拓扑。宿主为多个节点准备不同视图时，分别创建 `Members` 切片并用 `member.Clone()` 复制成员。拓扑更新、换证和复核串行执行，应在证书回调外发起。复核期间新会话登记和新握手授权写入可能返回可重试的 `ErrPolicyUpdating`。

### 按分组放行

签发时在 `pki.GrantProfile` 中填写 [`Scope.Groups`](pki.md#证书分组)。接收端导入 `gopkg.d7z.net/waysplice/firewall`，在创建节点前配置 `waysplice.Options`。下例只允许 `Clients` 访问本机 UDP 8053，回包自动放行。[可运行示例](../examples/netstack/main.go)

```go
cfg := firewall.Config{
    Inbound: []firewall.Rule{
        {Proto: "udp", Port: "8053", Groups: []string{"Clients"}},
    },
}
opts.Firewall = cfg
```

零值 `firewall.Config{}` 允许本机出站，拒绝新入站和下游转发。设置 `Outbound: []firewall.Rule{}` 拒绝新出站。`Forward` 规则用 `Direction: firewall.ForwardIn` 或 `firewall.ForwardOut` 指定方向。[规则语义](serve-config.md#防火墙) · [网关示例](../examples/gateway/main.go)

运行中用 `node.ApplyFirewall(cfg)` 原子替换三个方向，失败时保留原策略。所有入站包（含回包）还须通过 `Options.InboundPolicy`。用 `ControlStatus().Groups` 和 `PathStatus.Groups` 核对本机与对端分组。

### 筛选通告端点

`Transport.AdvertiseEndpoints` 和拓扑中的本机端点经筛选、去重后合计最多 16 项。其余名额可补充[自动发现的端点](serve-config.md#外层传输与探活)。用 `node.AdvertisedEndpoints()` 查看最近有效的签名通告。

若网关只需公开固定入口，可让签名介绍仅包含 `AdvertiseEndpoints` 中的地址。

```go
opts.Transport.AdvertiseEndpoints = []waysplice.Endpoint{publicEndpoint}
opts.Transport.AllowAdvertiseEndpoint = func(c waysplice.EndpointCandidate) bool {
    return c.Source == waysplice.EndpointFromConfig
}
```

接受指定邻居报告的 NAT 映射时，再允许 `c.Source == waysplice.EndpointFromObservation && c.Observer == trustedPeer`。签名介绍可以转发，所有收到它的成员都能读取其中的端点。两个端点过滤回调都须支持并发并及时返回。[示例](../examples/discovery/main.go)

## 热加载与宿主授权

按[部署链顺序](pki.md#签发证书)填写 `LocalCertificates`。

- `Node` 用 `tls.LoadX509KeyPair` 加载。加密 PKCS#8 用 `pki.ParseKeyPEM` 解锁，将签名器赋给 `Node.PrivateKey`，身份链 DER 填入 `Node.Certificate`。
- `Grant` 填入 `pki.ParseCertificatesPEM` 读出的授权链各证书的 `Raw`，包含末尾的固定集群 CA。

换证时用 `node.ReloadCertificates(ctx, set)` 提交整组材料。验证失败保留旧凭据。已有会话按握手时的证书复核，授权收窄后关闭超出范围的会话。用 `node.Paths()` 核对实际握手的身份与授权序列号。

`New` 离线校验证书，`Start` 后按两条链的声明取得[吊销证据](pki.md#吊销检查)。`Auth.RevocationCacheDir` 留空使用内存，指定私有目录可跨重启复用。自定义 `Transport.DialTCP` 应支持域名和 IP，并让 DNS 走同一物理路径。

`Auth.CheckChain` 在证书路径验证通过后执行，`Purpose` 区分 `NodeIdentity` 和 `ClusterGrant`。返回错误拒绝该路径，非零时间可缩短有效期。回调应支持并发和取消。撤回单张证书可匹配 DER 指纹，撤回同钥凭据则按 `check.Member` 拒绝。宿主负责持久化和分发策略。

```go
var denied sync.Map // waysplice.PeerID keys
opts.Auth.CheckChain = func(ctx context.Context, check waysplice.ChainCheck) (time.Time, error) {
    if _, found := denied.Load(check.Member); found {
        return time.Time{}, errors.New("member key withdrawn")
    }
    return time.Time{}, ctx.Err()
}
```

创建节点前设置回调。运行中用 `denied.Store(peerID, struct{}{})` 加入拒绝名单后，调用 `node.Revalidate(ctx)` 复核本机凭据、会话和已缓存的介绍。

## 跨机器连接

`Transport.UDP4`、`UDP6` 用于 QUIC 监听、拨号和打洞，`TCP4`、`TCP6` 接收入站 TCP。出站 TCP 和 WebSocket 默认使用 `net.Dialer`。自定义 `DialTCP` 返回的连接须支持设置和清除读写截止时间。

`Transport.ALPN` 按[配置规则](serve-config.md#外层传输与探活)接收有序的 `[]string`。[共享端口](portshare.md#接入与关闭)时用 `meshwire.ResolveALPN` 取得接收列表。`CurvePreferences` 留空采用 Go 默认组。中继各跳与端到端分别协商，用 `PathStatus.ALPN` 和 `TLSGroup` 核对结果。

| 已知信息 | 连接方式 |
| --- | --- |
| 入口的物理地址和端口 | 用 `ConnectEndpoint(ctx, ep)` 连接，`ep.Network` 填 `udp` 或 `tcp`。成功后返回该端点通过认证的成员 ID。 |
| 可信 WebSocket 入口 | 将完整 URL 加入 `Auth.TrustedWebSockets`，用同一字符串调用 `ConnectWebSocket(ctx, rawURL)`。可通过 `Transport.LookupIP` 指定物理网络的 DNS。服务端将 `node.ServeWebSocket` 挂到[指定路径](portshare.md#websocket-入口)。 |
| 入口指纹和物理地址 | `ConnectPeerEndpoint(ctx, id, ep)` 在 TLS 握手中固定预期身份。外层可经 TCP 字节透传。目标仍须获准接收本机授权。 |
| 对端的一个虚拟主地址 | `ConnectPeer(ctx, primary)` 先查本机归属，未知时经已有认证邻居查询签名介绍，再与精确匹配该主地址的成员建链。 |
| 对端的公钥指纹 | 用 `ConnectPeerID(ctx, id)` 等待与该身份的获准路径。要持续维护该邻居，在拓扑中为两端配置双向 `Links`。 |

发起端核对 TLS 身份和集群标记后，才向拓扑成员、有效签名介绍中的成员、`Auth.TrustedEntrypoints` 指定的成员或[固定上游](#选择直连或中继)披露授权。也可用 `Auth.TrustedEndpoints` 和 `Auth.TrustedWebSockets` 按入口授权。

拨号和通告使用成员网段及 VIP 池外的具体单播地址与非零端口。`ConnectPeer` 和 `ConnectPeerID` 等到本机有获准路径即可返回，任一端均可发起连接。对端可能仍在登记会话，此时经它查询其他成员可能返回 `ErrPeerUnavailable`。[发现示例](../examples/discovery/main.go)展示如何在期限内重试查询。

向成员主地址发包会触发建链。空闲时也要保持连接，可在 `Options.KeepalivePeers` 填写远端主地址。[中继示例](../examples/relay/main.go)

维护物理入口时，向 `EndpointDialNeeded(peer, ep)` 或 `WebSocketDialNeeded(peer, rawURL)` 传入该端点上次认证的 ID，判断何时重拨。服务模式的 [`static_peers`](serve-config.md#凭据与服务) 自动重拨。

### 物理出口变化

Linux 上使用 `service` 的默认套接字时，服务会[监测出口](serve.md#物理出口与断线恢复)。直接使用 `Node` 时，由宿主通知节点。

- IPv6 通配监听取得公网地址后调用 `node.UpdateUplinkIPv6(ip)`，撤回时传 `netip.Addr{}`。来源 `EndpointFromUplink` 受[通告过滤](#筛选通告端点)和隐藏设置约束。
- 出口恢复、换址或 MTU 改变后调用 `node.RecheckUDPPaths(ipv6)` 刷新 UDP 观测，对端支持时一并检查 QUIC 流。IPv6 传 `true`，IPv4 传 `false`。

### 按地址发现成员和下游网关

| 目的 | 接口与结果 |
| --- | --- |
| 查本机已知的主地址归属 | `LookupPeer(primary)` 返回成员 ID。 |
| 查主地址、自动模式的 VIP 或下游网关 | `ResolveIP(ctx, dst)` 命中有效签名介绍即返回，否则查询已有邻居。即使只命中默认路由，也会直接返回。 |
| 寻找新网关或 VIP 实例 | `RefreshIP(ctx, dst)` 主动查询下游地址或自动模式的 VIP。返回本机匹配的通告和本轮有效应答，邻居也可用缓存应答。 |

结果按匹配前缀长度降序、成员 ID 排序。网络查询结果可能不全。短时间连续空答会暂缓同一目标的自动发现，显式查询仍可立即发起。`RefreshIP` 收到更新的签名介绍后，会清除该成员已撤回的路由或 VIP。未应答时，原缓存按有效期保留。

显式拓扑下根据 `IPMatch.Addresses` 核准网关，再用 `ApplyTopology` 安装权限。自动拓扑按 [`Topology.AcceptRoutes`](addressing.md#自动选路) 导入前缀。

## 排查重复地址与实例

`Topology.Validate` 和 `ApplyTopology` 会报告重复主地址和双方 `PeerID`。运行中在观察节点调用 [`InspectIP(ip)`](../inspect.go)，按[公钥、实例和证书指纹](pki.md#身份标识)区分两种情况。

- 不同 `PeerID` 声明同一主地址时，核对地址分配和实际证书。
- 同一 `PeerID` 出现多个实例时，先区分缓存和活跃会话。签名介绍的 `LastSeen` 是本机采纳该版本的时间，重发不会刷新。新实例须通过会话认证，单凭介绍无法替换活跃实例。

写入返回 `ErrInstanceConflict` 时，查看 `InstanceConflicts()`，其中也包括已失去路径的冲突。`EvidenceTruncated` 表示证据不全，须人工复核。若私钥泄露，按公钥[撤权并复核](#热加载与宿主授权)，再换钥。

确认重复运行后，停掉错误副本。核对正确设备的 `ControlStatus().Instance`，在观察节点调用 `ResolveInstanceConflict(peer, keep)`。选择只在本机内存中生效，恢复后用 `PreferredPath(peer)` 确认。

## 选择直连或中继

[`Options.PathPolicy`](../path_policy.go) 控制到目标成员的[连接方式](serve-config.md#路径策略)，默认由 `Auto` [选择主线](serve.md#主线选择)。对目标设置 `RelayOnly` 时，仍须允许直连相邻的中继节点。

在 `PathPolicy.Peers` 设置 `PreferStatic` 可优先使用本机主动建立的静态直连，对端保持 `Auto` 即可双向复用。`StaticOnly` 限定本机只走静态入口。TCP 按原拨号目标匹配 `Auth.TrustedEndpoints`，QUIC 还须保持该远端地址，WS/WSS 按 `Auth.TrustedWebSockets` 中的 URL 匹配。

[固定上游](serve.md#固定上游)时，用 `Options.UpstreamPeer` 指定身份，用 `Auth.TrustedEndpoints` 或 `Auth.TrustedWebSockets` 指定入口。出站仅连接这些入口。入站 UDP 匹配配置的地址和端口，入站 TCP 匹配配置的 TCP 入口 IP。双向均校验上游身份。[网关发现示例](../examples/discovery/main.go)

中继节点须在自己的拓扑中设置 `Member.Transit`。`Topology.Automatic` 启用时通过已认证的直连邻居寻找中继。显式拓扑需在路径各方的视图中声明中继的 `Transit` 和逐跳双向 `Links`。仅在需要限定直连邻居时设置 `Restricted`。[隐藏中继端点的示例](../examples/relay/main.go)

- 编辑策略时，用 `defaults, peers := waysplice.PathPolicyModes()` 分别获取默认策略和成员例外可选值。
- `ApplyPathPolicy` 在线替换地址策略。发现前即可用 `SetPeerPathPolicy(peerID, mode)` 按公钥附加限制。`Blocked` 同时阻止建链和接收该成员的签名介绍，`Auto` 仅清除公钥限制。
- 离线预览用 `policy.ModeFor(ipv4, ipv6).WithUpstream(peer, upstream)` 合并双栈规则与上游限制，`Blocked` 表示冲突。
- 运行时用 `node.PeerPathPolicy(peer)` 对比配置策略和叠加上游、拓扑限制后的生效策略。`PeerPathPolicyByIP` 返回零 ID 时只能确定配置策略。

### 拨号、探活与容量参数

用 `ctx` 限制调用方的总等待时间。取消等待后节点仍可完成已开始的共享拨号。`Options.DialTimeout` 限制[单次操作](serve-config.md#外层传输与探活)，包括控制请求等待开流的时间。

`Options.MaintenanceInterval` 控制邻居重连、过期清理和活跃路径的自动探活间隔。单独[固定探活间隔](../examples/relay/main.go)用 `Probe.Interval`。

建链返回 `ErrQueueFull` 时，先对照 `len(node.Paths())` 和 [`Options.MaxSessions`](serve-config.md#连接与带宽上限)，再检查单个成员的直连数。同一成员在相同协议、建链方向和地址族下最多保留两条直连，满额且无可替换路径时会拒绝新连接。

入站握手受 `MaxInboundHandshakes` 限制，超限次数见 `ControlStatus().RejectedInboundHandshakes`。

### 中继额度、权重与排空

```go
opts.MaxCircuits = 1024
opts.InboundCircuitLimits = waysplice.InboundCircuitLimits{
    Default: 16,
    ByPeer:  map[waysplice.PeerID]int{backboneID: 0},
}
opts.RelayWeights = map[waysplice.PeerID]uint16{backboneID: 8}
```

入站电路从建链起占用直接邻居额度，含在本机终止的电路。本机始发只计入总量。上例普通邻居上限 16，骨干设为 0，仅受总量约束。Go 节点默认只限总量，`service` 另设[每邻居上限](serve-config.md#连接与带宽上限)。

本机 IP 发送和中继共享 `Member.BytesPerSecond`。`RelayWeights` 按入站邻居分配份额，默认权重为 1。同一骨干后的成员共享其份额。`RelayStatus()` 按邻居统计当前入站电路数，按原因统计本机累计拒绝数。

维护前调用 `SetTransitDraining(true)`，暂停接纳新中转电路和转发拓扑查询，等待 `RelayStatus().TransitCircuits` 降到零。已有电路和本机连接仍可用。传入 `false` 恢复转发，撤销 `Transit` 则拆除中转电路。

## IP 收发与网关

每个节点可挂接一个 IP 端口。`OpenIPPort(waysplice.IPPortOptions{Deliver: receive})` 将认证成员 ID 和完整 IP 包交给 `receive(from, packet)`。回调可能并发，须在回调外关闭节点。默认可[保留切片](../examples/quickstart/main.go)，设 [`BorrowReceiveBuffer: true`](../examples/addressing/main.go) 时只在回调内有效。

`port.WriteIP(waysplice.PeerID{}, packet)` 按目的地址选路。访问 VIP 或下游网段时，可指定成员、配置 `ResolveNextHop` 或使用[自动选路](addressing.md#下一跳与回程)。同一成员的多条路径共用排队上限。

| 阶段 | 如何确认 |
| --- | --- |
| 入队 | 单播写入成功表示已复制入队。超过本机上限返回 `ErrPacketTooLarge`，队满返回 `ErrQueueFull`。[组投递](addressing.md#广播与组播)允许部分成功。 |
| 排队 | 用 `port.Stats().Queued` 核对待发总量，按[成员和路径](serve.md#排查卡顿与空闲断线)定位积压。频繁遇到 `ErrQueueFull` 时降低发送速率。 |
| 提交 | `ObserveTransmit` 报告发现或转入成员队列时的失败，以及出队后的提交结果。未确定成员时 `Peer` 为零。超过对端上限时报告 `ErrPacketTooLarge`。回调应及时返回。 |
| 过滤 | 发送时被拒绝由 `ObserveTransmit` 报告 `ErrFirewallDenied`。[分方向排查拒绝计数](serve.md#读取状态) |

直接入队失败或批量丢弃的包没有逐包回调。用 [`PortStats`](../ip_port.go) 的 `PeerQueueDrops`、`DiscoveryQueueDrops` 区分成员队列和地址发现队列溢出。两者均计入 `RejectedOutbound`，组投递按被拒成员计数。

双路发送和故障切换时，同一成员的提交回调可能并发、乱序。新路径只接手尚未提交的包。提交成功只表示传输层已接收，远端交付用业务回执确认。

`ClearPending(peerID)` 返回从该成员队列移除的包数，并尝试取消在途提交。已提交的包无法撤回，等待地址发现的包仍会继续解析。

原生 TUN 和 `service` 的宿主 VPN 接口按中继数扣减单播 TTL 或 Hop Limit。原始 IP 端口用 `CountRelayHops: true` 启用。耗尽时 `ObserveTransmit` 报告 `ErrHopLimitExceeded` 和实际电路。中继应答通过验证和 `InboundPolicy` 后，`Deliver` 收到以该中继为来源的 ICMP 超时报文。[跟踪集群中继](serve.md#跟踪物理路径与集群中继)

### 选择接入方式

| 需求 | 接入点 |
| --- | --- |
| 完整 IP 包 | `OpenIPPort`。关注入队与异步提交两阶段的结果。[示例](../example_test.go) |
| Android 或 iOS 系统 VPN | `service.Options.OpenInterface`。[宿主接口](#接入宿主-vpn-接口) |
| Linux、macOS 与 Windows 系统路由 | 用 `waysplicetun.Open` 挂接设备，启动节点后调用 `device.Run(ctx)`，退出时检查 `device.Close()` 返回的清理错误。[TUN 示例](../examples/tun/main.go) |
| 用户态 TCP、UDP | `waysplicegvisor.NewNetwork`，提供监听与拨号。[用户态示例](../examples/netstack/main.go) |
| 固定目标转发 | [`portmap.ServeTCP`、`portmap.ServeUDP`](../portmap/portmap.go) 接管监听器。`TCPOptions` 和 `UDPOptions` 可设置 `ProxyProtocol`，启用时 UDP 须监听具体 IP。 |
| 自建 gVisor 栈 | `waysplicegvisor.NewEndpoint` 接入 NIC。[网关设置与回程](addressing.md#gvisor-接入) |

直接调用 `waysplicetun.Open` 时，宿主负责保留[物理出口](serve.md#物理出口与断线恢复)。[Linux](serve.md#linux-主机与站点网关) 的 `PolicyMark` 非零时须指定独立的 `RouteTable`，给外层套接字设置相同的 mark。[macOS](serve.md#macos-原生-tun) 留空 `Name`。[Windows](serve.md#windows-原生-tun) 需提供 `wintun.dll`。

用 `node.LinkMTU(0)` 取受 `Options.MaxIPSize` 限制的默认 MTU。`RecommendedMTU(peerID, ipv6, limit)` 按该成员的首选路径估算 MTU，尚未建链时只考虑本机限制。

将 `Network.DialContext` 赋给 `http.Transport.DialContext` 时，使用具体 IP 和端口。拨号 context 只约束建连，另设 `http.Client.Timeout` 限制整个请求。

## 运行状态

1. 先查 [`ControlStatus()`](../status.go)。`Started` 表示收发已启动，`Ready` 表示本机授权有效，启动前也可能为真。实际授权期限看 `AuthorizedUntil`。
2. 建链失败时，入站检查 `ListenerErrors` 和 `RejectedInboundHandshakes`，出站结合拨号错误、`LastError` 和 `DialFailures` 排查。
3. 用 `InspectDestination(ip)` 核对地址归属、网关和[各路径授权](serve.md#核对路由与路径)。发现失败时，对照快照的 `LastLookupFailure` 与 `ControlStatus()` 的[发现计数](serve.md#读取状态)。默认网关另查 `DefaultRoutes()`。
4. 按成员查 `PreferredPath(peerID)`，用 `Paths()` 比较各路径的 [`Preference`、`QualityCost` 和收发速率](serve.md#核对路由与路径)。`PathStatus.UnderlayFamily()` 返回直连或[中继首跳](../examples/relay/main.go)的物理地址族。
5. 对比两次 `PortStats()` 定位排队与丢包。单包实际使用的路径见 [`ObserveTransmit`](#ip-收发与网关)。

### 查询网络拓扑

集群 CA [直签授权](pki.md#拓扑查询权限)时设置 `pki.Scope.TopologyRead`。节点启动后调用 [`node.QueryTopology(ctx)`](../examples/relay/main.go)，检查 [`Partial` 和 `Missing`](serve.md#网络拓扑) 判断覆盖范围。

`service.Service` 和 `localapi.Client` 提供同名方法。并发调用共享本轮采样，可独立取消。用 `errors.Is(err, waysplice.ErrTopologyDenied)` 判断授权拒绝。
