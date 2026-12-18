# 将节点嵌入 Go 应用

| 宿主已有的输入 | 接入方式 |
| --- | --- |
| 独立 `node.yml` 或完整配置包 | `service.Start` 负责加载凭据、静态入口、网络接口与吊销检查。 |
| 内存中的 YAML 和 PEM | 用 `service.InspectProfile` 预检，`service.Options.Profile` 提供[部署快照](#内存部署)。 |
| 自行管理的凭据、套接字与拓扑 | `waysplice.New` 创建节点，通过 API 更新本机视图和信任策略。[节点 API](#从节点-api-接入) |

## 通过 service 运行节点

`service.Check(ctx, path, opts)` 离线预检凭据结构、配置和授权范围。`service.Start` 按 [`waysplice run` 的文件类型规则](cli.md#run)加载并监听，静态入口在后台连接。取消父 context 即可停止服务。[临时节点示例](../examples/service/main.go)

```go
svc, err := service.Start(ctx, path, service.Options{Diagnostics: os.Stderr})
if err != nil {
    return err
}
defer svc.Close()
status, err := svc.Status(ctx, netip.Addr{})
if err != nil {
    return err
}
log.Print(status.Node.Peer)
for _, f := range status.Forwards {
    log.Printf("%s %s %s -> %s", f.Direction, f.Protocol, f.Listen, f.Target)
}
return svc.Wait()
```

`status.Node.Ready` 表示本机具备数据面资格。即使凭据过期或仍在等待吊销证据，宿主仍可调用管理方法。用 `Paths` 确认与其他成员的连接。

`Wait` 等待资源释放并返回取消原因或运行故障。`Close` 可重复调用并等待清理完成。绑定物理网卡时，若 `service.Start` 或 `svc.Wait` 返回的错误满足 `errors.Is(err, service.ErrInterfaceUnavailable)`，待同名网卡恢复后重新调用 `service.Start`。

`Reload(ctx)` 的 `ctx` 限制排队时间。重载开始后使用服务自身的 context，调用方等待它完成。调用成功后仍需检查报告中的 `Failed` 和 `Restart`。[在线重载](serve.md#在线重载)

在 Linux 上，通过 Unix 套接字管理独立进程时，使用 `gopkg.d7z.net/waysplice/service/localapi` 中的 `Client`。它提供与 `Service` 相同的 `Status`、`Paths`、`Reload` 和 `SetRelayDraining`。零值使用 `localapi.DefaultSocket()`。若与服务实际路径不同，将 `SocketPath` 设为该绝对路径。[套接字路径与权限](serve.md#查询正在运行的节点) · [HTTP 接口](serve.md#unix-http-api)

### 内存部署

[`service.ReadProfile`](../service/archive.go) 从 `io.Reader` 读取[配置包](serve-config.md#客户端配置包)或独立 YAML。可传入部分归档，独立 YAML 只设置 `Config`，并补上模式和监听默认值。超过输入或解压大小限制时返回 `service.ErrProfileTooLarge`。

运行下例前，用 `profile.MissingFile()` 检查缺件。宿主负责补齐 [`*service.Profile`](../service/profile.go) 的 `Config`（YAML）及 `Root`、`Node`、`Grant`、`Key`（PEM）。`InspectProfile` 返回离线校验后的成员、指纹、路由和入口，实际准入以 `Status` 的 `Node.Ready` 为准。

```go
info, err := service.InspectProfile(ctx, profile)
if err != nil {
    return err
}
log.Printf("mode=%s network=%s mtu=%d", info.Mode, info.Member.Network, info.MTU)
svc, err := service.Start(ctx, "", service.Options{
    Profile: func() *service.Profile { return profile },
})
if err != nil {
    return err
}
defer svc.Close()
return svc.Wait()
```

`Options.Profile` 覆盖文件路径。启动和每次重载各调用一次，宿主负责同步发布不可变快照。解析失败时保留当前部署，解析成功后[逐项应用变更](serve-config.md#配置生效范围)。

| 宿主操作 | API 语义 |
| --- | --- |
| 选择模式 | `Mode` 留空时，非空 `Forwards` 先覆盖 YAML 规则，再按包内配置选择模式。`service.ModeForward` 只使用 `Profile.Forwards`，包括空列表。`service.ModeVPN` 要求该列表为空。 |
| 覆盖部署 | `Entrypoints`、`Imports`、`PathPolicy` 和 `Firewall` 按类别整体替换。`nil` 表示继承，指向空列表表示清空。`&firewall.Config{}` 拒绝双向业务流量，`DisableFirewall` 优先关闭过滤。 |
| 预检变更 | `info.Listen` 为 `nil` 时自动监听 UDP，显式空列表仅向外拨 TCP。用 `info.ValidateForwards(rules)` 校验转发。`info.StartupChanges(next)` 比较客户端可编辑项之外的启动配置，模式、转发、入口、接收路由和策略按生效值另行比较。 |

导出前用 `InspectProfile` 校验完整部署。`profile.ExportYAML()` 输出合并覆盖值后的独立配置，`profile.ExportArchive()` 输出含明文私钥的完整 ZIP。由宿主限制文件访问权限并管理 DNS。[`examples/vpn`](../examples/vpn/main.go) 演示组装、校验和导出。

### 接入宿主 VPN 接口

| `service.Options` 回调 | 宿主职责 |
| --- | --- |
| `OpenInterface` | 独立 YAML 的 `external` 模式必须提供此回调。配置包或内存部署选择 VPN 时可用它替代原生 TUN。按 `InterfaceConfig` 的双栈主地址（保留主机位）、任播地址、路由和 MTU 创建系统设备，返回 `io.ReadWriteCloser`。 |
| `ConfigureLink` | Linux 或 Windows 原生 TUN 完成地址和路由配置后，按接口索引和路由追加宿主设置。若返回清理函数，服务在释放设备前调用一次，即使回调同时返回错误。 |
| `SocketControl` | 在绑定或连接前配置外层 TCP、UDP 和吊销请求所用套接字，含 DNS。与 `transport.interface` 和 `transport.socket_mark` 互斥，包括 Linux 原生 VPN 自动设置的 mark。 |
| `DialTCP` | 覆盖外层 TCP 拨号。使用传入的拨号器保留套接字策略，域名解析也应走物理网络。 |

`OpenInterface` 的每次读写传递一个以 IP 头开头的完整包。设备须支持并发写和关闭，`Close` 必须能唤醒阻塞的读写。成功返回后由服务关闭设备，失败时由宿主清理资源。Android 宿主可包装 VPN 文件描述符，并用 `VpnService.protect` 排除外层连接。[接口定义](../service/service.go)

## 从节点 API 接入

`Options.Auth` 指定普通根、固定集群 CA、节点证书和同钥授权链。`Options.Topology` 指定本机及获准成员，`Network` 默认取集群 CA 中的网络名。显式填写时两者须一致。[加载证书](#热加载与宿主授权) · [创建节点](../examples/demo/nodes.go)

在仓库根目录执行 `go run ./examples/quickstart`。Bob 通过回环 QUIC 预连接 Alice，发送 IPv6 包并核对收包结果。加 `-hybrid` 可要求双方使用 `X25519MLKEM768`。[双节点示例](../examples/quickstart/main.go)

### 节点生命周期

以下示例假定宿主已在 `opts.Auth.TrustedEndpoints` 批准入口 `ep`。`New` 成功后节点接管传入的套接字和监听器，失败时调用方负责关闭。

```go
func serve(serviceCtx context.Context, opts waysplice.Options, ep waysplice.Endpoint) error {
    socket, err := net.ListenPacket("udp4", "0.0.0.0:4242")
    if err != nil {
        return err
    }
    opts.Transport.UDP4 = socket
    node, err := waysplice.New(serviceCtx, opts)
    if err != nil {
        socket.Close()
        return err
    }
    defer node.Close()
    if err := node.Start(); err != nil {
        return err
    }

    dialCtx, cancel := context.WithTimeout(serviceCtx, 5*time.Second)
    _, err = node.ConnectEndpoint(dialCtx, ep)
    cancel()
    if err != nil {
        return err
    }
    <-serviceCtx.Done()
    return serviceCtx.Err()
}
```

需要接收首包时在 `Start` 前调用 `OpenIPPort`。连接、网络查询和写包需先启动节点，重复启动返回 `ErrNodeAlreadyStarted`。取消父 context 会关闭已启动的节点。在收发和认证回调外调用 `Close` 等待后台任务退出。

## 选择本机安全策略

| 需要限制的范围 | 接口与生效方式 |
| --- | --- |
| 证书或公钥 | 通过 `Auth.CheckChain` 检查链，策略变动后调用 `Revalidate`。[撤权示例](#热加载与宿主授权) |
| 邻接、中继、VIP 与下游前缀 | `ApplyTopology` 替换完整视图。删除成员条目收回其静态权限，有效集群授权仍可允许该成员使用主地址。 |
| 成员路径 | `ApplyPathPolicy` 按主地址配置，`SetPeerPathPolicy` 按公钥附加限制。冲突路径关闭。[选路](#选择直连或中继) |
| 业务包 | `ApplyFirewall` 替换双向规则。`Options.InboundPolicy` 可按认证成员、源和目的地址逐包收紧入站授权。 |
| 物理地址披露 | `Transport.HideEndpoints` 让签名介绍省略端点。`AllowAdvertiseEndpoint` 可按来源筛选，直连邻居仍能看到实际地址。 |
| 主动联系的地址 | `Transport.AllowOutboundEndpoint` 过滤拨号、备线探测和打洞。显式直拨被拒返回 `ErrPathPolicy`，已有会话受成员路径策略约束。 |

`New` 和 `ApplyTopology` 保存私有拓扑。宿主为多个节点准备不同视图时，分别创建 `Members` 切片并用 `member.Clone()` 复制成员。拓扑更新、换证和复核串行执行，应在证书回调外发起。复核期间新会话登记和新握手授权写入可能返回可重试的 `ErrPolicyUpdating`。

### 按分组放行

签发时填写 `pki.GrantProfile` 中的 `Scope.Groups`。在服务端导入 `gopkg.d7z.net/waysplice/firewall`，用以下配置只允许 `Clients` 访问本机 UDP 8053。回包自动放行。[可运行示例](../examples/netstack/main.go)

```go
opts.Firewall = &firewall.Config{
    Inbound: []firewall.Rule{
        {Proto: "udp", Port: "8053", Groups: []string{"Clients"}},
    },
}
```

`nil` 表示启动时关闭，`&firewall.Config{}` 拒绝双向新流量。`current.Equal(next)` 按顺序比较两个 `*firewall.Config` 的规则和分组，同一方向的空切片和 `nil` 切片等价。宿主可据此跳过重复应用，保留连接跟踪状态。

`node.ApplyFirewall(cfg)` 接受 `firewall.Config` 值，校验后保存私有副本。`Options.InboundPolicy` 与防火墙均须通过，包括已有流的回包。`ControlStatus().Groups` 反映本机授权，`PathStatus.Groups` 来自该路径的对端证书。

### 只通告指定物理端点

例如网关绑定了管理网监听器，同时为其他成员提供固定的公网入口。将入口加入 `AdvertiseEndpoints`，只授权显式通告来源即可。

```go
opts.Transport.AdvertiseEndpoints = []waysplice.Endpoint{publicEndpoint}
opts.Transport.AllowAdvertiseEndpoint = func(c waysplice.EndpointCandidate) bool {
    return c.Source == waysplice.EndpointFromConfig
}
```

若还接受可信邻居报告的 NAT 映射，可额外允许 `c.Source == waysplice.EndpointFromObservation && c.Observer == trustedPeer`。所有收到签名介绍的成员都能读取其中的端点。`AllowAdvertiseEndpoint` 和 `AllowOutboundEndpoint` 都可能被并发调用，回调应及时返回。[端点过滤示例](../examples/discovery/main.go)

## 热加载与宿主授权

1. 用 `tls.LoadX509KeyPair` 将身份叶、中间 CA 和对应私钥载入 `LocalCertificates.Node`。用 `pki.ParseCertificatesPEM` 读取授权链，按授权叶、可选站点 CA、集群 CA 的顺序把各证书的 `Raw` 放入 `LocalCertificates.Grant`。[签发与验证](pki.md#go-签发与验证)
2. 换证时调用 `node.ReloadCertificates(ctx, set)` 提交整组材料，验证失败保留旧凭据。已有会话按握手时的证书复核，授权收窄后关闭超出范围的会话。用 `node.Paths()` 核对双方的身份与授权序列号。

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

创建节点前配置上述回调。运行中更新策略后复核本机凭据、会话和已缓存的介绍。

```go
denied.Store(peerID, struct{}{})
if err := node.Revalidate(ctx); err != nil {
    return err
}
```

## 跨机器连接

`Transport.UDP4`、`UDP6` 用于 QUIC 监听、拨号和打洞，`TCP4`、`TCP6` 接收入站 TCP。只需出站 TCP 时可沿用默认 `net.Dialer`。自定义 `DialTCP` 返回的连接须支持设置和清除读写截止时间。[共享监听端口](portshare.md#接入与关闭)

两端及分流器使用相同的 `Transport.ALPN`，留空采用 [`meshwire.ALPN`](../meshwire/transport.go)（`waysplice-mesh/1`）。通过 `PathStatus.ALPN` 核对协商结果。

`CurvePreferences` 为空时采用 Go 默认组。要求混合密钥交换可设 `opts.Transport.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}`。中继各跳与端到端分别协商，双方没有共同组时握手失败。用 `PathStatus.TLSGroup` 核对结果。

| 已知信息 | 连接方式 |
| --- | --- |
| 入口的物理地址和端口 | 用 `ConnectEndpoint(ctx, ep)` 连接，`ep.Network` 填 `udp` 或 `tcp`。成功后返回该端点通过认证的成员 ID。 |
| 入口指纹和物理地址 | `ConnectPeerEndpoint(ctx, id, ep)` 在 TLS 握手中固定预期身份。外层可经 TCP 字节透传。目标仍须获准接收本机授权。 |
| 对端的一个虚拟主地址 | `ConnectPeer(ctx, primary)` 先查本机归属，未知时经已有认证邻居查询签名介绍，再与精确匹配该主地址的成员建链。 |
| 对端的公钥指纹 | 用 `ConnectPeerID(ctx, id)` 等待与该身份的获准路径。要持续维护该邻居，在拓扑中为两端配置双向 `Links`。 |

只有 `ConnectEndpoint` 可用 `Auth.TrustedEndpoints` 单独批准物理入口。其他直拨须通过 `Auth.TrustedEntrypoints`、拓扑成员或有效签名介绍批准身份。入口通过 TLS 身份和集群标记核对后才能接收本机授权，完成双方授权后才登记会话。

拨号和通告使用成员网段及 VIP 池外的具体单播地址与非零端口。并发拨号可共享尝试，各调用方独立取消等待。连接成功表示本机已完成登记。对端尚未登记时，经该邻居查询可能返回 `ErrPeerUnavailable`，可在期限内重试。

### 在首个业务包前预连接

调用 `ConnectPeerID` 等待获准路径，用 `PreferredPath` 检查当前传输。按需连接丢失后，可再次连接或向主地址发包触发建链。物理入口用首次连接返回的 ID 和 `EndpointDialNeeded(peer, ep)` 判断何时重拨。服务模式的 `static_peers` 自动重拨。

### 按地址发现成员和下游网关

`LookupPeer(primary)` 只查询本机主地址归属。查找未知成员或网关时使用下列接口。[发现示例](../examples/discovery/main.go)

```go
matches, err := node.ResolveIP(ctx, netip.MustParseAddr("172.30.0.42"))
if err != nil {
    return err
}
for _, m := range matches {
    log.Printf("gateway %v serves %v, valid until %v", m.Peer, m.Prefix, m.ValidUntil)
}
```

| 查询目的 | API | 返回哪些成员 |
| --- | --- | --- |
| 查找主地址所有者、自动模式的 VIP 实例或已知网关 | `ResolveIP(ctx, dst)` | 命中本机有效的签名介绍时直接返回，否则查询邻居。主地址精确匹配。下游地址返回每个网关最具体的匹配前缀。 |
| 已有默认出口，寻找新加入的站点网关 | `RefreshIP(ctx, dst)` | 对下游单播地址或自动模式的服务 VIP 发起或加入一轮查询。结果包含本节点自身匹配的通告，以及本轮收到的有效应答。邻居也可用缓存的签名介绍应答。 |

结果先按前缀长度降序，再按成员身份排序。本轮未应答的网关仍可能有有效缓存。显式拓扑下根据 `IPMatch.Addresses` 核准网关，再用 `ApplyTopology` 安装权限。自动拓扑可只提供本机成员，用 `Topology.AcceptRoutes` 导入前缀。[自动选路](addressing.md#自动选路)

## 排查重复地址与实例

`Topology.Validate` 和 `ApplyTopology` 报告重复主地址及双方 `PeerID`。运行中用 `InspectIP(ip)` 核对各观察节点的记录。不同 `PeerID` 声明相同主地址时查地址分配，同一 `PeerID` 出现多个 `InstanceID` 时查重复部署。用 `NodeSHA256` 和 `GrantSHA256` 对照实际证书。[标识与指纹](pki.md#身份标识)

| 来源 | 含义 |
| --- | --- |
| `topology` | 本机批准的主地址、任播实例或下游网关。 |
| `introduction` | 签名成员披露的端点和下游前缀。`discovered` 表示已缓存。相同签名记录的重放保留原接收时间。 |
| `session` | 已接纳的路径、冲突时的原路径或被拒的竞争实例。 |
| `conflict` | 原实例经探活确认后，列出保留、隔离或已选定的实例。 |

`InstanceConflicts()` 包含已失去路径的冲突。`EvidenceTruncated` 表示证据超出容量，需人工复核。处置仅在当前节点内存中生效。

- 重复部署时先停错误副本，核对正确设备的 `ControlStatus().Instance`，在观察节点调用 `ResolveInstanceConflict(peer, keep)`。`Selected` 表示等待接入，用 `PreferredPath(peer)` 核对恢复结果。
- 撤权时覆盖实际握手中的客户端和服务端用途并调用 `Revalidate`。若仍有多个获准实例且未能选定，写入可能返回 `ErrInstanceConflict`。私钥泄露时按公钥撤权并换钥。

## 选择直连或中继

`Options.PathPolicy` 在启动前配置默认连接方式和集群主地址例外。`ApplyPathPolicy` 支持运行中替换整组规则。任一主地址的规则适用于已验证的整个双栈成员。两条地址规则并存时取允许方式的交集。

`SetPeerPathPolicy(peerID, mode)` 以公钥身份附加限制，也可在发现前预设。`Auto` 清除附加限制，`DirectOnly` 只许直连，`RelayOnly` 只许中继，`Blocked` 同时阻止建链和接收该成员的签名介绍。用 `PeerPathPolicy` 或 `PeerPathPolicyByIP` 查询配置和叠加拓扑后的生效模式。

```go
if err := node.ApplyPathPolicy(waysplice.PathPolicy{
    Peers: map[netip.Addr]waysplice.PathMode{peerIP: waysplice.RelayOnly},
}); err != nil {
    return err
}
if err := node.ConnectPeer(ctx, peerIP); err != nil {
    return err
}
peerID, _, _ := node.PeerPathPolicyByIP(peerIP)
if path, ok := node.PreferredPath(peerID); ok {
    next := path.Peer
    if len(path.Circuit) > 1 {
        next = path.Circuit[1]
    }
    log.Printf("next=%s transport=%s circuit=%v", next, path.Transport, path.Circuit)
}
```

直连时 `Endpoint` 是远端物理地址。中继时 `Circuit` 从本机到对端逐跳列出成员。自动拓扑可先用 `DownstreamGateway(dst)` 查导入规则和候选网关，再检查到网关的路径。具体发包结果见 `ObserveTransmit`。

### 拨号、探活与容量参数

`Options` 中以下参数取零时使用默认值。

| 参数 | 默认值 | 作用范围 |
| --- | --- | --- |
| `MaxSessions` | 2048 | 已注册路径总数。为常驻邻居、电路和按需直连预留容量。[回收条件](develop/mesh.md#发现选路与中继) |
| `MaxInboundHandshakes` | 256 | 所有地址族共用的入站直连建链上限。[共享端口容量](portshare.md#部署边界) |
| `MaxCircuits` | 512 | 本机发起、终止和转发的电路合计占用，含正在建立的电路。用 `ControlStatus().Circuits` 读取当前占用。 |
| `MaintenanceInterval` | 2 秒 | 重试拓扑中的离线邻居，清理过期路径和发现记录。 |
| `Probe.Interval` | 继承 `MaintenanceInterval` | 本机对每条已建路径发起探活的目标间隔。 |
| `Probe.FailureThreshold` | 3 | 本机连续多少次探活失败后关闭该路径。成功一次就清零。 |
| `DialTimeout` | 4 秒 | 拨号、握手、控制交换和传输写入的基础超时。中继建链按剩余跳数计算预算。 |

探活摘除时间还受排队、超时和底层连接状态影响。依赖 UDP 保活时应为 NAT 映射和 QUIC 空闲超时留出余量。

### 中继额度、权重与排空

```go
opts.MaxCircuits = 1024
opts.InboundCircuitLimits = waysplice.InboundCircuitLimits{
    Default: 16,
    ByPeer:  map[waysplice.PeerID]int{backboneID: 0},
}
opts.RelayWeights = map[waysplice.PeerID]uint16{backboneID: 8}
```

入站电路从建链起占用直接邻居额度，含在本机终止的电路。本机始发只计入总量。示例中普通邻居上限 16，指定骨干的零值仅受总量约束。Go 节点默认仅受总量约束，部署服务默认取总量的一半并向上取整。[配置参考](serve-config.md#连接与带宽上限)

`BytesPerSecond` 限制本机 IP 包与中继流共用的字节速率。`RelayWeights` 按直接邻居分配份额，默认权重为 1，同一骨干后的成员共享其份额。用 `RelayStatus()` 查看各邻居占用和拒绝计数。

维护前调用 `SetTransitDraining(true)`，等待 `RelayStatus().TransitCircuits` 降到零。已有电路和以本机为终点的连接仍可用。传入 `false` 恢复接纳，撤销 `Transit` 则拆除中转电路。[中继示例](../examples/relay/main.go)

### 让节点通过已连接的邻居提供中继

在显式拓扑中给中继设置 `Transit` 和 `Restricted`，以双向 `Links` 限定直连邻居。在中继的视图中配置邻居端点，接收方也须允许该连接。若要隐藏中继端点，设置 `Transport.HideEndpoints` 并从其他成员的拓扑中省略该中继的物理地址。旧介绍可能缓存至到期。

## IP 收发与网关

每个节点可挂接一个 IP 端口。`OpenIPPort(waysplice.IPPortOptions{Deliver: receive})` 将完整 IP 包和经过认证的端到端发送方 ID 交给 `receive(from, packet)`。回调可并发，在回调外关闭节点。

`WriteIP(waysplice.PeerID{}, packet)` 按目的地址选路。访问 VIP 或下游网段时，宿主可指定成员 ID、配置 `IPPortOptions.ResolveNextHop` 回调或使用自动发现。[下一跳与回程](addressing.md#下一跳与回程)

| 需要确认的结果 | 查看位置 | 能确认的事实 |
| --- | --- | --- |
| 本机是否接纳写入 | `WriteIP` 的返回值 | 单播成功表示已复制入队。组投递可能只有部分接收者入队，合法空组也可返回 nil。本机收包上限同样约束写入大小。 |
| 包在发送队列中发生了什么 | `Stats()`、`ClearPending(peerID)` | `Queued` 只计等待包。清空操作返回移除的等待包数，并尝试取消在途包。等待期间因撤权或拥塞的丢弃可查拒绝计数。 |
| 已出队的这次提交是否成功 | `ObserveTransmit(result)` | 拨号失败或等待带宽时被取消，`Transport` 可以为空。包超过所选路径的对端收包上限时，结果带有所选传输和 `ErrPacketTooLarge`。回调可能并发，应及时返回。 |
| 本机防火墙是否丢包 | `ObserveTransmit` 和 `port.Stats()` | 出站拒绝报告 `waysplice.ErrFirewallDenied`。`FirewallInbound` 和 `FirewallOutbound` 分别计入对应的拒绝总数。 |
| 远端业务是否处理了请求 | 对端应用回执 | 用请求 ID 和预期成员关联回执。传输接受一个包后，远端仍可能丢弃它。 |

原生 TUN 和 `service` 的 `external` 接口默认按中继数扣减单播的 TTL 或 Hop Limit。原始 IP 端口默认保留跳数，可设置 `IPPortOptions{CountRelayHops: true, Deliver: receive}` 启用。跳数耗尽时，`ObserveTransmit` 报告 `ErrHopLimitExceeded` 和实际电路，`RejectedOutbound` 增加。中继应答通过验证后，`Deliver` 以该中继的 ID 收到本地生成的 ICMP 超时报文。这类报文不计入网络收包量。[中继示例](../examples/relay/main.go) · [路由跟踪](develop/mesh.md#中继跳数与路由跟踪)

### 选择接入方式

| 需求 | 接入点 |
| --- | --- |
| 完整 IP 包 | `OpenIPPort`。关注入队与异步提交两阶段的结果。[示例](../example_test.go) |
| Android 或 iOS 系统 VPN | `service.Options.OpenInterface`。[宿主接口](#接入宿主-vpn-接口) |
| Linux 与 Windows 系统路由 | 用 `waysplicetun.Open` 挂接设备，启动节点后调用 `device.Run(ctx)`，退出时调用 `device.Close()`。[TUN 示例](../examples/tun/main.go) |
| 用户态 TCP、UDP | `waysplicegvisor.NewNetwork`，提供监听与拨号。[用户态示例](../examples/netstack/main.go) |
| 自建 gVisor 栈 | `waysplicegvisor.NewEndpoint` 接入 NIC。[网关设置与回程](addressing.md#gvisor-接入) |

使用原生 TUN 时，宿主负责为外层套接字保留物理路径。Linux 的 `waysplicetun.Options.PolicyMark` 非零时须指定独立的 `RouteTable`，并给外层套接字设置相同的 mark。Windows 需要管理员权限及与可执行文件同目录的 `wintun.dll`。

`Options.MaxIPSize` 默认为 65535，范围 1280 至 65535 字节。用 `node.LinkMTU(0)` 取得默认接口 MTU，用 `RecommendedMTU` 估算指定路径的 MTU。静态网关表由 `waysplice.NewRouteTable(node.Cluster(), routes)` 创建。

将 `Network.DialContext` 交给标准库的 HTTP 客户端时使用具体 IP 和端口。拨号 context 只约束建连，另设请求超时。

```go
transport := &http.Transport{DialContext: network.DialContext}
defer transport.CloseIdleConnections()
client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
resp, err := client.Get("http://[fd13::2]:8080/health")
if err != nil {
    return err
}
defer resp.Body.Close()
```

## 运行状态

| 排查的问题 | 查看位置 |
| --- | --- |
| 收发与本机资格 | `ControlStatus().Started` 表示收发已启动。`Ready` 表示凭据、成员视图和所需证据有效，启动前也可能为真。`AuthorizedUntil` 是综合授权期限，`NodeExpires` 和 `GrantExpires` 是两张叶证书的到期时刻。 |
| 入口与容量 | `ListenerErrors` 按入口记录异常退出。`RejectedInboundHandshakes` 累计因节点建链名额耗尽而拒绝的连接。 |
| 拨号失败 | 先看调用错误，再看 `LastError` 和累计端点拨号失败数 `DialFailures`。 |
| 路径 | `PathCounts()` 统计邻居与路径，`Paths()` 列出已建路径，`PreferredPath(peerID)` 查询当前首选。`DefaultRoutes()` 统计各默认路由的通告与已建路径。`PortStats()` 返回当前 IP 端口流量与丢弃计数。 |
| 单包提交与丢弃 | [端口统计和回调](#ip-收发与网关) |
