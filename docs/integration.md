# 将节点嵌入 Go 应用

| 宿主已有的输入 | 接入方式 |
| --- | --- |
| 节点 YAML 文件 | `service.Start` 负责加载凭据、静态入口、网络接口与吊销检查。 |
| 单文件 YAML 或分开的设置与 PEM | 通过 `service.Options.Profile` 提供[内存快照](#内存部署)。 |
| 自行管理的凭据、套接字与拓扑 | `waysplice.New` 创建节点，通过 API 更新本机视图和信任策略。[节点 API](#从节点-api-接入) |

## 通过 service 运行节点

`service.Check(ctx, path, opts)` 离线预检凭据结构、配置和授权范围。`service.Start` 加载[节点 YAML](serve-config.md#节点配置)，绑定监听后在后台连接静态入口。取消父 context 可停止服务。[完整示例](../examples/service/main.go)

```go
svc, err := service.Start(ctx, path, service.Options{Diagnostics: os.Stderr})
if err != nil {
    return err
}
status, err := svc.Status(ctx, netip.Addr{})
if err != nil {
    return errors.Join(err, svc.Close())
}
log.Printf("peer=%s ready=%t", status.Node.Peer, status.Node.Ready)
return svc.Wait()
```

`status.Node.Ready` 表示本机具备数据面资格。即使凭据过期或仍在等待吊销证据，宿主仍可调用管理方法。用 `status.Listeners` 和 `status.Forwards` 查看实际监听和转发端口，用 `svc.Paths(ctx)` 查询已建路径。

- `Close` 主动停止服务，`Wait` 等待退出。两者都在清理完成后返回相同结果。在 `select` 中可监听 `svc.Done()`，通道关闭后调用 `svc.Wait()` 取结果。
- 主动关闭成功返回 `nil`。取消原因或运行故障可与清理错误同时返回。先用 `errors.Is(err, service.ErrDeviceCleanup)` 检查清理失败，再决定是否重试。若只遇到 `service.ErrInterfaceUnavailable`，待物理网络可用后重新调用 `service.Start`，获取当前网卡和路由。
- `Reload(ctx)` 的 `ctx` 限制排队时间。重载开始后使用服务自身的 context，调用方等待它完成。调用成功后仍需检查报告中的 `Failed` 和 `Restart`。[在线重载](serve.md#在线重载)

Linux 上可通过 [localapi.Client](../service/localapi) 调用独立进程的[管理接口](serve.md#unix-http-api)。零值使用 `localapi.DefaultSocket()`，需要时设置 `SocketPath` 指向[实际套接字](serve.md#查询正在运行的节点)。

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

用同一组选项调用 `service.Start(ctx, "", opts)`。设置 `Options.Profile` 后，路径参数被忽略。预检、启动和重载各读取一次快照。更新时由回调返回新的不可变快照。

同钥换证时，若只传入证书，`ReadProfile` 返回的 `Config` 为空。宿主须补齐原设置、私钥和缺省的根证书，再用 `profile.MissingFile()` 检查缺项。

### 预览和导出部署

明文私钥可用 `service.InspectProfile(ctx, profile)` 读取部署详情。加密私钥用 `service.Check` 和 `Options.KeyPassword` 解锁校验。仅持有公开材料时用 [`service.InspectTemplate`](pki.md#签发端预检与交付)。[完整示例](../examples/vpn/main.go)

| 需求 | 做法 |
| --- | --- |
| 覆盖设置 | [`Profile.Overrides`](../service/profile.go) 按[设置组](serve-config.md#客户端本机设置)替换，`nil` 继承原值，`DenyPeers` 追加到导入名单。 |
| 切换模式 | 显式指定 `Profile.Mode` 时，`Profile.Forwards` 替换 YAML 转发规则。`ModeVPN` 要求转发列表为空。 |
| 预览编辑 | `info.Settings(overrides)` 返回合并值。`info.Listen` 为 `nil` 时自动监听 UDP，非 `nil` 的空切片表示仅向外拨 TCP。 |
| 预检变更 | `info.ValidateForwards(rules)` 校验转发。`info.StartupChanges(next)` 比较启动设置和拒绝名单。模式、转发、入口、接收路由、路径策略与防火墙需另行比较。 |
| 导出 YAML | `profile.ExportYAML()` 含原始私钥，`profile.ExportSigned()` 仅交付公开凭据和可选设置，`profile.ExportTemplate(nil)` 仅导出设置。 |

仅对可信的本地文件用 `service.ExportConfig(path, includeKey)` 展开路径。内存部署的设置和凭据合计限 2 MiB，超限可用 `errors.Is(err, service.ErrProfileTooLarge)` 判断。

### 接入宿主 VPN 接口

| `service.Options` 回调 | 宿主职责 |
| --- | --- |
| `OpenInterface` | `external` 模式必须提供此回调。`vpn` 模式可用它替代原生 TUN。按 `InterfaceConfig` 的双栈主地址（保留主机位）、任播地址、路由和 MTU 创建系统设备，返回 `io.ReadWriteCloser`。 |
| `ConfigureLink` | Linux 或 Windows 原生 TUN 完成地址和路由配置后，按接口索引和路由追加宿主设置。若返回清理函数，服务在释放设备前调用一次，即使回调同时返回错误。 |
| `SocketControl` | 在绑定或连接前配置外层 TCP、UDP 和吊销请求所用套接字，含 DNS。与 `transport.interface` 和 `transport.socket_mark` 互斥，包括 Linux 原生 VPN 自动设置的 mark。 |
| `DialTCP` | 覆盖外层 TCP 拨号。使用传入的拨号器保留套接字策略，域名解析也应走物理网络。 |

`OpenInterface` 的每次读写传递一个以 IP 头开头的完整包。设备须支持并发写和关闭，`Close` 必须能唤醒阻塞的读写。成功返回后由服务关闭设备，失败时由宿主清理资源。Android 宿主可包装 VPN 文件描述符，并用 `VpnService.protect` 排除外层连接。[接口定义](../service/service.go)

## 从节点 API 接入

`Options.Auth` 指定普通根、固定集群 CA、节点证书和同钥授权链。`Options.Topology` 指定本机及获准成员，`Network` 默认取集群 CA 中的网络名。显式填写时两者须一致。[加载证书](#热加载与宿主授权) · [创建节点](../examples/demo/nodes.go)

### 节点生命周期

1. `waysplice.New(ctx, opts)` 成功后节点接管传入的套接字和监听器，失败时由宿主关闭。创建成功即安排 `defer node.Close()`。
2. 要接收首包，在 `Start` 前调用 `OpenIPPort`。启动后才能建链、向邻居查询和写包。`ControlStatus().Ready` 表示本机获准收发，连接状态另看[路径](#运行状态)。
3. 单次拨号使用独立超时。取消父 context 会关闭已启动的节点。在收发和认证回调外调用 `Close` 等待后台任务退出。

[双节点示例](../examples/quickstart/main.go)可加 `-hybrid` 要求双方使用 `X25519MLKEM768`。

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

签发时填写 `pki.GrantProfile` 中的 `Scope.Groups`。在接收端导入 `gopkg.d7z.net/waysplice/firewall`，用以下配置只允许 `Clients` 访问本机 UDP 8053。回包自动放行。[可运行示例](../examples/netstack/main.go)

```go
opts.Firewall = &firewall.Config{
    Inbound: []firewall.Rule{
        {Proto: "udp", Port: "8053", Groups: []string{"Clients"}},
    },
}
```

`nil` 表示启动时关闭过滤，`&firewall.Config{}` 拒绝双向新流量。运行中用 `node.ApplyFirewall(cfg)` 替换[双向规则](serve-config.md#防火墙)。入站包还须通过 `Options.InboundPolicy`，包括已有流的回包。用 `ControlStatus().Groups` 和 `PathStatus.Groups` 核对本机与对端分组。

### 只通告指定物理端点

`Transport.AdvertiseEndpoints` 和拓扑中的本机端点经过筛选、去重后合计最多 16 项。监听地址和 NAT 观测只占用剩余空间。启动前将两条链放入 `Options.Auth.Certificates`，再用 `Options.ValidateDeployment` 检查[通告容量](pki.md#签发端预检与交付)。

若网关只需公开固定入口，可让签名介绍仅包含 `AdvertiseEndpoints` 中的地址。

```go
opts.Transport.AdvertiseEndpoints = []waysplice.Endpoint{publicEndpoint}
opts.Transport.AllowAdvertiseEndpoint = func(c waysplice.EndpointCandidate) bool {
    return c.Source == waysplice.EndpointFromConfig
}
```

若还接受可信邻居报告的 NAT 映射，可额外允许 `c.Source == waysplice.EndpointFromObservation && c.Observer == trustedPeer`。所有收到签名介绍的成员都能读取其中的端点。`AllowAdvertiseEndpoint` 和 `AllowOutboundEndpoint` 都可能被并发调用，回调应及时返回。[端点过滤示例](../examples/discovery/main.go)

## 热加载与宿主授权

按[部署链顺序](pki.md#签发证书)填写 `LocalCertificates`。

- `Node` 用 `tls.LoadX509KeyPair` 加载。加密 PKCS#8 用 `pki.ParseKeyPEM` 解锁，将签名器赋给 `Node.PrivateKey`，身份链 DER 填入 `Node.Certificate`。
- `Grant` 填入 `pki.ParseCertificatesPEM` 读出的授权链各证书的 `Raw`，包含末尾的固定集群 CA。

换证时用 `node.ReloadCertificates(ctx, set)` 提交整组材料。验证失败保留旧凭据。已有会话按握手时的证书复核，授权收窄后关闭超出范围的会话。用 `node.Paths()` 核对双方的身份与授权序列号。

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

拨号和通告使用成员网段及 VIP 池外的具体单播地址与非零端口。并发拨号可共享尝试，各调用方独立取消等待。连接成功表示本机已有获准路径。对端可能仍在登记会话，此时经它查询其他成员可能返回 `ErrPeerUnavailable`。[发现示例](../examples/discovery/main.go)展示如何在期限内重试查询。

向成员主地址发包也会触发建链。物理入口用首次连接返回的 ID 和 `EndpointDialNeeded(peer, ep)` 判断何时重拨。服务模式的 [`static_peers`](serve-config.md#凭据与服务) 自动重拨。

### 按地址发现成员和下游网关

| 目的 | 接口与结果 |
| --- | --- |
| 查本机已知的主地址归属 | `LookupPeer(primary)` 返回成员 ID。 |
| 查主地址、自动模式的 VIP 或下游网关 | `ResolveIP(ctx, dst)` 命中有效签名介绍即返回，否则查询已有邻居。即使只命中默认路由，也会直接返回。 |
| 寻找新网关或 VIP 实例 | `RefreshIP(ctx, dst)` 主动查询下游地址或自动模式的 VIP。返回本机匹配的通告和本轮有效应答，邻居也可用缓存应答。 |

网络查询结果可能不全，按匹配前缀长度降序、成员 ID 排序。未应答的网关仍可能有有效缓存。显式拓扑下根据 `IPMatch.Addresses` 核准网关，再用 `ApplyTopology` 安装权限。自动拓扑按 [`Topology.AcceptRoutes`](addressing.md#自动选路) 导入前缀。

## 排查重复地址与实例

`Topology.Validate` 和 `ApplyTopology` 报告重复主地址及双方 `PeerID`。运行中用 `InspectIP(ip)` 核对各观察节点的记录。不同 `PeerID` 声明相同主地址时查地址分配，同一 `PeerID` 出现多个 `InstanceID` 时查重复部署。用 `NodeSHA256` 和 `GrantSHA256` 对照实际证书。[标识与指纹](pki.md#身份标识)

| 来源 | 含义 |
| --- | --- |
| `topology` | 本机批准的主地址、任播实例或下游网关。 |
| `introduction` | `discovered` 表示已缓存签名介绍。`Advertised` 列出候选端点，`LastSeen` 是接收时间，不能据此判断在线状态。 |
| `session` | 已接纳的路径、冲突时的原路径或被拒的竞争实例。 |
| `conflict` | 探活确认冲突后，列出保留、隔离或已选定的实例。 |

`InstanceConflicts()` 包含已失去路径的冲突。`EvidenceTruncated` 表示证据超出容量，需人工复核。处置仅在当前节点内存中生效。

- 重复部署时先停错误副本，核对正确设备的 `ControlStatus().Instance`，在观察节点调用 `ResolveInstanceConflict(peer, keep)`。`Selected` 表示等待接入，用 `PreferredPath(peer)` 核对恢复结果。
- 撤权时覆盖实际握手中的客户端和服务端用途并调用 `Revalidate`。若仍有多个获准实例且未能选定，写入可能返回 `ErrInstanceConflict`。私钥泄露时按公钥撤权并换钥。

## 选择直连或中继

用 `Options.PathPolicy` 配置默认连接方式和主地址例外，用 `ApplyPathPolicy` 在线替换整组规则。[双栈地址规则](serve-config.md#路径策略)作用于整个成员。

`SetPeerPathPolicy(peerID, mode)` 按公钥附加限制，可在发现前预设。`Auto` 清除附加限制，`DirectOnly` 只许直连，`RelayOnly` 只许中继，`Blocked` 阻止建链和接收该成员的签名介绍。用 `PeerPathPolicy` 查询叠加拓扑后的生效模式。按地址调用 `PeerPathPolicyByIP` 时，若返回零 ID，只能确定配置策略。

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

用 `PreferredPath` 核对实际路径。直连时 `Endpoint` 是远端物理地址。中继时 `Circuit` 从本机到对端逐跳列出成员。发往下游地址时先用 `DownstreamGateway(dst)` 查看候选网关，单包结果见 `ObserveTransmit`。

UDP 映射可能晚于会话建立才到达。已通过中继连接时，后续拨号或路径恢复仍可利用新端点尝试直连。[排查 NAT 直连](serve.md#排查-nat-直连)

### 拨号、探活与容量参数

[`Options`](../options.go) 中的 `MaxInboundHandshakes`、`MaxSessions` 和 `MaxCircuits` 分别限制入站建链、已登记路径和中继电路。建链返回 `ErrQueueFull` 时，用 `Paths()` 核对会话占用。达到上限后，只有符合[闲置回收条件](serve-config.md#连接与带宽上限)的直连可以腾出名额。[共享端口容量](portshare.md#部署边界)

`DialTimeout` 影响建链和控制交换，中继按剩余跳数分配预算。设置 `Probe` 时为排队、UDP 映射和 QUIC 空闲超时留出余量。默认值见 `go doc waysplice.Options` 和 `go doc waysplice.ProbeOptions`。

### 中继额度、权重与排空

```go
opts.MaxCircuits = 1024
opts.InboundCircuitLimits = waysplice.InboundCircuitLimits{
    Default: 16,
    ByPeer:  map[waysplice.PeerID]int{backboneID: 0},
}
opts.RelayWeights = map[waysplice.PeerID]uint16{backboneID: 8}
```

用 `ControlStatus().Circuits` 查看总占用。入站电路从建链起占用直接邻居额度，含在本机终止的电路。本机始发只计入总量。示例中普通邻居上限 16，指定骨干的零值仅受总量约束。Go 节点默认仅受总量约束，部署服务另有[每邻居上限](serve-config.md#连接与带宽上限)。

`BytesPerSecond` 限制本机 IP 包与中继流共用的字节速率。`ControlStatus().BytesScheduled` 统计已获调度的字节，实际交付以业务回执为准。`RelayWeights` 按直接邻居分配份额，默认权重为 1，同一骨干后的成员共享其份额。用 `RelayStatus()` 查看各邻居占用和拒绝计数。

维护前调用 `SetTransitDraining(true)`，等待 `RelayStatus().TransitCircuits` 降到零。已有电路和以本机为终点的连接仍可用。传入 `false` 恢复接纳，撤销 `Transit` 则拆除中转电路。[中继示例](../examples/relay/main.go)

### 让节点通过已连接的邻居提供中继

在显式拓扑中给中继设置 `Transit` 和 `Restricted`，以双向 `Links` 限定直连邻居。在中继的视图中配置邻居端点，接收方也须允许该连接。若要隐藏中继端点，设置 `Transport.HideEndpoints` 并从其他成员的拓扑中省略该中继的物理地址。旧介绍可能缓存至到期。

## IP 收发与网关

每个节点可挂接一个 IP 端口。`OpenIPPort(waysplice.IPPortOptions{Deliver: receive})` 将完整 IP 包和认证发送方 ID 交给 `receive(from, packet)`。回调可并发，在回调外关闭节点。

`WriteIP(waysplice.PeerID{}, packet)` 按目的地址选路。访问 VIP 或下游网段时，宿主可指定成员、配置 `IPPortOptions.ResolveNextHop` 或使用[自动选路](addressing.md#下一跳与回程)。

| 阶段 | 如何确认 |
| --- | --- |
| 入队 | 单播 `WriteIP` 成功表示已复制入队。超过本机收包上限返回 `ErrPacketTooLarge`，队满返回 `ErrQueueFull`。[组投递](addressing.md#广播与组播)允许部分成功。 |
| 排队 | `Stats().Queued` 只计等待包。`ClearPending(peerID)` 返回移除的等待包数，并尝试取消在途包。 |
| 提交 | `ObserveTransmit` 可并发调用，应及时返回。拨号失败时 `Transport` 可以为空。超过对端收包上限时返回所选传输和 `ErrPacketTooLarge`。 |
| 过滤 | 出站拒绝由 `ObserveTransmit` 报告 `ErrFirewallDenied`。`port.Stats()` 的 `FirewallInbound`、`FirewallOutbound` 统计双向拒绝数。 |
| 交付 | 用请求 ID 和预期成员核对远端业务回执。 |

原生 TUN 和 `service` 的 `external` 接口按中继数扣减单播 TTL 或 Hop Limit。原始 IP 端口可设 `IPPortOptions.CountRelayHops` 启用。跳数耗尽时，`ObserveTransmit` 报告 `ErrHopLimitExceeded` 和实际电路。中继应答通过验证后，`Deliver` 以该中继的 ID 收到 ICMP 超时报文。[中继示例](../examples/relay/main.go) · [路由跟踪](develop/mesh.md#中继电路)

### 选择接入方式

| 需求 | 接入点 |
| --- | --- |
| 完整 IP 包 | `OpenIPPort`。关注入队与异步提交两阶段的结果。[示例](../example_test.go) |
| Android 或 iOS 系统 VPN | `service.Options.OpenInterface`。[宿主接口](#接入宿主-vpn-接口) |
| Linux 与 Windows 系统路由 | 用 `waysplicetun.Open` 挂接设备，启动节点后调用 `device.Run(ctx)`，退出时检查 `device.Close()` 返回的清理错误。[TUN 示例](../examples/tun/main.go) |
| 用户态 TCP、UDP | `waysplicegvisor.NewNetwork`，提供监听与拨号。[用户态示例](../examples/netstack/main.go) |
| 自建 gVisor 栈 | `waysplicegvisor.NewEndpoint` 接入 NIC。[网关设置与回程](addressing.md#gvisor-接入) |

使用原生 TUN 时，宿主负责为外层套接字保留物理路径。Linux 的 `waysplicetun.Options.PolicyMark` 非零时须指定独立的 `RouteTable`，并给外层套接字设置相同的 mark。Windows 需要管理员权限及与可执行文件同目录的 `wintun.dll`。

`Options.MaxIPSize` 默认为 65535，范围 1280 至 65535 字节。用 `node.LinkMTU(0)` 取得默认接口 MTU，用 `RecommendedMTU` 估算指定路径的 MTU。静态网关表由 `waysplice.NewRouteTable(node.Cluster(), routes)` 创建。

将 `Network.DialContext` 赋给 `http.Transport.DialContext` 时，使用具体 IP 和端口。拨号 context 只约束建连，另设 `http.Client.Timeout` 限制整个请求。

## 运行状态

| 排查的问题 | 查看位置 |
| --- | --- |
| 收发与本机资格 | `ControlStatus().Started` 表示收发已启动。`Ready` 表示凭据、成员视图和所需证据有效，启动前也可能为真。`AuthorizedUntil` 是综合授权期限，`NodeExpires` 和 `GrantExpires` 是两张叶证书的到期时刻。 |
| 入口与容量 | `ListenerErrors` 按入口记录异常退出。`RejectedInboundHandshakes` 累计因节点建链名额耗尽而拒绝的连接。 |
| 拨号失败 | 先看调用错误，再看 `LastError` 和累计端点拨号失败数 `DialFailures`。 |
| 路径 | `PathCounts()` 统计邻居与路径，`Paths()` 列出已建路径，`PreferredPath(peerID)` 查询当前首选。`DefaultRoutes()` 统计各默认路由的通告与已建路径。`PortStats()` 返回当前 IP 端口流量与丢弃计数。 |
| 单包提交与丢弃 | [端口统计和回调](#ip-收发与网关) |
