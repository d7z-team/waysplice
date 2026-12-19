# 集群地址与 IP 交付

集群 CA 声明成员子网、下游路由上限和服务地址池。每个成员通过节点公钥认证，集群授权叶证书指定其一对主地址。节点通过已有邻居发现成员。宿主可显式配置远端网关、VIP 和组订阅，也可启用自动发现，采用本机策略允许的签名通告。下面的示例用三个节点验证广播、组播和任播交付。[示例源码](../examples/addressing/main.go)

```sh
go run ./examples/addressing
```

## 签发和分配

| 配置位置 | 分配内容 |
| --- | --- |
| 集群 CA | `CAProfile.PermittedIPs` 包含一个 IPv4 和一个 IPv6 成员网段，如 `10.13.0.0/24` 和 `fd13::/64`。`Scope.RoutedPrefixes` 限制下游网段，`Scope.AnycastPools` 预留服务池，服务池可位于成员网段内或独立分配。 |
| 站点 CA | 在上级委派的双栈范围内签发主地址，遵守各级 CA 对路由和服务池的限制。[签发参数](cli.md#角色参数组合) |
| 成员授权 | 两个独占主地址写入 SAN。`Scope.AnycastIPs` 授权精确 VIP，`Scope.RoutedPrefixes` 授权下游前缀。 |
| 宿主拓扑 | `Member.ID` 填[节点公钥指纹](pki.md#身份标识)，主地址与授权一致。用 `topology.Validate(cluster, localID)` 预检。 |

用 `pki.ReadClusterCA(cert)` 读取地址规划，运行中可用 `node.Cluster()`。`MemberPrefixes()` 返回两个成员网段。`Contains(ip)` 覆盖成员网段和任播池，包括保留地址。检查具体地址可用 `ValidPrimary` 或 `ValidAnycast`。

用 `cluster.MemberAddresses(within)` 在集群前缀或其子网内枚举候选地址。再按签发链的 IP 名称约束筛选，通过 `ValidateMember` 后在分配台账中同时预留两个地址。

```go
pair := pki.Addresses{
    IPv4: netip.MustParseAddr("10.13.0.2"),
    IPv6: netip.MustParseAddr("fd13::2"),
}
if err := cluster.ValidateMember(pair); err != nil {
    return err
}
```

枚举时跳过 VIP 池和集群 CA 排除的范围。IPv4 保留集群网段的网络地址和定向广播地址，/31 和 /32 除外。IPv6 保留集群网段的全零接口标识，/127 和 /128 除外。[分配 API](../pki/cluster.go) · [RFC 3021](https://www.rfc-editor.org/rfc/rfc3021) · [RFC 6164](https://www.rfc-editor.org/rfc/rfc6164)

多个成员可以共同承载同一 VIP 或下游前缀。核对运行中观察到的主地址、VIP 或网关声明时，在相关节点调用 `InspectIP(ip)`。[排查与恢复](integration.md#排查重复地址与实例)

## 广播与组播

`Topology.EnableBroadcast` 控制广播收发，`EnableMulticast` 控制组播收发，两者默认关闭。用 `node.ApplyTopology(ctx, topology)` 更新本机视图。在接收成员的 `MulticastGroups` 中列出要订阅的组地址。发送方使用本机拓扑中的成员和订阅。自动模式还纳入有效签名介绍中的成员和订阅。接收方按自己的视图校验交付资格。不同站点 CA 签发的成员共享一条逻辑链路。[拓扑字段](../topology.go)

| 目的地址 | 远端接收者 |
| --- | --- |
| `255.255.255.255` 或本子网 IPv4 定向广播 | 本机已知的其他成员 |
| `224.0.0.1`、`ff02::1` | 本机已知的其他成员 |
| IPv6 接口作用域组，如 `ff01::1` | 由宿主栈在本机处理 |
| 其余可用组播地址（含链路作用域） | 本机已知且订阅该地址的成员 |

广播与组播按获准接收者分别交付，宿主栈处理本地回环。启用[防火墙](serve-config.md#防火墙)时，入站规则须显式允许目的广播或组播地址。每个接收方还须通过会话、源地址、订阅和宿主 `InboundPolicy` 校验。

组投递只要有一个接收者入队就返回成功，启用的组没有远端接收者时也可返回成功。合格队列全部已满时返回 `ErrQueueFull`。

## 自动选路

启用 `Topology.Automatic` 后，节点从有效的签名介绍中发现 VIP 和网关。成员网段与 VIP 池保留各自的授权规则。下游目的按 `AcceptRoutes` 最长前缀匹配，IPv4 和 IPv6 默认路由分别导入。[部署示例](serve.md#linux-主机与站点网关)

| 本机导入规则 | 网关通告 | 出站结果 |
| --- | --- | --- |
| `172.30.0.0/16` | `172.30.1.0/24` | 可自动选用该网关访问这个 /24。 |
| 仅 `172.30.1.0/24` | `172.30.0.0/16` | 通告超出导入范围，不能自动选用。 |
| `172.30.1.0/24` 固定 `via: 10.13.0.3` | 指定网关通告 `172.30.0.0/16` | 允许访问导入的 /24。该网关不可用时停止转发。 |

`Via` 指定网关的集群主地址，可与目的地址跨族。固定规则约束出站、回包和宿主显式选择的下一跳。入站仍需检查来源授权，限制入站网关另用 `Options.InboundPolicy`。

自动选择时，新流优先最长匹配，等长候选按流哈希选择。活动流沿用有效绑定，回包优先经入站网关。TCP、UDP 按地址、协议及端口识别流，分片统一省略端口。空闲绑定会过期，表满时已有绑定继续生效。[流绑定](../automatic.go) · [发送与排队](integration.md#ip-收发与网关)

## 下一跳与回程

| 目的地址 | 宿主如何写入原始 IP 端口 |
| --- | --- |
| 成员主地址 | `port.WriteIP(waysplice.PeerID{}, packet)` 根据本机拓扑、有效签名介绍或认证会话确定地址归属。`node.LookupPeer(primary)` 可从这些本地信息中取得完整 ID。 |
| 广播、组播 | 传入零 ID，由端口按上表确定远端接收者。 |
| 服务 VIP | `node.AnycastMembers(vip)` 列出拓扑许可的成员和自动模式下有效的签名通告，其中可以包含本机。选定远端后调用 `port.WriteIP(peerID, packet)`。本机服务由宿主栈交付。 |
| 下游地址 | 传入有相应路由授权的网关 ID。两个网关承载同一前缀时，原始端口的 `Deliver(from, packet)` 提供入站网关的认证 ID，宿主可按该 ID 回包，出站仍须满足命中的固定网关规则。 |

对 VIP 或下游地址传入零 ID 时，端口优先调用宿主的 `ResolveNextHop(dst, packet)`，每个包独立决策。端口按当前授权复核回调给出的成员 ID。自动模式下，省略回调或返回 `ErrNextHopRequired` 会交给自动选路。回调给出其他错误时，写入方直接收到该错误。返回零 ID 且无错误时，写入方收到 `ErrNextHopRequired`。显式拓扑模式需要宿主指定下一跳。

向未知的可分配主地址写包时，端口暂存报文并查询邻居。查找失败通过 `ObserveTransmit` 报告，尚未确定成员时 `Peer` 为零。预连接用 `ConnectPeer(ctx, dst)`。[地址查询](integration.md#按地址发现成员和下游网关) · [发送结果](integration.md#ip-收发与网关)

网关的 `RoutedPrefixes` 同时批准目的和源地址。若两个网关分别获准 `0.0.0.0/0` 和站点 /24，二者都可能代表该站点发包。用 `DownstreamGateway(dst)` 查看本机规则和候选，用 `RefreshIP(ctx, dst)` 查询新网关。[双出口示例](../examples/gateway/main.go)

## 任播服务

例如 `10.13.0.2` 和 `10.13.0.3` 共同提供 `10.13.0.200`。两个节点各自取得该 VIP 的授权，再在 `Member.AnycastIPs` 中启用。回包可以用该 VIP 作源，接收端仍校验拓扑和授权。拥有默认路由的网关也须单独取得 VIP 授权。

有状态服务由宿主为每条 TCP 连接绑定服务成员的 `PeerID`。定向探测时向该成员的 VIP 和业务端口发起请求。计划排空时，新连接改选其他成员，旧连接保留绑定和 VIP 授权直至结束。紧急撤权时从显式拓扑撤回该成员的 VIP，端口会清理失权的等待包。[TCP 排空示例](../examples/anycast/main.go)

```sh
go run ./examples/anycast
```

示例的宿主只发起一种 IPv4 TCP 服务，拨号前已知源端口。做透明转发时，宿主需要让同一 IP 数据报的分片获得一致的下一跳，或拒绝无法归属的分片。处理内层 QUIC 时，连接迁移可改变五元组，终止 QUIC 的应用可按真实连接生命周期绑定实例。[QUIC 连接迁移](https://www.rfc-editor.org/rfc/rfc9000#section-9)

## gVisor 接入

自建栈通过 `waysplicegvisor.NewEndpoint` 占用节点 IP 端口，再调用 `CreateNIC`。注册失败时调用 `Endpoint.Close`，成功后用 `RemoveNIC` 拆卸。

- 用成员主地址和 `cluster.Subnet(ip).Bits()` 为 NIC 设置掩码，并添加相应的直连路由。IPv4 定向广播依赖 NIC 的实际前缀长度。
- 将广播、组播及服务地址的路由指向 mesh NIC。独立 VIP 池可单独配置直连路由。广播发送端设置 `SO_BROADCAST`。组播接收端在业务栈加入相应组，并在拓扑声明接收成员。应用选择与该成员匹配的源地址。
- 在每个服务实例的 NIC 上另行配置 VIP，通常使用 /32 或 /128，并将服务 socket 绑定到 VIP。gVisor 可用 `stack.NeverPrimaryEndpoint` 保留主地址作为普通出站源。已有的本机 VIP 或接口作用域组流量按宿主栈的本地交付规则处理。[网关示例](../examples/gateway/main.go)

`waysplicegvisor.NewNetwork` 先调用自定义 `ResolveNextHop`。返回 `ErrNextHopRequired` 时按静态路由表最长前缀选择，再回退到自动发现。其他错误直接返回。自建栈在 NIC 路由中填写网关 IP 时，以该地址查找成员。用 `node.RecommendedMTU(peerID, dst.Is6(), int(ep.MTU()))` 估算路径 MTU。

### 网关转发检查

使用 [`go.mod`](../go.mod) 指定的 gVisor 转发 IPv4 单播时，按[宿主构建步骤](develop/testing.md#gvisor-网关)应用网关补丁，确保 TTL 正确递减。

1. 签发链、网关授权和 `Member.RoutedPrefixes` 均允许下游前缀。客户端已导入相应路由或在显式拓扑中批准并选择该网关。[签发参数](cli.md#角色参数组合)
2. 网关的 mesh 和 LAN 两个 NIC 都有地址，使用 `SetNICForwarding` 为两端开启相应地址族的转发。
3. 下游主机经网关 LAN 地址返回成员网段，或由宿主配置 SNAT。接管默认路由时给外层连接保留物理路径。[Linux 配置](serve.md#linux-主机与站点网关)

多网关场景可用 `ObserveReceive(from, packet)` 在协议栈接收前记录认证发送方，在 `ResolveNextHop` 中选用该回程。回调可能并发，包只读，回调外使用须先复制。[网关示例](../examples/gateway/main.go)
