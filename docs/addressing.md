# 集群地址与 IP 交付

集群 CA 声明成员网段、下游路由范围和任播地址池。成员授权指定一对主地址。宿主可显式指定网关和任播成员，也可按本机策略采用签名通告。[三节点示例](../examples/addressing/main.go)演示广播、组播和任播交付。

## 签发和分配

| 配置位置 | 分配内容 |
| --- | --- |
| 集群 CA | `CAProfile.PermittedIPs` 包含一个 IPv4 和一个 IPv6 成员网段，如 `10.13.0.0/24` 和 `fd13::/64`。`Scope.RoutedPrefixes` 限制下游网段，`Scope.AnycastPools` 预留服务池，服务池可位于成员网段内或独立分配。 |
| 站点 CA | 在上级委派的双栈范围内签发主地址，遵守各级 CA 对路由和服务池的限制。[签发参数](cli.md#角色参数组合) |
| 成员授权 | 两个独占主地址写入 SAN。`Scope.AnycastIPs` 授权精确 VIP，`Scope.RoutedPrefixes` 授权下游前缀。 |
| 宿主拓扑 | `Member.ID` 填[节点公钥指纹](pki.md#身份标识)，主地址与授权一致。用 `topology.Validate(cluster, localID)` 预检。 |

用 `pki.ReadClusterCA(cert)` 读取地址规划，运行中可用 `node.Cluster()`。`MemberPrefixes()` 返回两个成员网段。`Contains(ip)` 覆盖成员网段和任播池，包括保留地址。检查具体地址可用 `ValidPrimary` 或 `ValidAnycast`。

用 `cluster.MemberAddresses(within)` 在集群前缀或子网内枚举候选地址，按签发链的 IP 名称约束筛选。用 `cluster.ValidateMember(pair)` 验证双栈地址后，在分配台账中同时预留两个地址。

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

广播与组播按获准接收者分别交付，宿主栈处理本地回环。接收方的[防火墙](serve-config.md#防火墙)入站规则须用 `local_cidr` 显式允许目的广播或组播地址。每个接收方还须通过会话、源地址、订阅和宿主 `InboundPolicy` 校验。

组投递只要有一个接收者入队就返回成功，启用的组没有远端接收者时也可返回成功。合格队列全部已满时返回 `ErrQueueFull`。

## 自动选路

启用 `Topology.Automatic` 后，节点从有效的签名介绍中发现 VIP 和网关。成员网段与 VIP 池保留各自的授权规则。下游目的按 `AcceptRoutes` 最长前缀匹配，IPv4 和 IPv6 默认路由分别导入。[部署示例](serve.md#linux-主机与站点网关)

| 本机导入规则 | 网关通告 | 出站结果 |
| --- | --- | --- |
| `172.30.0.0/16` | `172.30.1.0/24` | 可自动选用该网关访问这个 /24。 |
| 仅 `172.30.1.0/24` | `172.30.0.0/16` | 通告超出导入范围，不能自动选用。 |
| `172.30.1.0/24` 固定 `via: 10.13.0.3` | 指定网关通告 `172.30.0.0/16` | 允许访问导入的 /24。该网关不可用时停止转发。 |

`Via` 指定网关的集群主地址，可与目的地址跨族。固定规则约束出站、回包和宿主显式选择的下一跳。要限制入站网关，在[防火墙](serve-config.md#防火墙)中用 `peer` 或 `groups` 匹配网关，用 `cidr` 限定来源网段。宿主还可用 `Options.InboundPolicy` 逐包收紧。

**新流按路径质量选择。** 同一 VIP 或相同最长前缀（含默认路由）有多个候选时，质量接近最优的成员按流分担。直连和中继都按到成员的往返时延、抖动和丢包评分。网关之后的网络和应用负载不参与评分。

节点按需建链。没有测量结果时按流分散，有正常测量结果后仍用少量新流尝试未测量的成员。降级路径仅作最后备选。

**已有流沿用原成员。** TCP、UDP 按源和目的地址、协议及端口识别流，分片省略端口。回程可沿用入站网关。质量波动、通告刷新和同一成员的[直连与中继切换](integration.md#选择直连或中继)保留有效绑定。绑定表满时，其余流按稳定哈希选择。

TCP 绑定空闲 12 分钟后过期，其他流为 5 分钟。通告失效、成员进入连接退避或会话授权不再覆盖该流时会重新选路。切换服务实例或 NAT 网关后，原连接可能需要重建。每个包仍须通过[防火墙检查](serve-config.md#连接跟踪)。

## 下一跳与回程

用 `port.WriteIP(via, packet)` 发送。下表中的零值指 `waysplice.PeerID{}`。

| 目的地址 | 如何选择 `via` |
| --- | --- |
| 成员主地址 | 传零值。可用 `node.LookupPeer(primary)` 查本机已知的归属。未知的可分配主地址会触发[地址发现](integration.md#按地址发现成员和下游网关)，首包暂存。 |
| 广播、组播 | 传零值，按[订阅与投递范围](#广播与组播)分发。 |
| 服务 VIP | 可从 `node.AnycastMembers(vip)` 选择远端成员。列表可能包含本机，本机服务由宿主栈交付。 |
| 下游地址 | 可指定获准的网关。多网关共用前缀时，用 `Deliver(from, packet)` 中的认证 ID 选择回程，仍须遵守固定网关规则。 |

VIP 或下游地址传零值时，端口先调用 `ResolveNextHop(dst, packet)` 并复核所选成员的授权。自动模式下，省略回调或返回 `ErrNextHopRequired` 会交给[自动选路](#自动选路)。其他错误直接返回。回调返回零 ID 且无错误时，写入失败并返回 `ErrNextHopRequired`。

网关的 `RoutedPrefixes` 同时授权下游目的和源地址，实际转发还需匹配网关的 [`firewall.forward`](serve-config.md#防火墙)。例如获准 `0.0.0.0/0` 的网关也能代表某个站点 /24 发包。

`DownstreamGateway(dst)` 返回匹配的导入规则和一个候选网关，无可用网关时成员 ID 为零。`InspectIP(dst)` 列出本机已知的[候选状态及成本](serve.md#核对路由与路径)，用 `row.Addresses.ForIP(dst)` 取同地址族的主地址。主动发现用 `RefreshIP(ctx, dst)`，实际发送成员见 [`ObserveTransmit`](integration.md#ip-收发与网关) 的 `Peer`。[发现示例](../examples/discovery/main.go) · [双出口示例](../examples/gateway/main.go)

## 任播服务

例如 `10.13.0.2` 和 `10.13.0.3` 共同提供 `10.13.0.200`。两个节点各自取得该 VIP 的授权，再在 `Member.AnycastIPs` 中启用。回包可以用该 VIP 作源，接收端仍校验拓扑和授权。拥有默认路由的网关也须单独取得 VIP 授权。

需要主动排空有状态服务时，宿主可为每条 TCP 连接指定服务成员的 `PeerID`。新连接改选其他成员，旧连接保留绑定和 VIP 授权直至结束。紧急撤权时从显式拓扑撤回该成员的 VIP，端口会清理失权的等待包。[TCP 排空示例](../examples/anycast/main.go)

宿主自行选路时，同一数据报的分片须发往同一实例。[QUIC 连接迁移](https://www.rfc-editor.org/rfc/rfc9000#section-9)可能改变五元组，终止 QUIC 的应用可按连接生命周期绑定实例。

## gVisor 接入

使用 `waysplicegvisor.NewNetwork` 时，可用 `waysplice.NewRouteTable(node.Cluster(), routes)` 创建静态网关表。先调用自定义 `ResolveNextHop`，返回 `ErrNextHopRequired` 时按静态表最长前缀匹配，再回退到[自动选路](#自动选路)。其他错误直接返回。

自建栈通过 `waysplicegvisor.NewEndpoint` 占用节点 IP 端口，再调用 `CreateNIC`。注册失败时调用 `Endpoint.Close`，成功后用 `RemoveNIC` 拆卸。

- 用成员主地址和 `cluster.Subnet(ip).Bits()` 为 NIC 设置掩码，并添加相应的直连路由。IPv4 定向广播依赖 NIC 的实际前缀长度。
- 将广播、组播及服务地址的路由指向 mesh NIC。独立 VIP 池可单独配置直连路由。广播发送端设置 `SO_BROADCAST`。组播接收端在业务栈加入相应组，并在拓扑声明接收成员。应用选择与该成员匹配的源地址。
- 在每个服务实例的 NIC 上另行配置 VIP，通常使用 /32 或 /128，并将服务 socket 绑定到 VIP。gVisor 可用 `stack.NeverPrimaryEndpoint` 保留主地址作为普通出站源。已有的本机 VIP 或接口作用域组流量按宿主栈的本地交付规则处理。[网关示例](../examples/gateway/main.go)

在 NIC 路由中填写网关 IP 时，以该地址查找成员。用 `node.RecommendedMTU(peerID, dst.Is6(), int(ep.MTU()))` 估算路径 MTU。

### 网关转发检查

使用 [`go.mod`](../go.mod) 指定的 gVisor 转发 IPv4 单播时，按[宿主构建步骤](develop/testing.md#gvisor-网关)应用网关补丁，确保 TTL 正确递减。

1. 签发链、网关授权和 `Member.RoutedPrefixes` 均允许下游前缀。客户端已导入相应路由或在显式拓扑中批准并选择该网关。[签发参数](cli.md#角色参数组合)
2. 网关的 [`firewall.Config.Forward`](integration.md#按分组放行) 允许发起方向，Mesh 访问下游用 `firewall.ForwardIn`，下游主动访问 Mesh 用 `firewall.ForwardOut`。
3. 网关的 Mesh 和 LAN 两个 NIC 都有地址，使用 `SetNICForwarding` 为两端开启相应地址族的转发。
4. 下游主机经网关 LAN 地址返回成员网段，或由宿主配置 SNAT。接管默认路由时给外层连接保留物理路径。[Linux 配置](serve.md#linux-主机与站点网关)

多网关场景可用 `ObserveReceive(from, packet)` 在协议栈接收前记录认证发送方，在 `ResolveNextHop` 中选用该回程。回调可能并发，包只读，回调外使用须先复制。[网关示例](../examples/gateway/main.go)
