# 按成员分配网络出口

多个成员可以共用一台 Linux 网关，分别通过不同的网卡或隧道访问外部网络。客户端只需[选择网关](#配置客户端)。网关上的 Waysplice 校验成员身份和转发权限，Linux 根据源 IP 选择出口。

本例将集群 `10.13.0.0/24` 中两组成员的 IPv4 默认路由都指向 `10.13.0.3`。

| 成员主地址 | 网关出口 | 源地址转换（NAT）位置 |
| --- | --- | --- |
| 单个成员 `10.13.0.8/32` | 普通网卡 `eth1`，下一跳 `203.0.113.1` | 网关的 `eth1` |
| `10.13.0.16/28` 内的成员，如 `10.13.0.17` | WireGuard 隧道 `wg0` | WireGuard 对端的 `eth0` |

## 开始前

确认网关和客户端已[加入同一网络](serve.md#自动发现与中继)。将示例地址、接口名和下一跳换成实际值。Linux 上的命令需要管理员权限、`iproute2` 和 `nftables`。

- **为网关授权**时，集群 CA、签发链上的各级站点 CA 和网关的成员授权都要允许 [`0.0.0.0/0`](serve.md#配置默认路由)。该范围允许网关代表外部源地址发包，只授予可信网关。
- **为客户端授权**时，分配上表范围内的主地址，并加入自定义的 [`Egress` 分组](pki.md#证书分组)。以后在同一地址段新增该组成员，可以直接复用出口规则。

## 准备出口

用 `ip -br -4 addr` 和 `ip -4 route` 确认普通网卡 `eth1` 已配置 IPv4 地址，下一跳 `203.0.113.1` 可从该接口直接到达。

### 第二个出口使用普通网卡

如果第二张网卡是 `eth2`，下一跳是 `198.51.100.2`，可直接[配置 Linux 网关](#配置-linux-网关)，按以下三处调整示例。

1. 将网关防火墙和验证命令中的 `wg0` 换成 `eth2`。
2. 在网关的 `postrouting` 链中增加 `iifname "waysplice0" oifname "eth2" ip saddr 10.13.0.16/28 masquerade`。
3. 将表 202 中的 `default dev wg0` 换成 `default via 198.51.100.2 dev eth2`。

### 第二个出口使用 WireGuard

先连通隧道。网关保留成员的源地址，由 WireGuard 对端在出网时做 NAT。

| 操作位置 | 配置 |
| --- | --- |
| Waysplice 网关 | 将出口对端的 `AllowedIPs` 设为 `0.0.0.0/0`。使用 `wg-quick` 时在 `[Interface]` 中设置 `Table = off`，由下文的策略路由选择哪些成员走隧道。 |
| WireGuard 对端 | 将 `10.13.0.16/28` 加入该网关的 `AllowedIPs`，确保回程路由指向 `wg0`。开启 IPv4 转发，放行从 `wg0` 到 `eth0` 的转发及回包。 |

在 **WireGuard 对端** 的 nftables 源 NAT 链（`postrouting`）中加入以下规则。

```nft
iifname "wg0" oifname "eth0" ip saddr 10.13.0.16/28 masquerade
```

## 配置 Linux 网关

### 限制每组成员可用的出口

将以下内容保存为 `ws-egress.nft`。规则将两组成员限制在各自的出口，并在普通网卡上做 NAT。其他转发流量沿用系统防火墙策略。访问网关本机服务的流量由 `input` 链控制。

```nft
table ip ws_egress {
    chain forward {
        type filter hook forward priority filter; policy accept;
        iifname "waysplice0" ip saddr 10.13.0.8 oifname "eth1" counter accept
        iifname "waysplice0" ip saddr 10.13.0.16/28 oifname "wg0" counter accept
        iifname "waysplice0" ip saddr { 10.13.0.8, 10.13.0.16/28 } counter drop

        iifname "eth1" oifname "waysplice0" ip daddr 10.13.0.8 ct state established,related accept
        iifname "wg0" oifname "waysplice0" ip daddr 10.13.0.16/28 ct state established,related accept
        oifname "waysplice0" ip daddr { 10.13.0.8, 10.13.0.16/28 } counter drop
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "waysplice0" oifname "eth1" ip saddr 10.13.0.8 masquerade
    }
}
```

首次加载前，确认系统防火墙也允许上述转发和回包。若已有同名表，请在原规则中修改。

```sh
nft -c -f ws-egress.nft && nft -f ws-egress.nft
```

### 按源地址选路

用 `ip -4 rule` 和 `ip -4 route show table all` 确认表号 201、202 和优先级 10001、10002 可用。开启 IPv4 转发会影响整台主机，先确认防火墙已生效。

```sh
sysctl -w net.ipv4.ip_forward=1

ip -4 route replace unreachable default metric 32760 table 201
ip -4 route replace default via 203.0.113.1 dev eth1 metric 10 table 201
ip -4 rule add pref 10001 iif waysplice0 from 10.13.0.8/32 lookup 201

ip -4 route replace unreachable default metric 32760 table 202
ip -4 route replace default dev wg0 metric 10 table 202
ip -4 rule add pref 10002 iif waysplice0 from 10.13.0.16/28 lookup 202
```

`iif waysplice0` 只匹配从 Waysplice 接口进入的流量，网关自身的连接沿用原路由。指定出口的路由消失时，`unreachable` 会终止查找。即使策略规则丢失，前面的防火墙规则也会拦截改走其他网卡的流量。

这些命令即时生效。要在重启后保留配置，请用系统网络服务和防火墙管理器保存规则，并在接口重建后恢复对应路由。

### 通告默认路由并授权转发

将以下片段合并到网关的 `node.yml`。每条[转发规则](serve-config.md#防火墙)同时检查分组和源地址。已有规则只要匹配一条就能放行，合并时请核对授权范围。

```yaml
interface: {mode: vpn}
routes:
  advertise:
    - 0.0.0.0/0
firewall:
  forward:
    - {direction: in, proto: any, groups: [Egress], cidr: 10.13.0.8/32}
    - {direction: in, proto: any, groups: [Egress], cidr: 10.13.0.16/28}
```

`in` 表示从 Waysplice 网络转向外部网络，独立于中继开关。普通 TCP、UDP 和 Ping 的回包由[连接跟踪](serve-config.md#连接跟踪)放行。只允许某个成员时，可将 `groups` 换为 `peer`，填入该成员的[公钥指纹](cli.md#两类指纹)。

用 [`waysplice run --check -c node.yml`](cli.md#run) 校验配置，重启网关节点。

## 配置客户端

两组客户端填写相同的默认路由。请在网关就绪后再连接。

在 **图形客户端** 选择 VPN 模式，打开[路由](client.md#连接路径和路由)，在 **接收路由** 中添加 `0.0.0.0/0`，将 **网关地址** 设为 `10.13.0.3`，保存并重新连接。

使用 **CLI** 时，将以下片段合并到客户端的 `node.yml`，校验配置后重启节点。

```yaml
interface: {mode: vpn}
routes:
  accept:
    - prefix: 0.0.0.0/0
      via: 10.13.0.3
```

集群主地址、任播地址和更具体的[导入路由](addressing.md#自动选路)仍按原规则选路。本例仅覆盖 IPv4。需要双栈时，另行配置 `::/0` 和 IPv6 转发策略，并核对 [VPN DNS](client.md#vpn-dns)。

**网关离线时**，这条固定网关的路由停止转发。**客户端关闭 VPN 后**，系统会撤销 VPN 路由。若需防止此时直连，请在客户端限制物理网卡的 IPv4 和 IPv6 出站流量，保留[建立隧道所需的连接](serve.md#物理出口与断线恢复)。

## 验证分流

在网关上查询两个成员访问示例目标 `192.0.2.200` 时的路由。前两条应分别显示 `eth1` 和 `wg0`（双网卡示例为 `eth2`），后两条回程都应显示 `waysplice0`。

```sh
ip -4 route get 192.0.2.200 from 10.13.0.8 iif waysplice0
ip -4 route get 192.0.2.200 from 10.13.0.17 iif waysplice0
ip -4 route get 10.13.0.8 from 192.0.2.200 iif eth1
ip -4 route get 10.13.0.17 from 192.0.2.200 iif wg0
```

从两组客户端访问同一台实际可达的服务，对照服务端记录的源 IP。若两条线路相互独立，在维护窗口断开其中一条，使用该出口的成员应停止出网，另一组仍可访问。

| 现象 | 优先检查 |
| --- | --- |
| 客户端没有选中网关 | 用 [`waysplice status --ip 192.0.2.200 --json`](serve.md#读取状态) 查看路由，核对网关通告和客户端的 `via`。 |
| 网关收到流量但出口不对 | 用 `ip -4 rule` 检查优先级更高的规则，用 `nft list table ip ws_egress` 查看转发和丢包计数。 |
| 只有去程，没有回包 | 检查实际出口的 NAT、回程路由、防火墙和反向路径过滤。走 WireGuard 时还要核对对端的 `AllowedIPs`。 |

## 其他场景

| 需求 | 调整方式 |
| --- | --- |
| 只访问指定私网 | 将网关通告、客户端接收路由和 WireGuard 的目标范围缩小到所需前缀。对端有回程路由时可保留源地址。 |
| 为[站点 LAN](serve.md#转发到站点-lan) 分配出口 | 保留原始源地址时，网关看到的是 LAN 主机 IP。用 LAN 前缀配置转发权限、策略路由和回程。 |
| UDP 全锥形 NAT（NAT1） | `masquerade` 无法保证全锥形行为。需在最终出口配置全锥形 NAT，沿途防火墙允许新来源访问有效映射，并用支持 [RFC 5780](https://www.rfc-editor.org/rfc/rfc5780) 的服务验证映射和过滤行为。 |
