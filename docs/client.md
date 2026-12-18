# 网络客户端

Waysplice 在 Linux、Windows 和 Android 上一次连接一个网络。需要让系统应用直接访问集群地址时选 **VPN**，只访问指定 TCP 或 UDP 服务时选 **端口转发**。[构建与验收](develop/testing.md#网络客户端) · [独立运行节点](serve.md)

## 安装与权限

| 平台 | 安装与连接 |
| --- | --- |
| Linux | 将 `waysplice-client` 和 `waysplice-vpn` 放在同一管理员维护的目录。普通用户启动前者。VPN 通过 `pkexec` 授权，需 Polkit 认证代理和 `/dev/net/tun`。 |
| Windows | 按处理器架构将完整 ZIP 解压到管理员维护的目录，保留同目录的 `wintun.dll`。运行 `waysplice-client.exe`，连接 VPN 时批准 UAC。 |
| Android 8.0 及以上 | 安装 APK。连接 VPN 时按系统提示授权。允许通知后可从前台服务通知断开。 |

端口转发使用普通应用权限。Linux 桌面菜单使用包内的 `waysplice.desktop` 和 `waysplice.svg`，分别安装到 `~/.local/share/applications/` 和 `~/.local/share/icons/hicolor/scalable/apps/`，并将 `waysplice-client` 所在目录加入桌面会话的 PATH。

## 导入与换证

配置包为 `.waysplice` 或 `.zip` 格式的 ZIP。归档文件及解压后的文件总量各限 2 MiB。按下表选择入口，文件路径相对归档根目录。[证书链顺序](pki.md#签发证书)

| 场景 | 客户端入口 | 包内文件 |
| --- | --- | --- |
| 本机生成密钥 | “创建申请”后将 CSR 交给签发者，收到配置包后在同一条申请中点“导入签发结果” | `node.yml`、`pki/root.pem`、`pki/node.pem`、`pki/grant.pem` |
| 已有完整部署 | “导入配置” | 上述四个文件和 `pki/node.key`，通过安全渠道交付 |
| 同钥换证 | “身份与授权 → 替换证书” | `pki/node.pem`、`pki/grant.pem` |

签发者按[节点签发流程](quickstart.md#3-为两个节点签发凭据)为同一个 CSR 签发身份和授权。在部署目录中为本机生成密钥的申请创建新归档。通过独立渠道传递根证书指纹，导入方核对指纹、网络、入口、路由和转发目标后再确认。

```sh
zip signed.waysplice node.yml pki/root.pem pki/node.pem pki/grant.pem
waysplice pki inspect --in pki/root.pem --fingerprint certificate
```

换证沿用原密钥、根证书、集群 CA、主地址和部署配置。新授权须覆盖本机通告的网段和任播地址。在线换证先验证再保存，验证失败保留原凭据。换钥或更改部署配置时导入为新网络。

Linux 用当前用户的私有文件保存配置，Windows 使用当前用户的 DPAPI，Android 使用 Keystore 保护的 AES-GCM 密钥。删除网络会一并删除本机私钥。

## 连接模式

首次导入按 [`node.yml` 的模式和转发规则](serve-config.md#客户端配置包)选择模式。确认导入前可查看生效模式。

点击网络首页的“VPN 与 DNS”或“端口转发”打开连接设置。两种模式分别保留设置。切换模式或修改当前连接生效的设置后，点击“保存并重连”。

- **VPN** 将成员网段、任播池和 `routes.accept` 安装到系统。导入 `0.0.0.0/0` 或 `::/0` 前确认已部署[默认网关](serve.md#配置默认路由)，否则该地址族的流量可能中断。
- **端口转发** 只在用户态网络栈中选路。“本机 → Mesh”默认监听回环地址，例如将 `127.0.0.1:8080` 转到 `10.13.0.6:80`。绑定其他本机地址可能允许外部访问。“Mesh → 本机”向获准的成员开放目标服务。指定监听 IP 后，端口填 0 可自动分配，连接后在首页复制实际地址。[规则与端口冲突](serve-config.md#端口转发)

Linux VPN 自动使用路由表 31842、优先级 11000 和 mark `0x5753`，冲突时连接失败。Windows 使用 Wintun 并将外层连接绑定到物理接口。Android 由系统 VPN 服务排除外层连接。

### VPN DNS

在 VPN 设置中填写服务器 IP，例如 `10.13.0.200, fd13::3`，可另填搜索域 `corp.example`。多项用逗号分隔。每个 IP 都须由 VPN 路由覆盖，服务器需提供 UDP 和 TCP 53。使用公网 DNS 需先导入覆盖该地址的路由。两项留空沿用系统设置。

DNS 仅在本机保存，随 VPN 接口应用和撤销。Linux 优先用 systemd-resolved，设置默认查询路由 `~.`，也支持 resolvconf。Windows 设置网卡 DNS，Android 使用系统 VPN 接口。多网卡策略、私人 DNS 和应用内加密 DNS 都可能影响实际解析。

## 连接状态

浏览其他网络时保留当前连接，点击“切换连接”并确认后才会断开。桌面端可以在托盘菜单中选择“关闭窗口时重新询问”。没有托盘时，最小化窗口可保持连接。

| 状态 | 如何确认 |
| --- | --- |
| 等待网络 | 本机凭据有效，尚无可用首选路径。检查双方入口和监听地址，或等待其他节点连接。 |
| 已连接 | 至少有一条有效首选路径。用“查询目标 IP”查看本机路由和已有路径，再用实际业务请求确认目标可达。 |
| 正在恢复 | 物理网络变化或已有连接失去可用路径，查看“连接路径”和“诊断”。 |
| 凭据异常 | 检查“身份与授权”中的到期时间，以及“诊断”中的吊销检查结果。 |

诊断日志保留最近一次连接的最多 100 条状态变更。发起新连接前可先导出日志。
