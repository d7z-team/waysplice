# CLI 命令参考

[安装](../README.md#installation) · [完整双节点示例](quickstart.md) · [节点配置](serve-config.md) · [证书部署](pki.md)

```text
waysplice serve [flags]
waysplice status [flags]
waysplice version
waysplice pki <command> [flags]
```

`waysplice --help` 列出命令，`waysplice pki --help` 列出证书命令，每个子命令支持 `--help`。长参数可用 `--name value` 或 `--name=value`，`serve` 的配置参数为 `-c`。命令不接受位置参数。

## 输入、输出与路径

- CLI 文件路径和默认 CA 状态目录相对当前工作目录；节点 YAML 内的文件路径相对 YAML 所在目录。
- 支持 `--in` 的命令默认从标准输入读取（`--in -`）；`issue` 接受 PEM 或 DER CSR，`verify` 接受 PEM 证书链，`inspect` 接受 PEM 或 DER。此类输入上限为 4 MiB。
- 支持 `--out` 的命令默认输出到标准输出（`--out -`）。`keygen` 必须指定文件。命令创建的新文件权限为 0600，父目录须已存在，文件须尚不存在；shell 的 `>` 重定向遵循 shell 自己的权限和覆盖规则。
- 标准输出承载命令结果，标准错误承载诊断和服务日志。普通操作及帮助成功退出码为 0，错误为 1。`serve` 和 `pki serve` 收到 SIGINT 或 SIGTERM 后正常关闭。
- `--password-file` 读取 PKCS#8 密钥口令，去掉末尾 CR/LF 后须非空。`keygen` 用它加密输出，其他适用命令用它解锁密钥。
- `--routes`、`--anycast-ips`、`--anycast-pools`、`--permit-ips` 使用逗号分隔；重复传入时以最后一次为准，空字符串清空该项。`--crl-url` 每次增加一个完整 URI。

## serve

运行一个节点；部署及 Linux 服务管理见[运行节点](serve.md)。

```sh
waysplice serve --check -c node.yml
waysplice serve -c node.yml
waysplice serve -c node.yml --socket /run/waysplice/waysplice.sock
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `-c FILE` | `node.yml` | 节点配置文件。 |
| `--check` | `false` | 离线校验证书、配置和路由后退出；实际启动负责绑定监听和在线 CRL 校验。 |
| `--socket PATH` | 空 | 在 Linux 显式开启本机管理接口，路径须为绝对路径；省略时由 YAML 的 `management` 决定。 |

Unix 下 SIGHUP 重载凭据、路径策略和本地拒绝规则，其他变化通过重载报告提示重启。[重载与恢复](serve.md#在线重载)

## status

查询运行中的节点，须使用服务用户及其[管理套接字](serve.md#查询正在运行的节点)。

```sh
waysplice status --ip fd13::2 --json
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--socket PATH` | 当前构建的默认套接字 | 安装包使用 `/run/waysplice/waysplice.sock`；源码构建按用户运行目录选址。须与服务端一致。 |
| `--ip IP` | 空 | 查询某个目的集群地址、VIP 或下游地址的归属和路径。 |
| `--json` | `false` | 输出 JSON 状态，默认输出可读文本。 |

## version

```sh
waysplice version
```

打印版本和可用的构建信息。

## pki 通用约定

`--ca CHAIN` 指定直属签发者在前、普通根在后的完整 PEM 链。`issue` 用 `--ca-key` 指定其私钥；`init/serve/revoke/crl` 用 `--key`。根创建和 CSR 申请中的 `--key` 是所创建根或申请方自己的私钥。

`root/issue/init/serve/revoke/crl/status` 支持 `--state DIR`，默认 `.waysplice/issuers/CA证书指纹`。同一 CA 的操作使用同一目录。`root` 自动初始化新根；其他 CA 使用前运行 `init`。[状态备份和初始化](pki.md#证书服务)

### 两类指纹

`inspect --fingerprint` 输出 SHA-256 SPKI 公钥指纹，用作 `--approved-key`、`--peer` 和 PeerID。签发者须通过可信渠道独立核对申请方指纹。

```sh
waysplice pki inspect --in node.csr --fingerprint
```

CRL URL 和默认状态目录使用整张 CA 证书 DER 的 SHA-256，不是 SPKI 指纹。以下命令读取链中的第一张证书，输出无冒号的小写十六进制摘要：

```sh
openssl x509 -in issuer-chain.pem -outform DER | openssl dgst -sha256 -r | cut -d ' ' -f 1
```

## pki keygen

生成本地 PKCS#8 私钥。

```sh
waysplice pki keygen --out node.key
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--out FILE` | 必填 | 新私钥文件。 |
| `--algorithm NAME` | `ed25519` | `ed25519`、`p256`、`rsa` 或 `ml-dsa-44`。 |
| `--password-file FILE` | 空 | 加密私钥的口令文件。 |

## pki root

创建普通自签根 CA，初始化状态并发布首份 CRL，输出 PEM 根证书。

```sh
waysplice pki root --key root.key --name 'Identity Root' --days 365 --out root.pem
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--key FILE` | 必填 | 根的 PKCS#8 私钥。 |
| `--name TEXT` | 必填 | 根主体 CN。 |
| `--days N` | `30` | 从当前时间开始的有效天数，须为正。 |
| `--path-len N` | `2` | 允许的下级 CA 深度，零表示只能签叶证书，`-1` 表示本级不限制深度。 |
| `--signature-algorithm NAME` | Go 按私钥选择 | CA 签名算法，名称见下文。 |
| `--state DIR` | 按根指纹选址 | 根状态目录。 |
| `--password-file FILE` | 空 | 解锁根私钥。 |
| `--out FILE` | `-` | PEM 根证书。 |

CA 签名算法名称：`SHA256-RSA`、`SHA384-RSA`、`SHA512-RSA`、`SHA256-RSAPSS`、`SHA384-RSAPSS`、`SHA512-RSAPSS`、`ECDSA-SHA256`、`ECDSA-SHA384`、`ECDSA-SHA512`、`Ed25519`、`ML-DSA-44`、`ML-DSA-65`、`ML-DSA-87`。名称不区分大小写，须与签发密钥相符。

## pki request

申请方用自己的私钥签署 PKCS#10 CSR，输出 PEM 请求。

```sh
waysplice pki request --key node.key --out node.csr
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--key FILE` | 必填 | 申请方 PKCS#8 私钥。 |
| `--name TEXT` | 空 | CSR 主体 CN；最终主题和权限由签发者批准。 |
| `--password-file FILE` | 空 | 解锁申请方私钥。 |
| `--out FILE` | `-` | PEM CSR。 |

## pki issue

签署已核对的 CSR，先记录签发再输出叶在前的 PEM 链。输出省略普通根；安装时将根单独保存。[证书链和委派](pki.md#证书规范)

```sh
waysplice pki issue --ca root.pem --ca-key root.key --in node.csr \
  --approved-key HEX --crl-url https://pki.example/root.crl --out node.pem
```

`HEX` 是经独立核对的申请方 SHA-256 SPKI 指纹。

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--ca CHAIN`、`--ca-key FILE` | 必填 | 完整签发链及直属私钥。 |
| `--approved-key HEX` | 必填 | 批准的申请方公钥指纹。 |
| `--role NAME` | `node` | `node`、`grant` 或 `ca`。 |
| `--in FILE`、`--out FILE` | `-`、`-` | CSR 输入和 PEM 链输出。 |
| `--days N` | `30` | 证书有效天数，截到签发链最早到期时间。 |
| `--name TEXT` | CA 必填，grant 可选 | 批准的主体 CN。 |
| `--identity CHAIN` | 空 | grant 必填，同钥且有效的节点身份链，含普通身份中间 CA。 |
| `--ipv4 IP`、`--ipv6 IP` | 空 | grant 必填，授权的独占双栈主地址。 |
| `--routes CIDRS` | 空 | grant 的下游权限或 CA 的路由委派上限。 |
| `--anycast-ips IPS` | 空 | grant 的精确服务 VIP。 |
| `--cluster`、`--network NAME` | `false`、空 | 配合 `--role ca` 创建集群 CA，必须同时指定。网络名为 1–128 个小写 ASCII 字母、数字、下划线、点或连字符。 |
| `--permit-ips CIDRS` | 空 | 集群 CA 的一对成员前缀，或站点 CA 的双栈委派范围。 |
| `--anycast-pools CIDRS` | 空 | CA 的服务地址池委派上限。 |
| `--path-len N` | 集群 CA 为 `1`，其余为 `0` | CA 允许的下级深度；`-1` 为本级不限制，仍受祖先约束。 |
| `--signature-algorithm NAME` | Go 按签发私钥选择 | CA 证书签名算法，取值同 `root`。 |
| `--crl-url URI` | 空 | 写入子证书的直属签发者完整 CRL URI；可重复，支持集群数字 IP HTTP 与外部 HTTPS。 |
| `--replace FILE` | 空 | 同 CA、用途、公钥的旧叶；安装确认后退役前驱。 |
| `--state DIR` | 按直属 CA 指纹选址 | 签发状态目录。 |
| `--password-file FILE` | 空 | 解锁直属 CA 私钥。 |

### 角色参数组合

| 目标 | 签发者 | 必要角色参数 | 可用权限参数 |
| --- | --- | --- | --- |
| 节点身份 | 普通根或身份 CA | `--role node` | 固定主题；使用有效期、CRL URI 和可选替换参数。 |
| 集群授权 | 集群或站点 CA | `--role grant --identity CHAIN --ipv4 IP --ipv6 IP` | `--name`、`--routes`、`--anycast-ips`、`--replace`。 |
| 身份中间 CA | 普通根或身份 CA | `--role ca --name TEXT` | `--path-len`、`--signature-algorithm`。 |
| 集群 CA | 普通根 | `--role ca --name TEXT --cluster --network NAME --permit-ips V4,V6` | `--routes`、`--anycast-pools` 及 CA 主题、深度、签名参数。 |
| 站点 CA | 集群或站点 CA | `--role ca --name TEXT --permit-ips V4,V6` | 上级允许范围内的 `--routes`、`--anycast-pools` 及 CA 参数。 |

grant 签发会在线核对同钥身份链的吊销状态。路由和服务地址委派默认空；签发端拒绝与角色不符的权限参数。`--crl-url` 属于新证书的直属签发者，CA 证书自己的 CRL URI 指向它的上级。

## pki init

为已持有的 CA 建立本地状态，两种历史来源选其一。

```sh
waysplice pki init --ca issuer-chain.pem --key issuer.key --first
# 或使用已有完整 CRL
waysplice pki init --ca issuer-chain.pem --key issuer.key --crl current.der
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--ca CHAIN`、`--key FILE` | 必填 | 完整 CA 链及直属私钥。 |
| `--first` | `false` | 明确声明该 CA 此前没有签发历史。 |
| `--crl FILE` | 空 | 本 CA 验签正确的完整 CRL，接受 PEM/DER 和已过期基线；初始化后刷新。与 `--first` 二选一。 |
| `--state DIR` | 按 CA 指纹选址 | 状态目录。 |
| `--password-file FILE` | 空 | 解锁 CA 私钥。 |

## pki serve

运行单 CA 的续约、安装确认和 CRL 服务。[入口部署](pki.md#证书服务)

```sh
waysplice pki serve --ca issuer-chain.pem --key issuer.key --state ./issuer-state \
  --listen 127.0.0.1:8081 --retire-delay 1h
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--ca CHAIN`、`--key FILE` | 必填 | 完整 CA 链及直属私钥。 |
| `--state DIR` | 按 CA 指纹选址 | 已初始化的状态目录。 |
| `--password-file FILE` | 空 | 解锁 CA 私钥。 |
| `--listen IP:PORT` | `127.0.0.1:8081` | 数字回环地址，可用 `[::1]:8081`；端口 0 自动分配，实际地址写入日志。通过 mesh 转发或 HTTPS 反代发布。 |
| `--retire-delay DURATION` | `1h` | 安装确认至退役旧证书的宽限期，须为正。 |

## pki revoke

吊销直属证书及已记录后继，输出 DER CRL。证书和序列号二选一。

```sh
waysplice pki revoke --ca issuer-chain.pem --key issuer.key --cert old.pem --reason 1 --out revoked.der
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--ca CHAIN`、`--key FILE` | 必填 | 完整 CA 链及直属私钥。 |
| `--cert FILE` | 空 | 直属签发的 PEM 证书，链输入使用第一张。 |
| `--serial DECIMAL` | 空 | 正的十进制直属序列号。 |
| `--reason N` | `0` | RFC 5280 原因：0 未说明、1 密钥泄露、2 CA 泄露、3 关系变化、4 被替代、5 停止使用、6 暂停、9 权限收回、10 AA 泄露。 |
| `--state DIR` | 按 CA 指纹选址 | 状态目录。 |
| `--password-file FILE` | 空 | 解锁 CA 私钥。 |
| `--out FILE` | `-` | DER CRL。 |

## pki crl

导出完整 CRL，到刷新窗口时自动刷新；`--refresh` 显式发布新版本。

```sh
waysplice pki crl --ca issuer-chain.pem --key issuer.key --refresh --out current.der
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--ca CHAIN`、`--key FILE` | 必填 | 完整 CA 链及直属私钥。 |
| `--state DIR` | 按 CA 指纹选址 | 状态目录。 |
| `--password-file FILE` | 空 | 解锁 CA 私钥。 |
| `--refresh` | `false` | 立即生成新的签名完整 CRL。 |
| `--out FILE` | `-` | DER CRL。 |

## pki status

只用公开 CA 链验证并读取已提交历史，包括已过期 CA。输出 JSON 数组。

```sh
waysplice pki status --ca issuer-chain.pem --state ./issuer-state
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--ca CHAIN` | 必填 | 完整公开 CA 链。 |
| `--state DIR` | 按 CA 指纹选址 | 要查询的状态目录。 |

每条记录包含 `sequence`、`action`、`time`，按操作附带证书指纹 `certificate`、序列号 `serial`、前驱 `predecessor`、确认对象 `confirm`、退役时间 `retire_at` 或 CRL 编号 `number`。运行中节点的状态使用顶层 `waysplice status`。

## pki inspect

检查输入中的第一张证书、CSR、未加密 PKCS#8 私钥或 PKIX 公钥。默认输出主题、签发者、公钥摘要及适用的权限和约束。

```sh
waysplice pki inspect --in node.pem
waysplice pki inspect --in node.csr --fingerprint
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--in FILE`、`--out FILE` | `-`、`-` | PEM/DER 输入和文本输出。 |
| `--fingerprint` | `false` | 仅输出 SHA-256 SPKI 十六进制摘要。 |

## pki verify

检查当前有效期、信任链、用途和预期公钥。节点检查 TLS 客户端及服务端两种用途，grant 还核对固定集群 CA 和地址授权。在线准入另外受 CRL 和宿主信任策略约束。

```sh
waysplice pki verify --root root.pem --peer HEX --in node.pem
waysplice pki verify --role grant --root root.pem --cluster-ca cluster.pem --peer HEX --in node.grant
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--root FILE`、`--peer HEX` | 必填 | 单张普通根 PEM 和预期 SPKI 指纹。 |
| `--role NAME` | `node` | `node` 或 `grant`。 |
| `--cluster-ca FILE` | grant 必填 | 普通根直属签发的固定集群 CA。 |
| `--in FILE`、`--out FILE` | `-`、`-` | PEM 链输入及成功校验的文本结果。 |
