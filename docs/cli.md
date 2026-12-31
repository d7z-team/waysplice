# CLI 命令参考

[安装](../README.md#installation) · [完整双节点示例](quickstart.md) · [节点配置](serve-config.md) · [证书部署](pki.md)

```text
waysplice run [flags]
waysplice config export [flags]
waysplice status [flags]
waysplice paths [成员主地址] [flags]
waysplice routes [flags]
waysplice lookup IP [flags]
waysplice topology [flags]
waysplice traceroute 成员主地址 [flags]
waysplice version
waysplice completion <shell>
waysplice pki <command> [flags]
waysplice-client [--data-dir DIR]
```

`waysplice --help` 列出命令，`waysplice pki --help` 列出证书命令，各子命令支持 `--help` 或 `-h`。

## 输入、输出与路径

- 命令行路径相对当前工作目录，配置内的路径相对 YAML 所在目录。`--socket` 要求绝对路径。
- `--in` 默认从标准输入读取（`-`）。[文件与证书链大小限制](pki.md#部署检查)
- `--out` 写文件时只创建新文件，Unix 权限为 0600。`pki keygen` 和 `config export` 必须指定文件，其余命令默认写入标准输出（`-`）。用 `>` 重定向时，权限和覆盖行为由 Shell 决定。
- `waysplice` 将命令结果写入标准输出，诊断和服务日志写入标准错误。成功退出码为 0，失败为 1。`run` 收到 SIGINT 或 SIGTERM 后正常退出返回 0，设备清理失败仍返回 1。

## 密钥口令

`run`、`pki keygen`、`pki request`、`pki root` 和各 `pki issue` 子命令共用以下参数，每次最多指定一种。

| 参数 | 输入方式 |
| --- | --- |
| `--password VALUE` | 原样使用参数值，包括空白和换行。值须非空。口令会出现在进程参数中，也可能留在 shell 历史中。 |
| `--password-file FILE` | 读取文件，去掉末尾 CR/LF 后须非空。 |
| `--password-stdin` | 终端隐藏输入。`keygen` 输入两次确认，解锁输入一次。管道或重定向读取至 EOF，去掉末尾 CR/LF 后须非空，无提示和确认。 |

`run` 遇到加密私钥时，默认在终端提示输入口令。使用 `--password-file` 时，重载会重新读取文件。其他来源的口令在进程内复用，更换口令需重启。

`pki keygen` 默认生成明文 PKCS#8。PKI 命令读取加密密钥时须显式指定口令来源。签发时若用 `--password-stdin`，须用 `--in FILE` 单独提供 CSR。

```sh
waysplice pki keygen --password-stdin --out root.key
waysplice pki root --key root.key --password-stdin --name 'Identity Root' --out root.pem
```

## waysplice-client

桌面端使用 `waysplice-client --data-dir DIR` 指定[工作目录](client.md#工作目录)。相对路径从当前目录解析，目录不存在时创建。macOS 安装后可这样启动。

```sh
/Applications/Waysplice.app/Contents/MacOS/waysplice-client --data-dir "$HOME/waysplice"
```

在客户端打开 [CLI 指南](client.md#cli-指南)，可复制使用实际目录名的检查、签发和导出命令。

## run

先校验部署，再运行节点。[Linux 服务管理](serve.md#安装-linux-服务) · [管理套接字路径与权限](serve.md#查询正在运行的节点)

```sh
waysplice run --check -c node.yml
waysplice run -c node.yml
```

加密节点私钥的离线检查和启动使用同一组[口令参数](#密钥口令)。

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--config FILE`、`-c FILE` | `node.yml` | [节点 YAML](serve-config.md#节点配置)，支持凭据路径与内联 PEM。 |
| `--check` | `false` | 离线校验凭据结构、配置和路由。启动时才打开设备、绑定监听并查询吊销状态。实际准入以 [`node.Ready`](serve.md#读取状态) 为准。 |
| `--socket PATH` | 由 [`management`](serve-config.md#凭据与服务) 决定 | 在 Linux 和 macOS 上用指定的[绝对路径](serve.md#查询正在运行的节点)开启管理接口，优先于 `management: false`。 |

Unix 下可发送 SIGHUP 触发[在线重载](serve.md#在线重载)。[物理出口与断线恢复](serve.md#物理出口与断线恢复)

## config export

读取 `--config`（`-c`，默认 `node.yml`），将凭据和证书拒绝名单中的文件引用展开为 PEM，写入 `--out` 指定的新文件。导出会省略[共享端口后端](portshare.md#转发给网站)。交给客户端前须核对其余[宿主专用字段和大小限制](serve-config.md#单文件配置)。

```sh
waysplice config export -c node.yml --out signed.yml
waysplice config export -c node.yml --include-key --out portable.yml
```

- [交付签发结果](pki.md#交付客户端配置)用 `signed.yml`。默认跳过节点私钥文件，由申请设备补齐私钥。
- 迁移节点用 `--include-key`，保留私钥原有的加密状态。导出加密私钥时只检查格式，迁移后用 `waysplice run --check -c portable.yml` 解锁私钥、核对证书并校验部署。

## 节点诊断

在 Linux 和 macOS 上以服务用户执行，默认连接[本机管理套接字](serve.md#查询正在运行的节点)，自定义路径时传入 `--socket PATH`。

| 命令 | 用途 |
| --- | --- |
| `status` | 查看[本机状态](serve.md#读取状态)、固定上游和监听端点。`--verbose` 显示完整 PeerID、通告端点、证书、吊销、端口映射和计数。 |
| `paths [成员主地址]` | 默认列出[参与发送调度或最近收到业务的路径](serve.md#核对路由与路径)，`--all` 包含空闲备线。指定 IPv4 或 IPv6 主地址可对比全部路径的成本，查看[换路、分流和排队情况](serve.md#排查卡顿与空闲断线)。 |
| `routes` | 查看成员网段、本机 VIP、通告、导入规则和默认出口计数。 |
| `lookup IP` | 从本机记录核对[候选网关、已建路径和目标授权](serve.md#核对路由与路径)，查看外层地址族、成本和生效策略。`--verbose` 显示[本机观测](serve.md#排查-nat-直连)、通告端点和证书指纹。 |
| `topology` | 用[获授权的节点](pki.md#拓扑查询权限)沿现有连接收集[网络拓扑](serve.md#网络拓扑)。默认按成员列出路径。`waysplice topology --dot > mesh.dot` 导出 Graphviz 有向图，`--dot` 与 `--json` 互斥。 |
| `traceroute 成员主地址` | 按需建链并主动探测首选路径的[物理跃点](serve.md#跟踪物理路径与集群中继)，直连时到对端，经中继时到第一中继。 |

`--json` 输出所选范围的完整数据，`--verbose` 只影响文本。`traceroute --json` 每行输出一个路径或跃点事件，错误写入标准错误。[核对路由与路径](serve.md#核对路由与路径) · [本机 HTTP 接口](serve.md#unix-http-api)

## version

`waysplice version`、`waysplice --version` 和 `waysplice -v` 均打印版本和可用的构建信息。

## Shell 补全与手册

`waysplice completion bash|zsh|fish|powershell` 将对应脚本写到标准输出。加 `--no-descriptions` 可隐藏候选项说明。补全支持命令、参数、算法、格式、角色和本地路径。

| Shell | 当前会话加载 |
| --- | --- |
| Bash | `source <(waysplice completion bash)` |
| Zsh | `source <(waysplice completion zsh)` |
| Fish | `waysplice completion fish \| source` |
| PowerShell | `waysplice completion powershell \| Out-String \| Invoke-Expression` |

Bash 需已加载 `bash-completion`。Zsh 先运行 `autoload -Uz compinit; compinit`。单个 Shell 的永久加载说明见 `waysplice completion bash --help` 等帮助。

Linux 软件包自动安装 Bash、Fish 和 Zsh 补全，并提供 `man waysplice` 与各子命令的手册。PowerShell 可将生成脚本保存为用户文件并在 `$PROFILE` 中加载。

## pki 通用约定

签发过程离线完成。签发者须独立核对申请方公钥指纹，并自行记录签发历史和地址分配。

### 两类指纹

```sh
waysplice pki inspect --in node.csr --fingerprint spki
waysplice pki inspect --in root.pem --fingerprint certificate
waysplice pki inspect --in node.pem --format json
```

`spki` 输出公钥指纹，供 `--approved-key` 和 `--peer` 使用。`certificate` 输出整张证书的指纹，[客户端导入](client.md#导入与换证)时核对的是普通根的证书指纹。对应的 JSON 字段为 `spki_sha256` 和 `certificate_sha256`。[指纹与身份标识](pki.md#身份标识)

## pki keygen

```sh
waysplice pki keygen --algorithm ed25519 --out node.key
```

`--algorithm` 支持 `ed25519`、`p256`、`rsa`（3072 位）、`ml-dsa-44`、`ml-dsa-65`、`ml-dsa-87`，默认 ed25519。指定[密钥口令](#密钥口令)后加密 PKCS#8。

## pki root

```sh
waysplice pki root --key root.key --name 'Identity Root' --days 365 --out root.pem
```

创建普通自签根。`--key` 和 `--name` 必填。`--days` 必须为正，默认 30，`--path-len` 默认 2。深度为零时只允许签发叶证书，`-1` 不施加本级深度限制。支持 `--out` 和 `--signature-algorithm`。

可选的签名算法有 `SHA256-RSA`、`SHA384-RSA`、`SHA512-RSA`、`SHA256-RSAPSS`、`SHA384-RSAPSS`、`SHA512-RSAPSS`、`ECDSA-SHA256`、`ECDSA-SHA384`、`ECDSA-SHA512`、`Ed25519`、`ML-DSA-44`、`ML-DSA-65`、`ML-DSA-87`。名称不区分大小写，须与签发密钥相符，省略时由 Go 选择。

## pki request

```sh
waysplice pki request --key node.key --out node.csr
```

`--key` 必填。用 `--name` 设置申请方 CN，`--out` 指定输出文件。最终主题与权限由签发者批准。

## pki issue

`--in` 接受 PEM 或 DER 格式的 CSR。必填的 `--ca` 使用从直属签发者到普通根的完整 PEM 链，`--ca-key` 指定直属签发者的私钥，`--approved-key` 传入独立核对过的公钥指纹。将指纹存入 `approved_key` 后签发节点身份。

```sh
waysplice pki issue node --ca root.pem --ca-key root.key --in node.csr \
  --approved-key "$approved_key" --out node.pem
```

- `--days` 必须为正，默认 30，有效期截到签发链最早到期时间。
- `--crl-url` 和 `--ocsp-url` 可重复指定，每次传入一个 HTTP 或 HTTPS 地址。签发前确认节点可取得有效的[吊销证据](pki.md#吊销检查)。
- `issue ca` 输出完整签发链。`issue node` 和 `issue grant` 输出不含普通根的[部署链](pki.md#签发证书)，分别检查[单链容量](pki.md#部署检查)。

### 角色参数组合

| 子命令 | 直属签发者 | 额外必填 | 角色选项 |
| --- | --- | --- | --- |
| `issue node` | 普通根或身份 CA | 无 | 无，主题固定 |
| `issue grant` | 集群或站点 CA | `--ipv4 IP --ipv6 IP` | `--name`、`--routes CIDRS`、`--anycast-ips IPS`、`--groups Ops,Web`、[`--topology-read`](pki.md#拓扑查询权限)（仅集群 CA 直签） |
| `issue ca` 身份 CA | 普通根或身份 CA | `--name TEXT` | 无 |
| `issue ca` 集群 CA | 普通根 | `--name TEXT --cluster --network NAME --permit-ips V4,V6` | `--routes`、`--anycast-pools` |
| `issue ca` 站点 CA | 集群或站点 CA | `--name TEXT --permit-ips V4,V6` | `--permit-groups Ops,Web`、`--routes`、`--anycast-pools` |

各类 `issue ca` 均支持 [`--signature-algorithm` 和 `--path-len`](#pki-root)。集群 CA 的默认深度为 1，其他下级 CA 为 0，还须符合上级的剩余深度。

`--routes`、`--anycast-ips`、`--anycast-pools` 和 `--permit-ips` 可用逗号分隔或重复传入。站点 CA 每个地址族至少委派一个网段。[地址分配](addressing.md#签发和分配)

`--routes` 在 CA 上限定可委派的下游网段，在成员授权上限定可通告的网段，省略表示范围为空。网关实际通告的网段由 [`routes.advertise`](serve-config.md#ip-接口与路由) 选择。

`--groups` 和 `--permit-groups` 各接受一个半角逗号分隔的参数，如 `Ops,Web`，省略表示无组。[分组限制](pki.md#证书分组) · [防火墙匹配规则](serve-config.md#防火墙)

## pki inspect

`--in` 接受 PEM 或 DER 编码的证书、CSR、未加密 PKCS#8 私钥或 PKIX 公钥。每次只检查一份 CSR 或一把密钥，CSR 会自动核验签名。输入 PEM 证书链时，解析整条链并显示首张证书的字段和指纹。用 `verify` 核验信任链。

结果可用 `--out` 保存。`--format text|json` 默认 text，`--fingerprint spki|certificate` 仅输出摘要。JSON 中 `groups` 和 `permitted_groups` 分别显示成员分组和站点 CA 委派范围，`topology_read` 为真表示获准查询网络拓扑。`crl_distribution_points` 和 `ocsp_servers` 给出证书声明的地址。

## pki verify

```sh
waysplice pki verify --root root.pem --in node.pem
peer=$(waysplice pki inspect --in node.pem --fingerprint spki)
waysplice pki verify --role grant --root root.pem --cluster-ca cluster.pem \
  --peer "$peer" --in grant.pem
```

`--in` 接受 PEM 证书链，`--root` 必须提供一张普通根。默认 `--role node` 同时检查客户端和服务端用途。`--role grant` 取 `--cluster-ca` 文件中的首张证书作为固定集群 CA，授权链以该证书结尾且仅包含它一次。

`--peer` 指定预期公钥指纹。上例用已验证的身份公钥核对授权，省略时只校验各自的链。成功时输出证书主体、PeerID 和角色，可用 `--out` 保存。离线验证检查有效期、证书规范和信任链，运行时的吊销检查与宿主策略见[信任与授权](pki.md#信任与授权)。
