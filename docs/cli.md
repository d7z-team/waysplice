# CLI 命令参考

[安装](../README.md#installation) · [完整双节点示例](quickstart.md) · [节点配置](serve-config.md) · [证书部署](pki.md)

```text
waysplice serve [flags]
waysplice status [flags]
waysplice version
waysplice completion <shell>
waysplice pki <command> [flags]
```

`waysplice --help` 列出命令，`waysplice pki --help` 列出证书命令，每个子命令支持 `--help`。长参数可用 `--name value` 或 `--name=value`，`serve` 的配置参数为 `--config`，简写 `-c`；`--help` 简写 `-h`。业务命令使用命名参数，`completion` 选择 Shell。

## 输入、输出与路径

- CLI 文件路径和默认 CA 状态目录相对当前工作目录；节点 YAML 内的文件路径相对 YAML 所在目录。
- 支持 `--in` 的命令默认从标准输入读取（`--in -`）；`issue` 接受 PEM 或 DER CSR，`verify` 接受 PEM 证书链，`inspect` 接受 PEM 或 DER。此类输入上限为 4 MiB。
- 支持 `--out` 的命令默认输出到标准输出（`--out -`）。`keygen` 必须指定文件。命令创建的新文件权限为 0600，父目录须已存在，文件须尚不存在；shell 的 `>` 重定向遵循 shell 自己的权限和覆盖规则。
- 标准输出承载命令结果，标准错误承载诊断和服务日志。成功退出码为 0，启动、运行及关闭错误为 1。`serve` 和 `pki serve` 收到 SIGINT 或 SIGTERM 后正常关闭并返回 0。
- `--routes`、`--anycast-ips`、`--anycast-pools`、`--permit-ips` 使用逗号分隔，重复传入时追加；未设置或仅传一个空值时为空列表。`--crl-url` 每次增加一个完整 URI。

## serve

运行一个节点；部署及 Linux 服务管理见[运行节点](serve.md)。

```sh
waysplice serve --check -c node.yml
waysplice serve -c node.yml
waysplice serve -c node.yml --socket /run/waysplice/waysplice.sock
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--config FILE`、`-c FILE` | `node.yml` | 节点配置文件。 |
| `--check` | `false` | 离线校验凭据结构、配置、路由及本地 CRL 格式，保持部署文件不变；实际启动负责绑定监听和在线 CRL 校验。 |
| `--socket PATH` | 空 | 在 Linux 显式开启本机管理接口，路径须为绝对路径；省略时由 YAML 的 `management` 决定。 |

Unix 下 SIGHUP 重载凭据、本地 CRL 文件及列表、路径策略和本地拒绝规则，其他变化通过重载报告提示重启。[重载与恢复](serve.md#在线重载)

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

打印版本和可用的构建信息。`waysplice --version` 输出相同内容。

## Shell 补全与手册

`waysplice completion bash|zsh|fish|powershell` 将对应脚本写到标准输出。补全支持完整命令树、参数、算法/格式/角色枚举，以及文件和目录。帮助与补全只使用命令元数据和本地路径。

| Shell | 当前会话加载 |
| --- | --- |
| Bash | `source <(waysplice completion bash)` |
| Zsh | `source <(waysplice completion zsh)` |
| Fish | `waysplice completion fish \| source` |
| PowerShell | `waysplice completion powershell \| Out-String \| Invoke-Expression` |

Bash 需已加载 `bash-completion`；Zsh 先运行 `autoload -Uz compinit; compinit`。单个 Shell 的永久加载说明见 `waysplice completion bash --help` 等帮助。

源码安装的 Bash 用户可保存到用户补全目录：

```sh
completion_dir="${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"
mkdir -p "$completion_dir"
waysplice completion bash > "$completion_dir/waysplice"
```

Linux 软件包自动安装 `/usr/share/bash-completion/completions/waysplice` 和 `/usr/share/fish/vendor_completions.d/waysplice.fish`。Zsh 使用 `/usr/share/zsh/site-functions/_waysplice`，deb 包使用 `/usr/share/zsh/vendor-completions/_waysplice`。相应 Shell 的补全系统会加载这些文件。PowerShell 可将生成脚本保存为用户文件，并在 `$PROFILE` 中加载。

软件包也提供 `man waysplice` 和 `man waysplice-pki-issue-node` 等子命令手册；帮助、补全和手册来自同一命令树。

## pki 通用约定

`--ca CHAIN` 为直属签发者在前、普通根在后的完整链。人工签发完全离线，CRL URL 只写入证书。签发者须独立核对申请方公钥指纹。支持状态的命令共用同一 `--state DIR`；默认按签发者主体与公钥摘要选址，同钥同主体换证沿用历史。

### 密钥口令

`keygen`、`request`、`root`、`issue` 各子命令及需要私钥的 CA 管理命令共用以下互斥参数：

| 参数 | 输入方式 |
| --- | --- |
| `--password VALUE` | 原样使用参数值，包括空白和换行；值须非空。口令会出现在进程参数中，也可能留在 shell 历史中。 |
| `--password-file FILE` | 读取文件，去掉末尾 CR/LF 后须非空。 |
| `--password-stdin` | 终端隐藏输入；`keygen` 输入两次确认，解锁输入一次。管道或重定向读取至 EOF，去掉末尾 CR/LF 后须非空，无提示和确认。 |

未指定口令来源时，`keygen` 输出未加密 PKCS#8；使用加密密钥的命令须显式选择一个来源。终端提示写到标准错误，取消或出错后恢复终端。`issue --password-stdin` 必须用 `--in FILE` 单独提供 CSR。

```sh
waysplice pki keygen --password-stdin --out root.key
waysplice pki root --key root.key --password-stdin --name 'Identity Root' --out root.pem
```

### 两类指纹

```sh
waysplice pki inspect --in node.csr --fingerprint spki
waysplice pki inspect --in issuer.pem --fingerprint certificate
waysplice pki inspect --in node.pem --format json
```

SPKI SHA-256 用于批准公钥、PeerID；certificate SHA-256 标识整张证书。默认文本同时列出两者，JSON 字段为 `spki_sha256` 和 `certificate_sha256`。

## pki keygen

```sh
waysplice pki keygen --algorithm ed25519 --out node.key
```

`--out` 必须为新文件；`--algorithm` 支持 `ed25519`、`p256`、`rsa`、`ml-dsa-44`、`ml-dsa-65`、`ml-dsa-87`，默认 ed25519。指定[密钥口令](#密钥口令)后加密 PKCS#8。

## pki root

```sh
waysplice pki root --key root.key --name 'Identity Root' --days 365 --out root.pem
```

创建普通自签根、初始化历史并生成首份本地 CRL。`--key`、`--name` 必填；`--days` 默认 30；`--path-len` 默认 2，零只允许叶，`-1` 不施加本级深度限制。支持 `--state`、`--out` 和 `--signature-algorithm`。

签名算法：`SHA256-RSA`、`SHA384-RSA`、`SHA512-RSA`、`SHA256-RSAPSS`、`SHA384-RSAPSS`、`SHA512-RSAPSS`、`ECDSA-SHA256`、`ECDSA-SHA384`、`ECDSA-SHA512`、`Ed25519`、`ML-DSA-44`、`ML-DSA-65`、`ML-DSA-87`。名称不区分大小写，须与签发密钥相符，省略时由 Go 选择。

## pki request

```sh
waysplice pki request --key node.key --out node.csr
```

`--key` 必填；`--name` 设置可选的申请方 CN，最终主题与权限由签发者批准；支持 `--out`。

## pki issue

```sh
waysplice pki issue node --ca root.pem --ca-key root.key --in node.csr \
  --approved-key HEX --crl-url https://pki.example/root/v1/crl --out node.pem
```

共同参数：`--ca`、`--ca-key`、`--approved-key` 必填；`--in`、`--out` 默认 `-`；`--days` 默认 30，截到整条签发链最早到期；支持 `--state`。`--crl-url URI` 可重复，支持外部 HTTPS 与数字集群 IP HTTP，发布服务可以尚未上线。

### 角色参数组合

| 子命令 | 必要参数 | 可选权限参数 |
| --- | --- | --- |
| `issue node` | 共同参数 | 固定主题，不接受网络参数。 |
| `issue grant` | `--ipv4 IP --ipv6 IP` | `--name`、`--routes CIDRS`、`--anycast-ips IPS`。 |
| `issue ca` 身份 CA | `--name TEXT` | `--path-len`、`--signature-algorithm`。 |
| `issue ca` 集群 CA | `--name TEXT --cluster --network NAME --permit-ips V4,V6` | `--routes`、`--anycast-pools`、深度和签名算法。 |
| `issue ca` 站点 CA | `--name TEXT --permit-ips V4,V6` | 上级允许范围内的路由、服务池、深度和签名算法。 |

集群 CA 深度默认 1，其他下级 CA 默认 0。身份和授权可任意顺序签发；节点使用时要求同钥。网段及路由参数为逗号列表，路由与服务池默认空。同一 CA 内已分配且未到期或吊销的主地址不得分给另一公钥。

## pki init

```sh
waysplice pki init --ca issuer-chain.pem --key issuer.key --first
waysplice pki init --ca issuer-chain.pem --key issuer.key --inventory complete.json --state restored
```

`--first` 声明此前没有签发历史，与 `--inventory` 二选一。完整 JSON 包含 `certificates`（DER 数组）、`crl`（DER 基线）、`renewals`（前驱到后继证书指纹）、`blocked`（公钥指纹）、`withdrawals`（完整撤权历史）、`history`（历史公开链 PEM 的字节数组）和 `number`（已预留 CRL 编号）。字节使用 Base64。单独 CRL 不足以恢复地址分配、续约和禁签状态。完整文件备份可直接恢复原目录。[状态管理](pki.md#证书服务)

## pki serve

```sh
waysplice pki serve --ca issuer-chain.pem --key issuer.key --listen 127.0.0.1:8081
```

`--listen` 默认 `127.0.0.1:8081`，支持显式数字 IP，端口 0 自动分配；实际地址写入诊断日志。`--tls-cert FILE --tls-key FILE` 同时提供时直接使用 HTTPS，否则由 mesh 转发或 HTTPS 反代承载。支持 `--state`。提供续约与 CRL 接口。

## pki revoke

```sh
waysplice pki revoke --ca issuer-chain.pem --key issuer.key --cert old.pem --out list.der
waysplice pki revoke --ca issuer-chain.pem --key issuer.key --cert old.pem --successors --out list.der
waysplice pki revoke --ca issuer-chain.pem --key issuer.key --peer HEX --reason 1 --out list.der
```

`--cert FILE`、正十进制 `--serial N`、`--peer HEX` 三选一。默认为单证书；`--successors` 显式覆盖其自动续约后继；`--peer` 撤销本 CA 登记的同钥证书并禁止未来签发、续约。`--reason` 默认 0，接受 RFC 5280 原因 0–6、9、10。支持 `--out`、`--state`。

## pki unblock

```sh
waysplice pki unblock --ca issuer-chain.pem --key issuer.key --peer HEX
```

允许未来签发，不撤回既有序列号吊销。支持 `--state`。

## pki rebind

```sh
waysplice pki rebind --ca old-chain.pem --key issuer.key --new-ca new-chain.pem
```

新链必须使用同一直属签发公钥和主体；显式更新链并保留全部历史。自动续叶不切换签发链；节点的根与集群固定证书仍由部署者更新。支持 `--state`。

## pki inventory

```sh
waysplice pki inventory --ca issuer-chain.pem --out complete.json
```

导出完整逻辑状态，仅需公开链。支持 `--state`。逻辑迁移使用完整签发清单、续约关系和 CRL 基线。

## pki crl

```sh
waysplice pki crl --ca issuer-chain.pem --key issuer.key --refresh --out current.der
```

导出完整 DER CRL，到刷新窗口自动刷新；`--refresh` 强制发布新编号。支持 `--state`、`--out`。本地完整撤权历史不会因发布快照过期或清理到期条目丢失。

## pki status

```sh
waysplice pki status --ca issuer-chain.pem --state ./issuer-state
```

只用公开链读取 JSON 提交回执，允许 CA 已过期。回执含操作、时间、证书指纹、序列号、续约前驱及适用的 CRL 编号。

## pki inspect

`--in` 接受第一张 PEM/DER 证书、CSR、未加密 PKCS#8 私钥或 PKIX 公钥。`--format text|json` 默认 text；`--fingerprint spki|certificate` 仅输出摘要；支持 `--out`。

## pki export

```sh
waysplice pki export --in grant-chain.pem --format pem --out grant-leaf.pem
```

只导出输入的第一张公开证书，`--format pem|der` 默认 pem；支持 `--in`、`--out`。

## pki verify

```sh
waysplice pki verify --root root.pem --in node.pem
waysplice pki verify --role grant --root root.pem --cluster-ca cluster.pem --peer HEX --in grant.pem
```

默认 `--role node`，检查当前有效期、规范和信任链；grant 另核对固定集群 CA。`--peer` 可选，提供时严格匹配；支持 `--in`、`--out`。命令不下载 CRL，节点准入另行执行吊销和宿主策略检查。
