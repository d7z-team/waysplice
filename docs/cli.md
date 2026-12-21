# CLI 命令参考

[安装](../README.md#installation) · [完整双节点示例](quickstart.md) · [节点配置](serve-config.md) · [证书部署](pki.md)

```text
waysplice run [flags]
waysplice config export [flags]
waysplice status [flags]
waysplice version
waysplice completion <shell>
waysplice pki <command> [flags]
waysplice-client [--data-dir DIR]
```

`waysplice --help` 列出命令，`waysplice pki --help` 列出证书命令，各子命令支持 `--help` 或 `-h`。

## 输入、输出与路径

- CLI 路径相对当前工作目录，节点配置中的路径相对 YAML 所在目录。
- 支持 `--in` 的命令默认从标准输入读取（`--in -`）。`issue` 接受 PEM 或 DER CSR，`verify` 接受 PEM 证书链，`inspect` 接受 PEM 或 DER。[文件与证书链大小限制](pki.md#部署检查)
- `pki keygen` 和 `config export` 的 `--out` 必须指定新文件。其余带 `--out` 的命令默认写入标准输出（`-`）。在 Unix 上，命令创建的文件权限为 0600。用 `>` 重定向时，权限和覆盖行为由 Shell 决定。
- 命令结果写入标准输出，诊断和服务日志写入标准错误。成功退出码为 0，失败为 1。`run` 收到 SIGINT 或 SIGTERM 后正常退出返回 0，设备清理失败仍返回 1。
- `--routes`、`--anycast-ips`、`--anycast-pools`、`--permit-ips` 使用逗号分隔，重复传入时追加。未设置或仅传一个空值时为空列表。`--crl-url` 和 `--ocsp-url` 每次增加一个完整 URI。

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

桌面端使用 `waysplice-client --data-dir DIR` 指定[工作目录](client.md#工作目录)。相对路径从当前目录解析，目录不存在时创建。省略参数使用系统用户配置目录下的 `waysplice`。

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
| `--socket PATH` | 空 | 在 Linux 显式开启本机管理接口，路径须为绝对路径。省略时由 YAML 的 `management` 决定。 |

Unix 下可发送 SIGHUP 触发[在线重载](serve.md#在线重载)。物理网络变化时的恢复条件见 [Linux 物理网卡绑定](serve.md#linux-物理网卡绑定)和 [Windows 原生 TUN](serve.md#windows-原生-tun)。

## config export

读取 `--config`（`-c`，默认 `node.yml`），将凭据和证书拒绝名单中的文件引用展开为 PEM，写入 `--out` 指定的新文件。默认只交付配置、根 CA 和两条证书链，[签发者](pki.md#交付客户端配置)无需取得节点私钥。

```sh
waysplice config export -c node.yml --out signed.yml
waysplice config export -c node.yml --include-key --out portable.yml
```

`--include-key` 保留私钥原有的加密状态。导出加密私钥时只检查密钥格式，迁移后用 `waysplice run --check -c portable.yml` 解锁并核对密钥与证书。交给客户端前先检查[宿主专用字段和大小限制](serve-config.md#单文件配置)。

## status

在 Linux 上以服务用户查询[运行中的节点](serve.md#查询正在运行的节点)。

```sh
waysplice status --ip fd13::2 --json
```

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--socket PATH` | 当前构建的默认套接字 | 须与运行节点的[管理套接字路径](serve.md#查询正在运行的节点)一致。 |
| `--ip IP` | 空 | 从本机快照查询主地址的成员与路径、VIP 的实例声明或下游地址的网关。[排查 NAT 直连](serve.md#排查-nat-直连) |
| `--json` | `false` | 输出 JSON 状态，默认输出可读文本。 |

[状态解读与 JSON 字段](serve.md#查询正在运行的节点) · [本机 HTTP 接口](serve.md#unix-http-api)

## version

```sh
waysplice version
```

打印版本和可用的构建信息。`waysplice --version` 和 `waysplice -v` 输出相同内容。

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

`--ca CHAIN` 使用直属签发者在前、普通根在后的完整链。签发者须独立核对申请方公钥指纹，在外部记录签发历史和地址分配。签发过程离线完成。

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

`--out` 必须指定新文件。`--algorithm` 支持 `ed25519`、`p256`、`rsa`（3072 位）、`ml-dsa-44`、`ml-dsa-65`、`ml-dsa-87`，默认 ed25519。指定[密钥口令](#密钥口令)后加密 PKCS#8。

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

`--ca`、`--ca-key` 和 `--approved-key` 必填。先将通过独立渠道确认的公钥指纹存入 `approved_key`。以下示例签发节点身份。

```sh
waysplice pki issue node --ca root.pem --ca-key root.key --in node.csr \
  --approved-key "$approved_key" --out node.pem
```

`--days` 必须为正，默认 30，有效期截到签发链最早到期时间。各角色均可重复指定 `--crl-url URI`（CRL 分发点）和 `--ocsp-url URI`（AIA 的 OCSP 地址），支持 HTTP 或 HTTPS。指定前确认节点可取得有效的[吊销证据](pki.md#吊销检查)。`issue ca` 输出完整签发链，`issue node` 和 `issue grant` 输出不含普通根的[部署链](pki.md#签发证书)。签发和验证时按角色检查[单链容量](pki.md#部署检查)。

### 角色参数组合

| 子命令 | 必要参数 | 可选权限参数 |
| --- | --- | --- |
| `issue node` | 共同参数 | 固定主题，不接受网络参数。 |
| `issue grant` | `--ipv4 IP --ipv6 IP` | `--name`、`--routes CIDRS`、`--anycast-ips IPS`、`--groups Ops,Web`。 |
| `issue ca` 身份 CA | `--name TEXT` | `--path-len`、`--signature-algorithm`。 |
| `issue ca` 集群 CA | `--name TEXT --cluster --network NAME --permit-ips V4,V6` | `--routes`、`--anycast-pools`、`--path-len`、`--signature-algorithm`。 |
| `issue ca` 站点 CA | `--name TEXT --permit-ips V4,V6` | `--permit-groups Ops,Web`、`--routes`、`--anycast-pools`、`--path-len`、`--signature-algorithm`。 |

集群 CA 的 `--path-len` 默认 1，其他下级 CA 默认 0。分组用单个逗号列表传入，格式和委派限制见[证书分组](pki.md#证书分组)。[地址分配](addressing.md#签发和分配)

## pki inspect

`--in` 接受 PEM 或 DER 编码的证书、CSR、未加密 PKCS#8 私钥或 PKIX 公钥。PEM 链只读取第一张证书。`inspect` 提取字段和指纹，CSR 签名由 `issue` 核验，证书信任链用 `verify` 核验。

结果可用 `--out` 保存。`--format text|json` 默认 text，`--fingerprint spki|certificate` 仅输出摘要。JSON 的 `groups` 和 `permitted_groups` 数组分别显示成员分组和站点 CA 委派范围，无组时省略。`crl_distribution_points` 和 `ocsp_servers` 给出证书声明的地址。

## pki verify

```sh
waysplice pki verify --root root.pem --in node.pem
peer=$(waysplice pki inspect --in node.pem --fingerprint spki)
waysplice pki verify --role grant --root root.pem --cluster-ca cluster.pem \
  --peer "$peer" --in grant.pem
```

`--root` 必须提供一张普通根。默认 `--role node` 同时检查客户端和服务端用途。`--role grant` 取 `--cluster-ca` 文件中的首张证书作为固定集群 CA，授权链以该证书结尾且仅包含它一次。

`--peer` 可选。上例用已验证的身份公钥核对授权，省略时只校验各自的链。支持 `--in`、`--out`。离线验证检查有效期、证书规范和信任链，运行时的吊销检查与宿主策略见[信任与授权](pki.md#信任与授权)。
