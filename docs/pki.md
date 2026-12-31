# 节点身份与离线签发

节点用身份链认证，用集群授权取得双栈地址和权限。两条链必须绑定同一公钥并归于同一普通根。签发可离线完成，实际准入由各节点验证。[CLI](cli.md) · [双节点示例](quickstart.md)

## 签发证书

可使用[客户端离线签发](client.md#ca-与证书)或 CLI。两者共用 PKCS#10 申请、PEM 证书链和 PKCS#8 密钥格式。

1. 在节点上生成私钥和 CSR，私钥留在节点。签发者通过独立渠道核对申请方的[公钥指纹](cli.md#两类指纹)，使用同一份 CSR [签发身份与授权](quickstart.md#3-为两个节点签发凭据)。
2. 签发者按[委派范围分配地址](addressing.md#签发和分配)，记录占用、签发和吊销情况。使用外部 OCSP 时将签发序列号登记给响应者。
3. 按下表将凭据部署为文件或[内联 PEM](serve-config.md#单文件配置)。签发者保管 CA 私钥和含根的[完整签发链](cli.md#pki-issue)。

| 默认文件 | 内容与顺序 |
| --- | --- |
| `pki/root.pem` | 普通自签根 |
| `pki/node.key` | 节点 PKCS#8 私钥，可选口令，仅服务账户可读 |
| `pki/node.pem` | 节点身份叶、可选身份中间 CA |
| `pki/grant.pem` | 同钥授权叶、可选站点 CA、固定集群 CA |

### 部署检查

- CSR 或证书链输入文件各限 4 MiB。每个 CSR 文件只放一份申请，证书链按上表顺序拼接 PEM 块。PKCS#8 私钥文件使用单个 PEM 块，最多 64 KiB。[单文件配置限制](serve-config.md#单文件配置) · [CLI 口令选项](cli.md#密钥口令) · [客户端 CA 保管](client.md#分级签发与保管)
- [`pki verify`](cli.md#pki-verify) 按完整 DER 检查单链。身份链最多 65,536 字节，授权链最多 65,510 字节，包含末尾的固定集群 CA。
- 用 [`waysplice run --check`](cli.md#run) 检查两条证书链和通告能否一起装入[签名介绍](develop/mesh.md#签名介绍与查询)。超限时缩短证书链或精简通告。

### 交付客户端配置

[客户端创建申请](client.md#导入与换证)时，私钥留在申请设备。将收到的 CSR 保存为 `client.csr`，用 `waysplice pki inspect --in client.csr --fingerprint spki` 读取公钥指纹。通过独立渠道向申请人核对后，把确认的值赋给 `peer`。

下面沿用[实验签发者](quickstart.md#2-创建签发者)。在签发目录保存以下内容为 [`node.yml`](serve-config.md#单文件配置)，将入口换为可信节点的实际地址。

```yaml
interface: {mode: vpn}
transport: {listen: {automatic: true}}
static_peers: [udp://192.0.2.1:4242]
```

使用新的 `pki/` 目录和输出文件名，将示例中的双栈主地址换成分配给该成员的空闲地址。

```sh
mkdir pki
cp root.pem pki/root.pem
waysplice pki issue node --ca root.pem --ca-key root.key --in client.csr \
  --approved-key "$peer" --out pki/node.pem
waysplice pki issue grant --ca cluster.pem --ca-key cluster.key --in client.csr \
  --approved-key "$peer" --ipv4 10.13.0.3 --ipv6 fd13::3 --out pki/grant.pem
waysplice config export -c node.yml --out signed.yml
waysplice pki inspect --in pki/root.pem --fingerprint certificate
```

将 `signed.yml` 交还申请人，通过独立渠道发送根证书指纹。两位管理员[分别签发](client.md#分别签发)时，可直接交付各自的 PEM 文件。同钥换证可复用原 CSR 和地址。[导入与换证](client.md#导入与换证)

## 身份标识

| 标识 | 来源与用途 |
| --- | --- |
| `PeerID` | 节点公钥的标准 DER SubjectPublicKeyInfo 经 SHA-256 得到，显示为 64 个小写十六进制字符。同钥换证保留该值，换钥后变化。跨集群复用公钥也可关联到同一身份。 |
| `InstanceID` | 每次 `waysplice.New` 随机生成 16 字节非零值，显示为 32 个小写十六进制字符。切换路径或在线换证时保持不变，用于[排查重复运行的实例](integration.md#排查重复地址与实例)。 |
| 证书指纹 | 对整张证书的 DER 计算 SHA-256。身份叶和授权叶各有一个，可用于[单独禁用某张证书](serve.md#证书吊销)。 |
| 证书序列号 | 与签发者一起标识一张证书。`NodeSerial` 和 `GrantSerial` 分别对应身份和授权，可核对换证结果或查询签发台账。 |

[读取指纹](cli.md#两类指纹) · [查看节点和路径](serve.md#读取状态)

## 拓扑查询权限

[网络拓扑](serve.md#网络拓扑)查询权限默认关闭，须由集群 CA 直接写入成员授权。可通过 [CLI](cli.md#角色参数组合) 或[客户端](client.md#创建集群与添加成员)签发。

撤权时换发并加载普通授权。要让其他节点也拒绝旧授权，须[吊销](#吊销检查)旧证书并更新吊销信息，或在这些节点上配置拒绝名单。

## 证书分组

成员分组由签发者写入[集群授权](cli.md#角色参数组合)，随授权链和签名介绍提供给对端。组名由 1 至 32 个 ASCII 字母或数字组成，区分大小写，每张证书最多 16 组，不能重复。按组开放服务还需在接收端配置[防火墙规则](serve-config.md#防火墙)。

集群 CA 可以签发任意合法分组。站点 CA 的委派范围由签发者指定，下级 CA 和成员只能取得其子集。未列出分组或没有 mesh 扩展的站点 CA 只能签发无组授权。普通根、身份链和集群 CA 证书不填分组。[Go 签发示例](../examples/pki/main.go)

## 信任与授权

节点验证身份链、授权链、公钥一致性和本地策略。中间 CA 被吊销后，实际验证路径包含它的证书均不能获得准入。更换信任根需由部署者更新配置并重启。换证后的新握手使用新凭据，旧连接继续按实际握手凭据复核。

只向可信入口披露本机授权。要同时限定入口地址和身份，可[固定上游](serve.md#固定上游)。密钥泄漏时按 `PeerID` 禁用同钥凭据。[宿主授权](integration.md#选择本机安全策略)

## Go 签发与验证

按[站点 CA 示例](../examples/pki/main.go)创建 `pki.Issuer`。

1. 用 `pki.ParseCSR` 验证申请签名，再独立核对申请人身份和公钥指纹。
2. 用 `pki.ValidateGrant` 预检已验证签发链的委派范围，签发后用 `pki.IssuedChain` 按用途组链。
3. 用 `pki.VerifyNode` 取得身份公钥指纹，调用 `cluster.CheckPinnedCA(nodes, grants)` 核对集群 CA 的位置，将指纹和固定集群传入 `pki.VerifyGrant` 核验同钥授权。[加载与复核](integration.md#热加载与宿主授权)

### 签发端预检与交付

用 `service.InspectClusterTemplate(data, cluster)` 预检[共享模板](serve-config.md#集群配置模板)。选定成员后，用 `service.InspectTemplate(profile, cluster, member)` 校验实际地址和授权。直接嵌入节点时用 `waysplice.Options.ValidateDeployment`。

签发后传入身份链和授权链，核对固定集群 CA、成员公钥、授权范围和控制帧容量。传入独立确认过的普通根时，还会验证两条链到根的签名和用途。

- [分别签发](client.md#分别签发)时用 `waysplice.CheckCredentialSize` 检查单链容量，另一条传 `nil`。超限可用 `errors.As` 提取 `*waysplice.SizeError`。
- 授权收窄时，`service.RestrictTemplate` 返回调整后的 YAML 和待撤回的通告、关联转发。确认后用 `InspectTemplate` 校验。
- 用 `profile.ExportSigned()` 生成[签发配置或换证 YAML](serve-config.md#单文件配置)。仅换证时省略 `Config`。[模板与其他导出方式](integration.md#预览和导出部署)

## 证书规范

对接外部 PKI 时，先用 `pki.ValidateRoot` 校验普通根。各级 CA 使用 `keyCertSign`，签署 CRL 时还需 `cRLSign`。每级基本约束独立限制下级深度。

| 角色 | 扩展密钥用途（EKU） | 身份与范围 |
| --- | --- | --- |
| 普通根 | 省略 | 自签，身份和授权链共用，省略 mesh 扩展与 IP 名称约束。 |
| 身份中间 CA | 仅 `clientAuth`、`serverAuth` | 省略 mesh 扩展与 IP 名称约束。 |
| 节点身份叶 | `clientAuth`、`serverAuth` 和[私有节点 EKU](../pki/pki.go) | 由普通根或身份中间 CA 签发。主体仅 `CN=mesh node`，密钥用途仅 `digitalSignature`。 |
| 集群 CA | 仅 `codeSigning` | 普通根直接签发。`cluster` 为真，IP 名称约束恰好允许一个 IPv4 和一个 IPv6 成员网段。 |
| 站点 CA | 仅 `codeSigning` | 从上级委派双栈范围。`cluster` 为假。 |
| 集群授权叶 | 包含 `codeSigning` | X.509 v3，与身份叶同钥。若指定密钥用途，须包含 `digitalSignature`。 |

身份叶允许的扩展为密钥用途、扩展密钥用途、基本约束、主体密钥标识、颁发者密钥标识、CRL 分发点、AIA 和 `noRevAvail`。[身份验证](../pki/pki.go)

授权叶的 SAN 中须有 IPv4 和原生 IPv6 主地址各一个，顺序任意。网络名使用 1 至 128 个小写 ASCII 字母、数字、下划线、点或连字符。[Mesh 扩展定义](../pki/identity.go)

## 签名对象 API

`pki.SignObject` 生成带完整证书集合的 CMS。`pki.VerifyObjectSignature` 验证 CMS 签名、用途、域及所附证书集合，随后必须将返回的材料交给 `pki.VerifyObjectSigner` 验证身份和授权链、核对同一公钥，再应用宿主信任策略和业务有效期。独立验签用法见[可执行 Go 示例](../pki/example_test.go)。

自定义 CMS 对象用 `pki.CheckObjectSize(network, kind, body, cert, limit)` 按最大签名长度预检。上限取调用方预算与 `pki.MaxDocument`（64 KiB）的较小值。超限可用 `errors.Is(err, pki.ErrDocumentTooLarge)` 判断。

## 吊销检查

[签发时](cli.md#pki-issue)可为每张非根证书指定直属签发者的 CRL 分发点和 OCSP 地址。节点通过宿主网络访问这些地址。HTTPS 使用系统信任根。签发和离线预检只处理本地材料。

| 证书声明 | 节点准入 |
| --- | --- |
| 无地址 | 只校验证书链、授权和本地策略。离线工具为此类终端证书写入非关键的 `noRevAvail`。 |
| 仅 OCSP 或 CRL | 按声明检查，可使用仍在签名有效期内的缓存。 |
| 两者都有 | 优先复用新鲜证据，再查询 OCSP。响应未知或不可用时尝试完整 CRL。 |

身份链和授权链逐级检查至普通根之前，包含中间 CA。已确认吊销始终拒绝。声明了地址却没有可用证据时，依赖这条路径的准入失败。信任根由部署方直接更换。

- [CRL](https://www.rfc-editor.org/rfc/rfc5280) 下载端点须返回直属 CA 签发的完整 DER 名单，最大 16 MiB，签发者需有 `cRLSign` 用途。
- [OCSP](https://www.rfc-editor.org/rfc/rfc6960) 服务须支持 SHA-256 CertID。响应最大 256 KiB，须有 `nextUpdate`，由签发者或其直接授权的 `OCSPSigning` 响应者签名。委托响应者证书另含吊销地址时须有 `id-pkix-ocsp-nocheck`。
- [`noRevAvail`](https://www.rfc-editor.org/rfc/rfc9608) 仅用于终端证书，不能与 CRL 或 OCSP 地址并存。

[本地换证](serve.md#在线重载) · [本地拒绝名单](serve-config.md#吊销)
