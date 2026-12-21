# 节点身份与离线签发

普通根直接签发集群 CA，也可直接签发节点身份或经身份中间 CA 签发。节点用身份链认证，用同钥集群授权取得双栈地址和权限。签发完全本地化，实际准入由使用证书的节点验证。[CLI](cli.md) · [完整实验](quickstart.md)

## 签发证书

可使用[客户端离线签发](client.md#ca-与证书)或 CLI。两者共用 PKCS#10 申请、PEM 证书链和 PKCS#8 密钥格式。

1. 在节点上生成私钥和 CSR，私钥留在节点。签发者通过独立渠道核对申请方的[公钥指纹](cli.md#两类指纹)，使用同一份 CSR 分别签发身份与授权。[双节点签发流程](quickstart.md#3-为两个节点签发凭据)
2. 签发者维护地址占用、签发与吊销台账。使用外部 OCSP 时将签发序列号登记给响应者。集群 CA 由根直接签发，站点 CA 必须显式获得上级允许的 IPv4 和 IPv6 范围。路由、分组和服务地址按级委派。[角色参数](cli.md#角色参数组合) · [地址分配](addressing.md#签发和分配)
3. 按下表准备凭据，可使用文件或[内联 PEM](serve-config.md#单文件配置)。`issue ca` 的输出可直接作为下一级的签发链，CA 私钥由签发者保管。

| 默认文件 | 内容与顺序 |
| --- | --- |
| `pki/root.pem` | 普通自签根 |
| `pki/node.key` | 节点 PKCS#8 私钥，可选口令，仅服务账户可读 |
| `pki/node.pem` | 节点身份叶、可选身份中间 CA |
| `pki/grant.pem` | 同钥授权叶、可选站点 CA、固定集群 CA |

### 部署检查

- 单独读取的证书链或 CSR 文件最多 4 MiB，PKCS#8 私钥文件使用单个 PEM 块，最多 64 KiB。客户端交换时还须满足[单文件限制](serve-config.md#单文件配置)。[CLI 口令选项](cli.md#密钥口令) · [客户端 CA 保管](client.md#分级签发与保管)
- 按完整 DER 分别计算，身份链最多 65,536 字节，授权链最多 65,518 字节。固定集群 CA 只在授权链末尾出现一次。[CLI 验证](cli.md#pki-verify)按角色检查单链。
- 完整的签名介绍还须为转发路径和查询签名留出空间。用 [`waysplice run --check`](cli.md#run) 检查实际部署，超限时缩短证书链或精简通告。[Mesh 帧限制](develop/mesh.md#cms-证书传输)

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

将 `signed.yml` 交还申请人，通过独立渠道发送根证书指纹。申请人在原设备的对应申请中导入，配对本机私钥。需要迁移到 CLI 时，从该设备[导出配置](client.md#导出配置)。

同钥换证可复用原 CSR 和地址。只更换证书时交付[换证 YAML](serve-config.md#单文件配置)，同时更改部署时交付签发配置。

## 身份标识

| 标识 | 来源与用途 |
| --- | --- |
| `PeerID` | 节点公钥的标准 DER SubjectPublicKeyInfo 经 SHA-256 得到，显示为 64 个小写十六进制字符。同钥换证保留该值，换钥后变化。跨集群复用公钥也可关联到同一身份。 |
| `InstanceID` | 每次 `waysplice.New` 随机生成 16 字节非零值，显示为 32 个小写十六进制字符。切换路径或在线换证时保持不变，用于[排查重复运行的实例](integration.md#排查重复地址与实例)。 |
| 证书指纹 | 对整张证书的 DER 计算 SHA-256。身份叶和授权叶各有一个，可用于[单独禁用某张证书](serve.md#证书吊销)。 |
| 证书序列号 | 与签发者一起标识一张证书。`NodeSerial` 和 `GrantSerial` 分别对应身份和授权，可核对换证结果或查询签发台账。 |

[读取指纹](cli.md#两类指纹) · [查看节点和路径](serve.md#读取状态)

## 证书分组

签发者在[集群授权](cli.md#角色参数组合)中指定成员分组。组名由 1 至 32 个 ASCII 字母或数字组成，区分大小写，最多 16 组。用半角逗号分隔，禁止空格、空项和重复。无组时省略参数。分组会随授权链和签名介绍提供给对端，适合用作[防火墙条件](serve-config.md#防火墙)。

集群 CA 可以签发任意合法分组。站点 CA 的委派范围由签发者指定，下级 CA 和成员只能取得其子集。未列出分组或没有 mesh 扩展的站点 CA 只能签发无组授权。普通根、身份链和集群 CA 证书不填分组。[Go 签发示例](../examples/pki/main.go)

## 信任与授权

节点验证身份链、授权链、公钥一致性和本地策略。中间 CA 被吊销后，实际验证路径包含它的证书均不能获得准入。更换信任根需由部署者更新配置并重启。换证后的新握手使用新凭据，旧连接继续按实际握手凭据复核。

静态入口获准接收本机授权，部署者须选择可信入口。移除入口时同步更新拨号方配置。密钥泄漏时按 `PeerID` 禁用同钥凭据。[宿主授权](integration.md#选择本机安全策略)

## Go 签发与验证

- 用 `pki.GenerateKey` 生成签名密钥，或直接提供 `crypto.Signer`。`pki.EncodeKeyPEM` 和 `pki.ParseKeyPEM` 读写单个 PKCS#8 密钥，空口令对应明文。`pki.ValidateEncryptedKeyPEM` 仅检查加密格式和参数，解锁后再用 `pki.MatchesKey` 核对证书。
- `pki.ParseCSR` 读取 PEM 或 DER 并验证申请签名。独立核对公钥后，用 `pki.ValidateGrant` 预检已验证签发链的委派范围。`pki.IssuedChain` 按证书用途组链，再用 `pki.EncodeCertificatesPEM` 编码。
- `pki.Issuer` 提供 `IssueCA`、`IssueNode` 和 `IssueGrant`。通过 `CRLURLs` 和 `OCSPURLs` 写入吊销端点。`CAProfile.MaxPathLen` 为零时只许签叶证书。`SignatureAlgorithm` 取零值时由 Go 按签发密钥选择。[站点 CA 示例](../examples/pki/main.go)
- `pki.VerifyNode` 按用途返回身份公钥指纹和验证路径。用 `cluster.CheckPinnedCA(nodes, grants)` 核对部署链中集群 CA 的位置，再将身份指纹和固定集群传入 `pki.VerifyGrant`，核验同钥授权。[节点加载与复核](integration.md#热加载与宿主授权)

### 签发端预检与交付

用 `service.InspectTemplate` 预检成员部署，直接嵌入节点时用 `waysplice.Options.ValidateDeployment`。提供双链后会核对固定集群 CA、成员公钥、授权范围和控制帧容量。另提供普通根时，验证两条链到根的签名和用途。调用者须独立确认根的可信性。

- 仅检查[双链容量](#部署检查)用 `waysplice.CheckCredentialSize`。超限可用 `errors.As` 提取 `*waysplice.SizeError`。
- 授权收窄时，`service.RestrictTemplate` 返回调整后的 YAML 和待撤回的通告、关联转发。确认后用 `InspectTemplate` 校验。
- 首次交付时填写 `service.Profile` 的 `Config`、`Root`、`Node` 和 `Grant`。仅换证时填写 `Node` 和 `Grant`。用 `profile.ExportSigned()` 生成[申请端可导入的配置](client.md#导入与换证)。[模板与其他导出方式](integration.md#预览和导出部署)

## 证书规范

对接外部 PKI 时，先用 `pki.ValidateRoot` 校验普通根。各级 CA 使用 `keyCertSign`，签署 CRL 时还需 `cRLSign`。每级基本约束独立限制下级深度。

| 角色 | 扩展密钥用途（EKU） | 身份与范围 |
| --- | --- | --- |
| 普通根 | 省略 | 自签，身份和授权链共用，省略 mesh 扩展与 IP 名称约束。 |
| 身份中间 CA | 仅 `clientAuth`、`serverAuth` | 省略 mesh 扩展与 IP 名称约束。 |
| 节点身份叶 | `clientAuth`、`serverAuth` 和[私有节点 EKU](develop/mesh.md#证书扩展编码) | 由普通根或身份中间 CA 签发。主体仅 `CN=mesh node`，密钥用途仅 `digitalSignature`。 |
| 集群 CA | 仅 `codeSigning` | 普通根直接签发。`cluster` 为真，IP 名称约束恰好允许一个 IPv4 和一个 IPv6 成员网段。 |
| 站点 CA | 仅 `codeSigning` | 从上级委派双栈范围。`cluster` 为假。 |
| 集群授权叶 | 包含 `codeSigning` | X.509 v3，与身份叶同钥。若指定密钥用途，须包含 `digitalSignature`。 |

身份叶允许的扩展为密钥用途、扩展密钥用途、基本约束、主体密钥标识、颁发者密钥标识、CRL 分发点、AIA 和 `noRevAvail`。[身份验证](../pki/pki.go)

授权叶必须含 IPv4 和原生 IPv6 两个主地址，网络名使用 1 至 128 个小写 ASCII 字母、数字、下划线、点或连字符。对接外部签发系统时核对[扩展编码与校验规则](develop/mesh.md#证书扩展编码)。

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

- [CRL](https://www.rfc-editor.org/rfc/rfc5280) 使用直属 CA 签发的完整 DER 名单，最大 16 MiB，签发者需有 `cRLSign` 用途。
- [OCSP](https://www.rfc-editor.org/rfc/rfc6960) 服务须支持 SHA-256 CertID。响应最大 256 KiB，须有 `nextUpdate`，由签发者或其直接授权的 `OCSPSigning` 响应者签名。委托响应者证书另含吊销地址时须有 `id-pkix-ocsp-nocheck`。
- [`noRevAvail`](https://www.rfc-editor.org/rfc/rfc9608) 仅用于终端证书，不能与 CRL 或 OCSP 地址并存。

[本地换证](serve.md#在线重载) · [本地拒绝名单](serve-config.md#吊销)
