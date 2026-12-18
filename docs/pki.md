# 节点身份与离线签发

普通根直接签发集群 CA，也可直接签发节点身份或经身份中间 CA 签发。节点用身份链认证，用同钥集群授权取得双栈地址和权限。签发完全本地化，实际准入由使用证书的节点验证。[CLI](cli.md) · [完整实验](quickstart.md)

## 签发证书

1. 在节点上生成私钥和 CSR。签发者通过独立渠道核对申请方的[公钥指纹](cli.md#两类指纹)，使用同一份 CSR 分别签发身份与授权。[双节点签发流程](quickstart.md#3-为两个节点签发凭据)
2. 签发者维护地址占用、签发与吊销台账。使用外部 OCSP 时将签发序列号登记给响应者。集群 CA 由根直接签发，站点 CA 必须显式获得上级允许的 IPv4 和 IPv6 范围。路由、分组和服务地址按级委派。[角色参数](cli.md#角色参数组合) · [地址分配](addressing.md#签发和分配)
3. 在节点部署下列文件。`issue ca` 的输出可直接作为下一级的签发链，CA 私钥由签发者保管。

| 默认文件 | 内容与顺序 |
| --- | --- |
| `pki/root.pem` | 普通自签根 |
| `pki/node.key` | 节点明文 PKCS#8 私钥，限制为服务账户可读 |
| `pki/node.pem` | 节点身份叶、可选身份中间 CA |
| `pki/grant.pem` | 同钥授权叶、可选站点 CA、固定集群 CA |

由客户端创建申请时，私钥留在申请设备。签发者交付[签发结果包](client.md#导入与换证)，通过独立渠道提供普通根的证书指纹供导入方核对。

私钥文件为单个 PEM 块，上限 64 KiB。CA 私钥可[加密保存](cli.md#密钥口令)。加密格式使用 PBES2、PBKDF2-HMAC-SHA256、16 字节盐和 AES-256-CBC。生成时迭代 600,000 次，读取时接受 600,000 至 2,000,000 次。

## 身份标识

| 标识 | 来源与用途 |
| --- | --- |
| `PeerID` | 节点公钥的标准 DER SubjectPublicKeyInfo 经 SHA-256 得到，显示为 64 个小写十六进制字符。同钥换证保留该值，换钥后变化。跨集群复用公钥也可关联到同一身份。 |
| `InstanceID` | 每次 `waysplice.New` 随机生成 16 字节非零值，显示为 32 个小写十六进制字符。切换路径或在线换证时保持不变，用于[排查重复运行的实例](integration.md#排查重复地址与实例)。 |
| 证书指纹 | 对整张证书的 DER 计算 SHA-256。身份叶和授权叶各有一个，可用于[单独禁用某张证书](serve.md#证书吊销)。 |
| 证书序列号 | 与签发者一起标识一张证书。`NodeSerial` 和 `GrantSerial` 分别对应身份和授权，可核对换证结果或查询签发台账。 |

[读取指纹](cli.md#两类指纹) · [查看节点和路径](serve.md#读取状态)

## 证书分组

签发者在集群授权中指定成员分组，例如 `issue grant --groups Ops,Web`。组名由 1 至 32 个 ASCII 字母或数字组成，区分大小写，最多 16 组。用半角逗号分隔，禁止空格、空项和重复。无组时省略参数。分组会随授权链和签名介绍提供给对端，适合用作[防火墙条件](serve-config.md#防火墙)。

集群 CA 可以签发任意合法分组。站点 CA 用 `issue ca --permit-groups Ops,Web` 指定可委派的集合，下级 CA 和成员都只能取得其子集。未列出分组或没有 mesh 扩展的站点 CA 只能签发无组授权。普通根、身份链和集群 CA 证书不填分组。[Go 签发示例](../examples/pki/main.go)

## 信任与授权

节点验证身份链、授权链、公钥一致性和本地策略。中间 CA 被吊销后，实际验证路径包含它的证书均不能获得准入。更换信任根需由部署者更新配置并重启。换证后的新握手使用新凭据，旧连接继续按实际握手凭据复核。

静态入口获准接收本机授权，部署者须选择可信入口。移除入口时同步更新拨号方配置。密钥泄漏时按 `PeerID` 禁用同钥凭据。[宿主授权](integration.md#选择本机安全策略)

## Go 签发与验证

- 用 `pki.GenerateKey` 或已有的 `crypto.Signer` 签发。`pki.EncodeKeyPEM` 和 `pki.ParseKeyPEM` 读写单个 PKCS#8 密钥，空口令对应明文。
- `pki.Issuer` 提供 `IssueCA`、`IssueNode` 和 `IssueGrant`。通过 `CRLURLs` 和 `OCSPURLs` 写入吊销端点。`CAProfile.MaxPathLen` 为零时只许签叶证书。`SignatureAlgorithm` 取零值时由 Go 按签发密钥选择。[站点 CA 示例](../examples/pki/main.go)
- `pki.VerifyNode` 按用途返回身份公钥指纹和验证路径。将该指纹和固定集群传入 `pki.VerifyGrant`，核验同钥授权。[节点加载与复核](integration.md#热加载与宿主授权)

## 证书规范

对接外部 PKI 时，先用 `pki.ValidateRoot` 校验普通根。各级 CA 使用 `keyCertSign`，签署 CRL 时还需 `cRLSign`。每级基本约束独立限制下级深度。

| 角色 | 扩展密钥用途（EKU） | 身份与范围 |
| --- | --- | --- |
| 普通根 | 省略 | 自签，身份和授权链共用，省略 mesh 扩展与 IP 名称约束。 |
| 身份中间 CA | 仅 `clientAuth`、`serverAuth` | 省略 mesh 扩展与 IP 名称约束。 |
| 节点身份叶 | `clientAuth`、`serverAuth` 和私有节点 EKU（下述 OID 后接 `.1`） | 由普通根或身份中间 CA 签发。主体仅 `CN=mesh node`，密钥用途仅 `digitalSignature`。 |
| 集群 CA | 仅 `codeSigning` | 普通根直接签发。`cluster` 为真，IP 名称约束恰好允许一个 IPv4 和一个 IPv6 成员网段。 |
| 站点 CA | 仅 `codeSigning` | 从上级委派双栈范围。`cluster` 为假。 |
| 集群授权叶 | 包含 `codeSigning` | X.509 v3，与身份叶同钥。若指定密钥用途，须包含 `digitalSignature`。 |

`VerifyNode` 接受的身份叶扩展为密钥用途、扩展密钥用途、基本约束、主体密钥标识、颁发者密钥标识、CRL 分发点、AIA 和 `noRevAvail`。

授权叶必须有两个 `iPAddress` SAN，分别为 4 字节 IPv4 和 16 字节原生 IPv6，顺序任意。mesh 扩展的 OID 为 `1.2.840.113556.1.8000.2554.26659.52563.57837.16539.38613.9490006.11144251`，关键性标志为 false。其 DER 值如下。

```asn1
MeshScope ::= SEQUENCE {
    network UTF8String,
    routedPrefixes SEQUENCE OF Prefix,
    cluster BOOLEAN,
    anycastPools SEQUENCE OF Prefix,
    anycastIPs SEQUENCE OF OCTET STRING,
    groups IA5String OPTIONAL
}
Prefix ::= SEQUENCE { address OCTET STRING, bits INTEGER }
```

网络名使用 1 至 128 个小写 ASCII 字母、数字、下划线、点或连字符。前缀地址按网络序编码，主机位置零。字段顺序固定，空列表编码为空序列。`groups` 按组名 ASCII 升序拼接，以半角逗号分隔，无组时省略该字段。

## 签名对象 API

`pki.VerifyObjectSignature` 验证 CMS 签名、用途、域及所附证书集合，随后必须将返回的材料交给 `pki.VerifyObjectSigner` 验证身份和授权链、核对同一公钥，再应用宿主信任策略和业务有效期。独立验签用法见[可执行 Go 示例](../pki/example_test.go)。

本机身份链、授权链和授权叶的签发者名称（`RawIssuer`）合计受 24 KiB 凭据预算约束，完整签名介绍另有 44 KiB 上限。`pki.CheckObjectSize` 可提前检查，超限返回 `pki.ErrDocumentTooLarge`。创建节点、换证及更新通告均可能因材料过大失败。

## 吊销检查

为每张非根证书独立指定其直属签发者的地址。`--crl-url` 写入 CRL Distribution Points，`--ocsp-url` 写入 AIA 的 OCSP 访问方法。地址可重复指定，均由宿主网络访问。HTTPS 使用系统信任根。签发和离线预检只处理本地材料。

| 证书声明 | 节点准入 |
| --- | --- |
| 无地址 | 只校验证书链、授权和本地策略。离线工具为此类终端证书写入非关键的 `noRevAvail`。 |
| 仅 OCSP 或 CRL | 按声明检查，可使用仍在签名有效期内的缓存。 |
| 两者都有 | 优先复用新鲜证据，再查询 OCSP。响应未知或不可用时尝试完整 CRL。 |

身份链和授权链逐级检查至普通根之前，包含中间 CA。已确认吊销始终拒绝。声明了地址却没有可用证据时，依赖这条路径的准入失败。信任根由部署方直接更换。

- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) 定义 CRL 验证，[RFC 10007](https://www.rfc-editor.org/rfc/rfc10007) 明确了 `cRLSign` 的要求。节点接收直属 CA 签发的完整 DER 名单，最大 16 MiB，检查签名、用途、时间和编号。
- [RFC 6960](https://www.rfc-editor.org/rfc/rfc6960) 定义 OCSP，[RFC 9919](https://www.rfc-editor.org/rfc/rfc9919) 给出轻量配置。请求使用 SHA-256 CertID，编码后 URL 最长 255 字节时使用 GET，更长时使用 POST。响应须有 `nextUpdate`，由签发者或其直接授权的 `OCSPSigning` 响应者签名。委托响应者宜使用短期证书。如果其证书另含吊销地址，须有 `id-pkix-ocsp-nocheck` 扩展，否则节点继续尝试其他来源。
- [RFC 9608](https://www.rfc-editor.org/rfc/rfc9608) 的 `noRevAvail` 仅用于终端证书，不能与 CRL 或 OCSP 地址并存。

[本地换证](serve.md#在线重载) · [本地拒绝名单](serve-config.md#吊销)
