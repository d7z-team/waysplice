# 节点身份、签发与证书服务

普通根签发集群 CA 或普通身份中间 CA。节点身份用于双向 TLS，集群或站点 CA 为同一公钥签发双栈地址和权限。每个证书服务绑定一个直属 CA 和完整上级链，多 CA 分别运行。[CLI 完整参考](cli.md) · [Go 接入](integration.md#嵌入证书服务)

## 签发证书

申请方保管私钥并提交 PKCS#10 CSR，签发者通过可信渠道核对 SHA-256 SPKI 指纹，再用 `pki issue` 签发。完整的根、集群及节点签发过程见[双节点快速开始](quickstart.md)，各角色的参数组合见 [issue 参考](cli.md#角色参数组合)。

```sh
# 申请方
waysplice pki keygen --out node.key
waysplice pki request --key node.key --out node.csr
waysplice pki inspect --in node.csr --fingerprint
# 签发方：HEX 为独立核对的申请方指纹，root.pem 对应已初始化的根
waysplice pki issue --ca root.pem --ca-key root.key --in node.csr \
  --approved-key HEX --crl-url https://pki.example/root.crl --out node.pem
```

签发输出叶在前的 PEM 链，普通根单独安装。给 CA 增加普通根后，作为后续签发的完整 `--ca` 链；节点授权文件只到集群 CA。`root` 自动初始化新根，其他 CA 在首次使用前执行 `init --first`，有既往历史时使用 `init --crl`。

身份、站点 CA 的路径深度默认零，集群 CA 默认一，普通根默认二。路由和服务地址委派默认空，站点只能进一步收窄上级权限。grant 签发还需同钥、有效且通过在线吊销核验的身份链；已记录主地址不得分给其他公钥。

## 信任与授权

节点使用 TLS 1.3 双向身份认证，握手后验证集群授权与本机信任策略。只有完成成员验证才允许业务收发。每条新连接重新认证；换证后新连接使用新证书，已有会话仍按握手时的凭据复核。

普通根和固定集群 CA 共同决定信任范围。节点公钥和身份链对参与 TLS 的对端可见；集群地址与路由权限在独立授权中。静态入口得到授权披露许可，须由部署者选择可信入口。退役入口时同步更新拨号方配置；密钥泄露时按 PeerID 撤权，覆盖同钥续证。[本机策略与生效范围](integration.md#选择本机安全策略)

## 证书规范

对接外部 PKI 时，在 `Auth.RootCA` 配置身份和授权链共用的普通自签根，省略 EKU，成员网段及 mesh 权限由集群 CA 声明。可用 `pki.ValidateRoot` 检查根的配置。身份中间 CA 的 EKU 恰好为 clientAuth 和 serverAuth，集群及站点 CA 的 EKU 恰好为 codeSigning。每级 CA 的基本约束独立限制下级深度；CA 使用 `keyCertSign`，证书服务还要求直属 CA 具有 `cRLSign`。集群 CA 必须由普通根直属签发。

普通根或其身份中间 CA 签发节点叶，主体仅含 `CN=mesh node`，密钥用途为 digitalSignature，扩展密钥用途为 clientAuth、serverAuth 和私有节点 EKU（mesh 扩展 OID 后接 `.1`）。`VerifyNode` 接受的 X.509 扩展为密钥用途、扩展密钥用途、基本约束、主体密钥标识、颁发者密钥标识和可选的 CRL 分发点（OID `2.5.29.31`）。TLS 链依次装入身份叶和身份中间 CA。[签发和校验 API](integration.md#热加载与宿主授权)

集群授权叶证书必须有两个 `iPAddress` SAN，分别用 4 字节编码 IPv4、16 字节编码原生 IPv6。证书中两项的顺序任意。mesh 扩展的 OID 为 `1.2.840.113556.1.8000.2554.26659.52563.57837.16539.38613.9490006.11144251`，关键性标志为 false。其 DER 值为以下 ASN.1 结构。

```asn1
MeshScope ::= SEQUENCE {
    network UTF8String,
    routedPrefixes SEQUENCE OF Prefix,
    cluster BOOLEAN,
    anycastPools SEQUENCE OF Prefix,
    anycastIPs SEQUENCE OF OCTET STRING
}
Prefix ::= SEQUENCE { address OCTET STRING, bits INTEGER }
```

网络名使用 1 至 128 个小写 ASCII 字母、数字、下划线、点或连字符。前缀地址按网络序编码，主机位置零。字段顺序固定，空列表编码为空序列。

## 签名对象 API

`pki.VerifyObjectSignature` 验证 CMS 签名、用途、域及所附证书集合，随后必须将返回的材料交给 `pki.VerifyObjectSigner` 验证身份和授权链、核对同一公钥，再应用宿主信任策略和业务有效期。独立验签用法见[可执行 Go 示例](../pki/example_test.go)。

本机身份链与授权链合计受 24 KiB 凭据预算约束，完整签名介绍另有 44 KiB 上限。`pki.CheckObjectSize` 可提前检查，超限返回 `pki.ErrDocumentTooLarge`；创建节点、换证及更新通告均可能因材料过大失败。

## 证书服务

```sh
waysplice pki serve --ca issuer-chain.pem --key issuer.key --state ./issuer-state \
  --listen 127.0.0.1:8081 --retire-delay 1h
```

服务监听数字回环地址。集群节点通过 mesh 到同机监听的 TCP 映射访问 HTTP；外部入口由 HTTPS 反代承载，正常验证 IP SAN 或域名。多个入口指向同一逻辑服务，反代去掉外部路径前缀。[转发配置](serve-config.md#端口转发) · [节点多入口配置](serve-config.md#在线续约)

签发时重复传入 `--crl-url`，将直属签发者的完整 CRL URI 写进 Go 的 `x509.Certificate.CRLDistributionPoints`，即 RFC 5280 的 `cRLDistributionPoints`（OID `2.5.29.31`）。例如 `http://10.13.0.10:8080/v1/crls/CA证书指纹` 和 `https://pki.example/v1/crls/CA证书指纹`。[指纹获取方法](cli.md#两类指纹)

扩展可省略；强制验证部署的每张非根证书须有外部 HTTPS 恢复入口。CA 自身的分发点属于上级，有历史的 CA 初始化时提供它自己签署的完整 CRL，新 CA 则显式声明 `init --first`。[RFC 5280 §4.2.1.13](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13)

状态目录记录本地签发、续约、确认和吊销，不保存私钥。CLI 与服务可共用本地目录。Unix 目录权限须为 0700；服务用户需能写入目录，节点需能替换自己的 PEM 文件。备份完整状态目录和外部私钥。历史损坏或不完整时应从完整备份恢复；已有 CA 用完整 CRL 初始化，验签正确的过期基线也可使用。

## 续约与撤权

直属有效且未吊销叶默认可同钥、同主题、同权限续约，持续到撤权或 CA 链到期。两张叶在有效期约三分之二时分别续约，新时长沿用原证书时长并截到整链最早到期；CA 换证由管理员处理。

同一旧证书的重试返回同一后继。节点安装新证书后提交签名确认，确认失败继续使用新证书并单独重试，重启也会补确认。确认后默认等待一小时，以 `superseded`（4）发布旧证书撤销；未确认旧证书保留到自然到期。退役可能关闭仍绑定旧凭据的长连接。[恢复状态与处理](serve.md#在线续约恢复)

```sh
waysplice pki revoke --ca issuer-chain.pem --key issuer.key --state ./issuer-state --cert old.pem --out list.der
waysplice pki status --ca issuer-chain.pem --state ./issuer-state
```

`status` 仅需公开 CA 链，也可读取已过期 CA 的历史。`revoke` 覆盖直属序列号及已记录后继，CA 由直属上级吊销。`issue --replace old.pem` 用于同 CA、用途、公钥的人工替换，可显式调整权限，安装确认后退役前驱；后继须先确认才能继续替换或续约。外部未登记的后继需另行撤销。[命令参数](cli.md#pki-revoke)

完整 CRL 默认有效 30 天，剩余 7 天刷新，保留撤销历史；DER 上限 16 MiB，达到容量需轮换 CA。HTTP 新鲜期最长 60 秒且不超过 `nextUpdate`，支持 ETag、Last-Modified 和条件请求。节点遵循 HTTP 缓存；强制模式下 CRL 失效且外部入口不可用时拒绝配对。[节点缓存规则](serve-config.md#吊销)

`pki.ParseFullCRL` 校验结构与签名，`pki.ParseCRLUpdate` 检查编号递增及完整撤权历史，调用方另行检查时间窗口。`pki.RevocationIndex` 按签发者和序列号查询。[CRL API 示例](../examples/pki/main.go)

## 证书服务 HTTP API

节点自动调用以下接口；嵌入服务使用 `Store.Handler()`，部署者负责入口 HTTPS、请求超时及维护任务。[Go 服务生命周期](integration.md#嵌入证书服务)

| 请求 | 成功响应 |
| --- | --- |
| `POST /v1/challenge` | 200，JSON 字符串，单次挑战有效两分钟。 |
| `POST /v1/renew/identity` | 200，身份叶及普通中间 CA 的 PEM 链。尚未到续约窗口时返回当前证书。 |
| `POST /v1/renew/grant` | 200，授权叶到集群 CA 的 PEM 链。 |
| `POST /v1/confirm/{role}` | 200，JSON `{}`，确认当前凭据已安装，重复确认幂等。role 为 `identity` 或 `grant`。 |
| `GET /v1/crls/{fingerprint}` | 200，`application/pkix-crl` 完整 DER CRL；条件命中可返回 304。指纹为本服务直属 CA 证书 DER 的 SHA-256 小写十六进制。 |

续约和确认请求为 `application/json`，字段 `node`、`target` 是叶在前的 DER 证书数组，`csr` 是签名 PKCS#10 DER；字节以标准 Base64 编码。身份请求的两条链相同；授权请求的 `node` 为身份链、`target` 为授权链。每条链最多 16 张证书，请求体最大 128 KiB。

自建客户端的 CSR 只含一个绑定扩展，OID 为上述 mesh 扩展 OID 后接 `.2`。扩展值是 DER SEQUENCE，依次为三个 ASN.1 字符串 `action`、`role`、`challenge`，以及四个 32 字节 OCTET STRING `issuer`、`authority`、`node`、`target`。`action` 为 `renew` 或 `confirm`，`role` 为 `identity` 或 `grant`；后四项分别为直属 CA、身份普通根或授权集群 CA、当前身份叶、目标叶的 DER SHA-256。使用当前节点私钥签署 CSR；链须同钥、有效且未吊销。

同一次挑战和提交使用同一入口，重试时取得新挑战。临时失败可换入口，明确拒绝后停止切换。服务错误使用纯文本；400 表示请求格式错误，403 表示证明、挑战或权限拒绝，404 表示角色、CA 或路径不存在，409 表示无法延长或后继尚未确认，429 表示容量不足，503 表示暂时不可用。续约、确认和挑战响应使用 `no-store`。
