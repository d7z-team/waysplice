# 节点身份、签发与证书服务

普通根签发身份 CA 和集群 CA；节点用身份链认证，用同钥集群授权取得双栈地址和权限。签发完全本地化，实际准入由使用证书的节点验证。[CLI](cli.md) · [完整实验](quickstart.md)

## 签发证书

```sh
waysplice pki keygen --out node.key
waysplice pki request --key node.key --out node.csr
waysplice pki inspect --in node.csr --fingerprint spki
waysplice pki issue node --ca root.pem --ca-key root.key --in node.csr \
  --approved-key HEX --crl-url https://pki.example/root/v1/crl --out node.pem
```

HEX 必须由签发者独立核对。身份与授权可任意顺序签发，grant 不需要先取得身份。CRL URI 只签入扩展，服务可以尚未上线；签发端不查询上级吊销状态。

CA 私钥可用 `keygen --password-stdin` 加密保存；后续命令的口令来源见 [CLI 参考](cli.md#密钥口令)。

输出为叶在前的 PEM 链，普通根单独安装；授权文件止于集群 CA。普通根自动初始化，其他全新 CA 使用 `init --first`。集群 CA 默认允许一层下级 CA，身份和站点 CA 默认不允许下级 CA，根默认两层。网段、路由和服务地址不得超出上级委派。[角色参数](cli.md#角色参数组合)

## 信任与授权

节点验证身份链、授权链、公钥一致性和本地策略。中间 CA 被吊销后，实际验证路径包含它的证书均不能获得准入；固定根的撤信任由部署者更新配置。每次新连接重新认证；新握手使用新凭据，旧连接继续按实际握手凭据复核。

静态入口获准接收本机授权，部署者须选择可信入口。移除入口时同步更新拨号方配置；密钥泄漏用 PeerID 拒绝规则覆盖同钥材料。[宿主授权](integration.md#选择本机安全策略)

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
  --listen 127.0.0.1:8081
```

每个服务只管理一个直属 CA。默认回环 HTTP，通过 mesh 映射或 HTTPS 反代公开；也可显式指定数字监听地址和 `--tls-cert/--tls-key`。多个入口必须连接同一逻辑状态；反代去掉配置的外部前缀。

签发时的 `--crl-url` 填写完整分发地址，例如 `http://10.13.0.10:8080/v1/crl`、`https://pki.example/root/v1/crl`。CA 自身的分发点属于它的上级。严格准入需要整链有效 CRL，可使用本地文件、可用缓存、mesh HTTP 或宿主 HTTPS；不硬性要求特定入口形式。

本地日志记录签发、唯一续约后继、撤权和公钥禁用；CRL 是派生发布快照，其过期不会使本地历史失效。私钥由调用方保管，Unix 状态目录使用 0700。备份完整目录与私钥；单张 CRL 无法恢复签发清单和续约关系。外部接管用完整 inventory，含签发清单、续约映射、公钥禁用和撤权基线。同钥同主体换证使用 `rebind` 沿用历史。[管理参数](cli.md#pki-init)

## 续约与撤权

两张叶分别在有效期约三分之二时同钥、同主题、同权限续约，时长沿用原证书并截到签发链最早到期。直属服务仅检查登记目标、持钥证明和自己的本地状态，不依赖另一条链或上级服务在线。

每个目标最多一个持久后继，重复请求返回同一结果；旧叶过期后仍能补取已签结果，未有后继的过期叶须人工重新批准。新旧证书自然重叠至各自到期，提前停用须显式吊销。客户端先验证并持久保存候选，再在整套凭据通过准入后激活，另一角色暂时不可用不丢失结果。

```sh
waysplice pki revoke --ca issuer-chain.pem --key issuer.key --cert old.pem --out list.der
waysplice pki revoke --ca issuer-chain.pem --key issuer.key --cert old.pem --successors --out list.der
waysplice pki revoke --ca issuer-chain.pem --key issuer.key --peer HEX --reason 1 --out list.der
```

单证书吊销不隐式影响后继；`--successors` 明确扩展范围；`--peer` 覆盖本 CA 的同钥材料并禁止继续签发续约。`unblock` 只允许未来签发，不撤回旧序列号吊销。CA 由直属上级吊销。人工改权使用新签发，完成安装后明确停用旧授权。[恢复状态](serve.md#在线续约恢复)

CRL 默认有效 30 天，剩余 7 天刷新，DER 上限 16 MiB。到期证书可从在线快照清理，完整撤权历史保存在本地日志。使用方保留已知撤权事实和版本，清理条目不会恢复仍有效的旧材料。`pki serve` 发布的 HTTP 新鲜期最长 60 秒且不超过签名期限；支持 ETag 和条件请求。[消费缓存](serve-config.md#吊销)

## 证书服务 HTTP API

| 请求 | 成功响应 |
| --- | --- |
| `POST /v1/renew` | JSON：`chain` 为叶在前的 DER 数组，`renew_after` 为下次续约窗口。未到窗口返回原证书。 |
| `GET /v1/crl` | `application/pkix-crl` 完整 DER CRL，支持 304。 |

续约请求为 JSON `{ "csr": "BASE64" }`，使用 `pki/renewal.NewRequest(key, issuerDER, targetDER)` 构建。CSR 仅有一个绑定扩展，OID 为 mesh 扩展 OID 后接 `.2`；DER SEQUENCE 依次为 INTEGER 版本 1、字符串 `waysplice-renew`、32 字节直属 CA 证书摘要和32 字节登记目标证书摘要。CSR 公钥必须匹配目标。

请求上限 128 KiB；重放不能新增第二个后继。400 为编码错误，403 为证明或撤权拒绝，409 为无后继的过期目标或无法延长，429 为容量限制，503 为临时不可用。客户端只对临时失败切换入口。续约响应使用 `no-store`。
