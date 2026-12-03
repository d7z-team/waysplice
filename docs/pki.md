# 节点身份、签发与证书服务

普通根签发集群 CA 或普通身份中间 CA。节点身份用于 TLS；集群或站点 CA 为同一公钥签发双栈地址和权限。每个证书服务绑定一个直属 CA 和完整上级链，多 CA 分别运行。[握手](mesh.md#tls-与成员身份) · [Go 示例](../examples/pki/main.go)

## 签发证书

申请方保管私钥并提交 PKCS#10 CSR，签发者通过可信渠道核对 `-approved-key` 的 SHA-256 SPKI 指纹。以下本机实验需要 OpenSSL；临时 HTTPS 仅用于让签发端核验身份撤权状态。

```sh
lab=$(mktemp -d)
go build -o "$lab/waysplice" ./cmd/waysplice
(
  set -eu
  cd "$lab"
  ./waysplice pki keygen -out root.key
  ./waysplice pki root -key root.key -name "Identity Root" -out root.pem
  ./waysplice pki crl -ca root.pem -key root.key -out root.crl
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext 'subjectAltName=IP:127.0.0.1' -keyout https.key -out https.pem
  export SSL_CERT_FILE="$lab/https.pem"
  openssl s_server -quiet -accept 127.0.0.1:18443 -cert https.pem -key https.key -WWW > https.log 2>&1 &
  https_pid=$!
  trap 'kill "$https_pid" 2>/dev/null || true' EXIT
  ./waysplice pki keygen -out ca.key
  ./waysplice pki request -key ca.key -out ca.csr
  ./waysplice pki issue -role ca -cluster -network demo -name "Demo Cluster" \
    -permit-ips 10.13.0.0/24,fd13::/64 -ca root.pem -ca-key root.key -in ca.csr \
    -approved-key "$(./waysplice pki inspect -in ca.csr -fingerprint)" -out ca.pem
  cat ca.pem root.pem > ca-chain.pem
  ./waysplice pki init -ca ca-chain.pem -key ca.key -first
  n=0
  for name in alice bob; do
    n=$((n + 1))
    ./waysplice pki keygen -out "$name.key"
    ./waysplice pki request -key "$name.key" -out "$name.csr"
    id=$(./waysplice pki inspect -in "$name.csr" -fingerprint)
    ./waysplice pki issue -role node -ca root.pem -ca-key root.key -in "$name.csr" \
      -crl-url https://127.0.0.1:18443/root.crl -approved-key "$id" -days 7 -out "$name.pem"
    ./waysplice pki issue -role grant -identity "$name.pem" -ca ca-chain.pem -ca-key ca.key \
      -in "$name.csr" -approved-key "$id" -ipv4 "10.13.0.$n" -ipv6 "fd13::$n" -days 7 -out "$name.grant"
    ./waysplice pki verify -root root.pem -peer "$id" -in "$name.pem"
    ./waysplice pki verify -role grant -root root.pem -cluster-ca ca.pem -peer "$id" -in "$name.grant"
  done
)
```

`keygen` 支持 `ed25519`、`p256`、`rsa`、`ml-dsa-44`，输出 PKCS#8。加 `-password-file` 可加密密钥；`root/request/issue/init/serve/revoke/crl` 使用同一参数读取口令。`inspect -fingerprint` 取得 SPKI 指纹。

`root` 自动初始化新 CA 的状态；其他 CA 首次使用前显式 `init -first` 或 `init -crl current.der`。默认目录为 `.waysplice/issuers/CA指纹`，可用 `-state` 指定。所有本地签发、续约和撤权先记录后返回；签发输出叶在前的 PEM 链，普通根单独安装。

| 参数 | 约束 |
| --- | --- |
| `-ca`、`-ca-key` | 从直属签发者到普通根的完整链及直属私钥。 |
| `-role ca -cluster -network` | 集群 CA；`-permit-ips` 各指定一个 IPv4/IPv6 成员网段。 |
| `-role ca -permit-ips` | 站点的双栈成员地址范围，须在上级范围内；网络名从链继承。 |
| `-routes`、`-anycast-pools` | CA 明确委派的路由和服务地址池，默认空。 |
| `-role grant -identity` | 同钥有效身份链；显式填写双栈主地址，`-routes`、`-anycast-ips` 默认空。已记录的主地址不得分给其他公钥。 |
| `-path-len` | root 默认 2、cluster 默认 1、identity/site 默认 0，受祖先深度约束。 |
| `-signature-algorithm` | 可选 CA 签名算法，例如 `SHA256-RSAPSS`。 |

身份 CA 的标准 EKU 恰为 `clientAuth/serverAuth`，集群及站点 CA 恰为 `codeSigning`；普通根省略 EKU。用途、路径深度、IP 名称约束与 mesh 委派均检查整链。Go 调用方固定可信根后用 `pki.ValidateIssuerChain` 或 `pki.Issuer.Validate` 预检。外部签发且缺少 mesh 扩展的站点仍受祖先限制。

## 证书服务

```sh
waysplice pki serve --ca issuer-chain.pem --key issuer.key --state ./issuer-state \
  --listen 127.0.0.1:8081 --retire-delay 1h
```

监听为数字回环地址。集群节点通过 mesh 到同机监听的 TCP 映射访问 HTTP；外部入口由 HTTPS 反代承载，正常验证 IP SAN 或域名。多个入口指向同一逻辑实例，反代去掉外部路径前缀。[集群转发](serve-config.md#节点配置) · [嵌入方式](integration.md#嵌入证书服务)

签发时重复传入 `-crl-url`，将直属签发者完整 CRL URI 写进 Go 的 `x509.Certificate.CRLDistributionPoints`，即 RFC 5280 的 `cRLDistributionPoints`（OID `2.5.29.31`）。例如 `http://10.13.0.10:8080/v1/crls/CA指纹` 和 `https://pki.example/v1/crls/CA指纹`。扩展可省略；强制验证部署的每张非根证书须有外部 HTTPS 恢复入口。CA 自身的分发点属于上级，不能用作本 CA 的历史基线。[RFC 5280 §4.2.1.13](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13)

状态目录使用 JSON 操作回执和公开 PEM 链，回执内含签名 DER；不保存私钥。每次操作通过可取消的短文件锁串行提交，并加载其他进程的新提交，CLI 可与服务共用同一本地目录。Unix 目录要求 0700。替换在 Unix 同步父目录，在 Windows 使用写穿透移动；文件系统和存储设备仍须正确实现持久化。备份整目录及外部私钥；损坏或不完整历史会报错。已有 CA 初始化必须提供完整 CRL，允许验签正确的过期基线，启动后刷新。

## 续约与撤权

直属有效且未吊销叶默认允许同钥、同主题、同权限续约，持续到撤权或 CA 链到期。两张叶在有效期约三分之二时分别续约；新时长沿用原证书时长，并受整链到期时间限制。在线只续约叶证书。

服务端提交唯一后继后返回；客户端同步暂存文件、加载、原子替换并同步父目录，然后签名确认。响应丢失可重试取回；确认失败继续使用新证书并单独重试，节点启动时补确认。确认后默认等待一小时，以 `superseded`（4）发布旧证书撤销；未确认旧证书保留到自然到期。退役可能关闭仍绑定旧凭据的长连接。[节点恢复状态](serve.md#在线续约恢复)

```sh
waysplice pki revoke --ca issuer-chain.pem --key issuer.key --state ./issuer-state --cert old.pem > list.der
waysplice pki crl --ca issuer-chain.pem --key issuer.key --state ./issuer-state --refresh > list.der
waysplice pki status --ca issuer-chain.pem --state ./issuer-state
```

`status` 仅用公开 CA 链验证已提交回执，允许查询过期 CA 的历史。签发服务打开目录时恢复待提交操作。

`revoke` 也可用 `--serial` 指定直属十进制序列号，并覆盖已记录的全部后继。CA 由直属上级吊销。`issue --replace old.pem` 用于同 CA、用途、公钥的人工替换，可显式调整权限；安装确认后退役前驱。后继须先确认，才能继续续约或人工替换。外部未登记的后继需另行撤销。

完整 CRL 默认有效 30 天，剩余 7 天刷新，保留全部撤销历史；编号预留跨重启保持。DER 上限 16 MiB，达到容量需轮换 CA。HTTP 新鲜期最长 60 秒且不超过 `nextUpdate`，带 ETag、Last-Modified 和条件请求。节点遵循 HTTP 缓存，首次允许前校验整条链；CRL 失效且外部入口不可用时，强制模式拒绝配对。[缓存规则](serve-config.md#吊销)

底层 `pki.ParseFullCRL` 校验结构与签名，`pki.ParseCRLUpdate` 检查编号递增及完整撤权历史；`pki.RevocationIndex` 按签发者和序列号查询。调用方另行检查时间窗口。[CRL API 示例](../examples/pki/main.go)
