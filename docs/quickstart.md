# 用 CLI 连接两个节点

本例让 Bob 通过加密集群连接访问 Alice 的 HTTP 服务：

```text
curl → Bob 的 127.0.0.1:28080 → mesh → Alice → 127.0.0.1:18080
```

所有进程运行在本机，使用用户态网络，无需 root。证书完全离线签发，本地 CRL 提供默认严格模式所需的撤权证据。[CLI 参数](cli.md) · [证书与信任](pki.md)

## 1. 准备实验目录

先按 [README](../README.md#installation) 安装 `waysplice`，准备 Bash、Python 3 和 curl。确认本机端口 4242/UDP、18080/TCP、28080/TCP 空闲。

```sh
waysplice version
mkdir waysplice-demo
cd waysplice-demo
mkdir -p alice/pki bob/pki www
```

后续终端都以这个实验目录为工作目录。Alice 使用 `10.13.0.1 / fd13::1`，Bob 使用 `10.13.0.2 / fd13::2`。

## 2. 创建签发者

普通根负责身份信任，集群 CA 分配地址与网络权限。先创建根及其本地历史：

```sh
waysplice pki keygen --out root.key
waysplice pki root --key root.key --name 'Identity Root' --out root.pem
```

再创建集群 CA。`--permit-ips` 定义成员地址范围，`--approved-key` 是本次批准的公钥指纹。本机实验直接从自己创建的 CSR 读取；接收外部申请时，签发者独立核对该指纹。

```sh
waysplice pki keygen --out cluster.key
waysplice pki request --key cluster.key --out cluster.csr
cluster_id=$(waysplice pki inspect --in cluster.csr --fingerprint spki)
waysplice pki issue ca --cluster --network demo --name 'Demo Cluster' \
  --permit-ips 10.13.0.0/24,fd13::/64 --ca root.pem --ca-key root.key \
  --in cluster.csr --approved-key "$cluster_id" --out cluster.pem
cat cluster.pem root.pem > cluster-chain.pem
waysplice pki init --ca cluster-chain.pem --key cluster.key --first
```

此时根和集群 CA 各有独立的签发状态。`cluster-chain.pem` 是直属 CA 在前、普通根在后的完整签发链。

## 3. 为两个节点签发凭据

每个节点共用一把私钥，但分别持有身份叶和集群授权。普通根的公开证书安装到各节点的 `pki/root.pem`。

### Alice

```sh
cp root.pem alice/pki/root.pem
waysplice pki keygen --out alice/pki/node.key
waysplice pki request --key alice/pki/node.key --out alice.csr
alice_id=$(waysplice pki inspect --in alice.csr --fingerprint spki)
waysplice pki issue node --ca root.pem --ca-key root.key --in alice.csr \
  --approved-key "$alice_id" --out alice/pki/node.pem
waysplice pki issue grant --ca cluster-chain.pem --ca-key cluster.key --in alice.csr \
  --approved-key "$alice_id" --ipv4 10.13.0.1 --ipv6 fd13::1 --out alice/pki/grant.pem
```

### Bob

```sh
cp root.pem bob/pki/root.pem
waysplice pki keygen --out bob/pki/node.key
waysplice pki request --key bob/pki/node.key --out bob.csr
bob_id=$(waysplice pki inspect --in bob.csr --fingerprint spki)
waysplice pki issue node --ca root.pem --ca-key root.key --in bob.csr \
  --approved-key "$bob_id" --out bob/pki/node.pem
waysplice pki issue grant --ca cluster-chain.pem --ca-key cluster.key --in bob.csr \
  --approved-key "$bob_id" --ipv4 10.13.0.2 --ipv6 fd13::2 --out bob/pki/grant.pem
```

两个 `pki/` 目录现在都包含 `root.pem`、`node.key`、`node.pem`、`grant.pem`。授权链止于集群 CA，节点从普通根验证它。

## 4. 发布本地 CRL 并保存配置

分别导出根和集群 CA 的完整 CRL，供两个节点验证整条链：

```sh
waysplice pki crl --ca root.pem --key root.key --out root.crl
waysplice pki crl --ca cluster-chain.pem --key cluster.key --out cluster.crl
```

保存以下内容为 `alice/node.yml`。Alice 的集群 TCP 8080 转发到宿主 HTTP 服务。[配置文件](../examples/config/quickstart/alice.yml)

```yaml
revocation:
  files: [../root.crl, ../cluster.crl]
transport:
  listen: {udp: ['127.0.0.1:4242']}
forwards:
  - direction: mesh_to_host
    protocol: tcp
    listen: ':8080'
    target: '127.0.0.1:18080'
```

保存以下内容为 `bob/node.yml`。Bob 主动连接 Alice，并把宿主 TCP 28080 转发到 Alice 的集群 IPv6 地址。[配置文件](../examples/config/quickstart/bob.yml)

```yaml
revocation:
  files: [../root.crl, ../cluster.crl]
static_peers: [udp://127.0.0.1:4242]
transport:
  listen: {udp: ['127.0.0.1:0']}
forwards:
  - direction: host_to_mesh
    protocol: tcp
    listen: '127.0.0.1:28080'
    target: '[fd13::1]:8080'
```

配置中的相对路径以各自的 `node.yml` 所在目录为基准。离线检查应输出 `configuration valid`：

```sh
waysplice serve --check --config alice/node.yml
waysplice serve --check --config bob/node.yml
printf 'hello\n' > www/index.html
```

## 5. 启动服务

在三个终端中依次运行以下命令，保持进程在前台。每个终端都切换到实验目录。

终端一，启动 HTTP 服务：

```sh
python3 -m http.server 18080 --bind 127.0.0.1 --directory www
```

终端二，启动 Alice：

```sh
waysplice serve --config alice/node.yml
```

终端三，启动 Bob：

```sh
waysplice serve --config bob/node.yml
```

启动日志显示监听和转发端口；读取本地 CRL 后节点取得准入，Bob 随后记录到 Alice 的连接。

## 6. 验证并停止

在第四个终端、同一实验目录中发送请求：

```sh
curl --fail --retry 10 --retry-all-errors --retry-delay 1 http://127.0.0.1:28080/
```

预期输出：

```text
hello
```

这表示请求经过 Bob 的宿主监听、已认证集群连接和 Alice 的转发到达 HTTP 服务。若请求失败，先查看三个服务终端的日志，并确认端口与文件路径。

在三个服务终端分别按 Ctrl+C 停止进程。实验目录保留凭据和签发历史，便于继续练习；跨机器部署见[运行节点](serve.md)，证书服务与在线续约见 [PKI 指南](pki.md#证书服务)。
