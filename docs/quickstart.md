# 用 CLI 连接两个节点

Bob 通过集群 IPv6 地址访问 Alice 的 HTTP 服务。

```text
curl → Bob 的 127.0.0.1:28080 → mesh → Alice → 127.0.0.1:18080
```

所有进程运行在本机，使用用户态网络，无需 root。证书离线签发，本例无需访问吊销服务。[CLI 参数](cli.md) · [证书与信任](pki.md)

## 1. 准备实验目录

[安装](serve.md#安装-linux-服务)或[从源码构建 CLI](develop/testing.md#cli-构建与打包)，确认各终端都能运行同一个 `waysplice`。准备 Bash、Python 3 和 curl 7.71 或更高版本。确认本机端口 4242/UDP、18080/TCP、28080/TCP 空闲。

```sh
waysplice version
mkdir waysplice-demo
cd waysplice-demo
mkdir -p alice/pki bob/pki www
```

后续终端都以这个实验目录为工作目录。Alice 使用 `10.13.0.1 / fd13::1`，Bob 使用 `10.13.0.2 / fd13::2`。

## 2. 创建签发者

本例用普通根直接签发集群 CA 和两个节点的身份证书，再由集群 CA 签发成员授权。

```sh
waysplice pki keygen --out root.key
waysplice pki root --key root.key --name 'Identity Root' --out root.pem
```

再创建集群 CA。`--permit-ips` 定义成员地址范围，`--approved-key` 是本次批准的公钥指纹。本机实验直接从自己创建的 CSR 读取。接收外部申请时，签发者须通过可信渠道独立核对该指纹。

```sh
waysplice pki keygen --out cluster.key
waysplice pki request --key cluster.key --out cluster.csr
cluster_id=$(waysplice pki inspect --in cluster.csr --fingerprint spki)
waysplice pki issue ca --cluster --network demo --name 'Demo Cluster' \
  --permit-ips 10.13.0.0/24,fd13::/64 --ca root.pem --ca-key root.key \
  --in cluster.csr --approved-key "$cluster_id" --out cluster.pem
```

`cluster.pem` 含集群 CA 和普通根，可直接用于签发授权。

## 3. 为两个节点签发凭据

Alice 和 Bob 各生成一把私钥。每个节点用同一份 CSR 申请身份和集群授权，签发时分别分配地址尾号 1 和 2。

```sh
for node in alice bob; do
  case "$node" in
    alice) suffix=1 ;;
    bob)   suffix=2 ;;
  esac
  cp root.pem "$node/pki/root.pem"
  waysplice pki keygen --out "$node/pki/node.key"
  waysplice pki request --key "$node/pki/node.key" --out "$node.csr"
  peer=$(waysplice pki inspect --in "$node.csr" --fingerprint spki)
  waysplice pki issue node --ca root.pem --ca-key root.key --in "$node.csr" \
    --approved-key "$peer" --out "$node/pki/node.pem"
  waysplice pki issue grant --ca cluster.pem --ca-key cluster.key --in "$node.csr" \
    --approved-key "$peer" --ipv4 "10.13.0.$suffix" --ipv6 "fd13::$suffix" \
    --groups "$node" --out "$node/pki/grant.pem"
done
```

两个 `pki/` 目录现在都包含 `root.pem`、`node.key`、`node.pem`、`grant.pem`。授权链止于集群 CA，节点从普通根验证它。

## 4. 保存节点配置

保存以下内容为 `alice/node.yml`。Alice 只允许 `bob` 组访问集群 TCP 8080，并转发到宿主 HTTP 服务。[配置文件](../examples/config/quickstart/alice.yml)

```yaml
transport:
  listen: {udp: ['127.0.0.1:4242']}
firewall:
  inbound:
    - {proto: tcp, port: 8080, groups: bob}
forwards:
  - direction: in
    protocol: tcp
    listen: ':8080'
    target: '127.0.0.1:18080'
```

保存以下内容为 `bob/node.yml`。Bob 只允许向 `alice` 组发起 TCP 8080 连接。宿主 TCP 28080 转发到 Alice 的集群 IPv6 地址，回包由[防火墙](serve-config.md#防火墙)自动放行。[配置文件](../examples/config/quickstart/bob.yml)

```yaml
static_peers: [udp://127.0.0.1:4242]
transport:
  listen: {udp: ['127.0.0.1:0']}
firewall:
  outbound:
    - {proto: tcp, port: 8080, groups: alice}
forwards:
  - direction: out
    protocol: tcp
    listen: '127.0.0.1:28080'
    target: '[fd13::1]:8080'
```

配置中的相对路径以各自的 `node.yml` 所在目录为基准。离线检查成功时，标准错误会显示 `configuration valid for` 和节点指纹。

```sh
waysplice run --check --config alice/node.yml
waysplice run --check --config bob/node.yml
printf 'hello\n' > www/index.html
```

## 5. 启动服务

在三个终端中依次运行以下命令，保持进程在前台。每个终端都切换到实验目录。

**终端一** 启动 HTTP 服务。

```sh
python3 -m http.server 18080 --bind 127.0.0.1 --directory www
```

**终端二** 启动 Alice。

```sh
waysplice run --config alice/node.yml
```

**终端三** 启动 Bob。

```sh
waysplice run --config bob/node.yml
```

启动日志显示监听和转发端口，Bob 随后记录到 Alice 的连接。

## 6. 验证并停止

**终端四** 在实验目录中请求 Bob 的本机转发端口。

```sh
curl --fail --retry 10 --retry-all-errors --retry-delay 1 http://127.0.0.1:28080/
```

请求成功后会读到 Alice 提供的文件内容。

```text
hello
```

若请求失败，先检查两个节点日志中的 `authorized=true` 和实际监听地址，再确认 Bob 的出站规则与 Alice 的入站规则都允许这条连接。

在三个服务终端分别按 Ctrl+C 停止进程。本例的入口和监听地址只适用于同一台机器。跨设备部署时使用[可达的物理入口](serve.md#自动发现与中继)，在各设备上生成并保管私钥。[客户端申请与导入](client.md#导入与换证) · [节点换证](serve.md#在线重载)
