# 用 CLI 连接两个节点

以下完整实验在仓库根目录的 Bash 中运行，需要 Go、Python 3 和 curl，以及空闲的本机端口 4242、18080、28080。它创建临时凭据，经 Bob 的宿主端口访问 Alice 的 HTTP 服务，成功后停止全部测试进程。临时文件保留在输出的目录中。

演示配置允许未知吊销状态；正式部署使用[强制验证与证书服务](serve-config.md#证书服务)。[全部命令参数](cli.md)

```sh
(
  set -eu
  lab=$(mktemp -d)
  go build -o "$lab/waysplice" ./cmd/waysplice
  cd "$lab"
  echo "Experiment directory: $lab"
  pids=""
  trap 'for pid in $pids; do kill "$pid" 2>/dev/null || true; done; wait' EXIT

  ./waysplice pki keygen --out root.key
  ./waysplice pki root --key root.key --name 'Identity Root' --out root.pem
  ./waysplice pki keygen --out cluster.key
  ./waysplice pki request --key cluster.key --out cluster.csr
  ./waysplice pki issue ca --cluster --network demo --name 'Demo Cluster' \
    --permit-ips 10.13.0.0/24,fd13::/64 --ca root.pem --ca-key root.key --in cluster.csr \
    --approved-key "$(./waysplice pki inspect --in cluster.csr --fingerprint spki)" --out cluster.pem
  cat cluster.pem root.pem > cluster-chain.pem
  ./waysplice pki init --ca cluster-chain.pem --key cluster.key --first

  n=0
  for name in alice bob; do
    n=$((n + 1))
    mkdir -p "$name/pki"
    cp root.pem "$name/pki/root.pem"
    ./waysplice pki keygen --out "$name/pki/node.key"
    ./waysplice pki request --key "$name/pki/node.key" --out "$name.csr"
    id=$(./waysplice pki inspect --in "$name.csr" --fingerprint spki)
    ./waysplice pki issue node --ca root.pem --ca-key root.key --in "$name.csr" \
      --approved-key "$id" --out "$name/pki/node.pem"
    ./waysplice pki issue grant \
      --ca cluster-chain.pem --ca-key cluster.key --in "$name.csr" --approved-key "$id" \
      --ipv4 "10.13.0.$n" --ipv6 "fd13::$n" --out "$name/pki/grant.pem"
    ./waysplice pki verify --root root.pem --peer "$id" --in "$name/pki/node.pem"
    ./waysplice pki verify --role grant --root root.pem --cluster-ca cluster.pem \
      --peer "$id" --in "$name/pki/grant.pem"
  done

  cat > alice/node.yml <<'YAML'
revocation: {required: false}
transport:
  listen: {udp: ['127.0.0.1:4242']}
forwards:
  - direction: mesh_to_host
    protocol: tcp
    listen: ':8080'
    target: '127.0.0.1:18080'
YAML
  cat > bob/node.yml <<'YAML'
revocation: {required: false}
static_peers: [udp://127.0.0.1:4242]
transport:
  listen: {udp: ['127.0.0.1:0']}
forwards:
  - direction: host_to_mesh
    protocol: tcp
    listen: '127.0.0.1:28080'
    target: '[fd13::1]:8080'
YAML
  ./waysplice serve --check -c alice/node.yml
  ./waysplice serve --check -c bob/node.yml
  mkdir www
  echo hello > www/index.html
  python3 -m http.server 18080 --bind 127.0.0.1 --directory www > http.log 2>&1 &
  pids="$pids $!"
  ./waysplice serve -c alice/node.yml > alice.log 2>&1 &
  pids="$pids $!"
  ./waysplice serve -c bob/node.yml > bob.log 2>&1 &
  pids="$pids $!"

  attempt=0
  until curl --max-time 2 -fsS http://127.0.0.1:28080/ -o reply.txt 2>/dev/null; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 50 ]; then cat alice.log bob.log; exit 1; fi
    sleep 0.1
  done
  test "$(cat reply.txt)" = hello
  cat reply.txt
)
```

输出 `hello` 表示请求经过 Bob 的宿主监听、已认证集群连接和 Alice 的转发到达 HTTP 服务。`alice.log`、`bob.log` 保留启动与连接信息。跨机器部署时，将 `static_peers` 改为实际可达的物理入口，私钥只交付给所属节点。[部署和运维](serve.md) · [证书服务](pki.md#证书服务)
