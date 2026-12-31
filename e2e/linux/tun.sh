#!/usr/bin/env bash
# Run with sudo and an absolute path to a freshly built waysplice binary.
set -euo pipefail
binary=$(realpath "${1:?usage: tun.sh /path/to/waysplice}")
if [[ ${2:-} != isolated ]]; then
  exec unshare --mount --net --propagation private bash "$0" "$binary" isolated
fi
mount -t tmpfs tmpfs /run
if [[ ! -c /dev/net/tun ]]; then
  echo "/dev/net/tun is required" >&2
  exit 1
fi
export XDG_RUNTIME_DIR=/run/waysplice
lab=$(mktemp -d)
cd "$lab"
nodes=(a b site exit relay target)
cleanup() {
  for ns in "${nodes[@]}" lan wan; do
    for pid in $(ip netns pids "$ns" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
  done
  wait || true
  if [[ $1 != 0 ]]; then cat ./*.log >&2 || true; fi
  cd /
  rm -rf "$lab"
}
trap 'cleanup $?' EXIT
trap 'echo "Failed at line $LINENO: $BASH_COMMAND" >&2' ERR
ip link add br0 type bridge
ip link set br0 up
ip addr add 192.0.2.254/24 dev br0
for ns in "${nodes[@]}" lan wan; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
done
pki() { "$binary" pki "$@"; }
pki keygen --out root.key
pki root --name "Test Root" --key root.key --path-len 2 --out root.pem
pki keygen --out ca.key
pki request --key ca.key --out ca.csr
pki issue ca --crl-url http://192.0.2.2:8082/root.crl --crl-url https://192.0.2.2:8081/root.crl --name "Test Cluster" --cluster --network lab --path-len 1 --permit-ips '10.13.0.0/24,fd13::/64' --routes '0.0.0.0/0,::/0' --anycast-pools '10.13.0.192/27' --ca root.pem --ca-key root.key --in ca.csr --approved-key "$(pki inspect --in ca.key --fingerprint spki)" --out cluster.pem
i=0
for ns in "${nodes[@]}"; do
  i=$((i+1))
  ip link add "v-$ns" type veth peer name eth0 netns "$ns"
  ip link set "v-$ns" master br0
  ip link set "v-$ns" up
  ip -n "$ns" addr add "192.0.2.$i/24" dev eth0
  ip -n "$ns" link set eth0 up
done
wait_log() {
  local i
  for ((i=0;i<300;i++)); do
    if [[ -s "$1.log" ]] && grep -q "$2" "$1.log"; then return; fi
    if [[ -n ${3:-} ]]; then kill -0 "$3" || return 1; fi
    sleep .05
  done
  return 1
}
# Pull signed lists over the marked host connection while the default route uses TUN.
mkdir public
publish() {
  local issuer=$1 key=root.key chain=root.pem
  if [[ $issuer == cluster ]]; then key=ca.key; chain=cluster.pem; fi
  if [[ ! -e $issuer.number ]]; then
    echo 01 > "$issuer.number"
    : > "$issuer.index"
  fi
  cat > "$issuer.cnf" <<CONF
[ca]
default_ca = issuer
[issuer]
database = $issuer.index
certificate = $chain
private_key = $key
crlnumber = $issuer.number
default_crl_days = 1
default_md = default
crl_extensions = extensions
[extensions]
authorityKeyIdentifier = keyid:always
CONF
  openssl ca -config "$issuer.cnf" -gencrl -out list.pem
  openssl crl -in list.pem -outform DER -out list.der
  mv list.der "public/$issuer.crl"
}
publish root
publish cluster
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=service -addext 'subjectAltName=IP:192.0.2.2' -keyout https.key -out https.pem
export SSL_CERT_FILE="$lab/https.pem"
# Content validators distinguish CRLs published within the same second.
cat > crl-server.py <<'PY'
import hashlib,http.server,pathlib,ssl,sys
class Handler(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  if self.path not in ("/root.crl","/cluster.crl"):
   self.send_error(404)
   return
  data=pathlib.Path("public"+self.path).read_bytes()
  tag='"'+hashlib.sha256(data).hexdigest()+'"'
  unchanged=self.headers.get("If-None-Match")==tag
  self.send_response(304 if unchanged else 200)
  self.send_header("ETag",tag)
  self.send_header("Cache-Control","max-age=60")
  self.send_header("Content-Type","application/pkix-crl")
  self.send_header("Content-Length",str(len(data)))
  self.end_headers()
  if not unchanged: self.wfile.write(data)
server=http.server.ThreadingHTTPServer((sys.argv[1],int(sys.argv[2])),Handler)
if len(sys.argv)>3:
 ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
 ctx.load_cert_chain("https.pem","https.key")
 server.socket=ctx.wrap_socket(server.socket,server_side=True)
print("ready")
server.serve_forever()
PY
ip netns exec b python3 -u crl-server.py 192.0.2.2 8081 tls > crl-http.log 2>&1 &
wait_log crl-http '^ready'
i=0
for ns in "${nodes[@]}"; do
  i=$((i+1))
  mkdir -p "$ns/pki"
  cp root.pem "$ns/pki"
  key="$ns/pki/node.key"
  pki keygen --out "$key"
  pki request --key "$key" --out "$ns.csr"
  id=$(pki inspect --in "$key" --fingerprint spki)
  echo "$id" > "$ns.id"
  pki issue node --crl-url http://192.0.2.2:8082/root.crl --crl-url https://192.0.2.2:8081/root.crl --ca root.pem --ca-key root.key --in "$ns.csr" --approved-key "$id" --out "$ns/pki/node.pem"
  routes=()
  if [[ $ns == site ]]; then routes=(--routes '172.30.0.0/24,2001:db8:42::/64' --anycast-ips '10.13.0.200'); fi
  if [[ $ns == exit ]]; then routes=(--routes '0.0.0.0/0,::/0'); fi
  pki issue grant --groups "$ns" --crl-url http://192.0.2.2:8082/cluster.crl --crl-url https://192.0.2.2:8081/cluster.crl --ipv4 "10.13.0.$i" --ipv6 "fd13::$i" "${routes[@]}" --ca cluster.pem --ca-key ca.key --in "$ns.csr" --approved-key "$id" --out "$ns.leaf"
  cp "$ns.leaf" "$ns/pki/grant.pem"
  mode=tun
  if [[ $ns == relay ]]; then mode=none; fi
  cat > "$ns/node.yml" <<YAML
management: false
interface: {mode: $mode}
transport:
  listen: {udp: ["192.0.2.$i:4242"], tcp: ["192.0.2.$i:4242"]}
YAML
  if [[ $ns == site ]]; then echo "anycast_ips: [10.13.0.200]" >> "$ns/node.yml"; fi
  if [[ ${#routes[@]} != 0 ]]; then
    IFS=, read -r prefix4 prefix6 <<< "${routes[1]}"
    printf 'routes:\n  advertise:\n    - "%s"\n    - "%s"\n' "$prefix4" "$prefix6" >> "$ns/node.yml"
  fi
done
echo "relay: true" >> site/node.yml
echo "relay: true" >> relay/node.yml
echo "static_peers: [tcp://192.0.2.5:4242]" >> target/node.yml
cat >> target/node.yml <<YAML
firewall:
  inbound:
    - {proto: any, groups: [a]}
YAML
cat >> b/node.yml <<YAML
firewall:
  inbound:
    - {proto: icmp, groups: [a]}
    - {proto: tcp, port: 8080, groups: [a]}
YAML
cat >> site/node.yml <<YAML
firewall:
  inbound:
    - {proto: icmp, peer: any, local_cidr: 10.13.0.3/32}
    - {proto: icmp, groups: [a], local_cidr: 10.13.0.200/32}
  forward:
    - {direction: in, proto: icmp, groups: [a]}
    - {direction: out, proto: icmp, groups: [a]}
YAML
cat >> exit/node.yml <<YAML
firewall:
  forward:
    - {direction: in, proto: icmp, groups: [a]}
    - {direction: out, proto: icmp, groups: [a]}
YAML
cat > a/node.yml <<YAML
firewall:
  inbound:
    - {proto: icmp, peer: any}
path_policy: {peers: {"10.13.0.6": relay-only}}
interface: {mode: tun, route_table: 200}
transport:
  listen: {udp: ["192.0.2.1:4242"]}
  interface: eth0
  socket_mark: 42
static_peers:
  - tcp://192.0.2.3:4242
routes:
  accept:
    - prefix: 172.30.0.0/24
      via: 10.13.0.3
    - prefix: "2001:db8:42::/64"
      via: fd13::3
    - prefix: 0.0.0.0/0
      via: 10.13.0.4
    - prefix: "::/0"
      via: fd13::4
YAML
for ns in b exit relay; do
  printf 'static_peers:\n  - udp://192.0.2.3:4242\n' >> "$ns/node.yml"
done
for spec in 'site lan 172.30.0 2001:db8:42' 'exit wan 198.51.100 2001:db8:99'; do
  read -r gw host v4 v6 <<< "$spec"
  ip -n "$gw" link add lan0 type veth peer name lan0 netns "$host"
  for item in "$gw 1" "$host 2"; do
    read -r ns suffix <<< "$item"
    ip -n "$ns" addr add "$v4.$suffix/24" dev lan0
    ip -n "$ns" -6 addr add "$v6::$suffix/64" dev lan0 nodad
    ip -n "$ns" link set lan0 up
  done
  ip netns exec "$gw" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  ip -n "$host" route add 10.13.0.0/24 via "$v4.1"
  ip -n "$host" -6 route add fd13::/64 via "$v6::1"
done
# Let strict reverse-path validation find the physical subnet even for unmarked replies.
ip -n a -4 rule add pref 90 to 192.0.2.0/24 lookup main
for fam in -4 -6; do ip -n a "$fam" rule add pref 100 not fwmark 42 lookup 200; done
start() {
  : > "$1.log"
  ip netns exec "$1" "$binary" run -c "$lab/$1/node.yml" >> "$1.log" 2>&1 &
  nodepid=$!
  wait_log "$1" '^ready ' "$nodepid"
}
ping_from() { ip netns exec "$1" ping -n -c 1 -W 3 "$2" >/dev/null; }

# Bring the contact online after the client has observed a failed attempt.
start a
apid=$nodepid
wait_log a '^connect tcp://'
ip netns exec a "$binary" lookup 172.30.0.2 --json > lookup-before.log
for ns in site exit b; do start "$ns"; done
wait_log a '^connected .* at tcp://192[.]0[.]2[.]3:4242$'
wait_log b '^connected '
ping_from a 172.30.0.2
ip netns exec a "$binary" lookup 172.30.0.2 --json > lookup.log
ip netns exec a "$binary" status --json > status.log
python3 - <<'PYLOOKUP'
import json
from pathlib import Path

before = json.loads(Path("lookup-before.log").read_text())
after = json.loads(Path("lookup.log").read_text())
node = json.loads(Path("status.log").read_text())["node"]
assert node["Ready"] and node["Groups"] == ["a"], node
firewall = node["Firewall"]
assert firewall["inbound_rules"] == 1 and firewall["default_outbound"] and firewall["forward_rules"] == 0, firewall

site = Path("site.id").read_text().strip()
for lookup in (before, after):
    assert lookup["route"]["prefix"] == "172.30.0.0/24" and lookup["route"]["via"] == "10.13.0.3", lookup
assert not before.get("gateway"), before
assert after["gateway"] == site, after
selected = [p for p in after["paths"] if p["Selected"]]
assert len(selected) == 1, after
path = selected[0]
assert path["Active"] and path["Eligible"] and not path["Degraded"], path
assert path["Peer"] == site and path["Groups"] == ["site"] and path["Addresses"]["ipv4"] == "10.13.0.3", path
assert path["Transport"] in ("tcp", "udp") and path["Endpoint"] == "192.0.2.3:4242", path
PYLOOKUP
ping_from b 10.13.0.3
ping_from a 10.13.0.3
ping_from a 10.13.0.200
# A -> site (TCP) -> relay (QUIC, no TUN) -> target (TCP).
start relay
wait_log relay '^connected '
start target
wait_log target '^connected '
# The management trace uses the physical endpoint, even for an IPv6 overlay target.
ip netns exec a "$binary" traceroute 10.13.0.3 --json > direct.log
ip netns exec a "$binary" traceroute fd13::6 --json > relay-trace.log
python3 - <<'PYTRACE'
import json,pathlib
for file,relayed in (("direct.log",False),("relay-trace.log",True)):
    head,reply = map(json.loads,pathlib.Path(file).read_text().splitlines())
    path,hop = head["path"],reply["hop"]
    assert hop["ttl"] == 1 and hop["status"] == "reached" and hop["address"] == "192.0.2.3", hop
    if relayed:
        assert path["Transport"] == "relay" and path["Circuit"] == [pathlib.Path(n+".id").read_text().strip() for n in ("a","site","relay","target")], path
        path = path["FirstHop"]
    assert path["Addresses"]["ipv4"] == "10.13.0.3" and path["Endpoint"] == "192.0.2.3:4242", path
PYTRACE
ping_from a 10.13.0.6
for family in 4 6; do
  prefix=10.13.0.
  if [[ $family == 6 ]]; then prefix=fd13::; fi
  for method in -U -I -T; do
    ip netns exec a traceroute "-$family" "$method" -n -q 1 -w 3 -m 3 "${prefix}6" > trace.log
    awk 'NR>1 {print $2}' trace.log > hops
    printf '%s\n' "${prefix}3" "${prefix}5" "${prefix}6" | diff -u - hops
  done
done
ip netns exec b python3 -u crl-server.py 192.0.2.2 8082 > crl-primary.log 2>&1 &
primary_pid=$!
wait_log crl-primary '^ready$'
ip netns exec b python3 -u -c 'import socket
s=socket.socket(socket.AF_INET6);s.bind(("fd13::2",8080));s.listen();print("ready")
c,_=s.accept()
with c:
 while data:=c.recv(10): c.sendall(data)' > tcp.log &
serverpid=$!
wait_log tcp '^ready$'
ip netns exec a python3 -u -c 'import pathlib,socket,time
with socket.create_connection(("fd13::2",8080),6) as c:
 c.sendall(b"cold");assert c.recv(4,socket.MSG_WAITALL)==b"cold";print("connected")
 for _ in range(600):
  if pathlib.Path("resume").exists(): break
  time.sleep(.1)
 else: raise TimeoutError("waiting for reload")
 c.sendall(b"warm");assert c.recv(4,socket.MSG_WAITALL)==b"warm"' > session.log &
clientpid=$!
wait_log session '^connected$'
for dst in 172.30.0.2 2001:db8:42::2 198.51.100.2 2001:db8:99::2; do ping_from a "$dst"; done
for ns in lan wan; do for dst in 10.13.0.1 fd13::1; do ping_from "$ns" "$dst"; done; done
ip -n a route get 192.0.2.3 mark 42 | grep -q 'dev eth0'
ip -n a route get 198.51.100.2 | grep -q 'dev waysplice0'
# A malformed replacement leaves the active credentials usable.
echo invalid > a/pki/grant.pem
kill -HUP "$apid"
wait_log a '^reload .*failed=\["credentials: .*ready=true'
ping_from a fd13::2
pki issue grant --groups a --crl-url http://192.0.2.2:8082/cluster.crl --crl-url https://192.0.2.2:8081/cluster.crl --ipv4 10.13.0.1 --ipv6 fd13::1 --ca cluster.pem --ca-key ca.key --in a.csr --approved-key "$(cat a.id)" --out replacement.leaf
mv replacement.leaf a/pki/grant.pem
kill -HUP "$apid"
wait_log a '^reload applied=\[[^]]*"credentials"[^]]*\] failed=\[\] restart=\[\] ready=true$'
: > resume
wait "$clientpid"
wait "$serverpid"
# Tear down and rebuild underlay sessions with the full-tunnel rules already installed.
kill -TERM "$apid"
wait "$apid"
if ip -n a link show waysplice0 2>/dev/null; then exit 1; fi
start a
wait_log a '^connected .* at tcp://192[.]0[.]2[.]3:4242$'
ping_from a 198.51.100.2
ping_from a 10.13.0.2
reload_crl() {
  local attempt
  publish cluster
  kill -HUP "$nodepid"
  for attempt in {1..100}; do
    ip netns exec a "$binary" status --json > status.log
    if python3 - "$1" "$2" <<'PYCRL'; then
import json, sys

with open("status.log") as f:
    evidence = json.load(f).get("evidence", [])
url, number = sys.argv[1:]
sys.exit(not any(e["protocol"] == "CRL" and e["state"] == "valid" and
                 e.get("url") == url and e.get("number") == number for e in evidence))
PYCRL
      return
    fi
    sleep .1
  done
  return 1
}
reload_crl http://192.0.2.2:8082/cluster.crl 2
grep -q '192[.]0[.]2[.]1 ' crl-primary.log
kill "$primary_pid"
wait "$primary_pid" || true
reload_crl https://192.0.2.2:8081/cluster.crl 3
grep -q '192[.]0[.]2[.]1 ' crl-http.log
# Recreate the same device name with a new index. The original process
# must reopen UDP and re-establish its static TCP contact without a signal.
mac=$(ip -n a -o link show eth0 | sed -E 's/.*link\/ether ([a-f0-9:]+).*/\1/')
old_index=$(ip -n a -o link show eth0 | cut -d: -f1)
ip link del v-a
wait_log a 'waiting for interface'
ip link add v-a type veth peer name eth0 netns a
ip link set v-a master br0
ip link set v-a up
ip -n a link set eth0 address "$mac"
ip -n a addr add 192.0.2.1/24 dev eth0
ip -n a link set eth0 up
test "$(ip -n a -o link show eth0 | cut -d: -f1)" != "$old_index"
for attempt in {1..200}; do
  kill -0 "$nodepid"
  if [[ $(grep -c '^connected .* at tcp://192[.]0[.]2[.]3:4242$' a.log) -ge 2 ]]; then break; fi
  sleep .1
done
test "$(grep -c '^connected .* at tcp://192[.]0[.]2[.]3:4242$' a.log)" -ge 2
ip netns exec a ss -Huln | grep -q '192.0.2.1%eth0:4242'
# Remote peers retire the old instance independently after a missed probe.
for attempt in {1..10}; do
  if ping_from a 198.51.100.2; then break; fi
done
ping_from a 198.51.100.2
ping_from a 2001:db8:42::2
echo "Linux TUN: dual-stack UDP/ICMP/TCP traceroute, interface replacement, host HTTP and HTTPS CRL recovery, cold IPv6 TCP, dual-stack site/default routes, marked TCP/UDP, reload and cleanup passed"
