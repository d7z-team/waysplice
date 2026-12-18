#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
go test -c -o "$dir/service.test" ./service
(
    cd client
    go build -o "$dir/waysplice-vpn" ./cmd/waysplice-vpn
    go test -c -o "$dir/platform.test" ./internal/platform
)
for suite in service platform; do
    sudo unshare --net bash -ec '
        ip link set lo up
        export WAYSPLICE_TEST_NETNS=1 WAYSPLICE_TEST_HELPER="$1/waysplice-vpn"
        exec "$1/$2.test" -test.v -test.timeout=30s -test.run "^TestNative"
    ' _ "$dir" "$suite"
done
if [[ -x /usr/lib/systemd/systemd-resolved ]] && command -v dbus-daemon >/dev/null && command -v resolvectl >/dev/null; then
    sudo unshare --net --mount --propagation private bash -es -- "$dir" <<'RESOLVED'
mount -t tmpfs tmpfs /run
mkdir -p /run/systemd/resolve /run/dbus
chown systemd-resolve:systemd-resolve /run/systemd/resolve
ip link set lo up
export LC_ALL=C
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket
bus=$(dbus-daemon --system --fork --nopidfile --print-pid=1)
SYSTEMD_LOG_LEVEL=warning /usr/lib/systemd/systemd-resolved &
pid=$!
trap 'kill "$pid" "$bus" 2>/dev/null || true' EXIT
deadline=$((SECONDS + 5))
until resolvectl status >/dev/null 2>&1; do
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "systemd-resolved exited during startup" >&2
        exit 1
    fi
    if (( SECONDS >= deadline )); then
        echo "Timed out waiting for systemd-resolved" >&2
        exit 1
    fi
    sleep .1
done
export WAYSPLICE_TEST_NETNS=1 WAYSPLICE_TEST_RESOLVED=1 WAYSPLICE_TEST_HELPER="$1/waysplice-vpn"
"$1/platform.test" -test.v -test.timeout=30s -test.run '^TestNativeHelperDisconnect$'
RESOLVED
fi
