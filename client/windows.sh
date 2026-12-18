#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
out="$PWD/../build/client"
mkdir -p "$out"
archive="${WINTUN_ARCHIVE:-$out/wintun-0.14.1.zip}"
if [[ ! -f $archive ]]; then
    curl -fsSL --retry 3 https://www.wintun.net/builds/wintun-0.14.1.zip -o "$archive"
fi
echo "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  $archive" | sha256sum -c -
prefix="waysplice_icon_$$"
trap 'rm -f "$prefix"_windows_*.syso "cmd/waysplice-vpn/$prefix"_windows_*.syso' EXIT
go run github.com/tc-hib/go-winres@v0.3.3 simply --manifest none --arch amd64,arm64 \
    --icon ../logos/waysplice.png --out "$prefix"
cp "$prefix"_windows_*.syso cmd/waysplice-vpn/
export GOOS=windows
for GOARCH in amd64 arm64; do
    export GOARCH
    dir="$out/windows-$GOARCH"
    mkdir -p "$dir"
    case $GOARCH in
        amd64) cc="${CC_AMD64:-x86_64-w64-mingw32-gcc}" ;;
        arm64) cc="${CC_ARM64:-aarch64-w64-mingw32-gcc}" ;;
    esac
    CGO_ENABLED=1 CC="$cc" go build -ldflags "-H windowsgui -extldflags=-Wl,--subsystem,windows" -o "$dir/waysplice-client.exe" .
    CGO_ENABLED=0 go build -ldflags "-H windowsgui" -o "$dir/waysplice-vpn.exe" ./cmd/waysplice-vpn
    (cd .. && CGO_ENABLED=0 go build -o "$dir/waysplice.exe" ./cmd/waysplice)
    unzip -p "$archive" "wintun/bin/$GOARCH/wintun.dll" > "$dir/wintun.dll"
    unzip -p "$archive" wintun/LICENSE.txt > "$dir/Wintun-LICENSE.txt"
    (cd "$dir" && zip -q "../windows-$GOARCH.zip" waysplice*.exe wintun.dll Wintun-LICENSE.txt)
done
