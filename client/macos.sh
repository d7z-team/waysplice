#!/usr/bin/env bash
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
root=$PWD
host=$(uname -s)
out="$root/build/client"
version=${VERSION:-0.0.0}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'VERSION must be X.Y.Z' >&2; exit 1; }
mkdir -p "$out"
stage=$(mktemp -d "$out/.macos.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT

# Keep Zig probe files outside the source tree.
cd "$stage"
GOBIN="$stage" go install github.com/deploymenttheory/go-macos-pkg/cmd/macospkg@v0.8.0
GOBIN="$stage" go install github.com/deploymenttheory/go-apfs-v3/cmd/apfs@v0.2.0
go work init "$root/client"
sed "s/@VERSION@/$version/g" "$root/client/assets/Info.plist" > Info.plist
if [[ $host == Darwin ]]; then
    mkdir waysplice.iconset
    for px in 16 32 128 256 512; do
        sips -z "$px" "$px" "$root/logos/waysplice.png" --out "waysplice.iconset/icon_${px}x$px.png" >/dev/null
        retina=$((px * 2))
        sips -z "$retina" "$retina" "$root/logos/waysplice.png" --out "waysplice.iconset/icon_${px}x$px@2x.png" >/dev/null
    done
    iconutil -c icns waysplice.iconset
else
    python3 - "$root/logos/waysplice.svg" <<'PY'
import pathlib, struct, subprocess, sys
def chunk(tag, data):
    return struct.pack(">4sI", tag, len(data) + 8) + data

icons = bytearray()
for tag, size in [(b"icp4", 16), (b"icp5", 32), (b"icp6", 64), (b"ic07", 128),
                  (b"ic08", 256), (b"ic09", 512), (b"ic10", 1024)]:
    icons += chunk(tag, subprocess.check_output(["rsvg-convert", "-w", str(size), sys.argv[1]]))
pathlib.Path("waysplice.icns").write_bytes(chunk(b"icns", icons))
PY
fi

export GOOS=darwin MACOSX_DEPLOYMENT_TARGET=13.0 CGO_ENABLED=1
client=gopkg.d7z.net/waysplice/client
for GOARCH in arm64 amd64; do
    export GOARCH
    if [[ $host == Darwin ]]; then
        export CC=clang
    else
        cpu=aarch64
        if [[ $GOARCH == amd64 ]]; then cpu=x86_64; fi
        export CC="zcc-darwin-$GOARCH --target=$cpu-macos.$MACOSX_DEPLOYMENT_TARGET-none"
    fi
    base="macos-$GOARCH"
    dir="$stage/$base"
    app="$dir/Waysplice.app/Contents"
    mkdir -p "$app/MacOS" "$app/Helpers" "$app/Resources"
    cp Info.plist "$app/"
    cp waysplice.icns "$app/Resources/"
    go build -trimpath -ldflags="-s -w" -o "$app/MacOS/waysplice-client" "$client"
    go build -trimpath -ldflags="-s -w" -o "$app/Helpers/waysplice-vpn" "$client/cmd/waysplice-vpn"
    (cd "$root" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.buildVersion=$version" -o "$dir/waysplice" ./cmd/waysplice)
    chmod 755 "$app/MacOS/waysplice-client" "$app/Helpers/waysplice-vpn" "$dir/waysplice"
    (cd "$dir" && zip -qr "$stage/$base.zip" Waysplice.app waysplice)

    # Finder copies do not guarantee the root ownership required by the VPN helper.
    image="$stage/image-$GOARCH"
    mkdir "$image"
    ./macospkg build "$image/Waysplice.pkg" --component "$dir/Waysplice.app" \
        --install-location /Applications --no-bundle-relocation --ownership recommended \
        --min-os-version "$MACOSX_DEPLOYMENT_TARGET" --version "$version" --identifier net.d7z.waysplice
    chmod 644 "$image/Waysplice.pkg"
    ./apfs pack --filesystem hfsplus --volume-name Waysplice --format UDZO "$image" "$base.dmg"
    chmod 644 "$base.dmg"
    rm -rf "$out/$base"
    mv "$dir" "$base.zip" "$base.dmg" "$out/"
done
