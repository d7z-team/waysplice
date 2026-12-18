#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
ndk="${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME}"
for arch in arm64 amd64; do
    case $arch in
        arm64) abi=arm64-v8a; target=aarch64 ;;
        amd64) abi=x86_64; target=x86_64 ;;
    esac
    dir="android/build/jniLibs/$abi"
    mkdir -p "$dir"
    CC="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/$target-linux-android26-clang" \
        GOOS=android GOARCH=$arch CGO_ENABLED=1 go build -buildmode=c-shared -ldflags '-s -w' -o "$dir/libwaysplice.so" .
    rm -f "$dir/libwaysplice.h"
done
cd android
gradle assembleDebug "$@"
