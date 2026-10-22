#!/bin/bash
# imtree 消费件跨平台构建矩阵:imtree-cli / imtree-node / imtree-certgen
# × {linux amd64/arm64, windows amd64, darwin amd64/arm64}。
# 三件均无 CGO 依赖(sqlite 只在服务端 imtreed,服务端走本地 Makefile build)。
# 产物:dist/<name>-<os>-<arch>[.exe] + dist/SHA256SUMS。
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}
DIST=dist
BINS="imtree-cli imtree-node imtree-certgen"
TARGETS="linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64"
# 安卓只要引擎小客户端(守护模式随 APK 分发,作为 lib<name>.so 落地);
# node/certgen 在手机上没有使用场景,不产 android 件。
CLI_EXTRA_TARGETS="android/arm64"

rm -rf "$DIST"
mkdir -p "$DIST"

for bin in $BINS; do
  targets="$TARGETS"
  [ "$bin" = "imtree-cli" ] && targets="$TARGETS $CLI_EXTRA_TARGETS"
  for target in $targets; do
    os=${target%/*}
    arch=${target#*/}
    ext=""
    [ "$os" = "windows" ] && ext=".exe"
    out="$DIST/${bin}-${os}-${arch}${ext}"
    echo "构建 $out"
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch \
      go build -trimpath -ldflags "-s -w" -o "$out" "./cmd/$bin"
  done
done

( cd "$DIST" && sha256sum ./* > SHA256SUMS.tmp && mv SHA256SUMS.tmp SHA256SUMS )
echo "完成: $DIST(版本 $VERSION,共 $(ls "$DIST" | grep -vc SHA256SUMS) 件)"
