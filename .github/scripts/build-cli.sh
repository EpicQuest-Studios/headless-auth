#!/usr/bin/env bash
# Builds the CLI for every platform, with its install script and checksums: build-cli.sh <version> <output folder>
set -euo pipefail

version="$1"
mkdir -p "$2"
out="$(cd "$2" && pwd)"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cd "$repo/apps/cli"
for platform in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
  os="${platform%/*}" arch="${platform#*/}"
  name="headlessauthctl_${version}_${os}_${arch}"
  binary=headlessauthctl
  if [ "$os" = windows ]; then binary=headlessauthctl.exe; fi
  mkdir "$work/$name"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
    go build -trimpath -ldflags "-s -w" -o "$work/$name/$binary" ./cmd/headlessauthctl
  cp "$repo/LICENSE" "$work/$name/"
  if [ "$os" = windows ]; then
    (cd "$work/$name" && zip -q "$out/$name.zip" "$binary" LICENSE)
  else
    tar -czf "$out/$name.tar.gz" -C "$work/$name" "$binary" LICENSE
  fi
done

# The one that runs here must be the version it says on the box.
here="$(go env GOOS)_$(go env GOARCH)"
"$work/headlessauthctl_${version}_${here}/headlessauthctl" --version | grep -Fw "$version" >/dev/null || {
  echo "the CLI does not say it is $version" >&2; exit 1
}

cp "$repo/apps/cli/install.sh" "$out/"
cd "$out"
if command -v sha256sum >/dev/null; then sha256sum headlessauthctl_* install.sh; else shasum -a 256 headlessauthctl_* install.sh; fi > SHA256SUMS
