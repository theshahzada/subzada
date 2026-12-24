#!/bin/sh
# Builds the release archives into dist/. Usage: scripts/release.sh v1.2.3
set -eu
version=${1:?usage: release.sh <version>}
python=${PYTHON:-python3}
cd "$(dirname "$0")/.."
rm -rf dist
mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64; do
	os=${target%/*} arch=${target#*/}
	name=subzada_${version#v}_${os}_${arch}
	mkdir "dist/$name"
	exe=subzada
	[ "$os" = windows ] && exe=subzada.exe
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$version" -o "dist/$name/$exe" ./cmd/subzada
	cp README.md LICENSE THIRD_PARTY_LICENSES CHANGELOG.md "dist/$name/"
	if [ "$os" = windows ]; then
		(cd dist && "$python" -m zipfile -c "$name.zip" "$name/")
	else
		tar -C dist -czf "dist/$name.tar.gz" "$name"
	fi
	rm -r "dist/${name:?}"
done
(cd dist && sha256sum -- * >../SHA256SUMS.tmp && mv ../SHA256SUMS.tmp SHA256SUMS)
