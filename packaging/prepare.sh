#!/bin/sh
# Stage a local preview only. Publishing and updating public links are separate steps.
set -eu
cd "$(dirname "$0")/.."
version=$(./packaging/version.sh)
arch=$(uname -m)
sources=${1:?Pass the reviewed third-party source archive}
test -s "$sources"

./bundle.sh
python3 tests/loopback.py "target/$version/Tunrook.app/Contents/MacOS/openvpn"
./packaging/dmg.sh
./packaging/pkg.sh
stage=$(mktemp -d "target/preview-$version.XXXXXX")
base="Tunrook-$version"
cp "target/$base-$arch.dmg" "target/$base-$arch.pkg" "$stage/"
python3 packaging/sources.py "$sources" "$version" "$stage/$base-third-party-sources.tar.gz"
cd "$stage"
shasum -a 256 "$base-$arch.dmg" "$base-$arch.pkg" "$base-third-party-sources.tar.gz" >SHA256SUMS
shasum -a 256 -c SHA256SUMS
echo "Preview files in $stage"
python3 ../../packaging/downloads.py "$PWD" "$version"
echo "README candidate in $stage.README.md"
