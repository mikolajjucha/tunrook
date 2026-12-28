#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
version=$(./packaging/version.sh)
app="target/$version/Tunrook.app"
test "$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")" = "$version"
python3 packaging/check.py "$app"
stage=$(mktemp -d target/pkg.XXXXXX)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/root"
ditto --noacl "$app" "$stage/root/Tunrook.app"
chmod -R go-w "$stage/root"
pkgbuild --analyze --root "$stage/root" "$stage/components.plist"
plutil -replace 0.BundleIsRelocatable -bool NO "$stage/components.plist"
plutil -replace 0.BundleOverwriteAction -string upgrade "$stage/components.plist"
out="target/Tunrook-$version-$(uname -m).pkg"
pkgbuild --root "$stage/root" --component-plist "$stage/components.plist" \
    --identifier io.github.mikolajjucha.tunrook.installer --version "$version" \
    --install-location /Applications --ownership recommended "$out"
pkgutil --expand "$out" "$stage/check"
lsbom -p uf "$stage/check/Bom" | awk '$1 != 0 { exit 1 }'
shasum -a 256 "$out" > "$out.sha256"
