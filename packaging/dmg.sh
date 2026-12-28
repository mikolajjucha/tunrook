#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
version=${1:?Specify the version to package}
case "$version" in *[!0-9.]*|.|..) exit 1;; esac
app="target/$version/Tunrook.app"
test "$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")" = "$version"
python3 packaging/check.py "$app"
stage=$(mktemp -d target/image.XXXXXX)
trap 'rm -rf "$stage"' EXIT
ditto "$app" "$stage/Tunrook.app"
ln -s /Applications "$stage/Applications"
out="target/Tunrook-$version-$(uname -m).dmg"
hdiutil create -ov -format UDZO -fs HFS+ -volname "Tunrook $version" -srcfolder "$stage" "$out"
hdiutil verify "$out"
shasum -a 256 "$out" > "$out.sha256"
