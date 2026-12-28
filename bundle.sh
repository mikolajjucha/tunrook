#!/bin/sh
set -eu
cd "$(dirname "$0")"
cargo build --locked
stage=$(mktemp -d target/bundle.XXXXXX)
trap 'rm -rf "$stage"' EXIT
app="$stage/Tunrook.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp assets/Tunrook.icns "$app/Contents/Resources/"
xcrun clang -Wall -Wextra -Werror -O2 src/tunnel.c -o "$app/Contents/MacOS/TunrookTunnel"
cp target/debug/tunrook-ipsec "$app/Contents/MacOS/TunrookIPsec"
cp target/debug/tunrook-wg "$app/Contents/MacOS/TunrookWG"
cp target/debug/tunrook-ovpn "$app/Contents/MacOS/TunrookOVPN"
cp target/debug/tunrook "$app/Contents/MacOS/Tunrook"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Tunrook</string>
<key>CFBundleIconFile</key><string>Tunrook.icns</string>
<key>CFBundleName</key><string>Tunrook</string>
<key>CFBundleIdentifier</key><string>io.github.mikolajjucha.tunrook</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>20</string>
<key>CFBundleShortVersionString</key><string>0.2.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
python3 packaging/runtime.py "$app"
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
out=target/0.2.0
mkdir -p "$out"
if [ -e "$out/Tunrook.app" ]; then mv "$out/Tunrook.app" "$stage/previous.app"; fi
mv "$app" "$out/"
echo "$out/Tunrook.app"
