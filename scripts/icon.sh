#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p target/Tunrook.iconset assets
swift scripts/icon.swift target/Tunrook.iconset
iconutil -c icns target/Tunrook.iconset -o assets/Tunrook.icns
cp target/Tunrook.iconset/icon_128x128.png assets/rook.png
