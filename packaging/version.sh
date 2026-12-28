#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo metadata --locked --format-version 1 --no-deps | python3 -c '
import json, sys
print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "tunrook"))
'
