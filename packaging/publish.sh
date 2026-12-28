#!/bin/bash
set -euo pipefail
tag=${GITHUB_REF_NAME:?}
[[ $GITHUB_REF_TYPE == tag && $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
version=${tag#v}
base=Tunrook-$version
assets=("$base-arm64.dmg" "$base-arm64.pkg" "$base-third-party-sources.tar.gz" SHA256SUMS)
shasum -a 256 -c SHA256SUMS
check_upload() {
    gh release view "$tag" --json isDraft,assets > release.json
    python3 - "$1" "${assets[@]}" <<'PY'
import hashlib, json, sys
release = json.load(open("release.json"))
if release["isDraft"] != (sys.argv[1] == "draft"):
    sys.exit("Unexpected publication state")
expected = {}
for path in sys.argv[2:]:
    with open(path, "rb") as f:
        expected[path] = "sha256:" + hashlib.file_digest(f, "sha256").hexdigest()
actual = {a["name"]: a["digest"] for a in release["assets"] if a["state"] == "uploaded"}
if actual != expected:
    sys.exit("Release files differ from local build")
PY
}
gh release create "$tag" --verify-tag --draft --prerelease \
    --title "Tunrook $version · macOS Apple Silicon preview" \
    --notes-file notes.md "${assets[@]}"
check_upload draft
gh release edit "$tag" --draft=false --prerelease
check_upload public
