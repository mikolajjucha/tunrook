#!/bin/bash
set -euo pipefail
tag=${GITHUB_REF_NAME:?}
[[ $GITHUB_REF_TYPE == tag && $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
# A maintainer can publish the tested local build while macOS runners are queued.
if [[ $(gh release view "$tag" --json isDraft --jq .isDraft 2>/dev/null) == false ]]; then
    echo "$tag is already public. Preserving its assets."
    exit 0
fi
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
        h = hashlib.sha256()
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
        expected[path] = "sha256:" + h.hexdigest()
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
