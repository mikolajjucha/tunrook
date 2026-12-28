"""Reissue the reviewed source companion only for matching dependencies."""
import hashlib
import io
from pathlib import Path
import re
import sys
import tarfile

archive, version, output = sys.argv[1:]
# Update these together after reviewing new upstream sources and build recipes.
digest = "be98291bdd057879730c872ca4b31e15561129c49413706dc85f280087c8db3f"
lock = re.sub(rb'name = "tunrook"\nversion = "[^"]+"', b'', Path("Cargo.lock").read_bytes())
if hashlib.sha256(lock).hexdigest() != "a728ee6a60a6974810aca756220ab9f51456923011d890003c5ebe1c2fe2cac8":
    sys.exit("Rust dependencies changed. Review the source companion.")
with open(archive, "rb") as f:
    h = hashlib.sha256()
    for block in iter(lambda: f.read(1024 * 1024), b""):
        h.update(block)
    if h.hexdigest() != digest:
        sys.exit("Unexpected source companion digest")

res = Path("target") / version / "Tunrook.app/Contents/Resources"
expected = {"Source/" + name: res / name for name in ("wg-quick", "vpnc-script")}
for package in (res / "ThirdParty").iterdir():
    expected[f"Source/{package.name}/formula.txt"] = package / "formula.txt"
with tarfile.open(archive, "r:gz") as src, tarfile.open(output, "w:gz", compresslevel=1) as dst:
    for member in src:
        data = src.extractfile(member) if member.isfile() else None
        if member.name in expected:
            raw = data.read()
            if raw != expected.pop(member.name).read_bytes():
                sys.exit(f"Review changed dependency {member.name}")
            data = io.BytesIO(raw)
        elif member.name == "Source/README.txt":
            raw = data.read().replace(b"0.7.0", version.encode())
            member.size = len(raw)
            data = io.BytesIO(raw)
        dst.addfile(member, data)
if expected:
    sys.exit(f"Missing sources for {sorted(expected)}")
