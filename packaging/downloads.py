"""Generate README download links from the checksummed preview without publishing."""
from pathlib import Path
import re
import sys

stage = Path(sys.argv[1])
version = sys.argv[2]
text = Path(__file__).resolve().parents[1].joinpath("README.md").read_text()
text = re.sub(r"Source v[\d.]+ · Downloads v[\d.]+ preview", f"v{version} preview", text)
# Demo videos stay pinned to the release that hosts them.
demo = r"releases/download/v[\d.]+/Tunrook\.mp4"
text = re.sub(
    rf"(?P<video>{demo})|(?P<prefix>releases/(?:tag|download)/v|Tunrook-)\d+\.\d+\.\d+",
    lambda m: m["video"] or m["prefix"] + version,
    text,
)
linked = set(re.findall(r"releases/download/v[\d.]+/([\w.-]+)", re.sub(demo, "", text)))
expected = {line.split()[1] for line in (stage / "SHA256SUMS").read_text().splitlines()}
if len(expected) != 3 or linked != expected | {"SHA256SUMS"}:
    raise SystemExit("README downloads do not match preview files")
Path(str(stage) + ".README.md").write_text(text)
