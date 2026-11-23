"""Prepare a reviewable HaGeZi catalog update for the next app release."""
import json
import os
from pathlib import Path
import re
from urllib.request import Request, urlopen

from catalog import HAGEZI

APP = Path(__file__).resolve().parent
INDEX = "https://api.github.com/repos/hagezi/dns-blocklists/contents/wildcard?ref=main"
BASE = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/"
SUFFIX = "-onlydomains.txt"
MAX_BYTES = 32 * 1024 * 1024


def discover(files, known):
    candidates, review = {}, []
    for item in files:
        name = item.get("name", "")
        if not name.endswith(SUFFIX) or name in known:
            continue
        stem = name[:-len(SUFFIX)]
        # Group variants, exception lists, and large lists require human review.
        if (not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", stem) or
            stem.startswith(("pro", "multi", "light", "ultimate", "tif", "gambling", "spam-tlds")) or
            any(word in stem for word in ("allow", "whitelist", "exception", ".mini", ".medium")) or
            not isinstance(item.get("size"), int) or not 0 < item["size"] <= MAX_BYTES):
            review.append(name)
            continue
        key = "upstream_" + re.sub(r"[.-]", "_", stem)
        if key in candidates:
            raise ValueError("discovered names collide: " + key)
        candidates[key] = BASE + name
    return dict(sorted(candidates.items())), sorted(review)


def add_options(config, names):
    for name in names:
        if f"    {name}: false\n" not in config:
            config = config.replace("  sources: []\n", f"    {name}: false\n  sources: []\n", 1)
        if f"    {name}: bool\n" not in config:
            config = config.replace("  sources:\n    - url: str\n", f"    {name}: bool\n  sources:\n    - url: str\n", 1)
        if f"    {name}: false\n" not in config or f"    {name}: bool\n" not in config:
            raise ValueError("could not update app configuration")
    return config


def main():
    headers = {"User-Agent": "ESP-Hole-catalog-discovery", "Accept": "application/vnd.github+json"}
    if os.environ.get("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    request = Request(INDEX, headers=headers)
    with urlopen(request, timeout=30) as response:
        data = response.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("catalog response too large")
    files = json.loads(data)
    if not isinstance(files, list) or not files:
        raise ValueError("invalid upstream catalog")
    known = {url.rsplit("/", 1)[-1] for url in HAGEZI["lists"].values()}
    existing = json.loads((APP / "discovered_hagezi.json").read_text(encoding="utf-8"))
    candidates, review = discover(files, known)
    for key, url in candidates.items():
        if key in HAGEZI["lists"] and HAGEZI["lists"][key] != url:
            raise ValueError("catalog key collision: " + key)
    updated = {**existing, **candidates}
    available = {item.get("name") for item in files}
    missing = sorted(name for name in known if name not in available)
    report = {"requires_review": review, "missing_existing_files": missing}
    config_path = APP / "config.yaml"
    config = add_options(config_path.read_text(encoding="utf-8"), updated)
    # Do not rewrite files until all discovery and validation succeeds.
    (APP / "discovered_hagezi.json").write_text(json.dumps(updated, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (APP / "catalog_review.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    config_path.write_text(config, encoding="utf-8")
    print(f"Found {len(candidates)} candidates; {len(review)} require classification; {len(missing)} known files are missing.")


if __name__ == "__main__":
    main()
