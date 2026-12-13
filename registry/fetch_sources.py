"""Clone or update every repository listed in sources.json (shallow clones).

    python registry/fetch_sources.py registry/sources.json ~/skill-repos
    skillguard catalog index registry/sources.json --repos ~/skill-repos -o skillguard/catalog/data/catalog.json.gz
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def main(sources_path: str, dest: str) -> int:
    sources = json.loads(Path(sources_path).read_text(encoding="utf-8"))["sources"]
    root = Path(dest).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    failed = []
    for src in sources:
        target = root / src["repo"].replace("/", "__")
        if target.is_dir():
            cmd = ["git", "-C", str(target), "pull", "--ff-only", "--depth", "1"]
        else:
            cmd = ["git", "clone", "--depth", "1", f"https://github.com/{src['repo']}", str(target)]
        print("$", " ".join(cmd), flush=True)
        if subprocess.run(cmd).returncode != 0:
            failed.append(src["repo"])
    if failed:
        print("Failed:", ", ".join(failed), file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
