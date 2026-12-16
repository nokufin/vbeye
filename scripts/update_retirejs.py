"""Update the bundled retire.js database in vbeye/data/retirejs/."""

from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vbeye.retirejs import Repository  # noqa: E402

REPO = "RetireJS/retire.js"
COMMITS_API = f"https://api.github.com/repos/{REPO}/commits?path=repository/jsrepository.json&per_page=1"
DEST = ROOT / "vbeye" / "data" / "retirejs"
MIN_COMPONENTS = 50


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "vbeye-retirejs-update"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def main() -> int:
    commit = json.loads(get(COMMITS_API))[0]
    raw_url = f"https://raw.githubusercontent.com/{REPO}/{commit['sha']}/"
    raw = get(raw_url + "repository/jsrepository.json")
    repo = Repository(json.loads(raw))
    if len(repo.components) < MIN_COMPONENTS:
        print(f"Refusing update: only {len(repo.components)} components loaded.", file=sys.stderr)
        return 1
    license_text = get(raw_url + "LICENSE.md")

    DEST.mkdir(parents=True, exist_ok=True)
    (DEST / "jsrepository.json").write_bytes(raw)
    (DEST / "LICENSE.md").write_bytes(license_text)
    source = {
        "source": f"https://github.com/{REPO}/blob/{commit['sha']}/repository/jsrepository.json",
        "commit": commit["sha"],
        "date": commit["commit"]["committer"]["date"][:10],
        "license": "Apache-2.0",
    }
    (DEST / "SOURCE.json").write_bytes((json.dumps(source, indent=2) + "\n").encode("utf-8"))

    vulns = sum(len(c.vulnerabilities) for c in repo.components.values())
    print(f"retire.js {source['date']} ({commit['sha'][:12]}): {len(repo.components)} components, "
          f"{vulns} vulnerabilities, {repo.skipped_patterns} pattern(s) not usable in Python.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
