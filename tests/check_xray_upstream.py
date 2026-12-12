"""Read upstream metadata only. Never fetch, build or execute an upstream artifact."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys
from urllib.parse import quote
from urllib.request import Request, urlopen

API = "https://api.github.com/repos/XTLS/Xray-core/"


def fetch(path):
    req = Request(API + path, headers={"Accept": "application/vnd.github+json", "User-Agent": "az-hub-review"})
    with urlopen(req, timeout=20) as response:
        return json.load(response)


def review(get=fetch, now=None):
    now = now or datetime.now(timezone.utc)
    source = (Path(__file__).resolve().parents[1] / "vless/disconnect.py").read_text(encoding="utf-8")
    rev = re.search(r'^REV = "([a-f0-9]{40})"$', source, re.M)[1]
    tag = get("releases/latest")["tag_name"]
    if not re.fullmatch(r"[a-zA-Z0-9._+-]{1,100}", tag):
        raise ValueError("Invalid upstream release tag")
    comparison = get(f"compare/{rev}...{quote(tag, safe='')}?per_page=1")["status"]
    print(f"Xray-core {rev} → {tag} ({comparison})")
    if comparison not in ("ahead", "behind", "identical", "diverged"):
        raise ValueError("Unknown comparison status")
    pending = comparison in ("ahead", "diverged")
    # Include the previous week too in case one scheduled run was missed.
    for page in range(1, 11):
        advisories = get(f"security-advisories?state=published&per_page=100&page={page}")
        if not isinstance(advisories, list):
            raise ValueError("Invalid advisory response")
        for item in advisories:
            updated = datetime.fromisoformat(item["updated_at"].replace("Z", "+00:00"))
            if updated >= now - timedelta(days=14):
                code = item["ghsa_id"]
                if not re.fullmatch(r"GHSA-[a-zA-Z0-9-]+", code):
                    raise ValueError("Invalid advisory identifier")
                print("https://github.com/XTLS/Xray-core/security/advisories/" + code)
                pending = True
        if len(advisories) < 100:
            return pending
    raise ValueError("Advisory list truncated")


if __name__ == "__main__":
    if review():
        sys.exit("Review Xray-core release or advisory before changing pins. See RELEASE.md.")
