"""APK derlemesini bekler ve sonucu raporlar (CI takibi)."""

from __future__ import annotations

import os
import sys
import time

import requests

API = "https://api.github.com"
OWNER = "baldwin-cyber"
REPO = "WantaOsint"


def read_token() -> str:
    home = os.path.expanduser("~")
    path = os.path.join(home, "Desktop", "github_token.txt")
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    return ""


def main() -> int:
    token = read_token()
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "User-Agent": "wanta-osint-wait",
    }
    base = API + "/repos/" + OWNER + "/" + REPO
    for _ in range(60):
        runs = requests.get(base + "/actions/runs?per_page=3", headers=headers, timeout=30).json()
        for run in runs.get("workflow_runs", []):
            print(time.strftime("%H:%M:%S"), "RUN", run["id"], run["name"], run["status"], run["conclusion"],
                  "branch:", run["head_branch"], flush=True)
        active = [r for r in runs.get("workflow_runs", []) if r["status"] != "completed"]
        if not active:
            break
        time.sleep(60)
    release = requests.get(base + "/releases/tags/v1.0.0", headers=headers, timeout=30).json()
    print("RELEASE ASSETS:", [(a["name"], round(a["size"] / 1048576, 1)) for a in release.get("assets", [])], flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
