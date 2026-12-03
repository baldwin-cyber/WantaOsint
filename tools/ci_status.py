"""GitHub Actions durumunu ve release varliklarini gosterir.

Kullanim:
    python tools/ci_status.py
"""

from __future__ import annotations

import os
import sys

import requests

API = "https://api.github.com"
OWNER = "baldwin-cyber"
REPO = "WantaOsint"


def read_token() -> str:
    home = os.path.expanduser("~")
    for name in ("Desktop", "Masaustu"):
        path = os.path.join(home, name, "github_token.txt")
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as handle:
                value = handle.read().strip()
            if value:
                return value
    return os.environ.get("GITHUB_TOKEN", "").strip()


def main() -> int:
    token = read_token()
    headers = {
        "Authorization": "Bearer {}".format(token),
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "wanta-osint",
    }
    base = API + "/repos/" + OWNER + "/" + REPO

    runs = requests.get(base + "/actions/runs?per_page=6", headers=headers, timeout=30).json()
    for run in runs.get("workflow_runs", []):
        print("RUN {} | {} | {} | {} | {}".format(
            run["id"], run["name"], run["status"], run["conclusion"], run["head_branch"]))
        jobs = requests.get(base + "/actions/runs/" + str(run["id"]) + "/jobs", headers=headers, timeout=30).json()
        for job in jobs.get("jobs", []):
            print("   JOB {} | {} | {}".format(job["name"], job["status"], job["conclusion"]))
            for step in job.get("steps", []):
                print("      - {} : {} {}".format(
                    step["name"], step["status"], step["conclusion"] or ""))

    releases = requests.get(base + "/releases", headers=headers, timeout=30).json()
    if isinstance(releases, list):
        for release in releases:
            assets = [(a["name"], round(a["size"] / 1048576, 1)) for a in release.get("assets", [])]
            print("RELEASE {} | {} | {}".format(release["tag_name"], release["html_url"], assets))
    return 0


if __name__ == "__main__":
    sys.exit(main())
