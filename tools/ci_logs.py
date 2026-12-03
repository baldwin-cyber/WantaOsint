"""CI is gecerli loglarini indirir ve son hatalari gosterir."""

from __future__ import annotations

import io
import os
import sys
import zipfile

import requests

API = "https://api.github.com"
OWNER = "baldwin-cyber"
REPO = "WantaOsint"


def read_token() -> str:
    home = os.path.expanduser("~")
    path = os.path.join(home, "Desktop", "github_token.txt")
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read().strip()


def main() -> int:
    token = read_token()
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "User-Agent": "wanta-osint",
    }
    base = API + "/repos/" + OWNER + "/" + REPO
    runs = requests.get(base + "/actions/runs?per_page=3", headers=headers, timeout=30).json()
    run = runs["workflow_runs"][0]
    jobs = requests.get(base + "/actions/runs/" + str(run["id"]) + "/jobs", headers=headers, timeout=30).json()
    for job in jobs.get("jobs", []):
        print("JOB", job["id"], job["name"], job["conclusion"])
        response = requests.get(
            base + "/actions/jobs/" + str(job["id"]) + "/logs",
            headers=headers,
            timeout=120,
            allow_redirects=True,
        )
        print("log status:", response.status_code, "boyut:", len(response.content))
        text = ""
        content = response.content
        if content[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                for item in archive.namelist():
                    text += archive.read(item).decode("utf-8", "ignore")
        else:
            text = content.decode("utf-8", "ignore")
        lines = [line for line in text.splitlines() if line.strip()]
        print("TOPLAM SATIR:", len(lines))
        keywords = ("error", "ERROR", "Error", "failed", "FAILED", "Traceback", "No such", "not found", "Exception")
        hits = [line for line in lines if any(word in line for word in keywords)]
        print("--- HATA SATIRLARI (son 60) ---")
        for line in hits[-60:]:
            print(line[:300])
        print("--- SON 40 SATIR ---")
        for line in lines[-40:]:
            print(line[:300])
    return 0


if __name__ == "__main__":
    sys.exit(main())
