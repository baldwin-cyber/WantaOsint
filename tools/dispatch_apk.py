"""APK derleme is akisini (GitHub Actions) elle tetikler.

Kullanim:
    python tools/dispatch_apk.py --tag v1.1.0

Token masaustundeki github_token.txt dosyasindan okunur.
"""

from __future__ import annotations

import argparse
import os
import sys

import requests

API = "https://api.github.com"
REPO = "baldwin-cyber/WantaOsint"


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
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", default="v1.1.0")
    parser.add_argument("--workflow", default="apk.yml")
    args = parser.parse_args()

    token = read_token()
    if not token:
        raise SystemExit("Token bulunamadi")

    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "wanta-osint-dispatch",
    }
    response = requests.post(
        API + "/repos/{}/actions/workflows/{}/dispatches".format(REPO, args.workflow),
        headers=headers,
        json={"ref": "main", "inputs": {"tag": args.tag}},
        timeout=60,
    )
    if response.status_code in (200, 201, 204):
        print("APK is akisi tetiklendi:", args.tag)
        return 0
    print("Hata:", response.status_code, response.text[:400])
    return 1


if __name__ == "__main__":
    sys.exit(main())
