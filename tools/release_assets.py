"""Release varliklarini listeler ve APK dosyasini standart ada cevirir."""

from __future__ import annotations

import os
import sys

import requests

API = "https://api.github.com"
REPO = "baldwin-cyber/WantaOsint"


def token() -> str:
    path = os.path.join(os.path.expanduser("~"), "Desktop", "github_token.txt")
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read().strip()


def headers(value: str) -> dict:
    return {
        "Authorization": "Bearer " + value,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "wanta-osint-assets",
    }


def main() -> int:
    value = token()
    for tag in ("v1.0.0", "v1.1.0", "v1.2.0", "v1.3.0", "v1.4.0"):
        response = requests.get("{}/repos/{}/releases/tags/{}".format(API, REPO, tag),
                                headers=headers(value), timeout=60)
        if response.status_code != 200:
            print(tag, "-> bulunamadi", response.status_code)
            continue
        release = response.json()
        assets = release.get("assets") or []
        print("{} -> {} varlik".format(tag, len(assets)))
        for asset in assets:
            print("   {} | {:.1f} MB | id={}".format(asset["name"],
                                                     asset["size"] / 1048576, asset["id"]))
        # APK dosyasini standart ada cevir
        want = "WantaOsint-{}.apk".format(tag.lstrip("v"))
        if not any(asset["name"] == want for asset in assets):
            for asset in assets:
                if asset["name"].lower().endswith(".apk"):
                    patch = requests.patch(
                        "{}/repos/{}/releases/assets/{}".format(API, REPO, asset["id"]),
                        headers=headers(value), json={"name": want}, timeout=60)
                    print("   yeniden adlandirildi -> {} ({})".format(want, patch.status_code))
                    break
    return 0


if __name__ == "__main__":
    sys.exit(main())
