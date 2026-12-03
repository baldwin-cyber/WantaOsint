"""Yerel degisiklikleri GitHub deposuna gonderir.

Kullanim:
    python tools/push.py "commit mesaji"
"""

from __future__ import annotations

import base64
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = "https://api.github.com"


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


def git(token: str, *args, check=True):
    auth = base64.b64encode("x-access-token:{}".format(token).encode()).decode()
    command = ["git", "-c", "http.extraheader=AUTHORIZATION: basic {}".format(auth)] + list(args)
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if check and result.returncode != 0:
        print(result.stdout)
        print(result.stderr)
        raise SystemExit(result.returncode)
    return result


def main() -> int:
    message = sys.argv[1] if len(sys.argv) > 1 else "guncelleme"
    token = read_token()
    if not token:
        raise SystemExit("Token bulunamadi")
    git(token, "init", "-b", "main")
    git(token, "config", "user.name", "baldwin-cyber")
    git(token, "config", "user.email", "baldwin-cyber@users.noreply.github.com")
    git(token, "config", "core.autocrlf", "false")
    git(token, "add", "-A")
    status = git(token, "status", "--short")
    if not status.stdout.strip():
        print("Degisiklik yok")
        return 0
    git(token, "commit", "-m", message)
    git(token, "push", "origin", "main")
    print("Push tamam:", message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
