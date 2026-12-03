"""Canli ag dogrulamasi: her modulun gercekten veri topladigini kontrol eder.

Calistirma:
    python tests/smoke_check.py
"""

from __future__ import annotations

import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from wanta_osint.core.net import Http  # noqa: E402
from wanta_osint.modules import (archive, dorks, domain, email, github, ip,  # noqa: E402
                                 leaks, phone, search, usernames)


def show(name, result, limit=6):
    print("=" * 72)
    print("{} -> {} bulgu | {} hata | {} sn".format(
        name, len(result.findings), len(result.errors), round(result.duration, 1)))
    for item in result.findings[:limit]:
        print("   [{}] {} | {}".format(item.severity, item.title, str(item.value)[:90]))
    for message in result.errors[:3]:
        print("   HATA:", str(message)[:140])


def main() -> int:
    http = Http(timeout=12, workers=8)
    started = time.time()

    show("DORKS", dorks.run(http, "example.com", engines=["Google"]), 3)
    show("IP (8.8.8.8)", ip.run(http, "8.8.8.8"))
    show("EMAIL (gmail)", email.run(http, "test@gmail.com"), 8)
    show("USERNAMES (dev)", usernames.run(http, "torvalds", tags=["dev"]), 8)
    show("PHONE", phone.run(http, "+905321234567"), 4)
    show("LEAKS", leaks.run(http, "test@gmail.com", ""), 3)
    show("GITHUB", github.run(http, "torvalds"), 5)
    show("SEARCH", search.run(http, "open source intelligence", engines=["Google News"]), 5)
    show("ARCHIVE", archive.run(http, "example.com"), 5)

    print("=" * 72)
    print("TOPLAM sure: {} sn".format(round(time.time() - started, 1)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
