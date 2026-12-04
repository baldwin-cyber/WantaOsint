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
from wanta_osint.modules import (archive, deep, dorks, domain, email, github,  # noqa: E402
                                 ip, leaks, mailtrace, phone, search, target,
                                 usernames)

# Bu moduller her zaman en az bir dogrulanmis bulgu uretmelidir.
MUST_HAVE = ("IP (8.8.8.8)", "EMAIL (gmail)", "USERNAMES (dev)", "DERIN PROFIL",
             "GITHUB", "BASLIK IZI", "GENIS TARAMA")

SAMPLE_HEADERS = """Received: from mail.sender.example (mail.sender.example. [203.0.113.10])
        by mx.google.com with ESMTPS id abc123
        for <test@example.com>; Mon, 1 Jan 2024 10:00:00 +0000
Received: from workstation.local (10.0.0.5)
        by mail.sender.example with SMTP id def456
From: Someone <someone@sender.example>
Subject: Test
Message-ID: <abc@sender.example>
Authentication-Results: mx.google.com; spf=pass; dkim=pass
"""


def show(name, result, limit=6):
    real = result.real_findings()
    print("=" * 72)
    print("{} -> {} bulgu | {} sorgu | {} hata | {} sn".format(
        name, len(real), len(result.queries()), len(result.errors), round(result.duration, 1)))
    for item in real[:limit]:
        print("   [{}] {} | {}".format(item.severity, item.title, str(item.value)[:90]))
    for message in result.errors[:3]:
        print("   HATA:", str(message)[:140])
    sys.stdout.flush()


def main() -> int:
    problems = []
    http = Http(timeout=12, workers=8)
    started = time.time()

    plan = [
        ("IP (8.8.8.8)", lambda: ip.run(http, "8.8.8.8")),
        ("EMAIL (gmail)", lambda: email.run(http, "test@gmail.com")),
        ("BASLIK IZI", lambda: mailtrace.run(http, SAMPLE_HEADERS)),
        ("GITHUB", lambda: github.run(http, "torvalds")),
        ("DORKS", lambda: dorks.run(http, "example.com", engines=["Google"])),
        ("SEARCH", lambda: search.run(http, "open source intelligence", engines=["Google News"])),
        ("PHONE", lambda: phone.run(http, "+905321234567")),
        ("LEAKS", lambda: leaks.run(http, "test@gmail.com", "")),
        ("ARCHIVE", lambda: archive.run(http, "example.com")),
        ("USERNAMES (dev)", lambda: usernames.run(http, "torvalds", tags=["dev"])),
        ("DERIN PROFIL", lambda: deep.run(http, "torvalds", tags=["dev", "social"])),
        ("GENIS TARAMA", lambda: target.run(http, "example.com")),
    ]

    for name, runner in plan:
        print(">>> basliyor: {}".format(name))
        sys.stdout.flush()
        try:
            result = runner()
        except Exception as exc:
            print("   MODUL HATASI: {}".format(exc))
            sys.stdout.flush()
            problems.append("{} hata verdi: {}".format(name, exc))
            continue
        show(name, result)

        if name == "BASLIK IZI" and result.meta.get("kaynak_ip") != "203.0.113.10":
            problems.append("baslik izi kaynak IP bulunamadi")
        if name == "DORKS":
            if result.real_findings():
                problems.append("dork uretici bulgu uretiyor (sorgu olmali)")
        elif not result.real_findings() and name not in MUST_HAVE:
            print("   (dogrulanmis eslesme yok - bos sonuc dogru)")
        elif not result.real_findings():
            problems.append("{} hic dogrulanmis bulgu uretmedi".format(name))

        for item in result.real_findings():
            if item.title.startswith(("Arama kesfi", "Paste arama", "Veri sayaci",
                                      "Arama motoru kesfi")):
                problems.append("{} sahte bulgu uretti: {}".format(name, item.title))

    print("=" * 72)
    print("TOPLAM sure: {} sn".format(round(time.time() - started, 1)))
    http.close()

    if problems:
        print("SONUC: SORUN VAR")
        for item in problems:
            print("  -", item)
        return 1
    print("CANLI AG DOGRULAMASI OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
