"""Derin profil, genis tarama ve baslik izi dogrulama testi."""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from wanta_osint.core.net import Http  # noqa: E402
from wanta_osint.modules import deep, email, leaks, mailtrace, phone, target  # noqa: E402

SAMPLE_HEADERS = """Delivered-To: test@example.com
Received: from mail.sender.example (mail.sender.example. [203.0.113.10])
        by mx.google.com with ESMTPS id abc123
        for <test@example.com>; Mon, 1 Jan 2024 10:00:00 +0000
Received: from workstation.local (10.0.0.5)
        by mail.sender.example with SMTP id def456;
        Mon, 1 Jan 2024 09:59:00 +0000
From: Someone <someone@sender.example>
To: test@example.com
Subject: Test
Date: Mon, 1 Jan 2024 10:00:00 +0000
Message-ID: <abc@sender.example>
Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass
X-Mailer: Example Mailer 1.0
"""


def main() -> int:
    problems = []
    http = Http(timeout=20, workers=12)

    # --- derin profil ----------------------------------------------------
    result = deep.run(http, "torvalds")
    real = result.real_findings()
    print("DERIN PROFIL: {} bulgu | {} hata".format(len(real), len(result.errors)))
    for item in real[:18]:
        print("   [{}] {} -> {}".format(item.severity, item.title, str(item.value)[:90]))
    if not real:
        problems.append("derin profil hic bulgu uretmedi")
    if result.queries():
        problems.append("derin profil sorgu uretti (tabloya girmemeli)")

    # --- baslik izi ------------------------------------------------------
    trace = mailtrace.run(http, SAMPLE_HEADERS)
    print("BASLIK IZI: {} bulgu | kaynak IP: {}".format(
        len(trace.real_findings()), trace.meta.get("kaynak_ip")))
    for item in trace.real_findings()[:12]:
        print("   [{}] {} -> {}".format(item.severity, item.title, str(item.value)[:90]))
    if trace.meta.get("kaynak_ip") != "203.0.113.10":
        problems.append("baslik izi kaynak IP'yi bulamadi: {}".format(trace.meta.get("kaynak_ip")))

    # --- telefon (sahte sonuc olmamali) ----------------------------------
    phone_result = phone.run(http, "+905321234567", search_enabled=True)
    real_phone = phone_result.real_findings()
    print("TELEFON: {} bulgu | dogrulanmis sayfa: {}".format(
        len(real_phone), phone_result.meta.get("dogrulanmis_sayfa", 0)))
    for item in real_phone[:10]:
        print("   [{}] {} -> {}".format(item.severity, item.title, str(item.value)[:90]))
    for item in real_phone:
        if item.kind == "query":
            problems.append("telefon modulu sorgu bulgusu uretti")
        if item.title.startswith("Arama kesfi"):
            problems.append("telefon modulu sahte 'Arama kesfi' bulgusu uretti")

    # --- e-posta ---------------------------------------------------------
    mail_result = email.run(http, "test@gmail.com", search_enabled=True)
    print("E-POSTA: {} bulgu".format(len(mail_result.real_findings())))
    for item in mail_result.real_findings()[:10]:
        print("   [{}] {} -> {}".format(item.severity, item.title, str(item.value)[:90]))
    for item in mail_result.real_findings():
        if item.title.startswith("Arama motoru kesfi"):
            problems.append("e-posta modulu sahte kesif bulgusu uretti")

    # --- sizinti ---------------------------------------------------------
    leak_result = leaks.run(http, "test@gmail.com", search_enabled=True)
    print("SIZINTI: {} bulgu".format(len(leak_result.real_findings())))
    for item in leak_result.real_findings()[:8]:
        print("   [{}] {} -> {}".format(item.severity, item.title, str(item.value)[:90]))
    for item in leak_result.real_findings():
        if item.title.startswith("Paste arama") or item.title.startswith("Veri sayaci"):
            problems.append("sizinti modulu sahte bulgu uretti")

    # --- genis tarama ----------------------------------------------------
    wide = target.run(http, "torvalds", deep=True)
    print("GENIS TARAMA: {} bulgu | tip: {} | moduller: {}".format(
        len(wide.real_findings()), wide.meta.get("hedef_tipi"), wide.meta.get("moduller")))
    if not wide.real_findings():
        problems.append("genis tarama bos")

    # --- hedef tipi tespiti ----------------------------------------------
    for value, expected in (("a@b.com", "email"), ("8.8.8.8", "ip"), ("+905321234567", "phone"),
                            ("example.com", "domain"), ("torvalds", "username")):
        got = target.detect(value)
        if got != expected:
            problems.append("tip tespiti hatali: {} -> {} (beklenen {})".format(value, got, expected))

    http.close()

    if problems:
        print("SONUC: SORUN VAR")
        for item in problems:
            print("  -", item)
        return 1
    print("DERIN PROFIL + BASLIK IZI + GERCEK SONUC KURALI OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
