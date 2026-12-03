"""Ornek HTML rapor uretir (gercek canli veri ile).

Calistirma:  python tools/sample_report.py
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from wanta_osint.core.net import Http  # noqa: E402
from wanta_osint.core.report import write_report  # noqa: E402
from wanta_osint.modules import dorks, ip, usernames  # noqa: E402


def main() -> int:
    http = Http(timeout=15, workers=8)
    results = [
        usernames.run(http, "torvalds", tags=["dev", "identity"]),
        ip.run(http, "8.8.8.8"),
        dorks.run(http, "example.com", engines=["Google"]),
    ]
    folder = os.path.join(ROOT, "docs")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "ornek-rapor.html")
    write_report(path, results, "Wanta OSINT - Ornek Rapor")
    print("Rapor:", path)
    for result in results:
        print("  {} -> {} bulgu".format(result.module, len(result.findings)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
