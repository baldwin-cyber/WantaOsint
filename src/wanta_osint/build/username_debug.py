"""Kullanici adi taramasi: bulunan platform sayisi dogrulamasi."""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from wanta_osint.core.net import Http  # noqa: E402
from wanta_osint.modules import usernames  # noqa: E402

http = Http(timeout=20, workers=12)
result = usernames.run(http, "torvalds", deep=True)
meta = result.meta
print("platform:", meta.get("platform_sayisi"))
print("bulunan:", meta.get("bulunan_profil"))
print("engellenen:", meta.get("engellenen_platform"))
print("bulunamayan:", len(meta.get("bulunamayan_platform") or []))
print("bulunan platformlar:", [item.title.replace(" hesabi bulundu", "")
                              for item in result.real_findings()
                              if item.title.endswith("hesabi bulundu")])
print("engellenenler:", [item.title for item in result.real_findings()
                         if "erisim engellendi" in item.title])
print("toplam gercek bulgu:", len(result.real_findings()))
http.close()
