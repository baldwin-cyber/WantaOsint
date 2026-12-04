"""Kullanici adi turetme: varyasyonlar, e-postadan ve isimden adaylar.

Uretilen adlar TAHMINDIR. Sadece platformda gercekten bulunan hesaplar
sonuc tablosuna yazilir; uretilen adlar tabloya girmez.
"""

from __future__ import annotations

import re
from typing import List

SEPARATORS = ["", ".", "_", "-"]
SUFFIXES = ["", "0", "1", "07", "34", "06", "35", "99", "x", "tr", "_tr", "real", "official"]
YEAR_HINTS = ["1985", "1990", "1995", "1998", "2000", "2001", "2002"]


def _clean(value: str) -> str:
    value = (value or "").strip().lstrip("@")
    return re.sub(r"[^A-Za-z0-9._\-]", "", value)


def variants(username: str, limit: int = 24) -> List[str]:
    """Bir kullanici adinin olasi yazim turevleri."""
    base = _clean(username)
    if not base:
        return []
    results: List[str] = []
    seen = set()

    def add(item: str) -> None:
        item = item.strip("._-")
        if len(item) < 3 or len(item) > 40:
            return
        lowered = item.lower()
        if lowered in seen:
            return
        seen.add(lowered)
        results.append(item)

    add(base)
    compact = re.sub(r"[._\-]", "", base)
    add(compact)
    parts = [part for part in re.split(r"[._\-]+", base) if part]
    if len(parts) >= 2:
        for sep in SEPARATORS:
            add(sep.join(parts))
            add(sep.join(parts).lower())
        add(parts[0] + parts[-1])
        add(parts[0] + parts[-1][:1])
        add(parts[0][:1] + parts[-1])
    for suffix in SUFFIXES:
        add(compact + suffix)
    for year in YEAR_HINTS[:4]:
        add(compact + year)
    return results[:limit]


def from_email(email: str, limit: int = 20) -> List[str]:
    """E-posta adresinden olasi kullanici adlari."""
    email = (email or "").strip().lower()
    if "@" not in email:
        return []
    local = email.split("@", 1)[0]
    results: List[str] = []
    seen = set()

    def add(item: str) -> None:
        item = _clean(item)
        if len(item) < 3 or item.lower() in seen:
            return
        seen.add(item.lower())
        results.append(item)

    add(local)
    add(local.replace(".", ""))
    add(local.replace(".", "_"))
    add(local.replace(".", "-"))
    add(re.sub(r"\d+$", "", local))
    add(local.split(".")[0])
    if "." in local:
        pieces = [piece for piece in local.split(".") if piece]
        if len(pieces) >= 2:
            add(pieces[0] + pieces[-1])
            add(pieces[0] + pieces[-1][:1])
    for extra in variants(local, limit=limit):
        add(extra)
    return results[:limit]


def from_name(name: str, limit: int = 20) -> List[str]:
    """Ad soyaddan olasi kullanici adlari."""
    cleaned = re.sub(r"[^A-Za-z0-9\s]", " ", (name or "").lower())
    parts = [part for part in cleaned.split() if len(part) > 1]
    if not parts:
        return []
    results: List[str] = []
    seen = set()

    def add(item: str) -> None:
        item = _clean(item)
        if len(item) < 3 or item.lower() in seen:
            return
        seen.add(item.lower())
        results.append(item)

    first, last = parts[0], parts[-1]
    for sep in SEPARATORS:
        add(sep.join([first, last]))
    add(first + last[:1])
    add(first[:1] + last)
    add(last + first[:1])
    if len(parts) > 2:
        add("".join(parts))
    for extra in variants(first + last, limit=limit):
        add(extra)
    return results[:limit]
