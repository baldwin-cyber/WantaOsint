"""Telefon numarasi istihbarati.

Kural: sorgu uretmek bulgu DEGILDIR. Bu modul:
  - numaranin bicimini ve onek bilgisini dogrular (bilgi),
  - arama motorlarinda numarayi GERCEKTEN arar,
  - yalnizca sonuc metninde numaranin gectigi sayfalari bulgu olarak yazar.
"""

from __future__ import annotations

import re
from typing import List, Optional

from ..core.data import COUNTRY_CODES, PHONE_PREFIXES, TURK_OPERATORS
from ..core.findings import Finding, Result
from ..core.utils import mentions_number
from .search import search_all

DIGITS = re.compile(r"[^0-9]+")


def normalize_number(value: str, default_cc: str = "") -> dict:
    """Numarayi temizler ve muhtemel ulke kodunu belirler."""
    raw = (value or "").strip()
    digits = DIGITS.sub("", raw)
    info = {
        "raw": raw,
        "digits": digits,
        "international": digits.startswith("00") or raw.startswith("+"),
        "country_code": "",
        "country": "",
        "national": digits,
        "operator": "",
        "valid": False,
    }
    if not digits:
        return info
    if digits.startswith("00"):
        digits = digits[2:]
    elif raw.startswith("+"):
        pass
    else:
        if default_cc:
            digits = default_cc.lstrip("+") + digits
            info["country_code"] = default_cc.lstrip("+")
            info["country"] = COUNTRY_CODES.get(default_cc.lstrip("+").upper(), "")
    for code in sorted(PHONE_PREFIXES.keys(), key=len, reverse=True):
        if digits.startswith(code):
            info["country_code"] = code
            info["country"] = PHONE_PREFIXES[code][1]
            info["national"] = digits[len(code):]
            break
    if not info["country_code"]:
        info["country_code"] = default_cc.lstrip("+")
        info["country"] = COUNTRY_CODES.get(default_cc.lstrip("+").upper(), "")
    info["national"] = digits[len(info["country_code"]):] if info["country_code"] else digits
    info["valid"] = 7 <= len(info["national"]) <= 12 and bool(info["country_code"])
    for prefix, name in TURK_OPERATORS.items():
        if info["national"].startswith(prefix):
            info["operator"] = name
            break
    return info


def build_queries(number: str, name: str = "") -> List[tuple]:
    """Arama sorgulari uretir. Bunlar bulgu degil, yalnizca aramak icin kullanilir."""
    queries = [
        ("Genel", '"{0}"'.format(number)),
        ("Sosyal medya", '"{0}" (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:x.com)'.format(number)),
        ("Ilan / iletisim", '"{0}" (iletisim OR telefon OR adres OR whatsapp)'.format(number)),
        ("Sizinti", '"{0}" (site:pastebin.com OR site:hastebin.com OR site:rentry.io OR site:ghostbin.com)'.format(number)),
        ("Belge", '"{0}" (filetype:pdf OR filetype:doc OR filetype:xls OR filetype:vcf)'.format(number)),
    ]
    if name:
        queries.append(("Isim ile eslesme", '"{0}" "{1}"'.format(number, name)))
    return queries


def run(http, number: str, name: str = "", default_cc: str = "",
        search_enabled: bool = True, progress=None) -> Result:
    result = Result(module="phone", target=number)
    info = normalize_number(number, default_cc)
    if not info["digits"]:
        result.error("telefon numarasi bos")
        return result.finish()

    digits = info["digits"]
    if digits.startswith("00"):
        digits = digits[2:]
    e164 = "+{}{}".format(info["country_code"], info["national"]) if info["country_code"] else digits

    result.add(
        Finding(
            module="phone",
            title="Numara bicimi",
            value=e164,
            severity="info" if info["valid"] else "medium",
            confidence="high",
            detail="Ulke kodu: +{} ({}) | Operator oneki: {} | Bicim gecerli: {}".format(
                info["country_code"] or "?", info["country"] or "bilinmiyor",
                info["operator"] or "bilinmiyor", "evet" if info["valid"] else "hayir"),
            extra=info,
            kind="info",
        )
    )

    queries = build_queries(digits, name)
    result.meta = {
        "numara": e164,
        "ulke": info["country"],
        "operator": info["operator"],
        "sorgular": [query for _label, query in queries],
    }

    if not search_enabled:
        return result.finish()

    if progress:
        try:
            progress("Telefon web'de araniyor ({} sorgu, paralel)".format(len(queries)))
        except Exception:
            pass
    batches = http.map(queries, lambda item: search_all(http, item[1], ["DuckDuckGo", "Bing"], 12))
    seen = set()
    for (label, _query), rows in zip(queries, batches):
        if isinstance(rows, Exception):
            result.error("arama hatasi ({}): {}".format(label, rows))
            continue
        for row in rows:
            blob = "{} {} {}".format(row.get("title", ""), row.get("snippet", ""), row.get("url", ""))
            if not mentions_number(blob, digits):
                continue
            url = row.get("url") or ""
            if not url or url in seen:
                continue
            seen.add(url)
            result.add(
                Finding(
                    module="phone",
                    title="Numara gecen sayfa ({})".format(label),
                    value=(row.get("title") or url)[:200],
                    url=url,
                    severity="low",
                    confidence="high",
                    detail="Numara sayfa metninde dogrulandi | Motor: {}".format(row.get("engine", "?")),
                )
            )

    result.meta["dogrulanmis_sayfa"] = len(seen)
    result.finish()
    return result
