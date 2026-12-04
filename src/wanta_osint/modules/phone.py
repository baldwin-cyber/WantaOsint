"""Telefon numarasi istihbarati.

Kural: sorgu uretmek bulgu DEGILDIR. Bu modul:
  - numaranin bicimini, ulkesini, hat tipini ve operator onekini dogrular (bilgi),
  - arama motorlarinda numarayi GERCEKTEN arar,
  - yalnizca sonuc metninde numaranin gectigi sayfalari bulgu olarak yazar.

Operator bilgisi numaranin ILK TAHSIS edildigi isletmeciyi gosterir; numara
tasima (MNP) nedeniyle guncel operator farkli olabilir.
"""

from __future__ import annotations

import re
from typing import List

from ..core.data import (COUNTRY_CODES, PHONE_PREFIXES, TURK_LANDLINE,
                         TURK_OPERATORS, TURK_SPECIAL_NUMBERS)
from ..core.findings import Finding, Result
from ..core.utils import mentions_number
from .search import search_all

DIGITS = re.compile(r"[^0-9]+")


def normalize_number(value: str, default_cc: str = "") -> dict:
    """Numarayi temizler; ulke, hat tipi ve operator onekini belirler."""
    raw = (value or "").strip()
    digits = DIGITS.sub("", raw)
    info = {
        "raw": raw,
        "digits": digits,
        "international": raw.startswith("+") or digits.startswith("00"),
        "country_code": "",
        "country": "",
        "national": digits,
        "operator": "",
        "hat_tipi": "",
        "il": "",
        "ozel": "",
        "valid": False,
        "ulusal_varsayim": "",
    }
    if not digits:
        return info

    if digits.startswith("00"):
        digits = digits[2:]
    elif not raw.startswith("+"):
        national = digits[1:] if digits.startswith("0") else digits
        if default_cc:
            digits = default_cc.lstrip("+") + national
        elif len(national) == 10 and national.startswith("5"):
            # Turkiye ulusal mobil bicimi: 05XX XXX XX XX
            digits = "90" + national
            info["ulusal_varsayim"] = "TR"
        else:
            digits = national

    for code in sorted(PHONE_PREFIXES.keys(), key=len, reverse=True):
        if digits.startswith(code):
            info["country_code"] = code
            info["country"] = PHONE_PREFIXES[code][1]
            break
    if not info["country_code"] and default_cc:
        info["country_code"] = default_cc.lstrip("+")
        info["country"] = COUNTRY_CODES.get(default_cc.lstrip("+").upper(), "")
        if not info["country"]:
            info["country"] = PHONE_PREFIXES.get(info["country_code"], ("", ""))[1]

    info["digits"] = digits
    info["national"] = digits[len(info["country_code"]):] if info["country_code"] else digits
    info["valid"] = 7 <= len(info["national"]) <= 12 and bool(info["country_code"])

    if info["country_code"] == "90":
        national = info["national"]
        prefix3 = national[:3]
        if prefix3 in TURK_OPERATORS:
            info["operator"] = TURK_OPERATORS[prefix3]
            info["hat_tipi"] = "mobil"
        elif prefix3 in TURK_SPECIAL_NUMBERS:
            info["ozel"] = TURK_SPECIAL_NUMBERS[prefix3]
            info["hat_tipi"] = "ozel hizmet numarasi"
        elif prefix3 in TURK_LANDLINE:
            info["il"] = TURK_LANDLINE[prefix3]
            info["hat_tipi"] = "sabit hat"
        elif national.startswith("444"):
            info["ozel"] = TURK_SPECIAL_NUMBERS.get("444", "")
            info["hat_tipi"] = "ozel hizmet numarasi"
        elif national.startswith("5"):
            info["hat_tipi"] = "mobil"
            info["operator"] = "bilinmiyor (tahsis edilmemis blok)"
        else:
            info["hat_tipi"] = "bilinmiyor"
    else:
        info["hat_tipi"] = "bilinmiyor (ulke tablosu operator bilgisi icermiyor)"

    return info


def build_queries(number: str, name: str = "") -> List[tuple]:
    """Arama sorgulari uretir. Bunlar bulgu degil, yalnizca aramak icin kullanilir."""
    queries = [
        ("Genel", '"{0}"'.format(number)),
        ("Sosyal medya", '"{0}" (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:x.com)'.format(number)),
        ("Ilan / iletisim", '"{0}" (iletisim OR telefon OR adres OR whatsapp)'.format(number)),
        ("Sizinti", '"{0}" (site:pastebin.com OR site:hastebin.com OR site:rentry.co OR site:ghostbin.com)'.format(number)),
        ("Belge", '"{0}" (filetype:pdf OR filetype:doc OR filetype:xls OR filetype:vcf)'.format(number)),
        ("Sikayet / dolandiricilik", '"{0}" (sikayet OR dolandirici OR spam OR arayan)'.format(number)),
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
    e164 = "+{}{}".format(info["country_code"], info["national"]) if info["country_code"] else digits

    detail_parts = [
        "Ulke kodu: +{} ({})".format(info["country_code"] or "?", info["country"] or "bilinmiyor"),
        "Hat tipi: {}".format(info["hat_tipi"] or "bilinmiyor"),
        "Operator oneki: {}".format(info["operator"] or "bilinmiyor"),
    ]
    if info["il"]:
        detail_parts.append("Il: {}".format(info["il"]))
    if info["ozel"]:
        detail_parts.append("Ozel numara: {}".format(info["ozel"]))
    if info["ulusal_varsayim"]:
        detail_parts.append("Ulusal bicimden {} varsayildi".format(info["ulusal_varsayim"]))
    detail_parts.append("Bicim gecerli: {}".format("evet" if info["valid"] else "hayir"))
    detail_parts.append("NOT: operator bilgisi ilk tahsisi gosterir; numara tasinmis olabilir")

    result.add(
        Finding(
            module="phone",
            title="Numara bicimi",
            value=e164,
            severity="info" if info["valid"] else "medium",
            confidence="high",
            detail=" | ".join(detail_parts),
            extra=info,
            kind="info",
        )
    )

    queries = build_queries(digits, name)
    result.meta = {
        "numara": e164,
        "ulke": info["country"],
        "operator": info["operator"],
        "hat_tipi": info["hat_tipi"],
        "il": info["il"],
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
