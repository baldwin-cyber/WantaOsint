"""Telefon numarasi istihbarati: bicim, ulke, operator, kesif sorgulari."""

from __future__ import annotations

import re
from typing import List, Optional

from ..core.data import COUNTRY_CODES, PHONE_PREFIXES, TURK_OPERATORS
from ..core.findings import Finding, Result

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
    operator = ""
    for prefix, name in TURK_OPERATORS.items():
        if info["national"].startswith(prefix):
            operator = name
            break
    if operator:
        info["operator"] = operator
    return info


def build_queries(number: str, name: str = "") -> List[tuple]:
    queries = [
        ("Genel arama", '"{0}"'.format(number)),
        ("Siber kayitlar", '"{0}" (site:haveibeenpwned.com OR site:leakcheck OR site:dehashed OR site:spylog OR site:numverify)'.format(number)),
        ("Sosyal medya", '"{0}" (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:twitter.com)'.format(number)),
        ("Ilan / iletisim", '"{0}" (iletisim OR telefon OR adres OR "tel:" OR "telefon")'.format(number)),
        ("Belge", '"{0}" (filetype:pdf OR filetype:doc OR filetype:xls OR filetype:vcf)'.format(number)),
        ("Sizinti", '"{0}" (site:pastebin.com OR site:hastebin.com OR site:rentry.io OR site:ghostbin.com)'.format(number)),
    ]
    if name:
        queries.append(
            ("Isim ile eslesme", '"{0}" "{1}"'.format(number, name))
        )
    return queries


def run(http, number: str, name: str = "", default_cc: str = "") -> Result:
    result = Result(module="phone", target=number)
    info = normalize_number(number, default_cc)
    if not info["digits"]:
        result.error("telefon numarasi bos")
        return result.finish()

    formatted = info["digits"]
    e164 = "+{}{}".format(info["country_code"], info["national"]) if info["country_code"] else formatted
    result.add(
        Finding(
            module="phone",
            title="Numara analizi",
            value=e164,
            severity="info" if info["valid"] else "medium",
            confidence="high",
            detail="Ulke kodu: +{} ({}) | Ulke: {} | Operator tahmini: {} | Gecerli bicim: {}".format(
                info["country_code"] or "?", info["country_code"] or "?",
                info["country"] or "bilinmiyor", info["operator"] or "bilinmiyor",
                "evet" if info["valid"] else "supheli"),
            extra=info,
        )
    )
    if info["country_code"] == "90" and not info["operator"]:
        result.add(
            Finding(
                module="phone",
                title="Operator onayi bulunamadi",
                value=info["national"][:4] + "****",
                severity="info",
                confidence="low",
                detail="Turk Telekom / Turkcell / Vodafone onekleri 050-055 araligindadir",
            )
        )
    if info["country_code"] and not info["country"]:
        result.add(
            Finding(
                module="phone",
                title="Standart olmayan ulke kodu",
                value="+{}".format(info["country_code"]),
                severity="info",
                confidence="low",
            )
        )

    for label, query in build_queries(formatted, name):
        result.add(
            Finding(
                module="phone",
                title="Arama kesfi: {}".format(label),
                value=query,
                url="https://www.google.com/search?q=" + query.replace(" ", "+").replace('"', "%22"),
                severity="info",
                confidence="medium",
                detail="Otomatik sorgulama icin dork",
            )
        )

    for label, url in (
        ("WhatsApp", "https://wa.me/{}".format(formatted)),
        ("Telegram", "https://t.me/+{}".format(formatted)),
        ("numverify", "https://numverify.com/phone-validator?phone={}".format(e164)),
        ("Instagram", "https://www.instagram.com/explore/search/keyword/?q={}".format(formatted)),
    ):
        result.add(
            Finding(
                module="phone",
                title="{} baglantisi".format(label),
                value=url,
                url=url,
                severity="info",
                confidence="medium",
                detail="Manuel dogrulama icin",
            )
        )

    result.meta = {"numara": e164, "ulke": info["country"], "operator": info["operator"]}
    result.finish()
    return result
