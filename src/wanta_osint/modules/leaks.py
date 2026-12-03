"""Sizinti arama modulu: paste siteleri, HIBP parola API'si, veri sayaclari."""

from __future__ import annotations

import hashlib
from typing import List

from ..core.findings import Finding, Result
from ..core.net import Http

PASTE_SITES = [
    ("Pastebin", "site:pastebin.com"),
    ("Hastebin", "site:hastebin.com"),
    ("Ghostbin", "site:ghostbin.com"),
    ("Rentry", "site:rentry.io"),
    ("ControlC", "site:controlc.com"),
    ("Paste.ee", "site:paste.ee"),
    ("DPaste", "site:dpaste.org"),
    ("PrivateBin", "site:privatebin.net"),
    ("GitHub Gist", "site:gist.github.com"),
    ("Bitbucket", "site:bitbucket.org"),
]

BREACH_SITES = [
    ("Have I Been Pwned", "https://haveibeenpwned.com/"),
    ("LeakCheck", "https://leakcheck.io/"),
    ("DeHashed", "https://www.dehashed.com/"),
    ("Intelligence X", "https://intelx.io/"),
    ("Hunter.io", "https://hunter.io/"),
    ("EmailRep", "https://emailrep.io/"),
    ("Gravatar", "https://gravatar.com/"),
]


def check_password(http: Http, password: str) -> dict:
    """HIBP Pwned Passwords aralık API'si ile parola sizinti kontrolu (ucretsiz)."""
    if not password:
        return {}
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    response = http.get("https://api.pwnedpasswords.com/range/{}".format(prefix))
    if not response.ok:
        return {"error": "HTTP {}".format(response.status)}
    count = 0
    found = False
    for line in response.text.splitlines():
        piece = line.strip().split(":")
        if len(piece) != 2:
            continue
        if piece[0].upper() == suffix:
            found = True
            try:
                count = int(piece[1])
            except ValueError:
                count = 0
            break
    return {"found": found, "count": count, "prefix": prefix, "suffix": suffix}


def run(http: Http, target: str, password: str = "") -> Result:
    result = Result(module="leaks", target=target)
    target = (target or "").strip()
    if not target and not password:
        result.error("hedef bos")
        return result.finish()

    if target:
        for name, site in PASTE_SITES:
            query = '"{0}" {1}'.format(target, site)
            result.add(
                Finding(
                    module="leaks",
                    title="Paste arama: {}".format(name),
                    value=query,
                    url="https://www.google.com/search?q=" + query.replace(" ", "+").replace('"', "%22"),
                    severity="medium",
                    confidence="medium",
                    detail="Herkese acik yapistirma depolarinda arama sorgusu",
                )
            )
        for name, url in BREACH_SITES:
            result.add(
                Finding(
                    module="leaks",
                    title="Veri sayaci: {}".format(name),
                    value=url,
                    url=url,
                    severity="info",
                    confidence="medium",
                    detail="Sifre sizintisi kontrolu icin manuel dogrulama",
                )
            )

    if password:
        outcome = check_password(http, password)
        if outcome.get("error"):
            result.error("Pwned Passwords API hatasi: {}".format(outcome["error"]))
        elif outcome.get("found"):
            result.add(
                Finding(
                    module="leaks",
                    title="Parola bir veri ihlalinde bulundu",
                    value="{} kez goruldu".format(outcome.get("count", 0)),
                    severity="critical",
                    confidence="high",
                    detail="SHA1 onek: {}... (parola acikca gonderilmedi)".format(outcome.get("prefix")),
                )
            )
        else:
            result.add(
                Finding(
                    module="leaks",
                    title="Parola bilinen ihlallerde bulunamadi",
                    value="Pwned Passwords",
                    severity="info",
                    confidence="medium",
                    detail="Parola yalnizca SHA1 oneki ile sorgulandi, tam parola gonderilmedi",
                )
            )

    result.meta = {"hedef": target, "parola_kontrol_edildi": bool(password)}
    result.finish()
    return result
