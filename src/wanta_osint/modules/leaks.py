"""Sizinti arama modulu.

Kural: "site:pastebin.com'da ara" bir bulgu DEGILDIR. Bu modul arama motorlarinda
gercekten arama yapar ve yalnizca hedefin sonuc metninde gectigi sayfalari yazar.
Parola kontrolu HIBP Pwned Passwords aralik API'si ile yapilir (anahtarsiz).
"""

from __future__ import annotations

import hashlib
from typing import List

from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import mentions_text
from .search import search_all

PASTE_SITES = [
    ("Pastebin", "site:pastebin.com"),
    ("Hastebin", "site:hastebin.com"),
    ("Ghostbin", "site:ghostbin.com"),
    ("Rentry", "site:rentry.io"),
    ("ControlC", "site:controlc.com"),
    ("Paste.ee", "site:paste.ee"),
    ("GitHub Gist", "site:gist.github.com"),
]


def check_password(http: Http, password: str) -> dict:
    """HIBP Pwned Passwords aralik API'si ile parola sizinti kontrolu (ucretsiz)."""
    if not password:
        return {}
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    response = http.get("https://api.pwnedpasswords.com/range/{}".format(prefix))
    if not response.ok:
        return {"error": "HTTP {}".format(response.status)}
    for line in response.text.splitlines():
        piece = line.strip().split(":")
        if len(piece) != 2:
            continue
        if piece[0].upper() == suffix:
            try:
                count = int(piece[1])
            except ValueError:
                count = 0
            return {"found": True, "count": count, "prefix": prefix}
    return {"found": False, "count": 0, "prefix": prefix}


def run(http: Http, target: str, password: str = "", search_enabled: bool = True,
        progress=None) -> Result:
    result = Result(module="leaks", target=target)
    target = (target or "").strip()
    if not target and not password:
        result.error("hedef bos")
        return result.finish()

    queries: List[tuple] = []
    if target:
        queries.append(("Genel", '"{0}"'.format(target)))
        for name, site in PASTE_SITES:
            queries.append((name, '"{0}" {1}'.format(target, site)))
    result.meta = {"hedef": target, "sorgular": [query for _label, query in queries]}

    if target and search_enabled:
        if progress:
            try:
                progress("Sizinti araniyor ({} sorgu, paralel)".format(len(queries)))
            except Exception:
                pass
        batches = http.map(queries, lambda item: search_all(http, item[1], ["DuckDuckGo", "Bing"], 10))
        seen = set()
        for (label, _query), rows in zip(queries, batches):
            if isinstance(rows, Exception):
                result.error("arama hatasi ({}): {}".format(label, rows))
                continue
            for row in rows:
                blob = "{} {} {}".format(row.get("title", ""), row.get("snippet", ""), row.get("url", ""))
                if not mentions_text(blob, target):
                    continue
                url = row.get("url") or ""
                if not url or url in seen:
                    continue
                seen.add(url)
                result.add(
                    Finding(
                        module="leaks",
                        title="Hedefin gectigi sayfa ({})".format(label),
                        value=(row.get("title") or url)[:200],
                        url=url,
                        severity="medium",
                        confidence="high",
                        detail="Hedef sayfa metninde dogrulandi | Motor: {}".format(row.get("engine", "?")),
                    )
                )
        result.meta["dogrulanmis_sayfa"] = len(seen)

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
                    confidence="high",
                    detail="Parola yalnizca SHA1 oneki ile sorgulandi, tam parola gonderilmedi",
                    kind="info",
                )
            )

    result.meta["parola_kontrol_edildi"] = bool(password)
    result.finish()
    return result
