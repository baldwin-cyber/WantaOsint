"""Genis tarama: tek hedef, hedef tipine gore coklu modul.

Kullanicinin istegi: "internete derinlemesine bakilsin, hesap hakkinda her sey
arastirilsin". Bu modul hedefin tipini belirler ve ilgili tum modulleri sirayla
calistirip tek sonucta birlestirir. Uretilen hicbir sey tahmin degildir; alt
modullerin dogruladigi bulgular aktarilir.
"""

from __future__ import annotations

import re
from typing import List, Optional

from ..core.findings import Result
from ..core.net import Http
from ..core.utils import is_email

PLANS = {
    "username": ["usernames", "github", "search"],
    "email": ["email", "leaks", "search"],
    "phone": ["phone", "search"],
    "ip": ["ip", "search"],
    "domain": ["domain", "archive", "search"],
}

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
PHONE_RE = re.compile(r"^\+?[0-9][0-9\s().\-]{7,17}$")


def detect(target: str) -> str:
    """Hedefin tipini belirler."""
    value = (target or "").strip()
    if not value:
        return "username"
    if is_email(value):
        return "email"
    if IP_RE.match(value):
        return "ip"
    if PHONE_RE.match(value) and sum(character.isdigit() for character in value) >= 9:
        return "phone"
    cleaned = value.split("//")[-1].split("/")[0]
    if "." in cleaned and "@" not in cleaned:
        tail = cleaned.rsplit(".", 1)[-1].lower()
        if len(tail) >= 2 and tail.isalpha():
            return "domain"
    return "username"


def _search_query(kind: str, target: str) -> str:
    if kind == "domain":
        return "site:{}".format(target)
    return '"{}"'.format(target)


def run(http: Http, target: str, deep: bool = True, progress=None) -> Result:
    result = Result(module="target", target=target)
    target = (target or "").strip()
    if not target:
        result.error("hedef bos")
        return result.finish()

    kind = detect(target)
    plan = PLANS.get(kind, ["search"])
    result.meta = {"hedef_tipi": kind, "moduller": plan, "alt_sonuclar": {}}

    def report(message: str) -> None:
        if progress:
            try:
                progress(message)
            except Exception:
                pass

    for module in plan:
        report("{} taraniyor ({}/{})".format(module, plan.index(module) + 1, len(plan)))
        try:
            if module == "usernames":
                from . import usernames

                sub = usernames.run(http, target, deep=deep, progress=progress)
            elif module == "github":
                from . import github

                sub = github.run(http, target, token=None, mode="profile")
            elif module == "email":
                from . import email as email_module

                sub = email_module.run(http, target, progress=progress)
            elif module == "leaks":
                from . import leaks

                sub = leaks.run(http, target, progress=progress)
            elif module == "phone":
                from . import phone as phone_module

                sub = phone_module.run(http, target, progress=progress)
            elif module == "ip":
                from . import ip as ip_module

                sub = ip_module.run(http, target, scan_ports=False)
            elif module == "domain":
                from . import domain as domain_module

                sub = domain_module.run(http, target, deep=deep, scan_ports=False)
            elif module == "archive":
                from . import archive

                sub = archive.run(http, target)
            elif module == "search":
                from . import search as search_module

                sub = search_module.run(http, _search_query(kind, target),
                                        engines=["DuckDuckGo", "Bing", "Google News"])
            else:
                continue
        except Exception as exc:
            result.error("{} hatasi: {}".format(module, exc))
            continue

        result.meta["alt_sonuclar"][module] = len(sub.real_findings())
        result.merge(sub)

    # Ayni bulguyu birden fazla modul uretmisse teke indir
    seen = set()
    unique = []
    for item in result.findings:
        key = (item.module, item.title, item.value, item.url)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    result.findings = unique
    result.meta["bulgu_sayisi"] = len(result.real_findings())
    result.finish()
    return result
