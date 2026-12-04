"""Derin kaynaklar: yeni veri kaynaklarini hedef tipine gore birlestirir.

Her kaynak kendi moduludur ve kendi dogrulama kuralini uygular. Bu modul
yalnizca secimi ve birlestirmeyi yapar; hicbir kaynak sahte sonuc uretmez.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from ..core.findings import Result
from ..core.net import Http
from ..core.utils import is_email

# anahtar -> (gorunen ad, calistirici, uygun hedef tipleri)
SOURCES: Dict[str, Tuple[str, str, List[str]]] = {
    "shodan": ("Shodan InternetDB (port / CVE)", "shodan", ["ip"]),
    "crtsh": ("crt.sh sertifika seffafligi", "crtsh", ["domain"]),
    "commoncrawl": ("Common Crawl arsivi", "commoncrawl", ["domain"]),
    "archiveph": ("archive.ph anlik kopya", "archive", ["domain"]),
    "subdomains": ("Pasif alt alan adi (4 kaynak)", "subdomains", ["domain"]),
    "dnsbl": ("DNSBL / URIBL itibar", "dnsbl", ["ip", "domain"]),
    "whois": ("RDAP whois (RIPE/ARIN/APNIC)", "whois", ["ip", "domain", "asn"]),
    "telegram": ("Telegram kanal / grup", "telegram", ["username"]),
    "fediverse": ("Mastodon / Bluesky", "fediverse", ["username"]),
    "registries": ("Paket kayit defterleri", "registries", ["username"]),
    "githubsecrets": ("GitHub gizli anahtar / e-posta", "githubsecrets", ["username", "email"]),
    "people": ("Wikidata / Wikipedia kisi aramasi", "people", ["name"]),
    "searx": ("SearXNG meta arama", "searx", ["username", "email", "domain", "name"]),
    "otx": ("AlienVault OTX (tehdit pulse / itibar)", "otx", ["ip", "domain"]),
    "feodo": ("Feodo Tracker (botnet C2 listesi)", "feodo", ["ip", "domain"]),
    "isc": ("SANS ISC IP raporu", "isc", ["ip"]),
    "bgp": ("RIPEstat ag / BGP bilgisi", "bgp", ["ip", "domain", "asn"]),
    "peeringdb": ("PeeringDB ASN kaydi", "peeringdb", ["ip", "domain", "asn"]),
    "asnlookup": ("HackerTarget ASN / on ek lookup", "asnlookup", ["ip", "asn"]),
    "pdns": ("mnemonic.no pasif DNS", "pdns", ["ip", "domain"]),
    "certspotter": ("CertSpotter sertifika seffafligi", "certspotter", ["domain"]),
    "subcenter": ("subdomain.center alt alan adlari", "subcenter", ["domain"]),
    "urlscan": ("urlscan.io kayitli taramalar", "urlscan", ["ip", "domain"]),
    "dohdns": ("DoH DNS kayitlari (Cloudflare / Google)", "dohdns", ["ip", "domain"]),
}

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
ASN_RE = re.compile(r"^AS?\d{1,10}$", re.IGNORECASE)


def detect(target: str) -> str:
    value = (target or "").strip()
    if not value:
        return "username"
    if is_email(value):
        return "email"
    if IP_RE.match(value):
        return "ip"
    if ASN_RE.match(value):
        return "asn"
    if value.startswith("@") and "@" in value[1:]:
        return "username"
    if " " in value.strip():
        return "name"
    cleaned = value.split("//")[-1].split("/")[0]
    if "." in cleaned and not cleaned.startswith("@"):
        tail = cleaned.rsplit(".", 1)[-1].lower()
        if tail.isalpha() and len(tail) >= 2:
            return "domain"
    return "username"


def sources_for(kind: str) -> List[str]:
    return [key for key, (_label, _module, kinds) in SOURCES.items() if kind in kinds]


def _run_one(http: Http, key: str, target: str, progress=None) -> Result:
    label, module_name, _kinds = SOURCES[key]
    module = __import__("wanta_osint.modules." + module_name, fromlist=["run"])
    if key == "archiveph":
        return module.run_archive_today(http, target)
    if key == "githubsecrets":
        return module.run(http, target, token=None, progress=progress)
    if key == "searx":
        return module.run(http, target, progress=progress)
    return module.run(http, target, progress=progress)


def run(http: Http, target: str, sources: Optional[List[str]] = None,
        progress=None) -> Result:
    result = Result(module="intel", target=target)
    target = (target or "").strip()
    if not target:
        result.error("hedef bos")
        return result.finish()

    kind = detect(target)
    chosen = [key for key in (sources or sources_for(kind)) if key in SOURCES]
    if not chosen:
        chosen = sources_for(kind)
    if not chosen:
        result.error("Bu hedef tipi icin uygun kaynak bulunamadi: {}".format(kind))
        return result.finish()

    result.meta = {"hedef_tipi": kind, "kaynaklar": chosen, "alt_sonuclar": {}}

    def report(message: str) -> None:
        if progress:
            try:
                progress(message)
            except Exception:
                pass

    for index, key in enumerate(chosen, start=1):
        label = SOURCES[key][0]
        report("{} ({}/{})".format(label, index, len(chosen)))
        try:
            sub = _run_one(http, key, target, progress=progress)
        except Exception as exc:
            result.error("{} hatasi: {}".format(label, exc))
            continue
        result.meta["alt_sonuclar"][key] = len(sub.real_findings())
        result.merge(sub)

    seen = set()
    unique = []
    for item in result.findings:
        key = (item.module, item.title, str(item.value), item.url)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    result.findings = unique
    result.meta["bulgu_sayisi"] = len(result.real_findings())
    result.finish()
    return result
