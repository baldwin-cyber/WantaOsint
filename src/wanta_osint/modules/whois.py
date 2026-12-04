"""RDAP (HTTP whois): IP, ASN ve alan adi kayit bilgileri.

RDAP, eski metin tabanli whois'in yerini alan resmi ve yapisal protokoldur.
RIPE / ARIN / APNIC / LACNIC / AFRINIC kayit defterlerine HTTP uzerinden,
anahtarsiz erisir. Alan adlari icin rdap.org yonlendiricisi kullanilir.
"""

from __future__ import annotations

import ipaddress
from typing import List, Optional

from ..core.findings import Finding, Result
from ..core.net import Http

IPV4_BOOTSTRAP = {
    "arin": "https://rdap.arin.net/registry/",
    "ripe": "https://rdap.db.ripe.net/",
    "apnic": "https://rdap.apnic.net/",
    "lacnic": "https://rdap.lacnic.net/rdap/",
    "afrinic": "https://rdap.afrinic.net/rdap/",
}

EVENT_TR = {
    "registration": "Kayit",
    "expiration": "Bitis",
    "last changed": "Son degisiklik",
    "transfer": "Transfer",
    "reinstantiation": "Yeniden aktif",
    "last update of RDAP database": "RDAP guncelleme",
}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except Exception:
        return False


def _is_asn(value: str) -> bool:
    text = (value or "").strip().upper()
    if text.startswith("AS"):
        text = text[2:]
    return text.isdigit() and 1 <= int(text) <= 4294967295


def _vcard(field: str, vcard: list) -> str:
    for entry in vcard or []:
        if isinstance(entry, list) and len(entry) >= 4 and entry[0] == field:
            return str(entry[3])
    return ""


def _events(data: dict) -> List[dict]:
    rows = []
    for item in data.get("events") or []:
        if not isinstance(item, dict):
            continue
        action = str(item.get("eventAction") or "")
        rows.append({
            "olay": EVENT_TR.get(action.lower(), action),
            "tarih": str(item.get("eventDate") or "")[:19],
        })
    return rows


def _describe(data: dict, source: str, result: Result, target: str) -> None:
    handle = str(data.get("handle") or "")
    name = str(data.get("name") or "")
    country = str(data.get("country") or "")
    status = data.get("status") or []
    events = _events(data)
    entities = data.get("entities") or []

    if handle or name:
        result.add(
            Finding(
                module="whois",
                title="RDAP kayit ozeti",
                value="{} | {}".format(name or "-", handle or "-")[:300],
                url=source,
                severity="info",
                confidence="high",
                detail="Ulke: {} | Durum: {}".format(country or "-", ", ".join(str(item) for item in status) or "-"),
            )
        )
    if country:
        result.add(
            Finding(
                module="whois",
                title="Kayit ulkesi",
                value=country,
                severity="info",
                confidence="high",
                detail="RDAP kaydinda bildirilen ulke",
            )
        )
    for event in events:
        if event["olay"] in ("Kayit", "Bitis", "Son degisiklik", "Transfer"):
            result.add(
                Finding(
                    module="whois",
                    title="RDAP olayi: {}".format(event["olay"]),
                    value=event["tarih"],
                    severity="info",
                    confidence="high",
                    detail="Kaynak: {}".format(source),
                )
            )
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles") or []
        vcard = entity.get("vcardArray")
        fields = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 else []
        org = _vcard("fn", fields)
        if not org:
            continue
        result.add(
            Finding(
                module="whois",
                title="Ilgili taraf: {}".format(", ".join(str(role) for role in roles) or "bilinmiyor"),
                value=org[:250],
                severity="info",
                confidence="medium",
                detail="RDAP kaydinda gecen kurum/kisi",
            )
        )
    nameservers = data.get("nameservers") or []
    if nameservers:
        hosts = [str(item.get("ldhName") or "").lower() for item in nameservers if isinstance(item, dict)]
        hosts = [host for host in hosts if host]
        if hosts:
            result.add(
                Finding(
                    module="whois",
                    title="RDAP ad sunuculari",
                    value=", ".join(sorted(set(hosts))[:20]),
                    severity="info",
                    confidence="high",
                    detail="Alan adinin kayit defterindeki ad sunuculari",
                )
            )
    result.meta = {"hedef": target, "kaynak": source, "olaylar": events}


def _fetch_ip(http: Http, ip: str) -> Optional[tuple]:
    for name, base in IPV4_BOOTSTRAP.items():
        url = "{}ip/{}".format(base, ip)
        response = http.cached_get(url, namespace="rdap", timeout=15)
        if response.ok and isinstance(response.json_data, dict):
            return url, response.json_data
    return None


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="whois", target=target)
    target = (target or "").strip()
    if not target:
        result.error("hedef bos")
        return result.finish()

    found = None
    if _is_ip(target):
        found = _fetch_ip(http, target)
        if found is None:
            result.error("RDAP: bu IP icin hicbir kayit defteri yanit vermedi")
            return result.finish()
    elif _is_asn(target):
        number = target.upper().lstrip("AS")
        for name, base in IPV4_BOOTSTRAP.items():
            url = "{}autnum/{}".format(base, number)
            response = http.cached_get(url, namespace="rdap", timeout=15)
            if response.ok and isinstance(response.json_data, dict):
                found = (url, response.json_data)
                break
        if found is None:
            result.error("RDAP: bu ASN icin kayit bulunamadi")
            return result.finish()
    else:
        domain = target.replace("https://", "").replace("http://", "").split("/")[0].lower()
        url = "https://rdap.org/domain/{}".format(domain)
        response = http.cached_get(url, namespace="rdap", timeout=20)
        if response.ok and isinstance(response.json_data, dict):
            found = (url, response.json_data)
        if found is None:
            result.error("RDAP: {} alan adi icin kayit bulunamadi (HTTP {})".format(domain, response.status))
            return result.finish()

    _describe(found[1], found[0], result, target)
    result.finish()
    return result
