"""Feodo Tracker (abuse.ch): botnet komuta-kontrol IP listesi.

Anahtarsizdir. abuse.ch dosya disa aktarimlari 21 Ekim 2026'dan beri Auth-Key
istiyor; bu modul anahtar gerektirmeyen Feodo JSON listesini kullanir.
Liste kucuktur; kapsam her zaman "liste N kayit" olarak raporlanir.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional

from ..core import doh
from ..core.findings import Finding, Result
from ..core.net import Http

LIST_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
PAGE = "https://feodotracker.abuse.ch/browse/"


def _load(http: Http) -> Optional[List[Dict[str, Any]]]:
    response = http.cached_get(LIST_URL, namespace="feodo", timeout=40)
    if not response.ok:
        return None
    data = response.json_data
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return None


def _candidate_ips(http: Http, target: str) -> List[str]:
    try:
        ipaddress.ip_address(target)
        return [target]
    except Exception:
        pass
    found: List[str] = []
    for rtype in ("A", "AAAA"):
        for value in doh.resolve(http, target, rtype):
            if value not in found:
                found.append(value)
    return found


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="feodo", target=target)
    target = (target or "").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    if progress:
        try:
            progress("Feodo listesi indiriliyor")
        except Exception:
            pass

    rows = _load(http)
    if rows is None:
        result.error("Feodo listesi alinamadi")
        result.add(Finding(
            module="feodo",
            title="Feodo listesi alinamadi",
            value=target,
            url=PAGE,
            severity="info",
            confidence="high",
            detail="Liste indirilemedi; sonuc bilinmiyor",
            kind="info",
        ))
        return result.finish()

    index: Dict[str, Dict[str, Any]] = {}
    for item in rows:
        address = str(item.get("ip_address") or "").strip()
        if address:
            index[address] = item

    candidates = _candidate_ips(http, target)
    if not candidates:
        result.error("Hedef IP'ye cozulemedi: {}".format(target))
        result.add(Finding(
            module="feodo",
            title="Feodo kontrolu yapilamadi",
            value=target,
            url=PAGE,
            severity="info",
            confidence="high",
            detail="Hedef bir IP'ye cozulemedi; liste IP tabanlidir",
            kind="info",
        ))
        return result.finish()

    hits = [(address, index[address]) for address in candidates if address in index]
    if hits:
        for address, item in hits:
            result.add(Finding(
                module="feodo",
                title="Feodo Tracker: botnet C2 adresi",
                value=address,
                url=PAGE,
                severity="high",
                confidence="high",
                detail="Malware: {} | Port: {} | Durum: {} | Ilk gorulme: {} | Son cevrimici: {} | "
                       "AS: {} {} | Ulke: {} | Hostname: {}".format(
                           item.get("malware") or "-", item.get("port") or "-",
                           item.get("status") or "-", item.get("first_seen") or "-",
                           item.get("last_online") or "-", item.get("as_number") or "-",
                           item.get("as_name") or "-", item.get("country") or "-",
                           item.get("hostname") or "-"),
                extra={"kayit": item},
            ))
    else:
        result.add(Finding(
            module="feodo",
            title="Feodo listesinde degil",
            value=", ".join(candidates)[:200],
            url=PAGE,
            severity="info",
            confidence="high",
            detail="Kontrol edilen adresler: {} | Liste {} kayit iceriyor".format(
                ", ".join(candidates)[:120], len(index)),
            kind="info",
        ))

    result.meta = {"hedef": target, "kontrol_edilen": candidates, "liste_boyutu": len(index),
                   "eslesme": len(hits)}
    return result.finish()
