"""RIPEstat: IP, on ek ve ASN icin ag / BGP bilgisi (anahtarsiz).

Kullanilan veri cagrilari: network-info, prefix-overview, routing-status,
as-overview, announced-prefixes, asn-neighbours.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional

from ..core import doh
from ..core.findings import Finding, Result
from ..core.net import Http

BASE = "https://stat.ripe.net/data/{call}/data.json?resource={resource}"
ASN_RE = re.compile(r"^AS?(\d{1,10})$", re.IGNORECASE)


def _call(http: Http, name: str, resource: str) -> Dict[str, Any]:
    url = BASE.format(call=name, resource=resource)
    response = http.cached_get(url, namespace="ripestat", timeout=40)
    if not response.ok or not isinstance(response.json_data, dict):
        return {"url": url, "ok": False, "data": {}, "hata": "HTTP {}".format(response.status)}
    payload = response.json_data
    if payload.get("status") not in (None, "ok"):
        return {"url": url, "ok": False, "data": {}, "hata": str(payload.get("status"))}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    return {"url": url, "ok": True, "data": data, "hata": ""}


def _add(result: Result, title: str, value: str, url: str, detail: str = "",
         severity: str = "info", confidence: str = "high") -> None:
    if not value:
        return
    result.add(Finding(
        module="bgp",
        title="RIPEstat: {}".format(title),
        value=value[:240],
        url=url,
        severity=severity,
        confidence=confidence,
        detail=detail,
    ))


def _ip_report(result: Result, http: Http, address: str) -> List[str]:
    info = _call(http, "network-info", address)
    asns: List[str] = [str(item) for item in (info["data"].get("asns") or [])]
    prefix = str(info["data"].get("prefix") or "")
    _add(result, "On ek", prefix, info["url"],
         "Bu IP'nin duyuruldugu en kucuk on ek")
    if asns:
        _add(result, "Origin ASN", ", ".join("AS{}".format(item) for item in asns), info["url"],
             "On eki duyuran ozerk sistem(ler)")

    overview = _call(http, "prefix-overview", prefix or address)
    if overview["ok"]:
        announced = str(overview["data"].get("announced") or "")
        if announced:
            _add(result, "Duyurulma durumu", "evet" if announced.lower() == "true" else "hayir",
                 overview["url"], "On ek BGP'de duyuruluyor mu")
        block = overview["data"].get("block") if isinstance(overview["data"].get("block"), dict) else {}
        if block:
            _add(result, "Adres blogu", "{} ({})".format(block.get("resource", ""),
                                                        block.get("desc", ""))[:200],
                 overview["url"], str(block.get("name") or ""))
        related = overview["data"].get("related_prefixes") or []
        if related:
            _add(result, "Iliskili on ekler", ", ".join(str(item) for item in related[:8]),
                 overview["url"], "Ayni blokta duyurulan diger on ekler")

    routing = _call(http, "routing-status", prefix or address)
    if routing["ok"]:
        first = routing["data"].get("first_seen") if isinstance(routing["data"].get("first_seen"), dict) else {}
        last = routing["data"].get("last_seen") if isinstance(routing["data"].get("last_seen"), dict) else {}
        if first:
            _add(result, "Ilk duyurulma", "{} (AS{})".format(first.get("time", "")[:10],
                                                           first.get("origin", "")),
                 routing["url"], "On ekin BGP'de ilk goruldugu zaman")
        if last:
            _add(result, "Son duyurulma", "{} (AS{})".format(last.get("time", "")[:10],
                                                            last.get("origin", "")),
                 routing["url"], "On ekin BGP'de son goruldugu zaman")
        visibility = routing["data"].get("visibility") if isinstance(
            routing["data"].get("visibility"), dict) else {}
        if visibility:
            parts = []
            for family in ("v4", "v6"):
                item = visibility.get(family) if isinstance(visibility.get(family), dict) else {}
                if item:
                    parts.append("{}: {}/{} RIS toplayici".format(
                        family.upper(), item.get("ris_peers", "?"), item.get("collectors", "?")))
            if parts:
                _add(result, "Gorunurluk", " | ".join(parts), routing["url"],
                     "On eki gorebilen RIS toplayici sayisi")
        less = routing["data"].get("less_specifics") or []
        more = routing["data"].get("more_specifics") or []
        if less or more:
            _add(result, "Kapsayan / alt on ekler",
                 "{} kapsayan, {} alt on ek".format(len(less), len(more)), routing["url"])
    return asns


def _asn_report(result: Result, http: Http, asn: str) -> None:
    overview = _call(http, "as-overview", "AS{}".format(asn))
    if overview["ok"]:
        _add(result, "AS sahibi", str(overview["data"].get("holder") or ""), overview["url"],
             "RIPEstat AS kaydi")
        announced = str(overview["data"].get("announced") or "")
        if announced:
            _add(result, "Duyurulma durumu", "evet" if announced.lower() == "true" else "hayir",
                 overview["url"])
        block = overview["data"].get("block") if isinstance(overview["data"].get("block"), dict) else {}
        if block:
            _add(result, "AS numara blogu", "{} ({})".format(block.get("resource", ""),
                                                             block.get("desc", ""))[:200],
                 overview["url"])

    prefixes = _call(http, "announced-prefixes", "AS{}".format(asn))
    if prefixes["ok"]:
        rows = [item for item in (prefixes["data"].get("prefixes") or []) if isinstance(item, dict)]
        if rows:
            sample = ", ".join(str(item.get("prefix")) for item in rows[:8])
            _add(result, "Duyurulan on ek sayisi", str(len(rows)), prefixes["url"],
                 "Ilk on ekler: {}".format(sample))

    neighbours = _call(http, "asn-neighbours", "AS{}".format(asn))
    if neighbours["ok"]:
        rows = [item for item in (neighbours["data"].get("neighbours") or []) if isinstance(item, dict)]
        if rows:
            rows.sort(key=lambda item: int(item.get("power") or 0), reverse=True)
            sample = ", ".join("AS{} ({})".format(item.get("asn"), item.get("type"))
                               for item in rows[:6])
            _add(result, "Komsu ASN sayisi", str(len(rows)), neighbours["url"],
                 "En guclu komsular: {}".format(sample))


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="bgp", target=target)
    target = (target or "").strip()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    if progress:
        try:
            progress("RIPEstat sorgulanıyor: {}".format(target))
        except Exception:
            pass

    asn_match = ASN_RE.match(target)
    if asn_match:
        _asn_report(result, http, asn_match.group(1))
        if not result.real_findings():
            result.error("RIPEstat bu ASN icin veri dondurmedi")
        result.meta = {"hedef": target, "tur": "asn"}
        return result.finish()

    try:
        ipaddress.ip_address(target)
        address = target
    except Exception:
        addresses = doh.resolve(http, target, "A")
        if not addresses:
            result.error("Hedef IP'ye cozulemedi: {}".format(target))
            return result.finish()
        address = addresses[0]
        result.add(Finding(
            module="bgp",
            title="RIPEstat: Hedefin IP adresi",
            value=", ".join(addresses)[:200],
            url=BASE.format(call="network-info", resource=address),
            severity="info",
            confidence="high",
            detail="Alan adi DoH ile cozuldu; ag bilgisi ilk adres icin verildi",
        ))

    asns = _ip_report(result, http, address)
    for asn in asns[:2]:
        overview = _call(http, "as-overview", "AS{}".format(asn))
        if overview["ok"] and overview["data"].get("holder"):
            _add(result, "AS{} sahibi".format(asn), str(overview["data"].get("holder")),
                 overview["url"], "Origin ASN kaydi")

    if not result.real_findings():
        result.error("RIPEstat bu hedef icin veri dondurmedi")
    result.meta = {"hedef": target, "tur": "ip", "ip": address, "asn": asns}
    return result.finish()
