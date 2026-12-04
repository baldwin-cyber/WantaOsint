"""mnemonic.no pasif DNS: bir alan adinin veya IP'nin gecmis DNS kayitlari (anahtarsiz).

Kendi gozlemledigi kayitlari dondurur; sonuclar "su an gecerli" anlamina gelmez.
Yalnizca hedefle ilgili kayitlar raporlanir: alan adi icin kaydin sorgusu hedef
olmalidir, IP icin kaydin cevabi hedef IP olmalidir.
"""

from __future__ import annotations

import datetime
import ipaddress
from typing import Any, Dict, List, Optional, Tuple

from ..core.findings import Finding, Result
from ..core.net import Http

API = "https://api.mnemonic.no/pdns/v3/{target}"
PAGE = "https://www.mnemonic.no/pdns/?query={target}"


def _stamp(value: Any) -> str:
    try:
        number = int(value)
    except Exception:
        return ""
    if number <= 0:
        return ""
    try:
        return datetime.datetime.utcfromtimestamp(number / 1000.0).strftime("%Y-%m-%d")
    except Exception:
        return ""


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="pdns", target=target)
    target = (target or "").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    try:
        ipaddress.ip_address(target)
        is_ip = True
    except Exception:
        is_ip = False

    if progress:
        try:
            progress("Pasif DNS sorgulanıyor: {}".format(target))
        except Exception:
            pass

    url = API.format(target=target)
    response = http.cached_get(url, namespace="pdns", timeout=45)
    if not response.ok or not isinstance(response.json_data, dict):
        result.error("Pasif DNS yanit vermedi (HTTP {})".format(response.status))
        result.add(Finding(
            module="pdns",
            title="Pasif DNS sorgulanamadi",
            value=target,
            url=url,
            severity="info",
            confidence="high",
            detail="HTTP {} | {}".format(
                response.status,
                (response.error or getattr(response, "decode_error", "") or "")[:140]),
            kind="info",
        ))
        return result.finish()

    payload = response.json_data
    rows = [item for item in (payload.get("data") or []) if isinstance(item, dict)]
    page = PAGE.format(target=target)

    if not rows:
        result.add(Finding(
            module="pdns",
            title="Pasif DNS kaydi yok",
            value=target,
            url=page,
            severity="info",
            confidence="high",
            detail="mnemonic.no bu hedef icin kayit dondurmedi",
            kind="info",
        ))
        result.meta = {"hedef": target, "kayit": 0, "ilgili": 0}
        return result.finish()

    grouped: Dict[str, Dict[str, int]] = {}
    relevant = 0
    unreadable_times = 0
    earliest: Optional[str] = None
    latest: Optional[str] = None
    partial = False
    for item in rows:
        rrtype = str(item.get("rrtype") or "?").upper()
        query_name = str(item.get("query") or "").strip().rstrip(".").lower()
        answer = str(item.get("answer") or "").strip().rstrip(".")
        if is_ip:
            if answer.lower() != target:
                continue
            key = query_name
        else:
            if not (query_name == target or query_name.endswith("." + target)):
                continue
            key = answer
        if not key:
            continue
        relevant += 1
        grouped.setdefault(rrtype, {})
        try:
            times = int(item.get("times") or 0)
        except (TypeError, ValueError):
            # Okunamayan gozlem sayisi 0 sayilmaz; eksik olarak raporlanir.
            times = 0
            unreadable_times += 1
        grouped[rrtype][key] = grouped[rrtype].get(key, 0) + times
        created = _stamp(item.get("createdTimestamp"))
        updated = _stamp(item.get("lastUpdatedTimestamp"))
        for value in (created, updated):
            if not value:
                continue
            if earliest is None or value < earliest:
                earliest = value
            if latest is None or value > latest:
                latest = value
        flags = [str(flag) for flag in (item.get("flags") or [])]
        if "partialResult" in flags:
            partial = True

    if not relevant:
        result.add(Finding(
            module="pdns",
            title="Pasif DNS: ilgili kayit yok",
            value=target,
            url=page,
            severity="info",
            confidence="high",
            detail="Kaynak {} kayit dondurdu ama hicbiri bu hedefle ilgili degil".format(len(rows)),
            kind="info",
        ))
        result.meta = {"hedef": target, "kayit": len(rows), "ilgili": 0}
        return result.finish()

    result.add(Finding(
        module="pdns",
        title="Pasif DNS kayit sayisi",
        value=str(relevant),
        url=page,
        severity="info",
        confidence="high",
        detail="Hedefle ilgili kayitlar (kaynakta toplam {} kayit) | gecmise aittir, "
               "su an gecerli olmayabilir".format(len(rows)),
    ))

    for rrtype, values in sorted(grouped.items()):
        ordered = sorted(values.items(), key=lambda pair: pair[1], reverse=True)
        sample = ", ".join(name for name, _count in ordered[:12])
        result.add(Finding(
            module="pdns",
            title="Pasif DNS: {} kayitlari".format(rrtype),
            value=sample[:240],
            url=page,
            severity="info",
            confidence="high",
            detail="{} benzersiz deger | toplam gozlem: {}".format(
                len(ordered), sum(count for _name, count in ordered)),
        ))

    if earliest or latest:
        result.add(Finding(
            module="pdns",
            title="Pasif DNS: gozlem araligi",
            value="{} - {}".format(earliest or "?", latest or "?"),
            url=page,
            severity="info",
            confidence="medium",
            detail="Kayitlarin olusturulma / son guncelleme zamanlarindan",
        ))
    if partial:
        result.add(Finding(
            module="pdns",
            title="Pasif DNS: kismi sonuc",
            value=target,
            url=page,
            severity="info",
            confidence="high",
            detail="Kaynak sonucu 'partialResult' olarak isaretledi; liste eksik olabilir",
            kind="info",
        ))
    if unreadable_times:
        result.error("{} kaydin gozlem sayisi okunamadi".format(unreadable_times))
        result.add(Finding(
            module="pdns",
            title="Pasif DNS: eksik gozlem sayisi",
            value=str(unreadable_times),
            url=page,
            severity="info",
            confidence="high",
            detail="Bu kadar kaydin 'times' alani sayiya cevrilemedi; toplam gozlem "
                   "sayilari eksik olabilir",
            kind="info",
        ))

    result.meta = {"hedef": target, "kayit": len(rows), "ilgili": relevant,
                   "turler": sorted(grouped.keys()), "okunamayan_sayim": unreadable_times}
    return result.finish()
