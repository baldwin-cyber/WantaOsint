"""urlscan.io arama: bir alan adi veya IP icin kaydedilmis tarama sonuclari (anahtarsiz).

Sonuclar baskalarinin yaptigi taramalardan gelir; her sonuc icin sayfa basligi,
sunucu, IP, ulke, teknolojiler ve ekran goruntusu adresi raporlanir.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional

from ..core.findings import Finding, Result
from ..core.net import Http

API = "https://urlscan.io/api/v1/search/?q={query}&size=20"
LIMIT = 15


def _query_for(target: str) -> str:
    try:
        ipaddress.ip_address(target)
        return "page.ip:{}".format(target)
    except Exception:
        return "page.domain:{}".format(target)


def _matches(target: str, page: Dict[str, Any]) -> bool:
    """Sonuc gercekten hedefe mi ait?

    urlscan'in genis alanlari (domain:, ip:) alakasiz taramalari da dondurebiliyor;
    bu yuzden sonuclar sayfa alanlarina gore yeniden denetlenir.
    """
    try:
        ipaddress.ip_address(target)
        return str(page.get("ip") or "") == target
    except Exception:
        domain = str(page.get("domain") or "").lower().rstrip(".")
        return domain == target or domain.endswith("." + target)


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="urlscan", target=target)
    target = (target or "").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    if progress:
        try:
            progress("urlscan.io sorgulanıyor: {}".format(target))
        except Exception:
            pass

    url = API.format(query=_query_for(target))
    response = http.cached_get(url, namespace="urlscan", timeout=45)
    if not response.ok or not isinstance(response.json_data, dict):
        result.error("urlscan.io yanit vermedi (HTTP {})".format(response.status))
        result.add(Finding(
            module="urlscan",
            title="urlscan.io sorgulanamadi",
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

    payload: Dict[str, Any] = response.json_data
    total = payload.get("total")
    raw_rows: List[Dict[str, Any]] = [item for item in (payload.get("results") or [])
                                      if isinstance(item, dict)]
    rows: List[Dict[str, Any]] = []
    for item in raw_rows:
        page = item.get("page") if isinstance(item.get("page"), dict) else {}
        if _matches(target, page):
            rows.append(item)

    if not rows:
        # Kaynak sonuc dondurdu ama hicbiri hedefle eslesmediyse bu ayrim raporlanir.
        detail = "Bu hedef icin kaydedilmis tarama bulunamadi"
        if raw_rows:
            detail = "Kaynak {} sonuc dondurdu ama hicbiri bu hedefle eslesmedi".format(len(raw_rows))
        result.add(Finding(
            module="urlscan",
            title="urlscan.io kaydi yok",
            value=target,
            url="https://urlscan.io/search/#{}".format(_query_for(target)),
            severity="info",
            confidence="high",
            detail=detail,
            kind="info",
        ))
        result.meta = {"hedef": target, "toplam": total or 0, "eslesen": 0, "gosterilen": 0}
        return result.finish()

    # Sayim yalnizca hedefle dogrudan eslesen taramalari gosterir; kaynagin
    # sorgu toplami ayri bir not olarak yazilir.
    summary = "Hedefle eslesen {} tarama".format(len(rows))
    if total is not None:
        summary += " (kaynak sorgu toplami: {})".format(total)
    summary += " | ilk {} tanesi tabloya yazildi".format(min(LIMIT, len(rows)))
    result.add(Finding(
        module="urlscan",
        title="urlscan.io: kayitli tarama sayisi",
        value=str(len(rows)),
        url="https://urlscan.io/search/#{}".format(_query_for(target)),
        severity="info",
        confidence="high",
        detail=summary,
    ))

    for item in rows[:LIMIT]:
        task = item.get("task") if isinstance(item.get("task"), dict) else {}
        page = item.get("page") if isinstance(item.get("page"), dict) else {}
        link = str(item.get("result") or "")
        page_url = str(page.get("url") or task.get("url") or "")
        title = str(page.get("title") or "")
        technologies: List[str] = []
        for value in (page.get("technologies") or [])[:8]:
            if isinstance(value, dict):
                name = str(value.get("name") or value.get("label") or "").strip()
            else:
                name = str(value).strip()
            if name:
                technologies.append(name)
        detail_parts = []
        if title:
            detail_parts.append("Baslik: {}".format(title[:120]))
        if page.get("ip"):
            detail_parts.append("IP: {}".format(page.get("ip")))
        if page.get("country"):
            detail_parts.append("Ulke: {}".format(page.get("country")))
        if page.get("server"):
            detail_parts.append("Sunucu: {}".format(page.get("server")))
        if page.get("status"):
            detail_parts.append("HTTP: {}".format(page.get("status")))
        if technologies:
            detail_parts.append("Teknoloji: {}".format(", ".join(technologies)))
        if task.get("time"):
            detail_parts.append("Tarama: {}".format(str(task.get("time"))[:19]))
        if task.get("url") and str(task.get("url")) != page_url:
            detail_parts.append("Gonderilen adres: {}".format(str(task.get("url"))[:120]))
        if item.get("screenshot"):
            detail_parts.append("Ekran goruntusu: {}".format(item.get("screenshot")))
        result.add(Finding(
            module="urlscan",
            title="urlscan.io: tarama",
            value=page_url[:240] or link,
            url=link or page_url,
            severity="info",
            confidence="high",
            detail=" | ".join(detail_parts)[:600],
            extra={"uuid": item.get("_id"), "task": task.get("url"), "page": page.get("domain")},
        ))

    result.meta = {"hedef": target, "toplam": total or len(rows), "eslesen": len(rows),
                   "gosterilen": min(LIMIT, len(rows))}
    return result.finish()
