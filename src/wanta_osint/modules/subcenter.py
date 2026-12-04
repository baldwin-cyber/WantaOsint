"""subdomain.center: alan adinin alt alan adlari (anahtarsiz).

Tek bir uc noktasi; donen liste kaynagin kendi veri tabanindan gelir.
"""

from __future__ import annotations

from typing import Any, Dict, List

from ..core.findings import Finding, Result
from ..core.net import Http

API = "https://api.subdomain.center/?domain={domain}"
LIMIT = 50


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="subcenter", target=target)
    target = (target or "").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    if progress:
        try:
            progress("subdomain.center sorgulanıyor: {}".format(target))
        except Exception:
            pass

    url = API.format(domain=target)
    response = http.cached_get(url, namespace="subcenter", timeout=60)
    if not response.ok or not isinstance(response.json_data, list):
        result.error("subdomain.center yanit vermedi (HTTP {})".format(response.status))
        result.add(Finding(
            module="subcenter",
            title="subdomain.center sorgulanamadi",
            value=target,
            url=url,
            severity="info",
            confidence="high",
            detail="HTTP {} | {}".format(response.status, (response.error or "")[:140]),
            kind="info",
        ))
        return result.finish()

    names: List[str] = []
    for item in response.json_data:
        text = str(item or "").strip().lower().rstrip(".")
        if text and text not in names:
            names.append(text)
    names.sort()

    if not names:
        result.add(Finding(
            module="subcenter",
            title="subdomain.center kaydi yok",
            value=target,
            url=url,
            severity="info",
            confidence="high",
            detail="Bu alan adi icin alt alan adi dondurmedi",
            kind="info",
        ))
        result.meta = {"hedef": target, "adet": 0}
        return result.finish()

    result.add(Finding(
        module="subcenter",
        title="Alt alan adi sayisi",
        value=str(len(names)),
        url=url,
        severity="info",
        confidence="high",
        detail="subdomain.center veri tabani; ilk {} adet tabloya yazildi".format(LIMIT),
    ))
    for name in names[:LIMIT]:
        result.add(Finding(
            module="subcenter",
            title="Alt alan adi",
            value=name,
            url="https://" + name,
            severity="info",
            confidence="medium",
            detail="Kaynak: subdomain.center (varlik dogrulanmadi, yalnizca kayit)",
        ))

    result.meta = {"hedef": target, "adet": len(names), "gosterilen": min(LIMIT, len(names))}
    return result.finish()
