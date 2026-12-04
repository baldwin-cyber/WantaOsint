"""AlienVault OTX: IP ve alan adi icin tehdit pulse sayisi, itibar ve dogrulama notlari.

Anahtarsizdir. Yalnizca OTX'in genel (general) ucu kullanilir; okunamayan
alanlar raporlanmaz.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional

from ..core.findings import Finding, Result
from ..core.net import Http

API = "https://otx.alienvault.com/api/v1/indicators/{kind}/{target}/general"
PAGE = "https://otx.alienvault.com/indicator/{kind}/{target}"


def _kind(target: str) -> str:
    try:
        ipaddress.ip_address(target)
        return "IPv4"
    except Exception:
        return "domain"


def _as_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except Exception:
        return None


def _text(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text in ("None", "null", "nan") else text


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="otx", target=target)
    target = (target or "").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    kind = _kind(target)
    if progress:
        try:
            progress("OTX sorgulanıyor: {}".format(target))
        except Exception:
            pass

    response = http.cached_get(API.format(kind=kind, target=target), namespace="otx", timeout=30)
    if not response.ok or not isinstance(response.json_data, dict):
        result.error("OTX yanit vermedi (HTTP {})".format(response.status))
        result.add(Finding(
            module="otx",
            title="OTX sorgulanamadi",
            value=target,
            url=PAGE.format(kind=kind.lower(), target=target),
            severity="info",
            confidence="high",
            detail="HTTP {} | {}".format(response.status, (response.error or "")[:160]),
            kind="info",
        ))
        return result.finish()

    data: Dict[str, Any] = response.json_data
    page = PAGE.format(kind=kind.lower(), target=target)

    pulse_info = data.get("pulse_info") if isinstance(data.get("pulse_info"), dict) else {}
    count = _as_int(pulse_info.get("count")) or 0
    pulses: List[Dict[str, Any]] = [item for item in (pulse_info.get("pulses") or [])
                                   if isinstance(item, dict)]

    if count > 0:
        result.add(Finding(
            module="otx",
            title="OTX: Tehdit pulse sayisi",
            value=str(count),
            url=page,
            severity="high" if count >= 5 else "medium",
            confidence="high",
            detail="OTX toplulugunun bu gostergeyi iceren {} tehdit raporu var".format(count),
            extra={"pulse_sayisi": count},
        ))
        for item in pulses[:5]:
            name = _text(item.get("name")) or "(ad yok)"
            created = _text(item.get("created"))[:10]
            tags = [str(tag) for tag in (item.get("tags") or [])][:6]
            result.add(Finding(
                module="otx",
                title="OTX: Pulse",
                value=name[:160],
                url=page,
                severity="medium",
                confidence="high",
                detail="Olusturulma: {} | Etiketler: {}".format(created or "-", ", ".join(tags) or "-"),
            ))
    else:
        result.add(Finding(
            module="otx",
            title="OTX: Tehdit pulse bulunmadi",
            value=target,
            url=page,
            severity="info",
            confidence="high",
            detail="OTX genel ucu bu gosterge icin 0 pulse dondurdu",
            kind="info",
        ))

    reputation = _as_int(data.get("reputation"))
    if reputation is not None:
        result.add(Finding(
            module="otx",
            title="OTX: Itibar degeri",
            value=str(reputation),
            url=page,
            severity="medium" if reputation else "info",
            confidence="high",
            detail="OTX itibar alani (0 = notr)",
        ))

    validations = [item for item in (data.get("validation") or []) if isinstance(item, dict)]
    if validations:
        messages = []
        for item in validations[:5]:
            label = _text(item.get("name")) or _text(item.get("source")) or "not"
            message = _text(item.get("message"))
            messages.append("{}: {}".format(label, message) if message else label)
        result.add(Finding(
            module="otx",
            title="OTX: Dogrulama notlari",
            value=" | ".join(messages)[:250],
            url=page,
            severity="info",
            confidence="high",
            detail="OTX'in gosterge hakkindaki dogrulama / yanlis pozitif notlari",
        ))

    asn = _text(data.get("asn"))
    if asn:
        result.add(Finding(
            module="otx",
            title="OTX: ASN",
            value=asn[:160],
            url=page,
            severity="info",
            confidence="high",
            detail="OTX'in gostergeyle iliskilendirdigi ozerk sistem",
        ))

    result.meta = {"hedef": target, "tur": kind, "pulse_sayisi": count,
                   "dogrulama": len(validations)}
    return result.finish()
