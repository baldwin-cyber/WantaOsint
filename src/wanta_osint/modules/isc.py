"""SANS Internet Storm Center: IP adresi raporu (AS, ulke, ag, kotu niyetli etkinlik).

Anahtarsizdir. ISC degerleri metin olarak dondurur; bos alanlar "None" gelir ve
raporlanmaz.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, Optional

from ..core.findings import Finding, Result
from ..core.net import Http

API = "https://isc.sans.edu/api/ip/{ip}?json"
PAGE = "https://isc.sans.edu/ipinfo.html?ip={ip}"


def _text(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text in ("None", "null", "nan", "") else text


def _as_int(value: Any) -> Optional[int]:
    text = _text(value)
    if not text:
        return None
    try:
        return int(float(text))
    except Exception:
        return None


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="isc", target=target)
    target = (target or "").strip()
    try:
        ipaddress.ip_address(target)
    except Exception:
        result.error("Gecerli bir IP adresi degil: {}".format(target))
        return result.finish()

    if progress:
        try:
            progress("SANS ISC sorgulanıyor: {}".format(target))
        except Exception:
            pass

    response = http.cached_get(API.format(ip=target), namespace="isc", timeout=30)
    page = PAGE.format(ip=target)
    if not response.ok or not isinstance(response.json_data, dict):
        result.error("SANS ISC yanit vermedi (HTTP {})".format(response.status))
        result.add(Finding(
            module="isc",
            title="SANS ISC sorgulanamadi",
            value=target,
            url=page,
            severity="info",
            confidence="high",
            detail="HTTP {} | {}".format(response.status, (response.error or "")[:160]),
            kind="info",
        ))
        return result.finish()

    data: Dict[str, Any] = response.json_data.get("ip") if isinstance(
        response.json_data.get("ip"), dict) else {}

    def info(title: str, value: str, detail: str = "", severity: str = "info") -> None:
        if not value:
            return
        result.add(Finding(
            module="isc",
            title="SANS ISC: {}".format(title),
            value=value[:200],
            url=page,
            severity=severity,
            confidence="high",
            detail=detail,
        ))

    asn = _text(data.get("as"))
    asname = _text(data.get("asname"))
    country = _text(data.get("ascountry"))
    info("Ozerk sistem", "AS{} {}".format(asn, asname).strip() if asn else asname,
         "Ulke: {}".format(country or "-"))
    info("Ag blogu", _text(data.get("network")), "SANS ISC ag kaydi")
    info("Kotu niyetli etkinlik iletisimi", _text(data.get("asabusecontact")),
         "AS sahibinin bildirdigi kotu niyetli etkinlik e-postasi")
    info("Aciklama", _text(data.get("comment"))[:300], "SANS ISC yorumu")

    attacks = _as_int(data.get("attacks"))
    count = _as_int(data.get("count"))
    mindate = _text(data.get("mindate"))
    maxdate = _text(data.get("maxdate"))
    maxrisk = _as_int(data.get("maxrisk"))
    if attacks:
        info("Saldiri sayisi", str(attacks),
             "Tarih araligi: {} - {}".format(mindate or "?", maxdate or "?"),
             severity="medium")
    if count:
        info("Kayit sayisi", str(count), "ISC veri tabanindaki kayit sayisi")
    if maxrisk:
        info("En yuksek risk", str(maxrisk), "ISC risk puani", severity="medium")

    if not result.real_findings():
        result.add(Finding(
            module="isc",
            title="SANS ISC: Bu IP icin kayit yok",
            value=target,
            url=page,
            severity="info",
            confidence="high",
            detail="ISC bu adres icin etkinlik veya ag bilgisi dondurmedi",
            kind="info",
        ))

    result.meta = {"ip": target, "asn": asn, "ulke": country}
    return result.finish()
