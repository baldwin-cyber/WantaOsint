"""PeeringDB: ASN kaydi (ag adi, turu, on ek sayilari, IXP ve tesis sayisi).

Anahtarsizdir. Hedef IP veya alan adi ise ASN once RIPEstat'tan bulunur.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional

from ..core import doh
from ..core.findings import Finding, Result
from ..core.net import Http

API = "https://www.peeringdb.com/api/net?asn={asn}"
PAGE = "https://www.peeringdb.com/net/{net_id}"
RIPE_INFO = "https://stat.ripe.net/data/network-info/data.json?resource={resource}"
ASN_RE = re.compile(r"^AS?(\d{1,10})$", re.IGNORECASE)


def _asn_from_target(http: Http, target: str) -> Optional[str]:
    match = ASN_RE.match(target)
    if match:
        return match.group(1)
    resource = target
    try:
        ipaddress.ip_address(target)
    except Exception:
        addresses = doh.resolve(http, target, "A")
        if not addresses:
            return None
        resource = addresses[0]
    response = http.cached_get(RIPE_INFO.format(resource=resource), namespace="ripestat", timeout=40)
    if not response.ok or not isinstance(response.json_data, dict):
        return None
    data = response.json_data.get("data") if isinstance(response.json_data.get("data"), dict) else {}
    asns = [str(item) for item in (data.get("asns") or [])]
    return asns[0] if asns else None


def _add(result: Result, title: str, value: str, url: str, detail: str = "") -> None:
    if not value:
        return
    result.add(Finding(
        module="peeringdb",
        title="PeeringDB: {}".format(title),
        value=value[:240],
        url=url,
        severity="info",
        confidence="high",
        detail=detail,
    ))


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="peeringdb", target=target)
    target = (target or "").strip()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    if progress:
        try:
            progress("PeeringDB sorgulanıyor: {}".format(target))
        except Exception:
            pass

    asn = _asn_from_target(http, target)
    if not asn:
        result.error("Hedefin ASN'i bulunamadi: {}".format(target))
        result.add(Finding(
            module="peeringdb",
            title="PeeringDB sorgulanamadi",
            value=target,
            severity="info",
            confidence="high",
            detail="ASN bulunamadigi icin PeeringDB kaydi aranamadi",
            kind="info",
        ))
        return result.finish()

    api = API.format(asn=asn)
    response = http.cached_get(api, namespace="peeringdb", timeout=40)
    if not response.ok:
        result.error("PeeringDB yanit vermedi (HTTP {})".format(response.status))
        result.add(Finding(
            module="peeringdb",
            title="PeeringDB sorgulanamadi",
            value="AS{}".format(asn),
            url=api,
            severity="info",
            confidence="high",
            detail="HTTP {}".format(response.status),
            kind="info",
        ))
        return result.finish()

    rows: List[Dict[str, Any]] = []
    payload = response.json_data
    if isinstance(payload, dict) and isinstance(payload.get("data"), list):
        rows = [item for item in payload["data"] if isinstance(item, dict)]
    elif isinstance(payload, list):
        rows = [item for item in payload if isinstance(item, dict)]

    if not rows:
        result.add(Finding(
            module="peeringdb",
            title="PeeringDB kaydi yok",
            value="AS{}".format(asn),
            url="https://www.peeringdb.com/search?q=AS{}".format(asn),
            severity="info",
            confidence="high",
            detail="PeeringDB bu ASN icin kayit icermiyor",
            kind="info",
        ))
        result.meta = {"asn": asn, "kayit": False}
        return result.finish()

    item = rows[0]
    net_id = item.get("id")
    url = PAGE.format(net_id=net_id) if net_id else api

    _add(result, "Ag adi", str(item.get("name") or ""), url,
         "Aka: {}".format(item.get("aka") or "-"))
    _add(result, "Web sitesi", str(item.get("website") or ""), url)
    _add(result, "Ag turu", str(item.get("info_type") or ""), url,
         "Kapsam: {}".format(item.get("info_scope") or "-"))
    _add(result, "Trafik hacmi", str(item.get("info_traffic") or ""), url)
    _add(result, "IPv4 on ek sayisi", str(item.get("info_prefixes4") or ""), url)
    _add(result, "IPv6 on ek sayisi", str(item.get("info_prefixes6") or ""), url)
    _add(result, "IRR as-set", str(item.get("irr_as_set") or ""), url)
    _add(result, "Looking glass", str(item.get("looking_glass") or ""), url)
    _add(result, "Route server", str(item.get("route_server") or ""), url)
    _add(result, "IXP sayisi", str(item.get("ix_count") or ""), url,
         "Bagli oldugu internet degisim noktasi sayisi")
    _add(result, "Tesis sayisi", str(item.get("fac_count") or ""), url,
         "Bulundugu veri merkezi / tesis sayisi")
    _add(result, "Kayit tarihi", str(item.get("created") or "")[:10], url,
         "Son guncelleme: {}".format(str(item.get("updated") or "")[:10]))

    result.meta = {"asn": asn, "kayit": True, "net_id": net_id}
    return result.finish()
