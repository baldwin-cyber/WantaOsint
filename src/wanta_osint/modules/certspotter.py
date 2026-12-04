"""CertSpotter: sertifika seffafligi kayitlari (anahtarsiz, crt.sh'ye alternatif).

Bir alan adi icin duzenlenen sertifikalari ve sertifikalardaki tum DNS adlarini
dondurur.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..core.findings import Finding, Result
from ..core.net import Http

API = ("https://api.certspotter.com/v1/issuances?domain={domain}"
       "&include_subdomains=true&expand=dns_names")


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="certspotter", target=target)
    target = (target or "").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    if progress:
        try:
            progress("CertSpotter sorgulanıyor: {}".format(target))
        except Exception:
            pass

    url = API.format(domain=target)
    response = http.cached_get(url, namespace="certspotter", timeout=45)
    if not response.ok or not isinstance(response.json_data, list):
        result.error("CertSpotter yanit vermedi (HTTP {})".format(response.status))
        result.add(Finding(
            module="certspotter",
            title="CertSpotter sorgulanamadi",
            value=target,
            url=url,
            severity="info",
            confidence="high",
            detail="HTTP {} | {}".format(response.status, (response.error or "")[:140]),
            kind="info",
        ))
        return result.finish()

    rows = [item for item in response.json_data if isinstance(item, dict)]
    if not rows:
        result.add(Finding(
            module="certspotter",
            title="CertSpotter kaydi yok",
            value=target,
            url=url,
            severity="info",
            confidence="high",
            detail="Bu alan adi icin sertifika kaydi bulunamadi",
            kind="info",
        ))
        result.meta = {"hedef": target, "sertifika": 0}
        return result.finish()

    names: Dict[str, int] = {}
    revoked = 0
    earliest = ""
    latest = ""
    for item in rows:
        for name in item.get("dns_names") or []:
            text = str(name).strip().lower().rstrip(".")
            if text:
                names[text] = names.get(text, 0) + 1
        if item.get("revoked") is True or str(item.get("revoked")).lower() == "true":
            revoked += 1
        not_before = str(item.get("not_before") or "")[:10]
        not_after = str(item.get("not_after") or "")[:10]
        if not_before and (not earliest or not_before < earliest):
            earliest = not_before
        if not_after and (not latest or not_after > latest):
            latest = not_after

    result.add(Finding(
        module="certspotter",
        title="CertSpotter: sertifika sayisi",
        value=str(len(rows)),
        url=url,
        severity="info",
        confidence="high",
        detail="{} benzersiz DNS adi | ilk duzenleme: {} | son gecerlilik: {}".format(
            len(names), earliest or "?", latest or "?"),
    ))
    if revoked:
        result.add(Finding(
            module="certspotter",
            title="CertSpotter: iptal edilmis sertifika",
            value=str(revoked),
            url=url,
            severity="medium",
            confidence="high",
            detail="Iptal edildigi bildirilen sertifika sayisi",
        ))
    if names:
        ordered = sorted(names.items(), key=lambda pair: (-pair[1], pair[0]))
        wildcards = [name for name, _count in ordered if name.startswith("*.")]
        plain = [name for name, _count in ordered if not name.startswith("*.")]
        result.add(Finding(
            module="certspotter",
            title="CertSpotter: sertifikadaki adlar",
            value=", ".join(plain[:30])[:240] or "-",
            url=url,
            severity="info",
            confidence="high",
            detail="{} adet; ilk 30 gosteriliyor{}".format(
                len(plain), " | joker: {}".format(", ".join(wildcards[:5])) if wildcards else ""),
        ))

    result.meta = {"hedef": target, "sertifika": len(rows), "ad_sayisi": len(names),
                   "iptal": revoked}
    return result.finish()
