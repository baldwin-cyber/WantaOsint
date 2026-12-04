"""crt.sh: sertifika seffafligi kayitlarindan alt alan adlari ve sertifika gecmisi.

Tamamen ucretsiz ve anahtarsizdir. Bir alan adi icin uretilmis tum sertifikalari
listeler; boylece DNS'te gorunmeyen alt alan adlari da ortaya cikar.
"""

from __future__ import annotations

import json
import re
from typing import Dict, List

from ..core.findings import Finding, Result
from ..core.net import Http, derive_client
from ..core.utils import registrable_domain

API = "https://crt.sh/?q={query}&output=json"
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9\-_]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-_]*[a-z0-9])?)+$")


def _clean_name(value: str) -> str:
    value = (value or "").strip().lower()
    value = value.lstrip("*.")
    return value


def run(http: Http, domain: str, limit: int = 400, progress=None) -> Result:
    result = Result(module="crtsh", target=domain)
    domain = (domain or "").strip().lower()
    domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    if not domain:
        result.error("alan adi bos")
        return result.finish()

    client = derive_client(http, timeout=45, retries=0)
    rows: List[dict] = []
    last_error = ""
    try:
        for query in ("%25." + domain, domain):
            response = client.cached_get(API.format(query=query), namespace="crtsh", timeout=45)
            if response.ok and response.text.strip():
                try:
                    payload = json.loads(response.text)
                    if isinstance(payload, list):
                        rows = [item for item in payload if isinstance(item, dict)]
                except Exception as exc:
                    last_error = "crt.sh yaniti ayristirilamadi: {}".format(exc)
                if rows:
                    break
            else:
                last_error = "crt.sh yanit vermedi (HTTP {})".format(response.status)
    finally:
        client.close()

    if not rows:
        if last_error:
            result.error(last_error)
            result.add(
                Finding(
                    module="crtsh",
                    title="Sertifika kaydi alinamadi",
                    value=domain,
                    severity="info",
                    confidence="high",
                    detail="crt.sh servisi yanit vermedi; sertifika bulunmadigi anlamina gelmez",
                    kind="info",
                )
            )
        else:
            result.add(
                Finding(
                    module="crtsh",
                    title="Sertifika kaydi bulunamadi",
                    value=domain,
                    severity="info",
                    confidence="medium",
                    detail="crt.sh bu alan adi icin kayit dondurmedi",
                    kind="info",
                )
            )
        return result.finish()

    rows = rows[:limit]
    names: Dict[str, int] = {}
    issuers: Dict[str, int] = {}
    oldest = ""
    newest = ""
    for row in rows:
        for raw in str(row.get("name_value") or "").splitlines():
            name = _clean_name(raw)
            if not name or not HOST_RE.match(name):
                continue
            if not (name == domain or name.endswith("." + domain)):
                continue
            names[name] = names.get(name, 0) + 1
        issuer = str(row.get("issuer_name") or "").strip()
        if issuer:
            issuers[issuer] = issuers.get(issuer, 0) + 1
        stamp = str(row.get("not_before") or "")
        if stamp and (not oldest or stamp < oldest):
            oldest = stamp
        stamp2 = str(row.get("not_after") or "")
        if stamp2 and (not newest or stamp2 > newest):
            newest = stamp2

    subdomains = sorted(name for name in names if name != domain)
    result.add(
        Finding(
            module="crtsh",
            title="Sertifika sayisi",
            value="{} sertifika | {} benzersiz ad".format(len(rows), len(names)),
            url="https://crt.sh/?q=%25.{}".format(domain),
            severity="info",
            confidence="high",
            detail="Ilk sertifika: {} | Son gecerlilik bitisi: {}".format(oldest or "-", newest or "-"),
        )
    )
    if subdomains:
        result.add(
            Finding(
                module="crtsh",
                title="Sertifikadan cikan alt alan adlari ({} adet)".format(len(subdomains)),
                value=", ".join(subdomains[:60]),
                url="https://crt.sh/?q=%25.{}".format(domain),
                severity="medium" if len(subdomains) > 10 else "low",
                confidence="high",
                detail="Bu adlar en az bir kez sertifikada yer almis; DNS'te halen cozulmuyor olmayabilir",
                extra={"alt_alan_adlari": subdomains},
            )
        )
    if issuers:
        top = sorted(issuers.items(), key=lambda item: -item[1])[:8]
        result.add(
            Finding(
                module="crtsh",
                title="Sertifika saglayicilari",
                value=" | ".join("{} ({})".format(name[:80], count) for name, count in top),
                severity="info",
                confidence="high",
                detail="Sertifikalari duzenleyen kurumlar",
            )
        )

    result.meta = {
        "alan_adi": domain,
        "sertifika": len(rows),
        "alt_alan_adi": subdomains,
        "kok": registrable_domain(domain),
    }
    result.finish()
    return result
