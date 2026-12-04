"""Pasif alt alan adi kesfi: birden fazla herkese acik kaynagi birlestirir.

Aktif (sozluk tabanli) kesif yerine, baskalarinin zaten topladigi verileri
kullanir. Boylece hem daha hizli hem de daha kapsamli sonuc alinir ve hedef
sunucuya gereksiz istek gonderilmez.

Kaynaklar (tamami ucretsiz ve anahtarsiz):
  - crt.sh sertifika seffafligi
  - HackerTarget hostsearch
  - AlienVault OTX pasif DNS
  - ThreatMiner subdomain kayitlari
"""

from __future__ import annotations

import re
from typing import Dict, List

from ..core import dnsutil
from ..core.findings import Finding, Result
from ..core.net import Http

HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9\-_]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-_]*[a-z0-9])?)+$")


def _clean(domain: str) -> str:
    return (domain or "").strip().lower().replace("https://", "").replace("http://", "").split("/")[0]


def _keep(name: str, domain: str) -> str:
    name = (name or "").strip().lower().rstrip(".")
    if not name or not HOST_RE.match(name):
        return ""
    if name != domain and not name.endswith("." + domain):
        return ""
    return name


def _crtsh(http: Http, domain: str) -> List[str]:
    try:
        from . import crtsh

        sub = crtsh.run(http, domain)
    except Exception:
        return []
    return [name for name in (sub.meta.get("alt_alan_adi") or []) if _keep(name, domain)]


def _hackertarget(http: Http, domain: str) -> List[str]:
    response = http.cached_get("https://api.hackertarget.com/hostsearch/",
                               namespace="hackertarget", params={"q": domain}, timeout=20)
    if not response.ok or not response.text:
        return []
    if "error" in response.text[:200].lower():
        return []
    names = []
    for line in response.text.splitlines():
        host = line.split(",")[0].strip()
        kept = _keep(host, domain)
        if kept:
            names.append(kept)
    return names


def _otx(http: Http, domain: str) -> List[str]:
    url = "https://otx.alienvault.com/api/v1/indicators/domain/{}/passive_dns".format(domain)
    response = http.cached_get(url, namespace="otx", timeout=20)
    if not response.ok or not isinstance(response.json_data, dict):
        return []
    names = []
    for item in response.json_data.get("passive_dns") or []:
        if not isinstance(item, dict):
            continue
        kept = _keep(str(item.get("hostname") or ""), domain)
        if kept:
            names.append(kept)
    return names


def _threatminer(http: Http, domain: str) -> List[str]:
    response = http.cached_get("https://api.threatminer.org/v2/domain.php",
                               namespace="threatminer",
                               params={"q": domain, "rt": 5}, timeout=20)
    if not response.ok or not isinstance(response.json_data, dict):
        return []
    if str(response.json_data.get("status_code")) != "1":
        return []
    names = []
    for item in response.json_data.get("results") or []:
        kept = _keep(str(item), domain)
        if kept:
            names.append(kept)
    return names


SOURCES = (
    ("crt.sh", _crtsh),
    ("HackerTarget", _hackertarget),
    ("AlienVault OTX", _otx),
    ("ThreatMiner", _threatminer),
)


def collect(http: Http, domain: str) -> Dict[str, List[str]]:
    """Kaynak basina bulunan adlari dondurur."""
    domain = _clean(domain)
    out: Dict[str, List[str]] = {}
    if not domain:
        return out
    for label, function in SOURCES:
        try:
            names = function(http, domain)
        except Exception:
            names = []
        out[label] = sorted(set(names))
    return out


def passive_subdomains(http: Http, domain: str) -> List[str]:
    """Tum pasif kaynaklarin birlesimi (tekrarsiz, sirali)."""
    merged = set()
    for names in collect(http, domain).values():
        merged.update(names)
    return sorted(merged)


def run(http: Http, domain: str, resolve: bool = True, progress=None) -> Result:
    result = Result(module="subdomains", target=domain)
    domain = _clean(domain)
    if not domain:
        result.error("alan adi bos")
        return result.finish()

    per_source = collect(http, domain)
    merged = sorted({name for names in per_source.values() for name in names})

    for label, names in per_source.items():
        if not names:
            continue
        result.add(
            Finding(
                module="subdomains",
                title="{}: {} alt alan adi".format(label, len(names)),
                value=", ".join(names[:40]),
                severity="info",
                confidence="high",
                detail="Kaynak: {}".format(label),
                extra={"kaynak": label, "adlar": names},
            )
        )

    if not merged:
        result.add(
            Finding(
                module="subdomains",
                title="Pasif kaynaklarda alt alan adi bulunamadi",
                value=domain,
                severity="info",
                confidence="medium",
                detail="{} kaynak denendi".format(len(SOURCES)),
                kind="info",
            )
        )
        result.meta = {"alan_adi": domain, "kaynaklar": {k: len(v) for k, v in per_source.items()}}
        result.finish()
        return result

    result.add(
        Finding(
            module="subdomains",
            title="Birlestirilmis alt alan adlari ({})".format(len(merged)),
            value=", ".join(merged[:60]),
            severity="low",
            confidence="high",
            detail="{} kaynagin birlesimi, tekrarlar ayiklandi".format(
                sum(1 for names in per_source.values() if names)),
            extra={"alt_alan_adlari": merged},
        )
    )

    if resolve and dnsutil.resolver_hijacks():
        result.error("DNS cozucu NXDOMAIN'i ele geciyor; alt alan adlari cozumlenmedi")
        resolve = False

    if resolve:
        def check(host: str):
            ips = dnsutil.query(host, "A")
            return host, ips

        resolved = []
        for item in http.map(merged[:80], check):
            if isinstance(item, Exception):
                continue
            host, ips = item
            if ips:
                resolved.append((host, ips))
        for host, ips in resolved[:40]:
            result.add(
                Finding(
                    module="subdomains",
                    title="Cozumlenen alt alan adi",
                    value="{} -> {}".format(host, ", ".join(ips[:4])),
                    url="https://{}".format(host),
                    severity="low",
                    confidence="high",
                    detail="DNS A kaydi dogrulandi",
                )
            )
        result.meta["cozulen"] = [host for host, _ips in resolved]

    result.meta = {
        "alan_adi": domain,
        "kaynaklar": {key: len(value) for key, value in per_source.items()},
        "toplam": len(merged),
        "cozulen": result.meta.get("cozulen", []),
    }
    result.finish()
    return result
