"""Pasif alt alan adi kesfi: birden fazla herkese acik kaynagi birlestirir.

Aktif (sozluk tabanli) kesif yerine, baskalarinin zaten topladigi verileri
kullanir. Boylece hem daha hizli hem de daha kapsamli sonuc alinir ve hedef
sunucuya gereksiz istek gonderilmez.

Kaynaklar (tamami ucretsiz ve anahtarsiz):
  - crt.sh sertifika seffafligi
  - HackerTarget hostsearch
  - AlienVault OTX pasif DNS
  - ThreatMiner subdomain kayitlari

KURAL: bir kaynak yanit vermezse "alt alan adi yok" DENMEZ. Kaynak bazinda
"sorgulanamadi" durumu ayrilir ve rapora hata olarak yazilir.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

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


def _unreadable(response) -> bool:
    """Yanit govdesi eksiksiz okunabildi mi?"""
    if response is None:
        return True
    if not getattr(response, "ok", False):
        return True
    return bool(getattr(response, "truncated", False) or getattr(response, "decode_error", ""))


def _crtsh(http: Http, domain: str) -> Optional[List[str]]:
    try:
        from . import crtsh

        sub = crtsh.run(http, domain)
    except Exception:
        return None
    names = [name for name in (sub.meta.get("alt_alan_adi") or []) if _keep(name, domain)]
    if not names and sub.errors:
        return None
    return names


def _hackertarget(http: Http, domain: str) -> Optional[List[str]]:
    response = http.cached_get("https://api.hackertarget.com/hostsearch/",
                               namespace="hackertarget", params={"q": domain}, timeout=20)
    if _unreadable(response) or not response.text:
        return None
    if "error" in response.text[:200].lower():
        # Kaynak hata mesaji dondurdu: bu "kayit yok" degil, sorgulanamadi.
        return None
    names = []
    for line in response.text.splitlines():
        host = line.split(",")[0].strip()
        kept = _keep(host, domain)
        if kept:
            names.append(kept)
    return names


def _otx(http: Http, domain: str) -> Optional[List[str]]:
    url = "https://otx.alienvault.com/api/v1/indicators/domain/{}/passive_dns".format(domain)
    response = http.cached_get(url, namespace="otx", timeout=20)
    if _unreadable(response) or not isinstance(response.json_data, dict):
        return None
    names = []
    for item in response.json_data.get("passive_dns") or []:
        if not isinstance(item, dict):
            continue
        kept = _keep(str(item.get("hostname") or ""), domain)
        if kept:
            names.append(kept)
    return names


def _threatminer(http: Http, domain: str) -> Optional[List[str]]:
    response = http.cached_get("https://api.threatminer.org/v2/domain.php",
                               namespace="threatminer",
                               params={"q": domain, "rt": 5}, timeout=20)
    if _unreadable(response) or not isinstance(response.json_data, dict):
        return None
    if str(response.json_data.get("status_code")) != "1":
        # Kaynak yanit verdi ve bu hedef icin kayit olmadigini bildirdi.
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


def collect_detailed(http: Http, domain: str) -> Tuple[Dict[str, List[str]], List[Tuple[str, str]]]:
    """Kaynak basina adlari ve basarisiz kaynaklari dondurur.

    Donen deger: (kaynak -> adlar, [(kaynak, hata metni), ...])
    """
    domain = _clean(domain)
    out: Dict[str, List[str]] = {}
    failed: List[Tuple[str, str]] = []
    if not domain:
        return out, failed
    for label, function in SOURCES:
        try:
            names = function(http, domain)
        except Exception as exc:
            failed.append((label, "{}: {}".format(type(exc).__name__, exc)))
            names = None
        if names is None:
            # Kaynak yanit vermedi: yokluk iddia edilmez.
            if not any(item[0] == label for item in failed):
                failed.append((label, "kaynak yanit vermedi"))
            out[label] = []
            continue
        out[label] = sorted(set(names))
    return out, failed


def collect(http: Http, domain: str) -> Dict[str, List[str]]:
    """Kaynak basina bulunan adlari dondurur (basarisiz kaynaklar bos liste olur)."""
    out, _failed = collect_detailed(http, domain)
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

    per_source, failed = collect_detailed(http, domain)
    merged = sorted({name for names in per_source.values() for name in names})
    failed_labels = {label for label, _message in failed}
    answered = [label for label in per_source if label not in failed_labels]

    for label, message in failed:
        result.error("{} kaynagi sorgulanamadi: {}".format(label, message))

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
        if not answered:
            # Hicbir kaynak yanit vermedi: "alt alan adi yok" iddia EDILMEZ.
            result.add(
                Finding(
                    module="subdomains",
                    title="Pasif kaynaklar sorgulanamadi",
                    value=domain,
                    severity="info",
                    confidence="high",
                    detail="{} kaynagin hicbiri yanit vermedi; bu hedefin alt alan adi olup "
                           "olmadigi BILINMIYOR".format(len(SOURCES)),
                    kind="info",
                )
            )
        else:
            detail = "{} kaynak yanit verdi ve alt alan adi bulunamadi".format(len(answered))
            if failed:
                detail += " | sorgulanamayan: {}".format(", ".join(sorted(failed_labels)))
            result.add(
                Finding(
                    module="subdomains",
                    title="Pasif kaynaklarda alt alan adi bulunamadi",
                    value=domain,
                    severity="info",
                    confidence="medium",
                    detail=detail,
                    kind="info",
                )
            )
        result.meta = {"alan_adi": domain,
                       "kaynaklar": {k: len(v) for k, v in per_source.items()},
                       "sorgulanamayan": sorted(failed_labels)}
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
        "sorgulanamayan": sorted(failed_labels),
    }
    result.finish()
    return result
