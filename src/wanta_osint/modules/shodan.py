"""Shodan InternetDB: IP adresi icin acik portlar, servisler ve bilinen CVE'ler.

Tamamen ucretsiz ve anahtarsizdir. Yalnizca Shodan'un onceden taradigi
verileri dondurur; sonuc "bu portlar acik" degil, "Shodan bu portlari acik
gordu" demektir.
"""

from __future__ import annotations

import ipaddress
from typing import List

from ..core.data import COMMON_PORTS
from ..core.findings import Finding, Result
from ..core.net import Http

API = "https://internetdb.shodan.io/{}"

SERVICE_BY_PORT = dict(COMMON_PORTS)


def _valid(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except Exception:
        return False


def run(http: Http, ip: str, progress=None) -> Result:
    result = Result(module="shodan", target=ip)
    ip = (ip or "").strip()
    if not ip:
        result.error("IP adresi bos")
        return result.finish()
    if not _valid(ip):
        result.error("Gecerli bir IP adresi degil: {}".format(ip))
        return result.finish()

    response = http.cached_get(API.format(ip), namespace="shodan", timeout=20)
    if response.missing:
        result.add(
            Finding(
                module="shodan",
                title="Shodan kaydi yok",
                value=ip,
                severity="info",
                confidence="high",
                detail="Shodan InternetDB bu IP icin kayit bulundurmuyor (taranmamis olabilir)",
                kind="info",
            )
        )
        return result.finish()
    if not response.ok or not isinstance(response.json_data, dict):
        result.error("Shodan InternetDB yanit vermedi (HTTP {})".format(response.status))
        return result.finish()

    data = response.json_data
    ports: List[int] = []
    for value in data.get("ports") or []:
        try:
            ports.append(int(value))
        except Exception:
            continue
    ports.sort()

    vulns = sorted(str(item) for item in (data.get("vulns") or []))
    hostnames = sorted(str(item) for item in (data.get("hostnames") or []))
    tags = sorted(str(item) for item in (data.get("tags") or []))
    cpes = sorted(str(item) for item in (data.get("cpes") or []))

    if ports:
        described = ", ".join(
            "{}{}".format(port, " (" + SERVICE_BY_PORT[port] + ")" if port in SERVICE_BY_PORT else "")
            for port in ports[:40]
        )
        result.add(
            Finding(
                module="shodan",
                title="Shodan: acik gorunen portlar ({} adet)".format(len(ports)),
                value=described[:600],
                url="https://www.shodan.io/host/{}".format(ip),
                severity="medium" if len(ports) > 3 else "low",
                confidence="high",
                detail="Shodan'un son taramasinda bu portlar acik olarak kaydedilmis",
                extra={"portlar": ports},
            )
        )
    if vulns:
        result.add(
            Finding(
                module="shodan",
                title="Shodan: bilinen zafiyet kayitlari ({} adet)".format(len(vulns)),
                value=", ".join(vulns[:40]),
                url="https://www.shodan.io/host/{}".format(ip),
                severity="high",
                confidence="medium",
                detail="CVE eslesmesi Shodan taramasindaki surum bilgisine dayanir; "
                       "dogrulama icin hedef sistemde ayrica kontrol gerekir",
                extra={"cve": vulns},
            )
        )
    if hostnames:
        result.add(
            Finding(
                module="shodan",
                title="Shodan: bagli alan adlari",
                value=", ".join(hostnames[:30]),
                severity="info",
                confidence="high",
                detail="Bu IP adresine yonlenen alan adlari",
                extra={"hostnames": hostnames},
            )
        )
    if tags:
        result.add(
            Finding(
                module="shodan",
                title="Shodan: etiketler",
                value=", ".join(tags),
                severity="info",
                confidence="high",
                detail="Shodan siniflandirmasi",
            )
        )
    if cpes:
        result.add(
            Finding(
                module="shodan",
                title="Shodan: tespit edilen urunler (CPE)",
                value=", ".join(cpes[:20]),
                severity="low",
                confidence="medium",
                detail="Shodan'un parmak izinden cikardigi urun/surum bilgisi",
            )
        )

    result.meta = {"ip": ip, "port_sayisi": len(ports), "cve_sayisi": len(vulns)}
    result.finish()
    return result
