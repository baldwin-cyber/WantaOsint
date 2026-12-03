"""IP adresi istihbarati: konum, ISP/ASN, reverse DNS, proxy tespiti, portlar."""

from __future__ import annotations

import ipaddress
from typing import Optional

from ..core import dnsutil
from ..core.data import COMMON_PORTS
from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import country_flag

IPAPI_FIELDS = (
    "status,message,continent,country,countryCode,regionName,city,district,zip,lat,lon,"
    "timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
)


def _is_valid(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except Exception:
        return False


def run(http: Http, ip: str, scan_ports: bool = False, abuseipdb_key: Optional[str] = None) -> Result:
    result = Result(module="ip", target=ip)
    ip = (ip or "").strip()
    if not ip:
        result.error("IP adresi bos")
        return result.finish()
    if not _is_valid(ip):
        result.error("Gecerli bir IP adresi degil: {}".format(ip))
        return result.finish()

    if dnsutil.is_private_ip(ip):
        result.add(
            Finding(
                module="ip",
                title="Ozel / yerel IP adresi",
                value=ip,
                severity="info",
                confidence="high",
                detail="RFC1918 veya ozel kapsamli adres, internet uzerinden sorgulanamaz",
            )
        )
        result.finish()
        return result

    data = None
    source = ""
    response = http.get("http://ip-api.com/json/{}?fields={}".format(ip, IPAPI_FIELDS))
    if response.ok and isinstance(response.json_data, dict) and response.json_data.get("status") == "success":
        data = response.json_data
        source = "ip-api.com"
    if data is None:
        fallback = http.get("https://ipwho.is/{}".format(ip))
        if fallback.ok and isinstance(fallback.json_data, dict) and fallback.json_data.get("success") is not False:
            data = fallback.json_data
            source = "ipwho.is"
    if data is None:
        result.error("Konum servisi yanit vermedi (HTTP {})".format(response.status))
        result.finish()
        return result

    country_code = data.get("countryCode") or data.get("country_code") or ""
    city = data.get("city") or ""
    region = data.get("regionName") or data.get("region") or ""
    lat = data.get("lat") or data.get("latitude")
    lon = data.get("lon") or data.get("longitude")
    isp = data.get("isp") or ""
    org = data.get("org") or data.get("connection", {}).get("isp") if isinstance(data.get("connection"), dict) else data.get("org")
    asn = data.get("as") or ""

    result.add(
        Finding(
            module="ip",
            title="Coografi konum",
            value="{} {}, {} ({})".format(city or "-", region or "-", country_code or "-", country_code),
            severity="info",
            confidence="high",
            detail="Kaynak: {} | Koordinat: {}, {} | Saat dilimi: {}".format(
                source, lat, lon, data.get("timezone") or data.get("time_zone") or "-"),
            extra={"geo": {"lat": lat, "lon": lon, "city": city, "region": region, "country": country_code}},
        )
    )
    if isp or org or asn:
        result.add(
            Finding(
                module="ip",
                title="ISP / organizasyon",
                value=" | ".join([item for item in (isp, org, asn) if item])[:250],
                severity="info",
                confidence="high",
                detail="Saglayici: {} | ASN: {}".format(isp or "-", asn or "-"),
            )
        )

    reverse = data.get("reverse") or dnsutil.reverse_lookup(ip)
    if reverse:
        result.add(
            Finding(
                module="ip",
                title="Ters DNS kaydi",
                value=reverse,
                severity="info",
                confidence="high",
                detail="PTR kaydi",
            )
        )

    flags = []
    for key, label in (("proxy", "Proxy"), ("hosting", "Hosting/VPS"), ("mobile", "Mobil"), ("vpn", "VPN")):
        if data.get(key):
            flags.append(label)
    if flags:
        result.add(
            Finding(
                module="ip",
                title="Anomali tespiti",
                value=", ".join(flags),
                severity="medium",
                confidence="medium",
                detail="IP; proxy, VPN veya veri merkezi olarak siniflandirildi",
            )
        )

    if abuseipdb_key:
        abuse = http.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": abuseipdb_key, "Accept": "application/json"},
        )
        if abuse.ok and isinstance(abuse.json_data, dict):
            report = abuse.json_data.get("data") or {}
            score = report.get("abuseConfidenceScore", 0)
            total = report.get("totalReports", 0)
            result.add(
                Finding(
                    module="ip",
                    title="AbuseIPDB skoru",
                    value="{} / 100 ({} bildirim)".format(score, total),
                    url="https://www.abuseipdb.com/check/{}".format(ip),
                    severity="high" if score and score > 70 else ("medium" if score and score > 20 else "info"),
                    confidence="high",
                    detail=str(report.get("countryCode", "")) + " | " + str(report.get("isp", "")),
                )
            )
        else:
            result.error("AbuseIPDB istegi basarisiz: HTTP {}".format(abuse.status))
    else:
        result.add(
            Finding(
                module="ip",
                title="AbuseIPDB kontrolu atlandi",
                value="API anahtari girilmedi",
                severity="info",
                confidence="high",
                detail="Ayarlar sekmesinden AbuseIPDB anahtari ekleyebilirsiniz",
            )
        )

    if scan_ports:
        from .domain import port_scan

        for item in port_scan(ip):
            result.add(
                Finding(
                    module="ip",
                    title="Acik port: {}/{}".format(item["port"], item["service"]),
                    value="{}:{}".format(ip, item["port"]),
                    severity="medium" if item["port"] in (21, 22, 23, 3389, 3306, 5432, 6379) else "low",
                    confidence="high",
                    detail=item.get("banner") or "baglanti kabul edildi",
                )
            )

    for label, url in (
        ("Shodan", "https://www.shodan.io/host/{}".format(ip)),
        ("VirusTotal", "https://www.virustotal.com/gui/ip-address/{}".format(ip)),
        ("Censys", "https://search.censys.io/hosts/{}".format(ip)),
        ("AbuseIPDB", "https://www.abuseipdb.com/check/{}".format(ip)),
    ):
        result.add(
            Finding(
                module="ip",
                title="{} ile detayli inceleme".format(label),
                value=url,
                url=url,
                severity="info",
                confidence="medium",
                detail="Manuel dogrulama baglantisi",
            )
        )

    result.meta = {"ip": ip, "kaynak": source, "ulke_kodu": country_code, "bayrak": country_flag(country_code)}
    result.finish()
    return result
