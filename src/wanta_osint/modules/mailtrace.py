"""E-posta baslik analizi: gonderen sunucu IP'sini ve rotayi cikarir.

Kullanim: size gelen bir e-postanin "Basliklari goster / Show original" ciktisini
yapistirin. Modul yalnizca basliklarda GERCEKTEN yazan degerleri bulgu olarak
yazar; hicbir sey tahmin edilmez.

Acik kaynak istihbaratta bir kisinin IP adresi sosyal medya kullanici adindan
dogrudan elde EDILMEZ. Bu modul, elinizdeki bir e-postanin teknik izini surer.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

from ..core.findings import Finding, Result
from ..core.net import Http

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
FROM_HOST_RE = re.compile(r"from\s+([^\s(]+)", re.IGNORECASE)
BY_HOST_RE = re.compile(r"by\s+([^\s(]+)", re.IGNORECASE)

FIELD_LABELS = {
    "from": "Gonderen",
    "to": "Alici",
    "reply-to": "Yanit adresi",
    "return-path": "Geri donus yolu",
    "message-id": "Mesaj kimligi",
    "date": "Tarih",
    "subject": "Konu",
    "x-originating-ip": "Kaynak IP (X-Originating-IP)",
    "x-mailer": "Gonderim yazilimi",
    "user-agent": "Kullanici ajani",
}


def is_public_ip(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    try:
        numbers = [int(part) for part in parts]
    except ValueError:
        return False
    if any(number < 0 or number > 255 for number in numbers):
        return False
    first, second = numbers[0], numbers[1]
    if first in (0, 10, 127):
        return False
    if first == 169 and second == 254:
        return False
    if first == 172 and 16 <= second <= 31:
        return False
    if first == 192 and second == 168:
        return False
    if first == 100 and 64 <= second <= 127:
        return False
    if first >= 224:
        return False
    return True


def parse_headers(raw: str) -> Dict[str, List[str]]:
    """Ham baslik metnini ayristirir (katli satirlari birlestirir)."""
    headers: Dict[str, List[str]] = {}
    current = ""
    for line in (raw or "").splitlines():
        if not line.strip():
            continue
        if line[0] in " \t" and current:
            headers[current][-1] += " " + line.strip()
            continue
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        current = name.strip().lower()
        headers.setdefault(current, []).append(value.strip())
    return headers


def geo_lookup(http: Http, ip: str) -> dict:
    response = http.get(
        "http://ip-api.com/json/{}?fields=status,country,regionName,city,isp,org,as,proxy,hosting".format(ip))
    data = response.json_data
    if isinstance(data, dict) and data.get("status") == "success":
        return data
    return {}


def run(http: Http, raw_headers: str, progress=None) -> Result:
    result = Result(module="mailtrace", target="e-posta basligi")
    raw_headers = (raw_headers or "").strip()
    if not raw_headers:
        result.error("baslik metni bos")
        return result.finish()

    headers = parse_headers(raw_headers)
    if not headers:
        result.error("baslik ayristirilamadi ( 'Ad: deger' biciminde olmali )")
        return result.finish()

    for key, label in FIELD_LABELS.items():
        values = headers.get(key)
        if not values:
            continue
        result.add(
            Finding(
                module="mailtrace",
                title=label,
                value=values[0][:300],
                severity="info",
                confidence="high",
                detail="Baslik alani: {}".format(key),
                kind="info",
            )
        )

    # --- kimlik dogrulama sonuclari ---------------------------------------
    auth = " ".join(headers.get("authentication-results") or [])
    for token, label, good in (("spf=pass", "SPF", True), ("spf=fail", "SPF", False),
                               ("dkim=pass", "DKIM", True), ("dkim=fail", "DKIM", False),
                               ("dmarc=pass", "DMARC", True), ("dmarc=fail", "DMARC", False)):
        if token in auth.lower():
            result.add(
                Finding(
                    module="mailtrace",
                    title="{} dogrulamasi: {}".format(label, "basarili" if good else "basarisiz"),
                    value=token,
                    severity="info" if good else "medium",
                    confidence="high",
                    detail="Authentication-Results basligindan okundu",
                )
            )

    # --- rota ve IP'ler ----------------------------------------------------
    received = headers.get("received") or []
    route: List[dict] = []
    for line in received:
        ips = IP_RE.findall(line)
        public = [ip for ip in ips if is_public_ip(ip)]
        private = [ip for ip in ips if not is_public_ip(ip)]
        from_host = FROM_HOST_RE.search(line)
        by_host = BY_HOST_RE.search(line)
        route.append({
            "raw": line[:400],
            "public": public,
            "private": private,
            "from": from_host.group(1) if from_host else "",
            "by": by_host.group(1) if by_host else "",
        })

    for index, hop in enumerate(route, start=1):
        result.add(
            Finding(
                module="mailtrace",
                title="Gecis noktasi {}".format(index),
                value="{} -> {}".format(hop["from"] or "?", hop["by"] or "?"),
                severity="info",
                confidence="high",
                detail=hop["raw"],
                extra=hop,
                kind="info",
            )
        )

    origin_ip = ""
    for hop in reversed(route):
        if hop["public"]:
            origin_ip = hop["public"][0]
            break

    seen = set()
    for hop in route:
        for ip in hop["public"]:
            if ip in seen:
                continue
            seen.add(ip)
            if progress:
                try:
                    progress("IP cozumleniyor: {}".format(ip))
                except Exception:
                    pass
            geo = geo_lookup(http, ip)
            result.add(
                Finding(
                    module="mailtrace",
                    title="Sunucu IP adresi",
                    value=ip,
                    severity="medium",
                    confidence="high",
                    detail="Ulke: {} | Bolge: {} | Sehir: {} | ISS: {} | ASN: {} | Proxy: {} | Barindirma: {}".format(
                        geo.get("country") or "-", geo.get("regionName") or "-",
                        geo.get("city") or "-", geo.get("isp") or "-", geo.get("as") or "-",
                        "evet" if geo.get("proxy") else "hayir",
                        "evet" if geo.get("hosting") else "hayir"),
                    extra={"geo": geo},
                )
            )

    if origin_ip:
        result.add(
            Finding(
                module="mailtrace",
                title="Muhtemel gonderen sunucu IP'si",
                value=origin_ip,
                severity="high",
                confidence="medium",
                detail="En alttaki Received basligindaki ilk genel IP. Bu adres gonderen "
                       "sunucuya aittir; kisinin ev/baglanti IP'si olmak zorunda degildir.",
            )
        )
    else:
        result.add(
            Finding(
                module="mailtrace",
                title="Genel IP bulunamadi",
                value="-",
                severity="info",
                confidence="high",
                detail="Basliklarda yalnizca ozel ag IP'leri var veya Received basligi yok",
                kind="info",
            )
        )

    private_all = sorted({ip for hop in route for ip in hop["private"]})
    if private_all:
        result.add(
            Finding(
                module="mailtrace",
                title="Ozel ag IP'leri",
                value=", ".join(private_all[:8]),
                severity="info",
                confidence="high",
                detail="Yerel ag adresleri, disaridan erisilemez",
                kind="info",
            )
        )

    result.meta = {
        "baslik_sayisi": len(headers),
        "gecis_sayisi": len(route),
        "genel_ip_sayisi": len(seen),
        "kaynak_ip": origin_ip,
    }
    result.finish()
    return result
