"""DNS over HTTPS (DoH) sorgulari.

Yerel DNS cozucu var olmayan adlari baska bir IP'ye yonlendirebildigi icin
(NXDOMAIN ele gecirme) "bu ad var mi" sorusu yerel cozucuyle guvenilir
cevaplanamaz. Bu modul ayni soruyu HTTPS uzerinden dogrudan Cloudflare ve
Google cozuculerine sorar; cevap degistirilmez, yalnizca okunur.

Anahtarsizdir ve kutuphane gerektirmez (requests yeterlidir).
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any, Dict, List, Optional, Tuple

PROVIDERS: List[Tuple[str, str, Dict[str, str]]] = [
    ("Cloudflare", "https://cloudflare-dns.com/dns-query", {"accept": "application/dns-json"}),
    ("Google", "https://dns.google/resolve", {}),
]

RCODE = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "PTR", "CAA", "SRV")


def _client(http):
    if http is not None:
        return http
    from .net import Http

    return Http(timeout=12, retries=1, workers=1)


def _parse(payload: Any, provider: str, name: str, rtype: str) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return {"ad": name, "tur": rtype, "durum": -1, "ad_kodu": "BILINMIYOR",
                "cevaplar": [], "kaynak": provider, "hata": "JSON okunamadi"}
    status = payload.get("Status")
    try:
        status = int(status)
    except Exception:
        status = -1
    answers: List[Dict[str, Any]] = []
    for item in payload.get("Answer") or []:
        if not isinstance(item, dict):
            continue
        answers.append({
            "ad": str(item.get("name") or "").rstrip("."),
            "tur": item.get("type"),
            "ttl": item.get("TTL"),
            "veri": str(item.get("data") or "").strip('"'),
        })
    authority: List[str] = []
    for item in payload.get("Authority") or []:
        if isinstance(item, dict) and item.get("data"):
            authority.append(str(item.get("data")))
    return {
        "ad": name,
        "tur": rtype,
        "durum": status,
        "ad_kodu": RCODE.get(status, "BILINMIYOR"),
        "cevaplar": answers,
        "yetki": authority[:5],
        "kaynak": provider,
        "hata": "",
    }


def query(http, name: str, rtype: str = "A", provider: Optional[str] = None) -> Dict[str, Any]:
    """Tek bir DoH sorgusu yapar. Doner: durum, ad_kodu, cevaplar, kaynak, hata."""
    name = (name or "").strip().rstrip(".")
    rtype = (rtype or "A").strip().upper()
    if not name:
        return {"ad": "", "tur": rtype, "durum": -1, "ad_kodu": "BILINMIYOR", "cevaplar": [],
                "kaynak": "", "hata": "ad bos"}

    client = _client(http)
    errors: List[str] = []
    for label, url, extra in PROVIDERS:
        if provider and provider.lower() not in label.lower():
            continue
        headers = dict(extra)
        try:
            response = client.get(url, params={"name": name, "type": rtype}, headers=headers)
        except Exception as exc:
            errors.append("{}: {}".format(label, exc))
            continue
        if not getattr(response, "ok", False):
            errors.append("{}: HTTP {}".format(label, getattr(response, "status", 0)))
            continue
        payload = getattr(response, "json_data", None)
        if payload is None:
            text = getattr(response, "text", "") or ""
            try:
                payload = json.loads(text)
            except Exception:
                errors.append("{}: JSON okunamadi".format(label))
                continue
        parsed = _parse(payload, label, name, rtype)
        if parsed["durum"] < 0:
            errors.append("{}: durum okunamadi".format(label))
            continue
        return parsed

    return {"ad": name, "tur": rtype, "durum": -1, "ad_kodu": "BILINMIYOR", "cevaplar": [],
            "kaynak": "", "hata": "; ".join(errors) or "saglayici yok"}


def resolve(http, name: str, rtype: str = "A") -> List[str]:
    """Kayit degerlerini dondurur (hata durumunda bos liste)."""
    data = query(http, name, rtype)
    return [item["veri"] for item in data.get("cevaplar", []) if item.get("veri")]


def exists(http, name: str) -> Optional[bool]:
    """Ad var mi? True: kayit var, False: NXDOMAIN, None: belirsiz / kayit yok."""
    data = query(http, name, "A")
    if data.get("durum") == 3:
        return False
    if data.get("durum") == 0 and data.get("cevaplar"):
        return True
    return None


def reverse_pointer(ip: str) -> str:
    try:
        return ipaddress.ip_address((ip or "").strip()).reverse_pointer
    except Exception:
        return ""


def reverse(http, ip: str) -> List[str]:
    pointer = reverse_pointer(ip)
    if not pointer:
        return []
    return resolve(http, pointer, "PTR")


def dnsbl_name(http, name: str, zone: str) -> Dict[str, Any]:
    """Bir DNSBL bolgesinde verilen sorgu adinin durumu.

    Doner: durum (temiz | listede | engellendi | hata), cevaplar, kaynak.
    Yalnizca 127.0.0.0/8 icindeki cevaplar "listede" sayilir; 127.255.255.x
    halka acik cozucu reddidir ve "listede degil" sayilmaz.
    """
    label = "{}.{}".format((name or "").strip().strip("."), zone)
    data = query(http, label, "A")
    if data.get("hata"):
        return {"durum": "hata", "cevaplar": [], "kaynak": data.get("kaynak", ""),
                "hata": data["hata"]}
    values = [item.get("veri", "") for item in data.get("cevaplar", [])]
    codes = [value for value in values if value.startswith("127.")]
    if not codes:
        if data.get("durum") == 3:
            return {"durum": "temiz", "cevaplar": [], "kaynak": data.get("kaynak", ""), "hata": ""}
        if data.get("durum") == 0 and not values:
            return {"durum": "temiz", "cevaplar": [], "kaynak": data.get("kaynak", ""), "hata": ""}
        return {"durum": "hata", "cevaplar": values, "kaynak": data.get("kaynak", ""),
                "hata": "beklenmeyen cevap"}
    for value in codes:
        if value.startswith("127.255.255.") or value == "127.0.0.1":
            return {"durum": "engellendi", "cevaplar": codes, "kaynak": data.get("kaynak", ""),
                    "hata": ""}
    return {"durum": "listede", "cevaplar": codes, "kaynak": data.get("kaynak", ""), "hata": ""}


def describe(data: Dict[str, Any]) -> str:
    """Okunabilir ozet: 'NOERROR (2 kayit)' gibi."""
    if data.get("hata"):
        return "sorgulanamadi ({})".format(data["hata"])
    return "{} ({} kayit, {})".format(
        data.get("ad_kodu", "?"), len(data.get("cevaplar", [])), data.get("kaynak", "?"))
