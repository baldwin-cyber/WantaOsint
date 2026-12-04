"""DoH DNS: alan adinin DNS kayitlarini HTTPS uzerinden dogrudan sorar.

Yerel cozucu NXDOMAIN'i ele gecirebildigi icin "bu ad var mi" sorusu bu modulde
Cloudflare / Google cozuculerine sorulur. Cevap degistirilmez.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, List

from ..core import doh
from ..core.findings import Finding, Result
from ..core.net import Http

TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA")


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="dohdns", target=target)
    target = (target or "").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    try:
        ipaddress.ip_address(target)
        is_ip = True
    except Exception:
        is_ip = False

    if is_ip:
        if progress:
            try:
                progress("PTR sorgulanıyor: {}".format(target))
            except Exception:
                pass
        data = doh.query(http, doh.reverse_pointer(target), "PTR")
        values = [item["veri"] for item in data.get("cevaplar", []) if item.get("veri")]
        if values:
            result.add(Finding(
                module="dohdns",
                title="Ters DNS (PTR)",
                value=", ".join(values)[:240],
                url="https://dns.google/resolve?name={}&type=PTR".format(doh.reverse_pointer(target)),
                severity="info",
                confidence="high",
                detail="Kaynak: {} (DoH) | {}".format(data.get("kaynak"), data.get("ad_kodu")),
            ))
        else:
            result.add(Finding(
                module="dohdns",
                title="Ters DNS kaydi yok",
                value=target,
                severity="info",
                confidence="high",
                detail="{} | Kaynak: {}".format(data.get("ad_kodu"), data.get("kaynak") or "-"),
                kind="info",
            ))
        result.meta = {"hedef": target, "tur": "ip", "kaynak": data.get("kaynak")}
        return result.finish()

    source = ""
    nxdomain = False
    for rtype in TYPES:
        if progress:
            try:
                progress("{} kaydi sorgulanıyor".format(rtype))
            except Exception:
                pass
        data = doh.query(http, target, rtype)
        source = data.get("kaynak") or source
        if data.get("hata"):
            result.error("{} sorgusu basarisiz: {}".format(rtype, data["hata"][:120]))
            continue
        if data.get("durum") == 3:
            nxdomain = True
            break
        values = [item["veri"] for item in data.get("cevaplar", []) if item.get("veri")]
        if not values:
            continue
        result.add(Finding(
            module="dohdns",
            title="DNS {} kaydi".format(rtype),
            value=" | ".join(values)[:240],
            url="https://dns.google/resolve?name={}&type={}".format(target, rtype),
            severity="info",
            confidence="high",
            detail="{} kayit | Kaynak: {} (DoH) | {}".format(
                len(values), data.get("kaynak"), data.get("ad_kodu")),
        ))

    if nxdomain:
        result.add(Finding(
            module="dohdns",
            title="Alan adi yok (NXDOMAIN)",
            value=target,
            url="https://dns.google/resolve?name={}&type=A".format(target),
            severity="info",
            confidence="high",
            detail="{} cozucusu bu adin var olmadigini bildirdi".format(source or "DoH"),
        ))
    elif not result.real_findings():
        result.add(Finding(
            module="dohdns",
            title="DNS kaydi bulunamadi",
            value=target,
            severity="info",
            confidence="high",
            detail="Sorgulanan turler: {} | Kaynak: {}".format(", ".join(TYPES), source or "-"),
            kind="info",
        ))

    result.meta = {"hedef": target, "tur": "alan_adi", "kaynak": source, "nxdomain": nxdomain}
    return result.finish()
