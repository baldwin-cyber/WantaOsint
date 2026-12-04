"""IP / CIDR hesaplayici (yerel, ag sorgusu yapmaz)."""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Tuple


def _binary(address: ipaddress.IPv4Address) -> str:
    return ".".join("{:08b}".format(int(part)) for part in str(address).split("."))


def _flags(address) -> List[str]:
    flags = []
    for name, label in (
        ("is_private", "ozel (RFC1918)"),
        ("is_loopback", "geri dongu"),
        ("is_link_local", "baglanti yerel"),
        ("is_multicast", "coklu gonderim"),
        ("is_reserved", "ayrilmis"),
        ("is_unspecified", "belirtilmemis"),
    ):
        try:
            if getattr(address, name):
                flags.append(label)
        except Exception:
            pass
    if not flags:
        flags.append("genel (internet)")
    return flags


def calculate(value: str, icinde: str = "") -> Dict[str, Any]:
    """IP adresi veya CIDR bilgilerini dondurur.

    Doner: {"tur": "ip"|"cidr"|"hata", "satirlar": [(etiket, deger)], "hata": str}
    """
    text = (value or "").strip()
    if not text:
        return {"tur": "hata", "satirlar": [], "hata": "deger bos"}

    rows: List[Tuple[str, str]] = []
    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except Exception as exc:
            return {"tur": "hata", "satirlar": [], "hata": "gecersiz CIDR: {}".format(exc)}
        hosts = network.num_addresses
        rows.append(("Ag adresi", str(network.network_address)))
        rows.append(("On ek uzunlugu", "/{}".format(network.prefixlen)))
        if network.version == 4:
            rows.append(("Ag maskesi", str(network.netmask)))
            rows.append(("Ters maske", str(network.hostmask)))
            rows.append(("Yayin adresi", str(network.broadcast_address)))
            rows.append(("Ikili maske", _binary(network.netmask)))
            first = network.network_address + 1 if hosts > 2 else network.network_address
            last = network.broadcast_address - 1 if hosts > 2 else network.broadcast_address
            rows.append(("Ilk kullanilabilir", str(first)))
            rows.append(("Son kullanilabilir", str(last)))
            rows.append(("Kullanilabilir adres", "{:,}".format(max(0, hosts - 2)).replace(",", ".")))
        else:
            rows.append(("Ilk adres", str(network.network_address)))
            rows.append(("Son adres", str(network.broadcast_address)))
        rows.append(("Toplam adres", "{:,}".format(hosts).replace(",", ".")))
        rows.append(("Adres sinifi", ", ".join(_flags(network.network_address))))
        rows.append(("Ters DNS bolgesi", network.network_address.reverse_pointer))
        if icinde:
            try:
                probe = ipaddress.ip_address(icinde.strip())
                rows.append(("{} bu agda mi".format(probe),
                             "evet" if probe in network else "hayir"))
            except Exception:
                rows.append(("Denenen IP", "gecersiz: {}".format(icinde)))
        return {"tur": "cidr", "satirlar": rows, "hata": "",
                "ozet": "{} ({} adres)".format(network, hosts)}

    try:
        address = ipaddress.ip_address(text)
    except Exception as exc:
        return {"tur": "hata", "satirlar": [], "hata": "gecersiz IP: {}".format(exc)}
    rows.append(("IP adresi", str(address)))
    rows.append(("Surum", "IPv{}".format(address.version)))
    rows.append(("Sinif", ", ".join(_flags(address))))
    rows.append(("Ters DNS adi", address.reverse_pointer))
    rows.append(("Tam sayi degeri", str(int(address))))
    if address.version == 4:
        rows.append(("Ikili gosterim", _binary(address)))
        rows.append(("Onaltilik", "0x" + format(int(address), "08X")))
        try:
            packed = address.packed
            rows.append(("Bayt dizisi", " ".join("{:02X}".format(item) for item in packed)))
        except Exception:
            pass
    if icinde:
        try:
            network = ipaddress.ip_network(icinde.strip(), strict=False)
            rows.append(("{} bu agda mi".format(address),
                         "evet" if address in network else "hayir"))
        except Exception:
            rows.append(("Denenen ag", "gecersiz: {}".format(icinde)))
    return {"tur": "ip", "satirlar": rows, "hata": "", "ozet": str(address)}


def format_rows(data: Dict[str, Any]) -> str:
    if data.get("hata"):
        return "Hata: {}".format(data["hata"])
    width = max([len(label) for label, _value in data.get("satirlar", [])] or [10])
    return "\n".join("{}{}  {}".format(label, " " * (width - len(label)), value)
                     for label, value in data.get("satirlar", []))
