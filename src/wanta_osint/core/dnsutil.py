"""DNS sorgulari: dnspython varsa onu, yoksa socket fallback."""

from __future__ import annotations

import random
import socket
import string
from typing import List, Tuple

try:
    import dns.resolver  # type: ignore
    import dns.reversename  # type: ignore

    HAVE_DNS = True
except Exception:  # pragma: no cover
    dns = None  # type: ignore
    HAVE_DNS = False

DEFAULT_RESOLVER = None


def _resolver():
    global DEFAULT_RESOLVER
    if not HAVE_DNS:
        return None
    if DEFAULT_RESOLVER is None:
        DEFAULT_RESOLVER = dns.resolver.Resolver()
        DEFAULT_RESOLVER.timeout = 4
        DEFAULT_RESOLVER.lifetime = 6
    return DEFAULT_RESOLVER


def query(name: str, rtype: str = "A", timeout: float = 5.0) -> List[str]:
    """Verilen kayit tipi icin kayitlari dondurur (hata durumunda bos liste)."""
    name = (name or "").strip()
    if not name:
        return []
    if HAVE_DNS:
        resolver = _resolver()
        try:
            answers = resolver.resolve(name, rtype)
            return [str(item).strip('"') for item in answers]
        except Exception:
            pass
    if rtype in ("A", "AAAA"):
        try:
            infos = socket.getaddrinfo(name, None)
            found = []
            for info in infos:
                value = info[4][0]
                if value not in found:
                    found.append(value)
            return found
        except Exception:
            return []
    return []


_HIJACK_CACHE = None


def resolver_hijacks() -> bool:
    """Yerel DNS cozucu var olmayan adlari cozuyor mu? (NXDOMAIN ele gecirme)

    Bazi yonlendiriciler ve ISS'ler bulunamayan adlari reklam sayfasina
    yonlendirir. Boyle bir cozucu ile "bu alt alan adi var mi" sorusu her zaman
    EVET cevabi alir; bu yuzden sozluk tabanli subdomain kesfi ve DNSBL
    sorgulari sahte sonuc uretir. Bu fonksiyon o durumu tespit eder.
    """
    global _HIJACK_CACHE
    if _HIJACK_CACHE is None:
        token = "".join(random.choice(string.ascii_lowercase) for _ in range(14))
        _HIJACK_CACHE = bool(query("{}.invalid".format(token), "A"))
    return _HIJACK_CACHE


def reset_hijack_cache() -> None:
    global _HIJACK_CACHE
    _HIJACK_CACHE = None


def resolve_ip(name: str) -> List[str]:
    return query(name, "A")


def mx_records(domain: str) -> List[Tuple[int, str]]:
    """MX kayitlarini (oncelik, sunucu) listesi olarak dondurur."""
    raw = query(domain, "MX")
    records: List[Tuple[int, str]] = []
    for item in raw:
        parts = item.split()
        if len(parts) >= 2:
            try:
                priority = int(parts[0])
            except ValueError:
                priority = 0
            records.append((priority, parts[1].rstrip(".")))
    records.sort(key=lambda item: item[0])
    return records


def txt_records(domain: str) -> List[str]:
    return query(domain, "TXT")


def reverse_lookup(ip: str) -> str:
    """IP adresinin ters DNS kaydi."""
    if not HAVE_DNS:
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return ""
    try:
        pointer = dns.reversename.from_address(ip)
        answers = _resolver().resolve(pointer, "PTR")
        return str(answers[0]).rstrip(".")
    except Exception:
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return ""


def nameservers(domain: str) -> List[str]:
    return query(domain, "NS")


def is_private_ip(ip: str) -> bool:
    import ipaddress

    try:
        addr = ipaddress.ip_address(ip)
    except Exception:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
