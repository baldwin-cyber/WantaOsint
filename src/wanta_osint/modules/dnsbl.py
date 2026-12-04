"""DNSBL / URIBL itibar sorgulari: IP ve alan adinin spam / kotu niyetli listelerde olup olmadigi.

Sorgular dogrudan DNS uzerinden yapilir; ucretsiz ve anahtarsizdir.

DOGRULUK KURALLARI (yanlis pozitif uretmemek icin):
  1. Bir liste cevabi yalnizca 127.0.0.0/8 araligindaysa gecerlidir. Yerel
     cozucu bulunamayan adlari baska bir IP'ye yonlendiriyorsa (NXDOMAIN
     ele gecirme) bu cevap "listede" sayilmaz.
  2. Her liste icin once KONTROL sorgusu yapilir: 127.0.0.1 (temiz) listede
     cikmamali, 127.0.0.2 (listeli) listede cikmalidir. Kontrol basarisiz
     olursa o listeden sonuc RAPORLANMAZ.
  3. Spamhaus / URIBL halka acik cozuculerden gelen sorgulari reddeder; bu
     durum "listede degil" olarak degil, "sorgu reddedildi" olarak raporlanir.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import socket
from typing import List, Tuple

from ..core import dnsutil
from ..core.findings import Finding, Result

try:
    import dns.resolver  # type: ignore

    HAVE_DNS = True
except Exception:  # pragma: no cover
    HAVE_DNS = False

IP_ZONES: List[Tuple[str, str, str]] = [
    ("zen.spamhaus.org", "Spamhaus ZEN", "high"),
    ("bl.spamcop.net", "SpamCop", "medium"),
    ("b.barracudacentral.org", "Barracuda Central", "medium"),
    ("dnsbl.sorbs.net", "SORBS", "medium"),
    ("psbl.surriel.com", "PSBL", "medium"),
    ("cbl.abuseat.org", "CBL / Abuseat", "medium"),
    ("dnsbl-1.uceprotect.net", "UCEPROTECT Seviye 1", "low"),
]

DOMAIN_ZONES: List[Tuple[str, str, str]] = [
    ("dbl.spamhaus.org", "Spamhaus DBL", "high"),
    ("multi.uribl.com", "URIBL", "medium"),
    ("rhsbl.uribl.com", "URIBL RHSBL", "medium"),
    ("spam.spamrats.com", "SpamRATS", "medium"),
]

CLEAN_CONTROL = "1.0.0.127"   # 127.0.0.1 - hicbir listede olmamali
LISTED_CONTROL = "2.0.0.127"  # 127.0.0.2 - her IP listesinde olmali


def _reverse(ip: str) -> str:
    """IP adresini DNSBL sorgu bicimine cevirir (IPv4 ters octet, IPv6 nibble)."""
    try:
        address = ipaddress.ip_address(ip)
    except Exception:
        return ""
    if address.version == 4:
        return ".".join(reversed(str(address).split(".")))
    pointer = address.reverse_pointer
    return pointer[: -len(".ip6.arpa")] if pointer.endswith(".ip6.arpa") else pointer


def _lookup(name: str, timeout: float = 4.0) -> Tuple[str, List[str]]:
    """Doner: (durum, cevaplar). Durum: temiz | listede | engellendi | gecersiz | hata"""
    answers: List[str] = []
    if HAVE_DNS:
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = timeout
            resolver.lifetime = timeout + 2
            found = resolver.resolve(name, "A")
            answers = [str(item) for item in found]
        except Exception as exc:
            text = type(exc).__name__
            if "NoNameservers" in text or "Timeout" in text or "LifetimeTimeout" in text:
                return "hata", []
            return "temiz", []
    else:
        try:
            socket.setdefaulttimeout(timeout)
            socket.gethostbyname(name)
            answers = ["127.0.0.2"]
        except socket.gaierror:
            return "temiz", []
        except Exception:
            return "hata", []
        finally:
            socket.setdefaulttimeout(None)

    if not answers:
        return "temiz", []
    codes = [value for value in answers if value.startswith("127.")]
    if not codes:
        # Cozucu bulunamayan adi baska bir IP'ye yonlendirdi: gecersiz cevap.
        return "gecersiz", answers
    for value in codes:
        if value.startswith("127.255.255.") or value == "127.0.0.1":
            return "engellendi", codes
    return "listede", codes


def run(http, target: str, progress=None) -> Result:
    result = Result(module="dnsbl", target=target)
    target = (target or "").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    if dnsutil.resolver_hijacks():
        result.error(
            "Yerel DNS cozucu var olmayan adlari cozuyor (NXDOMAIN ele gecirme). "
            "Bu durumda DNSBL sorgulari sahte sonuc uretir; sorgulama yapilmadi.")
        result.add(
            Finding(
                module="dnsbl",
                title="DNSBL sorgulanamadi",
                value=target,
                severity="info",
                confidence="high",
                detail="Agdaki DNS cozucu bulunamayan adresleri bir IP'ye yonlendiriyor. "
                       "Guvenilir sonuc alinamayacagi icin listeler sorgulanmadi. "
                       "Farkli bir DNS sunucusu (1.1.1.1 / 9.9.9.9) kullanarak "
                       "tekrar deneyebilirsiniz.",
                kind="info",
            )
        )
        result.meta = {"hedef": target, "guvenilir": False}
        result.finish()
        return result

    is_ip = False
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except Exception:
        is_ip = False

    if is_ip:
        prefix = _reverse(target)
        if not prefix:
            result.error("IP adresi cevrilemedi")
            return result.finish()
        zones = IP_ZONES
        query_name = lambda zone: "{}.{}".format(prefix, zone)
    else:
        zones = DOMAIN_ZONES
        query_name = lambda zone: "{}.{}".format(target, zone)

    tasks = []
    for zone, label, severity in zones:
        tasks.append((zone, label, severity, "hedef", query_name(zone)))
        tasks.append((zone, label, severity, "temiz", "{}.{}".format(CLEAN_CONTROL, zone)))
        if is_ip:
            tasks.append((zone, label, severity, "listeli", "{}.{}".format(LISTED_CONTROL, zone)))

    def work(task):
        zone, label, severity, kind, name = task
        status, answers = _lookup(name)
        return zone, label, severity, kind, status, answers

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, len(tasks))) as pool:
        outcomes = list(pool.map(work, tasks))

    by_zone = {}
    for zone, label, severity, kind, status, answers in outcomes:
        by_zone.setdefault(zone, {"label": label, "severity": severity})[kind] = (status, answers)

    listed = []
    blocked = []
    failed = []
    unreliable = []
    clean = []

    for zone, info in by_zone.items():
        label = info["label"]
        severity = info["severity"]
        clean_status = info.get("temiz", ("hata", []))[0]
        if clean_status != "temiz":
            unreliable.append("{} (temiz kontrolu: {})".format(label, clean_status))
            continue
        if is_ip and info.get("listeli", ("hata", []))[0] != "listede":
            unreliable.append("{} (listeli kontrolu basarisiz)".format(label))
            continue

        status, answers = info.get("hedef", ("hata", []))
        if status == "listede":
            listed.append((label, zone, severity, answers))
        elif status == "engellendi":
            blocked.append((label, zone))
        elif status in ("hata", "gecersiz"):
            failed.append("{} ({})".format(label, status))
        else:
            clean.append(label)

    if listed:
        result.add(
            Finding(
                module="dnsbl",
                title="Kara listede: {} liste".format(len(listed)),
                value=", ".join(label for label, _zone, _sev, _answers in listed),
                severity="high" if any(item[2] == "high" for item in listed) else "medium",
                confidence="high",
                detail="Listelenen: {} | Donen kodlar: {}".format(
                    ", ".join("{} ({})".format(label, zone) for label, zone, _s, _a in listed),
                    ", ".join(sorted({answer for _l, _z, _s, answers in listed
                                      for answer in answers}))[:200]),
                extra={"listeler": [label for label, _z, _s, _a in listed]},
            )
        )
    elif clean:
        result.add(
            Finding(
                module="dnsbl",
                title="Kara listede degil",
                value="{} liste denetlendi".format(len(clean)),
                severity="info",
                confidence="high",
                detail="Temiz: {}".format(", ".join(clean) or "-"),
                kind="info",
            )
        )

    if blocked:
        result.add(
            Finding(
                module="dnsbl",
                title="Bazi listeler sorguyu reddetti",
                value=", ".join(label for label, _zone in blocked),
                severity="info",
                confidence="high",
                detail="Bu listeler halka acik DNS cozuculerden gelen sorgulari kabul etmiyor; "
                       "sonuc bilinmiyor, 'listede degil' sayilmadi",
                kind="info",
            )
        )
    if unreliable:
        result.error("Kontrol sorgusu basarisiz oldugu icin sonucu raporlanmayan listeler: {}".format(
            ", ".join(unreliable)))
    if failed:
        result.error("Yanit vermeyen listeler: {}".format(", ".join(failed)))

    result.meta = {
        "hedef": target,
        "tur": "ip" if is_ip else "alan_adi",
        "listede": [label for label, _z, _s, _a in listed],
        "temiz": clean,
        "engellendi": [label for label, _z in blocked],
        "guvenilmez": unreliable,
    }
    result.finish()
    return result
