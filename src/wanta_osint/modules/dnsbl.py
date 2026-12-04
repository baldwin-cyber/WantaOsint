"""DNSBL / URIBL itibar sorgulari: IP ve alan adinin spam / kotu niyetli listelerde olup olmadigi.

Sorgular iki yoldan yapilabilir:

  * yerel DNS cozucu (varsayilan)
  * DNS over HTTPS - Cloudflare / Google (asagidaki durumlarda zorunlu)

DOGRULUK KURALLARI (yanlis pozitif uretmemek icin):
  1. Bir liste cevabi yalnizca 127.0.0.0/8 araligindaysa gecerlidir. Yerel
     cozucu bulunamayan adlari baska bir IP'ye yonlendiriyorsa (NXDOMAIN
     ele gecirme) bu cevap "listede" sayilmaz; bu durumda sorgular DoH ile
     yapilir.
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
from typing import Any, Dict, List, Tuple

from ..core import dnsutil, doh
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
CLEAN_ADDRESS = "127.0.0.1"
LISTED_ADDRESS = "127.0.0.2"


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
    """Yerel DNS ile sorgu. Doner: (durum, cevaplar).
    Durum: temiz | listede | engellendi | gecersiz | hata
    """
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


def _doh_lookup(http, name: str) -> Tuple[str, List[str]]:
    """DoH ile sorgu. Ayni durum sozlugunu dondurur."""
    payload = doh.query(http, name, "A")
    if payload.get("hata"):
        return "hata", []
    values = [item.get("veri", "") for item in payload.get("cevaplar", [])]
    codes = [value for value in values if value.startswith("127.")]
    if not codes:
        if payload.get("durum") in (0, 3) and not values:
            return "temiz", []
        return "hata", values
    for value in codes:
        if value.startswith("127.255.255.") or value == "127.0.0.1":
            return "engellendi", codes
    return "listede", codes


def _report(result: Result, target: str, is_ip: bool, by_zone: Dict[str, Any], mode: str) -> Result:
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
                detail="Listelenen: {} | Donen kodlar: {} | Sorgu yolu: {}".format(
                    ", ".join("{} ({})".format(label, zone) for label, zone, _s, _a in listed),
                    ", ".join(sorted({answer for _l, _z, _s, answers in listed
                                      for answer in answers}))[:200], mode),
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
                detail="Temiz: {} | Sorgu yolu: {}".format(", ".join(clean) or "-", mode),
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
                detail="Bu listeler halka acik cozuculerden gelen sorgulari kabul etmiyor; "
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
        "yontem": mode,
        "listede": [label for label, _z, _s, _a in listed],
        "temiz": clean,
        "engellendi": [label for label, _z in blocked],
        "guvenilmez": unreliable,
    }
    return result.finish()


def run(http, target: str, progress=None, use_doh: bool = False) -> Result:
    result = Result(module="dnsbl", target=target)
    target = (target or "").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    is_ip = False
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except Exception:
        is_ip = False

    hijacked = dnsutil.resolver_hijacks()
    mode = "doh" if (use_doh or hijacked) else "yerel"
    if mode == "doh" and http is None:
        mode = "yerel"

    if hijacked and mode == "yerel":
        result.error(
            "Yerel DNS cozucu var olmayan adlari cozuyor (NXDOMAIN ele gecirme) ve "
            "HTTP istemcisi verilmedi; sorgulama yapilmadi.")
        result.add(
            Finding(
                module="dnsbl",
                title="DNSBL sorgulanamadi",
                value=target,
                severity="info",
                confidence="high",
                detail="Agdaki DNS cozucu bulunamayan adresleri bir IP'ye yonlendiriyor. "
                       "Guvenilir sonuc alinamayacagi icin listeler sorgulanmadi.",
                kind="info",
            )
        )
        result.meta = {"hedef": target, "guvenilir": False, "yontem": "yok"}
        return result.finish()

    if mode == "doh":
        result.add(
            Finding(
                module="dnsbl",
                title="Sorgular DNS over HTTPS ile yapildi",
                value=target,
                severity="info",
                confidence="high",
                detail="Yerel cozucu bulunamayan adlari yonlendirdigi icin listeler "
                       "Cloudflare / Google cozuculerine dogrudan soruldu",
                kind="info",
            )
        )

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
        if mode == "doh":
            status, answers = _doh_lookup(http, name)
        else:
            status, answers = _lookup(name)
        return zone, label, severity, kind, status, answers

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, len(tasks))) as pool:
        outcomes = list(pool.map(work, tasks))

    by_zone: Dict[str, Any] = {}
    for zone, label, severity, kind, status, answers in outcomes:
        by_zone.setdefault(zone, {"label": label, "severity": severity})[kind] = (status, answers)

    return _report(result, target, is_ip, by_zone, mode)
