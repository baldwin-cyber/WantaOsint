"""Alan adi istihbarati: WHOIS, DNS, SSL, HTTP parmak izi, subdomain, port tarama."""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import os
import re
import socket
import ssl
import tempfile
import time
from typing import Dict, List, Optional, Tuple

from ..core import dnsutil
from ..core.data import ADMIN_PATHS, COMMON_PORTS, SECURITY_HEADERS, SUBDOMAIN_WORDS, TECH_SIGNATURES
from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import extract_title, host_from_url

FALLBACK_WHOIS = {
    "com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com",
    "org": "whois.pir.org", "info": "whois.afilias.net", "biz": "whois.nic.biz",
    "io": "whois.nic.io", "co": "whois.nic.co", "me": "whois.nic.me",
    "dev": "whois.nic.google", "app": "whois.nic.google", "xyz": "whois.nic.xyz",
    "co.uk": "whois.nic.uk", "org.uk": "whois.nic.uk", "ac.uk": "whois.acer.net.uk",
    "com.tr": "whois.nic.tr", "net.tr": "whois.nic.tr", "org.tr": "whois.nic.tr",
    "de": "whois.denic.de", "fr": "whois.nic.fr", "nl": "whois.domain-registry.nl",
    "ru": "whois.tcinet.ru", "su": "whois.tcinet.ru", "jp": "whois.jprs.jp",
    "cn": "whois.cnnic.cn", "br": "whois.registro.br", "in": "whois.registry.in",
    "au": "whois.auda.org.au", "ca": "whois.cira.ca", "eu": "whois.eu",
    "it": "whois.nic.it", "es": "whois.nic.es", "pl": "whois.dns.pl",
    "se": "whois.iis.se", "ch": "whois.nic.ch", "be": "whois.dns.be",
    "online": "whois.nic.online", "site": "whois.nic.site", "shop": "whois.nic.shop",
    "app": "whois.nic.google", "live": "whois.nic.live", "tv": "whois.nic.tv",
}


def normalize_domain(value: str) -> str:
    value = (value or "").strip().lower()
    value = re.sub(r"^[a-z]+://", "", value)
    value = value.split("/")[0]
    value = value.split("?")[0]
    value = value.split(":")[0]
    value = value.strip(".")
    return value


# ----------------------------------------------------------------------
# WHOIS
# ----------------------------------------------------------------------
def _whois_query(server: str, query: str, timeout: float = 8.0) -> str:
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.sendall((query + "\r\n").encode("utf-8", "ignore"))
            chunks = []
            total = 0
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
                if total > 200000:
                    break
            return b"".join(chunks).decode("utf-8", "ignore")
    except Exception:
        return ""


def parse_whois(raw: str) -> Dict[str, str]:
    parsed: Dict[str, str] = {}
    if not raw:
        return parsed
    name_servers = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("%") or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not value:
            continue
        if "name server" in key or key in ("nserver", "nameserver", "name servers"):
            if value not in name_servers:
                name_servers.append(value)
            parsed["name server"] = ", ".join(name_servers)
            continue
        if key in ("domain status", "status"):
            parsed.setdefault("status", "")
            parsed["status"] = (parsed["status"] + ", " + value).strip(", ")
            continue
        if key not in parsed:
            parsed[key] = value
    aliases = {
        "registrar": "registrar", "sponsoring registrar": "registrar",
        "creation date": "creation date", "created": "creation date",
        "created on": "creation date", "registered on": "creation date",
        "registrar registration expiration date": "expiry date",
        "expiry date": "expiry date", "registry expiry date": "expiry date",
        "paid-till": "expiry date", "updated date": "updated date",
        "last updated": "updated date", "registrant name": "registrant",
        "registrant organization": "registrant organization",
        "registrant country": "registrant country",
        "registrant email": "registrant email",
        "admin email": "admin email", "tech email": "tech email",
        "dnssec": "dnssec",
    }
    for source, target in aliases.items():
        if source in parsed and target not in parsed:
            parsed[target] = parsed[source]
    return parsed


def whois_lookup(domain: str, timeout: float = 8.0) -> dict:
    tld = domain.rsplit(".", 1)[-1]
    server = ""
    iana = _whois_query("whois.iana.org", domain, timeout)
    match = re.search(r"^whois:\s*(\S+)", iana, re.M | re.I)
    if match:
        server = match.group(1).strip()
    if not server:
        server = FALLBACK_WHOIS.get(tld, "whois.{}".format(tld))
    raw = _whois_query(server, domain, timeout)
    if not raw or "no match" in raw.lower() or "not found" in raw.lower():
        alt = FALLBACK_WHOIS.get(tld)
        if alt and alt != server:
            raw = _whois_query(alt, domain, timeout)
            server = alt
    return {"server": server, "raw": raw, "parsed": parse_whois(raw)}


# ----------------------------------------------------------------------
# SSL / TLS
# ----------------------------------------------------------------------
def ssl_info(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    info: Dict[str, object] = {"host": host, "port": port}
    pem = ""
    try:
        pem = ssl.get_server_certificate((host, port), timeout=timeout)
    except Exception as exc:
        info["error"] = str(exc)
        return info
    if not pem:
        info["error"] = "sertifika alinamadi"
        return info
    handle = None
    try:
        handle = tempfile.NamedTemporaryFile(suffix=".pem", delete=False, mode="w", encoding="utf-8")
        handle.write(pem)
        handle.close()
        decoded = ssl._ssl._test_decode_cert(handle.name)  # type: ignore[attr-defined]
    except Exception:
        decoded = {}
    finally:
        if handle is not None:
            try:
                os.unlink(handle.name)
            except Exception:
                pass
    info["issuer"] = _flatten(decoded.get("issuer"))
    info["subject"] = _flatten(decoded.get("subject"))
    info["not_before"] = decoded.get("notBefore", "")
    info["not_after"] = decoded.get("notAfter", "")
    info["serial"] = decoded.get("serialNumber", "")
    alt = decoded.get("subjectAltName") or ()
    info["alt_names"] = ", ".join("{}={}".format(k, v) for k, v in alt)
    try:
        expiry = ssl.cert_time_to_seconds(info["not_after"])
        info["expires_in_days"] = int((expiry - time.time()) / 86400)
    except Exception:
        info["expires_in_days"] = None
    return info


def _flatten(name) -> str:
    if not name:
        return ""
    parts = []
    for group in name:
        for key, value in group:
            parts.append("{}={}".format(key, value))
    return ", ".join(parts)


# ----------------------------------------------------------------------
# Ag kontrolleri
# ----------------------------------------------------------------------
def port_scan(host: str, ports: Optional[List[int]] = None, timeout: float = 1.5) -> List[dict]:
    ports = ports or list(COMMON_PORTS.keys())

    def probe(port: int) -> dict:
        item = {"port": port, "service": COMMON_PORTS.get(port, "bilinmiyor"), "state": "closed", "banner": ""}
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                item["state"] = "open"
                try:
                    sock.settimeout(1.0)
                    sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    data = sock.recv(256)
                    item["banner"] = data.decode("utf-8", "ignore").strip().splitlines()[0][:120] if data else ""
                except Exception:
                    pass
        except Exception:
            pass
        return item

    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        results = list(pool.map(probe, ports))
    return [item for item in results if item["state"] == "open"]


def detect_technologies(body: str, headers: Dict[str, str]) -> List[str]:
    found = []
    lowered = (body or "").lower()
    for name, signature in TECH_SIGNATURES.items():
        if isinstance(signature, str):
            signature = [signature]
        if any(item.lower() in lowered for item in signature):
            found.append(name)
    server = (headers or {}).get("Server", "")
    powered = (headers or {}).get("X-Powered-By", "")
    if server and server.lower() not in ("", "cloudflare"):
        found.append("Sunucu: " + server[:60])
    if powered:
        found.append("X-Powered-By: " + powered[:60])
    return sorted(set(found))


def favicon_hash(http: Http, base_url: str) -> dict:
    url = base_url.rstrip("/") + "/favicon.ico"
    response = http.get(url)
    if not response.content:
        return {}
    raw_md5 = hashlib.md5(response.content).hexdigest()
    b64_md5 = hashlib.md5(base64.b64encode(response.content)).hexdigest()
    return {"url": url, "status": response.status, "raw_md5": raw_md5, "shodan_md5": b64_md5,
            "size": len(response.content)}


# ----------------------------------------------------------------------
# ana akis
# ----------------------------------------------------------------------
def run(http: Http, domain: str, deep: bool = True, scan_ports: bool = True) -> Result:
    result = Result(module="domain", target=domain)
    domain = normalize_domain(domain)
    if not domain:
        result.error("alan adi bos")
        return result.finish()
    result.target = domain

    # --- DNS -------------------------------------------------------------
    a_records = dnsutil.query(domain, "A")
    aaaa = dnsutil.query(domain, "AAAA")
    mx = dnsutil.mx_records(domain)
    ns = dnsutil.nameservers(domain)
    txt = dnsutil.txt_records(domain)
    soa = dnsutil.query(domain, "SOA")
    cname = dnsutil.query(domain, "CNAME")

    if a_records:
        result.add(Finding(module="domain", title="A kayitlari", value=", ".join(a_records),
                           severity="info", confidence="high"))
    else:
        result.add(Finding(module="domain", title="A kaydi yok", value=domain, severity="medium",
                           confidence="medium", detail="Alan adi cozumlenmiyor veya DNS yanit vermiyor"))
    if aaaa:
        result.add(Finding(module="domain", title="AAAA (IPv6) kayitlari", value=", ".join(aaaa),
                           severity="info", confidence="high"))
    if mx:
        result.add(Finding(module="domain", title="MX kayitlari", value=", ".join(host for _, host in mx),
                           severity="info", confidence="high"))
    if ns:
        result.add(Finding(module="domain", title="Nameserver kayitlari", value=", ".join(ns[:8]),
                           severity="info", confidence="high"))
    if txt:
        result.add(Finding(module="domain", title="TXT kayitlari", value=" | ".join(txt[:6])[:500],
                           severity="info", confidence="high"))
    if soa:
        result.add(Finding(module="domain", title="SOA kaydi", value=soa[0][:200], severity="info",
                           confidence="high"))
    if cname:
        result.add(Finding(module="domain", title="CNAME kaydi", value=", ".join(cname), severity="info",
                           confidence="high"))

    # --- WHOIS -----------------------------------------------------------
    whois_data = whois_lookup(domain)
    parsed = whois_data.get("parsed") or {}
    if parsed:
        details = []
        for key in ("registrar", "creation date", "expiry date", "updated date", "registrant country",
                    "name server", "status", "dnssec"):
            if parsed.get(key):
                details.append("{}: {}".format(key, parsed[key][:160]))
        result.add(
            Finding(
                module="domain",
                title="WHOIS kaydi",
                value=parsed.get("registrar", "bilgi yok"),
                severity="info",
                confidence="high",
                detail=" | ".join(details) if details else "whois sunucusu: " + whois_data.get("server", ""),
                extra={"whois": parsed, "server": whois_data.get("server", "")},
            )
        )
    else:
        result.add(Finding(module="domain", title="WHOIS kaydi alinamadi", value=domain, severity="info",
                           confidence="low", detail="Sunucu: " + whois_data.get("server", "?")))

    # --- SSL -------------------------------------------------------------
    ssl_data = ssl_info(domain)
    if ssl_data.get("not_after"):
        days = ssl_data.get("expires_in_days")
        severity = "info"
        if isinstance(days, int) and days < 0:
            severity = "high"
        elif isinstance(days, int) and days < 15:
            severity = "medium"
        result.add(
            Finding(
                module="domain",
                title="TLS sertifikasi",
                value=str(ssl_data.get("subject", ""))[:200],
                severity=severity,
                confidence="high",
                detail="Sagat: {} | Gecerlilik: {} | Kalan gun: {} | SAN: {}".format(
                    ssl_data.get("issuer", "")[:120], ssl_data.get("not_after", ""), days,
                    str(ssl_data.get("alt_names", ""))[:160]),
                extra=ssl_data,
            )
        )
    else:
        result.add(Finding(module="domain", title="TLS sertifikasi alinamadi", value=domain,
                           severity="low", confidence="medium", detail=str(ssl_data.get("error", ""))[:160]))

    # --- HTTP ------------------------------------------------------------
    base_url = "https://" + domain
    response = http.get(base_url)
    if not response.ok:
        fallback = http.get("http://" + domain)
        if fallback.ok:
            response = fallback
            base_url = "http://" + domain
    headers = {key.title(): value for key, value in (response.headers or {}).items()}

    if response.ok:
        title = extract_title(response.text)
        techs = detect_technologies(response.text, headers)
        result.add(
            Finding(
                module="domain",
                title="Web sitesi yaniti",
                value=base_url,
                url=response.final_url or base_url,
                severity="info",
                confidence="high",
                detail="HTTP {} | Baslik: {} | Sunucu: {}".format(
                    response.status, title or "-", headers.get("Server", "-")),
            )
        )
        if techs:
            result.add(
                Finding(
                    module="domain",
                    title="Teknoloji parmak izi",
                    value=", ".join(techs[:12]),
                    severity="info",
                    confidence="medium",
                    detail="HTML ve baslik analizinden tespit edilen teknolojiler",
                )
            )
        missing = [item for item in SECURITY_HEADERS if item not in headers]
        if missing:
            result.add(
                Finding(
                    module="domain",
                    title="Eksik guvenlik basliklari",
                    value=", ".join(missing),
                    severity="low",
                    confidence="high",
                    detail="Guvenlik basliklari sayfa kaynaginda bulunamadi",
                )
            )
        else:
            result.add(
                Finding(
                    module="domain",
                    title="Guvenlik basliklari mevcut",
                    value="{} baslik dogrulandi".format(len(SECURITY_HEADERS)),
                    severity="info",
                    confidence="high",
                )
            )
        cookies = headers.get("Set-Cookie", "")
        if cookies:
            flags = []
            lowered = cookies.lower()
            if "httponly" in lowered:
                flags.append("HttpOnly")
            if "secure" in lowered:
                flags.append("Secure")
            if "samesite" not in lowered:
                flags.append("SameSite yok")
            if flags:
                result.add(
                    Finding(
                        module="domain",
                        title="Cerez bayraklari",
                        value=", ".join(flags),
                        severity="low" if "SameSite yok" in flags else "info",
                        confidence="high",
                        detail=cookies[:200],
                    )
                )
    else:
        result.add(
            Finding(
                module="domain",
                title="Web sitesine erisilemedi",
                value=base_url,
                severity="low",
                confidence="medium",
                detail="HTTP {} {}".format(response.status, response.error[:120]),
            )
        )

    # --- robots / sitemap / security.txt ----------------------------------
    for path, label, severity in (
        ("/robots.txt", "robots.txt", "info"),
        ("/sitemap.xml", "sitemap.xml", "info"),
        ("/.well-known/security.txt", "security.txt", "info"),
        ("/.git/HEAD", "git dizini", "high"),
        ("/.env", "dotenv dosyasi", "high"),
        ("/phpinfo.php", "phpinfo", "medium"),
    ):
        probe = http.get(base_url + path)
        if probe.ok:
            snippet = probe.text[:180].replace("\n", " ")
            result.add(
                Finding(
                    module="domain",
                    title="Bulunan: {}".format(label),
                    value=base_url + path,
                    url=base_url + path,
                    severity=severity,
                    confidence="high",
                    detail=snippet,
                )
            )

    # --- favicon ---------------------------------------------------------
    favicon = favicon_hash(http, base_url)
    if favicon.get("raw_md5"):
        result.add(
            Finding(
                module="domain",
                title="Favicon karmasi",
                value=favicon["raw_md5"],
                severity="info",
                confidence="high",
                detail="Shodan favicon arama: https://www.shodan.io/search?query=http.favicon.hash%3A{}".format(
                    favicon["shodan_md5"]),
                extra=favicon,
            )
        )

    # --- yonetim yollari --------------------------------------------------
    def probe_path(path: str) -> Tuple[str, int, int]:
        probe = http.get(base_url + path, allow_redirects=False)
        return path, probe.status, len(probe.content or b"")

    if deep:
        path_results = http.map(ADMIN_PATHS, lambda item: probe_path(item))
        exposed = [item for item in path_results if not isinstance(item, Exception) and item[1] in (200, 401, 403)]
        for path, status, size in exposed:
            result.add(
                Finding(
                    module="domain",
                    title="Yonetim yolu erisilebilir: {}".format(path),
                    value=base_url + path,
                    url=base_url + path,
                    severity="medium" if status == 200 else "low",
                    confidence="medium",
                    detail="HTTP {} | {} bayt".format(status, size),
                )
            )

    # --- subdomain kesfi --------------------------------------------------
    if deep and dnsutil.resolver_hijacks():
        result.add(
            Finding(
                module="domain",
                title="Sozluk tabanli subdomain kesfi atlandi",
                value=domain,
                severity="info",
                confidence="high",
                detail="Agdaki DNS cozucu bulunamayan adresleri bir IP'ye yonlendiriyor; "
                       "bu durumda her sozluk kelimesi 'bulundu' sayilir ve sahte sonuc "
                       "uretilir. Guvenilir sonuc icin kesif yapilmadi.",
                kind="info",
            )
        )
        result.error("DNS cozucu NXDOMAIN'i ele geciyor; sozluk tabanli subdomain kesfi atlandi")

    found_hosts: List[str] = []

    if deep and not dnsutil.resolver_hijacks():
        def resolve_word(word: str) -> str:
            host = "{}.{}".format(word, domain)
            if dnsutil.query(host, "A") or dnsutil.query(host, "AAAA") or dnsutil.query(host, "CNAME"):
                return host
            return ""

        words = SUBDOMAIN_WORDS[:120]
        found_hosts = [item for item in http.map(words, resolve_word) if item]
        if found_hosts:
            result.add(
                Finding(
                    module="domain",
                    title="Kesif edilen subdomainler ({})".format(len(found_hosts)),
                    value=", ".join(found_hosts[:40]),
                    severity="info",
                    confidence="medium",
                    detail="Sozluk tabanli DNS kesfi",
                    extra={"subdomains": found_hosts},
                )
            )

    if deep:
        passive: List[str] = []
        try:
            from . import subdomains as subdomains_module

            passive = subdomains_module.passive_subdomains(http, domain)
        except Exception as exc:
            result.error("Pasif subdomain kaynaklari hatasi: {}".format(exc))

        if passive:
            result.add(
                Finding(
                    module="domain",
                    title="Pasif kaynaklardan gelen subdomainler ({})".format(len(passive)),
                    value=", ".join(passive[:40]),
                    severity="low",
                    confidence="high",
                    detail="crt.sh, HackerTarget, AlienVault OTX ve ThreatMiner birlestirildi",
                    extra={"subdomains": passive},
                )
            )

        merged: List[str] = []
        seen_hosts = set()
        for host in list(found_hosts) + list(passive):
            host = (host or "").strip().lower().rstrip(".")
            if not host or host in seen_hosts:
                continue
            if not (host == domain or host.endswith("." + domain)):
                continue
            seen_hosts.add(host)
            merged.append(host)
        if merged:
            result.add(
                Finding(
                    module="domain",
                    title="Birlestirilmis subdomain listesi ({})".format(len(merged)),
                    value=", ".join(sorted(merged)[:60]),
                    severity="info",
                    confidence="high",
                    detail="Sozluk kesfi ve pasif kaynaklar teke indirildi",
                    extra={"subdomains": sorted(merged)},
                )
            )

    # --- port tarama ------------------------------------------------------
    if scan_ports:
        opened = port_scan(domain)
        for item in opened:
            severity = "medium" if item["port"] in (21, 22, 23, 3389, 3306, 5432, 6379, 27017, 5900) else "low"
            result.add(
                Finding(
                    module="domain",
                    title="Acik port: {}/{}".format(item["port"], item["service"]),
                    value="{}:{}".format(domain, item["port"]),
                    severity=severity,
                    confidence="high",
                    detail=item.get("banner") or "baglanti kabul edildi",
                )
            )

    result.meta = {
        "alan_adi": domain,
        "a": a_records,
        "aaaa": aaaa,
        "mx": [host for _, host in mx],
        "ns": ns,
        "whois_sunucu": whois_data.get("server", ""),
    }
    result.finish()
    return result
