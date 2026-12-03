"""Genel amacli yardimcilar."""

from __future__ import annotations

import datetime
import hashlib
import html as html_mod
import os
import re
from typing import Iterable, List, Optional, Tuple

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"https?://[^\s\"<>\u0027]+")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
TAG_RE = re.compile(r"<[^>]+>")

MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "k12.tr", "bel.tr",
    "com.br", "com.ar", "com.mx", "com.au", "co.jp", "co.kr", "co.in", "co.nz",
    "com.cn", "com.sg", "com.hk",
}


def now_iso() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def stamp() -> str:
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")


def hash_file(path: str) -> dict:
    """Dosya icin md5/sha1/sha256 karmalari ve boyut bilgisi."""
    hashes = {"md5": "", "sha1": "", "sha256": "", "size": 0}
    try:
        hashes["size"] = os.path.getsize(path)
        for algo in ("md5", "sha1", "sha256"):
            digester = hashlib.new(algo)
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digester.update(chunk)
            hashes[algo] = digester.hexdigest()
    except Exception:
        pass
    hashes["size_human"] = human_size(hashes["size"])
    return hashes


def human_size(num: int) -> str:
    try:
        num = float(num)
    except Exception:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(num) < 1024.0:
            if unit == "B":
                return "{:.0f} B".format(num)
            return "{:.1f} {}".format(num, unit)
        num /= 1024.0
    return "{:.1f} PB".format(num)


def is_email(value: str) -> bool:
    return bool(value) and bool(EMAIL_RE.fullmatch(value.strip()))


def split_email(value: str) -> Tuple[str, str]:
    value = (value or "").strip().lower()
    if "@" not in value:
        return value, ""
    local, _, domain = value.partition("@")
    return local, domain


def normalize_username(value: str) -> str:
    value = (value or "").strip()
    if value.startswith("@"):
        value = value[1:]
    return value.strip().lower()


def extract_emails(text: str) -> List[str]:
    return sorted(set(match.lower() for match in EMAIL_RE.findall(text or "")))


def extract_urls(text: str) -> List[str]:
    return sorted(set(URL_RE.findall(text or "")))


def extract_title(markup: str) -> str:
    match = TITLE_RE.search(markup or "")
    if not match:
        return ""
    return html_mod.unescape(TAG_RE.sub(" ", match.group(1))).strip()[:300]


def strip_html(markup: str) -> str:
    text = TAG_RE.sub(" ", markup or "")
    text = html_mod.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def truncate(value: str, limit: int = 400) -> str:
    value = str(value or "")
    if len(value) <= limit:
        return value
    return value[:limit] + "..."


def host_from_url(url: str) -> str:
    match = re.match(r"https?://([^/:?#]+)", (url or "").strip())
    return match.group(1).lower() if match else ""


def registrable_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    if not host:
        return ""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    tail = ".".join(labels[-2:])
    if tail in MULTI_PART_TLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail


def subdomain_of(host: str) -> str:
    host = (host or "").lower()
    root = registrable_domain(host)
    if root and host.endswith(root):
        return host[: -len(root)].rstrip(".")
    return ""


def country_flag(code: str) -> str:
    code = (code or "").upper()
    if len(code) != 2 or not code.isalpha():
        return "??"
    return chr(0x1F1E6 + ord(code[0]) - 65) + chr(0x1F1E6 + ord(code[1]) - 65)


def unique(values: Iterable) -> list:
    seen = set()
    result = []
    for value in values:
        key = value if isinstance(value, (str, int, float, bool, tuple)) else str(value)
        if key in seen:
            continue
        seen.add(key)
        result.append(value)
    return result


def app_data_dir() -> str:
    """Uygulama veri klasoru (Windows: APPDATA/WantaOSINT)."""
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    path = os.path.join(base, "WantaOSINT")
    try:
        os.makedirs(path, exist_ok=True)
    except Exception:
        path = os.path.join(os.path.expanduser("~"), ".wanta_osint")
        os.makedirs(path, exist_ok=True)
    return path


def desktop_dir() -> str:
    home = os.path.expanduser("~")
    for name in ("Desktop", "Masaustu", "Masa\u00fcst\u00fc"):
        candidate = os.path.join(home, name)
        if os.path.isdir(candidate):
            return candidate
    return home
