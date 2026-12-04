"""Otomatik guncelleme kontrolu.

Uygulama acilirken GitHub'da yeni surum olup olmadigina bakar. Indirir ama
KURMAZ; kurulumu kullanici onaylar. Ucretsiz ve anahtarsiz.
"""

from __future__ import annotations

import os
from typing import Optional

import requests

from .utils import app_data_dir
from ..version import __version__

REPO = "baldwin-cyber/WantaOsint"
API = "https://api.github.com/repos/{}/releases/latest".format(REPO)
HEADERS = {"Accept": "application/vnd.github+json", "User-Agent": "wanta-osint-updater"}


def _version_tuple(value: str):
    cleaned = (value or "").lstrip("v").strip()
    parts = []
    for piece in cleaned.split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts[:3])


def latest_release(timeout: int = 10) -> dict:
    """En son surumu dondurur. Hata halinde bos sozluk."""
    try:
        response = requests.get(API, headers=HEADERS, timeout=timeout)
        if response.status_code != 200:
            return {}
        data = response.json()
    except Exception:
        return {}
    assets = [{"name": item.get("name"), "url": item.get("browser_download_url"),
               "size": item.get("size")} for item in (data.get("assets") or [])]
    return {
        "etiket": data.get("tag_name", ""),
        "surum": (data.get("tag_name") or "").lstrip("v"),
        "yayin_tarihi": data.get("published_at", ""),
        "notlar": (data.get("body") or "")[:2000],
        "varliklar": assets,
        "url": data.get("html_url", ""),
    }


def check() -> dict:
    """Yeni surum var mi?"""
    info = latest_release()
    if not info:
        return {"durum": "kontrol_edilemedi", "mevcut": __version__}
    remote = info.get("surum") or ""
    newer = _version_tuple(remote) > _version_tuple(__version__)
    return {
        "durum": "yeni_surum_var" if newer else "guncel",
        "mevcut": __version__,
        "yeni": remote,
        "bilgi": info,
    }


def download(url: str, name: Optional[str] = None) -> str:
    """Varligi indirir ve yolunu dondurur. Kurmaz."""
    if not url:
        return ""
    target_dir = os.path.join(app_data_dir(), "guncellemeler")
    try:
        os.makedirs(target_dir, exist_ok=True)
    except Exception:
        return ""
    target = os.path.join(target_dir, name or os.path.basename(url))
    try:
        with requests.get(url, headers=HEADERS, timeout=300, stream=True) as response:
            response.raise_for_status()
            with open(target, "wb") as handle:
                for chunk in response.iter_content(chunk_size=1024 * 256):
                    if chunk:
                        handle.write(chunk)
    except Exception:
        return ""
    return target
