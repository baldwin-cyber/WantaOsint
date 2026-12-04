"""Metin kodlama / cozme araci (Base64, URL, hex, ROT13, ikili)."""

from __future__ import annotations

import base64
import binascii
import codecs
import urllib.parse
from typing import Any, Dict, List

KINDS = ["base64", "base64url", "url", "hex", "rot13", "ikili", "ters"]


def _printable(data: bytes) -> bool:
    if not data:
        return False
    try:
        text = data.decode("utf-8")
    except Exception:
        return False
    bad = sum(1 for char in text if ord(char) < 9 or (13 < ord(char) < 32))
    return bad == 0


def encode(text: str, kind: str = "base64") -> Dict[str, Any]:
    raw = (text or "").encode("utf-8")
    kind = (kind or "").lower()
    try:
        if kind == "base64":
            return {"tur": kind, "sonuc": base64.b64encode(raw).decode("ascii"), "hata": ""}
        if kind == "base64url":
            return {"tur": kind, "sonuc": base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
                    "hata": ""}
        if kind == "url":
            return {"tur": kind, "sonuc": urllib.parse.quote(text or "", safe=""), "hata": ""}
        if kind == "hex":
            return {"tur": kind, "sonuc": raw.hex(), "hata": ""}
        if kind == "rot13":
            return {"tur": kind, "sonuc": codecs.encode(text or "", "rot_13"), "hata": ""}
        if kind == "ikili":
            return {"tur": kind, "sonuc": " ".join("{:08b}".format(item) for item in raw),
                    "hata": ""}
        if kind == "ters":
            return {"tur": kind, "sonuc": (text or "")[::-1], "hata": ""}
    except Exception as exc:
        return {"tur": kind, "sonuc": "", "hata": str(exc)}
    return {"tur": kind, "sonuc": "", "hata": "bilinmeyen tur: {}".format(kind)}


def decode(text: str, kind: str = "base64") -> Dict[str, Any]:
    value = (text or "").strip()
    kind = (kind or "").lower()
    try:
        if kind == "base64":
            data = base64.b64decode(value + "=" * (-len(value) % 4), validate=False)
            return {"tur": kind, "sonuc": data.decode("utf-8", errors="replace"), "hata": ""}
        if kind == "base64url":
            data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
            return {"tur": kind, "sonuc": data.decode("utf-8", errors="replace"), "hata": ""}
        if kind == "url":
            return {"tur": kind, "sonuc": urllib.parse.unquote(value), "hata": ""}
        if kind == "hex":
            cleaned = value.replace(" ", "").replace("0x", "").replace(":", "")
            data = binascii.unhexlify(cleaned)
            return {"tur": kind, "sonuc": data.decode("utf-8", errors="replace"), "hata": ""}
        if kind == "rot13":
            return {"tur": kind, "sonuc": codecs.encode(value, "rot_13"), "hata": ""}
        if kind == "ikili":
            parts = value.split()
            data = bytes(int(part, 2) for part in parts if part)
            return {"tur": kind, "sonuc": data.decode("utf-8", errors="replace"), "hata": ""}
        if kind == "ters":
            return {"tur": kind, "sonuc": value[::-1], "hata": ""}
    except Exception as exc:
        return {"tur": kind, "sonuc": "", "hata": str(exc)}
    return {"tur": kind, "sonuc": "", "hata": "bilinmeyen tur: {}".format(kind)}


def detect(text: str) -> List[Dict[str, Any]]:
    """Olasi kodlamalari tahmin eder; her aday icin cozulmus metni dondurur.

    Tahmin yurutulmez: yalnizca gercekten cozulebilen bicimler listelenir.
    """
    value = (text or "").strip()
    found: List[Dict[str, Any]] = []
    if not value:
        return found

    cleaned = value.replace(" ", "")
    if len(cleaned) % 2 == 0 and cleaned and all(char in "0123456789abcdefABCDEF" for char in cleaned):
        item = decode(value, "hex")
        if not item["hata"]:
            found.append(item)

    if "%" in value and urllib.parse.unquote(value) != value:
        item = decode(value, "url")
        if not item["hata"]:
            found.append(item)

    if value and all(char in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-"
                     for char in value) and len(value) >= 4:
        for kind in ("base64", "base64url"):
            try:
                if kind == "base64":
                    raw = base64.b64decode(value + "=" * (-len(value) % 4), validate=False)
                else:
                    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
            except Exception:
                continue
            if not _printable(raw):
                continue
            found.append({"tur": kind, "sonuc": raw.decode("utf-8"), "hata": ""})

    parts = value.split()
    if parts and all(set(part) <= {"0", "1"} and len(part) == 8 for part in parts):
        item = decode(value, "ikili")
        if not item["hata"] and item["sonuc"]:
            found.append(item)

    seen = set()
    unique = []
    for item in found:
        key = (item["tur"], item["sonuc"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique
