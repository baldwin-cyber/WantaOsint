"""Profil fotografi (avatar) eslestirme.

Iki farkli platformdaki profil fotograflari gorsel olarak neredeyse ayni mi?
Gorsel "algisal karma" (dHash) ile 64 bitlik bir iz cikarilir ve iki iz
arasindaki Hamming mesafesi olculur. Mesafe kucukse ayni fotografin
kullanildigi anlasilir - bu, ayni kisi olmanin guclu bir gostergesidir.

Kural: yalnizca gercekten indirilebilen ve karsilastirilabilen gorseller
raporlanir. Indirilemeyen ya da bozuk gorsel sessizce atlanir; varsayimsal
eslesme uretilmez.
"""

from __future__ import annotations

import io
from typing import Dict, List, Optional

try:
    from PIL import Image  # type: ignore

    HAVE_PIL = True
except Exception:  # pragma: no cover
    HAVE_PIL = False

MAX_BYTES = 4_000_000
THRESHOLD = 10  # 64 bitlik iz uzerinden kabul edilen en buyuk mesafe


def available() -> bool:
    return HAVE_PIL


def fetch(http, url: str, timeout: int = 12) -> Optional[bytes]:
    """Avatar gorselini indirir. Gecersiz / asiri buyuk yanitlarda None doner."""
    if not url or not str(url).startswith("http"):
        return None
    response = http.get(url, timeout=timeout, headers={"Accept": "image/*,*/*"})
    if not response.ok or not response.content:
        return None
    data = response.content
    if len(data) < 512 or len(data) > MAX_BYTES:
        return None
    return data


def dhash(data: bytes, size: int = 8) -> Optional[str]:
    """Gorselin algisal karmasini (hex) dondurur."""
    if not HAVE_PIL or not data:
        return None
    try:
        image = Image.open(io.BytesIO(data))
        image = image.convert("L").resize((size + 1, size), Image.LANCZOS)
        pixels = list(image.getdata())
    except Exception:
        return None
    bits: List[str] = []
    width = size + 1
    for row in range(size):
        base = row * width
        for col in range(size):
            bits.append("1" if pixels[base + col] > pixels[base + col + 1] else "0")
    try:
        return "{:016x}".format(int("".join(bits), 2))
    except Exception:
        return None


def distance(first: str, second: str) -> int:
    """Iki karma arasindaki Hamming mesafesi (kucuk = daha benzer)."""
    if not first or not second or len(first) != len(second):
        return 999
    try:
        return bin(int(first, 16) ^ int(second, 16)).count("1")
    except Exception:
        return 999


def compare(http, entries: List[dict], threshold: int = THRESHOLD) -> Dict[str, list]:
    """entries: [{"platform": ..., "avatar": ...}] -> {"karmalar": [...], "eslesmeler": [...]}

    Ayni platformun iki kaydi birbiriyle karsilastirilmaz.
    """
    hashes: List[dict] = []
    for entry in entries or []:
        url = str(entry.get("avatar") or entry.get("url") or "")
        data = fetch(http, url)
        if not data:
            continue
        digest = dhash(data)
        if not digest:
            continue
        hashes.append({
            "platform": str(entry.get("platform") or "?"),
            "url": url,
            "hash": digest,
            "boyut": len(data),
        })

    matches: List[dict] = []
    for index in range(len(hashes)):
        for other in range(index + 1, len(hashes)):
            left, right = hashes[index], hashes[other]
            if left["platform"] == right["platform"]:
                continue
            gap = distance(left["hash"], right["hash"])
            if gap <= threshold:
                matches.append({
                    "a_platform": left["platform"],
                    "a_url": left["url"],
                    "b_platform": right["platform"],
                    "b_url": right["url"],
                    "mesafe": gap,
                    "benzerlik": round(100.0 * (1.0 - gap / 64.0), 1),
                })
    matches.sort(key=lambda item: item["mesafe"])
    return {"karmalar": hashes, "eslesmeler": matches}
