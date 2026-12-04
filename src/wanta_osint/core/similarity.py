"""Metin benzerligi: biyografi / aciklama metinlerini karsilastirir."""

from __future__ import annotations

import difflib
import re
from typing import Set

WORD_RE = re.compile(r"[a-z0-9]+")


def normalize(text: str) -> str:
    lowered = (text or "").lower()
    lowered = lowered.replace("ı", "i").replace("ş", "s").replace("ğ", "g")
    lowered = lowered.replace("ü", "u").replace("ö", "o").replace("ç", "c")
    return re.sub(r"\s+", " ", lowered).strip()


def tokens(text: str) -> Set[str]:
    return set(WORD_RE.findall(normalize(text)))


def ratio(first: str, second: str) -> float:
    """0.0 - 1.0 arasi genel benzerlik."""
    left, right = normalize(first), normalize(second)
    if not left or not right:
        return 0.0
    if left == right:
        return 1.0
    return difflib.SequenceMatcher(None, left, right).ratio()


def token_overlap(first: str, second: str) -> float:
    """Ortak kelime orani (Jaccard)."""
    left, right = tokens(first), tokens(second)
    if not left or not right:
        return 0.0
    return len(left & right) / float(len(left | right))


def similarity(first: str, second: str) -> float:
    """Ikisinin ortalamasi; kisa metinlerde daha guvenilir."""
    return round((ratio(first, second) + token_overlap(first, second)) / 2.0, 3)
