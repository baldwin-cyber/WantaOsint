"""Disa aktarma: STIX 2.1 ve JSON-LD formatlari.

Guvenlik dunyasinin standart formatlari; bulgular baska araclara aktarilabilir.
Tamamen yerel donusturme, internet gerekmez.
"""

from __future__ import annotations

import time
import uuid
from typing import Iterable, List

from .findings import Result

STIX_PATTERNS = [
    ("e-posta", r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    ("alan-adi", r"\b(?:[a-z0-9\-]+\.)+[a-z]{2,}\b"),
    ("ipv4", r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    ("url", r"https?://[^\s\"'<>]+"),
]


def _detect(value: str) -> str:
    import re

    for name, pattern in STIX_PATTERNS:
        if re.search(pattern, value or "", re.IGNORECASE):
            return name
    return "bilinmiyor"


def to_stix(results: Iterable[Result], title: str = "Wanta OSINT") -> dict:
    """STIX 2.1 paketi uretir (sadece gozlemlenmis bulgular)."""
    objects: List[dict] = []
    now = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    objects.append({
        "type": "identity",
        "spec_version": "2.1",
        "id": "identity--" + str(uuid.uuid4()),
        "name": title,
        "identity_class": "system",
        "created": now,
        "modified": now,
    })
    seen = set()
    for result in results:
        for item in result.real_findings():
            value = str(item.value or "").strip()
            if not value or value in seen:
                continue
            seen.add(value)
            kind = _detect(value)
            if kind == "url":
                objects.append({
                    "type": "url",
                    "spec_version": "2.1",
                    "id": "url--" + str(uuid.uuid4()),
                    "value": value,
                    "created": now,
                    "modified": now,
                })
            elif kind in ("e-posta", "alan-adi", "ipv4"):
                objects.append({
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": "indicator--" + str(uuid.uuid4()),
                    "pattern_type": "stix",
                    "pattern": "[{}:value = '{}']".format(
                        {"e-posta": "email-addr", "alan-adi": "domain-name",
                         "ipv4": "ipv4-addr"}[kind], value.replace("'", "")),
                    "valid_from": now,
                    "created": now,
                    "modified": now,
                    "labels": [item.severity, item.module],
                    "description": item.detail or item.title,
                })
    return {
        "type": "bundle",
        "id": "bundle--" + str(uuid.uuid4()),
        "objects": objects,
    }


def to_jsonld(results: Iterable[Result], title: str = "Wanta OSINT") -> dict:
    """JSON-LD formatinda disa aktarir."""
    nodes = []
    for result in results:
        for item in result.real_findings():
            nodes.append({
                "@type": "Observation",
                "name": item.title,
                "value": str(item.value),
                "url": item.url,
                "severity": item.severity,
                "confidence": item.confidence,
                "description": item.detail,
                "source": item.module,
                "target": result.target,
            })
    return {
        "@context": "https://schema.org",
        "@type": "Dataset",
        "name": title,
        "dateModified": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()),
        "creator": "Wanta OSINT",
        "variableMeasured": nodes,
    }
