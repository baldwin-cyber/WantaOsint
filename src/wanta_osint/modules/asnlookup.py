"""HackerTarget aslookup: IP veya ASN icin ASN, on ek ve sahip bilgisi (anahtarsiz).

Gunluk sorgu siniri vardir; sinir asildiginda bu durum "listede degil" olarak
degil, "sorgu reddedildi" olarak raporlanir.
"""

from __future__ import annotations

import csv
import io
import re
from typing import Any, Dict, List, Optional

from ..core.findings import Finding, Result
from ..core.net import Http

API = "https://api.hackertarget.com/aslookup/?q={target}"
ASN_RE = re.compile(r"^AS?(\d{1,10})$", re.IGNORECASE)
PREFIX_RE = re.compile(r"^[0-9a-fA-F:./]+$")


def _add(result: Result, title: str, value: str, url: str, detail: str = "") -> None:
    if not value:
        return
    result.add(Finding(
        module="asnlookup",
        title="ASN Lookup: {}".format(title),
        value=value[:240],
        url=url,
        severity="info",
        confidence="high",
        detail=detail,
    ))


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="asnlookup", target=target)
    target = (target or "").strip()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    if progress:
        try:
            progress("ASN lookup sorgulanıyor: {}".format(target))
        except Exception:
            pass

    url = API.format(target=target)
    response = http.cached_get(url, namespace="asnlookup", timeout=30)
    text = (response.text or "").strip()
    if not response.ok or not text:
        result.error("ASN lookup yanit vermedi (HTTP {})".format(response.status))
        result.add(Finding(
            module="asnlookup",
            title="ASN lookup sorgulanamadi",
            value=target,
            url=url,
            severity="info",
            confidence="high",
            detail="HTTP {} | {}".format(response.status, (response.error or "")[:140]),
            kind="info",
        ))
        return result.finish()

    lowered = text.lower()
    if "count exceeded" in lowered or "rate limit" in lowered or lowered.startswith("error"):
        result.error("ASN lookup sorgusu reddedildi: {}".format(text[:120]))
        result.add(Finding(
            module="asnlookup",
            title="ASN lookup sorgusu reddedildi",
            value=target,
            url=url,
            severity="info",
            confidence="high",
            detail="Gunluk sorgu siniri asilmis olabilir: {}".format(text[:160]),
            kind="info",
        ))
        return result.finish()

    lines = [line.strip() for line in text.splitlines() if line.strip()]
    first = lines[0]
    parsed: List[str] = []
    try:
        parsed = next(csv.reader(io.StringIO(first)))
    except Exception:
        parsed = [part.strip().strip('"') for part in first.split(",")]

    is_asn_query = bool(ASN_RE.match(target))
    if is_asn_query:
        asn = parsed[0] if parsed else ""
        holder = parsed[1] if len(parsed) > 1 else ""
        prefixes = [line for line in lines[1:] if PREFIX_RE.match(line)]
        _add(result, "ASN", "AS{}".format(asn), url)
        _add(result, "Sahip", holder, url)
        if prefixes:
            _add(result, "Duyurulan on ek sayisi", str(len(prefixes)), url,
                 "Ilk on ekler: {}".format(", ".join(prefixes[:8])))
        result.meta = {"hedef": target, "tur": "asn", "asn": asn, "on_ek": len(prefixes)}
        return result.finish()

    if len(parsed) >= 4:
        _add(result, "ASN", "AS{}".format(parsed[1]), url, "Sorgulanan adres: {}".format(parsed[0]))
        _add(result, "On ek", parsed[2], url)
        _add(result, "Sahip", parsed[3], url)
        result.meta = {"hedef": target, "tur": "ip", "asn": parsed[1], "on_ek": parsed[2]}
        return result.finish()

    result.error("ASN lookup cevabi anlasilmadi: {}".format(text[:120]))
    result.add(Finding(
        module="asnlookup",
        title="ASN lookup cevabi anlasilmadi",
        value=target,
        url=url,
        severity="info",
        confidence="high",
        detail=text[:200],
        kind="info",
    ))
    return result.finish()
