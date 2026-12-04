"""Common Crawl: acik web arsivinde alan adinin gecip gecmedigi ve hangi URL'lerin
kaydedildigi.

Common Crawl milyarlarca sayfayi her ay yeniden tarar. Once guncel dizin
(collinfo.json) okunur, sonra en yeni dizinden alan adinin kayitlari cekilir.
Tamamen ucretsiz ve anahtarsizdir.
"""

from __future__ import annotations

import json
from typing import List
from urllib.parse import quote

from ..core.findings import Finding, Result
from ..core.net import Http, derive_client

COLLINFO = "https://index.commoncrawl.org/collinfo.json"


def _latest_index(http: Http) -> str:
    response = http.cached_get(COLLINFO, namespace="commoncrawl", timeout=20)
    if not response.ok:
        return ""
    data = response.json_data
    if not isinstance(data, list):
        return ""
    for item in data:
        if isinstance(item, dict) and item.get("cdx-api"):
            return str(item["cdx-api"])
    return ""


def run(http: Http, domain: str, limit: int = 60, progress=None) -> Result:
    result = Result(module="commoncrawl", target=domain)
    domain = (domain or "").strip().lower()
    domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    if not domain:
        result.error("alan adi bos")
        return result.finish()

    if progress:
        try:
            progress("Common Crawl dizinleri okunuyor")
        except Exception:
            pass

    api = _latest_index(http)
    if not api:
        result.error("Common Crawl dizin listesi alinamadi")
        return result.finish()

    client = derive_client(http, timeout=40, retries=0)
    rows: List[dict] = []
    last_status = 0
    try:
        for base in ({"url": domain, "matchType": "domain"}, {"url": "*." + domain}):
            params = dict(base)
            params["output"] = "json"
            params["limit"] = str(int(limit))
            response = client.cached_get(api, namespace="commoncrawl", params=params, timeout=40)
            last_status = response.status
            if not response.ok or not response.text.strip():
                continue
            for line in response.text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except Exception:
                    continue
                if isinstance(item, dict):
                    rows.append(item)
            if rows:
                break
    finally:
        client.close()
    response = type("R", (), {"status": last_status})()

    if not rows:
        result.add(
            Finding(
                module="commoncrawl",
                title="Common Crawl kaydi bulunamadi",
                value=domain,
                severity="info",
                confidence="medium",
                detail="Guncel dizinde bu alan adi icin kayit yok (HTTP {})".format(response.status),
                kind="info",
            )
        )
        result.meta = {"dizin": api}
        return result.finish()

    urls = []
    seen = set()
    codes: dict = {}
    for row in rows:
        target = str(row.get("url") or "")
        if not target or target in seen:
            continue
        seen.add(target)
        urls.append(target)
        code = str(row.get("status") or "?")
        codes[code] = codes.get(code, 0) + 1

    stamps = sorted(str(row.get("timestamp") or "") for row in rows if row.get("timestamp"))
    result.add(
        Finding(
            module="commoncrawl",
            title="Common Crawl ozeti",
            value="{} kayit | {} benzersiz URL".format(len(rows), len(urls)),
            url="https://index.commoncrawl.org/",
            severity="info",
            confidence="high",
            detail="Dizin: {} | Ilk: {} | Son: {} | Durum kodlari: {}".format(
                api.rsplit("/", 1)[-1], stamps[0] if stamps else "-",
                stamps[-1] if stamps else "-",
                ", ".join("{}={}".format(code, count) for code, count in sorted(codes.items()))),
        )
    )
    result.add(
        Finding(
            module="commoncrawl",
            title="Common Crawl URL listesi",
            value=", ".join(urls[:40]),
            severity="low",
            confidence="high",
            detail="Arsivde kayitli sayfalar (ilk {} adet)".format(min(len(urls), 40)),
            extra={"url": urls},
        )
    )

    result.meta = {"dizin": api, "kayit": len(rows), "url": urls}
    result.finish()
    return result
