"""SearXNG: herkese acik SearXNG ornekleri uzerinden meta arama.

SearXNG, arama motorlarindan gelen sonuclari birlestiren acik kaynakli bir
arama sunucusudur. Herkese acik ornekler ucretsizdir; ancak bircoğu JSON
ciktisini kapatir ve hiz siniri uygular. Bu modul:
  - once JSON dener, olmazsa HTML sayfasini ayristirir,
  - yanit vermeyen / engelleyen ornekleri motor sagligi kaydina yazar ve
    bir sureligine atlar,
  - sonuc bulunamazsa sahte sonuc uretmez.
"""

from __future__ import annotations

import re
from typing import List
from urllib.parse import quote_plus

from ..core.findings import Finding, Result
from ..core.health import default_health
from ..core.net import Http

INSTANCES = [
    "searx.be",
    "search.inetol.net",
    "searxng.site",
    "priv.au",
    "searx.tiekoetter.com",
    "opnxng.com",
    "search.rhscz.eu",
    "paulgo.io",
    "searxng.world",
    "search.bus-hit.me",
]

BLOCK_MARKERS = (
    "too many requests", "captcha", "rate limit", "access denied",
    "cloudflare", "please verify you are a human",
)

try:
    from bs4 import BeautifulSoup  # type: ignore

    HAVE_BS4 = True
except Exception:  # pragma: no cover
    HAVE_BS4 = False


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "")).strip()


def _blocked(text: str) -> bool:
    lowered = (text or "").lower()
    return any(marker in lowered for marker in BLOCK_MARKERS)


def _parse_html(markup: str, instance: str, limit: int) -> List[dict]:
    rows: List[dict] = []
    if HAVE_BS4:
        soup = BeautifulSoup(markup, "html.parser")
        for block in soup.select("article.result, div.result")[: limit * 2]:
            link = block.find("a", href=True)
            if not link:
                continue
            href = link.get("href", "")
            if not href.startswith("http"):
                continue
            snippet = block.find("p", class_="content") or block.find("p")
            rows.append({
                "title": _clean(link.get_text())[:200],
                "url": href,
                "snippet": _clean(snippet.get_text())[:300] if snippet else "",
                "engine": "SearXNG ({})".format(instance),
            })
            if len(rows) >= limit:
                break
        return rows

    for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>', markup, re.S):
        href = match.group(1)
        if any(host in href for host in ("searx", "github.com/searxng")):
            continue
        rows.append({
            "title": _clean(re.sub(r"<[^>]+>", "", match.group(2)))[:200],
            "url": href,
            "snippet": "",
            "engine": "SearXNG ({})".format(instance),
        })
        if len(rows) >= limit:
            break
    return rows


def _one(http: Http, instance: str, query: str, limit: int) -> List[dict]:
    base = "https://{}".format(instance)
    response = http.get(base + "/search",
                        params={"q": query, "format": "json", "language": "tr-TR"},
                        timeout=10)
    if response.ok and isinstance(response.json_data, dict):
        data = response.json_data.get("results") or []
        rows = []
        for item in data[:limit]:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "")
            if not url.startswith("http"):
                continue
            rows.append({
                "title": _clean(str(item.get("title") or ""))[:200],
                "url": url,
                "snippet": _clean(str(item.get("content") or ""))[:300],
                "engine": "SearXNG ({})".format(instance),
            })
        return rows
    if response.ok and response.text and not _blocked(response.text):
        return _parse_html(response.text, instance, limit)
    return []


def search_all(http: Http, query: str, limit: int = 15, max_instances: int = 4) -> List[dict]:
    """Saglikli orneklerde paralel arama yapar, tekrarlari ayiklar."""
    healthy = default_health.healthy(INSTANCES)
    if not healthy:
        default_health.reset()
        healthy = list(INSTANCES)
    chosen = healthy[:max_instances]
    client = Http(timeout=10, proxy=http.proxy or None, workers=len(chosen),
                  retries=0, user_agent=http.user_agent)

    def work(instance: str) -> List[dict]:
        started = __import__("time").time()
        try:
            rows = _one(client, instance, query, limit)
        except Exception:
            rows = []
        elapsed = __import__("time").time() - started
        default_health.report(instance, bool(rows), elapsed)
        return rows

    try:
        batches = client.map(chosen, work)
    finally:
        client.close()

    rows: List[dict] = []
    seen = set()
    for batch in batches:
        if isinstance(batch, Exception):
            continue
        for row in batch:
            key = row.get("url")
            if not key or key in seen:
                continue
            seen.add(key)
            rows.append(row)
    return rows


def run(http: Http, query: str, limit: int = 20, progress=None) -> Result:
    result = Result(module="searx", target=query)
    query = (query or "").strip()
    if not query:
        result.error("arama sorgusu bos")
        return result.finish()

    rows = search_all(http, query, limit)
    for row in rows:
        result.add(
            Finding(
                module="searx",
                title=row["title"] or row["url"][:200],
                value=row["snippet"][:200],
                url=row["url"],
                severity="info",
                confidence="medium",
                detail="Motor: {}".format(row["engine"]),
            )
        )
    if not rows:
        result.error("Hicbir SearXNG ornegi sonuc dondurmedi (ornekler engellenmis olabilir)")

    result.meta = {
        "sorgu": query,
        "sonuc": len(rows),
        "ornekler": INSTANCES,
        "saglik": default_health.snapshot(),
    }
    result.finish()
    return result
