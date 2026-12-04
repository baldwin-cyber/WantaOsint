"""Arama motoru modulu: DuckDuckGo, Bing ve Google News (anahtarsiz).

Arama motorlari sik sik rate limit uygular. Bu yuzden:
  - yeniden deneme (retry) kapatilir; beklemek yerine hemen diger motora gecilir,
  - motorlar ve sorgular paralel calistirilir,
  - sonuc metninde hedefin gectigi sayfalar disaridaki moduller tarafindan
    dogrulanir (bkz. core.utils.mentions_text / mentions_number).
"""

from __future__ import annotations

import re
import urllib.parse
import xml.etree.ElementTree as ET
from typing import List

from ..core.findings import Finding, Result
from ..core.net import Http

try:
    from bs4 import BeautifulSoup  # type: ignore

    HAVE_BS4 = True
except Exception:  # pragma: no cover
    HAVE_BS4 = False

DDG_HTML = "https://html.duckduckgo.com/html/"
DDG_LITE = "https://lite.duckduckgo.com/lite/"
BING = "https://www.bing.com/search?q={query}"
GOOGLE_NEWS = "https://news.google.com/rss/search?q={query}&hl=tr&gl=TR&ceid=TR:tr"

ENGINES = ("DuckDuckGo", "Bing", "Google News")


def _encode(query: str) -> str:
    return urllib.parse.quote_plus(query)


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "")).strip()


def fast_client(http: Http) -> Http:
    """Arama motorlari icin yeniden denemesiz istemci (rate limit beklemeyi onler)."""
    return Http(
        timeout=min(int(http.timeout or 15), 10),
        proxy=http.proxy or None,
        verify=http.verify,
        workers=max(1, http.workers),
        retries=0,
        user_agent=http.user_agent,
    )


def search_duckduckgo(http: Http, query: str, limit: int = 25) -> List[dict]:
    response = http.post(DDG_HTML, data={"q": query},
                         headers={"Content-Type": "application/x-www-form-urlencoded"})
    if not response.ok:
        response = http.get(DDG_LITE + "?q=" + _encode(query))
    results: List[dict] = []
    if not response.ok:
        return results
    if HAVE_BS4:
        soup = BeautifulSoup(response.text, "html.parser")
        for block in soup.select("div.result, div.web-result")[: limit * 2]:
            link = block.find("a", class_="result__a") or block.find("a", href=True)
            if not link:
                continue
            snippet = block.find("a", class_="result__snippet") or block.find("td", class_="result__snippet")
            results.append({
                "title": _clean(link.get_text()),
                "url": link.get("href", ""),
                "snippet": _clean(snippet.get_text()) if snippet else "",
                "engine": "DuckDuckGo",
            })
            if len(results) >= limit:
                break
    else:
        for match in re.finditer(
            r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', response.text, re.S
        ):
            results.append({
                "title": _clean(re.sub(r"<[^>]+>", "", match.group(2))),
                "url": match.group(1),
                "snippet": "",
                "engine": "DuckDuckGo",
            })
            if len(results) >= limit:
                break
    return results


def search_bing(http: Http, query: str, limit: int = 25) -> List[dict]:
    response = http.get(BING.format(query=_encode(query)))
    results: List[dict] = []
    if not response.ok:
        return results
    if HAVE_BS4:
        soup = BeautifulSoup(response.text, "html.parser")
        for block in soup.select("li.b_algo")[:limit]:
            link = block.find("a", href=True)
            if not link:
                continue
            snippet = block.find("p")
            results.append({
                "title": _clean(link.get_text()),
                "url": link.get("href", ""),
                "snippet": _clean(snippet.get_text()) if snippet else "",
                "engine": "Bing",
            })
    else:
        for match in re.finditer(r'<h2><a href="([^"]+)"[^>]*>(.*?)</a></h2>', response.text, re.S):
            results.append({
                "title": _clean(re.sub(r"<[^>]+>", "", match.group(2))),
                "url": match.group(1),
                "snippet": "",
                "engine": "Bing",
            })
            if len(results) >= limit:
                break
    return results


def search_news(http: Http, query: str, limit: int = 20) -> List[dict]:
    response = http.get(GOOGLE_NEWS.format(query=_encode(query)))
    results: List[dict] = []
    if not response.ok:
        return results
    try:
        root = ET.fromstring(response.text)
    except Exception:
        return results
    for item in root.iter("item"):
        results.append({
            "title": _clean(item.findtext("title") or ""),
            "url": item.findtext("link") or "",
            "snippet": "{} | {}".format(item.findtext("source") or "", item.findtext("pubDate") or ""),
            "engine": "Google News",
        })
        if len(results) >= limit:
            break
    return results


def _one_engine(client: Http, engine: str, query: str, limit: int) -> List[dict]:
    try:
        if engine == "DuckDuckGo":
            return search_duckduckgo(client, query, limit)
        if engine == "Bing":
            return search_bing(client, query, limit)
        if engine == "Google News":
            return search_news(client, query, limit)
    except Exception:
        return []
    return []


def search_all(http: Http, query: str, engines=None, limit: int = 12) -> List[dict]:
    """Secilen motorlarda paralel arama yapar, tekrarlanan URL'leri ayiklar."""
    engines = list(engines or ENGINES)
    client = fast_client(http)
    try:
        batches = client.map(engines, lambda engine: _one_engine(client, engine, query, limit))
    finally:
        client.close()
    rows: List[dict] = []
    seen = set()
    for batch in batches:
        if isinstance(batch, Exception):
            continue
        for row in batch:
            key = row.get("url") or row.get("title")
            if not key or key in seen:
                continue
            seen.add(key)
            rows.append(row)
    return rows


def run(http: Http, query: str, engines: List[str] = None, limit: int = 25) -> Result:
    result = Result(module="search", target=query)
    query = (query or "").strip()
    if not query:
        result.error("arama sorgusu bos")
        return result.finish()

    engines = engines or list(ENGINES)
    for row in search_all(http, query, engines, limit):
        result.add(
            Finding(
                module="search",
                title=row["title"][:200] or row["url"][:200],
                value=row["snippet"][:200],
                url=row["url"],
                severity="info",
                confidence="medium",
                detail="Motor: {}".format(row["engine"]),
            )
        )

    result.meta = {
        "sorgu": query,
        "sonuc_sayisi": len(result.findings),
        "motorlar": engines,
    }
    result.finish()
    return result
