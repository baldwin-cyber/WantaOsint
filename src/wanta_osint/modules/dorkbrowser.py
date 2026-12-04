"""Dork tarayici (gercek tarayici ile): Bing'i gizli Chrome'da acar.

Neden tarayici: duz HTTP istekleri bazi aglarda engellenir; tarayici sayfayi
gercekten yukler. Bing 'site:' islemini gizli modda yok sayabildigi icin
sorgular tirnakli hedefle kurulur ve yalnizca adresinde, basliginda veya
ozetinde hedefin GERCEKTEN gectigi sonuclar bulgu olarak yazilir.
"""

from __future__ import annotations

import base64
import html as html_mod
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from ..core import browser
from ..core.findings import Finding, Result
from ..core.net import Http

SEARCH = "https://www.bing.com/search?q={query}&count=20"
BLOCK_RE = re.compile(r'<li class="b_algo".{0,8000}?</li>', re.DOTALL)
LINK_RE = re.compile(r'<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.DOTALL)
CITE_RE = re.compile(r"<cite[^>]*>(.*?)</cite>", re.DOTALL)
SNIPPET_RE = re.compile(r"<p[^>]*>(.*?)</p>", re.DOTALL)
TAGS_RE = re.compile(r"<[^>]+>")
REDIRECT_RE = re.compile(r"[?&]u=a1([A-Za-z0-9_\-]+)")


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", TAGS_RE.sub(" ", html_mod.unescape(text or ""))).strip()


def _decode_redirect(href: str) -> str:
    match = REDIRECT_RE.search(href or "")
    if not match:
        return ""
    token = match.group(1)
    token += "=" * (-len(token) % 4)
    try:
        return base64.urlsafe_b64decode(token).decode("utf-8", errors="replace")
    except Exception:
        return ""


def parse_results(html: str) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    for block in BLOCK_RE.findall(html or ""):
        link = LINK_RE.search(block)
        if not link:
            continue
        href = html_mod.unescape(link.group(1))
        url = _decode_redirect(href)
        cite = CITE_RE.search(block)
        if not url and cite:
            url = _clean(cite.group(1)).replace(" › ", "/")
        snippet = SNIPPET_RE.search(block)
        rows.append({
            "url": url,
            "baslik": _clean(link.group(2)),
            "ozet": _clean(snippet.group(1)) if snippet else "",
        })
    return rows


def build_queries(target: str) -> List[Dict[str, str]]:
    value = target.strip()
    queries = [
        {"etiket": "Genel", "sorgu": '"{}"'.format(value)},
        {"etiket": "PDF belgeler", "sorgu": '"{}" filetype:pdf'.format(value)},
        {"etiket": "Dizin listesi", "sorgu": '"{}" "index of"'.format(value)},
        {"etiket": "E-posta adresleri", "sorgu": '"@{}"'.format(value)},
    ]
    return queries


def _mentions(row: Dict[str, str], needle: str) -> bool:
    blob = "{} {} {}".format(row.get("url", ""), row.get("baslik", ""), row.get("ozet", ""))
    return needle.lower() in blob.lower()


def run(http: Http, target: str, max_dorks: int = 3, progress=None) -> Result:
    result = Result(module="dorkbrowser", target=target)
    target = (target or "").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    if not browser.find_chrome():
        result.add(Finding(
            module="dorkbrowser",
            title="Tarayici bulunamadi",
            value="Google Chrome",
            severity="info",
            confidence="high",
            detail="Tarayici tabanli dork taramasi icin Google Chrome (veya Edge) gerekli",
            kind="info",
        ))
        return result.finish()

    try:
        limit = max(1, int(max_dorks))
    except Exception:
        limit = 3
    queries = build_queries(target)[:limit]

    hits = 0
    failed = 0
    for item in queries:
        query = item["sorgu"]
        url = SEARCH.format(query=quote(query))
        if progress:
            try:
                progress("Bing (tarayici): {}".format(query[:60]))
            except Exception:
                pass
        result.add_query(
            "Dork: {}".format(item["etiket"]),
            query,
            url=url,
            detail="Motor: Bing (gercek tarayici) | Bu bir sorgudur, sonuc degildir",
        )
        try:
            html = browser.dump_dom(url, timeout=120, budget_ms=15000)
        except Exception as exc:
            result.error("{} sorgusu okunamadi: {}".format(item["etiket"], exc))
            failed += 1
            continue
        rows = parse_results(html)
        if not rows:
            result.error("{}: sonuc blogu bulunamadi (sayfa yapisi degismis olabilir)".format(
                item["etiket"]))
            failed += 1
            continue
        for row in rows:
            if not row.get("url") or not _mentions(row, target):
                continue
            hits += 1
            result.add(Finding(
                module="dorkbrowser",
                title="Dork sonucu: {}".format(item["etiket"]),
                value=(row.get("baslik") or row.get("url"))[:200],
                url=row.get("url", ""),
                severity="info",
                confidence="medium",
                detail="Sorgu: {} | Hedef adres sonucta dogrulandi | Ozet: {}".format(
                    query[:120], (row.get("ozet") or "")[:160]),
            ))

    # Basarisiz sorgular ozette acikca belirtilir; "sonuc yok" ile "sorgulanamadi" ayrilir.
    detail = "Yalnizca adresinde, basliginda veya ozetinde hedefin gectigi sonuclar sayildi"
    if failed:
        detail += " | {} sorgu yanit vermedi veya okunamadi (sonuc YOK sayilmadi)".format(failed)
    result.add(Finding(
        module="dorkbrowser",
        title="Dork taramasi ozeti",
        value="{} sorgu, {} dogrulanmis sonuc".format(len(queries), hits),
        severity="info",
        confidence="high",
        detail=detail,
        kind="info",
    ))
    result.meta = {"hedef": target, "sorgu_sayisi": len(queries), "dogrulanmis_sonuc": hits,
                   "basarisiz_sorgu": failed, "motor": "Bing (tarayici)"}
    return result.finish()
