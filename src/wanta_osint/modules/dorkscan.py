"""Dork tarayici: uretilen Google/Bing dork sorgularini GERCEKTEN calistirir.

dorks modulu yalnizca sorgu metni uretir. Bu modul ayni sorgulari arama
motorlarinda calistirir ve yalnizca sonuc adresinde ya da basliginda hedefin
gercekten gectigi sayfalari bulgu olarak yazar. Diger sonuclar tabloya girmez.
"""

from __future__ import annotations

from typing import List, Optional

from ..core.findings import Finding, Result
from ..core.health import default_health
from ..core.net import Http
from . import dorks as dorks_module
from .search import search_all

SEVERITY_MAP = {"yuksek": "high", "dusuk": "low", "bilgi": "info"}


def _mentions(row: dict, needle: str) -> bool:
    blob = "{} {} {}".format(row.get("url", ""), row.get("title", ""), row.get("snippet", ""))
    return needle.lower() in blob.lower()


def run(http: Http, target: str, engines: Optional[List[str]] = None,
        max_dorks: int = 8, limit: int = 8, progress=None) -> Result:
    result = Result(module="dorkscan", target=target)
    target = (target or "").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    if not target:
        result.error("hedef bos")
        return result.finish()

    engines = engines or ["DuckDuckGo", "Bing"]
    healthy = default_health.healthy(engines) or list(engines)

    rows = dorks_module.build_dorks(target, engines=engines)
    chosen = []
    seen_labels = set()
    for row in rows:
        if row["label"] in seen_labels:
            continue
        seen_labels.add(row["label"])
        chosen.append(row)
        if len(chosen) >= max_dorks:
            break

    def report(message: str) -> None:
        if progress:
            try:
                progress(message)
            except Exception:
                pass

    report("{} dork sorgusu calistiriliyor".format(len(chosen)))

    def work(row: dict) -> List[dict]:
        return search_all(http, row["query"], healthy, limit)

    batches = http.map(chosen, work)

    hits = 0
    for row, batch in zip(chosen, batches):
        result.add_query(
            "Dork: {}".format(row["label"]),
            row["query"],
            url=row["url"],
            detail="Motor: {} | Bu bir sorgudur, sonuc degildir".format(row["engine"]),
        )
        if isinstance(batch, Exception):
            result.error("{} sorgusu hata verdi: {}".format(row["label"], batch))
            continue
        severity = SEVERITY_MAP.get(row["severity"].lower(), "info")
        for hit in batch:
            if not _mentions(hit, target):
                continue
            hits += 1
            result.add(
                Finding(
                    module="dorkscan",
                    title="Dork sonucu: {}".format(row["label"]),
                    value=(hit.get("title") or hit.get("url") or "")[:200],
                    url=hit.get("url") or "",
                    severity=severity,
                    confidence="medium",
                    detail="Sorgu: {} | Motor: {} | Hedef adres sonucta dogrulandi".format(
                        row["query"][:160], hit.get("engine", "?")),
                )
            )

    if hits == 0:
        result.add(
            Finding(
                module="dorkscan",
                title="Dork taramasinda dogrulanmis sonuc bulunamadi",
                value=target,
                severity="info",
                confidence="medium",
                detail="{} dork sorgusu calistirildi; hicbir sonucta hedef adres dogrulanmadi "
                       "(motorlar engellenmis olabilir)".format(len(chosen)),
                kind="info",
            )
        )

    result.meta = {
        "hedef": target,
        "dork_sayisi": len(chosen),
        "dogrulanmis_sonuc": hits,
        "motorlar": healthy,
        "saglik": default_health.snapshot(),
    }
    result.finish()
    return result
