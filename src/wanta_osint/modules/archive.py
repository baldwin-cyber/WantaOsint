"""Web arsivi modulu: Wayback Machine CDX ile alan adi gecmisi."""

from __future__ import annotations

from typing import Dict, List
from urllib.parse import quote

from ..core.findings import Finding, Result
from ..core.net import Http

CDX = (
    "http://web.archive.org/cdx/search/cdx?url={pattern}&output=json"
    "&fl=timestamp,original,statuscode,mimetype,digest&collapse=timestamp:6&limit={limit}"
)

CATEGORY_HINTS = {
    "giris / yonetim": ["login", "admin", "signin", "wp-admin", "panel", "administrator", "phpmyadmin"],
    "belge / indirme": ["pdf", "doc", "docx", "xls", "zip", "rar", "download"],
    "api / xml": ["api", "xml", "json", "sitemap", "rss", "feed", "wp-json"],
    "iletisim / kisisel": ["contact", "iletisim", "about", "hakkimizda", "ekip", "team", "career"],
    "sifre / hesap": ["password", "sifre", "hesap", "account", "user", "register", "signup"],
    "test / gelistirme": ["test", "dev", "staging", "beta", "demo", "old", "backup", "bak"],
}


def _classify(url: str) -> str:
    lowered = url.lower()
    for label, hints in CATEGORY_HINTS.items():
        if any(hint in lowered for hint in hints):
            return label
    return "diger"


def run(http: Http, domain: str, limit: int = 300) -> Result:
    result = Result(module="archive", target=domain)
    domain = (domain or "").strip().lower()
    domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    if not domain:
        result.error("alan adi bos")
        return result.finish()

    response = http.get(CDX.format(pattern=quote(domain + "*"), limit=limit))
    rows: List[List[str]] = []
    if response.ok and response.text.strip():
        try:
            import json

            data = json.loads(response.text)
            if isinstance(data, list) and data and isinstance(data[0], list):
                rows = data[1:]
        except Exception as exc:
            result.error("CDX ayristirilamadi: {}".format(exc))

    if not rows:
        result.add(
            Finding(
                module="archive",
                title="Arsiv kaydi bulunamadi",
                value=domain,
                severity="info",
                confidence="medium",
                detail="Wayback Machine bu alan adi icin kayit bulamadi (ya da arsiv disi)",
            )
        )
        result.finish()
        return result

    timestamps = [row[0] for row in rows if row]
    uniques = {}
    for row in rows:
        if len(row) > 1:
            uniques[row[1]] = row
    categories: Dict[str, List[str]] = {}
    for url in uniques:
        categories.setdefault(_classify(url), []).append(url)

    result.add(
        Finding(
            module="archive",
            title="Arsiv ozeti",
            value="{} yakalama | {} benzersiz URL".format(len(rows), len(uniques)),
            severity="info",
            confidence="high",
            detail="Ilk: {} | Son: {}".format(min(timestamps) if timestamps else "-", max(timestamps) if timestamps else "-"),
            extra={"ilk": min(timestamps) if timestamps else "", "son": max(timestamps) if timestamps else ""},
        )
    )
    for label, urls in categories.items():
        if label == "diger" or not urls:
            continue
        result.add(
            Finding(
                module="archive",
                title="Arsiv kategorisi: {}".format(label),
                value=", ".join(urls[:8]),
                severity="medium" if label in ("giris / yonetim", "sifre / hesap") else "info",
                confidence="medium",
                detail="{} arsivlenmis URL".format(len(urls)),
            )
        )
    result.add(
        Finding(
            module="archive",
            title="Wayback arama baglantisi",
            value="https://web.archive.org/web/*/{}".format(domain),
            url="https://web.archive.org/web/*/{}".format(domain),
            severity="info",
            confidence="high",
            detail="Tum arsiv anlarini tarayicida gorun",
        )
    )
    for row in rows[:12]:
        if len(row) < 2:
            continue
        stamp, url = row[0], row[1]
        result.add(
            Finding(
                module="archive",
                title="Arsiv kaydi {}".format(stamp),
                value=url,
                url="https://web.archive.org/web/{}/{}".format(stamp, url),
                severity="info",
                confidence="high",
                detail="HTTP {} | {}".format(row[2] if len(row) > 2 else "-", row[3] if len(row) > 3 else "-"),
            )
        )

    result.meta = {"alan_adi": domain, "yakalama": len(rows), "benzersiz_url": len(uniques)}
    result.finish()
    return result


# ---------------------------------------------------------------- archive.ph
ARCHIVE_TODAY_NEWEST = "https://archive.ph/newest/{}"
ARCHIVE_TODAY_HOME = "https://archive.ph/{}"


def _strip_scheme(value: str) -> str:
    return (value or "").replace("https://", "").replace("http://", "").strip("/")


def archive_today(http: Http, target: str) -> str:
    """archive.ph / archive.today anlik kopyasi varsa URL'sini dondurur."""
    target = (target or "").strip()
    if not target:
        return ""
    candidates = [target]
    if "://" not in target:
        candidates = ["https://{}/".format(target), "http://{}/".format(target)]
    for candidate in candidates:
        try:
            response = http.get(ARCHIVE_TODAY_NEWEST.format(candidate), timeout=25,
                                allow_redirects=True)
        except Exception:
            continue
        final = response.final_url or ""
        if response.ok and "archive.ph" in final and "/newest/" not in final:
            return final
        if response.ok and response.text and "no results" in response.text.lower():
            return ""
    return ""


def run_archive_today(http: Http, target: str) -> Result:
    """archive.ph kaydi arar (Wayback'ten bagimsiz ikinci arsiv kaynagi)."""
    result = Result(module="archive", target=target)
    target = (target or "").strip()
    if not target:
        result.error("hedef bos")
        return result.finish()
    snapshot = archive_today(http, target)
    home = ARCHIVE_TODAY_HOME.format(_strip_scheme(target))
    if snapshot:
        result.add(
            Finding(
                module="archive",
                title="archive.ph anlik kopyasi bulundu",
                value=snapshot,
                url=snapshot,
                severity="low",
                confidence="high",
                detail="archive.today / archive.ph uzerinde bu adresin kayitli bir kopyasi var",
            )
        )
    else:
        result.add(
            Finding(
                module="archive",
                title="archive.ph kopyasi bulunamadi",
                value=target,
                url=home,
                severity="info",
                confidence="medium",
                detail="archive.ph bu adres icin kayitli bir anlik kopya dondurmedi",
                kind="info",
            )
        )
    result.add_query("archive.ph arama sayfasi", target, url=home,
                     detail="Tum kopyalari tarayicida gorun")
    result.meta = {"hedef": target, "kopya": snapshot}
    result.finish()
    return result

