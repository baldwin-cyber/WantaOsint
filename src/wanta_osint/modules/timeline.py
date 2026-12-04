"""Birlesik zaman cizelgesi.

Hedef hakkinda toplanan tarihli olaylari tek bir sirali listeye birlestirir:
alan adi kayit tarihi, sertifika baslangic/bitis tarihleri, arsiv kayitlari,
hesap olusturma tarihleri ve benzeri.

Kural: yalnizca kaynak modullerin gercekten dondurdugu tarihler kullanilir.
Metinden "tahmin" tarih cikarilmaz; tarih bulunamazsa zaman cizelgesi bos kalir.
"""

from __future__ import annotations

import datetime
import re
from typing import Dict, Iterable, List, Optional

from ..core.findings import Finding, Result
from ..core.net import Http

ISO_RE = re.compile(r"(?<!\d)((?:19|20)\d{2})-(\d{2})-(\d{2})(?!\d)")
TR_RE = re.compile(r"(?<!\d)(\d{2})\.(\d{2})\.((?:19|20)\d{2})(?!\d)")
WAYBACK_RE = re.compile(r"(?<!\d)((?:19|20)\d{2})(\d{2})(\d{2})\d{6}(?!\d)")


def _valid(year: int, month: int, day: int) -> bool:
    try:
        datetime.date(year, month, day)
        return True
    except Exception:
        return False


def dates(text: str) -> List[str]:
    """Metindeki tarihleri YYYY-AA-GG biciminde dondurur."""
    found = set()
    if not text:
        return []
    for match in ISO_RE.finditer(text):
        year, month, day = int(match.group(1)), int(match.group(2)), int(match.group(3))
        if _valid(year, month, day):
            found.add("{:04d}-{:02d}-{:02d}".format(year, month, day))
    for match in TR_RE.finditer(text):
        day, month, year = int(match.group(1)), int(match.group(2)), int(match.group(3))
        if _valid(year, month, day):
            found.add("{:04d}-{:02d}-{:02d}".format(year, month, day))
    for match in WAYBACK_RE.finditer(text):
        year, month, day = int(match.group(1)), int(match.group(2)), int(match.group(3))
        if _valid(year, month, day):
            found.add("{:04d}-{:02d}-{:02d}".format(year, month, day))
    return sorted(found)


def _strings(value) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            for text in _strings(item):
                yield text
    elif isinstance(value, (list, tuple)):
        for item in value:
            for text in _strings(item):
                yield text


def events_from_result(result: Result) -> List[dict]:
    """Bir modul sonucundaki tarihli olaylari cikarir."""
    events: List[dict] = []
    for item in result.real_findings():
        found = set()
        for text in _strings(str(item.value or "")):
            found.update(dates(text))
        for text in _strings(str(item.detail or "")):
            found.update(dates(text))
        if isinstance(item.extra, dict):
            for text in _strings(item.extra):
                found.update(dates(text))
        for date in sorted(found):
            events.append({
                "tarih": date,
                "olay": str(item.title)[:120],
                "deger": str(item.value)[:140],
                "kaynak": item.module or result.module,
                "url": item.url,
            })
    return events


def build_timeline(results: Iterable[Result]) -> List[dict]:
    """Tum sonuclardan olaylari toplar, tekrarlari ayiklar ve tarihe gore siralar."""
    events: List[dict] = []
    seen = set()
    for result in results or []:
        for event in events_from_result(result):
            key = (event["tarih"], event["olay"], event["deger"])
            if key in seen:
                continue
            seen.add(key)
            events.append(event)
    events.sort(key=lambda item: (item["tarih"], item["kaynak"], item["olay"]))
    return events


def format_text(events: List[dict], limit: int = 200) -> str:
    if not events:
        return "Tarihli olay bulunamadi."
    lines = []
    for event in events[:limit]:
        lines.append("{}  [{}]  {} -> {}".format(
            event["tarih"], event["kaynak"], event["olay"], event["deger"][:80]))
    if len(events) > limit:
        lines.append("... {} olay daha".format(len(events) - limit))
    return "\n".join(lines)


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="timeline", target=target)
    target = (target or "").strip()
    if not target:
        result.error("hedef bos")
        return result.finish()

    from . import archive, crtsh, whois
    from . import target as target_module

    kind = target_module.detect(target)
    plan: List[tuple] = []
    if kind == "domain":
        plan = [
            ("Wayback arsivi", lambda: archive.run(http, target)),
            ("archive.ph", lambda: archive.run_archive_today(http, target)),
            ("crt.sh sertifikalari", lambda: crtsh.run(http, target)),
            ("RDAP kayit defteri", lambda: whois.run(http, target)),
        ]
    elif kind == "ip":
        plan = [("RDAP kayit defteri", lambda: whois.run(http, target))]
    elif kind == "email":
        domain = target.split("@")[-1]
        plan = [
            ("RDAP kayit defteri", lambda: whois.run(http, domain)),
            ("crt.sh sertifikalari", lambda: crtsh.run(http, domain)),
            ("Wayback arsivi", lambda: archive.run(http, domain)),
        ]
    else:
        try:
            from . import github

            plan = [("GitHub profili", lambda: github.run(http, target, token=None, mode="profile"))]
        except Exception:
            plan = []

    collected: List[Result] = []
    for index, (label, function) in enumerate(plan, start=1):
        if progress:
            try:
                progress("{} ({}/{})".format(label, index, len(plan)))
            except Exception:
                pass
        try:
            sub = function()
        except Exception as exc:
            result.error("{} hatasi: {}".format(label, exc))
            continue
        collected.append(sub)
        result.merge(sub)

    events = build_timeline(collected)
    result.meta = {"hedef": target, "hedef_tipi": kind, "olay_sayisi": len(events),
                   "zaman_cizelgesi": events}

    if not events:
        result.add(
            Finding(
                module="timeline",
                title="Tarihli olay bulunamadi",
                value=target,
                severity="info",
                confidence="medium",
                detail="{} kaynak tarandi ancak tarihli kayit donmedi".format(len(plan)),
                kind="info",
            )
        )
        result.finish()
        return result

    result.add(
        Finding(
            module="timeline",
            title="Zaman cizelgesi ozeti",
            value="{} olay | {} - {}".format(len(events), events[0]["tarih"], events[-1]["tarih"]),
            severity="info",
            confidence="high",
            detail="Kaynaklar: {}".format(", ".join(sorted({item["kaynak"] for item in events}))),
            kind="info",
        )
    )
    years: Dict[str, int] = {}
    for event in events:
        years[event["tarih"][:4]] = years.get(event["tarih"][:4], 0) + 1
    result.add(
        Finding(
            module="timeline",
            title="Yillara gore olay dagilimi",
            value=", ".join("{}: {}".format(year, count) for year, count in sorted(years.items())),
            severity="info",
            confidence="high",
            detail="Zaman cizelgesindeki olaylarin yillara dagilimi",
            kind="info",
        )
    )
    for event in events[:25]:
        result.add(
            Finding(
                module="timeline",
                title="{} - {}".format(event["tarih"], event["olay"]),
                value=event["deger"],
                url=event["url"],
                severity="info",
                confidence="high",
                detail="Kaynak: {}".format(event["kaynak"]),
                kind="info",
            )
        )
    result.finish()
    return result
