"""Aktiflik saati ve saat dilimi tahmini.

Herkese acik olay kayitlarindaki zaman damgalari (GitHub olaylari, Reddit
gonderileri) toplanir ve hangi saatlerde etkinlik oldugu cikarilir. Bulunan
dagilim, kisinin uyanik oldugu saat dilimini tahmin etmek icin kullanilir.

Bu bir TAHMINDIR ve bulgular "bilgi" turundedir. Yalnizca gercekten alinan
zaman damgalari kullanilir; veri yoksa tahmin uretilmez.
"""

from __future__ import annotations

import datetime
from collections import Counter
from typing import Dict, List, Optional

from ..core.findings import Finding, Result
from ..core.net import Http

GITHUB_EVENTS = "https://api.github.com/users/{}/events/public"
REDDIT_POSTS = "https://www.reddit.com/user/{}/submitted.json"
REDDIT_COMMENTS = "https://www.reddit.com/user/{}/comments.json"

DAY_TR = ["Pazartesi", "Sali", "Carsamba", "Persembe", "Cuma", "Cumartesi", "Pazar"]
ACTIVE_START = 9
ACTIVE_END = 23
OFFSETS = list(range(-12, 15))


def _parse_iso(value: str) -> Optional[datetime.datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.datetime.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")
    except Exception:
        pass
    try:
        return datetime.datetime.strptime(text[:19], "%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def _github_events(http: Http, username: str, limit: int = 100) -> List[datetime.datetime]:
    response = http.cached_get(GITHUB_EVENTS.format(username), namespace="activity",
                               params={"per_page": min(limit, 100)}, timeout=20)
    stamps: List[datetime.datetime] = []
    if not response.ok or not isinstance(response.json_data, list):
        return stamps
    for item in response.json_data:
        if not isinstance(item, dict):
            continue
        moment = _parse_iso(str(item.get("created_at") or ""))
        if moment:
            stamps.append(moment)
    return stamps


def _reddit(http: Http, username: str, kind: str, limit: int = 100) -> List[datetime.datetime]:
    url = (REDDIT_POSTS if kind == "gonderi" else REDDIT_COMMENTS).format(username)
    response = http.cached_get(url, namespace="activity",
                               params={"limit": min(limit, 100), "raw_json": 1}, timeout=20)
    stamps: List[datetime.datetime] = []
    if not response.ok or not isinstance(response.json_data, dict):
        return stamps
    children = ((response.json_data.get("data") or {}).get("children") or [])
    for child in children:
        if not isinstance(child, dict):
            continue
        data = child.get("data") or {}
        try:
            moment = datetime.datetime.utcfromtimestamp(float(data.get("created_utc") or 0))
        except Exception:
            continue
        if moment.year > 2005:
            stamps.append(moment)
    return stamps


def _analyse(stamps: List[datetime.datetime]) -> Dict[str, object]:
    if not stamps:
        return {}
    hours = Counter(moment.hour for moment in stamps)
    days = Counter(moment.weekday() for moment in stamps)
    total = len(stamps)

    best_offset = 0
    best_ratio = -1.0
    for offset in OFFSETS:
        active = 0
        for moment in stamps:
            local_hour = (moment.hour + offset) % 24
            if ACTIVE_START <= local_hour < ACTIVE_END:
                active += 1
        ratio = active / float(total)
        if ratio > best_ratio:
            best_ratio = ratio
            best_offset = offset

    peak_hours = [hour for hour, _count in hours.most_common(3)]
    return {
        "toplam": total,
        "saatler": dict(sorted(hours.items())),
        "gunler": dict(sorted(days.items())),
        "en_aktif_saatler_utc": peak_hours,
        "en_aktif_gun": DAY_TR[days.most_common(1)[0][0]] if days else "",
        "tahmini_ofset": best_offset,
        "aktif_oran": round(best_ratio * 100, 1),
        "ilk": min(stamps).strftime("%Y-%m-%d"),
        "son": max(stamps).strftime("%Y-%m-%d"),
    }


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="activity", target=target)
    username = (target or "").strip().lstrip("@")
    if not username:
        result.error("kullanici adi bos")
        return result.finish()

    sources: Dict[str, int] = {}
    stamps: List[datetime.datetime] = []

    github = _github_events(http, username)
    if github:
        stamps.extend(github)
        sources["GitHub olaylari"] = len(github)

    for kind in ("gonderi", "yorum"):
        reddit = _reddit(http, username, kind)
        if reddit:
            stamps.extend(reddit)
            sources["Reddit {}".format(kind)] = len(reddit)

    if not stamps:
        result.add(
            Finding(
                module="activity",
                title="Aktiflik verisi bulunamadi",
                value=username,
                severity="info",
                confidence="medium",
                detail="GitHub olaylari ve Reddit gonderileri bu ad icin zaman damgasi dondurmedi; "
                       "saat dilimi tahmini yapilmadi",
                kind="info",
            )
        )
        result.meta = {"kullanici_adi": username, "kaynaklar": sources}
        result.finish()
        return result

    analysis = _analyse(stamps)
    result.add(
        Finding(
            module="activity",
            title="Aktiflik ozeti",
            value="{} zaman damgasi | {} - {}".format(
                analysis["toplam"], analysis["ilk"], analysis["son"]),
            severity="info",
            confidence="high",
            detail="Kaynaklar: {}".format(
                ", ".join("{} ({})".format(name, count) for name, count in sources.items())),
            kind="info",
        )
    )
    result.add(
        Finding(
            module="activity",
            title="En aktif saatler (UTC)",
            value=", ".join("{:02d}:00".format(hour) for hour in analysis["en_aktif_saatler_utc"]),
            severity="info",
            confidence="high",
            detail="En aktif gun: {}".format(analysis["en_aktif_gun"]),
            kind="info",
        )
    )
    result.add(
        Finding(
            module="activity",
            title="Tahmini saat dilimi",
            value="UTC{:+d}".format(analysis["tahmini_ofset"]),
            severity="low",
            confidence="low",
            detail="TAHMINDIR: etkinliklerin %{}'si UTC{:+d} diliminde {:02d}:00-{:02d}:00 "
                   "araligina denk geliyor. Bu yontem uyaniklik saatlerine dayanir ve "
                   "gece calisan ya da bot kullanan hesaplarda yanilir.".format(
                       analysis["aktif_oran"], analysis["tahmini_ofset"],
                       ACTIVE_START, ACTIVE_END),
            kind="info",
        )
    )

    result.meta = {"kullanici_adi": username, "kaynaklar": sources, "analiz": analysis}
    result.finish()
    return result
