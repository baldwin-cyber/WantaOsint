"""Fediverse: Mastodon ve Bluesky hesap aramasi.

Bluesky herkese acik API sunar (anahtarsiz). Mastodon'da ise arama API'si
genellikle kimlik dogrulamasi ister; bu durumda modul sahte sonuc uretmez,
"arama yapilamadi" der ve manuel dogrulama baglantilarini sorgu olarak ekler.
"""

from __future__ import annotations

import re
from typing import List, Optional
from urllib.parse import quote

from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import meta_value

BSKY_SEARCH = "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors"
BSKY_PROFILE = "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile"
MASTODON_INSTANCES = [
    "mastodon.social", "mastodon.online", "mastodon.world",
    "mstdn.social", "fosstodon.org",
]

HANDLE_RE = re.compile(r"^@?([A-Za-z0-9_.\-]{1,64})@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})$")
BSKY_HANDLE_RE = re.compile(r"^[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def _bluesky_search(http: Http, query: str, limit: int = 20) -> List[dict]:
    response = http.cached_get(BSKY_SEARCH, namespace="bluesky",
                               params={"q": query, "limit": min(limit, 50)}, timeout=20)
    if not response.ok or not isinstance(response.json_data, dict):
        return []
    return [item for item in (response.json_data.get("actors") or []) if isinstance(item, dict)]


def _bluesky_profile(http: Http, actor: str) -> Optional[dict]:
    response = http.cached_get(BSKY_PROFILE, namespace="bluesky",
                               params={"actor": actor}, timeout=20)
    if response.ok and isinstance(response.json_data, dict) and response.json_data.get("handle"):
        return response.json_data
    return None


def _mastodon_api_search(http: Http, query: str, limit: int = 20) -> List[dict]:
    for instance in MASTODON_INSTANCES:
        response = http.get(
            "https://{}/api/v2/search".format(instance),
            params={"q": query, "type": "accounts", "limit": limit, "resolve": "false"},
            timeout=12,
        )
        if response.ok and isinstance(response.json_data, dict):
            accounts = response.json_data.get("accounts") or []
            if accounts:
                return [item for item in accounts if isinstance(item, dict)]
    return []


def _mastodon_profile(http: Http, user: str, instance: str) -> Optional[dict]:
    url = "https://{}/@{}".format(instance, user)
    response = http.cached_get(url, namespace="mastodon", timeout=20)
    if not response.ok or not response.text:
        return None
    markup = response.text
    if user.lower() not in markup.lower():
        return None
    return {
        "url": url,
        "baslik": meta_value(markup, "og:title"),
        "aciklama": meta_value(markup, "og:description"),
        "gorsel": meta_value(markup, "og:image"),
    }


def _account_finding(result: Result, platform: str, item: dict, url: str) -> None:
    handle = str(item.get("handle") or item.get("acct") or item.get("username") or "")
    name = str(item.get("displayName") or item.get("display_name") or "")
    description = str(item.get("description") or item.get("note") or "")
    followers = item.get("followersCount")
    if followers is None:
        followers = item.get("followers_count")
    posts = item.get("postsCount")
    if posts is None:
        posts = item.get("statuses_count")

    result.add(
        Finding(
            module="fediverse",
            title="{} hesabi: {}".format(platform, name or handle),
            value=handle or name,
            url=url,
            severity="low",
            confidence="high",
            detail="Gorunen ad: {} | Takipci: {} | Gonderi: {}".format(
                name or "-", followers if followers is not None else "-",
                posts if posts is not None else "-"),
            extra={"platform": platform, "hesap": item},
        )
    )
    if description:
        clean = re.sub(r"<[^>]+>", " ", description)
        clean = re.sub(r"\s+", " ", clean).strip()
        if clean:
            result.add(
                Finding(
                    module="fediverse",
                    title="{} biyografi: {}".format(platform, handle or name),
                    value=clean[:350],
                    url=url,
                    severity="info",
                    confidence="high",
                    detail="Hesap aciklamasi",
                )
            )


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="fediverse", target=target)
    query = (target or "").strip().lstrip("@")
    if not query:
        result.error("hedef bos")
        return result.finish()

    match = HANDLE_RE.match(query)
    found_any = False

    if match:
        user, instance = match.group(1), match.group(2)
        profile = _mastodon_profile(http, user, instance)
        if profile:
            found_any = True
            _account_finding(result, "Mastodon",
                             {"handle": "{}@{}".format(user, instance),
                              "displayName": profile["baslik"],
                              "description": profile["aciklama"]},
                             profile["url"])
        else:
            result.add(
                Finding(
                    module="fediverse",
                    title="Mastodon profili alinamadi",
                    value="{}@{}".format(user, instance),
                    url="https://{}/@{}".format(instance, user),
                    severity="info",
                    confidence="medium",
                    detail="Sayfa yanit vermedi ya da kullanici adi sayfada gecmiyor",
                    kind="info",
                )
            )
    else:
        actors = _bluesky_search(http, query)
        for actor in actors[:15]:
            handle = str(actor.get("handle") or "")
            if not handle:
                continue
            found_any = True
            _account_finding(result, "Bluesky", actor, "https://bsky.app/profile/{}".format(handle))
        if not actors:
            result.error("Bluesky aramasi sonuc dondurmedi (HTTP hata ya da eslesme yok)")

        accounts = _mastodon_api_search(http, query)
        if accounts:
            for account in accounts[:15]:
                url = str(account.get("url") or "")
                if not url:
                    continue
                found_any = True
                _account_finding(result, "Mastodon", account, url)
        else:
            result.add(
                Finding(
                    module="fediverse",
                    title="Mastodon aramasi yapilamadi",
                    value=query,
                    severity="info",
                    confidence="high",
                    detail="Denenen {} orneginin arama API'si kimlik dogrulamasi istedi ya da "
                           "sonuc dondurmedi. Hesap varligi hakkinda sonuc cikarilmadi.".format(
                               len(MASTODON_INSTANCES)),
                    kind="info",
                )
            )
            for instance in MASTODON_INSTANCES[:3]:
                result.add_query(
                    "Mastodon manuel arama ({})".format(instance),
                    query,
                    url="https://{}/search?q={}&type=accounts".format(instance, quote(query)),
                    detail="Tarayicida dogrulayin",
                )

    if BSKY_HANDLE_RE.match(query) and not match:
        profile = _bluesky_profile(http, query)
        if profile:
            found_any = True
            _account_finding(result, "Bluesky", profile,
                             "https://bsky.app/profile/{}".format(profile.get("handle", query)))

    result.meta = {"sorgu": query, "bulundu": found_any}
    result.finish()
    return result
