"""GitHub istihbarati: profil, depolar, takipciler, gizli dosyalar, e-posta aramasi."""

from __future__ import annotations

import json
import os
from typing import List, Optional

from ..core.findings import Finding, Result
from ..core.net import Http

API = "https://api.github.com"


def find_token(explicit: Optional[str] = None) -> str:
    """Verilen anahtari, yoksa masaustundeki github_token.txt dosyasini arar."""
    if explicit:
        return explicit.strip()
    home = os.path.expanduser("~")
    candidates = [
        os.path.join(home, "Desktop", "github_token.txt"),
        os.path.join(home, "Masaustu", "github_token.txt"),
        os.path.join(home, "github_token.txt"),
    ]
    for path in candidates:
        try:
            if os.path.isfile(path):
                with open(path, "r", encoding="utf-8") as handle:
                    value = handle.read().strip()
                if value:
                    return value
        except Exception:
            continue
    return ""


def _headers(token: str) -> dict:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = "Bearer {}".format(token)
    return headers


def _get(http: Http, path: str, token: str, params: Optional[dict] = None):
    url = path if path.startswith("http") else API + path
    return http.get(url, params=params, headers=_headers(token))


def run(http: Http, target: str, token: Optional[str] = None, mode: str = "profile") -> Result:
    """mode: profile | email | search"""
    result = Result(module="github", target=target)
    target = (target or "").strip()
    if not target:
        result.error("hedef bos")
        return result.finish()

    token = find_token(token)
    if not token:
        result.add(
            Finding(
                module="github",
                title="GitHub token bulunamadi",
                value="github_token.txt",
                severity="info",
                confidence="high",
                detail="Masaustundeki github_token.txt dosyasi okunamadi, API cagriari anonim olarak yapildi",
            )
        )

    if mode == "email":
        query = "email:{}".format(target)
        response = _get(http, "/search/commits?q=" + query.replace(" ", "+"), token)
        total = 0
        if response.ok and isinstance(response.json_data, dict):
            total = response.json_data.get("total_count", 0)
            for item in (response.json_data.get("items") or [])[:15]:
                repo = item.get("repository") or {}
                commit = item.get("commit") or {}
                author = (commit.get("author") or {}).get("name", "")
                result.add(
                    Finding(
                        module="github",
                        title="Commit icinde e-posta: {}".format(target),
                        value="{} / {}".format(repo.get("full_name", "?"), item.get("sha", "")[:8]),
                        url=item.get("html_url", ""),
                        severity="high",
                        confidence="high",
                        detail="Yazan: {} | Mesaj: {}".format(author, (commit.get("message") or "")[:140]),
                    )
                )
        result.add(
            Finding(
                module="github",
                title="E-posta arama sonucu",
                value="{} sonuc".format(total),
                severity="high" if total else "info",
                confidence="high",
                detail="GitHub commit arama API'si ile {} icin {} kayit".format(target, total),
                extra={"total": total},
            )
        )
        result.meta = {"email": target, "toplam": total}
        result.finish()
        return result

    if mode == "search":
        query = target
        response = _get(http, "/search/repositories?q=" + query.replace(" ", "+"), token,
                        params={"per_page": 30})
        if response.ok and isinstance(response.json_data, dict):
            for item in (response.json_data.get("items") or [])[:30]:
                result.add(
                    Finding(
                        module="github",
                        title="Depo: {}".format(item.get("full_name", "")),
                        value="{} yildiz | {} izleyici | {}".format(
                            item.get("stargazers_count", 0), item.get("watchers_count", 0),
                            item.get("language", "-")),
                        url=item.get("html_url", ""),
                        severity="info",
                        confidence="high",
                        detail=(item.get("description") or "")[:200],
                    )
                )
            result.meta = {"sorgu": query, "toplam": response.json_data.get("total_count", 0)}
        else:
            result.error("Arama istegi basarisiz: HTTP {}".format(response.status))
        result.finish()
        return result

    # profil modu
    profile = _get(http, "/users/{}".format(target), token)
    if not profile.ok or not isinstance(profile.json_data, dict):
        result.error("Profil alinamadi: HTTP {}".format(profile.status))
        result.finish()
        return result
    data = profile.json_data
    details = " | ".join(
        [
            "ad: {}".format(data.get("name") or "-"),
            "konum: {}".format(data.get("location") or "-"),
            "sirket: {}".format(data.get("company") or "-"),
            "web: {}".format(data.get("blog") or "-"),
            "eposta: {}".format(data.get("email") or "-"),
            "bio: {}".format((data.get("bio") or "-")[:120]),
        ]
    )
    result.add(
        Finding(
            module="github",
            title="GitHub profili",
            value=data.get("login", target),
            url=data.get("html_url", ""),
            severity="medium",
            confidence="high",
            detail=details,
            extra=data,
        )
    )

    repos = _get(http, "/users/{}/repos".format(target), token, params={"per_page": 100, "sort": "updated"})
    if repos.ok and isinstance(repos.json_data, list):
        languages: dict = {}
        for repo in repos.json_data:
            language = repo.get("language") or "-"
            languages[language] = languages.get(language, 0) + 1
            result.add(
                Finding(
                    module="github",
                    title="Depo: {}".format(repo.get("full_name", "")),
                    value="{} yildiz | {} fork | {}".format(
                        repo.get("stargazers_count", 0), repo.get("forks_count", 0), language),
                    url=repo.get("html_url", ""),
                    severity="info",
                    confidence="high",
                    detail=(repo.get("description") or "")[:200],
                )
            )
        if languages:
            result.add(
                Finding(
                    module="github",
                    title="Kullanilan diller",
                    value=", ".join("{} ({})".format(key, value) for key, value in
                                    sorted(languages.items(), key=lambda item: -item[1])),
                    severity="info",
                    confidence="high",
                )
            )

    followers = _get(http, "/users/{}/followers".format(target), token, params={"per_page": 50})
    if followers.ok and isinstance(followers.json_data, list):
        result.add(
            Finding(
                module="github",
                title="Takipciler ({})".format(len(followers.json_data)),
                value=", ".join(item.get("login", "") for item in followers.json_data[:20]),
                severity="info",
                confidence="high",
                detail="Listede gosterilen ilk 20 kullanici",
            )
        )

    gists = _get(http, "/users/{}/gists".format(target), token, params={"per_page": 30})
    if gists.ok and isinstance(gists.json_data, list) and gists.json_data:
        for gist in gists.json_data[:15]:
            result.add(
                Finding(
                    module="github",
                    title="Gizli dosya (gist): {}".format(gist.get("id", "")),
                    value=", ".join((gist.get("description") or "aciklama yok").split()[:12]),
                    url=gist.get("html_url", ""),
                    severity="medium",
                    confidence="high",
                    detail="Dosyalar: {}".format(", ".join((gist.get("files") or {}).keys())),
                )
            )

    events = _get(http, "/users/{}/events/public".format(target), token, params={"per_page": 30})
    if events.ok and isinstance(events.json_data, list) and events.json_data:
        for event in events.json_data[:12]:
            repo = (event.get("repo") or {}).get("name", "?")
            payload = event.get("payload") or {}
            commits = payload.get("commits") or []
            message = ""
            if commits:
                message = (commits[0].get("message") or "")[:120]
            result.add(
                Finding(
                    module="github",
                    title="Hareket: {}".format(event.get("type", "?")),
                    value=repo,
                    url="https://github.com/{}".format(repo),
                    severity="info",
                    confidence="high",
                    detail="{} | {}".format(event.get("created_at", ""), message),
                )
            )

    rate = _get(http, "/rate_limit", token)
    if rate.ok and isinstance(rate.json_data, dict):
        core = ((rate.json_data.get("resources") or {}).get("core") or {})
        result.meta = {
            "kullanici": data.get("login"),
            "api_limiti": "{} / {}".format(core.get("remaining"), core.get("limit")),
            "token_kullanildi": bool(token),
        }

    result.finish()
    return result
