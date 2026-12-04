"""GitHub: herkese acik gist ve depolarda gizli anahtar / e-posta izi taramasi.

Yalnizca herkese acik (public) icerik taranir. Bulunan gizli anahtarlar
RAPORLANIRKEN MASKELENIR; tam deger hicbir yere yazilmaz. Bu modul bir sizinti
bildirimi uretir; anahtarlari kullanmaz veya dogrulamaz.

GitHub kod aramasi kimlik dogrulamasi ister. Token verilirse kod aramasi da
kullanilir; verilmezse yalnizca herkese acik gist, depo ve olay (event)
verileri taranir.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import extract_emails, is_email

API = "https://api.github.com"

PATTERNS: List[tuple] = [
    ("AWS erisim anahtari", r"AKIA[0-9A-Z]{16}", "critical"),
    ("GitHub erisim jetonu", r"gh[pousr]_[A-Za-z0-9]{36,}", "critical"),
    ("Slack jetonu", r"xox[baprs]-[A-Za-z0-9\-]{10,}", "critical"),
    ("Google API anahtari", r"AIza[0-9A-Za-z\-_]{35}", "high"),
    ("Stripe canli anahtari", r"sk_live_[0-9A-Za-z]{24,}", "critical"),
    ("Telegram bot jetonu", r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b", "critical"),
    ("Discord bot jetonu", r"\b[MNO][A-Za-z\d_\-]{23}\.[\w\-]{6}\.[\w\-]{27}\b", "critical"),
    ("Ozel anahtar dosyasi", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", "critical"),
    ("JWT", r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b", "high"),
    ("Parola / gizli deger atamasi",
     r"(?i)\b(?:password|passwd|pwd|secret|api[_\-]?key|access[_\-]?token)\b\s*[:=]\s*"
     r"['\"][^'\"\s]{8,120}['\"]", "high"),
]

COMPILED = [(name, re.compile(pattern), severity) for name, pattern, severity in PATTERNS]
MAX_FILE_BYTES = 400_000


def _mask(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return value[:2] + "*" * max(2, len(value) - 2)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def scan_text(text: str) -> List[dict]:
    """Metindeki gizli anahtar izlerini (maskelenmis olarak) dondurur."""
    hits: List[dict] = []
    if not text:
        return hits
    for name, pattern, severity in COMPILED:
        for match in pattern.finditer(text):
            raw = match.group(0)
            hits.append({"tur": name, "onem": severity, "maskeli": _mask(raw)})
            if len(hits) > 40:
                return hits
    return hits


def _headers(token: Optional[str]) -> dict:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = "Bearer {}".format(token)
    return headers


def _resolve_username(http: Http, email: str, token: Optional[str]) -> List[str]:
    """E-postadan GitHub kullanici adlarini bulur (commit araması ile)."""
    response = http.get(API + "/search/commits",
                        params={"q": "author-email:{}".format(email), "per_page": 20},
                        headers=_headers(token), timeout=20)
    logins: List[str] = []
    if response.ok and isinstance(response.json_data, dict):
        for item in response.json_data.get("items") or []:
            if not isinstance(item, dict):
                continue
            author = item.get("author") or {}
            login = str(author.get("login") or "")
            if login and login not in logins:
                logins.append(login)
    return logins


def _scan_gists(http: Http, login: str, token: Optional[str], result: Result) -> int:
    response = http.get(API + "/users/{}/gists".format(login),
                        params={"per_page": 30}, headers=_headers(token), timeout=20)
    if not response.ok or not isinstance(response.json_data, list):
        return 0
    scanned = 0
    for gist in response.json_data[:20]:
        if not isinstance(gist, dict):
            continue
        gist_id = str(gist.get("id") or "")
        if not gist_id:
            continue
        detail = http.get(API + "/gists/{}".format(gist_id), headers=_headers(token), timeout=20)
        if not detail.ok or not isinstance(detail.json_data, dict):
            continue
        files = detail.json_data.get("files") or {}
        url = str(detail.json_data.get("html_url") or "https://gist.github.com/{}".format(gist_id))
        for name, meta in files.items():
            if not isinstance(meta, dict):
                continue
            content = str(meta.get("content") or "")
            if meta.get("truncated") and meta.get("raw_url"):
                raw = http.get(str(meta["raw_url"]), timeout=20)
                content = raw.text[:MAX_FILE_BYTES] if raw.ok else content
            if not content:
                continue
            scanned += 1
            for hit in scan_text(content):
                result.add(
                    Finding(
                        module="githubsecrets",
                        title="Gizli anahtar izi: {}".format(hit["tur"]),
                        value="{} ({} dosyasi)".format(hit["maskeli"], name),
                        url=url,
                        severity=hit["onem"],
                        confidence="high",
                        detail="Herkese acik gist icinde {} deseni eslesti. Deger maskelendi; "
                               "anahtarin gecerliligi dogrulanmadi.".format(hit["tur"]),
                    )
                )
            for address in extract_emails(content)[:10]:
                if address.lower() == "{}@users.noreply.github.com".format(login.lower()):
                    continue
                result.add(
                    Finding(
                        module="githubsecrets",
                        title="Gist icinde e-posta",
                        value=address,
                        url=url,
                        severity="medium",
                        confidence="high",
                        detail="Dosya: {}".format(name),
                    )
                )
    return scanned


def _scan_events(http: Http, login: str, token: Optional[str], result: Result) -> int:
    response = http.get(API + "/users/{}/events/public".format(login),
                        params={"per_page": 40}, headers=_headers(token), timeout=20)
    if not response.ok or not isinstance(response.json_data, list):
        return 0
    emails: Dict[str, str] = {}
    repos: List[str] = []
    for event in response.json_data:
        if not isinstance(event, dict):
            continue
        payload = event.get("payload") or {}
        for commit in payload.get("commits") or []:
            if not isinstance(commit, dict):
                continue
            author = commit.get("author") or {}
            address = str(author.get("email") or "").lower()
            if address and "noreply" not in address:
                emails.setdefault(address, str(event.get("repo", {}).get("name") or ""))
        repo = str((event.get("repo") or {}).get("name") or "")
        if repo and repo not in repos:
            repos.append(repo)

    for address, repo in emails.items():
        result.add(
            Finding(
                module="githubsecrets",
                title="Commit yazari e-posta adresi",
                value=address,
                url="https://github.com/{}".format(repo) if repo else "",
                severity="medium",
                confidence="high",
                detail="Herkese acik olay kaydindaki commit yazari",
            )
        )
    return len(emails)


def run(http: Http, target: str, token: Optional[str] = None, progress=None) -> Result:
    result = Result(module="githubsecrets", target=target)
    target = (target or "").strip()
    if not target:
        result.error("hedef bos")
        return result.finish()

    logins: List[str] = []
    if is_email(target):
        logins = _resolve_username(http, target, token)
        if not logins:
            result.add(
                Finding(
                    module="githubsecrets",
                    title="E-postaya bagli GitHub hesabi bulunamadi",
                    value=target,
                    severity="info",
                    confidence="medium",
                    detail="Herkese acik commit aramasinda bu adresle yazilmis commit bulunmadi",
                    kind="info",
                )
            )
            return result.finish()
        for login in logins[:5]:
            result.add(
                Finding(
                    module="githubsecrets",
                    title="E-postaya bagli GitHub hesabi",
                    value=login,
                    url="https://github.com/{}".format(login),
                    severity="medium",
                    confidence="high",
                    detail="Commit yazari olarak eslesti",
                )
            )
    else:
        logins = [target.lstrip("@")]

    gist_files = 0
    event_emails = 0
    for login in logins[:5]:
        gist_files += _scan_gists(http, login, token, result)
        event_emails += _scan_events(http, login, token, result)

    if token:
        for name, pattern, severity in PATTERNS[:6]:
            cleaned = pattern.replace("\\b", "").replace("(?i)", "")
            response = http.get(API + "/search/code",
                                params={"q": "{} user:{}".format(cleaned, logins[0]), "per_page": 10},
                                headers=_headers(token), timeout=25)
            if not response.ok or not isinstance(response.json_data, dict):
                continue
            for item in response.json_data.get("items") or []:
                if not isinstance(item, dict):
                    continue
                result.add(
                    Finding(
                        module="githubsecrets",
                        title="Kod aramasinda {} deseni".format(name),
                        value=str((item.get("repository") or {}).get("full_name") or ""),
                        url=str(item.get("html_url") or ""),
                        severity=severity,
                        confidence="medium",
                        detail="Dosya: {} | Deger maskelenmedi, dosyayi acarak dogrulayin".format(
                            str(item.get("path") or "")),
                    )
                )
    else:
        result.add(
            Finding(
                module="githubsecrets",
                title="GitHub kod aramasi atlandi",
                value="API jetonu girilmedi",
                severity="info",
                confidence="high",
                detail="Kod aramasi kimlik dogrulamasi ister; yalnizca herkese acik gist ve "
                       "olay kayitlari tarandi",
                kind="info",
            )
        )

    if not result.real_findings():
        result.add(
            Finding(
                module="githubsecrets",
                title="Gizli anahtar izi bulunamadi",
                value=", ".join(logins[:5]),
                severity="info",
                confidence="medium",
                detail="{} gist dosyasi ve {} commit e-posta kaydi tarandi".format(gist_files, event_emails),
                kind="info",
            )
        )

    result.meta = {"hesaplar": logins, "gist_dosyasi": gist_files, "eposta": event_emails}
    result.finish()
    return result
