"""Kullanici adi arama modulu: 60+ platformda es zamanli kontrol."""

from __future__ import annotations

from typing import List, Optional
from urllib.parse import quote

from ..core.findings import Finding, Result
from ..core.net import Http
from ..platforms import PLATFORMS, Platform, get_platforms

STATE_LABELS = {
    "found": "BULUNDU",
    "not_found": "bulunamadi",
    "blocked": "erisim engellendi",
    "error": "hata",
}


def _json_value(data, path: str):
    if not path:
        return data
    current = data
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit():
            try:
                current = current[int(part)]
            except Exception:
                return None
        else:
            return None
    return current


def _json_matches(data, path: str, mode: str) -> bool:
    value = _json_value(data, path)
    if mode == "nonempty_list":
        return isinstance(value, list) and len(value) > 0
    if isinstance(value, list):
        return len(value) > 0
    if isinstance(value, dict):
        return len(value) > 0
    return bool(value)


def _github_detail(data) -> str:
    if not isinstance(data, dict):
        return ""
    bits = []
    if data.get("name"):
        bits.append("ad: {}".format(data.get("name")))
    if data.get("bio"):
        bits.append("bio: {}".format(str(data.get("bio"))[:120]))
    if data.get("location"):
        bits.append("konum: {}".format(data.get("location")))
    if data.get("company"):
        bits.append("sirket: {}".format(data.get("company")))
    if data.get("blog"):
        bits.append("web: {}".format(data.get("blog")))
    if data.get("email"):
        bits.append("eposta: {}".format(data.get("email")))
    bits.append("repo: {}".format(data.get("public_repos", "?")))
    bits.append("takipci: {}".format(data.get("followers", "?")))
    bits.append("takip: {}".format(data.get("following", "?")))
    bits.append("olusturma: {}".format(data.get("created_at", "?")))
    return " | ".join(bits)


def check_platform(http: Http, platform: Platform, username: str) -> dict:
    """Tek bir platformu kontrol eder ve durum sozlugu dondurur."""
    url = platform.url.format(u=quote(username))
    response = http.request(platform.method, url)
    state = "error"
    evidence = ""
    extra = {}

    if response.status == 0:
        state = "error"
        evidence = response.error or "baglanti hatasi"
    elif response.blocked:
        state = "blocked"
        evidence = "HTTP {}".format(response.status)
    elif response.missing:
        state = "not_found"
        evidence = "HTTP 404"
    elif response.ok:
        state = "found"
        evidence = "HTTP {}".format(response.status)
        if platform.check == "json":
            data = response.json_data
            if data is None:
                state = "blocked"
                evidence = "JSON okunamadi (HTTP {})".format(response.status)
            elif not _json_matches(data, platform.json_path, platform.json_mode):
                state = "not_found"
                evidence = "JSON alani bos: {}".format(platform.json_path or "(tum belge)")
            else:
                if platform.name == "GitHub":
                    evidence = _github_detail(data)
                    extra["github"] = {
                        "followers": data.get("followers"),
                        "following": data.get("following"),
                        "public_repos": data.get("public_repos"),
                        "created_at": data.get("created_at"),
                        "blog": data.get("blog"),
                        "email": data.get("email"),
                        "location": data.get("location"),
                    }
                elif platform.name == "Keybase":
                    user = data.get("user") or {}
                    evidence = "keybase: {}".format(user.get("keybase"))
                    extra["keybase"] = user
        elif platform.check == "deny":
            lowered = response.text.lower()
            hit = next((item for item in platform.deny if item.lower() in lowered), None)
            if hit:
                state = "not_found"
                evidence = "icerik: {}".format(hit)
        elif platform.check == "allow":
            lowered = response.text.lower()
            if not any(item.lower() in lowered for item in platform.allow):
                state = "not_found"
                evidence = "beklenen icerik bulunamadi"
    else:
        state = "error"
        evidence = "HTTP {}".format(response.status)

    return {
        "platform": platform.name,
        "url": url,
        "state": state,
        "http_status": response.status,
        "evidence": evidence,
        "tags": platform.tags,
        "note": platform.note,
        "extra": extra,
    }


def run(http: Http, username: str, tags: Optional[List[str]] = None, platforms=None) -> Result:
    """Verilen kullanici adini secilen platformlarda ara."""
    result = Result(module="usernames", target=username)
    username = (username or "").strip().lstrip("@")
    if not username:
        result.error("kullanici adi bos")
        return result.finish()

    targets = platforms if platforms is not None else get_platforms(tags)
    checks = http.map(targets, lambda item: check_platform(http, item, username))

    found = 0
    blocked = 0
    for check in checks:
        if isinstance(check, Exception):
            result.error(str(check))
            continue
        platform = next((p for p in targets if p.name == check["platform"]), None)
        tags_text = ", ".join(check.get("tags") or [])
        if check["state"] == "found":
            found += 1
            severity = "medium"
            confidence = "high"
            if platform and platform.name in ("Instagram", "X (Twitter)", "Facebook"):
                severity = "low"
                confidence = "medium"
            result.add(
                Finding(
                    module="usernames",
                    title="{} profili bulundu".format(check["platform"]),
                    value=check["url"],
                    url=check["url"],
                    severity=severity,
                    confidence=confidence,
                    detail="{} | etiketler: {}".format(check["evidence"], tags_text),
                    extra=check.get("extra") or {},
                )
            )
        elif check["state"] == "blocked":
            blocked += 1
            result.add(
                Finding(
                    module="usernames",
                    title="{} erisim engellendi".format(check["platform"]),
                    value=check["url"],
                    url=check["url"],
                    severity="info",
                    confidence="low",
                    detail="{} - {}".format(check["evidence"], check.get("note") or "manuel dogrulama onerilir"),
                )
            )
        else:
            result.add(
                Finding(
                    module="usernames",
                    title="{} bulunamadi".format(check["platform"]),
                    value=check["url"],
                    url=check["url"],
                    severity="info",
                    confidence="high" if check["state"] == "not_found" else "low",
                    detail=check["evidence"],
                )
            )

    result.meta = {
        "platform_sayisi": len(targets),
        "bulunan_profil": found,
        "engellenen_platform": blocked,
        "kontrol_baslangic": "https://www.google.com/search?q=" + quote('"{}"'.format(username)),
    }
    result.finish()
    return result
