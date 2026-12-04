"""Kullanici adi arama modulu: 60+ platformda es zamanli kontrol + derin profil.

Kurallar:
  - Tabloya yalnizca GERCEKTEN dogrulanmis hesaplar ve erisim engelleri yazilir.
  - "Bulunamadi" sonuclari tabloya yazilmaz; yalnizca meta ozetinde sayilir.
  - Bir hesabin "bulundu" sayilmasi icin sayfa iceriginde veya son URL'de
    kullanici adi gecmelidir (yanlis pozitifleri onler).
  - deep=True ise bulunan hesaplarin profil detaylari da toplanir.
"""

from __future__ import annotations

import re
from typing import List, Optional
from urllib.parse import quote

from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import meta_value, normalize_username
from ..platforms import Platform, get_platforms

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
    if isinstance(value, (list, dict)):
        return len(value) > 0
    return bool(value)


# Sayfa govdesinde gecen bu ifadeler hesabin VAR OLMADIGINI gosterir.
NOT_FOUND_MARKERS = (
    "page not found", "this page isn't available", "this page is not available",
    "sorry, this page", "user not found", "account not found", "profile not found",
    "no such user", "doesn't exist", "does not exist", "couldn't find this account",
    "we couldn't find", "no results found", "site doesn't exist", "blog doesn't exist",
    "this account doesn't exist", "nothing here", "user does not exist",
    "the page you are looking for", "hmm, this page", "content is not available",
)


WAF_MARKERS = (
    "slardar", "cf-chl-bypass", "challenge-platform", "just a moment",
    "attention required", "ddos-guard", "verify you are human", "captcha",
    "enable javascript and cookies", "bot detection", "access denied",
    "request blocked", "unusual traffic",
)


def _is_challenge(response) -> bool:
    """Bot korumasi (WAF) sayfasi mi?

    Bu sayfalar her adres icin ayni 200 yanitini doner; "hesap bulundu"
    demmek yanlis pozitif uretir. Boyle bir yanit engellenmis sayilir.
    """
    text = response.text or ""
    lowered = text[:30000].lower()
    # Yalnizca HTML sayfalari denetlenir; JSON API yanitlari kucuk olabilir.
    if "<html" not in lowered and "<!doctype html" not in lowered:
        return False
    if any(marker in lowered for marker in WAF_MARKERS):
        return True
    return response.status == 200 and len(text) < 1200


def _exact_match(items, username: str) -> bool:
    """JSON listesinde kullanici adi birebir eslesen bir kayit var mi?"""
    if not isinstance(items, list):
        return True
    needle = (username or "").strip().lower()
    for item in items:
        if not isinstance(item, dict):
            continue
        for key in ("username", "login", "display_name", "name", "id", "keybase"):
            value = item.get(key)
            if isinstance(value, str) and value.strip().lower() == needle:
                return True
    return False


def _says_not_found(response) -> str:
    """Govdede 'bulunamadi' anlamina gelen bir ifade varsa onu dondurur."""
    lowered = (response.text or "")[:120000].lower()
    for marker in NOT_FOUND_MARKERS:
        if marker in lowered:
            return marker
    return ""


def _mentions_username(response, username: str) -> Optional[bool]:
    """Sayfa govdesinde kullanici adi geciyor mu?

    Son URL kontrol edilmez: profil adresleri zaten kullanici adini icerir,
    bu yuzden URL her zaman eslesir ve hicbir sey dogrulamaz.

    Donen deger: True (geciyor), False (gecmiyor), None (govde OKUNAMADI).
    None durumunda "hesap yok" iddia edilmez.
    """
    needle = (username or "").lower()
    if not needle:
        return False
    if getattr(response, "truncated", False) or getattr(response, "decode_error", ""):
        return None
    try:
        body = response.text or ""
    except Exception:
        return None
    return needle in body[:400000].lower()


def _mention_state(response, username: str, state: str, evidence: str):
    """Icerik dogrulamasini uygular; govde okunamiyorsa durumu 'blocked' yapar."""
    mentioned = _mentions_username(response, username)
    if mentioned is None:
        return "blocked", "sayfa icerigi okunamadi - otomatik dogrulama yapilamiyor"
    if mentioned:
        return state, evidence
    return "not_found", "kullanici adi sayfa iceriginde gecmiyor"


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
    elif _is_challenge(response):
        state = "blocked"
        evidence = "bot korumasi (WAF) sayfasi - otomatik dogrulama yapilamiyor"
    elif response.ok:
        state = "found"
        evidence = "HTTP {}".format(response.status)
        if platform.blocked:
            # Bot engeli bilinen platform: yalnizca profil aciklamasinda
            # @kullaniciadi gecerse hesap dogrulanmis sayilir.
            markup = response.text or ""
            blob = "{} {}".format(meta_value(markup, "og:description"),
                                  meta_value(markup, "og:title")).lower()
            if "@" + username.lower() in blob:
                evidence = "profil aciklamasinda @{} gecti".format(username)
            else:
                state = "blocked"
                evidence = "HTTP {} - otomatik dogrulama yapilamiyor".format(response.status)
        elif platform.check == "json":
            data = response.json_data
            if data is None:
                state = "blocked"
                evidence = "JSON okunamadi (HTTP {})".format(response.status)
            elif not _json_matches(data, platform.json_path, platform.json_mode):
                state = "not_found"
                evidence = "JSON alani bos: {}".format(platform.json_path or "(tum belge)")
            elif platform.json_mode == "nonempty_list" and not _exact_match(
                    _json_value(data, platform.json_path), username):
                # Isim benzerligi ile eslesen listeler yanlis pozitif uretir.
                state = "not_found"
                evidence = "liste dondu ama kullanici adi birebir eslesmedi"
            else:
                extra["json"] = _json_value(data, platform.json_path)
        elif platform.check == "deny":
            lowered = response.text.lower()
            hit = next((item for item in platform.deny if item.lower() in lowered), None)
            if hit:
                state = "not_found"
                evidence = "icerik: {}".format(hit)
            else:
                state, evidence = _mention_state(response, username, state, evidence)
        elif platform.check == "allow":
            lowered = response.text.lower()
            if not any(item.lower() in lowered for item in platform.allow):
                state = "not_found"
                evidence = "beklenen icerik bulunamadi"
        else:
            state, evidence = _mention_state(response, username, state, evidence)
    else:
        state = "error"
        evidence = "HTTP {}".format(response.status)

    if state == "found" and platform.check != "json":
        marker = _says_not_found(response)
        if marker:
            state = "not_found"
            evidence = "sayfa icerigi: {}".format(marker)
        elif not platform.blocked and username.lower() not in (response.final_url or "").lower():
            state = "not_found"
            evidence = "istenen adresten baska sayfaya yonlendirildi"

    if platform.name == "Telegram" and state == "found":
        # t.me her kullanici adi icin sayfa doner; gercek hesapta
        # tgme_page_title dolu olur.
        if not re.search(r'class="tgme_page_title"[^>]*>\s*(?:<span[^>]*>)?\s*([^<]{1,120})',
                         response.text or ""):
            state = "not_found"
            evidence = "profil basligi bos (hesap yok)"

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


def run(http: Http, username: str, tags: Optional[List[str]] = None, platforms=None,
        deep: bool = True, progress=None) -> Result:
    """Verilen kullanici adini secilen platformlarda ara ve bulunanlari detaylandir."""
    result = Result(module="usernames", target=username)
    username = normalize_username(username)
    if not username:
        result.error("kullanici adi bos")
        return result.finish()

    targets = platforms if platforms is not None else get_platforms(tags)
    checks = http.map(targets, lambda item: check_platform(http, item, username))

    found_checks: List[dict] = []
    not_found: List[str] = []
    blocked_names: List[str] = []

    for check in checks:
        if isinstance(check, Exception):
            result.error(str(check))
            continue
        tags_text = ", ".join(check.get("tags") or [])
        if check["state"] == "found":
            found_checks.append(check)
            platform_obj = next((item for item in targets
                                 if item.name == check["platform"]), None)
            strict = bool(platform_obj and platform_obj.check in ("json", "deny", "allow"))
            result.add(
                Finding(
                    module="usernames",
                    title="{} hesabi bulundu".format(check["platform"]),
                    value=check["url"],
                    url=check["url"],
                    severity="medium",
                    confidence="high" if strict else "medium",
                    detail="Dogrulama: {} | etiketler: {} | {}".format(
                        check["evidence"], tags_text,
                        "yapisal dogrulama" if strict
                        else "sayfa govdesinde kullanici adi gecti - tarayicida teyit edin"),
                    extra=check.get("extra") or {},
                )
            )
        elif check["state"] == "blocked":
            blocked_names.append(check["platform"])
        elif check["state"] == "not_found":
            not_found.append(check["platform"])

    if blocked_names:
        result.add(
            Finding(
                module="usernames",
                title="{} platformda erisim engellendi".format(len(blocked_names)),
                value=", ".join(sorted(blocked_names)),
                severity="info",
                confidence="high",
                detail="Bu platformlar otomatik istegi engelliyor (WAF / bot korumasi). "
                       "Hesap varligi BILINMIYOR; tarayicida dogrulanmali.",
                kind="info",
            )
        )

    result.meta = {
        "platform_sayisi": len(targets),
        "bulunan_profil": len(found_checks),
        "engellenen_platform": len(blocked_names),
        "engellenen_liste": sorted(blocked_names),
        "bulunamayan_platform": not_found,
    }

    if deep and found_checks:
        from . import deep as deep_module

        deep_result = deep_module.enrich(http, username, found_checks, progress=progress)
        result.merge(deep_result)
        result.meta.update(deep_result.meta)

    result.finish()
    return result
