"""TikTok ve Instagram hesap kontrolu (gercek tarayici ile).

Bu iki platform otomatik HTTP isteklerini engelledigi icin hesap kontrolu
sistemdeki Google Chrome ile yapilir: sayfa tarayiciya yukletilir, uretilen
HTML okunur ve icindeki profil verisi ayiklanir.

KURAL - sahte sonuc uretilmez:
    var      : sayfada profil verisi okundu        -> "hesap bulundu"
    yok      : sayfa hesabin olmadigini soyluyor   -> "hesap bulunamadi"
    belirsiz : veri okunamadi (giris duvari, captcha, engel) -> "dogrulanamadi"
Tahmin yurutulmez; okunamayan hicbir alan raporlanmaz.
"""

from __future__ import annotations

import datetime
import json
import re
from typing import Any, Dict, List, Optional

from urllib.parse import quote

from ..core import browser
from ..core.findings import Finding, Result
from ..core.net import Http
from .deep import extract_emails, extract_phones

PLATFORMS = {"tiktok": "TikTok", "instagram": "Instagram"}

TIKTOK_NOT_FOUND_CODES = (10221,)

_TR_MAP = str.maketrans({
    "ı": "i", "İ": "i", "ş": "s", "Ş": "s", "ğ": "g", "Ğ": "g",
    "ü": "u", "Ü": "u", "ö": "o", "Ö": "o", "ç": "c", "Ç": "c",
    "â": "a", "î": "i", "û": "u", "’": "'", "‘": "'",
})


def _fold(text: Any) -> str:
    """Turkce harfleri ASCII'ye indirger ve kucuk harfe cevirir."""
    return str(text or "").translate(_TR_MAP).lower()


def profile_url(platform: str, username: str) -> str:
    name = (username or "").strip().lstrip("@")
    if str(platform).lower().startswith("insta"):
        return "https://www.instagram.com/{}/".format(name)
    return "https://www.tiktok.com/@{}".format(name)


def _username_from_target(text: str) -> str:
    value = str(text or "").strip()
    if "tiktok.com" in value.lower() or "instagram.com" in value.lower():
        value = value.split("?")[0].split("#")[0].rstrip("/")
        value = value.split("/")[-1]
    return value.lstrip("@").strip()


def _title(html: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    text = re.sub(r"\s+", " ", match.group(1)).strip()
    return text.replace("&amp;", "&").replace("&#039;", "'").replace("&quot;", '"')


def _json_object(text: str, marker: str, start: int = 0):
    """Marker'dan sonraki dengeli JSON nesnesini dondurur: (metin, bitis)."""
    index = text.find(marker, start)
    if index < 0:
        return None, -1
    brace = text.find("{", index)
    if brace < 0:
        return None, -1
    depth = 0
    in_string = False
    escape = False
    for position in range(brace, len(text)):
        char = text[position]
        if in_string:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[brace:position + 1], position + 1
    return None, -1


def _raw_value(text: str, key: str) -> Optional[str]:
    pattern = r'"' + re.escape(key) + r'":("(?:[^"\\]|\\.)*"|-?\d+|true|false|null)'
    match = re.search(pattern, text or "")
    return match.group(1) if match else None


def _json_str(text: str, key: str) -> str:
    raw = _raw_value(text, key)
    if raw is None:
        return ""
    try:
        return str(json.loads(raw) or "")
    except Exception:
        return ""


def _json_int(text: str, key: str) -> Optional[int]:
    raw = _raw_value(text, key)
    if raw is None:
        return None
    try:
        return int(json.loads(raw))
    except Exception:
        return None


def _json_bool(text: str, key: str) -> Optional[bool]:
    raw = _raw_value(text, key)
    if raw is None:
        return None
    try:
        return bool(json.loads(raw))
    except Exception:
        return None


def _as_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except Exception:
        return None


def _number(value: Optional[int]) -> str:
    if value is None:
        return ""
    return "{:,}".format(int(value)).replace(",", ".")


def _date(timestamp: Optional[int]) -> str:
    if not timestamp:
        return ""
    try:
        return datetime.datetime.utcfromtimestamp(int(timestamp)).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return ""


def parse_tiktok(html: str, username: str) -> Dict[str, Any]:
    """TikTok profil sayfasindan dogrulanmis bilgileri ayiklar."""
    wanted = _username_from_target(username).lower()
    info: Dict[str, Any] = {
        "platform": "TikTok",
        "kullanici_adi": wanted,
        "url": profile_url("tiktok", wanted),
        "durum": "belirsiz",
        "baslik": _title(html),
        "not": "",
    }
    if not html:
        info["not"] = "Sayfa alinamadi"
        return info

    user: Dict[str, Any] = {}
    stats: Dict[str, Any] = {}
    blob, _end = _json_object(html, '"userInfo":')
    if blob:
        try:
            data = json.loads(blob)
            if isinstance(data, dict):
                user = data.get("user") or {}
                stats = data.get("stats") or {}
        except Exception:
            user, stats = {}, {}

    unique = str(user.get("uniqueId") or "") if isinstance(user, dict) else ""
    if unique and (not wanted or unique.lower() == wanted):
        info.update({
            "durum": "var",
            "id": str(user.get("id") or ""),
            "gorunen_ad": str(user.get("nickname") or ""),
            "biyografi": str(user.get("signature") or ""),
            "dogrulanmis": bool(user.get("verified")) if "verified" in user else None,
            "gizli": bool(user.get("privateAccount")) if "privateAccount" in user else None,
            "avatar": str(user.get("avatarLarger") or ""),
            "takipci": _as_int(stats.get("followerCount")),
            "takip": _as_int(stats.get("followingCount")),
            "begeni": _as_int(stats.get("heartCount")),
            "video": _as_int(stats.get("videoCount")),
            "arkadas": _as_int(stats.get("friendCount")),
        })
        created = _as_int(user.get("createTime"))
        if created:
            info["olusturma"] = created
        renamed = _as_int(user.get("nickNameModifyTime"))
        if renamed:
            info["takma_ad_degisikligi"] = renamed
        return info

    title = _fold(info["baslik"])
    codes = [int(item) for item in re.findall(r'"statusCode":(-?\d+)', html)]
    if ("bulunamadi" in title or "couldn't find this account" in title
            or "couldnt find this account" in title):
        info["durum"] = "yok"
        info["not"] = "Sayfa basligi bu hesabin bulunamadigini soyluyor"
        return info
    if any(code in TIKTOK_NOT_FOUND_CODES for code in codes):
        info["durum"] = "yok"
        info["not"] = "TikTok API durum kodu: {}".format(
            ", ".join(str(code) for code in codes if code in TIKTOK_NOT_FOUND_CODES))
        return info
    info["not"] = "Profil verisi okunamadi (giris duvari, captcha veya engel olabilir)"
    if codes:
        info["not"] += "; durum kodu: {}".format(", ".join(str(code) for code in codes[:3]))
    return info


def parse_instagram(html: str, username: str) -> Dict[str, Any]:
    """Instagram profil sayfasindan dogrulanmis bilgileri ayiklar."""
    wanted = _username_from_target(username).lower()
    info: Dict[str, Any] = {
        "platform": "Instagram",
        "kullanici_adi": wanted,
        "url": profile_url("instagram", wanted),
        "durum": "belirsiz",
        "baslik": _title(html),
        "not": "",
    }
    if not html:
        info["not"] = "Sayfa alinamadi"
        return info

    user: Dict[str, Any] = {}
    for marker in ('"user":{', '"user": {'):
        position = 0
        while True:
            blob, end = _json_object(html, marker, position)
            if not blob:
                break
            position = end
            try:
                data = json.loads(blob)
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            name = str(data.get("username") or "")
            if name and name.lower() == wanted and any(
                    key in data for key in ("follower_count", "full_name", "biography")):
                user = data
                break
        if user:
            break

    if not user:
        names = [str(item).lower() for item in
                 re.findall(r'"username":"((?:[^"\\]|\\.)*)"', html)]
        if wanted and wanted in names:
            candidate = {
                "username": wanted,
                "full_name": _json_str(html, "full_name"),
                "biography": _json_str(html, "biography"),
                "is_private": _json_bool(html, "is_private"),
                "is_verified": _json_bool(html, "is_verified"),
                "follower_count": _json_int(html, "follower_count"),
                "following_count": _json_int(html, "following_count"),
                "profile_pic_url": _json_str(html, "profile_pic_url"),
            }
            if any(candidate[key] not in (None, "") for key in
                   ("full_name", "biography", "follower_count")):
                user = candidate

    if user:
        info.update({
            "durum": "var",
            "id": str(user.get("id") or user.get("pk") or ""),
            "gorunen_ad": str(user.get("full_name") or ""),
            "biyografi": str(user.get("biography") or ""),
            "dogrulanmis": bool(user.get("is_verified")) if "is_verified" in user else None,
            "gizli": bool(user.get("is_private")) if "is_private" in user else None,
            "avatar": str(user.get("profile_pic_url") or ""),
            "takipci": _as_int(user.get("follower_count")),
            "takip": _as_int(user.get("following_count")),
            "video": _as_int(user.get("media_count") or user.get("all_media_count")),
        })
        links: List[Dict[str, str]] = []
        pattern = (r'"link_type":"external","lynx_url":"(?:[^"\\]|\\.)*",'
                   r'"media_accent_color_hex":"(?:[^"\\]|\\.)*",'
                   r'"media_type":"(?:[^"\\]|\\.)*",'
                   r'"title":"((?:[^"\\]|\\.)*)","url":"((?:[^"\\]|\\.)*)"')
        for match in re.finditer(pattern, html):
            try:
                title_text = str(json.loads('"' + match.group(1) + '"') or "")
            except Exception:
                title_text = ""
            try:
                url_text = str(json.loads('"' + match.group(2) + '"') or "")
            except Exception:
                url_text = ""
            if url_text.startswith("http"):
                links.append({"baslik": title_text, "url": url_text})
        if links:
            info["baglantilar"] = links[:10]
        if not info.get("id"):
            for pattern in (r'"profile_id":"(\d+)"', r'"props":\{"id":"(\d+)"'):
                match = re.search(pattern, html)
                if match:
                    info["id"] = match.group(1)
                    break
        return info

    title = _fold(info["baslik"])
    if ("mevcut degil" in title or "isn't available" in title or "isnt available" in title
            or "page not found" in title or "uzgunuz" in title or "bulunamadi" in title):
        info["durum"] = "yok"
        info["not"] = "Sayfa basligi bu profilin mevcut olmadigini soyluyor"
        return info
    info["not"] = "Profil verisi okunamadi (giris duvari, captcha veya engel olabilir)"
    return info


ARCHIVE_CDX = ("https://web.archive.org/cdx/search/cdx?url={pattern}&output=json"
               "&fl=timestamp,original,statuscode&filter=statuscode:200&limit=5")


def _stamp_date(stamp: str) -> str:
    text = str(stamp or "")
    if len(text) >= 8:
        try:
            moment = datetime.datetime.strptime(text[:14], "%Y%m%d%H%M%S")
            return moment.strftime("%Y-%m-%d %H:%M UTC")
        except Exception:
            return "{}-{}-{}".format(text[0:4], text[4:6], text[6:8])
    return text


def _archive_first(http, url: str):
    """Profil adresinin en eski Wayback kaydini dondurur: (tarih damgasi, arsiv adresi)."""
    if http is None:
        return "", ""
    bare = str(url or "").replace("https://", "").replace("http://", "").rstrip("/")
    if not bare:
        return "", ""
    for pattern in (quote(bare), quote(bare + "*")):
        try:
            response = http.cached_get(ARCHIVE_CDX.format(pattern=pattern),
                                       namespace="social", timeout=25)
        except Exception:
            continue
        text = getattr(response, "text", "") or ""
        if not getattr(response, "ok", False) or not text.strip():
            continue
        try:
            data = json.loads(text)
        except Exception:
            continue
        if not (isinstance(data, list) and len(data) > 1 and isinstance(data[0], list)):
            continue
        rows = [row for row in data[1:]
                if isinstance(row, list) and row and str(row[0]).isdigit()]
        if not rows:
            continue
        rows.sort(key=lambda row: str(row[0]))
        first = rows[0]
        stamp = str(first[0])
        original = str(first[1]) if len(first) > 1 else ""
        return stamp, "https://web.archive.org/web/{}/{}".format(stamp, original or bare)
    return "", ""


def _add_archive(result: Result, http, label: str, url: str) -> None:
    """Hesabin en gec ne zaman var oldugunu gosteren arsiv kanitini ekler."""
    stamp, archive_url = _archive_first(http, url)
    if stamp:
        result.add(Finding(
            module="social",
            title="{}: En eski arsiv kaydi".format(label),
            value=_stamp_date(stamp),
            url=archive_url,
            severity="info",
            confidence="medium",
            detail="Bu adresin Wayback'teki en eski kopyasi; hesap en gec bu tarihte vardi",
            kind="evidence",
        ))
        return
    bare = str(url or "").replace("https://", "").replace("http://", "").rstrip("/")
    result.add(Finding(
        module="social",
        title="{}: Arsiv kaydi bulunamadi".format(label),
        value=url,
        url="https://web.archive.org/web/*/" + bare,
        severity="info",
        confidence="medium",
        detail="Wayback bu profil adresi icin kayit bulamadi "
               "(hesap yeni olabilir ya da arsivlenmemis)",
        kind="info",
    ))


def _add_findings(result: Result, info: Dict[str, Any]) -> None:
    label = info.get("platform", "")
    username = info.get("kullanici_adi", "")
    url = info.get("url", "")
    durum = info.get("durum")

    if durum == "yok":
        result.add(Finding(
            module="social",
            title="{} hesabi bulunamadi".format(label),
            value="@{}".format(username),
            url=url,
            severity="info",
            confidence="high",
            detail="{} (tarayici ile dogrulandi)".format(info.get("not") or "Sayfa bu hesabi bulunamadi"),
            kind="evidence",
        ))
        return

    if durum != "var":
        result.add(Finding(
            module="social",
            title="{} hesabi dogrulanamadi".format(label),
            value="@{}".format(username),
            url=url,
            severity="info",
            confidence="low",
            detail="{}. Hesap var mi yok mu bilinmiyor; 'Tarayicida ac' dugmesiyle "
                   "elle kontrol edebilirsiniz.".format(info.get("not") or "Sayfa okunamadi"),
            kind="info",
        ))
        return

    result.add(Finding(
        module="social",
        title="{} hesabi bulundu".format(label),
        value="@{}".format(username),
        url=url,
        severity="medium",
        confidence="high",
        detail="Sayfa tarayici ile yuklendi ve profil verisi okundu",
        kind="evidence",
    ))

    def info_finding(title: str, value: str, detail: str = "", link: str = "",
                     confidence: str = "high") -> None:
        if not value:
            return
        result.add(Finding(
            module="social",
            title="{}: {}".format(label, title),
            value=value,
            url=link or url,
            severity="info",
            confidence=confidence,
            detail=detail,
            kind="evidence",
        ))

    info_finding("Gorunen ad", str(info.get("gorunen_ad") or ""))
    info_finding("Biyografi", str(info.get("biyografi") or "")[:400])
    if info.get("dogrulanmis") is not None:
        info_finding("Dogrulanmis hesap", "evet" if info["dogrulanmis"] else "hayir")
    if info.get("gizli") is not None:
        info_finding("Gizli hesap", "evet" if info["gizli"] else "hayir")
    info_finding("Takipci sayisi", _number(info.get("takipci")))
    info_finding("Takip edilen", _number(info.get("takip")))
    info_finding("Toplam begeni", _number(info.get("begeni")))
    if info.get("video") is not None:
        info_finding("Gonderi / video sayisi", _number(info.get("video")))
    created = info.get("olusturma")
    if created:
        info_finding("Hesap olusma tarihi", _date(created),
                     "TikTok sayfasinda gomulu createTime alani: hesabin acildigi zaman")
    renamed = info.get("takma_ad_degisikligi")
    if renamed:
        info_finding("Son takma ad degisikligi", _date(renamed),
                     "TikTok sayfasinda gomulu nickNameModifyTime alani", confidence="medium")
    if info.get("id"):
        info_finding("Kullanici kimligi (ID)", str(info["id"]),
                     "Platformun bu hesaba verdigi kimlik numarasi")
    if not created:
        result.add(Finding(
            module="social",
            title="{}: Acilis tarihi".format(label),
            value="sayfada yok",
            url=url,
            severity="info",
            confidence="high",
            detail="Bu platformun cikis yapilmis profil sayfasinda hesap olusma tarihi bulunmuyor; "
                   "arsiv kaydi yalnizca hesabin o tarihte var oldugunu gosterir",
            kind="info",
        ))
    bio = str(info.get("biyografi") or "")
    for email in extract_emails(bio)[:5]:
        result.add(Finding(
            module="social",
            title="{}: Biyografide e-posta".format(label),
            value=email,
            url=url,
            severity="info",
            confidence="high",
            detail="Biyografi metninde gecen e-posta adresi",
            kind="evidence",
        ))
    for number, reason in list(extract_phones(bio).items())[:5]:
        result.add(Finding(
            module="social",
            title="{}: Biyografide telefon".format(label),
            value=number,
            url=url,
            severity="info",
            confidence="high",
            detail="Biyografi metni ({})".format(reason),
            kind="evidence",
        ))
    for item in info.get("baglantilar") or []:
        result.add(Finding(
            module="social",
            title="{}: Biyografi baglantisi".format(label),
            value=item.get("url", ""),
            url=item.get("url", ""),
            severity="info",
            confidence="high",
            detail=str(item.get("baslik") or ""),
            kind="evidence",
        ))


def run(http: Http, target: str, platforms=None, progress=None) -> Result:
    """TikTok ve/veya Instagram hesabini tarayici ile kontrol eder."""
    result = Result(module="social", target=target)
    username = _username_from_target(target)
    if not username:
        result.error("kullanici adi bos")
        return result.finish()

    selected: List[Dict[str, str]] = []
    wanted = [str(item).lower() for item in (platforms or [])]
    for key, label in PLATFORMS.items():
        if not wanted or key in wanted or label.lower() in wanted:
            selected.append({"key": key, "label": label})
    if not selected:
        selected = [{"key": key, "label": label} for key, label in PLATFORMS.items()]

    if not browser.find_chrome():
        result.add(Finding(
            module="social",
            title="Tarayici bulunamadi",
            value="Google Chrome",
            severity="info",
            confidence="high",
            detail="TikTok ve Instagram kontrolu icin sistemde Google Chrome (veya Edge) "
                   "kurulu olmali. Hesap kontrolu yapilmadi.",
            kind="info",
        ))
        return result.finish()

    for item in selected:
        key, label = item["key"], item["label"]
        url = profile_url(key, username)
        if progress:
            try:
                progress("{} kontrol ediliyor: {}".format(label, username))
            except Exception:
                pass
        try:
            html = browser.dump_dom(url)
        except Exception as exc:
            result.error("{}: {}".format(label, exc))
            result.add(Finding(
                module="social",
                title="{} sayfasi okunamadi".format(label),
                value=url,
                url=url,
                severity="info",
                confidence="high",
                detail=str(exc),
                kind="info",
            ))
            continue
        info = parse_tiktok(html, username) if key == "tiktok" else parse_instagram(html, username)
        info["url"] = url
        _add_findings(result, info)
        if info.get("durum") == "var":
            _add_archive(result, http, label, url)
        result.meta.setdefault("platformlar", []).append({
            "platform": label,
            "durum": info.get("durum"),
            "baslik": info.get("baslik", ""),
        })

    result.meta["tarayici"] = browser.browser_name()
    return result.finish()
