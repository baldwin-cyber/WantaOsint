"""Derin profil modulu: bulunan hesaplarin gercek detaylarini toplar.

Kullanicinin sikayeti: "tiktokta var diyor ama hicbir bilgi vermiyor".
Bu modul, hesabin bulundugu her platform icin herkese acik profil verisini
ceker ve yalnizca GERCEKTEN ALINAN degerleri bulgu olarak yazar:

    - gorunen ad, biyografi, konum, sirket, web sitesi
    - takipci / takip / gonderi sayilari, hesap olusturma tarihi, dogrulanmis rozet
    - profil metni ve bagli sayfalardaki e-posta / telefon (kaynak URL ile)
    - kimlik baglantilari (Keybase kanitlari, Linktree vb.)
    - bagli web sitesinin IP adresi ve barindirma bilgisi

Hicbir deger uretilmez veya tahmin edilmez. Alinamayan alanlar yazilmaz.
"""

from __future__ import annotations

import html as html_mod
import json
import re
from typing import Any, Dict, List, Optional

from ..core import dnsutil
from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import EMAIL_RE, host_from_url, meta_value, normalize_username
from ..platforms import get_platforms

# ---------------------------------------------------------------------------
# HTML yardimcilari
# ---------------------------------------------------------------------------

SCRIPT_BLOCK = re.compile(r"(?is)<(script|style|noscript|template)[^>]*>.*?</\1>")
TAG = re.compile(r"(?s)<[^>]+>")

# Dosya uzantilari e-posta gibi gorunebilir (avatar@2x.png) - bunlari ele.
ASSET_TLDS = {
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp", "tiff",
    "css", "js", "mjs", "map", "json", "xml", "html", "htm", "php", "asp", "aspx",
    "woff", "woff2", "ttf", "eot", "otf",
    "mp4", "mp3", "wav", "avi", "mov", "zip", "rar", "gz", "tar", "7z",
    "pdf", "doc", "docx", "xls", "xlsx", "csv", "txt", "md", "yml", "yaml",
    "min", "src", "dist", "bundle", "chunk", "app", "main", "index",
}

# Telefon yalnizca uluslararasi bicimde (+ / 00) ve iletisim baglaminda kabul edilir.
PHONE_INTL = re.compile(r"(?:\+|00)\d[\d\s().\-]{6,16}\d")
TEL_LINK = re.compile(r"tel:([^\"'<>\s]{6,25})", re.IGNORECASE)
CONTACT_HINT = re.compile(
    r"(?i)(telefon|tel\.?|phone|gsm|cep|whatsapp|arama|call|iletisim|ileti\u015fim|contact|mobil|mobile|"
    r"numara|number|whatsapp|signal|telegram)",
)

# Cok genel / ornek alan adlari - e-posta olarak raporlanmaz.
PLACEHOLDER_DOMAINS = {
    "example.com", "example.org", "example.net", "domain.com", "yourdomain.com",
    "email.com", "site.com", "test.com", "sample.com", "mail.com",
    "sentry.io", "w3.org", "schema.org", "googleusercontent.com",
}

SOCIAL_HOSTS = (
    "instagram.com", "tiktok.com", "twitter.com", "x.com", "facebook.com",
    "youtube.com", "t.me", "telegram.me", "reddit.com", "github.com",
    "gitlab.com", "linkedin.com", "pinterest.com", "twitch.tv", "discord.gg",
    "medium.com", "keybase.io", "linktr.ee", "bsky.app", "mastodon.social",
    "vk.com", "snapchat.com", "spotify.com", "soundcloud.com", "vimeo.com",
)


def visible_text(markup: str) -> str:
    cleaned = SCRIPT_BLOCK.sub(" ", markup or "")
    text = html_mod.unescape(TAG.sub(" ", cleaned))
    return re.sub(r"[ \t\r\f\v]+", " ", text)


def _profile(platform: str, url: str, **values: Any) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "platform": platform,
        "url": url,
        "name": "",
        "bio": "",
        "location": "",
        "website": "",
        "email": "",
        "company": "",
        "followers": None,
        "following": None,
        "posts": None,
        "likes": None,
        "created": "",
        "verified": None,
        "avatar": "",
        "links": [],
        "extra": {},
    }
    for key, value in values.items():
        if value in (None, "", [], {}):
            continue
        data[key] = value
    return data


# ---------------------------------------------------------------------------
# Iletisim cikarimi (sifir yanlis pozitif kurali)
# ---------------------------------------------------------------------------

def extract_emails(markup: str) -> List[str]:
    """Yalnizca gorunur metinden ve mailto: baglantilarindan e-posta cikarir."""
    found = set()
    for match in re.finditer(r"mailto:([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})", markup or "", re.I):
        found.add(match.group(1).lower())
    for match in EMAIL_RE.finditer(visible_text(markup)):
        found.add(match.group(0).lower())

    out: List[str] = []
    for email in sorted(found):
        local, _, domain = email.partition("@")
        if not local or not domain:
            continue
        if ".." in email or domain.startswith("-") or domain.endswith("-"):
            continue
        tld = domain.rsplit(".", 1)[-1]
        if tld in ASSET_TLDS or len(tld) < 2:
            continue
        if domain in PLACEHOLDER_DOMAINS:
            continue
        if re.fullmatch(r"\d+", local):
            continue
        out.append(email)
    return out


def extract_phones(markup: str) -> Dict[str, str]:
    """Telefon cikarir. Donen sozluk: numara -> bulunma nedeni.

    Yalnizca iki durumda kabul edilir:
      1) tel: baglantisi (acik iletisim niyeti)
      2) uluslararasi bicimde (+ / 00) ve iletisim kelimesi yakininda
    Diger sayilar yanlis pozitif olacagi icin atlanir.
    """
    out: Dict[str, str] = {}
    markup = markup or ""

    for match in TEL_LINK.finditer(markup):
        raw = match.group(1).strip()
        digits = re.sub(r"[^0-9]", "", raw)
        if digits.startswith("00"):
            digits = digits[2:]
        if not (9 <= len(digits) <= 15):
            continue
        if raw.startswith("+") or match.group(1).strip().startswith("00"):
            out.setdefault("+" + digits, "tel: baglantisi")
        else:
            out.setdefault(digits, "tel: baglantisi (ulke kodu belirsiz)")

    text = visible_text(markup)
    for match in PHONE_INTL.finditer(text):
        raw = match.group(0)
        window = text[max(0, match.start() - 70):match.end() + 25]
        if not CONTACT_HINT.search(window):
            continue
        digits = re.sub(r"[^0-9]", "", raw)
        if digits.startswith("00"):
            digits = digits[2:]
        if not (9 <= len(digits) <= 15):
            continue
        out.setdefault("+" + digits, "iletisim metni")
    return out


def extract_social_links(markup: str) -> List[str]:
    links = set()
    for match in re.finditer(r"https?://[^\s\"'<>\\)]+", markup or ""):
        url = match.group(0).rstrip(".,;)")
        host = host_from_url(url)
        if not host:
            continue
        for social in SOCIAL_HOSTS:
            if host == social or host.endswith("." + social):
                links.add(url)
                break
    return sorted(links)


# ---------------------------------------------------------------------------
# Platform bazli profil cekicileri (anahtarsiz, herkese acik uc noktalar)
# ---------------------------------------------------------------------------

def _json(response) -> Optional[dict]:
    data = response.json_data
    return data if isinstance(data, dict) else None


def _json_list(response) -> Optional[list]:
    data = response.json_data
    return data if isinstance(data, list) else None


def fetch_github(http: Http, user: str, url: str) -> Optional[dict]:
    data = _json(http.get("https://api.github.com/users/" + user))
    if not data or not data.get("login"):
        return None
    return _profile(
        "GitHub", data.get("html_url") or url,
        name=data.get("name"), bio=data.get("bio"), location=data.get("location"),
        website=data.get("blog"), email=data.get("email"), company=data.get("company"),
        followers=data.get("followers"), following=data.get("following"),
        posts=data.get("public_repos"), created=data.get("created_at"),
        avatar=data.get("avatar_url"),
        extra={"twitter": data.get("twitter_username"), "hireable": data.get("hireable")},
    )


def fetch_gitlab(http: Http, user: str, url: str) -> Optional[dict]:
    rows = _json_list(http.get("https://gitlab.com/api/v4/users?username=" + user))
    if not rows:
        return None
    data = rows[0]
    return _profile(
        "GitLab", data.get("web_url") or url,
        name=data.get("name"), bio=data.get("bio"), location=data.get("location"),
        website=data.get("website_url"), email=data.get("public_email"),
        company=data.get("organization"), created=data.get("created_at"),
        avatar=data.get("avatar_url"),
        extra={"twitter": data.get("twitter"), "job_title": data.get("job_title")},
    )


def fetch_reddit(http: Http, user: str, url: str) -> Optional[dict]:
    data = _json(http.get("https://www.reddit.com/user/" + user + "/about.json"))
    if not data:
        return None
    info = data.get("data") or {}
    if not info.get("name"):
        return None
    sub = info.get("subreddit") or {}
    created = info.get("created_utc")
    return _profile(
        "Reddit", "https://www.reddit.com/user/" + user,
        name=sub.get("title"), bio=sub.get("public_description"),
        followers=info.get("subscribers"), posts=info.get("link_karma"),
        created=str(created) if created else "",
        avatar=info.get("icon_img"),
        extra={"comment_karma": info.get("comment_karma"), "total_karma": info.get("total_karma"),
               "over_18": sub.get("over18")},
    )


def fetch_keybase(http: Http, user: str, url: str) -> Optional[dict]:
    data = _json(http.get(
        "https://keybase.io/_/api/1.0/user/lookup.json?username=" + user))
    if not data or (data.get("status") or {}).get("code") != 0:
        return None
    them = data.get("them") or {}
    profile = them.get("profile") or {}
    basics = them.get("basics") or {}
    if not basics.get("username"):
        return None
    links = []
    for proof in ((them.get("proofs_summary") or {}).get("all") or []):
        service_url = proof.get("service_url") or ""
        if service_url:
            links.append({"service": proof.get("proof_type") or proof.get("service") or "",
                          "url": service_url, "username": proof.get("nametag") or ""})
    return _profile(
        "Keybase", "https://keybase.io/" + user,
        name=profile.get("full_name"), bio=profile.get("bio"),
        location=profile.get("location"), website=profile.get("website"),
        links=links, avatar=profile.get("pictures", {}).get("primary", {}).get("url")
        if isinstance(profile.get("pictures"), dict) else "",
    )


def fetch_steam(http: Http, user: str, url: str) -> Optional[dict]:
    response = http.get("https://steamcommunity.com/id/" + user + "/?xml=1")
    if not response.ok:
        return None
    markup = response.text

    def field(tag: str) -> str:
        match = re.search(r"<{0}><!\[CDATA\[(.*?)\]\]></{0}>".format(tag), markup, re.S)
        if match:
            return html_mod.unescape(match.group(1)).strip()
        match = re.search(r"<{0}>(.*?)</{0}>".format(tag), markup, re.S)
        return html_mod.unescape(match.group(1)).strip() if match else ""

    if not field("steamID"):
        return None
    return _profile(
        "Steam", url,
        name=field("steamID"), bio=field("summary"), location=field("location"),
        created=field("memberSince"), avatar=field("avatarFull"),
        extra={"realname": field("realname"), "steamID64": field("steamID64")},
    )


def fetch_hackernews(http: Http, user: str, url: str) -> Optional[dict]:
    data = _json(http.get("https://hacker-news.firebaseio.com/v0/user/" + user + ".json"))
    if not data or not data.get("id"):
        return None
    created = data.get("created")
    return _profile(
        "Hacker News", "https://news.ycombinator.com/user?id=" + user,
        bio=data.get("about"), created=str(created) if created else "",
        extra={"karma": data.get("karma")},
    )


def fetch_chesscom(http: Http, user: str, url: str) -> Optional[dict]:
    data = _json(http.get("https://api.chess.com/pub/player/" + user))
    if not data or not data.get("username"):
        return None
    return _profile(
        "Chess.com", data.get("url") or url,
        name=data.get("name"), followers=data.get("followers"),
        created=str(data.get("joined")) if data.get("joined") else "",
        avatar=data.get("avatar"),
        extra={"country": data.get("country"), "status": data.get("status"),
               "title": data.get("title")},
    )


def fetch_lichess(http: Http, user: str, url: str) -> Optional[dict]:
    data = _json(http.get("https://lichess.org/api/user/" + user))
    if not data or not data.get("id"):
        return None
    profile = data.get("profile") or {}
    links = [{"service": "web", "url": item, "username": ""} for item in (profile.get("links") or [])]
    created = data.get("createdAt")
    return _profile(
        "Lichess", "https://lichess.org/@/" + user,
        name=profile.get("realName"), bio=profile.get("bio"),
        location=profile.get("location"), followers=data.get("nbFollowers"),
        created=str(created) if created else "",
        links=links,
        extra={"country": profile.get("country"), "fide": profile.get("fideRating")},
    )


def fetch_devto(http: Http, user: str, url: str) -> Optional[dict]:
    data = _json(http.get("https://dev.to/api/users/by_username?url=" + user))
    if not data or not data.get("username"):
        return None
    return _profile(
        "Dev.to", "https://dev.to/" + user,
        name=data.get("name"), bio=data.get("bio"), website=data.get("website_url"),
        avatar=data.get("profile_image"),
        extra={"twitter": data.get("twitter_username"), "github": data.get("github_username")},
    )


def fetch_npm(http: Http, user: str, url: str) -> Optional[dict]:
    data = _json(http.get("https://registry.npmjs.org/-/user/org.couchdb.user:" + user))
    if not data or not data.get("name"):
        return None
    return _profile(
        "npm", url,
        name=data.get("name"), email=data.get("email"), website=data.get("homepage"),
        extra={"twitter": data.get("twitter"), "github": data.get("github")},
    )


def fetch_dockerhub(http: Http, user: str, url: str) -> Optional[dict]:
    data = _json(http.get("https://hub.docker.com/v2/users/" + user + "/"))
    if not data or not data.get("username"):
        return None
    return _profile(
        "Docker Hub", url,
        name=data.get("full_name"), bio=data.get("bio"), location=data.get("location"),
        company=data.get("company"), created=data.get("date_joined"),
        avatar=data.get("gravatar_url"),
        extra={"gravatar_email": data.get("gravatar_email")},
    )


def fetch_mastodon(http: Http, user: str, url: str) -> Optional[dict]:
    data = _json(http.get("https://mastodon.social/api/v1/accounts/lookup?acct=" + user))
    if not data or not data.get("id"):
        return None
    fields = []
    for item in data.get("fields") or []:
        fields.append({"service": item.get("name") or "", "url": item.get("value") or "",
                       "username": ""})
    note = re.sub(r"<[^>]+>", " ", data.get("note") or "")
    return _profile(
        "Mastodon", data.get("url") or url,
        name=data.get("display_name"), bio=re.sub(r"\s+", " ", note).strip(),
        followers=data.get("followers_count"), following=data.get("following_count"),
        posts=data.get("statuses_count"), created=data.get("created_at"),
        avatar=data.get("avatar"), links=fields,
    )


def fetch_bluesky(http: Http, user: str, url: str) -> Optional[dict]:
    handle = user if "." in user else user + ".bsky.social"
    data = _json(http.get(
        "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=" + handle))
    if not data or not data.get("handle"):
        return None
    return _profile(
        "Bluesky", "https://bsky.app/profile/" + data.get("handle"),
        name=data.get("displayName"), bio=data.get("description"),
        followers=data.get("followersCount"), following=data.get("followsCount"),
        posts=data.get("postsCount"), created=data.get("createdAt"),
        avatar=data.get("avatar"),
    )


def fetch_telegram(http: Http, user: str, url: str) -> Optional[dict]:
    response = http.get("https://t.me/" + user)
    if not response.ok:
        return None
    markup = response.text
    title_match = re.search(
        r'class="tgme_page_title"[^>]*>\s*(?:<span[^>]*>)?\s*([^<]{1,120})', markup)
    if not title_match or not title_match.group(1).strip():
        return {"blocked": True, "platform": "Telegram", "url": url}
    title = meta_value(markup, "og:title")
    description = meta_value(markup, "og:description")
    image = meta_value(markup, "og:image")
    extra_match = re.search(r'class="tgme_page_extra"[^>]*>(.*?)<', markup, re.S)
    extra_text = html_mod.unescape(extra_match.group(1)).strip() if extra_match else ""
    if not title and not description:
        return None
    followers = None
    digits = re.sub(r"[^0-9]", "", extra_text.split()[0]) if extra_text else ""
    if digits and ("subscriber" in extra_text.lower() or "abone" in extra_text.lower()):
        followers = int(digits)
    return _profile(
        "Telegram", url,
        name=title, bio=description, avatar=image, followers=followers,
        extra={"sayfa_ek_bilgi": extra_text},
    )


def fetch_tiktok(http: Http, user: str, url: str) -> Optional[dict]:
    response = http.get("https://www.tiktok.com/@" + user)
    if not response.ok:
        return None
    match = re.search(
        r'__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>(.*?)</script>', response.text, re.S)
    if not match:
        return None
    try:
        data = json.loads(match.group(1))
    except Exception:
        return None
    detail = (data.get("__DEFAULT_SCOPE__") or {}).get("webapp.user-detail") or {}
    if detail.get("statusCode") not in (0, None):
        return None
    info = detail.get("userInfo") or {}
    account = info.get("user") or {}
    stats = info.get("stats") or {}
    if not account.get("uniqueId"):
        return None
    return _profile(
        "TikTok", "https://www.tiktok.com/@" + user,
        name=account.get("nickname"), bio=account.get("signature"),
        followers=stats.get("followerCount"), following=stats.get("followingCount"),
        posts=stats.get("videoCount"), likes=stats.get("heartCount"),
        verified=account.get("verified"), avatar=account.get("avatarLarger"),
        extra={"bolge": account.get("region"), "uniqueId": account.get("uniqueId")},
    )


def fetch_instagram(http: Http, user: str, url: str) -> Optional[dict]:
    response = http.get("https://www.instagram.com/" + user + "/")
    if response.blocked or not response.ok:
        return {"blocked": True, "platform": "Instagram", "url": url}
    description = meta_value(response.text, "og:description")
    title = meta_value(response.text, "og:title")
    if not description or "@" + user.lower() not in description.lower():
        return {"blocked": True, "platform": "Instagram", "url": url}
    followers = following = posts = None
    numbers = re.findall(r"([\d.,]+)\s*(?:Followers|Takipci|Takip\u00e7i)", description, re.I)
    if numbers:
        followers = numbers[0]
    numbers = re.findall(r"([\d.,]+)\s*(?:Following|Takip)", description, re.I)
    if numbers:
        following = numbers[0]
    numbers = re.findall(r"([\d.,]+)\s*(?:Posts|G\u00f6nderi|Gonderi)", description, re.I)
    if numbers:
        posts = numbers[0]
    name = ""
    match = re.search(r"from\s+(.+?)\s*\(@", description)
    if match:
        name = match.group(1).strip()
    return _profile(
        "Instagram", url,
        name=name or title, bio=description,
        followers=followers, following=following, posts=posts,
        avatar=meta_value(response.text, "og:image"),
    )


def fetch_youtube(http: Http, user: str, url: str) -> Optional[dict]:
    response = http.get("https://www.youtube.com/@" + user)
    if not response.ok:
        return None
    markup = response.text
    name = meta_value(markup, "og:title")
    description = meta_value(markup, "og:description")
    subs = re.search(r'"subscriberCountText":\s*\{[^}]*"simpleText":\s*"([^"]+)"', markup)
    if not name and not description:
        return None
    return _profile(
        "YouTube", url,
        name=name, bio=description,
        followers=subs.group(1) if subs else None,
        avatar=meta_value(markup, "og:image"),
    )


def fetch_linktree(http: Http, user: str, url: str) -> Optional[dict]:
    response = http.get("https://linktr.ee/" + user)
    if not response.ok:
        return None
    markup = response.text
    links = []
    for match in re.finditer(r'"url"\s*:\s*"(https?://[^"]+)"', markup):
        item = html_mod.unescape(match.group(1))
        if "linktr.ee" in item:
            continue
        links.append({"service": host_from_url(item), "url": item, "username": ""})
    name = meta_value(markup, "og:title")
    if not name and not links:
        return None
    return _profile("Linktree", url, name=name, bio=meta_value(markup, "og:description"),
                    links=links[:25])


FETCHERS = {
    "GitHub": fetch_github,
    "GitLab": fetch_gitlab,
    "Reddit": fetch_reddit,
    "Keybase": fetch_keybase,
    "Steam": fetch_steam,
    "Hacker News": fetch_hackernews,
    "Chess.com": fetch_chesscom,
    "Lichess": fetch_lichess,
    "Dev.to": fetch_devto,
    "npm": fetch_npm,
    "Docker Hub": fetch_dockerhub,
    "Mastodon": fetch_mastodon,
    "Bluesky": fetch_bluesky,
    "Telegram": fetch_telegram,
    "TikTok": fetch_tiktok,
    "Instagram": fetch_instagram,
    "YouTube": fetch_youtube,
    "Linktree": fetch_linktree,
}


def fetch_profile(http: Http, platform: str, user: str, url: str) -> Optional[dict]:
    """Platforma gore profil detayini ceker.

    Yalnizca dogrulanabilir bir cekicisi olan platformlar detaylandirilir.
    Digerlerinde detay URETILMEZ (yanlis profil basligi riski olurdu).
    """
    fetcher = FETCHERS.get(platform)
    if fetcher is None:
        return None
    try:
        return fetcher(http, user, url)
    except Exception as exc:
        # Hata yutulmaz: cagiran taraf bunu "detay yok" degil "okunamadi" sayar.
        return {"platform": platform, "url": url,
                "hata": "{}: {}".format(type(exc).__name__, exc)}


# ---------------------------------------------------------------------------
# Bagli altyapi (alan adi -> IP)
# ---------------------------------------------------------------------------

def resolve_infrastructure(http: Http, host: str) -> Optional[dict]:
    """Bir alan adinin IP adresini ve barindirma bilgisini cozer."""
    if not host:
        return None
    addresses = dnsutil.query(host, "A")
    if not addresses:
        return None
    info: Dict[str, Any] = {"host": host, "addresses": addresses[:5], "geo": {}}
    response = http.get("http://ip-api.com/json/{}?fields=status,country,regionName,city,isp,org,as,proxy,hosting".format(
        addresses[0]))
    data = _json(response)
    if data and data.get("status") == "success":
        info["geo"] = {key: data.get(key) for key in
                       ("country", "regionName", "city", "isp", "org", "as", "proxy", "hosting")}
    return info


# ---------------------------------------------------------------------------
# Zenginlestirme
# ---------------------------------------------------------------------------

def _summary(profile: dict) -> str:
    parts = []
    if profile.get("name"):
        parts.append("ad: {}".format(profile["name"]))
    if profile.get("bio"):
        parts.append("bio: {}".format(str(profile["bio"])[:160]))
    if profile.get("location"):
        parts.append("konum: {}".format(profile["location"]))
    if profile.get("website"):
        parts.append("web: {}".format(profile["website"]))
    if profile.get("followers") is not None:
        parts.append("takipci: {}".format(profile["followers"]))
    if profile.get("created"):
        parts.append("olusturma: {}".format(profile["created"]))
    if profile.get("verified"):
        parts.append("dogrulanmis hesap")
    return " | ".join(parts) if parts else "profil detayi alindi"


def enrich(http: Http, username: str, found_checks: List[dict],
           result: Optional[Result] = None, progress=None) -> Result:
    """Bulunan hesaplarin detaylarini toplar ve bulgulari yazar."""
    result = result or Result(module="deep", target=username)
    username = normalize_username(username)
    if not found_checks:
        return result.finish()

    def report(message: str) -> None:
        if progress:
            try:
                progress(message)
            except Exception:
                pass

    report("{} hesap detaylandiriliyor".format(len(found_checks)))
    profiles = http.map(
        found_checks,
        lambda check: fetch_profile(http, check["platform"], username, check["url"]),
    )

    emails: Dict[str, str] = {}
    phones: Dict[str, str] = {}
    websites: List[str] = []
    no_detail: List[str] = []
    blocked_detail: List[str] = []
    failed_detail: List[tuple] = []

    for check, profile in zip(found_checks, profiles):
        if isinstance(profile, Exception):
            failed_detail.append((check["platform"], str(profile)))
            continue
        if profile is None:
            no_detail.append(check["platform"])
            continue
        if profile.get("hata"):
            failed_detail.append((check["platform"], str(profile["hata"])))
            continue
        if profile.get("blocked"):
            blocked_detail.append(check["platform"])
            continue

        platform = profile.get("platform") or check["platform"]
        url = profile.get("url") or check["url"]

        result.add(Finding(
            module="deep",
            title="{} hesap detayi".format(platform),
            value=profile.get("name") or username,
            url=url, severity="medium", confidence="high",
            detail=_summary(profile), extra=profile,
        ))

        if profile.get("name") and profile["name"].strip().lower() != username:
            result.add(Finding(
                module="deep", title="Gorunen ad ({})".format(platform),
                value=profile["name"], url=url, severity="low", confidence="high",
                detail="Profil sayfasinda bildirilen ad",
            ))
        if profile.get("location"):
            result.add(Finding(
                module="deep", title="Konum ({})".format(platform),
                value=profile["location"], url=url, severity="medium", confidence="medium",
                detail="Profil alaninda bildirilen konum (kendi beyani)",
            ))
        if profile.get("website"):
            website = profile["website"]
            if not website.startswith("http"):
                website = "https://" + website
            websites.append(website)
            result.add(Finding(
                module="deep", title="Bagli web sitesi ({})".format(platform),
                value=website, url=website, severity="medium", confidence="high",
                detail="Profilde baglantisi verilen site",
            ))
        if profile.get("email"):
            emails.setdefault(profile["email"].lower(), url)
            result.add(Finding(
                module="deep", title="Profil e-postasi ({})".format(platform),
                value=profile["email"], url=url, severity="high", confidence="high",
                detail="Profil verisinde herkese acik olarak yayinlanmis",
            ))
        for link in profile.get("links") or []:
            link_url = link.get("url") or ""
            if not link_url:
                continue
            result.add(Finding(
                module="deep",
                title="Kimlik baglantisi: {}".format(link.get("service") or "web"),
                value=link_url, url=link_url, severity="medium", confidence="high",
                detail="{} profili ile dogrulanmis baglanti".format(platform),
            ))

        # Biyografi ve profil metninden iletisim cikarimi
        text_blob = " ".join(str(profile.get(key) or "") for key in ("bio", "name", "extra"))
        if text_blob.strip():
            for email in extract_emails(text_blob):
                emails.setdefault(email, url)
            for number, reason in extract_phones(text_blob).items():
                phones.setdefault(number, "{} ({})".format(reason, platform))

    if no_detail:
        result.add(Finding(
            module="deep",
            title="{} platformda profil detayi alinamadi".format(len(no_detail)),
            value=", ".join(sorted(no_detail)),
            severity="info", confidence="high",
            detail="Hesap dogrulandi ancak bu platformlar otomatik detay okumaya izin vermiyor",
            kind="info",
        ))
    if blocked_detail:
        result.add(Finding(
            module="deep",
            title="{} platformda detay engellendi".format(len(blocked_detail)),
            value=", ".join(sorted(blocked_detail)),
            severity="info", confidence="high",
            detail="Platform otomatik istegi engelledi; tarayicida dogrulanmali",
            kind="info",
        ))
    if failed_detail:
        for platform, message in failed_detail:
            result.error("{} detay sorgusu basarisiz: {}".format(platform, message))
        result.add(Finding(
            module="deep",
            title="{} platformda detay sorgusu basarisiz".format(len(failed_detail)),
            value=", ".join(sorted(platform for platform, _message in failed_detail)),
            severity="info", confidence="high",
            detail="Hesap dogrulandi ancak detay okunurken hata olustu; detaylar BILINMIYOR",
            kind="info",
        ))

    # Bagli siteleri takip et: iletisim, sosyal baglantilar ve IP
    for website in list(dict.fromkeys(websites))[:4]:
        report("Bagli site inceleniyor: {}".format(website))
        response = http.get(website)
        if not response.ok:
            result.add(Finding(
                module="deep", title="Bagli site acilamadi",
                value=website, url=website, severity="info", confidence="low",
                detail="HTTP {}".format(response.status),
            ))
            continue
        markup = response.text
        for email in extract_emails(markup):
            emails.setdefault(email, website)
        for number, reason in extract_phones(markup).items():
            phones.setdefault(number, "{} ({})".format(reason, website))
        for link in extract_social_links(markup)[:12]:
            result.add(Finding(
                module="deep", title="Sitede sosyal baglanti",
                value=link, url=link, severity="low", confidence="medium",
                detail="{} sayfasinda bulundu".format(host_from_url(website) or website),
            ))
        info = resolve_infrastructure(http, host_from_url(response.final_url or website))
        if info:
            geo = info.get("geo") or {}
            result.add(Finding(
                module="deep", title="Bagli alan adi IP adresi",
                value=", ".join(info["addresses"]), url=website,
                severity="medium", confidence="high",
                detail="Alan adi: {} | ISS: {} | ASN: {} | Ulke: {} | Barindirma: {}".format(
                    info["host"], geo.get("isp") or "-", geo.get("as") or "-",
                    geo.get("country") or "-", "evet" if geo.get("hosting") else "hayir"),
                extra=info,
            ))

    for email, source in emails.items():
        result.add(Finding(
            module="deep", title="E-posta bulundu",
            value=email, url=source, severity="high", confidence="high",
            detail="Kaynak: {}".format(source),
        ))
    for number, reason in phones.items():
        result.add(Finding(
            module="deep", title="Telefon bulundu",
            value=number, url="", severity="high", confidence="medium",
            detail="Bulunma bicimi: {}".format(reason),
        ))

    result.meta.update({
        "hesap_sayisi": len(found_checks),
        "eposta_sayisi": len(emails),
        "telefon_sayisi": len(phones),
        "epostalar": sorted(emails),
        "telefonlar": sorted(phones),
    })
    return result.finish()


def run(http: Http, username: str, tags: Optional[List[str]] = None, progress=None) -> Result:
    """Kullanici adini platformlarda arar ve bulunan hesaplari detaylandirir."""
    result = Result(module="deep", target=username)
    username = normalize_username(username)
    if not username:
        result.error("kullanici adi bos")
        return result.finish()

    from .usernames import check_platform

    targets = get_platforms(tags)
    checks = http.map(targets, lambda item: check_platform(http, item, username))
    found = [item for item in checks
             if isinstance(item, dict) and item.get("state") == "found"]
    result.meta = {
        "platform_sayisi": len(targets),
        "bulunan_profil": len(found),
        "engellenen_platform": len([item for item in checks
                                    if isinstance(item, dict) and item.get("state") == "blocked"]),
    }
    return enrich(http, username, found, result=result, progress=progress)
