"""Telegram: herkese acik kanal, grup ve kullanici sayfalari.

Telegram'in web onizlemesi (t.me/s/) giris gerektirmeden kanal basligini,
abone sayaclarini, aciklamasini ve son mesajlarini gosterir. Kullanici ve bot
sayfalari (t.me/) yalnizca profil basligi doluysa dogrulanmis sayilir.

Kural: sayfa her adres icin benzer bir govde doner; bu yuzden "sayfada kullanici
adi geciyor" yeterli DEGILDIR. Dogrulama icin ya kanal bilgisindeki @adres ya da
mesajlarin data-post degeri hedefle eslesmelidir.
"""

from __future__ import annotations

import re
from typing import List, Optional

from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import normalize_username

PREVIEW = "https://t.me/s/{}"
PROFILE = "https://t.me/{}"

try:
    from bs4 import BeautifulSoup  # type: ignore

    HAVE_BS4 = True
except Exception:  # pragma: no cover
    HAVE_BS4 = False


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "")).strip()


def _parse(markup: str, handle: str) -> dict:
    data = {
        "baslik": "", "kullanici_adi": "", "aciklama": "", "sayaclar": {},
        "mesajlar": [], "dogrulanmis": False, "tur": "",
    }
    if not markup:
        return data

    if HAVE_BS4:
        soup = BeautifulSoup(markup, "html.parser")
        title = soup.find(class_="tgme_channel_info_header_title") or soup.find(class_="tgme_page_title")
        if title is not None:
            data["baslik"] = _clean(title.get_text())
        username = soup.find(class_="tgme_channel_info_header_username")
        if username is not None:
            data["kullanici_adi"] = _clean(username.get_text())
        description = (soup.find(class_="tgme_channel_info_description")
                       or soup.find(class_="tgme_page_description"))
        if description is not None:
            data["aciklama"] = _clean(description.get_text())
        for counter in soup.select("div.tgme_channel_info_counter"):
            value = counter.find(class_="counter_value")
            kind = counter.find(class_="counter_type")
            if value is not None and kind is not None:
                data["sayaclar"][_clean(kind.get_text())] = _clean(value.get_text())
        for block in soup.select("div.tgme_widget_message")[:10]:
            post = str(block.get("data-post") or "")
            text_block = block.find(class_="tgme_widget_message_text")
            time_tag = block.find("time", attrs={"datetime": True})
            data["mesajlar"].append({
                "metin": _clean(text_block.get_text())[:280] if text_block is not None else "",
                "tarih": str(time_tag.get("datetime")) if time_tag is not None else "",
                "url": "https://t.me/{}".format(post) if post else "",
                "post": post,
            })
    else:
        title = re.search(r'tgme_channel_info_header_title[^>]*>(.*?)</div>', markup, re.S)
        if not title:
            title = re.search(r'tgme_page_title[^>]*>(.*?)</div>', markup, re.S)
        if title:
            data["baslik"] = _clean(re.sub(r"<[^>]+>", " ", title.group(1)))
        username = re.search(r'tgme_channel_info_header_username[^>]*>(.*?)</div>', markup, re.S)
        if username:
            data["kullanici_adi"] = _clean(re.sub(r"<[^>]+>", " ", username.group(1)))
        for match in re.finditer(r'data-post="([^"]+)"', markup):
            post = match.group(1)
            data["mesajlar"].append({
                "metin": "", "tarih": "",
                "url": "https://t.me/{}".format(post), "post": post,
            })
            if len(data["mesajlar"]) >= 10:
                break

    lowered_handle = handle.lower()
    if data["kullanici_adi"] and lowered_handle in data["kullanici_adi"].lower():
        data["dogrulanmis"] = True
    for message in data["mesajlar"]:
        if message["post"].lower().startswith(lowered_handle + "/"):
            data["dogrulanmis"] = True
            break

    if data["mesajlar"] or "subscribers" in data["sayaclar"]:
        data["tur"] = "kanal"
    elif data["sayaclar"]:
        data["tur"] = "grup / kanal"
    elif data["baslik"]:
        data["tur"] = "kullanici / bot"
    return data


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="telegram", target=target)
    handle = normalize_username(target)
    if not handle:
        result.error("kullanici adi bos")
        return result.finish()
    if not re.fullmatch(r"[a-z0-9_]{4,32}", handle):
        result.error("Gecersiz Telegram kullanici adi formati: {}".format(handle))
        return result.finish()

    preview = http.cached_get(PREVIEW.format(handle), namespace="telegram", timeout=20)
    data = _parse(preview.text if preview.ok else "", handle)

    if not data["dogrulanmis"]:
        profile = http.cached_get(PROFILE.format(handle), namespace="telegram", timeout=20)
        profile_data = _parse(profile.text if profile.ok else "", handle)
        if profile_data["baslik"]:
            data = profile_data
            data["dogrulanmis"] = True
            data["tur"] = data["tur"] or "kullanici / bot"

    if not data["dogrulanmis"]:
        detail = "Herkese acik onizleme bu ad icin kanal bilgisi ya da mesaj dondurmedi; " \
                 "hesap gizli, kapali grup ya da yok olabilir"
        if preview.status == 0:
            result.error("Telegram yanit vermedi: {}".format(preview.error or "zaman asimi"))
            detail = "Telegram sunucusuna ulasilamadi; sonuc bilinmiyor"
        result.add(
            Finding(
                module="telegram",
                title="Telegram sayfasi dogrulanamadi",
                value="@{}".format(handle),
                url=PROFILE.format(handle),
                severity="info",
                confidence="medium",
                detail=detail,
                kind="info",
            )
        )
        return result.finish()

    result.add(
        Finding(
            module="telegram",
            title="Telegram hesabi bulundu",
            value="@{}".format(handle),
            url=PROFILE.format(handle),
            severity="low",
            confidence="high",
            detail="Tur: {}".format(data["tur"] or "belirsiz"),
        )
    )
    if data["baslik"]:
        result.add(
            Finding(
                module="telegram",
                title="Telegram basligi",
                value=data["baslik"][:200],
                url=PROFILE.format(handle),
                severity="info",
                confidence="high",
                detail="Sayfada gosterilen ad",
            )
        )
    if data["aciklama"]:
        result.add(
            Finding(
                module="telegram",
                title="Telegram aciklamasi",
                value=data["aciklama"][:400],
                url=PROFILE.format(handle),
                severity="info",
                confidence="high",
                detail="Kanal / hesap aciklamasi",
            )
        )
    if data["sayaclar"]:
        result.add(
            Finding(
                module="telegram",
                title="Telegram sayaclari",
                value=", ".join("{}: {}".format(kind, value)
                                for kind, value in sorted(data["sayaclar"].items())),
                severity="info",
                confidence="high",
                detail="Kanal bilgisinde gosterilen sayaclar",
                extra={"sayaclar": data["sayaclar"]},
            )
        )
    for message in data["mesajlar"][:6]:
        if not message["url"]:
            continue
        result.add(
            Finding(
                module="telegram",
                title="Telegram mesaji {}".format(message["tarih"][:10]),
                value=message["metin"][:250] or "(gorsel / dosya / video)",
                url=message["url"],
                severity="info",
                confidence="high",
                detail="Herkese acik son mesajlar",
            )
        )

    result.meta = {
        "kullanici_adi": handle,
        "tur": data["tur"],
        "mesaj_sayisi": len(data["mesajlar"]),
        "sayaclar": data["sayaclar"],
    }
    result.finish()
    return result
