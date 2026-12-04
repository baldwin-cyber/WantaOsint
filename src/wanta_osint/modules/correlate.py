"""Hesap eslestirme: ayni kisinin farkli platformlardaki hesaplarini birlestirir.

Uc yontem birlikte kullanilir:
  1. Avatar benzerligi    - profil fotograflari gorsel olarak ayni mi (dHash)
  2. Biyografi benzerligi - biyografi metinleri birbirine ne kadar benziyor
  3. Kullanici adi varyasyonlari - turetilen adlar baska platformlarda bulunuyor mu

Kural: uretilen adaylar TAHMINDIR ve tabloya girmez (sorgu olarak yazilir).
Yalnizca platformda gercekten bulunan hesaplar ve dogrulanmis benzerlikler
bulgu olarak raporlanir.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from ..core import avatar as avatar_core
from ..core import derive, similarity
from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import is_email, meta_value, normalize_username

BIO_THRESHOLD = 0.55
NAME_THRESHOLD = 0.85


def _profiles_from(result: Result) -> List[dict]:
    """usernames.run(deep=True) sonucundaki profil sozluklerini toplar."""
    profiles: List[dict] = []
    for item in result.findings:
        if item.module != "deep":
            continue
        if not str(item.title).endswith("hesap detayi"):
            continue
        extra = item.extra if isinstance(item.extra, dict) else {}
        if not extra:
            continue
        entry = dict(extra)
        entry.setdefault("platform", str(item.title).replace(" hesap detayi", ""))
        entry.setdefault("url", item.url)
        profiles.append(entry)
    return profiles


def _avatar_url(http: Http, profile: dict) -> str:
    for key in ("avatar", "avatar_url", "image", "photo"):
        value = str(profile.get(key) or "")
        if value.startswith("http"):
            return value
    page = str(profile.get("url") or "")
    if not page:
        return ""
    response = http.cached_get(page, namespace="avatar", timeout=15)
    if not response.ok or not response.text:
        return ""
    return meta_value(response.text, "og:image")


def _pairs(items: List[dict]) -> List[tuple]:
    pairs = []
    for index in range(len(items)):
        for other in range(index + 1, len(items)):
            if items[index].get("platform") == items[other].get("platform"):
                continue
            pairs.append((items[index], items[other]))
    return pairs


def _report_profiles(result: Result, profiles: List[dict]) -> None:
    for profile in profiles:
        platform = str(profile.get("platform") or "?")
        url = str(profile.get("url") or "")
        result.add(
            Finding(
                module="correlate",
                title="Eslesen hesap: {}".format(platform),
                value=url or str(profile.get("name") or ""),
                url=url,
                severity="low",
                confidence="high",
                detail="Ad: {} | Konum: {} | Site: {}".format(
                    profile.get("name") or "-", profile.get("location") or "-",
                    profile.get("website") or "-"),
            )
        )


def _report_avatar(result: Result, profiles: List[dict], matches: List[dict]) -> None:
    for match in matches:
        result.add(
            Finding(
                module="correlate",
                title="Ayni profil fotografi: {} ve {}".format(
                    match["a_platform"], match["b_platform"]),
                value="%{} gorsel benzerlik (mesafe {})".format(
                    match["benzerlik"], match["mesafe"]),
                url=match["a_url"],
                severity="high",
                confidence="high",
                detail="Iki platformdaki profil fotograflari neredeyse ayni. "
                       "Bu, ayni kisi olmanin guclu bir gostergesidir. "
                       "Ikinci kaynak: {}".format(match["b_url"]),
                extra=match,
            )
        )


def _report_bio(result: Result, profiles: List[dict]) -> None:
    for left, right in _pairs(profiles):
        left_bio = str(left.get("bio") or "")
        right_bio = str(right.get("bio") or "")
        if len(left_bio) < 12 or len(right_bio) < 12:
            continue
        score = similarity.similarity(left_bio, right_bio)
        if score < BIO_THRESHOLD:
            continue
        result.add(
            Finding(
                module="correlate",
                title="Biyografi benzerligi: {} ve {}".format(
                    left.get("platform"), right.get("platform")),
                value="%{} benzerlik".format(round(score * 100, 1)),
                url=str(left.get("url") or ""),
                severity="medium",
                confidence="medium",
                detail="A: {} | B: {}".format(left_bio[:150], right_bio[:150]),
            )
        )


def _report_name(result: Result, profiles: List[dict]) -> None:
    for left, right in _pairs(profiles):
        left_name = str(left.get("name") or "")
        right_name = str(right.get("name") or "")
        if len(left_name) < 3 or len(right_name) < 3:
            continue
        score = similarity.ratio(left_name, right_name)
        if score < NAME_THRESHOLD:
            continue
        result.add(
            Finding(
                module="correlate",
                title="Ayni gorunen ad: {} ve {}".format(
                    left.get("platform"), right.get("platform")),
                value="{} / {}".format(left_name, right_name),
                url=str(left.get("url") or ""),
                severity="medium",
                confidence="medium",
                detail="Gorunen adlar %{} oraninda eslesiyor".format(round(score * 100, 1)),
            )
        )


def candidates_for(target: str, limit: int = 6) -> List[str]:
    """Hedeften turetilen kullanici adi adaylari (tahmin)."""
    target = (target or "").strip()
    if not target:
        return []
    if is_email(target):
        return derive.from_email(target, limit=limit)
    if " " in target:
        return derive.from_name(target, limit=limit)
    return derive.variants(target, limit=limit)


def run(http: Http, target: str, variants_limit: int = 5, progress=None) -> Result:
    result = Result(module="correlate", target=target)
    target = (target or "").strip()
    if not target:
        result.error("hedef bos")
        return result.finish()

    from . import usernames as usernames_module

    def report(message: str) -> None:
        if progress:
            try:
                progress(message)
            except Exception:
                pass

    candidates = candidates_for(target, limit=variants_limit + 1)
    if not candidates:
        result.error("kullanici adi adayi uretilemedi")
        return result.finish()

    base = normalize_username(candidates[0])
    for candidate in candidates:
        result.add_query("Turetilen kullanici adi adayi", candidate,
                         detail="Tahmin - dogrulanmadi")

    report("Ana hesap taraniyor: {}".format(base))
    primary = usernames_module.run(http, base, deep=True, progress=progress)
    profiles = _profiles_from(primary)

    if profiles:
        _report_profiles(result, profiles)
        entries = []
        for profile in profiles:
            avatar_url = _avatar_url(http, profile)
            if avatar_url:
                entries.append({"platform": profile.get("platform"), "avatar": avatar_url})
        if entries and avatar_core.available():
            report("{} profil fotografi karsilastiriliyor".format(len(entries)))
            outcome = avatar_core.compare(http, entries)
            _report_avatar(result, profiles, outcome.get("eslesmeler") or [])
            result.meta["avatar_karmalari"] = outcome.get("karmalar") or []
        elif entries:
            result.error("Avatar karsilastirmasi atlandi: Pillow yuklu degil")
        _report_bio(result, profiles)
        _report_name(result, profiles)
    else:
        result.add(
            Finding(
                module="correlate",
                title="Ana hesapta profil detayi alinamadi",
                value=base,
                severity="info",
                confidence="medium",
                detail="Hesap bulunamadi ya da platformlar detay okumaya izin vermedi; "
                       "avatar ve biyografi eslestirmesi yapilamadi",
                kind="info",
            )
        )

    extra_hits = 0
    for candidate in candidates[1:variants_limit + 1]:
        report("Varyasyon deneniyor: {}".format(candidate))
        sub = usernames_module.run(http, candidate, deep=False)
        found = [item for item in sub.findings
                 if item.is_real and str(item.title).endswith("hesabi bulundu")]
        if not found:
            continue
        extra_hits += len(found)
        result.add(
            Finding(
                module="correlate",
                title="Varyasyon hesaplari bulundu: {}".format(candidate),
                value=", ".join(str(item.title).replace(" hesabi bulundu", "") for item in found[:12]),
                url=found[0].url,
                severity="medium",
                confidence="high",
                detail="Turetilen ad platformlarda dogrulandi ({} hesap)".format(len(found)),
            )
        )

    if not result.real_findings():
        result.add(
            Finding(
                module="correlate",
                title="Eslestirilecek hesap bulunamadi",
                value=base,
                severity="info",
                confidence="medium",
                detail="{} aday denendi, dogrulanmis eslesme uretilmedi".format(len(candidates)),
                kind="info",
            )
        )

    result.meta.update({
        "adaylar": candidates,
        "profiller": len(profiles),
        "varyasyon_hesabi": extra_hits,
    })
    result.finish()
    return result
