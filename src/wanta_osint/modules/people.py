"""Wikidata + Wikipedia: isimden kisi aramasi.

Wikidata yapisal veri tabanidir; bir kisinin dogum tarihi, meslegi, uyrugu,
resmi web sitesi ve sosyal medya hesaplari gibi dogrulanmis alanlarini tutar.
Wikipedia ise kisinin hangi dillerde ansiklopedi maddesi oldugunu gosterir.

Kural: yalnizca API'nin dondurdugu alanlar raporlanir. Isim benzerligi olan
farkli kisiler karistirilmaz; her kayit kendi kimligi (Q numarasi) ile yazilir.
Servis yanit vermezse "bulunamadi" DENMEZ; hata olarak raporlanir.

Not: Wikimedia, tarayici User-Agent'i ile gelen istekleri reddedebilir. Bu
yuzden acik kimlikli ozel bir User-Agent kullanilir.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional
from urllib.parse import quote

from ..core.findings import Finding, Result
from ..core.net import Http, derive_client

HEADERS = {
    "User-Agent": "wanta-osint/1.3 (acik kaynak OSINT araci; "
                  "https://github.com/baldwin-cyber/WantaOsint)",
    "Accept": "application/json",
}

WD_SEARCH = ("https://www.wikidata.org/w/api.php?action=wbsearchentities&search={q}"
             "&language={lang}&uselang={lang}&format=json&limit=12&type=item")
WD_ENTITIES = ("https://www.wikidata.org/w/api.php?action=wbgetentities&ids={ids}"
               "&format=json&props=labels|descriptions|claims&languages=tr|en")
WP_SEARCH = ("https://{lang}.wikipedia.org/w/api.php?action=query&list=search"
             "&srsearch={q}&format=json&srlimit=10")

PROPS = {
    "P569": "Dogum tarihi",
    "P570": "Olum tarihi",
    "P106": "Meslek",
    "P27": "Uyruk",
    "P856": "Resmi web sitesi",
    "P2037": "GitHub hesabi",
    "P2002": "X (Twitter) hesabi",
    "P2013": "Facebook hesabi",
    "P2397": "YouTube kanali",
    "P3417": "Quora hesabi",
    "P108": "Calistigi kurum",
    "P69": "Egitim",
}

TIME_RE = re.compile(r"^([+-]?\d{4})-(\d{2})-(\d{2})")


def _claim_values(claims: dict, prop: str) -> List[object]:
    values: List[object] = []
    for statement in (claims.get(prop) or []):
        if not isinstance(statement, dict):
            continue
        if statement.get("rank") == "deprecated":
            continue
        datavalue = ((statement.get("mainsnak") or {}).get("datavalue") or {})
        value = datavalue.get("value")
        if value is None:
            continue
        if isinstance(value, dict) and "time" in value:
            match = TIME_RE.match(str(value["time"]))
            values.append("{}-{}-{}".format(match.group(1).lstrip("+"), match.group(2), match.group(3))
                          if match else str(value["time"]))
        elif isinstance(value, dict) and "id" in value:
            values.append(str(value["id"]))
        elif isinstance(value, str):
            values.append(value)
    return values


def _label(data: dict, entity_id: str) -> str:
    entity = (data.get("entities") or {}).get(entity_id) or {}
    labels = entity.get("labels") or {}
    for language in ("tr", "en"):
        item = labels.get(language)
        if isinstance(item, dict) and item.get("value"):
            return str(item["value"])
    return entity_id


def run(http: Http, target: str, limit: int = 5, progress=None) -> Result:
    result = Result(module="people", target=target)
    query = (target or "").strip()
    if not query:
        result.error("isim bos")
        return result.finish()

    client = derive_client(http, timeout=25, retries=1)
    entries: List[dict] = []
    search_error = ""
    try:
        for language in ("tr", "en"):
            response = client.cached_get(WD_SEARCH.format(q=quote(query), lang=language),
                                         namespace="wikidata", timeout=25, headers=HEADERS)
            if response.ok and isinstance(response.json_data, dict):
                found = [item for item in (response.json_data.get("search") or [])
                         if isinstance(item, dict)]
                if found:
                    entries = found
                    break
            else:
                search_error = "Wikidata aramasi yanit vermedi (HTTP {})".format(response.status)
    finally:
        client.close()

    if not entries:
        if search_error:
            result.error(search_error)
            result.add(
                Finding(
                    module="people",
                    title="Wikidata aramasi yapilamadi",
                    value=query,
                    severity="info",
                    confidence="high",
                    detail="Servis yanit vermedi; kisi bulunmadigi anlamina gelmez",
                    kind="info",
                )
            )
        else:
            result.add(
                Finding(
                    module="people",
                    title="Wikidata kaydi bulunamadi",
                    value=query,
                    severity="info",
                    confidence="medium",
                    detail="Bu isimle eslesen bir Wikidata varligi donmedi",
                    kind="info",
                )
            )
    else:
        entity_ids = [str(item.get("id")) for item in entries[:limit] if item.get("id")]
        data: dict = {}
        try:
            detail = client.cached_get(WD_ENTITIES.format(ids="|".join(entity_ids)),
                                       namespace="wikidata", timeout=30, headers=HEADERS)
            if detail.ok and isinstance(detail.json_data, dict):
                data = detail.json_data
        except Exception as exc:
            result.error("Wikidata ayrinti hatasi: {}".format(exc))
        finally:
            client.close()

        item_ids: List[str] = []
        for entity_id in entity_ids:
            claims = ((data.get("entities") or {}).get(entity_id) or {}).get("claims") or {}
            for prop in ("P106", "P27", "P108", "P69"):
                for value in _claim_values(claims, prop):
                    if isinstance(value, str) and value.startswith("Q"):
                        item_ids.append(value)
        labels: Dict[str, str] = {}
        unique_ids = sorted(set(item_ids))[:25]
        if unique_ids:
            try:
                extra = client.cached_get(WD_ENTITIES.format(ids="|".join(unique_ids)),
                                          namespace="wikidata", timeout=30, headers=HEADERS)
                if extra.ok and isinstance(extra.json_data, dict):
                    for entity_id in unique_ids:
                        labels[entity_id] = _label(extra.json_data, entity_id)
            except Exception as exc:
                result.error("Wikidata etiket hatasi: {}".format(exc))
            finally:
                client.close()

        for item in entries[:limit]:
            entity_id = str(item.get("id") or "")
            label = str(item.get("label") or "")
            description = str(item.get("description") or "")
            url = "https://www.wikidata.org/wiki/{}".format(entity_id)
            claims = ((data.get("entities") or {}).get(entity_id) or {}).get("claims") or {}

            result.add(
                Finding(
                    module="people",
                    title="Wikidata varligi: {}".format(label or entity_id),
                    value="{} ({})".format(label or entity_id, entity_id),
                    url=url,
                    severity="info",
                    confidence="medium",
                    detail="Aciklama: {}".format(description or "-"),
                )
            )
            for prop, title in PROPS.items():
                values = _claim_values(claims, prop)
                if not values:
                    continue
                rendered = []
                for value in values[:6]:
                    if isinstance(value, str) and value.startswith("Q"):
                        rendered.append(labels.get(value, value))
                    else:
                        rendered.append(str(value))
                if prop == "P856":
                    for link in rendered[:3]:
                        result.add(
                            Finding(
                                module="people",
                                title="{}: {}".format(title, label),
                                value=str(link),
                                url=str(link),
                                severity="low",
                                confidence="high",
                                detail="Wikidata {} kaydinda bildirilen resmi site".format(entity_id),
                            )
                        )
                    continue
                result.add(
                    Finding(
                        module="people",
                        title="{}: {}".format(title, label),
                        value=", ".join(rendered)[:300],
                        url=url,
                        severity="info",
                        confidence="medium",
                        detail="Wikidata {} kaydi".format(entity_id),
                    )
                )

    for language in ("tr", "en"):
        try:
            wiki = client.cached_get(WP_SEARCH.format(lang=language, q=quote(query)),
                                     namespace="wikipedia", timeout=25, headers=HEADERS)
        except Exception as exc:
            result.error("Wikipedia ({}) hatasi: {}".format(language, exc))
            continue
        finally:
            client.close()
        if not wiki.ok or not isinstance(wiki.json_data, dict):
            continue
        hits = ((wiki.json_data.get("query") or {}).get("search") or [])
        titles = [str(item.get("title")) for item in hits if isinstance(item, dict) and item.get("title")]
        if not titles:
            continue
        result.add(
            Finding(
                module="people",
                title="Wikipedia maddeleri ({})".format(language.upper()),
                value=", ".join(titles[:10]),
                url="https://{}.wikipedia.org/wiki/{}".format(
                    language, quote(titles[0].replace(" ", "_"))),
                severity="info",
                confidence="high",
                detail="{} adet eslesen madde".format(len(titles)),
            )
        )

    result.meta = {"sorgu": query, "varlik_sayisi": len(entries)}
    result.finish()
    return result
