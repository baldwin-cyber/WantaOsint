"""E-posta istihbarati.

Kural: alan adi kayitlari (MX, SPF, DMARC, NS) adresin KENDISI hakkinda degil,
saglayicisi hakkinda bilgidir; bu yuzden "Alan adi:" onekiyle ve kind="info"
olarak yazilir. Tabloya sorgu/link uretilmez; arama motorlarinda gercekten
arama yapilir ve yalnizca adresin sonuc metninde gectigi sayfalar bulgu olur.
"""

from __future__ import annotations

import hashlib
from typing import List

from ..core import dnsutil
from ..core.data import DISPOSABLE_DOMAINS, FREE_MAIL_PROVIDERS, MX_PROVIDERS, ROLE_ADDRESSES
from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import is_email, mentions_text, split_email
from .search import search_all


def gravatar_hash(email: str) -> str:
    return hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()


def build_queries(email: str, local: str) -> List[tuple]:
    return [
        ("Genel", '"{0}"'.format(email)),
        ("Sizinti", '"{0}" (site:pastebin.com OR site:hastebin.com OR site:rentry.io OR site:ghostbin.com)'.format(email)),
        ("Belge", '"{0}" (filetype:pdf OR filetype:doc OR filetype:xls OR filetype:csv)'.format(email)),
        ("Kullanici adi", '"{0}" "@{1}"'.format(local, email.split("@")[-1])),
    ]


def run(http: Http, email: str, search_enabled: bool = True, progress=None) -> Result:
    result = Result(module="email", target=email)
    email = (email or "").strip()
    if not email:
        result.error("e-posta adresi bos")
        return result.finish()

    local, domain = split_email(email)
    valid = is_email(email)
    result.add(
        Finding(
            module="email",
            title="Adres bicimi",
            value=email,
            severity="info" if valid else "medium",
            confidence="high",
            detail="Gecerli bicim" if valid else "Gecerli bir e-posta adresi bicimi degil",
            kind="info",
        )
    )
    if not valid or not domain:
        result.finish()
        return result

    # --- alan adi kayitlari (adres degil, saglayici hakkinda) --------------
    mx = dnsutil.mx_records(domain)
    a_records = dnsutil.query(domain, "A")
    aaaa = dnsutil.query(domain, "AAAA")
    ns = dnsutil.nameservers(domain)
    txt = dnsutil.txt_records(domain)
    dmarc = dnsutil.txt_records("_dmarc." + domain)

    if mx:
        provider = "Bilinmiyor"
        for host in [item[1] for item in mx]:
            for key, label in MX_PROVIDERS.items():
                if key in host:
                    provider = label
                    break
        result.add(
            Finding(
                module="email",
                title="Alan adi: MX kayitlari ({})".format(len(mx)),
                value=", ".join(host for _, host in mx[:6]),
                severity="info",
                confidence="high",
                detail="Saglayici tahmini: {} | Bu adresin degil, {} alan adinin kaydidir".format(
                    provider, domain),
                extra={"mx": [{"priority": p, "host": h} for p, h in mx]},
                kind="info",
            )
        )
    else:
        result.add(
            Finding(
                module="email",
                title="Alan adi: MX kaydi yok",
                value=domain,
                severity="medium",
                confidence="medium",
                detail="Alan adi mail gondermiyor olabilir veya DNS erisimi engelli olabilir",
                kind="info",
            )
        )

    if a_records or aaaa:
        result.add(
            Finding(
                module="email",
                title="Alan adi: IP kayitlari",
                value=", ".join((a_records + aaaa)[:6]),
                severity="info",
                confidence="high",
                detail="A: {} | AAAA: {} | {} alan adina ait".format(
                    len(a_records), len(aaaa), domain),
                kind="info",
            )
        )

    if ns:
        result.add(
            Finding(
                module="email",
                title="Alan adi: yetkili DNS sunuculari",
                value=", ".join(ns[:6]),
                severity="info",
                confidence="high",
                kind="info",
            )
        )

    spf = [item for item in txt if item.lower().startswith("v=spf1")]
    result.add(
        Finding(
            module="email",
            title="Alan adi: SPF kaydi" if spf else "Alan adi: SPF kaydi yok",
            value=spf[0][:300] if spf else domain,
            severity="info" if spf else "low",
            confidence="high" if spf else "medium",
            detail="SPF mevcut, spoofing'e karsi temel koruma aktif" if spf
            else "TXT kayitlarinda v=spf1 bulunamadi",
            kind="info",
        )
    )

    dmarc_policy = [item for item in dmarc if "v=DMARC" in item]
    result.add(
        Finding(
            module="email",
            title="Alan adi: DMARC kaydi" if dmarc_policy else "Alan adi: DMARC kaydi yok",
            value=dmarc_policy[0][:300] if dmarc_policy else "_dmarc." + domain,
            severity="info" if dmarc_policy else "low",
            confidence="high" if dmarc_policy else "medium",
            kind="info",
        )
    )

    # --- saglayici / tip --------------------------------------------------
    if domain in FREE_MAIL_PROVIDERS:
        result.add(
            Finding(
                module="email",
                title="Ucretsiz e-posta saglayicisi",
                value="{} - {}".format(domain, FREE_MAIL_PROVIDERS[domain]),
                severity="info",
                confidence="high",
                detail="Kisisel veri koruma acisindan kritik kisisel iletisim icin uygun degil",
                kind="info",
            )
        )
    if domain in DISPOSABLE_DOMAINS:
        result.add(
            Finding(
                module="email",
                title="Tek kullanimlik (disposable) e-posta",
                value=domain,
                severity="high",
                confidence="high",
                detail="Gecici adres servisi, kalici kimlik ispiti icin uygun degil",
            )
        )
    if local in ROLE_ADDRESSES:
        result.add(
            Finding(
                module="email",
                title="Rol tabanli adres",
                value=local,
                severity="info",
                confidence="high",
                detail="Kisiye ozel degil, kurumsal/genel adres ({})".format(local),
                kind="info",
            )
        )

    # --- Gravatar (gercek profil verisi) ----------------------------------
    digest = gravatar_hash(email)
    response = http.get("https://gravatar.com/{}.json".format(digest))
    entry = None
    if response.ok and isinstance(response.json_data, dict):
        entries = response.json_data.get("entry") or []
        if entries:
            entry = entries[0]
    if entry:
        details = []
        if entry.get("displayName"):
            details.append("ad: {}".format(entry.get("displayName")))
        if entry.get("currentLocation") or entry.get("location"):
            details.append("konum: {}".format(entry.get("currentLocation") or entry.get("location")))
        if entry.get("aboutMe"):
            details.append("hakkinda: {}".format(str(entry.get("aboutMe"))[:160]))
        for account in (entry.get("accounts") or [])[:8]:
            if account.get("url"):
                details.append("{}: {}".format(account.get("shortname") or account.get("domain"),
                                               account.get("url")))
        result.add(
            Finding(
                module="email",
                title="Gravatar profili bulundu",
                value="https://gravatar.com/{}".format(digest),
                url="https://gravatar.com/{}".format(digest),
                severity="medium",
                confidence="high",
                detail=" | ".join(details) if details else "profil mevcut",
                extra={"gravatar": entry},
            )
        )

    # --- gercek web aramasi ------------------------------------------------
    queries = build_queries(email, local)
    result.meta = {
        "e_posta": email,
        "alan_adi": domain,
        "local_part": local,
        "mx_sayisi": len(mx),
        "gravatar_hash": digest,
        "gravatar_var": bool(entry),
        "sorgular": [query for _label, query in queries],
    }

    if search_enabled:
        if progress:
            try:
                progress("E-posta web'de araniyor ({} sorgu, paralel)".format(len(queries)))
            except Exception:
                pass
        batches = http.map(queries, lambda item: search_all(http, item[1], ["DuckDuckGo", "Bing"], 10))
        seen = set()
        for (label, _query), rows in zip(queries, batches):
            if isinstance(rows, Exception):
                result.error("arama hatasi ({}): {}".format(label, rows))
                continue
            for row in rows:
                blob = "{} {} {}".format(row.get("title", ""), row.get("snippet", ""), row.get("url", ""))
                if not mentions_text(blob, email):
                    continue
                url = row.get("url") or ""
                if not url or url in seen:
                    continue
                seen.add(url)
                result.add(
                    Finding(
                        module="email",
                        title="Adresin gectigi sayfa ({})".format(label),
                        value=(row.get("title") or url)[:200],
                        url=url,
                        severity="low",
                        confidence="high",
                        detail="Adres sayfa metninde dogrulandi | Motor: {}".format(row.get("engine", "?")),
                    )
                )
        result.meta["dogrulanmis_sayfa"] = len(seen)

    result.finish()
    return result
