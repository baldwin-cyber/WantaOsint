"""E-posta istihbarati: DNS/MX, SPF, DMARC, Gravatar, disposable, rol analizi."""

from __future__ import annotations

import hashlib
from typing import List

from ..core import dnsutil
from ..core.data import DISPOSABLE_DOMAINS, FREE_MAIL_PROVIDERS, MX_PROVIDERS, ROLE_ADDRESSES
from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import is_email, split_email


def gravatar_hash(email: str) -> str:
    return hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()


def run(http: Http, email: str) -> Result:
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
        )
    )
    if not valid or not domain:
        result.finish()
        return result

    # --- kayitlar --------------------------------------------------------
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
                title="MX kayitlari ({})".format(len(mx)),
                value=", ".join(host for _, host in mx[:6]),
                severity="info",
                confidence="high",
                detail="Saglayici tahmini: {}".format(provider),
                extra={"mx": [{"priority": p, "host": h} for p, h in mx]},
            )
        )
    else:
        result.add(
            Finding(
                module="email",
                title="MX kaydi bulunamadi",
                value=domain,
                severity="medium",
                confidence="medium",
                detail="Alan adi mail gondermiyor olabilir veya DNS erisimi engelli olabilir",
            )
        )

    if a_records or aaaa:
        result.add(
            Finding(
                module="email",
                title="Alan adi IP kayitlari",
                value=", ".join(a_records + aaaa),
                severity="low",
                confidence="high",
                detail="A: {} | AAAA: {}".format(len(a_records), len(aaaa)),
            )
        )

    if ns:
        result.add(
            Finding(
                module="email",
                title="Yetkili DNS sunuculari",
                value=", ".join(ns[:6]),
                severity="info",
                confidence="high",
            )
        )

    spf = [item for item in txt if item.lower().startswith("v=spf1")]
    if spf:
        result.add(
            Finding(
                module="email",
                title="SPF kaydi",
                value=spf[0][:300],
                severity="info",
                confidence="high",
                detail="SPF mevcut, spoofing'e karsi temel koruma aktif",
            )
        )
    else:
        result.add(
            Finding(
                module="email",
                title="SPF kaydi yok",
                value=domain,
                severity="low",
                confidence="medium",
                detail="TXT kayitlarinda v=spf1 bulunamadi",
            )
        )

    dmarc_policy = [item for item in dmarc if "v=DMARC" in item]
    if dmarc_policy:
        result.add(
            Finding(
                module="email",
                title="DMARC kaydi",
                value=dmarc_policy[0][:300],
                severity="info",
                confidence="high",
            )
        )
    else:
        result.add(
            Finding(
                module="email",
                title="DMARC kaydi yok",
                value="_dmarc.{}".format(domain),
                severity="low",
                confidence="medium",
            )
        )

    # --- saglayici / tip -------------------------------------------------
    if domain in FREE_MAIL_PROVIDERS:
        result.add(
            Finding(
                module="email",
                title="Ucretsiz e-posta saglayicisi",
                value="{} - {}".format(domain, FREE_MAIL_PROVIDERS[domain]),
                severity="info",
                confidence="high",
                detail="Kisisel veri koruma acisindan kritik kisisel iletisim icin uygun degil",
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
                detail="Gecici adres servisi, kalici kimlik ispat icin uygun degil",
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
            )
        )

    # --- Gravatar --------------------------------------------------------
    digest = gravatar_hash(email)
    gravatar_url = "https://gravatar.com/{}.json".format(digest)
    response = http.get(gravatar_url)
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
        accounts = entry.get("accounts") or []
        for account in accounts[:6]:
            if account.get("url"):
                details.append("{}: {}".format(account.get("shortname") or account.get("domain"), account.get("url")))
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
    else:
        result.add(
            Finding(
                module="email",
                title="Gravatar profili yok",
                value=digest,
                severity="info",
                confidence="medium",
                detail="Hash: {} (https://www.gravatar.com/avatar/{})".format(digest, digest),
            )
        )

    # --- kesif linkleri --------------------------------------------------
    queries = [
        ("Sizinti arama", '"{0}" (pastebin OR hastebin OR ghostbin OR rentry OR controlc)'.format(email)),
        ("Belge arama", '"{0}" (filetype:xls OR filetype:xlsx OR filetype:csv OR filetype:pdf OR filetype:doc)'.format(email)),
        ("Kullanici adi", '"{0}" "@{1}"'.format(local, domain)),
    ]
    for label, query in queries:
        result.add(
            Finding(
                module="email",
                title="Arama motoru kesfi: {}".format(label),
                value=query,
                url="https://www.google.com/search?q=" + query.replace(" ", "+").replace('"', "%22"),
                severity="info",
                confidence="medium",
                detail="Taramali adres adresi: {}".format(query),
            )
        )

    result.meta = {
        "e_posta": email,
        "alan_adi": domain,
        "local_part": local,
        "mx_sayisi": len(mx),
        "gravatar_hash": digest,
    }
    result.finish()
    return result
