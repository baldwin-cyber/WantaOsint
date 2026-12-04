"""Dork uretici: Google / Bing / DuckDuckGo icin hazir arama sorgulari."""

from __future__ import annotations

from typing import List, Tuple

from ..core.findings import Finding, Result

DORK_TEMPLATES: List[Tuple[str, str, str]] = [
    ("Login sayfalari", 'site:{target} (inurl:login OR inurl:signin OR inurl:admin OR intitle:login)', "Bilgi"),
    ("Yonetim paneli", 'site:{target} (inurl:admin OR inurl:panel OR inurl:cpanel OR inurl:wp-admin OR inurl:manager)', "Bilgi"),
    ("Dosya dizini", 'site:{target} (inurl:backup OR inurl:bak OR inurl:old OR inurl:temp OR inurl:config)', "Dusuk"),
    ("Hata sayfalari", 'site:{target} (inurl:error OR intitle:"Error" OR intitle:"Not Found" OR intitle:"Debug")', "Bilgi"),
    ("Sifre gizli dosya", 'site:{target} (filetype:env OR filetype:sql OR filetype:bak OR intitle:"secret")', "Yuksek"),
    ("Sertifika / anahtar", 'site:{target} (filetype:pem OR filetype:key OR filetype:p12 OR intitle:"private key")', "Yuksek"),
    ("E-posta adresleri", 'site:{target} "@{target}"', "Bilgi"),
    ("Personel sayfalari", 'site:{target} (inurl:team OR inurl:ekip OR inurl:people OR inurl:personel OR intitle:"about us")', "Bilgi"),
    ("Hikaye / blog", 'site:{target} (inurl:blog OR inurl:news OR inurl:haber OR inurl:duyuru)', "Bilgi"),
    ("Belgeler", 'site:{target} (filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx)', "Bilgi"),
    ("Sunucu cevrimici", 'site:{target} -inurl:www -inurl:shop -inurl:blog', "Bilgi"),
    ("API uc noktalari", 'site:{target} (inurl:api OR inurl:rest OR inurl:v1 OR inurl:v2 OR inurl:swagger)', "Dusuk"),
    ("Kod deposu izleri", 'site:{target} (inurl:git OR inurl:.git OR inurl:github OR inurl:gitlab)', "Dusuk"),
    ("Yorum / inceleme", 'site:{target} (inurl:yorum OR inurl:review OR inurl:comment OR inurl:opinions)', "Bilgi"),
    ("Fiyatlandirma", 'site:{target} (inurl:fiyat OR inurl:pricing OR inurl:price OR inurl:urun)', "Bilgi"),
    ("Bayilik / iletisim", 'site:{target} (inurl:iletisim OR inurl:contact OR inurl:destek)', "Bilgi"),
    ("Teknoloji izleri", 'site:{target} (inurl:wp-content OR inurl:plugins OR inurl:themes OR inurl:static)', "Bilgi"),
    ("Subdomain", 'site:*.{target}', "Bilgi"),
    ("Arsiv kopyalari", 'site:web.archive.org/web/*/{target}', "Bilgi"),
    ("Ayni alan adi", 'site:{target} -site:www.{target}', "Bilgi"),
    ("Belge sizdirma", 'site:{target} (intitle:"confidential" OR intitle:"gizli" OR intitle:"internal")', "Dusuk"),
    ("Kullanici adi", '"{target}" (inurl:profile OR inurl:user OR intitle:profile)', "Bilgi"),
    ("Kisi e-posta", '"{target}" "@gmail.com" OR "{target}" "@yahoo.com"', "Bilgi"),
    ("Istihbarat toplama", '"{target}" (inurl:board OR inurl:forum OR inurl:community OR inurl:discord OR inurl:telegram)', "Bilgi"),
    ("Kaynak kodu", '"{target}" (github OR gitlab OR bitbucket) filename:.*', "Bilgi"),
    ("Sizdirma deposu", '"{target}" (site:pastebin.com OR site:hastebin.com OR site:ghostbin.com OR site:rentry.io)', "Yuksek"),
    ("Sifre sizdirma", '"{target}" (filetype:sql OR filetype:dbf OR intitle:"password" OR intitle:"sifre")', "Yuksek"),
    ("Is ilani", '"{target}" (inurl:jobs OR inurl:careers OR inurl:ik OR intitle:"we are hiring")', "Bilgi"),
    ("Gizli dizinler", 'site:{target} (inurl:private OR inurl:internal OR inurl:intranet OR inurl:test)', "Dusuk"),
    ("Eski surumler", 'site:{target} (inurl:v1 OR inurl:old OR inurl:2018 OR inurl:2019 OR inurl:2020)', "Dusuk"),
    ("Sorgu sayfalari", 'site:{target} (inurl:search OR inurl:arama OR inurl:sorgu OR inurl:query)', "Bilgi"),
    ("Cerez / izleme", 'site:{target} (inurl:track OR inurl:pixel OR inurl:gtm OR inurl:analytics)', "Bilgi"),
]

ENGINES = {
    "Google": "https://www.google.com/search?q={query}",
    "Bing": "https://www.bing.com/search?q={query}",
    "DuckDuckGo": "https://duckduckgo.com/?q={query}",
}


def build_dorks(target: str, engines: List[str] = None) -> List[dict]:
    target = (target or "").strip().lower()
    if target.startswith("http://") or target.startswith("https://"):
        target = target.split("//", 1)[-1].split("/", 1)[0]
    engines = engines or list(ENGINES)
    rows = []
    for label, template, severity in DORK_TEMPLATES:
        query = template.format(target=target)
        for engine in engines:
            rows.append(
                {
                    "label": label,
                    "severity": severity,
                    "engine": engine,
                    "query": query,
                    "url": ENGINES.get(engine, ENGINES["Google"]).format(query=_encode(query)),
                }
            )
    return rows


def _encode(query: str) -> str:
    out = []
    for char in query:
        if char.isalnum() or char in "-_.~/":
            out.append(char)
        elif char == " ":
            out.append("+")
        else:
            out.append("%{:02X}".format(ord(char)))
    return "".join(out)


def run(http, target: str, engines: List[str] = None) -> Result:
    result = Result(module="dorks", target=target)
    rows = build_dorks(target, engines)
    if not rows:
        result.error("hedef bos")
        return result.finish()
    for row in rows:
        severity = row["severity"].lower()
        severity = {"yuksek": "high", "dusuk": "low", "bilgi": "info"}.get(severity, severity)
        result.add(
            Finding(
                module="dorks",
                title="{} [{}]".format(row["label"], row["engine"]),
                value=row["query"],
                url=row["url"],
                severity=severity,
                confidence="medium",
                detail="Sorgu motoru: {} | Bu bir arama sorgusudur, sonuc degildir".format(row["engine"]),
                kind="query",
            )
        )
    result.meta = {"dork_sayisi": len(rows), "motorlar": engines or list(ENGINES)}
    result.finish()
    return result
