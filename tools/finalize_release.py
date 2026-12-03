"""Release varlik adini duzeltir ve aciklama govdesini gunceller."""

from __future__ import annotations

import os
import sys

import requests

BASE = "https://api.github.com/repos/baldwin-cyber/WantaOsint"

BODY = """## Wanta OSINT v1.0.0

Acik kaynakli, tamamen ucretsiz istihbarat toplama araci (masaustu + Android).

### Varliklar

| Dosya | Aciklama | Boyut |
|---|---|---|
| WantaOsint.exe | Windows masaustu uygulamasi (Tkinter arayuz, 14 sekme) | 26 MB |
| WantaOsint-1.0.0.apk | Android uygulamasi (Kivy arayuz, arm64-v8a + armeabi-v7a) | 36 MB |

### Bu surumde

- Kullanici adi taramasi: 60+ platform (GitHub, Reddit, Steam, TikTok, Telegram, npm, PyPI, Docker Hub, Chess.com, Gravatar)
- E-posta OSINT: MX/A/AAAA, SPF, DMARC, Gravatar profili, disposable ve role-based tespit
- Alan adi: WHOIS, tam DNS seti, TLS sertifika, guvenlik basliklari, CMS parmak izi, subdomain kesfi, yonetim yolu taramasi, favicon hash, acik port taramasi
- IP: cografi konum, ISP/ASN, reverse DNS, proxy/VPN/hosting tespiti, port tarama
- Telefon: bicim, ulke kodu, Turk operator onigi (Turkcell / Vodafone / Turk Telekom)
- Gorsel / Medya: EXIF, GPS konumu, adres cozumleme, MD5/SHA1/SHA256, PDF meta verisi
- Dosya / Hash: karma uretimi, VirusTotal ve abuse.ch sorgulari
- Dork uretici: 32 sablon x 3 arama motoru (Google / Bing / DuckDuckGo)
- Arama: DuckDuckGo, Bing, Google News RSS
- Web arsivi: Wayback CDX gecmis analizi ve kategori tespiti
- GitHub OSINT: profil, depolar, takipciler, gizli dosyalar, commit icinde e-posta arama
- Sizinti: paste siteleri dorklari, HIBP pwned-password API
- Vaka yonetimi (SQLite) ve HTML / CSV / Markdown rapor ciktisi

### Kurulum

- Windows: WantaOsint.exe dosyasini calistirin (Python gerekmez).
- Android: APK dosyasini kurun, "bilinmeyen kaynaklardan yuklemeye" izin verin.
- Kaynak kod: pip install -r requirements.txt  sonra  python launcher.py

Tum bagimliliklar acik kaynaklidir (Requests, dnspython, BeautifulSoup, Pillow, Tkinter, Kivy).
API anahtari zorunlu degildir; VirusTotal ve AbuseIPDB anahtarlari Ayarlar sekmesinden eklenebilir.

### Dogrulama

- EXE: canli ag testleri gecti (IP, e-posta, kullanici adi, arama, arsiv, GitHub modulleri).
- APK: Buildozer ile derlendi, arm64-v8a ve armeabi-v7a hedefleri icin imzalandi.
- Not: APK icerigi dogrulandi (main + wanta_osint paketi + Python 3.11 runtime), fiziksel cihazda test edilmedi.

### Lisans

MIT
"""


def read_token() -> str:
    home = os.path.expanduser("~")
    with open(os.path.join(home, "Desktop", "github_token.txt"), encoding="utf-8") as handle:
        return handle.read().strip()


def main() -> int:
    headers = {
        "Authorization": "Bearer " + read_token(),
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "wanta-osint",
    }
    release = requests.get(BASE + "/releases/tags/v1.0.0", headers=headers, timeout=30).json()
    for asset in release.get("assets", []):
        if asset["name"].endswith(".apk") and asset["name"] != "WantaOsint-1.0.0.apk":
            response = requests.patch(
                BASE + "/releases/assets/" + str(asset["id"]),
                headers=headers,
                json={"name": "WantaOsint-1.0.0.apk"},
                timeout=60,
            )
            print("varlik yeniden adlandirildi:", response.status_code, response.json().get("name"))

    response = requests.patch(
        BASE + "/releases/" + str(release["id"]),
        headers=headers,
        json={"body": BODY},
        timeout=60,
    )
    print("release govdesi guncellendi:", response.status_code)

    release = requests.get(BASE + "/releases/tags/v1.0.0", headers=headers, timeout=30).json()
    print("RELEASE:", release["html_url"])
    for asset in release.get("assets", []):
        print("   VARLIK:", asset["name"], round(asset["size"] / 1048576, 2), "MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
