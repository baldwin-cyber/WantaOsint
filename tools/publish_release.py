"""GitHub'a acik kaynak yayin araci: repo olusturur, kod push eder, release yapar.

Kullanim:
    python tools/publish_release.py --repo WantaOsint --tag v1.1.0

Token masaustundeki github_token.txt dosyasindan okunur.
"""

from __future__ import annotations

import argparse
import base64
import os
import subprocess
import sys

import requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = "https://api.github.com"


def app_version() -> str:
    """Surumu src/wanta_osint/version.py icinden okur."""
    path = os.path.join(ROOT, "src", "wanta_osint", "version.py")
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("__version__"):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return "0.0.0"


def read_token() -> str:
    home = os.path.expanduser("~")
    for name in ("Desktop", "Masaustu"):
        path = os.path.join(home, name, "github_token.txt")
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as handle:
                value = handle.read().strip()
            if value:
                return value
    env = os.environ.get("GITHUB_TOKEN", "").strip()
    if env:
        return env
    raise SystemExit("github_token.txt bulunamadi")


def headers(token: str) -> dict:
    return {
        "Authorization": "Bearer {}".format(token),
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "wanta-osint-publisher",
    }


def git(token: str, *args, check=True):
    auth = base64.b64encode("x-access-token:{}".format(token).encode()).decode()
    command = ["git", "-c", "http.extraheader=AUTHORIZATION: basic {}".format(auth)] + list(args)
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if check and result.returncode != 0:
        print("GIT HATA:", " ".join(args))
        print(result.stdout)
        print(result.stderr)
        raise SystemExit(result.returncode)
    return result


def token_owner(token: str) -> str:
    response = requests.get(API + "/user", headers=headers(token), timeout=60)
    return response.json()["login"]


def ensure_repo(token: str, owner: str, name: str, description: str) -> dict:
    response = requests.post(
        API + "/user/repos",
        headers=headers(token),
        json={
            "name": name,
            "description": description,
            "private": False,
            "auto_init": False,
            "has_wiki": True,
            "has_issues": True,
            "topics": ["osint", "python", "security", "tkinter", "android", "open-source"],
        },
        timeout=60,
    )
    if response.status_code == 201:
        print("Repo olusturuldu:", response.json()["html_url"])
        return response.json()
    if response.status_code == 422:
        print("Repo zaten var, mevcut olan kullanilacak")
        return requests.get(
            API + "/repos/{}/{}".format(owner, name), headers=headers(token), timeout=60
        ).json()
    print("Repo hatasi:", response.status_code, response.text[:400])
    raise SystemExit(1)


def push_code(token: str, owner: str, name: str, message: str) -> None:
    git(token, "init", "-b", "main")
    git(token, "config", "user.name", owner)
    git(token, "config", "user.email", "{}@users.noreply.github.com".format(owner))
    git(token, "config", "core.autocrlf", "false")
    git(token, "add", "-A")
    status = git(token, "status", "--short")
    if status.stdout.strip():
        git(
            token,
            "commit",
            "-m",
            message,
        )
    remote = "https://github.com/{}/{}.git".format(owner, name)
    git(token, "remote", "remove", "origin", check=False)
    git(token, "remote", "add", "origin", remote)
    git(token, "push", "-u", "origin", "main")
    print("Kod push edildi:", remote)


def create_release(token: str, owner: str, name: str, tag: str, body: str) -> dict:
    existing = requests.get(
        API + "/repos/{}/{}/releases/tags/{}".format(owner, name, tag),
        headers=headers(token),
        timeout=60,
    )
    if existing.status_code == 200:
        print("Release zaten var, yeniden kullanilacak:", existing.json()["html_url"])
        return existing.json()
    response = requests.post(
        API + "/repos/{}/{}/releases".format(owner, name),
        headers=headers(token),
        json={
            "tag_name": tag,
            "name": "Wanta OSINT {}".format(tag),
            "body": body,
            "draft": False,
            "prerelease": False,
        },
        timeout=60,
    )
    if response.status_code in (200, 201):
        print("Release olusturuldu:", response.json()["html_url"])
        return response.json()
    print("Release hatasi:", response.status_code, response.text[:300])
    raise SystemExit(1)


def upload_asset(token: str, owner: str, name: str, release_id: int, path: str, asset_name: str,
                   upload_url: str = "") -> None:
    if upload_url:
        url = upload_url.split("{")[0]
    else:
        url = "https://uploads.github.com/repos/{}/{}/releases/{}/assets".format(
            owner, name, release_id)
    with open(path, "rb") as handle:
        response = requests.post(
            url,
            params={"name": asset_name},
            headers=dict(headers(token), **{"Content-Type": "application/octet-stream"}),
            data=handle,
            timeout=900,
        )
    if response.status_code in (200, 201):
        print("Varlik yuklendi:", asset_name, round(os.path.getsize(path) / 1048576, 1), "MB")
        return
    print("Varlik yukleme hatasi:", response.status_code, response.text[:300])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default="WantaOsint")
    version = app_version()
    parser.add_argument("--tag", default="v" + version)
    parser.add_argument("--exe", default=os.path.join(ROOT, "dist", "WantaOsint.exe"))
    parser.add_argument("--skip-push", action="store_true")
    args = parser.parse_args()

    token = read_token()
    owner = token_owner(token)
    print("Hesap:", owner)

    ensure_repo(
        token,
        owner,
        args.repo,
        "Wanta OSINT - ucretsiz ve acik kaynakli OSINT toplama araci (masaustu + Android)",
    )
    if not args.skip_push:
        push_code(token, owner, args.repo,
                  "Wanta OSINT {} - acik kaynakli OSINT masaustu ve Android uygulamasi".format(args.tag))

    body = "\n".join([
        "## Wanta OSINT {}".format(args.tag),
        "",
        "Acik kaynakli, tamamen ucretsiz istihbarat toplama araci.",
        "",
        "**Bu surumde (25 yeni ozellik):**",
        "",
        "Yeni tehdit ve ag istihbarati kaynaklari:",
        "- AlienVault OTX (IP ve alan adi tehdit pulse kayitlari)",
        "- Feodo Tracker (botnet C2 IP listesi)",
        "- SANS ISC (IP saldirganlik raporu)",
        "- RIPEstat (on ek, yonlendirme durumu, ASN komsulari)",
        "- PeeringDB (ASN ag kaydi)",
        "- HackerTarget ASN / on ek lookup",
        "- mnemonic.no pasif DNS (gecmis DNS kayitlari)",
        "- CertSpotter (sertifika seffafligi kayitlari)",
        "- subdomain.center (alt alan adi kesfi)",
        "- urlscan.io (kayitli tarama kayitlari)",
        "",
        "DNS:",
        "- DNS over HTTPS ile DNS kayitlari (Cloudflare ve Google saglayici)",
        "- DNSBL, yerel cozucu NXDOMAIN ele gecirdiginde otomatik DoH kullanir",
        "",
        "Sosyal medya (TikTok / Instagram / YouTube / X):",
        "- YouTube: kanal kimligi, ad, biyografi, abone ve video sayisi, anahtar kelimeler",
        "- X (Twitter): ad, biyografi, takipci / takip edilen / gonderi sayisi, katilma tarihi",
        "- Hesap yoksa yok olarak raporlanir; sayfada bulunmayan veri uretilmez",
        "",
        "Tarayici araclari:",
        "- Gercek tarayici ile dork taramasi (Bing, hedef dogrulamali)",
        "- Ekran goruntusu araci (adresi PNG olarak kaydeder)",
        "",
        "Yerel araclar:",
        "- IP / CIDR hesaplayici (ag adresi, yayin adresi, kullanilabilir aralik)",
        "- Kod cozucu (Base64, URL, hex, ROT13, ikili, ters) ve otomatik tespit",
        "- Zaman damgasi donusturucu (Unix / ISO / milisaniye)",
        "",
        "Is akisi ve arayuz (28 sekme):",
        "- Izleme listesi otomatik kontrol zamanlayici",
        "- Vaka veritabani yedekleme ve geri yukleme",
        "- Tarama gecmisi paneli",
        "- Istatistik paneli",
        "- Bulguya not ekleme",
        "- Kutuphanesiz XLSX disa aktarma",
        "",
        "Notlar:",
        "- API anahtari zorunlu degildir; tum kaynaklar anahtarsiz calisir",
        "- abuse.ch (URLhaus, ThreatFox, MalwareBazaar) 21 Ekim 2026 tarihinden beri Auth-Key",
        "  istedigi icin bu surumde eklenmedi",
        "",
        "**Varliklar:**",
        "- WantaOsint.exe - Windows masaustu uygulamasi (Tkinter arayuz)",
        "- WantaOsint-{}.apk - Android uygulamasi (Kivy arayuz)".format(version),
        "",
        "Kurulum: pip install -r requirements.txt  ardindan  python launcher.py",
        "",
        "Kaynak kod: MIT lisansli, katkiya acik.",
    ])
    release = create_release(token, owner, args.repo, args.tag, body)
    if os.path.isfile(args.exe):
        upload_asset(token, owner, args.repo, release["id"], args.exe, "WantaOsint.exe",
                    upload_url=release.get("upload_url", ""))
    else:
        print("EXE bulunamadi, varlik yuklenmedi:", args.exe)

    print("TAMAMLANDI")
    return 0


if __name__ == "__main__":
    sys.exit(main())
