# Wanta OSINT

**Wanta OSINT**, uyumlu (kullanici adi / e-posta / alan adi / IP / telefon / gorsel / dosya)
uzerinden acik kaynakli istihbarat toplayan, tamamen ucretsiz ve acik kaynak kullanan
masaustu (Windows) ve Android uygulamasidir.

Teknik bagimliligin **tamami** acik kaynaktir ve API anahtari zorunlu degildir:

| Bilesen | Kaynak | Anahtar |
|---|---|---|
| HTTP istemci | [Requests](https://requests.readthedocs.io) (BSD) | - |
| DNS sorgulari | [dnspython](https://www.dnspython.org) (ISC) | - |
| HTML ayristirma | [BeautifulSoup](https://www.crummy.com/software/BeautifulSoup) (MIT) | - |
| EXIF / gorsel | [Pillow](https://python-pillow.org) (HPND) | - |
| Arama | DuckDuckGo HTML, Google News RSS, Bing | - |
| Arsiv | [Wayback Machine CDX API](https://web.archive.org) | - |
| IP bilgisi | ip-api.com / ipwho.is | - |
| Grafik arayuz | Python **Tkinter** (stdlib) | - |
| Android arayuz | [Kivy](https://kivy.org) (MIT) | - |

Istege bagli anahtarlar (VirusTotal, AbuseIPDB) uygulama icindeki **Ayarlar**
sekmesinden girilir; girilmezse ilgili kontroller "anahtar gerekli" olarak atlanir.

---

## Ozellikler

1. **Kullanici Adi Taramasi** - 60+ platformda (GitHub, Reddit, Steam, Keybase, TikTok,
   Telegram, Instagram, X, YouTube, npm, PyPI, Docker Hub, Hacker News, Chess.com, Lichess,
   Gravatar, Medium, Patreon, Behance, Dribbble, WordPress, Blogger, Tumblr...) es zamanli kontrol.
   403/429 yanitlari "bloklandi" olarak isaretlenir, yanlis negatif uretilmez.
2. **E-posta OSINT** - MX/A/AAAA kayitlari, SPF + DMARC, Gravatar profil hash'i,
   disposable e-posta tespiti, role-based adres analizi, ucretsiz saglayici tespiti.
3. **Alan Adi** - WHOIS (IANA -> TLD -> registrar), tam DNS seti, subdomain kesfi,
   SSL/TLS sertifika analizi, guvenlik basliklari, robots.txt/sitemap, CMS & teknoloji
   parmak izi, yonetim paneli tespiti, favicon hash'i, hizli port tarama.
4. **IP Adresi** - cografi konum, ISP/ASN, reverse DNS, proxy/VPN/hosting tespiti,
   port taramasi, AbuseIPDB kara liste (anahtar gerekli).
5. **Telefon** - numara normalizasyonu, ulke/operator onegi, Turk operator onigi
   (Turkcell / Vodafone / Turk Telekom).
6. **Gorsel / Medya** - EXIF (GPS, kamera, yazilim, tarih), GPS -> adres cozumleme
   (OpenStreetMap Nominatim), MD5/SHA1/SHA256, dosya boyutu, PDF meta verisi.
7. **Dosya / Hash** - karma uretimi, VirusTotal & abuse.ch baglantilari (ucretsiz).
8. **Dork Olusturucu** - Google / Bing / DuckDuckGo icin 30+ hazir dork sablonu.
9. **Arama** - DuckDuckGo, Bing ve Google News RSS ile arama; sonuc tabloya aktarilir.
10. **Web Arsivi** - Wayback CDX ile alan adi gecmisi, ilk/son yakalama, arsiv zaman cizelgesi.
11. **GitHub OSINT** - token ile profil, depolar, yildizlar, takipciler, gizli dosyalar,
    e-posta/komut aramasi, rate limit.
12. **Sizinti Arama** - Pastebin/hastebin/rentry vb. dorklari, HIBP "pwned password" API.
13. **Vaka Yonetimi** - SQLite vaka veritabani, kanit kaydi, HTML / CSV / Markdown rapor ciktisi.

---

## Arayuz ve Menu Yapisi

Masaustu arayuzu (Tkinter) sekmeli yapinin uzerine tam bir menu mimarisi ekler:

| Katman | Icerik |
|---|---|
| **Menu cubugu** | `Dosya` (vaka, rapor, cikis), `Duzen` (filtre, kopyalama, ayarlar), `Gorunum` (panel ve tema anahtarlari, sekme gezinme, tam ekran), `Araclar` (tarama, kapsamli/toplu tarama, modul secimi, son islemler, API testi, gunluk), `Yardim` (kilavuz, surum, depo, hakkinda) |
| **Arac cubugu** | Hizli hedef kutusu + `Tara`, canli filtre kutusu + `Temizle`, `Rapor` / `Ayarlar` / `Gunluk` butonlari, aktif vaka etiketi |
| **Kenar cubugu** | Kategorili arac listesi (Kimlik, Ag, Medya, Arama, Vaka) + arac arama kutusu |
| **Sekmeler** | 14 arac paneli; kenar cubugundan veya `Araclar > Modul Sec ve Tara` ile gecilir |
| **Detay paneli** | Secili satirin ayrintisi; `Ctrl+D` ile acilir/kapanir |
| **Sag tik menusu** | Kaynagi ac, deger/satir/JSON kopyala, basliga gore filtrele, deger icin dork ac, ayrinti |
| **Durum cubugu** | Islem durumu, ilerleme cubugu, toplam bulgu sayisi |

**Tarama modlari**

- `F5` - bulundugun sekmeyi tara
- `Ctrl+Shift+S` - **Kapsamli tarama**: hedef tipine gore birden fazla modul tek seferde calisir
  (e-posta -> email/leaks/search, IP -> ip/search, alan adi -> domain/dorks/archive/search,
  diger -> usernames/github/dorks/search)
- `Ctrl+Shift+T` - **Toplu tarama**: birden fazla hedefi tek modulde sirayla tarar

**Klavye kisayollari**

| Kisayol | Islev |
|---|---|
| `Ctrl+N` / `Ctrl+Shift+L` | Yeni vaka / vaka listesi |
| `Ctrl+S` | Sonuclari vakaya kaydet |
| `Ctrl+F` / `Esc` | Filtreye git / filtreyi temizle |
| `Ctrl+C` / `Ctrl+Shift+C` | Secili satiri / tum sonuclari kopyala |
| `Ctrl+B` / `Ctrl+T` / `Ctrl+D` | Kenar cubugu / sekme seridi / detay paneli |
| `Ctrl+PageUp` / `Ctrl+PageDown` | Onceki / sonraki sekme |
| `F5` / `Ctrl+Shift+S` / `Ctrl+Shift+T` | Sekme taramasi / kapsamli / toplu tarama |
| `Ctrl+L` / `F1` / `F11` | Gunluk / kilavuz / tam ekran |

**Gorunum**: `Gorunum > Tema` ile koyu ve aydinlik tema arasinda gecis yapilir; secim
`settings.json` dosyasina yazilir ve uygulama yeniden acildiginda korunur.

---

## Kurulum

```
pip install -r requirements.txt
python launcher.py            # GUI (masaustu)
python launcher.py --help     # CLI
python -m wanta_osint         # GUI (paket modu)
```

## Windows EXE

```
cd build
powershell -ExecutionPolicy Bypass -File build_exe.ps1
# -> dist\WantaOsint.exe  (masaustune de kopyalanir)
```

## Android APK

```
pip install buildozer cython
cd android && buildozer android debug
# -> bin/*.apk
```

CI uzerinden de otomatik uretilir: .github/workflows/apk.yml her surum etiketinde
veya elle tetiklendiginde APK'yi derleyip GitHub Release'e yukler.

## Komut Satiri

```
python launcher.py --module usernames --target "kullaniciadi" --json sonuc.json
python launcher.py --module domain --target "ornek.com" --report rapor.html
python launcher.py --module ip --target 8.8.8.8
```

---

## Proje Yapisi

```
WantaOsint/
+-- launcher.py            # Masaustu (Windows/Linux/macOS) giris noktasi
+-- main.py                # Android (Kivy) giris noktasi
+-- src/wanta_osint/
|   +-- cli.py              # Komut satiri arayuzu
|   +-- platforms.py        # 60+ platform kayitlari
|   +-- core/               # ag, bulgu modeli, vaka veritabani, rapor, veri tablolari
|   +-- modules/            # 12 OSINT modulu
|   +-- gui/                # menu, kenar cubugu, tema, arac cubugu, 14 sekme
+-- android/               # Buildozer yapilandirmasi
+-- build/                 # PyInstaller spec + ikon + derleme betigi
+-- tests/                 # canli ag ve GUI dogrulama testleri
+-- .github/workflows/     # APK (buildozer) otomasyonu
```

## Testler

```
python tests/smoke_check.py   # canli ag dogrulamasi (her modul)
python tests/gui_smoke.py     # arayuz dogrulamasi
python tests/gui_menu.py      # menu cubugu / kenar cubugu / filtre / tema dogrulamasi
python tests/case_flow.py     # vaka olustur -> kaydet -> listele -> raporla -> sil
```

## Yasal Uyari

Wanta OSINT yalnizca **herkese acik** kaynaklardan veri toplar; kimlik dogrulama gerektiren
sistemlere girmez. Yalnizca yasal amaclar ve yetkili kapsamda kullanin.

## Lisans

MIT - bkz. [LICENSE](LICENSE).
