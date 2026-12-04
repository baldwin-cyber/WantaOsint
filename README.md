# Wanta OSINT

**Wanta OSINT**, kullanici adi / e-posta / alan adi / IP / telefon / dosya uzerinden
acik kaynakli istihbarat toplayan, tamamen ucretsiz ve acik kaynak kullanan
masaustu (Windows) ve Android uygulamasidir.

Teknik bagimliligin **tamami** acik kaynaktir ve API anahtari zorunlu degildir:

| Bilesen | Kaynak | Anahtar |
|---|---|---|
| HTTP istemci | [Requests](https://requests.readthedocs.io) (BSD) | - |
| DNS sorgulari | [dnspython](https://www.dnspython.org) (ISC) | - |
| DNS over HTTPS | Cloudflare / Google DoH (anahtarsiz) | - |
| HTML ayristirma | [BeautifulSoup](https://www.crummy.com/software/BeautifulSoup) (MIT) | - |
| EXIF / gorsel | [Pillow](https://python-pillow.org) (HPND) | - |
| Arama | DuckDuckGo HTML, Google News RSS, Bing | - |
| Arsiv | [Wayback Machine CDX API](https://web.archive.org) | - |
| IP bilgisi | ip-api.com / ipwho.is | - |
| Grafik arayuz | Python **Tkinter** (stdlib) | - |
| Android arayuz | [Kivy](https://kivy.org) (MIT) | - |

Istege bagli anahtarlar (VirusTotal, AbuseIPDB) **Ayarlar** sekmesinden girilir;
girilmezse ilgili kontroller "anahtar gerekli" olarak atlanir.

---

## Temel kural: yalnizca dogrulanmis bulgu

Sonuc tablosunda ve raporda **gercekten gozlemlenmis** veriler yer alir:

- Bir hesabin "bulundu" sayilmasi icin sayfa govdesinde kullanici adi gecmeli,
  sayfada "bulunamadi" ifadesi olmamali ve baska sayfaya yonlendirilmemelidir.
- Bot korumasi (WAF) donen platformlar **"erisim engellendi"** olarak isaretlenir.
  Hesap varligi bilinmez ve tahmin edilmez.
- Telefon ve e-posta yalnizca sayfa metninde **gercekten gecen** sayfalarda raporlanir.
- Uretilen arama sorgulari bulgu degildir; varsayilan olarak tabloda gosterilmez.

---

## Ozellikler

1. **Genis Tarama** - tek hedef girilir, tipi otomatik secilir ve ilgili tum moduller
   birlikte calisir (kullanici adi / e-posta / telefon / alan adi / IP).
2. **Kullanici Adi** - 80 platformda es zamanli kontrol + bulunan hesaplarin derin profili.
3. **Derin Profil** - bulunan hesaplar icin gorunen ad, biyografi, konum, sirket,
   takipci/takip/gonderi sayilari, hesap olusturma tarihi, dogrulanmis rozet, avatar,
   kimlik baglantilari (Keybase kanitlari, Linktree), profil metnindeki e-posta/telefon.
4. **Bagli Altyapi IP** - profilde baglantisi verilen sitenin IP adresi, ISS/ASN ve
   barindirma bilgisi cozulur.
5. **E-posta** - alan adi kayitlari (MX/SPF/DMARC/NS), Gravatar profili ve adresin
   gectigi dogrulanmis web sayfalari.
6. **E-posta Baslik Izi** - size gelen bir e-postanin basliklarindan gonderen sunucu
   IP'si, rota ve SPF/DKIM/DMARC sonuclari cikarilir.
7. **Telefon** - numara bicimi ve operator oneki dogrulamasi + numaranin gectigi
   dogrulanmis sayfalar.
8. **Alan Adi** - WHOIS, tam DNS seti, subdomain kesfi, TLS sertifika analizi, guvenlik
   basliklari, CMS/teknoloji parmak izi, port tarama.
9. **IP Adresi** - cografi konum, ISP/ASN, reverse DNS, proxy/VPN/hosting tespiti.
10. **Gorsel / Dosya** - EXIF (GPS, kamera, tarih), GPS -> adres, MD5/SHA1/SHA256, PDF meta.
11. **Web Aramasi** - DuckDuckGo, Bing ve Google News (paralel, rate limit korumali).
12. **GitHub OSINT** - profil, depolar, gizli dosyalar, e-posta aramasi.
13. **Sizinti** - paste sitelerinde gercek arama + HIBP parola aralik API'si.
14. **Web Arsivi** - Wayback CDX ile alan adi gecmisi ve kategori analizi.
15. **Vaka Yonetimi** - SQLite vaka veritabani, HTML / CSV / Markdown rapor.

### Bilinen sinirlar (acikca)

- **Facebook** otomatik isteklere WAF sayfasi doner; hesap varligi otomatik
  dogrulanamaz. Uygulama "erisim engellendi" der ve tarayicida kontrol etmenizi
  onerir. Sahte "bulundu" bilgisi uretilmez.
- **TikTok, Instagram, YouTube ve X (Twitter)** v1.4.0 surumunden itibaren sistemdeki
  Google Chrome ile gercekten okunur; sayfa okunamazsa "dogrulanamadi" raporlanir.
- **X (Twitter)** profil sayfasinda kullanici kimlik numarasi bulunmaz; raporlanmaz.
- **abuse.ch** (URLhaus, ThreatFox, MalwareBazaar) 21 Ekim 2026 tarihinden beri
  Auth-Key istedigi icin kullanilmaz; bu kaynaklar uygulamada yoktur.
- **Bir kisinin IP adresi sosyal medya kullanici adindan acik kaynaklarla elde
  edilemez.** Uygulama bunu yapmaz. Elde edilebilenler: profilde bagli sitenin IP'si
  ve elinizdeki bir e-postanin baslik izi.

---

## v1.3.0 - 30 yeni ozellik

**A. Yeni veri kaynaklari (anahtarsiz, hafif)**

| # | Ozellik | Sekme / modul |
|---|---|---|
| 1 | Shodan InternetDB: acik port, servis, CVE | IP Adresi / shodan.py |
| 2 | crt.sh: sertifika seffafligindan alt alan adi ve e-posta | Alan Adi / crtsh.py |
| 3 | Common Crawl: gecmis web sayfalari | Alan Adi / commoncrawl.py |
| 4 | archive.today: ikinci arsiv kaynagi | Alan Adi / archive.py |
| 5 | SearXNG: anahtarsiz, cok motorlu arama | Web Aramasi / searx.py |
| 6 | Wikidata + Wikipedia: isimden kisi arastirmasi | Derin Kaynaklar / people.py |
| 7 | DNSBL: IP itibar kontrolu | IP Adresi / dnsbl.py |
| 8 | RIPE / ARIN / APNIC: IP sahipligi (RDAP) | IP Adresi / whois.py |
| 9 | Telegram: herkese acik kanal ve grup icerigi | Derin Kaynaklar / telegram.py |
| 10 | Mastodon + Bluesky: federasyon aramasi | Derin Kaynaklar / fediverse.py |
| 11 | GitHub: depolarda gizli anahtar / e-posta (maskeli) | Derin Kaynaklar / githubsecrets.py |
| 12 | npm, PyPI, Docker Hub, Crates.io, RubyGems: iletisim bilgisi | Derin Kaynaklar / registries.py |

**B. Mevcut modulleri guclendirme**

| # | Ozellik | Nerede |
|---|---|---|
| 13 | Profil fotografi (avatar) eslestirme | Hesap Eslestirme |
| 14 | Kullanici adi varyasyon uretici | Genis Tarama / derive.py |
| 15 | Biyografi metni benzerligi ile eslestirme | Hesap Eslestirme |
| 16 | Aktiflik saati ve saat dilimi tahmini | Aktiflik Analizi |
| 17 | E-posta adresinden kullanici adi turetme | Genis Tarama / derive.py |
| 18 | Genisletilmis ulke ve operator tablosu (~130 ulke, BTK guncel) | Telefon |
| 19 | Dork Tarayici: dorklari gercekten calistirir | Dork Tarayici |
| 20 | Alan adi icin birlesik zaman cizelgesi | Zaman Cizelgesi |
| 21 | Alt alan adi icin pasif kaynak birlestirme | Alan Adi |

**C. Yerel is akisi ve arayuz**

| # | Ozellik | Nerede |
|---|---|---|
| 22 | Yerel onbellek (SQLite, TTL ayarli) | Ayarlar |
| 23 | Akilli hiz sinirlama ve motor sagligi | Ayarlar |
| 24 | Zaman cizelgesi gorunumu | Zaman Cizelgesi |
| 25 | Iliski agi grafigi | Iliski Agi |
| 26 | Vaka karsilastirma | Vaka Karsilastirma |
| 27 | Izleme listesi ve degisiklik bildirimi | Izleme Listesi |
| 28 | PDF rapor (tarayici yazdirma, ek kutuphane yok) | Vaka / Rapor |
| 29 | STIX ve JSON-LD disa aktarma | Vaka / Rapor |
| 30 | Otomatik guncelleme kontrolu | Ayarlar |

---

## v1.4.0 - 25 yeni ozellik

**A. Yeni tehdit ve ag istihbarati kaynaklari (anahtarsiz)**

| # | Ozellik | Sekme / modul |
|---|---|---|
| 1 | AlienVault OTX: IP ve alan adi tehdit pulse kayitlari | Derin Kaynaklar / otx.py |
| 2 | Feodo Tracker: botnet C2 IP listesi | Derin Kaynaklar / feodo.py |
| 3 | SANS ISC: IP saldirganlik raporu | Derin Kaynaklar / isc.py |
| 4 | RIPEstat: on ek, yonlendirme durumu, ASN komsulari | Derin Kaynaklar / bgp.py |
| 5 | PeeringDB: ASN ag kaydi | Derin Kaynaklar / peeringdb.py |
| 6 | HackerTarget: ASN / on ek lookup | Derin Kaynaklar / asnlookup.py |
| 7 | mnemonic.no pasif DNS: gecmis DNS kayitlari | Derin Kaynaklar / pdns.py |
| 8 | CertSpotter: sertifika seffafligi kayitlari | Derin Kaynaklar / certspotter.py |
| 9 | subdomain.center: alt alan adi kesfi | Derin Kaynaklar / subcenter.py |
| 10 | urlscan.io: kayitli tarama kayitlari | Derin Kaynaklar / urlscan.py |
| 11 | DNS over HTTPS ile DNS kayitlari | DoH DNS / dohdns.py |
| 12 | DNSBL: yerel cozucu NXDOMAIN ele gecirirse otomatik DoH | IP Adresi / dnsbl.py |

**B. Sosyal medya ve tarayici**

| # | Ozellik | Nerede |
|---|---|---|
| 13 | YouTube kanal kontrolu: kimlik, ad, biyografi, abone ve video sayisi | Sosyal Medya / social.py |
| 14 | X (Twitter) profil kontrolu: takipci, takip edilen, gonderi, katilma tarihi | Sosyal Medya / social.py |
| 15 | Gercek tarayici ile dork taramasi (Bing, hedef dogrulamali) | Dork (Tarayici) / dorkbrowser.py |
| 16 | Ekran goruntusu araci: adresi PNG olarak kaydeder | Ekran Goruntusu / shot.py |

**C. Yerel araclar**

| # | Ozellik | Nerede |
|---|---|---|
| 17 | IP / CIDR hesaplayici: ag adresi, yayin adresi, kullanilabilir aralik | Yerel Araclar / core/netcalc.py |
| 18 | Kod cozucu: Base64, URL, hex, ROT13, ikili, ters ve otomatik tespit | Yerel Araclar / core/codec.py |
| 19 | Zaman damgasi donusturucu: Unix, ISO, milisaniye | Yerel Araclar / core/timeutil.py |

**D. Is akisi ve arayuz (28 sekme)**

| # | Ozellik | Nerede |
|---|---|---|
| 20 | Izleme listesi otomatik kontrol zamanlayici | Izleme Listesi |
| 21 | Vaka veritabani yedekleme ve geri yukleme | Vaka / Rapor |
| 22 | Tarama gecmisi paneli | Tarama Gecmisi |
| 23 | Istatistik paneli | Istatistikler |
| 24 | Bulguya not ekleme | Bulgu Notlari |
| 25 | Kutuphanesiz XLSX disa aktarma | Vaka / Rapor |

---

## Telefon Koprusu (cagri kayitlari)

Telefondaki Wanta OSINT, cagri kayitlarini ayni Wi-Fi agindaki laptopa gonderir;
laptop numarayi kaydeder ve istege bagli olarak zenginlestirir.

- **Gonderilen:** numara, kayitli ad, cagri turu, sure, tarih.
- **Gonderilmeyen: arayanin IP adresi.** GSM / VoIP aramalarda arayan tarafin IP
  adresi aliciya ulasmaz; hicbir yazilim bunu elde edemez.
- **Guvenlik:** jeton uretilirse X-Wanta-Token zorunludur; jeton bos ise sunucu
  yalnizca 127.0.0.1 uzerinden yanit verir. Kopru internete acilmaz.

Ayrinti: [docs/KULLANIM-KILAVUZU.md](docs/KULLANIM-KILAVUZU.md) bolum 11.

---

## Sosyal Medya (TikTok / Instagram / YouTube / X - tarayici ile)

TikTok, Instagram, YouTube ve X otomatik HTTP isteklerini engeller. Bu yuzden
**Sosyal Medya** sekmesi sistemdeki Google Chrome'u kullanir: sayfayi tarayiciya
yukletir, gercekten okur ve raporlar.

- **Hesap var mi:** bulundu / bulunamadi / dogrulanamadi. Veri okunamazsa (giris duvari,
  captcha, engel) "dogrulanamadi" der; tahmin yurutulmez.
- **Okunan veriler:** gorunen ad, biyografi, takipci ve takip sayisi, begeni ve video
  sayisi (TikTok), dogrulanmis rozet, gizli hesap durumu, biyografi baglantilari (Instagram),
  platformun verdigi kullanici kimlik numarasi.
- **Hesap ne zaman acildi:** TikTok'ta sayfa icinde gomulu createTime alani hesabin gercek
  acilis zamanini verir; son takma ad degisikligi de okunur. Instagram'in cikis yapilmis
  sayfasinda acilis tarihi yoktur; uygulama "sayfada yok" diye raporlar, tahmin yurutmez.
- **En eski arsiv kaydi:** Wayback'teki en eski kopya, hesabin en gec o tarihte var
  oldugunu gosterir (iki platform icin de).
- **Biyografide iletisim:** biyografi metninde gercekten gecen e-posta ve telefon
  numaralari raporlanir.
- **Kurulum gerekmez:** ek kutuphane yok; yalnizca sistemde Chrome (veya Edge) olmali.
- **Profil ayrilmis:** kullanicinin kendi Chrome profili kullanilmaz; ayri bir profil
  dizini kullanilir, giris bilgileri ve gecmis karismaz.
- **YouTube:** kanal kimligi, gorunen ad, biyografi, abone ve video sayisi, anahtar
  kelimeler, kanal adresi, avatar ve aile dostu bayragi okunur. Olmayan kanal
  "404 Not Found" basligi ile "yok" olarak raporlanir.
- **X (Twitter):** gorunen ad, biyografi, takipci / takip edilen / gonderi sayisi,
  katilma tarihi, avatar ve kapak gorseli okunur. Olmayan hesap "Sayfa bulunamadi"
  basligi ile "yok" olarak raporlanir. Profil kimlik numarasi sayfada bulunmadigi
  icin raporlanmaz.
- **Elle kontrol:** sekmedeki TikTok / Instagram / YouTube / X "tarayicida ac"
  dugmeleri sayfayi normal tarayicida acar.

---

## Arayuz

Sade tasarim: menu cubugu ve arac cubugu yoktur.

| Alan | Icerik |
|---|---|
| **Baslik** | Uygulama adi, surum ve canli filtre kutusu |
| **Kenar cubugu** | Genis Tarama / Araclar / Yonetim gruplari, aktif arac vurgusu |
| **Arac paneli** | Hedef kutusu, secenekler, Tara dugmesi, sonuc tablosu, detay paneli |
| **Durum cubugu** | Islem durumu, ilerleme, toplam bulgu sayisi |
| **Sag tik** | Kaynagi ac, kopyala (deger / satir / JSON), basliga gore filtrele |

Klavye kisayollari calisir; **tam listesi Ayarlar sekmesindedir**.

---

## Kurulum

    pip install -r requirements.txt
    python launcher.py            # GUI (masaustu)
    python launcher.py --help     # CLI
    python -m wanta_osint         # GUI (paket modu)

## Windows EXE

    cd build
    powershell -ExecutionPolicy Bypass -File build_exe.ps1
    # -> dist\WantaOsint.exe  (masaustune de kopyalanir)

## Android APK

    pip install buildozer cython
    cd android && buildozer android debug

CI uzerinden de uretilir: .github/workflows/apk.yml her surum etiketinde APK'yi
derleyip GitHub Release'e yukler.

## Komut Satiri

    python launcher.py --module target --target "kullaniciadi" --json sonuc.json
    python launcher.py --module usernames --target "kullaniciadi" --report rapor.html
    python launcher.py --module domain --target "ornek.com"
    python launcher.py --module ip --target 8.8.8.8

---

## Proje Yapisi

    WantaOsint/
    +-- launcher.py            # Masaustu giris noktasi
    +-- main.py                # Android (Kivy) giris noktasi
    +-- src/wanta_osint/
    |   +-- cli.py              # Komut satiri arayuzu
    |   +-- platforms.py        # 80 platform kayit defteri
    |   +-- calllog.py          # Android cagri kaydi okuma + kopruye gonderme
    |   +-- core/               # ag, bulgu modeli, vaka veritabani, rapor, veri tablolari
    |   +-- modules/            # OSINT modulleri (deep, target, mailtrace, usernames, ...)
    |   +-- gui/                # sade Tkinter arayuzu
    +-- android/               # Buildozer yapilandirmasi
    +-- build/                 # PyInstaller spec + ikon + derleme betigi
    +-- tests/                 # canli ag ve arayuz dogrulama testleri
    +-- .github/workflows/     # EXE + APK otomasyonu

## Testler

    python tests/smoke_check.py   # canli ag dogrulamasi (her modul, sahte bulgu denetimi)
    python tests/gui_smoke.py     # arayuz dogrulamasi
    python tests/gui_menu.py      # sade arayuz + kisayollar + sorgu filtresi
    python tests/case_flow.py     # vaka olustur -> kaydet -> listele -> raporla -> sil
    python tests/deep_check.py    # derin profil + baslik izi + gercek sonuc kurali
    python tests/features_check.py  # 107 kontrol (cevrimdisi); --live ile canli kaynaklar
    python tests/gui_features.py    # 28 sekme + grafik + zaman cizelgesi + kopru

## Yasal Uyari

Wanta OSINT yalnizca **herkese acik** kaynaklardan veri toplar; kimlik dogrulama
gerektiren sistemlere girmez. Yalnizca yasal amaclar ve yetkili kapsamda kullanin.

## Lisans

MIT - bkz. [LICENSE](LICENSE).
