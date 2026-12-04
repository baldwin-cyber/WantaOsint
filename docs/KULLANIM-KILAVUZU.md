# Wanta OSINT - Kullanim Kilavuzu

Bu kilavuz, Wanta OSINT'in masaustu (Windows) uygulamasini ve Android surumunu
nasil kullanacagini adim adim anlatir.

---

## 1. Kurulum ve Calistirma

**Windows:**
1. Masaustundeki `WantaOsint.exe` dosyasina cift tiklayin.
2. Uygulama acilir: ustte menu cubugu ve arac cubugu, solda kenar cubugu,
   ortada 14 arac sekmesi, altta durum cubugu.
3. Kurulum gerekmez - Python da gerekmez, tek dosyadır (26 MB).

**Kaynak koddan calistirma:**

```
pip install -r requirements.txt
python launcher.py
```

**Android:** `WantaOsint-1.1.0.apk` dosyasini telefona indirip "bilinmeyen kaynaklardan
yükleme" iznini vererek kurun. INTERNET izni uygulamanin ilk acilista sorulur.

---

## 2. Sekmeler ve Ne Yapar

| Sekme | Islev | Ornek girdi |
|---|---|---|
| Kullanici Adi | 60+ platformda hesap arar | `torvalds` |
| E-posta | MX/SPF/DMARC, Gravatar, disposable tespiti | `ornek@gmail.com` |
| Alan Adi | WHOIS, DNS, TLS, parmak izi, subdomain, port | `example.com` |
| IP Adresi | Konum, ISP/ASN, reverse DNS, proxy tespiti | `8.8.8.8` |
| Telefon | Bicim, ulke kodu, operator, kesif sorgulari | `+905321234567` |
| Gorsel / Medya | EXIF, GPS konumu, karmalar, PDF meta | ` foto.jpg` |
| Dosya / Hash | MD5/SHA1/SHA256, VirusTotal, abuse.ch | `dosya.exe` |
| Dork Uretici | 32 hazir dork sablonu x 3 arama motoru | `example.com` |
| Arama | DuckDuckGo, Bing, Google News | `"acik kaynak" istihbarat` |
| Web Arsivi | Wayback gecmisi, kategori analizi | `example.com` |
| GitHub | Profil, depolar, gizli dosyalar, e-posta arama | `torvalds` |
| Sizinti | Paste arama, veri sayaclari, parola kontrolu | `ornek@mail.com` |
| Vaka / Rapor | Vaka olusturma, kaydetme, HTML/CSV/MD rapor | - |
| Ayarlar | Proxy, zaman asimi, is parcacigi, API anahtarlari | - |

---

## 3. Temel Kullanim Akisi

1. Hedefi ilgili sekmenin ust kutusuna yazin (veya arac cubugundaki **Hizli hedef**
   kutusuna yazip **Tara** deyin - hedef tipi otomatik secilir).
2. Isterseniz secenekleri isaretleyin (orn. "Derin tarama", platform gruplari).
3. Sag ustteki **Tara** butonuna basin (veya `F5`).
4. Sonuclar tabloyu dolar; bir satira cift tiklayinca detay panelinde acilir.
5. Sag tik menusunden satiri kopyalayabilir, kaynagi tarayicida acabilir veya
   o basliga gore filtre uygulayabilirsiniz.
6. Gerekirse **Vaka / Rapor** sekmesinden vaka olusturup **Sonuclari kaydet** deyin.
7. **HTML / CSV / Markdown** butonlariyla (veya `Dosya > Rapor Olustur`) raporu disa aktarin.

### 3.1 Menu Cubugu

| Menu | Icerik |
|---|---|
| **Dosya** | Yeni vaka, vaka listesi, sonuclari vakaya kaydet, rapor olustur (HTML/CSV/MD), cikti klasorunu ac, cikis |
| **Duzen** | Filtreye git, filtreyi temizle, tum/secili sonuclari kopyala, JSON kopyala, secili bulgu icin dork ac, ayarlar |
| **Gorunum** | Kenar cubugu / sekme seridi / detay paneli ac-kapa, koyu-aydinlik tema, onceki-sonraki sekme, tam ekran |
| **Araclar** | Bulundugun sekmeyi tara, kapsamli tarama, toplu tarama, modul sec ve tara, son islemler, API anahtarlarini test et, gunluk |
| **Yardim** | Kullanim kilavuzu, surum bilgisi, GitHub deposu, hakkinda |

### 3.2 Kenar Cubugu ve Arama

Sol taraftaki kenar cubugu araclari kategoriler halinde listeler (Kimlik, Ag, Medya,
Arama, Vaka). Ustteki arama kutusuna yazarak listeyi daraltabilirsiniz; bir araca
tikladiginizda ilgili sekme acilir ve hedef kutusuna odaklanir.

### 3.3 Tarama Modlari

| Mod | Kisayol | Aciklama |
|---|---|---|
| Sekme taramasi | `F5` | Yalnizca acik olan sekmenin modulunu calistirir |
| Kapsamli tarama | `Ctrl+Shift+S` | Tek hedef, hedef tipine gore coklu modul: e-posta -> email/leaks/search, IP -> ip/search, alan adi -> domain/dorks/archive/search, diger -> usernames/github/dorks/search |
| Toplu tarama | `Ctrl+Shift+T` | Acikilan pencereye her satira bir hedef yazilir; secilen modul tum hedeflerde sirayla calisir ve sonuclar tek tabloda toplanir |

### 3.4 Canli Filtre

Arac cubugundaki **Filtre** kutusuna yazdiginiz her harf aktif sekmenin sonuc
tablosunu aninda daraltir (`Ctrl+F` kutuya odaklanir, `Esc` temizler). Filtre yalnizca
gorunumu etkiler; kaydedilen bulgular degismez.

### 3.5 Klavye Kisayollari

| Kisayol | Islev |
|---|---|
| `Ctrl+N` | Yeni vaka |
| `Ctrl+Shift+L` | Vaka listesi |
| `Ctrl+S` | Sonuclari vakaya kaydet |
| `Ctrl+F` / `Esc` | Filtreye git / filtreyi temizle |
| `Ctrl+C` / `Ctrl+Shift+C` | Secili satiri / tum sonuclari kopyala |
| `Ctrl+B` / `Ctrl+T` / `Ctrl+D` | Kenar cubugu / sekme seridi / detay paneli |
| `Ctrl+PageUp` / `Ctrl+PageDown` | Onceki / sonraki sekme |
| `F5` | Bulundugun sekmeyi tara |
| `Ctrl+Shift+S` / `Ctrl+Shift+T` | Kapsamli / toplu tarama |
| `Ctrl+,` | Ayarlar |
| `Ctrl+L` | Gunluk |
| `F1` | Kullanim kilavuzu |
| `F11` | Tam ekran |

### 3.6 Tema

`Gorunum > Tema` altindan **Koyu** ve **Aydinlik** tema arasinda gecis yapilir. Secim
`settings.json` dosyasina kaydedilir ve uygulama yeniden acildiginda korunur.

---

## 4. Istege Bagli API Anahtarlari

Ucretsiz anahtar gerektiren tek iki kontrol vardir:

- **VirusTotal** - dosya karmasi zararlili taramasi (hata durumunda atlanir)
- **AbuseIPDB** - IP kara liste skoru

Anahtarlari **Ayarlar** sekmesine yazin. Anahtar yoksa ilgili bulgu
"anahtar gerekli" notuyla atlanir; diger kontroller etkilenmez.

**GitHub** modulu masaustundeki `github_token.txt` dosyasini otomatik bulur
(cagirmada degilse `Ayarlar` > GitHub API token kutusuna elle yazin).

---

## 5. Onemli ve Uyarilar

- **403/429 yanitlari** "erisim engellendi" olarak isaretlenir; platform bot korumasi
  kullanir. Bunlar "yok" demek degildir, tarayicida dogrulanmalidir.
- **Yalnizca herkese acik veri** toplanir; hicbir yere giris yapilmaz.
- 8.8.8.8 gibi butun IP adresleri "Proxy/Hosting" olarak isaretlenir - bu bir
  bulgu degil, IP'nin kendisine ait bir ozelliktir.
- Domain tarama port taramasi yaparsa (varsayilan acik) yalnizca kendi veya
  yetkili oldugunuz sistemlerde calistirin.
- Arama motoru sorgulari Google/DDG tarafından kotulendiginde bos sonuc doner.

---

## 6. Komut Satiri (Otomasyon)

```
python launcher.py --module usernames --target "kullaniciadi" --json sonuc.json
python launcher.py --module domain --target "example.com" --report rapor.html
python launcher.py --module ip --target 8.8.8.8 --quiet
```

`--json` JSON ciktisi, `--report` HTML/CSV/Markdown raporu yazar.
`--quiet` konsolsuz (windowed) exe modunda uyari kutusunu kapatir.

---

## 7. Gelistirme

```
# testler
python tests/smoke_check.py    # canli ag dogrulamasi
python tests/gui_smoke.py      # arayuz dogrulamasi
python tests/gui_menu.py       # menu / kenar cubugu / filtre / tema dogrulamasi
python tests/case_flow.py      # vaka akisi dogrulamasi

# EXE derle
cd build && powershell -ExecutionPolicy Bypass -File build_exe.ps1

# APK derle (yerel)
pip install buildozer cython
cd android && buildozer android debug

# GitHub'a yayinla
python tools/publish_release.py --repo WantaOsint --tag v1.1.0
python tools/push.py "degisiklik mesaji"
python tools/ci_status.py      # CI durumu
```

Cekirdek API (`src/wanta_osint/core/`) ve moduller (`src/wanta_osint/modules/`)
GUI'den bagimsizdir; yeni bir modul eklemek icin `modules/` altina dosya ekleyip
`gui/tabs.py` icinde bir sekme eklemeniz yeterlidir.
