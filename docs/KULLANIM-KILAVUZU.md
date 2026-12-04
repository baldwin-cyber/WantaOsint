# Wanta OSINT - Kullanim Kilavuzu

Bu kilavuz, Wanta OSINT'in masaustu (Windows) uygulamasini adim adim anlatir.

---

## 1. Kurulum ve Calistirma

**Windows:** Masaustundeki WantaOsint.exe dosyasina cift tiklayin. Kurulum gerekmez,
Python gerekmez, tek dosyadir.

**Kaynak koddan:**

    pip install -r requirements.txt
    python launcher.py

**Android:** WantaOsint-1.4.0.apk dosyasini telefona indirip "bilinmeyen kaynaklardan
yukleme" iznini vererek kurun.

---

## 2. Arayuz

Sade tasarim: menu cubugu ve arac cubugu yoktur.

- **Ust baslik:** uygulama adi, surum ve canli **Filtre** kutusu.
- **Sol kenar cubugu:** Genis Tarama / Araclar / Yonetim gruplari. Bir araca tiklayinca
  ilgili panel acilir ve kenar cubugunda vurgulanir.
- **Orta alan:** hedef kutusu, secenekler, **Tara** dugmesi, sonuc tablosu ve detay paneli.
- **Alt durum cubugu:** islem durumu, ilerleme ve toplam bulgu sayisi.
- **Sag tik:** kaynagi tarayicida ac, deger / satir / JSON kopyala, basliga gore filtrele.

Filtre kutusuna yazdiginiz her harf aktif panelin tablosunu aninda daraltir. Filtre
yalnizca gorunumu etkiler; kaydedilen bulgular degismez.

---

## 3. Araclar

| Arac | Islev | Ornek girdi |
|---|---|---|
| **Genis Tarama** | Hedef tipini otomatik secer, ilgili tum modulleri calistirir | kullaniciadi, e-posta, telefon, alan adi, IP |
| **Kullanici Adi** | 80 platformda arar + bulunan hesaplarin derin profili | torvalds |
| **E-posta** | Alan adi kayitlari, Gravatar, adresin gectigi sayfalar | ornek@gmail.com |
| **Telefon** | Bicim / operator oneki + numaranin gectigi sayfalar | +905321234567 |
| **Alan Adi** | WHOIS, DNS, TLS, parmak izi, subdomain, port | example.com |
| **IP Adresi** | Konum, ISP/ASN, reverse DNS, proxy tespiti | 8.8.8.8 |
| **E-posta Baslik Izi** | Gonderen sunucu IP'si ve rota | e-posta basligi metni |
| **Web Aramasi** | DuckDuckGo, Bing, Google News | "acik kaynak" istihbarat |
| **Gorsel / Dosya** | EXIF, GPS, karmalar, PDF meta | foto.jpg |
| **Vaka / Rapor** | Vaka olusturma, kaydetme, HTML/CSV/MD rapor | - |
| **Ayarlar** | Ag, API anahtarlari, tema, **kisayollar** | - |
| **DoH DNS** | DNS kayitlarini HTTPS uzerinden Cloudflare / Google cozuculerine sorar | example.com |
| **Dork (Tarayici)** | Bing dork sorgularini gercek tarayici ile calistirir | github.com |
| **Ekran Goruntusu** | Adresi gizli Chrome ile acip PNG olarak kaydeder | https://example.com |
| **Yerel Araclar** | IP/CIDR hesaplayici, kod cozucu, zaman damgasi (ag sorgusu yok) | 192.168.1.0/24 |
| **Tarama Gecmisi** | Vakalara kaydedilmis taramalar ve bulgulari | - |
| **Istatistikler** | Vaka veritabani ozet sayilari | - |
| **Bulgu Notlari** | Kaydedilmis bulgulara not ekleme | - |

Kenar cubugunda toplam **28 arac** vardir. Tablo en sik kullanilanlari ve v1.4.0 ile
gelenleri listeler.

---

## 4. Genis Tarama

Tek kutuya hedefi yazin ve **Tara** deyin. Hedef tipine gore su plan calisir:

| Hedef tipi | Calisan moduller |
|---|---|
| Kullanici adi | kullanici adi taramasi + derin profil, GitHub, web aramasi |
| E-posta | e-posta, sizinti, web aramasi |
| Telefon | telefon, web aramasi |
| Alan adi | alan adi, web arsivi, web aramasi |
| IP | IP, web aramasi |

Ayni islemi **Toplu Tarama** dugmesiyle birden fazla hedef icin yapabilirsiniz
(her satira bir hedef).

---

## 5. Derin Profil: ne getirir, ne getiremez

Bulunan her hesap icin herkese acik profil verisi cekilir:

- gorunen ad, biyografi, konum, sirket, web sitesi
- takipci / takip / gonderi sayilari, hesap olusturma tarihi, dogrulanmis rozet
- kimlik baglantilari (Keybase kanitlari, Linktree, Lichess baglantilari)
- profil metnindeki e-posta ve telefon (yalnizca dogrulanabilen bicimde)
- bagli web sitesinin IP adresi, ISS/ASN ve barindirma bilgisi

**Getiremez:**

- **Facebook** otomatik isteklere WAF engel sayfasi doner; hesap varligi otomatik
  dogrulanamaz ve uygulama "erisim engellendi" der. Sahte "hesap bulundu" bilgisi
  uretilmez.
- **TikTok, Instagram, YouTube ve X (Twitter)** v1.4.0 surumunden itibaren sistemdeki
  Google Chrome ile gercekten okunur. Sayfa okunamazsa "dogrulanamadi" raporlanir.
- **Bir kisinin IP adresi sosyal medya kullanici adindan acik kaynaklarla elde
  edilemez.** Uygulama bunu yapmaz ve yapmaya calismaz. Elde edilebilenler:
  profilde bagli sitenin IP'si ve elinizdeki bir e-postanin baslik izi.

---

## 6. E-posta Baslik Izi (IP tespiti)

Size gelen bir e-postayi acin, "Basliklari goster / Show original" secenegini bulun
ve ham baslik metnini kopyalayip **E-posta Baslik Izi** panelindeki kutuya yapistirin.

Cikarilanlar:

- gonderen, alici, yanit adresi, mesaj kimligi, tarih
- SPF / DKIM / DMARC dogrulama sonuclari
- her gecis noktasi (from -> by) ve sunucu IP'leri
- **muhtemel gonderen sunucu IP'si** (en alttaki Received basligindaki ilk genel IP)

Uyari: bu adres gonderen sunucuya aittir; kisinin ev/baglanti IP'si olmak zorunda degildir.

---

## 7. Sonuc kurallari (sahte bulgu yok)

Sonuc tablosunda ve raporda yalnizca **gercekten gozlemlenmis** veriler yer alir:

1. Bir hesabin "bulundu" sayilmasi icin sayfa govdesinde kullanici adi gecmeli,
   sayfada "bulunamadi" ifadesi olmamali ve baska sayfaya yonlendirilmemelidir.
2. Bot korumasi (WAF) donen platformlar "erisim engellendi" olarak isaretlenir.
3. Telefon ve e-posta yalnizca sayfa metninde gercekten gecen sayfalarda raporlanir.
4. Uretilen arama sorgulari bulgu degildir; varsayilan olarak tabloda gosterilmez.
   Gormek isterseniz **Ayarlar > Sorgu satirlarini tabloda goster** secenegini acin.
5. Alan adi kayitlari (MX, SPF, DMARC, NS) adresin kendisi hakkinda degil
   saglayicisi hakkinda bilgidir; bu yuzden "Alan adi:" onekiyle yazilir.

---

## 8. Klavye kisayollari

Tam liste **Ayarlar** sekmesindedir. Kisayollar calisir ama arayuzde yer kaplamaz.

| Kisayol | Islev |
|---|---|
| F5 | Bulundugun paneli tara |
| Ctrl+Shift+S | Genis tarama |
| Ctrl+Shift+T | Toplu tarama |
| Ctrl+F / Esc | Filtreye git / filtreyi temizle |
| Ctrl+C / Ctrl+Shift+C | Secili satiri / tum sonuclari kopyala |
| Ctrl+N / Ctrl+S / Ctrl+Shift+L | Yeni vaka / vakaya kaydet / vaka listesi |
| Ctrl+PageUp / Ctrl+PageDown | Onceki / sonraki panel |
| Ctrl+B / Ctrl+D | Kenar cubugu / detay paneli |
| Ctrl+, / Ctrl+L | Ayarlar / gunluk |
| F1 / F11 | Kilavuz / tam ekran |

---

## 9. Istege Bagli API Anahtarlari

Anahtarsiz calisan tek iki kontrol vardir:

- **VirusTotal** - dosya karmasi zararlili taramasi
- **AbuseIPDB** - IP kara liste skoru

Anahtarlari **Ayarlar** sekmesine yazin. Anahtar yoksa ilgili kontrol
"anahtar gerekli" notuyla atlanir; diger kontroller etkilenmez.

**GitHub** modulu masaustundeki github_token.txt dosyasini otomatik bulur.

---

## 10. Komut Satiri

    python launcher.py --module target --target "kullaniciadi" --json sonuc.json
    python launcher.py --module usernames --target "kullaniciadi" --report rapor.html
    python launcher.py --module domain --target "example.com"
    python launcher.py --module ip --target 8.8.8.8 --quiet

Moduller: target, usernames, deep, email, phone, domain, ip, mailtrace, media,
files, search, archive, github, leaks, dorks, social, otx, feodo, isc, bgp,
peeringdb, asnlookup, pdns, certspotter, subcenter, urlscan, dohdns, dnsbl,
dorkbrowser, shot.

Yeni moduller ornegi:

    python launcher.py --module otx --target 8.8.8.8
    python launcher.py --module dohdns --target example.com
    python launcher.py --module bgp --target AS15169
    python launcher.py --module shot --target https://example.com --path goruntu.png

Sosyal medya ornegi (Chrome ile TikTok + Instagram):

    python launcher.py --module social --target kullaniciadi --quiet

---

## 11. Telefon Koprusu (cagri kayitlari)

Telefonunuzun cagri kayitlarini ayni Wi-Fi agindaki laptopa gonderir. Laptop
numarayi alir, kaydeder ve istege bagli olarak numara uzerinde OSINT
zenginlestirmesi calistirir (ulke / operator, web izleri).

**Laptop tarafi**

1. **Telefon Koprusu** sekmesini acin.
2. Port (varsayilan 8765) ve jetonu belirleyip **Baslat** dugmesine basin.
3. Ekrandaki yerel ag adresini (ornek http://192.168.1.10:8765) ve jetonu not alin.

**Telefon tarafi**

1. Wanta OSINT Android uygulamasini acin, **Telefon Koprusu** bolumune gecin.
2. Ilk calistirmada cagri kaydi iznini onaylayin.
3. Laptop adresini ve jetonu girin, **Baglantiyi dene** ile dogrulayin.
4. **Cagrilari gonder** dugmesine basin. Son gonderilen kayittan sonraki kayitlar
   gonderilir; ayni kayit iki kez gonderilmez.

**Ne gonderilir, ne gonderilmez**

- Gonderilen: numara, kayitli ad, cagri turu (gelen / giden / cevapsiz), sure, tarih.
- **Gonderilmeyen: arayanin IP adresi.** GSM ve VoIP aramalarda arayan tarafin IP
  adresi aliciya ulasmaz; hicbir yazilim bunu elde edemez. Kaydedilen cihaz_ip
  alani yalnizca sizin telefonunuzun yerel ag adresidir.

**Guvenlik**

- Jeton uretildiyse tum isteklerde X-Wanta-Token basligi zorunludur.
- Jeton bos birakilirsa sunucu yalnizca 127.0.0.1 uzerinden gelen isteklere yanit verir.
- Kopru yalnizca yerel agda dinler; internete acilmaz.

---

## 12. Sosyal Medya (TikTok / Instagram / YouTube / X)

TikTok, Instagram, YouTube ve X otomatik isteklere engel sayfasi doner. **Sosyal Medya**
sekmesi bu yuzden sistemdeki Google Chrome'u kullanir.

1. Sekmede kullanici adini yazin (adres de yapistirabilirsiniz).
2. TikTok, Instagram, YouTube ve/veya X kutusunu secin, **Tara** dugmesine basin.
3. Uygulama Chrome'u gizli modda calistirir, sayfayi yukler ve okur. TikTok 30-45 saniye
   surebilir.

**Sonuc ne anlama gelir**

- **Hesap bulundu:** sayfada profil verisi okundu; takipci, takip, begeni, video sayisi,
  biyografi, dogrulanmis rozet ve gizlilik durumu yazilir.
- **Hesap bulunamadi:** sayfa bu hesabin olmadigini soyluyor.
- **Hesap dogrulanamadi:** veri okunamadi (giris duvari, captcha veya engel). Uygulama
  tahmin yurutmez; "TikTok'u tarayicida ac" dugmesiyle sayfayi kendiniz gorebilirsiniz.

**Hesap ne zaman acildi**

- **TikTok:** sayfada gomulu createTime alani hesabin gercek acilis tarihidir; ayrica son
  takma ad degisikligi (nickNameModifyTime) raporlanir.
- **Instagram:** cikis yapilmis profil sayfasinda acilis tarihi yoktur; uygulama
  "sayfada yok" der ve tahmin yurutmez.
- **Arsiv kaniti:** iki platformda da Wayback'teki en eski kopya raporlanir; bu, hesabin
  en gec o tarihte var oldugunu gosterir.

**YouTube ve X'te ne okunur**

- **YouTube:** kanal kimligi, gorunen ad, biyografi, kanal adresi, anahtar kelimeler,
  aile dostu bayragi, avatar, abone sayisi ve video sayisi okunur. Olmayan kanal
  "404 Not Found" basligi ile "yok" olarak raporlanir.
- **X (Twitter):** gorunen ad, biyografi, takipci sayisi, takip edilen sayisi, gonderi
  sayisi, katilma tarihi, avatar ve kapak gorseli okunur. Olmayan hesap
  "Sayfa bulunamadi" basligi ile "yok" olarak raporlanir.
- **X'te raporlanmayan:** profil sayfasinda kullanici kimlik numarasi bulunmaz;
  uygulama bu alani uretmez.

**Kime ait**

Acik kaynaklardan kesin kimlik cikmaz. Uygulama yalnizca sayfada gercekten gorunen veriyi
raporlar: gorunen ad, biyografi, biyografi baglantilari ve biyografide gecen e-posta /
telefon numarasi. Ayni kisinin baska hesaplarini bulmak icin **Hesap Eslestirme** sekmesi
avatar ve biyografi benzerligini kullanir.

**Notlar**

- Ek kutuphane kurulmaz; yalnizca sistemde Chrome (veya Edge) olmali.
- Sizin Chrome profiliniz kullanilmaz; ayri bir profil dizini kullanilir.
- Instagram'da cikis yapilmis sayfada gonderi tarihleri gomulu degildir; son gonderi tarihi
  raporlanmaz. TikTok'ta sayfaya gomulu tek videonun tarihi gosterilir; en yeni gonderi
  olmayabilir.

---

## 13. Yeni araclar ve paneller (v1.4.0)

### DoH DNS

Yerel DNS cozucunuz bulunamayan adlari baska bir IP'ye yonlendirebilir; bu durumda
"bu alan adi var mi" sorusu yanlis cevaplanir. **DoH DNS** sekmesi sorgulari dogrudan
Cloudflare ve Google cozuculerine HTTPS uzerinden gonderir.

- Alan adi girilirse A, AAAA, MX, TXT, NS, CNAME, SOA ve CAA kayitlari sorulur.
- IP girilirse ters DNS (PTR) sorgulanir.
- Alan adi yoksa "Alan adi yok (NXDOMAIN)" olarak raporlanir.

### Dork (Tarayici)

**Dork Tarayici** sekmesi sorgulari yalnizca uretir. **Dork (Tarayici)** sekmesi ise
Bing'i sistemdeki Google Chrome ile gizli modda acar ve sorgulari gercekten calistirir.

- Sorgular tirnakli hedefle kurulur: "hedef", "hedef" filetype:pdf, "hedef" "index of", "@hedef".
- Yalnizca adresinde, basliginda veya ozetinde hedefin gectigi sonuclar bulgu olur.
- Bing `site:` isleci guvenilir calismadigi icin kullanilmaz.

### Ekran Goruntusu

Adresi gizli Chrome ile acar ve PNG olarak kaydeder. Dosya yolu bos birakilirsa uygulama
veri klasorundeki `ekran_goruntuleri` dizinine yazilir. Genislik ve yukseklik ayarlanabilir.

### Yerel Araclar

Ag sorgusu yapmadan calisan uc arac:

- **IP / CIDR hesaplayici:** ag adresi, yayin adresi, kullanilabilir adres araligi,
  toplam adres sayisi ve "bu IP bu agin icinde mi" kontrolu.
- **Kod cozucu:** Base64, URL, hex, ROT13, ikili ve ters cevirici; ayrica otomatik tespit.
- **Zaman damgasi donusturucu:** Unix saniye / milisaniye, ISO 8601 ve okunabilir tarih.

### Tarama Gecmisi, Istatistikler, Bulgu Notlari

- **Tarama Gecmisi:** vakalara kaydedilmis tum taramalar; bir satiri secince bulgulari
  alt panelde gosterilir.
- **Istatistikler:** vaka veritabanindaki ozet sayilar, onem ve modul dagilimlari.
- **Bulgu Notlari:** vakaya kaydedilmis bulgulara not eklenir. Notlar veritabaninda
  saklanir, raporlara girmez.

### Izleme zamanlayici

**Izleme Listesi** sekmesindeki zamanlayici, listedeki hedefleri belirlediginiz aralikta
otomatik yeniden tarar. Onay kutusunu acin, araligi (dakika) girin ve durumu izleyin.
Ayar `settings.json` dosyasina yazilir; uygulama acilirken son durum geri yuklenir.

### Yedekleme, geri yukleme ve XLSX

**Vaka / Rapor** sekmesindeki **Yedekle** dugmesi vaka veritabanini bir dosyaya kopyalar;
**Geri yukle** dugmesi secilen yedekten geri yukler. **XLSX** dugmesi raporu Excel
dosyasi olarak yazar; ek kutuphane gerekmez.

---

## 14. Gelistirme

    # testler
    python tests/smoke_check.py    # canli ag dogrulamasi + sahte bulgu denetimi
    python tests/gui_smoke.py      # arayuz dogrulamasi
    python tests/gui_menu.py       # sade arayuz + kisayollar + sorgu filtresi
    python tests/case_flow.py      # vaka akisi
    python tests/deep_check.py     # derin profil + baslik izi
    python tests/features_check.py # 107 kontrol (cevrimdisi); --live ile canli kaynaklar
    python tests/gui_features.py   # 28 sekme + grafik + zaman cizelgesi + kopru

    # EXE derle
    cd build && powershell -ExecutionPolicy Bypass -File build_exe.ps1

    # APK derle (yerel)
    pip install buildozer cython
    cd android && buildozer android debug

    # GitHub'a yayinla
    python tools/publish_release.py --repo WantaOsint --tag v1.4.0
    python tools/push.py "degisiklik mesaji"
    python tools/dispatch_apk.py --tag v1.4.0

Cekirdek API (src/wanta_osint/core/) ve moduller (src/wanta_osint/modules/)
arayuzden bagimsizdir.
