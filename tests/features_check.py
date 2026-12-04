"""Yeni ozelliklerin dogrulama testi.

Once cevrimdisi (internet gerektirmeyen) kontrolleri yapar, sonra --live ile
verilenirse canli ag uzerinden ornek hedeflerle kaynaklari dener.

Calistirma:
    python tests/features_check.py
    python tests/features_check.py --live
"""

from __future__ import annotations

import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

FAILURES = []


def check(label, condition, detail=""):
    status = "OK  " if condition else "HATA"
    print("[{}] {}{}".format(status, label, (" -> " + str(detail)) if detail and not condition else ""))
    sys.stdout.flush()
    if not condition:
        FAILURES.append(label)


def offline():
    from wanta_osint.core import avatar, compare, derive, similarity, watchlist
    from wanta_osint.core.bridge import Bridge, new_token, normalize_type
    from wanta_osint.core.health import EngineHealth, RateLimiter
    from wanta_osint.modules import phone
    from wanta_osint.modules import githubsecrets
    from wanta_osint.modules import timeline as timeline_module

    # --- telefon tablosu -------------------------------------------------
    info = phone.normalize_number("+905321234567")
    check("Telefon +90 532 -> Turkcell", info["operator"] == "Turkcell", info)
    check("Telefon +90 542 -> Vodafone",
          phone.normalize_number("+905421234567")["operator"] == "Vodafone")
    check("Telefon +90 555 -> Turk Telekom",
          phone.normalize_number("+905551234567")["operator"] == "Turk Telekom")
    check("Telefon ulusal 0532 -> TR varsayimi",
          phone.normalize_number("0532 123 45 67")["country_code"] == "90")
    check("Telefon sabit 0212 -> Istanbul",
          phone.normalize_number("+902123456789")["il"] == "Istanbul (Avrupa)")
    check("Telefon 0850 -> ozel",
          "VoIP" in phone.normalize_number("+908501234567")["ozel"])
    check("Telefon +49 -> Almanya",
          phone.normalize_number("+4915112345678")["country"] == "Almanya")

    # --- varyasyon / benzerlik ------------------------------------------
    variants = derive.variants("ahmet.yilmaz", limit=20)
    check("Varyasyon uretildi", len(variants) >= 8, variants)
    check("Varyasyonlar benzersiz",
          len(set(item.lower() for item in variants)) == len(variants))
    from_email = derive.from_email("ahmet.yilmaz@example.com")
    check("E-postadan aday", "ahmetyilmaz" in [item.lower() for item in from_email], from_email)
    from_name = derive.from_name("Ahmet Yilmaz")
    check("Isimden aday", len(from_name) >= 5, from_name)
    check("Benzerlik ayni metin", similarity.similarity("kedi", "kedi") == 1.0)
    check("Benzerlik farkli metin", similarity.similarity("kedi", "masa") < 0.5)

    # --- avatar ----------------------------------------------------------
    check("Avatar mesafe", avatar.distance("00ff", "00fe") == 1)
    check("Avatar mesafe farkli", avatar.distance("0" * 16, "f" * 16) == 64)
    check("Avatar gecersiz", avatar.distance("", "ffff") == 999)

    # --- karsilastirma ---------------------------------------------------
    left = [{"title": "A", "value": "1"}, {"title": "B", "value": "2"}]
    right = [{"title": "A", "value": "1"}, {"title": "C", "value": "3"}]
    report = compare.compare_sets(left, right)
    check("Karsilastirma ortak", report["ortak_sayisi"] == 1, report)
    check("Karsilastirma oran", report["oran"] == 33.3, report["oran"])

    # --- izleme listesi --------------------------------------------------
    class FakeFinding:
        def __init__(self, title, value):
            self.title = title
            self.value = value

    class FakeResult:
        def __init__(self, items):
            self._items = items

        def real_findings(self):
            return self._items

    snap_a = watchlist.snapshot(FakeResult([FakeFinding("A", "1")]))
    snap_b = watchlist.snapshot(FakeResult([FakeFinding("A", "1"), FakeFinding("B", "2")]))
    changes = watchlist.diff(snap_a["anahtarlar"], snap_b["anahtarlar"])
    check("Izleme degisim", changes["degisim"] == 1 and changes["eklenen"] == 1, changes)
    check("Izleme degisim yok",
          watchlist.diff(snap_a["anahtarlar"], snap_a["anahtarlar"])["degisim"] == 0)

    # --- izleme veritabani (gercek tur) ---------------------------------
    import tempfile

    db_path = os.path.join(tempfile.gettempdir(),
                           "wanta_izleme_test_{}.sqlite3".format(os.getpid()))
    if os.path.exists(db_path):
        try:
            os.remove(db_path)
        except Exception:
            pass
    try:
        wl = watchlist.Watchlist(path=db_path)
        check("Izleme veritabani hazir", not wl.error, wl.error)
        first_id = wl.add("Ornek", "target", "ornek_hedef", "kisa not")
        rows = wl.list()
        check("Izleme kaydi eklendi",
              len(rows) == 1 and rows[0]["hedef"] == "ornek_hedef", rows)
        check("Izleme notu saklandi", rows[0].get("notlar") == "kisa not", rows[0])
        wl.record_check(first_id, snap_b, changes)
        check("Izleme gecmisi yazildi", len(wl.history(first_id)) == 1, wl.history(first_id))
        check("Izleme ozeti guncellendi",
              int(wl.get(first_id).get("son_sayi") or 0) == 2, wl.get(first_id))
        wl.remove(first_id)
        check("Izleme kaydi silindi", wl.list() == [], wl.list())
    except Exception as exc:
        check("Izleme veritabani turu", False, exc)
    finally:
        try:
            os.remove(db_path)
        except Exception:
            pass

    # --- zaman cizelgesi -------------------------------------------------
    check("Tarih ayiklama ISO", timeline_module.dates("kayit 2021-05-04") == ["2021-05-04"])
    check("Tarih ayiklama TR", timeline_module.dates("olusturma 04.05.2021") == ["2021-05-04"])
    check("Tarih ayiklama Wayback",
          timeline_module.dates("20230514123045") == ["2023-05-14"])
    check("Tarih ayiklama gecersiz", timeline_module.dates("2021-13-45") == [])

    # --- gizli anahtar taramasi -----------------------------------------
    hits = githubsecrets.scan_text("AKIAIOSFODNN7EXAMPLE ve ghp_" + "a" * 36)
    check("Gizli anahtar tespit", len(hits) >= 2, hits)
    check("Gizli anahtar maskelendi",
          all("*" in hit["maskeli"] for hit in hits), hits)
    check("Gizli anahtar yok", githubsecrets.scan_text("merhaba dunya") == [])

    # --- DNS ele gecirme korumasi ----------------------------------------
    from wanta_osint.core import dnsutil
    check("DNS ele gecirme tespiti", isinstance(dnsutil.resolver_hijacks(), bool))
    check("DNS ele gecirme sonucu", dnsutil.resolver_hijacks() is True or dnsutil.resolver_hijacks() is False)

    # --- hiz sinirlayici / motor sagligi --------------------------------
    limiter = RateLimiter(interval=0.05)
    started = time.time()
    limiter.wait("https://ornek.com/a")
    limiter.wait("https://ornek.com/b")
    check("Hiz sinirlayici bekletir", (time.time() - started) >= 0.04)

    health = EngineHealth(cooldown=5)
    check("Motor saglikli baslar", health.ok("Bing"))
    health.report("Bing", False)
    check("Motor engellenir", not health.ok("Bing"))
    check("Motor listesi", health.healthy(["Bing", "DuckDuckGo"]) == ["DuckDuckGo"])

    # --- kopru (yerel sunucu) -------------------------------------------
    db = os.path.join(os.environ.get("TEMP", "."), "wanta_kopru_test_{}.sqlite3".format(os.getpid()))
    if os.path.exists(db):
        try:
            os.remove(db)
        except Exception:
            pass
    token = new_token()
    bridge = Bridge(host="127.0.0.1", port=0, token=token, db_path=db)
    bridge.start()
    try:
        import json
        import urllib.request

        base = "http://127.0.0.1:{}".format(bridge.port)
        with urllib.request.urlopen(base + "/ping", timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8"))
        check("Kopru ping", payload.get("ok") is True, payload)

        body = json.dumps({"cihaz": "test", "kayitlar": [
            {"numara": "+905321234567", "ad": "Deneme", "tur": "incoming", "sure": 42},
        ]}).encode("utf-8")
        request = urllib.request.Request(base + "/cagri", data=body, method="POST",
                                         headers={"Content-Type": "application/json",
                                                  "X-Wanta-Token": token})
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8"))
        check("Kopru kayit ekleme", payload.get("eklenen") == 1, payload)

        request = urllib.request.Request(base + "/cagrilar",
                                         headers={"X-Wanta-Token": token})
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8"))
        records = payload.get("kayitlar") or []
        check("Kopru kayit okuma", len(records) == 1, payload)
        check("Kopru kayit alanlari",
              records and records[0]["numara"] == "+905321234567"
              and records[0]["tur_tr"] == "Gelen", records)
        check("Kopru cihaz IP", records and records[0]["cihaz_ip"] == "127.0.0.1", records)

        try:
            request = urllib.request.Request(base + "/cagrilar")
            urllib.request.urlopen(request, timeout=5)
            check("Kopru yetkisiz erisim reddi", False, "401 bekleniyordu")
        except urllib.error.HTTPError as exc:
            check("Kopru yetkisiz erisim reddi", exc.code == 401, exc.code)
    finally:
        bridge.stop()
        try:
            os.remove(db)
        except Exception:
            pass

    check("Kopru tur cevirisi", normalize_type("3") == "missed")
    check("Kopru tur cevirisi metin", normalize_type("INCOMING") == "incoming")

    # --- telefon tarafi (cagri kaydi) -----------------------------------
    from wanta_osint import calllog

    check("Kopru adres bicimi",
          calllog.normalize_url("192.168.1.10:8765") == "http://192.168.1.10:8765")
    check("Kopru adres bos", calllog.normalize_url("   ") == "")
    check("Kopru adres http korunur",
          calllog.normalize_url("http://10.0.0.5:8765/") == "http://10.0.0.5:8765")

    sample = [
        {"numara": "+905321234567", "ad": "Deneme", "tur": 1, "sure": 12, "tarih": 1000},
        {"numara": "", "ad": "Bos", "tur": 2, "sure": 0, "tarih": 2000},
        {"numara": "+905551112233", "ad": "", "tur": "3", "sure": "5", "tarih": "3000"},
    ]
    payload = calllog.build_payload("Test Cihaz", sample)
    check("Kopru yukleme bicimi",
          payload["cihaz"] == "Test Cihaz" and len(payload["kayitlar"]) == 2, payload)
    check("Kopru kayit alanlari",
          payload["kayitlar"][1]["tur"] == 3 and payload["kayitlar"][1]["sure"] == 5
          and payload["kayitlar"][1]["tarih"] == 3000, payload["kayitlar"])
    check("Kopru yeni kayit ayrimi",
          len(calllog.new_records(sample, 1000)) == 2
          and len(calllog.new_records(sample, 3000)) == 0)
    check("Kopru izin listesi",
          any("READ_CALL_LOG" in item for item in calllog.PERMISSIONS))
    try:
        calllog.read_call_log(limit=1)
        check("Cagri kaydi masaustunde reddedilir", False, "hata bekleniyordu")
    except Exception as exc:
        check("Cagri kaydi masaustunde reddedilir", True, str(exc))

    # --- sosyal medya (tarayici) ayristirma -----------------------------
    from wanta_osint.core import browser as browser_core
    from wanta_osint.modules import social

    tt_html = (
        '<html><head><title>TikTok (@ornek) | TikTok</title></head><body><script>'
        '{"__DEFAULT_SCOPE__":{"webapp.user-detail":{"userInfo":{"user":'
        '{"id":"1","uniqueId":"ornek","nickname":"Ornek Hesap",'
        '"signature":"Merhaba dunya iletisim: destek@ornek-firma.com.tr",'
        '"createTime":1425144149,"nickNameModifyTime":1638559600,'
        '"verified":true,"privateAccount":false},"stats":{"followerCount":1234,'
        '"followingCount":56,"heartCount":7890,"videoCount":12,"friendCount":3}}}}}'
        '</script></body></html>'
    )
    tt = social.parse_tiktok(tt_html, "ornek")
    check("TikTok ayristirma: hesap var", tt["durum"] == "var", tt)
    check("TikTok ayristirma: sayaclar",
          tt["takipci"] == 1234 and tt["video"] == 12 and tt["dogrulanmis"] is True, tt)
    check("TikTok ayristirma: olusma tarihi", tt.get("olusturma") == 1425144149, tt)
    check("TikTok ayristirma: takma ad degisikligi",
          tt.get("takma_ad_degisikligi") == 1638559600, tt)

    from wanta_osint.core.findings import Result as SocialResult

    social_result = SocialResult(module="social", target="ornek")
    social._add_findings(social_result, tt)
    titles = [item.title for item in social_result.findings]
    check("Sosyal bulgu: olusma tarihi",
          any("Hesap olusma tarihi" in item for item in titles), titles)
    check("Sosyal bulgu: eski video tarihi kaldirildi",
          not any("gomulu video" in item for item in titles), titles)
    check("Sosyal bulgu: biyografi e-postasi",
          any("Biyografide e-posta" in item for item in titles), titles)
    check("Sosyal bulgu: kimlik numarasi",
          any("Kullanici kimligi" in item for item in titles), titles)
    tt_missing = social.parse_tiktok(
        '<html><head><title>Bu hesap bulunamadı.</title></head>'
        '<body>{"statusCode":10221}</body></html>', "olmayan")
    check("TikTok ayristirma: hesap yok", tt_missing["durum"] == "yok", tt_missing)
    tt_unknown = social.parse_tiktok("<html><body>bos</body></html>", "ornek")
    check("TikTok ayristirma: belirsiz", tt_unknown["durum"] == "belirsiz", tt_unknown)

    ig_html = (
        '<html><head><title>Instagram (@ornek)</title></head><body><script>'
        '{"data":{"user":{"username":"ornek","full_name":"Ornek","biography":"Bio metni",'
        '"is_private":false,"is_verified":true,"follower_count":4321,'
        '"following_count":21}}}'
        '</script><div>"profile_id":"25025320"</div></body></html>'
    )
    ig = social.parse_instagram(ig_html, "ornek")
    check("Instagram ayristirma: hesap var", ig["durum"] == "var", ig)
    check("Instagram ayristirma: sayaclar",
          ig["takipci"] == 4321 and ig["takip"] == 21 and ig["gizli"] is False, ig)
    check("Instagram ayristirma: kimlik numarasi", ig.get("id") == "25025320", ig)

    ig_result = SocialResult(module="social", target="ornek")
    social._add_findings(ig_result, ig)
    ig_titles = [item.title for item in ig_result.findings]
    check("Instagram bulgu: acilis tarihi yok bilgisi",
          any("Acilis tarihi" in item for item in ig_titles), ig_titles)
    ig_missing = social.parse_instagram(
        '<html><head><title>Profile mevcut değil • Instagram</title></head>'
        '<body></body></html>', "olmayan")
    check("Instagram ayristirma: hesap yok", ig_missing["durum"] == "yok", ig_missing)
    check("Sosyal adres bicimi",
          social.profile_url("tiktok", "ornek") == "https://www.tiktok.com/@ornek"
          and social.profile_url("instagram", "ornek") == "https://www.instagram.com/ornek/")
    check("Sosyal hedeften ad ayiklama",
          social._username_from_target("https://www.tiktok.com/@ornek") == "ornek"
          and social._username_from_target("@ornek") == "ornek")
    yt_html = (
        '<html><head><title>Ornek Kanal - YouTube</title>'
        '<meta property="og:title" content="Ornek Kanal">'
        '<meta property="og:url" content="https://www.youtube.com/channel/UCabcdefghijklmnopqrstuv">'
        '<meta property="og:image" content="https://yt3.googleusercontent.com/avatar.jpg">'
        '<meta property="og:description" content="Kanal aciklamasi">'
        '</head><body><script>var ytInitialData = {"externalId":"UCabcdefghijklmnopqrstuv",'
        '"vanityChannelUrl":"http://www.youtube.com/@ornek","keywords":"ornek kanal",'
        '"isFamilySafe":true};</script>'
        '<span aria-label="1,2 milyon abone, 345 video"></span></body></html>'
    )
    yt = social.parse_youtube(yt_html, "ornek")
    check("YouTube ayristirma: kanal var", yt["durum"] == "var", yt)
    check("YouTube ayristirma: kanal kimligi",
          yt.get("id") == "UCabcdefghijklmnopqrstuv", yt)
    check("YouTube ayristirma: abone ve video",
          yt.get("abone_metin") == "1,2 milyon abone" and yt.get("video_metin") == "345 video", yt)
    yt_missing = social.parse_youtube(
        "<html><head><title>404 Not Found</title></head></html>", "olmayan")
    check("YouTube ayristirma: kanal yok", yt_missing["durum"] == "yok", yt_missing)

    x_html = (
        '<html><head><title>Ornek Hesap (@ornek) / X</title>'
        '<meta property="og:description" content="Kisa biyografi">'
        '<meta property="og:image" content="https://pbs.twimg.com/profile_images/1.jpg">'
        '<meta name="twitter:creator" content="@ornek">'
        '<meta name="twitter:label1" content="Gönderiler">'
        '<meta name="twitter:data1" content="1.234">'
        '<meta name="twitter:label2" content="Katılma tarihi">'
        '<meta name="twitter:data2" content="Mart 2011">'
        '</head><body>'
        '<a href="/ornek/verified_followers"><div><span class="x">12,3&nbsp;B</span></div></a>'
        '<a href="/ornek/following"><div><span class="x">45</span></div></a>'
        '</body></html>'
    )
    x_info = social.parse_x(x_html, "ornek")
    check("X ayristirma: hesap var", x_info["durum"] == "var", x_info)
    check("X ayristirma: katilma tarihi", x_info.get("katilma") == "Mart 2011", x_info)
    check("X ayristirma: takipci", x_info.get("takipci_metin") == "12,3 B", x_info)
    check("X ayristirma: takip edilen", x_info.get("takip_metin") == "45", x_info)
    x_missing = social.parse_x(
        "<html><head><title>Sayfa bulunamadı / X</title></head></html>", "olmayan")
    check("X ayristirma: hesap yok", x_missing["durum"] == "yok", x_missing)
    check("Sosyal adres bicimi (YouTube / X)",
          social.profile_url("youtube", "ornek") == "https://www.youtube.com/@ornek"
          and social.profile_url("x", "ornek") == "https://x.com/ornek")
    check("Sosyal hedeften ad (YouTube / X)",
          social._username_from_target("https://www.youtube.com/@Ornek") == "Ornek"
          and social._username_from_target("https://x.com/ornek") == "ornek")

    chrome_path = browser_core.find_chrome()
    check("Tarayici yolu gecerli", chrome_path is None or os.path.isfile(chrome_path),
          chrome_path)
    if chrome_path:
        print("      Tarayici: {} ({})".format(browser_core.browser_name(), chrome_path))

    # --- yerel araclar (v1.4.0) ---------------------------------------
    from wanta_osint.core import codec, doh, netcalc, timeutil

    cidr = netcalc.calculate("192.168.1.0/24", "192.168.1.5")
    cidr_values = dict(cidr["satirlar"])
    check("CIDR: ag adresi", cidr_values.get("Ag adresi") == "192.168.1.0", cidr)
    check("CIDR: yayin adresi", cidr_values.get("Yayin adresi") == "192.168.1.255", cidr)
    check("CIDR: kullanilabilir adres", cidr_values.get("Kullanilabilir adres") == "254", cidr)
    check("CIDR: icinde mi", cidr_values.get("192.168.1.5 bu agda mi") == "evet", cidr)
    check("IP: gecersiz adres", netcalc.calculate("999.1.1.1")["tur"] == "hata")

    encoded = codec.encode("Merhaba", "base64")["sonuc"]
    check("Kod cozucu: base64", codec.decode(encoded, "base64")["sonuc"] == "Merhaba", encoded)
    check("Kod cozucu: hex",
          codec.decode(codec.encode("Merhaba", "hex")["sonuc"], "hex")["sonuc"] == "Merhaba")
    check("Kod cozucu: rot13",
          codec.decode(codec.encode("Merhaba", "rot13")["sonuc"], "rot13")["sonuc"] == "Merhaba")
    check("Kod cozucu: url",
          codec.decode(codec.encode("Merhaba dunya", "url")["sonuc"], "url")["sonuc"] == "Merhaba dunya")
    detected = codec.detect("TWVyaGFiYQ==")
    check("Kod cozucu: tespit",
          any(item["tur"] == "base64" and item["sonuc"] == "Merhaba" for item in detected), detected)
    check("Kod cozucu: gecersiz cozme", codec.decode("!!!!", "hex")["hata"] != "")

    stamp_rows = dict(timeutil.convert("1700000000")["satirlar"])
    check("Zaman damgasi: unix -> UTC", stamp_rows.get("UTC") == "2023-11-14 22:13:20", stamp_rows)
    check("Zaman damgasi: ISO", stamp_rows.get("ISO 8601", "").startswith("2023-11-14T22:13:20"),
          stamp_rows)
    check("Zaman damgasi: milisaniye",
          dict(timeutil.convert("1700000000000")["satirlar"]).get("Unix saniye") == "1700000000")
    check("Zaman damgasi: gecersiz", timeutil.convert("anlamsiz")["hata"] != "")

    # --- DoH ayristirma (ag olmadan) -----------------------------------
    parsed = doh._parse(
        {"Status": 0, "Answer": [{"name": "ornek.com", "type": 1, "TTL": 300, "data": "1.2.3.4"}]},
        "Cloudflare", "ornek.com", "A")
    check("DoH: NOERROR ayristirma",
          parsed["ad_kodu"] == "NOERROR" and parsed["cevaplar"][0]["veri"] == "1.2.3.4", parsed)
    parsed_nx = doh._parse({"Status": 3}, "Google", "olmayan.com", "A")
    check("DoH: NXDOMAIN ayristirma",
          parsed_nx["ad_kodu"] == "NXDOMAIN" and not parsed_nx["cevaplar"], parsed_nx)
    check("DoH: ters ad", doh.reverse_pointer("8.8.8.8") == "8.8.8.8.in-addr.arpa")
    check("DoH: gecersiz IP", doh.reverse_pointer("999.1.1.1") == "")

    # --- vaka veritabani: not / gecmis / istatistik / yedek / xlsx ------
    import tempfile
    import zipfile

    from wanta_osint.core.export import write_xlsx
    from wanta_osint.core.findings import Finding, Result
    from wanta_osint.core.store import Store

    store_path = os.path.join(tempfile.gettempdir(),
                              "wanta_store_test_{}.sqlite3".format(os.getpid()))
    backup_path = os.path.join(tempfile.gettempdir(),
                               "wanta_yedek_test_{}.sqlite3".format(os.getpid()))
    xlsx_path = os.path.join(tempfile.gettempdir(), "wanta_test_{}.xlsx".format(os.getpid()))
    for path in (store_path, store_path + ".geri-yukleme-oncesi", backup_path, xlsx_path):
        if os.path.exists(path):
            try:
                os.remove(path)
            except Exception:
                pass
    store = Store(path=store_path)
    case_id = store.create_case("Test vakasi")
    store_result = Result(module="otx", target="ornek.com")
    store_result.add(Finding(module="otx", title="OTX: pulse", value="3", severity="high"))
    store_result.add_query("Sorgu", "ornek.com")
    store_result.finish()
    store.save_result(case_id, store_result)
    finding_id = store.load_case(case_id)["findings"][0]["id"]
    store.set_note(finding_id, "not metni")
    check("Vaka: not kaydedildi", store.get_note(finding_id) == "not metni")
    check("Vaka: not listesi", len(store.notes()) == 1)
    history_rows = store.history()
    check("Vaka: tarama gecmisi",
          len(history_rows) == 1 and history_rows[0]["bulgu_sayisi"] == 1, history_rows)
    stats = store.stats()
    check("Vaka: istatistik",
          stats["vaka"] == 1 and stats["tarama"] == 1 and stats["bulgu"] == 2 and stats["not"] == 1,
          stats)
    store.backup(backup_path)
    store.delete_case(case_id)
    check("Vaka: silindi", len(store.list_cases()) == 0)
    store.restore(backup_path)
    check("Vaka: geri yuklendi", len(store.list_cases()) == 1)
    write_xlsx(xlsx_path, [store_result])
    with zipfile.ZipFile(xlsx_path) as archive:
        parts = archive.namelist()
    check("XLSX: parcalar",
          "xl/worksheets/sheet1.xml" in parts and "[Content_Types].xml" in parts, parts)

    # --- Android giris noktasi -----------------------------------------
    import py_compile

    try:
        py_compile.compile(os.path.join(ROOT, "main.py"), doraise=True)
        check("Android main.py derleniyor", True)
    except Exception as exc:
        check("Android main.py derleniyor", False, exc)
    with open(os.path.join(ROOT, "main.py"), "r", encoding="utf-8") as handle:
        android_source = handle.read()
    lowered = android_source.lower()
    for needle, label in (
        ("calllog.read_call_log", "cagri kaydi okuma"),
        ("calllog.send", "kopruye gonderme"),
        ("calllog.request_permissions", "izin isteme"),
        ("arayanin ip adresi", "arayan IP aciklamasi"),
        ("ulasmaz", "IP siniri aciklamasi"),
    ):
        check("Android main.py: {}".format(label), needle in lowered)
    with open(os.path.join(ROOT, "android", "buildozer.spec"), "r", encoding="utf-8") as handle:
        spec_text = handle.read()
    check("APK izinleri: READ_CALL_LOG", "READ_CALL_LOG" in spec_text)


def live():
    from wanta_osint.core.net import Http
    from wanta_osint.modules import (activity, commoncrawl, crtsh, dnsbl, fediverse,
                                     people, registries, shodan, subdomains, telegram,
                                     whois)

    http = Http(timeout=20, workers=8, use_cache=True)

    def run(label, function, expect_min=1):
        started = time.time()
        try:
            result = function()
        except Exception as exc:
            check(label, False, "{}: {}".format(type(exc).__name__, exc))
            return None
        real = result.real_findings()
        check(label, len(real) >= expect_min,
              "{} bulgu, hatalar: {}".format(len(real), result.errors[:2]))
        print("      {} bulgu | {:.1f} sn | ornek: {}".format(
            len(real), time.time() - started,
            (real[0].title + " = " + str(real[0].value)[:60]) if real else "-"))
        sys.stdout.flush()
        return result

    run("Shodan InternetDB (1.1.1.1)", lambda: shodan.run(http, "1.1.1.1"))
    run("crt.sh (example.com)", lambda: crtsh.run(http, "example.com"))
    run("RDAP whois (example.com)", lambda: whois.run(http, "example.com"))
    run("RDAP whois (8.8.8.8)", lambda: whois.run(http, "8.8.8.8"))
    dnsbl_result = run("DNSBL (8.8.8.8)", lambda: dnsbl.run(http, "8.8.8.8"), expect_min=1)
    if dnsbl_result is not None:
        listed = [item for item in dnsbl_result.real_findings()
                  if str(item.title).startswith("Kara listede:")]
        check("DNSBL yanlis pozitif uretmiyor", not listed,
              [item.value for item in listed])
        if dnsbl_result.meta.get("guvenilir") is False:
            print("      (DNS cozucu NXDOMAIN ele gecirme tespit edildi; sorgulama dogru sekilde atlandi)")
            sys.stdout.flush()
        if dnsbl_result.meta.get("yontem") == "doh":
            print("      (Sorgular DNS over HTTPS ile yapildi)")
            sys.stdout.flush()
    run("Common Crawl (example.com)", lambda: commoncrawl.run(http, "example.com"))
    run("Pasif subdomain (example.com)", lambda: subdomains.run(http, "example.com", resolve=False))
    run("Telegram (telegram)", lambda: telegram.run(http, "telegram"))
    run("Kayit defterleri (sindresorhus)", lambda: registries.run(http, "sindresorhus"))
    run("Wikidata (Albert Einstein)", lambda: people.run(http, "Albert Einstein"))
    run("Fediverse (bsky.app)", lambda: fediverse.run(http, "bsky.app"))
    run("Aktiflik (torvalds)", lambda: activity.run(http, "torvalds"))

    from wanta_osint.modules import githubsecrets
    run("GitHub gizli anahtar (torvalds)",
        lambda: githubsecrets.run(http, "torvalds"), expect_min=1)

    from wanta_osint.modules import social
    run("TikTok (tiktok) - tarayici",
        lambda: social.run(http, "tiktok", platforms=["TikTok"]))
    run("Instagram (instagram) - tarayici",
        lambda: social.run(http, "instagram", platforms=["Instagram"]))
    run("YouTube (google) - tarayici",
        lambda: social.run(http, "google", platforms=["youtube"]))
    run("X / Twitter (google) - tarayici",
        lambda: social.run(http, "google", platforms=["x"]))

    # --- v1.4.0 kaynaklari ---------------------------------------------
    from wanta_osint.modules import (asnlookup, bgp, certspotter, dohdns, dorkbrowser, feodo,
                                     isc, otx, pdns, peeringdb, shot, subcenter, urlscan)
    run("OTX (8.8.8.8)", lambda: otx.run(http, "8.8.8.8"))
    run("OTX (example.com)", lambda: otx.run(http, "example.com"))
    run("Feodo Tracker (8.8.8.8)", lambda: feodo.run(http, "8.8.8.8"))
    run("SANS ISC (8.8.8.8)", lambda: isc.run(http, "8.8.8.8"))
    run("RIPEstat (8.8.8.8)", lambda: bgp.run(http, "8.8.8.8"))
    run("RIPEstat (AS15169)", lambda: bgp.run(http, "AS15169"))
    run("PeeringDB (AS15169)", lambda: peeringdb.run(http, "AS15169"))
    run("ASN lookup (8.8.8.8)", lambda: asnlookup.run(http, "8.8.8.8"))
    run("Pasif DNS (example.com)", lambda: pdns.run(http, "example.com"))
    run("CertSpotter (example.com)", lambda: certspotter.run(http, "example.com"))
    run("subdomain.center (example.com)", lambda: subcenter.run(http, "example.com"))
    run("urlscan.io (example.com)", lambda: urlscan.run(http, "example.com"))
    run("DoH DNS (example.com)", lambda: dohdns.run(http, "example.com"))
    nxdomain = run("DoH DNS (olmayan alan adi)",
                   lambda: dohdns.run(http, "zzz-olmayan-alan-98765.com"))
    if nxdomain is not None:
        check("DoH DNS: NXDOMAIN raporlandi",
              any("NXDOMAIN" in str(item.title) for item in nxdomain.real_findings()))
    doh_dnsbl = run("DNSBL DoH (8.8.8.8)", lambda: dnsbl.run(http, "8.8.8.8", use_doh=True))
    if doh_dnsbl is not None:
        listed = [item for item in doh_dnsbl.real_findings()
                  if str(item.title).startswith("Kara listede:")]
        check("DNSBL DoH yanlis pozitif uretmiyor", not listed,
              [item.value for item in listed])
    run("Dork tarayici (github.com) - tarayici",
        lambda: dorkbrowser.run(http, "github.com", max_dorks=1))
    run("Ekran goruntusu (example.com)", lambda: shot.run(http, "example.com"))


def main():
    live_mode = "--live" in sys.argv
    print("=== CEVRIMDISI KONTROLLER ===")
    offline()
    if live_mode:
        print("")
        print("=== CANLI AG KONTROLLERI ===")
        live()
    print("")
    if FAILURES:
        print("SONUC: {} kontrol basarisiz".format(len(FAILURES)))
        for item in FAILURES:
            print("  - {}".format(item))
        return 1
    print("SONUC: TUM KONTROLLER BASARILI")
    return 0


if __name__ == "__main__":
    sys.exit(main())
