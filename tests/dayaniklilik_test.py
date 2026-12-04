"""Dayaniklilik testi: yeniden deneme, hiz siniri, zaman asimi, onbellek ve
"sahte bulgu yok" kurallarini sahte (mock) HTTP nesneleriyle dogrular.

TAMAMEN CEVRIMDISIDIR: gercek ag erisimi kullanilmaz. requests.Session.request
cagrilirsa test kendini basarisiz sayar.

Calistirma:  python tests/dayaniklilik_test.py
"""

from __future__ import annotations

import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import requests  # noqa: E402

from wanta_osint.core import net as net_module  # noqa: E402
from wanta_osint.core.cache import Cache  # noqa: E402
from wanta_osint.core.findings import Finding, Result  # noqa: E402
from wanta_osint.core.health import RateLimiter  # noqa: E402
from wanta_osint.core.net import Http, Response  # noqa: E402

FAILURES = []


def check(label, condition, detail=""):
    status = "OK  " if condition else "HATA"
    print("[{}] {}{}".format(status, label, (" -> " + str(detail)) if detail and not condition else ""))
    sys.stdout.flush()
    if not condition:
        FAILURES.append(label)


# ----------------------------------------------------------------------
# sahte HTTP nesneleri
# ----------------------------------------------------------------------
class FakeRaw:
    """requests yanitina benzeyen sahte nesne."""

    def __init__(self, status=200, body=b"", headers=None, url="", encoding="utf-8",
                 chunks=None):
        self.status_code = status
        self.headers = dict(headers or {})
        self.url = url
        self.encoding = encoding
        self._body = body
        self._chunks = chunks
        self.closed = False

    @property
    def ok(self):
        return 200 <= int(self.status_code) < 400

    def iter_content(self, chunk_size=65536):
        if self._chunks is not None:
            for chunk in self._chunks:
                yield chunk
            return
        if self._body:
            yield self._body

    def close(self):
        self.closed = True


class FakeSession:
    """Sirali yanit/istisna veren sahte oturum."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = []
        self.headers = {}
        self.proxies = {}
        self.verify = True

    def request(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, "kwargs": kwargs})
        if not self.script:
            raise AssertionError("beklenmeyen ek istek: {}".format(url))
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def mount(self, *args, **kwargs):
        pass

    def close(self):
        pass


class FakeHttp:
    """Modullerin bekledigi arayuzu saglayan sahte istemci."""

    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []
        self.timeout = 15
        self.proxy = ""
        self.verify = True
        self.workers = 1
        self.user_agent = "test"
        self.extra_headers = {}
        self.cache = None
        self.limiter = None
        self.max_bytes = 0
        self.backoff = 0.0
        self.retries = 0

    def cached_get(self, url, namespace="http", **kwargs):
        self.calls.append((namespace, url))
        if self.error is not None:
            raise self.error
        return self.response

    def get(self, url, **kwargs):
        return self.cached_get(url, **kwargs)

    def request(self, method, url, **kwargs):
        return self.cached_get(url, **kwargs)

    def head(self, url, **kwargs):
        return self.cached_get(url, **kwargs)

    def post(self, url, **kwargs):
        return self.cached_get(url, **kwargs)

    def map(self, items, fn, workers=None):
        return [fn(item) for item in items]

    def close(self):
        pass


def make_http(script, retries=2, **kwargs):
    http = Http(retries=retries, **kwargs)
    session = FakeSession(script)
    http._local.session = session
    return http, session


def record_sleeps():
    """net._sleep cagrilarini kaydeder; gercek bekleme yapmaz."""
    recorded = []
    original = net_module._sleep
    net_module._sleep = lambda seconds: recorded.append(float(seconds))
    return recorded, original


def restore_sleep(original):
    net_module._sleep = original


def _no_evidence(result: Result) -> bool:
    return not [item for item in result.findings if item.kind == "evidence"]


# ----------------------------------------------------------------------
# 1) zaman asimi
# ----------------------------------------------------------------------
def test_timeout():
    http, session = make_http([FakeRaw(200, b"ok")])
    http.get("https://ornek.com/a")
    check("Her istekte acik zaman asimi var",
          all(isinstance(call["kwargs"].get("timeout"), int)
              and call["kwargs"]["timeout"] > 0 for call in session.calls),
          session.calls)
    http2, session2 = make_http([FakeRaw(200, b"ok")])
    http2.get("https://ornek.com/b", timeout=3)
    check("Cagriya ozel zaman asimi uygulanir",
          session2.calls[0]["kwargs"].get("timeout") == 3, session2.calls)
    http3, session3 = make_http([FakeRaw(200, b"ok")])
    http3.get("https://ornek.com/c")
    check("Akis modu acik (boyut siniri icin)",
          session3.calls[0]["kwargs"].get("stream") is True, session3.calls)


# ----------------------------------------------------------------------
# 2) yeniden deneme
# ----------------------------------------------------------------------
def test_retry():
    recorded, original = record_sleeps()
    try:
        http, session = make_http([FakeRaw(429, b"", {"Retry-After": "0"}),
                                   FakeRaw(200, b"tamam")])
        response = http.get("https://ornek.com/a")
        check("429 sonrasi yeniden denenir", response.ok and response.attempts == 2,
              (response.status, response.attempts))
        check("Yeniden deneme sayisi kayitli", len(session.calls) == 2, len(session.calls))

        http, session = make_http([FakeRaw(503, b""), FakeRaw(500, b""), FakeRaw(200, b"tamam")])
        recorded.clear()
        response = http.get("https://ornek.com/b")
        check("5xx hatalari yeniden denenir", response.ok and response.attempts == 3,
              (response.status, response.attempts))
        check("Ustel geri cekilme uygulanir",
              len(recorded) == 2 and recorded[1] > recorded[0], recorded)
        check("Geri cekilme ust sinirla kirpilir",
              all(item <= net_module.BACKOFF_MAX + net_module.JITTER_MAX for item in recorded),
              recorded)

        http, session = make_http([FakeRaw(429, b"", {"Retry-After": "7"}), FakeRaw(200, b"x")])
        recorded.clear()
        response = http.get("https://ornek.com/c")
        check("Retry-After basligina uyulur",
              response.ok and len(recorded) == 1 and recorded[0] >= 7.0, recorded)

        http, session = make_http([FakeRaw(404, b"yok")])
        recorded.clear()
        response = http.get("https://ornek.com/d")
        check("Kalici hata (404) yeniden denenmez",
              response.status == 404 and len(session.calls) == 1 and not recorded,
              (response.status, len(session.calls)))

        http, session = make_http([FakeRaw(500, b"")])
        recorded.clear()
        response = http.post("https://ornek.com/e", data={"a": "b"})
        check("POST yeniden denenmez (yan etki riski)",
              len(session.calls) == 1 and not response.ok, len(session.calls))
    finally:
        restore_sleep(original)


def test_retry_exhausted():
    recorded, original = record_sleeps()
    try:
        http, session = make_http([requests.exceptions.ConnectTimeout("zaman asimi")] * 3)
        response = http.get("https://ornek.com/a")
        check("Zaman asimi hatasi yeniden denenir", response.attempts == 3, response.attempts)
        check("Tukenen istek sahte veri uretmez",
              (not response.ok and response.status == 0 and response.text == ""
               and response.content == b"" and response.json_data is None
               and bool(response.error)),
              (response.status, response.text, response.error))
        check("Hata metni kaydedilir", "ConnectTimeout" in response.error, response.error)

        http, session = make_http([requests.exceptions.InvalidURL("bozuk adres")])
        response = http.get("https://ornek.com/b")
        check("Kalici ag hatasi yeniden denenmez",
              len(session.calls) == 1 and not response.ok, len(session.calls))
    finally:
        restore_sleep(original)


# ----------------------------------------------------------------------
# 3) yanit boyutu siniri
# ----------------------------------------------------------------------
def test_size_limit():
    http, session = make_http([FakeRaw(200, b"kisa", {"Content-Length": "4"})], max_bytes=100)
    response = http.get("https://ornek.com/a")
    check("Sinir altindaki yanit normal okunur", response.ok and response.text == "kisa",
          response.text)

    http, session = make_http([FakeRaw(200, b"", {"Content-Length": "999999"})], max_bytes=100)
    response = http.get("https://ornek.com/b")
    check("Content-Length siniri asilirsa yanit kullanilmaz",
          (not response.ok and response.truncated and response.text == ""
           and response.content == b"" and response.json_data is None),
          (response.ok, response.truncated, response.text))
    check("Boyut asimi hatasi raporlanir", "siniri asildi" in response.error, response.error)

    http, session = make_http(
        [FakeRaw(200, b"", chunks=[b"a" * 60, b"b" * 60])], max_bytes=100)
    response = http.get("https://ornek.com/c")
    check("Akis sirasinda sinir asilirsa yarim govde donmez",
          (not response.ok and response.truncated and response.text == ""
           and response.content == b""),
          (response.ok, response.truncated, len(response.content)))


# ----------------------------------------------------------------------
# 4) kod cozme / JSON
# ----------------------------------------------------------------------
def test_decode():
    http, _session = make_http([FakeRaw(200, b'{"a": 1}', {"Content-Type": "application/json"})])
    response = http.get("https://ornek.com/a")
    check("JSON cozulur", response.json_data == {"a": 1}, response.json_data)

    http, _session = make_http([FakeRaw(200, b"duz metin")])
    response = http.get("https://ornek.com/b")
    check("JSON olmayan govdede json_data None kalir",
          response.json_data is None and bool(response.json_error), response.json_error)
    check("JSON olmayan govde kod cozme hatasi sayilmaz",
          response.decode_error == "" and response.ok, response.decode_error)

    http, _session = make_http([FakeRaw(200, bytes([0xff, 0xfe]) + b" bozuk", encoding="utf-8")])
    response = http.get("https://ornek.com/c")
    check("Bildirilen kodlama cozulemezse hata kaydedilir",
          bool(response.decode_error) and not response.verified, response.decode_error)

    http, _session = make_http([FakeRaw(200, bytes([0xc3, 0xa7]) + b"a", encoding="")])
    response = http.get("https://ornek.com/d")
    check("Kodlama bildirilmediyse cozme hatasi uretilmez",
          response.decode_error == "" and response.text, response.decode_error)


# ----------------------------------------------------------------------
# 5) hiz siniri
# ----------------------------------------------------------------------
def test_rate_limit():
    limiter = RateLimiter(interval=0.12)
    started = time.time()
    limiter.wait("https://ornek.com/a")
    limiter.wait("https://ornek.com/b")
    same_host = time.time() - started
    check("Ayni ana bilgisayar araliklanir", same_host >= 0.11, same_host)

    started = time.time()
    limiter.wait("https://baska.com/a")
    other_host = time.time() - started
    check("Farkli ana bilgisayar bekletilmez", other_host < 0.05, other_host)

    recorded, original = record_sleeps()
    try:
        http, session = make_http([FakeRaw(200, b"a"), FakeRaw(200, b"b")],
                                  limiter=RateLimiter(interval=0.0))
        http.get("https://ornek.com/1")
        http.get("https://ornek.com/2")
        check("Hiz sinirlayici her istekte uygulanir", len(session.calls) == 2, session.calls)
    finally:
        restore_sleep(original)

    http, session = make_http([FakeRaw(200, b"a")], rate_limit=0.05)
    check("rate_limit parametresi sinirlayici olusturur",
          isinstance(http.limiter, RateLimiter), http.limiter)


# ----------------------------------------------------------------------
# 6) onbellek
# ----------------------------------------------------------------------
def test_cache():
    folder = tempfile.mkdtemp(prefix="wanta_dayaniklilik_")
    path = os.path.join(folder, "onbellek.sqlite3")
    cache = Cache(path=path)

    check("Onbellek anahtari modul ve hedef icerir",
          Cache.make_key("pdns", "https://api/1.2.3.4", "") !=
          Cache.make_key("otx", "https://api/1.2.3.4", "")
          and Cache.make_key("pdns", "https://api/1.2.3.4", "") !=
          Cache.make_key("pdns", "https://api/5.6.7.8", ""))

    http, session = make_http([FakeRaw(200, b"ilk yanit")], cache=cache)
    first = http.cached_get("https://ornek.com/a", namespace="modul")
    second = http.cached_get("https://ornek.com/a", namespace="modul")
    check("Ayni modul + hedef ikinci cagrida aga gitmez",
          len(session.calls) == 1 and second.cached and second.text == "ilk yanit",
          (len(session.calls), second.cached))
    check("Onbellekten gelen yanit isaretlenir", first.cached is False and second.cached is True)

    third = http.cached_get("https://ornek.com/a", namespace="baska_modul")
    check("Farkli modul ayri anahtar kullanir",
          len(session.calls) == 2 and third.cached is False, len(session.calls))

    # bozuk girdi: sahte yanit uretmemeli
    cache.put("bozuk", {"status": "sayi degil", "ok": True, "text": "x"}, "https://ornek.com/b")
    http2, session2 = make_http([FakeRaw(200, b"agdan")], cache=cache)
    response = http2.cached_get("https://ornek.com/b", namespace="bozuk")
    check("Bozuk onbellek girdisi sahte yanit uretmez",
          response.cached is False and response.text == "agdan" and len(session2.calls) == 1,
          (response.cached, response.text))

    # bozuk JSON dogrudan tabloda
    key = Cache.make_key("bozukjson", "https://ornek.com/c")
    with cache._session() as connection:
        connection.execute("INSERT OR REPLACE INTO kayit (anahtar, deger, zaman) VALUES (?, ?, ?)",
                           (key, "{bozuk json", time.time()))
    check("Bozuk JSON girdisi None doner", cache.get("bozukjson", "https://ornek.com/c") is None)
    check("Bozuk JSON girdisi silinir",
          cache.get("bozukjson", "https://ornek.com/c") is None)

    # bozuk zaman damgasi
    key2 = Cache.make_key("bozukzaman", "https://ornek.com/d")
    with cache._session() as connection:
        connection.execute("INSERT OR REPLACE INTO kayit (anahtar, deger, zaman) VALUES (?, ?, ?)",
                           (key2, '{"a": 1}', "zaman degil"))
    check("Bozuk zaman damgasi None doner", cache.get("bozukzaman", "https://ornek.com/d") is None)

    # TTL
    ttl_cache = Cache(path=os.path.join(folder, "ttl.sqlite3"), ttl=1)
    ttl_cache.put("ttl", {"deger": 1}, "hedef")
    check("TTL suresi icinde kayit okunur", ttl_cache.get("ttl", "hedef") == {"deger": 1})
    key3 = Cache.make_key("ttl", "hedef")
    with ttl_cache._session() as connection:
        connection.execute("UPDATE kayit SET zaman = ? WHERE anahtar = ?",
                           (time.time() - 500, key3))
    check("TTL suresi dolmus kayit okunmaz", ttl_cache.get("ttl", "hedef") is None)

    # basarisiz ve yarim yanitlar saklanmaz
    http3, session3 = make_http([FakeRaw(500, b"hata")], cache=cache, retries=0)
    http3.cached_get("https://ornek.com/e", namespace="hata")
    check("Basarisiz yanit onbellege yazilmaz",
          cache.get("hata", "https://ornek.com/e", "") is None)

    http4, _session4 = make_http([FakeRaw(200, b"", {"Content-Length": "999999"})],
                                 cache=cache, max_bytes=10)
    http4.cached_get("https://ornek.com/f", namespace="yarim")
    check("Yarim (kisilmis) yanit onbellege yazilmaz",
          cache.get("yarim", "https://ornek.com/f", "") is None)

    try:
        os.remove(path)
        os.remove(os.path.join(folder, "ttl.sqlite3"))
        os.rmdir(folder)
    except Exception:
        pass


# ----------------------------------------------------------------------
# 7) sahte bulgu yok
# ----------------------------------------------------------------------
def test_no_fake_findings():
    from wanta_osint.modules import pdns, social, urlscan, usernames
    from wanta_osint.modules import subdomains as subs

    failed = Response(url="https://x", status=0, ok=False, error="ConnectTimeout: zaman asimi")

    # --- pasif DNS: basarisiz istekten bulgu uretilmez
    result = pdns.run(FakeHttp(response=failed), "ornek.com")
    check("pdns: basarisiz istekte kanit uretilmez", _no_evidence(result), result.findings)
    check("pdns: hata kaydedilir", bool(result.errors), result.errors)
    check("pdns: durust baslik", any("sorgulanamadi" in item.title for item in result.findings),
          [item.title for item in result.findings])

    # --- pdns: okunamayan 'times' alani 0 gibi uydurulmaz, raporlanir
    payload = {"data": [
        {"rrtype": "A", "query": "ornek.com", "answer": "1.2.3.4", "times": 5,
         "createdTimestamp": 1600000000000, "lastUpdatedTimestamp": 1600000000000,
         "flags": []},
        {"rrtype": "A", "query": "ornek.com", "answer": "5.6.7.8", "times": "bozuk",
         "createdTimestamp": 1600000000000, "lastUpdatedTimestamp": 1600000000000,
         "flags": []},
    ]}
    ok_response = Response(url="https://x", status=200, ok=True, json_data=payload)
    result = pdns.run(FakeHttp(response=ok_response), "ornek.com")
    titles = [item.title for item in result.findings]
    check("pdns: okunamayan gozlem sayisi raporlanir",
          any("eksik gozlem sayisi" in item for item in titles), titles)
    check("pdns: okunamayan sayim hata olarak kaydedilir", bool(result.errors), result.errors)
    check("pdns: gecerli kayitlar bulgu uretir",
          any("A kayitlari" in item for item in titles), titles)
    check("pdns: hedefle ilgisiz kayit bulguya girmez",
          not any("9.9.9.9" in str(item.value) for item in result.findings), titles)

    # --- urlscan
    result = urlscan.run(FakeHttp(response=failed), "ornek.com")
    check("urlscan: basarisiz istekte kanit uretilmez", _no_evidence(result), result.findings)
    check("urlscan: hata kaydedilir", bool(result.errors), result.errors)

    # --- sosyal arsiv: ag hatasi "kayit yok" uretmez
    target = Result(module="social", target="ornek")
    social._add_archive(target, FakeHttp(response=failed), "TikTok",
                        "https://www.tiktok.com/@ornek")
    titles = [item.title for item in target.findings]
    check("social: ag hatasinda 'arsiv kaydi bulunamadi' DENMEZ",
          not any("bulunamadi" in item for item in titles), titles)
    check("social: ag hatasinda 'dogrulanamadi' raporlanir",
          any("dogrulanamadi" in item for item in titles), titles)
    check("social: ag hatasi kaydedilir", bool(target.errors), target.errors)

    # --- sosyal arsiv: kaynak yanit verdi ve kayit yok
    empty = Response(url="https://x", status=200, ok=True,
                     text='[["timestamp","original","statuscode"]]')
    target2 = Result(module="social", target="ornek")
    social._add_archive(target2, FakeHttp(response=empty), "TikTok",
                        "https://www.tiktok.com/@ornek")
    titles2 = [item.title for item in target2.findings]
    check("social: yanit alindiysa 'bulunamadi' raporlanabilir",
          any("bulunamadi" in item for item in titles2), titles2)

    # --- sosyal arsiv: istisna da sahte yokluk uretmez
    target3 = Result(module="social", target="ornek")
    social._add_archive(target3, FakeHttp(error=RuntimeError("beklenmeyen")), "TikTok",
                        "https://www.tiktok.com/@ornek")
    titles3 = [item.title for item in target3.findings]
    check("social: istisna durumunda yokluk iddia edilmez",
          not any("bulunamadi" in item for item in titles3), titles3)

    # --- kullanici adi: okunamayan govde "bulunamadi" uretmez
    unreadable = Response(url="https://x", status=200, ok=True, text="", truncated=True)
    check("usernames: kisilmis govdede sonuc None",
          usernames._mentions_username(unreadable, "ornek") is None)
    state, evidence = usernames._mention_state(unreadable, "ornek", "found", "HTTP 200")
    check("usernames: okunamayan govde 'blocked' olur", state == "blocked", (state, evidence))

    readable = Response(url="https://x", status=200, ok=True, text="profil: ornek")
    check("usernames: okunabilir govdede eslesme bulunur",
          usernames._mention_state(readable, "ornek", "found", "HTTP 200")[0] == "found")
    other = Response(url="https://x", status=200, ok=True, text="baska sayfa")
    check("usernames: okunabilir govdede yokluk raporlanir",
          usernames._mention_state(other, "ornek", "found", "HTTP 200")[0] == "not_found")

    # --- alt alan adlari: tum kaynaklar basarisizsa yokluk iddia edilmez
    original_sources = subs.SOURCES
    try:
        subs.SOURCES = (("KaynakA", lambda http, domain: None),
                        ("KaynakB", lambda http, domain: None))
        result = subs.run(None, "ornek.com", resolve=False)
        titles = [item.title for item in result.findings]
        check("subdomains: tum kaynaklar basarisizsa yokluk DENMEZ",
              not any("bulunamadi" in item for item in titles), titles)
        check("subdomains: 'sorgulanamadi' raporlanir",
              any("sorgulanamadi" in item for item in titles), titles)
        check("subdomains: basarisiz kaynaklar hata olarak yazilir",
              len(result.errors) >= 2, result.errors)

        subs.SOURCES = (("KaynakA", lambda http, domain: []),
                        ("KaynakB", lambda http, domain: []))
        result = subs.run(None, "ornek.com", resolve=False)
        titles = [item.title for item in result.findings]
        check("subdomains: kaynaklar yanit verdiyse yokluk raporlanir",
              any("bulunamadi" in item for item in titles), titles)

        subs.SOURCES = (("KaynakA", lambda http, domain: ["a.ornek.com"]),
                        ("KaynakB", lambda http, domain: None))
        result = subs.run(None, "ornek.com", resolve=False)
        check("subdomains: yalnizca dogrulanmis adlar bulgu olur",
              any("a.ornek.com" in str(item.value) for item in result.findings)
              and not any("b.ornek.com" in str(item.value) for item in result.findings),
              [item.title for item in result.findings])
        check("subdomains: basarisiz kaynak bulguya sizmaz",
              any("KaynakB" in message for message in result.errors), result.errors)
    finally:
        subs.SOURCES = original_sources

    # --- arama: hicbir motor yanit vermezse "sonuc yok" DENMEZ
    from wanta_osint.modules import search as search_module

    original_client = search_module.fast_client
    try:
        class FailingClient(FakeHttp):
            def map(self, items, fn, workers=None):
                return [([], False, "Timeout: zaman asimi") for _engine in items]

        search_module.fast_client = lambda http: FailingClient()
        result = search_module.run(FakeHttp(), "ornek", engines=["Bing"])
        titles = [item.title for item in result.findings]
        check("search: motor yanit vermezse yokluk DENMEZ",
              not any("sonucu bulunamadi" in item for item in titles), titles)
        check("search: 'arama yapilamadi' raporlanir",
              any("yapilamadi" in item for item in titles), titles)
        check("search: motor hatasi kaydedilir", bool(result.errors), result.errors)
    finally:
        search_module.fast_client = original_client


# ----------------------------------------------------------------------
# 8) hata kaydi: sessiz yutma yok
# ----------------------------------------------------------------------
def test_error_logging():
    http, _session = make_http([FakeRaw(200, b"ok")])
    http.limiter = RateLimiter(interval=0.0)

    class BrokenLimiter:
        def wait(self, url):
            raise RuntimeError("sinirlayici bozuk")

    http.limiter = BrokenLimiter()
    response = http.get("https://ornek.com/a")
    check("Hiz sinirlayici hatasi istegi durdurmaz", response.ok, response.error)
    check("Hiz sinirlayici hatasi kaydedilir",
          any("sinirlayici" in item for item in http.notes), http.notes)

    http2, _session2 = make_http([FakeRaw(200, b"ok")])
    http2.cache = object()  # onbellek arayuzu olmayan nesne
    response = http2.cached_get("https://ornek.com/b", namespace="x")
    check("Bozuk onbellek nesnesi istegi bozmaz", response.ok, response.error)
    check("Onbellek hatasi kaydedilir",
          any("onbellek" in item for item in http2.notes), http2.notes)


def main() -> int:
    def forbidden(*args, **kwargs):
        raise AssertionError("GERCEK AG CAGRISI YAPILDI")

    requests.Session.request = forbidden

    print("=== DAYANIKLILIK TESTI (cevrimdisi) ===")
    test_timeout()
    test_retry()
    test_retry_exhausted()
    test_size_limit()
    test_decode()
    test_rate_limit()
    test_cache()
    test_no_fake_findings()
    test_error_logging()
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
