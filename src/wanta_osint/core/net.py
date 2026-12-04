"""HTTP istemci katmani: is parcacigi guvenli oturum, yeniden deneme, proxy.

Kurallar:
  * Her istekte acik zaman asimi vardir; hicbir istek sonsuza kadar beklemez.
  * Gecici hatalarda (429, 5xx, zaman asimi, baglanti hatasi) ustel geri
    cekilmeyle yeniden denenir; "Retry-After" basligina uyulur.
  * Ayni ana bilgisayara art arda istekler hiz sinirlayici ile araliklanir.
  * Yanit boyutu ust sinirla okunur; sinir asilirsa govde KULLANILMAZ ve
    istek basarisiz sayilir (yarim veriden bulgu uretilmez).
  * Kod cozme / JSON hatalari sessizce yutulmaz; `decode_error` alaninda
    saklanir ve cagiran taraf bunu "dogrulanamadi" olarak raporlar.
"""

from __future__ import annotations

import concurrent.futures
import datetime
import email.utils
import json
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, List, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .cache import default_cache
from .health import RateLimiter

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Edg/122.0.0.0",
]

DEFAULT_TIMEOUT = 15
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
CACHE_TEXT_LIMIT = 400000

# Gecici sayilan HTTP kodlari: yeniden denemeye deger.
RETRY_STATUSES = (408, 425, 429, 500, 502, 503, 504)
# Yalnizca yan etkisi olmayan yontemler yeniden denenir.
RETRY_METHODS = ("GET", "HEAD")
# Gecici sayilan ag hatalari (sinif adi olarak).
TRANSIENT_ERROR_NAMES = frozenset([
    "Timeout", "ConnectTimeout", "ReadTimeout", "ConnectionError",
    "ChunkedEncodingError", "ProtocolError",
])
BACKOFF_BASE = 0.5
BACKOFF_MAX = 20.0
JITTER_MAX = 0.1

# Tek noktadan degistirilebilir zaman fonksiyonlari (testler bunlari degistirir).
_sleep = time.sleep
_now = time.time


@dataclass
class Response:
    """Normalize edilmis HTTP yaniti."""

    url: str
    status: int = 0
    ok: bool = False
    text: str = ""
    content: bytes = b""
    headers: dict = field(default_factory=dict)
    final_url: str = ""
    elapsed: float = 0.0
    error: str = ""
    json_data: Any = None
    truncated: bool = False
    decode_error: str = ""
    json_error: str = ""
    attempts: int = 0
    cached: bool = False

    @property
    def blocked(self) -> bool:
        """Bot engeli veya erisim reddi anlamina gelen HTTP kodlari."""
        return self.status in (401, 403, 405, 406, 409, 418, 429, 451)

    @property
    def missing(self) -> bool:
        return self.status in (404, 410)

    @property
    def verified(self) -> bool:
        """Govdesi eksiksiz okunmus ve cozulmus yanit mi?"""
        return bool(self.ok) and not self.truncated and not self.error and not self.decode_error


def _retry_after_seconds(headers: Any) -> Optional[float]:
    """Retry-After basligini saniyeye cevirir; okunamazsa None."""
    try:
        raw = (headers or {}).get("Retry-After")
        if raw is None:
            raw = (headers or {}).get("retry-after")
    except Exception:
        return None
    if raw is None or str(raw).strip() == "":
        return None
    value = str(raw).strip()
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError):
        pass
    try:
        moment = email.utils.parsedate_to_datetime(value)
    except Exception:
        return None
    if moment is None:
        return None
    try:
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=datetime.timezone.utc)
        delta = moment - datetime.datetime.now(datetime.timezone.utc)
        return max(0.0, delta.total_seconds())
    except Exception:
        return None


def _is_transient_error(message: str) -> bool:
    """Hata metni gecici bir ag hatasina mi ait?"""
    name = str(message or "").split(":", 1)[0].strip()
    return name in TRANSIENT_ERROR_NAMES


class Http:
    """Hafif, is parcacigi uyumlu HTTP istemcisi."""

    def __init__(
        self,
        timeout: int = DEFAULT_TIMEOUT,
        proxy: Optional[str] = None,
        verify: bool = True,
        workers: int = 12,
        delay: float = 0.0,
        user_agent: Optional[str] = None,
        headers: Optional[dict] = None,
        retries: int = 2,
        cache: Any = None,
        limiter: Any = None,
        use_cache: bool = False,
        rate_limit: float = 0.0,
        max_bytes: int = DEFAULT_MAX_BYTES,
        backoff: float = BACKOFF_BASE,
    ) -> None:
        self.timeout = int(timeout or DEFAULT_TIMEOUT)
        self.proxy = proxy or ""
        self.verify = bool(verify)
        self.workers = max(1, int(workers or 1))
        self.delay = max(0.0, float(delay or 0))
        self.retries = max(0, int(retries))
        self.user_agent = user_agent or random.choice(USER_AGENTS)
        self.extra_headers = dict(headers or {})
        self.cache = cache if cache is not None else (default_cache() if use_cache else None)
        if limiter is None and rate_limit:
            limiter = RateLimiter(interval=float(rate_limit))
        self.limiter = limiter
        self.max_bytes = max(0, int(max_bytes or 0))
        self.backoff = max(0.0, float(backoff if backoff is not None else BACKOFF_BASE))
        self.notes: List[str] = []
        self._local = threading.local()
        self._sessions: List[requests.Session] = []
        self._lock = threading.Lock()

    def _note(self, message: str) -> None:
        """Hata kaydi: sessizce yutmak yerine izlenebilir tutar."""
        with self._lock:
            self.notes.append(str(message))
            if len(self.notes) > 200:
                self.notes = self.notes[-200:]

    def _build_session(self) -> requests.Session:
        session = requests.Session()
        session.headers.update(
            {
                "User-Agent": self.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9,tr;q=0.8",
                "Connection": "keep-alive",
            }
        )
        if self.extra_headers:
            session.headers.update(self.extra_headers)
        # Yeniden deneme bu katmanda yonetilir; urllib3 tekrarlamaz (cift deneme olmasin).
        retry = Retry(total=0, connect=0, read=0, status=0, redirect=0, other=0)
        adapter = HTTPAdapter(max_retries=retry, pool_connections=32, pool_maxsize=32)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        if self.proxy:
            session.proxies = {"http": self.proxy, "https": self.proxy}
        session.verify = self.verify
        return session

    @property
    def session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            session = self._build_session()
            self._local.session = session
            with self._lock:
                self._sessions.append(session)
        return session

    def close(self) -> None:
        with self._lock:
            for session in self._sessions:
                try:
                    session.close()
                except Exception as exc:
                    self.notes.append("oturum kapatilamadi: {}".format(exc))
            self._sessions.clear()

    # ------------------------------------------------------------------
    # okuma / cozme
    # ------------------------------------------------------------------
    def _read_limited(self, raw) -> tuple:
        """Govdeyi ust sinirla okur: (baytlar, kisaldi_mi)."""
        limit = self.max_bytes
        if limit:
            try:
                declared = int(raw.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                declared = 0
            if declared > limit:
                return b"", True
        chunks: List[bytes] = []
        total = 0
        for chunk in raw.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            if limit and total > limit:
                return b"", True
            chunks.append(chunk)
        return b"".join(chunks), False

    @staticmethod
    def _decode(body: bytes, encoding: str) -> tuple:
        """Baytlari metne cevirir: (metin, hata).

        Sunucunun bildirdigi kodlama cozulemezse hata KAYDEDILIR (sessizce
        yutulmaz); metin yine de okunabilir kalir ama cagiran taraf bunu
        "dogrulanamadi" olarak ele alabilir.
        """
        if not body:
            return "", ""
        declared = str(encoding or "").strip().lower()
        declared_error = ""
        if declared:
            try:
                return body.decode(declared), ""
            except (UnicodeDecodeError, LookupError) as exc:
                declared_error = "{}: {}".format(type(exc).__name__, exc)
        for candidate in ("utf-8", "latin-1"):
            try:
                return body.decode(candidate), declared_error
            except (UnicodeDecodeError, LookupError):
                continue
        return "", declared_error or "kod cozulemedi"

    def _send(self, method: str, url: str, kwargs: dict) -> Response:
        started = _now()
        try:
            raw = self.session.request(method, url, **kwargs)
        except requests.RequestException as exc:
            return Response(url=url, status=0, ok=False,
                            error="{}: {}".format(type(exc).__name__, exc),
                            elapsed=_now() - started)
        except Exception as exc:
            return Response(url=url, status=0, ok=False,
                            error="{}: {}".format(type(exc).__name__, exc),
                            elapsed=_now() - started)

        try:
            try:
                body, truncated = self._read_limited(raw)
            except Exception as exc:
                # Yarim govde bulgu uretmek icin kullanilmaz.
                return Response(url=url, status=int(raw.status_code or 0), ok=False,
                                headers=dict(raw.headers), final_url=raw.url or url,
                                elapsed=_now() - started,
                                error="govde okunamadi: {}: {}".format(type(exc).__name__, exc))
            try:
                encoding = raw.encoding or ""
            except Exception:
                encoding = ""
            text, decode_error = self._decode(body, encoding)
            json_data = None
            json_error = ""
            if body and text:
                try:
                    json_data = json.loads(text)
                except Exception as exc:
                    # JSON olmayan govde (HTML vb.) hata sayilmaz; yalnizca kaydedilir.
                    json_data = None
                    json_error = "JSON cozulemedi: {}".format(exc)
            data = Response(
                url=url,
                status=int(raw.status_code or 0),
                ok=bool(raw.ok),
                text=text,
                content=body,
                headers=dict(raw.headers),
                final_url=raw.url or url,
                elapsed=_now() - started,
                truncated=truncated,
                decode_error=decode_error,
                json_error=json_error,
                json_data=json_data,
            )
            if truncated:
                data.ok = False
                data.text = ""
                data.content = b""
                data.json_data = None
                data.error = "yanit boyutu siniri asildi ({} bayt)".format(self.max_bytes)
            return data
        finally:
            try:
                raw.close()
            except Exception as exc:
                self._note("yanit kapatilamadi: {}".format(exc))

    def _retry_delay(self, response: Response, attempt: int) -> Optional[float]:
        """Yeniden denemek icin bekleme suresi; denemeye degmezse None."""
        if response.truncated:
            return None
        if response.status == 0:
            if not _is_transient_error(response.error):
                return None
        elif response.status not in RETRY_STATUSES:
            return None
        wait = _retry_after_seconds(response.headers)
        if wait is None:
            wait = self.backoff * (2 ** max(0, attempt - 1))
        wait = min(max(0.0, float(wait)), BACKOFF_MAX)
        return wait + random.uniform(0.0, JITTER_MAX)

    # ------------------------------------------------------------------
    # istek
    # ------------------------------------------------------------------
    def request(self, method: str, url: str, timeout: Optional[int] = None, **kwargs) -> Response:
        """Tek bir HTTP istegi; gecici hatalarda yeniden dener.

        Her denemede zaman asimi acikca verilir. Basarisiz hicbir deneme
        bulgu uretmez: yalnizca hata metni doner.
        """
        method_name = str(method or "GET").upper()
        kwargs.setdefault("timeout", int(timeout or self.timeout or DEFAULT_TIMEOUT))
        kwargs.setdefault("allow_redirects", True)
        kwargs["stream"] = True
        started = _now()
        max_attempts = 1 + (self.retries if method_name in RETRY_METHODS else 0)
        attempt = 0
        response: Optional[Response] = None
        while True:
            attempt += 1
            if self.limiter is not None:
                try:
                    self.limiter.wait(url)
                except Exception as exc:
                    self._note("hiz sinirlayici hatasi: {}".format(exc))
            response = self._send(method_name, url, kwargs)
            response.attempts = attempt
            if attempt >= max_attempts:
                break
            delay = self._retry_delay(response, attempt)
            if delay is None:
                break
            self._note("yeniden deneniyor ({}/{}) {} sn: {}".format(
                attempt, max_attempts - 1, round(delay, 2), url[:120]))
            _sleep(delay)
        response.elapsed = _now() - started
        if self.delay:
            _sleep(self.delay)
        return response

    def get(self, url: str, **kwargs) -> Response:
        return self.request("GET", url, **kwargs)

    def cached_get(self, url: str, namespace: str = "http", **kwargs) -> Response:
        """GET istegi; ayni istek daha once yapildiysa internet yerine onbellekten doner.

        Onbellek anahtari ad alani (modul) + adres + parametrelerden olusur;
        boylece farkli modullerin ve farkli hedeflerin yanitlari birbirine karismaz.
        Yalnizca eksiksiz okunmus basarili yanitlar saklanir.
        """
        cache = self.cache
        if cache is None:
            return self.get(url, **kwargs)
        namespace = str(namespace or "http")
        params = kwargs.get("params") or {}
        try:
            extra = str(sorted(params.items())) if isinstance(params, dict) else str(params)
        except Exception:
            extra = str(params)
        try:
            hit = cache.get(namespace, url, extra)
        except Exception as exc:
            self._note("onbellek okunamadi: {}".format(exc))
            hit = None
        cached = _sanitize_cached(hit, url)
        if cached is not None:
            return cached
        if hit is not None:
            # Bozuk girdi: bir daha okunmasin diye silinir.
            try:
                cache.delete(namespace, url, extra)
            except Exception as exc:
                self._note("bozuk onbellek girdisi silinemedi: {}".format(exc))
        response = self.get(url, **kwargs)
        if (response.ok and not response.truncated and not response.error
                and not response.decode_error and len(response.text) <= CACHE_TEXT_LIMIT):
            # Not: json_error onbellegi engellemez; govde metni eksiksizdir.
            try:
                cache.put(
                    namespace,
                    {
                        "status": response.status,
                        "ok": response.ok,
                        "text": response.text,
                        "headers": dict(list(response.headers.items())[:40]),
                        "final_url": response.final_url,
                        "json_data": response.json_data,
                    },
                    url,
                    extra,
                )
            except Exception as exc:
                self._note("onbellek yazilamadi: {}".format(exc))
        return response

    def head(self, url: str, **kwargs) -> Response:
        return self.request("HEAD", url, **kwargs)

    def post(self, url: str, **kwargs) -> Response:
        return self.request("POST", url, **kwargs)

    def map(self, items: Iterable, fn: Callable[[Any], Any], workers: Optional[int] = None) -> list:
        items = list(items)
        if not items:
            return []
        results: List[Any] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers or self.workers) as pool:
            futures = [pool.submit(fn, item) for item in items]
            for future in futures:
                try:
                    results.append(future.result())
                except Exception as exc:
                    results.append(exc)
        return results


def _sanitize_cached(hit: Any, url: str) -> Optional[Response]:
    """Onbellek girdisini dogrular; bozuk ya da eksikse None dondurur."""
    if not isinstance(hit, dict):
        return None
    try:
        status = int(hit.get("status") or 0)
    except (TypeError, ValueError):
        return None
    text = hit.get("text")
    if text is None:
        text = ""
    if not isinstance(text, str):
        return None
    headers = hit.get("headers")
    if headers is not None and not isinstance(headers, dict):
        return None
    final_url = hit.get("final_url")
    if final_url is not None and not isinstance(final_url, str):
        return None
    return Response(
        url=url,
        status=status,
        ok=bool(hit.get("ok")) and status > 0,
        text=text,
        headers=dict(headers or {}),
        final_url=final_url or url,
        elapsed=0.0,
        json_data=hit.get("json_data"),
        json_error="" if hit.get("json_data") is not None else "onbellekten JSON yok",
        cached=True,
    )


def derive_client(http: Http, timeout: Optional[int] = None, retries: int = 0,
                  workers: Optional[int] = None) -> Http:
    """Ayni ayarlari kullanan ama farkli zaman asimi / yeniden deneme suren yeni istemci."""
    return Http(
        timeout=int(timeout or http.timeout or DEFAULT_TIMEOUT),
        proxy=http.proxy or None,
        verify=http.verify,
        workers=int(workers or http.workers or 1),
        retries=int(retries),
        user_agent=http.user_agent,
        headers=http.extra_headers,
        cache=http.cache,
        limiter=http.limiter,
        max_bytes=http.max_bytes,
        backoff=http.backoff,
    )


def normalize_base(url: str) -> str:
    if not url:
        return ""
    url = url.strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url
    return url.rstrip("/")
