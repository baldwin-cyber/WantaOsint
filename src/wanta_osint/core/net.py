"""HTTP istemci katmani: is parcacigi guvenli oturum, yeniden deneme, proxy."""

from __future__ import annotations

import concurrent.futures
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

    @property
    def blocked(self) -> bool:
        """Bot engeli veya erisim reddi anlamina gelen HTTP kodlari."""
        return self.status in (401, 403, 405, 406, 409, 418, 429, 451)

    @property
    def missing(self) -> bool:
        return self.status in (404, 410)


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
        self._local = threading.local()
        self._sessions: List[requests.Session] = []
        self._lock = threading.Lock()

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
        retry = Retry(
            total=self.retries,
            connect=self.retries,
            read=self.retries,
            backoff_factor=0.5,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset(["GET", "HEAD", "POST"]),
        )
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
                except Exception:
                    pass
            self._sessions.clear()

    def request(self, method: str, url: str, timeout: Optional[int] = None, **kwargs) -> Response:
        kwargs.setdefault("timeout", timeout or self.timeout)
        kwargs.setdefault("allow_redirects", True)
        if self.limiter is not None:
            try:
                self.limiter.wait(url)
            except Exception:
                pass
        started = time.time()
        try:
            raw = self.session.request(method.upper(), url, **kwargs)
        except requests.RequestException as exc:
            return Response(
                url=url,
                status=0,
                ok=False,
                error="{}: {}".format(type(exc).__name__, exc),
                elapsed=time.time() - started,
            )
        except Exception as exc:
            return Response(url=url, status=0, ok=False, error=str(exc), elapsed=time.time() - started)

        try:
            text = raw.text
        except Exception:
            text = ""
        data = Response(
            url=url,
            status=raw.status_code,
            ok=raw.ok,
            text=text,
            content=raw.content or b"",
            headers=dict(raw.headers),
            final_url=raw.url or url,
            elapsed=time.time() - started,
        )
        try:
            data.json_data = raw.json()
        except Exception:
            data.json_data = None
        if self.delay:
            time.sleep(self.delay)
        return data

    def get(self, url: str, **kwargs) -> Response:
        return self.request("GET", url, **kwargs)

    def cached_get(self, url: str, namespace: str = "http", **kwargs) -> Response:
        """GET istegi; ayni istek daha once yapildiysa internet yerine onbellekten doner."""
        cache = self.cache
        if cache is None:
            return self.get(url, **kwargs)
        params = kwargs.get("params") or {}
        try:
            extra = str(sorted(params.items())) if isinstance(params, dict) else str(params)
        except Exception:
            extra = str(params)
        try:
            hit = cache.get(namespace, url, extra)
        except Exception:
            hit = None
        if isinstance(hit, dict):
            return Response(
                url=url,
                status=int(hit.get("status") or 0),
                ok=bool(hit.get("ok")),
                text=hit.get("text") or "",
                headers=hit.get("headers") or {},
                final_url=hit.get("final_url") or url,
                elapsed=0.0,
                json_data=hit.get("json_data"),
            )
        response = self.get(url, **kwargs)
        if response.ok:
            try:
                cache.put(
                    namespace,
                    {
                        "status": response.status,
                        "ok": response.ok,
                        "text": response.text[:400000],
                        "headers": dict(list(response.headers.items())[:40]),
                        "final_url": response.final_url,
                        "json_data": response.json_data,
                    },
                    url,
                    extra,
                )
            except Exception:
                pass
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
    )


def normalize_base(url: str) -> str:
    if not url:
        return ""
    url = url.strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url
    return url.rstrip("/")
