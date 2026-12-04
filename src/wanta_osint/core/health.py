"""Arama motoru sagligi: yavaslayan veya engelleyen motorlari gecici devre disi birakir.

Bir motor 429/403 donuyor ya da cok yavasliyorsa, bir sureligine atlanir ve
saglikli motorlardan devam edilir. Boylece tarama hicbir zaman dakikalarca beklemez.
"""

from __future__ import annotations

import threading
import time
from typing import Dict, Iterable, List

SLOW_SECONDS = 8.0


class EngineHealth:
    """Motor basina basari / hiz izlemesi."""

    def __init__(self, cooldown: int = 600) -> None:
        self.cooldown = int(cooldown)
        self._state: Dict[str, dict] = {}
        self._lock = threading.Lock()

    def ok(self, engine: str) -> bool:
        with self._lock:
            item = self._state.get(engine)
        if not item:
            return True
        if item.get("blocked_until", 0) > time.time():
            return False
        return True

    def report(self, engine: str, ok: bool, elapsed: float = 0.0) -> None:
        with self._lock:
            item = self._state.setdefault(engine, {"ok": 0, "fail": 0, "blocked_until": 0})
            if not ok or elapsed > SLOW_SECONDS:
                item["fail"] += 1
                item["blocked_until"] = time.time() + self.cooldown
            else:
                item["ok"] += 1
                item["blocked_until"] = 0

    def healthy(self, engines: Iterable[str]) -> List[str]:
        return [engine for engine in engines if self.ok(engine)]

    def snapshot(self) -> Dict[str, dict]:
        with self._lock:
            now = time.time()
            return {
                name: {
                    "basarili": item["ok"],
                    "basarisiz": item["fail"],
                    "engelli": item["blocked_until"] > now,
                    "kalan_sn": max(0, int(item["blocked_until"] - now)),
                }
                for name, item in self._state.items()
            }

    def reset(self) -> None:
        with self._lock:
            self._state.clear()


default_health = EngineHealth()


class RateLimiter:
    """Sunucu basina istekler arasinda en az "interval" saniye bekletir.

    Ayni sunucuya saniyede onlarca istek gondermek yerine araya kucuk bir bosluk
    koyar; boylece hem sunucu bizi engellemez hem de tarama daha duzenli calisir.
    """

    def __init__(self, interval: float = 0.5) -> None:
        self.interval = max(0.0, float(interval))
        self._last: Dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, url: str) -> None:
        if self.interval <= 0:
            return
        host = (url or "").split("//", 1)[-1].split("/", 1)[0].lower()
        if not host:
            return
        now = time.time()
        with self._lock:
            previous = self._last.get(host, 0.0)
            delay = (previous + self.interval) - now
            if delay > 0:
                self._last[host] = previous + self.interval
            else:
                self._last[host] = now
                delay = 0.0
        if delay > 0:
            time.sleep(min(delay, 5.0))
