"""Yerel onbellek: ayni sorguyu tekrar sorma.

Ayni hedefi ikinci kez taradiginda internet'e gitmeden aninda sonuc verir.
Arama motorlarinin bizi engellemesini azaltir ve bilgisayari rahatlatir.
Tamamen yerel, kucuk bir SQLite dosyasi.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import threading
import time
from typing import Any, Optional

from .utils import app_data_dir


class Cache:
    """Basit anahtar/deger onbellegi (TTL destekli)."""

    def __init__(self, path: Optional[str] = None, ttl: int = 7 * 24 * 3600) -> None:
        self.path = path or os.path.join(app_data_dir(), "onbellek.sqlite3")
        self.ttl = int(ttl)
        self._lock = threading.Lock()
        self._init()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    @contextlib.contextmanager
    def _session(self):
        """Baglantiyi acar, islemi tamamlar ve dosya kilidini birakir."""
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _init(self) -> None:
        try:
            with self._session() as connection:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS kayit ("
                    "anahtar TEXT PRIMARY KEY, deger TEXT, zaman REAL)")
        except Exception:
            pass

    @staticmethod
    def make_key(namespace: str, *parts: Any) -> str:
        raw = "|".join([namespace] + [str(item) for item in parts])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get(self, namespace: str, *parts: Any) -> Optional[Any]:
        """Kaydi dondurur. Suresi dolmus, bozuk ya da okunamayan girdi None olur."""
        key = self.make_key(namespace, *parts)
        try:
            with self._session() as connection:
                row = connection.execute(
                    "SELECT deger, zaman FROM kayit WHERE anahtar = ?", (key,)).fetchone()
        except Exception:
            return None
        if not row:
            return None
        try:
            stamp = float(row[1])
        except (TypeError, ValueError):
            # Bozuk zaman damgasi: girdi kullanilmaz ve temizlenir.
            self.delete(namespace, *parts)
            return None
        if self.ttl and (time.time() - stamp) > self.ttl:
            return None
        try:
            return json.loads(row[0])
        except Exception:
            # Bozuk JSON: sessizce bos donmek yerine girdiyi sil.
            self.delete(namespace, *parts)
            return None

    def delete(self, namespace: str, *parts: Any) -> bool:
        """Tek bir kaydi siler; silinebildiyse True."""
        key = self.make_key(namespace, *parts)
        try:
            with self._lock, self._session() as connection:
                cursor = connection.execute("DELETE FROM kayit WHERE anahtar = ?", (key,))
                return bool(cursor.rowcount)
        except Exception:
            return False

    def put(self, namespace: str, value: Any, *parts: Any) -> None:
        key = self.make_key(namespace, *parts)
        try:
            payload = json.dumps(value, ensure_ascii=False, default=str)
        except Exception:
            return
        try:
            with self._lock, self._session() as connection:
                connection.execute(
                    "INSERT OR REPLACE INTO kayit (anahtar, deger, zaman) VALUES (?, ?, ?)",
                    (key, payload, time.time()))
        except Exception:
            pass

    def clear(self) -> int:
        try:
            with self._lock, self._session() as connection:
                cursor = connection.execute("DELETE FROM kayit")
                return cursor.rowcount
        except Exception:
            return 0

    def stats(self) -> dict:
        try:
            with self._session() as connection:
                row = connection.execute(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(deger)), 0) FROM kayit").fetchone()
            return {"kayit": row[0], "boyut_mb": round(row[1] / 1048576, 2)}
        except Exception:
            return {"kayit": 0, "boyut_mb": 0.0}


_default: Optional[Cache] = None


def default_cache() -> Cache:
    global _default
    if _default is None:
        _default = Cache()
    return _default
