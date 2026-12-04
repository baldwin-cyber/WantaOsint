"""Izleme listesi: secilen hedefleri periyodik olarak yeniden tarar ve
degisiklik olursa bildirir.

Her izleme kaydi bir modul + hedef tutar. Son taramadaki dogrulanmis bulgularin
ozeti saklanir; yeni tarama farkli bir ozet uretirse "degisiklik" olarak isaretlenir
ve gecmise yazilir. Tum veri yerel SQLite dosyasindadir.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import sys
import time
from typing import Callable, Dict, List, Optional

from .utils import app_data_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS izleme (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ad TEXT NOT NULL,
    modul TEXT NOT NULL,
    hedef TEXT NOT NULL,
    notlar TEXT DEFAULT '',
    son_ozet TEXT DEFAULT '',
    son_anahtarlar TEXT DEFAULT '[]',
    son_sayi INTEGER DEFAULT 0,
    son_kontrol TEXT DEFAULT '',
    olusturma TEXT NOT NULL,
    etkin INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS izleme_gecmis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    izleme_id INTEGER NOT NULL,
    zaman TEXT NOT NULL,
    degisim INTEGER DEFAULT 0,
    eklenen INTEGER DEFAULT 0,
    silinen INTEGER DEFAULT 0,
    sayi INTEGER DEFAULT 0,
    ozet TEXT DEFAULT ''
);
"""


def snapshot(result) -> Dict[str, object]:
    """Bir tarama sonucunun karsilastirilabilir ozeti."""
    keys: List[str] = []
    for item in result.real_findings():
        keys.append("{}|{}".format(str(item.title).strip().lower(),
                                   str(item.value).strip().lower()))
    keys = sorted(set(keys))
    digest = hashlib.sha256("\n".join(keys).encode("utf-8")).hexdigest()
    return {"ozet": digest, "anahtarlar": keys, "sayi": len(keys)}


def diff(old_keys: List[str], new_keys: List[str]) -> Dict[str, int]:
    old = set(old_keys or [])
    new = set(new_keys or [])
    return {
        "eklenen": len(new - old),
        "silinen": len(old - new),
        "degisim": 1 if old != new else 0,
    }


class Watchlist:
    """Izleme kayitlari ve gecmisi."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path or os.path.join(app_data_dir(), "izleme.sqlite3")
        self.error = ""
        self._init()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    @contextlib.contextmanager
    def _session(self):
        """Baglantiyi acar, islemi tamamlar ve dosya kilidini birakir."""
        if self.error:
            raise RuntimeError("Izleme veritabani hazirlanamadi: {}".format(self.error))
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
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
        except Exception:
            pass
        try:
            with self._session() as conn:
                conn.executescript(SCHEMA)
                columns = [row[1] for row in conn.execute("PRAGMA table_info(izleme)")]
                if "not" in columns and "notlar" not in columns:
                    conn.execute('ALTER TABLE izleme RENAME COLUMN "not" TO notlar')
        except Exception as exc:
            self.error = str(exc)
            sys.stderr.write("Izleme veritabani hazirlanamadi: {}\n".format(exc))

    def add(self, name: str, module: str, target: str, note: str = "") -> int:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._session() as conn:
            cursor = conn.execute(
                "INSERT INTO izleme (ad, modul, hedef, notlar, olusturma) VALUES (?,?,?,?,?)",
                (name or target, module, target, note, stamp),
            )
            return int(cursor.lastrowid)

    def remove(self, watch_id: int) -> None:
        with self._session() as conn:
            conn.execute("DELETE FROM izleme_gecmis WHERE izleme_id = ?", (watch_id,))
            conn.execute("DELETE FROM izleme WHERE id = ?", (watch_id,))

    def toggle(self, watch_id: int, enabled: bool) -> None:
        with self._session() as conn:
            conn.execute("UPDATE izleme SET etkin = ? WHERE id = ?",
                         (1 if enabled else 0, watch_id))

    def list(self) -> List[dict]:
        with self._session() as conn:
            rows = conn.execute("SELECT * FROM izleme ORDER BY id DESC").fetchall()
        return [dict(row) for row in rows]

    def get(self, watch_id: int) -> Optional[dict]:
        with self._session() as conn:
            row = conn.execute("SELECT * FROM izleme WHERE id = ?", (watch_id,)).fetchone()
        return dict(row) if row else None

    def history(self, watch_id: int, limit: int = 20) -> List[dict]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM izleme_gecmis WHERE izleme_id = ? ORDER BY id DESC LIMIT ?",
                (watch_id, int(limit)),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_check(self, watch_id: int, snap: Dict[str, object],
                     changes: Dict[str, int]) -> None:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._session() as conn:
            conn.execute(
                "UPDATE izleme SET son_ozet = ?, son_anahtarlar = ?, son_sayi = ?,"
                " son_kontrol = ? WHERE id = ?",
                (str(snap.get("ozet", "")), json.dumps(snap.get("anahtarlar") or [], ensure_ascii=False),
                 int(snap.get("sayi") or 0), stamp, watch_id),
            )
            conn.execute(
                "INSERT INTO izleme_gecmis"
                " (izleme_id, zaman, degisim, eklenen, silinen, sayi, ozet)"
                " VALUES (?,?,?,?,?,?,?)",
                (watch_id, stamp, int(changes.get("degisim", 0)), int(changes.get("eklenen", 0)),
                 int(changes.get("silinen", 0)), int(snap.get("sayi") or 0),
                 str(snap.get("ozet", ""))[:64]),
            )

    def check_all(self, scan_fn: Callable[[str, str], object], progress=None) -> List[dict]:
        """Tum etkin kayitlari tarar; degisiklik raporlarini dondurur."""
        reports: List[dict] = []
        for row in self.list():
            if not row.get("etkin"):
                continue
            if progress:
                try:
                    progress("Izleniyor: {} / {}".format(row["modul"], row["hedef"]))
                except Exception:
                    pass
            try:
                result = scan_fn(row["modul"], row["hedef"])
            except Exception as exc:
                reports.append({
                    "id": row["id"], "ad": row["ad"], "hedef": row["hedef"],
                    "modul": row["modul"], "hata": str(exc), "degisim": 0,
                })
                continue
            snap = snapshot(result)
            try:
                old_keys = json.loads(row.get("son_anahtarlar") or "[]")
            except Exception:
                old_keys = []
            changes = diff(old_keys, snap["anahtarlar"])
            self.record_check(row["id"], snap, changes)
            reports.append({
                "id": row["id"],
                "ad": row["ad"],
                "hedef": row["hedef"],
                "modul": row["modul"],
                "sayi": snap["sayi"],
                "degisim": changes["degisim"],
                "eklenen": changes["eklenen"],
                "silinen": changes["silinen"],
                "onceki_sayi": int(row.get("son_sayi") or 0),
            })
        return reports
