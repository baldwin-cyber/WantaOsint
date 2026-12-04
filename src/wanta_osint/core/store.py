"""SQLite tabanli vaka (case) yonetimi."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import time
from typing import List, Optional

from .utils import app_data_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    module TEXT NOT NULL,
    target TEXT DEFAULT '',
    title TEXT NOT NULL,
    value TEXT DEFAULT '',
    url TEXT DEFAULT '',
    severity TEXT DEFAULT 'info',
    confidence TEXT DEFAULT 'medium',
    detail TEXT DEFAULT '',
    extra TEXT DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    module TEXT NOT NULL,
    target TEXT DEFAULT '',
    payload TEXT DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
);
"""


class Store:
    """Dosya tabanli vaka veritabani."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path or os.path.join(app_data_dir(), "wanta_osint.sqlite3")
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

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

    def _init_schema(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
        except Exception:
            pass
        with self._session() as conn:
            conn.executescript(SCHEMA)

    # ------------------------------------------------------------------
    def create_case(self, name: str, notes: str = "") -> int:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._session() as conn:
            cursor = conn.execute(
                "INSERT INTO cases (name, notes, created_at, updated_at) VALUES (?,?,?,?)",
                (name, notes, stamp, stamp),
            )
            return int(cursor.lastrowid)

    def list_cases(self) -> List[dict]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT c.*, (SELECT COUNT(*) FROM findings f WHERE f.case_id = c.id) AS finding_count"
                " FROM cases c ORDER BY c.id DESC"
            ).fetchall()
            return [dict(row) for row in rows]

    def get_case(self, case_id: int) -> Optional[dict]:
        with self._session() as conn:
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
            return dict(row) if row else None

    def delete_case(self, case_id: int) -> None:
        with self._session() as conn:
            conn.execute("DELETE FROM findings WHERE case_id = ?", (case_id,))
            conn.execute("DELETE FROM scans WHERE case_id = ?", (case_id,))
            conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))

    def save_result(self, case_id: int, result) -> int:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._session() as conn:
            cursor = conn.execute(
                "INSERT INTO scans (case_id, module, target, payload, created_at) VALUES (?,?,?,?,?)",
                (case_id, result.module, result.target, json.dumps(result.to_dict(), ensure_ascii=False), stamp),
            )
            for item in result.findings:
                conn.execute(
                    "INSERT INTO findings"
                    " (case_id, module, target, title, value, url, severity, confidence, detail, extra, created_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        case_id,
                        item.module or result.module,
                        result.target,
                        item.title,
                        item.value,
                        item.url,
                        item.severity,
                        item.confidence,
                        item.detail,
                        json.dumps(item.extra, ensure_ascii=False, default=str),
                        stamp,
                    ),
                )
            conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (stamp, case_id))
            return int(cursor.lastrowid)

    def load_case(self, case_id: int) -> dict:
        case = self.get_case(case_id) or {}
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM findings WHERE case_id = ? ORDER BY id", (case_id,)
            ).fetchall()
            scans = conn.execute(
                "SELECT * FROM scans WHERE case_id = ? ORDER BY id", (case_id,)
            ).fetchall()
        case["findings"] = [dict(row) for row in rows]
        case["scans"] = [dict(row) for row in scans]
        return case
