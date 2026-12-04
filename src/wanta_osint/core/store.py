"""SQLite tabanli vaka (case) yonetimi."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sqlite3
import time
from typing import Dict, List, Optional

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
            columns = [row[1] for row in conn.execute("PRAGMA table_info(findings)")]
            if "notlar" not in columns:
                conn.execute("ALTER TABLE findings ADD COLUMN notlar TEXT DEFAULT ''")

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

    # ------------------------------------------------------------------
    # notlar
    # ------------------------------------------------------------------
    def set_note(self, finding_id: int, note: str) -> None:
        """Bir bulguya not ekler / gunceller."""
        with self._session() as conn:
            conn.execute("UPDATE findings SET notlar = ? WHERE id = ?",
                         (note or "", int(finding_id)))

    def get_note(self, finding_id: int) -> str:
        with self._session() as conn:
            row = conn.execute("SELECT notlar FROM findings WHERE id = ?",
                               (int(finding_id),)).fetchone()
        return str(row["notlar"] or "") if row else ""

    def notes(self, limit: int = 200) -> List[dict]:
        """Notu olan bulgular."""
        with self._session() as conn:
            rows = conn.execute(
                "SELECT f.id, f.case_id, c.name AS case_name, f.module, f.target, f.title,"
                " f.value, f.notlar, f.created_at FROM findings f"
                " LEFT JOIN cases c ON c.id = f.case_id"
                " WHERE f.notlar IS NOT NULL AND f.notlar <> ''"
                " ORDER BY f.id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------------
    # tarama gecmisi ve istatistik
    # ------------------------------------------------------------------
    def history(self, limit: int = 200, case_id: Optional[int] = None) -> List[dict]:
        """Kaydedilmis taramalar (en yeni once)."""
        query = (
            "SELECT s.id, s.case_id, c.name AS case_name, s.module, s.target, s.created_at,"
            " s.payload FROM scans s LEFT JOIN cases c ON c.id = s.case_id"
        )
        params: List[object] = []
        if case_id is not None:
            query += " WHERE s.case_id = ?"
            params.append(int(case_id))
        query += " ORDER BY s.id DESC LIMIT ?"
        params.append(int(limit))
        with self._session() as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
        items: List[dict] = []
        for row in rows:
            item = dict(row)
            payload = item.pop("payload", "") or "{}"
            try:
                data = json.loads(payload)
            except Exception:
                data = {}
            findings = data.get("findings") if isinstance(data.get("findings"), list) else []
            item["bulgu_sayisi"] = len([entry for entry in findings
                                        if isinstance(entry, dict) and entry.get("kind") != "query"])
            item["sure"] = data.get("duration") or 0
            items.append(item)
        return items

    def scan_findings(self, scan_id: int) -> List[dict]:
        """Bir taramanin kaydedilmis bulgulari (payload icinden)."""
        with self._session() as conn:
            row = conn.execute("SELECT payload FROM scans WHERE id = ?",
                               (int(scan_id),)).fetchone()
        if not row:
            return []
        try:
            data = json.loads(row["payload"] or "{}")
        except Exception:
            return []
        findings = data.get("findings") if isinstance(data.get("findings"), list) else []
        return [entry for entry in findings if isinstance(entry, dict)]

    def stats(self) -> Dict[str, object]:
        """Vaka veritabaninin ozet istatistikleri."""
        with self._session() as conn:
            cases = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
            scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            notes = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE notlar IS NOT NULL AND notlar <> ''"
            ).fetchone()[0]
            by_severity = {str(row["severity"]): int(row["adet"]) for row in conn.execute(
                "SELECT severity, COUNT(*) AS adet FROM findings GROUP BY severity"
                " ORDER BY adet DESC").fetchall()}
            by_module = {str(row["module"]): int(row["adet"]) for row in conn.execute(
                "SELECT module, COUNT(*) AS adet FROM findings GROUP BY module"
                " ORDER BY adet DESC LIMIT 15").fetchall()}
            top_targets = [(str(row["target"]), int(row["adet"])) for row in conn.execute(
                "SELECT target, COUNT(*) AS adet FROM findings WHERE target <> ''"
                " GROUP BY target ORDER BY adet DESC LIMIT 10").fetchall()]
            last_scan = conn.execute(
                "SELECT created_at FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        return {
            "vaka": int(cases),
            "tarama": int(scans),
            "bulgu": int(findings),
            "not": int(notes),
            "onem_dagilimi": by_severity,
            "modul_dagilimi": by_module,
            "hedefler": top_targets,
            "son_tarama": str(last_scan["created_at"]) if last_scan else "",
        }

    # ------------------------------------------------------------------
    # yedekleme / geri yukleme
    # ------------------------------------------------------------------
    def backup(self, path: str) -> str:
        """Veritabanini tutarli bir kopyaya yazar; dosya yolunu dondurur."""
        target = os.path.abspath(path)
        directory = os.path.dirname(target)
        if directory:
            os.makedirs(directory, exist_ok=True)
        source = self._connect()
        try:
            destination = sqlite3.connect(target)
            try:
                source.backup(destination)
            finally:
                destination.close()
        finally:
            source.close()
        return target

    def restore(self, path: str) -> str:
        """Yedek dosyasini geri yukler; onceki durum yedeklenir."""
        source = os.path.abspath(path)
        if not os.path.isfile(source):
            raise FileNotFoundError("Yedek dosyasi bulunamadi: {}".format(source))
        check = sqlite3.connect(source)
        try:
            tables = {str(row[0]) for row in check.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
        finally:
            check.close()
        if not {"cases", "findings", "scans"} <= tables:
            raise ValueError("Bu dosya bir Wanta OSINT vaka veritabani degil")
        safety = self.path + ".geri-yukleme-oncesi"
        if os.path.isfile(self.path):
            try:
                shutil.copy2(self.path, safety)
            except Exception:
                pass
        shutil.copy2(source, self.path)
        self._init_schema()
        return safety
