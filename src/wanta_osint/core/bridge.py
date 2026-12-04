"""Telefon <-> laptop koprusu: yerel HTTP sunucusu.

Telefondaki Wanta OSINT uygulamasi cagri kayitlarini bu sunucuya gonderir.
Sunucu numarayi kaydeder ve istege bagli olarak numara uzerinde OSINT
zenginlestirmesi calistirir (ulke/operator, web izleri).

COK ONEMLI - ARAYANIN IP ADRESI:
    Telefon aramalarinda (GSM / VoIP) arayan tarafin IP adresi aliciya
    ULASMAZ. Bu sunucu arayanin IP'sini goremez ve hicbir sekilde elde
    edemez. Kaydedilen "cihaz_ip" alani, sizin telefonunuzun yerel ag
    adresidir (telefonun bu laptopa baglandigi adres).

Guvenlik:
    - Token uretilirse tum isteklerde X-Wanta-Token basligi zorunludur.
    - Token bos birakilirsa sunucu yalnizca 127.0.0.1 (bu bilgisayar) uzerinden
      gelen isteklere yanit verir.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import socket
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from .utils import app_data_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS cagrilar (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    numara TEXT NOT NULL,
    ad TEXT DEFAULT '',
    tur TEXT DEFAULT '',
    sure INTEGER DEFAULT 0,
    tarih INTEGER DEFAULT 0,
    cihaz TEXT DEFAULT '',
    cihaz_ip TEXT DEFAULT '',
    ulke TEXT DEFAULT '',
    operator TEXT DEFAULT '',
    zengin TEXT DEFAULT '',
    olusturma TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cagrilar_numara ON cagrilar(numara);
"""

TYPE_TR = {
    "incoming": "Gelen",
    "outgoing": "Giden",
    "missed": "Cevapsiz",
    "rejected": "Reddedilen",
    "blocked": "Engellenen",
    "voicemail": "Sesli mesaj",
    "unknown": "Bilinmiyor",
}

TYPE_ALIASES = {
    "1": "incoming", "2": "outgoing", "3": "missed",
    "4": "voicemail", "5": "rejected", "6": "blocked",
}


def new_token() -> str:
    return secrets.token_urlsafe(18)


def lan_ip() -> str:
    """Bu bilgisayarin yerel ag (LAN) IP adresi."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.4)
        sock.connect(("8.8.8.8", 80))
        address = sock.getsockname()[0]
        sock.close()
        return address
    except Exception:
        return "127.0.0.1"


def normalize_type(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text in TYPE_ALIASES:
        text = TYPE_ALIASES[text]
    return text if text in TYPE_TR else (text or "unknown")


class Bridge:
    """Yerel HTTP sunucusu + SQLite kayit deposu."""

    version = "1.0"

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8765,
        token: str = "",
        db_path: Optional[str] = None,
        enrich_fn: Optional[Callable[[str], dict]] = None,
        on_record: Optional[Callable[[int], None]] = None,
    ) -> None:
        self.host = host or "0.0.0.0"
        self.port = int(port or 8765)
        self.token = token or ""
        self.path = db_path or os.path.join(app_data_dir(), "kopru.sqlite3")
        self.enrich_fn = enrich_fn
        self.on_record = on_record
        self._lock = threading.Lock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._init()

    # ------------------------------------------------------------------ depo
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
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

    def _init(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
        except Exception:
            pass
        try:
            with self._session() as conn:
                conn.executescript(SCHEMA)
        except Exception:
            pass

    def add_records(self, items: List[dict], device: str = "", device_ip: str = "") -> List[int]:
        ids: List[int] = []
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock, self._session() as conn:
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                number = str(item.get("numara") or item.get("number") or "").strip()
                if not number:
                    continue
                cursor = conn.execute(
                    "INSERT INTO cagrilar (numara, ad, tur, sure, tarih, cihaz, cihaz_ip, olusturma)"
                    " VALUES (?,?,?,?,?,?,?,?)",
                    (
                        number,
                        str(item.get("ad") or item.get("name") or "")[:200],
                        normalize_type(item.get("tur") if item.get("tur") is not None else item.get("type")),
                        int(item.get("sure") or item.get("duration") or 0),
                        int(item.get("tarih") or item.get("date") or 0),
                        str(item.get("cihaz") or device or "")[:120],
                        str(device_ip or "")[:64],
                        stamp,
                    ),
                )
                ids.append(int(cursor.lastrowid))
        for record_id in ids:
            if self.on_record:
                try:
                    self.on_record(record_id)
                except Exception:
                    pass
            if self.enrich_fn:
                threading.Thread(target=self._enrich, args=(record_id,), daemon=True).start()
        return ids

    def _enrich(self, record_id: int) -> None:
        row = self.record(record_id)
        if not row:
            return
        try:
            data = self.enrich_fn(row["numara"]) or {}
        except Exception as exc:
            data = {"hata": str(exc)}
        self.update_enrichment(record_id, data)

    def update_enrichment(self, record_id: int, data: dict) -> None:
        try:
            payload = json.dumps(data, ensure_ascii=False, default=str)
        except Exception:
            payload = "{}"
        with self._lock, self._session() as conn:
            conn.execute(
                "UPDATE cagrilar SET zengin = ?, ulke = ?, operator = ? WHERE id = ?",
                (payload, str(data.get("ulke") or ""), str(data.get("operator") or ""), record_id),
            )

    def record(self, record_id: int) -> Optional[dict]:
        with self._session() as conn:
            row = conn.execute("SELECT * FROM cagrilar WHERE id = ?", (record_id,)).fetchone()
        return self._row(row) if row else None

    @staticmethod
    def _row(row) -> dict:
        item = dict(row)
        try:
            item["zengin"] = json.loads(item.get("zengin") or "{}")
        except Exception:
            item["zengin"] = {}
        item["tur_tr"] = TYPE_TR.get(item.get("tur", ""), item.get("tur", ""))
        return item

    def records(self, since_id: int = 0, limit: int = 200) -> List[dict]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM cagrilar WHERE id > ? ORDER BY id DESC LIMIT ?",
                (int(since_id or 0), int(limit or 200)),
            ).fetchall()
        return [self._row(row) for row in rows]

    def count(self) -> int:
        with self._session() as conn:
            row = conn.execute("SELECT COUNT(*) FROM cagrilar").fetchone()
        return int(row[0]) if row else 0

    def delete(self, record_id: int) -> None:
        with self._lock, self._session() as conn:
            conn.execute("DELETE FROM cagrilar WHERE id = ?", (record_id,))

    # ---------------------------------------------------------------- sunucu
    @property
    def running(self) -> bool:
        return self._server is not None

    def start(self) -> None:
        if self._server is not None:
            return
        handler = self._make_handler()
        self._server = ThreadingHTTPServer((self.host, self.port), handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        server, self._server, self._thread = self._server, None, None
        if server is None:
            return
        try:
            server.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass

    def url(self) -> str:
        host = "127.0.0.1" if self.host in ("0.0.0.0", "", "::") else self.host
        return "http://{}:{}".format(host, self.port)

    def lan_url(self) -> str:
        return "http://{}:{}".format(lan_ip(), self.port)

    def _make_handler(self):
        bridge = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "WantaBridge/" + Bridge.version

            def log_message(self, _format, *_args):  # sessiz
                return

            def _send(self, code: int, payload: dict) -> None:
                body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                try:
                    self.wfile.write(body)
                except Exception:
                    pass

            def _authorized(self) -> bool:
                if not bridge.token:
                    return self.client_address[0] in ("127.0.0.1", "::1")
                given = self.headers.get("X-Wanta-Token", "")
                if not given:
                    auth = self.headers.get("Authorization", "")
                    if auth.lower().startswith("bearer "):
                        given = auth[7:].strip()
                try:
                    return secrets.compare_digest(given, bridge.token)
                except Exception:
                    return False

            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers",
                                 "X-Wanta-Token, Content-Type, Authorization")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.end_headers()

            def do_GET(self):
                parsed = urlparse(self.path)
                if parsed.path == "/ping":
                    self._send(200, {"ok": True, "surum": Bridge.version,
                                     "zaman": time.time(), "ad": "Wanta OSINT Koprusu"})
                    return
                if not self._authorized():
                    self._send(401, {"ok": False, "hata": "yetkisiz"})
                    return
                if parsed.path == "/cagrilar":
                    query = parse_qs(parsed.query)
                    try:
                        since = int(query.get("son_id", ["0"])[0] or 0)
                    except Exception:
                        since = 0
                    self._send(200, {"ok": True, "kayitlar": bridge.records(since)})
                    return
                self._send(404, {"ok": False, "hata": "bulunamadi"})

            def do_POST(self):
                parsed = urlparse(self.path)
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except Exception:
                    length = 0
                raw = self.rfile.read(length) if length else b""
                if not self._authorized():
                    self._send(401, {"ok": False, "hata": "yetkisiz"})
                    return
                if parsed.path != "/cagri":
                    self._send(404, {"ok": False, "hata": "bulunamadi"})
                    return
                try:
                    payload = json.loads(raw.decode("utf-8") or "{}")
                except Exception:
                    self._send(400, {"ok": False, "hata": "gecersiz json"})
                    return
                device = ""
                if isinstance(payload, dict):
                    device = str(payload.get("cihaz") or "")
                    items = payload.get("kayitlar")
                    if items is None:
                        items = [payload]
                elif isinstance(payload, list):
                    items = payload
                else:
                    items = []
                if not isinstance(items, list):
                    items = []
                ids = bridge.add_records(items, device, self.client_address[0])
                self._send(200, {"ok": True, "eklenen": len(ids), "id": ids})

        return Handler
