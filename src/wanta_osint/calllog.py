"""Android cagri kaydi okuma ve laptop koprusune gonderme yardimcilari.

Bu modul Android'de (python-for-android + pyjnius) calisir. Masaustunde import
edilebilir, ancak read_call_log() cagrisi anlamli bir hata verir.

COK ONEMLI - ARAYANIN IP ADRESI:
    GSM / VoIP aramalarda arayan tarafin IP adresi aliciya ULASMAZ. Bu modul
    yalnizca numara, kayitli ad, cagri turu, sure ve tarih bilgisini okur.
    Arayanin IP'si hicbir sekilde elde edilemez.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

PERMISSIONS = [
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_CONTACTS",
]

STATE_FILE = "kopru_durum.json"


# ------------------------------------------------------------------ izinler
def request_permissions() -> bool:
    """Gerekli izinleri ister (Android 6 ve uzeri icin zorunlu)."""
    try:
        from android.permissions import request_permissions as _request  # type: ignore
    except Exception:
        return False
    try:
        _request(list(PERMISSIONS))
        return True
    except Exception:
        return False


def has_permission(name: str) -> bool:
    """Verilen iznin verilip verilmedigini soyler."""
    try:
        from android.permissions import check_permission  # type: ignore
    except Exception:
        return False
    try:
        return bool(check_permission(name))
    except Exception:
        return False


# ------------------------------------------------------------------ cihaz
def _autoclass():
    try:
        from jnius import autoclass  # type: ignore
    except Exception as exc:  # masaustu
        raise RuntimeError(
            "Cagri kaydi yalnizca Android surumunde okunabilir (pyjnius yok): {}".format(exc)
        )
    return autoclass


def device_name() -> str:
    """Cihaz marka/model bilgisi (orn. Samsung SM-A536E)."""
    try:
        autoclass = _autoclass()
        build = autoclass("android.os.Build")
        brand = str(getattr(build, "BRAND", "") or "").strip()
        model = str(getattr(build, "MODEL", "") or "").strip()
        text = " ".join(part for part in (brand, model) if part)
        return text or "Android"
    except Exception:
        return "Android"


# ------------------------------------------------------------------ okuma
def read_call_log(limit: int = 300) -> List[Dict[str, Any]]:
    """Telefonun cagri kayitlarini okur (en yeniden eskiye).

    Donen her kayit: numara, ad, tur, sure, tarih.
    tur degerleri Android CallLog ile aynidir:
        1 gelen, 2 giden, 3 cevapsiz, 4 sesli mesaj, 5 reddedilen, 6 engellenen
    """
    autoclass = _autoclass()
    activity = autoclass("org.kivy.android.PythonActivity").mActivity
    calls = autoclass("android.provider.CallLog$Calls")
    resolver = activity.getContentResolver()

    sort_order = str(calls.DATE) + " DESC"
    columns = [calls.NUMBER, calls.CACHED_NAME, calls.TYPE, calls.DURATION, calls.DATE]
    try:
        cursor = resolver.query(calls.CONTENT_URI, columns, None, None, sort_order)
    except Exception:
        cursor = resolver.query(calls.CONTENT_URI, None, None, None, sort_order)
    if cursor is None:
        raise RuntimeError("Cagri kaydi okunamadi (izin verilmemis olabilir)")

    items: List[Dict[str, Any]] = []
    try:
        idx_number = int(cursor.getColumnIndex(calls.NUMBER))
        idx_name = int(cursor.getColumnIndex(calls.CACHED_NAME))
        idx_type = int(cursor.getColumnIndex(calls.TYPE))
        idx_duration = int(cursor.getColumnIndex(calls.DURATION))
        idx_date = int(cursor.getColumnIndex(calls.DATE))

        def value(index: int, kind: str):
            if index < 0:
                return "" if kind == "s" else 0
            try:
                if kind == "s":
                    return cursor.getString(index) or ""
                if kind == "i":
                    return int(cursor.getInt(index))
                return int(cursor.getLong(index))
            except Exception:
                return "" if kind == "s" else 0

        if not cursor.moveToFirst():
            return []
        while len(items) < int(limit):
            number = str(value(idx_number, "s")).strip()
            if number:
                items.append({
                    "numara": number,
                    "ad": str(value(idx_name, "s")).strip(),
                    "tur": int(value(idx_type, "i")),
                    "sure": int(value(idx_duration, "i")),
                    "tarih": int(value(idx_date, "l")),
                })
            if not cursor.moveToNext():
                break
    finally:
        try:
            cursor.close()
        except Exception:
            pass
    return items


def new_records(records: List[Dict[str, Any]], last_timestamp: Any) -> List[Dict[str, Any]]:
    """Son gonderilen kayittan sonraki kayitlari ayirir (cift gonderimi onler)."""
    try:
        last = int(last_timestamp or 0)
    except Exception:
        last = 0
    return [item for item in (records or [])
            if int(item.get("tarih") or 0) > last]


def build_payload(device: str, records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Koprunun bekledigi JSON govdesini uretir."""
    items: List[Dict[str, Any]] = []
    for item in records or []:
        number = str(item.get("numara") or "").strip()
        if not number:
            continue
        try:
            call_type = int(item.get("tur") or 0)
        except Exception:
            call_type = 0
        try:
            duration = int(item.get("sure") or 0)
        except Exception:
            duration = 0
        try:
            when = int(item.get("tarih") or 0)
        except Exception:
            when = 0
        items.append({
            "numara": number,
            "ad": str(item.get("ad") or "")[:200],
            "tur": call_type,
            "sure": duration,
            "tarih": when,
        })
    return {"cihaz": str(device or "Android")[:120], "kayitlar": items}


# ------------------------------------------------------------------ durum
def state_path() -> str:
    folder = None
    try:
        from android.storage import app_storage_path  # type: ignore

        folder = app_storage_path()
    except Exception:
        try:
            from kivy.app import App

            folder = App.get_running_app().user_data_dir
        except Exception:
            folder = os.getcwd()
    return os.path.join(folder or os.getcwd(), STATE_FILE)


def load_state() -> Dict[str, Any]:
    try:
        with open(state_path(), "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(state: Dict[str, Any]) -> bool:
    try:
        with open(state_path(), "w", encoding="utf-8") as handle:
            json.dump(state or {}, handle, ensure_ascii=False)
        return True
    except Exception:
        return False


# ------------------------------------------------------------------ ag
def normalize_url(raw: str) -> str:
    """'192.168.1.10:8765' -> 'http://192.168.1.10:8765'"""
    text = str(raw or "").strip()
    if not text:
        return ""
    if not text.startswith("http://") and not text.startswith("https://"):
        text = "http://" + text
    return text.rstrip("/")


def ping(base: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Koprunun ayakta olup olmadigini sorar."""
    import requests

    response = requests.get(normalize_url(base) + "/ping", timeout=timeout)
    try:
        return response.json()
    except Exception:
        return {"ok": False, "hata": "HTTP {}".format(response.status_code)}


def send(base: str, token: str, payload: Dict[str, Any], timeout: float = 15.0) -> Dict[str, Any]:
    """Cagri kayitlarini kopruye gonderir."""
    import requests

    headers = {"X-Wanta-Token": token} if token else {}
    response = requests.post(normalize_url(base) + "/cagri", json=payload,
                             headers=headers, timeout=timeout)
    try:
        return response.json()
    except Exception:
        return {"ok": False, "hata": "HTTP {}".format(response.status_code)}
