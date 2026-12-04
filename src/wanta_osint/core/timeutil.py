"""Zaman damgasi donusturucu (Unix saniye / milisaniye, ISO 8601, tarih metni)."""

from __future__ import annotations

import datetime
import re
from typing import Any, Dict, Optional

ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?)?(Z|[+-]\d{2}:?\d{2})?$")
DATE_RE = re.compile(r"^\d{1,2}[./]\d{1,2}[./]\d{4}( \d{1,2}:\d{2}(:\d{2})?)?$")

WEEKDAYS_TR = ["Pazartesi", "Sali", "Carsamba", "Persembe", "Cuma", "Cumartesi", "Pazar"]
MONTHS_TR = ["Ocak", "Subat", "Mart", "Nisan", "Mayis", "Haziran", "Temmuz", "Agustos",
             "Eylul", "Ekim", "Kasim", "Aralik"]


def _from_number(number: float, unit: str) -> datetime.datetime:
    if unit == "ms":
        return datetime.datetime.fromtimestamp(number / 1000.0, datetime.timezone.utc)
    if unit == "us":
        return datetime.datetime.fromtimestamp(number / 1000000.0, datetime.timezone.utc)
    return datetime.datetime.fromtimestamp(number, datetime.timezone.utc)


def parse(value: str) -> Optional[datetime.datetime]:
    """Metni UTC tarih-saat nesnesine cevirir; anlasilmazsa None."""
    text = (value or "").strip()
    if not text:
        return None

    if re.fullmatch(r"-?\d+(\.\d+)?", text):
        number = float(text)
        digits = len(text.split(".")[0].lstrip("-"))
        if digits >= 16:
            unit = "us"
        elif digits >= 13:
            unit = "ms"
        else:
            unit = "s"
        try:
            return _from_number(number, unit)
        except Exception:
            return None

    if ISO_RE.match(text):
        candidate = text.replace("Z", "+00:00")
        try:
            moment = datetime.datetime.fromisoformat(candidate)
        except Exception:
            moment = None
        if moment is not None:
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=datetime.timezone.utc)
            return moment.astimezone(datetime.timezone.utc)

    if DATE_RE.match(text):
        parts = re.split(r"[./ ]", text)
        day, month, year = int(parts[0]), int(parts[1]), int(parts[2])
        hour = minute = second = 0
        if len(parts) > 3:
            clock = parts[3].split(":")
            hour = int(clock[0])
            minute = int(clock[1]) if len(clock) > 1 else 0
            second = int(clock[2]) if len(clock) > 2 else 0
        try:
            return datetime.datetime(year, month, day, hour, minute, second,
                                     tzinfo=datetime.timezone.utc)
        except Exception:
            return None

    for pattern in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
                    "%d.%m.%Y %H:%M:%S", "%d.%m.%Y %H:%M", "%d.%m.%Y",
                    "%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S %Z"):
        try:
            moment = datetime.datetime.strptime(text, pattern)
        except Exception:
            continue
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=datetime.timezone.utc)
        return moment.astimezone(datetime.timezone.utc)
    return None


def _relative(moment: datetime.datetime) -> str:
    delta = datetime.datetime.now(datetime.timezone.utc) - moment
    seconds = delta.total_seconds()
    future = seconds < 0
    seconds = abs(seconds)
    for limit, label in ((31536000, "yil"), (2592000, "ay"), (604800, "hafta"),
                         (86400, "gun"), (3600, "saat"), (60, "dakika")):
        if seconds >= limit:
            amount = int(seconds // limit)
            return "{} {} {}".format(amount, label, "sonra" if future else "once")
    return "{} saniye {}".format(int(seconds), "sonra" if future else "once")


def convert(value: str) -> Dict[str, Any]:
    """Zaman damgasini tum yaygin bicimlere cevirir."""
    moment = parse(value)
    if moment is None:
        return {"hata": "anlasilmadi: {}".format((value or "").strip()[:60]), "satirlar": []}
    local = moment.astimezone()
    unix = moment.timestamp()
    rows = [
        ("UTC", moment.strftime("%Y-%m-%d %H:%M:%S")),
        ("Yerel saat", local.strftime("%Y-%m-%d %H:%M:%S")),
        ("ISO 8601", moment.isoformat()),
        ("Unix saniye", str(int(unix))),
        ("Unix milisaniye", str(int(unix * 1000))),
        ("Unix mikrosaniye", str(int(unix * 1000000))),
        ("Haftanin gunu", WEEKDAYS_TR[moment.weekday()]),
        ("Yilin haftasi", str(moment.isocalendar()[1])),
        ("Yil / ay", "{} {}".format(moment.year, MONTHS_TR[moment.month - 1])),
        ("Bagil zaman", _relative(moment)),
    ]
    return {"hata": "", "satirlar": rows, "utc": moment.isoformat()}


def now_rows() -> Dict[str, Any]:
    return convert(str(int(datetime.datetime.now(datetime.timezone.utc).timestamp())))


def format_rows(data: Dict[str, Any]) -> str:
    if data.get("hata"):
        return "Hata: {}".format(data["hata"])
    width = max([len(label) for label, _value in data.get("satirlar", [])] or [10])
    return "\n".join("{}{}  {}".format(label, " " * (width - len(label)), value)
                     for label, value in data.get("satirlar", []))
