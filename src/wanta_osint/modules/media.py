"""Gorsel / medya metadata analizi: EXIF, GPS, karma, PDF meta verisi."""

from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from ..core.data import REVERSE_IMAGE_LOOKUPS
from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import hash_file

try:
    from PIL import ExifTags, Image  # type: ignore

    HAVE_PIL = True
except Exception:  # pragma: no cover
    HAVE_PIL = False

PDF_META_PATTERNS = {
    "Title": r"/Title\s*\(([^)]{1,200})\)",
    "Author": r"/Author\s*\(([^)]{1,200})\)",
    "Subject": r"/Subject\s*\(([^)]{1,200})\)",
    "Creator": r"/Creator\s*\(([^)]{1,200})\)",
    "Producer": r"/Producer\s*\(([^)]{1,200})\)",
    "CreationDate": r"/CreationDate\s*\(([^)]{1,200})\)",
    "ModDate": r"/ModDate\s*\(([^)]{1,200})\)",
}


def _dms_to_degrees(value) -> Optional[float]:
    try:
        degrees = float(value[0])
        minutes = float(value[1])
        seconds = float(value[2])
        return round(degrees + minutes / 60.0 + seconds / 3600.0, 6)
    except Exception:
        return None


def extract_exif(path: str) -> Dict[str, object]:
    """EXIF verisini sozluk olarak dondurur."""
    out: Dict[str, object] = {"tags": {}, "gps": None}
    if not HAVE_PIL:
        out["error"] = "Pillow kurulu degil"
        return out
    try:
        image = Image.open(path)
    except Exception as exc:
        out["error"] = "Gorsel acilamadi: {}".format(exc)
        return out

    out["format"] = image.format
    out["size"] = "{}x{}".format(image.width, image.height)
    out["mode"] = image.mode
    try:
        exif = image.getexif()
    except Exception:
        exif = None

    tags: Dict[str, object] = {}
    gps_raw: Dict[str, object] = {}
    if exif is not None:
        try:
            for key, value in exif.items():
                name = ExifTags.TAGS.get(key, str(key))
                tags[name] = value
            try:
                gps_ifd = exif.get_ifd(0x8825)
            except Exception:
                gps_ifd = {}
            for key, value in (gps_ifd or {}).items():
                name = ExifTags.GPSTAGS.get(key, str(key))
                gps_raw[name] = value
        except Exception as exc:
            out["error"] = "EXIF okunamadi: {}".format(exc)
    out["tags"] = tags

    if gps_raw:
        latitude = _dms_to_degrees(gps_raw.get("GPSLatitude"))
        longitude = _dms_to_degrees(gps_raw.get("GPSLongitude"))
        if latitude is not None and longitude is not None:
            if str(gps_raw.get("GPSLatitudeRef", "N")).upper().startswith("S"):
                latitude = -latitude
            if str(gps_raw.get("GPSLongitudeRef", "E")).upper().startswith("W"):
                longitude = -longitude
            out["gps"] = {
                "latitude": latitude,
                "longitude": longitude,
                "altitude": gps_raw.get("GPSAltitude"),
                "timestamp": gps_raw.get("GPSTimeStamp"),
                "datestamp": gps_raw.get("GPSDateStamp"),
                "maps_url": "https://www.google.com/maps/search/?api=1&query={},{}".format(latitude, longitude),
            }
    return out


def reverse_geocode(http: Http, lat: float, lon: float) -> str:
    response = http.get(
        "https://nominatim.openstreetmap.org/reverse",
        params={"lat": lat, "lon": lon, "format": "json", "zoom": 12},
        headers={"Accept": "application/json"},
    )
    if response.ok and isinstance(response.json_data, dict):
        data = response.json_data
        address = data.get("address") or {}
        parts = [
            address.get("road") or address.get("suburb") or "",
            address.get("city") or address.get("town") or address.get("village") or "",
            address.get("state") or "",
            address.get("country") or "",
        ]
        joined = ", ".join([part for part in parts if part])
        return joined or data.get("display_name", "")[:200]
    return ""


def read_pdf_meta(path: str) -> Dict[str, str]:
    try:
        with open(path, "rb") as handle:
            head = handle.read(4 * 1024 * 1024)
    except Exception:
        return {}
    text = head.decode("latin-1", "ignore")
    meta: Dict[str, str] = {}
    for key, pattern in PDF_META_PATTERNS.items():
        match = re.search(pattern, text)
        if match:
            meta[key] = match.group(1).strip()
    return meta


def run(http: Http, path: str, reverse_image: bool = False) -> Result:
    result = Result(module="media", target=path or "")
    path = (path or "").strip()
    if not path:
        result.error("dosya yolu bos")
        return result.finish()
    if not os.path.isfile(path):
        result.error("dosya bulunamadi: {}".format(path))
        return result.finish()

    hashes = hash_file(path)
    result.add(
        Finding(
            module="media",
            title="Dosya karmalari",
            value="SHA256: {}".format(hashes.get("sha256")),
            severity="info",
            confidence="high",
            detail="MD5: {} | SHA1: {} | Boyut: {}".format(
                hashes.get("md5"), hashes.get("sha1"), hashes.get("size_human")),
            extra=hashes,
        )
    )

    extension = os.path.splitext(path)[1].lower()
    if extension == ".pdf":
        meta = read_pdf_meta(path)
        if meta:
            for key, value in meta.items():
                result.add(
                    Finding(
                        module="media",
                        title="PDF meta verisi: {}".format(key),
                        value=value[:200],
                        severity="medium" if key in ("Author", "Creator") else "info",
                        confidence="high",
                        detail="PDF icinden cikarildi",
                    )
                )
        else:
            result.add(
                Finding(
                    module="media",
                    title="PDF meta verisi bulunamadi",
                    value=path,
                    severity="info",
                    confidence="medium",
                )
            )
    else:
        exif = extract_exif(path)
        if exif.get("error"):
            result.error(str(exif["error"]))
        else:
            result.add(
                Finding(
                    module="media",
                    title="Gorsel bilgileri",
                    value="{} | {}".format(exif.get("format", "?"), exif.get("size", "?")),
                    severity="info",
                    confidence="high",
                    detail="Mod: {} | EXIF etiket sayisi: {}".format(
                        exif.get("mode", "?"), len(exif.get("tags") or {})),
                )
            )
            tags = exif.get("tags") or {}
            interesting = [
                "Make", "Model", "LensModel", "Software", "DateTime", "DateTimeOriginal",
                "Artist", "Copyright", "BodySerialNumber", "LensSerialNumber", "HostComputer",
                "ImageDescription", "UserComment", "ColorSpace", "XResolution", "YResolution",
            ]
            for key in interesting:
                value = tags.get(key)
                if value not in (None, "", b""):
                    result.add(
                        Finding(
                            module="media",
                            title="EXIF: {}".format(key),
                            value=str(value)[:220],
                            severity="medium" if key in ("Artist", "Copyright", "BodySerialNumber") else "info",
                            confidence="high",
                            detail="EXIF etiketi",
                        )
                    )
            gps = exif.get("gps")
            if gps:
                location = reverse_geocode(http, gps["latitude"], gps["longitude"])
                result.add(
                    Finding(
                        module="media",
                        title="GPS konumu bulundu",
                        value="{}, {}".format(gps["latitude"], gps["longitude"]),
                        url=gps["maps_url"],
                        severity="high",
                        confidence="high",
                        detail="Adres: {} | yukseklik: {} | tarih: {} {}".format(
                            location or "cozumlenemedi", gps.get("altitude"),
                            gps.get("datestamp") or "", gps.get("timestamp") or ""),
                        extra=gps,
                    )
                )
                if location:
                    result.add(
                        Finding(
                            module="media",
                            title="Konum adresi",
                            value=location,
                            severity="high",
                            confidence="high",
                            detail="OpenStreetMap Nominatim ile ters cozumleme",
                        )
                    )
            else:
                result.add(
                    Finding(
                        module="media",
                        title="GPS verisi yok",
                        value=path,
                        severity="info",
                        confidence="medium",
                        detail="Gorselde GPS etiketi bulunamadi",
                    )
                )

    if reverse_image:
        for label, template in REVERSE_IMAGE_LOOKUPS.items():
            url = template.format(url="")
            result.add(
                Finding(
                    module="media",
                    title="Ters gorsel arama: {}".format(label),
                    value=label,
                    url=url,
                    severity="info",
                    confidence="medium",
                    detail="Gorsel dosyasini bu motore yukleyerek eslesme arayin",
                )
            )

    result.meta = {"dosya": os.path.abspath(path), "karmalar": hashes}
    result.finish()
    return result
