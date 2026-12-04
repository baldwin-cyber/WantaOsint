"""Disa aktarma: STIX 2.1 ve JSON-LD formatlari.

Guvenlik dunyasinin standart formatlari; bulgular baska araclara aktarilabilir.
Tamamen yerel donusturme, internet gerekmez.
"""

from __future__ import annotations

import time
import uuid
from typing import Iterable, List

from .findings import Result

STIX_PATTERNS = [
    ("e-posta", r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    ("alan-adi", r"\b(?:[a-z0-9\-]+\.)+[a-z]{2,}\b"),
    ("ipv4", r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    ("url", r"https?://[^\s\"'<>]+"),
]


def _detect(value: str) -> str:
    import re

    for name, pattern in STIX_PATTERNS:
        if re.search(pattern, value or "", re.IGNORECASE):
            return name
    return "bilinmiyor"


def to_stix(results: Iterable[Result], title: str = "Wanta OSINT") -> dict:
    """STIX 2.1 paketi uretir (sadece gozlemlenmis bulgular)."""
    objects: List[dict] = []
    now = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    objects.append({
        "type": "identity",
        "spec_version": "2.1",
        "id": "identity--" + str(uuid.uuid4()),
        "name": title,
        "identity_class": "system",
        "created": now,
        "modified": now,
    })
    seen = set()
    for result in results:
        for item in result.real_findings():
            value = str(item.value or "").strip()
            if not value or value in seen:
                continue
            seen.add(value)
            kind = _detect(value)
            if kind == "url":
                objects.append({
                    "type": "url",
                    "spec_version": "2.1",
                    "id": "url--" + str(uuid.uuid4()),
                    "value": value,
                    "created": now,
                    "modified": now,
                })
            elif kind in ("e-posta", "alan-adi", "ipv4"):
                objects.append({
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": "indicator--" + str(uuid.uuid4()),
                    "pattern_type": "stix",
                    "pattern": "[{}:value = '{}']".format(
                        {"e-posta": "email-addr", "alan-adi": "domain-name",
                         "ipv4": "ipv4-addr"}[kind], value.replace("'", "")),
                    "valid_from": now,
                    "created": now,
                    "modified": now,
                    "labels": [item.severity, item.module],
                    "description": item.detail or item.title,
                })
    return {
        "type": "bundle",
        "id": "bundle--" + str(uuid.uuid4()),
        "objects": objects,
    }


def to_jsonld(results: Iterable[Result], title: str = "Wanta OSINT") -> dict:
    """JSON-LD formatinda disa aktarir."""
    nodes = []
    for result in results:
        for item in result.real_findings():
            nodes.append({
                "@type": "Observation",
                "name": item.title,
                "value": str(item.value),
                "url": item.url,
                "severity": item.severity,
                "confidence": item.confidence,
                "description": item.detail,
                "source": item.module,
                "target": result.target,
            })
    return {
        "@context": "https://schema.org",
        "@type": "Dataset",
        "name": title,
        "dateModified": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()),
        "creator": "Wanta OSINT",
        "variableMeasured": nodes,
    }


"""Kutuphanesiz XLSX yazici (openpyxl gerektirmez).

XLSX bir ZIP icinde XML dosyalaridir; bu modul dosyalari kendisi uretir.
Hucreler "inline string" olarak yazilir; Excel, LibreOffice ve Google Sheets
dosyayi ek eklenti olmadan acar.
"""

import os
import zipfile
from typing import Iterable, List, Sequence, Tuple
from xml.sax.saxutils import escape

from .findings import Result

HEADERS = ["Modul", "Hedef", "Baslik", "Deger", "Onem", "Guven", "Tur", "Kaynak", "Detay"]
MAX_CELL = 32000

CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
</Types>"""

ROOT_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"""

WORKBOOK_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"""

STYLES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>
<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>
</styleSheet>"""


def _workbook(sheet_name: str) -> str:
    return ("""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" """
            """xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">"""
            """<sheets><sheet name="{name}" sheetId="1" r:id="rId1"/></sheets></workbook>"""
            ).format(name=escape(sheet_name[:31] or "Bulgular"))


def _column(index: int) -> str:
    """1 -> A, 27 -> AA"""
    name = ""
    number = index
    while number > 0:
        number, remainder = divmod(number - 1, 26)
        name = chr(65 + remainder) + name
    return name


def _sheet(rows: Sequence[Sequence[str]], widths: Sequence[int]) -> str:
    parts: List[str] = ["""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cols>"""]
    for index, width in enumerate(widths, start=1):
        parts.append('<col min="{0}" max="{0}" width="{1}" customWidth="1"/>'.format(index, width))
    parts.append("</cols><sheetData>")
    for row_index, row in enumerate(rows, start=1):
        style = ' s="1"' if row_index == 1 else ""
        cells = []
        for column_index, value in enumerate(row, start=1):
            text = str(value or "")
            if len(text) > MAX_CELL:
                text = text[:MAX_CELL]
            reference = "{}{}".format(_column(column_index), row_index)
            cells.append('<c r="{}" t="inlineStr"{}><is><t xml:space="preserve">{}</t></is></c>'
                         .format(reference, style, escape(text)))
        parts.append('<row r="{}">{}</row>'.format(row_index, "".join(cells)))
    parts.append("</sheetData></worksheet>")
    return "".join(parts)


def build_rows(results: Iterable[Result]) -> List[List[str]]:
    """Sonuclardan XLSX satirlari uretir (baslik satiri dahil)."""
    rows: List[List[str]] = [list(HEADERS)]
    for result in results:
        for item in result.real_findings():
            rows.append([
                item.module or result.module,
                result.target,
                item.title,
                str(item.value),
                item.severity,
                item.confidence,
                item.kind,
                item.url,
                item.detail,
            ])
    return rows


def write_xlsx(path: str, results: Iterable[Result], sheet_name: str = "Bulgular") -> str:
    """Sonuclari .xlsx dosyasina yazar; dosya yolunu dondurur."""
    rows = build_rows(results)
    widths = [16, 24, 34, 42, 10, 10, 10, 40, 60]
    target = os.path.abspath(path)
    directory = os.path.dirname(target)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", CONTENT_TYPES)
        archive.writestr("_rels/.rels", ROOT_RELS)
        archive.writestr("xl/workbook.xml", _workbook(sheet_name))
        archive.writestr("xl/_rels/workbook.xml.rels", WORKBOOK_RELS)
        archive.writestr("xl/styles.xml", STYLES)
        archive.writestr("xl/worksheets/sheet1.xml", _sheet(rows, widths))
    return target

