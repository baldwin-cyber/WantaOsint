"""Vaka karsilastirma: iki vakanin (ya da iki taramanin) bulgularini karsilastirir.

Ortak bulgular, yalnizca birinde olan bulgular ve genel benzerlik orani cikarilir.
Tamamen yerel hesaplama; internet gerekmez.
"""

from __future__ import annotations

import re
from typing import Dict, Iterable, List

SPACE_RE = re.compile(r"\s+")


def _clean(value) -> str:
    return SPACE_RE.sub(" ", str(value or "").strip().lower())


def key_of(row: dict) -> str:
    """Bir bulgu satirinin karsilastirma anahtari."""
    return "{}|{}".format(_clean(row.get("title")), _clean(row.get("value")))


def load_case_findings(store, case_id: int) -> List[dict]:
    try:
        case = store.load_case(case_id)
    except Exception:
        return []
    return list(case.get("findings") or [])


def compare_sets(first: Iterable[dict], second: Iterable[dict]) -> Dict[str, object]:
    left = list(first or [])
    right = list(second or [])
    left_keys = {}
    for row in left:
        left_keys.setdefault(key_of(row), row)
    right_keys = {}
    for row in right:
        right_keys.setdefault(key_of(row), row)

    common = sorted(set(left_keys) & set(right_keys))
    only_left = sorted(set(left_keys) - set(right_keys))
    only_right = sorted(set(right_keys) - set(left_keys))
    union = len(set(left_keys) | set(right_keys)) or 1

    return {
        "ortak": [left_keys[key] for key in common],
        "yalniz_a": [left_keys[key] for key in only_left],
        "yalniz_b": [right_keys[key] for key in only_right],
        "ortak_sayisi": len(common),
        "a_sayisi": len(left_keys),
        "b_sayisi": len(right_keys),
        "oran": round(100.0 * len(common) / union, 1),
    }


def compare_cases(store, first_id: int, second_id: int) -> Dict[str, object]:
    first = load_case_findings(store, first_id)
    second = load_case_findings(store, second_id)
    report = compare_sets(first, second)
    report["a_vaka"] = first_id
    report["b_vaka"] = second_id
    try:
        report["a_ad"] = (store.get_case(first_id) or {}).get("name", "")
        report["b_ad"] = (store.get_case(second_id) or {}).get("name", "")
    except Exception:
        report["a_ad"] = ""
        report["b_ad"] = ""
    return report


def _row_text(row: dict) -> str:
    return "  - {} -> {}".format(
        str(row.get("title", ""))[:90], str(row.get("value", ""))[:90])


def format_text(report: Dict[str, object]) -> str:
    lines = [
        "VAKA KARSILASTIRMA",
        "A: #{} {}".format(report.get("a_vaka"), report.get("a_ad", "")),
        "B: #{} {}".format(report.get("b_vaka"), report.get("b_ad", "")),
        "",
        "Benzerlik orani : %{}".format(report.get("oran", 0)),
        "A bulgu sayisi  : {}".format(report.get("a_sayisi", 0)),
        "B bulgu sayisi  : {}".format(report.get("b_sayisi", 0)),
        "Ortak bulgu     : {}".format(report.get("ortak_sayisi", 0)),
        "",
        "--- ORTAK ({}) ---".format(len(report.get("ortak") or [])),
    ]
    for row in (report.get("ortak") or [])[:60]:
        lines.append(_row_text(row))
    lines.append("")
    lines.append("--- YALNIZCA A ({}) ---".format(len(report.get("yalniz_a") or [])))
    for row in (report.get("yalniz_a") or [])[:60]:
        lines.append(_row_text(row))
    lines.append("")
    lines.append("--- YALNIZCA B ({}) ---".format(len(report.get("yalniz_b") or [])))
    for row in (report.get("yalniz_b") or [])[:60]:
        lines.append(_row_text(row))
    return "\n".join(lines)
