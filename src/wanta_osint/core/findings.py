"""Bulgu (finding) ve sonuc modelleri.

Her bulgu bir "kind" degeri tasir:

    evidence : dogrulanmis gozlem (kaynak URL ile birlikte)
    info     : hedef hakkinda dogrulanmis ama istihbarat olmayan bilgi
    query    : arama sorgusu - sonuc DEGIL, sonuc tablosuna girmez

Kural: sonuc tablosunda ve raporda yalnizca evidence + info bulgulari yer alir.
Boylece "gercekte var olmayan" hicbir sey bulgu gibi gosterilmez.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
SEVERITY_TR = {
    "critical": "Kritik",
    "high": "Yuksek",
    "medium": "Orta",
    "low": "Dusuk",
    "info": "Bilgi",
}

KINDS = ["evidence", "info", "query"]
KIND_TR = {"evidence": "Kanit", "info": "Bilgi", "query": "Sorgu"}


@dataclass
class Finding:
    """Tek bir istihbarat bulgusu."""

    module: str = ""
    title: str = ""
    value: str = ""
    url: str = ""
    severity: str = "info"
    confidence: str = "medium"
    detail: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)
    kind: str = "evidence"

    @property
    def is_real(self) -> bool:
        """Sorgu olmayan, yani gercekten gozlemlenmis bulgu mu?"""
        return self.kind != "query"

    def to_dict(self) -> dict:
        return {
            "module": self.module,
            "title": self.title,
            "value": self.value,
            "url": self.url,
            "severity": self.severity,
            "confidence": self.confidence,
            "detail": self.detail,
            "extra": self.extra,
            "kind": self.kind,
        }

    def to_row(self) -> List[str]:
        return [self.title, self.value, self.severity, self.confidence, self.url]


@dataclass
class Result:
    """Bir modulun tamamlanmis taramasinin sonucu."""

    module: str = ""
    target: str = ""
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)
    started_at: float = field(default_factory=time.time)
    finished_at: float = 0.0

    def add(self, finding: Finding) -> Finding:
        self.findings.append(finding)
        return finding

    def add_all(self, findings: Iterable[Finding]) -> None:
        for item in findings:
            self.findings.append(item)

    def add_query(self, title: str, value: str, url: str = "", detail: str = "",
                  module: str = "") -> Finding:
        """Sonuc olmayan arama sorgusu ekler (tabloya ve rapora girmez)."""
        return self.add(
            Finding(
                module=module or self.module,
                title=title,
                value=value,
                url=url,
                severity="info",
                confidence="low",
                detail=detail or "Arama sorgusu - sonuc degil",
                kind="query",
            )
        )

    def error(self, message: str) -> None:
        if message:
            self.errors.append(str(message))

    def finish(self) -> "Result":
        self.finished_at = time.time()
        return self

    @property
    def duration(self) -> float:
        end = self.finished_at or time.time()
        return max(0.0, end - self.started_at)

    def real_findings(self) -> List[Finding]:
        """Yalnizca gercekten gozlemlenmis bulgular."""
        return [item for item in self.findings if item.is_real]

    def queries(self) -> List[Finding]:
        return [item for item in self.findings if not item.is_real]

    def merge(self, other: "Result") -> "Result":
        """Baska bir sonucun bulgu ve hatalarini bu sonuca katar."""
        for item in other.findings:
            self.findings.append(item)
        for message in other.errors:
            self.errors.append(message)
        return self

    def counts(self) -> Dict[str, int]:
        counts = {name: 0 for name in SEVERITIES}
        for item in self.real_findings():
            key = item.severity if item.severity in counts else "info"
            counts[key] += 1
        return counts

    def to_dict(self, include_queries: bool = True) -> dict:
        items = self.findings if include_queries else self.real_findings()
        return {
            "module": self.module,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at or time.time(),
            "duration": round(self.duration, 2),
            "findings": [item.to_dict() for item in items],
            "errors": list(self.errors),
            "meta": self.meta,
        }


def sort_findings(findings: Iterable[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda item: (SEVERITY_RANK.get(item.severity, 9), item.title.lower()),
    )
