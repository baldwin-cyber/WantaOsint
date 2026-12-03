"""Dosya karmalari ve hash tabanli istihbarat."""

from __future__ import annotations

import os
from typing import Optional

from ..core.data import HASH_LOOKUPS
from ..core.findings import Finding, Result
from ..core.utils import hash_file, human_size


def run(http, path: str, virustotal_key: Optional[str] = None) -> Result:
    result = Result(module="files", target=path or "")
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
            module="files",
            title="Dosya karmalari",
            value="SHA256: {}".format(hashes.get("sha256")),
            severity="info",
            confidence="high",
            detail="MD5: {}\nSHA1: {}\nBoyut: {}".format(
                hashes.get("md5"), hashes.get("sha1"), hashes.get("size_human")
            ),
            extra=hashes,
        )
    )

    sha256 = hashes.get("sha256") or ""
    if sha256:
        for label, template in HASH_LOOKUPS.items():
            result.add(
                Finding(
                    module="files",
                    title="{} ile sorgula".format(label),
                    value=template.format(hash=sha256),
                    url=template.format(hash=sha256),
                    severity="info",
                    confidence="medium",
                    detail="Ucretsiz hash arama baglantisi",
                )
            )

    if virustotal_key:
        response = http.get(
            "https://www.virustotal.com/api/v3/files/{}".format(sha256),
            headers={"x-apikey": virustotal_key},
        )
        if response.ok and isinstance(response.json_data, dict):
            data = response.json_data.get("data") or {}
            attributes = data.get("attributes") or {}
            stats = attributes.get("last_analysis_stats") or {}
            malicious = stats.get("malicious", 0)
            result.add(
                Finding(
                    module="files",
                    title="VirusTotal analizi",
                    value="{} / {} motor zararli buldu".format(malicious, sum(stats.values()) or "?"),
                    url="https://www.virustotal.com/gui/file/{}".format(sha256),
                    severity="high" if malicious else "info",
                    confidence="high",
                    detail=str(stats),
                    extra={"stats": stats},
                )
            )
        else:
            result.error("VirusTotal istegi basarisiz: HTTP {}".format(response.status))
    else:
        result.add(
            Finding(
                module="files",
                title="VirusTotal API anahtari girilmedi",
                value="otomatik zararli yazilim tespiti atlandi",
                severity="info",
                confidence="high",
                detail="Ayarlar sekmesinden VirusTotal API anahtari eklerseniz otomatik analiz yapilir",
            )
        )

    result.meta = {"dosya": os.path.abspath(path), "karmalar": hashes}
    result.finish()
    return result
