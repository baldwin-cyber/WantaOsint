"""Paket kayit defterleri: npm, PyPI, Docker Hub, crates.io ve RubyGems.

Bir kullanici adinin yayimladigi paketler, o kisinin yazilim gecmisi ve
gercek adi / e-postasi hakkinda guclu ipuclari verir. Tum API'ler herkese acik
ve anahtarsizdir.
"""

from __future__ import annotations

import re
from typing import List, Optional
from urllib.parse import quote

from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import strip_html

NPM_SEARCH = "https://registry.npmjs.org/-/v1/search"
DOCKER_REPOS = "https://hub.docker.com/v2/repositories/{}/"
DOCKER_SEARCH = "https://hub.docker.com/v2/search/repositories/"
CRATES = "https://crates.io/api/v1/crates"
RUBYGEMS_OWNER = "https://rubygems.org/api/v1/owners/{}/gems.json"
RUBYGEMS_SEARCH = "https://rubygems.org/api/v1/search.json"
PYPI_USER = "https://pypi.org/user/{}/"
PYPI_PACKAGE = "https://pypi.org/pypi/{}/json"

PYPI_LINK_RE = re.compile(r'href="/project/([^/"]+)/"')
PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,99}$")


def _add(result: Result, registry: str, name: str, url: str,
         detail: str = "", severity: str = "info") -> None:
    result.add(
        Finding(
            module="registries",
            title="{} paketi".format(registry),
            value=name,
            url=url,
            severity=severity,
            confidence="high",
            detail=detail or "{} kayit defterinde bulundu".format(registry),
        )
    )


def _npm(http: Http, user: str, result: Result) -> int:
    count = 0
    for text in ("maintainer:{}".format(user), user):
        response = http.cached_get(NPM_SEARCH, namespace="npm",
                                   params={"text": text, "size": 25}, timeout=20)
        if not response.ok or not isinstance(response.json_data, dict):
            continue
        for item in response.json_data.get("objects") or []:
            if not isinstance(item, dict):
                continue
            package = item.get("package") or {}
            name = str(package.get("name") or "")
            if not name or name in result.meta.setdefault("_npm", []):
                continue
            result.meta["_npm"].append(name)
            publisher = (package.get("publisher") or {}).get("username") or ""
            if text.startswith("maintainer:") and publisher and publisher.lower() != user.lower():
                continue
            links = package.get("links") or {}
            count += 1
            _add(result, "npm", name,
                 str(links.get("npm") or "https://www.npmjs.com/package/{}".format(name)),
                 "Yayinci: {} | Surum: {}".format(publisher or "-", package.get("version") or "-"),
                 "low")
        if count:
            break
    return count


def _pypi(http: Http, user: str, result: Result) -> int:
    response = http.cached_get(PYPI_USER.format(quote(user)), namespace="pypi", timeout=20)
    if not response.ok or not response.text:
        return 0
    names = []
    for match in PYPI_LINK_RE.finditer(response.text):
        name = match.group(1)
        if name not in names:
            names.append(name)
    for name in names[:40]:
        _add(result, "PyPI", name, "https://pypi.org/project/{}/".format(name),
             "Kullanici sayfasinda listeleniyor", "low")
    return len(names)


def _docker(http: Http, user: str, result: Result) -> int:
    response = http.cached_get(DOCKER_REPOS.format(quote(user)), namespace="docker",
                               params={"page_size": 25}, timeout=20)
    if not response.ok or not isinstance(response.json_data, dict):
        return 0
    count = 0
    for item in response.json_data.get("results") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if not name:
            continue
        count += 1
        _add(result, "Docker Hub", "{}/{}".format(user, name),
             "https://hub.docker.com/r/{}/{}".format(user, name),
             "Yildiz: {} | Indirme: {} | Aciklama: {}".format(
                 item.get("star_count", 0), item.get("pull_count", 0),
                 str(item.get("description") or "-")[:120]),
             "low")
    return count


def _crates(http: Http, user: str, result: Result) -> int:
    response = http.cached_get(CRATES, namespace="crates",
                               params={"q": "user_id:{}".format(user), "per_page": 25},
                               headers={"User-Agent": "wanta-osint (acik kaynak arac)"},
                               timeout=20)
    if not response.ok or not isinstance(response.json_data, dict):
        return 0
    count = 0
    for item in response.json_data.get("crates") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if not name:
            continue
        count += 1
        _add(result, "crates.io", name, "https://crates.io/crates/{}".format(name),
             "Surum: {} | Indirme: {} | Aciklama: {}".format(
                 item.get("max_version") or "-", item.get("downloads", 0),
                 str(item.get("description") or "-")[:120]),
             "low")
    return count


def _rubygems(http: Http, user: str, result: Result) -> int:
    response = http.cached_get(RUBYGEMS_OWNER.format(quote(user)), namespace="rubygems", timeout=20)
    if not response.ok or not isinstance(response.json_data, list):
        return 0
    count = 0
    for item in response.json_data[:40]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if not name:
            continue
        count += 1
        _add(result, "RubyGems", name, "https://rubygems.org/gems/{}".format(name),
             "Surum: {} | Indirme: {} | Aciklama: {}".format(
                 item.get("version") or "-", item.get("downloads", 0),
                 str(item.get("info") or "-")[:120]),
             "low")
    return count


def run(http: Http, target: str, progress=None) -> Result:
    result = Result(module="registries", target=target)
    user = (target or "").strip().lstrip("@")
    if not user:
        result.error("kullanici adi bos")
        return result.finish()
    result.meta = {"kullanici_adi": user, "_npm": []}

    if PACKAGE_RE.match(user) and "." not in user:
        response = http.cached_get(PYPI_PACKAGE.format(quote(user)), namespace="pypi", timeout=20)
        if response.ok and isinstance(response.json_data, dict):
            info = response.json_data.get("info") or {}
            _add(result, "PyPI", str(info.get("name") or user),
                 "https://pypi.org/project/{}/".format(user),
                 "Yazar: {} | E-posta: {} | Ozet: {}".format(
                     info.get("author") or "-", info.get("author_email") or "-",
                     str(info.get("summary") or "-")[:140]),
                 "low")
            if info.get("author_email"):
                result.add(
                    Finding(
                        module="registries",
                        title="PyPI paketinde yazar e-postasi",
                        value=str(info["author_email"])[:200],
                        url="https://pypi.org/project/{}/".format(user),
                        severity="medium",
                        confidence="high",
                        detail="Paket meta verisinde bildirilen yazar adresi",
                    )
                )

    counts = {
        "npm": _npm(http, user, result),
        "pypi": _pypi(http, user, result),
        "docker": _docker(http, user, result),
        "crates": _crates(http, user, result),
        "rubygems": _rubygems(http, user, result),
    }
    result.meta.pop("_npm", None)
    result.meta["sayilar"] = counts

    if not result.real_findings():
        result.add(
            Finding(
                module="registries",
                title="Paket bulunamadi",
                value=user,
                severity="info",
                confidence="medium",
                detail="Bes kayit defterinde de bu ada bagli paket bulunmadi",
                kind="info",
            )
        )
    result.finish()
    return result
