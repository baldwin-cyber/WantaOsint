"""Vaka yonetimi ve rapor uretimi uctan uca dogrulamasi."""

from __future__ import annotations

import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from wanta_osint.core.findings import Finding, Result  # noqa: E402
from wanta_osint.core.report import build_csv, build_html, build_markdown, write_report  # noqa: E402
from wanta_osint.core.store import Store  # noqa: E402


def main() -> int:
    problems = []
    folder = tempfile.mkdtemp(prefix="wanta_case_")
    store = Store(os.path.join(folder, "test.sqlite3"))

    case_id = store.create_case("Test Vakasi", "otomatik test")
    if not case_id:
        problems.append("vaka olusturulamadi")

    result = Result(module="usernames", target="torvalds")
    result.add(Finding(module="usernames", title="GitHub profili bulundu",
                       value="https://github.com/torvalds", url="https://github.com/torvalds",
                       severity="medium", confidence="high", detail="test bulgusu"))
    result.add(Finding(module="usernames", title="Steam bulunamadi", value="-",
                       severity="info", confidence="high", detail="404"))
    result.finish()
    store.save_result(case_id, result)

    case = store.load_case(case_id)
    if len(case.get("findings", [])) != 2:
        problems.append("bulgular kaydedilmedi")
    if len(case.get("scans", [])) != 1:
        problems.append("tarama kaydi olusturulmadi")

    cases = store.list_cases()
    if not cases or cases[0]["finding_count"] != 2:
        problems.append("vaka listesi bulgu sayisini gostermiyor")

    html = build_html([result], "Test Raporu")
    if "Test Raporu" not in html or "GitHub profili bulundu" not in html:
        problems.append("HTML raporu eksik")
    if html.count("<table") != html.count("</table>"):
        problems.append("HTML tablo etiketleri bozuk")

    csv_text = build_csv([result])
    if csv_text.count("\n") < 3:
        problems.append("CSV ciktisi eksik")

    md = build_markdown([result], "Test Raporu")
    if "GitHub profili bulundu" not in md:
        problems.append("Markdown ciktisi eksik")

    for suffix in (".html", ".csv", ".md"):
        path = os.path.join(folder, "rapor" + suffix)
        write_report(path, [result], "Test Raporu")
        if not os.path.isfile(path) or os.path.getsize(path) < 100:
            problems.append("rapor yazilamadi: " + suffix)

    store.delete_case(case_id)
    if store.load_case(case_id).get("findings"):
        problems.append("vaka silinemedi")

    if problems:
        print("SONUC: SORUN VAR")
        for item in problems:
            print("  -", item)
        return 1
    print("VAKA AKISI OK: olustur -> kaydet -> listele -> raporla -> sil")
    return 0


if __name__ == "__main__":
    sys.exit(main())
