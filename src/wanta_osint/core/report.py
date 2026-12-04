"""HTML / CSV / Markdown rapor ureteci."""

from __future__ import annotations

import csv
import html
import io
import json
import os
import time
from typing import Iterable, List

from .findings import SEVERITY_TR, Result, sort_findings

CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; padding: 32px; background: #0d1117; color: #e6edf3;
       font-family: "Segoe UI", Roboto, Helvetica, Arial, sans-serif; font-size: 14px; line-height: 1.55; }
h1 { margin: 0 0 4px; font-size: 26px; letter-spacing: .5px; }
h2 { margin: 28px 0 12px; font-size: 18px; border-bottom: 1px solid #30363d; padding-bottom: 6px; }
h3 { margin: 18px 0 8px; font-size: 15px; color: #7ee787; }
.sub { color: #8b949e; margin-bottom: 20px; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; margin: 18px 0 8px; }
.card { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 12px 16px; min-width: 120px; }
.card .n { font-size: 22px; font-weight: 700; }
.card .l { color: #8b949e; font-size: 12px; text-transform: uppercase; letter-spacing: .6px; }
table { width: 100%; border-collapse: collapse; margin: 10px 0 6px; }
th, td { border: 1px solid #30363d; padding: 7px 10px; text-align: left; vertical-align: top; font-size: 13px; }
th { background: #161b22; color: #7ee787; font-weight: 600; }
tr:nth-child(even) td { background: #11161d; }
code, pre { font-family: "Cascadia Mono", Consolas, monospace; font-size: 12px; }
pre { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 10px; overflow-x: auto; }
a { color: #58a6ff; text-decoration: none; word-break: break-all; }
a:hover { text-decoration: underline; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 20px; font-size: 11px; font-weight: 700; color: #0d1117; }
.critical { background: #ff7b72; } .high { background: #ffa657; } .medium { background: #f2cc60; }
.low { background: #7ee787; } .info { background: #79c0ff; }
.meta { color: #8b949e; font-size: 12px; }
.footer { margin-top: 36px; padding-top: 12px; border-top: 1px solid #30363d; color: #6e7681; font-size: 12px; }
.empty { color: #6e7681; font-style: italic; }
"""


def _severity_badge(severity: str) -> str:
    return '<span class="badge {}">{}</span>'.format(
        html.escape(severity), html.escape(SEVERITY_TR.get(severity, severity))
    )


def build_html(results: Iterable[Result], title: str = "Wanta OSINT Raporu", subtitle: str = "") -> str:
    results = list(results)
    all_findings = [item for result in results for item in result.real_findings()]
    counts = {name: 0 for name in SEVERITY_TR}
    for item in all_findings:
        key = item.severity if item.severity in counts else "info"
        counts[key] += 1

    parts: List[str] = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="tr"><head><meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append("<title>{}</title>".format(html.escape(title)))
    parts.append("<style>{}</style></head><body>".format(CSS))
    parts.append("<h1>{}</h1>".format(html.escape(title)))
    parts.append(
        '<div class="sub">{} &middot; {}</div>'.format(
            html.escape(subtitle or "Otomatik uretilmis OSINT ozeti"),
            time.strftime("%d.%m.%Y %H:%M:%S"),
        )
    )

    parts.append('<div class="cards">')
    for name, label in SEVERITY_TR.items():
        parts.append(
            '<div class="card"><div class="n">{}</div><div class="l">{}</div></div>'.format(
                counts.get(name, 0), label
            )
        )
    parts.append(
        '<div class="card"><div class="n">{}</div><div class="l">Toplam Bulgu</div></div>'.format(
            len(all_findings)
        )
    )
    parts.append(
        '<div class="card"><div class="n">{}</div><div class="l">Modul</div></div>'.format(len(results))
    )
    parts.append("</div>")

    for result in results:
        parts.append("<h2>{} &mdash; {}</h2>".format(
            html.escape(result.module.upper()), html.escape(result.target or "-")))
        parts.append(
            '<div class="meta">sure: {:.1f} sn &middot; bulgu: {} &middot; hata: {}</div>'.format(
                result.duration, len(result.real_findings()), len(result.errors)
            )
        )
        if result.meta:
            parts.append("<pre>{}</pre>".format(html.escape(json.dumps(result.meta, ensure_ascii=False, indent=2, default=str))))
        if not result.real_findings():
            parts.append('<p class="empty">Bu modul icin dogrulanmis bulgu uretilmedi.</p>')
        else:
            parts.append(
                "<table><thead><tr><th>Baslik</th><th>Deger</th><th>Onem</th>"
                "<th>Guven</th><th>Kaynak</th><th>Detay</th></tr></thead><tbody>"
            )
            for item in sort_findings(result.real_findings()):
                link = (
                    '<a href="{}" target="_blank">{}</a>'.format(
                        html.escape(item.url), html.escape(item.url[:120])
                    )
                    if item.url.startswith("http")
                    else html.escape(item.url)
                )
                parts.append(
                    "<tr><td><strong>{}</strong></td><td>{}</td><td>{}</td><td>{}</td>"
                    "<td>{}</td><td>{}</td></tr>".format(
                        html.escape(item.title),
                        html.escape(str(item.value)[:300]),
                        _severity_badge(item.severity),
                        html.escape(item.confidence),
                        link,
                        html.escape(str(item.detail)[:600]),
                    )
                )
            parts.append("</tbody></table>")
        if result.errors:
            parts.append("<h3>Hatalar</h3><pre>{}</pre>".format(
                html.escape("\n".join(result.errors[:40]))))

    parts.append(
        '<div class="footer">Wanta OSINT &middot; yalnizca acik ve herkese acik kaynaklardan '
        "toplanan verileri kullanir. Yasal kullanim ve yasal amac sorumlulugu kullaniciya aittir.</div>"
    )
    parts.append("</body></html>")
    return "".join(parts)


def build_csv(results: Iterable[Result]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        ["modul", "hedef", "baslik", "deger", "onem", "guven", "kaynak", "detay", "zaman"]
    )
    for result in results:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        for item in result.real_findings():
            writer.writerow(
                [
                    item.module or result.module,
                    result.target,
                    item.title,
                    item.value,
                    item.severity,
                    item.confidence,
                    item.url,
                    item.detail,
                    stamp,
                ]
            )
    return buffer.getvalue()


def build_markdown(results: Iterable[Result], title: str = "Wanta OSINT Raporu") -> str:
    lines = ["# {}".format(title), "", "_Otomatik uretilmis OSINT ozeti - {}_".format(
        time.strftime("%d.%m.%Y %H:%M:%S")), ""]
    for result in results:
        lines.append("## {} - {}".format(result.module.upper(), result.target or "-"))
        lines.append("")
        lines.append("| Baslik | Deger | Onem | Guven | Kaynak |")
        lines.append("|---|---|---|---|---|")
        if not result.real_findings():
            lines.append("| _dogrulanmis bulgu yok_ | | | | |")
        for item in sort_findings(result.real_findings()):
            value = str(item.value).replace("|", "/")[:120]
            lines.append(
                "| {} | {} | {} | {} | {} |".format(
                    item.title.replace("|", "/"),
                    value,
                    SEVERITY_TR.get(item.severity, item.severity),
                    item.confidence,
                    item.url,
                )
            )
        lines.append("")
    return "\n".join(lines)




# ------------------------------------------------------------------ yazdirma
PRINT_CSS = """
@media print {
  body { background: #ffffff; color: #111111; font-size: 11pt; padding: 0; }
  h1, h2, h3 { color: #111111; }
  .cards { page-break-inside: avoid; }
  .card { border: 1px solid #999999; background: #ffffff; }
  .card .l { color: #555555; }
  table { page-break-inside: auto; }
  tr { page-break-inside: avoid; page-break-after: auto; }
  th { background: #eeeeee; color: #111111; }
  tr:nth-child(even) td { background: #fafafa; }
  a { color: #111111; text-decoration: underline; }
  .badge { border: 1px solid #333333; }
  .footer { color: #555555; }
  .no-print { display: none !important; }
}
.print-bar { margin: 0 0 18px; padding: 10px 14px; background: #161b22;
             border: 1px solid #30363d; border-radius: 8px; font-size: 13px; }
.print-bar button { background: #238636; color: #ffffff; border: 0; border-radius: 6px;
                    padding: 6px 14px; font-size: 13px; cursor: pointer; }
"""


def build_print_html(results: Iterable[Result], title: str = "Wanta OSINT Raporu",
                     subtitle: str = "") -> str:
    """Yazdirmaya hazir HTML uretir (acildiginda yazdirma penceresini acar).

    PDF uretmek icin yazdirma penceresinde "Hedef: PDF olarak kaydet" secilir.
    Ek paket veya kutuphane gerekmez.
    """
    body = build_html(results, title, subtitle)
    toolbar = (
        '<div class="print-bar no-print">'
        "<strong>PDF olarak kaydetmek icin:</strong> yazdirma penceresinde "
        "hedef olarak <em>PDF olarak kaydet</em> secin. "
        '<button onclick="window.print()">Yazdir / PDF</button>'
        "</div>"
    )
    body = body.replace("</style>", PRINT_CSS + "</style>", 1)
    body = body.replace("<body>", '<body onload="window.print()">' + toolbar, 1)
    return body


def write_print_report(path: str, results: Iterable[Result],
                       title: str = "Wanta OSINT Raporu") -> str:
    """Yazdirilabilir raporu dosyaya yazar ve yolunu dondurur."""
    results = list(results)
    content = build_print_html(results, title)
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return path


def write_report(path: str, results: Iterable[Result], title: str = "Wanta OSINT Raporu") -> str:
    results = list(results)
    lower = (path or "").lower()
    if lower.endswith(".csv"):
        content = build_csv(results)
    elif lower.endswith(".md") or lower.endswith(".markdown"):
        content = build_markdown(results, title)
    else:
        content = build_html(results, title)
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return path
