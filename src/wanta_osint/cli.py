"""Komut satiri arayuzu (otomasyon ve CI icin)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from .core.net import Http
from .core.report import write_report
from .core.utils import app_data_dir, now_iso

MODULES = [
    "target", "usernames", "deep", "email", "phone", "domain", "ip",
    "mailtrace", "media", "files", "search", "archive", "github", "leaks", "dorks",
    "social",
    "otx", "feodo", "isc", "bgp", "peeringdb", "asnlookup", "pdns", "certspotter",
    "subcenter", "urlscan", "dohdns", "dnsbl", "dorkbrowser", "shot",
]

# dogrudan "run(http, target)" imzasiyla calisan yeni moduller
SIMPLE_MODULES = (
    "otx", "feodo", "isc", "bgp", "peeringdb", "asnlookup", "pdns",
    "certspotter", "subcenter", "urlscan", "dohdns", "dnsbl",
)

_OUTPUT: List[str] = []


def emit(text: str = "") -> None:
    """Konsola yazar; konsol yoksa (windowed exe) tamponlar."""
    _OUTPUT.append(text)
    if sys.stdout is not None:
        try:
            print(text)
        except Exception:
            pass


def _flush_without_console(summary: str) -> None:
    """Konsolsuz calistirmada ciktiyi dosyaya yazar ve uyari gosterir."""
    try:
        directory = app_data_dir()
        path = os.path.join(directory, "cli_sonuc.txt")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(_OUTPUT))
    except Exception:
        path = ""
    try:
        import tkinter.messagebox as messagebox

        messagebox.showinfo("Wanta OSINT", "{}\n\nCikti dosyasi: {}".format(summary, path or "yok"))
    except Exception:
        pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wanta-osint",
        description="Wanta OSINT - acik kaynakli istihbarat araci (GUI ve CLI)",
    )
    parser.add_argument("--module", choices=MODULES, help="calistirilacak modul")
    parser.add_argument("--target", help="hedef deger")
    parser.add_argument("--token", default="", help="GitHub API token (bos = masaustu dosyasi aranir)")
    parser.add_argument("--password", default="", help="sizinti modulunde kontrol edilecek parola")
    parser.add_argument("--json", dest="json_out", default="", help="JSON sonuc dosyasi")
    parser.add_argument("--report", dest="report_out", default="", help="HTML/CSV/MD rapor dosyasi")
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument("--proxy", default="")
    parser.add_argument("--gui", action="store_true", help="grafik arayuzu ile calistir")
    parser.add_argument("--quiet", action="store_true", help="konsolsuz modda uyari kutusunu kapat")
    parser.add_argument("--path", default="", help="ekran goruntusu dosya yolu (shot modulu)")
    parser.add_argument("--max-dorks", dest="max_dorks", type=int, default=3,
                        help="tarayici dork taramasinda calistirilacak sorgu sayisi")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.gui or not args.module:
        from .gui.main_window import launch

        launch()
        return 0

    if not args.target:
        parser.error("--module kullanildiginda --target zorunludur")

    from .modules import archive, deep, dorks, domain, email, files, github, ip, leaks
    from .modules import mailtrace, media, phone, search, target as target_module, usernames

    http = Http(timeout=args.timeout, proxy=args.proxy or None, workers=args.workers)
    target = args.target

    if args.module in SIMPLE_MODULES:
        from .modules import (asnlookup, bgp, certspotter, dnsbl, dohdns, feodo, isc, otx,
                              pdns, peeringdb, subcenter, urlscan)

        module_map = {
            "otx": otx, "feodo": feodo, "isc": isc, "bgp": bgp, "peeringdb": peeringdb,
            "asnlookup": asnlookup, "pdns": pdns, "certspotter": certspotter,
            "subcenter": subcenter, "urlscan": urlscan, "dohdns": dohdns, "dnsbl": dnsbl,
        }
        result = module_map[args.module].run(http, target)
    elif args.module == "dorkbrowser":
        from .modules import dorkbrowser

        result = dorkbrowser.run(http, target, max_dorks=args.max_dorks)
    elif args.module == "shot":
        from .modules import shot

        result = shot.run(http, target, path=args.path)
    elif args.module == "social":
        from .modules import social

        result = social.run(http, target)
    elif args.module == "target":
        result = target_module.run(http, target)
    elif args.module == "mailtrace":
        result = mailtrace.run(http, target)
    elif args.module == "deep":
        result = deep.run(http, target)
    elif args.module == "usernames":
        result = usernames.run(http, target)
    elif args.module == "email":
        result = email.run(http, target)
    elif args.module == "domain":
        result = domain.run(http, target)
    elif args.module == "ip":
        result = ip.run(http, target)
    elif args.module == "phone":
        result = phone.run(http, target)
    elif args.module == "media":
        result = media.run(http, target)
    elif args.module == "files":
        result = files.run(http, target)
    elif args.module == "dorks":
        result = dorks.run(http, target)
    elif args.module == "search":
        result = search.run(http, target)
    elif args.module == "archive":
        result = archive.run(http, target)
    elif args.module == "github":
        result = github.run(http, target, token=args.token or None)
    elif args.module == "leaks":
        result = leaks.run(http, target, args.password)
    else:
        parser.error("Bilinmeyen modul")

    real = result.real_findings()
    emit("[{}] {} | {} bulgu | {:.1f} sn".format(
        now_iso(), result.module, len(real), result.duration))
    for item in real[:40]:
        emit("  [{}] {} -> {}".format(item.severity, item.title, str(item.value)[:110]))
    if len(real) > 40:
        emit("  ... {} bulgu daha".format(len(real) - 40))

    if args.json_out:
        directory = os.path.dirname(os.path.abspath(args.json_out))
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(result.to_dict(), handle, ensure_ascii=False, indent=2, default=str)
        emit("JSON: {}".format(args.json_out))

    if args.report_out:
        write_report(args.report_out, [result], "{} Raporu".format(result.module))
        emit("Rapor: {}".format(args.report_out))

    if sys.stdout is None and not args.quiet:
        _flush_without_console("{} modulu tamamlandi: {} bulgu".format(result.module, len(result.findings)))

    return 0


if __name__ == "__main__":
    sys.exit(main())
