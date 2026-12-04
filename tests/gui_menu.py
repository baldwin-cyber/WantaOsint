"""Sade arayuz dogrulamasi: menu cubugu yok, kenar cubugu, kisayollar, sorgu filtresi."""

from __future__ import annotations

import os
import sys
import tkinter as tk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from wanta_osint.core.findings import Finding, Result  # noqa: E402
from wanta_osint.gui import menu as menu_module  # noqa: E402
from wanta_osint.gui.main_window import App  # noqa: E402
from wanta_osint.gui.sidebar import CATEGORIES  # noqa: E402


def main() -> int:
    problems = []
    root = tk.Tk()
    app = App(root)
    root.update()

    # --- menu cubugu olmamali -------------------------------------------
    try:
        menu_value = root.cget("menu")
    except Exception:
        menu_value = ""
    if menu_value not in ("", None):
        problems.append("menu cubugu hala kurulu: {}".format(menu_value))

    # --- kenar cubugu ----------------------------------------------------
    sidebar_keys = set(app.sidebar.buttons.keys())
    expected_keys = set()
    for _category, items in CATEGORIES:
        for key, _label in items:
            expected_keys.add(key)
    if sidebar_keys != expected_keys:
        problems.append("kenar cubugu eksik: {}".format(expected_keys - sidebar_keys))
    print("KENAR CUBUGU:", len(sidebar_keys), "arac")

    # --- sekme gecisleri -------------------------------------------------
    for key in ("target", "usernames", "email", "mailtrace", "settings"):
        app.show_tab(key)
        root.update()
        if app.active_key() != key:
            problems.append("sekme gecisi calismiyor: {}".format(key))

    # --- kisayollar ------------------------------------------------------
    if not menu_module.shortcuts_text().strip():
        problems.append("kisayol listesi bos")
    if "F5" not in menu_module.shortcuts_text():
        problems.append("F5 kisayolu listede yok")
    settings = app.panels["settings"]
    if settings.extra_area is None or not settings.extra_area.winfo_children():
        problems.append("Ayarlar sekmesinde kisayol bolumu yok")

    # --- sorgu satirlari tabloda gorunmemeli -----------------------------
    sample = Result(module="search", target="ornek")
    sample.add(Finding(module="search", title="GERCEK BULGU", value="a",
                       severity="medium", confidence="high", kind="evidence"))
    sample.add(Finding(module="search", title="URETILEN SORGU", value="b",
                       severity="info", confidence="low", kind="query"))
    sample.finish()

    panel = app.panels["search"]
    app.show_tab("search")
    app.settings["show_queries"] = False
    app.finish_tool(panel, sample)
    root.update()
    if panel.tree.row_count() != 1:
        problems.append("sorgu satiri tabloda gorunuyor ({} satir)".format(panel.tree.row_count()))

    app.settings["show_queries"] = True
    app.finish_tool(panel, sample)
    root.update()
    if panel.tree.row_count() != 2:
        problems.append("sorgu gosterme ayari calismiyor")
    app.settings["show_queries"] = False

    # --- gorunum anahtarlari ---------------------------------------------
    before = app.sidebar.winfo_ismapped()
    app.toggle_sidebar()
    root.update()
    if app.sidebar.winfo_ismapped() == before:
        problems.append("kenar cubugu ac/kapa calismiyor")
    app.toggle_sidebar()
    root.update()

    app.toggle_detail()
    root.update()
    app.toggle_detail()
    root.update()

    # --- tema ------------------------------------------------------------
    app.set_theme("light")
    root.update()
    app.set_theme("dark")
    root.update()

    root.destroy()

    if problems:
        print("SONUC: SORUN VAR")
        for item in problems:
            print("  -", item)
        return 1
    print("SADE ARAYUZ OK: menu cubugu yok, kenar cubugu + kisayollar + sorgu filtresi calisiyor")
    return 0


if __name__ == "__main__":
    sys.exit(main())
