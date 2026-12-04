"""Yeni menu yapisi dogrulama testi (menu cubugu, kenar cubugu, arac cubugu, filtre, tema)."""

from __future__ import annotations

import os
import sys
import tkinter as tk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from wanta_osint.gui.main_window import App  # noqa: E402
from wanta_osint.gui.sidebar import CATEGORIES  # noqa: E402

EXPECTED_MENUS = ["Dosya", "Duzen", "Gorunum", "Araclar", "Yardim"]


def main() -> int:
    problems = []
    root = tk.Tk()
    app = App(root)
    root.update()

    # --- menu cubugu ------------------------------------------------
    menubar = root.nametowidget(root.cget("menu"))
    labels = []
    for index in range(menubar.index("end") + 1):
        try:
            labels.append(menubar.entrycget(index, "label").strip())
        except Exception:
            pass
    for expected in EXPECTED_MENUS:
        if not any(expected in label for label in labels):
            problems.append("menu eksik: {}".format(expected))
    print("MENU CUBUGU:", labels)

    # alt menuler bos olmamali
    for index in range(menubar.index("end") + 1):
        try:
            sub = menubar.nametowidget(menubar.entrycget(index, "menu"))
            count = sub.index("end") + 1
            if count <= 0:
                problems.append("bos alt menu: {}".format(index))
        except Exception as exc:
            problems.append("alt menu okunamadi: {}".format(exc))

    # --- kenar cubugu ------------------------------------------------
    sidebar_keys = set(app.sidebar.buttons.keys())
    expected_keys = set()
    for _category, items in CATEGORIES:
        for key, _label in items:
            expected_keys.add(key)
    if sidebar_keys != expected_keys:
        problems.append("kenar cubugu eksik: {}".format(expected_keys - sidebar_keys))
    print("KENAR CUBUGU:", len(sidebar_keys), "arac")

    # kenar cubugu filtresi
    app.sidebar.search_var.set("ip")
    root.update()
    if set(app.sidebar.buttons.keys()) != {"ip"}:
        problems.append("kenar cubugu filtresi calismiyor")
    app.sidebar.search_var.set("")
    root.update()

    # --- arac cubugu -------------------------------------------------
    if not hasattr(app, "quick_var") or not hasattr(app, "filter_var"):
        problems.append("arac cubugu degiskenleri eksik")
    if getattr(app, "filter_entry", None) is None:
        problems.append("filtre kutusu eksik")

    # --- sekme gecisleri ----------------------------------------------
    for key in ("domain", "ip", "github"):
        app.show_tab(key)
        root.update()
        if app.active_key() != key:
            problems.append("sekme gecisi calismiyor: {}".format(key))
    app.next_tab()
    app.previous_tab()
    root.update()

    # --- tarama + filtre ----------------------------------------------
    panel = app.panels["dorks"]
    app.show_tab("dorks")
    panel.vars["target"].set("example.com")
    result = app.dispatch(panel)
    app.finish_tool(panel, result)
    root.update()
    total = panel.tree.total_count()
    if total == 0:
        problems.append("tarama sonucu bos")
    app.filter_var.set("bing")
    root.update()
    filtered = panel.tree.row_count()
    if filtered == 0 or filtered >= total:
        problems.append("canli filtre dogru calismiyor ({} / {})".format(filtered, total))
    app.filter_var.set("")
    root.update()
    if panel.tree.row_count() != total:
        problems.append("filtre temizleme calismiyor")
    print("FILTRE:", filtered, "/", total, "satir")

    # --- gorunum anahtarlari -----------------------------------------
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

    app.toggle_tabstrip()
    root.update()
    app.toggle_tabstrip()
    root.update()

    # --- tema degisimi -------------------------------------------------
    app.set_theme("light")
    root.update()
    app.set_theme("dark")
    root.update()
    menubar2 = root.nametowidget(root.cget("menu"))
    if menubar2.index("end") + 1 < 5:
        problems.append("tema degisiminden sonra menu kayboldu")

    # --- kisayol ve kopyalama ------------------------------------------
    app.copy_all_results()
    app.clear_filter()
    root.update()

    root.destroy()

    if problems:
        print("SONUC: SORUN VAR")
        for item in problems:
            print("  -", item)
        return 1
    print("MENU YAPISI OK: menubar + kenar cubugu + arac cubugu + filtre + tema")
    return 0


if __name__ == "__main__":
    sys.exit(main())
