"""GUI dogrulama: 14 sekme olusur, modul hattini dener, ekrani kapatir.

Calistirma:  python tests/gui_smoke.py
"""

from __future__ import annotations

import os
import sys
import tkinter as tk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from wanta_osint.gui.main_window import App  # noqa: E402

EXPECTED = [
    "usernames", "email", "domain", "ip", "phone", "media", "files",
    "dorks", "search", "archive", "github", "leaks", "report", "settings",
]


def main() -> int:
    root = tk.Tk()
    app = App(root)
    root.update()

    problems = []
    for key in EXPECTED:
        panel = app.panels.get(key)
        if panel is None:
            problems.append("sekme eksik: {}".format(key))
        elif panel.tree is None:
            problems.append("tablo eksik: {}".format(key))

    # dork modulunu uzerinden tam bir tarama hatti dene (ag gerektirmez)
    panel = app.panels["dorks"]
    panel.vars["target"].set("example.com")
    result = app.dispatch(panel)
    if not result.findings:
        problems.append("dork modulunden bulgu gelmedi")
    app.finish_tool(panel, result)
    if panel.tree.row_count() == 0:
        problems.append("sonuc tablosu doldurulmadi")

    # rapor sekmesi bos rapor uyarisi vermemeli (modal kutu acmamali)
    report = app.panels["report"]
    if not report.tree:
        problems.append("rapor sekmesi eksik")

    root.update()
    root.after(300, root.destroy)
    root.mainloop()

    if problems:
        print("GUI SORUNLARI: {}".format(problems))
        code = 1
    else:
        print("GUI OK: {} sekme, {} dork bulgusu, rapor paneli hazir".format(
            len(EXPECTED), len(result.findings)))
        code = 0
    sys.stdout.flush()
    os._exit(code)


if __name__ == "__main__":
    main()
