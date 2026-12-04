"""GUI dogrulama: sade arayuz kurulur, tarama hatti denenir, ekran kapatilir.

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
    "target", "usernames", "email", "phone", "domain", "ip",
    "mailtrace", "search", "media", "report", "settings",
]
PASSIVE = ("report", "settings")

SAMPLE_HEADERS = """Received: from mail.sender.example (mail.sender.example. [203.0.113.10])
        by mx.google.com with ESMTPS id abc123
        for <test@example.com>; Mon, 1 Jan 2024 10:00:00 +0000
From: Someone <someone@sender.example>
Subject: Test
Message-ID: <abc@sender.example>
Authentication-Results: mx.google.com; spf=pass; dkim=pass
"""


def main() -> int:
    problems = []
    root = tk.Tk()
    app = App(root)
    root.update()

    for key in EXPECTED:
        panel = app.panels.get(key)
        if panel is None:
            problems.append("sekme eksik: {}".format(key))
        elif key in PASSIVE and panel.tree is not None:
            problems.append("pasif sekmede tablo olmamali: {}".format(key))
        elif key not in PASSIVE and panel.tree is None:
            problems.append("tabloda sonuc alani eksik: {}".format(key))

    if app.active_key() != "target":
        problems.append("varsayilan sekme 'target' olmali")

    # ag gerektirmeyen tam tarama hatti: e-posta baslik izi
    panel = app.panels["mailtrace"]
    app.show_tab("mailtrace")
    panel.vars["target"].set(SAMPLE_HEADERS)
    result = app.dispatch(panel)
    app.finish_tool(panel, result)
    root.update()
    if panel.tree.row_count() == 0:
        problems.append("baslik izi sonuc tablosunu doldurmadi")
    if result.meta.get("kaynak_ip") != "203.0.113.10":
        problems.append("baslik izi kaynak IP bulunamadi")

    # canli filtre
    app.filter_var.set("spf")
    root.update()
    filtered = panel.tree.row_count()
    total = panel.tree.total_count()
    if filtered == 0 or filtered >= total:
        problems.append("canli filtre calismiyor ({} / {})".format(filtered, total))
    app.filter_var.set("")
    root.update()
    if panel.tree.row_count() != total:
        problems.append("filtre temizleme calismiyor")

    root.update()
    root.after(300, root.destroy)
    root.mainloop()

    if problems:
        print("GUI SORUNLARI:")
        for item in problems:
            print("  -", item)
        code = 1
    else:
        print("GUI OK: {} sekme, {} baslik izi bulgusu, filtre {}/{}".format(
            len(EXPECTED), len(result.real_findings()), filtered, total))
        code = 0
    sys.stdout.flush()
    os._exit(code)


if __name__ == "__main__":
    main()
