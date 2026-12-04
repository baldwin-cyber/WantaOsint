"""Yeni arayuz sekmelerinin dogrulama testi (v1.4.0).

Ag gerektirmez; modal pencere acmaz. Calistirma:  python tests/gui_features.py
"""

from __future__ import annotations

import json
import os
import sys
import tkinter as tk
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from wanta_osint.core.export import to_jsonld, to_stix  # noqa: E402
from wanta_osint.core.findings import Finding, Result  # noqa: E402
from wanta_osint.core.report import build_print_html  # noqa: E402
import wanta_osint.gui.main_window as main_window  # noqa: E402
from wanta_osint.gui.main_window import App  # noqa: E402


def _no_modal(_parent, message, *_args, **_kwargs):
    """Test sirasinda modal pencere acma; mesaji ekrana yaz."""
    print("  [bildirim]", message)
    sys.stdout.flush()
    return None


main_window.error = _no_modal
main_window.warn = _no_modal
main_window.info = _no_modal

EXPECTED = [
    "target", "intel", "correlate", "activity", "social", "dohdns", "dorkbrowser", "shot",
    "usernames", "email", "phone", "domain", "ip", "mailtrace", "search", "dorkscan", "media",
    "timeline", "graph", "report", "compare", "watch", "bridge", "tools", "history", "stats",
    "notes", "settings",
]
PASSIVE = ("timeline", "graph", "report", "compare", "watch", "bridge", "tools", "history",
           "stats", "notes", "settings")
SCAN = [key for key in EXPECTED if key not in PASSIVE]


def sample_results():
    first = Result(module="usernames", target="ornek_kullanici")
    first.add(Finding(module="usernames", title="GitHub hesabi bulundu",
                      value="https://github.com/ornek", url="https://github.com/ornek",
                      severity="medium", confidence="high"))
    first.add(Finding(module="deep", title="Profil e-postasi (GitHub)",
                      value="ornek@example.com", url="https://github.com/ornek",
                      severity="high", confidence="high"))
    first.add(Finding(module="deep", title="Bagli web sitesi (GitHub)",
                      value="ornek.org", url="https://ornek.org",
                      severity="medium", confidence="high"))
    first.add(Finding(module="deep", title="Konum (GitHub)", value="Istanbul, Turkiye",
                      severity="medium", confidence="medium",
                      extra={"created": "2019-04-02"}))
    first.finish()

    second = Result(module="domain", target="ornek.org")
    second.add(Finding(module="domain", title="A kayitlari", value="93.184.216.34",
                       severity="info", confidence="high"))
    second.add(Finding(module="whois", title="RDAP olayi: Kayit", value="2004-05-14",
                       severity="info", confidence="high"))
    second.finish()
    return [first, second]


def main() -> int:
    problems = []
    root = tk.Tk()
    app = App(root)
    root.update()

    for key in EXPECTED:
        panel = app.panels.get(key)
        if panel is None:
            problems.append("sekme eksik: {}".format(key))
            continue
        if key in PASSIVE and panel.tree is not None:
            problems.append("pasif sekmede tablo olmamali: {}".format(key))
        if key in SCAN and panel.tree is None:
            problems.append("tarama sekmesinde sonuc tablosu yok: {}".format(key))

    for key in EXPECTED:
        if key not in app.sidebar.buttons:
            problems.append("kenar cubugunda yok: {}".format(key))

    # --- grafik ve zaman cizelgesi ---
    app.results = sample_results()
    app.refresh_graph()
    root.update()
    graph_panel = app.panels["graph"]
    nodes = graph_panel.graph.graph.get("dugumler") or []
    edges = graph_panel.graph.graph.get("kenarlar") or []
    if len(nodes) < 3:
        problems.append("grafik dugum uretmedi ({})".format(len(nodes)))
    if len(edges) < 2:
        problems.append("grafik kenar uretmedi ({})".format(len(edges)))

    app.refresh_timeline()
    root.update()
    events = app.panels["timeline"].timeline._events
    if len(events) < 2:
        problems.append("zaman cizelgesi olay bulmadi ({})".format(len(events)))

    # --- disa aktarma (dosyaya yazmadan) ---
    stix = to_stix(app.results, "Test")
    if stix.get("type") != "bundle" or len(stix.get("objects", [])) < 2:
        problems.append("STIX paketi uretilmedi")
    jsonld = to_jsonld(app.results, "Test")
    if jsonld.get("@type") != "Dataset" or not jsonld.get("variableMeasured"):
        problems.append("JSON-LD uretilmedi")
    printed = build_print_html(app.results, "Test")
    if "window.print()" not in printed or "@media print" not in printed:
        problems.append("yazdirilabilir rapor uretilmedi")

    # --- izleme listesi ---
    app.watch_add("target", "test_hedefi")
    app.watch_refresh()
    root.update()
    rows = app.panels["watch"].watch_tree.get_children()
    if not rows:
        problems.append("izleme listesine eklenemedi")
    else:
        app.panels["watch"].watch_tree.selection_set(rows[0])
        app.watch_remove_selected()
        root.update()
        if app.panels["watch"].watch_tree.get_children():
            problems.append("izleme kaydi silinemedi")

    # --- kopru ---
    port = 8791
    app.bridge_start(str(port), "test-jeton", False)
    root.update()
    if app.bridge is None or not app.bridge.running:
        problems.append("kopru sunucusu baslatilamadi")
    else:
        try:
            body = json.dumps({"cihaz": "test", "kayitlar": [
                {"numara": "+905321234567", "ad": "Deneme", "tur": "incoming", "sure": 12},
            ]}).encode("utf-8")
            request = urllib.request.Request(
                "http://127.0.0.1:{}/cagri".format(port), data=body, method="POST",
                headers={"Content-Type": "application/json", "X-Wanta-Token": "test-jeton"})
            with urllib.request.urlopen(request, timeout=5) as response:
                payload = json.loads(response.read().decode("utf-8"))
            if payload.get("eklenen") != 1:
                problems.append("kopru kayit ekleyemedi: {}".format(payload))
        except Exception as exc:
            problems.append("kopru istegi basarisiz: {}".format(exc))
        app.bridge_refresh()
        root.update()
        if not app.panels["bridge"].bridge_tree.get_children():
            problems.append("kopru tablosu dolmadi")
        if "ARAYANIN IP" not in app.panels["bridge"].bridge_detail.get("1.0", "end"):
            problems.append("kopru aciklama metni eksik")
        # kayit temizligi
        for item in app.panels["bridge"].bridge_tree.get_children():
            app.panels["bridge"].bridge_tree.selection_set(item)
            app.bridge_delete_selected()
        app.bridge_stop()
        root.update()

    # --- yeni paneller (v1.4.0) ---
    tools_panel = app.panels.get("tools")
    if tools_panel is None or tools_panel.tree is not None:
        problems.append("yerel araclar paneli hatali")
    app.refresh_history()
    app.refresh_stats()
    app.refresh_notes()
    root.update()
    stats_text = app.panels["stats"].stats_text.get("1.0", "end")
    if "Vaka sayisi" not in stats_text:
        problems.append("istatistik paneli dolmadi")
    app.show_scan_detail()
    app.save_note_selected("test notu")
    root.update()
    app.watch_timer_toggle(True, 1)
    root.update()
    if "acik" not in app.panels["watch"].watch_status.get():
        problems.append("izleme zamanlayicisi acilmadi")
    app.watch_timer_toggle(False, 1)
    root.update()
    if "kapali" not in app.panels["watch"].watch_status.get():
        problems.append("izleme zamanlayicisi kapanmadi")

    # --- sekme gecisleri ---
    for key in EXPECTED:
        app.show_tab(key)
        root.update()
        if app.active_key() != key:
            problems.append("sekme acilamadi: {}".format(key))

    app.show_tab("target")
    root.update()

    if problems:
        print("GUI SORUNLARI:")
        for item in problems:
            print("  -", item)
        code = 1
    else:
        print("GUI OK: {} sekme | grafik {} dugum / {} kenar | zaman cizelgesi {} olay".format(
            len(EXPECTED), len(nodes), len(edges), len(events)))
        code = 0

    sys.stdout.flush()
    try:
        root.destroy()
    except Exception:
        pass
    os._exit(code)


if __name__ == "__main__":
    main()
