"""Ana pencere: sade arayuz (kenar cubugu + arac panelleri + durum cubugu).

Menu cubugu ve arac cubugu kaldirildi. Klavye kisayollari calisir ve tam
listesi Ayarlar sekmesindedir. Sonuc tablosunda yalnizca dogrulanmis bulgular
gosterilir.
"""

from __future__ import annotations

import json
import os
import threading
import tkinter as tk
import webbrowser
from tkinter import ttk
from typing import Dict, List, Optional
from urllib.parse import quote

from ..core.bridge import Bridge
from ..core.cache import default_cache
from ..core.compare import compare_cases, format_text as compare_text
from ..core.export import to_jsonld, to_stix
from ..core.findings import Result
from ..core.net import Http
from ..core.report import build_csv, build_html, build_markdown, write_print_report
from ..core.store import Store
from ..core.updater import check as update_check, download as update_download
from ..core.utils import app_data_dir, now_iso, stamp
from ..core.watchlist import Watchlist
from ..version import APP_NAME, __version__
from . import menu as menu_module
from . import panels
from . import tabs
from .graph import build_graph
from .sidebar import Sidebar
from .widgets import COLORS, apply_theme, error, info, warn

REPO_URL = "https://github.com/baldwin-cyber/WantaOsint"
GUIDE_URL = REPO_URL + "/blob/main/docs/KULLANIM-KILAVUZU.md"

TAB_SPECS = [
    ("target", "Genis Tarama", tabs.build_target_tab),
    ("intel", "Derin Kaynaklar", panels.build_intel_tab),
    ("correlate", "Hesap Eslestirme", panels.build_correlate_tab),
    ("activity", "Aktiflik Analizi", panels.build_activity_tab),
    ("social", "Sosyal Medya (Tarayici)", panels.build_social_tab),
    ("dohdns", "DoH DNS", panels.build_dohdns_tab),
    ("dorkbrowser", "Dork (Tarayici)", panels.build_dorkbrowser_tab),
    ("shot", "Ekran Goruntusu", panels.build_shot_tab),
    ("usernames", "Kullanici Adi", tabs.build_username_tab),
    ("email", "E-posta", tabs.build_email_tab),
    ("phone", "Telefon", tabs.build_phone_tab),
    ("domain", "Alan Adi", tabs.build_domain_tab),
    ("ip", "IP Adresi", tabs.build_ip_tab),
    ("mailtrace", "E-posta Baslik Izi", tabs.build_mailtrace_tab),
    ("search", "Web Aramasi", tabs.build_search_tab),
    ("dorkscan", "Dork Tarayici", panels.build_dorkscan_tab),
    ("media", "Gorsel / Dosya", tabs.build_media_tab),
    ("timeline", "Zaman Cizelgesi", panels.build_timeline_tab),
    ("graph", "Iliski Agi", panels.build_graph_tab),
    ("report", "Vaka / Rapor", tabs.build_report_tab),
    ("compare", "Vaka Karsilastirma", panels.build_compare_tab),
    ("watch", "Izleme Listesi", panels.build_watch_tab),
    ("bridge", "Telefon Koprusu", panels.build_bridge_tab),
    ("tools", "Yerel Araclar", panels.build_tools_tab),
    ("history", "Tarama Gecmisi", panels.build_history_tab),
    ("stats", "Istatistikler", panels.build_stats_tab),
    ("notes", "Bulgu Notlari", panels.build_notes_tab),
    ("settings", "Ayarlar", tabs.build_settings_tab),
]

SCAN_MODULES = [
    ("target", "Genis Tarama"),
    ("intel", "Derin Kaynaklar"),
    ("correlate", "Hesap Eslestirme"),
    ("activity", "Aktiflik Analizi"),
    ("social", "Sosyal Medya (Tarayici)"),
    ("dohdns", "DoH DNS"),
    ("dorkbrowser", "Dork (Tarayici)"),
    ("shot", "Ekran Goruntusu"),
    ("usernames", "Kullanici Adi"),
    ("email", "E-posta"),
    ("phone", "Telefon"),
    ("domain", "Alan Adi"),
    ("ip", "IP Adresi"),
    ("mailtrace", "E-posta Baslik Izi"),
    ("search", "Web Aramasi"),
    ("dorkscan", "Dork Tarayici"),
    ("media", "Gorsel / Dosya"),
]

PASSIVE_TABS = ("report", "settings", "timeline", "graph", "compare", "watch", "bridge",
                "tools", "history", "stats", "notes")


def settings_path() -> str:
    return os.path.join(app_data_dir(), "settings.json")


def load_settings() -> dict:
    defaults = {
        "proxy": "",
        "timeout": 15,
        "workers": 12,
        "user_agent": "",
        "virustotal": "",
        "abuseipdb": "",
        "output_dir": os.path.join(app_data_dir(), "reports"),
        "theme": "dark",
        "sidebar": True,
        "detail": True,
        "show_queries": False,
        "use_cache": True,
        "rate_limit": 0.3,
        "bridge_port": 8765,
        "bridge_token": "",
        "watch_auto": False,
        "watch_interval": 30,
        "recent": [],
    }
    try:
        with open(settings_path(), "r", encoding="utf-8") as handle:
            defaults.update(json.load(handle))
    except Exception:
        pass
    return defaults


class App:
    """Tkinter tabanli uygulama kontrolcusu."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.settings = load_settings()
        self.results: List[Result] = []
        self.store = Store()
        self.watchlist = Watchlist()
        self.bridge: Optional[Bridge] = None
        self.case_id: Optional[int] = None
        self.panels: Dict[str, object] = {}
        self.tab_order: List[str] = []
        self._busy = False
        self.log_lines: List[str] = []
        self.theme_var = tk.StringVar(value=self.settings.get("theme", "dark"))
        self.filter_var = tk.StringVar()
        self._fullscreen = False
        self._watch_timer_id = None

        root.title("{} v{}".format(APP_NAME, __version__))
        root.geometry("1360x860")
        root.minsize(1020, 660)
        root.configure(bg=COLORS["bg"])
        apply_theme(root, self.theme_var.get())

        self._build()
        self.bind_shortcuts()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        if self.settings.get("watch_auto"):
            self.root.after(1500, lambda: self.watch_timer_toggle(
                True, self.settings.get("watch_interval", 30)))

    # ------------------------------------------------------------------
    # arayuz kurulumu
    # ------------------------------------------------------------------
    def _build(self) -> None:
        self._build_header()

        body = ttk.Frame(self.root)
        body.pack(fill="both", expand=True)
        self._body = body

        self.sidebar = Sidebar(body, self)
        self.sidebar.pack(side="left", fill="y")
        if not self.settings.get("sidebar", True):
            self.sidebar.pack_forget()

        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True)
        self._right = right
        self._build_status(right)

        self.notebook = ttk.Notebook(right)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=(8, 0))
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        # Sekme seridi gizli: gezinme kenar cubugundan yapilir.
        try:
            ttk.Style(self.root).layout("TNotebook.Tab", [])
        except Exception:
            pass

        for key, label, builder in TAB_SPECS:
            panel = builder(self.notebook, self)
            self.notebook.add(panel, text="  {}  ".format(label))
            self.panels[key] = panel
            self.tab_order.append(key)

        for key, panel in self.panels.items():
            if key in PASSIVE_TABS:
                continue
            panel.button.configure(command=lambda p=panel: self.run_tool(p))
            if panel.tree is not None:
                menu_module.attach_context_menu(self, panel.tree)

        report = self.panels["report"]
        for label, command in (
            ("Vaka olustur", self.create_case),
            ("Sonuclari kaydet", self.save_to_case),
            ("HTML", lambda: self.export_report("html")),
            ("CSV", lambda: self.export_report("csv")),
            ("Markdown", lambda: self.export_report("md")),
            ("PDF (yazdir)", lambda: self.export_report("pdf")),
            ("STIX", self.export_stix),
            ("JSON-LD", self.export_jsonld),
            ("XLSX", lambda: self.export_report("xlsx")),
            ("Yedekle", self.backup_cases),
            ("Geri yukle", self.restore_cases),
        ):
            ttk.Button(report.options, text=label, command=command).pack(side="left", padx=(0, 6))

        settings_panel = self.panels.get("settings")
        if settings_panel is not None:
            for label, command in (
                ("Onbellegi temizle", self.clear_cache),
                ("Onbellek bilgisi", self.show_cache_stats),
                ("Guncelleme kontrolu", self.check_updates),
            ):
                ttk.Button(settings_panel.options, text=label,
                           command=command).pack(side="left", padx=(0, 6))

        self.watch_refresh()
        self.bridge_refresh()

        if not self.settings.get("detail", True):
            self.toggle_detail()
        self.show_tab("target")

    def _build_header(self) -> None:
        header = ttk.Frame(self.root, style="Panel.TFrame")
        header.pack(fill="x")

        left = ttk.Frame(header, style="Panel.TFrame")
        left.pack(side="left", padx=18, pady=10)
        ttk.Label(left, text=APP_NAME, style="Title.TLabel").pack(anchor="w")
        ttk.Label(left, text="v{}  -  yalnizca dogrulanmis bulgular".format(__version__),
                  style="Sub.TLabel").pack(anchor="w")

        right = ttk.Frame(header, style="Panel.TFrame")
        right.pack(side="right", padx=18, pady=10)
        ttk.Label(right, text="Filtre:", style="Muted.TLabel").pack(side="left", padx=(0, 6))
        self.filter_entry = ttk.Entry(right, textvariable=self.filter_var, width=26)
        self.filter_entry.pack(side="left")
        self.filter_var.trace_add("write", lambda *_a: self.apply_filter())
        ttk.Button(right, text="Temizle", style="Ghost.TButton", width=9,
                   command=self.clear_filter).pack(side="left", padx=6)

    def _build_status(self, parent) -> None:
        bar = ttk.Frame(parent)
        bar.pack(side="bottom", fill="x", padx=16, pady=(0, 10))
        bar.columnconfigure(1, weight=1)
        self.status_var = tk.StringVar(value="Hazir")
        ttk.Label(bar, textvariable=self.status_var, style="Sub.TLabel").grid(row=0, column=0, sticky="w")
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=180)
        self.progress.grid(row=0, column=1, sticky="e", padx=12)
        self.counter_var = tk.StringVar(value="0 sonuc")
        ttk.Label(bar, textvariable=self.counter_var, style="Sub.TLabel").grid(row=0, column=2, sticky="e")

    def _on_tab_changed(self, _event=None) -> None:
        key = self.active_key()
        if key:
            self.sidebar.set_active(key)
            self.apply_filter()

    # ------------------------------------------------------------------
    # sekme yonetimi
    # ------------------------------------------------------------------
    def active_key(self) -> Optional[str]:
        try:
            index = self.notebook.index(self.notebook.select())
        except Exception:
            return None
        if 0 <= index < len(self.tab_order):
            return self.tab_order[index]
        return None

    def show_tab(self, key: str) -> None:
        if key not in self.panels:
            return
        self.notebook.select(self.tab_order.index(key))
        self.sidebar.set_active(key)
        self.apply_filter()

    def next_tab(self) -> None:
        index = self.notebook.index(self.notebook.select())
        self.notebook.select((index + 1) % len(self.tab_order))

    def previous_tab(self) -> None:
        index = self.notebook.index(self.notebook.select())
        self.notebook.select((index - 1) % len(self.tab_order))

    def toggle_sidebar(self) -> None:
        if self.sidebar.winfo_ismapped():
            self.sidebar.pack_forget()
            self.settings["sidebar"] = False
        else:
            self.sidebar.pack(side="left", fill="y", before=self._right)
            self.settings["sidebar"] = True

    def toggle_detail(self) -> None:
        for panel in self.panels.values():
            if panel.detail is None:
                continue
            if panel.detail.winfo_manager():
                panel.detail.grid_remove()
                self.settings["detail"] = False
            else:
                panel.detail.grid()
                self.settings["detail"] = True

    def toggle_fullscreen(self) -> None:
        self._fullscreen = not self._fullscreen
        self.root.attributes("-fullscreen", self._fullscreen)

    def set_theme(self, name: str) -> None:
        self.theme_var.set(name)
        apply_theme(self.root, name)
        self.root.configure(bg=COLORS["bg"])
        for panel in self.panels.values():
            if panel.tree is not None:
                panel.tree.apply_palette()
            if panel.detail is not None:
                panel.detail.apply_palette()
        self.sidebar.apply_palette()
        self.settings["theme"] = name
        self.save_settings_file()
        self.notify("Tema degistirildi: {}".format(name))

    # ------------------------------------------------------------------
    # kisayollar
    # ------------------------------------------------------------------
    def bind_shortcuts(self) -> None:
        root = self.root
        bindings = [
            ("<Control-n>", self.create_case),
            ("<Control-s>", self.save_to_case),
            ("<Control-Shift-l>", self.show_case_list),
            ("<Control-Shift-L>", self.show_case_list),
            ("<Control-f>", self.focus_filter),
            ("<Escape>", self.clear_filter),
            ("<Control-Shift-c>", self.copy_all_results),
            ("<Control-Shift-C>", self.copy_all_results),
            ("<Control-c>", self.copy_selected),
            ("<Control-comma>", lambda: self.show_tab("settings")),
            ("<Control-b>", self.toggle_sidebar),
            ("<Control-d>", self.toggle_detail),
            ("<Control-Shift-s>", self.comprehensive_scan),
            ("<Control-Shift-S>", self.comprehensive_scan),
            ("<Control-Shift-t>", self.batch_scan_dialog),
            ("<Control-Shift-T>", self.batch_scan_dialog),
            ("<Control-Prior>", self.previous_tab),
            ("<Control-Next>", self.next_tab),
            ("<Control-l>", self.show_log),
            ("<F5>", self.scan_active),
            ("<F11>", self.toggle_fullscreen),
            ("<F1>", self.open_guide),
        ]
        for sequence, handler in bindings:
            root.bind_all(sequence, lambda _e, fn=handler: (fn(), "break")[1])

    # ------------------------------------------------------------------
    # yardimcilar
    # ------------------------------------------------------------------
    def log(self, message: str) -> None:
        self.log_lines.append("[{}] {}".format(now_iso(), message))
        if len(self.log_lines) > 800:
            self.log_lines = self.log_lines[-800:]

    def notify(self, message: str) -> None:
        self.status_var.set(message)
        self.log(message)

    def progress_message(self, message: str) -> None:
        """Arka plan is parcacigindan durum cubugunu gunceller."""
        try:
            self.root.after(0, lambda: self.status_var.set(message))
        except Exception:
            pass

    def _after(self, callback) -> None:
        """Ana is parcaciginda guvenli zamanlama; pencere kapaliysa kayda gecer."""
        try:
            self.root.after(0, callback)
        except Exception as exc:
            self.log("Arayuz zamanlama hatasi: {}".format(exc))

    def _guarded(self, label: str, function, *args) -> None:
        """Ana is parcacigindaki isi korur; hata olursa durum cubuguna yansitir."""
        try:
            function(*args)
        except Exception as exc:
            message = "{} hatasi: {}: {}".format(label, type(exc).__name__, exc)
            self.log(message)
            self._busy = False
            try:
                self.progress.stop()
            except Exception:
                pass
            try:
                self.status_var.set(message)
            except Exception:
                pass

    def _thread_failure(self, label: str, exc: Exception, reset=None) -> None:
        """Arka plan is parcacigindaki beklenmeyen hatayi durum cubuguna yansitir."""
        message = "{} hatasi: {}: {}".format(label, type(exc).__name__, exc)
        self.log(message)
        self._busy = False

        def apply() -> None:
            try:
                self.progress.stop()
            except Exception:
                pass
            if reset is not None:
                try:
                    reset()
                except Exception as inner:
                    self.log("Sifirlama hatasi: {}".format(inner))
            try:
                self.status_var.set(message)
            except Exception:
                pass

        self._after(apply)

    def copy_to_clipboard(self, text: str) -> None:
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.notify("Panoya kopyalandi ({} karakter).".format(len(text)))
        except Exception as exc:
            warn(self.root, "Kopyalanamadi: {}".format(exc))

    def row_to_text(self, row: dict) -> str:
        return "[{}] {}\n    Deger : {}\n    Onem  : {} | Guven: {}\n    Kaynak: {}\n    Detay : {}".format(
            row.get("severity", ""), row.get("title", ""), row.get("value", ""),
            row.get("severity", ""), row.get("confidence", ""), row.get("url", ""),
            row.get("detail", ""),
        )

    def google_dork_url(self, value: str) -> str:
        return "https://www.google.com/search?q=" + quote('"{}"'.format(value))

    def open_url(self, url: str) -> None:
        if url and url.startswith("http"):
            webbrowser.open(url)
        else:
            self.notify("Gecersiz URL.")

    def open_path(self, path: str) -> None:
        if not path or not os.path.isdir(path):
            error(self.root, "Klasor bulunamadi: {}".format(path))
            return
        try:
            os.startfile(path)  # type: ignore[attr-defined]
        except Exception:
            webbrowser.open("file:///" + path.replace("\\", "/"))

    def open_guide(self) -> None:
        webbrowser.open(GUIDE_URL)

    def show_log(self) -> None:
        window = tk.Toplevel(self.root)
        window.title("Gunluk")
        window.geometry("860x540")
        window.configure(bg=COLORS["bg"])
        text = tk.Text(window, wrap="word", relief="flat", borderwidth=0)
        scroll = ttk.Scrollbar(window, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scroll.set, bg=COLORS["panel2"], fg=COLORS["fg"])
        text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        text.insert("1.0", "\n".join(self.log_lines) or "Henuz kayit yok.")
        text.configure(state="disabled")

    # ------------------------------------------------------------------
    # filtre / kopyalama
    # ------------------------------------------------------------------
    def active_panel(self):
        key = self.active_key()
        return self.panels.get(key) if key else None

    def focus_filter(self) -> None:
        try:
            self.filter_entry.focus_set()
            self.filter_entry.selection_range(0, "end")
        except Exception:
            pass

    def clear_filter(self) -> None:
        self.filter_var.set("")
        self.apply_filter()

    def apply_filter(self) -> None:
        panel = self.active_panel()
        if panel is None or panel.tree is None:
            return
        needle = self.filter_var.get().strip()
        panel.tree.set_filter(needle)
        total = panel.tree.total_count()
        visible = panel.tree.row_count()
        if needle:
            self.status_var.set("Filtre: {} / {} bulgu".format(visible, total))
        else:
            self.status_var.set("{} bulgu".format(total))

    def copy_all_results(self) -> None:
        panel = self.active_panel()
        if panel is None or panel.tree is None:
            return
        lines = [self.row_to_text(row) for row in panel.tree._all_rows]
        if not lines:
            self.notify("Kopyalanacak bulgu yok.")
            return
        self.copy_to_clipboard("\n\n".join(lines))

    def copy_selected(self) -> None:
        panel = self.active_panel()
        if panel is None or panel.tree is None:
            return
        row = panel.tree.selected_row()
        if not row:
            self.notify("Once bir satir secin.")
            return
        self.copy_to_clipboard(self.row_to_text(row))

    # ------------------------------------------------------------------
    # tarama
    # ------------------------------------------------------------------
    def make_http(self) -> Http:
        try:
            rate_limit = float(self.settings.get("rate_limit", 0.3) or 0)
        except Exception:
            rate_limit = 0.0
        return Http(
            timeout=int(self.settings.get("timeout", 15) or 15),
            proxy=(self.settings.get("proxy") or "").strip() or None,
            workers=int(self.settings.get("workers", 12) or 12),
            user_agent=(self.settings.get("user_agent") or "").strip() or None,
            use_cache=bool(self.settings.get("use_cache", True)),
            rate_limit=rate_limit,
        )

    def module_entries(self):
        return list(SCAN_MODULES)

    def scan_module(self, module: str, target: str, options: Optional[dict] = None) -> Result:
        options = options or {}
        http = self.make_http()
        target = (target or "").strip()
        progress = self.progress_message

        if module == "target":
            from ..modules import target as target_module

            return target_module.run(http, target, deep=options.get("deep", True), progress=progress)
        if module == "usernames":
            from ..modules import usernames

            return usernames.run(http, target, deep=options.get("deep", True), progress=progress)
        if module == "email":
            from ..modules import email

            return email.run(http, target, search_enabled=options.get("search", True), progress=progress)
        if module == "phone":
            from ..modules import phone

            return phone.run(http, target, name=options.get("name", ""),
                             search_enabled=options.get("search", True), progress=progress)
        if module == "mailtrace":
            from ..modules import mailtrace

            return mailtrace.run(http, target, progress=progress)
        if module == "domain":
            from ..modules import domain as domain_module

            return domain_module.run(http, target, deep=options.get("deep", True),
                                     scan_ports=options.get("ports", False))
        if module == "ip":
            from ..modules import ip as ip_module

            return ip_module.run(http, target, scan_ports=options.get("ports", False),
                                 abuseipdb_key=self.settings.get("abuseipdb") or None)
        if module == "media":
            from ..modules import media

            return media.run(http, target, reverse_image=options.get("reverse", True))
        if module == "search":
            from ..modules import search as search_module

            return search_module.run(http, target, engines=options.get("engines")
                                     or ["DuckDuckGo", "Bing", "Google News"])
        if module == "github":
            from ..modules import github

            return github.run(http, target, token=options.get("token") or None,
                              mode=options.get("mode", "profile"))
        if module == "leaks":
            from ..modules import leaks

            return leaks.run(http, target, options.get("password", ""), progress=progress)
        if module == "archive":
            from ..modules import archive

            return archive.run(http, target)
        if module == "files":
            from ..modules import files

            return files.run(http, target, virustotal_key=self.settings.get("virustotal") or None)
        if module == "dorks":
            from ..modules import dorks

            return dorks.run(http, target)
        if module == "intel":
            from ..modules import intel

            return intel.run(http, target, sources=options.get("sources"), progress=progress)
        if module == "correlate":
            from ..modules import correlate

            try:
                limit = int(options.get("variants", 4) or 4)
            except Exception:
                limit = 4
            return correlate.run(http, target, variants_limit=limit, progress=progress)
        if module == "activity":
            from ..modules import activity

            return activity.run(http, target, progress=progress)
        if module == "social":
            from ..modules import social

            return social.run(http, target, platforms=options.get("platforms"), progress=progress)
        if module == "dorkscan":
            from ..modules import dorkscan

            try:
                max_dorks = int(options.get("max_dorks", 8) or 8)
            except Exception:
                max_dorks = 8
            return dorkscan.run(http, target, engines=options.get("engines")
                                or ["DuckDuckGo", "Bing"], max_dorks=max_dorks, progress=progress)
        if module == "dohdns":
            from ..modules import dohdns

            return dohdns.run(http, target, progress=progress)
        if module == "dorkbrowser":
            from ..modules import dorkbrowser

            try:
                max_dorks = int(options.get("max_dorks", 3) or 3)
            except Exception:
                max_dorks = 3
            return dorkbrowser.run(http, target, max_dorks=max_dorks, progress=progress)
        if module == "shot":
            from ..modules import shot as shot_module

            def _number(value, fallback):
                try:
                    return int(float(value or fallback))
                except Exception:
                    return fallback

            return shot_module.run(
                http, target,
                path=str(options.get("path") or ""),
                width=_number(options.get("width"), 1280),
                height=_number(options.get("height"), 900),
                progress=progress)
        if module == "timeline":
            from ..modules import timeline as timeline_module

            return timeline_module.run(http, target, progress=progress)
        return Result(module=module, target=target)

    def dispatch(self, panel) -> Result:
        vars_ = panel.vars
        target = vars_["target"].get().strip()
        options: Dict[str, object] = {}

        def flag(name: str, default: bool = True) -> bool:
            var = vars_.get(name)
            return bool(var.get()) if var is not None and hasattr(var, "get") else default

        if panel.module in ("target", "usernames"):
            options["deep"] = flag("deep", True)
        elif panel.module == "email":
            options["search"] = flag("search", True)
        elif panel.module == "phone":
            options["search"] = flag("search", True)
            name_var = vars_.get("name")
            options["name"] = name_var.get().strip() if name_var is not None else ""
        elif panel.module == "domain":
            options["deep"] = flag("deep", True)
            options["ports"] = flag("ports", False)
        elif panel.module == "ip":
            options["ports"] = flag("ports", False)
        elif panel.module == "media":
            options["reverse"] = flag("reverse", True)
        elif panel.module == "search":
            options["engines"] = [name for key, name in
                                  (("ddg", "DuckDuckGo"), ("bing", "Bing"), ("news", "Google News"))
                                  if flag(key, True)]
        elif panel.module == "dorkscan":
            options["engines"] = [name for key, name in
                                  (("ddg", "DuckDuckGo"), ("bing", "Bing"))
                                  if flag(key, True)]
            options["max_dorks"] = vars_.get("max_dorks").get() if vars_.get("max_dorks") else 8
        elif panel.module == "intel":
            if flag("auto", True):
                options["sources"] = None
            else:
                options["sources"] = [key[4:] for key, var in vars_.items()
                                      if key.startswith("src_") and hasattr(var, "get") and var.get()]
        elif panel.module == "correlate":
            options["variants"] = vars_.get("variants").get() if vars_.get("variants") else 4
        elif panel.module == "social":
            options["platforms"] = [key for key in ("tiktok", "instagram", "youtube", "x")
                                    if flag(key, True)]
        elif panel.module == "dorkbrowser":
            var = vars_.get("max_dorks")
            options["max_dorks"] = var.get() if var is not None else 3
        elif panel.module == "shot":
            for key in ("path", "width", "height"):
                var = vars_.get(key)
                options[key] = var.get() if var is not None else ""
        return self.scan_module(panel.module, target, options)

    def run_tool(self, panel) -> None:
        if self._busy:
            warn(self.root, "Baska bir tarama devam ediyor.")
            return
        target_var = panel.vars.get("target")
        target_value = target_var.get().strip() if target_var is not None and hasattr(target_var, "get") else ""
        if not target_value:
            warn(self.root, "Hedef bos. Once bir deger girin.")
            return

        self._busy = True
        panel.button.configure(state="disabled")
        self.progress.start(12)
        self.status_var.set("{} taraniyor...".format(panel.module))
        self.log("Tarama basladi: {} / {}".format(panel.module, target_value[:80]))

        def worker():
            try:
                try:
                    result = self.dispatch(panel)
                except Exception as exc:
                    result = Result(module=panel.module, target=target_value)
                    result.error("{}: {}".format(type(exc).__name__, exc))
                    result.finish()
                self._after(lambda: self._guarded("Tarama", self.finish_tool, panel, result))
            except Exception as exc:
                self._thread_failure(panel.module, exc,
                                     reset=lambda: panel.button.configure(state="normal"))

        threading.Thread(target=worker, daemon=True).start()

    def finish_tool(self, panel, result: Result) -> None:
        self._busy = False
        try:
            panel.button.configure(state="normal")
        except Exception:
            pass
        self.progress.stop()

        show_queries = bool(self.settings.get("show_queries", False))
        rows = [item.to_dict() for item in result.findings
                if show_queries or item.is_real]
        panel.fill(rows)
        self.apply_filter()
        self.results.append(result)
        if self.case_id:
            try:
                self.store.save_result(self.case_id, result)
            except Exception as exc:
                self.log("Vaka kaydi hatasi: {}".format(exc))
        self.counter_var.set("{} tarama / {} bulgu".format(
            len(self.results), sum(len(item.real_findings()) for item in self.results)))
        summary = "{} | {} bulgu | {:.1f} sn".format(
            result.module, len(result.real_findings()), result.duration)
        if result.errors:
            summary += " | {} hata".format(len(result.errors))
        self.status_var.set(summary)
        self.log(summary)
        for message in result.errors[:5]:
            self.log("  hata: {}".format(message))
        try:
            self.refresh_graph()
            self.refresh_timeline()
        except Exception as exc:
            self.log("Gorunum yenileme hatasi: {}".format(exc))

    def scan_active(self) -> None:
        key = self.active_key()
        if key in PASSIVE_TABS:
            self.notify("Bu sekmede tarama yapilmaz.")
            return
        panel = self.panels.get(key)
        if panel is not None:
            self.run_tool(panel)

    # ------------------------------------------------------------------
    # genis ve toplu tarama
    # ------------------------------------------------------------------
    def comprehensive_scan(self) -> None:
        """Hedefi genis tarama sekmesine tasiyip calistirir."""
        panel = self.active_panel()
        target = ""
        if panel is not None:
            var = panel.vars.get("target")
            if var is not None and hasattr(var, "get"):
                target = var.get().strip()
        target_panel = self.panels["target"]
        if target:
            target_panel.vars["target"].set(target)
        self.show_tab("target")
        self.run_tool(target_panel)

    def batch_scan_dialog(self) -> None:
        window = tk.Toplevel(self.root)
        window.title("Toplu Tarama")
        window.geometry("620x520")
        window.configure(bg=COLORS["bg"])
        window.transient(self.root)

        head = ttk.Frame(window)
        head.pack(fill="x", padx=14, pady=(12, 6))
        ttk.Label(head, text="Modul:", style="Muted.TLabel").pack(side="left")
        module_var = tk.StringVar(value="target")
        combo = ttk.Combobox(head, textvariable=module_var, state="readonly", width=24)
        combo.pack(side="left", padx=6)
        combo["values"] = [key for key, _label in SCAN_MODULES]
        ttk.Label(head, text="Her satira bir hedef:", style="Muted.TLabel").pack(side="left", padx=(14, 0))

        body = ttk.Frame(window)
        body.pack(fill="both", expand=True, padx=14)
        targets = tk.Text(body, height=16, wrap="none", relief="flat", borderwidth=0,
                          bg=COLORS["panel2"], fg=COLORS["fg"], insertbackground=COLORS["fg"])
        scroll = ttk.Scrollbar(body, orient="vertical", command=targets.yview)
        targets.configure(yscrollcommand=scroll.set)
        targets.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        bottom = ttk.Frame(window)
        bottom.pack(fill="x", padx=14, pady=10)
        status = ttk.Label(bottom, text="Hazir", style="Sub.TLabel")
        status.pack(side="left")
        ttk.Button(bottom, text="Baslat", style="Accent.TButton", width=10,
                   command=lambda: self._start_batch(window, module_var.get(), targets)).pack(side="right")

    def _start_batch(self, window, module: str, targets_widget) -> None:
        raw = targets_widget.get("1.0", "end").strip()
        items = [line.strip() for line in raw.splitlines() if line.strip()]
        if not items:
            warn(self.root, "En az bir hedef girin.")
            return
        window.destroy()
        self._run_batch(module, items)

    def _run_batch(self, module: str, targets: List[str]) -> None:
        if self._busy:
            warn(self.root, "Baska bir tarama devam ediyor.")
            return
        self._busy = True
        self.progress.start(12)
        total = len(targets)
        done = {"count": 0}

        def worker():
            try:
                collected = []
                for target in targets:
                    try:
                        result = self.scan_module(module, target)
                    except Exception as exc:
                        result = Result(module=module, target=target)
                        result.error("{}: {}".format(type(exc).__name__, exc))
                        result.finish()
                    collected.append(result)
                    done["count"] += 1
                    self._after(lambda d=done["count"]: self.status_var.set(
                        "Toplu tarama: {}/{} tamamlandi".format(d, total)))
                self._after(lambda: self._guarded("Toplu tarama", self.finish_batch, collected))
            except Exception as exc:
                self._thread_failure("Toplu tarama", exc)

        threading.Thread(target=worker, daemon=True).start()

    def finish_batch(self, results: List[Result]) -> None:
        self._busy = False
        self.progress.stop()
        for result in results:
            self.results.append(result)
            if self.case_id:
                try:
                    self.store.save_result(self.case_id, result)
                except Exception as exc:
                    self.log("Vaka kaydi hatasi: {}".format(exc))
        findings = sum(len(item.real_findings()) for item in results)
        self.counter_var.set("{} tarama / {} bulgu".format(len(self.results), findings))
        self.status_var.set("Toplu tarama tamamlandi: {} hedef, {} bulgu".format(len(results), findings))
        lines = ["{} - {} bulgu".format(item.target[:40], len(item.real_findings()))
                 for item in results]
        info(self.root, "Toplu tarama tamamlandi\n\n{}\n\nRapor icin Vaka / Rapor sekmesini kullanin.".format(
            "\n".join(lines)), "Wanta OSINT")

    # ------------------------------------------------------------------
    # ayarlar
    # ------------------------------------------------------------------
    def save_settings_file(self) -> None:
        try:
            os.makedirs(os.path.dirname(settings_path()), exist_ok=True)
            with open(settings_path(), "w", encoding="utf-8") as handle:
                json.dump(self.settings, handle, ensure_ascii=False, indent=2)
        except Exception as exc:
            self.log("Ayarlar yazilamadi: {}".format(exc))

    def save_settings(self, panel) -> None:
        values = panel.vars
        try:
            self.settings["timeout"] = int(values["timeout"].get() or 15)
            self.settings["workers"] = int(values["workers"].get() or 12)
        except ValueError:
            error(self.root, "Zaman asimi ve is parcacigi sayisi sayi olmali.")
            return
        for key in ("proxy", "user_agent", "virustotal", "abuseipdb", "output"):
            var = values.get(key)
            if var is None:
                continue
            value = var.get().strip()
            if key == "output":
                self.settings["output_dir"] = value or self.settings.get("output_dir", "")
            else:
                self.settings[key] = value

        queries_var = values.get("show_queries")
        if queries_var is not None:
            self.settings["show_queries"] = bool(queries_var.get())

        cache_var = values.get("use_cache")
        if cache_var is not None:
            self.settings["use_cache"] = bool(cache_var.get())

        rate_var = values.get("rate_limit")
        if rate_var is not None:
            try:
                self.settings["rate_limit"] = max(0.0, float(rate_var.get() or 0))
            except ValueError:
                error(self.root, "Bekleme suresi sayi olmali.")
                return

        try:
            os.makedirs(self.settings.get("output_dir", ""), exist_ok=True)
        except Exception:
            pass
        self.save_settings_file()

        theme_var = values.get("theme")
        if theme_var is not None and theme_var.get() != self.settings.get("theme"):
            self.set_theme(theme_var.get())
        info(self.root, "Ayarlar kaydedildi.")
        self.log("Ayarlar kaydedildi")

    # ------------------------------------------------------------------
    # vaka ve rapor
    # ------------------------------------------------------------------
    def create_case(self) -> None:
        panel = self.panels["report"]
        name = panel.vars["case_name"].get().strip() or "Vaka {}".format(stamp())
        self.case_id = self.store.create_case(name)
        self.sidebar.set_case("Vaka #{} {}".format(self.case_id, name))
        self.status_var.set("Vaka olusturuldu: #{} {}".format(self.case_id, name))
        self.log("Vaka olusturuldu #{} {}".format(self.case_id, name))

    def save_to_case(self) -> None:
        if not self.case_id:
            warn(self.root, "Once bir vaka olusturun (Ctrl+N).")
            return
        if not self.results:
            warn(self.root, "Kaydedilecek sonuc yok.")
            return
        count = 0
        for result in self.results:
            self.store.save_result(self.case_id, result)
            count += 1
        self.status_var.set("{} tarama vaka #{} icine kaydedildi".format(count, self.case_id))

    def show_case_list(self) -> None:
        window = tk.Toplevel(self.root)
        window.title("Vaka Listesi")
        window.geometry("760x460")
        window.configure(bg=COLORS["bg"])
        window.transient(self.root)

        holder = ttk.Frame(window)
        holder.pack(side="top", fill="both", expand=True, padx=12, pady=12)
        tree = ttk.Treeview(holder, columns=("id", "name", "created", "count"), show="headings")
        for key, label, width in (("id", "No", 50), ("name", "Vaka Adi", 320),
                                  ("created", "Olusturma", 180), ("count", "Bulgu", 70)):
            tree.heading(key, text=label)
            tree.column(key, width=width, anchor="w")
        scroll = ttk.Scrollbar(holder, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        holder.rowconfigure(0, weight=1)
        holder.columnconfigure(0, weight=1)

        for case in self.store.list_cases():
            tree.insert("", "end", values=(case["id"], case["name"], case["created"],
                                           case["finding_count"]))

        def on_double(_event=None):
            selection = tree.selection()
            if not selection:
                return
            case_id = int(tree.item(selection[0], "values")[0])
            self.case_id = case_id
            case = self.store.load_case(case_id)
            self.sidebar.set_case("Vaka #{} {}".format(case_id, case.get("name", "")))
            self.notify("Vaka #{} secildi ({} bulgu)".format(case_id, len(case.get("findings", []))))
            window.destroy()

        tree.bind("<Double-1>", on_double)
        ttk.Button(window, text="Secili vakayi ac", command=on_double).pack(pady=(0, 12))

    def export_report(self, fmt: str = "html") -> None:
        if not self.results:
            warn(self.root, "Raporlanacak sonuc yok. Once bir tarama calistirin.")
            return
        panel = self.panels["report"]
        base_dir = panel.vars["output"].get().strip() or self.settings.get("output_dir") or app_data_dir()
        try:
            os.makedirs(base_dir, exist_ok=True)
        except Exception:
            base_dir = app_data_dir()
        name = "wanta-osint-{}.{}".format(stamp(), "html" if fmt == "html" else fmt)
        path = os.path.join(base_dir, name)
        title = "{} - OSINT Raporu".format(now_iso())
        if fmt == "pdf":
            path = os.path.join(base_dir, "wanta-osint-{}-yazdir.html".format(stamp()))
            write_print_report(path, self.results, title)
            self.status_var.set("Yazdirilabilir rapor olusturuldu: {}".format(path))
            self.log("PDF raporu hazirlandi: {}".format(path))
            try:
                webbrowser.open("file:///" + path.replace("\\", "/"))
            except Exception:
                pass
            info(self.root, "Rapor tarayicida acildi.\n\nYazdirma penceresinde hedef olarak "
                            "'PDF olarak kaydet' secin.\n\nDosya: {}".format(path))
            return
        if fmt == "xlsx":
            from ..core.export import write_xlsx

            write_xlsx(path, self.results)
            self.status_var.set("XLSX raporu olusturuldu: {}".format(path))
            self.log("XLSX raporu hazirlandi: {}".format(path))
            info(self.root, "XLSX raporu kaydedildi:\n{}".format(path))
            self.open_path(base_dir)
            return
        if fmt == "csv":
            content = build_csv(self.results)
        elif fmt == "md":
            content = build_markdown(self.results, title)
        else:
            content = build_html(self.results, title)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        self.status_var.set("Rapor olusturuldu: {}".format(path))
        self.log("Rapor olusturuldu: {}".format(path))
        info(self.root, "Rapor kaydedildi:\n{}".format(path))
        self.open_path(base_dir)

    # ------------------------------------------------------------------
    # zaman cizelgesi ve iliski agi
    # ------------------------------------------------------------------
    def refresh_timeline(self) -> None:
        panel = self.panels.get("timeline")
        if panel is None:
            return
        from ..modules import timeline as timeline_module

        try:
            events = timeline_module.build_timeline(self.results)
        except Exception as exc:
            self.log("Zaman cizelgesi hatasi: {}".format(exc))
            return
        panel.timeline.set_events(events)
        self.notify("Zaman cizelgesi: {} olay".format(len(events)))

    def run_timeline_scan(self, target: str) -> None:
        target = (target or "").strip()
        if not target:
            warn(self.root, "Once bir hedef girin.")
            return
        if self._busy:
            warn(self.root, "Baska bir tarama devam ediyor.")
            return
        self._busy = True
        self.progress.start(12)
        self.status_var.set("Zaman cizelgesi taraniyor...")

        def worker():
            try:
                try:
                    result = self.scan_module("timeline", target)
                except Exception as exc:
                    result = Result(module="timeline", target=target)
                    result.error("{}: {}".format(type(exc).__name__, exc))
                    result.finish()
                self._after(lambda: self._guarded("Zaman cizelgesi", self.finish_timeline, result))
            except Exception as exc:
                self._thread_failure("Zaman cizelgesi", exc)

        threading.Thread(target=worker, daemon=True).start()

    def finish_timeline(self, result: Result) -> None:
        self._busy = False
        self.progress.stop()
        self.results.append(result)
        if self.case_id:
            try:
                self.store.save_result(self.case_id, result)
            except Exception as exc:
                self.log("Vaka kaydi hatasi: {}".format(exc))
        events = result.meta.get("zaman_cizelgesi") or []
        panel = self.panels.get("timeline")
        if panel is not None:
            panel.timeline.set_events(events)
        self.counter_var.set("{} tarama / {} bulgu".format(
            len(self.results), sum(len(item.real_findings()) for item in self.results)))
        self.status_var.set("Zaman cizelgesi: {} olay | {:.1f} sn".format(
            len(events), result.duration))
        self.log("Zaman cizelgesi tamamlandi: {} olay".format(len(events)))

    def refresh_graph(self) -> None:
        panel = self.panels.get("graph")
        if panel is None:
            return
        try:
            graph = build_graph(self.results)
        except Exception as exc:
            self.log("Grafik hatasi: {}".format(exc))
            return
        panel.graph.set_graph(graph)
        self.notify("Iliski agi: {} dugum, {} baglanti".format(
            len(graph["dugumler"]), len(graph["kenarlar"])))

    # ------------------------------------------------------------------
    # vaka karsilastirma
    # ------------------------------------------------------------------
    def run_compare(self, first: str, second: str) -> None:
        def parse(value):
            text = str(value or "").strip()
            if not text.startswith("#"):
                return None
            try:
                return int(text[1:].split()[0])
            except Exception:
                return None

        left, right = parse(first), parse(second)
        panel = self.panels.get("compare")
        if not left or not right:
            warn(self.root, "Iki vaka secin.")
            return
        if left == right:
            warn(self.root, "Farkli iki vaka secin.")
            return
        try:
            report = compare_cases(self.store, left, right)
        except Exception as exc:
            error(self.root, "Karsilastirma hatasi: {}".format(exc))
            return
        if panel is not None:
            from .panels import _set_text

            _set_text(panel.compare_text, compare_text(report))
        self.notify("Karsilastirma tamamlandi: %{} benzerlik".format(report.get("oran", 0)))

    # ------------------------------------------------------------------
    # izleme listesi
    # ------------------------------------------------------------------
    def watch_refresh(self) -> None:
        panel = self.panels.get("watch")
        if panel is None or not hasattr(panel, "watch_tree"):
            return
        tree = panel.watch_tree
        tree.delete(*tree.get_children())
        try:
            rows = self.watchlist.list()
        except Exception as exc:
            self.log("Izleme listesi okunamadi: {}".format(exc))
            return
        for row in rows:
            tree.insert("", "end", values=(
                row.get("id"), row.get("ad"), row.get("modul"), row.get("hedef"),
                row.get("son_sayi", 0), row.get("son_kontrol") or "-"))

    def watch_add(self, module: str, target: str) -> None:
        target = (target or "").strip()
        if not target:
            warn(self.root, "Hedef bos.")
            return
        try:
            watch_id = self.watchlist.add(target, module or "target", target)
        except Exception as exc:
            error(self.root, "Eklenemedi: {}".format(exc))
            return
        self.watch_refresh()
        self.notify("Izleme listesine eklendi (#{}): {} / {}".format(watch_id, module, target))

    def _watch_selected(self):
        panel = self.panels.get("watch")
        if panel is None or not hasattr(panel, "watch_tree"):
            return None
        selection = panel.watch_tree.selection()
        if not selection:
            return None
        values = panel.watch_tree.item(selection[0], "values")
        if not values:
            return None
        try:
            return int(values[0]), str(values[3]), str(values[2])
        except Exception:
            return None

    def watch_remove_selected(self) -> None:
        selected = self._watch_selected()
        if not selected:
            warn(self.root, "Once bir satir secin.")
            return
        watch_id = selected[0]
        try:
            self.watchlist.remove(watch_id)
        except Exception as exc:
            error(self.root, "Silinemedi: {}".format(exc))
            return
        self.watch_refresh()
        self.notify("Izleme kaydi silindi (#{})".format(watch_id))

    def watch_scan_selected(self) -> None:
        selected = self._watch_selected()
        if not selected:
            warn(self.root, "Once bir satir secin.")
            return
        _watch_id, target, module = selected
        panel = self.panels.get(module)
        if panel is None:
            warn(self.root, "Bu modul icin sekme yok: {}".format(module))
            return
        var = panel.vars.get("target")
        if var is not None and hasattr(var, "set"):
            var.set(target)
        self.show_tab(module)
        self.run_tool(panel)

    def watch_check(self) -> None:
        if self._busy:
            warn(self.root, "Baska bir islem devam ediyor.")
            return
        self._busy = True
        self.progress.start(12)
        self.status_var.set("Izleme listesi kontrol ediliyor...")

        def worker():
            try:
                try:
                    reports = self.watchlist.check_all(
                        lambda module, target: self.scan_module(module, target),
                        progress=self.progress_message)
                except Exception as exc:
                    reports = [{"hata": "{}: {}".format(type(exc).__name__, exc)}]
                self._after(lambda: self._guarded("Izleme kontrolu", self.finish_watch_check, reports))
            except Exception as exc:
                self._thread_failure("Izleme kontrolu", exc)

        threading.Thread(target=worker, daemon=True).start()

    def finish_watch_check(self, reports: List[dict]) -> None:
        self._busy = False
        self.progress.stop()
        self.watch_refresh()
        lines = []
        changed = 0
        for report in reports:
            if report.get("hata"):
                lines.append("{} / {} -> HATA: {}".format(
                    report.get("modul", "?"), report.get("hedef", "?"), report["hata"]))
                continue
            if report.get("degisim"):
                changed += 1
                lines.append("DEGISIKLIK: {} ({}) | +{} yeni, -{} silinen | onceki {} -> simdi {}".format(
                    report.get("hedef"), report.get("modul"), report.get("eklenen"),
                    report.get("silinen"), report.get("onceki_sayi"), report.get("sayi")))
            else:
                lines.append("degisiklik yok: {} ({}) | {} bulgu".format(
                    report.get("hedef"), report.get("modul"), report.get("sayi")))
        panel = self.panels.get("watch")
        if panel is not None:
            from .panels import _set_text

            _set_text(panel.watch_text, "\n".join(lines) or "Izleme listesi bos.")
        self.status_var.set("Izleme kontrolu tamamlandi: {} degisiklik".format(changed))
        self.log("Izleme kontrolu: {} kayit, {} degisiklik".format(len(reports), changed))

    # ------------------------------------------------------------------
    # telefon koprusu
    # ------------------------------------------------------------------
    def _enrich_number(self, number: str) -> dict:
        from ..modules import phone as phone_module

        http = self.make_http()
        try:
            info_data = phone_module.normalize_number(number)
            result = phone_module.run(http, number, search_enabled=True)
        finally:
            try:
                http.close()
            except Exception:
                pass
        findings = [{
            "baslik": item.title,
            "deger": str(item.value)[:200],
            "url": item.url,
            "onem": item.severity,
        } for item in result.real_findings()[:40]]
        return {
            "ulke": info_data.get("country", ""),
            "operator": info_data.get("operator", ""),
            "hat_tipi": info_data.get("hat_tipi", ""),
            "il": info_data.get("il", ""),
            "bulgu_sayisi": len(findings),
            "bulgular": findings,
        }

    def _bridge_reader(self) -> Optional[Bridge]:
        if self.bridge is not None:
            return self.bridge
        try:
            return Bridge(host="127.0.0.1", port=0, token="")
        except Exception:
            return None

    def bridge_start(self, port: str, token: str, enrich: bool) -> None:
        if self.bridge is not None and self.bridge.running:
            warn(self.root, "Sunucu zaten acik.")
            return
        try:
            port_number = int(str(port or 8765).strip())
        except Exception:
            error(self.root, "Port sayi olmali.")
            return
        self.settings["bridge_port"] = port_number
        self.settings["bridge_token"] = token or ""
        self.save_settings_file()
        try:
            self.bridge = Bridge(
                host="0.0.0.0",
                port=port_number,
                token=token or "",
                enrich_fn=self._enrich_number if enrich else None,
                on_record=lambda _rid: self.root.after(0, self.bridge_refresh),
            )
            self.bridge.start()
        except Exception as exc:
            error(self.root, "Sunucu baslatilamadi: {}".format(exc))
            self.bridge = None
            return
        self.bridge_refresh()
        self.notify("Kopru sunucusu baslatildi: {}".format(self.bridge.lan_url()))

    def bridge_stop(self) -> None:
        if self.bridge is None:
            self.notify("Sunucu zaten kapali.")
            return
        try:
            self.bridge.stop()
        except Exception as exc:
            self.log("Kopru durdurma hatasi: {}".format(exc))
        self.bridge = None
        self.bridge_refresh()
        self.notify("Kopru sunucusu durduruldu.")

    def bridge_refresh(self) -> None:
        panel = self.panels.get("bridge")
        if panel is None or not hasattr(panel, "bridge_tree"):
            return
        from .panels import bridge_info_text

        reader = self._bridge_reader()
        panel.bridge_status.set(bridge_info_text(self.bridge))
        tree = panel.bridge_tree
        tree.delete(*tree.get_children())
        if reader is None:
            return
        try:
            rows = reader.records(0, 300)
        except Exception as exc:
            self.log("Kopru kayitlari okunamadi: {}".format(exc))
            return
        for row in rows:
            tree.insert("", "end", values=(
                row.get("id"), row.get("numara"), row.get("ad") or "-",
                row.get("tur_tr") or row.get("tur"), row.get("sure"),
                row.get("ulke") or "-", row.get("operator") or "-",
                row.get("cihaz") or "-", row.get("cihaz_ip") or "-",
                row.get("olusturma")))

    def _bridge_selected(self):
        panel = self.panels.get("bridge")
        if panel is None or not hasattr(panel, "bridge_tree"):
            return None
        selection = panel.bridge_tree.selection()
        if not selection:
            return None
        values = panel.bridge_tree.item(selection[0], "values")
        if not values:
            return None
        try:
            return int(values[0]), str(values[1])
        except Exception:
            return None

    def bridge_scan_selected(self) -> None:
        selected = self._bridge_selected()
        if not selected:
            warn(self.root, "Once bir cagri kaydi secin.")
            return
        _record_id, number = selected
        panel = self.panels.get("phone")
        if panel is None:
            return
        var = panel.vars.get("target")
        if var is not None and hasattr(var, "set"):
            var.set(number)
        self.show_tab("phone")
        self.run_tool(panel)

    def bridge_delete_selected(self) -> None:
        selected = self._bridge_selected()
        if not selected:
            warn(self.root, "Once bir cagri kaydi secin.")
            return
        record_id = selected[0]
        reader = self._bridge_reader()
        if reader is None:
            return
        try:
            reader.delete(record_id)
        except Exception as exc:
            error(self.root, "Silinemedi: {}".format(exc))
            return
        self.bridge_refresh()
        self.notify("Cagri kaydi silindi (#{})".format(record_id))

    # ------------------------------------------------------------------
    # disa aktarma / onbellek / guncelleme
    # ------------------------------------------------------------------
    def _export_json(self, payload: dict, suffix: str, label: str) -> None:
        panel = self.panels["report"]
        base_dir = panel.vars["output"].get().strip() or self.settings.get("output_dir") or app_data_dir()
        try:
            os.makedirs(base_dir, exist_ok=True)
        except Exception:
            base_dir = app_data_dir()
        path = os.path.join(base_dir, "wanta-osint-{}.{}".format(stamp(), suffix))
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2, default=str)
        self.status_var.set("{} disa aktarildi: {}".format(label, path))
        self.log("{} disa aktarildi: {}".format(label, path))
        info(self.root, "{} dosyasi kaydedildi:\n{}".format(label, path))
        self.open_path(base_dir)

    def export_stix(self) -> None:
        if not self.results:
            warn(self.root, "Once bir tarama calistirin.")
            return
        self._export_json(to_stix(self.results, "Wanta OSINT"), "stix.json", "STIX 2.1")

    def export_jsonld(self) -> None:
        if not self.results:
            warn(self.root, "Once bir tarama calistirin.")
            return
        self._export_json(to_jsonld(self.results, "Wanta OSINT"), "jsonld.json", "JSON-LD")

    def clear_cache(self) -> None:
        try:
            count = default_cache().clear()
        except Exception as exc:
            error(self.root, "Onbellek temizlenemedi: {}".format(exc))
            return
        self.notify("Onbellek temizlendi ({} kayit).".format(count))

    def show_cache_stats(self) -> None:
        try:
            stats = default_cache().stats()
        except Exception as exc:
            error(self.root, "Onbellek okunamadi: {}".format(exc))
            return
        info(self.root, "Onbellek: {} kayit, {} MB".format(stats.get("kayit"), stats.get("boyut_mb")))

    def check_updates(self) -> None:
        self.status_var.set("Guncelleme kontrol ediliyor...")

        def worker():
            try:
                data = update_check()
                self._after(lambda: self._guarded("Guncelleme kontrolu",
                                                  self.show_update_result, data))
            except Exception as exc:
                # Onceki surumde hata sessizce yutuluyor, durum cubugu takiliyordu.
                self._thread_failure("Guncelleme kontrolu", exc)

        threading.Thread(target=worker, daemon=True).start()

    def show_update_result(self, data: dict) -> None:
        status = data.get("durum")
        if status == "guncel":
            info(self.root, "Uygulama guncel (v{}).".format(data.get("mevcut")))
            self.notify("Uygulama guncel.")
            return
        if status != "yeni_surum_var":
            warn(self.root, "Guncelleme kontrol edilemedi.")
            return
        release = data.get("bilgi") or {}
        assets = release.get("varliklar") or []
        text = "Yeni surum bulundu: v{}\nMevcut surum: v{}\n\n{}".format(
            data.get("yeni"), data.get("mevcut"), (release.get("notlar") or "")[:600])
        if assets:
            text += "\n\nVarliklar:\n" + "\n".join(
                " - {} ({} bayt)".format(item.get("name"), item.get("size")) for item in assets)
        from tkinter import messagebox

        if messagebox.askyesno("Guncelleme", text + "\n\nSurum sayfasini acmak ister misiniz?"):
            webbrowser.open(release.get("url") or REPO_URL)

    def on_close(self) -> None:
        if self._watch_timer_id is not None:
            try:
                self.root.after_cancel(self._watch_timer_id)
            except Exception:
                pass
            self._watch_timer_id = None
        try:
            if self.bridge is not None:
                self.bridge.stop()
        except Exception:
            pass
        self.save_settings_file()
        self.root.destroy()


    # ------------------------------------------------------------------
    # tarama gecmisi / istatistik / notlar / yedekleme (v1.4.0)
    # ------------------------------------------------------------------
    def refresh_history(self) -> None:
        panel = self.panels.get("history")
        if panel is None or not hasattr(panel, "history_tree"):
            return
        tree = panel.history_tree
        tree.delete(*tree.get_children())
        try:
            rows = self.store.history(limit=300)
        except Exception as exc:
            self.log("Tarama gecmisi okunamadi: {}".format(exc))
            return
        for row in rows:
            try:
                sure = "{:.1f} sn".format(float(row.get("sure") or 0))
            except Exception:
                sure = "-"
            tree.insert("", "end", values=(
                row.get("id"), row.get("created_at"), row.get("case_name") or "-",
                row.get("module"), row.get("target"), row.get("bulgu_sayisi"), sure))
        self.notify("Tarama gecmisi: {} kayit".format(len(rows)))

    def _history_selected(self):
        panel = self.panels.get("history")
        if panel is None or not hasattr(panel, "history_tree"):
            return None
        selection = panel.history_tree.selection()
        if not selection:
            return None
        values = panel.history_tree.item(selection[0], "values")
        if not values:
            return None
        try:
            return int(values[0])
        except Exception:
            return None

    def show_scan_detail(self) -> None:
        from .panels import _set_text

        panel = self.panels.get("history")
        if panel is None or not hasattr(panel, "history_text"):
            return
        scan_id = self._history_selected()
        if scan_id is None:
            warn(self.root, "Once bir tarama secin.")
            return
        try:
            findings = self.store.scan_findings(scan_id)
        except Exception as exc:
            error(self.root, "Tarama okunamadi: {}".format(exc))
            return
        lines = []
        for item in findings:
            if item.get("kind") == "query":
                continue
            lines.append("[{}] {} -> {}".format(
                item.get("severity", "info"), item.get("title", ""),
                str(item.get("value", ""))[:160]))
            if item.get("url"):
                lines.append("    {}".format(item.get("url")))
            if item.get("detail"):
                lines.append("    {}".format(str(item.get("detail"))[:200]))
        _set_text(panel.history_text, "\n".join(lines) or "Bu taramada dogrulanmis bulgu yok.")

    def refresh_stats(self) -> None:
        from .panels import _set_text

        panel = self.panels.get("stats")
        if panel is None or not hasattr(panel, "stats_text"):
            return
        try:
            data = self.store.stats()
        except Exception as exc:
            self.log("Istatistik okunamadi: {}".format(exc))
            return
        lines = [
            "Vaka sayisi     : {}".format(data.get("vaka", 0)),
            "Kayitli tarama  : {}".format(data.get("tarama", 0)),
            "Kayitli bulgu   : {}".format(data.get("bulgu", 0)),
            "Notlu bulgu     : {}".format(data.get("not", 0)),
            "Son tarama      : {}".format(data.get("son_tarama") or "-"),
            "",
            "Onem dagilimi:",
        ]
        for key, value in (data.get("onem_dagilimi") or {}).items():
            lines.append("    {:<12} {}".format(str(key), value))
        lines.append("")
        lines.append("Modul dagilimi (ilk 15):")
        for key, value in (data.get("modul_dagilimi") or {}).items():
            lines.append("    {:<18} {}".format(str(key), value))
        lines.append("")
        lines.append("En cok bulgu ureten hedefler:")
        for target, count in (data.get("hedefler") or []):
            lines.append("    {:<32} {}".format(str(target)[:32], count))
        _set_text(panel.stats_text, "\n".join(lines))
        self.notify("Istatistikler yenilendi")

    def refresh_notes(self) -> None:
        panel = self.panels.get("notes")
        if panel is None or not hasattr(panel, "notes_tree"):
            return
        tree = panel.notes_tree
        tree.delete(*tree.get_children())
        rows = []
        try:
            if self.case_id:
                rows = self.store.load_case(self.case_id).get("findings") or []
            else:
                rows = self.store.notes(limit=300)
        except Exception as exc:
            self.log("Notlar okunamadi: {}".format(exc))
            return
        for row in rows:
            tree.insert("", "end", values=(
                row.get("id"), row.get("case_name") or row.get("case_id") or "-",
                row.get("module"), row.get("title"), str(row.get("value") or "")[:60],
                row.get("notlar") or ""))
        self.notify("Notlar: {} bulgu".format(len(rows)))

    def _note_selected(self):
        panel = self.panels.get("notes")
        if panel is None or not hasattr(panel, "notes_tree"):
            return None
        selection = panel.notes_tree.selection()
        if not selection:
            return None
        values = panel.notes_tree.item(selection[0], "values")
        if not values:
            return None
        try:
            return int(values[0])
        except Exception:
            return None

    def save_note_selected(self, text: str) -> None:
        finding_id = self._note_selected()
        if finding_id is None:
            warn(self.root, "Once bir bulgu secin.")
            return
        try:
            self.store.set_note(finding_id, (text or "").strip())
        except Exception as exc:
            error(self.root, "Not kaydedilemedi: {}".format(exc))
            return
        self.refresh_notes()
        self.notify("Not kaydedildi (#{})".format(finding_id))

    def backup_cases(self) -> None:
        from tkinter import filedialog

        path = filedialog.asksaveasfilename(
            title="Vaka veritabani yedegi",
            initialfile="wanta-osint-vaka-yedek-{}.sqlite3".format(stamp()),
            defaultextension=".sqlite3",
            filetypes=[("SQLite veritabani", "*.sqlite3"), ("Tum dosyalar", "*.*")])
        if not path:
            return
        try:
            saved = self.store.backup(path)
        except Exception as exc:
            error(self.root, "Yedeklenemedi: {}".format(exc))
            return
        self.log("Vaka veritabani yedeklendi: {}".format(saved))
        info(self.root, "Yedek kaydedildi:\n{}".format(saved))

    def restore_cases(self) -> None:
        from tkinter import filedialog, messagebox

        path = filedialog.askopenfilename(
            title="Yedek dosyasi secin",
            filetypes=[("SQLite veritabani", "*.sqlite3"), ("Tum dosyalar", "*.*")])
        if not path:
            return
        if not messagebox.askyesno(
                "Geri yukle",
                "Secilen yedek, mevcut vaka veritabaninin yerine gecirilecek.\n\n"
                "Mevcut durum otomatik olarak '.geri-yukleme-oncesi' dosyasina saklanir.\n\n"
                "Devam edilsin mi?"):
            return
        try:
            self.store.restore(path)
        except Exception as exc:
            error(self.root, "Geri yuklenemedi: {}".format(exc))
            return
        self.case_id = None
        try:
            self.sidebar.set_case("Vaka: yok")
        except Exception:
            pass
        self.refresh_history()
        self.refresh_stats()
        self.refresh_notes()
        self.log("Vaka veritabani geri yuklendi: {}".format(path))
        info(self.root, "Vaka veritabani geri yuklendi.")

    # ------------------------------------------------------------------
    # izleme zamanlayicisi
    # ------------------------------------------------------------------
    def watch_timer_toggle(self, enabled: bool, minutes) -> None:
        try:
            interval = max(1, int(float(minutes or 30)))
        except Exception:
            interval = 30
        self.settings["watch_auto"] = bool(enabled)
        self.settings["watch_interval"] = interval
        if self._watch_timer_id is not None:
            try:
                self.root.after_cancel(self._watch_timer_id)
            except Exception:
                pass
            self._watch_timer_id = None
        panel = self.panels.get("watch")
        if enabled:
            self._watch_timer_id = self.root.after(interval * 60000, self._watch_timer_tick)
            message = "Zamanlayici acik: her {} dakikada bir kontrol".format(interval)
        else:
            message = "Zamanlayici kapali."
        if panel is not None and hasattr(panel, "watch_status"):
            panel.watch_status.set(message)
        self.save_settings_file()
        self.notify(message)
        self.log(message)

    def _watch_timer_tick(self) -> None:
        self._watch_timer_id = None
        if not self.settings.get("watch_auto"):
            return
        if not self._busy:
            try:
                self.watch_check()
            except Exception as exc:
                self.log("Zamanlayici kontrolu basarisiz: {}".format(exc))
        try:
            interval = max(1, int(self.settings.get("watch_interval", 30) or 30))
        except Exception:
            interval = 30
        self._watch_timer_id = self.root.after(interval * 60000, self._watch_timer_tick)


def launch() -> None:
    root = tk.Tk()
    App(root)
    root.mainloop()
