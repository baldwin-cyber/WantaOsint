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

from ..core.findings import Result
from ..core.net import Http
from ..core.report import build_csv, build_html, build_markdown
from ..core.store import Store
from ..core.utils import app_data_dir, now_iso, stamp
from ..version import APP_NAME, __version__
from . import menu as menu_module
from . import tabs
from .sidebar import Sidebar
from .widgets import COLORS, apply_theme, error, info, warn

REPO_URL = "https://github.com/baldwin-cyber/WantaOsint"
GUIDE_URL = REPO_URL + "/blob/main/docs/KULLANIM-KILAVUZU.md"

TAB_SPECS = [
    ("target", "Genis Tarama", tabs.build_target_tab),
    ("usernames", "Kullanici Adi", tabs.build_username_tab),
    ("email", "E-posta", tabs.build_email_tab),
    ("phone", "Telefon", tabs.build_phone_tab),
    ("domain", "Alan Adi", tabs.build_domain_tab),
    ("ip", "IP Adresi", tabs.build_ip_tab),
    ("mailtrace", "E-posta Baslik Izi", tabs.build_mailtrace_tab),
    ("search", "Web Aramasi", tabs.build_search_tab),
    ("media", "Gorsel / Dosya", tabs.build_media_tab),
    ("report", "Vaka / Rapor", tabs.build_report_tab),
    ("settings", "Ayarlar", tabs.build_settings_tab),
]

SCAN_MODULES = [
    ("target", "Genis Tarama"),
    ("usernames", "Kullanici Adi"),
    ("email", "E-posta"),
    ("phone", "Telefon"),
    ("domain", "Alan Adi"),
    ("ip", "IP Adresi"),
    ("mailtrace", "E-posta Baslik Izi"),
    ("search", "Web Aramasi"),
    ("media", "Gorsel / Dosya"),
]

PASSIVE_TABS = ("report", "settings")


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
        self.case_id: Optional[int] = None
        self.panels: Dict[str, object] = {}
        self.tab_order: List[str] = []
        self._busy = False
        self.log_lines: List[str] = []
        self.theme_var = tk.StringVar(value=self.settings.get("theme", "dark"))
        self.filter_var = tk.StringVar()
        self._fullscreen = False

        root.title("{} v{}".format(APP_NAME, __version__))
        root.geometry("1360x860")
        root.minsize(1020, 660)
        root.configure(bg=COLORS["bg"])
        apply_theme(root, self.theme_var.get())

        self._build()
        self.bind_shortcuts()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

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
        ):
            ttk.Button(report.options, text=label, command=command).pack(side="left", padx=(0, 8))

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
        return Http(
            timeout=int(self.settings.get("timeout", 15) or 15),
            proxy=(self.settings.get("proxy") or "").strip() or None,
            workers=int(self.settings.get("workers", 12) or 12),
            user_agent=(self.settings.get("user_agent") or "").strip() or None,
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
                result = self.dispatch(panel)
            except Exception as exc:
                result = Result(module=panel.module, target=target_value)
                result.error(str(exc))
                result.finish()
            self.root.after(0, lambda: self.finish_tool(panel, result))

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
            collected = []
            for target in targets:
                try:
                    result = self.scan_module(module, target)
                except Exception as exc:
                    result = Result(module=module, target=target)
                    result.error(str(exc))
                    result.finish()
                collected.append(result)
                done["count"] += 1
                self.root.after(0, lambda d=done["count"]: self.status_var.set(
                    "Toplu tarama: {}/{} tamamlandi".format(d, total)))
            self.root.after(0, lambda: self.finish_batch(collected))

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

    def on_close(self) -> None:
        self.save_settings_file()
        self.root.destroy()


def launch() -> None:
    root = tk.Tk()
    App(root)
    root.mainloop()
