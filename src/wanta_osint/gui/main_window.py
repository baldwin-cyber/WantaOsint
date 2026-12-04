"""Ana pencere: menu cubugu, kenar cubugu, arac cubugu ve tarama kontrolcusu."""

from __future__ import annotations

import json
import os
import threading
import tkinter as tk
import webbrowser
from tkinter import ttk
from typing import Dict, List, Optional
from urllib.parse import quote

from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.report import build_csv, build_html, build_markdown
from ..core.store import Store
from ..core.utils import app_data_dir, now_iso, stamp
from ..version import APP_NAME, APP_SLUG, __version__
from . import menu as menu_module
from . import tabs
from .sidebar import Sidebar
from .widgets import COLORS, apply_theme, ask_save_file, error, info, warn

REPO_URL = "https://github.com/baldwin-cyber/WantaOsint"
GUIDE_URL = REPO_URL + "/blob/main/docs/KULLANIM-KILAVUZU.md"

TAB_SPECS = [
    ("usernames", "Kullanici Adi", tabs.build_username_tab),
    ("email", "E-posta", tabs.build_email_tab),
    ("domain", "Alan Adi", tabs.build_domain_tab),
    ("ip", "IP Adresi", tabs.build_ip_tab),
    ("phone", "Telefon", tabs.build_phone_tab),
    ("media", "Gorsel / Medya", tabs.build_media_tab),
    ("files", "Dosya / Hash", tabs.build_files_tab),
    ("dorks", "Dork Uretici", tabs.build_dorks_tab),
    ("search", "Arama", tabs.build_search_tab),
    ("archive", "Web Arsivi", tabs.build_archive_tab),
    ("github", "GitHub", tabs.build_github_tab),
    ("leaks", "Sizinti", tabs.build_leaks_tab),
    ("report", "Vaka / Rapor", tabs.build_report_tab),
    ("settings", "Ayarlar", tabs.build_settings_tab),
]

SCAN_MODULES = [
    ("usernames", "Kullanici Adi"),
    ("email", "E-posta"),
    ("domain", "Alan Adi"),
    ("ip", "IP Adresi"),
    ("phone", "Telefon"),
    ("media", "Gorsel / Medya"),
    ("files", "Dosya / Hash"),
    ("dorks", "Dork Uretici"),
    ("search", "Arama"),
    ("archive", "Web Arsivi"),
    ("github", "GitHub"),
    ("leaks", "Sizinti"),
]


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
        "recent": [],
        "sidebar": True,
        "tabstrip": True,
        "detail": True,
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
        self.quick_var = tk.StringVar()
        self.filter_var = tk.StringVar()
        self.recent_menu: Optional[tk.Menu] = None
        self._fullscreen = False

        root.title("{} v{}".format(APP_NAME, __version__))
        root.geometry("1420x880")
        root.minsize(1080, 700)
        root.configure(bg=COLORS["bg"])
        apply_theme(root, self.theme_var.get())
        self._tab_layout = ttk.Style(root).layout("TNotebook.Tab")

        self._build()
        self.bind_shortcuts()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    # ------------------------------------------------------------------
    # arayuz kurulumu
    # ------------------------------------------------------------------
    def _build(self) -> None:
        menu_module.build_menubar(self)
        menu_module.build_toolbar(self)

        body = ttk.Frame(self.root)
        body.pack(fill="both", expand=True)

        self.sidebar = Sidebar(body, self)
        self.sidebar.pack(side="left", fill="y")
        if not self.settings.get("sidebar", True):
            self.sidebar.pack_forget()

        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True)
        self._body = body
        self._right = right
        self._build_status(right)

        self.notebook = ttk.Notebook(right)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=(8, 0))
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        for key, label, builder in TAB_SPECS:
            panel = builder(self.notebook, self)
            self.notebook.add(panel, text="  {}  ".format(label))
            self.panels[key] = panel
            self.tab_order.append(key)

        for key, panel in self.panels.items():
            if key in ("settings", "report"):
                continue
            panel.button.configure(command=lambda p=panel: self.run_tool(p))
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

        if not self.settings.get("tabstrip", True):
            self.toggle_tabstrip()
        if not self.settings.get("detail", True):
            self.toggle_detail()
        self._rebuild_recent_menu()
        self.sidebar.set_active(self.tab_order[0])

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
        index = self.tab_order.index(key)
        self.notebook.select(index)
        self.sidebar.set_active(key)
        self.status_var.set("Sekme: {}".format(key))

    def focus_tool(self, key: str) -> None:
        self.show_tab(key)
        panel = self.panels.get(key)
        if not panel:
            return
        target = panel.vars.get("target")
        value = self.quick_var.get().strip()
        if target is not None and hasattr(target, "set") and value:
            target.set(value)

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

    def toggle_tabstrip(self) -> None:
        style = ttk.Style(self.root)
        if style.layout("TNotebook.Tab"):
            style.layout("TNotebook.Tab", [])
            self.settings["tabstrip"] = False
        else:
            style.layout("TNotebook.Tab", self._tab_layout)
            self.settings["tabstrip"] = True

    def toggle_detail(self) -> None:
        for panel in self.panels.values():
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
            panel.tree.apply_palette()
            panel.detail.apply_palette()
        self.sidebar.apply_palette()
        self.sidebar.set_active(self.active_key() or "")
        self.root.config(menu="")
        menu_module.build_menubar(self)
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
            ("<Control-comma>", lambda _e: self.show_tab("settings")),
            ("<Control-b>", self.toggle_sidebar),
            ("<Control-t>", self.toggle_tabstrip),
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

    def open_repo(self) -> None:
        webbrowser.open(REPO_URL)

    def open_guide(self) -> None:
        local = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))))), "docs", "KULLANIM-KILAVUZU.md")
        if os.path.isfile(local):
            self.open_path(os.path.dirname(local))
        else:
            webbrowser.open(GUIDE_URL)

    def show_version(self) -> None:
        info(self.root,
             "{} v{}\n\nPython {}\nTkinter {}\nModul sayisi: {}\nSekme sayisi: {}\n\n{}".format(
                 APP_NAME, __version__, __import__("sys").version.split()[0],
                 tk.TkVersion, len(SCAN_MODULES), len(self.panels), REPO_URL),
             "Surum Bilgisi")

    def show_about(self) -> None:
        info(self.root,
             "Wanta OSINT\n\n"
             "Tamamen ucretsiz ve acik kaynakli istihbarat toplama araci.\n"
             "Tum veriler yalnizca herkese acik kaynaklardan toplanir.\n\n"
             "Yasal kullanim ve yasal amac sorumlulugu kullaniciya aittir.\n\n"
             "MIT Lisansi | {}".format(__version__, REPO_URL),
             "Hakkinda")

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
    def focus_filter(self) -> None:
        entry = getattr(self, "filter_entry", None)
        if entry is not None:
            entry.focus_set()
            entry.selection_range(0, "end")

    def clear_filter(self) -> None:
        self.filter_var.set("")
        self.apply_filter()

    def apply_filter(self) -> None:
        key = self.active_key()
        if not key:
            return
        panel = self.panels.get(key)
        if panel is None:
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
        key = self.active_key()
        panel = self.panels.get(key) if key else None
        if panel is None:
            return
        lines = [self.row_to_text(row) for row in panel.tree._all_rows]
        if not lines:
            self.notify("Kopyalanacak bulgu yok.")
            return
        self.copy_to_clipboard("\n\n".join(lines))

    def copy_selected(self) -> None:
        key = self.active_key()
        panel = self.panels.get(key) if key else None
        if panel is None:
            return
        row = panel.tree.selected_row()
        if not row:
            self.notify("Once bir satir secin.")
            return
        self.copy_to_clipboard(self.row_to_text(row))

    def copy_selected_json(self) -> None:
        key = self.active_key()
        panel = self.panels.get(key) if key else None
        if panel is None:
            return
        row = panel.tree.selected_row()
        if not row:
            self.notify("Once bir satir secin.")
            return
        self.copy_to_clipboard(json.dumps(row, ensure_ascii=False, indent=2, default=str))

    def dork_for_selection(self) -> None:
        key = self.active_key()
        panel = self.panels.get(key) if key else None
        row = panel.tree.selected_row() if panel else None
        value = (row.get("value") if row else "") or (row.get("title") if row else "")
        if not value:
            self.notify("Once bir satir secin.")
            return
        self.open_url(self.google_dork_url(value))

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
        from ..modules import archive, dorks, domain, email, files, github, ip, leaks
        from ..modules import media, phone, search, usernames

        options = options or {}
        http = self.make_http()
        target = (target or "").strip()

        if module == "usernames":
            return usernames.run(http, target, tags=options.get("tags") or [
                "dev", "social", "media", "games", "creative", "identity"])
        if module == "email":
            return email.run(http, target)
        if module == "domain":
            return domain.run(http, target, deep=options.get("deep", True),
                              scan_ports=options.get("ports", False))
        if module == "ip":
            return ip.run(http, target, scan_ports=options.get("ports", False),
                          abuseipdb_key=self.settings.get("abuseipdb") or None)
        if module == "phone":
            return phone.run(http, target, options.get("name", ""))
        if module == "media":
            return media.run(http, target, reverse_image=options.get("reverse", True))
        if module == "files":
            return files.run(http, target, virustotal_key=self.settings.get("virustotal") or None)
        if module == "dorks":
            return dorks.run(http, target, engines=options.get("engines") or ["Google"])
        if module == "search":
            return search.run(http, target, engines=options.get("engines") or ["Google News"])
        if module == "archive":
            return archive.run(http, target)
        if module == "github":
            return github.run(http, target, token=options.get("token") or None,
                              mode=options.get("mode", "profile"))
        if module == "leaks":
            return leaks.run(http, target, options.get("password", ""))
        return Result(module=module, target=target)

    def dispatch(self, panel) -> Result:
        vars_ = panel.vars
        target = vars_["target"].get().strip()
        options = {}
        if panel.module == "usernames":
            options["tags"] = [key for key in ("dev", "social", "media", "games", "creative", "identity")
                               if vars_.get(key) and vars_[key].get()]
        elif panel.module == "domain":
            options["deep"] = bool(vars_["deep"].get()) if vars_.get("deep") else True
            options["ports"] = bool(vars_["ports"].get()) if vars_.get("ports") else False
        elif panel.module == "ip":
            options["ports"] = bool(vars_["ports"].get()) if vars_.get("ports") else False
        elif panel.module == "media":
            options["reverse"] = bool(vars_["reverse"].get()) if vars_.get("reverse") else False
        elif panel.module == "phone":
            options["name"] = vars_.get("name").get() if vars_.get("name") else ""
        elif panel.module == "dorks":
            options["engines"] = [name for key, name in (("google", "Google"), ("bing", "Bing"),
                                                         ("ddg", "DuckDuckGo"))
                                  if vars_.get(key) and vars_[key].get()]
        elif panel.module == "search":
            options["engines"] = [name for key, name in (("ddg", "DuckDuckGo"), ("bing", "Bing"),
                                                         ("news", "Google News"))
                                  if vars_.get(key) and vars_[key].get()]
        elif panel.module == "github":
            options["mode"] = vars_["mode"].get() if vars_.get("mode") else "profile"
            options["token"] = vars_["token"].get().strip() if vars_.get("token") else ""
        elif panel.module == "leaks":
            options["password"] = vars_["password"].get() if vars_.get("password") else ""
        return self.scan_module(panel.module, target, options)

    def run_tool(self, panel) -> None:
        if self._busy:
            warn(self.root, "Baska bir tarama devam ediyor.")
            return
        target = panel.vars.get("target")
        target_value = target.get().strip() if hasattr(target, "get") else ""
        if panel.module not in ("report", "settings") and not target_value:
            warn(self.root, "Hedef bos. Once bir deger girin.")
            return

        self._busy = True
        panel.button.configure(state="disabled")
        self.progress.start(12)
        self.status_var.set("{} taraniyor: {}".format(panel.module, target_value or "-"))
        self.log("Tarama basladi: {} / {}".format(panel.module, target_value))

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
        rows = [item.to_dict() for item in result.findings]
        panel.fill(rows)
        self.apply_filter()
        self.results.append(result)
        if self.case_id:
            try:
                self.store.save_result(self.case_id, result)
            except Exception as exc:
                self.log("Vaka kaydi hatasi: {}".format(exc))
        self.counter_var.set("{} tarama / {} bulgu".format(
            len(self.results), sum(len(item.findings) for item in self.results)))
        summary = "{} | {} bulgu | {:.1f} sn".format(result.module, len(result.findings), result.duration)
        if result.errors:
            summary += " | {} hata".format(len(result.errors))
        self.status_var.set(summary)
        self.log(summary)
        for message in result.errors[:5]:
            self.log("  hata: {}".format(message))
        if result.target:
            self.remember_target(result.module, result.target)

    def scan_active(self) -> None:
        key = self.active_key()
        if key in ("report", "settings"):
            self.notify("Bu sekme taranabilir degil.")
            return
        panel = self.panels.get(key)
        if panel:
            self.run_tool(panel)

    def quick_scan(self) -> None:
        value = self.quick_var.get().strip()
        if not value:
            self.notify("Once hizli hedef kutusuna bir deger girin.")
            return
        key = self.active_key()
        if key in ("report", "settings"):
            key = "usernames"
        panel = self.panels.get(key)
        if panel is None:
            return
        target = panel.vars.get("target")
        if target is not None and hasattr(target, "set"):
            target.set(value)
        self.run_tool(panel)

    # ------------------------------------------------------------------
    # kapsamli ve toplu tarama
    # ------------------------------------------------------------------
    @staticmethod
    def _looks_like_ip(value: str) -> bool:
        parts = value.split(".")
        return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)

    @staticmethod
    def _looks_like_domain(value: str) -> bool:
        if "@" in value or " " in value:
            return False
        if "." not in value:
            return False
        tail = value.rsplit(".", 1)[-1].lower()
        return len(tail) >= 2 and tail.isalpha()

    def comprehensive_modules(self, target: str) -> List[str]:
        if "@" in target:
            return ["email", "leaks", "search"]
        if self._looks_like_ip(target):
            return ["ip", "search"]
        if self._looks_like_domain(target):
            return ["domain", "dorks", "archive", "search"]
        return ["usernames", "github", "dorks", "search"]

    def comprehensive_scan(self) -> None:
        target = self.quick_var.get().strip()
        if not target:
            key = self.active_key()
            panel = self.panels.get(key) if key else None
            if panel is not None:
                var = panel.vars.get("target")
                if var is not None and hasattr(var, "get"):
                    target = var.get().strip()
        if not target:
            warn(self.root, "Once bir hedef girin (hizli hedef kutusu veya aktif sekme).")
            return
        modules = self.comprehensive_modules(target)
        self.notify("Kapsamli tarama: {}".format(", ".join(modules)))
        self._run_batch(modules, [target], title="Kapsamli tarama")

    def batch_scan_dialog(self) -> None:
        window = tk.Toplevel(self.root)
        window.title("Toplu Tarama")
        window.geometry("620x520")
        window.configure(bg=COLORS["bg"])
        window.transient(self.root)

        head = ttk.Frame(window)
        head.pack(fill="x", padx=14, pady=(12, 6))
        ttk.Label(head, text="Modul:", style="Muted.TLabel").pack(side="left")
        module_var = tk.StringVar(value="usernames")
        combo = ttk.Combobox(head, textvariable=module_var, state="readonly", width=22)
        combo.pack(side="left", padx=6)
        combo["values"] = [key for key, _label in SCAN_MODULES]
        ttk.Label(head, text="Her satira bir hedef yazin:", style="Muted.TLabel").pack(side="left", padx=(14, 0))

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
                   command=lambda: self._start_batch(window, module_var.get(), targets, status)).pack(side="right")

    def _start_batch(self, window, module: str, targets_widget, status_label) -> None:
        raw = targets_widget.get("1.0", "end").strip()
        items = [line.strip() for line in raw.splitlines() if line.strip()]
        if not items:
            warn(self.root, "En az bir hedef girin.")
            return
        window.destroy()
        self._run_batch([module], items, title="Toplu tarama")

    def _run_batch(self, modules: List[str], targets: List[str], title: str = "Toplu tarama") -> None:
        if self._busy:
            warn(self.root, "Baska bir tarama devam ediyor.")
            return
        self._busy = True
        self.progress.start(12)
        total = len(modules) * len(targets)
        done = {"count": 0}

        def worker():
            collected = []
            for module in modules:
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
                        "{}: {}/{} tarama tamamlandi".format(title, d, total)))
            self.root.after(0, lambda: self.finish_batch(collected, title))

        threading.Thread(target=worker, daemon=True).start()

    def finish_batch(self, results: List[Result], title: str) -> None:
        self._busy = False
        self.progress.stop()
        for result in results:
            self.results.append(result)
            if self.case_id:
                try:
                    self.store.save_result(self.case_id, result)
                except Exception as exc:
                    self.log("Vaka kaydi hatasi: {}".format(exc))
        findings = sum(len(item.findings) for item in results)
        self.counter_var.set("{} tarama / {} bulgu".format(len(self.results), findings))
        self.status_var.set("{} tamamlandi: {} tarama, {} bulgu".format(title, len(results), findings))
        self.log("{} tamamlandi: {} tarama, {} bulgu".format(title, len(results), findings))
        lines = ["{} - {} bulgu".format(item.module, len(item.findings)) for item in results]
        info(self.root, "{} tamamlandi\n\n{}\n\nRapor olusturmak icin Dosya > Rapor Olustur".format(
            title, "\n".join(lines)), "Wanta OSINT")

    # ------------------------------------------------------------------
    # son islemler
    # ------------------------------------------------------------------
    def remember_target(self, module: str, target: str) -> None:
        recent = self.settings.get("recent") or []
        recent = [item for item in recent
                  if not (item.get("module") == module and item.get("target") == target)]
        recent.insert(0, {"module": module, "target": target, "time": now_iso()})
        self.settings["recent"] = recent[:12]
        self.save_settings_file()
        self._rebuild_recent_menu()

    def _rebuild_recent_menu(self) -> None:
        if self.recent_menu is None:
            return
        self.recent_menu.delete(0, "end")
        recent = self.settings.get("recent") or []
        if not recent:
            self.recent_menu.add_command(label="(bos)", state="disabled")
            return
        labels = {key: label for key, label in SCAN_MODULES}
        for item in recent:
            label = "{}  -  {}".format(labels.get(item.get("module"), item.get("module")),
                                       item.get("target", ""))
            self.recent_menu.add_command(
                label=label[:60],
                command=lambda m=item.get("module"), t=item.get("target"): self.replay(m, t),
            )
        self.recent_menu.add_separator()
        self.recent_menu.add_command(label="Temizle", command=self.clear_recent)

    def replay(self, module: str, target: str) -> None:
        if module not in self.panels:
            return
        panel = self.panels[module]
        var = panel.vars.get("target")
        if var is not None and hasattr(var, "set"):
            var.set(target)
        self.show_tab(module)
        self.run_tool(panel)

    def clear_recent(self) -> None:
        self.settings["recent"] = []
        self.save_settings_file()
        self._rebuild_recent_menu()
        self.notify("Son islemler temizlendi.")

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
        try:
            os.makedirs(self.settings.get("output_dir", ""), exist_ok=True)
        except Exception:
            pass
        self.save_settings_file()
        info(self.root, "Ayarlar kaydedildi.")
        self.log("Ayarlar kaydedildi")

    def test_api_keys(self) -> None:
        keys = []
        if self.settings.get("virustotal"):
            keys.append("VirusTotal")
        if self.settings.get("abuseipdb"):
            keys.append("AbuseIPDB")
        if not keys:
            info(self.root, "Ayarlarda API anahtari yok. Kontrol edilecek anahtar bulunamadi.",
                 "API Anahtarlari")
            return
        self.notify("API anahtarlari test ediliyor...")

        def worker():
            results = []
            http = self.make_http()
            if self.settings.get("virustotal"):
                response = http.get("https://www.virustotal.com/api/v3/users",
                                    headers={"x-apikey": self.settings["virustotal"]})
                results.append("VirusTotal: HTTP {}".format(response.status))
            if self.settings.get("abuseipdb"):
                response = http.get("https://api.abuseipdb.com/api/v2/check",
                                    params={"ipAddress": "8.8.8.8", "maxAgeInDays": 30},
                                    headers={"Key": self.settings["abuseipdb"],
                                             "Accept": "application/json"})
                results.append("AbuseIPDB: HTTP {}".format(response.status))
            self.root.after(0, lambda: info(self.root, "\n".join(results), "API Anahtarlari"))

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------
    # vaka ve rapor
    # ------------------------------------------------------------------
    def create_case(self) -> None:
        panel = self.panels["report"]
        name = panel.vars["case_name"].get().strip() or "Vaka {}".format(stamp())
        self.case_id = self.store.create_case(name)
        self.sidebar.set_case("Vaka #{} {}".format(self.case_id, name))
        self.toolbar_case.configure(text="Vaka #{}".format(self.case_id))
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
        self.log("{} tarama vaka #{} icine kaydedildi".format(count, self.case_id))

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

        cases = self.store.list_cases()
        for case in cases:
            tree.insert("", "end", values=(case["id"], case["name"], case["created"], case["finding_count"]))

        def on_double(_event=None):
            selection = tree.selection()
            if not selection:
                return
            case_id = int(tree.item(selection[0], "values")[0])
            self.case_id = case_id
            case = self.store.load_case(case_id)
            self.sidebar.set_case("Vaka #{} {}".format(case_id, case.get("name", "")))
            self.toolbar_case.configure(text="Vaka #{}".format(case_id))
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
        name = "wanta-osint-{}-{}.{}".format(stamp(), fmt, "html" if fmt == "html" else fmt)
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

    # ------------------------------------------------------------------
    def on_close(self) -> None:
        self.save_settings_file()
        self.root.destroy()


def launch() -> None:
    root = tk.Tk()
    App(root)
    root.mainloop()
