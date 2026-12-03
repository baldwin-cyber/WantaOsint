"""Ana pencere ve uygulama kontrolcusu."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import tkinter as tk
import webbrowser
from tkinter import ttk
from typing import List, Optional

from ..core.findings import Result
from ..core.net import Http
from ..core.report import build_csv, build_html, build_markdown
from ..core.store import Store
from ..core.utils import app_data_dir, now_iso, stamp
from ..version import APP_NAME, APP_SLUG, __version__
from . import tabs
from .widgets import COLORS, apply_theme, ask_save_file, error, info, warn

REPO_URL = "https://github.com/baldwin-cyber/WantaOsint"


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
        self.panels = {}
        self._http: Optional[Http] = None
        self._busy = False
        self.log_lines: List[str] = []

        root.title("{} v{}".format(APP_NAME, __version__))
        root.geometry("1360x860")
        root.minsize(1040, 680)
        root.configure(bg=COLORS["bg"])
        apply_theme(root)

        self._build_header()
        self._build_notebook()
        self._build_status()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    # ------------------------------------------------------------------
    # arayuz kurulumu
    # ------------------------------------------------------------------
    def _build_header(self) -> None:
        header = ttk.Frame(self.root)
        header.pack(fill="x", padx=16, pady=(14, 8))
        header.columnconfigure(1, weight=1)
        title = ttk.Frame(header)
        title.grid(row=0, column=0, sticky="w")
        ttk.Label(title, text=APP_NAME, style="Title.TLabel").pack(anchor="w")
        ttk.Label(title, text="Acik kaynakli istihbarat toplama araci  -  v{}".format(__version__),
                  style="Sub.TLabel").pack(anchor="w")
        actions = ttk.Frame(header)
        actions.grid(row=0, column=1, sticky="e")
        ttk.Button(actions, text="Gunluk", width=10, command=self.show_log).pack(side="left", padx=4)
        ttk.Button(actions, text="Rapor klasoru", width=14,
                   command=lambda: self.open_path(self.settings.get("output_dir", ""))).pack(side="left", padx=4)
        ttk.Button(actions, text="Depo", width=10,
                   command=lambda: webbrowser.open(REPO_URL)).pack(side="left", padx=4)

    def _build_notebook(self) -> None:
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=12, pady=(0, 6))

        builders = [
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
        for key, label, builder in builders:
            panel = builder(notebook, self)
            notebook.add(panel, text="  {}  ".format(label))
            self.panels[key] = panel

        for key, panel in self.panels.items():
            if key in ("settings", "report"):
                continue
            panel.button.configure(command=lambda p=panel: self.run_tool(p))

        report = self.panels["report"]
        for label, command in (
            ("Vaka olustur", self.create_case),
            ("Sonuclari kaydet", self.save_to_case),
            ("HTML", lambda: self.export_report("html")),
            ("CSV", lambda: self.export_report("csv")),
            ("Markdown", lambda: self.export_report("md")),
        ):
            ttk.Button(report.options, text=label, command=command).pack(side="left", padx=(0, 8))

    def _build_status(self) -> None:
        bar = ttk.Frame(self.root)
        bar.pack(fill="x", padx=16, pady=(0, 10))
        bar.columnconfigure(1, weight=1)
        self.status_var = tk.StringVar(value="Hazir")
        ttk.Label(bar, textvariable=self.status_var, style="Sub.TLabel").grid(row=0, column=0, sticky="w")
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=180)
        self.progress.grid(row=0, column=1, sticky="e", padx=12)
        self.counter_var = tk.StringVar(value="0 sonuc")
        ttk.Label(bar, textvariable=self.counter_var, style="Sub.TLabel").grid(row=0, column=2, sticky="e")

    # ------------------------------------------------------------------
    # yardimcilar
    # ------------------------------------------------------------------
    def log(self, message: str) -> None:
        self.log_lines.append("[{}] {}".format(now_iso(), message))
        if len(self.log_lines) > 800:
            self.log_lines = self.log_lines[-800:]

    def show_log(self) -> None:
        window = tk.Toplevel(self.root)
        window.title("Gunluk")
        window.geometry("820x520")
        window.configure(bg=COLORS["bg"])
        text = tk.Text(window, wrap="word", bg=COLORS["panel2"], fg=COLORS["fg"], relief="flat", borderwidth=0)
        scroll = ttk.Scrollbar(window, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        text.insert("1.0", "\n".join(self.log_lines) or "Henuz kayit yok.")
        text.configure(state="disabled")

    def open_path(self, path: str) -> None:
        if not path or not os.path.isdir(path):
            error(self.root, "Klasor bulunamadi: {}".format(path))
            return
        try:
            os.startfile(path)  # type: ignore[attr-defined]
        except Exception:
            webbrowser.open("file:///" + path.replace("\\", "/"))

    def make_http(self) -> Http:
        return Http(
            timeout=int(self.settings.get("timeout", 15) or 15),
            proxy=(self.settings.get("proxy") or "").strip() or None,
            workers=int(self.settings.get("workers", 12) or 12),
            user_agent=(self.settings.get("user_agent") or "").strip() or None,
        )

    # ------------------------------------------------------------------
    # tarama calistirma
    # ------------------------------------------------------------------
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
            except Exception as exc:  # pragma: no cover
                result = Result(module=panel.module, target=target_value)
                result.error(str(exc))
                result.finish()
            self.root.after(0, lambda: self.finish_tool(panel, result))

        threading.Thread(target=worker, daemon=True).start()

    def dispatch(self, panel) -> Result:
        from ..modules import archive, dorks, domain, email, files, github, ip, leaks
        from ..modules import media, phone, search, usernames

        module = panel.module
        vars_ = panel.vars
        http = self.make_http()
        target = vars_["target"].get().strip()

        if module == "usernames":
            tags = [key for key in ("dev", "social", "media", "games", "creative", "identity")
                    if vars_.get(key) and vars_[key].get()]
            return usernames.run(http, target, tags=tags)
        if module == "email":
            return email.run(http, target)
        if module == "domain":
            return domain.run(http, target,
                              deep=bool(vars_["deep"].get()) if vars_.get("deep") else True,
                              scan_ports=bool(vars_["ports"].get()) if vars_.get("ports") else False)
        if module == "ip":
            return ip.run(http, target,
                          scan_ports=bool(vars_["ports"].get()) if vars_.get("ports") else False,
                          abuseipdb_key=self.settings.get("abuseipdb") or None)
        if module == "phone":
            return phone.run(http, target, vars_.get("name").get() if vars_.get("name") else "")
        if module == "media":
            return media.run(http, target,
                             reverse_image=bool(vars_["reverse"].get()) if vars_.get("reverse") else False)
        if module == "files":
            return files.run(http, target, virustotal_key=self.settings.get("virustotal") or None)
        if module == "dorks":
            engines = [name for key, name in (("google", "Google"), ("bing", "Bing"), ("ddg", "DuckDuckGo"))
                       if vars_.get(key) and vars_[key].get()]
            return dorks.run(http, target, engines=engines)
        if module == "search":
            engines = [name for key, name in (("ddg", "DuckDuckGo"), ("bing", "Bing"), ("news", "Google News"))
                       if vars_.get(key) and vars_[key].get()]
            return search.run(http, target, engines=engines)
        if module == "archive":
            return archive.run(http, target)
        if module == "github":
            mode = vars_["mode"].get() if vars_.get("mode") else "profile"
            token = vars_["token"].get().strip() if vars_.get("token") else ""
            return github.run(http, target, token=token or None, mode=mode)
        if module == "leaks":
            password = vars_["password"].get() if vars_.get("password") else ""
            return leaks.run(http, target, password)
        return Result(module=module, target=target)

    def finish_tool(self, panel, result: Result) -> None:
        self._busy = False
        panel.button.configure(state="normal")
        self.progress.stop()
        rows = [item.to_dict() for item in result.findings]
        panel.fill(rows)
        self.results.append(result)
        if self.case_id:
            try:
                self.store.save_result(self.case_id, result)
            except Exception as exc:
                self.log("Vaka kaydi hatasi: {}".format(exc))
        self.counter_var.set("{} sonuc".format(len(self.results)))
        summary = "{} | {} bulgu | {:.1f} sn".format(result.module, len(result.findings), result.duration)
        if result.errors:
            summary += " | {} hata".format(len(result.errors))
        self.status_var.set(summary)
        self.log(summary)
        for message in result.errors[:5]:
            self.log("  hata: {}".format(message))

    # ------------------------------------------------------------------
    # ayarlar
    # ------------------------------------------------------------------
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
        try:
            with open(settings_path(), "w", encoding="utf-8") as handle:
                json.dump(self.settings, handle, ensure_ascii=False, indent=2)
            info(self.root, "Ayarlar kaydedildi.")
            self.log("Ayarlar kaydedildi")
        except Exception as exc:
            error(self.root, "Ayarlar kaydedilemedi: {}".format(exc))

    # ------------------------------------------------------------------
    # vaka ve rapor
    # ------------------------------------------------------------------
    def create_case(self) -> None:
        panel = self.panels["report"]
        name = panel.vars["case_name"].get().strip() or "Vaka {}".format(stamp())
        self.case_id = self.store.create_case(name)
        self.status_var.set("Vaka olusturuldu: #{} {}".format(self.case_id, name))
        self.log("Vaka olusturuldu #{} {}".format(self.case_id, name))

    def save_to_case(self) -> None:
        if not self.case_id:
            warn(self.root, "Once bir vaka olusturun.")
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
        try:
            self.store._init_schema()
        except Exception:
            pass
        self.root.destroy()


def launch() -> None:
    root = tk.Tk()
    App(root)
    root.mainloop()
