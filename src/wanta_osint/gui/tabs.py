"""Tanimlanan arayuz sekmeleri."""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import ttk
from typing import Callable, Dict, List, Optional

from .widgets import COLORS, DetailView, ResultTree, ask_open_file, labeled_entry


class ToolPanel(ttk.Frame):
    """Ortak arac paneli: form, secenekler, sonuc tablosu ve detay paneli."""

    def __init__(self, master, module: str, subtitle: str = ""):
        super().__init__(master)
        self.module = module
        self.vars: Dict[str, object] = {}
        self.subtitle = subtitle

        header = ttk.Frame(self)
        header.pack(fill="x", padx=14, pady=(12, 4))
        ttk.Label(header, text=subtitle, style="Sub.TLabel").pack(anchor="w")

        self.form = ttk.Frame(self)
        self.form.pack(fill="x", padx=14, pady=4)
        self.form.columnconfigure(1, weight=1)

        self.options = ttk.Frame(self)
        self.options.pack(fill="x", padx=14, pady=(0, 6))

        self.actions = ttk.Frame(self.form)
        self.actions.grid(row=0, column=0, columnspan=2, sticky="e", pady=(6, 0))
        self.button = ttk.Button(self.actions, text="Tara", style="Accent.TButton", width=14)
        self.button.pack(anchor="e")

        body = ttk.Frame(self)
        body.pack(fill="both", expand=True, padx=14, pady=6)
        body.rowconfigure(0, weight=3)
        body.columnconfigure(0, weight=1)
        self.tree = ResultTree(body, on_open=self._open_detail)
        self.tree.grid(row=0, column=0, sticky="nsew")
        self.detail = DetailView(body, height=8)
        self.detail.grid(row=1, column=0, sticky="nsew")

    # -- form yardimcilari ------------------------------------------------
    def add_entry(self, key: str, label: str, default: str = "", width: int = 38) -> tk.StringVar:
        frame, var = labeled_entry(self.form, label, default, width)
        frame.grid(row=self.form.grid_size()[1], column=0, columnspan=2, sticky="ew", pady=3)
        self.vars[key] = var
        return var

    def add_check(self, key: str, label: str, default: bool = True) -> tk.BooleanVar:
        var = tk.BooleanVar(value=default)
        ttk.Checkbutton(self.options, text=label, variable=var).pack(side="left", padx=(0, 14))
        self.vars[key] = var
        return var

    def add_radio(self, key: str, label: str, value: str, group: tk.StringVar) -> None:
        ttk.Radiobutton(self.options, text=label, value=value, variable=group).pack(side="left", padx=(0, 14))

    def add_file(self, key: str, label: str, filetypes=None) -> tk.StringVar:
        var = tk.StringVar(value="")
        frame = ttk.Frame(self.form)
        frame.grid(row=self.form.grid_size()[1], column=0, columnspan=2, sticky="ew", pady=3)
        frame.columnconfigure(1, weight=1)
        ttk.Label(frame, text=label, width=18, anchor="w").grid(row=0, column=0, sticky="w", padx=(0, 8))
        ttk.Entry(frame, textvariable=var, state="readonly").grid(row=0, column=1, sticky="ew")
        ttk.Button(frame, text="Sec...", width=8,
                   command=lambda: ask_open_file(self, var, filetypes)).grid(row=0, column=2, padx=(8, 0))
        self.vars[key] = var
        return var

    # -- sonuc ------------------------------------------------------------
    def _open_detail(self, row: dict) -> None:
        lines = [
            "Baslik: {}".format(row.get("title", "")),
            "Deger : {}".format(row.get("value", "")),
            "Onem  : {} | Guven: {}".format(row.get("severity", ""), row.get("confidence", "")),
            "Kaynak: {}".format(row.get("url", "")),
            "",
            row.get("detail", "") or "(detay yok)",
        ]
        extra = row.get("extra")
        if extra:
            import json

            try:
                lines.append("")
                lines.append(json.dumps(extra, ensure_ascii=False, indent=2, default=str)[:4000])
            except Exception:
                pass
        self.detail.show("\n".join(lines))

    def fill(self, rows: List[dict]) -> None:
        self.tree.set_rows(rows)
        self.detail.clear()


def build_username_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "usernames", "Kullanici adini 60+ platformda es zamanli olarak ara")
    panel.add_entry("target", "Kullanici adi:", "@ornekkullanici")
    panel.add_check("dev", "Yazilim / Kod", True)
    panel.add_check("social", "Sosyal Medya", True)
    panel.add_check("media", "Medya / Muzik", True)
    panel.add_check("games", "Oyun", True)
    panel.add_check("creative", "Tasarim", True)
    panel.add_check("identity", "Kimlik / Spor", True)
    return panel


def build_email_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "email", "E-posta adresi uzerinden DNS, Gravatar, SPF/DMARC ve sizinti kesfi")
    panel.add_entry("target", "E-posta adresi:", "ornek@example.com")
    return panel


def build_domain_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "domain", "Alan adi: WHOIS, DNS, TLS, parmak izi, subdomain, acik portlar")
    panel.add_entry("target", "Alan adi:", "example.com")
    panel.add_check("deep", "Derin tarama (subdomain + yonetim yollari)", True)
    panel.add_check("ports", "Port taramasi", True)
    return panel


def build_ip_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "ip", "IP adresi: konum, ISP/ASN, reverse DNS, proxy tespiti")
    panel.add_entry("target", "IP adresi:", "8.8.8.8")
    panel.add_check("ports", "Port taramasi", False)
    return panel


def build_phone_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "phone", "Telefon numarasi: bicim, ulke kodu, operator ve kesif sorgulari")
    panel.add_entry("target", "Telefon numarasi:", "+905321234567")
    panel.add_entry("name", "Ad (varsa):", "")
    return panel


def build_media_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "media", "Gorsel / medya: EXIF, GPS, konum cozumleme, karmalar")
    panel.add_file("target", "Gorsel / PDF:", [("Gorseller", "*.jpg *.jpeg *.png *.gif *.tif *.tiff *.webp *.bmp"),
                                              ("PDF", "*.pdf"), ("Tum dosyalar", "*.*")])
    panel.add_check("reverse", "Ters gorsel arama baglantilari", True)
    return panel


def build_files_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "files", "Dosya karmalari ve VirusTotal / abuse.ch sorgulari")
    panel.add_file("target", "Dosya:", [("Tum dosyalar", "*.*")])
    return panel


def build_dorks_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "dorks", "Secegin alan adi icin hazir arama motoru sorgulari uret")
    panel.add_entry("target", "Hedef:", "example.com")
    panel.add_check("google", "Google", True)
    panel.add_check("bing", "Bing", True)
    panel.add_check("ddg", "DuckDuckGo", True)
    return panel


def build_search_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "search", "DuckDuckGo, Bing ve Google News ile acik kaynak arama")
    panel.add_entry("target", "Arama sorgusu:", '"example"')
    panel.add_check("ddg", "DuckDuckGo", True)
    panel.add_check("bing", "Bing", True)
    panel.add_check("news", "Google News", True)
    return panel


def build_archive_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "archive", "Wayback Machine arsivi: gecmis sayfalar ve kategoriler")
    panel.add_entry("target", "Alan adi:", "example.com")
    return panel


def build_github_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "github", "GitHub profili, depolar, gizli dosyalar ve e-posta arama")
    panel.add_entry("target", "Hedef:", "torvalds")
    mode = tk.StringVar(value="profile")
    panel.vars["mode"] = mode
    panel.add_radio("mode_r", "Profil", "profile", mode)
    panel.add_radio("mode_e", "E-posta arama", "email", mode)
    panel.add_radio("mode_s", "Depo arama", "search", mode)
    panel.add_entry("token", "API token (bos = otomatik):", "")
    return panel


def build_leaks_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "leaks", "Paste siteleri, veri sayaclari ve parola sizinti kontrolu")
    panel.add_entry("target", "E-posta / kullanici adi:", "ornek@example.com")
    panel.add_entry("password", "Parola (opsiyonel):", "")
    return panel


def build_settings_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "settings", "Ag ayarlari ve istege bagli API anahtarlari")
    panel.add_entry("proxy", "Proxy:", app.settings.get("proxy", ""))
    panel.add_entry("timeout", "Zaman asimi (sn):", str(app.settings.get("timeout", 15)))
    panel.add_entry("workers", "Es zamanli is parçacigi:", str(app.settings.get("workers", 12)))
    panel.add_entry("user_agent", "User-Agent:", app.settings.get("user_agent", ""))
    panel.add_entry("virustotal", "VirusTotal API anahtari:", app.settings.get("virustotal", ""))
    panel.add_entry("abuseipdb", "AbuseIPDB API anahtari:", app.settings.get("abuseipdb", ""))
    panel.button.configure(text="Ayarlari Kaydet", command=lambda: app.save_settings(panel))
    return panel


def build_report_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "report", "Vaka yonetimi: sonuclari kaydet ve HTML / CSV / Markdown rapor uret")
    panel.add_entry("case_name", "Vaka adi:", "Yeni vaka")
    panel.add_entry("output", "Rapor klasoru:", app.settings.get("output_dir", ""))
    panel.button.configure(text="Raporu Uret", command=lambda: app.export_report("html"))
    return panel
