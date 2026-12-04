"""Tanimlanan arayuz sekmeleri (sade surum)."""

from __future__ import annotations

import json
import tkinter as tk
from tkinter import ttk
from typing import Dict, List, Optional

from .menu import shortcuts_text
from .widgets import COLORS, DetailView, ResultTree, ask_open_file, labeled_entry


class TextVar:
    """tk.Text icin .get() / .set() arayuzu saglar (diger alanlarla ayni kullanilir)."""

    def __init__(self, widget: tk.Text):
        self.widget = widget

    def get(self) -> str:
        try:
            return self.widget.get("1.0", "end").strip()
        except Exception:
            return ""

    def set(self, value: str) -> None:
        try:
            self.widget.configure(state="normal")
            self.widget.delete("1.0", "end")
            self.widget.insert("1.0", value or "")
        except Exception:
            pass


class ToolPanel(ttk.Frame):
    """Ortak arac paneli: form, secenekler, sonuc tablosu ve detay paneli."""

    def __init__(self, master, module: str, subtitle: str = "", results: bool = True):
        super().__init__(master)
        self.module = module
        self.vars: Dict[str, object] = {}
        self.subtitle = subtitle
        self.results_enabled = results

        header = ttk.Frame(self)
        header.pack(fill="x", padx=16, pady=(14, 4))
        ttk.Label(header, text=subtitle, style="Sub.TLabel", wraplength=900,
                  justify="left").pack(anchor="w")

        self.form = ttk.Frame(self)
        self.form.pack(fill="x", padx=16, pady=4)
        self.form.columnconfigure(1, weight=1)

        self.options = ttk.Frame(self)
        self.options.pack(fill="x", padx=16, pady=(0, 6))

        self.actions = ttk.Frame(self.form)
        self.actions.grid(row=0, column=0, columnspan=2, sticky="e", pady=(6, 0))
        self.button = ttk.Button(self.actions, text="Tara", style="Accent.TButton", width=14)
        self.button.pack(anchor="e")

        if results:
            body = ttk.Frame(self)
            body.pack(fill="both", expand=True, padx=16, pady=6)
            body.rowconfigure(0, weight=3)
            body.columnconfigure(0, weight=1)
            self.tree = ResultTree(body, on_open=self._open_detail)
            self.tree.grid(row=0, column=0, sticky="nsew")
            self.detail = DetailView(body, height=8)
            self.detail.grid(row=1, column=0, sticky="nsew")
            self.extra_area = None
        else:
            self.tree = None
            self.detail = None
            self.extra_area = ttk.Frame(self)
            self.extra_area.pack(fill="both", expand=True, padx=16, pady=6)

    # -- form yardimcilari ------------------------------------------------
    def add_entry(self, key: str, label: str, default: str = "", width: int = 44) -> tk.StringVar:
        frame, var = labeled_entry(self.form, label, default, width)
        frame.grid(row=self.form.grid_size()[1], column=0, columnspan=2, sticky="ew", pady=3)
        self.vars[key] = var
        return var

    def add_text(self, key: str, label: str, height: int = 9) -> TextVar:
        frame = ttk.Frame(self.form)
        frame.grid(row=self.form.grid_size()[1], column=0, columnspan=2, sticky="ew", pady=4)
        frame.columnconfigure(0, weight=1)
        ttk.Label(frame, text=label, anchor="w").grid(row=0, column=0, sticky="w", pady=(0, 3))
        widget = tk.Text(frame, height=height, wrap="word", relief="flat", borderwidth=1,
                         bg=COLORS["panel2"], fg=COLORS["fg"], insertbackground=COLORS["fg"],
                         font=("Cascadia Mono", 9))
        scroll = ttk.Scrollbar(frame, orient="vertical", command=widget.yview)
        widget.configure(yscrollcommand=scroll.set)
        widget.grid(row=1, column=0, sticky="ew")
        scroll.grid(row=1, column=1, sticky="ns")
        var = TextVar(widget)
        self.vars[key] = var
        return var

    def add_check(self, key: str, label: str, default: bool = True) -> tk.BooleanVar:
        var = tk.BooleanVar(value=default)
        ttk.Checkbutton(self.options, text=label, variable=var).pack(side="left", padx=(0, 14))
        self.vars[key] = var
        return var

    def add_radio(self, key: str, label: str, value: str, group: tk.StringVar) -> None:
        ttk.Radiobutton(self.options, text=label, value=value, variable=group).pack(side="left", padx=(0, 14))
        self.vars[key] = group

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

    def add_static(self, title: str, body: str, height: int = 12) -> None:
        """Salt okunur bilgi/blog kutusu (sonuc tablosu olmayan sekmeler icin)."""
        if self.extra_area is None:
            return
        box = ttk.Frame(self.extra_area)
        box.pack(fill="both", expand=True, pady=(4, 8))
        box.columnconfigure(0, weight=1)
        box.rowconfigure(1, weight=1)
        ttk.Label(box, text=title, style="SideTitle.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 4))
        widget = tk.Text(box, height=height, wrap="word", relief="flat", borderwidth=1,
                         bg=COLORS["panel2"], fg=COLORS["fg"], font=("Cascadia Mono", 9))
        scroll = ttk.Scrollbar(box, orient="vertical", command=widget.yview)
        widget.configure(yscrollcommand=scroll.set)
        widget.grid(row=1, column=0, sticky="nsew")
        scroll.grid(row=1, column=1, sticky="ns")
        widget.insert("1.0", body)
        widget.configure(state="disabled")

    # -- sonuc ------------------------------------------------------------
    def _open_detail(self, row: dict) -> None:
        if self.detail is None:
            return
        lines = [
            "Baslik : {}".format(row.get("title", "")),
            "Deger  : {}".format(row.get("value", "")),
            "Onem   : {} | Guven: {}".format(row.get("severity", ""), row.get("confidence", "")),
            "Tur    : {}".format(row.get("kind", "evidence")),
            "Kaynak : {}".format(row.get("url", "")),
            "",
            row.get("detail", "") or "(detay yok)",
        ]
        extra = row.get("extra")
        if extra:
            try:
                lines.append("")
                lines.append(json.dumps(extra, ensure_ascii=False, indent=2, default=str)[:4000])
            except Exception:
                pass
        self.detail.show("\n".join(lines))

    def fill(self, rows: List[dict]) -> None:
        if self.tree is None:
            return
        self.tree.set_rows(rows)
        if self.detail is not None:
            self.detail.clear()


def build_target_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "target",
                      "Hedefi yazin; tipi otomatik secilir ve ilgili tum moduller calisir. "
                      "Kullanici adi, e-posta, telefon, alan adi veya IP girebilirsiniz.")
    panel.add_entry("target", "Hedef:", "")
    panel.add_check("deep", "Derin profil (hesap detaylari, iletisim, bagli site IP)", True)
    return panel


def build_username_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "usernames",
                      "Kullanici adini 80 platformda arar; bulunan hesaplarin gercek profil "
                      "detaylarini (ad, bio, konum, takipci, site, e-posta, telefon) toplar.")
    panel.add_entry("target", "Kullanici adi:", "")
    panel.add_check("deep", "Derin profil", True)
    return panel


def build_email_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "email",
                      "E-posta adresi: alan adi kayitlari, Gravatar profili ve adresin gectigi "
                      "dogrulanmis web sayfalari.")
    panel.add_entry("target", "E-posta adresi:", "")
    panel.add_check("search", "Web aramasi", True)
    return panel


def build_phone_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "phone",
                      "Telefon numarasi: bicim ve operator oneki dogrulamasi, numaranin gectigi "
                      "dogrulanmis web sayfalari.")
    panel.add_entry("target", "Telefon numarasi:", "+90")
    panel.add_entry("name", "Ad (istege bagli):", "")
    panel.add_check("search", "Web aramasi", True)
    return panel


def build_domain_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "domain",
                      "Alan adi: WHOIS, DNS, TLS, parmak izi, subdomain ve acik portlar.")
    panel.add_entry("target", "Alan adi:", "")
    panel.add_check("deep", "Derin tarama (subdomain + yonetim yollari)", True)
    panel.add_check("ports", "Port taramasi", False)
    return panel


def build_ip_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "ip", "IP adresi: konum, ISP/ASN, reverse DNS, proxy tespiti.")
    panel.add_entry("target", "IP adresi:", "")
    panel.add_check("ports", "Port taramasi", False)
    return panel


def build_mailtrace_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "mailtrace",
                      "Size gelen bir e-postanin basliklarini (Show original / Basliklari goster) "
                      "yapistirin. Gonderen sunucu IP'si ve rota cikarilir.")
    panel.add_text("target", "E-posta basliklari:", height=10)
    return panel


def build_search_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "search",
                      "Acik kaynak web aramasi: DuckDuckGo, Bing ve Google News.")
    panel.add_entry("target", "Arama sorgusu:", "")
    panel.add_check("ddg", "DuckDuckGo", True)
    panel.add_check("bing", "Bing", True)
    panel.add_check("news", "Google News", True)
    return panel


def build_media_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "media",
                      "Gorsel / PDF / dosya: EXIF, GPS konumu, karmalar ve meta veri.")
    panel.add_file("target", "Dosya:",
                   [("Gorseller", "*.jpg *.jpeg *.png *.gif *.tif *.tiff *.webp *.bmp"),
                    ("PDF", "*.pdf"), ("Tum dosyalar", "*.*")])
    panel.add_check("reverse", "Ters gorsel arama baglantilari", True)
    return panel


def build_report_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "report",
                      "Vaka yonetimi: sonuclari kaydedin ve HTML / CSV / Markdown rapor uretin.",
                      results=False)
    panel.add_entry("case_name", "Vaka adi:", "Yeni vaka")
    panel.add_entry("output", "Rapor klasoru:", app.settings.get("output_dir", ""))
    panel.button.configure(text="HTML Rapor", command=lambda: app.export_report("html"))
    panel.add_static(
        "Nasil calisir",
        "1. Once bir tarama calistirin (Genis Tarama veya bir arac).\n"
        "2. Burada bir vaka olusturun.\n"
        "3. 'Sonuclari kaydet' ile taramalari vakaya baglayin.\n"
        "4. HTML / CSV / Markdown dugmeleriyle raporu disa aktarin.\n\n"
        "Raporlar yalnizca dogrulanmis bulgulari icerir; uretilen arama sorgulari rapora girmez.",
        height=10)
    return panel


def build_settings_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(notebook, "settings",
                      "Ag ayarlari, istege bagli API anahtarlari, gorunum ve klavye kisayollari.",
                      results=False)
    panel.add_entry("proxy", "Proxy:", app.settings.get("proxy", ""))
    panel.add_entry("timeout", "Zaman asimi (sn):", str(app.settings.get("timeout", 15)))
    panel.add_entry("workers", "Es zamanli is parcacigi:", str(app.settings.get("workers", 12)))
    panel.add_entry("user_agent", "User-Agent:", app.settings.get("user_agent", ""))
    panel.add_entry("virustotal", "VirusTotal API anahtari:", app.settings.get("virustotal", ""))
    panel.add_entry("abuseipdb", "AbuseIPDB API anahtari:", app.settings.get("abuseipdb", ""))

    theme = tk.StringVar(value=app.settings.get("theme", "dark"))
    panel.add_radio("theme", "Koyu tema", "dark", theme)
    panel.add_radio("theme_light", "Aydinlik tema", "light", theme)
    panel.add_check("show_queries", "Sorgu satirlarini tabloda goster", False)
    panel.add_check("use_cache", "Yerel onbellegi kullan (ayni sorguyu tekrar sorma)",
                    bool(app.settings.get("use_cache", True)))
    panel.add_entry("rate_limit", "Sunucu basina bekleme (sn):",
                    str(app.settings.get("rate_limit", 0.3)))

    panel.button.configure(text="Ayarlari Kaydet", command=lambda: app.save_settings(panel))

    panel.add_static("Klavye kisayollari", shortcuts_text(), height=18)
    panel.add_static(
        "Sonuc kurallari",
        "Sonuc tablosunda yalnizca GERCEKTEN dogrulanmis bulgular yer alir:\n\n"
        "  - Bir hesabin 'bulundu' sayilmasi icin sayfa govdesinde kullanici adi gecmeli,\n"
        "    sayfada 'bulunamadi' ifadesi olmamali ve baska sayfaya yonlendirilmemelidir.\n"
        "  - Bot korumasi (WAF) donen platformlar 'engellendi' olarak isaretlenir;\n"
        "    hesap varligi bilinmez, tahmin edilmez.\n"
        "  - Telefon ve e-posta yalnizca sayfa metninde gercekten gecen sayfalarda raporlanir.\n"
        "  - Uretilen arama sorgulari bulgu degildir; varsayilan olarak tabloda gosterilmez.",
        height=12)
    return panel
