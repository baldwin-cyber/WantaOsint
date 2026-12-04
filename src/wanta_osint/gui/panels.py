"""Yeni ozellik sekmeleri (v1.3.0).

Tarama yapan sekmeler ToolPanel kullanir (mevcut arayuzle ayni davranis).
Diger sekmeler PassivePanel uzerine kuruludur; sonuc tablosu yerine kendi
gorunumlerini (zaman cizelgesi, iliski agi, karsilastirma, izleme listesi,
telefon koprusu) gosterir.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Dict, List

from ..core.bridge import Bridge, lan_ip, new_token
from ..modules.intel import SOURCES as INTEL_SOURCES
from .graph import GraphView, TYPE_TR
from .tabs import ToolPanel
from .timeline import TimelineView
from .widgets import COLORS

WATCH_MODULES = [
    ("target", "Genis Tarama"),
    ("usernames", "Kullanici Adi"),
    ("email", "E-posta"),
    ("phone", "Telefon"),
    ("domain", "Alan Adi"),
    ("ip", "IP Adresi"),
    ("intel", "Derin Kaynaklar"),
    ("correlate", "Hesap Eslestirme"),
]


class PassivePanel(ttk.Frame):
    """Sonuc tablosu olmayan sekmeler icin ortak taban."""

    module = ""

    def __init__(self, master, module: str = ""):
        super().__init__(master)
        self.module = module
        self.vars: Dict[str, object] = {}
        self.tree = None
        self.detail = None
        self.button = None
        self.options = ttk.Frame(self)

    def fill(self, rows) -> None:  # arayuz uyumlulugu
        return None


def _section(parent, title: str, subtitle: str = "") -> ttk.Frame:
    box = ttk.Frame(parent)
    box.pack(fill="both", expand=True, padx=16, pady=(10, 6))
    ttk.Label(box, text=title, style="SideTitle.TLabel").pack(anchor="w")
    if subtitle:
        ttk.Label(box, text=subtitle, style="Sub.TLabel", wraplength=900,
                  justify="left").pack(anchor="w", pady=(2, 6))
    return box


def _readonly_text(parent, height: int = 12):
    widget = tk.Text(parent, height=height, wrap="word", relief="flat", borderwidth=1,
                     bg=COLORS["panel2"], fg=COLORS["fg"], font=("Cascadia Mono", 9))
    scroll = ttk.Scrollbar(parent, orient="vertical", command=widget.yview)
    widget.configure(yscrollcommand=scroll.set)
    widget.pack(side="left", fill="both", expand=True)
    scroll.pack(side="right", fill="y")
    return widget


def _set_text(widget, text: str) -> None:
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", text)
    widget.configure(state="disabled")


# ------------------------------------------------------------------ tarama sekmeleri
def build_intel_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(
        notebook, "intel",
        "Derin kaynaklar: hedef tipine gore Shodan, crt.sh, Common Crawl, archive.ph, "
        "pasif alt alan adi, DNSBL, RDAP whois, Telegram, Mastodon/Bluesky, paket kayit "
        "defterleri, GitHub gizli anahtar izi, Wikidata ve SearXNG birlikte calisir.")
    panel.add_entry("target", "Hedef:", "")
    panel.add_check("auto", "Hedef tipine gore kaynaklari otomatik sec", True)

    holder = ttk.Frame(panel.options)
    holder.pack(fill="x", pady=(4, 0))
    for index, (key, (label, _module, _kinds)) in enumerate(sorted(INTEL_SOURCES.items())):
        var = tk.BooleanVar(value=True)
        ttk.Checkbutton(holder, text=label, variable=var).grid(
            row=index // 3, column=index % 3, sticky="w", padx=(0, 14), pady=1)
        panel.vars["src_" + key] = var
    return panel


def build_dorkscan_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(
        notebook, "dorkscan",
        "Dork tarayici: uretilen Google/Bing dork sorgularini gercekten calistirir ve "
        "yalnizca sonuc adresinde hedefin gectigi sayfalari bulgu olarak yazar.")
    panel.add_entry("target", "Alan adi / hedef:", "")
    panel.add_entry("max_dorks", "Calistirilacak dork sayisi:", "8")
    panel.add_check("ddg", "DuckDuckGo", True)
    panel.add_check("bing", "Bing", True)
    return panel


def build_correlate_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(
        notebook, "correlate",
        "Hesap eslestirme: ayni kisinin farkli platformlardaki hesaplarini avatar "
        "benzerligi, biyografi benzerligi ve kullanici adi varyasyonlariyla bulur. "
        "Kullanici adi, e-posta veya ad soyad girebilirsiniz.")
    panel.add_entry("target", "Kullanici adi / e-posta / ad:", "")
    panel.add_entry("variants", "Denenecek varyasyon sayisi:", "4")
    return panel


def build_activity_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(
        notebook, "activity",
        "Aktiflik analizi: herkese acik olay kayitlarindaki zaman damgalarindan en aktif "
        "saatler ve tahmini saat dilimi cikarilir. Tahmin 'bilgi' turundedir.")
    panel.add_entry("target", "Kullanici adi:", "")
    return panel


def _open_social(panel, platform: str) -> None:
    """Secilen platformun profil adresini normal tarayicida acar (elle kontrol)."""
    from ..core import browser
    from ..modules import social

    var = panel.vars.get("target")
    username = var.get().strip() if var is not None and hasattr(var, "get") else ""
    if not username:
        return
    browser.open_url(social.profile_url(platform, username))


def build_social_tab(notebook, app) -> ToolPanel:
    panel = ToolPanel(
        notebook, "social",
        "Sosyal medya (tarayici): TikTok ve Instagram hesaplarini sistemdeki Google Chrome "
        "ile acar, sayfayi gercekten okur ve hesap var mi, takipci / gonderi sayilari ve "
        "biyografi nedir bildirir. Bu iki platform otomatik HTTP isteklerini engelledigi "
        "icin tarayici kullanilir. Veri okunamazsa 'dogrulanamadi' denir; sahte sonuc uretilmez.")
    panel.add_entry("target", "Kullanici adi:", "")
    panel.add_check("tiktok", "TikTok", True)
    panel.add_check("instagram", "Instagram", True)

    row = ttk.Frame(panel.options)
    row.pack(fill="x", pady=(6, 0))
    ttk.Button(row, text="TikTok'u tarayicida ac", style="Ghost.TButton",
               command=lambda: _open_social(panel, "tiktok")).pack(side="left", padx=(0, 6))
    ttk.Button(row, text="Instagram'i tarayicida ac", style="Ghost.TButton",
               command=lambda: _open_social(panel, "instagram")).pack(side="left")
    return panel


# ------------------------------------------------------------------ gorunum sekmeleri
def build_timeline_tab(notebook, app) -> PassivePanel:
    panel = PassivePanel(notebook, "timeline")
    box = _section(panel, "Zaman Cizelgesi",
                   "Toplanan tum tarihli olaylar tek sirali listede. Asagidaki alanla "
                   "hedef icin ayri bir zaman cizelgesi taramasi da baslatabilirsiniz.")

    form = ttk.Frame(box)
    form.pack(fill="x", pady=(0, 6))
    ttk.Label(form, text="Hedef:", width=10, anchor="w").pack(side="left")
    target = tk.StringVar()
    ttk.Entry(form, textvariable=target, width=42).pack(side="left", padx=(0, 8))
    ttk.Button(form, text="Hedefi Tara", style="Accent.TButton",
               command=lambda: app.run_timeline_scan(target.get())).pack(side="left", padx=(0, 6))
    ttk.Button(form, text="Mevcut Sonuclardan Yenile",
               command=app.refresh_timeline).pack(side="left")

    panel.timeline = TimelineView(box)
    panel.timeline.pack(fill="both", expand=True)
    return panel


def build_graph_tab(notebook, app) -> PassivePanel:
    panel = PassivePanel(notebook, "graph")
    box = _section(panel, "Iliski Agi",
                   "Hedef merkezde; bulunan hesaplar, e-postalar, alan adlari, IP adresleri "
                   "ve telefon numaralari bagli dugumler olarak gosterilir. Bir dugume "
                   "tiklayarak baglantilarini gorun.")

    bar = ttk.Frame(box)
    bar.pack(fill="x", pady=(0, 6))
    ttk.Button(bar, text="Mevcut Sonuclardan Ciz", style="Accent.TButton",
               command=app.refresh_graph).pack(side="left")
    legend = ttk.Frame(bar)
    legend.pack(side="left", padx=14)
    for kind, label in TYPE_TR.items():
        ttk.Label(legend, text="  {}  ".format(label), style="Muted.TLabel").pack(side="left")

    panel.graph = GraphView(box)
    panel.graph.pack(fill="both", expand=True)
    return panel


def build_compare_tab(notebook, app) -> PassivePanel:
    panel = PassivePanel(notebook, "compare")
    box = _section(panel, "Vaka Karsilastirma",
                   "Iki vakanin bulgularini karsilastirir: ortak bulgular, yalnizca birinde "
                   "olanlar ve genel benzerlik orani.")

    form = ttk.Frame(box)
    form.pack(fill="x", pady=(0, 6))
    ttk.Label(form, text="Vaka A:", width=8, anchor="w").pack(side="left")
    first = tk.StringVar()
    combo_a = ttk.Combobox(form, textvariable=first, state="readonly", width=34)
    combo_a.pack(side="left", padx=(0, 10))
    ttk.Label(form, text="Vaka B:", width=8, anchor="w").pack(side="left")
    second = tk.StringVar()
    combo_b = ttk.Combobox(form, textvariable=second, state="readonly", width=34)
    combo_b.pack(side="left", padx=(0, 10))

    def refresh_cases():
        values = []
        for case in app.store.list_cases():
            values.append("#{} {}".format(case["id"], case["name"]))
        combo_a["values"] = values
        combo_b["values"] = values
        if values and not first.get():
            first.set(values[0])
        if len(values) > 1 and not second.get():
            second.set(values[1])

    ttk.Button(form, text="Yenile", command=refresh_cases).pack(side="left", padx=(0, 6))
    ttk.Button(form, text="Karsilastir", style="Accent.TButton",
               command=lambda: app.run_compare(first.get(), second.get())).pack(side="left")

    panel.compare_text = _readonly_text(box, height=20)
    _set_text(panel.compare_text,
              "Karsilastirmak icin once iki vaka secin.\n"
              "Vaka olusturmak icin Vaka / Rapor sekmesini kullanin.")
    refresh_cases()
    panel.refresh_cases = refresh_cases
    return panel


def build_watch_tab(notebook, app) -> PassivePanel:
    panel = PassivePanel(notebook, "watch")
    box = _section(panel, "Izleme Listesi",
                   "Secilen hedefleri istediginiz zaman yeniden tarar ve onceki taramayla "
                   "karsilastirip degisiklikleri bildirir. Veri tamamen yereldir.")

    form = ttk.Frame(box)
    form.pack(fill="x", pady=(0, 6))
    ttk.Label(form, text="Modul:", width=8, anchor="w").pack(side="left")
    module = tk.StringVar(value=WATCH_MODULES[0][0])
    combo = ttk.Combobox(form, textvariable=module, state="readonly", width=20,
                         values=[key for key, _label in WATCH_MODULES])
    combo.pack(side="left", padx=(0, 8))
    ttk.Label(form, text="Hedef:", width=8, anchor="w").pack(side="left")
    target = tk.StringVar()
    ttk.Entry(form, textvariable=target, width=32).pack(side="left", padx=(0, 8))
    ttk.Button(form, text="Listeye Ekle", style="Accent.TButton",
               command=lambda: app.watch_add(module.get(), target.get())).pack(side="left")

    holder = ttk.Frame(box)
    holder.pack(fill="both", expand=True, pady=(6, 0))
    holder.rowconfigure(0, weight=1)
    holder.columnconfigure(0, weight=1)
    tree = ttk.Treeview(holder, columns=("id", "ad", "modul", "hedef", "sayi", "kontrol"),
                        show="headings", height=8)
    for key, label, width in (("id", "No", 50), ("ad", "Ad", 150), ("modul", "Modul", 110),
                              ("hedef", "Hedef", 220), ("sayi", "Bulgu", 70),
                              ("kontrol", "Son kontrol", 150)):
        tree.heading(key, text=label)
        tree.column(key, width=width, anchor="w")
    scroll = ttk.Scrollbar(holder, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    tree.grid(row=0, column=0, sticky="nsew")
    scroll.grid(row=0, column=1, sticky="ns")
    panel.watch_tree = tree

    bar = ttk.Frame(box)
    bar.pack(fill="x", pady=6)
    ttk.Button(bar, text="Simdi Kontrol Et", style="Accent.TButton",
               command=app.watch_check).pack(side="left", padx=(0, 6))
    ttk.Button(bar, text="Seciliyi Sil",
               command=lambda: app.watch_remove_selected()).pack(side="left", padx=(0, 6))
    ttk.Button(bar, text="Listeyi Yenile",
               command=app.watch_refresh).pack(side="left", padx=(0, 6))
    ttk.Button(bar, text="Secili Hedefi Tara",
               command=lambda: app.watch_scan_selected()).pack(side="left")

    panel.watch_text = _readonly_text(box, height=10)
    _set_text(panel.watch_text, "Izleme listesi bos. Yukaridan hedef ekleyin.")
    return panel


def build_bridge_tab(notebook, app) -> PassivePanel:
    panel = PassivePanel(notebook, "bridge")
    box = _section(panel, "Telefon <-> Laptop Koprusu",
                   "Bu bilgisayarda kucuk bir yerel sunucu calistirir. Telefondaki Wanta OSINT "
                   "uygulamasi cagri kayitlarini bu sunucuya gonderir; numaralar burada "
                   "listelenir ve istege bagli olarak OSINT zenginlestirmesi uygulanir.")

    form = ttk.Frame(box)
    form.pack(fill="x", pady=(0, 6))
    ttk.Label(form, text="Port:", width=8, anchor="w").pack(side="left")
    port = tk.StringVar(value=str(app.settings.get("bridge_port", 8765)))
    ttk.Entry(form, textvariable=port, width=8).pack(side="left", padx=(0, 8))
    ttk.Label(form, text="Jeton:", width=8, anchor="w").pack(side="left")
    token = tk.StringVar(value=app.settings.get("bridge_token", "") or new_token())
    ttk.Entry(form, textvariable=token, width=30).pack(side="left", padx=(0, 8))
    enrich = tk.BooleanVar(value=True)
    ttk.Checkbutton(form, text="Numaralari zenginlestir", variable=enrich).pack(side="left")

    bar = ttk.Frame(box)
    bar.pack(fill="x", pady=(0, 6))
    ttk.Button(bar, text="Sunucuyu Baslat", style="Accent.TButton",
               command=lambda: app.bridge_start(port.get(), token.get(), enrich.get())).pack(
                   side="left", padx=(0, 6))
    ttk.Button(bar, text="Durdur", command=app.bridge_stop).pack(side="left", padx=(0, 6))
    ttk.Button(bar, text="Yenile", command=app.bridge_refresh).pack(side="left", padx=(0, 6))
    ttk.Button(bar, text="Secili Numarayi Tara",
               command=app.bridge_scan_selected).pack(side="left", padx=(0, 6))
    ttk.Button(bar, text="Secili Kaydi Sil",
               command=app.bridge_delete_selected).pack(side="left")

    panel.bridge_status = tk.StringVar(value="Sunucu kapali.")
    ttk.Label(box, textvariable=panel.bridge_status, style="Sub.TLabel",
              wraplength=900, justify="left").pack(anchor="w", pady=(0, 6))

    holder = ttk.Frame(box)
    holder.pack(fill="both", expand=True)
    holder.rowconfigure(0, weight=1)
    holder.columnconfigure(0, weight=1)
    tree = ttk.Treeview(holder, columns=("id", "numara", "ad", "tur", "sure", "ulke",
                                         "operator", "cihaz", "ip", "zaman"),
                        show="headings", height=9)
    for key, label, width in (("id", "No", 46), ("numara", "Numara", 140), ("ad", "Ad", 150),
                              ("tur", "Tur", 90), ("sure", "Sure", 60), ("ulke", "Ulke", 90),
                              ("operator", "Operator", 120), ("cihaz", "Cihaz", 110),
                              ("ip", "Cihaz IP", 110), ("zaman", "Kayit", 140)):
        tree.heading(key, text=label)
        tree.column(key, width=width, anchor="w")
    scroll = ttk.Scrollbar(holder, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    tree.grid(row=0, column=0, sticky="nsew")
    scroll.grid(row=0, column=1, sticky="ns")
    panel.bridge_tree = tree

    panel.bridge_detail = _readonly_text(box, height=8)
    _set_text(panel.bridge_detail,
              "ARAYANIN IP ADRESI BURADA YOKTUR VE OLAMAZ.\n\n"
              "Telefon aramalarinda (GSM / VoIP) arayan tarafin IP adresi aliciya ulasmaz. "
              "Bu sunucu yalnizca sizin telefonunuzun bu bilgisayara baglandigi yerel ag "
              "adresini gorur; o adres 'Cihaz IP' sutununda yazar.\n\n"
              "Elde edilebilen bilgiler: numara, rehberdeki ad, cagri turu, sure, ulke ve "
              "operator oneki, numaranin internetteki dogrulanmis izleri.\n\n"
              "Kurulum: telefondaki Wanta OSINT uygulamasinda 'Telefon Koprusu' ekranini acin, "
              "asagidaki adresi ve jetonu girin.")
    return panel


def bridge_info_text(bridge: Bridge) -> str:
    if bridge is None or not bridge.running:
        return "Sunucu kapali."
    return ("Sunucu ACIK.\n"
            "Yerel adres : {}\n"
            "Ag adresi   : {}   (telefona bunu girin)\n"
            "Jeton      : {}\n"
            "Kayit sayisi: {}".format(
                bridge.url(), bridge.lan_url(), bridge.token or "(bos - yalnizca bu bilgisayar)",
                bridge.count()))
