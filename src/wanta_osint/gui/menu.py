"""Menu cubugu, arac cubugu ve sag tik menusu."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Callable, Optional

from .widgets import COLORS, Tooltip


def style_menu(menu: tk.Menu) -> tk.Menu:
    try:
        menu.configure(
            bg=COLORS["panel"],
            fg=COLORS["fg"],
            activebackground=COLORS["selected"],
            activeforeground="#ffffff",
            disabledforeground=COLORS["muted"],
            borderwidth=0,
            relief="flat",
            font=("Segoe UI", 9),
            tearoff=0,
        )
    except Exception:
        pass
    return menu


def build_menubar(app) -> tk.Menu:
    """Uygulama menu cubugunu kurar."""
    bar = tk.Menu(app.root)
    style_menu(bar)

    # ---------------------------------------------------------------- Dosya
    dosya = style_menu(tk.Menu(bar))
    dosya.add_command(label="Yeni Vaka...", command=app.create_case, accelerator="Ctrl+N")
    dosya.add_command(label="Vaka Listesi...", command=app.show_case_list, accelerator="Ctrl+Shift+L")
    dosya.add_command(label="Sonuclari Vakaya Kaydet", command=app.save_to_case, accelerator="Ctrl+S")
    dosya.add_separator()
    rapor = style_menu(tk.Menu(dosya))
    rapor.add_command(label="HTML Raporu", command=lambda: app.export_report("html"))
    rapor.add_command(label="CSV Raporu", command=lambda: app.export_report("csv"))
    rapor.add_command(label="Markdown Raporu", command=lambda: app.export_report("md"))
    dosya.add_cascade(label="Rapor Olustur", menu=rapor)
    dosya.add_command(label="Cikti Klasorunu Ac",
                      command=lambda: app.open_path(app.settings.get("output_dir", "")))
    dosya.add_separator()
    dosya.add_command(label="Cikis", command=app.on_close, accelerator="Alt+F4")
    bar.add_cascade(label="  Dosya  ", menu=dosya)

    # ---------------------------------------------------------------- Duzen
    duzen = style_menu(tk.Menu(bar))
    duzen.add_command(label="Filtreye Git", command=app.focus_filter, accelerator="Ctrl+F")
    duzen.add_command(label="Filtreyi Temizle", command=app.clear_filter, accelerator="Esc")
    duzen.add_separator()
    duzen.add_command(label="Tum Sonuclari Kopyala", command=app.copy_all_results, accelerator="Ctrl+Shift+C")
    duzen.add_command(label="Secili Satiri Kopyala", command=app.copy_selected, accelerator="Ctrl+C")
    duzen.add_command(label="Secili Satiri JSON Kopyala", command=app.copy_selected_json)
    duzen.add_command(label="Secili Bulgu Icin Dork Ac", command=app.dork_for_selection)
    duzen.add_separator()
    duzen.add_command(label="Ayarlar...", command=lambda: app.show_tab("settings"), accelerator="Ctrl+,")
    bar.add_cascade(label="  Duzen  ", menu=duzen)

    # --------------------------------------------------------------- Gorunum
    gorunum = style_menu(tk.Menu(bar))
    gorunum.add_checkbutton(label="Kenar Cubugu", command=app.toggle_sidebar, accelerator="Ctrl+B")
    gorunum.add_checkbutton(label="Sekme Seridi", command=app.toggle_tabstrip, accelerator="Ctrl+T")
    gorunum.add_checkbutton(label="Detay Paneli", command=app.toggle_detail, accelerator="Ctrl+D")
    gorunum.add_separator()
    tema = style_menu(tk.Menu(gorunum))
    tema.add_radiobutton(label="Koyu Tema", variable=app.theme_var, value="dark", command=lambda: app.set_theme("dark"))
    tema.add_radiobutton(label="Aydinlik Tema", variable=app.theme_var, value="light", command=lambda: app.set_theme("light"))
    gorunum.add_cascade(label="Tema", menu=tema)
    gorunum.add_separator()
    gorunum.add_command(label="Onceki Sekme", command=app.previous_tab, accelerator="Ctrl+PageUp")
    gorunum.add_command(label="Sonraki Sekme", command=app.next_tab, accelerator="Ctrl+PageDown")
    gorunum.add_separator()
    gorunum.add_command(label="Tam Ekran", command=app.toggle_fullscreen, accelerator="F11")
    bar.add_cascade(label="  Gorunum  ", menu=gorunum)

    # --------------------------------------------------------------- Araclar
    araclar = style_menu(tk.Menu(bar))
    araclar.add_command(label="Bulundugun Sekmeyi Tara", command=app.scan_active, accelerator="F5")
    araclar.add_separator()
    araclar.add_command(label="Kapsamli Tarama (tek hedef, coklu modul)",
                         command=app.comprehensive_scan, accelerator="Ctrl+Shift+S")
    araclar.add_command(label="Toplu Tarama (coklu hedef)...", command=app.batch_scan_dialog,
                         accelerator="Ctrl+Shift+T")
    araclar.add_separator()
    moduller = style_menu(tk.Menu(araclar))
    for key, label in app.module_entries():
        moduller.add_command(label=label, command=lambda k=key: app.focus_tool(k))
    araclar.add_cascade(label="Modul Sec ve Tara", menu=moduller)
    araclar.add_separator()
    app.recent_menu = style_menu(tk.Menu(araclar))
    araclar.add_cascade(label="Son Islemler", menu=app.recent_menu)
    araclar.add_command(label="API Anahtarlarini Test Et", command=app.test_api_keys)
    araclar.add_command(label="Gunluk", command=app.show_log, accelerator="Ctrl+L")
    bar.add_cascade(label="  Araclar  ", menu=araclar)

    # ---------------------------------------------------------------- Yardim
    yardim = style_menu(tk.Menu(bar))
    yardim.add_command(label="Kullanim Kilavuzu", command=app.open_guide, accelerator="F1")
    yardim.add_command(label="Surum Bilgisi", command=app.show_version)
    yardim.add_separator()
    yardim.add_command(label="GitHub Deposu", command=app.open_repo)
    yardim.add_command(label="Hakkinda", command=app.show_about)
    bar.add_cascade(label="  Yardim  ", menu=yardim)

    app.root.config(menu=bar)
    return bar


def build_toolbar(app) -> ttk.Frame:
    """Hizli hedef, filtre ve hizli eylem cubugu."""
    bar = ttk.Frame(app.root)
    bar.configure(style="Panel.TFrame")
    bar.pack(fill="x", padx=0, pady=0)

    inner = ttk.Frame(bar)
    inner.pack(fill="x", padx=12, pady=6)

    ttk.Label(inner, text="Hizli hedef:", style="Muted.TLabel").pack(side="left", padx=(0, 6))
    app.quick_var = tk.StringVar()
    quick = ttk.Entry(inner, textvariable=app.quick_var, width=32)
    quick.pack(side="left")
    quick.bind("<Return>", lambda _e: app.quick_scan())

    ttk.Button(inner, text="Tara", style="Accent.TButton", width=8,
               command=app.quick_scan).pack(side="left", padx=6)

    ttk.Separator(inner, orient="vertical").pack(side="left", fill="y", padx=10)

    ttk.Label(inner, text="Filtre:", style="Muted.TLabel").pack(side="left", padx=(0, 6))
    app.filter_var = tk.StringVar()
    app.filter_var.trace_add("write", lambda *_a: app.apply_filter())
    filter_entry = ttk.Entry(inner, textvariable=app.filter_var, width=24)
    filter_entry.pack(side="left")
    app.filter_entry = filter_entry
    Tooltip(filter_entry, "Aktif sekmedeki sonuclari canli filtreler (Ctrl+F)")

    ttk.Button(inner, text="Temizle", style="Ghost.TButton", width=8,
               command=app.clear_filter).pack(side="left", padx=6)

    right = ttk.Frame(inner)
    right.pack(side="right")
    app.toolbar_case = ttk.Label(right, text="Vaka: yok", style="Muted.TLabel")
    app.toolbar_case.pack(side="right", padx=(10, 0))
    ttk.Button(right, text="Gunluk", style="Ghost.TButton", width=9,
               command=app.show_log).pack(side="right")
    ttk.Button(right, text="Ayarlar", style="Ghost.TButton", width=9,
               command=lambda: app.show_tab("settings")).pack(side="right")
    ttk.Button(right, text="Rapor", style="Ghost.TButton", width=9,
               command=lambda: app.export_report("html")).pack(side="right")
    return bar


def build_context_menu(app, tree) -> tk.Menu:
    """Bulgu tablosu icin sag tik menusi."""
    menu = style_menu(tk.Menu(app.root))

    def selected():
        return tree.selected_row()

    def open_url():
        row = selected()
        if row and row.get("url"):
            app.open_url(row["url"])
        else:
            app.notify("Bu satirda URL yok.")

    def copy_value():
        row = selected()
        if row:
            app.copy_to_clipboard(str(row.get("value", "")))

    def copy_row():
        row = selected()
        if row:
            app.copy_to_clipboard(app.row_to_text(row))

    def copy_json():
        row = selected()
        if row:
            import json

            app.copy_to_clipboard(json.dumps(row, ensure_ascii=False, indent=2, default=str))

    def filter_by():
        row = selected()
        if row:
            app.filter_var.set(str(row.get("title", "")))
            app.notify("Filtre uygulandi: {}".format(row.get("title", "")))

    def dork():
        row = selected()
        if row:
            app.open_url(app.google_dork_url(row.get("value", "") or row.get("title", "")))

    menu.add_command(label="Kaynagi Tarayicida Ac", command=open_url)
    menu.add_separator()
    menu.add_command(label="Degeri Kopyala", command=copy_value)
    menu.add_command(label="Satiri Kopyala", command=copy_row)
    menu.add_command(label="Satiri JSON Kopyala", command=copy_json)
    menu.add_separator()
    menu.add_command(label="Bu Basliga Gore Filtrele", command=filter_by)
    menu.add_command(label="Deger Icin Dork Ac (Google)", command=dork)
    menu.add_separator()
    menu.add_command(label="Ayrintiyi Goster", command=lambda: tree._double_click())
    return menu


def attach_context_menu(app, tree) -> None:
    menu = build_context_menu(app, tree)

    def show(event):
        try:
            row_at = tree.tree.identify_row(event.y)
            if row_at:
                tree.tree.selection_set(row_at)
        except Exception:
            pass
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    tree.tree.bind("<Button-3>", show)
    tree.tree.bind("<Shift-Button-3>", show)
