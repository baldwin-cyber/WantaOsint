"""Sag tik menusu ve kisayol listesi.

Menu cubugu ve arac cubugu kaldirildi (sade arayuz). Klavye kisayollari
calismaya devam eder ve tam listesi Ayarlar sekmesinde gosterilir.
"""

from __future__ import annotations

import json
import tkinter as tk

from .widgets import COLORS

# (kisayol, aciklama) - Ayarlar sekmesinde gosterilir.
SHORTCUTS = [
    ("F5", "Bulundugun sekmeyi tara"),
    ("Ctrl+Shift+S", "Genis tarama (hedef tipine gore tum moduller)"),
    ("Ctrl+Shift+T", "Toplu tarama (coklu hedef)"),
    ("Ctrl+F", "Filtre kutusuna odaklan"),
    ("Esc", "Filtreyi temizle"),
    ("Ctrl+C", "Secili satiri kopyala"),
    ("Ctrl+Shift+C", "Tum sonuclari kopyala"),
    ("Ctrl+N", "Yeni vaka olustur"),
    ("Ctrl+S", "Sonuclari vakaya kaydet"),
    ("Ctrl+Shift+L", "Vaka listesi"),
    ("Ctrl+PageUp / Ctrl+PageDown", "Onceki / sonraki sekme"),
    ("Ctrl+B", "Kenar cubugunu ac / kapa"),
    ("Ctrl+D", "Detay panelini ac / kapa"),
    ("Ctrl+,", "Ayarlar sekmesi"),
    ("Ctrl+L", "Gunluk"),
    ("F1", "Kullanim kilavuzu"),
    ("F11", "Tam ekran"),
]


def shortcuts_text() -> str:
    width = max(len(key) for key, _ in SHORTCUTS)
    return "\n".join("{}{}  {}".format(key, " " * (width - len(key)), label)
                     for key, label in SHORTCUTS)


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


def build_context_menu(app, tree) -> tk.Menu:
    """Bulgu tablosu icin sag tik menusu."""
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
            app.copy_to_clipboard(json.dumps(row, ensure_ascii=False, indent=2, default=str))

    def filter_by():
        row = selected()
        if row:
            app.filter_var.set(str(row.get("title", "")))
            app.notify("Filtre uygulandi: {}".format(row.get("title", "")))

    menu.add_command(label="Kaynagi Tarayicida Ac", command=open_url)
    menu.add_separator()
    menu.add_command(label="Degeri Kopyala", command=copy_value)
    menu.add_command(label="Satiri Kopyala", command=copy_row)
    menu.add_command(label="Satiri JSON Kopyala", command=copy_json)
    menu.add_separator()
    menu.add_command(label="Bu Basliga Gore Filtrele", command=filter_by)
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
