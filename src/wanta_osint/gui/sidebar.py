"""Sol kenar cubugu: kategorilere gore arac navigasyonu."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Dict, List, Tuple

from .widgets import COLORS, Tooltip

CATEGORIES: List[Tuple[str, List[Tuple[str, str]]]] = [
    ("Kimlik & Hesap", [
        ("usernames", "Kullanici Adi"),
        ("email", "E-posta"),
        ("phone", "Telefon"),
        ("github", "GitHub"),
    ]),
    ("Ag & Altyapi", [
        ("domain", "Alan Adi"),
        ("ip", "IP Adresi"),
        ("archive", "Web Arsivi"),
    ]),
    ("Icerik & Medya", [
        ("media", "Gorsel / Medya"),
        ("files", "Dosya / Hash"),
    ]),
    ("Kesif & Arama", [
        ("dorks", "Dork Uretici"),
        ("search", "Arama"),
        ("leaks", "Sizinti"),
    ]),
    ("Yonetim", [
        ("report", "Vaka / Rapor"),
        ("settings", "Ayarlar"),
    ]),
]


class Sidebar(ttk.Frame):
    """Araclari kategorilere ayirip hizli erisim saglar."""

    def __init__(self, master, app):
        super().__init__(master, width=214)
        self.app = app
        self.buttons: Dict[str, tk.Button] = {}
        self.active = ""

        self.header = tk.Frame(self, bg=COLORS["panel"])
        self.header.pack(fill="x", padx=10, pady=(12, 6))
        self.header_label = tk.Label(self.header, text="ARACLAR", bg=COLORS["panel"], fg=COLORS["muted"],
                                     font=("Segoe UI", 8, "bold"), anchor="w")
        self.header_label.pack(fill="x")

        search = ttk.Frame(self)
        search.pack(fill="x", padx=10, pady=(0, 8))
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_a: self._rebuild())
        entry = ttk.Entry(search, textvariable=self.search_var)
        entry.pack(fill="x")
        Tooltip(entry, "Arac ara (ornek: alan, ip, dork)")

        self.body = tk.Frame(self, bg=COLORS["panel"])
        self.body.pack(fill="both", expand=True, padx=6)

        self.footer = tk.Frame(self, bg=COLORS["panel"])
        self.footer.pack(fill="x", padx=10, pady=8)
        self.case_var = tk.StringVar(value="Vaka: yok")
        self.case_label = tk.Label(self.footer, textvariable=self.case_var, bg=COLORS["panel"],
                                   fg=COLORS["muted"], font=("Segoe UI", 8), anchor="w")
        self.case_label.pack(fill="x")
        ttk.Button(self.footer, text="Toplu Tarama", style="Ghost.TButton",
                   command=app.batch_scan_dialog).pack(fill="x", pady=(6, 0))

        self._rebuild()

    # ------------------------------------------------------------------
    def _rebuild(self) -> None:
        for child in self.body.winfo_children():
            child.destroy()
        self.buttons.clear()
        needle = self.search_var.get().strip().lower()
        for category, items in CATEGORIES:
            visible = [item for item in items
                       if not needle or needle in item[1].lower() or needle in item[0].lower()
                       or needle in category.lower()]
            if not visible:
                continue
            tk.Label(self.body, text=category.upper(), bg=COLORS["panel"], fg=COLORS["accent"],
                     font=("Segoe UI", 8, "bold"), anchor="w").pack(fill="x", padx=6, pady=(10, 3))
            for key, label in visible:
                button = tk.Button(
                    self.body, text=label, anchor="w", relief="flat", bd=0,
                    bg=COLORS["panel"], fg=COLORS["fg"], activebackground=COLORS["selected"],
                    activeforeground="#ffffff", font=("Segoe UI", 9), padx=8, pady=5,
                    command=lambda k=key: self.app.show_tab(k),
                    cursor="hand2",
                )
                button.pack(fill="x", pady=1)
                self.buttons[key] = button
        if self.active:
            self.set_active(self.active)

    def apply_palette(self) -> None:
        """Aktif temaya gore kenar cubugunu yeniler."""
        for frame in (self.header, self.body, self.footer):
            try:
                frame.configure(bg=COLORS["panel"])
            except Exception:
                pass
        try:
            self.header_label.configure(bg=COLORS["panel"], fg=COLORS["muted"])
            self.case_label.configure(bg=COLORS["panel"], fg=COLORS["muted"])
        except Exception:
            pass
        for child in self.body.winfo_children():
            if isinstance(child, tk.Label):
                try:
                    child.configure(bg=COLORS["panel"], fg=COLORS["accent"])
                except Exception:
                    pass
        for button in self.buttons.values():
            try:
                if self.active and button.cget("text") == self.buttons[self.active].cget("text"):
                    button.configure(bg=COLORS["selected"], fg="#ffffff")
                else:
                    button.configure(bg=COLORS["panel"], fg=COLORS["fg"])
            except Exception:
                pass

    def set_active(self, key: str) -> None:
        self.active = key
        for name, button in self.buttons.items():
            if name == key:
                button.configure(bg=COLORS["selected"], fg="#ffffff")
            else:
                button.configure(bg=COLORS["panel"], fg=COLORS["fg"])

    def set_case(self, text: str) -> None:
        self.case_var.set(text)
