"""Zaman cizelgesi gorunumu: tarihli olaylari sirali bir tabloda gosterir."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import List

from .widgets import COLORS


class TimelineView(ttk.Frame):
    """Tarih / kaynak / olay / deger sutunlarindan olusan tablo."""

    def __init__(self, master):
        super().__init__(master)
        self.summary = tk.StringVar(value="Henuz olay yok.")

        top = ttk.Frame(self)
        top.pack(fill="x", pady=(0, 6))
        ttk.Label(top, textvariable=self.summary, style="Sub.TLabel").pack(anchor="w")

        holder = ttk.Frame(self)
        holder.pack(fill="both", expand=True)
        holder.rowconfigure(0, weight=1)
        holder.columnconfigure(0, weight=1)

        self.tree = ttk.Treeview(holder, columns=("tarih", "kaynak", "olay", "deger"),
                                 show="headings")
        for key, label, width in (("tarih", "Tarih", 110), ("kaynak", "Kaynak", 110),
                                  ("olay", "Olay", 260), ("deger", "Deger", 320)):
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor="w")
        scroll = ttk.Scrollbar(holder, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")

        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        self.detail = tk.Text(self, height=5, wrap="word", relief="flat", borderwidth=1,
                              bg=COLORS["panel2"], fg=COLORS["fg"], font=("Cascadia Mono", 9))
        self.detail.pack(fill="x", pady=(6, 0))
        self.detail.configure(state="disabled")
        self._events: List[dict] = []

    def set_events(self, events: List[dict]) -> None:
        self._events = list(events or [])
        self.tree.delete(*self.tree.get_children())
        for event in self._events:
            self.tree.insert("", "end", values=(event.get("tarih", ""), event.get("kaynak", ""),
                                                event.get("olay", ""), event.get("deger", "")))
        if self._events:
            self.summary.set("{} olay | {} - {}".format(
                len(self._events), self._events[0].get("tarih", ""),
                self._events[-1].get("tarih", "")))
        else:
            self.summary.set("Tarihli olay bulunamadi.")
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", "Bir satir secin.")
        self.detail.configure(state="disabled")

    def _on_select(self, _event=None) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        index = self.tree.index(selection[0])
        if index >= len(self._events):
            return
        event = self._events[index]
        text = "Tarih  : {}\nKaynak : {}\nOlay   : {}\nDeger  : {}\nAdres  : {}".format(
            event.get("tarih", ""), event.get("kaynak", ""), event.get("olay", ""),
            event.get("deger", ""), event.get("url", "") or "-")
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")
