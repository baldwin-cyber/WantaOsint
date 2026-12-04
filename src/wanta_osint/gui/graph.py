"""Iliski agi grafigi: bulgulardan dugum ve kenar cikarir, tuval uzerine cizer.

Merkezde hedef durur. Bulunan hesaplar, e-posta adresleri, alan adlari, IP
adresleri ve telefon numaralari hedefe bagli dugumler olarak yerlestirilir.
Yalnizca dogrulanmis bulgular kullanilir; sorgular grafige girmez.
"""

from __future__ import annotations

import math
import re
import tkinter as tk
from tkinter import ttk
from typing import Dict, List, Optional

from .widgets import COLORS

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+[a-z]{2,}$", re.IGNORECASE)
PHONE_RE = re.compile(r"^\+?[0-9][0-9\s().\-]{7,17}$")

NODE_COLORS = {
    "hedef": "#58a6ff",
    "hesap": "#7ee787",
    "e-posta": "#ffa657",
    "alan_adi": "#f2cc60",
    "ip": "#ff7b72",
    "telefon": "#d2a8ff",
    "url": "#8b949e",
    "diger": "#79c0ff",
}

TYPE_TR = {
    "hedef": "Hedef",
    "hesap": "Hesap",
    "e-posta": "E-posta",
    "alan_adi": "Alan adi",
    "ip": "IP",
    "telefon": "Telefon",
    "url": "Adres",
    "diger": "Diger",
}


def classify(value: str, title: str = "", url: str = "") -> str:
    text = str(value or "").strip()
    if EMAIL_RE.match(text):
        return "e-posta"
    if IP_RE.match(text):
        return "ip"
    if PHONE_RE.match(text) and sum(char.isdigit() for char in text) >= 9:
        return "telefon"
    lowered = str(title or "").lower()
    if "hesap" in lowered or "profil" in lowered or "kanal" in lowered or "paket" in lowered:
        return "hesap"
    host = str(url or "").split("//")[-1].split("/")[0]
    if DOMAIN_RE.match(text):
        return "alan_adi"
    if DOMAIN_RE.match(host):
        return "hesap" if "hesap" in lowered else "alan_adi"
    if text.startswith("http"):
        return "url"
    return "diger"


def build_graph(results, limit: int = 44) -> Dict[str, list]:
    """Sonuclardan dugum ve kenar listesi uretir."""
    nodes: Dict[str, dict] = {}
    edges: List[dict] = []

    def node_id(kind: str, label: str) -> str:
        return "{}::{}".format(kind, label.lower())

    def add_node(kind: str, label: str) -> str:
        key = node_id(kind, label)
        if key not in nodes:
            nodes[key] = {"id": key, "etiket": label, "tur": kind, "adet": 0}
        nodes[key]["adet"] += 1
        return key

    for result in results or []:
        target = str(result.target or "").strip()
        if not target:
            continue
        center_kind = classify(target, "", "")
        if center_kind == "diger":
            center_kind = "hedef"
        center = add_node("hedef", target)

        for item in result.real_findings():
            value = str(item.value or "").strip()
            url = str(item.url or "").strip()
            label = ""
            kind = "diger"
            if value:
                kind = classify(value, item.title, url)
                label = value
            elif url:
                kind = classify(url, item.title, url)
                label = url
            if not label:
                continue
            label = label.replace("https://", "").replace("http://", "").strip("/")
            if label.lower() == target.lower():
                continue
            key = add_node(kind, label[:60])
            edges.append({
                "kaynak": center,
                "hedef": key,
                "etiket": str(item.title)[:60],
                "modul": item.module or result.module,
                "url": url,
            })

    kept = sorted(nodes.values(), key=lambda item: (-item["adet"], item["tur"], item["etiket"]))
    if len(kept) > limit:
        allowed = set(item["id"] for item in kept[:limit])
        for item in kept[limit:]:
            if item["tur"] == "hedef":
                allowed.add(item["id"])
        kept = [item for item in kept if item["id"] in allowed]
        edges = [edge for edge in edges
                 if edge["kaynak"] in allowed and edge["hedef"] in allowed]

    seen = set()
    unique_edges = []
    for edge in edges:
        key = (edge["kaynak"], edge["hedef"])
        if key in seen:
            continue
        seen.add(key)
        unique_edges.append(edge)

    return {"dugumler": kept, "kenarlar": unique_edges}


class GraphView(ttk.Frame):
    """Dugum ve kenarlari tuval uzerinde gosterir."""

    def __init__(self, master):
        super().__init__(master)
        self.graph: Dict[str, list] = {"dugumler": [], "kenarlar": []}
        self._item_nodes: Dict[int, str] = {}

        self.canvas = tk.Canvas(self, bg=COLORS["panel2"], highlightthickness=0)
        self.canvas.pack(side="left", fill="both", expand=True)
        scroll_y = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        scroll_y.pack(side="left", fill="y")
        scroll_x = ttk.Scrollbar(self, orient="horizontal", command=self.canvas.xview)
        scroll_x.pack(side="bottom", fill="x")
        self.canvas.configure(yscrollcommand=scroll_y.set, xscrollcommand=scroll_x.set)

        self.detail = tk.Text(self, width=34, wrap="word", relief="flat", borderwidth=1,
                              bg=COLORS["panel"], fg=COLORS["fg"], font=("Cascadia Mono", 9))
        self.detail.pack(side="right", fill="y", padx=(8, 0))
        self.detail.insert("1.0", "Bir dugume tiklayin.")
        self.detail.configure(state="disabled")

        self.canvas.bind("<Button-1>", self._on_click)

    def set_graph(self, graph: Dict[str, list]) -> None:
        self.graph = graph or {"dugumler": [], "kenarlar": []}
        self.redraw()

    def _positions(self, width: int, height: int) -> Dict[str, tuple]:
        nodes = self.graph.get("dugumler") or []
        center = next((item for item in nodes if item["tur"] == "hedef"), None)
        others = [item for item in nodes if item is not center]
        positions: Dict[str, tuple] = {}
        cx, cy = width / 2.0, height / 2.0
        if center is not None:
            positions[center["id"]] = (cx, cy)
        if not others:
            return positions
        inner = others[:16]
        outer = others[16:]
        radius_inner = max(170.0, 150.0 + len(inner) * 4)
        for index, item in enumerate(inner):
            angle = 2 * math.pi * index / max(1, len(inner)) - math.pi / 2
            positions[item["id"]] = (cx + radius_inner * math.cos(angle),
                                     cy + radius_inner * math.sin(angle))
        if outer:
            radius_outer = radius_inner + 190.0
            for index, item in enumerate(outer):
                angle = 2 * math.pi * index / max(1, len(outer)) - math.pi / 2
                positions[item["id"]] = (cx + radius_outer * math.cos(angle),
                                         cy + radius_outer * math.sin(angle))
        return positions

    def redraw(self) -> None:
        canvas = self.canvas
        canvas.delete("all")
        self._item_nodes.clear()
        nodes = self.graph.get("dugumler") or []
        edges = self.graph.get("kenarlar") or []
        if not nodes:
            canvas.create_text(300, 160, text="Grafik icin once bir tarama calistirin.",
                               fill=COLORS["muted"], font=("Segoe UI", 10))
            canvas.configure(scrollregion=(0, 0, 600, 320))
            return

        count = len(nodes)
        width = max(900, 320 + count * 26)
        height = max(640, 260 + count * 18)
        positions = self._positions(width, height)

        for edge in edges:
            source = positions.get(edge["kaynak"])
            target = positions.get(edge["hedef"])
            if not source or not target:
                continue
            canvas.create_line(source[0], source[1], target[0], target[1],
                               fill="#30363d", width=1)

        radius = 22
        for node in nodes:
            point = positions.get(node["id"])
            if not point:
                continue
            x, y = point
            color = NODE_COLORS.get(node["tur"], NODE_COLORS["diger"])
            oval = canvas.create_oval(x - radius, y - radius, x + radius, y + radius,
                                      fill=color, outline="#0d1117", width=2)
            label = node["etiket"]
            short = label if len(label) <= 16 else label[:15] + "."
            text = canvas.create_text(x, y + radius + 12, text=short, fill=COLORS["fg"],
                                      font=("Segoe UI", 8))
            self._item_nodes[oval] = node["id"]
            self._item_nodes[text] = node["id"]

        canvas.configure(scrollregion=(0, 0, width, height))

    def _on_click(self, event) -> None:
        item = self.canvas.find_closest(self.canvas.canvasx(event.x), self.canvas.canvasy(event.y))
        if not item:
            return
        node_id = self._item_nodes.get(item[0])
        if not node_id:
            return
        node = next((item for item in (self.graph.get("dugumler") or [])
                     if item["id"] == node_id), None)
        if node is None:
            return
        lines = [
            "Etiket : {}".format(node["etiket"]),
            "Tur    : {}".format(TYPE_TR.get(node["tur"], node["tur"])),
            "Baglanti sayisi: {}".format(node["adet"]),
            "",
            "Baglantilar:",
        ]
        for edge in self.graph.get("kenarlar") or []:
            if edge["kaynak"] == node_id or edge["hedef"] == node_id:
                other = edge["hedef"] if edge["kaynak"] == node_id else edge["kaynak"]
                other_node = next((item for item in (self.graph.get("dugumler") or [])
                                   if item["id"] == other), None)
                lines.append("  - {} ({})".format(
                    other_node["etiket"] if other_node else other, edge["etiket"][:50]))
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", "\n".join(lines))
        self.detail.configure(state="disabled")
