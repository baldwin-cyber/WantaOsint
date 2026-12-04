"""Tkinter yardimci widget'lari."""

from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Iterable, List, Optional, Tuple

from .theme import DARK, palette

# Aktif tema; apply_theme() ile guncellenir.
COLORS: dict = dict(DARK)


def apply_theme(root: tk.Misc, name: str = "dark") -> ttk.Style:
    """Temayi uygular ve COLORS sozlugunu gunceller."""
    COLORS.update(palette(name))
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure(".", background=COLORS["bg"], foreground=COLORS["fg"],
                    fieldbackground=COLORS["panel"], bordercolor=COLORS["border"])
    style.configure("TFrame", background=COLORS["bg"])
    style.configure("Panel.TFrame", background=COLORS["panel"])
    style.configure("TLabel", background=COLORS["bg"], foreground=COLORS["fg"])
    style.configure("Muted.TLabel", background=COLORS["bg"], foreground=COLORS["muted"])
    style.configure("Title.TLabel", background=COLORS["bg"], foreground=COLORS["fg"], font=("Segoe UI", 16, "bold"))
    style.configure("Sub.TLabel", background=COLORS["bg"], foreground=COLORS["muted"], font=("Segoe UI", 9))
    style.configure("Side.TLabel", background=COLORS["panel"], foreground=COLORS["muted"], font=("Segoe UI", 8, "bold"))
    style.configure("SideTitle.TLabel", background=COLORS["panel"], foreground=COLORS["fg"], font=("Segoe UI", 10, "bold"))
    style.configure("SideHead.TLabel", background=COLORS["panel"], foreground=COLORS["accent"], font=("Segoe UI", 8, "bold"))
    style.configure("TLabelframe", background=COLORS["bg"], foreground=COLORS["accent"])
    style.configure("TLabelframe.Label", background=COLORS["bg"], foreground=COLORS["accent"])
    style.configure("TButton", background=COLORS["hover"], foreground=COLORS["fg"], padding=(12, 6))
    style.map("TButton", background=[("active", COLORS["border"])])
    style.configure("Accent.TButton", background=COLORS["selected"], foreground="#ffffff", padding=(14, 7))
    style.map("Accent.TButton", background=[("active", COLORS["accent"])])
    style.configure("Ghost.TButton", background=COLORS["bg"], foreground=COLORS["muted"], padding=(8, 4))
    style.map("Ghost.TButton", background=[("active", COLORS["hover"])], foreground=[("active", COLORS["fg"])])
    style.configure("TEntry", fieldbackground=COLORS["panel"], foreground=COLORS["fg"], insertcolor=COLORS["fg"])
    style.configure("TCombobox", fieldbackground=COLORS["panel"], foreground=COLORS["fg"])
    style.configure("TCheckbutton", background=COLORS["bg"], foreground=COLORS["fg"])
    style.map("TCheckbutton", background=[("active", COLORS["bg"])])
    style.configure("TRadiobutton", background=COLORS["bg"], foreground=COLORS["fg"])
    style.configure("TNotebook", background=COLORS["bg"], borderwidth=0)
    style.configure("TNotebook.Tab", background=COLORS["panel"], foreground=COLORS["muted"], padding=(12, 7))
    style.map("TNotebook.Tab", background=[("selected", COLORS["bg"])], foreground=[("selected", COLORS["fg"])])
    style.configure("Treeview", background=COLORS["panel2"], fieldbackground=COLORS["panel2"],
                    foreground=COLORS["fg"], rowheight=24, borderwidth=0)
    style.map("Treeview", background=[("selected", COLORS["selected"])], foreground=[("selected", "#ffffff")])
    style.configure("Treeview.Heading", background=COLORS["panel"], foreground=COLORS["green"], relief="flat")
    style.configure("TProgressbar", background=COLORS["accent"], troughcolor=COLORS["panel"])
    style.configure("TListbox", background=COLORS["panel2"], foreground=COLORS["fg"])
    style.configure("TSeparator", background=COLORS["border"])
    return style


class ResultTree(ttk.Frame):
    """Bulgu sonuclarini gosteren, canli filtreleyebilen agac tablosu."""

    COLUMNS = ("baslik", "deger", "onem", "guven", "kaynak")

    def __init__(self, master, on_open: Optional[Callable[[dict], None]] = None, height: int = 12):
        super().__init__(master)
        self.on_open = on_open
        self._rows: List[dict] = []
        self._all_rows: List[dict] = []
        self._filter = ""
        self.tree = ttk.Treeview(self, columns=self.COLUMNS, show="headings", height=height, selectmode="browse")
        headings = {
            "baslik": ("Baslik", 300),
            "deger": ("Deger", 330),
            "onem": ("Onem", 80),
            "guven": ("Guven", 80),
            "kaynak": ("Kaynak", 300),
        }
        for key, (label, width) in headings.items():
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor="w", stretch=(key in ("deger", "kaynak")))
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.apply_palette()
        self.tree.bind("<Double-1>", self._double_click)
        self.tree.bind("<Return>", self._double_click)

    def apply_palette(self) -> None:
        for name, color in (("critical", COLORS["critical"]), ("high", COLORS["high"]),
                            ("medium", COLORS["medium"]), ("low", COLORS["low"]),
                            ("info", COLORS["info"])):
            self.tree.tag_configure(name, foreground=color)

    def _double_click(self, _event=None):
        row = self.selected_row()
        if row and self.on_open:
            self.on_open(row)

    def clear(self) -> None:
        self._rows = []
        for item in self.tree.get_children():
            self.tree.delete(item)

    def _render(self) -> None:
        self.clear()
        rows = self._all_rows
        if self._filter:
            needle = self._filter
            rows = [row for row in rows if needle in self._haystack(row)]
        for index, row in enumerate(rows):
            severity = str(row.get("severity", "info")).lower()
            self._rows.append(row)
            values = (
                row.get("title", ""),
                row.get("value", ""),
                severity,
                row.get("confidence", ""),
                row.get("url", ""),
                index,
            )
            tag = severity if severity in ("critical", "high", "medium", "low", "info") else "info"
            self.tree.insert("", "end", values=values, tags=(tag,))

    @staticmethod
    def _haystack(row: dict) -> str:
        parts = [row.get("title", ""), row.get("value", ""), row.get("url", ""),
                 row.get("detail", ""), row.get("severity", ""), row.get("confidence", "")]
        return " ".join(str(item) for item in parts).lower()

    def set_rows(self, rows: Iterable[dict]) -> None:
        self._all_rows = list(rows)
        self._filter = ""
        self._render()

    def set_filter(self, text: str) -> None:
        self._filter = (text or "").strip().lower()
        self._render()

    def filter_text(self) -> str:
        return self._filter

    def selected_row(self) -> Optional[dict]:
        selection = self.tree.selection()
        if not selection:
            return None
        values = self.tree.item(selection[0], "values")
        try:
            return self._rows[int(values[5])]
        except Exception:
            return None

    def row_count(self) -> int:
        return len(self._rows)

    def total_count(self) -> int:
        return len(self._all_rows)


class DetailView(tk.Frame):
    """Secili bulgunun ayrintisini gosteren salt-okunur metin kutusu."""

    def __init__(self, master, height: int = 9):
        super().__init__(master)
        self.text = tk.Text(self, height=height, wrap="word", relief="flat", borderwidth=0,
                            font=("Cascadia Mono", 9))
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=scroll.set)
        self.text.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.apply_palette()
        self.text.configure(state="disabled")

    def apply_palette(self) -> None:
        self.text.configure(bg=COLORS["panel2"], fg=COLORS["fg"], insertbackground=COLORS["fg"])

    def show(self, text: str) -> None:
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", text)
        self.text.configure(state="disabled")

    def clear(self) -> None:
        self.show("")


class Tooltip:
    """Dugmelerin uzerinde kayan ipucu kutusu."""

    def __init__(self, widget: tk.Widget, text: str):
        self.widget = widget
        self.text = text
        self.window: Optional[tk.Toplevel] = None
        widget.bind("<Enter>", self._show, add="+")
        widget.bind("<Leave>", self._hide, add="+")

    def _show(self, _event=None) -> None:
        if self.window or not self.text:
            return
        try:
            x = self.widget.winfo_rootx() + 12
            y = self.widget.winfo_rooty() + self.widget.winfo_height() + 4
            self.window = tk.Toplevel(self.widget)
            self.window.wm_overrideredirect(True)
            self.window.configure(bg=COLORS["border"])
            label = tk.Label(self.window, text=self.text, bg=COLORS["panel"], fg=COLORS["fg"],
                             justify="left", padx=8, pady=4, font=("Segoe UI", 9))
            label.pack()
            self.window.geometry("+{}+{}".format(x, y))
        except Exception:
            self.window = None

    def _hide(self, _event=None) -> None:
        if self.window:
            try:
                self.window.destroy()
            except Exception:
                pass
            self.window = None


def labeled_entry(parent, label: str, default: str = "", width: int = 38) -> Tuple[ttk.Frame, tk.StringVar]:
    frame = ttk.Frame(parent)
    frame.grid_columnconfigure(1, weight=1)
    ttk.Label(frame, text=label, width=18, anchor="w").grid(row=0, column=0, sticky="w", padx=(0, 8))
    var = tk.StringVar(value=default)
    entry = ttk.Entry(frame, textvariable=var, width=width)
    entry.grid(row=0, column=1, sticky="ew")
    return frame, var


def ask_open_file(parent, var: tk.StringVar, filetypes=None) -> None:
    path = filedialog.askopenfilename(parent=parent, filetypes=filetypes or [("Tum dosyalar", "*.*")])
    if path:
        var.set(path)


def ask_save_file(parent, default_name: str, filetypes=None) -> Optional[str]:
    path = filedialog.asksaveasfilename(
        parent=parent,
        initialfile=default_name,
        defaultextension=".html",
        filetypes=filetypes or [("HTML rapor", "*.html"), ("CSV", "*.csv"), ("Markdown", "*.md")],
    )
    return path or None


def info(parent, message: str, title: str = "Wanta OSINT") -> None:
    messagebox.showinfo(title, message, parent=parent)


def warn(parent, message: str, title: str = "Wanta OSINT") -> None:
    messagebox.showwarning(title, message, parent=parent)


def error(parent, message: str, title: str = "Wanta OSINT") -> None:
    messagebox.showerror(title, message, parent=parent)
