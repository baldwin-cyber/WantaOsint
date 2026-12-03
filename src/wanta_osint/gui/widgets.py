"""Tkinter yardimci widget'lari."""

from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Iterable, List, Optional, Tuple

COLORS = {
    "bg": "#0d1117",
    "panel": "#161b22",
    "panel2": "#11161d",
    "fg": "#e6edf3",
    "muted": "#8b949e",
    "accent": "#58a6ff",
    "green": "#7ee787",
    "border": "#30363d",
    "critical": "#ff7b72",
    "high": "#ffa657",
    "medium": "#f2cc60",
    "low": "#7ee787",
    "info": "#79c0ff",
}


def apply_theme(root: tk.Misc) -> ttk.Style:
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
    style.configure("Title.TLabel", background=COLORS["bg"], foreground=COLORS["fg"], font=("Segoe UI", 17, "bold"))
    style.configure("Sub.TLabel", background=COLORS["bg"], foreground=COLORS["muted"], font=("Segoe UI", 9))
    style.configure("TLabelframe", background=COLORS["bg"], foreground=COLORS["accent"])
    style.configure("TLabelframe.Label", background=COLORS["bg"], foreground=COLORS["accent"])
    style.configure("TButton", background="#21262d", foreground=COLORS["fg"], padding=(12, 6))
    style.map("TButton", background=[("active", "#30363d")])
    style.configure("Accent.TButton", background="#1f6feb", foreground="#ffffff", padding=(14, 7))
    style.map("Accent.TButton", background=[("active", "#388bfd")])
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
    style.map("Treeview", background=[("selected", "#1f6feb")], foreground=[("selected", "#ffffff")])
    style.configure("Treeview.Heading", background=COLORS["panel"], foreground=COLORS["green"], relief="flat")
    style.configure("TProgressbar", background="#1f6feb", troughcolor=COLORS["panel"])
    style.configure("TListbox", background=COLORS["panel2"], foreground=COLORS["fg"])
    return style


class ResultTree(ttk.Frame):
    """Bulgu sonuclarini gosteren agac tablosu."""

    COLUMNS = ("baslik", "deger", "onem", "guven", "kaynak")

    def __init__(self, master, on_open: Optional[Callable[[dict], None]] = None, height: int = 12):
        super().__init__(master)
        self.on_open = on_open
        self._rows: List[dict] = []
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
        for name, color in (("critical", COLORS["critical"]), ("high", COLORS["high"]),
                            ("medium", COLORS["medium"]), ("low", COLORS["low"]),
                            ("info", COLORS["info"])):
            self.tree.tag_configure(name, foreground=color)
        self.tree.bind("<Double-1>", self._double_click)
        self.tree.bind("<Return>", self._double_click)

    def _double_click(self, _event=None):
        selection = self.tree.selection()
        if not selection:
            return
        item = selection[0]
        index = int(self.tree.item(item, "values")[0]) if False else None
        values = self.tree.item(item, "values")
        try:
            row = self._rows[int(values[5])]
        except Exception:
            row = None
        if row and self.on_open:
            self.on_open(row)

    def clear(self) -> None:
        self._rows = []
        for item in self.tree.get_children():
            self.tree.delete(item)

    def set_rows(self, rows: Iterable[dict]) -> None:
        self.clear()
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
            self.tree.insert("", "end", values=values, tags=(severity if severity in
                             ("critical", "high", "medium", "low", "info") else "info",))

    def row_count(self) -> int:
        return len(self._rows)


class DetailView(tk.Frame):
    """Secili bulgunun ayrintisini gosteren salt-okunur metin kutusu."""

    def __init__(self, master, height: int = 9):
        super().__init__(master)
        self.text = tk.Text(self, height=height, wrap="word", bg=COLORS["panel2"], fg=COLORS["fg"],
                            insertbackground=COLORS["fg"], relief="flat", borderwidth=0,
                            font=("Cascadia Mono", 9))
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=scroll.set)
        self.text.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.text.configure(state="disabled")

    def show(self, text: str) -> None:
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", text)
        self.text.configure(state="disabled")

    def clear(self) -> None:
        self.show("")


def labeled_entry(parent, label: str, default: str = "", width: int = 38) -> Tuple[ttk.Frame, tk.StringVar]:
    frame = ttk.Frame(parent)
    frame.grid_columnconfigure(1, weight=1)
    ttk.Label(frame, text=label, width=18, anchor="w").grid(row=0, column=0, sticky="w", padx=(0, 8))
    var = tk.StringVar(value=default)
    entry = ttk.Entry(frame, textvariable=var, width=width)
    entry.grid(row=0, column=1, sticky="ew")
    return frame, var


def file_row(parent, label: str, command: Callable[[], None], var: tk.StringVar) -> ttk.Frame:
    frame = ttk.Frame(parent)
    frame.grid_columnconfigure(1, weight=1)
    ttk.Label(frame, text=label, width=18, anchor="w").grid(row=0, column=0, sticky="w", padx=(0, 8))
    ttk.Entry(frame, textvariable=var, state="readonly").grid(row=0, column=1, sticky="ew")
    ttk.Button(frame, text="Sec...", command=command, width=8).grid(row=0, column=2, padx=(8, 0))
    return frame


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
