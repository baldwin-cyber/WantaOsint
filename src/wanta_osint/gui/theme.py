"""Arayuz temalari (koyu / aydinlik)."""

from __future__ import annotations

DARK = {
    "bg": "#0d1117",
    "panel": "#161b22",
    "panel2": "#11161d",
    "fg": "#e6edf3",
    "muted": "#8b949e",
    "accent": "#58a6ff",
    "green": "#7ee787",
    "border": "#30363d",
    "hover": "#21262d",
    "selected": "#1f6feb",
    "critical": "#ff7b72",
    "high": "#ffa657",
    "medium": "#f2cc60",
    "low": "#7ee787",
    "info": "#79c0ff",
}

LIGHT = {
    "bg": "#f6f8fa",
    "panel": "#ffffff",
    "panel2": "#f0f3f6",
    "fg": "#1f2328",
    "muted": "#59636e",
    "accent": "#0969da",
    "green": "#1a7f37",
    "border": "#d0d7de",
    "hover": "#eaeef2",
    "selected": "#0969da",
    "critical": "#cf222e",
    "high": "#bc4c00",
    "medium": "#9a6700",
    "low": "#1a7f37",
    "info": "#0969da",
}

PALETTES = {"dark": DARK, "light": LIGHT}


def palette(name: str) -> dict:
    return PALETTES.get((name or "dark").lower(), DARK)
