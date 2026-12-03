# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller yapilandirmasi - WantaOsint.exe uretimi."""

import os

from PyInstaller.utils.hooks import collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
SRC = os.path.join(ROOT, "src")
ENTRY = os.path.join(ROOT, "launcher.py")
ICON = os.path.join(ROOT, "build", "assets", "icon.ico")
if not os.path.isfile(ICON):
    ICON = None

hidden = collect_submodules("wanta_osint") + [
    "dns.resolver",
    "dns.reversename",
    "bs4",
    "PIL.Image",
    "PIL.ExifTags",
    "requests",
    "urllib3",
    "idna",
    "charset_normalizer",
    "certifi",
    "tkinter",
    "tkinter.ttk",
    "tkinter.filedialog",
    "tkinter.messagebox",
    "tkinter.scrolledtext",
]

a = Analysis(
    [ENTRY],
    pathex=[SRC],
    binaries=[],
    datas=[],
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["matplotlib", "numpy", "pandas", "pytest", "kivy"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="WantaOsint",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=ICON,
    version=os.path.join(ROOT, "build", "version_info.txt") if os.path.isfile(os.path.join(ROOT, "build", "version_info.txt")) else None,
)
