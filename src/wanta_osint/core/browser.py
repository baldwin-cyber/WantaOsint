"""Gercek tarayici (Google Chrome) ile sayfa okuma.

Bazi platformlar (TikTok, Instagram) otomatik HTTP isteklerini engeller. Bu modul
sistemde kurulu Chrome'u gizli (headless) modda calistirir, sayfayi tarayiciya
yukletir ve tarayicinin urettigi HTML'i (DOM) dondurur.

Kurulum gerektirmez: ek kutuphane yoktur, yalnizca sistemdeki Chrome kullanilir.
Kullanicinin kendi Chrome profili KULLANILMAZ; ayri bir profil dizini kullanilir
(giris bilgileri, cerezler ve gecmis birbirine karismaz).
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import webbrowser
from typing import List, Optional

from .utils import app_data_dir

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


class BrowserError(RuntimeError):
    """Tarayici calistirilamadi veya sayfa okunamadi."""


def _candidates() -> List[str]:
    paths: List[str] = []
    system = platform.system().lower()
    if system == "windows":
        program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        local = os.environ.get("LOCALAPPDATA", "")
        for base in (program_files, program_files_x86, local):
            if not base:
                continue
            paths.append(os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"))
            paths.append(os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"))
    elif system == "darwin":
        paths.append("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        paths.append("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge")
    else:
        for name in ("google-chrome", "google-chrome-stable", "chromium",
                     "chromium-browser", "microsoft-edge"):
            found = shutil.which(name)
            if found:
                paths.append(found)
    return paths


def find_chrome() -> Optional[str]:
    """Sistemdeki Chrome yolunu dondurur; Chrome yoksa Edge; hicbiri yoksa None."""
    candidates = [item for item in _candidates() if item]
    chrome = [item for item in candidates if "chrome" in os.path.basename(item).lower()]
    for path in chrome + [item for item in candidates if item not in chrome]:
        if os.path.isfile(path):
            return path
    return None


def browser_name() -> str:
    path = find_chrome() or ""
    base = os.path.basename(path).lower()
    if "edge" in base:
        return "Microsoft Edge"
    if "chrome" in base:
        return "Google Chrome"
    return "tarayici"


def profile_dir() -> str:
    """Tarayiciya ayrilmis profil dizini (kullanicinin profiline dokunmaz)."""
    path = os.path.join(app_data_dir(), "chrome_profil")
    try:
        os.makedirs(path, exist_ok=True)
    except Exception:
        pass
    return path


def dump_dom(url: str, timeout: int = 120, budget_ms: int = 20000) -> str:
    """Sayfayi gizli Chrome ile yukler ve uretilen HTML'i dondurur."""
    chrome = find_chrome()
    if not chrome:
        raise BrowserError("Google Chrome bulunamadi (Program Files ve LOCALAPPDATA kontrol edildi)")
    command = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-blink-features=AutomationControlled",
        "--user-data-dir=" + profile_dir(),
        "--user-agent=" + USER_AGENT,
        "--virtual-time-budget=" + str(int(budget_ms)),
        "--dump-dom",
        url,
    ]
    extra = {}
    if platform.system().lower() == "windows":
        extra["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=int(timeout),
            **extra
        )
    except subprocess.TimeoutExpired:
        raise BrowserError("Tarayici {} saniyede yanit vermedi".format(int(timeout)))
    except Exception as exc:
        raise BrowserError("Tarayici calistirilamadi: {}".format(exc))
    text = (completed.stdout or b"").decode("utf-8", errors="replace")
    if not text.strip():
        raise BrowserError("Tarayici bos sayfa dondurdu (engel veya zaman asimi olabilir)")
    return text


def open_url(url: str) -> bool:
    """Adresi kullanicinin normal tarayicisinda acar (elle kontrol icin)."""
    try:
        return bool(webbrowser.open(url))
    except Exception:
        return False


def normalize_page_url(url: str) -> str:
    """Adresi tarayiciya verilebilir bicime cevirir."""
    value = (url or "").strip()
    if not value:
        return ""
    if not value.startswith("http://") and not value.startswith("https://"):
        value = "https://" + value
    return value


def screenshot(url: str, path: str, width: int = 1280, height: int = 900,
               timeout: int = 120, budget_ms: int = 15000) -> str:
    """Sayfanin ekran goruntusunu PNG olarak kaydeder; dosya yolunu dondurur."""
    chrome = find_chrome()
    if not chrome:
        raise BrowserError("Google Chrome bulunamadi (Program Files ve LOCALAPPDATA kontrol edildi)")
    target = normalize_page_url(url)
    if not target:
        raise BrowserError("adres bos")
    output = os.path.abspath(path)
    directory = os.path.dirname(output)
    if directory:
        try:
            os.makedirs(directory, exist_ok=True)
        except Exception:
            pass
    if os.path.exists(output):
        try:
            os.remove(output)
        except Exception:
            pass
    command = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-blink-features=AutomationControlled",
        "--hide-scrollbars",
        "--user-data-dir=" + profile_dir(),
        "--user-agent=" + USER_AGENT,
        "--window-size={},{}".format(int(width), int(height)),
        "--virtual-time-budget=" + str(int(budget_ms)),
        "--screenshot=" + output,
        target,
    ]
    extra = {}
    if platform.system().lower() == "windows":
        extra["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=int(timeout),
            **extra
        )
    except subprocess.TimeoutExpired:
        raise BrowserError("Tarayici {} saniyede yanit vermedi".format(int(timeout)))
    except Exception as exc:
        raise BrowserError("Tarayici calistirilamadi: {}".format(exc))
    if not os.path.isfile(output) or os.path.getsize(output) <= 0:
        raise BrowserError("Ekran goruntusu olusmadi (engel veya zaman asimi olabilir)")
    return output
