"""Ekran goruntusu araci: sayfayi gizli Chrome ile acip PNG olarak kaydeder."""

from __future__ import annotations

import os
from typing import Optional

from ..core import browser
from ..core.findings import Finding, Result
from ..core.net import Http
from ..core.utils import app_data_dir, human_size, stamp


def default_path() -> str:
    directory = os.path.join(app_data_dir(), "ekran_goruntuleri")
    try:
        os.makedirs(directory, exist_ok=True)
    except Exception:
        directory = app_data_dir()
    return os.path.join(directory, "goruntu-{}.png".format(stamp()))


def run(http: Http, target: str, path: str = "", width: int = 1280, height: int = 900,
        progress=None) -> Result:
    result = Result(module="shot", target=target)
    target = (target or "").strip()
    if not target:
        result.error("adres bos")
        return result.finish()

    if not browser.find_chrome():
        result.add(Finding(
            module="shot",
            title="Tarayici bulunamadi",
            value="Google Chrome",
            severity="info",
            confidence="high",
            detail="Ekran goruntusu icin sistemde Google Chrome (veya Edge) kurulu olmali",
            kind="info",
        ))
        return result.finish()

    output = (path or "").strip() or default_path()
    url = browser.normalize_page_url(target)
    if progress:
        try:
            progress("Ekran goruntusu aliniyor: {}".format(url))
        except Exception:
            pass

    try:
        saved = browser.screenshot(url, output, width=int(width), height=int(height))
    except Exception as exc:
        result.error("Ekran goruntusu alinamadi: {}".format(exc))
        result.add(Finding(
            module="shot",
            title="Ekran goruntusu alinamadi",
            value=url,
            url=url,
            severity="info",
            confidence="high",
            detail=str(exc),
            kind="info",
        ))
        return result.finish()

    if not saved or not os.path.isfile(saved):
        result.error("Ekran goruntusu dosyasi bulunamadi")
        result.add(Finding(
            module="shot",
            title="Ekran goruntusu dogrulanamadi",
            value=url,
            url=url,
            severity="info",
            confidence="high",
            detail="Tarayici islemi tamamlandi ama dosya bulunamadi: {}".format(saved or "(yol yok)"),
            kind="info",
        ))
        return result.finish()

    size = None
    try:
        size = os.path.getsize(saved)
    except Exception as exc:
        result.error("Ekran goruntusu boyutu okunamadi: {}".format(exc))
    # Boyut okunamadiysa 0 gibi uydurma bir deger raporlanmaz.
    size_text = human_size(size) if size is not None else "boyut okunamadi"
    result.add(Finding(
        module="shot",
        title="Ekran goruntusu kaydedildi",
        value=saved,
        url=url,
        severity="info",
        confidence="high",
        detail="{} x {} | {} | Tarayici: {}".format(
            int(width), int(height), size_text, browser.browser_name()),
    ))
    result.meta = {"adres": url, "dosya": saved, "boyut": size}
    return result.finish()
