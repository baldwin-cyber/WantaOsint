"""Wanta OSINT - Android (Kivy) giris noktasi.

Masaustu surumundeki cekirdek modullerin (wanta_osint) Android karsiligi.
"""

import os
import sys


def _locate_package():
    """wanta_osint paketinin bulundugu kok dizini arar."""
    here = os.path.dirname(os.path.abspath(__file__))
    roots = [
        here,
        os.path.join(here, "src"),
        os.path.dirname(here),
        os.path.join(os.path.dirname(here), "src"),
        os.getcwd(),
        os.path.join(os.getcwd(), "src"),
        "/app",
        "/app/src",
        "/data/data/org.wanta.osint/files/app",
    ]
    for root in roots:
        if not root:
            continue
        if os.path.isdir(os.path.join(root, "wanta_osint")):
            return root
        if os.path.isdir(os.path.join(root, "src", "wanta_osint")):
            return os.path.join(root, "src")
    current = here
    for _ in range(4):
        current = os.path.dirname(current)
        if not current:
            break
        if os.path.isdir(os.path.join(current, "wanta_osint")):
            return current
        if os.path.isdir(os.path.join(current, "src", "wanta_osint")):
            return os.path.join(current, "src")
    return None


_PACKAGE_ROOT = _locate_package()
if _PACKAGE_ROOT and _PACKAGE_ROOT not in sys.path:
    sys.path.insert(0, _PACKAGE_ROOT)

from kivy.app import App  # noqa: E402
from kivy.clock import Clock  # noqa: E402
from kivy.core.window import Window  # noqa: E402
from kivy.metrics import dp  # noqa: E402
from kivy.uix.boxlayout import BoxLayout  # noqa: E402
from kivy.uix.button import Button  # noqa: E402
from kivy.uix.label import Label  # noqa: E402
from kivy.uix.scrollview import ScrollView  # noqa: E402
from kivy.uix.spinner import Spinner  # noqa: E402
from kivy.uix.textinput import TextInput  # noqa: E402

from wanta_osint.core.net import Http  # noqa: E402
from wanta_osint.modules import dorks, domain, email, ip, search, usernames  # noqa: E402

Window.clearcolor = (0.05, 0.07, 0.09, 1)

MODULES = [
    ("Kullanici adi", "usernames"),
    ("E-posta", "email"),
    ("Alan adi", "domain"),
    ("IP adresi", "ip"),
    ("Dork uretici", "dorks"),
    ("Arama", "search"),
]


class WantaRoot(BoxLayout):
    def __init__(self, **kwargs):
        super().__init__(orientation="vertical", padding=dp(10), spacing=dp(8), **kwargs)
        self.http = Http(timeout=15, workers=6)

        header = BoxLayout(size_hint_y=None, height=dp(34))
        header.add_widget(Label(text="Wanta OSINT", bold=True, font_size="20sp", halign="left"))
        self.add_widget(header)

        self.module = Spinner(
            text=MODULES[0][0],
            values=[item[0] for item in MODULES],
            size_hint_y=None,
            height=dp(38),
        )
        self.add_widget(self.module)

        self.target = TextInput(
            hint_text="Hedef (kullanici adi / e-posta / alan adi / IP)",
            multiline=False,
            size_hint_y=None,
            height=dp(38),
        )
        self.add_widget(self.target)

        buttons = BoxLayout(size_hint_y=None, height=dp(40), spacing=dp(8))
        run_button = Button(text="Tara")
        run_button.bind(on_release=self.run_scan)
        buttons.add_widget(run_button)
        save_button = Button(text="Sonucu kaydet")
        save_button.bind(on_release=self.save_result)
        buttons.add_widget(save_button)
        self.add_widget(buttons)

        self.status = Label(text="Hazir", size_hint_y=None, height=dp(26), halign="left", valign="middle")
        self.add_widget(self.status)

        self.output = Label(text="", halign="left", valign="top", size_hint_y=None, markup=False)
        self.output.bind(width=self._on_width)
        self.scroll = ScrollView()
        self.scroll.add_widget(self.output)
        self.add_widget(self.scroll)
        self._lines = []

    def _on_width(self, _instance, value):
        self.output.text_size = (value, None)

    def _module_key(self):
        for label, key in MODULES:
            if label == self.module.text:
                return key
        return MODULES[0][1]

    def run_scan(self, *_args):
        key = self._module_key()
        target = self.target.text.strip()
        if not target:
            self.status.text = "Once bir hedef girin"
            return
        self.status.text = "Taraniyor..."
        self.output.text = ""
        self._lines = []
        Clock.schedule_once(lambda dt: self._worker(key, target), 0.1)

    def _worker(self, key, target):
        try:
            if key == "usernames":
                result = usernames.run(self.http, target, tags=["dev", "social"])
            elif key == "email":
                result = email.run(self.http, target)
            elif key == "domain":
                result = domain.run(self.http, target, deep=False, scan_ports=False)
            elif key == "ip":
                result = ip.run(self.http, target)
            elif key == "dorks":
                result = dorks.run(self.http, target, engines=["Google"])
            else:
                result = search.run(self.http, target, engines=["Google News"])
        except Exception as exc:
            self._update("Hata: {}".format(exc))
            self.status.text = "Hata"
            return
        lines = []
        for item in result.findings[:150]:
            lines.append("[{}] {}\n    {}".format(item.severity, item.title, str(item.value)[:90]))
        self._lines = lines
        self._update("\n".join(lines) if lines else "Bulgu bulunamadi")
        self.status.text = "{} | {} bulgu | {:.1f} sn".format(
            result.module, len(result.findings), result.duration)

    def _update(self, text):
        def apply(_dt):
            self.output.text = text
            self.output.text_size = (max(self.output.width, 100), None)
            self.output.height = max(self.output.texture_size[1], 120)

        Clock.schedule_once(apply, 0)

    def save_result(self, *_args):
        if not self._lines:
            self.status.text = "Kaydedilecek sonuc yok"
            return
        folder = None
        try:
            from android.storage import app_storage_path  # type: ignore

            folder = app_storage_path()
        except Exception:
            try:
                folder = App.get_running_app().user_data_dir
            except Exception:
                folder = os.getcwd()
        path = os.path.join(folder or os.getcwd(), "wanta_osint_sonuc.txt")
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("\n".join(self._lines))
            self.status.text = "Kaydedildi: {}".format(path)
        except Exception as exc:
            self.status.text = "Kaydedilemedi: {}".format(exc)


class WantaApp(App):
    title = "Wanta OSINT"

    def build(self):
        return WantaRoot()


if __name__ == "__main__":
    WantaApp().run()
