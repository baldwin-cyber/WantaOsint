"""Wanta OSINT - Android (Kivy) giris noktasi.

Masaustu surumundeki cekirdek modullerin (wanta_osint) Android karsiligi.
Iki bolum vardir:
    - Tarama          : kullanici adi / e-posta / alan adi / IP / dork / arama
    - Telefon Koprusu : cagri kayitlarini ayni agdaki laptopa gonderir

COK ONEMLI: GSM / VoIP aramalarda arayan tarafin IP adresi aliciya ULASMAZ.
Bu uygulama yalnizca numara, kayitli ad, cagri turu, sure ve tarih gonderir.
"""

import os
import sys
import threading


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

from wanta_osint import calllog  # noqa: E402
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

BRIDGE_NOTE = (
    "Not: Arayanin IP adresi telefon aramalarinda aliciya ulasmaz.\n"
    "Gonderilen bilgiler: numara, kayitli ad, cagri turu, sure ve tarih.\n"
    "Telefon ve laptop ayni Wi-Fi aginda olmali; jetonu laptopta gosterilen "
    "degerle ayni girin."
)


def _line(text, height=24, font_size="13sp"):
    """Tek satir, sola hizali etiket."""
    return Label(text=text, size_hint_y=None, height=dp(height),
                 halign="left", valign="middle", font_size=font_size)


def _wrap(text, font_size="12sp"):
    """Genislige gore sarilan, yuksekligi icerige uyan etiket."""
    label = Label(text=text, halign="left", valign="top",
                  size_hint_y=None, font_size=font_size)
    label.bind(width=lambda inst, value: setattr(inst, "text_size", (value, None)))
    label.bind(texture_size=lambda inst, value: setattr(inst, "height", value[1]))
    return label


class WantaRoot(BoxLayout):
    def __init__(self, **kwargs):
        super().__init__(orientation="vertical", padding=dp(10), spacing=dp(8), **kwargs)
        self.http = Http(timeout=15, workers=6)
        self.state = calllog.load_state()
        self.section = "scan"

        header = BoxLayout(size_hint_y=None, height=dp(34))
        header.add_widget(Label(text="Wanta OSINT", bold=True, font_size="20sp", halign="left"))
        self.add_widget(header)

        nav = BoxLayout(size_hint_y=None, height=dp(38), spacing=dp(6))
        scan_tab = Button(text="Tarama")
        scan_tab.bind(on_release=lambda *_a: self.show_section("scan"))
        bridge_tab = Button(text="Telefon Koprusu")
        bridge_tab.bind(on_release=lambda *_a: self.show_section("bridge"))
        nav.add_widget(scan_tab)
        nav.add_widget(bridge_tab)
        self.add_widget(nav)

        self.container = BoxLayout(orientation="vertical", spacing=dp(8))
        self.add_widget(self.container)

        self.scan_box = self._build_scan_box()
        self.bridge_box = self._build_bridge_box()
        self.container.add_widget(self.scan_box)

    # ------------------------------------------------------------------ bolumler
    def show_section(self, name):
        box = self.bridge_box if name == "bridge" else self.scan_box
        self.section = "bridge" if name == "bridge" else "scan"
        self.container.clear_widgets()
        self.container.add_widget(box)

    def _build_scan_box(self):
        box = BoxLayout(orientation="vertical", spacing=dp(8))

        self.module = Spinner(
            text=MODULES[0][0],
            values=[item[0] for item in MODULES],
            size_hint_y=None,
            height=dp(38),
        )
        box.add_widget(self.module)

        self.target = TextInput(
            hint_text="Hedef (kullanici adi / e-posta / alan adi / IP)",
            multiline=False,
            size_hint_y=None,
            height=dp(38),
        )
        box.add_widget(self.target)

        buttons = BoxLayout(size_hint_y=None, height=dp(40), spacing=dp(8))
        run_button = Button(text="Tara")
        run_button.bind(on_release=self.run_scan)
        buttons.add_widget(run_button)
        save_button = Button(text="Sonucu kaydet")
        save_button.bind(on_release=self.save_result)
        buttons.add_widget(save_button)
        box.add_widget(buttons)

        self.status = _line("Hazir", 26)
        box.add_widget(self.status)

        self.output = Label(text="", halign="left", valign="top", size_hint_y=None, markup=False)
        self.output.bind(width=self._on_width)
        scroll = ScrollView()
        scroll.add_widget(self.output)
        box.add_widget(scroll)
        self._lines = []
        return box

    def _build_bridge_box(self):
        box = BoxLayout(orientation="vertical", spacing=dp(8))

        box.add_widget(_line("Laptop adresi (ornek: 192.168.1.10:8765)", 22))
        self.bridge_url = TextInput(
            text=str(self.state.get("adres") or ""),
            hint_text="192.168.1.10:8765",
            multiline=False,
            size_hint_y=None,
            height=dp(38),
        )
        box.add_widget(self.bridge_url)

        box.add_widget(_line("Jeton (laptopta gosterilen X-Wanta-Token)", 22))
        self.bridge_token = TextInput(
            text=str(self.state.get("jeton") or ""),
            hint_text="bos birakilabilir",
            multiline=False,
            size_hint_y=None,
            height=dp(38),
        )
        box.add_widget(self.bridge_token)

        buttons = BoxLayout(size_hint_y=None, height=dp(40), spacing=dp(8))
        ping_button = Button(text="Baglantiyi dene")
        ping_button.bind(on_release=self.bridge_ping)
        buttons.add_widget(ping_button)
        send_button = Button(text="Cagrilari gonder")
        send_button.bind(on_release=self.bridge_send)
        buttons.add_widget(send_button)
        box.add_widget(buttons)

        self.bridge_status = _line("Hazir", 26)
        box.add_widget(self.bridge_status)

        box.add_widget(_wrap(BRIDGE_NOTE))

        self.bridge_output = Label(text="", halign="left", valign="top", size_hint_y=None)
        self.bridge_output.bind(width=self._bridge_width)
        scroll = ScrollView()
        scroll.add_widget(self.bridge_output)
        box.add_widget(scroll)
        return box

    # ------------------------------------------------------------------ tarama
    def _on_width(self, _instance, value):
        self.output.text_size = (value, None)

    def _bridge_width(self, _instance, value):
        self.bridge_output.text_size = (value, None)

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

    # ------------------------------------------------------------------ kopru
    def _save_bridge_settings(self):
        self.state["adres"] = self.bridge_url.text.strip()
        self.state["jeton"] = self.bridge_token.text.strip()
        calllog.save_state(self.state)

    def bridge_ping(self, *_args):
        base = calllog.normalize_url(self.bridge_url.text)
        if not base:
            self.bridge_status.text = "Once laptop adresini girin"
            return
        self._save_bridge_settings()
        self.bridge_status.text = "Baglanti deneniyor..."
        threading.Thread(target=self._ping_worker, args=(base,), daemon=True).start()

    def _ping_worker(self, base):
        try:
            data = calllog.ping(base)
            if data.get("ok"):
                text = "Baglanti tamam: {} (surum {})".format(
                    data.get("ad", "kopru"), data.get("surum", "?"))
            else:
                text = "Beklenmeyen yanit: {}".format(data.get("hata") or "?")
        except Exception as exc:
            text = "Baglanilamadi: {}".format(exc)
        Clock.schedule_once(lambda _dt: setattr(self.bridge_status, "text", text), 0)

    def bridge_send(self, *_args):
        base = calllog.normalize_url(self.bridge_url.text)
        if not base:
            self.bridge_status.text = "Once laptop adresini girin"
            return
        token = self.bridge_token.text.strip()
        self._save_bridge_settings()
        self.bridge_status.text = "Cagri kayitlari okunuyor..."
        threading.Thread(target=self._send_worker, args=(base, token), daemon=True).start()

    def _send_worker(self, base, token):
        try:
            records = calllog.read_call_log(limit=300)
        except Exception as exc:
            self._bridge_result("Cagri kaydi okunamadi: {}".format(exc), "")
            return
        fresh = calllog.new_records(records, self.state.get("son_tarih"))
        if not fresh:
            self._bridge_result("Yeni cagri yok (toplam {} kayit)".format(len(records)), "")
            return
        payload = calllog.build_payload(calllog.device_name(), fresh)
        try:
            answer = calllog.send(base, token, payload)
        except Exception as exc:
            self._bridge_result("Gonderilemedi: {}".format(exc), "")
            return
        if not answer.get("ok"):
            self._bridge_result(
                "Sunucu reddetti: {}".format(answer.get("hata") or "yetkisiz"), "")
            return
        newest = max(int(item.get("tarih") or 0) for item in fresh)
        self.state["son_tarih"] = newest
        calllog.save_state(self.state)
        lines = ["{} | {} | {} sn".format(item.get("numara"), item.get("ad") or "-",
                                          item.get("sure")) for item in fresh[:40]]
        self._bridge_result("{} kayit gonderildi".format(len(fresh)), "\n".join(lines))

    def _bridge_result(self, status, detail):
        def apply(_dt):
            self.bridge_status.text = status
            if detail:
                self.bridge_output.text = detail
                self.bridge_output.text_size = (max(self.bridge_output.width, 100), None)
                self.bridge_output.height = max(self.bridge_output.texture_size[1], 80)

        Clock.schedule_once(apply, 0)


class WantaApp(App):
    title = "Wanta OSINT"

    def build(self):
        return WantaRoot()

    def on_start(self):
        try:
            calllog.request_permissions()
        except Exception:
            pass


if __name__ == "__main__":
    WantaApp().run()
