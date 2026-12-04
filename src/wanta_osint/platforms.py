"""Kullanici adi arama platform kayitlari.

Her platform soyle tanimlanir:
    name     : ekranda gosterilecek ad
    url      : hedef URL sablonu ({u} kullanici adi ile degistirilir)
    check    : status | json | deny | allow
    json_path: JSON icinde aranacak nokta (ornek: "user.keybase")
    json_mode: exists | nonempty_list
    deny     : govde icinde varsa "bulunamadigini" gosteren ifadeler
    allow    : govde icinde olmali (yoksa bulunamadi kabul edilir)
    blocked  : bot engeli beklenen platform (yanlis negatif uretmemek icin)
"""

from dataclasses import dataclass, field
from typing import List


@dataclass
class Platform:
    name: str
    url: str
    method: str = "GET"
    check: str = "status"
    json_path: str = ""
    json_mode: str = "exists"
    deny: List[str] = field(default_factory=list)
    allow: List[str] = field(default_factory=list)
    blocked: bool = False
    tags: List[str] = field(default_factory=list)
    note: str = ""


PLATFORMS: List[Platform] = [
    # --- Gelistirici / kod -------------------------------------------------
    Platform("GitHub", "https://api.github.com/users/{u}", check="json", json_path="login", tags=["dev"]),
    Platform("GitHub Gist", "https://gist.github.com/{u}", tags=["dev"]),
    Platform("GitLab", "https://gitlab.com/api/v4/users?username={u}", check="json", json_path="", json_mode="nonempty_list", tags=["dev"]),
    Platform("Bitbucket", "https://api.bitbucket.org/2.0/users/{u}", check="json", json_path="username", tags=["dev"]),
    Platform("npm", "https://www.npmjs.com/~{u}", tags=["dev"]),
    Platform("PyPI", "https://pypi.org/user/{u}/", tags=["dev"]),
    Platform("Docker Hub", "https://hub.docker.com/v2/users/{u}/", check="json", json_path="username", tags=["dev"]),
    Platform("Dev.to", "https://dev.to/api/users/by_username?url={u}", check="json", json_path="username", tags=["dev"]),
    Platform("Hacker News", "https://hn.algolia.com/api/v1/users/{u}", check="json", json_path="id", tags=["dev"]),
    Platform("Stack Overflow", "https://api.stackexchange.com/2.3/users?inname={u}&site=stackoverflow&filter=default",
              check="json", json_path="items", json_mode="nonempty_list", tags=["dev"], note="isim benzerligi ile eslesir, kesin sonuc degildir"),
    Platform("Replit", "https://replit.com/@{u}", tags=["dev"]),
    Platform("CodePen", "https://codepen.io/{u}", tags=["dev"]),
    Platform("Kaggle", "https://www.kaggle.com/{u}", tags=["dev"]),
    Platform("SourceForge", "https://sourceforge.net/u/{u}/profile/", tags=["dev"]),
    Platform("Launchpad", "https://api.launchpad.net/1.0/~{u}", check="json", json_path="name", tags=["dev"]),
    Platform("Trello", "https://trello.com/{u}", tags=["dev"]),
    Platform("Phabricator", "https://phabricator.trac.togethersoftware.com/u/{u}", tags=["dev"]),
    # --- Sosyal medya ------------------------------------------------------
    Platform("Reddit", "https://www.reddit.com/user/{u}/about.json", check="json", json_path="data.name", tags=["social"]),
    Platform("Keybase", "https://keybase.io/{u}/keybase.json", check="json", json_path="user.keybase", tags=["social"]),
    Platform("TikTok", "https://www.tiktok.com/@{u}", blocked=True, tags=["social"],
             note="TikTok tum isteklere WAF engel sayfasi donuyor; hesap varligi otomatik dogrulanamaz, tarayicida kontrol edin"),
    Platform("YouTube", "https://www.youtube.com/@{u}", check="deny",
             deny=["404 Not Found", "This page isn't available", "does not exist"], tags=["social"]),
    Platform("Telegram", "https://t.me/{u}", check="allow",
             allow=["tgme_page_title", "you can contact"], tags=["social"]),
    Platform("Instagram", "https://www.instagram.com/{u}/", blocked=True, tags=["social"], note="Instagram otomatik sorgulari engelliyor, tarayicida dogrula"),
    Platform("X (Twitter)", "https://x.com/{u}", blocked=True, tags=["social"], note="X otomatik sorgulari engelliyor, tarayicida dogrula"),
    Platform("Facebook", "https://www.facebook.com/{u}", blocked=True, tags=["social"], note="Facebook otomatik sorgulari engelliyor"),
    Platform("Pinterest", "https://www.pinterest.com/{u}/", blocked=True, tags=["social"]),
    Platform("Twitch", "https://m.twitch.tv/{u}", blocked=True, tags=["social"]),
    Platform("Medium", "https://medium.com/@{u}", blocked=True, tags=["social"]),
    Platform("Quora", "https://www.quora.com/{u}", blocked=True, tags=["social"]),
    Platform("Mastodon", "https://mastodon.social/@{u}", blocked=True, tags=["social"]),
    Platform("Threads", "https://www.threads.net/@{u}", blocked=True, tags=["social"]),
    Platform("Discord", "https://discord.com/users/{u}", blocked=True, tags=["social"], note="Discord herkese acik kullanici aramayi kapatti"),
    Platform("VK", "https://vk.com/{u}", tags=["social"]),
    Platform("Ok.ru", "https://ok.ru/profile/{u}", tags=["social"]),
    Platform("Tumblr", "https://{u}.tumblr.com", tags=["social"]),
    Platform("Blogger", "https://{u}.blogspot.com", tags=["social"]),
    Platform("WordPress.com", "https://{u}.wordpress.com", tags=["social"]),
    Platform("Substack", "https://{u}.substack.com", tags=["social"]),
    Platform("Linktree", "https://linktr.ee/{u}", tags=["social"]),
    Platform("About.me", "https://about.me/{u}", tags=["social"]),
    Platform("Snapchat", "https://www.snapchat.com/add/{u}", tags=["social"]),
    Platform("Habr", "https://habr.com/ru/users/{u}/", blocked=True, tags=["social"]),
    # --- Medya / musik -----------------------------------------------------
    Platform("SoundCloud", "https://soundcloud.com/{u}", tags=["media"]),
    Platform("Mixcloud", "https://www.mixcloud.com/{u}/", tags=["media"]),
    Platform("Bandcamp", "https://{u}.bandcamp.com", tags=["media"]),
    Platform("Last.fm", "https://www.last.fm/user/{u}", tags=["media"]),
    Platform("Vimeo", "https://vimeo.com/{u}", tags=["media"]),
    Platform("Flickr", "https://www.flickr.com/people/{u}", tags=["media"]),
    Platform("500px", "https://500px.com/p/{u}", tags=["media"]),
    Platform("Dailymotion", "https://www.dailymotion.com/{u}", tags=["media"]),
    Platform("Letterboxd", "https://letterboxd.com/{u}/", tags=["media"]),
    Platform("SlideShare", "https://www.slideshare.net/{u}", tags=["media"]),
    Platform("Scribd", "https://www.scribd.com/{u}", tags=["media"]),
    Platform("Goodreads", "https://www.goodreads.com/{u}", blocked=True, tags=["media"]),
    Platform("Spotify", "https://open.spotify.com/user/{u}", blocked=True, tags=["media"], note="Sayfa JavaScript ile yukleniyor"),
    # --- Oyun --------------------------------------------------------------
    Platform("Steam", "https://steamcommunity.com/id/{u}", check="deny",
             deny=["The specified profile could not be found", "This profile is private",
                   "No user was found", "The profile you are trying to view does not exist"], tags=["games"]),
    Platform("Chess.com", "https://api.chess.com/pub/player/{u}", check="json", json_path="username", tags=["games"]),
    Platform("Lichess", "https://lichess.org/api/user/{u}", check="json", json_path="id", tags=["games"]),
    Platform("Speedrun.com", "https://www.speedrun.com/api/v1/users?lookup={u}", check="json",
             json_path="data", json_mode="nonempty_list", tags=["games"]),
    Platform("osu!", "https://osu.ppy.sh/users/{u}", tags=["games"]),
    Platform("Roblox", "https://www.roblox.com/user.aspx?username={u}", blocked=True, tags=["games"]),
    Platform("PlayStation", "https://my.playstation.com/profile/{u}", blocked=True, tags=["games"]),
    Platform("Xbox Gamertag", "https://xboxgamertag.com/search/{u}", blocked=True, tags=["games"], note="Gamertag arama sayfasi JavaScript ile calisiyor"),
    Platform("Wargaming", "https://wargaming.net/player/{u}/", tags=["games"]),
    # --- Tasarim / meslek / ticaret ---------------------------------------
    Platform("Behance", "https://www.behance.net/{u}", tags=["creative"]),
    Platform("Dribbble", "https://dribbble.com/{u}", tags=["creative"]),
    Platform("Fiverr", "https://www.fiverr.com/{u}", tags=["freelance"]),
    Platform("Etsy", "https://www.etsy.com/shop/{u}", tags=["commerce"]),
    Platform("eBay", "https://www.ebay.com/usr/{u}", tags=["commerce"]),
    Platform("Patreon", "https://www.patreon.com/{u}", tags=["creator"]),
    Platform("Buy Me a Coffee", "https://www.buymeacoffee.com/{u}", tags=["creator"]),
    Platform("Ko-fi", "https://ko-fi.com/{u}", tags=["creator"]),
    Platform("Kickstarter", "https://www.kickstarter.com/profile/{u}", tags=["creator"]),
    Platform("Unsplash", "https://unsplash.com/@{u}", tags=["creative"]),
    Platform("Giphy", "https://giphy.com/{u}", tags=["media"]),
    # --- Kimlik / spor -----------------------------------------------------
    Platform("Gravatar", "https://gravatar.com/{u}.json", check="json", json_path="entry", json_mode="nonempty_list", tags=["identity"]),
    Platform("Wikipedia", "https://tr.wikipedia.org/w/api.php?action=query&list=users&ususers={u}&format=json",
             check="json", json_path="query.users", json_mode="nonempty_list", tags=["identity"], note="kullanici adi eslesmesi, gercek kimlik dogrulamasi degil"),
    Platform("Untappd", "https://untappd.com/user/{u}", tags=["sport"]),
    Platform("Komoot", "https://www.komoot.com/u/{u}", tags=["sport"]),
    Platform("Strava", "https://www.strava.com/athletes/{u}", blocked=True, tags=["sport"]),
]

PLATFORM_BY_NAME = {item.name: item for item in PLATFORMS}

TAG_LABELS = {
    "dev": "Yazilim / Kod",
    "social": "Sosyal Medya",
    "media": "Medya / Muzik",
    "games": "Oyun",
    "creative": "Tasarim",
    "freelance": "Freelance",
    "commerce": "Ticaret",
    "creator": "Icerik Uretici",
    "identity": "Kimlik",
    "sport": "Spor",
}


def get_platforms(tags=None) -> List[Platform]:
    if not tags:
        return list(PLATFORMS)
    wanted = set(tags)
    return [item for item in PLATFORMS if wanted & set(item.tags)]
