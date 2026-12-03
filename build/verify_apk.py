import os, requests, zipfile, io, json

home = os.path.expanduser("~")
token = open(os.path.join(home, "Desktop", "github_token.txt"), encoding="utf-8").read().strip()
H = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "User-Agent": "wanta"}
BASE = "https://api.github.com/repos/baldwin-cyber/WantaOsint"

rel = requests.get(BASE + "/releases/tags/v1.0.0", headers=H, timeout=30).json()
print("RELEASE:", rel["html_url"])
for asset in rel.get("assets", []):
    print("  VARLIK:", asset["name"], "|", round(asset["size"] / 1048576, 2), "MB |",
          asset["browser_download_url"], "| indirme:", asset["download_count"])

apk = [a for a in rel.get("assets", []) if a["name"].endswith(".apk")]
if not apk:
    print("APK YOK!")
    raise SystemExit(1)
asset = apk[0]

print("APK indiriliyor:", asset["name"])
resp = requests.get(asset["browser_download_url"], headers={"Authorization": "Bearer " + token}, timeout=600, allow_redirects=True)
print("indirme durumu:", resp.status_code, "bayt:", len(resp.content))
out = os.path.join(tempfile.gettempdir() if False else os.path.expanduser("~"), "Downloads", asset["name"])
os.makedirs(os.path.dirname(out), exist_ok=True)
with open(out, "wb") as handle:
    handle.write(resp.content)
print("kaydedildi:", out)

with zipfile.ZipFile(io.BytesIO(resp.content)) as archive:
    names = archive.namelist()
    print("ZIP girdisi:", len(names), "dosya")
    important = [n for n in names if n.endswith("AndroidManifest.xml") or "main.py" in n or n.endswith("libpython3.11.so") or "wanta_osint" in n or "private" in n]
    for name in important[:15]:
        print("   ", name)
    print("   ... toplam", len(names), "girdi")
